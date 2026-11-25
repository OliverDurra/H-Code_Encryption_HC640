//! Post-quantum public-key mode: hybrid ML-KEM-1024 (NIST FIPS 203, category 5) + X25519.
//!
//! The sender encapsulates to the recipient's public key with *both* algorithms and
//! combines the two shared secrets (X-Wing-style combiner):
//!
//!   master = HMAC-SHA256("HC640 v3 hybrid", ss_mlkem || ss_x25519 || eph_x25519_pub || recipient_x25519_pub)
//!
//! An attacker must break ML-KEM *and* X25519 to recover the key: a quantum computer
//! breaks X25519 but not ML-KEM; an unexpected flaw in the newer ML-KEM is still covered
//! by X25519.
//!
//! Wire header (after version || kdf=2):  eph_x25519_pub (32) || mlkem_ciphertext (1568)
//!
//! Signatures: hybrid ML-DSA-65 (NIST FIPS 204) + Ed25519. Both must verify.
//! Signature block: signer fingerprint (32) || ed25519 sig (64) || ml-dsa-65 sig (3309)
//! Fingerprint = SHA-256("HC640 fingerprint" || ed25519_pub || mldsa_pub)

use ed25519_dalek::Signer as _;
use hmac::{Hmac, Mac};
use ml_dsa::{Keypair as _, MlDsa65};
use ml_kem::kem::{Decapsulate, Encapsulate, FromSeed, KeyExport, TryKeyInit};
use ml_kem::{EncapsulationKey, MlKem1024};
use sha2::{Digest, Sha256};
use x25519_dalek::{x25519, X25519_BASEPOINT_BYTES};

pub const X_LEN: usize = 32;
pub const SEED_LEN: usize = 64;
pub const EK_LEN: usize = 1568;
pub const CT_LEN: usize = 1568;
pub const HEADER_LEN: usize = X_LEN + CT_LEN;

pub const ED_PUB_LEN: usize = 32;
pub const ED_SIG_LEN: usize = 64;
pub const DSA_PUB_LEN: usize = 1952;
pub const DSA_SIG_LEN: usize = 3309;
pub const FP_LEN: usize = 32;
pub const SIG_BLOCK_LEN: usize = FP_LEN + ED_SIG_LEN + DSA_SIG_LEN;

/// ML-DSA context string (domain separation, FIPS 204).
const DSA_CTX: &[u8] = b"HC640 v4 signature";

// v3 files: ML-KEM-1024 + X25519 encryption keys, ML-DSA-65 + Ed25519 signing keys.
// (v1/v2 used ML-KEM-768; those keys are not compatible and are rejected with a clear message.)
const PUB_PREFIX: &str = "HC640-PUBLIC-3:";
const SEC_PREFIX: &str = "HC640-SECRET-3:";
const OLD_PREFIXES: [&str; 4] = ["HC640-PUBLIC-1:", "HC640-PUBLIC-2:", "HC640-SECRET-1:", "HC640-SECRET-2:"];
const OLD_KEY: &str = "old HC640 key file (ML-KEM-768); make a new one with `hc640 pq-keygen`";

struct VerifyKeys {
    ed: [u8; ED_PUB_LEN],
    dsa: Vec<u8>,
}

pub struct PublicKey {
    x: [u8; X_LEN],
    ek: Vec<u8>,
    verify: Option<VerifyKeys>,
}

pub struct SecretKey {
    x: [u8; X_LEN],
    seed: [u8; SEED_LEN],
    /// (ed25519 seed, ml-dsa seed)
    sign: Option<([u8; 32], [u8; 32])>,
}

pub fn fingerprint_hex(fp: &[u8; FP_LEN]) -> String {
    let h = hex(fp);
    h.as_bytes().chunks(8).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join(" ")
}

fn fingerprint(ed: &[u8], dsa: &[u8]) -> [u8; FP_LEN] {
    let mut h = Sha256::new();
    h.update(b"HC640 fingerprint");
    h.update(ed);
    h.update(dsa);
    h.finalize().into()
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).expect("OS random number generator failed");
    b
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return Err("bad hex".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| "bad hex".to_string()))
        .collect()
}

impl SecretKey {
    pub fn generate() -> Self {
        SecretKey { x: random(), seed: random(), sign: Some((random(), random())) }
    }

    pub fn public(&self) -> PublicKey {
        let (_, ek) = MlKem1024::from_seed(&self.seed.into());
        let verify = self.sign.map(|(ed, dsa)| VerifyKeys {
            ed: ed25519_dalek::SigningKey::from_bytes(&ed).verifying_key().to_bytes(),
            dsa: ml_dsa::SigningKey::<MlDsa65>::from_seed(&dsa.into()).verifying_key().encode().to_vec(),
        });
        PublicKey { x: x25519(self.x, X25519_BASEPOINT_BYTES), ek: ek.to_bytes().to_vec(), verify }
    }

    pub fn can_sign(&self) -> bool {
        self.sign.is_some()
    }

    /// Returns a signature block: fingerprint || ed25519 sig || ml-dsa sig.
    pub fn sign(&self, data: &[u8]) -> Result<Vec<u8>, String> {
        let (ed_seed, dsa_seed) = self.sign.ok_or("this is an old key file without signing keys; run pq-keygen again")?;
        let fp = self.public().fingerprint().unwrap();
        let ed = ed25519_dalek::SigningKey::from_bytes(&ed_seed);
        let dsa = ml_dsa::SigningKey::<MlDsa65>::from_seed(&dsa_seed.into());
        let mut out = fp.to_vec();
        out.extend_from_slice(&ed.sign(&[b"HC640 v4 signature".as_slice(), data].concat()).to_bytes());
        let sig = dsa
            .expanded_key()
            .sign_deterministic(data, DSA_CTX)
            .map_err(|_| "ML-DSA signing failed")?;
        out.extend_from_slice(&sig.encode());
        Ok(out)
    }

    pub fn to_text(&self) -> String {
        let (ed, dsa) = self.sign.expect("new keys always have signing keys");
        format!("{SEC_PREFIX}{}{}{}{}\n", hex(&self.x), hex(&self.seed), hex(&ed), hex(&dsa))
    }

    pub fn from_text(s: &str) -> Result<Self, String> {
        let s = s.trim();
        if OLD_PREFIXES.iter().any(|p| s.starts_with(p)) {
            return Err(OLD_KEY.into());
        }
        let (b, v2) = (unhex(s.strip_prefix(SEC_PREFIX).ok_or("not an HC640 secret key")?)?, true);
        let want = X_LEN + SEED_LEN + if v2 { 64 } else { 0 };
        if b.len() != want {
            return Err("secret key has wrong length".into());
        }
        let sign = v2.then(|| (b[96..128].try_into().unwrap(), b[128..160].try_into().unwrap()));
        Ok(SecretKey { x: b[..X_LEN].try_into().unwrap(), seed: b[X_LEN..96].try_into().unwrap(), sign })
    }
}

impl PublicKey {
    /// Fingerprint of the signing keys (None for old v1 keys that can't sign).
    pub fn fingerprint(&self) -> Option<[u8; FP_LEN]> {
        self.verify.as_ref().map(|v| fingerprint(&v.ed, &v.dsa))
    }

    /// Checks a signature block. Both Ed25519 and ML-DSA-65 must verify.
    pub fn verify(&self, data: &[u8], block: &[u8]) -> Result<(), String> {
        const BAD: &str = "SIGNATURE INVALID: message was not signed by this key or was altered";
        let v = self.verify.as_ref().ok_or("this public key file has no signing key (old format)")?;
        if block.len() != SIG_BLOCK_LEN {
            return Err(BAD.into());
        }
        if block[..FP_LEN] != self.fingerprint().unwrap() {
            return Err(format!(
                "message was signed by a different key ({})",
                fingerprint_hex(block[..FP_LEN].try_into().unwrap())
            ));
        }
        let ed_sig = ed25519_dalek::Signature::from_bytes(block[FP_LEN..FP_LEN + ED_SIG_LEN].try_into().unwrap());
        let ed_ok = ed25519_dalek::VerifyingKey::from_bytes(&v.ed)
            .and_then(|k| k.verify_strict(&[b"HC640 v4 signature".as_slice(), data].concat(), &ed_sig))
            .is_ok();
        let dsa_vk = ml_dsa::VerifyingKey::<MlDsa65>::decode(v.dsa.as_slice().try_into().map_err(|_| BAD)?);
        let dsa_ok = ml_dsa::Signature::<MlDsa65>::try_from(&block[FP_LEN + ED_SIG_LEN..])
            .map(|sig| dsa_vk.verify_with_context(data, DSA_CTX, &sig))
            .unwrap_or(false);
        if ed_ok && dsa_ok {
            Ok(())
        } else {
            Err(BAD.into())
        }
    }

    pub fn to_text(&self) -> String {
        let v = self.verify.as_ref().expect("new keys always have signing keys");
        format!("{PUB_PREFIX}{}{}{}{}\n", hex(&self.x), hex(&self.ek), hex(&v.ed), hex(&v.dsa))
    }

    pub fn from_text(s: &str) -> Result<Self, String> {
        let s = s.trim();
        if OLD_PREFIXES.iter().any(|p| s.starts_with(p)) {
            return Err(OLD_KEY.into());
        }
        let (b, v2) = (unhex(s.strip_prefix(PUB_PREFIX).ok_or("not an HC640 public key")?)?, true);
        let want = X_LEN + EK_LEN + if v2 { ED_PUB_LEN + DSA_PUB_LEN } else { 0 };
        if b.len() != want {
            return Err("public key has wrong length".into());
        }
        let ek = b[X_LEN..X_LEN + EK_LEN].to_vec();
        EncapsulationKey::<MlKem1024>::new_from_slice(&ek).map_err(|_| "invalid ML-KEM public key")?;
        let verify = v2.then(|| {
            let o = X_LEN + EK_LEN;
            VerifyKeys { ed: b[o..o + ED_PUB_LEN].try_into().unwrap(), dsa: b[o + ED_PUB_LEN..].to_vec() }
        });
        if let Some(v) = &verify {
            ed25519_dalek::VerifyingKey::from_bytes(&v.ed).map_err(|_| "invalid Ed25519 public key")?;
        }
        Ok(PublicKey { x: b[..X_LEN].try_into().unwrap(), ek, verify })
    }
}

fn combine(ss_m: &[u8], ss_x: &[u8; 32], eph_pub: &[u8; 32], recip_pub: &[u8; 32]) -> [u8; 32] {
    let mut m = Hmac::<Sha256>::new_from_slice(b"HC640 v3 hybrid").unwrap();
    for part in [ss_m, ss_x, eph_pub, recip_pub] {
        m.update(part);
    }
    m.finalize().into_bytes().into()
}

/// Returns (wire header, master key).
pub fn encapsulate(pk: &PublicKey) -> Result<(Vec<u8>, [u8; 32]), String> {
    let eph: [u8; 32] = random();
    let eph_pub = x25519(eph, X25519_BASEPOINT_BYTES);
    let ss_x = x25519(eph, pk.x);
    if ss_x == [0u8; 32] {
        return Err("recipient X25519 key is invalid (low-order point)".into());
    }
    let ek = EncapsulationKey::<MlKem1024>::new_from_slice(&pk.ek).map_err(|_| "invalid ML-KEM public key")?;
    let (ct, ss_m) = ek.encapsulate();
    let mut header = eph_pub.to_vec();
    header.extend_from_slice(&ct);
    Ok((header, combine(&ss_m, &ss_x, &eph_pub, &pk.x)))
}

pub fn decapsulate(sk: &SecretKey, header: &[u8]) -> Result<[u8; 32], String> {
    if header.len() != HEADER_LEN {
        return Err("message too short".into());
    }
    let eph_pub: [u8; 32] = header[..X_LEN].try_into().unwrap();
    let ss_x = x25519(sk.x, eph_pub);
    // A zero shared secret means a malicious low-order point; the MAC check would fail
    // anyway, but reject it explicitly.
    if ss_x == [0u8; 32] {
        return Err("invalid ephemeral key in message".into());
    }
    let (dk, _) = MlKem1024::from_seed(&sk.seed.into());
    // ML-KEM decapsulation never fails: a tampered ciphertext yields a pseudorandom
    // key (implicit rejection), which then fails the HMAC check.
    let ss_m = dk.decapsulate_slice(&header[X_LEN..]).map_err(|_| "bad ML-KEM ciphertext length")?;
    let recip_pub = x25519(sk.x, X25519_BASEPOINT_BYTES);
    Ok(combine(&ss_m, &ss_x, &eph_pub, &recip_pub))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_roundtrip_and_text_encoding() {
        let sk = SecretKey::generate();
        let pk = PublicKey::from_text(&sk.public().to_text()).unwrap();
        let sk2 = SecretKey::from_text(&sk.to_text()).unwrap();
        let (hdr, k1) = encapsulate(&pk).unwrap();
        assert_eq!(hdr.len(), HEADER_LEN);
        assert_eq!(decapsulate(&sk2, &hdr).unwrap(), k1);
        assert_ne!(decapsulate(&SecretKey::generate(), &hdr).unwrap(), k1);
    }

    #[test]
    fn hybrid_signature() {
        let sk = SecretKey::generate();
        let pk = PublicKey::from_text(&sk.public().to_text()).unwrap();
        let sig = sk.sign(b"Jesus wept").unwrap();
        assert_eq!(sig.len(), SIG_BLOCK_LEN);
        pk.verify(b"Jesus wept", &sig).unwrap();
        assert!(pk.verify(b"Jesus slept", &sig).is_err());
        // Break only the Ed25519 half, then only the ML-DSA half: each alone must fail.
        for i in [FP_LEN + 3, FP_LEN + ED_SIG_LEN + 100] {
            let mut bad = sig.clone();
            bad[i] ^= 1;
            assert!(pk.verify(b"Jesus wept", &bad).is_err(), "byte {i}");
        }
        let other = SecretKey::generate().public();
        assert!(other.verify(b"Jesus wept", &sig).unwrap_err().contains("different key"));
    }

    #[test]
    fn tampering_either_half_changes_key() {
        let sk = SecretKey::generate();
        let (hdr, k) = encapsulate(&sk.public()).unwrap();
        for i in [0, 31, 32, 500, HEADER_LEN - 1] {
            let mut t = hdr.clone();
            t[i] ^= 1;
            assert_ne!(decapsulate(&sk, &t).ok(), Some(k), "byte {i}");
        }
    }
}
