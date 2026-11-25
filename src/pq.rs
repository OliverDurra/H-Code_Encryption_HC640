//! Post-quantum public-key mode: hybrid ML-KEM-768 (NIST FIPS 203) + X25519.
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
//! Wire header (after version || kdf=2):  eph_x25519_pub (32) || mlkem_ciphertext (1088)

use hmac::{Hmac, Mac};
use ml_kem::kem::{Decapsulate, Encapsulate, FromSeed, KeyExport, TryKeyInit};
use ml_kem::{EncapsulationKey, MlKem768};
use sha2::Sha256;
use x25519_dalek::{x25519, X25519_BASEPOINT_BYTES};

pub const X_LEN: usize = 32;
pub const SEED_LEN: usize = 64;
pub const EK_LEN: usize = 1184;
pub const CT_LEN: usize = 1088;
pub const HEADER_LEN: usize = X_LEN + CT_LEN;

const PUB_PREFIX: &str = "HC640-PUBLIC-1:";
const SEC_PREFIX: &str = "HC640-SECRET-1:";

pub struct PublicKey {
    x: [u8; X_LEN],
    ek: Vec<u8>,
}

pub struct SecretKey {
    x: [u8; X_LEN],
    seed: [u8; SEED_LEN],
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
        SecretKey { x: random(), seed: random() }
    }

    pub fn public(&self) -> PublicKey {
        let (_, ek) = MlKem768::from_seed(&self.seed.into());
        PublicKey { x: x25519(self.x, X25519_BASEPOINT_BYTES), ek: ek.to_bytes().to_vec() }
    }

    pub fn to_text(&self) -> String {
        format!("{SEC_PREFIX}{}{}\n", hex(&self.x), hex(&self.seed))
    }

    pub fn from_text(s: &str) -> Result<Self, String> {
        let b = unhex(s.trim().strip_prefix(SEC_PREFIX).ok_or("not an HC640 secret key")?)?;
        if b.len() != X_LEN + SEED_LEN {
            return Err("secret key has wrong length".into());
        }
        Ok(SecretKey { x: b[..X_LEN].try_into().unwrap(), seed: b[X_LEN..].try_into().unwrap() })
    }
}

impl PublicKey {
    pub fn to_text(&self) -> String {
        format!("{PUB_PREFIX}{}{}\n", hex(&self.x), hex(&self.ek))
    }

    pub fn from_text(s: &str) -> Result<Self, String> {
        let b = unhex(s.trim().strip_prefix(PUB_PREFIX).ok_or("not an HC640 public key")?)?;
        if b.len() != X_LEN + EK_LEN {
            return Err("public key has wrong length".into());
        }
        let ek = b[X_LEN..].to_vec();
        EncapsulationKey::<MlKem768>::new_from_slice(&ek).map_err(|_| "invalid ML-KEM public key")?;
        Ok(PublicKey { x: b[..X_LEN].try_into().unwrap(), ek })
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
    let ek = EncapsulationKey::<MlKem768>::new_from_slice(&pk.ek).map_err(|_| "invalid ML-KEM public key")?;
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
    let (dk, _) = MlKem768::from_seed(&sk.seed.into());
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
