//! Post-quantum public-key mode: hybrid ML-KEM-1024 (NIST FIPS 203, category 5) + X25519.
//!
//! The sender encapsulates to the recipient's public key with *both* algorithms and
//! combines both shared secrets AND both ciphertexts:
//!
//!   master = HMAC-SHA256("HC640 v4 hybrid", ss_mlkem || ss_x25519 || mlkem_ct || eph_x25519_pub || recipient_x25519_pub)
//!
//! Hashing every ciphertext is the generic parallel combiner (Giacon, Heuer, Poettering, PKC 2018):
//! with the hash as a random oracle the result is IND-CCA if EITHER component is. The v3 combiner
//! followed X-Wing and left the ML-KEM ciphertext out, which is only safe under X-Wing's extra
//! ciphertext-second-preimage (C2PRI) argument, proven for ML-KEM-768 with SHA3-256, not for this
//! construction. All inputs are fixed length, so the concatenation is unambiguous.
//!
//! An attacker must break ML-KEM *and* X25519 to recover the key: a quantum computer
//! breaks X25519 but not ML-KEM; an unexpected flaw in the newer ML-KEM is still covered
//! by X25519.
//!
//! Wire header (after version || kdf=2):  eph_x25519_pub (32) || mlkem_ciphertext (1568)
//!
//! Signatures: hybrid ML-DSA-65 (NIST FIPS 204) + Ed25519. Both must verify.
//! Signature block: signer fingerprint (32) || ed25519 sig (64) || ml-dsa-65 sig (3309)
//! Fingerprint = SHA-256("HC640 fingerprint v2" || x25519_pub || mlkem_ek || ed25519_pub || mldsa_pub)
//! It covers the WHOLE public key: encryption and signing halves. (v1 covered only the signing
//! keys, so the encryption half of a .pub could be swapped without changing the fingerprint.)

use ed25519_dalek::Signer as _;
use hmac::{Hmac, Mac};
use ml_dsa::{Keypair as _, MlDsa65};
use ml_kem::kem::{Decapsulate, Encapsulate, FromSeed, KeyExport, TryKeyInit};
use ml_kem::{EncapsulationKey, MlKem1024};
use sha2::{Digest, Sha256};
use x25519_dalek::{x25519, X25519_BASEPOINT_BYTES};
use zeroize::Zeroize;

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
const SEC_PREFIX: &str = "HC640-SECRET-3:"; // unprotected (plain hex)
/// Passphrase-protected secret key file:
///   "HC640-SECRET-5:" base64url( m_cost (u32 BE) || t_cost (u32 BE) || lanes (1) || salt (16)
///                                || nonce (24) || suite (1) || cascade-sealed secret (160 + 32) )
///   wrap_key = Argon2id(passphrase, salt, m, t, lanes); AAD = prefix || every byte before the sealed part.
const SEC_PREFIX_PROTECTED: &str = "HC640-SECRET-5:"; // v5: sealed with HC640 cipher v3
const SEC_PREFIX_PROTECTED_V4: &str = "HC640-SECRET-4:";
const SECRET_LEN: usize = X_LEN + SEED_LEN + 64;
/// Minimum Argon2id cost accepted in a protected key file (OWASP minimum: 19 MiB, 2 passes).
const MIN_KEYFILE_M_KIB: u32 = 19 * 1024;
const MIN_KEYFILE_T: u32 = 2;
const OLD_PREFIXES: [&str; 4] = ["HC640-PUBLIC-1:", "HC640-PUBLIC-2:", "HC640-SECRET-1:", "HC640-SECRET-2:"];
const OLD_KEY: &str = "old HC640 key file (ML-KEM-768); make a new one with `hc640 pq-keygen`";

#[derive(Clone)]
struct VerifyKeys {
    ed: [u8; ED_PUB_LEN],
    dsa: Vec<u8>,
}

#[derive(Clone)]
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

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretKey([redacted])")
    }
}

impl Drop for SecretKey {
    /// Best-effort wipe of secret material when the key goes out of scope.
    fn drop(&mut self) {
        self.x.zeroize();
        self.seed.zeroize();
        if let Some((a, b)) = &mut self.sign {
            a.zeroize();
            b.zeroize();
        }
    }
}

const PROTECTED_HEAD: usize = 4 + 4 + 1 + 16 + 24 + 1;

/// The parsed (not yet decrypted) parts of a protected key file. Split out so the parser can be
/// fuzzed without paying for Argon2id on every input.
pub struct ProtectedParts {
    pub kdf: crate::format::KdfParams,
    pub salt: [u8; 16],
    pub nonce: [u8; 24],
    pub suite: crate::suite::Suite,
    pub raw: Vec<u8>,
}

pub fn parse_protected(text: &str) -> Result<ProtectedParts, String> {
    use base64::Engine;
    if text.trim().starts_with(SEC_PREFIX_PROTECTED_V4) {
        return Err("this key file was protected by an older HC640 (cipher v2) and can't be opened by this version; \
                    open it with the older HC640 and re-protect it, or make a new key".into());
    }
    let body = text.trim().strip_prefix(SEC_PREFIX_PROTECTED).ok_or("not a protected HC640 secret key")?;
    let b = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(body).map_err(|_| "corrupt key file")?;
    if b.len() != PROTECTED_HEAD + SECRET_LEN + 32 {
        return Err("corrupt key file (wrong length)".into());
    }
    let kdf = crate::format::KdfParams {
        m_cost_kib: u32::from_be_bytes(b[0..4].try_into().unwrap()),
        t_cost: u32::from_be_bytes(b[4..8].try_into().unwrap()),
        lanes: b[8],
    };
    if kdf.m_cost_kib < MIN_KEYFILE_M_KIB || kdf.t_cost < MIN_KEYFILE_T || kdf.lanes == 0 {
        return Err("key file uses dangerously weak passphrase hashing; refusing".into());
    }
    if kdf.m_cost_kib > (1 << 20) || kdf.t_cost > 16 || kdf.lanes > 16 {
        return Err("key file asks for unreasonably expensive passphrase hashing; refusing".into());
    }
    Ok(ProtectedParts {
        kdf,
        salt: b[9..25].try_into().unwrap(),
        nonce: b[25..49].try_into().unwrap(),
        suite: crate::suite::Suite::from_byte(b[49])?,
        raw: b,
    })
}

/// True if this key-file text is passphrase-protected.
pub fn is_protected(text: &str) -> bool {
    if text.trim().starts_with(SEC_PREFIX_PROTECTED_V4) {
        return true; // so callers try to open it and get the clear "older version" error
    }
    text.trim().starts_with(SEC_PREFIX_PROTECTED)
}

pub fn fingerprint_hex(fp: &[u8; FP_LEN]) -> String {
    let h = hex(fp);
    h.as_bytes().chunks(8).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join(" ")
}

/// Glyph fingerprint shown to people: 8 glyphs (74.6 bits) and their spoken words.
pub fn fingerprint_glyphs(fp: &[u8; FP_LEN]) -> String {
    let g = crate::words::glyphs_of(fp, 8);
    format!("{}  ({})", crate::words::glyph_line(&g), crate::words::word_line(&g))
}

fn fingerprint(x: &[u8], ek: &[u8], ed: &[u8], dsa: &[u8]) -> [u8; FP_LEN] {
    let mut h = Sha256::new();
    h.update(b"HC640 fingerprint v2");
    for part in [x, ek, ed, dsa] {
        h.update(part);
    }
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

    /// A new encryption-only key pair (no signing keys): used for short-lived epoch keys.
    pub fn generate_encryption_only() -> Self {
        SecretKey { x: random(), seed: random(), sign: None }
    }

    /// The encryption half of the secret: x25519 scalar || ML-KEM seed (96 bytes).
    pub fn enc_secret_raw(&self) -> Vec<u8> {
        [self.x.as_slice(), &self.seed].concat()
    }

    pub fn from_enc_secret_raw(b: &[u8]) -> Result<Self, String> {
        if b.len() != X_LEN + SEED_LEN {
            return Err("encryption secret has wrong length".into());
        }
        Ok(SecretKey { x: b[..X_LEN].try_into().unwrap(), seed: b[X_LEN..].try_into().unwrap(), sign: None })
    }

    /// The encryption-only public half (x25519 || ML-KEM), without signing keys.
    pub fn enc_public(&self) -> PublicKey {
        let (_, ek) = MlKem1024::from_seed(&self.seed.into());
        PublicKey { x: x25519(self.x, X25519_BASEPOINT_BYTES), ek: ek.to_bytes().to_vec(), verify: None }
    }

    /// A key for sealing local data (e.g. pairing records) that only this identity can open.
    pub fn storage_key(&self, label: &[u8]) -> [u8; 32] {
        let mut sb = self.secret_bytes();
        let mut m = Hmac::<Sha256>::new_from_slice(&sb).expect("any key length");
        m.update(label);
        sb.zeroize();
        m.finalize().into_bytes().into()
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

    fn secret_bytes(&self) -> Vec<u8> {
        let (ed, dsa) = self.sign.expect("new keys always have signing keys");
        [self.x.as_slice(), &self.seed, &ed, &dsa].concat()
    }

    fn from_secret_bytes(b: &[u8]) -> Self {
        SecretKey {
            x: b[..X_LEN].try_into().unwrap(),
            seed: b[X_LEN..96].try_into().unwrap(),
            sign: Some((b[96..128].try_into().unwrap(), b[128..160].try_into().unwrap())),
        }
    }

    /// Unprotected form (plain hex). Prefer `to_protected_text`.
    pub fn to_text(&self) -> String {
        let mut b = self.secret_bytes();
        let t = format!("{SEC_PREFIX}{}\n", hex(&b));
        b.zeroize();
        t
    }

    /// Passphrase-protected form: Argon2id-derived key, cascade AEAD (XChaCha20-Poly1305 + XHC640-Poly1305).
    pub fn to_protected_text(&self, passphrase: &[u8], kdf: crate::format::KdfParams) -> Result<String, String> {
        use base64::Engine;
        if passphrase.is_empty() {
            return Err("empty passphrase".into());
        }
        let salt: [u8; 16] = random();
        let nonce: [u8; 24] = random();
        let mut head = Vec::new();
        head.extend_from_slice(&kdf.m_cost_kib.to_be_bytes());
        head.extend_from_slice(&kdf.t_cost.to_be_bytes());
        head.push(kdf.lanes);
        head.extend_from_slice(&salt);
        head.extend_from_slice(&nonce);
        head.push(crate::suite::Suite::Cascade as u8);
        let mut wrap = crate::format::password_to_key(passphrase, &salt, kdf)?;
        let aad = [SEC_PREFIX_PROTECTED.as_bytes(), &head].concat();
        let sealed = crate::suite::seal(crate::suite::Suite::Cascade, &wrap, &nonce, &aad, self.secret_bytes());
        wrap.zeroize();
        head.extend_from_slice(&sealed?);
        Ok(format!(
            "{SEC_PREFIX_PROTECTED}{}\n",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(head)
        ))
    }

    /// Opens a passphrase-protected key file.
    pub fn from_protected_text(text: &str, passphrase: &[u8]) -> Result<Self, String> {
        let p = parse_protected(text)?;
        let (kdf, salt, nonce, suite, b) = (p.kdf, p.salt, p.nonce, p.suite, p.raw);
        const HEAD: usize = PROTECTED_HEAD;
        let mut wrap = crate::format::password_to_key(passphrase, &salt, kdf)?;
        let aad = [SEC_PREFIX_PROTECTED.as_bytes(), &b[..HEAD]].concat();
        let opened = crate::suite::open(suite, &wrap, &nonce, &aad, b[HEAD..].to_vec());
        wrap.zeroize();
        let mut secret = opened.map_err(|_| "wrong passphrase or corrupted key file")?;
        let sk = Self::from_secret_bytes(&secret);
        secret.zeroize();
        Ok(sk)
    }

    pub fn from_text(s: &str) -> Result<Self, String> {
        let s = s.trim();
        if OLD_PREFIXES.iter().any(|p| s.starts_with(p)) {
            return Err(OLD_KEY.into());
        }
        if s.starts_with(SEC_PREFIX_PROTECTED) {
            return Err("this key file is passphrase-protected".into());
        }
        let mut b = unhex(s.strip_prefix(SEC_PREFIX).ok_or("not an HC640 secret key")?)?;
        if b.len() != SECRET_LEN {
            return Err("secret key has wrong length".into());
        }
        let sk = Self::from_secret_bytes(&b);
        b.zeroize();
        Ok(sk)
    }
}

impl PublicKey {
    /// Fingerprint of the signing keys (None for old v1 keys that can't sign).
    pub fn fingerprint(&self) -> Option<[u8; FP_LEN]> {
        self.verify.as_ref().map(|v| fingerprint(&self.x, &self.ek, &v.ed, &v.dsa))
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
                fingerprint_glyphs(block[..FP_LEN].try_into().unwrap())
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
        Self::from_raw(&unhex(s.strip_prefix(PUB_PREFIX).ok_or("not an HC640 public key")?)?)
    }

    /// Full identity public key as raw bytes: x25519 || mlkem_ek || ed25519 || mldsa.
    pub fn to_raw(&self) -> Vec<u8> {
        let v = self.verify.as_ref().expect("identity keys have signing keys");
        [self.x.as_slice(), &self.ek, &v.ed, &v.dsa].concat()
    }

    pub fn from_raw(b: &[u8]) -> Result<Self, String> {
        if b.len() != X_LEN + EK_LEN + ED_PUB_LEN + DSA_PUB_LEN {
            return Err("public key has wrong length".into());
        }
        let mut pk = Self::enc_from_raw(&b[..X_LEN + EK_LEN])?;
        let o = X_LEN + EK_LEN;
        let v = VerifyKeys { ed: b[o..o + ED_PUB_LEN].try_into().unwrap(), dsa: b[o + ED_PUB_LEN..].to_vec() };
        ed25519_dalek::VerifyingKey::from_bytes(&v.ed).map_err(|_| "invalid Ed25519 public key")?;
        pk.verify = Some(v);
        Ok(pk)
    }

    /// Encryption-only public key (used for epoch keys): x25519 || mlkem_ek, validated.
    pub fn enc_from_raw(b: &[u8]) -> Result<Self, String> {
        if b.len() != X_LEN + EK_LEN {
            return Err("encryption key has wrong length".into());
        }
        let x: [u8; X_LEN] = b[..X_LEN].try_into().unwrap();
        // Reject low-order X25519 points (all-zero shared secret for every scalar). Found by the
        // Wycheproof X25519 vectors: such keys used to load and only failed at encryption time.
        if x25519([0x5Au8; 32], x) == [0u8; 32] {
            return Err("invalid X25519 public key (low-order point)".into());
        }
        let ek = b[X_LEN..].to_vec();
        EncapsulationKey::<MlKem1024>::new_from_slice(&ek).map_err(|_| "invalid ML-KEM public key")?;
        Ok(PublicKey { x, ek, verify: None })
    }

    pub fn enc_raw(&self) -> Vec<u8> {
        [self.x.as_slice(), &self.ek].concat()
    }
}

fn combine(ss_m: &[u8], ss_x: &[u8; 32], ct_m: &[u8], eph_pub: &[u8; 32], recip_pub: &[u8; 32]) -> [u8; 32] {
    debug_assert_eq!(ct_m.len(), HEADER_LEN - X_LEN);
    let mut m = Hmac::<Sha256>::new_from_slice(b"HC640 v4 hybrid").unwrap();
    for part in [ss_m, ss_x, ct_m, eph_pub, recip_pub] {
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
    Ok((header, combine(&ss_m, &ss_x, &ct, &eph_pub, &pk.x)))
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
    let ct_m = &header[X_LEN..];
    let ss_m = dk.decapsulate_slice(ct_m).map_err(|_| "bad ML-KEM ciphertext length")?;
    let recip_pub = x25519(sk.x, X25519_BASEPOINT_BYTES);
    Ok(combine(&ss_m, &ss_x, ct_m, &eph_pub, &recip_pub))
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
    fn protected_key_file() {
        let fast = crate::format::KdfParams { m_cost_kib: MIN_KEYFILE_M_KIB, t_cost: MIN_KEYFILE_T, lanes: 1 };
        let sk = SecretKey::generate();
        let text = sk.to_protected_text(b"a long passphrase", fast).unwrap();
        assert!(is_protected(&text) && text.is_ascii());
        assert!(!text.contains(&hex(&sk.x)), "secret must not appear in the file");
        let back = SecretKey::from_protected_text(&text, b"a long passphrase").unwrap();
        assert_eq!(back.secret_bytes(), sk.secret_bytes());
        assert!(SecretKey::from_protected_text(&text, b"wrong passphrase").unwrap_err().contains("wrong passphrase"));
        assert!(SecretKey::from_text(&text).unwrap_err().contains("passphrase-protected"));
        // Two protections of the same key differ (fresh salt and nonce).
        assert_ne!(text, sk.to_protected_text(b"a long passphrase", fast).unwrap());
    }

    #[test]
    fn protected_key_file_tamper_and_downgrade() {
        use base64::Engine;
        let e = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let fast = crate::format::KdfParams { m_cost_kib: MIN_KEYFILE_M_KIB, t_cost: MIN_KEYFILE_T, lanes: 1 };
        let text = SecretKey::generate().to_protected_text(b"pw-pw-pw-pw", fast).unwrap();
        let raw = e.decode(text.trim().strip_prefix(SEC_PREFIX_PROTECTED).unwrap()).unwrap();
        let rewrap = |r: &[u8]| format!("{SEC_PREFIX_PROTECTED}{}", e.encode(r));
        // flip a byte anywhere: salt, nonce, ciphertext, tag
        for i in [9, 30, 60, raw.len() - 1] {
            let mut bad = raw.clone();
            bad[i] ^= 1;
            assert!(SecretKey::from_protected_text(&rewrap(&bad), b"pw-pw-pw-pw").is_err(), "byte {i}");
        }
        // downgrade the Argon2id cost to something cheap: refused before any work
        let mut weak = raw.clone();
        weak[0..4].copy_from_slice(&8u32.to_be_bytes());
        assert!(SecretKey::from_protected_text(&rewrap(&weak), b"pw-pw-pw-pw").unwrap_err().contains("weak"));
        // raise t_cost by one (still in range): AAD mismatch -> rejected
        let mut t = raw.clone();
        t[4..8].copy_from_slice(&(MIN_KEYFILE_T + 1).to_be_bytes());
        assert!(SecretKey::from_protected_text(&rewrap(&t), b"pw-pw-pw-pw").is_err());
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

    /// Regression for the v1 flaw: swapping ONLY the encryption half of a public key
    /// (keeping the signing keys) must change the fingerprint.
    #[test]
    fn fingerprint_covers_encryption_keys() {
        let a = SecretKey::generate().public();
        let b = SecretKey::generate().public();
        let swapped_x = PublicKey { x: b.x, ek: a.ek.clone(), verify: Some(VerifyKeys { ed: a.verify.as_ref().unwrap().ed, dsa: a.verify.as_ref().unwrap().dsa.clone() }) };
        let swapped_ek = PublicKey { x: a.x, ek: b.ek.clone(), verify: Some(VerifyKeys { ed: a.verify.as_ref().unwrap().ed, dsa: a.verify.as_ref().unwrap().dsa.clone() }) };
        assert_ne!(a.fingerprint(), swapped_x.fingerprint());
        assert_ne!(a.fingerprint(), swapped_ek.fingerprint());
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

    #[test]
    fn combiner_binds_mlkem_ciphertext() {
        // Same shared secrets, different ML-KEM ciphertext: the key must change. This is what
        // removes the reliance on ML-KEM's C2PRI property (v3 combiner omitted the ciphertext).
        let (ss_m, ss_x, eph, x) = ([1u8; 32], [2u8; 32], [3u8; 32], [4u8; 32]);
        let ct = vec![5u8; HEADER_LEN - X_LEN];
        let mut ct2 = ct.clone();
        ct2[HEADER_LEN - X_LEN - 1] ^= 1;
        assert_ne!(combine(&ss_m, &ss_x, &ct, &eph, &x), combine(&ss_m, &ss_x, &ct2, &eph, &x));
    }

    #[test]
    fn combiner_known_answer() {
        // Pins the v4 combiner so any change to its inputs or order is caught.
        let ct: Vec<u8> = (0..(HEADER_LEN - X_LEN)).map(|i| i as u8).collect();
        let k = combine(&[0x11; 32], &[0x22; 32], &ct, &[0x33; 32], &[0x44; 32]);
        let mut m = Hmac::<Sha256>::new_from_slice(b"HC640 v4 hybrid").unwrap();
        let mut msg = vec![0x11u8; 32];
        msg.extend([0x22u8; 32]);
        msg.extend(&ct);
        msg.extend([0x33u8; 32]);
        msg.extend([0x44u8; 32]);
        m.update(&msg);
        assert_eq!(k, <[u8; 32]>::from(m.finalize().into_bytes()));
    }
}
