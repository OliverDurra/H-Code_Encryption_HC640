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
//! Agile keys (crypto agility): the key names any set of 2+ KEMs from `kem.rs`, at least one
//! post-quantum, and a sender must use exactly that set. The header carries the set and every
//! component's ciphertext, and
//!
//!   master = HMAC-SHA256("HC640 agile hybrid v1", n || ids || ss_1 .. ss_n || ct_1 .. ct_n || R)
//!   R      = SHA-256("HC640 agile recipient v1" || pk_1 || .. || pk_n)
//!
//! the generic combiner over n KEMs: secret while ANY component is. Swapping math out is a new key
//! with a different set; the IDs are in the fingerprint, so nobody can strip a component unnoticed.
//! Agile wire header: n (1) || ids (n) || ct_1 || .. || ct_n   (lengths fixed by each ID)
//!
//! Signatures: hybrid ML-DSA-65 (NIST FIPS 204) + Ed25519. Both must verify.
//! Signature block: signer fingerprint (32) || ed25519 sig (64) || ml-dsa-65 sig (3309)
//! Fingerprint = SHA-256("HC640 fingerprint v2" || x25519_pub || mlkem_ek || ed25519_pub || mldsa_pub)
//! It covers the WHOLE public key: encryption and signing halves. (v1 covered only the signing
//! keys, so the encryption half of a .pub could be swapped without changing the fingerprint.)

use ed25519_dalek::Signer as _;
use crate::kem::{self, KemId};
use frodo_kem_rs::{Algorithm as Frodo, Ciphertext as FrodoCt, DecryptionKey as FrodoDk, EncryptionKey as FrodoEk};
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

/// FrodoKEM-1344 with SHAKE128 matrix generation (no AES dependency, same speed everywhere).
const FRODO: Frodo = Frodo::FrodoKem1344Shake;
/// Seed from which the FrodoKEM key pair is regenerated (s || seedSE || z), stored instead of the
/// 43 KB expanded secret key.
pub const FRODO_SEED_LEN: usize = 112;
pub const FRODO_PK_LEN: usize = 21520;
pub const FRODO_CT_LEN: usize = 21696;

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
/// Agile keys: the same fields followed by n || ids || each extra component's public key / seed.
const PUB_PREFIX_AGILE: &str = "HC640-PUBLIC-K1:";
const SEC_PREFIX_AGILE: &str = "HC640-SECRET-K1:";
/// Passphrase-protected secret key file:
///   "HC640-SECRET-5:" base64url( m_cost (u32 BE) || t_cost (u32 BE) || lanes (1) || salt (16)
///                                || nonce (24) || suite (1) || cascade-sealed secret (160 + 32) )
///   wrap_key = Argon2id(passphrase, salt, m, t, lanes); AAD = prefix || every byte before the sealed part.
const SEC_PREFIX_PROTECTED: &str = "HC640-SECRET-5:"; // v5: sealed with HC640 cipher v3
const SEC_PREFIX_PROTECTED_V4: &str = "HC640-SECRET-4:";
const SECRET_LEN: usize = X_LEN + SEED_LEN + 64;
/// Bound on the agile tail of a secret key (n, ids, extra seeds).
const MAX_AGILE_SECRET_TAIL: usize = 1 + kem::MAX_COMPONENTS + kem::MAX_COMPONENTS * 256;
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
    /// Agile keys only: the KEM set, and the public keys of components beyond the base
    /// X25519 + ML-KEM (in ID order, concatenated).
    agile: Option<Agile>,
}

/// An agile key's KEM set and the concatenated extra parts (public keys, or seeds in a secret key).
#[derive(Clone)]
struct Agile {
    ids: Vec<KemId>,
    extra: Vec<u8>,
}

impl Agile {
    /// n || ids || extra
    fn tail(&self) -> Vec<u8> {
        let mut t = vec![self.ids.len() as u8];
        t.extend(self.ids.iter().map(|&k| k as u8));
        t.extend_from_slice(&self.extra);
        t
    }

    fn parse(b: &[u8], seeds: bool) -> Result<Self, String> {
        let n = *b.first().ok_or("agile key too short")? as usize;
        let ids = b.get(1..1 + n).ok_or("agile key too short")?.iter().map(|&x| KemId::from_byte(x)).collect::<Result<Vec<_>, _>>()?;
        kem::check_set(&ids)?;
        let extra = b[1 + n..].to_vec();
        let want: usize = ids.iter().map(|&k| if k.extra_seed_len() == 0 { 0 } else if seeds { k.extra_seed_len() } else { k.pk_len() }).sum();
        if extra.len() != want {
            return Err("agile key has wrong length".into());
        }
        Ok(Agile { ids, extra })
    }

    /// The extra part for `id`, if this key has one.
    fn part(&self, id: KemId, seeds: bool) -> Option<&[u8]> {
        let mut o = 0;
        for &k in &self.ids {
            let len = if k.extra_seed_len() == 0 { 0 } else if seeds { k.extra_seed_len() } else { k.pk_len() };
            if k == id {
                return (len > 0).then(|| &self.extra[o..o + len]);
            }
            o += len;
        }
        None
    }
}

pub struct SecretKey {
    x: [u8; X_LEN],
    seed: [u8; SEED_LEN],
    /// (ed25519 seed, ml-dsa seed)
    sign: Option<([u8; 32], [u8; 32])>,
    /// Agile keys only: the KEM set and the extra components' seeds.
    agile: Option<Agile>,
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
        if let Some(a) = &mut self.agile {
            a.extra.zeroize();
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
    if b.len() < PROTECTED_HEAD + SECRET_LEN + 32 || b.len() > PROTECTED_HEAD + SECRET_LEN + MAX_AGILE_SECRET_TAIL + 32 {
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

/// `agile_tail` = n || ids || extra public keys, for agile keys.
fn fingerprint(x: &[u8], ek: &[u8], ed: &[u8], dsa: &[u8], agile_tail: Option<&[u8]>) -> [u8; FP_LEN] {
    let mut h = Sha256::new();
    match agile_tail {
        None => h.update(b"HC640 fingerprint v2"),
        Some(_) => h.update(b"HC640 fingerprint agile v1"),
    }
    for part in [x, ek, ed, dsa] {
        h.update(part);
    }
    if let Some(t) = agile_tail {
        h.update(t);
    }
    h.finalize().into()
}

fn frodo_keypair(seed: &[u8; FRODO_SEED_LEN]) -> (FrodoEk, FrodoDk) {
    FRODO.generate_keypair_from_seed(seed).expect("FRODO_SEED_LEN matches the algorithm")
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
        SecretKey { x: random(), seed: random(), sign: Some((random(), random())), agile: None }
    }

    /// A new agile identity that senders must reach with exactly the KEMs in `ids`.
    pub fn generate_agile(ids: &[KemId]) -> Result<Self, String> {
        kem::check_set(ids)?;
        let mut extra = Vec::new();
        for &k in ids {
            let mut s = vec![0u8; k.extra_seed_len()];
            getrandom::getrandom(&mut s).map_err(|e| e.to_string())?;
            extra.extend_from_slice(&s);
            s.zeroize();
        }
        Ok(SecretKey { agile: Some(Agile { ids: ids.to_vec(), extra }), ..Self::generate() })
    }

    /// The archive preset: X25519 + ML-KEM-1024 + FrodoKEM-1344.
    pub fn generate_archive() -> Self {
        Self::generate_agile(&[KemId::X25519, KemId::MlKem1024, KemId::Frodo1344]).expect("valid preset")
    }

    /// The KEM set senders must use, for agile keys.
    pub fn kems(&self) -> Option<&[KemId]> {
        self.agile.as_ref().map(|a| a.ids.as_slice())
    }

    fn frodo_seed(&self) -> Option<[u8; FRODO_SEED_LEN]> {
        self.agile.as_ref()?.part(KemId::Frodo1344, true).map(|s| s.try_into().unwrap())
    }

    pub fn public(&self) -> PublicKey {
        let (_, ek) = MlKem1024::from_seed(&self.seed.into());
        let verify = self.sign.map(|(ed, dsa)| VerifyKeys {
            ed: ed25519_dalek::SigningKey::from_bytes(&ed).verifying_key().to_bytes(),
            dsa: ml_dsa::SigningKey::<MlDsa65>::from_seed(&dsa.into()).verifying_key().encode().to_vec(),
        });
        let agile = self.agile.as_ref().map(|a| Agile {
            ids: a.ids.clone(),
            extra: a.ids.iter().flat_map(|&k| self.extra_public(k)).collect(),
        });
        PublicKey { x: x25519(self.x, X25519_BASEPOINT_BYTES), ek: ek.to_bytes().to_vec(), verify, agile }
    }

    /// The public key of a component beyond the base X25519 + ML-KEM (empty for those two).
    fn extra_public(&self, k: KemId) -> Vec<u8> {
        match k {
            KemId::X25519 | KemId::MlKem1024 => Vec::new(),
            KemId::Frodo1344 => frodo_keypair(&self.frodo_seed().expect("agile key holds its seeds")).0.value().to_vec(),
        }
    }

    /// A new encryption-only key pair (no signing keys): used for short-lived epoch keys.
    pub fn generate_encryption_only() -> Self {
        SecretKey { x: random(), seed: random(), sign: None, agile: None }
    }

    /// The encryption half of the secret: x25519 scalar || ML-KEM seed (96 bytes).
    pub fn enc_secret_raw(&self) -> Vec<u8> {
        [self.x.as_slice(), &self.seed].concat()
    }

    pub fn from_enc_secret_raw(b: &[u8]) -> Result<Self, String> {
        if b.len() != X_LEN + SEED_LEN {
            return Err("encryption secret has wrong length".into());
        }
        Ok(SecretKey { x: b[..X_LEN].try_into().unwrap(), seed: b[X_LEN..].try_into().unwrap(), sign: None, agile: None })
    }

    /// The encryption-only public half (x25519 || ML-KEM), without signing keys.
    pub fn enc_public(&self) -> PublicKey {
        let (_, ek) = MlKem1024::from_seed(&self.seed.into());
        PublicKey { x: x25519(self.x, X25519_BASEPOINT_BYTES), ek: ek.to_bytes().to_vec(), verify: None, agile: None }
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
        let tail = self.agile.as_ref().map_or(Vec::new(), |a| a.tail());
        [self.x.as_slice(), &self.seed, &ed, &dsa, &tail].concat()
    }

    /// SECRET_LEN bytes, or SECRET_LEN + an agile tail (n || ids || extra seeds).
    fn from_secret_bytes(b: &[u8]) -> Result<Self, String> {
        if b.len() < SECRET_LEN {
            return Err("secret key has wrong length".into());
        }
        Ok(SecretKey {
            x: b[..X_LEN].try_into().unwrap(),
            seed: b[X_LEN..96].try_into().unwrap(),
            sign: Some((b[96..128].try_into().unwrap(), b[128..160].try_into().unwrap())),
            agile: if b.len() > SECRET_LEN { Some(Agile::parse(&b[SECRET_LEN..], true)?) } else { None },
        })
    }

    /// Unprotected form (plain hex). Prefer `to_protected_text`.
    pub fn to_text(&self) -> String {
        let mut b = self.secret_bytes();
        let prefix = if self.agile.is_some() { SEC_PREFIX_AGILE } else { SEC_PREFIX };
        let t = format!("{prefix}{}\n", hex(&b));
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
        sk
    }

    pub fn from_text(s: &str) -> Result<Self, String> {
        let s = s.trim();
        if OLD_PREFIXES.iter().any(|p| s.starts_with(p)) {
            return Err(OLD_KEY.into());
        }
        if s.starts_with(SEC_PREFIX_PROTECTED) {
            return Err("this key file is passphrase-protected".into());
        }
        let (body, agile) = match s.strip_prefix(SEC_PREFIX_AGILE) {
            Some(body) => (body, true),
            None => (s.strip_prefix(SEC_PREFIX).ok_or("not an HC640 secret key")?, false),
        };
        let mut b = unhex(body)?;
        let sk = Self::from_secret_bytes(&b);
        b.zeroize();
        let sk = sk?;
        if sk.agile.is_some() != agile {
            return Err("secret key has wrong length".into());
        }
        Ok(sk)
    }
}

impl PublicKey {
    /// Fingerprint of the signing keys (None for old v1 keys that can't sign).
    pub fn fingerprint(&self) -> Option<[u8; FP_LEN]> {
        let tail = self.agile.as_ref().map(|a| a.tail());
        self.verify.as_ref().map(|v| fingerprint(&self.x, &self.ek, &v.ed, &v.dsa, tail.as_deref()))
    }

    /// The KEM set senders must use, for agile keys (None: the classic X25519 + ML-KEM key).
    pub fn kems(&self) -> Option<&[KemId]> {
        self.agile.as_ref().map(|a| a.ids.as_slice())
    }

    pub fn is_agile(&self) -> bool {
        self.agile.is_some()
    }

    /// A component's public key.
    fn component(&self, k: KemId) -> &[u8] {
        match k {
            KemId::X25519 => &self.x,
            KemId::MlKem1024 => &self.ek,
            _ => self.agile.as_ref().and_then(|a| a.part(k, false)).expect("agile key holds its components"),
        }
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
        let prefix = if self.is_agile() { PUB_PREFIX_AGILE } else { PUB_PREFIX };
        format!("{prefix}{}\n", hex(&self.to_raw()))
    }

    pub fn from_text(s: &str) -> Result<Self, String> {
        let s = s.trim();
        if OLD_PREFIXES.iter().any(|p| s.starts_with(p)) {
            return Err(OLD_KEY.into());
        }
        if let Some(body) = s.strip_prefix(PUB_PREFIX_AGILE) {
            let pk = Self::from_raw(&unhex(body)?)?;
            return if pk.is_agile() { Ok(pk) } else { Err("agile public key has wrong length".into()) };
        }
        let pk = Self::from_raw(&unhex(s.strip_prefix(PUB_PREFIX).ok_or("not an HC640 public key")?)?)?;
        if pk.is_agile() {
            return Err("public key has wrong length".into());
        }
        Ok(pk)
    }

    /// Full identity public key as raw bytes: x25519 || mlkem_ek || ed25519 || mldsa
    /// [|| n || ids || extra public keys, for agile keys].
    pub fn to_raw(&self) -> Vec<u8> {
        let v = self.verify.as_ref().expect("identity keys have signing keys");
        let tail = self.agile.as_ref().map_or(Vec::new(), |a| a.tail());
        [self.x.as_slice(), &self.ek, &v.ed, &v.dsa, &tail].concat()
    }

    pub fn from_raw(b: &[u8]) -> Result<Self, String> {
        const BASE: usize = X_LEN + EK_LEN + ED_PUB_LEN + DSA_PUB_LEN;
        if b.len() < BASE {
            return Err("public key has wrong length".into());
        }
        let mut pk = Self::enc_from_raw(&b[..X_LEN + EK_LEN])?;
        let o = X_LEN + EK_LEN;
        if b.len() > BASE {
            let a = Agile::parse(&b[BASE..], false)?;
            if let Some(f) = a.part(KemId::Frodo1344, false) {
                FrodoEk::from_bytes(FRODO, f).map_err(|_| "invalid FrodoKEM public key")?;
            }
            pk.agile = Some(a);
        }
        let b = &b[..BASE];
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
        Ok(PublicKey { x, ek, verify: None, agile: None })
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

/// The generic n-KEM combiner (see module docs). `ids`, `ss` and `ct` are in ID order.
fn combine_agile(ids: &[KemId], ss: &[Vec<u8>], ct: &[Vec<u8>], recipient: &[u8; 32]) -> [u8; 32] {
    let mut m = Hmac::<Sha256>::new_from_slice(b"HC640 agile hybrid v1").unwrap();
    m.update(&[ids.len() as u8]);
    m.update(&ids.iter().map(|&k| k as u8).collect::<Vec<_>>());
    for s in ss {
        m.update(s);
    }
    for c in ct {
        m.update(c);
    }
    m.update(recipient);
    m.finalize().into_bytes().into()
}

/// R = SHA-256("HC640 agile recipient v1" || pk_1 || .. || pk_n)
fn agile_recipient<'a>(parts: impl IntoIterator<Item = &'a [u8]>) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"HC640 agile recipient v1");
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// Encapsulates to an agile key with exactly its KEM set. Returns (wire header, master key).
pub fn encapsulate_agile(pk: &PublicKey) -> Result<(Vec<u8>, [u8; 32]), String> {
    let ids = pk.kems().ok_or("not an agile key")?.to_vec();
    let (mut ss, mut ct) = (Vec::new(), Vec::new());
    for &k in &ids {
        let (c, s) = match k {
            KemId::X25519 => {
                let mut eph: [u8; 32] = random();
                let s = x25519(eph, pk.x);
                let c = x25519(eph, X25519_BASEPOINT_BYTES);
                eph.zeroize();
                if s == [0u8; 32] {
                    return Err("recipient X25519 key is invalid (low-order point)".into());
                }
                (c.to_vec(), s.to_vec())
            }
            KemId::MlKem1024 => {
                let ek = EncapsulationKey::<MlKem1024>::new_from_slice(&pk.ek).map_err(|_| "invalid ML-KEM public key")?;
                let (c, s) = ek.encapsulate();
                (c.to_vec(), s.to_vec())
            }
            KemId::Frodo1344 => {
                let fek = FrodoEk::from_bytes(FRODO, pk.component(k)).map_err(|_| "invalid FrodoKEM public key")?;
                let p = FRODO.params();
                let mut mu = vec![0u8; p.message_length];
                let mut salt = vec![0u8; p.salt_length];
                getrandom::getrandom(&mut mu).map_err(|e| e.to_string())?;
                getrandom::getrandom(&mut salt).map_err(|e| e.to_string())?;
                let (c, s) = FRODO.encapsulate(&fek, &mu, &salt).map_err(|_| "FrodoKEM encapsulation failed")?;
                mu.zeroize();
                (c.value().to_vec(), s.value().to_vec())
            }
        };
        debug_assert_eq!(c.len(), k.ct_len());
        ct.push(c);
        ss.push(s);
    }
    let master = combine_agile(&ids, &ss, &ct, &agile_recipient(ids.iter().map(|&k| pk.component(k))));
    ss.iter_mut().for_each(|s| s.zeroize());
    let mut header = vec![ids.len() as u8];
    header.extend(ids.iter().map(|&k| k as u8));
    ct.iter().for_each(|c| header.extend_from_slice(c));
    Ok((header, master))
}

/// Length of an agile header from its first bytes: Ok(Ok(total)), or Ok(Err(n)) when at least
/// n bytes are needed to tell. Unknown or reserved IDs and bad sets are errors.
pub fn agile_header_len(have: &[u8]) -> Result<Result<usize, usize>, String> {
    let Some(&n) = have.first() else { return Ok(Err(1)) };
    let n = n as usize;
    if !(2..=kem::MAX_COMPONENTS).contains(&n) {
        return Err("corrupt key-exchange header".into());
    }
    let Some(raw) = have.get(1..1 + n) else { return Ok(Err(1 + n)) };
    let ids = raw.iter().map(|&b| KemId::from_byte(b)).collect::<Result<Vec<_>, _>>()?;
    kem::check_set(&ids)?;
    Ok(Ok(1 + n + ids.iter().map(|k| k.ct_len()).sum::<usize>()))
}

/// Decapsulates an agile header. The message's KEM set must equal this key's. As with ML-KEM, a
/// tampered ML-KEM or FrodoKEM ciphertext yields a pseudorandom secret (implicit rejection) and
/// the message then fails authentication.
pub fn decapsulate_agile(sk: &SecretKey, header: &[u8]) -> Result<[u8; 32], String> {
    let mine = sk.kems().ok_or("this message was sent to an agile key; this key is a classic X25519 + ML-KEM key")?.to_vec();
    if agile_header_len(header)? != Ok(header.len()) {
        return Err("message too short".into());
    }
    let ids: Vec<KemId> = header[1..1 + header[0] as usize].iter().map(|&b| KemId::from_byte(b).unwrap()).collect();
    if ids != mine {
        return Err(format!("message uses {}, but this key is {}", kem::set_name(&ids), kem::set_name(&mine)));
    }
    let (mut ss, mut ct, mut pks) = (Vec::new(), Vec::new(), Vec::new());
    let mut o = 1 + ids.len();
    for &k in &ids {
        let c = &header[o..o + k.ct_len()];
        o += k.ct_len();
        let (s, p) = match k {
            KemId::X25519 => {
                let s = x25519(sk.x, c.try_into().unwrap());
                if s == [0u8; 32] {
                    return Err("invalid ephemeral key in message".into());
                }
                (s.to_vec(), x25519(sk.x, X25519_BASEPOINT_BYTES).to_vec())
            }
            KemId::MlKem1024 => {
                let (dk, ek) = MlKem1024::from_seed(&sk.seed.into());
                (dk.decapsulate_slice(c).map_err(|_| "bad ML-KEM ciphertext length")?.to_vec(), ek.to_bytes().to_vec())
            }
            KemId::Frodo1344 => {
                let (fek, fdk) = frodo_keypair(&sk.frodo_seed().ok_or("agile key is missing its FrodoKEM seed")?);
                let fct = FrodoCt::from_bytes(FRODO, c).map_err(|_| "bad FrodoKEM ciphertext length")?;
                let s = FRODO.decapsulate_shared_secret(&fdk, &fct).map_err(|_| "FrodoKEM decapsulation failed")?;
                (s.value().to_vec(), fek.value().to_vec())
            }
        };
        ss.push(s);
        ct.push(c.to_vec());
        pks.push(p);
    }
    let master = combine_agile(&ids, &ss, &ct, &agile_recipient(pks.iter().map(Vec::as_slice)));
    ss.iter_mut().for_each(|s| s.zeroize());
    Ok(master)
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
    fn frodo_sizes_match_the_algorithm() {
        let p = FRODO.params();
        assert_eq!(p.key_seed_length, FRODO_SEED_LEN);
        assert_eq!(p.encryption_key_length, FRODO_PK_LEN);
        assert_eq!(p.ciphertext_length, FRODO_CT_LEN);
        assert_eq!(p.claimed_nist_level, 5);
    }

    fn agile_sets() -> Vec<Vec<KemId>> {
        use KemId::*;
        vec![
            vec![X25519, MlKem1024],             // same math as a classic key, agile format
            vec![X25519, MlKem1024, Frodo1344], // the archive preset
            vec![X25519, Frodo1344],             // ML-KEM swapped out
            vec![MlKem1024, Frodo1344],          // classical swapped out
        ]
    }

    #[test]
    fn agile_roundtrip_every_set_text_and_protected() {
        let kdf = crate::format::KdfParams { m_cost_kib: MIN_KEYFILE_M_KIB, t_cost: MIN_KEYFILE_T, lanes: 1 };
        for ids in agile_sets() {
            let sk = SecretKey::generate_agile(&ids).unwrap();
            let pk = PublicKey::from_text(&sk.public().to_text()).unwrap();
            assert!(sk.public().to_text().starts_with(PUB_PREFIX_AGILE));
            assert_eq!(pk.kems().unwrap(), ids.as_slice());
            let (hdr, master) = encapsulate_agile(&pk).unwrap();
            assert_eq!(hdr.len(), 1 + ids.len() + ids.iter().map(|k| k.ct_len()).sum::<usize>());
            assert_eq!(agile_header_len(&hdr).unwrap(), Ok(hdr.len()));
            assert_eq!(decapsulate_agile(&sk, &hdr).unwrap(), master);
            // Secret key survives both file forms.
            let plain = SecretKey::from_text(&sk.to_text()).unwrap();
            assert_eq!(decapsulate_agile(&plain, &hdr).unwrap(), master);
            let prot = SecretKey::from_protected_text(&sk.to_protected_text(b"pw", kdf).unwrap(), b"pw").unwrap();
            assert_eq!(decapsulate_agile(&prot, &hdr).unwrap(), master);
            // Signing is unchanged.
            pk.verify(b"psalm 23", &sk.sign(b"psalm 23").unwrap()).unwrap();
        }
    }

    #[test]
    fn agile_fingerprint_covers_the_set_and_components() {
        let sk = SecretKey::generate_archive();
        let raw = sk.public().to_raw();
        let fp = PublicKey::from_raw(&raw).unwrap().fingerprint().unwrap();
        let n = raw.len();
        // Another key's FrodoKEM half: still loads, different fingerprint.
        let other = SecretKey::generate_archive().public().to_raw();
        let mut swapped = raw.clone();
        swapped[n - FRODO_PK_LEN..].copy_from_slice(&other[n - FRODO_PK_LEN..]);
        assert_ne!(PublicKey::from_raw(&swapped).unwrap().fingerprint().unwrap(), fp);
        // Stripping the agile tail (a downgrade to the classic key) changes the fingerprint.
        let base = n - FRODO_PK_LEN - 4;
        let stripped = PublicKey::from_raw(&raw[..base]).unwrap();
        assert!(!stripped.is_agile());
        assert_ne!(stripped.fingerprint().unwrap(), fp);
        // Dropping FrodoKEM from the set (n=2, ids 1,2, no extra) also changes it.
        let mut fewer = raw[..base].to_vec();
        fewer.extend_from_slice(&[2, 1, 2]);
        assert_ne!(PublicKey::from_raw(&fewer).unwrap().fingerprint().unwrap(), fp);
    }

    #[test]
    fn agile_keys_reject_bad_sets_and_lengths() {
        let raw = SecretKey::generate_agile(&[KemId::X25519, KemId::MlKem1024]).unwrap().public().to_raw();
        let base = raw.len() - 3;
        for tail in [&[1u8, 2][..], &[2, 2, 1], &[2, 1, 1], &[1, 1], &[2, 1, 4], &[2, 1, 9], &[2, 1, 3], &[9]] {
            let mut b = raw[..base].to_vec();
            b.extend_from_slice(tail);
            assert!(PublicKey::from_raw(&b).is_err(), "tail {tail:?} accepted");
        }
        // Classic and agile prefixes can't be swapped.
        let sk = SecretKey::generate_archive();
        assert!(PublicKey::from_text(&sk.public().to_text().replace(PUB_PREFIX_AGILE, PUB_PREFIX)).is_err());
        assert!(PublicKey::from_text(&SecretKey::generate().public().to_text().replace(PUB_PREFIX, PUB_PREFIX_AGILE)).is_err());
        assert!(SecretKey::from_text(&sk.to_text().replace(SEC_PREFIX_AGILE, SEC_PREFIX)).is_err());
        assert!(SecretKey::generate_agile(&[KemId::X25519]).is_err());
    }

    #[test]
    fn agile_every_byte_of_every_component_is_bound() {
        let sk = SecretKey::generate_archive();
        let (hdr, master) = encapsulate_agile(&sk.public()).unwrap();
        // A flipped bit in each ciphertext (X25519, ML-KEM, FrodoKEM start and end).
        for at in [4, 4 + 31, 4 + X_LEN + 7, 4 + X_LEN + CT_LEN + 3, hdr.len() - 1] {
            let mut h = hdr.clone();
            h[at] ^= 1;
            assert_ne!(decapsulate_agile(&sk, &h).ok(), Some(master), "flip at {at} not detected");
        }
        // Relabelling the set or truncating is refused before any decapsulation.
        let mut h = hdr.clone();
        h[3] = 2;
        assert!(decapsulate_agile(&sk, &h).is_err());
        assert!(decapsulate_agile(&sk, &hdr[..hdr.len() - 1]).is_err());
        // A different key, or a classic one, can't open it.
        assert!(decapsulate_agile(&SecretKey::generate(), &hdr).is_err());
        assert_ne!(decapsulate_agile(&SecretKey::generate_archive(), &hdr).ok(), Some(master));
        // A message for another set names both sets.
        let other = SecretKey::generate_agile(&[KemId::X25519, KemId::Frodo1344]).unwrap();
        let (h2, _) = encapsulate_agile(&other.public()).unwrap();
        assert!(decapsulate_agile(&sk, &h2).unwrap_err().contains("x25519 + frodo1344"));
    }

    /// Pins the n-KEM combiner; expected values computed independently with Python's hmac/hashlib.
    #[test]
    fn agile_combiner_known_answer() {
        use KemId::*;
        let ids = [X25519, MlKem1024, Frodo1344];
        let ss = vec![vec![0x11; 32], vec![0x22; 32], vec![0x33; 32]];
        let ct = vec![vec![0xA1; 32], vec![0xA2; CT_LEN], vec![0xA3; FRODO_CT_LEN]];
        let (p1, p2, p3) = (vec![0xB1; 32], vec![0xB2; EK_LEN], vec![0xB3; FRODO_PK_LEN]);
        let r = agile_recipient([p1.as_slice(), &p2, &p3]);
        assert_eq!(hex(&r), "f2cd758a8d3ef88b00eade3d5d072cf8df56ff4b46e564482afdf117e6c76557");
        assert_eq!(hex(&combine_agile(&ids, &ss, &ct, &r)), "e36326b098cfec40967d5cd8097358a455da862f43f42d588e1045713a5f3b4e");
    }

    #[test]
    fn agile_header_len_asks_for_bytes_in_order() {
        let sk = SecretKey::generate_agile(&[KemId::X25519, KemId::Frodo1344]).unwrap();
        let (hdr, _) = encapsulate_agile(&sk.public()).unwrap();
        assert_eq!(agile_header_len(&[]).unwrap(), Err(1));
        assert_eq!(agile_header_len(&hdr[..1]).unwrap(), Err(3));
        assert_eq!(agile_header_len(&hdr[..3]).unwrap(), Ok(hdr.len()));
        assert!(agile_header_len(&[1]).is_err() && agile_header_len(&[9]).is_err());
        assert!(agile_header_len(&[2, 1, 4]).unwrap_err().contains("FIPS 207"));
    }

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
        let swapped_x = PublicKey { x: b.x, ek: a.ek.clone(), verify: Some(VerifyKeys { ed: a.verify.as_ref().unwrap().ed, dsa: a.verify.as_ref().unwrap().dsa.clone() }), agile: None };
        let swapped_ek = PublicKey { x: a.x, ek: b.ek.clone(), verify: Some(VerifyKeys { ed: a.verify.as_ref().unwrap().ed, dsa: a.verify.as_ref().unwrap().dsa.clone() }), agile: None };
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
