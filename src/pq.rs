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
//! Agile keys made since K2 name their own signature set instead (see `sig.rs`): any 2+ of
//! Ed25519, ML-DSA-65, ML-DSA-87, SLH-DSA-SHAKE-256s, at least one post-quantum, ALL must verify.
//! Agile block: fingerprint (32) || m || ids (m) || sig_1 || .. || sig_m
//! Fingerprint = SHA-256("HC640 fingerprint v2" || x25519_pub || mlkem_ek || ed25519_pub || mldsa_pub)
//! It covers the WHOLE public key: encryption and signing halves. (v1 covered only the signing
//! keys, so the encryption half of a .pub could be swapped without changing the fingerprint.)

use ed25519_dalek::Signer as _;
use crate::kem::{self, KemId};
use crate::sig::{self, SigId};
use frodo_kem_rs::{Algorithm as Frodo, Ciphertext as FrodoCt, DecryptionKey as FrodoDk, EncryptionKey as FrodoEk};
use hmac::{Hmac, Mac};
use ml_dsa::{Keypair as _, MlDsa65, MlDsa87};
use slh_dsa::Shake256s;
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
/// K2: agile keys that also name their signature set.
const PUB_PREFIX_K2: &str = "HC640-PUBLIC-K2:";
const SEC_PREFIX_K2: &str = "HC640-SECRET-K2:";
/// First byte of a K2 tail. A K1 tail starts with its KEM count (2..=8), so the two can't collide.
const K2_MARK: u8 = 0xA2;
/// Signature set of new agile keys unless chosen: the same pair classic keys sign with.
pub const DEFAULT_SIGS: [SigId; 2] = [SigId::Ed25519, SigId::MlDsa65];
pub const ARCHIVE_SIGS: [SigId; 3] = [SigId::Ed25519, SigId::MlDsa87, SigId::SlhDsaShake256s];
/// Passphrase-protected secret key file:
///   "HC640-SECRET-5:" base64url( m_cost (u32 BE) || t_cost (u32 BE) || lanes (1) || salt (16)
///                                || nonce (24) || suite (1) || cascade-sealed secret (160 + 32) )
///   wrap_key = Argon2id(passphrase, salt, m, t, lanes); AAD = prefix || every byte before the sealed part.
const SEC_PREFIX_PROTECTED: &str = "HC640-SECRET-5:"; // v5: sealed with HC640 cipher v3
const SEC_PREFIX_PROTECTED_V4: &str = "HC640-SECRET-4:";
const SECRET_LEN: usize = X_LEN + SEED_LEN + 64;
/// Bound on the agile tail of a secret key (n, ids, extra seeds).
const MAX_AGILE_SECRET_TAIL: usize = 3 + kem::MAX_COMPONENTS + sig::MAX_COMPONENTS + (kem::MAX_COMPONENTS + sig::MAX_COMPONENTS) * 256;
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

/// An agile key's KEM set and the concatenated extra parts (public keys, or seeds in a secret key),
/// and for K2 keys its signature set and those extra parts.
#[derive(Clone)]
struct Agile {
    ids: Vec<KemId>,
    extra: Vec<u8>,
    /// None: a K1 key, which signs like a classic key (Ed25519 + ML-DSA-65, fixed block).
    sigs: Option<SigSet>,
}

#[derive(Clone)]
struct SigSet {
    ids: Vec<SigId>,
    extra: Vec<u8>,
}

fn kem_part_len(k: KemId, seeds: bool) -> usize {
    if k.extra_seed_len() == 0 { 0 } else if seeds { k.extra_seed_len() } else { k.pk_len() }
}

fn sig_part_len(k: SigId, seeds: bool) -> usize {
    if seeds { k.extra_seed_len() } else { k.extra_pk_len() }
}

impl Agile {
    /// K1: n || ids || extra.
    /// K2: 0xA2 || n || kem ids || m || sig ids || kem extra || sig extra.
    fn tail(&self) -> Vec<u8> {
        let mut t = Vec::new();
        if self.sigs.is_some() {
            t.push(K2_MARK);
        }
        t.push(self.ids.len() as u8);
        t.extend(self.ids.iter().map(|&k| k as u8));
        if let Some(s) = &self.sigs {
            t.extend(sig::set_bytes(&s.ids));
        }
        t.extend_from_slice(&self.extra);
        if let Some(s) = &self.sigs {
            t.extend_from_slice(&s.extra);
        }
        t
    }

    fn parse(b: &[u8], seeds: bool) -> Result<Self, String> {
        let k2 = b.first() == Some(&K2_MARK);
        let b = if k2 { &b[1..] } else { b };
        let n = *b.first().ok_or("agile key too short")? as usize;
        let ids = b.get(1..1 + n).ok_or("agile key too short")?.iter().map(|&x| KemId::from_byte(x)).collect::<Result<Vec<_>, _>>()?;
        kem::check_set(&ids)?;
        let mut o = 1 + n;
        let sig_ids = if k2 {
            let s = sig::parse_set_bytes(&b[o..])?.map_err(|_| "agile key too short")?;
            o += 1 + s.len();
            Some(s)
        } else {
            None
        };
        let kem_len: usize = ids.iter().map(|&k| kem_part_len(k, seeds)).sum();
        let sig_len: usize = sig_ids.iter().flatten().map(|&k| sig_part_len(k, seeds)).sum();
        if b.len() - o != kem_len + sig_len {
            return Err("agile key has wrong length".into());
        }
        let extra = b[o..o + kem_len].to_vec();
        let sigs = sig_ids.map(|ids| SigSet { ids, extra: b[o + kem_len..].to_vec() });
        Ok(Agile { ids, extra, sigs })
    }

    /// The extra part for `id`, if this key has one.
    fn part(&self, id: KemId, seeds: bool) -> Option<&[u8]> {
        let mut o = 0;
        for &k in &self.ids {
            let len = kem_part_len(k, seeds);
            if k == id {
                return (len > 0).then(|| &self.extra[o..o + len]);
            }
            o += len;
        }
        None
    }

    /// The extra signature part for `id`, if this key has one.
    fn sig_part(&self, id: SigId, seeds: bool) -> Option<&[u8]> {
        let s = self.sigs.as_ref()?;
        let mut o = 0;
        for &k in &s.ids {
            let len = sig_part_len(k, seeds);
            if k == id {
                return (len > 0).then(|| &s.extra[o..o + len]);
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
            if let Some(s) = &mut a.sigs {
                s.extra.zeroize();
            }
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
        Some([K2_MARK, ..]) => h.update(b"HC640 fingerprint agile v2"),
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

fn mldsa87_key(seed: &[u8]) -> ml_dsa::SigningKey<MlDsa87> {
    let seed: [u8; 32] = seed.try_into().expect("ML-DSA-87 seed is 32 bytes");
    ml_dsa::SigningKey::<MlDsa87>::from_seed(&seed.into())
}

/// FIPS 205 SLH-DSA key generation from its three n-byte seeds: SK.seed || SK.prf || PK.seed.
fn slh_key(seed: &[u8]) -> slh_dsa::SigningKey<Shake256s> {
    assert_eq!(seed.len(), 96, "SLH-DSA-SHAKE-256s seed is 96 bytes");
    slh_dsa::SigningKey::<Shake256s>::slh_keygen_internal(&seed[..32], &seed[32..64], &seed[64..])
}

/// For `formal/` differential tests only: what `Agile::parse` makes of a tail, as
/// "k=<ids> ke=<len> s=<ids or -> se=<len>". Not part of the API.
#[doc(hidden)]
pub fn __formal_parse_tail(b: &[u8], seeds: bool) -> Option<String> {
    let a = Agile::parse(b, seeds).ok()?;
    let ids = |v: Vec<u8>| v.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(",");
    Some(format!(
        "k={} ke={} s={} se={}",
        ids(a.ids.iter().map(|&k| k as u8).collect()),
        a.extra.len(),
        a.sigs.as_ref().map_or("-".into(), |s| ids(s.ids.iter().map(|&k| k as u8).collect())),
        a.sigs.as_ref().map_or(0, |s| s.extra.len())
    ))
}

/// For `formal/` differential tests only: the agile tail of a secret key (seeds form).
#[doc(hidden)]
pub fn __formal_secret_tail(sk: &SecretKey) -> Vec<u8> {
    sk.secret_bytes()[SECRET_LEN..].to_vec()
}

/// 0 = classic, 1 = K1 agile, 2 = K2 agile (names its signature set).
fn key_version(a: Option<&Agile>) -> u8 {
    match a {
        None => 0,
        Some(a) if a.sigs.is_none() => 1,
        Some(_) => 2,
    }
}

/// Length of a signature block of `kind` (1 = fixed, 2 = agile) at the start of `b`, read from
/// its own header for agile blocks. Err if `b` is too short to hold it or names an invalid set.
pub fn sig_block_len(kind: u8, b: &[u8]) -> Result<usize, String> {
    const BAD: &str = "corrupt signature block";
    let n = match kind {
        1 => SIG_BLOCK_LEN,
        2 => sig::block_len(&sig::parse_set_bytes(b.get(FP_LEN..).ok_or(BAD)?)?.map_err(|_| BAD)?),
        _ => return Err(BAD.into()),
    };
    if b.len() < n {
        return Err(BAD.into());
    }
    Ok(n)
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

    /// A new agile identity that senders must reach with exactly the KEMs in `ids`, signing with
    /// the default Ed25519 + ML-DSA-65.
    pub fn generate_agile(ids: &[KemId]) -> Result<Self, String> {
        Self::generate_agile_signed(ids, &DEFAULT_SIGS)
    }

    /// A new agile identity: KEM set `kems`, signature set `sigs`.
    pub fn generate_agile_signed(kems: &[KemId], sigs: &[SigId]) -> Result<Self, String> {
        kem::check_set(kems)?;
        sig::check_set(sigs)?;
        let seeds = |lens: Vec<usize>| -> Result<Vec<u8>, String> {
            let mut v = vec![0u8; lens.iter().sum()];
            getrandom::getrandom(&mut v).map_err(|e| e.to_string())?;
            Ok(v)
        };
        let extra = seeds(kems.iter().map(|k| k.extra_seed_len()).collect())?;
        let sig_extra = seeds(sigs.iter().map(|k| k.extra_seed_len()).collect())?;
        let sigs = Some(SigSet { ids: sigs.to_vec(), extra: sig_extra });
        Ok(SecretKey { agile: Some(Agile { ids: kems.to_vec(), extra, sigs }), ..Self::generate() })
    }

    /// A K1 agile key (no signature set), as HC640 made before K2. Only to test that they still load.
    #[cfg(test)]
    pub(crate) fn generate_agile_k1(ids: &[KemId]) -> Self {
        let mut sk = Self::generate_agile(ids).unwrap();
        sk.agile.as_mut().unwrap().sigs = None;
        sk
    }

    /// The archive preset: X25519 + ML-KEM-1024 + FrodoKEM-1344, signed with Ed25519 + ML-DSA-87
    /// + SLH-DSA-SHAKE-256s (lattice and hash-based, each category 5).
    pub fn generate_archive() -> Self {
        Self::generate_agile_signed(&[KemId::X25519, KemId::MlKem1024, KemId::Frodo1344], &ARCHIVE_SIGS).expect("valid preset")
    }

    /// The KEM set senders must use, for agile keys.
    pub fn kems(&self) -> Option<&[KemId]> {
        self.agile.as_ref().map(|a| a.ids.as_slice())
    }

    /// The signature set, for K2 agile keys (None: the fixed Ed25519 + ML-DSA-65 block).
    pub fn sigs(&self) -> Option<&[SigId]> {
        self.agile.as_ref()?.sigs.as_ref().map(|s| s.ids.as_slice())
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
            sigs: a.sigs.as_ref().map(|s| SigSet {
                ids: s.ids.clone(),
                extra: s.ids.iter().flat_map(|&k| self.sig_extra_public(k)).collect(),
            }),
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

    /// The public key of a signature component beyond the base Ed25519 + ML-DSA-65.
    fn sig_extra_public(&self, k: SigId) -> Vec<u8> {
        let seed = || self.agile.as_ref().and_then(|a| a.sig_part(k, true)).expect("agile key holds its seeds");
        match k {
            SigId::Ed25519 | SigId::MlDsa65 => Vec::new(),
            SigId::MlDsa87 => mldsa87_key(seed()).verifying_key().encode().to_vec(),
            SigId::SlhDsaShake256s => slh_key(seed()).as_ref().to_vec(),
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

    /// Returns a signature block: fingerprint || ed25519 sig || ml-dsa sig, or for K2 agile keys
    /// fingerprint || m || ids || one signature per algorithm.
    pub fn sign(&self, data: &[u8]) -> Result<Vec<u8>, String> {
        let (ed_seed, dsa_seed) = self.sign.ok_or("this is an old key file without signing keys; run pq-keygen again")?;
        let fp = self.public().fingerprint().unwrap();
        let ed = ed25519_dalek::SigningKey::from_bytes(&ed_seed);
        let dsa = ml_dsa::SigningKey::<MlDsa65>::from_seed(&dsa_seed.into());
        if let Some(ids) = self.sigs() {
            let mut out = fp.to_vec();
            out.extend(sig::set_bytes(ids));
            let t = [out.as_slice(), data].concat();
            let seed = |k| self.agile.as_ref().and_then(|a| a.sig_part(k, true)).expect("agile key holds its seeds");
            for &k in ids {
                let s = match k {
                    SigId::Ed25519 => ed.sign(&[sig::LABEL, &t].concat()).to_bytes().to_vec(),
                    SigId::MlDsa65 => dsa.expanded_key().sign_deterministic(&t, sig::LABEL).map_err(|_| "ML-DSA signing failed")?.encode().to_vec(),
                    SigId::MlDsa87 => mldsa87_key(seed(k)).expanded_key().sign_deterministic(&t, sig::LABEL).map_err(|_| "ML-DSA signing failed")?.encode().to_vec(),
                    SigId::SlhDsaShake256s => slh_key(seed(k)).try_sign_with_context(&t, sig::LABEL, None).map_err(|_| "SLH-DSA signing failed")?.to_vec(),
                };
                debug_assert_eq!(s.len(), k.sig_len());
                out.extend(s);
            }
            return Ok(out);
        }
        let mut out = fp.to_vec();
        out.extend_from_slice(&ed.sign(&[b"HC640 v4 signature".as_slice(), data].concat()).to_bytes());
        let sig = dsa
            .expanded_key()
            .sign_deterministic(data, DSA_CTX)
            .map_err(|_| "ML-DSA signing failed")?;
        out.extend_from_slice(&sig.encode());
        Ok(out)
    }

    /// Signature block kind this key writes: 1 = fixed Ed25519 + ML-DSA-65, 2 = agile.
    pub fn sig_kind(&self) -> u8 {
        if self.sigs().is_some() { 2 } else { 1 }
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
        let prefix = match &self.agile {
            None => SEC_PREFIX,
            Some(a) if a.sigs.is_some() => SEC_PREFIX_K2,
            Some(_) => SEC_PREFIX_AGILE,
        };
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
        let (body, kind) = if let Some(body) = s.strip_prefix(SEC_PREFIX_K2) {
            (body, 2)
        } else if let Some(body) = s.strip_prefix(SEC_PREFIX_AGILE) {
            (body, 1)
        } else {
            (s.strip_prefix(SEC_PREFIX).ok_or("not an HC640 secret key")?, 0)
        };
        let mut b = unhex(body)?;
        let sk = Self::from_secret_bytes(&b);
        b.zeroize();
        let sk = sk?;
        if key_version(sk.agile.as_ref()) != kind {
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

    /// The signature set, for K2 agile keys (None: the fixed Ed25519 + ML-DSA-65 block).
    pub fn sigs(&self) -> Option<&[SigId]> {
        self.agile.as_ref()?.sigs.as_ref().map(|s| s.ids.as_slice())
    }

    /// A component's public key.
    fn component(&self, k: KemId) -> &[u8] {
        match k {
            KemId::X25519 => &self.x,
            KemId::MlKem1024 => &self.ek,
            _ => self.agile.as_ref().and_then(|a| a.part(k, false)).expect("agile key holds its components"),
        }
    }

    /// Checks a signature block. Every algorithm in the key's set (Ed25519 and ML-DSA-65 for
    /// classic and K1 keys) must verify.
    pub fn verify(&self, data: &[u8], block: &[u8]) -> Result<(), String> {
        const BAD: &str = "SIGNATURE INVALID: message was not signed by this key or was altered";
        let v = self.verify.as_ref().ok_or("this public key file has no signing key (old format)")?;
        let want = self.sigs().map_or(SIG_BLOCK_LEN, sig::block_len);
        if block.len() < FP_LEN {
            return Err(BAD.into());
        }
        if block[..FP_LEN] != self.fingerprint().unwrap() {
            return Err(format!(
                "message was signed by a different key ({})",
                fingerprint_glyphs(block[..FP_LEN].try_into().unwrap())
            ));
        }
        if block.len() != want {
            return Err(BAD.into());
        }
        if let Some(ids) = self.sigs() {
            let head = FP_LEN + 1 + ids.len();
            // The block must name exactly this key's set: no component can be stripped or swapped.
            if block[FP_LEN..head] != sig::set_bytes(ids) {
                return Err(BAD.into());
            }
            let t = [&block[..head], data].concat();
            let mut o = head;
            let mut ok = true;
            for &k in ids {
                let s = &block[o..o + k.sig_len()];
                o += k.sig_len();
                let part = || self.agile.as_ref().and_then(|a| a.sig_part(k, false)).expect("agile key holds its components");
                ok &= match k {
                    SigId::Ed25519 => ed25519_dalek::VerifyingKey::from_bytes(&v.ed)
                        .and_then(|vk| vk.verify_strict(&[sig::LABEL, &t].concat(), &ed25519_dalek::Signature::from_bytes(s.try_into().unwrap())))
                        .is_ok(),
                    SigId::MlDsa65 => ml_dsa::Signature::<MlDsa65>::try_from(s)
                        .map(|sg| ml_dsa::VerifyingKey::<MlDsa65>::decode(v.dsa.as_slice().try_into().unwrap()).verify_with_context(&t, sig::LABEL, &sg))
                        .unwrap_or(false),
                    SigId::MlDsa87 => ml_dsa::Signature::<MlDsa87>::try_from(s)
                        .map(|sg| ml_dsa::VerifyingKey::<MlDsa87>::decode(part().try_into().unwrap()).verify_with_context(&t, sig::LABEL, &sg))
                        .unwrap_or(false),
                    SigId::SlhDsaShake256s => match (slh_dsa::VerifyingKey::<Shake256s>::try_from(part()), slh_dsa::Signature::<Shake256s>::try_from(s)) {
                        (Ok(vk), Ok(sg)) => vk.try_verify_with_context(&t, sig::LABEL, &sg).is_ok(),
                        _ => false,
                    },
                };
            }
            return if ok { Ok(()) } else { Err(BAD.into()) };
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
        let prefix = [PUB_PREFIX, PUB_PREFIX_AGILE, PUB_PREFIX_K2][key_version(self.agile.as_ref()) as usize];
        format!("{prefix}{}\n", hex(&self.to_raw()))
    }

    pub fn from_text(s: &str) -> Result<Self, String> {
        let s = s.trim();
        if OLD_PREFIXES.iter().any(|p| s.starts_with(p)) {
            return Err(OLD_KEY.into());
        }
        let (body, kind) = if let Some(body) = s.strip_prefix(PUB_PREFIX_K2) {
            (body, 2)
        } else if let Some(body) = s.strip_prefix(PUB_PREFIX_AGILE) {
            (body, 1)
        } else {
            (s.strip_prefix(PUB_PREFIX).ok_or("not an HC640 public key")?, 0)
        };
        let pk = Self::from_raw(&unhex(body)?)?;
        if key_version(pk.agile.as_ref()) != kind {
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
            if let Some(p) = a.sig_part(SigId::SlhDsaShake256s, false) {
                slh_dsa::VerifyingKey::<Shake256s>::try_from(p).map_err(|_| "invalid SLH-DSA public key")?;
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
            assert!(sk.public().to_text().starts_with(PUB_PREFIX_K2));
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
        let archive = [KemId::X25519, KemId::MlKem1024, KemId::Frodo1344];
        let sk = SecretKey::generate_agile_k1(&archive);
        let raw = sk.public().to_raw();
        let fp = PublicKey::from_raw(&raw).unwrap().fingerprint().unwrap();
        let n = raw.len();
        // Another key's FrodoKEM half: still loads, different fingerprint.
        let other = SecretKey::generate_agile_k1(&archive).public().to_raw();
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
        let raw = SecretKey::generate_agile_k1(&[KemId::X25519, KemId::MlKem1024]).public().to_raw();
        let base = raw.len() - 3;
        for tail in [&[1u8, 2][..], &[2, 2, 1], &[2, 1, 1], &[1, 1], &[2, 1, 4], &[2, 1, 9], &[2, 1, 3], &[9]] {
            let mut b = raw[..base].to_vec();
            b.extend_from_slice(tail);
            assert!(PublicKey::from_raw(&b).is_err(), "tail {tail:?} accepted");
        }
        // Classic, K1 and K2 prefixes can't be swapped.
        let k1 = SecretKey::generate_agile_k1(&[KemId::X25519, KemId::Frodo1344]);
        let k2 = SecretKey::generate_agile(&[KemId::X25519, KemId::Frodo1344]).unwrap();
        assert!(PublicKey::from_text(&k1.public().to_text().replace(PUB_PREFIX_AGILE, PUB_PREFIX)).is_err());
        assert!(PublicKey::from_text(&k1.public().to_text().replace(PUB_PREFIX_AGILE, PUB_PREFIX_K2)).is_err());
        assert!(PublicKey::from_text(&k2.public().to_text().replace(PUB_PREFIX_K2, PUB_PREFIX_AGILE)).is_err());
        assert!(PublicKey::from_text(&k2.public().to_text().replace(PUB_PREFIX_K2, PUB_PREFIX)).is_err());
        assert!(PublicKey::from_text(&SecretKey::generate().public().to_text().replace(PUB_PREFIX, PUB_PREFIX_AGILE)).is_err());
        assert!(SecretKey::from_text(&k1.to_text().replace(SEC_PREFIX_AGILE, SEC_PREFIX)).is_err());
        assert!(SecretKey::from_text(&k2.to_text().replace(SEC_PREFIX_K2, SEC_PREFIX_AGILE)).is_err());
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

    fn sig_sets() -> Vec<Vec<SigId>> {
        use SigId::*;
        vec![
            vec![Ed25519, MlDsa65],                 // default: same math as a classic key
            vec![Ed25519, MlDsa87],                 // CNSA 2.0 level
            vec![Ed25519, MlDsa87, SlhDsaShake256s], // the archive preset
            vec![MlDsa87, SlhDsaShake256s],         // classical swapped out
            vec![Ed25519, SlhDsaShake256s],         // lattices swapped out
            vec![Ed25519, MlDsa65, MlDsa87, SlhDsaShake256s],
        ]
    }

    #[test]
    fn agile_signatures_every_set() {
        let kdf = crate::format::KdfParams { m_cost_kib: MIN_KEYFILE_M_KIB, t_cost: MIN_KEYFILE_T, lanes: 1 };
        for ids in sig_sets() {
            let sk = SecretKey::generate_agile_signed(&[KemId::X25519, KemId::MlKem1024], &ids).unwrap();
            let pk = PublicKey::from_text(&sk.public().to_text()).unwrap();
            assert_eq!(pk.sigs().unwrap(), ids.as_slice());
            assert_eq!(sk.sig_kind(), 2);
            let block = sk.sign(b"John 3:16").unwrap();
            assert_eq!(block.len(), sig::block_len(&ids));
            assert_eq!(sig_block_len(2, &block).unwrap(), block.len());
            pk.verify(b"John 3:16", &block).unwrap();
            assert!(pk.verify(b"John 3:17", &block).is_err());
            // Deterministic signing: same block from both secret-key file forms.
            assert_eq!(SecretKey::from_text(&sk.to_text()).unwrap().sign(b"John 3:16").unwrap(), block);
            let prot = SecretKey::from_protected_text(&sk.to_protected_text(b"pw", kdf).unwrap(), b"pw").unwrap();
            assert_eq!(prot.sigs(), sk.sigs());
            assert_eq!(prot.public().to_raw(), sk.public().to_raw()); // same seeds, so same signatures
            // Break each component alone (first and last byte): each must fail on its own.
            let mut o = FP_LEN + 1 + ids.len();
            for &k in &ids {
                for at in [o, o + k.sig_len() - 1] {
                    let mut bad = block.clone();
                    bad[at] ^= 1;
                    assert!(pk.verify(b"John 3:16", &bad).is_err(), "{k} byte {at}");
                }
                o += k.sig_len();
            }
            // Strip the last component and relabel the set: refused (the set is the key's).
            let last = *ids.last().unwrap();
            if ids.len() > 2 {
                let mut stripped = block[..FP_LEN].to_vec();
                stripped.extend(sig::set_bytes(&ids[..ids.len() - 1]));
                stripped.extend_from_slice(&block[FP_LEN + 1 + ids.len()..block.len() - last.sig_len()]);
                assert!(pk.verify(b"John 3:16", &stripped).is_err());
            }
            // Another key with the same set, and a classic key, both refuse it.
            let other = SecretKey::generate_agile_signed(&[KemId::X25519, KemId::MlKem1024], &ids).unwrap();
            assert!(other.public().verify(b"John 3:16", &block).unwrap_err().contains("different key"));
            assert!(SecretKey::generate().public().verify(b"John 3:16", &block).is_err());
        }
    }

    #[test]
    fn agile_signature_is_not_a_classic_one() {
        // Same Ed25519 + ML-DSA-65 seeds, two formats: neither block verifies under the other key.
        let k2 = SecretKey::generate_agile(&[KemId::X25519, KemId::MlKem1024]).unwrap();
        let mut classic = SecretKey::generate();
        classic.x = k2.x;
        classic.seed = k2.seed;
        classic.sign = k2.sign;
        assert_eq!(classic.sig_kind(), 1);
        let (a, c) = (k2.sign(b"m").unwrap(), classic.sign(b"m").unwrap());
        assert_eq!(c.len(), SIG_BLOCK_LEN);
        assert!(k2.public().verify(b"m", &c).is_err());
        assert!(classic.public().verify(b"m", &a).is_err());
        // K1 agile keys still sign the classic way.
        let k1 = SecretKey::generate_agile_k1(&[KemId::X25519, KemId::Frodo1344]);
        let k1p = PublicKey::from_text(&k1.public().to_text()).unwrap();
        assert!(k1.public().to_text().starts_with(PUB_PREFIX_AGILE) && k1p.sigs().is_none());
        assert_eq!(k1.sig_kind(), 1);
        k1p.verify(b"m", &k1.sign(b"m").unwrap()).unwrap();
    }

    #[test]
    fn agile_sig_set_and_keys_are_in_the_fingerprint() {
        let kems = [KemId::X25519, KemId::MlKem1024];
        let sk = SecretKey::generate_agile_signed(&kems, &[SigId::Ed25519, SigId::MlDsa87, SigId::SlhDsaShake256s]).unwrap();
        let raw = sk.public().to_raw();
        let fp = sk.public().fingerprint().unwrap();
        let n = raw.len();
        // Swap the SLH-DSA public key (last 64 bytes) for another key's: loads, new fingerprint.
        let other = SecretKey::generate_agile_signed(&kems, &[SigId::Ed25519, SigId::MlDsa87, SigId::SlhDsaShake256s]).unwrap().public().to_raw();
        let mut swapped = raw.clone();
        swapped[n - 64..].copy_from_slice(&other[n - 64..]);
        let swapped = PublicKey::from_raw(&swapped).unwrap();
        assert_ne!(swapped.fingerprint().unwrap(), fp);
        assert!(swapped.verify(b"x", &sk.sign(b"x").unwrap()).is_err());
        // Dropping SLH-DSA from the set (tail rebuilt without it) changes the fingerprint.
        let base = n - (1 + 1 + 2 + 1 + 3 + 2592 + 64);
        let mut fewer = raw[..base].to_vec();
        fewer.extend_from_slice(&[K2_MARK, 2, 1, 2, 2, 1, 3]);
        fewer.extend_from_slice(&raw[n - 2592 - 64..n - 64]);
        let fewer = PublicKey::from_raw(&fewer).unwrap();
        assert_eq!(fewer.sigs().unwrap(), &[SigId::Ed25519, SigId::MlDsa87]);
        assert_ne!(fewer.fingerprint().unwrap(), fp);
        // Bad K2 tails: wrong lengths, bad or unsorted sets, one algorithm, unknown IDs.
        let t = raw[base..].to_vec();
        // Tail = A2 | n=2 | 1 2 | m=3 | 1 3 4 | ML-DSA-87 pk | SLH-DSA pk.
        for (at, v) in [(4, 2u8), (4, 1), (4, 9), (5, 3), (6, 1), (6, 9), (7, 5), (7, 3), (2, 4), (0, 0xA3)] {
            let mut b = raw.clone();
            b[base + at] = v;
            assert!(PublicKey::from_raw(&b).is_err(), "tail byte {at} = {v} accepted ({:?})", &t[..8]);
        }
        assert!(PublicKey::from_raw(&raw[..n - 1]).is_err());
        assert!(PublicKey::from_raw(&[raw.as_slice(), &[0]].concat()).is_err());
        assert!(SecretKey::generate_agile_signed(&kems, &[SigId::MlDsa87]).is_err());
        assert!(SecretKey::generate_agile_signed(&kems, &[SigId::MlDsa87, SigId::Ed25519]).is_err());
    }

    /// Pins the agile block construction with the raw primitives, independent of `verify`: what
    /// each component signs, under which label, in which order.
    #[test]
    fn agile_block_is_built_from_the_documented_parts() {
        let ids = [SigId::Ed25519, SigId::MlDsa65, SigId::MlDsa87, SigId::SlhDsaShake256s];
        let sk = SecretKey::generate_agile_signed(&[KemId::X25519, KemId::MlKem1024], &ids).unwrap();
        let block = sk.sign(b"data").unwrap();
        let fp = sk.public().fingerprint().unwrap();
        let head = [fp.as_slice(), &[4, 1, 2, 3, 4]].concat();
        assert_eq!(block[..head.len()], head[..]);
        let t = [head.as_slice(), b"data"].concat();
        let (ed, dsa) = sk.sign.unwrap();
        let a = sk.agile.as_ref().unwrap();
        let mut o = head.len();
        let mut next = |n: usize| {
            o += n;
            &block[o - n..o]
        };
        let ed = ed25519_dalek::SigningKey::from_bytes(&ed).verifying_key();
        ed.verify_strict(&[b"HC640 agile signature v1".as_slice(), &t].concat(), &ed25519_dalek::Signature::from_bytes(next(64).try_into().unwrap())).unwrap();
        let ctx = b"HC640 agile signature v1";
        let v65 = ml_dsa::SigningKey::<MlDsa65>::from_seed(&dsa.into()).verifying_key();
        assert!(v65.verify_with_context(&t, ctx, &ml_dsa::Signature::try_from(next(3309)).unwrap()));
        let v87 = mldsa87_key(a.sig_part(SigId::MlDsa87, true).unwrap()).verifying_key();
        assert!(v87.verify_with_context(&t, ctx, &ml_dsa::Signature::try_from(next(4627)).unwrap()));
        let slh = slh_key(a.sig_part(SigId::SlhDsaShake256s, true).unwrap());
        let vs: &slh_dsa::VerifyingKey<Shake256s> = slh.as_ref();
        vs.try_verify_with_context(&t, ctx, &slh_dsa::Signature::try_from(next(29792)).unwrap()).unwrap();
        assert_eq!(o, block.len());
    }

    /// Pins both agile fingerprint labels; expected values computed with Python's hashlib.
    #[test]
    fn agile_fingerprint_known_answer() {
        let base = ([0x11u8; 32], [0x22u8; 1568], [0x33u8; 32], [0x44u8; 1952]);
        let k2 = [[0xA2, 2, 1, 2, 2, 1, 4].as_slice(), &[0xC4; 64]].concat();
        assert_eq!(hex(&fingerprint(&base.0, &base.1, &base.2, &base.3, Some(&k2))), "e722b08ab16ee4262116eddfcdae6386c9c19450ed865cff880c1c0838fad599");
        let k1 = [[2u8, 1, 3].as_slice(), &[0x55; 21520]].concat();
        assert_eq!(hex(&fingerprint(&base.0, &base.1, &base.2, &base.3, Some(&k1))), "e6c47dde380d3d59253d352a3b13d5f720f50155321bc644eb8a733593d4596a");
    }

    #[test]
    fn sig_block_len_reads_its_own_header() {
        let sk = SecretKey::generate_agile_signed(&[KemId::X25519, KemId::MlKem1024], &[SigId::Ed25519, SigId::MlDsa87]).unwrap();
        let block = sk.sign(b"m").unwrap();
        assert_eq!(sig_block_len(2, &[block.as_slice(), b"tail"].concat()).unwrap(), FP_LEN + 3 + 64 + 4627);
        assert!(sig_block_len(2, &block[..block.len() - 1]).is_err());
        assert!(sig_block_len(2, &block[..FP_LEN]).is_err());
        assert!(sig_block_len(1, &block[..SIG_BLOCK_LEN - 1]).is_err());
        assert!(sig_block_len(3, &block).is_err());
        let mut bad = block.clone();
        bad[FP_LEN] = 1;
        assert!(sig_block_len(2, &bad).is_err());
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
