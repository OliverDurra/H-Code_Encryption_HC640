//! HC640 message container and renderers.
//!
//! Binary (version 11; full byte-level reference in docs/FORMAT.md):
//!   version (1) || kdf (1) || [kdf params] || nonce (24) || suite (1) || plane (1) || ciphertext || tag(s)
//!
//!   plane = 0 none, 1 Blue, 2 Red, 3 Yellow, 4 Purple, 5 Green (a color-coded traffic zone).
//!   The message key is HMAC-SHA256(master, "HC640 plane v1" || plane), so each plane gets an
//!   independent key from the same secret, and the plane byte is also in the associated data.
//!   A message sealed for Red cannot be opened as, or relabelled to, Blue.
//!
//!   suite = 1  XHC640-Poly1305 (v3)                                (16-byte tag)
//!   suite = 2  cascade: XChaCha20-Poly1305 then XHC640-Poly1305    (2 x 16-byte tags)
//!   suite = 3  HC640v4-Poly1305                                    (16-byte tag)
//!   suite = 4  cascade-v4: XChaCha20-Poly1305 then HC640v4-Poly1305 (2 x 16-byte tags, default)
//!   suite = 5  xchacha: XChaCha20-Poly1305 only (standard algorithms, 16-byte tag)
//!
//! Plaintext inside the ciphertext:
//!   0x00 || message                                (unsigned)
//!   0x01 || signature block (3405) || message      (signed, hybrid ML-DSA-65 + Ed25519)
//!   0x02 || agile signature block || message       (signed by a K2 agile key: the block names
//!                                                   its own algorithms, see `sig.rs`)
//!
//! Signed data = envelope header (everything before the ciphertext) || signer fingerprint || message.
//! Binding the header ties the signature to this exact envelope (incl. the recipient's KEM
//! ciphertext), so a signed message can't be re-encrypted to someone else unnoticed.
//!
//!   kdf = 0  raw 256-bit key, no params
//!   kdf = 1  Argon2id password key: m_cost KiB (u32 BE) || t_cost (u32 BE) || lanes (1) || salt (16)
//!   kdf = 2  post-quantum public key (hybrid ML-KEM-1024 + X25519): eph_x25519 (32) || mlkem_ct (1568)
//!   kdf = 3  multiple recipients: count (1..=64) || file_id (16) || count x stanza, where
//!            stanza = eph_x25519 (32) || mlkem_ct (1568) || wrapped file key (64, cascade-sealed)
//!            wrap_key_i = HMAC-SHA256(hybrid secret_i, "HC640 multi wrap v1" || file_id || count || i)
//!   kdf = 4  forward-secret: to the recipient's short-lived epoch key: epoch_id (16) || eph_x25519 (32)
//!            || mlkem_ct (1568). Unreadable once the recipient deletes that epoch's secret.
//!   kdf = 5  agile public key (any KEM set from kem.rs, see pq.rs): n (1) || ids (n) || ct_1 .. ct_n.
//!            Used automatically for an agile key; the set must match the recipient key's.
//!
//! Encryption: the chosen suite (see `suite.rs`), with the header (everything before the
//! ciphertext, including KDF params, nonce and suite byte) as associated data. Every tag is
//! checked in constant time *before* its layer decrypts.
//!
//! Then the binary is rendered as:
//!   text   — "HC640:"  followed by hieroglyphs (default; 9.14 bits per glyph, 4 UTF-8 bytes each)
//!   ascii  — "HC640A:" followed by Base64url, wrapped at 76 columns (6 bits per byte; ~2.6x
//!            smaller on disk than glyphs, safe for any ASCII channel)
//!   html   — a standalone page showing the glyph text large (view / print)
//! Encodings are public and reversible. They carry the ciphertext; they add no security.

use crate::aead::{NONCE_LEN as NONCE, TAG_LEN as TAG};
use crate::suite::{self, Suite};
use crate::cipher::KEY;
use crate::glyph::{self, Symbol};
use crate::pq;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use argon2::{Algorithm, Argon2, Params, Version};


pub const MAGIC: &str = "HC640:";
pub const MAGIC_ASCII: &str = "HC640A:";
pub const VERSION: u8 = 11; // v11: color-coded planes (v10: combiner hashes the ML-KEM ciphertext)
pub const SALT: usize = 16;

const KDF_RAW: u8 = 0;
const KDF_ARGON2ID: u8 = 1;
const KDF_HYBRID_PQ: u8 = 2;
const KDF_MULTI: u8 = 3;
const KDF_EPOCH: u8 = 4;
const KDF_AGILE: u8 = 5;
pub const MAX_RECIPIENTS: usize = 64;
const STANZA_LEN: usize = pq::HEADER_LEN + 32 + 2 * TAG;
const ARGON_PARAMS_LEN: usize = 4 + 4 + 1 + SALT;

/// Upper bounds accepted when *decrypting*, so a hostile message can't make us
/// allocate huge memory or spin for minutes.
const MAX_M_COST_KIB: u32 = 1 << 20; // 1 GiB
const MAX_T_COST: u32 = 16;
const MAX_LANES: u8 = 16;

#[derive(Clone, Copy)]
pub enum Style {
    Text,
    Ascii,
    Html,
}

/// Argon2id cost settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub lanes: u8,
}

impl Default for KdfParams {
    /// 64 MiB, 3 passes, 1 lane — above OWASP's Argon2id minimum (19 MiB, 2 passes).
    fn default() -> Self {
        KdfParams { m_cost_kib: 64 * 1024, t_cost: 3, lanes: 1 }
    }
}

/// A color-coded traffic plane. Each plane derives its own key from the same secret, and a
/// receiver can demand a plane, so traffic sealed for one zone can't be replayed into another.
/// This is key separation, not extra layers of encryption: every plane uses the same suite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Plane {
    None = 0,
    Blue = 1,
    Red = 2,
    Yellow = 3,
    Purple = 4,
    Green = 5,
}

impl Plane {
    pub const ALL: [Plane; 6] = [Plane::None, Plane::Blue, Plane::Red, Plane::Yellow, Plane::Purple, Plane::Green];

    pub fn from_byte(b: u8) -> Result<Plane, String> {
        Plane::ALL.get(b as usize).copied().ok_or_else(|| format!("unknown plane {b}"))
    }

    pub fn name(self) -> &'static str {
        match self {
            Plane::None => "none",
            Plane::Blue => "blue",
            Plane::Red => "red",
            Plane::Yellow => "yellow",
            Plane::Purple => "purple",
            Plane::Green => "green",
        }
    }

    pub fn parse(s: &str) -> Result<Plane, String> {
        let s = s.to_ascii_lowercase();
        Plane::ALL.iter().copied().find(|p| p.name() == s)
            .ok_or_else(|| format!("unknown plane '{s}' (blue, red, yellow, purple, green, none)"))
    }
}

/// Per-plane key: independent keys for every plane from one master secret.
pub(crate) fn plane_key(master: &[u8; KEY], label: &[u8], plane: Plane) -> [u8; KEY] {
    let mut m = Hmac::<Sha256>::new_from_slice(master).expect("any key length");
    m.update(label);
    m.update(&[plane as u8]);
    m.finalize().into_bytes().into()
}

/// Refuse a message whose plane isn't the one the receiver demanded.
pub(crate) fn check_plane(got: Plane, expect: Option<Plane>) -> Result<(), String> {
    match expect {
        Some(want) if want != got => Err(format!("message is for the {} plane, but the {} plane was required", got.name(), want.name())),
        _ => Ok(()),
    }
}

/// How the caller supplies the secret.
pub enum Secret<'a> {
    Key(&'a [u8; KEY]),
    Password(&'a [u8]),
    /// Encrypt to someone's post-quantum public key.
    Recipient(&'a pq::PublicKey),
    /// Encrypt to several people at once (2..=64); each gets their own post-quantum stanza.
    Recipients(&'a [pq::PublicKey]),
    /// Encrypt to someone's current epoch key (forward secrecy). The bundle must be verified first.
    EpochRecipient(&'a crate::epoch::Bundle),
    /// Decrypt with your identity plus every epoch key you still hold.
    Keyring(&'a pq::SecretKey, &'a [crate::epoch::Held]),
    /// Decrypt with your post-quantum secret key.
    Identity(&'a pq::SecretKey),
}

/// What kind of secret a message needs.
#[derive(Debug, PartialEq, Eq)]
pub enum KeyKind {
    Key,
    Password,
    PublicKey,
}

pub fn password_to_key(password: &[u8], salt: &[u8; SALT], p: KdfParams) -> Result<[u8; KEY], String> {
    let params = Params::new(p.m_cost_kib, p.t_cost, p.lanes as u32, Some(KEY))
        .map_err(|e| format!("bad Argon2id parameters: {e}"))?;
    let mut out = [0u8; KEY];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password, salt, &mut out)
        .map_err(|e| format!("Argon2id failed: {e}"))?;
    Ok(out)
}

/// Encrypt. `salt` and `kdf` are only used for `Secret::Password`.
/// Result of opening a message.
#[derive(Debug)]
pub struct Opened {
    pub plaintext: Vec<u8>,
    /// Signer fingerprint, if the message was signed.
    pub signer: Option<[u8; pq::FP_LEN]>,
    /// True only if signed AND verified against the expected sender's public key.
    pub verified: bool,
    /// The plane the message was sealed for (authenticated).
    pub plane: Plane,
    /// The cipher suite the message was sealed with (authenticated).
    pub suite: Suite,
}

pub fn seal(
    secret: Secret,
    nonce: &[u8; NONCE],
    salt: &[u8; SALT],
    kdf: KdfParams,
    plaintext: &[u8],
) -> Result<Vec<Symbol>, String> {
    seal_signed(secret, nonce, salt, kdf, plaintext, None)
}

/// Seal with the default suite (cascade-v4).
pub fn seal_signed(
    secret: Secret,
    nonce: &[u8; NONCE],
    salt: &[u8; SALT],
    kdf: KdfParams,
    plaintext: &[u8],
    signer: Option<&pq::SecretKey>,
) -> Result<Vec<Symbol>, String> {
    seal_with(crate::suite::DEFAULT, secret, nonce, salt, kdf, plaintext, signer)
}

/// The key-setup block shared by messages and streams: kdf byte || params, and the master key.
pub(crate) fn kdf_block(secret: Secret, salt: &[u8; SALT], kdf: KdfParams) -> Result<(Vec<u8>, [u8; KEY]), String> {
    let mut b = Vec::new();
    let master = match secret {
        Secret::Key(k) => {
            b.push(KDF_RAW);
            *k
        }
        Secret::Password(pw) => {
            b.push(KDF_ARGON2ID);
            b.extend_from_slice(&kdf.m_cost_kib.to_be_bytes());
            b.extend_from_slice(&kdf.t_cost.to_be_bytes());
            b.push(kdf.lanes);
            b.extend_from_slice(salt);
            password_to_key(pw, salt, kdf)?
        }
        Secret::Recipient(pk) if pk.is_agile() => {
            b.push(KDF_AGILE);
            let (header, master) = pq::encapsulate_agile(pk)?;
            b.extend_from_slice(&header);
            master
        }
        Secret::Recipient(pk) => {
            b.push(KDF_HYBRID_PQ);
            let (header, master) = pq::encapsulate(pk)?;
            b.extend_from_slice(&header);
            master
        }
        Secret::EpochRecipient(eb) => {
            b.push(KDF_EPOCH);
            b.extend_from_slice(&eb.epoch_id);
            let (header, master) = pq::encapsulate(&eb.key)?;
            b.extend_from_slice(&header);
            master
        }
        Secret::Recipients(pks) => {
            if pks.is_empty() || pks.len() > MAX_RECIPIENTS {
                return Err(format!("between 1 and {MAX_RECIPIENTS} recipients"));
            }
            // Refuse rather than silently drop the algorithms an agile key asked for.
            if pks.iter().any(|pk| pk.is_agile()) {
                return Err("agile (and archive) keys can't be combined with other recipients yet; send to each separately".into());
            }
            let count = pks.len() as u8;
            let mut file_id = [0u8; 16];
            getrandom::getrandom(&mut file_id).map_err(|e| e.to_string())?;
            let mut file_key = [0u8; KEY];
            getrandom::getrandom(&mut file_key).map_err(|e| e.to_string())?;
            b.push(KDF_MULTI);
            b.push(count);
            b.extend_from_slice(&file_id);
            for (i, pk) in pks.iter().enumerate() {
                let (hdr, secret_i) = pq::encapsulate(pk)?;
                let wrap = multi_wrap_key(&secret_i, &file_id, count, i as u8);
                let sealed = suite::seal(Suite::Cascade, &wrap, &[0u8; NONCE], &stanza_aad(&file_id, count, i as u8), file_key.to_vec())?;
                b.extend_from_slice(&hdr);
                b.extend_from_slice(&sealed);
            }
            file_key
        }
        Secret::Identity(_) | Secret::Keyring(..) => return Err("encrypt to a public key, not with a secret key".into()),
    };
    Ok((b, master))
}

/// Multi-recipient: try every candidate key on every stanza. (Which one matched can leak via timing.)
fn open_multi(params: &[u8], keys: &[&pq::SecretKey]) -> Result<[u8; KEY], String> {
    let count = *params.first().ok_or("message too short")?;
    let need = kdf_params_len(KDF_MULTI, params)?;
    let p = params.get(..need).ok_or("message too short")?;
    let file_id: [u8; 16] = p[1..17].try_into().unwrap();
    for (i, st) in p[17..].as_chunks::<STANZA_LEN>().0.iter().enumerate() {
        for sk in keys {
            let Ok(secret_i) = pq::decapsulate(sk, &st[..pq::HEADER_LEN]) else { continue };
            let wrap = multi_wrap_key(&secret_i, &file_id, count, i as u8);
            if let Ok(k) = suite::open(Suite::Cascade, &wrap, &[0u8; NONCE], &stanza_aad(&file_id, count, i as u8), st[pq::HEADER_LEN..].to_vec()) {
                return k.try_into().map_err(|_| "corrupt stanza".to_string());
            }
        }
    }
    Err("you are not one of the recipients of this message (no stanza opens with this key)".into())
}

fn multi_wrap_key(secret: &[u8; KEY], file_id: &[u8; 16], count: u8, i: u8) -> [u8; KEY] {
    let mut m = Hmac::<Sha256>::new_from_slice(secret).expect("any key length");
    m.update(b"HC640 multi wrap v1");
    m.update(file_id);
    m.update(&[count, i]);
    m.finalize().into_bytes().into()
}

fn stanza_aad(file_id: &[u8; 16], count: u8, i: u8) -> Vec<u8> {
    [b"HC640 stanza v1".as_slice(), file_id, &[count, i]].concat()
}

/// Length of the params that follow a kdf byte, given the params bytes seen so far (`have`, may
/// be partial): Ok(Ok(total)), or Ok(Err(n)) when at least n bytes are needed to tell. Multi-
/// recipient and agile headers announce their own length in their first bytes.
pub(crate) fn kdf_params_need(kdf_byte: u8, have: &[u8]) -> Result<Result<usize, usize>, String> {
    Ok(Ok(match kdf_byte {
        KDF_RAW => 0,
        KDF_ARGON2ID => ARGON_PARAMS_LEN,
        KDF_HYBRID_PQ => pq::HEADER_LEN,
        KDF_MULTI => match have.first() {
            None => return Ok(Err(1)),
            Some(&c) if c >= 1 && c as usize <= MAX_RECIPIENTS => 1 + 16 + c as usize * STANZA_LEN,
            Some(_) => return Err("bad recipient count".into()),
        },
        KDF_EPOCH => 16 + pq::HEADER_LEN,
        KDF_AGILE => return pq::agile_header_len(have),
        _ => return Err(format!("unknown key type {kdf_byte}")),
    }))
}

/// As `kdf_params_need`, for a complete buffer.
pub(crate) fn kdf_params_len(kdf_byte: u8, rest: &[u8]) -> Result<usize, String> {
    kdf_params_need(kdf_byte, rest)?.map_err(|_| "message too short".to_string())
}

/// Recover the master key from a kdf block (kdf byte followed by its params).
pub(crate) fn kdf_open(block: &[u8], secret: Secret) -> Result<[u8; KEY], String> {
    let kdf_byte = *block.first().ok_or("message too short")?;
    let params = &block[1..];
    match (kdf_byte, secret) {
        (KDF_RAW, Secret::Key(k)) => Ok(*k),
        (KDF_ARGON2ID, Secret::Password(pw)) => {
            let p = params.get(..ARGON_PARAMS_LEN).ok_or("message too short")?;
            let kdf = KdfParams {
                m_cost_kib: u32::from_be_bytes(p[0..4].try_into().unwrap()),
                t_cost: u32::from_be_bytes(p[4..8].try_into().unwrap()),
                lanes: p[8],
            };
            if kdf.m_cost_kib > MAX_M_COST_KIB || kdf.t_cost > MAX_T_COST || kdf.lanes > MAX_LANES {
                return Err("message asks for unreasonably expensive password hashing; refusing".into());
            }
            let salt: [u8; SALT] = p[9..].try_into().unwrap();
            password_to_key(pw, &salt, kdf)
        }
        (KDF_HYBRID_PQ, Secret::Identity(sk)) => pq::decapsulate(sk, params.get(..pq::HEADER_LEN).ok_or("message too short")?),
        (KDF_MULTI, Secret::Identity(sk)) => open_multi(params, &[sk]),
        (KDF_MULTI, Secret::Keyring(id, eps)) => {
            let mut keys: Vec<&pq::SecretKey> = vec![id];
            keys.extend(eps.iter().map(|h| &h.key));
            open_multi(params, &keys)
        }
        (KDF_HYBRID_PQ, Secret::Keyring(id, _)) => pq::decapsulate(id, params.get(..pq::HEADER_LEN).ok_or("message too short")?),
        (KDF_EPOCH, Secret::Keyring(_, eps)) => {
            let p = params.get(..16 + pq::HEADER_LEN).ok_or("message too short")?;
            let id: [u8; 16] = p[..16].try_into().unwrap();
            let held = eps.iter().find(|h| h.epoch_id == id).ok_or(
                "this message was sent to one of your epoch keys that you no longer hold (deleted for forward secrecy, or never yours)",
            )?;
            pq::decapsulate(&held.key, &p[16..])
        }
        (KDF_AGILE, Secret::Identity(sk) | Secret::Keyring(sk, _)) => pq::decapsulate_agile(sk, &params[..kdf_params_len(KDF_AGILE, params)?]),
        (KDF_EPOCH, Secret::Identity(_)) => Err("this message was sent to an epoch key; decrypt with --identity (HC640 loads your epoch keys)".into()),
        (KDF_RAW, _) => Err("this message was encrypted with a key; use --key".into()),
        (KDF_ARGON2ID, _) => Err("this message was encrypted with a password; use --password".into()),
        (KDF_HYBRID_PQ | KDF_MULTI | KDF_EPOCH | KDF_AGILE, _) => Err("this message was encrypted to a public key; use --identity".into()),
        (k, _) => Err(format!("unknown key type {k}")),
    }
}

pub fn seal_with(
    suite: Suite,
    secret: Secret,
    nonce: &[u8; NONCE],
    salt: &[u8; SALT],
    kdf: KdfParams,
    plaintext: &[u8],
    signer: Option<&pq::SecretKey>,
) -> Result<Vec<Symbol>, String> {
    seal_plane(suite, Plane::None, secret, nonce, salt, kdf, plaintext, signer)
}

/// Seal for a color-coded plane.
#[allow(clippy::too_many_arguments)]
pub fn seal_plane(
    suite: Suite,
    plane: Plane,
    secret: Secret,
    nonce: &[u8; NONCE],
    salt: &[u8; SALT],
    kdf: KdfParams,
    plaintext: &[u8],
    signer: Option<&pq::SecretKey>,
) -> Result<Vec<Symbol>, String> {
    let mut msg = vec![VERSION];
    let (block, master) = kdf_block(secret, salt, kdf)?;
    let master = plane_key(&master, b"HC640 plane v1", plane);
    msg.extend_from_slice(&block);
    msg.extend_from_slice(nonce);
    msg.push(suite as u8);
    msg.push(plane as u8);
    let body = msg.len();
    match signer {
        None => msg.push(0),
        Some(sk) => {
            let fp = sk.public().fingerprint().ok_or("signing key file has no signing keys")?;
            let block = sk.sign(&signed_data(&msg, &fp, plaintext))?;
            msg.push(sk.sig_kind());
            msg.extend_from_slice(&block);
        }
    }
    msg.extend_from_slice(plaintext);
    let payload = msg.split_off(body);
    let sealed = suite::seal(suite, &master, nonce, &msg, payload)?;
    msg.extend_from_slice(&sealed);
    Ok(glyph::bytes_to_symbols(&msg))
}

/// Key kind for a raw kdf byte (used by streams).
pub fn kind_of_kdf_byte(b: u8) -> Option<KeyKind> {
    match b {
        KDF_RAW => Some(KeyKind::Key),
        KDF_ARGON2ID => Some(KeyKind::Password),
        KDF_HYBRID_PQ | KDF_MULTI | KDF_EPOCH | KDF_AGILE => Some(KeyKind::PublicKey),
        _ => None,
    }
}

pub fn key_kind(syms: &[Symbol]) -> Result<KeyKind, String> {
    let msg = glyph::symbols_to_bytes(syms)?;
    match msg.get(..2) {
        Some([VERSION, KDF_RAW]) => Ok(KeyKind::Key),
        Some([VERSION, KDF_ARGON2ID]) => Ok(KeyKind::Password),
        Some([VERSION, KDF_HYBRID_PQ | KDF_MULTI | KDF_EPOCH | KDF_AGILE]) => Ok(KeyKind::PublicKey),
        Some([VERSION, k]) => Err(format!("unknown key type {k}")),
        Some([v, _]) => Err(format!("unsupported HC640 version {v} (expected {VERSION})")),
        _ => Err("message too short".into()),
    }
}

pub(crate) fn signed_data(header: &[u8], fp: &[u8], message: &[u8]) -> Vec<u8> {
    [header, fp, message].concat()
}

/// Opens without checking who signed it. Use `open_verified` to require a sender.
pub fn open(secret: Secret, syms: &[Symbol]) -> Result<Vec<u8>, String> {
    open_verified(secret, syms, None).map(|o| o.plaintext)
}

/// Opens a message. With `from`, the message MUST be signed by that key or this fails.
pub fn open_verified(secret: Secret, syms: &[Symbol], from: Option<&pq::PublicKey>) -> Result<Opened, String> {
    open_plane(secret, syms, from, None)
}

/// Opens a message. With `expect`, the message MUST be sealed for that plane or this fails.
pub fn open_plane(secret: Secret, syms: &[Symbol], from: Option<&pq::PublicKey>, expect: Option<Plane>) -> Result<Opened, String> {
    const AUTH_FAIL: &str = "authentication failed: wrong key/password or message was tampered with";
    let mut msg = glyph::symbols_to_bytes(syms).map_err(|_| AUTH_FAIL)?;
    if msg.len() < 2 {
        return Err("message too short".into());
    }
    if msg[0] != VERSION {
        return Err(format!("unsupported HC640 version {} (expected {VERSION}){}", msg[0], if msg[0] < VERSION { "; it was made by an older HC640 and can't be opened by this version" } else { "" }));
    }
    let header = 2 + kdf_params_len(msg[1], &msg[2..])?;
    let master = kdf_open(msg.get(1..header).ok_or("message too short")?, secret)?;
    if msg.len() < header + NONCE + 2 + TAG {
        return Err("message too short".into());
    }
    let nonce: [u8; NONCE] = msg[header..header + NONCE].try_into().unwrap();
    let suite = Suite::from_byte(msg[header + NONCE])?;
    let plane = Plane::from_byte(msg[header + NONCE + 1]).map_err(|_| AUTH_FAIL)?;
    let master = plane_key(&master, b"HC640 plane v1", plane);
    let sealed = msg.split_off(header + NONCE + 2);
    let mut pt = suite::open(suite, &master, &nonce, &msg, sealed).map_err(|_| AUTH_FAIL)?;
    // Checked after authentication, so the plane reported is the one the sender actually chose.
    check_plane(plane, expect)?;
    // `msg` is now exactly the envelope header that was signed.
    match pt.first() {
        Some(0) => {
            if from.is_some() {
                return Err("message is NOT signed, but a sender (--from) was required".into());
            }
            pt.remove(0);
            Ok(Opened { plaintext: pt, signer: None, verified: false, plane, suite })
        }
        Some(&kind @ (1 | 2)) => {
            let n = pq::sig_block_len(kind, &pt[1..]).map_err(|_| "malformed message payload")?;
            let message = pt.split_off(1 + n);
            let block = &pt[1..];
            let fp: [u8; pq::FP_LEN] = block[..pq::FP_LEN].try_into().unwrap();
            if let Some(pk) = from {
                pk.verify(&signed_data(&msg, &fp, &message), block)?;
            }
            Ok(Opened { plaintext: message, signer: Some(fp), verified: from.is_some(), plane, suite })
        }
        _ => Err("malformed message payload".into()),
    }
}

pub fn render(syms: &[Symbol], style: Style) -> String {
    let glyphs: String = syms.iter().map(|s| s.ch()).collect();
    match style {
        Style::Ascii => {
            use base64::Engine;
            let bytes = glyph::symbols_to_bytes(syms).expect("symbols produced by seal are valid");
            let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
            let mut out = String::from(MAGIC_ASCII);
            for (i, c) in b64.chars().enumerate() {
                if i > 0 && (i + MAGIC_ASCII.len()).is_multiple_of(76) {
                    out.push('\n');
                }
                out.push(c);
            }
            out.push('\n');
            out
        }
        Style::Text => format!("{MAGIC}{glyphs}
"),
        Style::Html => format!(
            "<!doctype html><meta charset=\"utf-8\"><title>HC640 message</title>
\
             <style>body{{background:#fff;color:#111;font-family:'Noto Sans Egyptian Hieroglyphs',serif;\
             font-size:32px;line-height:1.4;word-break:break-all;padding:16px}}</style>
\
             <p>{MAGIC}{glyphs}</p>
"
        ),
    }
}

/// Parses the text form. Whitespace (e.g. line wraps) is ignored.
/// Parses the glyph text form or the ASCII form (detected by prefix). Whitespace is ignored.
pub fn parse(input: &str) -> Result<Vec<Symbol>, String> {
    let input = input.trim();
    if let Some(body) = input.strip_prefix(MAGIC_ASCII) {
        use base64::Engine;
        let clean: String = body.chars().filter(|c| !c.is_whitespace()).collect();
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(clean)
            .map_err(|e| format!("invalid ASCII armor: {e}"))?;
        return Ok(glyph::bytes_to_symbols(&bytes));
    }
    input
        .strip_prefix(MAGIC)
        .ok_or("missing HC640: or HC640A: header")?
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| Symbol::from_char(c).ok_or_else(|| format!("unexpected character {c:?}")))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const N: [u8; NONCE] = [8u8; NONCE];
    const S: [u8; SALT] = [4u8; SALT];
    /// Cheap params so tests run fast. Real use: KdfParams::default().
    const FAST: KdfParams = KdfParams { m_cost_kib: 64, t_cost: 1, lanes: 1 };

    fn seal_key(key: &[u8; 32], pt: &[u8]) -> Vec<Symbol> {
        seal(Secret::Key(key), &N, &S, FAST, pt).unwrap()
    }

    #[test]
    fn key_roundtrip_text() {
        let key = [9u8; 32];
        let pt = b"For God so loved the world - John 3:16";
        let syms = seal_key(&key, pt);
        let parsed = parse(&render(&syms, Style::Text)).unwrap();
        assert_eq!(parsed, syms);
        let ascii = render(&syms, Style::Ascii);
        assert!(ascii.is_ascii() && ascii.lines().all(|l| l.len() <= 76));
        assert_eq!(parse(&ascii).unwrap(), syms);
        assert_eq!(key_kind(&parsed).unwrap(), KeyKind::Key);
        assert_eq!(open(Secret::Key(&key), &parsed).unwrap(), pt);
    }

    #[test]
    fn password_roundtrip() {
        let pt = b"The Lord is my shepherd";
        let syms = seal(Secret::Password(b"correct horse"), &N, &S, FAST, pt).unwrap();
        assert_eq!(key_kind(&syms).unwrap(), KeyKind::Password);
        assert_eq!(open(Secret::Password(b"correct horse"), &syms).unwrap(), pt);
        assert!(open(Secret::Password(b"wrong horse"), &syms).unwrap_err().contains("authentication failed"));
        assert!(open(Secret::Key(&[0u8; 32]), &syms).is_err());
    }

    #[test]
    fn post_quantum_roundtrip_and_tamper() {
        let sk = pq::SecretKey::generate();
        let pk = sk.public();
        let pt = b"In Him we have redemption";
        let syms = seal(Secret::Recipient(&pk), &N, &S, FAST, pt).unwrap();
        assert_eq!(key_kind(&syms).unwrap(), KeyKind::PublicKey);
        assert_eq!(open(Secret::Identity(&sk), &syms).unwrap(), pt);
        let other = pq::SecretKey::generate();
        assert!(open(Secret::Identity(&other), &syms).unwrap_err().contains("authentication failed"));
        assert!(open(Secret::Key(&[0u8; 32]), &syms).is_err());
        for i in 0..syms.len() {
            let mut t = syms.clone();
            t[i] = Symbol((t[i].0 + 1) % 640);
            assert!(open(Secret::Identity(&sk), &t).is_err(), "tamper at glyph {i} not detected");
        }
    }

    #[test]
    fn signed_messages() {
        let alice = pq::SecretKey::generate();
        let bob = pq::SecretKey::generate();
        let eve = pq::SecretKey::generate();
        for pt in [b"".as_slice(), b"Grace and peace to you"] {
            let syms = seal_signed(Secret::Recipient(&bob.public()), &N, &S, FAST, pt, Some(&alice)).unwrap();
            // Verified against Alice.
            let o = open_verified(Secret::Identity(&bob), &syms, Some(&alice.public())).unwrap();
            assert_eq!(o.plaintext, pt);
            assert!(o.verified);
            assert_eq!(o.signer, alice.public().fingerprint());
            // Claimed to be from Eve: rejected.
            assert!(open_verified(Secret::Identity(&bob), &syms, Some(&eve.public())).is_err());
            // No sender given: readable, signer reported, not marked verified.
            let o = open_verified(Secret::Identity(&bob), &syms, None).unwrap();
            assert!(!o.verified && o.signer.is_some());
        }
        // Signing works with passwords too.
        let syms = seal_signed(Secret::Password(b"pw"), &N, &S, FAST, b"hi", Some(&alice)).unwrap();
        assert!(open_verified(Secret::Password(b"pw"), &syms, Some(&alice.public())).unwrap().verified);
        // Unsigned message when a sender is required: rejected.
        let syms = seal(Secret::Password(b"pw"), &N, &S, FAST, b"hi").unwrap();
        assert!(open_verified(Secret::Password(b"pw"), &syms, Some(&alice.public())).unwrap_err().contains("NOT signed"));
    }

    /// Someone who can decrypt (Bob) re-encrypts Alice's signed message to Carol: signature must break.
    #[test]
    fn signature_bound_to_envelope() {
        let (alice, bob, carol) = (pq::SecretKey::generate(), pq::SecretKey::generate(), pq::SecretKey::generate());
        let syms = seal_signed(Secret::Recipient(&bob.public()), &N, &S, FAST, b"for Bob only", Some(&alice)).unwrap();
        // Bob extracts the raw plaintext payload (flag + sig block + message) and re-wraps it.
        let mut raw = glyph::symbols_to_bytes(&syms).unwrap();
        let header_len = 2 + pq::HEADER_LEN + NONCE + 2;
        let master = plane_key(&pq::decapsulate(&bob, &raw[2..2 + pq::HEADER_LEN]).unwrap(), b"HC640 plane v1", Plane::None);
        let sealed = raw.split_off(header_len);
        let payload = suite::open(crate::suite::DEFAULT, &master, &N, &raw, sealed).unwrap();

        let mut fwd = vec![VERSION, KDF_HYBRID_PQ];
        let (hdr, m2) = pq::encapsulate(&carol.public()).unwrap();
        fwd.extend_from_slice(&hdr);
        fwd.extend_from_slice(&N);
        fwd.push(crate::suite::DEFAULT as u8);
        fwd.push(Plane::None as u8);
        let m2 = plane_key(&m2, b"HC640 plane v1", Plane::None);
        let sealed2 = suite::seal(crate::suite::DEFAULT, &m2, &N, &fwd, payload).unwrap();
        fwd.extend_from_slice(&sealed2);
        let fwd = glyph::bytes_to_symbols(&fwd);

        let err = open_verified(Secret::Identity(&carol), &fwd, Some(&alice.public())).unwrap_err();
        assert!(err.contains("SIGNATURE INVALID"), "{err}");
    }

    #[test]
    fn ascii_armor_roundtrip_and_tamper() {
        let key = [3u8; 32];
        for len in [0usize, 1, 50, 1000] {
            let pt: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let armored = render(&seal_key(&key, &pt), Style::Ascii);
            assert_eq!(open(Secret::Key(&key), &parse(&armored).unwrap()).unwrap(), pt);
            // flip one Base64 character
            let mut chars: Vec<char> = armored.chars().collect();
            let i = MAGIC_ASCII.len() + 3;
            chars[i] = if chars[i] == 'A' { 'B' } else { 'A' };
            let bad: String = chars.into_iter().collect();
            assert!(parse(&bad).map(|s| open(Secret::Key(&key), &s)).map_or(true, |r| r.is_err()));
        }
    }

    #[test]
    fn both_suites_through_full_format() {
        let key = [6u8; 32];
        for suite in suite::ALL {
            let syms = seal_with(suite, Secret::Key(&key), &N, &S, FAST, b"Hallelujah", None).unwrap();
            let o = open_verified(Secret::Key(&key), &syms, None).unwrap();
            assert_eq!((o.plaintext.as_slice(), o.suite), (b"Hallelujah".as_slice(), suite));
        }
        // Downgrade attempts: relabel the default cascade-v4 message as any other suite -> rejected
        // (the suite byte is in the AAD).
        for other in [Suite::Hc640, Suite::Cascade, Suite::V4, Suite::XChaCha] {
            let mut raw = glyph::symbols_to_bytes(&seal_key(&key, b"x")).unwrap();
            raw[2 + NONCE] = other as u8;
            assert!(open(Secret::Key(&key), &glyph::bytes_to_symbols(&raw)).is_err());
        }
    }

    #[test]
    fn multiple_recipients() {
        let people: Vec<pq::SecretKey> = (0..3).map(|_| pq::SecretKey::generate()).collect();
        let pubs: Vec<pq::PublicKey> = people.iter().map(|k| k.public()).collect();
        let outsider = pq::SecretKey::generate();
        let syms = seal(Secret::Recipients(&pubs), &N, &S, FAST, b"to all three").unwrap();
        assert_eq!(key_kind(&syms).unwrap(), KeyKind::PublicKey);
        for p in &people {
            assert_eq!(open(Secret::Identity(p), &syms).unwrap(), b"to all three");
        }
        assert!(open(Secret::Identity(&outsider), &syms).unwrap_err().contains("not one of the recipients"));
        assert!(seal(Secret::Recipients(&[]), &N, &S, FAST, b"x").is_err());
        // Tampering with any stanza or the count is caught.
        let mut raw = glyph::symbols_to_bytes(&syms).unwrap();
        raw[2] = 2; // claim only 2 recipients
        assert!(open(Secret::Identity(&people[0]), &glyph::bytes_to_symbols(&raw)).is_err());
    }

    #[test]
    fn stanza_cannot_be_moved_to_another_message() {
        let (a, b) = (pq::SecretKey::generate(), pq::SecretKey::generate());
        let pubs = vec![a.public(), b.public()];
        let m1 = glyph::symbols_to_bytes(&seal(Secret::Recipients(&pubs), &N, &S, FAST, b"one").unwrap()).unwrap();
        let mut m2 = glyph::symbols_to_bytes(&seal(Secret::Recipients(&pubs), &N, &S, FAST, b"two").unwrap()).unwrap();
        // Copy B's stanza from message 1 into message 2.
        let st = 2 + 1 + 16 + STANZA_LEN;
        m2[st..st + STANZA_LEN].copy_from_slice(&m1[st..st + STANZA_LEN]);
        assert!(open(Secret::Identity(&b), &glyph::bytes_to_symbols(&m2)).is_err());
    }

    /// The honest limit of multi-recipient encryption without signatures: any recipient holds the
    /// file key and can rewrite the message for the others. With --sign, that's caught.
    #[test]
    fn recipient_forgery_needs_signatures_to_stop() {
        let (alice, bob, carol) = (pq::SecretKey::generate(), pq::SecretKey::generate(), pq::SecretKey::generate());
        let pubs = vec![bob.public(), carol.public()];
        let forge = |syms: &[Symbol]| {
            // Bob recovers the file key from his stanza and re-encrypts new content, same header.
            let raw = glyph::symbols_to_bytes(syms).unwrap();
            let hl = 2 + kdf_params_len(raw[1], &raw[2..]).unwrap();
            let file_key = plane_key(&kdf_open(&raw[1..hl], Secret::Identity(&bob)).unwrap(), b"HC640 plane v1", Plane::None);
            let header = raw[..hl + NONCE + 2].to_vec();
            let mut fake = header.clone();
            let sealed = suite::seal(crate::suite::DEFAULT, &file_key, &N, &header, [&[0u8][..], b"pay Bob"].concat()).unwrap();
            fake.extend_from_slice(&sealed);
            glyph::bytes_to_symbols(&fake)
        };
        // Unsigned: Carol accepts Bob's forgery. This is the documented limit.
        let unsigned = seal(Secret::Recipients(&pubs), &N, &S, FAST, b"pay Carol").unwrap();
        assert_eq!(open(Secret::Identity(&carol), &forge(&unsigned)).unwrap(), b"pay Bob");
        // Signed by Alice: Carol requiring Alice's signature rejects it.
        let signed = seal_signed(Secret::Recipients(&pubs), &N, &S, FAST, b"pay Carol", Some(&alice)).unwrap();
        assert!(open_verified(Secret::Identity(&carol), &forge(&signed), Some(&alice.public())).is_err());
        assert_eq!(open_verified(Secret::Identity(&carol), &signed, Some(&alice.public())).unwrap().plaintext, b"pay Carol");
    }

    /// The forward-secrecy property itself: once the epoch secret is gone, even the full identity
    /// key can't read the message.
    #[test]
    fn forward_secrecy_epoch_messages() {
        let alice = pq::SecretKey::generate();
        let now = 1_000_000;
        let (bundle, stored, _, _) = crate::epoch::create(&alice, now, 86400).unwrap();
        let b = crate::epoch::verify(&bundle, now + 10).unwrap();
        let syms = seal(Secret::EpochRecipient(&b), &N, &S, FAST, b"for this week only").unwrap();
        // Alice holds the epoch secret: she can read it.
        let d = std::env::temp_dir().join(format!("hc640-fs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        crate::epoch::save(&d, &b.epoch_id, &stored).unwrap();
        let held = crate::epoch::load_all(&d, &alice);
        assert_eq!(open(Secret::Keyring(&alice, &held), &syms).unwrap(), b"for this week only");
        // Epoch secret deleted (expired and pruned): the identity key alone can't read it.
        assert_eq!(crate::epoch::prune(&d, b.not_after + 1, 0), 1);
        let held = crate::epoch::load_all(&d, &alice);
        assert!(held.is_empty());
        assert!(open(Secret::Keyring(&alice, &held), &syms).unwrap_err().contains("no longer hold"));
        assert!(open(Secret::Identity(&alice), &syms).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Agile identities sign epoch bundles too (EPOCH-1 had a fixed-size identity and broke).
    #[test]
    fn epoch_bundles_from_agile_identities() {
        use crate::sig::SigId::*;
        for alice in [
            pq::SecretKey::generate_archive(),
            pq::SecretKey::generate_agile_signed(&[crate::kem::KemId::X25519, crate::kem::KemId::MlKem1024], &[Ed25519, MlDsa87]).unwrap(),
            pq::SecretKey::generate(),
        ] {
            let (bundle, _, _, _) = crate::epoch::create(&alice, 1_000_000, 86400).unwrap();
            assert!(bundle.starts_with("HC640-EPOCH-2:") && crate::epoch::is_bundle(&bundle));
            let b = crate::epoch::verify(&bundle, 1_000_000).unwrap();
            assert_eq!(b.identity.fingerprint(), alice.public().fingerprint());
            // Every byte is covered: flip one in the middle of the identity and at the end.
            use base64::Engine;
            let e = base64::engine::general_purpose::URL_SAFE_NO_PAD;
            let raw = e.decode(bundle.trim().strip_prefix("HC640-EPOCH-2:").unwrap()).unwrap();
            for at in [40, 32 + 1600 + 4 + 100, raw.len() - 1] {
                let mut r = raw.clone();
                r[at] ^= 1;
                assert!(crate::epoch::verify(&format!("HC640-EPOCH-2:{}", e.encode(&r)), 1_000_000).is_err(), "byte {at}");
            }
            // A length prefix pointing past the end, or truncation.
            let mut r = raw.clone();
            r[32 + 1600..32 + 1600 + 4].copy_from_slice(&u32::MAX.to_be_bytes());
            assert!(crate::epoch::verify(&format!("HC640-EPOCH-2:{}", e.encode(&r)), 1_000_000).is_err());
            assert!(crate::epoch::verify(&format!("HC640-EPOCH-2:{}", e.encode(&raw[..raw.len() - 1])), 1_000_000).is_err());
        }
    }

    #[test]
    fn epoch_keys_in_multi_recipient_messages() {
        let (alice, bob) = (pq::SecretKey::generate(), pq::SecretKey::generate());
        let (bundle, stored, _, _) = crate::epoch::create(&alice, 1_000_000, 86400).unwrap();
        let b = crate::epoch::verify(&bundle, 1_000_000).unwrap();
        let syms = seal(Secret::Recipients(&[b.key.clone(), bob.public()]), &N, &S, FAST, b"group").unwrap();
        let d = std::env::temp_dir().join(format!("hc640-fsm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        crate::epoch::save(&d, &b.epoch_id, &stored).unwrap();
        let held = crate::epoch::load_all(&d, &alice);
        assert_eq!(open(Secret::Keyring(&alice, &held), &syms).unwrap(), b"group");
        assert_eq!(open(Secret::Identity(&bob), &syms).unwrap(), b"group");
        assert!(open(Secret::Identity(&alice), &syms).is_err(), "alice's identity alone must not open her epoch stanza");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn salt_changes_ciphertext() {
        let a = seal(Secret::Password(b"pw"), &N, &[1u8; SALT], FAST, b"x").unwrap();
        let b = seal(Secret::Password(b"pw"), &N, &[2u8; SALT], FAST, b"x").unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn wrong_key_rejected() {
        let syms = seal_key(&[1u8; 32], b"secret");
        assert!(open(Secret::Key(&[2u8; 32]), &syms).unwrap_err().contains("authentication failed"));
    }

    #[test]
    fn any_single_glyph_change_rejected() {
        let key = [5u8; 32];
        let syms = seal_key(&key, b"Thou shalt not tamper");
        for i in 0..syms.len() {
            let mut t = syms.clone();
            t[i] = Symbol((t[i].0 + 1) % 640);
            assert!(open(Secret::Key(&key), &t).is_err(), "tamper at glyph {i} not detected");
        }
        let pw = seal(Secret::Password(b"pw"), &N, &S, FAST, b"Thou shalt not tamper").unwrap();
        for i in 0..pw.len() {
            let mut t = pw.clone();
            t[i] = Symbol((t[i].0 + 1) % 640);
            assert!(open(Secret::Password(b"pw"), &t).is_err(), "tamper at glyph {i} not detected");
        }
    }

    #[test]
    fn truncation_and_extension_rejected() {
        let key = [5u8; 32];
        let syms = seal_key(&key, b"hello");
        assert!(open(Secret::Key(&key), &syms[..syms.len() - 7]).is_err());
        let mut longer = syms.clone();
        longer.extend_from_slice(&syms[..7]);
        assert!(open(Secret::Key(&key), &longer).is_err());
    }

    fn plane_msg(plane: Plane, key: &[u8; 32]) -> Vec<Symbol> {
        seal_plane(Suite::CascadeV4, plane, Secret::Key(key), &N, &S, FAST, b"zone traffic", None).unwrap()
    }

    #[test]
    fn planes_roundtrip_and_are_reported() {
        let key = [7u8; 32];
        for p in Plane::ALL {
            let o = open_plane(Secret::Key(&key), &plane_msg(p, &key), None, Some(p)).unwrap();
            assert_eq!((o.plaintext.as_slice(), o.plane), (&b"zone traffic"[..], p));
            // Without a demand, any plane opens and says which it was.
            assert_eq!(open_verified(Secret::Key(&key), &plane_msg(p, &key), None).unwrap().plane, p);
        }
    }

    #[test]
    fn agile_key_messages() {
        let sk = pq::SecretKey::generate_archive();
        let pk = sk.public();
        let syms = seal_signed(Secret::Recipient(&pk), &N, &S, FAST, b"for the long haul", Some(&sk)).unwrap();
        let bytes = glyph::symbols_to_bytes(&syms).unwrap();
        assert_eq!(bytes[1], KDF_AGILE);
        // The CLI routes on these before decrypting; an unknown kind fails there, not here.
        assert!(matches!(key_kind(&syms), Ok(KeyKind::PublicKey)));
        assert!(matches!(kind_of_kdf_byte(KDF_AGILE), Some(KeyKind::PublicKey)));
        assert!(bytes.len() > 2 + pq::FRODO_CT_LEN);
        let o = open_verified(Secret::Identity(&sk), &syms, Some(&pk)).unwrap();
        assert_eq!(o.plaintext, b"for the long haul");
        assert!(o.verified);
        // A normal identity can't open it, and an archive key can't hide in a multi-recipient
        // message (that would silently drop its FrodoKEM layer).
        assert!(open(Secret::Identity(&pq::SecretKey::generate()), &syms).is_err());
        let other = pq::SecretKey::generate().public();
        assert!(seal(Secret::Recipients(&[pk.clone(), other]), &N, &S, FAST, b"x").unwrap_err().contains("agile"));
        // Swapping out ML-KEM: a key with X25519 + FrodoKEM only.
        let swapped = pq::SecretKey::generate_agile(&[crate::kem::KemId::X25519, crate::kem::KemId::Frodo1344]).unwrap();
        let s2 = seal(Secret::Recipient(&swapped.public()), &N, &S, FAST, b"no module lattices").unwrap();
        assert_eq!(open(Secret::Identity(&swapped), &s2).unwrap(), b"no module lattices");
        // Relabelling the key type as an ordinary PQ message fails (wrong length / wrong key).
        let mut b = bytes.clone();
        b[1] = KDF_HYBRID_PQ;
        assert!(open(Secret::Identity(&sk), &glyph::bytes_to_symbols(&b)).is_err());
    }

    #[test]
    fn agile_signed_messages() {
        use crate::sig::SigId::*;
        let bob = pq::SecretKey::generate();
        let alice = pq::SecretKey::generate_agile_signed(&[crate::kem::KemId::X25519, crate::kem::KemId::MlKem1024], &[Ed25519, MlDsa87]).unwrap();
        let ap = alice.public();
        for pt in [&b""[..], b"Romans 8:28"] {
            let syms = seal_signed(Secret::Recipient(&bob.public()), &N, &S, FAST, pt, Some(&alice)).unwrap();
            let o = open_verified(Secret::Identity(&bob), &syms, Some(&ap)).unwrap();
            assert!(o.verified && o.plaintext == pt && o.signer == ap.fingerprint());
            // No sender given: still parses the self-describing block and names the signer.
            let o = open_verified(Secret::Identity(&bob), &syms, None).unwrap();
            assert!(!o.verified && o.signer == ap.fingerprint() && o.plaintext == pt);
            // A classic key, or another agile key with the same set, is refused as the sender.
            assert!(open_verified(Secret::Identity(&bob), &syms, Some(&pq::SecretKey::generate().public())).is_err());
            let eve = pq::SecretKey::generate_agile_signed(&[crate::kem::KemId::X25519, crate::kem::KemId::MlKem1024], &[Ed25519, MlDsa87]).unwrap();
            assert!(open_verified(Secret::Identity(&bob), &syms, Some(&eve.public())).unwrap_err().contains("different key"));
        }
        // Classic signers still write payload type 1 and verify as before.
        let syms = seal_signed(Secret::Key(&[1; 32]), &N, &S, FAST, b"x", Some(&bob)).unwrap();
        assert!(open_verified(Secret::Key(&[1; 32]), &syms, Some(&bob.public())).unwrap().verified);
    }

    #[test]
    fn wrong_plane_is_refused() {
        let key = [7u8; 32];
        let red = plane_msg(Plane::Red, &key);
        let e = open_plane(Secret::Key(&key), &red, None, Some(Plane::Blue)).unwrap_err();
        assert!(e.contains("red plane") && e.contains("blue plane"), "{e}");
        // An untagged message doesn't satisfy a plane demand either.
        assert!(open_plane(Secret::Key(&key), &plane_msg(Plane::None, &key), None, Some(Plane::Red)).is_err());
    }

    #[test]
    fn relabelling_a_plane_breaks_authentication() {
        // Flip Red -> Blue in the header: different key and different AAD, so the tag fails.
        let key = [7u8; 32];
        let mut bytes = glyph::symbols_to_bytes(&plane_msg(Plane::Red, &key)).unwrap();
        let at = 2 + NONCE + 1; // version, kdf (raw: no params), nonce, suite, then plane
        assert_eq!(bytes[at], Plane::Red as u8);
        bytes[at] = Plane::Blue as u8;
        let e = open_plane(Secret::Key(&key), &glyph::bytes_to_symbols(&bytes), None, Some(Plane::Blue)).unwrap_err();
        assert!(e.contains("authentication failed"), "{e}");
        bytes[at] = 9; // undefined plane
        assert!(open(Secret::Key(&key), &glyph::bytes_to_symbols(&bytes)).is_err());
    }

    #[test]
    fn plane_keys_are_independent() {
        let m = [9u8; 32];
        let keys: Vec<_> = Plane::ALL.iter().map(|&p| plane_key(&m, b"HC640 plane v1", p)).collect();
        for i in 0..keys.len() {
            for j in i + 1..keys.len() {
                assert_ne!(keys[i], keys[j]);
            }
            assert_ne!(keys[i], m);
        }
        assert_eq!(Plane::parse("RED").unwrap(), Plane::Red);
        assert!(Plane::parse("orange").is_err());
    }
}
