//! HC640 message container and renderers.
//!
//! Binary (v5):
//!   version (1) || kdf (1) || [kdf params] || nonce (12) || ciphertext || tag (32)
//!
//! Plaintext inside the ciphertext:
//!   0x00 || message                                (unsigned)
//!   0x01 || signature block (3405) || message      (signed, hybrid ML-DSA-65 + Ed25519)
//!
//! Signed data = envelope header (everything before the ciphertext) || signer fingerprint || message.
//! Binding the header ties the signature to this exact envelope (incl. the recipient's KEM
//! ciphertext), so a signed message can't be re-encrypted to someone else unnoticed.
//!
//!   kdf = 0  raw 256-bit key, no params
//!   kdf = 1  Argon2id password key: m_cost KiB (u32 BE) || t_cost (u32 BE) || lanes (1) || salt (16)
//!   kdf = 2  post-quantum public key (hybrid ML-KEM-768 + X25519): eph_x25519 (32) || mlkem_ct (1088)
//!
//! Everything before the tag (including the KDF params) is covered by the MAC.
//!
//! Tamper detection: encrypt-then-MAC with HMAC-SHA256, checked in constant time
//! *before* anything is decrypted. Subkeys from the 256-bit master key:
//!   enc_key = HMAC-SHA256(master, "HC640 v3 enc")
//!   mac_key = HMAC-SHA256(master, "HC640 v3 mac")
//!
//! Then the binary is glyph-encoded and rendered as:
//!   text  — "HC640:" followed by hieroglyphs
//!   html  — a standalone page showing the same text large (view / print)

use crate::cipher::{Hc640, KEY};
use crate::ctr::{self, NONCE};
use crate::glyph::{self, Symbol};
use crate::pq;
use argon2::{Algorithm, Argon2, Params, Version};
use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

pub const MAGIC: &str = "HC640:";
pub const VERSION: u8 = 5; // v5: cipher v2 (cryptanalysis fixes)
pub const TAG: usize = 32;
pub const SALT: usize = 16;

const KDF_RAW: u8 = 0;
const KDF_ARGON2ID: u8 = 1;
const KDF_HYBRID_PQ: u8 = 2;
const ARGON_PARAMS_LEN: usize = 4 + 4 + 1 + SALT;

/// Upper bounds accepted when *decrypting*, so a hostile message can't make us
/// allocate huge memory or spin for minutes.
const MAX_M_COST_KIB: u32 = 1 << 20; // 1 GiB
const MAX_T_COST: u32 = 16;
const MAX_LANES: u8 = 16;

#[derive(Clone, Copy)]
pub enum Style {
    Text,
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

/// How the caller supplies the secret.
pub enum Secret<'a> {
    Key(&'a [u8; KEY]),
    Password(&'a [u8]),
    /// Encrypt to someone's post-quantum public key.
    Recipient(&'a pq::PublicKey),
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

fn hmac(key: &[u8], data: &[u8]) -> HmacSha256 {
    let mut m = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    m.update(data);
    m
}

fn derive_subkeys(master: &[u8; KEY]) -> ([u8; KEY], [u8; KEY]) {
    let enc = hmac(master, b"HC640 v3 enc").finalize().into_bytes().into();
    let mac = hmac(master, b"HC640 v3 mac").finalize().into_bytes().into();
    (enc, mac)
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

pub fn seal_signed(
    secret: Secret,
    nonce: &[u8; NONCE],
    salt: &[u8; SALT],
    kdf: KdfParams,
    plaintext: &[u8],
    signer: Option<&pq::SecretKey>,
) -> Result<Vec<Symbol>, String> {
    let mut msg = vec![VERSION];
    let master = match secret {
        Secret::Key(k) => {
            msg.push(KDF_RAW);
            *k
        }
        Secret::Password(pw) => {
            msg.push(KDF_ARGON2ID);
            msg.extend_from_slice(&kdf.m_cost_kib.to_be_bytes());
            msg.extend_from_slice(&kdf.t_cost.to_be_bytes());
            msg.push(kdf.lanes);
            msg.extend_from_slice(salt);
            password_to_key(pw, salt, kdf)?
        }
        Secret::Recipient(pk) => {
            msg.push(KDF_HYBRID_PQ);
            let (header, master) = pq::encapsulate(pk)?;
            msg.extend_from_slice(&header);
            master
        }
        Secret::Identity(_) => return Err("encrypt to a public key, not with a secret key".into()),
    };
    let (enc, mac) = derive_subkeys(&master);
    msg.extend_from_slice(nonce);
    let body = msg.len();
    match signer {
        None => msg.push(0),
        Some(sk) => {
            let fp = sk.public().fingerprint().ok_or("signing key file has no signing keys")?;
            let block = sk.sign(&signed_data(&msg, &fp, plaintext))?;
            msg.push(1);
            msg.extend_from_slice(&block);
        }
    }
    msg.extend_from_slice(plaintext);
    ctr::apply(&Hc640::new(&enc), nonce, &mut msg[body..]);
    let tag = hmac(&mac, &msg).finalize().into_bytes();
    msg.extend_from_slice(&tag);
    Ok(glyph::bytes_to_symbols(&msg))
}

pub fn key_kind(syms: &[Symbol]) -> Result<KeyKind, String> {
    let msg = glyph::symbols_to_bytes(syms)?;
    match msg.get(..2) {
        Some([VERSION, KDF_RAW]) => Ok(KeyKind::Key),
        Some([VERSION, KDF_ARGON2ID]) => Ok(KeyKind::Password),
        Some([VERSION, KDF_HYBRID_PQ]) => Ok(KeyKind::PublicKey),
        Some([VERSION, k]) => Err(format!("unknown key type {k}")),
        Some([v, _]) => Err(format!("unsupported HC640 version {v} (expected {VERSION})")),
        _ => Err("message too short".into()),
    }
}

fn signed_data(header: &[u8], fp: &[u8], message: &[u8]) -> Vec<u8> {
    [header, fp, message].concat()
}

/// Opens without checking who signed it. Use `open_verified` to require a sender.
pub fn open(secret: Secret, syms: &[Symbol]) -> Result<Vec<u8>, String> {
    open_verified(secret, syms, None).map(|o| o.plaintext)
}

/// Opens a message. With `from`, the message MUST be signed by that key or this fails.
pub fn open_verified(secret: Secret, syms: &[Symbol], from: Option<&pq::PublicKey>) -> Result<Opened, String> {
    const AUTH_FAIL: &str = "authentication failed: wrong key/password or message was tampered with";
    let mut msg = glyph::symbols_to_bytes(syms).map_err(|_| AUTH_FAIL)?;
    if msg.len() < 2 {
        return Err("message too short".into());
    }
    if msg[0] != VERSION {
        return Err(format!("unsupported HC640 version {} (expected {VERSION})", msg[0]));
    }
    let (master, header) = match (msg[1], secret) {
        (KDF_RAW, Secret::Key(k)) => (*k, 2),
        (KDF_ARGON2ID, Secret::Password(pw)) => {
            let p = msg.get(2..2 + ARGON_PARAMS_LEN).ok_or("message too short")?;
            let kdf = KdfParams {
                m_cost_kib: u32::from_be_bytes(p[0..4].try_into().unwrap()),
                t_cost: u32::from_be_bytes(p[4..8].try_into().unwrap()),
                lanes: p[8],
            };
            if kdf.m_cost_kib > MAX_M_COST_KIB || kdf.t_cost > MAX_T_COST || kdf.lanes > MAX_LANES {
                return Err("message asks for unreasonably expensive password hashing; refusing".into());
            }
            let salt: [u8; SALT] = p[9..].try_into().unwrap();
            (password_to_key(pw, &salt, kdf)?, 2 + ARGON_PARAMS_LEN)
        }
        (KDF_HYBRID_PQ, Secret::Identity(sk)) => {
            let h = msg.get(2..2 + pq::HEADER_LEN).ok_or("message too short")?;
            (pq::decapsulate(sk, h)?, 2 + pq::HEADER_LEN)
        }
        (KDF_RAW, _) => return Err("this message was encrypted with a key; use --key".into()),
        (KDF_ARGON2ID, _) => return Err("this message was encrypted with a password; use --password".into()),
        (KDF_HYBRID_PQ, _) => return Err("this message was encrypted to a public key; use --identity".into()),
        (k, _) => return Err(format!("unknown key type {k}")),
    };
    if msg.len() < header + NONCE + TAG {
        return Err("message too short".into());
    }
    let (enc, mac) = derive_subkeys(&master);
    let tag = msg.split_off(msg.len() - TAG);
    hmac(&mac, &msg).verify_slice(&tag).map_err(|_| AUTH_FAIL)?;

    let nonce: [u8; NONCE] = msg[header..header + NONCE].try_into().unwrap();
    let mut pt = msg.split_off(header + NONCE);
    ctr::apply(&Hc640::new(&enc), &nonce, &mut pt);
    // `msg` is now exactly the envelope header that was signed.
    match pt.first() {
        Some(0) => {
            if from.is_some() {
                return Err("message is NOT signed, but a sender (--from) was required".into());
            }
            pt.remove(0);
            Ok(Opened { plaintext: pt, signer: None, verified: false })
        }
        Some(1) if pt.len() > pq::SIG_BLOCK_LEN => {
            let message = pt.split_off(1 + pq::SIG_BLOCK_LEN);
            let block = &pt[1..];
            let fp: [u8; pq::FP_LEN] = block[..pq::FP_LEN].try_into().unwrap();
            if let Some(pk) = from {
                pk.verify(&signed_data(&msg, &fp, &message), block)?;
            }
            Ok(Opened { plaintext: message, signer: Some(fp), verified: from.is_some() })
        }
        _ => Err("malformed message payload".into()),
    }
}

pub fn render(syms: &[Symbol], style: Style) -> String {
    let glyphs: String = syms.iter().map(|s| s.ch()).collect();
    match style {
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
pub fn parse(input: &str) -> Result<Vec<Symbol>, String> {
    input
        .trim()
        .strip_prefix(MAGIC)
        .ok_or("missing HC640: header")?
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
        let header_len = 2 + pq::HEADER_LEN + NONCE;
        let master = pq::decapsulate(&bob, &raw[2..2 + pq::HEADER_LEN]).unwrap();
        let (enc, _) = derive_subkeys(&master);
        let tag_at = raw.len() - TAG;
        ctr::apply(&Hc640::new(&enc), &N, &mut raw[header_len..tag_at]);
        let payload = raw[header_len..tag_at].to_vec();

        let mut fwd = vec![VERSION, KDF_HYBRID_PQ];
        let (hdr, m2) = pq::encapsulate(&carol.public()).unwrap();
        fwd.extend_from_slice(&hdr);
        fwd.extend_from_slice(&N);
        let body = fwd.len();
        fwd.extend_from_slice(&payload);
        let (enc2, mac2) = derive_subkeys(&m2);
        ctr::apply(&Hc640::new(&enc2), &N, &mut fwd[body..]);
        let tag = hmac(&mac2, &fwd).finalize().into_bytes();
        fwd.extend_from_slice(&tag);
        let fwd = glyph::bytes_to_symbols(&fwd);

        let err = open_verified(Secret::Identity(&carol), &fwd, Some(&alice.public())).unwrap_err();
        assert!(err.contains("SIGNATURE INVALID"), "{err}");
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
}
