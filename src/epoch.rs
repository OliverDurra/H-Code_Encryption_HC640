//! Forward secrecy with short-lived "epoch" keys (like Signal's signed prekeys).
//!
//! The owner regularly creates a new encryption-only key pair (ML-KEM-1024 + X25519) valid for a
//! few days, signs its public half with their long-term identity key (ML-DSA-65 + Ed25519), and
//! publishes the signed bundle. Senders encrypt to the epoch key. After the epoch ends (plus a
//! grace period) the owner deletes the epoch secret. From then on, messages sent to that epoch
//! cannot be decrypted by anyone, even someone who later steals the identity key and passphrase.
//!
//! Bundle (text):  "HC640-EPOCH-2:" base64url( epoch_id (16) || not_before (u64) || not_after (u64)
//!                 || epoch_pub (x25519 32 || mlkem 1568) || BE32(len) || identity_pub (len)
//!                 || signature block )
//! Signed data:    "HC640 epoch v2" || everything before the signature block.
//! The identity is length-prefixed so agile identities (any size, any signature set) fit; the
//! signature block is everything after it and must be exactly what that identity signs.
//! EPOCH-1 bundles (fixed 3584-byte classic identity, "HC640 epoch v1") are still accepted.
//!
//! Stored epoch secret (one file per epoch, sealed under a key derived from the identity):
//!   "HC640-EPOCH-SECRET-1:" base64url( epoch_id || not_after || nonce (24) || cascade(secret 96) )
//!   not_after is readable without the passphrase (authenticated as AAD), so expired epochs can
//!   be pruned without unlocking anything.

use crate::pq::{self, PublicKey, SecretKey};
use crate::suite::{self, Suite};
use base64::Engine;
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

const BUNDLE_PREFIX: &str = "HC640-EPOCH-2:";
const BUNDLE_PREFIX_V1: &str = "HC640-EPOCH-1:";
const SECRET_PREFIX: &str = "HC640-EPOCH-SECRET-2:"; // v2: HC640 cipher v3
const SIGN_LABEL: &[u8] = b"HC640 epoch v2";
const SIGN_LABEL_V1: &[u8] = b"HC640 epoch v1";
const STORE_LABEL: &[u8] = b"HC640 epoch store v1";
const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;
const ENC_PUB_LEN: usize = pq::X_LEN + pq::EK_LEN;
const ID_PUB_LEN: usize = pq::X_LEN + pq::EK_LEN + pq::ED_PUB_LEN + pq::DSA_PUB_LEN;
/// Allowed clock skew when checking that an epoch has started.
const SKEW: u64 = 600;

pub fn is_bundle(text: &str) -> bool {
    let t = text.trim();
    t.starts_with(BUNDLE_PREFIX) || t.starts_with(BUNDLE_PREFIX_V1)
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).expect("OS random number generator failed");
    b
}

/// A verified epoch bundle: who it belongs to, its validity, and the key to encrypt to.
pub struct Bundle {
    pub epoch_id: [u8; 16],
    pub not_before: u64,
    pub not_after: u64,
    pub key: PublicKey,
    pub identity: PublicKey,
}

impl std::fmt::Debug for Bundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Bundle(epoch {:02x?}, until {})", &self.epoch_id[..4], self.not_after)
    }
}

/// Creates a new epoch: returns the bundle text to publish and the secret file text to store.
pub fn create(identity: &SecretKey, now: u64, valid_secs: u64) -> Result<(String, String, [u8; 16], u64), String> {
    let esk = SecretKey::generate_encryption_only();
    let epoch_id: [u8; 16] = random();
    let not_after = now + valid_secs;
    let id_raw = identity.public().to_raw();
    let body = [
        epoch_id.as_slice(),
        &now.to_be_bytes(),
        &not_after.to_be_bytes(),
        &esk.enc_public().enc_raw(),
        &(id_raw.len() as u32).to_be_bytes(),
        &id_raw,
    ]
    .concat();
    let sig = identity.sign(&[SIGN_LABEL, &body].concat())?;
    let bundle = format!("{BUNDLE_PREFIX}{}\n", B64.encode([body.as_slice(), &sig].concat()));

    let mut sk = identity.storage_key(STORE_LABEL);
    let nonce: [u8; 24] = random();
    let head = [epoch_id.as_slice(), &not_after.to_be_bytes()].concat();
    let mut secret = esk.enc_secret_raw();
    let sealed = suite::seal(Suite::Cascade, &sk, &nonce, &[SECRET_PREFIX.as_bytes(), &head].concat(), secret.clone());
    secret.zeroize();
    sk.zeroize();
    let stored = format!("{SECRET_PREFIX}{}\n", B64.encode([head.as_slice(), &nonce, &sealed?].concat()));
    Ok((bundle, stored, epoch_id, not_after))
}

/// Parses a bundle and checks its signature against the identity inside it, and its validity window.
pub fn verify(text: &str, now: u64) -> Result<Bundle, String> {
    const WRONG_LEN: &str = "corrupt epoch key (wrong length)";
    let t = text.trim();
    let (body, v2) = match t.strip_prefix(BUNDLE_PREFIX) {
        Some(body) => (body, true),
        None => (t.strip_prefix(BUNDLE_PREFIX_V1).ok_or("not an HC640 epoch key")?, false),
    };
    let b = B64.decode(body).map_err(|_| "corrupt epoch key")?;
    let id_at = 32 + ENC_PUB_LEN;
    let (id_start, n) = if v2 {
        let len = u32::from_be_bytes(b.get(id_at..id_at + 4).ok_or(WRONG_LEN)?.try_into().unwrap()) as usize;
        (id_at + 4, (id_at + 4).checked_add(len).filter(|&n| n <= b.len()).ok_or(WRONG_LEN)?)
    } else {
        (id_at, id_at + ID_PUB_LEN)
    };
    let identity = PublicKey::from_raw(b.get(id_start..n).ok_or(WRONG_LEN)?)?;
    // The identity's own key fixes the block length: verify() rejects anything else.
    let label = if v2 { SIGN_LABEL } else { SIGN_LABEL_V1 };
    identity.verify(&[label, &b[..n]].concat(), &b[n..]).map_err(|_| "epoch key signature is INVALID: do not use it")?;
    let bundle = Bundle {
        epoch_id: b[..16].try_into().unwrap(),
        not_before: u64::from_be_bytes(b[16..24].try_into().unwrap()),
        not_after: u64::from_be_bytes(b[24..32].try_into().unwrap()),
        key: PublicKey::enc_from_raw(&b[32..32 + ENC_PUB_LEN])?,
        identity,
    };
    if bundle.not_before > now + SKEW {
        return Err("this epoch key is not valid yet (check clocks)".into());
    }
    if bundle.not_after <= now {
        return Err("this epoch key has EXPIRED: ask them for a fresh one (hc640 epoch new)".into());
    }
    Ok(bundle)
}

/// An epoch secret loaded from the local store.
pub struct Held {
    pub epoch_id: [u8; 16],
    pub not_after: u64,
    pub key: SecretKey,
}

fn parse_stored(text: &str) -> Option<([u8; 16], u64, Vec<u8>)> {
    let b = B64.decode(text.trim().strip_prefix(SECRET_PREFIX)?).ok()?;
    if b.len() < 24 + 24 {
        return None;
    }
    Some((b[..16].try_into().unwrap(), u64::from_be_bytes(b[16..24].try_into().unwrap()), b))
}

/// Directory holding one identity's epoch secrets.
pub fn dir(home: &Path, identity: &PublicKey) -> PathBuf {
    let fp = identity.fingerprint().unwrap_or([0; 32]);
    home.join("epochs").join(fp[..8].iter().map(|b| format!("{b:02x}")).collect::<String>())
}

pub fn save(dir: &Path, epoch_id: &[u8; 16], stored: &str) -> Result<PathBuf, String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    let path = dir.join(format!("{}.epoch", epoch_id.iter().map(|b| format!("{b:02x}")).collect::<String>()));
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    use std::io::Write;
    let mut f = o.open(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(stored.as_bytes()).and_then(|_| f.sync_all()).map_err(|e| e.to_string())?;
    Ok(path)
}

fn files(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir)
        .map(|d| d.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.extension().is_some_and(|x| x == "epoch")).collect())
        .unwrap_or_default()
}

/// Loads every stored epoch secret that this identity can open (including expired-but-in-grace).
pub fn load_all(dir: &Path, identity: &SecretKey) -> Vec<Held> {
    let mut sk = identity.storage_key(STORE_LABEL);
    let mut out = Vec::new();
    for p in files(dir) {
        let Ok(text) = std::fs::read_to_string(&p) else { continue };
        let Some((epoch_id, not_after, b)) = parse_stored(&text) else { continue };
        let nonce: [u8; 24] = b[24..48].try_into().unwrap();
        let aad = [SECRET_PREFIX.as_bytes(), &b[..24]].concat();
        if let Ok(mut secret) = suite::open(Suite::Cascade, &sk, &nonce, &aad, b[48..].to_vec()) {
            if let Ok(key) = SecretKey::from_enc_secret_raw(&secret) {
                out.push(Held { epoch_id, not_after, key });
            }
            secret.zeroize();
        }
    }
    sk.zeroize();
    out
}

/// Securely deletes epoch secrets whose epoch ended more than `keep_secs` ago. This deletion is
/// what provides forward secrecy. Returns how many were deleted. No passphrase needed.
pub fn prune(dir: &Path, now: u64, keep_secs: u64) -> usize {
    let mut n = 0;
    for p in files(dir) {
        let Ok(text) = std::fs::read_to_string(&p) else { continue };
        let Some((_, not_after, _)) = parse_stored(&text) else { continue };
        if not_after.saturating_add(keep_secs) <= now && shred(&p).is_ok() {
            n += 1;
        }
    }
    n
}

/// Overwrite with zeros, sync, then unlink. Best effort: SSD wear-levelling, filesystem journals,
/// snapshots and backups can still hold old copies.
pub fn shred(p: &Path) -> std::io::Result<()> {
    use std::io::Write;
    let len = std::fs::metadata(p)?.len() as usize;
    let mut f = std::fs::OpenOptions::new().write(true).open(p)?;
    f.write_all(&vec![0u8; len])?;
    f.sync_all()?;
    drop(f);
    std::fs::remove_file(p)
}

/// (epoch_id, not_after) of every stored epoch, readable without a passphrase.
pub fn list(dir: &Path) -> Vec<([u8; 16], u64)> {
    let mut v: Vec<_> = files(dir)
        .iter()
        .filter_map(|p| std::fs::read_to_string(p).ok().and_then(|t| parse_stored(&t)).map(|(i, a, _)| (i, a)))
        .collect();
    v.sort_by_key(|x| x.1);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("hc640-epoch-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn bundle_sign_verify_and_expiry() {
        let alice = SecretKey::generate();
        let (bundle, _, id, na) = create(&alice, 1_000_000, 7 * 86400).unwrap();
        let b = verify(&bundle, 1_000_000 + 3600).unwrap();
        assert_eq!((b.epoch_id, b.not_after), (id, na));
        assert_eq!(b.identity.fingerprint(), alice.public().fingerprint());
        assert!(verify(&bundle, na).unwrap_err().contains("EXPIRED"));
        assert!(verify(&bundle, 1_000_000 - 2 * SKEW).unwrap_err().contains("not valid yet"));
    }

    #[test]
    fn tampered_or_resigned_bundle_rejected() {
        let alice = SecretKey::generate();
        let eve = SecretKey::generate();
        let (bundle, _, _, _) = create(&alice, 1_000_000, 86400).unwrap();
        let mut raw = B64.decode(bundle.trim().strip_prefix(BUNDLE_PREFIX).unwrap()).unwrap();
        // Swap in Eve's epoch key but keep Alice's identity + signature: must fail.
        let eve_epoch = SecretKey::generate_encryption_only().enc_public().enc_raw();
        raw[32..32 + ENC_PUB_LEN].copy_from_slice(&eve_epoch);
        let forged = format!("{BUNDLE_PREFIX}{}", B64.encode(&raw));
        assert!(verify(&forged, 1_000_000).unwrap_err().contains("INVALID"));
        // Extend the expiry: must fail.
        let mut raw2 = B64.decode(bundle.trim().strip_prefix(BUNDLE_PREFIX).unwrap()).unwrap();
        raw2[24..32].copy_from_slice(&u64::MAX.to_be_bytes());
        assert!(verify(&format!("{BUNDLE_PREFIX}{}", B64.encode(&raw2)), 1_000_000).is_err());
        // Eve signs her own bundle: valid, but it names EVE's identity (the trust check catches that).
        let (eb, _, _, _) = create(&eve, 1_000_000, 86400).unwrap();
        assert_eq!(verify(&eb, 1_000_000).unwrap().identity.fingerprint(), eve.public().fingerprint());
    }

    #[test]
    fn store_load_and_prune() {
        let alice = SecretKey::generate();
        let d = tmpdir("store");
        let (_, s1, id1, na1) = create(&alice, 1_000_000, 86400).unwrap();
        let (_, s2, id2, _) = create(&alice, 2_000_000, 86400).unwrap();
        save(&d, &id1, &s1).unwrap();
        save(&d, &id2, &s2).unwrap();
        assert_eq!(load_all(&d, &alice).len(), 2);
        assert!(load_all(&d, &SecretKey::generate()).is_empty(), "another identity must not open them");
        // Prune just after epoch 1 ends + 1 day grace: only epoch 1 goes.
        assert_eq!(prune(&d, na1 + 86400, 86400), 1);
        let left = load_all(&d, &alice);
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].epoch_id, id2);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
