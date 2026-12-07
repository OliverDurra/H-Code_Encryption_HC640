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
//! Rollback: a sender remembers, per identity, the newest epoch it has used (by `not_before`, which
//! is the epoch's creation time) and refuses an older one. Newer epochs therefore supersede older
//! ones for any sender that has seen them. A sender that has never seen the newer epoch can't tell.
//!
//! Revocation (text):  "HC640-REVOKE-1:" base64url( kind (1) || issued (u64) || target (16)
//!                     || BE32(len) || identity_pub (len) || signature block )
//! Signed data:        "HC640 epoch revoke v1" || everything before the signature block.
//!   kind 1: revoke the epoch whose epoch_id = target.
//!   kind 2: revoke every epoch of this identity with not_before < issued (target all zero).
//!   kind 3: revoke the identity itself: refuse its epochs and its long-term key (target all zero).
//! A revocation never expires. Senders import it and keep it in their local state; there is no
//! online directory, so it reaches only the senders it is given to.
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
const REVOKE_PREFIX: &str = "HC640-REVOKE-1:";
const REVOKE_LABEL: &[u8] = b"HC640 epoch revoke v1";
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
    let bundle = verify_signature(text)?;
    if bundle.not_before > now + SKEW {
        return Err("this epoch key is not valid yet (check clocks)".into());
    }
    if bundle.not_after <= now {
        return Err("this epoch key has EXPIRED: ask them for a fresh one (hc640 epoch new)".into());
    }
    Ok(bundle)
}

/// Parses a bundle and checks only its signature, not its validity window (to revoke it, say).
pub fn verify_signature(text: &str) -> Result<Bundle, String> {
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
    Ok(bundle)
}

/// What a revocation withdraws.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Revoke {
    /// One epoch, by its epoch_id.
    Epoch([u8; 16]),
    /// Every epoch created before the revocation was issued.
    Before,
    /// The identity key itself, and with it every epoch.
    Identity,
}

/// A verified revocation statement.
pub struct Revocation {
    pub what: Revoke,
    pub issued: u64,
    pub identity: PublicKey,
}

impl std::fmt::Debug for Revocation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Revocation({:?}, issued {})", self.what, self.issued)
    }
}

impl Revocation {
    pub fn fingerprint(&self) -> [u8; 32] {
        self.identity.fingerprint().expect("verified revocations have a signing identity")
    }
}

pub fn is_revocation(text: &str) -> bool {
    text.trim().starts_with(REVOKE_PREFIX)
}

/// Signs a revocation with the identity key.
pub fn revoke(identity: &SecretKey, what: Revoke, now: u64) -> Result<String, String> {
    let (kind, target) = match what {
        Revoke::Epoch(id) => (1u8, id),
        Revoke::Before => (2, [0; 16]),
        Revoke::Identity => (3, [0; 16]),
    };
    let id_raw = identity.public().to_raw();
    let body = [&[kind][..], &now.to_be_bytes(), &target, &(id_raw.len() as u32).to_be_bytes(), &id_raw].concat();
    let sig = identity.sign(&[REVOKE_LABEL, &body].concat())?;
    Ok(format!("{REVOKE_PREFIX}{}\n", B64.encode([body.as_slice(), &sig].concat())))
}

/// Parses a revocation and checks its signature against the identity inside it.
pub fn verify_revocation(text: &str) -> Result<Revocation, String> {
    const BAD: &str = "corrupt revocation";
    let b = B64.decode(text.trim().strip_prefix(REVOKE_PREFIX).ok_or("not an HC640 revocation")?).map_err(|_| BAD)?;
    let len = u32::from_be_bytes(b.get(25..29).ok_or(BAD)?.try_into().unwrap()) as usize;
    let n = 29usize.checked_add(len).filter(|&n| n <= b.len()).ok_or(BAD)?;
    let identity = PublicKey::from_raw(&b[29..n])?;
    identity.verify(&[REVOKE_LABEL, &b[..n]].concat(), &b[n..]).map_err(|_| "revocation signature is INVALID: ignore it")?;
    let target: [u8; 16] = b[9..25].try_into().unwrap();
    let what = match b[0] {
        1 => Revoke::Epoch(target),
        2 | 3 if target != [0; 16] => return Err(BAD.into()),
        2 => Revoke::Before,
        3 => Revoke::Identity,
        _ => return Err("unknown revocation kind".into()),
    };
    Ok(Revocation { what, issued: u64::from_be_bytes(b[1..9].try_into().unwrap()), identity })
}

/// A sender's memory of epochs it has used and revocations it has imported: one plain-text file,
/// appended to, never rewritten. Lines:
///   seen <fp> <not_before> <epoch_id>     revoke-epoch <fp> <epoch_id>
///   revoke-before <fp> <time>             revoke-identity <fp>
pub struct SenderState {
    path: PathBuf,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl SenderState {
    pub fn at(path: PathBuf) -> Self {
        SenderState { path }
    }

    fn lines_for(&self, fp: &[u8; 32]) -> Vec<Vec<String>> {
        let want = hex(fp);
        std::fs::read_to_string(&self.path)
            .unwrap_or_default()
            .lines()
            .map(|l| l.split_whitespace().map(str::to_string).collect::<Vec<_>>())
            .filter(|w| w.len() >= 2 && w[1] == want)
            .collect()
    }

    fn append(&self, line: &str) -> Result<(), String> {
        use std::io::Write;
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(&self.path).map_err(|e| format!("{}: {e}", self.path.display()))?;
        writeln!(f, "{line}").and_then(|_| f.sync_all()).map_err(|e| e.to_string())
    }

    /// True if the identity with this fingerprint was revoked by its owner.
    pub fn identity_revoked(&self, fp: &[u8; 32]) -> bool {
        self.lines_for(fp).iter().any(|w| w[0] == "revoke-identity")
    }

    /// Records a verified revocation.
    pub fn import(&self, r: &Revocation) -> Result<(), String> {
        let fp = hex(&r.fingerprint());
        self.append(&match r.what {
            Revoke::Epoch(id) => format!("revoke-epoch {fp} {}", hex(&id)),
            Revoke::Before => format!("revoke-before {fp} {}", r.issued),
            Revoke::Identity => format!("revoke-identity {fp}"),
        })
    }

    /// Refuses a revoked epoch, an epoch of a revoked identity, or an epoch older than the newest one
    /// already used for that identity (rollback). Otherwise records it as seen.
    pub fn accept(&self, b: &Bundle) -> Result<(), String> {
        let fp = b.identity.fingerprint().ok_or("epoch identity has no fingerprint")?;
        let id = hex(&b.epoch_id);
        let (mut newest, mut seen): (Option<u64>, bool) = (None, false);
        for w in self.lines_for(&fp) {
            match (w[0].as_str(), w.get(2), w.get(3)) {
                ("revoke-identity", _, _) => return Err("this identity was REVOKED by its owner: do not use it".into()),
                ("revoke-epoch", Some(e), _) if *e == id => return Err("this epoch key was REVOKED by its owner: ask them for a fresh one".into()),
                ("revoke-before", Some(t), _) if t.parse::<u64>().is_ok_and(|t| b.not_before < t) => {
                    return Err("this epoch key was REVOKED by its owner (every epoch before a newer one): ask them for a fresh one".into())
                }
                ("seen", Some(t), Some(e)) => {
                    if let Ok(t) = t.parse::<u64>() {
                        seen |= *e == id;
                        newest = newest.max(Some(t));
                    }
                }
                _ => {}
            }
        }
        if newest.is_some_and(|t| b.not_before < t) {
            return Err("this epoch key is OLDER than one you've already used for this person (possible rollback): ask them for their current one".into());
        }
        if seen {
            return Ok(());
        }
        self.append(&format!("seen {} {} {id}", hex(&fp), b.not_before))
    }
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
    fn revocations_sign_verify_and_reject_tampering() {
        let alice = SecretKey::generate();
        for what in [Revoke::Epoch([7; 16]), Revoke::Before, Revoke::Identity] {
            let r = verify_revocation(&revoke(&alice, what, 5_000).unwrap()).unwrap();
            assert_eq!((r.what, r.issued, r.fingerprint()), (what, 5_000, alice.public().fingerprint().unwrap()));
        }
        let text = revoke(&alice, Revoke::Epoch([7; 16]), 5_000).unwrap();
        let raw = B64.decode(text.trim().strip_prefix(REVOKE_PREFIX).unwrap()).unwrap();
        // Any changed byte (kind, time, target, identity, signature) is refused.
        for at in [0, 1, 9, 24, 29, raw.len() - 1] {
            let mut r = raw.clone();
            r[at] ^= 1;
            assert!(verify_revocation(&format!("{REVOKE_PREFIX}{}", B64.encode(&r))).is_err(), "byte {at}");
        }
        // Kinds 2 and 3 must have a zero target (one encoding each), even when correctly signed.
        let id_raw = alice.public().to_raw();
        let body = [&[2u8][..], &5_000u64.to_be_bytes(), &[1; 16], &(id_raw.len() as u32).to_be_bytes(), &id_raw].concat();
        let sig = alice.sign(&[REVOKE_LABEL, &body].concat()).unwrap();
        assert!(verify_revocation(&format!("{REVOKE_PREFIX}{}", B64.encode([body, sig].concat()))).is_err());
        // An epoch bundle's signature is not accepted as a revocation's, or the reverse.
        let (bundle, _, _, _) = create(&alice, 1_000_000, 86400).unwrap();
        assert!(verify_revocation(&bundle.replace(BUNDLE_PREFIX, REVOKE_PREFIX)).is_err());
        assert!(verify(&text.replace(REVOKE_PREFIX, BUNDLE_PREFIX), 1_000_000).is_err());
    }

    #[test]
    fn sender_state_refuses_rollback_and_revoked_epochs() {
        let alice = SecretKey::generate();
        let bob = SecretKey::generate();
        let d = tmpdir("state");
        let st = SenderState::at(d.join("epoch-state"));
        let now = 10_000_000;
        let (old, _, old_id, _) = create(&alice, now, 7 * 86400).unwrap();
        let (new, _, _, _) = create(&alice, now + 3600, 7 * 86400).unwrap();
        let (old, new) = (verify(&old, now + 7200).unwrap(), verify(&new, now + 7200).unwrap());
        // Old then new is fine; once the new one is used, the old one is refused (rollback).
        st.accept(&old).unwrap();
        st.accept(&new).unwrap();
        st.accept(&new).unwrap();
        assert!(st.accept(&old).unwrap_err().contains("OLDER"));
        // Another identity's state is separate.
        let (b, _, _, _) = create(&bob, now, 86400).unwrap();
        st.accept(&verify(&b, now + 10).unwrap()).unwrap();
        // Revoking one epoch.
        let st2 = SenderState::at(d.join("state2"));
        st2.import(&verify_revocation(&revoke(&alice, Revoke::Epoch(old_id), now).unwrap()).unwrap()).unwrap();
        assert!(st2.accept(&old).unwrap_err().contains("REVOKED"));
        st2.accept(&new).unwrap();
        // Revoking everything before a time: older epochs refused, newer ones accepted.
        let st3 = SenderState::at(d.join("state3"));
        st3.import(&verify_revocation(&revoke(&alice, Revoke::Before, now + 1).unwrap()).unwrap()).unwrap();
        assert!(st3.accept(&old).unwrap_err().contains("REVOKED"));
        st3.accept(&new).unwrap();
        // Revoking the identity: every epoch refused, and the identity is reported revoked.
        let st4 = SenderState::at(d.join("state4"));
        st4.import(&verify_revocation(&revoke(&alice, Revoke::Identity, now).unwrap()).unwrap()).unwrap();
        assert!(st4.accept(&new).unwrap_err().contains("REVOKED"));
        assert!(st4.identity_revoked(&alice.public().fingerprint().unwrap()));
        assert!(!st4.identity_revoked(&bob.public().fingerprint().unwrap()));
        std::fs::remove_dir_all(&d).unwrap();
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
