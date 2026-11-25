//! Pairing and live challenge-response with a duress answer ("hotel key cards").
//!
//! A pairing is a random 32-byte secret shared by exactly two keys, like a key card coded for one
//! guest and one room. It is bound to both key fingerprints and has an expiry. Re-pairing or
//! changing either key makes the old pairing useless.
//!
//! Live check (fresh every time):
//!   challenger: 4 random words (~37 bits), spoken aloud
//!   responder:  answer = 4 words from HMAC(K_ans, pair_id || responder_fp || challenge)
//!   duress:     a second valid answer from HMAC(K_duress(responder), pair_id || challenge);
//!               the challenger's tool recognises it as "I am being coerced".
//!
//! Local storage of each side's pairing record has two slots:
//!   N: (normal) sealed under a key derived from the user's .sec (needs the key passphrase)
//!   D: (duress) sealed under Argon2id(duress passphrase); holds only what's needed for the duress answer
//! `respond` tries the typed passphrase on both slots, always doing both Argon2id runs, so the normal
//! and duress paths take the same time and print the same thing.

use crate::format::{password_to_key, KdfParams};
use crate::glyph::Symbol;
use crate::pq::FP_LEN;
use crate::suite::{self, Suite};
use crate::words;
use base64::Engine;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroize;

const INVITE_MAGIC: &[u8; 12] = b"HC640-PAIR-1";
const RECORD_AAD: &[u8] = b"HC640 pair record v2"; // v2: HC640 cipher v3
const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

pub const WORDS: usize = 4;

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).expect("OS random number generator failed");
    b
}

fn h(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = Hmac::<Sha256>::new_from_slice(key).expect("any key length");
    for p in parts {
        m.update(&(p.len() as u32).to_be_bytes());
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

fn challenge_bytes(c: &[Symbol]) -> Vec<u8> {
    c.iter().flat_map(|s| s.0.to_be_bytes()).collect()
}

/// Fresh random challenge: 4 uniform glyphs (rejection sampling).
pub fn new_challenge() -> Vec<Symbol> {
    let mut out = Vec::new();
    while out.len() < WORDS {
        let b: [u8; 2] = random();
        let v = u16::from_be_bytes(b) & 0x3FF; // 0..1023
        if v < 640 {
            out.push(Symbol(v));
        }
    }
    out
}

pub fn normal_answer(secret: &[u8; 32], pair_id: &[u8; 16], responder: &[u8; FP_LEN], challenge: &[Symbol]) -> Vec<Symbol> {
    let k = h(secret, &[b"HC640 live answer key v1"]);
    words::glyphs_of(&h(&k, &[pair_id, responder, &challenge_bytes(challenge)]), WORDS)
}

pub fn duress_key(secret: &[u8; 32], responder: &[u8; FP_LEN]) -> [u8; 32] {
    h(secret, &[b"HC640 duress key v1", responder])
}

pub fn duress_answer(dk: &[u8; 32], pair_id: &[u8; 16], challenge: &[Symbol]) -> Vec<Symbol> {
    words::glyphs_of(&h(dk, &[b"HC640 live duress v1", pair_id, &challenge_bytes(challenge)]), WORDS)
}

/// Sent once from initiator to responder inside a signed, encrypted HC640 message.
pub struct Invite {
    pub pair_id: [u8; 16],
    pub secret: [u8; 32],
    pub created: u64,
    pub expires: u64,
    pub initiator: [u8; FP_LEN],
    pub responder: [u8; FP_LEN],
}

impl Drop for Invite {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl Invite {
    pub fn new(initiator: [u8; FP_LEN], responder: [u8; FP_LEN], valid_secs: u64) -> Self {
        let created = now();
        Invite { pair_id: random(), secret: random(), created, expires: created + valid_secs, initiator, responder }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        [
            INVITE_MAGIC.as_slice(),
            &self.pair_id,
            &self.secret,
            &self.created.to_be_bytes(),
            &self.expires.to_be_bytes(),
            &self.initiator,
            &self.responder,
        ]
        .concat()
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, String> {
        if b.len() != 12 + 16 + 32 + 8 + 8 + 32 + 32 || &b[..12] != INVITE_MAGIC {
            return Err("not an HC640 pairing invitation".into());
        }
        Ok(Invite {
            pair_id: b[12..28].try_into().unwrap(),
            secret: b[28..60].try_into().unwrap(),
            created: u64::from_be_bytes(b[60..68].try_into().unwrap()),
            expires: u64::from_be_bytes(b[68..76].try_into().unwrap()),
            initiator: b[76..108].try_into().unwrap(),
            responder: b[108..140].try_into().unwrap(),
        })
    }
}

/// One side's pairing record.
pub struct Record {
    pub pair_id: [u8; 16],
    pub secret: [u8; 32],
    pub created: u64,
    pub expires: u64,
    pub me: [u8; FP_LEN],
    pub peer: [u8; FP_LEN],
}

impl Drop for Record {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

/// What the duress slot holds: enough to produce the duress answer, nothing more.
pub struct DuressSlot {
    pub pair_id: [u8; 16],
    pub key: [u8; 32],
    pub expires: u64,
    pub me: [u8; FP_LEN],
}

impl Drop for DuressSlot {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

fn aad(name: &str, slot: &[u8], extra: &[u8]) -> Vec<u8> {
    [RECORD_AAD, name.as_bytes(), b"\0", slot, extra].concat()
}

/// Serialise a record: line "N:" (sealed by `store_key`) and line "D:" (sealed by Argon2id(duress_pass)).
pub fn save(name: &str, r: &Record, store_key: &[u8; 32], duress_pass: &[u8], kdf: KdfParams) -> Result<String, String> {
    if duress_pass.is_empty() {
        return Err("empty duress passphrase".into());
    }
    let mut normal = [r.pair_id.as_slice(), &r.secret, &r.created.to_be_bytes(), &r.expires.to_be_bytes(), &r.me, &r.peer].concat();
    let n_nonce: [u8; 24] = random();
    let n_sealed = suite::seal(Suite::Cascade, store_key, &n_nonce, &aad(name, b"N", &[]), normal.clone());
    normal.zeroize();

    let salt: [u8; 16] = random();
    let d_nonce: [u8; 24] = random();
    let mut params = Vec::new();
    params.extend_from_slice(&kdf.m_cost_kib.to_be_bytes());
    params.extend_from_slice(&kdf.t_cost.to_be_bytes());
    params.push(kdf.lanes);
    params.extend_from_slice(&salt);
    let mut dkey = duress_key(&r.secret, &r.me);
    let mut dplain = [r.pair_id.as_slice(), &dkey, &r.expires.to_be_bytes(), &r.me].concat();
    let mut wrap = password_to_key(duress_pass, &salt, kdf)?;
    let d_sealed = suite::seal(Suite::Cascade, &wrap, &d_nonce, &aad(name, b"D", &params), dplain.clone());
    wrap.zeroize();
    dkey.zeroize();
    dplain.zeroize();

    Ok(format!(
        "N:{}\nD:{}\n",
        B64.encode([n_nonce.as_slice(), &n_sealed?].concat()),
        B64.encode([params.as_slice(), &d_nonce, &d_sealed?].concat())
    ))
}

fn line(text: &str, tag: &str) -> Result<Vec<u8>, String> {
    let l = text.lines().find_map(|l| l.strip_prefix(tag)).ok_or("corrupt pairing record")?;
    B64.decode(l.trim()).map_err(|_| "corrupt pairing record".to_string())
}

pub fn open_normal(name: &str, text: &str, store_key: &[u8; 32]) -> Result<Record, String> {
    let b = line(text, "N:")?;
    if b.len() < 24 {
        return Err("corrupt pairing record".into());
    }
    let nonce: [u8; 24] = b[..24].try_into().unwrap();
    let mut p = suite::open(Suite::Cascade, store_key, &nonce, &aad(name, b"N", &[]), b[24..].to_vec())
        .map_err(|_| "pairing record does not belong to this key, or is corrupted")?;
    if p.len() != 16 + 32 + 8 + 8 + 32 + 32 {
        p.zeroize();
        return Err("corrupt pairing record".into());
    }
    let r = Record {
        pair_id: p[..16].try_into().unwrap(),
        secret: p[16..48].try_into().unwrap(),
        created: u64::from_be_bytes(p[48..56].try_into().unwrap()),
        expires: u64::from_be_bytes(p[56..64].try_into().unwrap()),
        me: p[64..96].try_into().unwrap(),
        peer: p[96..128].try_into().unwrap(),
    };
    p.zeroize();
    Ok(r)
}

pub fn open_duress(name: &str, text: &str, pass: &[u8]) -> Result<DuressSlot, String> {
    const FAIL: &str = "wrong passphrase";
    let b = line(text, "D:")?;
    if b.len() < 25 + 24 {
        return Err("corrupt pairing record".into());
    }
    let kdf = KdfParams {
        m_cost_kib: u32::from_be_bytes(b[0..4].try_into().unwrap()),
        t_cost: u32::from_be_bytes(b[4..8].try_into().unwrap()),
        lanes: b[8],
    };
    if kdf.m_cost_kib < 19 * 1024 || kdf.t_cost < 2 || kdf.lanes == 0 || kdf.m_cost_kib > (1 << 20) || kdf.t_cost > 16 || kdf.lanes > 16 {
        return Err("corrupt pairing record (bad passphrase-hashing parameters)".into());
    }
    let salt: [u8; 16] = b[9..25].try_into().unwrap();
    let nonce: [u8; 24] = b[25..49].try_into().unwrap();
    let mut wrap = password_to_key(pass, &salt, kdf)?;
    let opened = suite::open(Suite::Cascade, &wrap, &nonce, &aad(name, b"D", &b[..25]), b[49..].to_vec());
    wrap.zeroize();
    let mut p = opened.map_err(|_| FAIL)?;
    if p.len() != 16 + 32 + 8 + 32 {
        p.zeroize();
        return Err("corrupt pairing record".into());
    }
    let d = DuressSlot {
        pair_id: p[..16].try_into().unwrap(),
        key: p[16..48].try_into().unwrap(),
        expires: u64::from_be_bytes(p[48..56].try_into().unwrap()),
        me: p[56..88].try_into().unwrap(),
    };
    p.zeroize();
    Ok(d)
}

/// Outcome of checking what the challenger heard.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    Match,
    Duress,
    NoMatch,
}

pub fn check(r: &Record, challenge: &[Symbol], heard: &[Symbol]) -> Verdict {
    let normal = normal_answer(&r.secret, &r.pair_id, &r.peer, challenge);
    let duress = duress_answer(&duress_key(&r.secret, &r.peer), &r.pair_id, challenge);
    // Compare both (no early exit on the first) to avoid a timing difference.
    let n = normal == heard;
    let d = duress == heard && !n;
    if n {
        Verdict::Match
    } else if d {
        Verdict::Duress
    } else {
        Verdict::NoMatch
    }
}

/// Valid pairing names double as file names.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 64 && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAST: KdfParams = KdfParams { m_cost_kib: 19 * 1024, t_cost: 2, lanes: 1 };

    fn pair() -> (Record, Record) {
        let (a, b) = ([1u8; 32], [2u8; 32]);
        let inv = Invite::new(a, b, 3600);
        let inv = Invite::from_bytes(&inv.to_bytes()).unwrap();
        let mk = |me, peer| Record { pair_id: inv.pair_id, secret: inv.secret, created: inv.created, expires: inv.expires, me, peer };
        (mk(a, b), mk(b, a))
    }

    #[test]
    fn live_challenge_response() {
        let (alice, bob) = pair();
        let c = new_challenge();
        // Bob answers Alice's challenge
        let ans = normal_answer(&bob.secret, &bob.pair_id, &bob.me, &c);
        assert_eq!(check(&alice, &c, &ans), Verdict::Match);
        // Duress answer is recognised as duress, and differs from the normal one
        let d = duress_answer(&duress_key(&bob.secret, &bob.me), &bob.pair_id, &c);
        assert_ne!(d, ans);
        assert_eq!(check(&alice, &c, &d), Verdict::Duress);
        // A random guess fails
        assert_eq!(check(&alice, &c, &new_challenge()), Verdict::NoMatch);
        // Fresh challenge -> different answer (replay of an old answer fails)
        let c2 = new_challenge();
        assert_eq!(check(&alice, &c2, &ans), Verdict::NoMatch);
    }

    #[test]
    fn reflection_fails() {
        // Attacker bounces Alice's challenge back to Alice and replays her own answer to Alice:
        // answers depend on WHO answers, so Alice-as-responder's answer isn't valid for Bob.
        let (alice, _bob) = pair();
        let c = new_challenge();
        let alice_answer = normal_answer(&alice.secret, &alice.pair_id, &alice.me, &c);
        assert_eq!(check(&alice, &c, &alice_answer), Verdict::NoMatch);
    }

    #[test]
    fn different_pairs_give_different_answers() {
        let (a1, b1) = pair();
        let (a2, _) = pair();
        let c = new_challenge();
        let ans = normal_answer(&b1.secret, &b1.pair_id, &b1.me, &c);
        assert_eq!(check(&a1, &c, &ans), Verdict::Match);
        assert_eq!(check(&a2, &c, &ans), Verdict::NoMatch, "a card for another stay must not open this door");
    }

    #[test]
    fn record_slots() {
        let (alice, _) = pair();
        let sk = [7u8; 32];
        let text = save("bob", &alice, &sk, b"duress words here", FAST).unwrap();
        let r = open_normal("bob", &text, &sk).unwrap();
        assert_eq!(r.secret, alice.secret);
        assert!(open_normal("bob", &text, &[8u8; 32]).is_err(), "another key's store key must not open it");
        assert!(open_normal("carol", &text, &sk).is_err(), "renaming the record must break it");
        let d = open_duress("bob", &text, b"duress words here").unwrap();
        assert_eq!(d.key, duress_key(&alice.secret, &alice.me));
        assert!(open_duress("bob", &text, b"wrong").is_err());
        assert!(!text.contains(&B64.encode(alice.secret)));
    }

    #[test]
    fn invite_roundtrip_and_names() {
        let i = Invite::new([3u8; 32], [4u8; 32], 60);
        let j = Invite::from_bytes(&i.to_bytes()).unwrap();
        assert_eq!((i.pair_id, i.secret, i.expires), (j.pair_id, j.secret, j.expires));
        assert!(Invite::from_bytes(b"garbage").is_err());
        assert!(valid_name("alice-2") && !valid_name("../x") && !valid_name("") && !valid_name("a b"));
    }
}
