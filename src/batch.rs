//! Batch mode: many small messages under ONE key setup and ONE signature.
//!
//! A normal post-quantum message pays ~1.6 KB of ML-KEM/X25519 key exchange and, if signed, a
//! ~3.4 KB ML-DSA-65 + Ed25519 signature, every time. A batch pays both once:
//!
//! ```text
//! OPEN    = 'O' || version (1) || kdf block (kdf byte || params) || batch_id (16) || suite (1)
//!           || plane (1) || signed (1: fixed block, 2: agile block, self-describing)
//! H       = SHA-256(OPEN)
//! k       = HMAC-SHA256(master, "HC640 batch v1" || plane || H)
//! DATA_i  = 'D' || BE64(i) || suite_seal(k, nonce = batch_id || BE64(i), aad = H || 'D' || BE64(i), msg_i)
//! E_0     = SHA-256("HC640 batch chain v1" || OPEN);   E_{i+1} = SHA-256(E_i || DATA_i)   (frames as sent)
//! CLOSE   = 'C' || BE64(n) || suite_seal(k, nonce = batch_id || BE64(n), aad = H || 'C' || BE64(n),
//!           E_n [|| signature block over "HC640 batch close v1" || OPEN || BE64(n) || E_n])
//! ```
//!
//! Per-message overhead is 9 bytes plus the suite's tags (41 bytes with the default cascade).
//!
//! What a receiver learns, and when:
//! - **Each DATA frame** authenticates on arrival: it came from someone holding the batch key (the
//!   sender, or with several recipients, any recipient) and belongs to this batch at index i.
//!   Counters must increase, so in-batch replay and reordering are rejected.
//! - **CLOSE** proves the batch is complete and unaltered: every frame 0..n-1 was received in order
//!   (the chain matches), nothing was appended. If signed, it proves WHO sent the whole batch.
//!   Until CLOSE verifies, authorship is unproven. A lost frame means the batch can never verify.
//! - **Across batches**, replay protection needs state the receiver keeps (e.g. seen `batch_id`s);
//!   this module reports `batch_id` but does not persist anything.

use crate::cipher::KEY;
use crate::format::{self, KdfParams, Plane, Secret, SALT};
use crate::pq;
use crate::suite::{self, Suite};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

pub const VERSION: u8 = 1;
/// Text prefixes, one frame per line.
pub const MAGIC_TEXT: &str = "HC640B:";
pub const MAGIC_ASCII: &str = "HC640BA:";

const T_OPEN: u8 = b'O';
const T_DATA: u8 = b'D';
const T_CLOSE: u8 = b'C';
const ID_LEN: usize = 16;
const AUTH_FAIL: &str = "batch frame failed authentication: wrong key, wrong batch, or tampered";

fn batch_key(master: &[u8; KEY], plane: Plane, h: &[u8; 32]) -> [u8; KEY] {
    let mut m = Hmac::<Sha256>::new_from_slice(master).expect("any key length");
    m.update(b"HC640 batch v1");
    m.update(&[plane as u8]);
    m.update(h);
    m.finalize().into_bytes().into()
}

fn nonce(id: &[u8; ID_LEN], i: u64) -> [u8; 24] {
    let mut n = [0u8; 24];
    n[..ID_LEN].copy_from_slice(id);
    n[ID_LEN..].copy_from_slice(&i.to_be_bytes());
    n
}

fn aad(h: &[u8; 32], t: u8, i: u64) -> Vec<u8> {
    [h.as_slice(), &[t], &i.to_be_bytes()].concat()
}

fn chain0(open: &[u8]) -> [u8; 32] {
    Sha256::new().chain_update(b"HC640 batch chain v1").chain_update(open).finalize().into()
}

fn chain_next(e: &[u8; 32], frame: &[u8]) -> [u8; 32] {
    Sha256::new().chain_update(e).chain_update(frame).finalize().into()
}

fn close_signed_data(open: &[u8], n: u64, e: &[u8; 32]) -> Vec<u8> {
    [b"HC640 batch close v1".as_slice(), open, &n.to_be_bytes(), e].concat()
}

/// Sender side. `open` returns the OPEN frame; then one `seal` per message; then `close`.
pub struct Writer<'a> {
    k: [u8; KEY],
    id: [u8; ID_LEN],
    suite: Suite,
    h: [u8; 32],
    open: Vec<u8>,
    chain: [u8; 32],
    next: u64,
    signer: Option<&'a pq::SecretKey>,
}

impl<'a> Writer<'a> {
    pub fn open(
        secret: Secret,
        salt: &[u8; SALT],
        kdf: KdfParams,
        suite: Suite,
        plane: Plane,
        signer: Option<&'a pq::SecretKey>,
    ) -> Result<(Self, Vec<u8>), String> {
        if signer.is_some_and(|s| !s.can_sign()) {
            return Err("that secret key file has no signing keys".into());
        }
        let (block, master) = format::kdf_block(secret, salt, kdf)?;
        let mut id = [0u8; ID_LEN];
        getrandom::getrandom(&mut id).map_err(|e| e.to_string())?;
        let mut open = vec![T_OPEN, VERSION];
        open.extend_from_slice(&block);
        open.extend_from_slice(&id);
        open.extend_from_slice(&[suite as u8, plane as u8, signer.map_or(0, |s| s.sig_kind())]);
        let h: [u8; 32] = Sha256::digest(&open).into();
        let w = Writer { k: batch_key(&master, plane, &h), id, suite, h, chain: chain0(&open), open: open.clone(), next: 0, signer };
        Ok((w, open))
    }

    /// Seal one message as a DATA frame.
    pub fn seal(&mut self, msg: &[u8]) -> Result<Vec<u8>, String> {
        let i = self.next;
        let mut f = vec![T_DATA];
        f.extend_from_slice(&i.to_be_bytes());
        f.extend(suite::seal(self.suite, &self.k, &nonce(&self.id, i), &aad(&self.h, T_DATA, i), msg.to_vec())?);
        self.chain = chain_next(&self.chain, &f);
        self.next += 1;
        Ok(f)
    }

    /// Finish the batch: the CLOSE frame commits to every DATA frame (and signs, if a signer was given).
    pub fn close(self) -> Result<Vec<u8>, String> {
        let n = self.next;
        let mut body = self.chain.to_vec();
        if let Some(sk) = self.signer {
            body.extend(sk.sign(&close_signed_data(&self.open, n, &self.chain))?);
        }
        let mut f = vec![T_CLOSE];
        f.extend_from_slice(&n.to_be_bytes());
        f.extend(suite::seal(self.suite, &self.k, &nonce(&self.id, n), &aad(&self.h, T_CLOSE, n), body)?);
        Ok(f)
    }
}

/// What a frame delivered.
#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    /// An authenticated message at this index. Authorship is proven only by a verified `Closed`.
    Message { index: u64, data: Vec<u8> },
    /// The batch is complete: `count` messages, received in order and unaltered.
    Closed { count: u64, signer: Option<[u8; pq::FP_LEN]>, verified: bool },
}

/// Receiver side. Create from the OPEN frame, then feed every following frame in order.
pub struct Reader {
    k: [u8; KEY],
    id: [u8; ID_LEN],
    suite: Suite,
    h: [u8; 32],
    open: Vec<u8>,
    chain: [u8; 32],
    next: u64,
    missing: u64,
    /// 0 unsigned, 1 fixed Ed25519 + ML-DSA-65 block, 2 agile block.
    signed: u8,
    closed: bool,
    pub plane: Plane,
}

impl Reader {
    /// The cipher suite this batch was sealed with. Authenticated once any frame opens: the suite
    /// byte is part of the OPEN frame, and changing it changes the batch key.
    pub fn suite(&self) -> Suite {
        self.suite
    }

    /// The OPEN frame is not authenticated by itself: any change to it changes `k`, so no later
    /// frame would open. With `expect`, a batch for another plane is refused up front.
    pub fn open(frame: &[u8], secret: Secret, expect: Option<Plane>, from: Option<&pq::PublicKey>) -> Result<Self, String> {
        match frame.get(..2) {
            Some([T_OPEN, VERSION]) => {}
            Some([T_OPEN, v]) => return Err(format!("unsupported batch version {v} (expected {VERSION})")),
            _ => return Err("not a batch OPEN frame".into()),
        }
        let kdf_byte = *frame.get(2).ok_or("batch OPEN too short")?;
        let plen = format::kdf_params_len(kdf_byte, &frame[3..]).map_err(|e| if e == "message too short" { "batch OPEN too short".into() } else { e })?;
        let kb_end = 3 + plen;
        if frame.len() != kb_end + ID_LEN + 3 {
            return Err("batch OPEN has the wrong length".into());
        }
        let master = format::kdf_open(&frame[2..kb_end], secret)?;
        let id: [u8; ID_LEN] = frame[kb_end..kb_end + ID_LEN].try_into().unwrap();
        let rest = &frame[kb_end + ID_LEN..];
        let suite = Suite::from_byte(rest[0])?;
        let plane = Plane::from_byte(rest[1])?;
        format::check_plane(plane, expect)?;
        let signed = match rest[2] {
            k @ 0..=2 => k,
            _ => return Err("corrupt batch OPEN".into()),
        };
        if from.is_some() && signed == 0 {
            return Err("batch is NOT signed, but a sender (--from) was required".into());
        }
        let h: [u8; 32] = Sha256::digest(frame).into();
        Ok(Reader {
            k: batch_key(&master, plane, &h),
            id,
            suite,
            h,
            open: frame.to_vec(),
            chain: chain0(frame),
            next: 0,
            missing: 0,
            signed,
            closed: false,
            plane,
        })
    }

    pub fn batch_id(&self) -> [u8; ID_LEN] {
        self.id
    }

    pub fn is_signed(&self) -> bool {
        self.signed != 0
    }

    /// Process one DATA or CLOSE frame. With `from`, CLOSE must carry a valid signature from it.
    pub fn read(&mut self, frame: &[u8], from: Option<&pq::PublicKey>) -> Result<Event, String> {
        if self.closed {
            return Err("frame after CLOSE: the batch is already finished".into());
        }
        let (t, i) = match frame.get(..9) {
            Some(b) => (b[0], u64::from_be_bytes(b[1..9].try_into().unwrap())),
            None => return Err("batch frame too short".into()),
        };
        if t != T_DATA && t != T_CLOSE {
            return Err("unknown batch frame type".into());
        }
        if i < self.next {
            return Err(format!("frame {i} is a replay or out of order (expected {} or later)", self.next));
        }
        let pt = suite::open(self.suite, &self.k, &nonce(&self.id, i), &aad(&self.h, t, i), frame[9..].to_vec()).map_err(|_| AUTH_FAIL)?;
        if t == T_DATA {
            if i == self.next {
                self.chain = chain_next(&self.chain, frame);
            } else {
                self.missing += i - self.next; // a gap: the chain can no longer match
            }
            self.next = i + 1;
            return Ok(Event::Message { index: i, data: pt });
        }
        // CLOSE.
        self.closed = true;
        if self.missing > 0 || i != self.next {
            let lost = self.missing + (i - self.next);
            return Err(format!("batch INCOMPLETE: {lost} of {i} messages missing; it cannot be verified"));
        }
        let want = match self.signed {
            0 => 32,
            k => 32 + pt.get(32..).map_or(Err(()), |b| pq::sig_block_len(k, b).map_err(|_| ())).map_err(|_| AUTH_FAIL)?,
        };
        if pt.len() != want {
            return Err(AUTH_FAIL.into());
        }
        // Authenticated by k, so only a key holder could have written this; still compare fully.
        if pt[..32] != self.chain {
            return Err("batch chain mismatch: frames were altered or substituted".into());
        }
        if self.signed == 0 {
            return Ok(Event::Closed { count: i, signer: None, verified: false });
        }
        let block = &pt[32..];
        let fp: [u8; pq::FP_LEN] = block[..pq::FP_LEN].try_into().unwrap();
        if let Some(pk) = from {
            pk.verify(&close_signed_data(&self.open, i, &self.chain), block)?;
        }
        Ok(Event::Closed { count: i, signer: Some(fp), verified: from.is_some() })
    }
}

/// One frame per line: glyphs ("HC640B:") or Base64url ("HC640BA:").
pub fn render_frame(frame: &[u8], ascii: bool) -> String {
    if ascii {
        use base64::Engine;
        format!("{MAGIC_ASCII}{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(frame))
    } else {
        let g: String = crate::glyph::bytes_to_symbols(frame).iter().map(|s| s.ch()).collect();
        format!("{MAGIC_TEXT}{g}")
    }
}

pub fn parse_frame(line: &str) -> Result<Vec<u8>, String> {
    let line = line.trim();
    if let Some(b) = line.strip_prefix(MAGIC_ASCII) {
        use base64::Engine;
        return base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(b).map_err(|e| format!("invalid batch frame: {e}"));
    }
    let b = line.strip_prefix(MAGIC_TEXT).ok_or("not a batch frame (expected HC640B: or HC640BA:)")?;
    let syms: Result<Vec<_>, String> = b
        .chars()
        .map(|c| crate::glyph::Symbol::from_char(c).ok_or_else(|| format!("unexpected character {c:?}")))
        .collect();
    crate::glyph::symbols_to_bytes(&syms?)
}

#[cfg(test)]
mod tests {
    use super::*;

    const K: [u8; 32] = [0x42; 32];
    const S: [u8; SALT] = [3; SALT];
    const FAST: KdfParams = KdfParams { m_cost_kib: 64, t_cost: 1, lanes: 1 };

    fn make(secret: Secret, signer: Option<&pq::SecretKey>, msgs: &[&[u8]]) -> Vec<Vec<u8>> {
        let (mut w, open) = Writer::open(secret, &S, FAST, Suite::CascadeV4, Plane::None, signer).unwrap();
        let mut frames = vec![open];
        for m in msgs {
            frames.push(w.seal(m).unwrap());
        }
        frames.push(w.close().unwrap());
        frames
    }

    fn read_all(frames: &[Vec<u8>], secret: Secret, from: Option<&pq::PublicKey>) -> Result<(Vec<Vec<u8>>, Event), String> {
        let mut r = Reader::open(&frames[0], secret, None, from)?;
        let mut out = Vec::new();
        for f in &frames[1..] {
            match r.read(f, from)? {
                Event::Message { data, .. } => out.push(data),
                e @ Event::Closed { .. } => return Ok((out, e)),
            }
        }
        Err("no CLOSE".into())
    }

    #[test]
    fn batch_signed_by_agile_key() {
        use crate::sig::SigId::*;
        let alice = pq::SecretKey::generate_agile_signed(&[crate::kem::KemId::X25519, crate::kem::KemId::MlKem1024], &[Ed25519, MlDsa65, MlDsa87]).unwrap();
        let ap = alice.public();
        let f = make(Secret::Key(&K), Some(&alice), &[b"a", b"b"]);
        let (_, end) = read_all(&f, Secret::Key(&K), Some(&ap)).unwrap();
        assert_eq!(end, Event::Closed { count: 2, signer: ap.fingerprint(), verified: true });
        let (_, end) = read_all(&f, Secret::Key(&K), None).unwrap();
        assert_eq!(end, Event::Closed { count: 2, signer: ap.fingerprint(), verified: false });
        assert!(read_all(&f, Secret::Key(&K), Some(&pq::SecretKey::generate().public())).is_err());
        // OPEN says "agile block": relabelling it as a fixed block changes H, so nothing opens.
        let mut g = f.clone();
        *g[0].last_mut().unwrap() = 1;
        assert!(read_all(&g, Secret::Key(&K), None).is_err());
    }

    #[test]
    fn roundtrip_key_password_pq_multi() {
        let msgs: Vec<&[u8]> = vec![b"one", b"", b"three", &[7u8; 5000]];
        let (bob, carol) = (pq::SecretKey::generate(), pq::SecretKey::generate());
        let pubs = [bob.public(), carol.public()];
        let dave = pq::SecretKey::generate_agile(&[crate::kem::KemId::X25519, crate::kem::KemId::Frodo1344]).unwrap();
        let dave_pub = dave.public();
        let cases: Vec<(Secret, Secret)> = vec![
            (Secret::Key(&K), Secret::Key(&K)),
            (Secret::Password(b"pw"), Secret::Password(b"pw")),
            (Secret::Recipient(&pubs[0]), Secret::Identity(&bob)),
            (Secret::Recipients(&pubs), Secret::Identity(&carol)),
            (Secret::Recipient(&dave_pub), Secret::Identity(&dave)),
        ];
        for (enc, dec) in cases {
            let f = make(enc, None, &msgs);
            let (out, end) = read_all(&f, dec, None).unwrap();
            assert_eq!(out, msgs.iter().map(|m| m.to_vec()).collect::<Vec<_>>());
            assert_eq!(end, Event::Closed { count: 4, signer: None, verified: false });
        }
    }

    #[test]
    fn signed_batch_verifies_once() {
        let alice = pq::SecretKey::generate();
        let f = make(Secret::Key(&K), Some(&alice), &[b"a", b"b"]);
        let (_, end) = read_all(&f, Secret::Key(&K), Some(&alice.public())).unwrap();
        assert!(matches!(end, Event::Closed { count: 2, verified: true, .. }));
        // Wrong sender: CLOSE fails.
        let eve = pq::SecretKey::generate();
        assert!(read_all(&f, Secret::Key(&K), Some(&eve.public())).is_err());
        // Unsigned batch where a sender is required: refused at OPEN.
        let u = make(Secret::Key(&K), None, &[b"a"]);
        assert!(Reader::open(&u[0], Secret::Key(&K), None, Some(&alice.public())).err().unwrap().contains("NOT signed"));
    }

    #[test]
    fn every_bit_flip_in_every_frame_is_caught() {
        let alice = pq::SecretKey::generate();
        let f = make(Secret::Key(&K), Some(&alice), &[b"hello", b"world"]);
        for fi in 0..f.len() {
            for byte in 0..f[fi].len() {
                for bit in [0u8, 7] {
                    let mut t = f.clone();
                    t[fi][byte] ^= 1 << bit;
                    assert!(read_all(&t, Secret::Key(&K), Some(&alice.public())).is_err(), "frame {fi} byte {byte} bit {bit}");
                }
            }
        }
    }

    #[test]
    fn drop_reorder_replay_append_splice() {
        let f = make(Secret::Key(&K), None, &[b"0", b"1", b"2"]);
        let key = || Secret::Key(&K);
        // Dropped frame: messages after the gap still authenticate, but CLOSE refuses to verify.
        let dropped: Vec<_> = f.iter().enumerate().filter(|(i, _)| *i != 2).map(|(_, x)| x.clone()).collect();
        assert!(read_all(&dropped, key(), None).unwrap_err().contains("INCOMPLETE"));
        // Reordered / replayed.
        let mut r = Reader::open(&f[0], key(), None, None).unwrap();
        r.read(&f[2], None).unwrap();
        assert!(r.read(&f[1], None).unwrap_err().contains("replay or out of order"));
        assert!(r.read(&f[2], None).is_err());
        // Dropped CLOSE is simply never "Closed"; a frame after CLOSE is refused.
        let mut r = Reader::open(&f[0], key(), None, None).unwrap();
        for x in &f[1..] {
            r.read(x, None).unwrap();
        }
        assert!(r.read(&f[1], None).unwrap_err().contains("after CLOSE"));
        // Splice a frame from another batch with the same key: different H, so it fails.
        let g = make(Secret::Key(&K), None, &[b"X", b"Y", b"Z"]);
        let mut r = Reader::open(&f[0], key(), None, None).unwrap();
        assert!(r.read(&g[1], None).unwrap_err().contains("authentication"));
        // Truncated CLOSE count (claim fewer messages): its nonce/AAD change, so it fails.
        let mut t = f.clone();
        let last = t.len() - 1;
        t[last][8] -= 1;
        assert!(read_all(&t, key(), None).is_err());
    }

    #[test]
    fn planes_apply_to_batches() {
        let (mut w, open) = Writer::open(Secret::Key(&K), &S, FAST, Suite::CascadeV4, Plane::Red, None).unwrap();
        let d = w.seal(b"infra").unwrap();
        assert!(Reader::open(&open, Secret::Key(&K), Some(Plane::Blue), None).err().unwrap().contains("red plane"));
        let mut r = Reader::open(&open, Secret::Key(&K), Some(Plane::Red), None).unwrap();
        assert_eq!(r.read(&d, None).unwrap(), Event::Message { index: 0, data: b"infra".to_vec() });
    }

    /// The reader reports the suite, and a relabelled suite byte in OPEN breaks every frame.
    #[test]
    fn suite_is_reported_and_bound() {
        for suite in crate::suite::ALL {
            let (mut w, open) = Writer::open(Secret::Key(&K), &S, FAST, suite, Plane::None, None).unwrap();
            let d = w.seal(b"psalm 121").unwrap();
            let mut r = Reader::open(&open, Secret::Key(&K), None, None).unwrap();
            assert_eq!(r.suite(), suite);
            assert_eq!(r.read(&d, None).unwrap(), Event::Message { index: 0, data: b"psalm 121".to_vec() });
            for other in crate::suite::ALL.into_iter().filter(|&o| o != suite) {
                let mut bad = open.clone();
                let at = bad.len() - 3;
                bad[at] = other as u8;
                let mut r = Reader::open(&bad, Secret::Key(&K), None, None).unwrap();
                assert!(r.read(&d, None).is_err(), "{suite:?} relabelled as {other:?} still opened");
            }
        }
    }

    #[test]
    fn text_frames_roundtrip_and_overhead() {
        let f = make(Secret::Key(&K), None, &[&[1u8; 100]]);
        for ascii in [true, false] {
            for x in &f {
                assert_eq!(&parse_frame(&render_frame(x, ascii)).unwrap(), x);
            }
        }
        // 100-byte message: 9 B header + 32 B of cascade tags.
        assert_eq!(f[1].len(), 100 + 9 + Suite::CascadeV4.overhead());
    }
}
