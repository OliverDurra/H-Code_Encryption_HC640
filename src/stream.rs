//! Chunked streaming encryption for large files (binary output).
//!
//! ```text
//! header  = "HC640STR" || version (1) || kdf block (kdf byte || params) || nonce_prefix (16)
//!           || suite (1) || chunk_log2 (1) || signed (1) || plane (1)
//!           [|| m || sig ids (m)   if signed = 2: a K2 agile signer's set, which fixes the trailer size]
//! H       = SHA-256(header)
//! k       = HMAC-SHA256(master, "HC640 stream v2" || plane)
//! chunk i = suite::seal(suite, k, nonce = nonce_prefix || BE64(i), aad = H || BE64(i) || final, data_i)
//! trailer = (if signed) suite::seal(..., i = n, aad = H || BE64(n) || 0x02,
//!            signature block over  header || signer fingerprint || SHA-256(all plaintext))
//! ```
//!
//! Every data chunk is exactly 2^chunk_log2 bytes except the last, which has 0..=2^chunk_log2 bytes
//! and final = 1. The reader treats a chunk as final exactly when it is the last data chunk before
//! EOF (or before the fixed-size trailer). So reordering (index in nonce + AAD), dropping or
//! truncating (no final chunk), appending (the real final chunk isn't last), and splicing across
//! files (H in every AAD) all fail authentication.
//!
//! Plaintext is written out chunk by chunk as each chunk authenticates. A truncated or tampered
//! stream is only detected when the reader reaches it, so callers must treat output as invalid
//! unless `decrypt` returns Ok. The CLI's `--out` writes to a temp file and renames on success.

use crate::format::{self, KdfParams, Plane, Secret, SALT};
use crate::pq;
use crate::suite::{self, Suite};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};

pub const MAGIC: &[u8; 8] = b"HC640STR";
pub const VERSION: u8 = 4; // v4: color-coded planes (v3: combiner hashes the ML-KEM ciphertext)
pub const DEFAULT_CHUNK_LOG2: u8 = 16; // 64 KiB
const MIN_CHUNK_LOG2: u8 = 10;
const MAX_CHUNK_LOG2: u8 = 24;
const FLAG_MORE: u8 = 0;
const FLAG_FINAL: u8 = 1;
const FLAG_SIG: u8 = 2;

fn stream_key(master: &[u8; 32], plane: Plane) -> [u8; 32] {
    format::plane_key(master, b"HC640 stream v2", plane)
}

fn nonce(prefix: &[u8; 16], i: u64) -> [u8; 24] {
    let mut n = [0u8; 24];
    n[..16].copy_from_slice(prefix);
    n[16..].copy_from_slice(&i.to_be_bytes());
    n
}

fn aad(h: &[u8; 32], i: u64, flag: u8) -> Vec<u8> {
    [h.as_slice(), &i.to_be_bytes(), &[flag]].concat()
}

fn io<E: std::fmt::Display>(e: E) -> String {
    format!("I/O error: {e}")
}

/// What `decrypt` learned about the stream.
#[derive(Debug)]
pub struct Info {
    pub bytes: u64,
    pub signer: Option<[u8; pq::FP_LEN]>,
    pub verified: bool,
    pub plane: Plane,
    /// The cipher suite the stream was sealed with (authenticated: it is in H).
    pub suite: Suite,
}

#[allow(clippy::too_many_arguments)]
pub fn encrypt<R: Read, W: Write>(
    secret: Secret,
    salt: &[u8; SALT],
    kdf: KdfParams,
    suite: Suite,
    plane: Plane,
    chunk_log2: u8,
    signer: Option<&pq::SecretKey>,
    mut input: R,
    mut out: W,
) -> Result<u64, String> {
    if !(MIN_CHUNK_LOG2..=MAX_CHUNK_LOG2).contains(&chunk_log2) {
        return Err("chunk size out of range".into());
    }
    let (block, master) = format::kdf_block(secret, salt, kdf)?;
    let mut prefix = [0u8; 16];
    getrandom::getrandom(&mut prefix).map_err(io)?;
    let mut header = MAGIC.to_vec();
    header.push(VERSION);
    header.extend_from_slice(&block);
    header.extend_from_slice(&prefix);
    header.extend_from_slice(&[suite as u8, chunk_log2, signer.map_or(0, |s| s.sig_kind()), plane as u8]);
    if let Some(ids) = signer.and_then(|s| s.sigs()) {
        header.extend(crate::sig::set_bytes(ids));
    }
    let h: [u8; 32] = Sha256::digest(&header).into();
    let k = stream_key(&master, plane);
    out.write_all(&header).map_err(io)?;

    let c = 1usize << chunk_log2;
    let mut hasher = Sha256::new();
    let mut cur = vec![0u8; c];
    let mut cur_len = fill(&mut input, &mut cur)?;
    let mut i = 0u64;
    let mut total = 0u64;
    loop {
        // Look ahead one chunk to know whether `cur` is the last one.
        let mut next = vec![0u8; c];
        let next_len = if cur_len == c { fill(&mut input, &mut next)? } else { 0 };
        let last = next_len == 0;
        let data = &cur[..cur_len];
        hasher.update(data);
        total += cur_len as u64;
        let flag = if last { FLAG_FINAL } else { FLAG_MORE };
        let sealed = suite::seal(suite, &k, &nonce(&prefix, i), &aad(&h, i, flag), data.to_vec())?;
        out.write_all(&sealed).map_err(io)?;
        i += 1;
        if last {
            break;
        }
        cur = next;
        cur_len = next_len;
    }
    if let Some(sk) = signer {
        let fp = sk.public().fingerprint().ok_or("signing key has no signing keys")?;
        let digest: [u8; 32] = hasher.finalize().into();
        let sig = sk.sign(&format::signed_data(&header, &fp, &digest))?;
        let sealed = suite::seal(suite, &k, &nonce(&prefix, i), &aad(&h, i, FLAG_SIG), sig)?;
        out.write_all(&sealed).map_err(io)?;
    }
    out.flush().map_err(io)?;
    Ok(total)
}

/// Read until `buf` is full or EOF; returns bytes read.
fn fill<R: Read>(r: &mut R, buf: &mut [u8]) -> Result<usize, String> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(io(e)),
        }
    }
    Ok(n)
}

fn read_exact<R: Read>(r: &mut R, n: usize) -> Result<Vec<u8>, String> {
    let mut b = vec![0u8; n];
    if fill(r, &mut b)? != n {
        return Err("stream too short".into());
    }
    Ok(b)
}

/// True if these leading bytes start an HC640 stream.
pub fn is_stream(prefix: &[u8]) -> bool {
    prefix.starts_with(MAGIC)
}

/// Decrypts a stream. Plaintext is written as each chunk authenticates; the result is valid
/// ONLY if this returns Ok. With `from`, the stream must be signed by that key. With `expect`,
/// it must be sealed for that plane (checked before any plaintext is written).
pub fn decrypt<R: Read, W: Write>(secret: Secret, from: Option<&pq::PublicKey>, expect: Option<Plane>, mut input: R, mut out: W) -> Result<Info, String> {
    const AUTH_FAIL: &str = "authentication failed: wrong key/password, or the stream was tampered with or truncated";
    let mut header = read_exact(&mut input, MAGIC.len() + 2)?;
    if &header[..MAGIC.len()] != MAGIC {
        return Err("not an HC640 stream".into());
    }
    if header[MAGIC.len()] != VERSION {
        return Err(format!("unsupported HC640 stream version {}", header[MAGIC.len()]));
    }
    let kdf_byte = header[MAGIC.len() + 1];
    let kb = MAGIC.len() + 1;
    // Multi-recipient and agile headers announce their length in their first bytes: read until
    // the length is known, then the rest.
    let plen = loop {
        let have = header.len() - (kb + 1);
        match format::kdf_params_need(kdf_byte, &header[kb + 1..])? {
            Ok(n) => break n,
            Err(need) => header.extend(read_exact(&mut input, need - have)?),
        }
    };
    let have = header.len() - (kb + 1);
    header.extend(read_exact(&mut input, plen - have + 16 + 4)?);
    let master = format::kdf_open(&header[kb..kb + 1 + plen], secret)?;
    let rest = &header[kb + 1 + plen..];
    let prefix: [u8; 16] = rest[..16].try_into().unwrap();
    let suite = Suite::from_byte(rest[16])?;
    let chunk_log2 = rest[17];
    if !(MIN_CHUNK_LOG2..=MAX_CHUNK_LOG2).contains(&chunk_log2) {
        return Err("stream chunk size out of range".into());
    }
    let signed = match rest[18] {
        0 => false,
        1 | 2 => true,
        _ => return Err("corrupt stream header".into()),
    };
    let sig_len = match rest[18] {
        2 => {
            let ids = loop {
                let have = header.len() - (kb + 1 + plen + 20);
                match crate::sig::parse_set_bytes(&header[kb + 1 + plen + 20..])? {
                    Ok(ids) => break ids,
                    Err(need) => header.extend(read_exact(&mut input, need - have)?),
                }
            };
            crate::sig::block_len(&ids)
        }
        _ => pq::SIG_BLOCK_LEN,
    };
    let rest = &header[kb + 1 + plen..];
    if from.is_some() && !signed {
        return Err("stream is NOT signed, but a sender (--from) was required".into());
    }
    let plane = Plane::from_byte(rest[19]).map_err(|_| AUTH_FAIL)?;
    // The plane byte is in H, so a relabelled header fails on the first chunk. Refusing an
    // unwanted plane here means no plaintext from the wrong zone is ever written.
    format::check_plane(plane, expect)?;
    let h: [u8; 32] = Sha256::digest(&header).into();
    let k = stream_key(&master, plane);
    let ov = suite.overhead();
    let sealed_chunk = (1usize << chunk_log2) + ov;
    let trailer = if signed { sig_len + ov } else { 0 };

    // Keep enough look-ahead to know whether the current chunk is the last data chunk.
    let mut buf: Vec<u8> = Vec::with_capacity(sealed_chunk + trailer + 1);
    let mut eof = false;
    let mut hasher = Sha256::new();
    let mut i = 0u64;
    let mut total = 0u64;
    loop {
        while !eof && buf.len() < sealed_chunk + trailer + 1 {
            let mut tmp = vec![0u8; sealed_chunk + trailer + 1 - buf.len()];
            let n = fill(&mut input, &mut tmp)?;
            if n < tmp.len() {
                eof = true;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let last = eof && buf.len() <= sealed_chunk + trailer;
        let take = if last { buf.len().checked_sub(trailer).ok_or(AUTH_FAIL)? } else { sealed_chunk };
        if take < ov {
            return Err(AUTH_FAIL.into());
        }
        let chunk: Vec<u8> = buf.drain(..take).collect();
        let flag = if last { FLAG_FINAL } else { FLAG_MORE };
        let pt = suite::open(suite, &k, &nonce(&prefix, i), &aad(&h, i, flag), chunk).map_err(|_| AUTH_FAIL)?;
        hasher.update(&pt);
        total += pt.len() as u64;
        out.write_all(&pt).map_err(io)?;
        i += 1;
        if last {
            break;
        }
    }
    let (mut signer, mut verified) = (None, false);
    if signed {
        let sig = suite::open(suite, &k, &nonce(&prefix, i), &aad(&h, i, FLAG_SIG), std::mem::take(&mut buf)).map_err(|_| AUTH_FAIL)?;
        let fp: [u8; pq::FP_LEN] = sig.get(..pq::FP_LEN).ok_or(AUTH_FAIL)?.try_into().unwrap();
        signer = Some(fp);
        if let Some(pk) = from {
            let digest: [u8; 32] = hasher.finalize().into();
            pk.verify(&format::signed_data(&header, &fp, &digest), &sig)?;
            verified = true;
        }
    } else if !buf.is_empty() {
        return Err(AUTH_FAIL.into());
    }
    out.flush().map_err(io)?;
    Ok(Info { bytes: total, signer, verified, plane, suite })
}

#[cfg(test)]
mod tests {
    use super::*;

    const K: [u8; 32] = [0x33; 32];
    const S: [u8; SALT] = [1; SALT];
    const SMALL: u8 = 10; // 1 KiB chunks so tests cross many boundaries

    fn enc(data: &[u8], suite: Suite, signer: Option<&pq::SecretKey>) -> Vec<u8> {
        let mut out = Vec::new();
        encrypt(Secret::Key(&K), &S, KdfParams::default(), suite, Plane::None, SMALL, signer, data, &mut out).unwrap();
        out
    }

    fn dec(stream: &[u8], from: Option<&pq::PublicKey>) -> Result<(Vec<u8>, Info), String> {
        let mut out = Vec::new();
        let info = decrypt(Secret::Key(&K), from, None, stream, &mut out)?;
        Ok((out, info))
    }

    fn header_len() -> usize {
        MAGIC.len() + 2 + 16 + 4
    }

    #[test]
    fn roundtrip_across_chunk_boundaries() {
        for suite in crate::suite::ALL {
            for len in [0usize, 1, 1023, 1024, 1025, 2048, 5000, 10 * 1024] {
                let data: Vec<u8> = (0..len).map(|i| (i * 31 % 251) as u8).collect();
                let s = enc(&data, suite, None);
                let chunks = len / 1024 + 1 - usize::from(len > 0 && len % 1024 == 0);
                assert_eq!(s.len(), header_len() + len + chunks * suite.overhead(), "len {len}");
                let (out, info) = dec(&s, None).unwrap();
                assert_eq!(out, data, "len {len}");
                assert_eq!((info.bytes, info.suite), (len as u64, suite));
            }
        }
    }

    #[test]
    fn rejects_truncation_reordering_appending_flips() {
        let data: Vec<u8> = (0..5000).map(|i| i as u8).collect();
        let s = enc(&data, Suite::Cascade, None);
        let hl = header_len();
        let sc = 1024 + Suite::Cascade.overhead();
        // Truncate: drop the final chunk (stream now ends exactly at a chunk boundary).
        let n_chunks = (s.len() - hl).div_ceil(sc);
        let cut = hl + (n_chunks - 1) * sc;
        assert!(dec(&s[..cut], None).is_err(), "dropped final chunk accepted");
        // Truncate mid-chunk, and cut down to the header only.
        assert!(dec(&s[..s.len() - 7], None).is_err());
        assert!(dec(&s[..hl], None).is_err());
        // Reorder chunks 0 and 1.
        let mut r = s.clone();
        let (a, b) = (hl, hl + sc);
        let c0 = s[a..a + sc].to_vec();
        r[a..a + sc].copy_from_slice(&s[b..b + sc]);
        r[b..b + sc].copy_from_slice(&c0);
        assert!(dec(&r, None).is_err(), "reordered chunks accepted");
        // Append junk.
        let mut ap = s.clone();
        ap.extend_from_slice(b"extra");
        assert!(dec(&ap, None).is_err(), "appended data accepted");
        // Flip a byte in every region.
        for i in [0, 9, hl - 1, hl, hl + sc + 3, s.len() - 1] {
            let mut f = s.clone();
            f[i] ^= 1;
            assert!(dec(&f, None).is_err(), "flip at {i} accepted");
        }
    }

    #[test]
    fn splicing_between_streams_fails() {
        let a = enc(&[7u8; 3000], Suite::Cascade, None);
        let b = enc(&[7u8; 3000], Suite::Cascade, None);
        let hl = header_len();
        let mut spliced = a[..hl].to_vec();
        spliced.extend_from_slice(&b[hl..]);
        assert!(dec(&spliced, None).is_err(), "chunks from another stream accepted");
    }

    #[test]
    fn signed_streams() {
        let alice = pq::SecretKey::generate();
        let eve = pq::SecretKey::generate();
        let data = vec![0x5Au8; 4000];
        let s = enc(&data, Suite::Cascade, Some(&alice));
        let (out, info) = dec(&s, Some(&alice.public())).unwrap();
        assert_eq!(out, data);
        assert!(info.verified && info.signer == alice.public().fingerprint());
        assert!(dec(&s, Some(&eve.public())).is_err());
        let (_, info) = dec(&s, None).unwrap();
        assert!(!info.verified && info.signer.is_some());
        // Strip the signature trailer: the final data chunk then sits in the wrong place.
        let tl = pq::SIG_BLOCK_LEN + Suite::Cascade.overhead();
        assert!(dec(&s[..s.len() - tl], None).is_err());
        // Unsigned stream when a sender is required.
        let u = enc(&data, Suite::Cascade, None);
        assert!(dec(&u, Some(&alice.public())).unwrap_err().contains("NOT signed"));
    }

    #[test]
    fn multi_recipient_stream() {
        let people: Vec<pq::SecretKey> = (0..2).map(|_| pq::SecretKey::generate()).collect();
        let pubs: Vec<pq::PublicKey> = people.iter().map(|k| k.public()).collect();
        let mut s = Vec::new();
        encrypt(Secret::Recipients(&pubs), &S, KdfParams::default(), Suite::Cascade, Plane::None, SMALL, None, &[4u8; 2500][..], &mut s).unwrap();
        for p in &people {
            let mut out = Vec::new();
            decrypt(Secret::Identity(p), None, None, &s[..], &mut out).unwrap();
            assert_eq!(out, vec![4u8; 2500]);
        }
        assert!(decrypt(Secret::Identity(&pq::SecretKey::generate()), None, None, &s[..], &mut Vec::new()).is_err());
    }

    #[test]
    fn wrong_key_and_post_quantum() {
        let s = enc(b"hello", Suite::Cascade, None);
        assert!(decrypt(Secret::Key(&[0u8; 32]), None, None, &s[..], &mut Vec::new()).is_err());
        let bob = pq::SecretKey::generate();
        let mut ps = Vec::new();
        encrypt(Secret::Recipient(&bob.public()), &S, KdfParams::default(), Suite::Cascade, Plane::None, SMALL, None, &[9u8; 3000][..], &mut ps).unwrap();
        let mut out = Vec::new();
        decrypt(Secret::Identity(&bob), None, None, &ps[..], &mut out).unwrap();
        assert_eq!(out, vec![9u8; 3000]);
    }

    /// Streams 4 MiB from a generator into a counting writer: the encoder never holds the whole
    /// input, only a couple of chunks (the CLI memory check uses 1 GiB).
    #[test]
    fn large_stream_constant_memory() {
        struct Gen(u64);
        impl Read for Gen {
            fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
                let n = b.len().min(self.0 as usize);
                b[..n].iter_mut().for_each(|x| *x = 0xAB);
                self.0 -= n as u64;
                Ok(n)
            }
        }
        struct Count(u64, Sha256);
        impl Write for Count {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0 += b.len() as u64;
                self.1.update(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let size = 4u64 << 20;
        let mut sealed = Vec::new();
        encrypt(Secret::Key(&K), &S, KdfParams::default(), Suite::Hc640, Plane::None, DEFAULT_CHUNK_LOG2, None, Gen(size), &mut sealed).unwrap();
        let mut c = Count(0, Sha256::new());
        let info = decrypt(Secret::Key(&K), None, None, &sealed[..], &mut c).unwrap();
        assert_eq!((info.bytes, c.0), (size, size));
    }

    #[test]
    fn stream_to_agile_key() {
        let sk = pq::SecretKey::generate_archive();
        let data = vec![9u8; 5000];
        let mut s = Vec::new();
        encrypt(Secret::Recipient(&sk.public()), &S, KdfParams::default(), Suite::CascadeV4, Plane::None, SMALL, None, &data[..], &mut s).unwrap();
        let mut out = Vec::new();
        decrypt(Secret::Identity(&sk), None, None, &s[..], &mut out).unwrap();
        assert_eq!(out, data);
    }

    #[test]
    fn stream_signed_by_agile_key() {
        use crate::sig::SigId::*;
        let alice = pq::SecretKey::generate_agile_signed(&[crate::kem::KemId::X25519, crate::kem::KemId::MlKem1024], &[MlDsa87, SlhDsaShake256s]).unwrap();
        let ap = alice.public();
        for data in [vec![], vec![3u8; 100], vec![4u8; 3 * (1 << SMALL) + 7]] {
            let s = enc(&data, Suite::CascadeV4, Some(&alice));
            let mut out = Vec::new();
            let info = decrypt(Secret::Key(&K), Some(&ap), None, &s[..], &mut out).unwrap();
            assert!(info.verified && info.signer == ap.fingerprint() && out == data);
            assert!(dec(&s, None).is_ok());
            assert!(dec(&s, Some(&pq::SecretKey::generate().public())).is_err());
            // Truncating the trailer or changing the announced set breaks it.
            assert!(dec(&s[..s.len() - 1], Some(&ap)).is_err());
            let mut t = s.clone();
            t[header_len() + 1] = Ed25519 as u8; // first sig ID: the header is in H, so chunk 0 fails
            assert!(dec(&t, Some(&ap)).is_err());
        }
    }

    #[test]
    fn stream_planes() {
        let data = vec![5u8; 3000];
        let mut s = Vec::new();
        encrypt(Secret::Key(&K), &S, KdfParams::default(), Suite::CascadeV4, Plane::Purple, SMALL, None, &data[..], &mut s).unwrap();
        let mut out = Vec::new();
        assert_eq!(decrypt(Secret::Key(&K), None, Some(Plane::Purple), &s[..], &mut out).unwrap().plane, Plane::Purple);
        assert_eq!(out, data);
        // Wrong plane: refused before any plaintext is written.
        let mut out = Vec::new();
        assert!(decrypt(Secret::Key(&K), None, Some(Plane::Green), &s[..], &mut out).unwrap_err().contains("purple plane"));
        assert!(out.is_empty());
        // Relabel the header (plane is its last byte): the first chunk fails.
        let mut t = s.clone();
        t[header_len() - 1] = Plane::Green as u8;
        assert!(decrypt(Secret::Key(&K), None, Some(Plane::Green), &t[..], &mut Vec::new()).unwrap_err().contains("authentication failed"));
    }
}
