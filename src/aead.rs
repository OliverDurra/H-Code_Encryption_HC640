//! XHC640-Poly1305: authenticated encryption with associated data (AEAD).
//!
//! Same construction as XChaCha20-Poly1305 (RFC 8439 + the XChaCha extended-nonce draft),
//! with the HC640 block cipher in place of ChaCha20:
//!
//! ```text
//! key  K: 32 bytes      nonce N: 24 bytes (safe to choose at random)      tag: 16 bytes
//!
//! 1. Subkey (HHC640):  K' = E_K(N[0..15] || 0x01) || E_K(N[0..15] || 0x02)
//! 2. Counter block i:  N[15..24] (9 bytes) || i as 7-byte big-endian
//! 3. One-time Poly1305 key = E_K'(block 0) || E_K'(block 1)
//! 4. Ciphertext        = plaintext XOR E_K'(block 2, 3, ...)
//! 5. Tag = Poly1305(otk, AAD || pad16 || CT || pad16 || le64(len AAD) || le64(len CT))
//! ```
//!
//! Security reduces to HC640 being a good pseudorandom permutation; Poly1305 itself is a
//! vetted one-time authenticator (Poly1305 was first published as Poly1305-AES).
//! Limits: 2^56 blocks (1 EiB) per message. Nonces may be random: the full 192-bit nonce
//! must not repeat, and q random nonces collide with probability ~q^2 / 2^193.

use crate::cipher::{Hc640, BATCH, BLOCK, WIDE, WIDER};
use poly1305::universal_hash::{KeyInit, UniversalHash};
use poly1305::Poly1305;

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;

const SUBKEY_NONCE: usize = 15;
const INNER_NONCE: usize = NONCE_LEN - SUBKEY_NONCE; // 9
const MAX_BLOCKS: u64 = 1 << 56;

/// HHC640: derive a per-nonce 256-bit subkey from the first 15 nonce bytes.
/// Both halves go through one 8-block call.
fn subkey(c: &Hc640, nonce: &[u8; NONCE_LEN]) -> [u8; KEY_LEN] {
    let mut blocks = [[0u8; BLOCK]; BATCH];
    for (i, b) in blocks[..2].iter_mut().enumerate() {
        b[..SUBKEY_NONCE].copy_from_slice(&nonce[..SUBKEY_NONCE]);
        b[BLOCK - 1] = i as u8 + 1;
    }
    c.encrypt_blocks(&mut blocks);
    let mut out = [0u8; KEY_LEN];
    out[..BLOCK].copy_from_slice(&blocks[0]);
    out[BLOCK..].copy_from_slice(&blocks[1]);
    out
}

/// Bytes of message keystream computed in the same 8-block call as the one-time Poly1305 key
/// (blocks 2..8). Messages up to this size cost one block-cipher call after the key schedule.
const HEAD: usize = (BATCH - 2) * BLOCK;

fn counter_block(inner: &[u8; INNER_NONCE], i: u64) -> [u8; BLOCK] {
    let mut b = [0u8; BLOCK];
    b[..INNER_NONCE].copy_from_slice(inner);
    b[INNER_NONCE..].copy_from_slice(&i.to_be_bytes()[1..]);
    b
}

/// XOR `data` with keystream blocks starting at counter `start`. Picks the widest batch that the
/// remaining data can use: 32 blocks (AVX-512, if enabled), 16 (AVX2) or 8, so short messages don't compute
/// keystream they throw away.
fn ctr(c: &Hc640, inner: &[u8; INNER_NONCE], start: u64, data: &mut [u8]) {
    fn apply<const N: usize>(c: &Hc640, inner: &[u8; INNER_NONCE], base: u64, chunk: &mut [u8]) {
        let mut ks: [[u8; BLOCK]; N] = core::array::from_fn(|j| counter_block(inner, base + j as u64));
        match N {
            WIDER => c.encrypt_blocks32((&mut ks[..]).try_into().unwrap()),
            WIDE => c.encrypt_blocks16((&mut ks[..]).try_into().unwrap()),
            _ => c.encrypt_blocks((&mut ks[..]).try_into().unwrap()),
        }
        chunk.iter_mut().zip(ks.iter().flatten()).for_each(|(d, k)| *d ^= k);
    }
    let mut block = start;
    let mut rest = data;
    while !rest.is_empty() {
        let blocks_left = rest.len().div_ceil(BLOCK);
        let n = if blocks_left > WIDE && crate::cipher::use_avx512() {
            WIDER
        } else if blocks_left > BATCH {
            WIDE
        } else {
            BATCH
        };
        let take = rest.len().min(n * BLOCK);
        let (chunk, tail) = rest.split_at_mut(take);
        match n {
            WIDER => apply::<WIDER>(c, inner, block, chunk),
            WIDE => apply::<WIDE>(c, inner, block, chunk),
            _ => apply::<BATCH>(c, inner, block, chunk),
        }
        block += n as u64;
        rest = tail;
    }
}

/// Per-message state: inner cipher (under the subkey), inner nonce, one-time Poly1305 key, and
/// the keystream for the message's first `HEAD` bytes (counter blocks 2..8), all from one call.
struct Setup {
    cipher: Hc640,
    inner: [u8; INNER_NONCE],
    otk: [u8; 32],
    head: [u8; HEAD],
}

fn setup(outer: &Hc640, nonce: &[u8; NONCE_LEN], len: usize) -> Result<Setup, String> {
    let blocks = (len as u64).div_ceil(BLOCK as u64) + 2;
    if blocks > MAX_BLOCKS {
        return Err("message too long for XHC640-Poly1305".into());
    }
    let cipher = Hc640::new(&subkey(outer, nonce));
    let inner: [u8; INNER_NONCE] = nonce[SUBKEY_NONCE..].try_into().unwrap();
    let mut ks: [[u8; BLOCK]; BATCH] = core::array::from_fn(|j| counter_block(&inner, j as u64));
    cipher.encrypt_blocks(&mut ks);
    let flat = ks.as_flattened();
    Ok(Setup { otk: flat[..32].try_into().unwrap(), head: flat[32..].try_into().unwrap(), cipher, inner })
}

impl Setup {
    /// XORs the keystream from counter block 2 onward into `buf`.
    fn apply(&self, buf: &mut [u8]) {
        let n = buf.len().min(HEAD);
        buf[..n].iter_mut().zip(&self.head).for_each(|(d, k)| *d ^= k);
        if buf.len() > HEAD {
            ctr(&self.cipher, &self.inner, BATCH as u64, &mut buf[HEAD..]);
        }
    }
}

/// Poly1305 over AAD || pad16 || CT || pad16 || le64(len AAD) || le64(len CT), ready to finalize.
fn mac(otk: &[u8; 32], aad: &[u8], ct: &[u8]) -> Poly1305 {
    let mut m = Poly1305::new(&(*otk).into());
    m.update_padded(aad);
    m.update_padded(ct);
    let mut lens = [0u8; 16];
    lens[..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lens[8..].copy_from_slice(&(ct.len() as u64).to_le_bytes());
    m.update_padded(&lens);
    m
}

/// A keyed XHC640-Poly1305 instance. Create once per key and reuse: the outer key
/// schedule is then paid once, not per message.
pub struct XHc640Poly1305 {
    outer: Hc640,
}

impl XHc640Poly1305 {
    pub fn new(key: &[u8; KEY_LEN]) -> Self {
        XHc640Poly1305 { outer: Hc640::new(key) }
    }

    /// Encrypts `buf` in place and returns the 16-byte tag.
    pub fn seal(&self, nonce: &[u8; NONCE_LEN], aad: &[u8], buf: &mut [u8]) -> Result<[u8; TAG_LEN], String> {
        let st = setup(&self.outer, nonce, buf.len())?;
        st.apply(buf);
        Ok(mac(&st.otk, aad, buf).finalize().into())
    }

    /// Verifies the tag (constant time) and only then decrypts `buf` in place.
    /// On failure `buf` is left unchanged.
    pub fn open(&self, nonce: &[u8; NONCE_LEN], aad: &[u8], buf: &mut [u8], tag: &[u8; TAG_LEN]) -> Result<(), String> {
        let st = setup(&self.outer, nonce, buf.len())?;
        mac(&st.otk, aad, buf).verify(&(*tag).into()).map_err(|_| "authentication failed".to_string())?;
        st.apply(buf);
        Ok(())
    }
}

/// One-shot: encrypts `buf` in place and returns the 16-byte tag.
pub fn seal(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN], aad: &[u8], buf: &mut [u8]) -> Result<[u8; TAG_LEN], String> {
    XHc640Poly1305::new(key).seal(nonce, aad, buf)
}

/// One-shot: verifies the tag and only then decrypts `buf` in place.
pub fn open(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN], aad: &[u8], buf: &mut [u8], tag: &[u8; TAG_LEN]) -> Result<(), String> {
    XHc640Poly1305::new(key).open(nonce, aad, buf, tag)
}

#[cfg(test)]
mod tests {
    use super::*;

    const K: [u8; 32] = [0x42; 32];
    const N: [u8; 24] = [0x24; 24];

    #[test]
    fn roundtrip_many_lengths() {
        for len in [0usize, 1, 15, 16, 17, 31, 32, 33, 127, 128, 129, 1000, 4097] {
            let pt: Vec<u8> = (0..len).map(|i| (i * 7) as u8).collect();
            let mut buf = pt.clone();
            let tag = seal(&K, &N, b"header", &mut buf).unwrap();
            if len > 0 {
                assert_ne!(buf, pt);
            }
            open(&K, &N, b"header", &mut buf, &tag).unwrap();
            assert_eq!(buf, pt);
        }
    }

    #[test]
    fn rejects_any_change() {
        let mut ct = b"Blessed are the pure in heart".to_vec();
        let tag = seal(&K, &N, b"aad", &mut ct).unwrap();
        let mut n2 = N;
        n2[23] ^= 1;
        let mut n3 = N;
        n3[0] ^= 1;
        let mut k2 = K;
        k2[0] ^= 1;
        for (k, n, aad) in [(K, n2, b"aad".as_slice()), (K, n3, b"aad"), (k2, N, b"aad"), (K, N, b"aaD"), (K, N, b"")] {
            assert!(open(&k, &n, aad, &mut ct.clone(), &tag).is_err());
        }
        for i in 0..ct.len() {
            let mut bad = ct.clone();
            bad[i] ^= 0x80;
            assert!(open(&K, &N, b"aad", &mut bad, &tag).is_err());
        }
        let mut bad_tag = tag;
        bad_tag[15] ^= 1;
        assert!(open(&K, &N, b"aad", &mut ct.clone(), &bad_tag).is_err());
        // failed open must not leave plaintext in the buffer
        let mut buf = ct.clone();
        let _ = open(&K, &N, b"wrong", &mut buf, &tag);
        assert_eq!(buf, ct);
    }

    #[test]
    fn nonce_halves_both_matter() {
        // Subkey half (bytes 0..15) and inner half (15..24) must each change the keystream.
        let mut a = [0u8; 64];
        let mut b = [0u8; 64];
        let mut c = [0u8; 64];
        let mut n_sub = N;
        n_sub[3] ^= 1;
        let mut n_inner = N;
        n_inner[20] ^= 1;
        seal(&K, &N, b"", &mut a).unwrap();
        seal(&K, &n_sub, b"", &mut b).unwrap();
        seal(&K, &n_inner, b"", &mut c).unwrap();
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_ne!(b, c);
    }

    /// Fixed known-answer vector (XHC640-Poly1305 v1). Changes only if the algorithm changes.
    #[test]
    fn known_answer() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let nonce: [u8; 24] = core::array::from_fn(|i| 0x40 + i as u8);
        let mut buf = b"In the beginning was the Word".to_vec();
        let tag = seal(&key, &nonce, b"HC640", &mut buf).unwrap();
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        assert_eq!(
            format!("{}{}", hex(&buf), hex(&tag)),
            "b3955f26749bc976c21d1a59cfdc07aceafd1a8d0652f704edca0cd00872954081daa12a647823163ac85115dc"
        );
    }

    /// Recompute the construction from the spec in the module docs, block by block, using
    /// only `Hc640::encrypt_block` and one-shot Poly1305. Proves the docs match the code.
    #[test]
    fn matches_spec_from_raw_primitives() {
        let key: [u8; 32] = core::array::from_fn(|i| (i * 3) as u8);
        let nonce: [u8; 24] = core::array::from_fn(|i| (200 - i) as u8);
        let aad = b"associated data, 37 bytes long......";
        // Lengths around every boundary the implementation has: the keystream computed with the
        // one-time key (96 bytes), the 8-, 16- and 32-block batches, and long messages.
        for len in [0usize, 1, 15, 16, 17, 95, 96, 97, 127, 128, 129, 223, 224, 225, 300, 352, 353, 609, 4097] {
            let pt: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();

            // 1. subkey
            let outer = Hc640::new(&key);
            let mut sk = [0u8; 32];
            for i in 0..2 {
                let mut b = [0u8; 16];
                b[..15].copy_from_slice(&nonce[..15]);
                b[15] = i as u8 + 1;
                outer.encrypt_block(&mut b);
                sk[16 * i..16 * i + 16].copy_from_slice(&b);
            }
            let inner = Hc640::new(&sk);
            let block = |i: u64| {
                let mut b = [0u8; 16];
                b[..9].copy_from_slice(&nonce[15..]);
                b[9..].copy_from_slice(&i.to_be_bytes()[1..]);
                inner.encrypt_block(&mut b);
                b
            };
            // 3. one-time key, 4. ciphertext
            let otk: Vec<u8> = [block(0), block(1)].concat();
            let ks: Vec<u8> = (2..2 + pt.len().div_ceil(16) as u64).flat_map(block).collect();
            let ct: Vec<u8> = pt.iter().zip(&ks).map(|(p, k)| p ^ k).collect();
            // 5. tag over the padded transcript
            let mut t = aad.to_vec();
            t.resize(t.len().div_ceil(16) * 16, 0);
            t.extend_from_slice(&ct);
            t.resize(t.len().div_ceil(16) * 16, 0);
            t.extend_from_slice(&(aad.len() as u64).to_le_bytes());
            t.extend_from_slice(&(ct.len() as u64).to_le_bytes());
            let otk: [u8; 32] = otk.try_into().unwrap();
            let tag: [u8; 16] = Poly1305::new(&otk.into()).compute_unpadded(&t).into();

            let mut buf = pt.clone();
            assert_eq!(seal(&key, &nonce, aad, &mut buf).unwrap(), tag, "len {len}");
            assert_eq!(buf, ct, "len {len}");
            open(&key, &nonce, aad, &mut buf, &tag).unwrap();
            assert_eq!(buf, pt, "len {len}");
        }
    }
}
