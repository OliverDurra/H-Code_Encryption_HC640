//! HC640 v4: an ARX stream cipher (add, rotate, XOR on 64-bit words), and its AEAD.
//!
//! Design, deliberately built from well-studied parts rather than new constants:
//! - State: 16 x 64-bit words (1024 bits) as a 4x4 matrix, like BLAKE2b.
//! - Core function G: BLAKE2b's G without message words (rotations 32, 24, 16, 63).
//! - Rounds: ChaCha's structure, alternating column and diagonal rounds; 20 rounds, matching
//!   ChaCha20's margin (raised from 16 after the round-6 analysis).
//! - Mode: ChaCha's counter-mode keystream with feed-forward (output = rounds(state) + state),
//!   128 bytes of keystream per block.
//!
//! In short: the BLAKE2b permutation in ChaCha's keystream construction, with a native 192-bit
//! nonce (no extended-nonce subkey step needed).
//!
//! ```text
//! row 0: C0 C1 C2 C3        "HC640 v4 ARX 1024-bit keystream" (ASCII, little-endian words)
//! row 1: k0 k1 k2 k3        256-bit key (little-endian words)
//! row 2: n0 n1 n2 ctr       192-bit nonce, 64-bit block counter
//! row 3: D0 D1 D2 D3        fractional parts of sqrt(23), sqrt(29), sqrt(31), sqrt(37)
//!
//! G(a, b, c, d):  a += b; d ^= a; d >>>= 32;  c += d; b ^= c; b >>>= 24;
//!                 a += b; d ^= a; d >>>= 16;  c += d; b ^= c; b >>>= 63;
//! column round:   G(0,4,8,12) G(1,5,9,13) G(2,6,10,14) G(3,7,11,15)
//! diagonal round: G(0,5,10,15) G(1,6,11,12) G(2,7,8,13) G(3,4,9,14)
//! ```
//!
//! AEAD (HC640v4-Poly1305, RFC 8439 layout): one-time Poly1305 key = first 32 bytes of block 0;
//! encryption uses blocks 1, 2, ...; tag over AAD || pad || CT || pad || le64 lengths.

use poly1305::universal_hash::{KeyInit, UniversalHash};
use poly1305::Poly1305;

pub const ROUNDS: usize = 20;
pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;
pub const BLOCK_BYTES: usize = 128;

const C: [u64; 4] = [0x3476_2030_3436_4348, 0x3230_3120_5852_4120, 0x656b_2074_6962_2d34, 0x006d_6165_7274_7379];
const D: [u64; 4] = [0xcbbb_9d5d_c105_9ed8, 0x629a_292a_367c_d507, 0x9159_015a_3070_dd17, 0x152f_ecd8_f70e_5939];

/// A 64-bit word, or N of them side by side (one per block) for SIMD.
pub(crate) trait Word: Copy {
    fn add(self, o: Self) -> Self;
    fn xor(self, o: Self) -> Self;
    fn rotr(self, k: u32) -> Self;
}

impl Word for u64 {
    #[inline(always)]
    fn add(self, o: Self) -> Self {
        self.wrapping_add(o)
    }
    #[inline(always)]
    fn xor(self, o: Self) -> Self {
        self ^ o
    }
    #[inline(always)]
    fn rotr(self, k: u32) -> Self {
        self.rotate_right(k)
    }
}

/// N blocks in parallel: element i of every word belongs to block i.
#[derive(Clone, Copy)]
pub(crate) struct V<const N: usize>([u64; N]);

impl<const N: usize> Word for V<N> {
    #[inline(always)]
    fn add(self, o: Self) -> Self {
        V(core::array::from_fn(|i| self.0[i].wrapping_add(o.0[i])))
    }
    #[inline(always)]
    fn xor(self, o: Self) -> Self {
        V(core::array::from_fn(|i| self.0[i] ^ o.0[i]))
    }
    #[inline(always)]
    fn rotr(self, k: u32) -> Self {
        V(self.0.map(|x| x.rotate_right(k)))
    }
}

#[inline(always)]
fn g<W: Word>(s: &mut [W; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].add(s[b]);
    s[d] = s[d].xor(s[a]).rotr(32);
    s[c] = s[c].add(s[d]);
    s[b] = s[b].xor(s[c]).rotr(24);
    s[a] = s[a].add(s[b]);
    s[d] = s[d].xor(s[a]).rotr(16);
    s[c] = s[c].add(s[d]);
    s[b] = s[b].xor(s[c]).rotr(63);
}

/// `rounds` rounds (column, diagonal, column, ...) then feed-forward. ROUNDS = 20.
#[inline(always)]
fn permute_ff<W: Word>(input: &[W; 16], rounds: usize) -> [W; 16] {
    let mut s = *input;
    for r in 0..rounds {
        if r % 2 == 0 {
            g(&mut s, 0, 4, 8, 12);
            g(&mut s, 1, 5, 9, 13);
            g(&mut s, 2, 6, 10, 14);
            g(&mut s, 3, 7, 11, 15);
        } else {
            g(&mut s, 0, 5, 10, 15);
            g(&mut s, 1, 6, 11, 12);
            g(&mut s, 2, 7, 8, 13);
            g(&mut s, 3, 4, 9, 14);
        }
    }
    core::array::from_fn(|i| s[i].add(input[i]))
}

fn words<const N: usize>(b: &[u8]) -> [u64; N] {
    core::array::from_fn(|i| u64::from_le_bytes(b[8 * i..8 * i + 8].try_into().unwrap()))
}

fn initial_state(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN], counter: u64) -> [u64; 16] {
    let k: [u64; 4] = words(key);
    let n: [u64; 3] = words(nonce);
    [C[0], C[1], C[2], C[3], k[0], k[1], k[2], k[3], n[0], n[1], n[2], counter, D[0], D[1], D[2], D[3]]
}

/// One 128-byte keystream block with a chosen number of rounds (rounds < 20 for cryptanalysis only).
#[doc(hidden)]
pub fn block_rounds(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN], counter: u64, rounds: usize) -> [u8; BLOCK_BYTES] {
    let out = permute_ff(&initial_state(key, nonce, counter), rounds);
    let mut b = [0u8; BLOCK_BYTES];
    for (i, w) in out.iter().enumerate() {
        b[8 * i..8 * i + 8].copy_from_slice(&w.to_le_bytes());
    }
    b
}

/// One 128-byte keystream block.
pub fn block(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN], counter: u64) -> [u8; BLOCK_BYTES] {
    block_rounds(key, nonce, counter, ROUNDS)
}

/// N consecutive blocks (counters ctr..ctr+N-1) side by side, XORed into `out` (N * 128 bytes).
#[inline(always)]
fn blocks_xor<const N: usize>(state: &[u64; 16], ctr: u64, out: &mut [u8]) {
    let mut s: [V<N>; 16] = core::array::from_fn(|i| V([state[i]; N]));
    s[11] = V(core::array::from_fn(|j| ctr.wrapping_add(j as u64)));
    let ks = permute_ff(&s, ROUNDS);
    for lane in 0..N {
        let blk = &mut out[lane * BLOCK_BYTES..(lane + 1) * BLOCK_BYTES];
        for (i, w) in ks.iter().enumerate() {
            let x = u64::from_le_bytes(blk[8 * i..8 * i + 8].try_into().unwrap()) ^ w.0[lane];
            blk[8 * i..8 * i + 8].copy_from_slice(&x.to_le_bytes());
        }
    }
}

/// Four consecutive blocks as keystream bytes (tests).
#[cfg(test)]
fn block4(state: &[u64; 16], ctr: u64) -> [u8; 4 * BLOCK_BYTES] {
    let mut b = [0u8; 4 * BLOCK_BYTES];
    blocks_xor::<4>(state, ctr, &mut b);
    b
}

/// Blocks processed per wide call. 8 (two 256-bit registers per word under AVX2) keeps more
/// independent G chains in flight than 4.
pub const PAR: usize = 8;

/// Hand-written AVX2 path, using the standard BLAKE2b tricks: rotate-32 as a 32-bit-half swap,
/// rotate-24 and rotate-16 as byte shuffles, rotate-63 as add + shift, and an in-register 4x4
/// transpose for output. Tested against the generic code.
#[cfg(target_arch = "x86_64")]
mod avx2 {
    use super::{permute_ff, Word, BLOCK_BYTES, PAR, ROUNDS};
    use core::arch::x86_64::*;

    #[derive(Clone, Copy)]
    pub(super) struct Y2(__m256i, __m256i);

    #[inline(always)]
    fn rot(x: __m256i, k: u32) -> __m256i {
        // SAFETY: only reached from inside `blocks_xor`, which requires AVX2.
        unsafe {
            match k {
                32 => _mm256_shuffle_epi32(x, 0xB1),
                24 => _mm256_shuffle_epi8(x, _mm256_setr_epi8(3, 4, 5, 6, 7, 0, 1, 2, 11, 12, 13, 14, 15, 8, 9, 10, 3, 4, 5, 6, 7, 0, 1, 2, 11, 12, 13, 14, 15, 8, 9, 10)),
                16 => _mm256_shuffle_epi8(x, _mm256_setr_epi8(2, 3, 4, 5, 6, 7, 0, 1, 10, 11, 12, 13, 14, 15, 8, 9, 2, 3, 4, 5, 6, 7, 0, 1, 10, 11, 12, 13, 14, 15, 8, 9)),
                63 => _mm256_or_si256(_mm256_add_epi64(x, x), _mm256_srli_epi64(x, 63)),
                _ => unreachable!("v4 only rotates by 32, 24, 16, 63"),
            }
        }
    }

    impl Word for Y2 {
        #[inline(always)]
        fn add(self, o: Self) -> Self {
            // SAFETY: as above.
            unsafe { Y2(_mm256_add_epi64(self.0, o.0), _mm256_add_epi64(self.1, o.1)) }
        }
        #[inline(always)]
        fn xor(self, o: Self) -> Self {
            // SAFETY: as above.
            unsafe { Y2(_mm256_xor_si256(self.0, o.0), _mm256_xor_si256(self.1, o.1)) }
        }
        #[inline(always)]
        fn rotr(self, k: u32) -> Self {
            Y2(rot(self.0, k), rot(self.1, k))
        }
    }

    /// 8 blocks (counters ctr..ctr+7) XORed into `out` (1024 bytes).
    #[target_feature(enable = "avx2")]
    pub(super) fn blocks_xor(state: &[u64; 16], ctr: u64, out: &mut [u8]) {
        assert!(out.len() >= PAR * BLOCK_BYTES);
        let mut s: [Y2; 16] = core::array::from_fn(|i| Y2(_mm256_set1_epi64x(state[i] as i64), _mm256_set1_epi64x(state[i] as i64)));
        let c = |j: u64| ctr.wrapping_add(j) as i64;
        s[11] = Y2(_mm256_setr_epi64x(c(0), c(1), c(2), c(3)), _mm256_setr_epi64x(c(4), c(5), c(6), c(7)));
        let ks = permute_ff(&s, ROUNDS);
        for half in 0..2 {
            for g in 0..4 {
                let w = |i: usize| if half == 0 { ks[4 * g + i].0 } else { ks[4 * g + i].1 };
                let t0 = _mm256_unpacklo_epi64(w(0), w(1));
                let t1 = _mm256_unpackhi_epi64(w(0), w(1));
                let t2 = _mm256_unpacklo_epi64(w(2), w(3));
                let t3 = _mm256_unpackhi_epi64(w(2), w(3));
                let rows = [
                    _mm256_permute2x128_si256(t0, t2, 0x20),
                    _mm256_permute2x128_si256(t1, t3, 0x20),
                    _mm256_permute2x128_si256(t0, t2, 0x31),
                    _mm256_permute2x128_si256(t1, t3, 0x31),
                ];
                for (lane, row) in rows.iter().enumerate() {
                    let off = (4 * half + lane) * BLOCK_BYTES + 32 * g;
                    let p = out[off..off + 32].as_mut_ptr() as *mut __m256i;
                    // SAFETY: `off + 32 <= out.len()` (asserted above); unaligned load/store.
                    unsafe { _mm256_storeu_si256(p, _mm256_xor_si256(_mm256_loadu_si256(p), *row)) };
                }
            }
        }
    }
}

fn blocks_xor_dispatch(state: &[u64; 16], ctr: u64, out: &mut [u8]) {
    #[cfg(target_arch = "x86_64")]
    if std::is_x86_feature_detected!("avx2") {
        // SAFETY: AVX2 is present (checked at runtime just above).
        return unsafe { avx2::blocks_xor(state, ctr, out) };
    }
    blocks_xor::<PAR>(state, ctr, out)
}

#[cfg(test)]
fn block4_dispatch(state: &[u64; 16], ctr: u64) -> [u8; 4 * BLOCK_BYTES] {
    let mut b = [0u8; PAR * BLOCK_BYTES];
    blocks_xor_dispatch(state, ctr, &mut b);
    b[..4 * BLOCK_BYTES].try_into().unwrap()
}

/// XOR `data` with the keystream starting at block `counter`. 4 blocks at a time (AVX2 when present).
pub fn xor_keystream(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN], counter: u64, data: &mut [u8]) {
    let state = initial_state(key, nonce, counter);
    let mut ctr = counter;
    let mut rest = data;
    while rest.len() >= PAR * BLOCK_BYTES {
        let (chunk, tail) = rest.split_at_mut(PAR * BLOCK_BYTES);
        blocks_xor_dispatch(&state, ctr, chunk);
        ctr = ctr.wrapping_add(PAR as u64);
        rest = tail;
    }
    for chunk in rest.chunks_mut(BLOCK_BYTES) {
        let ks = block(key, nonce, ctr);
        chunk.iter_mut().zip(ks.iter()).for_each(|(d, k)| *d ^= k);
        ctr = ctr.wrapping_add(1);
    }
}

fn poly_tag(otk: &[u8; 32], aad: &[u8], ct: &[u8]) -> Poly1305 {
    let mut m = Poly1305::new(&(*otk).into());
    m.update_padded(aad);
    m.update_padded(ct);
    let mut lens = [0u8; 16];
    lens[..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lens[8..].copy_from_slice(&(ct.len() as u64).to_le_bytes());
    m.update_padded(&lens);
    m
}

fn otk(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN]) -> [u8; 32] {
    block(key, nonce, 0)[..32].try_into().unwrap()
}

/// HC640v4-Poly1305: encrypts `buf` in place and returns the 16-byte tag.
pub fn seal(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN], aad: &[u8], buf: &mut [u8]) -> [u8; TAG_LEN] {
    xor_keystream(key, nonce, 1, buf);
    poly_tag(&otk(key, nonce), aad, buf).finalize().into()
}

/// Verifies the tag (constant time) and only then decrypts. On failure `buf` is unchanged.
pub fn open(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN], aad: &[u8], buf: &mut [u8], tag: &[u8; TAG_LEN]) -> Result<(), String> {
    poly_tag(&otk(key, nonce), aad, buf).verify(&(*tag).into()).map_err(|_| "authentication failed".to_string())?;
    xor_keystream(key, nonce, 1, buf);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const K: [u8; 32] = [7; 32];
    const N: [u8; 24] = [9; 24];

    #[test]
    fn constants_are_as_documented() {
        assert_eq!(&C.iter().flat_map(|w| w.to_le_bytes()).collect::<Vec<u8>>()[..31], b"HC640 v4 ARX 1024-bit keystream");
        // D_i = floor(frac(sqrt(p)) * 2^64) for p = 23, 29, 31, 37 (checked to ~1e-15 with f64)
        for (d, p) in D.iter().zip([23f64, 29.0, 31.0, 37.0]) {
            let frac = p.sqrt().fract();
            assert!(((*d as f64) / 2f64.powi(64) - frac).abs() < 1e-12, "{p}");
        }
    }

    #[test]
    fn wide_path_matches_scalar() {
        let st = initial_state(&K, &N, 5);
        for ctr in [0u64, 5, u64::MAX - 1] {
            let w = block4_dispatch(&st, ctr);
            let p = block4(&st, ctr);
            assert_eq!(w, p);
            for lane in 0..4 {
                assert_eq!(&w[lane * 128..lane * 128 + 128], &block(&K, &N, ctr.wrapping_add(lane as u64))[..]);
            }
        }
        // xor_keystream over odd lengths equals block-by-block XOR
        let mut data = vec![0u8; 128 * 9 + 37];
        xor_keystream(&K, &N, 3, &mut data);
        for (i, chunk) in data.chunks(128).enumerate() {
            assert_eq!(chunk, &block(&K, &N, 3 + i as u64)[..chunk.len()]);
        }
    }

    /// The hand-written AVX2 path must equal the generic code for 8 blocks, including counter wrap.
    #[test]
    fn avx2_path_matches_generic() {
        let st = initial_state(&K, &N, 0);
        for ctr in [0u64, 1, 1000, u64::MAX - 3] {
            let mut a = vec![0x5Au8; PAR * BLOCK_BYTES];
            let mut b = a.clone();
            blocks_xor::<PAR>(&st, ctr, &mut a);
            blocks_xor_dispatch(&st, ctr, &mut b);
            assert_eq!(a, b, "ctr {ctr}");
        }
    }

    #[test]
    fn every_key_nonce_counter_bit_matters() {
        let base = block(&K, &N, 1);
        for i in 0..256 {
            let mut k = K;
            k[i / 8] ^= 1 << (i % 8);
            assert_ne!(block(&k, &N, 1), base);
        }
        for i in 0..192 {
            let mut n = N;
            n[i / 8] ^= 1 << (i % 8);
            assert_ne!(block(&K, &n, 1), base);
        }
        assert_ne!(block(&K, &N, 2), base);
    }

    #[test]
    fn aead_roundtrip_and_tamper() {
        for len in [0usize, 1, 127, 128, 129, 511, 512, 513, 5000] {
            let pt: Vec<u8> = (0..len).map(|i| (i * 3) as u8).collect();
            let mut buf = pt.clone();
            let tag = seal(&K, &N, b"hdr", &mut buf);
            if len > 0 {
                assert_ne!(buf, pt);
            }
            let mut ok = buf.clone();
            open(&K, &N, b"hdr", &mut ok, &tag).unwrap();
            assert_eq!(ok, pt);
            assert!(open(&K, &N, b"hdX", &mut buf.clone(), &tag).is_err());
            if len > 0 {
                let mut bad = buf.clone();
                bad[len / 2] ^= 1;
                assert!(open(&K, &N, b"hdr", &mut bad, &tag).is_err());
                assert_eq!(bad[len / 2] ^ 1, buf[len / 2], "failed open must not touch the buffer");
            }
        }
    }

    /// Fixed known-answer vectors (HC640 v4 keystream and AEAD). Change only if the algorithm changes.
    #[test]
    fn known_answer() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let nonce: [u8; 24] = core::array::from_fn(|i| 0x40 + i as u8);
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let ks = block(&key, &nonce, 0);
        let mut buf = b"In the beginning was the Word".to_vec();
        let tag = seal(&key, &nonce, b"HC640", &mut buf);
        assert_eq!(hex(&ks[..32]), KAT_BLOCK0);
        assert_eq!(format!("{}{}", hex(&buf), hex(&tag)), KAT_AEAD);
    }
    const KAT_BLOCK0: &str = "ada0b1245e625d6e1c1e26879dca082a9fd5df7d32a0ef4bfb285fbdba862d50";
    const KAT_AEAD: &str = "efcc5962b69d9c2424a95a474249fefc868208c7bc25016ce3c88be9bddc388c92a03a1afe2b070f4228931d15";

    /// Proof that v4's G and round structure are exactly BLAKE2b's: with an all-zero message block
    /// (the empty message), BLAKE2b-512's compression is 12 BLAKE2 rounds = 24 v4 rounds (column +
    /// diagonal each). Computing BLAKE2b("") with v4's permutation must match the blake2 crate.
    #[test]
    fn g_and_rounds_are_blake2b() {
        use blake2::Digest;
        const IV: [u64; 8] = [
            0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
            0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
        ];
        let mut h = IV;
        h[0] ^= 0x0101_0040; // parameter block: digest length 64, no key, fanout = depth = 1
        let mut v: [u64; 16] = core::array::from_fn(|i| if i < 8 { h[i] } else { IV[i - 8] });
        v[14] = !v[14]; // final-block flag; counter t = 0
        // v4's permute_ff adds the input back; undo that to get the bare permutation.
        let ff = permute_ff(&v, 24);
        let p: [u64; 16] = core::array::from_fn(|i| ff[i].wrapping_sub(v[i]));
        let digest: Vec<u8> = (0..8).flat_map(|i| (h[i] ^ p[i] ^ p[i + 8]).to_le_bytes()).collect();
        assert_eq!(digest, blake2::Blake2b512::digest(b"").to_vec());
    }
}
