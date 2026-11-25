//! HC640 block cipher: 128-bit block, 256-bit key, 16-round substitution-permutation network.
//!
//! Round r (0..ROUNDS):  AddRoundKey -> SubBytes -> BytePermute -> WordMix
//! Final:                AddRoundKey (whitening)
//!
//! Constant-time: there are no lookup tables and no branches or memory indices that
//! depend on key or data. The S-box is *computed*, bitsliced: the 16 state bytes are
//! transposed into 8 bit-planes (u16 each) and GF(2^8) inversion is done with AND/XOR
//! on the planes, so all 16 bytes are substituted at once in a fixed instruction sequence.


pub const BLOCK: usize = 16;
pub const KEY: usize = 32;
pub const ROUNDS: usize = 16;

/// Byte permutation: output byte i takes input byte PERM[i] (5i mod 16).
/// Every output 32-bit word gets one byte from each input word.
const PERM: [usize; 16] = {
    let mut p = [0usize; 16];
    let mut i = 0;
    while i < 16 {
        p[i] = (5 * i) % 16;
        i += 1;
    }
    p
};

/// Affine constant for the H-Code S-box (AES uses 0x63; ours is distinct).
const SBOX_CONST: u8 = 0xC5;

/// Blocks processed in parallel by the bitsliced S-box.
pub const BATCH: usize = 8;

/// 8 bit-planes: plane j, bit (16*blk + i) = bit j of byte i of block blk.
type Planes = [u128; 8];

/// Collect bit 0 of each of the 8 bytes of `x` into one byte (byte k -> bit k).
#[inline(always)]
fn gather8(x: u64) -> u16 {
    ((x & 0x0101_0101_0101_0101).wrapping_mul(0x0102_0408_1020_4080) >> 56) as u16
}

/// Inverse of `gather8`: bit k of `b` -> bit 0 of byte k.
#[inline(always)]
fn spread8(b: u16) -> u64 {
    let b = b as u64 & 0xFF;
    ((b & 0x7F).wrapping_mul(0x0002_0408_1020_4081) & 0x0101_0101_0101_0101) | ((b >> 7) << 56)
}

fn to_planes(blocks: &[[u8; 16]; BATCH]) -> Planes {
    let mut p = [0u128; 8];
    for (b, s) in blocks.iter().enumerate() {
        let lo = u64::from_le_bytes(s[..8].try_into().unwrap());
        let hi = u64::from_le_bytes(s[8..].try_into().unwrap());
        for (j, plane) in p.iter_mut().enumerate() {
            *plane |= ((gather8(lo >> j) | (gather8(hi >> j) << 8)) as u128) << (16 * b);
        }
    }
    p
}

fn from_planes(p: &Planes, blocks: &mut [[u8; 16]; BATCH]) {
    for (b, out) in blocks.iter_mut().enumerate() {
        let (mut lo, mut hi) = (0u64, 0u64);
        for (j, &plane) in p.iter().enumerate() {
            let bits = (plane >> (16 * b)) as u16;
            lo |= spread8(bits) << j;
            hi |= spread8(bits >> 8) << j;
        }
        out[..8].copy_from_slice(&lo.to_le_bytes());
        out[8..].copy_from_slice(&hi.to_le_bytes());
    }
}

/// Reduce a 15-term product mod x^8 + x^4 + x^3 + x + 1:
/// x^k = x^(k-4) + x^(k-5) + x^(k-7) + x^(k-8)  for k >= 8.
#[inline(always)]
fn bs_reduce(mut prod: [u128; 15]) -> Planes {
    for k in (8..15).rev() {
        let t = prod[k];
        prod[k - 4] ^= t;
        prod[k - 5] ^= t;
        prod[k - 7] ^= t;
        prod[k - 8] ^= t;
    }
    prod[..8].try_into().unwrap()
}

/// Bitsliced multiply in GF(2^8).
#[inline(always)]
fn bs_mul(a: &Planes, b: &Planes) -> Planes {
    let mut prod = [0u128; 15];
    for i in 0..8 {
        for j in 0..8 {
            prod[i + j] ^= a[i] & b[j];
        }
    }
    bs_reduce(prod)
}

/// Bitsliced squaring. Linear in GF(2^8): (sum a_i x^i)^2 = sum a_i x^(2i).
#[inline(always)]
fn bs_sq(a: &Planes) -> Planes {
    let mut prod = [0u128; 15];
    for i in 0..8 {
        prod[2 * i] = a[i];
    }
    bs_reduce(prod)
}

/// x^254 = x^-1 (and 0 -> 0), using 4 multiplies + 7 squarings:
/// x^3 = x^2*x, x^15 = x^12*x^3, x^254 = x^240 * x^12 * x^2.
fn bs_inv(x: &Planes) -> Planes {
    let x2 = bs_sq(x);
    let x3 = bs_mul(&x2, x);
    let x12 = bs_sq(&bs_sq(&x3));
    let x15 = bs_mul(&x12, &x3);
    let x240 = bs_sq(&bs_sq(&bs_sq(&bs_sq(&x15))));
    bs_mul(&bs_mul(&x240, &x12), &x2)
}

/// Affine map: out = b ^ rotl(b,1) ^ rotl(b,2) ^ rotl(b,3) ^ rotl(b,4) ^ SBOX_CONST.
fn bs_affine(b: &Planes) -> Planes {
    core::array::from_fn(|j| {
        let c = 0u128.wrapping_sub(((SBOX_CONST >> j) & 1) as u128);
        b[j] ^ b[(j + 7) % 8] ^ b[(j + 6) % 8] ^ b[(j + 5) % 8] ^ b[(j + 4) % 8] ^ c
    })
}

/// Inverse affine: b = rotl(y,1) ^ rotl(y,3) ^ rotl(y,6), where y = s ^ SBOX_CONST.
fn bs_inv_affine(s: &Planes) -> Planes {
    let y: Planes = core::array::from_fn(|j| s[j] ^ 0u128.wrapping_sub(((SBOX_CONST >> j) & 1) as u128));
    core::array::from_fn(|j| y[(j + 7) % 8] ^ y[(j + 5) % 8] ^ y[(j + 2) % 8])
}

fn sub_bytes_batch(blocks: &mut [[u8; 16]; BATCH]) {
    let p = bs_affine(&bs_inv(&to_planes(blocks)));
    from_planes(&p, blocks);
}

fn inv_sub_bytes_batch(blocks: &mut [[u8; 16]; BATCH]) {
    let p = bs_inv(&bs_inv_affine(&to_planes(blocks)));
    from_planes(&p, blocks);
}

fn sub_bytes(s: &mut [u8; 16]) {
    let mut b = [[0u8; 16]; BATCH];
    b[0] = *s;
    sub_bytes_batch(&mut b);
    *s = b[0];
}

#[cfg(test)]
fn inv_sub_bytes(s: &mut [u8; 16]) {
    let mut b = [[0u8; 16]; BATCH];
    b[0] = *s;
    inv_sub_bytes_batch(&mut b);
    *s = b[0];
}

fn words(s: &[u8; 16]) -> [u32; 4] {
    core::array::from_fn(|i| u32::from_le_bytes(s[4 * i..4 * i + 4].try_into().unwrap()))
}

fn unwords(w: [u32; 4], s: &mut [u8; 16]) {
    for i in 0..4 {
        s[4 * i..4 * i + 4].copy_from_slice(&w[i].to_le_bytes());
    }
}

/// WordMix rotation constants, chosen by search (cryptanalysis, round 1) to raise the byte
/// branch number of BytePermute+WordMix. Proven (examples/linear.rs, exhaustive over <= 3
/// active bytes in both directions): differential and linear branch number = 8 exactly.
/// The v0.1 constants gave 2.
const MIX_ROT: [u32; 8] = [26, 23, 30, 27, 19, 7, 6, 22];
const MIX_PASSES: usize = 2;

/// Invertible linear word mix (each step XORs a word with rotations of *other* words).
fn mix(s: &mut [u8; 16]) {
    let r = MIX_ROT;
    let mut w = words(s);
    for _ in 0..MIX_PASSES {
        w[0] ^= w[1].rotate_left(r[0]) ^ w[3].rotate_left(r[1]);
        w[1] ^= w[2].rotate_left(r[2]) ^ w[0].rotate_left(r[3]);
        w[2] ^= w[3].rotate_left(r[4]) ^ w[1].rotate_left(r[5]);
        w[3] ^= w[0].rotate_left(r[6]) ^ w[2].rotate_left(r[7]);
    }
    unwords(w, s);
}

fn inv_mix(s: &mut [u8; 16]) {
    let r = MIX_ROT;
    let mut w = words(s);
    for _ in 0..MIX_PASSES {
        w[3] ^= w[0].rotate_left(r[6]) ^ w[2].rotate_left(r[7]);
        w[2] ^= w[3].rotate_left(r[4]) ^ w[1].rotate_left(r[5]);
        w[1] ^= w[2].rotate_left(r[2]) ^ w[0].rotate_left(r[3]);
        w[0] ^= w[1].rotate_left(r[0]) ^ w[3].rotate_left(r[1]);
    }
    unwords(w, s);
}

fn permute(s: &mut [u8; 16]) {
    let src = *s;
    for i in 0..16 {
        s[i] = src[PERM[i]];
    }
}

fn inv_permute(s: &mut [u8; 16]) {
    let src = *s;
    for i in 0..16 {
        s[PERM[i]] = src[i];
    }
}

pub struct Hc640 {
    rk: [[u8; BLOCK]; ROUNDS + 1],
}

impl Hc640 {
    /// Key schedule: a 256-bit Feistel network whose round function F is two key-less
    /// HC640 rounds (SubBytes, BytePermute, WordMix) plus a per-round constant:
    ///   (A, B) <- (B ^ F(F(A ^ RC_r)), A);  rk[r] = A
    /// Replaces the v0.1 XOR-chain schedule, whose round keys only ever reached ~39%
    /// change from a 1-bit key flip (cryptanalysis, round 1).
    pub fn new(key: &[u8; KEY]) -> Self {
        let mut a: [u8; BLOCK] = key[..16].try_into().unwrap();
        let mut b: [u8; BLOCK] = key[16..].try_into().unwrap();
        let mut rk = [[0u8; BLOCK]; ROUNDS + 1];
        for (r, out) in rk.iter_mut().enumerate() {
            let rc = 0x9E37_79B9_7F4A_7C15_F39C_C060_5CED_C834u128.wrapping_mul(r as u128 + 1);
            let mut t = a;
            xor(&mut t, &rc.to_le_bytes());
            for _ in 0..2 {
                sub_bytes(&mut t);
                permute(&mut t);
                mix(&mut t);
            }
            xor(&mut t, &b);
            b = a;
            a = t;
            *out = a;
        }
        Hc640 { rk }
    }

    /// Encrypts 8 independent blocks at once (the fast path; CTR uses this).
    pub fn encrypt_blocks(&self, blocks: &mut [[u8; BLOCK]; BATCH]) {
        self.encrypt_blocks_reduced(blocks, ROUNDS);
    }

    /// Reduced-round encryption, for cryptanalysis only (`rounds` rounds + whitening key).
    #[doc(hidden)]
    pub fn encrypt_blocks_reduced(&self, blocks: &mut [[u8; BLOCK]; BATCH], rounds: usize) {
        assert!(rounds <= ROUNDS);
        for r in 0..rounds {
            blocks.iter_mut().for_each(|b| xor(b, &self.rk[r]));
            sub_bytes_batch(blocks);
            for b in blocks.iter_mut() {
                permute(b);
                mix(b);
            }
        }
        blocks.iter_mut().for_each(|b| xor(b, &self.rk[rounds]));
    }

    /// Round keys, for cryptanalysis only.
    #[doc(hidden)]
    pub fn round_keys(&self) -> &[[u8; BLOCK]; ROUNDS + 1] {
        &self.rk
    }

    /// The round's linear layer (BytePermute then WordMix), for cryptanalysis only.
    #[doc(hidden)]
    pub fn linear_layer(b: &mut [u8; BLOCK]) {
        permute(b);
        mix(b);
    }

    /// The S-box applied to one byte, for cryptanalysis only.
    #[doc(hidden)]
    pub fn sbox(x: u8) -> u8 {
        let mut s = [x; 16];
        sub_bytes(&mut s);
        s[0]
    }

    pub fn decrypt_blocks(&self, blocks: &mut [[u8; BLOCK]; BATCH]) {
        blocks.iter_mut().for_each(|b| xor(b, &self.rk[ROUNDS]));
        for r in (0..ROUNDS).rev() {
            for b in blocks.iter_mut() {
                inv_mix(b);
                inv_permute(b);
            }
            inv_sub_bytes_batch(blocks);
            blocks.iter_mut().for_each(|b| xor(b, &self.rk[r]));
        }
    }

    pub fn encrypt_block(&self, b: &mut [u8; BLOCK]) {
        let mut batch = [[0u8; BLOCK]; BATCH];
        batch[0] = *b;
        self.encrypt_blocks(&mut batch);
        *b = batch[0];
    }

    pub fn decrypt_block(&self, b: &mut [u8; BLOCK]) {
        let mut batch = [[0u8; BLOCK]; BATCH];
        batch[0] = *b;
        self.decrypt_blocks(&mut batch);
        *b = batch[0];
    }
}

fn xor(b: &mut [u8; BLOCK], k: &[u8; BLOCK]) {
    b.iter_mut().zip(k).for_each(|(x, y)| *x ^= y);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Slow scalar reference S-box (test-only; uses branches, NOT constant-time).
    fn reference_sbox() -> [u8; 256] {
        fn gf_mul(mut a: u8, mut b: u8) -> u8 {
            let mut p = 0u8;
            while b != 0 {
                if b & 1 != 0 {
                    p ^= a;
                }
                let hi = a & 0x80;
                a <<= 1;
                if hi != 0 {
                    a ^= 0x1B;
                }
                b >>= 1;
            }
            p
        }
        core::array::from_fn(|x| {
            let b = (1..=255u8).find(|&y| gf_mul(x as u8, y) == 1).unwrap_or(0);
            b ^ b.rotate_left(1) ^ b.rotate_left(2) ^ b.rotate_left(3) ^ b.rotate_left(4) ^ SBOX_CONST
        })
    }

    #[test]
    fn bitsliced_sbox_matches_reference_and_inverts() {
        let reference = reference_sbox();
        let mut seen = [false; 256];
        for base in (0..256).step_by(16) {
            let input: [u8; 16] = core::array::from_fn(|i| (base + i) as u8);
            let mut s = input;
            sub_bytes(&mut s);
            for i in 0..16 {
                assert_eq!(s[i], reference[base + i], "S-box mismatch at {}", base + i);
                assert!(!seen[s[i] as usize]);
                seen[s[i] as usize] = true;
            }
            inv_sub_bytes(&mut s);
            assert_eq!(s, input);
        }
    }

    #[test]
    fn batch_matches_single() {
        let c = Hc640::new(&[3u8; 32]);
        let mut batch: [[u8; 16]; BATCH] = core::array::from_fn(|b| core::array::from_fn(|i| (b * 16 + i) as u8));
        let orig = batch;
        c.encrypt_blocks(&mut batch);
        for (b, o) in batch.iter().zip(&orig) {
            let mut single = *o;
            c.encrypt_block(&mut single);
            assert_eq!(*b, single);
        }
        c.decrypt_blocks(&mut batch);
        assert_eq!(batch, orig);
    }

    /// Regression guard for the v0.1 flaw (branch number 2): every 1-active-byte input must
    /// give at least 12 active bytes in+out of the linear layer.
    #[test]
    fn linear_layer_branch_number() {
        for i in 0..16 {
            for v in 1..=255u8 {
                let mut x = [0u8; 16];
                x[i] = v;
                Hc640::linear_layer(&mut x);
                let active = 1 + x.iter().filter(|&&b| b != 0).count();
                assert!(active >= 12, "byte {i} = {v:#04x} gives only {active} active bytes");
            }
        }
    }

    /// Fixed known-answer vector for HC640 v2 (round-2 fixes: new WordMix, Feistel key schedule).
    #[test]
    fn known_answer() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let c = Hc640::new(&key);
        let mut b: [u8; 16] = core::array::from_fn(|i| (i * 17) as u8);
        for _ in 0..1000 {
            c.encrypt_block(&mut b);
        }
        let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
        assert_eq!(hex, "c7393d2ec18d0cc822f32cd761067f9f");
    }

    #[test]
    fn layers_invert() {
        let mut s: [u8; 16] = core::array::from_fn(|i| (i * 37 + 11) as u8);
        let orig = s;
        mix(&mut s);
        inv_mix(&mut s);
        permute(&mut s);
        inv_permute(&mut s);
        assert_eq!(s, orig);
    }

    #[test]
    fn block_roundtrip() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let c = Hc640::new(&key);
        let pt: [u8; 16] = *b"In the beginning";
        let mut b = pt;
        c.encrypt_block(&mut b);
        assert_ne!(b, pt);
        c.decrypt_block(&mut b);
        assert_eq!(b, pt);
    }

    /// Quick avalanche sanity check: flipping one plaintext bit should flip ~50% of output bits.
    #[test]
    fn avalanche_sanity() {
        let key: [u8; 32] = core::array::from_fn(|i| (i * 7) as u8);
        let c = Hc640::new(&key);
        let mut total = 0u32;
        let mut n = 0u32;
        for seed in 0..64u8 {
            let base: [u8; 16] = core::array::from_fn(|i| seed.wrapping_mul(31).wrapping_add(i as u8));
            let mut a = base;
            c.encrypt_block(&mut a);
            for bit in 0..128 {
                let mut b = base;
                b[bit / 8] ^= 1 << (bit % 8);
                c.encrypt_block(&mut b);
                total += a.iter().zip(&b).map(|(x, y)| (x ^ y).count_ones()).sum::<u32>();
                n += 128;
            }
        }
        let ratio = total as f64 / n as f64;
        assert!((0.48..0.52).contains(&ratio), "avalanche ratio {ratio}");
    }
}
