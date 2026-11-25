//! HC640 block cipher (v3): 128-bit block, 256-bit key, 16-round substitution-permutation network.
//!
//! Round r (0..ROUNDS):  AddRoundKey -> SubBytes -> BytePermute -> MixColumns
//! Final:                AddRoundKey (whitening)
//!
//! v3 (speed redesign): the WordMix of v2 (32-bit word rotations) is replaced by a wide-trail
//! MixColumns: the MDS matrix circ(2,3,1,1) over GF(2^8)/0x11B applied to each 4-byte column
//! (column c = bytes 4c..4c+3). With the byte permutation i <- 5i mod 16, which sends the four
//! bytes of every column to four different columns in both directions, the wide-trail argument
//! gives >= 5 active S-boxes per 2 rounds through any active column and >= 25 per 4 rounds.
//!
//! Every layer is computed directly on the bitsliced state (8 planes x 128 bits = 8 blocks), so
//! the state is transposed once in and once out per block, not twice per round as in v2,
//! where that transposing took half the time.
//!
//! Constant-time: no lookup tables, no secret-dependent branches or memory indices.


pub const BLOCK: usize = 16;
pub const KEY: usize = 32;
pub const ROUNDS: usize = 16;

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

// ---- Tower-field inversion: GF(2^8) = GF(2^4)[y]/(y^2 + y + 8), GF(2^4) = GF(2)[x]/(x^4 + x + 1).
// Basis-change matrices derived and checked exhaustively by proof/tower.py (field isomorphism for
// all 256^2 products, inverse correct for all 256 inputs). Row i: bitmask of input planes XORed
// into output plane i.
const TO_TOWER: [u8; 8] = [0b10100001, 0b00000100, 0b11111100, 0b00011000, 0b01110000, 0b11010010, 0b10101100, 0b10100000];
const FROM_TOWER: [u8; 8] = [0b10000001, 0b10110000, 0b00000010, 0b11000010, 0b11001010, 0b01010100, 0b10001110, 0b11010100];

#[inline(always)]
fn lin8(p: &Planes, rows: &[u8; 8]) -> Planes {
    core::array::from_fn(|i| (0..8).filter(|k| (rows[i] >> k) & 1 == 1).fold(0u128, |acc, k| acc ^ p[k]))
}

type Nib = [u128; 4];

/// Bitsliced GF(2^4) multiply mod x^4 + x + 1 (16 AND).
#[inline(always)]
fn m4(a: &Nib, b: &Nib) -> Nib {
    let mut p = [0u128; 7];
    for i in 0..4 {
        for j in 0..4 {
            p[i + j] ^= a[i] & b[j];
        }
    }
    for k in (4..7).rev() {
        p[k - 4] ^= p[k];
        p[k - 3] ^= p[k];
    }
    [p[0], p[1], p[2], p[3]]
}

/// GF(2^4) squaring (linear): (a0+a2) + a2 x + (a1+a3) x^2 + a3 x^3.
#[inline(always)]
fn sq4(a: &Nib) -> Nib {
    [a[0] ^ a[2], a[2], a[1] ^ a[3], a[3]]
}

/// Multiply by the tower constant lambda = x^3 (linear).
#[inline(always)]
fn mul_lambda(a: &Nib) -> Nib {
    [a[1], a[1] ^ a[2], a[2] ^ a[3], a[0] ^ a[3]]
}

#[inline(always)]
fn x4(a: &Nib, b: &Nib) -> Nib {
    [a[0] ^ b[0], a[1] ^ b[1], a[2] ^ b[2], a[3] ^ b[3]]
}

/// x^-1 in GF(2^8) (0 -> 0) via the tower field: 5 GF(2^4) multiplies (80 AND) instead of 4
/// GF(2^8) multiplies (256 AND). For a = h y + l:
///   d = lambda h^2 + h l + l^2,  a^-1 = (h d^-1) y + (h + l) d^-1,  d^-1 = d^14 = d^2 d^4 d^8.
#[inline(always)]
fn bs_inv(x: &Planes) -> Planes {
    let t = lin8(x, &TO_TOWER);
    let l: Nib = [t[0], t[1], t[2], t[3]];
    let h: Nib = [t[4], t[5], t[6], t[7]];
    let d = x4(&x4(&mul_lambda(&sq4(&h)), &m4(&h, &l)), &sq4(&l));
    let d2 = sq4(&d);
    let d4 = sq4(&d2);
    let d8 = sq4(&d4);
    let di = m4(&m4(&d2, &d4), &d8);
    let oh = m4(&h, &di);
    let ol = m4(&x4(&h, &l), &di);
    lin8(&[ol[0], ol[1], ol[2], ol[3], oh[0], oh[1], oh[2], oh[3]], &FROM_TOWER)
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

fn sub_bytes(s: &mut [u8; 16]) {
    let mut b = [[0u8; 16]; BATCH];
    b[0] = *s;
    sub_bytes_batch(&mut b);
    *s = b[0];
}

#[cfg(test)]
fn inv_sub_bytes(s: &mut [u8; 16]) {
    let mut p = single_to_planes(s);
    inv_sub_planes(&mut p);
    *s = single_from_planes(&p);
}

/// Repeat a 16-bit lane pattern across the 8 block lanes of a plane.
const fn rep16(m: u16) -> u128 {
    let mut x = 0u128;
    let mut i = 0;
    while i < 8 {
        x |= (m as u128) << (16 * i);
        i += 1;
    }
    x
}

/// Rotate the 4 bytes of every column (each 4-bit nibble of a lane) so that position r takes
/// position (r + k) mod 4.
#[inline(always)]
fn col_rot(x: u128, k: u32) -> u128 {
    let lo = rep16(0x1111) * (0xF >> k) as u128; // nibble positions 0..3-k
    let hi = rep16(0x1111) * ((0xF << (4 - k)) & 0xF) as u128; // positions 4-k..3
    ((x >> k) & lo) | ((x << (4 - k)) & hi)
}

/// Multiply every byte by 2 in GF(2^8)/0x11B, on planes.
#[inline(always)]
fn xtime(a: &Planes) -> Planes {
    [a[7], a[0] ^ a[7], a[1], a[2] ^ a[7], a[3] ^ a[7], a[4], a[5], a[6]]
}

/// MixColumns, circ(2,3,1,1): out_r = 2 a_r + 3 a_{r+1} + a_{r+2} + a_{r+3} within each column.
#[inline(always)]
fn mix_columns(p: &mut Planes) {
    let b = xtime(p);
    for j in 0..8 {
        let a = p[j];
        p[j] = b[j] ^ col_rot(b[j], 1) ^ col_rot(a, 1) ^ col_rot(a, 2) ^ col_rot(a, 3);
    }
}

/// The inverse of MixColumns is MixColumns^3, since circ(2,3,1,1) has order 4 (tested).
fn inv_mix_columns(p: &mut Planes) {
    for _ in 0..3 {
        mix_columns(p);
    }
}

/// Bit moves within each 16-bit lane that realise output byte i <- input byte 5i mod 16:
/// (shift, mask of destination positions). Positive shift = right shift of the source.
const PERM_MOVES: [(i32, u128); 7] = {
    let deltas = [0i32, 4, 8, 12, -4, -8, -12];
    let mut out = [(0i32, 0u128); 7];
    let mut d = 0;
    while d < 7 {
        let mut m = 0u16;
        let mut i = 0;
        while i < 16 {
            if (5 * i) % 16 - i == deltas[d] {
                m |= 1 << i;
            }
            i += 1;
        }
        out[d] = (deltas[d], rep16(m));
        d += 1;
    }
    out
};

#[inline(always)]
fn permute_planes(p: &mut Planes) {
    for plane in p.iter_mut() {
        let x = *plane;
        let mut y = 0u128;
        for &(d, m) in PERM_MOVES.iter() {
            y |= if d >= 0 { x >> d } else { x << -d } & m;
        }
        *plane = y;
    }
}

#[inline(always)]
fn inv_permute_planes(p: &mut Planes) {
    for plane in p.iter_mut() {
        let x = *plane;
        let mut y = 0u128;
        for &(d, m) in PERM_MOVES.iter() {
            // forward moved bits from (dst + d) to dst; undo by moving dst back to dst + d
            let src_mask = if d >= 0 { m << d } else { m >> -d };
            y |= if d >= 0 { (x & m) << d } else { (x & m) >> -d } & src_mask;
        }
        *plane = y;
    }
}

#[inline(always)]
fn sub_planes(p: &mut Planes) {
    *p = bs_affine(&bs_inv(p));
}

#[inline(always)]
fn inv_sub_planes(p: &mut Planes) {
    *p = bs_inv(&bs_inv_affine(p));
}

#[inline(always)]
fn add_key(p: &mut Planes, k: &Planes) {
    p.iter_mut().zip(k).for_each(|(x, y)| *x ^= y);
}

/// Key-less round on planes: SubBytes, BytePermute, MixColumns.
#[inline(always)]
fn round_nokey(p: &mut Planes) {
    sub_planes(p);
    permute_planes(p);
    mix_columns(p);
}

fn single_to_planes(b: &[u8; 16]) -> Planes {
    let mut blocks = [[0u8; 16]; BATCH];
    blocks[0] = *b;
    to_planes(&blocks)
}

fn single_from_planes(p: &Planes) -> [u8; 16] {
    let mut blocks = [[0u8; 16]; BATCH];
    from_planes(p, &mut blocks);
    blocks[0]
}

pub struct Hc640 {
    rk: [[u8; BLOCK]; ROUNDS + 1],
    /// Round keys pre-bitsliced and replicated into all 8 lanes.
    rkp: [Planes; ROUNDS + 1],
}

impl Hc640 {
    /// Key schedule: a 256-bit Feistel network whose round function F is two key-less
    /// HC640 rounds (SubBytes, BytePermute, MixColumns) plus a per-round constant:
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
            let mut tp = single_to_planes(&t);
            round_nokey(&mut tp);
            round_nokey(&mut tp);
            let mut t = single_from_planes(&tp);
            xor(&mut t, &b);
            b = a;
            a = t;
            *out = a;
        }
        let rkp = core::array::from_fn(|r| to_planes(&[rk[r]; BATCH]));
        Hc640 { rk, rkp }
    }

    /// Encrypts 8 independent blocks at once (the fast path; CTR uses this).
    pub fn encrypt_blocks(&self, blocks: &mut [[u8; BLOCK]; BATCH]) {
        self.encrypt_blocks_reduced(blocks, ROUNDS);
    }

    /// Reduced-round encryption, for cryptanalysis only (`rounds` rounds + whitening key).
    #[doc(hidden)]
    pub fn encrypt_blocks_reduced(&self, blocks: &mut [[u8; BLOCK]; BATCH], rounds: usize) {
        assert!(rounds <= ROUNDS);
        let mut p = to_planes(blocks);
        for r in 0..rounds {
            add_key(&mut p, &self.rkp[r]);
            round_nokey(&mut p);
        }
        add_key(&mut p, &self.rkp[rounds]);
        from_planes(&p, blocks);
    }

    /// Round keys, for cryptanalysis only.
    #[doc(hidden)]
    pub fn round_keys(&self) -> &[[u8; BLOCK]; ROUNDS + 1] {
        &self.rk
    }

    /// The round's linear layer (BytePermute then MixColumns), for cryptanalysis only.
    #[doc(hidden)]
    pub fn linear_layer(b: &mut [u8; BLOCK]) {
        let mut p = single_to_planes(b);
        permute_planes(&mut p);
        mix_columns(&mut p);
        *b = single_from_planes(&p);
    }

    /// The S-box applied to one byte, for cryptanalysis only.
    #[doc(hidden)]
    pub fn sbox(x: u8) -> u8 {
        let mut s = [x; 16];
        sub_bytes(&mut s);
        s[0]
    }

    pub fn decrypt_blocks(&self, blocks: &mut [[u8; BLOCK]; BATCH]) {
        let mut p = to_planes(blocks);
        add_key(&mut p, &self.rkp[ROUNDS]);
        for r in (0..ROUNDS).rev() {
            inv_mix_columns(&mut p);
            inv_permute_planes(&mut p);
            inv_sub_planes(&mut p);
            add_key(&mut p, &self.rkp[r]);
        }
        from_planes(&p, blocks);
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

    fn gmul(mut a: u8, mut b: u8) -> u8 {
        let mut p = 0;
        while b != 0 {
            if b & 1 != 0 {
                p ^= a;
            }
            a = if a & 0x80 != 0 { (a << 1) ^ 0x1B } else { a << 1 };
            b >>= 1;
        }
        p
    }

    /// Plain byte-wise reference for the v3 linear layer.
    fn reference_linear(x: &[u8; 16]) -> [u8; 16] {
        let p: [u8; 16] = core::array::from_fn(|i| x[(5 * i) % 16]);
        core::array::from_fn(|i| {
            let (c, r) = (i / 4, i % 4);
            let a = |k: usize| p[4 * c + (r + k) % 4];
            gmul(a(0), 2) ^ gmul(a(1), 3) ^ a(2) ^ a(3)
        })
    }

    #[test]
    fn bitsliced_linear_layer_matches_reference() {
        let mut seed = 0x1234_5678_9abc_def1u64;
        for _ in 0..2000 {
            let x: [u8; 16] = core::array::from_fn(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed as u8
            });
            let mut y = x;
            Hc640::linear_layer(&mut y);
            assert_eq!(y, reference_linear(&x));
        }
    }

    /// Wide-trail property: one active byte reaches exactly one column (4 active bytes), so the
    /// 2-round branch through a column is 5 (MDS), and every column's 4 bytes are spread to 4
    /// different columns by the byte permutation.
    #[test]
    fn linear_layer_mds_branch() {
        for i in 0..16 {
            for v in 1..=255u8 {
                let mut x = [0u8; 16];
                x[i] = v;
                Hc640::linear_layer(&mut x);
                assert_eq!(x.iter().filter(|&&b| b != 0).count(), 4, "byte {i} = {v:#04x}");
            }
        }
    }

    /// Fixed known-answer vector for HC640 v3 (MixColumns linear layer).
    #[test]
    fn known_answer() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let c = Hc640::new(&key);
        let mut b: [u8; 16] = core::array::from_fn(|i| (i * 17) as u8);
        for _ in 0..1000 {
            c.encrypt_block(&mut b);
        }
        let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
        assert_eq!(hex, KAT_V3);
    }

    const KAT_V3: &str = "0b767535645aa43116927b60d6d82dbf";

    #[test]
    fn layers_invert() {
        let blocks: [[u8; 16]; BATCH] = core::array::from_fn(|b| core::array::from_fn(|i| (b * 16 + i * 37 + 11) as u8));
        let orig = to_planes(&blocks);
        let mut p = orig;
        mix_columns(&mut p);
        inv_mix_columns(&mut p);
        assert_eq!(p, orig);
        permute_planes(&mut p);
        assert_ne!(p, orig);
        inv_permute_planes(&mut p);
        assert_eq!(p, orig);
        // MixColumns has order 4
        for _ in 0..4 {
            mix_columns(&mut p);
        }
        assert_eq!(p, orig);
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

#[cfg(test)]
mod profile {
    use super::*;
    use std::hint::black_box;
    use std::time::Instant;

    /// Where does a round's time go? `cargo test --release --lib profile -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn round_cost_breakdown() {
        const N: u32 = 200_000;
        let mut blocks: [[u8; 16]; BATCH] = core::array::from_fn(|b| core::array::from_fn(|i| (b * 16 + i) as u8));
        let t = |name: &str, f: &mut dyn FnMut()| {
            let s = Instant::now();
            for _ in 0..N {
                f();
            }
            let ns = s.elapsed().as_nanos() as f64 / N as f64;
            println!("{name:<28} {ns:8.1} ns per 8 blocks");
            ns
        };
        let mut p = to_planes(&blocks);
        let a = t("to_planes", &mut || p = black_box(to_planes(black_box(&blocks))));
        let b = t("bs_inv (tower field)", &mut || p = black_box(bs_inv(black_box(&p))));
        let c = t("bs_affine", &mut || p = black_box(bs_affine(black_box(&p))));
        let d = t("from_planes", &mut || from_planes(black_box(&p), &mut blocks));
        let e = t("permute + MixColumns (planes)", &mut || {
            permute_planes(&mut p);
            mix_columns(&mut p);
            black_box(&p);
        });
        // v3: transposes happen once per 16 rounds, not every round.
        let total = (a + d) / 16.0 + b + c + e;
        println!("one round                    {total:8.1} ns   -> 16 rounds = {:.0} ns per 8 blocks = {:.1} MB/s",
            16.0 * total, 128.0 / (16.0 * total) * 1000.0);
        for (n, v) in [("transposes", a + d), ("S-box math", b + c), ("linear layer", e)] {
            println!("  {n:<14} {:5.1}%", 100.0 * v / total);
        }
    }
}
