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

/// A bit-plane of the bitsliced state. `u128` holds 8 blocks (portable); `W4` (4 x u64 = 256 bits)
/// holds 16 blocks and compiles to AVX2 registers. Every shift in the cipher is masked back into its
/// block's 16-bit lane, so element-wise 64-bit shifts give the same result as a 128-bit shift.
pub(crate) trait Lane:
    Copy + core::ops::BitXor<Output = Self> + core::ops::BitAnd<Output = Self> + core::ops::BitOr<Output = Self>
{
    fn zero() -> Self;
    /// The 16-bit pattern `m` repeated in every block lane.
    fn splat16(m: u16) -> Self;
    fn shr(self, k: u32) -> Self;
    fn shl(self, k: u32) -> Self;
}

impl Lane for u128 {
    #[inline(always)]
    fn zero() -> Self {
        0
    }
    #[inline(always)]
    fn splat16(m: u16) -> Self {
        rep16(m)
    }
    #[inline(always)]
    fn shr(self, k: u32) -> Self {
        self >> k
    }
    #[inline(always)]
    fn shl(self, k: u32) -> Self {
        self << k
    }
}

/// Wide plane of N x u64 = 4N blocks: W<4> (256 bits, 16 blocks) maps onto AVX2 registers and
/// W<8> (512 bits, 32 blocks) onto AVX-512, when compiled inside the matching `#[target_feature]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct W<const N: usize>([u64; N]);
pub(crate) type W4 = W<4>;
pub(crate) type W8 = W<8>;

macro_rules! w_op {
    ($tr:ident, $f:ident, $op:tt) => {
        impl<const N: usize> core::ops::$tr for W<N> {
            type Output = W<N>;
            #[inline(always)]
            fn $f(self, o: W<N>) -> W<N> {
                W(core::array::from_fn(|i| self.0[i] $op o.0[i]))
            }
        }
    };
}
w_op!(BitXor, bitxor, ^);
w_op!(BitAnd, bitand, &);
w_op!(BitOr, bitor, |);

impl<const N: usize> Lane for W<N> {
    #[inline(always)]
    fn zero() -> Self {
        W([0; N])
    }
    #[inline(always)]
    fn splat16(m: u16) -> Self {
        W([m as u64 * 0x0001_0001_0001_0001; N])
    }
    #[inline(always)]
    fn shr(self, k: u32) -> Self {
        W(self.0.map(|x| x >> k))
    }
    #[inline(always)]
    fn shl(self, k: u32) -> Self {
        W(self.0.map(|x| x << k))
    }
}

#[inline(always)]
fn lin8<L: Lane>(p: &[L; 8], rows: &[u8; 8]) -> [L; 8] {
    core::array::from_fn(|i| (0..8).filter(|k| (rows[i] >> k) & 1 == 1).fold(L::zero(), |acc, k| acc ^ p[k]))
}

/// Bitsliced GF(2^4) multiply mod x^4 + x + 1 (16 AND).
#[inline(always)]
fn m4<L: Lane>(a: &[L; 4], b: &[L; 4]) -> [L; 4] {
    let mut p = [L::zero(); 7];
    for i in 0..4 {
        for j in 0..4 {
            p[i + j] = p[i + j] ^ (a[i] & b[j]);
        }
    }
    for k in (4..7).rev() {
        p[k - 4] = p[k - 4] ^ p[k];
        p[k - 3] = p[k - 3] ^ p[k];
    }
    [p[0], p[1], p[2], p[3]]
}

/// GF(2^4) squaring (linear): (a0+a2) + a2 x + (a1+a3) x^2 + a3 x^3.
#[inline(always)]
fn sq4<L: Lane>(a: &[L; 4]) -> [L; 4] {
    [a[0] ^ a[2], a[2], a[1] ^ a[3], a[3]]
}

/// Multiply by the tower constant lambda = x^3 (linear).
#[inline(always)]
fn mul_lambda<L: Lane>(a: &[L; 4]) -> [L; 4] {
    [a[1], a[1] ^ a[2], a[2] ^ a[3], a[0] ^ a[3]]
}

#[inline(always)]
fn x4<L: Lane>(a: &[L; 4], b: &[L; 4]) -> [L; 4] {
    [a[0] ^ b[0], a[1] ^ b[1], a[2] ^ b[2], a[3] ^ b[3]]
}

/// x^-1 in GF(2^8) (0 -> 0) via the tower field: 5 GF(2^4) multiplies (80 AND) instead of 4
/// GF(2^8) multiplies (256 AND). For a = h y + l:
///   d = lambda h^2 + h l + l^2,  a^-1 = (h d^-1) y + (h + l) d^-1,  d^-1 = d^14 = d^2 d^4 d^8.
#[inline(always)]
fn bs_inv<L: Lane>(x: &[L; 8]) -> [L; 8] {
    let t = lin8(x, &TO_TOWER);
    let l = [t[0], t[1], t[2], t[3]];
    let h = [t[4], t[5], t[6], t[7]];
    let d = x4(&x4(&mul_lambda(&sq4(&h)), &m4(&h, &l)), &sq4(&l));
    let d2 = sq4(&d);
    let d4 = sq4(&d2);
    let d8 = sq4(&d4);
    let di = m4(&m4(&d2, &d4), &d8);
    let oh = m4(&h, &di);
    let ol = m4(&x4(&h, &l), &di);
    lin8(&[ol[0], ol[1], ol[2], ol[3], oh[0], oh[1], oh[2], oh[3]], &FROM_TOWER)
}

#[inline(always)]
fn const_plane<L: Lane>(j: usize) -> L {
    L::splat16(if (SBOX_CONST >> j) & 1 == 1 { 0xFFFF } else { 0 })
}

/// Affine map: out = b ^ rotl(b,1) ^ rotl(b,2) ^ rotl(b,3) ^ rotl(b,4) ^ SBOX_CONST.
#[inline(always)]
fn bs_affine<L: Lane>(b: &[L; 8]) -> [L; 8] {
    core::array::from_fn(|j| b[j] ^ b[(j + 7) % 8] ^ b[(j + 6) % 8] ^ b[(j + 5) % 8] ^ b[(j + 4) % 8] ^ const_plane(j))
}

/// Inverse affine: b = rotl(y,1) ^ rotl(y,3) ^ rotl(y,6), where y = s ^ SBOX_CONST.
#[inline(always)]
fn bs_inv_affine<L: Lane>(s: &[L; 8]) -> [L; 8] {
    let y: [L; 8] = core::array::from_fn(|j| s[j] ^ const_plane(j));
    core::array::from_fn(|j| y[(j + 7) % 8] ^ y[(j + 5) % 8] ^ y[(j + 2) % 8])
}

fn sub_bytes(s: &mut [u8; 16]) {
    let mut p = single_to_planes(s);
    sub_planes(&mut p);
    *s = single_from_planes(&p);
}

#[cfg(test)]
fn inv_sub_bytes(s: &mut [u8; 16]) {
    let mut p = single_to_planes(s);
    inv_sub_planes(&mut p);
    *s = single_from_planes(&p);
}

/// Repeat a 16-bit lane pattern across the 8 block lanes of a u128 plane.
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
fn col_rot<L: Lane>(x: L, k: u32) -> L {
    let lo = L::splat16(0x1111 * (0xF >> k)); // nibble positions 0..3-k
    let hi = L::splat16(0x1111 * ((0xF << (4 - k)) & 0xF)); // positions 4-k..3
    (x.shr(k) & lo) | (x.shl(4 - k) & hi)
}

/// Multiply every byte by 2 in GF(2^8)/0x11B, on planes.
#[inline(always)]
fn xtime<L: Lane>(a: &[L; 8]) -> [L; 8] {
    [a[7], a[0] ^ a[7], a[1], a[2] ^ a[7], a[3] ^ a[7], a[4], a[5], a[6]]
}

/// MixColumns, circ(2,3,1,1): out_r = 2 a_r + 3 a_{r+1} + a_{r+2} + a_{r+3} within each column.
#[inline(always)]
fn mix_columns<L: Lane>(p: &mut [L; 8]) {
    let b = xtime(p);
    for j in 0..8 {
        let a = p[j];
        p[j] = b[j] ^ col_rot(b[j], 1) ^ col_rot(a, 1) ^ col_rot(a, 2) ^ col_rot(a, 3);
    }
}

/// The inverse of MixColumns is MixColumns^3, since circ(2,3,1,1) has order 4 (tested).
fn inv_mix_columns<L: Lane>(p: &mut [L; 8]) {
    for _ in 0..3 {
        mix_columns(p);
    }
}

/// Bit moves within each 16-bit lane that realise output byte i <- input byte 5i mod 16:
/// (shift, 16-bit mask of destination positions). Positive shift = right shift of the source.
const PERM_MOVES: [(i32, u16); 7] = {
    let deltas = [0i32, 4, 8, 12, -4, -8, -12];
    let mut out = [(0i32, 0u16); 7];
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
        out[d] = (deltas[d], m);
        d += 1;
    }
    out
};

#[inline(always)]
fn permute_planes<L: Lane>(p: &mut [L; 8]) {
    for plane in p.iter_mut() {
        let x = *plane;
        let mut y = L::zero();
        for &(d, m) in PERM_MOVES.iter() {
            let moved = if d >= 0 { x.shr(d as u32) } else { x.shl((-d) as u32) };
            y = y | (moved & L::splat16(m));
        }
        *plane = y;
    }
}

#[inline(always)]
fn inv_permute_planes<L: Lane>(p: &mut [L; 8]) {
    for plane in p.iter_mut() {
        let x = *plane;
        let mut y = L::zero();
        for &(d, m) in PERM_MOVES.iter() {
            // forward moved bits from (dst + d) to dst; undo by moving dst back to dst + d
            let src_mask = if d >= 0 { m << d } else { m >> -d };
            let moved = if d >= 0 { (x & L::splat16(m)).shl(d as u32) } else { (x & L::splat16(m)).shr((-d) as u32) };
            y = y | (moved & L::splat16(src_mask));
        }
        *plane = y;
    }
}

#[inline(always)]
fn sub_planes<L: Lane>(p: &mut [L; 8]) {
    *p = bs_affine(&bs_inv(p));
}

#[inline(always)]
fn inv_sub_planes<L: Lane>(p: &mut [L; 8]) {
    *p = bs_inv(&bs_inv_affine(p));
}

#[inline(always)]
fn add_key<L: Lane>(p: &mut [L; 8], k: &[L; 8]) {
    for (x, y) in p.iter_mut().zip(k) {
        *x = *x ^ *y;
    }
}

/// Key-less round on planes: SubBytes, BytePermute, MixColumns.
#[inline(always)]
fn round_nokey<L: Lane>(p: &mut [L; 8]) {
    sub_planes(p);
    permute_planes(p);
    mix_columns(p);
}

/// All rounds on bitsliced state, for any lane width.
#[inline(always)]
fn encrypt_core<L: Lane>(rkp: &[[L; 8]; ROUNDS + 1], p: &mut [L; 8], rounds: usize) {
    for k in rkp.iter().take(rounds) {
        add_key(p, k);
        round_nokey(p);
    }
    add_key(p, &rkp[rounds]);
}

/// The same code compiled with AVX2 enabled: LLVM maps W4 (4 x u64) operations onto 256-bit registers.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
fn encrypt_core_avx2(rkp: &[[W4; 8]; ROUNDS + 1], p: &mut [W4; 8]) {
    encrypt_core(rkp, p, ROUNDS)
}

/// The same code compiled with AVX-512F: W8 (8 x u64) operations map onto 512-bit registers.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f")]
fn encrypt_core_avx512(rkp: &[[W8; 8]; ROUNDS + 1], p: &mut [W8; 8]) {
    encrypt_core(rkp, p, ROUNDS)
}

fn have_avx512() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::is_x86_feature_detected!("avx512f")
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// AVX-512 is opt-in (`HC640_AVX512=1`). On the Intel Xeon it was measured on, 512-bit integer
/// ops issue on fewer ports and can lower the clock, so it ran no faster than AVX2 (104 vs 103 MB/s)
/// and could slow other code on the core. CPUs with full-width 512-bit units may gain.
pub fn use_avx512() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| have_avx512() && std::env::var("HC640_AVX512").is_ok_and(|v| v == "1"))
}

fn have_avx2() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::is_x86_feature_detected!("avx2")
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// 4N blocks -> N-word wide planes (one 8-block transpose per pair of u64 words).
fn to_planes_wide<const N: usize>(blocks: &[[u8; 16]]) -> [W<N>; 8] {
    debug_assert_eq!(blocks.len(), 4 * N);
    let mut out = [W([0u64; N]); 8];
    for (g, chunk) in blocks.as_chunks::<BATCH>().0.iter().enumerate() {
        let p = to_planes(chunk);
        for j in 0..8 {
            out[j].0[2 * g] = p[j] as u64;
            out[j].0[2 * g + 1] = (p[j] >> 64) as u64;
        }
    }
    out
}

fn from_planes_wide<const N: usize>(p: &[W<N>; 8], blocks: &mut [[u8; 16]]) {
    for (g, chunk) in blocks.as_chunks_mut::<BATCH>().0.iter_mut().enumerate() {
        let q: Planes = core::array::from_fn(|j| p[j].0[2 * g] as u128 | (p[j].0[2 * g + 1] as u128) << 64);
        from_planes(&q, chunk);
    }
}

/// Replicate 8-block round-key planes into N-word wide planes.
fn widen_keys<const N: usize>(rkp: &[Planes; ROUNDS + 1]) -> [[W<N>; 8]; ROUNDS + 1] {
    core::array::from_fn(|r| core::array::from_fn(|j| W(core::array::from_fn(|i| if i % 2 == 0 { rkp[r][j] as u64 } else { (rkp[r][j] >> 64) as u64 }))))
}

/// The key schedule's round constants rc_r = 0x9E37...C834 * (r + 1), as replicated planes.
fn round_constant_planes() -> &'static [Planes; ROUNDS + 1] {
    static RC: std::sync::OnceLock<[Planes; ROUNDS + 1]> = std::sync::OnceLock::new();
    RC.get_or_init(|| {
        core::array::from_fn(|r| {
            let rc = 0x9E37_79B9_7F4A_7C15_F39C_C060_5CED_C834u128.wrapping_mul(r as u128 + 1);
            to_planes(&[rc.to_le_bytes(); BATCH])
        })
    })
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
    /// Round keys pre-bitsliced and replicated into all 8 lanes.
    rkp: [Planes; ROUNDS + 1],
    /// The same, for 256-bit (16-block) and 512-bit (32-block) planes.
    rkp16: [[W4; 8]; ROUNDS + 1],
    rkp32: [[W8; 8]; ROUNDS + 1],
}

/// Blocks per call of the 256-bit (AVX2-capable) path.
pub const WIDE: usize = 16;
/// Blocks per call of the 512-bit (AVX-512-capable) path.
pub const WIDER: usize = 32;

impl Hc640 {
    /// Key schedule: a 256-bit Feistel network whose round function F is two key-less
    /// HC640 rounds (SubBytes, BytePermute, MixColumns) plus a per-round constant:
    ///   (A, B) <- (B ^ F(F(A ^ RC_r)), A);  rk[r] = A
    /// Replaces the v0.1 XOR-chain schedule, whose round keys only ever reached ~39%
    /// change from a 1-bit key flip (cryptanalysis, round 1).
    ///
    /// It runs entirely on bitsliced planes with the block replicated in all 8 lanes. Bitslicing is
    /// a bit permutation, so XOR commutes with it, and each lane is an independent block, so the
    /// planes after step r are exactly the replicated round key r that encryption needs. This gives
    /// the same round keys as the byte-wise description above with 2 conversions instead of 51.
    pub fn new(key: &[u8; KEY]) -> Self {
        let rc = round_constant_planes();
        let mut a = to_planes(&[key[..16].try_into().unwrap(); BATCH]);
        let mut b = to_planes(&[key[16..].try_into().unwrap(); BATCH]);
        let mut rkp = [[0u128; 8]; ROUNDS + 1];
        for (r, out) in rkp.iter_mut().enumerate() {
            let mut t = a;
            t.iter_mut().zip(&rc[r]).for_each(|(x, c)| *x ^= c);
            round_nokey(&mut t);
            round_nokey(&mut t);
            t.iter_mut().zip(&b).for_each(|(x, y)| *x ^= y);
            b = a;
            a = t;
            *out = a;
        }
        let rkp16 = widen_keys(&rkp);
        let rkp32 = widen_keys(&rkp);
        Hc640 { rkp, rkp16, rkp32 }
    }

    /// The byte-wise key schedule exactly as specified, for tests that pin the bitsliced one to it.
    #[doc(hidden)]
    pub fn round_keys_reference(key: &[u8; KEY]) -> [[u8; BLOCK]; ROUNDS + 1] {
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
        rk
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
        encrypt_core(&self.rkp, &mut p, rounds);
        from_planes(&p, blocks);
    }

    /// Encrypts 16 independent blocks at once: AVX2 when the CPU has it, otherwise the same
    /// computation on portable 4 x u64 lanes. CTR keystream uses this.
    pub fn encrypt_blocks16(&self, blocks: &mut [[u8; BLOCK]; WIDE]) {
        let mut p = to_planes_wide::<4>(blocks);
        if have_avx2() {
            #[cfg(target_arch = "x86_64")]
            // SAFETY: the CPU supports AVX2 (checked at runtime just above).
            unsafe {
                encrypt_core_avx2(&self.rkp16, &mut p)
            }
        } else {
            encrypt_core(&self.rkp16, &mut p, ROUNDS);
        }
        from_planes_wide(&p, blocks);
    }

    /// Encrypts 32 independent blocks at once: AVX-512 when enabled (see `use_avx512`) and present,
    /// otherwise two 16-block calls (AVX2 or portable).
    pub fn encrypt_blocks32(&self, blocks: &mut [[u8; BLOCK]; WIDER]) {
        if use_avx512() {
            let mut p = to_planes_wide::<8>(blocks);
            #[cfg(target_arch = "x86_64")]
            // SAFETY: the CPU supports AVX-512F (checked at runtime just above).
            unsafe {
                encrypt_core_avx512(&self.rkp32, &mut p)
            }
            from_planes_wide(&p, blocks);
        } else {
            let (lo, hi) = blocks.split_at_mut(WIDE);
            self.encrypt_blocks16(lo.try_into().unwrap());
            self.encrypt_blocks16(hi.try_into().unwrap());
        }
    }

    /// The 32-block path forced onto portable lanes, for tests and benchmarks.
    #[doc(hidden)]
    pub fn encrypt_blocks32_portable(&self, blocks: &mut [[u8; BLOCK]; WIDER]) {
        let mut p = to_planes_wide::<8>(blocks);
        encrypt_core(&self.rkp32, &mut p, ROUNDS);
        from_planes_wide(&p, blocks);
    }

    /// The 16-block path forced onto portable lanes, for tests and benchmarks.
    #[doc(hidden)]
    pub fn encrypt_blocks16_portable(&self, blocks: &mut [[u8; BLOCK]; WIDE]) {
        let mut p = to_planes_wide::<4>(blocks);
        encrypt_core(&self.rkp16, &mut p, ROUNDS);
        from_planes_wide(&p, blocks);
    }

    /// Round keys, for cryptanalysis only.
    #[doc(hidden)]
    pub fn round_keys(&self) -> [[u8; BLOCK]; ROUNDS + 1] {
        core::array::from_fn(|r| single_from_planes(&self.rkp[r]))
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

    /// The 16-block path (AVX2 if present, and the forced-portable one) must equal two 8-block calls.
    #[test]
    fn wide_path_matches_8_block_path() {
        let c = Hc640::new(&core::array::from_fn(|i| (i * 7 + 1) as u8));
        let mut seed = 0x0bad_5eed_1234_5678u64;
        for _ in 0..50 {
            let blocks: [[u8; 16]; WIDE] = core::array::from_fn(|_| {
                core::array::from_fn(|_| {
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    seed as u8
                })
            });
            let mut expect = blocks;
            let (lo, hi) = expect.split_at_mut(8);
            c.encrypt_blocks(lo.try_into().unwrap());
            c.encrypt_blocks(hi.try_into().unwrap());
            let mut wide = blocks;
            c.encrypt_blocks16(&mut wide);
            assert_eq!(wide, expect, "wide (avx2 = {}) path differs", have_avx2());
            let mut port = blocks;
            c.encrypt_blocks16_portable(&mut port);
            assert_eq!(port, expect, "portable wide path differs");
        }
    }

    /// The 32-block path (AVX-512 if present, and the forced-portable one) must equal four 8-block calls.
    #[test]
    fn wider_path_matches_8_block_path() {
        let c = Hc640::new(&core::array::from_fn(|i| (i * 11 + 3) as u8));
        let mut seed = 0x5eed_0bad_8765_4321u64;
        for _ in 0..30 {
            let blocks: [[u8; 16]; WIDER] = core::array::from_fn(|_| {
                core::array::from_fn(|_| {
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    seed as u8
                })
            });
            let mut expect = blocks;
            for chunk in expect.as_chunks_mut::<8>().0 {
                c.encrypt_blocks(chunk);
            }
            let mut wide = blocks;
            c.encrypt_blocks32(&mut wide);
            assert_eq!(wide, expect, "wider (avx512 = {}) path differs", use_avx512());
            if have_avx512() {
                let mut p = to_planes_wide::<8>(&blocks);
                // SAFETY: AVX-512F is present (checked just above).
                unsafe { encrypt_core_avx512(&c.rkp32, &mut p) };
                let mut direct = blocks;
                from_planes_wide(&p, &mut direct);
                assert_eq!(direct, expect, "AVX-512 core differs");
            }
            let mut port = blocks;
            c.encrypt_blocks32_portable(&mut port);
            assert_eq!(port, expect, "portable wider path differs");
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

    /// The bitsliced key schedule gives exactly the round keys of the byte-wise specification.
    #[test]
    fn bitsliced_key_schedule_matches_reference() {
        let mut k = [0u8; KEY];
        for i in 0..200u32 {
            for (j, x) in k.iter_mut().enumerate() {
                *x = (i.wrapping_mul(0x9E37_79B9) >> (j % 24)) as u8 ^ j as u8;
            }
            if i == 1 {
                k = [0xFF; KEY];
            }
            assert_eq!(Hc640::new(&k).round_keys(), Hc640::round_keys_reference(&k), "key {i}");
        }
    }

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
