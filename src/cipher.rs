//! HC640 block cipher: 128-bit block, 256-bit key, 16-round substitution-permutation network.
//!
//! Round r (0..ROUNDS):  AddRoundKey -> SubBytes -> BytePermute -> WordMix
//! Final:                AddRoundKey (whitening)

use std::sync::OnceLock;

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

pub(crate) struct Tables {
    pub sbox: [u8; 256],
    pub inv: [u8; 256],
}

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1B; // x^8 + x^4 + x^3 + x + 1
        }
        b >>= 1;
    }
    p
}

fn gf_inv(a: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    // a^254 = a^-1 in GF(2^8)
    let (mut r, mut base, mut e) = (1u8, a, 254u32);
    while e > 0 {
        if e & 1 == 1 {
            r = gf_mul(r, base);
        }
        base = gf_mul(base, base);
        e >>= 1;
    }
    r
}

pub(crate) fn tables() -> &'static Tables {
    static T: OnceLock<Tables> = OnceLock::new();
    T.get_or_init(|| {
        let mut sbox = [0u8; 256];
        let mut inv = [0u8; 256];
        for (x, slot) in sbox.iter_mut().enumerate() {
            let b = gf_inv(x as u8);
            let s = b
                ^ b.rotate_left(1)
                ^ b.rotate_left(2)
                ^ b.rotate_left(3)
                ^ b.rotate_left(4)
                ^ SBOX_CONST;
            *slot = s;
            inv[s as usize] = x as u8;
        }
        Tables { sbox, inv }
    })
}

fn words(s: &[u8; 16]) -> [u32; 4] {
    core::array::from_fn(|i| u32::from_le_bytes(s[4 * i..4 * i + 4].try_into().unwrap()))
}

fn unwords(w: [u32; 4], s: &mut [u8; 16]) {
    for i in 0..4 {
        s[4 * i..4 * i + 4].copy_from_slice(&w[i].to_le_bytes());
    }
}

/// Invertible linear word mix (each step XORs a word with rotations of *other* words).
fn mix(s: &mut [u8; 16]) {
    let mut w = words(s);
    w[0] ^= w[1].rotate_left(7) ^ w[3].rotate_left(19);
    w[1] ^= w[2].rotate_left(3) ^ w[0].rotate_left(23);
    w[2] ^= w[3].rotate_left(11) ^ w[1].rotate_left(29);
    w[3] ^= w[0].rotate_left(17) ^ w[2].rotate_left(5);
    unwords(w, s);
}

fn inv_mix(s: &mut [u8; 16]) {
    let mut w = words(s);
    w[3] ^= w[0].rotate_left(17) ^ w[2].rotate_left(5);
    w[2] ^= w[3].rotate_left(11) ^ w[1].rotate_left(29);
    w[1] ^= w[2].rotate_left(3) ^ w[0].rotate_left(23);
    w[0] ^= w[1].rotate_left(7) ^ w[3].rotate_left(19);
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

fn sub_word(w: u32, sbox: &[u8; 256]) -> u32 {
    u32::from_le_bytes(w.to_le_bytes().map(|b| sbox[b as usize]))
}

pub struct Hc640 {
    rk: [[u8; BLOCK]; ROUNDS + 1],
}

impl Hc640 {
    pub fn new(key: &[u8; KEY]) -> Self {
        let sbox = &tables().sbox;
        let mut k: [u32; 8] =
            core::array::from_fn(|i| u32::from_le_bytes(key[4 * i..4 * i + 4].try_into().unwrap()));
        let mut rk = [[0u8; BLOCK]; ROUNDS + 1];
        for (r, out) in rk.iter_mut().enumerate() {
            // Nonlinear chained update of all 8 key words each round.
            let mut t = sub_word(k[7].rotate_left(8), sbox)
                ^ 0x9E37_79B9u32.wrapping_mul(r as u32 + 1);
            for (i, kw) in k.iter_mut().enumerate() {
                if i == 4 {
                    t = sub_word(t, sbox);
                }
                *kw ^= t;
                t = *kw;
            }
            unwords([k[0], k[1], k[2], k[3]], out);
        }
        Hc640 { rk }
    }

    pub fn encrypt_block(&self, b: &mut [u8; BLOCK]) {
        let sbox = &tables().sbox;
        for r in 0..ROUNDS {
            xor(b, &self.rk[r]);
            b.iter_mut().for_each(|x| *x = sbox[*x as usize]);
            permute(b);
            mix(b);
        }
        xor(b, &self.rk[ROUNDS]);
    }

    pub fn decrypt_block(&self, b: &mut [u8; BLOCK]) {
        let inv = &tables().inv;
        xor(b, &self.rk[ROUNDS]);
        for r in (0..ROUNDS).rev() {
            inv_mix(b);
            inv_permute(b);
            b.iter_mut().for_each(|x| *x = inv[*x as usize]);
            xor(b, &self.rk[r]);
        }
    }
}

fn xor(b: &mut [u8; BLOCK], k: &[u8; BLOCK]) {
    b.iter_mut().zip(k).for_each(|(x, y)| *x ^= y);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sbox_is_permutation() {
        let t = tables();
        let mut seen = [false; 256];
        for &s in &t.sbox {
            assert!(!seen[s as usize]);
            seen[s as usize] = true;
        }
        for x in 0..=255u8 {
            assert_eq!(t.inv[t.sbox[x as usize] as usize], x);
        }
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
