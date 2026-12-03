//! HC640 v4 (ARX) cryptanalysis, side by side with ChaCha as a reference.
//! Run: cargo run --release --example arx_analysis
//!
//! 1. Diffusion: rounds until every input bit affects every output bit (avalanche).
//! 2. Differential bias distinguisher: flip one nonce bit, count how often each output keystream
//!    bit flips. Random would be 50%. A significant bias means r rounds are distinguishable.
//!    This is the first step of the best published ChaCha attacks (Aumasson et al. 2008 onwards).
//! 3. Keystream statistics on the full cipher.
//!
//! The reference ChaCha (configurable rounds) is checked against the chacha20 crate first.

#![allow(clippy::type_complexity)]

use std::thread;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut b = [0u8; N];
        for c in b.chunks_mut(8) {
            let v = self.next().to_le_bytes();
            c.copy_from_slice(&v[..c.len()]);
        }
        b
    }
}

// ---------- reference ChaCha with configurable rounds (IETF layout, 96-bit nonce) ----------
fn chacha_block(key: &[u8; 32], nonce: &[u8; 12], ctr: u32, rounds: usize) -> [u8; 64] {
    let w = |b: &[u8], i: usize| u32::from_le_bytes(b[4 * i..4 * i + 4].try_into().unwrap());
    let mut s = [0u32; 16];
    s[..4].copy_from_slice(&[0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);
    for i in 0..8 {
        s[4 + i] = w(key, i);
    }
    s[12] = ctr;
    for i in 0..3 {
        s[13 + i] = w(nonce, i);
    }
    let input = s;
    let qr = |s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize| {
        s[a] = s[a].wrapping_add(s[b]); s[d] ^= s[a]; s[d] = s[d].rotate_left(16);
        s[c] = s[c].wrapping_add(s[d]); s[b] ^= s[c]; s[b] = s[b].rotate_left(12);
        s[a] = s[a].wrapping_add(s[b]); s[d] ^= s[a]; s[d] = s[d].rotate_left(8);
        s[c] = s[c].wrapping_add(s[d]); s[b] ^= s[c]; s[b] = s[b].rotate_left(7);
    };
    for r in 0..rounds {
        if r % 2 == 0 {
            qr(&mut s, 0, 4, 8, 12); qr(&mut s, 1, 5, 9, 13); qr(&mut s, 2, 6, 10, 14); qr(&mut s, 3, 7, 11, 15);
        } else {
            qr(&mut s, 0, 5, 10, 15); qr(&mut s, 1, 6, 11, 12); qr(&mut s, 2, 7, 8, 13); qr(&mut s, 3, 4, 9, 14);
        }
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[4 * i..4 * i + 4].copy_from_slice(&s[i].wrapping_add(input[i]).to_le_bytes());
    }
    out
}

fn check_reference_chacha() {
    use chacha20::cipher::{KeyIvInit, StreamCipher};
    let key = [0x11u8; 32];
    let nonce = [0x22u8; 12];
    let mut ks = [0u8; 64];
    chacha20::ChaCha20::new(&key.into(), &nonce.into()).apply_keystream(&mut ks);
    assert_eq!(ks, chacha_block(&key, &nonce, 0, 20), "reference ChaCha doesn't match the chacha20 crate");
    println!("reference ChaCha20 matches the chacha20 crate (block 0)");
}

fn threads() -> usize {
    thread::available_parallelism().map(|n| n.get()).unwrap_or(1)
}

/// Max |z| of the output-bit flip frequency, over `in_bits` nonce bits and all output bits.
fn bias<const OUT: usize>(samples: usize, in_bits: &[usize], f: &(dyn Fn(&mut Rng, usize) -> ([u8; OUT], [u8; OUT]) + Sync)) -> (f64, usize, usize) {
    let per: Vec<Vec<Vec<u64>>> = thread::scope(|s| {
        let hs: Vec<_> = (0..threads())
            .map(|t| {
                s.spawn(move || {
                    let mut rng = Rng(0x9E37_79B9_7F4A_7C15 ^ ((t as u64 + 1) * 0x1234_5678_9ABC_DEF1));
                    let mut counts = vec![vec![0u64; OUT * 8]; in_bits.len()];
                    for _ in 0..samples / threads() {
                        for (ii, &b) in in_bits.iter().enumerate() {
                            let (x, y) = f(&mut rng, b);
                            for (k, c) in counts[ii].iter_mut().enumerate() {
                                *c += (((x[k / 8] ^ y[k / 8]) >> (k % 8)) & 1) as u64;
                            }
                        }
                    }
                    counts
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let n = (samples / threads() * threads()) as f64;
    let mut best = (0.0, 0, 0);
    for ii in 0..in_bits.len() {
        for k in 0..OUT * 8 {
            let c: u64 = per.iter().map(|p| p[ii][k]).sum();
            let z = (c as f64 / n - 0.5).abs() / (0.5 / n.sqrt());
            if z > best.0 {
                best = (z, in_bits[ii], k);
            }
        }
    }
    best
}

fn main() {
    check_reference_chacha();
    const SAMPLES: usize = 1 << 20;
    // threshold: ~1024-8192 output bits x 8 input bits tested; |z| > 6 is far beyond chance
    const SIG: f64 = 6.0;
    let in_bits = [0usize, 31, 32, 63, 64, 100, 150, 191];

    println!("\n== Differential bias distinguisher: flip 1 nonce bit, 2^20 samples per input bit ==");
    println!("round | HC640 v4 max |z|        | ChaCha max |z|          ");
    let (mut v4_broken, mut cc_broken) = (0, 0);
    for r in 1..=8 {
        let v = bias::<128>(SAMPLES, &in_bits, &|rng, b| {
            let key: [u8; 32] = rng.bytes();
            let n1: [u8; 24] = rng.bytes();
            let mut n2 = n1;
            n2[b / 8] ^= 1 << (b % 8);
            (hc640::v4::block_rounds(&key, &n1, 0, r), hc640::v4::block_rounds(&key, &n2, 0, r))
        });
        let c = bias::<64>(SAMPLES, &in_bits.map(|b| b % 96), &|rng, b| {
            let key: [u8; 32] = rng.bytes();
            let n1: [u8; 12] = rng.bytes();
            let mut n2 = n1;
            n2[b / 8] ^= 1 << (b % 8);
            (chacha_block(&key, &n1, 0, r), chacha_block(&key, &n2, 0, r))
        });
        let tag = |z: f64| if z > SIG { "BIASED" } else { "random" };
        println!("  {r:>2}  | {:>9.1}  {:<12} | {:>9.1}  {:<12}", v.0, tag(v.0), c.0, tag(c.0));
        if v.0 > SIG { v4_broken = r }
        if c.0 > SIG { cc_broken = r }
        if v.0 <= SIG && c.0 <= SIG && r > v4_broken.max(cc_broken) + 1 { break }
    }

    println!("\n== Diffusion: rounds until each nonce bit flips every output bit sometimes (1024 samples) ==");
    for r in 1..=6 {
        let mut reach = vec![false; 1024];
        let mut rng = Rng(77);
        for _ in 0..1024 {
            let key: [u8; 32] = rng.bytes();
            let n1: [u8; 24] = rng.bytes();
            let b = (rng.next() % 192) as usize;
            let mut n2 = n1;
            n2[b / 8] ^= 1 << (b % 8);
            let (x, y) = (hc640::v4::block_rounds(&key, &n1, 0, r), hc640::v4::block_rounds(&key, &n2, 0, r));
            for k in 0..1024 {
                if (x[k / 8] ^ y[k / 8]) >> (k % 8) & 1 == 1 {
                    reach[k] = true;
                }
            }
        }
        println!("  {r} rounds: {} / 1024 output bits reachable", reach.iter().filter(|&&x| x).count());
    }

    println!("\n== Keystream statistics, full 16 rounds (64 MiB, all-zero key and nonce) ==");
    let mut data = vec![0u8; 64 << 20];
    hc640::v4::xor_keystream(&[0u8; 32], &[0u8; 24], 0, &mut data);
    let n = data.len() as f64;
    let ones: u64 = data.iter().map(|b| b.count_ones() as u64).sum();
    let mut freq = [0u64; 256];
    data.iter().for_each(|&b| freq[b as usize] += 1);
    let e = n / 256.0;
    let chi: f64 = freq.iter().map(|&f| (f as f64 - e).powi(2) / e).sum();
    let mut pairs = vec![0u64; 65536];
    data.as_chunks::<2>().0.iter().for_each(|p| pairs[(p[0] as usize) << 8 | p[1] as usize] += 1);
    let e2 = (n / 2.0) / 65536.0;
    let chi2: f64 = pairs.iter().map(|&f| (f as f64 - e2).powi(2) / e2).sum();
    println!("monobit z {:+.2} (|z| < 4 ok) | byte chi2 {chi:.0} (ok 180..340) | pair chi2 {chi2:.0} (ok 64100..67000)", (ones as f64 - n * 4.0) / (n * 2.0).sqrt());

    println!("\n== Summary ==");
    println!("bias distinguisher reaches: HC640 v4 {v4_broken} of {} rounds | ChaCha {cc_broken} of 20 rounds (same test)", hc640::v4::ROUNDS);
    println!("HC640 v4 margin vs this test: {} rounds | ChaCha20: {} rounds", hc640::v4::ROUNDS - v4_broken, 20 - cc_broken);
}
