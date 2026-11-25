//! HC640 cryptanalysis suite. Run: cargo run --release --example cryptanalysis
//!
//! Attacks reduced-round versions of the cipher and reports the highest number of rounds each
//! attack can still distinguish from random. Security margin = 16 - (best rounds broken).

#![allow(clippy::needless_range_loop)]

use hc640::cipher::{Hc640, BATCH, ROUNDS};
use std::thread;

type Block = [u8; 16];

// ---------- helpers ----------
struct Rng([u64; 4]);
impl Rng {
    fn new(seed: u64) -> Self {
        let mut z = seed;
        let mut sm = || {
            z = z.wrapping_add(0x9E3779B97F4A7C15);
            let mut x = z;
            x = (x ^ (x >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
            x = (x ^ (x >> 27)).wrapping_mul(0x94D049BB133111EB);
            x ^ (x >> 31)
        };
        Rng([sm(), sm(), sm(), sm()])
    }
    fn next(&mut self) -> u64 {
        let s = &mut self.0;
        let r = s[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = s[1] << 17;
        s[2] ^= s[0];
        s[3] ^= s[1];
        s[1] ^= s[2];
        s[0] ^= s[3];
        s[2] ^= t;
        s[3] = s[3].rotate_left(45);
        r
    }
    fn block(&mut self) -> Block {
        let mut b = [0u8; 16];
        b[..8].copy_from_slice(&self.next().to_le_bytes());
        b[8..].copy_from_slice(&self.next().to_le_bytes());
        b
    }
    fn key(&mut self) -> [u8; 32] {
        let mut k = [0u8; 32];
        k[..16].copy_from_slice(&self.block());
        k[16..].copy_from_slice(&self.block());
        k
    }
}

fn bit(b: &Block, i: usize) -> u32 {
    ((b[i / 8] >> (i % 8)) & 1) as u32
}

fn threads() -> usize {
    thread::available_parallelism().map(|n| n.get()).unwrap_or(1)
}

/// Run `f(thread_index)` on all cores and collect results.
fn par<T: Send>(f: impl Fn(usize) -> T + Sync) -> Vec<T> {
    thread::scope(|s| {
        let hs: Vec<_> = (0..threads()).map(|t| { let f = &f; s.spawn(move || f(t)) }).collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    })
}

const SIG: f64 = 5.0; // |z| above this = distinguisher found (false-alarm chance ~1e-4 over 128 bits)

fn verdict(z: f64) -> &'static str {
    if z > SIG { "BROKEN (non-random)" } else { "looks random" }
}

// ---------- 1. S-box ----------
fn sbox_report() {
    println!("\n== 1. S-box ==");
    let s: Vec<u8> = (0..=255u8).map(Hc640::sbox).collect();
    let mut du = 0;
    for a in 1..256 {
        let mut cnt = [0u32; 256];
        for x in 0..256 {
            cnt[(s[x] ^ s[x ^ a]) as usize] += 1;
        }
        du = du.max(*cnt.iter().max().unwrap());
    }
    let mut max_lat = 0i32;
    for a in 1..256u32 {
        for b in 1..256u32 {
            let c: i32 = (0..256u32)
                .map(|x| if ((x & a).count_ones() + (s[x as usize] as u32 & b).count_ones()).is_multiple_of(2) { 1 } else { -1 })
                .sum();
            max_lat = max_lat.max(c.abs());
        }
    }
    let nl = 128 - max_lat / 2;
    // algebraic degree via Moebius transform of each output bit
    let mut deg = 0;
    for j in 0..8 {
        let mut f: Vec<u8> = (0..256).map(|x| (s[x] >> j) & 1).collect();
        for i in 0..8 {
            for x in 0..256 {
                if x & (1 << i) != 0 {
                    f[x] ^= f[x ^ (1 << i)];
                }
            }
        }
        deg = deg.max((0..256u32).filter(|&x| f[x as usize] == 1).map(|x| x.count_ones()).max().unwrap_or(0));
    }
    let fixed = (0..256).filter(|&x| s[x] as usize == x).count();
    let opp = (0..256).filter(|&x| s[x] as usize == x ^ 0xFF).count();
    println!("differential uniformity : {du}    (best possible for 8-bit: 2-4; AES = 4)  max diff prob 2^-{:.0}", (256.0 / du as f64).log2());
    println!("nonlinearity            : {nl}  (AES = 112)  max linear bias 2^-{:.0}", (256.0 / max_lat as f64).log2() + 1.0);
    println!("algebraic degree        : {deg}    (max for a permutation = 7)");
    println!("fixed points S(x)=x     : {fixed}    opposite S(x)=~x : {opp}  (AES: 0 and 0)");
}

// ---------- 2. Linear layer ----------
fn linear_report() {
    println!("\n== 2. Linear layer (BytePermute + WordMix) ==");
    let active = |b: &Block| b.iter().filter(|&&x| x != 0).count();
    let mut best = (usize::MAX, String::new());
    for i in 0..16 {
        for v in 1..=255u8 {
            let mut x = [0u8; 16];
            x[i] = v;
            let mut y = x;
            Hc640::linear_layer(&mut y);
            let w = 1 + active(&y);
            if w < best.0 {
                best = (w, format!("byte {i} = {v:#04x}"));
            }
        }
    }
    println!("min active bytes in+out, 1 active input byte : {} (from {})", best.0, best.1);
    let r = par(|t| {
        let mut b = (usize::MAX, String::new());
        for i in (0..16).filter(|i| i % threads() == t) {
            for j in i + 1..16 {
                for u in 1..=255u8 {
                    for v in 1..=255u8 {
                        let mut x = [0u8; 16];
                        x[i] = u;
                        x[j] = v;
                        let mut y = x;
                        Hc640::linear_layer(&mut y);
                        let w = 2 + active(&y);
                        if w < b.0 {
                            b = (w, format!("bytes {i},{j} = {u:#04x},{v:#04x}"));
                        }
                    }
                }
            }
        }
        b
    });
    let b2 = r.into_iter().min_by_key(|x| x.0).unwrap();
    println!("min active bytes in+out, 2 active input bytes: {} (from {})", b2.0, b2.1);
    println!("byte branch number <= {} from forward 1-2 byte inputs (AES MixColumns = 5, max for 16 bytes = 17)", best.0.min(b2.0));
    println!("  exact value (both directions, <= 3 bytes, proven): 8. See `--example linear`.");
}

// ---------- 3. Diffusion ----------
fn diffusion_report() {
    println!("\n== 3. Diffusion / avalanche per round ==");
    let mut rng = Rng::new(1);
    let c = Hc640::new(&rng.key());
    println!("rounds | output bits each input bit reaches (min/128) | worst SAC bias | verdict");
    for rounds in 1..=6 {
        const N: usize = 4096;
        let mut flips = vec![[0u32; 128]; 128];
        for _ in 0..N / BATCH {
            let base: [Block; BATCH] = core::array::from_fn(|_| rng.block());
            let mut cb = base;
            c.encrypt_blocks_reduced(&mut cb, rounds);
            for (i, row) in flips.iter_mut().enumerate() {
                let mut p = base;
                p.iter_mut().for_each(|b| b[i / 8] ^= 1 << (i % 8));
                c.encrypt_blocks_reduced(&mut p, rounds);
                for k in 0..BATCH {
                    for (j, f) in row.iter_mut().enumerate() {
                        *f += bit(&p[k], j) ^ bit(&cb[k], j);
                    }
                }
            }
        }
        let reach = flips.iter().map(|row| row.iter().filter(|&&f| f > 0).count()).min().unwrap();
        let worst = flips.iter().flatten().map(|&f| (f as f64 / N as f64 - 0.5).abs()).fold(0.0, f64::max);
        // random expectation for max of 16384 binomial deviations with N=4096: about 0.035
        let z = worst / (0.5 / (N as f64).sqrt());
        println!("  {rounds:>2}   | {reach:>3}                                            | {worst:.4}         | {}", if reach < 128 || z > 6.0 { "incomplete / BROKEN" } else { "full diffusion" });
    }
}

// ---------- 4. Differential distinguisher ----------
fn differential(rounds: usize, n_pairs: usize) -> f64 {
    let key = Rng::new(42).key();
    let deltas: [usize; 4] = [0, 7, 64, 127];
    let per = par(|t| {
        let c = Hc640::new(&key);
        let mut rng = Rng::new(1000 + t as u64);
        let mut bits = [[0u64; 128]; 4];
        let mut zbytes = [[0u64; 16]; 4];
        for (d, &delta) in deltas.iter().enumerate() {
            for _ in 0..n_pairs / threads() / BATCH {
                let p: [Block; BATCH] = core::array::from_fn(|_| rng.block());
                let mut q = p;
                q.iter_mut().for_each(|b| b[delta / 8] ^= 1 << (delta % 8));
                let mut cp = p;
                c.encrypt_blocks_reduced(&mut cp, rounds);
                c.encrypt_blocks_reduced(&mut q, rounds);
                for k in 0..BATCH {
                    let diff: Block = core::array::from_fn(|i| cp[k][i] ^ q[k][i]);
                    for j in 0..128 {
                        bits[d][j] += bit(&diff, j) as u64;
                    }
                    for (i, &x) in diff.iter().enumerate() {
                        zbytes[d][i] += (x == 0) as u64;
                    }
                }
            }
        }
        (bits, zbytes)
    });
    let n = (n_pairs / threads() / BATCH * BATCH * threads()) as f64;
    let mut zmax: f64 = 0.0;
    for d in 0..4 {
        for j in 0..128 {
            let cnt: u64 = per.iter().map(|x| x.0[d][j]).sum();
            zmax = zmax.max(((cnt as f64 / n) - 0.5).abs() / (0.5 / n.sqrt()));
        }
        for i in 0..16 {
            let cnt: u64 = per.iter().map(|x| x.1[d][i]).sum();
            let p = 1.0 / 256.0;
            zmax = zmax.max((cnt as f64 / n - p).abs() / (p * (1.0 - p) / n).sqrt());
        }
    }
    zmax
}

// ---------- 5. Linear distinguisher ----------
fn linear(rounds: usize, n: usize) -> f64 {
    let key = Rng::new(7).key();
    let per = par(|t| {
        let c = Hc640::new(&key);
        let mut rng = Rng::new(2000 + t as u64);
        let mut m = vec![[0i64; 128]; 128];
        for _ in 0..n / threads() / BATCH {
            let p: [Block; BATCH] = core::array::from_fn(|_| rng.block());
            let mut cb = p;
            c.encrypt_blocks_reduced(&mut cb, rounds);
            for k in 0..BATCH {
                let cs: [i64; 128] = core::array::from_fn(|j| if bit(&cb[k], j) == 1 { -1 } else { 1 });
                for (i, row) in m.iter_mut().enumerate() {
                    let s = if bit(&p[k], i) == 1 { -1 } else { 1 };
                    for j in 0..128 {
                        row[j] += s * cs[j];
                    }
                }
            }
        }
        m
    });
    let total = (n / threads() / BATCH * BATCH * threads()) as f64;
    let mut zmax: f64 = 0.0;
    for i in 0..128 {
        for j in 0..128 {
            let s: i64 = per.iter().map(|m| m[i][j]).sum();
            zmax = zmax.max((s as f64).abs() / total.sqrt());
        }
    }
    zmax
}

// ---------- 6. Integral / zero-sum ----------
/// XOR-sum over 2^dim plaintexts varying the low `dim` bits (byte-aligned), several trials.
/// Returns number of output bits that summed to zero in EVERY trial.
fn integral(rounds: usize, dim: usize, trials: usize) -> (usize, f64) {
    let key = Rng::new(99).key();
    let mut always_zero = [true; 128];
    for trial in 0..trials {
        let mut rng = Rng::new(5000 + trial as u64);
        let base = rng.block();
        let count = 1usize << dim;
        let sums = par(|t| {
            let c = Hc640::new(&key);
            let mut acc = [0u8; 16];
            let per = count / threads();
            let start = t * per;
            for chunk in (start..start + per).step_by(BATCH) {
                let mut blocks: [Block; BATCH] = core::array::from_fn(|k| {
                    let v = (chunk + k) as u32;
                    let mut b = base;
                    for byte in 0..dim / 8 {
                        b[byte] = (v >> (8 * byte)) as u8;
                    }
                    b
                });
                c.encrypt_blocks_reduced(&mut blocks, rounds);
                for b in &blocks {
                    acc.iter_mut().zip(b).for_each(|(a, x)| *a ^= x);
                }
            }
            acc
        });
        let mut acc = [0u8; 16];
        for s in sums {
            acc.iter_mut().zip(&s).for_each(|(a, x)| *a ^= x);
        }
        for (j, z) in always_zero.iter_mut().enumerate() {
            *z &= bit(&acc, j) == 0;
        }
    }
    (always_zero.iter().filter(|&&z| z).count(), 128.0 / (1u64 << trials) as f64)
}

// ---------- 7. Key schedule ----------
fn key_schedule_report() {
    println!("\n== 7. Key schedule ==");
    let mut rng = Rng::new(3);
    // Key avalanche into each round key.
    const N: usize = 200;
    let mut frac = [0.0f64; ROUNDS + 1];
    for _ in 0..N {
        let k = rng.key();
        let i = (rng.next() % 256) as usize;
        let mut k2 = k;
        k2[i / 8] ^= 1 << (i % 8);
        let (a, b) = (Hc640::new(&k), Hc640::new(&k2));
        for (r, f) in frac.iter_mut().enumerate() {
            let d: u32 = a.round_keys()[r].iter().zip(&b.round_keys()[r]).map(|(x, y)| (x ^ y).count_ones()).sum();
            *f += d as f64 / 128.0 / N as f64;
        }
    }
    let line: Vec<String> = frac.iter().map(|f| format!("{:.2}", f)).collect();
    println!("1 key-bit flip -> fraction of round-key bits changed, rounds 0..16:\n  {}", line.join(" "));
    // Weak / structured keys.
    for (name, k) in [("all-zero", [0u8; 32]), ("all-0xFF", [0xFF; 32]), ("repeating 0x5A", [0x5A; 32])] {
        let c = Hc640::new(&k);
        let rk = c.round_keys();
        let mut distinct = rk.to_vec();
        distinct.sort();
        distinct.dedup();
        let zero = rk.iter().any(|r| r.iter().all(|&b| b == 0));
        println!("{name:<15}: {} distinct round keys of {}, any all-zero round key: {zero}", distinct.len(), ROUNDS + 1);
    }
}

fn related_key(rounds: usize, n: usize) -> f64 {
    // Same plaintext, keys differing in one bit: is the ciphertext difference biased?
    let per = par(|t| {
        let mut rng = Rng::new(7000 + t as u64);
        let mut cnt = [0u64; 128];
        let mut done = 0u64;
        for _ in 0..n / threads() / BATCH {
            let k = rng.key();
            let kb = (rng.next() % 256) as usize;
            let mut k2 = k;
            k2[kb / 8] ^= 1 << (kb % 8);
            let p: [Block; BATCH] = core::array::from_fn(|_| rng.block());
            let (mut a, mut b) = (p, p);
            Hc640::new(&k).encrypt_blocks_reduced(&mut a, rounds);
            Hc640::new(&k2).encrypt_blocks_reduced(&mut b, rounds);
            for i in 0..BATCH {
                for j in 0..128 {
                    cnt[j] += (bit(&a[i], j) ^ bit(&b[i], j)) as u64;
                }
            }
            done += BATCH as u64;
        }
        (cnt, done)
    });
    let n: u64 = per.iter().map(|x| x.1).sum();
    (0..128)
        .map(|j| {
            let c: u64 = per.iter().map(|x| x.0[j]).sum();
            (c as f64 / n as f64 - 0.5).abs() / (0.5 / (n as f64).sqrt())
        })
        .fold(0.0, f64::max)
}

// ---------- 8. CTR keystream statistics ----------
fn keystream_report() {
    println!("\n== 8. XHC640-Poly1305 keystream statistics (64 MiB, all-zero key, zero nonce = worst-case structured input) ==");
    let mut data = vec![0u8; 64 << 20];
    // XHC640-Poly1305 encryption of zeros = raw keystream
    hc640::aead::seal(&[0u8; 32], &[0u8; 24], b"", &mut data).unwrap();
    let n = data.len() as f64;
    let ones: u64 = data.iter().map(|b| b.count_ones() as u64).sum();
    let z_mono = (ones as f64 - n * 4.0) / (n * 2.0).sqrt();
    let mut freq = [0u64; 256];
    data.iter().for_each(|&b| freq[b as usize] += 1);
    let e = n / 256.0;
    let chi1: f64 = freq.iter().map(|&f| (f as f64 - e).powi(2) / e).sum();
    let mut pairs = vec![0u64; 65536];
    data.chunks_exact(2).for_each(|p| pairs[(p[0] as usize) << 8 | p[1] as usize] += 1);
    let e2 = (n / 2.0) / 65536.0;
    let chi2: f64 = pairs.iter().map(|&f| (f as f64 - e2).powi(2) / e2).sum();
    // Same byte position across consecutive blocks (counter structure leak?)
    let mut same = 0u64;
    for w in data.chunks_exact(16).collect::<Vec<_>>().windows(2) {
        same += w[0].iter().zip(w[1]).filter(|(a, b)| a == b).count() as u64;
    }
    let trials = (data.len() / 16 - 1) as f64 * 16.0;
    let z_same = (same as f64 - trials / 256.0) / (trials / 256.0 * (255.0 / 256.0)).sqrt();
    println!("monobit z                     : {z_mono:+.2}    (|z| < 4 ok)");
    println!("byte chi-square (255 dof)     : {chi1:.0}    (expect 255 +/- 23; ok if 180..340)");
    println!("byte-pair chi-square (65535)  : {chi2:.0}  (expect 65535 +/- 362; ok if 64100..67000)");
    println!("adjacent-block same-byte z    : {z_same:+.2}    (|z| < 4 ok)");
}

fn main() {
    println!("HC640 cryptanalysis — {} rounds, {} threads", ROUNDS, threads());
    sbox_report();
    linear_report();
    diffusion_report();

    println!("\n== 4. Differential distinguisher (2^22 pairs per round, 4 input differences) ==");
    let mut broken_d = 0;
    for r in 1..=8 {
        let z = differential(r, 1 << 22);
        println!("  {r} rounds: max |z| = {z:>9.1}  {}", verdict(z));
        if z > SIG { broken_d = r } else if r > broken_d + 1 { break }
    }

    println!("\n== 5. Linear distinguisher (2^18 plaintexts, all 128x128 single-bit masks) ==");
    let mut broken_l = 0;
    for r in 1..=8 {
        let z = linear(r, 1 << 18);
        // 16384 correlations: random max |z| is about 4.5; use 6 as threshold here
        println!("  {r} rounds: max |z| = {z:>9.1}  {}", if z > 6.0 { "BROKEN (non-random)" } else { "looks random" });
        if z > 6.0 { broken_l = r } else if r > broken_l + 1 { break }
    }

    println!("\n== 6. Integral / zero-sum (XOR over structured plaintext sets) ==");
    let mut broken_i = 0;
    for (dim, trials) in [(8, 8), (16, 8), (24, 4)] {
        for r in 1..=8 {
            let (z, expect) = integral(r, dim, trials);
            let hit = z as f64 > expect * 4.0 + 4.0;
            println!("  2^{dim} set, {r} rounds: {z:>3} bits always zero-sum (random ~{expect:.1})  {}", if hit { "BROKEN" } else { "looks random" });
            if hit { broken_i = broken_i.max(r) } else { break }
        }
    }

    key_schedule_report();
    println!("\nRelated-key (1 key-bit difference, 2^18 samples per round):");
    let mut broken_rk = 0;
    for r in 1..=8 {
        let z = related_key(r, 1 << 18);
        println!("  {r} rounds: max |z| = {z:>9.1}  {}", verdict(z));
        if z > SIG { broken_rk = r } else if r > broken_rk + 1 { break }
    }

    keystream_report();

    let best = broken_d.max(broken_l).max(broken_i).max(broken_rk);
    println!("\n== Summary ==");
    println!("differential: {broken_d} rounds | linear: {broken_l} | integral: {broken_i} | related-key: {broken_rk}");
    println!("best distinguisher reaches {best} of {ROUNDS} rounds -> security margin {} rounds ({:.0}%)", ROUNDS - best, 100.0 * (ROUNDS - best) as f64 / ROUNDS as f64);
}
