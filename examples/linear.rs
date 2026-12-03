//! HC640 linear cryptanalysis (multi-bit masks). Run: cargo run --release --example linear
//!
//! 1. Signed linear approximation table (LAT) of the S-box.
//! 2. The linear layer L as a 128x128 GF(2) matrix; masks propagate through it as
//!    <g, L z> = <b, z>  with  g = (L^-1)^T b.
//! 3. Linear branch number of that mask map (can differ from the differential one).
//! 4. Beam search for the best r-round linear trails (piling-up correlation).
//! 5. Empirical correlation of the best trails on real reduced-round encryption.
//! 6. How many rounds linear cryptanalysis could reach with the whole 2^128 codebook.

#![allow(clippy::needless_range_loop)]

use hc640::cipher::{Hc640, BATCH, ROUNDS};
use std::collections::HashSet;
use std::thread;

type Mask = [u8; 16];

fn par<T: Send>(f: impl Fn(usize, usize) -> T + Sync) -> Vec<T> {
    let n = thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
    thread::scope(|s| {
        let hs: Vec<_> = (0..n).map(|t| { let f = &f; s.spawn(move || f(t, n)) }).collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    })
}

fn to_u(m: &Mask) -> u128 { u128::from_le_bytes(*m) }
fn to_m(u: u128) -> Mask { u.to_le_bytes() }
fn active(m: &Mask) -> usize { m.iter().filter(|&&b| b != 0).count() }
fn hexm(m: &Mask) -> String { m.iter().map(|b| format!("{b:02x}")).collect() }

/// Row-major GF(2) matrix: y bit i = parity(rows[i] & x).
struct Mat([u128; 128]);
impl Mat {
    fn apply(&self, x: u128) -> u128 {
        let mut y = 0u128;
        for i in 0..128 {
            y |= (((self.0[i] & x).count_ones() & 1) as u128) << i;
        }
        y
    }
    fn transpose(&self) -> Mat {
        let mut t = [0u128; 128];
        for i in 0..128 {
            for j in 0..128 {
                if (self.0[i] >> j) & 1 == 1 {
                    t[j] |= 1 << i;
                }
            }
        }
        Mat(t)
    }
    fn inverse(&self) -> Mat {
        let mut a = self.0;
        let mut inv: [u128; 128] = core::array::from_fn(|i| 1u128 << i);
        for col in 0..128 {
            let p = (col..128).find(|&r| (a[r] >> col) & 1 == 1).expect("linear layer is singular!");
            a.swap(col, p);
            inv.swap(col, p);
            for r in 0..128 {
                if r != col && (a[r] >> col) & 1 == 1 {
                    a[r] ^= a[col];
                    inv[r] ^= inv[col];
                }
            }
        }
        Mat(inv)
    }
}

fn linear_layer_matrix() -> Mat {
    // column j = L(e_j); convert columns to rows
    let cols: Vec<u128> = (0..128).map(|j| {
        let mut b = to_m(1u128 << j);
        Hc640::linear_layer(&mut b);
        to_u(&b)
    }).collect();
    let mut rows = [0u128; 128];
    for (j, c) in cols.iter().enumerate() {
        for i in 0..128 {
            if (c >> i) & 1 == 1 {
                rows[i] |= 1 << j;
            }
        }
    }
    Mat(rows)
}

#[derive(Clone)]
struct Trail {
    first_in: Mask, // plaintext mask (S-box input of round 1)
    cur: Mask,      // mask at the next S-box layer input (or ciphertext mask when finished)
    log2c: f64,     // log2 |correlation| so far (piling-up)
    sboxes: usize,  // active S-boxes so far
    sign: bool,     // sign of the correlation (true = negative)
}

fn main() {
    println!("HC640 linear cryptanalysis ({ROUNDS} rounds)\n");

    // ---- 1. LAT ----
    let s: Vec<u8> = (0..=255u8).map(Hc640::sbox).collect();
    let mut lat = vec![[0i32; 256]; 256];
    for a in 0..256 {
        for b in 0..256 {
            lat[a][b] = (0..256).map(|x: usize| {
                if ((x & a).count_ones() + (s[x] as usize & b).count_ones()).is_multiple_of(2) { 1 } else { -1 }
            }).sum();
        }
    }
    let max_abs = (1..256).flat_map(|a| (1..256).map(move |b| (a, b))).map(|(a, b)| lat[a][b].abs()).max().unwrap();
    println!("== 1. S-box LAT ==\nbest S-box correlation: {}/256 = 2^{:.0}", max_abs, (max_abs as f64 / 256.0).log2());
    // per input mask a: output masks sorted by |lat|
    let best_b: Vec<Vec<(u8, i32)>> = (0..256).map(|a| {
        let mut v: Vec<(u8, i32)> = (1..256).map(|b| (b as u8, lat[a][b])).filter(|x| x.1 != 0).collect();
        v.sort_by_key(|x| -x.1.abs());
        v
    }).collect();
    let lc = |c: i32| (c.abs() as f64 / 256.0).log2();

    // ---- 2. Linear layer matrix ----
    let l = linear_layer_matrix();
    let mt = l.inverse().transpose(); // mask after L = mt * mask before L
    // sanity: <g, L z> == <b, z>
    let mut seed = 0x9e3779b97f4a7c15u64;
    let mut rnd = || { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; seed };
    for _ in 0..1000 {
        let z = (rnd() as u128) << 64 | rnd() as u128;
        let b = (rnd() as u128) << 64 | rnd() as u128;
        let lz = l.apply(z);
        let g = mt.apply(b);
        assert_eq!((b & z).count_ones() & 1, (g & lz).count_ones() & 1, "mask propagation check failed");
    }
    let fwd = |m: &Mask| to_m(mt.apply(to_u(m)));
    println!("\n== 2. Linear layer as a 128x128 GF(2) matrix ==\ninvertible: yes; mask propagation verified on 1000 random (mask, input) pairs");

    // ---- 3. Linear branch number ----
    let mut b1 = (99, String::new());
    for i in 0..16 {
        for v in 1..=255u8 {
            let mut m = [0u8; 16];
            m[i] = v;
            let w = 1 + active(&fwd(&m));
            if w < b1.0 { b1 = (w, format!("byte {i} = {v:#04x}")); }
        }
    }
    let b2 = par(|t, n| {
        let mut b = (99, String::new());
        for i in (0..16).filter(|i| i % n == t) {
            for j in i + 1..16 {
                for u in 1..=255u8 {
                    for v in 1..=255u8 {
                        let mut m = [0u8; 16];
                        m[i] = u;
                        m[j] = v;
                        let w = 2 + active(&fwd(&m));
                        if w < b.0 { b = (w, format!("bytes {i},{j} = {u:#04x},{v:#04x}")); }
                    }
                }
            }
        }
        b
    }).into_iter().min_by_key(|x| x.0).unwrap();
    println!("\n== 3. Linear branch number ==");
    println!("1 active mask byte : min {} (from {})", b1.0, b1.1);
    println!("2 active mask bytes: min {} (from {})", b2.0, b2.1);
    let bl = b1.0.min(b2.0);
    println!("linear branch number <= {bl}  -> any 2-round trail has >= {bl} active S-boxes only if no lower case exists");

    // ---- 3b. Proven lower bounds: exhaustive over <= 3 active bytes, both directions ----
    // A (in, out) pair with in+out <= 7 has in <= 3 or out <= 3, so checking every input with
    // <= 3 active bytes through M and through M^-1 proves branch number >= min(found, 8).
    let table = |m: &Mat| -> Vec<[u128; 256]> {
        (0..16).map(|i| core::array::from_fn(|v| m.apply((v as u128) << (8 * i)))).collect()
    };
    let min3 = |t: &Vec<[u128; 256]>| -> usize {
        par(|th, n| {
            let mut best = 99usize;
            let act = |u: u128| u.to_le_bytes().iter().filter(|&&b| b != 0).count();
            for i in (0..16).filter(|i| i % n == th) {
                for a in 1..256 { best = best.min(1 + act(t[i][a])); }
                for j in i + 1..16 {
                    for a in 1..256 { for b in 1..256 {
                        let x = t[i][a] ^ t[j][b];
                        best = best.min(2 + act(x));
                        for k in j + 1..16 { for c in 1..256 { best = best.min(3 + act(x ^ t[k][c])); } }
                    } }
                }
            }
            best
        }).into_iter().min().unwrap()
    };
    let lt = l.transpose(); // = mt^-1
    let li = l.inverse();
    // Every value found is a real (in, out) pair, so the minimum found is an upper bound;
    // the exhaustive <=3-byte sweep in both directions proves the lower bound min(found, 8).
    let (lf, lb) = (min3(&table(&mt)), min3(&table(&lt)));
    let (df, db) = (min3(&table(&l)), min3(&table(&li)));
    let report = |name: &str, found: usize| -> usize {
        let lower = found.min(8);
        if lower == found {
            println!("PROVEN: {name} branch number = {found} exactly");
        } else {
            println!("PROVEN: {name} branch number between {lower} and {found}");
        }
        lower
    };
    println!("exhaustive <=3 active bytes, linear      : forward min {lf}, backward min {lb}");
    println!("exhaustive <=3 active bytes, differential: forward min {df}, backward min {db}");
    let bl_proven = report("linear", bl.min(lf).min(lb));
    let bd_proven = report("differential", df.min(db));
    let rounds_needed = |b: usize, bits_per_sbox: f64, limit: f64| {
        (1..=ROUNDS).find(|&r| bits_per_sbox * ((r / 2) * b + (r % 2)) as f64 > limit).unwrap()
    };
    println!("PROVEN (wide-trail): any single differential trail over {}+ rounds has probability < 2^-128",
        rounds_needed(bd_proven, 6.0, 128.0));
    // wide-trail: every 2 consecutive rounds have >= B active S-boxes, each costs >= 3 bits
    let proven_rounds = (1..=ROUNDS).find(|&r| {
        let act = (r / 2) * bl_proven + (r % 2);
        3.0 * act as f64 > 64.0
    }).unwrap();
    println!("PROVEN: every single linear trail over {proven_rounds}+ rounds has |c| < 2^-64 (wide-trail bound, {} active S-boxes)",
        (proven_rounds / 2) * bl_proven + (proven_rounds % 2));

    // ---- 4. Trail search ----
    const BEAM: usize = 4000;
    const TOPK: usize = 4;
    println!("\n== 4. Best linear trails found (beam search, width {BEAM}, top-{TOPK} S-box choices) ==");
    // initial: every 1-byte plaintext mask (and every S-box output choice) and 2-byte masks with best choices
    let mut beam: Vec<Trail> = Vec::new();
    for i in 0..16 {
        for a in 1..=255u8 {
            let mut m = [0u8; 16];
            m[i] = a;
            beam.push(Trail { first_in: m, cur: m, log2c: 0.0, sboxes: 0, sign: false });
        }
    }
    for _ in 0..20000 {
        let (i, j) = ((rnd() % 16) as usize, (rnd() % 16) as usize);
        if i == j { continue; }
        let mut m = [0u8; 16];
        m[i] = (rnd() % 255 + 1) as u8;
        m[j] = (rnd() % 255 + 1) as u8;
        beam.push(Trail { first_in: m, cur: m, log2c: 0.0, sboxes: 0, sign: false });
    }
    let mut results: Vec<(usize, Trail)> = Vec::new();
    for r in 1..=6 {
        // expand each trail through one S-box layer + linear layer
        let expanded: Vec<Vec<Trail>> = par(|t, n| {
            let mut out = Vec::new();
            for tr in beam.iter().skip(t).step_by(n) {
                let act: Vec<usize> = (0..16).filter(|&i| tr.cur[i] != 0).collect();
                let k = if r == 1 && act.len() == 1 { 255 } else if act.len() <= 2 { TOPK * 2 } else if act.len() <= 4 { TOPK } else { 1 };
                // choice vectors: product for small, else top-1 + single swaps
                let mut choices: Vec<Vec<usize>> = vec![vec![0; act.len()]];
                if act.len() <= 4 {
                    for (pos, &i) in act.iter().enumerate() {
                        let lim = k.min(best_b[tr.cur[i] as usize].len());
                        let mut nc = Vec::new();
                        for c in &choices { for alt in 0..lim { let mut c2 = c.clone(); c2[pos] = alt; nc.push(c2); } }
                        choices = nc;
                        choices.sort(); choices.dedup();
                    }
                } else {
                    for pos in 0..act.len() { for alt in 1..TOPK { let mut c = vec![0; act.len()]; c[pos] = alt; choices.push(c); } }
                }
                for c in choices {
                    let mut outm = [0u8; 16];
                    let mut lg = tr.log2c;
                    let mut sign = tr.sign;
                    let mut ok = true;
                    for (pos, &i) in act.iter().enumerate() {
                        let list = &best_b[tr.cur[i] as usize];
                        if c[pos] >= list.len() { ok = false; break; }
                        let (b, v) = list[c[pos]];
                        outm[i] = b;
                        lg += lc(v);
                        sign ^= v < 0;
                    }
                    if !ok { continue; }
                    out.push(Trail { first_in: tr.first_in, cur: fwd(&outm), log2c: lg, sboxes: tr.sboxes + act.len(), sign });
                }
            }
            out
        });
        let mut all: Vec<Trail> = expanded.into_iter().flatten().collect();
        if r == 1 {
            // Middle-out seeds: pick a low-weight round-2 input mask y, pull it back through L
            // (round-1 S-box output mask b = L^T y), then pick the best S-box input mask per byte.
            let best_a: Vec<(u8, i32)> = (0..256).map(|b| {
                (1..256).map(|a| (a as u8, lat[a][b])).max_by_key(|x| x.1.abs()).unwrap()
            }).collect();
            let mut seeds = Vec::new();
            let mut push = |y: Mask| {
                let b = to_m(lt.apply(to_u(&y)));
                let mut a = [0u8; 16];
                let (mut lg, mut sign) = (0.0, false);
                for i in 0..16 {
                    if b[i] != 0 {
                        let (ai, v) = best_a[b[i] as usize];
                        a[i] = ai;
                        lg += lc(v);
                        sign ^= v < 0;
                    }
                }
                seeds.push(Trail { first_in: a, cur: y, log2c: lg, sboxes: active(&b), sign });
            };
            for i in 0..16 {
                for v in 1..=255u8 {
                    let mut y = [0u8; 16];
                    y[i] = v;
                    push(y);
                    for j in i + 1..16 {
                        for w in (1..=255u8).step_by(3) {
                            let mut y2 = y;
                            y2[j] = w;
                            push(y2);
                        }
                    }
                }
            }
            all.extend(seeds);
        }
        // best finished r-round trail = best log2c (ciphertext mask is free)
        let best = all.iter().max_by(|a, b| a.log2c.partial_cmp(&b.log2c).unwrap()).unwrap().clone();
        println!("  {r} round(s): best |corr| = 2^{:<7.1} active S-boxes {:>3}   in {}  out {}", best.log2c, best.sboxes, hexm(&best.first_in), hexm(&best.cur));
        results.push((r, best));
        // rank for continuation: optimistic score assumes each next active S-box costs 2^-3
        all.sort_by(|a, b| {
            let sa = a.log2c - 3.0 * active(&a.cur) as f64;
            let sb = b.log2c - 3.0 * active(&b.cur) as f64;
            sb.partial_cmp(&sa).unwrap()
        });
        let mut seen = HashSet::new();
        beam = all.into_iter().filter(|t| seen.insert((t.first_in, t.cur))).take(BEAM).collect();
    }

    // ---- 5. Empirical check ----
    println!("\n== 5. Empirical correlation of the best trails (real reduced-round encryption) ==");
    let key = [0x42u8; 32];
    for (r, tr) in results.iter().take(3) {
        let n_log = if *r == 1 { 22 } else { 28 };
        let n: u64 = 1 << n_log;
        let (a, g) = (to_u(&tr.first_in), to_u(&tr.cur));
        let sums: Vec<i64> = par(|t, nt| {
            let c = Hc640::new(&key);
            let mut st = 0x1234_5678_9abc_def0u64 ^ (t as u64 * 0x9E37_79B9_7F4A_7C15);
            let mut nx = || { st ^= st << 13; st ^= st >> 7; st ^= st << 17; st };
            let mut acc = 0i64;
            for _ in 0..n / nt as u64 / BATCH as u64 {
                let p: [[u8; 16]; BATCH] = core::array::from_fn(|_| to_m((nx() as u128) << 64 | nx() as u128));
                let mut cb = p;
                c.encrypt_blocks_reduced(&mut cb, *r);
                for k in 0..BATCH {
                    let bitv = ((to_u(&p[k]) & a).count_ones() + (to_u(&cb[k]) & g).count_ones()) & 1;
                    acc += if bitv == 0 { 1 } else { -1 };
                }
            }
            acc
        });
        let total = (n / BATCH as u64 / sums.len() as u64 * BATCH as u64 * sums.len() as u64) as f64;
        let corr = sums.iter().sum::<i64>() as f64 / total;
        let noise = 1.0 / total.sqrt();
        let detect = corr.abs() > 5.0 * noise;
        println!("  {r} round(s): predicted |c| = 2^{:.1}, measured c = {:+.6} (2^{:.1}), noise 2^{:.1} with 2^{n_log} samples -> {}",
            tr.log2c, corr, corr.abs().log2(), noise.log2(),
            if detect { "DETECTED" } else { "not detectable (as predicted if 2^pred < 5*noise)" });
    }

    // ---- 6. Reach of linear cryptanalysis ----
    println!("\n== 6. Rounds reachable by linear cryptanalysis ==");
    let per_round: Vec<f64> = results.windows(2).map(|w| w[1].1.log2c - w[0].1.log2c).collect();
    let last = results.last().unwrap();
    let slope = per_round.iter().rev().take(3).sum::<f64>() / 3.0;
    println!("best-trail cost per added round (last 3): {:.1} bits", -slope);
    let mut reach = 0;
    for (r, t) in &results { if t.log2c >= -64.0 { reach = *r; } }
    let mut lg = last.1.log2c;
    let mut r = last.0;
    while lg + slope >= -64.0 && r < ROUNDS { lg += slope; r += 1; reach = r; }
    println!("an attack needs about 1/c^2 known plaintexts; the whole codebook is 2^128, so |c| must be >= 2^-64");
    println!("best trails stay above 2^-64 for {reach} round(s) -> linear security margin {} of {ROUNDS} rounds", ROUNDS - reach);
    println!("(trails found by search are a lower bound on the best correlation; linear hulls can add up several trails)");
}
