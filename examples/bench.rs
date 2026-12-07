//! XHC640-Poly1305 vs XChaCha20-Poly1305 throughput, plus a timing-leak check.
//! Run: cargo run --release --example bench
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::XChaCha20Poly1305;
use hc640::{aead, cipher::Hc640, suite::{self, Suite}};
use std::time::Instant;

fn mbps(bytes: usize, f: impl FnOnce()) -> f64 {
    let t = Instant::now();
    f();
    bytes as f64 / t.elapsed().as_secs_f64() / 1e6
}

fn short(s: Suite) -> &'static str {
    match s {
        Suite::Hc640 => "hc640",
        Suite::Cascade => "cascade",
        Suite::V4 => "hc640v4",
        Suite::CascadeV4 => "cascade-v4",
        Suite::XChaCha => "xchacha",
    }
}

fn main() {
    let key = [7u8; 32];
    let nonce = [1u8; 24];
    println!("{:<14} {:>22} {:>22} {:>14}", "message size", "XHC640-Poly1305 MB/s", "XChaCha20-Poly1305 MB/s", "cascade MB/s");
    for (size, reps) in [(64usize, 20_000usize), (1024, 4_000), (64 << 10, 100), (16 << 20, 1)] {
        let mut buf = vec![0u8; size];
        let hk = aead::XHc640Poly1305::new(&key);
        let h = mbps(size * reps, || for _ in 0..reps { std::hint::black_box(hk.seal(&nonce, b"", &mut buf).unwrap()); });
        let c = XChaCha20Poly1305::new(&key.into());
        let x = mbps(size * reps, || for _ in 0..reps {
            std::hint::black_box(c.encrypt_inout_detached(&nonce.into(), b"", (&mut buf[..]).into()).unwrap());
        });
        let master = [9u8; 32];
        let cs = mbps(size * reps, || for _ in 0..reps {
            std::hint::black_box(suite::seal(Suite::Cascade, &master, &nonce, b"", buf.clone()).unwrap());
        });
        println!("{:<14} {:>22.1} {:>22.1} {:>14.1}   (XChaCha {:.0}x faster than HC640)", format!("{size} B"), h, x, cs, x / h);
    }

    // Raw keystream: HC640 v4 vs ChaCha20
    {
        use chacha20::cipher::{KeyIvInit, StreamCipher};
        let mut buf = vec![0u8; 16 << 20];
        let v = mbps(buf.len() * 4, || for _ in 0..4 { hc640::v4::xor_keystream(&key, &nonce, 1, &mut buf); });
        let mut c = chacha20::XChaCha20::new(&key.into(), &nonce.into());
        let x = mbps(buf.len() * 4, || for _ in 0..4 { c.apply_keystream(&mut buf); });
        println!("\nraw keystream, 16 MiB: HC640 v4 {v:.0} MB/s | XChaCha20 {x:.0} MB/s");
    }

    // HC640 v4 (ARX) vs XChaCha20-Poly1305
    println!("\n{:<14} {:>22} {:>24}", "message size", "HC640v4-Poly1305 MB/s", "XChaCha20-Poly1305 MB/s");
    for (size, reps) in [(64usize, 50_000usize), (1024, 20_000), (64 << 10, 500), (16 << 20, 3)] {
        let mut buf = vec![0u8; size];
        let v = mbps(size * reps, || for _ in 0..reps { std::hint::black_box(hc640::v4::seal(&key, &nonce, b"", &mut buf)); });
        let c = XChaCha20Poly1305::new(&key.into());
        let x = mbps(size * reps, || for _ in 0..reps {
            std::hint::black_box(c.encrypt_inout_detached(&nonce.into(), b"", (&mut buf[..]).into()).unwrap());
        });
        println!("{:<14} {:>22.1} {:>24.1}   (v4 / XChaCha = {:.2}x)", format!("{size} B"), v, x, v / x);
    }

    // Every suite as messages use it (key derivation + every layer), so the cost of the default
    // cascade against the standard-only suite is measured directly.
    println!("\n{:<14} {}", "message size", suite::ALL.map(|s| format!("{:>12}", short(s))).join(""));
    for (size, reps) in [(1024usize, 20_000usize), (64 << 10, 500), (16 << 20, 3)] {
        let buf = vec![0u8; size];
        let master = [9u8; 32];
        let row: Vec<String> = suite::ALL
            .iter()
            .map(|&s| {
                let r = mbps(size * reps, || for _ in 0..reps {
                    std::hint::black_box(suite::seal(s, &master, &nonce, b"", buf.clone()).unwrap());
                });
                format!("{r:>12.1}")
            })
            .collect();
        println!("{:<14} {}   MB/s", format!("{size} B"), row.join(""));
    }

    // Raw block throughput: 8-block portable path vs the 16-block wide path (portable and AVX2).
    {
        let c = Hc640::new(&key);
        let n = 200_000usize;
        let mut b8 = [[0u8; 16]; 8];
        let mut b16 = [[0u8; 16]; 16];
        let t8 = mbps(n * 16 * 16, || for _ in 0..n * 2 { c.encrypt_blocks(&mut b8); std::hint::black_box(&b8); });
        let tp = mbps(n * 16 * 16, || for _ in 0..n { c.encrypt_blocks16_portable(&mut b16); std::hint::black_box(&b16); });
        let tw = mbps(n * 16 * 16, || for _ in 0..n { c.encrypt_blocks16(&mut b16); std::hint::black_box(&b16); });
        let mut b32 = [[0u8; 16]; 32];
        let t32 = mbps(n * 16 * 16, || for _ in 0..n / 2 { c.encrypt_blocks32(&mut b32); std::hint::black_box(&b32); });
        println!("\nHC640 block cipher: 8-block (u128) {t8:.1} MB/s | 16-block portable {tp:.1} | 16-block {} {tw:.1} | 32-block {} {t32:.1} MB/s",
            if std::is_x86_feature_detected!("avx2") { "AVX2" } else { "(no AVX2)" },
            if std::is_x86_feature_detected!("avx512f") { "AVX-512" } else { "(no AVX-512)" });
    }

    // dudect-style timing-leak check: all-zero blocks vs random blocks, randomly interleaved,
    // on both the 8-block path and the 16-block (AVX2) path. Repeated 3 times each.
    let c = Hc640::new(&key);
    let mut rng = 0x1234_5678_9abc_def0u64;
    let mut next = || { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; rng };
    let stats = |v: &mut Vec<f64>| { v.sort_by(|x, y| x.partial_cmp(y).unwrap()); v.truncate(v.len() * 9 / 10);
        let m = v.iter().sum::<f64>() / v.len() as f64; (m, v.iter().map(|x| (x - m).powi(2)).sum::<f64>() / v.len() as f64, v.len() as f64) };
    for wide in [0usize, 1, 2] {
        for _ in 0..3 {
            // Prepare every input first; both classes are then loaded by the same copy.
            let inputs: Vec<(bool, [[u8; 16]; 16])> = (0..200_000)
                .map(|_| {
                    let class0 = next() & 1 == 0;
                    let mut b = [[0u8; 16]; 16];
                    if !class0 { for x in b.iter_mut().flatten() { *x = next() as u8; } }
                    (class0, b)
                })
                .collect();
            let (mut z, mut r) = (Vec::new(), Vec::new());
            for (class0, input) in &inputs {
                let class0 = *class0;
                let mut blk = std::hint::black_box(*input);
                let mut blk32 = [[0u8; 16]; 32];
                blk32[..16].copy_from_slice(&blk);
                blk32[16..].copy_from_slice(&blk);
                let t = Instant::now();
                match wide {
                    2 => c.encrypt_blocks32(&mut blk32),
                    1 => c.encrypt_blocks16(&mut blk),
                    _ => c.encrypt_blocks((&mut blk[..8]).try_into().unwrap()),
                }
                std::hint::black_box(&blk32);
                let ns = t.elapsed().as_nanos() as f64;
                std::hint::black_box(blk);
                if class0 { z.push(ns) } else { r.push(ns) }
            }
            let (m0, v0, n0) = stats(&mut z); let (m1, v1, n1) = stats(&mut r);
            println!("timing {}: zeros {m0:.0} ns, random {m1:.0} ns, Welch t = {:+.2} (|t| < 4.5: no leak detected)",
                ["  8-block", " 16-block", " 32-block"][wide], (m0 - m1) / (v0 / n0 + v1 / n1).sqrt());
        }
    }
}
