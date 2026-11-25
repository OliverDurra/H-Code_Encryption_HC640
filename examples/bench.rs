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

    // dudect-style: fixed all-zero blocks vs random, randomly interleaved
    let c = Hc640::new(&key);
    let mut rng = 0x1234_5678_9abc_def0u64;
    let mut next = || { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; rng };
    let (mut z, mut r) = (Vec::new(), Vec::new());
    for _ in 0..200_000 {
        let class0 = next() & 1 == 0;
        let mut blk = [[0u8; 16]; 8];
        if !class0 { for x in blk.iter_mut().flatten() { *x = next() as u8; } }
        let t = Instant::now();
        c.encrypt_blocks(&mut blk);
        let ns = t.elapsed().as_nanos() as f64;
        std::hint::black_box(blk);
        if class0 { z.push(ns) } else { r.push(ns) }
    }
    let stats = |v: &mut Vec<f64>| { v.sort_by(|x, y| x.partial_cmp(y).unwrap()); v.truncate(v.len() * 9 / 10);
        let m = v.iter().sum::<f64>() / v.len() as f64; (m, v.iter().map(|x| (x - m).powi(2)).sum::<f64>() / v.len() as f64, v.len() as f64) };
    let (m0, v0, n0) = stats(&mut z); let (m1, v1, n1) = stats(&mut r);
    println!("\ntiming: zeros {m0:.0} ns, random {m1:.0} ns per 8 blocks, Welch t = {:.2} (|t| < 4.5: no leak detected)", (m0 - m1) / (v0 / n0 + v1 / n1).sqrt());
}
