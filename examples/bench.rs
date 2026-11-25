use hc640::{cipher::Hc640, ctr};
use std::time::Instant;
fn main() {
    let c = Hc640::new(&[7u8; 32]);
    let mut data = vec![0u8; 32 << 20];
    let t = Instant::now();
    ctr::apply(&c, &[1u8; 12], &mut data);
    println!("CTR throughput: {:.1} MB/s (sink {})", data.len() as f64 / t.elapsed().as_secs_f64() / 1e6, data[0]);
    // dudect-style: fixed all-zero key/plaintext vs random, randomly interleaved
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
    println!("zeros {m0:.0} ns, random {m1:.0} ns per 8 blocks, Welch t = {:.2} (|t| < 4.5: no leak detected)", (m0 - m1) / (v0 / n0 + v1 / n1).sqrt());
}
