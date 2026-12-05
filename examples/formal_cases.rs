//! Writes differential-test cases for the Lean model in `formal/`: each line is
//! `<kind> <arg> <hex input> <what the Rust code says>`. `formal/difftest` re-parses every input
//! with the Lean definitions and must print the same verdict.
//! Run: cargo run --release --example formal_cases > formal/cases.txt
use hc640::kem::KemId;
use hc640::pq::{self, SecretKey};
use hc640::sig::{self, SigId};

fn hex(b: &[u8]) -> String {
    if b.is_empty() { return "-".into(); }
    b.iter().map(|x| format!("{x:02x}")).collect()
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize { (self.next() % n as u64) as usize }
}

/// A few random edits: flip a byte (mostly near the front, where the structure is), small
/// values that hit the valid ID range, truncate, or extend.
fn mutate(r: &mut Rng, b: &[u8]) -> Vec<u8> {
    let mut v = b.to_vec();
    for _ in 0..1 + r.below(2) {
        match r.below(6) {
            0 | 1 if !v.is_empty() => { let i = r.below(v.len().min(24)); v[i] = r.below(12) as u8; }
            2 if !v.is_empty() => { let i = r.below(v.len()); v[i] ^= 1 << r.below(8); }
            3 if !v.is_empty() => { let n = r.below(v.len().min(40)) + 1; v.truncate(v.len() - n.min(v.len())); }
            4 => { for _ in 0..1 + r.below(3) { v.push(r.below(256) as u8); } }
            _ if !v.is_empty() => { let i = r.below(v.len().min(12)); v.insert(i, r.below(10) as u8); }
            _ => v.push(r.below(10) as u8),
        }
    }
    v
}

fn tail_line(b: &[u8], seeds: bool) {
    let out = pq::__formal_parse_tail(b, seeds).unwrap_or_else(|| "none".into());
    println!("T {} {} {}", seeds as u8, hex(b), out);
}

fn set_line(b: &[u8]) {
    let out = match sig::parse_set_bytes(b) {
        Ok(Ok(ids)) => format!("ok {} {}", ids.iter().map(|&k| (k as u8).to_string()).collect::<Vec<_>>().join(","), 1 + ids.len()),
        _ => "none".into(),
    };
    println!("S 0 {} {}", hex(b), out);
}

fn block_line(b: &[u8]) {
    let out = pq::sig_block_len(2, b).map_or("none".into(), |n| format!("ok {n}"));
    println!("B 0 {} {}", hex(b), out);
}

fn main() {
    use KemId::*;
    use SigId::*;
    let mut r = Rng(0x48_43_36_34_30_46_4f_52);
    let kem_sets: Vec<Vec<KemId>> = vec![vec![X25519, MlKem1024], vec![X25519, Frodo1344], vec![MlKem1024, Frodo1344], vec![X25519, MlKem1024, Frodo1344]];
    let sig_sets: Vec<Vec<SigId>> = vec![
        vec![Ed25519, MlDsa65], vec![Ed25519, MlDsa87], vec![MlDsa87, SlhDsaShake256s],
        vec![Ed25519, SlhDsaShake256s], vec![Ed25519, MlDsa65, MlDsa87, SlhDsaShake256s],
    ];
    const BASE: usize = pq::X_LEN + pq::EK_LEN + pq::ED_PUB_LEN + pq::DSA_PUB_LEN;
    let mut blocks = Vec::new();
    for (i, ks) in kem_sets.iter().enumerate() {
        // K2 keys with each signature set, and one K1-shaped tail built by hand below.
        for ss in sig_sets.iter().skip(i % 2).step_by(2) {
            let sk = SecretKey::generate_agile_signed(ks, ss).unwrap();
            let pub_tail = sk.public().to_raw()[BASE..].to_vec();
            let sec_tail = pq::__formal_secret_tail(&sk);
            for (t, seeds) in [(&pub_tail, false), (&sec_tail, true)] {
                tail_line(t, seeds);
                tail_line(t, !seeds); // right bytes, wrong length table
                for _ in 0..60 { tail_line(&mutate(&mut r, t), seeds); }
            }
            if !ss.contains(&SlhDsaShake256s) || blocks.len() < 2 {
                blocks.push(sk.sign(b"difftest").unwrap());
            }
        }
        // K1 tail: n || ids || kem extras (public lengths), from the K2 one with the marker and sig set removed.
        let sk = SecretKey::generate_agile(ks).unwrap();
        let t = sk.public().to_raw()[BASE..].to_vec();
        let n = t[1] as usize;
        let m = t[2 + n] as usize;
        let sig_extra: usize = 0; // default set adds no extra public keys
        let mut k1 = t[1..2 + n].to_vec();
        k1.extend_from_slice(&t[3 + n + m..t.len() - sig_extra]);
        tail_line(&k1, false);
        for _ in 0..60 { tail_line(&mutate(&mut r, &k1), false); }
    }
    for _ in 0..3000 {
        let v: Vec<u8> = if r.below(2) == 0 {
            let len = r.below(12);
            (0..len).map(|_| if r.below(8) == 0 { r.below(256) as u8 } else { r.below(10) as u8 }).collect()
        } else {
            // Shaped like a set: m in 0..=9, then IDs 0..=5, often ascending.
            let m = r.below(10);
            let mut ids: Vec<u8> = (0..m).map(|_| r.below(6) as u8).collect();
            if r.below(2) == 0 { ids.sort(); }
            let mut v = vec![m as u8];
            v.extend(ids.iter().take(m.saturating_sub(r.below(2))));
            v.extend((0..r.below(3)).map(|_| r.below(256) as u8));
            v
        };
        set_line(&v);
        tail_line(&v, r.below(2) == 1);
        let mut w = vec![0xA2];
        w.extend_from_slice(&v);
        tail_line(&w, false);
    }
    // Every subset of IDs 0..=5, ascending, with the right length byte and one off either way.
    for mask in 0u32..64 {
        let ids: Vec<u8> = (0..6u8).filter(|i| mask & (1 << i) != 0).collect();
        for m in [ids.len() as i32 - 1, ids.len() as i32, ids.len() as i32 + 1] {
            if m < 0 { continue; }
            let mut v = vec![m as u8];
            v.extend_from_slice(&ids);
            v.extend_from_slice(&[9, 9]);
            set_line(&v);
            let mut rev = vec![ids.len() as u8];
            rev.extend(ids.iter().rev());
            set_line(&rev);
        }
    }
    for ss in &sig_sets {
        let mut b = sig::set_bytes(ss);
        b.extend_from_slice(&[7, 7]);
        set_line(&b);
    }
    for b in &blocks {
        let with_msg = [b.as_slice(), b"message"].concat();
        block_line(b);
        block_line(&with_msg);
        for _ in 0..40 {
            let mut v = with_msg.clone();
            let i = 32 + r.below(6);
            v[i] = r.below(10) as u8;
            if r.below(3) == 0 { v.truncate(r.below(v.len())); }
            block_line(&v);
        }
    }
}
