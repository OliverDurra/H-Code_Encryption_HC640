//! Exports the HC640 linear layer L (differences: y = L x) and its mask map Mt = (L^-1)^T
//! (linear masks: mask after L = Mt * mask before L) as 128 rows of 128 bits, for the MILP proof.
//! Run: cargo run --release --example export_layers > proof/layers.json
use hc640::cipher::Hc640;

fn rows_of(cols: &[u128; 128]) -> [u128; 128] {
    let mut rows = [0u128; 128];
    for (j, c) in cols.iter().enumerate() {
        for (i, r) in rows.iter_mut().enumerate() {
            if (c >> i) & 1 == 1 {
                *r |= 1 << j;
            }
        }
    }
    rows
}

fn inverse(m: &[u128; 128]) -> [u128; 128] {
    let mut a = *m;
    let mut inv: [u128; 128] = core::array::from_fn(|i| 1u128 << i);
    for col in 0..128 {
        let p = (col..128).find(|&r| (a[r] >> col) & 1 == 1).expect("singular");
        a.swap(col, p);
        inv.swap(col, p);
        for r in 0..128 {
            if r != col && (a[r] >> col) & 1 == 1 {
                a[r] ^= a[col];
                inv[r] ^= inv[col];
            }
        }
    }
    inv
}

fn transpose(m: &[u128; 128]) -> [u128; 128] {
    let mut t = [0u128; 128];
    for (i, row) in m.iter().enumerate() {
        for (j, tj) in t.iter_mut().enumerate() {
            if (row >> j) & 1 == 1 {
                *tj |= 1 << i;
            }
        }
    }
    t
}

fn main() {
    let cols: [u128; 128] = core::array::from_fn(|j| {
        let mut b = (1u128 << j).to_le_bytes();
        Hc640::linear_layer(&mut b);
        u128::from_le_bytes(b)
    });
    let l = rows_of(&cols);
    let mt = transpose(&inverse(&l));
    // Sanity: L x computed via rows equals the real layer.
    let x = 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210u128;
    let mut y = 0u128;
    for (i, r) in l.iter().enumerate() {
        y |= (((r & x).count_ones() & 1) as u128) << i;
    }
    let mut real = x.to_le_bytes();
    Hc640::linear_layer(&mut real);
    assert_eq!(y, u128::from_le_bytes(real));
    let fmt = |m: &[u128; 128]| m.iter().map(|r| format!("\"{r:032x}\"")).collect::<Vec<_>>().join(",");
    println!("{{\"L\":[{}],\"Mt\":[{}]}}", fmt(&l), fmt(&mt));
}
