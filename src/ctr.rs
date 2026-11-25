//! CTR mode for HC640. Counter block = nonce (12 bytes) || counter (u32 big-endian).
//!
//! WARNING: CTR gives confidentiality only. No integrity: ciphertext bits can be flipped
//! undetected. Never reuse a (key, nonce) pair.

use crate::cipher::{Hc640, BATCH, BLOCK};

pub const NONCE: usize = 12;

/// Encrypts or decrypts in place (same operation). Keystream is made 8 blocks at a time.
pub fn apply(c: &Hc640, nonce: &[u8; NONCE], data: &mut [u8]) {
    for (g, group) in data.chunks_mut(BLOCK * BATCH).enumerate() {
        let mut ks = [[0u8; BLOCK]; BATCH];
        for (j, blk) in ks.iter_mut().enumerate() {
            let ctr = u32::try_from(g * BATCH + j).expect("message exceeds HC640 CTR limit (64 GiB)");
            blk[..NONCE].copy_from_slice(nonce);
            blk[NONCE..].copy_from_slice(&ctr.to_be_bytes());
        }
        c.encrypt_blocks(&mut ks);
        group.iter_mut().zip(ks.iter().flatten()).for_each(|(d, k)| *d ^= k);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ctr_roundtrip() {
        let c = Hc640::new(&[42u8; 32]);
        let nonce = [7u8; NONCE];
        for len in [0, 1, 15, 16, 17, 100, 127, 128, 129, 1000] {
            let pt: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let mut buf = pt.clone();
            apply(&c, &nonce, &mut buf);
            if len > 0 {
                assert_ne!(buf, pt);
            }
            apply(&c, &nonce, &mut buf);
            assert_eq!(buf, pt);
        }
    }

    #[test]
    fn batched_matches_block_by_block() {
        let c = Hc640::new(&[11u8; 32]);
        let nonce = [5u8; NONCE];
        let mut data = vec![0u8; 16 * 21 + 5];
        apply(&c, &nonce, &mut data);
        for (i, chunk) in data.chunks(BLOCK).enumerate() {
            let mut ks = [0u8; BLOCK];
            ks[..NONCE].copy_from_slice(&nonce);
            ks[NONCE..].copy_from_slice(&(i as u32).to_be_bytes());
            c.encrypt_block(&mut ks);
            assert_eq!(chunk, &ks[..chunk.len()]);
        }
    }
}
