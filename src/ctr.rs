//! CTR mode for HC640. Counter block = nonce (12 bytes) || counter (u32 big-endian).
//!
//! WARNING: CTR gives confidentiality only. No integrity: ciphertext bits can be flipped
//! undetected. Never reuse a (key, nonce) pair.

use crate::cipher::{Hc640, BLOCK};

pub const NONCE: usize = 12;

/// Encrypts or decrypts in place (same operation).
pub fn apply(c: &Hc640, nonce: &[u8; NONCE], data: &mut [u8]) {
    for (i, chunk) in data.chunks_mut(BLOCK).enumerate() {
        let ctr = u32::try_from(i).expect("message exceeds HC640 CTR limit (64 GiB)");
        let mut ks = [0u8; BLOCK];
        ks[..NONCE].copy_from_slice(nonce);
        ks[NONCE..].copy_from_slice(&ctr.to_be_bytes());
        c.encrypt_block(&mut ks);
        chunk.iter_mut().zip(ks).for_each(|(d, k)| *d ^= k);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ctr_roundtrip() {
        let c = Hc640::new(&[42u8; 32]);
        let nonce = [7u8; NONCE];
        for len in [0, 1, 15, 16, 17, 100] {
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
}
