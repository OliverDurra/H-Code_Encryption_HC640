//! Cipher suites (single and cascade): open never panics; seal -> open round-trips; flipping any
//! byte of a sealed message is rejected.
#![no_main]
use hc640::suite::{self, Suite};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 32 + 24 + 2 {
        return;
    }
    let master: [u8; 32] = data[..32].try_into().unwrap();
    let nonce: [u8; 24] = data[32..56].try_into().unwrap();
    let s = [Suite::Hc640, Suite::Cascade, Suite::V4, Suite::CascadeV4][(data[56] & 3) as usize];
    let flip = data[57] as usize;
    let body = &data[58..];
    let _ = suite::open(s, &master, &nonce, b"aad", body.to_vec());
    let sealed = suite::seal(s, &master, &nonce, b"aad", body.to_vec()).unwrap();
    assert_eq!(suite::open(s, &master, &nonce, b"aad", sealed.clone()).unwrap(), body);
    let mut bad = sealed.clone();
    let i = flip % bad.len();
    bad[i] ^= 0x01;
    assert!(suite::open(s, &master, &nonce, b"aad", bad).is_err(), "accepted a modified message");
});
