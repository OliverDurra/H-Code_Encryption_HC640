//! XHC640-Poly1305: arbitrary key/nonce/aad/ciphertext/tag must never panic or accept a forgery
//! of a message we didn't seal; seal -> open must round-trip.
#![no_main]
use hc640::aead;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 32 + 24 + 16 + 1 {
        return;
    }
    let key: [u8; 32] = data[..32].try_into().unwrap();
    let nonce: [u8; 24] = data[32..56].try_into().unwrap();
    let tag: [u8; 16] = data[56..72].try_into().unwrap();
    let split = (data[72] as usize).min(data.len() - 73);
    let (aad, body) = data[73..].split_at(split);

    // Random tag on random ciphertext: must fail (2^-106 forgery chance is "never" for a fuzzer).
    let mut buf = body.to_vec();
    assert!(aead::open(&key, &nonce, aad, &mut buf, &tag).is_err(), "accepted a random tag");
    assert_eq!(buf, body, "failed open modified the buffer");

    // Round trip.
    let mut ct = body.to_vec();
    let t = aead::seal(&key, &nonce, aad, &mut ct).unwrap();
    aead::open(&key, &nonce, aad, &mut ct, &t).expect("round trip failed");
    assert_eq!(ct, body);
});
