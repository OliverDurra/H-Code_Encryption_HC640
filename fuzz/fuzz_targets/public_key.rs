//! Untrusted .pub files.
#![no_main]
use hc640::pq::PublicKey;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    if let Ok(pk) = PublicKey::from_text(&text) {
        // Anything accepted must re-serialise to an equivalent key.
        let again = PublicKey::from_text(&pk.to_text()).expect("re-parse of accepted key failed");
        assert_eq!(again.fingerprint(), pk.fingerprint());
        let _ = hc640::format::seal(hc640::format::Secret::Recipient(&pk), &[0u8; 24], &[0u8; 16], Default::default(), b"x");
    }
});
