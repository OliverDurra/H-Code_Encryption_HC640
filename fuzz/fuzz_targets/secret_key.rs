//! Untrusted .sec files: plain form, and the protected-form parser (without paying for Argon2id).
#![no_main]
use hc640::pq::{self, SecretKey};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let _ = pq::is_protected(&text);
    if let Ok(sk) = SecretKey::from_text(&text) {
        let again = SecretKey::from_text(&sk.to_text()).expect("re-parse failed");
        assert_eq!(again.public().fingerprint(), sk.public().fingerprint());
    }
    let _ = pq::parse_protected(&text);
});
