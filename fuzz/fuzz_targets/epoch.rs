//! Untrusted epoch-key bundles and stored epoch-secret files.
#![no_main]
use hc640::epoch;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let _ = epoch::is_bundle(&text);
    if let Ok(b) = epoch::verify(&text, 1_000_000) {
        // Anything accepted must be inside its validity window.
        assert!(b.not_after > 1_000_000);
    }
});
