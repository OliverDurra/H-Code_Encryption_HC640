//! Typed words: lookup, countersign checking, and the live-answer parser inputs.
#![no_main]
use hc640::{trust, words};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    if let Some(g) = words::glyph_of(&text) {
        assert!(g < 640);
        // A lookup must agree with the word it returns.
        assert!(words::word(g).starts_with(&text.trim().to_ascii_lowercase()[..4]));
    }
    let _ = trust::countersign_matches(&[9u8; 32], &text);
});
