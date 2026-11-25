//! Untrusted message text (glyph or ASCII form) through parse -> key_kind -> open.
#![no_main]
use hc640::format::{self, Secret};
use libfuzzer_sys::fuzz_target;
#[path = "common.rs"]
mod common;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    if let Ok(syms) = format::parse(&text) {
        let _ = format::key_kind(&syms);
        // Raw key and identity only: password messages would run Argon2id with message-chosen cost.
        let _ = format::open(Secret::Key(&common::KEY), &syms);
        let _ = format::open_verified(Secret::Identity(common::identity()), &syms, None);
    }
});
