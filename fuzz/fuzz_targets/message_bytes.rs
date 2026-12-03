//! Raw message bytes (skipping the text encoding) straight into open, to reach deeper code.
#![no_main]
use hc640::format::{self, Secret};
use hc640::glyph;
use libfuzzer_sys::fuzz_target;
#[path = "common.rs"]
mod common;

fuzz_target!(|data: &[u8]| {
    let syms = glyph::bytes_to_symbols(data);
    let _ = format::key_kind(&syms);
    let _ = format::open(Secret::Key(&common::KEY), &syms);
    let pk = common::identity().public();
    let _ = format::open_verified(Secret::Identity(common::identity()), &syms, Some(&pk));
});
