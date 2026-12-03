//! Untrusted binary streams into stream::decrypt (raw key and PQ identity).
#![no_main]
use hc640::format::Secret;
use hc640::stream;
use libfuzzer_sys::fuzz_target;
#[path = "common.rs"]
mod common;

fuzz_target!(|data: &[u8]| {
    let _ = stream::is_stream(data);
    let _ = stream::decrypt(Secret::Key(&common::KEY), None, None, data, &mut std::io::sink());
    let _ = stream::decrypt(Secret::Identity(common::identity()), None, None, data, &mut std::io::sink());
});
