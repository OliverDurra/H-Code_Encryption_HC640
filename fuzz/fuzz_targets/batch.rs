//! Untrusted batch frames. Input = a sequence of (u16 BE length || frame); the first is the OPEN.
//! Also feeds every line of the input to the text frame parser.
#![no_main]
use hc640::batch;
use hc640::format::Secret;
use libfuzzer_sys::fuzz_target;
#[path = "common.rs"]
mod common;

fn frames(mut d: &[u8]) -> Vec<&[u8]> {
    let mut v = Vec::new();
    while d.len() >= 2 {
        let n = (u16::from_be_bytes([d[0], d[1]]) as usize).min(d.len() - 2);
        v.push(&d[2..2 + n]);
        d = &d[2 + n..];
    }
    v
}

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        for l in s.lines() {
            let _ = batch::parse_frame(l);
        }
    }
    let fs = frames(data);
    let Some(first) = fs.first() else { return };
    for secret in [Secret::Key(&common::KEY), Secret::Identity(common::identity())] {
        if let Ok(mut r) = batch::Reader::open(first, secret, None, None) {
            for f in &fs[1..] {
                let _ = r.read(f, None);
            }
        }
    }
});
