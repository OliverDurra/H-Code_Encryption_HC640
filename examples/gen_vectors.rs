//! Generates HC640's own machine-readable test vectors into tests/vectors/hc640/*.json, for
//! independent implementations. tests/hc640_vectors.rs re-checks them on every `cargo test`, and
//! reference/python/hc640_ref.py re-derives them from the specs alone.
//! Run: cargo run --release --example gen_vectors
use hc640::cipher::Hc640;
use hc640::suite::{self, Suite};
use hc640::{aead, glyph, v4, words};
use serde_json::{json, Value};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn pattern(n: usize, seed: u8) -> Vec<u8> {
    (0..n).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
}

fn write(name: &str, v: Value) {
    let p = format!("tests/vectors/hc640/{name}.json");
    std::fs::write(&p, serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
    eprintln!("wrote {p}");
}

fn main() {
    // HC640 v3 block cipher
    let mut tests = vec![];
    for (key, pt) in [
        (vec![0u8; 32], vec![0u8; 16]),
        ((0..32).collect::<Vec<u8>>(), (0..16).map(|i| (i * 17) as u8).collect()),
        (vec![0xFF; 32], vec![0xFF; 16]),
        (pattern(32, 7), pattern(16, 99)),
    ] {
        let c = Hc640::new(&key.clone().try_into().unwrap());
        let mut b: [u8; 16] = pt.clone().try_into().unwrap();
        c.encrypt_block(&mut b);
        tests.push(json!({"key": hex(&key), "pt": hex(&pt), "ct": hex(&b)}));
    }
    write("hc640_v3_block", json!({"algorithm": "HC640 v3 block cipher (16 rounds, 128-bit block, 256-bit key)", "spec": "docs/SPEC.md, src/cipher.rs", "tests": tests}));

    // XHC640-Poly1305
    let mut tests = vec![];
    for (i, len) in [0usize, 1, 15, 16, 17, 64, 300].into_iter().enumerate() {
        let key = pattern(32, i as u8);
        let nonce = pattern(24, 50 + i as u8);
        let aad = pattern(i * 5, 200);
        let pt = pattern(len, 3);
        let mut ct = pt.clone();
        let tag = aead::seal(&key.clone().try_into().unwrap(), &nonce.clone().try_into().unwrap(), &aad, &mut ct).unwrap();
        tests.push(json!({"key": hex(&key), "nonce": hex(&nonce), "aad": hex(&aad), "pt": hex(&pt), "ct": hex(&ct), "tag": hex(&tag)}));
    }
    write("xhc640_poly1305", json!({"algorithm": "XHC640-Poly1305 (HC640 v3)", "spec": "docs/SPEC.md", "tests": tests}));

    // HC640 v4 block function
    let mut tests = vec![];
    for (i, ctr) in [0u64, 1, 0xFFFF_FFFF, 0x1_0000_0000, u64::MAX].into_iter().enumerate() {
        let key = pattern(32, 11 + i as u8);
        let nonce = pattern(24, 77 + i as u8);
        let b = v4::block(&key.clone().try_into().unwrap(), &nonce.clone().try_into().unwrap(), ctr);
        tests.push(json!({"key": hex(&key), "nonce": hex(&nonce), "counter": ctr, "block": hex(&b)}));
    }
    write("hc640_v4_block", json!({"algorithm": "HC640 v4 block function (20 rounds, 128-byte output)", "spec": "docs/SPEC-v4.md", "tests": tests}));

    // HC640v4-Poly1305
    let mut tests = vec![];
    for (i, len) in [0usize, 1, 127, 128, 129, 1024, 1500].into_iter().enumerate() {
        let key = pattern(32, 21 + i as u8);
        let nonce = pattern(24, 88 + i as u8);
        let aad = pattern(i * 3, 9);
        let pt = pattern(len, 1);
        let mut ct = pt.clone();
        let tag = v4::seal(&key.clone().try_into().unwrap(), &nonce.clone().try_into().unwrap(), &aad, &mut ct);
        tests.push(json!({"key": hex(&key), "nonce": hex(&nonce), "aad": hex(&aad), "pt": hex(&pt), "ct": hex(&ct), "tag": hex(&tag)}));
    }
    write("hc640v4_poly1305", json!({"algorithm": "HC640v4-Poly1305", "spec": "docs/SPEC-v4.md", "tests": tests}));

    // Cipher suites (the layer inside HC640 messages and streams)
    let mut tests = vec![];
    for s in [Suite::Hc640, Suite::Cascade, Suite::V4, Suite::CascadeV4] {
        for len in [0usize, 33, 200] {
            let master = pattern(32, s as u8);
            let nonce = pattern(24, 40 + s as u8);
            let aad = b"HC640 header".to_vec();
            let pt = pattern(len, 5);
            let out = suite::seal(s, &master.clone().try_into().unwrap(), &nonce.clone().try_into().unwrap(), &aad, pt.clone()).unwrap();
            tests.push(json!({"suite": s as u8, "name": s.name(), "master": hex(&master), "nonce": hex(&nonce), "aad": hex(&aad), "pt": hex(&pt), "out": hex(&out)}));
        }
    }
    write("suites", json!({"algorithm": "HC640 cipher suites 1-4 (key derivation + AEAD layering)", "spec": "docs/FORMAT.md, docs/SPEC.md, docs/SPEC-v4.md", "tests": tests}));

    // Glyph encoding and spoken fingerprints
    let mut tests = vec![];
    for len in [0usize, 1, 6, 7, 8, 30] {
        let data = pattern(len, 13);
        let g: String = glyph::bytes_to_symbols(&data).iter().map(|s| s.ch()).collect();
        tests.push(json!({"bytes": hex(&data), "glyphs": g}));
    }
    let fps: Vec<Value> = (0..3u8)
        .map(|i| {
            let fp: [u8; 32] = pattern(32, 60 + i).try_into().unwrap();
            let g = words::glyphs_of(&fp, 8);
            json!({"fingerprint": hex(&fp), "glyphs": g.iter().map(|s| s.ch()).collect::<String>(), "words": g.iter().map(|s| words::word(s.0)).collect::<Vec<_>>()})
        })
        .collect();
    write("glyphs", json!({"algorithm": "640-glyph encoding (U+13000 + index; 8 bytes -> 7 glyphs, 1-byte pad prefix) and 8-glyph fingerprints",
        "spec": "docs/FORMAT.md", "word_list": "data/hc640_words.txt", "word_list_sha256": words::LIST_SHA256, "encoding": tests, "fingerprints": fps}));
}
