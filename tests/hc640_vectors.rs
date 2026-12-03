//! Re-checks HC640's published vectors (tests/vectors/hc640/*.json) against the implementation,
//! so the files that outside implementations test against can't drift from the code.
use hc640::cipher::Hc640;
use hc640::suite::{self, Suite};
use hc640::{aead, glyph, v4, words};
use serde_json::Value;

fn load(name: &str) -> Value {
    let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/hc640").join(format!("{name}.json"));
    serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
}
fn h(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}
fn a<const N: usize>(v: &Value) -> [u8; N] {
    h(v).try_into().unwrap()
}

#[test]
fn v3_block() {
    for t in load("hc640_v3_block")["tests"].as_array().unwrap() {
        let mut b: [u8; 16] = a(&t["pt"]);
        Hc640::new(&a(&t["key"])).encrypt_block(&mut b);
        assert_eq!(b.to_vec(), h(&t["ct"]));
    }
}

#[test]
fn xhc640_poly1305() {
    for t in load("xhc640_poly1305")["tests"].as_array().unwrap() {
        let mut buf = h(&t["pt"]);
        let tag = aead::seal(&a(&t["key"]), &a(&t["nonce"]), &h(&t["aad"]), &mut buf).unwrap();
        assert_eq!((buf, tag.to_vec()), (h(&t["ct"]), h(&t["tag"])));
    }
}

#[test]
fn v4_block() {
    for t in load("hc640_v4_block")["tests"].as_array().unwrap() {
        let b = v4::block(&a(&t["key"]), &a(&t["nonce"]), t["counter"].as_u64().unwrap());
        assert_eq!(b.to_vec(), h(&t["block"]));
    }
}

#[test]
fn hc640v4_poly1305() {
    for t in load("hc640v4_poly1305")["tests"].as_array().unwrap() {
        let mut buf = h(&t["pt"]);
        let tag = v4::seal(&a(&t["key"]), &a(&t["nonce"]), &h(&t["aad"]), &mut buf);
        assert_eq!((buf.clone(), tag.to_vec()), (h(&t["ct"]), h(&t["tag"])));
        v4::open(&a(&t["key"]), &a(&t["nonce"]), &h(&t["aad"]), &mut buf, &tag).unwrap();
        assert_eq!(buf, h(&t["pt"]));
    }
}

#[test]
fn suites() {
    for t in load("suites")["tests"].as_array().unwrap() {
        let s = Suite::from_byte(t["suite"].as_u64().unwrap() as u8).unwrap();
        let out = suite::seal(s, &a(&t["master"]), &a(&t["nonce"]), &h(&t["aad"]), h(&t["pt"])).unwrap();
        assert_eq!(out, h(&t["out"]), "suite {}", s.name());
        assert_eq!(suite::open(s, &a(&t["master"]), &a(&t["nonce"]), &h(&t["aad"]), out).unwrap(), h(&t["pt"]));
    }
}

#[test]
fn glyphs_and_fingerprints() {
    let v = load("glyphs");
    assert_eq!(v["word_list_sha256"].as_str().unwrap(), words::LIST_SHA256);
    for t in v["encoding"].as_array().unwrap() {
        let g: String = glyph::bytes_to_symbols(&h(&t["bytes"])).iter().map(|s| s.ch()).collect();
        assert_eq!(g, t["glyphs"].as_str().unwrap());
    }
    for t in v["fingerprints"].as_array().unwrap() {
        let g = words::glyphs_of(&a(&t["fingerprint"]), 8);
        let w: Vec<&str> = g.iter().map(|s| words::word(s.0)).collect();
        assert_eq!(w, t["words"].as_array().unwrap().iter().map(|x| x.as_str().unwrap()).collect::<Vec<_>>());
    }
}
