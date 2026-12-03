//! Glyph decoding of arbitrary symbol sequences, and the bytes <-> symbols round trip.
#![no_main]
use hc640::glyph::{self, Symbol};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Arbitrary symbols, including out-of-range values a buggy caller could construct.
    let syms: Vec<Symbol> = data.chunks(2).map(|c| Symbol(u16::from_le_bytes([c[0], *c.get(1).unwrap_or(&0)]) % 700)).collect();
    if let Ok(bytes) = glyph::symbols_to_bytes(&syms) {
        // Anything that decodes must re-encode to the same symbols.
        assert_eq!(glyph::bytes_to_symbols(&bytes), syms, "decode/encode mismatch");
    }
    // Encoding is total and must round-trip.
    assert_eq!(glyph::symbols_to_bytes(&glyph::bytes_to_symbols(data)).unwrap(), data);
});
