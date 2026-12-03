//! HC640 symbol alphabet: 640 Egyptian hieroglyphs, U+13000..=U+1327F
//! (first 640 of the Unicode Egyptian Hieroglyphs block).
//!
//! Packing: 8 bytes (64 bits) -> 7 glyphs (640^7 ~ 2^65.3), i.e. 9.14 bits/glyph.
//! A 1-byte pad count is prepended so the input is a multiple of 8 bytes.

pub const GLYPHS: u32 = 640;
pub const GLYPH_BASE: u32 = 0x13000;

const GROUP_BYTES: usize = 8;
const GROUP_SYMS: usize = 7;

/// A glyph index in 0..640.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Symbol(pub u16);

impl Symbol {
    pub fn ch(self) -> char {
        char::from_u32(GLYPH_BASE + self.0 as u32).unwrap()
    }

    pub fn from_char(c: char) -> Option<Self> {
        let v = (c as u32).checked_sub(GLYPH_BASE)?;
        (v < GLYPHS).then_some(Symbol(v as u16))
    }
}

pub fn bytes_to_symbols(data: &[u8]) -> Vec<Symbol> {
    let pad = (GROUP_BYTES - (data.len() + 1) % GROUP_BYTES) % GROUP_BYTES;
    let mut buf = Vec::with_capacity(data.len() + 1 + pad);
    buf.push(pad as u8);
    buf.extend_from_slice(data);
    buf.resize(buf.len() + pad, 0);

    let mut out = Vec::with_capacity(buf.len() / GROUP_BYTES * GROUP_SYMS);
    for g in buf.chunks(GROUP_BYTES) {
        let mut n = u64::from_be_bytes(g.try_into().unwrap());
        let mut syms = [Symbol(0); GROUP_SYMS];
        for s in syms.iter_mut().rev() {
            *s = Symbol((n % GLYPHS as u64) as u16);
            n /= GLYPHS as u64;
        }
        out.extend_from_slice(&syms);
    }
    out
}

pub fn symbols_to_bytes(syms: &[Symbol]) -> Result<Vec<u8>, String> {
    if syms.is_empty() || !syms.len().is_multiple_of(GROUP_SYMS) {
        return Err(format!("glyph count {} is not a positive multiple of 7", syms.len()));
    }
    let mut buf = Vec::with_capacity(syms.len() / GROUP_SYMS * GROUP_BYTES);
    // Reject out-of-range symbols: otherwise two different symbol sequences could decode to the
    // same bytes (found by fuzzing).
    if let Some(bad) = syms.iter().find(|s| s.0 as u32 >= GLYPHS) {
        return Err(format!("invalid glyph index {}", bad.0));
    }
    for g in syms.chunks(GROUP_SYMS) {
        let n = g.iter().fold(0u128, |n, s| n * GLYPHS as u128 + s.0 as u128);
        let n = u64::try_from(n).map_err(|_| "invalid glyph group (value out of range)")?;
        buf.extend_from_slice(&n.to_be_bytes());
    }
    let pad = buf[0] as usize;
    if pad >= GROUP_BYTES || buf[buf.len() - pad..].iter().any(|&b| b != 0) {
        return Err("invalid padding".into());
    }
    buf.truncate(buf.len() - pad);
    buf.remove(0);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glyph_char_roundtrip() {
        for g in 0..GLYPHS as u16 {
            assert_eq!(Symbol::from_char(Symbol(g).ch()), Some(Symbol(g)));
        }
        assert_eq!(Symbol::from_char('A'), None);
    }

    #[test]
    fn bytes_roundtrip_all_lengths() {
        for len in 0..64 {
            let data: Vec<u8> = (0..len).map(|i| (i * 97 + 255) as u8).collect();
            let syms = bytes_to_symbols(&data);
            assert_eq!(symbols_to_bytes(&syms).unwrap(), data);
        }
        // Regression (found by fuzzing): out-of-range glyph values must be rejected, not folded in.
        let mut syms = bytes_to_symbols(b"hello!!");
        syms[4] = Symbol(syms[4].0 + 640);
        assert!(symbols_to_bytes(&syms).is_err());
        let ff = vec![0xFFu8; 7];
        assert_eq!(symbols_to_bytes(&bytes_to_symbols(&ff)).unwrap(), ff);
    }
}
