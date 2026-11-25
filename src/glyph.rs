//! HC640 symbol alphabet: 640 Egyptian hieroglyphs x 5 colors = 3200 symbols.
//!
//! Glyphs are U+13000..=U+1327F (first 640 of the Unicode Egyptian Hieroglyphs block).
//! Symbol value v in 0..3200:  glyph = v % 640,  color = v / 640.
//!
//! Packing: 7 bytes (56 bits) -> 5 symbols (3200^5 ~ 2^58.2), i.e. 11.2 bits/symbol.
//! A 1-byte pad count is prepended so the input is a multiple of 7 bytes.

pub const GLYPHS: u32 = 640;
pub const COLORS: u32 = 5;
pub const SYMBOLS: u32 = GLYPHS * COLORS;
pub const GLYPH_BASE: u32 = 0x13000;

pub const COLOR_NAMES: [&str; 5] = ["red", "orange", "yellow", "green", "blue"];
pub const COLOR_LETTERS: [char; 5] = ['r', 'o', 'y', 'g', 'b'];
/// xterm-256 color codes used for terminal output.
pub const ANSI_256: [u8; 5] = [196, 208, 226, 46, 33];
pub const HTML_HEX: [&str; 5] = ["#e53935", "#fb8c00", "#fdd835", "#43a047", "#1e88e5"];

const GROUP_BYTES: usize = 7;
const GROUP_SYMS: usize = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Symbol {
    pub glyph: u16, // 0..640
    pub color: u8,  // 0..5
}

impl Symbol {
    pub fn from_value(v: u32) -> Self {
        debug_assert!(v < SYMBOLS);
        Symbol { glyph: (v % GLYPHS) as u16, color: (v / GLYPHS) as u8 }
    }

    pub fn value(self) -> u32 {
        self.color as u32 * GLYPHS + self.glyph as u32
    }

    pub fn ch(self) -> char {
        char::from_u32(GLYPH_BASE + self.glyph as u32).unwrap()
    }

    /// Map a hieroglyph char back to its glyph index.
    pub fn glyph_index(c: char) -> Option<u16> {
        let v = (c as u32).checked_sub(GLYPH_BASE)?;
        (v < GLYPHS).then_some(v as u16)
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
        let mut n = g.iter().fold(0u64, |n, &b| (n << 8) | b as u64);
        let mut syms = [Symbol { glyph: 0, color: 0 }; GROUP_SYMS];
        for s in syms.iter_mut().rev() {
            *s = Symbol::from_value((n % SYMBOLS as u64) as u32);
            n /= SYMBOLS as u64;
        }
        out.extend_from_slice(&syms);
    }
    out
}

pub fn symbols_to_bytes(syms: &[Symbol]) -> Result<Vec<u8>, String> {
    if syms.is_empty() || !syms.len().is_multiple_of(GROUP_SYMS) {
        return Err(format!("symbol count {} is not a positive multiple of 5", syms.len()));
    }
    let mut buf = Vec::with_capacity(syms.len() / GROUP_SYMS * GROUP_BYTES);
    for g in syms.chunks(GROUP_SYMS) {
        let n = g.iter().fold(0u64, |n, s| n * SYMBOLS as u64 + s.value() as u64);
        if n >= 1u64 << 56 {
            return Err("invalid symbol group (value out of range)".into());
        }
        buf.extend_from_slice(&n.to_be_bytes()[1..]);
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
    fn symbol_value_roundtrip() {
        for v in 0..SYMBOLS {
            let s = Symbol::from_value(v);
            assert_eq!(s.value(), v);
            assert_eq!(Symbol::glyph_index(s.ch()), Some(s.glyph));
        }
    }

    #[test]
    fn bytes_roundtrip_all_lengths() {
        for len in 0..64 {
            let data: Vec<u8> = (0..len).map(|i| (i * 97 + 255) as u8).collect();
            let syms = bytes_to_symbols(&data);
            assert_eq!(symbols_to_bytes(&syms).unwrap(), data);
        }
        let ff = vec![0xFFu8; 6];
        assert_eq!(symbols_to_bytes(&bytes_to_symbols(&ff)).unwrap(), ff);
    }
}
