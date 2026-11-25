//! HC640 message container and renderers.
//!
//! Binary:  version (1) || nonce (12) || ciphertext
//! Then the binary is glyph-encoded and rendered as:
//!   text  — "HC640:" followed by hieroglyphs
//!   html  — a standalone page showing the same text large (view / print)

use crate::cipher::{Hc640, KEY};
use crate::ctr::{self, NONCE};
use crate::glyph::{self, Symbol};

pub const MAGIC: &str = "HC640:";
pub const VERSION: u8 = 1;

#[derive(Clone, Copy)]
pub enum Style {
    Text,
    Html,
}

pub fn seal(key: &[u8; KEY], nonce: &[u8; NONCE], plaintext: &[u8]) -> Vec<Symbol> {
    let mut msg = Vec::with_capacity(1 + NONCE + plaintext.len());
    msg.push(VERSION);
    msg.extend_from_slice(nonce);
    msg.extend_from_slice(plaintext);
    ctr::apply(&Hc640::new(key), nonce, &mut msg[1 + NONCE..]);
    glyph::bytes_to_symbols(&msg)
}

pub fn open(key: &[u8; KEY], syms: &[Symbol]) -> Result<Vec<u8>, String> {
    let mut msg = glyph::symbols_to_bytes(syms)?;
    if msg.len() < 1 + NONCE {
        return Err("message too short".into());
    }
    if msg[0] != VERSION {
        return Err(format!("unsupported HC640 version {}", msg[0]));
    }
    let nonce: [u8; NONCE] = msg[1..1 + NONCE].try_into().unwrap();
    let mut pt = msg.split_off(1 + NONCE);
    ctr::apply(&Hc640::new(key), &nonce, &mut pt);
    Ok(pt)
}

pub fn render(syms: &[Symbol], style: Style) -> String {
    let glyphs: String = syms.iter().map(|s| s.ch()).collect();
    match style {
        Style::Text => format!("{MAGIC}{glyphs}
"),
        Style::Html => format!(
            "<!doctype html><meta charset=\"utf-8\"><title>HC640 message</title>
\
             <style>body{{background:#fff;color:#111;font-family:'Noto Sans Egyptian Hieroglyphs',serif;\
             font-size:32px;line-height:1.4;word-break:break-all;padding:16px}}</style>
\
             <p>{MAGIC}{glyphs}</p>
"
        ),
    }
}

/// Parses the text form. Whitespace (e.g. line wraps) is ignored.
pub fn parse(input: &str) -> Result<Vec<Symbol>, String> {
    input
        .trim()
        .strip_prefix(MAGIC)
        .ok_or("missing HC640: header")?
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| Symbol::from_char(c).ok_or_else(|| format!("unexpected character {c:?}")))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_text() {
        let key = [9u8; 32];
        let nonce = [3u8; 12];
        let pt = b"For God so loved the world - John 3:16";
        let syms = seal(&key, &nonce, pt);
        let parsed = parse(&render(&syms, Style::Text)).unwrap();
        assert_eq!(parsed, syms);
        assert_eq!(open(&key, &parsed).unwrap(), pt);
    }

    #[test]
    fn wrong_key_gives_garbage() {
        let syms = seal(&[1u8; 32], &[0u8; 12], b"secret");
        assert_ne!(open(&[2u8; 32], &syms).unwrap(), b"secret");
    }
}
