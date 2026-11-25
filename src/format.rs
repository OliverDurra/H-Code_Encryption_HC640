//! HC640 message container and renderers.
//!
//! Binary:  version (1) || nonce (12) || ciphertext
//! Then the binary is glyph-encoded and rendered as:
//!   text  — "HC640:" then each symbol as <hieroglyph><color letter r|o|y|g|b>  (copy-paste safe)
//!   ansi  — "HC640:" then each hieroglyph wrapped in an xterm-256 color escape (terminal display)
//!   html  — a standalone page with colored hieroglyph spans (view only)
//!
//! Plain Unicode text cannot carry color, so the text form spells color out as a letter.

use crate::cipher::{Hc640, KEY};
use crate::ctr::{self, NONCE};
use crate::glyph::{self, Symbol, ANSI_256, COLOR_LETTERS, COLOR_NAMES, HTML_HEX};

pub const MAGIC: &str = "HC640:";
pub const VERSION: u8 = 1;

#[derive(Clone, Copy)]
pub enum Style {
    Text,
    Ansi,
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
    let mut s = String::new();
    match style {
        Style::Text => {
            s.push_str(MAGIC);
            for sym in syms {
                s.push(sym.ch());
                s.push(COLOR_LETTERS[sym.color as usize]);
            }
            s.push('\n');
        }
        Style::Ansi => {
            s.push_str(MAGIC);
            for sym in syms {
                s.push_str(&format!("\x1b[38;5;{}m{}", ANSI_256[sym.color as usize], sym.ch()));
            }
            s.push_str("\x1b[0m\n");
        }
        Style::Html => {
            s.push_str("<!doctype html><meta charset=\"utf-8\"><title>HC640 message</title>\n");
            s.push_str("<style>body{background:#111;color:#eee;font-family:'Noto Sans Egyptian Hieroglyphs',serif;font-size:32px;line-height:1.4;word-break:break-all;padding:16px}");
            for (i, name) in COLOR_NAMES.iter().enumerate() {
                s.push_str(&format!(".{}{{color:{}}}", name, HTML_HEX[i]));
            }
            s.push_str("</style>\n<p>");
            for sym in syms {
                s.push_str(&format!(
                    "<span class=\"{}\">{}</span>",
                    COLOR_NAMES[sym.color as usize],
                    sym.ch()
                ));
            }
            s.push_str("</p>\n");
        }
    }
    s
}

/// Parses the text form or the ANSI form.
pub fn parse(input: &str) -> Result<Vec<Symbol>, String> {
    let body = input
        .trim()
        .strip_prefix(MAGIC)
        .ok_or("missing HC640: header")?;
    let mut out = Vec::new();
    let mut ansi_color: Option<u8> = None;
    let mut chars = body.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            let mut seq = String::new();
            for d in chars.by_ref() {
                if d == 'm' {
                    break;
                }
                seq.push(d);
            }
            ansi_color = match seq.strip_prefix("[38;5;") {
                Some(code) => {
                    let code: u8 = code.parse().map_err(|_| format!("bad color escape {seq:?}"))?;
                    Some(ANSI_256.iter().position(|&a| a == code).ok_or("unknown color")? as u8)
                }
                None => None,
            };
        } else if c.is_whitespace() {
            continue;
        } else if let Some(glyph) = Symbol::glyph_index(c) {
            let color = match chars.peek().and_then(|l| COLOR_LETTERS.iter().position(|x| x == l)) {
                Some(i) => {
                    chars.next();
                    i as u8
                }
                None => ansi_color.ok_or("glyph without a color")?,
            };
            out.push(Symbol { glyph, color });
        } else {
            return Err(format!("unexpected character {c:?}"));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_text_and_ansi() {
        let key = [9u8; 32];
        let nonce = [3u8; 12];
        let pt = b"For God so loved the world - John 3:16";
        let syms = seal(&key, &nonce, pt);
        for style in [Style::Text, Style::Ansi] {
            let parsed = parse(&render(&syms, style)).unwrap();
            assert_eq!(parsed, syms);
            assert_eq!(open(&key, &parsed).unwrap(), pt);
        }
    }

    #[test]
    fn wrong_key_gives_garbage() {
        let syms = seal(&[1u8; 32], &[0u8; 12], b"secret");
        assert_ne!(open(&[2u8; 32], &syms).unwrap(), b"secret");
    }
}
