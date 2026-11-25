//! HC640 message container and renderers.
//!
//! Binary (v2):  version (1) || nonce (12) || ciphertext || tag (32)
//!
//! Tamper detection: encrypt-then-MAC with HMAC-SHA256 over version||nonce||ciphertext.
//! The tag is checked in constant time *before* anything is decrypted.
//! Separate encryption and MAC keys are derived from the 256-bit master key:
//!   enc_key = HMAC-SHA256(master, "HC640 v2 enc")
//!   mac_key = HMAC-SHA256(master, "HC640 v2 mac")
//! HMAC-SHA256 is a vetted primitive, so integrity does not depend on the
//! (unreviewed) HC640 cipher being strong.
//!
//! Then the binary is glyph-encoded and rendered as:
//!   text  — "HC640:" followed by hieroglyphs
//!   html  — a standalone page showing the same text large (view / print)

use crate::cipher::{Hc640, KEY};
use crate::ctr::{self, NONCE};
use crate::glyph::{self, Symbol};
use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

pub const MAGIC: &str = "HC640:";
pub const VERSION: u8 = 2;
pub const TAG: usize = 32;
const HEADER: usize = 1 + NONCE;

#[derive(Clone, Copy)]
pub enum Style {
    Text,
    Html,
}

fn hmac(key: &[u8], data: &[u8]) -> HmacSha256 {
    let mut m = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    m.update(data);
    m
}

fn derive_keys(master: &[u8; KEY]) -> ([u8; KEY], [u8; KEY]) {
    let enc = hmac(master, b"HC640 v2 enc").finalize().into_bytes().into();
    let mac = hmac(master, b"HC640 v2 mac").finalize().into_bytes().into();
    (enc, mac)
}

pub fn seal(key: &[u8; KEY], nonce: &[u8; NONCE], plaintext: &[u8]) -> Vec<Symbol> {
    let (enc, mac) = derive_keys(key);
    let mut msg = Vec::with_capacity(HEADER + plaintext.len() + TAG);
    msg.push(VERSION);
    msg.extend_from_slice(nonce);
    msg.extend_from_slice(plaintext);
    ctr::apply(&Hc640::new(&enc), nonce, &mut msg[HEADER..]);
    let tag = hmac(&mac, &msg).finalize().into_bytes();
    msg.extend_from_slice(&tag);
    glyph::bytes_to_symbols(&msg)
}

pub fn open(key: &[u8; KEY], syms: &[Symbol]) -> Result<Vec<u8>, String> {
    const AUTH_FAIL: &str = "authentication failed: wrong key or message was tampered with";
    let mut msg = glyph::symbols_to_bytes(syms).map_err(|_| AUTH_FAIL)?;
    if msg.len() < HEADER + TAG {
        return Err("message too short".into());
    }
    if msg[0] != VERSION {
        return Err(format!("unsupported HC640 version {} (expected {VERSION})", msg[0]));
    }
    let (enc, mac) = derive_keys(key);
    let tag = msg.split_off(msg.len() - TAG);
    hmac(&mac, &msg).verify_slice(&tag).map_err(|_| AUTH_FAIL)?;

    let nonce: [u8; NONCE] = msg[1..HEADER].try_into().unwrap();
    let mut pt = msg.split_off(HEADER);
    ctr::apply(&Hc640::new(&enc), &nonce, &mut pt);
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
    fn wrong_key_rejected() {
        let syms = seal(&[1u8; 32], &[0u8; 12], b"secret");
        assert!(open(&[2u8; 32], &syms).unwrap_err().contains("authentication failed"));
    }

    #[test]
    fn any_single_glyph_change_rejected() {
        let key = [5u8; 32];
        let syms = seal(&key, &[8u8; 12], b"Thou shalt not tamper");
        // Every glyph position must fail decoding or authentication.
        for i in 0..syms.len() {
            let mut t = syms.clone();
            t[i] = Symbol((t[i].0 + 1) % 640);
            assert!(open(&key, &t).is_err(), "tamper at glyph {i} not detected");
        }
    }

    #[test]
    fn truncation_and_extension_rejected() {
        let key = [5u8; 32];
        let syms = seal(&key, &[8u8; 12], b"hello");
        assert!(open(&key, &syms[..syms.len() - 7]).is_err());
        let mut longer = syms.clone();
        longer.extend_from_slice(&syms[..7]);
        assert!(open(&key, &longer).is_err());
    }
}
