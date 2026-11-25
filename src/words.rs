//! HC640 glyph lexicon: each of the 640 glyphs has one spoken word, for fingerprints people
//! can read aloud and compare.
//!
//! Words: 640 chosen from the Monero project's English mnemonic list (BSD-3-Clause; provenance,
//! selection and license in data/hc640_words.LICENSE), filtered to 4-7 letters, with violent,
//! negative, ethnic, proper-noun and trademark words removed. The checks below enforce, for the
//! final list:
//!   - unique first 4 letters (typing 4 letters identifies a word)
//!   - every pair differs in at least 2 letters (one typo can't turn one word into another)
//!   - every word sounds different (unique Soundex code)
//!
//! Glyph i is U+13000 + i, and its word is line i of data/hc640_words.txt. The pairing is arbitrary
//! on purpose: the glyphs carry no historical meaning in HC640.

use crate::glyph::Symbol;
use std::sync::OnceLock;

const LIST: &str = include_str!("../data/hc640_words.txt");
/// SHA-256 of data/hc640_words.txt. Changing the list changes every fingerprint, so it is pinned.
pub const LIST_SHA256: &str = "f4a938f97d41e304ba397271570997ccb28b00fae2a43959d540b1db2f658073";

pub fn words() -> &'static [&'static str] {
    static W: OnceLock<Vec<&'static str>> = OnceLock::new();
    W.get_or_init(|| {
        let v: Vec<&str> = LIST.lines().collect();
        assert_eq!(v.len(), 640, "word list must have 640 entries");
        v
    })
}

pub fn word(glyph: u16) -> &'static str {
    words()[glyph as usize]
}

/// Look up a word, or any unique prefix of at least 4 letters (case-insensitive).
pub fn glyph_of(word: &str) -> Option<u16> {
    let w = word.trim().to_ascii_lowercase();
    // All HC640 words are ASCII; rejecting anything else also keeps the byte slicing below on
    // char boundaries (fuzzing found a panic on input like "abc\u{20ac}").
    if w.len() < 4 || !w.is_ascii() {
        return None;
    }
    words().iter().position(|x| x.starts_with(&w[..4]) && (w.len() == 4 || *x == w)).map(|i| i as u16)
}

/// Turn a 32-byte fingerprint into `n` glyphs (n <= 12), as base-640 digits of its first 16 bytes.
/// 8 glyphs = 74.6 bits, 12 glyphs = 111.9 bits.
pub fn glyphs_of(fp: &[u8; 32], n: usize) -> Vec<Symbol> {
    assert!(n <= 12, "640^12 < 2^128 is the most a 16-byte prefix can fill");
    let mut v = u128::from_be_bytes(fp[..16].try_into().unwrap());
    (0..n)
        .map(|_| {
            let d = (v % 640) as u16;
            v /= 640;
            Symbol(d)
        })
        .collect()
}

/// "𓀀𓁁𓂂𓃃 𓄄𓅅𓆆𓇇" — glyphs in groups of 4.
pub fn glyph_line(syms: &[Symbol]) -> String {
    syms.chunks(4).map(|c| c.iter().map(|s| s.ch()).collect::<String>()).collect::<Vec<_>>().join(" ")
}

/// "able · about · above ..." — the words to read aloud.
pub fn word_line(syms: &[Symbol]) -> String {
    syms.iter().map(|s| word(s.0)).collect::<Vec<_>>().join(" · ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn list_is_pinned() {
        let h: String = Sha256::digest(LIST.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(h, LIST_SHA256, "word list changed; that changes every fingerprint");
    }

    fn soundex(s: &str) -> String {
        let code = |c: char| match c {
            'b' | 'f' | 'p' | 'v' => '1',
            'c' | 'g' | 'j' | 'k' | 'q' | 's' | 'x' | 'z' => '2',
            'd' | 't' => '3',
            'l' => '4',
            'm' | 'n' => '5',
            'r' => '6',
            _ => '0',
        };
        let mut ch = s.chars();
        let first = ch.next().unwrap();
        let mut out = String::from(first);
        let mut prev = code(first);
        for c in ch {
            let k = code(c);
            if k != '0' && k != prev {
                out.push(k);
            }
            if c != 'h' && c != 'w' {
                prev = k;
            }
        }
        format!("{out:0<4}")[..4].to_string()
    }

    fn edit(a: &str, b: &str) -> usize {
        let b: Vec<char> = b.chars().collect();
        let mut d: Vec<usize> = (0..=b.len()).collect();
        for (i, ca) in a.chars().enumerate() {
            let mut p = d[0];
            d[0] = i + 1;
            for j in 0..b.len() {
                let t = d[j + 1];
                d[j + 1] = (d[j + 1] + 1).min(d[j] + 1).min(p + (ca != b[j]) as usize);
                p = t;
            }
        }
        d[b.len()]
    }

    #[test]
    fn words_are_distinct_to_eye_ear_and_keyboard() {
        let w = words();
        let mut prefixes = std::collections::HashSet::new();
        let mut sounds = std::collections::HashSet::new();
        for x in w {
            assert!((4..=7).contains(&x.len()) && x.chars().all(|c| c.is_ascii_lowercase()), "{x}");
            assert!(prefixes.insert(&x[..4]), "duplicate 4-letter prefix: {x}");
            assert!(sounds.insert(soundex(x)), "sounds like another word: {x}");
        }
        for (i, a) in w.iter().enumerate() {
            for b in &w[i + 1..] {
                assert!(edit(a, b) >= 2, "{a} / {b} are one typo apart");
            }
        }
    }

    #[test]
    fn lookup_by_word_and_prefix() {
        for (i, w) in words().iter().enumerate() {
            assert_eq!(glyph_of(w), Some(i as u16));
            assert_eq!(glyph_of(&w[..4].to_uppercase()), Some(i as u16));
        }
        assert_eq!(glyph_of("zzzz"), None);
        // Regression (found by fuzzing): non-ASCII at byte 4 used to panic.
        assert_eq!(glyph_of("abc\u{20ac}"), None);
        assert_eq!(glyph_of("\u{20ac}\u{20ac}"), None);
        assert_eq!(glyph_of("ab"), None);
    }

    #[test]
    fn fingerprint_glyphs() {
        let fp = [0xA5u8; 32];
        let g = glyphs_of(&fp, 8);
        assert_eq!(g.len(), 8);
        assert_eq!(glyphs_of(&fp, 12)[..8], g[..]);
        let mut fp2 = fp;
        fp2[15] ^= 1;
        assert_ne!(glyphs_of(&fp2, 8), g);
        assert_eq!(word_line(&g).split(" · ").count(), 8);
    }
}
