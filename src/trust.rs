//! Challenge-and-countersign key verification, and a local record of keys verified in person.
//!
//! Each key's 8-word glyph fingerprint is split in two:
//!   challenge   = words 1-4  (spoken by the person checking the key, from THEIR copy)
//!   countersign = words 5-8  (spoken by the key's owner, from THEIR copy)
//! If the verifier's copy was swapped, the owner hears the wrong challenge, and the verifier hears
//! a countersign that doesn't match. Each phrase comes from ONE key's fingerprint, so an attacker
//! must match a specific fingerprint (~2^74.6 work), not merely make two phrases collide (~2^28).
//!
//! Verified keys are recorded in a plain text file: one "fingerprint-hex label" per line.
//! Location: $HC640_HOME/trusted, else ~/.hc640/trusted.

use crate::glyph::Symbol;
use crate::pq::FP_LEN;
use crate::words;
use std::path::PathBuf;

pub struct Phrase {
    pub challenge: Vec<Symbol>,
    pub countersign: Vec<Symbol>,
}

pub fn phrase(fp: &[u8; FP_LEN]) -> Phrase {
    let g = words::glyphs_of(fp, 8);
    Phrase { challenge: g[..4].to_vec(), countersign: g[4..].to_vec() }
}

/// Checks what the verifier typed against the expected countersign. Accepts full words or
/// 4-letter prefixes, any case, separated by spaces, commas or dots.
pub fn countersign_matches(fp: &[u8; FP_LEN], heard: &str) -> Result<bool, String> {
    let typed: Vec<&str> = heard.split(|c: char| c.is_whitespace() || c == ',' || c == '·' || c == '.').filter(|s| !s.is_empty()).collect();
    if typed.len() != 4 {
        return Err(format!("expected 4 words, got {}", typed.len()));
    }
    let mut got = Vec::new();
    for t in typed {
        got.push(words::glyph_of(t).ok_or_else(|| format!("'{t}' is not an HC640 word"))?);
    }
    let want: Vec<u16> = phrase(fp).countersign.iter().map(|s| s.0).collect();
    Ok(got == want)
}

fn hex(fp: &[u8; FP_LEN]) -> String {
    fp.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn default_store() -> Option<PathBuf> {
    if let Ok(h) = std::env::var("HC640_HOME") {
        return Some(PathBuf::from(h).join("trusted"));
    }
    std::env::var("HOME").ok().map(|h| PathBuf::from(h).join(".hc640").join("trusted"))
}

/// Lines are "<fp-hex> <label>" (verified) or "<fp-hex> !COMPROMISED <label>" (duress received).
pub fn is_trusted(store: &std::path::Path, fp: &[u8; FP_LEN]) -> bool {
    let want = hex(fp);
    let text = std::fs::read_to_string(store).unwrap_or_default();
    !is_compromised(store, fp) && text.lines().any(|l| l.split_whitespace().next() == Some(want.as_str()))
}

pub fn is_compromised(store: &std::path::Path, fp: &[u8; FP_LEN]) -> bool {
    let want = hex(fp);
    std::fs::read_to_string(store)
        .map(|s| {
            s.lines().any(|l| {
                let mut it = l.split_whitespace();
                it.next() == Some(want.as_str()) && it.next() == Some("!COMPROMISED")
            })
        })
        .unwrap_or(false)
}

pub fn mark_compromised(store: &std::path::Path, fp: &[u8; FP_LEN], label: &str) -> Result<(), String> {
    use std::io::Write;
    if is_compromised(store, fp) {
        return Ok(());
    }
    if let Some(dir) = store.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open(store).map_err(|e| format!("{}: {e}", store.display()))?;
    let label: String = label.chars().filter(|c| !c.is_control()).collect();
    writeln!(f, "{} !COMPROMISED {}", hex(fp), label).map_err(|e| e.to_string())
}

pub fn add_trusted(store: &std::path::Path, fp: &[u8; FP_LEN], label: &str) -> Result<(), String> {
    use std::io::Write;
    if is_trusted(store, fp) {
        return Ok(());
    }
    if let Some(dir) = store.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(store)
        .map_err(|e| format!("{}: {e}", store.display()))?;
    let label: String = label.chars().filter(|c| !c.is_control()).collect();
    writeln!(f, "{} {}", hex(fp), label).map_err(|e| e.to_string())
}

pub fn list(store: &std::path::Path) -> Vec<(String, String)> {
    std::fs::read_to_string(store)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let mut it = l.splitn(2, ' ');
            Some((it.next()?.to_string(), it.next().unwrap_or("").to_string()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fp(seed: u8) -> [u8; 32] {
        core::array::from_fn(|i| seed.wrapping_mul(31).wrapping_add(i as u8))
    }

    #[test]
    fn phrase_halves_are_the_fingerprint_words() {
        let f = fp(1);
        let p = phrase(&f);
        let all = words::glyphs_of(&f, 8);
        assert_eq!([p.challenge.clone(), p.countersign.clone()].concat(), all);
    }

    #[test]
    fn countersign_checking() {
        let f = fp(2);
        let cs: Vec<&str> = phrase(&f).countersign.iter().map(|s| words::word(s.0)).collect();
        assert!(countersign_matches(&f, &cs.join(" ")).unwrap());
        assert!(countersign_matches(&f, &cs.iter().map(|w| w[..4].to_uppercase()).collect::<Vec<_>>().join(", ")).unwrap());
        assert!(countersign_matches(&f, &cs.join(" · ")).unwrap());
        let mut wrong = cs.clone();
        wrong.swap(0, 1);
        if wrong != cs {
            assert!(!countersign_matches(&f, &wrong.join(" ")).unwrap());
        }
        assert!(countersign_matches(&f, "only three words").is_err());
        assert!(countersign_matches(&f, "qqqq wwww eeee rrrr").is_err());
    }

    #[test]
    fn trust_store() {
        let dir = std::env::temp_dir().join(format!("hc640-trust-test-{}", std::process::id()));
        let store = dir.join("trusted");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(!is_trusted(&store, &fp(3)));
        add_trusted(&store, &fp(3), "alice\nINJECTED").unwrap();
        add_trusted(&store, &fp(3), "alice again").unwrap(); // no duplicate
        assert!(is_trusted(&store, &fp(3)));
        assert!(!is_trusted(&store, &fp(4)));
        let l = list(&store);
        assert_eq!(l.len(), 1);
        assert_eq!(l[0].1, "aliceINJECTED"); // control chars stripped: one line per key
        mark_compromised(&store, &fp(3), "duress").unwrap();
        assert!(is_compromised(&store, &fp(3)) && !is_trusted(&store, &fp(3)));
        add_trusted(&store, &fp(3), "re-add").unwrap();
        assert!(!is_trusted(&store, &fp(3)), "re-verifying must not silently clear a compromise flag");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
