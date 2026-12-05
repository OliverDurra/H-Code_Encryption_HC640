//! Swappable signature components for agile keys.
//!
//! An agile key (K2) names the signature algorithms it signs with, by ID. A signature block names
//! the same IDs and carries one signature per algorithm; a verifier requires the block's set to
//! equal the key's set and EVERY component to verify. So a forgery needs every algorithm broken
//! at once, and retiring broken math is: make a new key without it.
//!
//! Agile block = fingerprint (32) || m || ids (m) || sig_1 || .. || sig_m
//!
//! Each component signs  T = fingerprint || m || ids || data  (Ed25519 with the label prepended,
//! ML-DSA and SLH-DSA with the label as their FIPS 204/205 context string), so a block can't be
//! stripped to fewer algorithms or moved to another key.
//!
//! Adding an algorithm: the next ID, its sizes and sign/verify in pq.rs, a known-answer test
//! against official vectors in tests/kat.rs.

use std::fmt;

/// Label for every agile signature component (Ed25519 prefix; ML-DSA / SLH-DSA context).
pub const LABEL: &[u8] = b"HC640 agile signature v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum SigId {
    /// Classical Ed25519 (RFC 8032).
    Ed25519 = 1,
    /// ML-DSA-65 (FIPS 204, Module-LWE, category 3).
    MlDsa65 = 2,
    /// ML-DSA-87 (FIPS 204, category 5; the CNSA 2.0 signature).
    MlDsa87 = 3,
    /// SLH-DSA-SHAKE-256s (FIPS 205, stateless hash-based, category 5). Rests only on the hash
    /// function: the conservative hedge if lattices fall. Big (29 KB) and slow to sign.
    SlhDsaShake256s = 4,
}

pub const MAX_COMPONENTS: usize = 8;

impl SigId {
    pub const ALL: [SigId; 4] = [SigId::Ed25519, SigId::MlDsa65, SigId::MlDsa87, SigId::SlhDsaShake256s];

    pub fn from_byte(b: u8) -> Result<Self, String> {
        SigId::ALL.into_iter().find(|s| *s as u8 == b).ok_or_else(|| format!("unknown signature algorithm {b}; made by a newer HC640?"))
    }

    pub fn name(self) -> &'static str {
        match self {
            SigId::Ed25519 => "ed25519",
            SigId::MlDsa65 => "mldsa65",
            SigId::MlDsa87 => "mldsa87",
            SigId::SlhDsaShake256s => "slhdsa256s",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        SigId::ALL
            .into_iter()
            .find(|k| k.name() == s)
            .ok_or_else(|| format!("unknown signature algorithm {s} (ed25519, mldsa65, mldsa87, slhdsa256s)"))
    }

    pub fn is_pq(self) -> bool {
        self != SigId::Ed25519
    }

    pub fn pk_len(self) -> usize {
        match self {
            SigId::Ed25519 => 32,
            SigId::MlDsa65 => 1952,
            SigId::MlDsa87 => 2592,
            SigId::SlhDsaShake256s => 64,
        }
    }

    pub fn sig_len(self) -> usize {
        match self {
            SigId::Ed25519 => 64,
            SigId::MlDsa65 => 3309,
            SigId::MlDsa87 => 4627,
            SigId::SlhDsaShake256s => 29792,
        }
    }

    /// Secret seed this component adds to a key. Ed25519 and ML-DSA-65 reuse the seeds every
    /// HC640 identity already has.
    pub fn extra_seed_len(self) -> usize {
        match self {
            SigId::Ed25519 | SigId::MlDsa65 => 0,
            SigId::MlDsa87 => 32,
            SigId::SlhDsaShake256s => 96,
        }
    }

    /// Public key a component adds beyond the base Ed25519 + ML-DSA-65 keys.
    pub fn extra_pk_len(self) -> usize {
        if self.extra_seed_len() == 0 { 0 } else { self.pk_len() }
    }
}

impl fmt::Display for SigId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// 2..=MAX_COMPONENTS distinct IDs, ascending, at least one post-quantum.
pub fn check_set(ids: &[SigId]) -> Result<(), String> {
    if ids.len() < 2 || ids.len() > MAX_COMPONENTS {
        return Err(format!("a hybrid signature needs 2 to {MAX_COMPONENTS} algorithms"));
    }
    if ids.windows(2).any(|w| w[0] >= w[1]) {
        return Err("signature algorithms must be distinct and in ascending ID order".into());
    }
    if !ids.iter().any(|k| k.is_pq()) {
        return Err("a hybrid signature needs at least one post-quantum algorithm".into());
    }
    Ok(())
}

/// Parses "ed25519,mldsa87" (any order) into a checked, sorted set.
pub fn parse_set(s: &str) -> Result<Vec<SigId>, String> {
    let mut ids = s.split(',').map(|p| SigId::parse(p.trim())).collect::<Result<Vec<_>, _>>()?;
    ids.sort();
    ids.dedup();
    check_set(&ids)?;
    Ok(ids)
}

pub fn set_name(ids: &[SigId]) -> String {
    ids.iter().map(|k| k.name()).collect::<Vec<_>>().join(" + ")
}

/// m || ids
pub fn set_bytes(ids: &[SigId]) -> Vec<u8> {
    let mut v = vec![ids.len() as u8];
    v.extend(ids.iter().map(|&k| k as u8));
    v
}

/// Reads m || ids from the front of `b`: Ok(Ok(ids)) once complete, Ok(Err(need)) if `b` holds
/// fewer than `need` bytes, Err on an invalid set.
pub fn parse_set_bytes(b: &[u8]) -> Result<Result<Vec<SigId>, usize>, String> {
    let Some(&m) = b.first() else { return Ok(Err(1)) };
    let m = m as usize;
    if !(2..=MAX_COMPONENTS).contains(&m) {
        return Err(format!("a hybrid signature needs 2 to {MAX_COMPONENTS} algorithms"));
    }
    let Some(raw) = b.get(1..1 + m) else { return Ok(Err(1 + m)) };
    let ids = raw.iter().map(|&x| SigId::from_byte(x)).collect::<Result<Vec<_>, _>>()?;
    check_set(&ids)?;
    Ok(Ok(ids))
}

/// Length of an agile block for this set.
pub fn block_len(ids: &[SigId]) -> usize {
    crate::pq::FP_LEN + 1 + ids.len() + ids.iter().map(|k| k.sig_len()).sum::<usize>()
}

/// Largest agile block (every algorithm once).
pub fn max_block_len() -> usize {
    block_len(&SigId::ALL)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_roundtrip() {
        for k in SigId::ALL {
            assert_eq!(SigId::from_byte(k as u8).unwrap(), k);
            assert_eq!(SigId::parse(k.name()).unwrap(), k);
        }
        assert!(SigId::from_byte(0).is_err() && SigId::from_byte(5).is_err());
    }

    #[test]
    fn sets_are_canonical_and_hybrid() {
        assert_eq!(parse_set("mldsa87, ed25519").unwrap(), vec![SigId::Ed25519, SigId::MlDsa87]);
        assert!(parse_set("ed25519").is_err());
        assert!(parse_set("mldsa87").is_err());
        assert!(check_set(&[SigId::MlDsa87, SigId::Ed25519]).is_err());
        assert!(parse_set("mldsa87,slhdsa256s").is_ok()); // dropping Ed25519 is allowed
        assert_eq!(parse_set_bytes(&[3, 1]).unwrap(), Err(4));
        assert!(parse_set_bytes(&[1, 1]).is_err());
        assert!(parse_set_bytes(&[2, 1, 1]).is_err());
        assert_eq!(parse_set_bytes(&[2, 1, 3, 9]).unwrap(), Ok(vec![SigId::Ed25519, SigId::MlDsa87]));
    }
}
