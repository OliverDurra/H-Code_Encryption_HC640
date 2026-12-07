//! Swappable KEM components for agile hybrid keys.
//!
//! An agile key names the set of KEMs a sender must use to reach it, by ID. A message carries the
//! same IDs, every component's ciphertext, and a master key that hashes every shared secret and
//! every ciphertext together (see `pq::encapsulate_agile`). It stays secret while ANY one component
//! holds, so retiring broken math is: make a new key without it. Old messages keep their IDs and
//! still open.
//!
//! Adding an algorithm: give it the next ID, its sizes and its encapsulate/decapsulate here, a
//! known-answer test against official vectors in tests/kat.rs, and nothing else changes.
//!
//! ID 4 is reserved for exactly one algorithm: HQC-256 (category 5) with the parameters and encodings
//! of the FINAL FIPS 207. No earlier HQC (round-4 v5.0/v5.1, or a FIPS 207 draft) may use ID 4; it
//! would need a new ID. NIST has not published FIPS 207 even as a draft, and the reference
//! implementation changed incompatibly in October 2026 (v5.0 -> v5.1), so no HQC is written into files
//! until the standard is final and an implementation passes its vectors (docs/FORMAT.md §3.2.1).
//! IDs are never reused or reassigned.

use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum KemId {
    /// Classical X25519 (RFC 7748). Ciphertext = ephemeral public key.
    X25519 = 1,
    /// ML-KEM-1024 (FIPS 203, Module-LWE, category 5).
    MlKem1024 = 2,
    /// FrodoKEM-1344-SHAKE (plain LWE, category 5, ISO version with salt).
    Frodo1344 = 3,
}

/// Reserved, not implemented: HQC-256 (code-based, FIPS 207 when final).
pub const RESERVED_HQC256: u8 = 4;

/// Most components one key may combine.
pub const MAX_COMPONENTS: usize = 8;

impl KemId {
    pub const ALL: [KemId; 3] = [KemId::X25519, KemId::MlKem1024, KemId::Frodo1344];

    pub fn from_byte(b: u8) -> Result<Self, String> {
        match b {
            1 => Ok(KemId::X25519),
            2 => Ok(KemId::MlKem1024),
            3 => Ok(KemId::Frodo1344),
            RESERVED_HQC256 => Err("algorithm 4 (HQC-256) is reserved until FIPS 207 is final; this HC640 can't use it".into()),
            _ => Err(format!("unknown key-exchange algorithm {b}; made by a newer HC640?")),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            KemId::X25519 => "x25519",
            KemId::MlKem1024 => "mlkem1024",
            KemId::Frodo1344 => "frodo1344",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        KemId::ALL
            .into_iter()
            .find(|k| k.name() == s)
            .ok_or_else(|| if s == "hqc256" { KemId::from_byte(RESERVED_HQC256).unwrap_err() } else { format!("unknown algorithm {s} (x25519, mlkem1024, frodo1344)") })
    }

    /// Post-quantum (not broken by Shor's algorithm).
    pub fn is_pq(self) -> bool {
        self != KemId::X25519
    }

    pub fn pk_len(self) -> usize {
        match self {
            KemId::X25519 => crate::pq::X_LEN,
            KemId::MlKem1024 => crate::pq::EK_LEN,
            KemId::Frodo1344 => crate::pq::FRODO_PK_LEN,
        }
    }

    pub fn ct_len(self) -> usize {
        match self {
            KemId::X25519 => crate::pq::X_LEN,
            KemId::MlKem1024 => crate::pq::CT_LEN,
            KemId::Frodo1344 => crate::pq::FRODO_CT_LEN,
        }
    }

    /// Secret seed this component adds to a key. X25519 and ML-KEM reuse the identity's own
    /// X25519 scalar and ML-KEM seed, which every HC640 identity already has.
    pub fn extra_seed_len(self) -> usize {
        match self {
            KemId::X25519 | KemId::MlKem1024 => 0,
            KemId::Frodo1344 => crate::pq::FRODO_SEED_LEN,
        }
    }
}

impl fmt::Display for KemId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Checks a component set: 2..=MAX_COMPONENTS distinct IDs in ascending order (one canonical
/// encoding per set), at least one of them post-quantum.
pub fn check_set(ids: &[KemId]) -> Result<(), String> {
    if ids.len() < 2 || ids.len() > MAX_COMPONENTS {
        return Err(format!("a hybrid key needs 2 to {MAX_COMPONENTS} algorithms"));
    }
    if ids.windows(2).any(|w| w[0] >= w[1]) {
        return Err("algorithms must be distinct and in ascending ID order".into());
    }
    if !ids.iter().any(|k| k.is_pq()) {
        return Err("a hybrid key needs at least one post-quantum algorithm".into());
    }
    Ok(())
}

/// Parses "x25519,mlkem1024,frodo1344" (any order) into a checked, sorted set.
pub fn parse_set(s: &str) -> Result<Vec<KemId>, String> {
    let mut ids = s.split(',').map(|p| KemId::parse(p.trim())).collect::<Result<Vec<_>, _>>()?;
    ids.sort();
    ids.dedup();
    check_set(&ids)?;
    Ok(ids)
}

pub fn set_name(ids: &[KemId]) -> String {
    ids.iter().map(|k| k.name()).collect::<Vec<_>>().join(" + ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_roundtrip_and_reserved() {
        for k in KemId::ALL {
            assert_eq!(KemId::from_byte(k as u8).unwrap(), k);
            assert_eq!(KemId::parse(k.name()).unwrap(), k);
        }
        assert!(KemId::from_byte(4).unwrap_err().contains("FIPS 207"));
        assert!(KemId::parse("hqc256").unwrap_err().contains("FIPS 207"));
        assert!(KemId::from_byte(0).is_err() && KemId::from_byte(200).is_err());
    }

    #[test]
    fn sets_are_canonical_and_hybrid() {
        assert_eq!(parse_set("frodo1344, x25519").unwrap(), vec![KemId::X25519, KemId::Frodo1344]);
        assert!(parse_set("x25519").is_err()); // one algorithm is not a hybrid
        assert!(parse_set("mlkem1024").is_err());
        assert!(check_set(&[KemId::MlKem1024, KemId::X25519]).is_err()); // not ascending
        assert!(check_set(&[KemId::X25519, KemId::X25519]).is_err());
        // Swapping out ML-KEM entirely is allowed: that's the point.
        assert!(parse_set("x25519,frodo1344").is_ok());
        assert!(parse_set("mlkem1024,frodo1344").is_ok());
    }
}
