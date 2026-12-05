//! H-Code Encryption — HC640.
//!
//! EXPERIMENTAL. Home-grown cipher; not reviewed. Do not protect real data with it.

pub mod aead;
pub mod batch;
pub mod cipher;
pub mod epoch;
pub mod format;
pub mod glyph;
pub mod kem;
pub mod pairing;
pub mod pq;
pub mod sig;
pub mod stream;
pub mod suite;
pub mod trust;
pub mod v4;
pub mod words;
