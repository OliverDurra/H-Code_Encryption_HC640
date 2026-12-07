//! Cipher suites for HC640 messages.
//!
//! Suite 1 (`hc640`):       XHC640-Poly1305 only (HC640 v3 block cipher).
//! Suite 2 (`cascade`):     XChaCha20-Poly1305 (inner, vetted) then XHC640-Poly1305 (outer).
//! Suite 3 (`hc640v4`):     HC640v4-Poly1305 only (HC640 v4 ARX stream cipher).
//! Suite 4 (`cascade-v4`, default): XChaCha20-Poly1305 (inner) then HC640v4-Poly1305 (outer).
//! Suite 5 (`xchacha`):     XChaCha20-Poly1305 only: standard algorithms, no home-grown cipher.
//!
//! Suites 1 and 3 rest on a home-grown cipher alone; the CLI warns when encrypting with them and when decrypting them.
//!
//! Cascades use independent keys:
//!
//! ```text
//!   k_x = HMAC-SHA256(master, "HC640 v7 xchacha20-poly1305")
//!   k_h = HMAC-SHA256(master, "HC640 v7 xhc640-poly1305")
//!   inner = XChaCha20-Poly1305(k_x, nonce, aad, payload)          -> ct || tag_x
//!   outer = XHC640-Poly1305 (k_h, nonce, aad, ct || tag_x)        -> ct' || tag_h
//!   (cascade-v4: outer = HC640v4-Poly1305 under k_4 = HMAC-SHA256(master, "HC640 v7 hc640v4-poly1305"))
//!   (xchacha:    XChaCha20-Poly1305 alone under k_s = HMAC-SHA256(master, "HC640 v7 xchacha20-poly1305 standalone"))
//! ```
//!
//! Confidentiality holds if EITHER cipher is secure (independent keys). Integrity: both tags must
//! verify, so a forger must break both. Same nonce for both layers is safe because the keys are
//! independent. Cost: +16 bytes, and roughly the speed of the slower layer (HC640).

use crate::aead::{XHc640Poly1305, NONCE_LEN, TAG_LEN};
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::XChaCha20Poly1305;
use hmac::{Hmac, Mac};
use sha2::Sha256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Suite {
    Hc640 = 1,
    Cascade = 2,
    V4 = 3,
    CascadeV4 = 4,
    XChaCha = 5,
}

/// The default suite for messages and streams.
pub const DEFAULT: Suite = Suite::CascadeV4;

/// Every suite, in ID order.
pub const ALL: [Suite; 5] = [Suite::Hc640, Suite::Cascade, Suite::V4, Suite::CascadeV4, Suite::XChaCha];

impl Suite {
    pub fn from_byte(b: u8) -> Result<Self, String> {
        match b {
            1 => Ok(Suite::Hc640),
            2 => Ok(Suite::Cascade),
            3 => Ok(Suite::V4),
            4 => Ok(Suite::CascadeV4),
            5 => Ok(Suite::XChaCha),
            x => Err(format!("unknown cipher suite {x}")),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Suite::Hc640 => "XHC640-Poly1305",
            Suite::Cascade => "cascade: XChaCha20-Poly1305 + XHC640-Poly1305",
            Suite::V4 => "HC640v4-Poly1305",
            Suite::CascadeV4 => "cascade-v4: XChaCha20-Poly1305 + HC640v4-Poly1305",
            Suite::XChaCha => "xchacha: XChaCha20-Poly1305 only (standard algorithms)",
        }
    }

    /// True if confidentiality and integrity rest on a home-grown cipher with no standard layer.
    pub fn home_grown_only(self) -> bool {
        matches!(self, Suite::Hc640 | Suite::V4)
    }

    fn cascaded(self) -> bool {
        matches!(self, Suite::Cascade | Suite::CascadeV4)
    }

    fn uses_v4(self) -> bool {
        matches!(self, Suite::V4 | Suite::CascadeV4)
    }

    /// Bytes added to the payload.
    pub fn overhead(self) -> usize {
        match self {
            Suite::Hc640 | Suite::V4 | Suite::XChaCha => TAG_LEN,
            Suite::Cascade | Suite::CascadeV4 => 2 * TAG_LEN,
        }
    }
}

fn derive(master: &[u8; 32], label: &[u8]) -> [u8; 32] {
    let mut m = Hmac::<Sha256>::new_from_slice(master).expect("any key length");
    m.update(label);
    m.finalize().into_bytes().into()
}

fn hc_key(master: &[u8; 32]) -> [u8; 32] {
    derive(master, b"HC640 v7 xhc640-poly1305")
}

fn v4_key(master: &[u8; 32]) -> [u8; 32] {
    derive(master, b"HC640 v7 hc640v4-poly1305")
}

fn x_key(master: &[u8; 32]) -> [u8; 32] {
    derive(master, b"HC640 v7 xchacha20-poly1305")
}

fn standalone_key(master: &[u8; 32]) -> [u8; 32] {
    derive(master, b"HC640 v7 xchacha20-poly1305 standalone")
}

/// Encrypts `payload` in place-ish; returns ciphertext with tag(s) appended.
pub fn seal(suite: Suite, master: &[u8; 32], nonce: &[u8; NONCE_LEN], aad: &[u8], mut buf: Vec<u8>) -> Result<Vec<u8>, String> {
    if suite == Suite::XChaCha {
        let tag = XChaCha20Poly1305::new(&standalone_key(master).into())
            .encrypt_inout_detached(&(*nonce).into(), aad, (&mut buf[..]).into())
            .map_err(|_| "XChaCha20-Poly1305 encryption failed")?;
        buf.extend_from_slice(&tag);
        return Ok(buf);
    }
    if suite.cascaded() {
        let x = XChaCha20Poly1305::new(&x_key(master).into());
        let tag = x
            .encrypt_inout_detached(&(*nonce).into(), aad, (&mut buf[..]).into())
            .map_err(|_| "XChaCha20-Poly1305 encryption failed")?;
        buf.extend_from_slice(&tag);
    }
    let tag = if suite.uses_v4() {
        crate::v4::seal(&v4_key(master), nonce, aad, &mut buf)
    } else {
        XHc640Poly1305::new(&hc_key(master)).seal(nonce, aad, &mut buf)?
    };
    buf.extend_from_slice(&tag);
    Ok(buf)
}

/// Verifies and decrypts. Each layer's tag is checked before that layer decrypts.
pub fn open(suite: Suite, master: &[u8; 32], nonce: &[u8; NONCE_LEN], aad: &[u8], mut buf: Vec<u8>) -> Result<Vec<u8>, String> {
    const FAIL: &str = "authentication failed";
    if buf.len() < suite.overhead() {
        return Err(FAIL.into());
    }
    let tag_h: [u8; TAG_LEN] = buf.split_off(buf.len() - TAG_LEN).try_into().unwrap();
    if suite == Suite::XChaCha {
        XChaCha20Poly1305::new(&standalone_key(master).into())
            .decrypt_inout_detached(&(*nonce).into(), aad, (&mut buf[..]).into(), &tag_h.into())
            .map_err(|_| FAIL)?;
        return Ok(buf);
    }
    if suite.uses_v4() {
        crate::v4::open(&v4_key(master), nonce, aad, &mut buf, &tag_h).map_err(|_| FAIL)?;
    } else {
        XHc640Poly1305::new(&hc_key(master)).open(nonce, aad, &mut buf, &tag_h).map_err(|_| FAIL)?;
    }
    if suite.cascaded() {
        let tag_x: [u8; TAG_LEN] = buf.split_off(buf.len() - TAG_LEN).try_into().unwrap();
        XChaCha20Poly1305::new(&x_key(master).into())
            .decrypt_inout_detached(&(*nonce).into(), aad, (&mut buf[..]).into(), &tag_x.into())
            .map_err(|_| FAIL)?;
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    const M: [u8; 32] = [0x11; 32];
    const N: [u8; 24] = [0x22; 24];

    #[test]
    fn roundtrip_all_suites() {
        for suite in ALL {
            for len in [0usize, 1, 100, 5000] {
                let pt: Vec<u8> = (0..len).map(|i| (i * 13) as u8).collect();
                let ct = seal(suite, &M, &N, b"hdr", pt.clone()).unwrap();
                assert_eq!(ct.len(), len + suite.overhead());
                assert_eq!(open(suite, &M, &N, b"hdr", ct.clone()).unwrap(), pt);
                assert!(open(suite, &M, &N, b"hdX", ct.clone()).is_err());
                for i in 0..ct.len().min(64) {
                    let mut bad = ct.clone();
                    bad[i] ^= 1;
                    assert!(open(suite, &M, &N, b"hdr", bad).is_err());
                }
            }
        }
    }

    /// The standard-only suite is exactly XChaCha20-Poly1305 under its own derived key: no HC640
    /// cipher touches the data, and its key differs from the cascades' inner-layer key.
    #[test]
    fn xchacha_suite_is_plain_xchacha20poly1305() {
        let pt = b"In the beginning was the Word".to_vec();
        let ct = seal(Suite::XChaCha, &M, &N, b"hdr", pt.clone()).unwrap();
        let mut want = pt.clone();
        let tag = XChaCha20Poly1305::new(&standalone_key(&M).into())
            .encrypt_inout_detached(&N.into(), b"hdr", (&mut want[..]).into())
            .unwrap();
        want.extend_from_slice(&tag);
        assert_eq!(ct, want);
        assert_ne!(standalone_key(&M), x_key(&M));
        assert!(!Suite::XChaCha.home_grown_only() && Suite::Hc640.home_grown_only() && Suite::V4.home_grown_only());
        assert!(!Suite::Cascade.home_grown_only() && !Suite::CascadeV4.home_grown_only());
    }

    /// Simulate a total break of HC640: the attacker can strip and re-apply the OUTER layer at will
    /// (we hand them k_h). They still can't forge: the inner XChaCha20-Poly1305 tag catches it.
    #[test]
    fn inner_layer_holds_if_hc640_is_broken() {
        let ct = seal(Suite::Cascade, &M, &N, b"hdr", b"pay the carpenter 30 silver".to_vec()).unwrap();
        let outer = XHc640Poly1305::new(&hc_key(&M));
        let mut inner = ct[..ct.len() - TAG_LEN].to_vec();
        let tag_h: [u8; 16] = ct[ct.len() - TAG_LEN..].try_into().unwrap();
        outer.open(&N, b"hdr", &mut inner, &tag_h).unwrap();
        inner[0] ^= 0x01; // flip a bit of the XChaCha ciphertext
        let tag_h2 = outer.seal(&N, b"hdr", &mut inner).unwrap();
        inner.extend_from_slice(&tag_h2);
        assert!(open(Suite::Cascade, &M, &N, b"hdr", inner).is_err());
    }

    /// Simulate a total break of XChaCha20: attacker forges a valid inner layer (we hand them k_x).
    /// The outer XHC640-Poly1305 tag still catches it.
    #[test]
    fn outer_layer_holds_if_xchacha_is_broken() {
        let ct = seal(Suite::Cascade, &M, &N, b"hdr", b"original".to_vec()).unwrap();
        let mut forged = b"forged!!".to_vec();
        let tag_x = XChaCha20Poly1305::new(&x_key(&M).into())
            .encrypt_inout_detached(&N.into(), b"hdr", (&mut forged[..]).into())
            .unwrap();
        forged.extend_from_slice(&tag_x);
        forged.extend_from_slice(&ct[ct.len() - TAG_LEN..]); // keep the old outer tag; no k_h
        assert!(open(Suite::Cascade, &M, &N, b"hdr", forged).is_err());
    }

    /// cascade-v4: a total break of HC640 v4 (attacker holds k_4) still can't forge past XChaCha20.
    #[test]
    fn cascade_v4_inner_layer_holds_if_v4_is_broken() {
        let ct = seal(Suite::CascadeV4, &M, &N, b"hdr", b"pay the carpenter 30 silver".to_vec()).unwrap();
        let mut inner = ct[..ct.len() - TAG_LEN].to_vec();
        let tag: [u8; 16] = ct[ct.len() - TAG_LEN..].try_into().unwrap();
        crate::v4::open(&v4_key(&M), &N, b"hdr", &mut inner, &tag).unwrap();
        inner[0] ^= 1;
        let t2 = crate::v4::seal(&v4_key(&M), &N, b"hdr", &mut inner);
        inner.extend_from_slice(&t2);
        assert!(open(Suite::CascadeV4, &M, &N, b"hdr", inner).is_err());
    }

    /// cascade-v4: a total break of XChaCha20 (attacker holds k_x) still can't forge past HC640 v4.
    #[test]
    fn cascade_v4_outer_layer_holds_if_xchacha_is_broken() {
        let ct = seal(Suite::CascadeV4, &M, &N, b"hdr", b"original".to_vec()).unwrap();
        let mut forged = b"forged!!".to_vec();
        let tag_x = XChaCha20Poly1305::new(&x_key(&M).into()).encrypt_inout_detached(&N.into(), b"hdr", (&mut forged[..]).into()).unwrap();
        forged.extend_from_slice(&tag_x);
        forged.extend_from_slice(&ct[ct.len() - TAG_LEN..]);
        assert!(open(Suite::CascadeV4, &M, &N, b"hdr", forged).is_err());
    }

    #[test]
    fn layer_keys_are_independent() {
        assert_ne!(v4_key(&M), x_key(&M));
        assert_ne!(v4_key(&M), hc_key(&M));
        assert_ne!(hc_key(&M), x_key(&M));
    }
}
