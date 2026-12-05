//! Known-answer tests for every primitive HC640 uses, against published vectors, plus checks that
//! HC640's own policy (not just the crate) handles the hostile cases. Sources: tests/vectors/README.md.
//! Adapted from DataLock's kat.rs (same crates), switched to ML-DSA-65 and extended with
//! HMAC-SHA256, Poly1305 and HC640 policy checks.

use std::fs;
use std::path::PathBuf;

use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use ml_kem::{Decapsulate, KeyExport, MlKem1024};
use serde::Deserialize;
use sha2::{Digest, Sha256};

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).expect("hex")
}

#[derive(Deserialize)]
struct File<G> {
    #[serde(rename = "testGroups")]
    groups: Vec<G>,
}

fn load<G: for<'de> Deserialize<'de>>(name: &str) -> Vec<G> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/wycheproof").join(name);
    let f: File<G> = serde_json::from_slice(&fs::read(p).expect("vector file")).expect("json");
    f.groups
}

// ---------------------------------------------------------------- SHA-256

#[test]
fn sha256_fips180_examples() {
    assert_eq!(Sha256::digest(b"abc")[..], h("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")[..]);
    assert_eq!(
        Sha256::digest(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")[..],
        h("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")[..]
    );
}

// ---------------------------------------------------------------- HMAC-SHA256

#[derive(Deserialize)]
struct MacGroup {
    #[serde(rename = "tagSize")]
    tag_size: usize,
    tests: Vec<MacTest>,
}
#[derive(Deserialize)]
struct MacTest {
    #[serde(rename = "tcId")]
    id: u32,
    key: String,
    msg: String,
    tag: String,
    result: String,
}

#[test]
fn hmac_sha256_wycheproof() {
    use hmac::{Hmac, Mac};
    let (mut valid, mut invalid) = (0, 0);
    for g in load::<MacGroup>("hmac_sha256_test.json") {
        for t in g.tests {
            let mut m = Hmac::<Sha256>::new_from_slice(&h(&t.key)).unwrap();
            m.update(&h(&t.msg));
            let full = m.finalize().into_bytes();
            let ok = full[..g.tag_size / 8] == h(&t.tag)[..];
            if t.result == "valid" {
                assert!(ok, "tc {}", t.id);
                valid += 1;
            } else {
                assert!(!ok, "tc {}", t.id);
                invalid += 1;
            }
        }
    }
    assert_eq!((valid, invalid), VALID_INVALID_HMAC);
}
const VALID_INVALID_HMAC: (u32, u32) = (66, 108);

// ---------------------------------------------------------------- Poly1305

#[test]
fn poly1305_rfc8439() {
    // RFC 8439 §2.5.2
    use poly1305::universal_hash::KeyInit as _;
    let key: [u8; 32] = h("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b").try_into().unwrap();
    let tag = poly1305::Poly1305::new(&key.into()).compute_unpadded(b"Cryptographic Forum Research Group");
    assert_eq!(tag[..], h("a8061dc1305136c6c22b8baf0c0127a9")[..]);
}

// ---------------------------------------------------------------- X25519

#[test]
fn x25519_rfc7748() {
    // RFC 7748 §6.1
    let a: [u8; 32] = h("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a").try_into().unwrap();
    let b: [u8; 32] = h("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb").try_into().unwrap();
    let ap = x25519_dalek::x25519(a, x25519_dalek::X25519_BASEPOINT_BYTES);
    let bp = x25519_dalek::x25519(b, x25519_dalek::X25519_BASEPOINT_BYTES);
    assert_eq!(ap[..], h("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")[..]);
    assert_eq!(bp[..], h("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")[..]);
    let k = h("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    assert_eq!(x25519_dalek::x25519(a, bp)[..], k[..]);
    assert_eq!(x25519_dalek::x25519(b, ap)[..], k[..]);
}

#[derive(Deserialize)]
struct XdhGroup {
    tests: Vec<XdhTest>,
}
#[derive(Deserialize)]
struct XdhTest {
    #[serde(rename = "tcId")]
    id: u32,
    public: String,
    private: String,
    shared: String,
    result: String,
}

#[test]
fn x25519_wycheproof_and_hc640_low_order_policy() {
    let mut n = 0;
    let mut zero_points = Vec::new();
    for g in load::<XdhGroup>("x25519_test.json") {
        for t in g.tests {
            let sk: [u8; 32] = h(&t.private).try_into().unwrap();
            let pk: [u8; 32] = h(&t.public).try_into().unwrap();
            assert_ne!(t.result, "invalid", "tc {}", t.id);
            assert_eq!(x25519_dalek::x25519(sk, pk)[..], h(&t.shared)[..], "tc {}", t.id);
            if h(&t.shared).iter().all(|&b| b == 0) {
                zero_points.push(pk);
            }
            n += 1;
        }
    }
    assert_eq!(n, 518);
    // HC640 policy: a public key whose X25519 half is a low-order point (shared secret all-zero)
    // must be refused, not silently used.
    assert!(!zero_points.is_empty());
    let real = hc640::pq::SecretKey::generate().public().to_text();
    let rest = &real.trim()["HC640-PUBLIC-3:".len() + 64..];
    for p in zero_points {
        let forged = format!("HC640-PUBLIC-3:{}{}", hex::encode(p), rest);
        assert!(hc640::pq::PublicKey::from_text(&forged).is_err(), "low-order X25519 key {} accepted", hex::encode(p));
    }
}

// ---------------------------------------------------------------- XChaCha20-Poly1305 (cascade inner layer)

#[derive(Deserialize)]
struct AeadGroup {
    #[serde(rename = "ivSize")]
    iv_size: u32,
    #[serde(rename = "keySize")]
    key_size: u32,
    #[serde(rename = "tagSize")]
    tag_size: u32,
    tests: Vec<AeadTest>,
}
#[derive(Deserialize)]
struct AeadTest {
    #[serde(rename = "tcId")]
    id: u32,
    key: String,
    iv: String,
    aad: String,
    msg: String,
    ct: String,
    tag: String,
    result: String,
}

#[test]
fn xchacha20poly1305_wycheproof() {
    let (mut valid, mut invalid, mut bad_nonce) = (0, 0, 0);
    for g in load::<AeadGroup>("xchacha20_poly1305_test.json") {
        assert_eq!((g.key_size, g.tag_size), (256, 128));
        for t in g.tests {
            let iv = h(&t.iv);
            if g.iv_size != 192 {
                assert_eq!(t.result, "invalid");
                assert!(XNonce::try_from(&iv[..]).is_err());
                bad_nonce += 1;
                continue;
            }
            let c = XChaCha20Poly1305::new_from_slice(&h(&t.key)).unwrap();
            let nonce = XNonce::try_from(&iv[..]).unwrap();
            let aad = h(&t.aad);
            let mut buf = h(&t.msg);
            let tag = c.encrypt_inout_detached(&nonce, &aad, (&mut buf[..]).into()).unwrap();
            let mut dec = h(&t.ct);
            let dec_ok = c
                .decrypt_inout_detached(&nonce, &aad, (&mut dec[..]).into(), &Tag::try_from(&h(&t.tag)[..]).unwrap())
                .is_ok();
            if t.result == "valid" {
                assert_eq!(buf, h(&t.ct), "tc {}", t.id);
                assert_eq!(tag[..], h(&t.tag)[..], "tc {}", t.id);
                assert!(dec_ok, "tc {}", t.id);
                assert_eq!(dec, h(&t.msg), "tc {}", t.id);
                valid += 1;
            } else {
                assert!(!dec_ok, "tc {}", t.id);
                invalid += 1;
            }
        }
    }
    assert_eq!((valid, invalid, bad_nonce), (246, 60, 9));
}

// ---------------------------------------------------------------- Argon2id

#[test]
fn argon2id_rfc9106() {
    // RFC 9106 §5.3: Argon2id, v=0x13, m=32 KiB, t=3, p=4, with secret and AD.
    use argon2::{Algorithm, Argon2, AssociatedData, ParamsBuilder, Version};
    let params = ParamsBuilder::new()
        .m_cost(32)
        .t_cost(3)
        .p_cost(4)
        .data(AssociatedData::new(&[0x04; 12]).unwrap())
        .output_len(32)
        .build()
        .unwrap();
    let ctx = Argon2::new_with_secret(&[0x03; 8], Algorithm::Argon2id, Version::V0x13, params).unwrap();
    let mut out = [0u8; 32];
    ctx.hash_password_into(&[0x01; 32], &[0x02; 16], &mut out).unwrap();
    assert_eq!(out[..], h("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")[..]);
}

// ---------------------------------------------------------------- ML-KEM-1024

type Dk = ml_kem::DecapsulationKey<MlKem1024>;
type Ek = ml_kem::EncapsulationKey<MlKem1024>;

#[derive(Deserialize)]
struct KemGroup<T> {
    #[serde(rename = "parameterSet")]
    param: String,
    tests: Vec<T>,
}
#[derive(Deserialize)]
struct KeygenTest {
    #[serde(rename = "tcId")]
    id: u32,
    seed: String,
    ek: String,
}

#[test]
fn mlkem1024_keygen_from_seed_wycheproof() {
    let mut n = 0;
    for g in load::<KemGroup<KeygenTest>>("mlkem_1024_keygen_seed_test.json") {
        assert_eq!(g.param, "ML-KEM-1024");
        for t in g.tests {
            let seed: [u8; 64] = h(&t.seed).try_into().unwrap();
            let dk = Dk::from_seed(seed.into());
            assert_eq!(dk.encapsulation_key().to_bytes()[..], h(&t.ek)[..], "tc {}", t.id);
            // HC640 derives its ML-KEM key the same way (FromSeed on the 64-byte d||z seed).
            use ml_kem::kem::FromSeed;
            let (_, ek2) = MlKem1024::from_seed(&seed.into());
            assert_eq!(ek2.to_bytes()[..], h(&t.ek)[..], "tc {} (HC640 path)", t.id);
            n += 1;
        }
    }
    assert_eq!(n, 100);
}

#[derive(Deserialize)]
struct EncapsTest {
    #[serde(rename = "tcId")]
    id: u32,
    m: String,
    ek: String,
    c: String,
    #[serde(rename = "K")]
    k: String,
    result: String,
}

#[test]
fn mlkem1024_encaps_wycheproof_and_hc640_key_check() {
    let (mut valid, mut invalid) = (0, 0);
    let real = hc640::pq::SecretKey::generate().public().to_text();
    let real = real.trim();
    let (head, x, tail) = (&real[..15], &real[15..15 + 64], &real[15 + 64 + 2 * 1568..]);
    for g in load::<KemGroup<EncapsTest>>("mlkem_1024_encaps_test.json") {
        assert_eq!(g.param, "ML-KEM-1024");
        for t in g.tests {
            let ek_bytes = h(&t.ek);
            let ek = ml_kem::Key::<Ek>::try_from(&ek_bytes[..]).ok().and_then(|k| Ek::new(&k).ok());
            // HC640 policy: a .pub carrying this ML-KEM key must be accepted iff the key is valid.
            let hc = (ek_bytes.len() == 1568)
                .then(|| hc640::pq::PublicKey::from_text(&format!("{head}{x}{}{tail}", t.ek)).is_ok());
            if t.result == "valid" {
                let ek = ek.unwrap_or_else(|| panic!("tc {} ek rejected", t.id));
                let m: [u8; 32] = h(&t.m).try_into().unwrap();
                let (c, k) = ek.encapsulate_deterministic(&m.into());
                assert_eq!(c[..], h(&t.c)[..], "tc {}", t.id);
                assert_eq!(k[..], h(&t.k)[..], "tc {}", t.id);
                assert_eq!(hc, Some(true), "tc {}: HC640 rejected a valid ML-KEM key", t.id);
                valid += 1;
            } else {
                assert!(ek.is_none(), "tc {} invalid ek accepted", t.id);
                assert_ne!(hc, Some(true), "tc {}: HC640 accepted an invalid ML-KEM key", t.id);
                invalid += 1;
            }
        }
    }
    assert_eq!((valid, invalid), (133, 136));
}

#[derive(Deserialize)]
struct DecapsTest {
    #[serde(rename = "tcId")]
    id: u32,
    seed: String,
    #[serde(default)]
    ek: String,
    c: String,
    #[serde(rename = "K")]
    k: String,
    result: String,
}

#[test]
fn mlkem1024_decaps_wycheproof() {
    let (mut valid, mut invalid) = (0, 0);
    for g in load::<KemGroup<DecapsTest>>("mlkem_1024_test.json") {
        assert_eq!(g.param, "ML-KEM-1024");
        for t in g.tests {
            let seed: Result<[u8; 64], _> = h(&t.seed).try_into();
            let c = h(&t.c);
            let ct = ml_kem::Ciphertext::<MlKem1024>::try_from(&c[..]);
            if t.result == "valid" {
                let dk = Dk::from_seed(seed.expect("seed").into());
                if !t.ek.is_empty() {
                    assert_eq!(dk.encapsulation_key().to_bytes()[..], h(&t.ek)[..], "tc {}", t.id);
                }
                assert_eq!(dk.decapsulate(&ct.expect("ct"))[..], h(&t.k)[..], "tc {}", t.id);
                // HC640's decapsulation path (decapsulate_slice) must agree.
                let k2 = dk.decapsulate_slice(&c).unwrap();
                assert_eq!(k2[..], h(&t.k)[..], "tc {} (HC640 path)", t.id);
                valid += 1;
            } else {
                assert!(seed.is_err() || ct.is_err(), "tc {}", t.id);
                invalid += 1;
            }
        }
    }
    assert_eq!((valid, invalid), (162, 40));
}

// ---------------------------------------------------------------- Ed25519

#[derive(Deserialize)]
struct EddsaGroup {
    #[serde(rename = "publicKey")]
    public_key: EddsaKey,
    tests: Vec<EddsaTest>,
}
#[derive(Deserialize)]
struct EddsaKey {
    pk: String,
}
#[derive(Deserialize)]
struct EddsaTest {
    #[serde(rename = "tcId")]
    id: u32,
    msg: String,
    sig: String,
    result: String,
}

#[test]
fn ed25519_verify_strict_wycheproof() {
    let (mut valid, mut invalid) = (0, 0);
    for g in load::<EddsaGroup>("ed25519_test.json") {
        let pk: [u8; 32] = h(&g.public_key.pk).try_into().unwrap();
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk);
        for t in g.tests {
            let sig = ed25519_dalek::Signature::from_slice(&h(&t.sig));
            // HC640 verifies with verify_strict, exactly as here.
            let ok = match (&vk, sig) {
                (Ok(vk), Ok(sig)) => vk.verify_strict(&h(&t.msg), &sig).is_ok(),
                _ => false,
            };
            if t.result == "valid" {
                assert!(ok, "tc {}", t.id);
                valid += 1;
            } else {
                assert!(!ok, "tc {}", t.id);
                invalid += 1;
            }
        }
    }
    assert_eq!((valid, invalid), (88, 63));
}

#[test]
fn ed25519_rfc8032_test1_sign() {
    use ed25519_dalek::Signer;
    let sk: [u8; 32] = h("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60").try_into().unwrap();
    let key = ed25519_dalek::SigningKey::from_bytes(&sk);
    assert_eq!(key.verifying_key().as_bytes()[..], h("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")[..]);
    assert_eq!(
        key.sign(b"").to_bytes()[..],
        h("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")[..]
    );
}

// ---------------------------------------------------------------- ML-DSA-65

#[derive(Deserialize)]
struct MlDsaSignGroup {
    #[serde(rename = "privateSeed")]
    seed: String,
    #[serde(rename = "publicKey", default)]
    public_key: Option<String>,
    tests: Vec<MlDsaTest>,
}
#[derive(Deserialize)]
struct MlDsaVerifyGroup {
    #[serde(rename = "publicKey")]
    public_key: String,
    tests: Vec<MlDsaTest>,
}
#[derive(Deserialize)]
struct MlDsaTest {
    #[serde(rename = "tcId")]
    id: u32,
    #[serde(default)]
    msg: Option<String>,
    #[serde(default)]
    mu: Option<String>,
    #[serde(default)]
    rnd: Option<String>,
    #[serde(default)]
    ctx: String,
    sig: String,
    result: String,
}

fn mldsa_sign_seed<P: ml_dsa::MlDsaParams>(file: &str) -> (u32, u32) {
    let (mut valid, mut invalid) = (0, 0);
    for g in load::<MlDsaSignGroup>(file) {
        let Ok(seed) = <[u8; 32]>::try_from(h(&g.seed).as_slice()) else {
            for t in &g.tests {
                assert_eq!(t.result, "invalid", "tc {}", t.id);
                invalid += 1;
            }
            continue;
        };
        // HC640 builds its ML-DSA key exactly this way (from_seed on a 32-byte seed).
        let sk = ml_dsa::SigningKey::<P>::from_seed(&seed.into());
        let vk = sk.expanded_key().verifying_key();
        if let Some(pk) = &g.public_key {
            assert_eq!(vk.encode()[..], h(pk)[..]);
        }
        for t in g.tests {
            let r = match (&t.msg, &t.mu) {
                (Some(m), _) if t.rnd.is_some() => {
                    let rnd: [u8; 32] = h(t.rnd.as_ref().unwrap()).try_into().unwrap();
                    let ctx = h(&t.ctx);
                    let prefix = [0u8, ctx.len() as u8];
                    Ok(sk.expanded_key().sign_internal(&[&prefix, &ctx, &h(m)], &rnd.into()))
                }
                (Some(m), _) => sk.expanded_key().sign_deterministic(&h(m), &h(&t.ctx)),
                (None, Some(mu)) => {
                    let mu: [u8; 64] = h(mu).try_into().unwrap();
                    Ok(sk.expanded_key().sign_mu_deterministic(&mu.into()))
                }
                _ => panic!("tc {}: no msg or mu", t.id),
            };
            if t.result == "valid" {
                let sig = r.unwrap_or_else(|_| panic!("tc {}", t.id));
                assert_eq!(sig.encode()[..], h(&t.sig)[..], "tc {}", t.id);
                let ok = match (&t.msg, &t.mu) {
                    (Some(m), _) => vk.verify_with_context(&h(m), &h(&t.ctx), &sig),
                    (None, Some(mu)) => vk.verify_mu(&<[u8; 64]>::try_from(h(mu).as_slice()).unwrap().into(), &sig),
                    _ => false,
                };
                assert!(ok, "tc {}", t.id);
                valid += 1;
            } else {
                assert!(r.is_err(), "tc {}", t.id);
                invalid += 1;
            }
        }
    }
    (valid, invalid)
}

fn mldsa_verify<P: ml_dsa::MlDsaParams>(file: &str) -> (u32, u32) {
    let (mut valid, mut invalid) = (0, 0);
    for g in load::<MlDsaVerifyGroup>(file) {
        let pk = h(&g.public_key);
        let vk = ml_dsa::EncodedVerifyingKey::<P>::try_from(pk.as_slice())
            .ok()
            .map(|e| ml_dsa::VerifyingKey::<P>::decode(&e));
        for t in g.tests {
            let sig = h(&t.sig);
            let ok = vk.as_ref().is_some_and(|vk| {
                ml_dsa::EncodedSignature::<P>::try_from(sig.as_slice())
                    .ok()
                    .and_then(|e| ml_dsa::Signature::<P>::decode(&e))
                    .is_some_and(|s| match (&t.msg, &t.mu) {
                        (Some(m), _) => vk.verify_with_context(&h(m), &h(&t.ctx), &s),
                        (None, Some(mu)) => <[u8; 64]>::try_from(h(mu).as_slice()).is_ok_and(|mu| vk.verify_mu(&mu.into(), &s)),
                        _ => false,
                    })
            });
            if t.result == "valid" {
                assert!(ok, "tc {}", t.id);
                valid += 1;
            } else {
                assert!(!ok, "tc {}", t.id);
                invalid += 1;
            }
        }
    }
    (valid, invalid)
}

#[test]
fn mldsa65_deterministic_sign_from_seed_wycheproof() {
    assert_eq!(mldsa_sign_seed::<ml_dsa::MlDsa65>("mldsa_65_sign_seed_test.json"), (101, 4));
}

#[test]
fn mldsa65_verify_wycheproof() {
    assert_eq!(mldsa_verify::<ml_dsa::MlDsa65>("mldsa_65_verify_test.json"), (79, 131));
}

/// ML-DSA-87 (agile signature ID 3): HC640 derives it with the same `from_seed`.
#[test]
fn mldsa87_deterministic_sign_from_seed_wycheproof() {
    let n = mldsa_sign_seed::<ml_dsa::MlDsa87>("mldsa_87_sign_seed_test.json");
    assert!(n.0 > 80 && n.1 > 0, "{n:?}");
    assert_eq!(n, VALID_INVALID_MLDSA87_SIGN);
}
const VALID_INVALID_MLDSA87_SIGN: (u32, u32) = (92, 4);

#[test]
fn mldsa87_verify_wycheproof() {
    let n = mldsa_verify::<ml_dsa::MlDsa87>("mldsa_87_verify_test.json");
    assert!(n.0 > 50 && n.1 > 50, "{n:?}");
    assert_eq!(n, VALID_INVALID_MLDSA87_VERIFY);
}
const VALID_INVALID_MLDSA87_VERIFY: (u32, u32) = (71, 170);

// ---------------------------------------------------------------- SLH-DSA-SHAKE-256s

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SlhVectors {
    key_gen: Vec<SlhKeyGen>,
    sig_gen: Vec<SlhSigGen>,
    sig_ver: Vec<SlhSigVer>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SlhKeyGen {
    tc_id: u32,
    sk_seed: String,
    sk_prf: String,
    pk_seed: String,
    pk: String,
    sk: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SlhSigGen {
    tc_id: u32,
    deterministic: bool,
    sk: String,
    pk: String,
    message: String,
    context: String,
    additional_randomness: Option<String>,
    sig_sha256: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SlhSigVer {
    tc_id: u32,
    pk: String,
    message: String,
    context: String,
    signature: String,
    test_passed: bool,
}

fn slh_vectors() -> SlhVectors {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/acvp/slhdsa_shake256s.json");
    serde_json::from_slice(&fs::read(p).unwrap()).unwrap()
}

type Slh = slh_dsa::Shake256s;

/// FIPS 205 keygen from the three seeds: exactly how HC640 builds an SLH-DSA key (agile
/// signature ID 4) from its 96-byte stored seed SK.seed || SK.prf || PK.seed.
#[test]
fn slhdsa_shake256s_keygen_acvp() {
    let v = slh_vectors();
    for t in &v.key_gen {
        let sk = slh_dsa::SigningKey::<Slh>::slh_keygen_internal(&h(&t.sk_seed), &h(&t.sk_prf), &h(&t.pk_seed));
        assert_eq!(sk.to_bytes()[..], h(&t.sk)[..], "tc {}", t.tc_id);
        let vk: &slh_dsa::VerifyingKey<Slh> = sk.as_ref();
        assert_eq!(vk.to_bytes()[..], h(&t.pk)[..], "tc {}", t.tc_id);
    }
    assert_eq!(v.key_gen.len(), 10);
}

/// External pure signing with a context, deterministic (HC640's mode) and hedged.
#[test]
fn slhdsa_shake256s_sign_acvp() {
    let v = slh_vectors();
    let mut det = 0;
    for t in &v.sig_gen {
        let sk = slh_dsa::SigningKey::<Slh>::try_from(h(&t.sk).as_slice()).unwrap();
        let rnd = t.additional_randomness.as_ref().map(|r| h(r));
        assert_eq!(t.deterministic, rnd.is_none());
        let sig = sk.try_sign_with_context(&h(&t.message), &h(&t.context), rnd.as_deref()).unwrap();
        assert_eq!(hex::encode(Sha256::digest(sig.to_bytes())), t.sig_sha256, "tc {}", t.tc_id);
        let vk = slh_dsa::VerifyingKey::<Slh>::try_from(h(&t.pk).as_slice()).unwrap();
        vk.try_verify_with_context(&h(&t.message), &h(&t.context), &sig).unwrap();
        det += t.deterministic as u32;
    }
    assert_eq!((det, v.sig_gen.len()), (7, 14));
}

#[test]
fn slhdsa_shake256s_verify_acvp() {
    let v = slh_vectors();
    let (mut valid, mut invalid) = (0, 0);
    for t in &v.sig_ver {
        let vk = slh_dsa::VerifyingKey::<Slh>::try_from(h(&t.pk).as_slice()).unwrap();
        let ok = slh_dsa::Signature::<Slh>::try_from(h(&t.signature).as_slice())
            .is_ok_and(|s| vk.try_verify_with_context(&h(&t.message), &h(&t.context), &s).is_ok());
        assert_eq!(ok, t.test_passed, "tc {}", t.tc_id);
        if ok { valid += 1 } else { invalid += 1 }
    }
    assert_eq!((valid, invalid), (1, 6));
}

// ---------------------------------------------------------------- FrodoKEM-1344-SHAKE

/// NIST's AES-256 CTR_DRBG (no derivation function), as used by the official KAT generator, so
/// the published seeds reproduce the exact keys and ciphertexts.
struct NistDrbg {
    key: [u8; 32],
    v: [u8; 16],
}

impl NistDrbg {
    fn new(seed: &[u8]) -> Self {
        let mut d = NistDrbg { key: [0; 32], v: [0; 16] };
        d.update(Some(seed.try_into().unwrap()));
        d
    }

    fn block(&mut self) -> [u8; 16] {
        use aes::cipher::{BlockEncrypt, KeyInit};
        for b in self.v.iter_mut().rev() {
            *b = b.wrapping_add(1);
            if *b != 0 {
                break;
            }
        }
        let mut blk = aes::cipher::generic_array::GenericArray::from(self.v);
        aes::Aes256::new(&self.key.into()).encrypt_block(&mut blk);
        blk.into()
    }

    fn update(&mut self, provided: Option<&[u8; 48]>) {
        let mut t = [0u8; 48];
        for c in t.chunks_mut(16) {
            c.copy_from_slice(&self.block());
        }
        if let Some(p) = provided {
            t.iter_mut().zip(p).for_each(|(a, b)| *a ^= b);
        }
        self.key.copy_from_slice(&t[..32]);
        self.v.copy_from_slice(&t[32..]);
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(n + 16);
        while out.len() < n {
            out.extend_from_slice(&self.block());
        }
        out.truncate(n);
        self.update(None);
        out
    }
}

/// HC640's archive KEM against the FrodoKEM authors' official known-answer vectors.
#[test]
fn frodokem1344shake_official_kat() {
    use frodo_kem_rs::{Algorithm, Ciphertext};
    let alg = Algorithm::FrodoKem1344Shake;
    let p = alg.params();
    let text = fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/frodokem1344shake_kat.txt")).unwrap();
    let mut n = 0;
    for entry in text.split("\n\n").filter(|e| e.contains("seed = ")) {
        let field = |k: &str| entry.lines().find_map(|l| l.strip_prefix(&format!("{k} = "))).unwrap().to_lowercase();
        let mut drbg = NistDrbg::new(&h(&field("seed")));
        let (ek, dk) = alg.generate_keypair_from_seed(drbg.bytes(p.key_seed_length)).unwrap();
        assert_eq!(hex::encode(Sha256::digest(ek.value())), field("pk_sha256"), "pk, {entry}");
        assert_eq!(hex::encode(Sha256::digest(dk.value())), field("sk_sha256"), "sk, {entry}");
        let r = drbg.bytes(p.message_length + p.salt_length);
        let (ct, ss) = alg.encapsulate(&ek, &r[..p.message_length], &r[p.message_length..]).unwrap();
        assert_eq!(hex::encode(Sha256::digest(ct.value())), field("ct_sha256"), "ct, {entry}");
        assert_eq!(hex::encode(ss.value()), field("ss"), "ss, {entry}");
        let back = alg.decapsulate_shared_secret(&dk, &Ciphertext::from_bytes(alg, ct.value()).unwrap()).unwrap();
        assert_eq!(back.value(), ss.value());
        n += 1;
    }
    assert_eq!(n, 4);
}
