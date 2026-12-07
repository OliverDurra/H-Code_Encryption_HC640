//! Writes valid seed inputs for each fuzz target into fuzz/corpus/<target>/.
//! Run: cargo run --release --example gen_fuzz_corpus
use hc640::format::{self, KdfParams, Secret, Style};
use hc640::{glyph, pairing, pq, suite};
use std::fs;

fn put(target: &str, name: &str, data: &[u8]) {
    let dir = format!("fuzz/corpus/{target}");
    fs::create_dir_all(&dir).unwrap();
    fs::write(format!("{dir}/{name}"), data).unwrap();
}

fn main() {
    let fast = KdfParams { m_cost_kib: 19 * 1024, t_cost: 2, lanes: 1 };
    let key = [0x42u8; 32];
    let alice = pq::SecretKey::generate();
    let bob = pq::SecretKey::generate();
    // An agile key (X25519 + ML-KEM in the agile format): small enough for the fuzz length limits.
    let carol = pq::SecretKey::generate_agile(&[hc640::kem::KemId::X25519, hc640::kem::KemId::MlKem1024]).unwrap();
    // An agile signer (K2: Ed25519 + ML-DSA-87), so the self-describing signature paths get seeds.
    let dave = pq::SecretKey::generate_agile_signed(
        &[hc640::kem::KemId::X25519, hc640::kem::KemId::MlKem1024],
        &[hc640::sig::SigId::Ed25519, hc640::sig::SigId::MlDsa87],
    )
    .unwrap();
    let n = [1u8; 24];
    let s = [2u8; 16];
    let msgs = vec![
        ("key", format::seal(Secret::Key(&key), &n, &s, fast, b"hello").unwrap()),
        ("key_empty", format::seal(Secret::Key(&key), &n, &s, fast, b"").unwrap()),
        ("hc640_suite", format::seal_with(suite::Suite::Hc640, Secret::Key(&key), &n, &s, fast, b"single", None).unwrap()),
        ("password", format::seal(Secret::Password(b"pw"), &n, &s, fast, b"pw msg").unwrap()),
        ("pq", format::seal(Secret::Recipient(&bob.public()), &n, &s, fast, b"pq").unwrap()),
        ("multi3", format::seal(Secret::Recipients(&[alice.public(), bob.public(), pq::SecretKey::generate().public()]), &n, &s, fast, b"m").unwrap()),
        ("agile", format::seal(Secret::Recipient(&carol.public()), &n, &s, fast, b"agile").unwrap()),
        ("pq_signed", format::seal_signed(Secret::Recipient(&bob.public()), &n, &s, fast, b"signed", Some(&alice)).unwrap()),
        ("key_signed_agile", format::seal_signed(Secret::Key(&key), &n, &s, fast, b"agile sig", Some(&dave)).unwrap()),
    ];
    for (name, syms) in &msgs {
        put("message_text", &format!("{name}_glyph"), format::render(syms, Style::Text).as_bytes());
        put("message_text", &format!("{name}_ascii"), format::render(syms, Style::Ascii).as_bytes());
        let bytes = glyph::symbols_to_bytes(syms).unwrap();
        put("message_bytes", name, &bytes);
        put("glyph_symbols", name, &bytes[..bytes.len().min(64)]);
    }
    put("public_key", "alice", alice.public().to_text().as_bytes());
    put("public_key", "bob", bob.public().to_text().as_bytes());
    put("public_key", "carol_agile", carol.public().to_text().as_bytes());
    put("secret_key", "plain", alice.to_text().as_bytes());
    put("secret_key", "agile", carol.to_text().as_bytes());
    put("public_key", "dave_agile_sigs", dave.public().to_text().as_bytes());
    put("secret_key", "agile_sigs", dave.to_text().as_bytes());
    put("secret_key", "protected", alice.to_protected_text(b"passphrase", fast).unwrap().as_bytes());
    let fa = alice.public().fingerprint().unwrap();
    let fb = bob.public().fingerprint().unwrap();
    let inv = pairing::Invite::new(fa, fb, 3600);
    put("pairing", "invite", &inv.to_bytes());
    let rec = pairing::Record { pair_id: inv.pair_id, secret: inv.secret, created: inv.created, expires: inv.expires, me: fa, peer: fb };
    put("pairing", "record", pairing::save("x", &rec, &[7u8; 32], b"pw", fast).unwrap().as_bytes());
    for (i, w) in ["able about above acid", "ABLE, ABOU, ABOV, ACID", "jazz · idea · steel · boost", "zebra", "abcd\u{20ac}"].iter().enumerate() {
        put("words", &format!("w{i}"), w.as_bytes());
    }
    let mut a = vec![0u8; 32 + 24 + 16 + 1];
    a.extend_from_slice(b"aadbody body body");
    put("aead", "seed", &a);
    let mut sb = vec![0u8; 32 + 24 + 2];
    sb.extend_from_slice(b"some plaintext");
    put("suite", "seed", &sb);
    for (name, len, chunk) in [("empty", 0usize, 10u8), ("small", 100, 10), ("multi", 3000, 10)] {
        let mut out = Vec::new();
        hc640::stream::encrypt(Secret::Key(&key), &s, fast, suite::Suite::Cascade, hc640::format::Plane::None, chunk, None, &vec![7u8; len][..], &mut out).unwrap();
        put("stream", name, &out);
    }
    {
        let mut out = Vec::new();
        hc640::stream::encrypt(Secret::Key(&key), &s, fast, suite::Suite::Cascade, hc640::format::Plane::None, 10, Some(&dave), &[7u8; 1500][..], &mut out).unwrap();
        put("stream", "signed_agile", &out);
    }
    let (bundle, _, _, _) = hc640::epoch::create(&alice, 999_000, 86400).unwrap();
    put("epoch", "bundle", bundle.as_bytes());
    put("epoch", "bundle_agile", hc640::epoch::create(&dave, 999_000, 86400).unwrap().0.as_bytes());
    put("epoch", "revoke_epoch", hc640::epoch::revoke(&alice, hc640::epoch::Revoke::Epoch([5; 16]), 999_000).unwrap().as_bytes());
    put("epoch", "revoke_identity_agile", hc640::epoch::revoke(&dave, hc640::epoch::Revoke::Identity, 999_000).unwrap().as_bytes());
    let eb = hc640::epoch::verify(&bundle, 1_000_000).unwrap();
    let em = format::seal(Secret::EpochRecipient(&eb), &n, &s, fast, b"fs").unwrap();
    put("message_bytes", "epoch", &glyph::symbols_to_bytes(&em).unwrap());
    {
        let (mut w, open) = hc640::batch::Writer::open(Secret::Key(&key), &s, fast, suite::Suite::CascadeV4, hc640::format::Plane::None, Some(&alice)).unwrap();
        let mut frames = vec![open, w.seal(b"one").unwrap(), w.seal(b"two").unwrap()];
        frames.push(w.close().unwrap());
        let mut seed = Vec::new();
        for f in &frames {
            seed.extend_from_slice(&(f.len() as u16).to_be_bytes());
            seed.extend_from_slice(f);
        }
        put("batch", "signed", &seed);
    }
    {
        let (mut w, open) = hc640::batch::Writer::open(Secret::Key(&key), &s, fast, suite::Suite::CascadeV4, hc640::format::Plane::None, Some(&dave)).unwrap();
        let mut frames = vec![open, w.seal(b"one").unwrap()];
        frames.push(w.close().unwrap());
        let mut seed = Vec::new();
        for f in &frames {
            seed.extend_from_slice(&(f.len() as u16).to_be_bytes());
            seed.extend_from_slice(f);
        }
        put("batch", "signed_agile", &seed);
    }
    eprintln!("corpus written to fuzz/corpus/");
}
