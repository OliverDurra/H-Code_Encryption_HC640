//! Untrusted pairing invitations and pairing record files.
#![no_main]
use hc640::pairing;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(inv) = pairing::Invite::from_bytes(data) {
        assert_eq!(inv.to_bytes(), data, "invite re-serialisation mismatch");
    }
    let text = String::from_utf8_lossy(data);
    let _ = pairing::open_normal("x", &text, &[7u8; 32]);
    // open_duress runs Argon2id only once its header parses with sane parameters; keep it in.
    let _ = pairing::open_duress("x", &text, b"pw");
    let _ = pairing::valid_name(&text);
});
