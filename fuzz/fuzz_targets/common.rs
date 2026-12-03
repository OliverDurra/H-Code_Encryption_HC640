// Shared fixed identities so the fuzzer can reach the decrypt paths cheaply.
use hc640::pq::SecretKey;
use std::sync::OnceLock;

pub fn identity() -> &'static SecretKey {
    static K: OnceLock<SecretKey> = OnceLock::new();
    K.get_or_init(SecretKey::generate)
}

pub const KEY: [u8; 32] = [0x42; 32];
