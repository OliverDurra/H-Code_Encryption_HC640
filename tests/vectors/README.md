# Test vectors

## Wycheproof (`wycheproof/`)

From <https://github.com/C2SP/wycheproof>, `testvectors_v1/`, licensed Apache-2.0 (see `wycheproof/LICENSE`).
Files marked *DataLock* were copied unmodified from DataLock's `datalock-core/tests/vectors/wycheproof/`
(fetched there 2026-10-09; hashes match DataLock's README). Files marked *upstream* were fetched from
the `main` branch on 2026-11-25.

| File | Source | SHA-256 | Used by (`tests/kat.rs`) |
|---|---|---|---|
| `x25519_test.json` | DataLock | `35c3f5231cf25cc640b524d403461deee9e49441d5d915a3a25b2c8ff5adbe7d` | `x25519_wycheproof_and_hc640_low_order_policy` |
| `xchacha20_poly1305_test.json` | DataLock | `a79de072571b90eb40c3a63ce0c7f75dcb4b62323c8870228e1f61dcc61d63a9` | `xchacha20poly1305_wycheproof` |
| `mlkem_1024_keygen_seed_test.json` | DataLock | `cd9241bf5d65a78e005866ea2c660615c17f50caa9afc2b96fd1573cc65617b5` | `mlkem1024_keygen_from_seed_wycheproof` |
| `mlkem_1024_encaps_test.json` | DataLock | `da41e8daf57e40a6b334a722e3f56067817352f5583fdb2434da1a2cd611358e` | `mlkem1024_encaps_wycheproof_and_hc640_key_check` |
| `mlkem_1024_test.json` | DataLock | `17c5b764d78c05522f1980fcb41d82add573f11de5d13004ae0b83bf46d9c43a` | `mlkem1024_decaps_wycheproof` |
| `ed25519_test.json` | DataLock | `752d2ea7d7c6cf4736381b6cbacb61f8182b126ab7cd9b058f00c50084975536` | `ed25519_verify_strict_wycheproof` |
| `mldsa_65_sign_seed_test.json` | upstream | `e26b2bb9ab8d45ed570ba6828c7e40b6fa3e1545bb8bc2c449c77531760133e0` | `mldsa65_deterministic_sign_from_seed_wycheproof` |
| `mldsa_65_verify_test.json` | upstream | `1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034` | `mldsa65_verify_wycheproof` |
| `hmac_sha256_test.json` | upstream | `2d201cfa61d1bf95e6f5d07d96634b4a348b31e8eaa277ad7c8d09677b7a743f` | `hmac_sha256_wycheproof` |
| `mldsa_87_sign_seed_test.json` | upstream (2026-12-05) | `6e801c2916fee64e71cd845928513726cdbfe688ef41be4544e472e4d8742c8e` | `mldsa87_deterministic_sign_from_seed_wycheproof` |
| `mldsa_87_verify_test.json` | upstream (2026-12-05) | `54adffe10f6dad7941ffd97f77ad4e5c85cb3a54d44cf5ce1c95cb1757b9ba14` | `mldsa87_verify_wycheproof` |
| `frodokem1344shake_kat.txt` | first 4 entries of `FrodoKEM/KAT/PQCkemKAT_43088_shake.rsp`, github.com/microsoft/PQCrypto-LWEKE (pk/sk/ct as SHA-256, ss in full) | `7f1a248561b2eb95c1f7cecd936d989f0431de55e83e266974f59a5866fe54ad` | `frodokem1344shake_official_kat` (NIST AES-256 CTR_DRBG regenerates the randomness) |


## NIST ACVP (`acvp/`)

| File | Source | SHA-256 | Used by (`tests/kat.rs`) |
|---|---|---|---|
| `slhdsa_shake256s.json` | SLH-DSA-SHAKE-256s groups of `gen-val/json-files/SLH-DSA-{keyGen,sigGen,sigVer}-FIPS205/internalProjection.json`, github.com/usnistgov/ACVP-Server commit `c719d09b` (2026-12-01): all 10 keyGen, the 14 external/pure sigGen (7 deterministic, 7 hedged; signatures as SHA-256), 7 of 14 sigVer (1 valid, 6 invalid) | `3fb52fb9eb308e625c66af73358a7c3558fb2258921bcb4691ed3031b82d741b` | `slhdsa_shake256s_{keygen,sign,verify}_acvp` |

## Inline vectors (in `kat.rs`)

| Primitive | Source |
|---|---|
| SHA-256 | FIPS 180-2 Appendix B.1 ("abc") and B.2 (448-bit message) |
| X25519 | RFC 7748 §6.1 (Alice/Bob) |
| Poly1305 | RFC 8439 §2.5.2 |
| Argon2id | RFC 9106 §5.3 |
| Ed25519 | RFC 8032 §7.1 TEST 1 |

## HC640 policy checks (beyond the primitives)

- Every Wycheproof X25519 point that yields an all-zero shared secret must be **rejected** by
  `PublicKey::from_text`. This found a gap: such keys used to load and only failed at encryption.
- Every Wycheproof ML-KEM-1024 encapsulation key must be accepted in an HC640 `.pub` iff it is valid.
- HC640's own derivation paths (`FromSeed` for ML-KEM, `decapsulate_slice`, ML-DSA `from_seed`,
  Ed25519 `verify_strict`) are checked against the same vectors.

XHC640-Poly1305 has no external vectors (it's new); it's pinned by its own KAT and the
spec-from-raw-primitives test in `src/aead.rs`.
