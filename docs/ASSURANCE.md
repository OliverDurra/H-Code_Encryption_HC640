# Assurance statement

This document lists what has been **proved** about HC640, what is **supported by other means**
(tests, analysis), what is **assumed**, and what is **open**. It answers review comments asking
for exactly this list. Nothing here is an audit, and HC640 has had **no independent review**.

The claims C1–C12 are stated in [REVIEW.md](REVIEW.md). "Proved" means a written proof whose
assumptions are stated here, or a machine-checked one; "tested" means evidence that can fail but
can't establish the property.

## 1. Claim by claim

| Claim | Proved | Tested / analysed | Assumed | Open |
|---|---|---|---|---|
| **C1** v4 is a PRF | — | 3-round bias test (same as ChaCha); known-answer vectors; independent Python implementation | v4 resists attacks beyond our bias test | Trail search, differential-linear, rotational and key-recovery analysis; any third-party cryptanalysis |
| **C2** v4-Poly1305 and XHC640-Poly1305 are IND-CCA2 / INT-CTXT | Standard reduction (as ChaCha20-Poly1305), given C1 / C3; not written out | Tamper tests; RFC 8439 Poly1305 vectors | C1, C3; Poly1305 is δ-universal | — |
| **C3** v3 is a strong PRP | Every 4-round differential/linear **trail** has ≥ 25 active S-boxes (SAT, [proof/](../proof/)) | Integral (square) analysis to 3 rounds; bitsliced S-box and linear layer checked against reference | Trail bounds reflect real security | Clustering (differentials, linear hulls); key-schedule attacks (related-key, slide); integral attacks with key guessing beyond 6–7 rounds |
| **C4** see C2 | | | | |
| **C5** cascade holds if either AEAD does | Standard argument (independent keys via HMAC-SHA256); not written as a theorem | Tests hand the attacker each layer's key and confirm the other layer still protects (`inner_layer_holds_if_hc640_is_broken` etc.) | HMAC-SHA256 is a PRF | A written proof |
| **C6** hybrid KEM secure if either component is | GHP combiner proof (cited), random-oracle model | `combiner_binds_mlkem_ciphertext`, known-answer test | ROM; ML-KEM-1024 IND-CCA; X25519 gap-DH | — |
| **C7** fixed signatures EUF-CMA if either Ed25519 or ML-DSA-65 is | **AND-combiner theorem** (paper, §2), standard model | `signed_messages`, `signature_bound_to_envelope`; Wycheproof (Ed25519 strict, ML-DSA-65) | Independent keys; keys used only by HC640 (§3 below) | SUF-CMA is **not** claimed |
| **C8** multi-recipient | — | `multiple_recipients`, `stanza_cannot_be_moved_to_another_message`, `recipient_forgery_needs_signatures_to_stop` | C6 per stanza | A written proof |
| **C9** streams detect reorder/truncate/extend/splice | — | `rejects_truncation_reordering_appending_flips`, `splicing_between_streams_fails`, `every_bit_flip_in_every_frame_is_caught` | C2 / C5 | A written proof |
| **C10** forward secrecy per epoch | — | `forward_secrecy_epoch_messages` | Secrets are really deleted (best effort; SSDs, backups); revocations reach the senders (§4) | A written proof; an online way to distribute revocations |
| **C11** pairing / duress | — | `live_challenge_response`, `reflection_fails`, `record_slots`; timing measured (309 vs 313 ms) | HMAC-SHA256 is a PRF; one live attempt per challenge | Rate limiting is the user's procedure, not enforced in code; human-factors testing |
| **C12** agility | Lean: canonical encodings, `verify_sound`, `verify_rejects_other_set`, injective combiner/fingerprint inputs ([formal/](../formal/)); AND-combiner theorem for signatures; GHP for KEMs | Differential test, Rust vs Lean, ≈ 11,000 inputs, 0 mismatches; KATs for every component | Rust behaves as the Lean model (tested, not proven) | Aeneas translation of the Rust; KEM combiner proof in the standard model |

**Implementation of standard primitives.** Tested: 2,381 Wycheproof cases, RFC/FIPS vectors, NIST
ACVP vectors for SLH-DSA-SHAKE-256s, official FrodoKEM known-answer tests. Assumed: the RustCrypto
and dalek crates are correct beyond those vectors (not audited by this project).

**Choice of suite.** Suite 5 (`xchacha`) uses no home-grown cipher, so a user who wants standard
algorithms only can have them (key exchange and signatures are always hybrid). Suites 1 and 3 rest on
a home-grown cipher alone; the CLI warns when they are used to encrypt or are found when decrypting. Tested: `xchacha_suite_is_plain_xchacha20poly1305`, `suite_is_reported_and_bound` (batches)
and the suite round-trip, tamper and relabelling tests, which cover all five suites.

**Parsers.** Tested: 12 libFuzzer targets covering every parser of untrusted input (two bugs found
and fixed). Not proven memory-safe beyond what safe Rust gives; no `unsafe` outside the SIMD code in `v4.rs` and `cipher.rs`.

**Timing.** Tested: a dudect-style test finds no timing difference on any SIMD path. Not tested:
power, EM and cache attacks.

## 2. What the Lean proofs show, and what they don't

They show that every agile byte format has exactly one meaning, and that an accepted agile signature
block is the key's fingerprint, the key's own set and one signature per algorithm, each accepted by
its verifier. They do **not** show:

- that any hash is collision-resistant or any signature scheme unforgeable (both are abstract);
- that an epoch bundle that parses is fresh, unrevoked or not rolled back (the code checks those,
  but the checks are tested, not proven, and revocations are not modelled);
- that the Rust implements the model (the differential test covers about 11,000 inputs, not all);
- anything about the ciphers, streams, batches, pairing or the classic (non-agile) formats.

## 3. Assumptions

| # | Assumption | Where it is used | Status in the code |
|---|---|---|---|
| A1 | The OS random generator (`getrandom`) is sound | every key, nonce and salt | Each component seed is drawn separately, so component keys are independent |
| A2 | Component signing keys are used only by HC640's signing function | AND-combiner theorem | Holds inside HC640. One key signs five kinds of data, each with a distinct prefix: messages (version byte 11), stream headers (`HC640STR`), batch closings (`HC640 batch close v1`), epoch bundles (`HC640 epoch v2`/`v1`), revocations (`HC640 epoch revoke v1`). Breaks if secrets are exported to other software |
| A3 | HMAC-SHA256 is a PRF; SHA-256 is collision-resistant | key derivation, combiners, fingerprints | Standard |
| A4 | Random-oracle model | the n-KEM combiner (GHP) | Standard for this combiner |
| A5 | The user checks fingerprints (spoken words) before trusting a key | all authentication | Enforced only as a warning: unverified keys are flagged, not refused |
| A6 | Deleted secrets are gone | forward secrecy | Best effort |
| A7 | Clocks are roughly right (±600 s) | epoch validity | Not checked against any time source |

## 4. What a valid signature or bundle does *not* tell you

A valid signature shows that the key's holder signed the data. It does not show when, whether the
holder was authorised to sign it, or whether the content suits its purpose. Several signatures under
one key are one signer, not several approvals.

Epoch bundles, as the code stands:

- **Enforced:**
  - the signature by the identity inside the bundle, and `not_before − 600 s ≤ now < not_after`;
  - the identity's trust state is shown;
  - expired epoch secrets are deleted after `keep_days`;
  - **rollback:** each sender remembers the newest epoch it has used per identity and refuses an
    older one, so a newer epoch supersedes the older ones for that sender;
  - **revocation:** the owner signs a revocation of one epoch, of every epoch made before a time, or
    of the whole identity. A sender who imports it refuses the revoked epochs (and, for the
    identity, its long-term key) and flags its signatures REVOKED.

  Tested: `sender_state_refuses_rollback_and_revoked_epochs`,
  `revocations_sign_verify_and_reject_tampering`, the CLI end to end, and the `epoch` fuzz target
  (bundles and revocations).
- **Not enforced:**
  - **Binding to an expected identity.** A bundle carries its own identity key. The sender sees
    that key's fingerprint and trust state but isn't stopped if it's unverified.
  - **Reach.** There is no online directory. A revocation protects only the senders it is given to,
    and a sender who has never seen the newer epoch can't detect a rollback to an older one.
  - **Revocation by a thief.** Whoever holds the identity key can revoke it. That denies service;
    it reveals nothing.
- **Messages.** Replaying a whole message is not detected. Replay *within* a stream or batch is.

## 5. Keys, secrets, randomness and errors

- **Key generation:** all seeds from `getrandom`, separately per component.
- **Storage:** secret keys can be sealed under Argon2id (minimum 19 MiB, 2 passes) and the HC640 v3
  cascade; pairing records and epoch secrets are sealed under keys derived from the identity.
  Memory wiping (`zeroize`) is best effort. No hardware key storage.
- **Signing:** ML-DSA and SLH-DSA sign deterministically (FIPS 204/205 deterministic variants);
  fault attacks are out of scope.
- **Errors:** every parser returns an error on malformed input and the tool stops. Messages release
  nothing until the tag and (when required) the signature verify. Streams release each chunk once it
  authenticates and check the signature at the end, so the CLI writes to a temporary file and keeps
  it only if the whole stream (and signature) verifies; library callers must do the same.

## 6. What remains, in priority order

1. Independent cryptanalysis of v4 and v3, and an independent protocol review.
2. Written proofs for C5, C8 and C9.
3. A way to distribute revocations and current epochs beyond hand delivery (for example, a signed
   feed the owner publishes), and the revocation parser in the Lean model.
4. Optionally refuse unverified keys, rather than warn, when the user asks for it.
5. An Aeneas translation of the agile Rust code into Lean, so the model is the code.
