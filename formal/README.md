# Formal model (Lean 4)

Machine-checked proofs about HC640's **agile formats**: algorithm sets, agile key tails, agile
signature blocks, the n-KEM combiner's input, fingerprints and epoch bundles. They show that every
byte string has at most one meaning, and that the signature check requires every algorithm.

```sh
cd formal && lake build                                     # checks every proof (Lean 4.19.0)
cargo run --release --example formal_cases > formal/cases.txt
formal/.lake/build/bin/difftest formal/cases.txt            # Lean parsers vs Rust parsers
```

CI runs both, and fails on any `sorry`, `admit` or `native_decide`. The proofs use only Lean's
standard axioms (`propext`, `Quot.sound`, `Classical.choice`). There is no Mathlib dependency.

## What is proven

Read the statement before trusting the proof: a proof of the wrong statement is worth nothing.
Each line names the Rust it models.

| Theorem | File | Plain statement | Rust |
|---|---|---|---|
| `Alg.parseSet_setBytes` | `Sets.lean` | A valid set parses back to itself, whatever follows it. | `sig::parse_set_bytes`, `set_bytes` |
| `Alg.parseSet_sound` | `Sets.lean` | Anything that parses as a set is exactly the encoding of a valid set (2–8 IDs, strictly ascending, at least one post-quantum). | same |
| `setBytes_head_ne_mark` | `Registry.lean` | No valid set starts with 0xA2, so K1 and K2 tails can't be confused. | `K2_MARK` |
| `parseTail_encode`, `parseTail_sound`, `encode_inj` | `Tail.lean` | A well-formed K1 or K2 tail parses back to itself; anything that parses is the canonical encoding of a well-formed tail; two different tails never share bytes. Holds for public (`seeds = false`) and secret layouts. | `Agile::tail`, `Agile::parse` |
| `verify_sound` | `SigBlock.lean` | If verification accepts, the block is exactly *the key's fingerprint ‖ the key's own set ‖ one signature per algorithm*, and **every** component verifier accepted its signature over `T = fp ‖ m ‖ ids ‖ data`. | `PublicKey::verify` (agile branch) |
| `verify_rejects_other_set` | `SigBlock.lean` | A block naming any other valid set (an algorithm stripped, added or swapped) is rejected. | same |
| `sigBlockLen_block` | `SigBlock.lean` | Without the signer's key, a reader finds exactly where a well-formed block ends, so the message after it is split correctly. | `pq::sig_block_len` |
| `combiner_input_inj` | `Combiner.lean` | The bytes HMAC'd into the master key determine the KEM set, every shared secret, every ciphertext and R, even across different sets. | `pq::combine_agile` |
| `recipient_input_inj` | `Combiner.lean` | For a fixed set, R's input determines every component public key. | `pq::agile_recipient` |
| `fpInput_inj` | `Fingerprint.lean` | The fingerprint's input determines the key kind (classic, K1, K2), the base key and the tail; with `encode_inj`, two different keys never hash the same input. | `pq::fingerprint` |
| `parseBundle_create`, `epochBody_inj` | `Epoch.lean` | The verifier splits an EPOCH-2 bundle into exactly what `create` wrote, for any identity under 4 GiB; the signed body determines the epoch fields and identity. | `epoch::create`, `epoch::verify` |

## What is NOT proven

- **Cryptographic security.** The component verifiers are abstract functions, and the hashes are
  not modelled. `combiner_input_inj` is the encoding condition the Giacon–Heuer–Poettering proof
  needs; the reduction itself (secure if any one KEM is, in the random-oracle model) is theirs, not
  checked here. Likewise, signatures being unforgeable while any one scheme is follows from `verify_sound`
  only together with the AND-combiner theorem in the paper (EUF-CMA, standard model, with its own
  assumptions; see [docs/ASSURANCE.md](../docs/ASSURANCE.md)).
- **That the Rust *is* this model.** The Lean definitions are written by hand to mirror the Rust,
  step by step. The link is the differential test, not a proof. `difftest` re-parses about 11,000
  inputs: valid tails and blocks from real keys, their mutations, random bytes, and every subset of
  IDs 0–5. It requires Lean's verdict to equal Rust's on every one. Planting a bug on either side
  makes it fail: dropping the ascending-order rule in Lean gave 131 mismatches, and allowing
  duplicate IDs in Rust gave 38. A full translation of the Rust into Lean (Aeneas) would close this
  gap; it is not done.
- **The epoch bundle parser** is not in the differential test: the Rust split is inline in
  `epoch::verify`, so it is covered only by the Rust unit tests.
- **The classic (non-agile) formats, the ciphers, streams, batches, pairing, epoch revocations and the
  sender's rollback state.** Not modelled.

## Findings

- The "at least one post-quantum algorithm" rule is currently **redundant**. Each registry has one
  classical algorithm, so any 2 distinct IDs include a post-quantum one. Removing the check from
  `sig::check_set` changed no verdict on any of the 11,000 cases. Keep it: it starts to matter as
  soon as a second classical algorithm (say ECDSA P-384) is added.

## Layout

`Bytes.lean` (list lemmas) → `Sets.lean` (generic set encoding over any one-byte registry) →
`Registry.lean` (`KemId`, `SigId`, sizes from `kem.rs` / `sig.rs`) → `Tail.lean`, `SigBlock.lean`,
`Combiner.lean`, `Fingerprint.lean`, `Epoch.lean`. `DiffTest.lean` is the differential tester;
`examples/formal_cases.rs` writes its cases.
