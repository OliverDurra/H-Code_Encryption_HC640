# Call for review and cryptanalysis

HC640 is an experimental post-quantum encryption tool with two home-grown ciphers. It has had **no
independent review**. This document is for anyone willing to try to break it: what we claim, where we
think the weak spots are, and how to check your work quickly.

## 1. What to attack, in priority order

| # | Target | Why it matters | Start here |
|---|---|---|---|
| 1 | **HC640 v4** (ARX stream cipher, 20 rounds) | The default cascade's outer layer, and the newest cipher | [SPEC-v4.md](SPEC-v4.md), `src/v4.rs` |
| 2 | **The construction around v4**: constants, counter/nonce placement, feed-forward, Poly1305 key derivation | The core is BLAKE2b's permutation, but this use of it is new | [SPEC-v4.md](SPEC-v4.md) |
| 3 | **HC640 v3** (SPN block cipher) | Used by the `cascade`/`hc640` suites and for key files, pairing records and epoch secrets | [SPEC.md](SPEC.md), `src/cipher.rs` |
| 4 | **Protocol layer**: hybrid KEM combiner, multi-recipient stanzas, signatures, streams, epoch keys, pairing/duress | Mistakes here break security even with perfect ciphers | [FORMAT.md](FORMAT.md) |
| 5 | **Implementation**: parsers, constant-time behaviour, SIMD paths | Bugs here are the most likely real-world break | `src/`, `fuzz/` |

## 2. Security claims

These are the claims we'd like falsified. Each is a claim about the design; [ASSURANCE.md](ASSURANCE.md) says which are proved, which are only tested, and what each assumes.

**HC640 v4** (256-bit key, 192-bit nonce, 20 rounds)
- **C1:** v4 is a PRF from (key, nonce, counter) to 128-byte blocks, with security close to 2^256 against
  classical key recovery and no distinguisher meaningfully better than generic.
- **C2:** HC640v4-Poly1305 is IND-CCA2 and INT-CTXT, given C1 (the same reduction as ChaCha20-Poly1305).
  Random 192-bit nonces are safe.
- **Expected margin:** our bias test distinguishes 3 of 20 rounds (the same as ChaCha under the same
  test). We'd expect real attacks to reach about 7–8 rounds. **A practical distinguisher on 8+ rounds
  would be a significant result.**

**HC640 v3** (256-bit key, 128-bit block, 16 rounds)
- **C3:** v3 is a strong PRP. Every 4-round differential or linear trail has ≥ 25 active S-boxes (proven
  by SAT solver, matching wide-trail theory).
- **Known weakness, not a claim:** v3 has AES's 3-round integral property. We expect square-style attacks
  to reach about 6–7 rounds with key guessing. **Anything beating 8 rounds would be a significant result.**
- **C4:** XHC640-Poly1305 is IND-CCA2 / INT-CTXT, given C3 (the XChaCha20-Poly1305 reduction).

**Protocol** (claims hold if the underlying primitives are secure)
- **C5 (cascade):** in suites 2 and 4, confidentiality and integrity hold if **either** XChaCha20-Poly1305
  or the HC640 AEAD is secure (independent keys from HMAC-SHA256).
- **C6 (hybrid KEM):** the key-exchange secret is secure if **either** ML-KEM-1024 or X25519 is secure.
- **C7 (signatures):** signatures are EUF-CMA if **either** ML-DSA-65 or Ed25519 is (the AND-combiner
  theorem in the paper; assumptions in [ASSURANCE.md](ASSURANCE.md)). Strong unforgeability is not
  claimed. A signature binds the envelope header, so a recipient can't re-encrypt a signed message to a
  third party unnoticed.
- **C8 (multi-recipient):** a non-recipient learns nothing. A stanza can't be moved to another message.
  *Not claimed:* without `--sign`, recipients can forge for each other (documented and tested).
- **C9 (streams):** reordering, truncation, extension and splicing are detected.
- **C10 (forward secrecy):** once an epoch's secret is deleted, messages to that epoch stay confidential
  even if the identity key and passphrase are later compromised. A sender refuses an epoch older than
  one it has already used for that identity, and any epoch covered by a revocation it has imported.
- **C11 (pairing):** answering a live challenge needs the pairing secret. The duress answer and the
  normal answer can't be told apart from the responder's side (output and timing).
- **C12 (crypto agility):** for an agile key, the key-exchange secret is secure if **any one** KEM in its
  set is secure; signatures are EUF-CMA if **any one** scheme in its signature set is (not SUF-CMA unless
  every scheme is); and no message or signature verifies against a key with a different set
  (`src/kem.rs`, `src/sig.rs`).

## 3. Reduced-round challenges

| Target | What would count as a break |
|---|---|
| v4, 8 rounds | a distinguisher with < 2^64 data and time |
| v4, 12 rounds | any distinguisher better than generic |
| v3, 8 rounds | key recovery or a distinguisher faster than brute force |
| v3, any rounds | a 4-round trail with < 25 active S-boxes (this would contradict our SAT proof) |
| v3 / v4 key schedules | related-key or weak-key classes |

Reduced-round versions are available for experiments: `hc640::v4::block_rounds(key, nonce, ctr, rounds)` and
`Hc640::encrypt_blocks_reduced(blocks, rounds)`.

## 4. What we already know (don't spend time re-finding these)

- v2 had a branch-number-2 mixing layer and a weak key schedule. Both were found and fixed
  ([CRYPTANALYSIS.md](CRYPTANALYSIS.md) rounds 1–2), and v3/v4 replaced v2.
- v3's 3-round integral property (AES's square property).
- v4's 3-round bias is stronger than ChaCha's at 3 rounds (z = 774 vs 197), so v4 diffuses slightly
  more slowly per round.
- Fingerprints are 74.6 bits (8 words) by default. Pairing answers are 37 bits (one try per live call).
- Forward secrecy is per epoch (days), not per message. There's no post-compromise security.
- Memory wiping is best effort.

## 5. Checking your work

```sh
cargo test                                   # 90+ tests, including all vectors below
python3 reference/python/hc640_ref.py        # independent implementation from the specs
cargo run --release --example cryptanalysis  # v3 generic attacks (about 5 min)
cargo run --release --example linear         # v3 linear trails and branch numbers
cargo run --release --example arx_analysis   # v4 bias test vs reference ChaCha
python3 proof/sat_bounds.py --rounds 2 3 4   # v3 active S-box proofs (needs pycryptosat)
```

- **Vectors:** `tests/vectors/hc640/*.json` hold HC640's own vectors (v3 block, XHC640-Poly1305, v4 block,
  HC640v4-Poly1305, all suites, glyphs and fingerprints). `tests/vectors/wycheproof/` holds the standard
  primitives.
- **Independent implementation:** `reference/python/hc640_ref.py` was written from the specs and agrees
  with Rust on all 50 vectors. If you write your own and it disagrees, that's a spec bug: please report it.

## 6. Reporting

See [../SECURITY.md](../SECURITY.md). Cryptanalytic results (including negative ones, such as "we tried X and
it stopped at r rounds") are welcome as public GitHub issues. Implementation vulnerabilities should go
through private reporting first.
