# H-Code Encryption — HC640

**Post-quantum encryption for messages and files, with human-friendly key verification.**

HC640 encrypts so that even a future quantum computer can't read it. It pairs the new NIST
post-quantum standards with today's proven methods, so an attacker has to break both. Around that
core it adds things most encryption tools leave out: keys you verify by reading words aloud, a
spy-style challenge phrase with a duress code, and short-lived keys so a stolen key can't unlock old
messages. Output can be HC640's own 640-hieroglyph alphabet, or plain ASCII.

> **Reviewers and cryptanalysts:** start at [docs/REVIEW.md](docs/REVIEW.md) (claims, targets, reduced-round
> challenges). Specs: [SPEC-v4.md](docs/SPEC-v4.md), [SPEC.md](docs/SPEC.md), [FORMAT.md](docs/FORMAT.md).
> What is proved, tested, assumed and open: [ASSURANCE.md](docs/ASSURANCE.md). Threat model: [THREAT_MODEL.md](docs/THREAT_MODEL.md). Reporting: [SECURITY.md](SECURITY.md).
> An independent Python implementation written from the specs (`reference/python/`) matches the Rust code
> on all published vectors.

> **Status: experimental, not yet independently audited.** The default mode stacks HC640's own cipher
> with the vetted XChaCha20-Poly1305, so the data stays safe even if HC640's cipher turns out weak.
> Don't rely on `--suite hc640` (HC640's cipher alone) for anything that matters.

## At a glance

```
  data
   → sign            ML-DSA-65 + Ed25519        (who sent it; both must verify)
   → key exchange    ML-KEM-1024 + X25519       (post-quantum, NIST category 5; both must break)
   → encrypt         XChaCha20-Poly1305  +  HC640v4-Poly1305   (two ciphers, independent keys)
   → output          640 hieroglyphs  |  ASCII  |  binary stream for large files
```

| Feature | What it gives you |
|---|---|
| Post-quantum hybrid | ML-KEM-1024 and ML-DSA-65 (NIST FIPS 203/204), each paired with a classical algorithm |
| Cipher cascade | XChaCha20-Poly1305 inside HC640's own HC640v4-Poly1305; both must be broken |
| Spoken fingerprints | `journal · upwards · cell · dosage …`: read keys aloud instead of comparing hex |
| Challenge and countersign | Verify that someone's key is really theirs, on a call |
| Pairing and duress | A fresh challenge phrase every call, plus a duress answer that silently signals coercion |
| Forward secrecy | Weekly signed epoch keys; deleted keys make past messages unreadable even with the identity key |
| Practical | Multiple recipients (up to 64), large files in constant memory, passphrase-protected keys |

### How it differs from plain ChaCha20

ChaCha20-Poly1305 is a cipher: it scrambles data with a key you already share. HC640 is a complete tool,
and it uses XChaCha20 inside.

| | ChaCha20-Poly1305 alone | HC640 |
|---|---|---|
| Gets the key to the other person | no (needs something else) | yes, post-quantum (ML-KEM-1024 + X25519) |
| Proves who sent it | no | yes (ML-DSA-65 + Ed25519) |
| Ciphers protecting the data | one | two (XChaCha20 + HC640 v4) |
| Checks you have the right person's key | no | spoken fingerprints, challenge/countersign |
| Duress signal, forward secrecy | no | yes |
| Several recipients, large files, passwords | no | yes |
| Speed | ~1 GB/s | HC640 v4 alone ~0.8–1.7 GB/s (on par with XChaCha20); the default cascade runs both, ~300–600 MB/s |
| Track record | 15+ years; WireGuard, TLS, Signal | v4's core is BLAKE2b's permutation (2012+); the construction is new and not yet audited |

### Assurance so far

- **Cryptanalysis of HC640's cipher:** found and fixed two design flaws, then redesigned it (v3) for
  speed with a wide-trail linear layer. The best generic attack reaches 3 of 16 rounds. A SAT solver
  proves every 4-round trail has at least 25 active S-boxes, so single-trail attacks are out of reach
  after 4 of the 16 rounds ([docs/CRYPTANALYSIS.md](docs/CRYPTANALYSIS.md), [proof/](proof/)).
- **Test vectors:** 2,381 Wycheproof cases plus RFC/FIPS vectors for every standard primitive.
- **Fuzzing:** 12 libFuzzer targets over every parser of untrusted input; found and fixed two bugs.
- **Independent implementation:** a Python version written from the specs matches Rust on all 50 HC640 vectors.
- **Dependencies:** `cargo audit` reports no known vulnerabilities in any of the 80 crates.
- **Constant-time:** HC640's cipher has no lookup tables, checked with a timing-leak test.
- **Not done yet:** independent audit. HC640 v3 with AVX2 is about 6× faster than v2 but still ~14× slower than ChaCha20.

## Quick start

```sh
cargo build --release
B=./target/release/hc640

$B pq-keygen alice                     # alice.pub (share) + alice.sec (passphrase-protected)
$B pq-keygen bob
$B fingerprint alice.pub               # read the words to Alice to check you have her real key
echo "hello" | $B encrypt --to bob.pub --sign alice.sec > msg.txt
$B decrypt --identity bob.sec --from alice.pub < msg.txt
```

A one-page summary is in [docs/OVERVIEW.md](docs/OVERVIEW.md). The sections below cover each feature in detail.

### Repository map

| Path | What |
|---|---|
| `src/v4.rs`, `src/cipher.rs` | HC640 v4 (ARX stream cipher) and v3 (SPN block cipher) |
| `src/aead.rs`, `src/suite.rs` | XHC640-Poly1305 and the cipher suites / cascades |
| `src/format.rs`, `src/stream.rs` | message and stream formats |
| `src/pq.rs`, `src/kem.rs`, `src/sig.rs`, `src/epoch.rs`, `src/pairing.rs`, `src/trust.rs`, `src/words.rs` | keys, swappable key-exchange and signature algorithms, forward secrecy, pairing/duress, verification, word list |
| `docs/` | specs, format reference, threat model, review guide, cryptanalysis log and raw outputs |
| `tests/` | Wycheproof and RFC vectors (`kat.rs`), HC640's own vectors (`hc640_vectors.rs`) |
| `reference/python/` | independent implementation from the specs |
| `proof/` | SAT / MILP active-S-box proofs and the tower-field derivation |
| `formal/` | Lean 4 proofs that the agile formats are unambiguous and that agile signatures need every algorithm, plus a Lean-vs-Rust differential test ([formal/README.md](formal/README.md)) |
| `examples/` | cryptanalysis suites, benchmarks, vector and fuzz-corpus generators |
| `fuzz/` | libFuzzer targets |

## Design

| Layer | Choice |
|---|---|
| Block cipher | HC640: 16-round SPN, 128-bit block, 256-bit key |
| S-box | GF(2^8) inverse + affine map, constant `0xC5`; computed bitsliced via the tower field GF((2^4)^2) (no tables), 8 blocks at a time |
| Linear layer (v3) | byte permutation `i ← 5i mod 16`, then MixColumns: the MDS matrix circ(2,3,1,1) per 4-byte column. Wide-trail: branch number 5, ≥ 25 active S-boxes per 4 rounds (both proven) |
| Implementation | the whole cipher runs on the bitsliced state; blocks are transposed once per encryption. 16 blocks per pass on 256-bit lanes, compiled for AVX2 and chosen at runtime (portable fallback, identical output). A 32-block AVX-512 path is opt-in (`HC640_AVX512=1`) |
| Key schedule | 256-bit Feistel; round function = 2 key-less HC640 rounds + constant |
| AEAD (v4, default) | **HC640v4-Poly1305**: ARX stream cipher (BLAKE2b's permutation in ChaCha's keystream construction, **20 rounds**, 1024-bit state, native 192-bit nonce) + Poly1305. Spec: [docs/SPEC-v4.md](docs/SPEC-v4.md) |
| AEAD (v3) | **XHC640-Poly1305**: the v3 block cipher in the XChaCha20-Poly1305 construction. Spec: [docs/SPEC.md](docs/SPEC.md) |
| Suites | `cascade-v4` (default): XChaCha20-Poly1305 then HC640v4-Poly1305. `hc640v4`: v4 alone. `cascade`: XChaCha20 then XHC640 (v3). `hc640`: v3 alone. `xchacha`: XChaCha20-Poly1305 alone, for users who want standard algorithms only. The CLI warns when `hc640` or `hc640v4` (a home-grown cipher alone) is used, both when encrypting and when decrypting. Cascade keys come from HMAC-SHA256(master, label) and both tags must verify. The suite byte is authenticated, so it can't be downgraded. (Key files, pairing records and epoch secrets stay on the v3 cascade.) |
| Password keys | Argon2id, 64 MiB, 3 passes, random 16-byte salt; params stored in the message |
| Key files | `.sec` protected by passphrase: Argon2id + cascade AEAD, params/salt/nonce authenticated, weak params refused (< 19 MiB or < 2 passes); secrets wiped from memory on drop (best effort) |
| Public keys | Hybrid ML-KEM-1024 (FIPS 203) + X25519, secrets combined with HMAC-SHA256 |
| Signatures | Hybrid ML-DSA-65 (FIPS 204) + Ed25519, both must verify; sign-then-encrypt, bound to the envelope |
| Output | `--style text`: 640 hieroglyphs (U+13000–U+1327F), 8 bytes → 7 glyphs. `--style ascii`: Base64url, 76-column lines. `--style html`: glyph page. Decrypt detects the form automatically. |

## Usage

```sh
cargo build --release
B=./target/release/hc640

# Password (prompts on the terminal)
echo "hello" | $B encrypt --password > msg.txt
$B decrypt --password < msg.txt

# Raw 256-bit key
K=$($B keygen)
echo "hello" | $B encrypt --key $K --style html > msg.html

# Post-quantum public key (no shared secret needed)
$B pq-keygen alice                                   # asks for a passphrase; alice.pub (share) + alice.sec (keep private)
echo "hello" | $B encrypt --to alice.pub > msg.txt
$B decrypt --identity alice.sec < msg.txt

# Signed (Alice signs, Bob checks it came from Alice)
echo "hello" | $B encrypt --to bob.pub --sign alice.sec > msg.txt
$B decrypt --identity bob.sec --from alice.pub < msg.txt
$B fingerprint alice.pub     # read the words aloud with Alice before trusting her .pub
```

**Challenge and countersign** (verify a key the way spies confirm each other):

```
Alice:  hc640 phrase alice.pub      # her card
        When someone verifies you, they will say:   "journal · upwards · cell · dosage"
        You answer:                                 "banjo · rally · typist · fabrics"

Bob:    hc640 verify alice.pub      # on a live call with Alice
        1. Say to them:   "journal · upwards · cell · dosage"
        3. Type the 4 words you heard: banjo rally typist fabrics
        MATCH. alice.pub is verified and recorded
```

Bob speaks from his copy of the key and Alice answers from hers. If anyone swapped the key, Alice hears
the wrong challenge and Bob hears the wrong countersign. `verify` never shows the expected answer, so you
have to listen. 4-letter prefixes in any case work. Verified keys are recorded in `~/.hc640/trusted`
(or `$HC640_HOME/trusted`, listed by `hc640 trusted`). After that, `encrypt --to` stops warning, and
`decrypt` marks signatures `[verified in person]`. Verify both ways: Alice also runs `hc640 verify bob.pub`.

Each phrase comes from **one** key's fingerprint, so a forger must match that exact fingerprint (~2^74.6 key
pairs). A single phrase built from both people's keys would be weaker: an attacker in the middle could search
for two of their own keys whose phrases collide, which takes only ~2^28 tries.

**Pairing: hotel key cards, with a fresh challenge every time and a duress answer.**

Challenge and countersign prove your *copy of a key* is right. Pairing proves *who is on the call right now*.
Like a hotel card, a pairing is coded for one guest and one room: a random secret shared by exactly two keys,
bound to both fingerprints, with an expiry ("checkout"). Re-pairing, revoking, or changing either key voids it.

```
Bob:   hc640 pair create alice --to alice.pub --identity bob.sec --valid-days 30 > invite.txt
Alice: hc640 pair accept bob --from bob.pub --identity alice.sec < invite.txt
       (each of them also sets a DURESS passphrase, different from their key passphrase)

Every call:
Bob:   hc640 challenge alice --identity bob.sec
         1. Say to them:   "gifts · popular · nostril · coexist"           ← random, new every time
Alice: hc640 respond bob gifts popular nostril coexist --identity alice.sec
         Answer: "muzzle · giant · erected · lair"
Bob:     3. Type the 4 words they answer: muzzle giant erected lair
         MATCH. The person answering holds the 'alice' pairing.
```

**Duress:** if Alice is forced to answer, she types her *duress passphrase* instead of her key passphrase.
She gets an answer that looks exactly like a normal one, and both paths take the same time (measured:
309 vs 313 ms, inside ±50 ms noise). Only Bob's screen shows `!!! DURESS SIGNAL ... Act normal`, and HC640
flags Alice's key COMPROMISED, refusing to encrypt to it from then on.

Properties (each tested): fresh challenge every time, so a recorded answer fails next time. Answers depend
on who answers, so a reflected challenge fails. A card from another pairing, or a different key, fails. 4 words ≈ 37 bits, so a guesser
on a live call has about a 1 in 137 billion chance. The pairing secret is sent once, inside an HC640 message
encrypted to the recipient (ML-KEM-1024 + X25519) and signed (ML-DSA-65 + Ed25519). Each side's record is
sealed under its own key, so a copied pairing file is useless without that key's passphrase.

Limits: it proves the speaker has Alice's key file **and** passphrase, so a stolen laptop plus a stolen
passphrase can answer. Duress works only if a coercer accepts the duress passphrase. Anyone who knows HC640
knows duress exists and may demand "the real one", a limit shared by every duress system. Expiry uses the
local clock.

**Glyph fingerprints.** Every key has a fingerprint of 8 glyphs, each paired with a word to say aloud:

```
𓄣𓈼𓁝𓂂 𓀺𓇄𓈫𓂫
journal · upwards · cell · dosage · banjo · rally · typist · fabrics
```

Read the words to each other on a call or in person. If they match, the `.pub` you have is the real one.
`--long` shows 12 glyphs/words (112 bits) plus the full hex. The fingerprint covers the **whole** public key,
encryption and signing halves (SHA-256, domain-separated).

The 640 words are a filtered subset of the Monero project's English mnemonic word list (BSD-3-Clause;
provenance and license in `data/hc640_words.LICENSE`). They're 4–7 letters long, with violent, negative,
ethnic, proper-noun and trademark words removed. Tests enforce that every word has unique first 4
letters, sounds different (Soundex), and is at least 2 letters away from every other word. The list is
pinned by SHA-256 in `src/words.rs`, and `proof/wordlist_select.py` reproduces it exactly from Monero's
`english.h`. The glyph↔word pairing is arbitrary by design.

Strength: 8 glyphs = 74.6 bits. To fake a key with the same 8 words, an attacker must generate ~2^74 hybrid
key pairs, which is far beyond any known computing budget. Use `--long` when the stakes are higher.

Any command takes `--style ascii` for plain letters, numbers and `-_` (email, forms, logs):
`echo "hello" | $B encrypt --key $K --style ascii`.

**The glyphs are an encoding, not encryption.** The mapping is public and reversible, like Base64, so it
adds no mathematical security. All of that comes from the 256-bit key and the cipher. They also cost space:
each glyph is 4 bytes in UTF-8, so a glyph message is ~2.6× larger on disk than ASCII. Measured on one
post-quantum message: 1,462 glyphs = 5,830 bytes, vs 2,250 bytes as ASCII. Use glyphs for identity and
look; use ASCII for size and compatibility.

**Key files:** `.sec` files are passphrase-protected by default (Argon2id 64 MiB / 3 passes, then the
cascade XChaCha20-Poly1305 + XHC640-Poly1305). You're asked for the passphrase whenever a key is used, or
pass `--key-passphrase-file PATH` in scripts. `hc640 protect old.sec` upgrades an unprotected file in place:
it writes a temp file, checks that it opens, then swaps it in. `--unprotected` on `pq-keygen` is an explicit
opt-out, and HC640 warns every time an unprotected key is used.

`--password-file PATH` reads the password from a file, for scripts. There is no
`--password VALUE` flag on purpose: command-line arguments leak into shell history and `ps`.

## Forward secrecy (epoch keys)

```sh
Alice (weekly):  hc640 epoch new --identity alice.sec > alice.epoch     # publish alice.epoch
Bob:             hc640 encrypt --to alice.epoch --sign bob.sec < msg > msg.hc640
Alice:           hc640 decrypt --identity alice.sec --from bob.pub < msg.hc640
```

An epoch key is a short-lived encryption key (ML-KEM-1024 + X25519), valid for 7 days by default
(`--days`). It's signed by Alice's long-term identity key (ML-DSA-65 + Ed25519), like Signal's signed
prekeys. Senders check the signature, the validity window and the usual trust state of Alice's identity.
A forged or expired bundle is refused. The epoch's secret half is stored locally, sealed under `alice.sec`.
`--keep-days` (default 7) after the epoch ends, HC640 **overwrites and deletes** it: automatically on
`decrypt` and `epoch new`, or with `hc640 epoch prune alice.pub`.

From then on, messages sent to that epoch can't be read by anyone, **even with `alice.sec` and its
passphrase** (tested). A stolen identity key exposes at most the messages of epochs not yet deleted
(about 2 weeks with the defaults), not the whole history. Works for single and multiple recipients, and
for text messages and streams. Encrypting to a plain `.pub` still works, with a note that it has no
forward secrecy.

Limits:
- **Window, not per-message.** Forward secrecy is per epoch (days), not per message. Signal's ratchet is
  per message, but needs both sides online.
- **No post-compromise security.** A thief with `alice.sec` can sign new epoch keys and read *future*
  messages until Alice notices and revokes the identity (below). Forward secrecy protects the past only.
- **Deletion is best effort.** Overwriting can't reach SSD wear-levelled copies, filesystem journals,
  snapshots or backups of `~/.hc640/epochs`. Keep that directory out of backups.
- **Senders need a current bundle.** Alice must publish a fresh one before the old one expires.
  The epoch ID in a message shows which epoch (roughly when) it was sent to.

**Rollback and revocation.** Each sender remembers the newest epoch key it has used for each person and
refuses an older one, so a newer epoch supersedes the older ones for everyone who has seen it. If an
epoch secret or the identity key may be exposed, Alice revokes it, and each sender imports the
revocation:

```sh
hc640 epoch revoke --identity alice.sec alice.epoch > revoke.txt     # one epoch key
hc640 epoch revoke --identity alice.sec --older > revoke.txt         # every epoch key made before now
hc640 epoch revoke --identity alice.sec --whole-identity > revoke.txt  # alice.sec itself
hc640 epoch import-revocation revoke.txt                             # each sender
```

After that, encrypting to a revoked epoch key (or, for `--whole-identity`, to any of Alice's keys) is
refused, and her signatures are flagged REVOKED. The limits: there's no online directory, so a
revocation reaches only the senders Alice gives it to, and a sender who has never seen her newer epoch
can't detect a rollback to an older one. A thief holding `alice.sec` can also revoke it; that denies
service but reveals nothing. State lives in `~/.hc640/epoch-state`.

## Multiple recipients

```sh
echo "Meeting moved to Thursday" | hc640 encrypt --to bob.pub --to carol.pub --to dave.pub --sign alice.sec
```

Up to 64 recipients. A random file key encrypts the message once; each recipient gets their own
post-quantum stanza (ML-KEM-1024 + X25519) wrapping that key with the cascade. Stanzas don't name their
recipient: each reader tries them all, and anyone not on the list gets "you are not one of the
recipients". Each stanza is bound to the message's random file ID, the recipient count and its position,
so it can't be moved into another message (tested). Works for text messages and `--style binary` streams.
Cost: ~1,456 glyphs (1,664 bytes) per recipient.

**Use `--sign` with more than one recipient.** Every recipient holds the same file key, so without a
signature any one of them can rewrite the message and the others will accept it. A test demonstrates this
forgery, and shows that requiring the sender's signature (`--from alice.pub`) stops it. HC640 warns when
you encrypt to several people without `--sign`. Age and DataLock have the same property.

## Crypto agility: choose the math per key

```sh
hc640 pq-keygen vault --archive                     # X25519 + ML-KEM-1024 + FrodoKEM-1344,
                                                    #   signed Ed25519 + ML-DSA-87 + SLH-DSA-256s
hc640 pq-keygen alice --kems x25519,frodo1344       # ML-KEM swapped out
hc640 pq-keygen bob --sigs ed25519,mldsa87          # ML-DSA-65 swapped for ML-DSA-87
hc640 encrypt --to vault.pub < records.tar > records.hc
```

An **agile key** names the set of key exchanges a sender must combine to reach it. Every message
carries the set, every algorithm's ciphertext, and a key that hashes them all together, so it stays
secret while **any one** algorithm holds. If one breaks, make a new key without it; old messages
name their set and still open. The set is in the fingerprint, so nobody can strip an algorithm
unnoticed, and a message for one set is refused by a key with another.

| ID | Algorithm | Math | Public key | Per message |
|---|---|---|---|---|
| 1 | X25519 | elliptic curve (classical) | 32 B | 32 B |
| 2 | ML-KEM-1024 | module lattice (FIPS 203) | 1.6 KB | 1.6 KB |
| 3 | FrodoKEM-1344 | plain lattice, no structure | 21.5 KB | 21.7 KB |
| 4 | HQC-256 | error-correcting codes | **reserved** | |

**HQC is reserved, not shipped.** NIST picked it as the backup to ML-KEM in 2025, but FIPS 207 is not
published even as a draft, and the official code changed incompatibly in October 2026 (v5.0 to v5.1).
Every Rust HQC we tested implements an older version and fails the current official vectors. Files
must stay readable for decades, so HQC goes in when FIPS 207 is final and an implementation passes its
vectors: one entry in `src/kem.rs` and a known-answer test.

The same holds for **signatures**. An agile key names the signature algorithms it signs with, and
every one of them must verify. Signatures stay unforgeable (EUF-CMA) while any one algorithm in the set
holds; the paper proves this and states its assumptions ([docs/ASSURANCE.md](docs/ASSURANCE.md)). Each
signature says which algorithms it carries; a verifier refuses any set but the key's own.

| ID | Algorithm | Math | Public key | Per signature |
|---|---|---|---|---|
| 1 | Ed25519 | elliptic curve (classical) | 32 B | 64 B |
| 2 | ML-DSA-65 | module lattice (FIPS 204, cat. 3) | 1.9 KB | 3.3 KB |
| 3 | ML-DSA-87 | module lattice (FIPS 204, cat. 5) | 2.6 KB | 4.6 KB |
| 4 | SLH-DSA-SHAKE-256s | hash functions only (FIPS 205, cat. 5) | 64 B | 29.1 KB |

SLH-DSA rests on nothing but SHA-3's security, the most conservative assumption on offer, which is why
the archive preset carries it. The price: ~1.5 s to sign (release build) and 29 KB per signature.
ML-DSA-87 is the CNSA 2.0 signature parameter set; using it does **not** make HC640 CNSA 2.0
compliant (that needs a validated module and CNSA's whole suite). ML-DSA-87 passes the Wycheproof
vectors and SLH-DSA the NIST ACVP vectors (key generation, signing and verification), in the exact
modes HC640 uses. New agile keys are `K2` files; `K1` agile keys from before still load and sign
with Ed25519 + ML-DSA-65.

FrodoKEM is the hedge against attacks on lattice *structure* (the 2026 research target); BSI and
NLNCSA recommend it, NIST did not standardise it, and CNSA 2.0 does not allow it. The FrodoKEM code
(`frodo-kem-rs`, pinned) passes the FrodoKEM authors' official vectors. Agile keys can't yet be mixed
with other recipients in one message (HC640 refuses rather than dropping algorithms).

## Large files (streaming)

```sh
hc640 encrypt --to bob.pub --sign alice.sec --style binary < video.mp4 > video.hc640
hc640 decrypt --identity bob.sec --from alice.pub --out video.mp4 < video.hc640
```

`--style binary` writes a chunked stream: 64 KiB chunks, each sealed with the chosen suite (cascade by
default), and constant memory at any size. Measured: a 1 GiB file round-tripped with a matching SHA-256 at
**14.6 MiB peak memory**. With cipher v3, a 256 MiB stream runs at about 50 MB/s each way. Overhead is 32 bytes per 64 KiB (0.05%).

| Attack | Why it fails |
|---|---|
| Reorder chunks | chunk index is in the nonce and the AAD |
| Drop the last chunk / truncate | the last chunk must carry the "final" flag |
| Append data | the real final chunk is no longer last |
| Splice chunks between files | every chunk's AAD includes the SHA-256 of its own header |
| Strip the signature | the signed flag is in the header; the final chunk would sit in the wrong place |

Signed streams sign the header plus the SHA-256 of the whole plaintext (hybrid ML-DSA-65 + Ed25519), in a
trailer checked at the end. **Use `--out FILE`:** output goes to `FILE.tmp` and is renamed only after
every chunk and the signature verify, so a tampered stream leaves nothing behind. Without `--out`, plaintext
goes to stdout as each chunk verifies. That's needed for piping, but if `decrypt` exits non-zero, discard
what it wrote. `decrypt` detects streams automatically. Glyph and ASCII text stay for messages: for big
files they'd be 1.3–2.6× larger.

## Batches: many small messages, one key setup

```sh
my_sensor | hc640 batch encrypt --to bob.pub --sign alice.sec > batch.txt      # one message per line
hc640 batch decrypt --identity bob.sec --from alice.pub < batch.txt
```

A normal post-quantum message carries about 1.6 KB of key exchange and, when signed, a 3.4 KB signature.
A batch pays both once:
- **OPEN** sets up the key, once per batch.
- **DATA** frames carry one message each, plus 41 bytes (a counter and the cascade's two tags).
- **CLOSE** commits to a hash chain of every frame and carries the one signature.

Frames are text lines, so they work over a pipe, a log or a chat.

Measured on this machine, 100 signed post-quantum messages of 100 bytes each, ASCII:

| | Bytes | Time to encrypt |
|---|---|---|
| 100 separate messages | 698,800 B | 498 ms (includes 100 program starts) |
| One batch | **26,519 B (26× smaller)** | **5 ms** |

When a message counts as trusted:
- **Each message** is authenticated when it arrives. It came from someone holding the batch key, sits at its
  own index, and can't be replayed or reordered within the batch.
- **Authorship and completeness are proven only at CLOSE.** CLOSE proves every message arrived in order and
  unaltered, and, if signed, who sent the whole batch. With `--from`, decrypt holds every message until that
  signature verifies.
- **A dropped frame** means the batch never verifies. A missing CLOSE means nothing is released under `--from`.
- **With several recipients**, any recipient holds the batch key and could forge messages to the others.
  The CLOSE signature catches this, so use `--sign` and `--from`.
- **Replaying a whole batch** later can't be detected without remembering seen batch IDs. HC640 reports the
  batch ID but doesn't keep that state.

Messages are lines, so a message can't contain a newline; use a normal message or a stream for that. The batch
format is in [FORMAT.md §10](docs/FORMAT.md).

## Color-coded planes

```sh
hc640 encrypt --to bob.pub --sign alice.sec --plane red < infra.cfg > infra.hc640
hc640 decrypt --identity bob.sec --from alice.pub --plane red < infra.hc640
```

Messages and streams can be sealed for one of five planes: **Blue, Red, Yellow, Purple, Green**. They
mirror the color-coded traffic zones of a network (for example, internet, own infrastructure, LAN/admin,
unclassified, audit logs). Each plane derives its own key from the same secret, and the plane is
authenticated. With `--plane` on decrypt, HC640 refuses a message for any other plane, or for no plane.
Without it, any plane opens and is reported on stderr.

| Attempt | Result |
|---|---|
| Open a Red message where Blue is required | refused: `message is for the red plane, but the blue plane was required` |
| Rewrite the plane byte from Red to Blue | authentication fails (different key and different AAD) |
| Stream for the wrong plane | refused before any plaintext is written |

**This is key separation, not five layers of encryption.** Every plane uses the same suite (cascade-v4
by default). Stacking five ciphers would cost about 2–3× in speed for protection that barely matters
once two unrelated ciphers are stacked. Separating planes, by contrast, stops traffic from one zone being
replayed or relabelled into another, and costs one HMAC per message.

## HC640v4-Poly1305 vs XChaCha20-Poly1305

HC640 v4 is an add-rotate-XOR stream cipher: BLAKE2b's permutation (proven identical by a test against
the `blake2` crate) in ChaCha's keystream construction, with a hand-written AVX2 path. It runs **20
rounds**, the same count as ChaCha20. Ranges over three runs on a 2.1 GHz Intel Xeon VM (4 cores,
AVX2 and AVX-512), revision 6a58aa5. The unprocessed output, with the machine, toolchain and revision,
is in [bench/raw/](bench/raw/); `bench/run.sh` reproduces it on your machine.

| Message | HC640v4-Poly1305 | XChaCha20-Poly1305 | v4 / XChaCha |
|---|---|---|---|
| 64 B | 41 MB/s | 38 MB/s | 1.06–1.07× |
| 1 KiB | 513–518 MB/s | 436–440 MB/s | 1.17–1.19× |
| 64 KiB | 1,667–1,675 MB/s | 1,268–1,277 MB/s | 1.31–1.32× |
| 16 MiB | 1,177–1,331 MB/s | 995–1,070 MB/s | 1.18–1.27× |
| raw keystream, 16 MiB | 1,726–1,847 MB/s | 1,797–1,809 MB/s | 0.95–1.02× |

Earlier runs on the same kind of VM gave 0.93–1.32× for the AEAD, so treat differences under about 20%
as noise.

In short, on par with XChaCha20. It processes 128 bytes per 20 rounds of 64-bit ARX, where ChaCha20
processes 64 bytes per 20 rounds of 32-bit ARX. (With 16 rounds, v4 measured 1.05–1.47× XChaCha20; the
extra 4 rounds buy ChaCha20's margin.) The default `cascade-v4` runs XChaCha20 **and** v4, so it's slower than either
alone. Each suite as messages use it (key derivation, every layer, one buffer copy), and a 256 MiB
binary stream through the CLI (encrypt / decrypt):

| Suite | 64 KiB message | 16 MiB message | 256 MiB stream, CLI |
|---|---|---|---|
| `xchacha` (standard only) | 1,132–1,219 MB/s | 535–629 MB/s | 386–415 / 433–466 MB/s |
| `cascade-v4` (default) | 612–697 MB/s | 371–434 MB/s | 294–296 / 327–348 MB/s |
| `hc640v4` (v4 alone, testing) | 1,512–1,609 MB/s | 607–703 MB/s | 386–431 / 493–533 MB/s |
| `cascade` (v3) | 91–95 MB/s | 87–91 MB/s | 74–79 / 77–83 MB/s |
| `hc640` (v3 alone, testing) | 99–103 MB/s | 93–97 MB/s | 84–87 / 86–89 MB/s |

The default costs about 25–30% of the standard-only suite's speed for whole files.

## XHC640-Poly1305 (v3 block cipher) vs XChaCha20-Poly1305

Same machine, revision 6502bfa ([bench/raw/](bench/raw/)):

| Message | XHC640-Poly1305 | XChaCha20-Poly1305 | Gap |
|---|---|---|---|
| 64 B | 4.2–4.3 MB/s | 38 MB/s | 9× |
| 1 KiB | 41–42 MB/s | 425–440 MB/s | 10× |
| 64 KiB | 103–107 MB/s | 1,251–1,279 MB/s | 12× |
| 16 MiB | 101–103 MB/s | 1,094–1,106 MB/s | 11× |

Cipher v3 with AVX2. The raw block cipher runs at about 115–130 MB/s with AVX2 or AVX-512 and 71–79 MB/s
portable. Small messages pay for a per-message key schedule (the subkey) on top of the data. Revision
6502bfa runs that schedule on bitsliced planes throughout and merges the subkey, one-time-key and first
keystream blocks into two cipher calls, which made 64-byte messages 1.9× and 1 KiB messages 1.4× faster
than revision 6a58aa5 with byte-identical output. Through a cipher suite, a message also pays for
the outer key's schedule, since the suite key is derived per message. (v2 was 15.6 MB/s at 64 KiB, 82×
slower than XChaCha20.)

| | XHC640-Poly1305 | XChaCha20-Poly1305 |
|---|---|---|
| Key / nonce / tag | 256 / 192 / 128 bits | 256 / 192 / 128 bits |
| Random nonces safe | yes | yes |
| Constant-time in software | yes (bitsliced) | yes (add-rotate-XOR) |
| Quantum resistance (Grover) | ~128-bit | ~128-bit |
| Speed | **9–12× slower** (v3 + AVX2) | baseline |
| Public cryptanalysis | 3 rounds in our own tests (of 16) | 7 rounds of 20 in the best published attacks, after 15+ years |
| Standards | none | IETF draft, RFC 8439 base, used by WireGuard, TLS, age |

**What it would take to actually replace XChaCha20-Poly1305:**
1. **Speed.** v3 removed the per-round transposes and shrank the S-box circuit (4× faster). What's
   left is structural: an 8-bit S-box SPN in portable code tops out around 50–200 MB/s, and small
   messages pay for two key schedules. Matching ChaCha would take an add-rotate-XOR design, which is a
   different cipher. AVX2 is done (1.7× on the block cipher). AVX-512 (32 blocks per pass, 512-bit
   registers) is implemented and tested, but on the Intel Xeon it was measured on it ran no faster than
   AVX2 (104 vs 103 MB/s for the block cipher). 512-bit integer ops issue on fewer ports there and can
   lower the clock. So it's opt-in with `HC640_AVX512=1`, for CPUs with full-width 512-bit units.
2. **Independent cryptanalysis**, published and lasting years.
3. **Standardization.**

## Security notes

- **Cascade (default): an attacker must break both ciphers.** Secrecy holds if either XChaCha20 or
  HC640 holds. Tamper detection requires forging both tags. Tests simulate a total break of each cipher
  (handing the attacker that layer's key) and confirm the other layer still rejects forgeries.
  Cost: +16 bytes per message and ~10% speed vs HC640 alone.
- **`--suite hc640`: integrity depends on HC640.** Poly1305's one-time key comes from the HC640 keystream,
  as in ChaCha20-Poly1305, so a break in HC640 breaks both secrecy and tamper detection.
- **Post-quantum:** symmetric parts give ~128-bit security against Grover. The public-key layer is the
  ML-KEM-1024 + X25519 and ML-DSA-65 + Ed25519 hybrid; breaking it means breaking both halves.
- **Size:** a post-quantum message carries ~1,440 glyphs of overhead (the ML-KEM-1024 ciphertext is 1,568 bytes).
  A signature adds ~2,975 more. With a shared key the overhead is ~42 glyphs.
- **Trust:** a signature proves who holds the `.sec`, not that the `.pub` you have is theirs. Run
  `hc640 verify` on a live call or in person. A voice you can't recognise, or text chat, proves nothing.
  The trusted-keys file is local and plain text: anyone who can write to your account can add to it.
- **Fixed in format v8:** fingerprints used to cover only the signing keys, so the encryption half of a `.pub`
  could be swapped without changing the fingerprint. They now cover the whole key, and a regression test checks it.
- **Constant-time:** by construction, checked with a dudect-style timing test on the portable, AVX2 and
  AVX-512 paths (3 runs each, all |t| < 4.5). That test is not proof; re-check on each platform. (An earlier
  version of the test prepared its two input classes differently and reported a false leak of about 3 ns
  in 1,800 ns. Inputs are now prepared identically.)
- **Cryptanalysis:** round 1 found two flaws (weak mixing layer, weak key schedule); both are fixed.
  Cipher v3 (speed redesign) uses a wide-trail MixColumns layer. The best generic attack reaches
  3 of 16 rounds (v3 has AES's 3-round integral property). Every 4-round trail is proven by SAT solver
  to have ≥ 25 active S-boxes, so single trails are out of reach after 4 rounds.
  See [docs/CRYPTANALYSIS.md](docs/CRYPTANALYSIS.md).

## Fuzzing

Twelve libFuzzer targets in `fuzz/` cover every parser of untrusted input: message text and raw message bytes,
glyph decoding, public and secret key files (including the protected-file parser), the XHC640-Poly1305 and
cascade AEADs, pairing invitations and records, typed words, binary streams, batch frames, and epoch-key bundles. Besides "must not crash", the targets check
properties: seal→open round-trips, a flipped byte is always rejected, a random tag is never accepted, a failed
open leaves the buffer untouched, and anything that parses re-serialises identically.

```sh
cargo run --release --example gen_fuzz_corpus           # seed inputs (valid messages, keys, invites)
cd fuzz && cargo +nightly fuzz run -O message_text corpus/message_text -- -max_total_time=600
```

The first 60-second run found two real bugs, both fixed with regression tests and kept in the corpus:
1. **Crash on non-ASCII input:** typing a word like `abc€` into `verify`, `challenge` or `respond` panicked
   (a byte slice fell inside a multi-byte character).
2. **Glyph decoder malleability:** out-of-range glyph values were accepted, so two different glyph sequences
   could decode to the same bytes. Pasted text couldn't trigger it, but any library caller could.

A second run of ~18.6 million executions (150 s per target) found nothing more. That's a smoke test, not a
guarantee: serious projects fuzz continuously for days, as OSS-Fuzz does.

## Test vectors

`tests/kat.rs` checks every standard primitive HC640 uses against published vectors: 2,381 Wycheproof
cases (X25519, XChaCha20-Poly1305, ML-KEM-1024 keygen/encaps/decaps, Ed25519, ML-DSA-65 and ML-DSA-87
sign/verify, HMAC-SHA256) plus RFC/FIPS vectors for SHA-256, X25519, Poly1305, Argon2id and Ed25519, NIST
ACVP vectors for SLH-DSA-SHAKE-256s and the official FrodoKEM-1344-SHAKE known-answer tests. It also checks
HC640's own policy on the hostile cases. That found one gap, now fixed: `.pub` files with a low-order
X25519 key used to load, and only failed at encryption time. Sources and SHA-256s: `tests/vectors/README.md`.

## Known gaps

- Text-form messages (glyph/ASCII) are still held in memory; use `--style binary` for large files.
- No hardware key storage (DataLock has PKCS#11; TPM is a design target there too).
- Memory wiping is best effort: copies the compiler or OS makes (swap, registers) aren't covered.
- No independent security audit yet.
- HC640's cipher (v3, AVX2) is 13–15× slower than ChaCha20. Matching it would need a different kind of cipher.
- Cipher v3 can't open files made with v2 (messages, streams, protected keys, pairing records).

## License

HC640 is released under the [MIT License](LICENSE). Third-party material keeps its own terms:
- Wycheproof test vectors (`tests/vectors/wycheproof/`): Apache-2.0, see the LICENSE in that directory.
- The word list (`data/hc640_words.txt`): derived from the Monero project's English word list,
  BSD-3-Clause, see `data/hc640_words.LICENSE`.
