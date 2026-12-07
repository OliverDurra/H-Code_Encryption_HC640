# HC640 formats — byte-level reference

All integers are big-endian unless marked LE. `||` is concatenation. `HMAC(k, m)` is HMAC-SHA256.
Lengths are in bytes. `reference/python/hc640_ref.py` implements the encryption layers from this
document and the two specs ([SPEC.md](SPEC.md) for v3, [SPEC-v4.md](SPEC-v4.md) for v4), and checks
them against `tests/vectors/hc640/*.json`.

## 1. Primitives

| Name | Definition |
|---|---|
| HC640 v3 | 16-round SPN block cipher (128-bit block, 256-bit key): `src/cipher.rs`, [CRYPTANALYSIS.md](CRYPTANALYSIS.md) round 5 |
| XHC640-Poly1305 | v3 in the XChaCha20-Poly1305 construction: [SPEC.md](SPEC.md) |
| HC640 v4 / HC640v4-Poly1305 | 20-round ARX stream cipher and AEAD: [SPEC-v4.md](SPEC-v4.md) |
| XChaCha20-Poly1305 | draft-irtf-cfrg-xchacha, 24-byte nonce |
| ML-KEM-1024, ML-DSA-65 | FIPS 203, FIPS 204 |
| FrodoKEM-1344-SHAKE | FrodoKEM specification (ISO version, with salt), category 5; agile keys only |
| X25519, Ed25519 | RFC 7748, RFC 8032 (`verify_strict`) |
| Argon2id | RFC 9106, version 0x13, 32-byte output |

## 2. Cipher suites (the AEAD layer inside messages and streams)

Input: a 32-byte `master` key, a 24-byte `nonce`, associated data `A`, and plaintext `P`.

```
k_h = HMAC(master, "HC640 v7 xhc640-poly1305")
k_x = HMAC(master, "HC640 v7 xchacha20-poly1305")
k_4 = HMAC(master, "HC640 v7 hc640v4-poly1305")
k_s = HMAC(master, "HC640 v7 xchacha20-poly1305 standalone")

suite 1 (hc640):       out = XHC640-Poly1305(k_h, nonce, A, P)                          = C || T
suite 2 (cascade):     M = XChaCha20-Poly1305(k_x, nonce, A, P)                         = C1 || T1
                       out = XHC640-Poly1305(k_h, nonce, A, M)                          = C2 || T2
suite 3 (hc640v4):     out = HC640v4-Poly1305(k_4, nonce, A, P)
suite 4 (cascade-v4):  M = XChaCha20-Poly1305(k_x, nonce, A, P)
                       out = HC640v4-Poly1305(k_4, nonce, A, M)                          (default)
suite 5 (xchacha):     out = XChaCha20-Poly1305(k_s, nonce, A, P)                       (standard only)
```

Opening checks the outer tag, then the inner tag, each before that layer decrypts. Suite 5 uses no
home-grown cipher; its key label differs from the cascades' inner key, so a cascade's inner layer is
never a valid suite-5 message under the same master key. Suites 1 and 3 rest on a home-grown cipher
alone; the CLI warns when encrypting with them and when decrypting data sealed with them.

## 3. Message (format version 11)

```
header = version (1) = 0x0B || kdf (1) || kdf params || nonce (24) || suite (1) || plane (1)
mkey   = HMAC(master, "HC640 plane v1" || plane)
body   = suite_seal(mkey, nonce, A = header, payload)
message = header || body
```

`plane` is a color-coded traffic zone: 0 none, 1 Blue, 2 Red, 3 Yellow, 4 Purple, 5 Green. Readers
reject other values. Each plane derives an independent key from the same secret, and the plane byte
is also in the associated data, so relabelling a message to another plane fails authentication. A
reader may demand a plane (`--plane`); a message for any other plane, including 0, is then refused
after authentication. Planes are key separation, not extra encryption layers.

### 3.1 Key setup (`kdf` byte)

| kdf | Params | master key |
|---|---|---|
| 0 raw key | none | the 32-byte key |
| 1 password | m_cost KiB (u32) \|\| t_cost (u32) \|\| lanes (1) \|\| salt (16) | Argon2id(password, salt, m, t, lanes). Readers refuse m > 1 GiB, t > 16, lanes > 16. |
| 2 public key | eph_x25519 (32) \|\| mlkem_ct (1568) | hybrid secret (§3.2) |
| 3 multi-recipient | count (1..64) \|\| file_id (16) \|\| count × stanza (1664) | random file key (§3.3) |
| 4 epoch key | epoch_id (16) \|\| eph_x25519 (32) \|\| mlkem_ct (1568) | hybrid secret to the epoch key (§7) |
| 5 agile key | n (1) \|\| ids (n) \|\| ct_1 \|\| … \|\| ct_n | agile secret (§3.2.1) |

### 3.2 Hybrid KEM (ML-KEM-1024 + X25519)

```
recipient public: x_pub (32), ek (1568)
sender: e random; eph = X25519(e, 9); ss_x = X25519(e, x_pub), reject if all zero
        (ct, ss_m) = ML-KEM-1024.Encaps(ek)
secret = HMAC("HC640 v4 hybrid", ss_m || ss_x || ct || eph || x_pub)
```

All five inputs are fixed length (32, 32, 1568, 32, 32). Hashing the ML-KEM ciphertext `ct` makes
this the generic parallel combiner (Giacon–Heuer–Poettering, PKC 2018): IND-CCA if either KEM is,
with HMAC-SHA256 modelled as a random oracle. Format 9 / stream 2 used the X-Wing shape without `ct`;
that relied on ML-KEM's C2PRI property, which X-Wing proves only for ML-KEM-768 with SHA3-256.

#### 3.2.1 Agile KEM (crypto agility)

Used automatically when the recipient's public key is an agile key (§5). The key names its KEM set;
the sender must use exactly that set.

| ID | KEM | public key | ciphertext | shared secret |
|---|---|---|---|---|
| 1 | X25519 (ciphertext = ephemeral public key; all-zero secret rejected) | 32 | 32 | 32 |
| 2 | ML-KEM-1024 | 1568 | 1568 | 32 |
| 3 | FrodoKEM-1344-SHAKE (mu, salt random) | 21520 | 21696 | 32 |
| 4 | reserved (see below). Readers refuse it. | | | |

A set is 2..8 distinct IDs in ascending order with at least one post-quantum KEM (any ID but 1).

**ID 4 names exactly one algorithm:** HQC-256 (NIST security category 5) with the parameters and the
public key, ciphertext and shared-secret encodings of the **final** FIPS 207. It is not assigned to any
earlier HQC: not the round-4 submission (v5.0 or v5.1) and not a FIPS 207 draft. If an earlier version
is ever supported, it gets a new ID. When FIPS 207 is published, this row is filled in with its sizes
and the document's DOI, and support lands only with: the official known-answer tests, NIST ACVP vectors
once they exist, tests of every malformed length, a fuzz target for the decoder, and the Lean registry
and differential test updated to match. IDs in this table and in the signature table (§3.4.1) are never reused
or reassigned.

```
header = n || ids || ct_1 || ... || ct_n                       (in ID order)
R      = SHA-256("HC640 agile recipient v1" || pk_1 || ... || pk_n)
secret = HMAC("HC640 agile hybrid v1", n || ids || ss_1 || ... || ss_n || ct_1 || ... || ct_n || R)
```

Every length is fixed by its ID, so the encoding is unambiguous. This is the generic parallel combiner
(§3.2) over n KEMs: the secret holds if any one component holds. A reader refuses a header whose set
differs from its key's, unknown or reserved IDs, and any length mismatch. An agile key can't be one
of several recipients (kdf 3); the writer refuses rather than drop components.

### 3.3 Multi-recipient stanza i (0-based)

```
stanza_i   = eph_i (32) || mlkem_ct_i (1568) || wrapped (64)
wrap_key_i = HMAC(secret_i, "HC640 multi wrap v1" || file_id || count || i)    (count, i: 1 byte each)
wrapped    = suite_seal(suite 2, wrap_key_i, nonce = 0^24, A = "HC640 stanza v1" || file_id || count || i, file_key)
```

Readers try every stanza with every key they hold. Stanzas carry no recipient identifier.

### 3.4 Payload

```
unsigned: 0x00 || message
signed:   0x01 || fp (32) || ed25519_sig (64) || mldsa65_sig (3309) || message
signed_data   = header || fp || message
ed25519_sig   = Ed25519.Sign("HC640 v4 signature" || signed_data)
mldsa65_sig   = ML-DSA-65.Sign(signed_data, context = "HC640 v4 signature")   (deterministic)
```

Both signatures must verify. `fp` is the signer's fingerprint (§6). Because `header` includes the KEM
ciphertext, re-encrypting a signed payload to someone else breaks the signature.

#### 3.4.1 Agile signatures (K2 keys)

```
signed:   0x02 || agile block || message
agile block = fp (32) || m (1) || ids (m) || sig_1 || .. || sig_m      (ids ascending; lengths fixed by ID)
T           = fp || m || ids || signed_data
Ed25519     : Ed25519.Sign("HC640 agile signature v1" || T)
ML-DSA-*    : ML-DSA.Sign(T, context = "HC640 agile signature v1")      (deterministic, FIPS 204)
SLH-DSA     : SLH-DSA.Sign(T, context = "HC640 agile signature v1")     (deterministic, FIPS 205)
```

| ID | Algorithm | Signature | Public key | Seed it adds to a key |
|---|---|---|---|---|
| 1 | Ed25519 | 64 | 32 | none (identity's own) |
| 2 | ML-DSA-65 | 3309 | 1952 | none (identity's own) |
| 3 | ML-DSA-87 | 4627 | 2592 | 32 (FIPS 204 ξ) |
| 4 | SLH-DSA-SHAKE-256s | 29792 | 64 | 96 (SK.seed ‖ SK.prf ‖ PK.seed) |

A set has 2..8 distinct IDs, at least one post-quantum (not 1). The verifier requires the block's
`m || ids` to equal the signer key's set, the block length to be exactly what that set implies, and
**every** component to verify. The block names its own set, so a reader can find where the message
starts without the signer's key (it then reports the signer unverified).

### 3.5 Text forms

- **Glyph text:** `"HC640:"` followed by glyphs. A 1-byte pad count `p` (0..7) is prepended and `p`
  zero bytes are appended so the length is a multiple of 8. Each 8 bytes, read as a big-endian u64,
  becomes 7 base-640 digits (most significant first). Digit d is the character U+13000 + d.
  Readers reject digits ≥ 640, groups ≥ 2^64, non-zero padding, and p ≥ 8.
- **ASCII:** `"HC640A:"` followed by Base64url (no padding) of the message bytes, in 76-column lines.
  Readers ignore whitespace.

## 4. Stream (binary, version 4)

```
header = "HC640STR" || 0x04 || kdf || kdf params || nonce_prefix (16) || suite (1) || chunk_log2 (1) || signed (1) || plane (1)
         [|| m || ids (m)]   when signed = 2 (agile signer): fixes the trailer length before any chunk
H      = SHA-256(header);  k = HMAC(master, "HC640 stream v2" || plane)
chunk i = suite_seal(suite, k, nonce = nonce_prefix || u64(i), A = H || u64(i) || flag, data_i)
  flag = 0 (more), 1 (last data chunk); data chunks are exactly 2^chunk_log2 bytes except the last (0..=)
trailer (if signed) = suite_seal(suite, k, nonce_prefix || u64(n), H || u64(n) || 0x02, signature block)
  signature block = fp || ed25519 || mldsa65 over  header || fp || SHA-256(entire plaintext)
                    (signed = 2: the agile block of §3.4.1 over the same data)
```

A reader demanding a plane checks it before writing any plaintext.

`chunk_log2` is 10..24 (default 16). The last data chunk is the one that ends at EOF, or right before
the trailer.

## 5. Keys

```
public key file  = "HC640-PUBLIC-3:" hex( x25519_pub (32) || mlkem_ek (1568) || ed25519_pub (32) || mldsa65_pub (1952) )
secret (plain)   = "HC640-SECRET-3:" hex( x25519 (32) || mlkem_seed d||z (64) || ed25519_seed (32) || mldsa65_seed (32) )
secret (protected) = "HC640-SECRET-5:" base64url( m (u32) || t (u32) || lanes (1) || salt (16) || nonce (24) || suite=2 (1)
                     || suite_seal(2, Argon2id(passphrase, salt, m, t, lanes), nonce, A = prefix || preceding bytes, secret (160)) )
                     Readers refuse m < 19 MiB or t < 2.
agile public (K2) = "HC640-PUBLIC-K2:" hex( public key fields above || 0xA2 || n || kem ids || m || sig ids
                                      || extra KEM public keys || extra signature public keys )
agile secret (K2) = "HC640-SECRET-K2:" hex( secret fields above || 0xA2 || n || kem ids || m || sig ids
                                      || extra KEM seeds || extra signature seeds )
                    extra = components beyond the identity's own X25519, ML-KEM, Ed25519 and ML-DSA-65
                    keys, each in ID order: FrodoKEM pk (21520) / seed s||seedSE||z (112);
                    ML-DSA-87 pk (2592) / seed (32); SLH-DSA-SHAKE-256s pk (64) / seed (96).
                    All regenerated from the seeds on use.
agile (K1, read-only) = "HC640-PUBLIC-K1:" / "HC640-SECRET-K1:" hex( fields above || n || kem ids || extra KEM parts )
                    The pre-K2 agile key: no signature set, signs like a classic key (§3.4).
                    Protected form (either): as above with the longer secret; its first tail byte
                    (0xA2, or n = 2..8 for K1) says which. A loaded key must match its prefix.
storage_key(label) = HMAC(secret bytes (all of them, agile tail included), label)       (labels: "HC640 pair store v1", "HC640 epoch store v1")
```

Readers reject low-order X25519 points and ML-KEM keys that fail the FIPS 203 modulus check.

## 6. Fingerprints and spoken words

```
fp = SHA-256("HC640 fingerprint v2" || x25519_pub || mlkem_ek || ed25519_pub || mldsa65_pub)
fp = SHA-256("HC640 fingerprint agile v1" || x25519_pub || mlkem_ek || ed25519_pub || mldsa65_pub || n || ids || extra pks)   (K1 keys)
fp = SHA-256("HC640 fingerprint agile v2" || x25519_pub || mlkem_ek || ed25519_pub || mldsa65_pub || K2 tail)   (K2 keys: both sets and every extra pk)
glyphs: v = u128 big-endian from fp[0..16]; for i in 0..n: d_i = v mod 640, v = v div 640
words:  d_i -> line d_i of data/hc640_words.txt (SHA-256 f4a938f9...8073)
display 8 glyphs (74.6 bits); --long 12 (111.9 bits)
challenge = words 1-4, countersign = words 5-8
```

## 7. Epoch keys (forward secrecy)

```
bundle = "HC640-EPOCH-2:" base64url( epoch_id (16) || not_before (u64) || not_after (u64)
         || x25519_pub (32) || mlkem_ek (1568) || u32(len) || identity public key raw (len) || signature block )
signature block (the identity's own kind, §3.4 or §3.4.1) over "HC640 epoch v2" || everything before it
Still read: "HC640-EPOCH-1:" with a fixed 3584-byte classic identity, signed over "HC640 epoch v1".
stored secret = "HC640-EPOCH-SECRET-2:" base64url( epoch_id || not_after || nonce (24)
                || suite_seal(2, storage_key("HC640 epoch store v1"), nonce, A = prefix || epoch_id || not_after, x25519 || mlkem_seed) )
```

Senders verify the signature, require `not_before − 600 s ≤ now < not_after`, and apply the identity's
trust state. Owners delete stored secrets once `not_after + keep_days` has passed.

```
revocation = "HC640-REVOKE-1:" base64url( kind (1) || issued (u64) || target (16)
             || u32(len) || identity public key raw (len) || signature block )
signature block (the identity's own kind) over "HC640 epoch revoke v1" || everything before it
kind 1: revoke the epoch with epoch_id = target
kind 2: revoke every epoch of this identity with not_before < issued      (target must be all zero)
kind 3: revoke the identity itself, its epochs and its long-term key      (target must be all zero)
```

Senders keep a local, append-only state file (`epoch-state`, next to the trust file):

```
seen <fp> <not_before> <epoch_id>    revoke-epoch <fp> <epoch_id>
revoke-before <fp> <issued>          revoke-identity <fp>
```

Before encrypting to a bundle, a sender refuses it if a revocation covers it or if its `not_before`
is older than the newest epoch already seen for that identity (rollback); otherwise it records the
bundle as seen. An identity revoked with kind 3 is also refused as a long-term `.pub` recipient, and its
signatures are reported as REVOKED. Revocations never expire.

## 8. Pairing (live challenge-response)

```
h(k, parts...) = HMAC(k, for each part: u32(len) || part)
invite (sent once, inside a signed kdf-2 message) = "HC640-PAIR-1" || pair_id (16) || secret (32)
                                                    || created (u64) || expires (u64) || initiator_fp || responder_fp
challenge c = 4 random glyph indices; bytes(c) = u16 each, big-endian
answer      = glyphs_of(h(h(secret, "HC640 live answer key v1"), pair_id, responder_fp, bytes(c)), 4)
duress key  = h(secret, "HC640 duress key v1", responder_fp)
duress ans  = glyphs_of(h(duress_key, "HC640 live duress v1", pair_id, bytes(c)), 4)
record file: "N:" base64url(nonce || suite_seal(2, storage_key("HC640 pair store v1"), nonce,
                A = "HC640 pair record v2" || name || 0x00 || "N", pair_id || secret || created || expires || me || peer))
             "D:" base64url(m || t || lanes || salt || nonce || suite_seal(2, Argon2id(duress passphrase, ...), nonce,
                A = "HC640 pair record v2" || name || 0x00 || "D" || params, pair_id || duress_key || expires || me))
```

## 9. Trust file

Plain text, one key per line: `<fingerprint hex> <label>` (verified in person), or
`<fingerprint hex> !COMPROMISED <label>` (duress received). The compromise flag wins.

## 10. Batch (many messages, one key setup), version 1

One frame per text line: `"HC640BA:"` + Base64url, or `"HC640B:"` + glyphs (§3.5 encoding).

```
OPEN    = 'O' || 0x01 || kdf || kdf params || batch_id (16) || suite (1) || plane (1) || signed (1)
          signed: 0 none, 1 classic block (§3.4), 2 agile block (§3.4.1, self-describing)
H       = SHA-256(OPEN)
k       = HMAC(master, "HC640 batch v1" || plane || H)
DATA_i  = 'D' || u64(i) || suite_seal(suite, k, nonce = batch_id || u64(i), A = H || 'D' || u64(i), msg_i)
E_0     = SHA-256("HC640 batch chain v1" || OPEN);  E_{i+1} = SHA-256(E_i || DATA_i)
CLOSE   = 'C' || u64(n) || suite_seal(suite, k, nonce = batch_id || u64(n), A = H || 'C' || u64(n),
          E_n || [signature block over "HC640 batch close v1" || OPEN || u64(n) || E_n])
```

`kdf` and its params are exactly as in §3.1, so key setup (Argon2id, or the hybrid KEM) runs once
per batch. OPEN is not authenticated on its own: any change to it changes `k`, and no later frame
opens.

Readers must:
- reject a DATA or CLOSE frame whose index is below the next expected one (replay or reordering);
- open every frame before acting on it;
- count a skipped index as missing; a batch with missing frames never verifies;
- reject any frame after CLOSE.

CLOSE verifies only if:
- its `n` equals the number of frames received;
- nothing is missing;
- `E_n` matches the reader's own chain;
- if signed, the signature verifies.

Replay of a whole batch across sessions needs reader state, for example remembering seen `batch_id`s.
