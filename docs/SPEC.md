# XHC640-Poly1305 — specification v1 (HC640 cipher v3)

Status: experimental. The test `aead::tests::matches_spec_from_raw_primitives` rebuilds
this construction from `HC640.encrypt_block` and one-shot Poly1305 and checks it against the
implementation, so this document and the code cannot drift apart.

## Parameters

| | |
|---|---|
| Key `K` | 32 bytes |
| Nonce `N` | 24 bytes. Must never repeat under one key; may be random (collision ~q²/2^193) |
| Associated data `A` | any length (authenticated, not encrypted) |
| Tag | 16 bytes |
| Max plaintext | (2^56 − 2) × 16 bytes |

`E_k(x)` is HC640 (16 rounds, 128-bit block) under 256-bit key `k`.

## Algorithm

```
1. Subkey (HHC640)
     K' = E_K(N[0..15] || 0x01) || E_K(N[0..15] || 0x02)          32 bytes

2. Counter blocks under K'
     B(i) = N[15..24] || I2OSP(i, 7)                              9 + 7 = 16 bytes, big-endian counter

3. One-time Poly1305 key
     otk = E_K'(B(0)) || E_K'(B(1))                               32 bytes (r || s)

4. Encrypt
     C = P XOR (E_K'(B(2)) || E_K'(B(3)) || ...)                  truncated to |P|

5. Tag (RFC 8439 §2.8 layout)
     T = Poly1305(otk, A || pad16(A) || C || pad16(C) || LE64(|A|) || LE64(|C|))
```

Decryption recomputes `T` and compares it in constant time **before** decrypting. On failure,
no plaintext is released and the buffer is left unchanged.

## Known-answer vector

```
K   = 000102...1f
N   = 404142...57
A   = "HC640"
P   = "In the beginning was the Word"
C   = b3955f26749bc976c21d1a59cfdc07aceafd1a8d0652f704edca0cd008
T   = 72954081daa12a647823163ac85115dc
```

## Security argument (informal)

The same reduction as XChaCha20-Poly1305:

- **HHC640 is a PRF on 120-bit inputs** if HC640 is a PRP (PRP/PRF switching, ≤ q²/2^129).
- **The inner stream is a PRF** under an independent-looking subkey K'.
- **Poly1305 with a fresh one-time key per message** is a δ-universal authenticator. Forgery
  probability is ≤ 8⌈L/16⌉/2^106 per attempt for messages of L bytes.

So confidentiality and integrity reduce to **HC640 being a secure PRP**. That is the unproven
assumption. See `CRYPTANALYSIS.md`.

## Use inside HC640 messages (format v7)

```
A = message header (version || kdf || kdf params || nonce || suite)

suite 1 (hc640):    k_h = HMAC-SHA256(master, "HC640 v7 xhc640-poly1305")
                    out = XHC640-Poly1305(k_h, nonce, A, payload)

suite 2 (cascade):  k_x = HMAC-SHA256(master, "HC640 v7 xchacha20-poly1305")
                    k_h = HMAC-SHA256(master, "HC640 v7 xhc640-poly1305")
                    mid = XChaCha20-Poly1305(k_x, nonce, A, payload)       ct || tag_x
                    out = XHC640-Poly1305 (k_h, nonce, A, mid)             ct' || tag_h
```

Opening checks `tag_h`, then `tag_x`, each before its layer decrypts. Reusing the nonce across
the two layers is safe because the keys are independent. The suite byte is part of `A`, so a
cascade message can't be relabelled as single-layer.
