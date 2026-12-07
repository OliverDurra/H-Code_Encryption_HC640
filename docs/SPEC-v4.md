# HC640 v4 (ARX stream cipher) and HC640v4-Poly1305 — specification v2 (20 rounds)

Status: experimental. Reference: `src/v4.rs`. The test `g_and_rounds_are_blake2b` proves the core
permutation is BLAKE2b's: computing BLAKE2b-512("") with v4's code matches the `blake2` crate.

## Design rationale

HC640 v4 is built from the most-studied 64-bit ARX parts rather than new constants:

| Part | Choice | Source |
|---|---|---|
| State | 16 × 64-bit words (1024 bits), 4×4 | BLAKE2b |
| G | BLAKE2b's G, no message words; rotations 32, 24, 16, 63 | BLAKE2b (2012) |
| Rounds | **20**, alternating column / diagonal (v1 had 16) | ChaCha's structure; ChaCha20's margin |
| Mode | counter-mode keystream with feed-forward | ChaCha |
| Nonce | 192 bits, native | — |

In short: the BLAKE2b permutation in ChaCha's keystream construction.

## Block function

```
row 0: C0 C1 C2 C3     "HC640 v4 ARX 1024-bit keystream" as little-endian u64 (last byte 0x00)
row 1: k0 k1 k2 k3     key, 32 bytes, little-endian u64
row 2: n0 n1 n2 ctr    nonce, 24 bytes, little-endian u64; 64-bit block counter
row 3: D0 D1 D2 D3     floor(frac(sqrt(p)) * 2^64) for p = 23, 29, 31, 37

C = 3476203034364348 3230312058524120 656b207469622d34 006d616572747379
D = cbbb9d5dc1059ed8 629a292a367cd507 9159015a3070dd17 152fecd8f70e5939

G(a,b,c,d):  a += b; d = (d ^ a) >>> 32;  c += d; b = (b ^ c) >>> 24;
             a += b; d = (d ^ a) >>> 16;  c += d; b = (b ^ c) >>> 63;
round r (r = 0..19): r even: G(0,4,8,12) G(1,5,9,13) G(2,6,10,14) G(3,7,11,15)
                     r odd:  G(0,5,10,15) G(1,6,11,12) G(2,7,8,13) G(3,4,9,14)
output = (state after 20 rounds) + (initial state), word-wise mod 2^64, 128 bytes little-endian
```

## HC640v4-Poly1305 (RFC 8439 layout)

```
otk = block(key, nonce, 0)[0..32]
C   = P XOR (block(key, nonce, 1) || block(key, nonce, 2) || ...)
T   = Poly1305(otk, A || pad16(A) || C || pad16(C) || LE64(|A|) || LE64(|C|))
```

The tag is verified in constant time before decryption, and a failed open leaves the buffer
unchanged. Limits: 2^64 − 1 blocks (2^71 bytes) per (key, nonce). Random 192-bit nonces are safe.

## Known-answer vectors

```
key = 000102...1f   nonce = 404142...57
block(key, nonce, 0)[0..32] = ada0b1245e625d6e1c1e26879dca082a9fd5df7d32a0ef4bfb285fbdba862d50
seal(aad = "HC640", "In the beginning was the Word"):
  C = efcc5962b69d9c2424a95a474249fefc868208c7bc25016ce3c88be9bd
  T = dc388c92a03a1afe2b070f4228931d15
```

## Use in HC640 messages

| Suite byte | Name | Construction |
|---|---|---|
| 3 | `hc640v4` | HC640v4-Poly1305 under k_4 = HMAC-SHA256(master, "HC640 v7 hc640v4-poly1305") |
| 4 | `cascade-v4` (**default**) | XChaCha20-Poly1305 (k_x) inside HC640v4-Poly1305 (k_4) |

The suite byte is authenticated, so a cascade-v4 message can't be relabelled as another suite (tested).
Suite 5 (`xchacha`) uses XChaCha20-Poly1305 alone and no HC640 cipher ([FORMAT.md](FORMAT.md) §2).
