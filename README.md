# H-Code Encryption — HC640

> **Experimental side project.** HC640 is a home-grown cipher that has not been cryptanalyzed.
> Do not use it to protect real data.

## Design

| Layer | Choice |
|---|---|
| Block cipher | 16-round substitution-permutation network, 128-bit block, 256-bit key |
| S-box | GF(2^8) inverse + affine map, constant `0xC5`; computed bitsliced (no tables), 8 blocks at a time |
| Permutation | byte `i` ← byte `5i mod 16` (each word gets one byte from every word) |
| Mix | invertible rotate-XOR across four 32-bit words, 2 passes (byte branch number 8, proven) |
| Key schedule | 256-bit Feistel; round function = 2 key-less HC640 rounds + constant |
| Mode | CTR: 96-bit random nonce + 32-bit counter |
| Tamper detection | Encrypt-then-MAC, HMAC-SHA256 (32-byte tag), checked before decrypting |
| Password keys | Argon2id, 64 MiB, 3 passes, random 16-byte salt; params stored in the message |
| Post-quantum public keys | Hybrid ML-KEM-768 (FIPS 203) + X25519, secrets combined with HMAC-SHA256 |
| Signatures | Hybrid ML-DSA-65 (FIPS 204) + Ed25519, both must verify; sign-then-encrypt, bound to the envelope |
| Subkeys | enc and MAC keys derived from the master key via HMAC-SHA256 |
| Output | 640 hieroglyphs (U+13000–U+1327F), 8 bytes → 7 glyphs (9.14 bits/glyph) |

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
$B pq-keygen alice                                   # alice.pub (share) + alice.sec (keep private)
echo "hello" | $B encrypt --to alice.pub > msg.txt
$B decrypt --identity alice.sec < msg.txt

# Signed (Alice signs, Bob checks it came from Alice)
echo "hello" | $B encrypt --to bob.pub --sign alice.sec > msg.txt
$B decrypt --identity bob.sec --from alice.pub < msg.txt
$B fingerprint alice.pub     # compare with Alice in person / by phone before trusting her .pub
```

`--password-file PATH` reads the password from a file, for scripts. There is no
`--password VALUE` flag on purpose: command-line arguments leak into shell history and `ps`.

## Post-quantum status

- Symmetric parts (256-bit HC640 key, HMAC-SHA256, Argon2id) are already quantum-resistant:
  Grover's algorithm cuts a 256-bit key to ~128-bit strength, still out of reach.
- Public-key mode uses a hybrid: ML-KEM-768 *and* X25519. Breaking it takes breaking both.
- Cost: a post-quantum message carries ~1050 extra glyphs (the 1088-byte ML-KEM ciphertext).
- Signatures: hybrid ML-DSA-65 + Ed25519. A forger must break both.
- Cost: a signature adds ~2,975 glyphs (ML-DSA-65 signatures are 3,309 bytes). A signed post-quantum
  "hi" is ~4,000 glyphs vs ~1,030 unsigned and 49 with a shared key.
- Trust: a signature proves the message came from whoever holds that `.sec`. It can't prove the
  `.pub` you have is really theirs. Check the fingerprint with them directly.
- Old `HC640-*-1` key files still encrypt/decrypt but can't sign; make new keys with `pq-keygen`.

## Known gaps

- Tamper detection uses HMAC-SHA256, not a homemade MAC, so integrity holds even if the HC640 cipher is weak. Secrecy still rests on HC640.

- Password strength is on you: Argon2id slows guessing, it can't save a weak password.
- Constant-time by construction (no tables, no secret-dependent branches or indices), checked with a
  dudect-style timing test (`cargo run --release --example bench`). The Rust compiler gives no formal
  guarantee, and that test is not proof; re-check on each platform you care about.
- Speed: ~15 MB/s CTR (was ~80 MB/s with lookup tables). That's the usual cost of software constant-time.
- Cryptanalysis round 1 found two flaws (weak mixing layer, weak key schedule); both are fixed. Current
  margin: best attack found reaches 3 of 16 rounds (a theoretical linear distinguisher), and single
  trails over 6+ rounds are provably out of reach. See [docs/CRYPTANALYSIS.md](docs/CRYPTANALYSIS.md).
