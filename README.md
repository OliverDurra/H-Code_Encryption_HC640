# H-Code Encryption — HC640

> **Experimental side project.** HC640 is a home-grown cipher that has not been cryptanalyzed.
> Do not use it to protect real data.

## Design

| Layer | Choice |
|---|---|
| Block cipher | 16-round substitution-permutation network, 128-bit block, 256-bit key |
| S-box | GF(2^8) inverse + affine map, constant `0xC5` |
| Permutation | byte `i` ← byte `5i mod 16` (each word gets one byte from every word) |
| Mix | invertible rotate-XOR across four 32-bit words |
| Key schedule | chained, S-box-nonlinear update of 8 key words per round |
| Mode | CTR: 96-bit random nonce + 32-bit counter |
| Tamper detection | Encrypt-then-MAC, HMAC-SHA256 (32-byte tag), checked before decrypting |
| Keys | enc and MAC keys derived from the master key via HMAC-SHA256 |
| Output | 640 hieroglyphs (U+13000–U+1327F), 8 bytes → 7 glyphs (9.14 bits/glyph) |

## Usage

```sh
cargo build --release
K=$(./target/release/hc640 keygen)
echo "hello" | ./target/release/hc640 encrypt --key $K              > msg.txt
echo "hello" | ./target/release/hc640 encrypt --key $K --style html > msg.html
./target/release/hc640 decrypt --key $K < msg.txt
```

## Known gaps

- Tamper detection uses HMAC-SHA256, not a homemade MAC, so integrity holds even if the HC640 cipher is weak. Secrecy still rests on HC640.

- No password KDF; keys are raw 256-bit hex.
- Not constant-time (table S-box lookups).
- Formal testing (avalanche, NIST STS, differential/linear on reduced rounds) is still to do.
