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
| Output | 640 hieroglyphs (U+13000–U+1327F) × 5 colors = 3200 symbols, 7 bytes → 5 symbols |

Colors: red `r`, orange `o`, yellow `y`, green `g`, blue `b`.

## Usage

```sh
cargo build --release
K=$(./target/release/hc640 keygen)
echo "hello" | ./target/release/hc640 encrypt --key $K                 > msg.txt   # copy-paste form
echo "hello" | ./target/release/hc640 encrypt --key $K --style ansi              # colored terminal
echo "hello" | ./target/release/hc640 encrypt --key $K --style html    > msg.html  # colored page
./target/release/hc640 decrypt --key $K < msg.txt
```

Plain text can't carry color, so the `text` form writes a color letter after each glyph.

## Known gaps

- No authentication (CTR is malleable). Next: add a MAC.
- No password KDF; keys are raw 256-bit hex.
- Not constant-time (table S-box lookups).
- Formal testing (avalanche, NIST STS, differential/linear on reduced rounds) is still to do.
