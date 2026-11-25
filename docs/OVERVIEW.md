# HC640 — one-page overview

## What it is

A post-quantum encryption tool for messages and files. It pairs NIST's new post-quantum standards with
today's proven algorithms, so an attacker has to break both. It adds human-friendly key verification
and protections most tools leave out.

## Why it's different

| Need | How HC640 meets it |
|---|---|
| Safe against future quantum computers | ML-KEM-1024 (key exchange) and ML-DSA-65 (signatures), NIST FIPS 203/204 |
| No single point of failure | Every layer is a hybrid: post-quantum **and** classical; two ciphers (XChaCha20 + HC640 v4), independent keys |
| Speed | HC640 v4 (ARX) outruns XChaCha20 on its own (1.1–1.5× for the AEAD) |
| Know you have the right person's key | Fingerprints as words you read aloud; challenge and countersign on a call |
| Confirm who's on the line, right now | Pairing: a fresh 4-word challenge every time, like a hotel key card coded for one guest |
| Safety under coercion | A duress passphrase gives a normal-looking answer that silently warns the other side |
| A stolen key shouldn't expose history | Forward secrecy: weekly signed epoch keys, deleted after use |
| Real-world use | Up to 64 recipients, large files in constant memory, passphrase-protected keys |
| Identity | Output in HC640's own 640-glyph alphabet (or ASCII) |

## How strong

- **Default mode:** at least as strong as XChaCha20-Poly1305 plus ML-KEM-1024. That's about 256-bit
  classical and 128-bit post-quantum security for the content, and NIST category 5 for key exchange.
- **HC640's own cipher (v3):** our cryptanalysis found and fixed two flaws, then a speed redesign
  moved it to a wide-trail structure. The best generic attack reaches 3 of 16 rounds. SAT proofs show
  every 4-round trail has ≥ 25 active S-boxes, so single-trail attacks are out of reach after 4 rounds.
  It hasn't been attacked by anyone outside the project yet. That's why the default mode doesn't depend on it.

## Evidence

- 2,044 Wycheproof attack vectors plus RFC/FIPS vectors for every standard primitive.
- 11 fuzz targets over every input parser (two bugs found and fixed).
- A constant-time cipher implementation, checked with a timing-leak test.
- An open cryptanalysis log and reproducible proofs ([CRYPTANALYSIS.md](CRYPTANALYSIS.md), [../proof/](../proof/)).

## Honest limits

- Not yet independently audited.
- HC640 v4 is new: its core is BLAKE2b's well-studied permutation, but the construction hasn't been
  attacked by anyone outside the project. Our bias test breaks 3 of its 16 rounds (ChaCha: 3 of 20). Real
  attacks on ChaCha reach 4 rounds further than that test, so assume v4's margin is thinner than ChaCha20's.
- Forward secrecy covers a window of about two weeks, not each message. It protects the past, not the future.
- Like all encryption, it can't protect a device that's already compromised.

## Roadmap

1. ~~SAT proofs~~ Done: single-trail security proven at 4 rounds (v3).
2. ~~Speed~~ HC640 v4 (ARX) is faster than XChaCha20; the v3 block cipher stays available.
3. Independent audit and public cryptanalysis.
