# HC640 — one-page overview

## What it is

A post-quantum encryption tool for messages and files. It pairs NIST's new post-quantum standards with
today's proven algorithms, so an attacker has to break both. It adds human-friendly key verification
and protections most tools leave out.

## Why it's different

| Need | How HC640 meets it |
|---|---|
| Safe against future quantum computers | ML-KEM-1024 (key exchange) and ML-DSA-65 (signatures), NIST FIPS 203/204 |
| No single point of failure | Every layer is a hybrid: post-quantum **and** classical; two ciphers, independent keys |
| Know you have the right person's key | Fingerprints as words you read aloud; challenge and countersign on a call |
| Confirm who's on the line, right now | Pairing: a fresh 4-word challenge every time, like a hotel key card coded for one guest |
| Safety under coercion | A duress passphrase gives a normal-looking answer that silently warns the other side |
| A stolen key shouldn't expose history | Forward secrecy: weekly signed epoch keys, deleted after use |
| Real-world use | Up to 64 recipients, large files in constant memory, passphrase-protected keys |
| Identity | Output in HC640's own 640-glyph alphabet (or ASCII) |

## How strong

- **Default mode:** at least as strong as XChaCha20-Poly1305 plus ML-KEM-1024. That's about 256-bit
  classical and 128-bit post-quantum security for the content, and NIST category 5 for key exchange.
- **HC640's own cipher:** our cryptanalysis found and fixed two flaws. The best generic attack reaches
  3 of 16 rounds, and SAT proofs show every 4-round trail has ≥ 17 active S-boxes and every 5-round differential trail ≥ 21. It hasn't been
  attacked by anyone outside the project yet. That's why the default mode doesn't depend on it.

## Evidence

- 2,044 Wycheproof attack vectors plus RFC/FIPS vectors for every standard primitive.
- 11 fuzz targets over every input parser (two bugs found and fixed).
- A constant-time cipher implementation, checked with a timing-leak test.
- An open cryptanalysis log and reproducible proofs ([CRYPTANALYSIS.md](CRYPTANALYSIS.md), [../proof/](../proof/)).

## Honest limits

- Not yet independently audited.
- HC640's cipher is 30–80× slower than ChaCha20. A redesign is planned.
- Forward secrecy covers a window of about two weeks, not each message. It protects the past, not the future.
- Like all encryption, it can't protect a device that's already compromised.

## Roadmap

1. Finish the SAT proofs (target: single-trail security proven at 5 rounds).
2. Redesign HC640's round function for speed.
3. Independent audit and public cryptanalysis.
