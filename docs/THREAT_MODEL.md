# Threat model

## Assets

- Message and file **contents**.
- **Sender authenticity**, for signed messages.
- **Long-term secret keys** (`.sec`), pairing secrets and epoch secrets.
- The **binding between a person and their public key** (verification state).

## Adversaries HC640 is designed to resist

| Adversary | Capability | Defended by |
|---|---|---|
| Network / storage observer | reads every ciphertext | AEAD cascade; hybrid post-quantum KEM |
| Active attacker | modifies, reorders, truncates, splices, re-labels; replays within a stream or batch (replaying a whole message is not detected) | AEAD tags over the full header; stream chunk binding; authenticated suite byte |
| Future quantum computer | breaks X25519, Ed25519; Grover on symmetric keys | ML-KEM-1024, ML-DSA-65; 256-bit symmetric keys |
| Key substitution (man-in-the-middle on `.pub` exchange) | gives you a fake public key | fingerprints over the whole key; spoken challenge/countersign; trust store |
| Malicious recipient (multi-recipient) | holds the file key | `--sign` (without it, recipients can forge for each other, a documented limit) |
| Later theft of an identity key | gets `.sec` and its passphrase | forward secrecy via deleted epoch keys (past epochs only) |
| Coercion of a person during a live check | forces them to answer | duress passphrase, indistinguishable from the responder's side |
| Hostile input files | crafted messages, keys, bundles | parsers fuzzed; Argon2 cost caps; low-order point rejection |
| Timing side channel (remote) | measures encryption time | constant-time ciphers (no tables), checked by a timing test |

## Out of scope

- **A compromised endpoint:** malware, a keylogger, or memory read by a privileged attacker.
- **Weak passphrases.** Argon2id slows guessing; it can't make a weak passphrase strong.
- **Hiding metadata:** message size, recipient count, signed or not, epoch ID, and timing are visible.
- **Distributing revocations:** a revocation reaches only the senders it is given to (no online
  directory), and a sender who has never seen a newer epoch can't detect a rollback to an older one
  ([ASSURANCE.md](ASSURANCE.md) §4).
- **Post-compromise security:** a stolen identity key can sign new epoch keys until it's replaced.
- **Physical side channels:** power, EM and cache attacks on shared hardware beyond the timing test.
- **Deniability:** signed messages are deliberately non-deniable.
- **Secure deletion** on SSDs, journals, snapshots and backups (best effort only).
- **Anonymity** of sender or recipient on the network.

## Trust assumptions

- The OS random number generator (`getrandom`).
- The RustCrypto / dalek implementations of ML-KEM, ML-DSA, X25519, Ed25519, XChaCha20, Poly1305,
  HMAC, SHA-256 and Argon2id, checked against Wycheproof and RFC vectors but not audited by this project.
- The cascade's safety net, XChaCha20-Poly1305. If HC640's ciphers fail, the default suites rely on it.
