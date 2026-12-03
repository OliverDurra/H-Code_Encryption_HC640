# Security policy

HC640 is **experimental and not independently audited**. Don't rely on it to protect anything that
matters yet.

## Reporting a vulnerability

- **Implementation bugs** (memory safety, parser crashes, timing leaks, key handling, anything an
  attacker could use against a real user): please report them **privately**, through GitHub's
  "Report a vulnerability" button on the Security tab (private vulnerability reporting). Please don't
  open a public issue first.
- **Cryptanalysis** (distinguishers, key recovery, trail bounds, protocol flaws), including partial or
  negative results: public GitHub issues are welcome. See [docs/REVIEW.md](docs/REVIEW.md) for targets,
  claims and the reduced-round challenges.

Please include the commit hash, steps or code to reproduce, and what you believe the impact is.

## What to expect

- An acknowledgement, and an honest assessment of severity.
- Credit in [docs/CRYPTANALYSIS.md](docs/CRYPTANALYSIS.md) and in the fix commit, unless you'd rather stay anonymous.
- Fixes for confirmed issues, with a regression test. Format changes get a new version so old data
  fails clearly rather than silently.

There is currently no bug bounty.

## Scope

Everything in this repository: the ciphers (v3, v4), the AEAD constructions, message/stream/key formats,
the CLI, and the Python reference. Bugs in upstream crates (RustCrypto, dalek) should go to those projects;
we'd still like to hear about them.
