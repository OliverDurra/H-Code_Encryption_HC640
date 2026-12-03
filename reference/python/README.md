# Python reference implementation

`hc640_ref.py` is an independent, deliberately simple implementation of HC640's encryption layers,
written from the specs (`docs/SPEC.md`, `docs/SPEC-v4.md`, `docs/FORMAT.md`) rather than from the
Rust code. It covers the v3 block cipher, XHC640-Poly1305, HC640 v4, HC640v4-Poly1305, all four cipher
suites (with its own ChaCha20, HChaCha20 and Poly1305, checked first against RFC 8439), the glyph
encoding and the spoken fingerprints.

```sh
python3 reference/python/hc640_ref.py      # 47 vectors match, 0 mismatches
```

It uses the standard library only. It's slow and not constant-time: use it for checking, never for
real data. A mismatch with `tests/vectors/hc640/*.json` means either a bug or a gap in the specs.
Please report either.
