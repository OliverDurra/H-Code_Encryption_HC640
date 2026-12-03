# HC640 active S-box proofs

Lower bounds on the number of active S-boxes in any differential or linear **trail** through HC640,
proven with a SAT solver.

## Reproduce

```sh
pip install pycryptosat highspy        # CryptoMiniSat 5 (SAT), HiGHS (MILP, optional)
cargo run --release --example export_layers > proof/layers.json
python3 proof/sat_bounds.py --kind both --rounds 2 3 4 --threads 2
```

`layers.json` is exported from the real cipher code and checked against it on a test input.

## Results (HC640 v3)

| Rounds | Minimum active S-boxes (differential and linear) |
|---|---|
| 2 | 5 |
| 3 | 9 |
| 4 | 25 |

Exact for the relaxed model: UNSAT at one below (a proof), SAT at the value (a witness). Logs are in
`logs/v3_*.log`. v2's results (≥ 12 / 17 / 21 for 3 / 4 / 5 rounds) are in `v2/`; run them with
`HC640_LAYERS=proof/v2/layers.json python3 proof/sat_bounds.py --lemma 2=8 ...`.

## Model

Bit-exact, with a relaxed S-box:

- 128 difference (or mask) bits enter each round's S-box layer, and 128 leave it.
- **Linear layer, exact:** every output bit is an XOR of the input bits selected by the real 128×128
  matrix: `L` for differences, `Mt = (L⁻¹)ᵀ` for linear masks. These are native XOR clauses.
- **S-box, relaxed:** an S-box is active iff its input is non-zero iff its output is non-zero. *Any*
  non-zero output is allowed, which is more than the real S-box allows. Every real trail is
  therefore a trail of the model, so a lower bound for the model is a lower bound for HC640.
- **Question:** "is there an R-round trail with ≤ K active S-boxes?" (a sequential-counter cardinality
  constraint). **UNSAT proves ≥ K+1.** The first K that is SAT is the model's exact minimum, with a
  witness pattern.
- **Lemmas:** proven facts are added as redundant constraints to speed the search. Each round has
  ≥ 1 active S-box, each pair of consecutive rounds has ≥ 8 (branch number, proven exhaustively in
  `examples/linear.rs` and re-proven here), and each proven R-round minimum is used for longer windows.
  They're all already proven, so they can't change the answer, only the time it takes.

## What the numbers mean

- Each active S-box costs a differential trail at least 2^-6 (differential uniformity 4) and a linear
  trail at most 2^-3 in correlation.
- Differential: ≥ 22 active ⇒ every trail has probability < 2^-128.
- Linear: ≥ 22 active ⇒ every trail has |correlation| < 2^-64, so attacking it would need more than the
  2^128-block codebook.

## Not covered

Bounds are for single **trails**. Differentials and linear hulls (many trails with the same input and
output) can add up to more. That's the same caveat as AES's wide-trail bounds. The model also says nothing
about integral, algebraic, impossible-differential, boomerang or related-key attacks.
