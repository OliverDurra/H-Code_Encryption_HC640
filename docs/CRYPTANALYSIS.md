# HC640 cryptanalysis log

Run it yourself: `cargo run --release --example cryptanalysis` (about 5 minutes on 4 cores).

The suite attacks **reduced-round** versions of the cipher and reports how many rounds each attack
can still tell apart from a random permutation. Security margin = 16 − (most rounds broken).

## Round 1: v0.1 cipher (raw output: `cryptanalysis-round1-raw.txt`)

| Test | Result |
|---|---|
| S-box | Differential uniformity 4, nonlinearity 112, degree 7. Same quality as AES. |
| **Linear layer branch number** | **2. Serious flaw.** In WordMix a bit went w2→w1 (rotated 3) then w1→w2 (rotated 29). Since 3 + 29 = 32, it cancelled itself, so a 1-byte difference left the layer as a 1-byte difference. |
| Diffusion | Full diffusion only after **5** rounds (AES: 2). |
| Differential | 3 rounds broken |
| Integral | 3 rounds broken |
| **Key schedule** | **Flaw.** A 1-bit key flip changed only ~39% of round-key bits, and it never got closer to 50%. |
| Related-key | 2 rounds broken |
| CTR keystream | No bias found in 64 MiB (monobit, byte, byte-pair, block-to-block). |

Margin: 13 of 16 rounds.

## Fixes (cipher v2, message format v5)

1. **WordMix:** new rotation constants found by search, applied in 2 passes. The branch number went from 2 to **12**.
   That's exhaustive for all 1–2 active-byte inputs, with no lower value in 4M sampled 3–4 byte inputs.
   AES MixColumns is 5 per column. A regression test now enforces ≥ 12 for 1-byte inputs.
2. **Key schedule:** a 256-bit Feistel network whose round function is two key-less HC640 rounds plus a constant.

Speed is unchanged (~15 MB/s CTR), and the constant-time timing test still passes.

## Round 2: v2 cipher (raw output: `cryptanalysis-round2-raw.txt`)

| Test | v0.1 | v2 |
|---|---|---|
| Linear layer branch number | 2 | ≤ 12 (none lower found) |
| Rounds to full diffusion | 5 | **2** |
| Differential | 3 rounds | **1** |
| Integral | 3 rounds | **2** |
| Key-bit flip → round-key change | 39% max | **50%** from round 1 |
| Related-key | 2 rounds | **0** |
| Keystream statistics | pass | pass |

**Margin: 14 of 16 rounds (88%).** For comparison, the best attacks on AES-256 reach
about 9 of its 14 rounds (a 36% margin).

## What this does NOT prove

- **These are generic tests.** Professional cryptanalysis builds trails specifically for this design
  (MILP/SAT searches for differential and linear trails, impossible differentials, boomerangs,
  meet-in-the-middle on the key schedule, algebraic attacks). None of that has been done.
- **The linear test is weak.** It only checks single-bit input/output masks, which an 8-bit S-box
  hides well. It found nothing even at 1 round, so it tells you little. The proper version uses
  multi-bit masks along the S-box's best approximations.
- **The branch number of 12 is an upper bound.** It's exhaustive only for 1–2 active bytes. A
  proven wide-trail bound would need a full trail search.
- **Unknown attacks aren't tested.** Passing every test here means no *known generic* attack works. It
  does not make HC640 secure. Treat it as a learning cipher.

## Next steps

1. Linear test with multi-bit masks built from the S-box's linear approximation table.
2. MILP active-S-box bound over 2–4 rounds (would replace the "≤ 12" with a proven number).
3. Impossible-differential and boomerang search on 3–5 rounds.
4. Publish the spec and invite others to break it. That's the test that counts.
