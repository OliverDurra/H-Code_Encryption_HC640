# HC640 cryptanalysis log

> Current ciphers: **v4** (ARX stream cipher, default, round 6) and **v3** (SPN block cipher, round 5).
> Rounds 1–4 analysed v1/v2 and are kept as history.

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

1. **WordMix:** new rotation constants found by search, applied in 2 passes. The branch number went from 2 to **8**
   (proven in round 3 below; round 2 reported "≤ 12" from forward-only checks, which was wrong).
   AES MixColumns is 5 per column. A regression test enforces ≥ 12 active bytes for every 1-byte input.
2. **Key schedule:** a 256-bit Feistel network whose round function is two key-less HC640 rounds plus a constant.

Speed is unchanged (~15 MB/s CTR), and the constant-time timing test still passes.

## Round 2: v2 cipher (raw output: `cryptanalysis-round2-raw.txt`)

| Test | v0.1 | v2 |
|---|---|---|
| Linear layer branch number | 2 | 8 (proven in round 3) |
| Rounds to full diffusion | 5 | **2** |
| Differential | 3 rounds | **1** |
| Integral | 3 rounds | **2** |
| Key-bit flip → round-key change | 39% max | **50%** from round 1 |
| Related-key | 2 rounds | **0** |
| Keystream statistics | pass | pass |

**Margin: 14 of 16 rounds (88%).** For comparison, the best attacks on AES-256 reach
about 9 of its 14 rounds (a 36% margin).

## Round 3: linear cryptanalysis with multi-bit masks (raw output: `linear-cryptanalysis-raw.txt`)

Run: `cargo run --release --example linear` (about 2.5 minutes on 4 cores).

Method: the linear layer is built as a 128×128 GF(2) matrix, and masks are pushed through it exactly
(verified on 1,000 random mask/input pairs). The S-box's full linear approximation table is used.
Beam search looks for the best trails over 1–6 rounds. It starts from low-weight plaintext masks
and also works middle-out from low-weight round-2 masks.

**Proven results** (exhaustive over every mask/difference with ≤ 3 active bytes, in both directions.
Any pair with in + out ≤ 7 has one side ≤ 3, so nothing below 8 can hide):

| Property | Value |
|---|---|
| Linear branch number | **8 exactly** |
| Differential branch number | **8 exactly** (corrects round 2's "≤ 12") |
| Best 2-round linear trail | **2^-24**: 8 active S-boxes × 2^-3, the proven optimum |
| Any single linear trail, 6+ rounds | \|c\| < 2^-64 (≥ 24 active S-boxes) |
| Any single differential trail, 6+ rounds | p < 2^-128 (≥ 24 active S-boxes × 2^-6) |

**Best trails found:**

| Rounds | Best \|correlation\| | Active S-boxes | Known plaintexts needed (~1/c²) |
|---|---|---|---|
| 1 | 2^-3 | 1 | 2^6. Measured: 0.125026, exactly as predicted |
| 2 | 2^-24 | 8 | 2^48 |
| 3 | 2^-57.2 | 19 | 2^114. Theoretical only, but inside the 2^128 codebook |
| 4 | 2^-102 | 34 | 2^204, impossible |
| 5 | 2^-147 | 49 | impossible |
| 6 | 2^-189 | 63 | impossible |

The 2- and 3-round trails can't be checked empirically. Measuring a correlation of 2^-24 takes about
2^50 encryptions; this machine does about 2^20 per second.

**Verdict:** linear cryptanalysis reaches **3 of 16 rounds** in theory. Real attacks usually add
1–3 rounds by guessing round-key bytes, so call it ~5–6. That still leaves a margin of about 10 rounds.
Each added round costs an attacker ~44 bits of correlation.

**Overall margin after round 3:** best known distinguisher = 3 rounds (linear) → **13 of 16 (81%)**.

## Round 4: SAT-solver proofs of active S-boxes (tooling and raw logs: `proof/`)

Method: a bit-exact model of the linear layer (native XOR constraints in CryptoMiniSat) with a relaxed
S-box. A zero input gives zero output, and a non-zero input may give any non-zero output, which is more
freedom than the real S-box allows, so the bounds hold for HC640. The solver answers "is there a trail
with ≤ K active S-boxes?"; UNSAT is a proof of ≥ K+1. Already-proven facts (≥ 1 per round, ≥ 8 per 2
rounds) are added as redundant constraints to speed it up.

| Rounds | Differential trails | Linear trails | Status |
|---|---|---|---|
| 2 | **= 8** (SAT witness at 8) | **= 8** | matches the exhaustive branch-number proof (model validated) |
| 3 | **≥ 12** proven | **≥ 13** proven | solver stopped at these; higher K still open |
| 4 | **≥ 17** proven | **≥ 17** proven | direct 4-round runs (the pairwise argument gives 16) |
| 5 | **≥ 21** proven | ≥ 21 (13 + 8) | direct 5-round differential run; 5-round linear run in progress |

What these give for single trails (differential ≤ 2^-6 per active S-box, linear correlation ≤ 2^-3):

| Rounds | Proven minimum active S-boxes | Differential trail probability | Linear trail correlation |
|---|---|---|---|
| 3 | ≥ 12 / ≥ 13 | ≤ 2^-72 | ≤ 2^-39 |
| 4 | ≥ 17 / ≥ 17 | ≤ 2^-102 | ≤ 2^-51 |
| 5 | ≥ 21 / ≥ 21 | ≤ 2^-126 | ≤ 2^-63 |
| 6 | ≥ 25 (17 + 8) | ≤ 2^-150, below 2^-128 | ≤ 2^-75, below 2^-64 |

5 rounds is now **one active S-box short** on both sides: 22 would put differential trails below 2^-128
and linear trails below 2^-64. The next steps are the 5-round queries at K = 21, where UNSAT would prove
≥ 22 and move the single-trail proof from 6 rounds to 5.

## Round 5: cipher v3 (speed redesign)

Profiling v2 showed half of every round was spent transposing between byte layout and bitsliced
layout, because v2's word-rotation mix needed bytes and the S-box needed bit-planes. v3 makes every
layer bitsliced-native:

- **Linear layer:** the same byte permutation `i ← 5i mod 16`, then **MixColumns**, the MDS matrix
  circ(2,3,1,1) over GF(2^8)/0x11B per 4-byte column. MDS is checked via all square minors; the matrix
  has order 4, so the inverse is M³ (tested). The permutation sends every column's 4 bytes to 4 different
  columns in both directions, the condition for the wide-trail four-round bound.
- **S-box:** the same function (unchanged KAT), computed via the tower field GF((2^4)^2): 5 GF(16)
  multiplies instead of 4 GF(256) ones. The basis change is derived and checked exhaustively in `proof/tower.py`.
- **Result:** 15.6 → 61 MB/s (XHC640-Poly1305, 64 KiB messages).

**v3 results** (raw: `cryptanalysis-v3-raw.txt`, `linear-cryptanalysis-v3-raw.txt`, `../proof/logs/v3_*.log`):

| | v2 | v3 |
|---|---|---|
| Branch number (2 rounds, proven exhaustively) | 8 | **5** (MDS, per column) |
| Minimum active S-boxes, 3 rounds (SAT, exact) | ≥ 12 / ≥ 13 | **9** |
| Minimum active S-boxes, 4 rounds (SAT, exact) | ≥ 17 | **25** |
| Single-trail security (differential < 2^-128, linear < 2^-64) proven from | 6 rounds | **4 rounds** |
| Rounds to full diffusion | 2 | 2 |
| Differential distinguisher | 1 round | 2 rounds |
| Integral (zero-sum) distinguisher | 2 rounds | **3 rounds** |
| Best linear trail found | 3 rounds | 3 rounds |
| Related-key distinguisher | 0 rounds | 1 round (z = 5.6, borderline) |
| Best distinguisher overall | 3 of 16 | **3 of 16** (margin 13 rounds) |

The SAT results match the AES wide-trail theory exactly (5, 9, 25 for 2, 3, 4 rounds). Each is a proven
minimum: UNSAT one below, and a witness trail at the value.

**Trade-offs to be clear about:**
- **Integral attacks.** v3 inherits AES's 3-round integral (square) property. On AES that becomes a
  6–7-round attack once round-key bytes are guessed. HC640 has 16 rounds (AES-256 has 14), so the margin
  is wide, but this is a known attack path v2 didn't have.
- **Closer to AES.** v3 is structurally close to Rijndael. It has its own S-box constant, key schedule,
  byte permutation and round count, but the same family. That makes it easier to analyse and trust,
  and less "original". Originality isn't a security property.
- **Weaker over 2 rounds, stronger over 4.** v3's branch number is lower (5 vs 8), but its 4-round
  bound is higher (25 vs 17). 4-round blocks are what matter for the overall bound.

## Round 6: HC640 v4 (ARX stream cipher) (raw: `arx-cryptanalysis-v4-raw.txt`)

Run: `cargo run --release --example arx_analysis` (about 20 seconds).

v4 isn't an SPN, so active-S-box bounds don't apply. ARX ciphers are analysed with differential
**bias** distinguishers, the first step of every published ChaCha attack. The test flips one nonce bit
and counts, for each output bit, how often it flips over 2^20 random keys and nonces; random would be 50%.
The identical test runs on a reference ChaCha, checked against the `chacha20` crate, as a yardstick.

| Rounds | HC640 v4 max \|z\| | ChaCha max \|z\| |
|---|---|---|
| 1 | 1024 (biased) | 1024 (biased) |
| 2 | 1024 (biased) | 1024 (biased) |
| 3 | 774 (biased) | 197 (biased) |
| 4 | 3.9 (random) | 3.7 (random) |
| 5 | 4.0 (random) | 3.9 (random) |

- **Diffusion:** every nonce bit reaches all 1,024 output bits after 2 rounds.
- **Keystream statistics** (64 MiB, full rounds): monobit, byte χ² and pair χ² all pass.
- **The core is BLAKE2b's.** The test `g_and_rounds_are_blake2b` computes BLAKE2b-512("") with v4's
  code and matches the `blake2` crate, so the G function and round structure are exactly BLAKE2b's.

**Reading it honestly:**
- This test breaks 3 rounds of both ciphers. v4's 3-round bias is stronger (774 vs 197), so v4
  diffuses slightly more slowly per round, consistent with its 64-bit words.
- The best published attacks on ChaCha reach **7 rounds**, about 4 more than this test. Assume the same
  gap for v4: real attacks might reach about 7–8 of its 16 rounds. That's a thinner margin than
  ChaCha20's (7 of 20), but comparable to ChaCha12, which many cryptographers consider sufficient.
- If more margin is wanted, 20 rounds costs about 20% of v4's speed. That's a one-constant change,
  but it changes every v4 ciphertext.
- v4 is protected in the default `cascade-v4` by XChaCha20, so a break in v4 alone doesn't expose data.

## What this does NOT prove

- **Linear hulls:** many trails with the same in/out masks can add up to a correlation above the
  single-trail bound. Wide-trail bounds cover single trails only, the same as for AES.
- **Beam search is heuristic.** The trails found for 3+ rounds are the best *found*, not proven optimal;
  better ones may exist. The 6-round single-trail bound *is* proven.
- **These are generic tests.** Professional cryptanalysis builds trails specifically for this design
  (MILP/SAT searches for differential and linear trails, impossible differentials, boomerangs,
  meet-in-the-middle on the key schedule, algebraic attacks). None of that has been done.
- **The round 2 linear test was weak** (single-bit masks only). Round 3 replaces it.
- **Unknown attacks aren't tested.** Passing every test here means no *known generic* attack works. It
  does not make HC640 secure. Treat it as a learning cipher.

## Next steps

1. ~~Linear test with multi-bit masks.~~ Done (round 3).
2. ~~SAT bounds~~ Done for v3: exact minima 5 / 9 / 25 for 2 / 3 / 4 rounds (round 5).
3. Impossible-differential and boomerang search on 3–5 rounds.
4. Publish the spec and invite others to break it. That's the test that counts.
