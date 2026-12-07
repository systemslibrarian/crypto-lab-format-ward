# Attack Challenge: recovering a message from FF3-1 without the key

Worksheet for instructors and students. The challenge is the **Attack Challenge**
section of the live page; this file states the game, the predictions and their
sources, and how the checker is itself tested.

## The game (Bellare, Hoang and Tessaro, CCS 2016)

Master Catalog CL394, doi:10.1145/2976749.2978390, §4 (message-recovery game) and
§5 (Left-Half Recovery).

- The challenger draws a known message X′ = (L′, R) and a target X = (L, R). The
  two share the right half R, and L is uniform over the left halves other than L′.
- Your program calls `oracle.examples(q)` **once**. For each of q distinct
  tweaks it receives the ciphertext of X′ and the ciphertext of X. It also gets
  X′. It never gets the key, the tweak values or X.
- It returns X as an integer code (the left half sits in the high bits).
- A win means the answer equals X. Guessing alone wins with probability
  1/(M − 1), where M is the number of left halves; the paper's message-recovery
  advantage is success minus that baseline.

The shared runner labels this metric with its forgery wording. In this lab a
"win" is always a recovered target message.

## The four constructions

| Exercise | Cipher | Domain | Max q | Baseline |
|---|---|---|---|---|
| Warm-up | ideal 4-round Feistel, random round functions, xor | 8 bits (M = N = 16) | 128 | 1/15 |
| FF3-1 | this page's FF3-1, radix 2, length 4 | 4 bits (M = N = 4) | 8192 | 1/3 |
| Null control | an independent random permutation per tweak | 4 bits | 8192 | 1/3 |
| Swap-or-not | CL16264 Fig. 1, 108 rounds, random keys and functions, xor | 4 bits | 8192 | 1/3 |

The FF3-1 domain has 16 points. The 2019 FF3-1 draft required at least 10⁶, and
the 2025 second public draft removes FF3-1 entirely. **The challenge runs FF3-1
outside the standard on purpose**, through the same unchecked entry point the
codebook exhibit uses.

## Predictions, written before the code

Method: the exact distribution of one tweak's vote with ideal round functions
(dynamic programming over the four half-values), then the majority vote over q
tweaks estimated by sampling (200,000 draws). FF3-1's AES round function is
assumed to behave as a pseudorandom function; the measured rate tests that.

| Program | Construction | q | Predicted success |
|---|---|---|---|
| Left-Half Recovery, FF3-1's group | FF3-1 | 8192 | 0.951 |
| Same, xor instead of addition | FF3-1 | 8192 | 0.628 on average (0.46–0.95 by (L, L′)) |
| Same, without the digit reversal | FF3-1 | 8192 | 0.412 on average (0.23–0.54) |
| Left-Half Recovery, xor | warm-up | 32 / 64 / 128 / 256 | 0.364 / 0.528 / 0.746 / 0.933 |
| Left-Half Recovery, FF3-1's group | null control | 8192 | 0.334 |
| Left-Half Recovery, FF3-1's group | swap-or-not | 8192 | ≈ 0.333 |
| Return X′ | any | — | 0 |
| A uniform left half other than L′ | any | — | 1/(M − 1) |
| One fixed code | 4-bit constructions | — | 1/16 |

CL394's Theorem 5.1 is not the source of any of these. Its hypothesis
N^((r−2)/2) ≥ 2M fails for the warm-up (16 < 32), and for FF3-1 its bound is
negative at q = 8192.

**Proven ceiling for swap-or-not.** For any program at q = 8192, success is at
most 1/3 + 8192 × 4.6 × 10⁻⁷ ≈ 1/3 + 0.0038. This combines CL16264 Theorem 4
(per tweak, two queries, N = 16, 108 rounds), a hybrid over independent tweaks,
and CL394 Proposition 4.1. The combination is this lab's, not either paper's.
The challenge draws swap-or-not's round keys and functions uniformly at random,
which is Theorem 4's own model, so no pseudorandom-function term is added.

## How the checker is tested

`src/challenge/mr-challenge.test.ts` holds the challenger to:

- NIST's ACVP FF3-1 sample vectors and the page's own WebCrypto FF3-1;
- a replay of every example pair under one shared tweak;
- an independent swap-or-not written from CL16264 Fig. 1;
- fresh, correctly related messages in every game;
- one call per game, fatal errors, and no scoring while a call is outstanding;
- identical response shapes and exact error strings across the three 4-bit worlds.

`src/challenge/mr-statistics.test.ts` runs the worked and known-bad programs on
seeded games and checks the success rates above.

`npm run test:student-mutations` applies 18 mutations to the challenger and the
batched FF3-1, each of which breaks the success check rather than the display.
It requires each to be caught by its named owning assertion. The evidence is in
`docs/evidence/student-challenge-mutations.json` and in each CI run's artifact.

## What this cannot show

- CL394's attack at useful sizes: an 8-bit domain needs 2³² examples for FF3 and
  2⁴⁰ for FF1 (their Fig. 2).
- Hoang, Tessaro and Trieu's multi-target attacks (CRYPTO 2018, CL393,
  doi:10.1007/978-3-319-96884-1_8).
- Hoang, Miller and Trieu's slide attacks on FF3 (EUROCRYPT 2019, EP2019-0244,
  doi:10.1007/978-3-030-17656-3_4).
- Anything about FF3-1 at the 10⁶-value floor.

## Corrections to the brief this was built from

- The brief predicted 0.333 for a program that always returns one fixed code. The
  target is uniform over all 16 codes, so that program wins 1/16 of the time.
  1/3 is the rate of a uniform guess over the left halves other than L′.
- The brief proposed swap-or-not with round keys derived from a pseudorandom
  function. The challenge uses truly random round keys and functions instead,
  which matches Theorem 4 exactly and drops the PRF term from the ceiling.
