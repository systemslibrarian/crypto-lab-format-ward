# Format Ward Challenge contract

This contract was written before the shared-panel migration. It preserves the
message-recovery experiment already implemented from Bellare, Hoang and
Tessaro (Master Catalog `CL394`, DOI `10.1145/2976749.2978390`, Sections 4–5)
and compares it with the FF3-1, ideal-permutation, and swap-or-not constructions
described below. The browser and take-home kit use the same game and wire
format.

## Objective and returned value

The student recovers a hidden message `X = (L, R)` from a known message
`X' = (L', R)` and paired ciphertexts under many independently sampled tweaks.
A completed game is a success exactly when the recovered code equals `X`.

Python implements the shared Recover entry point:

```python
def recover(oracle) -> bytes:
    ...
```

It must return exactly one byte. That byte is the unsigned big-endian integer
code of the recovered message: `0..255` in the 8-bit warm-up and `0..15` in the
three 4-bit exercises. The permitted JavaScript comparison mode returns the
same one-byte code as a `Uint8Array`. A wrong type, wrong width, or out-of-domain code
aborts the batch; it is not counted as a loss.

## Oracle and limits

Each game exposes one method, `examples(q)`, which may be called exactly once.
It returns `known` (an integer code), `domainBits`, `halfBits`, `tweaks`, and
`ciphertexts` (bytes). For tweak index `t`, `ciphertexts[2*t]` encrypts the
known message and `ciphertexts[2*t + 1]` encrypts the target. Codes put the left
half in the high bits. The oracle never returns the target, key, tweak values,
round functions, or challenge internals.

`q` must be an integer in `1..128` for the ideal four-round Feistel warm-up and
in `1..8192` for FF3-1, the random-permutation control, and swap-or-not. A
second call, an out-of-range value, an outstanding unawaited call, or any call
after the game closes is invalid and aborts that batch. Student code has no
persistent state between games or runs. The page reads numbers as JavaScript
does, so a whole float such as `4.0` is the integer 4; the kit's `run_game.py`
converts it the same way.

## Fresh sampling

For every trial, sample `L'` and `R` uniformly over their half-domains, then
sample `L` uniformly from all values except `L'`. Thus the target shares `R`
with the known message and the uninformed valid-guess baseline is
`1 / (M - 1)`, where `M` is the left-half domain size. Every trial also uses
fresh construction state: a fresh FF3-1 key where applicable, fresh distinct
tweaks, fresh ideal round functions or random permutations, and fresh
swap-or-not round keys and functions. A deliberate rerun creates a new run id
and repeats all sampling. Nothing is reused across trials or runs.

## Constructions and expected outcomes

1. **Ideal four-round Feistel, 8-bit domain.** Four independent random round
   functions per tweak use xor on 4-bit halves. The left-half vote with
   `q = 128` succeeds with probability about `0.746`; the uninformed baseline
   is `1/15`.
2. **FF3-1, 4-bit domain.** Real eight-round FF3-1 uses AES and a fresh 56-bit
   tweak for each pair, deliberately below the standard's million-point domain
   floor. The group-correct left-half vote with `q = 8192` succeeds with
   probability about `0.951`; the baseline is `1/3`. This prediction comes
   from the exact ideal-round-function vote distribution followed by sampling,
   not from Theorem 5.1 of `CL394`, whose parameter precondition is not met.
3. **Independent random permutation, 4-bit domain.** Each tweak selects an
   independent uniform permutation of the 16-point domain. The same vote has
   success about `1/3`, the guessing baseline.
4. **Swap-or-not, 4-bit domain.** The construction uses 108 rounds and fresh
   random round material per tweak, following Hoang, Morris and Rogaway
   (`CL16264`, DOI `10.1007/978-3-642-32009-5_1`, Figure 1 and Theorem 4).
   The same vote has success about `1/3`. Combining that per-tweak bound with
   Proposition 4.1 of `CL394` gives this lab's stated ceiling of approximately
   `1/3 + 0.0038` at `q = 8192`; neither paper states that combined number.

The known-good controls are the two group-correct left-half votes. Returning
the known message is an exact negative control and must win zero trials because
`L != L'`. A uniformly sampled valid left half is the random control and has
success `1/(M - 1)`. Replacing FF3-1 addition with xor is an intentionally
imperfect negative strategy: depending on `(L, L')`, the two group operations
can agree, so its expected success is not zero.

## Metrics and acceptance

The panel reports completed trials `N`, wins, recovery success `wins/N`, and a
two-sided 95% Wilson interval computed from that run. For discussion only,
message-recovery advantage is `success - 1/(M - 1)`; it is not normalized and
is never substituted for success in the displayed interval. The browser does
not impose a universal pass threshold.

Statistical claims tests use independent fresh trials and accept an expected
probability when it lies inside the observed 95% Wilson interval, with a
predeclared small Monte Carlo allowance only where the suite's finite batch
would otherwise be flaky. Exact controls test exact outcomes. `N` is the
number of independent games; it does not change `q`, which the student's code
chooses within the selected exercise's budget.

## Source boundaries

NIST SP 800-38G (`CL11475`, DOI `10.6028/nist.sp.800-38g`) defines FF1/FF3 and
the domain-size requirement; Durak–Vaudenay (`CL285`), Hoang–Tessaro–Trieu
(`CL393`), Beyne (`EP2021-0815`), Boesgaard–Larsen (`CL090`), and
Hoang–Miller–Trieu (`EP2019-0244`) explain attacks, revisions, or limits around
small-domain Feistel FPE. This toy experiment demonstrates a message-recovery
bias under its stated chosen-tweak setting. It does not recover AES keys, does
not model a production tokenization system without such repeated access, and
does not claim that conforming FF3-1 at its intended domain sizes is broken.
