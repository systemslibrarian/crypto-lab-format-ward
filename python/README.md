# Format Ward Challenge kit

This kit plays the page's four message-recovery games on your own computer. It
needs Python 3.11 or newer and the maintained `cryptography` package, which
supplies AES for FF3-1; the kit does not write its own AES.

Run only your own or trusted Python files. The native kit runs them with your local account’s
permissions, including access to files and the network available to that account.

## Start here

```bash
python -m pip install -r requirements.txt
python run_game.py starters/recover.py --construction ff3-1 --trials 20
```

Open `starters/recover.py`, write your attack where it says `TODO`, and run it
again. Then try more games and the other constructions.

## The game

Each game draws a known message X′ = (L′, R) and a hidden target X = (L, R).
They share the right half R, and the left half L is a random value other than
L′. Every message is a number (a "code") with the left half in the high bits:
`left = code >> half_bits`, `right = code & ((1 << half_bits) - 1)`.

Write `def recover(oracle) -> bytes:`. Call `sample = oracle.examples(q)` once.
It returns a dict:

| Key | Value |
| --- | --- |
| `known` | the code of X′ |
| `domainBits` | bits in one message: 8 in the warm-up, 4 otherwise |
| `halfBits` | bits in one half: 4 in the warm-up, 2 otherwise |
| `tweaks` | q, the number of tweaks you asked for |
| `ciphertexts` | 2q bytes: `ciphertexts[2 * t]` is the ciphertext of X′ under tweak t, and `ciphertexts[2 * t + 1]` is the ciphertext of X under the same tweak |

Return `bytes([code])`: exactly one byte that holds the code of X. You win
when it equals X. A random guess at a left half other than L′ wins with
probability 1/(M − 1), where M is the number of possible left halves: 1/15 in
the warm-up, 1/3 in the other games.

You never get the key, the tweak values or X. Every game draws a new X′, a new
L, new tweaks and new randomness for the cipher (a new key for FF3-1).

## The four constructions

| `--construction` | On the page | Largest q |
| --- | --- | --- |
| `feistel-ideal` | Warm-up: ideal 4-round Feistel, 8-bit domain | 128 |
| `ff3-1` (default) | FF3-1 at 4 bits: 8 rounds, below the standard’s floor | 8192 |
| `random-perm` | Null control: an independent random permutation per tweak | 8192 |
| `swap-or-not` | Contrast: swap-or-not, 108 rounds | 8192 |

## Rules, as on the page

- Your program runs in a separate Python process. The runner keeps the game
  state and exposes the `examples` method through the classroom interface.
  Your program keeps your local account's file and network permissions.
- Your program may spend at most 4 seconds in one game. (On the page the time
  that the game needs to answer `examples()` counts too.)
- Values travel as on the page: `bytearray` becomes `bytes`, and a whole number
  such as `4.0` becomes the integer 4.
- A second call to `examples`, a q outside the allowed range, a wrong return
  value, an exception or a timeout stops the whole batch, even when your
  program catches the error. Such a game is never counted as a loss.

The helpers `hex`, `xor`, `blocks`, `concat`, `equal`, `complement` and `fill`
are in scope, as on the page. The kit keeps no keys, targets or results after
it ends.

## What is in the kit

- `run_game.py`: plays fresh games and prints the wins, the success rate and
  its 95% Wilson interval. With 20 games or fewer it prints every game.
- `starters/recover.py`: a program that runs but only guesses.
- `solutions/warmup_xor.py` and `solutions/left_half_recovery.py`: the worked
  attacks for the warm-up and for FF3-1, with comments.
- `oracle.py` and `labkit/`: the games.
- `fixtures/vectors.json`: NIST FF3-1 sample vectors that the page and the kit
  both reproduce.
- `tests/`: `python -m unittest discover -s tests`.

```bash
python run_game.py solutions/left_half_recovery.py --construction ff3-1 --trials 20
python run_game.py solutions/left_half_recovery.py --construction random-perm --trials 50
python run_game.py solutions/warmup_xor.py --construction feistel-ideal --trials 50
```
