# Format Ward Challenge kit

This kit mirrors the browser's four chosen-tweak message-recovery games. It
requires Python 3.11+ and the maintained `cryptography` package; AES is not
reimplemented.

Run only your own or trusted Python files. The native kit runs them with your local account’s
permissions, including access to files and the network available to that account.

```bash
python -m pip install -r requirements.txt
python run_game.py starters/recover.py --construction ff3-1 --trials 50
python run_game.py solutions/left_half_recovery.py --construction ff3-1 --trials 50
python run_game.py solutions/left_half_recovery.py --construction random-perm --trials 50
python run_game.py solutions/warmup_xor.py --construction feistel-ideal --trials 50
python -m unittest discover -s tests
```

Write `def recover(oracle) -> bytes:` and return exactly one byte containing the
target code. Call `oracle.examples(q)` once. It returns the known code, domain
and half widths, the accepted tweak count, and paired ciphertext bytes. The
key, target, and tweak values remain private. Each game samples fresh messages,
keys, tweaks, and construction state.

The helpers `hex`, `bytes`, `xor`, `blocks`, `concat`, `equal`, `complement`,
and `fill` are in scope (`bytes` is Python's built-in constructor). The kit
does not persist keys, targets, randomness, or results.
