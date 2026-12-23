"""Public imports and deterministic fixture adapter for the Format Ward kit."""

from labkit.game import SPECS, MessageRecoveryGame, ff3_1_encrypt_batch

# The kit's names for the page's four exercises, in the page's order.
EXERCISES = ("feistel-ideal", "ff3-1", "random-perm", "swap-or-not")
assert set(EXERCISES) == set(SPECS)


def create_game(construction="ff3-1"):
    return MessageRecoveryGame(construction)


def fixture_output(case):
    symbols = [[int(character) for character in case["plaintext"]]]
    result = ff3_1_encrypt_batch(bytes.fromhex(case["key"]), case["radix"], symbols, [bytes.fromhex(case["tweak"])])[0]
    return "".join(str(symbol) for symbol in result)
