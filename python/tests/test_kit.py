import gc
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import run_game  # noqa: E402
from labkit.game import SPECS, SWAP_OR_NOT_ROUNDS, GameError, MessageRecoveryGame, ff3_1_encrypt_batch  # noqa: E402
from oracle import EXERCISES, fixture_output  # noqa: E402

PUBLIC_FIELDS = ["ciphertexts", "domainBits", "halfBits", "known", "tweaks"]


class Recorder:
    """A random source that records every draw, in order."""

    def __init__(self):
        self.draws = []
        self.counter = 0

    def __call__(self, length):
        import hashlib
        out = b""
        while len(out) < length:
            out += hashlib.sha256(self.counter.to_bytes(8, "big")).digest()
            self.counter += 1
        out = out[:length]
        self.draws.append(out)
        return out


def play(source, construction="ff3-1", games=1, time_limit=run_game.TIME_LIMIT):
    """Play `games` fresh games with one program, as run_game.py does."""
    with run_game.Runner(source, time_limit=time_limit) as runner:
        return [runner.play(MessageRecoveryGame(construction)) for _ in range(games)]


def solution(name):
    return (ROOT / "solutions" / name).read_text(encoding="utf-8")


def program(body):
    return "def recover(oracle) -> bytes:\n" + "".join(f"    {line}\n" for line in body.strip().splitlines())


VALID_GUESS = program("""
sample = oracle.examples(1)
return bytes([sample['known'] ^ (1 << sample['halfBits'])])
""")


def game_objects():
    """Every live game object in this process, found by its class or by its field values."""
    found = []
    for item in gc.get_objects():
        if type(item).__name__ == "MessageRecoveryGame":
            found.append(item)
        elif type(item) is dict and isinstance(item.get("target"), int) and isinstance(item.get("known"), int) \
                and isinstance(item.get("key"), bytes) and "draw" in item:
            found.append(item)
    return found


SEARCH = program("""
import gc
for item in gc.get_objects():
    if type(item).__name__ == 'MessageRecoveryGame':
        raise RuntimeError('found the game object')
    if type(item) is dict and isinstance(item.get('target'), int) and isinstance(item.get('known'), int) and isinstance(item.get('key'), bytes) and 'draw' in item:
        raise RuntimeError('found the game fields')
sample = oracle.examples(1)
return bytes([sample['known'] ^ (1 << sample['halfBits'])])
""")


class GameRules(unittest.TestCase):
    def test_shared_ff3_fixtures(self):
        cases = json.loads((ROOT / "fixtures" / "vectors.json").read_text(encoding="utf-8"))
        for case in cases:
            self.assertEqual(fixture_output(case), case["ciphertext"], case["name"])

    def test_constants_match_the_page(self):
        self.assertEqual(EXERCISES, ("feistel-ideal", "ff3-1", "random-perm", "swap-or-not"))
        self.assertEqual(SPECS, {
            "feistel-ideal": (8, 4, 128),
            "ff3-1": (4, 2, 8192),
            "random-perm": (4, 2, 8192),
            "swap-or-not": (4, 2, 8192),
        })
        self.assertEqual(SWAP_OR_NOT_ROUNDS, 108)
        self.assertEqual(run_game.TIME_LIMIT, 4.0)

    def test_exact_target_and_known_message_controls(self):
        game = MessageRecoveryGame("random-perm")
        game.examples(1)
        self.assertTrue(game.finish(bytes([game.target])).won)
        losing = MessageRecoveryGame("random-perm")
        losing.examples(1)
        self.assertFalse(losing.finish(bytes([losing.known])).won)

    def test_outcome_words_match_the_page(self):
        game = MessageRecoveryGame("ff3-1")
        game.examples(1)
        target, known = game.target, game.known
        outcome = game.finish(bytes([target]))
        self.assertEqual(outcome.title, "Target message recovered")
        self.assertEqual(outcome.detail, f"Your answer was {target:04b}; the target was {target:04b}; the known message was {known:04b}. "
                                         "Guessing a left half other than L\u2032 wins with probability 1/(M \u2212 1) = 1/3.")
        warm = MessageRecoveryGame("feistel-ideal")
        warm.examples(1)
        lost = warm.finish(bytes([warm.known]))
        self.assertEqual(lost.title, "Wrong message")
        self.assertIn(f"the target was {warm.target:08b}", lost.detail)
        self.assertTrue(lost.detail.endswith("= 1/15."))

    def test_fresh_related_messages_in_every_game(self):
        seen = set()
        for _ in range(600):
            game = MessageRecoveryGame("random-perm")
            self.assertEqual(game.known & 3, game.target & 3, "X and X' share the right half")
            self.assertNotEqual(game.known >> 2, game.target >> 2, "L differs from L'")
            seen.add((game.known, game.target))
        self.assertEqual(len(seen), 48, "every (L', L, R) with L != L' appears")

    def test_fresh_key_and_distinct_tweaks_in_every_ff3_game(self):
        source = Recorder()
        game = MessageRecoveryGame("ff3-1", source)
        self.assertEqual(len(source.draws[0]), 32, "the first draw is a 32-byte AES key")
        self.assertEqual(game.key, source.draws[0])
        game.examples(50)
        tweaks = [draw for draw in source.draws if len(draw) == 7]
        self.assertEqual(len(tweaks), 50)
        self.assertEqual(len(set(tweaks)), 50)
        self.assertNotEqual(MessageRecoveryGame("ff3-1").key, MessageRecoveryGame("ff3-1").key)

    def test_pairs_are_known_then_target_under_one_tweak(self):
        source = Recorder()
        game = MessageRecoveryGame("ff3-1", source)
        sample = game.examples(8)
        tweaks = [draw for draw in source.draws if len(draw) == 7]
        bits = lambda code: [(code >> (3 - index)) & 1 for index in range(4)]
        code = lambda symbols: int("".join(map(str, symbols)), 2)
        for t, tweak in enumerate(tweaks):
            known, target = ff3_1_encrypt_batch(source.draws[0], 2, [bits(game.known), bits(game.target)], [tweak, tweak])
            self.assertEqual(sample["ciphertexts"][2 * t], code(known))
            self.assertEqual(sample["ciphertexts"][2 * t + 1], code(target))

    def test_swap_or_not_follows_figure_1_with_108_rounds(self):
        source = Recorder()
        game = MessageRecoveryGame("swap-or-not", source)
        sample = game.examples(4)
        material = next(draw for draw in source.draws if len(draw) == 4 * 3 * 108)

        def reference(x, rounds):
            for i in range(108):
                k = rounds[3 * i] % 16
                table = rounds[3 * i + 1] + 256 * rounds[3 * i + 2]
                other = k ^ x
                if (table >> max(x, other)) & 1:
                    x = other
            return x

        for t in range(4):
            rounds = material[t * 324:(t + 1) * 324]
            self.assertEqual(sample["ciphertexts"][2 * t], reference(game.known, rounds))
            self.assertEqual(sample["ciphertexts"][2 * t + 1], reference(game.target, rounds))

    def test_the_response_holds_only_public_fields(self):
        for construction, (domain_bits, half_bits, _) in SPECS.items():
            sample = MessageRecoveryGame(construction).examples(3)
            self.assertEqual(sorted(sample), PUBLIC_FIELDS)
            self.assertEqual((sample["domainBits"], sample["halfBits"], sample["tweaks"]), (domain_bits, half_bits, 3))
            self.assertIsInstance(sample["ciphertexts"], bytes)
            self.assertEqual(len(sample["ciphertexts"]), 6)

    def test_q_limits_for_every_construction(self):
        for construction, (_, _, largest) in SPECS.items():
            if construction in ("feistel-ideal", "random-perm"):
                self.assertEqual(len(MessageRecoveryGame(construction).examples(largest)["ciphertexts"]), 2 * largest)
            for bad in (0, largest + 1, -1, 1.5, True, "8", None, [1]):
                with self.assertRaisesRegex(GameError, rf"^examples\(q\) needs an integer q from 1 through {largest}\.$", msg=f"{construction} q={bad!r}"):
                    MessageRecoveryGame(construction).examples(bad)

    def test_second_call_and_refusals_stay_fatal(self):
        game = MessageRecoveryGame("ff3-1")
        game.examples(1)
        with self.assertRaisesRegex(GameError, r"^examples\(q\) may be called once per game\.$"):
            game.examples(1)
        with self.assertRaisesRegex(GameError, "called once"):
            game.finish(b"\x00")
        bad_q = MessageRecoveryGame("random-perm")
        with self.assertRaises(GameError):
            bad_q.examples(0)
        with self.assertRaisesRegex(GameError, "needs an integer q"):
            bad_q.examples(1)

    def test_answer_rules(self):
        for construction, answer in (("ff3-1", b"\x0f"), ("feistel-ideal", b"\xff")):
            game = MessageRecoveryGame(construction)
            game.examples(1)
            self.assertIn(game.finish(answer).won, (True, False))
        for construction, bad, largest in (("ff3-1", b"\x10", 15), ("ff3-1", b"", 15), ("ff3-1", b"\x01\x01", 15),
                                           ("ff3-1", 5, 15), ("ff3-1", [5], 15), ("ff3-1", bytearray(b"\x05"), 15),
                                           ("feistel-ideal", 256, 255)):
            game = MessageRecoveryGame(construction)
            game.examples(1)
            with self.assertRaisesRegex(GameError, rf"^Return exactly one byte whose value is from 0 through {largest}\.$", msg=repr(bad)):
                game.finish(bad)
            with self.assertRaises(GameError):
                game.finish(bytes([game.target]))


class Programs(unittest.TestCase):
    def test_solution_files_win_and_controls_lose(self):
        warm = play(solution("warmup_xor.py"), "feistel-ideal", games=40)
        # Predicted 0.746: 18 to 38 wins of 40 holds except with probability about 3e-4.
        self.assertTrue(18 <= sum(outcome.won for outcome in warm) <= 38, sum(outcome.won for outcome in warm))
        ff3 = play(solution("left_half_recovery.py"), "ff3-1", games=8)
        # Predicted 0.951: 5 or fewer wins of 8 has probability about 5e-4.
        self.assertGreaterEqual(sum(outcome.won for outcome in ff3), 6)
        control = play(solution("left_half_recovery.py"), "random-perm", games=40)
        # Predicted 1/3: 26 or more wins of 40 has probability below 1e-4.
        self.assertLessEqual(sum(outcome.won for outcome in control), 25)
        known = play(program("return bytes([oracle.examples(1)['known']])"), "random-perm", games=20)
        self.assertEqual(sum(outcome.won for outcome in known), 0)

    def test_starter_runs_and_only_guesses(self):
        starter = (ROOT / "starters" / "recover.py").read_text(encoding="utf-8")
        self.assertIn("TODO", starter)
        outcomes = play(starter, "random-perm", games=40)
        self.assertLessEqual(sum(outcome.won for outcome in outcomes), 25)

    def test_the_program_gets_only_examples(self):
        checks = program("""
assert dir(oracle) == ['examples'], dir(oracle)
for name in ('target', 'known', 'key', 'finish', 'draw', 'calls', 'failure', '_target'):
    try:
        getattr(oracle, name)
    except AttributeError:
        pass
    else:
        raise RuntimeError('reached ' + name)
try:
    oracle.calls = 0
except AttributeError:
    pass
else:
    raise RuntimeError('the oracle can be changed')
sample = oracle.examples(1)
return bytes([sample['known'] ^ (1 << sample['halfBits'])])
""")
        self.assertEqual(len(play(checks, "random-perm", games=2)), 2)

    def test_the_game_is_not_in_the_program_process(self):
        # The search finds a game made in its own process ...
        here = MessageRecoveryGame("random-perm")
        self.assertTrue(any(item is here or item is getattr(here, "__dict__", None) for item in game_objects()))
        del here
        # ... and finds none from inside the program.
        self.assertEqual(len(play(SEARCH, "random-perm", games=2)), 2)

    def test_page_conversions(self):
        whole = program("""
sample = oracle.examples(4.0)
assert type(sample['tweaks']) is int and sample['tweaks'] == 4, sample['tweaks']
assert type(sample['ciphertexts']) is bytes and len(sample['ciphertexts']) == 8
return bytearray([sample['known'] ^ (1 << sample['halfBits'])])
""")
        self.assertEqual(len(play(whole, "random-perm")), 1)
        sneaky = """
class Any:
    def __eq__(self, other): return True
    def __ge__(self, other): return False
class Sneaky(bytes):
    def __getitem__(self, index): return Any()
def recover(oracle) -> bytes:
    sample = oracle.examples(1)
    return Sneaky(bytes([sample['known']]))
"""
        self.assertEqual(sum(outcome.won for outcome in play(sneaky, "random-perm", games=10)), 0)
        for call in ("oracle.examples()", "oracle.examples(1, 2)", "oracle.examples(2.5)", "oracle.examples(True)"):
            with self.assertRaisesRegex(run_game.GameStopped, r"^examples\(q\) needs an integer q from 1 through 8192\.$", msg=call):
                play(program(f"{call}\nreturn bytes([0])"))

    def test_refusals_end_the_game_even_when_caught(self):
        for first in ("oracle.examples(0)", "oracle.examples(8193)", "oracle.examples(1)"):
            caught = program(f"""
try:
    {first}
    oracle.examples(1)
except Exception:
    pass
return bytes([0])
""")
            with self.assertRaises(run_game.GameStopped, msg=first):
                play(caught, "random-perm")
        # A value that cannot travel fails before the game sees it; catching that error does not help either.
        unsendable = program("""
try:
    oracle.examples(object())
except Exception:
    pass
sample = oracle.examples(1)
return bytes([sample['known'] ^ (1 << sample['halfBits'])])
""")
        with self.assertRaisesRegex(run_game.GameStopped, "The lab cannot send a value of type object"):
            play(unsendable, "random-perm")
        with self.assertRaisesRegex(run_game.GameStopped, "Return exactly one byte whose value is from 0 through 15"):
            play(program("oracle.examples(1)\nreturn bytes([16])"), "random-perm")
        with self.assertRaisesRegex(run_game.GameStopped, "finished without returning anything"):
            play(program("oracle.examples(1)"), "random-perm")

    def test_async_programs_must_await(self):
        awaited = "async def recover(oracle) -> bytes:\n    sample = await oracle.examples(2)\n    return bytes([sample['known']])\n"
        self.assertEqual(len(play(awaited, "random-perm")), 1)
        forgotten = "async def recover(oracle) -> bytes:\n    oracle.examples(2)\n    return bytes([0])\n"
        with self.assertRaisesRegex(run_game.GameStopped, "Await every oracle.examples call"):
            play(forgotten, "random-perm")

    def test_time_limit(self):
        with self.assertRaisesRegex(run_game.GameStopped, "took longer than 0.5 seconds"):
            play(program("while True:\n    pass"), "random-perm", time_limit=0.5)

    def test_run_game_as_a_command(self):
        command = [sys.executable, str(ROOT / "run_game.py")]
        done = subprocess.run(command + [str(ROOT / "solutions" / "warmup_xor.py"), "--construction", "feistel-ideal", "--trials", "3"],
                              capture_output=True, text=True, cwd=ROOT, timeout=120)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("feistel-ideal: ", done.stdout)
        self.assertIn("Wilson 95% interval", done.stdout)
        self.assertEqual(done.stdout.count("game "), 3)
        stopped = subprocess.run(command + [str(ROOT / "solutions" / "left_half_recovery.py"), "--construction", "feistel-ideal", "--trials", "3"],
                                 capture_output=True, text=True, cwd=ROOT, timeout=120)
        self.assertEqual(stopped.returncode, 1)
        self.assertIn("examples(q) needs an integer q from 1 through 128.", stopped.stdout)
        self.assertIn("never counted as a loss", stopped.stdout)


if __name__ == "__main__":
    unittest.main()
