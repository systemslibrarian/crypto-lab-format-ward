import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from labkit.game import GameError, MessageRecoveryGame  # noqa: E402
from oracle import fixture_output  # noqa: E402


class KitTests(unittest.TestCase):
    def test_shared_ff3_fixtures(self):
        cases = json.loads((ROOT / "fixtures" / "vectors.json").read_text(encoding="utf-8"))
        for case in cases:
            self.assertEqual(fixture_output(case), case["ciphertext"], case["name"])

    def test_exact_target_and_known_message_controls(self):
        game = MessageRecoveryGame("random-perm")
        game.examples(1)
        self.assertTrue(game.finish(bytes([game.target])))
        losing = MessageRecoveryGame("random-perm")
        losing.examples(1)
        self.assertFalse(losing.finish(bytes([losing.known])))

    def test_wrong_type_and_second_call_fail_closed(self):
        game = MessageRecoveryGame("ff3-1")
        game.examples(1)
        with self.assertRaisesRegex(GameError, "called once"):
            game.examples(1)
        with self.assertRaisesRegex(GameError, "called once"):
            game.finish(b"\x00")
        wrong = MessageRecoveryGame("ff3-1")
        wrong.examples(1)
        with self.assertRaisesRegex(GameError, "exactly one"):
            wrong.finish(0)


if __name__ == "__main__":
    unittest.main()
