"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402
from labkit import secp256k1 as curve  # noqa: E402

N = curve.N
# Rows copied from the published BIP 340 vector file.
ROWS = {row["index"]: row for row in json.loads((ROOT / "fixtures" / "adaptor-secret.json").read_text(encoding="utf-8"))["rows"]}


def h(text):
    return bytes.fromhex(text)


def swaps_by_parity():
    """Four swaps that cover every pair (parity on ledger B, parity on ledger A)."""
    found = {}
    while len(found) < 4:
        swap = oracle.new_swap()
        found.setdefault((swap.pre_b.parity, swap.pre_a.parity), swap)
    return found


SWAPS = swaps_by_parity()


def published_swap(index, parity):
    """A swap whose completed signature for ledger A is a published one: s_hat is that s with t taken out."""
    row, base = ROWS[index], SWAPS["even", parity]
    signature = h(row["signature"])
    s = int.from_bytes(signature[32:], "big")
    pre = base.pre_a._replace(sum_x=signature[:32], s_hat=(s - base.t if parity == "even" else s + base.t) % N)
    return base._replace(pre_a=pre, public_a=h(row["public_key"]), message_a=h(row["message"]).decode("utf-8")), signature


class PublishedTests(unittest.TestCase):
    def test_all_published_bip340_rows(self):
        self.assertEqual(sorted(ROWS), list(range(19)))
        for index, row in ROWS.items():
            self.assertEqual(curve.verify(h(row["public_key"]), h(row["message"]), h(row["signature"])), row["valid"], index)

    def test_published_key_pairs_have_one_winning_sign(self):
        for index in (0, 1, 2, 3, 15):
            secret, public = int(ROWS[index]["secret_key"], 16), h(ROWS[index]["public_key"])
            swap = SWAPS["even", "even"]._replace(T=public)
            plain, negative = (oracle.evaluate_secret(curve.to_bytes(value), swap) for value in (secret, N - secret))
            self.assertEqual({plain.won, negative.won}, {True, False}, index)
            self.assertEqual((plain.matches_minus_T, negative.matches_minus_T), (negative.won, plain.won), index)
            self.assertTrue(oracle.evaluate_secret(curve.to_bytes(curve.even_y(secret)[0]), swap).won, index)

    def test_published_signatures_complete_a_pre_signature(self):
        for index in (15, 16, 17):  # their messages are plain text, so they fit the ledger as they are
            for parity in ("even", "odd"):
                swap, signature = published_swap(index, parity)
                self.assertEqual(oracle.complete(swap.pre_a, swap.t), signature)
                self.assertTrue(oracle.evaluate_completion(signature, swap).won)
                self.assertFalse(oracle.evaluate_completion(swap.pre_a.sum_x + curve.to_bytes(swap.pre_a.s_hat), swap).won)


class GameTests(unittest.TestCase):
    def test_secret_needs_the_range_and_the_point(self):
        # Row 0 has the secret key 3, so 3 + n still fits into 32 bytes and has the same point.
        swap = SWAPS["even", "even"]._replace(T=h(ROWS[0]["public_key"]))

        def judge(value):
            return tuple(oracle.evaluate_secret(curve.to_bytes(value), swap))[:4]

        self.assertEqual(judge(3), (True, True, False, True))
        self.assertEqual(judge(3 + N), (False, True, False, False))
        self.assertEqual(judge(N - 3), (True, False, True, False))
        self.assertEqual(judge(4), (True, False, False, False))
        self.assertTrue(judge(N - 1)[0])
        for value in (0, N):
            self.assertEqual(judge(value), (False, False, False, False))

    def test_titles_name_what_went_wrong_as_the_page_does(self):
        swap = SWAPS["odd", "even"]

        def secret(value):
            return oracle.judge(curve.to_bytes(value), swap, "extract-secret")

        self.assertEqual(secret(swap.t).title, "Secret extracted: t·G = T")
        self.assertIn("an odd y", secret(swap.t).detail)
        self.assertEqual(secret(N - swap.t).title, "Right number, wrong sign")
        self.assertEqual(secret(N + 1).title, "This number cannot be the secret")
        self.assertEqual(secret(0).title, "This number cannot be the secret")
        self.assertEqual(secret(5).title, "Not the secret behind T")

        def completion(answer):
            return oracle.judge(answer, swap, "complete-signature")

        pre, right = swap.pre_a, oracle.complete(swap.pre_a, swap.t)
        self.assertEqual(completion(right).title, "Ledger A accepted your signature")
        self.assertIn("an odd y on ledger B and an even y on ledger A", completion(right).detail)
        self.assertEqual(completion(swap.signature_b).title, "This signature is already on ledger B")
        self.assertEqual(completion(pre.sum_x + curve.to_bytes(pre.s_hat)).title, "This is still the pre-signature")
        self.assertEqual(completion(swap.pre_b.sum_x + right[32:]).title, "The first 32 bytes are not x(R + T)")
        self.assertEqual(completion(oracle.complete(pre, swap.t, "odd")).title, "Right secret, wrong sign")
        self.assertEqual(completion(pre.sum_x + curve.to_bytes(7)).title, "Ledger A refused this signature")

    def test_info_gives_what_bob_knows_and_every_game_is_new(self):
        swap = SWAPS["even", "odd"]
        first, second = (oracle.Game(name, swap).info() for name in oracle.EXERCISES)
        self.assertEqual(set(first), {"T", "ledger_b"})
        self.assertEqual(set(second), {"T", "ledger_b", "ledger_a"})
        self.assertEqual(set(second["ledger_a"]), {"pre_signature", "public_key", "message"})
        self.assertEqual(second["ledger_b"], first["ledger_b"])
        for pre in (second["ledger_b"]["pre_signature"], second["ledger_a"]["pre_signature"]):
            self.assertEqual({name: type(value) for name, value in pre.items()}, {"R": bytes, "sum_x": bytes, "parity": str, "s_hat": bytes})
        shown = json.dumps(second, default=bytes.hex)
        for secret in (swap.t, N - swap.t):
            self.assertNotIn(curve.to_bytes(secret).hex(), shown)
        a, b = (oracle.create_game("complete-signature").info() for _ in range(2))
        self.assertNotEqual(a["T"], b["T"])
        self.assertNotEqual(a["ledger_a"]["public_key"], b["ledger_a"]["public_key"])
        self.assertNotEqual(a["ledger_a"]["message"], b["ledger_a"]["message"])
        self.assertRegex(a["ledger_a"]["message"], r"^Ledger A: 0\.10 units, Alice to Bob, swap [0-9a-f]{8}$")
        self.assertNotEqual(a["ledger_a"]["pre_signature"]["R"], a["ledger_b"]["pre_signature"]["R"])

    def test_misuse_stops_the_game(self):
        swap = SWAPS["even", "even"]
        for exercise, size in (("extract-secret", 32), ("complete-signature", 64)):
            for wrong in (None, 7, "text", True, [1, 2], (bytes(32), bytes(32))):
                with self.assertRaisesRegex(TypeError, f"one bytes value of {size} bytes"):
                    oracle.Game(exercise, swap).finish(wrong)
            for length in (0, size - 1, size + 1):
                with self.assertRaisesRegex(ValueError, f"must be exactly {size} bytes, but you returned {length}"):
                    oracle.Game(exercise, swap).finish(bytes(length))
        # As on the page, None, [] and () all mean "no argument"; anything else stops the game.
        for empty in ((), (None,), ([],), ((),)):
            self.assertIn("T", oracle.Game("extract-secret", swap).info(*empty))
        for wrong in (("T",), (b"",), (0,), (False,), ({},), ([None],), (None, None)):
            with self.assertRaisesRegex(TypeError, "nothing between the parentheses"):
                oracle.Game("extract-secret", swap).info(*wrong)
        game = oracle.Game("extract-secret", swap)
        for _ in range(oracle.INFO_LIMIT):
            game.info()
        with self.assertRaisesRegex(RuntimeError, "at most 8 calls"):
            game.info()
        with self.assertRaises(ValueError):
            oracle.create_game("rogue-key")


class ProgramTests(unittest.TestCase):
    def results(self, path, exercise):
        """Play one game in each of the four parity cases."""
        start, won = run_game.load_program(path), {}
        create = run_game.lab.create_game
        try:
            for parities, swap in SWAPS.items():
                run_game.lab.create_game = lambda name, swap=swap: oracle.Game(name, swap)
                with contextlib.redirect_stdout(io.StringIO()):  # the starters print what arrived
                    won[parities] = run_game.play(start(), exercise).won
        finally:
            run_game.lab.create_game = create
        return won

    def changed(self, name, before, after):
        solution = (ROOT / "solutions" / name).read_text(encoding="utf-8")
        self.assertEqual(solution.count(before), 1)
        path = Path(self.folder.name) / name
        path.write_text(solution.replace(before, after), encoding="utf-8")
        return path

    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)

    def test_solutions_win_in_every_case_and_starters_and_controls_never(self):
        for exercise in oracle.EXERCISES:
            name = exercise.replace("-", "_") + ".py"
            self.assertEqual(set(self.results(ROOT / "solutions" / name, exercise).values()), {True}, exercise)
            self.assertEqual(set(self.results(ROOT / "starters" / name, exercise).values()), {False}, exercise)
        control = self.changed("extract_secret.py", "t = s - s_hat", "t = s")
        self.assertEqual(set(self.results(control, "extract-secret").values()), {False})
        control = self.changed("complete_signature.py", " + sign_of(pre_a) * t", "")
        self.assertEqual(set(self.results(control, "complete-signature").values()), {False})

    def test_a_program_that_ignores_the_sign_wins_only_some_cases(self):
        ignored = self.changed("extract_secret.py", 'if pre["parity"] == "odd":', "if False:")
        self.assertEqual(self.results(ignored, "extract-secret"), {(b, a): b == "even" for b, a in SWAPS})
        ignored = self.changed("complete_signature.py", 'return 1 if pre["parity"] == "even" else -1', "return 1")
        self.assertEqual(self.results(ignored, "complete-signature"), {(b, a): a == b for b, a in SWAPS})

    def test_the_command_line_picks_the_exercise_and_counts(self):
        for folder, name, line in (("solutions", "extract_secret", "extract-secret: 2/2 wins"), ("starters", "complete_signature", "complete-signature: 0/2 wins")):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / f"{name}.py"), "--trials", "2"]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
