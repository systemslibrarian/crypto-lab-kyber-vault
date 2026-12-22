"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402
from labkit import toy_kpke as kpke  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "key-mismatch.json").read_text(encoding="utf-8"))
SOLUTION = (ROOT / "solutions" / "key_reuse.py").read_text(encoding="utf-8")
CONTROL_FROM = "u = encode([U_WORD] + [0] * (N - 1), DU)"
CONTROL_TO = "u = encode([0] * N, DU)"


def fixture_game(exercise):
    return oracle.Game(exercise, bytes.fromhex(FIXTURE["d"]), bytes.fromhex(FIXTURE["z"]))


def program(source):
    namespace = {"__name__": "__student__"}
    exec(compile(source, "<test program>", "exec"), namespace)
    return namespace["recover"]


def crafted(j, y):
    """u = the constant 208, v = Decompress_4(y) at coefficient j only."""
    return kpke.byte_encode([64] + [0] * (kpke.N - 1), 10) + kpke.byte_encode([y if i == j else 0 for i in range(kpke.N)], 4)


class ToyKpkeTests(unittest.TestCase):
    def test_hashes_match_the_published_fips_202_examples(self):
        published = FIXTURE["published_hashes"]
        self.assertEqual(kpke.H(b"").hex(), published["sha3_256_empty"])
        self.assertEqual(hashlib.sha3_512(b"abc").hexdigest(), published["sha3_512_abc"])
        self.assertEqual(kpke.G(b"abc")[0].hex() + kpke.G(b"abc")[1].hex(), published["sha3_512_abc"])
        self.assertEqual(hashlib.shake_128(b"").hexdigest(32), published["shake128_empty_32"])
        self.assertEqual(kpke.J(b"").hex(), published["shake256_empty_32"])

    def test_compression_and_encoding_match_the_fixture(self):
        self.assertEqual([kpke.decompress(y, 4) for y in range(16)], FIXTURE["decompress_4"])
        self.assertEqual(kpke.decompress(64, 10), FIXTURE["decompress_10_of_64"])
        for d, table in ((1, FIXTURE["compress_1"]), (4, FIXTURE["compress_4"]), (10, FIXTURE["compress_10"])):
            self.assertEqual({x: kpke.compress(int(x), d) for x in table}, table)
        example = FIXTURE["byte_encode_10"]
        self.assertEqual(kpke.byte_encode(example["values"], 10).hex(), example["bytes"])
        self.assertEqual(kpke.byte_decode(bytes.fromhex(example["bytes"]), 10), example["values"])

    def test_keys_and_ciphertexts_match_the_fixture(self):
        key = oracle.server_keygen(bytes.fromhex(FIXTURE["d"]), bytes.fromhex(FIXTURE["z"]))
        self.assertEqual(key.public_key.hex(), FIXTURE["public_key"])
        self.assertEqual(key.public_key_hash.hex(), FIXTURE["public_key_hash"])
        self.assertEqual(key.secret, FIXTURE["secret"])
        message = bytes.fromhex(FIXTURE["message"])
        shared, randomness = kpke.G(message + key.public_key_hash)
        self.assertEqual(shared.hex(), FIXTURE["honest_shared_key"])
        self.assertEqual(kpke.encrypt(key.public_key, message, randomness).hex(), FIXTURE["honest_ciphertext"])
        self.assertEqual(kpke.encrypt(key.public_key, message, bytes.fromhex(FIXTURE["bare_r"])).hex(), FIXTURE["bare_ciphertext"])
        for name in ("honest_ciphertext", "bare_ciphertext"):
            self.assertEqual(kpke.decrypt(key.secret, bytes.fromhex(FIXTURE[name])), message)

    def test_every_server_decapsulates_as_the_fixture_says(self):
        key = oracle.server_keygen(bytes.fromhex(FIXTURE["d"]), bytes.fromhex(FIXTURE["z"]))

        def keys(ciphertext):
            return {kind: (lambda k: None if k is None else k.hex())(oracle.decapsulate(kind, key, ciphertext).key) for kind in oracle.EXERCISES}

        for name, ciphertext in (("honest", FIXTURE["honest_ciphertext"]), ("zero", "00" * 224)):
            self.assertEqual(keys(bytes.fromhex(ciphertext)), {kind: FIXTURE["keys"][kind][name] for kind in oracle.EXERCISES})
        for row in FIXTURE["crafted"]:
            ciphertext = crafted(row["coefficient"], row["v_word"])
            self.assertEqual(ciphertext.hex(), row["ciphertext"])
            self.assertEqual(kpke.decrypt(key.secret, ciphertext).hex(), row["decrypted_message"])
            self.assertEqual(keys(ciphertext), row["keys"])
        # The check compares the whole ciphertext: an honest one with one word of u or of v changed by 1
        # still decrypts to the same message, and is refused all the same.
        for position, flip in ((0, 0x01), (223, 0x10)):
            changed = bytearray(bytes.fromhex(FIXTURE["honest_ciphertext"]))
            changed[position] ^= flip
            changed = bytes(changed)
            self.assertEqual(kpke.decrypt(key.secret, changed).hex(), FIXTURE["message"])
            self.assertIsNone(oracle.decapsulate("explicit-rejection", key, changed).key)
            self.assertEqual(oracle.decapsulate("implicit-rejection", key, changed), (kpke.J(key.z + changed), False))


class GameTests(unittest.TestCase):
    def test_the_solution_wins_against_key_reuse_and_loses_against_both_checks(self):
        game = fixture_game("key-reuse")
        result = game.finish(program(SOLUTION)(game))
        self.assertEqual((result.won, result.title), (True, "All 128 coefficients recovered"))
        for exercise in ("explicit-rejection", "implicit-rejection"):
            game = fixture_game(exercise)
            result = game.finish(program(SOLUTION)(game))
            self.assertFalse(result.won)
            self.assertIn("256 of your 256 ciphertexts", result.detail)

    def test_the_control_without_the_constant_u_loses(self):
        control = SOLUTION.replace(CONTROL_FROM, CONTROL_TO)
        self.assertNotEqual(control, SOLUTION)
        game = fixture_game("key-reuse")
        answer = program(control)(game)
        self.assertEqual(answer, [0] * 128)
        self.assertFalse(game.finish(answer).won)

    def test_each_rule_of_the_win_on_its_own(self):
        secret = FIXTURE["secret"]
        for position in (0, 63, 127):
            for other in (-2, -1, 0, 1, 2):
                if other == secret[position]:
                    continue
                answer = list(secret)
                answer[position] = other
                result = oracle.judge("key-reuse", secret, answer, 300, 170, 0)
                self.assertEqual((result.won, result.title), (False, "127 of 128 coefficients right"))
                self.assertIn(f"counted from 0: {position}.", result.detail)
        lucky = {kind: oracle.judge(kind, secret, secret, 256, 0, 256) for kind in oracle.EXERCISES}
        self.assertEqual(lucky["key-reuse"].title, "All 128 coefficients recovered")
        for kind in ("explicit-rejection", "implicit-rejection"):
            self.assertEqual((lucky[kind].won, lucky[kind].title), (True, "All 128 coefficients right, but only by luck"))
            self.assertIn("less than once in 10^54 games", lucky[kind].detail)

    def test_every_explanation(self):
        secret = FIXTURE["secret"]
        wrong = [0 if value else 1 for value in secret]
        self.assertIn("made no key checks", oracle.judge("key-reuse", secret, wrong, 0, 0, 0).detail)
        self.assertIn("None of your key checks answered \"the keys match\". Check the layout of your ciphertext (160 bytes of u, then 64 bytes of v) and your key: K = SHA3-256 of the 16 message bytes.", oracle.judge("key-reuse", secret, wrong, 5, 0, 0).detail)
        self.assertIn("work out for which secret values", oracle.judge("key-reuse", secret, wrong, 5, 2, 0).detail)
        self.assertIn("had no key at all", oracle.judge("explicit-rejection", secret, wrong, 5, 0, 5).detail)
        self.assertIn("fallback key J(z || c)", oracle.judge("implicit-rejection", secret, wrong, 5, 0, 5).detail)
        self.assertIn("refused 1 of your 1 ciphertext. For each refused", oracle.judge("explicit-rejection", secret, wrong, 1, 0, 1).detail)
        self.assertIn("and 120 more", oracle.judge("key-reuse", secret, wrong, 5, 2, 0).detail)

    def test_info_gives_the_public_key_only_and_every_game_is_new(self):
        game = fixture_game("implicit-rejection")
        self.assertEqual(game.info(), {"public_key": bytes.fromhex(FIXTURE["public_key"])})
        first, second = oracle.create_game("key-reuse"), oracle.create_game("key-reuse")
        self.assertNotEqual(first.info()["public_key"], second.info()["public_key"])
        self.assertNotEqual(first._key.secret, second._key.secret)
        self.assertNotEqual(first._key.z, second._key.z)
        # s learned in one game is wrong in the next one.
        self.assertFalse(second.finish(first._key.secret).won)

    def test_wrong_answers_arguments_and_extra_calls_stop_the_game(self):
        for wrong in (None, b"\x00" * 128, "0" * 128, 7, [0] * 127, [0] * 129, [3] + [0] * 127, [-3] + [0] * 127, [True] + [0] * 127, [0.5] + [0] * 127):
            with self.assertRaises((TypeError, ValueError)):
                fixture_game("key-reuse").finish(wrong)
        self.assertTrue(fixture_game("key-reuse").finish([float(value) for value in FIXTURE["secret"]]).won)
        good = bytes.fromhex(FIXTURE["honest_ciphertext"])
        game = fixture_game("key-reuse")
        self.assertTrue(game.check([good, bytes.fromhex(FIXTURE["keys"]["key-reuse"]["honest"])]))
        for arguments, says in (
            ((good,), "with two values"),
            ((good, bytes(32), bytes(32)), "with two values"),
            ((good[:-1], bytes(32)), r"exactly 224 bytes \(160 for u, then 64 for v\), but you sent 223"),
            ((good + b"\x00", bytes(32)), "but you sent 225"),
            ((good, bytes(31)), "key must be exactly 32 bytes, but you sent 31"),
            ((list(good), bytes(32)), "ciphertext must be bytes, 224"),
            ((good.hex(), bytes(32)), "ciphertext must be bytes, 224"),
            ((good, "00" * 32), "key must be bytes, 32"),
            ((good, list(bytes.fromhex(FIXTURE["keys"]["key-reuse"]["honest"]))), "key must be bytes, 32"),
        ):
            with self.assertRaisesRegex((TypeError, ValueError), says):
                fixture_game("key-reuse").check(*arguments)
        with self.assertRaises(TypeError):
            game.info("please")
        for wrong in (("please",), ([1],), ("a", "b")):
            with self.assertRaisesRegex(TypeError, "nothing between the parentheses"):
                fixture_game("key-reuse").info(*wrong)
        # The page receives info([]) and info(()) exactly as info(), so both are accepted here too.
        self.assertEqual(fixture_game("key-reuse").info([]), fixture_game("key-reuse").info(()))
        busy = fixture_game("key-reuse")
        for _ in range(oracle.CHECK_BUDGET):
            busy.check(good, bytes(32))
        with self.assertRaisesRegex(RuntimeError, "allows 512 queries in total, and this call to oracle.check with 1 input brings your total to 513"):
            busy.check(good, bytes(32))
        for _ in range(oracle.INFO_LIMIT):
            busy.info()
        with self.assertRaisesRegex(RuntimeError, "at most 8 calls"):
            busy.info()


class CheckManyTests(unittest.TestCase):
    def test_many_checks_in_one_call_answer_in_order(self):
        game = fixture_game("key-reuse")
        pairs, expected = [], []
        for row in FIXTURE["crafted"]:
            message = bytes.fromhex(row["decrypted_message"])
            flipped = message[:-1] + bytes([message[-1] ^ 0x80])
            pairs += [(bytes.fromhex(row["ciphertext"]), kpke.H(message)), (bytes.fromhex(row["ciphertext"]), kpke.H(flipped))]
            expected += [True, False]
        self.assertEqual(game.check_many(pairs), expected)
        self.assertEqual(game.check_many(*pairs), expected)  # the page cannot tell these two calls apart
        result = game.finish([0] * 128)
        self.assertFalse(result.won)
        self.assertEqual((game._checks, game._matches), (24, 12))

    def test_wrong_lists_and_the_shared_budget_stop_the_game(self):
        good = bytes.fromhex(FIXTURE["honest_ciphertext"])
        pair = (good, bytes(32))
        for argument, says in (
            ([], "list of \\(ciphertext, key\\) pairs, at least one"),
            (good, "list of \\(ciphertext, key\\) pairs, at least one"),
            ([pair, (good,)], "Pair 1 \\(counted from 0\\) must be"),
            ([pair, (good[:-2], bytes(32))], "Wrong length in pair 1: the ciphertext must be exactly 224 bytes .* but you sent 222"),
            ([pair, pair, (good, bytes(33))], "Wrong length in pair 2: the key must be exactly 32 bytes, but you sent 33"),
            ([(list(good), bytes(32))], "In pair 0, the ciphertext must be bytes, 224"),
            ([(good, "key")], "In pair 0, the key must be bytes, 32"),
            ([pair] * 129, "oracle.check_many takes at most 128 pairs in one call, but your list has 129. Split it into several calls."),
        ):
            with self.assertRaisesRegex((TypeError, ValueError, RuntimeError), says):
                fixture_game("key-reuse").check_many(argument)
        with self.assertRaisesRegex(ValueError, "Pair 0 \\(counted from 0\\) must be"):
            fixture_game("key-reuse").check_many(good, bytes(32))
        self.assertEqual(len(fixture_game("key-reuse").check_many([pair] * 128)), 128)
        mixed = fixture_game("key-reuse")
        for _ in range(3):
            mixed.check_many([pair] * 128)
        mixed.check_many([pair] * 127)
        self.assertFalse(mixed.check(*pair))
        with self.assertRaisesRegex(RuntimeError, "allows 512 queries in total, and this call to oracle.check_many with 1 input brings your total to 513"):
            mixed.check_many([pair])
        # A list that is too long for the budget is refused for the budget first, as on the page.
        spent = fixture_game("key-reuse")
        for _ in range(3):
            spent.check_many([pair] * 128)
        with self.assertRaisesRegex(RuntimeError, "with 129 inputs brings your total to 513"):
            spent.check_many([pair] * 129)
        self.assertEqual([oracle.check_cost(x) for x in ([pair] * 3, [], None)], [3, 1, 1])


class ProgramTests(unittest.TestCase):
    def test_solution_wins_fresh_games_and_the_starter_does_not(self):
        start = run_game.load_program(ROOT / "solutions" / "key_reuse.py")
        for _ in range(2):
            self.assertTrue(run_game.play(start(), "key-reuse").won)
        self.assertFalse(run_game.play(run_game.load_program(ROOT / "starters" / "key_reuse.py")(), "key-reuse").won)

    def test_the_first_broken_rule_ends_the_game_even_when_caught(self):
        def sneaky(oracle_):
            try:
                oracle_.check(b"short", bytes(32))
            except ValueError:
                pass
            return list(FIXTURE["secret"])

        with self.assertRaises(ValueError):
            run_game.play(sneaky, "key-reuse")

    def test_the_command_line_picks_the_exercise_and_counts(self):
        for folder, extra, line in (
            ("solutions", [], "key-reuse: 1/1 wins"),
            ("solutions", ["--exercise", "implicit-rejection"], "implicit-rejection: 0/1 wins"),
            ("starters", [], "key-reuse: 0/1 wins"),
        ):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / "key_reuse.py"), "--trials", "1", *extra]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
