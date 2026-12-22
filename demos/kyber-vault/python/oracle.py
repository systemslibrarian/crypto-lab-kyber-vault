"""The Kyber Vault game: a toy ML-KEM server that keeps one key pair for the whole game.

Your program may send the server a ciphertext together with a guess of the shared key. The
server decapsulates the ciphertext and says only whether its own key equals your guess:
True ("the keys match") or False ("no match"). Your job is to return the server's secret s.

Three servers answer, one in each exercise:

    key-reuse            decrypts with bare K-PKE and uses K = SHA3-256(m'). No re-encryption check.
    explicit-rejection   re-encrypts m' as FIPS 203 does; a ciphertext that fails gets no key at all.
    implicit-rejection   as ML-KEM: a ciphertext that fails gets the fallback key J(z || c).

This file is a separate Python version of the game on the page. It uses only the Python
standard library.
"""

import os
from collections import namedtuple

from labkit import toy_kpke as kpke

EXERCISES = ("key-reuse", "explicit-rejection", "implicit-rejection")
CHECK_BUDGET = 512            # key checks in one game: one per call of check, one per pair of check_many
PAIRS_PER_CALL = 128          # the most pairs in one call of check_many, as on the page
INFO_LIMIT = 8
SECRET_COEFFICIENTS = kpke.N
U_BYTES = kpke.DU * kpke.N // 8                    # 160 bytes of u in a ciphertext
V_BYTES = kpke.CIPHERTEXT_BYTES - U_BYTES          # then 64 bytes of v

ServerKey = namedtuple("ServerKey", "public_key secret public_key_hash z")
Decapsulation = namedtuple("Decapsulation", "key passed_check")
Result = namedtuple("Result", "won title detail")


def server_keygen(d, z):
    """ML-KEM.KeyGen_internal(d, z) with the toy K-PKE: a new key pair for one game."""
    public_key, secret = kpke.keygen(d)
    return ServerKey(public_key, secret, kpke.H(public_key), z)


def decapsulate(kind, key, ciphertext):
    """What each server does with one ciphertext. key is None when explicit rejection fails."""
    message = kpke.decrypt(key.secret, ciphertext)
    if kind == "key-reuse":
        return Decapsulation(kpke.H(message), None)
    shared_key, randomness = kpke.G(message + key.public_key_hash)
    if kpke.encrypt(key.public_key, message, randomness) == ciphertext:
        return Decapsulation(shared_key, True)
    if kind == "implicit-rejection":
        return Decapsulation(kpke.J(key.z + ciphertext), False)
    return Decapsulation(None, False)


def is_whole(value, lowest, highest):
    """The page receives 2.0 as the number 2, so both accept it. True and False are not numbers."""
    return isinstance(value, (int, float)) and not isinstance(value, bool) and value == int(value) and lowest <= value <= highest


def read_answer(answer):
    """A wrong shape is an error that stops the run. It is never counted as a wrong answer."""
    if not isinstance(answer, (list, tuple)):
        raise TypeError(f"recover(oracle) must return a list of {SECRET_COEFFICIENTS} whole numbers, each from -2 to 2, coefficient 0 first. Bytes, text and single numbers are not accepted.")
    if len(answer) != SECRET_COEFFICIENTS:
        raise ValueError(f"recover(oracle) must return exactly {SECRET_COEFFICIENTS} numbers, but your list has {len(answer)}.")
    for position, item in enumerate(answer):
        if not is_whole(item, -kpke.ETA, kpke.ETA):
            raise ValueError(f"The item at position {position} of your list is not a whole number from -2 to 2.")
    return [int(item) for item in answer]


def read_pair(ciphertext, guess, where=""):
    """Check one (ciphertext, key) pair. `where` names the pair in a list, or is empty for oracle.check."""
    the = (lambda noun: f"In {where}, the {noun}") if where else (lambda noun: f"The {noun}")
    wrong = f"Wrong length in {where}: the" if where else "Wrong length: the"
    if not isinstance(ciphertext, bytes):
        raise TypeError(f"{the('ciphertext')} must be bytes, {kpke.CIPHERTEXT_BYTES} of them.")
    if len(ciphertext) != kpke.CIPHERTEXT_BYTES:
        raise ValueError(f"{wrong} ciphertext must be exactly {kpke.CIPHERTEXT_BYTES} bytes ({U_BYTES} for u, then {V_BYTES} for v), but you sent {len(ciphertext)}.")
    if not isinstance(guess, bytes):
        raise TypeError(f"{the('key')} must be bytes, {kpke.KEY_BYTES} of them.")
    if len(guess) != kpke.KEY_BYTES:
        raise ValueError(f"{wrong} key must be exactly {kpke.KEY_BYTES} bytes, but you sent {len(guess)}.")
    return ciphertext, guess


def as_page_argument(arguments):
    """The page receives f() as [], f(x) as x itself, and f(x, y, ...) as the list [x, y, ...]."""
    return arguments[0] if len(arguments) == 1 else list(arguments)


def read_check(argument):
    """Check the two arguments of oracle.check. A wrong one ends the game as an error."""
    if not isinstance(argument, (list, tuple)) or len(argument) != 2:
        raise ValueError(f"Call oracle.check(ciphertext, key) with two values: a ciphertext of {kpke.CIPHERTEXT_BYTES} bytes and your guess of the key, {kpke.KEY_BYTES} bytes.")
    return read_pair(argument[0], argument[1])


def read_pairs(argument):
    """Check the list of oracle.check_many. Every pair is checked before the server answers any."""
    if not isinstance(argument, (list, tuple)) or len(argument) == 0:
        raise ValueError("Call oracle.check_many(pairs) with a list of (ciphertext, key) pairs, at least one.")
    if len(argument) > PAIRS_PER_CALL:
        raise ValueError(f"oracle.check_many takes at most {PAIRS_PER_CALL} pairs in one call, but your list has {len(argument)}. Split it into several calls.")
    pairs = []
    for index, pair in enumerate(argument):
        if not isinstance(pair, (list, tuple)) or len(pair) != 2:
            raise ValueError(f"Pair {index} (counted from 0) must be (ciphertext, key): two values in brackets.")
        pairs.append(read_pair(pair[0], pair[1], f"pair {index}"))
    return pairs


def check_cost(argument):
    """One key check spends one query of the budget; a list spends one for each pair."""
    return len(argument) if isinstance(argument, (list, tuple)) and len(argument) > 0 else 1


def _ciphertexts(count):
    return f"{count} ciphertext{'' if count == 1 else 's'}"


def _positions(wrong):
    if len(wrong) <= 8:
        return ", ".join(map(str, wrong))
    return f"{', '.join(map(str, wrong[:8]))} and {len(wrong) - 8} more"


def judge(kind, secret, answer, checks, matches, refused):
    """All 64 coefficients must be right. Against a server with the check, that is only luck."""
    wrong = [position for position, value in enumerate(secret) if answer[position] != value]
    if not wrong and kind != "key-reuse":
        return Result(True, f"All {SECRET_COEFFICIENTS} coefficients right, but only by luck",
                      f"The re-encryption check refused {refused} of your {_ciphertexts(checks)}, so the answers told you nothing about s. "
                      "A guess like this one is right less than once in 10^54 games.")
    if not wrong:
        return Result(True, f"All {SECRET_COEFFICIENTS} coefficients recovered",
                      f"You used {checks} of {CHECK_BUDGET} key checks, and {matches} of them answered \"the keys match\". "
                      "This server decrypts without a re-encryption check, so each answer told you one bit of the message "
                      "that it decrypted from your ciphertext.")
    if checks == 0:
        reason = "Your program made no key checks, so it could only guess."
    elif kind == "explicit-rejection":
        reason = (f"The re-encryption check refused {refused} of your {_ciphertexts(checks)}. For each refused ciphertext the server had no key at all, "
                  "so the answer was \"no match\". The other answers do not depend on s either.")
    elif kind == "implicit-rejection":
        reason = (f"{refused} of your {_ciphertexts(checks)} failed the re-encryption check. For each failed ciphertext the server used its fallback key J(z || c), "
                  "which needs the secret z, so the answer was \"no match\". The other answers do not depend on s either.")
    elif matches == 0:
        reason = (f"None of your key checks answered \"the keys match\". Check the layout of your ciphertext ({U_BYTES} bytes of u, then {V_BYTES} bytes of v) "
                  f"and your key: K = SHA3-256 of the {kpke.MESSAGE_BYTES} message bytes.")
    else:
        reason = "For each u and v that you sent, work out for which secret values each bit of the decrypted message is 1."
    return Result(False, f"{SECRET_COEFFICIENTS - len(wrong)} of {SECRET_COEFFICIENTS} coefficients right",
                  f"Wrong positions, counted from 0: {_positions(wrong)}. {reason}")


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise, d=None, z=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._kind = exercise
        self._key = server_keygen(d if d is not None else os.urandom(32), z if z is not None else os.urandom(32))
        self._info_calls = 0
        self._spent = 0
        self._checks = 0
        self._matches = 0
        self._refused = 0

    def info(self, *arguments):
        """The public facts: {"public_key": the server's public key, 224 bytes}."""
        # As on the page: the call is counted first, and info([]) arrives exactly as info() does.
        self._info_calls += 1
        if self._info_calls > INFO_LIMIT:
            raise RuntimeError(f"This game allows at most {INFO_LIMIT} calls to its public helper oracles.")
        argument = as_page_argument(arguments)
        if not isinstance(argument, (list, tuple)) or len(argument) > 0:
            raise TypeError("Call oracle.info() with nothing between the parentheses.")
        return {"public_key": self._key.public_key}

    def _spend(self, name, cost):
        """As on the page, the budget is counted before the request is checked."""
        self._spent += cost
        if self._spent > CHECK_BUDGET:
            raise RuntimeError(f"Over budget: this game allows {CHECK_BUDGET} queries in total, and this call to oracle.{name} with {cost} {'input' if cost == 1 else 'inputs'} brings your total to {self._spent}. The game ends as an error, never a win.")

    def _answer(self, ciphertext, guess):
        result = decapsulate(self._kind, self._key, ciphertext)
        match = result.key is not None and result.key == guess
        self._checks += 1
        self._matches += match
        self._refused += result.passed_check is False
        return match

    def check(self, *arguments):
        """check(ciphertext, key) -> True when the server's own key for the ciphertext equals key."""
        self._spend("check", 1)
        return self._answer(*read_check(as_page_argument(arguments)))

    def check_many(self, *arguments):
        """check_many([(ciphertext, key), ...]) -> one True or False for each pair, in order."""
        argument = as_page_argument(arguments)
        self._spend("check_many", check_cost(argument))
        return [self._answer(ciphertext, guess) for ciphertext, guess in read_pairs(argument)]

    def finish(self, answer):
        return judge(self._kind, self._key.secret, read_answer(answer), self._checks, self._matches, self._refused)


def create_game(exercise):
    return Game(exercise)
