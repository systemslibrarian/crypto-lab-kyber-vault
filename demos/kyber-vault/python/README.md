# Kyber Vault Python kit

This kit plays the same games as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-kyber-vault/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/key_reuse.py` and read it. It already builds ciphertexts and computes keys for you.
2. Run it. Its first key check prints `True`, and then it returns 128 zeros, so it wins no games yet.

   ```sh
   python3 run_game.py starters/key_reuse.py
   ```

3. Change the program until it wins. Then run the same program against the two servers with the
   re-encryption check:

   ```sh
   python3 run_game.py starters/key_reuse.py --exercise explicit-rejection
   python3 run_game.py starters/key_reuse.py --exercise implicit-rejection
   ```

On Windows, type `py` instead of `python3`.

## The game

A toy server keeps one key pair for the whole game. Your program receives `oracle` and calls:

- `oracle.check(ciphertext, key)`: send a ciphertext of 224 bytes and your guess of the key,
  32 bytes. The server decapsulates the ciphertext and returns `True` when its own key equals your
  guess, and `False` otherwise. You may make 512 key checks per game.
- `oracle.check_many(pairs)`: send a list of at most 128 `(ciphertext, key)` pairs in one call.
  It returns a list with one `True` or `False` for each pair, in the same order. Each pair counts
  as one key check. In the page this is much faster than one call for each check.
- `oracle.info()`: returns `{"public_key": ...}`, the server's public key (224 bytes). It is free,
  up to 8 calls per game.

`recover(oracle)` must return a list of 128 whole numbers, each from -2 to 2: the coefficients of
the secret s, coefficient 0 first. You win a game when all 128 are right. A program that only
guesses wins less than once in 10^54 games. A wrong request, more than 512 key checks, more than
128 pairs in one call or a wrong return type stops the run as an error. Every game makes a new
key pair.

## The toy server

The server runs a small K-PKE (the public-key encryption inside ML-KEM) with the structure of
FIPS 203, simplified in three ways: polynomials have 128 coefficients instead of 256, there is
one polynomial instead of a vector (k = 1), and products use schoolbook multiplication instead of
the NTT. Coefficients are taken modulo q = 3329, and X^128 counts as -1. The secret s has 128 coefficients, each from -2 to 2.

- To decrypt a ciphertext (u, v), the server computes w = v - s·u. Bit i of the decrypted message
  m' is 1 when w_i is from 833 to 2496, and 0 otherwise.
- A ciphertext is 224 bytes: 128 words of 10 bits for u (160 bytes), then 128 words of 4 bits
  for v (64 bytes), each word stored least significant bit first. The server turns a u word x
  into round(3329 · x / 1024) and a v word y into round(3329 · y / 16), with halves rounded up.
- The message m' is 16 bytes: bit i is bit i mod 8 of byte i div 8, in Python
  `(m[i // 8] >> (i % 8)) & 1`.

| Exercise | Server | Its key for your ciphertext c |
| --- | --- | --- |
| `key-reuse` | bare K-PKE, no re-encryption check | K = SHA3-256(m') |
| `explicit-rejection` | FIPS 203 re-encryption check | K = SHA3-512(m' ‖ SHA3-256(ek)), first 32 bytes, if encrypting m' again gives c; otherwise no key at all |
| `implicit-rejection` | as ML-KEM | the same K if the check passes; otherwise the fallback key J(z ‖ c) = SHAKE256(z ‖ c), where z is a secret |

The program that wins the first exercise is meant to lose the other two. A win there can only be
luck, and the result says so.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

## What is in the kit

- `starters/key_reuse.py`: the program for you to finish. Use it for all three exercises.
- `solutions/key_reuse.py`: one worked answer. Try it yourself first.
- `oracle.py`: the three servers and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: the toy K-PKE and small helper functions. You do not need to read them.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

The toy K-PKE here is a small teaching program for this game only. Real ML-KEM never reuses a key
without its re-encryption check, and real systems should use a maintained and reviewed ML-KEM
library.

## Why not solve the public key directly?

The public key is t = A·s + e. Finding s from it is a lattice problem, and a program that
solves it would win all three exercises without one key check. With 64 coefficients this was
easy: a plain lattice reduction (LLL) found s in about a second. That is why this toy has 128
coefficients. With 128, the reductions tried for this lab (LLL, and BKZ with block sizes 20, 30
and 40 in the C library fplll) did not find s; the longest try took 11 minutes for one key, far
beyond the 4-second limit of one game on the page.
