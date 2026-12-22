import hashlib

N = 128         # coefficients in s, u, v and the message m
DU, DV = 10, 4  # bits for each coefficient of u and of v in a ciphertext


def encode(words: list[int], bits: int) -> bytes:
    """ByteEncode: put each word into `bits` bits, least significant bit first."""
    number = 0
    for i, word in enumerate(words):
        number |= word << (bits * i)
    return number.to_bytes(bits * len(words) // 8, "little")


def ciphertext(u_words: list[int], v_words: list[int]) -> bytes:
    """A ciphertext: 160 bytes of u (128 words of 10 bits), then 64 bytes of v (128 words of 4 bits)."""
    return encode(u_words, DU) + encode(v_words, DV)


def key_for(message_bits: int) -> bytes:
    """The key that the server makes from a decrypted message m': SHA3-256 of its 16 bytes.
    Bit i of the number message_bits is bit i of m' (coefficient i)."""
    return hashlib.sha3_256(message_bits.to_bytes(N // 8, "little")).digest()


def recover(oracle) -> list[int]:
    # A first check: with u = 0 and v = 0 the server decrypts m' = 0.
    # Against the server without the re-encryption check, this prints True.
    zero = ciphertext([0] * N, [0] * N)
    print("u = 0 and v = 0, guess m' = 0:", oracle.check(zero, key_for(0)))

    # oracle.check_many([(c1, k1), (c2, k2), ...]) sends many checks in one call
    # (at most 128 pairs) and returns one True or False for each pair. It is much faster.

    # TODO: choose u and v so that the decrypted message depends on one
    # secret coefficient only. Then each answer tells you something about it.
    # Return the 128 coefficients of s, each from -2 to 2, coefficient 0 first.
    return [0] * N
