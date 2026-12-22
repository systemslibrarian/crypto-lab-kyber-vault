import hashlib

N = 128
DU, DV = 10, 4

# u is the constant polynomial Decompress_10(64) = round(3329 * 64 / 1024) = 208.
# The server computes w = v' - s * u = v' - 208 s, one coefficient at a time.
U_WORD = 64

# v is Decompress_4(y) at coefficient j and 0 everywhere else. Then w_j = Decompress_4(y) - 208 s_j.
# Bit j of m' is 1 when w_j is from 833 to 2496. With Decompress_4(y) = 624, 832, 1040, 1248:
#   y = 3: bit j is 1 when s_j <= -2      y = 4: when s_j <= -1
#   y = 5: when s_j <= 0                  y = 6: when s_j <= 1
# Every other coefficient is w_i = -208 s_i, never more than 416 away from 0, so its bit is 0.


def encode(words: list[int], bits: int) -> bytes:
    number = 0
    for i, word in enumerate(words):
        number |= word << (bits * i)
    return number.to_bytes(bits * len(words) // 8, "little")


def key_for(message_bits: int) -> bytes:
    return hashlib.sha3_256(message_bits.to_bytes(N // 8, "little")).digest()


def recover(oracle) -> list[int]:
    u = encode([U_WORD] + [0] * (N - 1), DU)

    def bits_are_one(questions: list[tuple[int, int]]) -> list[bool]:
        """For each (j, y): is bit j of m' 1 when v is Decompress_4(y) at coefficient j only?"""
        pairs = []
        for j, y in questions:
            v = encode([y if i == j else 0 for i in range(N)], DV)
            # Only bit j can be 1, so m' is either 0 or exactly that one bit. Guess the second.
            pairs.append((u + v, key_for(1 << j)))
        return oracle.check_many(pairs)  # one call: 128 pairs at most

    # A binary search over -2..2, for all 128 coefficients at once: three calls,
    # 296 key checks on average and never more than 384.
    at_most_0 = bits_are_one([(j, 5) for j in range(N)])                      # s_j <= 0 ?
    second = bits_are_one([(j, 4 if at_most_0[j] else 6) for j in range(N)])  # s_j <= -1 ?  or  s_j <= 1 ?
    negative = [j for j in range(N) if at_most_0[j] and second[j]]
    at_most_minus_2 = dict(zip(negative, bits_are_one([(j, 3) for j in negative]))) if negative else {}

    secret = []
    for j in range(N):
        if at_most_0[j]:
            if second[j]:
                secret.append(-2 if at_most_minus_2[j] else -1)
            else:
                secret.append(0)
        else:
            secret.append(1 if second[j] else 2)
    return secret
