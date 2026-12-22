"""A toy K-PKE with the structure of FIPS 203 ML-KEM, for this classroom game only.

It follows K-PKE.KeyGen, K-PKE.Encrypt and K-PKE.Decrypt of FIPS 203, at a much smaller size:
one polynomial instead of a vector (k = 1), 128 coefficients instead of 256, and a plain
multiplication in Z_q[X]/(X^128 + 1) instead of the NTT. The public polynomial A is sampled in
ordinary coefficient form. Everything else is as in ML-KEM-512: q = 3329, eta = 2, du = 10,
dv = 4, SHA3-512 for G, SHA3-256 for H, SHAKE256 for J and PRF, SHAKE128 for the matrix.

Never use this for anything real. It exists so that a student can attack it in a few seconds.
"""

import hashlib

N = 128
Q = 3329
ETA = 2
DU = 10
DV = 4
MESSAGE_BYTES = N // 8                              # 16: one bit for each coefficient
PUBLIC_KEY_BYTES = 12 * N // 8 + 32                 # 224: t in 12-bit words, then rho
CIPHERTEXT_BYTES = DU * N // 8 + DV * N // 8        # 224: u in 10-bit words, then v in 4-bit words
KEY_BYTES = 32


def G(data):
    """SHA3-512, split into two 32-byte halves."""
    digest = hashlib.sha3_512(data).digest()
    return digest[:32], digest[32:]


def H(data):
    return hashlib.sha3_256(data).digest()


def J(data):
    return hashlib.shake_256(data).digest(32)


def prf(seed, nonce):
    """PRF_eta(seed, nonce): SHAKE256, 2 * eta * N bits, enough for N coefficients."""
    return hashlib.shake_256(seed + bytes([nonce])).digest(2 * ETA * N // 8)


def sample_uniform(rho):
    """The public polynomial A: 12-bit words from SHAKE128(rho || 0 || 0), smaller than q."""
    length = 168
    while True:
        stream = hashlib.shake_128(rho + bytes([0, 0])).digest(length)
        out = []
        for i in range(0, length - 2, 3):
            for value in (stream[i] | ((stream[i + 1] & 0x0F) << 8), (stream[i + 1] >> 4) | (stream[i + 2] << 4)):
                if value < Q and len(out) < N:
                    out.append(value)
        if len(out) == N:
            return out
        length += 168


def sample_cbd(data):
    """Centered binomial distribution with eta = 2: each value is from -2 to 2."""
    bits = [(data[i // 8] >> (i % 8)) & 1 for i in range(8 * len(data))]
    out = []
    for i in range(N):
        chunk = bits[2 * ETA * i: 2 * ETA * (i + 1)]
        out.append(sum(chunk[:ETA]) - sum(chunk[ETA:]))
    return out


def byte_encode(values, d):
    """ByteEncode_d: each value in d bits, least significant bit first."""
    number = 0
    for i, value in enumerate(values):
        number |= (value % (1 << d) if d < 12 else value % Q) << (d * i)
    return number.to_bytes(d * len(values) // 8, "little")


def byte_decode(data, d):
    number = int.from_bytes(data, "little")
    mask = (1 << d) - 1
    values = [(number >> (d * i)) & mask for i in range(8 * len(data) // d)]
    return [value % Q for value in values] if d == 12 else values


def compress(x, d):
    """Compress_d(x) = round(2^d * x / q) mod 2^d. q is odd, so there are no ties."""
    return ((x % Q) * (1 << (d + 1)) + Q) // (2 * Q) % (1 << d)


def decompress(y, d):
    """Decompress_d(y) = round(q * y / 2^d), halves rounded up."""
    return (Q * y + (1 << (d - 1))) >> d


def add(a, b):
    return [(x + y) % Q for x, y in zip(a, b)]


SLOT = 5  # bytes for one coefficient of a product: every sum is below N * 3328^2 < 2^31


def _pack(poly):
    return int.from_bytes(b"".join((value % Q).to_bytes(SLOT, "little") for value in poly), "little")


def multiply(a, b):
    """Multiplication in Z_q[X]/(X^N + 1): X^N wraps round to -1.

    The same product as the schoolbook method, only faster in Python: each polynomial becomes one
    large number with SLOT bytes for each coefficient, Python multiplies the two numbers, and the
    coefficients of the product are read back. Coefficient i + N then counts as -1 times
    coefficient i."""
    raw = (_pack(a) * _pack(b)).to_bytes(2 * N * SLOT, "little")
    full = [int.from_bytes(raw[SLOT * i: SLOT * (i + 1)], "little") for i in range(2 * N)]
    return [(full[i] - full[i + N]) % Q for i in range(N)]


def keygen(d):
    """K-PKE.KeyGen: returns the public key (t || rho) and the secret s (centered, -2 to 2)."""
    rho, sigma = G(d + bytes([1]))
    a = sample_uniform(rho)
    s = sample_cbd(prf(sigma, 0))
    e = sample_cbd(prf(sigma, 1))
    t = add(multiply(a, s), e)
    return byte_encode(t, 12) + rho, s


def encrypt(public_key, message, r):
    """K-PKE.Encrypt: u = A y + e1, v = t y + e2 + Decompress_1(m), both compressed."""
    t, rho = byte_decode(public_key[:12 * N // 8], 12), public_key[12 * N // 8:]
    a = sample_uniform(rho)
    y = sample_cbd(prf(r, 0))
    e1 = sample_cbd(prf(r, 1))
    e2 = sample_cbd(prf(r, 2))
    u = add(multiply(a, y), e1)
    mu = [decompress(bit, 1) for bit in byte_decode(message, 1)]
    v = add(add(multiply(t, y), e2), mu)
    return byte_encode([compress(x, DU) for x in u], DU) + byte_encode([compress(x, DV) for x in v], DV)


def decrypt(s, ciphertext):
    """K-PKE.Decrypt: w = v' - s u', and bit i of m' is Compress_1(w_i)."""
    u = [decompress(x, DU) for x in byte_decode(ciphertext[:DU * N // 8], DU)]
    v = [decompress(x, DV) for x in byte_decode(ciphertext[DU * N // 8:], DV)]
    w = [(x - y) % Q for x, y in zip(v, multiply(s, u))]
    return byte_encode([compress(x, 1) for x in w], 1)
