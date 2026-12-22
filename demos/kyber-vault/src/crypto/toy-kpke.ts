// A toy K-PKE with the structure of NIST FIPS 203 ML-KEM, written for the Challenge only.
//
// It follows K-PKE.KeyGen, K-PKE.Encrypt and K-PKE.Decrypt of FIPS 203 at a much smaller size:
// one polynomial instead of a vector (k = 1), 128 coefficients instead of 256, and schoolbook
// multiplication in Z_q[X]/(X^128 + 1) instead of the NTT. The public polynomial A is sampled in
// ordinary coefficient form. Everything else is as in ML-KEM-512: q = 3329, eta = 2, du = 10,
// dv = 4, SHA3-512 for G, SHA3-256 for H, SHAKE256 for J and PRF, SHAKE128 for A. The hash
// functions are the ones the lab's pinned @noble/post-quantum uses (@noble/hashes).
//
// The real ML-KEM on the other tabs never runs through this file. This toy exists so that a
// student can attack its decryption in a few seconds; it is never used to protect anything.
// With 64 coefficients, a plain lattice reduction (LLL) found s from the public key alone in about
// a second; with 128 it does not, so the public key alone is no shortcut within the time limit.

import { sha3_256, sha3_512, shake128, shake256 } from '@noble/hashes/sha3.js';

import { centeredRepresentative } from './lwe';

export const TOY_KPKE = Object.freeze({
  n: 128,
  q: 3329,
  k: 1,
  eta: 2,
  du: 10,
  dv: 4,
  messageBytes: 16,
  publicKeyBytes: 224,
  ciphertextBytes: 224,
  keyBytes: 32,
});

const { n: N, q: Q, eta: ETA, du: DU, dv: DV } = TOY_KPKE;
const T_BYTES = (12 * N) / 8;
const U_BYTES = (DU * N) / 8;

export type Poly = number[];

export interface ToyKeyPair {
  /** ByteEncode_12(t) || rho: 224 bytes. */
  readonly publicKey: Uint8Array;
  /** The secret polynomial s, centered: every coefficient is from -2 to 2. */
  readonly secret: readonly number[];
}

const concat = (...parts: readonly Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
};

const mod = (value: number): number => ((value % Q) + Q) % Q;

/** G: SHA3-512, split into two 32-byte halves. */
export function hashG(data: Uint8Array): [Uint8Array, Uint8Array] {
  const digest = sha3_512(data);
  return [digest.slice(0, 32), digest.slice(32)];
}

/** H: SHA3-256. */
export const hashH = (data: Uint8Array): Uint8Array => sha3_256(data);

/** J: SHAKE256 with a 32-byte output. */
export const hashJ = (data: Uint8Array): Uint8Array => shake256(data, { dkLen: 32 });

/** PRF_eta(seed, nonce): SHAKE256, 2 * eta * n bits, enough for n coefficients. */
const prf = (seed: Uint8Array, nonce: number): Uint8Array =>
  shake256(concat(seed, Uint8Array.of(nonce)), { dkLen: (2 * ETA * N) / 8 });

/** The public polynomial A: 12-bit words from SHAKE128(rho || 0 || 0) that are smaller than q. */
export function sampleUniform(rho: Uint8Array): Poly {
  for (let length = 168; ; length += 168) {
    const stream = shake128(concat(rho, Uint8Array.of(0, 0)), { dkLen: length });
    const out: number[] = [];
    for (let i = 0; i + 2 < length && out.length < N; i += 3) {
      const first = stream[i] | ((stream[i + 1] & 0x0f) << 8);
      const second = (stream[i + 1] >> 4) | (stream[i + 2] << 4);
      if (first < Q) out.push(first);
      if (second < Q && out.length < N) out.push(second);
    }
    if (out.length === N) return out;
  }
}

/** Centered binomial distribution with eta = 2. Every value is from -2 to 2. */
export function sampleCbd(bytes: Uint8Array): number[] {
  const bit = (index: number): number => (bytes[index >> 3] >> (index & 7)) & 1;
  return Array.from({ length: N }, (_, i) => {
    let value = 0;
    for (let j = 0; j < ETA; j += 1) value += bit(2 * ETA * i + j) - bit(2 * ETA * i + ETA + j);
    return value;
  });
}

/** ByteEncode_d: each value in d bits, least significant bit first. */
export function byteEncode(values: readonly number[], d: number): Uint8Array {
  const out = new Uint8Array((values.length * d) / 8);
  values.forEach((raw, index) => {
    const value = d === 12 ? mod(raw) : raw & ((1 << d) - 1);
    for (let bit = 0; bit < d; bit += 1) {
      const position = index * d + bit;
      out[position >> 3] |= ((value >> bit) & 1) << (position & 7);
    }
  });
  return out;
}

/** ByteDecode_d. For d = 12 every word is taken modulo q. */
export function byteDecode(bytes: Uint8Array, d: number): number[] {
  return Array.from({ length: (bytes.length * 8) / d }, (_, index) => {
    let value = 0;
    for (let bit = 0; bit < d; bit += 1) {
      const position = index * d + bit;
      value |= ((bytes[position >> 3] >> (position & 7)) & 1) << bit;
    }
    return d === 12 ? value % Q : value;
  });
}

/** Compress_d(x) = round(2^d x / q) mod 2^d. q is odd, so no value lies halfway. */
export const compress = (x: number, d: number): number =>
  Math.floor((mod(x) * 2 ** (d + 1) + Q) / (2 * Q)) % 2 ** d;

/** Decompress_d(y) = round(q y / 2^d), halves rounded up. */
export const decompress = (y: number, d: number): number => Math.floor((Q * y + 2 ** (d - 1)) / 2 ** d);

const add = (a: Poly, b: Poly): Poly => a.map((value, i) => mod(value + b[i]));

/** Schoolbook multiplication in Z_q[X]/(X^128 + 1): X^128 wraps round to -1. */
export function multiply(a: readonly number[], b: readonly number[]): Poly {
  const out = new Array<number>(N).fill(0);
  for (let i = 0; i < N; i += 1) {
    if (a[i] === 0) continue;
    for (let j = 0; j < N; j += 1) {
      if (i + j < N) out[i + j] += a[i] * b[j];
      else out[i + j - N] -= a[i] * b[j];
    }
  }
  return out.map(mod);
}

/** K-PKE.KeyGen(d): (rho, sigma) = G(d || k), t = A s + e. */
export function toyKeyGen(seed: Uint8Array): ToyKeyPair {
  const [rho, sigma] = hashG(concat(seed, Uint8Array.of(TOY_KPKE.k)));
  const a = sampleUniform(rho);
  const s = sampleCbd(prf(sigma, 0));
  const e = sampleCbd(prf(sigma, 1));
  const t = add(multiply(a, s), e);
  return { publicKey: concat(byteEncode(t, 12), rho), secret: s };
}

/** K-PKE.Encrypt(ek, m, r): u = A y + e1 and v = t y + e2 + Decompress_1(m), both compressed. */
export function toyEncrypt(publicKey: Uint8Array, message: Uint8Array, r: Uint8Array): Uint8Array {
  const t = byteDecode(publicKey.subarray(0, T_BYTES), 12);
  const a = sampleUniform(publicKey.subarray(T_BYTES));
  const y = sampleCbd(prf(r, 0));
  const e1 = sampleCbd(prf(r, 1));
  const e2 = sampleCbd(prf(r, 2));
  const u = add(multiply(a, y), e1);
  const mu = byteDecode(message, 1).map((bit) => decompress(bit, 1));
  const v = add(add(multiply(t, y), e2), mu);
  return concat(
    byteEncode(u.map((x) => compress(x, DU)), DU),
    byteEncode(v.map((x) => compress(x, DV)), DV),
  );
}

/** The polynomial w = v' - s u' that K-PKE.Decrypt rounds to the message bits. */
export function toyDecryptPolynomial(secret: readonly number[], ciphertext: Uint8Array): Poly {
  const u = byteDecode(ciphertext.subarray(0, U_BYTES), DU).map((x) => decompress(x, DU));
  const v = byteDecode(ciphertext.subarray(U_BYTES), DV).map((x) => decompress(x, DV));
  const su = multiply(secret.map(mod), u);
  return v.map((value, i) => mod(value - su[i]));
}

/** K-PKE.Decrypt(dk, c): bit i of m' is Compress_1(w_i), which is 1 when w_i is from 833 to 2496. */
export function toyDecrypt(secret: readonly number[], ciphertext: Uint8Array): Uint8Array {
  return byteEncode(toyDecryptPolynomial(secret, ciphertext).map((x) => compress(x, 1)), 1);
}

/** The centered form of a coefficient, from -(q-1)/2 to (q-1)/2. */
export const centered = (value: number): number => centeredRepresentative(value, Q);
