/**
 * Challenge game: recover the secret key of a toy ML-KEM server that reuses its key, from
 * "the keys match / do not match" answers alone (a key-mismatch attack).
 *
 * Every game makes a new key pair with the toy K-PKE in ../crypto/toy-kpke.ts and keeps it for
 * the whole game. The student's program may send a ciphertext with a guess of the shared key, and
 * the server says only whether its own decapsulated key equals the guess. Three servers answer:
 *
 *  - key-reuse: bare K-PKE decryption, K = H(m'). No Fujisaki-Okamoto transform.
 *  - explicit-rejection: the FIPS 203 re-encryption check; a ciphertext that fails it gets no key.
 *  - implicit-rejection: as ML-KEM; a ciphertext that fails it gets the fallback key J(z || c).
 *
 * The answer is judged against the secret s that the toy key generation drew. Nothing here
 * re-implements the toy K-PKE: decryption and re-encryption are its own functions.
 */

import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import {
  TOY_KPKE,
  hashG,
  hashH,
  hashJ,
  toyDecrypt,
  toyEncrypt,
  toyKeyGen,
} from '../crypto/toy-kpke';

export type ServerKind = 'key-reuse' | 'explicit-rejection' | 'implicit-rejection';
export const SERVER_KINDS: readonly ServerKind[] = ['key-reuse', 'explicit-rejection', 'implicit-rejection'];

/** Key checks in one game: each call of oracle.check and each pair in oracle.check_many counts one. */
export const CHECK_BUDGET = 512;
/** The most pairs in one call of oracle.check_many. A longer list would not fit into one message of the page's Python runner. */
export const PAIRS_PER_CALL = 128;
/** oracle.info() is free and returns the same public key every time within one game. */
export const INFO_LIMIT = 8;
/** The secret has this many coefficients, each from -2 to 2. */
export const SECRET_COEFFICIENTS = TOY_KPKE.n;
export const SECRET_RANGE = TOY_KPKE.eta;

/** How a ciphertext is split, in the words of every message: 224 bytes, 160 for u and then 64 for v. */
const U_BYTES = (TOY_KPKE.du * TOY_KPKE.n) / 8;
const V_BYTES = TOY_KPKE.ciphertextBytes - U_BYTES;

/** The server's key pair. The game never shows the secret parts to the student's program. */
export interface ServerKey {
  readonly publicKey: Uint8Array;
  readonly secret: readonly number[];
  /** H(ek), as stored in an ML-KEM decapsulation key. */
  readonly publicKeyHash: Uint8Array;
  /** The implicit-rejection secret z. */
  readonly z: Uint8Array;
}

export interface Decapsulation {
  /** The server's shared key, or null when explicit rejection returned the failure symbol. */
  readonly key: Uint8Array | null;
  /** Whether the re-encryption check passed; null for the server without the check. */
  readonly passedCheck: boolean | null;
}

const equalBytes = (a: Uint8Array, b: Uint8Array): boolean =>
  a.length === b.length && a.every((value, index) => value === b[index]);

const join = (a: Uint8Array, b: Uint8Array): Uint8Array => {
  const out = new Uint8Array(a.length + b.length);
  out.set(a);
  out.set(b, a.length);
  return out;
};

/** ML-KEM.KeyGen_internal(d, z) with the toy K-PKE: a new key pair for one game. */
export function serverKeyGen(d: Uint8Array, z: Uint8Array): ServerKey {
  const { publicKey, secret } = toyKeyGen(d);
  return { publicKey, secret, publicKeyHash: hashH(publicKey), z: z.slice() };
}

/** What each server does with one ciphertext. */
export function decapsulate(kind: ServerKind, key: ServerKey, ciphertext: Uint8Array): Decapsulation {
  const message = toyDecrypt(key.secret, ciphertext);
  if (kind === 'key-reuse') return { key: hashH(message), passedCheck: null };
  // The Fujisaki-Okamoto re-encryption check: encrypt m' again with the randomness r' = G(m' || h)[1]
  // and compare with the ciphertext that arrived.
  const [sharedKey, randomness] = hashG(join(message, key.publicKeyHash));
  const passedCheck = equalBytes(toyEncrypt(key.publicKey, message, randomness), ciphertext);
  if (passedCheck) return { key: sharedKey, passedCheck };
  return { key: kind === 'implicit-rejection' ? hashJ(join(key.z, ciphertext)) : null, passedCheck };
}

/** One call of oracle.check: true only when the server's own key equals the guess. */
export const keysMatch = (result: Decapsulation, guess: Uint8Array): boolean =>
  result.key !== null && equalBytes(result.key, guess);

export interface RecoveryEvaluation {
  /** Positions, counted from 0, where the answer differs from the secret. */
  readonly wrong: readonly number[];
  /** Every one of the 64 coefficients equals the secret. */
  readonly allRight: boolean;
  /** The server had the re-encryption check, so a right answer can only be a guess. */
  readonly fixedServer: boolean;
  readonly won: boolean;
}

/** Compare the answer with the secret and state each part of the rule separately. */
export function evaluateRecovery(kind: ServerKind, secret: readonly number[], answer: readonly number[]): RecoveryEvaluation {
  const wrong = secret.flatMap((value, index) => (answer[index] === value ? [] : [index]));
  const allRight = wrong.length === 0;
  const fixedServer = kind !== 'key-reuse';
  return { wrong, allRight, fixedServer, won: allRight };
}

/** What the program's key checks did, for the explanation after the game. */
export interface CheckCounts {
  readonly checks: number;
  readonly matches: number;
  /** Ciphertexts that failed the re-encryption check (0 on the server without the check). */
  readonly refused: number;
}

const ciphertexts = (count: number): string => `${count} ciphertext${count === 1 ? '' : 's'}`;

const positions = (wrong: readonly number[]): string =>
  wrong.length <= 8 ? wrong.join(', ') : `${wrong.slice(0, 8).join(', ')} and ${wrong.length - 8} more`;

/** Say what happened in plain words, naming the first thing that went wrong. */
export function explainRecovery(
  kind: ServerKind,
  result: RecoveryEvaluation,
  counts: CheckCounts,
): { readonly title: string; readonly detail: string } {
  const { checks, matches, refused } = counts;
  if (result.allRight && result.fixedServer) {
    return {
      title: `All ${SECRET_COEFFICIENTS} coefficients right, but only by luck`,
      detail: `The re-encryption check refused ${refused} of your ${ciphertexts(checks)}, so the answers told you nothing about s. A guess like this one is right less than once in 10^54 games.`,
    };
  }
  if (result.allRight) {
    return {
      title: `All ${SECRET_COEFFICIENTS} coefficients recovered`,
      detail: `You used ${checks} of ${CHECK_BUDGET} key checks, and ${matches} of them answered "the keys match". This server decrypts without a re-encryption check, so each answer told you one bit of the message that it decrypted from your ciphertext.`,
    };
  }
  const title = `${SECRET_COEFFICIENTS - result.wrong.length} of ${SECRET_COEFFICIENTS} coefficients right`;
  const where = `Wrong positions, counted from 0: ${positions(result.wrong)}.`;
  let reason: string;
  if (checks === 0) {
    reason = 'Your program made no key checks, so it could only guess.';
  } else if (kind === 'explicit-rejection') {
    reason = `The re-encryption check refused ${refused} of your ${ciphertexts(checks)}. For each refused ciphertext the server had no key at all, so the answer was "no match". The other answers do not depend on s either.`;
  } else if (kind === 'implicit-rejection') {
    reason = `${refused} of your ${ciphertexts(checks)} failed the re-encryption check. For each failed ciphertext the server used its fallback key J(z || c), which needs the secret z, so the answer was "no match". The other answers do not depend on s either.`;
  } else if (matches === 0) {
    reason = `None of your key checks answered "the keys match". Check the layout of your ciphertext (${U_BYTES} bytes of u, then ${V_BYTES} bytes of v) and your key: K = SHA3-256 of the ${TOY_KPKE.messageBytes} message bytes.`;
  } else {
    reason = 'For each u and v that you sent, work out for which secret values each bit of the decrypted message is 1.';
  }
  return { title, detail: `${where} ${reason}` };
}

const isWhole = (value: unknown, lowest: number, highest: number): value is number =>
  Number.isSafeInteger(value) && (value as number) >= lowest && (value as number) <= highest;

/** Check the shape of the answer. A wrong shape is an error, never a loss. */
export function readAnswer(raw: unknown): number[] {
  if (!Array.isArray(raw)) {
    throw new Error(`recover(oracle) must return a list of ${SECRET_COEFFICIENTS} whole numbers, each from -2 to 2, coefficient 0 first. Bytes, text and single numbers are not accepted.`);
  }
  if (raw.length !== SECRET_COEFFICIENTS) {
    throw new Error(`recover(oracle) must return exactly ${SECRET_COEFFICIENTS} numbers, but your list has ${raw.length}.`);
  }
  const bad = raw.findIndex((item) => !isWhole(item, -SECRET_RANGE, SECRET_RANGE));
  if (bad !== -1) throw new Error(`The item at position ${bad} of your list is not a whole number from -2 to 2.`);
  return (raw as number[]).map((item) => item + 0);
}

interface KeyCheck {
  readonly ciphertext: Uint8Array;
  readonly guess: Uint8Array;
}

/** Check one (ciphertext, key) pair. `where` names the pair in a list, or is empty for oracle.check. */
function readPair(ciphertext: unknown, guess: unknown, where: string): KeyCheck {
  const the = (noun: string): string => (where ? `In ${where}, the ${noun}` : `The ${noun}`);
  const wrong = `Wrong length${where ? ` in ${where}` : ''}: the`;
  if (!(ciphertext instanceof Uint8Array)) throw new Error(`${the('ciphertext')} must be bytes, ${TOY_KPKE.ciphertextBytes} of them.`);
  if (ciphertext.length !== TOY_KPKE.ciphertextBytes) {
    throw new Error(`${wrong} ciphertext must be exactly ${TOY_KPKE.ciphertextBytes} bytes (${U_BYTES} for u, then ${V_BYTES} for v), but you sent ${ciphertext.length}.`);
  }
  if (!(guess instanceof Uint8Array)) throw new Error(`${the('key')} must be bytes, ${TOY_KPKE.keyBytes} of them.`);
  if (guess.length !== TOY_KPKE.keyBytes) {
    throw new Error(`${wrong} key must be exactly ${TOY_KPKE.keyBytes} bytes, but you sent ${guess.length}.`);
  }
  return { ciphertext, guess };
}

/** Check the two arguments of oracle.check. A wrong one ends the game as an error. */
export function readCheck(argument: unknown): KeyCheck {
  if (!Array.isArray(argument) || argument.length !== 2) {
    throw new Error(`Call oracle.check(ciphertext, key) with two values: a ciphertext of ${TOY_KPKE.ciphertextBytes} bytes and your guess of the key, ${TOY_KPKE.keyBytes} bytes.`);
  }
  return readPair(argument[0], argument[1], '');
}

/** Check the list of oracle.check_many. Every pair is checked before the server answers any. */
export function readPairs(argument: unknown): KeyCheck[] {
  if (!Array.isArray(argument) || argument.length === 0) {
    throw new Error('Call oracle.check_many(pairs) with a list of (ciphertext, key) pairs, at least one.');
  }
  if (argument.length > PAIRS_PER_CALL) {
    throw new Error(`oracle.check_many takes at most ${PAIRS_PER_CALL} pairs in one call, but your list has ${argument.length}. Split it into several calls.`);
  }
  return argument.map((pair: unknown, index) => {
    if (!Array.isArray(pair) || pair.length !== 2) throw new Error(`Pair ${index} (counted from 0) must be (ciphertext, key): two values in brackets.`);
    return readPair(pair[0], pair[1], `pair ${index}`);
  });
}

/** One key check spends one query of the budget; a list spends one for each pair. */
export const checkCost = (argument: unknown): number =>
  Array.isArray(argument) && argument.length > 0 ? argument.length : 1;

const randomBytes = (length: number): Uint8Array => globalThis.crypto.getRandomValues(new Uint8Array(length));

export interface KeyMismatchOptions {
  /** A fixed key-generation seed d for tests. Real games always draw a new one. */
  readonly seed?: Uint8Array;
  /** A fixed implicit-rejection secret z for tests. Real games always draw a new one. */
  readonly z?: Uint8Array;
}

/** One fresh game for the browser Challenge. */
export function createKeyMismatchChallenge(kind: ServerKind, options: KeyMismatchOptions = {}): StudentGame<number[]> {
  if (!SERVER_KINDS.includes(kind)) throw new Error(`Unknown server: ${String(kind)}.`);
  const key = serverKeyGen(options.seed ?? randomBytes(32), options.z ?? randomBytes(32));
  const counts = { checks: 0, matches: 0, refused: 0 };
  /** The server's answer to one key check: true when its own key equals the guess. */
  const answer = ({ ciphertext, guess }: KeyCheck): boolean => {
    const result = decapsulate(kind, key, ciphertext);
    const match = keysMatch(result, guess);
    counts.checks += 1;
    if (match) counts.matches += 1;
    if (result.passedCheck === false) counts.refused += 1;
    return match;
  };

  return createBudgetedGame<number[]>({
    budget: CHECK_BUDGET,
    publicLimit: INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          if (!Array.isArray(argument) || argument.length > 0) throw new Error('Call oracle.info() with nothing between the parentheses.');
          return { public_key: key.publicKey.slice() };
        },
      },
      check: {
        counted: true,
        cost: () => 1,
        run(argument: unknown): WireValue {
          return answer(readCheck(argument));
        },
      },
      check_many: {
        counted: true,
        cost: checkCost,
        run(argument: unknown): WireValue {
          return readPairs(argument).map(answer);
        },
      },
    },
    parseResult: readAnswer,
    judge(answer: number[]): KitJudgement {
      const result = evaluateRecovery(kind, key.secret, answer);
      return {
        won: result.won,
        ...explainRecovery(kind, result, counts),
        record: {
          exercise: kind,
          secret: [...key.secret],
          returned: answer,
          right: SECRET_COEFFICIENTS - result.wrong.length,
          key_checks: counts.checks,
          matches: counts.matches,
          refused_by_reencryption_check: counts.refused,
        },
      };
    },
  });
}
