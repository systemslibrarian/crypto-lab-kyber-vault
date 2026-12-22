import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';
import { describe, expect, it } from 'vitest';

import {
  CHECK_BUDGET,
  INFO_LIMIT,
  PAIRS_PER_CALL,
  SECRET_COEFFICIENTS,
  SERVER_KINDS,
  checkCost,
  createKeyMismatchChallenge,
  decapsulate,
  evaluateRecovery,
  explainRecovery,
  keysMatch,
  readAnswer,
  serverKeyGen,
  type ServerKind,
} from '../challenge/key-mismatch';
import {
  TOY_KPKE,
  byteDecode,
  byteEncode,
  compress,
  decompress,
  hashG,
  hashH,
  hashJ,
  toyDecrypt,
  toyEncrypt,
} from '../crypto/toy-kpke';

/** Computed by an independent Python script with hashlib (checked against FIPS 202 examples). */
const fixture = JSON.parse(
  readFileSync(new URL('../../python/fixtures/key-mismatch.json', import.meta.url), 'utf8'),
) as {
  published_hashes: Record<'sha3_256_empty' | 'sha3_512_abc' | 'shake128_empty_32' | 'shake256_empty_32', string>;
  decompress_4: number[];
  decompress_10_of_64: number;
  compress_1: Record<string, number>;
  compress_4: Record<string, number>;
  compress_10: Record<string, number>;
  byte_encode_10: { values: number[]; bytes: string };
  d: string;
  z: string;
  public_key: string;
  public_key_hash: string;
  secret: number[];
  message: string;
  honest_ciphertext: string;
  honest_shared_key: string;
  bare_r: string;
  bare_ciphertext: string;
  crafted: {
    coefficient: number;
    v_word: number;
    secret_value: number;
    ciphertext: string;
    decrypted_message: string;
    w_at_coefficient: number;
    keys: Record<ServerKind, string | null>;
  }[];
  keys: Record<ServerKind, Record<'honest' | 'zero', string | null>>;
};

const hex = (bytes: Uint8Array | null): string | null =>
  bytes === null ? null : Buffer.from(bytes).toString('hex');
const bytes = (text: string): Uint8Array => Uint8Array.from(Buffer.from(text, 'hex'));
const fixtureOptions = () => ({ seed: bytes(fixture.d), z: bytes(fixture.z) });
const fixtureKey = () => serverKeyGen(bytes(fixture.d), bytes(fixture.z));

/** SHA3-256 from Node's own crypto, not the lab's hash library. */
const sha3 = (data: Uint8Array): Uint8Array => Uint8Array.from(createHash('sha3-256').update(data).digest());

const encode = (words: readonly number[], bits: number): Uint8Array => {
  let number = 0n;
  words.forEach((word, index) => { number |= BigInt(word) << BigInt(bits * index); });
  const out = new Uint8Array((bits * words.length) / 8);
  for (let index = 0; index < out.length; index += 1) out[index] = Number((number >> BigInt(8 * index)) & 0xffn);
  return out;
};

/** u = Decompress_10(uWord) at coefficient 0 only, v = Decompress_4(y) at coefficient j only. */
const crafted = (j: number, y: number, uWord = 64): Uint8Array => {
  const out = new Uint8Array(TOY_KPKE.ciphertextBytes);
  out.set(encode([uWord, ...new Array(127).fill(0)], 10));
  out.set(encode(Array.from({ length: 128 }, (_, i) => (i === j ? y : 0)), 4), 160);
  return out;
};

/** The worked attack of python/solutions/key_reuse.py, one check at a time. uWord = 0 is the control: s never enters w. */
async function attack(game: StudentGame<number[]>, uWord = 64): Promise<number[]> {
  const bitIsOne = async (j: number, y: number): Promise<boolean> => {
    // Only bit j of m' can be 1, so guess the key of the message with exactly that bit set.
    const message = new Uint8Array(16);
    message[j >> 3] = 1 << (j & 7);
    return await game.oracles.check([crafted(j, y, uWord), sha3(message)]) === true;
  };
  const secret: number[] = [];
  for (let j = 0; j < SECRET_COEFFICIENTS; j += 1) {
    if (await bitIsOne(j, 5)) {
      if (await bitIsOne(j, 4)) secret.push(await bitIsOne(j, 3) ? -2 : -1);
      else secret.push(0);
    } else {
      secret.push(await bitIsOne(j, 6) ? 1 : 2);
    }
  }
  return secret;
}

const play = async (kind: ServerKind, uWord = 64, options = {}) => {
  const game = createKeyMismatchChallenge(kind, options);
  return game.finish(game.parseResult(await attack(game, uWord)));
};

const counts = { checks: 300, matches: 170, refused: 0 };

describe('Kyber Vault key-mismatch Challenge', () => {
  it('pins the budget, the limits and what info() discloses', async () => {
    expect(CHECK_BUDGET).toBe(512);
    expect(PAIRS_PER_CALL).toBe(128);
    expect(INFO_LIMIT).toBe(8);
    expect(SECRET_COEFFICIENTS).toBe(128);
    expect(SERVER_KINDS).toEqual(['key-reuse', 'explicit-rejection', 'implicit-rejection']);
    expect(() => createKeyMismatchChallenge('no-check' as ServerKind)).toThrow(/Unknown server/);
    expect(TOY_KPKE).toMatchObject({ n: 128, q: 3329, k: 1, eta: 2, du: 10, dv: 4, messageBytes: 16, publicKeyBytes: 224, ciphertextBytes: 224, keyBytes: 32 });
    for (const kind of SERVER_KINDS) {
      const info = await createKeyMismatchChallenge(kind, fixtureOptions()).oracles.info([]) as { public_key: Uint8Array };
      expect(Object.keys(info)).toEqual(['public_key']);
      expect(hex(info.public_key)).toBe(fixture.public_key);
    }
  });

  it('reproduces the published hash values and the independent fixture', () => {
    expect(hex(hashH(new Uint8Array()))).toBe(fixture.published_hashes.sha3_256_empty);
    expect(hex(Uint8Array.from([...hashG(new TextEncoder().encode('abc'))].flatMap((half) => [...half])))).toBe(fixture.published_hashes.sha3_512_abc);
    expect(hex(hashJ(new Uint8Array()))).toBe(fixture.published_hashes.shake256_empty_32);
    expect(Array.from({ length: 16 }, (_, y) => decompress(y, 4))).toEqual(fixture.decompress_4);
    expect(decompress(64, 10)).toBe(fixture.decompress_10_of_64);
    for (const [d, table] of [[1, fixture.compress_1], [4, fixture.compress_4], [10, fixture.compress_10]] as const) {
      expect(Object.fromEntries(Object.keys(table).map((x) => [x, compress(Number(x), d)]))).toEqual(table);
    }
    expect(hex(byteEncode(fixture.byte_encode_10.values, 10))).toBe(fixture.byte_encode_10.bytes);
    expect(byteDecode(bytes(fixture.byte_encode_10.bytes), 10)).toEqual(fixture.byte_encode_10.values);

    const key = fixtureKey();
    expect(hex(key.publicKey)).toBe(fixture.public_key);
    expect(hex(key.publicKeyHash)).toBe(fixture.public_key_hash);
    expect([...key.secret]).toEqual(fixture.secret);
    const message = bytes(fixture.message);
    const [shared, randomness] = hashG(Uint8Array.from([...message, ...key.publicKeyHash]));
    expect(hex(shared)).toBe(fixture.honest_shared_key);
    expect(hex(toyEncrypt(key.publicKey, message, randomness))).toBe(fixture.honest_ciphertext);
    expect(hex(toyEncrypt(key.publicKey, message, bytes(fixture.bare_r)))).toBe(fixture.bare_ciphertext);
    expect(hex(toyDecrypt(key.secret, bytes(fixture.bare_ciphertext)))).toBe(fixture.message);
    for (const row of fixture.crafted) {
      expect(hex(crafted(row.coefficient, row.v_word))).toBe(row.ciphertext);
      expect(hex(toyDecrypt(key.secret, bytes(row.ciphertext)))).toBe(row.decrypted_message);
    }
  });

  it('answers as each of the three servers', () => {
    const key = fixtureKey();
    const keys = (ciphertext: Uint8Array) =>
      Object.fromEntries(SERVER_KINDS.map((kind) => [kind, hex(decapsulate(kind, key, ciphertext).key)]));
    expect(keys(bytes(fixture.honest_ciphertext))).toEqual(Object.fromEntries(SERVER_KINDS.map((kind) => [kind, fixture.keys[kind].honest])));
    expect(keys(new Uint8Array(224))).toEqual(Object.fromEntries(SERVER_KINDS.map((kind) => [kind, fixture.keys[kind].zero])));
    for (const row of fixture.crafted) expect(keys(bytes(row.ciphertext))).toEqual(row.keys);
    expect(decapsulate('key-reuse', key, bytes(fixture.honest_ciphertext)).passedCheck).toBeNull();
    expect(decapsulate('implicit-rejection', key, bytes(fixture.honest_ciphertext)).passedCheck).toBe(true);
    expect(decapsulate('explicit-rejection', key, bytes(fixture.crafted[1].ciphertext)).passedCheck).toBe(false);
    // The check compares the whole ciphertext: an honest one with one word of u or of v changed by 1
    // still decrypts to the same message, and is refused all the same.
    for (const position of [0, 223]) {
      const changed = bytes(fixture.honest_ciphertext);
      changed[position] ^= position === 0 ? 0x01 : 0x10;
      expect(hex(toyDecrypt(key.secret, changed))).toBe(fixture.message);
      for (const kind of ['explicit-rejection', 'implicit-rejection'] as const) {
        expect(decapsulate(kind, key, changed)).toMatchObject({ passedCheck: false });
      }
      expect(hex(decapsulate('implicit-rejection', key, changed).key)).not.toBe(fixture.honest_shared_key);
    }
    // A failure symbol never matches, not even an all-zero guess.
    expect(keysMatch({ key: null, passedCheck: false }, new Uint8Array(32))).toBe(false);
    expect(keysMatch({ key: bytes(fixture.honest_shared_key), passedCheck: true }, bytes(fixture.honest_shared_key))).toBe(true);
  });

  it('is won by the key-mismatch attack against key reuse and never against the re-encryption check', async () => {
    expect(await play('key-reuse', 64, fixtureOptions())).toMatchObject({ won: true, title: 'All 128 coefficients recovered' });
    for (const kind of ['explicit-rejection', 'implicit-rejection'] as const) {
      const lost = await play(kind, 64, fixtureOptions());
      expect(lost.won).toBe(false);
      expect(lost.detail).toContain('256 of your 256 ciphertexts');
    }
    const control = await play('key-reuse', 0, fixtureOptions());
    expect(control).toMatchObject({ won: false });
    expect(control.record).toMatchObject({ returned: new Array(128).fill(0) });
  });

  it('wins fresh games against key reuse only', async () => {
    for (let trial = 0; trial < 2; trial += 1) {
      expect((await play('key-reuse')).won).toBe(true);
      expect((await play('explicit-rejection')).won).toBe(false);
      expect((await play('implicit-rejection')).won).toBe(false);
      expect((await play('key-reuse', 0)).won).toBe(false);
    }
  });

  it('draws a new key pair for every game', async () => {
    const records = [];
    for (let game = 0; game < 2; game += 1) {
      const fresh = createKeyMismatchChallenge('key-reuse');
      const info = await fresh.oracles.info([]) as { public_key: Uint8Array };
      const outcome = await fresh.finish(fresh.parseResult(new Array(128).fill(0)));
      records.push({ publicKey: hex(info.public_key), secret: (outcome.record as { secret: number[] }).secret });
    }
    expect(records[0].publicKey).not.toBe(records[1].publicKey);
    expect(records[0].secret).not.toEqual(records[1].secret);
    // The secret of one game is wrong in the next one.
    const next = createKeyMismatchChallenge('key-reuse');
    expect((await next.finish(next.parseResult(records[0].secret))).won).toBe(false);
    // A fresh game's fallback key does not come from a fixed z: neither all zeros nor the fixture's z.
    const implicit = createKeyMismatchChallenge('implicit-rejection');
    const zero = new Uint8Array(224);
    for (const z of [new Uint8Array(32), bytes(fixture.z)]) {
      expect(await implicit.oracles.check([zero, hashJ(Uint8Array.from([...z, ...zero]))])).toBe(false);
    }
    // Two servers with the same d but a new z answer a failed check with different keys.
    const first = serverKeyGen(bytes(fixture.d), crypto.getRandomValues(new Uint8Array(32)));
    const second = serverKeyGen(bytes(fixture.d), crypto.getRandomValues(new Uint8Array(32)));
    expect(hex(decapsulate('implicit-rejection', first, new Uint8Array(224)).key)).not.toBe(hex(decapsulate('implicit-rejection', second, new Uint8Array(224)).key));
  });

  it('needs every coefficient right, and calls a win against the check luck', () => {
    const secret = fixture.secret;
    expect(evaluateRecovery('key-reuse', secret, secret)).toEqual({ wrong: [], allRight: true, fixedServer: false, won: true });
    for (const position of [0, 63, 127]) {
      const answer = [...secret];
      answer[position] = secret[position] === 2 ? -2 : secret[position] + 1;
      expect(evaluateRecovery('key-reuse', secret, answer)).toEqual({ wrong: [position], allRight: false, fixedServer: false, won: false });
    }
    for (const kind of ['explicit-rejection', 'implicit-rejection'] as const) {
      const lucky = evaluateRecovery(kind, secret, secret);
      expect(lucky).toEqual({ wrong: [], allRight: true, fixedServer: true, won: true });
      const said = explainRecovery(kind, lucky, { checks: 256, matches: 0, refused: 256 });
      expect(said.title).toBe('All 128 coefficients right, but only by luck');
      expect(said.detail).toContain('less than once in 10^54 games');
    }
    expect(explainRecovery('key-reuse', evaluateRecovery('key-reuse', secret, secret), counts).title).toBe('All 128 coefficients recovered');
  });

  it('names the first thing that went wrong in plain words', () => {
    const secret = fixture.secret;
    const wrong = secret.map((value) => (value === 0 ? 1 : 0));
    const say = (kind: ServerKind, numbers: { checks: number; matches: number; refused: number }, answer: readonly number[] = wrong): string => {
      const { title, detail } = explainRecovery(kind, evaluateRecovery(kind, secret, answer), numbers);
      return `${title}: ${detail}`;
    };
    expect(say('key-reuse', { checks: 0, matches: 0, refused: 0 })).toBe(`0 of 128 coefficients right: Wrong positions, counted from 0: 0, 1, 2, 3, 4, 5, 6, 7 and 120 more. Your program made no key checks, so it could only guess.`);
    expect(say('key-reuse', { checks: 5, matches: 0, refused: 0 })).toContain('None of your key checks answered "the keys match". Check the layout of your ciphertext (160 bytes of u, then 64 bytes of v) and your key: K = SHA3-256 of the 16 message bytes.');
    expect(say('key-reuse', { checks: 5, matches: 2, refused: 0 })).toContain('work out for which secret values each bit');
    expect(say('explicit-rejection', { checks: 5, matches: 0, refused: 5 })).toContain('refused 5 of your 5 ciphertexts. For each refused ciphertext the server had no key at all');
    expect(say('implicit-rejection', { checks: 5, matches: 0, refused: 4 })).toContain('4 of your 5 ciphertexts failed the re-encryption check. For each failed ciphertext the server used its fallback key J(z || c)');
    expect(say('explicit-rejection', { checks: 1, matches: 0, refused: 1 })).toContain('refused 1 of your 1 ciphertext. For each');
    const oneWrong = [...secret];
    oneWrong[9] = secret[9] === 2 ? 1 : 2;
    expect(say('key-reuse', counts, oneWrong)).toContain('127 of 128 coefficients right: Wrong positions, counted from 0: 9.');
    expect(say('key-reuse', counts, secret)).toBe('All 128 coefficients recovered: You used 300 of 512 key checks, and 170 of them answered "the keys match". This server decrypts without a re-encryption check, so each answer told you one bit of the message that it decrypted from your ciphertext.');
    expect(say('implicit-rejection', { checks: 256, matches: 0, refused: 256 }, secret)).toContain('refused 256 of your 256 ciphertexts, so the answers told you nothing about s');
  });

  it('stops the game on a wrong answer, a wrong argument or too many calls', async () => {
    expect(readAnswer([...fixture.secret])).toEqual(fixture.secret);
    expect(readAnswer(fixture.secret.map((value) => value * 1.0))).toEqual(fixture.secret);
    for (const wrong of [null, 'abc', 7, new Uint8Array(128), { 0: 1 }]) {
      expect(() => readAnswer(wrong)).toThrow(/must return a list of 128 whole numbers, each from -2 to 2/);
    }
    expect(() => readAnswer(new Array(127).fill(0))).toThrow(/exactly 128 numbers, but your list has 127/);
    expect(() => readAnswer(new Array(129).fill(0))).toThrow(/exactly 128 numbers, but your list has 129/);
    for (const bad of [3, -3, 0.5, true, '1', null]) {
      expect(() => readAnswer([0, bad, ...new Array(126).fill(0)])).toThrow(/position 1 of your list is not a whole number from -2 to 2/);
    }

    const good = bytes(fixture.honest_ciphertext);
    const attempt = async (argument: unknown) => createKeyMismatchChallenge('key-reuse', fixtureOptions()).oracles.check(argument);
    await expect(attempt([good])).rejects.toThrow(/with two values/);
    await expect(attempt(good)).rejects.toThrow(/with two values/);
    await expect(attempt([good, new Uint8Array(32), new Uint8Array(32)])).rejects.toThrow(/with two values/);
    await expect(attempt([Array.from(good), new Uint8Array(32)])).rejects.toThrow(/ciphertext must be bytes, 224/);
    await expect(attempt([good.subarray(1), new Uint8Array(32)])).rejects.toThrow(/exactly 224 bytes \(160 for u, then 64 for v\), but you sent 223/);
    await expect(attempt([new Uint8Array(225), new Uint8Array(32)])).rejects.toThrow(/but you sent 225/);
    await expect(attempt([good, 'key'])).rejects.toThrow(/key must be bytes, 32/);
    await expect(attempt([good, Array.from(bytes(fixture.keys['key-reuse'].honest!))])).rejects.toThrow(/key must be bytes, 32/);
    await expect(attempt([good, new Uint8Array(31)])).rejects.toThrow(/key must be exactly 32 bytes, but you sent 31/);
    await expect(attempt([good, bytes(fixture.keys['key-reuse'].honest!)])).resolves.toBe(true);

    const game = createKeyMismatchChallenge('key-reuse', fixtureOptions());
    await expect(game.oracles.info('please')).rejects.toThrow(/nothing between the parentheses/);
    // oracle.info("a", "b") arrives as a list.
    await expect(createKeyMismatchChallenge('key-reuse', fixtureOptions()).oracles.info(['a', 'b'])).rejects.toThrow(/nothing between the parentheses/);
    const busy = createKeyMismatchChallenge('key-reuse', fixtureOptions());
    for (let call = 0; call < CHECK_BUDGET; call += 1) await busy.oracles.check([good, new Uint8Array(32)]);
    await expect(busy.oracles.check([good, new Uint8Array(32)])).rejects.toThrow(/allows 512 queries in total, and this call to oracle.check with 1 input brings your total to 513/);

    // check_many: a list of at least one (ciphertext, key) pair, each pair checked before any answer.
    const pair = [good, new Uint8Array(32)];
    const many = async (argument: unknown) => createKeyMismatchChallenge('key-reuse', fixtureOptions()).oracles.check_many(argument);
    await expect(many([])).rejects.toThrow(/list of \(ciphertext, key\) pairs, at least one/);
    await expect(many(good)).rejects.toThrow(/list of \(ciphertext, key\) pairs, at least one/);
    // oracle.check_many(c, k) arrives as [c, k]: its first item is not a pair.
    await expect(many([good, new Uint8Array(32)])).rejects.toThrow(/Pair 0 \(counted from 0\) must be \(ciphertext, key\)/);
    await expect(many([pair, [good]])).rejects.toThrow(/Pair 1 \(counted from 0\) must be/);
    await expect(many([[good, new Uint8Array(32), new Uint8Array(32)]])).rejects.toThrow(/Pair 0 \(counted from 0\) must be/);
    await expect(many([pair, [good.subarray(2), new Uint8Array(32)]])).rejects.toThrow(/Wrong length in pair 1: the ciphertext must be exactly 224 bytes .* but you sent 222/);
    await expect(many([pair, pair, [good, new Uint8Array(33)]])).rejects.toThrow(/Wrong length in pair 2: the key must be exactly 32 bytes, but you sent 33/);
    await expect(many([[Array.from(good), new Uint8Array(32)]])).rejects.toThrow(/In pair 0, the ciphertext must be bytes, 224/);
    await expect(many([[good, 'key']])).rejects.toThrow(/In pair 0, the key must be bytes, 32/);
    // At most 128 pairs in one call, the same rule as in the kit.
    await expect(many(new Array(129).fill(pair))).rejects.toThrow('oracle.check_many takes at most 128 pairs in one call, but your list has 129. Split it into several calls.');
    await expect(many(new Array(128).fill(pair))).resolves.toHaveLength(128);
    const mixed = createKeyMismatchChallenge('key-reuse', fixtureOptions());
    for (let call = 0; call < 3; call += 1) await mixed.oracles.check_many(new Array(128).fill(pair));
    await mixed.oracles.check_many(new Array(127).fill(pair));
    await expect(mixed.oracles.check([good, new Uint8Array(32)])).resolves.toBe(false);
    await expect(mixed.oracles.check_many([pair])).rejects.toThrow(/allows 512 queries in total, and this call to oracle.check_many with 1 input brings your total to 513/);
    // A list that is too long for the budget is refused for the budget first, as in the kit.
    const spent = createKeyMismatchChallenge('key-reuse', fixtureOptions());
    for (let call = 0; call < 3; call += 1) await spent.oracles.check_many(new Array(128).fill(pair));
    await expect(spent.oracles.check_many(new Array(129).fill(pair))).rejects.toThrow(/with 129 inputs brings your total to 513/);
    expect([checkCost([pair, pair, pair]), checkCost([]), checkCost(null)]).toEqual([3, 1, 1]);
    const curious = createKeyMismatchChallenge('key-reuse', fixtureOptions());
    for (let call = 0; call < INFO_LIMIT; call += 1) await curious.oracles.info([]);
    await expect(curious.oracles.info([])).rejects.toThrow(/at most 8 calls/);
  });

  it('answers many key checks in one call, in order', async () => {
    const game = createKeyMismatchChallenge('key-reuse', fixtureOptions());
    const rows = fixture.crafted.map((row) => {
      const message = bytes(row.decrypted_message);
      return { pair: [bytes(row.ciphertext), sha3(message)], match: true, miss: [bytes(row.ciphertext), sha3(Uint8Array.from(message, (b, i) => (i === message.length - 1 ? b ^ 0x80 : b)))] };
    });
    const pairs = rows.flatMap((row) => [row.pair, row.miss]);
    expect(await game.oracles.check_many(pairs)).toEqual(rows.flatMap(() => [true, false]));
    for (const row of rows) expect(await game.oracles.check(row.pair)).toBe(true);
    const outcome = await game.finish(game.parseResult(new Array(128).fill(0)));
    expect(outcome.record).toMatchObject({ key_checks: 18, matches: 12 });
  });

  it('records the secret, the answer and the counts after the game', async () => {
    const game = createKeyMismatchChallenge('explicit-rejection', fixtureOptions());
    await game.oracles.check([bytes(fixture.honest_ciphertext), bytes(fixture.honest_shared_key)]);
    await game.oracles.check([bytes(fixture.crafted[0].ciphertext), new Uint8Array(32)]);
    const outcome = await game.finish(game.parseResult(new Array(128).fill(0)));
    expect(outcome.record).toEqual({
      exercise: 'explicit-rejection',
      secret: fixture.secret,
      returned: new Array(128).fill(0),
      right: fixture.secret.filter((value) => value === 0).length,
      key_checks: 2,
      matches: 1,
      refused_by_reencryption_check: 1,
    });
    expect(outcome.won).toBe(false);

    // The server without the check refuses nothing.
    const open = createKeyMismatchChallenge('key-reuse', fixtureOptions());
    await open.oracles.check([bytes(fixture.crafted[0].ciphertext), new Uint8Array(32)]);
    const openOutcome = await open.finish(open.parseResult(new Array(128).fill(0)));
    expect(openOutcome.record).toMatchObject({ exercise: 'key-reuse', key_checks: 1, matches: 0, refused_by_reencryption_check: 0 });
  });
});
