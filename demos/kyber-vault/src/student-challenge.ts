import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import keyReuseSolution from '../python/solutions/key_reuse.py?raw';
import keyReuseStarter from '../python/starters/key_reuse.py?raw';
import {
  CHECK_BUDGET,
  INFO_LIMIT,
  PAIRS_PER_CALL,
  SECRET_COEFFICIENTS,
  createKeyMismatchChallenge,
  type ServerKind,
} from './challenge/key-mismatch';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return []; }';

const API = `def recover(oracle) -> list[int]. oracle.check(ciphertext, key) sends a ciphertext of 224 bytes and your guess of the key, 32 bytes. It returns True when the server's own key for that ciphertext equals your guess, and False otherwise. oracle.check_many(pairs) takes a list of at most ${PAIRS_PER_CALL} (ciphertext, key) pairs and returns a list with one True or False for each pair, in the same order. oracle.info() returns a dictionary with "public_key", the server's public key (224 bytes). Return the ${SECRET_COEFFICIENTS} coefficients of s, each from -2 to 2, coefficient 0 first.`;

const INPUT = `Return a list of ${SECRET_COEFFICIENTS} whole numbers, each from -2 to 2: the coefficients of the secret s, coefficient 0 first. Numbers only, no bytes and no text.`;

/** The shared quick reference describes programs that return bytes. This exercise returns a list of numbers. */
const QUICK_REFERENCE = `In this exercise <code>recover(oracle)</code> returns a list of ${SECRET_COEFFICIENTS} numbers, each from <code>-2</code> to <code>2</code>. Coefficient 0 comes first.`;

const SUCCESS = `Success is the share of fresh games that you won. A game counts as won only when all ${SECRET_COEFFICIENTS} coefficients are right. In the second and third exercise a win can only be luck. The result is about this lab's toy server, not about real ML-KEM, which never reuses a key without its re-encryption check.`;

const CONSTRUCTION = `The server runs a small K-PKE, the public-key encryption inside ML-KEM, with the structure of FIPS 203. It is simplified in three ways: polynomials have 128 coefficients instead of 256, there is one polynomial instead of a vector (k = 1), and products use schoolbook multiplication instead of the NTT (the fast multiplication of ML-KEM). Coefficients are taken modulo q = 3329, and X^128 counts as −1. The secret s has 128 coefficients, each from −2 to 2. To decrypt a ciphertext (u, v), the server computes w = v − s·u. Bit i of the decrypted message m′ is 1 when w_i is from 833 to 2496, and 0 otherwise.`;

const LAYOUT = 'A ciphertext is 224 bytes: 128 words of 10 bits for u (160 bytes), then 128 words of 4 bits for v (64 bytes), each word stored least significant bit first. The server turns a u word x into round(3329 · x / 1024) and a v word y into round(3329 · y / 16), with halves rounded up. The message m′ is 16 bytes: bit i is bit i mod 8 of byte i div 8, in Python (m[i // 8] >> (i % 8)) & 1.';

const PUBLIC_KEY_NOTE = 'Why not attack the public key t = A·s + e directly? That is a lattice problem. With 64 coefficients, a plain lattice reduction (LLL) found s in about a second, so this toy has 128 coefficients. With 128, the lattice reductions tried for this lab did not find s even in 11 minutes, far beyond the 4-second limit of one game.';

const BUDGET = `You may make ${CHECK_BUDGET} key checks per game. Each pair in oracle.check_many counts as one key check. One call can hold up to ${PAIRS_PER_CALL} pairs, which is much faster than one call for each check. Reading the public key with oracle.info() is free, up to ${INFO_LIMIT} times. Your program returns one answer per game.`;

const SAME_PROGRAM = 'Paste the program that won the first exercise. Do not change it: this exercise measures how the same attack does against a fixed server.';

const READING_ATTACK = [
  { href: 'https://doi.org/10.1007/978-3-030-92068-5_4', label: 'Qin and others (ASIACRYPT 2021): key-mismatch attacks on lattice KEMs' },
  { href: 'https://doi.org/10.62056/a3n5qj888', label: 'Guo, Mårtensson and Åström (2024): mismatch attacks on Kyber’s inner encryption' },
];

const exercise = (
  kind: ServerKind,
  text: Pick<StudentExercise<number[]>, 'id' | 'label' | 'description' | 'card' | 'worked'>,
): StudentExercise<number[]> => ({
  ...text,
  inputHint: INPUT,
  apiHint: API,
  metric: { kind: 'recovery', explanation: SUCCESS },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: keyReuseStarter, apiHint: API },
  createGame: () => createKeyMismatchChallenge(kind),
});

export const keyReuse = exercise('key-reuse', {
  id: 'kyber-key-reuse',
  label: 'Key reuse without the transform: recover the secret key',
  description:
    'This server decrypts with bare K-PKE and makes its key from the decrypted message alone, K = SHA3-256(m′). It has no re-encryption check. A key-mismatch attack sends ciphertexts built by hand, so that the decrypted message depends on one secret coefficient.',
  card: {
    construction: `${CONSTRUCTION} This server keeps one key pair for the whole game and uses no Fujisaki–Okamoto transform: its key is K = SHA3-256(m′).`,
    game: `Send ciphertexts that you built yourself, each with a guess of the key. The server decrypts each one and answers only True (the keys match) or False. Return all ${SECRET_COEFFICIENTS} coefficients of s.`,
    budget: BUDGET,
    predict:
      'Before you run anything: one answer is one bit. How many key checks does one coefficient from −2 to 2 need, and how many of 10 games will your program win?',
    notes: [LAYOUT, PUBLIC_KEY_NOTE],
    links: READING_ATTACK,
  },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: keyReuseSolution,
    title: 'One bit of m′ for one coefficient, then a binary search',
    prediction: `Every fresh game is won: 100% success. The program makes three calls of oracle.check_many, with 296 key checks on average and never more than 384 of the ${CHECK_BUDGET}.`,
    explanation:
      'The program sends u = 208, a constant polynomial, so the server computes w = v − 208·s. It puts one value in v, at coefficient j only. Every other coefficient of w is at most 416 away from 0, so its bit of m′ stays 0. Bit j is 1 when v_j − 208·s_j reaches 833: with v_j = 1040 this happens exactly when s_j ≤ 0, with 832 when s_j ≤ −1, with 624 when s_j ≤ −2, and with 1248 when s_j ≤ 1. The key guess is SHA3-256 of the message with only bit j set, so each answer is that one bit. Two or three answers find s_j, and the program asks the same question for all 128 coefficients in one call. A server with the re-encryption check would encrypt m′ again, see that the result is not your ciphertext, and refuse it.',
  },
});

export const explicitRejection = exercise('explicit-rejection', {
  id: 'kyber-explicit-rejection',
  label: 'Re-encryption check with explicit rejection: run the same program',
  description:
    'This server decapsulates as FIPS 203 does. It encrypts the decrypted message m′ again, with randomness made from m′ and its public key, and compares the result with your ciphertext. When they differ, it has no key at all, so your key check fails.',
  card: {
    construction: `${CONSTRUCTION} The key K is the first 32 bytes of G(m′ ‖ H(ek)), as in ML-KEM. Before it uses K, the server checks that encrypting m′ again gives your ciphertext. If not, it returns a failure and no key.`,
    game: `The same game as in the first exercise: send ciphertexts with key guesses, then return all ${SECRET_COEFFICIENTS} coefficients of s.`,
    budget: BUDGET,
    predict: 'Before you run anything: how many of 10 games will your winning program from the first exercise win here?',
    notes: [SAME_PROGRAM],
    links: [
      { href: 'https://doi.org/10.1007/978-3-319-70500-2_12', label: 'Hofheinz, Hövelmanns and Kiltz (TCC 2017): the Fujisaki–Okamoto transform' },
      { href: 'https://doi.org/10.6028/NIST.FIPS.203', label: 'FIPS 203: the ML-KEM standard' },
    ],
  },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: keyReuseSolution,
    title: 'The same program, against explicit rejection',
    prediction: 'No game is won. Every ciphertext fails the re-encryption check, every answer is False, and the program returns 2 for every coefficient.',
    explanation:
      'A ciphertext built by hand is not what the server gets when it encrypts m′ again with the randomness G(m′ ‖ H(ek)). The server sees this, has no key, and answers False whatever s is. So the answers carry no information about s. The failure itself does not give the key away: in the classical random oracle model, explicit rejection is not less secure than implicit rejection, up to a rare edge case (Hövelmanns and Kudinov, 2025).',
  },
});

export const implicitRejection = exercise('implicit-rejection', {
  id: 'kyber-implicit-rejection',
  label: 'Implicit rejection, as in ML-KEM: run the same program',
  description:
    'This server also encrypts m′ again and compares. When the ciphertexts differ, it does not report a failure. It uses a fallback key J(z ‖ c), made from a secret value z and your ciphertext, as ML-KEM does.',
  card: {
    construction: `${CONSTRUCTION} The key K is the first 32 bytes of G(m′ ‖ H(ek)), as in ML-KEM. If encrypting m′ again does not give your ciphertext c, the server uses the fallback key J(z ‖ c) instead, where z is a secret of 32 bytes and J is SHAKE256.`,
    game: `The same game as in the first exercise: send ciphertexts with key guesses, then return all ${SECRET_COEFFICIENTS} coefficients of s.`,
    budget: BUDGET,
    predict: 'Before you run anything: will the result differ from the second exercise? Why or why not?',
    notes: [SAME_PROGRAM],
    links: [
      { href: 'https://doi.org/10.1007/978-3-031-86602-9_12', label: 'Hövelmanns and Kudinov (PQCrypto 2025): explicit or implicit rejection' },
      { href: 'https://systemslibrarian.github.io/crypto-lab-kem-trap/', label: 'KEM Trap: what goes wrong when the calling code trusts the 32 bytes' },
      { href: 'https://doi.org/10.6028/NIST.FIPS.203', label: 'FIPS 203: the ML-KEM standard' },
    ],
  },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: keyReuseSolution,
    title: 'The same program, against implicit rejection',
    prediction: 'No game is won, as in the second exercise. Every answer is False.',
    explanation:
      'The server again sees that your ciphertext is not an honest encryption of m′. It answers with J(z ‖ c), a key that depends on the secret z, so your guess does not match it: you would have to guess 32 secret bytes. In this game the second and third exercise look the same: the re-encryption check is what stops the attack. Implicit rejection also removes a failure signal that an implementation could still leak, for example through an error path, a difference in time, or a caller that ignores the result. The KEM Trap lab shows that last case, and the KyberSlash lab shows a difference in time.',
  },
});

export function mountKyberVaultChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [keyReuse, explicitRejection, implicitRejection],
    kind: 'Recover',
    level: 'Advanced',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Recover the secret key of a toy ML-KEM server that reuses its key, from “the keys match” answers alone. Then see the re-encryption check stop the same attack.',
    intro:
      'The first tab runs real ML-KEM, which checks every ciphertext before it uses the key. Here a toy server keeps one key pair for the whole game and tells you only whether your guess of the key was right. You build ciphertexts by hand, and each answer tells you one bit about the secret. Then you run the same program against two servers with the re-encryption check and measure how often it still wins.',
    rules: `Every game makes a new key pair, and the server keeps it for the whole game. You win a game when all ${SECRET_COEFFICIENTS} coefficients that you return equal the server's secret s. One wrong coefficient loses the game. A program that only guesses wins less than once in 10^54 games. In the second and third exercise a win can only be luck, and the result says so. An exception, a wrong request, more than ${CHECK_BUDGET} key checks, a wrong return type or a timeout stops the run as an error. It is never counted as a win.`,
    runtimeHint:
      'Every game starts your program again from the beginning, with a new key pair. Your Python runs inside this page, in a separate worker, and a program that needs more than 4 seconds is stopped. This lab’s security policy was stricter before the Challenge: to let your Python run here, it now also allows WebAssembly, inline scripts and workers from blob: addresses. It still blocks every request to another site, and it does not allow JavaScript’s eval.',
    traceHint:
      'This shows each oracle call of the last game: the ciphertexts and your key guesses in hex, and the server’s answers, true or false. A long list in one call of check_many is shortened to its first and last pairs. The secret is never shown to your program.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Before you write code: take u = 208 and v = 1040 at coefficient j only. Write down w_j for each secret value from −2 to 2, and which of them make bit j of m′ equal to 1.',
        'Run the starter in the first exercise. Explain why its first key check answers True whatever the secret is.',
        'Write the attack for the first exercise and measure it. Count the key checks that one coefficient needs.',
        'Run the same program in the second and third exercise. Name the step of decapsulation that refuses your ciphertexts.',
        'In one sentence, explain why real ML-KEM can keep one key pair for many ciphertexts, but the server in the first exercise cannot.',
      ],
      handIn: 'Hand in your program, the exported results of all three exercises and your answers to steps 1, 4 and 5.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'kyber-vault-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'kyber-vault-challenge.json',
    onMount: (mounted) => {
      for (const item of mounted.querySelectorAll('#student-python-reference li')) {
        const text = item.textContent ?? '';
        if (text.includes('serialized bytes')) item.innerHTML = QUICK_REFERENCE;
        else if (text.includes('byte format on the card')) item.remove();
      }
      // Up to 256 key checks: their list scrolls in its own box, which a keyboard can reach.
      const trace = mounted.querySelector<HTMLElement>('#student-trace');
      trace?.setAttribute('tabindex', '0');
      trace?.setAttribute('role', 'region');
      trace?.setAttribute('aria-label', 'Key checks of the last game');
      // The section and the box inside it carry the same name. A screen reader needs two different names.
      const printed = mounted.querySelector('#student-output');
      printed?.removeAttribute('aria-labelledby');
      printed?.setAttribute('aria-label', 'Printed text');
    },
  });
}
