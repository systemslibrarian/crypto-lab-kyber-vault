# kyber-vault demo

## Using ML-KEM in a protocol

[CFRG ML-KEM Security Considerations, draft-00](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-ml-kem-security-considerations-00), 16 November 2026, §§1–4, is work in progress, not a final standard. FIPS 203 remains the algorithm standard.

- Encapsulation needs the recipient’s public key first. A KEM cannot simply replace every DH operation, including Signal’s DH ratchet, implicit DH authentication or static-static DH.
- Protect the key-generation seed like the private key: it reconstructs the keypair. Delete secret intermediate values when no longer needed; public matrix data is different. This browser demo retains working keys and cannot guarantee secure memory erasure.
- The decapsulator recovers the encapsulator’s random input m. With a weak generator, that output may expose its state or other outputs; m is not disclosed to every eavesdropper. The demo uses crypto.getRandomValues.

See **Parameter sets → Using ML-KEM in a protocol** in the demo. This is production guidance, not an attack or a secure-erasure guarantee implemented by the page.

## 1. What It Is

`kyber-vault` is a browser demo of final FIPS 203 ML-KEM, the NIST standard derived from CRYSTALS-Kyber. It includes ML-KEM-512, ML-KEM-768, and ML-KEM-1024 flows from key generation through encapsulation and decapsulation. It also demonstrates a hybrid construction using ML-KEM + HKDF-SHA256 + AES-256-GCM for authenticated message encryption. The core problem solved here is quantum-resistant key establishment so two parties can derive a shared secret over an untrusted network. This is post-quantum asymmetric cryptography (a KEM), with an additional symmetric authenticated-encryption layer in the hybrid path.

The last tab, **Challenge**, lets students write a key-mismatch attack in Python against a toy ML-KEM server that reuses its key without the re-encryption check, and then run the same program against the two fixed servers (see section 9).

## 2. When to Use It

- Use ML-KEM when designing new systems that need long-term confidentiality against harvest-now-decrypt-later threats, because it provides post-quantum key establishment.
- Use the hybrid ML-KEM + AES-256-GCM path when you need to exchange a message after deriving key material, because it shows a complete KEM-to-encryption workflow.
- Use ML-KEM-512/768/1024 selection in testing or architecture reviews, because different parameter sets let you evaluate size and performance trade-offs.
- Do not use this demo as production cryptographic infrastructure, because it is an educational browser implementation and not a hardened deployment target.

## 3. Live Demo

Live demo: [https://systemslibrarian.github.io/crypto-lab-kyber-vault/](https://systemslibrarian.github.io/crypto-lab-kyber-vault/)

In the demo, you can step through KeyGen, Encaps, and Decaps, inspect artifacts and timings, and run a hybrid encrypt/decrypt flow. You can switch between ML-KEM-512, ML-KEM-768, and ML-KEM-1024, see decision guidance and exact FIPS 203 artifact sizes for each profile, generate illustrative LWE/NTT examples, and run benchmark iterations for ML-KEM and X25519 comparison. The interface explicitly treats NIST categories as comparison targets rather than exact classical or quantum bit-strength measurements.

The cryptographic flow and the visual primers have a deliberate boundary:

- KeyGen, Encaps, and Decaps call the real FIPS 203 implementation and are checked against pinned NIST ACVP vectors.
- The scalar LWE primer uses a 4×4 matrix over q=17 with CBD η=2 so learners can see why noise defeats exact linear algebra. It is not ML-KEM's module lattice.
- The Challenge tab attacks a toy K-PKE written for it (128 coefficients, k = 1, schoolbook multiplication). It never runs the real ML-KEM of the other tabs.
- The NTT primer performs an 8-point cyclic transform in `Z_3329[X]/(X^8-1)`. FIPS 203 instead uses a specialized incomplete transform for the negacyclic ring `Z_3329[X]/(X^256+1)`, including base-case multiplication of coefficient pairs. The primer is not an implementation of FIPS 203 Algorithms 9–11.

## 4. How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-kyber-vault.git
cd crypto-lab-kyber-vault/demos/kyber-vault
npm ci
npm run dev
```

No environment variables are required for local development.

### Deployment

After changes have been reviewed and merged into `main`, `npm run deploy`
requests the existing GitHub Pages workflow for the pushed `main` branch using
your authenticated `gh` CLI. It deploys remote source; commit, push and review
local changes first. The workflow runs the dependency vulnerability, unit,
build and browser gates before publication. A successful request means the
workflow was queued; check its result and the live page to verify publication:

```bash
gh run list --repo systemslibrarian/crypto-lab-kyber-vault --workflow deploy.yml
```

The redundant `gh-pages` publisher was removed because its transitive `braces`
dependency has an unpatched advisory. The audit gate remains unchanged.

The production page enforces a Content Security Policy that names no other
host, and makes no third-party runtime requests. Its HTML has no inline scripts
or styles; the only inline script is the one in the sandboxed frame that the
Challenge creates to run Python. The policy was stricter before the Python Challenge. So that student
Python runs inside the page, `script-src` now also allows `'unsafe-inline'`,
`'wasm-unsafe-eval'` and `blob:`, `connect-src` allows `'self'` (it was
`'none'`), and `worker-src` allows `'self'` and `blob:` (it was `'none'`). It
still forbids `'unsafe-eval'` and every request to another site. A Playwright
security gate checks this exact policy and fails on CSP violations, browser
errors, or any off-origin request, also while student Python runs.

The ML-KEM implementation is exactly pinned to `@noble/post-quantum@0.7.1`;
the production UI derives both that version and its npm integrity receipt from
`package-lock.json` at build time. ML-KEM runs as pure JavaScript, while
HKDF-SHA256, AES-256-GCM, SHA-256, and cryptographic randomness use browser Web
Crypto. The app fails closed if `crypto.getRandomValues` or `crypto.subtle` is
unavailable.

This runtime has important limitations: the upstream project reports a
self-audit at 0.6.1, not an independent audit; it makes no constant-time claim
for JavaScript execution; and a garbage-collected browser cannot guarantee
complete erasure of secret copies. The interface exposes these limits next to
the implementation details. Use a reviewed, supported, side-channel-hardened
implementation and an authenticated protocol for production systems.

Physical key-generation leakage is a distinct risk from decapsulation attacks:
[Jahandideh, ePrint 2026/2137 (September 22, 2026)](https://eprint.iacr.org/2026/2137)
reports a single power trace against optimized `pqm4` ML-KEM key generation on
ARM Cortex-M4. The paper combines leakage from CBD sampling and the NTT to
reduce an estimated lattice attack cost for ML-KEM-768. This is a target- and
measurement-dependent implementation result, not a break of FIPS 203 or a
measured property of this browser's JavaScript. ACVP correctness vectors do
not establish resistance to physical leakage.

## 5. Cryptographic Conformance Evidence

The test suite pins a compact subset of the NIST ACVP-Server FIPS 203 vectors
to commit `975de31eb83d87039ec88934fdc47d8c312b892d`. For ML-KEM-512,
ML-KEM-768, and ML-KEM-1024, it checks KeyGen, encapsulation, and
decapsulation outputs byte for byte, rejects NIST-invalid encapsulation and
decapsulation keys, rejects malformed artifact lengths, and exercises
implicit rejection after ciphertext corruption.

The selected vector IDs and original NIST file paths are preserved in
`test-vectors/nist-acvp-ml-kem.json`. These automated checks are reproducible
conformance evidence; they are not a claim that this educational application
or its JavaScript dependency has received a NIST CMVP validation certificate.

## 6. Benchmark and Wire-Cost Method

The browser benchmark uses 10 unmeasured warm-up operations followed by 50
individually timed samples for each ML-KEM KeyGen, Encaps, and Decaps operation.
X25519 key generation and `deriveBits` are measured separately. Results report
median and nearest-rank p95 wall-clock latency from `performance.now()`, plus a
median-derived operations/second value. JSON and long-form CSV downloads retain
every raw sample and the timestamp, user agent, platform, logical CPU count,
cross-origin isolation state, iteration counts, and exact ML-KEM library version.

Results describe one browser session only. ML-KEM runs as portable JavaScript;
X25519 runs in the browser's native Web Crypto backend. CPU state, JIT behavior,
browser load, and timer precision affect the numbers, so they are not portable
algorithm rankings.

The wire-cost table compares complete construction-level key material for a
fresh establishment: both 32-byte X25519 public shares, or an ML-KEM
encapsulation key plus its ciphertext. It also includes X25519 + ML-KEM-768.
Totals exclude protocol framing, identifiers, certificates, signatures, record
headers, and retransmissions; if an ML-KEM public key is already cached, only
the ciphertext is an online cost.

## 7. Source Freshness and Standards Status

Sources and claims were last reviewed on **September 19, 2026**.

**Quotation corrected 15 November 2026:** the page's FIPS 203 blockquote previously carried a sentence in quotation marks ("ML-KEM is intended to provide protection for sensitive information that may be at risk from a future quantum computer.") that does not occur anywhere in [FIPS 203](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf). It now quotes §1.1 of the standard verbatim.

- [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) is the authoritative publication page. Its November 17, 2025 planning note reports an issue that NIST intends to correct in a future update or revision and links the live errata spreadsheet.
- [OpenSSH 9.9 release notes](https://www.openssh.com/releasenotes.html#9.9) document `mlkem768x25519-sha256`, a hybrid of final FIPS 203 ML-KEM and X25519; OpenSSH 10.0 later made it the default.
- [Apple's PQ3 design](https://security.apple.com/blog/imessage-pq3/) specifies Kyber-1024, and the [Signal PQXDH specification](https://signal.org/docs/specifications/pqxdh/) gives CRYSTALS-KYBER-1024 as its concrete example. These are pre-standard Kyber-lineage examples, not evidence that those documented protocol versions use final FIPS 203 ML-KEM.

Final ML-KEM and pre-standard CRYSTALS-Kyber must not be treated as interchangeable. Algorithm details changed during standardization, so implementations must not assume byte-compatible keys, ciphertexts, or protocol encodings.

## 8. Project Assurance

The repository documents its [security policy](../../SECURITY.md),
[threat model](../../THREAT-MODEL.md), and
[known limitations](../../KNOWN-LIMITATIONS.md). CI uses immutable Action SHAs,
rejects newly introduced dependencies with moderate-or-higher known
vulnerabilities, preserves a CycloneDX SBOM artifact, and enforces unit,
conformance, build, CSP, browser, WCAG, responsive, forced-colors,
reduced-motion, and Lighthouse quality gates.

Generate the current dependency inventory locally with:

```bash
npm run sbom
```

## 9. Challenge: recover a reused toy ML-KEM key

The last tab, **Challenge**, is the next step after the KEM stepper. Students write the attack
themselves in Python, inside the page, and measure how often it works. Python runs in the browser
(Pyodide); it loads only on the first Run.

**What the program receives.** `recover(oracle)` gets `oracle.check(ciphertext, key)`: it sends a
ciphertext of 224 bytes and a guess of the key (32 bytes) to a toy server, which answers only
`True` (its own decapsulated key equals the guess) or `False`. `oracle.check_many(pairs)` sends a
list of at most 128 such pairs in one call and returns one answer for each, in order; each pair
counts as one check. `oracle.info()` returns the server's public key (224 bytes), free, up to 8
times. One game allows 512 key checks.

**The toy server.** A K-PKE with the structure of FIPS 203, written for this Challenge in
`src/crypto/toy-kpke.ts`: 128 coefficients instead of 256, one polynomial instead of a vector
(k = 1), schoolbook multiplication instead of the NTT, A sampled in coefficient form; q = 3329,
eta = 2, du = 10, dv = 4, and SHA3-512, SHA3-256, SHAKE256 and SHAKE128 from the lab's own hash
dependency. The server keeps one key pair for the whole game. Three servers answer:

1. *Key reuse without the transform*: bare K-PKE decryption, K = SHA3-256(m′).
2. *Re-encryption check, explicit rejection*: FIPS 203 decapsulation, but a ciphertext that fails
   the re-encryption check gets no key.
3. *Implicit rejection, as in ML-KEM*: a ciphertext that fails the check gets J(z ‖ c).

**What it must return.** A list of 128 whole numbers from −2 to 2: the secret s, coefficient 0
first. A game is won when all 128 are right. In exercises 2 and 3 a win can only be luck, and the
result says so. A wrong request, more than 512 checks, more than 128 pairs in one call, a wrong
return type or a timeout is an error, never a win.

**Predicted results.** The worked attack sends u = 208 (a constant polynomial) and one value of v
at coefficient j, so that only bit j of m′ depends on s_j; it then asks whether that bit is 1, for
all 128 coefficients in one call of `check_many`. It wins every game against the first server,
with three calls, 296 checks on average and at most 384. Against both fixed servers it wins no
game: every crafted ciphertext fails the re-encryption check, so every answer is `False`. The
starter and the control (the same attack with u = 0, so that s never enters the decryption) win
only by chance, (6/16)^128 ≈ 3 × 10^−55 per game. The result is about this toy; real ML-KEM never
reuses a key without its re-encryption check.

**Why 128 coefficients.** Finding s from the public key t = A·s + e alone is a lattice problem,
and a program that solves it wins all three exercises without one key check. With 64
coefficients this was easy: a plain LLL reduction written in JavaScript, which student Python can
start inside the page, found s in about 1.5 seconds and won 26 of 30 games across the three
exercises. With 128 coefficients, LLL and BKZ with block sizes 20, 30 and 40 in the C library
fplll did not find s; the longest try took 11 minutes for one key, far beyond the 4-second limit.

**The security policy.** This lab's Content Security Policy was stricter before the Challenge. So
that student Python runs inside the page, it now also allows WebAssembly (`'wasm-unsafe-eval'`),
inline scripts and workers from `blob:` addresses, and requests to the page's own origin. It still
blocks every request to another site, and it does not allow JavaScript's `eval`.

**The kit.** "Download the Python kit" on the page gives the same game for a computer:
`python/` in this folder (`run_game.py`, `oracle.py`, a starter, a worked solution, the toy K-PKE
in `labkit/toy_kpke.py`, a fixture computed by an independent script and checked against the
FIPS 202 example digests, and its tests).

## 10. Build & Verify

```bash
npm ci
npm test                          # the Python kit tests, then the unit tests
npm run build
npm run test:a11y                 # every Playwright spec, including e2e/challenge.spec.ts
npm run test:challenge-mutations  # every deliberate mistake in the Challenge rules must be caught
```

`npm test` runs 15 kit tests (`python/tests`) and 69 unit tests in 10 files, 11 of them for the
Challenge (`src/__tests__/key-mismatch.test.ts`). `npm run test:a11y` runs 40 browser tests in
12 files, 20 of them in `e2e/challenge.spec.ts`. `npm run test:challenge-mutations` applies 60
deliberate mistakes to the game and to the toy K-PKE, one at a time, and each must be caught by
the test named for it; the result is kept in `mutation-evidence-challenge.json`.

## Further reading

The visible reading section sits outside `<main>`, before the footer. Its HTML,
this list and the repository README are generated from `src/reading.json`; the
build checks all three copies. DOI metadata and catalog identities were checked
on **21 December 2026 UTC**.

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **ML-KEM key establishment.** National Institute of Standards and Technology (US). Module-lattice-based key-encapsulation mechanism standard. FIPS 203, National Institute of Standards and Technology (U.S.), 2024. [doi:10.6028/NIST.FIPS.203](https://doi.org/10.6028/NIST.FIPS.203). Defines the ML-KEM algorithms and three standardized parameter sets used by the demo.
- **Original Kyber paper.** Joppe W. Bos, Léo Ducas, Eike Kiltz, Tancrède Lepoint, Vadim Lyubashevsky, John M. Schanck, Peter Schwabe, Gregor Seiler, Damien Stehlé. CRYSTALS - Kyber: A CCA-Secure Module-Lattice-Based KEM. 2018 IEEE European Symposium on Security and Privacy (EuroS&P), IEEE, 2018, pp. 353–367. [doi:10.1109/eurosp.2018.00032](https://doi.org/10.1109/eurosp.2018.00032). The designers’ paper that introduced Kyber: a CPA-secure public-key encryption scheme based on Module-LWE, made into a CCA-secure KEM by a variant of the Fujisaki–Okamoto transform, the two layers that the How LWE works tab explains and the Challenge pulls apart. ML-KEM in FIPS 203 derives from this pre-standard Kyber with changed details, so the demo takes its parameters and encodings from the standard, not from this paper.
- **SHA-3 and SHAKE building blocks.** National Institute of Standards and Technology (US). SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions. FIPS 202, National Institute of Standards and Technology (U.S.), 2015. [doi:10.6028/NIST.FIPS.202](https://doi.org/10.6028/NIST.FIPS.202). Defines the SHA-3 and SHAKE functions referenced by ML-KEM.
- **HKDF for the teaching KEM–DEM wrapper.** H. Krawczyk, P. Eronen. HMAC-based Extract-and-Expand Key Derivation Function (HKDF). RFC 5869, RFC Editor, 2010. [doi:10.17487/RFC5869](https://doi.org/10.17487/RFC5869). Defines the extract-and-expand derivation used after encapsulation in this lab’s teaching KEM–DEM message path. This wrapper is separate from the FIPS 203 ML-KEM algorithm and does not establish compatibility with a complete messaging protocol.
- **GCM for the teaching message wrapper.** Morris J. Dworkin. Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC. NIST SP 800-38D, 2007. [doi:10.6028/NIST.SP.800-38D](https://doi.org/10.6028/NIST.SP.800-38D). The authenticated-encryption mode for the message encrypted under the derived key. Its nonce, associated-data and tag requirements belong to the DEM layer, separately from ML-KEM encapsulation and decapsulation.
- **Key-mismatch attacks on lattice KEMs.** Yue Qin, Chi Cheng, Xiaohan Zhang, Yanbin Pan, Lei Hu, Jintai Ding. A Systematic Approach and Analysis of Key Mismatch Attacks on Lattice-Based NIST Candidate KEMs. ASIACRYPT 2021, Lecture Notes in Computer Science, Springer, 2021, pp. 92–121. [doi:10.1007/978-3-030-92068-5_4](https://doi.org/10.1007/978-3-030-92068-5_4). Measures a key-mismatch attack by the number of queries it needs, and finds lower bounds on the average number of queries against lattice-based NIST candidate KEMs. The Challenge’s attack is a simple attack of this kind on a toy server.
- **Mismatch attacks on Kyber’s inner encryption.** Qian Guo, Erik Mårtensson, Adrian Åström. The Perils of Limited Key Reuse: Adaptive and Parallel Mismatch Attacks with Post-processing Against Kyber. IACR Communications in Cryptology, vol. 1, no. 3, 2024. [doi:10.62056/a3n5qj888](https://doi.org/10.62056/a3n5qj888). Studies Kyber.CPAPKE, the encryption scheme inside Kyber, under key-mismatch queries, and concludes that key reuse in Kyber.CPAPKE must be strictly prohibited.
- **The Fujisaki–Okamoto transform.** Dennis Hofheinz, Kathrin Hövelmanns, Eike Kiltz. A Modular Analysis of the Fujisaki-Okamoto Transformation. TCC 2017, Lecture Notes in Computer Science, Springer, 2017, pp. 341–371. [doi:10.1007/978-3-319-70500-2_12](https://doi.org/10.1007/978-3-319-70500-2_12). A modular set of transformations that turn a weakly secure public-key encryption scheme into one that is secure against chosen-ciphertext attacks in the random oracle model, also when decryption can fail.
- **Explicit or implicit rejection.** Kathrin Hövelmanns, Mikhail Kudinov. Treating Dishonest Ciphertexts in Post-quantum KEMs – Explicit vs. Implicit Rejection in the FO Transform. PQCrypto 2025, Lecture Notes in Computer Science, Springer, 2025, pp. 325–350. [doi:10.1007/978-3-031-86602-9_12](https://doi.org/10.1007/978-3-031-86602-9_12). Compares the two ways a Fujisaki–Okamoto KEM can refuse a dishonest ciphertext, a failure symbol or a pseudo-random key, and shows that in the classical random oracle model explicit rejection is not less secure than implicit rejection, up to a rare edge case.
- **Side-channel attack on the re-encryption check.** Rei Ueno, Keita Xagawa, Yutaro Tanaka, Akira Ito, Junko Takahashi, Naofumi Homma. Curse of Re-encryption: A Generic Power/EM Analysis on Post-Quantum KEMs. IACR Transactions on Cryptographic Hardware and Embedded Systems, vol. 2022, no. 1, 2021, pp. 296–322. [doi:10.46586/tches.v2022.i1.296-322](https://doi.org/10.46586/tches.v2022.i1.296-322). Turns power or EM leakage from the pseudorandom function or generator run during re-encryption in decapsulation into a plaintext-checking oracle, which gives full key recovery of various KEMs when an active attack on the inner public-key encryption is known; Kyber is among the KEMs it is applied to. On a leaky device, the re-encryption check that stops the Challenge’s program can hand back the same kind of yes/no oracle; this browser demo measures no power or EM.

<!-- END GENERATED FURTHER READING -->

The [verification record](docs/doi-verification.json) preserves the publisher
metadata. This bibliographic update does not complete the full literature/Accuracy
rollout pass or change the scientific standards-review date.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [KyberSlash](https://systemslibrarian.github.io/crypto-lab-kyberslash/)
- [Hybrid Wire](https://systemslibrarian.github.io/crypto-lab-hybrid-wire/)
- [PQ TLS Handshake](https://systemslibrarian.github.io/crypto-lab-pq-tls-handshake/)
- [HQC Vault](https://systemslibrarian.github.io/crypto-lab-hqc-vault/)
- [McEliece Gate](https://systemslibrarian.github.io/crypto-lab-mceliece-gate/)
- [KEM Trap](https://systemslibrarian.github.io/crypto-lab-kem-trap/)

<!-- END GENERATED RELATED DEMOS -->

## 11. Part of the Crypto-Lab Suite

This demo is part of the broader Crypto-Lab collection at https://systemslibrarian.github.io/crypto-lab/.
