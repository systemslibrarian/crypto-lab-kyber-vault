# kyber-vault demo

## Using ML-KEM in a protocol

[CFRG ML-KEM Security Considerations, draft-00](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-ml-kem-security-considerations-00), 16 November 2026, §§1–4, is work in progress, not a final standard. FIPS 203 remains the algorithm standard.

- Encapsulation needs the recipient’s public key first. A KEM cannot simply replace every DH operation, including Signal’s DH ratchet, implicit DH authentication or static-static DH.
- Protect the key-generation seed like the private key: it reconstructs the keypair. Delete secret intermediate values when no longer needed; public matrix data is different. This browser demo retains working keys and cannot guarantee secure memory erasure.
- The decapsulator recovers the encapsulator’s random input m. With a weak generator, that output may expose its state or other outputs; m is not disclosed to every eavesdropper. The demo uses crypto.getRandomValues.

See **Parameter sets → Using ML-KEM in a protocol** in the demo. This is production guidance, not an attack or a secure-erasure guarantee implemented by the page.

## 1. What It Is

`kyber-vault` is a browser demo of final FIPS 203 ML-KEM, the NIST standard derived from CRYSTALS-Kyber. It includes ML-KEM-512, ML-KEM-768, and ML-KEM-1024 flows from key generation through encapsulation and decapsulation. It also demonstrates a hybrid construction using ML-KEM + HKDF-SHA256 + AES-256-GCM for authenticated message encryption. The core problem solved here is quantum-resistant key establishment so two parties can derive a shared secret over an untrusted network. This is post-quantum asymmetric cryptography (a KEM), with an additional symmetric authenticated-encryption layer in the hybrid path.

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

The production page enforces a strict Content Security Policy, contains no
inline scripts or styles, and makes no third-party runtime requests. A
Playwright security gate fails on CSP violations, browser errors, or any
off-origin request.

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

## Further reading

The visible reading section sits outside `<main>`, before the footer. Its HTML,
this list and the repository README are generated from `src/reading.json`; the
build checks all three copies. DOI metadata and catalog identities were checked
on **21 December 2026 UTC**.

<!-- BEGIN GENERATED FURTHER READING -->

- **ML-KEM key establishment.** National Institute of Standards and Technology (US). Module-lattice-based key-encapsulation mechanism standard. FIPS 203, National Institute of Standards and Technology (U.S.), 2024. [doi:10.6028/NIST.FIPS.203](https://doi.org/10.6028/NIST.FIPS.203). Defines the ML-KEM algorithms and three standardized parameter sets used by the demo.
- **SHA-3 and SHAKE building blocks.** National Institute of Standards and Technology (US). SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions. FIPS 202, National Institute of Standards and Technology (U.S.), 2015. [doi:10.6028/NIST.FIPS.202](https://doi.org/10.6028/NIST.FIPS.202). Defines the SHA-3 and SHAKE functions referenced by ML-KEM.
- **HKDF for the teaching KEM–DEM wrapper.** H. Krawczyk, P. Eronen. HMAC-based Extract-and-Expand Key Derivation Function (HKDF). RFC 5869, RFC Editor, 2010. [doi:10.17487/RFC5869](https://doi.org/10.17487/RFC5869). Defines the extract-and-expand derivation used after encapsulation in this lab’s teaching KEM–DEM message path. This wrapper is separate from the FIPS 203 ML-KEM algorithm and does not establish compatibility with a complete messaging protocol.
- **GCM for the teaching message wrapper.** Morris J. Dworkin. Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC. NIST SP 800-38D, 2007. [doi:10.6028/NIST.SP.800-38D](https://doi.org/10.6028/NIST.SP.800-38D). The authenticated-encryption mode for the message encrypted under the derived key. Its nonce, associated-data and tag requirements belong to the DEM layer, separately from ML-KEM encapsulation and decapsulation.

<!-- END GENERATED FURTHER READING -->

The [verification record](docs/doi-verification.json) preserves the publisher
metadata. This bibliographic update does not complete the full literature/Accuracy
rollout pass or change the scientific standards-review date.

## 9. Part of the Crypto-Lab Suite

This demo is part of the broader Crypto-Lab collection at https://systemslibrarian.github.io/crypto-lab/.
