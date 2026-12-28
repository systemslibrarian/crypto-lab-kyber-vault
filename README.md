# crypto-lab-kyber-vault

## Using ML-KEM in a protocol

[CFRG ML-KEM Security Considerations, draft-00](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-ml-kem-security-considerations-00), 16 November 2026, §§1–4, is work in progress, not a final standard. FIPS 203 remains the algorithm standard.

- Encapsulation needs the recipient’s public key first. A KEM cannot simply replace every DH operation, including Signal’s DH ratchet, implicit DH authentication or static-static DH.
- Protect the key-generation seed like the private key: it reconstructs the keypair. Delete secret intermediate values when no longer needed; public matrix data is different. This browser demo retains working keys and cannot guarantee secure memory erasure.
- The decapsulator recovers the encapsulator’s random input m. With a weak generator, that output may expose its state or other outputs; m is not disclosed to every eavesdropper. The demo uses crypto.getRandomValues.

See **Parameter sets → Using ML-KEM in a protocol** in the demo. This is production guidance, not an attack or a secure-erasure guarantee implemented by the page.

## What It Is

This repository hosts a browser demo of final FIPS 203 ML-KEM, the NIST
standard derived from CRYSTALS-Kyber. It runs ML-KEM-512, ML-KEM-768, and
ML-KEM-1024 through key generation, encapsulation, and decapsulation. A
teaching-only KEM–DEM path uses one KEM (ML-KEM) to establish a shared secret and derives a variant-bound AES-256-GCM key with
HKDF-SHA256. ML-KEM establishes a key; it is not message encryption or peer
authentication. A last tab, **Challenge**, lets students write a key-mismatch
attack in Python against a toy ML-KEM server that reuses its key, and see the
re-encryption check stop the same program.

The envelope displays the first eight bytes of SHA-256 over the recipient public key as 16 hexadecimal digits. The decryptor never consults this display field. Authenticating a recipient requires a separate, trusted binding between their identity and public key.

## Exhibits

1. **Real ML-KEM stepper** — runs KeyGen, Encaps, and Decaps, displays the exact
   artifact sizes, and proves byte-for-byte that both parties obtained the same
   32-byte secret while only the ciphertext crossed the wire.
2. **Hybrid ML-KEM + AES-256-GCM** — turns the KEM output into a contextualized
   AES key and demonstrates authenticated decryption failure after tampering.
3. **Scalar LWE primer** — uses a deliberately tiny 4×4, q=17 system to contrast
   clean `b₀ = A·s` with published `b = A·s + e`. It is not ML-KEM's module
   lattice.
4. **Cyclic NTT primer** — animates an 8-point radix-2 butterfly and verifies
   cyclic multiplication in `Z_3329[X]/(X^8-1)`. It is not FIPS 203's incomplete
   negacyclic transform and base-case multiplication.
5. **Parameters, wire costs, and reproducible benchmarks** — compares complete
   construction-level key material, then records warm-up plus raw samples with
   median/p95 summaries, environment metadata, and JSON/CSV export.
6. **Challenge** — students write `recover(oracle)` in Python, in the page, to
   recover the secret of a toy K-PKE server (128 coefficients, k = 1) that
   reuses its key without the Fujisaki–Okamoto transform, from "the keys match"
   answers alone; then the same program runs against explicit and implicit
   rejection and wins nothing. Details, the Python kit and the loosened security
   policy: `demos/kyber-vault/README.md`, section 9.

## When to Use It

- Use the lab to learn or review FIPS 203 KEM flows, artifact sizes, parameter
  trade-offs, and migration concepts.
- Use its pinned vectors and source links as reproducible educational evidence.
- Do not use this repository as production cryptographic infrastructure. It is
  not independently audited, constant-time, peer-authenticated, or validated as
  a FIPS cryptographic module.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-kyber-vault](https://systemslibrarian.github.io/crypto-lab-kyber-vault/)**

## Standards and Deployment Evidence

**Keyber (November 4, 2026):** [Kumar et al., ePrint 2026/2766](https://eprint.iacr.org/2026/2766) is a preprint reporting end-to-end ML-KEM-512 secret-key recovery on an ARM Cortex-M4 after one physical overclock fault during key generation, followed by decapsulation queries to the faulty key. Its broader parameter-set analysis is not the same as a hardware demonstration at every level. This result depends on physical fault access and an oracle; it is not a mathematical or public-key-only break. The browser demo neither injects physical faults nor models this attack. Production implementations need to harden key generation as well as decapsulation.

Claims were last reviewed on **September 19, 2026**.

- [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) is the final ML-KEM
  standard and carries a November 17, 2025 planning note linking potential
  errata.
- [OpenSSH 9.9](https://www.openssh.com/releasenotes.html#9.9) added
  `mlkem768x25519-sha256`; OpenSSH 10.0 made it the default.
- [Apple PQ3](https://security.apple.com/blog/imessage-pq3/) and
  [Signal PQXDH](https://signal.org/docs/specifications/pqxdh/) document
  Kyber-1024-era constructions. They show the pre-standard lineage, not that
  those documented protocol versions use final FIPS 203 ML-KEM.

## Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-kyber-vault
cd crypto-lab-kyber-vault/demos/kyber-vault
npm ci
npm run dev
```

Useful gates:

```bash
npm run audit
npm test
npm run build
npm run test:a11y
npm run sbom
```

## Assurance

- [Security policy](./SECURITY.md)
- [Threat model](./THREAT-MODEL.md)
- [Known limitations](./KNOWN-LIMITATIONS.md)
- Pinned NIST ACVP conformance vectors, Content Security Policy and off-origin
  browser tests (the policy names no other host; it was loosened for the Python
  Challenge, see `demos/kyber-vault/README.md`),
  dependency audit and review, a generated CycloneDX SBOM, immutable Action
  SHAs, axe WCAG checks, responsive/forced-colors/reduced-motion journeys, and
  Lighthouse score budgets run in CI.

## Further reading

The page's visible reading section sits outside `<main>`, before the footer.
`demos/kyber-vault/src/reading.json` feeds the page and both READMEs; the build
checks all three copies. DOI metadata, editions, corporate author names and catalog
identities were checked on **21 December 2026 UTC**.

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

The [verification record](demos/kyber-vault/docs/doi-verification.json) preserves
the publisher/Crossref metadata. This citation update does not complete the full
literature/Accuracy rollout pass or change the scientific standards-review date.

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [KyberSlash](https://systemslibrarian.github.io/crypto-lab-kyberslash/)
- [Hybrid Wire](https://systemslibrarian.github.io/crypto-lab-hybrid-wire/)
- [PQ TLS Handshake](https://systemslibrarian.github.io/crypto-lab-pq-tls-handshake/)
- [HQC Vault](https://systemslibrarian.github.io/crypto-lab-hqc-vault/)
- [McEliece Gate](https://systemslibrarian.github.io/crypto-lab-mceliece-gate/)
- [KEM Trap](https://systemslibrarian.github.io/crypto-lab-kem-trap/)

<!-- END GENERATED RELATED DEMOS -->

## License

Released under the [MIT License](./LICENSE).

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*“So whether you eat or drink or whatever you do, do it all for the glory of
God.” — 1 Corinthians 10:31*
