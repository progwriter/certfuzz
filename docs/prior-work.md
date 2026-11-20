# Prior work and building blocks for a Rust structure-aware PBT and differential framework for X.509 / ASN.1

Compiled in 2026-11 (research date 2026-11-20). Claims that could not be verified against a primary source are marked [M] or [?].

How things were checked:
- **[V]** means the author checked the primary source: repo clone, README, source or crates.io API.
- **[M]** means it comes from memory of the paper, the source was not fetched, and the details should be checked before anyone cites them.
- **[?]** means the author could not confirm the tool exists at all.

## A. Prior X.509 / PKI testing work

### A.1 Academic: generation and differential testing

| Work | Year / venue | Approach and oracle | Generates | Judging | Scale / bugs | Availability | KEY LIMITATION |
|---|---|---|---|---|---|---|---|
| **Frankencert** (Brubaker, Jana, Ray, Khurshid, Shmatikov) [M] | IEEE S&P 2014. https://www.cs.utexas.edu/~shmat/shmat_oak14.pdf | Mutation by recombining parts of real certificates (from 243k crawled certs). Differential oracle across TLS libraries. | Single leaf plus a short synthetic chain, re-signed. Validation context is fixed. | Accept/reject and error-class disagreement | About 8M frankencerts, 14 implementations, 208 discrepancies reported | https://github.com/sumanj/frankencert [V], no license file, last push 2023, Python + pyOpenSSL | Random recombination with no structural or semantic guidance and no labels. Discrepancies are not deduplicated by root cause, and the triage was manual. |
| **Mucerts**: "Guided differential testing of certificate validation in SSL/TLS implementations" (Chen, Su) [M] | ESEC/FSE 2015 | Coverage-guided MCMC selection of Frankencert-style mutations (coverage transfer from OpenSSL). Differential oracle. | Single certificates | Discrepancy between libraries | Reports far more *distinct* discrepancies per certificate than Frankencert. Bugs in GnuTLS, PolarSSL, CyaSSL and others. | Prototype. I am not aware of a maintained repository. | Coverage of one reference implementation steers the search. It is still mutation over bytes or fields, with no semantics and no chains or contexts. |
| **RFC-directed differential testing** (Chen, Tian, Duan, Zhao) [M] | ICSE 2018 ("RFCcert") | Rules extracted from RFC 5280 by hand, then certificates built to hit each rule's predicates. Differential oracle. | Single certificates per rule | Discrepancy, attributed to an RFC rule | Tens of discrepancies across about 9 libraries | Not maintained / unknown | Rules were extracted by hand, the dimension (signature, time, names) is small, and there is no chain or graph generation. This is the closest academic ancestor of our labeled catalog. |
| **DRLGENCERT** (Chen et al.) [V abstract] | arXiv 1808.05444, 2018 | Deep RL chooses mutations. Differential oracle. | Single certificates | Discrepancy | 84,661 discrepancy-triggering certs from 181,900 seeds. "23 serious flaws" across 6 implementations. | Unknown | A learned mutator with no labels, so triage is manual. https://arxiv.org/abs/1808.05444 |
| **SymCerts** (Chau, Chowdhury, Hossain, Hettiarachchi, Jha, Li, Wilson?) [M] | IEEE S&P 2017 | Symbolic execution (KLEE) of small TLS libraries with *symbolic certificates* (concrete structure, symbolic fields). Cross-validates path constraints between implementations. | Symbolic single certs and short chains | Differential on path constraints | 48 noncompliance instances in 9 libraries (axTLS, MatrixSSL, mbedTLS, wolfSSL, tropicSSL and others) [M] | Not maintained | Does not scale beyond small-footprint C libraries. Path explosion on extensions; no Java, Rust or large stacks. |
| **NEZHA** (Petsios, Tang, Stolfo, Keromytis, Jana) [M/V repo] | IEEE S&P 2017 | Coverage-guided differential fuzzing with **δ-diversity**: it keeps inputs that produce *new combinations* of per-target coverage or outputs. Several targets in one libFuzzer process. | Byte inputs (certificates, ELF, XZ) | Differing return/error codes | Hundreds of differences across OpenSSL, LibreSSL, BoringSSL, ClamAV and others (paper reports ~778 global differences [M]) | https://github.com/nezha-dt/nezha [V], archived 2019, no license file | Only bytes, with no structure or semantics. Libraries must link into one address space, so it is C/C++ only. Output differences are the only signal and there is no root-cause bucketing. The δ-diversity idea is reusable. |
| **ParsEval** (Tatschner et al.) [V abstract] | arXiv 2405.18993, 2024 | No generation. Six parsers run over ~187M real certificates, and the parsed fields are compared. | Real corpora | Field-level differential | Parser-specific anomalies (a wolfSSL one) | https://arxiv.org/abs/2405.18993 | Corpus-only, parse-only, no validation context. It is evidence that field-level comparison at scale is useful. |
| **Systematic Parsing of X.509** (Barenghi, Mainardi, Pelosi) [V abstract] | arXiv 1812.04959 / journal 2018 | Grammar for an unambiguous X.509 parser (ANTLR-style) | n/a (parser plus corpus scan) | Grammar conformance | ~21.5% of in-use certs syntactically invalid; 7 TLS libs accept many invalid ones | https://arxiv.org/abs/1812.04959 | A grammar-based oracle for syntax only, no semantics. It motivates the encoding-violation axis. |
| **Chai** (Villa, Kim, Chu, Shakevsky, Popa) [V abstract] | arXiv 2606.26933, Jun 2026 | AI-agent-driven differential testing across X.509, JWT and SAML libraries. An LLM filters false positives and propagates library flaws to dependents. | LLM-proposed inputs | Differential plus LLM triage | ">100 vulnerabilities", including a critical one in a widely deployed SSL library | No code link found | Triage depends on an LLM. Generation is not structure-aware and not reproducible as a PBT corpus. It is the most recent "LLM plus differential" work and the closest thing to what the brief calls "LLM spec extraction". https://arxiv.org/abs/2606.26933 |
| **Hybrid PQ X.509 validation study** (Kim et al.) [V abstract] | arXiv 2607.20800, 2026 | Hand-built mutation cells (27) over 8 open-source path validators | Hybrid/composite certs | Expected vs actual | No stack changes its verdict when the PQ evidence is destroyed | https://arxiv.org/abs/2607.20800 | Tiny, hand-made. It shows a gap for composite/ML-DSA test generation. |
| **PQ linting / mutation corpus** (Delgado Jiménez) [V abstract] | arXiv 2604.17003, 2026 | Linter evaluated on a 48-artifact mutation corpus | ML-KEM / ML-DSA certificates | Lint results | n/a | https://arxiv.org/abs/2604.17003 | A linter, not differential. Very small corpus. |
| **"Transcert", "SBDT", "Cerberus", "DIFFCERT"** [?] | n/a | Searched arXiv and partly Semantic Scholar (rate-limited): **no X.509 paper under these names could be verified.** "Cerberus" exists as an unrelated C semantics project. Treat these names as unverified until someone produces a citation. | | | | | |

### A.2 Formal, executable-spec and logic-based validators (used as oracles)

| Work | Year / venue | Approach | Oracle role | Availability | KEY LIMITATION |
|---|---|---|---|---|---|
| **CERES** (Debnath, Chau, Chowdhury) [V via verdict-bench README] | ACM CCS 2021, "On Re-engineering the X.509 PKI with Executable Specification for Better Implementation Guarantees". PDF: https://github.com/joyantaDebnath/CERES/blob/master/ccsfp468-debnath.pdf | Executable spec: a grammar-based parser plus a semantic checker with an SMT-backed chain checker. Used as a differential oracle against many libraries. | Reference oracle | https://github.com/joyantaDebnath/CERES [V], no license file, pushed 2026-01 | Slow (seconds per chain). Hostname and EKU modeling is limited, and so is the policy surface. Parse failures are opaque. |
| **ARMOR** (Debnath, Jenkins, Sun, Chau, Chowdhury) [V Semantic Scholar plus README] | IEEE S&P 2024, "ARMOR: A Formally Verified Implementation of X.509 Certificate Chain Validation" (doi 10.1109/SP54263.2024.00220) | Agda-verified parser and semantic checks, with a Python driver and an external crypto check | Reference oracle | https://github.com/joyantaDebnath/ARMOR [V], MIT | It needs an Agda/Haskell toolchain and Python glue. Throughput is low, and some semantics (path building, revocation) are out of the verified core. |
| **Hammurabi** (Larisch, Aqeel, Lum, Goldbeck, Levin, Wilson) [M venue; V repo] | ACM CCS 2022, "Hammurabi: A Framework for Pluggable, Logic-Based X.509 Certificate Validation Policies" | Certificates are turned into Prolog facts, and the Chrome/Firefox policies are written as Prolog rules | Policy oracle, explanation of failures | https://github.com/semaj/hammurabi [V], MIT, last push 2022-08, time hardcoded to 2020-10-02 | The prototype is unmaintained. It covers policy and not encoding (it relies on a lenient parser to produce facts). Prolog speed. |
| **Verdict** (Yang, Zhou, et al., secure-foundations / CMU) [V repo] | USENIX Security 2025, paper link https://verdict.rs/paper (domain did not resolve today). Repo: https://github.com/secure-foundations/verdict | Verus-verified Rust parser (on the **Vest** verified combinator library) and validator. Policies are formal models of Chrome, Firefox and OpenSSL ("rspec" DSL). | Verified oracle **per policy** | Apache-2.0 / MIT / ISC, pushed 2025-11 | Policies are hand-modeled from browsers, so the model can be wrong relative to the real browser. The verified parser is strict and rejects many real-world quirks, so parse-level differential against lenient stacks is noisy. No CSR or issuance. |
| **verdict-bench** (its differential harness) [V] | https://github.com/secure-foundations/verdict-bench | Eval 1: performance against Chrome, Firefox, OpenSSL, ARMOR, CERES and Hammurabi. **Eval 2: differential on 35k CT-log chains (10M internally) and on x509-limbo** (`results/limbo-<tool>.csv`). | | Docker build takes ~1 h and 120 GB | Each foreign stack is a patched fork (branch per tool) driven by a line protocol, with **libfaketime** used to set validation time. Results are flat CSVs compared with a regex class map. |

How the Verdict harness protocol works (`verdict-bin/src/harness/common.rs`, [V]):
- The frontend spawns one child per (trust roots, timestamp), because some tools need libfaketime at process start.
- It writes `repeat: N`, `leaf: <b64>`, `interm: <b64>` (one line each) and `domain: <host>` or `validate`.
- It reads back `result: OK|<err> <µs>...` or `error: ...`.
- `cmd/limbo.rs` runs only server-auth limbo cases that have a DNS peer name, in a crossbeam worker pool, and writes CSV `(id, expected, valid, err_msg)`.
- `cmd/diff_results.rs` compares two CSVs, using regex "classes" to equate error strings.

This is the same pattern as the target protocol planned for certfuzz, with fewer fields. There is no bucketing and no shrinking.

### A.3 Test suites and corpora (spec-derived, static)

| Suite | Approach | Generates | Judging | Scale | Availability | KEY LIMITATION |
|---|---|---|---|---|---|---|
| **x509-limbo** (C2SP; Trail of Bits origin, W. Woodruff) [V] https://github.com/C2SP/x509-limbo | Hand-written Python testcase builders (pyca `cryptography`, including ML-DSA and Ed448) organized by `rfc5280/*`, `webpki/*`, `bettertls`, `cve`, `pathlen`, `pathological`, `rfc9881`, `online` | **Full validation contexts**: `trusted_certs`, `untrusted_intermediates`, `peer_certificate(_key)`, `validation_time`, `signature_algorithms`, `key_usage`, `extended_key_usage`, `expected_peer_name(s)`, `max_chain_depth`, `features`, `importance`, `conflicts_with`, `validation_kind` (SERVER/CLIENT) | `expected_result` SUCCESS/FAILURE. A harness reads `limbo.json` on stdin and writes `LimboResult` JSON (`actual_result` SUCCESS/FAILURE/SKIPPED/HANG, `context`) on stdout. | 9,807 testcases (limbo.json today) | Apache-2.0, last commit 2026-11-17. Harnesses: certvalidator, gnutls, go crypto/x509, openssl, pyca, rustls. Rust `harness-support` crate (`limbo-harness-support`, a git dependency, not on crates.io). | Static and hand-authored. Each case is one point with no generator and no shrinking. Encoding violations are few, because everything is built with `cryptography`, which cannot emit non-DER. **Its schema is the natural regression-export target for us.** |
| **BetterTLS** (Netflix) [V] https://github.com/Netflix/bettertls | Go generator for the `nameconstraints` (8,750) and `pathbuilding` (81) suites | Chains plus hostname | ACCEPT/REJECT, with `failureIsWarning` for ambiguous cases. Driven by a TLS server, browser page, or `export-tests` JSON. | ~8.8k | Apache-2.0, pushed 2026-01 | Only two dimensions (name constraints and path building). Exported keys and dates change on every export, which the prototype had to work around. |
| **NIST PKITS** [M] https://csrc.nist.gov/projects/pki-testing | Hand-crafted RFC 3280/5280 path-validation tests (policies, CRLs, name constraints) | Fixed chains plus CRLs and per-test settings, defined in the PDF only | Pass/fail per test description | ~250 tests | US Gov public | The settings and expected chains are not machine-readable. Dated algorithms, no web-PKI semantics. |
| **x509test** (yymax) [V] https://github.com/yymax/x509test | Python 3 TLS *server* presenting generated flawed chains to a client under test | Chains for RFC 5280 MUST/SHOULD clauses | Handshake completes or aborts | Dozens of cases [M] | BSD-3-Clause, **last push 2014** | It needs a live TLS client and is end-to-end only. Old pyOpenSSL. |
| **Mozilla pkix tests** [M] https://searchfox.org/mozilla-central/source/security/nss/gtests/mozpkix_gtest | gtests with `pkixtestutil` (a C++ DER TLV builder that can emit arbitrary, including malformed, structures) | Inline chains | Per-test expectations | Hundreds | MPL-2.0 | Tied to mozilla::pkix. The builder is a good model for a "raw TLV plus semantic" generator API. |
| **Chromium / BoringSSL `pki/` testdata** [M] | Python `gencerts` scripts produce `verify_certificate_chain_unittest/*` and name-constraint data | Chains plus contexts (time, key purpose) | Expected errors per chain | Hundreds | BSD | Static and hand-authored. Another source of import material. |
| **rustls-webpki tests** [V] https://github.com/rustls/webpki | Test certificates are **now generated in Rust with `rcgen` 0.14** in the tests (`tls_server_certs.rs`, `client_auth*.rs`, `signatures.rs`). Remaining Python generators (`tests/crls/make_testcrls.py`, `tests/crl_distrib_point/make_testcerts.py`, pyca `cryptography==50`) and an ignored-by-default `tests/x509_limbo.rs` with `third-party/x509-limbo/exceptions.json`. Fuzzers: `fuzz/fuzzers/{anchor,cert,crl}.rs` (parse-only). | | | | ISC | Fuzzing is parse-only (no-crash). Limbo has an exceptions list. No differential testing in-tree. |

### A.4 Linters (single-implementation oracles)

| Tool | What | Availability | Limitation for us |
|---|---|---|---|
| **zlint** [V] https://github.com/zmap/zlint | Go. About 400 lints for CABF BRs, RFC 5280 and ETSI, each citing a source and an effective date | Apache-2.0, pushed 2026-11 | Lints only one certificate, not a chain or validation. It uses a forked, lenient Go x509 parser (zcrypto), so it is blind to some encoding issues. **Its lint metadata (citation, source, effective date) is a good template for our label metadata.** |
| **pkilint** (DigiCert) [V] https://github.com/digicert/pkilint | Python. Document-model validators for certs, CRLs and OCSP, built on pyasn1 (a lenient BER decoder that also reports DER issues) | MIT, pushed 2026-11 | Slow, and lints only one document. It is useful as an **encoding-canonicity oracle**, because it reports non-DER findings. |
| **certlint** [V] https://github.com/certlint/certlint | Ruby/C. Older CABF/RFC linter, with `asn1validator` for DER checks | Apache-2.0, pushed 2026-11 | Same: single document, no chains. |

### A.5 Implementation-owned fuzzing

- **AWS-LC** [V], under `aws-lc/fuzz/`. Inherited from BoringSSL: 61 targets, including `cert.cc`, `spki.cc`, `asn1parse.cc`, `der_roundtrip.cc`, `pkcs7_verify.cc`, `pkcs8(_v2).cc`, `pkcs12.cc`, `ocsp*.cc` and `conf.cc`, each with a `_corpus`.
  - `cert.cc` is `d2i_X509`, then every extension through `X509V3_EXT_d2i`/`i2d`, then `i2d_X509` and `i2d_re_X509_tbs`. Its comments say "Ideally we would also assert that the output matches the input… but our parser is not strict enough" (crbug.com/boringssl/352).
  - There is **no path-validation (`X509_verify_cert`) fuzzer and no differential target in-tree.**
  - The corpora are libFuzzer inputs, not real certs.
- **Go crypto/x509** [V]: in-tree, only `FuzzDomainNameValid` (`src/crypto/x509/parser_test.go`). OSS-Fuzz `golang` builds `FuzzParseCert`, `FuzzPemDecrypt` and an `asn1` fuzzer from an external `x509_fuzzer.go`, seeded from `crypto/x509/testdata`. All of these are no-crash oracles.
- **OSS-Fuzz** [V partial]:
  - X.509 or ASN.1 parsing is covered in boringssl, mbedtls, wolfssl, gnutls, libtasn1, bc-java, cryptography, asn1crypto, pyasn1, rustls (webpki) and golang.
  - **Cryptofuzz** (Guido Vranken; OSS-Fuzz project `cryptofuzz`) is the main *in-process differential* crypto fuzzer. Many libraries are linked into one binary as "modules", operations are compared, and a mismatch aborts. It has some X.509 / DER operations but is mostly primitives [M].
  - All are coverage-guided, with crash or self-roundtrip oracles. **No OSS-Fuzz target I found compares X.509 verdicts across implementations.**
- **Google certificate-transparency** [?]: I could not verify an X.509-specific fuzzing effort. certificate-transparency-go forks Go's x509 (lenient parsing for CT). Treat this as unverified.

### A.6 ASN.1-general generation and fuzzing

| Work | Notes | Limitation |
|---|---|---|
| **Grammarinator** (Hodován, Kiss, Gyimóthy; A-TEST 2018) [M] https://github.com/renatahodovan/grammarinator | ANTLR grammar-based generator and mutator (Python), with a libFuzzer integration | It is text-grammar oriented. TLV length fields are context-sensitive, and ANTLR cannot express them without custom serializers. |
| **Nautilus** (Aschermann et al.; NDSS 2019) [M] https://github.com/nautilus-fuzz/nautilus. Also in LibAFL as `NautilusGenerator`/`NautilusMutator` [M] | Grammar plus coverage, with tree mutations and splicing | Same problem with context-sensitive lengths. Needs a post-processing "unparser". |
| **Gramatron** (Srivastava, Payer; ISSTA 2021) [M] https://github.com/HexHive/Gramatron. Also in LibAFL. | Grammar automata for fast aggressive mutation | Same. |
| **libprotobuf-mutator** (Google) [M] https://github.com/google/libprotobuf-mutator | Structure-aware mutation of protobuf messages, converted to the target format. Commonly used for DER (Chromium `asn1-pdu-proto`, https://github.com/google/asn1-pdu-proto [M]). | It needs a proto schema and a converter. Semantic validity (signatures) is lost unless the converter re-signs. |
| **CAT RPKI fuzzer** (Schulmann, Vogel) [V abstract] | arXiv 2605.26651, 2026. Template-agnostic ASN.1 mutation engine, coverage-guided across RPKI validators. 21 new vulnerabilities. | Only RPKI objects (CMS, X.509 RCs, ROAs). Shows that an ASN.1-aware mutator works across implementations. https://arxiv.org/abs/2605.26651 |
| **VUPER** (Zhou et al.) [V abstract] | arXiv 2608.09094, 2026. Verified UPER parser used as an oracle against 11 parsers, with 20 inconsistency types. | UPER only, not DER. Same "verified oracle plus differential" pattern as Verdict. https://arxiv.org/abs/2608.09094 |
| **ASN.1/ACN verified codegen** (Bucev et al.) [V abstract] | arXiv 2412.07235. Stainless-verified encoders/decoders. | Codegen, not testing. |
| **Hypothesis targeted PBT** (Löscher, Sagonas ISSTA 2017 "Targeted PBT"; Hypothesis `target()`) [M] https://hypothesis.readthedocs.io/en/latest/reference/api.html#hypothesis.target | Hill-climbs a user score inside PBT | Single-score only. A "diversity across N stacks" score à la NEZHA would be new. |
| **DER canonicity checkers** | pkilint (pyasn1-based), certlint `asn1validator`, x509lint (Kurt Roeckx, C) [M], and strict parsers used as oracles (pyca rust-asn1, RustCrypto `der`, Go `cryptobyte`, BoringSSL CBS) | Each one either accepts or rejects. None explains *which* canonicity rule an input broke in a machine-readable way, except pkilint's finding codes. |

## B. Rust building blocks

Versions and licenses are from the crates.io API on 2026-11-20 [V].

### B.1 PBT, fuzzing and reduction

| Crate | Version / updated / license | State | Relevance and gap |
|---|---|---|---|
| **proptest** | 1.12.0 / 2026-10 / MIT OR Apache-2.0 | Mature (254M downloads) | Value trees give integrated shrinking. `prop_compose!` and recursive strategies fit an AST. Gaps: shrinking is per value tree and has no notion of "same root cause" (you pass a predicate via `TestRunner` + a custom failure-equivalence loop). Persistence is per-test `proptest-regressions` seeds, not a corpus. It is not coverage-guided. |
| **proptest-state-machine** | 0.9.0 / 2026-10 | Maintained | Reference state machine plus SUT. Useful later for stateful stacks (CRL/OCSP caches, store mutation). |
| **test-strategy** | 0.4.5 / 2026-02 | Maintained | Derive macros for proptest `Arbitrary`. Good ergonomics. |
| **quickcheck** | 1.1.0 / 2026-02 / Unlicense OR MIT | Low activity | Type-based shrinking only. Not suitable. |
| **arbitrary** (+ derive) | 1.5.0 / 2026-10 / MIT OR Apache-2.0 | De facto fuzz input bridge | `Arbitrary` from `Unstructured` bytes, so libFuzzer/AFL mutate bytes that decode to an AST. Gap: no shrinking (the fuzzer minimizes bytes), and small byte changes cause large AST changes. |
| **proptest-arbitrary-interop** | 0.1.0 / **2022-08** | Unmaintained | It turns an `Arbitrary` into a proptest `Strategy`. A one-file pattern we can re-implement. |
| **bolero** (camshaft, AWS s2n) | 0.13.7 / 2026-10 / MIT | Maintained, used in s2n-quic/s2n-tls | **One harness, many engines**: `cargo test` (random plus corpus replay from `corpus/` and `crashes/`), libFuzzer, AFL, honggfuzz and **Kani** (`bolero-kani`). `TypeGenerator` derive and `ValueGenerator` combinators. Shrinking exists in the default engine [M]. **Differentiation:** bolero is a *front-end for one target*. It has no N-way differential driver, no outcome normalization, no labeled violations, no bucketing or registry, and no multi-language targets. We should consider being *bolero-compatible* (expose generators as `TypeGenerator`, harnesses as `check!`) instead of competing with it. |
| **cargo-fuzz / libfuzzer-sys** | 0.13.2 / 0.4.13 | Maintained | Standard. `fuzz_target!(|ast: Cert| ...)` with `arbitrary`. Custom mutator hook (`fuzz_mutator!`) allows AST-level mutation. |
| **afl** (afl.rs) / **honggfuzz** | 0.18.2 / 0.5.62 | Maintained | Alternate engines. |
| **LibAFL** | 0.16.1 / 2026-08 / MIT OR Apache-2.0 | Very active (CCS 2022 paper: Fioraldi et al.) | Fuzzer construction kit. **`DiffExecutor`** wraps a primary and a secondary executor; differential observers (`DifferentialObserversTuple`) compare their observers [V doc]. It also has a `DiffFeedback` [M]. It is two-way, not N-way, but composable by nesting. Grammar mutators: Nautilus, Gramatron, `GramatronInput`; generic `MutatorsTuple` and custom inputs with your own AST `Input` type. Fork or LLMP multi-process, with crash isolation via fork-server or in-process with a signal handler. **Gap:** steep API churn between minor versions. No PBT-style shrinking-to-root-cause and no notion of semantic labels. |
| **Hegel / hegeltest** (hegeldev) [V partial] | `hegeltest` 0.54.0 / 2026-11-19 / MIT. The repo hegeldev/hegel-rust is archived and moved to the hegeldev/hegel monorepo. | Active, young | "Property-based testing for Rust, built on Hypothesis", with a shared engine `libhegel`. That gives Hypothesis-style *internal* shrinking (choice sequence) and a DB of failing examples, which suits AST generation better than value-tree shrinking. Architecture details (embedded engine vs Python server) were **not verified**. It is a candidate to evaluate against proptest specifically for shrinking quality. |
| **Kani** | 0.68.0 | Maintained | Bounded model checking of harnesses. Relevant only to the Rust stack under test, not to the framework. |
| **Reduction** | C-Reduce (https://github.com/csmith-project/creduce), Perses (ICSE 2018, https://github.com/uw-pluverse/perses), shrinkray (DRMacIver, https://github.com/DRMacIver/shrinkray) [M] | External tools | Interestingness-test reducers. A DER-aware reducer (TLV-tree delta debugging that keeps lengths consistent, then re-signs) is **not available off the shelf**. Perses-style syntax-guided reduction over our AST is easy to build. |
| **Duvet** (awslabs) | 0.4.3 / 2026-08 / Apache-2.0 | Used by s2n | Annotates code and tests with `//= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.9` citations and generates a compliance report (implemented / tested / exception). **The obvious tool to bind violation labels to RFC text.** |

### B.2 ASN.1 / X.509 crates, and whether they can emit non-canonical or invalid encodings

| Crate | Version / license | Decode strictness | Can it **emit** non-DER or invalid? | Notes |
|---|---|---|---|---|
| **der** (RustCrypto) | 0.8.3 / Apache-2.0 OR MIT | Strict DER. Optional `ber` feature = "strict subset of BER needed for CMS/PKCS#8" [V] | **No** for framing: lengths are always minimal and there are no indefinite lengths or BER tags. Content bytes can be arbitrary via `Any`/`AnyRef` (so invalid OID contents, bad UTF-8 or wrong-tag payloads are possible). | Best typed model. Use as a *strict-DER oracle stack*, and as a canonical-baseline encoder for the AST. |
| **x509-cert / spki / const-oid / cms / x509-ocsp** | 0.3.1 / 0.8.1 / 0.10.3 / 0.2.3 / 0.2.1 | Strict DER | Builder (`x509_cert::builder`) produces only valid DER. Raw extension bytes are possible. | Good typed structures to *derive* AST shapes from. Good candidate stack. |
| **rasn** (+ `rasn-pkix`) | 0.30.0 / MIT OR Apache-2.0 | BER/CER/DER/PER/OER/JER/XER/AVN codecs [V] | BER encoder: may choose some non-canonical forms [?]. Not verified whether long-form or indefinite lengths are user-controllable. | Codec framework, useful for the "ASN.1 in general" extension. Check the BER encoder options before relying on it. |
| **asn1** (pyca rust-asn1) | 0.24.2 / BSD-3-Clause | Very strict DER (pyca `cryptography`'s parser) | **No.** Writer is DER only, with raw `Tlv` passthrough. | **Must-have stack**: it is the parser behind pyca cryptography and its Rust validator (`cryptography-x509-verification`). |
| **x509-parser / asn1-rs / der-parser** (rusticata) | 0.18.1 / 0.7.2 / 10.0.0 | Lenient by default (BER-tolerant in places) | asn1-rs has `ToDer` writers. Not designed for deviations. | Good *lenient* stack for differential. Widely used (224M downloads). |
| **yasna** | 0.6.0 / MIT OR Apache-2.0 | BER and DER reader modes | Writer is DER (minimal) [M] | Used by rcgen historically. |
| **rcgen** | 0.14.10 / MIT OR Apache-2.0 | n/a | **No** encoding control. Arbitrary custom extensions via raw content are possible, so it suits semantic violations only. | It is what webpki uses to generate tests. A "valid baseline" issuer is a possible use. |
| **picky / picky-asn1-der** | 6.3.0 / 0.5.7 / MIT OR Apache-2.0 | serde-based DER | `Asn1RawDer` embeds raw bytes [M] | Devolutions PKI. Another stack. |
| **bcder** (NLnet Labs) | 0.7.7 / BSD-3-Clause | BER/CER/DER `Mode` on decode | Encoding by mode [M]. Indefinite-length emission is not verified. | Used by `rpki` (Routinator). It is the stack where an RPKI angle matters. |
| **rustls-webpki** | 0.103.17 / ISC | Strict, lazy, no-alloc parser and path builder | n/a | **Must-have stack.** Limbo harness in-tree. |
| **Verdict** (git) | Apache/MIT | Verified strict | n/a | Oracle stack per policy. |
| **x509-verify** | 0.4.8 / 2025-05 | | | Small signature verification helper on RustCrypto. Low activity. |

**Conclusion for B.2:** no Rust crate lets you set framing deviations at a chosen node: non-minimal or long-form lengths, indefinite length, BOOLEAN ≠ 0xFF, non-minimal INTEGER, unsorted SET OF, wrong time forms, high-tag-number forms, constructed strings, trailing bytes. **We need our own TLV-tree encoder with a deviation layer**, with `der`/`x509-cert` as the canonical baseline and a cross-check. This is a small amount of code and a differentiator, because every other generator (limbo, rcgen, pyca, Go) can only emit valid DER.

## C. Driving non-Rust targets

| Mechanism | Crates / examples | Isolation and crash handling | Throughput | Fit |
|---|---|---|---|---|
| **Subprocess, line protocol** (JSON-lines or CBOR/length-prefixed) | A schema-defined shim. Verdict `CommonBenchInstance`. Limbo (`harness < limbo.json > results.json`). BetterTLS `run-tests`. | **Best.** The process boundary contains segfaults, aborts, hangs (timeout plus kill) and leaks. Restart on crash, and a fresh process for replay catches stateful stacks. Faketime-style per-process environment setup is possible. | Moderate: ~10-100 µs per request overhead with persistent workers. Batch requests to amortize. Fine for PBT rates (thousands per second per worker). | **Default.** Any language. Also covers JVMs (one JVM per matrix config becomes just one worker process per config, with N in parallel). |
| **C ABI / dlopen** | `libloading` 0.9.1 (ISC), `bindgen`. Cryptofuzz and NEZHA link everything into one binary. | In-process: a crash kills the fuzzer unless you fork per input (LibAFL `InProcessForkExecutor`) or use a fork-server. Global state such as error queues and caches leaks between calls. Symbol clashes between OpenSSL forks (AWS-LC vs BoringSSL vs OpenSSL) need `dlmopen` namespaces or prefixing. | Highest (sub-µs call). Needed for coverage-guided differential with shared-memory coverage maps. | Use for coverage-guided C targets (AWS-LC), wrapped as a worker process that `dlopen`s, so the protocol stays the same. |
| **libFuzzer harness reuse** | `LLVMFuzzerTestOneInput` from existing targets (AWS-LC `fuzz/*.cc`) | As above | High | Reuses parse-only harnesses. They return `int` and no verdict, so it is **not enough for differential**. Usable for coverage feedback only. |
| **JNI / in-process JVM** | `jni` 0.22.4 (MIT OR Apache-2.0), JNI Invocation API | A JVM per process. Exceptions are catchable, but a native crash in the JVM (e.g. ACCP/AWS-LC native) kills the host. One JVM per process means one provider config per process. | Good after warm-up. Startup costs seconds. | Only if JVM call overhead dominates, which is unlikely. Prefer a JVM worker process speaking the protocol. |
| **PyO3** | `pyo3` 0.30.1 | GIL; in-process; a Python crash is rare, but native extension crashes kill the host | Good | pyca `cryptography` (it is Rust anyway, so link `cryptography-x509-verification` directly), pkilint, certvalidator. A subprocess is simpler. |
| **WASM component model / WASI** | `wasmtime` 51.0.0 (Apache-2.0 WITH LLVM-exception), WIT interfaces | **Sandboxed in-process**: a trap does not kill the host, memory is bounded, and fuel/epoch interruption handles hangs. Deterministic, with no ambient time (so validation time is injected). | Near-native for compute, with a small call overhead | Attractive as the **plugin boundary for Rust/C stacks that compile to wasm32-wasi** (webpki, RustCrypto, rust-asn1, possibly AWS-LC without asm). **Not viable for JVM, FIPS-validated binaries, HSM-backed or asm-optimized builds**, where you want the *exact* deployed artifact. Coverage across a wasm boundary needs a wasm-instrumentation story, which is immature. |
| **gRPC** | tonic | Process or network isolation | Lower (HTTP/2 framing) | Overkill locally. Useful only for remote targets (a real HSM, a service endpoint). The same message schema can be served over stdio. |

How prior work solved driving several implementations:
- **NEZHA** and **Cryptofuzz** link every library into one libFuzzer binary. Coverage is per library and the comparison happens in-process. This is fast, but limited to C/C++ and fragile against symbol clashes.
- **LibAFL** offers `DiffExecutor` (two executors, combined observers), so N targets means nesting. Executors can be forkserver or command executors, which gives process isolation.
- **x509-limbo** uses one subprocess per harness and *whole-suite* batch I/O. It is simple, but gives no per-case control or timeout (HANG is a result value).
- **Verdict-bench** uses a persistent subprocess per (roots, time) with a line protocol, and libfaketime for time.
- **BetterTLS** uses a real TLS server or exported JSON.

**Recommendation pattern:** a single schema-defined request/response protocol (ops PARSE / VERIFY / PATH / ISSUE / CSR_*, later CRL / OCSP / CMS), carried over:
1. stdio subprocesses (default),
2. an in-process Rust trait for Rust stacks,
3. optionally wasm components with the same WIT.

`hello` declares capabilities **per (op, algorithm, feature)**, so gaps are declared up front instead of inferred from exceptions. Inferring gaps from exception chains is fragile. Coverage-guided mode uses a forkserver or shared-memory edge map only for instrumented C/Rust targets.

## D. Gap analysis

Legend: ● does it well, ◐ partial or limited, ○ no, ? unknown or unverified.

| Capability \ Work | Frankencert | Mucerts / RFCcert | SymCerts | NEZHA | DRLGENCERT / Chai | x509-limbo | BetterTLS | PKITS | x509test | CERES / ARMOR | Hammurabi | Verdict (+bench) | zlint / pkilint | AWS-LC / OSS-Fuzz | Cryptofuzz | bolero | LibAFL |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Structure-aware generation | ◐ | ◐ | ● (symbolic) | ○ | ◐ | ● (hand) | ● (hand) | ● (hand) | ● (hand) | ○ | ○ | ○ | ○ | ○ | ◐ | ● (derive) | ● (grammar) |
| Labeled spec violations | ○ | ◐ (RFCcert) | ○ | ○ | ○ | ● (per case) | ◐ | ● (per test) | ● (per clause) | ○ | ○ | ○ | ● (per lint) | ○ | ○ | ○ | ○ |
| Encoding (non-DER) violations | ◐ | ○ | ◐ | ● (bytes) | ◐ | ◐ | ○ | ○ | ○ | ○ | ○ | ○ | ◐ (detect) | ● (bytes) | ○ | ○ | ◐ |
| Chain / graph generation | ◐ | ○ | ◐ | ○ | ○ | ● (hand) | ● (pathbuilding) | ● (hand) | ◐ | ○ | ○ | ○ | ○ | ○ | ○ | ○ | ○ |
| Validation-context generation (time, purposes, name constraints, hostnames, policies) | ○ | ○ | ○ | ○ | ○ | ● (static) | ◐ (NC, host) | ◐ (static, PDF) | ○ | ○ | ○ | ◐ (time, host) | ○ | ○ | ○ | ○ | ○ |
| Real signing after mutation | ● | ● | n/a | ○ | ● | ● | ● | ● | ● | n/a | n/a | n/a | n/a | ○ | n/a | ○ | ○ |
| Differential across N stacks | ● (14) | ● | ● | ● (in-proc) | ● | ◐ (expected only; cross-harness by hand) | ◐ | ○ | ○ | ◐ | ○ | ● (CSV diff) | ○ | ○ | ● (in-proc C) | ○ | ◐ (2-way) |
| Capability gap vs rejection | ○ | ○ | ○ | ○ | ○ | ◐ (SKIPPED) | ◐ (skip by feature) | ○ | ◐ (unsupported) | ○ | ○ | ○ | n/a | n/a | ◐ | n/a | n/a |
| Shrinking to same root cause | ○ | ○ | n/a | ○ | ○ | n/a | n/a | n/a | n/a | n/a | n/a | ○ | n/a | ◐ (byte minimize, crash only) | ◐ | ◐ (one target) | ◐ (byte/tree minimize) |
| Root-cause bucketing / dedup | ○ | ◐ | ◐ | ◐ (δ-diversity) | ◐ (LLM) | n/a | n/a | n/a | n/a | ○ | ○ | ◐ (regex classes) | n/a | ◐ (crash stack) | ◐ | ○ | ◐ (crash hash) |
| Coverage guidance | ○ | ● (1 ref impl) | ● (symbolic) | ● | ◐ (RL) | ○ | ○ | ○ | ○ | ○ | ○ | ○ | ○ | ● | ● | ● (fuzz engines) | ● |
| Persistent triage registry (classification, owner, ticket) | ○ | ○ | ○ | ○ | ◐ | ◐ (`exceptions.json` per harness, e.g. webpki) | ○ | ○ | ○ | ○ | ○ | ○ | ○ | ○ | ○ | ○ | ○ |
| Multi-language targets | ● (via TLS) | ◐ | ○ (C) | ○ (C) | ◐ | ● (Py/Go/C/Rust) | ● (TLS/export) | ● | ● (TLS) | ○ | ○ | ● (C++/Rust/Py/Haskell via subprocess) | n/a | ○ | ○ (C/C++) | ○ (Rust) | ◐ |
| CI / regression corpus export (e.g. limbo format) | ○ | ○ | ○ | ○ | ○ | ● (is the format) | ● (export) | ◐ | ○ | ○ | ○ | ◐ (CSV) | n/a | ● (corpora) | ● | ● (corpus dir) | ● |
| Spec traceability (Duvet-style clause to code/test) | ○ | ◐ | ○ | ○ | ○ | ◐ (testcase ids name RFC sections) | ○ | ◐ | ◐ | ◐ (spec is the code) | ◐ | ● (formal policy) | ● (lint citations) | ○ | ○ | ○ | ○ |
| Throughput | ◐ | ◐ | ○ | ● | ◐ | n/a | n/a | n/a | ○ (TLS handshakes) | ○ | ○ | ● (Verdict itself) | ◐ | ● | ● | ● | ● |
| Issuance / CSR differential | ○ | ○ | ○ | ○ | ○ | ○ | ○ | ○ | ○ | ○ | ○ | ○ | ○ | ○ | ○ | ○ | ○ |

### Differentiation candidates (nobody does these well)

1. **Generated validation contexts.** Time, EKU/KU purposes, hostname/IP/email peer names, name constraints, policy sets and max depth should be *generated and shrunk together with the chain*. Today they are only hand-authored (limbo) or fixed.
2. **Encoding violations at chosen AST nodes, with real signatures over the deviant TBS.** No Rust crate and no prior generator (limbo/pyca, rcgen, Go, Python builders) can emit non-DER framing. Only byte fuzzers can, and they destroy signatures and semantics.
3. **Shrinking to the same root cause across N stacks.** The equivalence should be a *normalized divergence signature*, not the raw verdict vector. Combine it with TLV-tree, syntax-guided reduction (a Perses analogue for DER) and re-signing at every step. Nobody does this.
4. **Stable root-cause bucketing that survives adding a stack.** Key buckets on *(op, labels, per-stack outcome class relative to declared capabilities, discriminator)* and store per-stack observations separately, so adding a stack adds a column instead of re-keying. NEZHA's δ-diversity and LibAFL crash hashes are coverage or crash signals, not semantic root causes.
5. **Declared capability matrix in the protocol handshake**, as opposed to inference: skip, gap and reject are separate first-class results. Limbo's SKIPPED and BetterTLS feature-skips are the only precedent.
6. **Persistent triage registry with replay-verified entries, exported to x509-limbo format**, so findings become upstream-consumable regression cases. Limbo already has `features`, `importance` and `conflicts_with` for ambiguity.
7. **Duvet-backed spec traceability**: each violation label cites RFC text (`//=` annotations), and reports show per-clause accept/reject by stack.
8. **One generator, three engines**: PBT (proptest or hegel), coverage-guided (libFuzzer/LibAFL through `arbitrary` or a custom mutator) and Kani for the Rust stack. Bolero has this for single targets. **Its N-way differential and multi-language analogue does not exist.**
9. **Issuance, CSR and golden-byte differential** (TBS agreement plus injected deterministic signing). No public prior work found.
10. **Reuse of verified oracles** (Verdict policies, ARMOR) as *one stack among N* with policy-scoped comparison. Verdict-bench does this ad hoc, and only for the browser policies.

### Unverified items to check before citing

- The paper numbers marked [M]: Frankencert 208 discrepancies / 14 implementations; SymCerts 48 / 9; NEZHA ~778.
- The ICSE 2018 venue for RFCcert.
- Hammurabi CCS 2022 (repo verified, venue from memory).
- Verdict author list.
- Hegel architecture.
- Whether the rasn and bcder BER encoders allow indefinite or long-form lengths.
- LibAFL `DiffFeedback` naming.
- Cryptofuzz X.509 coverage.
- The Google CT fuzzing effort.
- "Transcert", "SBDT", "Cerberus (X.509)" and "DIFFCERT": not found.
