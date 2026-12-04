# certfuzz

certfuzz is a Rust framework for structure-aware property-based and differential testing of X.509 / PKI
implementations. It generates certificates, and chains together with their validation contexts, from a seed. It can
break one rule of a profile or of DER on purpose and record which one. It then feeds each case to several
implementations through a common adapter contract and reports where they disagree, with a replayable record of each
case.

## Status and disclaimers

- **Very experimental.** Version 0.0.0, unreleased. The APIs, the on-disk formats, the adapter protocol and the C ABI
  change without notice. The only compatibility promise is the minimum Rust version (`rust-version` in `Cargo.toml`).
- **Largely AI-generated.** Most of the code, tests and documentation were written by AI agents, then reviewed by review
  agents and a human maintainer. That review is fallible: expect bugs, including in the generators, the labels and the
  oracles.
- **Not a security guarantee.** A run that finds nothing says nothing about the absence of bugs. The labels and
  expected results certfuzz attaches to cases are annotations for triage, not a reference implementation.
- **Confirm findings independently** with a minimal reproduction outside certfuzz before reporting them upstream, and
  follow [SECURITY.md](SECURITY.md) for anything that may be a vulnerability.

## What it does

- **Generation engine.** A Hypothesis-style choice-sequence engine: every case is a function of (certfuzz version,
  profile, seed, choice sequence), replayable from a stored sequence. Its shrinker works on that sequence, so
  signatures and links between certificates are regenerated rather than broken; the differential runner does not use
  it yet and reports findings unshrunk.
- **ASN.1 with labelled deviations.** A canonical DER encoder plus a deviation layer that emits BER that DER forbids,
  invalid BER or malformed content at a chosen node. Every deviation is a label citing the X.690, X.680 or RFC clause it
  breaks. The signature is computed last, over the exact bytes emitted, so a deviation inside the TBS still carries a
  valid signature.
- **Certificates and chains.** RFC 5280 and CA/Browser Forum Baseline Requirements profiles; Ed25519, ECDSA, RSA
  (PKCS#1 v1.5 and PSS), ML-DSA and DSA signers; a catalog of single-rule violations. Chains are generated as trust
  graphs, with extra roots, cross-signs, decoys and loops, together with a validation context (time, purpose, peer
  name, depth, policies) and the result the RFC 5280 rules give them.
- **One adapter contract** for in-process Rust targets and for C and JVM targets in a worker process, specified in
  [spec/adapter-protocol.md](spec/adapter-protocol.md). Each target declares what it supports, so "unsupported" is
  never counted as "rejected". The subprocess driver contains crashes, hangs and memory exhaustion and replays them.
- **Differential reports** of accept/reject splits, field mismatches, crashes, timeouts and contract violations,
  grouped by labels. Path validation divergences are classified against hand-written models of each library's path
  builder, as expected or unexplained.

Targets so far:

| Target | Transport | Operations |
|---|---|---|
| x509-parser 0.18.1 | Rust, in process | parse, verify |
| x509-cert 0.3.1, with certfuzz's own verify | Rust, in process | parse, verify |
| rustls-webpki 0.103.17 | Rust, in process | parse, verify, path |
| AWS-LC 5.15.0, 5.12.0 and FIPS 3.6.0 | C worker | parse, verify, path |
| OpenSSL 3.5.9 | C worker | parse, verify, path |
| BoringSSL 0.20261105.0 | C worker | parse, verify, path |
| BouncyCastle bc-fips 2.0.0 and bcprov 1.87 | JVM worker | parse, verify, path |

The C libraries and the jars are downloaded at pinned versions and hashes and built locally; none is vendored.

## Quick start

Requires git and rustup; the pinned toolchain installs itself on first use.

```
cargo test --workspace --all-features

# Parse and verify differential over the Rust adapters
cargo run --release --manifest-path adapters/rust/Cargo.toml -p certfuzz-rust -- \
    --profile rfc5280 --kind rsa-2048 --violations random --seed 1 --cases 1000

# Add the C and JVM targets (network access once; cmake, ninja, perl, make, a C compiler, JDK 21)
cargo xtask fetch-c-libs && cargo xtask build-c-adapters
cargo xtask fetch-java-libs && cargo xtask build-java-adapters

# Path validation differential over every target that supports it
cargo run --release --manifest-path adapters/rust/Cargo.toml -p certfuzz-rust -- \
    --profile chain --kind ecdsa-p256 --targets all --seed 1 --cases 500
```

The `certfuzz` binary is a placeholder; the entry points are the library crates, the `certfuzz-rust` runner and
`cargo xtask`. [docs/tutorial.md](docs/tutorial.md) walks through the library API,
[docs/how-it-works.md](docs/how-it-works.md) explains generation, labels and the Duvet annotations with diagrams,
[DEVELOPMENT.md](DEVELOPMENT.md) covers the tools, the checks and every runner option, and [ROADMAP.md](ROADMAP.md)
lists what is done and planned.

## How certfuzz compares to previous work

certfuzz is young and small next to most of the projects below, and it borrows from several of them. This section
compares designs, not results: nothing here has been measured against another tool.

| Approach | Examples | Inputs | Oracle |
|---|---|---|---|
| Differential testing with mutated or recombined certificates | [Frankencert](https://doi.org/10.1109/SP.2014.15) (S&P 2014), [mucert](https://doi.org/10.1145/2786805.2786835) (FSE 2015), [RFCcert](https://doi.org/10.1145/3180155.3180226) (ICSE 2018), [NEZHA](https://doi.org/10.1109/SP.2017.27) (S&P 2017) | real certificates, recombined or mutated; RFC-derived rules (RFCcert); bytes (NEZHA) | disagreement between implementations |
| Symbolic execution | [SymCerts](https://doi.org/10.1109/SP.2017.40) (S&P 2017) | symbolic certificate fields | cross-checked path constraints |
| Curated test suites | [x509-limbo](https://github.com/C2SP/x509-limbo), [BetterTLS](https://github.com/Netflix/bettertls), [NIST PKITS](https://csrc.nist.gov/projects/pki-testing) | fixed, hand-written or generated cases | expected result per case |
| Formally verified or specification-based validators | [Verdict](https://github.com/secure-foundations/verdict) (USENIX Security 2025), [ARMOR](https://github.com/joyantaDebnath/ARMOR) (S&P 2024), [CERES](https://github.com/joyantaDebnath/CERES) (CCS 2021), [Hammurabi](https://github.com/semaj/hammurabi) (CCS 2022) | real and generated chains | the verified or logical specification |
| Linters | [zlint](https://github.com/zmap/zlint), [pkilint](https://github.com/digicert/pkilint), [certlint](https://github.com/certlint/certlint) | one certificate | rule set |
| Coverage-guided fuzzing | in-tree harnesses of OpenSSL and BoringSSL on [OSS-Fuzz](https://github.com/google/oss-fuzz) | bytes, or protobuf-described DER ([asn1-pdu](https://github.com/google/fuzzing/tree/master/proto/asn1-pdu)) | crashes and sanitizer reports, one library at a time |

What certfuzz takes from them:

- The engine follows [Hypothesis](https://github.com/HypothesisWorks/hypothesis)'s design of shrinking the choice
  sequence instead of the value (MacIver and Donaldson, ECOOP 2020); no code was taken.
- The chain model is BetterTLS's trust graph of entities with certificates as edges, with its reachability as the
  expected result, and certfuzz builds BetterTLS's path-building cases as fixed cases. Verdict's specification uses the
  same existential definition of a valid chain.
- The validation context follows x509-limbo's shape, and limbo's format is the planned export format.
- The differential runner applies the approach of Frankencert, mucert and NEZHA, with implementations as each other's
  oracle; RFCcert is the closest precedent for violations tied to RFC clauses.

Where the design differs:

- **Generated from a model, not mutated.** Cases come from a seeded model, so every field and every encoding choice is
  controlled and every case is reproducible. The cost: none of the variety of real certificates that Frankencert and
  mucert start from.
- **Encoding deviations with valid signatures.** A BER or malformed encoding at a chosen node of the TBS is signed over
  its exact bytes. Byte mutation breaks signatures and meaning, and the common certificate builders emit only DER.
- **Every case says what it breaks.** Each deviation and violation is a label citing its clause, and the labels key
  the grouping of findings, so adding a target does not re-key the groups. Curated suites label each case too, but do
  not generate new ones.
- **Contexts generated with the chain.** Time, purpose, peer name, depth and policies are drawn with the chain from
  the same seed instead of being fixed per case.
- **Declared capabilities.** A target that does not support an algorithm or feature is not counted as rejecting it.
- **Explained path divergences.** Path validation differences are checked against models of each library's builder,
  so known behaviour (greedy issuer choice, depth caps, re-encoded signatures) is separated from the unexplained.

What certfuzz does not do: it has no verified component and its expected results are labels, not a specification; it
does not shrink findings or use coverage guidance yet; it generates no CRLs or revocation data; it imports no corpus of
real certificates; and its violation catalog is written by hand. Its runs so far have shown differences in leniency
between implementations, several of them known before. None has been confirmed upstream as a bug.

## Licence

Apache License 2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE). `.duvet/specifications/` holds third-party
specification texts under their own terms, listed in NOTICE. The ITU-T texts, the C libraries and the jars under test
are downloaded locally and are not part of the repository.

## Contributing and security

Read [AGENTS.md](AGENTS.md) before changing anything; its rules apply to human and AI contributors alike. See
[SECURITY.md](SECURITY.md) for vulnerabilities, including ones found in the software certfuzz tests.
