# Roadmap

What exists and what is planned, in the rough order it is being built. Plans change; an open item is an intention,
not a commitment. Nothing here has been released.

## Foundations

- [x] Workspace layout, licence and NOTICE, local CI (`cargo xtask ci`: fmt, clippy, tests, docs, cargo-deny, MSRV)
- [x] Layering checks between modules and crates (`cargo xtask check-layers`)
- [x] Survey of prior work

## ASN.1 layer

- [x] TLV tree with a canonical DER encoder
- [x] Labelled deviations at chosen nodes: BER-not-DER and invalid-BER framing and content forms
- [x] Tolerant reader that reports every deviation it sees and round-trips to the same bytes

## Generation engine

- [x] Hypothesis-style choice sequences, generators and combinators, including dependent generation
- [x] Shrinker over the choice sequence
- [x] Seeded, budgeted runner with replay, and a versioned on-disk format for choice sequences
- [x] Byte-stream backend for fuzzer-driven generation

## Certificates and profiles

- [x] Key pool and signers: Ed25519, ECDSA P-256/384/521, RSA PKCS#1 v1.5 and PSS, ML-DSA, DSA; weak material behind a
  feature
- [x] Certificate model with the common extensions, signed last over the exact bytes
- [x] RFC 5280 profile and CA/Browser Forum Baseline Requirements root, intermediate and leaf profiles
- [x] Violation catalogs for both, with labels citing the rule each breaks
- [x] Duvet annotations and a CI gate over the pinned specification texts

## Adapter contract and Rust targets

- [x] Adapter contract: parse and verify operations, verdicts, field views, declared capabilities
- [x] Adapters for x509-parser, x509-cert (with certfuzz's own verify oracle) and rustls-webpki
- [x] In-process driver and the parse and verify differential, with grouped findings and replay records
- [x] `certfuzz-rust` command-line runner

## C targets and the process transport

- [x] Normative wire protocol and its Rust codec
- [x] Subprocess driver: deadlines, crash capture and replay, memory limits, contract violations
- [x] C ABI, generic C worker and a dummy shim for testing the transport
- [x] AWS-LC, OpenSSL and BoringSSL shims, built from pinned upstream sources, with sanitizer builds
- [x] C workers in the differential runner
- [x] Several AWS-LC versions side by side (5.15.0, 5.12.0, and the FIPS 3.6.0 module) over one shim

## Chains and path validation

- [x] `path` operation in the contract, the wire protocol (version 2) and the C worker
- [x] Chain model: entity graph, straight chains from a root to a leaf, expected reachability
- [x] Validation contexts (time, purpose, peer name, depth, policy) and per-edge defects citing RFC 5280 section 6
- [x] Graph extras: cross-signs, same-name decoys, extra and alternate roots, loops, bridges, a CA as the anchor, and
  the order of the certificate pool
- [x] Path validation in the rustls-webpki adapter
- [x] Path validation in the AWS-LC, OpenSSL and BoringSSL shims
- [x] Path differential, with models of each target's path builder (greedy or backtracking issuer choice, depth caps,
  library-specific checks) to classify expected divergences
- [x] Baseline Requirements chain profile
- [x] BetterTLS's explicit path-building cases as fixed chain cases
- [x] Smoke run of the path differential over every target that declares the path operation

## Violation catalog and results matrix

- [ ] Complete the violation catalog across certificates and chains
- [x] Results matrix of violation row by target and operation, with flagged cells (`--matrix`)
- [ ] Key the matrix by Duvet requirement

## Metamorphic relations and resource oracle

- [ ] Relations that need one target: canonical re-encoding, unrelated non-critical extension, pool permutation,
  validity-time monotonicity, BER-wrapped identity, non-matching decoy CA
- [ ] Resource oracle: per-case time and memory budgets and size-scaling relations

## Grouping, expectations and interoperability

- [x] Shrinking of the example of a new cause, parse, verify or path, that stays within the cause (`--shrink`)
- [ ] Grouping by root cause
- [x] Causes file of known divergences, so a run fails only on new ones (`--causes-out`, `--suppress`)
- [ ] Export of minimized cases as x509-limbo testcases and seed corpora, starting with a minimal export and an import
  smoke test of limbo's `pathlen` and `pathological` cases
- [ ] Import of x509-limbo, PKITS, BetterTLS and Wycheproof cases as seeds and regression suites

## More targets

- [ ] Go `crypto/x509` worker over the wire protocol
- [ ] Bouncy Castle (JVM) worker over the wire protocol

## Coverage guidance

- [ ] Coverage feedback from Rust and C targets
- [ ] Adapters so a property can also run under libFuzzer, LibAFL or bolero

## Using certfuzz from other languages

- [ ] `serve` mode: generate and shrink over stdio for test frameworks in other languages
- [ ] C API library for generation and shrinking
- [ ] Example JVM test client

## Issuance and encoding parity

- [ ] Differential of certificate and CSR issuance, with an injected deterministic signer, and byte-level parity

## Rediscovery suite and benchmarks

- [ ] Suite that checks certfuzz rediscovers a set of known bugs within a budget
- [ ] Benchmark gates for generation and target throughput
- [ ] Documentation for a first release

## User-facing API

- [ ] Ergonomic API: prelude, builder-style configuration of cases, profiles and runs, a test macro, sensible defaults,
  examples
- [ ] A working `certfuzz` command-line tool
