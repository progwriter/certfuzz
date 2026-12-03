# certfuzz

certfuzz is a Rust framework for structure-aware property-based and differential testing of X.509 / PKI
implementations. It generates certificates, and chains with their validation contexts, from a seed, optionally
breaks one rule of a profile or of DER on purpose and records which one, feeds the result to several
implementations through a common adapter contract, and reports where they disagree, with a replayable record of each
case.

## Status and disclaimers

- **Very experimental.** certfuzz is at version 0.0.0 and has not been released. The Rust APIs, the on-disk formats
  (choice sequences, replay files), the adapter protocol and the C ABI change often and without deprecation. Do not
  depend on any of them being stable. The only compatibility statement is the minimum Rust version in `Cargo.toml`
  (`rust-version`).
- **Largely AI-generated.** Most of the code, tests and documentation were written by AI agents and reviewed by review
  agents and a human maintainer. Review is fallible: expect bugs, including in the generators, the labels and the
  oracles.
- **Not a security guarantee.** A run that finds nothing says nothing about the absence of bugs in a target. The
  labels and the expected results certfuzz attaches to cases are intent annotations for triage, not a reference
  implementation.
- **Confirm findings independently**, with the target's own tools and a minimal reproduction outside certfuzz, before
  reporting them upstream, and follow [SECURITY.md](SECURITY.md) for anything that may be a vulnerability.
- The `certfuzz` binary is a placeholder. The usable entry points are the library crates, the `certfuzz-rust` runner
  in `adapters/rust` and `cargo xtask`.

## What it does

### Generation engine

`certfuzz::engine` is a Hypothesis-style choice-sequence engine written for this project. Generators draw typed
choices from a `TestCase`, so a case is a function of (certfuzz version, profile, seed, choice sequence). The engine
provides combinators, including dependent generation (`bind`); a seeded, budgeted runner; a shrinker that works on the
choice sequence, so dependent structure such as signatures and chain links is regenerated rather than broken while
shrinking; a versioned binary and text format for choice sequences with strict, bounded decoders; replay of stored
cases; and a byte-stream backend that a coverage-guided fuzzer can drive. The PRNG is implemented in the crate, so the
stream a seed produces is pinned by the format version and not by a dependency release.

### ASN.1 / DER with labelled deviations

`certfuzz::asn1` is a TLV tree with a canonical DER encoder, a deviation layer and a tolerant reader. A deviation is
applied to a chosen node and records a `Label` whose kind says what it is: valid BER that DER forbids (indefinite
lengths, non-minimal or long-form lengths, constructed strings, unsorted SET and SET OF, a BOOLEAN true other than 0xFF,
time forms DER forbids), invalid BER (a redundant leading INTEGER octet, malformed OID arcs, lengths that disagree with
the content, invalid string or time contents, trailing data), or valid DER that breaks a rule above the encoding. Labels
cite the clauses they break (ITU-T X.690 and X.680, or the RFC). The reader reports every framing deviation it sees as a
fact instead of failing, and converts back to a tree that encodes to the same bytes, so certfuzz can describe input it
did not generate.

### PKI generation

`certfuzz::pki` builds X.509 v3 certificates on that tree:

- Names, times, validity, serial numbers and the extensions basicConstraints, keyUsage, extKeyUsage, subjectAltName,
  authority and subject key identifiers, certificatePolicies, nameConstraints, cRLDistributionPoints and
  authorityInfoAccess.
- Signers behind a `Signer` trait, on RustCrypto crates, each behind a cargo feature: Ed25519 (default), ECDSA on
  P-256, P-384 and P-521 (deterministic nonces per RFC 6979), RSA PKCS#1 v1.5 and PSS with SHA-256/384/512,
  ML-DSA-44/65/87 and DSA (2048/256). The `weak-crypto` feature adds SHA-1 and small or exponent-3 RSA keys, to build
  certificates that must be rejected. All key material and signatures are derived from the seed of the case.
- The TBSCertificate is encoded once and signed last, over the exact bytes emitted, so an encoding deviation inside
  the TBS is covered by a valid signature. A change made after signing is labelled as leaving the signature stale.
- Profiles: a generic RFC 5280 profile and CA/Browser Forum Baseline Requirements (v2.3.1) root, intermediate and leaf
  profiles. Each generates conforming certificates by default. The `Profile` trait is public, for users' own profiles.
- A violation catalog: one entry per `pki.*` and `br.*` label, each of which makes one rule of the profile fail, and
  checkers that decide the labels of a whole certificate from its tree. A case carries its labels, and shrinking moves
  a violation to its simplest form.

### Chains and validation contexts

`pki::chain` generates a chain as a graph of entities whose edges are certificates, from a root through up to four CAs
(eight at most, by configuration) to a leaf, together with a validation context (time, purpose, peer name, maximum
depth, policy inputs) and edge defects that each break one step of RFC 5280 section 6. Graph extras turn the straight
chain into a graph with more than one candidate path: extra and alternate roots, a CA certificate as the anchor,
cross-signs, CAs and roots with the same name and another key (decoys), loops and bridges; the order of the certificate
pool is drawn too. Chains are built of minimal certificates or of Baseline Requirements certificates, and the trust
graphs of BetterTLS's explicit path-building cases are built as fixed chain cases. Every chain case carries the
reachability the RFC 5280 rules give it (whether some path from the leaf to an anchor is valid), as an expectation for
triage, and `ChainGraph::check_path` checks whether a chain a validator returns is such a path. The reachability is
certfuzz's model of the rules, not a reference validator.

### Adapter contract

`certfuzz-adapter` is the contract between certfuzz and an implementation under test, with no dependency on the rest of
certfuzz. It defines the operations (`parse`, `verify` a signature against an issuer key, `path` validation), the
request, verdict and outcome types, a normalised field view of an accepted parse, and a capability handshake in which
a target declares the operations, algorithms, key sizes and features it supports, so that "unsupported" is reported as
such and never confused with "rejected". The contract has three transports:

- an in-process Rust `Adapter` trait;
- a binary wire protocol between the driver and a worker process, specified normatively in
  [spec/adapter-protocol.md](spec/adapter-protocol.md) (version 2) and implemented in `certfuzz_adapter::codec`;
- a C ABI (`adapters/c/include/certfuzz_adapter.h`) between a generic C worker, which speaks the wire protocol, and a
  small shim for one library.

### Drivers

`certfuzz::driver` runs targets. The in-process driver contains unwinding panics. The subprocess driver (feature
`driver-subprocess`) starts a worker in its own process group, applies a deadline to its start and to each verdict,
captures crashes with the exit status and the end of stderr and replays them on a fresh worker, bounds the worker's
memory (an address-space limit on Linux, or the worker's own, such as a JVM's heap), and reports any break of the
protocol as a contract violation, separately from the target's verdicts.

### Adapters

Code under test lives only under `adapters/`, never in the dependency graph of the core crates (enforced by
`cargo deny` and `cargo xtask check-layers`).

| Target | Kind | Operations |
|---|---|---|
| `x509-parser` 0.18.1 | Rust, in process | parse, verify |
| `x509-cert` 0.3.1 with certfuzz's own verify oracle (`x509-cert+certfuzz-verify`) | Rust, in process | parse, verify |
| `rustls-webpki` 0.103.17 | Rust, in process | parse, verify, path |
| AWS-LC 5.15.0 (`aws-lc`) | C worker process | parse, verify, path |
| AWS-LC 5.12.0 (`aws-lc-5.12`) | C worker process | parse, verify, path |
| AWS-LC FIPS 3.6.0, built as the FIPS module (`aws-lc-fips-3.6`) | C worker process | parse, verify, path |
| OpenSSL 3.5.9 | C worker process | parse, verify, path |
| BoringSSL 0.20261105.0 | C worker process | parse, verify, path |

x509-cert has no signature verification, so the verify verdict of `x509-cert+certfuzz-verify` is certfuzz's own policy
over the RustCrypto signature crates, and its name says so in every report. The C libraries are downloaded from
upstream at pinned versions and hashes and built from source; nothing of them is vendored. x509-parser and x509-cert
do not declare the `path` operation.

### Differential runner

`certfuzz::diff` asks every target that declared what a case needs and reports accept/reject splits, mismatches of
normalised fields between targets that accepted the parse, crashes, timeouts, resource exhaustion and contract
violations. Findings are grouped by a key made of the finding kind and the case's labels, so adding a target never
re-keys a group; which targets agreed with which is counted inside the group. Each finding carries a replay record. This
grouping is coarse: one group can still hold several root causes. The path differential gives every target that declares
the path operation the same chain case and reports accept/reject splits, verdicts that differ from the case's expected
reachability and accepted chains that are not valid paths of its graph. Each is classified by a hand-written model of
the target's path builder (for example greedy issuer choice, or webpki's depth cap) as expected or unexplained, and a
verdict that contradicts its own model is reported too. The models cover the behaviour seen so far on generated chains
and the BetterTLS cases, not every behaviour of the libraries. `certfuzz-rust` (`adapters/rust/runner`) is the
command-line runner for both differentials over the Rust adapters and the C workers.

### Spec traceability

Code cites the requirements it implements or tests with [Duvet](https://github.com/awslabs/duvet) annotations, and
every label names the clauses it breaks. `cargo xtask duvet` checks the annotations against pinned specification texts
(RFC 5280 and related RFCs, the Baseline Requirements, and locally fetched ITU-T X.680 and X.690) and a committed
snapshot, and checks that every clause a label cites is quoted by a test annotation.

## Quick start

Requirements: git and rustup; the toolchain pinned in `rust-toolchain.toml` installs itself on first use.

```
# Build and test the core workspace with every feature
cargo test --workspace --all-features

# Run the parse and verify differential over the Rust adapters
cargo run --manifest-path adapters/rust/Cargo.toml -p certfuzz-rust -- \
    --profile rfc5280 --kind rsa-2048 --violations random --seed 1 --cases 1000

# Add the C workers (needs network access once, and cmake, ninja, perl, make and a C compiler)
cargo xtask fetch-c-libs
cargo xtask build-c-adapters
cargo run --manifest-path adapters/rust/Cargo.toml -p certfuzz-rust -- --targets all --cases 1000

# Run the path differential over the targets that declare the path operation
cargo run --manifest-path adapters/rust/Cargo.toml -p certfuzz-rust -- \
    --profile chain --kind ecdsa-p256 --targets all --seed 1 --cases 500

# Run every check
cargo xtask ci
```

`certfuzz-rust` prints the per-target counts and the divergences, crashes and violations it found, grouped, with one
replayable example each. The profiles are `rfc5280`, `br-leaf`, `br-intermediate` and `br-root`, and `chain`,
`br-chain` and `bettertls` for the path differential; key kinds include
`ed25519`, `ecdsa-p256`, `ecdsa-p384`, `ecdsa-p521`, `rsa-2048`, `ml-dsa-44` and `dsa-2048-256`. See
[Running the differential](#running-the-differential) for every option.

## Workspace layout

```
crates/certfuzz          the library: asn1, engine, pki, driver, diff; io (planned) and cli (placeholder)
crates/certfuzz-adapter  the adapter contract and the wire protocol codec
xtask                    cargo xtask: CI, layering checks, Duvet gate, spec, C library and jar fetching, C and Java builds
spec/adapter-protocol.md normative wire protocol specification
adapters/rust            separate workspace: the Rust adapters and the certfuzz-rust runner
adapters/c               C ABI header, generic C worker, dummy shim, AWS-LC/OpenSSL/BoringSSL shims, probe
adapters/java            the pinned BouncyCastle jars (fetch.toml), the JVM worker, the dummy and the BouncyCastle adapter
.duvet                   Duvet configuration, pinned specification texts and snapshot
docs/prior-work.md       the survey of prior work the design is based on
```

The modules of `crates/certfuzz` form a DAG that `cargo xtask check-layers` enforces: `asn1` and `engine` use no other
module, `pki` uses both, `driver` uses only the contract, `diff` uses the contract, `engine`, `pki`, `asn1` and `io`,
and `cli` may use everything.

## Development

### Required tools

- git; `release-check` reads `git ls-files`.
- rustup; the pinned toolchain (`rust-toolchain.toml`) installs itself on first use.
- Rust 1.98, the minimum supported version, for the MSRV check:
  `rustup toolchain install 1.98 --profile minimal`. `cargo xtask ci` never installs a toolchain.
- cargo-deny: `cargo install --locked cargo-deny`
- Optional: [Duvet](https://github.com/awslabs/duvet) 0.4.3 (`cargo install --locked duvet --version 0.4.3`). The gate
  is written against that version and warns when `cargo install --list` shows another. Without Duvet,
  `cargo xtask duvet` and `cargo xtask ci` skip the gate with a warning, and `ci` prints
  `SKIP (duvet 0.4.3 is not installed)` for the step.
- Optional: cargo-nextest (`cargo install --locked cargo-nextest`); used for tests when present, otherwise
  `cargo test`.
- Optional, for the adapters workspace, which depends on aws-lc-sys and ring: a C compiler (`cc`). Without it
  `cargo xtask adapters` skips with a reason, and `ci` prints
  `SKIP (ring needs a C compiler ... which is not installed)`.
- Optional, for the C workers of `adapters/c`: cmake, ninja and a C compiler (`cc`) with the sanitizer runtimes of its
  `-fsanitize=address,undefined`. Without cmake, ninja or `cc`, `cargo xtask build-c-adapters` skips with a reason and
  `ci` prints `SKIP (... not installed)` for the `c-adapters` step; the tests that run the workers then pass without
  running them. Building the libraries also needs perl and make (OpenSSL), and fetching them needs network access,
  curl and tar; without perl or make that library is skipped with a notice. A compiler that cannot link the sanitizers
  makes it skip the `asan` variant with a notice, and the tests that need it pass without running.
- Optional, for the JVM workers of `adapters/java`: a JDK 21 or later (`java` and `javac`; no build tool, no Java
  library). Without it, or with an older one, `cargo xtask build-java-adapters` skips with a reason and `ci` prints
  `SKIP (... not installed)` or `SKIP (... is older than 21)` for the `java-adapters` step; the tests that run the
  workers then pass without running.

### Running the checks

```
cargo xtask ci            # fmt, clippy, tests, docs, deny, adapters, c-adapters, java-adapters, layers, MSRV,
                          # release-check, duvet
cargo xtask adapters      # fmt, clippy, tests and deny for adapters/rust; no panic = "abort" in any profile
cargo xtask check-layers  # module and crate dependency rules
cargo xtask release-check # SPDX headers and, with a local .release-check-patterns file, forbidden patterns
cargo xtask duvet         # Duvet annotations against the pinned texts and the snapshot
cargo xtask               # list every subcommand
```

`cargo xtask adapters` runs fmt, clippy, tests and `cargo deny` (with `adapters/rust/deny.toml`) on the separate
`adapters/rust` workspace, which the root workspace excludes, and fails if any profile of either workspace sets
`panic = "abort"`. `ci` runs it as the `adapters` step. The adapters workspace links the bundled AWS-LC source, never a
system one: `adapters/rust/.cargo/config.toml` sets `AWS_LC_SYS_USE_SYSTEM=0`. `cargo xtask adapters` passes that file
to the clippy and test steps and fails if another `AWS_LC_SYS_*` variable is set in the environment; a manual `cargo`
run picks the file up from `adapters/rust` or below, not from the repository root.

`release-check` requires the SPDX line of AGENTS.md on the first line of every tracked `.rs` and `.java`
(`// SPDX-...`), `.c` and
`.h` (`/* SPDX-... */`) file and every `CMakeLists.txt` or `.cmake` file (`# SPDX-...`). Maintainers may keep a local,
untracked `.release-check-patterns` file that `cargo xtask release-check` reads; without it the pattern gate is
skipped and `ci` prints `SKIP (.release-check-patterns not found)`.

### Running the differential

`certfuzz-rust` (`adapters/rust/runner`) runs the parse and verify differential over the Rust adapters and, with
`--targets`, the C workers and the BouncyCastle JVM workers:

```
cargo run --manifest-path adapters/rust/Cargo.toml -p certfuzz-rust -- \
    --profile rfc5280 --kind rsa-2048 --violations random --seed 1 --cases 1000
```

Options:

- `--profile rfc5280|br-leaf|br-intermediate|br-root`, `--kind KEY_KIND`, `--seed N`, `--cases N`. Case `i` is drawn
  from seed `N + i` and the key pool from seed `N`, so runs with nearby seeds draw the same choices for the cases they
  share (only the keys differ): give separate runs seed bases at least `--cases` apart. The path profiles below seed
  the same way.
- `--violations never|random|entry=N`. With `random`, a third of the cases are conforming, a third carry one violation
  of the profile's catalog and a third one encoding deviation (a framing or content deviation at a node of the TBS
  before it is signed or of the signed certificate, trailing octets, an empty Extensions SEQUENCE). `entry=N` forces
  the catalog entry N, or, past the end of the catalog, the encoding deviation N less its length; an N past the last
  deviation is a configuration error.
- `--targets T,...` (default `rust`) picks the targets: `rust`, `c`, `java`, `all`, a C library (`aws-lc`,
  `aws-lc-5.12`, `aws-lc-fips-3.6`, `openssl`, `boringssl`) or a JVM target (`bc-fips`, `bc-fips+received-tbs`,
  `bcprov`, `bcprov+received-tbs`; a `+received-tbs` target is its flavour's worker started with
  `--verify=received-tbs`); `c`, `java` and `all` skip a worker that is not built, with a note on stderr, and naming a
  library is an error when its worker is missing. The C workers are read from `target/c/<lib>/plain/certfuzz-worker`,
  or `<DIR>/<lib>/plain/certfuzz-worker` with `--c-workers DIR`; the JVM workers are started as `java -Xmx<MIB>m
  -XX:-CreateCoredumpOnCrash @target/java/<lib>/worker.args` (`--java-workers DIR` for another directory, `--java PATH`
  for another `java`) in an environment without `JAVA_TOOL_OPTIONS`, `JDK_JAVA_OPTIONS`, `_JAVA_OPTIONS` and
  `CLASSPATH`. `--request-timeout SECS` (5, per verdict; a C worker's start has 10 s, a JVM worker's 30 s) and
  `--memory-mib MIB` (1024, 0 for none) limit each worker: an address-space limit for a C worker, `-Xmx` for a JVM
  worker, whose exhausted heap the driver reads as a resource kill (`MemoryLimit::Worker`).
- `--show-choices`, `--list-targets`, and `--stats`, which prints the batches, requests and time per request of every
  target on stderr, and for a JVM worker how many of its rejects an unchecked exception made.
- `--der-out DIR` writes the DER, a replay file and, for a verify finding, the issuer SPKI (`NNN.issuer.der`) of each
  example; `--replay FILE` runs one. An unknown flag prints the usage.

After the groups it lists the panics that a replay did not reproduce (a batch that panicked while its requests one at
a time did not, or a factory that panicked during the replay); the report counts those batches as returned. Its
`parity` test checks that generation there matches `crates/certfuzz/tests/parity.golden`; after an intended change to
generation run `cargo test -p certfuzz --all-features --test parity -- --ignored bless` and commit the file.

`--profile chain`, `br-chain` (Baseline Requirements certificates) or `bettertls` (the 36 BetterTLS explicit
path-building cases; `--cases` is not used), each with `--kind` for every key, or a chain configuration such as
`chain;depth-max=8;defects-max=3;extras-max=4;kinds=ed25519,ecdsa-p256` (`chain;profile=br;...` for BR certificates),
runs the path differential instead, over the targets that declare the path operation (the others are left out). A
trailing `;violations-max=V` also puts up to V single-certificate violations (catalog entries and encoding deviations)
on the certificates below the anchors: one that breaks a rule of RFC 5280 section 6 counts as the edge defect of that
rule, any other is labelled and leaves the expectation as it was.

```
cargo run --manifest-path adapters/rust/Cargo.toml -p certfuzz-rust -- \
    --profile chain --kind ecdsa-p256 --targets all --seed 1 --cases 500
```

A target that declares the signatures and the context items a case needs gets it; the others count it as skipped
(gated). The report lists splits of accept against reject, each verdict that is not the case's expectation and each
accepted chain that is not a valid path of the case's graph, every one classified by a model of the target's path
builder (`diff::path_model`: greedy issuer choice, an AKI that names a decoy, keyUsage ignored, webpki's depth cap and
budgets, OpenSSL's X509_STRICT, anchor checks, BoringSSL's and BC's policy constraints, a leaf that is an anchor, BC's
signatures over the DER re-encoding of each TBS, its count against a MaxDepth and bc-fips's missing ML-DSA key factory).
The unexplained divergences come first, then the flagged ones: a target without a model (models are known by handshake
name, whatever the target's builder) is explained from its features alone (feature-only), and a model that cannot tell
says why (model-undetermined: several matching anchors, a leaf that is an anchor, webpki's name-constraint comparisons,
which the model bounds rather than counts, may run out, a BC search past the 262144 calls the model walks, a stale
signature (or, for bc-fips, one as received) over a TBS whose deviation BC's re-encoding may or may not undo, or a
reject by a library that may enforce a certificate violation: one on a certificate the model's builder uses (the chains
a greedy builder builds, every certificate webpki's or BC's search enters), of a class that violation could cause, or
that the model gives without that certificate or with it refused). The webpki model follows webpki's search in its order
and counts its signature checks and path-building calls exactly; the BC model (`path_model::bc`) follows BC's
depth-first search over every name match, which ends a branch at the first anchor that verifies it. A reject is
explained only for a reason its model gives (the class, and the library's text where the model knows it). The
model-mismatch section lists the verdicts that agree with the expectation but not with the target's model: the other
verdict, or a reject for a reason the model does not give; each is a finding about the model. `--stats` adds each
target's accept, reject and gated counts and its findings by kind and class; `--der-out DIR` writes for each example a
replay file, every certificate of the pool (`NNN.K.der`) and a sidecar (`NNN.case.txt`: the leaf, the intermediates, the
anchors, the context, the expectation, each certificate's labels and each target's answer); `--replay FILE` replays a
chain from its configuration and choices and a BetterTLS case from its configuration alone. The test
`adapters/rust/runner/tests/path_differential.rs` runs a few hundred chains of three profiles (`CERTFUZZ_PATH_CASES`
sets the number) and the BetterTLS cases through webpki, the C libraries and the BouncyCastle flavours and fails on any
unexplained divergence and on any model mismatch; `adapters/rust/runner/tests/webpki_budgets.rs` runs requests that stop
at and just short of webpki's signature and path-building budgets.

### C adapters

`adapters/c` holds the C side of the process transport. `include/certfuzz_adapter.h` is the ABI between the generic
worker (`worker/`: the framing loop in `worker.c`, the verdict encoder behind the sink API in `sink.c`, the byte
primitives in `wire.c`) and a shim for one library. `dummy/shim.c` is a shim that wraps no library and does what the
bytes of the request say (accept with a field view, reject, crash, hang, break the sink rules; a path request is
answered with the chain `[leaf, anchors[0]]`, or, for the leaf `describe`, with a reject that spells out everything
the worker decoded of it). The table of the ABI ends in the `path` slot, which a shim built against the first header
lacks (its `struct_size` is `CERTFUZZ_ADAPTER_V1_BASE_SIZE`): the worker accepts such a shim and stops with an error if
it declares the path operation anyway.

`aws-lc/`, `openssl/` and `boringssl/` each hold a `shim.c`, the declaration of one library (name, version, the
algorithms and RSA sizes it verifies, the fields it reports) and the few calls that differ between them, over
`common/ossl.c`, the target they share. Every pinned AWS-LC version builds `aws-lc/shim.c`, named after its manifest
entry; the shim chooses what differs between the versions (ML-DSA, DSA, iPAddress name constraints, the checks of the
anchor) by the API version of their headers and does not build for one it has not been checked against. `ossl.c` is
`d2i_X509` with the trailing bytes rejected, the field view read from the `X509` and from the input (the octets of the
SPKI and of the times are found in the input, since the libraries re-encode them), `X509_verify` against `d2i_PUBKEY` of
the issuer SPKI, and the path operation on `X509_verify_cert`: the anchors in an `X509_STORE` (no default paths, no
configuration), the intermediates as the untrusted stack, `PARTIAL_CHAIN` and `TRUSTED_FIRST`, the time always set,
`NEVER_CHECK_SUBJECT`, the purpose, peer name, depth and policy inputs only when the request has them, and `X509_STRICT`
for OpenSSL (these knobs are in the handshake's build string). The chain of `X509_STORE_CTX_get0_chain` is mapped back
to the pool by the objects the shim decoded and cut at its first anchor. Each shim declares the path features its
library's source shows (cited in the shim). The typed extensions are not declared: the libraries decode them on use, so
a certificate whose extension does not decode is still parsed, and there is nothing exact to report.

`cargo xtask fetch-c-libs` downloads the C libraries pinned in `adapters/c/fetch.toml` (three AWS-LC versions, OpenSSL,
BoringSSL: name, version, url, sha256, licence) into `target/c/src/<lib>-<version>.tar.gz`, refuses a tarball whose
sha256 differs, and extracts it next to it; a verified, extracted library is not fetched again. It needs network access
and curl and tar, and `ci` never runs it. `cargo xtask build-c-adapters` then builds each fetched library from source,
in the `plain` variant, into `target/c/<lib>/plain/{include,lib/libcrypto.a}` (AWS-LC and BoringSSL with cmake and
ninja, OpenSSL with perl and `make`; the AWS-LC FIPS module also runs Go and Perl, offline and with its Go caches under
`target/`, and is skipped without them), prints how long each took and records it, and runs `certfuzz-probe`
(`adapters/c/probe/probe.c`: `d2i_X509` of an embedded certificate, with and without a trailing octet) against each,
checking the version it prints against `probe-version` of the manifest. A library is rebuilt only when its tarball hash
or build recipe changes. One that is not fetched is skipped with a notice, so an offline `ci` still passes: the
`c-adapters` step then prints `SKIP`, and `cargo xtask fetch-c-libs` followed by `cargo xtask ci` builds them (cold:
about 3 minutes; warm: under a second).

`build-c-adapters` also builds the worker of each built library with cmake and ninja (`-Wall -Wextra -Werror
-std=c11`) into `target/c/<lib>/<variant>/certfuzz-worker`, in a `plain` and an `asan` (AddressSanitizer and UBSan)
variant; `ci` runs it as the `c-adapters` step before the tests.

`cargo xtask fetch-java-libs` downloads the BouncyCastle jars pinned in `adapters/java/fetch.toml` (name, flavour,
version, url, sha256, licence) from Maven Central into `target/java/libs/<flavour>/<name>-<version>.jar`: bc-fips
2.0.0, bcutil-fips 2.0.8 and bcpkix-fips 2.0.13 for the `bc-fips` flavour, bcprov, bcutil and bcpkix-jdk18on 1.87 for
`bcprov`. A jar whose sha256 differs is deleted and the command fails; a verified jar is not fetched again. Each
licence must be an SPDX identifier on the `[licenses] allow` list of `deny.toml` (all six are MIT). A flavour's
directory holds exactly its pinned jars: anything else in it, such as an older version or a jar of the other flavour,
is removed, so a class path built from it never mixes the two. It needs network access and curl, and `ci` never runs
it. On a host that Maven Central rate-limits, `--from DIR` first copies each missing jar that `DIR` holds as
`<name>-<version>.jar` with its pinned sha256 (a copy that does not match is left alone and the jar is downloaded).

`fetch-specs`, `fetch-c-libs` and `fetch-java-libs` download with curl and retry a transient failure (a timeout, HTTP
408, 429, 500, 502, 503 or 504) six times, waiting 1, 2, 4, ... 32 seconds or what the server's `Retry-After` asks,
because Maven Central answers bursts with HTTP 429 for tens of seconds.

`crates/certfuzz/tests/c_worker.rs` (feature `driver-subprocess`) runs the dummy worker through `driver::subprocess`,
feeds the sanitized worker every truncation and single-octet mutation of a session, and compares what it does with the
Rust codec's reading of the same bytes. `adapters/rust/runner/tests/c_targets.rs` runs the worker of each built library
through `driver::subprocess` on certificates of every key kind (field view against `certfuzz::asn1`, every declared
algorithm and RSA size bound, trailing data, a set of known behaviours of the libraries, and a mutation loop whose
length `CERTFUZZ_C_MUTATIONS` raises). `adapters/rust/runner/tests/c_path.rs` runs their path operation the same way
on chain cases: the declaration, 1000 generated chains against the generator's expectation (greedy issuer choices and
AKIs that name a decoy counted, the rest asserted; `--nocapture` prints the numbers), each edge defect, each context
item, the anchor checks, issuer matching by key identifier, BetterTLS's explicit path-building cases (none accepted
that BetterTLS expects to fail) and the effect of the order of the intermediates. All three skip what is not built.

### Java adapters

`adapters/java/worker` is the JVM side of the process transport, in the JDK alone (package `certfuzz.worker`): the
framing loop in `Worker`, the verdict encoder in `Sink`, the request decoder in `Batches`, the byte primitives in
`Wire`, the id tables in `Ids`, and `Adapter`, the interface an adapter implements (`handshake()` once, then `run` per
request with a `Request`, answered with a `Verdict`). The worker validates every BATCH whole before the first request
runs, as the C worker does, and refuses a verdict it cannot encode, also one whose reading throws (an `ERROR` that
names the adapter's bug). An exception thrown by `run` is a Reject of class Other whose detail names the exception's
class and message and those of its causes; an `Error` (a stack overflow, a linkage error) is a crash: the stack trace
goes to standard error, the worker sends ERROR and exits with status 70. Frames go to descriptor 1 directly and
`System.out` to standard error; the stderr marker of spec section 9 precedes every frame. With `--no-core-dumps` the
worker refuses to start unless the JVM was started with `-XX:-CreateCoredumpOnCrash` (it cannot call `prctl`; spec
section 9). `dummy/` is an adapter that wraps no library and answers every request as `adapters/c/dummy/shim.c` does,
plus the ways a JVM fails (an exception, an `Error`, a stack overflow, an exhausted heap, a fatal error of the JVM).

`cargo xtask build-java-adapters` compiles the worker into `target/java/worker` and each adapter into
`target/java/<name>/classes` with `javac --release 21 -Xlint:all -Werror`, and writes `target/java/<name>/worker.args`,
a `java @argfile` with the class path, the fixed JVM flags and the main class: `-XX:+UseSerialGC`,
`-XX:+ExitOnOutOfMemoryError -XX:+DisplayVMOutputToStderr` (an exhausted heap ends the JVM at once with its message on
standard error, which the driver reads as an allocation failure under `MemoryLimit::Worker`),
`-Xlog:disable -Xlog:all=warning:stderr -XX:-UsePerfData` (the JVM's log warnings go to standard output by default,
among them one about an hsperfdata file of a reused pid),
`-XX:ErrorFile=target/java/crash/hs_err_pid%p.log`, `-Xss4m` and the UTC time zone and `en_US` locale. The flags of a
run go before the argfile: `java -Xmx<N>m -XX:-CreateCoredumpOnCrash @target/java/dummy/worker.args`, in an
environment without `JAVA_TOOL_OPTIONS`, `JDK_JAVA_OPTIONS`, `_JAVA_OPTIONS` and `CLASSPATH`. `ci` runs it as the
`java-adapters` step, after `c-adapters` and before the tests.

The BouncyCastle targets are `bc-fips` (bc-fips 2.0.0, the certified module, with bcutil-fips 2.0.8 and bcpkix-fips
2.0.13; provider `BCFIPS` in its default mode, approved-only off) and `bcprov` (bcprov, bcutil and bcpkix-jdk18on
1.87; provider `BC`). One adapter, `adapters/java/bc` (package `certfuzz.bc`), serves both; each flavour's `Main`
(`adapters/java/bc-fips`, `adapters/java/bcprov`) holds what differs: the provider, the declaration and the start-up
checks. `build-java-adapters` compiles the shared sources and the flavour's `Main` against that flavour's three jars
only (a class path never holds both), adds `-Dorg.bouncycastle.fips.approved_only=false` to the argfile of `bc-fips`,
and runs each flavour's `Main --probe` through its argfile: it must list exactly the pinned jars, with the versions of
their manifests, and pass a self-test (the parse and verify of a built-in certificate). A flavour whose jars are not
fetched, or do not match their sha256, is skipped with a note. The worker registers the provider at position 1 and
passes it to every `getInstance`; `bc-fips` refuses to start (an ERROR after its preamble) if the module is in
approved-only mode. The argfile's `-Dorg.bouncycastle.fips.approved_only=false` comes after the options of
`JAVA_TOOL_OPTIONS` and `JDK_JAVA_OPTIONS`, so the same property given there does not switch the mode, but a security
properties file that sets it does, such as one that `-Djava.security.properties=<file>` names (the runner removes those
variables, and the start check refuses the mode). Each start parses and verifies the built-in certificate, so that
class loading and the module's self-tests are paid before the handshake.

Both declare Parse, Verify and Path, the fields Serial, Issuer, Subject, Validity and Extensions, and
`RejectsTrailingData`.
Parse is `CertificateFactory.generateCertificate`, then the accessors (bc-fips decodes lazily, so an accessor can
throw); the adapter refuses an input that does not start with 0x30 (`generateCertificate` would read it as PEM), a
SEQUENCE whose first element is a SignedData content type (it would return the first certificate inside) and octets
after the certificate, which `generateCertificate` leaves in the stream. The names are BC's DER re-encoding
(`Provenance::Reencoded`); the SPKI is not declared, since BC only gives a re-encoding of it and the protocol gives the
field no provenance. Verify builds the issuer key with the `KeyFactory` that the SPKI's algorithm OID names and calls
`X509Certificate.verify`, which, like BC's path validator, checks the signature over BC's DER re-encoding of the TBS,
not the received octets: a TBS that is not DER fails verify even when it was signed over exactly its octets. The
algorithms are those of OpenSSL with RSA up to 16384 bits for `bcprov` and up to 15360 bits, without ML-DSA, for
`bc-fips`. A checked exception is a reject of the class of the step that threw it; an unchecked one (an accessor of
bc-fips, a malformed BIT STRING) is a reject of class Other naming the exception, and only those are of class Other,
so that a report can count them; `FipsUnapprovedOperationError` is a reject; any other `Error` is a crash. The
differential compares a re-encoded name with any other by its structure with the elements of every SET sorted, since
BC's DER re-encoding sorts a multi-valued RDN, and two original names still by their octets, so BC in a run does not
hide a target that reorders a SET.

Each flavour also runs as a verify-only sibling, `bc-fips+received-tbs` and `bcprov+received-tbs`: the same worker
started with `--verify=received-tbs`, declaring Verify alone with the flavour's algorithms. It decodes the input as
Verify does, cuts the TBS out of it with BC's `ASN1InputStream`, requires its signature algorithm to be the outer one
(as `X509Certificate.verify` does) and verifies the received TBS octets with bcpkix's
`JcaContentVerifierProviderBuilder` and the flavour's provider (present in bcpkix-fips 2.0.13 too). A case the sibling
accepts and the flavour rejects, or the other way round (a stale signature over the DER of a TBS sent in another
encoding), is BC's re-encoding at work, not its cryptography.

Path (`BcPath`) is the JCA `CertPathBuilder` "PKIX" of the flavour's provider: the anchors as `TrustAnchor`s, the
intermediates in a `Collection` CertStore, the leaf as the target constraints, with the purpose as the selector's
extended key usage (the JDK's `X509CertSelector`; Any sets none), the request's time, revocation off, policies
(explicit, inhibit any, inhibit mapping, the initial set) and `setMaxPathLength` (no limit without a MaxDepth item; the
JDK's default is 5). Each pool certificate must pass the Parse op's acceptance; an intermediate or anchor that does not
is left out, a leaf that does not is the Parse op's reject. The chain is mapped back to the pool by object identity and
reported up to its first anchor. Both flavours declare the purposes, keyUsage (keyCertSign on the CAs: BC does not check
the leaf's keyUsage against the purpose), policies, the five kinds of name constraints, `AnchorOfferedAsIntermediate`,
`CaCertAsAnchor`, `BacktrackingPathBuilder` and `ReportsChain`, not the peer names (PKIX has none) or the anchor checks
(BC takes a `TrustAnchor` as given). Both declare MaxDepth, which is `setMaxPathLength`: bcprov leaves out self-issued
intermediates, and bc-fips 2.0.0 accepts one intermediate more than asked (it prunes at `tbvPath.size() - 1 > max`), a
finding that the classifier explains as `depth-rule`. bc-fips also declares `AkidIssuerMatching` (which it does not
apply to an anchor). BC processes policies on every path, so a requireExplicitPolicy binds without a Policy item (the
build string says "policy constraints always enforced"). bcprov bounds its search at 262144 nodes; bc-fips 2.0.0 has no
bound and no setting for one, so an adversarial pool ends at the request timeout. bc-fips 2.0.0 has no ML-DSA key
factory: it refuses every path to a leaf with an ML-DSA key (the JDK's `PKIXCertPathValidatorResult` refuses the null
key), and takes an ML-DSA anchor that names an issuer without verifying it, then fails on its key; next to an anchor
that does verify, which one it meets first is the identity-hash order of the JDK's set of anchors, so its answer changes
from one request to the next. The `+received-tbs` siblings do not declare Path: the builder verifies every signature
with `X509Certificate.verify`, over BC's DER re-encoding, and has no hook for the received octets.

`crates/certfuzz/tests/java_worker.rs` (feature `driver-subprocess`) runs the dummy through `driver::subprocess` and
over raw streams: the tables against the Rust ones, the views, rejects and exceptions, crashes and their replays, a
hang, an exhausted heap, a fatal error of the JVM (a protocol violation: the JVM writes its report's header to
standard output), the stderr markers, every truncation and single-octet mutation of a session and the crafted
violations of `c_worker.rs` against the Rust codec's reading of the same bytes, and random sessions whose answers must
be octet for octet those of the C worker with its dummy shim.

`adapters/rust/runner/tests/java_targets.rs` runs both flavours as the runner starts them, like `c_targets.rs`: the
declarations, the field view of every key kind against `certfuzz::asn1`, serials, extensions, times and re-encoded
names, trailing data, PEM and other input that does not start with a SEQUENCE, a SignedData that holds a certificate,
20000 nested indefinite lengths (a stack overflow, so a crash, of bc-fips), every declared algorithm and the RSA bounds,
the failed verify of a TBS that is not DER and the siblings' answers to it and to a stale signature, a multi-valued RDN
that comes back sorted, a mutation loop (`CERTFUZZ_JAVA_MUTATIONS`, default 1500 per base certificate) that must not
crash or restart a worker, and the differential over every built target, which must have no crash, timeout, resource
kill or contract violation. It skips a flavour that is not built.
`adapters/rust/runner/tests/java_path.rs` pins the path declaration like `c_path.rs`: generated chains against the
generator, each defect's class, the purposes, a leaf keyUsage BC does not check, MaxDepth (and bc-fips's extra
intermediate), policies and their mapping, times, the five kinds of name constraints, the anchors, the BetterTLS
cases, that the order of the intermediates does not decide, the AKI matching of bc-fips, the re-encoded signatures
along a path, bc-fips with ML-DSA leaves and anchors, malformed and mutated pools (`CERTFUZZ_JAVA_PATH_MUTATIONS`);
the classifier's model of BC must predict each flavour's verdict on the generated chains.

### Adapter protocol

`spec/adapter-protocol.md` is the normative specification of the wire protocol between the driver and a worker process
(framing, messages, id tables, limits, versioning); `certfuzz_adapter::codec` implements it, and workers in other
languages are to be written from the text. Its tests pin every id and golden byte vector, so a change to the format
shows up as a failing test and needs a new protocol version. Version 2 adds the path operation (`Request::Path`: a
pool of certificates, the leaf, intermediates and anchors as indices, and a validation context of a time and optional
purpose, peer name, depth and policy inputs); the driver speaks 1 and 2, never sends a path to a worker of version 1
(`NotRun`) and refuses a version 1 handshake that declares one. `PathRequirements::new` computes what a path request
needs: the features its context asks for, and the algorithms of the edges, which the caller passes.

`certfuzz::driver::Subprocess` (feature `driver-subprocess`) is the driver side. It starts a worker over pipes in its
own process group (killing a worker kills what it started, also when the worker has died and a helper holds its output;
a helper that calls `setsid()` or double-forks leaves the group and escapes the kill) and applies a deadline to each
verdict (`request_timeout`; `Outcome::Timeout`, which carries the configured deadline; the worker is killed and
replaced) and a separate one to its start (`start_timeout`, the wait for its preamble and handshake, so that a slow
runtime such as a JVM does not force a long per-request deadline). It reports a crash with the exit status and the end
of stderr (`Outcome::Crash`, replayed alone on a new worker and kept in `unreproduced()` if the replay does not crash)
and bounds the worker's memory as `memory: MemoryLimit` says: `AddressSpace(bytes)` limits its address space on Linux
with `prlimit`, `Worker` leaves the limit to the worker (a JVM with `-Xmx`, which cannot start under `RLIMIT_AS`),
`None` sets none. Under `AddressSpace` or `Worker` an abort whose own stderr mentions an allocation failure is
`Outcome::Resource`, and so is a SIGKILL the driver did not send under any of them (a request's own stderr is what
follows the stderr marker a worker writes before each frame, spec section 9). It also limits core dumps (off unless
`core_dumps`: `RLIMIT_CORE` 0 and the last argument `--no-core-dumps`, on which the worker makes itself not dumpable,
since a `core_pattern` that pipes to systemd-coredump ignores `RLIMIT_CORE`). It treats a broken frame, a frame nobody
asked for, a wrong verdict index, a changed handshake or, on a version 1 session, a verdict that uses what version 2
added as a `Violation`. A worker that cannot be restarted, more than `max_restarts` restarts in one run, a request that
does not fit `max_frame`, a path request on a version 1 session and a path request the contract does not allow (an index
outside its pool, two equal certificates in it, an invalid peer name; the in-process driver refuses the same) give
`Outcome::NotRun`, a problem of the driver or its caller that reports count and never group. The feature also builds
`cf-test-worker` (`crates/certfuzz/tests/bin/worker.rs`), the misbehaving worker of `tests/subprocess.rs`.

### Spec traceability

Code cites the requirements it implements or tests with Duvet annotations (`//= <spec>#<section>`, optional
`//= type=...`, then the quoted text on `//#` lines). `cargo xtask duvet` verifies the pinned specification texts in
`.duvet/specifications/` (`SHA256SUMS`) and runs `duvet report --ci=true` against the committed `.duvet/snapshot.txt`;
any difference fails. After an intended change run `cargo xtask duvet --update` and commit the new snapshot. The task
always passes `--ci` explicitly, so the `CI` environment variable (which also makes Duvet compare the snapshot) changes
nothing. The gate is part of `cargo xtask ci`. Duvet keeps what it extracted into `.duvet/requirements/` and reuses it
for specifications that are no longer configured, so the task deletes that directory before every run.

ITU-T X.680 and X.690 (02/2021) cannot be redistributed. `cargo xtask fetch-specs` downloads the PDFs from itu.int
(pinned by sha256), converts them with `pdftotext` or, failing that, Python `pypdf`, and writes Duvet markdown to
`.duvet/specifications/itu/`, which git ignores. It fails when neither converter is available. Each converted file
records below its title the extractor, its version and the sha256 of the text; `fetch-specs` warns when that hash
differs from the one pinned in `xtask/src/fetch.rs` for the extractor, or when the extractor is not pinned, since the
quotes in the source are matched against this text (pypdf 6.19.0 is pinned; add pdftotext's hash after checking it).
Clauses become headings named by their number: X.690 clause 8.3.2 is `.duvet/specifications/itu/x690.md#8-3-2`.

Annotations on these texts use `//~` and `//%` where the others use `//=` and `//#`; `.duvet/itu.toml` reads only
those, so the committed snapshot never mentions the ITU texts. `cargo xtask duvet` checks them (quotes must occur in
the clause) when the texts are present and otherwise warns, and `ci` prints `SKIP (ITU-T texts not fetched)`.
`cargo xtask duvet` also enforces, without Duvet or the texts, that an annotation uses one style throughout, that every
citation is followed directly by a quote, that `//=` never cites an ITU text (its quote would reach the snapshot) and
that `//~` cites only ITU texts, and it fails if the committed snapshot mentions one. The ITU pass has no snapshot and
needs the texts, so the citations themselves (target and type, never ITU text) are listed in
`.duvet/itu-citations.txt`: adding, deleting or changing an ITU annotation fails `cargo xtask duvet` until
`cargo xtask duvet --update` rewrites the list, whether or not the texts are present.

`Label.clause` holds Duvet targets (`&[".duvet/specifications/itu/x690.md#8-3-2"]`), and `cargo xtask duvet` checks, by
reading the `Label { … }` literals under `crates/` with proc-macro2, that every target of every label is cited by an
annotation of `type=test` in the source, so the rule a label names is quoted and verified where it is produced. A
label with no clause must be `Unrepresentable`; a clause that is not a list of string literals is an error.

## Related work

certfuzz builds on a large body of earlier work and is much younger and smaller than most of it. This section says what
each project does, what certfuzz took from it, and where the designs differ. It describes design choices, not results:
there are no measurements comparing certfuzz with any of these tools. Sources were checked in November 2026; for mucert,
RFCcert, SymCerts, DRLGENCERT and Barenghi et al. only the published abstracts were read.
[docs/prior-work.md](docs/prior-work.md) has a longer survey.

### What certfuzz borrows

- **Hypothesis** ([repo](https://github.com/HypothesisWorks/hypothesis); MacIver and Donaldson, ["Test-Case Reduction
  via Test-Case Generation: Insights from the Hypothesis Reducer"](https://doi.org/10.4230/LIPIcs.ECOOP.2020.13), ECOOP
  2020). Hypothesis reduces a test case by shrinking the sequence of random choices made during generation instead of
  the generated value, so every reduced case is one the generator could have produced. certfuzz's engine follows this
  design (choice kinds with a simplicity order, punning of misaligned replays, a span table and many of the shrink
  passes); no code was taken. [Hegel](https://github.com/hegeldev/hegel), a Rust port of the Hypothesis engine, was a
  second design reference.
- **BetterTLS** ([repo](https://github.com/Netflix/bettertls), Netflix). Its path-building suite models a PKI as a trust
  graph of entities whose edges are certificates, with named shapes (`LINEAR_TRUST_GRAPH`, `TWO_ROOTS`, `FIGURE_SEVEN`),
  and derives the expected result from whether a valid path to a root is reachable. certfuzz's chain model is an entity
  graph of the same kind and computes the same reachability as its expected result. It builds BetterTLS's explicit
  path-building cases on these three graphs as fixed chain cases, from BetterTLS's description rather than its code
  (the bridge CA graph is not built), and a test checks that its reachability agrees with BetterTLS's expected result
  on every one.
- **x509-limbo** ([repo](https://github.com/C2SP/x509-limbo), C2SP, created by Trail of Bits). A suite of about 9,800
  path-validation testcases (most of them generated from BetterTLS, the rest written by hand) in a JSON schema that
  carries a full validation context: trusted and untrusted certificates, validation time, expected peer names, key
  usages, extended key usages, maximum depth and more, with harnesses for several libraries. certfuzz's validation
  context follows this shape, its OpenSSL shim sets `X509_STRICT` as limbo's OpenSSL harness does, and limbo's schema
  is the planned export format for minimized cases.
- **Verdict** (Lin, McLoughlin, Singh, Brennan-Jones, Hitchcox, Gancher, Parno, ["Towards Practical, End-to-End Formally
  Verified X.509 Certificate Validators with
  Verdict"](https://www.usenix.org/conference/usenixsecurity25/presentation/lin-zhengyao), USENIX Security 2025;
  [repo](https://github.com/secure-foundations/verdict)). Verdict's specification says a validation query is valid if
  and only if a valid path exists from the leaf to a root; certfuzz uses the same existential definition for its
  expected chain result.
- **Frankencert, mucert and NEZHA** (below) applied differential testing to certificate validation, with several
  implementations serving as each other's oracle. certfuzz's differential runner applies the same idea.
- **Duvet** ([repo](https://github.com/awslabs/duvet)) provides the requirement citations that tie code, tests and
  labels to the specification texts.

### Differential and generative testing of certificate validation

- **Frankencert** (Brubaker, Jana, Ray, Khurshid, Shmatikov, ["Using Frankencerts for Automated Adversarial Testing of
  Certificate Validation in SSL/TLS Implementations"](https://doi.org/10.1109/SP.2014.15), IEEE S&P 2014;
  [repo](https://github.com/sumanj/frankencert)). It broke 243,246 real certificates into parts, generated over 8
  million certificates from random combinations of those parts and of parts synthesized from the X.509 ASN.1 grammar,
  and found 208 discrepancies between TLS libraries, many of them serious vulnerabilities. certfuzz generates
  certificates from a model instead of recombining real ones, which gives it control over each field and its encoding
  but none of the variety of a corpus of real certificates.
- **mucert** (Chen and Su, ["Guided differential testing of certificate validation in SSL/TLS
  implementations"](https://doi.org/10.1145/2786805.2786835), ESEC/FSE 2015) diversifies real seed certificates with
  Markov chain Monte Carlo sampling, and reports more distinct discrepancies than Frankencert from far fewer
  certificates.
- **RFCcert** (Chen, Tian, Duan, Zhao, ["RFC-directed differential testing of certificate validation in SSL/TLS
  implementations"](https://doi.org/10.1145/3180155.3180226), ICSE 2018) extracts rules from the RFCs and builds
  certificates that exercise them, then tests differentially. It is the closest precedent for certfuzz's catalog of
  violations tied to RFC clauses; certfuzz's catalog is written by hand.
- **SymCerts** (Chau, Chowdhury, Hoque, Ge, Kate, Nita-Rotaru, Li, ["SymCerts: Practical Symbolic Execution for Exposing
  Noncompliance in X.509 Certificate Validation Implementations"](https://doi.org/10.1109/SP.2017.40), IEEE S&P 2017)
  symbolically executes nine small-footprint implementations on chains with symbolic fields and cross-checks their path
  constraints, reporting 48 noncompliances. Symbolic execution reasons about every input that follows a code path, which
  random generation does not; certfuzz instead drives targets as black boxes.
- **NEZHA** (Petsios, Tang, Stolfo, Keromytis, Jana, ["NEZHA: Efficient Domain-Independent Differential
  Testing"](https://doi.org/10.1109/SP.2017.27), IEEE S&P 2017; [repo](https://github.com/nezha-dt/nezha)) is a
  format-agnostic differential fuzzer built on libFuzzer that keeps inputs producing new combinations of behaviour
  across targets (δ-diversity). It reports 778 discrepancies across ELF and XZ parsers, PDF viewers and TLS libraries.
  NEZHA mutates bytes and selects inputs by δ-diversity; certfuzz generates structured, signed inputs and shrinks them,
  without any feedback for now.
- **DRLGENCERT** ([arXiv:1808.05444](https://arxiv.org/abs/1808.05444), 2018) uses deep reinforcement learning to modify
  seed certificates for differential testing.
- **ParsEval** (Tatschner et al., [arXiv:2405.18993](https://arxiv.org/abs/2405.18993), 2024) compares the parsed fields
  of six X.509 parsers over about 187 million real certificates. certfuzz compares normalised field views too, on
  generated certificates.
- **Barenghi, Mainardi, Pelosi**, "Systematic Parsing of X.509: Eradicating Security Issues with a Parse Tree"
  ([arXiv:1812.04959](https://arxiv.org/abs/1812.04959), Journal of Computer Security 2018), builds a grammar-based
  parser and reports that a substantial share of certificates seen in an Internet scan is syntactically invalid and that
  TLS libraries accept many of them.
- **X.509DoS** (Shi et al., [USENIX Security
  2025](https://www.usenix.org/conference/usenixsecurity25/presentation/shi-bing)) crafts certificates that cause denial
  of service in X.509 libraries. certfuzz's resource oracle is planned and does not exist yet.

### Formally verified and specification-based validators

- **Verdict** (above) is a formally verified validator in Rust and Verus whose guarantees cover parsing, path building
  and path validation, with Chrome, Firefox and OpenSSL policies written in first-order logic. Its authors tested it
  differentially against those implementations on over ten million certificates from Certificate Transparency logs and
  on x509-limbo.
- **ARMOR** (Debnath, Jenkins, Sun, Chau, Chowdhury, ["ARMOR: A Formally Verified Implementation of X.509 Certificate
  Chain Validation"](https://doi.org/10.1109/SP54263.2024.00220), IEEE S&P 2024;
  [repo](https://github.com/joyantaDebnath/ARMOR)) is written and verified in Agda, covering PEM and DER parsing, chain
  building and many semantic checks, and was compared with 11 implementations and a linter.
- **CERES** (Debnath, Chau, Chowdhury, ["On Re-engineering the X.509 PKI with Executable Specification for Better
  Implementation Guarantees"](https://doi.org/10.1145/3460120.3484793), ACM CCS 2021;
  [repo](https://github.com/joyantaDebnath/CERES)) specifies syntax with an attribute grammar and semantics in
  quantifier-free first-order logic checked by an SMT solver, and was compared with mbedTLS, OpenSSL and GnuTLS on two
  million real and two million Frankencert-generated chains.
- **Hammurabi** (Larisch et al., ["Hammurabi: A Framework for Pluggable, Logic-Based X.509 Certificate Validation
  Policies"](https://doi.org/10.1145/3548606.3560594), ACM CCS 2022; [repo](https://github.com/semaj/hammurabi)) writes
  the Chrome and Firefox policies in Prolog and uses imputation to generate certificates the two policies disagree on.

These projects offer guarantees that certfuzz does not attempt: certfuzz has no verified component, and its expected
results are labels, not a specification. Verified validators are candidates for targets in a later version.

### Test suites and linters

- **x509-limbo** and **BetterTLS** (above), the [NIST PKITS](https://csrc.nist.gov/projects/pki-testing) path validation
  suite and the test data of implementations such as BoringSSL's `pki/testdata` are curated suites with expected
  results, years of use and coverage of features certfuzz does not generate yet (CRLs and revocation, policy processing,
  many name-constraint forms). certfuzz generates cases and shrinks failures instead of shipping fixed cases, and plans
  to import these suites and export to limbo.
- **zlint** ([repo](https://github.com/zmap/zlint)), **pkilint** ([repo](https://github.com/digicert/pkilint)) and
  **certlint** ([repo](https://github.com/certlint/certlint)) lint one certificate against RFC 5280, the Baseline
  Requirements and other profiles, with large, maintained rule sets. certfuzz's catalog serves the opposite purpose: it
  breaks one rule on purpose so that implementations can be tested against it.

### Coverage-guided fuzzing

OpenSSL ([`fuzz/x509.c`](https://github.com/openssl/openssl/blob/master/fuzz/x509.c)) and BoringSSL
([`fuzz/`](https://github.com/google/boringssl/tree/main/fuzz)) have in-tree libFuzzer harnesses for certificate parsing
and related structures, which [OSS-Fuzz](https://github.com/google/oss-fuzz) runs continuously; BoringSSL's build also
uses the [asn1-pdu](https://github.com/google/fuzzing/tree/master/proto/asn1-pdu) protobuf description of DER and X.509
with libprotobuf-mutator for structure-aware mutation. These harnesses look mainly for crashes and memory errors in one
library at a time. certfuzz compares verdicts across libraries and has no coverage feedback yet; its engine has a
byte-stream backend so that a fuzzer can drive it later.

### Property-based testing libraries

[Hypothesis](https://github.com/HypothesisWorks/hypothesis) (Python) and
[proptest](https://github.com/proptest-rs/proptest) (Rust, inspired by Hypothesis, shrinking through value trees) are
general-purpose and mature. certfuzz contains its own Hypothesis-style engine because it needs a versioned replay
format, a total byte-stream backend and shrinking that keeps dependent structure (signatures over the shrunk bytes,
links between certificates of a chain); it is specific to certfuzz and far less tested than either.

### Where certfuzz stands

certfuzz's design combines choices that each have precedents above: certificates generated from a model and signed over
the exact bytes, including deliberate BER and invalid encodings, with every deviation labelled and tied to the clause it
breaks; deterministic replay from a seed and a choice sequence; shrinking of failures; declared target capabilities; one
contract for Rust targets in process and C (later Go and Java) targets in a worker process; and chains generated
together with their validation contexts. Its limits are as plain: it is young and largely AI-generated, tests eight
targets (six of them on path validation, three of those AWS-LC versions), has no coverage guidance, generates no CRLs or
revocation data, and has no corpus of real certificates.
Its runs so far have shown differences in leniency between implementations, several of them known before (for example a
parser accepting bytes after the signature, duplicate extensions or BER-encoded serial numbers, a BOOLEAN TRUE encoded
as `01`, and libraries differing on which signature algorithms and key sizes they verify); none has been confirmed
upstream as a bug, and 180,000 mutated certificates per C library produced no crash.

## Licence

certfuzz is licensed under the Apache License 2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE).

`.duvet/specifications/` holds third-party specification texts, unmodified and under their own terms, which NOTICE
lists: the CA/Browser Forum Baseline Requirements (CC BY 4.0) and several RFCs (under the IETF Trust Legal Provisions
or, for older RFCs, their own copyright statements). The ITU-T X.680 and X.690 texts are not redistributed;
`cargo xtask fetch-specs` downloads them locally. The C libraries and the BouncyCastle jars under test are downloaded
at build time and are not part of the repository.

## Contributing

Read [AGENTS.md](AGENTS.md) before changing anything. It holds the formatting, style, layering, determinism, testing
and commit rules of the project, which apply to human and AI contributors alike, and says which of them
`cargo xtask ci` enforces.

## Security

See [SECURITY.md](SECURITY.md), in particular for how to handle findings that may be vulnerabilities in the software
certfuzz tests.
