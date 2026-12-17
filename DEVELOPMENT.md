# Development

The project rules are in [AGENTS.md](AGENTS.md).

## Layout

```
crates/certfuzz          the library: asn1, engine, pki, driver, io, diff, and the `certfuzz` binary (cli: emit, explain)
crates/certfuzz-adapter  the adapter contract and the wire protocol codec
xtask                    cargo xtask: CI, layering checks, Duvet gate, fetching and building the targets
spec/adapter-protocol.md normative wire protocol specification
adapters/rust            separate workspace: the Rust adapters and the certfuzz-run runner
adapters/c               C ABI header, generic C worker, AWS-LC/OpenSSL/BoringSSL shims
adapters/java            JVM worker and the BouncyCastle adapters
.duvet                   Duvet configuration, pinned specification texts and snapshot
```

## Tools

Required: git, rustup, the 1.98 toolchain for the MSRV step (`rustup toolchain install 1.98 --profile minimal`) and
cargo-deny (`cargo install --locked cargo-deny`).

Optional; without one, the steps that need it print `SKIP` and the tests that need it pass without running:

| Tool | Needed for |
|---|---|
| [Duvet](https://github.com/awslabs/duvet) 0.4.3 (`cargo install --locked duvet --version 0.4.3`) | the `duvet` step |
| cargo-nextest | faster tests |
| a C compiler | the `adapters` step (aws-lc-sys and ring) |
| cmake, ninja, a C compiler with ASan/UBSan runtimes; perl and make (OpenSSL); Go (AWS-LC FIPS) | the C workers |
| JDK 21 or later | the JVM workers |
| curl, tar and network access | fetching the C libraries, the jars and the ITU-T texts |

## Checks

```
cargo xtask ci            # every commit: fmt, clippy, check-layers, unit tests without the slow ones
cargo xtask ci --full     # branch tips and GitHub Actions: every check, every test
cargo xtask adapters      # fmt, clippy, tests and deny for adapters/rust
cargo xtask check-layers  # module and crate dependency rules
cargo xtask release-check # SPDX headers; forbidden patterns from a local .release-check-patterns file
cargo xtask duvet         # Duvet annotations against the pinned texts and the snapshot (--update rewrites it);
                          # every label has a clause test and a row of the violation table; every MUST of
                          # RFC 5280 4.1, 4.2 and 6.1 is tested, cited, implied, an exception or a todo
cargo xtask fetch-specs   # download the ITU-T X.680 and X.690 texts, which cannot be redistributed
cargo xtask               # list every subcommand
```

Warm, `ci` takes under a minute and `ci --full` a few minutes. A unit test that takes a second or more is marked
``#[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]``. To run only those:
`cargo test --workspace --all-features -- --ignored`.

`docs/cli.md` is the usage text of both binaries; the `adapters` step fails when it differs. After a change to a usage
text, regenerate it with
`CERTFUZZ_UPDATE_CLI_DOCS=1 cargo test --manifest-path adapters/rust/Cargo.toml -p certfuzz-run --test cli_docs`.

After an intended change to generation, re-bless the parity golden file and commit it:
`cargo test -p certfuzz --all-features --test parity -- --ignored bless`.

## The MUST coverage gate

`cargo xtask duvet` fails when a MUST of RFC 5280 4.1, 4.2 or 6.1 has no test, citation, implication, exception or todo,
and prints, per section, how many MUSTs are tested, implied, exceptions, todos and uncovered. SHOULDs and BR 7.1 are
printed after them and never fail it. An exception or todo must quote the whole requirement and must not overlap one
that a test covers. When your change adds a requirement to this set (a new `Violation`, a new step
of 6.1), or the gate names an uncovered MUST:

1. If a test exercises it, quote it there with `//= <spec>#<section>`, `//= type=test` and the `//#` lines.
2. Otherwise add an entry to `.duvet/exceptions/` if certfuzz will not generate it, or to `.duvet/todos/` if it could,
   in the file of its section, with the whole requirement as the `quote` and a `reason` specific to it. A todo's reason
   says what would generate the violation; delete the todo in the change that does.
3. Run `cargo xtask duvet --update` and commit the snapshot with the change.

[docs/traceability.md](docs/traceability.md) describes the configuration (`.duvet/coverage.toml`, `.duvet/steps/`) and
the entry format.

## C and Java targets

```
cargo xtask fetch-c-libs        # adapters/c/fetch.toml -> target/c/src
cargo xtask build-c-adapters    # build the libraries and a plain and an ASan/UBSan worker per library
cargo xtask fetch-java-libs     # adapters/java/fetch.toml -> target/java/libs (--from DIR to copy local jars)
cargo xtask build-java-adapters # build the JVM worker and the adapters into target/java
cargo xtask fetch-limbo         # corpora/fetch.toml -> target/limbo/limbo.json, the x509-limbo suite (the `limbo` profile)
```

`ci` never downloads anything. Tests that need a worker that is not built, or the limbo file, pass without running it.
See [adapters/c/README.md](adapters/c/README.md) and [adapters/java/README.md](adapters/java/README.md).

## Running the differential

```
R="cargo run --release --manifest-path adapters/rust/Cargo.toml -p certfuzz-run --"

$R run --profile rfc5280 --kind rsa-2048 --violations random --seed 1 --cases 1000   # parse and verify, Rust targets
$R run --targets all --profile br-leaf --kind ecdsa-p256 --cases 1000          # plus every built C and JVM worker
$R run --targets all --profile chain --kind ecdsa-p256 --seed 1 --cases 500    # path differential
$R targets
$R replay OUT/007.replay                                                         # one exported example
$R run --cases 100 --format json                                                # the report as one JSON document
$R help run                                                                     # the usage of a command
```

- `--profile`: `rfc5280`, `br-leaf`, `br-intermediate`, `br-root` (parse and verify); `chain`, `br-chain`,
  `bettertls`, `limbo` (after `cargo xtask fetch-limbo`; `limbo;id=PREFIX` selects testcases by id), or a chain
  configuration such as `chain;depth-max=8;defects-max=3;extras-max=4;kinds=ed25519,ecdsa-p256` (path).
  `corpus` with `--corpus DIR` runs the parse operation over every file of a directory, as inputs with no expectation
  (for example `target/c/src/aws-lc-5.15.0/fuzz/cert_corpus`); splits are reported, never gated.
- `rfc5280;policy-critical=off` as the profile: no critical certificatePolicies, policyMappings, policyConstraints or
  inhibitAnyPolicy in conforming certificates, so a target without policy processing (webpki) judges every other
  violation; see [how it works](docs/how-it-works.md#targets-that-do-not-process-policies).
- `--violations never|random|entry=N`: only conforming cases, a mix, or one forced catalog entry.
- `--targets`: `rust` (default), `c`, `java`, `all`, or target names.
- `--seed N --cases N`: case `i` uses seed `N + i`, so keep the seeds of separate runs at least `--cases` apart.
- `--der-out DIR` writes the DER and a replay file for each group's example.
- Triage of a run: `--matrix FILE`, `--causes-out FILE`, `--suppress FILE` (repeatable), `--shrink` with
  `--shrink-calls` and `--shrink-secs`. `--matrix` needs the `serde` feature of `certfuzz`, which the runner enables.
  What each does, the exit status and the files written are in the runner's README
  ([adapters/rust/README.md](adapters/rust/README.md)); what a cause is and when one is new or gone is in [how it
  works](docs/how-it-works.md#causes).

[adapters/rust/README.md](adapters/rust/README.md) lists every option and describes the path classifier. The wire
protocol is [spec/adapter-protocol.md](spec/adapter-protocol.md), and [docs/traceability.md](docs/traceability.md)
explains the Duvet annotations.
