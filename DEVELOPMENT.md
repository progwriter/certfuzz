# Development

How to build certfuzz, run its checks and run the differential. The project rules (formatting, style, layering,
determinism, tests, commits) are in [AGENTS.md](AGENTS.md) and apply to every contributor.

## Layout

```
crates/certfuzz          the library: asn1, engine, pki, driver, diff; io (planned) and cli (placeholder)
crates/certfuzz-adapter  the adapter contract and the wire protocol codec
xtask                    cargo xtask: CI, layering checks, Duvet gate, fetching and building the targets
spec/adapter-protocol.md normative wire protocol specification
adapters/rust            separate workspace: the Rust adapters and the certfuzz-rust runner
adapters/c               C ABI header, generic C worker, AWS-LC/OpenSSL/BoringSSL shims
adapters/java            JVM worker and the BouncyCastle adapters
.duvet                   Duvet configuration, pinned specification texts and snapshot
```

The modules of `crates/certfuzz` form a DAG that `cargo xtask check-layers` enforces: `asn1` and `engine` use no other
module, `pki` uses both, `driver` uses only the contract, `diff` uses the contract, `engine`, `pki`, `asn1` and `io`,
and `cli` may use everything. Code under test lives only under `adapters/` and never in the core workspace's
dependency graph (`deny.toml` `[bans]`).

## Tools

Required:

- git and rustup. The toolchain pinned in `rust-toolchain.toml` installs itself on first use.
- Rust 1.98, the minimum supported version, for the MSRV step: `rustup toolchain install 1.98 --profile minimal`.
  `cargo xtask ci --full` never installs a toolchain.
- cargo-deny: `cargo install --locked cargo-deny`.

Optional. Each missing tool makes the step that needs it print `SKIP (<reason>)` instead of failing, and the tests that
need it pass without running:

| Tool | Needed for |
|---|---|
| [Duvet](https://github.com/awslabs/duvet) 0.4.3 (`cargo install --locked duvet --version 0.4.3`) | the `duvet` step |
| cargo-nextest | faster tests; `cargo test` otherwise |
| a C compiler | the `adapters` step (aws-lc-sys and ring) |
| cmake, ninja, a C compiler with ASan/UBSan runtimes; perl and make (OpenSSL); Go (AWS-LC FIPS) | the C workers |
| JDK 21 or later (`java`, `javac`; no build tool) | the JVM workers |
| curl and tar, and network access | fetching the C libraries, the jars and the ITU-T texts |

## Checks

```
cargo xtask ci            # the green build every commit passes: fmt, clippy, check-layers, unit tests
cargo xtask ci --full     # every check; what a branch tip and GitHub Actions pass
cargo xtask adapters      # fmt, clippy, tests and deny for adapters/rust
cargo xtask check-layers  # module and crate dependency rules
cargo xtask release-check # SPDX headers; forbidden patterns from a local .release-check-patterns file
cargo xtask duvet         # Duvet annotations against the pinned texts and the snapshot (--update rewrites it)
cargo xtask               # list every subcommand
```

`cargo xtask ci` runs fmt, clippy with all features, check-layers and the unit tests (`--lib --bins --examples`) with
all features, without the tests marked ``#[ignore = "slow ..."]``. Warm, it takes well under a minute.

`cargo xtask ci --full` runs, in order: fmt, clippy (with all, the default and no features), building the C and Java
workers, every test with all features (the slow ones included), the generation parity test, docs, cargo-deny, the
adapters workspace, check-layers, Duvet, the MSRV build and release-check. A warm run takes a few minutes.

Both print one `PASS`, `FAIL` or `SKIP` line per step. A unit test that takes a second or more in a debug build gets
``#[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]``; run them alone with
`cargo test --workspace --all-features -- --ignored`.

The adapters workspace always builds the AWS-LC source bundled with aws-lc-sys, never a system copy
(`adapters/rust/.cargo/config.toml` sets `AWS_LC_SYS_USE_SYSTEM=0`); `cargo xtask adapters` fails if another
`AWS_LC_SYS_*` variable is set. No profile of either workspace may set `panic = "abort"`, since the in-process driver
contains panics by unwinding.

After an intended change to generation, re-bless the parity golden file and commit it:
`cargo test -p certfuzz --all-features --test parity -- --ignored bless`.

## C and Java targets

The libraries under test are downloaded from upstream at pinned versions and sha256 hashes and built locally; nothing
of them is vendored. `ci --full` never downloads anything, so an offline run passes with those steps skipped.

```
cargo xtask fetch-c-libs        # adapters/c/fetch.toml -> target/c/src
cargo xtask build-c-adapters    # build the libraries and a plain and an ASan/UBSan worker per library
cargo xtask fetch-java-libs     # adapters/java/fetch.toml -> target/java/libs (--from DIR to copy local jars)
cargo xtask build-java-adapters # build the JVM worker and the adapters into target/java
```

A cold C build takes about three minutes; a library is rebuilt only when its tarball or build recipe changes. The
fetches retry transient failures, including Maven Central's HTTP 429. Details of the shims, the JVM flags and how each
target is driven are in [adapters/c/README.md](adapters/c/README.md) and
[adapters/java/README.md](adapters/java/README.md).

## Running the differential

`certfuzz-rust` (`adapters/rust/runner`) is the command-line runner:

```
R="cargo run --release --manifest-path adapters/rust/Cargo.toml -p certfuzz-rust --"

$R --profile rfc5280 --kind rsa-2048 --violations random --seed 1 --cases 1000   # parse and verify, Rust targets
$R --targets all --profile br-leaf --kind ecdsa-p256 --cases 1000              # plus every built C and JVM worker
$R --targets all --profile chain --kind ecdsa-p256 --seed 1 --cases 500        # path differential
$R --list-targets
$R --replay OUT/007.replay                                                     # one exported example
```

The main options:

- `--profile`: `rfc5280`, `br-leaf`, `br-intermediate`, `br-root` (parse and verify); `chain`, `br-chain`,
  `bettertls`, or a chain configuration such as `chain;depth-max=8;defects-max=3;extras-max=4;kinds=ed25519,ecdsa-p256`
  (path).
- `--kind`: `ed25519`, `ecdsa-p256`, `ecdsa-p384`, `ecdsa-p521`, `rsa-2048`, `ml-dsa-44`, `dsa-2048-256` and others;
  `x25519` and `x448` (`rfc5280` only) are subject keys signed by Ed25519.
- `--violations never|random|entry=N`: conforming cases only, a mix of conforming cases, catalog violations and
  encoding deviations, or one forced entry.
- `--targets`: `rust` (default), `c`, `java`, `all`, or target names.
- `--seed N --cases N`: case `i` uses seed `N + i`, so give separate runs seed bases at least `--cases` apart.
- `--stats`, `--der-out DIR` (write the DER, a replay file and a description of each example), `--replay FILE`.

The report lists accept/reject splits, field mismatches, crashes, timeouts, resource kills and contract violations,
grouped by finding kind and labels, with one replayable example per group. Path divergences are classified against a
hand-written model of each target's path builder; unexplained ones come first. Every option and the classifier are
described in [adapters/rust/README.md](adapters/rust/README.md).

## Tests worth knowing

| Test | What it checks |
|---|---|
| `crates/certfuzz/tests/parity.rs` | generation against a committed golden file |
| `crates/certfuzz/tests/subprocess.rs`, `c_worker.rs`, `java_worker.rs` | the driver against misbehaving workers, and the C and JVM workers against the Rust codec |
| `adapters/rust/runner/tests/c_targets.rs`, `java_targets.rs` | each C and JVM target's declaration, field view and behaviour |
| `adapters/rust/runner/tests/c_path.rs`, `java_path.rs`, `path_differential.rs` | path validation, and no unexplained path divergence |

Tests that need a worker that is not built pass without running it. Some loops can be lengthened with environment
variables (`CERTFUZZ_C_MUTATIONS`, `CERTFUZZ_JAVA_MUTATIONS`, `CERTFUZZ_JAVA_PATH_MUTATIONS`, `CERTFUZZ_PATH_CASES`).

## Protocol and traceability

- [spec/adapter-protocol.md](spec/adapter-protocol.md) is the normative wire protocol; `certfuzz_adapter::codec`
  implements it and its tests pin every id and golden byte vector, so a format change fails a test and needs a new
  protocol version. Workers in other languages are written from the text. [docs/driver.md](docs/driver.md) describes
  the subprocess driver's process, deadline and memory handling.
- Code cites the requirements it implements with [Duvet](https://github.com/awslabs/duvet) annotations, and every label
  names the clauses it breaks; `cargo xtask duvet` checks both. The ITU-T X.680 and X.690 texts cannot be
  redistributed: `cargo xtask fetch-specs` downloads and converts them locally. See
  [docs/traceability.md](docs/traceability.md).
