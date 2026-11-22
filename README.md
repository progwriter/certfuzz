# certfuzz

Structure-aware property-based and differential testing of X.509 / PKI
implementations, written in Rust and built on a generic ASN.1 generation core.

Status: pre-alpha, design phase. There is no usable code yet.

## Why

Existing X.509 test tooling is either byte-level fuzzing, which destroys
signatures and semantics, or hand-written static suites. certfuzz aims to fill
the gaps between them:

- Labeled encoding violations (BER, indefinite or non-minimal lengths,
  non-minimal INTEGER, unsorted SET OF, ...) injected at chosen AST nodes,
  with signatures computed over the deviant encoding.
- Certificate chains generated as graphs together with their validation
  contexts (time, key purposes, peer names, name constraints, policies),
  shrunk together.
- N-way differential testing across implementations in any language, shrinking
  to the same root cause, with finding keys that do not change when a target
  is added.
- Metamorphic relations that find bugs with a single target, and
  resource-exhaustion checks.
- Targets declare their capabilities, so "unsupported" is never confused with
  "rejected".
- RFC traceability: violations and relations cite the RFC text they test.
- Export of minimized cases as x509-limbo test cases and fuzzer seed corpora.

See [docs/prior-work.md](docs/prior-work.md) for the survey this is based on.

## Not related to CERT/CC certfuzz

This project is unrelated to the CERT Basic Fuzzing Framework, also named
`certfuzz` (https://github.com/CERTCC/certfuzz).

## Development

Required tools:

- git; `release-check` reads `git ls-files`.
- rustup; the pinned toolchain (`rust-toolchain.toml`) installs itself on first use.
- Rust 1.98, the minimum supported version, for the MSRV check:
  `rustup toolchain install 1.98 --profile minimal`
- cargo-deny: `cargo install --locked cargo-deny`
- Optional: [Duvet](https://github.com/awslabs/duvet) 0.4.3 (`cargo install --locked duvet --version 0.4.3`). The gate
  is written against that version and warns when `cargo install --list` shows another. Without Duvet,
  `cargo xtask duvet` and `cargo xtask ci` skip the gate with a warning, and `ci` prints
  `SKIP (duvet 0.4.3 is not installed)` for the step.
- Optional: cargo-nextest (`cargo install --locked cargo-nextest`); used for tests when present, otherwise `cargo test`.

- Optional, for the adapters workspace once it depends on aws-lc-sys or ring: a C compiler (`cc`). Without it
  `cargo xtask adapters` skips with a reason, and `ci` prints
  `SKIP (ring needs a C compiler ... which is not installed)`.

- Optional, for the C workers of `adapters/c`: cmake, ninja and a C compiler (`cc`) with the sanitizer runtimes of its
  `-fsanitize=address,undefined`. Without cmake, ninja or `cc`, `cargo xtask build-c-adapters` skips with a reason and
  `ci` prints `SKIP (... not installed)` for the `c-adapters` step; the tests that run the workers then pass without
  running them. Building the libraries also needs perl and make (OpenSSL), and fetching them needs network access, curl
  and tar; without perl or make that library is skipped with a notice. A compiler that cannot link the sanitizers
  makes it skip the `asan` variant with a notice, and the tests that need it pass without running.

Run every check with `cargo xtask ci`. Run `cargo xtask` to list the other subcommands. `cargo xtask adapters` runs fmt,
clippy, tests and `cargo deny` (with `adapters/rust/deny.toml`) on the separate `adapters/rust` workspace, which the
root workspace excludes, and fails if any profile of either workspace sets `panic = "abort"`. `ci` runs it as the
`adapters` step. The adapters workspace links the bundled AWS-LC source, never a system one:
`adapters/rust/.cargo/config.toml` sets `AWS_LC_SYS_USE_SYSTEM=0`. `cargo xtask adapters` passes that file to the clippy
and test steps and fails if another `AWS_LC_SYS_*` variable is set in the environment; a manual `cargo` run picks the
file up from `adapters/rust` or below, not from the repository root. `certfuzz-rust` (`adapters/rust/runner`) runs the
parse and verify differential over the Rust adapters and, with `--targets`, the C workers, and prints the per-target counts and the divergences, crashes and
violations it found, grouped, with one replayable example each:
`cargo run --manifest-path adapters/rust/Cargo.toml -p certfuzz-rust -- --profile rfc5280 --kind rsa-2048 --violations
random --seed 1 --cases 1000`
(also `--show-choices`, `--list-targets`, `--violations never|random|entry=N`, `--der-out DIR`, which writes the DER, a
replay file and, for a verify finding, the issuer SPKI (`NNN.issuer.der`) of each example, and `--replay FILE`, which
runs one; an unknown flag prints the usage). `--targets rust|c|all|aws-lc|openssl|boringssl,...` (default `rust`) picks the targets; `c` and `all` skip a C worker that is not built, with a note on stderr, and naming a library is an error when its worker is missing. The workers are read from `target/c/<lib>/plain/certfuzz-worker` or `<DIR>/<lib>/plain/certfuzz-worker` with `--c-workers DIR`; `--request-timeout SECS` (5) and `--memory-mib MIB` (1024, 0 for none) limit each C worker, and `--stats` prints the batches, requests and time per request of every target on stderr. After the groups it lists the panics that a replay did not reproduce (a
batch that panicked while its requests one at a time did not, or a factory that panicked during the replay); the report
counts those batches as returned. `--profile chain`, `br-chain` (Baseline Requirements certificates) or `bettertls`
(the 36 BetterTLS explicit path-building cases; `--cases` is not used), each with `--kind` for every key, or a chain
configuration such as `chain;depth-max=8;defects-max=3;extras-max=4;kinds=ed25519,ecdsa-p256` (`chain;profile=br;...`
for BR certificates), runs the path differential instead over the targets that declare the path operation (the
others are left out): a target that declares the signatures and the context items a case needs gets it, the others
count it as skipped (gated). It reports splits of
accept against reject, each verdict that is not the case's expectation and each accepted chain that is not a valid
path of the case's graph, every one classified by a model of the target's path builder (`diff::path_model`: greedy
issuer choice, an AKI that names a decoy, keyUsage ignored, webpki's depth cap and budgets, OpenSSL's X509_STRICT,
anchor checks, BoringSSL's policy constraints, a leaf that is an anchor); the unexplained divergences come first,
then the flagged ones: a target without a model (models are known by handshake name) is explained from its features
alone (feature-only), and a model that cannot tell says why (model-undetermined: several matching anchors, or a leaf
that is an anchor).
`--stats` adds each target's accept, reject and gated counts and its findings by kind and class; `--der-out DIR` writes
for each example a replay file, every certificate of the pool (`NNN.K.der`) and a sidecar (`NNN.case.txt`: the leaf,
the intermediates, the anchors, the context, the expectation, each certificate's labels and each target's answer);
`--replay FILE` replays a chain from its configuration and choices and a BetterTLS case from its configuration alone.
The test `tests/path_differential.rs` runs a few hundred chains of three profiles and the BetterTLS cases through
webpki and the three C libraries and fails on any unexplained divergence and on any verdict a model mispredicts. With
`random`, a third of the cases are conforming, a third carry one violation of the
profile's catalog and a third one encoding deviation (a framing or content deviation at a node of the TBS before it is
signed or of the signed certificate, trailing octets, an empty Extensions SEQUENCE); `entry=N` forces the catalog entry
N, or, past the end of the catalog, the encoding deviation N less its length; an N past the last deviation is a
configuration error. Its `parity` test checks that generation there matches `crates/certfuzz/tests/parity.golden`; after
an intended change to generation run `cargo test -p certfuzz --all-features --test parity -- --ignored bless` and commit
the file. `adapters/c` holds the C side of the process transport: `include/certfuzz_target.h` is the ABI between the
generic worker (`worker/`: the framing loop in `worker.c`, the verdict encoder behind the sink API in `sink.c`, the byte
primitives in `wire.c`) and a shim for one library, and `dummy/shim.c` is a shim that wraps no library and does what the
bytes of the request say (accept with a field view, reject, crash, hang, break the sink rules; a path request is
answered with the chain `[leaf, anchors[0]]`, or, for the leaf `describe`, with a reject that spells out everything the
worker decoded of it). The table of the ABI ends in the `path` slot, which a shim built against the first header lacks
(its `struct_size` is `CERTFUZZ_TARGET_V1_BASE_SIZE`): the worker accepts such a shim and stops with an error if it
declares the path operation anyway.
`aws-lc/`, `openssl/` and `boringssl/` each hold a `shim.c`, the declaration of one library (name, version, the
algorithms and RSA sizes it verifies, the fields it reports) and the few calls that differ between them, over
`common/ossl.c`, the target the three share: `d2i_X509` with the trailing bytes rejected, the field view read from the
`X509` and from the input (the octets of the SPKI and of the times are found in the input, since the libraries re-encode
them), `X509_verify` against `d2i_PUBKEY` of the issuer SPKI, and the path operation on `X509_verify_cert`: the anchors
in an `X509_STORE` (no default paths, no configuration), the intermediates as the untrusted stack, `PARTIAL_CHAIN` and
`TRUSTED_FIRST`, the time always set, `NEVER_CHECK_SUBJECT`, the purpose, peer name, depth and policy inputs only when
the request has them, and `X509_STRICT` for OpenSSL (these knobs are in the handshake's build string). The chain of
`X509_STORE_CTX_get0_chain` is mapped back to the pool by the objects the shim decoded and cut at its first anchor.
Each shim declares the path features its library's source shows (cited in the shim). The typed extensions are not
declared: the libraries decode them on use, so a certificate whose extension does not decode is still parsed, and there
is nothing exact to report. The worker of a library is built when its library is, into
`target/c/<lib>/plain/certfuzz-worker`.
`cargo xtask build-c-adapters` builds each worker with cmake and ninja (`-Wall -Wextra -Werror -std=c11`) into
`target/c/<lib>/<variant>/certfuzz-worker`, in a `plain` and an `asan` (AddressSanitizer and UBSan) variant; `ci` runs
it as the `c-adapters` step before the tests. `crates/certfuzz/tests/c_worker.rs` (feature `host-subprocess`) runs the
dummy worker through `host::process`, and feeds the sanitized worker every truncation and single-octet mutation of a
session and compares what it does with the Rust codec's reading of the same bytes. It skips what is not built.
`adapters/rust/runner/tests/c_targets.rs` runs the worker of each built library through `host::process` on certificates
of every key kind (field view against `certfuzz::asn1`, every declared algorithm and RSA size bound, trailing data, the
behaviours X1 to X13 of the findings, and a mutation loop whose length `CERTIFUZZ_C_MUTATIONS` raises); it skips a
library that is not built. `adapters/rust/runner/tests/c_path.rs` runs their path operation the same way on chain cases:
the declaration, 1000 generated chains against the generator's expectation (greedy issuer choices and AKIs that name a
decoy counted, the rest asserted; `--nocapture` prints the numbers), each edge defect, each context item, the anchor
checks, issuer matching by key identifier, BetterTLS's explicit path-building cases (none accepted that BetterTLS
expects to fail) and the effect of the order of the intermediates.
`cargo xtask fetch-c-libs` downloads the C libraries pinned in `adapters/c/fetch.toml` (AWS-LC, OpenSSL, BoringSSL:
name, version, url, sha256, licence) into `target/c/src/<lib>-<version>.tar.gz`, refuses a tarball whose sha256 differs,
and extracts it next to it; a verified, extracted library is not fetched again. It needs network access and curl and
tar, and `ci` never runs it. `build-c-adapters` then builds each fetched library from source, in the `plain` variant,
into `target/c/<lib>/plain/{include,lib/libcrypto.a}` (AWS-LC and BoringSSL with cmake and ninja, OpenSSL with perl and
`make`), prints how long each took and records it, and runs `certfuzz-probe` (`adapters/c/probe/probe.c`: `d2i_X509` of
an embedded certificate, with and without a trailing octet) against each, checking the version it prints against
`probe-version` of the manifest. A library is rebuilt only when its tarball hash or build recipe changes. One that is
not fetched is skipped with a notice, so an offline `ci` still passes: the `c-adapters` step then prints `SKIP`, and
`cargo xtask fetch-c-libs` followed by `cargo xtask ci` builds them (cold: about 2 minutes; warm: under a second).
`release-check` requires the SPDX line of AGENTS.md on the first line of every tracked `.rs` (`// SPDX-...`), `.c` and
`.h` (`/* SPDX-... */`) file and every `CMakeLists.txt` or `.cmake` file (`# SPDX-...`). Maintainers may keep a local,
untracked `.release-check-patterns` file that `cargo xtask release-check` reads; without it the pattern gate is skipped
and `ci` prints `SKIP (.release-check-patterns not found)`.

### Target protocol

`spec/target-protocol.md` is the normative specification of the wire protocol between the host and a worker process
(framing, messages, id tables, limits, versioning); `certfuzz_target::codec` implements it, and C, Go and Java workers
are written from the text. Its tests pin every id and golden byte vector, so a change to the format shows up as a
failing test and needs a new protocol version. Version 2 adds the path operation (`Request::Path`: a pool of
certificates, the leaf, intermediates and anchors as indices, and a validation context of a time and optional purpose,
peer name, depth and policy inputs); the host speaks 1 and 2, never sends a path to a worker of version 1 (`NotRun`)
and refuses a version 1 handshake that declares one. `PathRequirements::new` computes what a path request needs: the
features its context asks for, and the algorithms of the edges, which the caller passes.

`certfuzz::host::process::Process` (feature `host-subprocess`) is the host side: it starts a worker over pipes in its
own process group (killing a worker kills what it started, also when the worker has died and a helper holds its output;
a helper that calls `setsid()` or double-forks leaves the group and escapes the kill), applies a deadline to each verdict (`Outcome::Timeout`,
which carries the configured deadline; the worker is killed and replaced), reports a crash with the exit status and the
end of stderr (`Outcome::Crash`, replayed alone on a new worker and kept in `unreproduced()` if the replay does not
crash), limits the worker's address space on Linux with `prlimit` (`memory_bytes`; an abort whose own stderr mentions an
allocation failure, or a SIGKILL the host did not send, is `Outcome::Resource`; a request's own stderr is what follows
the stderr marker a worker writes before each frame, spec section 9) and its core dumps (off unless
`core_dumps`: `RLIMIT_CORE` 0 and the last argument `--no-core-dumps`, on which the worker makes itself not dumpable,
since a `core_pattern` that pipes to systemd-coredump ignores `RLIMIT_CORE`), and treats a broken frame, a frame
nobody asked for, a wrong verdict index, a changed handshake or, on a version 1 session, a verdict that uses what
version 2 added as a `Violation`. A worker that cannot be restarted, more than `max_restarts` restarts in one run, a
request that does not fit `max_frame`, a path request on a version 1 session and a path request the contract does not
allow (an index outside its pool, two equal certificates in it, an invalid peer name; the in-process host refuses the
same) give `Outcome::NotRun`, a problem of the host or its caller that reports count and never group. The feature also builds `cf-test-worker`
(`crates/certfuzz/tests/bin/worker.rs`), the misbehaving worker of `tests/process.rs`.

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
Annotations on these texts use `//~` and `//%` where the others use `//=` and `//#`; `.duvet/itu.toml` reads only those,
so the committed snapshot never mentions the ITU texts. `cargo xtask duvet` checks them (quotes must occur in the
clause) when the texts are present and otherwise warns, and `ci` prints `SKIP (ITU-T texts not fetched)`.
`cargo xtask duvet` also enforces, without Duvet or the texts, that an annotation uses one style throughout, that every
citation is followed directly by a quote, that `//=` never cites an ITU text (its quote would reach the snapshot) and
that `//~` cites only ITU texts, and it fails if the committed snapshot mentions one. The ITU pass has no snapshot and
needs the texts, so the citations themselves (target and type, never ITU text) are listed in `.duvet/itu-citations.txt`:
adding, deleting or changing an ITU annotation fails `cargo xtask duvet` until `cargo xtask duvet --update` rewrites the
list, whether or not the texts are present.

`Label.clause` holds Duvet targets (`&[".duvet/specifications/itu/x690.md#8-3-2"]`), and `cargo xtask duvet` checks, by
reading the `Label { … }` literals under `crates/` with proc-macro2, that every target of every label is cited by an
annotation of `type=test` in the source, so the rule a label names is quoted and verified where it is produced. A label
with no clause must be `Unrepresentable`; a clause that is not a list of string literals is an error.

## Security

See [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
