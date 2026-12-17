# Rust adapters and the certfuzz-run runner

A separate Cargo workspace (the root workspace excludes it, so the stacks under test never enter its dependency graph)
with the in-process Rust adapters and `certfuzz-run`, the command-line runner that drives them, the C workers and the
JVM workers. This page is for someone changing the code. To use the runner, see
[docs/getting-started.md](../../docs/getting-started.md); to write an adapter, see
[docs/test-your-library.md](../../docs/test-your-library.md); the flags are in [docs/cli.md](../../docs/cli.md) and what
the options do is in [docs/runner.md](../../docs/runner.md).

## Layout

| Path | Contents |
|---|---|
| `webpki`, `x509-parser`, `x509-cert` | one `certfuzz_adapter::Adapter` per stack under test |
| `runner/src/lib.rs` | the registered adapters (`factories`), the wrappers that make `InProcess` and `Subprocess` a `diff::Driver`, target selection (`plan`), `Options`, the text report |
| `runner/src/cli.rs` | the subcommands, the usage texts and the table of flags (`FLAGS`) |
| `runner/src/path.rs`, `corpus.rs` | the path profiles (chain, BetterTLS, limbo) and the corpus profile |
| `runner/src/triage.rs`, `shrink.rs` | causes files, `--suppress`, and `--shrink` |
| `runner/src/json.rs` | the JSON report (`--format json`), described in [docs/formats.md](../../docs/formats.md) |
| `runner/src/main.rs` | the binary: arguments in, files and the report out, the exit status |

## Adding a flag

1. Add it to `FLAGS` in `runner/src/cli.rs` with the commands that take it; a unit test parses every entry, so an
   entry without a match arm in `Options::parse_for` fails.
2. Read its value in `Options::parse_for` (`runner/src/lib.rs`).
3. Add it to the usage text of each command that takes it.
4. Regenerate `docs/cli.md` (`CERTFUZZ_UPDATE_CLI_DOCS=1 cargo test --manifest-path adapters/rust/Cargo.toml -p
   certfuzz-run --test cli_docs`) and describe the behaviour in `docs/runner.md`.

## Tests

`cargo xtask adapters` runs fmt, clippy, the tests and `cargo deny` of this workspace; it is a step of `cargo xtask ci
--full`. The tests in `runner/tests` each open with what they check. Most that need the C or JVM workers or the limbo
file pass without running when it is missing. Two do not: `generated_chains_have_no_unexplained_divergence` and
`chains_with_certificate_violations_have_no_unexplained_divergence` in `path_differential.rs` fail without the workers
in `target/c` and `target/java`. `cargo xtask fetch-c-libs`, `build-c-adapters`, `fetch-java-libs`,
`build-java-adapters` and `fetch-limbo` provide the workers and the limbo file. `parity.rs` here only compares the
generated certificates with the golden file; the ignored `bless` test that rewrites it is in
`crates/certfuzz/tests/parity.rs` and is run only after an intended change to generation.
