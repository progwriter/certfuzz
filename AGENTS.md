# AGENTS.md

Rules for AI agents working on certfuzz. They are strict on purpose: most of them exist because a review caught the
problem once. `CLAUDE.md` imports this file; other agents should read it directly.

Each rule is either **[enforced: <check>]**, meaning a step of `cargo xtask ci --full` fails when it is broken, or
**[review]**, meaning review agents and the maintainer check it. §8 lists both. If a rule conflicts with a request,
stop and ask. If you think a rule is wrong, say so; change this file only with the maintainer's approval, in its own
commit.

## 1. Before you change anything

- If they exist locally, read `PLAN.md` (repo root) and the relevant document in `docs/design/`. Both are gitignored
  and maintained by the maintainer; design decisions are recorded there, not re-litigated in code. [review]
- Check that the toolchain you are about to use exists: `rustup toolchain list`. Never run `cargo +<version>` for a
  version that is not installed — rustup installs it silently. rustup installing the toolchain pinned in
  `rust-toolchain.toml` on first use is expected and is the only automatic install allowed. `cargo xtask ci --full`
  never installs anything: it detects the MSRV toolchain with `rustup toolchain list` and runs the MSRV step with
  `RUSTUP_AUTO_INSTALL=0`. [review; enforced: ci for the MSRV toolchain]
- Do not install, upgrade or uninstall tools or toolchains unless the task says so. [review]
- Agents never modify git configuration, push, add remotes, amend, rebase, reset or force anything. History is only
  rewritten by the maintainer (§5.2). [review]

## 2. Formatting

- Rust: `rustfmt` with default settings (no `rustfmt.toml`). [enforced: fmt]
- Every tracked `.rs` file starts with `// SPDX-License-Identifier: Apache-2.0`. [enforced: release-check]
- Every tracked `.toml` file starts with `# SPDX-License-Identifier: Apache-2.0`. [review]
- No per-file copyright lines; copyright is in `NOTICE`. [review]
- Markdown: wrap prose at 120 columns (code blocks and tables may be longer). No emoji. No marketing language. [review]
- `Cargo.lock` is committed and in sync with the manifests. [enforced: ci `--locked`]

## 3. Style

### 3.1 Code

- Edition 2024; the MSRV is `rust-version` in the workspace manifest; the dev toolchain is pinned in
  `rust-toolchain.toml`. [enforced: msrv]
- Errors: `thiserror` in library crates (`certfuzz`, `certfuzz-adapter`); `anyhow` is allowed only in the CLI binary.
  `xtask` returns `Result<_, String>`. Error messages are lowercase, have no trailing period, and start with
  `path:line:` when they refer to a source location. [review]
- Library code does not panic on malformed input: parsers and readers return errors, bound recursion depth and sizes,
  and never index without a bounds check. `unwrap()`/`expect()` appear in library code only where an invariant is
  proven locally, with an `expect` message stating the invariant. Tests and `xtask` may panic on broken invariants.
  [review]
- No `todo!()`/`unimplemented!()` outside tests. [review]
- Library code never prints. `xtask` writes diagnostics to stderr and results to stdout. [review]
- Integer conversions are explicit (`u32::try_from(x)?`, not `x as u32`). [enforced: clippy —
  `cast_possible_truncation`, `cast_sign_loss`, `cast_lossless`, `cast_possible_wrap`]
- Suppress a lint with `#[expect(lint, reason = "...")]`, not `#[allow]`, so stale suppressions surface. [review]
- `unsafe` is denied workspace-wide and every `unsafe` block has a `// SAFETY:` comment. [enforced: clippy —
  `unsafe_code`, `undocumented_unsafe_blocks`] FFI and shared-memory code lives in small `ffi`/`shm` submodules with a
  scoped `#[expect(unsafe_code, reason = "...")]`, and every new `unsafe` block needs explicit maintainer sign-off.
  [review]
- Public items of the library crates have doc comments. [enforced: doc + clippy — `#![warn(missing_docs)]` in
  `certfuzz` and `certfuzz-adapter`] Module docs state what the module owns and what it must not contain. [review]
- Comments explain *why*, not *what*. Keep existing comments accurate when you change the code they describe. [review]
- No placeholder workarounds. Do not add a dependency, feature, module or trait before the code that uses it exists,
  and never silence a warning to make a placeholder compile (e.g. `use some_crate as _;`). [review]
- Prefer small, concrete code over abstraction. Introduce a trait or generic when the second implementation exists.
  [review]
- Don't hand-roll parsers or lexers for formats that have a maintained, permissively licensed one: analyse Rust
  source with `proc-macro2` tokens (or `syn`), JSON with `serde_json`, TOML with `toml`. certfuzz's own ASN.1 code is
  the exception, because generating and reading non-canonical encodings is the point of the project. [review]

### 3.2 Layering

- `crates/certfuzz` modules may only use each other along the edges in `MODULE_RULES` (`xtask/src/layers.rs`); a new
  top-level module requires adding it to that table. [enforced: check-layers]
- check-layers guards against accidental layering violations, not deliberate evasion (macro-built paths, `include!`,
  aliases of `crate`/`super`, raw identifiers and root re-exports can still hide an edge; review catches those). It
  forbids, in every file of `crates/certfuzz` (including `lib.rs`): a
  `use`/`pub use` that renames a layered module or `certfuzz_adapter` (`pub use pki as p;`; re-exporting items such as
  `pub use pki::Case;` is allowed), `extern crate … as …`, and `#[path = "…"]` modules. A Cargo rename of the
  `certfuzz-adapter` dependency (`foo = { package = "certfuzz-adapter", … }`) is forbidden too. [enforced: check-layers]
- `certfuzz-adapter` has no certfuzz dependencies; its non-dev dependencies are limited to `thiserror` and optional
  `serde`. [enforced: check-layers]
- No crate under `crates/` has a path dependency into `adapters/`. [enforced: check-layers]
- Code under test (other X.509/ASN.1 implementations, TLS stacks, crypto libraries used as targets) lives only under
  `adapters/` and never appears in the core workspace's dependency graph. [enforced: deny — for the crates listed in
  `deny.toml` `[bans]`, which is the authoritative list; extend it, never weaken it]
- certfuzz's own encoding never uses another ASN.1/DER codec. [review] `deny.toml` bans `der`, `spki`, `pkcs1`, `pkcs8`
  and `sec1` except through the signer crates and each other (`[bans] wrappers`), and bans `pkcs5`, `pkcs7`, `pkcs12`,
  `cms`, `x509-ocsp`, `x509-tsp`, `crmf` and `cmpv2` outright. `const-oid` stays allowed because the signer crates
  depend on it and it defines no encoding. [enforced: deny]

### 3.3 Dependencies

- Every new dependency is justified in the commit body: what it does and why std or an existing dependency is not
  enough. [review] Its license is on the `deny.toml` allowlist. [enforced: deny]
- Shared versions go in `[workspace.dependencies]` only once two members use them. [review]

### 3.4 Tests

- Unit tests live in a `#[cfg(test)] mod tests` in the same file; integration tests in `crates/<crate>/tests/`. Test
  names describe the behaviour (`rejects_trailing_bytes`, not `test1`). [review]
- A unit test that takes a second or more in a debug build is marked
  ``#[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]``, so the fast tier stays fast; `--full` runs it.
  [review]
- Until the certfuzz engine exists, tests are plain example-based unit tests; no external property-testing crate. Once
  it exists, property tests use the engine itself. [review]

## 4. Correctness

### 4.1 Determinism

- Everything a case contains is a function of (certfuzz version, profile, seed, choice sequence). Key generation,
  signatures (deterministic ECDSA per RFC 6979), serial numbers and times all draw from the seed. [review]
- No wall-clock time, thread scheduling, environment, `HashMap`/`HashSet` iteration order or address-dependent ordering
  may influence generated cases or reported results. Use `BTreeMap`/`BTreeSet` or sort explicitly. [review]

### 4.2 Encoding

- The encoder emits canonical DER unless a deviation is requested explicitly through the deviation layer. Every
  deviation is labeled and cites the rule it breaks. [review]
- Signatures are computed last, over the exact bytes emitted. [review]

### 4.3 Checks and tests

- A check that has never failed has not been tested. Every configured `deny.toml` rule, `xtask ci` step and `xtask`
  checker gets a test, or a recorded experiment in the commit body, showing that it rejects a real violation and
  accepts the allowed case. [review]
- Checkers get adversarial tests: try the realistic ways to evade them (grouped/nested `use`, re-exports and aliases,
  strings and comments, raw strings, lifetimes vs char literals, renamed dependencies, `#[path]` modules, globs).
  [review]
- Claims about tool behaviour are verified against the installed version (`cargo deny --version`, rustc, etc.), not
  recalled. Example: cargo-deny 0.22 does not treat `crate*` as a glob in `[bans]`. [review]
- Every bug fix comes with a regression test that fails without the fix. [review]

## 5. Commits

### 5.1 Writing commits

- Conventional Commits: `<type>[(<scope>)]: <Subject>`. Types: `feat`, `fix`, `docs`, `style`, `refactor`, `perf`,
  `test`, `chore`, `ci`. Imperative, capitalized subject, no trailing period, at most 60 characters (aim for 50). Blank
  line, then a body wrapped at 72 columns explaining what and why. [review]
- No issue-tracker footers, internal links or references to non-public systems in commits or files. [enforced:
  release-check, when the maintainer's local `.release-check-patterns` file is present; review otherwise]
- Every commit builds and passes `cargo xtask ci` (the fast tier) on its own; the last commit of a branch also passes
  `cargo xtask ci --full`. Grow workspace members, lockfile entries and features commit by commit so intermediate
  commits stay valid. [review]
- An MSRV bump is its own commit and updates both `rust-version` in `Cargo.toml` and `MSRV_TOOLCHAIN` in
  `xtask/src/ci.rs`. A new `xtask` subcommand updates `IMPLEMENTED` in `xtask/src/main.rs` and DEVELOPMENT.md. [review]
- Planning and design documents (`PLAN.md`, `docs/design/`) stay local and are never committed; both are gitignored.
  [review]

### 5.2 Review changes (fixups)

- Changes requested in review are new commits on the same branch: `git commit --fixup=<sha>` for content,
  `git commit --fixup=reword:<sha>` for a message-only change, `git commit --fixup=amend:<sha>` for both. A change to
  dependencies is a single fixup commit, never a fixup of a fixup. [review]
- Before handing fixups over, verify each autosquashed state without rebasing: for each original commit `<orig>`, `git
  worktree add --detach /tmp/sq <orig>`, then `git -C /tmp/sq cherry-pick --no-commit <fixup>...` (its fixups in order,
  plus those of earlier commits), then `cargo xtask ci` there (`--full` for the last state), then `git worktree remove
  --force /tmp/sq`. The last state's tree must equal the branch tip's (`git write-tree` vs `git rev-parse HEAD^{tree}`).
  [review]
- The maintainer autosquashes (`git rebase -i --autosquash main`). If it stops on `Cargo.lock`, the maintainer resets it
  to one side (`git checkout --ours Cargo.lock` or `--theirs`; cargo cannot parse conflict markers), regenerates it
  with `cargo metadata --offline -q >/dev/null`, then runs `git add Cargo.lock && git rebase --continue`.

## 6. Increments and review

- Work in small increments on a branch named `inc/<milestone>-<n>-<topic>`. [review]
- Each increment is reviewed by a review agent and then by the maintainer before it is merged to `main` with a
  fast-forward. Review agents are read-only: no edits, commits, merges, installs or config changes, and experiments only
  in throwaway worktrees. [review]
- Before handing an increment over, run `cargo xtask ci --full` and report its summary, every deviation from the spec
  with the reason, and anything that could not be verified. [review]

## 7. Running the checks

```
cargo xtask ci            # fast tier, every commit: fmt, clippy (all features), check-layers, unit tests
cargo xtask ci --full     # every step: also C/Java workers, all tests, the lib tests with default features,
                          # parity, docs, deny, adapters, duvet, MSRV, release-check
cargo xtask adapters      # fmt, clippy, tests and deny for adapters/rust; no panic = "abort" in any profile
cargo xtask check-layers
cargo xtask release-check # also scans for patterns from an untracked local .release-check-patterns file, if present
```

## 8. Enforcement summary

| Enforced by `cargo xtask ci --full` (the fast tier: rustfmt, all-features clippy, check-layers, unit tests) | Review only |
|---|---|
| rustfmt; SPDX header on `.rs`; MSRV build (never installs a toolchain); docs build; `Cargo.lock` in sync (`--locked`) | SPDX on `.toml`; no per-file copyright; Markdown style |
| clippy: cast lints (including `cast_possible_wrap`), `unsafe_code`, `undocumented_unsafe_blocks`, `missing_docs` (library crates) | error style; no panics on input; no `todo!()`; no printing; `#[expect]` over `#[allow]`; `ffi`/`shm` placement and sign-off |
| check-layers: module edges, unknown modules, module/crate `use` aliases, `extern crate` renames, `#[path]` modules, renamed or non-allowlisted `certfuzz-adapter` dependencies, no path deps into `adapters/` | no placeholders; no hand-rolled parsers; comments explain why |
| deny: listed bans and wrappers (including the RustCrypto PKI codecs), license allowlist, sources, advisories | dependency justification; `[workspace.dependencies]` policy |
| release-check: forbidden patterns (with the local patterns file) | determinism; encoding and signing order; test and checker rules |
| duvet: snapshot; every label has a `type=test` annotation per clause and one violation row; every MUST of RFC 5280 4.1, 4.2 and 6.1 is tested, cited, implied, an exception or a todo with a reason; no exception or todo on an ITU text | that each exception or todo reason is true and each annotation quotes a test that exercises the rule |
| adapters: fmt, clippy `-D warnings`, tests and deny (`adapters/rust/deny.toml`) on `adapters/rust`, all `--locked` except fmt (which resolves nothing); `panic = "abort"` in no profile and no `build`/`target.*` rustflags of either workspace; SKIP when the C compiler that aws-lc-sys or ring needs is missing | adapters workspace members have `publish = false` and a licence |
| tests with all features (the fast tier skips the slow ones and the integration tests); the `certfuzz` lib tests with default features, including the slow ones | commit format; every commit passes CI; fixup workflow; branch naming |
