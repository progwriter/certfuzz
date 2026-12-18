---
name: certfuzz-add-target
description: >-
  Writes an adapter for an X.509 library, declares what it supports and registers it with certfuzz-run, in Rust or as
  a worker process. Use when the user wants certfuzz to test another X.509 library.
---

# certfuzz add a target

Write an adapter for an X.509 library, declare what it supports, register it with `certfuzz-run`, and check with a
small run that it takes part. This skill needs a checkout of the certfuzz repository: a Rust adapter is registered by
editing the runner, while a worker in any language is registered with `--worker` and needs no edit.

Use it to put a new library next to the built-in targets. Do not use it to read a report (see `certfuzz-triage`) or to
make certificates for another project's tests (see `certfuzz-emit-corpus`).

The steps summarise the
[guide to testing your library](https://github.com/progwriter/certfuzz/blob/main/docs/test-your-library.md); read it
for the code and for a worker in another language, and follow it where this skill is short.

## Steps

1. Choose the form. A Rust library gets an in-process adapter (a crate that implements `certfuzz_adapter::Adapter`).
   A library in another language gets a worker process that speaks the
   [adapter protocol](https://github.com/progwriter/certfuzz/blob/main/spec/adapter-protocol.md); for C and C++ write a
   shim for the generic worker in `adapters/c`, and for the JVM an adapter for `adapters/java/worker`.
2. Copy the closest example instead of starting empty: `adapters/rust/x509-parser` (parse and verify, with a field
   view), `adapters/rust/webpki` (path validation), `adapters/c/openssl/shim.c` or `adapters/java/dummy`.
3. Declare what the library does, and no more (rules below).
4. Register it. For a Rust adapter add the crate to `members` in `adapters/rust/Cargo.toml`, a path dependency in
   `adapters/rust/runner/Cargo.toml` and one line in `factories()` in `adapters/rust/runner/src/lib.rs`; it then runs
   with the `rust` targets. A worker in any language needs no edit: give `--worker NAME=PATH` to `certfuzz-run run`,
   `replay` and `targets`, where `NAME` is the `name` in the worker's handshake, which you pick (lower case letters,
   digits, `.`, `_` and `-`, not the name of a built-in target), and `PATH` an executable file that is started with the
   argument `--no-core-dumps` (a wrapper script must pass `"$@"` on), and
   select it with `--targets rust,NAME` (or `workers`, or `all`). Replay files hold no targets, so a replay of a case
   from such a run needs the same `--worker` and `--targets`. Add a name to `C_LIBS` or `JAVA_LIBS` in the runner only
   for a worker that ships in this repository, built to the path the guide gives. Two things follow from that:
   - `C_LIBS` and `JAVA_LIBS` are fixed-size arrays (`[&str; 5]`, `[&str; 2]`), so change the size. The `--targets`
     usage text is generated from them, and the `cli_docs` test fails until `docs/cli.md` is regenerated with
     `CERTFUZZ_UPDATE_CLI_DOCS=1 cargo test --manifest-path adapters/rust/Cargo.toml -p certfuzz-run --test cli_docs`.
   - Every `JAVA_LIBS` entry also gets a `<lib>+received-tbs` target, which `java_targets()` starts with the argument
     `--verify=received-tbs`. Only the BouncyCastle worker knows that argument. A worker for another JVM library
     must either accept it (declaring Verify alone) or have `java_targets()` changed so that the library has no such
     sibling.
5. Run the adapter's own tests. The example is the x509-parser adapter; run the tests of the new crate the same way.

   ```console
   $ cargo test --manifest-path adapters/rust/Cargo.toml -p certfuzz-adapter-x509-parser
   ```

6. Smoke: the target must be listed and must take part in a small run. The commands below run the built-in targets,
   the worked example. For your target add `--targets rust,NAME` (a worker also needs `--worker NAME=PATH`) to both,
   and the new target is in both outputs. For a real check use more `--cases` (hundreds) and a profile that exercises
   what the target declares. Run them from the checkout root, where the relative `--manifest-path` resolves, and append
   `> SCRATCH/smoke.json` to the second, where `SCRATCH` is a directory outside the repository, so that the report does
   not land in the checkout. The build goes to `adapters/rust/target`, or to `CARGO_TARGET_DIR` if that is set; the
   first build compiles the C code under the Rust targets, so point it at a directory with room.

   ```console
   $ cargo run --release --manifest-path adapters/rust/Cargo.toml -p certfuzz-run -- targets
   $ cargo run --release --manifest-path adapters/rust/Cargo.toml -p certfuzz-run -- run --profile rfc5280 --seed 1 --cases 20 --format json
   ```

7. Read `smoke.json` in the scratch directory (the fields are in the
   [formats guide](https://github.com/progwriter/certfuzz/blob/main/docs/formats.md#the-run-report)). For the new
   target, in `counts.targets[]`, look at each operation's `accept`, `reject`, `skipped`, `crash`, `timeout`,
   `violation` and `not_run`. Then look at `sections.divergences.list[]` for the groups where the new target stands
   alone.
8. If the target declares `Path`, run the chain profile too and re-check its path features. The console line runs the
   built-in targets as the worked example; run yours with the new target selected.

   ```console
   $ cargo run --release --manifest-path adapters/rust/Cargo.toml -p certfuzz-run -- run --profile chain --seed 1 --cases 20 --causes-out chain-causes.json --format json
   ```

   Read `sections.unexplained.list` and the `path-unexplained` and `path-expectation-conflict` causes of the new target
   in `triage.causes[]`. A path result that neither the expectation nor the model of the path builder explains is
   usually a feature that the declaration gets wrong. Go through the path features of the
   [features table](https://github.com/progwriter/certfuzz/blob/main/spec/adapter-protocol.md#65-features)
   (`PeerNameDns`, `PeerNameIp`, `PeerNameEmail`, `PurposeCheck`, `PurposeOid`, `KeyUsageCheck`, `MaxDepth`,
   `PolicyCheck`, the five `NameConstraints` kinds, `ChecksAnchorValidity`, `ChecksAnchorBasicConstraints`,
   `AnchorOfferedAsIntermediate`, `CaCertAsAnchor`, `BacktrackingPathBuilder`, `ReportsChain` and `AkidIssuerMatching`)
   and decide each from what the library documents or does, not from what makes a cause go away.
9. Fix what the counts show (below), run again, and hand the report to `certfuzz-triage`.

## Declare what the library does

The declaration is a `Capabilities` value in the handshake: `ops`, `sig_algs`, `fields` and `features`. The
[protocol](https://github.com/progwriter/certfuzz/blob/main/spec/adapter-protocol.md#52-handshake) and the
[features table](https://github.com/progwriter/certfuzz/blob/main/spec/adapter-protocol.md#65-features) are the
reference. certfuzz never sends a request outside the declaration, so each mistake shows up in the counts:

- `skipped` is high for an operation: the declaration is narrower than the library. An operation, algorithm or key size
  that is not declared is not sent, and counted as skipped, not rejected.
- `violation` above 0: the adapter broke the contract. The usual causes are an `Unsupported` verdict for a request
  inside the declaration ("for a request inside the declaration, Unsupported is a violation of the contract", section
  5.6 of the protocol), and a parse that does not report a field it declared, or reports one it did not (section 5.5).
- The target rejects what it declares it verifies: a declared algorithm or key size is wider than the library's. A
  `min_bits` is the smallest key size for which the target verifies a valid signature, not a policy minimum (section
  5.2).
- The handshake is refused when the driver starts the run: the declaration is inconsistent (an entry for an operation
  that is not in `ops`, sizes on an algorithm of fixed size, `min_bits` above `max_bits`; section 5.2).
- A field that the library does not expose as octets. The field view wants the encoding, not a parsed value: the DER of
  a Name, the whole SubjectPublicKeyInfo, the content octets of the serial and of each extension value (section 5.5).
  If the library gives only parsed values (a decoded name, a time as a number), re-parse the TBS in the adapter and
  report the octets as they sit in it (provenance `Original`), or do not declare that field: a field that is not
  declared is not compared, and a name that the adapter encodes again from a parsed value is `Reencoded`.
- A verify that needs a shim, such as a stub parent certificate built around the issuer's key. Say so in the handshake
  `build` string, so that whoever reads a verify difference knows what ran.
- Policy processing that the library always runs: there is no feature for it yet. Do not declare `PolicyCheck`, which
  says that the target takes the policy items of a path request, and expect path findings about policies that are the
  library's behaviour and not an adapter fault.
- Splits on certificates with trailing bytes: `RejectsTrailingData` is missing, or declared for a library that accepts
  them. A target that does not declare it is taken to accept them (section 6.5).
- A critical policy extension is rejected: a target that does not declare `PolicyExtensions` may reject a certificate
  that marks one critical and certfuzz excuses it; one that declares it never refuses for that and has no excuse
  (section 6.5). Declare it only if the library really never refuses for that reason.
- `crash` or `timeout`: the adapter or the library died or hung. An in-process adapter's panic is contained and counted;
  look at the batch it came from before you blame the library.

## Disclosure

A difference that certfuzz shows between the new library and others may be a security issue in a third-party library.
Do not publish it, file a public issue for it, or paste it (a certificate, a replay file, a report) anywhere outside
the user's machine without the user's decision. Point to the library's security policy (its `SECURITY.md` or the
security page of its repository) for reporting, and tell the user to reproduce the case without certfuzz first. Keep
the files of a smoke run, such as `smoke.json`, in a scratch directory outside any repository, so that they cannot be
committed by accident.

To read the differences in a report, use `certfuzz-triage`.
