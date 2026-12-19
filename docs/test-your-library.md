# Test your library

certfuzz sends generated certificates to your X.509 implementation through an adapter, sends the same ones to other
implementations, and reports where the answers differ. This page is for writing the adapter and running it against
the others. To read a report, see [getting-started.md](getting-started.md); for the flags, [cli.md](cli.md).

An adapter answers requests of three kinds, each for a DER certificate or a pool of them:

- `Parse`: accept, with the fields it read (a field view of DER bytes), or reject;
- `Verify`: whether the signature of a certificate verifies under an issuer's SubjectPublicKeyInfo;
- `Path`: whether a leaf, the intermediates and the trust anchors give a valid path in a validation context (time,
  purpose, peer name, depth, policy inputs).

An answer is `Accept`, `Reject` with a class (`Encoding`, `Structure`, `Policy`, `Signature`, `Algorithm`, `Time`,
`Usage`, `Name`, `Path` or `Other`) and a detail text, or `Unsupported`. The types are in `certfuzz-adapter`
(`crates/certfuzz-adapter`); the wire form, for an adapter in another process, is
[spec/adapter-protocol.md](../spec/adapter-protocol.md).

## Declare what you support

Each adapter starts with a handshake: its name, version and build, and a `Capabilities` value that lists

- `ops`: which of parse, verify and path it performs;
- `sig_algs`: for verify and path, each signature algorithm with the key sizes it accepts (`None` for any);
- `fields`: the fields it reports in an accepted parse;
- `features`: behaviours that certfuzz cannot see otherwise, such as `RejectsTrailingData`, `PolicyExtensions`
  (processes critical policy extensions) or the name and purpose checks of a path (the list is `Feature` in
  `crates/certfuzz-adapter/src/capability.rs` and section 6.5 of the protocol).

certfuzz never sends a request outside the declaration, and counts a case that the target cannot take as skipped, not as
a reject. Features also say what a reject means: a target that does not declare `PolicyExtensions` may reject a
certificate with a critical policy extension, and certfuzz excuses that reject instead of reporting a split. So declare
what your library really does. `adapters/rust/x509-parser/src/lib.rs` (`capabilities`) is a full example.

Three cases need more care:

- The field view wants the encoding, not a parsed value: the DER of a Name, the whole SubjectPublicKeyInfo, the content
  octets of the serial and of each extension value (section 5.5 of the protocol). If your library gives only parsed
  values, such as a decoded name or a time as a number, re-parse the TBS in the adapter and report the octets as they
  sit in it (provenance `Original`), or leave that field undeclared: an undeclared field is not compared, and a name
  that the adapter encodes again from a parsed value is `Reencoded`.
- If `Verify` needs a shim, such as a stub parent certificate built around the issuer's key, say so in the handshake
  `build` string, so that a reader of a verify difference knows what ran.
- If the library always runs policy processing, there is no feature for that yet. Do not declare `PolicyCheck`, which
  says that the target takes the policy items of a path request, and expect path findings about policies that are the
  library's behaviour and not an adapter fault.

## An adapter in Rust

Depend on the contract crate and implement `Adapter`:

```toml
[dependencies]
certfuzz-adapter = "0.2"
```

```rust
impl Adapter for ToyParser {
    fn handshake(&self) -> Handshake {
        let mut capabilities = Capabilities::default();
        capabilities.ops.insert(Op::Parse);
        Handshake {
            contract_version: CONTRACT_VERSION,
            name: self.name.to_owned(),
            version: "0".to_owned(),
            build: String::new(),
            capabilities,
        }
    }

    fn run(&mut self, batch: &[Request<'_>], out: &mut Vec<Verdict>) {
        // One verdict per request: Accept(Response::Parsed(..)), Reject(..),
        // or Unsupported(..) for an operation it did not declare.
    }
}
```

The whole toy parser, which accepts what certfuzz's reader judges DER, or with `lenient` any SEQUENCE, is in
[crates/certfuzz/examples/tutorial.rs](../crates/certfuzz/examples/tutorial.rs) (step 6), which `cargo test` runs. The
real adapters are worked examples:

| Adapter | Shows |
|---|---|
| `adapters/rust/x509-parser` | parse and verify, the field view (`view.rs`), mapping a library error to a reject class (`reject.rs`), declared features |
| `adapters/rust/webpki` | the path operation, with the validation context mapped to the library's options |
| `adapters/rust/x509-cert` | an adapter for a library that has no verifier of its own |

Each has tests that run it through `certfuzz::driver::InProcess`, which also turns a panic in your library into a crash
outcome instead of ending the run (`adapters/rust/x509-parser/tests/driver.rs` is the smallest).

### Run it against the others

In your own code, wrap each adapter in `diff::Driver` (step 6 of the example file shows the wrapper) and give them to
`Differential`:

```rust
let mut diff = Differential::new(vec![target("strict", false), target("lenient", true)]);
let report = diff.run_profile(&profile, &pool, 0, 300);
for (key, group) in report.divergences() {
    println!("{key:?}: {} findings", group.count);
}
```

`Differential::run_chain_profile` runs the path differential. [tutorial.md](tutorial.md) explains the generator side.

With `certfuzz-run`, in a checkout of this repository: add your adapter crate as a path dependency of
`adapters/rust/runner/Cargo.toml` and one line to `factories()` in `adapters/rust/runner/src/lib.rs`:

```rust
Box::new(|| Box::new(MyAdapter)),
```

The runner then lists it and runs it with the other Rust targets:

```console
$ cargo run --release --manifest-path adapters/rust/Cargo.toml -p certfuzz-run -- targets
$ cargo run --release --manifest-path adapters/rust/Cargo.toml -p certfuzz-run -- run --seed 1 --cases 20
```

The build goes to `adapters/rust/target`, or to `CARGO_TARGET_DIR` if that is set; the first build compiles the C code
under the Rust targets, so point it at a directory with room.

If the adapter declares `Path`, also run the chain profile and read its causes: `certfuzz-run run --profile chain --seed
1 --cases 20 --causes-out chain-causes.json --format json` lists, in `triage.causes[]` and in
`sections.unexplained.list`, the path results that neither the expectation nor the model of the path builder explains. A
`path-unexplained` cause is usually a path feature that the declaration gets wrong, so go through the path features of
section 6.5 of the protocol (`PeerNameDns`, `PeerNameIp`, `PeerNameEmail`, `PurposeCheck`, `PurposeOid`,
`KeyUsageCheck`, `MaxDepth`, `PolicyCheck`, the five `NameConstraints` kinds, `ChecksAnchorValidity`,
`ChecksAnchorBasicConstraints`, `AnchorOfferedAsIntermediate`, `CaCertAsAnchor`, `BacktrackingPathBuilder`,
`ReportsChain` and `AkidIssuerMatching`) and decide each from what the library documents or does, not from what makes a
cause go away.

The rest of the work, such as keeping a causes file and shrinking a new finding, is the same as for the built-in
targets: see [getting-started.md](getting-started.md).

## A worker in any language

A library that is not written in Rust runs as a worker process: a program that reads requests from standard input and
writes verdicts to standard output, framed as the protocol says. The protocol is written to be implemented from the
text: [spec/adapter-protocol.md](../spec/adapter-protocol.md) has the framing, the messages, every id, worked byte
examples (section 8) and what a worker must do (section 9). [driver.md](driver.md) says what the driver does with a
worker: deadlines, crashes, memory limits and core dumps.

Two shortcuts exist:

- C and C++: write a shim against `adapters/c/include/certfuzz_adapter.h`, a table of functions for the handshake and
  each operation, and let the generic worker in `adapters/c/worker` do the framing. `adapters/c/dummy/shim.c` is the
  smallest shim; `adapters/c/openssl/shim.c` and `adapters/c/common/ossl.c` wrap a real library.
  [adapters/c/README.md](../adapters/c/README.md) describes how the worker is built and tested.
- JVM: implement `certfuzz.worker.Adapter` (`adapters/java/worker`); `adapters/java/dummy` is the smallest adapter and
  `adapters/java/bc` wraps BouncyCastle. [adapters/java/README.md](../adapters/java/README.md) has the details.

`crates/certfuzz/tests/bin/worker.rs` is a worker written in Rust that misbehaves on request, and
`crates/certfuzz/tests/subprocess.rs` shows how to start one with `certfuzz::driver::Subprocess`.

To run a worker next to the other targets, give the runner `--worker NAME=PATH` (repeatable, on `run`, `replay` and
`targets`): no source edit is needed. `NAME` is lower case letters, digits, `.`, `_` and `-` (starting with a letter or
digit), is not the name of a group, a built-in target or a Rust adapter, and must be the `name` in the worker's
handshake, which is the name that reports and causes files use: pick such a name for your worker (`my-lib`, not `My
Lib`) and pass it as `NAME`. `PATH` is an executable file, started with the argument `--no-core-dumps` (spec section 9);
a wrapper script must pass `"$@"` on. Its capabilities come from its handshake. A registered worker runs only when
`--targets` names it, or `workers` (all registered workers) or `all`; the default is the Rust targets, so a smoke run is
`certfuzz-run run --worker NAME=PATH --targets rust,NAME --seed 1 --cases 20`. Replay files hold no targets, so
`certfuzz-run replay FILE` needs the same `--worker` and `--targets` flags; the text report says so and the JSON report
has `run.workers`.

Workers that ship in this repository are different: the C workers are the libraries of `C_LIBS` in
`adapters/rust/runner/src/lib.rs`, built to `target/c/<lib>/plain/certfuzz-worker` (or
`<DIR>/<lib>/plain/certfuzz-worker` with `--c-workers DIR`), and the JVM flavours are `JAVA_LIBS`. To add one, add its
name to the list and build the worker to that path; `plan` in the same file then selects it with `--targets NAME`.
The lists are fixed-size arrays; the `--targets` usage text is generated from them, so after changing one the
`cli_docs` test fails until [cli.md](cli.md) is regenerated (see DEVELOPMENT.md). Every `JAVA_LIBS` entry also gets a
`<lib>+received-tbs` target, which `java_targets()` starts with the argument `--verify=received-tbs`; only the
BouncyCastle worker knows it, so a worker for another JVM library must accept it (declaring Verify alone) or
`java_targets()` must be changed so that the library has no such sibling.

In your own code, `Subprocess::spawn(Command::new(path), limits)` wrapped in `SubprocessDriver` (same file) gives a
`diff::Driver` for `Differential`.
