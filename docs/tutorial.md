# Tutorial

The code below is from [crates/certfuzz/examples/tutorial.rs](../crates/certfuzz/examples/tutorial.rs), which
`cargo test` runs; when this text and the file disagree, the file is right. Run it with
`cargo run -p certfuzz --example tutorial`. [how-it-works.md](how-it-works.md) explains the ideas with diagrams.

## Setup

certfuzz is not on crates.io. The default features give Ed25519 keys; `ec`, `rsa`, `ml-dsa` and `dsa` add the other
families.

```toml
[dev-dependencies]
certfuzz = { git = "https://github.com/progwriter/certfuzz", features = ["ec"] }
certfuzz-adapter = { git = "https://github.com/progwriter/certfuzz" }
```

A `KeyPool` derives every key from one seed, and a `Profile` decides what the certificates look like:

```rust
let pool = KeyPool::new(1);
let profile = Rfc5280::new(KeyKind::Ed25519).with_violations(Violations::Random);
```

Under `Violations::Random`, a third of the cases conform, a third break one rule of the profile and a third carry one
encoding deviation. `Violations::Never` gives only conforming certificates, and `Violations::Entry(n)` forces one
entry. `BrLeaf`, `BrIntermediate` and `BrRoot` are the Baseline Requirements profiles.

## 1. Generate a certificate

```rust
let mut tc = TestCase::random(seed, Budget::default());
let case = profile.generate(&mut tc, pool)?;
for (_, label) in &case.labels {
    println!("{} ({:?}) breaks {:?}", label.id, label.kind, label.clause);
}
```

```
seed 0: 493 bytes of DER
  asn1.constructed-bit.mismatch (InvalidBer) breaks [".duvet/specifications/itu/x690.md#8-1-2-5"]
  pki.signature.stale (ValidDer) breaks ["https://www.rfc-editor.org/rfc/rfc5280#section-4.1.1.3"]
seed 1: 762 bytes of DER
  pki.san.uri-not-ia5 (InvalidBer) breaks ["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6"]
seed 2: 773 bytes of DER
  conforming: no labels
seed 3: 350 bytes of DER
  pki.san.not-critical-with-empty-subject (ValidDer) breaks ["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6"]
```

`case.der` is the certificate. A label names what was broken, what the bytes still are (`kind`) and the clause of the
rule. Seed 0 changed a node after signing, so it also carries `pki.signature.stale`.

## 2. Replay a case

A case stores its choices. Replaying them gives the same bytes:

```rust
let mut tc = TestCase::replay(first.choices.clone(), Tail::Simplest, Budget::default());
let again = profile.generate(&mut tc, pool)?;
assert_eq!(first.der, again.der);
```

The profile configuration (`case.profile`), the pool seed (`case.pool_seed`) and the choices are the whole case.
`engine::encode_text` and `engine::encode_binary` save the choices, and `parse_text` and `decode_binary` load them.

## 3. Read the bytes back

`asn1::parse` reports each deviation it finds instead of failing:

```rust
let parsed = parse(&case.der, Limits::default())?;
let facts: Vec<_> = parsed.nodes().iter().flat_map(|n| &n.facts).map(|l| l.id).collect();
let verdict = parsed.framing_and_universal_der_verdict(); // Der, NotDer or Unjudged
```

```
seed 0: generated ["asn1.constructed-bit.mismatch", "pki.signature.stale"],
        reader saw ["asn1.constructed-bit.mismatch", "asn1.form.wrong-for-type"], verdict NotDer
```

The reader finds the encoding label in the bytes, plus a consequence the generator did not name. It cannot see
`pki.signature.stale`, which depends on how the case was made.

## 4. Write a property test

`engine::run` runs a property over a generator and shrinks the first failure. This property is false on purpose:

```rust
let cfg = RunConfig { seed: 1, max_cases: 500, ..RunConfig::default() };
let report = run(
    &cfg,
    &|tc: &mut TestCase| profile.generate(tc, pool),
    |case| match case.labels.iter().find(|(_, l)| l.kind == LabelKind::InvalidBer) {
        Some((_, l)) => Err(Failure {
            message: format!("invalid BER: {}", l.id),
            origin: "invalid-ber".to_owned(),
        }),
        None => Ok(()),
    },
);
```

```
failed after 4 cases; shrunk from 849 to 156 choices: invalid BER: pki.san.dns-not-ia5
```

The shrinker keeps a smaller case only if it fails with the same `origin`. A real property would be something like
"my parser accepts every conforming certificate" (with `Violations::Never`).

## 5. Generate a chain

```rust
let profile = ChainProfile::new(vec![KeyKind::Ed25519])?;
let case = profile.generate(&mut TestCase::random(3, Budget::default()), pool)?;
```

```
6 certificates, leaf 0, anchors [4], time 2283091566, expected Reachable([0, 1, 3, 2, 5, 4])
```

`case.certs` holds the DER, and `case.leaf`, `case.intermediates` and `case.anchors` index into it. `case.context`
has the time, purpose, peer name, depth and policy inputs. `case.expected` is `Reachable(path)` or
`Unreachable(labels)`, where the labels say what blocks every path. `ChainProfile::from_config` takes the runner's
configuration strings.

## 6. Run a differential over your own adapters

A target implements `certfuzz_adapter::Adapter`: a handshake that declares what it supports, and `run`, which answers a
batch of requests. This toy parser accepts what certfuzz's reader judges DER, or with `lenient` any SEQUENCE:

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

The differential never asks for an operation, algorithm or feature a target did not declare. Wrap each adapter in a
`diff::Driver` (the example file shows how), then:

```rust
let mut diff = Differential::new(vec![target("strict", false), target("lenient", true)]);
let report = diff.run_profile(&profile, &pool, 0, 300);
for (key, group) in report.divergences() {
    println!("{key:?}: {} findings", group.count);
}
```

```
34 groups of divergences
  GroupKey { kind: Split(Parse), labels: ["asn1.bit-string.constructed"] }: 4 findings
  GroupKey { kind: Split(Parse), labels: ["asn1.bit-string.unused-over-7"] }: 2 findings
  GroupKey { kind: Split(Parse), labels: ["asn1.boolean.non-ff-true"] }: 1 findings
```

Each group has an example finding with a replay record. `Differential::run_chain_profile` runs the path differential.
C and JVM targets run as worker processes instead; see [adapters/c](../adapters/c/README.md) and
[adapters/java](../adapters/java/README.md).

## 7. The command-line runner

`certfuzz-rust` runs the same differentials over the targets in this repository:

```
R="cargo run --release --manifest-path adapters/rust/Cargo.toml -p certfuzz-rust --"
$R --profile rfc5280 --kind ecdsa-p256 --violations random --seed 1 --cases 1000 --der-out OUT
$R --replay OUT/003.replay
```

[DEVELOPMENT.md](../DEVELOPMENT.md) covers building the C and JVM targets and the runner's options.
