# Tutorial

This walks through using certfuzz as a library: generating certificates and chains, reading their labels, replaying
and shrinking cases, and running a differential over your own adapters. Then it shows the command-line runner over
the real targets. [how-it-works.md](how-it-works.md) explains the ideas behind each step with diagrams.

All the library code below is in [crates/certfuzz/examples/tutorial.rs](../crates/certfuzz/examples/tutorial.rs),
which `cargo test` runs, so it stays in step with the API. Run it yourself with:

```
cargo run -p certfuzz --example tutorial
```

The outputs shown come from that run. certfuzz is unreleased and its API changes often; the example file is the
reference when this text and the code disagree.

## Setup

certfuzz is not on crates.io. Depend on it by path or git; the default features give Ed25519 keys, and `ec`, `rsa`,
`ml-dsa` and `dsa` add the other families:

```toml
[dev-dependencies]
certfuzz = { git = "https://github.com/progwriter/certfuzz", features = ["ec"] }
certfuzz-adapter = { git = "https://github.com/progwriter/certfuzz" }
```

Two objects appear everywhere: a `KeyPool`, which derives every key from one seed, and a `Profile`, which decides what
certificates look like and which rules they are judged by.

```rust
let pool = KeyPool::new(1);
let profile = Rfc5280::new(KeyKind::Ed25519).with_violations(Violations::Random);
```

`Violations::Random` makes a third of the cases conforming, a third break one rule of the profile's catalog and a third
carry one encoding deviation. `Violations::Never` gives only conforming certificates, and `Violations::Entry(n)` forces
one entry. The Baseline Requirements profiles are `BrLeaf`, `BrIntermediate` and `BrRoot`.

## 1. Generate a certificate and read its labels

A `TestCase` is the source of every choice a generator makes. `TestCase::random` seeds it:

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

`case.der` is the certificate. Each label says what was broken on purpose, what the bytes still are (`kind`) and which
clause the rule comes from. Seed 0 changed a node after signing, so it also carries `pki.signature.stale`. An empty label
list means the certificate conforms to the profile.

## 2. Replay a case from its choices

A `Case` stores the choices it was made from, not a seed. Replaying them gives the same certificate, byte for byte:

```rust
let mut tc = TestCase::replay(first.choices.clone(), Tail::Simplest, Budget::default());
let again = profile.generate(&mut tc, pool)?;
assert_eq!(first.der, again.der);
```

This is what makes a finding reproducible: the profile configuration (`case.profile`), the pool seed
(`case.pool_seed`) and the choices are the whole case. `engine::encode_text` and `engine::encode_binary` write choices
to disk, and `parse_text` and `decode_binary` read them back.

## 3. Read the bytes back

`asn1::parse` is a tolerant reader: instead of failing on BER or malformed input, it frames what it can and reports
each deviation it sees as a fact.

```rust
let parsed = parse(&case.der, Limits::default())?;
let facts: Vec<_> = parsed.nodes().iter().flat_map(|n| &n.facts).map(|l| l.id).collect();
let verdict = parsed.framing_and_universal_der_verdict(); // Der, NotDer or Unjudged
```

```
seed 0: generated ["asn1.constructed-bit.mismatch", "pki.signature.stale"],
        reader saw ["asn1.constructed-bit.mismatch", "asn1.form.wrong-for-type"], verdict NotDer
```

The reader recovers the encoding label from the bytes alone. It cannot see `pki.signature.stale`, which depends on how
the case was made; that is the difference between `Bytes` and `Schema` visibility. The reader can also report a
consequence the generator did not name (here, the wrong form for the type).

## 4. Write a property test and shrink a failure

`engine::run` runs a property over a generator, replays stored failures first, and shrinks the first failure it finds.
A generator is anything that draws from a `TestCase`, so a closure over the profile is one. The property below is
false on purpose, "no generated certificate is invalid BER", to show what a failure looks like:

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

`origin` is what makes two failures the same bug: the shrinker accepts a smaller case only if it fails with the same
origin. `report.failure` holds the shrunk choices and the original ones. In a real test, the property is something you
expect to hold of your code, for example "my parser accepts every conforming certificate" (generate with
`Violations::Never`) or "my parser rejects every certificate labelled `InvalidBer`".

## 5. Generate a chain

`ChainProfile` generates a certificate graph with a validation context and the result a correct validator should give:

```rust
let profile = ChainProfile::new(vec![KeyKind::Ed25519])?;
let case = profile.generate(&mut TestCase::random(3, Budget::default()), pool)?;
```

```
6 certificates, leaf 0, anchors [4], time 2283091566, expected Reachable([0, 1, 3, 2, 5, 4])
```

`case.certs` holds the DER of every certificate in the pool, `case.leaf`, `case.intermediates` and `case.anchors`
index into it, `case.context` holds the time, purpose, peer name, depth and policy inputs, and `case.expected` is
either `Reachable(path)` or `Unreachable(labels)` with the labels of what blocks every path. `ChainProfile` has
builders for the depth, the number of defects and graph extras, and BR certificates (`ChainProfile::br`), and
`ChainProfile::from_config` reads the same strings the runner takes (`chain;depth-max=8;defects-max=3;...`).

## 6. Run a differential over your own adapters

A target is anything that implements `certfuzz_adapter::Adapter`: a handshake that declares what it supports, and a
`run` that answers a batch of requests. This toy parser accepts what certfuzz's own reader judges DER; with `lenient`
it accepts any SEQUENCE:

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

Declare only what the target really does. An operation, algorithm or feature that is not declared is never asked for,
and is reported as unsupported rather than as a rejection. A real adapter also fills in a `FieldView` (serial, names,
validity, extensions) for the fields it declares, which the differential compares between targets.

The differential drives targets through `diff::Driver`. The in-process driver, which contains panics and reports them
as crashes, becomes one with a small wrapper (see the example file); then:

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

Findings are grouped by their kind and the case's labels, so the groups name what the two parsers disagree about.
Each group's `example` finding has a `Replay` record (profile configuration, pool seed, choices) that makes the case
again. `report.describe()` prints the whole report. For chains, `Differential::run_chain_profile` runs the path
differential.

A target written in C or for the JVM does not implement the Rust trait; it runs as a worker process that speaks the
[adapter protocol](../spec/adapter-protocol.md), with a generic worker and a small shim per library. See
[adapters/c](../adapters/c/README.md) and [adapters/java](../adapters/java/README.md).

## 7. The command-line runner

`certfuzz-rust` runs the same differentials over the targets in this repository (x509-parser, x509-cert,
rustls-webpki, AWS-LC, OpenSSL, BoringSSL and BouncyCastle):

```
R="cargo run --release --manifest-path adapters/rust/Cargo.toml -p certfuzz-rust --"
$R --profile rfc5280 --kind ecdsa-p256 --violations random --seed 1 --cases 1000 --der-out OUT
$R --replay OUT/003.replay
```

`--der-out` writes the DER and a replay file of each group's example, and `--replay` runs one again. The C and JVM
targets need building first (`cargo xtask fetch-c-libs`, `build-c-adapters`, `fetch-java-libs`,
`build-java-adapters`), and `--targets all` includes them. [DEVELOPMENT.md](../DEVELOPMENT.md) lists every option.

Before reporting a divergence upstream, reproduce it with the target's own tools outside certfuzz: the labels and
expectations are certfuzz's annotations, not a ruling on which implementation is right.
