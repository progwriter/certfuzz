# Tutorial

The code below is from [crates/certfuzz/examples/tutorial.rs](../crates/certfuzz/examples/tutorial.rs), which
`cargo test` runs; when this text and the file disagree, the file is right. Run it with
`cargo run -p certfuzz --example tutorial`. [how-it-works.md](how-it-works.md) explains the ideas with diagrams.

This page is about the Rust library. If you do not use Rust, `certfuzz emit` writes generated certificates to files
that any test suite can read (see [cli.md](cli.md) and [formats.md](formats.md)). To run your library against others,
see [test-your-library.md](test-your-library.md).

## Setup

The default features give Ed25519 keys; `ec`, `rsa`, `ml-dsa` and `dsa` add the other families.

```toml
[dev-dependencies]
certfuzz = { version = "0.2", features = ["ec"] }
```

The output shown on this page is the output of certfuzz 0.2.0, which `cargo run -p certfuzz --example tutorial` prints
in a checkout of that version; another version can print other numbers, because generation changes between versions.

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
seed 0: 828 bytes of DER
  pki.name.email-without-rfc822-name (ValidDer) breaks ["https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.6"]
  pki.san.uri-not-ia5 (InvalidBer) breaks ["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6"]
seed 1: 960 bytes of DER
  pki.serial.non-positive (ValidDer) breaks ["https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.2"]
seed 2: 1410 bytes of DER
  asn1.bit-string.constructed (BerNotDer) breaks [".duvet/specifications/itu/x690.md#10-2"]
  asn1.bit-string.unused-in-non-final-segment (InvalidBer) breaks [".duvet/specifications/itu/x690.md#8-6-4"]
  pki.signature.stale (ValidDer) breaks ["https://www.rfc-editor.org/rfc/rfc5280#section-4.1.1.3"]
seed 3: 1109 bytes of DER
  pki.version.unknown (ValidDer) breaks ["https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.1"]
  pki.version.not-v3-with-extensions (ValidDer) breaks ["https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.1"]
```

`case.der` is the certificate. A label names what was broken, what the bytes still are (`kind`) and the clause of the
rule. Seed 2 changed a node after signing, so it also carries `pki.signature.stale`.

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
seed 0: generated ["pki.name.email-without-rfc822-name", "pki.san.uri-not-ia5"], reader saw [], verdict Der
```

The reader judges framing and the universal DER rules, not the content of a field, so it sees neither of this seed's
labels: `pki.name.email-without-rfc822-name` is about the names in the certificate and `pki.san.uri-not-ia5` is about
the characters of a string. It finds no deviation and calls the encoding DER.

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
failed after 3 cases; shrunk from 2436 to 300 choices: invalid BER: asn1.length.indefinite-primitive
```

The shrinker keeps a smaller case only if it fails with the same `origin`. A real property would be something like
"my parser accepts every conforming certificate" (with `Violations::Never`).

## 5. Generate a chain

```rust
let profile = ChainProfile::new(vec![KeyKind::Ed25519])?;
let case = profile.generate(&mut TestCase::random(3, Budget::default()), pool)?;
```

```
6 certificates, leaf 2, anchors [4], time 2279635566, expected Unreachable([Label { id: "pki.chain.not-yet-valid", clause: ["https://www.rfc-editor.org/rfc/rfc5280#section-6.1.3"], kind: ValidDer, visibility: Schema }])
```

`case.certs` holds the DER, and `case.leaf`, `case.intermediates` and `case.anchors` index into it. `case.context`
has the time, purpose, peer name, depth and policy inputs. `case.expected` is `Reachable(path)` or
`Unreachable(labels)`, where the labels say what blocks every path. `ChainProfile::from_config` takes the runner's
configuration strings.

To run a differential over your own adapters, see [test-your-library.md](test-your-library.md).
