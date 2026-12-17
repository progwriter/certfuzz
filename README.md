# certfuzz

certfuzz generates X.509 certificates and chains from a seed, optionally breaking one rule of RFC 5280, the CA/Browser
Forum Baseline Requirements or DER, and labels each case with the clause it breaks. It runs the cases through several
X.509 implementations and reports where they disagree, with a record that replays each case.

## Status

Version 0.1.0: experimental. The APIs, the formats and the adapter protocol change without notice. Most
of the code and documentation was written by AI agents and reviewed by a human, so expect bugs, including in the
labels and the expected results. A run that finds nothing proves nothing. Reproduce a finding outside certfuzz before
reporting it, and follow [SECURITY.md](SECURITY.md) for anything that may be a vulnerability.

## Targets

| Target | Transport | Operations |
|---|---|---|
| x509-parser 0.18.1 | Rust, in process | parse, verify |
| x509-cert 0.3.1, with certfuzz's own verify | Rust, in process | parse, verify |
| rustls-webpki 0.103.17 | Rust, in process | parse, verify, path |
| AWS-LC 5.15.0, 5.12.0 and FIPS 3.6.0 | C worker | parse, verify, path |
| OpenSSL 3.5.9 | C worker | parse, verify, path |
| BoringSSL 0.20261105.0 | C worker | parse, verify, path |
| BouncyCastle bc-fips 2.0.0 and bcprov 1.87 | JVM worker | parse, verify, path |

The C libraries and the jars are downloaded at pinned versions and hashes and built locally.

## Quick start

Requires git and rustup; the pinned toolchain installs itself on first use.

```
cargo test --workspace --all-features

# Parse and verify differential over the Rust adapters
cargo run --release --manifest-path adapters/rust/Cargo.toml -p certfuzz-run -- \
    run --profile rfc5280 --kind rsa-2048 --violations random --seed 1 --cases 1000

# Add the C and JVM targets (network access once; cmake, ninja, perl, make, a C compiler, JDK 21)
cargo xtask fetch-c-libs && cargo xtask build-c-adapters
cargo xtask fetch-java-libs && cargo xtask build-java-adapters

# Path validation differential over every target that supports it
cargo run --release --manifest-path adapters/rust/Cargo.toml -p certfuzz-run -- \
    run --profile chain --kind ecdsa-p256 --targets all --seed 1 --cases 500

# Keep the causes of a run, then report only what is new in a later one:
# exit status 1 if a cause is new, 0 if not, 2 on any error
... --causes-out causes.json
... --suppress causes.json
# ... and shrink the example of each new cause to the smallest case that still raises it (cases go to DIR)
... --suppress causes.json --shrink --der-out DIR
```

## Cases for your own test suite

`certfuzz emit` writes generated certificates to a directory, so that a test suite in any language can read them
without running certfuzz again. `certfuzz explain` says what a case, or a rule, is.

```
cargo run --release -p certfuzz -- emit --profile rfc5280 --seed 1 --cases 100 --out cases
cargo run --release -p certfuzz -- explain cases/000007.replay
cargo run --release -p certfuzz -- explain --row pki.version.unknown --format json
```

`emit` takes the profile, key kind, violations, seed and case count of `certfuzz-run run`, and case `i` is case `i` of
that run. It creates `--out` if it is missing and refuses a directory that has anything in it. For each case it
writes `NNNNNN.der`, `NNNNNN.pem`, `NNNNNN.issuer.der` (the SubjectPublicKeyInfo of the key that signed it, which a
verifier is given), `NNNNNN.replay` (the replay file that `explain` and `certfuzz-run replay` read) and
`NNNNNN.json`. Output is a function of the arguments and the certfuzz version. Path profiles (`chain`, `br-chain`,
`bettertls`, `limbo`) and `corpus` are not emitted; `certfuzz-run` runs them.

At most 1,000,000 cases are written. `--out` may not be a symbolic link. If a write fails, the command stops with exit
status 2 and the files already written stay.

The JSON of a case is `format` 1, and a later version of certfuzz may add fields to it but not change these:

| Field | Meaning |
|---|---|
| `format`, `certfuzz_version` | the version of this JSON and of certfuzz |
| `index`, `seed` | the number of the case and its seed (`--seed` plus the index) |
| `profile`, `pool_seed` | the profile configuration and the seed of its key pool, which with the choices name the case |
| `subject_kind`, `issuer_kind` | the key kinds of the certificate and of its signer |
| `violation` | the id of the catalog entry or encoding deviation that was applied, or null |
| `choices` | the number of choices that the replay file holds |
| `labels` | every rule the certificate breaks: `id` and `path`, the child indexes from the Certificate to the node |
| `rows` | one per rule (`conforming` when there is none): `id`, `level` (`must`, `should`, `encoding`, `stimulus`; null for `conforming`), `party` (`issuer`, `relying-party`, `both`; null), `clause`, `expect` and `relaxed` |
| `clause` | where the rule is stated: an RFC section URL, or `.duvet/specifications/...` with the clause number |
| `expect` (of a row) | what a conforming target answers by the table, as `parse`, `verify` and `path`, each `{verdict, feature}` with the verdict `accept`, `reject` or `either`, the names that the report of `certfuzz-run` uses |
| `relaxed` | true when a parse may accept the case though this row expects a reject (or a reject by a target that has a feature): the case is a deviation in the value of an extension that targets need not recognise (RFC 5280 4.2). It is false for a row that expects no more than `either` anyway |
| `expect` (of the case) | what a conforming target answers to the case as a whole, in the form of a row's `expect`: `reject` if any row, after relaxing, expects a reject; `accept` if all expect an accept; otherwise `either`, with the `feature` of a row that has one (the violation table has at most one feature, and a test says so). It does not say that a target without a feature in `excused_without` may reject an accepted case; that list does |
| `excused_without` | the features, sorted, that a target must declare for a reject of this case to count: a target that lacks one (`policy-extensions`, for a case with a critical policy extension) may reject it and `certfuzz-run` excuses the reject, so an `accept` in `expect` is not a promise to such a target. Empty when nothing is excused |
| `files`, `replay` | the file names of the case (`issuer_der` is null when there is no issuer key to give), and the text of the replay file |

With `--format json`, `emit` prints `{format, out, cases: [{index, files, violation}], skipped}` instead of its one
summary line; `skipped` lists the indexes for which the profile made no case.

`explain FILE` generates the case again (the file is at most 1 MiB) and prints the same description (`--format json`:
the fields above without `index`, `seed`, `files` and `replay`, plus `command` and `input: {kind: "replay", file}`).
`explain --row ID` describes a row of the violation table:
`{format, command, input: {kind: "row", id}, row, triggers}`, where `row` is as in `rows` (without `relaxed`) and
`triggers` says how a case gets the label. The two forms are separate, so a file named like a row is never taken for
one. Both cite the clause and do not quote its text yet. A replay of a chain, limbo or corpus case is refused: use
`certfuzz-run replay`.

[docs/tutorial.md](docs/tutorial.md) shows the library API, [docs/how-it-works.md](docs/how-it-works.md) explains
generation, labels and the Duvet annotations, [DEVELOPMENT.md](DEVELOPMENT.md) covers the checks and the runner, and
[ROADMAP.md](ROADMAP.md) lists what is done and planned.

## Related work

| Approach | Examples | Inputs | Oracle |
|---|---|---|---|
| Differential testing with mutated or recombined certificates | [Frankencert](https://doi.org/10.1109/SP.2014.15) (S&P 2014), [mucert](https://doi.org/10.1145/2786805.2786835) (FSE 2015), [RFCcert](https://doi.org/10.1145/3180155.3180226) (ICSE 2018), [NEZHA](https://doi.org/10.1109/SP.2017.27) (S&P 2017) | real certificates, recombined or mutated; RFC-derived rules (RFCcert); bytes (NEZHA) | disagreement between implementations |
| Symbolic execution | [SymCerts](https://doi.org/10.1109/SP.2017.40) (S&P 2017) | symbolic certificate fields | cross-checked path constraints |
| Curated test suites | [x509-limbo](https://github.com/C2SP/x509-limbo), [BetterTLS](https://github.com/Netflix/bettertls), [NIST PKITS](https://csrc.nist.gov/projects/pki-testing) | fixed, hand-written or generated cases | expected result per case |
| Formally verified or specification-based validators | [Verdict](https://github.com/secure-foundations/verdict) (USENIX Security 2025), [ARMOR](https://github.com/joyantaDebnath/ARMOR) (S&P 2024), [CERES](https://github.com/joyantaDebnath/CERES) (CCS 2021), [Hammurabi](https://github.com/semaj/hammurabi) (CCS 2022) | real and generated chains | the verified or logical specification |
| Linters | [zlint](https://github.com/zmap/zlint), [pkilint](https://github.com/digicert/pkilint), [certlint](https://github.com/certlint/certlint) | one certificate | rule set |
| Coverage-guided fuzzing | in-tree harnesses of OpenSSL and BoringSSL on [OSS-Fuzz](https://github.com/google/oss-fuzz) | bytes, or protobuf-described DER ([asn1-pdu](https://github.com/google/fuzzing/tree/master/proto/asn1-pdu)) | crashes and sanitizer reports, one library at a time |

certfuzz borrows from several of these. Its engine follows
[Hypothesis](https://github.com/HypothesisWorks/hypothesis) in shrinking the choice sequence instead of the value
(no code was taken). Its chains are BetterTLS's trust graphs, with reachability as the expected result, and its
validation context has x509-limbo's shape, and it runs the x509-limbo testcases that a path request can express
as external cases. Like Frankencert, mucert and NEZHA, it uses implementations as each other's
oracle, and like RFCcert it ties violations to RFC clauses.

It differs from them in a few ways:

- cases are generated from a model instead of mutated from real certificates, so every field and encoding is
  controlled, at the cost of the variety of real certificates;
- an encoding deviation inside the TBS keeps a valid signature, because the signature is computed over the emitted
  bytes;
- findings are grouped by the labels of their cases;
- the validation context is drawn with the chain from the same seed;
- a target that does not support an algorithm or feature is not counted as rejecting it;
- path divergences are checked against a model of each library's path builder.

certfuzz has no verified component, does not use coverage guidance, generates no CRLs, imports no real certificates, and
has a hand-written violation catalog. None of its findings has been confirmed upstream as a bug, and it has not been
measured against any of the tools above.

## Licence and contributing

Apache License 2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE). The specification texts in `.duvet/specifications/`
keep their own terms, listed in NOTICE. Read [AGENTS.md](AGENTS.md) before changing anything; its rules apply to human
and AI contributors alike.
