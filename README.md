# certfuzz

certfuzz generates X.509 certificates and chains from a seed, optionally breaking one rule of RFC 5280, the CA/Browser
Forum Baseline Requirements or DER, and labels each case with the clause it breaks. It runs the cases through several
X.509 implementations and reports where they disagree, with a record that replays each case.

## Status

Version 0.2.0: experimental. The APIs, the formats and the adapter protocol change without notice. Most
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

## Try it

Needs Rust 1.98 or newer (`rustc --version` says which; below that, run `rustup update`, or put `+1.98` after `cargo` in
the install commands) and a C compiler (aws-lc-sys and ring compile C code, so the first install takes a minute or two).
The `rust-toolchain.toml` of the repository applies to neither `cargo install` form below. This installs the runner
(from git, because it is not published) and the generator (from crates.io), runs the three Rust targets against each
other on 104 generated certificates, keeps what it found, runs one more case and shrinks the new cause, and says what
the shrunk case is:

```console
$ cargo install --locked --git https://github.com/progwriter/certfuzz certfuzz-run
$ cargo install --locked certfuzz
$ certfuzz-run run --profile rfc5280 --seed 1 --cases 104 --causes-out causes.json
$ certfuzz-run run --profile rfc5280 --seed 1 --cases 105 --suppress causes.json --shrink --der-out new  # exit 1
$ certfuzz explain new/new-1.replay
```

A cause is one finding of a run that gates it: a target, an operation, a rule and a flag. `rejects-benign` means that a
target rejected, alone, a certificate that the rule says to accept; `accepts-must-reject` means that a target accepted
one that the rule says to reject. The exit status 1 above says that the second run found a cause that `causes.json`
did not list.

## Documentation

| To do this | Read |
|---|---|
| install certfuzz, run the differential, read and triage a report | [docs/getting-started.md](docs/getting-started.md) |
| test your own library against the others, in Rust or in any language | [docs/test-your-library.md](docs/test-your-library.md) |
| generate certificates from Rust code | [docs/tutorial.md](docs/tutorial.md) |
| generate certificates for a test suite in another language | [docs/getting-started.md](docs/getting-started.md#cases-for-a-test-suite-in-another-language) |
| let a coding agent triage, add a target or emit a corpus | [docs/getting-started.md](docs/getting-started.md#agent-skills) |
| look up a flag | [docs/cli.md](docs/cli.md) |
| look up a file or JSON format | [docs/formats.md](docs/formats.md) |
| know what an option or a profile does (path, limbo, corpus) | [docs/runner.md](docs/runner.md) |
| understand generation, labels, causes and shrinking | [docs/how-it-works.md](docs/how-it-works.md), [docs/traceability.md](docs/traceability.md) |
| write a worker for the adapter protocol | [spec/adapter-protocol.md](spec/adapter-protocol.md), [docs/driver.md](docs/driver.md) |
| build the C and JVM targets, run the checks, contribute | [DEVELOPMENT.md](DEVELOPMENT.md), [AGENTS.md](AGENTS.md), [ROADMAP.md](ROADMAP.md) |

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
