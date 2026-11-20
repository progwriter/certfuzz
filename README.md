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

## Security

See [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
