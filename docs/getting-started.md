# Getting started

This page walks through the command line. You install the two command-line programs, run the built-in Rust targets
against each other, read the report, keep a list of known causes so that only new ones show up, and shrink and explain
one. It uses only the command line. For the Rust library see [tutorial.md](tutorial.md); to test your own library see
[test-your-library.md](test-your-library.md).

Everything below runs without a network after the install, and every command was run as written. Output is shortened
where it says so.

## Install

You need Rust 1.98 or newer and a C compiler: the crypto libraries under the Rust targets (aws-lc-sys and ring) compile
C code, so the first install takes a minute or two. `rustc --version` says which Rust you have. Below 1.98, run
`rustup update`, or put `+1.98` after `cargo` in the commands below (`cargo +1.98 install ...`), which uses that
toolchain for the build. The `rust-toolchain.toml` of the repository applies to neither form of `cargo install` below.
Install the generator, `certfuzz`, from crates.io and the runner, `certfuzz-run`, from the repository; `--locked` makes
the build use the dependency versions that were tested:

```console
$ cargo install --locked --git https://github.com/progwriter/certfuzz certfuzz-run
$ cargo install --locked certfuzz
```

`certfuzz-run` is not published to crates.io, so it comes from git and builds the main branch of the repository, which
can be ahead of the last release. `certfuzz` comes from crates.io; to get matching versions, install both from git, with
`cargo install --locked --git https://github.com/progwriter/certfuzz certfuzz` for the generator. Cargo puts the
programs in `~/.cargo/bin`. The default build of `certfuzz` makes Ed25519 keys only, and this page uses them;
`certfuzz-run` makes every key kind.

The runner starts with three targets that need nothing else: rustls-webpki, x509-parser and x509-cert with certfuzz's
own signature check. The C libraries (OpenSSL, AWS-LC, BoringSSL) and the BouncyCastle JVM targets are built from a
checkout; see [DEVELOPMENT.md](../DEVELOPMENT.md#c-and-java-targets). Everything here works the same with them
(`--targets all`).

```console
$ certfuzz-run targets
```

## Run a differential

`run` generates certificates from a seed, gives the same ones to every target and compares the answers. Case `i` of a
run is drawn from seed `--seed` plus `i`, so a run is a function of its arguments.

```console
$ certfuzz-run run --profile rfc5280 --seed 1 --cases 104 --causes-out causes.json
```

The report is on standard output. It starts with what each target did with the 104 certificates:

```text
profile rfc5280 kind ed25519 violations random seed 1: 104 cases (0 not generated)
targets:
  rustls-webpki                parse  accept 74 reject 30 skipped 0 ...
  rustls-webpki                verify accept 0 reject 0 skipped 104 ...
  x509-parser                  parse  accept 88 reject 16 skipped 0 ...
  x509-parser                  verify accept 78 reject 26 skipped 0 ...
  x509-cert+certfuzz-verify    parse  accept 66 reject 38 skipped 0 ...
  x509-cert+certfuzz-verify    verify accept 63 reject 41 skipped 0 ...
  ...
```

Output on this page is shortened with `...`: a line that is only `...` stands for omitted lines (a block without one at
the start or the end shows the first or last line of the output), and a line that ends in `...` stands for the rest of
that line. The text blocks are checked against the real output by the tests, which run
the commands.

Under `random`, a third of the certificates conform, a third break one rule of RFC 5280 and a third carry one encoding
deviation, and each case is labelled with the rule it breaks. webpki does not verify signatures this way, so its verify
line is all `skipped`: certfuzz never counts a request that a target did not declare as a reject.

Then come the groups where targets disagree, one per set of labels, after a line that counts them:

```text
...
divergences: 40 groups, 45 findings
...
```

A split is a case that some targets accept and others reject. Each group lists its `labels` (what was wrong with the
certificate), which targets answered alike, and an example that names the profile, the pool seed and the number of
choices that make the case, so that it can be generated again. A split is a lead, not a verdict: a library may be
lenient or strict on purpose, certfuzz's expectations may be wrong, and a finding needs to be reproduced outside
certfuzz before anyone relies on it. `certfuzz-run help run` and [cli.md](cli.md) list the other sections of the report,
and [how-it-works.md](how-it-works.md) explains labels and groups.

## Keep what you know, report what is new

`--causes-out` wrote `causes.json`: the causes of the run. A cause is one finding that gates a run: a target, an
operation, a rule and a flag. The flags that matter first are `rejects-benign` (a target rejected, alone, a certificate
that the rule says to accept) and `accepts-must-reject` (a target accepted one that the rule says to reject). Give the
file to a later run with `--suppress` and the report starts with only what is new. The exit status is 1 if a cause is
new, 0 if not and 2 for an error, so this works in a script or in CI.

```console
$ certfuzz-run run --profile rfc5280 --seed 1 --cases 104 --suppress causes.json
```

```text
new (0)
gone (0)
suppressed: 28 causes, 42 cases    reported: split 39 cells; explained/flagged path 0 findings
...
```

The same run has nothing new. Now run one more case, case 104 (the first 104 are the same as before), and shrink what
is new:

```console
$ certfuzz-run run --profile rfc5280 --seed 1 --cases 105 --suppress causes.json --shrink --der-out new  # exit 1
```

```text
new (2)
  x509-cert+certfuzz-verify parse conforming rejects-benign  1 case  example case 104
      shrunk: labels [none] -> [none]; choices 1924 -> 296; 2207 calls; budget; new-1.*
        rustls-webpki parse: accept (parsed)
        ...
        x509-parser parse: accept (parsed)
        ...
        x509-cert+certfuzz-verify parse: reject Time: malformed ASN.1 DER value for UTCTime at DER byte 59
        ...
  x509-cert+certfuzz-verify verify conforming rejects-benign  1 case  example case 104
      ...
```

The new causes are one case seen through two operations: a certificate that conforms (`conforming`), which x509-cert
rejects (`rejects-benign`). The case has a validity that ends in 1950, and the `der` crate that x509-cert is built on
documents that its `UtcTime` is "only supported for the years 1970-2049", so this is a documented limit and not a
bug. `--shrink` cut the choices that made the example from 1924 to 296 while keeping the cause, and `--der-out new`
wrote the shrunk case as `new/new-1.replay` and `new/new-1.der`, next to the examples of every other group.

## Explain a case

`certfuzz explain` says what a replay file contains: its profile, the labels and, for each rule, where the clause is
and what a conforming target does.

```console
$ certfuzz explain new/new-1.replay
```

```text
certfuzz ...
profile rfc5280;subject=ed25519;issuer=ed25519;violations=random
pool seed 1
keys: subject ed25519, issuer ed25519
choices: 296
violation applied: none
labels: none, the certificate conforms
what a conforming target does with this case: parse accept, verify accept, path accept
the rules, each as the table says:
  conforming: level -, binds -
    as the table says: parse accept, verify accept, path accept
```

To read about a rule on its own, for example one from a `labels:` line of the report:

```console
$ certfuzz explain --row pki.version.unknown
```

`certfuzz-run replay` runs the one case of a replay file again, through the same targets:

```console
$ certfuzz-run replay new/new-1.replay
```

## Cases for a test suite in another language

`certfuzz emit` writes generated certificates to a directory, so that a test suite in any language can read them without
running certfuzz again. It takes the profile, key kind, violations, seed and case count of `certfuzz-run run`, and case
`i` is case `i` of that run, so a finding of the runner can be found among the files.

```console
$ certfuzz emit --out cases --profile rfc5280 --seed 1 --cases 20
$ certfuzz explain cases/000007.replay
```

Each case is `NNNNNN.der`, `NNNNNN.pem`, `NNNNNN.issuer.der` (the key that signed it, which a verifier is given),
`NNNNNN.replay` and `NNNNNN.json`, which labels the certificate with the rules it breaks and what a conforming target
does with it; [formats.md](formats.md#case-files-of-certfuzz-emit) describes them. `--out` is created if it is missing
and must be empty. The files are a function of the arguments and the certfuzz version. The path profiles and `corpus`
are run by `certfuzz-run` and are not emitted; at most 1,000,000 cases are written.

For a test suite that wants only certificates that must be accepted, add `--violations never`: every case then
conforms. `--violations entry=N` makes every case break one rule: N counts the entries of the profile's catalog from 0,
and the encoding deviations follow the catalog, so an N past the catalog selects a deviation (the `violation` and
`labels` of a case say which rule N is). Only an N past both is refused, with the valid range. Some entries make no case
in a profile (on `rfc5280`, for example, 80, 99 and 100): each case is then listed under `skipped`, and the exit status
is still 0, so check that the run wrote files.

```console
$ certfuzz emit --out valid --profile rfc5280 --seed 1 --cases 20 --violations never
```

Names and validity dates are drawn at random, not copied from real certificates: the names are strings of random
characters and the dates are spread over decades, so a certificate may already have expired or may not be valid yet.
The expected outcomes in `NNNNNN.json` are for parsing and for the signature check, neither of which looks at the
clock; a test that validates a certificate against the current time has to fix that time or ignore time errors.

## Machine-readable output

`--format json` writes the whole report as one JSON document on standard output, with the exit status in
`exit_status`, and the new causes in `triage.classification.new`. The layout is in
[formats.md](formats.md#the-run-report).

```console
$ certfuzz-run run --profile rfc5280 --seed 1 --cases 105 --suppress causes.json --format json > report.json  # exit 1
```

## Agent skills

The `skills/` directory has three skills for coding agents that read the
[Agent Skills](https://agentskills.io) format, such as Claude Code. Each is a folder with one `SKILL.md` that tells the
agent which certfuzz commands to run and which fields of the JSON output to read.

| Skill | Use it to |
|---|---|
| `certfuzz-triage` | run `certfuzz-run`, keep known causes and explain new ones, locally |
| `certfuzz-add-target` | connect another X.509 library, in Rust or as a worker process |
| `certfuzz-emit-corpus` | write test certificates with expected outcomes for your own project |

From a checkout of this repository, copy or link the folder of a skill into `~/.claude/skills/` to use it in all your
projects, or into `<project>/.claude/skills/` to use it in one. The folder name must stay the skill name.

```sh
mkdir -p ~/.claude/skills
cp -r skills/certfuzz-triage ~/.claude/skills/certfuzz-triage
ln -s "$PWD/skills/certfuzz-emit-corpus" ~/.claude/skills/certfuzz-emit-corpus
```

```sh
mkdir -p ../my-project/.claude/skills
cp -r skills/certfuzz-add-target ../my-project/.claude/skills/certfuzz-add-target
```

Other agents take the same folders; see their documentation for where skills go. The skills tell the agent to keep
findings local: a difference between libraries may be a security issue.

## Where next

- [test-your-library.md](test-your-library.md): put your own library next to these targets.
- [cli.md](cli.md): every flag. [runner.md](runner.md): what each option and profile does, including the path
  profiles (`chain`, `br-chain`, `bettertls`, `limbo`) and the `corpus` profile. [formats.md](formats.md): the files.
- [how-it-works.md](how-it-works.md) explains generation, labels, causes and shrinking.
