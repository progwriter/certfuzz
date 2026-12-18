# Command-line reference

The usage text of `certfuzz` and `certfuzz-run`, as `help` prints it. This page is generated: change the
usage text in the source and regenerate it with
`CERTFUZZ_UPDATE_CLI_DOCS=1 cargo test --manifest-path adapters/rust/Cargo.toml -p certfuzz-run --test cli_docs`.
The files that the commands read and write are described in [formats.md](formats.md), and the tasks in
[getting-started.md](getting-started.md) and [test-your-library.md](test-your-library.md).

## `certfuzz`

```text
usage: certfuzz <command> [flags]
commands:
  emit     write generated certificates (DER, PEM and a JSON description each) for another test suite
  explain  say what a replay file or a row of the violation table means
  help     certfuzz help [emit|explain] prints the usage of a command
`certfuzz <command> --help` is the same. Results go to stdout, every error to stderr with exit status 2.
To run the generated cases through the targets use `certfuzz-run`.
```

## `certfuzz emit`

```text
usage: certfuzz emit --out DIR [--profile rfc5280[;policy-critical=off]|br-leaf|br-intermediate|br-root] [--kind KEY_KIND] [--violations never|random|entry=N] [--seed N] [--cases N, at most 1000000] [--format text|json]
defaults: --profile rfc5280 --kind ed25519 --violations random --seed 0 --cases 100 --format text
Writes case i of `certfuzz-run run` with the same profile, kind, violations and seed, for i from 0 to N-1, to DIR
(created if missing; refused if it is not empty or is a symbolic link):
  NNNNNN.der         the certificate
  NNNNNN.pem         the same as PEM
  NNNNNN.issuer.der  the SubjectPublicKeyInfo of the key that signed it, as a verifier should be given it
  NNNNNN.replay      the replay file, which `certfuzz explain` and `certfuzz-run replay` read
  NNNNNN.json        what the case is: its labels, the rules they break and what a conforming target does
A seed for which the profile makes no case leaves a gap in the numbering and is noted on stderr. An error while
writing stops the command (exit status 2); the files already written stay. The output is a
function of the arguments and the version of certfuzz. KEY_KIND is a name such as ed25519, ecdsa-p256, rsa-2048.
Path profiles (chain, br-chain, bettertls, limbo) and corpus are not emitted: run them with `certfuzz-run`.
stdout is one summary line; --format json prints {format, out, cases: [{index, files, violation}], skipped} instead.
The JSON of a case is documented in docs/formats.md of the certfuzz repository.
```

## `certfuzz explain`

```text
usage: certfuzz explain FILE [--format text|json]
       certfuzz explain --row ID [--format text|json]
FILE is a replay file that `certfuzz emit` or `certfuzz-run run --der-out` wrote (at most 1 MiB): the case is
generated again and described: the certfuzz version, profile, key kinds, the violation applied, every label with
where it sits in the certificate, and for each rule it breaks its level, whom it binds, the clauses that state it and
what a conforming target answers to parse, verify and path, as the table says and for the case as a whole (a parse
may accept where a row expects a reject, for a deviation in the value of an extension that targets need not
recognise). --row ID describes a row of the violation table (pki.version.unknown, or conforming) the same way, with
how a case gets the label. The two forms are separate so that a file named like a row is never mistaken for one.
A replay of a chain, limbo or corpus case is not read here: use `certfuzz-run replay`. The clauses are cited by RFC
section or clause number; the text of the rule is not quoted yet. --format json prints the same as one JSON document
(format 1, fields are only added).
```

## `certfuzz-run`

```text
usage: certfuzz-run <command> [flags]
commands:
  run      generate cases (or read a corpus or the x509-limbo testcases) and report where the targets differ
  replay   run the one case of a replay file that `run --der-out` wrote
  targets  list the targets, one line each, with their version and build
  help     certfuzz-run help [run|replay|targets] prints the usage of a command
`certfuzz-run <command> --help` is the same. Every error goes to stderr with exit status 2.
```

## `certfuzz-run run`

```text
usage: certfuzz-run run [--profile rfc5280[;policy-critical=off]|br-leaf|br-intermediate|br-root|chain|br-chain|bettertls|chain;...|limbo|limbo;id=PREFIX|corpus] [--kind KEY_KIND] [--violations never|random|entry=N, parse and verify profiles only] [--seed N] [--cases N] [--show-choices] [--format text|json] [--der-out DIR] [--targets rust|c|java|workers|all|aws-lc|aws-lc-5.12|aws-lc-fips-3.6|openssl|boringssl|bc-fips|bc-fips+received-tbs|bcprov|bcprov+received-tbs,...] [--c-workers DIR] [--java-workers DIR] [--java PATH] [--worker NAME=PATH]... [--request-timeout SECS] [--memory-mib MIB] [--limbo FILE] [--corpus DIR] [--stats] [--matrix FILE] [--causes-out FILE] [--suppress FILE]... [--shrink [--shrink-calls N] [--shrink-secs S]]
defaults: --profile rfc5280 --kind ed25519 --violations random --seed 0 --cases 100 --targets rust --request-timeout 5 --memory-mib 1024
--shrink-calls 10000 --shrink-secs 60
--c-workers DIR holds <lib>/plain/certfuzz-worker (default: target/c of this repository); --java-workers DIR holds
<lib>/worker.args (default: target/java), started with --java (default: java on the PATH); a +received-tbs target is its
flavour's worker verifying over the received TBS (verify only); --worker NAME=PATH (repeatable) registers a program
in any language that speaks the adapter protocol (spec/adapter-protocol.md) as a target, started with the argument --no-core-dumps (spec section 9; a wrapper script must pass "$@" on):
NAME is lower case letters, digits, '.', '_' and '-', is not a built-in target or group, and must be the `name` in the
worker's handshake (the name that reports and causes files use), and PATH must be an executable file (it is made
absolute); a registered worker runs only if --targets names it, or `workers` (every registered worker) or `all`, and
`replay` needs the same --worker and --targets as the run; --memory-mib is the address-space
limit of a C worker or a --worker worker and the -Xmx of a JVM worker, 0 for none. --matrix FILE writes the results matrix of the run, parse
and verify or path (a count per violation, target and operation, with flags), as JSON. --causes-out FILE writes the
causes of the run (the flagged cells of the matrix that fail a run: target, operation, row, flag) as JSON; each
--suppress FILE (repeatable) reads such a file of an earlier run, the report then starts with the causes that no file
lists (new), those a file lists and the run did not produce (gone) and a count of the rest, and the exit status is 1
if any is new. Either flag makes the run compute the matrix. --shrink (it needs --suppress) shrinks the example of each
new cause to the smallest case (a chain, for a path cause) that still raises the same cause on that target alone, with
at most --shrink-calls replays and --shrink-secs seconds per cause; the report gives the labels and the number of
choices before and after, the calls and how the shrink ended, and what every target did with the shrunk case. --der-out
DIR gets new-<i>.replay, new-<i>.der and, for a verify cause, new-<i>.issuer.der; for a path cause it gets
new-<i>.replay, new-<i>.K.der for every certificate K of the chain's pool and new-<i>.case.txt (the leaf, intermediates,
anchors, context, expectation, labels per certificate and each target's answer). A target other than the cause's that
stands otherwise on the shrunk chain than on the example is reported as drifted. BetterTLS fixtures have no choices and
are reported as not shrunk. Causes that differ in the target only (the same example case, operation, row and flag) share
one shrink where its shrunk case raises them all (reused); a cause whose example no longer raises it is reported as not
reproduced and its example is written unshrunk.
KEY_KIND is a name such as ed25519, ecdsa-p256, ecdsa-p384, rsa-2048, ml-dsa-44, dsa-2048-256.
rfc5280;policy-critical=off draws no critical certificatePolicies, policyMappings, policyConstraints or inhibitAnyPolicy
in conforming certificates (a CA then has no policy controls), so that a target without policy processing (webpki) still
judges every other violation; without it about one conforming certificate in ten has one, and that target's reject of
it is expected, not a split (PolicyExtensions).
chain, br-chain and bettertls run the path differential with --kind for every key (bettertls: its 36 cases, --cases
is refused); chain;depth-max=N;defects-max=M;extras-max=E;kinds=a,b (chain;profile=br;... for BR) sets the limits, and
a trailing ;violations-max=V puts up to V single-certificate violations on the chain's certificates.
limbo runs the x509-limbo testcases of FILE (--limbo, default target/limbo/limbo.json, which `cargo xtask fetch-limbo`
downloads) through the path targets, those that can be asked (--cases, --kind and --seed are refused); limbo;id=PREFIX runs
those whose id starts with PREFIX. The report says how many testcases were skipped for each reason (CRLs, client
validation, a key usage or signature algorithm list, an extended key usage that is not one purpose, a feature
limbo marks as not runnable, a conflicting pair's other side, a validation time with a fraction of a second, an
unreadable testcase). A target that answers otherwise than the testcase expects is an unexplained divergence, and a cause whose row is the testcase id.
Limbo cases have no choices and are reported as not shrunk; `certfuzz-run replay` of an exported one reads the testcase again by id
and fails if its certificates are not those the replay file recorded (certs_sha256).
corpus runs the parse operation of the targets over every file directly in DIR (--corpus; --cases, --kind, --seed and
--violations are refused): each file is an input with no expectation, e.g. AWS-LC's fuzz/cert_corpus. A symlink (never
followed), a directory, a file over 1 MiB, a file that cannot be opened, is swapped for another between listing and
opening or grows past the bound, and a name that is not UTF-8 or has a control character are skipped and counted; more
than 10000 entries or 256 MiB of files is an error. The report counts what each target did and the inputs on which
targets split (some accept, others reject), by who accepted and who rejected, which never gate; a crash, timeout,
resource limit or contract violation of a target is a cause with the row corpus:NAME (--causes-out, --suppress; the
causes file has no key kind, and is meaningful for the directory it was made from). --der-out DIR (not DIR itself or
inside it) gets NAME.replay for the examples of every split group and of every failed target and flag (ten each),
holding the path of the file and the sha256 of the bytes that ran; `certfuzz-run replay` reads it and refuses a file
that has changed. A corpus run never shrinks.
--format json writes the whole report as one JSON document on stdout instead of the text (see docs/formats.md of the
certfuzz repository); diagnostics stay on stderr.
Exit status: 0; 1 if --suppress was given and the run has a new cause; 2 for a usage error or any other error (an
unreadable or refused file, a target or configuration that does not start).
```

## `certfuzz-run replay`

```text
usage: certfuzz-run replay FILE [--targets LIST] [--c-workers DIR] [--java-workers DIR] [--java PATH] [--worker NAME=PATH]... [--request-timeout SECS] [--memory-mib MIB] [--limbo FILE] [--show-choices] [--format text|json] [--der-out DIR] [--stats] [--matrix FILE] [--causes-out FILE] [--suppress FILE]...
FILE is a replay file (NNN.replay, new-<i>.replay or NAME.replay) that `run --der-out DIR` wrote: it names the profile,
the pool seed and the choices of a generated case, the id of an x509-limbo testcase, or the file and sha256 of a corpus
input, and the profile, key kind and seed are read from it, so the flags that choose them are refused. The case runs
through the targets once, is never shrunk, and the report is that of a run of one case. A limbo replay needs --limbo
as the run had it; a corpus replay refuses a file that has changed. The other flags are those of `run` (see
`certfuzz-run help run`). Exit status as for `run`.
```

## `certfuzz-run targets`

```text
usage: certfuzz-run targets [--targets LIST] [--c-workers DIR] [--java-workers DIR] [--java PATH] [--worker NAME=PATH]... [--request-timeout SECS] [--memory-mib MIB]
Starts the selected targets (default rust, and every worker registered with --worker) and prints one line per target with its name, version and build.
The flags are those of `run` (see `certfuzz-run help run`).
```
