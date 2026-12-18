# What the runner does

What each option of `certfuzz-run` does and how its profiles behave, for a reader who has the task in
[getting-started.md](getting-started.md) in hand and wants the detail. [cli.md](cli.md) is the list of flags,
[formats.md](formats.md) the files and the JSON report. The code is in `adapters/rust/runner`
([README](../adapters/rust/README.md)).

## Parse and verify

`certfuzz-run run` runs the parse and verify differential over the Rust adapters and, with `--targets`, the C workers
and the BouncyCastle JVM workers.

Commands (`certfuzz-run help` and `certfuzz-run help COMMAND` print the usage; every error goes to stderr with exit
status 2, and the flat form without a command, `certfuzz-run --profile ...`, is refused with a hint):

- `run [flags]` generates cases, reads a corpus or runs the limbo testcases, and reports. The options below are its
  flags.
- `replay FILE [flags]` runs the one case of a replay file (see `--der-out`). The profile, key kind and seed come from
  the file, so `--profile`, `--kind`, `--seed`, `--cases`, `--violations`, `--corpus` and `--shrink` are refused; the
  target flags (`--targets`, `--c-workers`, `--java-workers`, `--java`, `--request-timeout`, `--memory-mib`),
  `--limbo`, `--show-choices`, `--format`, `--der-out`, `--stats`, `--matrix`, `--causes-out` and `--suppress` apply.
- `targets [target flags]` prints one line per target with its version and build.

Options of `run`:

- `--profile rfc5280|br-leaf|br-intermediate|br-root`, `--kind KEY_KIND`, `--seed N`, `--cases N`. Case `i` is drawn
  from seed `N + i` and the key pool from seed `N`, so runs with nearby seeds draw the same choices for the cases they
  share (only the keys differ): give separate runs seed bases at least `--cases` apart. The path profiles below seed
  the same way. A kind whose keys do not sign (`x25519`, `x448`) is the subject's key only, and Ed25519 signs; only
  `rfc5280` takes them.
- `--profile rfc5280;policy-critical=off` draws no critical certificatePolicies, policyMappings, policyConstraints or
  inhibitAnyPolicy in conforming certificates (a CA then has no policy controls: policyConstraints and inhibitAnyPolicy
  must be critical, so a non-critical one would be a violation). A target that does not declare `PolicyExtensions`
  (webpki here) refuses a certificate with one of them critical, which is expected and not a split; the option lets it
  judge every other rule the certificate breaks. Violations of the catalog that are about a policy extension still
  carry it, critical as the violation says.
- `--violations never|random|entry=N` (parse and verify profiles only; the path profiles refuse it, and a chain
  configuration takes `;violations-max=V`). With `random`, a third of the cases are conforming, a third carry one
  violation of the profile's catalog and a third one encoding deviation (a framing or content deviation at a node of the
  TBS before it is signed or of the signed certificate, trailing octets, an empty Extensions SEQUENCE). `entry=N` forces
  the catalog entry N, or, past the end of the catalog, the encoding deviation N less its length; an N past the last
  deviation is a configuration error.
- `--targets T,...` (default `rust`) picks the targets: `rust`, `c`, `java`, `workers`, `all`, a C library (`aws-lc`,
  `aws-lc-5.12`, `aws-lc-fips-3.6`, `openssl`, `boringssl`) or a JVM target (`bc-fips`, `bc-fips+received-tbs`,
  `bcprov`, `bcprov+received-tbs`; a `+received-tbs` target is its flavour's worker started with
  `--verify=received-tbs`); `c`, `java` and `all` skip a worker that is not built, with a note on stderr, and naming a
  library is an error when its worker is missing. `--worker NAME=PATH` (repeatable) registers a worker in any language
  without a source edit: `NAME` (lower case letters, digits, `.`, `_`, `-`, starting with a letter or digit; not a
  group, a built-in target or the name of a Rust adapter) must be the `name` that the worker's handshake says, so the
  author of a worker picks a name of that form and passes it as `NAME`. `PATH` must be an executable file (it is made
  absolute), and the worker is started with the argument `--no-core-dumps` (spec section 9; a wrapper script must pass
  "$@" on) and the limits below. Two targets of a run may not say the same name. A registered worker runs only when
  `--targets` names it, or `workers` (all registered workers) or `all`; `targets` lists them without `--targets`. Replay
  files hold no targets, so `replay` takes the same `--worker` and `--targets` flags (the text report says so, and the
  JSON report has `run.workers`). A target is known by its name only: a causes file records no path or version of a
  worker, so a different program under the same name matches an old causes file. The C workers are read from
  `target/c/<lib>/plain/certfuzz-worker`, or `<DIR>/<lib>/plain/certfuzz-worker` with `--c-workers DIR`; the JVM workers
  are started as `java -Xmx<MIB>m -XX:-CreateCoredumpOnCrash @target/java/<lib>/worker.args` (`--java-workers DIR` for
  another directory, `--java PATH` for another `java`) in an environment without `JAVA_TOOL_OPTIONS`,
  `JDK_JAVA_OPTIONS`, `_JAVA_OPTIONS` and `CLASSPATH`. `--request-timeout SECS` (5, per verdict; a C worker's start has
  10 s, a JVM worker's 30 s) and `--memory-mib MIB` (1024, 0 for none) limit each worker: an address-space limit for a C
  worker or a `--worker` worker, `-Xmx` for a JVM worker, whose exhausted heap the driver reads as a resource kill
  (`MemoryLimit::Worker`).
- `--show-choices`, `--format text|json` (see [the run report](formats.md#the-run-report)), and `--stats`, which
  prints the batches, requests and time per request of every target on stderr, and for a JVM worker how many of its
  rejects an unchecked exception made.
- `--der-out DIR` writes the DER, a replay file and, for a verify finding, the issuer SPKI (`NNN.issuer.der`) of each
  example; `replay FILE` runs one (the file is described in [formats.md](formats.md#replay-files)). A command line the
  parser refuses (an unknown flag, a flag the command does not take, a missing value) prints the message and where to
  read the usage, and exits 2.
- `--matrix FILE` writes the results matrix of the run as JSON, the count of each verdict per violation row, target
  and operation, with flags (the layout is in [formats.md](formats.md#the-results-matrix)). The flags are advisory in
  the matrix: only the gated ones are causes, and only `--suppress` turns a cause into an exit status.
- `--causes-out FILE` writes the causes of the run as JSON ([formats.md](formats.md#causes-files)), the flagged cells
  of the matrix that fail a run (what a cause is and which flags gate is in [how it
  works](how-it-works.md#causes)). `--suppress FILE`, repeatable (one file per run of a set), reads such files of
  earlier runs; a cause that no file lists is new, whatever the file it is
  in. The report starts with a section: `new (N)` (a line per new cause, with its cases and an example case number),
  `gone (N)` (a cause that a file lists and the run did not produce, only for the files of the same profile and `--kind`
  as the run and only for a target that the run and the file share; the other files only suppress) and `suppressed: N
  causes, M cases`, with the split cells and the explained or flagged path findings, which are reported and never gate.
  The exit status is 1 if a cause is new, else 0, and 2 for a usage error or any other error (as in diff(1)); a file of
  another `format`, or one that is not a causes file, is refused before the run. Either flag computes the matrix without
  `--matrix`, for parse and verify and for path profiles. The group report that follows is unchanged.
- `--shrink` (needs `--suppress`, since without it every cause is new; not with `replay`) shrinks the example of each
  new cause, parse, verify or path, with at most `--shrink-calls N` (10000) replays of a candidate and `--shrink-secs S`
  (60) seconds per cause; both must be positive and are refused without `--shrink`. The time cap is checked before each
  candidate is run, so a cause can overrun it by one round of the targets' requests. How a cause is shrunk (the example,
  the predicate, the one target, the reuse between targets and the drift check) is in [how it
  works](how-it-works.md#causes). Under each new cause the report has `shrunk: labels [...] -> [...]; choices
  N -> M; K calls; <end>`, where the end is `fixed point` (a sweep of every pass changed nothing), `budget` (the calls
  ran out, or so many consecutive candidates found nothing smaller, which the engine also limits, that it gave up),
  `time cap` or `reused` (the shrunk case of another target with the same example, operation, row and flag raises the
  cause here too); for a path cause one line `drifted (...): <target> <before> -> <after>; ...` that joins every other
  target whose standing against the expectation on the shrunk chain differs from that on the example, each standing one
  of `agrees`, `disagrees (explained)`, `disagrees (unexplained)`, `undecided` or `no answer`; and what every target of
  the run did with the shrunk case. A cause whose example no longer raises it (a target that answers differently each
  time, or a generator that changed) has `not reproduced; example written unshrunk` instead, and a BetterTLS fixture,
  which has no choices, `not shrunk` (nothing is run for it). `--der-out DIR` gets, with `i` counting from 1 in the
  order of the report, `new-<i>.replay` and, for a parse or verify cause, `new-<i>.der` and, for a verify cause,
  `new-<i>.issuer.der`; for a path cause `new-<i>.<K>.der` for every certificate K of the chain's pool (as an exported
  finding names them) and `new-<i>.case.txt`: the cause, the leaf, intermediates and anchors, the context, the
  expectation, the labels of each certificate, `drift.<target>=before -> after` for each drifted target and what each
  target answered, one `key=value` line each. A panic that no replay reproduced while a cause was shrunk is listed under
  that cause, not in the run's unreproduced panics. The same inputs shrink to the same bytes unless the time cap ends a
  shrink, which depends on the machine; the exit status is unchanged.

After the groups the report lists the panics that a replay did not reproduce (a batch that panicked while its requests
one at a time did not, or a factory that panicked during the replay); it counts those batches as returned.

## Path

`--profile chain`, `br-chain` (Baseline Requirements certificates) or `bettertls` (the 36 BetterTLS explicit
path-building cases; `--cases` is refused), each with `--kind` for every key, or a chain configuration such as
`chain;depth-max=8;defects-max=3;extras-max=4;kinds=ed25519,ecdsa-p256` (`chain;profile=br;...` for BR certificates),
runs the path differential instead, over the targets that declare the path operation (the others are left out). A
trailing `;violations-max=V` also puts up to V single-certificate violations (catalog entries and encoding deviations)
on the certificates below the anchors: one that breaks a rule of RFC 5280 section 6 counts as the edge defect of that
rule, any other is labelled and leaves the expectation as it was. Only a version 1 certificate also goes on a CA
anchor.

A target that declares the signatures and the context items a case needs gets it; the others count it as skipped
(gated). The report lists splits of accept against reject, each verdict that is not the case's expectation and each
accepted chain that is not a valid path of the case's graph, every one classified by a model of the target's path
builder (`diff::path_model`: greedy issuer choice, an AKI that names a decoy, keyUsage ignored, webpki's depth cap and
budgets, OpenSSL's X509_STRICT, anchor checks, BoringSSL's and BC's policy constraints, webpki's refusal of a critical
policy extension, each library's name constraints (BoringSSL's refusal of an iPAddress subtree and, with AWS-LC FIPS
3.6, of a CN-only leaf, webpki's refusal of directoryName, URI and email subtrees and of a self-issued certificate's
names, the anchor's constraints, which every library but BC applies; generated chains put validity, CA-ness and
name-constraint defects on an anchor's certificate, which RFC 5280 6.1.1 does not validate, and reach the anchor
classes), OpenSSL's reading of policyMappings only with certificatePolicies, a leaf that is an anchor (an extra of
generated chains: BoringSSL trusts it at once and BC trusts it only as its own issuer, so their models answer; AWS-LC
and OpenSSL build above it, which the model leaves undetermined), BC's signatures over the DER re-encoding of each TBS,
its count against a MaxDepth, its reading of the extKeyUsage of the leaf only, its exclusion of nothing by an empty
directoryName subtree and bc-fips's missing ML-DSA key factory, the OpenSSL family's reading of a self-issued
certificate without an AKI (or without a subjectKeyIdentifier) as self-signed, a self-signed version 1 anchor as a CA
(not under X509_STRICT), webpki's leaving out a certificate that is not version 3, and the self-issued certificates of a
key rollover that the OpenSSL family counts against a depth limit and webpki against a depth limit and a
pathLenConstraint, where RFC 5280 6.1.4 (l) does not). The unexplained divergences come first, then the flagged ones: a
target without a model (models are known by handshake name, whatever the target's builder) is explained from its
features alone (feature-only), and a model that cannot tell says why (model-undetermined: several matching anchors, a
leaf that is an anchor, webpki's name-constraint comparisons, which the model bounds rather than counts, may run out, a
BC search past the 262144 calls the model walks, a stale signature (or, for bc-fips, one as received) over a TBS whose
deviation BC's re-encoding may or may not undo, or a reject by a library that may enforce a certificate violation: one
on a certificate the model's builder uses (the chains a greedy builder builds, every certificate webpki's or BC's search
enters), of a class that violation could cause, or that the model gives without that certificate (or, for a certificate
a library cannot take as an issuer, that a violation on the one it builds through instead could cause) or with it
refused). The webpki model follows webpki's search in its order and counts its signature checks and path-building calls
exactly; the BC model (`path_model::bc`) follows BC's depth-first search over every name match, which ends a branch at
the first anchor that verifies it. A reject is explained only for a reason its model gives (the class, and the library's
text where the model knows it). The model-mismatch section lists the verdicts that agree with the expectation but not
with the target's model: the other verdict, or a reject for a reason the model does not give; each is a finding about
the model. `--stats` adds each target's accept, reject and gated counts and its findings by kind and class; `--der-out
DIR` writes for each example a replay file, every certificate of the pool (`NNN.K.der`) and a sidecar (`NNN.case.txt`:
the leaf, the intermediates, the anchors, the context, the expectation, each certificate's labels and each target's
answer); `replay FILE` replays a chain from its configuration and choices and a BetterTLS case from its configuration
alone. The test `adapters/rust/runner/tests/path_differential.rs` runs a few hundred chains of three profiles
(`CERTFUZZ_PATH_CASES` sets the number) and the BetterTLS cases through webpki, the C libraries and the BouncyCastle
flavours and fails on any unexplained divergence and on any model mismatch;
`adapters/rust/runner/tests/webpki_budgets.rs` runs requests that stop at and just short of webpki's signature and
path-building budgets.

### limbo

`--profile limbo` runs the [x509-limbo](https://github.com/C2SP/x509-limbo) testcases through the path targets;
`--profile limbo;id=PREFIX` runs those whose id starts with `PREFIX` (`limbo;id=webpki::`). The file is `--limbo FILE`,
by default `target/limbo/limbo.json`, which `cargo xtask fetch-limbo` downloads at the pinned commit and checks against
its SHA-256 (the tests that need it pass without running it when it is missing). `--cases`, `--kind` and `--seed` are
refused, since each testcase runs once. A testcase is an external case: certificates, a context and the verdict limbo
expects, with no graph or labels (`certfuzz::io::ExternalPathCase`). The pool is the peer certificate, the intermediates
and the trusted certificates, without repeats; `validation_time` (a null one is a second after the leaf's notBefore, so
that a run does not depend on the clock where limbo's harnesses use now;
`pathological::multiple-chains-expired-intermediate` loses its point there), the extended key usage of a server
validation (serverAuth when the testcase lists none), `expected_peer_name` (DNS, IP or RFC 822) and `max_chain_depth`
make the context; `SUCCESS` expects a valid path and `FAILURE` none. A testcase certfuzz cannot express is not run and
the report counts it by reason in its `limbo:` line: `crl` (it lists CRLs), `client-validation`, `key-usage`,
`signature-algorithms`, `extended-key-usage` (not one of serverAuth, clientAuth and anyExtendedKeyUsage), `feature
<name>` (limbo `features` are honoured: only name-constraint-dn, max-chain-depth, denial-of-service, has-mldsa and
rfc5280-incompatible-with-webpki run; has-cert-policies and no-cert-policies depend on the target, so they are skipped
like the rest), `conflicts-with` (of a conflicting pair the `rfc5280::` testcase runs and the other is skipped; a pair
without one is skipped whole) and `fractional-time` (a validation time with a fraction of a second, which the context in
whole seconds cannot carry), `unreadable` (a testcase that does not decode; its id and reason go to stderr and the
corpus goes on; a file that does not parse stays an error). Because the `rfc5280::` side runs and the context asks for
serverAuth, `rfc5280::ca-as-leaf` and `pathlen::validation-ignores-pathlen-in-leaf` diverge on every target, by design
of those two choices.

Each testcase is also gated on what its certificates need, as a generated case is. A target that cannot verify a
signature algorithm of the pool is not sent a testcase that expects a path (it is counted as skipped); a testcase that
expects none is sent anyway, since a target that cannot verify rejects and agrees. A reject by a target that lacks a
name constraint kind (email, DNS, directory name, URI, IP) that a CA of the pool constrains and a certificate below it
presents is flagged as feature-only, not as unexplained; an accept of a testcase that expects no path never is.

With no graph there is no model, so a verdict that is not limbo's is an unexplained divergence unless it is that
feature-only reject, and its cause (`--causes-out`) is `path-unexplained` with the testcase id as the row
(`webpki::eku::ee-anyeku`); a crash, timeout, resource kill or contract violation is a cause of the id too. Limbo cases
are never shrunk (`--shrink` lists them as not shrunk, like BetterTLS fixtures); `--der-out` writes each example as a
replay file, `profile=limbo;id=<id>`, which `replay` reads again by exact id from the limbo file, and the
certificates. The replay file records the SHA-256 of the pool's certificates (`certs_sha256=`, over each one's length
and bytes, in order), and `replay` fails when the limbo file's testcase has other certificates; the `NNN.K.der` files
are for reading only.

### corpus

`--profile corpus --corpus DIR` runs the parse operation of the targets over every file directly in `DIR`: a corpus of
inputs that have no expectation, such as AWS-LC's `fuzz/cert_corpus` (336 files, in `target/c/src/aws-lc-5.15.0/` after
`cargo xtask fetch-c-libs`). `--cases`, `--kind`, `--seed` and `--violations` are refused, `replay` takes no
`--corpus`, and a run never shrinks (`--shrink` is refused). Only the targets that declare the parse operation take
part. The directory is read under bounds: a symlink is never followed (it is looked at, then opened with `O_NOFOLLOW`
and `O_NONBLOCK` where the platform has them, so a corpus cannot make a run read outside its directory), a subdirectory
is not entered, and the entries that are not inputs are skipped and counted in the first line of the report: a symlink,
a directory or special file (`not-a-file`), a file over 1 MiB (`too-large`, also one that grew past it while it was
read), a file that cannot be opened or read, or that is another file (device and inode) when opened than when looked at
(`unreadable`; a file rewritten in place is not detected, but the bytes read are the ones that run and that the replay
digest covers) and a name that is not UTF-8 or has a control character (`unusable-name`). More than 10000 entries or
more than 256 MiB of files is an error. An input is a `certfuzz::io::ParseInput`: its name is the file name.

The report counts per target what it did (accepted, rejected, excused, failed, other) and the inputs on which targets
split, some accepting and others rejecting, by who accepted and who rejected and with the first ten names of each group,
then by pair of targets (accepting / rejecting). A split is reported and never gates: nothing says which side is right,
and a target that rejects a critical policy extension it does not process is excused, as for a generated case. A crash,
timeout, resource kill or contract violation of a target is a gated cause (`{target, parse, corpus:<file name>, crash}`,
and `timeout`, `resource`, `violation`; the `corpus:` prefix keeps a file name from being taken for a violation row or a
limbo testcase id), which `--causes-out` writes and `--suppress` reads. The causes file of a corpus run has the profile
`corpus` and an empty key kind, so a file of a generated run suppresses nothing of it and its causes are never `gone`
for it; it is meaningful only for the directory it was made from, since its rows are file names. Field differences
between targets that all accepted an input are not compared. The only operation that takes a corpus is parse: the SPKI
corpus (`spki_corpus`) would be the issuer key of a verification, which needs a certificate that the key signed, so no
verification of an input without one tells anything but a crash, and it is not run.

`--der-out DIR` writes `NAME.replay` for the examples of every split group (the first ten of each) and of every failed
target and flag (the first ten of each): `profile=corpus`, the path of the file (made absolute) and the SHA-256 of the
bytes that ran (`corpus_file=`, `corpus_sha256=`). `DIR` may not be the corpus directory or inside it, since a later run
would read the replay files as inputs, and a path that is not UTF-8 or has a control character is refused. `replay`
reads the file again and runs it as a corpus of that one file. A replay is refused when the file is not a regular file
(a symlink included), is over the size bound, has another digest than the replay recorded, or when the replay has no
digest.
