# Rust adapters and the certfuzz-run runner

A separate Cargo workspace (the root workspace excludes it) with the in-process Rust adapters (`webpki`,
`x509-parser`, `x509-cert`) and `certfuzz-run` (`runner/`), the command-line runner for the parse, verify and
path differentials over these adapters, the C workers and the JVM workers.

## Parse and verify

`certfuzz-run` (`adapters/rust/runner`) runs the parse and verify differential over the Rust adapters and, with
`--targets`, the C workers and the BouncyCastle JVM workers:

```
cargo run --manifest-path adapters/rust/Cargo.toml -p certfuzz-run -- \
    run --profile rfc5280 --kind rsa-2048 --violations random --seed 1 --cases 1000
```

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
- `--targets T,...` (default `rust`) picks the targets: `rust`, `c`, `java`, `all`, a C library (`aws-lc`,
  `aws-lc-5.12`, `aws-lc-fips-3.6`, `openssl`, `boringssl`) or a JVM target (`bc-fips`, `bc-fips+received-tbs`,
  `bcprov`, `bcprov+received-tbs`; a `+received-tbs` target is its flavour's worker started with
  `--verify=received-tbs`); `c`, `java` and `all` skip a worker that is not built, with a note on stderr, and naming a
  library is an error when its worker is missing. The C workers are read from `target/c/<lib>/plain/certfuzz-worker`,
  or `<DIR>/<lib>/plain/certfuzz-worker` with `--c-workers DIR`; the JVM workers are started as `java -Xmx<MIB>m
  -XX:-CreateCoredumpOnCrash @target/java/<lib>/worker.args` (`--java-workers DIR` for another directory, `--java PATH`
  for another `java`) in an environment without `JAVA_TOOL_OPTIONS`, `JDK_JAVA_OPTIONS`, `_JAVA_OPTIONS` and
  `CLASSPATH`. `--request-timeout SECS` (5, per verdict; a C worker's start has 10 s, a JVM worker's 30 s) and
  `--memory-mib MIB` (1024, 0 for none) limit each worker: an address-space limit for a C worker, `-Xmx` for a JVM
  worker, whose exhausted heap the driver reads as a resource kill (`MemoryLimit::Worker`).
- `--show-choices`, `--format text|json` (see [the JSON report](#the-json-report)), and `--stats`, which prints the
  batches, requests and time per request of every target on stderr, and for a JVM worker how many of its rejects an
  unchecked exception made.
- `--der-out DIR` writes the DER, a replay file and, for a verify finding, the issuer SPKI (`NNN.issuer.der`) of each
  example; `replay FILE` runs one. A replay file has the lines `certfuzz_version=`, `profile=`, `pool_seed=` and
  `choices=`; a file without the version line (an older one) is still read, and one written by another version runs with
  a warning on stderr, since the choices may then draw something else. A command line the parser refuses (an unknown
  flag, a flag the command does not take, a missing value) prints the message and where to read the usage, and exits 2.
- `--matrix FILE` writes the results matrix of the run as JSON: for every violation row of
  `certfuzz::pki::violations()` and a `conforming` row, per target and operation (a `+received-tbs` sibling is a
  column of its own), the count of accepts, rejects per class, excused rejects (a target that does not process policy
  extensions refusing a critical one), cases judged by a relaxed expectation (`relaxed`: a deviation inside the value
  of a non-critical extension RFC 5280 4.2 does not require recognising), gated, unsupported, crashes, timeouts,
  resource kills, violations and not-run requests, the number of report groups whose key has the row id and that
  have a finding about the target (`groups`), and the lowest case number that raised a flag. For the parse and verify
  profiles a cell also counts the cases where no other label could be the cause (`alone`) and carries the flags
  `accepts-must-reject`, `rejects-benign` and `split`. The path profiles (`chain`, `br-chain`, `bettertls`, a replay
  of a path case) give path cells, which count against the expectation of each case what the report counts per group:
  `agree`, `disagree` (`unexplained`, `flagged` with `feature_only` and `undetermined` per reason, `explained` with
  `classes`), `undecided` and `model_mismatch`, and carry the flag `path-expectation-conflict` (a row the table
  expects rejected in paths, on a certificate of the path of a reachable case that a target accepted). Case number n
  is the case of seed `--seed` + n (for `bettertls`, the nth fixture): the same `--seed` and a `--cases` above n make
  it again. The flags are advisory in the matrix: only the gated ones are causes, and only `--suppress` turns a cause
  into an exit status. The same verdicts write the same bytes (timeouts and resource kills depend on the host).
  Presentation is left to a tool that reads the JSON (`docs/how-it-works.md` has the layout).
- `--causes-out FILE` writes the causes of the run as JSON (`format`, `certfuzz_version`, `profile`, `kind`, `seed`,
  `targets`, `causes`: sorted `{target, op, row, flag}`), the flagged cells of the matrix that fail a run (what a cause
  is and which flags gate is in [how it works](../../docs/how-it-works.md#causes)). `--suppress FILE`, repeatable (one
  file per run of a set), reads such files of earlier runs; a cause that no file lists is new, whatever the file it is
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
  works](../../docs/how-it-works.md#causes). Under each new cause the report has `shrunk: labels [...] -> [...]; choices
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

```
cargo run --manifest-path adapters/rust/Cargo.toml -p certfuzz-run -- \
    run --profile chain --kind ecdsa-p256 --targets all --seed 1 --cases 500
```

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

## The JSON report

`--format json` (`run` and `replay`) writes the whole report as one JSON document on stdout instead of the text; the
diagnostics, `--stats` and the notes about files written stay on stderr, and an error that stops the run before it has a
report prints no document (exit status 2); a file that cannot be written does not stop it (see `write_errors`). The text
report stays the default. The document is deterministic: two runs of the same arguments against the same targets give
the same bytes (no time, no batch counts; keys are in alphabetical order). Lists are in a fixed order: `targets`,
`counts.targets` and `corpus.tallies` in the order the targets ran; `sections.*.list` by group key, `partitions` by
partition, `corpus.splits` by accepting then rejecting targets, `corpus.pairs` by accepting then rejecting target,
`corpus.failures` by target then flag, and `triage.causes` and `classification.new` by cause (the text report sorts some
of these by count instead); `unreproduced` by target. Strings that describe an example (`observed`, `kind`,
`explanation`) are the texts of the text report, so a consumer can rely on their presence, not on a parse of their
wording; the structured fields are the interface.

The `format` is 1. Within a format version fields are only added: a consumer ignores a key it does not know, and a
renamed, removed or reinterpreted field is a new `format`. A key that does not apply to the run is `null`, not absent.

| Field | Meaning |
|---|---|
| `format` | 1 |
| `certfuzz_version` | the version that wrote the document |
| `command` | `run` or `replay` |
| `report` | `parse-verify`, `path` (also limbo and BetterTLS) or `corpus` |
| `run.profile` | the profile as given (`run`) or the configuration the replay file recorded (`replay`) |
| `run.kind` | the key kind of a generated run; `null` for `corpus`, `limbo` and a replay |
| `run.violations` | `never`, `random` or `entry=N` of a parse and verify run; `null` otherwise |
| `run.seed` | the `--seed` given (0 by default); a replay's pool seed |
| `run.cases` | cases run (inputs run for `corpus`) |
| `run.replay`, `run.limbo`, `run.corpus`, `run.der_out` | the paths given, or `null` |
| `targets[]` | `name`, `version`, `build`, `contract_version` of each target as it declared itself, in run order |
| `counts.cases`, `counts.ungenerated` | cases run and cases the profile did not produce; `counts` is `null` for `corpus` |
| `counts.targets[]` | `target` and, per operation (`parse` and `verify`, or `path`), `accept`, `reject`, `skipped`, `crash`, `timeout`, `resource`, `violation`, `not_run` and, for parse and verify, `excused` |
| `sections` | `null` for `corpus`; else an object of sections, each `{groups, findings, list}`: for `parse-verify` `divergences`, `crashes`, `violations`; for `path` `unexplained`, `model_mismatches`, `flagged`, `explained`, `crashes`, `violations` |
| `sections.*.list[]` | a group: `class` (`split`, `field`, `crash`, `timeout`, `resource`, `violation`; for `path` also `path-expectation`, `invalid-chain`, `model-mismatch`), `op` (`parse`, `verify` or `path`), `field` (`serial`, `issuer`, `subject`, `validity`, `spki`, `extensions`, `basic-constraints`, `key-usage`, `ext-key-usage`, `subject-alt-name`; only for class `field`, else `null`), `detail` (the text of a contract violation, else `null`), `kind` (the text report's label for the group, such as `split parse`; not `run.kind`), `labels`, `count`, for `path` also `explanation`, and `partitions[]` |
| `partitions[]` | `count` of findings with this split, `classes` (the targets that agree, one list per class) and `example` |
| `example` | `certfuzz_version`, `profile`, `pool_seed`, `choices` (how many; with `--show-choices` also `choices_text`), `targets[]` (`target`, `observed` (the text), `verdict` (`accept`, `reject`, `unsupported`, `skipped`, `crash`, `timeout`, `resource`, `violation`, `not_run`: the keys of `counts`, except that `unsupported` is counted as `skipped`), `reject_class` (`encoding`, `structure`, `policy`, `signature`, `algorithm`, `time`, `usage`, `name`, `path`, `other` for a reject, else `null`), `path` (for an accepted path the target reported, the pool indices from the leaf to the anchor, else `null`), `capability` (for `skipped` and `unsupported`: `op`, `sig_alg`, `key_bits` and `feature` that the target did not declare, each `null` if not the cause; else `null`), `adapter_reject`; `value` and `rejected_parse` for parse and verify; `chain_breaks` and `explanation` for path) and, for path, `expected` |
| `limbo` | `selected`, `run` and `skipped[]` (`reason`, `count`) of a limbo run; else `null` |
| `corpus` | `dir`, `run`, `skipped[]` (`reason`, `count`), `tallies[]` (`target`, `accept`, `reject`, `excused`, `failed`, `other`), `split_inputs`, `splits[]` (`accepting`, `rejecting`, `count`, `examples`), `pairs[]` (`accepting`, `rejecting`, `count`) and `failures[]` (`target`, `flag`, `count`, `examples`); else `null` |
| `triage` | `null` unless the run computed its causes (`--matrix`, `--causes-out` or `--suppress`); else `causes[]` (`cause` as in a causes file, `cases`, `example`), `split_cells`, `explained_path_findings` and `classification` |
| `triage.classification` | `null` without `--suppress`; else `new[]` (as `causes[]`), `gone[]` (causes), `suppressed_causes`, `suppressed_cases` |
| `shrunk[]` | one per new cause with `--shrink`: `cause`, `cases`, `example`, `shrink_status` (`shrunk`; `budget` when the calls or time ran out; `not-reproduced` when the example did not raise the cause when run again; `failed` when the shrink errored; `not-applicable` for a limbo testcase or BetterTLS fixture, which has no choices), `reason` (why not `shrunk`, else `null`), `shrink`, `error` (the message of a missing shrink), `answers` (what each target did with the shrunk case, as text lines), `answer_records[]` (the same as `target`, `op`, `verdict`, `reject_class`, `path`, `capability` and `observed` (the text), as for an example's targets), `panics` (text lines) and `files` (the names written to `--der-out` that were written: empty without it or when the write failed) |
| `shrunk[].shrink` | `null` when there is none (`reason` says why); else `labels_before`, `labels_after`, `choices_before`, `choices_after`, `calls`, `end`, `reproduced` and `drift[]` (`target`, `before`, `after`: a target whose standing on the shrunk chain is not its standing on the example) |
| `unreproduced[]` | `target`, `batches`, `first`: panics or crashes that no replay reproduced, which the report counts as returned |
| `write_errors[]` | `path` and `error` of each file or directory that `--matrix`, `--causes-out` or `--der-out` named and that could not be written; the run writes everything before it prints the report, goes on after a failure and lists them here (and on stderr) |
| `exit_status` | the status the process exits with: 0, 1 when `--suppress` was given and a cause is new, 2 when `write_errors` is not empty |

