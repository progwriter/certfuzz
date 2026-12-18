# Formats

The files and documents that `certfuzz`, `certfuzz-run` and the library write and read, in one place. Each JSON
document has a `format`; a reader ignores a key it does not know, and a change that is not an addition is a new
`format`.
[cli.md](cli.md) lists the flags that write them and [runner.md](runner.md) says what the runner does with them.

## Case files of `certfuzz emit`

`emit` writes, for each case, `NNNNNN.der`, `NNNNNN.pem`, `NNNNNN.issuer.der` (the SubjectPublicKeyInfo of the key
that signed it, which a verifier is given), `NNNNNN.replay` and `NNNNNN.json`.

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
| `clause` | where the rule is stated, a list of: an RFC section URL, or `.duvet/specifications/...` with the clause number |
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
`triggers` says how a case gets the label (a list of alternatives: any one of them gives it, and the text form says
"any one of" when there are several). The two forms are separate, so a file named like a row is never taken for
one. Both cite the clause and do not quote its text yet. A replay of a chain, limbo or corpus case is refused: use
`certfuzz-run replay`.

## Replay files

`certfuzz-run run --der-out DIR` writes `NNN.replay` for each example, `new-<i>.replay` for each new cause and
`NAME.replay` for a corpus input; `certfuzz emit` writes `NNNNNN.replay` for each case. `certfuzz-run replay` and
`certfuzz explain` read them. A replay file is text with the lines `certfuzz_version=`, `profile=`, `pool_seed=` and
`choices=`. A file without the version line (an older one) is still read, and one written by another version runs with a
warning on stderr, since the choices may then draw something else. The replay file of a limbo testcase or a corpus input
has other lines (`certs_sha256=`, `corpus_file=`, `corpus_sha256=`; see [runner.md](runner.md#limbo)).

## The results matrix

`--matrix FILE` writes the results matrix of the run as JSON: for every violation row of `certfuzz::pki::violations()`
and a `conforming` row, per target and operation (a `+received-tbs` sibling is a column of its own), the count of
accepts, rejects per class, excused rejects (a target that does not process policy extensions refusing a critical
one), cases judged by a relaxed expectation (`relaxed`: a deviation inside the value of a non-critical extension RFC
5280 4.2 does not require recognising), gated, unsupported, crashes, timeouts, resource kills, violations and not-run
requests, the number of report groups whose key has the row id and that have a finding about the target (`groups`),
and the lowest case number that raised a flag. For the parse and verify profiles a cell also counts the cases where no
other label could be the cause (`alone`) and carries the flags `accepts-must-reject`, `rejects-benign` and `split`.
The path profiles (`chain`, `br-chain`, `bettertls`, a replay of a path case) give path cells, which count against the
expectation of each case what the report counts per group: `agree`, `disagree` (`unexplained`, `flagged` with
`feature_only` and `undetermined` per reason, `explained` with `classes`), `undecided` and `model_mismatch`, and carry
the flag `path-expectation-conflict` (a row the table expects rejected in paths, on a certificate of the path of a
reachable case that a target accepted). Case number n is the case of seed `--seed` + n (for `bettertls`, the nth
fixture): the same `--seed` and a `--cases` above n make it again. The flags are advisory in the matrix: only the
gated ones are causes, and only `--suppress` turns a cause into an exit status. The same verdicts write the same bytes
(timeouts and resource kills depend on the host). Presentation is left to a tool that reads the JSON ([how-it-
works.md](how-it-works.md) has the layout).

## Causes files

`--causes-out FILE` writes the causes of a run as JSON: `format`, `certfuzz_version`, `profile`, `kind`, `seed`,
`targets` and `causes`, the sorted `{target, op, row, flag}` of the flagged cells of the matrix that fail a run (what a
cause is and which flags gate is in [how-it-works.md](how-it-works.md#causes)). `--suppress FILE` reads such files. A
file of another `format`, or one that is not a causes file, is refused before the run. The causes file of a corpus run
has the profile `corpus` and an empty key kind, and its rows are file names (see [runner.md](runner.md#corpus)).

## The run report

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
| `run.workers` | the workers registered with `--worker` that the run selected, each `{name, path}` (the path is absolute), or `[]`; replay files hold no targets, so `replay` needs the same `--worker` and `--targets` flags |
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
