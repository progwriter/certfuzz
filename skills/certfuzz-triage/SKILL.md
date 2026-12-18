---
name: certfuzz-triage
description: >-
  Runs certfuzz-run on the X.509 targets, keeps the causes already known and explains the new ones, all locally.
  Use when the user wants the differences that certfuzz finds between X.509 libraries triaged.
---

# certfuzz triage

Run `certfuzz-run` against its targets, keep what is already known, and explain what is new. Both programs are
installed as in the
[getting-started guide](https://github.com/progwriter/certfuzz/blob/main/docs/getting-started.md#install).

Use this skill to triage the differences that certfuzz reports. Do not use it to add a library to certfuzz (see
`certfuzz-add-target`) or to make test certificates for another project (see `certfuzz-emit-corpus`).

## Disclosure: read this first

A difference between libraries may be a security vulnerability: a library that accepts a malformed certificate or
rejects a valid one can break certificate validation. Until the user has decided what to do:

- Do not publish a finding, open a public issue or pull request for it, or post it in a chat, forum or CI log.
- Do not paste a certificate, a replay file, a causes file or a report into any service outside the user's machine.
- Keep every file you write in one working directory, and make it a scratch directory outside any git repository (or
  one that is gitignored), so that `causes.json`, `new/`, `report.json` and `triage.md` cannot be committed or pushed by
  accident. Create it before the first step and run every command in it.

When the user decides to report a finding, point them to the security policy of the library (its `SECURITY.md` or the
security page of its repository), and tell them to reproduce the case without certfuzz first: certfuzz and its labels
can be wrong, and a case is not a vulnerability until someone has checked it.

## Steps

The commands below are the worked example from the guide, with a seed and a case count small enough to finish in
seconds. For a real run give `--cases` in the hundreds or thousands, keep the seed bases of separate runs at least
`--cases` apart, and name the targets the user cares about with `--targets`.

1. List the targets. One line each, with name, version and build.

   ```console
   $ certfuzz-run targets
   ```

2. Make the baseline: a run whose causes are accepted as known. `causes.json` stays in the working directory.

   ```console
   $ certfuzz-run run --profile rfc5280 --seed 1 --cases 104 --causes-out causes.json > baseline.txt
   ```

3. Run again, with the same seed and more cases, against the baseline. Exit status 1 means that a cause is new, 0
   that none is, 2 that something failed. Read the report as JSON.

   ```console
   $ certfuzz-run run --profile rfc5280 --seed 1 --cases 105 --suppress causes.json --shrink --der-out new --format json > report.json  # exit 1
   ```

4. Read `report.json` (fields are in the
   [formats guide](https://github.com/progwriter/certfuzz/blob/main/docs/formats.md#the-run-report)):
   - `exit_status`, and `write_errors` (a file that could not be written);
   - `triage.classification.new[]`, one per new cause: `cause` (`target`, `op`, `row`, `flag`), `cases` and `example`;
   - `triage.classification.gone[]` (causes that no longer occur) and
     `triage.classification.suppressed_causes` (how many known causes were left out);
   - `shrunk[]`, one per new cause: `shrink_status` (`shrunk` or `budget` mean that a shrunk case was written;
     `not-reproduced`, `failed` and `not-applicable` mean that it was not), `reason`, `shrink.labels_after`,
     `shrink.choices_before` and `shrink.choices_after`, and `answer_records[]` (what each target answered: `target`,
     `op`, `verdict`, `reject_class`, `observed`);
   - for a path run, `sections.unexplained.list`, `sections.model_mismatches.list`, `sections.flagged.list` (path
     findings that the model flags) and `sections.explained.list`.

5. Read each shrunk case with `certfuzz explain`. Its JSON has `labels`, `violation`, `expect`, `excused_without` and
   `rows[]` (each with `id`, `level`, `clause` and `relaxed`). `--der-out` writes the shrunk case of `shrunk[i-1]` as
   `new/new-<i>.replay` and `.der` (a verify cause also `.issuer.der`, a path cause more files), but only when that
   shrink produced one: `new-<i>` is absent if it failed. List the files from `shrunk[].files`, which names the ones
   that were written, instead of globbing. `new/` also holds `NNN.der`, `NNN.replay` and `NNN.issuer.der`, the examples
   of the other groups of the run, which are not shrunk cases.

   ```console
   $ certfuzz explain new/new-1.replay --format json > explain.json
   ```

   With many causes, explain them all in one pass, one JSON file next to each replay file:

   ```sh
   for f in new/new-*.replay; do certfuzz explain "$f" --format json > "${f%.replay}.json"; done
   ```

   Run `certfuzz explain --row ID` to read about one rule.

6. Classify each new cause (below) and write the report.

## Classify each cause

The matrix applies these before it raises a cause, so none of them can explain one that is in
`triage.classification.new`:

- an excused reject (`excused_without`: a target that does not declare a feature may reject);
- a relaxed accept of a parse (a row with `relaxed: true`, a deviation in the value of an extension that targets need
  not recognise, RFC 5280 4.2; only the parse is relaxed, so a verify result on such a row is genuine);
- a `split` on a row that expects `either`;
- a path finding that the model of the path builder explains (`sections.explained`) or flags
  (`sections.flagged`).

They are why such differences never show up as causes. `excused_without` or `relaxed: true` on a shrunk case is not an
explanation: a `rejects-benign` raised on a case with `excused_without` means the target declared the feature.

So every new cause is a lead, unless one of these explains it:

- A documented limit of the library: its own documentation says that it does not support what the case has. Quote the
  documentation, with a link. A limit can explain only a `rejects-benign`. A library that does not support something
  never excuses an accept of a case that must be rejected: that accept is itself the bug.
- An adapter problem: a `resource` or a `violation` (the adapter broke the protocol), or a `crash` or `timeout` that the
  adapter or the worker caused. Look at the adapter and the worker for these four flags only, before the library, and
  show that the cause is in adapter or worker code, by the backtrace or by reproducing it without the adapter. A lone
  accept or reject without a crash is a lead by default, and only a fix of the declaration can explain one, under the
  rule below: a wrong declaration of capabilities or features explains a cause only once you have fixed the declaration,
  run again and the cause has gone, and the corrected declaration must match the library's own documentation or observed
  behaviour, not merely make the cause go away: narrowing a declaration (undeclaring a feature) until a reject becomes
  excused does not count.

Leads are every new cause that neither a documented limit nor an adapter problem explains. A `crash` or `timeout` is a
lead unless the adapter or the worker caused it. A `model-mismatch` and a `path-expectation-conflict` are findings
about certfuzz's model or table, not about the library. Treat a lead as unconfirmed.

The [runner guide](https://github.com/progwriter/certfuzz/blob/main/docs/runner.md) says what each option does, and
[how it works](https://github.com/progwriter/certfuzz/blob/main/docs/how-it-works.md#causes) says what a cause and a
flag are.

## Many causes

A run can have dozens of new causes that are one case seen through several operations or targets. Sort
`triage.classification.new` by `row` and then `target`: the causes of one row are usually one finding, so read the
shrunk case of one cause per row first, and mark the others of that row as the same finding if the answers in their
`answer_records` agree. Do not write the report cause by cause; build the whole list first, then write `triage.md` once.

## Write the report

Write `triage.md` in the working directory and show it to the user. Keep it short, in batches: one entry per row, with
its targets, operation and flag, the labels of the shrunk case, what each target answered, and whether it is a lead or
what explains it. Do not send the report anywhere: the disclosure rules above apply to it, and what happens to a lead
is the user's decision.
