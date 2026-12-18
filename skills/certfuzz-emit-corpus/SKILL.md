---
name: certfuzz-emit-corpus
description: >-
  Writes a corpus of generated X.509 certificates with the outcome a conforming library must give for each, for a
  project's own tests. Use when the user wants test certificates with expected outcomes to run against their library.
---

# certfuzz emit-corpus

Write a corpus of generated certificates, each with the outcome a conforming library must give, and make the user's
own tests read it. `certfuzz` is installed as in the
[getting-started guide](https://github.com/progwriter/certfuzz/blob/main/docs/getting-started.md#install).

Use this skill when the user has a library or verifier of their own and wants certificates to test it with. Do not use
it to compare several libraries with each other (see `certfuzz-triage`) or to connect a library to certfuzz (see
`certfuzz-add-target`).

## Disclosure

If a case makes the user's library, or another one, accept a malformed certificate or reject a valid one, that may be
a security issue in a third-party library. Do not publish it, file a public issue for it, or paste it (a certificate, a
replay file, a report) anywhere outside the user's machine without the user's decision. Point to the library's
security policy (its `SECURITY.md` or the security page of its repository) for reporting, and tell the user to
reproduce the case without certfuzz first.

## Steps

The commands below are the worked example from the guide, with a seed and a case count small enough to finish in
seconds. For a real corpus give `--cases` in the hundreds or thousands, keep the seed bases of separate corpora at
least `--cases` apart, and pin the certfuzz version: the files are a function of the arguments and the version.

Before the first step, make a scratch directory outside any repository (or a gitignored one) and run every command in
it, so that the corpus, the manifest and any failure cannot be committed by accident.

1. Emit the corpus. `--out` must be missing or empty, and `--cases` is at most 1,000,000. Path profiles are not
   emitted.

   ```console
   $ certfuzz emit --out corpus --profile rfc5280 --seed 1 --cases 20 --format json > manifest.json
   ```

   For a test that only needs certificates that must be accepted, add `--violations never`; every case then conforms.
   `--violations entry=N` makes every case break one rule: N counts the entries of the profile's catalog from 0, and the
   encoding deviations follow the catalog, so an N past the catalog selects a deviation (the `violation` of each case in
   the manifest says which rule it is). Only an N past both is refused, with the valid range. Some entries make no case
   in a profile (on `rfc5280`, for example, 80, 99 and 100): each case is then listed under `skipped`, and the exit
   status is still 0, so check that `cases` is not empty.

   ```console
   $ certfuzz emit --out valid --profile rfc5280 --seed 1 --cases 20 --violations never
   ```

   Names and validity dates are random, not realistic: the names are strings of random characters and the dates are
   spread over decades, so a certificate may be expired or not yet valid. The expected outcomes are for parsing and the
   signature check, which do not look at the clock; a test that validates against the current time must fix that time
   or ignore time errors.

2. Read `manifest.json`: `cases[]` has `index`, `files` and `violation` per case, and `skipped` lists the indexes for
   which the profile made no case. Each case `NNNNNN` has `NNNNNN.der` (the certificate), `NNNNNN.pem`,
   `NNNNNN.issuer.der`, `NNNNNN.replay` and `NNNNNN.json`. `NNNNNN.issuer.der` is not a certificate: it is the
   SubjectPublicKeyInfo of the key that signed the certificate, which a test gives to its library as the key to verify
   the signature against (`files.issuer_der` is null when there is none). The files are described in the
   [formats guide](https://github.com/progwriter/certfuzz/blob/main/docs/formats.md#case-files-of-certfuzz-emit).

3. Read `NNNNNN.json` for the expected outcome of each operation. `expect.parse`, `expect.verify` and `expect.path`
   each have a `verdict` (`accept`, `reject` or `either`) and a `feature`; `either` with a `feature` means that a
   library that has the feature is expected to reject. Also read:
   - `excused_without`: features that a library may lack. A library without one of them may reject the case, so an
     `accept` is not a promise to it;
   - `rows[]`, with `relaxed` set on a row where an accept is allowed, and `labels` and `violation`, which say what was
     broken. The case-level `expect` already accounts for relaxed rows.

4. Make the user's tests loop over the corpus. For every case: `accept` means the library must accept, unless it lacks
   a feature in `excused_without`; `reject` means it must reject; `either` means that any answer is correct. Call the
   library's parse function on `NNNNNN.der` for `expect.parse`, and its signature check on `NNNNNN.der` with
   `NNNNNN.issuer.der` for `expect.verify`. `expect.path` is not for a test of this corpus: an emitted case is one
   certificate and a key, and path cases come only from `certfuzz-run`; `emit` refuses the path profiles. A failure is
   a case to explain, not yet a bug: read `labels` and `violation`, and run `certfuzz explain` on the replay file.

   ```console
   $ certfuzz explain corpus/000007.replay --format json > explain.json
   ```

   `explain.json` has `violation`, `labels`, `rows[]` (`clause`, `expect`, `level`, `party`, `relaxed`) and
   `excused_without`.

Commit the corpus only if the user wants it in their repository; otherwise regenerate it in the test setup from the
same arguments and version.
