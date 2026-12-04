# Spec traceability

Code cites the requirements it implements or tests with Duvet annotations (`//= <spec>#<section>`, optional `//=
type=...`, then the quoted text on `//#` lines). `cargo xtask duvet` verifies the pinned specification texts in
`.duvet/specifications/` (`SHA256SUMS`) and runs `duvet report --ci=true` against the committed `.duvet/snapshot.txt`;
any difference fails. After an intended change run `cargo xtask duvet --update` and commit the new snapshot. The task
always passes `--ci` explicitly, so the `CI` environment variable (which also makes Duvet compare the snapshot) changes
nothing. The gate is part of `cargo xtask ci --full`. Duvet keeps what it extracted into `.duvet/requirements/` and
reuses it for specifications that are no longer configured, so the task deletes that directory before every run.

ITU-T X.680 and X.690 (02/2021) cannot be redistributed. `cargo xtask fetch-specs` downloads the PDFs from itu.int
(pinned by sha256), converts them with `pdftotext` or, failing that, Python `pypdf`, and writes Duvet markdown to
`.duvet/specifications/itu/`, which git ignores. It fails when neither converter is available. Each converted file
records below its title the extractor, its version and the sha256 of the text; `fetch-specs` warns when that hash
differs from the one pinned in `xtask/src/fetch.rs` for the extractor, or when the extractor is not pinned, since the
quotes in the source are matched against this text (pypdf 6.19.0 is pinned; add pdftotext's hash after checking it).
Clauses become headings named by their number: X.690 clause 8.3.2 is `.duvet/specifications/itu/x690.md#8-3-2`.

Annotations on these texts use `//~` and `//%` where the others use `//=` and `//#`; `.duvet/itu.toml` reads only
those, so the committed snapshot never mentions the ITU texts. `cargo xtask duvet` checks them (quotes must occur in
the clause) when the texts are present and otherwise warns, and `ci --full` prints `SKIP (ITU-T texts not fetched)`.
`cargo xtask duvet` also enforces, without Duvet or the texts, that an annotation uses one style throughout, that every
citation is followed directly by a quote, that `//=` never cites an ITU text (its quote would reach the snapshot) and
that `//~` cites only ITU texts, and it fails if the committed snapshot mentions one. The ITU pass has no snapshot and
needs the texts, so the citations themselves (target and type, never ITU text) are listed in
`.duvet/itu-citations.txt`: adding, deleting or changing an ITU annotation fails `cargo xtask duvet` until
`cargo xtask duvet --update` rewrites the list, whether or not the texts are present.

`Label.clause` holds Duvet targets (`&[".duvet/specifications/itu/x690.md#8-3-2"]`), and `cargo xtask duvet` checks, by
reading the `Label { … }` literals under `crates/` with proc-macro2, that every target of every label is cited by an
annotation of `type=test` in the source, so the rule a label names is quoted and verified where it is produced. A
label with no clause must be `Unrepresentable`; a clause that is not a list of string literals is an error.
