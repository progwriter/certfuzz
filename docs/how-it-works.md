# How certfuzz works

A visual tour of the three ideas the rest of certfuzz rests on: how a case is generated, what its labels say, and what
the Duvet annotations add. [tutorial.md](tutorial.md) shows the same things in code.

## Generation

Every case is a function of four inputs: the certfuzz version, the profile, a seed and the **choice sequence**.
Generators do not call a random number generator directly; they draw typed choices (integers, booleans, byte strings)
from a `TestCase`. A fresh case draws them from a seeded PRNG; a replay draws them from a stored sequence. The
certificate is built as a tree, deviations are applied to the tree, the TBSCertificate is encoded once, and the
signature is computed last, over exactly those bytes.

```mermaid
flowchart LR
    seed(["seed"]) --> tc["TestCase<br/>records every choice"]
    stored(["stored choices"]) -. replay .-> tc
    tc --> gens["generators<br/>names, validity, serial,<br/>extensions, keys from the pool"]
    gens --> parts["CertParts<br/>(conforming)"]
    tc --> pick{"one choice picks<br/>a violation"}
    parts --> pick
    pick -- "none" --> tbs
    pick -- "catalog entry<br/>(breaks one profile rule)" --> tbs
    pick -- "encoding deviation<br/>(at one node)" --> tbs
    tbs["TBS tree<br/>with labels on its nodes"] --> enc["encode once"]
    enc --> sign["sign those exact bytes"]
    sign --> case[["Case<br/>DER + labels + choices + pool seed"]]
```

Because the TBS is signed after the deviation, a certificate whose TBS contains BER or malformed content still has a
valid signature: a target that rejects it rejects the encoding, not the signature. A deviation applied after signing
is labelled `pki.signature.stale`, except the `pki.signature.ecdsa-*` and `pki.signature.rsa-length` edits: some of
their forms still verify under a lenient verifier, so each label says which.

The keys come from a `KeyPool` derived from its own seed; a case stores only the index of each key it used, so the
pool seed and the choices are enough to rebuild the exact certificate.

### Shrinking works on choices, not bytes

```mermaid
flowchart LR
    fail["failing case<br/>choices c1 … cN"] --> pass["shrink pass<br/>delete, zero, lower,<br/>reorder choices"]
    pass --> regen["regenerate from<br/>the smaller sequence"]
    regen --> same{"fails the<br/>same way?"}
    same -- yes --> keep["keep it"] --> pass
    same -- no --> drop["discard"] --> pass
```

The shrinker never edits a certificate. It edits the choices and runs the generator again, so every smaller case is
one the generator could have produced: signatures are recomputed and links between certificates stay consistent.
"The same way" is the `origin` the property returns. The engine's runner shrinks property-test failures; the
differential runner shrinks the example of each new cause with `--shrink` (see [Causes](#causes)).

### Chains

A chain case is a graph of entities whose edges are certificates. The generator starts from a straight chain and then
applies **edge defects** (each breaks one step of RFC 5280 section 6) and **graph extras** (each adds another candidate
path). Some defects only put a policy extension (certificatePolicies, policyMappings, policyConstraints,
inhibitAnyPolicy) on a certificate; they stop a path only when the context asks for policy processing, where the RFC
5280 6.1 valid policy tree decides. Other defects put nameConstraints on a CA (permitted and excluded subtrees of DNS,
IP, email, URI and directoryName, and the catalog's malformed encodings of them) and give the leaf IPv6, email, URI and
CN-only names (the peer name asked for is a DNS, IP or email one); whether a name is stopped is read back from the
certificates' bytes (RFC 5280 4.2.1.10 and 6.1.3). The validation context is drawn from the same choices.

```mermaid
flowchart BT
    leaf["leaf"] -->|"issued by"| ca2["CA 2"]
    ca2 -->|"issued by"| ca1["CA 1"]
    ca1 -->|"issued by"| root(("root<br/>anchor"))
    ca1 -.->|"cross-sign (extra)"| root2(("other root<br/>anchor"))
    leaf -.->|"same name, other key<br/>(decoy extra)"| decoy["decoy CA"]
    ca2 -.->|"same name, new key<br/>(self-issued extra)"| ca2b["CA 2, new key"]
    ctx["context: time, purpose,<br/>peer name, max depth, policies"] --- leaf
```

Each case carries its **expectation**: whether some path from the leaf to an anchor is valid under certfuzz's model of
the RFC 5280 rules, and if not, the labels of what blocks every path. This is a model, not a reference validator.
Defects may also sit on a trust anchor's certificate (validity, CA-ness, name constraints): RFC 5280 6.1.1 takes the
anchor as given, so the expectation ignores them, and a library that checks its anchors shows up as a divergence. A
CA anchor may also be a version 1 certificate (no extensions): the OpenSSL family takes a self-signed one as a CA,
webpki reads only version 3 and leaves it out.

## Labels

A label is a small record attached to a node of the tree, or to the whole case:

```rust
pub struct Label {
    pub id: &'static str,                // "asn1.length.long-form-short"
    pub clause: &'static [&'static str], // Duvet targets of the rule it breaks
    pub kind: LabelKind,                 // what the bytes still are
    pub visibility: Visibility,          // whether the bytes alone decide it
}
```

The **kind** says how bad the result is:

```mermaid
flowchart LR
    any["a labelled case"] --> der{"valid DER?"}
    der -- "yes, a rule above<br/>the encoding is broken" --> validder["ValidDer<br/>pki.*, br.*"]
    der -- no --> ber{"valid BER?"}
    ber -- yes --> bernotder["BerNotDer<br/>indefinite length,<br/>BOOLEAN true as 0x01"]
    ber -- no --> invalid["InvalidBer<br/>INTEGER 00 05,<br/>IA5String with non-ASCII"]
    any -.-> unrep["Unrepresentable<br/>outside the model; no rule broken"]
```

Some encoding labels, as bytes (each checked against certfuzz's reader):

| Bytes | Label | Kind |
|---|---|---|
| `02 01 05` | none: INTEGER 5 in DER | |
| `02 81 01 05` | `asn1.length.long-form-short` | BerNotDer |
| `30 80 02 01 05 00 00` | `asn1.length.indefinite` | BerNotDer |
| `01 01 01` | `asn1.boolean.non-ff-true` | BerNotDer |
| `02 02 00 05` | `asn1.integer.redundant-leading-octet` | InvalidBer |

The **visibility** says whether a reader can recover the label from the bytes. `Bytes` labels (most encoding labels)
are reported by certfuzz's tolerant reader when it reads the certificate back; `Schema` labels (most `pki.*` and
`br.*` labels, and `pki.signature.stale`) depend on what a field means or on how the case was made.

### The label families

About 250 label ids exist, in three namespaces:

| Namespace | What breaks | Examples |
|---|---|---|
| `asn1.*` (about 55) | X.690 / X.680: framing, lengths, tags and the content of universal types | `asn1.length.indefinite`, `asn1.tag.high-form-low-number`, `asn1.time.lowercase-z`, `asn1.string.utf8-overlong`, `asn1.order.set-of-unsorted` |
| `pki.*` (about 130) | RFC 5280 and related RFCs, on one certificate | `pki.extension.duplicate`, `pki.basic-constraints.ca-false-explicit`, `pki.san.dns-not-ia5`, `pki.signature.stale` |
| `pki.chain.*` (some of the above) | RFC 5280 section 6 and the shape of the graph | `pki.chain.expired`, `pki.chain.path-len-exceeded`, `pki.chain.decoy-ca`, `pki.chain.cross-signed` |
| `br.*` (about 65) | CA/Browser Forum Baseline Requirements 2.3.1 | `br.leaf.*`, `br.ca.key-usage-bits`, `br.key.algorithm-encoding` |

Labels are what the differential groups findings by: the group key is the finding's kind and the case's label set, so a
split between two parsers on every certificate with `asn1.length.indefinite` lands in one group, whatever targets ran.

A BR chain (`profile=br`) with `violations-max` also takes the entries of `pki::br_catalog()` that leave what path
validation reads as it was.

To list them: `pki::violations()` has a row for every label id but the six `asn1.reader.*` facts, with the level of the
rule (`RuleLevel`; `Stimulus` marks a condition the generator set up on purpose, not a broken rule), whom it binds
(`Party`), what a conforming target answers to parse, verify and path (`Expect`), and how a case gets the label
(`Trigger`: a catalog or BR entry, an encoding deviation, a chain defect or extra, or nothing of its own).
`pki::catalog()` and `pki::br_catalog()` return the violation entries with their labels, and `pki::deviations()` the
encoding deviations. A `Case` records what it applied in `violation`, and `PathCase::applied()` what each certificate of
a chain got (a deviation by its id, an entry, a defect or an extra by the id of its row). The expectations are what the
specification asks for (a rule that binds only the issuer is left to the target); `diff` compares them with what targets
did.

## The results matrix

`diff::Matrix` counts, per violation row (`pki::violations()` plus `conforming`, the cases with no label), target and
operation (parse and verify; a `+received-tbs` sibling is a column of its own), what the targets did: `accept`,
`reject` per class, `excused`, `relaxed` (the case was judged by a relaxed expectation, below), `gated` (the target
did not declare what the case needs, never a verdict), `unsupported`, `crash`, `timeout`, `resource`, `violation` and
`not_run`. A case counts in the row of each label it
carries and of the violation it applied. `alone` repeats the counts for the cases whose other labels all expect an
accept of that target. The expectation of a row is resolved per target: `Either(Some(f))` is a reject for a target that
declares `f`. A reject of a case whose bytes mark a policy extension critical by a target that does not declare
`PolicyExtensions` is `excused`, as the differential excuses it (RFC 5280 4.2): it is counted apart from the rejects,
is never `rejects-benign` and takes no part in a `split`; accepts are judged by the rows as usual.
A case whose violation is `extn-value` (BER inside the extnValue of an extension) expects no more than `Either` of a
parse for the labels inside the value of an extension that RFC 5280 4.2 does not require targets to recognise (every
extension but keyUsage, certificatePolicies, subjectAltName, basicConstraints, nameConstraints, policyConstraints,
extKeyUsage and inhibitAnyPolicy) and that is not marked critical, since a target may never decode it and a target that
cannot process a critical extension must refuse it. The extension is read from the bytes, as a label does not name it;
a critical flag that is not a BOOLEAN counts as critical. The `expected` of the cell stays that of the row; in such a
case an accept is not `accepts-must-reject`, a split of targets is flagged as on an `Either` row, and `relaxed` counts
the case. A malformed value of a required or a critical extension keeps the row's verdict.

Flags, advisory: `accepts-must-reject` (an accept where the row expects a reject, even if every target accepts, which
no group report shows), `rejects-benign` (an alone reject where the row expects an accept, and any reject of a
`conforming` case) and `split` (accepts and rejects among targets on alone cases of an `Either` row). `example_case`
is the lowest case number that raised a flag: the offset of the case's seed from the seed of the run, so the same seed
and a case count above it make the case again.

The path operation is counted by `Matrix::add_path` over the cases of a path run (a chain profile, the BetterTLS cases or
a replay). A path case counts in the row of every label of its certificates and of its context and of every violation
applied to it (`PathCase::applied`), and in `conforming` when it has no label. What a target should answer is the case's
expectation (a valid path exists or it does not), the same for every row of the case, so a path cell has no `alone`
count; it counts instead, in `path`, the answers of the target against the expectations of the cases: `agree`,
`disagree` (a finding against the expectation or, for a verdict that is the expectation, an accepted chain that is not a
valid path) and `undecided` (the search for a path gave up). A disagreement is in exactly one of `unexplained` (the ones
to look at), `flagged` (explained by the features of a target without a model, `feature_only`, or by a model that
cannot tell, `undetermined` per reason, `certificate-violation` included) and `explained` (with `classes`, the count
per class). `model_mismatch` counts the agreeing verdicts that the target's model does not predict, a subset of
`agree`; an accepted chain that is not a valid path is a disagreement only, even if its verdict is also a model
mismatch. The verdicts on a case whose expectation is not known are `undecided`, so a split among targets on such a
case is never counted under the class `search-limit` that the report explains it by. The flag
`path-expectation-conflict` marks a row whose table verdict for paths is a reject but whose label is on a certificate
of the expected path of a case that targets accepted, where the table and the model disagree about the rule; a label
on a certificate that is not on the path is no conflict, as the case does not accept it.

A case that a corpus states (`ExternalPathCase`, from `io`: the x509-limbo testcases) has certificates, a context and a
verdict, and no graph, choices or labels, so there is nothing a model can explain it by.
`Differential::run_external_cases` sends it through the same gating and drivers, with the signature algorithms and name
constraint kinds read from the pool's certificates (for a case that expects a path, a target without a signature
algorithm skips it; a reject by a target without a name constraint kind that a CA of the pool constrains and a
certificate below it presents is flagged as feature-only); a verdict that is not the corpus's is a `VsExpectation`
finding, unexplained unless it is that reject, and a split marks the targets that are wrong. `Matrix::add_external`
counts these cases per target (`external` in the JSON: `counts` and `path`, over all cases, with no row each) and keeps
a gated flag under the id of the case, so that the cause is `{target, path, <testcase id>, path-unexplained}`; a cause
of a corpus case is named by the case, not by a label. The reader (`io::read_limbo`, feature `limbo`) maps the testcase
fields and skips and counts those a path request cannot carry (CRLs, client validation, a key usage or signature
algorithm list, an extended key usage that is not one purpose, features it does not run, the other side of a conflicting
pair, a validation time with a fraction of a second, an unreadable testcase); see the [runner's
README](../adapters/rust/README.md#limbo).

An input of a corpus of files (`ParseInput`: a name and bytes, no expectation; AWS-LC's `cert_corpus` is one) goes
through the parse operation only: `Differential::run_parse_inputs` asks every target that declares it, with no
verification and no field comparison, and `CorpusReport` counts what each target did and the inputs on which targets
split, by who accepted and who rejected, and by pair. A split never gates. `Matrix::add_parse_input` counts per target
(`corpus` in the JSON) and keeps a crash, timeout, resource or violation flag under the row `corpus:<file name>`, so
that the cause is `{target, parse, corpus:<file name>, crash}`. The runner reads the directory under bounds, never
follows a symlink and replays an input by path and SHA-256; see the [runner's
README](../adapters/rust/README.md#corpus).

With the `serde` feature the matrix serializes as JSON, which `certfuzz-run run --matrix FILE` writes: `format` (1),
`certfuzz_version`, `profile`, `seed`, `cases`, `targets` (`name`, `ops`, `features`) and `rows` (sorted by `id`: `id`,
`level`, `party`, `clause` (from the row of the violation table), `expect` per operation as `verdict` and `feature`,
`cases`, `cells` sorted by target and operation). A cell has `target`, `op`, `expected` (the row's verdict for that
target), `counts`, `alone` (`accept`, a `reject` object per class, `excused`, `relaxed`, `gated`, `unsupported`,
`crash`, `timeout`, `resource`, `violation`, `not_run`), `groups` (how many report groups whose key contains the row id
have a finding about the target in that operation, once per group), `flags`, `example_case`, `causes` (when not empty:
per gated flag, `cases` that raised it in the cell and the lowest case number of one, `example`) and, for a path cell,
`path` (`agree`, `disagree`, `undecided`, `unexplained`, `flagged`, `feature_only`, `undetermined`, `explained`,
`classes`, `model_mismatch`). Values are counts and
kebab-case strings, with no floats, times or paths, so the same verdicts write the same bytes. The `quote` of a row
comes with the rows' quotes. Tables and pages are made by a tool that reads the file.

## Causes

A **cause** is a flagged cell of the matrix, keyed by `(target, op, row, flag)` where `row` is a violation id or
`conforming`; the label combination of a case is not part of it, so a cause survives other labels on its cases and
targets added to a run. The gated flags are the ones that say a target or the table is wrong: `accepts-must-reject`,
`rejects-benign`, `path-expectation-conflict`, `path-unexplained` (a path cell with `unexplained` above 0),
`model-mismatch` (`model_mismatch` above 0) and `crash`, `timeout`, `resource`, `violation` (counts above 0). A
`split` (implementation-defined behaviour on an `Either` row) and the path divergences that a model explains or flags
are counted and never gate (the path findings count once each, however many targets and rows they are in, so the
number is that of the path report's explained and flagged findings). `Matrix::causes` lists them, sorted, with the
cases that raised the flag in the cell (an accept of a relaxed row is none; a path expectation conflict is only a case
that a reachable path accepts through the labelled certificate) and an example: the lowest number of such a case,
which a shrinker starts from (both are `causes` of the cell).

`certfuzz-run run --causes-out FILE` writes the causes of a run as JSON (`format` 1, `certfuzz_version`, `profile`,
`kind` (the runner's `--kind`), `seed`, `targets` (the sorted handshake names) and `causes`). Nobody edits the file;
to accept the current state, rerun with `--causes-out` and keep the new file. With `--suppress FILE` (repeatable, one
file per run of a set) a cause of the run that no file lists is **new** and makes the exit status 1 (0 when nothing is
new; 2 for any error, a usage error, an I/O error or a refused suppress file, as in diff(1)). A listed cause that the
run did not produce is **gone**, which is only reported (a run need not reach every cause, and a fixed bug shows up
there), but only for the files whose `profile` and `kind` are those of the run: the files of other runs of the set
still suppress, without being about this one, and only for a target that is in the run's targets and in the file's
`targets`, so a run of fewer targets than the file's does not report the others as gone. Matching is exact on the four
fields. A cause can be new only because the suppressing run did not reach it.

With `--shrink`, the runner shrinks the example of each new cause (`certfuzz::diff::shrink_cause` for parse and verify,
`shrink_path_cause` for path): case n is drawn again from the run's seed + n, and its choices go to the engine's
shrinker with the predicate that the case still raises exactly this cause. A candidate is drawn again from its choices
and run on the target of the cause alone, because none of the flags it shrinks (`accepts-must-reject`, `rejects-benign`,
`crash`, `timeout`, `resource`, `violation`) is judged from another target's answer; the judgement is that of a run, a
matrix of that one case (`Cause::is_raised_by`), so the other labels of the case, the relaxed rows and the excused
rejects count as they do there. Labels are free to change. An unattributed accept lands in every reject row of its case,
and shrinking finds the row that carries it alone. The shrink ends at a fixed point of the passes, on its budget
(`--shrink-calls`, and the engine's limit on consecutive candidates that find nothing smaller), on the wall-clock cap
(`--shrink-secs`, kept by the runner: the engine has none, since a time limit makes the result depend on the machine) or
because the example does not raise the cause again, in which case the example is written unshrunk and reported as not
reproduced. Causes that differ in the target only (the same example, operation, row and flag) share one shrink
(`shrink_or_reuse`): the shrunk case of the first is kept for each other target after one run if it raises the cause
there too, and that target is shrunk on its own if not. The report and the files stay one per cause.

A path cause is shrunk the same way: the chain is generated again from the shrunk choices of the chain profile
(`PathCase`), run on the target of the cause alone (`Differential::run_path_case_on`) and judged by a matrix of that one
chain (`Cause::is_raised_by_path`). One target is enough for every path flag, `path-unexplained` and `model-mismatch`
included: each is about the answer of that target against the expectation, its own model and the chain it accepted. Only
a split among targets reads the others, and no cause is made of it. If the shrink found something smaller, the example
and the shrunk chain are each run once on every path target of the run, and a target other than the cause's whose
standing against the expectation (agrees, disagrees explained or unexplained, undecided, no answer) differs between the
two is reported as drifted, before and after: the shrink kept the cause on its target and left what the others do with
the chain. These two runs are not calls of the shrink and the time cap does not apply to them. A BetterTLS fixture or a
limbo testcase has no choices, so its causes are not shrunk and nothing is run for them. The report lines and the files
written are described in the [runner's README](../adapters/rust/README.md).

## Targets that do not process policies

RFC 5280 4.2 has a validator refuse a certificate with a critical extension it does not recognise. A target that
processes none of certificatePolicies, policyMappings, policyConstraints and inhibitAnyPolicy (webpki, for one) refuses
every certificate that marks one of them critical, and conforming draws do: policyConstraints and inhibitAnyPolicy must
be critical, policyMappings should be, certificatePolicies may be. Two things deal with it:

- **The `PolicyExtensions` feature** is declared by a target that never refuses a certificate for marking
  certificatePolicies, policyMappings, policyConstraints or inhibitAnyPolicy critical (a target that processes them, or
  at least recognises them). It is descriptive and gates nothing, so no case is withheld. In the parse and verify
  differential, a target that does not declare it has its reject of a case with one of the four critical left out of the
  split: the case is judged among the other targets. A crash, a timeout or a violation of that target still counts, and
  so does the same reject from a target that declares the feature. The run's target lines show how many rejects were set
  aside this way as `excused` (also counted in `reject`).
- **`--profile rfc5280;policy-critical=off`** is how to judge every violation on such a target. It draws no critical
  policy extension in a conforming certificate, and a CA has no policy controls then (one of them non-critical would
  break a rule, and conforming draws break none). A seed that has no critical policy extension without the option gives
  the same certificate with it; one that has has later draws shifted, so it gives a different certificate, not the same
  one minus those extensions. The labelled violations that are about a policy extension keep it. Run the violations with
  it off to see what the target says about the names, fields and signatures that the critical extension would otherwise
  hide behind its reject.

The option is part of the profile's configuration (`rfc5280;subject=…;issuer=…;violations=…;policy-critical=off`), so a
case replays with it, which is what keeps a replay safe; without it the configuration is as it was.

## Duvet annotations

[Duvet](https://github.com/awslabs/duvet) links code to the specification text it implements. certfuzz uses it so that
every label points at a rule, and every rule a label names is quoted, verbatim, next to a test that produces the label.

```mermaid
flowchart LR
    spec[("pinned spec texts<br/>RFC 5280, BR 2.3.1,<br/>X.680 / X.690")] --> quote
    subgraph code["crates/certfuzz/src/pki/alt_name.rs"]
        label["Label { id: 'pki.san.dns-not-ia5',<br/>clause: [rfc5280#section-4.2.1.6] }"]
        impl["//= rfc5280#section-4.2.1.6<br/>//= type=implementation<br/>//# ... MUST be stored in the dNSName ...<br/>fn to_node()"]
        test["//= rfc5280#section-4.2.1.6<br/>//= type=test<br/>//# ... MUST be stored in the dNSName ...<br/>fn a_dns_name_outside_ia5_is_labeled()"]
    end
    quote{{"cargo xtask duvet"}}
    impl --> quote
    test --> quote
    label --> quote
    quote --> snap[".duvet/snapshot.txt<br/>(committed)"]
```

In the source this looks like:

```rust
#[test]
fn a_dns_name_outside_ia5_is_labeled() {
    //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
    //= type=test
    //# When the subjectAltName extension contains a domain name system
    //# label, the domain name MUST be stored in the dNSName (an IA5String).
    let name = GeneralName::dns("b\u{fc}cher.example");
    assert_eq!(ids(&name.to_node()), ["pki.san.dns-not-ia5"]);
}
```

What `cargo xtask duvet` (part of `cargo xtask ci --full`) checks, and what that buys:

- **The quote is real.** Every `//#` line must occur in the cited section of the pinned text, so a citation cannot
  paraphrase or drift. The texts are committed with their sha256 sums (the ITU-T texts are fetched locally, since they
  cannot be redistributed).
- **Every label is tested against its rule.** Each clause in a `Label`'s `clause` list must be quoted by a `type=test`
  annotation somewhere under `crates/`. A label cannot claim to break a rule that no test demonstrates.
- **Every label has a row.** The violation table (`pki::violations()`) must have one row for each label id, so a new
  label cannot be added without saying whom its rule binds and what a conforming target does.
- **Coverage is reviewable.** The committed snapshot lists every cited requirement with whether it is implemented,
  tested or both (`TEXT[implementation,test]`). Adding, removing or changing a citation changes the snapshot, so it
  shows up in review. It currently covers 9 specifications and about 100 sections, plus the ITU-T citations listed in
  `.duvet/itu-citations.txt`.
- **The MUSTs of RFC 5280 4.1, 4.2 and 6.1 are accounted for.** Each is quoted by a test or a citation, or has an
  entry in `.duvet/exceptions/` (certfuzz will not generate it) or `.duvet/todos/` (it could, and the reason says
  what is missing), so the gaps are a reviewed list and a new MUST in a spec update fails the gate. BR 7.1 and the
  SHOULDs are only counted.
- **Reports say which rule was broken.** Because labels carry their clauses, a finding about a target can be traced from
  the label to the exact sentence of the RFC or X.690.

What it does not buy: Duvet checks that a citation exists and quotes the text. It does not check that the code does
what the sentence says; the tests and review do that.
