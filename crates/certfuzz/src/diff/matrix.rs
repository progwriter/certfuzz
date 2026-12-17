// SPDX-License-Identifier: Apache-2.0
//! The parse, verify and path results matrix.
//!
//! Owns counting what every target did with every case per violation: the
//! rows (one per [`Violation`](crate::pki::Violation) id and a `conforming`
//! row), the columns (target and operation), the cells and their flags.
//! Must not contain target calls, transports or a presentation: the types
//! derive `serde::Serialize` with the `serde` feature and a tool outside
//! certfuzz renders them.
//!
//! A case counts in the row of every label it carries and of the violation
//! it applied; a case without labels counts in `conforming`. An accept is
//! judged against the row alone: it is wrong if the row expects a reject,
//! whatever else the case carries. A reject is judged only on the cases
//! where every other label of the case expects an accept of the target for
//! the operation (`alone`), since otherwise another label may be the cause.
//! A reject of a case whose bytes mark a policy extension critical, by a
//! target that does not declare [`Feature::PolicyExtensions`], is excused as
//! in the differential (RFC 5280 4.2 has such a target refuse the extension):
//! it is counted as `excused` instead of as a reject, so it is never
//! `rejects-benign` and takes no part in a `split`. Accepts are judged by
//! the rows as usual.
//!
//! A case whose violation is `extn-value` (BER inside the extnValue of an
//! extension) counts the rows of the labels inside the value of an extension
//! that RFC 5280 4.2 does not require targets to recognise and that is not
//! critical (a target that cannot process a critical extension must refuse
//! it) with a parse reject relaxed to `Either`, as design 0008 has it: a
//! target may never decode such a value. The cell keeps the expectation of
//! the row, and counts the cases judged by the relaxed one in `relaxed`.
//!
//! The expectations are those of the rows ([`Expect`]) resolved for the
//! features a target declares. The path operation is counted by
//! [`Matrix::add_path`] (see the `path` module).
//!
//! A cell also counts the report groups whose key contains the row id and
//! that have a finding about the target, once per group ([`Cell::groups`]),
//! so that a reader can tell a row with a few groups of many cases from
//! one with many groups.
//!
//! Left for later: the `quote` of a row (it waits for the rows to have
//! quotes). The number that names a case, and so
//! the `example_case` of a flagged cell, is the offset of the case's seed
//! from the seed of the run; the same seed and a case count above that
//! number make the case again.

use std::collections::{BTreeMap, BTreeSet};

use super::causes::CauseFlag;
use super::differential::{CaseResult, Observed, excused_without};
use super::path_report::PathGroupKey;
use super::report::{GroupKey, Kind};
use crate::pki::{
    Case, Expect, Expected, Party, RuleLevel, TargetFeature, labels_in_optional_extension_values,
    violations,
};
use certfuzz_adapter::{Feature, Handshake, Op, Outcome, RejectClass, Verdict};

mod corpus;
mod path;

pub use corpus::CorpusCell;
pub use path::PathCounts;

/// The version of the JSON layout; raised on any incompatible change.
pub const FORMAT: u32 = 1;

/// The id of the row of the cases that carry no label.
pub const CONFORMING: &str = "conforming";

/// An operation of the matrix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
pub enum MatrixOp {
    /// Decode the certificate.
    Parse,
    /// Check its signature.
    Verify,
    /// Validate a chain; counted by [`Matrix::add_path`].
    Path,
}

impl MatrixOp {
    fn of(op: Op) -> Self {
        match op {
            Op::Parse => Self::Parse,
            Op::Verify => Self::Verify,
            Op::Path => Self::Path,
        }
    }
}

/// What a row's expectation resolves to for one target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
pub enum Resolved {
    /// The target should accept.
    Accept,
    /// The target should reject.
    Reject,
    /// The specification leaves it to the target.
    Either,
}

/// What a flag of a cell says. Advisory: none changes the exit status of a
/// run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
pub enum Flag {
    /// The target accepted a case of a row that expects a reject.
    AcceptsMustReject,
    /// The target rejected, alone, a case of a row that expects an accept,
    /// or any case of `conforming`.
    RejectsBenign,
    /// Among the targets, some accepted and some rejected the cases of an
    /// `Either` row that carry no other label that could be the cause.
    Split,
    /// A path case whose expectation is a valid path has a certificate on
    /// that path with the row's label, and the row expects a reject in
    /// paths (`expect.path`): the table and the model disagree about the
    /// rule. Raised in the cells of the targets that accepted.
    PathExpectationConflict,
}

/// The expectation of a row in one operation, as the table says it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct ExpectedView {
    /// `accept`, `reject` or `either`.
    pub verdict: &'static str,
    /// The feature that decides it, if one does.
    pub feature: Option<&'static str>,
}

/// The expectation of a row per operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct ExpectView {
    /// Decode.
    pub parse: ExpectedView,
    /// Check the signature.
    pub verify: ExpectedView,
    /// Validate a chain.
    pub path: ExpectedView,
}

/// What one gated flag counts in a cell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct CellCause {
    /// The cases that raised the flag.
    pub cases: u64,
    /// The lowest number of one.
    pub example: u64,
}

/// Outcome counts of the cases of a cell.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct Counts {
    /// Accepted.
    pub accept: u64,
    /// Rejected, per class (`encoding`, `structure`, `policy`, `signature`,
    /// `algorithm`, `time`, `usage`, `name`, `path`, `other`).
    pub reject: BTreeMap<&'static str, u64>,
    /// Rejected by a target that does not process policy extensions a case
    /// that marks one critical, which the differential excuses; counted
    /// instead of `reject`.
    pub excused: u64,
    /// Judged by a relaxed expectation: the row expects a reject of this
    /// target and the case is an `extn-value` deviation in the value of an
    /// optional extension, where either is expected. Counted besides
    /// `accept` and `reject`, so that an accept of a row that expects a
    /// reject, with no flag, can be told from one the row never expected.
    pub relaxed: u64,
    /// Not asked: the target did not declare what the case needs.
    pub gated: u64,
    /// Answered `Unsupported` to a request it had not declared.
    pub unsupported: u64,
    /// The target crashed.
    pub crash: u64,
    /// The target did not answer in time.
    pub timeout: u64,
    /// The target ran out of a resource the driver limits.
    pub resource: u64,
    /// The target broke the contract.
    pub violation: u64,
    /// The driver did not run the request.
    pub not_run: u64,
}

/// What one target did with one case in one operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Seen {
    Accept,
    Reject(&'static str),
    Excused,
    Gated,
    Unsupported,
    Crash,
    Timeout,
    Resource,
    Violation,
    NotRun,
}

impl Counts {
    fn add(&mut self, seen: Seen) {
        match seen {
            Seen::Accept => self.accept += 1,
            Seen::Reject(class) => *self.reject.entry(class).or_default() += 1,
            Seen::Excused => self.excused += 1,
            Seen::Gated => self.gated += 1,
            Seen::Unsupported => self.unsupported += 1,
            Seen::Crash => self.crash += 1,
            Seen::Timeout => self.timeout += 1,
            Seen::Resource => self.resource += 1,
            Seen::Violation => self.violation += 1,
            Seen::NotRun => self.not_run += 1,
        }
    }
}

/// One target and one operation of one row.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct Cell {
    /// The target's handshake name.
    pub target: String,
    /// The operation.
    pub op: MatrixOp,
    /// What the row expects of this target, features resolved.
    pub expected: Resolved,
    /// Every case of the row.
    pub counts: Counts,
    /// The cases of the row whose other labels all expect an accept.
    pub alone: Counts,
    /// How many report groups ([`GroupKey`]) whose key contains the row id
    /// the target is in a finding of, in this operation: the divergences
    /// the group reports list, counted once per group however many cases
    /// make it. A group of a case without labels counts in `conforming`.
    pub groups: u64,
    /// What the cell says is wrong or interesting.
    pub flags: BTreeSet<Flag>,
    /// The lowest number of a case that raised a flag.
    pub example_case: Option<u64>,
    /// Per gated flag of [`CauseFlag`], how many cases raised it in this
    /// cell and the lowest number of one: the accepts that `accepts-must-reject`
    /// flagged (a relaxed accept is none), the unexplained divergences of a
    /// `path-unexplained`, the crashes of a `crash`, and so on. Unlike
    /// `example_case` it is per flag.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "BTreeMap::is_empty"))]
    pub causes: BTreeMap<CauseFlag, CellCause>,
    /// For a path cell, what the verdicts come to against the expectation of
    /// each case; none for parse and verify.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub path: Option<PathCounts>,
}

impl Cell {
    fn new(target: &str, op: MatrixOp, expected: Resolved) -> Self {
        Self {
            target: target.to_owned(),
            op,
            expected,
            counts: Counts::default(),
            alone: Counts::default(),
            groups: 0,
            flags: BTreeSet::new(),
            example_case: None,
            causes: BTreeMap::new(),
            path: (op == MatrixOp::Path).then(PathCounts::default),
        }
    }
}

/// One target's answers to the cases of an external corpus.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct ExternalCell {
    /// The target's handshake name.
    pub target: String,
    /// Every case.
    pub counts: Counts,
    /// What the verdicts come to against the corpus's: every divergence is
    /// unexplained, since nothing explains a case that has no graph.
    pub path: PathCounts,
}

/// A row: one violation, or `conforming`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct MatrixRow {
    /// The id of the [`Violation`](crate::pki::Violation), or `conforming`.
    pub id: &'static str,
    /// How strongly the specification asks for the rule; none for
    /// `conforming`.
    pub level: Option<RuleLevel>,
    /// Whom the rule binds; none for `conforming`.
    pub party: Option<Party>,
    /// The clause targets of the row's label, from the violation table;
    /// empty for `conforming`.
    pub clause: Vec<&'static str>,
    /// What the row expects.
    pub expect: ExpectView,
    #[cfg_attr(feature = "serde", serde(skip))]
    verdicts: Expect,
    /// How many cases counted in the row.
    pub cases: u64,
    /// The cells, by target and operation.
    #[cfg_attr(feature = "serde", serde(serialize_with = "values"))]
    pub cells: BTreeMap<(String, MatrixOp), Cell>,
}

/// A target of the run.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct MatrixTarget {
    /// The handshake name.
    pub name: String,
    /// The operations it declares.
    pub ops: Vec<MatrixOp>,
    /// The features it declares.
    pub features: Vec<&'static str>,
}

/// The results of a run, per violation and target.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct Matrix {
    /// [`FORMAT`].
    pub format: u32,
    /// The certfuzz version that made it.
    pub certfuzz_version: &'static str,
    /// The profile configuration.
    pub profile: String,
    /// The seed of the first case.
    pub seed: u64,
    /// How many cases were added.
    pub cases: u64,
    /// The targets, sorted by name.
    pub targets: Vec<MatrixTarget>,
    /// The rows, sorted by id.
    #[cfg_attr(feature = "serde", serde(serialize_with = "values"))]
    pub rows: BTreeMap<&'static str, MatrixRow>,
    /// What every target did with the cases of an external corpus, over all
    /// of them, by target name; empty unless [`Matrix::add_external`] was
    /// called. The cases are not rows: each has an id of its own, which a
    /// cause names (see [`Matrix::causes`]).
    #[cfg_attr(
        feature = "serde",
        serde(serialize_with = "values", skip_serializing_if = "BTreeMap::is_empty")
    )]
    pub external: BTreeMap<String, ExternalCell>,
    /// What every target did with the inputs of a parse corpus, by target
    /// name; empty unless [`Matrix::add_parse_input`] was called.
    #[cfg_attr(
        feature = "serde",
        serde(serialize_with = "values", skip_serializing_if = "BTreeMap::is_empty")
    )]
    pub corpus: BTreeMap<String, CorpusCell>,
    /// The gated flags of the external cases and corpus inputs, by target,
    /// operation, case id and flag.
    #[cfg_attr(feature = "serde", serde(skip))]
    pub(crate) external_causes: BTreeMap<(String, MatrixOp, String, CauseFlag), CellCause>,
    #[cfg_attr(feature = "serde", serde(skip))]
    features: BTreeMap<String, BTreeSet<Feature>>,
    /// The path findings of the cases that a model explains or flags, once
    /// each (a finding is in several cells).
    #[cfg_attr(feature = "serde", serde(skip))]
    pub(crate) explained_path_findings: u64,
    /// The cells each report group has been counted in.
    #[cfg_attr(feature = "serde", serde(skip))]
    grouped: BTreeMap<GroupKey, BTreeSet<(&'static str, String, MatrixOp)>>,
    /// The same for the path groups.
    #[cfg_attr(feature = "serde", serde(skip))]
    grouped_paths: BTreeMap<PathGroupKey, BTreeSet<(&'static str, String, MatrixOp)>>,
}

#[cfg(feature = "serde")]
fn values<K, V: serde::Serialize, S: serde::Serializer>(
    map: &BTreeMap<K, V>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(map.values())
}

/// The feature of the contract that a [`TargetFeature`] stands for.
fn feature_of(feature: TargetFeature) -> Feature {
    match feature {
        TargetFeature::RejectsTrailingData => Feature::RejectsTrailingData,
    }
}

/// The name of `feature` in the JSON, which the runner's report uses too.
#[must_use]
pub fn feature_name(feature: Feature) -> &'static str {
    match feature {
        Feature::RejectsTrailingData => "rejects-trailing-data",
        Feature::PeerNameDns => "peer-name-dns",
        Feature::PeerNameIp => "peer-name-ip",
        Feature::PeerNameEmail => "peer-name-email",
        Feature::PurposeCheck => "purpose-check",
        Feature::PurposeOid => "purpose-oid",
        Feature::KeyUsageCheck => "key-usage-check",
        Feature::MaxDepth => "max-depth",
        Feature::PolicyCheck => "policy-check",
        Feature::NameConstraintsDns => "name-constraints-dns",
        Feature::NameConstraintsIp => "name-constraints-ip",
        Feature::NameConstraintsEmail => "name-constraints-email",
        Feature::NameConstraintsDn => "name-constraints-dn",
        Feature::NameConstraintsUri => "name-constraints-uri",
        Feature::ChecksAnchorValidity => "checks-anchor-validity",
        Feature::ChecksAnchorBasicConstraints => "checks-anchor-basic-constraints",
        Feature::AnchorOfferedAsIntermediate => "anchor-offered-as-intermediate",
        Feature::CaCertAsAnchor => "ca-cert-as-anchor",
        Feature::BacktrackingPathBuilder => "backtracking-path-builder",
        Feature::ReportsChain => "reports-chain",
        Feature::AkidIssuerMatching => "akid-issuer-matching",
        Feature::PolicyExtensions => "policy-extensions",
    }
}

fn reject_class(class: RejectClass) -> &'static str {
    match class {
        RejectClass::Encoding => "encoding",
        RejectClass::Structure => "structure",
        RejectClass::Policy => "policy",
        RejectClass::Signature => "signature",
        RejectClass::Algorithm => "algorithm",
        RejectClass::Time => "time",
        RejectClass::Usage => "usage",
        RejectClass::Name => "name",
        RejectClass::Path => "path",
        RejectClass::Other => "other",
    }
}

/// What `expected` comes to for a target that declares `features`.
fn resolve(expected: Expected, features: &BTreeSet<Feature>) -> Resolved {
    let declares = |f: TargetFeature| features.contains(&feature_of(f));
    match expected {
        Expected::Reject => Resolved::Reject,
        Expected::Accept => Resolved::Accept,
        Expected::Either(Some(f)) if declares(f) => Resolved::Reject,
        Expected::Either(_) => Resolved::Either,
    }
}

fn view(expected: Expected) -> ExpectedView {
    match expected {
        Expected::Reject => ExpectedView {
            verdict: "reject",
            feature: None,
        },
        Expected::Accept => ExpectedView {
            verdict: "accept",
            feature: None,
        },
        Expected::Either(feature) => ExpectedView {
            verdict: "either",
            feature: feature.map(|f| feature_name(feature_of(f))),
        },
    }
}

const ACCEPT: Expect = Expect {
    parse: Expected::Accept,
    verify: Expected::Accept,
    path: Expected::Accept,
};

/// What `expect`, the expectation of a row, comes to in each operation as the
/// JSON of the results matrix shows it.
#[must_use]
pub fn expect_view(expect: Expect) -> ExpectView {
    ExpectView {
        parse: view(expect.parse),
        verify: view(expect.verify),
        path: view(expect.path),
    }
}

/// What a row expects of `op` in a case where `relaxed` says whether the
/// row's label is one a parse may accept (see [`relaxed_rows`]): no more than
/// `Either`.
fn relax(expected: Expected, op: MatrixOp, relaxed: bool) -> Expected {
    match expected {
        Expected::Reject | Expected::Either(Some(_)) if relaxed && op == MatrixOp::Parse => {
            Expected::Either(None)
        }
        other => other,
    }
}

/// Whether the row `id` is relaxed in `case`: a parse may accept though the
/// row expects a reject (or a reject if the target has a feature), because
/// the label is in the value of an extension that targets need not
/// recognise. A row that expects no more than that anyway is not relaxed.
#[must_use]
pub fn row_relaxed(case: &Case, id: &str) -> bool {
    let Some(row) = violations().iter().find(|row| row.id == id) else {
        return false;
    };
    let relaxed = relaxed_rows(case).contains(id);
    relax(row.expect.parse, MatrixOp::Parse, relaxed) != row.expect.parse
}

/// What a conforming target answers to `case` in each operation, from the
/// rows it counts in ([`case_rows`]) and the rows that are relaxed
/// ([`relaxed_rows`]), as the matrix judges a target: one row that expects a
/// reject makes the case one that must be rejected; the case is expected to
/// be accepted when every row expects an accept; otherwise the target
/// decides, and a feature that decides for a row is kept.
#[must_use]
pub fn case_expect(case: &Case) -> ExpectView {
    let relaxed = relaxed_rows(case);
    let combined = |op: MatrixOp| {
        let all: Vec<Expected> = case_rows(case)
            .into_iter()
            .map(|id| {
                let row = violations().iter().find(|row| row.id == id);
                let expect = row.map_or(ACCEPT, |row| row.expect);
                relax(expected_in(expect, op), op, relaxed.contains(id))
            })
            .collect();
        if all.contains(&Expected::Reject) {
            Expected::Reject
        } else if all.iter().all(|e| *e == Expected::Accept) {
            Expected::Accept
        } else {
            all.into_iter()
                .find(|e| matches!(e, Expected::Either(Some(_))))
                .unwrap_or(Expected::Either(None))
        }
    };
    expect_view(Expect {
        parse: combined(MatrixOp::Parse),
        verify: combined(MatrixOp::Verify),
        path: combined(MatrixOp::Path),
    })
}

fn expected_in(expect: Expect, op: MatrixOp) -> Expected {
    match op {
        MatrixOp::Parse => expect.parse,
        MatrixOp::Verify => expect.verify,
        MatrixOp::Path => expect.path,
    }
}

/// What `observed` counts as for a target that declares `features`, in a case
/// that has a critical policy extension or not.
fn judged(observed: &Observed, critical: bool, features: &BTreeSet<Feature>) -> Seen {
    match seen(observed) {
        Seen::Reject(_) if critical && !features.contains(&Feature::PolicyExtensions) => {
            Seen::Excused
        }
        other => other,
    }
}

fn seen(observed: &Observed) -> Seen {
    match observed {
        Observed::Skipped(_) => Seen::Gated,
        Observed::Ran(Outcome::Returned(Verdict::Accept(_))) => Seen::Accept,
        Observed::Ran(Outcome::Returned(Verdict::Reject(reject))) => {
            Seen::Reject(reject_class(reject.class))
        }
        Observed::Ran(Outcome::Returned(Verdict::Unsupported(_))) => Seen::Unsupported,
        Observed::Ran(Outcome::Crash { .. }) => Seen::Crash,
        Observed::Ran(Outcome::Timeout { .. }) => Seen::Timeout,
        Observed::Ran(Outcome::Resource { .. }) => Seen::Resource,
        Observed::Ran(Outcome::Violation(_)) => Seen::Violation,
        Observed::Ran(Outcome::NotRun { .. }) => Seen::NotRun,
    }
}

/// The ids of the rows `case` counts in: [`CONFORMING`] when it has no label,
/// and the id of every label and of the violation it applied that has a row of
/// the violation table. They are the rows whose expectation the case is
/// judged by.
#[must_use]
pub fn case_rows(case: &Case) -> BTreeSet<&'static str> {
    let mut ids = BTreeSet::new();
    if case.labels.is_empty() {
        ids.insert(CONFORMING);
    }
    let labelled = case.labels.iter().map(|(_, label)| label.id);
    for id in labelled.chain(case.violation) {
        if let Some(row) = violations().iter().find(|row| row.id == id) {
            ids.insert(row.id);
        }
    }
    ids
}

impl Matrix {
    /// An empty matrix of the run of `profile` from `seed` over the targets
    /// with these `handshakes`, with a row for every violation and for the
    /// conforming cases.
    #[must_use]
    pub fn new(profile: &str, seed: u64, handshakes: &[Handshake]) -> Self {
        let mut targets: Vec<MatrixTarget> = handshakes
            .iter()
            .map(|h| MatrixTarget {
                name: h.name.clone(),
                ops: h
                    .capabilities
                    .ops
                    .iter()
                    .copied()
                    .map(MatrixOp::of)
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect(),
                features: h
                    .capabilities
                    .features
                    .iter()
                    .map(|f| feature_name(*f))
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect(),
            })
            .collect();
        targets.sort_by(|a, b| a.name.cmp(&b.name));
        let features = handshakes
            .iter()
            .map(|h| (h.name.clone(), h.capabilities.features.clone()))
            .collect();
        let mut rows: BTreeMap<&'static str, MatrixRow> = violations()
            .iter()
            .map(|v| {
                (
                    v.id,
                    MatrixRow {
                        id: v.id,
                        level: Some(v.level),
                        party: Some(v.party),
                        clause: v.clause.to_vec(),
                        expect: expect_view(v.expect),
                        verdicts: v.expect,
                        cases: 0,
                        cells: BTreeMap::new(),
                    },
                )
            })
            .collect();
        rows.insert(
            CONFORMING,
            MatrixRow {
                id: CONFORMING,
                level: None,
                party: None,
                clause: Vec::new(),
                expect: expect_view(ACCEPT),
                verdicts: ACCEPT,
                cases: 0,
                cells: BTreeMap::new(),
            },
        );
        Self {
            format: FORMAT,
            certfuzz_version: env!("CARGO_PKG_VERSION"),
            profile: profile.to_owned(),
            seed,
            cases: 0,
            targets,
            rows,
            external: BTreeMap::new(),
            corpus: BTreeMap::new(),
            external_causes: BTreeMap::new(),
            features,
            grouped: BTreeMap::new(),
            grouped_paths: BTreeMap::new(),
            explained_path_findings: 0,
        }
    }

    /// Counts `case`, which targets answered as `result` says, as number
    /// `number`, which names it in the example of a flagged cell (the offset
    /// of its seed from the seed of the run, for a run that skips seeds the
    /// profile makes no case for).
    pub fn add(&mut self, number: u64, case: &Case, result: &CaseResult) {
        self.cases += 1;
        let ids = self.rows_of(case);
        let rows = CaseRows {
            relaxed: relaxed_rows(case),
            ids,
        };
        let ids = &rows.ids;
        let critical = !excused_without(case).is_empty();
        for target in &result.targets {
            let Some(features) = self.features.get(&target.target).cloned() else {
                continue;
            };
            let declared: BTreeSet<MatrixOp> = self
                .targets
                .iter()
                .find(|t| t.name == target.target)
                .map(|t| t.ops.iter().copied().collect())
                .unwrap_or_default();
            let verify = target.verify.as_ref();
            for (op, observed) in [
                (MatrixOp::Parse, Some(&target.parse)),
                (MatrixOp::Verify, verify),
            ] {
                if let Some(observed) = observed
                    && declared.contains(&op)
                {
                    let seen = judged(observed, critical, &features);
                    self.count(number, &rows, &target.target, op, &features, seen);
                }
            }
        }
        for row in ids {
            if let Some(row) = self.rows.get_mut(row) {
                row.cases += 1;
            }
        }
        self.mark_splits(number, &rows, result, critical);
        for finding in &result.findings {
            let op = match &finding.kind {
                Kind::Split(op)
                | Kind::Crash(op)
                | Kind::Timeout(op)
                | Kind::Resource(op)
                | Kind::Violation(op, _) => MatrixOp::of(*op),
                Kind::Field(_) => MatrixOp::Parse,
            };
            let targets: Vec<&str> = finding.targets.iter().map(|t| t.target.as_str()).collect();
            let seen = self.grouped.entry(finding.key()).or_default();
            count_group(&mut self.rows, seen, &finding.labels, &targets, op);
        }
    }

    /// The ids of the rows `case` counts in.
    fn rows_of(&self, case: &Case) -> BTreeSet<&'static str> {
        case_rows(case)
            .into_iter()
            .filter_map(|id| self.rows.get_key_value(id).map(|(id, _)| *id))
            .collect()
    }

    /// What row `id` expects of a target that declares `features` for `op`.
    fn expectation(&self, id: &str, op: MatrixOp, features: &BTreeSet<Feature>) -> Resolved {
        self.rows.get(id).map_or(Resolved::Either, |row| {
            resolve(expected_in(row.verdicts, op), features)
        })
    }

    /// [`Self::expectation`] in a case where the rows `relaxed` expect no
    /// more than `Either` of a parse.
    fn expectation_in(
        &self,
        id: &str,
        op: MatrixOp,
        features: &BTreeSet<Feature>,
        relaxed: &BTreeSet<&'static str>,
    ) -> Resolved {
        self.rows.get(id).map_or(Resolved::Either, |row| {
            resolve(
                relax(expected_in(row.verdicts, op), op, relaxed.contains(id)),
                features,
            )
        })
    }

    fn count(
        &mut self,
        number: u64,
        rows: &CaseRows,
        target: &str,
        op: MatrixOp,
        features: &BTreeSet<Feature>,
        seen: Seen,
    ) {
        let (ids, relaxed) = (&rows.ids, &rows.relaxed);
        for &id in ids {
            let alone = ids
                .iter()
                .filter(|other| **other != id)
                .all(|other| self.expectation_in(other, op, features, relaxed) == Resolved::Accept);
            let own = self.expectation_in(id, op, features, relaxed);
            let row_verdict = self.expectation(id, op, features);
            let Some(row) = self.rows.get_mut(id) else {
                continue;
            };
            let cell = row
                .cells
                .entry((target.to_owned(), op))
                .or_insert_with(|| Cell::new(target, op, row_verdict));
            cell.counts.add(seen);
            note_failure(cell, seen, number);
            if alone {
                cell.alone.add(seen);
            }
            if own != row_verdict {
                cell.counts.relaxed += 1;
                if alone {
                    cell.alone.relaxed += 1;
                }
            }
            let flag = match seen {
                Seen::Accept if own == Resolved::Reject => Some(Flag::AcceptsMustReject),
                Seen::Reject(_) if alone && own == Resolved::Accept => Some(Flag::RejectsBenign),
                _ => None,
            };
            if let Some(flag) = flag {
                raise(cell, flag, number);
                note(
                    cell,
                    match flag {
                        Flag::RejectsBenign => CauseFlag::RejectsBenign,
                        _ => CauseFlag::AcceptsMustReject,
                    },
                    number,
                );
            }
        }
    }

    /// Flags the cells of the targets that split on an `Either` row: some
    /// accepted and some rejected a case whose other labels do not expect
    /// an accept less.
    fn mark_splits(&mut self, number: u64, rows: &CaseRows, result: &CaseResult, critical: bool) {
        let (ids, relaxed) = (&rows.ids, &rows.relaxed);
        for op in [MatrixOp::Parse, MatrixOp::Verify] {
            for &id in ids {
                let mut accepting = Vec::new();
                let mut rejecting = Vec::new();
                for target in &result.targets {
                    let Some(features) = self.features.get(&target.target) else {
                        continue;
                    };
                    let observed = match op {
                        MatrixOp::Parse => Some(&target.parse),
                        _ => target.verify.as_ref(),
                    };
                    let Some(observed) = observed else { continue };
                    let alone = ids.iter().filter(|other| **other != id).all(|other| {
                        self.expectation_in(other, op, features, relaxed) == Resolved::Accept
                    });
                    let either = self.expectation_in(id, op, features, relaxed) == Resolved::Either;
                    if !(alone && either) {
                        continue;
                    }
                    match judged(observed, critical, features) {
                        Seen::Accept => accepting.push(target.target.clone()),
                        Seen::Reject(_) => rejecting.push(target.target.clone()),
                        _ => {}
                    }
                }
                if accepting.is_empty() || rejecting.is_empty() {
                    continue;
                }
                if let Some(row) = self.rows.get_mut(id) {
                    for name in accepting.into_iter().chain(rejecting) {
                        if let Some(cell) = row.cells.get_mut(&(name, op)) {
                            raise(cell, Flag::Split, number);
                        }
                    }
                }
            }
        }
    }
}

/// The rows a case counts in, and which of them a parse may accept whatever
/// the row expects.
struct CaseRows {
    ids: BTreeSet<&'static str>,
    relaxed: BTreeSet<&'static str>,
}

/// The ids of the labels of `case` that a parse may accept though their row
/// expects a reject: a deviation inside the value of an extension that
/// RFC 5280 4.2 does not require targets to recognise.
pub fn relaxed_rows(case: &Case) -> BTreeSet<&'static str> {
    if case.violation == Some("extn-value") {
        labels_in_optional_extension_values(&case.der, &case.labels)
    } else {
        BTreeSet::new()
    }
}

/// Counts a report group, whose key has `labels`, in the cell of every row
/// it names and every target of a finding of it that exists and has not
/// counted it yet.
fn count_group(
    rows: &mut BTreeMap<&'static str, MatrixRow>,
    seen: &mut BTreeSet<(&'static str, String, MatrixOp)>,
    labels: &[&'static str],
    targets: &[&str],
    op: MatrixOp,
) {
    let ids: Vec<&'static str> = if labels.is_empty() {
        vec![CONFORMING]
    } else {
        labels.to_vec()
    };
    for id in ids {
        let Some(row) = rows.get_mut(id) else {
            continue;
        };
        for &target in targets {
            let Some(cell) = row.cells.get_mut(&(target.to_owned(), op)) else {
                continue;
            };
            if seen.insert((row.id, target.to_owned(), op)) {
                cell.groups += 1;
            }
        }
    }
}

/// Notes that case `number` raised `flag` in `cell`.
fn note(cell: &mut Cell, flag: CauseFlag, number: u64) {
    let tally = cell.causes.entry(flag).or_insert(CellCause {
        cases: 0,
        example: number,
    });
    tally.cases += 1;
    tally.example = tally.example.min(number);
}

/// Notes `seen` of case `number` in `cell` if it is a crash, a timeout, a
/// resource kill or a contract violation.
fn note_failure(cell: &mut Cell, seen: Seen, number: u64) {
    let flag = match seen {
        Seen::Crash => CauseFlag::Crash,
        Seen::Timeout => CauseFlag::Timeout,
        Seen::Resource => CauseFlag::Resource,
        Seen::Violation => CauseFlag::Violation,
        _ => return,
    };
    note(cell, flag, number);
}

fn raise(cell: &mut Cell, flag: Flag, number: u64) {
    cell.flags.insert(flag);
    cell.example_case = Some(cell.example_case.map_or(number, |n| n.min(number)));
}

#[cfg(all(test, feature = "ed25519"))]
mod tests {
    use super::*;
    use crate::asn1::{Label, Path};
    use crate::diff::TargetResult;
    use crate::engine::{Budget, TestCase};
    use crate::pki::{KeyKind, KeyPool, Profile, Rfc5280, Violations, catalog};
    use certfuzz_adapter::{
        CONTRACT_VERSION, Capabilities, Capability, Reject, Response, Violation as Breach,
    };
    use std::time::Duration;

    const REJECTED: &str = "asn1.string.wrong-segment-type";
    const EITHER: &str = "asn1.bit-string.constructed";
    const ACCEPTED: &str = "pki.chain.expired";
    const TRAILING: &str = "pki.certificate.trailing-data";

    /// A label of another id and a clause of its own, made from one that exists
    /// (a literal would be read as a definition by `cargo xtask duvet`).
    fn label(id: &'static str) -> Label {
        let mut label = catalog()[0].label;
        label.id = id;
        label.clause = &["https://example.test/spec#1"];
        label
    }

    /// A case of the profile without a violation, relabelled; its bytes
    /// have a critical policy extension or not as asked.
    fn case(labels: &[&'static str], critical_policy: bool) -> Case {
        let pool = KeyPool::new(1);
        let profile = Rfc5280::new(KeyKind::Ed25519).with_violations(Violations::Never);
        let mut case = (0..400)
            .filter_map(|seed| {
                profile
                    .generate(&mut TestCase::random(seed, Budget::default()), &pool)
                    .ok()
            })
            .find(|case| !excused_without(case).is_empty() == critical_policy)
            .expect("a case of that kind");
        case.labels = labels.iter().map(|id| (Path(vec![0]), label(id))).collect();
        case
    }

    fn handshake(name: &str, ops: &[Op], features: &[Feature]) -> Handshake {
        let mut capabilities = Capabilities::default();
        capabilities.ops.extend(ops.iter().copied());
        capabilities.features.extend(features.iter().copied());
        Handshake {
            contract_version: CONTRACT_VERSION,
            name: name.to_owned(),
            version: "0".to_owned(),
            build: String::new(),
            capabilities,
        }
    }

    fn both(name: &str, features: &[Feature]) -> Handshake {
        handshake(name, &[Op::Parse, Op::Verify], features)
    }

    fn ran(verdict: Verdict) -> Observed {
        Observed::Ran(Outcome::Returned(verdict))
    }

    fn parsed() -> Observed {
        ran(Verdict::Accept(Response::Parsed(Box::default())))
    }

    fn verified() -> Observed {
        ran(Verdict::Accept(Response::Verified))
    }

    fn rejected(class: RejectClass) -> Observed {
        ran(Verdict::Reject(Reject {
            class,
            detail: String::new(),
        }))
    }

    fn answer(target: &str, parse: Observed, verify: Option<Observed>) -> TargetResult {
        TargetResult {
            target: target.to_owned(),
            parse,
            verify,
            parse_excused: false,
            verify_excused: false,
        }
    }

    fn result(targets: Vec<TargetResult>) -> CaseResult {
        CaseResult {
            targets,
            findings: Vec::new(),
        }
    }

    fn cell<'a>(matrix: &'a Matrix, row: &str, target: &str, op: MatrixOp) -> &'a Cell {
        matrix.rows[row]
            .cells
            .get(&(target.to_owned(), op))
            .unwrap_or_else(|| panic!("no cell {row} {target} {op:?}"))
    }

    fn flags(matrix: &Matrix, row: &str, target: &str, op: MatrixOp) -> Vec<Flag> {
        cell(matrix, row, target, op)
            .flags
            .iter()
            .copied()
            .collect()
    }

    /// A case whose bytes hold one extension, with the extnID `id` and a
    /// value that a label at `[0, 1]` says is malformed, made by the
    /// `extn-value` deviation.
    fn extn_value_case(id: u8) -> Case {
        let mut c = case(&[], false);
        c.der = vec![
            0x30, 0x0c, 0x30, 0x0a, 0x06, 0x03, 0x55, 0x1d, id, 0x04, 0x03, 0xaa, 0xbb, 0xcc,
        ];
        c.labels = vec![(Path(vec![0, 1]), label(REJECTED))];
        c.violation = Some("extn-value");
        c
    }

    /// `case_expect` keeps the feature of the first row that has one; with two
    /// different features in a case that would lose one.
    #[test]
    fn the_violation_table_has_at_most_one_feature() {
        let mut features = BTreeSet::new();
        for row in violations() {
            for expected in [row.expect.parse, row.expect.verify, row.expect.path] {
                if let Expected::Either(Some(feature)) = expected {
                    features.insert(format!("{feature:?}"));
                }
            }
        }
        assert!(
            features.len() <= 1,
            "{features:?}: the table has a second feature, so `case_expect` has to change to keep them all"
        );
    }

    #[test]
    fn a_parse_accept_of_a_deviation_in_an_unrecognised_extension_value_is_not_flagged() {
        let mut matrix = Matrix::new("p", 0, &[both("a", &[])]);
        // authorityKeyIdentifier (2.5.29.35) is not one RFC 5280 4.2 requires.
        let c = extn_value_case(0x23);
        matrix.add(
            0,
            &c,
            &result(vec![answer("a", parsed(), Some(verified()))]),
        );
        let parse = cell(&matrix, REJECTED, "a", MatrixOp::Parse);
        assert_eq!(parse.expected, Resolved::Reject);
        assert!(parse.flags.is_empty());
        assert_eq!(parse.counts.accept, 1);
        assert_eq!((parse.counts.relaxed, parse.alone.relaxed), (1, 1));
        let verify = cell(&matrix, REJECTED, "a", MatrixOp::Verify);
        assert_eq!(verify.counts.relaxed, 0);
    }

    #[test]
    fn a_parse_accept_in_a_critical_optional_extension_value_is_flagged() {
        let mut matrix = Matrix::new("p", 0, &[both("a", &[])]);
        // authorityKeyIdentifier marked critical: a target that cannot
        // process it must refuse it (RFC 5280 4.2).
        let mut c = extn_value_case(0x23);
        c.der = vec![
            0x30, 0x0f, 0x30, 0x0d, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x01, 0x01, 0xff, 0x04, 0x03,
            0xaa, 0xbb, 0xcc,
        ];
        c.labels = vec![(Path(vec![0, 2]), label(REJECTED))];
        matrix.add(0, &c, &result(vec![answer("a", parsed(), None)]));
        let parse = cell(&matrix, REJECTED, "a", MatrixOp::Parse);
        assert_eq!(parse.flags, BTreeSet::from([Flag::AcceptsMustReject]));
        assert_eq!(parse.counts.relaxed, 0);
    }

    #[test]
    fn a_parse_accept_of_a_deviation_in_a_required_extension_value_is_flagged() {
        let mut matrix = Matrix::new("p", 0, &[both("a", &[])]);
        // keyUsage (2.5.29.15) is one RFC 5280 4.2 requires.
        let c = extn_value_case(0x0f);
        matrix.add(0, &c, &result(vec![answer("a", parsed(), None)]));
        assert_eq!(
            flags(&matrix, REJECTED, "a", MatrixOp::Parse),
            [Flag::AcceptsMustReject]
        );
    }

    #[test]
    fn a_split_on_a_deviation_in_an_unrecognised_extension_value_is_flagged() {
        let mut matrix = Matrix::new("p", 0, &[both("a", &[]), both("b", &[])]);
        let c = extn_value_case(0x23);
        let rejected = rejected(RejectClass::Structure);
        matrix.add(
            0,
            &c,
            &result(vec![
                answer("a", parsed(), None),
                answer("b", rejected, None),
            ]),
        );
        for target in ["a", "b"] {
            assert_eq!(
                flags(&matrix, REJECTED, target, MatrixOp::Parse),
                [Flag::Split]
            );
        }
    }

    #[test]
    fn the_relaxation_applies_only_to_the_extn_value_deviation() {
        let mut matrix = Matrix::new("p", 0, &[both("a", &[])]);
        let mut c = extn_value_case(0x23);
        c.violation = Some("pki.serial.zero");
        matrix.add(0, &c, &result(vec![answer("a", parsed(), None)]));
        assert_eq!(
            flags(&matrix, REJECTED, "a", MatrixOp::Parse),
            [Flag::AcceptsMustReject]
        );
    }

    #[test]
    fn there_is_a_row_for_every_violation_and_for_the_conforming_cases() {
        let matrix = Matrix::new("rfc5280", 3, &[both("a", &[])]);
        assert_eq!(matrix.rows.len(), violations().len() + 1);
        assert!(matrix.rows.contains_key(CONFORMING));
        assert!(violations().iter().all(|v| matrix.rows.contains_key(v.id)));
        assert_eq!((matrix.format, matrix.seed, matrix.cases), (FORMAT, 3, 0));
    }

    #[test]
    fn a_case_counts_in_the_row_of_every_label_and_of_its_applied_violation() {
        let mut matrix = Matrix::new("p", 0, &[both("a", &[])]);
        let mut c = case(&[REJECTED, EITHER, EITHER], false);
        c.violation = Some("pki.serial.zero");
        matrix.add(0, &c, &result(vec![answer("a", parsed(), None)]));
        for id in [REJECTED, EITHER, "pki.serial.zero"] {
            assert_eq!(matrix.rows[id].cases, 1, "{id}");
            assert_eq!(cell(&matrix, id, "a", MatrixOp::Parse).counts.accept, 1);
        }
        assert_eq!(matrix.rows[CONFORMING].cases, 0);
        // A deviation id is no row, and a case with only labels no row has
        // counts nowhere.
        let mut c = case(&["asn1.reader.indefinite-length"], false);
        c.violation = Some("integer.empty");
        let before = matrix.rows.values().map(|r| r.cases).sum::<u64>();
        matrix.add(0, &c, &result(vec![answer("a", parsed(), None)]));
        assert_eq!(matrix.rows.values().map(|r| r.cases).sum::<u64>(), before);
        assert_eq!(matrix.cases, 2);
    }

    #[test]
    fn an_accept_where_the_row_expects_a_reject_is_flagged_even_when_every_target_accepts() {
        let mut matrix = Matrix::new("p", 0, &[both("a", &[]), both("b", &[])]);
        let every = result(vec![
            answer("a", parsed(), Some(verified())),
            answer("b", parsed(), Some(verified())),
        ]);
        matrix.add(7, &case(&[REJECTED], false), &every);
        matrix.add(5, &case(&[REJECTED], false), &every);
        for target in ["a", "b"] {
            let parse = cell(&matrix, REJECTED, target, MatrixOp::Parse);
            assert_eq!(parse.flags, BTreeSet::from([Flag::AcceptsMustReject]));
            assert_eq!(parse.example_case, Some(5));
            assert_eq!((parse.counts.accept, parse.alone.accept), (2, 2));
            // verify is left to the library for this row
            assert!(
                cell(&matrix, REJECTED, target, MatrixOp::Verify)
                    .flags
                    .is_empty()
            );
        }
    }

    #[test]
    fn an_accept_beside_a_label_that_expects_a_reject_is_judged_without_attribution() {
        let mut matrix = Matrix::new("p", 0, &[both("a", &[])]);
        let c = case(&[REJECTED, ACCEPTED], false);
        matrix.add(0, &c, &result(vec![answer("a", parsed(), None)]));
        assert_eq!(
            flags(&matrix, REJECTED, "a", MatrixOp::Parse),
            [Flag::AcceptsMustReject]
        );
        assert!(flags(&matrix, ACCEPTED, "a", MatrixOp::Parse).is_empty());
    }

    #[test]
    fn a_reject_is_benign_only_when_the_case_has_no_other_label_that_could_cause_it() {
        let mut matrix = Matrix::new("p", 0, &[both("a", &[])]);
        let reject = result(vec![answer("a", rejected(RejectClass::Time), None)]);
        matrix.add(1, &case(&[ACCEPTED, REJECTED], false), &reject);
        assert!(flags(&matrix, ACCEPTED, "a", MatrixOp::Parse).is_empty());
        let c = cell(&matrix, ACCEPTED, "a", MatrixOp::Parse);
        assert_eq!((c.counts.reject["time"], c.alone.reject.len()), (1, 0));
        matrix.add(2, &case(&[ACCEPTED], false), &reject);
        let c = cell(&matrix, ACCEPTED, "a", MatrixOp::Parse);
        assert_eq!(c.flags, BTreeSet::from([Flag::RejectsBenign]));
        assert_eq!(
            (
                c.example_case,
                c.counts.reject["time"],
                c.alone.reject["time"]
            ),
            (Some(2), 2, 1)
        );
    }

    #[test]
    fn any_reject_of_a_conforming_case_is_benign() {
        let mut matrix = Matrix::new("p", 0, &[both("a", &[Feature::PolicyExtensions])]);
        matrix.add(
            0,
            &case(&[], false),
            &result(vec![answer("a", rejected(RejectClass::Other), None)]),
        );
        assert_eq!(
            flags(&matrix, CONFORMING, "a", MatrixOp::Parse),
            [Flag::RejectsBenign]
        );
    }

    #[test]
    fn a_reject_of_a_critical_policy_extension_by_a_target_that_does_not_process_it_is_excused() {
        let processes = both("processes", &[Feature::PolicyExtensions]);
        let not = both("not", &[]);
        let mut matrix = Matrix::new("p", 0, &[processes, not]);
        let reject = |t: &str| answer(t, rejected(RejectClass::Policy), None);
        let accept = |t: &str| answer(t, parsed(), None);
        let critical = case(&[], true);
        matrix.add(
            1,
            &critical,
            &result(vec![reject("processes"), reject("not")]),
        );
        assert_eq!(
            flags(&matrix, CONFORMING, "processes", MatrixOp::Parse),
            [Flag::RejectsBenign]
        );
        let excused = cell(&matrix, CONFORMING, "not", MatrixOp::Parse);
        assert!(excused.flags.is_empty());
        assert_eq!((excused.counts.excused, excused.alone.excused), (1, 1));
        assert!(excused.counts.reject.is_empty());
        // An accept is judged by the row as usual, and a case without the
        // extension is not excused.
        matrix.add(
            2,
            &critical,
            &result(vec![accept("processes"), accept("not")]),
        );
        assert_eq!(
            cell(&matrix, CONFORMING, "not", MatrixOp::Parse)
                .counts
                .accept,
            1
        );
        assert!(flags(&matrix, CONFORMING, "not", MatrixOp::Parse).is_empty());
        matrix.add(
            3,
            &case(&[], false),
            &result(vec![reject("processes"), reject("not")]),
        );
        let plain = cell(&matrix, CONFORMING, "not", MatrixOp::Parse);
        assert_eq!(
            (plain.counts.excused, plain.counts.reject["policy"]),
            (1, 1)
        );
        assert_eq!(plain.flags, BTreeSet::from([Flag::RejectsBenign]));
        assert_eq!(plain.example_case, Some(3));
    }

    #[test]
    fn an_excused_reject_is_not_a_split_and_an_accept_is_counted_once_per_row() {
        let mut matrix = Matrix::new("p", 0, &[both("a", &[]), both("b", &[])]);
        let critical = case(&[ACCEPTED, EITHER], true);
        // Excused: not a reject, so a and b do not split.
        matrix.add(
            1,
            &critical,
            &result(vec![
                answer("a", parsed(), None),
                answer("b", rejected(RejectClass::Policy), None),
            ]),
        );
        for id in [ACCEPTED, EITHER] {
            for target in ["a", "b"] {
                let c = cell(&matrix, id, target, MatrixOp::Parse);
                assert!(c.flags.is_empty(), "{id} {target}");
                assert_eq!(c.counts.accept + c.counts.excused, 1);
            }
        }
        // The same accept, then the reject by a target that processes
        // them: counted as a reject, in both rows.
        let processes = both("p", &[Feature::PolicyExtensions]);
        let mut matrix = Matrix::new("p", 0, &[both("a", &[]), processes]);
        matrix.add(
            1,
            &critical,
            &result(vec![
                answer("a", parsed(), None),
                answer("p", rejected(RejectClass::Policy), None),
            ]),
        );
        for id in [ACCEPTED, EITHER] {
            assert_eq!(
                cell(&matrix, id, "p", MatrixOp::Parse).counts.reject["policy"],
                1
            );
        }
    }

    #[test]
    fn an_either_row_splits_when_targets_disagree_and_no_other_label_could_be_the_cause() {
        let mut matrix = Matrix::new("p", 0, &[both("a", &[]), both("b", &[]), both("c", &[])]);
        let disagree = result(vec![
            answer("a", parsed(), None),
            answer("b", rejected(RejectClass::Encoding), None),
            answer("c", parsed(), None),
        ]);
        matrix.add(4, &case(&[EITHER], false), &disagree);
        for target in ["a", "b", "c"] {
            assert_eq!(
                flags(&matrix, EITHER, target, MatrixOp::Parse),
                [Flag::Split]
            );
            assert_eq!(
                cell(&matrix, EITHER, target, MatrixOp::Parse).example_case,
                Some(4)
            );
        }
        // Another label that expects an accept does not hide it; one that
        // expects a reject does.
        let mut matrix = Matrix::new("p", 0, &[both("a", &[]), both("b", &[])]);
        let two = result(vec![
            answer("a", parsed(), None),
            answer("b", rejected(RejectClass::Encoding), None),
        ]);
        matrix.add(0, &case(&[EITHER, ACCEPTED], false), &two);
        assert_eq!(flags(&matrix, EITHER, "a", MatrixOp::Parse), [Flag::Split]);
        let mut matrix = Matrix::new("p", 0, &[both("a", &[]), both("b", &[])]);
        matrix.add(0, &case(&[EITHER, REJECTED], false), &two);
        assert!(flags(&matrix, EITHER, "a", MatrixOp::Parse).is_empty());
        // Unanimous answers are no split, and a row that expects a reject
        // is flagged for its accept instead.
        let mut matrix = Matrix::new("p", 0, &[both("a", &[]), both("b", &[])]);
        let same = result(vec![
            answer("a", parsed(), None),
            answer("b", parsed(), None),
        ]);
        matrix.add(0, &case(&[EITHER], false), &same);
        matrix.add(0, &case(&[REJECTED], false), &two);
        assert!(flags(&matrix, EITHER, "a", MatrixOp::Parse).is_empty());
        assert_eq!(
            flags(&matrix, REJECTED, "a", MatrixOp::Parse),
            [Flag::AcceptsMustReject]
        );
    }

    #[test]
    fn a_cell_remembers_the_lowest_case_of_each_gated_count_apart_from_the_other_flags() {
        let mut matrix = Matrix::new("p", 0, &[both("a", &[]), both("b", &[])]);
        let crash = || {
            Observed::Ran(Outcome::Crash {
                detail: String::new(),
            })
        };
        let timeout = || {
            Observed::Ran(Outcome::Timeout {
                deadline: Duration::from_secs(1),
            })
        };
        let resource = || {
            Observed::Ran(Outcome::Resource {
                detail: String::new(),
            })
        };
        let violation = || Observed::Ran(Outcome::Violation(Breach::WrongResponseKind));
        // Case 1 splits the either row (the lowest flagged case of the
        // cell); 8 and then 6 are the accepts of the reject row, 4 and 3
        // its alone rejects when the other target accepts a benign row.
        let one = case(&[EITHER], false);
        matrix.add(
            1,
            &one,
            &result(vec![
                answer("a", parsed(), None),
                answer("b", rejected(RejectClass::Structure), None),
            ]),
        );
        for number in [8, 6] {
            matrix.add(
                number,
                &case(&[REJECTED], false),
                &result(vec![answer("a", parsed(), None)]),
            );
        }
        matrix.add(
            3,
            &extn_value_case(0x23),
            &result(vec![answer("a", parsed(), None)]),
        );
        for number in [9, 4, 3] {
            matrix.add(
                number,
                &case(&[ACCEPTED], false),
                &result(vec![answer("a", rejected(RejectClass::Structure), None)]),
            );
        }
        for (number, observed) in [
            (7, crash()),
            (5, timeout()),
            (4, resource()),
            (2, violation()),
        ] {
            matrix.add(
                number,
                &case(&[EITHER], false),
                &result(vec![answer("b", observed.clone(), None)]),
            );
            matrix.add(
                number + 10,
                &case(&[EITHER], false),
                &result(vec![answer("b", observed, None)]),
            );
        }
        let tallies = |row: &str, target: &str| {
            cell(&matrix, row, target, MatrixOp::Parse)
                .causes
                .iter()
                .map(|(flag, t)| (*flag, (t.cases, t.example)))
                .collect::<Vec<_>>()
        };
        // The accept of the relaxed case 3 is no accepts-must-reject.
        assert_eq!(
            tallies(REJECTED, "a"),
            [(CauseFlag::AcceptsMustReject, (2, 6))]
        );
        assert_eq!(
            cell(&matrix, REJECTED, "a", MatrixOp::Parse).counts.accept,
            3
        );
        assert_eq!(tallies(ACCEPTED, "a"), [(CauseFlag::RejectsBenign, (3, 3))]);
        assert_eq!(
            tallies(EITHER, "b"),
            [
                (CauseFlag::Crash, (2, 7)),
                (CauseFlag::Timeout, (2, 5)),
                (CauseFlag::Resource, (2, 4)),
                (CauseFlag::Violation, (2, 2)),
            ]
        );
        assert_eq!(
            cell(&matrix, EITHER, "a", MatrixOp::Parse).example_case,
            Some(1)
        );
        assert!(tallies(EITHER, "a").is_empty());
    }

    #[test]
    fn what_a_target_did_not_answer_is_counted_apart_from_accepts_and_rejects() {
        let mut matrix = Matrix::new("p", 0, &[both("a", &[])]);
        let skipped = Observed::Skipped(Capability {
            op: Op::Verify,
            sig_alg: None,
            key_bits: None,
            feature: None,
        });
        let outcomes = [
            Observed::Ran(Outcome::Crash {
                detail: String::new(),
            }),
            Observed::Ran(Outcome::Timeout {
                deadline: Duration::from_secs(1),
            }),
            Observed::Ran(Outcome::Resource {
                detail: String::new(),
            }),
            Observed::Ran(Outcome::Violation(Breach::WrongResponseKind)),
            Observed::Ran(Outcome::NotRun {
                reason: String::new(),
            }),
            ran(Verdict::Unsupported(Capability {
                op: Op::Parse,
                sig_alg: None,
                key_bits: None,
                feature: None,
            })),
            skipped.clone(),
            skipped,
        ];
        for observed in outcomes {
            matrix.add(
                0,
                &case(&[EITHER], false),
                &result(vec![answer("a", observed, None)]),
            );
        }
        let counts = &cell(&matrix, EITHER, "a", MatrixOp::Parse).counts;
        let expected = Counts {
            gated: 2,
            unsupported: 1,
            crash: 1,
            timeout: 1,
            resource: 1,
            violation: 1,
            not_run: 1,
            ..Counts::default()
        };
        assert_eq!(counts, &expected);
        assert!(cell(&matrix, EITHER, "a", MatrixOp::Parse).flags.is_empty());
        // No issuer key, no verify cell.
        assert!(
            !matrix.rows[EITHER]
                .cells
                .contains_key(&("a".to_owned(), MatrixOp::Verify))
        );
    }

    #[test]
    fn an_either_with_a_feature_is_resolved_for_the_target_that_declares_it() {
        let declares = both("declares", &[Feature::RejectsTrailingData]);
        let mut matrix = Matrix::new("p", 0, &[declares, both("not", &[])]);
        matrix.add(
            0,
            &case(&[TRAILING], false),
            &result(vec![
                answer("declares", parsed(), None),
                answer("not", parsed(), None),
            ]),
        );
        let resolved = |t: &str| cell(&matrix, TRAILING, t, MatrixOp::Parse).expected;
        assert_eq!(
            (resolved("declares"), resolved("not")),
            (Resolved::Reject, Resolved::Either)
        );
        assert_eq!(
            flags(&matrix, TRAILING, "declares", MatrixOp::Parse),
            [Flag::AcceptsMustReject]
        );
        assert!(flags(&matrix, TRAILING, "not", MatrixOp::Parse).is_empty());
        assert_eq!(
            matrix.rows[TRAILING].expect.parse,
            ExpectedView {
                verdict: "either",
                feature: Some("rejects-trailing-data")
            }
        );
    }

    #[test]
    fn a_received_tbs_sibling_is_a_column_of_its_own_for_verify_only() {
        let sibling = handshake("bc+received-tbs", &[Op::Verify], &[]);
        let mut matrix = Matrix::new("p", 0, &[sibling, both("bc", &[]), both("a", &[])]);
        let names: Vec<_> = matrix.targets.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(names, ["a", "bc", "bc+received-tbs"]);
        let gated = Observed::Skipped(Capability {
            op: Op::Parse,
            sig_alg: None,
            key_bits: None,
            feature: None,
        });
        matrix.add(
            0,
            &case(&[ACCEPTED], false),
            &result(vec![
                answer("bc", parsed(), Some(verified())),
                answer(
                    "bc+received-tbs",
                    gated,
                    Some(rejected(RejectClass::Signature)),
                ),
                answer("a", parsed(), Some(verified())),
            ]),
        );
        let row = &matrix.rows[ACCEPTED];
        let keys: Vec<_> = row.cells.keys().map(|(t, op)| (t.as_str(), *op)).collect();
        assert_eq!(
            keys,
            [
                ("a", MatrixOp::Parse),
                ("a", MatrixOp::Verify),
                ("bc", MatrixOp::Parse),
                ("bc", MatrixOp::Verify),
                ("bc+received-tbs", MatrixOp::Verify)
            ]
        );
        assert_eq!(
            flags(&matrix, ACCEPTED, "bc+received-tbs", MatrixOp::Verify),
            [Flag::RejectsBenign]
        );
        assert!(flags(&matrix, ACCEPTED, "bc", MatrixOp::Verify).is_empty());
    }

    fn finding(case: &Case, kind: Kind, targets: &[&str]) -> crate::diff::Finding {
        let targets = targets
            .iter()
            .map(|name| crate::diff::TargetReport {
                target: (*name).to_owned(),
                observed: parsed(),
                value: None,
                rejected_parse: false,
                adapter_reject: false,
            })
            .collect::<Vec<_>>();
        let classes = vec![0; targets.len()];
        crate::diff::Finding::new(case, kind, targets, classes)
    }

    #[test]
    fn a_cell_counts_the_groups_whose_key_has_the_row_once_each() {
        let mut matrix = Matrix::new("p", 0, &[both("a", &[]), both("b", &[]), both("c", &[])]);
        let every = |findings| CaseResult {
            targets: vec![
                answer("a", parsed(), Some(verified())),
                answer("b", parsed(), Some(verified())),
                answer("c", parsed(), Some(verified())),
            ],
            findings,
        };
        let split = Kind::Split(Op::Parse);
        // Two cases of one group: one count. A second group, with a label
        // more, counts in both rows.
        for number in [0, 1] {
            let c = case(&[EITHER], false);
            let f = finding(&c, split.clone(), &["a", "b"]);
            matrix.add(number, &c, &every(vec![f]));
        }
        let c = case(&[EITHER, ACCEPTED], false);
        let f = finding(&c, split.clone(), &["a"]);
        matrix.add(2, &c, &every(vec![f]));
        // The same labels, another kind: another group; and a verify
        // finding counts in the verify cells only.
        let c = case(&[EITHER], false);
        let f = finding(&c, Kind::Crash(Op::Parse), &["a"]);
        let g = finding(&c, Kind::Split(Op::Verify), &["b"]);
        matrix.add(3, &c, &every(vec![f, g]));
        let groups = |row, target, op| cell(&matrix, row, target, op).groups;
        assert_eq!(groups(EITHER, "a", MatrixOp::Parse), 3);
        assert_eq!(groups(EITHER, "b", MatrixOp::Parse), 1);
        assert_eq!(groups(EITHER, "c", MatrixOp::Parse), 0);
        assert_eq!(groups(EITHER, "b", MatrixOp::Verify), 1);
        assert_eq!(groups(EITHER, "a", MatrixOp::Verify), 0);
        assert_eq!(groups(ACCEPTED, "a", MatrixOp::Parse), 1);
        assert_eq!(groups(ACCEPTED, "b", MatrixOp::Parse), 0);
        // A group of a case without labels is `conforming`'s.
        let c = case(&[], false);
        let f = finding(&c, split, &["c"]);
        matrix.add(4, &c, &every(vec![f]));
        assert_eq!(cell(&matrix, CONFORMING, "c", MatrixOp::Parse).groups, 1);
        assert_eq!(cell(&matrix, CONFORMING, "a", MatrixOp::Parse).groups, 0);
    }

    #[cfg(feature = "serde")]
    mod json {
        use super::*;

        fn run() -> Matrix {
            let mut matrix = Matrix::new(
                "rfc5280;x",
                9,
                &[
                    both("z", &[Feature::PolicyExtensions]),
                    handshake("a+received-tbs", &[Op::Verify], &[]),
                ],
            );
            let disagree = result(vec![
                answer("z", parsed(), Some(verified())),
                answer(
                    "a+received-tbs",
                    parsed(),
                    Some(rejected(RejectClass::Signature)),
                ),
            ]);
            matrix.add(2, &case(&[EITHER, REJECTED], false), &disagree);
            matrix.add(3, &case(&[], false), &disagree);
            matrix
        }

        #[test]
        fn the_json_has_the_documented_schema() {
            let text = serde_json::to_string(&run()).expect("serializes");
            let json: serde_json::Value = serde_json::from_str(&text).expect("json");
            assert_eq!(json["format"], 1);
            assert_eq!(json["certfuzz_version"], env!("CARGO_PKG_VERSION"));
            assert_eq!(json["profile"], "rfc5280;x");
            assert_eq!(
                (json["seed"].as_u64(), json["cases"].as_u64()),
                (Some(9), Some(2))
            );
            let targets = json["targets"].as_array().expect("targets");
            assert_eq!(targets[0]["name"], "a+received-tbs");
            assert_eq!(targets[0]["ops"], serde_json::json!(["verify"]));
            assert_eq!(
                targets[1]["features"],
                serde_json::json!(["policy-extensions"])
            );
            let rows = json["rows"].as_array().expect("rows");
            assert_eq!(rows.len(), violations().len() + 1);
            let ids: Vec<_> = rows.iter().map(|r| r["id"].as_str().expect("id")).collect();
            assert!(ids.windows(2).all(|w| w[0] < w[1]));
            let row = rows.iter().find(|r| r["id"] == REJECTED).expect("row");
            assert_eq!(row["level"], "encoding");
            assert_eq!(row["party"], "both");
            let clause = violations()
                .iter()
                .find(|v| v.id == REJECTED)
                .expect("row")
                .clause;
            assert!(!clause.is_empty());
            assert_eq!(row["clause"], serde_json::json!(clause));
            assert_eq!(row["expect"]["parse"]["verdict"], "reject");
            assert_eq!(row["expect"]["parse"]["feature"], serde_json::Value::Null);
            assert_eq!(row["cases"], 1);
            let cells = row["cells"].as_array().expect("cells");
            let keys: Vec<_> = cells
                .iter()
                .map(|c| {
                    (
                        c["target"].as_str().expect("t"),
                        c["op"].as_str().expect("op"),
                    )
                })
                .collect();
            assert_eq!(
                keys,
                [
                    ("a+received-tbs", "verify"),
                    ("z", "parse"),
                    ("z", "verify")
                ]
            );
            let parse = &cells[1];
            assert_eq!(parse["expected"], "reject");
            assert_eq!(parse["counts"]["accept"], 1);
            assert_eq!(parse["counts"]["not_run"], 0);
            assert_eq!(parse["counts"]["reject"], serde_json::json!({}));
            assert_eq!(parse["alone"]["accept"], 0);
            assert_eq!(parse["groups"], 0);
            assert_eq!(parse["flags"], serde_json::json!(["accepts-must-reject"]));
            assert_eq!(parse["example_case"], 2);
            let conforming = rows.iter().find(|r| r["id"] == CONFORMING).expect("row");
            assert_eq!(conforming["level"], serde_json::Value::Null);
            assert_eq!(conforming["expect"]["verify"]["verdict"], "accept");
            let verify = &conforming["cells"][0];
            assert_eq!(
                verify["counts"]["reject"],
                serde_json::json!({"signature": 1})
            );
            assert_eq!(verify["flags"], serde_json::json!(["rejects-benign"]));
        }

        #[test]
        fn two_runs_write_the_same_bytes() {
            let a = serde_json::to_string_pretty(&run()).expect("a");
            let b = serde_json::to_string_pretty(&run()).expect("b");
            assert_eq!(a, b);
        }
    }
}
