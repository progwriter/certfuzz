// SPDX-License-Identifier: Apache-2.0
//! The path half of the results matrix.
//!
//! Owns counting what every target did with every chain case per violation
//! ([`Matrix::add_path`]): the rows of a case, the sections of the path
//! report counted per row instead of per group, and the check of the table
//! against the model. It must not contain target calls or the decision of
//! which answers disagree, which `path_diff` makes and this module reads
//! from the findings. The cases of an external corpus ([`Matrix::add_external`])
//! are counted per target in [`ExternalCell`]s, with no row: a gated flag of
//! one is kept under its id.
//!
//! A path case counts in the row of every label of its certificates and of
//! its context, and of every violation applied to its certificates
//! ([`PathCase::applied`]); a case with no label counts in `conforming`
//! (even if a violation was applied whose label the context did not need).
//! What a target should answer is the case's [`Expectation`]: a valid path
//! exists or none does. It is the same for every row of the case, so unlike
//! parse and verify there is no judgement per row and no `alone` count (the
//! cells keep it at zero); the row's own verdict for paths (`expect.path`)
//! is read only by [`Flag::PathExpectationConflict`].
//!
//! A target that answered (accept or reject) falls in exactly one of
//! [`PathCounts::agree`], [`PathCounts::disagree`] and
//! [`PathCounts::undecided`] (the search for a path gave up, so nothing is
//! expected). It disagrees if the differential has a finding against the
//! expectation about it ([`PathKind::VsExpectation`]), or, when its verdict
//! is the expectation, one about the chain it accepted
//! ([`PathKind::InvalidChain`]), which the differential raises whether or not
//! the expectation is known; the explanation of that finding says which
//! section of the path report the disagreement is in. A verdict that agrees
//! but not with the target's model is also counted in
//! [`PathCounts::model_mismatch`], which is a subset of `agree`; an accepted
//! chain that is not a valid path is a disagreement only, whatever the model
//! says. The finding of a split among targets whose case is undecided is
//! explained by [`PathClass::SearchLimit`] in the report; the matrix counts
//! those verdicts as `undecided` and never under that class, which names
//! only what explains a verdict against a known expectation.

use std::collections::{BTreeMap, BTreeSet};

use super::{
    CONFORMING, Cell, Counts, ExternalCell, Flag, Matrix, MatrixOp, Resolved, Seen, count_group,
    note, note_failure, raise, resolve, seen,
};
use crate::diff::path_diff::expected_reachable;
use crate::diff::path_model::{Explanation, PathClass};
use crate::diff::path_report::{PathCaseResult, PathKind, case_labels};
use crate::diff::{CauseFlag, CellCause};
use crate::io::ExternalPathCase;
use crate::pki::{Expectation, PathCase};

/// What the verdicts of one target on the cases of a row come to against the
/// expectations of the cases, for a path cell.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct PathCounts {
    /// Answered what the case expects.
    pub agree: u64,
    /// Answered otherwise, or accepted a chain that is not a valid path:
    /// the divergences of the path report. Every one is in exactly one of
    /// `unexplained`, `flagged` and `explained`.
    pub disagree: u64,
    /// Answered a case whose expectation is not known, because the search
    /// for a path gave up.
    pub undecided: u64,
    /// The divergences that no class explains: the ones to look at.
    pub unexplained: u64,
    /// The explained divergences that the path report flags: of a target
    /// without a model (`feature_only`), or that a model cannot tell
    /// (`undetermined`).
    pub flagged: u64,
    /// Of the flagged, those explained by the features of the target alone.
    pub feature_only: u64,
    /// Of the flagged, per reason the model cannot tell (a divergence with
    /// several reasons counts in each).
    pub undetermined: BTreeMap<&'static str, u64>,
    /// The divergences that the model of the target explains, without a
    /// flag.
    pub explained: u64,
    /// Of the explained, per class (a divergence with several classes counts
    /// in each).
    pub classes: BTreeMap<&'static str, u64>,
    /// Verdicts that are the expectation but not what the model of the
    /// target predicts, or a reject for a reason it does not give; counted
    /// in `agree` too.
    pub model_mismatch: u64,
}

impl PathCounts {
    fn disagrees(&mut self, explanation: &Explanation) {
        self.disagree += 1;
        let undetermined = |classes: &[PathClass], counts: &mut Self| {
            let mut any = false;
            for class in classes {
                if let PathClass::ModelUndetermined(reason) = class {
                    *counts.undetermined.entry(reason.name()).or_default() += 1;
                    any = true;
                }
            }
            any
        };
        match explanation {
            Explanation::Unexplained => self.unexplained += 1,
            Explanation::FeatureOnly(classes) => {
                self.flagged += 1;
                self.feature_only += 1;
                undetermined(classes, self);
            }
            Explanation::Expected(classes) => {
                if undetermined(classes, self) {
                    self.flagged += 1;
                } else {
                    self.explained += 1;
                    for name in classes
                        .iter()
                        .filter(|c| !matches!(c, PathClass::ModelUndetermined(_)))
                        .map(|c| c.name())
                    {
                        *self.classes.entry(name).or_default() += 1;
                    }
                }
            }
        }
    }
}

/// How a target that answered stands against the case's expectation.
enum Standing<'a> {
    Agrees { model_mismatch: bool },
    Disagrees(&'a Explanation),
    Undecided,
}

impl Matrix {
    /// Counts the path `case`, which targets answered as `result` says, as
    /// number `number`, which names it in the example of a flagged cell (the
    /// offset of its seed from the seed of the run).
    pub fn add_path(&mut self, number: u64, case: &PathCase, result: &PathCaseResult) {
        self.cases += 1;
        let ids = self.path_rows_of(case);
        let reachable = expected_reachable(case);
        let on_path = on_path_labels(case);
        for target in &result.targets {
            let Some(features) = self.features.get(&target.target).cloned() else {
                continue;
            };
            let declares_path = self
                .targets
                .iter()
                .find(|t| t.name == target.target)
                .is_some_and(|t| t.ops.contains(&MatrixOp::Path));
            if !declares_path {
                continue;
            }
            let observed = seen(&target.observed);
            let standing = match observed {
                Seen::Accept | Seen::Reject(_) => Some(standing(result, &target.target, reachable)),
                _ => None,
            };
            for &id in &ids {
                let Some(row) = self.rows.get_mut(id) else {
                    continue;
                };
                let expected = resolve(row.verdicts.path, &features);
                let cell = row
                    .cells
                    .entry((target.target.clone(), MatrixOp::Path))
                    .or_insert_with(|| Cell::new(&target.target, MatrixOp::Path, expected));
                cell.counts.add(observed);
                note_failure(cell, observed, number);
                let mut gated = None;
                if let (Some(path), Some(standing)) = (cell.path.as_mut(), &standing) {
                    match standing {
                        Standing::Agrees { model_mismatch } => {
                            path.agree += 1;
                            path.model_mismatch += u64::from(*model_mismatch);
                            if *model_mismatch {
                                gated = Some(CauseFlag::ModelMismatch);
                            }
                        }
                        Standing::Disagrees(explanation) => {
                            path.disagrees(explanation);
                            if matches!(explanation, Explanation::Unexplained) {
                                gated = Some(CauseFlag::PathUnexplained);
                            }
                        }
                        Standing::Undecided => path.undecided += 1,
                    }
                }
                if let Some(flag) = gated {
                    note(cell, flag, number);
                }
                if matches!(observed, Seen::Accept)
                    && reachable == Some(true)
                    && expected == Resolved::Reject
                    && on_path.contains(id)
                {
                    raise(cell, Flag::PathExpectationConflict, number);
                    note(cell, CauseFlag::PathExpectationConflict, number);
                }
            }
        }
        for id in &ids {
            if let Some(row) = self.rows.get_mut(id) {
                row.cases += 1;
            }
        }
        for finding in &result.findings {
            if matches!(
                finding.kind,
                PathKind::VsExpectation | PathKind::InvalidChain
            ) && finding.explanation != Explanation::Unexplained
            {
                self.explained_path_findings += 1;
            }
            let targets: Vec<&str> = finding.targets.iter().map(|t| t.target.as_str()).collect();
            let seen = self.grouped_paths.entry(finding.key()).or_default();
            count_group(
                &mut self.rows,
                seen,
                &finding.labels,
                &targets,
                MatrixOp::Path,
            );
        }
    }

    /// Counts the external `case`, which targets answered as `result` says,
    /// as number `number`. It counts in the [`ExternalCell`] of each target,
    /// not in a row, and a gated flag it raises is kept under the id of the
    /// case, which [`Matrix::causes`] gives as the row of the cause.
    pub fn add_external(&mut self, number: u64, case: &ExternalPathCase, result: &PathCaseResult) {
        self.cases += 1;
        let reachable = Some(case.expect_reachable);
        for target in &result.targets {
            let declares_path = self
                .targets
                .iter()
                .find(|t| t.name == target.target)
                .is_some_and(|t| t.ops.contains(&MatrixOp::Path));
            if !declares_path {
                continue;
            }
            let observed = seen(&target.observed);
            let cell = self
                .external
                .entry(target.target.clone())
                .or_insert_with(|| ExternalCell {
                    target: target.target.clone(),
                    counts: Counts::default(),
                    path: PathCounts::default(),
                });
            cell.counts.add(observed);
            let mut flag = match observed {
                Seen::Crash => Some(CauseFlag::Crash),
                Seen::Timeout => Some(CauseFlag::Timeout),
                Seen::Resource => Some(CauseFlag::Resource),
                Seen::Violation => Some(CauseFlag::Violation),
                _ => None,
            };
            if matches!(observed, Seen::Accept | Seen::Reject(_)) {
                match standing(result, &target.target, reachable) {
                    Standing::Agrees { .. } => cell.path.agree += 1,
                    Standing::Disagrees(explanation) => {
                        cell.path.disagrees(explanation);
                        flag = matches!(explanation, Explanation::Unexplained)
                            .then_some(CauseFlag::PathUnexplained);
                    }
                    Standing::Undecided => cell.path.undecided += 1,
                }
            }
            if let Some(flag) = flag {
                let tally = self
                    .external_causes
                    .entry((target.target.clone(), MatrixOp::Path, case.id.clone(), flag))
                    .or_insert(CellCause {
                        cases: 0,
                        example: number,
                    });
                tally.cases += 1;
                tally.example = tally.example.min(number);
            }
        }
    }

    /// The ids of the rows the path `case` counts in.
    fn path_rows_of(&self, case: &PathCase) -> BTreeSet<&'static str> {
        let labels = case_labels(case);
        let applied = case.applied().into_iter().flatten();
        let mut ids: BTreeSet<&'static str> = labels
            .iter()
            .copied()
            .chain(applied)
            .filter_map(|id| self.rows.get_key_value(id).map(|(id, _)| *id))
            .collect();
        if labels.is_empty() {
            ids.insert(CONFORMING);
        }
        ids
    }
}

/// The ids of the labels of the certificates on the path the expectation
/// holds; none when it holds no path.
fn on_path_labels(case: &PathCase) -> BTreeSet<&'static str> {
    let Expectation::Reachable(path) = &case.expected else {
        return BTreeSet::new();
    };
    path.iter()
        .filter_map(|&at| usize::try_from(at).ok().and_then(|at| case.labels.get(at)))
        .flatten()
        .map(|label| label.id)
        .collect()
}

/// Where `target`, which accepted or rejected, stands against the
/// expectation, from the findings of the case about it.
fn standing<'a>(result: &'a PathCaseResult, target: &str, reachable: Option<bool>) -> Standing<'a> {
    let about = |kind: PathKind| {
        result
            .findings
            .iter()
            .find(|f| f.kind == kind && f.targets.iter().any(|t| t.target == target))
    };
    // The differential finds an accepted chain that is not a valid path
    // whether or not the expectation is known, so it comes before the
    // undecided.
    let against = about(PathKind::VsExpectation).filter(|_| reachable.is_some());
    if let Some(finding) = against.or_else(|| about(PathKind::InvalidChain)) {
        return Standing::Disagrees(&finding.explanation);
    }
    if reachable.is_none() {
        return Standing::Undecided;
    }
    Standing::Agrees {
        model_mismatch: about(PathKind::ModelMismatch).is_some(),
    }
}

#[cfg(all(test, feature = "ed25519"))]
mod tests {
    use super::*;
    use crate::asn1::Label;
    use crate::diff::CellCause;
    use crate::diff::path_model::Undetermined;
    use crate::diff::path_report::{PathFinding, PathTargetReport, PathTargetResult};
    use crate::diff::{Differential, Observed};
    use crate::engine::{Budget, TestCase};
    use crate::pki::{ChainProfile, Expected, KeyKind, KeyPool, SEARCH_LIMIT, catalog, violations};
    use certfuzz_adapter::{
        CONTRACT_VERSION, Capabilities, Capability, Handshake, Op, Outcome, Reject, RejectClass,
        Response, Verdict, Violation as Breach,
    };
    use std::time::Duration;

    const A: &str = "asn1.string.wrong-segment-type";
    const B: &str = "asn1.bit-string.constructed";

    /// A label of another id, made from one that exists (a literal would be
    /// read as a definition by `cargo xtask duvet`).
    fn label(id: &'static str) -> Label {
        let mut label = catalog()[0].label;
        label.id = id;
        label
    }

    fn chain_case(violations_max: u8, keep: impl Fn(&PathCase) -> bool) -> PathCase {
        let pool = KeyPool::new(1);
        let profile = ChainProfile::new(vec![KeyKind::Ed25519])
            .expect("kinds")
            .with_violations_max(violations_max);
        (0..2000)
            .filter_map(|seed| {
                profile
                    .generate(&mut TestCase::random(seed, Budget::default()), &pool)
                    .ok()
            })
            .find(|case| keep(case))
            .expect("a case")
    }

    fn reachable(case: &PathCase) -> bool {
        matches!(&case.expected, Expectation::Reachable(p) if p.len() > 1) && case.certs.len() > 2
    }

    /// A reachable case whose certificates carry `labels` as given: `on` is
    /// the number of ids on the first certificate of the path, the others
    /// are on a certificate that is not on it.
    fn case_with(labels_on_path: &[&'static str], labels_off_path: &[&'static str]) -> PathCase {
        let mut case = chain_case(0, |c| {
            reachable(c) && {
                let Expectation::Reachable(path) = &c.expected else {
                    return false;
                };
                (0..c.certs.len()).any(|at| !path.contains(&u32::try_from(at).expect("small")))
            }
        });
        let Expectation::Reachable(path) = case.expected.clone() else {
            unreachable!("kept reachable")
        };
        case.labels = vec![Vec::new(); case.certs.len()];
        case.context_labels = Vec::new();
        case.labels[usize::try_from(path[0]).expect("small")] =
            labels_on_path.iter().map(|id| label(id)).collect();
        let off = (0..case.certs.len())
            .find(|at| !path.contains(&u32::try_from(*at).expect("small")))
            .expect("a certificate off the path");
        case.labels[off] = labels_off_path.iter().map(|id| label(id)).collect();
        case
    }

    fn handshake(name: &str, ops: &[Op]) -> Handshake {
        let mut capabilities = Capabilities::default();
        capabilities.ops.extend(ops.iter().copied());
        Handshake {
            contract_version: CONTRACT_VERSION,
            name: name.to_owned(),
            version: "0".to_owned(),
            build: String::new(),
            capabilities,
        }
    }

    fn paths(names: &[&str]) -> Vec<Handshake> {
        names.iter().map(|n| handshake(n, &[Op::Path])).collect()
    }

    fn accepted() -> Observed {
        Observed::Ran(Outcome::Returned(Verdict::Accept(Response::Path {
            chain: None,
        })))
    }

    fn rejected() -> Observed {
        Observed::Ran(Outcome::Returned(Verdict::Reject(Reject {
            class: RejectClass::Path,
            detail: String::new(),
        })))
    }

    fn found(
        case: &PathCase,
        kind: PathKind,
        explanation: Explanation,
        target: &str,
    ) -> PathFinding {
        let report = PathTargetReport {
            target: target.to_owned(),
            observed: accepted(),
            adapter_reject: false,
            chain_breaks: Vec::new(),
            explanation: Some(explanation.clone()),
        };
        PathFinding::new(case, kind, explanation, vec![report], vec![0])
    }

    fn result(answers: Vec<(&str, Observed)>, findings: Vec<PathFinding>) -> PathCaseResult {
        PathCaseResult {
            targets: answers
                .into_iter()
                .map(|(target, observed)| PathTargetResult {
                    target: target.to_owned(),
                    observed,
                })
                .collect(),
            findings,
        }
    }

    fn cell<'a>(matrix: &'a Matrix, row: &str, target: &str) -> &'a Cell {
        matrix.rows[row]
            .cells
            .get(&(target.to_owned(), MatrixOp::Path))
            .unwrap_or_else(|| panic!("no cell {row} {target}"))
    }

    fn counts<'a>(matrix: &'a Matrix, row: &str, target: &str) -> &'a PathCounts {
        cell(matrix, row, target)
            .path
            .as_ref()
            .expect("a path cell")
    }

    #[test]
    fn a_case_counts_in_the_rows_of_its_labels_context_and_applied_violations() {
        let mut matrix = Matrix::new("chain", 0, &paths(&["a"]));
        let mut case = case_with(&[A], &[B]);
        case.context_labels = vec![label("pki.chain.expired")];
        matrix.add_path(0, &case, &result(vec![("a", accepted())], Vec::new()));
        for id in [A, B, "pki.chain.expired"] {
            assert_eq!(matrix.rows[id].cases, 1, "{id}");
            assert_eq!(cell(&matrix, id, "a").counts.accept, 1);
        }
        assert_eq!(matrix.rows[CONFORMING].cases, 0);
        assert_eq!(matrix.cases, 1);

        // What was applied counts even where no label says so; the case is
        // conforming, as no label of it is a rule broken.
        let case = chain_case(2, |c| {
            case_labels(c).is_empty()
                && c.applied()
                    .iter()
                    .flatten()
                    .any(|id| violations().iter().any(|v| v.id == *id))
        });
        let ids: BTreeSet<&str> = case
            .applied()
            .into_iter()
            .flatten()
            .filter(|id| violations().iter().any(|v| v.id == *id))
            .collect();
        let mut matrix = Matrix::new("chain", 0, &paths(&["a"]));
        matrix.add_path(0, &case, &result(vec![("a", accepted())], Vec::new()));
        assert!(!ids.is_empty());
        for id in ids {
            assert_eq!(matrix.rows[id].cases, 1, "{id}");
        }
        assert_eq!(matrix.rows[CONFORMING].cases, 1);
    }

    #[test]
    fn a_case_with_no_label_counts_in_conforming() {
        let mut matrix = Matrix::new("chain", 0, &paths(&["a"]));
        let case = case_with(&[], &[]);
        matrix.add_path(0, &case, &result(vec![("a", rejected())], Vec::new()));
        assert_eq!(matrix.rows[CONFORMING].cases, 1);
        assert_eq!(cell(&matrix, CONFORMING, "a").counts.reject["path"], 1);
        // The helper's case has defects applied, which count in their rows
        // whatever the labels say; nothing else does.
        let applied: BTreeSet<&str> = case.applied().into_iter().flatten().collect();
        for row in matrix.rows.values().filter(|r| r.cases > 0) {
            assert!(
                row.id == CONFORMING || applied.contains(row.id),
                "{}",
                row.id
            );
        }
    }

    #[test]
    fn every_section_of_the_path_report_is_counted_per_row() {
        let names = [
            "agrees",
            "explained",
            "feature",
            "flagged",
            "invalid",
            "mismatch",
            "unexplained",
            "several",
            "crash",
            "gated",
            "timeout",
            "unsupported",
            "violation",
            "resource",
            "not-run",
        ];
        let mut matrix = Matrix::new("chain", 0, &paths(&names));
        let case = case_with(&[A], &[]);
        let against =
            |explanation, target| found(&case, PathKind::VsExpectation, explanation, target);
        let findings = vec![
            against(
                Explanation::Expected(vec![PathClass::DepthCap, PathClass::Budget]),
                "explained",
            ),
            against(
                Explanation::FeatureOnly(vec![PathClass::KeyUsageIgnored]),
                "feature",
            ),
            against(
                Explanation::Expected(vec![PathClass::ModelUndetermined(
                    Undetermined::CertificateViolation,
                )]),
                "flagged",
            ),
            found(
                &case,
                PathKind::InvalidChain,
                Explanation::Unexplained,
                "invalid",
            ),
            found(
                &case,
                PathKind::ModelMismatch,
                Explanation::Unexplained,
                "mismatch",
            ),
            against(Explanation::Unexplained, "unexplained"),
            // Two reasons and a class: each reason counts, the class does not.
            against(
                Explanation::Expected(vec![
                    PathClass::ModelUndetermined(Undetermined::SeveralAnchors),
                    PathClass::ModelUndetermined(Undetermined::LeafIsAnchor),
                    PathClass::DepthRule,
                ]),
                "several",
            ),
        ];
        let timeout = Observed::Ran(Outcome::Timeout {
            deadline: Duration::from_secs(1),
        });
        let answers = vec![
            ("agrees", accepted()),
            ("explained", rejected()),
            ("feature", rejected()),
            ("flagged", rejected()),
            ("invalid", accepted()),
            ("mismatch", accepted()),
            ("unexplained", rejected()),
            ("several", rejected()),
            (
                "crash",
                Observed::Ran(Outcome::Crash {
                    detail: String::new(),
                }),
            ),
            (
                "gated",
                Observed::Skipped(Capability {
                    op: Op::Path,
                    sig_alg: None,
                    key_bits: None,
                    feature: None,
                }),
            ),
            ("timeout", timeout),
            (
                "unsupported",
                Observed::Ran(Outcome::Returned(Verdict::Unsupported(Capability {
                    op: Op::Path,
                    sig_alg: None,
                    key_bits: None,
                    feature: None,
                }))),
            ),
            (
                "violation",
                Observed::Ran(Outcome::Violation(
                    certfuzz_adapter::Violation::WrongVerdictCount {
                        expected: 1,
                        got: 0,
                    },
                )),
            ),
            (
                "resource",
                Observed::Ran(Outcome::Resource {
                    detail: String::new(),
                }),
            ),
            (
                "not-run",
                Observed::Ran(Outcome::NotRun {
                    reason: String::new(),
                }),
            ),
        ];
        matrix.add_path(4, &case, &result(answers, findings));
        let c = |target| counts(&matrix, A, target).clone();
        assert_eq!(
            c("agrees"),
            PathCounts {
                agree: 1,
                ..PathCounts::default()
            }
        );
        let explained = c("explained");
        assert_eq!(
            (explained.disagree, explained.flagged, explained.unexplained),
            (1, 0, 0)
        );
        assert_eq!(explained.explained, 1);
        assert_eq!(
            explained.classes,
            BTreeMap::from([("budget", 1), ("depth-cap", 1)])
        );
        let feature = c("feature");
        assert_eq!(
            (feature.disagree, feature.flagged, feature.feature_only),
            (1, 1, 1)
        );
        assert_eq!(feature.explained, 0);
        let flagged = c("flagged");
        assert_eq!(
            (flagged.disagree, flagged.flagged, flagged.feature_only),
            (1, 1, 0)
        );
        assert_eq!(
            flagged.undetermined,
            BTreeMap::from([("certificate-violation", 1)])
        );
        let several = c("several");
        assert_eq!(several.flagged, 1);
        assert_eq!(
            several.undetermined,
            BTreeMap::from([("leaf-is-anchor", 1), ("several-anchors", 1)])
        );
        assert_eq!(several.explained, 0);
        assert_eq!(
            (
                c("invalid").disagree,
                c("invalid").unexplained,
                c("invalid").agree
            ),
            (1, 1, 0)
        );
        assert_eq!(
            (c("unexplained").disagree, c("unexplained").unexplained),
            (1, 1)
        );
        let mismatch = c("mismatch");
        assert_eq!(
            (mismatch.agree, mismatch.model_mismatch, mismatch.disagree),
            (1, 1, 0)
        );
        // What does not answer is counted as in the other operations, and
        // takes no side.
        for target in [
            "crash",
            "gated",
            "timeout",
            "unsupported",
            "violation",
            "resource",
            "not-run",
        ] {
            assert_eq!(c(target), PathCounts::default(), "{target}");
        }
        let count = |target: &str| cell(&matrix, A, target).counts.clone();
        assert_eq!(count("crash").crash, 1);
        assert_eq!(count("gated").gated, 1);
        assert_eq!(count("timeout").timeout, 1);
        assert_eq!(count("unsupported").unsupported, 1);
        assert_eq!(count("violation").violation, 1);
        assert_eq!(count("resource").resource, 1);
        assert_eq!(count("not-run").not_run, 1);
        assert_eq!(count("explained").reject["path"], 1);
        // A target that answered is in exactly one section.
        for target in [
            "agrees",
            "explained",
            "feature",
            "flagged",
            "invalid",
            "mismatch",
            "unexplained",
            "several",
        ] {
            let p = c(target);
            assert_eq!(p.agree + p.disagree + p.undecided, 1, "{target}");
        }
        // A expects a reject in paths and the case has a path: the conflict.
        assert_eq!(
            cell(&matrix, A, "agrees").flags,
            BTreeSet::from([Flag::PathExpectationConflict])
        );
        assert!(cell(&matrix, A, "explained").flags.is_empty());
    }

    #[test]
    fn a_case_whose_reachability_is_not_known_is_undecided() {
        let mut matrix = Matrix::new("chain", 0, &paths(&["a", "b"]));
        let mut case = case_with(&[A], &[]);
        case.expected = Expectation::Unreachable(vec![SEARCH_LIMIT]);
        matrix.add_path(
            0,
            &case,
            &result(vec![("a", accepted()), ("b", rejected())], Vec::new()),
        );
        for target in ["a", "b"] {
            let p = counts(&matrix, A, target);
            assert_eq!((p.undecided, p.agree, p.disagree), (1, 0, 0), "{target}");
        }
    }

    #[test]
    fn an_invalid_chain_is_a_disagreement_even_when_the_expectation_is_not_known() {
        let mut matrix = Matrix::new("chain", 0, &paths(&["a", "b"]));
        let mut case = case_with(&[A], &[]);
        case.expected = Expectation::Unreachable(vec![SEARCH_LIMIT]);
        let finding = found(&case, PathKind::InvalidChain, Explanation::Unexplained, "a");
        let result = result(vec![("a", accepted()), ("b", rejected())], vec![finding]);
        let mut report = crate::diff::PathReport::new(&["a".to_owned(), "b".to_owned()]);
        report.add(&result);
        assert_eq!(report.unexplained().count(), 1);
        matrix.add_path(0, &case, &result);
        let a = counts(&matrix, A, "a");
        assert_eq!((a.disagree, a.unexplained, a.undecided), (1, 1, 0));
        let b = counts(&matrix, A, "b");
        assert_eq!((b.disagree, b.undecided), (0, 1));
    }

    #[test]
    fn a_reject_of_an_unreachable_case_agrees() {
        let mut matrix = Matrix::new("chain", 0, &paths(&["a", "b"]));
        let mut case = case_with(&[A], &[]);
        case.expected = Expectation::Unreachable(vec![label(A)]);
        let findings = vec![found(
            &case,
            PathKind::VsExpectation,
            Explanation::Unexplained,
            "b",
        )];
        matrix.add_path(
            0,
            &case,
            &result(vec![("a", rejected()), ("b", accepted())], findings),
        );
        assert_eq!(counts(&matrix, A, "a").agree, 1);
        assert_eq!(counts(&matrix, A, "b").unexplained, 1);
    }

    #[test]
    fn an_explained_or_flagged_finding_is_counted_once_however_many_cells_it_is_in() {
        let mut matrix = Matrix::new("chain", 0, &paths(&["a", "b"]));
        // At least two rows and two targets, so four cells; one finding of each kind
        // that counts, none for the unexplained one or the split.
        let case = case_with(&[A], &[B]);
        let findings = vec![
            found(
                &case,
                PathKind::VsExpectation,
                Explanation::Expected(vec![PathClass::DepthCap]),
                "a",
            ),
            found(
                &case,
                PathKind::InvalidChain,
                Explanation::FeatureOnly(vec![PathClass::KeyUsageIgnored]),
                "b",
            ),
            found(
                &case,
                PathKind::VsExpectation,
                Explanation::Unexplained,
                "a",
            ),
            found(
                &case,
                PathKind::Split,
                Explanation::Expected(vec![PathClass::DepthCap]),
                "a",
            ),
        ];
        matrix.add_path(
            0,
            &case,
            &result(vec![("a", rejected()), ("b", accepted())], findings),
        );
        assert_eq!(matrix.causes("k").explained_path_findings, 2);
        let cells = matrix.rows.values().map(|r| r.cells.len()).sum::<usize>();
        assert!(cells >= 4, "{cells}");
    }

    #[test]
    fn a_path_cell_remembers_the_lowest_case_of_each_gated_count() {
        let mut matrix = Matrix::new("chain", 0, &paths(&["u", "m", "c", "t", "r", "v"]));
        let case = case_with(&[A], &[]);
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
        // Case 2 has nothing to note; 7 and then 5 have all of it.
        for (number, with) in [(2, false), (7, true), (5, true)] {
            let findings = if with {
                vec![
                    found(
                        &case,
                        PathKind::VsExpectation,
                        Explanation::Unexplained,
                        "u",
                    ),
                    found(
                        &case,
                        PathKind::ModelMismatch,
                        Explanation::Unexplained,
                        "m",
                    ),
                ]
            } else {
                Vec::new()
            };
            let answers = if with {
                vec![
                    ("u", rejected()),
                    ("m", accepted()),
                    ("c", crash()),
                    ("t", timeout()),
                    ("r", resource()),
                    ("v", violation()),
                ]
            } else {
                vec![
                    ("u", rejected()),
                    ("m", accepted()),
                    ("c", accepted()),
                    ("t", accepted()),
                    ("r", accepted()),
                    ("v", accepted()),
                ]
            };
            matrix.add_path(number, &case, &result(answers, findings));
        }
        let first = |target: &str, flag: CauseFlag| {
            cell(&matrix, A, target)
                .causes
                .get(&flag)
                .map(|t| (t.cases, t.example))
        };
        assert_eq!(first("u", CauseFlag::PathUnexplained), Some((2, 5)));
        assert_eq!(first("m", CauseFlag::ModelMismatch), Some((2, 5)));
        assert_eq!(first("c", CauseFlag::Crash), Some((2, 5)));
        assert_eq!(first("t", CauseFlag::Timeout), Some((2, 5)));
        assert_eq!(first("r", CauseFlag::Resource), Some((2, 5)));
        assert_eq!(first("v", CauseFlag::Violation), Some((2, 5)));
        assert_eq!(first("u", CauseFlag::Crash), None);
        assert_eq!(first("c", CauseFlag::PathUnexplained), None);
    }

    fn row_expecting(path: fn(Expected) -> bool) -> &'static str {
        violations()
            .iter()
            .find(|v| path(v.expect.path))
            .expect("a row")
            .id
    }

    #[test]
    fn a_row_that_expects_a_reject_on_the_path_of_a_reachable_case_is_a_conflict() {
        let reject_row = row_expecting(|e| matches!(e, Expected::Reject));
        let accept_row = row_expecting(|e| matches!(e, Expected::Either(_)));
        let mut matrix = Matrix::new("chain", 0, &paths(&["a", "b"]));
        let answers = || vec![("a", accepted()), ("b", rejected())];
        // On the path: the target that accepted is flagged, not the other.
        matrix.add_path(
            9,
            &case_with(&[reject_row, accept_row], &[]),
            &result(answers(), Vec::new()),
        );
        matrix.add_path(
            3,
            &case_with(&[reject_row], &[]),
            &result(answers(), Vec::new()),
        );
        // Off the path: the case does not accept the certificate.
        matrix.add_path(
            1,
            &case_with(&[], &[reject_row]),
            &result(answers(), Vec::new()),
        );
        let conflict = BTreeSet::from([Flag::PathExpectationConflict]);
        assert_eq!(cell(&matrix, reject_row, "a").flags, conflict);
        assert_eq!(cell(&matrix, reject_row, "a").example_case, Some(3));
        assert_eq!(
            cell(&matrix, reject_row, "a").causes[&CauseFlag::PathExpectationConflict],
            CellCause {
                cases: 2,
                example: 3
            }
        );
        assert!(cell(&matrix, reject_row, "b").flags.is_empty());
        assert!(cell(&matrix, accept_row, "a").flags.is_empty());
        // An unreachable case has no path to be on.
        let mut matrix = Matrix::new("chain", 0, &paths(&["a"]));
        let mut case = case_with(&[reject_row], &[]);
        case.expected = Expectation::Unreachable(vec![label(reject_row)]);
        matrix.add_path(0, &case, &result(vec![("a", accepted())], Vec::new()));
        assert!(cell(&matrix, reject_row, "a").flags.is_empty());
    }

    #[test]
    fn the_groups_of_a_path_cell_are_counted_once_per_key_and_target() {
        let mut matrix = Matrix::new("chain", 0, &paths(&["a", "b"]));
        let case = case_with(&[A], &[B]);
        let against = |target| {
            found(
                &case,
                PathKind::VsExpectation,
                Explanation::Unexplained,
                target,
            )
        };
        let answers = || vec![("a", rejected()), ("b", rejected())];
        for number in 0..2 {
            matrix.add_path(number, &case, &result(answers(), vec![against("a")]));
        }
        let other = found(
            &case,
            PathKind::ModelMismatch,
            Explanation::Unexplained,
            "a",
        );
        matrix.add_path(2, &case, &result(answers(), vec![against("b"), other]));
        let groups = |matrix: &Matrix, row, target| cell(matrix, row, target).groups;
        assert_eq!((groups(&matrix, A, "a"), groups(&matrix, A, "b")), (2, 1));
        assert_eq!((groups(&matrix, B, "a"), groups(&matrix, B, "b")), (2, 1));
        // A group of a case without labels is `conforming`'s.
        let case = case_with(&[], &[]);
        let f = found(
            &case,
            PathKind::VsExpectation,
            Explanation::Unexplained,
            "b",
        );
        matrix.add_path(3, &case, &result(answers(), vec![f]));
        assert_eq!(groups(&matrix, CONFORMING, "b"), 1);
        assert_eq!(groups(&matrix, CONFORMING, "a"), 0);
    }

    #[test]
    fn a_target_that_does_not_declare_path_has_no_path_cell() {
        let handshakes = [handshake("p", &[Op::Parse]), handshake("q", &[Op::Path])];
        let mut matrix = Matrix::new("chain", 0, &handshakes);
        let case = case_with(&[A], &[]);
        matrix.add_path(
            0,
            &case,
            &result(vec![("p", rejected()), ("q", accepted())], Vec::new()),
        );
        assert!(
            !matrix.rows[A]
                .cells
                .contains_key(&("p".to_owned(), MatrixOp::Path))
        );
        assert_eq!(cell(&matrix, A, "q").counts.accept, 1);
    }

    #[test]
    fn a_run_over_a_mock_target_counts_every_case_in_a_row() {
        // The real differential and a real profile: every case counts, and
        // the sections cover what the targets answered.
        struct Mock(Handshake);
        impl crate::diff::Driver for Mock {
            fn handshake(&self) -> &Handshake {
                &self.0
            }
            fn run_gated(
                &mut self,
                batch: &[certfuzz_adapter::Request<'_>],
                _: &[Option<crate::diff::Requirement>],
            ) -> Vec<Outcome> {
                batch
                    .iter()
                    .map(|_| match rejected() {
                        Observed::Ran(outcome) => outcome,
                        Observed::Skipped(_) => unreachable!("a rejection ran"),
                    })
                    .collect()
            }
        }
        let mut capabilities = Capabilities::default();
        capabilities.ops.insert(Op::Path);
        capabilities
            .sig_algs
            .insert((Op::Path, certfuzz_adapter::SigAlg::Ed25519), None);
        let handshake = Handshake {
            contract_version: CONTRACT_VERSION,
            name: "m".to_owned(),
            version: "0".to_owned(),
            build: String::new(),
            capabilities,
        };
        let mut differential = Differential::new(vec![Mock(handshake)]);
        let profile = ChainProfile::new(vec![KeyKind::Ed25519])
            .expect("kinds")
            .with_violations_max(2);
        let mut matrix = Matrix::new(&profile.config(), 5, &differential.handshakes());
        let report = differential.run_chain_profile_observed(
            &profile,
            &KeyPool::new(5),
            5,
            60,
            |number, case, result| matrix.add_path(number, case, result),
        );
        assert_eq!(matrix.cases, report.cases);
        assert!(report.cases > 0);
        let mut answered = 0;
        for row in matrix.rows.values() {
            for cell in row.cells.values() {
                let p = cell.path.as_ref().expect("path");
                let c = &cell.counts;
                let answers = c.accept + c.reject.values().sum::<u64>();
                assert_eq!(p.agree + p.disagree + p.undecided, answers);
                assert_eq!(c.excused, 0);
                assert_eq!(cell.alone, crate::diff::Counts::default());
            }
            answered += row
                .cells
                .values()
                .map(|c| c.counts.reject.values().sum::<u64>())
                .sum::<u64>();
        }
        assert!(answered > 0);
        let in_a_row: u64 = matrix.rows.values().map(|r| r.cases).sum();
        assert!(in_a_row >= matrix.cases);
    }

    #[cfg(feature = "serde")]
    #[test]
    fn the_json_of_a_path_cell_has_the_sections_and_is_the_same_twice() {
        let build = || {
            let mut matrix = Matrix::new("chain", 4, &paths(&["a", "b"]));
            let case = case_with(&[A], &[]);
            let f = found(
                &case,
                PathKind::VsExpectation,
                Explanation::Expected(vec![PathClass::DepthCap]),
                "b",
            );
            matrix.add_path(
                2,
                &case,
                &result(vec![("a", accepted()), ("b", rejected())], vec![f]),
            );
            serde_json::to_string_pretty(&matrix).expect("json")
        };
        let first = build();
        assert_eq!(first, build());
        let json: serde_json::Value = serde_json::from_str(&first).expect("json");
        assert_eq!(json["format"], 1);
        let row = json["rows"]
            .as_array()
            .expect("rows")
            .iter()
            .find(|r| r["id"] == A)
            .expect("row");
        let cells = row["cells"].as_array().expect("cells");
        assert_eq!(cells.len(), 2);
        let b = &cells[1];
        assert_eq!(
            (b["target"].as_str(), b["op"].as_str()),
            (Some("b"), Some("path"))
        );
        assert_eq!(b["groups"], 1);
        assert_eq!(b["path"]["disagree"], 1);
        assert_eq!(b["path"]["explained"], 1);
        assert_eq!(b["path"]["classes"], serde_json::json!({"depth-cap": 1}));
        assert_eq!(b["counts"]["reject"], serde_json::json!({"path": 1}));
        for key in [
            "agree",
            "undecided",
            "unexplained",
            "flagged",
            "feature_only",
            "undetermined",
            "model_mismatch",
        ] {
            assert!(b["path"].get(key).is_some(), "{key}");
        }
        assert_eq!(cells[0]["path"]["agree"], 1);
    }
}
