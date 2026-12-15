// SPDX-License-Identifier: Apache-2.0
//! The findings of the path differential, their group key and the run
//! report.
//!
//! Owns the types a path run produces and the counting of them. It must not
//! contain target calls or the decision of which answers disagree.

use super::differential::Observed;
use super::path_model::Explanation;
use super::report::{OpStats, Partition};
use crate::engine::Choice;
use crate::io::ExternalPathCase;
use crate::pki::{ChainContext, Expectation, PathCase};
use std::collections::BTreeMap;

/// What a path finding is about.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PathKind {
    /// Targets that returned a verdict split into accepting and rejecting.
    Split,
    /// One target's verdict is not the case's [`Expectation`]: it accepted
    /// a case with no valid path or rejected one with a valid path.
    VsExpectation,
    /// One target accepted a chain that is not a valid path of the case's
    /// graph (see [`PathTargetReport::chain_breaks`]).
    InvalidChain,
    /// One target's verdict is the expectation but not what its model
    /// (`TargetModel`) predicts, or a reject for a reason (class, text)
    /// the model does not give: a finding about the model, which would
    /// misclassify a divergence of that kind.
    ModelMismatch,
    /// A target crashed.
    Crash,
    /// A target did not answer in time and was killed.
    Timeout,
    /// A target was stopped by a resource limit of the driver.
    Resource,
    /// A target broke the contract; the text names the kind of violation.
    Violation(String),
}

/// What makes a path case again, and what it was, for inspection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathReplay {
    /// The certfuzz version that generated the case.
    pub certfuzz_version: String,
    /// The configuration of the profile (`chain;…`) or of the fixture
    /// (`bettertls;…`) that made it.
    pub profile: String,
    /// The seed of the key pool.
    pub pool_seed: u64,
    /// The choices (none for a fixture).
    pub choices: Vec<Choice>,
    /// The DER of every certificate of the pool, in pool order.
    pub certs: Vec<Vec<u8>>,
    /// The index of the leaf in `certs`.
    pub leaf: u32,
    /// The indices offered as intermediates.
    pub intermediates: Vec<u32>,
    /// The indices of the trust anchors.
    pub anchors: Vec<u32>,
    /// The validation context.
    pub context: ChainContext,
    /// What a validator should answer.
    pub expected: Expectation,
    /// The distinct label ids of each certificate of `certs`, sorted.
    pub cert_labels: Vec<Vec<&'static str>>,
}

impl PathReplay {
    /// The replay of an external case: its profile names it (`limbo;id=…`),
    /// and it has no seed, choices or labels.
    fn of_external(case: &ExternalPathCase) -> Self {
        Self {
            certfuzz_version: crate::VERSION.to_owned(),
            profile: case.profile(),
            pool_seed: 0,
            choices: Vec::new(),
            certs: case.certs.clone(),
            leaf: case.leaf,
            intermediates: case.intermediates.clone(),
            anchors: case.anchors.clone(),
            context: case.context.clone(),
            expected: if case.expect_reachable {
                Expectation::Reachable(Vec::new())
            } else {
                Expectation::Unreachable(Vec::new())
            },
            cert_labels: vec![Vec::new(); case.certs.len()],
        }
    }

    fn of(case: &PathCase) -> Self {
        Self {
            certfuzz_version: case.certfuzz_version.clone(),
            profile: case.profile.clone(),
            pool_seed: case.pool_seed,
            choices: case.choices.clone(),
            certs: case.certs.clone(),
            leaf: case.leaf,
            intermediates: case.intermediates.clone(),
            anchors: case.anchors.clone(),
            context: case.context.clone(),
            expected: case.expected.clone(),
            cert_labels: case
                .labels
                .iter()
                .map(|labels| sorted_ids(labels.iter().map(|l| l.id)))
                .collect(),
        }
    }
}

fn sorted_ids(ids: impl Iterator<Item = &'static str>) -> Vec<&'static str> {
    let mut ids: Vec<&'static str> = ids.collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

/// What one target contributed to a path finding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathTargetReport {
    /// The target's handshake name.
    pub target: String,
    /// What it did.
    pub observed: Observed,
    /// The rejection is the adapter's own, not the library's (see
    /// [`ADAPTER_DETAIL_PREFIX`](super::ADAPTER_DETAIL_PREFIX)).
    pub adapter_reject: bool,
    /// For an accepted chain that is not a valid path, the ids of the rules
    /// it breaks (`ChainGraph::check_path`), sorted; empty otherwise.
    pub chain_breaks: Vec<&'static str>,
    /// For a verdict that is not the expectation, or an invalid chain, what
    /// explains it; `None` otherwise.
    pub explanation: Option<Explanation>,
}

/// The identity of a group of path findings: the explanation, the kind and
/// the labels of the case, in that order, so that the unexplained groups
/// come first and the flagged ones (feature-only, model undetermined)
/// next. Like [`GroupKey`](super::GroupKey) it does not name the
/// targets.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PathGroupKey {
    /// What explains the finding.
    pub explanation: Explanation,
    /// What the finding is about.
    pub kind: PathKind,
    /// The distinct ids of the case's labels (of every certificate and of
    /// the context), sorted.
    pub labels: Vec<&'static str>,
}

/// One finding about one path case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathFinding {
    /// What it is about.
    pub kind: PathKind,
    /// What explains it: for a split, the explanations of every target
    /// whose verdict is not the expectation together; unexplained for a
    /// crash, a timeout, a resource kill and a violation.
    pub explanation: Explanation,
    /// The distinct ids of the case's labels, sorted.
    pub labels: Vec<&'static str>,
    /// The targets the finding is about: for a split the accepting ones
    /// first, otherwise the one target.
    pub targets: Vec<PathTargetReport>,
    /// The class of each target of `targets`: 0 accept and 1 reject for a
    /// split, 0 otherwise.
    pub classes: Vec<usize>,
    /// How to make the case again.
    pub replay: PathReplay,
}

impl PathFinding {
    pub(super) fn new(
        case: &PathCase,
        kind: PathKind,
        explanation: Explanation,
        targets: Vec<PathTargetReport>,
        classes: Vec<usize>,
    ) -> Self {
        Self {
            kind,
            explanation,
            labels: case_labels(case),
            targets,
            classes,
            replay: PathReplay::of(case),
        }
    }

    /// A finding about an external case, which has no labels.
    pub(super) fn external(
        case: &ExternalPathCase,
        kind: PathKind,
        explanation: Explanation,
        targets: Vec<PathTargetReport>,
        classes: Vec<usize>,
    ) -> Self {
        Self {
            kind,
            explanation,
            labels: Vec::new(),
            targets,
            classes,
            replay: PathReplay::of_external(case),
        }
    }

    /// The key that groups this finding with the like ones.
    #[must_use]
    pub fn key(&self) -> PathGroupKey {
        PathGroupKey {
            explanation: self.explanation.clone(),
            kind: self.kind.clone(),
            labels: self.labels.clone(),
        }
    }

    /// Which targets of the finding did what.
    #[must_use]
    pub fn partition(&self) -> Partition {
        let mut partition: Partition = self
            .targets
            .iter()
            .zip(&self.classes)
            .map(|(t, &class)| (t.target.clone(), class))
            .collect();
        partition.sort();
        partition
    }
}

/// The distinct ids of the labels of `case`: of every certificate and of
/// the context, sorted.
pub(super) fn case_labels(case: &PathCase) -> Vec<&'static str> {
    sorted_ids(
        case.labels
            .iter()
            .flatten()
            .chain(&case.context_labels)
            .map(|l| l.id),
    )
}

/// What one target did with one path case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathTargetResult {
    /// The handshake name.
    pub target: String,
    /// What it did: skipped when it does not declare what the case needs.
    pub observed: Observed,
}

/// What a path case produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathCaseResult {
    /// One entry per target, in the order the targets were given.
    pub targets: Vec<PathTargetResult>,
    /// The disagreements, invalid chains, crashes and violations.
    pub findings: Vec<PathFinding>,
}

/// The path findings that share a key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathGroup {
    /// How many findings.
    pub count: u64,
    /// The first of them.
    pub example: PathFinding,
    /// How many findings have each partition of the targets, and the first
    /// of each.
    pub partitions: BTreeMap<Partition, (u64, PathFinding)>,
}

/// The counts of one target over a path run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathTargetStats {
    /// The handshake name.
    pub target: String,
    /// What it did; `skipped` counts the cases it was not sent (gated) or
    /// answered `Unsupported`.
    pub path: OpStats,
}

/// What a path run found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathReport {
    /// Cases run.
    pub cases: u64,
    /// Cases the profile did not produce (the engine rejected them).
    pub ungenerated: u64,
    /// Counts per target, in the order the targets were given.
    pub targets: Vec<PathTargetStats>,
    /// The findings, grouped.
    pub groups: BTreeMap<PathGroupKey, PathGroup>,
}

impl PathReport {
    /// An empty report for these targets.
    #[must_use]
    pub fn new(names: &[String]) -> Self {
        Self {
            cases: 0,
            ungenerated: 0,
            targets: names
                .iter()
                .map(|target| PathTargetStats {
                    target: target.clone(),
                    path: OpStats::default(),
                })
                .collect(),
            groups: BTreeMap::new(),
        }
    }

    /// Counts a case and its findings.
    pub fn add(&mut self, result: &PathCaseResult) {
        self.cases += 1;
        for (stats, target) in self.targets.iter_mut().zip(&result.targets) {
            stats.path.count(&target.observed);
        }
        for finding in &result.findings {
            let group = self
                .groups
                .entry(finding.key())
                .or_insert_with(|| PathGroup {
                    count: 0,
                    example: finding.clone(),
                    partitions: BTreeMap::new(),
                });
            group.count += 1;
            group
                .partitions
                .entry(finding.partition())
                .and_modify(|(count, _)| *count += 1)
                .or_insert_with(|| (1, finding.clone()));
        }
    }

    /// The groups of the kinds that disagree: splits, verdicts against the
    /// expectation and invalid chains, the unexplained ones first.
    pub fn divergences(&self) -> impl Iterator<Item = (&PathGroupKey, &PathGroup)> {
        self.groups.iter().filter(|(key, _)| {
            matches!(
                key.kind,
                PathKind::Split | PathKind::VsExpectation | PathKind::InvalidChain
            )
        })
    }

    /// The groups of verdicts that agree with the expectation but not with
    /// the target's model, in verdict or in the reason of a reject.
    pub fn model_mismatches(&self) -> impl Iterator<Item = (&PathGroupKey, &PathGroup)> {
        self.groups
            .iter()
            .filter(|(key, _)| key.kind == PathKind::ModelMismatch)
    }

    /// The groups of crashes, timeouts and resource kills.
    pub fn crashes(&self) -> impl Iterator<Item = (&PathGroupKey, &PathGroup)> {
        self.groups.iter().filter(|(key, _)| {
            matches!(
                key.kind,
                PathKind::Crash | PathKind::Timeout | PathKind::Resource
            )
        })
    }

    /// The groups of contract violations.
    pub fn violations(&self) -> impl Iterator<Item = (&PathGroupKey, &PathGroup)> {
        self.groups
            .iter()
            .filter(|(key, _)| matches!(key.kind, PathKind::Violation(_)))
    }
}

impl PathReport {
    /// The groups of divergences that no class explains: the findings to
    /// look at.
    pub fn unexplained(&self) -> impl Iterator<Item = (&PathGroupKey, &PathGroup)> {
        self.divergences()
            .filter(|(key, _)| key.explanation == Explanation::Unexplained)
    }

    /// The groups of divergences that are explained but flagged: by a
    /// target's features alone, or by a model that cannot tell
    /// ([`Explanation::is_flagged`]). They sort right after the
    /// unexplained ones.
    pub fn flagged(&self) -> impl Iterator<Item = (&PathGroupKey, &PathGroup)> {
        self.divergences()
            .filter(|(key, _)| key.explanation.is_flagged())
    }
}
