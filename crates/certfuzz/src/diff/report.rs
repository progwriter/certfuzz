// SPDX-License-Identifier: Apache-2.0
//! Findings, their group key and the run report.
//!
//! Owns the types a differential run produces and the counting of them. It
//! must not contain target calls or normalisation.

use super::differential::{CaseResult, Observed};
use crate::engine::Choice;
use crate::pki::Case;
use certfuzz_target::{Field, Op, Outcome, Response, Verdict};
use std::collections::BTreeMap;

/// What a finding is about.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// Targets that returned a verdict split into accepting and rejecting.
    Split(Op),
    /// Targets that accepted the parse report different values for a field.
    Field(Field),
    /// A target crashed on the operation.
    Crash(Op),
    /// A target broke the contract on the operation; the text is the
    /// violation's description.
    Violation(Op, String),
}

/// What makes a case again: the profile configuration, the pool seed and the
/// choices (see [`Case`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Replay {
    /// The certfuzz version that generated the case.
    pub certfuzz_version: String,
    /// The profile configuration, [`profile_from_config`] reads it.
    ///
    /// [`profile_from_config`]: crate::pki::profile_from_config
    pub profile: String,
    /// The seed of the key pool.
    pub pool_seed: u64,
    /// The choices.
    pub choices: Vec<Choice>,
    /// The certificate, for inspection; it is not needed to replay.
    pub der: Vec<u8>,
}

impl Replay {
    fn of(case: &Case) -> Self {
        Self {
            certfuzz_version: case.certfuzz_version.clone(),
            profile: case.profile.clone(),
            pool_seed: case.pool_seed,
            choices: case.choices.clone(),
            der: case.der.clone(),
        }
    }
}

/// What one target contributed to a finding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetReport {
    /// The target's handshake name.
    pub target: String,
    /// What it did.
    pub observed: Observed,
    /// For a field finding, the normalised value it reported.
    pub value: Option<String>,
}

/// The identity of a group of findings. See the module documentation for
/// its limits.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct GroupKey {
    /// What the finding is about.
    pub kind: Kind,
    /// The distinct ids of the case's labels, sorted.
    pub labels: Vec<&'static str>,
    /// For each target in the finding, sorted by name, the class of what it
    /// did: 0 accept and 1 reject for a split, and for a field the order of
    /// first appearance of its value; 0 for a crash or a violation.
    pub partition: Vec<(String, usize)>,
}

/// One finding about one case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// What it is about.
    pub kind: Kind,
    /// The distinct ids of the case's labels, sorted: the deviations
    /// present.
    pub labels: Vec<&'static str>,
    /// The targets the finding is about: for a split the accepting ones
    /// first, otherwise in the order the targets were given.
    pub targets: Vec<TargetReport>,
    /// The class of each target of `targets` (see [`GroupKey::partition`]).
    pub classes: Vec<usize>,
    /// How to make the case again.
    pub replay: Replay,
}

impl Finding {
    pub(super) fn new(
        case: &Case,
        kind: Kind,
        targets: Vec<TargetReport>,
        classes: Vec<usize>,
    ) -> Self {
        let mut labels: Vec<&'static str> = case.labels.iter().map(|(_, l)| l.id).collect();
        labels.sort_unstable();
        labels.dedup();
        Self {
            kind,
            labels,
            targets,
            classes,
            replay: Replay::of(case),
        }
    }

    /// The key that groups this finding with the like ones.
    #[must_use]
    pub fn key(&self) -> GroupKey {
        let mut partition: Vec<(String, usize)> = self
            .targets
            .iter()
            .zip(&self.classes)
            .map(|(t, &class)| (t.target.clone(), class))
            .collect();
        partition.sort();
        GroupKey {
            kind: self.kind.clone(),
            labels: self.labels.clone(),
            partition,
        }
    }
}

/// Counts of what one target did for one operation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OpStats {
    /// Accepted.
    pub accept: u64,
    /// Rejected.
    pub reject: u64,
    /// Not asked because it did not declare what the case needs, or
    /// answered `Unsupported`.
    pub skipped: u64,
    /// Crashed.
    pub crash: u64,
    /// Broke the contract.
    pub violation: u64,
}

impl OpStats {
    fn count(&mut self, observed: &Observed) {
        match observed {
            Observed::Skipped(_) => self.skipped += 1,
            Observed::Ran(Outcome::Returned(Verdict::Accept(_))) => self.accept += 1,
            Observed::Ran(Outcome::Returned(Verdict::Reject(_))) => self.reject += 1,
            Observed::Ran(Outcome::Returned(Verdict::Unsupported(_))) => self.skipped += 1,
            Observed::Ran(Outcome::Crash { .. }) => self.crash += 1,
            Observed::Ran(Outcome::Violation(_)) => self.violation += 1,
        }
    }
}

/// The counts of one target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetStats {
    /// The handshake name.
    pub target: String,
    /// Parse.
    pub parse: OpStats,
    /// Verify.
    pub verify: OpStats,
}

/// The findings that share a key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    /// How many findings.
    pub count: u64,
    /// The first of them.
    pub example: Finding,
}

/// What a run found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// Cases run.
    pub cases: u64,
    /// Cases the profile did not produce (the engine rejected them).
    pub ungenerated: u64,
    /// Counts per target, in the order the targets were given.
    pub targets: Vec<TargetStats>,
    /// The findings, grouped.
    pub groups: BTreeMap<GroupKey, Group>,
}

impl Report {
    /// An empty report for these targets.
    #[must_use]
    pub fn new(names: &[String]) -> Self {
        Self {
            cases: 0,
            ungenerated: 0,
            targets: names
                .iter()
                .map(|target| TargetStats {
                    target: target.clone(),
                    parse: OpStats::default(),
                    verify: OpStats::default(),
                })
                .collect(),
            groups: BTreeMap::new(),
        }
    }

    /// Counts a case and its findings.
    pub fn add(&mut self, result: &CaseResult) {
        self.cases += 1;
        for (stats, target) in self.targets.iter_mut().zip(&result.targets) {
            stats.parse.count(&target.parse);
            if let Some(verify) = &target.verify {
                stats.verify.count(verify);
            }
        }
        for finding in &result.findings {
            self.groups
                .entry(finding.key())
                .and_modify(|group| group.count += 1)
                .or_insert_with(|| Group {
                    count: 1,
                    example: finding.clone(),
                });
        }
    }

    /// The groups of findings of the kinds that disagree between targets:
    /// splits and field mismatches.
    pub fn divergences(&self) -> impl Iterator<Item = (&GroupKey, &Group)> {
        self.groups
            .iter()
            .filter(|(key, _)| matches!(key.kind, Kind::Split(_) | Kind::Field(_)))
    }

    /// The groups of crashes.
    pub fn crashes(&self) -> impl Iterator<Item = (&GroupKey, &Group)> {
        self.groups
            .iter()
            .filter(|(key, _)| matches!(key.kind, Kind::Crash(_)))
    }

    /// The groups of contract violations.
    pub fn violations(&self) -> impl Iterator<Item = (&GroupKey, &Group)> {
        self.groups
            .iter()
            .filter(|(key, _)| matches!(key.kind, Kind::Violation(..)))
    }
}

impl Observed {
    /// A short description for a report: `accept`, `reject Class: detail`,
    /// `skipped`, `crash: detail` or `violation: text`.
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Observed::Skipped(_) => "skipped (not declared)".to_owned(),
            Observed::Ran(Outcome::Returned(Verdict::Accept(Response::Parsed(_)))) => {
                "accept (parsed)".to_owned()
            }
            Observed::Ran(Outcome::Returned(Verdict::Accept(Response::Verified))) => {
                "accept (verified)".to_owned()
            }
            Observed::Ran(Outcome::Returned(Verdict::Reject(r))) => {
                format!("reject {:?}: {}", r.class, r.detail)
            }
            Observed::Ran(Outcome::Returned(Verdict::Unsupported(c))) => {
                format!("unsupported {c:?}")
            }
            Observed::Ran(Outcome::Crash { detail }) => format!("crash: {detail}"),
            Observed::Ran(Outcome::Violation(v)) => format!("violation: {v}"),
        }
    }
}
