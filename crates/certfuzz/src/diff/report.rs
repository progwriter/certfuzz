// SPDX-License-Identifier: Apache-2.0
//! Findings, their group key and the run report.
//!
//! Owns the types a differential run produces and the counting of them. It
//! must not contain target calls or normalisation.

use super::differential::{CaseResult, Observed};
use crate::engine::Choice;
use crate::pki::Case;
use certfuzz_adapter::{Field, Op, Outcome, Response, Verdict};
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
    /// A target did not answer in time and was killed.
    Timeout(Op),
    /// A target was stopped by a resource limit of the driver.
    Resource(Op),
    /// A target broke the contract on the operation; the text names the
    /// kind of violation, without the numbers of the batch it was in.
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
    /// For a finding about a verification, the issuer SPKI the targets were
    /// given, for inspection; it is not needed to replay.
    pub issuer_spki: Option<Vec<u8>>,
}

impl Replay {
    fn of(case: &Case) -> Self {
        Self {
            certfuzz_version: case.certfuzz_version.clone(),
            profile: case.profile.clone(),
            pool_seed: case.pool_seed,
            choices: case.choices.clone(),
            der: case.der.clone(),
            issuer_spki: None,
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
    /// The target rejected the parse of the case, so a rejection of the
    /// verification says nothing more than that the parse failed.
    pub rejected_parse: bool,
    /// The target's rejection is the adapter's own (its detail starts with
    /// [`ADAPTER_DETAIL_PREFIX`]), not the library's, so a split it is in
    /// may be the shim's and not the library's.
    pub adapter_reject: bool,
}

/// What the detail of a rejection that the adapter made itself starts with
/// (for example a part of the input it could not find), as against the
/// library's own message.
pub const ADAPTER_DETAIL_PREFIX: &str = "shim:";

/// Whether `observed` is a rejection that the adapter made itself.
pub(super) fn is_adapter_reject(observed: &Observed) -> bool {
    matches!(
        observed,
        Observed::Ran(Outcome::Returned(Verdict::Reject(reject)))
            if reject.detail.starts_with(ADAPTER_DETAIL_PREFIX)
    )
}

/// The identity of a group of findings: the kind and the labels of the
/// case. It does not name the targets, so adding or removing a target does
/// not change it; which targets agreed with which is the [`Partition`] of a
/// finding, counted inside the group. A real grouping (M9) is needed before
/// the counts mean one cause each.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct GroupKey {
    /// What the finding is about.
    pub kind: Kind,
    /// The distinct ids of the case's labels, sorted.
    pub labels: Vec<&'static str>,
}

/// For each target in a finding, sorted by name, the class of what it did:
/// 0 accept and 1 reject for a split, and for a field the order of first
/// appearance of its value; 0 for a crash or a violation.
pub type Partition = Vec<(String, usize)>;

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
    /// The class of each target of `targets` (see [`Partition`]).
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
        GroupKey {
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
    /// Killed after the deadline.
    pub timeout: u64,
    /// Stopped by a resource limit.
    pub resource: u64,
    /// Broke the contract.
    pub violation: u64,
    /// Rejects (counted in `reject` too) that were set aside from the
    /// comparison: the target does not declare
    /// [`Feature::PolicyExtensions`](certfuzz_adapter::Feature::PolicyExtensions)
    /// and the case has a critical policy extension.
    pub excused: u64,
    /// Not run because the driver could not (a problem of the driver, not a
    /// finding about the target).
    pub not_run: u64,
}

impl OpStats {
    pub(super) fn count(&mut self, observed: &Observed) {
        match observed {
            Observed::Skipped(_) => self.skipped += 1,
            Observed::Ran(Outcome::Returned(Verdict::Accept(_))) => self.accept += 1,
            Observed::Ran(Outcome::Returned(Verdict::Reject(_))) => self.reject += 1,
            Observed::Ran(Outcome::Returned(Verdict::Unsupported(_))) => self.skipped += 1,
            Observed::Ran(Outcome::Crash { .. }) => self.crash += 1,
            Observed::Ran(Outcome::Timeout { .. }) => self.timeout += 1,
            Observed::Ran(Outcome::Resource { .. }) => self.resource += 1,
            Observed::Ran(Outcome::Violation(_)) => self.violation += 1,
            Observed::Ran(Outcome::NotRun { .. }) => self.not_run += 1,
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
    /// How many findings have each partition of the targets, and the first
    /// of each.
    pub partitions: BTreeMap<Partition, (u64, Finding)>,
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
            stats.parse.excused += u64::from(target.parse_excused);
            if let Some(verify) = &target.verify {
                stats.verify.count(verify);
                stats.verify.excused += u64::from(target.verify_excused);
            }
        }
        for finding in &result.findings {
            let group = self.groups.entry(finding.key()).or_insert_with(|| Group {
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

    /// The groups of findings of the kinds that disagree between targets:
    /// splits and field mismatches.
    pub fn divergences(&self) -> impl Iterator<Item = (&GroupKey, &Group)> {
        self.groups
            .iter()
            .filter(|(key, _)| matches!(key.kind, Kind::Split(_) | Kind::Field(_)))
    }

    /// The groups of crashes, timeouts and resource kills.
    pub fn crashes(&self) -> impl Iterator<Item = (&GroupKey, &Group)> {
        self.groups.iter().filter(|(key, _)| {
            matches!(
                key.kind,
                Kind::Crash(_) | Kind::Timeout(_) | Kind::Resource(_)
            )
        })
    }

    /// The groups of contract violations.
    pub fn violations(&self) -> impl Iterator<Item = (&GroupKey, &Group)> {
        self.groups
            .iter()
            .filter(|(key, _)| matches!(key.kind, Kind::Violation(..)))
    }
}

impl Observed {
    /// A short description for a report: `accept` (with the chain of a
    /// path), `reject Class: detail`,
    /// `skipped`, `crash: detail`, `timeout: seconds`, `resource: detail`,
    /// `violation: text` or `not run: reason`.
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
            Observed::Ran(Outcome::Returned(Verdict::Accept(Response::Path { chain: None }))) => {
                "accept (path)".to_owned()
            }
            Observed::Ran(Outcome::Returned(Verdict::Accept(Response::Path {
                chain: Some(chain),
            }))) => format!("accept (path {chain:?})"),
            Observed::Ran(Outcome::Returned(Verdict::Reject(r))) => {
                format!("reject {:?}: {}", r.class, r.detail)
            }
            Observed::Ran(Outcome::Returned(Verdict::Unsupported(c))) => {
                format!("unsupported {c:?}")
            }
            Observed::Ran(Outcome::Crash { detail }) => format!("crash: {detail}"),
            Observed::Ran(Outcome::Timeout { deadline }) => {
                format!("timeout after {:.1}s", deadline.as_secs_f64())
            }
            Observed::Ran(Outcome::Resource { detail }) => format!("resource: {detail}"),
            Observed::Ran(Outcome::Violation(v)) => format!("violation: {v}"),
            Observed::Ran(Outcome::NotRun { reason }) => format!("not run: {reason}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_that_was_not_run_is_counted_apart_from_every_finding() {
        let mut stats = OpStats::default();
        stats.count(&Observed::Ran(Outcome::NotRun {
            reason: "no worker".into(),
        }));
        assert_eq!(
            stats,
            OpStats {
                not_run: 1,
                ..OpStats::default()
            }
        );
    }
}
