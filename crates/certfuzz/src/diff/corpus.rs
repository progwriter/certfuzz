// SPDX-License-Identifier: Apache-2.0
//! The parse differential over the inputs of a corpus of files.
//!
//! Owns running the parse operation of every target over inputs that have no
//! expectation ([`ParseInput`]) and the report of what came of it: how each
//! target answered, which targets split (some accept an input and others
//! reject it) and which failed (crashed, timed out, ran out of a resource or
//! broke the contract). A split is counted and never gates, since nothing
//! says which side is right; a failure of a target is a cause, named by the
//! input ([`Matrix::add_parse_input`](super::Matrix::add_parse_input)). It
//! must not contain a reader of files, verification or field comparison.

use std::collections::BTreeMap;

use super::Differential;
use super::causes::CauseFlag;
use super::differential::{Driver, Observed, excused};
use crate::io::ParseInput;
use crate::pki::has_critical_policy_extension;
use certfuzz_adapter::{Capability, Feature, Op, Outcome, Verdict, Violation};

/// What one target did with one input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputTarget {
    /// The handshake name.
    pub target: String,
    /// The parse.
    pub observed: Observed,
    /// The reject was set aside as expected: the target does not declare
    /// [`Feature::PolicyExtensions`] and the input has a critical policy
    /// extension, as for a generated case.
    pub excused: bool,
}

/// What an input produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputResult {
    /// One entry per target, in the order the targets were given.
    pub targets: Vec<InputTarget>,
}

/// How many names of the inputs of a group the report keeps.
const EXAMPLES: usize = 10;

/// A count of inputs with the names of the first few.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Examples {
    /// How many inputs.
    pub count: u64,
    /// The names of the first of them, in the order the inputs were run.
    pub names: Vec<String>,
}

impl Examples {
    fn add(&mut self, name: &str) {
        self.count += 1;
        if self.names.len() < EXAMPLES {
            self.names.push(name.to_owned());
        }
    }
}

/// The targets that accept an input and those that reject it, when both
/// exist.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SplitKey {
    /// The targets that accepted, in the order the targets were given.
    pub accepting: Vec<String>,
    /// The targets that rejected, in the same order.
    pub rejecting: Vec<String>,
}

/// What one target did over all the inputs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputTally {
    /// The handshake name.
    pub target: String,
    /// Accepted.
    pub accepted: u64,
    /// Rejected.
    pub rejected: u64,
    /// Rejected an input with a critical policy extension, which the target
    /// does not process: set aside, not counted in `rejected`.
    pub excused: u64,
    /// Crashed, timed out, ran out of a resource or broke the contract.
    pub failed: u64,
    /// Not asked, or the request was not run or not supported.
    pub other: u64,
}

/// What a run over a corpus found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CorpusReport {
    /// The handshake names of the targets, in order.
    pub targets: Vec<String>,
    /// How many inputs ran.
    pub inputs: u64,
    /// What each target did, in the order of `targets`.
    pub tallies: Vec<InputTally>,
    /// The inputs on which targets split, by who accepted and who rejected.
    pub splits: BTreeMap<SplitKey, Examples>,
    /// The failures, by target and flag.
    pub failures: BTreeMap<(String, CauseFlag), Examples>,
}

impl CorpusReport {
    /// An empty report of a run over `targets`.
    #[must_use]
    pub fn new(targets: &[String]) -> Self {
        Self {
            targets: targets.to_vec(),
            inputs: 0,
            tallies: targets
                .iter()
                .map(|target| InputTally {
                    target: target.clone(),
                    accepted: 0,
                    rejected: 0,
                    excused: 0,
                    failed: 0,
                    other: 0,
                })
                .collect(),
            splits: BTreeMap::new(),
            failures: BTreeMap::new(),
        }
    }

    /// Counts the input `name`, which the targets answered as `result` says.
    pub fn add(&mut self, name: &str, result: &InputResult) {
        self.inputs += 1;
        let (mut accepting, mut rejecting) = (Vec::new(), Vec::new());
        for (tally, target) in self.tallies.iter_mut().zip(&result.targets) {
            let failure = match &target.observed {
                Observed::Ran(Outcome::Returned(Verdict::Accept(_))) => {
                    tally.accepted += 1;
                    accepting.push(target.target.clone());
                    None
                }
                Observed::Ran(Outcome::Returned(Verdict::Reject(_))) if target.excused => {
                    tally.excused += 1;
                    None
                }
                Observed::Ran(Outcome::Returned(Verdict::Reject(_))) => {
                    tally.rejected += 1;
                    rejecting.push(target.target.clone());
                    None
                }
                Observed::Ran(Outcome::Crash { .. }) => Some(CauseFlag::Crash),
                Observed::Ran(Outcome::Timeout { .. }) => Some(CauseFlag::Timeout),
                Observed::Ran(Outcome::Resource { .. }) => Some(CauseFlag::Resource),
                Observed::Ran(Outcome::Violation(_)) => Some(CauseFlag::Violation),
                Observed::Ran(
                    Outcome::Returned(Verdict::Unsupported(_)) | Outcome::NotRun { .. },
                )
                | Observed::Skipped(_) => {
                    tally.other += 1;
                    None
                }
            };
            if let Some(flag) = failure {
                tally.failed += 1;
                self.failures
                    .entry((target.target.clone(), flag))
                    .or_default()
                    .add(name);
            }
        }
        if !accepting.is_empty() && !rejecting.is_empty() {
            self.splits
                .entry(SplitKey {
                    accepting,
                    rejecting,
                })
                .or_default()
                .add(name);
        }
    }

    /// How many inputs each pair of targets split on, the first accepting
    /// and the second rejecting.
    #[must_use]
    pub fn pairs(&self) -> BTreeMap<(String, String), u64> {
        let mut pairs = BTreeMap::new();
        for (key, examples) in &self.splits {
            for accepting in &key.accepting {
                for rejecting in &key.rejecting {
                    *pairs
                        .entry((accepting.clone(), rejecting.clone()))
                        .or_insert(0) += examples.count;
                }
            }
        }
        pairs
    }

    /// How many inputs at least one pair of targets split on.
    #[must_use]
    pub fn split_inputs(&self) -> u64 {
        self.splits.values().map(|examples| examples.count).sum()
    }
}

impl<D: Driver> Differential<D> {
    /// Runs the parse operation of every target that declares it over
    /// `inputs`, and returns one result per input. A target that does not
    /// declare it is not asked and its answer is [`Observed::Skipped`].
    pub fn run_parse_inputs(&mut self, inputs: &[ParseInput]) -> Vec<InputResult> {
        use certfuzz_adapter::Request;
        let critical: Vec<bool> = inputs
            .iter()
            .map(|input| has_critical_policy_extension(&input.der))
            .collect();
        let mut per_target: Vec<Vec<InputTarget>> = Vec::new();
        for driver in self.drivers_mut() {
            let handshake = driver.handshake().clone();
            let caps = &handshake.capabilities;
            let processes = caps.features.contains(&Feature::PolicyExtensions);
            let observed: Vec<Observed> = if caps.ops.contains(&Op::Parse) {
                let batch: Vec<Request<'_>> = inputs
                    .iter()
                    .map(|input| Request::Parse { der: &input.der })
                    .collect();
                let mut outcomes = driver.run_gated(&batch, &vec![None; batch.len()]);
                if outcomes.len() != batch.len() {
                    let violation = Violation::WrongVerdictCount {
                        expected: batch.len(),
                        got: outcomes.len(),
                    };
                    outcomes = batch
                        .iter()
                        .map(|_| Outcome::Violation(violation.clone()))
                        .collect();
                }
                outcomes.into_iter().map(Observed::Ran).collect()
            } else {
                inputs
                    .iter()
                    .map(|_| {
                        Observed::Skipped(Capability {
                            op: Op::Parse,
                            sig_alg: None,
                            key_bits: None,
                            feature: None,
                        })
                    })
                    .collect()
            };
            per_target.push(
                observed
                    .into_iter()
                    .zip(&critical)
                    .map(|(observed, &critical)| InputTarget {
                        target: handshake.name.clone(),
                        excused: excused(critical, processes, &observed),
                        observed,
                    })
                    .collect(),
            );
        }
        let mut per_target: Vec<_> = per_target.into_iter().map(Vec::into_iter).collect();
        inputs
            .iter()
            .map(|_| InputResult {
                targets: per_target
                    .iter_mut()
                    .map(|results| results.next().expect("one result per input and target"))
                    .collect(),
            })
            .collect()
    }

    /// Like [`Differential::run_parse_inputs`], in batches, and passes
    /// every input with its result to `observe` as it is counted, with its
    /// number: its place in `inputs`.
    pub fn run_parse_inputs_observed(
        &mut self,
        inputs: &[ParseInput],
        mut observe: impl FnMut(u64, &ParseInput, &InputResult),
    ) -> CorpusReport {
        const BATCH: usize = 32;
        let mut report = CorpusReport::new(&self.names());
        for (batch, chunk) in inputs.chunks(BATCH).enumerate() {
            let results = self.run_parse_inputs(chunk);
            for (i, (input, result)) in chunk.iter().zip(results).enumerate() {
                report.add(&input.name, &result);
                let number = u64::try_from(batch * BATCH + i).expect("an input number fits u64");
                observe(number, input, &result);
            }
        }
        report
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use certfuzz_adapter::{
        CONTRACT_VERSION, Capabilities, Handshake, Reject, RejectClass, Request, Response,
    };
    use std::collections::BTreeSet;

    /// A target that answers each parse by `answer(der)`.
    struct Scripted {
        handshake: Handshake,
        answer: fn(&[u8]) -> Outcome,
        short_by: usize,
    }

    impl Driver for Scripted {
        fn handshake(&self) -> &Handshake {
            &self.handshake
        }

        fn run_gated(
            &mut self,
            batch: &[Request<'_>],
            requirements: &[Option<crate::diff::Requirement>],
        ) -> Vec<Outcome> {
            assert!(requirements.iter().all(Option::is_none));
            let mut out: Vec<Outcome> = batch
                .iter()
                .map(|request| match request {
                    Request::Parse { der } => (self.answer)(der),
                    _ => unreachable!("only parse is asked"),
                })
                .collect();
            out.truncate(out.len().saturating_sub(self.short_by));
            out
        }
    }

    fn target(name: &str, parse: bool, answer: fn(&[u8]) -> Outcome) -> Scripted {
        let mut capabilities = Capabilities::default();
        if parse {
            capabilities.ops.insert(Op::Parse);
        }
        Scripted {
            handshake: Handshake {
                contract_version: CONTRACT_VERSION,
                name: name.to_owned(),
                version: "0".to_owned(),
                build: String::new(),
                capabilities,
            },
            answer,
            short_by: 0,
        }
    }

    fn accept(_: &[u8]) -> Outcome {
        Outcome::Returned(Verdict::Accept(Response::Parsed(Box::default())))
    }

    fn reject(_: &[u8]) -> Outcome {
        Outcome::Returned(Verdict::Reject(Reject {
            class: RejectClass::Encoding,
            detail: "no".into(),
        }))
    }

    fn accept_if_long(der: &[u8]) -> Outcome {
        if der.len() > 1 {
            accept(der)
        } else {
            reject(der)
        }
    }

    fn crash_on_empty(der: &[u8]) -> Outcome {
        if der.is_empty() {
            Outcome::Crash {
                detail: "boom".into(),
            }
        } else {
            accept(der)
        }
    }

    fn input(name: &str, der: &[u8]) -> ParseInput {
        ParseInput {
            name: name.to_owned(),
            der: der.to_vec(),
        }
    }

    fn run(targets: Vec<Scripted>, inputs: &[ParseInput]) -> (CorpusReport, Vec<InputResult>) {
        let mut differential = Differential::new(targets);
        let mut results = Vec::new();
        let report =
            differential.run_parse_inputs_observed(inputs, |_, _, r| results.push(r.clone()));
        (report, results)
    }

    #[test]
    fn a_split_names_who_accepted_and_who_rejected_and_never_fails() {
        let inputs = [
            input("short", &[1]),
            input("long", &[1, 2]),
            input("same", &[3]),
        ];
        let (report, _) = run(
            vec![
                target("a", true, accept_if_long),
                target("b", true, reject),
                target("c", true, accept),
            ],
            &inputs,
        );
        assert_eq!(report.inputs, 3);
        assert!(report.failures.is_empty());
        let key = SplitKey {
            accepting: vec!["c".into()],
            rejecting: vec!["a".into(), "b".into()],
        };
        assert_eq!(report.splits[&key].count, 2);
        assert_eq!(report.splits[&key].names, ["short", "same"]);
        let both = SplitKey {
            accepting: vec!["a".into(), "c".into()],
            rejecting: vec!["b".into()],
        };
        assert_eq!(report.splits[&both].names, ["long"]);
        let pairs = report.pairs();
        assert_eq!(pairs[&("c".to_owned(), "a".to_owned())], 2);
        assert_eq!(pairs[&("c".to_owned(), "b".to_owned())], 3);
        assert_eq!(pairs[&("a".to_owned(), "b".to_owned())], 1);
        assert_eq!(report.split_inputs(), 3);
    }

    #[test]
    fn inputs_every_target_answers_alike_are_not_splits() {
        let inputs = [input("x", &[1, 2]), input("y", &[])];
        let (report, _) = run(
            vec![target("a", true, accept), target("b", true, accept)],
            &inputs,
        );
        assert!(report.splits.is_empty());
        assert_eq!(report.tallies[0].accepted, 2);
    }

    #[test]
    fn a_crash_is_a_failure_of_its_target_and_not_a_side_of_a_split() {
        let inputs = [input("empty", &[]), input("one", &[7])];
        let (report, _) = run(
            vec![target("a", true, crash_on_empty), target("b", true, reject)],
            &inputs,
        );
        let flags: BTreeSet<_> = report.failures.keys().cloned().collect();
        assert_eq!(flags, BTreeSet::from([("a".to_owned(), CauseFlag::Crash)]));
        assert_eq!(
            report.failures[&("a".to_owned(), CauseFlag::Crash)].names,
            ["empty"]
        );
        assert_eq!(report.splits.len(), 1, "only `one` splits");
        assert_eq!(report.tallies[0].failed, 1);
    }

    #[test]
    fn a_target_without_the_parse_operation_is_not_asked() {
        let inputs = [input("x", &[1])];
        let (report, results) = run(
            vec![target("a", false, accept), target("b", true, reject)],
            &inputs,
        );
        assert!(matches!(
            results[0].targets[0].observed,
            Observed::Skipped(_)
        ));
        assert_eq!(report.tallies[0].other, 1);
        assert!(report.splits.is_empty());
    }

    #[test]
    fn a_short_batch_is_a_contract_violation_of_every_input() {
        let mut short = target("a", true, accept);
        short.short_by = 1;
        let inputs = [input("x", &[1]), input("y", &[2])];
        let (report, _) = run(vec![short], &inputs);
        assert_eq!(
            report.failures[&("a".to_owned(), CauseFlag::Violation)].count,
            2
        );
    }

    #[test]
    fn the_report_keeps_only_the_first_names_of_a_group() {
        let inputs: Vec<ParseInput> = (0..25).map(|i| input(&format!("f{i:02}"), &[1])).collect();
        let (report, _) = run(
            vec![target("a", true, accept), target("b", true, reject)],
            &inputs,
        );
        let group = report.splits.values().next().unwrap();
        assert_eq!(group.count, 25);
        assert_eq!(group.names.len(), EXAMPLES);
        assert_eq!(group.names[0], "f00");
    }

    #[test]
    fn the_matrix_counts_failures_by_input_name_and_never_splits() {
        use crate::diff::{Matrix, MatrixOp};
        let inputs = [input("empty", &[]), input("one", &[7])];
        let targets = vec![target("a", true, crash_on_empty), target("b", true, reject)];
        let handshakes: Vec<_> = targets.iter().map(|t| t.handshake.clone()).collect();
        let mut matrix = Matrix::new("corpus", 0, &handshakes);
        let mut differential = Differential::new(targets);
        differential.run_parse_inputs_observed(&inputs, |n, input, result| {
            matrix.add_parse_input(n, input, result);
        });
        let causes = matrix.causes("ed25519");
        assert_eq!(causes.list.len(), 1, "{:?}", causes.list);
        let cause = &causes.list[0].cause;
        assert_eq!(
            (
                cause.target.as_str(),
                cause.op,
                cause.row.as_str(),
                cause.flag
            ),
            ("a", MatrixOp::Parse, "corpus:empty", CauseFlag::Crash)
        );
        assert_eq!(matrix.corpus["a"].counts.crash, 1);
        assert_eq!(matrix.corpus["b"].counts.reject.values().sum::<u64>(), 2);
    }
}
