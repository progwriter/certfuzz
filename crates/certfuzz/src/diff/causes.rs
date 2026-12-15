// SPDX-License-Identifier: Apache-2.0
//! The causes of a run: the flagged cells of its [`Matrix`] that fail a run,
//! and what a run's causes come to against the causes of earlier runs.
//!
//! Owns what a cause is (a target, an operation, a row and a flag), which
//! flags are gated, the causes file layout, and the classification of a
//! run's causes as new, gone or suppressed. Must not contain reading or
//! writing files, the shrinking of an example, or a presentation: the types
//! derive `serde::Serialize` and `serde::Deserialize` with the `serde`
//! feature and the runner reads and writes the file.
//!
//! The gated flags are the ones that mean a target or the table is wrong:
//! `accepts-must-reject`, `rejects-benign`, `path-expectation-conflict`,
//! `path-unexplained` (a path cell with an unexplained divergence),
//! `model-mismatch`, `crash`, `timeout`, `resource` and `violation` (the
//! last four are the only flags of a parse corpus, by input name). A
//! `split` is implementation-defined behaviour on an `Either` row, and the
//! path divergences that a model explains or flags are known by
//! construction; both are counted ([`Causes::split_cells`],
//! [`Causes::explained_path_findings`]) and never gate. A cause does not
//! name the label combination of a case, so a cause outlives the cases and
//! the targets added to a run.

use std::collections::{BTreeMap, BTreeSet};

use super::differential::CaseResult;
use super::matrix::{Flag, Matrix, MatrixOp};
use super::path_report::PathCaseResult;
use crate::pki::{Case, PathCase};
use certfuzz_adapter::Handshake;

/// The version of the causes file layout; raised on any incompatible
/// change.
pub const CAUSES_FORMAT: u32 = 1;

/// The flag of a cause.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
pub enum CauseFlag {
    /// A target accepted a case of a row that expects a reject.
    AcceptsMustReject,
    /// A target rejected, alone, a case of a row that expects an accept.
    RejectsBenign,
    /// The table expects a reject in paths of a rule that the model of a
    /// case accepts.
    PathExpectationConflict,
    /// A path cell has a divergence that nothing explains.
    PathUnexplained,
    /// A path cell has a verdict that is the expectation but not what the
    /// model of the target predicts.
    ModelMismatch,
    /// A target crashed.
    Crash,
    /// A target did not answer in time.
    Timeout,
    /// A target ran out of a resource the driver limits.
    Resource,
    /// A target broke the contract.
    Violation,
}

impl CauseFlag {
    /// The name in the report and the file.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::AcceptsMustReject => "accepts-must-reject",
            Self::RejectsBenign => "rejects-benign",
            Self::PathExpectationConflict => "path-expectation-conflict",
            Self::PathUnexplained => "path-unexplained",
            Self::ModelMismatch => "model-mismatch",
            Self::Crash => "crash",
            Self::Timeout => "timeout",
            Self::Resource => "resource",
            Self::Violation => "violation",
        }
    }
}

/// A flagged cell of the matrix, which a run may not have unless it is
/// known: the target, the operation, the row (a violation id or
/// `conforming`) and the flag.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Cause {
    /// The target's handshake name.
    pub target: String,
    /// The operation.
    pub op: MatrixOp,
    /// The row.
    pub row: String,
    /// The flag.
    pub flag: CauseFlag,
}

impl Cause {
    /// Whether `case`, answered as `result` says by the target that
    /// `handshakes` declares, raises this cause.
    ///
    /// It is judged by a matrix of that one case, so it is the very judgement
    /// of a run (the other labels of the case, the relaxed rows and the
    /// excused rejects included). Only the target of the cause is needed for
    /// the flags that are about one target's answer; a path flag is judged by
    /// [`Cause::is_raised_by_path`].
    #[must_use]
    pub fn is_raised_by(&self, handshakes: &[Handshake], case: &Case, result: &CaseResult) -> bool {
        let mut matrix = Matrix::new(&case.profile, case.pool_seed, handshakes);
        matrix.add(0, case, result);
        matrix
            .causes("")
            .list
            .iter()
            .any(|count| count.cause == *self)
    }
}

impl Cause {
    /// Whether the path `case`, answered as `result` says by the target that
    /// `handshakes` declares, raises this cause: the judgement of a run, by
    /// a matrix of that one case.
    ///
    /// The target of the cause alone is needed: each path flag is about the
    /// answer of one target against the expectation, its own model and the
    /// chain it accepted. A split among targets is the one finding that
    /// reads the others, and no cause is made of it.
    #[must_use]
    pub fn is_raised_by_path(
        &self,
        handshakes: &[Handshake],
        case: &PathCase,
        result: &PathCaseResult,
    ) -> bool {
        let mut matrix = Matrix::new(&case.profile, case.pool_seed, handshakes);
        matrix.add_path(0, case, result);
        matrix
            .causes("")
            .list
            .iter()
            .any(|count| count.cause == *self)
    }
}

/// A cause of a run, with how many cases it has there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CauseCount {
    /// The cause.
    pub cause: Cause,
    /// The cases that raised the flag in the cell (the accepts that an
    /// `accepts-must-reject` flagged, the unexplained divergences of a
    /// `path-unexplained`, ...).
    pub cases: u64,
    /// The lowest number of one: the case to look at first, and to shrink.
    pub example: u64,
}

/// The causes file: what a run produced, for a later run to suppress.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct CauseFile {
    /// [`CAUSES_FORMAT`].
    pub format: u32,
    /// The certfuzz version that made it.
    pub certfuzz_version: String,
    /// The profile configuration of the run.
    pub profile: String,
    /// The key kind of the run (the runner's `--kind`), which with the
    /// profile names the space the cases are drawn from: a file of another
    /// profile or kind suppresses, but its causes are never `gone`.
    pub kind: String,
    /// The seed of the first case.
    pub seed: u64,
    /// The handshake names of the targets of the run, sorted. Recorded for
    /// the reader; matching does not use it.
    pub targets: Vec<String>,
    /// The causes, sorted and without repeats.
    pub causes: Vec<Cause>,
}

/// The causes of a run, and the counts that are reported but never gate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Causes {
    certfuzz_version: String,
    profile: String,
    kind: String,
    seed: u64,
    targets: Vec<String>,
    /// The causes, sorted by cause.
    pub list: Vec<CauseCount>,
    /// The cells that are flagged `split`.
    pub split_cells: u64,
    /// The path findings that a model explains or flags, each counted once
    /// however many targets and rows it is in.
    pub explained_path_findings: u64,
}

/// What a run's causes come to against the causes of earlier runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Classification {
    /// The causes of the run that no suppress file lists.
    pub new: Vec<CauseCount>,
    /// The listed causes that the run did not produce.
    pub gone: Vec<Cause>,
    /// How many causes of the run a suppress file lists.
    pub suppressed_causes: u64,
    /// Their cases.
    pub suppressed_cases: u64,
}

impl Matrix {
    /// The causes of the run, which drew its cases with the key kind `kind`:
    /// every cell that raised a gated flag, once per flag, and every
    /// external case a target answered against the corpus or failed on and
    /// every parse input a target failed on, with the id of the case, or
    /// `corpus:` and the name of the input, as the row.
    #[must_use]
    pub fn causes(&self, kind: &str) -> Causes {
        let mut list: BTreeMap<Cause, CauseCount> = BTreeMap::new();
        let mut split_cells = 0;
        for row in self.rows.values() {
            for cell in row.cells.values() {
                if cell.flags.contains(&Flag::Split) {
                    split_cells += 1;
                }
                for (&flag, tally) in &cell.causes {
                    let cause = Cause {
                        target: cell.target.clone(),
                        op: cell.op,
                        row: row.id.to_owned(),
                        flag,
                    };
                    list.insert(
                        cause.clone(),
                        CauseCount {
                            cause,
                            cases: tally.cases,
                            example: tally.example,
                        },
                    );
                }
            }
        }
        for ((target, op, id, flag), tally) in &self.external_causes {
            let cause = Cause {
                target: target.clone(),
                op: *op,
                row: id.clone(),
                flag: *flag,
            };
            list.insert(
                cause.clone(),
                CauseCount {
                    cause,
                    cases: tally.cases,
                    example: tally.example,
                },
            );
        }
        Causes {
            certfuzz_version: self.certfuzz_version.to_owned(),
            profile: self.profile.clone(),
            kind: kind.to_owned(),
            seed: self.seed,
            targets: self.targets.iter().map(|t| t.name.clone()).collect(),
            list: list.into_values().collect(),
            split_cells,
            explained_path_findings: self.explained_path_findings,
        }
    }
}

impl Causes {
    /// The causes file of the run.
    #[must_use]
    pub fn file(&self) -> CauseFile {
        CauseFile {
            format: CAUSES_FORMAT,
            certfuzz_version: self.certfuzz_version.clone(),
            profile: self.profile.clone(),
            kind: self.kind.clone(),
            seed: self.seed,
            targets: self.targets.clone(),
            causes: self.list.iter().map(|c| c.cause.clone()).collect(),
        }
    }

    /// The causes of the run against those the files `suppress` list: new
    /// if in none, suppressed if in any, and gone if a file of the same
    /// profile and key kind as the run lists it, the target of the cause is
    /// a target of the run and of the file, and the run did not produce it
    /// (a file of another run, one per run of a set, suppresses but is not
    /// about this run, and a run of fewer targets says nothing of the
    /// others). Matching is exact on the four fields.
    #[must_use]
    pub fn classify(&self, suppress: &[CauseFile]) -> Classification {
        let known: BTreeSet<&Cause> = suppress.iter().flat_map(|f| &f.causes).collect();
        let produced: BTreeSet<&Cause> = self.list.iter().map(|c| &c.cause).collect();
        let (mut new, mut suppressed_causes, mut suppressed_cases) = (Vec::new(), 0, 0);
        for count in &self.list {
            if known.contains(&count.cause) {
                suppressed_causes += 1;
                suppressed_cases += count.cases;
            } else {
                new.push(count.clone());
            }
        }
        let ran = |target: &String| self.targets.contains(target);
        let gone: BTreeSet<&Cause> = suppress
            .iter()
            .filter(|f| f.profile == self.profile && f.kind == self.kind)
            .flat_map(|f| {
                f.causes
                    .iter()
                    .filter(|c| f.targets.contains(&c.target) && ran(&c.target))
            })
            .filter(|cause| !produced.contains(cause))
            .collect();
        let gone = gone.into_iter().cloned().collect();
        Classification {
            new,
            gone,
            suppressed_causes,
            suppressed_cases,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::{CONFORMING, Cell, CellCause, PathCounts, Resolved};
    use std::collections::BTreeSet;

    const ROW: &str = "pki.serial.zero";
    const OTHER: &str = "pki.serial.non-positive";

    fn cell(target: &str, op: MatrixOp) -> Cell {
        Cell {
            target: target.to_owned(),
            op,
            expected: Resolved::Reject,
            counts: Default::default(),
            alone: Default::default(),
            groups: 0,
            flags: BTreeSet::new(),
            example_case: None,
            causes: Default::default(),
            path: (op == MatrixOp::Path).then(PathCounts::default),
        }
    }

    fn handshakes(names: &[&str]) -> Vec<certfuzz_adapter::Handshake> {
        names
            .iter()
            .map(|name| {
                let mut h = certfuzz_adapter::Handshake {
                    contract_version: certfuzz_adapter::CONTRACT_VERSION,
                    name: (*name).to_owned(),
                    version: "0".to_owned(),
                    build: String::new(),
                    capabilities: Default::default(),
                };
                h.capabilities.ops.insert(certfuzz_adapter::Op::Parse);
                h
            })
            .collect()
    }

    /// A matrix whose cells are `cells`, as `(row, cell)`.
    fn matrix(cells: Vec<(&'static str, Cell)>) -> Matrix {
        let mut matrix = Matrix::new("p", 7, &handshakes(&["a", "b", "c", "d"]));
        for (row, cell) in cells {
            let row = matrix.rows.get_mut(row).expect("a row of the table");
            row.cells.insert((cell.target.clone(), cell.op), cell);
        }
        matrix
    }

    fn flagged(target: &str, op: MatrixOp, flag: Flag, accepts: u64, example: u64) -> Cell {
        let mut c = cell(target, op);
        c.flags.insert(flag);
        c.counts.accept = accepts;
        c.example_case = Some(example);
        let gated = match flag {
            Flag::RejectsBenign => CauseFlag::RejectsBenign,
            Flag::PathExpectationConflict => CauseFlag::PathExpectationConflict,
            _ => CauseFlag::AcceptsMustReject,
        };
        c.causes.insert(
            gated,
            CellCause {
                cases: accepts,
                example,
            },
        );
        c
    }

    fn cause(target: &str, op: MatrixOp, row: &str, flag: CauseFlag) -> Cause {
        Cause {
            target: target.to_owned(),
            op,
            row: row.to_owned(),
            flag,
        }
    }

    fn file(causes: Vec<Cause>) -> CauseFile {
        CauseFile {
            format: CAUSES_FORMAT,
            certfuzz_version: "0".to_owned(),
            profile: "p".to_owned(),
            kind: "k".to_owned(),
            seed: 0,
            targets: (["a", "b", "c", "d"]).map(str::to_owned).to_vec(),
            causes,
        }
    }

    #[test]
    fn every_gated_flag_is_a_cause_with_the_cases_it_counts() {
        let mut path = cell("a", MatrixOp::Path);
        path.flags.insert(Flag::PathExpectationConflict);
        path.causes.insert(
            CauseFlag::PathExpectationConflict,
            CellCause {
                cases: 9,
                example: 1,
            },
        );
        path.causes.insert(
            CauseFlag::PathUnexplained,
            CellCause {
                cases: 3,
                example: 2,
            },
        );
        path.causes.insert(
            CauseFlag::ModelMismatch,
            CellCause {
                cases: 2,
                example: 3,
            },
        );
        let mut crashed = cell("b", MatrixOp::Parse);
        for (flag, cases) in [
            (CauseFlag::Crash, 1),
            (CauseFlag::Timeout, 2),
            (CauseFlag::Resource, 3),
            (CauseFlag::Violation, 4),
        ] {
            crashed.causes.insert(flag, CellCause { cases, example: 8 });
        }
        let mut benign = cell("a", MatrixOp::Parse);
        benign.flags.insert(Flag::RejectsBenign);
        benign.causes.insert(
            CauseFlag::RejectsBenign,
            CellCause {
                cases: 6,
                example: 4,
            },
        );
        let causes = matrix(vec![
            (
                ROW,
                flagged("a", MatrixOp::Verify, Flag::AcceptsMustReject, 4, 12),
            ),
            (ROW, path),
            (OTHER, crashed),
            (CONFORMING, benign),
        ])
        .causes("k");
        let got: Vec<_> = causes
            .list
            .iter()
            .map(|c| (c.cause.row.as_str(), c.cause.flag, c.cases))
            .collect();
        assert_eq!(
            got,
            [
                ("conforming", CauseFlag::RejectsBenign, 6),
                ("pki.serial.zero", CauseFlag::AcceptsMustReject, 4),
                ("pki.serial.zero", CauseFlag::PathExpectationConflict, 9),
                ("pki.serial.zero", CauseFlag::PathUnexplained, 3),
                ("pki.serial.zero", CauseFlag::ModelMismatch, 2),
                ("pki.serial.non-positive", CauseFlag::Crash, 1),
                ("pki.serial.non-positive", CauseFlag::Timeout, 2),
                ("pki.serial.non-positive", CauseFlag::Resource, 3),
                ("pki.serial.non-positive", CauseFlag::Violation, 4),
            ]
        );
        assert_eq!(causes.list[1].example, 12);
    }

    #[test]
    fn splits_and_explained_path_findings_are_counted_and_never_causes() {
        let mut split = cell("a", MatrixOp::Parse);
        split.flags.insert(Flag::Split);
        let mut path = cell("a", MatrixOp::Path);
        path.path = Some(PathCounts {
            disagree: 7,
            flagged: 3,
            explained: 4,
            ..Default::default()
        });
        let mut matrix = matrix(vec![(ROW, split), (OTHER, path)]);
        matrix.explained_path_findings = 7;
        let causes = matrix.causes("k");
        assert!(causes.list.is_empty());
        assert_eq!((causes.split_cells, causes.explained_path_findings), (1, 7));
    }

    #[test]
    fn a_cause_is_new_gone_or_suppressed_against_one_file_or_several() {
        let known = cause("a", MatrixOp::Parse, ROW, CauseFlag::AcceptsMustReject);
        let fresh = cause("b", MatrixOp::Parse, ROW, CauseFlag::AcceptsMustReject);
        let other_op = cause("a", MatrixOp::Verify, ROW, CauseFlag::AcceptsMustReject);
        let fixed = cause("c", MatrixOp::Parse, OTHER, CauseFlag::RejectsBenign);
        let elsewhere = cause("d", MatrixOp::Parse, OTHER, CauseFlag::Crash);
        let causes = matrix(vec![
            (
                ROW,
                flagged("a", MatrixOp::Parse, Flag::AcceptsMustReject, 5, 1),
            ),
            (
                ROW,
                flagged("b", MatrixOp::Parse, Flag::AcceptsMustReject, 2, 4),
            ),
            (
                ROW,
                flagged("a", MatrixOp::Verify, Flag::AcceptsMustReject, 1, 9),
            ),
        ])
        .causes("k");
        let one = causes.classify(&[file(vec![known.clone(), fixed.clone()])]);
        let new: Vec<_> = one
            .new
            .iter()
            .map(|c| (&c.cause, c.cases, c.example))
            .collect();
        assert_eq!(new, [(&other_op, 1, 9), (&fresh, 2, 4)]);
        assert_eq!(one.gone, std::slice::from_ref(&fixed));
        assert_eq!((one.suppressed_causes, one.suppressed_cases), (1, 5));

        let two = causes.classify(&[
            file(vec![known.clone(), fixed.clone()]),
            file(vec![fresh.clone(), other_op.clone(), elsewhere.clone()]),
        ]);
        assert!(two.new.is_empty());
        assert_eq!(two.gone, [fixed, elsewhere]);
        assert_eq!((two.suppressed_causes, two.suppressed_cases), (3, 8));
    }

    #[test]
    fn only_a_file_of_the_same_profile_and_kind_makes_a_cause_gone() {
        let known = cause("a", MatrixOp::Parse, ROW, CauseFlag::AcceptsMustReject);
        let fixed = cause("c", MatrixOp::Parse, OTHER, CauseFlag::RejectsBenign);
        let causes = matrix(vec![(
            ROW,
            flagged("a", MatrixOp::Parse, Flag::AcceptsMustReject, 5, 1),
        )])
        .causes("k");
        let mut other_kind = file(vec![known.clone(), fixed.clone()]);
        other_kind.kind = "j".to_owned();
        let mut other_profile = file(vec![known.clone(), fixed.clone()]);
        other_profile.profile = "q".to_owned();
        let same = file(vec![fixed.clone()]);
        for others in [&other_kind, &other_profile] {
            let c = causes.classify(std::slice::from_ref(others));
            assert!(c.new.is_empty(), "still suppresses");
            assert!(c.gone.is_empty(), "but is no run of this one");
            assert_eq!(c.suppressed_causes, 1);
        }
        let c = causes.classify(&[other_kind, same]);
        assert_eq!(c.gone, [fixed]);
        assert!(c.new.is_empty());
    }

    #[test]
    fn a_cause_is_gone_only_if_its_target_is_in_the_run_and_in_the_file() {
        let causes = matrix(vec![(
            ROW,
            flagged("a", MatrixOp::Parse, Flag::AcceptsMustReject, 1, 0),
        )])
        .causes("k");
        let ours = cause("b", MatrixOp::Parse, ROW, CauseFlag::Crash);
        let not_run = cause("z", MatrixOp::Parse, ROW, CauseFlag::Crash);
        let not_in_file = cause("c", MatrixOp::Parse, ROW, CauseFlag::Crash);
        let mut listed = file(vec![ours.clone(), not_run.clone(), not_in_file.clone()]);
        listed.targets = ["a", "b", "z"].map(str::to_owned).to_vec();
        assert_eq!(causes.classify(&[listed]).gone, [ours]);
    }

    #[test]
    fn the_cases_and_example_of_a_cause_are_those_of_its_own_flag() {
        let mut c = flagged("a", MatrixOp::Parse, Flag::AcceptsMustReject, 2, 6);
        c.example_case = Some(1);
        c.counts.accept = 7;
        c.causes.insert(
            CauseFlag::Crash,
            CellCause {
                cases: 1,
                example: 9,
            },
        );
        let causes = matrix(vec![(ROW, c)]).causes("k");
        let got: Vec<_> = causes
            .list
            .iter()
            .map(|c| (c.cause.flag, c.cases, c.example))
            .collect();
        assert_eq!(
            got,
            [
                (CauseFlag::AcceptsMustReject, 2, 6),
                (CauseFlag::Crash, 1, 9)
            ]
        );
        let known = file(vec![causes.list[0].cause.clone()]);
        assert_eq!(causes.classify(&[known]).suppressed_cases, 2);
    }

    #[test]
    fn the_file_records_the_kind_and_the_sorted_targets_of_the_run() {
        let handshakes: Vec<_> = ["b", "a"]
            .into_iter()
            .map(|name| {
                let mut h = certfuzz_adapter::Handshake {
                    contract_version: certfuzz_adapter::CONTRACT_VERSION,
                    name: name.to_owned(),
                    version: "0".to_owned(),
                    build: String::new(),
                    capabilities: Default::default(),
                };
                h.capabilities.ops.insert(certfuzz_adapter::Op::Parse);
                h
            })
            .collect();
        let file = Matrix::new("p", 3, &handshakes).causes("ed25519").file();
        assert_eq!((file.kind.as_str(), file.seed), ("ed25519", 3));
        assert_eq!(file.targets, ["a", "b"]);
    }

    #[test]
    fn no_suppress_file_makes_every_cause_new() {
        let causes = matrix(vec![(
            ROW,
            flagged("a", MatrixOp::Parse, Flag::AcceptsMustReject, 1, 0),
        )])
        .causes("k");
        let all = causes.classify(&[]);
        assert_eq!(
            (all.new.len(), all.gone.len(), all.suppressed_causes),
            (1, 0, 0)
        );
    }

    #[test]
    fn the_file_is_sorted_and_does_not_depend_on_the_order_the_cells_were_made_in() {
        let a = flagged("a", MatrixOp::Parse, Flag::AcceptsMustReject, 1, 0);
        let b = flagged("b", MatrixOp::Verify, Flag::RejectsBenign, 1, 0);
        let one = matrix(vec![(ROW, a.clone()), (OTHER, b.clone())])
            .causes("k")
            .file();
        let two = matrix(vec![(OTHER, b), (ROW, a)]).causes("k").file();
        assert_eq!(one, two);
        assert!(one.causes.windows(2).all(|w| w[0] < w[1]));
        assert_eq!((one.format, one.profile.as_str(), one.seed), (1, "p", 7));
        assert_eq!(one.kind, "k");
    }

    #[cfg(feature = "serde")]
    #[test]
    fn the_file_is_kebab_case_json_that_reads_back() {
        let file = file(vec![cause(
            "a",
            MatrixOp::Path,
            ROW,
            CauseFlag::PathUnexplained,
        )]);
        let text = serde_json::to_string(&file).unwrap();
        assert!(text.contains(r#""op":"path""#) && text.contains(r#""flag":"path-unexplained""#));
        assert_eq!(serde_json::from_str::<CauseFile>(&text).unwrap(), file);
    }
}
