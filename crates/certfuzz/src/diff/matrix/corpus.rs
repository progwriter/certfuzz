// SPDX-License-Identifier: Apache-2.0
//! The parse-corpus half of the results matrix.
//!
//! Owns counting what every target did with the inputs of a parse corpus
//! ([`Matrix::add_parse_input`]). An input has no expectation, so nothing is
//! flagged for an accept or a reject, and a split among targets is counted
//! by the corpus report, not here; only the failures of a target (a crash, a
//! timeout, a resource limit, a contract violation) are causes, each kept
//! under the row `corpus:<name>` (the prefix keeps the name of a file from
//! being taken for the id of a violation row or of a limbo testcase, which
//! has `::`). It must not contain target calls.

use super::{CauseFlag, CellCause, Counts, Matrix, MatrixOp, Seen, seen};
use crate::diff::corpus::InputResult;
use crate::io::ParseInput;

/// What a cause's row starts with for a parse input; the rest is its name.
const CORPUS_ROW_PREFIX: &str = "corpus:";

/// One target's answers to the inputs of a parse corpus.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct CorpusCell {
    /// The target's handshake name.
    pub target: String,
    /// Every input.
    pub counts: Counts,
}

impl Matrix {
    /// Counts the corpus `input`, which targets answered as `result` says,
    /// as number `number`. It counts in the [`CorpusCell`] of each target
    /// that declares the parse operation, and a failure of a target is kept
    /// under the row `corpus:<name>` of the input, which [`Matrix::causes`]
    /// gives as the row of the cause.
    pub fn add_parse_input(&mut self, number: u64, input: &ParseInput, result: &InputResult) {
        self.cases += 1;
        for target in &result.targets {
            let declares_parse = self
                .targets
                .iter()
                .find(|t| t.name == target.target)
                .is_some_and(|t| t.ops.contains(&MatrixOp::Parse));
            if !declares_parse {
                continue;
            }
            let observed = if target.excused {
                Seen::Excused
            } else {
                seen(&target.observed)
            };
            self.corpus
                .entry(target.target.clone())
                .or_insert_with(|| CorpusCell {
                    target: target.target.clone(),
                    counts: Counts::default(),
                })
                .counts
                .add(observed);
            let flag = match observed {
                Seen::Crash => CauseFlag::Crash,
                Seen::Timeout => CauseFlag::Timeout,
                Seen::Resource => CauseFlag::Resource,
                Seen::Violation => CauseFlag::Violation,
                _ => continue,
            };
            let tally = self
                .external_causes
                .entry((
                    target.target.clone(),
                    MatrixOp::Parse,
                    format!("{CORPUS_ROW_PREFIX}{}", input.name),
                    flag,
                ))
                .or_insert(CellCause {
                    cases: 0,
                    example: number,
                });
            tally.cases += 1;
            tally.example = tally.example.min(number);
        }
    }
}
