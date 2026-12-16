// SPDX-License-Identifier: Apache-2.0
//! `--shrink`: shrinks the example of each new cause of a run and writes the
//! shrunk cases.
//!
//! Owns the wall-clock cap of a shrink, what is written for a shrunk cause
//! (a parse or verify cause: `new-<i>.replay`, `new-<i>.der` and, for a
//! verify cause, `new-<i>.issuer.der`; a path cause: `new-<i>.replay`,
//! `new-<i>.<K>.der` for each certificate K of the chain's pool and
//! `new-<i>.case.txt`) and the account of what each target did with the
//! shrunk case. Must not contain how a cause is judged or shrunk (that is
//! `certfuzz::diff::shrink_cause` and `shrink_path_cause`).

use std::path::Path;
use std::time::{Duration, Instant};

use certfuzz::diff::{
    CauseCount, CauseShrink, Differential, Driver, MatrixOp, Observed, PathCauseShrink, PathDrift,
    ShrinkEnd, label_ids, path_label_ids, shrink_or_reuse, shrink_path_or_reuse,
};
use certfuzz::pki::{KeyPool, Profile};

use crate::path::{PathSource, path_answer_lines, shrunk_sidecar};
use crate::{Unreproduced, WriteError, cut, replay_text};

/// What `--shrink` needs of the run that found the causes: its targets
/// (still running), the profile and the key pool.
pub struct Live {
    /// The targets of the run.
    pub differential: Differential<Box<dyn Driver>>,
    /// The profile the run drew its cases from.
    pub profile: Box<dyn Profile>,
    /// The key pool of the run.
    pub pool: KeyPool,
}

/// What `--shrink` needs of a path run that found the causes: its targets
/// (still running, those that declare the path operation), what it
/// generated and the key pool.
pub struct PathLive {
    /// The targets of the run.
    pub differential: Differential<Box<dyn Driver>>,
    /// What the run generated: a chain profile, whose cases have choices to
    /// shrink, or the BetterTLS fixtures or limbo testcases, which have
    /// none.
    pub source: PathSource,
    /// The key pool of the run.
    pub pool: KeyPool,
}

/// What a shrink found, of a parse or verify cause or of a path cause.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Shrunk {
    /// The shrunk case of a parse or verify cause.
    Case(CauseShrink),
    /// The shrunk chain of a path cause.
    Path(PathCauseShrink),
}

impl Shrunk {
    /// How the shrink ended.
    #[must_use]
    pub fn end(&self) -> ShrinkEnd {
        match self {
            Self::Case(s) => s.end,
            Self::Path(s) => s.end,
        }
    }

    /// The calls of the shrinker's test.
    #[must_use]
    pub fn calls(&self) -> u64 {
        match self {
            Self::Case(s) => s.calls,
            Self::Path(s) => s.calls,
        }
    }

    /// The label ids before and after.
    #[must_use]
    pub fn labels(&self) -> (Vec<&'static str>, Vec<&'static str>) {
        match self {
            Self::Case(s) => (label_ids(&s.before), label_ids(&s.after)),
            Self::Path(s) => (path_label_ids(&s.before), path_label_ids(&s.after)),
        }
    }

    /// The targets of a path cause other than its own whose standing
    /// against the expectation is not the same on the shrunk chain as on the
    /// example; none for a parse or verify cause.
    #[must_use]
    pub fn drift(&self) -> &[PathDrift] {
        match self {
            Self::Case(_) => &[],
            Self::Path(s) => &s.drift,
        }
    }

    /// The number of choices before and after.
    #[must_use]
    pub fn choices(&self) -> (usize, usize) {
        match self {
            Self::Case(s) => (s.before.choices.len(), s.after.choices.len()),
            Self::Path(s) => (s.before.choices.len(), s.after.choices.len()),
        }
    }
}

/// What one target did with a shrunk case, for one operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    /// The target.
    pub target: String,
    /// `parse`, `verify` or `path`.
    pub op: &'static str,
    /// What it did.
    pub observed: Observed,
}

/// The shrink of one new cause.
pub struct ShrunkCause {
    /// The cause and its example, as the report lists them.
    pub count: CauseCount,
    /// What the shrink found, or why there is none.
    pub shrink: Result<Shrunk, String>,
    /// What every target of the run did with the shrunk case: one line per
    /// target and operation.
    pub answers: Vec<String>,
    /// The same, as data.
    pub records: Vec<Answer>,
    /// There is nothing to shrink for this kind of case (a limbo testcase, a
    /// BetterTLS fixture): `shrink` is an `Err` that is not a failure.
    pub not_applicable: bool,
    /// The panics of the targets that no replay reproduced while this cause
    /// was shrunk, one line per target; the run's own are not among them.
    pub panics: Vec<String>,
    /// The files written for it, `new-<i>.*`, if `--der-out` was given.
    pub files: Option<String>,
    /// Their names, once [`stage_shrunk`] has chosen them.
    pub file_names: Vec<String>,
}

/// Shrinks the example of each cause of `new`, in order, with at most
/// `calls` replays and `secs` seconds each. Causes that differ in the target
/// only share one shrink where the shrunk case raises them all
/// ([`shrink_or_reuse`]).
///
/// The cap on time is the one thing a shrink does not reproduce: two runs
/// that finish within it give the same case, a run that hits it ends where
/// the machine let it (and says so). It is checked before each candidate is
/// run, so a cause can overrun it by one round of the targets' requests.
///
/// `unreproduced` is the run's record of panics that no replay reproduced,
/// which the targets add to as they are asked. The shrink's own are kept
/// with the cause that caused them and `unreproduced` is left as it was.
pub fn shrink_new(
    live: &mut Live,
    unreproduced: &Unreproduced,
    seed: u64,
    new: &[CauseCount],
    calls: u64,
    secs: u64,
) -> Vec<ShrunkCause> {
    shrink_each(
        live,
        unreproduced,
        new,
        secs,
        |live, count, earlier: &[CauseShrink], out_of_time| {
            shrink_or_reuse(
                &mut live.differential,
                live.profile.as_ref(),
                &live.pool,
                seed,
                count,
                calls,
                out_of_time,
                earlier,
            )
        },
        |live, done| answers(&mut live.differential, &live.pool, done),
        Shrunk::Case,
    )
}

/// [`shrink_new`] for the causes of a path run. A chain profile's causes
/// are shrunk on the target of each cause alone ([`shrink_path_or_reuse`]);
/// a BetterTLS fixture or a limbo testcase has no choices, so its causes
/// are listed as not shrunk.
pub fn shrink_new_path(
    live: &mut PathLive,
    unreproduced: &Unreproduced,
    seed: u64,
    new: &[CauseCount],
    calls: u64,
    secs: u64,
) -> Vec<ShrunkCause> {
    let no_choices = match live.source {
        PathSource::BetterTls(_) => Some("BetterTLS fixtures have no choices"),
        PathSource::Limbo { .. } => Some("limbo testcases have no choices"),
        PathSource::Profile(_) => None,
    };
    if let Some(reason) = no_choices {
        return new
            .iter()
            .map(|count| ShrunkCause {
                count: count.clone(),
                shrink: Err(reason.to_owned()),
                answers: Vec::new(),
                records: Vec::new(),
                not_applicable: true,
                panics: Vec::new(),
                files: None,
                file_names: Vec::new(),
            })
            .collect();
    }
    shrink_each(
        live,
        unreproduced,
        new,
        secs,
        |live, count, earlier: &[PathCauseShrink], out_of_time| {
            let PathSource::Profile(profile) = &live.source else {
                return Err("not a chain profile".to_owned());
            };
            shrink_path_or_reuse(
                &mut live.differential,
                profile,
                &live.pool,
                seed,
                count,
                calls,
                out_of_time,
                earlier,
            )
        },
        |live, done| path_answers(&mut live.differential, done),
        Shrunk::Path,
    )
}

/// The loop of [`shrink_new`] and [`shrink_new_path`]: `shrink` shrinks one
/// cause given the shrinks done so far, `answers` says what every target did
/// with a shrunk case.
fn shrink_each<C, T: Clone>(
    live: &mut C,
    unreproduced: &Unreproduced,
    new: &[CauseCount],
    secs: u64,
    mut shrink: impl FnMut(&mut C, &CauseCount, &[T], &mut dyn FnMut() -> bool) -> Result<T, String>,
    mut answers: impl FnMut(&mut C, &T) -> (Vec<String>, Vec<Answer>),
    wrap: fn(T) -> Shrunk,
) -> Vec<ShrunkCause> {
    let run_notes = unreproduced.take();
    let mut done: Vec<T> = Vec::new();
    let shrunk = new
        .iter()
        .enumerate()
        .map(|(at, count)| {
            eprintln!(
                "certfuzz-run: shrinking cause {} of {} (case {})",
                at + 1,
                new.len(),
                count.example
            );
            let deadline = Instant::now() + Duration::from_secs(secs);
            let found = shrink(live, count, &done, &mut || Instant::now() >= deadline);
            let (lines, records) = found
                .as_ref()
                .map_or_else(|_| (Vec::new(), Vec::new()), |found| answers(live, found));
            if let Ok(found) = &found {
                done.push(found.clone());
            }
            let panics = unreproduced
                .take()
                .into_iter()
                .map(|(target, (batches, detail))| {
                    format!("{target}: {batches} batches, first: {}", cut(&detail, 200))
                })
                .collect();
            ShrunkCause {
                count: count.clone(),
                shrink: found.map(wrap),
                answers: lines,
                records,
                not_applicable: false,
                panics,
                files: None,
                file_names: Vec::new(),
            }
        })
        .collect();
    *unreproduced.borrow_mut() = run_notes;
    shrunk
}

/// What each target of the run did with the shrunk case.
fn answers(
    differential: &mut Differential<Box<dyn Driver>>,
    pool: &KeyPool,
    shrunk: &CauseShrink,
) -> (Vec<String>, Vec<Answer>) {
    let result = differential.run_case(pool, &shrunk.after);
    let (mut lines, mut records) = (Vec::new(), Vec::new());
    for target in &result.targets {
        let observed = [
            ("parse", Some(&target.parse)),
            ("verify", target.verify.as_ref()),
        ];
        for (op, observed) in observed {
            let Some(observed) = observed else { continue };
            lines.push(format!("{} {op}: {}", target.target, observed.describe()));
            records.push(Answer {
                target: target.target.clone(),
                op,
                observed: observed.clone(),
            });
        }
    }
    (lines, records)
}

/// What each target of the run did with the shrunk chain, with the
/// explanation of a verdict that is not what the case expects.
fn path_answers(
    differential: &mut Differential<Box<dyn Driver>>,
    shrunk: &PathCauseShrink,
) -> (Vec<String>, Vec<Answer>) {
    let result = differential.run_path_case(&shrunk.after);
    let records = result
        .targets
        .iter()
        .map(|target| Answer {
            target: target.target.clone(),
            op: "path",
            observed: target.observed.clone(),
        })
        .collect();
    (path_answer_lines(&result), records)
}

/// Writes the shrunk cases to `dir` (created) and records the names in
/// `shrunk`, with `i` counting from 1. A parse or verify cause gets
/// `new-<i>.replay`, `new-<i>.der` and, for a verify cause, the issuer SPKI
/// as `new-<i>.issuer.der`. A path cause gets `new-<i>.replay`, every
/// certificate of the chain's pool as `new-<i>.<K>.der` (K its index, as
/// `--der-out` names them for a finding) and `new-<i>.case.txt`, which says
/// the cause, which certificates are the leaf, intermediates and anchors,
/// the context, the expectation, each certificate's labels, the targets
/// that drifted and each target's answer.
///
/// # Errors
///
/// The message of the failed file operation.
pub fn write_shrunk(dir: &Path, shrunk: &mut [ShrunkCause]) -> Result<(), String> {
    let (_, errors) = write_staged(dir, &stage_shrunk(shrunk));
    errors
        .into_iter()
        .next()
        .map_or(Ok(()), |first| Err(first.error))
}

/// Writes the files [`stage_shrunk`] returned to `dir` (created), going on
/// after a failure. Returns the names written and the failures.
pub fn write_staged(dir: &Path, files: &[(String, Vec<u8>)]) -> (Vec<String>, Vec<WriteError>) {
    let (mut written, mut errors) = (Vec::new(), Vec::new());
    if let Err(e) = std::fs::create_dir_all(dir) {
        errors.push(WriteError::new(dir, &e));
        return (written, errors);
    }
    for (file, bytes) in files {
        let path = dir.join(file);
        match std::fs::write(&path, bytes) {
            Ok(()) => written.push(file.clone()),
            Err(e) => errors.push(WriteError::new(&path, &e)),
        }
    }
    (written, errors)
}

/// Drops from `shrunk` the names of the staged files that were not written
/// (`written` is what [`write_staged`] returned), so that a report lists
/// only files that exist.
pub fn keep_written(shrunk: &mut [ShrunkCause], written: &[String]) {
    for item in shrunk {
        item.file_names.retain(|name| written.contains(name));
        if item.file_names.is_empty() {
            item.files = None;
        }
    }
}

/// The files [`write_shrunk`] writes, with their names recorded in `shrunk`
/// (`files`, `file_names`) but nothing written, so that a report can name
/// them before the first write.
pub fn stage_shrunk(shrunk: &mut [ShrunkCause]) -> Vec<(String, Vec<u8>)> {
    let mut staged = Vec::new();
    for (at, item) in shrunk.iter_mut().enumerate() {
        let Ok(found) = &item.shrink else { continue };
        let name = format!("new-{}", at + 1);
        let files: Vec<(String, Vec<u8>)> = match found {
            Shrunk::Case(found) => {
                let case = &found.after;
                let replay = replay_text(
                    &case.certfuzz_version,
                    &case.profile,
                    case.pool_seed,
                    &case.choices,
                );
                let issuer = (item.count.cause.op == MatrixOp::Verify)
                    .then_some(found.issuer_spki.as_deref())
                    .flatten()
                    .map(|spki| ("issuer.der", spki));
                let files = [("der", case.der.as_slice()), ("replay", replay.as_bytes())];
                files
                    .into_iter()
                    .chain(issuer)
                    .map(|(extension, bytes)| (format!("{name}.{extension}"), bytes.to_vec()))
                    .collect()
            }
            Shrunk::Path(found) => {
                let case = &found.after;
                let replay = replay_text(
                    &case.certfuzz_version,
                    &case.profile,
                    case.pool_seed,
                    &case.choices,
                );
                let sidecar = shrunk_sidecar(&item.count.cause, case, &found.drift, &item.answers);
                let mut files = vec![
                    (format!("{name}.replay"), replay.into_bytes()),
                    (format!("{name}.case.txt"), sidecar.into_bytes()),
                ];
                files.extend(
                    case.certs
                        .iter()
                        .enumerate()
                        .map(|(k, der)| (format!("{name}.{k}.der"), der.clone())),
                );
                files
            }
        };
        item.file_names = files.iter().map(|(file, _)| file.clone()).collect();
        staged.extend(files);
        item.files = Some(format!("{name}.*"));
    }
    staged
}
