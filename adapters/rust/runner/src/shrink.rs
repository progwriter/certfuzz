// SPDX-License-Identifier: Apache-2.0
//! `--shrink`: shrinks the example of each new cause of a run and writes the
//! shrunk cases.
//!
//! Owns the wall-clock cap of a shrink, what is written for a shrunk cause
//! (`new-<i>.replay`, `new-<i>.der` and, for a verify cause,
//! `new-<i>.issuer.der`) and the account of what each target did with the
//! shrunk case. Must not contain how a cause is judged or shrunk (that is
//! `certfuzz::diff::shrink_cause`).

use std::path::Path;
use std::time::{Duration, Instant};

use certfuzz::diff::{CauseCount, CauseShrink, Differential, Driver, MatrixOp, shrink_or_reuse};
use certfuzz::pki::{KeyPool, Profile};

use crate::{Unreproduced, cut, replay_text};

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

/// The shrink of one new cause.
pub struct ShrunkCause {
    /// The cause and its example, as the report lists them.
    pub count: CauseCount,
    /// What the shrink found, or why there is none.
    pub shrink: Result<CauseShrink, String>,
    /// What every target of the run did with the shrunk case: one line per
    /// target and operation.
    pub answers: Vec<String>,
    /// The panics of the targets that no replay reproduced while this cause
    /// was shrunk, one line per target; the run's own are not among them.
    pub panics: Vec<String>,
    /// The files written for it, `new-<i>.*`, if `--der-out` was given.
    pub files: Option<String>,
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
    let run_notes = unreproduced.take();
    let mut done: Vec<CauseShrink> = Vec::new();
    let shrunk = new
        .iter()
        .enumerate()
        .map(|(at, count)| {
            eprintln!(
                "certfuzz-rust: shrinking cause {} of {} (case {})",
                at + 1,
                new.len(),
                count.example
            );
            let deadline = Instant::now() + Duration::from_secs(secs);
            let shrink = shrink_or_reuse(
                &mut live.differential,
                live.profile.as_ref(),
                &live.pool,
                seed,
                count,
                calls,
                &mut || Instant::now() >= deadline,
                &done,
            );
            let answers = shrink.as_ref().map_or_else(
                |_| Vec::new(),
                |shrunk| answers(&mut live.differential, &live.pool, shrunk),
            );
            if let Ok(shrunk) = &shrink {
                done.push(shrunk.clone());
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
                shrink,
                answers,
                panics,
                files: None,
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
) -> Vec<String> {
    let result = differential.run_case(pool, &shrunk.after);
    let mut lines = Vec::new();
    for target in &result.targets {
        lines.push(format!(
            "{} parse: {}",
            target.target,
            target.parse.describe()
        ));
        if let Some(verify) = &target.verify {
            lines.push(format!("{} verify: {}", target.target, verify.describe()));
        }
    }
    lines
}

/// Writes the shrunk cases to `dir` (created) and records the names in
/// `shrunk`: `new-<i>.replay`, `new-<i>.der` and, for a verify cause, the
/// issuer SPKI as `new-<i>.issuer.der`, with `i` counting from 1.
///
/// # Errors
///
/// The message of the failed file operation.
pub fn write_shrunk(dir: &Path, shrunk: &mut [ShrunkCause]) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for (at, item) in shrunk.iter_mut().enumerate() {
        let Ok(found) = &item.shrink else { continue };
        let case = &found.after;
        let name = format!("new-{}", at + 1);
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
        for (extension, bytes) in files.into_iter().chain(issuer) {
            let path = dir.join(format!("{name}.{extension}"));
            std::fs::write(&path, bytes).map_err(|e| format!("{}: {e}", path.display()))?;
        }
        item.files = Some(format!("{name}.*"));
    }
    Ok(())
}
