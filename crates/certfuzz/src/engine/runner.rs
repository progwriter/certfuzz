// SPDX-License-Identifier: Apache-2.0
//! The runner: replays stored cases, generates new ones from a seed, shrinks
//! the first failure and reports it.
//!
//! Owns the phases, the seed of each case, the property's panics, the
//! limits on a run and the [`Report`]. Must not contain anything about what
//! is generated, nor read files, the environment or global state: stored
//! cases come in as choice sequences and the report goes out as a value.

use std::any::Any;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::{Duration, Instant};

use super::choice::Choice;
use super::format::FORMAT_VERSION;
use super::generator::Generator;
use super::rng::mix;
use super::shrink::{ShrinkBudget, shrink};
use super::test_case::{Budget, Stop, Tail, TestCase};

/// Why a property failed on a case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    /// What went wrong, for a person. It may differ between cases that are
    /// the same bug.
    pub message: String,
    /// What makes two failures the same bug: the shrinker only accepts a
    /// smaller case that fails with an equal origin. It should not depend
    /// on the case's size or values, or the shrinker cannot move between
    /// cases that fail the same way.
    pub origin: String,
}

/// Which parts of a run happen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Phases {
    /// Replay [`RunConfig::stored`] first.
    pub replay: bool,
    /// Generate [`RunConfig::max_cases`] new cases.
    pub generate: bool,
    /// Shrink the failure, if there is one.
    pub shrink: bool,
}

impl Default for Phases {
    fn default() -> Self {
        Self {
            replay: true,
            generate: true,
            shrink: true,
        }
    }
}

/// Everything a run depends on. The same configuration gives the same
/// [`Report`], unless `time_budget` is set.
#[derive(Clone, Debug)]
pub struct RunConfig {
    /// Case `i` of the generate phase is seeded with `mix(seed, i)`, so
    /// each case replays on its own. That is the `i`th output of SplitMix64
    /// started at `seed`, so two run seeds that differ by SplitMix64's step
    /// (0x9e3779b97f4a7c15) share their cases, shifted by one.
    pub seed: u64,
    /// Most cases the generate phase runs.
    pub max_cases: u64,
    /// Limits on the shrink phase.
    pub max_shrink: ShrinkBudget,
    /// Limits on one case: it is what generated and replayed cases run
    /// under, and what bounds every candidate of the shrink.
    pub budget: Budget,
    /// Stops the generate phase before starting a case once this much time
    /// has passed. It only changes how many cases run, never what a case
    /// contains, and neither the replay nor the shrink phase looks at it.
    pub time_budget: Option<Duration>,
    /// Which phases run.
    pub phases: Phases,
    /// Cases to replay before generating, as recorded by an earlier run.
    pub stored: Vec<Vec<Choice>>,
}

impl Default for RunConfig {
    fn default() -> Self {
        Self {
            seed: 0,
            max_cases: 100,
            max_shrink: ShrinkBudget::default(),
            budget: Budget::default(),
            time_budget: None,
            phases: Phases::default(),
            stored: Vec::new(),
        }
    }
}

/// Where a failing case came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaseSource {
    /// Generated from this seed (`mix(RunConfig::seed, i)` for case `i`),
    /// which regenerates the case before it was shrunk.
    Generated {
        /// The seed of the case.
        seed: u64,
    },
    /// Replayed from [`RunConfig::stored`], at this index.
    Stored {
        /// Position in [`RunConfig::stored`].
        index: usize,
    },
}

/// Everything needed to run a case again: the engine's format version,
/// where it came from, and the choices it drew.
///
/// The choices alone reproduce the case (for the same generator); the
/// source is for a person who wants the case before it was shrunk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaseRecord {
    /// [`FORMAT_VERSION`] of the engine that recorded it.
    pub format_version: u16,
    /// Where the case was found.
    pub source: CaseSource,
    /// What the case drew.
    pub choices: Vec<Choice>,
}

/// What the shrink phase did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ShrinkStats {
    /// Calls the shrinker made to the property; 0 if it did not run.
    pub calls: u64,
    /// Whether the shrink ended because no pass could improve the case,
    /// rather than because a budget ran out or it did not run. Only then
    /// is the case known to be minimal as far as the passes can tell.
    pub reached_fixed_point: bool,
}

/// A failing case, shrunk if shrinking ran.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FailedCase {
    /// The case.
    pub case: CaseRecord,
    /// The choices of the case as it was found, before shrinking; the same
    /// as `case.choices` if shrinking did not run or found nothing.
    pub original: Vec<Choice>,
    /// What the shrink phase did.
    pub shrink: ShrinkStats,
    /// The property's message when run on `case`.
    pub message: String,
    /// The property's origin key when run on `case`.
    pub origin: String,
}

/// Why a run ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopReason {
    /// Every case ran and none failed.
    Completed,
    /// A case failed; the run stopped at it.
    Failure,
    /// The time budget ran out before `max_cases` cases had run.
    TimeBudget,
    /// Cases ran and none of them reached the property: each was invalid
    /// or overran its budget. That is a bug in the generator or its limits
    /// (an unsatisfiable constraint looks, per case, like `reject()`), and
    /// the run proved nothing, so it is an error.
    NoValidCases,
}

/// What a run found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// Cases run, replayed ones included.
    pub cases_run: u64,
    /// Cases that stopped as [`Stop::Invalid`] before the property.
    pub invalid: u64,
    /// Cases that stopped as [`Stop::Overrun`] before the property.
    pub overrun: u64,
    /// Why the run ended.
    pub stop_reason: StopReason,
    /// The first failure found.
    pub failure: Option<FailedCase>,
}

impl Report {
    /// Whether the run proved nothing because no case reached the property.
    /// A failure is not an error: it is what a run is for.
    #[must_use]
    pub fn is_error(&self) -> bool {
        self.stop_reason == StopReason::NoValidCases
    }
}

enum Outcome {
    Passed,
    Failed(Failure),
    Invalid,
    Overrun,
}

/// Runs the generator and the property on `tc`.
///
/// A case counts only if the generator finished without the case having
/// stopped: a budget overrun that the generator did not see (an exceeded
/// `max_spans` is noticed by the next draw, and there may be none) shows
/// only in [`TestCase::stopped`], so it is read after the generator.
fn execute<T>(
    tc: &mut TestCase,
    generator: &impl Generator<T>,
    prop: &mut impl FnMut(&T) -> Result<(), Failure>,
) -> Outcome {
    let drawn = generator.draw(tc);
    tc.finish();
    let stop = drawn.as_ref().err().copied().or(tc.stopped());
    match (stop, drawn) {
        (Some(Stop::Invalid), _) => Outcome::Invalid,
        (Some(Stop::Overrun), _) => Outcome::Overrun,
        (None, Ok(value)) => match call_property(prop, &value) {
            Ok(()) => Outcome::Passed,
            Err(failure) => Outcome::Failed(failure),
        },
        // A generator that returns an error has stopped the case.
        (None, Err(_)) => Outcome::Invalid,
    }
}

/// Calls the property, turning a panic into a failure.
///
/// This is the one place the engine catches a panic: a property calls the
/// code under test, which may panic on the very inputs being searched for,
/// and a panic there is a finding, not a reason to abort the run. The
/// engine's own code never panics on input. The closure is wrapped in
/// `AssertUnwindSafe` because a property that panics may leave what it
/// captured half updated; the runner never looks at it again except to call
/// it on the next candidate, and a property that is not robust to that is
/// not a usable oracle in any case.
///
/// The panic's payload is dropped here, in `drop_payload`, so a property
/// that panics with a value that owns something does not leak it.
///
/// The failure's message is `"panic: "` and the panic's message. Its origin
/// is the same with every run of ASCII digits replaced by `#`, because a
/// panic message usually carries the values that caused it (`sum was 1749`,
/// `the len is 8 but the index is 8`), and an origin that changed with them
/// would stop the shrinker at the first case. The cost is that panics that
/// differ only in a number are one bug. A property that needs finer or
/// coarser groups should catch the panic itself and return a [`Failure`]
/// with the origin it wants.
fn call_property<T>(
    prop: &mut impl FnMut(&T) -> Result<(), Failure>,
    value: &T,
) -> Result<(), Failure> {
    match catch_unwind(AssertUnwindSafe(|| prop(value))) {
        Ok(result) => result,
        Err(payload) => {
            let message = format!("panic: {}", panic_message(payload.as_ref()));
            drop_payload(payload);
            Err(Failure {
                origin: mask_digits(&message),
                message,
            })
        }
    }
}

/// Drops a panic payload. Dropping runs the code of whatever was thrown,
/// which may panic too and so must not unwind out of `run`; the drop
/// happens inside `catch_unwind`. The payload of that second panic is
/// leaked, not dropped: its drop could panic again, and so on without end.
/// A payload that drops quietly is never leaked.
fn drop_payload(payload: Box<dyn Any + Send>) {
    if let Err(second) = catch_unwind(AssertUnwindSafe(move || drop(payload))) {
        std::mem::forget(second);
    }
}

/// `text` with each maximal run of ASCII digits replaced by one `#`.
fn mask_digits(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_digits = false;
    for c in text.chars() {
        if c.is_ascii_digit() {
            if !in_digits {
                out.push('#');
            }
            in_digits = true;
        } else {
            out.push(c);
            in_digits = false;
        }
    }
    out
}

fn panic_message(payload: &(dyn Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|s| (*s).to_owned())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "non-string panic payload".to_owned())
}

/// Counts the case that just ran, and returns what it found if it failed.
fn tally(
    report: &mut Report,
    outcome: Outcome,
    tc: &TestCase,
    source: CaseSource,
) -> Option<Found> {
    report.cases_run += 1;
    match outcome {
        Outcome::Passed => None,
        Outcome::Invalid => {
            report.invalid += 1;
            None
        }
        Outcome::Overrun => {
            report.overrun += 1;
            None
        }
        Outcome::Failed(failure) => Some(Found {
            source,
            choices: tc.choices().to_vec(),
            failure,
        }),
    }
}

/// A failure found in a case, before shrinking.
struct Found {
    source: CaseSource,
    choices: Vec<Choice>,
    failure: Failure,
}

/// Runs a property over a generator: replays `cfg.stored`, generates
/// `cfg.max_cases` cases, and shrinks the first failure.
///
/// A run is a function of `cfg`, the generator and the property, except
/// that a time budget decides how many cases the generate phase gets to
/// run; the report says how many ran. It reads no environment and keeps no
/// state between calls. A property that panics is a failing property, whose
/// origin is its panic message without digits (see [`Failure`]).
pub fn run<T>(
    cfg: &RunConfig,
    generator: &impl Generator<T>,
    mut prop: impl FnMut(&T) -> Result<(), Failure>,
) -> Report {
    let mut report = Report {
        cases_run: 0,
        invalid: 0,
        overrun: 0,
        stop_reason: StopReason::Completed,
        failure: None,
    };
    let mut found = None;
    if cfg.phases.replay {
        for (index, stored) in cfg.stored.iter().enumerate() {
            let mut tc = TestCase::replay(stored.clone(), Tail::Simplest, cfg.budget);
            let outcome = execute(&mut tc, generator, &mut prop);
            found = tally(&mut report, outcome, &tc, CaseSource::Stored { index });
            if found.is_some() {
                break;
            }
        }
    }
    if found.is_none() && cfg.phases.generate {
        let start = Instant::now();
        for i in 0..cfg.max_cases {
            if cfg
                .time_budget
                .is_some_and(|limit| start.elapsed() >= limit)
            {
                report.stop_reason = StopReason::TimeBudget;
                break;
            }
            let seed = mix(cfg.seed, i);
            let mut tc = TestCase::random(seed, cfg.budget);
            let outcome = execute(&mut tc, generator, &mut prop);
            found = tally(&mut report, outcome, &tc, CaseSource::Generated { seed });
            if found.is_some() {
                break;
            }
        }
    }
    match found {
        Some(found) => {
            report.stop_reason = StopReason::Failure;
            report.failure = Some(finish_failure(cfg, generator, &mut prop, found));
        }
        None if report.cases_run > 0 && report.invalid + report.overrun == report.cases_run => {
            report.stop_reason = StopReason::NoValidCases;
        }
        None => {}
    }
    report
}

/// Shrinks `found` if the config says to, and runs the result once more
/// to get the message it fails with.
fn finish_failure<T>(
    cfg: &RunConfig,
    generator: &impl Generator<T>,
    prop: &mut impl FnMut(&T) -> Result<(), Failure>,
    found: Found,
) -> FailedCase {
    let unshrunk = |found: Found, shrink: ShrinkStats| FailedCase {
        case: CaseRecord {
            format_version: FORMAT_VERSION,
            source: found.source,
            choices: found.choices.clone(),
        },
        original: found.choices,
        shrink,
        message: found.failure.message,
        origin: found.failure.origin,
    };
    if !cfg.phases.shrink {
        return unshrunk(found, ShrinkStats::default());
    }
    let shrunk = shrink(
        found.choices.clone(),
        &cfg.budget,
        cfg.max_shrink,
        |tc| match execute(tc, generator, prop) {
            Outcome::Failed(failure) => Some(failure.origin),
            Outcome::Passed | Outcome::Invalid | Outcome::Overrun => None,
        },
    );
    let stats = ShrinkStats {
        calls: shrunk.calls,
        reached_fixed_point: shrunk.reached_fixed_point,
    };
    // A property that does not fail the same way twice leaves nothing to
    // shrink, or nothing that can be trusted: report the case as found.
    if shrunk.origin.is_none() {
        return unshrunk(found, stats);
    }
    let mut tc = TestCase::replay(shrunk.choices.clone(), Tail::Simplest, cfg.budget);
    match execute(&mut tc, generator, prop) {
        Outcome::Failed(failure) => FailedCase {
            case: CaseRecord {
                format_version: FORMAT_VERSION,
                source: found.source,
                choices: shrunk.choices,
            },
            original: found.choices,
            shrink: stats,
            message: failure.message,
            origin: failure.origin,
        },
        Outcome::Passed | Outcome::Invalid | Outcome::Overrun => unshrunk(found, stats),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::generator::{integers, vec};
    use crate::engine::{SpanLabel, Stop};

    fn sums() -> impl Generator<Vec<u64>> {
        vec(0..=20, integers(0..=2000))
    }

    fn fail(message: String, origin: &str) -> Result<(), Failure> {
        Err(Failure {
            message,
            origin: origin.to_owned(),
        })
    }

    /// Fails when the elements add up to more than 1000.
    #[expect(clippy::ptr_arg, reason = "passed where `Fn(&Vec<u64>)` is wanted")]
    fn over_1000(v: &Vec<u64>) -> Result<(), Failure> {
        let sum = v.iter().sum::<u64>();
        if sum > 1000 {
            fail(format!("sum {sum}"), "sum")
        } else {
            Ok(())
        }
    }

    fn flags(values: &[u64]) -> Vec<Choice> {
        let mut out = Vec::new();
        for &v in values {
            out.extend([Choice::Boolean(true), Choice::Integer(v)]);
        }
        out.push(Choice::Boolean(false));
        out
    }

    fn cfg(max_cases: u64) -> RunConfig {
        RunConfig {
            max_cases,
            ..RunConfig::default()
        }
    }

    #[test]
    fn a_property_that_holds_runs_every_case() {
        let report = run(&cfg(50), &sums(), |_| Ok(()));
        assert_eq!(
            report,
            Report {
                cases_run: 50,
                invalid: 0,
                overrun: 0,
                stop_reason: StopReason::Completed,
                failure: None,
            }
        );
        assert!(!report.is_error());
    }

    #[test]
    fn a_failure_is_shrunk_and_reported_with_its_message_and_case() {
        let report = run(&cfg(200), &sums(), over_1000);
        let failure = report.failure.expect("some case adds up to over 1000");
        assert_eq!(report.stop_reason, StopReason::Failure);
        assert!(report.cases_run < 200);
        assert_eq!(failure.case.choices, flags(&[1001]));
        assert_eq!(failure.case.format_version, FORMAT_VERSION);
        assert_eq!(failure.message, "sum 1001");
        assert_eq!(failure.origin, "sum");
        assert_ne!(failure.original, failure.case.choices);
        assert!(failure.shrink.calls > 0);
        assert!(failure.shrink.reached_fixed_point);
    }

    #[test]
    fn the_seed_of_a_failure_regenerates_the_case_it_came_from() {
        let report = run(&cfg(200), &sums(), over_1000);
        let failure = report.failure.unwrap();
        let CaseSource::Generated { seed } = failure.case.source else {
            panic!("a generated case has a seed");
        };
        let mut tc = TestCase::random(seed, Budget::default());
        let value = sums().draw(&mut tc).unwrap();
        assert!(over_1000(&value).is_err());
        assert_eq!(tc.choices(), failure.original);
        assert_eq!(seed, mix(0, report.cases_run - 1));
    }

    #[test]
    fn the_recorded_choices_replay_to_the_failure() {
        let failure = run(&cfg(200), &sums(), over_1000).failure.unwrap();
        let mut tc = TestCase::replay(failure.case.choices, Tail::Simplest, Budget::default());
        assert_eq!(sums().draw(&mut tc), Ok(vec![1001]));
    }

    #[test]
    fn the_same_config_gives_the_same_report() {
        let config = RunConfig {
            seed: 7,
            ..cfg(200)
        };
        assert_eq!(
            run(&config, &sums(), over_1000),
            run(&config, &sums(), over_1000)
        );
        let other = RunConfig {
            seed: 8,
            ..cfg(200)
        };
        let (a, b) = (
            run(&config, &sums(), over_1000),
            run(&other, &sums(), over_1000),
        );
        assert_ne!(
            a.failure.unwrap().case.source,
            b.failure.unwrap().case.source
        );
    }

    #[test]
    fn without_shrinking_the_case_is_reported_as_it_was_drawn() {
        let config = RunConfig {
            phases: Phases {
                shrink: false,
                ..Phases::default()
            },
            ..cfg(200)
        };
        let failure = run(&config, &sums(), over_1000).failure.unwrap();
        assert_ne!(failure.case.choices, flags(&[1001]));
        assert_eq!(failure.original, failure.case.choices);
        assert_eq!(failure.shrink, ShrinkStats::default());
        let CaseSource::Generated { seed } = failure.case.source else {
            panic!("a generated case has a seed");
        };
        let mut tc = TestCase::random(seed, Budget::default());
        let value = sums().draw(&mut tc).unwrap();
        assert_eq!(tc.choices(), failure.case.choices);
        assert_eq!(failure.message, over_1000(&value).unwrap_err().message);
    }

    #[test]
    fn stored_cases_are_replayed_before_anything_is_generated() {
        let config = RunConfig {
            stored: vec![flags(&[1, 2]), flags(&[700, 700]), flags(&[2000])],
            ..cfg(0)
        };
        let report = run(&config, &sums(), over_1000);
        assert_eq!(report.cases_run, 2);
        assert_eq!(report.stop_reason, StopReason::Failure);
        let failure = report.failure.unwrap();
        assert_eq!(failure.case.choices, flags(&[1001]));
        assert_eq!(failure.case.source, CaseSource::Stored { index: 1 });
        assert_eq!(failure.original, flags(&[700, 700]));

        let skipped = RunConfig {
            phases: Phases {
                replay: false,
                generate: false,
                shrink: true,
            },
            ..config
        };
        let report = run(&skipped, &sums(), over_1000);
        assert_eq!((report.cases_run, report.failure), (0, None));
    }

    #[test]
    fn a_stored_case_that_fails_stops_the_run_before_generation() {
        let config = RunConfig {
            stored: vec![flags(&[2000])],
            ..cfg(1000)
        };
        let report = run(&config, &sums(), over_1000);
        assert_eq!(report.cases_run, 1);
    }

    #[test]
    fn a_panic_in_the_property_is_a_failure_with_the_panic_message() {
        let report = run(&cfg(100), &sums(), |v| {
            assert!(v.len() < 2, "too long");
            Ok(())
        });
        let failure = report.failure.expect("some vec has two elements");
        assert_eq!(failure.origin, "panic: too long");
        assert_eq!(failure.message, "panic: too long");
        assert_eq!(failure.case.choices, flags(&[0, 0]));
    }

    #[test]
    fn a_panic_with_a_formatted_message_is_caught_too() {
        let report = run(&cfg(100), &sums(), |v| {
            if v.len() >= 2 {
                panic!("{}", "formatted");
            }
            Ok(())
        });
        assert_eq!(report.failure.unwrap().origin, "panic: formatted");
    }

    #[test]
    fn masking_digits_replaces_each_run_by_one_mark() {
        assert_eq!(mask_digits("panic: sum was 1749"), "panic: sum was #");
        assert_eq!(
            mask_digits("the len is 8 but the index is 12"),
            "the len is # but the index is #"
        );
        assert_eq!(mask_digits("a1b22c333"), "a#b#c#");
        assert_eq!(mask_digits("no digits, ünïcode"), "no digits, ünïcode");
        assert_eq!(mask_digits(""), "");
    }

    #[test]
    fn a_panic_message_with_the_value_in_it_still_shrinks_to_the_minimum() {
        for seed in 0..5 {
            let config = RunConfig { seed, ..cfg(200) };
            let report = run(&config, &sums(), |v| {
                let sum = v.iter().sum::<u64>();
                assert!(sum <= 1000, "sum was {sum}");
                Ok(())
            });
            let failure = report.failure.expect("some case adds up to over 1000");
            assert_eq!(failure.case.choices, flags(&[1001]), "seed {seed}");
            assert_eq!(failure.message, "panic: sum was 1001");
            assert_eq!(failure.origin, "panic: sum was #");
        }
    }

    #[test]
    fn a_panic_message_with_the_length_in_it_still_shrinks_to_the_shortest_vec() {
        for seed in 0..5 {
            let config = RunConfig { seed, ..cfg(200) };
            let report = run(&config, &sums(), |v| {
                if v.len() >= 3 {
                    let _ = v[v.len()];
                }
                Ok(())
            });
            let failure = report.failure.expect("some vec has three elements");
            assert_eq!(failure.case.choices, flags(&[0, 0, 0]), "seed {seed}");
            assert_eq!(
                failure.origin,
                "panic: index out of bounds: the len is # but the index is #"
            );
            assert_eq!(
                failure.message,
                "panic: index out of bounds: the len is 3 but the index is 3"
            );
        }
    }

    #[test]
    fn a_panic_payload_is_dropped_and_not_leaked() {
        let owned = std::sync::Arc::new(());
        let held = std::sync::Arc::clone(&owned);
        let report = run(&cfg(100), &sums(), move |v| {
            if v.len() >= 2 {
                std::panic::panic_any(std::sync::Arc::clone(&held));
            }
            Ok(())
        });
        assert!(report.failure.is_some(), "some vec has two elements");
        // The property owned one reference, `owned` the other; the payload
        // of every panicking case was dropped, so none is left over.
        assert_eq!(std::sync::Arc::strong_count(&owned), 1);
    }

    #[test]
    fn a_payload_whose_drop_panics_does_not_unwind_out_of_the_run() {
        struct Bomb;
        impl Drop for Bomb {
            fn drop(&mut self) {
                panic!("dropped");
            }
        }
        let report = run(&cfg(100), &sums(), |v| {
            if v.len() >= 2 {
                std::panic::panic_any(Bomb);
            }
            Ok(())
        });
        let failure = report.failure.expect("some vec has two elements");
        assert_eq!(failure.origin, "panic: non-string panic payload");
        assert_eq!(failure.case.choices, flags(&[0, 0]));
    }

    #[test]
    fn the_payload_of_a_panicking_drop_is_not_dropped_in_turn() {
        // A drop that panics with another bomb would panic without end if
        // each payload were dropped; the second one is leaked instead.
        struct Bomb;
        impl Drop for Bomb {
            fn drop(&mut self) {
                std::panic::panic_any(Bomb);
            }
        }
        let report = run(&cfg(100), &sums(), |v| {
            if v.len() >= 2 {
                std::panic::panic_any(Bomb);
            }
            Ok(())
        });
        let failure = report.failure.expect("some vec has two elements");
        assert_eq!(failure.case.choices, flags(&[0, 0]));
    }

    #[test]
    fn a_zero_time_budget_runs_no_generated_case() {
        let config = RunConfig {
            time_budget: Some(Duration::ZERO),
            ..cfg(100)
        };
        let report = run(&config, &sums(), over_1000);
        assert_eq!(report.cases_run, 0);
        assert_eq!(report.stop_reason, StopReason::TimeBudget);
        assert_eq!(report.failure, None);
        assert!(!report.is_error());
    }

    #[test]
    fn a_time_budget_does_not_limit_replay_or_shrinking() {
        let config = RunConfig {
            time_budget: Some(Duration::ZERO),
            stored: vec![flags(&[700, 700])],
            ..cfg(100)
        };
        let failure = run(&config, &sums(), over_1000).failure.unwrap();
        assert_eq!(failure.case.choices, flags(&[1001]));
    }

    #[test]
    fn a_time_budget_that_is_not_reached_changes_nothing() {
        let config = RunConfig {
            time_budget: Some(Duration::from_secs(3600)),
            ..cfg(200)
        };
        assert_eq!(
            run(&config, &sums(), over_1000),
            run(&cfg(200), &sums(), over_1000)
        );
    }

    #[test]
    fn a_run_where_every_case_is_invalid_is_an_error() {
        let rejecting = |tc: &mut TestCase| -> Result<u64, Stop> { Err(tc.reject()) };
        let report = run(&cfg(20), &rejecting, |_| fail("unreached".into(), "x"));
        assert_eq!((report.cases_run, report.invalid), (20, 20));
        assert_eq!(report.stop_reason, StopReason::NoValidCases);
        assert!(report.is_error());
        assert_eq!(report.failure, None);
    }

    #[test]
    fn some_invalid_cases_among_valid_ones_are_not_an_error() {
        let picky = |tc: &mut TestCase| {
            let n = tc.draw_integer(0, 9, 0)?;
            if n < 5 { Ok(n) } else { Err(tc.reject()) }
        };
        let report = run(&cfg(100), &picky, |_| Ok(()));
        assert!(report.invalid > 0 && report.invalid < 100);
        assert_eq!(report.stop_reason, StopReason::Completed);
    }

    #[test]
    fn a_case_that_stopped_unseen_by_the_generator_does_not_reach_the_property() {
        const LABEL: SpanLabel = SpanLabel::from_name("test.span");
        // The second span exceeds `max_spans`: the case stops, but only the
        // next draw would say so, and this generator draws nothing more.
        let quiet = |tc: &mut TestCase| -> Result<u64, Stop> {
            tc.start_span(LABEL);
            tc.start_span(LABEL);
            Ok(1)
        };
        let config = RunConfig {
            budget: Budget {
                max_spans: 1,
                ..Budget::default()
            },
            ..cfg(10)
        };
        let report = run(&config, &quiet, |_| fail("property ran".into(), "x"));
        assert_eq!((report.overrun, report.failure), (10, None));
        assert_eq!(report.stop_reason, StopReason::NoValidCases);
    }

    #[test]
    fn no_cases_is_not_an_error() {
        let report = run(&cfg(0), &sums(), over_1000);
        assert_eq!(report.cases_run, 0);
        assert_eq!(report.stop_reason, StopReason::Completed);
    }

    #[test]
    fn the_shrink_keeps_the_origin_of_the_first_failure() {
        let g = integers(0..=1000);
        let report = run(&cfg(100), &g, |&x| match x {
            100.. => fail(format!("big {x}"), "big"),
            10.. => fail(format!("small {x}"), "small"),
            _ => Ok(()),
        });
        let failure = report.failure.unwrap();
        let (want, origin) = if failure.origin == "big" {
            (100, "big")
        } else {
            (10, "small")
        };
        assert_eq!(failure.case.choices, [Choice::Integer(want)]);
        assert_eq!(failure.origin, origin);
        assert_eq!(failure.message, format!("{origin} {want}"));
    }
}

/// The engine, tested by itself through the runner: its own properties over
/// choice sequences and backends (0003 §9).
#[cfg(test)]
mod self_tests {
    use super::*;
    use crate::engine::format::{
        DecodeLimits, decode_binary, encode_binary, encode_text, parse_text,
    };
    use crate::engine::generator::{bind, bytes, integers, one_of, option, vec};
    use crate::engine::{Constraint, Probability};
    use std::cmp::Ordering;

    /// Runs `prop` on `cases` cases of `generator` and expects it to hold.
    fn holds<T>(
        cases: u64,
        generator: &impl Generator<T>,
        prop: impl FnMut(&T) -> Result<(), Failure>,
    ) {
        let report = run(
            &RunConfig {
                max_cases: cases,
                ..RunConfig::default()
            },
            generator,
            prop,
        );
        assert_eq!(report.failure, None);
        assert_eq!(report.stop_reason, StopReason::Completed);
        assert_eq!(report.cases_run, cases);
        assert_eq!(report.invalid + report.overrun, 0);
    }

    fn check(ok: bool, what: impl FnOnce() -> String) -> Result<(), Failure> {
        if ok {
            Ok(())
        } else {
            Err(Failure {
                message: what(),
                origin: "self-test".to_owned(),
            })
        }
    }

    /// A generator for choice sequences, mixing small and full-range
    /// integers.
    fn choice_sequences() -> impl Generator<Vec<Choice>> {
        let choice = |tc: &mut TestCase| match tc.draw_integer(0, 3, 0)? {
            0 => tc.draw_integer(0, 300, 0).map(Choice::Integer),
            1 => tc.draw_integer(0, u64::MAX, 0).map(Choice::Integer),
            2 => tc.draw_boolean(Probability::HALF).map(Choice::Boolean),
            _ => tc.draw_bytes(0, 8).map(Choice::Bytes),
        };
        vec(0..=30, choice)
    }

    #[test]
    #[should_panic(expected = "Some(FailedCase")]
    fn a_property_that_does_not_hold_fails_the_self_test() {
        // The harness must be able to fail, or none of the tests below
        // would show anything.
        holds(300, &choice_sequences(), |s| {
            check(s.len() < 5, || format!("{} choices", s.len()))
        });
    }

    #[test]
    fn decoding_an_encoding_gives_back_the_sequence() {
        let limits = DecodeLimits::default();
        holds(300, &choice_sequences(), |s| {
            let binary = decode_binary(&encode_binary(s), &limits);
            let text = parse_text(&encode_text(s), &limits);
            check(binary.as_ref() == Ok(s), || format!("binary: {binary:?}"))?;
            check(text.as_ref() == Ok(s), || format!("text: {text:?}"))
        });
    }

    /// A generator for values with dependent parts, paired with the choices
    /// that drew each value.
    fn with_choices<T>(g: impl Generator<T>) -> impl Generator<(Vec<Choice>, T)> {
        move |tc: &mut TestCase| {
            let v = g.draw(tc)?;
            Ok((tc.choices().to_vec(), v))
        }
    }

    fn mixed() -> impl Generator<Vec<(Option<Vec<u8>>, Vec<u8>)>> {
        let sized = bind(integers(0..=3), |n| {
            let n = usize::try_from(n).unwrap_or(0);
            bytes(n..=n)
        });
        let pair = move |tc: &mut TestCase| Ok((option(bytes(0..=4)).draw(tc)?, sized.draw(tc)?));
        vec(0..=8, pair)
    }

    /// A generator for values whose layout depends on earlier draws: each
    /// element is a `one_of` of one or two integers plus a `bind`-sized run
    /// of integers, so a shrink that changes a pick or a size shifts what
    /// follows.
    fn dependent() -> impl Generator<Vec<u64>> {
        let one = integers(0..=100);
        let two = |tc: &mut TestCase| Ok(integers(0..=100).draw(tc)? + integers(0..=100).draw(tc)?);
        let run = bind(integers(0..=3), |n| {
            let n = usize::try_from(n).unwrap_or(0);
            vec(n..=n, integers(0..=100))
        });
        let element = move |tc: &mut TestCase| {
            let picked = one_of(&[&one, &two]).draw(tc)?;
            Ok(picked + run.draw(tc)?.iter().sum::<u64>())
        };
        vec(0..=8, element)
    }

    /// Whether `a` is no larger than `b` in shortlex order, as the shrinker
    /// compares them: fewer choices first, then the first choice that
    /// differs by the simplicity order of its constraint.
    fn shortlex_at_most(a: (&[Choice], &[Constraint]), b: (&[Choice], &[Constraint])) -> bool {
        if a.0.len() != b.0.len() {
            return a.0.len() < b.0.len();
        }
        for (i, (x, y)) in a.0.iter().zip(b.0).enumerate() {
            if x != y {
                let order = [a.1.get(i), b.1.get(i)]
                    .into_iter()
                    .flatten()
                    .find_map(|c| c.simplicity_cmp(x, y));
                return order != Some(Ordering::Greater);
            }
        }
        true
    }

    /// Failures of different shapes: one that needs a total, one that holds
    /// for nearly every case, and one that needs a single large element.
    type Failing = fn(&[u64]) -> bool;

    const FAILURES: [(&str, Failing); 3] = [
        ("sum", |v| v.iter().sum::<u64>() > 300),
        ("nonzero", |v| v.iter().any(|&x| x > 0)),
        ("big", |v| v.iter().any(|&x| x > 150)),
    ];

    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn shrinking_never_returns_a_larger_sequence_and_keeps_the_failure() {
        let g = dependent();
        let traced = |tc: &mut TestCase| {
            let v = g.draw(tc)?;
            Ok((tc.choices().to_vec(), tc.constraints().to_vec(), v))
        };
        let mut shrunk_cases = 0;
        holds(300, &traced, |(choices, constraints, value)| {
            // The small budgets stop a shrink part of the way: what it
            // returns then must still be no larger than anything it saw.
            let budgets = [10, 40, 150, 2_000].map(|max_shrink_calls| ShrinkBudget {
                max_shrink_calls,
                ..ShrinkBudget::default()
            });
            for ((name, over), budget) in FAILURES.into_iter().flat_map(|f| budgets.map(|b| (f, b)))
            {
                if !over(value) {
                    continue;
                }
                shrunk_cases += 1;
                // The smallest failing sequence any replay realized, the
                // input's included: the result cannot be larger than it.
                let mut smallest: Option<(Vec<Choice>, Vec<Constraint>)> = None;
                let out = shrink(choices.clone(), &Budget::default(), budget, |tc| {
                    if !over(&g.draw(tc).ok()?) {
                        return None;
                    }
                    let seen = (tc.choices().to_vec(), tc.constraints().to_vec());
                    let keep = smallest
                        .as_ref()
                        .is_none_or(|(c, k)| shortlex_at_most((&seen.0, &seen.1), (c, k)));
                    if keep {
                        smallest = Some(seen);
                    }
                    Some(())
                });
                let mut tc =
                    TestCase::replay(out.choices.clone(), Tail::Simplest, Budget::default());
                let shrunk = g.draw(&mut tc);
                check(out.origin.is_some(), || format!("{name}: lost the failure"))?;
                check(shrunk.as_ref().is_ok_and(|v| over(v)), || {
                    format!("{name}: shrunk case passes: {shrunk:?}")
                })?;
                check(tc.choices() == out.choices, || {
                    format!("{name}: the shrunk sequence is not what its replay realizes")
                })?;
                let input = (choices.as_slice(), constraints.as_slice());
                let result = (tc.choices(), tc.constraints());
                check(shortlex_at_most(result, input), || {
                    format!("{name}: {:?} is larger than {choices:?}", out.choices)
                })?;
                if let Some((c, k)) = &smallest {
                    check(shortlex_at_most(result, (c, k)), || {
                        format!(
                            "{name}: {:?} is larger than a failure it replayed",
                            out.choices
                        )
                    })?;
                }
            }
            Ok(())
        });
        assert!(shrunk_cases > 100, "only {shrunk_cases} cases failed");
    }

    #[test]
    fn replay_is_deterministic_and_reproduces_the_case() {
        holds(300, &with_choices(mixed()), |(choices, value)| {
            let again = |tail| {
                let mut tc = TestCase::replay(choices.clone(), tail, Budget::default());
                let v = mixed().draw(&mut tc);
                (v, tc.choices().to_vec())
            };
            let (first, second) = (again(Tail::Simplest), again(Tail::Simplest));
            check(first == second, || "two replays differ".into())?;
            check(first == (Ok(value.clone()), choices.clone()), || {
                format!("replay changed the case: {first:?}")
            })
        });
    }

    #[test]
    fn a_seed_gives_the_same_case_every_time() {
        holds(100, &integers(0..=u64::MAX), |&seed| {
            let draw = || {
                let mut tc = TestCase::random(seed, Budget::default());
                let v = mixed().draw(&mut tc);
                (v, tc.choices().to_vec(), tc.spans().to_vec())
            };
            check(draw() == draw(), || format!("seed {seed} is not stable"))
        });
    }

    #[test]
    fn the_byte_backend_is_total_and_its_cases_replay() {
        holds(300, &bytes(0..=200), |data| {
            let mut tc = TestCase::from_bytes(data, Budget::default());
            let value = mixed().draw(&mut tc);
            tc.finish();
            check(value.is_ok() && tc.stopped().is_none(), || {
                format!("input {data:?} stopped the case: {:?}", tc.stopped())
            })?;
            let mut again =
                TestCase::replay(tc.choices().to_vec(), Tail::Simplest, Budget::default());
            check(mixed().draw(&mut again) == value, || {
                "the recorded choices do not replay".into()
            })
        });
    }
}
