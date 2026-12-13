// SPDX-License-Identifier: Apache-2.0
//! The shrinking of the example of a cause: the smallest case that still
//! raises it.
//!
//! Owns the predicate of the shrink (the target still raises exactly this
//! cause, judged as the matrix judges it), which targets a candidate runs
//! on, and the account of how the shrink ended. Must not contain a clock
//! (the caller says when time is up), files or a presentation.
//!
//! A candidate is regenerated from its choices and run on the target of the
//! cause alone: every gated flag is judged from the answer of one target
//! (for the path flags: against the expectation, the target's own model and
//! the chain it accepted, which the other targets do not change). A path
//! cause is shrunk by [`shrink_path_cause`], which regenerates a
//! [`PathCase`] from a chain profile; a BetterTLS fixture has no choices and
//! is not shrunk.

use super::causes::{Cause, CauseCount};
use super::differential::{Differential, Driver, Observed};
use super::matrix::MatrixOp;
use super::path_diff::expected_reachable;
use super::path_model::Explanation;
use super::path_report::{PathCaseResult, PathKind};
use crate::engine::{Budget, Choice, ShrinkBudget, Tail, TestCase, shrink};
use crate::pki::{Case, ChainProfile, KeyPool, PathCase, Profile};
use certfuzz_adapter::{Handshake, Outcome, Verdict};
use std::collections::BTreeMap;
use std::rc::Rc;

/// How a shrink ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShrinkEnd {
    /// A sweep of every pass changed nothing: the case is a fixed point.
    FixedPoint,
    /// The budget of calls (or of consecutive candidates that found
    /// nothing smaller) ran out first.
    Budget,
    /// The caller said time was up first.
    TimeUp,
    /// The shrunk case of another target with the same example, operation,
    /// row and flag raises the cause on this target too, so it was kept
    /// instead of shrinking again ([`shrink_or_reuse`]).
    Reused,
    /// The example did not raise the cause when run again, so nothing was
    /// shrunk (a target that answers differently each time, or a
    /// generator that is not what made the example).
    NotReproduced,
}

impl ShrinkEnd {
    /// The name in the report.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::FixedPoint => "fixed point",
            Self::Budget => "budget",
            Self::TimeUp => "time cap",
            Self::Reused => "reused",
            Self::NotReproduced => "not reproduced",
        }
    }
}

/// What shrinking the example of a cause found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CauseShrink {
    /// The cause.
    pub cause: Cause,
    /// The number of the example case in its run.
    pub example: u64,
    /// The case before: the example, regenerated. Shared by the shrinks of
    /// the causes that [`shrink_or_reuse`] kept one for.
    pub before: Rc<Case>,
    /// The case after (the same one when nothing was shrunk).
    pub after: Rc<Case>,
    /// The issuer SPKI the targets are given for `after`.
    pub issuer_spki: Option<Vec<u8>>,
    /// Calls of the shrinker's test, which is what `calls` limits: the first
    /// replay of the example and each candidate that was not tried before,
    /// whether or not it generated a case to run, up to the call that found
    /// time was up.
    pub calls: u64,
    /// How the shrink ended.
    pub end: ShrinkEnd,
}

/// The ids of the labels of `case`, sorted and without repeats.
#[must_use]
pub fn label_ids(case: &Case) -> Vec<&'static str> {
    let mut ids: Vec<&'static str> = case.labels.iter().map(|(_, label)| label.id).collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

fn handshakes_of<D: Driver>(
    differential: &Differential<D>,
    target: &str,
) -> Result<Vec<Handshake>, String> {
    let handshakes: Vec<_> = differential
        .handshakes()
        .into_iter()
        .filter(|h| h.name == target)
        .collect();
    if handshakes.is_empty() {
        return Err(format!("{target} is not a target of this run"));
    }
    Ok(handshakes)
}

/// Like [`shrink_cause`], except that when a shrink in `earlier` is of a
/// cause with the same example, operation, row and flag (it differs in the
/// target only) and its shrunk case raises `found.cause` on this target too,
/// that case is kept after one run of the target and nothing is shrunk
/// again. `earlier` is searched in order, so the first target to be
/// shrunk is the one the others follow. A shrink that did not reproduce its
/// cause is not reused.
///
/// # Errors
///
/// As [`shrink_cause`].
#[expect(clippy::too_many_arguments, reason = "shrink_cause's, and one more")]
pub fn shrink_or_reuse<D: Driver>(
    differential: &mut Differential<D>,
    profile: &dyn Profile,
    pool: &KeyPool,
    first_seed: u64,
    found: &CauseCount,
    calls: u64,
    out_of_time: &mut dyn FnMut() -> bool,
    earlier: &[CauseShrink],
) -> Result<CauseShrink, String> {
    let cause = &found.cause;
    let same = |p: &&CauseShrink| {
        p.end != ShrinkEnd::NotReproduced
            && p.example == found.example
            && (p.cause.op, &p.cause.row, p.cause.flag) == (cause.op, &cause.row, cause.flag)
    };
    if cause.op != MatrixOp::Path {
        let handshakes = handshakes_of(differential, &cause.target)?;
        for prior in earlier.iter().filter(same) {
            let result = differential.run_case_on(pool, &prior.after, &cause.target);
            if cause.is_raised_by(&handshakes, &prior.after, &result) {
                return Ok(CauseShrink {
                    cause: cause.clone(),
                    calls: 1,
                    end: ShrinkEnd::Reused,
                    ..prior.clone()
                });
            }
        }
    }
    shrink_cause(
        differential,
        profile,
        pool,
        first_seed,
        found,
        calls,
        out_of_time,
    )
}

/// Shrinks the example case of `found`, the case numbered `found.example`
/// of the run that drew its cases from `first_seed` with `profile` and
/// `pool`, to the smallest case that raises `found.cause`, with at most
/// `calls` replays (a candidate that does not generate a case counts, one
/// tried before does not). `out_of_time` is asked before each run; once
/// it says yes the shrink stops asking the target and ends as
/// [`ShrinkEnd::TimeUp`], so only a run that does not hit it is
/// reproducible.
///
/// # Errors
///
/// A message when the cause is a path cause, its target is not one of
/// `differential`, or the example does not generate.
pub fn shrink_cause<D: Driver>(
    differential: &mut Differential<D>,
    profile: &dyn Profile,
    pool: &KeyPool,
    first_seed: u64,
    found: &CauseCount,
    calls: u64,
    out_of_time: &mut dyn FnMut() -> bool,
) -> Result<CauseShrink, String> {
    let cause = &found.cause;
    if cause.op == MatrixOp::Path {
        return Err("path causes are not shrunk".to_owned());
    }
    let handshakes = handshakes_of(differential, &cause.target)?;
    let generate = |tc: &mut TestCase| {
        profile
            .generate(tc, pool)
            .map_err(|stop| format!("the case does not generate: {stop:?}"))
    };
    let seed = first_seed.wrapping_add(found.example);
    let before = generate(&mut TestCase::random(seed, Budget::default()))?;
    let shrunk = shrink_choices(
        before.choices.clone(),
        calls,
        out_of_time,
        |tc| profile.generate(tc, pool).ok(),
        |case| {
            let result = differential.run_case_on(pool, case, &cause.target);
            cause.is_raised_by(&handshakes, case, &result)
        },
    );
    let after = generate(&mut TestCase::replay(
        shrunk.choices,
        Tail::Simplest,
        Budget::default(),
    ))?;
    let issuer_spki = differential.issuer_spki(pool, &after);
    Ok(CauseShrink {
        cause: cause.clone(),
        example: found.example,
        before: Rc::new(before),
        after: Rc::new(after),
        issuer_spki,
        calls: shrunk.calls,
        end: shrunk.end,
    })
}

/// How [`shrink_choices`] ended.
struct Shrunk {
    choices: Vec<Choice>,
    calls: u64,
    end: ShrinkEnd,
}

/// Shrinks `initial` to the smallest choices for which `generate` makes a
/// case that `raises`. `out_of_time` is asked after a candidate generates
/// and before it is run; once it says yes nothing is run again.
fn shrink_choices<C>(
    initial: Vec<Choice>,
    calls: u64,
    out_of_time: &mut dyn FnMut() -> bool,
    generate: impl Fn(&mut TestCase) -> Option<C>,
    mut raises: impl FnMut(&C) -> bool,
) -> Shrunk {
    let (mut counted, mut timed_out) = (0, false);
    let budget = ShrinkBudget {
        max_shrink_calls: calls,
        ..ShrinkBudget::default()
    };
    let shrunk = shrink(initial, &Budget::default(), budget, |tc: &mut TestCase| {
        // What the shrinker still asks after time is up, which it does
        // until it runs dry, is not work.
        counted += u64::from(!timed_out);
        let case = generate(tc)?;
        if timed_out || out_of_time() {
            timed_out = true;
            return None;
        }
        raises(&case).then_some(())
    });
    let end = if timed_out {
        ShrinkEnd::TimeUp
    } else if shrunk.origin.is_none() {
        ShrinkEnd::NotReproduced
    } else if shrunk.reached_fixed_point {
        ShrinkEnd::FixedPoint
    } else {
        ShrinkEnd::Budget
    };
    Shrunk {
        choices: shrunk.choices,
        calls: counted,
        end,
    }
}

/// What shrinking the example of a path cause found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathCauseShrink {
    /// The cause.
    pub cause: Cause,
    /// The number of the example case in its run.
    pub example: u64,
    /// The chain before: the example, regenerated. Shared by the shrinks of
    /// the causes that [`shrink_path_or_reuse`] kept one for.
    pub before: Rc<PathCase>,
    /// The chain after (the same one when nothing was shrunk).
    pub after: Rc<PathCase>,
    /// Calls of the shrinker's test, as [`CauseShrink::calls`].
    pub calls: u64,
    /// How the shrink ended.
    pub end: ShrinkEnd,
    /// The targets other than the cause's whose standing against the
    /// expectation is not the same on `after` as on `before`: the shrink
    /// kept the cause on its target, and left what the others do with it.
    pub drift: Vec<PathDrift>,
}

/// How a target that was asked a path case stands against what the case
/// expects, as the matrix counts it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathStanding {
    /// It answered what the case expects.
    Agrees,
    /// It answered otherwise, and its model explains or flags that.
    DisagreesExplained,
    /// It answered otherwise, and nothing explains it.
    DisagreesUnexplained,
    /// The search for a path gave up, so nothing is expected.
    Undecided,
    /// It gave no answer: skipped, crashed, timed out or broke the contract.
    NoAnswer,
}

impl PathStanding {
    /// The name in the report.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Agrees => "agrees",
            Self::DisagreesExplained => "disagrees (explained)",
            Self::DisagreesUnexplained => "disagrees (unexplained)",
            Self::Undecided => "undecided",
            Self::NoAnswer => "no answer",
        }
    }
}

/// A target whose [`PathStanding`] differs between the example of a path
/// cause and its shrunk chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathDrift {
    /// The target.
    pub target: String,
    /// Its standing on the example.
    pub before: PathStanding,
    /// Its standing on the shrunk chain.
    pub after: PathStanding,
}

/// The standing of every target of `result`, which answered `case`, by
/// name; read from the findings as the matrix reads them.
#[must_use]
pub fn path_standings(case: &PathCase, result: &PathCaseResult) -> BTreeMap<String, PathStanding> {
    let reachable = expected_reachable(case);
    result
        .targets
        .iter()
        .map(|t| {
            let answered = matches!(
                &t.observed,
                Observed::Ran(Outcome::Returned(Verdict::Accept(_) | Verdict::Reject(_)))
            );
            let about = |kind: PathKind| {
                result
                    .findings
                    .iter()
                    .find(|f| f.kind == kind && f.targets.iter().any(|x| x.target == t.target))
            };
            let against = about(PathKind::VsExpectation).filter(|_| reachable.is_some());
            let standing = match against.or_else(|| about(PathKind::InvalidChain)) {
                _ if !answered => PathStanding::NoAnswer,
                Some(f) if f.explanation == Explanation::Unexplained => {
                    PathStanding::DisagreesUnexplained
                }
                Some(_) => PathStanding::DisagreesExplained,
                None if reachable.is_none() => PathStanding::Undecided,
                None => PathStanding::Agrees,
            };
            (t.target.clone(), standing)
        })
        .collect()
}

/// The targets of `differential` other than `target` whose standing is not
/// the same on `after` as on `before`: two runs of every target, whatever
/// the number of calls of the shrink. Deterministic for targets that answer
/// the same each time. Nothing is run when the shrink found nothing smaller.
fn path_drift<D: Driver>(
    differential: &mut Differential<D>,
    before: &PathCase,
    after: &PathCase,
    target: &str,
) -> Vec<PathDrift> {
    if before == after {
        return Vec::new();
    }
    let was = path_standings(before, &differential.run_path_case(before));
    let now = path_standings(after, &differential.run_path_case(after));
    was.into_iter()
        .filter(|(name, _)| name != target)
        .filter_map(|(name, was)| {
            let now = *now.get(&name)?;
            (now != was).then_some(PathDrift {
                target: name,
                before: was,
                after: now,
            })
        })
        .collect()
}

/// The ids of the labels of every certificate of `case` and of its context,
/// sorted and without repeats.
#[must_use]
pub fn path_label_ids(case: &PathCase) -> Vec<&'static str> {
    let mut ids: Vec<&'static str> = case
        .labels
        .iter()
        .flatten()
        .chain(&case.context_labels)
        .map(|label| label.id)
        .collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

/// [`shrink_or_reuse`] for a path cause: when a shrink in `earlier` is of a
/// cause with the same example, row and flag and its shrunk chain raises
/// `found.cause` on this target too, that chain is kept after one run of the
/// target.
///
/// # Errors
///
/// As [`shrink_path_cause`].
#[expect(
    clippy::too_many_arguments,
    reason = "shrink_path_cause's, and one more"
)]
pub fn shrink_path_or_reuse<D: Driver>(
    differential: &mut Differential<D>,
    profile: &ChainProfile,
    pool: &KeyPool,
    first_seed: u64,
    found: &CauseCount,
    calls: u64,
    out_of_time: &mut dyn FnMut() -> bool,
    earlier: &[PathCauseShrink],
) -> Result<PathCauseShrink, String> {
    let cause = &found.cause;
    let handshakes = handshakes_of(differential, &cause.target)?;
    let same = |p: &&PathCauseShrink| {
        p.end != ShrinkEnd::NotReproduced
            && p.example == found.example
            && (&p.cause.row, p.cause.flag) == (&cause.row, cause.flag)
    };
    for prior in earlier.iter().filter(same) {
        let result = differential.run_path_case_on(&prior.after, &cause.target);
        if cause.is_raised_by_path(&handshakes, &prior.after, &result) {
            return Ok(PathCauseShrink {
                cause: cause.clone(),
                calls: 1,
                end: ShrinkEnd::Reused,
                drift: path_drift(differential, &prior.before, &prior.after, &cause.target),
                ..prior.clone()
            });
        }
    }
    shrink_path_cause(
        differential,
        profile,
        pool,
        first_seed,
        found,
        calls,
        out_of_time,
    )
}

/// Shrinks the example chain of `found`, the case numbered `found.example`
/// of the run of `profile` that drew its cases from `first_seed` with
/// `pool`, to the smallest chain that raises `found.cause`; the limits are
/// those of [`shrink_cause`]. Each candidate is run on the target of the
/// cause alone ([`Differential::run_path_case_on`]). Once, after the shrink,
/// the example and the shrunk chain are run on every target to find which
/// other targets stand otherwise on the shrunk chain ([`PathCauseShrink::drift`]);
/// those runs are not calls of the shrink and the time cap does not apply.
///
/// # Errors
///
/// A message when the cause is not a path cause, its target is not one of
/// `differential`, or the example does not generate.
pub fn shrink_path_cause<D: Driver>(
    differential: &mut Differential<D>,
    profile: &ChainProfile,
    pool: &KeyPool,
    first_seed: u64,
    found: &CauseCount,
    calls: u64,
    out_of_time: &mut dyn FnMut() -> bool,
) -> Result<PathCauseShrink, String> {
    let cause = &found.cause;
    if cause.op != MatrixOp::Path {
        return Err("not a path cause".to_owned());
    }
    let handshakes = handshakes_of(differential, &cause.target)?;
    let generate = |tc: &mut TestCase| {
        profile
            .generate(tc, pool)
            .map_err(|stop| format!("the case does not generate: {stop:?}"))
    };
    let seed = first_seed.wrapping_add(found.example);
    let before = generate(&mut TestCase::random(seed, Budget::default()))?;
    let shrunk = shrink_choices(
        before.choices.clone(),
        calls,
        out_of_time,
        |tc| profile.generate(tc, pool).ok(),
        |case| {
            let result = differential.run_path_case_on(case, &cause.target);
            cause.is_raised_by_path(&handshakes, case, &result)
        },
    );
    let after = generate(&mut TestCase::replay(
        shrunk.choices,
        Tail::Simplest,
        Budget::default(),
    ))?;
    let drift = path_drift(differential, &before, &after, &cause.target);
    Ok(PathCauseShrink {
        cause: cause.clone(),
        example: found.example,
        before: Rc::new(before),
        after: Rc::new(after),
        calls: shrunk.calls,
        end: shrunk.end,
        drift,
    })
}

#[cfg(all(test, feature = "ed25519"))]
mod tests {
    use super::*;
    use crate::diff::{CauseFlag, Driver, Requirement};
    use crate::engine::{Probability, Stop};
    use crate::pki::{KeyKind, Rfc5280, Violations, catalog};
    use certfuzz_adapter::{
        CONTRACT_VERSION, Capabilities, Handshake, Op, Outcome, Reject, RejectClass, Request,
        Response, Verdict,
    };
    use std::cell::Cell;
    use std::rc::Rc;

    /// A row that expects a reject, one that accepts either and one that
    /// expects an accept.
    const REJECTED: &str = "asn1.string.wrong-segment-type";
    const EITHER: &str = "asn1.bit-string.constructed";
    const ACCEPTED: &str = "pki.chain.expired";
    const EXAMPLE: u64 = 5;

    /// A target that accepts a parse iff the case's second byte is 1, which
    /// the fake profile sets iff the case carries the label of `REJECTED`,
    /// and counts the requests it gets.
    struct Mock {
        handshake: Handshake,
        asked: Rc<Cell<u64>>,
    }

    impl Driver for Mock {
        fn handshake(&self) -> &Handshake {
            &self.handshake
        }

        fn run_gated(&mut self, batch: &[Request<'_>], _: &[Option<Requirement>]) -> Vec<Outcome> {
            self.asked
                .set(self.asked.get() + u64::try_from(batch.len()).expect("fits"));
            batch
                .iter()
                .map(|request| match request {
                    Request::Parse { der } if der.get(1) == Some(&1) => {
                        Outcome::Returned(Verdict::Accept(Response::Parsed(Box::default())))
                    }
                    _ => Outcome::Returned(Verdict::Reject(Reject {
                        class: RejectClass::Policy,
                        detail: "no".into(),
                    })),
                })
                .collect()
        }
    }

    fn mock(name: &str) -> (Mock, Rc<Cell<u64>>) {
        let mut capabilities = Capabilities::default();
        capabilities.ops.insert(Op::Parse);
        capabilities.fields.extend(crate::diff::normalize::FIELDS);
        let asked = Rc::new(Cell::new(0));
        let handshake = Handshake {
            contract_version: CONTRACT_VERSION,
            name: name.into(),
            version: "0".into(),
            build: String::new(),
            capabilities,
        };
        (
            Mock {
                handshake,
                asked: Rc::clone(&asked),
            },
            asked,
        )
    }

    /// Draws three booleans, one per label, and a number that the cause does
    /// not depend on; the case is a real one relabelled, with the booleans
    /// as its bytes.
    struct Fake {
        base: Case,
    }

    impl Profile for Fake {
        fn id(&self) -> &'static str {
            "fake"
        }

        fn config(&self) -> String {
            "fake".to_owned()
        }

        fn generate(&self, tc: &mut TestCase, _: &KeyPool) -> Result<Case, Stop> {
            let mut case = self.base.clone();
            let mut der = Vec::new();
            case.labels.clear();
            for id in [EITHER, REJECTED, ACCEPTED] {
                let on = tc.draw_boolean(Probability::HALF)?;
                der.push(u8::from(on));
                if on {
                    let mut label = catalog()[0].label;
                    label.id = id;
                    case.labels.push((crate::asn1::Path(vec![0]), label));
                }
            }
            tc.draw_integer(0, 1000, 0)?;
            case.der = der;
            case.choices = tc.choices().to_vec();
            Ok(case)
        }

        fn check(&self, _: &crate::asn1::Node) -> Vec<crate::asn1::Label> {
            Vec::new()
        }
    }

    struct Setup {
        pool: KeyPool,
        fake: Fake,
        found: CauseCount,
        first_seed: u64,
    }

    /// A seed whose case has all three labels, and the cause of `REJECTED`.
    fn setup() -> Setup {
        setup_with(|ids| ids.len() == 3)
    }

    fn setup_with(wanted: impl Fn(&[&str]) -> bool) -> Setup {
        let pool = KeyPool::new(1);
        let base = Rfc5280::new(KeyKind::Ed25519)
            .with_violations(Violations::Never)
            .generate(&mut TestCase::random(0, Budget::default()), &pool)
            .expect("generates");
        let fake = Fake { base };
        let ids = |seed: u64| {
            fake.generate(&mut TestCase::random(seed, Budget::default()), &pool)
                .map(|case| label_ids(&case))
        };
        // The example is case EXAMPLE of a run that starts EXAMPLE seeds
        // earlier, whose first case is not one that raises the cause: a
        // shrink that draws the case of the first seed finds nothing.
        let seed = (EXAMPLE..)
            .find(|seed| {
                ids(*seed).is_ok_and(|ids| wanted(&ids))
                    && ids(seed - EXAMPLE).is_ok_and(|ids| !wanted(&ids))
            })
            .expect("a seed with the labels");
        let first_seed = seed - EXAMPLE;
        let found = CauseCount {
            cause: Cause {
                target: "m".into(),
                op: MatrixOp::Parse,
                row: REJECTED.into(),
                flag: CauseFlag::AcceptsMustReject,
            },
            cases: 1,
            example: EXAMPLE,
        };
        Setup {
            pool,
            fake,
            found,
            first_seed,
        }
    }

    fn run(s: &Setup, calls: u64, out_of_time: &mut dyn FnMut() -> bool) -> CauseShrink {
        let (m, _) = mock("m");
        shrink_cause(
            &mut Differential::new(vec![m]),
            &s.fake,
            &s.pool,
            s.first_seed,
            &s.found,
            calls,
            out_of_time,
        )
        .expect("shrinks")
    }

    #[test]
    fn drops_the_labels_the_cause_does_not_depend_on() {
        let s = setup();
        let shrunk = run(&s, 2_000, &mut || false);
        assert_eq!(label_ids(&shrunk.before), [EITHER, REJECTED, ACCEPTED]);
        assert_eq!(label_ids(&shrunk.after), [REJECTED]);
        assert_eq!(shrunk.end, ShrinkEnd::FixedPoint);
        assert!(shrunk.after.choices.len() <= shrunk.before.choices.len());
        assert!(shrunk.calls > 1);
    }

    #[test]
    fn the_same_inputs_give_the_same_case() {
        let s = setup();
        let (a, b) = (run(&s, 2_000, &mut || false), run(&s, 2_000, &mut || false));
        assert_eq!(a, b);
    }

    #[test]
    fn a_spent_budget_is_reported_as_one() {
        let s = setup();
        let shrunk = run(&s, 1, &mut || false);
        assert_eq!(shrunk.end, ShrinkEnd::Budget);
        assert_eq!(shrunk.calls, 1);
        assert_eq!(shrunk.after, shrunk.before);
    }

    #[test]
    fn time_up_ends_the_shrink_and_runs_nothing_more() {
        let s = setup();
        let (m, asked) = mock("m");
        let mut polled = 0;
        let shrunk = shrink_cause(
            &mut Differential::new(vec![m]),
            &s.fake,
            &s.pool,
            s.first_seed,
            &s.found,
            2_000,
            &mut || {
                polled += 1;
                polled > 3
            },
        )
        .expect("shrinks");
        assert_eq!(shrunk.end, ShrinkEnd::TimeUp);
        assert_eq!((shrunk.calls, asked.get()), (4, 3));
    }

    #[test]
    fn no_time_at_all_runs_nothing_and_is_time_up_not_a_missing_reproduction() {
        let s = setup();
        let shrunk = run(&s, 2_000, &mut || true);
        assert_eq!(shrunk.end, ShrinkEnd::TimeUp);
        assert_eq!((shrunk.calls, &shrunk.after), (1, &shrunk.before));
    }

    #[test]
    fn only_the_target_of_the_cause_is_run() {
        let s = setup();
        let (m, asked_m) = mock("m");
        let (other, asked_other) = mock("other");
        shrink_cause(
            &mut Differential::new(vec![other, m]),
            &s.fake,
            &s.pool,
            s.first_seed,
            &s.found,
            2_000,
            &mut || false,
        )
        .expect("shrinks");
        assert!(asked_m.get() > 1);
        assert_eq!(asked_other.get(), 0);
    }

    #[test]
    fn an_example_that_no_longer_raises_the_cause_is_not_shrunk() {
        let mut s = setup();
        s.found.cause.row = ACCEPTED.into();
        let shrunk = run(&s, 2_000, &mut || false);
        assert_eq!(shrunk.end, ShrinkEnd::NotReproduced);
        assert_eq!(shrunk.after, shrunk.before);
        assert_eq!(shrunk.calls, 1);
    }

    #[test]
    fn the_judgement_is_the_matrixs_so_a_reject_beside_another_label_is_not_benign() {
        let benign = |s: &mut Setup| {
            s.found.cause.row = ACCEPTED.into();
            s.found.cause.flag = CauseFlag::RejectsBenign;
        };
        let mut alone = setup_with(|ids| ids == [ACCEPTED]);
        benign(&mut alone);
        assert_eq!(run(&alone, 2_000, &mut || false).end, ShrinkEnd::FixedPoint);
        let mut beside = setup_with(|ids| ids == [EITHER, ACCEPTED]);
        benign(&mut beside);
        assert_eq!(
            run(&beside, 2_000, &mut || false).end,
            ShrinkEnd::NotReproduced
        );
    }

    #[test]
    fn targets_with_the_same_example_share_one_shrink_when_it_raises_their_cause() {
        let s = setup();
        let (names, mut askers) = (["a", "b", "c"], Vec::new());
        let drivers: Vec<Mock> = names
            .iter()
            .map(|name| {
                let (m, asked) = mock(name);
                askers.push(asked);
                m
            })
            .collect();
        let mut differential = Differential::new(drivers);
        let mut done: Vec<CauseShrink> = Vec::new();
        for name in names {
            let mut found = s.found.clone();
            found.cause.target = name.into();
            let shrunk = shrink_or_reuse(
                &mut differential,
                &s.fake,
                &s.pool,
                s.first_seed,
                &found,
                2_000,
                &mut || false,
                &done,
            )
            .expect("shrinks");
            done.push(shrunk);
        }
        assert_eq!(done[0].end, ShrinkEnd::FixedPoint);
        assert_eq!(label_ids(&done[0].after), [REJECTED]);
        for later in &done[1..] {
            assert_eq!((later.end, later.calls), (ShrinkEnd::Reused, 1));
            assert_eq!(later.after, done[0].after);
            assert_eq!(later.before, done[0].before);
        }
        assert!(askers[0].get() > 1);
        assert_eq!((askers[1].get(), askers[2].get()), (1, 1));
        assert_eq!(
            done.iter()
                .map(|d| d.cause.target.as_str())
                .collect::<Vec<_>>(),
            names
        );
    }

    #[test]
    fn a_different_row_is_a_different_finding_and_is_shrunk_on_its_own() {
        let s = setup();
        let (m, _) = mock("m");
        let (also, asked) = mock("also");
        let mut differential = Differential::new(vec![m, also]);
        let first = shrink_or_reuse(
            &mut differential,
            &s.fake,
            &s.pool,
            s.first_seed,
            &s.found,
            2_000,
            &mut || false,
            &[],
        )
        .expect("shrinks");
        // A different row is a different finding, even from the same example.
        let mut other = s.found.clone();
        other.cause.target = "also".into();
        other.cause.row = ACCEPTED.into();
        let second = shrink_or_reuse(
            &mut differential,
            &s.fake,
            &s.pool,
            s.first_seed,
            &other,
            2_000,
            &mut || false,
            std::slice::from_ref(&first),
        )
        .expect("shrinks");
        assert_ne!(second.end, ShrinkEnd::Reused);
        assert_eq!(second.end, ShrinkEnd::NotReproduced);
        assert_eq!(asked.get(), 1);
    }

    #[test]
    fn a_path_cause_or_an_unknown_target_is_an_error() {
        let mut s = setup();
        let (m, _) = mock("m");
        let mut differential = Differential::new(vec![m]);
        let shrink = |s: &Setup, differential: &mut Differential<Mock>| {
            shrink_cause(
                differential,
                &s.fake,
                &s.pool,
                s.first_seed,
                &s.found,
                10,
                &mut || false,
            )
        };
        s.found.cause.op = MatrixOp::Path;
        assert!(shrink(&s, &mut differential).is_err());
        s.found.cause.op = MatrixOp::Parse;
        s.found.cause.target = "nobody".into();
        assert!(shrink(&s, &mut differential).is_err());
    }

    mod path {
        use super::*;
        use crate::diff::Matrix;
        use crate::pki::{ChainProfile, PathCase};
        use certfuzz_adapter::SigAlg;

        /// A target that rejects every chain (or, with `accepts`, accepts
        /// every one), and counts the requests it gets. Every verdict of it
        /// that is not what the case expects is an unexplained divergence:
        /// nothing models it.
        struct Rejecting {
            handshake: Handshake,
            asked: Rc<Cell<u64>>,
            accepts: Accepts,
        }

        impl Driver for Rejecting {
            fn handshake(&self) -> &Handshake {
                &self.handshake
            }

            fn run_gated(
                &mut self,
                batch: &[Request<'_>],
                _: &[Option<Requirement>],
            ) -> Vec<Outcome> {
                self.asked
                    .set(self.asked.get() + u64::try_from(batch.len()).expect("fits"));
                batch
                    .iter()
                    .map(|request| {
                        let accepts = match request {
                            Request::Path { certs, .. } => (self.accepts)(certs),
                            _ => false,
                        };
                        Outcome::Returned(if accepts {
                            Verdict::Accept(Response::Path { chain: None })
                        } else {
                            Verdict::Reject(Reject {
                                class: RejectClass::Path,
                                detail: "no".into(),
                            })
                        })
                    })
                    .collect()
            }
        }

        fn answering(name: &str, accepts: Accepts) -> (Rejecting, Rc<Cell<u64>>) {
            let mut capabilities = Capabilities::default();
            capabilities.ops.insert(Op::Path);
            capabilities
                .sig_algs
                .insert((Op::Path, SigAlg::Ed25519), None);
            let asked = Rc::new(Cell::new(0));
            let handshake = Handshake {
                contract_version: CONTRACT_VERSION,
                name: name.into(),
                version: "0".into(),
                build: String::new(),
                capabilities,
            };
            (
                Rejecting {
                    handshake,
                    asked: Rc::clone(&asked),
                    accepts,
                },
                asked,
            )
        }

        /// What a target does with the certificates of a request: accept
        /// them or not.
        type Accepts = Box<dyn Fn(&[&[u8]]) -> bool>;

        const FIRST_SEED: u64 = 0;

        fn profile() -> ChainProfile {
            ChainProfile::new(vec![KeyKind::Ed25519])
                .expect("kinds")
                .with_violations_max(2)
        }

        /// The causes of 80 chains run through targets that reject
        /// everything, as the runner finds them, and the one of the first
        /// target whose example has the most choices to shrink.
        fn found(
            pool: &KeyPool,
            names: &[&str],
        ) -> (Vec<Rc<Cell<u64>>>, Differential<Rejecting>, CauseCount) {
            let targets: Vec<(&str, bool)> = names.iter().map(|n| (*n, false)).collect();
            found_of(pool, &targets)
        }

        /// [`found`] with targets that accept (`true`) or reject (`false`)
        /// every chain.
        fn found_of(
            pool: &KeyPool,
            targets: &[(&str, bool)],
        ) -> (Vec<Rc<Cell<u64>>>, Differential<Rejecting>, CauseCount) {
            let targets = targets
                .iter()
                .map(|&(name, accepts)| {
                    let answer: Accepts = Box::new(move |_| accepts);
                    (name, answer)
                })
                .collect();
            found_with(pool, targets)
        }

        /// [`found_of`] with targets that decide from the certificates of
        /// the request.
        fn found_with(
            pool: &KeyPool,
            targets: Vec<(&str, Accepts)>,
        ) -> (Vec<Rc<Cell<u64>>>, Differential<Rejecting>, CauseCount) {
            let names: Vec<&str> = targets.iter().map(|t| t.0).collect();
            let (mut askers, mut drivers) = (Vec::new(), Vec::new());
            for (name, accepts) in targets {
                let (driver, asked) = answering(name, accepts);
                askers.push(asked);
                drivers.push(driver);
            }
            let mut differential = Differential::new(drivers);
            let mut matrix =
                Matrix::new(&profile().config(), FIRST_SEED, &differential.handshakes());
            differential.run_chain_profile_observed(
                &profile(),
                pool,
                FIRST_SEED,
                80,
                |number, case, result| matrix.add_path(number, case, result),
            );
            let found = matrix
                .causes("")
                .list
                .into_iter()
                .filter(|c| {
                    c.cause.flag == CauseFlag::PathUnexplained
                        && c.cause.row != crate::diff::CONFORMING
                        && c.cause.target == names[0]
                })
                .max_by_key(|c| {
                    let case = generated(&profile(), pool, c.example);
                    case.choices.len()
                })
                .expect("an unexplained divergence on a labelled row");
            (askers, differential, found)
        }

        fn generated(profile: &ChainProfile, pool: &KeyPool, example: u64) -> PathCase {
            profile
                .generate(
                    &mut TestCase::random(FIRST_SEED + example, Budget::default()),
                    pool,
                )
                .expect("generates")
        }

        fn run(
            differential: &mut Differential<Rejecting>,
            pool: &KeyPool,
            found: &CauseCount,
            calls: u64,
            out_of_time: &mut dyn FnMut() -> bool,
        ) -> PathCauseShrink {
            shrink_path_cause(
                differential,
                &profile(),
                pool,
                FIRST_SEED,
                found,
                calls,
                out_of_time,
            )
            .expect("shrinks")
        }

        #[test]
        fn a_path_cause_shrinks_to_fewer_choices_that_still_raise_it() {
            let pool = KeyPool::new(1);
            let (_, mut differential, found) = found(&pool, &["m"]);
            let shrunk = run(&mut differential, &pool, &found, 2_000, &mut || false);
            assert!(
                shrunk.after.choices.len() < shrunk.before.choices.len(),
                "{} -> {}",
                shrunk.before.choices.len(),
                shrunk.after.choices.len()
            );
            assert_ne!(shrunk.end, ShrinkEnd::NotReproduced);
            let handshakes = differential.handshakes();
            let result = differential.run_path_case_on(&shrunk.after, "m");
            assert!(
                found
                    .cause
                    .is_raised_by_path(&handshakes, &shrunk.after, &result)
            );
            // The same example shrinks to the same chain: a determinism check.
            assert_eq!(shrunk.end, ShrinkEnd::FixedPoint);
            let again = run(&mut differential, &pool, &found, 2_000, &mut || false);
            assert_eq!(again, shrunk);
        }

        #[test]
        fn only_the_target_of_the_cause_is_run_and_it_judges_as_a_full_run_does() {
            let pool = KeyPool::new(1);
            let (askers, mut differential, found) = found(&pool, &["m", "other"]);
            let before = (askers[0].get(), askers[1].get());
            let shrunk = run(&mut differential, &pool, &found, 2_000, &mut || false);
            assert!(askers[0].get() - before.0 > 10, "many candidates ran");
            // The other target saw the example and the shrunk chain, once
            // each, to find out whether it drifted: no candidate.
            assert!(askers[1].get() - before.1 <= 2);
            let handshakes = differential.handshakes();
            let all = differential.run_path_case(&shrunk.after);
            let one = differential.run_path_case_on(&shrunk.after, "m");
            assert!(
                found
                    .cause
                    .is_raised_by_path(&handshakes, &shrunk.after, &all)
            );
            assert!(
                found
                    .cause
                    .is_raised_by_path(&handshakes, &shrunk.after, &one)
            );
        }

        #[test]
        fn the_cause_is_judged_alone_when_another_target_splits_from_it() {
            let pool = KeyPool::new(1);
            let (askers, mut differential, found) =
                found_of(&pool, &[("m", false), ("other", true)]);
            let before = askers[1].get();
            let shrunk = run(&mut differential, &pool, &found, 2_000, &mut || false);
            assert!(askers[1].get() - before <= 2);
            let handshakes = differential.handshakes();
            let all = differential.run_path_case(&shrunk.after);
            assert!(
                all.findings
                    .iter()
                    .any(|f| f.kind == crate::diff::PathKind::Split),
                "the full run has a split"
            );
            let one = differential.run_path_case_on(&shrunk.after, "m");
            for result in [&all, &one] {
                assert!(
                    found
                        .cause
                        .is_raised_by_path(&handshakes, &shrunk.after, result)
                );
            }
        }

        /// The ids of the rows a chain counts in: its labels and what was
        /// applied to its certificates.
        fn rows_of(case: &PathCase) -> Vec<&'static str> {
            let mut rows = path_label_ids(case);
            rows.extend(case.applied().into_iter().flatten());
            rows
        }

        #[test]
        fn the_shrunk_chain_keeps_the_row_of_the_cause() {
            let pool = KeyPool::new(1);
            // Every chain with a path is an unexplained reject on every row
            // it counts in, so a shrink that ignored the row would end at
            // the simplest chain, which counts in no row but `conforming`.
            let (_, mut differential, found) = found(&pool, &["m"]);
            assert!(
                rows_of(&generated(&profile(), &pool, found.example)).contains(&&*found.cause.row)
            );
            let shrunk = run(&mut differential, &pool, &found, 2_000, &mut || false);
            assert!(
                rows_of(&shrunk.after).contains(&&*found.cause.row),
                "{:?} lacks {}",
                rows_of(&shrunk.after),
                found.cause.row
            );
        }

        #[test]
        fn the_budgets_of_calls_and_time_are_respected() {
            let pool = KeyPool::new(1);
            let (_, mut differential, found) = found(&pool, &["m"]);
            let one = run(&mut differential, &pool, &found, 1, &mut || false);
            assert_eq!((one.end, one.calls), (ShrinkEnd::Budget, 1));
            assert_eq!(one.after, one.before);
            let few = run(&mut differential, &pool, &found, 5, &mut || false);
            assert!(few.calls <= 5, "{}", few.calls);
            let mut polled = 0;
            let timed = run(&mut differential, &pool, &found, 2_000, &mut || {
                polled += 1;
                polled > 3
            });
            assert_eq!((timed.end, timed.calls), (ShrinkEnd::TimeUp, 4));
        }

        #[test]
        fn targets_with_the_same_example_share_one_path_shrink() {
            let pool = KeyPool::new(1);
            let (askers, mut differential, first) = found(&pool, &["a", "b"]);
            let (a_before, b_before) = (askers[0].get(), askers[1].get());
            let mut second = first.clone();
            second.cause.target = "b".into();
            let mut done = Vec::new();
            for found in [&first, &second] {
                let shrunk = shrink_path_or_reuse(
                    &mut differential,
                    &profile(),
                    &pool,
                    FIRST_SEED,
                    found,
                    2_000,
                    &mut || false,
                    &done,
                )
                .expect("shrinks");
                done.push(shrunk);
            }
            assert_eq!(done[0].end, ShrinkEnd::FixedPoint);
            assert_eq!((done[1].end, done[1].calls), (ShrinkEnd::Reused, 1));
            assert_eq!(done[1].after, done[0].after);
            // The first shrink ran its candidates on a only; b was asked
            // the check of the reuse and the example and the chain of each
            // of the two shrinks, once each, to find drift.
            assert!(askers[0].get() - a_before > 10);
            assert!(askers[1].get() - b_before <= 1 + 2 + 2);
        }

        /// The shrink of the cause of a target `m` that rejects every chain,
        /// with a second target `other` that `accepts` decides on from the
        /// certificates it is asked about.
        fn drift_of_other(
            accepts: impl Fn(&PathCase) -> bool + 'static,
        ) -> (PathCauseShrink, Vec<PathDrift>) {
            let pool = KeyPool::new(1);
            let (_, _, found) = found_of(&pool, &[("m", false)]);
            let example = generated(&profile(), &pool, found.example);
            let accepts = move |certs: &[&[u8]]| {
                let mut case = example.clone();
                case.certs = certs.iter().map(|c| c.to_vec()).collect();
                accepts(&case)
            };
            let targets: Vec<(&str, Accepts)> =
                vec![("m", Box::new(|_| false)), ("other", Box::new(accepts))];
            let (_, mut differential, found) = found_with(&pool, targets);
            let shrunk = run(&mut differential, &pool, &found, 2_000, &mut || false);
            let drift = shrunk.drift.clone();
            (shrunk, drift)
        }

        #[test]
        fn another_target_that_stands_otherwise_on_the_shrunk_chain_is_reported_drifted() {
            let pool = KeyPool::new(1);
            let (_, _, found) = found_of(&pool, &[("m", false)]);
            let example_certs = generated(&profile(), &pool, found.example).certs;
            // `other` accepts the example, as the case expects, and rejects
            // any other chain, which the case also expects to have a path.
            let (shrunk, drift) = drift_of_other(move |case| case.certs == example_certs);
            assert_ne!(shrunk.before.certs, shrunk.after.certs);
            assert_eq!(
                drift,
                [PathDrift {
                    target: "other".into(),
                    before: PathStanding::Agrees,
                    after: PathStanding::DisagreesUnexplained,
                }]
            );
        }

        #[test]
        fn a_shrink_that_changes_no_other_target_is_not_drifted() {
            let (shrunk, drift) = drift_of_other(|_| false);
            assert_ne!(shrunk.before.certs, shrunk.after.certs);
            assert_eq!(drift, []);
            // Nor is a shrink that found nothing smaller.
            let pool = KeyPool::new(1);
            let (_, mut differential, found) = found(&pool, &["m", "other"]);
            let one = run(&mut differential, &pool, &found, 1, &mut || false);
            assert_eq!(one.after, one.before);
            assert_eq!(one.drift, []);
        }

        #[test]
        fn a_reused_chain_is_checked_for_drift_against_the_target_it_is_reused_for() {
            let pool = KeyPool::new(1);
            let (_, mut differential, first) = found(&pool, &["a", "b"]);
            let a = run(&mut differential, &pool, &first, 2_000, &mut || false);
            let mut second = first.clone();
            second.cause.target = "b".into();
            let b = shrink_path_or_reuse(
                &mut differential,
                &profile(),
                &pool,
                FIRST_SEED,
                &second,
                2_000,
                &mut || false,
                std::slice::from_ref(&a),
            )
            .expect("shrinks");
            assert_eq!(b.end, ShrinkEnd::Reused);
            // Both reject every chain, so neither stands otherwise.
            assert_eq!((a.drift, b.drift), (Vec::new(), Vec::new()));
        }

        #[test]
        fn a_shrunk_chain_that_does_not_raise_the_cause_on_another_target_is_not_reused() {
            let pool = KeyPool::new(1);
            // b accepts every chain, which the case the shrink ends at
            // expects, so the chain raises nothing on b.
            let (_, mut differential, first) = found_of(&pool, &[("a", false), ("b", true)]);
            let a = shrink_path_or_reuse(
                &mut differential,
                &profile(),
                &pool,
                FIRST_SEED,
                &first,
                2_000,
                &mut || false,
                &[],
            )
            .expect("shrinks");
            assert_eq!(a.end, ShrinkEnd::FixedPoint);
            let mut second = first.clone();
            second.cause.target = "b".into();
            let b = shrink_path_or_reuse(
                &mut differential,
                &profile(),
                &pool,
                FIRST_SEED,
                &second,
                2_000,
                &mut || false,
                std::slice::from_ref(&a),
            )
            .expect("shrinks");
            assert_eq!(b.end, ShrinkEnd::NotReproduced);
            assert_eq!(b.after, b.before);
        }

        #[test]
        fn an_example_that_does_not_raise_the_cause_is_not_shrunk() {
            let pool = KeyPool::new(1);
            let (_, mut differential, mut found) = found(&pool, &["m"]);
            found.cause.flag = CauseFlag::ModelMismatch;
            let shrunk = run(&mut differential, &pool, &found, 2_000, &mut || false);
            assert_eq!(shrunk.end, ShrinkEnd::NotReproduced);
            assert_eq!((shrunk.calls, &shrunk.after), (1, &shrunk.before));
        }

        #[test]
        fn a_parse_cause_or_an_unknown_target_is_an_error() {
            let pool = KeyPool::new(1);
            let (_, mut differential, mut found) = found(&pool, &["m"]);
            let mut shrink = |found: &CauseCount| {
                shrink_path_cause(
                    &mut differential,
                    &profile(),
                    &pool,
                    FIRST_SEED,
                    found,
                    10,
                    &mut || false,
                )
            };
            found.cause.target = "nobody".into();
            assert!(shrink(&found).is_err());
            found.cause.target = "m".into();
            found.cause.op = MatrixOp::Parse;
            assert!(shrink(&found).is_err());
        }

        #[test]
        fn the_labels_of_a_chain_are_those_of_its_certificates_and_context() {
            let pool = KeyPool::new(1);
            let case = (0..200)
                .map(|n| generated(&profile(), &pool, n))
                .find(|c| !path_label_ids(c).is_empty())
                .expect("a labelled chain");
            let on_certs: Vec<&str> = case.labels.iter().flatten().map(|l| l.id).collect();
            assert!(path_label_ids(&case).iter().all(|id| {
                on_certs.contains(id) || case.context_labels.iter().any(|l| l.id == *id)
            }));
        }
    }
}
