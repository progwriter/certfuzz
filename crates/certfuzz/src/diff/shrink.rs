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
//! cause alone: the flags that this module shrinks (`accepts-must-reject`,
//! `rejects-benign`, `crash`, `timeout`, `resource`, `violation`) are
//! judged from the answer of one target. The path flags need the other
//! path targets and are not shrunk here.

use super::causes::{Cause, CauseCount};
use super::differential::{Differential, Driver};
use super::matrix::MatrixOp;
use crate::engine::{Budget, ShrinkBudget, Tail, TestCase, shrink};
use crate::pki::{Case, KeyPool, Profile};
use certfuzz_adapter::Handshake;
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
    let (mut counted, mut timed_out) = (0, false);
    let budget = ShrinkBudget {
        max_shrink_calls: calls,
        ..ShrinkBudget::default()
    };
    let shrunk = shrink(
        before.choices.clone(),
        &Budget::default(),
        budget,
        |tc: &mut TestCase| {
            // What the shrinker still asks after time is up, which it
            // does until it runs dry, is not work.
            counted += u64::from(!timed_out);
            let case = profile.generate(tc, pool).ok()?;
            if timed_out || out_of_time() {
                timed_out = true;
                return None;
            }
            let result = differential.run_case_on(pool, &case, &cause.target);
            cause
                .is_raised_by(&handshakes, &case, &result)
                .then(|| cause.clone())
        },
    );
    let end = if timed_out {
        ShrinkEnd::TimeUp
    } else if shrunk.origin.is_none() {
        ShrinkEnd::NotReproduced
    } else if shrunk.reached_fixed_point {
        ShrinkEnd::FixedPoint
    } else {
        ShrinkEnd::Budget
    };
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
        calls: counted,
        end,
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
}
