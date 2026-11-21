// SPDX-License-Identifier: Apache-2.0
//! The sequence shrinker: given a failing choice sequence, finds a smaller
//! one that fails the same way.
//!
//! Owns the order candidates are compared in, the passes that propose them,
//! the cache of what was tried, and the budgets. Must not contain anything
//! about what is being tested: the caller's closure replays a candidate and
//! says how, if at all, it fails.

use std::cmp::Ordering;
use std::collections::BTreeSet;

use super::choice::{Choice, Constraint};
use super::format::encode_binary;
use super::span::Span;
use super::test_case::{Budget, Tail, TestCase};

/// Block sizes the block passes try, largest first.
const BLOCK_SIZES: [usize; 4] = [8, 4, 2, 1];

/// How much work a shrink may do. There is no wall-clock limit here: the
/// runner adds one, and it may only stop a shrink, never change what a
/// candidate contains.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShrinkBudget {
    /// Most times the test closure is called, the first replay of the
    /// initial sequence included. Cache hits are free here.
    ///
    /// That first replay is how the origin of the failure is learned, so it
    /// is always made: with 0 the closure is still called once and the
    /// result is the input unchanged.
    pub max_shrink_calls: u64,
    /// Most consecutive candidates that find nothing smaller before giving
    /// up. A candidate counts whether it was replayed or answered from the
    /// cache, so a pass that proposes the same candidates forever still
    /// ends; only a candidate that becomes the new best resets the count.
    ///
    /// One count is shared by all passes and is not reset when a pass
    /// ends, so a pass that finds nothing for this long also ends the
    /// passes after it. The last sweep of a fixed point is all stalls, so
    /// this must exceed what one sweep over the sequence costs for the
    /// shrink to finish by reaching a fixed point rather than by running
    /// dry.
    pub max_stall: u64,
}

impl Default for ShrinkBudget {
    fn default() -> Self {
        Self {
            max_shrink_calls: 20_000,
            max_stall: 5_000,
        }
    }
}

/// What a shrink found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shrunk<O> {
    /// The smallest failing sequence found: the realized choices of its
    /// replay. Never larger than the input.
    pub choices: Vec<Choice>,
    /// The origin the failure keeps. `None` when the initial sequence did
    /// not fail on replay, in which case `choices` is the input unchanged.
    pub origin: Option<O>,
    /// Calls made to the test closure.
    pub calls: u64,
    /// Whether the shrink ended because a sweep of every pass changed
    /// nothing, as opposed to a budget running out (or nothing failing to
    /// begin with). Only then is `choices` a fixed point of the passes.
    pub reached_fixed_point: bool,
}

/// A replayed sequence with what the shrinker needs to know about it.
#[derive(Clone, Debug)]
struct Seq {
    choices: Vec<Choice>,
    constraints: Vec<Constraint>,
    spans: Vec<Span>,
}

/// Shortlex order on sequences: fewer choices first, then the first choice
/// that differs decides by [`Constraint::simplicity_cmp`]. `Less` is
/// simpler.
///
/// Choices are compared under `a`'s constraint at that position, or `b`'s
/// if `a`'s does not permit both. If neither does, the sequences are
/// reported `Equal`, so the shrinker never takes such a candidate as
/// smaller.
fn shortlex_cmp(a: &Seq, b: &Seq) -> Ordering {
    a.choices
        .len()
        .cmp(&b.choices.len())
        .then_with(|| compare_choices(a, b))
}

fn compare_choices(a: &Seq, b: &Seq) -> Ordering {
    for (i, (x, y)) in a.choices.iter().zip(&b.choices).enumerate() {
        if x == y {
            continue;
        }
        let order = [a.constraints.get(i), b.constraints.get(i)]
            .into_iter()
            .flatten()
            .find_map(|c| c.simplicity_cmp(x, y));
        return order.unwrap_or(Ordering::Equal);
    }
    Ordering::Equal
}

/// Replays `choices` under `limits`; a case that stopped early is not a
/// failure whatever the closure said.
fn replay<O>(
    test: &mut impl FnMut(&mut TestCase) -> Option<O>,
    choices: Vec<Choice>,
    limits: Budget,
) -> (Seq, Option<O>) {
    let mut tc = TestCase::replay(choices, Tail::Simplest, limits);
    let outcome = test(&mut tc);
    tc.finish();
    let outcome = if tc.stopped().is_some() {
        None
    } else {
        outcome
    };
    let seq = Seq {
        choices: tc.choices().to_vec(),
        constraints: tc.constraints().to_vec(),
        spans: tc.spans().to_vec(),
    };
    (seq, outcome)
}

/// Limits for replaying a candidate of a sequence like `seq`, within the
/// caller's `limits`.
///
/// A candidate with more choices than the best sequence is not smaller, so
/// it is cut off rather than run to the end. Bytes are not capped the same
/// way: shortlex compares the number of choices first, so a candidate with
/// fewer choices and more payload bytes is smaller, and a cap at the best
/// sequence's bytes would reject it.
fn limits_for(seq: &[Choice], limits: &Budget) -> Budget {
    Budget {
        max_choices: limits.max_choices.min(seq.len()),
        ..*limits
    }
}

/// Shrinks `initial`, a choice sequence on which `test` fails.
///
/// `test` replays the case it is given (draws from it, runs the property)
/// and returns the failure's origin, or `None` if the property held or the
/// generator stopped. The origin of the failure on `initial` is fixed: a
/// candidate only counts if it fails with an equal origin, so the shrinker
/// cannot slide from one bug to another.
///
/// Each candidate is replayed with [`Tail::Simplest`], and the sequence
/// that was actually drawn (shorter after punning) is what is compared and
/// kept. A candidate replaces the best only if it is strictly smaller in
/// shortlex order. Passes run until a sweep changes nothing or a budget
/// runs out; the result is a deterministic function of the inputs.
///
/// Every replay runs under `limits`, with `max_choices` lowered to the
/// length of the best sequence so far. `limits` should be what the case
/// that produced `initial` ran under, so that a candidate never needs more
/// than that case was allowed.
///
/// The test closure should not panic; catching a property's panic is the
/// runner's job.
pub fn shrink<O: Ord + Clone>(
    initial: Vec<Choice>,
    limits: &Budget,
    budget: ShrinkBudget,
    mut test: impl FnMut(&mut TestCase) -> Option<O>,
) -> Shrunk<O> {
    let (best, outcome) = replay(&mut test, initial.clone(), limits_for(&initial, limits));
    let Some(origin) = outcome else {
        return Shrunk {
            choices: initial,
            origin: None,
            calls: 1,
            reached_fixed_point: false,
        };
    };
    let mut cache = BTreeSet::new();
    cache.insert(encode_binary(&initial));
    cache.insert(encode_binary(&best.choices));
    let mut s = Shrinker {
        test,
        origin,
        best,
        cache,
        limits: *limits,
        budget,
        calls: 1,
        stall: 0,
    };
    loop {
        let before = s.best.choices.clone();
        s.delete_spans();
        s.delete_blocks();
        s.zero_choices();
        if s.best.choices == before || s.exhausted() {
            break;
        }
    }
    // A sweep that a budget cut short proves nothing, even if it changed
    // nothing before the cut.
    let exhausted = s.exhausted();
    Shrunk {
        choices: s.best.choices,
        origin: Some(s.origin),
        calls: s.calls,
        reached_fixed_point: !exhausted,
    }
}

struct Shrinker<O, F> {
    test: F,
    origin: O,
    best: Seq,
    /// Binary forms of every sequence tried or realized, so a candidate is
    /// never run twice. Keyed on the encoding, not the choices, so the key
    /// is the same bytes a corpus would store.
    cache: BTreeSet<Vec<u8>>,
    limits: Budget,
    budget: ShrinkBudget,
    calls: u64,
    stall: u64,
}

impl<O: Ord + Clone, F: FnMut(&mut TestCase) -> Option<O>> Shrinker<O, F> {
    fn exhausted(&self) -> bool {
        self.calls >= self.budget.max_shrink_calls || self.stall >= self.budget.max_stall
    }

    /// Replays `candidate`; makes it the best if it fails with the same
    /// origin and is strictly smaller. Returns whether it did.
    fn try_candidate(&mut self, candidate: Vec<Choice>) -> bool {
        if self.exhausted() {
            return false;
        }
        // Answered without a call, but still a candidate that found
        // nothing: counting it is what makes a pass that cycles through
        // cached candidates end.
        if candidate == self.best.choices || !self.cache.insert(encode_binary(&candidate)) {
            self.stall += 1;
            return false;
        }
        let limits = limits_for(&self.best.choices, &self.limits);
        let (seq, outcome) = replay(&mut self.test, candidate, limits);
        self.calls += 1;
        self.cache.insert(encode_binary(&seq.choices));
        let same_failure = outcome.is_some_and(|o| o.cmp(&self.origin) == Ordering::Equal);
        if same_failure && shortlex_cmp(&seq, &self.best) == Ordering::Less {
            self.best = seq;
            self.stall = 0;
            true
        } else {
            self.stall += 1;
            false
        }
    }

    /// The best sequence with `start..end` replaced by `with`.
    fn spliced(&self, start: usize, end: usize, with: &[Choice]) -> Option<Vec<Choice>> {
        if start > end {
            return None;
        }
        let head = self.best.choices.get(..start)?;
        let tail = self.best.choices.get(end..)?;
        let mut out = Vec::with_capacity(head.len() + with.len() + tail.len());
        out.extend_from_slice(head);
        out.extend_from_slice(with);
        out.extend_from_slice(tail);
        Some(out)
    }

    fn try_splice(&mut self, start: usize, end: usize, with: &[Choice]) -> bool {
        self.spliced(start, end, with)
            .is_some_and(|c| self.try_candidate(c))
    }

    /// The simplest choices for the positions `start..end`.
    fn simplest(&self, start: usize, end: usize) -> Vec<Choice> {
        self.best
            .constraints
            .get(start..end)
            .unwrap_or_default()
            .iter()
            .map(Constraint::simplest)
            .collect()
    }

    /// Pass 1: for each span, outermost first, delete its choices, or
    /// failing that replace them with the simplest ones.
    fn delete_spans(&mut self) {
        let mut i = 0;
        while let Some(span) = self.best.spans.get(i).copied() {
            if self.exhausted() {
                return;
            }
            let improved = span.end > span.start
                && (self.try_splice(span.start, span.end, &[])
                    || self.try_splice(span.start, span.end, &self.simplest(span.start, span.end)));
            if !improved {
                i += 1;
            }
        }
    }

    /// Pass 2: delete blocks of 8, 4, 2 and 1 consecutive choices, walking
    /// back from the end. After a deletion the next block tried ends where
    /// the deleted one began, so a run of deletable blocks goes quickly.
    fn delete_blocks(&mut self) {
        for size in BLOCK_SIZES {
            let mut end = self.best.choices.len();
            while let Some(start) = end.checked_sub(size) {
                if self.exhausted() {
                    return;
                }
                end = if self.try_splice(start, end, &[]) {
                    start.min(self.best.choices.len())
                } else {
                    end - 1
                };
            }
        }
    }

    /// Pass 5: set runs of 8, 4, 2 and 1 consecutive choices to their
    /// simplest values.
    fn zero_choices(&mut self) {
        for size in BLOCK_SIZES {
            let mut start = 0;
            while start + size <= self.best.choices.len() {
                if self.exhausted() {
                    return;
                }
                let end = start + size;
                self.try_splice(start, end, &self.simplest(start, end));
                start += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Stop;
    use crate::engine::generator::{Generator, integers, vec};

    fn int(min: u64, max: u64) -> Constraint {
        Constraint::Integer {
            min,
            max,
            shrink_towards: min,
        }
    }

    fn seq(choices: &[u64], constraint: Constraint) -> Seq {
        Seq {
            choices: choices.iter().map(|&v| Choice::Integer(v)).collect(),
            constraints: vec![constraint; choices.len()],
            spans: Vec::new(),
        }
    }

    fn ints(values: &[u64]) -> Vec<Choice> {
        values.iter().map(|&v| Choice::Integer(v)).collect()
    }

    #[test]
    fn shortlex_prefers_fewer_choices_whatever_their_values() {
        let c = int(0, 100);
        assert_eq!(
            shortlex_cmp(&seq(&[99], c), &seq(&[0, 0], c)),
            Ordering::Less
        );
        assert_eq!(
            shortlex_cmp(&seq(&[0, 0], c), &seq(&[99], c)),
            Ordering::Greater
        );
    }

    #[test]
    fn shortlex_breaks_ties_at_the_first_difference_by_simplicity() {
        let c = int(0, 100);
        assert_eq!(
            shortlex_cmp(&seq(&[1, 90], c), &seq(&[2, 0], c)),
            Ordering::Less
        );
        assert_eq!(
            shortlex_cmp(&seq(&[1, 5], c), &seq(&[1, 4], c)),
            Ordering::Greater
        );
        assert_eq!(
            shortlex_cmp(&seq(&[3, 5], c), &seq(&[3, 5], c)),
            Ordering::Equal
        );
    }

    #[test]
    fn shortlex_uses_each_choices_own_simplicity_not_numeric_order() {
        let towards_50 = Constraint::Integer {
            min: 0,
            max: 100,
            shrink_towards: 50,
        };
        assert_eq!(
            shortlex_cmp(&seq(&[49], towards_50), &seq(&[10], towards_50)),
            Ordering::Less
        );
        // Ties at equal distance go to the value below.
        assert_eq!(
            shortlex_cmp(&seq(&[49], towards_50), &seq(&[51], towards_50)),
            Ordering::Less
        );
    }

    #[test]
    fn shortlex_orders_booleans_and_bytes() {
        let b = |v: bool| Seq {
            choices: vec![Choice::Boolean(v)],
            constraints: vec![Constraint::Boolean {
                p_true: crate::engine::Probability::HALF,
            }],
            spans: Vec::new(),
        };
        assert_eq!(shortlex_cmp(&b(false), &b(true)), Ordering::Less);
        let y = |v: &[u8]| Seq {
            choices: vec![Choice::Bytes(v.to_vec())],
            constraints: vec![Constraint::Bytes {
                min_len: 0,
                max_len: 8,
            }],
            spans: Vec::new(),
        };
        assert_eq!(shortlex_cmp(&y(&[9]), &y(&[0, 0])), Ordering::Less);
        assert_eq!(shortlex_cmp(&y(&[1, 2]), &y(&[1, 3])), Ordering::Less);
    }

    #[test]
    fn shortlex_never_calls_incomparable_sequences_smaller() {
        let a = seq(&[1], int(0, 100));
        let b = Seq {
            choices: vec![Choice::Boolean(false)],
            constraints: vec![Constraint::Boolean {
                p_true: crate::engine::Probability::HALF,
            }],
            spans: Vec::new(),
        };
        assert_eq!(shortlex_cmp(&a, &b), Ordering::Equal);
        assert_eq!(shortlex_cmp(&b, &a), Ordering::Equal);
    }

    type Origin = u8;

    /// The one place the tests call `shrink` with a closure, so a change to
    /// its signature touches this function rather than every test.
    fn shrink_with<O: Ord + Clone>(
        initial: Vec<Choice>,
        budget: ShrinkBudget,
        test: impl FnMut(&mut TestCase) -> Option<O>,
    ) -> Shrunk<O> {
        shrink(initial, &Budget::default(), budget, test)
    }

    /// The limits a candidate of `choices` is replayed under.
    fn limits_of(choices: &[Choice]) -> Budget {
        limits_for(choices, &Budget::default())
    }

    fn run<T>(
        initial: Vec<Choice>,
        budget: ShrinkBudget,
        g: &impl Generator<T>,
        failure: impl Fn(&T) -> Option<Origin>,
    ) -> Shrunk<Origin> {
        shrink_with(initial, budget, |tc| failure(&g.draw(tc).ok()?))
    }

    /// Three integers, with no draws in between that depend on how many.
    fn three(tc: &mut TestCase) -> Result<Vec<u64>, Stop> {
        (0..3).map(|_| tc.draw_integer(0, 9, 0)).collect()
    }

    fn flags(values: &[Option<u64>]) -> Vec<Choice> {
        let mut out = Vec::new();
        for v in values {
            out.push(Choice::Boolean(true));
            out.extend(v.map(Choice::Integer));
        }
        out.push(Choice::Boolean(false));
        out
    }

    #[test]
    fn deletes_the_elements_a_failure_does_not_need() {
        let g = vec(0..=10, integers(0..=9));
        let initial = flags(&[Some(3), Some(7), Some(2), Some(8), Some(1)]);
        let out = run(initial, ShrinkBudget::default(), &g, |v| {
            v.contains(&7).then_some(0)
        });
        assert_eq!(out.origin, Some(0));
        assert_eq!(out.choices, flags(&[Some(7)]));
    }

    #[test]
    fn a_sequence_that_does_not_fail_comes_back_unchanged() {
        let g = vec(0..=10, integers(0..=9));
        let initial = flags(&[Some(3), Some(2)]);
        let out = run(initial.clone(), ShrinkBudget::default(), &g, |_| None);
        assert_eq!(out.origin, None);
        assert_eq!(out.choices, initial);
        assert_eq!(out.calls, 1);
    }

    #[test]
    fn a_failure_that_needs_more_choices_than_given_is_not_reproduced() {
        let out = run(ints(&[1, 2]), ShrinkBudget::default(), &three, |_| Some(0));
        assert_eq!(out.origin, None);
        assert_eq!(out.choices, ints(&[1, 2]));
    }

    #[test]
    fn stops_after_max_shrink_calls() {
        let g = vec(0..=10, integers(0..=9));
        let initial = flags(&[Some(3), Some(7), Some(2), Some(8), Some(1)]);
        let budget = ShrinkBudget {
            max_shrink_calls: 4,
            ..ShrinkBudget::default()
        };
        let mut seen = 0;
        let out = shrink_with(initial.clone(), budget, |tc| {
            seen += 1;
            g.draw(tc).ok()?.contains(&7).then_some(0)
        });
        assert_eq!((out.calls, seen), (4, 4));
        assert!(out.choices.len() <= initial.len());
        assert_eq!(out.origin, Some(0));
    }

    #[test]
    fn stops_after_max_stall_calls_without_progress() {
        let g = vec(0..=10, integers(0..=9));
        // Nothing can be removed from a minimal sequence, so every call is a stall.
        let initial = flags(&[Some(7)]);
        let budget = ShrinkBudget {
            max_stall: 3,
            ..ShrinkBudget::default()
        };
        let out = run(initial.clone(), budget, &g, |v| v.contains(&7).then_some(0));
        // Candidates answered from the cache stall too, so fewer than
        // `max_stall` of them may have been replayed.
        assert!((2..=4).contains(&out.calls), "{}", out.calls);
        assert_eq!(out.choices, initial);
    }

    #[test]
    fn candidates_answered_from_the_cache_count_as_stalls() {
        let g = vec(0..=10, integers(0..=9));
        let mut s = shrinker(flags(&[Some(7)]), |tc| {
            g.draw(tc).ok()?.contains(&7).then_some(0)
        });
        s.budget.max_stall = 3;
        let calls = s.calls;
        // The best sequence itself, then one tried twice: no replays.
        for _ in 0..3 {
            assert!(!s.try_candidate(flags(&[Some(7)])));
        }
        assert!(s.exhausted());
        assert_eq!(s.calls, calls);
    }

    #[test]
    fn reports_whether_the_shrink_ended_at_a_fixed_point() {
        let g = vec(0..=10, integers(0..=9));
        let initial = flags(&[Some(3), Some(7), Some(2), Some(8), Some(1)]);
        let has_7 = |v: &Vec<u64>| v.contains(&7).then_some(0);
        let done = run(initial.clone(), ShrinkBudget::default(), &g, has_7);
        assert!(done.reached_fixed_point);
        let cut = ShrinkBudget {
            max_shrink_calls: 4,
            ..ShrinkBudget::default()
        };
        assert!(!run(initial.clone(), cut, &g, has_7).reached_fixed_point);
        let unfailing = run(initial, ShrinkBudget::default(), &g, |_| None);
        assert!(!unfailing.reached_fixed_point);
    }

    #[test]
    fn zero_shrink_calls_still_replays_the_input_once() {
        let g = vec(0..=10, integers(0..=9));
        let initial = flags(&[Some(3), Some(7)]);
        let budget = ShrinkBudget {
            max_shrink_calls: 0,
            ..ShrinkBudget::default()
        };
        let out = run(initial.clone(), budget, &g, |v| v.contains(&7).then_some(0));
        assert_eq!((out.calls, out.origin), (1, Some(0)));
        assert_eq!(out.choices, initial);
    }

    /// A first choice that picks between two shapes: two byte strings of up
    /// to 4 bytes, or one of exactly 4.
    fn two_shapes(tc: &mut TestCase) -> Option<u8> {
        if tc.draw_boolean(crate::engine::Probability::HALF).ok()? {
            tc.draw_bytes(0, 4).ok()?;
            tc.draw_bytes(0, 4).ok()?;
        } else {
            tc.draw_bytes(4, 4).ok()?;
        }
        Some(0)
    }

    #[test]
    fn a_candidate_with_fewer_choices_may_have_more_bytes() {
        // Dropping to the second shape replaces two short strings with one
        // longer one: one choice fewer, more bytes, so smaller.
        let initial = vec![
            Choice::Boolean(true),
            Choice::Bytes(vec![1]),
            Choice::Bytes(vec![1]),
        ];
        let out = shrink_with(initial, ShrinkBudget::default(), two_shapes);
        assert_eq!(
            out.choices,
            vec![Choice::Boolean(false), Choice::Bytes(vec![0; 4])]
        );
    }

    #[test]
    fn the_callers_byte_budget_bounds_every_candidate() {
        let initial = vec![
            Choice::Boolean(true),
            Choice::Bytes(vec![1]),
            Choice::Bytes(vec![1]),
        ];
        let limits = Budget {
            max_bytes: 3,
            ..Budget::default()
        };
        let out = shrink(initial, &limits, ShrinkBudget::default(), two_shapes);
        // The four-byte shape does not fit, so it stays in the first.
        assert_eq!(out.origin, Some(0));
        assert_eq!(out.choices.first(), Some(&Choice::Boolean(true)));
    }

    #[test]
    fn the_callers_choice_budget_caps_the_replay_of_the_input() {
        let limits = Budget {
            max_choices: 2,
            ..Budget::default()
        };
        let out = shrink(
            ints(&[1, 2, 3]),
            &limits,
            ShrinkBudget::default(),
            |tc: &mut TestCase| {
                for _ in 0..3 {
                    tc.draw_integer(0, 9, 0).ok()?;
                }
                Some(0)
            },
        );
        assert_eq!(out.origin, None);
    }

    fn shrinker(
        initial: Vec<Choice>,
        test: impl FnMut(&mut TestCase) -> Option<Origin>,
    ) -> Shrinker<Origin, impl FnMut(&mut TestCase) -> Option<Origin>> {
        let mut test = test;
        let (best, outcome) = replay(&mut test, initial.clone(), limits_of(&initial));
        Shrinker {
            test,
            origin: outcome.expect("the initial sequence fails"),
            best,
            cache: BTreeSet::new(),
            limits: Budget::default(),
            budget: ShrinkBudget::default(),
            calls: 1,
            stall: 0,
        }
    }

    #[test]
    fn a_candidate_is_never_run_twice() {
        let g = vec(0..=10, integers(0..=9));
        let runs = std::cell::Cell::new(0);
        let mut s = shrinker(flags(&[Some(7), Some(7)]), |tc| {
            runs.set(runs.get() + 1);
            g.draw(tc).ok()?.contains(&7).then_some(0)
        });
        let candidate = flags(&[Some(7)]);
        assert!(s.try_candidate(candidate.clone()));
        let after_first = s.calls;
        assert!(!s.try_candidate(candidate));
        // The sequence that was realized is cached too.
        assert!(!s.try_candidate(flags(&[Some(7)])));
        assert_eq!(s.calls, after_first);
        assert_eq!(runs.get(), 2);
    }

    #[test]
    fn a_larger_or_equal_candidate_is_not_taken_even_if_it_fails() {
        let g = vec(0..=10, integers(0..=9));
        let mut s = shrinker(flags(&[Some(7)]), |tc| {
            g.draw(tc).ok()?.contains(&7).then_some(0)
        });
        assert!(!s.try_candidate(flags(&[Some(7), Some(7)])));
        assert!(!s.try_candidate(flags(&[Some(0), Some(7)])));
        assert_eq!(s.best.choices, flags(&[Some(7)]));
    }

    #[test]
    fn a_candidate_with_another_origin_is_not_taken() {
        let g = vec(0..=10, integers(0..=9));
        let mut s = shrinker(flags(&[Some(7), Some(1)]), |tc| {
            let v = g.draw(tc).ok()?;
            if v.contains(&7) {
                Some(1)
            } else if v.contains(&1) {
                Some(2)
            } else {
                None
            }
        });
        assert!(!s.try_candidate(flags(&[Some(1)])));
        assert!(s.try_candidate(flags(&[Some(7)])));
    }

    #[test]
    fn delete_blocks_removes_a_run_that_spans_several_elements() {
        let g = vec(0..=20, integers(0..=9));
        let values: Vec<Option<u64>> = [7].into_iter().chain([1; 12]).map(Some).collect();
        let mut s = shrinker(flags(&values), |tc| {
            g.draw(tc).ok()?.contains(&7).then_some(0)
        });
        s.delete_blocks();
        assert_eq!(s.best.choices, flags(&[Some(7)]));
    }

    #[test]
    fn zero_choices_zeroes_what_the_failure_ignores() {
        let mut s = shrinker(ints(&[4, 7, 5]), |tc| {
            three(tc).ok()?.contains(&7).then_some(0)
        });
        s.zero_choices();
        assert_eq!(s.best.choices, ints(&[0, 7, 0]));
    }
}
