// SPDX-License-Identifier: Apache-2.0
//! The sequence shrinker: given a failing choice sequence, finds a smaller
//! one that fails the same way.
//!
//! Owns the order candidates are compared in, the passes that propose them,
//! the cache of what was tried, and the budgets. Must not contain anything
//! about what is being tested: the caller's closure replays a candidate and
//! says how, if at all, it fails.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use super::choice::{Choice, Constraint};
use super::format::encode_binary;
use super::generator::{ONE_OF, WEIGHTED};
use super::span::Span;
use super::test_case::{Budget, Tail, TestCase, kth_simplest};

/// Block sizes the block passes try, largest first.
const BLOCK_SIZES: [usize; 4] = [8, 4, 2, 1];

/// How many integers after one `lower_pairs` pairs it with.
const PAIR_WINDOW: usize = 3;

/// How many lower indices `lower_alternatives` tries for a `one_of`.
const MAX_ALTERNATIVES: usize = 32;

/// How much work a shrink may do. There is no wall-clock limit, here or in
/// the runner: a time limit would make the result depend on the machine, so
/// the limits are counts of calls.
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

/// Position of `value` in the simplicity order of the integers in
/// `min..=max` that shrink towards `towards`: distance from the target,
/// ties below first. `None` if `value` is outside the range.
///
/// This is the order of [`Constraint::simplicity_cmp`], computed directly
/// so a binary search can bisect the order instead of the value.
fn integer_rank(min: u64, max: u64, towards: u64, value: u64) -> Option<u64> {
    if value < min || value > max {
        return None;
    }
    let target = towards.clamp(min, max);
    let (below, above) = (target - min, max - target);
    let reach = u128::from(below.min(above));
    let d = u128::from(value.abs_diff(target));
    let rank = if d == 0 {
        0
    } else if d <= reach {
        // Both sides still have values at this distance: below, then above.
        2 * d - u128::from(value < target)
    } else {
        // Only the longer side is left.
        reach + d
    };
    u64::try_from(rank).ok()
}

/// The inverse of [`integer_rank`]: the `k`th simplest integer, `None` once
/// `k` is past the range.
fn kth_simplest_integer(min: u64, max: u64, towards: u64, k: u64) -> Option<u64> {
    (k <= max.checked_sub(min)?).then(|| kth_simplest(min, max, towards, k))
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
        probes: BTreeMap::new(),
        limits: *limits,
        budget,
        calls: 1,
        stall: 0,
    };
    loop {
        let before = s.best.choices.clone();
        s.delete_spans();
        s.pass_to_descendant();
        s.delete_blocks();
        s.zero_choices();
        s.minimize_choices();
        s.minimize_duplicates();
        s.lower_pairs();
        s.reorder_spans();
        s.shrink_bytes();
        s.lower_alternatives();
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

/// The choices that the alternative picked by a probe replay drew, pick
/// included, if the replay has a span for it.
fn redrawn_choices(seq: &Seq, span: Span) -> Option<Vec<Choice>> {
    seq.spans
        .iter()
        .find(|s| s.start == span.start && s.label == span.label)
        .and_then(|s| seq.choices.get(span.start..s.end))
        .map(<[Choice]>::to_vec)
}

struct Shrinker<O, F> {
    test: F,
    origin: O,
    best: Seq,
    /// Binary forms of every sequence tried or realized, so a candidate is
    /// never run twice. Keyed on the encoding, not the choices, so the key
    /// is the same bytes a corpus would store.
    cache: BTreeSet<Vec<u8>>,
    /// What `lower_alternatives` learned from each probe, keyed on its
    /// binary form: the alternative's own choices, if the probe had one.
    probes: BTreeMap<Vec<u8>, Option<Vec<Choice>>>,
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
        self.run_candidate(candidate)
            .is_some_and(|(_, improved)| improved)
    }

    /// Like [`try_candidate`](Self::try_candidate), but also returns the
    /// sequence the replay realized, whether or not it was taken. `None`
    /// if nothing was replayed (a budget is spent, or the candidate was
    /// seen before).
    fn run_candidate(&mut self, candidate: Vec<Choice>) -> Option<(Seq, bool)> {
        if self.exhausted() {
            return None;
        }
        // Answered without a call, but still a candidate that found
        // nothing: counting it is what makes a pass that cycles through
        // cached candidates end.
        if candidate == self.best.choices || !self.cache.insert(encode_binary(&candidate)) {
            self.stall += 1;
            return None;
        }
        let limits = limits_for(&self.best.choices, &self.limits);
        let (seq, outcome) = replay(&mut self.test, candidate, limits);
        self.calls += 1;
        self.cache.insert(encode_binary(&seq.choices));
        let same_failure = outcome.is_some_and(|o| o.cmp(&self.origin) == Ordering::Equal);
        let improved = same_failure && shortlex_cmp(&seq, &self.best) == Ordering::Less;
        if improved {
            self.best = seq.clone();
            self.stall = 0;
        } else {
            self.stall += 1;
        }
        Some((seq, improved))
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
                    || self.delete_and_lower(span)
                    || self.try_splice(span.start, span.end, &self.simplest(span.start, span.end)));
            if !improved {
                i += 1;
            }
        }
    }

    /// Deletes `span` and lowers by one step the integer drawn just before
    /// the span that holds it.
    ///
    /// That integer is how many elements the holder draws when a generator
    /// draws a count and then that many items (`bind` over a length). With
    /// the count unchanged the deleted item is redrawn as a simplest
    /// value, so deleting alone makes no progress and the two have to move
    /// together.
    fn delete_and_lower(&mut self, span: Span) -> bool {
        let Some(at) = span
            .parent
            .and_then(|p| self.best.spans.get(p))
            .and_then(|p| p.start.checked_sub(1))
            .filter(|&at| at < span.start)
        else {
            return false;
        };
        let (
            Some(Choice::Integer(v)),
            Some(&Constraint::Integer {
                min,
                max,
                shrink_towards,
            }),
        ) = (self.best.choices.get(at), self.best.constraints.get(at))
        else {
            return false;
        };
        let Some(lower) = integer_rank(min, max, shrink_towards, *v)
            .and_then(|rank| rank.checked_sub(1))
            .and_then(|k| kth_simplest_integer(min, max, shrink_towards, k))
        else {
            return false;
        };
        let Some(mut candidate) = self.spliced(span.start, span.end, &[]) else {
            return false;
        };
        if let Some(slot) = candidate.get_mut(at) {
            *slot = Choice::Integer(lower);
        }
        self.try_candidate(candidate)
    }

    /// Pass 3: replace a span with a span of the same label nested inside
    /// it (a tree with one of its subtrees), trying the smallest first.
    fn pass_to_descendant(&mut self) {
        let mut i = 0;
        while let Some(span) = self.best.spans.get(i).copied() {
            if self.exhausted() {
                return;
            }
            // Spans are recorded in the order they open, so the ones nested
            // in span `i` follow it directly, and the first span that is
            // not deeper than it ends them.
            let mut inner: Vec<Span> = self
                .best
                .spans
                .iter()
                .skip(i + 1)
                .take_while(|d| d.depth > span.depth)
                .filter(|d| d.label == span.label)
                .copied()
                .collect();
            inner.sort_by_key(|d| d.end - d.start);
            let improved = inner.iter().any(|d| {
                self.best
                    .choices
                    .get(d.start..d.end)
                    .map(<[Choice]>::to_vec)
                    .is_some_and(|with| self.try_splice(span.start, span.end, &with))
            });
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

    /// Pass 4: move each choice towards its simplest value.
    fn minimize_choices(&mut self) {
        let mut i = 0;
        while i < self.best.choices.len() {
            if self.exhausted() {
                return;
            }
            match (self.best.choices.get(i), self.best.constraints.get(i)) {
                (Some(Choice::Integer(_)), Some(&Constraint::Integer { .. })) => {
                    self.minimize_integer(i);
                }
                (Some(Choice::Boolean(true)), _) => {
                    self.try_splice(i, i + 1, &[Choice::Boolean(false)]);
                }
                _ => {}
            }
            i += 1;
        }
    }

    /// Pass 9: shrink each byte string (see [`minimize_bytes`](Self::minimize_bytes)).
    fn shrink_bytes(&mut self) {
        let mut i = 0;
        while i < self.best.choices.len() {
            if self.exhausted() {
                return;
            }
            if let (Some(Choice::Bytes(_)), Some(&Constraint::Bytes { .. })) =
                (self.best.choices.get(i), self.best.constraints.get(i))
            {
                self.minimize_bytes(i);
            }
            i += 1;
        }
    }

    /// Pass 6: lower integers that are equal and drawn under the same
    /// constraint together, for failures that need them to stay equal and
    /// that lowering either alone would break.
    ///
    /// Only integers that share one constraint are grouped, so the exact
    /// minimum is reached only for those; a failure that ties integers of
    /// different constraints can stop at a local minimum.
    fn minimize_duplicates(&mut self) {
        let mut tried = BTreeSet::new();
        loop {
            // The groups are found again after every success, since the
            // sequence they index into has changed.
            let Some((value, at)) = self
                .duplicate_groups()
                .into_iter()
                .find(|(v, at)| at.len() >= 2 && !tried.contains(&(*v, at.clone())))
            else {
                return;
            };
            tried.insert((value, at.clone()));
            if self.exhausted() {
                return;
            }
            self.lower_together(&at);
        }
    }

    /// Integer choices grouped by value and constraint: the value and the
    /// indices, in order of first appearance.
    fn duplicate_groups(&self) -> Vec<(u64, Vec<usize>)> {
        let mut groups: Vec<(Constraint, u64, Vec<usize>)> = Vec::new();
        for (i, (c, k)) in self
            .best
            .choices
            .iter()
            .zip(&self.best.constraints)
            .enumerate()
        {
            let (Choice::Integer(v), Constraint::Integer { .. }) = (c, k) else {
                continue;
            };
            match groups.iter_mut().find(|(gk, gv, _)| gk == k && gv == v) {
                Some((_, _, at)) => at.push(i),
                None => groups.push((*k, *v, vec![i])),
            }
        }
        groups.into_iter().map(|(_, v, at)| (v, at)).collect()
    }

    /// Moves the equal integers at `at` towards their target together:
    /// all the way, then by bisecting the distance.
    fn lower_together(&mut self, at: &[usize]) {
        let Some(&first) = at.first() else {
            return;
        };
        let Some(
            &original @ Constraint::Integer {
                min,
                max,
                shrink_towards,
            },
        ) = self.best.constraints.get(first)
        else {
            return;
        };
        let target = shrink_towards.clamp(min, max);
        let set_all = |s: &mut Self, value: u64| {
            let mut candidate = s.best.choices.clone();
            for &i in at {
                if let Some(slot) = candidate.get_mut(i) {
                    *slot = Choice::Integer(value);
                }
            }
            s.try_candidate(candidate)
        };
        if set_all(self, target) {
            return;
        }
        // The largest distance known not to fail.
        let mut lo = 0;
        while !self.exhausted() {
            // The group is only the group while it still holds one value.
            let Some(v) = self.integer_at(first, &original) else {
                return;
            };
            if at
                .iter()
                .any(|&i| self.best.choices.get(i) != Some(&Choice::Integer(v)))
            {
                return;
            }
            let hi = v.abs_diff(target);
            if hi <= lo + 1 {
                return;
            }
            let mid = lo + (hi - lo) / 2;
            let value = if v > target {
                target + mid
            } else {
                target - mid
            };
            if !set_all(self, value) {
                lo = mid;
            }
        }
    }

    /// Pass 7: move value from an integer to a later one, so that a failure
    /// that depends on a sum can collect it in one place, where the other
    /// is left at its simplest and can be deleted.
    ///
    /// A shift keeps the sum of the two raw values, so it reaches the exact
    /// minimum of a failure that depends on a sum only for integers that
    /// share one constraint (the elements of one vector, say). With mixed
    /// constraints the sum the failure sees is not the sum shifted, and the
    /// result can be a local minimum such as `[1, 500, 500]`.
    fn lower_pairs(&mut self) {
        let mut i = 0;
        while i < self.best.choices.len() {
            if self.exhausted() {
                return;
            }
            let later: Vec<usize> = (i + 1..self.best.choices.len())
                .filter(|&j| self.is_integer(j))
                .take(PAIR_WINDOW)
                .collect();
            let improved = self.is_integer(i) && later.iter().any(|&j| self.shift(i, j));
            if !improved {
                i += 1;
            }
        }
    }

    fn is_integer(&self, i: usize) -> bool {
        matches!(
            (self.best.choices.get(i), self.best.constraints.get(i)),
            (Some(Choice::Integer(_)), Some(Constraint::Integer { .. }))
        )
    }

    /// Takes as much as the failure allows from the integer at `i`, towards
    /// its target, and gives it to the one at `j`: a value above the target
    /// goes down and `j` goes up, a value below it goes up and `j` goes
    /// down, so the sum of the two is kept. `j` stays in its own range.
    /// Tries all of it, then bisects the amount. Returns whether anything
    /// was taken.
    fn shift(&mut self, i: usize, j: usize) -> bool {
        let (
            Some(&Choice::Integer(a)),
            Some(&Choice::Integer(b)),
            Some(&Constraint::Integer {
                min: min_a,
                max: max_a,
                shrink_towards: towards_a,
            }),
            Some(&Constraint::Integer {
                min: min_b,
                max: max_b,
                ..
            }),
        ) = (
            self.best.choices.get(i),
            self.best.choices.get(j),
            self.best.constraints.get(i),
            self.best.constraints.get(j),
        )
        else {
            return false;
        };
        let target = towards_a.clamp(min_a, max_a);
        let down = a > target;
        let most = if down {
            (a - target).min(max_b.saturating_sub(b))
        } else {
            (target - a).min(b.saturating_sub(min_b))
        };
        let moved = |s: &mut Self, amount: u64| {
            let mut candidate = s.best.choices.clone();
            let (new_a, new_b) = if down {
                (a - amount, b + amount)
            } else {
                (a + amount, b - amount)
            };
            if let Some(slot) = candidate.get_mut(i) {
                *slot = Choice::Integer(new_a);
            }
            if let Some(slot) = candidate.get_mut(j) {
                *slot = Choice::Integer(new_b);
            }
            s.try_candidate(candidate)
        };
        if most == 0 {
            return false;
        }
        if moved(self, most) {
            return true;
        }
        // `lo` is an amount that was taken (0 at first), `hi` one that was
        // not; the amounts are relative to the sequence as it was when the
        // search began, and every one is checked by a replay.
        let (mut lo, mut hi) = (0, most);
        while hi - lo > 1 && !self.exhausted() {
            let mid = lo + (hi - lo) / 2;
            if moved(self, mid) {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        lo > 0
    }

    /// Pass 8: put sibling spans of one kind in order, simplest first, by
    /// swapping neighbours that are the wrong way round.
    fn reorder_spans(&mut self) {
        while !self.exhausted() && self.swap_one_pair() {}
    }

    /// Tries the swaps of neighbouring same-label siblings in turn, and
    /// returns after the first that is taken.
    fn swap_one_pair(&mut self) -> bool {
        for (x, y) in self.sibling_pairs() {
            if self.exhausted() {
                return false;
            }
            let (Some(first), Some(second)) = (
                self.best.choices.get(x.start..x.end),
                self.best.choices.get(y.start..y.end),
            ) else {
                continue;
            };
            // The swap changes the sequence first where the two runs first
            // differ, and the sequence is compared there, so only a swap
            // that puts the simpler choice at that position can be
            // smaller. Runs of different lengths that agree as far as the
            // shorter goes differ further on, which the replay decides.
            let order = self.run_cmp(y.start..y.end, x.start..x.end);
            if order == Ordering::Greater || (order == Ordering::Equal && first == second) {
                continue;
            }
            let (first, second) = (first.to_vec(), second.to_vec());
            let Some(middle) = self.best.choices.get(x.end..y.start) else {
                continue;
            };
            let mut candidate = Vec::new();
            candidate.extend_from_slice(self.best.choices.get(..x.start).unwrap_or_default());
            candidate.extend(second);
            candidate.extend_from_slice(middle);
            candidate.extend(first);
            candidate.extend_from_slice(self.best.choices.get(y.end..).unwrap_or_default());
            if self.try_candidate(candidate) {
                return true;
            }
        }
        false
    }

    /// Each pair of spans that follow one another among the spans with one
    /// parent and one label, in order, without overlapping.
    fn sibling_pairs(&self) -> Vec<(Span, Span)> {
        let mut pairs = Vec::new();
        for (i, x) in self.best.spans.iter().enumerate() {
            // A discarded span is an attempt that was thrown away (the
            // "more?" that ends a vector, say), not an element to order.
            let live = |s: &Span| s.end > s.start && !s.discarded;
            if !live(x) {
                continue;
            }
            let next = self
                .best
                .spans
                .iter()
                .skip(i + 1)
                .find(|y| y.parent == x.parent && y.label == x.label && live(y));
            if let Some(y) = next.filter(|y| y.start >= x.end) {
                pairs.push((*x, *y));
            }
        }
        pairs
    }

    /// Order of two runs of the best sequence, position by position as a
    /// whole sequence is compared, by the constraint each choice was drawn
    /// under. `Equal` if they agree over the length of the shorter. The
    /// length is not compared: a run is not a sequence, and a longer run
    /// that starts simpler makes the sequence it is in simpler.
    fn run_cmp(&self, a: std::ops::Range<usize>, b: std::ops::Range<usize>) -> Ordering {
        for (p, q) in a.zip(b) {
            let (Some(x), Some(y)) = (self.best.choices.get(p), self.best.choices.get(q)) else {
                break;
            };
            if x != y {
                return [p, q]
                    .iter()
                    .filter_map(|&at| self.best.constraints.get(at))
                    .find_map(|c| c.simplicity_cmp(x, y))
                    .unwrap_or(Ordering::Equal);
            }
        }
        Ordering::Equal
    }

    /// Pass 10: for a `one_of` or `weighted`, try a lower alternative, with
    /// the choices that followed redrawn for it.
    ///
    /// Lowering the pick alone leaves the old alternative's choices behind,
    /// and the new one reads them as its own and the draws after it read
    /// what is left, shifted. So each pick is also tried with the new
    /// alternative's choices drawn fresh (as the simplest ones) and the
    /// rest of the sequence put back after them.
    ///
    /// A `weighted` pick is a point in the weights' sum; its alternatives'
    /// ranges are known to the generator and not to the shrinker, so
    /// the points tried are 0 and then steps that halve the distance to the
    /// current point, one of which lands in each earlier range that is
    /// wider than the gap it leaves.
    fn lower_alternatives(&mut self) {
        let mut i = 0;
        while let Some(span) = self.best.spans.get(i).copied() {
            if self.exhausted() {
                return;
            }
            let alternatives = span.label == ONE_OF || span.label == WEIGHTED;
            if !(alternatives && span.end > span.start && self.lower_alternative(span)) {
                i += 1;
            }
        }
    }

    fn lower_alternative(&mut self, span: Span) -> bool {
        let (Some(&Choice::Integer(v)), Some(Constraint::Integer { min, .. })) = (
            self.best.choices.get(span.start),
            self.best.constraints.get(span.start),
        ) else {
            return false;
        };
        let lower: Vec<u64> = if span.label == ONE_OF {
            (*min..v).take(MAX_ALTERNATIVES).collect()
        } else {
            let mut points = vec![*min];
            points.extend((1..64).map(|shift| v - (v >> shift)).filter(|&p| p < v));
            points.dedup();
            points
        };
        for pick in lower {
            if self.exhausted() {
                return false;
            }
            let Some(head) = self.best.choices.get(..span.start).map(<[Choice]>::to_vec) else {
                return false;
            };
            if self.try_splice(span.start, span.start + 1, &[Choice::Integer(pick)]) {
                return true;
            }
            // The head and the pick alone: what is drawn after them is the
            // simplest, and the span in the result says how long the new
            // alternative's own choices are. That depends on the head and
            // the pick and not on what follows, so it is remembered: the
            // probe is in `cache` after the first sweep, and without the
            // memo a later sweep, with another tail, would skip the repair.
            let mut probe = head.clone();
            probe.push(Choice::Integer(pick));
            let key = encode_binary(&probe);
            let redrawn = match self.probes.get(&key) {
                Some(redrawn) => redrawn.clone(),
                None => {
                    let Some((seq, improved)) = self.run_candidate(probe) else {
                        continue;
                    };
                    if improved {
                        return true;
                    }
                    let redrawn = redrawn_choices(&seq, span);
                    self.probes.insert(key, redrawn.clone());
                    redrawn
                }
            };
            let Some(redrawn) = redrawn else {
                continue;
            };
            let mut candidate = head;
            candidate.extend_from_slice(&redrawn);
            candidate.extend_from_slice(self.best.choices.get(span.end..).unwrap_or_default());
            if self.try_candidate(candidate) {
                return true;
            }
        }
        false
    }

    /// Moves the integer at `i` towards its target: the target itself
    /// first, then a bisection of the distance on the side it is on, then
    /// the far end of the other side, where a failure that only one side
    /// has may be simpler.
    ///
    /// Bisecting the simplicity rank instead would alternate between the
    /// two sides of the target, and a failure that only one side has is not
    /// monotone in rank. Every step is checked anyway, so a bisection that
    /// goes wrong stops short of the minimum and never returns a larger
    /// sequence.
    fn minimize_integer(&mut self, i: usize) {
        let Some(
            &original @ Constraint::Integer {
                min,
                max,
                shrink_towards,
            },
        ) = self.best.constraints.get(i)
        else {
            return;
        };
        if self.try_splice(i, i + 1, &[original.simplest()]) {
            return;
        }
        let target = shrink_towards.clamp(min, max);
        while !self.exhausted() {
            self.bisect_distance(i, &original, target);
            let Some(v) = self.integer_at(i, &original) else {
                return;
            };
            // The farthest value on the other side that is still simpler:
            // at the same distance a value below the target is simpler than
            // one above, so only the way down may use the whole distance.
            let d = v.abs_diff(target);
            let mirrored = if v > target {
                target - d.min(target - min)
            } else {
                target + d.saturating_sub(1).min(max - target)
            };
            if mirrored == target || !self.try_splice(i, i + 1, &[Choice::Integer(mirrored)]) {
                return;
            }
        }
    }

    /// Bisects the distance from `target` of the integer at `i`, keeping
    /// it on its side.
    fn bisect_distance(&mut self, i: usize, original: &Constraint, target: u64) {
        // The largest distance known not to fail.
        let mut lo = 0;
        while !self.exhausted() {
            // A smaller candidate may have changed what is drawn at `i`.
            let Some(v) = self.integer_at(i, original) else {
                return;
            };
            let hi = v.abs_diff(target);
            if hi <= lo + 1 {
                return;
            }
            let mid = lo + (hi - lo) / 2;
            let value = if v > target {
                target + mid
            } else {
                target - mid
            };
            if !self.try_splice(i, i + 1, &[Choice::Integer(value)]) {
                lo = mid;
            }
        }
    }

    /// The integer at `i`, if what is drawn there is still drawn under
    /// `original`.
    fn integer_at(&self, i: usize, original: &Constraint) -> Option<u64> {
        match (self.best.choices.get(i), self.best.constraints.get(i)) {
            (Some(&Choice::Integer(v)), Some(c)) if c == original => Some(v),
            _ => None,
        }
    }

    /// Shrinks the byte string at `i`: the simplest, then truncated, then
    /// zeroed, then each byte bisected towards zero.
    ///
    /// Truncation tries the shortest length first, then bisects: `lo` is a
    /// length that was tried and did not fail, and the current length is
    /// one that fails, so each step halves the gap between them until they
    /// are adjacent.
    fn minimize_bytes(&mut self, i: usize) {
        let Some(&original @ Constraint::Bytes { min_len, .. }) = self.best.constraints.get(i)
        else {
            return;
        };
        if self.try_splice(i, i + 1, &[original.simplest()]) {
            return;
        }
        if self
            .bytes_at(i, &original)
            .is_some_and(|b| b.len() > min_len)
        {
            self.set_bytes(i, |b| b.truncate(min_len));
        }
        // If that failed, `min_len` is the length known not to fail.
        let mut lo = min_len;
        while !self.exhausted() {
            let Some(len) = self.bytes_at(i, &original).map(Vec::len) else {
                return;
            };
            if len <= lo + 1 {
                break;
            }
            let mid = lo + (len - lo) / 2;
            if !self.set_bytes(i, |b| b.truncate(mid)) {
                lo = mid;
            }
        }
        self.set_bytes(i, |b| b.fill(0));
        let mut j = 0;
        while let Some(len) = self.bytes_at(i, &original).map(Vec::len) {
            if j >= len || self.exhausted() {
                break;
            }
            self.minimize_byte(i, j, &original);
            j += 1;
        }
    }

    /// Bisects byte `j` of the byte string at `i` towards zero.
    fn minimize_byte(&mut self, i: usize, j: usize, original: &Constraint) {
        if self.set_bytes(i, |b| b.get_mut(j).map(|x| *x = 0).unwrap_or_default()) {
            return;
        }
        let mut lo = 0;
        while !self.exhausted() {
            let Some(&hi) = self.bytes_at(i, original).and_then(|b| b.get(j)) else {
                return;
            };
            if hi <= lo + 1 {
                return;
            }
            let mid = lo + (hi - lo) / 2;
            if !self.set_bytes(i, |b| b.get_mut(j).map(|x| *x = mid).unwrap_or_default()) {
                lo = mid;
            }
        }
    }

    /// The byte string at `i`, if what is drawn there is still drawn under
    /// `original`.
    fn bytes_at(&self, i: usize, original: &Constraint) -> Option<&Vec<u8>> {
        match (self.best.choices.get(i), self.best.constraints.get(i)) {
            (Some(Choice::Bytes(b)), Some(c)) if c == original => Some(b),
            _ => None,
        }
    }

    /// Tries the best sequence with the byte string at `i` edited by `edit`.
    fn set_bytes(&mut self, i: usize, edit: impl FnOnce(&mut Vec<u8>)) -> bool {
        let Some(Choice::Bytes(b)) = self.best.choices.get(i) else {
            return false;
        };
        let mut b = b.clone();
        edit(&mut b);
        self.try_splice(i, i + 1, &[Choice::Bytes(b)])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Stop;
    use crate::engine::generator::{Generator, integers, signed, vec};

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
            probes: BTreeMap::new(),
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

    #[test]
    fn ranks_follow_the_simplicity_order_and_kth_inverts_them() {
        for min in 0..4 {
            for max in min..7 {
                for towards in 0..9 {
                    let c = Constraint::Integer {
                        min,
                        max,
                        shrink_towards: towards,
                    };
                    let mut all: Vec<Choice> = (min..=max).map(Choice::Integer).collect();
                    all.sort_by(|a, b| c.simplicity_cmp(a, b).unwrap());
                    for (k, want) in all.iter().enumerate() {
                        let Choice::Integer(v) = *want else {
                            unreachable!()
                        };
                        let k = u64::try_from(k).unwrap();
                        let at = format!("{min}..={max} towards {towards}");
                        assert_eq!(integer_rank(min, max, towards, v), Some(k), "{at}");
                        assert_eq!(kth_simplest_integer(min, max, towards, k), Some(v), "{at}");
                    }
                    assert_eq!(integer_rank(min, max, towards, max + 1), None);
                    assert_eq!(kth_simplest_integer(min, max, towards, max - min + 1), None);
                }
            }
        }
    }

    #[test]
    fn ranks_do_not_overflow_at_the_ends_of_u64() {
        for towards in [0, 1 << 63, u64::MAX] {
            for value in [0, 1, u64::MAX / 2, u64::MAX - 1, u64::MAX] {
                let rank = integer_rank(0, u64::MAX, towards, value).unwrap();
                assert_eq!(
                    kth_simplest_integer(0, u64::MAX, towards, rank),
                    Some(value)
                );
            }
        }
        assert_eq!(integer_rank(0, u64::MAX, 0, u64::MAX), Some(u64::MAX));
        assert_eq!(
            kth_simplest_integer(0, u64::MAX, 0, u64::MAX),
            Some(u64::MAX)
        );
    }

    fn only_choices(
        initial: Vec<Choice>,
        test: impl FnMut(&mut TestCase) -> Option<Origin>,
    ) -> Vec<Choice> {
        let mut s = shrinker(initial, test);
        s.minimize_choices();
        s.best.choices
    }

    fn only_bytes(
        initial: Vec<Choice>,
        test: impl FnMut(&mut TestCase) -> Option<Origin>,
    ) -> Vec<Choice> {
        let mut s = shrinker(initial, test);
        s.shrink_bytes();
        s.best.choices
    }

    #[test]
    fn minimize_choices_finds_the_threshold_of_an_integer() {
        let out = only_choices(ints(&[900]), |tc| {
            (tc.draw_integer(0, 1000, 0).ok()? >= 37).then_some(0)
        });
        assert_eq!(out, ints(&[37]));
    }

    #[test]
    fn minimize_choices_moves_towards_shrink_towards_from_either_side() {
        // Simplicity is distance from 100, so 95 is the simplest value that fails.
        let low = |tc: &mut TestCase| (tc.draw_integer(0, 200, 100).ok()? <= 95).then_some(0);
        assert_eq!(only_choices(ints(&[20]), low), ints(&[95]));
        let high = |tc: &mut TestCase| (tc.draw_integer(0, 200, 100).ok()? >= 130).then_some(0);
        assert_eq!(only_choices(ints(&[199]), high), ints(&[130]));
    }

    #[test]
    fn minimize_choices_leaves_an_integer_that_is_already_simplest() {
        let out = only_choices(ints(&[0]), |tc| {
            tc.draw_integer(0, 1000, 0).ok()?;
            Some(0)
        });
        assert_eq!(out, ints(&[0]));
    }

    #[test]
    fn minimize_choices_turns_booleans_false_only_when_the_failure_survives() {
        let initial = vec![
            Choice::Boolean(true),
            Choice::Integer(9),
            Choice::Boolean(true),
        ];
        let out = only_choices(initial, |tc| {
            let a = tc.draw_boolean(crate::engine::Probability::HALF).ok()?;
            let n = tc.draw_integer(0, 9, 0).ok()?;
            let b = tc.draw_boolean(crate::engine::Probability::HALF).ok()?;
            (a || n > 5 && b).then_some(0)
        });
        assert_eq!(
            out,
            vec![
                Choice::Boolean(false),
                Choice::Integer(6),
                Choice::Boolean(true)
            ]
        );
    }

    #[test]
    fn shrink_bytes_truncates_zeroes_and_lowers_bytes() {
        let initial = vec![Choice::Bytes(vec![9, 200, 5, 5])];
        let out = only_bytes(initial, |tc| {
            let b = tc.draw_bytes(0, 8).ok()?;
            (b.len() >= 2 && b[1] >= 100).then_some(0)
        });
        assert_eq!(out, vec![Choice::Bytes(vec![0, 100])]);
    }

    #[test]
    fn shrink_bytes_keeps_the_minimum_length_of_bytes() {
        let initial = vec![Choice::Bytes(vec![7; 6])];
        let out = only_bytes(initial, |tc| {
            tc.draw_bytes(3, 8).ok()?;
            Some(0)
        });
        assert_eq!(out, vec![Choice::Bytes(vec![0; 3])]);
    }

    #[test]
    fn shrink_bytes_ends_when_the_length_is_one_above_the_minimum() {
        // The bisection of the length reaches `len == lo + 1` here, where
        // the midpoint is `lo` itself and every candidate is a cache hit.
        let initial = vec![Choice::Bytes(vec![5])];
        let out = only_bytes(initial, |tc| {
            (!tc.draw_bytes(0, 8).ok()?.is_empty()).then_some(0)
        });
        assert_eq!(out, vec![Choice::Bytes(vec![0])]);
    }

    #[test]
    fn shrink_bytes_finds_the_shortest_failing_length_of_bytes() {
        let initial = vec![Choice::Bytes(vec![1; 10])];
        let out = only_bytes(initial, |tc| {
            (tc.draw_bytes(0, 16).ok()?.len() >= 3).then_some(0)
        });
        assert_eq!(out, vec![Choice::Bytes(vec![0; 3])]);
    }

    #[test]
    fn minimize_choices_tries_the_other_side_of_the_target() {
        // Fails at 90 and above and at 45 and below, and the start is on the
        // upper side, where the nearest failure (90) is 40 away; the lower
        // side's 45 is 5 away.
        let initial = ints(&[100]);
        let out = only_choices(initial, |tc| {
            let v = tc.draw_integer(0, 100, 50).ok()?;
            (v >= 90 || v <= 45).then_some(0)
        });
        assert_eq!(out, ints(&[45]));
    }

    #[test]
    fn minimize_choices_tries_the_upper_side_only_at_a_shorter_distance() {
        // From 0 (50 away) the nearest failure below is 20, 30 away; above
        // the target, 55 is only 5 away.
        let out = only_choices(ints(&[0]), |tc| {
            let v = tc.draw_integer(0, 100, 50).ok()?;
            (v <= 20 || v >= 55).then_some(0)
        });
        assert_eq!(out, ints(&[55]));
    }

    fn two(tc: &mut TestCase) -> Result<(u64, u64), Stop> {
        Ok((tc.draw_integer(0, 2000, 0)?, tc.draw_integer(0, 2000, 0)?))
    }

    #[test]
    fn minimize_duplicates_lowers_equal_integers_together() {
        let mut s = shrinker(ints(&[500, 500]), |tc| {
            let (a, b) = two(tc).ok()?;
            (a == b && a >= 10).then_some(0)
        });
        // Alone, neither can move.
        s.minimize_choices();
        assert_eq!(s.best.choices, ints(&[500, 500]));
        s.minimize_duplicates();
        assert_eq!(s.best.choices, ints(&[10, 10]));
    }

    #[test]
    fn minimize_duplicates_leaves_integers_that_differ_or_have_other_ranges() {
        let mut s = shrinker(ints(&[500, 400]), |tc| {
            let (a, b) = two(tc).ok()?;
            (a >= 10 && b >= 10).then_some(0)
        });
        s.minimize_duplicates();
        assert_eq!(s.best.choices, ints(&[500, 400]));
        let mut s = shrinker(ints(&[9, 9]), |tc| {
            let a = tc.draw_integer(0, 9, 0).ok()?;
            let b = tc.draw_integer(5, 20, 5).ok()?;
            (a == b).then_some(0)
        });
        // 9 is the same value but under two constraints; lowering the group
        // would put 0 where 5.. is required.
        s.minimize_duplicates();
        assert_eq!(s.best.choices, ints(&[9, 9]));
    }

    #[test]
    fn lower_pairs_moves_value_into_the_later_integer() {
        let mut s = shrinker(ints(&[600, 700]), |tc| {
            let (a, b) = two(tc).ok()?;
            (a + b > 1000).then_some(0)
        });
        s.lower_pairs();
        assert_eq!(s.best.choices, ints(&[0, 1300]));
    }

    #[test]
    fn lower_pairs_moves_only_as_much_as_the_failure_allows() {
        let mut s = shrinker(ints(&[600, 700]), |tc| {
            let (a, b) = two(tc).ok()?;
            (a + b > 1000 && a >= 250).then_some(0)
        });
        s.lower_pairs();
        assert_eq!(s.best.choices, ints(&[250, 1050]));
    }

    #[test]
    fn lower_pairs_collects_a_negative_sum_in_one_element() {
        let g = vec(0..=20, signed(-2000..=2000));
        let mut failing = 0;
        for seed in 0..300 {
            let mut tc = TestCase::random(seed, Budget::default());
            let Ok(v) = g.draw(&mut tc) else { continue };
            if v.iter().sum::<i64>() >= -1000 {
                continue;
            }
            failing += 1;
            let out = run(tc.choices().to_vec(), ShrinkBudget::default(), &g, |v| {
                (v.iter().sum::<i64>() < -1000).then_some(0)
            });
            let mut replayed = TestCase::replay(out.choices, Tail::Simplest, Budget::default());
            assert_eq!(g.draw(&mut replayed), Ok(vec![-1001]), "seed {seed}");
        }
        assert!(failing > 20, "only {failing} seeds failed");
    }

    #[test]
    fn reorder_spans_puts_sibling_elements_in_order() {
        let g = vec(0..=5, integers(0..=9));
        let mut s = shrinker(flags(&[Some(9), Some(3), Some(5)]), |tc| {
            let v = g.draw(tc).ok()?;
            [3, 5, 9].iter().all(|x| v.contains(x)).then_some(0)
        });
        s.reorder_spans();
        assert_eq!(s.best.choices, flags(&[Some(3), Some(5), Some(9)]));
    }

    #[test]
    fn reorder_spans_puts_a_longer_run_first_if_it_starts_simpler() {
        // An element draws a second integer only if its first is odd.
        let element = |tc: &mut TestCase| {
            let a = tc.draw_integer(0, 9, 0)?;
            if a % 2 == 1 {
                tc.draw_integer(0, 9, 0)?;
            }
            Ok(a)
        };
        let g = vec(0..=5, element);
        let (t, f) = (Choice::Boolean(true), Choice::Boolean(false));
        let initial = vec![t.clone(), Choice::Integer(4), t.clone(), Choice::Integer(1)];
        let initial = [initial, ints(&[0]), vec![f.clone()]].concat();
        let mut s = shrinker(initial, |tc| {
            let v = g.draw(tc).ok()?;
            (v.contains(&1) && v.contains(&4)).then_some(0)
        });
        s.reorder_spans();
        let want = [
            vec![t.clone(), Choice::Integer(1)],
            ints(&[0]),
            vec![t, Choice::Integer(4), f],
        ];
        assert_eq!(s.best.choices, want.concat());
    }

    #[test]
    fn reorder_spans_tries_runs_that_differ_in_length_but_agree_over_the_shorter() {
        use crate::engine::span::SpanLabel;
        const PAIR: SpanLabel = SpanLabel::from_name("test.pair");
        const ITEM: SpanLabel = SpanLabel::from_name("test.item");
        // The first item draws two integers and the second one, so the runs
        // [2, 7] and [2] are equal over the shorter. They are not compared
        // further, and the replay decides: swapping them gives [2, 2, 7],
        // which fails the same way and is simpler at its second choice.
        let mut s = shrinker(ints(&[2, 7, 2]), |tc| {
            tc.start_span(PAIR);
            tc.start_span(ITEM);
            let a = tc.draw_integer(0, 9, 0).ok()?;
            let b = tc.draw_integer(0, 9, 0).ok()?;
            tc.stop_span(false);
            tc.start_span(ITEM);
            let c = tc.draw_integer(0, 9, 0).ok()?;
            tc.stop_span(false);
            tc.stop_span(false);
            (a + b + c >= 11).then_some(0)
        });
        s.reorder_spans();
        assert_eq!(s.best.choices, ints(&[2, 2, 7]));
    }

    #[test]
    fn reorder_spans_leaves_a_sorted_sequence_alone() {
        let g = vec(0..=5, integers(0..=9));
        let initial = flags(&[Some(3), Some(5), Some(9)]);
        let mut s = shrinker(initial.clone(), |tc| {
            let v = g.draw(tc).ok()?;
            [3, 5, 9].iter().all(|x| v.contains(x)).then_some(0)
        });
        let calls = s.calls;
        s.reorder_spans();
        assert_eq!(s.best.choices, initial);
        assert_eq!(s.calls, calls);
    }

    fn pick_then_last(
        pick: impl Fn(&[&dyn Generator<u64>], &mut TestCase) -> Result<u64, Stop>,
    ) -> impl FnMut(&mut TestCase) -> Option<Origin> {
        let one = |tc: &mut TestCase| tc.draw_integer(0, 9, 0);
        let both = |tc: &mut TestCase| {
            tc.draw_integer(0, 9, 0)?;
            tc.draw_integer(0, 9, 0)
        };
        move |tc| {
            pick(&[&one, &both, &both], tc).ok()?;
            (tc.draw_integer(0, 9, 0).ok()? >= 5).then_some(0)
        }
    }

    #[test]
    fn lower_alternatives_redraws_the_choices_of_a_lower_one_of() {
        use crate::engine::generator::one_of;
        let test = pick_then_last(|alts, tc| one_of(alts).draw(tc));
        // Alternative 1 draws two integers and 0 draws one. Lowering the
        // pick alone leaves [0, 3, 4, 7]: 0 reads the 3, and the draw after
        // it reads the 4, which is too small to fail.
        let mut s = shrinker(ints(&[1, 3, 4, 7]), test);
        s.lower_alternatives();
        assert_eq!(s.best.choices, ints(&[0, 0, 7]));
    }

    #[test]
    fn lower_alternatives_steps_a_weighted_point_down_and_redraws() {
        use crate::engine::generator::weighted;
        let test = pick_then_last(|alts, tc| {
            let w: Vec<(u32, &dyn Generator<u64>)> = alts.iter().map(|&a| (1, a)).collect();
            weighted(&w).draw(tc)
        });
        // Point 2 is the third alternative, which draws two integers.
        let mut s = shrinker(ints(&[2, 3, 4, 7]), test);
        s.lower_alternatives();
        assert_eq!(s.best.choices, ints(&[0, 0, 7]));
    }

    #[test]
    fn lower_alternatives_halves_the_distance_to_a_weighted_point_to_find_a_range() {
        use crate::engine::generator::weighted;
        let (a0, a1, a2, a3) = (
            |tc: &mut TestCase| tc.draw_integer(0, 9, 0).map(|_| 0),
            |tc: &mut TestCase| tc.draw_integer(0, 9, 0).map(|_| 1),
            |tc: &mut TestCase| tc.draw_integer(0, 9, 0).map(|_| 2),
            |tc: &mut TestCase| {
                tc.draw_integer(0, 9, 0)?;
                tc.draw_integer(0, 9, 0).map(|_| 3)
            },
        );
        // Weights 1, 20, 1, 20 put the alternatives at points 0, 1..=20,
        // 21 and 22..=41. The failure needs any alternative but the first,
        // so point 0 does not do, and the halved distance from 40 lands in
        // the second alternative at 20.
        let alts: [(u32, &dyn Generator<u64>); 4] = [(1, &a0), (20, &a1), (1, &a2), (20, &a3)];
        let mut s = shrinker(ints(&[40, 3, 4, 7]), |tc| {
            let pick = weighted(&alts).draw(tc).ok()?;
            let last = tc.draw_integer(0, 9, 0).ok()?;
            (pick >= 1 && last >= 5).then_some(0)
        });
        s.lower_alternatives();
        assert_eq!(s.best.choices, ints(&[1, 0, 7]));
    }

    #[test]
    fn lower_alternatives_repairs_with_a_probe_from_an_earlier_sweep() {
        use crate::engine::generator::one_of;
        let first = |tc: &mut TestCase| tc.draw_integer(0, 9, 0).map(|_| 0);
        let second = |tc: &mut TestCase| {
            tc.draw_integer(0, 9, 0)?;
            tc.draw_integer(0, 9, 0).map(|_| 1)
        };
        // The second alternative fails with a last draw of 2 or more, the
        // first one only with 2 or 3.
        let mut s = shrinker(ints(&[1, 3, 4, 7]), |tc| {
            let pick = one_of(&[&first, &second]).draw(tc).ok()?;
            let last = tc.draw_integer(0, 9, 0).ok()?;
            match pick {
                0 => (2..=3).contains(&last),
                _ => last >= 2,
            }
            .then_some(0)
        });
        // The repair [0, 0, 7] does not fail, and the probe [0] is tried.
        s.lower_alternatives();
        assert_eq!(s.best.choices, ints(&[1, 3, 4, 7]));
        assert!(s.try_candidate(ints(&[1, 3, 4, 2])));
        // The probe is not replayed again, but the repair is.
        s.lower_alternatives();
        assert_eq!(s.best.choices, ints(&[0, 0, 2]));
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum Tree {
        Leaf(u64),
        Node(Vec<Tree>),
    }

    fn tree() -> impl Generator<Tree> {
        use crate::engine::generator::{map, recursive};
        recursive(4, map(integers(0..=9), Tree::Leaf), |inner, tc| {
            vec(0..=3, |tc: &mut TestCase| inner.draw(tc))
                .draw(tc)
                .map(Tree::Node)
        })
    }

    fn has_leaf(t: &Tree, want: u64) -> bool {
        match t {
            Tree::Leaf(v) => *v == want,
            Tree::Node(kids) => kids.iter().any(|k| has_leaf(k, want)),
        }
    }

    #[test]
    fn pass_to_descendant_replaces_a_tree_with_its_subtree() {
        let t = Choice::Boolean(true);
        let f = Choice::Boolean(false);
        // Node [Node [Leaf 5]]: each node is "branch?", then per child
        // "more?" and the child, then the "more?" that ends the vector.
        let initial = vec![
            t.clone(),
            t.clone(),
            t.clone(),
            t.clone(),
            f.clone(),
            Choice::Integer(5),
            f.clone(),
            f.clone(),
        ];
        let g = tree();
        let mut s = shrinker(initial, |tc| has_leaf(&g.draw(tc).ok()?, 5).then_some(0));
        s.pass_to_descendant();
        assert_eq!(s.best.choices, vec![f, Choice::Integer(5)]);
    }

    #[test]
    fn deleting_an_element_lowers_the_count_that_precedes_its_list() {
        use crate::engine::generator::bind;
        let g = bind(integers(1..=8), |n| {
            let n = usize::try_from(n).unwrap();
            vec(n..=n, integers(0..=99))
        });
        let initial = vec![
            Choice::Integer(3),
            Choice::Boolean(true),
            Choice::Integer(1),
            Choice::Boolean(true),
            Choice::Integer(70),
            Choice::Boolean(true),
            Choice::Integer(2),
        ];
        let mut s = shrinker(initial.clone(), |tc| {
            g.draw(tc).ok()?.iter().any(|&x| x >= 50).then_some(0)
        });
        // Deleting alone only moves the 70 forward and pads with a zero,
        // which is not smaller: the count has to drop with it.
        assert!(!s.try_splice(1, 3, &[]));
        s.delete_spans();
        assert_eq!(
            s.best.choices,
            vec![
                Choice::Integer(1),
                Choice::Boolean(true),
                Choice::Integer(70)
            ]
        );
    }

    /// Shrink-quality tests: each shrinks a generated failure and asserts
    /// the exact minimum.
    mod quality {
        use super::*;
        use crate::engine::generator::{bind, map, one_of};

        /// The choices of every case from `seeds` that satisfies `fails`;
        /// never empty, so a test that loops over them cannot pass by
        /// finding nothing to check.
        fn failing<T>(
            g: &impl Generator<T>,
            fails: impl Fn(&T) -> bool,
            seeds: std::ops::Range<u64>,
        ) -> Vec<Vec<Choice>> {
            let cases: Vec<Vec<Choice>> = seeds
                .filter_map(|seed| {
                    let mut tc = TestCase::random(seed, Budget::default());
                    let value = g.draw(&mut tc).ok()?;
                    fails(&value).then(|| tc.choices().to_vec())
                })
                .collect();
            assert!(!cases.is_empty());
            cases
        }

        fn value_of<T>(g: &impl Generator<T>, choices: Vec<Choice>) -> T {
            let mut tc = TestCase::replay(choices, Tail::Simplest, Budget::default());
            g.draw(&mut tc).unwrap()
        }

        fn shrink_value<T>(
            g: &impl Generator<T>,
            initial: Vec<Choice>,
            fails: impl Fn(&T) -> bool,
        ) -> (T, Vec<Choice>) {
            let out = run(initial, ShrinkBudget::default(), g, |v| {
                fails(v).then_some(0)
            });
            assert_eq!(out.origin, Some(0));
            (value_of(g, out.choices.clone()), out.choices)
        }

        fn sum_g() -> impl Generator<Vec<u64>> {
            vec(0..=20, integers(0..=2000))
        }

        #[expect(clippy::ptr_arg, reason = "passed where `Fn(&Vec<u64>)` is wanted")]
        fn over_1000(v: &Vec<u64>) -> bool {
            v.iter().sum::<u64>() > 1000
        }

        #[test]
        fn a_vec_whose_sum_exceeds_1000_shrinks_to_1001_when_one_element_can_carry_it() {
            let g = sum_g();
            let initial = flags(&[Some(3), Some(1500), Some(7), Some(40)]);
            let (value, choices) = shrink_value(&g, initial, over_1000);
            assert_eq!(value, [1001]);
            assert_eq!(choices, flags(&[Some(1001)]));
        }

        #[test]
        fn a_sum_that_no_single_element_can_carry_is_collected_into_one_by_lowering_pairs() {
            // Neither 600 nor 700 can drop alone without the sum falling to
            // 1000; moving value from the first to the second can.
            let g = sum_g();
            let initial = flags(&[Some(600), Some(700)]);
            let (value, choices) = shrink_value(&g, initial, over_1000);
            assert_eq!(value, [1001]);
            assert_eq!(choices, flags(&[Some(1001)]));
        }

        #[test]
        fn every_sum_failure_shrinks_to_one_element_of_1001() {
            let g = sum_g();
            let cases = failing(&g, over_1000, 0..300);
            assert!(cases.len() > 100);
            for initial in cases {
                let (value, _) = shrink_value(&g, initial.clone(), over_1000);
                assert_eq!(value, [1001]);
            }
        }

        #[test]
        fn two_equal_integers_are_lowered_together_to_the_threshold() {
            // Lowering either alone makes them differ, so only the
            // duplicate pass takes (500, 500) to (10, 10).
            let g = bind(integers(0..=1000), |a| {
                map(integers(0..=1000), move |b| (a, b))
            });
            let (value, choices) = shrink_value(&g, ints(&[500, 500]), |&(a, b)| a == b && a >= 10);
            assert_eq!(value, (10, 10));
            assert_eq!(choices, ints(&[10, 10]));
        }

        fn dependent() -> impl Generator<Vec<u64>> {
            bind(integers(1..=8), |n| {
                let n = usize::try_from(n).unwrap();
                vec(n..=n, integers(0..=99))
            })
        }

        #[test]
        fn a_count_and_the_list_it_sizes_shrink_together() {
            let g = dependent();
            let big = |v: &Vec<u64>| v.iter().any(|&x| x >= 50);
            let cases = failing(&g, big, 0..200);
            assert!(cases.len() > 100);
            for initial in cases {
                let (value, choices) = shrink_value(&g, initial, big);
                assert_eq!(value, [50]);
                // The count, then the one element's "more?" (forced, so
                // simplest) and its value.
                assert_eq!(
                    choices,
                    vec![
                        Choice::Integer(1),
                        Choice::Boolean(false),
                        Choice::Integer(50)
                    ]
                );
            }
        }

        fn depth(t: &Tree) -> usize {
            match t {
                Tree::Leaf(_) => 0,
                Tree::Node(kids) => 1 + kids.iter().map(depth).max().unwrap_or(0),
            }
        }

        #[test]
        fn a_tree_that_fails_on_its_depth_shrinks_to_the_minimal_depth() {
            let g = tree();
            let deep = |t: &Tree| depth(t) >= 3;
            let cases = failing(&g, deep, 0..400);
            assert!(cases.len() > 20);
            let t = Choice::Boolean(true);
            let f = Choice::Boolean(false);
            // Node [Node [Node []]]: three branches and, in each, a "more?"
            // that is true for the child (not for the innermost) and then
            // false to end the list.
            let minimal = vec![
                t.clone(),
                t.clone(),
                t.clone(),
                t.clone(),
                t,
                f.clone(),
                f.clone(),
                f,
            ];
            for initial in cases {
                let (value, choices) = shrink_value(&g, initial, deep);
                assert_eq!(
                    value,
                    Tree::Node(vec![Tree::Node(vec![Tree::Node(vec![])])])
                );
                assert_eq!(choices, minimal);
            }
        }

        #[test]
        fn a_failing_leaf_at_any_level_is_passed_up_to_the_root() {
            let g = tree();
            let has5 = |t: &Tree| has_leaf(t, 5);
            let cases = failing(&g, has5, 0..400);
            assert!(cases.len() > 5);
            // Every level, the bottom one included, draws a "branch?"
            // boolean before a leaf, so a copy of the leaf fits anywhere.
            assert!(cases.iter().any(|c| c.len() > 10));
            for initial in cases {
                let (value, choices) = shrink_value(&g, initial, has5);
                assert_eq!(value, Tree::Leaf(5));
                assert_eq!(choices, vec![Choice::Boolean(false), Choice::Integer(5)]);
            }
        }

        #[test]
        fn a_byte_string_shrinks_to_the_shortest_length_and_smallest_bytes() {
            let g = crate::engine::generator::bytes(0..=16);
            let fails = |b: &Vec<u8>| b.len() >= 3 && b[1] >= 100;
            let cases = failing(&g, fails, 0..300);
            assert!(cases.len() > 20);
            for initial in cases {
                let (value, choices) = shrink_value(&g, initial, fails);
                assert_eq!(value, [0, 100, 0]);
                assert_eq!(choices, vec![Choice::Bytes(vec![0, 100, 0])]);
            }
        }

        #[test]
        fn a_one_of_failure_shrinks_to_the_earliest_alternative_that_fails() {
            let a = just_pair(0);
            let b = map(integers(0..=100), |x| (1_u8, x));
            let c = map(integers(0..=100), |x| (2_u8, x));
            let alts: [&dyn Generator<(u8, u64)>; 3] = [&a, &b, &c];
            let g = one_of(&alts);
            let fails = |v: &(u8, u64)| v.0 >= 1;
            let (value, choices) = shrink_value(&g, ints(&[2, 77]), fails);
            assert_eq!(value, (1, 0));
            assert_eq!(choices, ints(&[1, 0]));
            for initial in failing(&g, fails, 0..50) {
                let (value, _) = shrink_value(&g, initial, fails);
                assert_eq!(value, (1, 0));
            }
        }

        fn just_pair(x: u64) -> impl Generator<(u8, u64)> {
            crate::engine::generator::just((0_u8, x))
        }

        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
        enum Kind {
            Big,
            Small,
        }

        #[test]
        fn the_shrink_keeps_the_origin_of_the_first_failure() {
            let classify = |x: u64| {
                if x >= 100 {
                    Some(Kind::Big)
                } else if x >= 10 {
                    Some(Kind::Small)
                } else {
                    None
                }
            };
            let test = |tc: &mut TestCase| classify(tc.draw_integer(0, 1000, 0).ok()?);
            let out = shrink_with(ints(&[500]), ShrinkBudget::default(), test);
            assert_eq!(out.origin, Some(Kind::Big));
            assert_eq!(out.choices, ints(&[100]));
            // Started as the other kind, it shrinks to that kind's minimum.
            let out = shrink_with(ints(&[50]), ShrinkBudget::default(), test);
            assert_eq!(out.origin, Some(Kind::Small));
            assert_eq!(out.choices, ints(&[10]));
        }

        fn as_seq<T>(g: &impl Generator<T>, choices: &[Choice]) -> Seq {
            let (seq, _) = replay(
                &mut |tc: &mut TestCase| g.draw(tc).ok().map(|_| 0),
                choices.to_vec(),
                limits_of(choices),
            );
            seq
        }

        #[test]
        fn the_result_is_never_larger_than_the_input_and_the_shrink_is_deterministic() {
            fn check<T>(g: &impl Generator<T>, fails: impl Fn(&T) -> bool + Copy, seeds: u64) {
                for initial in failing(g, fails, 0..seeds) {
                    let go = || {
                        shrink_with(initial.clone(), ShrinkBudget::default(), |tc| {
                            fails(&g.draw(tc).ok()?).then_some(0)
                        })
                    };
                    let (first, again) = (go(), go());
                    assert_eq!(first, again);
                    assert_ne!(
                        shortlex_cmp(&as_seq(g, &first.choices), &as_seq(g, &initial)),
                        Ordering::Greater
                    );
                    assert!(first.choices.len() <= initial.len());
                }
            }
            check(&sum_g(), over_1000, 100);
            check(&dependent(), |v: &Vec<u64>| v.iter().any(|&x| x >= 50), 100);
            check(&tree(), |t: &Tree| depth(t) >= 3, 300);
        }

        #[test]
        fn a_small_budget_still_gives_a_failing_input_no_larger_than_the_start() {
            let g = sum_g();
            for initial in failing(&g, over_1000, 0..30) {
                for max_shrink_calls in [1, 2, 5, 20] {
                    let budget = ShrinkBudget {
                        max_shrink_calls,
                        ..ShrinkBudget::default()
                    };
                    let out = run(initial.clone(), budget, &g, |v| over_1000(v).then_some(0));
                    assert!(out.calls <= max_shrink_calls);
                    assert!(over_1000(&value_of(&g, out.choices.clone())));
                    assert!(out.choices.len() <= initial.len());
                }
            }
        }
    }
}
