// SPDX-License-Identifier: Apache-2.0
//! [`TestCase`]: the object generators draw from, and the record of what
//! they drew.

use super::choice::{Choice, Constraint, Probability};
use super::rng::Rng;
use super::span::{Span, SpanLabel};

/// Why a draw produced no value. Generators propagate it with `?`.
///
/// A stopped case stays stopped: every later draw returns the same `Stop`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Stop {
    /// A budget ran out (or a constraint could not fit in what is left of
    /// one). The case says nothing about the property.
    #[error("budget exhausted")]
    Overrun,
    /// The case is not a valid input: the generator rejected it, or drew
    /// under an unsatisfiable constraint.
    #[error("invalid case")]
    Invalid,
}

/// Limits on one case, so that no generator can run away.
///
/// The defaults are tighter than those of `DecodeLimits`
/// (1 MiB of bytes against 16 MiB) on purpose: decoding bounds what a file
/// may make the process read, this bounds what a generator may build. A
/// sequence that decodes can therefore still overrun when replayed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    /// Most choices a case may record.
    pub max_choices: usize,
    /// Most bytes in [`Choice::Bytes`] payloads, summed over the case.
    /// Integers and booleans do not count.
    pub max_bytes: usize,
    /// Most spans a case may open.
    pub max_spans: usize,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            max_choices: 10_000,
            max_bytes: 1 << 20,
            max_spans: 100_000,
        }
    }
}

/// What a replaying case does after its prefix is used up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tail {
    /// Draw the simplest permitted value; this is what shrinking wants.
    Simplest,
    /// Draw at random from a generator seeded with this value; this is what
    /// mutation wants.
    Random(u64),
}

#[derive(Debug)]
enum Backend {
    Random(Rng),
    Replay {
        prefix: Vec<Choice>,
        tail: Option<Rng>,
    },
}

/// A single generation attempt: a source of choices that records what it
/// hands out.
///
/// Whatever the backend, the realized sequence (after punning and budget
/// checks) is recorded and is what replays and the shrinker work with.
#[derive(Debug)]
pub struct TestCase {
    backend: Backend,
    budget: Budget,
    choices: Vec<Choice>,
    constraints: Vec<Constraint>,
    total_bytes: usize,
    spans: Vec<Span>,
    open: Vec<usize>,
    misaligned: Vec<usize>,
    stopped: Option<Stop>,
}

impl TestCase {
    /// A case that draws at random from the stream `seed` determines.
    #[must_use]
    pub fn random(seed: u64, budget: Budget) -> Self {
        Self::with_backend(Backend::Random(Rng::new(seed)), budget)
    }

    /// A case that replays `prefix`, then continues as `tail` says.
    ///
    /// A recorded choice whose kind or range no longer fits the constraint
    /// the generator now draws under is punned to the simplest permitted
    /// value, and its index is reported by [`misaligned`](Self::misaligned).
    #[must_use]
    pub fn replay(prefix: Vec<Choice>, tail: Tail, budget: Budget) -> Self {
        let tail = match tail {
            Tail::Simplest => None,
            Tail::Random(seed) => Some(Rng::new(seed)),
        };
        Self::with_backend(Backend::Replay { prefix, tail }, budget)
    }

    fn with_backend(backend: Backend, budget: Budget) -> Self {
        Self {
            backend,
            budget,
            choices: Vec::new(),
            constraints: Vec::new(),
            total_bytes: 0,
            spans: Vec::new(),
            open: Vec::new(),
            misaligned: Vec::new(),
            stopped: None,
        }
    }

    /// Draws an integer in `min..=max`; `shrink_towards` is the value
    /// shrinking prefers. `Err(Invalid)` if `min > max`.
    pub fn draw_integer(&mut self, min: u64, max: u64, shrink_towards: u64) -> Result<u64, Stop> {
        let c = Constraint::Integer {
            min,
            max,
            shrink_towards,
        };
        match self.draw(c)? {
            Choice::Integer(v) => Ok(v),
            Choice::Boolean(_) | Choice::Bytes(_) => self.stop(Stop::Invalid),
        }
    }

    /// Draws a boolean that is true with probability `p_true` when random.
    pub fn draw_boolean(&mut self, p_true: Probability) -> Result<bool, Stop> {
        match self.draw(Constraint::Boolean { p_true })? {
            Choice::Boolean(v) => Ok(v),
            Choice::Integer(_) | Choice::Bytes(_) => self.stop(Stop::Invalid),
        }
    }

    /// Draws `min_len..=max_len` bytes. `Err(Invalid)` if `min_len >
    /// max_len`; `Err(Overrun)` if even `min_len` bytes exceed the byte
    /// budget. A random draw never picks a length beyond what the byte
    /// budget has left.
    pub fn draw_bytes(&mut self, min_len: usize, max_len: usize) -> Result<Vec<u8>, Stop> {
        match self.draw(Constraint::Bytes { min_len, max_len })? {
            Choice::Bytes(v) => Ok(v),
            Choice::Integer(_) | Choice::Boolean(_) => self.stop(Stop::Invalid),
        }
    }

    /// Opens a span; the choices drawn until the matching
    /// [`stop_span`](Self::stop_span) belong to it. Beyond
    /// [`Budget::max_spans`] the case stops with [`Stop::Overrun`] (seen by
    /// the next draw) and no span is added.
    pub fn start_span(&mut self, label: SpanLabel) {
        if self.stopped.is_some() {
            return;
        }
        if self.spans.len() >= self.budget.max_spans {
            let _: Result<(), Stop> = self.stop(Stop::Overrun);
            return;
        }
        let at = self.choices.len();
        self.open.push(self.spans.len());
        self.spans.push(Span {
            start: at,
            end: at,
            label,
            depth: self.open.len() - 1,
            parent: self.open.len().checked_sub(2).map(|i| self.open[i]),
            discarded: false,
        });
    }

    /// Closes the innermost open span, marking it `discard`ed if the
    /// generator threw its value away.
    ///
    /// With no open span this does nothing: a generator that returned early
    /// on [`Stop`] never reaches its `stop_span`, and the case closes such
    /// spans itself (see [`finish`](Self::finish)), so an extra call is
    /// harmless and must not take the process down.
    pub fn stop_span(&mut self, discard: bool) {
        if let Some(i) = self.open.pop() {
            self.spans[i].end = self.choices.len();
            self.spans[i].discarded = discard;
        }
    }

    /// Gives up on the case as invalid (a failed assumption or filter) and
    /// returns the [`Stop`] to propagate. If the case had already stopped,
    /// that earlier reason is returned instead.
    pub fn reject(&mut self) -> Stop {
        match self.stop::<()>(Stop::Invalid) {
            Err(s) => s,
            Ok(()) => Stop::Invalid,
        }
    }

    /// Closes spans left open, ending them at the current position. Call it
    /// once the generator has returned and before reading
    /// [`spans`](Self::spans); stopping a case already does this.
    pub fn finish(&mut self) {
        while !self.open.is_empty() {
            self.stop_span(false);
        }
    }

    /// The realized choice sequence so far.
    #[must_use]
    pub fn choices(&self) -> &[Choice] {
        &self.choices
    }

    /// The constraint each recorded choice was drawn under.
    #[must_use]
    pub fn constraints(&self) -> &[Constraint] {
        &self.constraints
    }

    /// The span table, in the order spans were started. Spans still open
    /// have `end == start` until closed.
    #[must_use]
    pub fn spans(&self) -> &[Span] {
        &self.spans
    }

    /// Indices of replayed choices that were punned, in increasing order.
    #[must_use]
    pub fn misaligned(&self) -> &[usize] {
        &self.misaligned
    }

    /// Bytes in all recorded [`Choice::Bytes`] payloads.
    #[must_use]
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Why the case stopped, if it has.
    #[must_use]
    pub fn stopped(&self) -> Option<Stop> {
        self.stopped
    }

    /// Records the first stop reason, closes open spans and returns it.
    fn stop<T>(&mut self, reason: Stop) -> Result<T, Stop> {
        let reason = *self.stopped.get_or_insert(reason);
        self.finish();
        Err(reason)
    }

    fn draw(&mut self, constraint: Constraint) -> Result<Choice, Stop> {
        if let Some(reason) = self.stopped {
            return Err(reason);
        }
        if !constraint.is_valid() {
            return self.stop(Stop::Invalid);
        }
        if self.choices.len() >= self.budget.max_choices {
            return self.stop(Stop::Overrun);
        }
        match self.next_choice(&constraint) {
            Ok((choice, punned)) => {
                if let Choice::Bytes(b) = &choice {
                    self.total_bytes += b.len();
                }
                // Recorded only now, so an index never names a choice that
                // was not recorded.
                if punned {
                    self.misaligned.push(self.choices.len());
                }
                self.choices.push(choice.clone());
                self.constraints.push(constraint);
                Ok(choice)
            }
            Err(reason) => self.stop(reason),
        }
    }

    /// The next choice and whether it was punned from a misfit replay.
    fn next_choice(&mut self, constraint: &Constraint) -> Result<(Choice, bool), Stop> {
        let remaining = self.budget.max_bytes.saturating_sub(self.total_bytes);
        let index = self.choices.len();
        match &mut self.backend {
            Backend::Random(rng) => random_choice(rng, constraint, remaining).map(|c| (c, false)),
            Backend::Replay { prefix, tail } => match prefix.get_mut(index) {
                Some(recorded) if constraint.permitted(recorded) => match recorded {
                    Choice::Bytes(b) if b.len() > remaining => Err(Stop::Overrun),
                    // The prefix is consumed in order, so the value can move
                    // out instead of being copied.
                    _ => Ok((std::mem::replace(recorded, Choice::Boolean(false)), false)),
                },
                Some(_) => simplest_choice(constraint, remaining).map(|c| (c, true)),
                None => match tail {
                    Some(rng) => random_choice(rng, constraint, remaining).map(|c| (c, false)),
                    None => simplest_choice(constraint, remaining).map(|c| (c, false)),
                },
            },
        }
    }
}

/// The simplest choice, unless its bytes do not fit in `remaining`.
fn simplest_choice(constraint: &Constraint, remaining: usize) -> Result<Choice, Stop> {
    if let Constraint::Bytes { min_len, .. } = constraint
        && *min_len > remaining
    {
        return Err(Stop::Overrun);
    }
    Ok(constraint.simplest())
}

/// A uniformly random choice; a byte string is at most `remaining` long.
fn random_choice(rng: &mut Rng, constraint: &Constraint, remaining: usize) -> Result<Choice, Stop> {
    match *constraint {
        Constraint::Integer { min, max, .. } => Ok(Choice::Integer(rng.integer_in(min, max))),
        Constraint::Boolean { p_true } => Ok(Choice::Boolean(
            rng.boolean(p_true.raw(), Probability::BITS),
        )),
        Constraint::Bytes { min_len, max_len } => {
            if min_len > remaining {
                return Err(Stop::Overrun);
            }
            let cap = max_len.min(remaining);
            // The length is at most `cap`, so it fits back into usize.
            let len = usize::try_from(rng.integer_in(to_u64(min_len), to_u64(cap))).unwrap_or(cap);
            let mut bytes = Vec::new();
            rng.fill(&mut bytes, len);
            Ok(Choice::Bytes(bytes))
        }
    }
}

/// `usize` is at most 64 bits on every supported target.
fn to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    const OUTER: SpanLabel = SpanLabel::from_name("outer");
    const INNER: SpanLabel = SpanLabel::from_name("inner");

    fn draw_mixed(tc: &mut TestCase) -> Result<(u64, bool, Vec<u8>), Stop> {
        Ok((
            tc.draw_integer(10, 20, 15)?,
            tc.draw_boolean(Probability::HALF)?,
            tc.draw_bytes(1, 4)?,
        ))
    }

    fn budget(max_choices: usize, max_bytes: usize) -> Budget {
        Budget {
            max_choices,
            max_bytes,
            ..Budget::default()
        }
    }

    #[test]
    fn random_case_is_a_function_of_the_seed() {
        let run = |seed| {
            let mut tc = TestCase::random(seed, Budget::default());
            let vals: Vec<_> = (0..20).map(|_| draw_mixed(&mut tc).unwrap()).collect();
            (vals, tc.choices().to_vec())
        };
        assert_eq!(run(1), run(1));
        assert_ne!(run(1), run(2));
    }

    #[test]
    fn random_draws_respect_constraints_and_are_recorded() {
        let mut tc = TestCase::random(9, Budget::default());
        for _ in 0..200 {
            let (n, _, b) = draw_mixed(&mut tc).unwrap();
            assert!((10..=20).contains(&n));
            assert!((1..=4).contains(&b.len()));
        }
        assert_eq!(tc.choices().len(), 600);
        assert_eq!(tc.constraints().len(), 600);
        for (c, k) in tc.choices().iter().zip(tc.constraints()) {
            assert!(k.permitted(c));
        }
        let bytes: usize = tc
            .choices()
            .iter()
            .map(|c| if let Choice::Bytes(b) = c { b.len() } else { 0 })
            .sum();
        assert_eq!(tc.total_bytes(), bytes);
        assert!(tc.misaligned().is_empty());
    }

    #[test]
    fn replaying_the_realized_sequence_reproduces_the_values() {
        let mut first = TestCase::random(3, Budget::default());
        let a: Vec<_> = (0..10).map(|_| draw_mixed(&mut first).unwrap()).collect();
        let mut again =
            TestCase::replay(first.choices().to_vec(), Tail::Simplest, Budget::default());
        let b: Vec<_> = (0..10).map(|_| draw_mixed(&mut again).unwrap()).collect();
        assert_eq!(a, b);
        assert_eq!(first.choices(), again.choices());
        assert!(again.misaligned().is_empty());
    }

    #[test]
    fn replay_puns_a_wrong_kind_to_the_simplest_value() {
        let prefix = vec![
            Choice::Boolean(true),
            Choice::Integer(99),
            Choice::Integer(12),
        ];
        let mut tc = TestCase::replay(prefix, Tail::Simplest, Budget::default());
        assert_eq!(tc.draw_integer(10, 20, 15), Ok(15));
        assert_eq!(tc.draw_integer(10, 20, 15), Ok(15));
        assert_eq!(tc.draw_integer(10, 20, 15), Ok(12));
        assert_eq!(tc.misaligned(), [0, 1]);
        assert_eq!(
            tc.choices(),
            [
                Choice::Integer(15),
                Choice::Integer(15),
                Choice::Integer(12)
            ]
        );
    }

    #[test]
    fn replay_puns_bytes_whose_length_no_longer_fits() {
        let prefix = vec![Choice::Bytes(vec![7; 2]), Choice::Bytes(vec![7; 3])];
        let mut tc = TestCase::replay(prefix, Tail::Simplest, Budget::default());
        assert_eq!(tc.draw_bytes(3, 5), Ok(vec![0; 3]));
        assert_eq!(tc.draw_bytes(3, 5), Ok(vec![7; 3]));
        assert_eq!(tc.misaligned(), [0]);
    }

    #[test]
    fn misalignment_is_recorded_only_for_recorded_choices() {
        let mut tc = TestCase::replay(vec![Choice::Boolean(true)], Tail::Simplest, budget(10, 0));
        assert_eq!(tc.draw_bytes(1, 1), Err(Stop::Overrun));
        assert!(tc.choices().is_empty());
        assert!(tc.misaligned().is_empty());
    }

    #[test]
    fn debug_output_names_the_recorded_choices() {
        let mut tc = TestCase::random(1, Budget::default());
        tc.draw_integer(7, 7, 7).unwrap();
        assert!(format!("{tc:?}").contains("Integer(7)"));
    }

    #[test]
    fn simplest_tail_continues_with_the_simplest_values() {
        let mut tc = TestCase::replay(vec![Choice::Integer(11)], Tail::Simplest, Budget::default());
        assert_eq!(draw_mixed(&mut tc), Ok((11, false, vec![0])));
        assert_eq!(draw_mixed(&mut tc), Ok((15, false, vec![0])));
        assert!(tc.misaligned().is_empty());
    }

    #[test]
    fn random_tail_continues_like_a_fresh_random_case() {
        let mut tail = TestCase::replay(vec![], Tail::Random(5), Budget::default());
        let mut fresh = TestCase::random(5, Budget::default());
        for _ in 0..5 {
            assert_eq!(draw_mixed(&mut tail), draw_mixed(&mut fresh));
        }
    }

    #[test]
    fn max_choices_overruns_and_stays_overrun() {
        let mut tc = TestCase::random(1, budget(2, 100));
        assert!(tc.draw_boolean(Probability::HALF).is_ok());
        assert!(tc.draw_boolean(Probability::HALF).is_ok());
        assert_eq!(tc.draw_boolean(Probability::HALF), Err(Stop::Overrun));
        assert_eq!(tc.draw_integer(0, 1, 0), Err(Stop::Overrun));
        assert_eq!(tc.stopped(), Some(Stop::Overrun));
        assert_eq!(tc.choices().len(), 2);
        let mut none = TestCase::random(1, budget(0, 100));
        assert_eq!(none.draw_integer(0, 1, 0), Err(Stop::Overrun));
    }

    #[test]
    fn max_bytes_budget_caps_random_lengths_and_overruns_replays() {
        let mut tc = TestCase::random(1, budget(100, 10));
        for _ in 0..3 {
            let _ = tc.draw_bytes(0, 100);
        }
        assert!(tc.total_bytes() <= 10);
        assert_eq!(tc.draw_bytes(11, 12), Err(Stop::Overrun));

        let mut tc = TestCase::replay(
            vec![Choice::Bytes(vec![1; 6])],
            Tail::Simplest,
            budget(100, 10),
        );
        assert!(tc.draw_bytes(0, 8).is_ok());
        assert_eq!(tc.draw_bytes(5, 8), Err(Stop::Overrun));
        assert_eq!(tc.total_bytes(), 6);
    }

    #[test]
    fn bytes_larger_than_the_budget_overrun_without_allocating_them() {
        for mut tc in [
            TestCase::random(1, Budget::default()),
            TestCase::replay(vec![], Tail::Simplest, Budget::default()),
            TestCase::replay(
                vec![Choice::Boolean(true)],
                Tail::Simplest,
                Budget::default(),
            ),
        ] {
            assert_eq!(tc.draw_bytes(usize::MAX, usize::MAX), Err(Stop::Overrun));
        }
    }

    #[test]
    fn integers_and_booleans_do_not_use_the_byte_budget() {
        let mut tc = TestCase::random(1, budget(100, 0));
        assert!(tc.draw_integer(0, 9, 0).is_ok());
        assert!(tc.draw_boolean(Probability::HALF).is_ok());
        assert_eq!(tc.draw_bytes(0, 5), Ok(vec![]));
    }

    #[test]
    fn invalid_constraints_stop_the_case_without_panicking() {
        let mut tc = TestCase::random(1, Budget::default());
        assert_eq!(tc.draw_integer(5, 4, 0), Err(Stop::Invalid));
        assert_eq!(tc.draw_boolean(Probability::HALF), Err(Stop::Invalid));
        assert!(tc.choices().is_empty());
        let mut tc = TestCase::random(1, Budget::default());
        assert_eq!(tc.draw_bytes(2, 1), Err(Stop::Invalid));
    }

    #[test]
    fn full_u64_range_draws_work() {
        let mut tc = TestCase::random(1, Budget::default());
        assert!(tc.draw_integer(0, u64::MAX, 0).is_ok());
        assert_eq!(tc.draw_integer(u64::MAX, u64::MAX, 0), Ok(u64::MAX));
        let mut tc = TestCase::replay(vec![], Tail::Simplest, Budget::default());
        assert_eq!(tc.draw_integer(0, u64::MAX, u64::MAX), Ok(u64::MAX));
    }

    #[test]
    fn boolean_draws_follow_the_probability() {
        let mut tc = TestCase::random(1, Budget::default());
        for _ in 0..200 {
            assert_eq!(tc.draw_boolean(Probability::NEVER), Ok(false));
            assert_eq!(tc.draw_boolean(Probability::ALWAYS), Ok(true));
        }
    }

    #[test]
    fn reject_is_sticky_and_keeps_the_first_reason() {
        let mut tc = TestCase::random(1, Budget::default());
        assert_eq!(tc.reject(), Stop::Invalid);
        assert_eq!(tc.draw_integer(0, 9, 0), Err(Stop::Invalid));

        let mut tc = TestCase::random(1, budget(0, 0));
        assert_eq!(tc.draw_integer(0, 9, 0), Err(Stop::Overrun));
        assert_eq!(tc.reject(), Stop::Overrun);
    }

    #[test]
    fn spans_record_nesting_and_choice_ranges() {
        let mut tc = TestCase::random(1, Budget::default());
        tc.start_span(OUTER);
        tc.draw_integer(0, 9, 0).unwrap();
        tc.start_span(INNER);
        tc.draw_integer(0, 9, 0).unwrap();
        tc.draw_integer(0, 9, 0).unwrap();
        tc.stop_span(true);
        tc.start_span(INNER);
        tc.stop_span(false);
        tc.draw_integer(0, 9, 0).unwrap();
        tc.stop_span(false);
        let span = |start, end, label, depth, parent, discarded| Span {
            start,
            end,
            label,
            depth,
            parent,
            discarded,
        };
        assert_eq!(
            tc.spans(),
            [
                span(0, 4, OUTER, 0, None, false),
                span(1, 3, INNER, 1, Some(0), true),
                span(3, 3, INNER, 1, Some(0), false),
            ]
        );
    }

    #[test]
    fn unbalanced_stop_span_is_ignored() {
        let mut tc = TestCase::random(1, Budget::default());
        tc.stop_span(true);
        tc.start_span(OUTER);
        tc.stop_span(false);
        tc.stop_span(true);
        assert_eq!(tc.spans().len(), 1);
        assert!(!tc.spans()[0].discarded);
        assert!(tc.draw_integer(0, 9, 0).is_ok());
    }

    #[test]
    fn finish_closes_open_spans_at_the_current_position() {
        let mut tc = TestCase::random(1, Budget::default());
        tc.start_span(OUTER);
        tc.draw_integer(0, 9, 0).unwrap();
        tc.start_span(INNER);
        tc.draw_integer(0, 9, 0).unwrap();
        assert_eq!(tc.spans()[0].end, 0);
        tc.finish();
        assert_eq!((tc.spans()[0].end, tc.spans()[1].end), (2, 2));
        tc.finish();
        tc.stop_span(true);
        assert!(!tc.spans()[1].discarded);
    }

    #[test]
    fn stopping_closes_open_spans_and_blocks_new_ones() {
        let mut tc = TestCase::random(1, budget(1, 0));
        tc.start_span(OUTER);
        tc.draw_integer(0, 9, 0).unwrap();
        assert_eq!(tc.draw_integer(0, 9, 0), Err(Stop::Overrun));
        assert_eq!(tc.spans()[0].end, 1);
        tc.start_span(INNER);
        assert_eq!(tc.spans().len(), 1);
    }

    #[test]
    fn span_budget_overruns_instead_of_growing() {
        let mut tc = TestCase::random(
            1,
            Budget {
                max_spans: 3,
                ..Budget::default()
            },
        );
        for _ in 0..10 {
            tc.start_span(OUTER);
            tc.stop_span(false);
        }
        assert_eq!(tc.spans().len(), 3);
        assert_eq!(tc.draw_integer(0, 9, 0), Err(Stop::Overrun));
    }
}
