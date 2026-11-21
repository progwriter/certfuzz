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
    Bytes {
        data: Vec<u8>,
        pos: usize,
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

    /// A case that reads its choices from `data`, for a fuzzer to drive.
    ///
    /// Every input is accepted and every draw consumes a number of bytes
    /// its constraint fixes, so changing one byte changes only the draw that
    /// reads it (and, for a bytes draw, the length bytes also move where
    /// later draws start). Zero bytes mean "simplest", so short inputs stay
    /// near what shrinking prefers:
    ///
    /// - an integer reads as many bytes (little endian) as its range needs,
    ///   `ceil(log256(max - min + 1))`: none for a forced integer
    ///   (`min == max`), one for a range of up to 256 values, up to 8. They
    ///   are scaled with a multiply-shift (no rejection loop) to a rank `k`
    ///   in `0..=max - min`; the value is the `k`th simplest permitted one
    ///   (nearest `shrink_towards` first, ties below first). A zero input
    ///   is the simplest value, and a one-byte input already reaches the
    ///   non-simplest values of a small range;
    /// - a boolean reads 1 byte `b` and is true when `(b + 1) / 256`
    ///   exceeds `1 - p_true`. Rounding up makes every `p_true > 0`
    ///   reachable (by `b == 255`), and `HALF` is exact. A zero byte is
    ///   `false`. A forced boolean (`NEVER` or `ALWAYS`) reads nothing;
    /// - bytes read a length `k` in `0..=max_len - min_len` (nothing when
    ///   that is 0; 1 byte when it is below 256, else 2 bytes), so the
    ///   length is `min_len + k` and zero is the shortest. Below 65536 the
    ///   bytes are scaled into the range; above it they are `k` itself, so
    ///   small lengths map 1:1 however wide the range is, but a length
    ///   above `min_len + 65535` cannot be produced from bytes. Only then
    ///   is the length cut to what the byte budget has left, and that many
    ///   payload bytes follow;
    /// - a draw that reads something but starts with no input left yields
    ///   the simplest value, and one that runs out part way reads the
    ///   missing bytes as zero.
    ///
    /// The realized choices are recorded like any other backend's, so a
    /// finding can be replayed and shrunk from them.
    #[must_use]
    pub fn from_bytes(data: &[u8], budget: Budget) -> Self {
        Self::with_backend(
            Backend::Bytes {
                data: data.to_vec(),
                pos: 0,
            },
            budget,
        )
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
            Backend::Bytes { data, pos } => {
                bytes_choice(data, pos, constraint, remaining).map(|c| (c, false))
            }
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

/// Reads `N` bytes at `*pos`, zero-padded past the end, and advances.
fn take<const N: usize>(data: &[u8], pos: &mut usize) -> [u8; N] {
    let mut out = [0; N];
    let rest = data.get(*pos..).unwrap_or_default();
    let n = rest.len().min(N);
    out[..n].copy_from_slice(&rest[..n]);
    *pos += n;
    out
}

/// Reads up to `width` (at most 8) bytes at `*pos` as a little-endian
/// integer, zero-padded past the end, and advances.
fn take_le(data: &[u8], pos: &mut usize, width: u32) -> u64 {
    let rest = data.get(*pos..).unwrap_or_default();
    let n = rest.len().min(usize::try_from(width).unwrap_or(8)).min(8);
    let mut out = [0; 8];
    out[..n].copy_from_slice(&rest[..n]);
    *pos += n;
    u64::from_le_bytes(out)
}

/// Maps `x`, uniform over `0..2^bits`, onto `0..=n` (the high bits of
/// `x * (n + 1)`); for `n == u64::MAX` (so `bits == 64`) it is `x`.
fn scale(x: u64, bits: u32, n: u64) -> u64 {
    match n.checked_add(1) {
        None => x,
        Some(m) => {
            let hi = (u128::from(x) * u128::from(m)) >> bits;
            u64::try_from(hi).expect("x < 2^bits, so the product shifted down is at most n")
        }
    }
}

/// The `k`th simplest value of `min..=max` (`k` from 0, in the order of
/// [`Constraint::simplicity_cmp`]): `towards` clamped into the range, then
/// alternating below and above it, then what is left on the longer side.
/// `k` must be at most `max - min`.
pub(super) fn kth_simplest(min: u64, max: u64, towards: u64, k: u64) -> u64 {
    let t = towards.max(min).min(max);
    let (below, above) = (t - min, max - t);
    // `2 * near` is at most `max - min`, so it cannot overflow.
    let near = below.min(above);
    if k <= 2 * near {
        let d = k.div_ceil(2);
        if k % 2 == 1 { t - d } else { t + d }
    } else if below > above {
        t - (k - near)
    } else {
        t + (k - near)
    }
}

/// The choice a byte stream encodes under `constraint`; see
/// [`TestCase::from_bytes`].
fn bytes_choice(
    data: &[u8],
    pos: &mut usize,
    constraint: &Constraint,
    remaining: usize,
) -> Result<Choice, Stop> {
    // Forced draws read nothing, so they are decided before looking for
    // input.
    match *constraint {
        Constraint::Integer { min, max, .. } if min == max => return Ok(Choice::Integer(min)),
        Constraint::Boolean { p_true } if p_true == Probability::NEVER => {
            return Ok(Choice::Boolean(false));
        }
        Constraint::Boolean { p_true } if p_true == Probability::ALWAYS => {
            return Ok(Choice::Boolean(true));
        }
        _ => {}
    }
    if *pos >= data.len() {
        return simplest_choice(constraint, remaining);
    }
    match *constraint {
        Constraint::Integer {
            min,
            max,
            shrink_towards,
        } => {
            let n = max - min;
            let width = (u64::BITS - n.leading_zeros()).div_ceil(8);
            let x = take_le(data, pos, width);
            let k = scale(x, 8 * width, n);
            Ok(Choice::Integer(kth_simplest(min, max, shrink_towards, k)))
        }
        Constraint::Boolean { p_true } => {
            let [b] = take(data, pos);
            let unit = 1_u32 << Probability::BITS;
            let p = p_true.raw();
            Ok(Choice::Boolean(
                b != 0 && (u32::from(b) + 1) << (Probability::BITS - 8) > unit - p,
            ))
        }
        Constraint::Bytes { min_len, max_len } => {
            if min_len > remaining {
                return Err(Stop::Overrun);
            }
            // The length ignores the budget, so what a byte means does not
            // depend on how much of the budget earlier draws used.
            let width = to_u64(max_len - min_len);
            let k = match width {
                0 => 0,
                1..=255 => scale(u64::from(take::<1>(data, pos)[0]), 8, width),
                256..=65535 => scale(u64::from(u16::from_le_bytes(take(data, pos))), 16, width),
                // At most 65535, so below the width: no clamping needed.
                _ => u64::from(u16::from_le_bytes(take(data, pos))),
            };
            // `k` is at most `max_len - min_len`, so it fits back into usize.
            let len = min_len + usize::try_from(k).unwrap_or(max_len - min_len);
            let len = len.min(remaining);
            let have = data.get(*pos..).unwrap_or_default();
            let n = have.len().min(len);
            let mut bytes = have[..n].to_vec();
            *pos += n;
            bytes.resize(len, 0);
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

    fn from_bytes(data: &[u8]) -> TestCase {
        TestCase::from_bytes(data, Budget::default())
    }

    #[test]
    fn byte_integers_scale_what_they_read_into_the_range() {
        // 11 values: one byte, rank = byte * 11 / 256.
        let int = |data: &[u8]| from_bytes(data).draw_integer(10, 20, 15);
        assert_eq!(int(&[0]), Ok(15));
        assert_eq!(int(&[0xff]), Ok(20));
        assert_eq!(int(&[0x40]), Ok(16));
        assert_eq!(int(&[0x80]), Ok(12));
        // 10 values towards 0: the rank is the value.
        assert_eq!(from_bytes(&[0x80]).draw_integer(0, 9, 0), Ok(5));
        // 1001 values: two bytes, rank = (b0 + 256 * b1) * 1001 / 65536.
        let wide = |data: &[u8]| from_bytes(data).draw_integer(0, 1000, 0);
        assert_eq!(wide(&[0, 0]), Ok(0));
        assert_eq!(wide(&[0, 0x80]), Ok(500));
        assert_eq!(wide(&[0xff, 0xff]), Ok(1000));
        // The full range reads all 8 bytes.
        let mut tc = from_bytes(&[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(
            tc.draw_integer(0, u64::MAX, 0),
            Ok(u64::from_le_bytes([1, 2, 3, 4, 5, 6, 7, 8]))
        );
        let mut tc = from_bytes(&[0xff; 8]);
        assert_eq!(tc.draw_integer(u64::MAX, u64::MAX, 0), Ok(u64::MAX));
    }

    #[test]
    fn a_one_byte_input_reaches_values_other_than_the_simplest_in_a_small_range() {
        let values: std::collections::BTreeSet<u64> = (0..=255)
            .map(|b| from_bytes(&[b]).draw_integer(0, 9, 0).unwrap())
            .collect();
        assert_eq!(values, (0..=9).collect());
    }

    #[test]
    fn integers_read_ceil_log256_of_their_range_size_in_bytes() {
        let data: Vec<u8> = (1..=16).collect();
        // How many bytes `draw_integer(0, n, 0)` consumed: the next
        // full-range draw starts there.
        let width = |n: u64| {
            let mut tc = from_bytes(&data);
            tc.draw_integer(0, n, 0).unwrap();
            let next = tc.draw_integer(0, u64::MAX, 0).unwrap().to_le_bytes();
            usize::from(next[0]) - 1
        };
        assert_eq!(width(0), 0);
        for (n, bytes) in [
            (1, 1),
            (255, 1),
            (256, 2),
            (65_535, 2),
            (65_536, 3),
            ((1 << 24) - 1, 3),
            (1 << 24, 4),
            ((1 << 56) - 1, 7),
            (1 << 56, 8),
            (u64::MAX, 8),
        ] {
            assert_eq!(width(n), bytes, "n = {n}");
        }
    }

    #[test]
    fn forced_booleans_read_no_byte_even_with_no_input_left() {
        for data in [&[][..], &[0, 0, 0]] {
            let mut tc = from_bytes(data);
            assert_eq!(tc.draw_boolean(Probability::ALWAYS), Ok(true));
            assert_eq!(tc.draw_boolean(Probability::NEVER), Ok(false));
        }
        // Nothing was consumed: the byte is still there for the next draw.
        let mut tc = from_bytes(&[0xff]);
        assert_eq!(tc.draw_boolean(Probability::ALWAYS), Ok(true));
        assert_eq!(tc.draw_boolean(Probability::NEVER), Ok(false));
        assert_eq!(tc.draw_boolean(Probability::HALF), Ok(true));
    }

    #[test]
    fn byte_booleans_compare_the_byte_to_the_probability() {
        let draw = |b: u8, p| from_bytes(&[b]).draw_boolean(p);
        assert_eq!(draw(0, Probability::HALF), Ok(false));
        assert_eq!(draw(127, Probability::HALF), Ok(false));
        assert_eq!(draw(128, Probability::HALF), Ok(true));
        assert_eq!(draw(255, Probability::NEVER), Ok(false));
        assert_eq!(draw(0, Probability::ALWAYS), Ok(true));
    }

    #[test]
    fn kth_simplest_follows_the_simplicity_order() {
        for min in 0..4 {
            for max in min..6 {
                for towards in 0..8 {
                    let c = Constraint::Integer {
                        min,
                        max,
                        shrink_towards: towards,
                    };
                    let mut all: Vec<Choice> = (min..=max).map(Choice::Integer).collect();
                    all.sort_by(|a, b| c.simplicity_cmp(a, b).unwrap());
                    for (k, want) in all.iter().enumerate() {
                        let k = u64::try_from(k).unwrap();
                        assert_eq!(
                            Choice::Integer(kth_simplest(min, max, towards, k)),
                            *want,
                            "{c:?} k={k}"
                        );
                    }
                }
            }
        }
        assert_eq!(kth_simplest(0, u64::MAX, 0, u64::MAX), u64::MAX);
        assert_eq!(kth_simplest(0, u64::MAX, u64::MAX, u64::MAX), 0);
        assert_eq!(kth_simplest(0, u64::MAX, 1 << 63, u64::MAX), 0);
    }

    #[test]
    fn zero_bytes_and_exhausted_input_both_mean_the_simplest_value() {
        let constraints = [
            Constraint::Integer {
                min: 3,
                max: 90,
                shrink_towards: 40,
            },
            Constraint::Integer {
                min: 0,
                max: u64::MAX,
                shrink_towards: 1 << 63,
            },
            Constraint::Integer {
                min: 5,
                max: 5,
                shrink_towards: 0,
            },
            Constraint::Boolean {
                p_true: Probability::HALF,
            },
            Constraint::Boolean {
                p_true: Probability::NEVER,
            },
            Constraint::Bytes {
                min_len: 2,
                max_len: 9,
            },
            Constraint::Bytes {
                min_len: 0,
                max_len: 100_000,
            },
        ];
        for c in constraints {
            let mut pos = 0;
            let zeros = bytes_choice(&[0; 40], &mut pos, &c, usize::MAX).unwrap();
            let mut pos = 0;
            let none = bytes_choice(&[], &mut pos, &c, usize::MAX).unwrap();
            assert_eq!(zeros, c.simplest(), "{c:?}");
            assert_eq!(none, c.simplest(), "{c:?}");
        }
    }

    #[test]
    fn a_short_input_stays_near_shrink_towards_in_a_huge_range() {
        let mut tc = from_bytes(&[1]);
        assert_eq!(tc.draw_integer(0, u64::MAX, 1 << 63), Ok((1 << 63) - 1));
        let mut tc = from_bytes(&[2]);
        assert_eq!(tc.draw_integer(0, u64::MAX, 1 << 63), Ok((1 << 63) + 1));
    }

    #[test]
    fn forced_integers_read_no_bytes() {
        let mut tc = from_bytes(&[9, 8, 7, 6, 5, 4, 3, 2]);
        assert_eq!(tc.draw_integer(5, 5, 5), Ok(5));
        assert_eq!(tc.draw_integer(u64::MAX, u64::MAX, 0), Ok(u64::MAX));
        assert_eq!(
            tc.draw_integer(0, u64::MAX, 0),
            Ok(u64::from_le_bytes([9, 8, 7, 6, 5, 4, 3, 2]))
        );
    }

    #[test]
    fn byte_booleans_round_up_so_every_probability_is_reachable() {
        let one_unit = Probability::new(1).unwrap();
        let draw = |b: u8, p| from_bytes(&[b]).draw_boolean(p);
        assert_eq!(draw(255, one_unit), Ok(true));
        assert_eq!(draw(254, one_unit), Ok(false));
        assert_eq!(draw(255, Probability::NEVER), Ok(false));
        let below_always = Probability::new(Probability::ALWAYS.raw() - 1).unwrap();
        assert_eq!(draw(0, below_always), Ok(false));
        assert_eq!(draw(1, below_always), Ok(true));
        assert_eq!(draw(0, Probability::ALWAYS), Ok(true));
        let three_quarters = Probability::new(3 << (Probability::BITS - 2)).unwrap();
        let trues = (0..=255).filter(|b| draw(*b, three_quarters) == Ok(true));
        assert_eq!(trues.count(), 192);
        let trues = (0..=255).filter(|b| draw(*b, Probability::HALF) == Ok(true));
        assert_eq!(trues.count(), 128);
    }

    #[test]
    fn small_byte_lengths_are_reachable_in_a_huge_range() {
        for n in 1..=15_u8 {
            let mut data = vec![n, 0];
            data.resize(2 + 15, 0xaa);
            let got = from_bytes(&data).draw_bytes(0, usize::MAX).unwrap();
            assert_eq!(got.len(), usize::from(n));
            assert_eq!(got, vec![0xaa; usize::from(n)]);
        }
        let got = from_bytes(&[0xff, 0xff]).draw_bytes(0, usize::MAX).unwrap();
        assert_eq!(got.len(), 65535);
    }

    #[test]
    fn the_decoded_length_does_not_depend_on_the_byte_budget() {
        let mut data = vec![0x80, 0x80];
        data.resize(400, 7);
        let len = |max_bytes: usize| {
            let mut tc = TestCase::from_bytes(&data, budget(10, max_bytes));
            let n = tc.draw_bytes(0, 300).unwrap().len();
            (n, tc.draw_boolean(Probability::HALF))
        };
        assert_eq!(len(1000).0, 151);
        assert_eq!(len(200).0, 151);
        assert_eq!(len(100).0, 100);
        assert_eq!(len(0).0, 0);
        let mut tc = TestCase::from_bytes(&data, budget(10, 100));
        assert_eq!(tc.draw_bytes(10, 300).unwrap().len(), 100);
    }

    #[test]
    fn byte_strings_read_a_length_then_the_payload() {
        let mut tc = from_bytes(&[255, 1, 2, 3, 4]);
        assert_eq!(tc.draw_bytes(1, 3), Ok(vec![1, 2, 3]));
        assert_eq!(tc.draw_boolean(Probability::HALF), Ok(false));
        let mut tc = from_bytes(&[0, 9]);
        assert_eq!(tc.draw_bytes(1, 3), Ok(vec![9]));
        let mut tc = from_bytes(&[5, 6, 7]);
        assert_eq!(tc.draw_bytes(2, 2), Ok(vec![5, 6]));
        assert_eq!(tc.draw_bytes(0, 1), Ok(vec![]));
        let mut tc = from_bytes(&[0xff, 0xff, 1]);
        assert_eq!(
            tc.draw_bytes(0, 300),
            Ok({
                let mut v = vec![1];
                v.resize(300, 0);
                v
            })
        );
    }

    #[test]
    fn exhausted_input_gives_the_simplest_value_and_partial_reads_pad_with_zeros() {
        let mut tc = from_bytes(&[]);
        assert_eq!(draw_mixed(&mut tc), Ok((15, false, vec![0])));
        let mut tc = from_bytes(&[1]);
        assert_eq!(tc.draw_integer(0, u64::MAX, 7), Ok(6));
        assert_eq!(tc.draw_integer(0, u64::MAX, 7), Ok(7));
        let mut tc = from_bytes(&[255, 9]);
        assert_eq!(tc.draw_bytes(0, 3), Ok(vec![9, 0, 0]));
    }

    #[test]
    fn byte_draws_are_recorded_and_replay_to_the_same_values() {
        let data: Vec<u8> = (0..60)
            .map(|i| u8::try_from((i * 37 + 11) % 256).unwrap())
            .collect();
        let mut tc = from_bytes(&data);
        let vals: Vec<_> = (0..4).map(|_| draw_mixed(&mut tc)).collect();
        assert_eq!(tc.choices().len(), 12);
        for (c, k) in tc.choices().iter().zip(tc.constraints()) {
            assert!(k.permitted(c));
        }
        let mut again = TestCase::replay(tc.choices().to_vec(), Tail::Simplest, Budget::default());
        let vals2: Vec<_> = (0..4).map(|_| draw_mixed(&mut again)).collect();
        assert_eq!(vals, vals2);
        assert!(again.misaligned().is_empty());
    }

    #[test]
    fn byte_strings_are_cut_to_the_byte_budget() {
        let mut tc = TestCase::from_bytes(&[255; 40], budget(10, 5));
        assert_eq!(tc.draw_bytes(0, 100).map(|b| b.len()), Ok(5));
        assert_eq!(tc.draw_bytes(1, 100), Err(Stop::Overrun));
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
