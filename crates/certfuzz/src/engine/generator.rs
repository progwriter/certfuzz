// SPDX-License-Identifier: Apache-2.0
//! Generators and combinators: values built from [`TestCase`] draws.
//!
//! A [`Generator`] draws a value; closures `Fn(&mut TestCase) -> Result<T,
//! Stop>` are generators, and so is what every function here returns.
//! Combinators are generic functions returning `impl Generator<T>`, so a
//! composed generator is one concrete closure type with no allocation or
//! dynamic dispatch. The only `dyn` is where alternatives of different
//! closure types must share a slice ([`one_of`], [`weighted`]) and where a
//! recursive generator hands itself to its own definition. A generator is
//! moved into the combinator that uses it; to use one twice, wrap it in a
//! closure that borrows it.
//!
//! Each combinator opens a span around its draws, labelled `gen.<name>`, so
//! the shrinker can delete or simplify the whole value. Draws propagate
//! [`Stop`] with `?`; the case closes the spans such an early return leaves
//! open.
//!
//! Dependent values stay consistent under shrinking because the shrinker
//! edits choices and the value is derived from them again ([`bind`]).
//!
//! Must not contain ASN.1 or X.509 knowledge.

use std::marker::PhantomData;
use std::ops::RangeInclusive;

use super::choice::Probability;
use super::span::SpanLabel;
use super::test_case::{Stop, TestCase};

/// Something that draws a `T` from a [`TestCase`].
pub trait Generator<T> {
    /// Draws a value, or says why the case cannot continue.
    ///
    /// # Errors
    ///
    /// The [`Stop`] a draw or the generator itself gave up with.
    fn draw(&self, tc: &mut TestCase) -> Result<T, Stop>;
}

impl<T, F: Fn(&mut TestCase) -> Result<T, Stop>> Generator<T> for F {
    fn draw(&self, tc: &mut TestCase) -> Result<T, Stop> {
        self(tc)
    }
}

const JUST: SpanLabel = SpanLabel::from_name("gen.just");
const INTEGERS: SpanLabel = SpanLabel::from_name("gen.integers");
const SIGNED: SpanLabel = SpanLabel::from_name("gen.signed");
const BOOLEANS: SpanLabel = SpanLabel::from_name("gen.booleans");
const BYTES: SpanLabel = SpanLabel::from_name("gen.bytes");
const MAP: SpanLabel = SpanLabel::from_name("gen.map");
const FILTER: SpanLabel = SpanLabel::from_name("gen.filter");
const FILTER_ATTEMPT: SpanLabel = SpanLabel::from_name("gen.filter.attempt");
const BIND: SpanLabel = SpanLabel::from_name("gen.bind");
pub(super) const ONE_OF: SpanLabel = SpanLabel::from_name("gen.one_of");
pub(super) const WEIGHTED: SpanLabel = SpanLabel::from_name("gen.weighted");
const OPTION: SpanLabel = SpanLabel::from_name("gen.option");
const VEC: SpanLabel = SpanLabel::from_name("gen.vec");
const VEC_ELEMENT: SpanLabel = SpanLabel::from_name("gen.vec.element");
const RECURSIVE: SpanLabel = SpanLabel::from_name("gen.recursive");

/// Chance of another element in [`vec`] once the minimum is reached.
const MORE: Probability = match Probability::new(3 << (Probability::BITS - 2)) {
    Some(p) => p,
    None => unreachable!(),
};

/// How many times [`filter`] draws before it gives the case up as invalid.
const FILTER_ATTEMPTS: usize = 3;

/// Runs `f` inside a span, closing it however `f` ends.
fn spanned<T>(
    tc: &mut TestCase,
    label: SpanLabel,
    f: impl FnOnce(&mut TestCase) -> Result<T, Stop>,
) -> Result<T, Stop> {
    tc.start_span(label);
    let out = f(tc);
    tc.stop_span(false);
    out
}

/// Always `value`; draws nothing.
pub fn just<T: Clone>(value: T) -> impl Generator<T> {
    move |tc: &mut TestCase| spanned(tc, JUST, |_| Ok(value.clone()))
}

/// An integer in `range`, shrinking towards its start. An empty range makes
/// the case [`Stop::Invalid`].
pub fn integers(range: RangeInclusive<u64>) -> impl Generator<u64> {
    move |tc: &mut TestCase| {
        spanned(tc, INTEGERS, |tc| {
            tc.draw_integer(*range.start(), *range.end(), *range.start())
        })
    }
}

/// An integer in `range`, shrinking towards zero (or the end of the range
/// nearest to it). Signed values are drawn as `u64` with `i64::MIN` mapped
/// to 0, which keeps the order, so no format or backend knows about signs.
pub fn signed(range: RangeInclusive<i64>) -> impl Generator<i64> {
    move |tc: &mut TestCase| {
        spanned(tc, SIGNED, |tc| {
            let (lo, hi) = (*range.start(), *range.end());
            let towards = 0.clamp(lo.min(hi), hi.max(lo));
            let v = tc.draw_integer(bias(lo), bias(hi), bias(towards))?;
            Ok(i64::MIN.wrapping_add_unsigned(v))
        })
    }
}

fn bias(v: i64) -> u64 {
    v.abs_diff(i64::MIN)
}

/// A fair boolean, shrinking to `false`.
pub fn booleans() -> impl Generator<bool> {
    |tc: &mut TestCase| spanned(tc, BOOLEANS, |tc| tc.draw_boolean(Probability::HALF))
}

/// A byte string whose length is in `len`, shrinking to the shortest, all
/// zeros.
pub fn bytes(len: RangeInclusive<usize>) -> impl Generator<Vec<u8>> {
    move |tc: &mut TestCase| spanned(tc, BYTES, |tc| tc.draw_bytes(*len.start(), *len.end()))
}

/// `f` applied to what `gen_t` draws.
pub fn map<T, U>(gen_t: impl Generator<T>, f: impl Fn(T) -> U) -> impl Generator<U> {
    move |tc: &mut TestCase| spanned(tc, MAP, |tc| gen_t.draw(tc).map(&f))
}

/// What `gen_t` draws, retried while `pred` is false.
///
/// After three failed attempts the case is [`Stop::Invalid`]. Failed
/// attempts stay in the choice sequence as discarded spans, so replay
/// reproduces the same retries and the shrinker can drop them.
pub fn filter<T>(gen_t: impl Generator<T>, pred: impl Fn(&T) -> bool) -> impl Generator<T> {
    move |tc: &mut TestCase| {
        spanned(tc, FILTER, |tc| {
            for _ in 0..FILTER_ATTEMPTS {
                tc.start_span(FILTER_ATTEMPT);
                let v = gen_t.draw(tc);
                let ok = v.as_ref().is_ok_and(&pred);
                tc.stop_span(!ok);
                if ok || v.is_err() {
                    return v;
                }
            }
            Err(tc.reject())
        })
    }
}

/// Dependent generation: draws a `T`, then the value of the generator `f`
/// builds from it.
pub fn bind<T, U, G: Generator<U>>(
    gen_t: impl Generator<T>,
    f: impl Fn(T) -> G,
) -> impl Generator<U> {
    move |tc: &mut TestCase| {
        spanned(tc, BIND, |tc| {
            let t = gen_t.draw(tc)?;
            f(t).draw(tc)
        })
    }
}

/// One of `alts`, picked by an index choice, so shrinking prefers earlier
/// ones. No alternatives makes the case [`Stop::Invalid`].
pub fn one_of<'a, T>(alts: &'a [&'a dyn Generator<T>]) -> impl Generator<T> + 'a {
    move |tc: &mut TestCase| {
        spanned(tc, ONE_OF, |tc| {
            let Some(last) = alts.len().checked_sub(1) else {
                return Err(tc.reject());
            };
            let i = tc.draw_integer(0, to_u64(last), 0)?;
            match usize::try_from(i).ok().and_then(|i| alts.get(i)) {
                Some(alt) => alt.draw(tc),
                None => Err(tc.reject()),
            }
        })
    }
}

/// Like [`one_of`], with integer weights: an alternative with weight `w` is
/// picked `w` times in `sum of weights` on average. Weights are integers
/// (no floats) and zero-weight alternatives are never picked. Shrinking
/// prefers earlier alternatives. If every weight is zero the case is
/// [`Stop::Invalid`].
pub fn weighted<'a, T>(alts: &'a [(u32, &'a dyn Generator<T>)]) -> impl Generator<T> + 'a {
    move |tc: &mut TestCase| {
        spanned(tc, WEIGHTED, |tc| {
            let total: u64 = alts.iter().map(|(w, _)| u64::from(*w)).sum();
            let Some(last) = total.checked_sub(1) else {
                return Err(tc.reject());
            };
            let mut point = tc.draw_integer(0, last, 0)?;
            for (w, g) in alts {
                let w = u64::from(*w);
                if point < w {
                    return g.draw(tc);
                }
                point -= w;
            }
            Err(tc.reject())
        })
    }
}

/// `None` or `Some` of what `gen_t` draws; shrinks to `None`.
pub fn option<T>(gen_t: impl Generator<T>) -> impl Generator<Option<T>> {
    move |tc: &mut TestCase| {
        spanned(tc, OPTION, |tc| {
            if tc.draw_boolean(Probability::HALF)? {
                gen_t.draw(tc).map(Some)
            } else {
                Ok(None)
            }
        })
    }
}

/// A vector of `len` elements drawn from `gen_t`.
///
/// Every element is preceded by a "more?" boolean: true with probability
/// 3/4 once the minimum is reached, and forced true (drawn under
/// [`Probability::ALWAYS`]) below it. Below the minimum the recorded value
/// is not consulted, so a replayed `false` there does not end the vector.
/// The `gen.vec.element` span covers the boolean and the element, so
/// deleting the span deletes exactly that element, whether or not it is
/// below the minimum, and shrinking ends the vector early. The span of the
/// boolean that ends the vector is closed as discarded; no boolean follows
/// the last allowed element. An empty range makes the case
/// [`Stop::Invalid`].
pub fn vec<T>(len: RangeInclusive<usize>, gen_t: impl Generator<T>) -> impl Generator<Vec<T>> {
    move |tc: &mut TestCase| {
        spanned(tc, VEC, |tc| {
            let (min, max) = (*len.start(), *len.end());
            if min > max {
                return Err(tc.reject());
            }
            let mut out = Vec::new();
            while out.len() < max {
                // The span opens before the "more?" boolean, so deleting it
                // deletes the element together with its boolean.
                tc.start_span(VEC_ELEMENT);
                let more = tc.draw_boolean(if out.len() < min {
                    Probability::ALWAYS
                } else {
                    MORE
                })?;
                if out.len() >= min && !more {
                    tc.stop_span(true);
                    break;
                }
                let element = gen_t.draw(tc)?;
                tc.stop_span(false);
                out.push(element);
            }
            Ok(out)
        })
    }
}

/// What `gen_t` draws, inside a span of the caller's `label`, so a caller
/// can tell the shrinker what a value is (the combinators here only know
/// their own `gen.*` labels). Wrap a [`vec()`]'s element generator to label
/// its elements, or the whole [`vec()`] to label the vector.
pub fn labeled<T>(label: SpanLabel, gen_t: impl Generator<T>) -> impl Generator<T> {
    move |tc: &mut TestCase| spanned(tc, label, |tc| gen_t.draw(tc))
}

/// Deepest [`recursive`] ever goes, whatever depth it is asked for.
///
/// Each level is a few nested calls on the thread's stack, so an unbounded
/// depth lets a byte input of all `0xff` (every boolean true) overflow it.
/// In a debug build, a realistic nested branch (`labeled`, `vec`, `option`,
/// `one_of`, `map`, `filter` and `bind` around `inner`) uses about 5.3 KB
/// per level, so 256 levels take 65% of a 2 MiB stack and leave little for
/// the callers. 64 takes about 16%, and matches the default depth limit of
/// the DER reader; certificates nest nowhere near this deep.
pub const MAX_RECURSION_DEPTH: usize = 64;

/// A recursive structure at most `max_depth` levels deep, and never deeper
/// than [`MAX_RECURSION_DEPTH`].
///
/// Every level draws a "branch?" boolean that picks `branch` (true) or
/// `leaf`. At the bottom level the boolean is forced false
/// ([`Probability::NEVER`], whatever a replay recorded) but still drawn, so
/// every level has the same layout and a leaf found at the bottom can be
/// copied up to any level by the shrinker. `branch` gets a generator for the
/// level below, which it may use any number of times. Shrinking prefers
/// `leaf`.
pub fn recursive<T, B>(max_depth: usize, leaf: impl Generator<T>, branch: B) -> impl Generator<T>
where
    B: Fn(&dyn Generator<T>, &mut TestCase) -> Result<T, Stop>,
{
    let depth = max_depth.min(MAX_RECURSION_DEPTH);
    move |tc: &mut TestCase| {
        Level {
            leaf: &leaf,
            branch: &branch,
            depth,
            marker: PhantomData,
        }
        .draw(tc)
    }
}

/// One level of [`recursive`]: itself a generator, so `branch` can recurse.
struct Level<'a, T, L, B> {
    leaf: &'a L,
    branch: &'a B,
    depth: usize,
    marker: PhantomData<fn() -> T>,
}

impl<T, L, B> Generator<T> for Level<'_, T, L, B>
where
    L: Generator<T>,
    B: Fn(&dyn Generator<T>, &mut TestCase) -> Result<T, Stop>,
{
    fn draw(&self, tc: &mut TestCase) -> Result<T, Stop> {
        spanned(tc, RECURSIVE, |tc| {
            let below = self.depth.checked_sub(1);
            let branch = tc.draw_boolean(if below.is_some() {
                Probability::HALF
            } else {
                Probability::NEVER
            })?;
            match below {
                Some(below) if branch => {
                    let inner = Level {
                        leaf: self.leaf,
                        branch: self.branch,
                        depth: below,
                        marker: PhantomData,
                    };
                    (self.branch)(&inner, tc)
                }
                _ => self.leaf.draw(tc),
            }
        })
    }
}

/// `usize` is at most 64 bits on every supported target.
fn to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{Budget, Choice, Span, Tail};

    fn from_bytes(data: &[u8]) -> TestCase {
        TestCase::from_bytes(data, Budget::default())
    }

    fn random(seed: u64) -> TestCase {
        TestCase::random(seed, Budget::default())
    }

    fn labels(tc: &TestCase) -> Vec<SpanLabel> {
        tc.spans().iter().map(|s| s.label).collect()
    }

    fn span_of(tc: &TestCase, label: SpanLabel) -> Span {
        *tc.spans().iter().find(|s| s.label == label).unwrap()
    }

    #[test]
    fn just_draws_nothing_but_opens_a_span() {
        let mut tc = random(1);
        assert_eq!(just("x").draw(&mut tc), Ok("x"));
        assert!(tc.choices().is_empty());
        assert_eq!(labels(&tc), [JUST]);
    }

    #[test]
    fn closures_are_generators() {
        let mut tc = random(1);
        let g = |tc: &mut TestCase| tc.draw_integer(3, 3, 3);
        assert_eq!(Generator::draw(&g, &mut tc), Ok(3));
        assert_eq!(map(g, |n| n + 1).draw(&mut tc), Ok(4));
    }

    #[test]
    fn integers_stay_in_range_and_shrink_towards_the_start() {
        for seed in 0..50 {
            let mut tc = random(seed);
            assert!((5..=9).contains(&integers(5..=9).draw(&mut tc).unwrap()));
        }
        let mut tc = TestCase::replay(vec![], Tail::Simplest, Budget::default());
        assert_eq!(integers(5..=9).draw(&mut tc), Ok(5));
        assert_eq!(labels(&tc), [INTEGERS]);
    }

    #[test]
    fn signed_covers_negative_ranges_and_shrinks_towards_zero() {
        let mut seen = std::collections::BTreeSet::new();
        for seed in 0..200 {
            let v = signed(-3..=4).draw(&mut random(seed)).unwrap();
            assert!((-3..=4).contains(&v));
            seen.insert(v);
        }
        assert_eq!(seen.len(), 8);
        let simplest = |g: &dyn Generator<i64>| {
            g.draw(&mut TestCase::replay(
                vec![],
                Tail::Simplest,
                Budget::default(),
            ))
        };
        assert_eq!(simplest(&signed(-3..=4)), Ok(0));
        assert_eq!(simplest(&signed(-9..=-2)), Ok(-2));
        assert_eq!(simplest(&signed(2..=9)), Ok(2));
        assert_eq!(simplest(&signed(i64::MIN..=i64::MAX)), Ok(0));
        let mut tc = random(3);
        assert!(signed(i64::MIN..=i64::MAX).draw(&mut tc).is_ok());
        let mut tc = TestCase::replay(vec![Choice::Integer(0)], Tail::Simplest, Budget::default());
        assert_eq!(signed(i64::MIN..=i64::MIN + 1).draw(&mut tc), Ok(i64::MIN));
    }

    #[test]
    fn short_byte_inputs_give_small_signed_values() {
        let from = |data: &[u8]| signed(i64::MIN..=i64::MAX).draw(&mut from_bytes(data));
        assert_eq!(from(&[]), Ok(0));
        assert_eq!(from(&[0; 8]), Ok(0));
        assert_eq!(from(&[1]), Ok(-1));
        assert_eq!(from(&[2]), Ok(1));
        assert_eq!(from(&[3]), Ok(-2));
        let mut tc = from_bytes(&[1]);
        assert_eq!(signed(-5..=100).draw(&mut tc), Ok(0));
    }

    #[test]
    fn booleans_draw_both_values_and_shrink_to_false() {
        let draws: Vec<bool> = (0..50)
            .map(|s| booleans().draw(&mut random(s)).unwrap())
            .collect();
        assert!(draws.contains(&true) && draws.contains(&false));
        let mut tc = TestCase::replay(vec![], Tail::Simplest, Budget::default());
        assert_eq!(booleans().draw(&mut tc), Ok(false));
    }

    #[test]
    fn bytes_respect_the_length_range() {
        for seed in 0..50 {
            let b = bytes(2..=5).draw(&mut random(seed)).unwrap();
            assert!((2..=5).contains(&b.len()));
        }
        let mut tc = TestCase::replay(vec![], Tail::Simplest, Budget::default());
        assert_eq!(bytes(2..=5).draw(&mut tc), Ok(vec![0, 0]));
    }

    #[test]
    #[expect(
        clippy::reversed_empty_ranges,
        reason = "empty ranges are exactly what is under test"
    )]
    fn empty_ranges_make_the_case_invalid() {
        assert_eq!(integers(9..=5).draw(&mut random(1)), Err(Stop::Invalid));
        assert_eq!(signed(1..=0).draw(&mut random(1)), Err(Stop::Invalid));
        assert_eq!(bytes(5..=2).draw(&mut random(1)), Err(Stop::Invalid));
    }

    #[test]
    fn map_transforms_inside_its_own_span() {
        let mut tc = random(1);
        let v = map(integers(0..=9), |n| n * 100).draw(&mut tc).unwrap();
        assert_eq!(v % 100, 0);
        assert_eq!(labels(&tc), [MAP, INTEGERS]);
        assert_eq!(tc.spans()[1].parent, Some(0));
    }

    #[test]
    fn filter_retries_then_gives_up_as_invalid() {
        let mut tc = random(1);
        let even = filter(integers(0..=1_000_000), |n| n % 2 == 0);
        assert_eq!(even.draw(&mut tc).unwrap() % 2, 0);

        let mut tc = random(1);
        assert_eq!(
            filter(integers(0..=9), |_| false).draw(&mut tc),
            Err(Stop::Invalid)
        );
        assert_eq!(tc.choices().len(), FILTER_ATTEMPTS);
        assert!(
            tc.spans()
                .iter()
                .filter(|s| s.label == FILTER_ATTEMPT)
                .all(|s| s.discarded)
        );
        assert_eq!(tc.stopped(), Some(Stop::Invalid));
    }

    #[test]
    fn filter_marks_only_failed_attempts_discarded() {
        let mut tc = TestCase::replay(
            vec![Choice::Integer(1), Choice::Integer(3), Choice::Integer(4)],
            Tail::Simplest,
            Budget::default(),
        );
        let even = filter(integers(0..=9), |n| n % 2 == 0);
        assert_eq!(even.draw(&mut tc), Ok(4));
        let attempts: Vec<bool> = tc
            .spans()
            .iter()
            .filter(|s| s.label == FILTER_ATTEMPT)
            .map(|s| s.discarded)
            .collect();
        assert_eq!(attempts, [true, true, false]);
    }

    #[test]
    fn filter_passes_a_stop_through_without_retrying() {
        let mut tc = TestCase::random(
            1,
            Budget {
                max_choices: 0,
                ..Budget::default()
            },
        );
        assert_eq!(
            filter(integers(0..=9), |_| true).draw(&mut tc),
            Err(Stop::Overrun)
        );
    }

    #[test]
    fn bind_chooses_the_second_generator_from_the_first_value() {
        let sized = bind(integers(0..=6), |n| {
            let len = usize::try_from(n).unwrap();
            bytes(len..=len)
        });
        let mut lens = std::collections::BTreeSet::new();
        for seed in 0..100 {
            let mut tc = random(seed);
            let b = sized.draw(&mut tc).unwrap();
            lens.insert(b.len());
            let Choice::Integer(n) = tc.choices()[0] else {
                panic!("first choice is the length");
            };
            assert_eq!(u64::try_from(b.len()).unwrap(), n);
            assert_eq!(labels(&tc), [BIND, INTEGERS, BYTES]);
        }
        assert_eq!(lens.len(), 7);
    }

    #[test]
    fn bind_rederives_the_dependent_part_when_the_first_choice_changes() {
        let sized = bind(integers(0..=6), |n| {
            let len = usize::try_from(n).unwrap();
            bytes(len..=len)
        });
        let mut tc = random(5);
        sized.draw(&mut tc).unwrap();
        let mut choices = tc.choices().to_vec();
        choices[0] = Choice::Integer(2);
        let mut tc = TestCase::replay(choices, Tail::Simplest, Budget::default());
        let b = sized.draw(&mut tc).unwrap();
        assert_eq!(b.len(), 2);
    }

    #[test]
    fn one_of_picks_by_index_and_prefers_the_first() {
        let (a, b) = (just(1), just(2));
        let alts: [&dyn Generator<i32>; 2] = [&a, &b];
        let g = one_of(&alts);
        let seen: std::collections::BTreeSet<i32> =
            (0..50).map(|s| g.draw(&mut random(s)).unwrap()).collect();
        assert_eq!(seen.len(), 2);
        let mut tc = TestCase::replay(vec![], Tail::Simplest, Budget::default());
        assert_eq!(g.draw(&mut tc), Ok(1));
        assert_eq!(labels(&tc), [ONE_OF, JUST]);
        assert_eq!(tc.choices(), [Choice::Integer(0)]);
        let none = one_of::<i32>(&[]);
        assert_eq!(none.draw(&mut random(1)), Err(Stop::Invalid));
    }

    #[test]
    fn weighted_follows_the_weights() {
        let (a, b, c) = (just('a'), just('b'), just('c'));
        let alts: [(u32, &dyn Generator<char>); 3] = [(1, &a), (0, &b), (3, &c)];
        let g = weighted(&alts);
        let mut counts = [0_u32; 3];
        for seed in 0..400 {
            match g.draw(&mut random(seed)).unwrap() {
                'a' => counts[0] += 1,
                'b' => counts[1] += 1,
                _ => counts[2] += 1,
            }
        }
        assert_eq!(counts[1], 0);
        assert!(counts[2] > counts[0] * 2, "{counts:?}");
        assert!(counts[0] > 40, "{counts:?}");
        let mut tc = TestCase::replay(vec![], Tail::Simplest, Budget::default());
        assert_eq!(g.draw(&mut tc), Ok('a'));
        let none: [(u32, &dyn Generator<char>); 1] = [(0, &a)];
        let zero = weighted(&none);
        assert_eq!(zero.draw(&mut random(1)), Err(Stop::Invalid));
        let mut tc = TestCase::replay(vec![Choice::Integer(1)], Tail::Simplest, Budget::default());
        assert_eq!(g.draw(&mut tc), Ok('c'));
    }

    #[test]
    fn option_shrinks_to_none() {
        let g = option(integers(0..=9));
        let draws: Vec<_> = (0..50).map(|s| g.draw(&mut random(s)).unwrap()).collect();
        assert!(draws.iter().any(Option::is_none) && draws.iter().any(Option::is_some));
        let mut tc = TestCase::replay(vec![], Tail::Simplest, Budget::default());
        assert_eq!(g.draw(&mut tc), Ok(None));
        assert_eq!(labels(&tc), [OPTION]);
    }

    #[test]
    fn vec_draws_a_more_boolean_before_each_element() {
        let g = vec(1..=3, integers(0..=9));
        let mut tc = TestCase::replay(
            vec![
                Choice::Boolean(true),
                Choice::Integer(4),
                Choice::Boolean(true),
                Choice::Integer(5),
                Choice::Boolean(true),
                Choice::Integer(6),
            ],
            Tail::Simplest,
            Budget::default(),
        );
        assert_eq!(g.draw(&mut tc), Ok(vec![4, 5, 6]));
        assert_eq!(tc.choices().len(), 6);
        let elements = tc.spans().iter().filter(|s| s.label == VEC_ELEMENT);
        assert_eq!(elements.count(), 3);
        assert!(!tc.spans().iter().any(|s| s.discarded));

        let mut tc = TestCase::replay(vec![], Tail::Simplest, Budget::default());
        assert_eq!(g.draw(&mut tc), Ok(vec![0]));
        // The simplest "more?" below the minimum is false, which is ignored there.
        assert_eq!(
            tc.choices(),
            [
                Choice::Boolean(false),
                Choice::Integer(0),
                Choice::Boolean(false)
            ]
        );
    }

    #[test]
    fn deleting_a_vec_element_span_deletes_exactly_that_element() {
        let recorded = vec![
            Choice::Boolean(true),
            Choice::Integer(4),
            Choice::Boolean(true),
            Choice::Integer(5),
            Choice::Boolean(true),
            Choice::Integer(6),
            Choice::Boolean(false),
        ];
        // Elements below the minimum have a "more?" boolean too, so their
        // spans delete just as cleanly.
        for min in 0..=2 {
            let g = vec(min..=5, integers(0..=9));
            let replayed = |choices: Vec<Choice>| {
                let mut tc = TestCase::replay(choices, Tail::Simplest, Budget::default());
                let v = g.draw(&mut tc).unwrap();
                (v, tc)
            };
            let (value, tc) = replayed(recorded.clone());
            assert_eq!(value, [4, 5, 6], "min {min}");
            let elements: Vec<Span> = tc
                .spans()
                .iter()
                .filter(|s| s.label == VEC_ELEMENT)
                .copied()
                .collect();
            assert_eq!(elements.len(), 4, "min {min}");
            assert!(elements[3].discarded);
            assert_eq!((elements[3].start, elements[3].end), (6, 7));
            for (i, span) in elements[..3].iter().enumerate() {
                assert!(!span.discarded);
                assert_eq!((span.start, span.end), (2 * i, 2 * i + 2));
                let mut choices = recorded.clone();
                choices.drain(span.start..span.end);
                let (got, again) = replayed(choices);
                let mut want = value.clone();
                want.remove(i);
                assert_eq!(got, want, "min {min}, element {i}");
                assert!(again.misaligned().is_empty(), "min {min}, element {i}");
            }
        }
    }

    #[test]
    fn a_false_below_the_minimum_does_not_end_the_vector() {
        let g = vec(2..=5, integers(0..=9));
        let choices = vec![
            Choice::Boolean(false),
            Choice::Integer(4),
            Choice::Boolean(false),
            Choice::Integer(5),
            Choice::Boolean(false),
        ];
        let mut tc = TestCase::replay(choices, Tail::Simplest, Budget::default());
        assert_eq!(g.draw(&mut tc), Ok(vec![4, 5]));
        assert_eq!(tc.choices().len(), 5);
    }

    #[test]
    fn a_vec_stops_as_soon_as_the_case_has_stopped() {
        let mut tc = TestCase::random(
            1,
            Budget {
                max_spans: 50,
                ..Budget::default()
            },
        );
        let g = vec(50_000_000..=50_000_000, just(()));
        assert_eq!(g.draw(&mut tc), Err(Stop::Overrun));
        assert!(tc.spans().len() <= 50);
    }

    #[test]
    fn labeled_wraps_a_generator_in_the_callers_span() {
        const MINE: SpanLabel = SpanLabel::from_name("test.mine");
        let mut tc = random(1);
        assert!(labeled(MINE, integers(0..=9)).draw(&mut tc).is_ok());
        assert_eq!(labels(&tc), [MINE, INTEGERS]);
        assert_eq!(tc.spans()[1].parent, Some(0));
        assert_eq!(tc.choices().len(), 1);

        let mut tc = random(1);
        vec(2..=2, labeled(MINE, just(1))).draw(&mut tc).unwrap();
        assert_eq!(
            labels(&tc),
            [VEC, VEC_ELEMENT, MINE, JUST, VEC_ELEMENT, MINE, JUST]
        );
    }

    #[test]
    fn vec_lengths_stay_in_range_and_cover_it() {
        let g = vec(2..=4, just(()));
        let lens: std::collections::BTreeSet<usize> = (0..200)
            .map(|s| g.draw(&mut random(s)).unwrap().len())
            .collect();
        assert_eq!(lens, [2, 3, 4].into());
        assert_eq!(vec(0..=0, just(())).draw(&mut random(1)), Ok(vec![]));
    }

    #[test]
    #[expect(
        clippy::reversed_empty_ranges,
        reason = "empty ranges are exactly what is under test"
    )]
    fn vec_with_an_empty_range_is_invalid() {
        assert_eq!(
            vec(3..=1, just(())).draw(&mut random(1)),
            Err(Stop::Invalid)
        );
    }

    #[test]
    fn a_vec_that_draws_nothing_is_stopped_by_the_span_budget() {
        let mut tc = TestCase::random(
            1,
            Budget {
                max_spans: 50,
                ..Budget::default()
            },
        );
        assert_eq!(
            vec(1_000_000..=2_000_000, just(())).draw(&mut tc),
            Err(Stop::Overrun)
        );
    }

    #[derive(Clone, Debug, PartialEq)]
    enum Tree {
        Leaf(i64),
        Node(Vec<Tree>),
    }

    fn tree() -> impl Generator<Tree> {
        recursive(3, map(signed(-5..=5), Tree::Leaf), |inner, tc| {
            vec(0..=3, |tc: &mut TestCase| inner.draw(tc))
                .draw(tc)
                .map(Tree::Node)
        })
    }

    fn depth(t: &Tree) -> usize {
        match t {
            Tree::Leaf(_) => 0,
            Tree::Node(kids) => 1 + kids.iter().map(depth).max().unwrap_or(0),
        }
    }

    #[test]
    fn recursive_is_bounded_and_shrinks_to_the_leaf() {
        let g = tree();
        let depths: std::collections::BTreeSet<usize> = (0..300)
            .map(|s| depth(&g.draw(&mut random(s)).unwrap()))
            .collect();
        assert_eq!(depths, [0, 1, 2, 3].into());
        let mut tc = TestCase::replay(vec![], Tail::Simplest, Budget::default());
        assert_eq!(g.draw(&mut tc), Ok(Tree::Leaf(0)));
        assert_eq!(tc.choices().len(), 2);
    }

    #[test]
    fn recursive_draws_a_forced_false_branch_boolean_at_depth_zero() {
        let g = recursive(0, just(1), |_, _| Ok(2));
        let mut tc = random(1);
        assert_eq!(g.draw(&mut tc), Ok(1));
        assert_eq!(tc.choices(), [Choice::Boolean(false)]);
        // A recorded true is not obeyed: the bottom level cannot branch.
        let mut tc = TestCase::replay(
            vec![Choice::Boolean(true)],
            Tail::Simplest,
            Budget::default(),
        );
        assert_eq!(g.draw(&mut tc), Ok(1));
        assert_eq!(tc.choices(), [Choice::Boolean(true)]);
    }

    #[test]
    fn recursion_is_capped_so_a_hostile_input_cannot_overflow_the_stack() {
        let outcome = std::thread::Builder::new()
            // Small enough that 256 levels (about 1.3 MiB in a debug build)
            // do not fit, so raising the cap fails this test.
            .stack_size(512 << 10)
            .spawn(|| {
                let budget = Budget {
                    max_choices: 1 << 20,
                    ..Budget::default()
                };
                let mut tc = TestCase::from_bytes(&vec![0xff; 1 << 16], budget);
                const LABEL: SpanLabel = SpanLabel::from_name("test.level");
                // A branch that uses most of the combinators, so each level
                // costs about what a real one does.
                let g = recursive(usize::MAX, just(0_usize), |inner, tc| {
                    let down = |tc: &mut TestCase| inner.draw(tc);
                    let plain = map(down, |d| d + 1);
                    let filtered = map(filter(down, |_| true), |d| d + 1);
                    let alts: [&dyn Generator<usize>; 2] = [&plain, &filtered];
                    let kids = labeled(LABEL, vec(1..=1, option(one_of(&alts))));
                    bind(just(()), |()| |tc: &mut TestCase| kids.draw(tc))
                        .draw(tc)
                        .map(|v| v[0].unwrap_or(0))
                });
                g.draw(&mut tc)
            })
            .unwrap()
            .join()
            .unwrap();
        assert_eq!(outcome, Ok(MAX_RECURSION_DEPTH));
    }

    type Everything = (Tree, Option<Vec<u8>>, Vec<char>, Vec<u8>);

    fn everything(tc: &mut TestCase) -> Result<Everything, Stop> {
        let (a, b) = (just('a'), just('b'));
        let alts: [(u32, &dyn Generator<char>); 2] = [(1, &a), (3, &b)];
        let sized = bind(integers(0..=4), |n| {
            let n = usize::try_from(n).unwrap();
            bytes(n..=n)
        });
        Ok((
            tree().draw(tc)?,
            option(bytes(0..=5)).draw(tc)?,
            vec(0..=4, weighted(&alts)).draw(tc)?,
            sized.draw(tc)?,
        ))
    }

    #[test]
    fn replaying_the_recorded_choices_reproduces_the_value_exactly() {
        for seed in 0..200 {
            let mut first = random(seed);
            let value = everything(&mut first).unwrap();
            for tail in [Tail::Simplest, Tail::Random(99)] {
                let mut again = TestCase::replay(first.choices().to_vec(), tail, Budget::default());
                assert_eq!(everything(&mut again).unwrap(), value, "seed {seed}");
                assert_eq!(again.choices(), first.choices());
                assert_eq!(again.spans(), first.spans());
                assert!(again.misaligned().is_empty());
            }
        }
    }

    #[test]
    fn generation_is_deterministic() {
        let run = |seed| {
            let mut tc = random(seed);
            let v = everything(&mut tc).unwrap();
            (v, tc.choices().to_vec(), tc.spans().to_vec())
        };
        assert_eq!(run(7), run(7));
        assert_ne!(run(7), run(8));
        let data: Vec<u8> = (0..100_u8).map(|i| i.wrapping_mul(97)).collect();
        let from = |d: &[u8]| {
            let mut tc = TestCase::from_bytes(d, Budget::default());
            let v = everything(&mut tc).unwrap();
            (v, tc.choices().to_vec(), tc.spans().to_vec())
        };
        assert_eq!(from(&data), from(&data));
    }

    fn check_bytes_input(data: &[u8]) {
        let mut tc = TestCase::from_bytes(data, Budget::default());
        let value = everything(&mut tc).unwrap_or_else(|e| panic!("{e} on {data:?}"));
        for (c, k) in tc.choices().iter().zip(tc.constraints()) {
            assert!(k.permitted(c), "{data:?}");
        }
        let mut again = TestCase::replay(tc.choices().to_vec(), Tail::Simplest, Budget::default());
        assert_eq!(everything(&mut again).unwrap(), value, "{data:?}");
        assert!(again.misaligned().is_empty());
    }

    #[test]
    fn byte_backend_accepts_every_input_up_to_two_bytes() {
        check_bytes_input(&[]);
        for a in 0..=255_u8 {
            check_bytes_input(&[a]);
            for b in 0..=255_u8 {
                check_bytes_input(&[a, b]);
            }
        }
    }

    #[test]
    fn byte_backend_accepts_longer_inputs() {
        let mut state = 0x1234_5678_9abc_def0_u64;
        for len in [3, 7, 8, 9, 17, 64, 200, 1000] {
            for _ in 0..50 {
                let data: Vec<u8> = (0..len)
                    .map(|_| {
                        state = state
                            .wrapping_mul(6_364_136_223_846_793_005)
                            .wrapping_add(1_442_695_040_888_963_407);
                        state.to_le_bytes()[7]
                    })
                    .collect();
                check_bytes_input(&data);
            }
            check_bytes_input(&vec![0xff; len]);
            check_bytes_input(&vec![0; len]);
        }
    }

    /// Five fixed-width draws over bytes 0..8, 8, 9..17, 17 and 18..21. Both
    /// integers have a range of 2^63 or more values, so they read all 8 bytes
    /// whatever width a narrower range would get.
    fn fixed_width(tc: &mut TestCase) -> Result<(), Stop> {
        tc.draw_integer(0, u64::MAX, 0)?;
        tc.draw_boolean(Probability::HALF)?;
        tc.draw_integer(u64::MAX / 2, u64::MAX, u64::MAX)?;
        tc.draw_boolean(Probability::HALF)?;
        tc.draw_bytes(3, 3)?;
        Ok(())
    }

    #[test]
    fn mutating_one_byte_changes_only_the_draw_that_reads_it() {
        const READER: [usize; 21] = [
            0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 2, 2, 2, 2, 2, 2, 2, 3, 4, 4, 4,
        ];
        let base: Vec<u8> = (0..21_u8)
            .map(|i| i.wrapping_mul(53).wrapping_add(7))
            .collect();
        let choices = |data: &[u8]| {
            let mut tc = TestCase::from_bytes(data, Budget::default());
            fixed_width(&mut tc).unwrap();
            tc.choices().to_vec()
        };
        let before = choices(&base);
        assert_eq!(before.len(), 5);
        for (i, reader) in READER.iter().enumerate() {
            for new in [0, 1, 0x7f, 0x80, 0xff] {
                let mut data = base.clone();
                data[i] = new;
                let after = choices(&data);
                for (draw, (x, y)) in before.iter().zip(&after).enumerate() {
                    if draw != *reader {
                        assert_eq!(x, y, "byte {i} = {new} moved draw {draw}");
                    }
                }
            }
        }
        // The full-range integer, the boolean threshold and the payload do
        // react to the bytes they read.
        for i in [0, 7, 8, 17, 18, 20] {
            let mut data = base.clone();
            data[i] ^= 0x80;
            assert_ne!(choices(&data)[READER[i]], before[READER[i]], "byte {i}");
        }
    }

    #[test]
    fn a_later_byte_never_changes_an_earlier_draw() {
        let first = |data: &[u8]| {
            let mut tc = TestCase::from_bytes(data, Budget::default());
            tc.draw_integer(0, u64::MAX, 0).unwrap();
            tc.draw_bytes(0, 5).unwrap();
            tc.draw_integer(0, u64::MAX, 0).unwrap();
            tc.choices()[..2].to_vec()
        };
        // Bytes 0..8 are the integer, byte 8 is the length (5 here) and
        // bytes 9..14 are the payload.
        let mut base: Vec<u8> = (1..=30).collect();
        base[8] = 0xff;
        assert_eq!(first(&base)[1], Choice::Bytes(vec![10, 11, 12, 13, 14]));
        for i in 9..30 {
            let mut data = base.clone();
            data[i] ^= 0xff;
            assert_eq!(first(&data)[0], first(&base)[0], "byte {i}");
            if i >= 14 {
                assert_eq!(first(&data), first(&base), "byte {i}");
            }
        }
    }

    #[test]
    fn a_stop_closes_the_spans_of_every_enclosing_combinator() {
        let mut tc = TestCase::random(
            1,
            Budget {
                max_choices: 1,
                ..Budget::default()
            },
        );
        let g = map(bind(integers(0..=3), |_| bytes(0..=3)), |b| b.len());
        assert_eq!(g.draw(&mut tc), Err(Stop::Overrun));
        assert_eq!(labels(&tc), [MAP, BIND, INTEGERS, BYTES]);
        assert_eq!(span_of(&tc, MAP).end, 1);
        assert_eq!(span_of(&tc, BIND).end, 1);
    }
}
