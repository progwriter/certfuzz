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
const ONE_OF: SpanLabel = SpanLabel::from_name("gen.one_of");
const WEIGHTED: SpanLabel = SpanLabel::from_name("gen.weighted");
const OPTION: SpanLabel = SpanLabel::from_name("gen.option");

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

/// `usize` is at most 64 bits on every supported target.
fn to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{Budget, Choice, Span, Tail};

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
