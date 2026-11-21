// SPDX-License-Identifier: Apache-2.0
//! The choice model: what a generator draws, the constraint it draws under,
//! and the simplicity order shrinking moves along.

use std::cmp::Ordering;

/// One recorded decision. Everything a generated value contains is derived
/// from a sequence of these.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Choice {
    /// An unsigned integer; signed ranges are mapped through
    /// `shrink_towards`.
    Integer(u64),
    /// A boolean.
    Boolean(bool),
    /// A byte string.
    Bytes(Vec<u8>),
}

/// A probability as a fixed-point number with [`Probability::BITS`]
/// fractional bits, so neither the format nor the draw path touches floats.
///
/// A boolean draw is true when a uniform `BITS`-bit number is below the
/// raw value, so [`NEVER`](Self::NEVER) and [`ALWAYS`](Self::ALWAYS) are
/// exact.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Probability(u32);

impl Probability {
    /// Number of fractional bits.
    pub const BITS: u32 = 30;
    /// Probability 0.
    pub const NEVER: Self = Self(0);
    /// Probability 1/2.
    pub const HALF: Self = Self(1 << (Self::BITS - 1));
    /// Probability 1.
    pub const ALWAYS: Self = Self(1 << Self::BITS);

    /// Builds a probability from its fixed-point value; `None` above
    /// [`ALWAYS`](Self::ALWAYS).
    #[must_use]
    pub const fn new(raw: u32) -> Option<Self> {
        if raw <= Self::ALWAYS.0 {
            Some(Self(raw))
        } else {
            None
        }
    }

    /// The fixed-point value, in `0..=1 << BITS`.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }
}

/// What a draw is allowed to produce.
///
/// Constraints are not stored in the on-disk format: the generator
/// supplies them again on replay.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Constraint {
    /// An integer in `min..=max`. Simplicity is distance from
    /// `shrink_towards` (clamped into the range). A range with
    /// `min > max` is invalid.
    Integer {
        /// Smallest permitted value.
        min: u64,
        /// Largest permitted value.
        max: u64,
        /// The simplest value, when inside the range.
        shrink_towards: u64,
    },
    /// A boolean. `p_true` only biases random generation; every boolean is
    /// permitted and `false` is simplest.
    Boolean {
        /// Probability of drawing `true` at random.
        p_true: Probability,
    },
    /// A byte string of `min_len..=max_len` bytes. A range with
    /// `min_len > max_len` is invalid.
    Bytes {
        /// Shortest permitted length.
        min_len: usize,
        /// Longest permitted length.
        max_len: usize,
    },
}

impl Constraint {
    /// Whether any choice satisfies the constraint.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        match *self {
            Self::Integer { min, max, .. } => min <= max,
            Self::Boolean { .. } => true,
            Self::Bytes { min_len, max_len } => min_len <= max_len,
        }
    }

    /// The simplest permitted choice: the integer closest to
    /// `shrink_towards`, `false`, or `min_len` zero bytes. Allocates
    /// `min_len` bytes for [`Constraint::Bytes`], so check it against a
    /// budget first.
    ///
    /// For an invalid constraint the result is arbitrary but still of the
    /// right kind.
    #[must_use]
    pub fn simplest(&self) -> Choice {
        match *self {
            Self::Integer {
                min,
                max,
                shrink_towards,
            } => Choice::Integer(shrink_towards.max(min).min(max)),
            Self::Boolean { .. } => Choice::Boolean(false),
            Self::Bytes { min_len, .. } => Choice::Bytes(vec![0; min_len]),
        }
    }

    /// Whether `choice` is of this constraint's kind and within its range.
    #[must_use]
    pub fn permitted(&self, choice: &Choice) -> bool {
        match (self, choice) {
            (Self::Integer { min, max, .. }, Choice::Integer(v)) => min <= v && v <= max,
            (Self::Boolean { .. }, Choice::Boolean(_)) => true,
            (Self::Bytes { min_len, max_len }, Choice::Bytes(b)) => {
                *min_len <= b.len() && b.len() <= *max_len
            }
            _ => false,
        }
    }

    /// Compares two choices by simplicity; `Less` is simpler. `None` unless
    /// both are [`permitted`](Self::permitted).
    ///
    /// - Integers: distance from `shrink_towards`, ties with the value
    ///   below it first.
    /// - Booleans: `false` before `true`.
    /// - Bytes: shortlex (length, then lexicographic).
    ///
    /// This is a total order on the permitted choices, and
    /// [`simplest`](Self::simplest) is its minimum.
    #[must_use]
    pub fn simplicity_cmp(&self, a: &Choice, b: &Choice) -> Option<Ordering> {
        if !self.permitted(a) || !self.permitted(b) {
            return None;
        }
        match (self, a, b) {
            (
                Self::Integer {
                    min,
                    max,
                    shrink_towards,
                },
                Choice::Integer(a),
                Choice::Integer(b),
            ) => {
                let target = (*shrink_towards).max(*min).min(*max);
                let key = |v: u64| (v.abs_diff(target), v > target);
                Some(key(*a).cmp(&key(*b)))
            }
            (Self::Boolean { .. }, Choice::Boolean(a), Choice::Boolean(b)) => Some(a.cmp(b)),
            (Self::Bytes { .. }, Choice::Bytes(a), Choice::Bytes(b)) => {
                Some(a.len().cmp(&b.len()).then_with(|| a.cmp(b)))
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn int(min: u64, max: u64, shrink_towards: u64) -> Constraint {
        Constraint::Integer {
            min,
            max,
            shrink_towards,
        }
    }

    /// Checks that `simplicity_cmp` is a strict total order on `all`, that
    /// `simplest` is its minimum, and returns the choices sorted.
    fn assert_total_order(c: &Constraint, all: &[Choice]) {
        for a in all {
            assert!(c.permitted(a), "{a:?}");
            assert_eq!(c.simplicity_cmp(a, a), Some(Ordering::Equal));
            for b in all {
                let ab = c.simplicity_cmp(a, b).unwrap();
                let ba = c.simplicity_cmp(b, a).unwrap();
                assert_eq!(ab, ba.reverse(), "{a:?} {b:?}");
                assert_eq!(ab == Ordering::Equal, a == b, "{a:?} {b:?}");
                for d in all {
                    if ab == Ordering::Less && c.simplicity_cmp(b, d) == Some(Ordering::Less) {
                        assert_eq!(c.simplicity_cmp(a, d), Some(Ordering::Less));
                    }
                }
            }
        }
        let simplest = c.simplest();
        assert!(all.contains(&simplest));
        for a in all {
            assert_ne!(
                c.simplicity_cmp(a, &simplest),
                Some(Ordering::Less),
                "{a:?} beats simplest {simplest:?}"
            );
        }
    }

    #[test]
    fn integer_order_is_total_with_simplest_minimum() {
        for min in 0..4 {
            for max in min..5 {
                for target in 0..7 {
                    let all: Vec<_> = (min..=max).map(Choice::Integer).collect();
                    assert_total_order(&int(min, max, target), &all);
                }
            }
        }
    }

    #[test]
    fn integer_ties_put_the_lower_value_first() {
        let c = int(0, 10, 5);
        let order: Vec<u64> = {
            let mut v: Vec<u64> = (0..=10).collect();
            v.sort_by(|a, b| {
                c.simplicity_cmp(&Choice::Integer(*a), &Choice::Integer(*b))
                    .unwrap()
            });
            v
        };
        assert_eq!(order, [5, 4, 6, 3, 7, 2, 8, 1, 9, 0, 10]);
    }

    #[test]
    fn integer_target_outside_range_is_clamped() {
        assert_eq!(int(5, 9, 0).simplest(), Choice::Integer(5));
        assert_eq!(int(5, 9, 100).simplest(), Choice::Integer(9));
        let c = int(5, 9, 100);
        assert_eq!(
            c.simplicity_cmp(&Choice::Integer(9), &Choice::Integer(8)),
            Some(Ordering::Less)
        );
    }

    #[test]
    fn integer_order_handles_u64_extremes() {
        let c = int(0, u64::MAX, u64::MAX);
        assert_eq!(c.simplest(), Choice::Integer(u64::MAX));
        assert_eq!(
            c.simplicity_cmp(&Choice::Integer(u64::MAX - 1), &Choice::Integer(0)),
            Some(Ordering::Less)
        );
        let c = int(0, u64::MAX, 0);
        assert_eq!(c.simplest(), Choice::Integer(0));
        assert_eq!(
            c.simplicity_cmp(&Choice::Integer(u64::MAX), &Choice::Integer(u64::MAX - 1)),
            Some(Ordering::Greater)
        );
        let mid = 1 << 63;
        let c = int(0, u64::MAX, mid);
        assert_eq!(
            c.simplicity_cmp(&Choice::Integer(0), &Choice::Integer(u64::MAX)),
            Some(Ordering::Greater),
            "distance 2^63 is farther than 2^63 - 1"
        );
        let all: Vec<_> = [0, 1, mid - 1, mid, mid + 1, u64::MAX - 1, u64::MAX]
            .into_iter()
            .map(Choice::Integer)
            .collect();
        assert_total_order(&c, &all);
    }

    #[test]
    fn integer_range_of_one_value_has_only_that_value() {
        let c = int(7, 7, 0);
        assert_eq!(c.simplest(), Choice::Integer(7));
        assert!(c.permitted(&Choice::Integer(7)));
        assert!(!c.permitted(&Choice::Integer(6)));
        assert!(!c.permitted(&Choice::Integer(8)));
    }

    #[test]
    fn boolean_order_puts_false_first() {
        let c = Constraint::Boolean {
            p_true: Probability::HALF,
        };
        assert_total_order(&c, &[Choice::Boolean(false), Choice::Boolean(true)]);
        assert_eq!(c.simplest(), Choice::Boolean(false));
        let always = Constraint::Boolean {
            p_true: Probability::ALWAYS,
        };
        assert_eq!(always.simplest(), Choice::Boolean(false));
        assert!(always.permitted(&Choice::Boolean(false)));
    }

    #[test]
    fn bytes_order_is_shortlex() {
        let c = Constraint::Bytes {
            min_len: 0,
            max_len: 2,
        };
        let mut all = vec![Vec::new()];
        for a in [0, 1, 255] {
            all.push(vec![a]);
            for b in [0, 1, 255] {
                all.push(vec![a, b]);
            }
        }
        let all: Vec<_> = all.into_iter().map(Choice::Bytes).collect();
        assert_total_order(&c, &all);
        assert_eq!(
            c.simplicity_cmp(&Choice::Bytes(vec![255]), &Choice::Bytes(vec![0, 0])),
            Some(Ordering::Less)
        );
    }

    #[test]
    fn bytes_simplest_is_min_len_zeros() {
        let c = Constraint::Bytes {
            min_len: 3,
            max_len: 5,
        };
        assert_eq!(c.simplest(), Choice::Bytes(vec![0; 3]));
        assert!(!c.permitted(&Choice::Bytes(vec![0; 2])));
        assert!(c.permitted(&Choice::Bytes(vec![9; 5])));
        assert!(!c.permitted(&Choice::Bytes(vec![0; 6])));
        let all: Vec<_> = [[0, 0, 0].as_slice(), &[0, 0, 1], &[9; 4], &[0; 5]]
            .into_iter()
            .map(|b| Choice::Bytes(b.to_vec()))
            .collect();
        assert_total_order(&c, &all);
    }

    #[test]
    fn mismatched_kind_is_not_permitted_or_comparable() {
        let c = int(0, 9, 0);
        assert!(!c.permitted(&Choice::Boolean(false)));
        assert!(!c.permitted(&Choice::Bytes(vec![])));
        assert_eq!(
            c.simplicity_cmp(&Choice::Integer(1), &Choice::Boolean(true)),
            None
        );
        assert_eq!(
            c.simplicity_cmp(&Choice::Integer(1), &Choice::Integer(10)),
            None
        );
    }

    #[test]
    fn invalid_constraints_permit_nothing() {
        let c = int(5, 4, 0);
        assert!(!c.is_valid());
        assert!(!c.permitted(&Choice::Integer(4)));
        assert!(!c.permitted(&Choice::Integer(5)));
        let c = Constraint::Bytes {
            min_len: 2,
            max_len: 1,
        };
        assert!(!c.is_valid());
        assert!(!c.permitted(&Choice::Bytes(vec![0; 1])));
        assert!(!c.permitted(&Choice::Bytes(vec![0; 2])));
        assert!(int(0, 0, 0).is_valid());
    }

    #[test]
    fn probability_rejects_values_above_one() {
        assert_eq!(Probability::new(0), Some(Probability::NEVER));
        assert_eq!(Probability::new(1 << 29), Some(Probability::HALF));
        assert_eq!(Probability::new(1 << 30), Some(Probability::ALWAYS));
        assert_eq!(Probability::new((1 << 30) + 1), None);
        assert_eq!(Probability::new(u32::MAX), None);
        assert_eq!(Probability::HALF.raw(), 1 << 29);
    }
}
