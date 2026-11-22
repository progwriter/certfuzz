// SPDX-License-Identifier: Apache-2.0
//! The seeded PRNG behind the random backend.
//!
//! SplitMix64 expands a 64-bit seed into the state, xoshiro256** draws from
//! it. Both are implemented here so the stream a seed produces is pinned by
//! the format version rather than by a dependency release.

const SPLITMIX_STEP: u64 = 0x9e37_79b9_7f4a_7c15;

/// SplitMix64 (Vigna, <https://prng.di.unimi.it/splitmix64.c>).
struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(SPLITMIX_STEP);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

/// The seed of case `index` of a run seeded with `seed`: the `index`th
/// output (from 0) of SplitMix64 started at `seed`.
///
/// Distinct indices give distinct seeds (the counter is stepped by an odd
/// constant and the output function is a bijection), so no two cases of a
/// run repeat, and a case needs only this number to be replayed.
///
/// The runs of two seeds overlap if the seeds are a multiple of the step
/// apart: `mix(s, i) == mix(s + STEP, i - 1)`, where STEP is SplitMix64's
/// constant 0x9e3779b97f4a7c15, so run seeds that differ by it share their
/// cases, shifted by one. Seeds that are not chosen to differ by it (small
/// numbers, hashes) do not meet this in any run of realistic length.
pub(super) fn mix(seed: u64, index: u64) -> u64 {
    SplitMix64(seed.wrapping_add(index.wrapping_mul(SPLITMIX_STEP))).next_u64()
}

/// xoshiro256** (Blackman and Vigna, <https://prng.di.unimi.it/xoshiro256starstar.c>),
/// seeded by SplitMix64.
///
/// The stream a seed produces is part of the replay contract: it changes
/// only with the format version. It is not cryptographically secure; it is
/// public so that `pki` can derive test key material from a seed without
/// OS randomness.
#[derive(Clone, Debug)]
pub struct Rng {
    s: [u64; 4],
}

impl Rng {
    /// Seeds the generator. The state is never all zero: SplitMix64 maps
    /// its counter bijectively, so at most one of any 2^64 consecutive
    /// outputs is zero.
    pub fn new(seed: u64) -> Self {
        let mut sm = SplitMix64(seed);
        Self {
            s: [sm.next_u64(), sm.next_u64(), sm.next_u64(), sm.next_u64()],
        }
    }

    /// The next 64 bits of the stream.
    pub fn next_u64(&mut self) -> u64 {
        let s = &mut self.s;
        let result = s[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = s[1] << 17;
        s[2] ^= s[0];
        s[3] ^= s[1];
        s[1] ^= s[2];
        s[0] ^= s[3];
        s[2] ^= t;
        s[3] = s[3].rotate_left(45);
        result
    }

    /// Uniform value in `min..=max`; `min <= max` is the caller's duty
    /// (otherwise the result is arbitrary).
    ///
    /// Lemire's widening multiply: the high word of `x * n` maps `2^64`
    /// values of `x` onto `n` buckets, so `2^64 mod n` of the buckets get
    /// one `x` more than the rest. Those extra values are exactly the ones
    /// whose low word is below `2^64 mod n`, and they are rejected. The
    /// common path is one multiply and one rarely taken
    /// comparison. Each round rejects with probability below 1/2 for every
    /// `n`, so [`MAX_ROUNDS`] rounds leave a bias risk below 2^-64 per
    /// draw; after them the last high word is used as is.
    pub(super) fn integer_in(&mut self, min: u64, max: u64) -> u64 {
        const MAX_ROUNDS: u32 = 64;
        let span = max.wrapping_sub(min);
        let Some(n) = span.checked_add(1) else {
            return self.next_u64();
        };
        let mut hi = 0;
        for _ in 0..MAX_ROUNDS {
            let m = u128::from(self.next_u64()) * u128::from(n);
            let (h, lo) = split(m);
            hi = h;
            if lo >= n || lo >= n.wrapping_neg() % n {
                break;
            }
        }
        min.wrapping_add(hi)
    }

    /// True with probability `raw / 2^BITS` (`raw` at most `2^BITS`).
    pub(super) fn boolean(&mut self, raw: u32, bits: u32) -> bool {
        (self.next_u64() >> (64 - bits)) < u64::from(raw)
    }

    /// Appends `len` random bytes, eight per draw.
    pub(super) fn fill(&mut self, out: &mut Vec<u8>, len: usize) {
        out.reserve_exact(len);
        let mut left = len;
        while left > 0 {
            let word = self.next_u64().to_le_bytes();
            let take = left.min(8);
            out.extend_from_slice(&word[..take]);
            left -= take;
        }
    }
}

/// Splits a 128-bit product into (high, low) words.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the two halves are extracted on purpose"
)]
fn split(m: u128) -> (u64, u64) {
    ((m >> 64) as u64, m as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_seeds_give_equal_streams_and_different_seeds_do_not() {
        let stream = |seed| {
            let mut rng = Rng::new(seed);
            (0..8).map(|_| rng.next_u64()).collect::<Vec<_>>()
        };
        assert_eq!(stream(5), stream(5));
        assert_ne!(stream(5), stream(6));
    }

    #[test]
    fn mix_is_the_indexth_splitmix_output_and_never_repeats() {
        let mut sm = SplitMix64(42);
        let seeds: Vec<u64> = (0..1000).map(|_| sm.next_u64()).collect();
        for (i, want) in seeds.iter().enumerate() {
            assert_eq!(mix(42, u64::try_from(i).unwrap()), *want);
        }
        let distinct: std::collections::BTreeSet<_> = seeds.iter().collect();
        assert_eq!(distinct.len(), seeds.len());
        assert_ne!(mix(1, 0), mix(2, 0));
    }

    #[test]
    fn runs_with_seeds_one_step_apart_share_shifted_cases() {
        for index in 1..100 {
            assert_eq!(
                mix(7, index),
                mix(7_u64.wrapping_add(SPLITMIX_STEP), index - 1)
            );
        }
    }

    /// First outputs of the reference implementations, as published in the
    /// `rand_xoshiro` test suite (rust-random/rngs, `splitmix64.rs` and
    /// `xoshiro256starstar.rs`, test `reference`), which took them from
    /// the C code at https://prng.di.unimi.it/.
    #[test]
    fn splitmix64_matches_reference_vectors() {
        let mut sm = SplitMix64(1_477_776_061_723_855_037);
        for expected in [
            1_985_237_415_132_408_290_u64,
            2_979_275_885_539_914_483,
            13_511_426_838_097_143_398,
            8_488_337_342_461_049_707,
            15_141_737_807_933_549_159,
            17_093_170_987_380_407_015,
            16_389_528_042_912_955_399,
        ] {
            assert_eq!(sm.next_u64(), expected);
        }
    }

    #[test]
    fn xoshiro256starstar_matches_reference_vectors() {
        let mut rng = Rng { s: [1, 2, 3, 4] };
        for expected in [
            11_520_u64,
            0,
            1_509_978_240,
            1_215_971_899_390_074_240,
            1_216_172_134_540_287_360,
            607_988_272_756_665_600,
            16_172_922_978_634_559_625,
            8_476_171_486_693_032_832,
            10_595_114_339_597_558_777,
            2_904_607_092_377_533_576,
        ] {
            assert_eq!(rng.next_u64(), expected);
        }
    }

    #[test]
    fn seeding_takes_four_splitmix_outputs() {
        let rng = Rng::new(1_477_776_061_723_855_037);
        assert_eq!(
            rng.s,
            [
                1_985_237_415_132_408_290,
                2_979_275_885_539_914_483,
                13_511_426_838_097_143_398,
                8_488_337_342_461_049_707,
            ]
        );
    }

    #[test]
    fn same_seed_gives_same_stream() {
        let mut a = Rng::new(7);
        let mut b = Rng::new(7);
        let mut c = Rng::new(8);
        let (xa, xb, xc) = (a.next_u64(), b.next_u64(), c.next_u64());
        assert_eq!(xa, xb);
        assert_ne!(xa, xc);
    }

    #[test]
    fn integer_in_stays_in_range_and_covers_it() {
        let mut rng = Rng::new(1);
        let mut seen = [0_u32; 6];
        for _ in 0..6000 {
            let v = rng.integer_in(10, 15);
            seen[usize::try_from(v - 10).unwrap()] += 1;
        }
        assert!(seen.iter().all(|&n| n > 800), "{seen:?}");
    }

    #[test]
    fn integer_in_handles_single_value_and_full_range() {
        let mut rng = Rng::new(2);
        assert_eq!(rng.integer_in(5, 5), 5);
        assert_eq!(rng.integer_in(u64::MAX, u64::MAX), u64::MAX);
        let a = rng.integer_in(0, u64::MAX);
        let b = rng.integer_in(0, u64::MAX);
        assert_ne!(a, b);
        for _ in 0..100 {
            let v = rng.integer_in(u64::MAX - 1, u64::MAX);
            assert!(v >= u64::MAX - 1);
        }
    }

    #[test]
    fn integer_in_is_unbiased_for_huge_ranges() {
        // n = 3 * 2^62 makes a naive modulo put 2/3 of the draws below 2^62.
        let mut rng = Rng::new(3);
        let n = 3_u64 << 62;
        let low = (0..3000)
            .filter(|_| rng.integer_in(0, n - 1) < (1 << 62))
            .count();
        assert!((800..1200).contains(&low), "{low}");
    }

    #[test]
    fn boolean_respects_exact_bounds_and_bias() {
        let mut rng = Rng::new(4);
        let bits = 30;
        assert!((0..1000).all(|_| !rng.boolean(0, bits)));
        assert!((0..1000).all(|_| rng.boolean(1 << bits, bits)));
        let quarter = (0..4000)
            .filter(|_| rng.boolean(1 << (bits - 2), bits))
            .count();
        assert!((800..1200).contains(&quarter), "{quarter}");
    }

    #[test]
    fn fill_appends_exactly_len_bytes() {
        let mut rng = Rng::new(5);
        for len in [0, 1, 7, 8, 9, 17] {
            let mut out = vec![0xaa];
            rng.fill(&mut out, len);
            assert_eq!(out.len(), len + 1);
        }
    }
}
