// SPDX-License-Identifier: Apache-2.0
//! The random source of key material and signatures, seeded from a case.

use crate::engine::{Rng, Stop, TestCase};
use rand_core::{SeedableRng, TryCryptoRng, TryRng};
use std::convert::Infallible;

/// A random source over a 32-byte seed, which the signer crates take as a
/// `rand_core` 0.10 [`CryptoRng`](rand_core::CryptoRng).
///
/// It is the engine's pinned PRNG ([`Rng`]), so what a seed produces does
/// not depend on a crate release, and no OS randomness is involved.
///
/// Marking it [`TryCryptoRng`] is deliberate and does not make it secure:
/// the signer crates demand the marker for the keys and nonces they
/// generate, and certfuzz's keys are test material, valid by construction
/// and never secret. Do not use it for anything else.
///
/// The engine PRNG has a 64-bit seed, so the 32 bytes are folded into 64
/// bits: every byte matters, but at most 2^64 streams exist.
#[derive(Clone, Debug)]
pub struct SeedRng {
    rng: Rng,
}

impl SeedRng {
    /// A source seeded with 32 bytes drawn from `tc`, which shrink to zeros.
    ///
    /// # Errors
    ///
    /// [`Stop`] if the case cannot supply the bytes.
    pub fn draw(tc: &mut TestCase) -> Result<Self, Stop> {
        let bytes = tc.draw_bytes(32, 32)?;
        let seed = <[u8; 32]>::try_from(bytes).map_err(|_| Stop::Invalid)?;
        Ok(Self::from_seed(seed))
    }
}

impl SeedableRng for SeedRng {
    type Seed = [u8; 32];

    fn from_seed(seed: [u8; 32]) -> Self {
        let (words, _) = seed.as_chunks::<8>();
        let folded = words.iter().fold(0, |acc, word| {
            Rng::new(acc ^ u64::from_le_bytes(*word)).next_u64()
        });
        Self {
            rng: Rng::new(folded),
        }
    }
}

impl TryRng for SeedRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(u32::try_from(self.rng.next_u64() >> 32).expect("the high half fits"))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        Ok(self.rng.next_u64())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        for chunk in dst.chunks_mut(8) {
            let word = self.rng.next_u64().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
        Ok(())
    }
}

impl TryCryptoRng for SeedRng {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{Budget, Tail};
    use rand_core::{CryptoRng, Rng as _};

    fn seed(first: u8) -> [u8; 32] {
        let mut seed = [0; 32];
        seed[0] = first;
        seed
    }

    fn stream(seed: [u8; 32]) -> [u64; 4] {
        let mut rng = SeedRng::from_seed(seed);
        [(); 4].map(|()| rng.next_u64())
    }

    fn assert_crypto_rng<R: CryptoRng>(_: &R) {}

    #[test]
    fn is_a_crypto_rng_by_declaration() {
        assert_crypto_rng(&SeedRng::from_seed(seed(0)));
    }

    #[test]
    fn a_seed_pins_the_stream() {
        assert_eq!(stream(seed(1)), stream(seed(1)));
        assert_ne!(stream(seed(1)), stream(seed(2)));
        // A change in the replay contract must be deliberate. Computed
        // apart from this code: four folds of SplitMix64/xoshiro256** over
        // zero words, then the first four outputs.
        assert_eq!(
            stream([0; 32]),
            [
                12_917_758_300_209_167_673,
                8_232_644_680_680_884_058,
                7_807_240_321_931_676_300,
                1_893_546_536_349_721_671,
            ]
        );
    }

    #[test]
    fn every_byte_of_the_seed_matters() {
        let base = stream(seed(0));
        for i in 0..32 {
            let mut changed = seed(0);
            changed[i] = 1;
            assert_ne!(stream(changed), base, "byte {i}");
        }
    }

    #[test]
    fn fill_bytes_is_the_little_endian_words_of_the_stream() {
        let words = stream(seed(3));
        let mut rng = SeedRng::from_seed(seed(3));
        let mut out = [0; 19];
        rng.fill_bytes(&mut out);
        let want: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        assert_eq!(out[..], want[..19]);
        let mut rng = SeedRng::from_seed(seed(3));
        assert_eq!(u64::from(rng.next_u32()), words[0] >> 32);
    }

    #[test]
    fn the_seed_comes_from_the_case_and_shrinks_to_zeros() {
        let draw = |tc: &mut TestCase| SeedRng::draw(tc).expect("draws");
        let a = draw(&mut TestCase::random(7, Budget::default()));
        let b = draw(&mut TestCase::random(7, Budget::default()));
        let c = draw(&mut TestCase::random(8, Budget::default()));
        let [mut a, mut b, mut c] = [a, b, c];
        assert_eq!(a.next_u64(), b.next_u64());
        assert_ne!(a.next_u64(), c.next_u64());
        let simplest = TestCase::replay(Vec::new(), Tail::Simplest, Budget::default());
        let mut zero = draw(&mut { simplest });
        assert_eq!(zero.next_u64(), stream([0; 32])[0]);
    }
}
