// SPDX-License-Identifier: Apache-2.0
//! Generation engine.
//!
//! Owns the choice-sequence source and its versioned on-disk format (the
//! replay contract), combinators including dependent generation, the
//! sequence shrinker, the seeded and budgeted runner, and replay.
//!
//! Implemented so far:
//!
//! - the choice model ([`Choice`], [`Constraint`], [`Probability`]) with
//!   its simplicity order;
//! - [`TestCase`], the source generators draw from, with a seeded random
//!   backend and a replay backend (punning misaligned choices to the
//!   simplest value), a [`Budget`], and the span table ([`Span`],
//!   [`SpanLabel`]). The PRNG is private and implemented here
//!   (SplitMix64 seeds xoshiro256**), so the stream a seed produces is
//!   pinned by the format version rather than by a crate release.
//!
//! Must not contain ASN.1 or X.509 knowledge. May not use any other
//! certfuzz module.

mod choice;
mod rng;
mod span;
mod test_case;

pub use choice::{Choice, Constraint, Probability};
pub use span::{Span, SpanLabel};
pub use test_case::{Budget, Stop, Tail, TestCase};
