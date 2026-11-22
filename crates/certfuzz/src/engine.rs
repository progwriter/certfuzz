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
//!   [`SpanLabel`]). The PRNG ([`Rng`], public for `pki`'s key material)
//!   is implemented here (SplitMix64 seeds xoshiro256**), so the stream a
//!   seed produces is pinned by the format version rather than by a crate
//!   release;
//! - a byte-stream backend ([`TestCase::from_bytes`]) that is total and
//!   mutation-local, for a fuzzer to drive;
//! - generators and combinators ([`Generator`], [`just`], [`integers`],
//!   [`bind`], ...) that open a span each;
//! - the on-disk choice format v1, binary and text, with strict bounded
//!   decoders ([`encode_binary`], [`decode_binary`], [`encode_text`],
//!   [`parse_text`]);
//! - the shrinker ([`shrink()`]) with its cache and budgets;
//! - the runner ([`run`]): replay stored cases, generate from a seed,
//!   shrink the first failure, report it, with panics in the property
//!   caught and a time budget that only caps the number of cases.
//!
//! Must not contain ASN.1 or X.509 knowledge. May not use any other
//! certfuzz module.

mod choice;
mod format;
mod generator;
mod rng;
mod runner;
mod shrink;
mod span;
mod test_case;

pub use choice::{Choice, Constraint, Probability};
pub use format::{
    DecodeError, DecodeLimits, FORMAT_VERSION, TextError, TextErrorKind, decode_binary,
    encode_binary, encode_text, parse_text,
};
pub use generator::{
    Generator, MAX_RECURSION_DEPTH, bind, booleans, bytes, filter, integers, just, labeled, map,
    one_of, option, recursive, signed, vec, weighted,
};
pub use rng::Rng;
pub use runner::{
    CaseRecord, CaseSource, FailedCase, Failure, Phases, Report, RunConfig, ShrinkStats,
    StopReason, run,
};
pub use shrink::{ShrinkBudget, Shrunk, shrink};
pub use span::{Span, SpanLabel};
pub use test_case::{Budget, Stop, Tail, TestCase};
