// SPDX-License-Identifier: Apache-2.0
//! Generation engine.
//!
//! Owns the choice-sequence source and its versioned on-disk format (the
//! replay contract), combinators including dependent generation, the
//! sequence shrinker, the seeded and budgeted runner, and replay.
//!
//! Implemented so far: the choice model ([`Choice`], [`Constraint`],
//! [`Probability`]) with its simplicity order.
//!
//! Must not contain ASN.1 or X.509 knowledge. May not use any other
//! certfuzz module.

mod choice;

pub use choice::{Choice, Constraint, Probability};
