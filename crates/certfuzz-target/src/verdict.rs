// SPDX-License-Identifier: Apache-2.0
//! What comes back from a request.
//!
//! [`Verdict`] is what an adapter produces. [`Outcome`] is what the harness
//! records, which adds the failures an adapter cannot report about itself.

use crate::{Capability, FieldView};

/// The result of an accepted request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Response {
    /// A parse succeeded, with the fields the target reports (boxed: it is
    /// much larger than the other variants).
    Parsed(Box<FieldView>),
    /// The signature verified.
    Verified,
}

/// A coarse reason for a rejection, for grouping and triage only. Targets
/// disagree on classes, so a divergence is accept versus reject, never a
/// difference of class.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RejectClass {
    /// Malformed DER or a violated encoding rule.
    Encoding,
    /// A structural error: a missing or misplaced element.
    Structure,
    /// A policy rule of the stack.
    Policy,
    /// The signature did not verify.
    Signature,
    /// An unknown or disallowed algorithm.
    Algorithm,
    /// A time or validity error.
    Time,
    /// A key usage or extended key usage error.
    Usage,
    /// A name error.
    Name,
    /// A path-building or path-validation error.
    Path,
    /// Anything else.
    Other,
}

/// A rejection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reject {
    /// The coarse class.
    pub class: RejectClass,
    /// The stack's own message or error name, kept verbatim.
    pub detail: String,
}

/// An adapter's answer to one request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The request was accepted.
    Accept(Response),
    /// The request was rejected.
    Reject(Reject),
    /// The target cannot do what was asked. For a request inside the
    /// declaration this is a contract violation.
    Unsupported(Capability),
}

/// What the harness recorded for one request.
///
/// Adapters never construct this type: crashes, timeouts and exhausted
/// budgets are observed from outside the target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The target returned a verdict.
    Returned(Verdict),
    /// The target panicked, aborted or exited.
    Crash {
        /// The panic message, signal or exit status.
        detail: String,
    },
    /// The target did not answer in time.
    Timeout {
        /// The time spent, in nanoseconds.
        elapsed_ns: u64,
    },
    /// The target exceeded a resource limit.
    Resource {
        /// The budget that was exceeded, for example `memory`.
        budget: String,
    },
}
