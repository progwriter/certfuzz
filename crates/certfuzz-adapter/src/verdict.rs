// SPDX-License-Identifier: Apache-2.0
//! What comes back from a request.
//!
//! [`Verdict`] is what an adapter produces. [`Outcome`] is what the harness
//! records, which adds the failures an adapter cannot report about itself.
//!
//! This module owns the answer types. It must not contain request or
//! capability declarations, which it only refers to, and no checking logic:
//! the driver decides when an answer is a violation.

use std::time::Duration;

use crate::{Capability, Field, FieldView, InvalidCapabilities};

/// The result of an accepted request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Response {
    /// A parse succeeded, with the fields the target reports (boxed: it is
    /// much larger than the other variants).
    Parsed(Box<FieldView>),
    /// The signature verified.
    Verified,
    /// A path was built and validated.
    Path {
        /// The chain the target built as indices into the pool of the
        /// request, from the leaf to the anchor: the leaf first, an anchor
        /// last, offered intermediates between, no index twice. `Some` for a
        /// target that declares
        /// [`Feature::ReportsChain`](crate::Feature::ReportsChain), `None`
        /// for one that does not.
        chain: Option<Vec<u32>>,
    },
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
    /// No path to a trust anchor, or a rule of path validation (basic
    /// constraints, length, name constraints, policies) that is not a time,
    /// usage, name or signature error.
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

/// A breach of the contract, found by the driver.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Violation {
    /// The target answered `Unsupported` to a request inside its declaration.
    #[error("unsupported answer to a declared request")]
    UnsupportedButDeclared,
    /// `run` appended a number of verdicts different from the batch length.
    #[error("expected {expected} verdicts, got {got}")]
    WrongVerdictCount {
        /// The batch length.
        expected: usize,
        /// The number of verdicts appended.
        got: usize,
    },
    /// The accepted response does not match the request: a parse view for a
    /// verify request, a path response for a parse, and so on.
    #[error("response kind does not match the request")]
    WrongResponseKind,
    /// A path response whose chain is not what the contract allows: an index
    /// outside the pool of the request, a chain that is empty, does not start
    /// at the leaf, does not end at an anchor, passes a certificate that was
    /// not offered as an intermediate or repeats an index, a chain reported
    /// without `ReportsChain` or missing with it. The text says which.
    #[error("invalid chain: {0}")]
    BadChain(&'static str),
    /// A field was reported although undeclared, or declared and missing.
    #[error("field {0:?} does not match the declaration")]
    FieldViewMismatch(Field),
    /// The handshake declares an inconsistent [`Capabilities`](crate::Capabilities).
    #[error("invalid declaration: {0}")]
    InvalidCapabilities(#[from] InvalidCapabilities),
    /// The handshake names another contract version.
    #[error("contract version {got}, expected {expected}")]
    HandshakeVersion {
        /// [`CONTRACT_VERSION`](crate::CONTRACT_VERSION).
        expected: u32,
        /// The version the target sent.
        got: u32,
    },
    /// The worker of a process transport broke the protocol: an invalid
    /// frame, an unexpected message or a wrong verdict index. The text says
    /// how.
    #[error("protocol error: {0}")]
    Protocol(String),
    /// A worker that was started again after a crash or a timeout declared
    /// another handshake than the first one, so the targets of the run are
    /// not the same.
    #[error("the handshake of a restarted worker differs from the first")]
    HandshakeChanged,
}

/// What the harness recorded for one request.
///
/// Adapters never construct this type: crashes and violations are observed
/// from outside the target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The target returned a verdict.
    Returned(Verdict),
    /// The target panicked, aborted or exited.
    Crash {
        /// The panic message, signal or exit status.
        detail: String,
    },
    /// The target did not answer within the deadline of the driver, which
    /// killed it.
    Timeout {
        /// The deadline the driver was configured with. Not the time it
        /// measured: a wall-clock reading would make equal runs differ
        /// (AGENTS.md 4.1), and a finding is keyed by what was configured.
        deadline: Duration,
    },
    /// The target ran out of a resource the driver limits (memory) and was
    /// stopped by it. Only a transport that limits resources reports it, by a
    /// heuristic its documentation states; a kill of this kind that the
    /// heuristic misses is a [`Crash`](Outcome::Crash).
    Resource {
        /// What the driver observed: the signal or exit status and the end of
        /// the standard error.
        detail: String,
    },
    /// The target broke the contract.
    Violation(Violation),
    /// The driver did not run the request: a replacement worker could not be
    /// started, the request does not fit the frame limit of the
    /// configuration, or it is a path request the contract does not allow
    /// (an index outside its pool, two equal certificates in it). This is a
    /// problem of the driver, its configuration or its caller, not a finding
    /// about the target: reports count it and never group it.
    NotRun {
        /// What stopped the driver.
        reason: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn violations_describe_themselves() {
        assert_eq!(
            Violation::WrongVerdictCount {
                expected: 3,
                got: 2
            }
            .to_string(),
            "expected 3 verdicts, got 2"
        );
        assert!(
            Violation::FieldViewMismatch(Field::Serial)
                .to_string()
                .contains("Serial")
        );
        let invalid = InvalidCapabilities::ParseAlgorithm(crate::SigAlg::Ed25519);
        assert_eq!(
            Violation::from(invalid),
            Violation::InvalidCapabilities(invalid)
        );
        assert_ne!(
            Outcome::Violation(Violation::WrongResponseKind),
            Outcome::Violation(Violation::UnsupportedButDeclared)
        );
    }
}
