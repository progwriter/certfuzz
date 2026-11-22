// SPDX-License-Identifier: Apache-2.0
//! The request type and the trait an adapter implements.
//!
//! This module owns what the harness sends and the calling convention. It
//! must not contain verdict, outcome or capability types, which it only uses,
//! and no transport, timing or process code.

use crate::{Handshake, Op, Verdict};

/// One unit of work for a target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request<'a> {
    /// Decode a certificate.
    Parse {
        /// The certificate DER, possibly with trailing bytes or garbage.
        der: &'a [u8],
    },
    /// Check a certificate's signature against an issuer public key.
    Verify {
        /// The certificate DER.
        cert: &'a [u8],
        /// The issuer's full SubjectPublicKeyInfo TLV.
        issuer_spki: &'a [u8],
    },
}

impl Request<'_> {
    /// The operation this request asks for.
    #[must_use]
    pub fn op(&self) -> Op {
        match self {
            Request::Parse { .. } => Op::Parse,
            Request::Verify { .. } => Op::Verify,
        }
    }
}

/// An X.509 stack under test.
///
/// The trait is object-safe. The harness calls [`handshake`](Target::handshake)
/// once, then [`run`](Target::run) with batches of requests. It never sends a
/// request outside the declared [`Capabilities`](crate::Capabilities), so
/// returning [`Verdict::Unsupported`] for a declared request is a contract
/// violation. Adapters return [`Verdict`]s only; crashes and contract
/// violations are recorded by the harness as [`Outcome`](crate::Outcome)s.
/// Elapsed time is not part of the contract: it belongs to the host's report.
pub trait Target {
    /// Describe the target and what it can do.
    fn handshake(&self) -> Handshake;

    /// Answer every request of `batch`, in order, by appending exactly
    /// `batch.len()` verdicts to `out`. The vector is not cleared first. If
    /// the call panics, what `out` holds beyond its original length is
    /// unspecified and the host truncates it.
    fn run(&mut self, batch: &[Request<'_>], out: &mut Vec<Verdict>);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CONTRACT_VERSION, Capabilities, Reject, RejectClass, Response};

    struct Dummy;

    impl Target for Dummy {
        fn handshake(&self) -> Handshake {
            Handshake {
                contract_version: CONTRACT_VERSION,
                name: "dummy".into(),
                version: "0".into(),
                build: String::new(),
                capabilities: Capabilities::default(),
            }
        }

        fn run(&mut self, batch: &[Request<'_>], out: &mut Vec<Verdict>) {
            out.extend(batch.iter().map(|r| match r {
                Request::Parse { der: [] } => Verdict::Reject(Reject {
                    class: RejectClass::Encoding,
                    detail: "empty".into(),
                }),
                Request::Parse { .. } => Verdict::Accept(Response::Parsed(Box::default())),
                Request::Verify { .. } => Verdict::Accept(Response::Verified),
            }));
        }
    }

    #[test]
    fn target_is_object_safe_and_fills_one_verdict_per_request() {
        let mut target: Box<dyn Target> = Box::new(Dummy);
        assert_eq!(target.handshake().contract_version, 1);
        let batch = [
            Request::Parse { der: &[] },
            Request::Parse { der: &[0x30] },
            Request::Verify {
                cert: &[],
                issuer_spki: &[],
            },
        ];
        let mut out = Vec::new();
        target.run(&batch, &mut out);
        assert_eq!(out.len(), batch.len());
        assert!(matches!(out[0], Verdict::Reject(_)));
        assert_eq!(out[2], Verdict::Accept(Response::Verified));
        target.run(&batch[..1], &mut out);
        assert_eq!(out.len(), 4);
    }

    #[test]
    fn request_op_matches_the_variant() {
        assert_eq!(Request::Parse { der: &[] }.op(), Op::Parse);
        let verify = Request::Verify {
            cert: &[],
            issuer_spki: &[],
        };
        assert_eq!(verify.op(), Op::Verify);
    }
}
