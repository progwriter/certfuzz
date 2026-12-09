// SPDX-License-Identifier: Apache-2.0
//! The request type and the trait an adapter implements.
//!
//! This module owns what the harness sends and the calling convention. It
//! must not contain verdict, outcome or capability types, which it only uses,
//! and no transport, timing or process code.

use crate::{Handshake, Op, Verdict};

/// What a chain is valid for (RFC 5280 4.2.1.12).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Purpose {
    /// TLS server authentication.
    ServerAuth,
    /// TLS client authentication.
    ClientAuth,
    /// Any purpose: the target applies no extended key usage restriction.
    Any,
    /// A purpose that is not one of the above, as OID content octets.
    Oid(Vec<u8>),
}

/// The name the leaf must be valid for.
///
/// The codec refuses to encode or decode one that
/// [`validate`](PeerName::validate) rejects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeerName {
    /// A DNS name as ASCII octets, with no trailing dot.
    Dns(Vec<u8>),
    /// An IP address: 4 or 16 octets.
    Ip(Vec<u8>),
    /// An email address as ASCII octets.
    Email(Vec<u8>),
}

/// Why a [`PeerName`] is not one the contract allows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum InvalidPeerName {
    /// A DNS or email name with an octet above 0x7f.
    #[error("a DNS or email peer name that is not ASCII")]
    NotAscii,
    /// An IP address of another length than 4 or 16 octets.
    #[error("an IP peer name of {0} octets, not 4 or 16")]
    IpLength(usize),
}

impl PeerName {
    /// Checks the form of the name: ASCII for a DNS name and an email
    /// address, 4 or 16 octets for an IP address. What the octets say is the
    /// target's to judge.
    ///
    /// # Errors
    ///
    /// The [`InvalidPeerName`] that says what is wrong.
    pub fn validate(&self) -> Result<(), InvalidPeerName> {
        match self {
            PeerName::Dns(name) | PeerName::Email(name) if !name.is_ascii() => {
                Err(InvalidPeerName::NotAscii)
            }
            PeerName::Ip(address) if !matches!(address.len(), 4 | 16) => {
                Err(InvalidPeerName::IpLength(address.len()))
            }
            PeerName::Dns(_) | PeerName::Email(_) | PeerName::Ip(_) => Ok(()),
        }
    }
}

/// The certificate policy inputs of RFC 5280 6.1.1 (c) to (g).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PolicyInput {
    /// user-initial-policy-set: policy OIDs as content octets. Empty means
    /// anyPolicy.
    pub initial: Vec<Vec<u8>>,
    /// initial-explicit-policy.
    pub explicit: bool,
    /// initial-any-policy-inhibit.
    pub inhibit_any: bool,
    /// initial-policy-mapping-inhibit.
    pub inhibit_map: bool,
}

/// The validation context of a [`Request::Path`]. Every field but `time` is
/// optional: `None` means the harness does not ask for that check, and a
/// target that does not declare the feature of a `Some` field is not sent
/// the request (see [`PathRequirements`](crate::PathRequirements)).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PathContext {
    /// The validation time, in seconds since the Unix epoch. Always explicit,
    /// so that a verdict never depends on the clock.
    pub time: i64,
    /// The purpose the chain must be valid for.
    pub purpose: Option<Purpose>,
    /// The name the leaf must match.
    pub peer_name: Option<PeerName>,
    /// The most intermediate certificates a chain may have, not counting a
    /// self-issued one (RFC 5280 6.1.4 (l)); a library that counts it
    /// differs by design (`DepthRule` of the path classifier).
    pub max_depth: Option<u8>,
    /// The policy inputs.
    pub policy: Option<PolicyInput>,
}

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
    /// Build and validate a chain from a leaf to a trust anchor.
    ///
    /// The certificates are in a pool whose order is meaningful: a target that
    /// takes the first issuer it finds sees it. Every index is less than
    /// `certs.len()` and the peer name is well formed
    /// ([`PeerName::validate`]), which the codec checks, and no two
    /// certificates of the pool are equal, so that a target maps a certificate it chose back to
    /// one index; the drivers run neither kind of request and report it as not
    /// run.
    Path {
        /// The pool: every certificate DER of the case.
        certs: &'a [&'a [u8]],
        /// The index of the end-entity certificate.
        leaf: u32,
        /// The indices of the certificates offered as intermediates, in
        /// order.
        intermediates: &'a [u32],
        /// The indices of the trust anchors, in order.
        anchors: &'a [u32],
        /// The validation context.
        context: &'a PathContext,
    },
}

impl Request<'_> {
    /// The operation this request asks for.
    #[must_use]
    pub fn op(&self) -> Op {
        match self {
            Request::Parse { .. } => Op::Parse,
            Request::Verify { .. } => Op::Verify,
            Request::Path { .. } => Op::Path,
        }
    }
}

/// An X.509 stack under test.
///
/// The trait is object-safe. The harness calls [`handshake`](Adapter::handshake)
/// once, then [`run`](Adapter::run) with batches of requests. It never sends a
/// request outside the declared [`Capabilities`](crate::Capabilities), so
/// returning [`Verdict::Unsupported`] for a declared request is a contract
/// violation. Adapters return [`Verdict`]s only; crashes and contract
/// violations are recorded by the harness as [`Outcome`](crate::Outcome)s.
/// Elapsed time is not part of the contract: it belongs to the driver's report.
pub trait Adapter {
    /// Describe the target and what it can do.
    fn handshake(&self) -> Handshake;

    /// Answer every request of `batch`, in order, by appending exactly
    /// `batch.len()` verdicts to `out`. The vector is not cleared first. If
    /// the call panics, what `out` holds beyond its original length is
    /// unspecified and the driver truncates it.
    fn run(&mut self, batch: &[Request<'_>], out: &mut Vec<Verdict>);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CONTRACT_VERSION, Capabilities, Reject, RejectClass, Response};

    struct Dummy;

    impl Adapter for Dummy {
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
                Request::Path { leaf, .. } => Verdict::Accept(Response::Path {
                    chain: Some(vec![*leaf]),
                }),
            }));
        }
    }

    #[test]
    fn target_is_object_safe_and_fills_one_verdict_per_request() {
        let mut target: Box<dyn Adapter> = Box::new(Dummy);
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
        let context = PathContext::default();
        let path = Request::Path {
            certs: &[],
            leaf: 0,
            intermediates: &[],
            anchors: &[],
            context: &context,
        };
        assert_eq!(path.op(), Op::Path);
    }
}
