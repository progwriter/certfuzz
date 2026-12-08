// SPDX-License-Identifier: Apache-2.0
//! The numeric ids of the wire format.
//!
//! This module owns the id tables and nothing else. An id is never changed
//! or reused: a retired variant keeps its id reserved, and a new variant gets
//! the next free one. Zero is never assigned.

use crate::{Feature, Field, Op, Provenance, RejectClass, SigAlg};

/// An enumeration with fixed one-octet ids on the wire.
pub trait WireId: Copy + Sized + 'static {
    /// The name of the table, for error messages.
    const NAME: &'static str;
    /// Every variant with its id.
    const TABLE: &'static [(Self, u8)];

    /// The id of this variant.
    fn id(self) -> u8;

    /// The variant with this id, if there is one.
    fn from_id(id: u8) -> Option<Self>;
}

macro_rules! wire_ids {
    ($ty:ty, $name:literal, { $($variant:path => $id:literal,)+ }) => {
        impl WireId for $ty {
            const NAME: &'static str = $name;
            const TABLE: &'static [(Self, u8)] = &[$(($variant, $id)),+];

            fn id(self) -> u8 {
                match self {
                    $($variant => $id,)+
                }
            }

            fn from_id(id: u8) -> Option<Self> {
                match id {
                    $($id => Some($variant),)+
                    _ => None,
                }
            }
        }
    };
}

/// The type of a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MsgType {
    /// Driver to worker: the protocol version and the limits.
    Hello,
    /// Worker to driver: the target's declaration.
    Handshake,
    /// Driver to worker: requests to answer.
    Batch,
    /// Worker to driver: the answer to one request.
    Verdict,
    /// Worker to driver: every request of the batch is answered.
    BatchEnd,
    /// Either direction: a fatal error as text.
    Error,
    /// Driver to worker: end of the session.
    Bye,
}

/// The kind octet of a VERDICT payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum VerdictKind {
    Parsed,
    Verified,
    Reject,
    Unsupported,
    PathOk,
}

/// The kind octet of the purpose of a path context.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PurposeKind {
    ServerAuth,
    ClientAuth,
    Any,
    Oid,
}

/// The kind octet of the peer name of a path context.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PeerKind {
    Dns,
    Ip,
    Email,
}

/// The id of an optional item of a path context.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ContextItem {
    Purpose,
    PeerName,
    MaxDepth,
    Policy,
}

wire_ids!(MsgType, "message type", {
    MsgType::Hello => 1,
    MsgType::Handshake => 2,
    MsgType::Batch => 3,
    MsgType::Verdict => 4,
    MsgType::BatchEnd => 5,
    MsgType::Error => 6,
    MsgType::Bye => 7,
});

wire_ids!(VerdictKind, "verdict kind", {
    VerdictKind::Parsed => 1,
    VerdictKind::Verified => 2,
    VerdictKind::Reject => 3,
    VerdictKind::Unsupported => 4,
    VerdictKind::PathOk => 5,
});

wire_ids!(PurposeKind, "purpose", {
    PurposeKind::ServerAuth => 1,
    PurposeKind::ClientAuth => 2,
    PurposeKind::Any => 3,
    PurposeKind::Oid => 4,
});

wire_ids!(PeerKind, "peer name kind", {
    PeerKind::Dns => 1,
    PeerKind::Ip => 2,
    PeerKind::Email => 3,
});

wire_ids!(ContextItem, "context item", {
    ContextItem::Purpose => 1,
    ContextItem::PeerName => 2,
    ContextItem::MaxDepth => 3,
    ContextItem::Policy => 4,
});

wire_ids!(Op, "op", {
    Op::Parse => 1,
    Op::Verify => 2,
    Op::Path => 3,
});

wire_ids!(SigAlg, "signature algorithm", {
    SigAlg::RsaPkcs1Sha1 => 1,
    SigAlg::RsaPkcs1Sha256 => 2,
    SigAlg::RsaPkcs1Sha384 => 3,
    SigAlg::RsaPkcs1Sha512 => 4,
    SigAlg::RsaPssSha1 => 5,
    SigAlg::RsaPssSha256 => 6,
    SigAlg::RsaPssSha384 => 7,
    SigAlg::RsaPssSha512 => 8,
    SigAlg::EcdsaP256Sha256 => 9,
    SigAlg::EcdsaP384Sha384 => 10,
    SigAlg::EcdsaP521Sha512 => 11,
    SigAlg::Ed25519 => 12,
    SigAlg::MlDsa44 => 13,
    SigAlg::MlDsa65 => 14,
    SigAlg::MlDsa87 => 15,
    SigAlg::DsaSha256 => 16,
});

wire_ids!(Field, "field", {
    Field::Serial => 1,
    Field::Issuer => 2,
    Field::Subject => 3,
    Field::Validity => 4,
    Field::Spki => 5,
    Field::Extensions => 6,
    Field::BasicConstraints => 7,
    Field::KeyUsage => 8,
    Field::ExtKeyUsage => 9,
    Field::SubjectAltName => 10,
});

wire_ids!(Feature, "feature", {
    Feature::RejectsTrailingData => 1,
    Feature::PeerNameDns => 2,
    Feature::PeerNameIp => 3,
    Feature::PeerNameEmail => 4,
    Feature::PurposeCheck => 5,
    Feature::PurposeOid => 6,
    Feature::KeyUsageCheck => 7,
    Feature::MaxDepth => 8,
    Feature::PolicyCheck => 9,
    Feature::NameConstraintsDns => 10,
    Feature::NameConstraintsIp => 11,
    Feature::NameConstraintsEmail => 12,
    Feature::NameConstraintsDn => 13,
    Feature::NameConstraintsUri => 14,
    Feature::ChecksAnchorValidity => 15,
    Feature::ChecksAnchorBasicConstraints => 16,
    Feature::AnchorOfferedAsIntermediate => 17,
    Feature::CaCertAsAnchor => 18,
    Feature::BacktrackingPathBuilder => 19,
    Feature::ReportsChain => 20,
    Feature::AkidIssuerMatching => 21,
    Feature::PolicyExtensions => 22,
});

wire_ids!(RejectClass, "reject class", {
    RejectClass::Encoding => 1,
    RejectClass::Structure => 2,
    RejectClass::Policy => 3,
    RejectClass::Signature => 4,
    RejectClass::Algorithm => 5,
    RejectClass::Time => 6,
    RejectClass::Usage => 7,
    RejectClass::Name => 8,
    RejectClass::Other => 9,
    RejectClass::Path => 10,
});

wire_ids!(Provenance, "provenance", {
    Provenance::Original => 1,
    Provenance::Reencoded => 2,
});

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Debug;

    fn round_trips<T: WireId + Debug + PartialEq>() {
        for &(v, id) in T::TABLE {
            assert_eq!(v.id(), id);
            assert_eq!(T::from_id(id), Some(v));
        }
        assert_eq!(T::from_id(0), None, "{} 0 is reserved", T::NAME);
        let max = T::TABLE.iter().map(|&(_, id)| id).max().unwrap_or(0);
        for id in max + 1..=u8::MAX {
            assert_eq!(T::from_id(id), None);
        }
    }

    #[test]
    fn every_table_round_trips_and_reserves_zero() {
        round_trips::<MsgType>();
        round_trips::<VerdictKind>();
        round_trips::<PurposeKind>();
        round_trips::<PeerKind>();
        round_trips::<ContextItem>();
        round_trips::<Op>();
        round_trips::<SigAlg>();
        round_trips::<Field>();
        round_trips::<Feature>();
        round_trips::<RejectClass>();
        round_trips::<Provenance>();
    }

    #[test]
    fn sig_algs_and_fields_are_all_mapped_in_order() {
        let sig: Vec<SigAlg> = SigAlg::TABLE.iter().map(|&(v, _)| v).collect();
        assert_eq!(sig, SigAlg::ALL);
        let field: Vec<Field> = Field::TABLE.iter().map(|&(v, _)| v).collect();
        assert_eq!(field, Field::ALL);
        for alg in SigAlg::ALL {
            assert_eq!(SigAlg::from_id(alg.id()), Some(alg));
        }
        for field in Field::ALL {
            assert_eq!(Field::from_id(field.id()), Some(field));
        }
    }

    #[test]
    fn ids_never_change() {
        assert_eq!(
            MsgType::TABLE,
            [
                (MsgType::Hello, 1),
                (MsgType::Handshake, 2),
                (MsgType::Batch, 3),
                (MsgType::Verdict, 4),
                (MsgType::BatchEnd, 5),
                (MsgType::Error, 6),
                (MsgType::Bye, 7),
            ]
        );
        assert_eq!(
            VerdictKind::TABLE,
            [
                (VerdictKind::Parsed, 1),
                (VerdictKind::Verified, 2),
                (VerdictKind::Reject, 3),
                (VerdictKind::Unsupported, 4),
                (VerdictKind::PathOk, 5),
            ]
        );
        assert_eq!(
            PurposeKind::TABLE,
            [
                (PurposeKind::ServerAuth, 1),
                (PurposeKind::ClientAuth, 2),
                (PurposeKind::Any, 3),
                (PurposeKind::Oid, 4),
            ]
        );
        assert_eq!(
            PeerKind::TABLE,
            [(PeerKind::Dns, 1), (PeerKind::Ip, 2), (PeerKind::Email, 3)]
        );
        assert_eq!(
            ContextItem::TABLE,
            [
                (ContextItem::Purpose, 1),
                (ContextItem::PeerName, 2),
                (ContextItem::MaxDepth, 3),
                (ContextItem::Policy, 4),
            ]
        );
        assert_eq!(Op::TABLE, [(Op::Parse, 1), (Op::Verify, 2), (Op::Path, 3)]);
        assert_eq!(
            SigAlg::TABLE,
            [
                (SigAlg::RsaPkcs1Sha1, 1),
                (SigAlg::RsaPkcs1Sha256, 2),
                (SigAlg::RsaPkcs1Sha384, 3),
                (SigAlg::RsaPkcs1Sha512, 4),
                (SigAlg::RsaPssSha1, 5),
                (SigAlg::RsaPssSha256, 6),
                (SigAlg::RsaPssSha384, 7),
                (SigAlg::RsaPssSha512, 8),
                (SigAlg::EcdsaP256Sha256, 9),
                (SigAlg::EcdsaP384Sha384, 10),
                (SigAlg::EcdsaP521Sha512, 11),
                (SigAlg::Ed25519, 12),
                (SigAlg::MlDsa44, 13),
                (SigAlg::MlDsa65, 14),
                (SigAlg::MlDsa87, 15),
                (SigAlg::DsaSha256, 16),
            ]
        );
        assert_eq!(
            Field::TABLE,
            [
                (Field::Serial, 1),
                (Field::Issuer, 2),
                (Field::Subject, 3),
                (Field::Validity, 4),
                (Field::Spki, 5),
                (Field::Extensions, 6),
                (Field::BasicConstraints, 7),
                (Field::KeyUsage, 8),
                (Field::ExtKeyUsage, 9),
                (Field::SubjectAltName, 10),
            ]
        );
        assert_eq!(
            Feature::TABLE,
            [
                (Feature::RejectsTrailingData, 1),
                (Feature::PeerNameDns, 2),
                (Feature::PeerNameIp, 3),
                (Feature::PeerNameEmail, 4),
                (Feature::PurposeCheck, 5),
                (Feature::PurposeOid, 6),
                (Feature::KeyUsageCheck, 7),
                (Feature::MaxDepth, 8),
                (Feature::PolicyCheck, 9),
                (Feature::NameConstraintsDns, 10),
                (Feature::NameConstraintsIp, 11),
                (Feature::NameConstraintsEmail, 12),
                (Feature::NameConstraintsDn, 13),
                (Feature::NameConstraintsUri, 14),
                (Feature::ChecksAnchorValidity, 15),
                (Feature::ChecksAnchorBasicConstraints, 16),
                (Feature::AnchorOfferedAsIntermediate, 17),
                (Feature::CaCertAsAnchor, 18),
                (Feature::BacktrackingPathBuilder, 19),
                (Feature::ReportsChain, 20),
                (Feature::AkidIssuerMatching, 21),
                (Feature::PolicyExtensions, 22),
            ]
        );
        assert_eq!(
            RejectClass::TABLE,
            [
                (RejectClass::Encoding, 1),
                (RejectClass::Structure, 2),
                (RejectClass::Policy, 3),
                (RejectClass::Signature, 4),
                (RejectClass::Algorithm, 5),
                (RejectClass::Time, 6),
                (RejectClass::Usage, 7),
                (RejectClass::Name, 8),
                (RejectClass::Other, 9),
                (RejectClass::Path, 10),
            ]
        );
        assert_eq!(
            Provenance::TABLE,
            [(Provenance::Original, 1), (Provenance::Reencoded, 2)]
        );
    }
}
