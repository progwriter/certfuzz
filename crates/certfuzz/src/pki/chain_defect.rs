// SPDX-License-Identifier: Apache-2.0
//! The defects of one edge of a chain and the labels that name the rule each
//! breaks (design 0007 section 3).
//!
//! Owns [`EdgeDefect`], where each applies in a chain's graph, and the
//! labels of what stops a path. It must not contain how a defect changes a
//! certificate (the generator in `chain` does) or reachability.
//!
//! Most labels cite a step of RFC 5280 section 6 (path validation) and the
//! extension clause it refers to. Two do not name a rule of section 6: the
//! purpose of [`EdgeDefect::EkuMissingServerAuth`] is the application's to
//! require (RFC 5280 4.2.1.12), and the peer name of
//! [`EdgeDefect::LeafPeerNameMismatch`] is checked by the application
//! against the subjectAltName (4.2.1.6 is cited as context; the matching
//! rules are RFC 6125 and RFC 9525, which the specifications do not hold).
//! Those two depend on the context, so their labels go on the case, and
//! only when the context makes them stop a path ([`EdgeDefect::in_effect`]),
//! never on a certificate. The labels are facts about a certificate or its
//! context, not about its bytes, so they are `Schema` labels.

use super::chain_context::{ChainContext, LeafKinds, Purpose};
use crate::asn1::{Label, LabelKind, Visibility};

/// 6.1.3 (a)(2): the validity period does not include the time.
pub(crate) const EXPIRED: Label = Label {
    id: "pki.chain.expired",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-6.1.3"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(crate) const NOT_YET_VALID: Label = Label {
    id: "pki.chain.not-yet-valid",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-6.1.3"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(crate) const NOT_CA: Label = Label {
    id: "pki.chain.issuer-not-ca",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-6.1.4"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(crate) const NO_BASIC_CONSTRAINTS: Label = Label {
    id: "pki.chain.issuer-no-basic-constraints",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-6.1.4"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(crate) const NO_KEY_CERT_SIGN: Label = Label {
    id: "pki.chain.issuer-no-key-cert-sign",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-6.1.4"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(crate) const PATH_LEN_EXCEEDED: Label = Label {
    id: "pki.chain.path-len-exceeded",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-6.1.4"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// Not a defect: a CA certificate whose pathLenConstraint is the number of
/// non-self-issued CAs below it, the most it allows (4.2.1.9; 6.1.4 (l) and
/// (m) do not count a self-issued certificate). Intent, as
/// [`POLICY_ASSERTED`]; a validator that counts the self-issued
/// certificates below it refuses the path.
pub(crate) const PATH_LEN_TIGHT: Label = Label {
    id: "pki.chain.path-len-tight",
    clause: &[
        "https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.9",
        "https://www.rfc-editor.org/rfc/rfc5280#section-6.1.4",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(crate) const BAD_SIGNATURE: Label = Label {
    id: "pki.chain.bad-signature",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-6.1.3"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(crate) const WRONG_ISSUER_NAME: Label = Label {
    id: "pki.chain.wrong-issuer-name",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-6.1.3"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// Not a defect: a CA without keyUsage, which path validation accepts
/// (6.1.4 (n) checks keyCertSign only if the extension is present). The
/// label is intent: the path stays reachable.
pub(crate) const CA_NO_KEY_USAGE: Label = Label {
    id: "pki.chain.ca-no-key-usage",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-6.1.4"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// Context-dependent: only a context that asks for server authentication
/// makes a certificate without that purpose stop a path. Not a rule of
/// section 6, which never processes extKeyUsage: on an intermediate it is
/// an application rule (EKU chaining), which most libraries apply and BC
/// does not (it reads the leaf's only).
pub(crate) const EKU_MISSING_SERVER_AUTH: Label = Label {
    id: "pki.chain.eku-missing-server-auth",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.12"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// The constraint is recorded at 6.1.4 (g) and the names of the certificates
/// below the CA are checked against its excluded subtrees at 6.1.3 (c).
pub(crate) const NAME_CONSTRAINTS_EXCLUDE: Label = Label {
    id: "pki.chain.name-constraints-exclude",
    clause: &[
        "https://www.rfc-editor.org/rfc/rfc5280#section-6.1.3",
        "https://www.rfc-editor.org/rfc/rfc5280#section-6.1.4",
        "https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// A name of a certificate below a CA is outside the permitted subtrees of
/// the CA's nameConstraints, which have subtrees of its type (6.1.3 (b),
/// recorded at 6.1.4 (g)).
pub(crate) const NAME_CONSTRAINTS_PERMITTED: Label = Label {
    id: "pki.chain.name-constraints-permitted",
    clause: &[
        "https://www.rfc-editor.org/rfc/rfc5280#section-6.1.3",
        "https://www.rfc-editor.org/rfc/rfc5280#section-6.1.4",
        "https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// Not a defect: a nameConstraints that permits every name the leaf holds
/// (4.2.1.10), whose subtrees a validator that reads them wrongly may
/// refuse. Intent, as [`POLICY_ASSERTED`].
pub(crate) const NAME_CONSTRAINTS_PERMITS_LEAF: Label = Label {
    id: "pki.chain.name-constraints-permits-leaf",
    clause: &[
        "https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10",
        "https://www.rfc-editor.org/rfc/rfc5280#section-6.1.3",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// Not a defect: a nameConstraints whose dNSName subtree a leaf's
/// commonName falls under (or outside of the permitted ones) while its
/// subjectAltName has no dNSName. RFC 5280 4.2.1.10 constrains the subject
/// as a directoryName and the subjectAltName's names, not the commonName
/// as a host name, so it stops nothing; a validator that falls back to the
/// commonName reads it as a name. Intent, as [`POLICY_ASSERTED`].
pub(crate) const NAME_CONSTRAINTS_COMMON_NAME: Label = Label {
    id: "pki.chain.name-constraints-common-name",
    clause: &[
        "https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10",
        "https://www.rfc-editor.org/rfc/rfc5280#section-6.1.3",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// Context-dependent: the peer name is the context's. Not a rule of
/// section 6; 4.2.1.6 is where the leaf's names are bound.
pub(crate) const LEAF_PEER_NAME_MISMATCH: Label = Label {
    id: "pki.chain.leaf-peer-name-mismatch",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// The context's depth limit is below the number of intermediates; the
/// limit stands for a lower initial max_path_length (6.1.4 (l)).
pub(crate) const MAX_DEPTH_EXCEEDED: Label = Label {
    id: "pki.chain.max-depth-exceeded",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-6.1.4"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// The context asks for policy processing and explicit_policy reaches 0,
/// from the context's initial-explicit-policy or a requireExplicitPolicy
/// in the path, while the valid_policy_tree is NULL (6.1.3 (f), 6.1.5).
pub(crate) const EXPLICIT_POLICY_UNMET: Label = Label {
    id: "pki.chain.explicit-policy-unmet",
    clause: &[
        "https://www.rfc-editor.org/rfc/rfc5280#section-6.1.3",
        "https://www.rfc-editor.org/rfc/rfc5280#section-6.1.5",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

/// The context asks for policy processing and a certificate of the path
/// maps a policy to or from anyPolicy (6.1.4 (a)).
pub(crate) const POLICY_MAPPING_ANY_POLICY: Label = Label {
    id: "pki.chain.policy-mapping-any-policy",
    clause: &[
        "https://www.rfc-editor.org/rfc/rfc5280#section-6.1.4",
        "https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.5",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

/// Not a defect: a certificate that asserts a policy (4.2.1.4), which a
/// context that asks for policy processing matches against (6.1.3 (d)).
/// The label is intent: it says what the draw put on the certificate.
pub(crate) const POLICY_ASSERTED: Label = Label {
    id: "pki.chain.policy-asserted",
    clause: &[
        "https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.4",
        "https://www.rfc-editor.org/rfc/rfc5280#section-6.1.3",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// Not a defect: a CA certificate that maps a policy it asserts to another
/// (4.2.1.5, 6.1.4 (b)). Intent, as [`POLICY_ASSERTED`].
pub(crate) const POLICY_MAPPED: Label = Label {
    id: "pki.chain.policy-mapped",
    clause: &[
        "https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.5",
        "https://www.rfc-editor.org/rfc/rfc5280#section-6.1.4",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// Not a defect: a certificate with a requireExplicitPolicy (4.2.1.11,
/// 6.1.4 (i), 6.1.5 (b)). Whether it takes effect depends on the
/// certificates after it and on the policies of the path. Intent, as
/// [`POLICY_ASSERTED`].
pub(crate) const REQUIRES_EXPLICIT_POLICY: Label = Label {
    id: "pki.chain.policy-requires-explicit",
    clause: &[
        "https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.11",
        "https://www.rfc-editor.org/rfc/rfc5280#section-6.1.4",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// Not a defect: a CA certificate with an inhibitPolicyMapping of 0
/// (4.2.1.11, 6.1.4 (i)). Intent, as [`POLICY_ASSERTED`].
pub(crate) const INHIBITS_POLICY_MAPPING: Label = Label {
    id: "pki.chain.policy-mapping-inhibited",
    clause: &[
        "https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.11",
        "https://www.rfc-editor.org/rfc/rfc5280#section-6.1.4",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// Not a defect: a CA certificate with an inhibitAnyPolicy of 0 (4.2.1.14,
/// 6.1.4 (j)). Intent, as [`POLICY_ASSERTED`].
pub(crate) const INHIBITS_ANY_POLICY: Label = Label {
    id: "pki.chain.any-policy-inhibited",
    clause: &[
        "https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.14",
        "https://www.rfc-editor.org/rfc/rfc5280#section-6.1.4",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

/// How a certificate of a chain is made wrong. Each applies to one edge, the
/// certificate of that edge's subject.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EdgeDefect {
    /// notAfter is a day before the context time (6.1.3 (a)(2)).
    Expired,
    /// notBefore is a day after the context time (6.1.3 (a)(2)).
    NotYetValid,
    /// A CA certificate with cA FALSE (6.1.4 (k)).
    NotCa,
    /// A CA certificate without basicConstraints (6.1.4 (k)).
    NoBasicConstraints,
    /// A CA certificate whose keyUsage lacks keyCertSign (6.1.4 (n)).
    NoKeyCertSign,
    /// A CA certificate whose pathLenConstraint is one below the number of
    /// CAs under it (6.1.4 (l), (m)).
    PathLenExceeded,
    /// Signed by another key of the issuer's kind (6.1.3 (a)(1)).
    BadSignature,
    /// An issuer name that is not the issuer's subject (6.1.3 (a)(4)).
    WrongIssuerName,
    /// A leaf or an intermediate whose extKeyUsage has clientAuth only,
    /// which stops a path only when the context asks for server
    /// authentication (4.2.1.12). RFC 5280 does not carry the purpose up
    /// the path: on an intermediate it is EKU chaining, an application
    /// convention of most libraries (BC reads the leaf's only).
    EkuMissingServerAuth,
    /// A CA certificate whose nameConstraints exclude the dNSName of the
    /// leaf (6.1.4 (g), 4.2.1.10).
    NameConstraintsExclude,
    /// The context's peer name is not in the leaf's subjectAltName; the leaf
    /// edge only. It changes the context, not the certificate.
    LeafPeerNameMismatch,
    /// Not a defect but a variant that stops nothing: a CA certificate
    /// without keyUsage, which 6.1.4 (n) allows. Drawn like the defects so
    /// that it shrinks away the same way.
    CaNoKeyUsage,
    /// Not a defect but a policy stimulus: a certificatePolicies that
    /// asserts the private policy 1.3.6.1.4.1.32473.2, one of the policies
    /// a context may ask for (4.2.1.4). Whether it stops a path depends on
    /// the context's policy item and on the other certificates (6.1.3 (d)
    /// to (f)), which reachability decides.
    AssertsPolicy,
    /// A certificatePolicies that asserts anyPolicy, as
    /// [`EdgeDefect::AssertsPolicy`] a stimulus.
    AssertsAnyPolicy,
    /// A certificatePolicies that asserts the domain-validated policy
    /// 2.23.140.1.2.1, as [`EdgeDefect::AssertsPolicy`] a stimulus.
    AssertsDomainPolicy,
    /// A CA certificate that asserts the domain-validated policy and maps
    /// it to the private one in a critical policyMappings (4.2.1.5), as
    /// [`EdgeDefect::AssertsPolicy`] a stimulus.
    MapsPolicy,
    /// A certificate with a critical policyConstraints whose
    /// requireExplicitPolicy is the number of certificates after it, so
    /// that it takes effect with the last one (6.1.4 (i), 6.1.5 (b)); on
    /// the leaf it is 0. A stimulus.
    RequiresExplicitPolicy,
    /// A requireExplicitPolicy one above the number of certificates after
    /// the certificate, so that it never takes effect: the boundary of
    /// [`EdgeDefect::RequiresExplicitPolicy`]. A stimulus.
    RequiresExplicitPolicyLate,
    /// A CA certificate with a critical policyConstraints whose
    /// inhibitPolicyMapping is 0 (6.1.4 (i)(2)). A stimulus.
    InhibitsPolicyMapping,
    /// A CA certificate with a critical inhibitAnyPolicy of 0 (6.1.4 (j)).
    /// A stimulus.
    InhibitsAnyPolicy,
    /// A CA certificate whose nameConstraints permit only a dNSName subtree
    /// that the leaf's dNSName is outside of (6.1.3 (b), 4.2.1.10).
    NameConstraintsPermitted,
    /// An excluded iPAddress range that holds the leaf's addresses.
    NameConstraintsExcludeIp,
    /// Permitted iPAddress ranges that hold none of the leaf's addresses.
    NameConstraintsPermittedIp,
    /// An excluded rfc822Name subtree that holds the leaf's mailbox.
    NameConstraintsExcludeEmail,
    /// A permitted rfc822Name subtree that does not hold the leaf's
    /// mailbox.
    NameConstraintsPermittedEmail,
    /// An excluded URI subtree that holds the host of the leaf's URI.
    NameConstraintsExcludeUri,
    /// A permitted URI subtree that does not hold the host of the leaf's
    /// URI.
    NameConstraintsPermittedUri,
    /// An excluded directoryName subtree that holds the leaf's subject
    /// (and, if empty, every name).
    NameConstraintsExcludeDn,
    /// A permitted directoryName subtree that holds no subject below the
    /// CA.
    NameConstraintsPermittedDn,
    /// A stimulus: a nameConstraints on a leaf whose DNS name is only its
    /// commonName, a dNSName subtree that holds it (excluded) or does not
    /// (permitted). RFC 5280 does not check the commonName, so it stops
    /// nothing.
    NameConstraintsCommonName,
    /// A stimulus: permitted subtrees that hold every name the leaf has.
    NameConstraintsPermitsLeaf,
    /// A stimulus: a CA certificate whose pathLenConstraint is the number
    /// of non-self-issued CAs below it (6.1.4 (l), (m)), so that a path
    /// that counts a self-issued one is refused.
    PathLenTight,
}

/// The extension or field a defect changes: two defects of one family on
/// an edge cannot both hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Family {
    Validity,
    BasicConstraints,
    KeyUsage,
    /// certificatePolicies (with the policyMappings that goes with it).
    Policies,
    PolicyConstraints,
    NameConstraints,
    Other(EdgeDefect),
}

impl EdgeDefect {
    /// Every defect, in the order a draw shrinks through: the first is the
    /// simplest.
    pub const ALL: [EdgeDefect; 32] = [
        Self::Expired,
        Self::NotYetValid,
        Self::NotCa,
        Self::NoBasicConstraints,
        Self::NoKeyCertSign,
        Self::PathLenExceeded,
        Self::BadSignature,
        Self::WrongIssuerName,
        Self::EkuMissingServerAuth,
        Self::NameConstraintsExclude,
        Self::LeafPeerNameMismatch,
        Self::CaNoKeyUsage,
        Self::AssertsPolicy,
        Self::AssertsAnyPolicy,
        Self::AssertsDomainPolicy,
        Self::MapsPolicy,
        Self::RequiresExplicitPolicy,
        Self::RequiresExplicitPolicyLate,
        Self::InhibitsPolicyMapping,
        Self::InhibitsAnyPolicy,
        Self::NameConstraintsPermitted,
        Self::NameConstraintsExcludeIp,
        Self::NameConstraintsPermittedIp,
        Self::NameConstraintsExcludeEmail,
        Self::NameConstraintsPermittedEmail,
        Self::NameConstraintsExcludeUri,
        Self::NameConstraintsPermittedUri,
        Self::NameConstraintsExcludeDn,
        Self::NameConstraintsPermittedDn,
        Self::NameConstraintsCommonName,
        Self::NameConstraintsPermitsLeaf,
        Self::PathLenTight,
    ];

    /// The label of the rule this defect breaks (for
    /// [`EdgeDefect::CaNoKeyUsage`], of the rule it keeps).
    pub fn label(self) -> Label {
        match self {
            Self::Expired => EXPIRED,
            Self::NotYetValid => NOT_YET_VALID,
            Self::NotCa => NOT_CA,
            Self::NoBasicConstraints => NO_BASIC_CONSTRAINTS,
            Self::NoKeyCertSign => NO_KEY_CERT_SIGN,
            Self::PathLenExceeded => PATH_LEN_EXCEEDED,
            Self::BadSignature => BAD_SIGNATURE,
            Self::WrongIssuerName => WRONG_ISSUER_NAME,
            Self::EkuMissingServerAuth => EKU_MISSING_SERVER_AUTH,
            Self::NameConstraintsExclude
            | Self::NameConstraintsExcludeIp
            | Self::NameConstraintsExcludeEmail
            | Self::NameConstraintsExcludeUri
            | Self::NameConstraintsExcludeDn => NAME_CONSTRAINTS_EXCLUDE,
            Self::NameConstraintsPermitted
            | Self::NameConstraintsPermittedIp
            | Self::NameConstraintsPermittedEmail
            | Self::NameConstraintsPermittedUri
            | Self::NameConstraintsPermittedDn => NAME_CONSTRAINTS_PERMITTED,
            Self::NameConstraintsCommonName => NAME_CONSTRAINTS_COMMON_NAME,
            Self::NameConstraintsPermitsLeaf => NAME_CONSTRAINTS_PERMITS_LEAF,
            Self::PathLenTight => PATH_LEN_TIGHT,
            Self::LeafPeerNameMismatch => LEAF_PEER_NAME_MISMATCH,
            Self::CaNoKeyUsage => CA_NO_KEY_USAGE,
            Self::AssertsPolicy | Self::AssertsAnyPolicy | Self::AssertsDomainPolicy => {
                POLICY_ASSERTED
            }
            Self::MapsPolicy => POLICY_MAPPED,
            Self::RequiresExplicitPolicy | Self::RequiresExplicitPolicyLate => {
                REQUIRES_EXPLICIT_POLICY
            }
            Self::InhibitsPolicyMapping => INHIBITS_POLICY_MAPPING,
            Self::InhibitsAnyPolicy => INHIBITS_ANY_POLICY,
        }
    }

    /// Whether the defect writes a nameConstraints extension.
    pub fn is_name_constraint(self) -> bool {
        self.family() == Family::NameConstraints
    }

    /// Whether the defect is a stimulus, not a defect: it breaks no rule
    /// of section 6 by itself and so stops nothing alone. The policy
    /// stimuli can stop a path with others and a context that asks for
    /// policy processing (reachability decides).
    pub fn is_stimulus(self) -> bool {
        matches!(
            self,
            Self::CaNoKeyUsage
                | Self::AssertsPolicy
                | Self::AssertsAnyPolicy
                | Self::AssertsDomainPolicy
                | Self::MapsPolicy
                | Self::RequiresExplicitPolicy
                | Self::RequiresExplicitPolicyLate
                | Self::InhibitsPolicyMapping
                | Self::InhibitsAnyPolicy
                | Self::NameConstraintsCommonName
                | Self::NameConstraintsPermitsLeaf
                | Self::PathLenTight
        )
    }

    /// Whether the label belongs on the case and not on the certificate:
    /// what the defect does depends on the context.
    pub(super) fn on_case(self) -> bool {
        matches!(
            self,
            Self::EkuMissingServerAuth | Self::LeafPeerNameMismatch
        )
    }

    /// Whether the defect stops a path in `context`. Only
    /// [`EdgeDefect::EkuMissingServerAuth`] depends on it: a context without
    /// the server authentication purpose does not ask what it breaks.
    pub(super) fn in_effect(self, context: &ChainContext) -> bool {
        match self {
            Self::EkuMissingServerAuth => context.purpose == Some(Purpose::ServerAuth),
            _ => true,
        }
    }

    pub(super) fn family(self) -> Family {
        match self {
            Self::Expired | Self::NotYetValid => Family::Validity,
            Self::NotCa | Self::NoBasicConstraints | Self::PathLenExceeded | Self::PathLenTight => {
                Family::BasicConstraints
            }
            Self::NoKeyCertSign | Self::CaNoKeyUsage => Family::KeyUsage,
            Self::AssertsPolicy
            | Self::AssertsAnyPolicy
            | Self::AssertsDomainPolicy
            | Self::MapsPolicy => Family::Policies,
            Self::RequiresExplicitPolicy
            | Self::RequiresExplicitPolicyLate
            | Self::InhibitsPolicyMapping => Family::PolicyConstraints,
            Self::NameConstraintsExclude
            | Self::NameConstraintsPermitted
            | Self::NameConstraintsExcludeIp
            | Self::NameConstraintsPermittedIp
            | Self::NameConstraintsExcludeEmail
            | Self::NameConstraintsPermittedEmail
            | Self::NameConstraintsExcludeUri
            | Self::NameConstraintsPermittedUri
            | Self::NameConstraintsExcludeDn
            | Self::NameConstraintsPermittedDn
            | Self::NameConstraintsCommonName
            | Self::NameConstraintsPermitsLeaf => Family::NameConstraints,
            other => Family::Other(other),
        }
    }

    /// Whether the defect may go on a trust anchor's certificate. Path
    /// validation does not check it (RFC 5280 6.1.1: the anchor is an
    /// input), so the defect stops no path; it is there for a validator
    /// that checks its anchors anyway (`AnchorChecks`) or applies their
    /// name constraints (`NameConstraintsAnchor`). A defect of the path or
    /// of a step to the issuer (a signature, a name, a policy) means
    /// nothing on an anchor.
    fn on_anchor(self, at: &Placement) -> bool {
        let ca = at.ca && !at.leaf;
        match self {
            Self::Expired | Self::NotYetValid => true,
            Self::NotCa | Self::NoBasicConstraints | Self::NoKeyCertSign => ca,
            other => ca && other.is_name_constraint(),
        }
    }

    /// Whether the defect has a meaning on a certificate placed `at`: not
    /// on one that no path from the leaf reaches, and on a trust anchor's
    /// only where [`EdgeDefect::on_anchor`] says. The pathLen defect needs
    /// a CA below the certificate on every path through it.
    pub(super) fn applies(self, at: &Placement) -> bool {
        let Some(depth) = at.depth.filter(|_| !at.anchor || self.on_anchor(at)) else {
            return false;
        };
        let is_ca = at.ca && !at.leaf;
        match self {
            Self::Expired | Self::NotYetValid | Self::BadSignature | Self::WrongIssuerName => true,
            Self::NameConstraintsExclude | Self::NameConstraintsPermitted => is_ca && at.names.dns,
            Self::NameConstraintsExcludeIp | Self::NameConstraintsPermittedIp => {
                is_ca && at.names.ip
            }
            Self::NameConstraintsExcludeEmail | Self::NameConstraintsPermittedEmail => {
                is_ca && at.names.email
            }
            Self::NameConstraintsExcludeUri | Self::NameConstraintsPermittedUri => {
                is_ca && at.names.uri
            }
            Self::NameConstraintsExcludeDn
            | Self::NameConstraintsPermittedDn
            | Self::NameConstraintsPermitsLeaf => is_ca,
            Self::NameConstraintsCommonName => is_ca && at.names.cn_dns,
            Self::NotCa
            | Self::NoBasicConstraints
            | Self::NoKeyCertSign
            | Self::CaNoKeyUsage
            | Self::MapsPolicy
            | Self::InhibitsPolicyMapping
            | Self::InhibitsAnyPolicy => is_ca,
            Self::AssertsPolicy | Self::AssertsAnyPolicy | Self::AssertsDomainPolicy => true,
            // The value is the number of certificates after this one,
            // which the depth gives only for a certificate that counts
            // itself.
            Self::RequiresExplicitPolicy | Self::RequiresExplicitPolicyLate => !at.self_issued,
            Self::PathLenExceeded => is_ca && depth >= 2 && !at.self_issued,
            Self::PathLenTight => is_ca && depth >= 1 && !at.self_issued,
            // An intermediate's extKeyUsage restricts the purposes of what
            // it certifies for the libraries that read it down the chain;
            // RFC 5280 does not, so it is the application's purpose that
            // makes it stop a path, as for the leaf.
            Self::EkuMissingServerAuth => at.leaf || (is_ca && !at.anchor),
            Self::LeafPeerNameMismatch => at.leaf,
        }
    }
}

/// Where a certificate sits in a chain's graph, which decides the defects
/// it can take.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Placement {
    /// It is a trust anchor.
    pub(super) anchor: bool,
    /// It is the end-entity certificate.
    pub(super) leaf: bool,
    /// Its subject is a CA (or a root).
    pub(super) ca: bool,
    /// The fewest issuer steps from the leaf to it (0 for the leaf), or
    /// `None` if no path from the leaf reaches it.
    pub(super) depth: Option<usize>,
    /// Its subject has its issuer's name and another key: a rollover,
    /// which the limits that count certificates leave out.
    pub(super) self_issued: bool,
    /// The kinds of name in the leaf's subjectAltName.
    pub(super) names: LeafKinds,
}
