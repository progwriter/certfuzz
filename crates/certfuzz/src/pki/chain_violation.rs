// SPDX-License-Identifier: Apache-2.0
//! Single-certificate violations on the certificates of a chain: the
//! entries of the [`catalog`](super::catalog) and the encoding deviations
//! ([`deviations`](super::deviations)) a chain edge can take, where each
//! may go, and what it does to path validation (RFC 5280 section 6).
//!
//! A Baseline Requirements chain (`profile=br`) also takes the entries of the
//! [`br_catalog`](super::br_catalog) ([`CertViolation::Br`]), by what they
//! change instead of a table: an entry goes on the certificate (a leaf or a
//! CA below the anchor, not a rollover) only if the names, the keys, the
//! algorithm and the extensions the model reads (keyUsage, subjectAltName,
//! nameConstraints, extKeyUsage, the policy extensions, the
//! authorityKeyIdentifier, the cA of basicConstraints) are as they were
//! ([`apply_br`]); a validity or a pathLenConstraint it moves is read back,
//! unless a defect of the edge holds it. It then breaks no rule of section
//! 6 and the certificate is labelled. Of the 63 entries about a third are
//! applied: the others change one of those, or are the root's.
//!
//! Only a version 1 certificate goes on an anchor (RFC 5280 6.1.1 reads nothing else of it; the OpenSSL family
//! takes a self-signed one as a CA, and webpki leaves a non-version-3 anchor out).
//!
//! Owns [`CertViolation`], the table of which catalog entries a chain
//! takes and their effect, and the draw that places them on edges. It must
//! not contain how an entry or a deviation changes a certificate (the
//! catalog and `encoding` do, and the chain generator calls them) or
//! reachability.
//!
//! An entry goes on a certificate only where what it changes is either
//! outside what path validation reads, or read by the model from the
//! certificate itself (names, validity, pathLenConstraint, whether there is
//! an authorityKeyIdentifier), or is a rule of section 6 that an edge
//! defect already stands for ([`Effect::Implies`]: a CA certificate whose
//! keyUsage the entry empties lacks keyCertSign). Entries whose effect the
//! model cannot follow are not drawn: those that change the leaf's
//! subjectAltName (the peer name and the name constraints are checked
//! against it), that write an authorityKeyIdentifier the issuer does not
//! have, and those that edit the value of the signature (the forms of an ECDSA-Sig-Value, the
//! length of an RSA signature), several of which verify under a lenient
//! decoder, so that whether a validator reaches the certificate depends on
//! its decoder and not on the model, and those that change how the subject's
//! key is written, which the next certificate is verified with and which a
//! validator may refuse at parse or accept. Nor are the
//! encoding deviations of strings and an empty Extensions SEQUENCE, whose
//! decoded value a reader that accepts them takes differently (a character
//! more in a name, no extensions at all), a SET OF of a name emitted out of
//! order (RFC 5280 7.1 and X.501 compare an RDN whatever the order of its
//! attributes, so a conforming validator may still chain the name while
//! another does not, and the model cannot tell which kind of target it
//! faces; drawing it on chains is left for later), and a deviation inside
//! an extnValue, which can change the subjectAltName or the name
//! constraints as a lying length does. The
//! other encoding deviations are
//! drawn, those that change a decoded value too, because none of them can
//! change what reachability reads: a time deviation moves the instant by
//! less than a day (a time without its zone, read as local; seconds
//! dropped, a fraction added, hour 24, which is midnight at the end of the
//! day; a month 13 has no value), while the validation time is at least a day inside
//! every validity the generator did not move and a day outside the ones it
//! made expired or not yet valid; a BOOLEAN TRUE that is not 0xFF is still
//! TRUE; a constructed BIT STRING has the same bits, and one with padding
//! bits set the same bits below its padding, which on a CA whose keyUsage
//! lacks keyCertSign (bit 5) starts above cRLSign (bit 6); more than seven
//! unused bits (X.690 8.6.2.2) and an empty INTEGER (8.3.1 asks for a
//! contents octet) have no value, so a reader refuses the certificate
//! rather than reads other keyUsage bits or another pathLenConstraint. Nor
//! do the other content deviations leave a value that a reader could take
//! for a different valid one: a BOOLEAN of another length than one octet
//! (outside an extnValue only the `critical` flag, which the model never
//! reads), an empty or unterminated OBJECT IDENTIFIER, a BIT STRING without
//! its initial octet or with unused bits in a segment that is not the last
//! (outside an extnValue the signature and the public key); a non-empty
//! NULL is only in AlgorithmIdentifier parameters. An encoding deviation that leaves
//! the signature stale is [`Effect::BadSignature`]; any other, and every
//! entry of [`Effect::Labelled`], changes no answer of the model: the
//! certificate is labelled, and a target that enforces the rule is the
//! classifier's to explain.

use super::ViolationError;
use super::br::BrParts;
use super::br_catalog::br_catalog;
use super::br_rules::BrRole;
use super::catalog::{Apply, Built, catalog};
use super::certificate::SIGNATURE_STALE;
use super::chain_context::ChainContext;
use super::chain_defect::{EdgeDefect, Placement};
use super::encoding::{build_except, is_deviation};
use super::generate::CertParts;
use super::keys::{KeyKind, KeyPool};
use super::oid;
use super::tbs_view::path_len_constraint;
use super::time::Time;
use crate::asn1::{
    Body, Label, LabelKind, Node, TimeKind, Visibility, collect_labels, decode_time,
};
use crate::engine::{Generator, Stop, TestCase, integers, vec};

/// A violation of a single certificate applied to a certificate of a chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CertViolation {
    /// The entry of the [`catalog`](super::catalog) at this index.
    Entry(usize),
    /// An encoding deviation of [`deviations`](super::deviations), applied
    /// to the TBSCertificate before signing or to the signed certificate,
    /// at a node the case picks.
    Encoding,
    /// The entry of the [`br_catalog`](super::br_catalog) at this index,
    /// applied to a certificate of a Baseline Requirements chain where
    /// what it changes is none of what the model reads
    /// (`apply_br`).
    Br(usize),
}

/// A certificate whose TBSCertificate holds an encoding deviation that its
/// signature covers: it verifies over the octets received, not over their
/// DER re-encoding (RFC 5280 4.1.1.3 signs the DER), so a validator that
/// re-encodes before it verifies, or refuses what is not DER, fails it.
pub(crate) const TBS_ENCODING_DEVIATION: Label = Label {
    id: "pki.chain.tbs-encoding-deviation",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.1.1.3"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

/// The encoding deviations a chain does not draw: they change what a reader
/// decodes, not only how it is encoded (an empty Extensions SEQUENCE drops
/// every extension, basicConstraints with it; a string outside its alphabet
/// has a character more, which changes a name; inside an extnValue any
/// deviation can change a subjectAltName), and the model reads the
/// certificate as it was built; or whether a validator chains the result
/// depends on the target (the attributes of an RDN reordered, which RFC
/// 5280 7.1 compares regardless of order; left for later).
const CHANGE_VALUES: &[&str] = &[
    "extensions.empty",
    "string",
    "order.set-of-unsorted",
    "extn-value",
];

/// What of a certificate a violation (or a defect, or a graph extra)
/// changes: two changes of one field on a certificate cannot both hold, so
/// a violation that meets a field already changed is not applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Field {
    Version,
    Serial,
    Validity,
    Issuer,
    Subject,
    Spki,
    /// The `signature` field of the TBSCertificate.
    TbsAlgorithm,
    /// The signature, the `signatureAlgorithm` and what is signed: one
    /// change after signing per certificate.
    Signature,
    BasicConstraints,
    KeyUsage,
    ExtKeyUsage,
    SubjectAltName,
    NameConstraints,
    AuthorityKeyId,
    SubjectKeyId,
    Policies,
    PolicyMappings,
    PolicyConstraints,
    InhibitAnyPolicy,
    CrlDp,
    Aia,
    /// An extension of no type above, or the unique identifiers.
    Other,
}

/// Every extension field: an entry that rewrites the list as a whole.
const EXTENSIONS: &[Field] = &[
    Field::BasicConstraints,
    Field::KeyUsage,
    Field::ExtKeyUsage,
    Field::SubjectAltName,
    Field::NameConstraints,
    Field::AuthorityKeyId,
    Field::SubjectKeyId,
    Field::Policies,
    Field::PolicyMappings,
    Field::PolicyConstraints,
    Field::InhibitAnyPolicy,
    Field::CrlDp,
    Field::Aia,
    Field::Other,
];

/// The version and every extension: an entry that makes the certificate not
/// v3 changes what its extensions' rules say.
const VERSION_AND_EXTENSIONS: &[Field] = &[
    Field::Version,
    Field::BasicConstraints,
    Field::KeyUsage,
    Field::ExtKeyUsage,
    Field::SubjectAltName,
    Field::NameConstraints,
    Field::AuthorityKeyId,
    Field::SubjectKeyId,
    Field::Policies,
    Field::PolicyMappings,
    Field::PolicyConstraints,
    Field::InhibitAnyPolicy,
    Field::CrlDp,
    Field::Aia,
    Field::Other,
];

/// What a violation does to path validation on a certificate below the
/// anchor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Effect {
    /// Nothing section 6 checks, or only what the model reads from the
    /// certificate itself; the certificate is labelled.
    Labelled,
    /// The certificate breaks the rule of this defect, which is added to
    /// the edge (with its label) as if it had been drawn.
    Implies(EdgeDefect),
    /// The signature does not verify with the issuer's key (6.1.3 (a)(1)):
    /// [`EdgeDefect::BadSignature`] is added to the edge.
    BadSignature,
}

/// What a placement needs besides its role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Needs {
    Nothing,
    /// The context asks for no policy: the entry rewrites the bytes of
    /// certificatePolicies, but the policy tree takes a certificate's
    /// policies from the graph, not from them.
    NoPolicyInput,
    /// The leaf has no iPAddress: the entry permits iPAddress subtrees that
    /// the leaf's address is outside of.
    LeafWithoutIp,
}

/// How a chain uses the catalog entry with the label `id`: its effect on a
/// CA certificate and on the leaf (`None`: not placed there), the fields it
/// changes, and what else it needs.
struct ChainUse {
    id: &'static str,
    ca: Option<Effect>,
    leaf: Option<Effect>,
    touches: &'static [Field],
    needs: Needs,
}

const L: Option<Effect> = Some(Effect::Labelled);

const fn on(
    id: &'static str,
    ca: Option<Effect>,
    leaf: Option<Effect>,
    touches: &'static [Field],
) -> ChainUse {
    ChainUse {
        id,
        ca,
        leaf,
        touches,
        needs: Needs::Nothing,
    }
}

const fn needing(
    id: &'static str,
    ca: Option<Effect>,
    leaf: Option<Effect>,
    touches: &'static [Field],
    needs: Needs,
) -> ChainUse {
    ChainUse {
        id,
        ca,
        leaf,
        touches,
        needs,
    }
}

const fn implies(defect: EdgeDefect) -> Option<Effect> {
    Some(Effect::Implies(defect))
}

const BAD: Option<Effect> = Some(Effect::BadSignature);

use Field as F;

/// The catalog entries a chain takes, by label id. An id not here is not
/// drawn on a chain (see the module documentation for why).
static USES: &[ChainUse] = &[
    // A v1 or v2 intermediate is rejected (6.1.4 (k)); these two also drop
    // every extension, basicConstraints with them. A v1/v2 leaf with
    // extensions is a profile rule (4.1.2.1).
    // The rules about extensions are those of a v3 certificate, so the
    // labels of an extension's entry go with a version that is not v3.
    on(
        "pki.version.not-v3-with-extensions",
        None,
        L,
        VERSION_AND_EXTENSIONS,
    ),
    on(
        "pki.version.v1-explicit",
        implies(EdgeDefect::NoBasicConstraints),
        None,
        VERSION_AND_EXTENSIONS,
    ),
    on("pki.extension.duplicate", L, L, EXTENSIONS),
    on("pki.extension.critical-false-explicit", L, L, &[F::Other]),
    on("pki.unique-id.present", L, L, &[F::Other]),
    on(
        "pki.unique-id.v1",
        implies(EdgeDefect::NoBasicConstraints),
        None,
        VERSION_AND_EXTENSIONS,
    ),
    on("pki.serial.too-long", L, L, &[F::Serial]),
    on("pki.serial.non-positive", L, L, &[F::Serial]),
    on("pki.serial.zero", L, L, &[F::Serial]),
    on("pki.serial.sign-octet-at-limit", L, L, &[F::Serial]),
    // The model reads the validity back from the certificate, a UTCTime
    // year as RFC 5280 4.1.2.5.1 reads it.
    on("pki.time.utc-after-2049", L, L, &[F::Validity]),
    on("pki.time.generalized-before-2050", L, L, &[F::Validity]),
    on("pki.time.fractional-seconds", L, L, &[F::Validity]),
    // The issuer name no longer chains (6.1.3 (a)(4)), as the model reads
    // from the names; a subject with an empty RDN only on the leaf, whose
    // subject nothing chains to.
    on(
        "pki.name.empty-issuer",
        L,
        L,
        &[F::Issuer, F::AuthorityKeyId],
    ),
    on(
        "pki.name.empty-rdn",
        None,
        L,
        &[F::Subject, F::AuthorityKeyId],
    ),
    // 4.1.1.2, which section 6 does not check.
    on("pki.algorithm.mismatch", L, L, &[F::TbsAlgorithm]),
    on("pki.signature.stale", BAD, BAD, &[F::Signature]),
    // The signatureAlgorithm then differs from the TBS's `signature`
    // too, which a change of that field must not undo.
    on(
        "pki.signature.algorithm-not-signer",
        BAD,
        BAD,
        &[F::Signature, F::TbsAlgorithm],
    ),
    on(
        "pki.basic-constraints.ca-false-explicit",
        implies(EdgeDefect::NotCa),
        L,
        &[F::BasicConstraints, F::NameConstraints, F::KeyUsage],
    ),
    on(
        "pki.basic-constraints.ca-not-critical",
        L,
        None,
        &[F::BasicConstraints, F::SubjectKeyId],
    ),
    on(
        "pki.basic-constraints.pathlen-without-ca",
        implies(EdgeDefect::NotCa),
        L,
        &[F::BasicConstraints, F::NameConstraints, F::KeyUsage],
    ),
    // The keyUsage goes (6.1.4 (n) then allows signing certificates) and a
    // pathLenConstraint comes, which the model reads back.
    on(
        "pki.basic-constraints.pathlen-without-key-cert-sign",
        implies(EdgeDefect::CaNoKeyUsage),
        None,
        &[F::BasicConstraints, F::KeyUsage, F::SubjectKeyId],
    ),
    on(
        "pki.key-usage.empty",
        implies(EdgeDefect::NoKeyCertSign),
        L,
        &[F::KeyUsage, F::BasicConstraints],
    ),
    on(
        "pki.key-usage.trailing-zero-bits",
        implies(EdgeDefect::NoKeyCertSign),
        L,
        &[F::KeyUsage, F::BasicConstraints],
    ),
    on(
        "pki.key-usage.cert-sign-without-ca",
        implies(EdgeDefect::NoBasicConstraints),
        L,
        &[F::BasicConstraints, F::NameConstraints, F::KeyUsage],
    ),
    // RFC 5280 does not carry a purpose up the path.
    on("pki.ext-key-usage.empty", L, None, &[F::ExtKeyUsage]),
    on("pki.san.empty", L, None, &[F::SubjectAltName]),
    on("pki.san.ip-bad-length", L, None, &[F::SubjectAltName]),
    on("pki.san.dns-not-ia5", L, None, &[F::SubjectAltName]),
    on("pki.san.rfc822-not-ia5", L, None, &[F::SubjectAltName]),
    on("pki.san.uri-not-ia5", L, None, &[F::SubjectAltName]),
    on("pki.aki.missing", L, L, &[F::AuthorityKeyId]),
    on(
        "pki.ski.missing-in-ca",
        L,
        None,
        &[F::BasicConstraints, F::SubjectKeyId],
    ),
    on("pki.ski.critical", L, L, &[F::SubjectKeyId]),
    needing(
        "pki.certificate-policies.empty",
        L,
        L,
        &[F::Policies],
        Needs::NoPolicyInput,
    ),
    needing(
        "pki.certificate-policies.duplicate-policy",
        L,
        L,
        &[F::Policies],
        Needs::NoPolicyInput,
    ),
    needing(
        "pki.certificate-policies.explicit-text-too-long",
        L,
        L,
        &[F::Policies],
        Needs::NoPolicyInput,
    ),
    needing(
        "pki.certificate-policies.explicit-text-type",
        L,
        L,
        &[F::Policies],
        Needs::NoPolicyInput,
    ),
    needing(
        "pki.certificate-policies.display-text-empty",
        L,
        L,
        &[F::Policies],
        Needs::NoPolicyInput,
    ),
    needing(
        "pki.certificate-policies.organization-too-long",
        L,
        L,
        &[F::Policies],
        Needs::NoPolicyInput,
    ),
    on(
        "pki.name-constraints.empty",
        L,
        None,
        &[F::BasicConstraints, F::NameConstraints, F::SubjectKeyId],
    ),
    // Read from the certificate's bytes, as the path check reads any
    // nameConstraints, so that the names they stop follow what they hold.
    on(
        "pki.name-constraints.not-critical",
        L,
        None,
        &[F::BasicConstraints, F::NameConstraints, F::SubjectKeyId],
    ),
    on(
        "pki.name-constraints.empty-subtrees",
        L,
        None,
        &[F::BasicConstraints, F::NameConstraints, F::SubjectKeyId],
    ),
    on(
        "pki.name-constraints.minimum-zero-explicit",
        L,
        None,
        &[F::BasicConstraints, F::NameConstraints, F::SubjectKeyId],
    ),
    on(
        "pki.name-constraints.minimum-non-zero",
        L,
        None,
        &[F::BasicConstraints, F::NameConstraints, F::SubjectKeyId],
    ),
    on(
        "pki.name-constraints.maximum-present",
        L,
        None,
        &[F::BasicConstraints, F::NameConstraints, F::SubjectKeyId],
    ),
    needing(
        "pki.name-constraints.ip-bad-length",
        L,
        None,
        &[F::BasicConstraints, F::NameConstraints, F::SubjectKeyId],
        Needs::LeafWithoutIp,
    ),
    needing(
        "pki.name-constraints.ip-mask-non-contiguous",
        L,
        None,
        &[F::BasicConstraints, F::NameConstraints, F::SubjectKeyId],
        Needs::LeafWithoutIp,
    ),
    needing(
        "pki.name-constraints.ip-host-bits-set",
        L,
        None,
        &[F::BasicConstraints, F::NameConstraints, F::SubjectKeyId],
        Needs::LeafWithoutIp,
    ),
    // The final certificate's nameConstraints are not processed (6.1.4 is
    // not run for it).
    on(
        "pki.name-constraints.in-end-entity",
        None,
        L,
        &[F::BasicConstraints, F::NameConstraints, F::KeyUsage],
    ),
    // Only the policy tree reads these, and only when the context asks for
    // policy processing; a mapping to or from anyPolicy then stops the path
    // (6.1.4 (a)), which `policy_blocks` reports with its own label.
    on(
        "pki.policy-mappings.any-policy",
        L,
        L,
        &[F::BasicConstraints, F::PolicyMappings, F::SubjectKeyId],
    ),
    on(
        "pki.policy-constraints.empty",
        L,
        L,
        &[F::BasicConstraints, F::PolicyConstraints, F::SubjectKeyId],
    ),
    on(
        "pki.policy-constraints.not-critical",
        L,
        L,
        &[F::BasicConstraints, F::PolicyConstraints, F::SubjectKeyId],
    ),
    on(
        "pki.inhibit-any-policy.not-critical",
        L,
        L,
        &[F::BasicConstraints, F::InhibitAnyPolicy, F::SubjectKeyId],
    ),
    on("pki.crl-dp.empty", L, L, &[F::CrlDp]),
    on("pki.crl-dp.relative-name", L, L, &[F::CrlDp]),
    on("pki.crl-dp.reasons-present", L, L, &[F::CrlDp]),
    on("pki.crl-dp.empty-point", L, L, &[F::CrlDp]),
    on("pki.crl-dp.empty-general-names", L, L, &[F::CrlDp]),
    on(
        "pki.crl-dp.relative-name-with-multiple-issuers",
        L,
        L,
        &[F::CrlDp],
    ),
    // A conforming implementation recognizes the extensions of RFC 5280.
    on("pki.aia.critical", L, L, &[F::Aia]),
    on("pki.aia.empty", L, L, &[F::Aia]),
    // The leaf's key verifies nothing on the path.
    on("pki.spki.algorithm-key-mismatch", None, L, &[F::Spki]),
    // Signed with parameters the algorithm does not state.
    on(
        "pki.algorithm.pss-params-mismatch",
        BAD,
        BAD,
        &[F::Signature, F::TbsAlgorithm],
    ),
    // A hash other than the curve's verifies; 5480/5758 recommend against
    // it, section 6 does not check it.
    on(
        "pki.signature.ecdsa-hash-mismatch",
        L,
        L,
        &[F::Signature, F::TbsAlgorithm],
    ),
];

fn use_of(violation: CertViolation) -> Option<&'static ChainUse> {
    let CertViolation::Entry(index) = violation else {
        return None;
    };
    let id = catalog().get(index)?.label.id;
    USES.iter().find(|u| u.id == id)
}

/// Every violation a chain draws, in the order a draw shrinks through: the
/// catalog entries of the table in catalog order, then an encoding
/// deviation.
pub(super) fn kinds(br: bool) -> Vec<CertViolation> {
    (0..catalog().len())
        .map(CertViolation::Entry)
        .filter(|&v| use_of(v).is_some())
        .chain(
            (0..br_catalog().len())
                .map(CertViolation::Br)
                .filter(|_| br),
        )
        .chain([CertViolation::Encoding])
        .collect()
}

impl CertViolation {
    /// The id of the catalog entry it applies, which is the id of its
    /// [`Violation`](super::Violation) row. An encoding deviation has none:
    /// the choice of deviation is not kept, only the labels it leaves.
    pub(super) fn id(self) -> Option<&'static str> {
        match self {
            Self::Entry(index) => catalog().get(index).map(|e| e.label.id),
            Self::Br(index) => br_catalog().get(index).map(|e| e.label.id),
            Self::Encoding => None,
        }
    }

    /// Whether it is applied to the signed certificate, so that a
    /// certificate takes at most one.
    pub(super) fn after_parts(self) -> bool {
        match self {
            Self::Encoding => true,
            Self::Br(_) => false,
            Self::Entry(index) => catalog()
                .get(index)
                .is_some_and(|e| matches!(e.apply, Apply::Signed(_))),
        }
    }

    /// Whether it changes the keyUsage of a CA without an edge defect that
    /// says what it does to keyCertSign (one that implies a defect does).
    pub(super) fn changes_key_usage_unseen(self) -> bool {
        self.touches().contains(&Field::KeyUsage) && use_of(self).is_some_and(|u| u.ca == L)
    }

    /// The fields it changes.
    pub(super) fn touches(self) -> &'static [Field] {
        match self {
            Self::Encoding => &[Field::Signature],
            // What it changes is checked against what the model reads.
            Self::Br(_) => &[],
            Self::Entry(_) => use_of(self).map_or(&[], |u| u.touches),
        }
    }

    /// Its effect on a certificate placed `at` (the leaf or a CA's below
    /// the anchor); `None` where it is not placed. An encoding deviation is
    /// [`Effect::Labelled`] until the signature it leaves is known.
    pub(super) fn effect(self, at: &Placement) -> Option<Effect> {
        match self {
            Self::Encoding | Self::Br(_) => Some(Effect::Labelled),
            Self::Entry(_) => {
                let chain_use = use_of(self)?;
                if at.leaf {
                    chain_use.leaf
                } else {
                    chain_use.ca
                }
            }
        }
    }

    /// Whether it makes the certificate version 1.
    fn is_v1(self) -> bool {
        matches!(self, Self::Entry(index)
        if catalog().get(index).is_some_and(|e| {
            matches!(e.label.id, "pki.version.v1-explicit")
        }))
    }

    /// Whether it may go on the certificate placed `at`, signed by a key of
    /// `issuer`, in a case of `context` whose leaf has an iPAddress or not.
    fn applies(self, at: &Placement, issuer: KeyKind, site: &Site<'_>) -> bool {
        if at.depth.is_none() || !(at.leaf || at.ca) {
            return false;
        }
        // An anchor is not path-checked, so only what a library may still
        // read of it goes there: a version 1 certificate, which the OpenSSL
        // family takes as a CA when it is self-signed.
        if at.anchor && !(at.ca && !at.leaf && self.is_v1()) {
            return false;
        }
        if let Self::Br(index) = self {
            let role = if at.leaf {
                BrRole::Leaf
            } else if at.self_issued {
                return false;
            } else {
                BrRole::Intermediate
            };
            return br_catalog()
                .get(index)
                .is_some_and(|entry| entry.roles.contains(&role));
        }
        let Self::Entry(index) = self else {
            return true;
        };
        let (Some(chain_use), Some(entry)) = (use_of(self), catalog().get(index)) else {
            return false;
        };
        let needs = match chain_use.needs {
            Needs::Nothing => true,
            Needs::NoPolicyInput => site.context.policy.is_none(),
            Needs::LeafWithoutIp => !site.leaf_has_ip,
        };
        needs && entry.keys.fits(issuer) && self.effect(at).is_some()
    }
}

/// What the placement of a violation depends on besides the certificate.
pub(super) struct Site<'a> {
    pub(super) context: &'a ChainContext,
    pub(super) leaf_has_ip: bool,
}

/// At most `max` violations, each a kind of [`kinds`] and an index among
/// the links it may go on (`placements`, signed by keys of `issuers`), as
/// `(link, violation)`. A draw that may go on no link is dropped, so every
/// violation shrinks to nothing, and then to the first kind on the first
/// link it may go on.
pub(super) fn draw_violations(
    tc: &mut TestCase,
    max: usize,
    placements: &[Placement],
    issuers: &[KeyKind],
    site: &Site<'_>,
    br: bool,
) -> Result<Vec<(usize, CertViolation)>, Stop> {
    let all = kinds(br);
    let last = u64::try_from(all.len() - 1).map_err(|_| Stop::Invalid)?;
    let drawn = vec(0..=max, |tc: &mut TestCase| {
        let kind = usize::try_from(integers(0..=last).draw(tc)?).map_err(|_| Stop::Invalid)?;
        let at = usize::try_from(integers(0..=super::chain::INDEX_MAX).draw(tc)?)
            .map_err(|_| Stop::Invalid)?;
        Ok((kind, at))
    })
    .draw(tc)?;
    let mut violations = Vec::new();
    for (kind, at) in drawn {
        let violation = *all.get(kind).ok_or(Stop::Invalid)?;
        let links: Vec<usize> = (0..placements.len())
            .filter(|&link| {
                placements
                    .get(link)
                    .zip(issuers.get(link))
                    .is_some_and(|(placement, &issuer)| violation.applies(placement, issuer, site))
            })
            .collect();
        if let Some(&link) = links.get(at % links.len().max(1)) {
            violations.push((link, violation));
        }
    }
    Ok(violations)
}

/// The fields a defect changes.
pub(super) fn defect_fields(defect: EdgeDefect) -> &'static [Field] {
    match defect {
        EdgeDefect::Expired | EdgeDefect::NotYetValid => &[Field::Validity],
        EdgeDefect::NotCa
        | EdgeDefect::NoBasicConstraints
        | EdgeDefect::PathLenExceeded
        | EdgeDefect::PathLenTight => &[Field::BasicConstraints],
        EdgeDefect::NoKeyCertSign | EdgeDefect::CaNoKeyUsage => &[Field::KeyUsage],
        EdgeDefect::BadSignature => &[Field::Signature],
        EdgeDefect::WrongIssuerName => &[Field::Issuer],
        EdgeDefect::EkuMissingServerAuth => &[Field::ExtKeyUsage],
        EdgeDefect::NameConstraintsExclude
        | EdgeDefect::NameConstraintsPermitted
        | EdgeDefect::NameConstraintsExcludeIp
        | EdgeDefect::NameConstraintsPermittedIp
        | EdgeDefect::NameConstraintsExcludeEmail
        | EdgeDefect::NameConstraintsPermittedEmail
        | EdgeDefect::NameConstraintsExcludeUri
        | EdgeDefect::NameConstraintsPermittedUri
        | EdgeDefect::NameConstraintsExcludeDn
        | EdgeDefect::NameConstraintsPermittedDn
        | EdgeDefect::NameConstraintsCommonName
        | EdgeDefect::NameConstraintsPermitsLeaf => &[Field::NameConstraints],
        EdgeDefect::LeafPeerNameMismatch => &[],
        EdgeDefect::AssertsPolicy
        | EdgeDefect::AssertsAnyPolicy
        | EdgeDefect::AssertsDomainPolicy => &[Field::Policies],
        EdgeDefect::MapsPolicy => &[Field::Policies, Field::PolicyMappings],
        EdgeDefect::RequiresExplicitPolicy
        | EdgeDefect::RequiresExplicitPolicyLate
        | EdgeDefect::InhibitsPolicyMapping => &[Field::PolicyConstraints],
        EdgeDefect::InhibitsAnyPolicy => &[Field::InhibitAnyPolicy],
    }
}

/// Applies `violation` to the `parts` of the certificate placed `at`, unless
/// it changes a field in `touched` (which then gets its fields), and returns
/// its effect, or `None` if it was not applied. One applied after signing
/// changes nothing here: [`sign_with`] applies it.
///
/// # Errors
///
/// [`Stop`] if the case ends while the entry draws.
pub(super) fn apply_to_parts(
    violation: CertViolation,
    at: &Placement,
    parts: &mut CertParts,
    touched: &mut Vec<Field>,
    tc: &mut TestCase,
) -> Result<Option<Effect>, Stop> {
    let Some(effect) = violation.effect(at) else {
        return Ok(None);
    };
    let fields = violation.touches();
    if fields.iter().any(|f| touched.contains(f)) {
        return Ok(None);
    }
    if let CertViolation::Entry(index) = violation
        && let Some(Apply::Parts(apply)) = catalog().get(index).map(|e| e.apply)
    {
        let before = parts.clone();
        match apply(parts, tc) {
            Ok(()) => {}
            Err(ViolationError::Draw(stop)) => return Err(stop),
            // It does not fit these parts: not applied.
            Err(_) => {
                *parts = before;
                return Ok(None);
            }
        }
    }
    touched.extend_from_slice(fields);
    Ok(Some(effect))
}

/// What the model reads of a certificate that [`apply_br`] checks an entry
/// leaves as it was: the names, the keys, the algorithm, and the extensions
/// that path validation or the peer name read, the version (a version 1
/// certificate has no extensions to read), bar a basicConstraints that
/// keeps its cA and a validity, which are read back.
fn model_reads(before: &CertParts, after: &CertParts) -> bool {
    use super::tbs_view::{ca_asserted, find_extension};
    let (a, b) = (&before.tbs, &after.tbs);
    let same = |arcs: &[u64]| {
        find_extension(&a.extensions, arcs).map(|(e, c)| (e.clone(), c))
            == find_extension(&b.extensions, arcs).map(|(e, c)| (e.clone(), c))
    };
    a.version == b.version
        && a.subject == b.subject
        && a.issuer == b.issuer
        && a.spki == b.spki
        && a.signature == b.signature
        && before.issuer_spki == after.issuer_spki
        && before.issuer_index == after.issuer_index
        && before.subject_index == after.subject_index
        && before.issuer_algorithm == after.issuer_algorithm
        && [
            oid::KEY_USAGE,
            oid::SUBJECT_ALT_NAME,
            oid::NAME_CONSTRAINTS,
            oid::EXT_KEY_USAGE,
            oid::CERTIFICATE_POLICIES,
            oid::POLICY_MAPPINGS,
            oid::POLICY_CONSTRAINTS,
            oid::INHIBIT_ANY_POLICY,
            oid::AUTHORITY_KEY_IDENTIFIER,
        ]
        .iter()
        .all(|arcs| same(arcs))
        && ca_asserted(&a.extensions).is_some()
        && ca_asserted(&a.extensions) == ca_asserted(&b.extensions)
}

/// Applies the entry `index` of the Baseline Requirements catalog to the
/// `parts` of a certificate whose [`BrParts`] are `br`, unless it changes
/// what the model reads ([`model_reads`]) or a field a defect of the edge
/// holds (`validity` for the validity defects, `basic` for the ones of
/// basicConstraints): then nothing is applied and the answer is `None`.
/// The labels its claims add (those that the tree does not show) are the
/// second part of the answer.
///
/// # Errors
///
/// [`Stop`] if the case ends while the entry draws.
pub(super) fn apply_br(
    index: usize,
    br: &mut BrParts,
    parts: &mut CertParts,
    validity: (i64, i64),
    held: &[Field],
    tc: &mut TestCase,
    pool: &KeyPool,
) -> Result<Option<Vec<Label>>, Stop> {
    let Some(entry) = br_catalog().get(index) else {
        return Ok(None);
    };
    br.parts = parts.clone();
    br.not_before = validity.0;
    br.not_after = validity.1;
    br.claims.clear();
    match (entry.apply)(br, tc, pool) {
        Ok(()) => {}
        Err(ViolationError::Draw(stop)) => return Err(stop),
        Err(_) => return Ok(None),
    }
    let moved = validity_seconds(&br.parts.tbs.validity) != Some(validity);
    let basic =
        path_len_constraint(&br.parts.tbs.extensions) != path_len_constraint(&parts.tbs.extensions);
    if !model_reads(parts, &br.parts)
        || (moved && held.contains(&Field::Validity))
        || (basic && held.contains(&Field::BasicConstraints))
    {
        return Ok(None);
    }
    *parts = br.parts.clone();
    Ok(Some(std::mem::take(&mut br.claims)))
}

/// The certificate of `parts`, signed by the key of `issuer_kind` at
/// `parts.issuer_index`, with `violation`, one applied after signing (an
/// entry of [`Apply::Signed`] or an encoding deviation), as the
/// single-certificate profiles build it; and whether its signature does not
/// verify over the octets a validator receives.
///
/// # Errors
///
/// [`Stop`] if the case ends or is rejected (the violation does not apply,
/// or the certificate cannot be built).
pub(super) fn sign_with(
    violation: CertViolation,
    tc: &mut TestCase,
    pool: &KeyPool,
    issuer_kind: KeyKind,
    parts: &CertParts,
) -> Result<(Built, bool), Stop> {
    let built = match violation {
        CertViolation::Encoding => build_except(tc, pool, issuer_kind, parts, CHANGE_VALUES)?,
        CertViolation::Entry(index) => {
            let entry = catalog().get(index).ok_or_else(|| tc.reject())?;
            entry.build_case(tc, pool, issuer_kind, parts.clone())?
        }
        // Applied to the parts, not after signing.
        CertViolation::Br(_) => return Err(tc.reject()),
    };
    let bad = use_of(violation).is_some_and(|u| u.ca == BAD || u.leaf == BAD)
        || collect_labels(&built.certificate)
            .iter()
            .any(|(_, label)| *label == SIGNATURE_STALE);
    Ok((built, bad))
}

/// Whether the TBSCertificate of `certificate` holds an encoding deviation.
pub(super) fn tbs_has_deviation(certificate: &Node) -> bool {
    collect_labels(certificate)
        .iter()
        .any(|(path, label)| path.0.first() == Some(&0) && is_deviation(label))
}

/// The notBefore and notAfter of the Validity `validity` in seconds since
/// the Unix epoch, as a validator reads them: a UTCTime year below 50 is
/// 20YY, else 19YY (RFC 5280 4.1.2.5.1), and a fraction of a second is
/// dropped. `None` if a time cannot be read.
pub(super) fn validity_seconds(validity: &Node) -> Option<(i64, i64)> {
    let Body::Constructed(times) = &validity.body else {
        return None;
    };
    let seconds = |node: &Node| -> Option<i64> {
        let kind = match node.tag.number {
            23 => TimeKind::Utc,
            24 => TimeKind::Generalized,
            _ => return None,
        };
        let Body::Primitive(contents) = &node.body else {
            return None;
        };
        let mut civil = decode_time(contents, kind).fields?.time;
        if kind == TimeKind::Utc {
            civil.year += if civil.year >= 50 { 1900 } else { 2000 };
        }
        civil.nanos = 0;
        Time::new(civil).ok().map(|t| t.unix_seconds())
    };
    match times.as_slice() {
        [not_before, not_after] => Some((seconds(not_before)?, seconds(not_after)?)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pki::catalog::EXCLUDED;

    /// Whether an effect stops a path on its own: a bad signature, or a
    /// defect that breaks a rule of section 6 (a stimulus stops nothing
    /// alone).
    fn stops(effect: Effect) -> bool {
        match effect {
            Effect::BadSignature => true,
            Effect::Implies(defect) => !defect.is_stimulus(),
            Effect::Labelled => false,
        }
    }

    #[test]
    fn the_row_of_every_entry_of_the_table_agrees_with_its_effect() {
        use crate::pki::{Expected, violations};

        for chain_use in USES {
            let row = violations()
                .iter()
                .find(|v| v.id == chain_use.id)
                .unwrap_or_else(|| panic!("{} has no row", chain_use.id));
            let mut effects: Vec<Effect> = [chain_use.ca, chain_use.leaf]
                .into_iter()
                .flatten()
                .collect();
            // An anchor is not path-checked, so the version 1 entry that may
            // go on one has no effect there.
            let index = catalog()
                .iter()
                .position(|e| e.label.id == chain_use.id)
                .expect("an entry of the catalog");
            if CertViolation::Entry(index).is_v1() {
                effects.push(Effect::Labelled);
            }
            // Where the entry can go in both places and the effect differs,
            // the row cannot say which, and reachability decides.
            // The certificate check also finds this label in bytes an
            // encoding deviation changed, where nothing breaks the signature.
            let found_elsewhere = chain_use.id == "pki.signature.algorithm-not-signer";
            let expected = if effects.iter().all(|e| stops(*e)) && !found_elsewhere {
                Expected::Reject
            } else {
                Expected::Either(None)
            };
            assert_eq!(row.expect.path, expected, "{}", chain_use.id);
        }
    }

    #[test]
    fn a_row_of_a_deviation_a_chain_draws_leaves_the_path_to_the_case() {
        use crate::pki::{Expected, Trigger, violations};

        for row in violations() {
            let drawn = row
                .triggers
                .iter()
                .any(|t| matches!(t, Trigger::Deviation(d) if !CHANGE_VALUES.contains(d)));
            if drawn {
                assert_ne!(row.expect.path, Expected::Reject, "{}", row.id);
            }
        }
    }

    #[test]
    fn every_chain_defect_row_leaves_the_path_to_the_case() {
        use crate::pki::{Expected, Trigger, violations};

        for row in violations() {
            if row.triggers.iter().any(|t| matches!(t, Trigger::Edge(_))) {
                assert_eq!(row.expect.path, Expected::Either(None), "{}", row.id);
            }
        }
    }

    #[test]
    fn every_entry_of_the_table_is_in_the_catalog_once() {
        for chain_use in USES {
            let count = catalog()
                .iter()
                .filter(|e| e.label.id == chain_use.id)
                .count();
            assert_eq!(count, 1, "{}", chain_use.id);
            assert!(
                chain_use.ca.is_some() || chain_use.leaf.is_some(),
                "{} goes nowhere",
                chain_use.id
            );
        }
        let ids: Vec<&str> = USES.iter().map(|u| u.id).collect();
        let mut unique = ids.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), ids.len());
    }

    /// Entries of increment 5 of milestone M16, which are drawn on single
    /// certificates only: their use on chain edges (what each does to
    /// reachability) is increments 7 to 9.
    const SINGLE_CERTIFICATE_ONLY: [&str; 19] = [
        "pki.basic-constraints.pathlen-negative",
        "pki.name.empty-subject-ca",
        "pki.name.country-syntax",
        "pki.name.printable-outside-alphabet",
        "pki.name.email-without-rfc822-name",
        "pki.san.empty-general-name",
        "pki.san.dns-space",
        "pki.san.uri-relative",
        "pki.version.unknown",
        "pki.validity.reversed",
        "pki.algorithm.rsa-null-absent",
        "pki.algorithm.ecdsa-params-present",
        "pki.algorithm.eddsa-params-present",
        "pki.algorithm.ml-dsa-params-present",
        "pki.algorithm.pss-default-explicit",
        "pki.freshest-crl.critical",
        "pki.subject-directory-attributes.critical",
        "pki.subject-info-access.critical",
        "pki.ext-key-usage.critical-with-any",
    ];

    #[test]
    fn the_entries_left_out_are_those_the_model_cannot_follow_or_not_yet_placed() {
        let left_out: Vec<&str> = catalog()
            .iter()
            .map(|e| e.label.id)
            .filter(|id| USES.iter().all(|u| u.id != *id))
            .collect();
        assert_eq!(
            left_out,
            [
                "pki.san.not-critical-with-empty-subject",
                "pki.san.missing-with-empty-subject",
                "pki.aki.critical",
                "pki.aki.no-key-identifier",
                "pki.signature.ecdsa-non-minimal",
                "pki.signature.ecdsa-negative",
                "pki.signature.ecdsa-zero",
                "pki.signature.ecdsa-out-of-range",
                "pki.signature.ecdsa-ber",
                "pki.signature.ecdsa-trailing",
                "pki.signature.rsa-length",
                "pki.spki.ec-hybrid",
                "pki.spki.ec-off-curve",
                "pki.spki.ec-infinity",
                "pki.spki.ec-bad-length",
                "pki.spki.ec-specified-curve",
                "pki.spki.ec-implicit-curve",
                "pki.spki.rsa-negative-modulus",
                "pki.spki.rsa-padded-modulus",
                "pki.spki.rsa-even-exponent",
                "pki.spki.rsa-exponent-one",
                "pki.spki.ed25519-bad-length",
                "pki.spki.ml-dsa-bad-length",
            ]
            .into_iter()
            .chain(SINGLE_CERTIFICATE_ONLY)
            .collect::<Vec<_>>()
        );
    }

    #[test]
    fn an_entry_applied_after_signing_changes_the_signature_field() {
        for violation in kinds(false) {
            assert_eq!(
                violation.after_parts(),
                violation.touches().contains(&Field::Signature),
                "{violation:?}"
            );
        }
    }

    #[test]
    fn the_deviations_left_out_are_deviations() {
        for id in CHANGE_VALUES {
            assert!(crate::pki::deviations().iter().any(|d| d.id == *id), "{id}");
        }
    }

    #[test]
    fn the_tbs_encoding_label_is_excluded_from_the_catalog() {
        assert!(
            EXCLUDED
                .iter()
                .any(|(id, _)| *id == TBS_ENCODING_DEVIATION.id)
        );
    }

    #[test]
    fn a_validity_is_read_as_rfc_5280_reads_its_times() {
        use crate::asn1::{CivilTime, generalized_time, sequence, utc_time};
        let at = |year: u16| CivilTime {
            year,
            month: 1,
            day: 2,
            hour: 3,
            minute: 4,
            second: 5,
            nanos: 0,
        };
        let seconds = |year: u16| Time::new(at(year)).expect("a time").unix_seconds();
        // A UTCTime of 2061 says 61, which is 1961.
        let validity = sequence(vec![utc_time(&at(2049)), utc_time(&at(2061))]);
        assert_eq!(
            validity_seconds(&validity),
            Some((seconds(2049), seconds(1961)))
        );
        let fraction = CivilTime {
            nanos: 500_000_000,
            ..at(2070)
        };
        let validity = sequence(vec![
            generalized_time(&at(1999)),
            generalized_time(&fraction),
        ]);
        assert_eq!(
            validity_seconds(&validity),
            Some((seconds(1999), seconds(2070)))
        );
        assert_eq!(validity_seconds(&sequence(vec![utc_time(&at(2000))])), None);
    }
}

#[cfg(all(test, feature = "ed25519", feature = "ec"))]
mod chain_tests {
    use super::*;
    use crate::engine::{Budget, Failure, RunConfig, Tail, run};
    use crate::pki::chain_context::PolicyInput;
    use crate::pki::tbs_view::{Decoded, ca_asserted, is_v3, key_usage, path_len_constraint};
    use crate::pki::{
        ChainProfile, Curve, Edge, EdgeProfile, Expectation, KeyUsage, PathCase, chain_cases,
    };
    use std::collections::BTreeSet;

    fn profile(violations: u8) -> ChainProfile {
        ChainProfile::new(vec![KeyKind::Ed25519, KeyKind::Ecdsa(Curve::P256)])
            .expect("kinds")
            .with_depth_max(3)
            .with_defects_max(2)
            .with_extras_max(2)
            .with_violations_max(violations)
    }

    /// The case of `seed`, or `None` if it is rejected: an encoding
    /// deviation that leaves no label rejects it, as it does a
    /// single-certificate case (3 of 1500 here).
    fn random(profile: &ChainProfile, pool: &KeyPool, seed: u64) -> Option<PathCase> {
        profile
            .generate(&mut TestCase::random(seed, Budget::default()), pool)
            .ok()
    }

    fn applied(case: &PathCase) -> Vec<(usize, CertViolation)> {
        case.graph
            .edges
            .iter()
            .enumerate()
            .flat_map(|(at, edge)| edge.violations.iter().map(move |&v| (at, v)))
            .collect()
    }

    /// The labels of the certificate of `edge` as the case records them.
    fn labels_of(case: &PathCase, edge: usize) -> BTreeSet<&'static str> {
        let at = case
            .graph
            .pool
            .iter()
            .position(|&e| e == edge)
            .expect("in the pool");
        case.labels[at].iter().map(|l| l.id).collect()
    }

    #[test]
    fn the_configuration_with_violations_is_read_back_and_bad_ones_are_refused() {
        let plain = "chain;depth-max=4;defects-max=2;extras-max=2;kinds=ed25519";
        assert_eq!(
            ChainProfile::from_config(plain).expect("valid").config(),
            plain
        );
        for config in [
            "chain;depth-max=4;defects-max=2;extras-max=2;kinds=ed25519;violations-max=3",
            "chain;profile=br;depth-max=4;defects-max=2;extras-max=2;kinds=ecdsa-p256;violations-max=1",
        ] {
            let profile = ChainProfile::from_config(config).expect("valid");
            assert_eq!(profile.config(), config);
        }
        assert_eq!(
            ChainProfile::from_config(plain).expect("valid"),
            ChainProfile::from_config(plain)
                .expect("valid")
                .with_violations_max(0)
        );
        for config in [
            "chain;depth-max=4;defects-max=2;extras-max=2;kinds=ed25519;violations-max=0",
            "chain;depth-max=4;defects-max=2;extras-max=2;kinds=ed25519;violations-max=x",
            "chain;depth-max=4;defects-max=2;extras-max=2;kinds=ed25519;violations-max=",
            "chain;depth-max=4;defects-max=2;extras-max=2;kinds=ed25519;violations=3",
            "chain;depth-max=4;defects-max=2;extras-max=2;kinds=ed25519;violations-max=1;x=1",
            "chain;depth-max=4;violations-max=1;defects-max=2;extras-max=2;kinds=ed25519",
        ] {
            assert!(ChainProfile::from_config(config).is_err(), "{config}");
        }
    }

    #[test]
    fn without_violations_a_case_is_what_it_was() {
        let pool = KeyPool::new(9);
        for seed in 0..40 {
            let case = random(&profile(0), &pool, seed).expect("generates");
            assert!(applied(&case).is_empty(), "seed {seed}");
            // The choices of a case without the option replay it under a
            // profile that has it only if no violation is drawn, which a
            // draw of the empty vector is: the option adds draws at the end.
            let mut tc = TestCase::replay(case.choices.clone(), Tail::Simplest, Budget::default());
            let with = profile(2).generate(&mut tc, &pool).expect("replays");
            assert_eq!(with.certs, case.certs, "seed {seed}");
            assert_eq!(with.expected, case.expected, "seed {seed}");
            assert_eq!(with.labels, case.labels, "seed {seed}");
        }
    }

    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn every_kind_goes_on_chain_edges_with_its_label_on_that_certificate() {
        let pool = KeyPool::new(9);
        let profile = profile(4);
        let mut seen = BTreeSet::new();
        let (mut stale, mut tbs_deviation, mut other_deviation) = (0, 0, 0);
        for seed in 0..1_500 {
            let Some(case) = random(&profile, &pool, seed) else {
                continue;
            };
            for (edge, violation) in applied(&case) {
                let labels = labels_of(&case, edge);
                let at = format!("seed {seed} edge {edge} {violation:?}");
                assert!(!case.graph.is_anchor(edge) || violation.is_v1(), "{at}");
                let graph_edge = &case.graph.edges[edge];
                match violation {
                    CertViolation::Entry(index) => {
                        let id = catalog()[index].label.id;
                        assert!(labels.contains(id), "{at}: {labels:?}");
                    }
                    CertViolation::Br(_) => unreachable!("only a BR chain draws them"),
                    CertViolation::Encoding => {
                        let deviation = labels
                            .iter()
                            .any(|id| id.starts_with("asn1.") || encoding_ids().contains(id));
                        assert!(deviation, "{at}: {labels:?}");
                        assert!(
                            !labels.contains("pki.extensions.empty")
                                && !labels.iter().any(|id| id.starts_with("asn1.string.")),
                            "{at}: {labels:?}"
                        );
                        if !graph_edge.signature_intact() {
                            stale += 1;
                            assert!(labels.contains("pki.chain.bad-signature"), "{at}");
                        } else if labels.contains(TBS_ENCODING_DEVIATION.id) {
                            tbs_deviation += 1;
                        } else {
                            other_deviation += 1;
                        }
                    }
                }
                for defect in &graph_edge.defects {
                    if !defect.on_case() {
                        assert!(labels.contains(defect.label().id), "{at}");
                    }
                }
                seen.insert(violation);
            }
            // A certificate without violations, defects or extras has no
            // label of any.
            for (edge, graph_edge) in case.graph.edges.iter().enumerate() {
                if graph_edge.violations.is_empty() {
                    let labels = labels_of(&case, edge);
                    assert!(
                        !labels.iter().any(|id| id.starts_with("asn1.")),
                        "seed {seed} edge {edge}: {labels:?}"
                    );
                    assert!(!labels.contains(TBS_ENCODING_DEVIATION.id));
                }
            }
        }
        let missing: Vec<String> = kinds(false)
            .into_iter()
            .filter(|v| !seen.contains(v))
            .map(|v| match v {
                CertViolation::Entry(i) => catalog()[i].label.id.to_owned(),
                CertViolation::Encoding => "encoding".to_owned(),
                CertViolation::Br(_) => unreachable!("not in the kinds of a minimal chain"),
            })
            // Only an RSA issuer signs PSS.
            .filter(|id| id != "pki.algorithm.pss-params-mismatch")
            .collect();
        assert!(missing.is_empty(), "never applied: {missing:?}");
        assert!(stale > 0 && tbs_deviation > 0 && other_deviation > 0);
    }

    /// A BR chain takes the entries of the Baseline Requirements catalog
    /// where what they change is none of what the model reads: each has its
    /// rule's label on the certificate, the chain keeps the expectation of
    /// the chain without it, and many of the entries are applied.
    /// Only a version 1 certificate goes on an anchor, and it does.
    #[test]
    fn only_a_version_1_certificate_goes_on_an_anchor() {
        let pool = KeyPool::new(9);
        let profile = profile(3);
        let mut on_anchor = 0;
        for seed in 0..600 {
            let Some(case) = random(&profile, &pool, seed) else {
                continue;
            };
            for anchor in &case.graph.anchors {
                let edge = &case.graph.edges[anchor.edge()];
                for violation in &edge.violations {
                    assert!(
                        matches!(violation, CertViolation::Entry(_)) && violation.is_v1(),
                        "{violation:?} on an anchor"
                    );
                    on_anchor += 1;
                }
            }
        }
        assert!(on_anchor > 0, "no anchor took a violation");
    }

    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn a_br_chain_takes_the_baseline_requirements_entries_with_their_labels() {
        use crate::pki::br_catalog;
        let pool = KeyPool::new(9);
        let profile = ChainProfile::from_config(
            "chain;profile=br;depth-max=3;defects-max=0;extras-max=0;kinds=ecdsa-p256",
        )
        .expect("a profile")
        .with_violations_max(3);
        let mut seen = BTreeSet::new();
        for seed in 0..1_500 {
            let Some(case) = random(&profile, &pool, seed) else {
                continue;
            };
            for (edge, violation) in applied(&case) {
                let CertViolation::Br(index) = violation else {
                    continue;
                };
                let id = br_catalog()[index].label.id;
                let edge_labels = labels_of(&case, edge);
                assert!(
                    edge_labels.contains(id),
                    "seed {seed}: {id} {edge_labels:?}"
                );
                seen.insert(index);
            }
            // No defect: the entries leave the chain reachable, unless an
            // entry of the other catalog broke a rule of section 6.
            let only_br = applied(&case)
                .iter()
                .all(|(_, v)| matches!(v, CertViolation::Br(_)));
            let bare = case.context.policy.is_none()
                && case.context.max_depth.is_none()
                && case.context.purpose.is_none()
                && case.context.peer_name.is_none();
            // A validity an entry moves is read back, so it may block.
            let blocked_by_time = matches!(&case.expected, Expectation::Unreachable(labels)
            if labels.iter().all(|l| {
                l.id == "pki.chain.expired" || l.id == "pki.chain.not-yet-valid"
            }));
            assert!(
                !only_br
                    || !bare
                    || blocked_by_time
                    || matches!(case.expected, Expectation::Reachable(_)),
                "seed {seed}: {:?}",
                case.expected
            );
        }
        assert!(seen.len() > 15, "{} of {}", seen.len(), br_catalog().len());
    }

    fn encoding_ids() -> Vec<&'static str> {
        crate::pki::encoding::LABELS.iter().map(|l| l.id).collect()
    }

    /// What path validation reads of the certificate of `edge` agrees with
    /// what the model holds of it: cA and keyCertSign by its defects, the
    /// validity and pathLenConstraint, and the leaf's subjectAltName.
    fn consistent(case: &PathCase, edge: usize) -> Result<(), String> {
        let e: &Edge = &case.graph.edges[edge];
        let tbs = e.parts.tbs.to_node();
        let extensions = &e.parts.tbs.extensions;
        let has = |d: EdgeDefect| e.defects.contains(&d);
        if validity_seconds(&e.parts.tbs.validity) != Some(e.validity) {
            return Err("validity".into());
        }
        if path_len_constraint(extensions) != e.path_len {
            return Err("path length".into());
        }
        if edge == case.graph.leaf {
            let san =
                crate::pki::tbs_view::find_extension(extensions, crate::pki::oid::SUBJECT_ALT_NAME);
            let names: Vec<_> = case
                .graph
                .leaf_names
                .iter()
                .map(|n| n.general_name())
                .chain(
                    case.graph
                        .leaf_uri
                        .iter()
                        .map(|uri| crate::pki::GeneralName::Uri(uri.clone())),
                )
                .collect();
            let want = (!names.is_empty())
                .then(|| {
                    crate::pki::SubjectAltName { names }
                        .to_extension(false)
                        .to_node()
                        .ok()
                })
                .flatten();
            if san.map(|(n, _)| n.clone()) != want {
                return Err("leaf subjectAltName".into());
            }
            return Ok(());
        }
        let ca = is_v3(&tbs) && ca_asserted(extensions) == Some(true);
        if ca == (has(EdgeDefect::NotCa) || has(EdgeDefect::NoBasicConstraints)) {
            return Err(format!("cA {ca}"));
        }
        let cert_sign = match key_usage(extensions) {
            Decoded::Absent => true,
            Decoded::Value(bits) => bits & KeyUsage::KEY_CERT_SIGN.bits() != 0,
            Decoded::Unreadable => return Err("keyUsage unreadable".into()),
        };
        if ca && cert_sign == has(EdgeDefect::NoKeyCertSign) {
            return Err(format!("keyCertSign {cert_sign}"));
        }
        Ok(())
    }

    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn what_a_violation_leaves_of_a_certificate_is_what_the_model_holds() {
        let pool = KeyPool::new(9);
        for profile in [
            profile(4),
            ChainProfile::br(vec![KeyKind::Ecdsa(Curve::P256)])
                .expect("kinds")
                .with_violations_max(4),
        ] {
            let mut checked = 0;
            for seed in 0..600 {
                let Some(case) = random(&profile, &pool, seed) else {
                    continue;
                };
                for (edge, violation) in applied(&case) {
                    if profile.edge_profile() == EdgeProfile::Br && edge == case.graph.leaf {
                        continue;
                    }
                    consistent(&case, edge).unwrap_or_else(|why| {
                        panic!("seed {seed} edge {edge} {violation:?}: {why}")
                    });
                    checked += 1;
                }
            }
            assert!(checked > 300, "{checked}");
        }
    }

    #[test]
    fn a_case_with_violations_replays_byte_identical() {
        let pool = KeyPool::new(9);
        let profile = profile(4);
        for seed in 0..60 {
            let Some(case) = random(&profile, &pool, seed) else {
                continue;
            };
            let again = ChainProfile::from_config(&case.profile).expect("config");
            assert_eq!(again, profile);
            let mut tc = TestCase::replay(case.choices.clone(), Tail::Simplest, Budget::default());
            let replayed = again
                .generate(&mut tc, &KeyPool::new(case.pool_seed))
                .expect("replays");
            assert_eq!(replayed.certs, case.certs, "seed {seed}");
            assert_eq!(replayed, case, "seed {seed}");
        }
    }

    fn shrunk(
        profile: &ChainProfile,
        pool: &KeyPool,
        wanted: impl Fn(&PathCase) -> bool,
    ) -> PathCase {
        let report = run(
            &RunConfig {
                seed: 5,
                max_cases: 5_000,
                ..RunConfig::default()
            },
            &chain_cases(pool, profile),
            |case: &PathCase| {
                if wanted(case) {
                    Err(Failure {
                        message: "wanted".into(),
                        origin: "wanted".into(),
                    })
                } else {
                    Ok(())
                }
            },
        );
        let failure = report.failure.expect("the case comes up");
        let mut tc = TestCase::replay(failure.case.choices, Tail::Simplest, Budget::default());
        profile.generate(&mut tc, pool).expect("replays")
    }

    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn a_mapping_to_any_policy_stops_a_path_that_asks_for_policy_processing() {
        let pool = KeyPool::new(9);
        let profile = profile(2);
        let id = "pki.policy-mappings.any-policy";
        let mut stopped = 0;
        for seed in 0..1_500 {
            let Some(case) = random(&profile, &pool, seed) else {
                continue;
            };
            let on_ca = applied(&case).into_iter().any(|(edge, v)| {
                matches!(v, CertViolation::Entry(i) if catalog()[i].label.id == id)
                    && edge < case.graph.leaf
            });
            if !on_ca {
                continue;
            }
            let backbone: Vec<usize> = (0..=case.graph.leaf).rev().collect();
            let blocked = case.graph.policy_blocks(&backbone, &PolicyInput::default());
            if let Some(label) = blocked {
                assert_eq!(label.id, "pki.chain.policy-mapping-any-policy", "{seed}");
                stopped += 1;
            }
        }
        assert!(stopped > 0, "never stopped a path");
    }

    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn a_case_with_a_violation_shrinks_to_that_violation_alone() {
        let pool = KeyPool::new(9);
        let profile = profile(4);
        let entry = |id: &str| {
            CertViolation::Entry(
                catalog()
                    .iter()
                    .position(|e| e.label.id == id)
                    .expect("an entry"),
            )
        };
        for wanted in [
            entry("pki.key-usage.empty"),
            entry("pki.serial.zero"),
            entry("pki.signature.stale"),
            entry("pki.time.utc-after-2049"),
            CertViolation::Encoding,
        ] {
            let case = shrunk(&profile, &pool, |case| {
                applied(case).iter().any(|(_, v)| *v == wanted)
            });
            let all = applied(&case);
            assert_eq!(all.len(), 1, "{wanted:?}: {all:?}");
            assert_eq!(all[0].1, wanted);
            assert!(case.graph.extras.is_empty(), "{wanted:?}");
            let defects: Vec<_> = case.graph.edges.iter().flat_map(|e| &e.defects).collect();
            assert!(defects.len() <= 1, "{wanted:?}: {defects:?}");
        }
    }

    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn a_violation_that_breaks_a_rule_of_section_6_blocks_the_path() {
        let pool = KeyPool::new(9);
        let profile = profile(1).with_defects_max(0).with_extras_max(0);
        let (mut blocked, mut labelled) = (0, 0);
        for seed in 0..800 {
            let Some(case) = random(&profile, &pool, seed) else {
                continue;
            };
            let [(edge, violation)] = applied(&case)[..] else {
                continue;
            };
            // An anchor is not path-checked (RFC 5280 6.1.1).
            if case.graph.is_anchor(edge) {
                continue;
            }
            // The same case without the violation: nothing is drawn after
            // the violations but by them.
            let mut tc = TestCase::replay(case.choices.clone(), Tail::Simplest, Budget::default());
            let before = profile
                .clone()
                .with_violations_max(0)
                .generate(&mut tc, &pool)
                .expect("replays");
            assert!(applied(&before).is_empty());
            let was = before.graph.reachable(&before.context).is_ok();
            let is = case.graph.reachable(&case.context).is_ok();
            let placement = Placement {
                anchor: false,
                leaf: edge == case.graph.leaf,
                ca: edge != case.graph.leaf,
                depth: Some(1),
                self_issued: false,
                names: crate::pki::chain_context::LeafKinds::DNS,
            };
            let defects = &case.graph.edges[edge].defects;
            let at = format!("seed {seed} {violation:?}: {:?} {defects:?}", case.expected);
            match violation.effect(&placement) {
                // Its pathLenConstraint, read back, may be too short.
                Some(Effect::Implies(EdgeDefect::CaNoKeyUsage)) => assert!(
                    is == was
                        || matches!(&case.expected, Expectation::Unreachable(l)
                            if l.iter().all(|l| l.id == "pki.chain.path-len-exceeded")),
                    "{at}"
                ),
                Some(Effect::Implies(_) | Effect::BadSignature) => {
                    assert!(!defects.is_empty() && !is, "{at}");
                    blocked += usize::from(was);
                }
                Some(Effect::Labelled) => {
                    // Only what the model reads back from the certificate
                    // (a validity, an issuer name) may stop the path; an
                    // encoding deviation may break the signature.
                    let CertViolation::Entry(index) = violation else {
                        assert_eq!(is, was && defects.is_empty(), "{at}");
                        continue;
                    };
                    let id = catalog()[index].label.id;
                    if id.starts_with("pki.time.") || id == "pki.name.empty-issuer" {
                        assert!(
                            is || !was || id != "pki.time.generalized-before-2050",
                            "{at}"
                        );
                    } else if id.starts_with("pki.name-constraints.") {
                        // The constraints the entry leaves are read back, so
                        // they may stop the leaf's name, and only that.
                        assert!(
                            is == was
                                || matches!(&case.expected, Expectation::Unreachable(l)
                                    if l.iter().all(|l| l.id.starts_with("pki.chain.name-constraints-"))),
                            "{at}"
                        );
                        labelled += usize::from(was);
                    } else {
                        assert_eq!(is, was, "{at}");
                        labelled += usize::from(was);
                    }
                }
                None => panic!("{at}: placed where it does not go"),
            }
        }
        assert!(blocked > 30 && labelled > 100, "{blocked} {labelled}");
    }

    #[cfg(feature = "rsa")]
    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn a_pss_signature_with_other_parameters_goes_on_rsa_issued_certificates() {
        use crate::pki::SigScheme;
        let pool = KeyPool::new(9);
        let profile = ChainProfile::new(vec![KeyKind::Rsa(2048)])
            .expect("kinds")
            .with_depth_max(1)
            .with_extras_max(0)
            .with_violations_max(4);
        let pss = catalog()
            .iter()
            .position(|e| e.label.id == "pki.algorithm.pss-params-mismatch")
            .map(CertViolation::Entry)
            .expect("an entry");
        let mut found = 0;
        for seed in 0..200 {
            let Some(case) = random(&profile, &pool, seed) else {
                continue;
            };
            for (edge, violation) in applied(&case) {
                if violation != pss {
                    continue;
                }
                let at = case
                    .graph
                    .pool
                    .iter()
                    .position(|&e| e == edge)
                    .expect("in the pool");
                assert!(!case.graph.edges[edge].signature_intact(), "seed {seed}");
                assert!(
                    matches!(case.requirements[at].scheme, SigScheme::RsaPss(_)),
                    "seed {seed}: {:?}",
                    case.requirements[at]
                );
                found += 1;
            }
        }
        assert!(found > 3, "{found}");
    }

    #[test]
    fn the_name_constraint_entries_are_placed_on_cas_and_labelled() {
        let ids = [
            "pki.name-constraints.not-critical",
            "pki.name-constraints.empty-subtrees",
            "pki.name-constraints.minimum-zero-explicit",
            "pki.name-constraints.minimum-non-zero",
            "pki.name-constraints.maximum-present",
        ];
        let entries: Vec<CertViolation> = ids
            .iter()
            .map(|id| {
                catalog()
                    .iter()
                    .position(|e| e.label.id == *id)
                    .map(CertViolation::Entry)
                    .expect("an entry")
            })
            .collect();
        let pool = KeyPool::new(9);
        let profile = ChainProfile::new(vec![KeyKind::Ed25519])
            .expect("kinds")
            .with_depth_max(3)
            .with_extras_max(0)
            .with_violations_max(4);
        let mut found = [0usize; 5];
        for seed in 0..600 {
            let Some(case) = random(&profile, &pool, seed) else {
                continue;
            };
            for (edge, violation) in applied(&case) {
                let Some(which) = entries.iter().position(|&e| e == violation) else {
                    continue;
                };
                assert!(
                    labels_of(&case, edge).contains(ids[which]),
                    "seed {seed}: {}",
                    ids[which]
                );
                found[which] += 1;
            }
        }
        assert!(found.iter().all(|&n| n > 0), "{found:?}");
    }
}
