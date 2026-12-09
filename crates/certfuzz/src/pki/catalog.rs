// SPDX-License-Identifier: Apache-2.0
//! The violation catalog: every `pki.*` label, the part of a certificate it
//! lives in, and how to apply it to a conforming certificate.
//!
//! An entry changes the [`CertParts`] of a conforming certificate before it
//! is signed ([`Apply::Parts`]), or the signed certificate
//! ([`Apply::Signed`], for the labels about the signature), and
//! [`CatalogEntry::build`] does the rest: the certificate is signed last
//! and every label it now carries is in its tree. A violation draws from
//! the case only what it needs (a value to break, a year), so shrinking
//! moves it to the simplest one. The requirement x stack matrix of a later
//! milestone is built on this list.
//!
//! Owns the list and the exclusion list. Must not contain the profile that
//! picks entries, nor the rules ([`label_certificate_rules`]) that decide
//! labels about a whole certificate: an entry only arranges that the rule
//! is broken, and the label follows from the tree.
//!
//! [`label_certificate_rules`]: super::label_certificate_rules

use super::aia::{AuthorityInfoAccess, AuthorityInfoAccessViolation};
#[cfg(any(feature = "rsa", feature = "ec"))]
use super::algorithm::Hash;
use super::algorithm::{PublicKeyAlgorithm, public_key_algorithm};
#[cfg(feature = "rsa")]
use super::algorithm::{SignatureAlgorithm, pss_with, pss_with_explicit_trailer};
use super::alt_name::{GeneralName, SubjectAltName};
use super::certificate::resign;
use super::certificate::{Extension, Version, deviate_signed, unique_id};
use super::crl_dp::{CrlDistributionPoints, DistributionPoint, DistributionPointName, ReasonFlags};
use super::extensions::{
    BasicConstraints, BasicConstraintsViolation, ExtKeyUsage, KeyUsage, KeyUsageViolation,
};
use super::generate::{
    CertParts, OPAQUE_EXTENSION, authority_info_access, crl_distribution_points, http_uri,
    inhibit_any_policies, name_constraints, plain_names, policy_constraints, serials,
    sign_parts_node, subject_directory_attributes, subject_info_access,
};
use super::inhibit_any_policy::{self, InhibitAnyPolicyViolation};
use super::key_id::{
    AuthorityKeyIdentifier, AuthorityKeyIdentifierViolation, SubjectKeyIdentifier,
    SubjectKeyIdentifierViolation, key_identifier, same_public_key,
};
use super::keys::{KeyKind, KeyPool};
use super::name::{Attribute, Name, Rdn, StringType, empty_issuer};
use super::name_constraints::{GeneralSubtree, NameConstraints, NameConstraintsViolation};
use super::oid::{self, Arcs};
use super::policies::{
    CertificatePolicies, DisplayText, NoticeReference, PolicyInformation, PolicyQualifier,
    UserNotice,
};
use super::policy_constraints::{self, PolicyConstraints, PolicyConstraintsViolation};
use super::policy_mappings::{self, PolicyMapping, PolicyMappings};
use super::serial::SerialViolation;
use super::signature_form;
use super::signer::{KeySigner, SignedWith, Signer};
use super::spki_form;
use super::tbs_view::{basic_constraints, ca_asserted, der, extension_flags};
use super::time::{Time, TimeViolation};
use super::{ViolationError, aia, alt_name, certificate, crl_dp, extensions, key_id, name};
use super::{name_constraints as nc, policies, serial, time};
use crate::asn1::{
    Body, CivilTime, Label, Node, Path, StringDeviation, TimeKind, decode_time, integer_u64, null,
    octet_string, oid as oid_node, sequence,
};
use crate::engine::{Generator, Stop, TestCase, booleans, bytes, integers, map, weighted};

/// The part of a certificate a violation is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// A field of the TBSCertificate: version, serial number, names,
    /// validity, unique identifiers, the set of extensions, the
    /// `signature` algorithm.
    Tbs,
    /// The extension with this `extnID`.
    Extension(Arcs),
    /// The signed certificate: the signature value and the
    /// `signatureAlgorithm`.
    Certificate,
}

/// The keys an entry applies to: a violation about how a signature was made
/// needs a key that can make it that way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyFamily {
    /// Any key.
    Any,
    /// RSA keys, whose signatures can be PKCS#1 v1.5 or PSS.
    Rsa,
    /// ECDSA keys, which can sign with the hash of another curve.
    Ecdsa,
    /// Ed25519 keys.
    Ed25519,
    /// ML-DSA keys.
    MlDsa,
}

impl KeyFamily {
    /// Whether the entry applies to a certificate signed by a key of
    /// `kind`.
    #[must_use]
    pub fn fits(self, kind: KeyKind) -> bool {
        match self {
            Self::Any => true,
            Self::Rsa => {
                #[cfg(feature = "weak-crypto")]
                if matches!(kind, KeyKind::RsaExponent3(_)) {
                    return true;
                }
                #[cfg(feature = "rsa")]
                return matches!(kind, KeyKind::Rsa(_));
                #[cfg(not(feature = "rsa"))]
                false
            }
            Self::Ecdsa => {
                #[cfg(feature = "ec")]
                return matches!(kind, KeyKind::Ecdsa(_));
                #[cfg(not(feature = "ec"))]
                {
                    let _ = kind;
                    false
                }
            }
            Self::Ed25519 => {
                #[cfg(feature = "ed25519")]
                return matches!(kind, KeyKind::Ed25519);
                #[cfg(not(feature = "ed25519"))]
                {
                    let _ = kind;
                    false
                }
            }
            Self::MlDsa => {
                #[cfg(feature = "ml-dsa")]
                return matches!(kind, KeyKind::MlDsa(_));
                #[cfg(not(feature = "ml-dsa"))]
                {
                    let _ = kind;
                    false
                }
            }
        }
    }
}

/// The subject keys an entry applies to: a violation of how a key is
/// encoded in the SubjectPublicKeyInfo needs a subject key of that family,
/// whoever signs the certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubjectKey {
    /// Any key.
    Any,
    /// ECDSA keys.
    Ecdsa,
    /// RSA keys.
    Rsa,
    /// Ed25519 keys.
    Ed25519,
    /// ML-DSA keys.
    MlDsa,
}

impl SubjectKey {
    /// Whether the entry applies to a certificate whose subject key is of
    /// `kind`.
    #[must_use]
    pub fn fits(self, kind: KeyKind) -> bool {
        match self {
            Self::Any => true,
            Self::Ecdsa => {
                #[cfg(feature = "ec")]
                return matches!(kind, KeyKind::Ecdsa(_));
                #[cfg(not(feature = "ec"))]
                {
                    let _ = kind;
                    false
                }
            }
            Self::Rsa => {
                #[cfg(feature = "weak-crypto")]
                if matches!(kind, KeyKind::RsaExponent3(_)) {
                    return true;
                }
                #[cfg(feature = "rsa")]
                return matches!(kind, KeyKind::Rsa(_));
                #[cfg(not(feature = "rsa"))]
                {
                    let _ = kind;
                    false
                }
            }
            Self::Ed25519 => {
                #[cfg(feature = "ed25519")]
                return matches!(kind, KeyKind::Ed25519);
                #[cfg(not(feature = "ed25519"))]
                {
                    let _ = kind;
                    false
                }
            }
            Self::MlDsa => {
                #[cfg(feature = "ml-dsa")]
                return matches!(kind, KeyKind::MlDsa(_));
                #[cfg(not(feature = "ml-dsa"))]
                {
                    let _ = kind;
                    false
                }
            }
        }
    }
}

/// What an entry is given when it changes a signed certificate.
pub struct Signing<'a> {
    /// The index of the TBS's `signature` field in the TBS, as
    /// [`deviate_signed`] takes it.
    pub signature_index: usize,
    /// The key that signed the certificate.
    pub signer: &'a KeySigner,
    /// What the certificate is signed with. An entry that signs again with
    /// another scheme says so here.
    pub signed_with: SignedWith,
}

/// A certificate built from the parts of a case, with what a verifier and
/// the case record about it.
#[derive(Clone, Debug)]
pub struct Built {
    /// The Certificate SEQUENCE.
    pub certificate: Node,
    /// What it was signed with.
    pub signed_with: SignedWith,
    /// Octets after the Certificate in the DER of the case.
    pub trailing: Vec<u8>,
    /// The DER of the issuer's SubjectPublicKeyInfo as a verifier should be
    /// given it, when it is not the key's own.
    pub issuer_spki: Option<Vec<u8>>,
    /// Labels of what the tree does not show (the trailing octets), which
    /// the case records at the root.
    pub labels: Vec<Label>,
}

impl Built {
    /// A certificate that was signed as its signer signs and has nothing
    /// outside its tree.
    pub(super) fn plain(certificate: Node, signer: &KeySigner) -> Self {
        Self {
            certificate,
            signed_with: signer.signed_with(),
            trailing: Vec::new(),
            issuer_spki: None,
            labels: Vec::new(),
        }
    }
}

/// A change before the certificate is signed.
pub type PartsFn = fn(&mut CertParts, &mut TestCase) -> Result<(), ViolationError>;
/// A change to the signed certificate.
pub type SignedFn = fn(&mut Node, &mut Signing<'_>, &mut TestCase) -> Result<(), ViolationError>;

/// How an entry changes a certificate.
#[derive(Clone, Copy)]
pub enum Apply {
    /// Before signing, so the signature covers the change.
    Parts(PartsFn),
    /// After signing, as [`deviate_signed`] does, so the signature does
    /// not cover it.
    Signed(SignedFn),
}

/// A violation: its label, where it is, and how to apply it.
#[derive(Clone, Copy)]
pub struct CatalogEntry {
    /// The label the violation carries (it may carry others besides).
    pub label: Label,
    /// The part of a certificate it is in.
    pub applies_to: Scope,
    /// How to apply it.
    pub apply: Apply,
    /// The issuer keys it applies to.
    pub keys: KeyFamily,
    /// The subject keys it applies to.
    pub subject: SubjectKey,
}

impl CatalogEntry {
    /// Whether the entry applies to a certificate of a subject key of
    /// `subject`, signed by a key of `issuer`.
    #[must_use]
    pub fn fits(&self, issuer: KeyKind, subject: KeyKind) -> bool {
        self.keys.fits(issuer) && self.subject.fits(subject)
    }

    /// The certificate of `parts`, which should be conforming, with this
    /// violation, signed last by the issuer key of `issuer_kind` at
    /// `parts.issuer_index`.
    ///
    /// # Errors
    ///
    /// [`Stop`] if the case ends, or is rejected because the violation
    /// does not apply to these parts or the certificate cannot be built.
    pub fn build(
        &self,
        tc: &mut TestCase,
        pool: &KeyPool,
        issuer_kind: KeyKind,
        parts: CertParts,
    ) -> Result<Node, Stop> {
        Ok(self.build_case(tc, pool, issuer_kind, parts)?.certificate)
    }

    /// Like [`Self::build`], with what the certificate was signed with.
    ///
    /// # Errors
    ///
    /// As [`Self::build`].
    pub fn build_case(
        &self,
        tc: &mut TestCase,
        pool: &KeyPool,
        issuer_kind: KeyKind,
        mut parts: CertParts,
    ) -> Result<Built, Stop> {
        let stop = |tc: &mut TestCase, error: ViolationError| match error {
            ViolationError::Draw(stop) => stop,
            _ => tc.reject(),
        };
        if !self.keys.fits(issuer_kind) {
            return Err(tc.reject());
        }
        match self.apply {
            Apply::Parts(apply) => {
                apply(&mut parts, tc).map_err(|e| stop(tc, e))?;
                let signer = parts
                    .issuer_signer(pool, issuer_kind)
                    .map_err(|_| tc.reject())?;
                let (certificate, _) = sign_parts_node(tc, pool, issuer_kind, &parts)?;
                Ok(Built {
                    issuer_spki: issuer_spki_override(&signer, &parts),
                    ..Built::plain(certificate, &signer)
                })
            }
            Apply::Signed(apply) => {
                let signer = parts
                    .issuer_signer(pool, issuer_kind)
                    .map_err(|_| tc.reject())?;
                let (mut certificate, signature_index) =
                    sign_parts_node(tc, pool, issuer_kind, &parts)?;
                let mut signing = Signing {
                    signature_index,
                    signer: &signer,
                    signed_with: signer.signed_with(),
                };
                apply(&mut certificate, &mut signing, tc).map_err(|e| stop(tc, e))?;
                Ok(Built {
                    signed_with: signing.signed_with,
                    issuer_spki: issuer_spki_override(&signer, &parts),
                    ..Built::plain(certificate, &signer)
                })
            }
        }
    }
}

/// The DER of the issuer's SubjectPublicKeyInfo in `parts` if an entry
/// changed it from the one of the key, which is the one a verifier should
/// be given.
pub(super) fn issuer_spki_override(signer: &KeySigner, parts: &CertParts) -> Option<Vec<u8>> {
    let changed = der(&parts.issuer_spki) != der(&signer.subject_public_key_info());
    changed.then(|| der(&parts.issuer_spki)).flatten()
}

/// Labels that no entry can apply generically, each with the reason. Every
/// `pki.*` label is in [`catalog`] or here.
pub const EXCLUDED: &[(&str, &str)] = &[
    ("pki.chain.expired", CHAIN_LABEL),
    ("pki.chain.not-yet-valid", CHAIN_LABEL),
    ("pki.chain.issuer-not-ca", CHAIN_LABEL),
    ("pki.chain.issuer-no-basic-constraints", CHAIN_LABEL),
    ("pki.chain.issuer-no-key-cert-sign", CHAIN_LABEL),
    ("pki.chain.path-len-exceeded", CHAIN_LABEL),
    ("pki.chain.bad-signature", CHAIN_LABEL),
    ("pki.chain.wrong-issuer-name", CHAIN_LABEL),
    ("pki.chain.eku-missing-server-auth", CHAIN_LABEL),
    ("pki.chain.name-constraints-exclude", CHAIN_LABEL),
    ("pki.chain.name-constraints-permitted", CHAIN_LABEL),
    ("pki.chain.name-constraints-permits-leaf", CHAIN_LABEL),
    ("pki.chain.name-constraints-common-name", CHAIN_LABEL),
    ("pki.chain.leaf-peer-name-mismatch", CHAIN_LABEL),
    ("pki.chain.max-depth-exceeded", CHAIN_LABEL),
    ("pki.chain.explicit-policy-unmet", CHAIN_LABEL),
    ("pki.chain.policy-mapping-any-policy", CHAIN_LABEL),
    ("pki.chain.policy-asserted", CHAIN_LABEL),
    ("pki.chain.policy-mapped", CHAIN_LABEL),
    ("pki.chain.policy-requires-explicit", CHAIN_LABEL),
    ("pki.chain.policy-mapping-inhibited", CHAIN_LABEL),
    ("pki.chain.any-policy-inhibited", CHAIN_LABEL),
    ("pki.chain.ca-no-key-usage", CHAIN_LABEL),
    ("pki.chain.path-len-tight", CHAIN_LABEL),
    ("pki.chain.cross-signed", CHAIN_GRAPH_LABEL),
    ("pki.chain.decoy-ca", CHAIN_GRAPH_LABEL),
    ("pki.chain.extra-root", CHAIN_GRAPH_LABEL),
    ("pki.chain.ca-as-anchor", CHAIN_GRAPH_LABEL),
    ("pki.chain.loop", CHAIN_GRAPH_LABEL),
    ("pki.chain.alternate-root", CHAIN_GRAPH_LABEL),
    ("pki.chain.bridge", CHAIN_GRAPH_LABEL),
    ("pki.chain.self-issued", CHAIN_GRAPH_LABEL),
    ("pki.chain.leaf-as-anchor", CHAIN_GRAPH_LABEL),
    ("pki.chain.ambiguous-issuer", CHAIN_GRAPH_LABEL),
    ("pki.chain.aki-mismatch", CHAIN_GRAPH_LABEL),
    ("pki.chain.aki-names-decoy", CHAIN_GRAPH_LABEL),
    ("pki.chain.search-limit", CHAIN_GRAPH_LABEL),
    ("pki.chain.tbs-encoding-deviation", CHAIN_ENCODING_LABEL),
];

/// Why the `pki.chain.*` labels are excluded: they say what is wrong with a
/// certificate in a chain or a validation context (`chain_defect`), which no
/// single certificate shows.
const CHAIN_LABEL: &str =
    "about a certificate in a chain, set by an edge defect of the chain generator";

/// Why the labels of graph extras are excluded: they say how a certificate
/// sits in a chain's graph (`chain_extra`), which no single certificate
/// shows.
const CHAIN_GRAPH_LABEL: &str =
    "about the graph of a chain, set by a graph extra of the chain generator";

/// Why the label of a chain certificate signed over an encoding deviation
/// is excluded: it marks an encoding deviation (`encoding`) the chain
/// generator put on a certificate, whose own labels are in the tree.
const CHAIN_ENCODING_LABEL: &str = "about a certificate of a chain whose signature covers an encoding deviation, set by the chain generator";

const fn parts(label: Label, applies_to: Scope, apply: PartsFn) -> CatalogEntry {
    CatalogEntry {
        label,
        applies_to,
        apply: Apply::Parts(apply),
        keys: KeyFamily::Any,
        subject: SubjectKey::Any,
    }
}

const fn signed(label: Label, applies_to: Scope, apply: SignedFn) -> CatalogEntry {
    CatalogEntry {
        label,
        applies_to,
        apply: Apply::Signed(apply),
        keys: KeyFamily::Any,
        subject: SubjectKey::Any,
    }
}

const fn keyed(label: Label, keys: KeyFamily, apply: SignedFn) -> CatalogEntry {
    CatalogEntry {
        label,
        applies_to: Scope::Certificate,
        apply: Apply::Signed(apply),
        keys,
        subject: SubjectKey::Any,
    }
}

/// An entry that changes the SubjectPublicKeyInfo of a subject key of the
/// family `subject`, before signing.
const fn keyed_subject(label: Label, subject: SubjectKey, apply: PartsFn) -> CatalogEntry {
    CatalogEntry {
        label,
        applies_to: Scope::Tbs,
        apply: Apply::Parts(apply),
        keys: KeyFamily::Any,
        subject,
    }
}

/// Replaces the extension with the `extnID` of `extension`, in its place,
/// or adds it last.
pub(super) fn set(parts: &mut CertParts, extension: &Extension) -> Result<(), ViolationError> {
    set_node(parts, &extension.oid, extension.to_node()?);
    Ok(())
}

pub(super) fn set_node(parts: &mut CertParts, arcs: &[u64], node: Node) {
    let list = &mut parts.tbs.extensions;
    match list.iter_mut().find(|e| extension_flags(e, arcs).is_some()) {
        Some(slot) => *slot = node,
        None => list.push(node),
    }
}

pub(super) fn remove(parts: &mut CertParts, arcs: &[u64]) {
    parts
        .tbs
        .extensions
        .retain(|e| extension_flags(e, arcs).is_none());
}

pub(super) fn opaque(tc: &mut TestCase) -> Result<Extension, ViolationError> {
    let value = octet_string(&bytes(0..=8).draw(tc)?);
    Ok(Extension::new(OPAQUE_EXTENSION, false, value))
}

/// At least one extension, for a violation about the extensions as a set.
fn ensure_extensions(parts: &mut CertParts, tc: &mut TestCase) -> Result<(), ViolationError> {
    if parts.tbs.extensions.is_empty() {
        set(parts, &opaque(tc)?)?;
    }
    Ok(())
}

/// No cA, none of the extensions of a CA (name constraints and the policy
/// controls) and no keyUsage, which may carry keyCertSign.
fn end_entity(parts: &mut CertParts) {
    for arcs in [
        oid::BASIC_CONSTRAINTS,
        oid::NAME_CONSTRAINTS,
        oid::POLICY_MAPPINGS,
        oid::POLICY_CONSTRAINTS,
        oid::INHIBIT_ANY_POLICY,
        oid::KEY_USAGE,
    ] {
        remove(parts, arcs);
    }
}

/// A basicConstraints without the path length, if the parts have one with
/// it: a keyUsage that is replaced may no longer assert keyCertSign.
fn drop_path_len(parts: &mut CertParts) -> Result<(), ViolationError> {
    let has = parts.tbs.extensions.iter().any(|e| {
        extension_flags(e, oid::BASIC_CONSTRAINTS).is_some()
            && basic_constraints(e).is_some_and(|(ca, path_len)| ca && path_len)
    });
    if has {
        set(parts, &BasicConstraints::ca(None).to_extension())?;
    }
    Ok(())
}

/// Whether the subject's key is one that does not sign (X25519, X448),
/// which cannot be a CA's and whose keyUsage has keyAgreement (RFC 8410
/// 5): an entry that would break those rules too does not apply.
fn agreement_key(parts: &CertParts) -> bool {
    let Body::Constructed(fields) = &parts.tbs.spki.body else {
        return false;
    };
    let Some(algorithm) = fields.first().and_then(der) else {
        return false;
    };
    [PublicKeyAlgorithm::X25519, PublicKeyAlgorithm::X448]
        .into_iter()
        .any(|key| der(&public_key_algorithm(key)).as_ref() == Some(&algorithm))
}

/// A CA: basicConstraints with cA and `path_len` (critical or not) and a
/// subjectKeyIdentifier. A keyUsage the parts have stays. Not applicable
/// to a key that does not sign.
fn ca(parts: &mut CertParts, path_len: Option<u64>, critical: bool) -> Result<(), ViolationError> {
    if agreement_key(parts) {
        return Err(ViolationError::NotApplicable);
    }
    let value = BasicConstraints::ca(path_len).value();
    set(
        parts,
        &Extension::new(oid::BASIC_CONSTRAINTS, critical, value),
    )?;
    if let Some(ski) = SubjectKeyIdentifier::from_spki(&parts.tbs.spki) {
        set(parts, &ski.to_extension())?;
    }
    Ok(())
}

/// `extension` marked critical, in the place of one with its OID or last.
/// Which rule that breaks is decided from the tree, by
/// [`label_critical_extensions`].
fn critical(parts: &mut CertParts, mut extension: Extension) -> Result<(), ViolationError> {
    extension.critical = true;
    set(parts, &extension)
}

/// Whether the parts are self-signed: the names of the subject and of the
/// issuer are equal, and so are their keys (RFC 5280 6.1).
fn self_signed(parts: &CertParts) -> bool {
    der(&parts.tbs.subject) == der(&parts.tbs.issuer)
        && same_public_key(&parts.tbs.spki, &parts.issuer_spki)
}

/// Makes the certificate not self-signed, so that a missing
/// authorityKeyIdentifier is a violation: a subject and issuer that differ
/// (keys that differ already do it).
fn not_self_issued(parts: &mut CertParts) {
    let named = |value: &str| Name(vec![Rdn::single(Attribute::new(oid::COMMON_NAME, value))]);
    if self_signed(parts) {
        parts.tbs.issuer = named("issuer").to_node();
    }
}

/// The authorityKeyIdentifier a certificate needs once it is not
/// self-signed, after the parts changed a name: added if it is missing.
pub(super) fn restore_aki(parts: &mut CertParts) -> Result<(), ViolationError> {
    let self_issued = self_signed(parts);
    let has = parts
        .tbs
        .extensions
        .iter()
        .any(|e| extension_flags(e, oid::AUTHORITY_KEY_IDENTIFIER).is_some());
    if let Some(id) = key_identifier(&parts.issuer_spki)
        && !self_issued
        && !has
    {
        set(
            parts,
            &AuthorityKeyIdentifier::from_key_id(id).to_extension(),
        )?;
    }
    Ok(())
}

/// Replaces `notBefore` (index 0) or `notAfter` (1) of the validity.
fn set_validity(parts: &mut CertParts, index: usize, time: Node) -> Result<(), ViolationError> {
    let Body::Constructed(children) = &mut parts.tbs.validity.body else {
        return Err(ViolationError::NotApplicable);
    };
    *children
        .get_mut(index)
        .ok_or(ViolationError::NotApplicable)? = time;
    Ok(())
}

/// The `notBefore` (index 0) or `notAfter` (1) of the validity as RFC
/// 5280 reads it (4.1.2.5.1: a UTCTime `YY` of 50 or more is 19YY); `None`
/// if it is not a time the reader decodes.
pub(super) fn validity_bound(parts: &CertParts, index: usize) -> Option<CivilTime> {
    let Body::Constructed(children) = &parts.tbs.validity.body else {
        return None;
    };
    let node = children.get(index)?;
    let Body::Primitive(contents) = &node.body else {
        return None;
    };
    let kind = match node.tag.number {
        23 => TimeKind::Utc,
        24 => TimeKind::Generalized,
        _ => return None,
    };
    let mut civil = decode_time(contents, kind).fields?.time;
    if kind == TimeKind::Utc {
        civil.year += if civil.year >= 50 { 1900 } else { 2000 };
    }
    Some(civil)
}

/// The fields of `civil` in the order they compare.
pub(super) fn instant(civil: &CivilTime) -> (u16, u8, u8, u8, u8, u8, u32) {
    let c = civil;
    (c.year, c.month, c.day, c.hour, c.minute, c.second, c.nanos)
}

/// `time` for the bound at `index`, or, if it would cross the other bound,
/// that bound's instant with the fraction of `time`: a time violation
/// breaks its one rule, not also the order of the validity. A bound the
/// reader cannot decode does not count.
fn within_validity(parts: &CertParts, index: usize, time: Time) -> Result<Time, ViolationError> {
    let other_index = if index == 0 { 1 } else { 0 };
    let Some(other) = validity_bound(parts, other_index) else {
        return Ok(time);
    };
    let (new, bound) = (instant(time.civil()), instant(&other));
    if (index == 0 && new <= bound) || (index == 1 && bound <= new) {
        return Ok(time);
    }
    let moved = Time::new(CivilTime {
        nanos: time.civil().nanos,
        ..other
    })
    .map_err(|_| ViolationError::NotApplicable)?;
    let new = instant(moved.civil());
    if (index == 0 && new <= bound) || (index == 1 && bound <= new) {
        Ok(moved)
    } else {
        Err(ViolationError::NotApplicable)
    }
}

/// A time of a year in `years`, whole seconds, or with `fraction`
/// nanoseconds.
fn time_in(
    tc: &mut TestCase,
    years: std::ops::RangeInclusive<u64>,
    fraction: bool,
) -> Result<Time, ViolationError> {
    let mut field = |lo: u64, hi: u64| integers(lo..=hi).draw(tc);
    let narrow = |value: u64| u8::try_from(value).map_err(|_| ViolationError::NotApplicable);
    let civil = CivilTime {
        year: u16::try_from(field(*years.start(), *years.end())?)
            .map_err(|_| ViolationError::NotApplicable)?,
        month: narrow(field(1, 12)?)?,
        day: narrow(field(1, 28)?)?,
        hour: narrow(field(0, 23)?)?,
        minute: narrow(field(0, 59)?)?,
        second: narrow(field(0, 59)?)?,
        nanos: if fraction { fraction_nanos(tc)? } else { 0 },
    };
    Time::new(civil).map_err(|_| ViolationError::NotApplicable)
}

/// The nanoseconds of a fraction of a second of one to nine digits, the
/// last of them not zero: one to three digits (what a stack that reads
/// milliseconds takes) mostly, up to nine sometimes. A uniform draw would
/// make nine digits almost certain.
fn fraction_nanos(tc: &mut TestCase) -> Result<u32, ViolationError> {
    let few = map(integers(1..=3), |digits| digits);
    let many = map(integers(4..=9), |digits| digits);
    let digits = weighted(&[(4, &few), (1, &many)]).draw(tc)?;
    let scale = 10_u64.pow(u32::try_from(digits).map_err(|_| ViolationError::NotApplicable)?);
    let mut value = integers(1..=scale - 1).draw(tc)?;
    if value % 10 == 0 {
        value += 1;
    }
    let nanos = value * (1_000_000_000 / scale);
    u32::try_from(nanos).map_err(|_| ViolationError::NotApplicable)
}

/// An algorithm identifier that is not `current`.
fn another_algorithm(current: &Node) -> Node {
    let ed25519 = sequence(vec![oid_node(oid::ED25519)]);
    if der(current) == der(&ed25519) {
        sequence(vec![oid_node(oid::ECDSA_WITH_SHA256)])
    } else {
        ed25519
    }
}

/// `spki` with the algorithm of another family of keys, RSA for a key that is
/// not one and id-ecPublicKey on P-256 for one that is, over the same
/// subjectPublicKey.
fn other_key_algorithm(spki: &Node) -> Result<Node, ViolationError> {
    let Body::Constructed(fields) = &spki.body else {
        return Err(ViolationError::NotApplicable);
    };
    let [algorithm, key] = fields.as_slice() else {
        return Err(ViolationError::NotApplicable);
    };
    let rsa = public_key_algorithm(PublicKeyAlgorithm::Rsa);
    let mut other = if der(algorithm) == der(&rsa) {
        public_key_algorithm(PublicKeyAlgorithm::Ecdsa(super::Curve::P256))
    } else {
        rsa
    };
    other
        .content_labels
        .push(certificate::SPKI_ALGORITHM_KEY_MISMATCH);
    Ok(sequence(vec![other, key.clone()]))
}

/// Makes `algorithm` both the `signature` of the TBS and the
/// `signatureAlgorithm`, which agree, and signs the TBS again with `signer`,
/// which signs in a scheme that `algorithm` does not describe.
fn restate(
    certificate: &mut Node,
    signing: &mut Signing<'_>,
    algorithm: Node,
    signer: &dyn Signer,
) -> Result<(), ViolationError> {
    let Body::Constructed(children) = &mut certificate.body else {
        return Err(ViolationError::NotApplicable);
    };
    let [tbs, outer, _] = children.as_mut_slice() else {
        return Err(ViolationError::NotApplicable);
    };
    let Body::Constructed(fields) = &mut tbs.body else {
        return Err(ViolationError::NotApplicable);
    };
    *fields
        .get_mut(signing.signature_index)
        .ok_or(ViolationError::NotApplicable)? = algorithm.clone();
    *outer = algorithm;
    resign(certificate, signing.signature_index, signer)
        .map_err(|_| ViolationError::NotApplicable)?;
    signing.signed_with = signer.signed_with();
    Ok(())
}

/// The `signatureAlgorithm` of `certificate`, to put a label on.
fn outer_algorithm(certificate: &mut Node) -> Result<&mut Node, ViolationError> {
    match &mut certificate.body {
        Body::Constructed(children) => children.get_mut(1).ok_or(ViolationError::NotApplicable),
        _ => Err(ViolationError::NotApplicable),
    }
}

/// A policy that [`policy_mappings::ANY_POLICY`] maps to or from anyPolicy.
const MAPPED_POLICY: Arcs = &[1, 3, 6, 1, 4, 1, 32473, 3];

fn policy_with(notice: UserNotice) -> CertificatePolicies {
    CertificatePolicies {
        policies: vec![PolicyInformation {
            policy: oid::ANY_POLICY.to_vec(),
            qualifiers: vec![PolicyQualifier::UserNotice(notice)],
        }],
    }
}

fn names_of(names: Vec<GeneralName>) -> SubjectAltName {
    SubjectAltName { names }
}

fn constraints_of(subtree: GeneralSubtree) -> NameConstraints {
    NameConstraints {
        permitted: Some(vec![subtree]),
        excluded: None,
    }
}

fn common_name(value: &str) -> Name {
    Name(vec![Rdn::single(Attribute::new(oid::COMMON_NAME, value))])
}

/// Every violation, one entry per label. See [`EXCLUDED`] for the labels
/// that have none.
///
/// The order is the order of the labels in the source, grouped by
/// [`Scope`]; a profile picks an index, so it is part of the replay
/// contract of a profile and entries are added at the end.
pub fn catalog() -> &'static [CatalogEntry] {
    CATALOG
}

const TBS: Scope = Scope::Tbs;

static CATALOG: &[CatalogEntry] = &[
    // The version, the set of extensions and the unique identifiers.
    parts(certificate::NOT_V3_WITH_EXTENSIONS, TBS, |p, tc| {
        p.tbs.version = if booleans().draw(tc)? {
            Version::V1
        } else {
            Version::V2
        };
        ensure_extensions(p, tc)
    }),
    parts(certificate::V1_EXPLICIT, TBS, |p, _| {
        p.tbs.version = Version::V1Explicit;
        p.tbs.extensions.clear();
        Ok(())
    }),
    parts(certificate::EXTENSION_DUPLICATE, TBS, |p, tc| {
        ensure_extensions(p, tc)?;
        if let Some(first) = p.tbs.extensions.first().cloned() {
            p.tbs.extensions.push(first);
        }
        Ok(())
    }),
    parts(certificate::CRITICAL_FALSE_EXPLICIT, TBS, |p, tc| {
        remove(p, OPAQUE_EXTENSION);
        let node = opaque(tc)?.to_node_with_explicit_false()?;
        p.tbs.extensions.push(node);
        Ok(())
    }),
    parts(certificate::UNIQUE_ID_PRESENT, TBS, |p, tc| {
        p.tbs.subject_unique_id = Some(unique_id(2, &bytes(1..=8).draw(tc)?));
        Ok(())
    }),
    parts(certificate::UNIQUE_ID_V1, TBS, |p, tc| {
        p.tbs.version = Version::V1;
        p.tbs.extensions.clear();
        p.tbs.issuer_unique_id = Some(unique_id(1, &bytes(1..=8).draw(tc)?));
        Ok(())
    }),
    // Names, serial number and times.
    parts(serial::TOO_LONG, TBS, |p, tc| {
        p.tbs.serial = SerialViolation::TooLong.apply(&serials().draw(tc)?);
        Ok(())
    }),
    parts(serial::NON_POSITIVE, TBS, |p, tc| {
        p.tbs.serial = SerialViolation::Negative.apply(&serials().draw(tc)?);
        Ok(())
    }),
    parts(serial::ZERO, TBS, |p, tc| {
        p.tbs.serial = SerialViolation::Zero.apply(&serials().draw(tc)?);
        Ok(())
    }),
    // A UTCTime notAfter in 2061 to 2100 reads as 1961 to 2000 (RFC 5280
    // 4.1.2.5.1), so this one may reverse the validity as read; that comes
    // with the violation and is not checked.
    parts(time::UTC_AFTER_2049, TBS, |p, tc| {
        let node = time_in(tc, 2061..=2100, false)?.to_node_with(TimeViolation::UtcAfter2049)?;
        set_validity(p, 1, node)
    }),
    parts(time::GENERALIZED_BEFORE_2050, TBS, |p, tc| {
        let time = within_validity(p, 0, time_in(tc, 1990..=1999, false)?)?;
        set_validity(
            p,
            0,
            time.to_node_with(TimeViolation::GeneralizedBefore2050)?,
        )
    }),
    parts(time::FRACTIONAL_SECONDS, TBS, |p, tc| {
        let time = within_validity(p, 1, time_in(tc, 2061..=2100, true)?)?;
        set_validity(p, 1, time.to_node_with(TimeViolation::FractionalSeconds)?)
    }),
    parts(name::EMPTY_ISSUER, TBS, |p, _| {
        p.tbs.issuer = empty_issuer();
        restore_aki(p)
    }),
    parts(name::EMPTY_RDN, TBS, |p, tc| {
        let name = super::generate::plain_names().draw(tc)?;
        let at = usize::try_from(integers(0..=u64::try_from(name.0.len()).unwrap_or(0)).draw(tc)?)
            .map_err(|_| ViolationError::NotApplicable)?;
        p.tbs.subject = name.to_node_with_empty_rdn(at)?;
        restore_aki(p)
    }),
    parts(certificate::ALGORITHM_MISMATCH, TBS, |p, _| {
        p.tbs.signature = another_algorithm(&p.tbs.signature);
        Ok(())
    }),
    // The signature, after signing.
    signed(
        certificate::SIGNATURE_STALE,
        Scope::Certificate,
        |certificate, signing, _| {
            deviate_signed(
                certificate,
                signing.signature_index,
                signing.signer,
                &Path(vec![2]),
                |value| {
                    if let Body::Primitive(contents) = &mut value.body
                        && let Some(last) = contents.last_mut()
                    {
                        *last ^= 1;
                    }
                },
            )
        },
    ),
    signed(
        certificate::ALGORITHM_NOT_SIGNER,
        Scope::Certificate,
        |certificate, signing, _| {
            deviate_signed(
                certificate,
                signing.signature_index,
                signing.signer,
                &Path(vec![1]),
                |algorithm| *algorithm = another_algorithm(algorithm),
            )
        },
    ),
    // basicConstraints, keyUsage, extKeyUsage.
    parts(
        extensions::CA_FALSE_EXPLICIT,
        Scope::Extension(oid::BASIC_CONSTRAINTS),
        |p, _| {
            end_entity(p);
            let node =
                BasicConstraintsViolation::CaFalseExplicit.apply(&BasicConstraints::end_entity())?;
            set_node(p, oid::BASIC_CONSTRAINTS, node);
            Ok(())
        },
    ),
    parts(
        extensions::CA_NOT_CRITICAL,
        Scope::Extension(oid::BASIC_CONSTRAINTS),
        |p, _| ca(p, None, false),
    ),
    parts(
        extensions::PATHLEN_WITHOUT_CA,
        Scope::Extension(oid::BASIC_CONSTRAINTS),
        |p, tc| {
            end_entity(p);
            let value = BasicConstraints {
                ca: false,
                path_len: Some(integers(0..=10).draw(tc)?),
            };
            set(p, &value.to_extension())
        },
    ),
    parts(
        extensions::PATHLEN_WITHOUT_KEY_CERT_SIGN,
        Scope::Extension(oid::BASIC_CONSTRAINTS),
        |p, tc| {
            remove(p, oid::KEY_USAGE);
            ca(p, Some(integers(0..=10).draw(tc)?), true)
        },
    ),
    parts(
        extensions::KEY_USAGE_EMPTY,
        Scope::Extension(oid::KEY_USAGE),
        |p, _| {
            drop_path_len(p)?;
            set(
                p,
                &Extension::new(oid::KEY_USAGE, true, KeyUsage::NONE.value()),
            )
        },
    ),
    parts(
        extensions::KEY_USAGE_TRAILING_ZERO_BITS,
        Scope::Extension(oid::KEY_USAGE),
        |p, _| {
            drop_path_len(p)?;
            let usage = if agreement_key(p) {
                KeyUsage::KEY_AGREEMENT
            } else {
                KeyUsage::DIGITAL_SIGNATURE
            };
            let node = KeyUsageViolation::TrailingZeroBits.apply(usage)?;
            set_node(p, oid::KEY_USAGE, node);
            Ok(())
        },
    ),
    parts(
        extensions::CERT_SIGN_WITHOUT_CA,
        Scope::Extension(oid::KEY_USAGE),
        |p, _| {
            if agreement_key(p) {
                return Err(ViolationError::NotApplicable);
            }
            end_entity(p);
            let usage = KeyUsage::DIGITAL_SIGNATURE | KeyUsage::KEY_CERT_SIGN;
            set(p, &Extension::new(oid::KEY_USAGE, true, usage.value()))
        },
    ),
    parts(
        extensions::EXT_KEY_USAGE_EMPTY,
        Scope::Extension(oid::EXT_KEY_USAGE),
        |p, _| {
            set(
                p,
                &ExtKeyUsage {
                    purposes: Vec::new(),
                }
                .to_extension(),
            )
        },
    ),
    // subjectAltName.
    parts(
        alt_name::EMPTY,
        Scope::Extension(oid::SUBJECT_ALT_NAME),
        |p, _| set(p, &names_of(Vec::new()).to_extension(false)),
    ),
    parts(
        alt_name::IP_BAD_LENGTH,
        Scope::Extension(oid::SUBJECT_ALT_NAME),
        |p, _| {
            set(
                p,
                &names_of(vec![GeneralName::Ip(vec![1; 5])]).to_extension(false),
            )
        },
    ),
    parts(
        alt_name::DNS_NOT_IA5,
        Scope::Extension(oid::SUBJECT_ALT_NAME),
        |p, _| {
            set(
                p,
                &names_of(vec![GeneralName::Dns(vec![0xc3, 0xbc])]).to_extension(false),
            )
        },
    ),
    parts(
        alt_name::RFC822_NOT_IA5,
        Scope::Extension(oid::SUBJECT_ALT_NAME),
        |p, _| {
            set(
                p,
                &names_of(vec![GeneralName::Rfc822(vec![0xc3, 0xbc])]).to_extension(false),
            )
        },
    ),
    parts(
        alt_name::URI_NOT_IA5,
        Scope::Extension(oid::SUBJECT_ALT_NAME),
        |p, _| {
            set(
                p,
                &names_of(vec![GeneralName::Uri(vec![0xc3, 0xbc])]).to_extension(false),
            )
        },
    ),
    parts(
        alt_name::NOT_CRITICAL_WITH_EMPTY_SUBJECT,
        Scope::Extension(oid::SUBJECT_ALT_NAME),
        |p, _| {
            p.tbs.subject = Name::default().to_node();
            restore_aki(p)?;
            set(
                p,
                &names_of(vec![GeneralName::dns("a")]).to_extension(false),
            )
        },
    ),
    parts(
        alt_name::MISSING_WITH_EMPTY_SUBJECT,
        Scope::Extension(oid::SUBJECT_ALT_NAME),
        |p, _| {
            p.tbs.subject = Name::default().to_node();
            remove(p, oid::SUBJECT_ALT_NAME);
            restore_aki(p)
        },
    ),
    // authorityKeyIdentifier and subjectKeyIdentifier.
    parts(
        key_id::AKI_CRITICAL,
        Scope::Extension(oid::AUTHORITY_KEY_IDENTIFIER),
        |p, tc| {
            let value = AuthorityKeyIdentifier::from_key_id(bytes(20..=20).draw(tc)?);
            let node = AuthorityKeyIdentifierViolation::Critical.apply(&value)?;
            set_node(p, oid::AUTHORITY_KEY_IDENTIFIER, node);
            Ok(())
        },
    ),
    parts(
        key_id::AKI_MISSING,
        Scope::Extension(oid::AUTHORITY_KEY_IDENTIFIER),
        |p, _| {
            not_self_issued(p);
            remove(p, oid::AUTHORITY_KEY_IDENTIFIER);
            Ok(())
        },
    ),
    parts(
        key_id::AKI_NO_KEY_ID,
        Scope::Extension(oid::AUTHORITY_KEY_IDENTIFIER),
        |p, tc| {
            let value = AuthorityKeyIdentifier {
                key_id: None,
                issuer: Some(vec![GeneralName::Directory(common_name("a"))]),
                serial: Some(serials().draw(tc)?),
            };
            set(p, &value.to_extension())
        },
    ),
    parts(
        key_id::SKI_CRITICAL,
        Scope::Extension(oid::SUBJECT_KEY_IDENTIFIER),
        |p, _| {
            let value = SubjectKeyIdentifier::from_spki(&p.tbs.spki)
                .ok_or(ViolationError::NotApplicable)?;
            let node = SubjectKeyIdentifierViolation::Critical.apply(&value)?;
            set_node(p, oid::SUBJECT_KEY_IDENTIFIER, node);
            Ok(())
        },
    ),
    parts(
        key_id::SKI_MISSING_IN_CA,
        Scope::Extension(oid::SUBJECT_KEY_IDENTIFIER),
        |p, _| {
            ca(p, None, true)?;
            remove(p, oid::SUBJECT_KEY_IDENTIFIER);
            Ok(())
        },
    ),
    // certificatePolicies.
    parts(
        policies::EMPTY,
        Scope::Extension(oid::CERTIFICATE_POLICIES),
        |p, _| {
            set(
                p,
                &CertificatePolicies {
                    policies: Vec::new(),
                }
                .to_extension(),
            )
        },
    ),
    parts(
        policies::DUPLICATE_POLICY,
        Scope::Extension(oid::CERTIFICATE_POLICIES),
        |p, _| {
            let policy = PolicyInformation::new(oid::ANY_POLICY);
            let value = CertificatePolicies {
                policies: vec![policy.clone(), policy],
            };
            set(p, &value.to_extension())
        },
    ),
    parts(
        policies::EXPLICIT_TEXT_TOO_LONG,
        Scope::Extension(oid::CERTIFICATE_POLICIES),
        |p, _| {
            set(
                p,
                &policy_with(UserNotice::text(&"a".repeat(201))).to_extension(),
            )
        },
    ),
    parts(
        policies::EXPLICIT_TEXT_TYPE,
        Scope::Extension(oid::CERTIFICATE_POLICIES),
        |p, _| {
            let notice = UserNotice {
                notice_ref: None,
                explicit_text: Some(DisplayText::Ia5(b"a".to_vec())),
            };
            set(p, &policy_with(notice).to_extension())
        },
    ),
    parts(
        policies::DISPLAY_TEXT_EMPTY,
        Scope::Extension(oid::CERTIFICATE_POLICIES),
        |p, _| set(p, &policy_with(UserNotice::text("")).to_extension()),
    ),
    parts(
        policies::ORGANIZATION_TOO_LONG,
        Scope::Extension(oid::CERTIFICATE_POLICIES),
        |p, _| {
            let notice = UserNotice {
                notice_ref: Some(NoticeReference {
                    organization: DisplayText::Utf8("a".repeat(201)),
                    numbers: vec![1],
                }),
                explicit_text: None,
            };
            set(p, &policy_with(notice).to_extension())
        },
    ),
    // policyMappings, policyConstraints and inhibitAnyPolicy, which are
    // read by the path validation of RFC 5280 section 6.
    parts(
        policy_mappings::ANY_POLICY,
        Scope::Extension(oid::POLICY_MAPPINGS),
        |p, tc| {
            let private = MAPPED_POLICY.to_vec();
            let any = oid::ANY_POLICY.to_vec();
            let (issuer_domain_policy, subject_domain_policy) = if booleans().draw(tc)? {
                (any, private)
            } else {
                (private, any)
            };
            let value = PolicyMappings {
                mappings: vec![PolicyMapping {
                    issuer_domain_policy,
                    subject_domain_policy,
                }],
            };
            set(p, &value.to_extension())
        },
    ),
    parts(
        policy_constraints::EMPTY,
        Scope::Extension(oid::POLICY_CONSTRAINTS),
        |p, _| {
            let value = PolicyConstraints {
                require_explicit_policy: None,
                inhibit_policy_mapping: None,
            };
            set(p, &value.to_extension())
        },
    ),
    parts(
        policy_constraints::NOT_CRITICAL,
        Scope::Extension(oid::POLICY_CONSTRAINTS),
        |p, tc| {
            let value = policy_constraints().draw(tc)?;
            let node = PolicyConstraintsViolation::NotCritical.apply(&value)?;
            set_node(p, oid::POLICY_CONSTRAINTS, node);
            Ok(())
        },
    ),
    parts(
        inhibit_any_policy::NOT_CRITICAL,
        Scope::Extension(oid::INHIBIT_ANY_POLICY),
        |p, tc| {
            let value = inhibit_any_policies().draw(tc)?;
            let node = InhibitAnyPolicyViolation::NotCritical.apply(value)?;
            set_node(p, oid::INHIBIT_ANY_POLICY, node);
            Ok(())
        },
    ),
    // nameConstraints, which belong to a CA.
    parts(
        nc::NOT_CRITICAL,
        Scope::Extension(oid::NAME_CONSTRAINTS),
        |p, tc| {
            ca(p, None, true)?;
            let value = name_constraints().draw(tc)?;
            let node = NameConstraintsViolation::NotCritical.apply(&value)?;
            set_node(p, oid::NAME_CONSTRAINTS, node);
            Ok(())
        },
    ),
    parts(
        nc::EMPTY,
        Scope::Extension(oid::NAME_CONSTRAINTS),
        |p, _| {
            ca(p, None, true)?;
            let value = NameConstraints {
                permitted: None,
                excluded: None,
            };
            set(p, &value.to_extension())
        },
    ),
    parts(
        nc::EMPTY_SUBTREES,
        Scope::Extension(oid::NAME_CONSTRAINTS),
        |p, _| {
            ca(p, None, true)?;
            let value = NameConstraints {
                permitted: Some(Vec::new()),
                excluded: None,
            };
            set(p, &value.to_extension())
        },
    ),
    parts(
        nc::MINIMUM_ZERO_EXPLICIT,
        Scope::Extension(oid::NAME_CONSTRAINTS),
        |p, _| subtree(p, |s| s.minimum = Some(0), GeneralName::dns("a")),
    ),
    parts(
        nc::MINIMUM_NON_ZERO,
        Scope::Extension(oid::NAME_CONSTRAINTS),
        |p, _| subtree(p, |s| s.minimum = Some(1), GeneralName::dns("a")),
    ),
    parts(
        nc::MAXIMUM_PRESENT,
        Scope::Extension(oid::NAME_CONSTRAINTS),
        |p, _| subtree(p, |s| s.maximum = Some(1), GeneralName::dns("a")),
    ),
    parts(
        nc::IP_BAD_LENGTH,
        Scope::Extension(oid::NAME_CONSTRAINTS),
        |p, _| subtree(p, |_| {}, GeneralName::Ip(vec![1; 7])),
    ),
    parts(
        nc::IP_MASK_NON_CONTIGUOUS,
        Scope::Extension(oid::NAME_CONSTRAINTS),
        |p, _| {
            subtree(
                p,
                |_| {},
                GeneralName::Ip(vec![10, 0, 0, 0, 255, 0, 255, 0]),
            )
        },
    ),
    parts(
        nc::IP_HOST_BITS_SET,
        Scope::Extension(oid::NAME_CONSTRAINTS),
        |p, _| subtree(p, |_| {}, GeneralName::Ip(vec![10, 0, 0, 1, 255, 0, 0, 0])),
    ),
    parts(
        nc::IN_END_ENTITY,
        Scope::Extension(oid::NAME_CONSTRAINTS),
        |p, tc| {
            end_entity(p);
            set(p, &name_constraints().draw(tc)?.to_extension())
        },
    ),
    // cRLDistributionPoints.
    parts(
        crl_dp::EMPTY,
        Scope::Extension(oid::CRL_DISTRIBUTION_POINTS),
        |p, _| {
            set(
                p,
                &CrlDistributionPoints { points: Vec::new() }.to_extension(),
            )
        },
    ),
    parts(
        crl_dp::EMPTY_POINT,
        Scope::Extension(oid::CRL_DISTRIBUTION_POINTS),
        |p, _| {
            let point = DistributionPoint {
                name: None,
                reasons: None,
                crl_issuer: None,
            };
            set(
                p,
                &CrlDistributionPoints {
                    points: vec![point],
                }
                .to_extension(),
            )
        },
    ),
    parts(
        crl_dp::EMPTY_GENERAL_NAMES,
        Scope::Extension(oid::CRL_DISTRIBUTION_POINTS),
        |p, _| {
            let point = DistributionPoint::full_name(Vec::new());
            set(
                p,
                &CrlDistributionPoints {
                    points: vec![point],
                }
                .to_extension(),
            )
        },
    ),
    parts(
        crl_dp::RELATIVE_NAME_WITH_MULTIPLE_ISSUERS,
        Scope::Extension(oid::CRL_DISTRIBUTION_POINTS),
        |p, _| {
            let point = DistributionPoint {
                name: Some(DistributionPointName::RelativeToIssuer(Rdn::single(
                    Attribute::new(oid::COMMON_NAME, "a"),
                ))),
                reasons: None,
                crl_issuer: Some(vec![
                    GeneralName::Directory(common_name("a")),
                    GeneralName::Directory(common_name("b")),
                ]),
            };
            set(
                p,
                &CrlDistributionPoints {
                    points: vec![point],
                }
                .to_extension(),
            )
        },
    ),
    // authorityInfoAccess.
    parts(
        aia::CRITICAL,
        Scope::Extension(oid::AUTHORITY_INFO_ACCESS),
        |p, tc| {
            let value = authority_info_access().draw(tc)?;
            let node = AuthorityInfoAccessViolation::Critical.apply(&value)?;
            set_node(p, oid::AUTHORITY_INFO_ACCESS, node);
            Ok(())
        },
    ),
    parts(
        aia::EMPTY,
        Scope::Extension(oid::AUTHORITY_INFO_ACCESS),
        |p, _| {
            let value = AuthorityInfoAccess {
                descriptions: Vec::new(),
            };
            set(p, &value.to_extension())
        },
    ),
    // The key and the signature algorithm against how the signature was made.
    parts(certificate::SPKI_ALGORITHM_KEY_MISMATCH, TBS, |p, _| {
        p.tbs.spki = other_key_algorithm(&p.tbs.spki)?;
        p.issuer_spki = other_key_algorithm(&p.issuer_spki)?;
        Ok(())
    }),
    keyed(
        certificate::PSS_PARAMS_MISMATCH,
        KeyFamily::Rsa,
        |certificate, signing, tc| {
            #[cfg(feature = "rsa")]
            {
                let rsa = signing.signer.rsa().ok_or(ViolationError::NotApplicable)?;
                let hashes = [Hash::Sha256, Hash::Sha384, Hash::Sha512];
                let hash = hashes[usize::try_from(integers(0..=2).draw(tc)?).unwrap_or(0)];
                let other = hashes[(hashes.iter().position(|h| *h == hash).unwrap_or(0) + 1) % 3];
                // The salt of the signature is the digest length, the
                // hash of the mask the hash of the message.
                let (mask, salt) = match integers(0..=2).draw(tc)? {
                    0 => (hash, 0),
                    1 => (other, hash.digest_len()),
                    _ => (other, 0),
                };
                let signer = rsa.clone().with_algorithm(SignatureAlgorithm::RsaPss(hash));
                restate(certificate, signing, pss_with(hash, mask, salt), &signer)?;
                outer_algorithm(certificate)?
                    .content_labels
                    .push(certificate::PSS_PARAMS_MISMATCH);
                Ok(())
            }
            #[cfg(not(feature = "rsa"))]
            {
                let _ = (certificate, signing, tc);
                Err(ViolationError::NotApplicable)
            }
        },
    ),
    keyed(
        certificate::ECDSA_HASH_MISMATCH,
        KeyFamily::Ecdsa,
        |certificate, signing, tc| {
            #[cfg(feature = "ec")]
            {
                let ecdsa = signing
                    .signer
                    .ecdsa()
                    .ok_or(ViolationError::NotApplicable)?;
                let others: Vec<Hash> = [Hash::Sha256, Hash::Sha384, Hash::Sha512]
                    .into_iter()
                    .filter(|h| *h != ecdsa.hash())
                    .collect();
                let at = usize::try_from(integers(0..=1).draw(tc)?).unwrap_or(0);
                let hash = *others.get(at).ok_or(ViolationError::NotApplicable)?;
                let signer = ecdsa.clone().with_hash(hash);
                restate(certificate, signing, signer.signature_algorithm(), &signer)?;
                outer_algorithm(certificate)?
                    .content_labels
                    .push(certificate::ECDSA_HASH_MISMATCH);
                Ok(())
            }
            #[cfg(not(feature = "ec"))]
            {
                let _ = (certificate, signing, tc);
                Err(ViolationError::NotApplicable)
            }
        },
    ),
    // The value of the signature, edited after signing.
    keyed(
        signature_form::ECDSA_NON_MINIMAL,
        KeyFamily::Ecdsa,
        signature_form::ecdsa_non_minimal,
    ),
    keyed(
        signature_form::ECDSA_NEGATIVE,
        KeyFamily::Ecdsa,
        signature_form::ecdsa_negative,
    ),
    keyed(
        signature_form::ECDSA_ZERO,
        KeyFamily::Ecdsa,
        signature_form::ecdsa_zero,
    ),
    keyed(
        signature_form::ECDSA_OUT_OF_RANGE,
        KeyFamily::Ecdsa,
        signature_form::ecdsa_out_of_range,
    ),
    keyed(
        signature_form::ECDSA_BER,
        KeyFamily::Ecdsa,
        signature_form::ecdsa_ber,
    ),
    keyed(
        signature_form::ECDSA_TRAILING,
        KeyFamily::Ecdsa,
        signature_form::ecdsa_trailing,
    ),
    keyed(
        signature_form::RSA_LENGTH,
        KeyFamily::Rsa,
        signature_form::rsa_length,
    ),
    // How the subject's key is written in its SubjectPublicKeyInfo.
    keyed_subject(
        spki_form::EC_HYBRID,
        SubjectKey::Ecdsa,
        spki_form::ec_hybrid,
    ),
    keyed_subject(
        spki_form::EC_OFF_CURVE,
        SubjectKey::Ecdsa,
        spki_form::ec_off_curve,
    ),
    keyed_subject(
        spki_form::EC_INFINITY,
        SubjectKey::Ecdsa,
        spki_form::ec_infinity,
    ),
    keyed_subject(
        spki_form::EC_BAD_LENGTH,
        SubjectKey::Ecdsa,
        spki_form::ec_bad_length,
    ),
    keyed_subject(
        spki_form::EC_SPECIFIED_CURVE,
        SubjectKey::Ecdsa,
        spki_form::ec_specified_curve,
    ),
    keyed_subject(
        spki_form::EC_IMPLICIT_CURVE,
        SubjectKey::Ecdsa,
        spki_form::ec_implicit_curve,
    ),
    keyed_subject(
        spki_form::RSA_NEGATIVE_MODULUS,
        SubjectKey::Rsa,
        spki_form::rsa_negative_modulus,
    ),
    keyed_subject(
        spki_form::RSA_PADDED_MODULUS,
        SubjectKey::Rsa,
        spki_form::rsa_padded_modulus,
    ),
    keyed_subject(
        spki_form::RSA_EVEN_EXPONENT,
        SubjectKey::Rsa,
        spki_form::rsa_even_exponent,
    ),
    keyed_subject(
        spki_form::RSA_EXPONENT_ONE,
        SubjectKey::Rsa,
        spki_form::rsa_exponent_one,
    ),
    keyed_subject(
        spki_form::ED25519_BAD_LENGTH,
        SubjectKey::Ed25519,
        spki_form::ed25519_bad_length,
    ),
    keyed_subject(
        spki_form::ML_DSA_BAD_LENGTH,
        SubjectKey::MlDsa,
        spki_form::ml_dsa_bad_length,
    ),
    parts(
        extensions::PATHLEN_NEGATIVE,
        Scope::Extension(oid::BASIC_CONSTRAINTS),
        |p, tc| path_len(p, BasicConstraintsViolation::PathLenNegative, tc),
    ),
    parts(name::EMPTY_SUBJECT_CA, TBS, |p, _| {
        ca(p, None, true)?;
        p.tbs.subject = Name::default().to_node();
        restore_aki(p)?;
        // An empty subject needs a critical subjectAltName, so that the
        // CA is the only rule the certificate breaks.
        set(p, &names_of(vec![GeneralName::dns("a")]).to_extension(true))
    }),
    parts(name::COUNTRY_SYNTAX, TBS, |p, tc| {
        // One or three letters, a UTF8String, nothing. Two characters that
        // are not both letters, such as "U1", are a PrintableString of the
        // right size and break no rule of 4.1.2.6 or A.1.
        let (string_type, value) = match integers(0..=3).draw(tc)? {
            0 => (StringType::Printable, "U"),
            1 => (StringType::Printable, "USA"),
            2 => (StringType::Utf8, "US"),
            _ => (StringType::Printable, ""),
        };
        let country = Attribute::with_type(oid::COUNTRY_NAME, string_type, value);
        subject_with(p, tc, country, &[name::COUNTRY_SYNTAX])
    }),
    parts(name::PRINTABLE_OUTSIDE_ALPHABET, TBS, |p, tc| {
        // The characters a CA lets through most often: the at sign (an
        // email address), the underscore, the asterisk (a wildcard) and the
        // ampersand, and the two octets of a non-ASCII character.
        let outside = ["@", "_", "*", "&", "\u{e9}"];
        let at = usize::try_from(integers(0..=4).draw(tc)?)
            .map_err(|_| ViolationError::NotApplicable)?;
        let value = format!(
            "a{}b",
            outside.get(at).ok_or(ViolationError::NotApplicable)?
        );
        let name = Attribute::with_type(oid::COMMON_NAME, StringType::Printable, &value);
        let labels = [
            name::PRINTABLE_OUTSIDE_ALPHABET,
            StringDeviation::OutsideAlphabet.label(),
        ];
        subject_with(p, tc, name, &labels)
    }),
    parts(name::EMAIL_WITHOUT_RFC822_NAME, TBS, |p, tc| {
        let email = Attribute::new(oid::EMAIL_ADDRESS, "a@example.com");
        remove(p, oid::SUBJECT_ALT_NAME);
        subject_with(p, tc, email, &[])
    }),
    parts(
        alt_name::EMPTY_GENERAL_NAME,
        Scope::Extension(oid::SUBJECT_ALT_NAME),
        |p, tc| {
            let (name, labels) = match integers(0..=3).draw(tc)? {
                0 => (GeneralName::Dns(Vec::new()), vec![]),
                1 => (GeneralName::Rfc822(Vec::new()), vec![]),
                // The empty string is a relative reference too.
                2 => (GeneralName::Uri(Vec::new()), vec![alt_name::URI_RELATIVE]),
                _ => (GeneralName::Directory(Name::default()), vec![]),
            };
            let labels = [&[alt_name::EMPTY_GENERAL_NAME][..], &labels].concat();
            alt_name_with(p, name, &labels)
        },
    ),
    parts(
        alt_name::DNS_SPACE,
        Scope::Extension(oid::SUBJECT_ALT_NAME),
        |p, _| alt_name_with(p, GeneralName::Dns(b" ".to_vec()), &[alt_name::DNS_SPACE]),
    ),
    parts(
        alt_name::URI_RELATIVE,
        Scope::Extension(oid::SUBJECT_ALT_NAME),
        |p, tc| {
            let uri = match integers(0..=3).draw(tc)? {
                0 => "a/b",
                1 => "../a",
                2 => "//example.com/a",
                _ => "example.com/a",
            };
            alt_name_with(p, GeneralName::uri(uri), &[alt_name::URI_RELATIVE])
        },
    ),
    parts(certificate::UNKNOWN_VERSION, TBS, |p, tc| {
        p.tbs.version = Version::Other(integer_u64(integers(3..=300).draw(tc)?));
        Ok(())
    }),
    parts(serial::SIGN_OCTET_AT_LIMIT, TBS, |p, tc| {
        p.tbs.serial = SerialViolation::SignOctetAtLimit.apply(&serials().draw(tc)?);
        Ok(())
    }),
    parts(time::VALIDITY_REVERSED, TBS, |p, _| {
        let (before, after) = (validity_bound(p, 0), validity_bound(p, 1));
        let reversed = before
            .zip(after)
            .is_some_and(|(b, a)| instant(&b) < instant(&a));
        let Body::Constructed(children) = &mut p.tbs.validity.body else {
            return Err(ViolationError::NotApplicable);
        };
        // Swapping the two times of an ordered validity reverses it as read.
        if !reversed || children.len() != 2 {
            return Err(ViolationError::NotApplicable);
        }
        children.swap(0, 1);
        p.tbs.validity.content_labels.push(time::VALIDITY_REVERSED);
        Ok(())
    }),
    keyed(
        certificate::RSA_NULL_ABSENT,
        KeyFamily::Rsa,
        |certificate, signing, _| {
            #[cfg(feature = "rsa")]
            {
                let rsa = signing.signer.rsa().ok_or(ViolationError::NotApplicable)?;
                // PKCS #1 v1.5 whatever the key was drawn to sign with, so
                // that the identifier is the one the NULL belongs to.
                let signer = rsa
                    .clone()
                    .with_algorithm(SignatureAlgorithm::RsaPkcs1(Hash::Sha256));
                let algorithm = sequence(vec![oid_node(oid::SHA256_WITH_RSA)]);
                restate(certificate, signing, algorithm, &signer)?;
                outer_algorithm(certificate)?
                    .content_labels
                    .push(certificate::RSA_NULL_ABSENT);
                Ok(())
            }
            #[cfg(not(feature = "rsa"))]
            {
                let _ = (certificate, signing);
                Err(ViolationError::NotApplicable)
            }
        },
    ),
    keyed(
        certificate::ECDSA_PARAMS_PRESENT,
        KeyFamily::Ecdsa,
        |certificate, signing, _| {
            params_present(certificate, signing, certificate::ECDSA_PARAMS_PRESENT)
        },
    ),
    keyed(
        certificate::EDDSA_PARAMS_PRESENT,
        KeyFamily::Ed25519,
        |certificate, signing, _| {
            params_present(certificate, signing, certificate::EDDSA_PARAMS_PRESENT)
        },
    ),
    keyed(
        certificate::ML_DSA_PARAMS_PRESENT,
        KeyFamily::MlDsa,
        |certificate, signing, _| {
            params_present(certificate, signing, certificate::ML_DSA_PARAMS_PRESENT)
        },
    ),
    // The signer's own identifier omits the trailer, and the two are
    // compared as bytes, so this entry also carries
    // `pki.signature.algorithm-not-signer`.
    keyed(
        certificate::PSS_DEFAULT_EXPLICIT,
        KeyFamily::Rsa,
        |certificate, signing, tc| {
            #[cfg(feature = "rsa")]
            {
                let rsa = signing.signer.rsa().ok_or(ViolationError::NotApplicable)?;
                let hashes = [Hash::Sha256, Hash::Sha384, Hash::Sha512];
                let at = usize::try_from(integers(0..=2).draw(tc)?).unwrap_or(0);
                let hash = *hashes.get(at).ok_or(ViolationError::NotApplicable)?;
                let signer = rsa.clone().with_algorithm(SignatureAlgorithm::RsaPss(hash));
                let algorithm = pss_with_explicit_trailer(hash, certificate::PSS_DEFAULT_EXPLICIT);
                restate(certificate, signing, algorithm, &signer)
            }
            #[cfg(not(feature = "rsa"))]
            {
                let _ = (certificate, signing, tc);
                Err(ViolationError::NotApplicable)
            }
        },
    ),
    parts(
        extensions::FRESHEST_CRL_CRITICAL,
        Scope::Extension(oid::FRESHEST_CRL),
        |p, tc| {
            let value = crl_distribution_points().draw(tc)?;
            critical(p, value.to_freshest_crl_extension())
        },
    ),
    parts(
        extensions::SUBJECT_DIRECTORY_ATTRIBUTES_CRITICAL,
        Scope::Extension(oid::SUBJECT_DIRECTORY_ATTRIBUTES),
        |p, tc| critical(p, subject_directory_attributes().draw(tc)?.to_extension()),
    ),
    parts(
        extensions::SUBJECT_INFO_ACCESS_CRITICAL,
        Scope::Extension(oid::SUBJECT_INFO_ACCESS),
        |p, tc| {
            let ca = ca_asserted(&p.tbs.extensions) == Some(true);
            critical(p, subject_info_access(ca).draw(tc)?.to_extension())
        },
    ),
    parts(
        extensions::EXT_KEY_USAGE_CRITICAL_WITH_ANY,
        Scope::Extension(oid::EXT_KEY_USAGE),
        |p, _| {
            let usage = ExtKeyUsage::new(&[oid::KP_SERVER_AUTH, oid::ANY_EXTENDED_KEY_USAGE]);
            critical(p, usage.to_extension())
        },
    ),
    parts(
        crl_dp::RELATIVE_NAME,
        Scope::Extension(oid::CRL_DISTRIBUTION_POINTS),
        |p, tc| {
            let rdn = plain_names()
                .draw(tc)?
                .0
                .into_iter()
                .next()
                .ok_or(ViolationError::NotApplicable)?;
            let point = DistributionPoint {
                name: Some(DistributionPointName::RelativeToIssuer(rdn)),
                reasons: None,
                crl_issuer: None,
            };
            let value = CrlDistributionPoints {
                points: vec![point],
            };
            set(p, &value.to_extension())
        },
    ),
    parts(
        crl_dp::REASONS_PRESENT,
        Scope::Extension(oid::CRL_DISTRIBUTION_POINTS),
        |p, tc| {
            // The points drawn have no reasons, so one of them covers the
            // certificate for all reasons and only the segmenting is left.
            let mut value = crl_distribution_points().draw(tc)?;
            let bits = u16::try_from(integers(1..=255).draw(tc)?).map_err(|_| Stop::Invalid)?;
            value.points.push(DistributionPoint {
                name: Some(DistributionPointName::Full(vec![http_uri().draw(tc)?])),
                reasons: Some(ReasonFlags::from_bits(bits << 1)),
                crl_issuer: None,
            });
            set(p, &value.to_extension())
        },
    ),
];

/// The signature algorithm of the signer with a NULL for parameters, in
/// the `signature` of the TBS and in `signatureAlgorithm`, the certificate
/// signed again, which `label` is on. A NULL is read as absent when an
/// identifier is compared with the signer's, so no other label comes with
/// it.
fn params_present(
    certificate: &mut Node,
    signing: &mut Signing<'_>,
    label: Label,
) -> Result<(), ViolationError> {
    let signer = signing.signer;
    let mut algorithm = signer.signature_algorithm();
    let Body::Constructed(children) = &mut algorithm.body else {
        return Err(ViolationError::NotApplicable);
    };
    children.push(null());
    restate(certificate, signing, algorithm, signer)?;
    outer_algorithm(certificate)?.content_labels.push(label);
    Ok(())
}

/// A subjectAltName of `name` alone, which carries `labels`.
fn alt_name_with(
    parts: &mut CertParts,
    name: GeneralName,
    labels: &[Label],
) -> Result<(), ViolationError> {
    set(
        parts,
        &names_of(vec![name]).to_extension_with_labels(0, labels)?,
    )
}

/// The subject of the parts replaced by a name of the generator with
/// `attribute` first, whose value carries `labels`.
fn subject_with(
    parts: &mut CertParts,
    tc: &mut TestCase,
    attribute: Attribute,
    labels: &[Label],
) -> Result<(), ViolationError> {
    let mut name = super::generate::plain_names().draw(tc)?;
    name.0.insert(0, Rdn::single(attribute));
    parts.tbs.subject = name.to_node_with_labels(0, labels)?;
    restore_aki(parts)
}

/// A CA that may carry a path length, which `violation` breaks: critical
/// basicConstraints, a subjectKeyIdentifier and a keyUsage with keyCertSign,
/// without which the path length would break another rule.
fn path_len(
    parts: &mut CertParts,
    violation: BasicConstraintsViolation,
    tc: &mut TestCase,
) -> Result<(), ViolationError> {
    ca(parts, None, true)?;
    let usage = KeyUsage::DIGITAL_SIGNATURE | KeyUsage::KEY_CERT_SIGN;
    set(parts, &Extension::new(oid::KEY_USAGE, true, usage.value()))?;
    let value = BasicConstraints::ca(Some(integers(0..=127).draw(tc)?));
    set_node(parts, oid::BASIC_CONSTRAINTS, violation.apply(&value)?);
    Ok(())
}

/// A CA with one permitted subtree of `base`, changed by `change`.
fn subtree(
    parts: &mut CertParts,
    change: impl FnOnce(&mut GeneralSubtree),
    base: GeneralName,
) -> Result<(), ViolationError> {
    ca(parts, None, true)?;
    let mut subtree = GeneralSubtree::new(base);
    change(&mut subtree);
    set(parts, &constraints_of(subtree).to_extension())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    /// The ids of the labels defined in the source of this directory.
    fn defined_ids() -> BTreeSet<String> {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/src/pki");
        let mut ids = BTreeSet::new();
        for entry in std::fs::read_dir(dir).expect("the source directory") {
            let path = entry.expect("an entry").path();
            if path.extension().is_none_or(|e| e != "rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("a source file");
            for line in text.lines() {
                if let Some(rest) = line.trim().strip_prefix("id: \"pki.")
                    && let Some(id) = rest.split('"').next()
                {
                    assert!(ids.insert(format!("pki.{id}")), "{id} is defined twice");
                }
            }
        }
        ids
    }

    #[test]
    fn every_pki_label_is_in_the_catalog_or_excluded_with_a_reason() {
        let defined = defined_ids();
        assert!(defined.len() > 50, "found only {}", defined.len());
        let cataloged: Vec<&str> = catalog()
            .iter()
            .map(|e| e.label.id)
            .chain(crate::pki::encoding::LABELS.iter().map(|l| l.id))
            .collect();
        let unique: BTreeSet<&str> = cataloged.iter().copied().collect();
        assert_eq!(unique.len(), cataloged.len(), "a label has two entries");
        let excluded: BTreeSet<&str> = EXCLUDED.iter().map(|(id, _)| *id).collect();
        assert!(EXCLUDED.iter().all(|(_, reason)| !reason.is_empty()));
        for id in &defined {
            assert!(
                unique.contains(id.as_str()) != excluded.contains(id.as_str()),
                "{id} must be in the catalog or on the exclusion list, not both or neither"
            );
        }
        for id in unique.iter().chain(&excluded) {
            assert!(defined.contains(*id), "{id} is not a label");
        }
    }

    #[test]
    fn entries_have_the_scope_their_label_says() {
        for entry in catalog() {
            let signature = matches!(entry.apply, Apply::Signed(_));
            assert_eq!(
                entry.applies_to == Scope::Certificate,
                signature,
                "{}",
                entry.label.id
            );
            if entry.label.id.starts_with("pki.signature.") {
                assert!(signature, "{}", entry.label.id);
            }
            assert!(!entry.label.clause.is_empty(), "{}", entry.label.id);
        }
    }

    #[cfg(feature = "ed25519")]
    #[test]
    fn restoring_the_aki_looks_at_the_keys_as_well_as_the_names() {
        use crate::engine::Budget;
        use crate::pki::generate::tbs_parts;

        let pool = KeyPool::new(1);
        let kind = KeyKind::Ed25519;
        let has_aki = |parts: &CertParts| {
            parts
                .tbs
                .extensions
                .iter()
                .any(|e| extension_flags(e, oid::AUTHORITY_KEY_IDENTIFIER).is_some())
        };
        let mut tc = TestCase::random(1, Budget::default());
        // Key 0 signs for key 1, under the name of the subject.
        let mut parts = tbs_parts(&pool, kind, (kind, 0))
            .draw(&mut tc)
            .expect("draws");
        let subject = pool
            .signer(kind, 1)
            .expect("a key")
            .subject_public_key_info();
        parts.subject_index = 1;
        parts.tbs.spki = subject;
        parts.tbs.issuer = parts.tbs.subject.clone();
        remove(&mut parts, oid::AUTHORITY_KEY_IDENTIFIER);
        assert!(!self_signed(&parts));
        restore_aki(&mut parts).expect("restores");
        assert!(has_aki(&parts), "another key signed it");
        // With its own key it is self-signed and needs none.
        parts.issuer_spki = parts.tbs.spki.clone();
        remove(&mut parts, oid::AUTHORITY_KEY_IDENTIFIER);
        assert!(self_signed(&parts));
        restore_aki(&mut parts).expect("restores");
        assert!(!has_aki(&parts));
        // Making it not self-signed changes the name only if it was.
        not_self_issued(&mut parts);
        assert_ne!(parts.tbs.subject, parts.tbs.issuer);
    }

    #[cfg(any(feature = "ed25519", feature = "rsa", feature = "ec"))]
    /// Builds every entry that fits `kind` on 40 seeds and checks that the
    /// label follows from the tree and the bytes read back.
    fn every_entry_applies_to(kind: KeyKind) {
        use crate::asn1::{Limits, collect_labels, parse};
        use crate::engine::Budget;
        use crate::pki::generate::tbs_parts;
        use crate::pki::keys::key_indices;

        let pool = KeyPool::new(1);
        for entry in catalog().iter().filter(|e| e.fits(kind, kind)) {
            let mut built = 0;
            for seed in 0..40 {
                let mut tc = TestCase::random(seed, Budget::default());
                let issuer = key_indices().draw(&mut tc).expect("draws");
                let parts = tbs_parts(&pool, kind, (kind, issuer))
                    .draw(&mut tc)
                    .expect("draws");
                let Ok(certificate) = entry.build(&mut tc, &pool, kind, parts) else {
                    continue;
                };
                built += 1;
                let labels = collect_labels(&certificate);
                assert!(
                    labels.iter().any(|(_, l)| *l == entry.label),
                    "{} seed {seed}: {:?}",
                    entry.label.id,
                    labels.iter().map(|(_, l)| l.id).collect::<Vec<_>>()
                );
                let der = der(&certificate).expect("encodes");
                parse(&der, Limits::default()).expect("parses");
            }
            assert!(
                built >= 36,
                "{} built {built} of 40 for {kind:?}",
                entry.label.id
            );
        }
    }

    #[cfg(feature = "ed25519")]
    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn every_entry_applies_to_generated_parts_and_its_label_follows() {
        every_entry_applies_to(KeyKind::Ed25519);
    }

    #[cfg(feature = "rsa")]
    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn the_entries_for_rsa_keys_apply_to_an_rsa_key() {
        every_entry_applies_to(KeyKind::Rsa(2048));
    }

    #[cfg(feature = "ec")]
    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn the_entries_for_ecdsa_keys_apply_to_an_ecdsa_key() {
        every_entry_applies_to(KeyKind::Ecdsa(crate::pki::Curve::P256));
        every_entry_applies_to(KeyKind::Ecdsa(crate::pki::Curve::P384));
    }

    #[test]
    fn a_fraction_has_mostly_one_to_three_digits_and_never_a_trailing_zero() {
        use crate::engine::Budget;

        let mut digits = Vec::new();
        for seed in 0..400 {
            let mut tc = TestCase::random(seed, Budget::default());
            let nanos = fraction_nanos(&mut tc).expect("draws");
            assert!(nanos > 0 && nanos < 1_000_000_000);
            let text = format!("{nanos:09}");
            let trimmed = text.trim_end_matches('0');
            digits.push(trimmed.len());
        }
        let few = digits.iter().filter(|d| **d <= 3).count();
        assert!(
            few > 250 && few < 395,
            "{few} of 400 have 3 digits or fewer"
        );
        assert!(digits.contains(&9));
    }

    #[test]
    fn the_algorithm_entries_carry_the_label_of_the_rule_they_break() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.7
        //= type=test
        //# This field is used to carry the public key and identify the algorithm
        //# with which the key is used (e.g., RSA, DSA, or Diffie-Hellman).
        //= https://www.rfc-editor.org/rfc/rfc8017#appendix-A.2.3
        //= type=test
        //# saltLength is the octet length of the salt.  It SHALL be an
        //# integer.  For a given hashAlgorithm, the default value of
        //# saltLength is the octet length of the hash value.
        //= https://www.rfc-editor.org/rfc/rfc5480#section-4
        //= type=test
        //# It is recommended that the bits of
        //# security provided by each choice are roughly equivalent.
        let ids: Vec<&str> = catalog().iter().map(|e| e.label.id).collect();
        for id in [
            "pki.spki.algorithm-key-mismatch",
            "pki.algorithm.pss-params-mismatch",
            "pki.signature.ecdsa-hash-mismatch",
        ] {
            assert!(ids.contains(&id), "{id}");
        }
    }

    #[cfg(feature = "ed25519")]
    #[test]
    fn a_key_family_entry_does_not_apply_to_another_family() {
        use crate::engine::Budget;
        use crate::pki::generate::tbs_parts;

        let pool = KeyPool::new(1);
        let kind = KeyKind::Ed25519;
        for entry in catalog().iter().filter(|e| !e.fits(kind, kind)) {
            let mut tc = TestCase::random(1, Budget::default());
            let parts = tbs_parts(&pool, kind, (kind, 0))
                .draw(&mut tc)
                .expect("draws");
            assert!(
                entry.build(&mut tc, &pool, kind, parts).is_err(),
                "{}",
                entry.label.id
            );
        }
    }
    /// Tests of the violations of single certificates that [`catalog`] gained
    /// with `Violations::Entry`, each on the simplest key family.
    #[cfg(feature = "ed25519")]
    mod single {
        use super::*;
        use crate::asn1::{Limits, parse};
        use crate::engine::{Budget, Tail};
        use crate::pki::profile::{Case, Profile, Rfc5280, Violations};
        use crate::pki::rules::check_certificate;
        use crate::pki::tbs_view::{ca_asserted, find_extension};

        /// How many seeds a test looks through for a base case it needs.
        const SEARCH: u64 = 200;

        /// How many random cases the test of the profile looks through.
        const LIMIT: u64 = 20_000;

        /// The labels of the entries of increment 5 of milestone M16.
        const NEW: &[&str] = &[
            "pki.basic-constraints.pathlen-negative",
            "pki.name.empty-subject-ca",
            "pki.name.country-syntax",
            "pki.name.printable-outside-alphabet",
            "pki.name.email-without-rfc822-name",
            "pki.san.empty-general-name",
            "pki.san.dns-space",
            "pki.san.uri-relative",
            "pki.version.unknown",
            "pki.serial.sign-octet-at-limit",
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
            "pki.crl-dp.relative-name",
            "pki.crl-dp.reasons-present",
        ];

        pub(super) fn index_of(id: &str) -> usize {
            catalog()
                .iter()
                .position(|e| e.label.id == id)
                .unwrap_or_else(|| panic!("{id} is not in the catalog"))
        }

        /// The case of the entry `id` on `seed`, if it applies.
        pub(super) fn case_on(id: &str, seed: u64) -> Option<Case> {
            let profile =
                Rfc5280::new(KeyKind::Ed25519).with_violations(Violations::Entry(index_of(id)));
            let pool = KeyPool::new(1);
            profile
                .generate(&mut TestCase::random(seed, Budget::default()), &pool)
                .ok()
        }

        /// The case of the entry `id` that every choice shrinks to.
        pub(super) fn simplest(id: &str) -> Case {
            let profile =
                Rfc5280::new(KeyKind::Ed25519).with_violations(Violations::Entry(index_of(id)));
            let mut tc = TestCase::replay(Vec::new(), Tail::Simplest, Budget::default());
            profile
                .generate(&mut tc, &KeyPool::new(1))
                .expect("the simplest case generates")
        }

        /// The first case of the entry `id` from seed `from` on, up to
        /// [`SEARCH`] seeds, whose certificate tree satisfies `wanted`.
        pub(super) fn find(id: &str, from: u64, wanted: impl Fn(&Node) -> bool) -> Case {
            (from..from + SEARCH)
                .filter_map(|seed| case_on(id, seed))
                .find(|case| wanted(&tree(case)))
                .unwrap_or_else(|| panic!("{id}: no case of {SEARCH} seeds from {from} fits"))
        }

        /// The certificate as a reader sees its bytes.
        pub(super) fn tree(case: &Case) -> Node {
            parse(&case.der, Limits::default())
                .expect("parses")
                .to_node()
                .expect("one root")
        }

        /// Every label of the case.
        pub(super) fn claimed_all(case: &Case) -> BTreeSet<&'static str> {
            case.labels.iter().map(|(_, l)| l.id).collect()
        }

        /// The labels of the case but the one that a base subject with an
        /// emailAddress and a subjectAltName that the entry replaced by one
        /// without an rfc822Name may carry on the side.
        pub(super) fn claimed(case: &Case) -> BTreeSet<&'static str> {
            let mut labels = claimed_all(case);
            labels.remove("pki.name.email-without-rfc822-name");
            labels
        }

        /// The extensions of the certificate as read back.
        pub(super) fn extensions(tree: &Node) -> Vec<Node> {
            let tbs = match &tree.body {
                Body::Constructed(children) => children.first().expect("a TBS"),
                _ => panic!("not a certificate"),
            };
            crate::pki::tbs_view::extension_list(tbs)
                .map(<[Node]>::to_vec)
                .unwrap_or_default()
        }

        #[test]
        #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
        fn every_new_entry_is_reached_under_entry_and_under_random() {
            let fits = |id: &&str| catalog()[index_of(id)].keys.fits(KeyKind::Ed25519);
            let new: Vec<&str> = NEW.iter().copied().filter(fits).collect();
            for id in &new {
                let case = find(id, 0, |_| true);
                assert!(claimed_all(&case).contains(id), "{id}");
            }
            let profile = Rfc5280::new(KeyKind::Ed25519);
            let pool = KeyPool::new(1);
            let mut seen = BTreeSet::new();
            for seed in 0..LIMIT {
                if let Ok(case) =
                    profile.generate(&mut TestCase::random(seed, Budget::default()), &pool)
                {
                    seen.extend(claimed_all(&case));
                }
                if new.iter().all(|id| seen.contains(id)) {
                    return;
                }
            }
            let missing: Vec<_> = new.iter().filter(|id| !seen.contains(*id)).collect();
            panic!("{LIMIT} random cases never made {missing:?}");
        }

        /// The labels of the entries of increment 7 of milestone M16.
        const POLICY_ENTRIES: &[&str] = &[
            "pki.policy-mappings.any-policy",
            "pki.policy-constraints.empty",
            "pki.policy-constraints.not-critical",
            "pki.inhibit-any-policy.not-critical",
        ];

        #[test]
        #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
        fn the_policy_entries_are_reached_under_entry_and_under_random() {
            for id in POLICY_ENTRIES {
                let case = find(id, 0, |_| true);
                assert_eq!(claimed_all(&case), BTreeSet::from([*id]), "{id}");
            }
            let profile = Rfc5280::new(KeyKind::Ed25519);
            let pool = KeyPool::new(1);
            let mut seen = BTreeSet::new();
            for seed in 0..LIMIT {
                if let Ok(case) =
                    profile.generate(&mut TestCase::random(seed, Budget::default()), &pool)
                {
                    seen.extend(claimed_all(&case));
                }
                if POLICY_ENTRIES.iter().all(|id| seen.contains(id)) {
                    return;
                }
            }
            let missing: Vec<_> = POLICY_ENTRIES
                .iter()
                .filter(|id| !seen.contains(*id))
                .collect();
            panic!("{LIMIT} random cases never made {missing:?}");
        }

        /// The extension of `arcs` in the certificate of `case`, and
        /// whether it is critical.
        fn extension_of(case: &Case, arcs: &[u64]) -> (Node, bool) {
            let extensions = extensions(&tree(case));
            let (node, critical) = find_extension(&extensions, arcs).expect("the extension");
            (node.clone(), critical)
        }

        #[test]
        fn a_mapping_to_or_from_any_policy_is_in_a_critical_policy_mappings() {
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.5
            //= type=test
            //# Policies MUST NOT be mapped either to or from the
            //# special value anyPolicy (Section 4.2.1.4).
            let id = "pki.policy-mappings.any-policy";
            let case = find(id, 0, |_| true);
            assert_eq!(claimed(&case), BTreeSet::from([id]));
            let (_, critical) = extension_of(&case, oid::POLICY_MAPPINGS);
            assert!(critical);
            // The two directions are both drawn.
            let (mut from, mut to) = (false, false);
            for seed in 0..40 {
                let Some(case) = case_on(id, seed) else {
                    continue;
                };
                let (extension, _) = extension_of(&case, oid::POLICY_MAPPINGS);
                let value = crate::pki::tbs_view::value_root(&extension).expect("a value");
                let Body::Constructed(mappings) = &value.body else {
                    panic!("not a SEQUENCE");
                };
                let Body::Constructed(pair) = &mappings[0].body else {
                    panic!("not a mapping");
                };
                let any = |at: usize| matches!(&pair[at].body, Body::Primitive(o) if o == &[0x55, 0x1d, 0x20, 0x00]);
                from |= any(0);
                to |= any(1);
            }
            assert!(from && to);
        }

        #[test]
        fn a_policy_constraints_without_a_field_is_empty_and_critical() {
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.11
            //= type=test
            //# Conforming CAs MUST NOT issue certificates where policy constraints
            //# is an empty sequence.
            let id = "pki.policy-constraints.empty";
            let case = find(id, 0, |_| true);
            assert_eq!(claimed(&case), BTreeSet::from([id]));
            let (extension, critical) = extension_of(&case, oid::POLICY_CONSTRAINTS);
            assert!(critical);
            let value = crate::pki::tbs_view::value_root(&extension).expect("a value");
            assert!(matches!(&value.body, Body::Constructed(fields) if fields.is_empty()));
        }

        #[test]
        fn the_policy_extensions_the_entries_make_non_critical_are_non_critical() {
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.11
            //= type=test
            //# Conforming CAs MUST mark this extension as critical.
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.14
            //= type=test
            //# Conforming CAs MUST mark this extension as critical.
            for (id, arcs) in [
                (
                    "pki.policy-constraints.not-critical",
                    oid::POLICY_CONSTRAINTS,
                ),
                (
                    "pki.inhibit-any-policy.not-critical",
                    oid::INHIBIT_ANY_POLICY,
                ),
            ] {
                let case = find(id, 0, |_| true);
                assert_eq!(claimed(&case), BTreeSet::from([id]), "{id}");
                assert!(!extension_of(&case, arcs).1, "{id}");
            }
            // A policyConstraints with a field is not the empty one.
            let case = find("pki.policy-constraints.not-critical", 0, |_| true);
            assert!(!claimed_all(&case).contains("pki.policy-constraints.empty"));
        }

        /// The `pathLenConstraint` INTEGER of the basicConstraints of
        /// `tree` as the reader decodes it, and whether the extension is
        /// critical.
        fn path_len_of(tree: &Node) -> (Option<i128>, bool) {
            let extensions = extensions(tree);
            let (extension, critical) =
                find_extension(&extensions, oid::BASIC_CONSTRAINTS).expect("basicConstraints");
            let root = crate::pki::tbs_view::value_root(extension).expect("a value");
            let Body::Constructed(children) = &root.body else {
                panic!("not a SEQUENCE");
            };
            let length = children
                .iter()
                .find(|c| c.tag.number == 2)
                .expect("a pathLenConstraint");
            let Body::Primitive(contents) = &length.body else {
                panic!("not primitive");
            };
            (crate::asn1::decode_integer(contents).value, critical)
        }

        #[test]
        fn a_negative_path_length_is_in_a_critical_ca_that_may_have_one() {
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.9
            //= type=test
            //# Where it appears, the pathLenConstraint field
            //# MUST be greater than or equal to zero.
            let id = "pki.basic-constraints.pathlen-negative";
            let mut applied = 0;
            for seed in 0..40 {
                let Some(case) = case_on(id, seed) else {
                    continue;
                };
                applied += 1;
                assert_eq!(claimed(&case), BTreeSet::from([id]), "seed {seed}");
                let (value, critical) = path_len_of(&tree(&case));
                assert!(value.is_some_and(|v| (-128..0).contains(&v)), "{value:?}");
                assert!(critical);
            }
            assert!(applied >= 30, "{applied} of 40");
            assert_eq!(path_len_of(&tree(&simplest(id))).0, Some(-1));
        }

        #[test]
        fn a_ca_with_an_empty_subject_is_found_from_the_tree_and_has_a_critical_san() {
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.6
            //= type=test
            //# TRUE), then the subject field MUST be populated with a non-empty
            //# distinguished name matching the contents of the issuer field (Section
            //# 4.1.2.4) in all certificates issued by the subject CA.
            let id = "pki.name.empty-subject-ca";
            let case = find(id, 0, |_| true);
            assert_eq!(claimed(&case), BTreeSet::from([id]));
            let tree = tree(&case);
            let found: BTreeSet<&str> = check_certificate(&tree).iter().map(|l| l.id).collect();
            assert_eq!(found, BTreeSet::from([id]));
            let extensions = extensions(&tree);
            let (_, critical) = find_extension(&extensions, oid::SUBJECT_ALT_NAME).expect("a SAN");
            assert!(critical);
            assert_eq!(ca_asserted(&extensions), Some(true));
        }

        /// The type tag, contents and attribute type of the first attribute
        /// of the subject of `tree`.
        fn first_subject_attribute(tree: &Node) -> (Vec<u8>, u32, Vec<u8>) {
            let Body::Constructed(parts) = &tree.body else {
                panic!("not a certificate");
            };
            let tbs = parts.first().expect("a TBS");
            let subject = crate::pki::tbs_view::fields(tbs).expect("fields").subject;
            let Body::Constructed(children) = &tbs.body else {
                panic!("not a TBS");
            };
            let Body::Constructed(rdns) = &children.get(subject).expect("subject").body else {
                panic!("not a name");
            };
            let Body::Constructed(attributes) = &rdns.first().expect("an RDN").body else {
                panic!("not an RDN");
            };
            let Body::Constructed(pair) = &attributes.first().expect("an attribute").body else {
                panic!("not an attribute");
            };
            let (Body::Primitive(oid), Body::Primitive(value)) = (&pair[0].body, &pair[1].body)
            else {
                panic!("not primitive");
            };
            (oid.clone(), pair[1].tag.number, value.clone())
        }

        #[test]
        fn a_country_that_is_not_two_printable_letters_comes_first_in_the_subject() {
            //= https://www.rfc-editor.org/rfc/rfc5280#appendix-A.1
            //= type=test
            //# X520countryName ::=     PrintableString (SIZE (2))
            let id = "pki.name.country-syntax";
            let country = crate::asn1::oid(oid::COUNTRY_NAME);
            let Body::Primitive(country) = &country.body else {
                panic!("an OID is primitive");
            };
            let mut shapes = BTreeSet::new();
            for seed in 0..80 {
                let Some(case) = case_on(id, seed) else {
                    continue;
                };
                assert_eq!(claimed(&case), BTreeSet::from([id]), "seed {seed}");
                let (attribute, tag, value) = first_subject_attribute(&tree(&case));
                assert_eq!(&attribute, country);
                let letters = value.iter().all(u8::is_ascii_alphabetic);
                assert!(!(tag == 19 && value.len() == 2 && letters), "seed {seed}");
                shapes.insert((tag, value.len(), letters));
            }
            assert_eq!(shapes.len(), 4, "{shapes:?}");
        }

        #[test]
        fn a_printable_string_outside_its_alphabet_is_read_as_a_fact_too() {
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.6
            //= type=test
            //# When encoding attribute values of type DirectoryString, conforming
            //# CAs MUST use PrintableString or UTF8String encoding, with the
            //# following exceptions:
            //~ .duvet/specifications/itu/x680.md#41-4
            //~ type=test
            //% Table 10 lists the characters which can appear in the PrintableString type and PrintableString character abstract syntax.
            let id = "pki.name.printable-outside-alphabet";
            let printable = |b: &u8| b.is_ascii_alphanumeric() || b" '()+,-./:=?".contains(b);
            let mut outside = BTreeSet::new();
            for seed in 0..80 {
                let Some(case) = case_on(id, seed) else {
                    continue;
                };
                assert_eq!(
                    claimed(&case),
                    BTreeSet::from([id, "asn1.string.outside-alphabet"]),
                    "seed {seed}"
                );
                let (_, tag, value) = first_subject_attribute(&tree(&case));
                assert_eq!(tag, 19);
                let bad: Vec<u8> = value.iter().copied().filter(|b| !printable(b)).collect();
                assert!(!bad.is_empty(), "seed {seed}");
                outside.insert(bad);
                let parsed = parse(&case.der, Limits::default()).expect("parses");
                let facts: BTreeSet<&str> = parsed
                    .nodes()
                    .iter()
                    .flat_map(|n| n.facts.iter().map(|l| l.id))
                    .collect();
                assert!(
                    facts.contains("asn1.string.outside-alphabet"),
                    "seed {seed}"
                );
            }
            assert_eq!(outside.len(), 5, "{outside:?}");
        }

        #[test]
        fn an_email_address_attribute_comes_without_an_rfc822_name() {
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.6
            //= type=test
            //# Conforming implementations generating new certificates with
            //# electronic mail addresses MUST use the rfc822Name in the subject
            //# alternative name extension (Section 4.2.1.6) to describe such
            //# identities.
            let id = "pki.name.email-without-rfc822-name";
            let email = crate::asn1::oid(oid::EMAIL_ADDRESS);
            let Body::Primitive(email) = &email.body else {
                panic!("an OID is primitive");
            };
            let case = find(id, 0, |_| true);
            assert_eq!(claimed_all(&case), BTreeSet::from([id]));
            let tree = tree(&case);
            let found: Vec<&str> = check_certificate(&tree).iter().map(|l| l.id).collect();
            assert_eq!(found, [id]);
            let (attribute, tag, value) = first_subject_attribute(&tree);
            assert_eq!((&attribute, tag), (email, 22));
            assert!(value.contains(&b'@'));
            assert!(
                extensions(&tree)
                    .iter()
                    .all(|e| extension_flags(e, oid::SUBJECT_ALT_NAME).is_none())
            );
        }

        /// The names of the subjectAltName of `tree` as the reader decodes
        /// them: the tag number and the contents of each, the contents of a
        /// constructed one being the encoding of its children.
        fn alt_names(tree: &Node) -> Vec<(u32, Vec<u8>)> {
            let extensions = extensions(tree);
            let (extension, critical) =
                find_extension(&extensions, oid::SUBJECT_ALT_NAME).expect("a subjectAltName");
            assert!(!critical);
            let root = crate::pki::tbs_view::value_root(extension).expect("a value");
            let Body::Constructed(names) = &root.body else {
                panic!("not a SEQUENCE");
            };
            names
                .iter()
                .map(|name| {
                    let contents = match &name.body {
                        Body::Primitive(contents) => contents.clone(),
                        _ => crate::pki::tbs_view::der(name).expect("encodes"),
                    };
                    (name.tag.number, contents)
                })
                .collect()
        }

        #[test]
        fn an_empty_general_name_is_the_only_name_and_has_no_contents() {
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
            //= type=test
            //# Unlike the subject field, conforming CAs MUST
            //# NOT issue certificates with subjectAltNames containing empty
            //# GeneralName fields.
            let id = "pki.san.empty-general-name";
            let mut tags = BTreeSet::new();
            for seed in 0..80 {
                let Some(case) = case_on(id, seed) else {
                    continue;
                };
                let [(tag, contents)] = alt_names(&tree(&case)).try_into().expect("one name");
                // An empty URI is a relative reference as well.
                let mut want = BTreeSet::from([id]);
                if tag == 6 {
                    want.insert("pki.san.uri-relative");
                }
                assert_eq!(claimed(&case), want, "seed {seed}");
                // A directoryName holds its empty Name, `30 00`, in `[4]`.
                assert!(
                    contents.is_empty() || (tag == 4 && contents == [0xa4, 0x02, 0x30, 0x00]),
                    "seed {seed}"
                );
                tags.insert(tag);
            }
            assert_eq!(tags, BTreeSet::from([1, 2, 4, 6]));
        }

        #[test]
        fn a_dns_name_of_one_space_is_the_only_name() {
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
            //= type=test
            //# addition, while the string " " is a legal domain name, subjectAltName
            //# extensions with a dNSName of " " MUST NOT be used.
            let id = "pki.san.dns-space";
            let case = find(id, 0, |_| true);
            assert_eq!(claimed(&case), BTreeSet::from([id]));
            assert_eq!(alt_names(&tree(&case)), [(2, b" ".to_vec())]);
        }

        #[test]
        fn a_relative_uri_has_no_scheme() {
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
            //= type=test
            //# The name MUST NOT be a relative URI, and it MUST follow the URI syntax and
            //# encoding rules specified in [RFC3986].
            let id = "pki.san.uri-relative";
            // RFC 3986 3.1: scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ).
            let has_scheme = |uri: &[u8]| {
                let end = uri.iter().position(|&b| b == b':');
                end.is_some_and(|end| {
                    let scheme = &uri[..end];
                    scheme.first().is_some_and(u8::is_ascii_alphabetic)
                        && scheme
                            .iter()
                            .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(b))
                })
            };
            let mut forms = BTreeSet::new();
            for seed in 0..80 {
                let Some(case) = case_on(id, seed) else {
                    continue;
                };
                assert_eq!(claimed(&case), BTreeSet::from([id]), "seed {seed}");
                let [(tag, uri)] = alt_names(&tree(&case)).try_into().expect("one name");
                assert_eq!(tag, 6);
                assert!(!has_scheme(&uri), "seed {seed}");
                assert!(uri.iter().all(u8::is_ascii), "seed {seed}");
                forms.insert(uri);
            }
            assert_eq!(forms.len(), 4, "{forms:?}");
        }

        /// The TBSCertificate of `tree` and its children.
        fn tbs_children(tree: &Node) -> Vec<Node> {
            let Body::Constructed(parts) = &tree.body else {
                panic!("not a certificate");
            };
            let Body::Constructed(children) = &parts.first().expect("a TBS").body else {
                panic!("not a TBS");
            };
            children.clone()
        }

        #[test]
        fn an_unknown_version_is_an_integer_above_two_and_the_check_finds_it() {
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.1
            //= type=test
            //# When
            //# extensions are used, as expected in this profile, version MUST be 3
            //# (value is 2).
            let id = "pki.version.unknown";
            let mut versions = BTreeSet::new();
            for seed in 0..40 {
                let Some(case) = case_on(id, seed) else {
                    continue;
                };
                let tree = tree(&case);
                // With extensions, a version that is not 3 is a second fault.
                let mut want = BTreeSet::from([id]);
                if !extensions(&tree).is_empty() {
                    want.insert("pki.version.not-v3-with-extensions");
                }
                assert_eq!(claimed(&case), want, "seed {seed}");
                let found: BTreeSet<&str> = check_certificate(&tree).iter().map(|l| l.id).collect();
                assert_eq!(found, want, "seed {seed}");
                let Body::Constructed(wrapper) = &tbs_children(&tree)[0].body else {
                    panic!("no version");
                };
                let Body::Primitive(version) = &wrapper[0].body else {
                    panic!("not an INTEGER");
                };
                let value = crate::asn1::decode_integer(version).value.expect("decodes");
                assert!(value >= 3, "seed {seed}");
                versions.insert(value);
            }
            assert!(versions.len() > 10);
            let simplest = tree(&simplest(id));
            let Body::Constructed(wrapper) = &tbs_children(&simplest)[0].body else {
                panic!("no version");
            };
            assert!(matches!(&wrapper[0].body, Body::Primitive(v) if v == &[0x03]));
        }

        #[test]
        fn a_serial_with_a_sign_octet_at_the_limit_has_21_octets_and_is_too_long_too() {
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.2
            //= type=test
            //# Conforming CAs MUST NOT
            //# use serialNumber values longer than 20 octets.
            let id = "pki.serial.sign-octet-at-limit";
            let mut applied = 0;
            for seed in 0..40 {
                let Some(case) = case_on(id, seed) else {
                    continue;
                };
                applied += 1;
                assert_eq!(
                    claimed(&case),
                    BTreeSet::from([id, "pki.serial.too-long"]),
                    "seed {seed}"
                );
                let children = tbs_children(&tree(&case));
                // The version, then the serial number.
                let Body::Primitive(serial) = &children[1].body else {
                    panic!("not an INTEGER");
                };
                assert_eq!(serial.len(), 21, "seed {seed}");
                assert_eq!((serial[0], serial[1] & 0x80), (0, 0x80), "seed {seed}");
            }
            assert!(applied >= 30, "{applied} of 40");
        }

        #[test]
        fn a_reversed_validity_has_the_not_before_after_the_not_after() {
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.5
            //= type=test
            //# The validity period for a certificate is the period of time from
            //# notBefore through notAfter, inclusive.
            let id = "pki.validity.reversed";
            let read = |node: &Node| {
                let Body::Primitive(contents) = &node.body else {
                    panic!("not a time");
                };
                let kind = if node.tag.number == 23 {
                    TimeKind::Utc
                } else {
                    TimeKind::Generalized
                };
                let mut civil = decode_time(contents, kind).fields.expect("a time").time;
                if kind == TimeKind::Utc {
                    civil.year += if civil.year >= 50 { 1900 } else { 2000 };
                }
                instant(&civil)
            };
            let mut cases = 0;
            for seed in 0..40 {
                let Some(case) = case_on(id, seed) else {
                    continue;
                };
                cases += 1;
                assert_eq!(claimed(&case), BTreeSet::from([id]), "seed {seed}");
                let children = tbs_children(&tree(&case));
                // The version, serial, algorithm and issuer, then the validity.
                let Body::Constructed(times) = &children[4].body else {
                    panic!("not a validity");
                };
                assert!(read(&times[0]) > read(&times[1]), "seed {seed}");
            }
            assert!(cases >= 36, "{cases} of 40");
        }

        /// The `signature` of the TBS and the `signatureAlgorithm` of the
        /// certificate `tree`.
        fn algorithms(tree: &Node) -> (Node, Node) {
            let Body::Constructed(parts) = &tree.body else {
                panic!("not a certificate");
            };
            (tbs_children(tree)[2].clone(), parts[1].clone())
        }

        /// The tag numbers and contents of what follows the OID in an
        /// AlgorithmIdentifier.
        fn parameters(algorithm: &Node) -> Vec<(u32, Vec<u8>)> {
            let Body::Constructed(children) = &algorithm.body else {
                panic!("not an AlgorithmIdentifier");
            };
            children[1..]
                .iter()
                .map(|c| (c.tag.number, crate::pki::tbs_view::der(c).expect("encodes")))
                .collect()
        }

        /// Whether the signature value of `tree` is what `signer` makes of
        /// the TBS octets that `case` has.
        fn signed_over_the_emitted_bytes(tree: &Node, signer: &dyn Signer) -> bool {
            let Body::Constructed(parts) = &tree.body else {
                panic!("not a certificate");
            };
            let tbs = crate::pki::tbs_view::der(&parts[0]).expect("encodes");
            let Body::Primitive(value) = &parts[2].body else {
                panic!("not a BIT STRING");
            };
            signer.sign(&tbs).expect("signs") == value[1..]
        }

        /// The case of `id` for keys of `kind` on seed `seed`.
        fn case_with(pool: &KeyPool, kind: KeyKind, id: &str, seed: u64) -> Option<Case> {
            let profile = Rfc5280::new(kind).with_violations(Violations::Entry(index_of(id)));
            profile
                .generate(&mut TestCase::random(seed, Budget::default()), pool)
                .ok()
        }

        /// Cases of `id` for keys of `kind` whose algorithm identifiers,
        /// in the TBS and in the certificate, have exactly `NULL` as
        /// parameters, the certificate signed over the bytes it has by the
        /// issuer key.
        fn assert_null_parameters(kind: KeyKind, id: &str) {
            let pool = KeyPool::new(1);
            let mut cases = 0;
            for seed in 0..20 {
                let Some(case) = case_with(&pool, kind, id, seed) else {
                    continue;
                };
                cases += 1;
                assert_eq!(claimed(&case), BTreeSet::from([id]), "seed {seed}");
                let tree = tree(&case);
                let (field, outer) = algorithms(&tree);
                assert_eq!(parameters(&outer), [(5, vec![0x05, 0x00])], "seed {seed}");
                assert_eq!(parameters(&field), parameters(&outer), "seed {seed}");
                let signer = pool.signer(case.issuer.0, case.issuer.1).expect("a key");
                assert!(signed_over_the_emitted_bytes(&tree, signer), "seed {seed}");
            }
            assert!(cases >= 18, "{cases} of 20");
        }

        #[test]
        fn an_ed25519_identifier_with_null_parameters_is_signed_over_its_bytes() {
            //= https://www.rfc-editor.org/rfc/rfc8410#section-3
            //= type=test
            //# all of the OIDs, the parameters MUST be absent.
            //= https://www.rfc-editor.org/rfc/rfc8410#section-6
            //= type=test
            //# The same algorithm identifiers are used for signatures as are used
            //# for public keys.  When used to identify signature algorithms, the
            //# parameters MUST be absent.
            assert_null_parameters(KeyKind::Ed25519, "pki.algorithm.eddsa-params-present");
        }

        #[cfg(feature = "ec")]
        #[test]
        fn an_ecdsa_identifier_with_null_parameters_is_signed_over_its_bytes() {
            //= https://www.rfc-editor.org/rfc/rfc5758#section-3.2
            //= type=test
            //# as an AlgorithmIdentifier, the encoding MUST omit the parameters
            //# field.
            assert_null_parameters(
                KeyKind::Ecdsa(crate::pki::Curve::P256),
                "pki.algorithm.ecdsa-params-present",
            );
        }

        #[cfg(feature = "ml-dsa")]
        #[test]
        fn an_ml_dsa_identifier_with_null_parameters_is_signed_over_its_bytes() {
            //= https://www.rfc-editor.org/rfc/rfc9881#section-2
            //= type=test
            //# The contents of the parameters component for each algorithm MUST be
            //# absent.
            assert_null_parameters(
                KeyKind::MlDsa(crate::pki::Level::L44),
                "pki.algorithm.ml-dsa-params-present",
            );
        }

        #[cfg(feature = "rsa")]
        #[test]
        fn an_rsa_identifier_without_parameters_is_signed_over_its_bytes() {
            //= https://www.rfc-editor.org/rfc/rfc8017#appendix-A.2.4
            //= type=test
            //# For each OID, the
            //# parameters field associated with this OID in a value of type
            //# AlgorithmIdentifier SHALL have a value of type NULL.
            let id = "pki.algorithm.rsa-null-absent";
            let kind = KeyKind::Rsa(2048);
            let pool = KeyPool::new(1);
            for seed in 0..20 {
                let case = case_with(&pool, kind, id, seed).expect("applies to every seed");
                assert_eq!(claimed(&case), BTreeSet::from([id]), "seed {seed}");
                let tree = tree(&case);
                let (field, outer) = algorithms(&tree);
                assert!(parameters(&outer).is_empty(), "seed {seed}");
                assert!(parameters(&field).is_empty(), "seed {seed}");
                let rsa = pool
                    .signer(case.issuer.0, case.issuer.1)
                    .expect("a key")
                    .rsa()
                    .expect("an RSA key")
                    .clone()
                    .with_algorithm(crate::pki::SignatureAlgorithm::RsaPkcs1(
                        crate::pki::Hash::Sha256,
                    ));
                assert!(signed_over_the_emitted_bytes(&tree, &rsa), "seed {seed}");
            }
        }

        #[cfg(feature = "rsa")]
        #[test]
        fn a_pss_identifier_with_its_default_trailer_written_out_is_labeled_in_both_places() {
            //~ .duvet/specifications/itu/x690.md#11-5
            //~ type=test
            //% The encoding of a set value or sequence value shall not include an encoding for any component value which is equal to its
            //% default value.
            //= https://www.rfc-editor.org/rfc/rfc8017#appendix-A.2.3
            //= type=test
            //# trailerField       [3] TrailerField       DEFAULT trailerFieldBC
            let id = "pki.algorithm.pss-default-explicit";
            let pool = KeyPool::new(1);
            let mut hashes = BTreeSet::new();
            for seed in 0..20 {
                let case =
                    case_with(&pool, KeyKind::Rsa(2048), id, seed).expect("applies to every seed");
                assert_eq!(
                    claimed(&case),
                    BTreeSet::from([id, "pki.signature.algorithm-not-signer"]),
                    "seed {seed}"
                );
                assert_eq!(
                    case.labels.iter().filter(|(_, l)| l.id == id).count(),
                    2,
                    "the TBS and the certificate"
                );
                let tree = tree(&case);
                let (field, outer) = algorithms(&tree);
                assert_eq!(
                    crate::pki::tbs_view::der(&field),
                    crate::pki::tbs_view::der(&outer)
                );
                let Body::Constructed(children) = &outer.body else {
                    panic!("not an AlgorithmIdentifier");
                };
                let Body::Constructed(params) = &children[1].body else {
                    panic!("not PSS parameters");
                };
                let tags: Vec<u32> = params.iter().map(|p| p.tag.number).collect();
                assert_eq!(tags, [0, 1, 2, 3]);
                let trailer = crate::pki::tbs_view::der(&params[3]).expect("encodes");
                assert_eq!(trailer, [0xa3, 0x03, 0x02, 0x01, 0x01]);
                hashes.insert(crate::pki::tbs_view::der(&params[0]));
            }
            assert_eq!(hashes.len(), 3);
        }

        /// Reads a case of `id` back and checks that its only extension of
        /// `arcs` is critical and that the labels are `id` alone, which
        /// [`check_certificate`] finds from the bytes.
        fn assert_marked_critical(id: &'static str, arcs: Arcs) {
            let case = find(id, 0, |_| true);
            assert_eq!(claimed(&case), BTreeSet::from([id]));
            let tree = tree(&case);
            let flags: Vec<bool> = extensions(&tree)
                .iter()
                .filter_map(|e| extension_flags(e, arcs))
                .collect();
            assert_eq!(flags, [true]);
            let found: Vec<&str> = check_certificate(&tree).iter().map(|l| l.id).collect();
            assert_eq!(found, [id]);
        }

        #[test]
        fn a_critical_freshest_crl_is_found_from_the_tree() {
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.15
            //= type=test
            //# The extension MUST be marked as non-critical by conforming
            //# CAs.
            assert_marked_critical("pki.freshest-crl.critical", oid::FRESHEST_CRL);
        }

        #[test]
        fn a_critical_subject_directory_attributes_is_found_from_the_tree() {
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.8
            //= type=test
            //# Conforming CAs MUST mark this extension as non-critical.
            assert_marked_critical(
                "pki.subject-directory-attributes.critical",
                oid::SUBJECT_DIRECTORY_ATTRIBUTES,
            );
        }

        #[test]
        fn a_critical_subject_info_access_is_found_from_the_tree() {
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.2.2
            //= type=test
            //# Conforming CAs MUST mark
            //# this extension as non-critical.
            assert_marked_critical("pki.subject-info-access.critical", oid::SUBJECT_INFO_ACCESS);
        }

        #[test]
        fn a_critical_ext_key_usage_with_any_purpose_is_found_from_the_tree() {
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.12
            //= type=test
            //# Conforming CAs
            //# SHOULD NOT mark this extension as critical if the anyExtendedKeyUsage
            //# KeyPurposeId is present.
            assert_marked_critical("pki.ext-key-usage.critical-with-any", oid::EXT_KEY_USAGE);
        }

        /// The points of the cRLDistributionPoints of `tree`, each as the
        /// tag numbers of its fields and whether its name is relative.
        fn crl_points(tree: &Node) -> Vec<(Vec<u32>, bool)> {
            let extensions = extensions(tree);
            let (extension, critical) =
                find_extension(&extensions, oid::CRL_DISTRIBUTION_POINTS).expect("cRLDP");
            assert!(!critical);
            let root = crate::pki::tbs_view::value_root(extension).expect("a value");
            let Body::Constructed(points) = &root.body else {
                panic!("not a SEQUENCE");
            };
            points
                .iter()
                .map(|point| {
                    let Body::Constructed(fields) = &point.body else {
                        panic!("not a SEQUENCE");
                    };
                    let relative = fields.first().is_some_and(|f| {
                        matches!(&f.body, Body::Constructed(c) if c.first().is_some_and(|n| n.tag.number == 1))
                    });
                    (fields.iter().map(|f| f.tag.number).collect(), relative)
                })
                .collect()
        }

        #[test]
        fn a_name_relative_to_the_crl_issuer_is_the_only_rule_it_breaks() {
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.13
            //= type=test
            //# Conforming CAs SHOULD NOT use
            //# nameRelativeToCRLIssuer to specify distribution point names.
            let id = "pki.crl-dp.relative-name";
            let case = find(id, 0, |_| true);
            assert_eq!(claimed(&case), BTreeSet::from([id]));
            assert_eq!(crl_points(&tree(&case)), [(vec![0], true)]);
        }

        #[test]
        fn a_point_with_reasons_comes_with_one_that_covers_them_all() {
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.13
            //= type=test
            //# This profile
            //# RECOMMENDS against segmenting CRLs by reason code.
            let id = "pki.crl-dp.reasons-present";
            let mut applied = 0;
            for seed in 0..40 {
                let Some(case) = case_on(id, seed) else {
                    continue;
                };
                applied += 1;
                assert_eq!(claimed(&case), BTreeSet::from([id]), "seed {seed}");
                let points = crl_points(&tree(&case));
                let with_reasons = points.iter().filter(|(f, _)| f.contains(&1)).count();
                assert_eq!(with_reasons, 1, "seed {seed}");
                assert!(
                    points.iter().any(|(f, _)| !f.contains(&1) && !f.is_empty()),
                    "seed {seed}: no point covers all reasons"
                );
            }
            assert!(applied >= 30, "{applied} of 40");
        }
    }
}
