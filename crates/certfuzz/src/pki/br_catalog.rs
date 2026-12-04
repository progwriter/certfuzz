// SPDX-License-Identifier: Apache-2.0
//! The violations of the Baseline Requirements: every `br.*` label that a
//! certificate can be made to carry, the profiles it applies to, and how
//! to apply it to the parts of a conforming certificate.
//!
//! This list is separate from the [`catalog`](super::catalog) of `pki.*`
//! labels because a violation of a Baseline Requirements profile needs
//! more than the parts of a certificate: the signing time of the case (for
//! the validity rules) and the profile. An entry changes the [`BrParts`]
//! and [`BrEntry::build`] signs last. Entries break one rule; a rule of RFC
//! 5280 that the same change breaks too is labeled `pki.*` by the tree, as
//! for the `pki` catalog, and the tests list those labels.
//!
//! Owns the list. Must not contain the rules that decide a label from a
//! tree ([`check_br`](super::check_br)) or the profiles that pick entries.

use super::aia::{AccessDescription, AuthorityInfoAccess};
use super::alt_name::{GeneralName, SubjectAltName};
use super::br::{BrParts, ca_name, is_rsa};
use super::br_rules::*;
use super::br_rules::{
    BrRole, DOMAIN_VALIDATED, FORBIDDEN_PURPOSES, RESERVED_POLICIES, max_leaf_validity_days,
};
use super::catalog::{opaque, remove, set};
use super::certificate::{Extension, Version, unique_id};
use super::crl_dp::{CrlDistributionPoints, DistributionPoint, DistributionPointName, ReasonFlags};
use super::extensions::{BasicConstraints, ExtKeyUsage, KeyUsage};
use super::generate::{http_uri, name_constraints, serials};
use super::key_id::{AuthorityKeyIdentifier, SubjectKeyIdentifier, key_identifier};
#[cfg(any(feature = "ed25519", feature = "rsa"))]
use super::keys::KeyKind;
use super::keys::KeyPool;
use super::name::{Attribute, Name, Rdn};
use super::oid;
use super::policies::{CertificatePolicies, PolicyInformation, PolicyQualifier, UserNotice};
use super::profile::KeyPair;
use super::serial::{Serial, SerialViolation};
use super::signer::SignedWith;
#[cfg(any(feature = "ed25519", feature = "rsa"))]
use super::signer::Signer;
use super::tbs_view::{Decoded, der, find_extension, key_usage};
use super::{ViolationError, algorithm};
use crate::asn1::{Body, Label, Node, integer_bytes};
use crate::engine::{Generator, Stop, TestCase, booleans, bytes, integers};
use std::net::Ipv6Addr;

const DAY: i64 = 86_400;

/// A change to the parts of a certificate before it is signed.
pub type BrFn = fn(&mut BrParts, &mut TestCase, &KeyPool) -> Result<(), ViolationError>;

/// A violation of the Baseline Requirements: its label, the profiles it
/// applies to, and how to apply it.
#[derive(Clone, Copy)]
pub struct BrEntry {
    /// The label the violation carries; it may carry others besides, which
    /// the rule of RFC 5280 or the other table of the same change breaks.
    pub label: Label,
    /// The profiles the entry applies to.
    pub roles: &'static [BrRole],
    /// How to apply it.
    pub apply: BrFn,
}

impl BrEntry {
    /// The certificate of `parts`, which should be conforming, with this
    /// violation, signed last by the issuer's key, and the labels the tree
    /// does not show that the parts claim.
    ///
    /// # Errors
    ///
    /// [`Stop`] if the case ends, or is rejected because the violation
    /// does not apply to these parts or the certificate cannot be built.
    #[cfg_attr(
        not(any(
            feature = "ed25519",
            feature = "ec",
            feature = "rsa",
            feature = "ml-dsa",
            feature = "dsa"
        )),
        expect(
            unreachable_code,
            unused_variables,
            reason = "without a family there is no key kind"
        )
    )]
    pub fn build(
        &self,
        tc: &mut TestCase,
        pool: &KeyPool,
        mut parts: BrParts,
    ) -> Result<(Node, Vec<Label>, KeyPair, SignedWith), Stop> {
        (self.apply)(&mut parts, tc, pool).map_err(|e| match e {
            ViolationError::Draw(stop) => stop,
            _ => tc.reject(),
        })?;
        let certificate = parts.sign(tc, pool)?;
        let signed_with = parts.signed_with(pool).map_err(|_| tc.reject())?;
        let keys = parts.keys();
        Ok((certificate, parts.claims, keys, signed_with))
    }
}

/// Labels that no entry can make, each with the reason. Every `br.*` label
/// is in [`br_catalog`] or here.
pub const BR_EXCLUDED: &[(&str, &str)] = &[
    (
        "br.key.rsa-modulus-not-multiple-of-8",
        "the key pool has no RSA key whose modulus size is not a multiple of 8",
    ),
    (
        "br.signature.ecdsa-algorithm-mismatch",
        "an ECDSA signer hashes with the hash of its curve, so a certificate signed with another hash \
         would need a signer that does not exist",
    ),
];

const ALL: &[BrRole] = &[BrRole::Root, BrRole::Intermediate, BrRole::Leaf];
const CA: &[BrRole] = &[BrRole::Root, BrRole::Intermediate];
const NOT_ROOT: &[BrRole] = &[BrRole::Intermediate, BrRole::Leaf];
const ROOT: &[BrRole] = &[BrRole::Root];
const INTERMEDIATE: &[BrRole] = &[BrRole::Intermediate];
const LEAF: &[BrRole] = &[BrRole::Leaf];

const fn entry(label: Label, roles: &'static [BrRole], apply: BrFn) -> BrEntry {
    BrEntry {
        label,
        roles,
        apply,
    }
}

/// Every violation, one entry per label that has one ([`BR_EXCLUDED`] has
/// the others).
///
/// A profile picks an index, so the order is part of the replay contract
/// of a profile and entries are added at the end.
pub fn br_catalog() -> &'static [BrEntry] {
    CATALOG
}

fn seconds(value: u64) -> Result<i64, ViolationError> {
    i64::try_from(value).map_err(|_| ViolationError::NotApplicable)
}

fn usage(b: &BrParts) -> u16 {
    match key_usage(&b.parts.tbs.extensions) {
        Decoded::Value(bits) => bits,
        _ => 0,
    }
}

/// The criticality of the extension `arcs` of the parts.
fn critical(b: &BrParts, arcs: &[u64]) -> Option<bool> {
    find_extension(&b.parts.tbs.extensions, arcs).map(|(_, critical)| critical)
}

fn has(b: &BrParts, arcs: &[u64]) -> bool {
    critical(b, arcs).is_some()
}

/// The key identifiers that depend on the keys: the subjectKeyIdentifier
/// and authorityKeyIdentifier, if the parts have them.
#[cfg(any(feature = "ed25519", feature = "rsa"))]
fn refresh_key_ids(b: &mut BrParts) -> Result<(), ViolationError> {
    if has(b, oid::SUBJECT_KEY_IDENTIFIER)
        && let Some(ski) = SubjectKeyIdentifier::from_spki(&b.parts.tbs.spki)
    {
        set(&mut b.parts, &ski.to_extension())?;
    }
    if has(b, oid::AUTHORITY_KEY_IDENTIFIER)
        && let Some(id) = key_identifier(&b.parts.issuer_spki)
    {
        set(
            &mut b.parts,
            &AuthorityKeyIdentifier::from_key_id(id).to_extension(),
        )?;
    }
    Ok(())
}

/// The subject's key becomes the key of `kind` that the case picks; a
/// root, which is its own issuer, signs with it too.
#[cfg(any(feature = "ed25519", feature = "rsa"))]
fn swap_subject_key(
    b: &mut BrParts,
    tc: &mut TestCase,
    pool: &KeyPool,
    kind: KeyKind,
) -> Result<(), ViolationError> {
    let (index, key) = pool.draw(tc, kind)?;
    b.parts.subject_index = index;
    b.parts.tbs.spki = key.subject_public_key_info();
    b.subject_kind = kind;
    if b.role == BrRole::Root {
        b.parts.issuer_index = index;
        b.parts.issuer_spki = key.subject_public_key_info();
        b.parts.tbs.signature = key.signature_algorithm();
        b.parts.issuer_algorithm = None;
        b.issuer_kind = kind;
    }
    refresh_key_ids(b)
}

/// The issuer's key becomes the key of `kind` that the case picks, and
/// signs, unless the profile is a root, whose key is its subject's.
#[cfg(any(feature = "ed25519", feature = "rsa"))]
fn swap_issuer_key(
    b: &mut BrParts,
    tc: &mut TestCase,
    pool: &KeyPool,
    kind: KeyKind,
) -> Result<(), ViolationError> {
    if b.role == BrRole::Root {
        return swap_subject_key(b, tc, pool, kind);
    }
    let (index, key) = pool.draw(tc, kind)?;
    b.parts.issuer_index = index;
    b.parts.issuer_spki = key.subject_public_key_info();
    b.parts.tbs.signature = key.signature_algorithm();
    b.parts.issuer_algorithm = None;
    b.issuer_kind = kind;
    refresh_key_ids(b)
}

fn another_allowed_algorithm(current: &Node) -> Node {
    let ecdsa = algorithm::signature_algorithm(algorithm::SignatureAlgorithm::Ecdsa(
        algorithm::Curve::P256,
    ));
    if der(current) == der(&ecdsa) {
        algorithm::signature_algorithm(algorithm::SignatureAlgorithm::RsaPkcs1(
            algorithm::Hash::Sha256,
        ))
    } else {
        ecdsa
    }
}

fn policies(b: &mut BrParts, policies: Vec<PolicyInformation>) -> Result<(), ViolationError> {
    set(
        &mut b.parts,
        &CertificatePolicies { policies }.to_extension(),
    )
}

fn one(oid: &[u64]) -> PolicyInformation {
    PolicyInformation::new(oid)
}

fn purposes(b: &mut BrParts, purposes: &[&[u64]]) -> Result<(), ViolationError> {
    set(&mut b.parts, &ExtKeyUsage::new(purposes).to_extension())
}

fn crl_points(b: &mut BrParts, points: Vec<DistributionPoint>) -> Result<(), ViolationError> {
    set(
        &mut b.parts,
        &CrlDistributionPoints { points }.to_extension(),
    )
}

fn full_name(tc: &mut TestCase) -> Result<DistributionPoint, ViolationError> {
    Ok(DistributionPoint::full_name(vec![http_uri().draw(tc)?]))
}

/// A cRLDistributionPoints extension if the parts have none, which a
/// subscriber certificate without an OCSP URL needs.
fn ensure_crl_dp(b: &mut BrParts, tc: &mut TestCase) -> Result<(), ViolationError> {
    if !has(b, oid::CRL_DISTRIBUTION_POINTS) {
        let point = full_name(tc)?;
        crl_points(b, vec![point])?;
    }
    Ok(())
}

fn ca_issuers(tc: &mut TestCase) -> Result<AccessDescription, ViolationError> {
    Ok(AccessDescription {
        method: oid::AD_CA_ISSUERS.to_vec(),
        location: http_uri().draw(tc)?,
    })
}

fn leaf_of(b: &BrParts) -> Result<super::br::LeafNames, ViolationError> {
    b.leaf.clone().ok_or(ViolationError::NotApplicable)
}

fn country(value: &str) -> Rdn {
    Rdn::single(Attribute::new(oid::COUNTRY_NAME, value))
}

fn common_name(value: &str) -> Rdn {
    Rdn::single(Attribute::new(oid::COMMON_NAME, value))
}

fn organization(value: &str) -> Rdn {
    Rdn::single(Attribute::new(oid::ORGANIZATION_NAME, value))
}

fn other_family_key(
    b: &mut BrParts,
    tc: &mut TestCase,
    pool: &KeyPool,
) -> Result<(), ViolationError> {
    #[cfg(feature = "ed25519")]
    {
        swap_subject_key(b, tc, pool, KeyKind::Ed25519)
    }
    #[cfg(not(feature = "ed25519"))]
    {
        let _ = (b, tc, pool);
        Err(ViolationError::NotApplicable)
    }
}

fn short_rsa_key(b: &mut BrParts, tc: &mut TestCase, pool: &KeyPool) -> Result<(), ViolationError> {
    #[cfg(feature = "rsa")]
    {
        swap_subject_key(b, tc, pool, KeyKind::Rsa(1024))
    }
    #[cfg(not(feature = "rsa"))]
    {
        let _ = (b, tc, pool);
        Err(ViolationError::NotApplicable)
    }
}

fn signer_of_other_family(
    b: &mut BrParts,
    tc: &mut TestCase,
    pool: &KeyPool,
) -> Result<(), ViolationError> {
    #[cfg(feature = "ed25519")]
    {
        swap_issuer_key(b, tc, pool, KeyKind::Ed25519)
    }
    #[cfg(not(feature = "ed25519"))]
    {
        let _ = (b, tc, pool);
        Err(ViolationError::NotApplicable)
    }
}

static CATALOG: &[BrEntry] = &[
    // Fields every profile has.
    entry(VERSION_NOT_V3, ALL, |b, tc, _| {
        b.parts.tbs.version = if booleans().draw(tc)? {
            Version::V1
        } else {
            Version::V2
        };
        Ok(())
    }),
    entry(SERIAL_OUT_OF_RANGE, ALL, |b, tc, _| {
        let serial = serials().draw(tc)?;
        b.parts.tbs.serial = match integers(0..=2).draw(tc)? {
            0 => SerialViolation::Zero.apply(&serial),
            1 => SerialViolation::Negative.apply(&serial),
            _ => {
                let mut magnitude = vec![1];
                magnitude.extend(bytes(20..=20).draw(tc)?);
                integer_bytes(&magnitude)
            }
        };
        Ok(())
    }),
    entry(SERIAL_LOW_ENTROPY, ALL, |b, tc, _| {
        let small = integers(1..=u64::from(u32::MAX)).draw(tc)?;
        let serial = Serial::from_magnitude(&small.to_be_bytes())
            .map_err(|_| ViolationError::NotApplicable)?;
        b.parts.tbs.serial = serial.to_node();
        Ok(())
    }),
    entry(UNIQUE_ID_PRESENT, ALL, |b, tc, _| {
        b.parts.tbs.subject_unique_id = Some(unique_id(2, &bytes(1..=8).draw(tc)?));
        Ok(())
    }),
    entry(SIGNATURE_ALGORITHM_NOT_ALLOWED, ALL, signer_of_other_family),
    entry(SIGNATURE_ALGORITHM_MISMATCH, ALL, |b, _, _| {
        b.parts.tbs.signature = another_allowed_algorithm(&b.parts.tbs.signature);
        Ok(())
    }),
    entry(KEY_ALGORITHM_NOT_ALLOWED, ALL, other_family_key),
    entry(KEY_ALGORITHM_ENCODING, ALL, |b, _, _| {
        let Body::Constructed(parts) = &mut b.parts.tbs.spki.body else {
            return Err(ViolationError::NotApplicable);
        };
        let Some(Body::Constructed(algorithm)) = parts.first_mut().map(|n| &mut n.body) else {
            return Err(ViolationError::NotApplicable);
        };
        algorithm.truncate(1);
        // A root's key is its issuer's, written the same way.
        if b.role == BrRole::Root {
            b.parts.issuer_spki = b.parts.tbs.spki.clone();
        }
        Ok(())
    }),
    entry(KEY_RSA_TOO_SMALL, ALL, short_rsa_key),
    entry(NAME_MULTI_VALUED_RDN, ALL, |b, _, _| {
        if b.role == BrRole::Leaf {
            let mut names = leaf_of(b)?;
            names.country.get_or_insert_with(|| "US".to_owned());
            let name = names.first_dns().ok_or(ViolationError::NotApplicable)?;
            names.common_name = Some(name.clone());
            let rdn = Rdn::new(vec![
                Attribute::new(oid::COUNTRY_NAME, "US"),
                Attribute::new(oid::COMMON_NAME, &name),
            ])
            .map_err(|_| ViolationError::NotApplicable)?;
            b.install_leaf(names, Some(Name(vec![rdn])))
        } else {
            let rdn = Rdn::new(vec![
                Attribute::new(oid::ORGANIZATION_NAME, "Example"),
                Attribute::new(oid::COMMON_NAME, "Example CA"),
            ])
            .map_err(|_| ViolationError::NotApplicable)?;
            b.install_ca_subject(&Name(vec![country("US"), rdn]));
            Ok(())
        }
    }),
    entry(NAME_ATTRIBUTE_ORDER, ALL, |b, _, _| {
        if b.role == BrRole::Leaf {
            let mut names = leaf_of(b)?;
            names.country.get_or_insert_with(|| "US".to_owned());
            let name = names.first_dns().ok_or(ViolationError::NotApplicable)?;
            names.common_name = Some(name.clone());
            let subject = Name(vec![common_name(&name), country("US")]);
            b.install_leaf(names, Some(subject))
        } else {
            b.install_ca_subject(&Name(vec![
                common_name("Example CA"),
                organization("Example"),
                country("US"),
            ]));
            Ok(())
        }
    }),
    entry(EXTENSION_OTHER, ALL, |b, tc, _| {
        set(&mut b.parts, &opaque(tc)?)
    }),
    entry(AKI_CONTENTS, ALL, |b, tc, _| {
        let id = key_identifier(&b.parts.issuer_spki).ok_or(ViolationError::NotApplicable)?;
        let wrong_id = b.role == BrRole::Root && booleans().draw(tc)?;
        let serial = serials().draw(tc)?;
        let value = if wrong_id {
            AuthorityKeyIdentifier::from_key_id(bytes(20..=20).draw(tc)?)
        } else {
            AuthorityKeyIdentifier {
                key_id: Some(id),
                issuer: Some(vec![GeneralName::Directory(ca_name(
                    "US",
                    "Example",
                    "Example CA",
                ))]),
                serial: Some(serial),
            }
        };
        set(&mut b.parts, &value.to_extension())
    }),
    // Both CA profiles.
    entry(CA_NOT_BEFORE_OUT_OF_RANGE, CA, |b, tc, _| {
        let signing = b.signing.unix_seconds();
        let extra = seconds(integers(0..=30 * DAY.unsigned_abs()).draw(tc)?)?;
        let last = if b.role == BrRole::Intermediate { 2 } else { 1 };
        let period = b.not_after - b.not_before;
        let (from, to) = match integers(0..=last).draw(tc)? {
            0 => (
                signing - DAY - 1 - extra,
                signing - DAY - 1 - extra + period,
            ),
            1 => (signing + 1 + extra, signing + 1 + extra + period),
            _ => (signing - DAY, signing - 3600),
        };
        b.claims.push(CA_NOT_BEFORE_OUT_OF_RANGE);
        b.set_validity(from, to)
    }),
    entry(CA_BASIC_CONSTRAINTS_INVALID, CA, |b, tc, _| {
        if booleans().draw(tc)? {
            let value = BasicConstraints::ca(None).value();
            set(
                &mut b.parts,
                &Extension::new(oid::BASIC_CONSTRAINTS, false, value),
            )
        } else {
            remove(&mut b.parts, oid::BASIC_CONSTRAINTS);
            Ok(())
        }
    }),
    entry(CA_KEY_USAGE_MISSING, CA, |b, _, _| {
        if has(b, oid::BASIC_CONSTRAINTS) {
            set(&mut b.parts, &BasicConstraints::ca(None).to_extension())?;
        }
        remove(&mut b.parts, oid::KEY_USAGE);
        Ok(())
    }),
    entry(CA_KEY_USAGE_NOT_CRITICAL, CA, |b, _, _| {
        let value = KeyUsage::from_bits(usage(b)).value();
        set(&mut b.parts, &Extension::new(oid::KEY_USAGE, false, value))
    }),
    entry(CA_KEY_USAGE_BITS, CA, |b, tc, _| {
        let bits = if booleans().draw(tc)? {
            KeyUsage::KEY_CERT_SIGN.bits()
        } else {
            usage(b) | KeyUsage::NON_REPUDIATION.bits()
        };
        set(&mut b.parts, &KeyUsage::from_bits(bits).to_extension())
    }),
    entry(CA_SKI_MISSING, CA, |b, _, _| {
        remove(&mut b.parts, oid::SUBJECT_KEY_IDENTIFIER);
        Ok(())
    }),
    entry(CA_SUBJECT_ATTRIBUTES, CA, |b, tc, _| {
        let name = if booleans().draw(tc)? {
            Name(vec![country("US"), common_name("Example CA")])
        } else {
            let unit = Rdn::single(Attribute::new(oid::ORGANIZATIONAL_UNIT_NAME, "Unit"));
            Name(vec![
                country("US"),
                organization("Example"),
                unit,
                common_name("Example CA"),
            ])
        };
        b.install_ca_subject(&name);
        Ok(())
    }),
    // Subordinate CA and subscriber certificates.
    entry(AKI_MISSING, NOT_ROOT, |b, _, _| {
        remove(&mut b.parts, oid::AUTHORITY_KEY_IDENTIFIER);
        Ok(())
    }),
    entry(POLICIES_MISSING, NOT_ROOT, |b, _, _| {
        remove(&mut b.parts, oid::CERTIFICATE_POLICIES);
        Ok(())
    }),
    entry(POLICY_ANY_POLICY, NOT_ROOT, |b, _, _| {
        policies(b, vec![one(DOMAIN_VALIDATED), one(oid::ANY_POLICY)])
    }),
    entry(POLICY_RESERVED_COUNT, NOT_ROOT, |b, _, _| {
        let second = RESERVED_POLICIES[1];
        policies(b, vec![one(DOMAIN_VALIDATED), one(second)])
    }),
    entry(POLICY_QUALIFIER_NOT_ALLOWED, NOT_ROOT, |b, _, _| {
        let qualifier = PolicyQualifier::UserNotice(UserNotice::text("notice"));
        policies(
            b,
            vec![PolicyInformation {
                policy: DOMAIN_VALIDATED.to_vec(),
                qualifiers: vec![qualifier],
            }],
        )
    }),
    entry(LEAF_POLICY_NOT_DV, LEAF, |b, _, _| {
        policies(b, vec![one(RESERVED_POLICIES[1])])
    }),
    entry(EKU_MISSING, NOT_ROOT, |b, _, _| {
        remove(&mut b.parts, oid::EXT_KEY_USAGE);
        Ok(())
    }),
    entry(EKU_SERVER_AUTH_MISSING, NOT_ROOT, |b, _, _| {
        purposes(b, &[oid::KP_CLIENT_AUTH])
    }),
    entry(EKU_FORBIDDEN_PURPOSE, NOT_ROOT, |b, tc, _| {
        let at = usize::try_from(integers(0..=5).draw(tc)?)
            .map_err(|_| ViolationError::NotApplicable)?;
        let forbidden = FORBIDDEN_PURPOSES
            .get(at)
            .ok_or(ViolationError::NotApplicable)?;
        purposes(b, &[oid::KP_SERVER_AUTH, forbidden])
    }),
    entry(EKU_OTHER_PURPOSE, NOT_ROOT, |b, _, _| {
        purposes(b, &[oid::KP_SERVER_AUTH, &[1, 3, 6, 1, 4, 1, 32473, 4]])
    }),
    entry(AIA_MISSING, NOT_ROOT, |b, tc, _| {
        remove(&mut b.parts, oid::AUTHORITY_INFO_ACCESS);
        if b.role == BrRole::Leaf {
            ensure_crl_dp(b, tc)?;
        }
        Ok(())
    }),
    entry(AIA_METHOD_NOT_ALLOWED, NOT_ROOT, |b, tc, _| {
        let repository = AccessDescription {
            method: vec![1, 3, 6, 1, 5, 5, 7, 48, 5],
            location: http_uri().draw(tc)?,
        };
        let descriptions = vec![ca_issuers(tc)?, repository];
        set(
            &mut b.parts,
            &AuthorityInfoAccess { descriptions }.to_extension(),
        )?;
        ensure_crl_dp(b, tc)
    }),
    entry(CRL_DP_MISSING, NOT_ROOT, |b, tc, _| {
        remove(&mut b.parts, oid::CRL_DISTRIBUTION_POINTS);
        if b.role == BrRole::Leaf {
            // Not short-lived, and no OCSP URL to replace the CRL.
            let descriptions = vec![ca_issuers(tc)?];
            set(
                &mut b.parts,
                &AuthorityInfoAccess { descriptions }.to_extension(),
            )?;
            let days = seconds(integers(11..=46).draw(tc)?)?;
            b.set_validity(b.not_before, b.not_before + days * DAY)?;
        }
        Ok(())
    }),
    entry(CRL_DP_REASONS_OR_ISSUER, NOT_ROOT, |b, tc, _| {
        let mut point = full_name(tc)?;
        if booleans().draw(tc)? {
            point.reasons = Some(ReasonFlags::KEY_COMPROMISE);
        } else {
            let issuer = GeneralName::Directory(ca_name("US", "Example", "Example CA"));
            point.crl_issuer = Some(vec![issuer]);
        }
        crl_points(b, vec![point])
    }),
    entry(CRL_DP_NOT_HTTP_URI, NOT_ROOT, |b, tc, _| {
        let name = if booleans().draw(tc)? {
            GeneralName::uri("https://crl.example/ca.crl")
        } else {
            GeneralName::dns("crl.example")
        };
        crl_points(
            b,
            vec![DistributionPoint {
                name: Some(DistributionPointName::Full(vec![name])),
                reasons: None,
                crl_issuer: None,
            }],
        )
    }),
    entry(CRL_DP_MULTIPLE_POINTS, NOT_ROOT, |b, tc, _| {
        let points = vec![full_name(tc)?, full_name(tc)?];
        crl_points(b, points)
    }),
    // The root profile.
    entry(ROOT_ISSUER_NOT_SUBJECT, ROOT, |b, _, _| {
        b.parts.tbs.issuer = ca_name("US", "Other", "Other CA").to_node();
        if !has(b, oid::AUTHORITY_KEY_IDENTIFIER) {
            let id = key_identifier(&b.parts.issuer_spki).ok_or(ViolationError::NotApplicable)?;
            set(
                &mut b.parts,
                &AuthorityKeyIdentifier::from_key_id(id).to_extension(),
            )?;
        }
        Ok(())
    }),
    entry(ROOT_VALIDITY_OUT_OF_RANGE, ROOT, |b, tc, _| {
        let days = if booleans().draw(tc)? {
            integers(1..=2900).draw(tc)?
        } else {
            integers(9140..=20_000).draw(tc)?
        };
        b.set_validity(b.not_before, b.not_before + seconds(days)? * DAY)
    }),
    entry(ROOT_EKU_PRESENT, ROOT, |b, _, _| {
        purposes(b, &[oid::KP_SERVER_AUTH])
    }),
    entry(ROOT_POLICIES_PRESENT, ROOT, |b, _, _| {
        policies(b, vec![one(DOMAIN_VALIDATED)])
    }),
    entry(ROOT_PATH_LEN_PRESENT, ROOT, |b, tc, _| {
        let length = integers(0..=5).draw(tc)?;
        set(
            &mut b.parts,
            &BasicConstraints::ca(Some(length)).to_extension(),
        )
    }),
    entry(ROOT_CRL_DP_PRESENT, ROOT, |b, tc, _| {
        let point = full_name(tc)?;
        crl_points(b, vec![point])
    }),
    // The subscriber profile.
    entry(LEAF_NOT_BEFORE_OUT_OF_RANGE, LEAF, |b, tc, _| {
        let signing = b.signing.unix_seconds();
        let extra = seconds(integers(0..=30 * DAY.unsigned_abs()).draw(tc)?)?;
        let period = b.not_after - b.not_before;
        // Earlier keeps the period within what the older date allows, and
        // a late start is given a short validity for the same reason.
        let (from, to) = if booleans().draw(tc)? {
            let from = signing - 2 * DAY - 1 - extra;
            (from, from + period)
        } else {
            let from = signing + 2 * DAY + 1 + extra;
            (from, from + DAY)
        };
        b.claims.push(LEAF_NOT_BEFORE_OUT_OF_RANGE);
        b.set_validity(from, to)
    }),
    entry(LEAF_VALIDITY_TOO_LONG, LEAF, |b, tc, _| {
        let signing = b.signing.unix_seconds();
        // Longer than the earliest date within 48 hours allows, which is
        // the most that the tree alone permits.
        let longest = max_leaf_validity_days(signing - 2 * DAY);
        let extra = seconds(integers(1..=100).draw(tc)?)?;
        b.set_validity(signing, signing + (longest + extra) * DAY)
    }),
    entry(LEAF_SAN_MISSING, LEAF, |b, _, _| {
        let mut names = leaf_of(b)?;
        names.common_name = None;
        names.country.get_or_insert_with(|| "US".to_owned());
        b.install_leaf(names, None)?;
        remove(&mut b.parts, oid::SUBJECT_ALT_NAME);
        Ok(())
    }),
    entry(LEAF_SAN_NO_DNS_OR_IP, LEAF, |b, _, _| {
        let mut names = leaf_of(b)?;
        names.names = vec![GeneralName::rfc822("a@example.com")];
        names.common_name = None;
        names.country.get_or_insert_with(|| "US".to_owned());
        b.install_leaf(names, None)
    }),
    entry(LEAF_SAN_OTHER_NAME_TYPE, LEAF, |b, tc, _| {
        let mut names = leaf_of(b)?;
        let extra = match integers(0..=1).draw(tc)? {
            0 => GeneralName::rfc822("a@example.com"),
            _ => GeneralName::uri("https://example.com/"),
        };
        names.names.push(extra);
        b.install_leaf(names, None)
    }),
    entry(LEAF_SAN_CRITICALITY, LEAF, |b, _, _| {
        let names = leaf_of(b)?;
        let current = critical(b, oid::SUBJECT_ALT_NAME).ok_or(ViolationError::NotApplicable)?;
        let san = SubjectAltName { names: names.names };
        set(
            &mut b.parts,
            &Extension::new(oid::SUBJECT_ALT_NAME, !current, san.value()),
        )
    }),
    entry(LEAF_SAN_DNS_NAME_MALFORMED, LEAF, |b, tc, _| {
        let mut names = leaf_of(b)?;
        let bad = match integers(0..=2).draw(tc)? {
            0 => "example.com.",
            1 => "under_score.example.com",
            _ => "a..example.com",
        };
        names.names.push(GeneralName::dns(bad));
        b.install_leaf(names, None)
    }),
    entry(LEAF_NAME_CONSTRAINTS_PRESENT, LEAF, |b, tc, _| {
        let value = name_constraints().draw(tc)?;
        set(&mut b.parts, &value.to_extension())
    }),
    entry(LEAF_KEY_USAGE_MISSING, LEAF, |b, _, _| {
        remove(&mut b.parts, oid::KEY_USAGE);
        Ok(())
    }),
    entry(LEAF_KEY_USAGE_NOT_CRITICAL, LEAF, |b, _, _| {
        let value = KeyUsage::from_bits(usage(b)).value();
        set(&mut b.parts, &Extension::new(oid::KEY_USAGE, false, value))
    }),
    entry(LEAF_KEY_USAGE_BITS, LEAF, |b, _, _| {
        let bits = usage(b) | KeyUsage::NON_REPUDIATION.bits();
        set(&mut b.parts, &KeyUsage::from_bits(bits).to_extension())
    }),
    entry(LEAF_KEY_USAGE_NOT_RECOMMENDED, LEAF, |b, tc, _| {
        let extra = if !is_rsa(b.subject_kind) {
            KeyUsage::KEY_AGREEMENT
        } else if booleans().draw(tc)? {
            KeyUsage::DATA_ENCIPHERMENT
        } else {
            KeyUsage::KEY_ENCIPHERMENT
        };
        let bits = usage(b) | extra.bits();
        set(&mut b.parts, &KeyUsage::from_bits(bits).to_extension())
    }),
    entry(LEAF_BASIC_CONSTRAINTS_INVALID, LEAF, |b, tc, _| {
        let extension = match integers(0..=2).draw(tc)? {
            0 => Extension::new(
                oid::BASIC_CONSTRAINTS,
                false,
                BasicConstraints::end_entity().value(),
            ),
            1 => Extension::new(
                oid::BASIC_CONSTRAINTS,
                true,
                BasicConstraints::ca(None).value(),
            ),
            _ => {
                let value = BasicConstraints {
                    ca: false,
                    path_len: Some(0),
                };
                Extension::new(oid::BASIC_CONSTRAINTS, true, value.value())
            }
        };
        set(&mut b.parts, &extension)
    }),
    entry(LEAF_SKI_PRESENT, LEAF, |b, _, _| {
        let ski = SubjectKeyIdentifier::from_spki(&b.parts.tbs.spki)
            .ok_or(ViolationError::NotApplicable)?;
        set(&mut b.parts, &ski.to_extension())
    }),
    entry(LEAF_SUBJECT_ATTRIBUTE_NOT_ALLOWED, LEAF, |b, _, _| {
        let names = leaf_of(b)?;
        let mut rdns = Vec::new();
        if let Some(value) = &names.country {
            rdns.push(country(value));
        }
        rdns.push(organization("Example"));
        if let Some(value) = &names.common_name {
            rdns.push(common_name(value));
        }
        b.install_leaf(names, Some(Name(rdns)))
    }),
    entry(LEAF_COMMON_NAME_NOT_IN_SAN, LEAF, |b, _, _| {
        let mut names = leaf_of(b)?;
        names.common_name = Some("not-in-san.example".to_owned());
        b.install_leaf(names, None)
    }),
    entry(LEAF_VALIDITY_NOT_RECOMMENDED, LEAF, |b, tc, _| {
        let signing = b.signing.unix_seconds();
        let longest = max_leaf_validity_days(signing - 2 * DAY);
        // The inclusive period is more than `longest - 1` days and at most
        // `longest`, so only the SHOULD NOT limit is exceeded.
        let extra = seconds(integers(0..=DAY.unsigned_abs() - 1).draw(tc)?)?;
        b.set_validity(signing, signing + (longest - 1) * DAY + extra)
    }),
    entry(LEAF_SAN_DNS_NAME_RESERVED_LDH, LEAF, |b, tc, _| {
        let mut names = leaf_of(b)?;
        let bad = match integers(0..=2).draw(tc)? {
            0 => "ab--cd.example.com",
            1 => "*.xx--yy.example.org",
            _ => "a1--b2.example.net",
        };
        names.names.push(GeneralName::dns(bad));
        b.install_leaf(names, None)
    }),
    entry(LEAF_SAN_RESERVED_IP, LEAF, |b, tc, _| {
        let mut names = leaf_of(b)?;
        let address = match integers(0..=7).draw(tc)? {
            0 => vec![10, 0, 0, 1],
            1 => vec![127, 0, 0, 1],
            2 => vec![169, 254, 1, 1],
            3 => vec![172, 16, 0, 9],
            4 => vec![192, 168, 1, 1],
            5 => vec![192, 0, 2, 7],
            6 => Ipv6Addr::LOCALHOST.octets().to_vec(),
            _ => Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1).octets().to_vec(),
        };
        names.names.push(GeneralName::Ip(address));
        b.install_leaf(names, None)
    }),
    entry(LEAF_COMMON_NAME_MULTIPLE, LEAF, |b, _, _| {
        let names = leaf_of(b)?;
        let value = names
            .common_name
            .clone()
            .or_else(|| names.first_dns())
            .ok_or(ViolationError::NotApplicable)?;
        let mut rdns = Vec::new();
        if let Some(code) = &names.country {
            rdns.push(country(code));
        }
        rdns.push(common_name(&value));
        rdns.push(common_name(&value));
        b.install_leaf(names, Some(Name(rdns)))
    }),
    // A root that ends before it starts is out of range too, so the entry is
    // for the subordinate CA only.
    entry(CA_VALIDITY_REVERSED, INTERMEDIATE, |b, tc, _| {
        let back = seconds(integers(1..=100 * DAY.unsigned_abs()).draw(tc)?)?;
        b.set_validity(b.not_before, b.not_before - back)
    }),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_br_label_is_in_the_catalog_or_excluded_with_a_reason() {
        for (label, _) in BR_LABELS {
            let listed = br_catalog().iter().any(|e| e.label.id == label.id);
            let excluded = BR_EXCLUDED.iter().any(|(id, _)| *id == label.id);
            assert!(listed != excluded, "{} listed {listed}", label.id);
        }
        for entry in br_catalog() {
            assert!(
                BR_LABELS.iter().any(|(l, _)| l.id == entry.label.id),
                "{} is not in BR_LABELS",
                entry.label.id
            );
        }
        let ids: std::collections::BTreeSet<_> = br_catalog().iter().map(|e| e.label.id).collect();
        assert_eq!(ids.len(), br_catalog().len(), "one entry per label");
    }
}
