// SPDX-License-Identifier: Apache-2.0
//! The profiles of the CA/Browser Forum Baseline Requirements (v2.3.1):
//! [`BrRoot`], [`BrIntermediate`] and [`BrLeaf`], and the parts they build
//! their certificates from.
//!
//! Each profile generates a certificate that conforms to the Baseline
//! Requirements at every level ([`BrLevel`](super::BrLevel)) and, when asked,
//! applies one violation of the [`br_catalog`](super::br_catalog). Time is
//! the case's: a signing time between 2016 and 2035 is drawn, and the
//! validity follows from it (6.3.2 has four bands of subscriber validity
//! in that range).
//!
//! The profiles are the TLS ones, domain validated: a Root CA (7.1.2.1), a
//! TLS Subordinate CA (7.1.2.6, with a policy of 7.1.2.10.5) and a
//! Subscriber certificate (7.1.2.7) whose subject has a countryName and a
//! commonName at most. Organization, individual and extended validation
//! subjects are not generated. Keys are RSA of 2048 bits and more and
//! ECDSA on P-256, P-384 and P-521; an RSA key signs with RSASSA-PKCS1-v1_5
//! and SHA-256, which is what the pool's keys do.
//!
//! The names are valid as names: a dNSName ends in one of a few real
//! top-level domains ([`TLDS`]) and a countryName is a real ISO 3166-1
//! alpha-2 code ([`COUNTRIES`]), not random letters, which are mostly not
//! delegated or assigned. The other labels are random LDH strings, which
//! the CA is not expected to have validated.
//!
//! The parts of each role come from [`generate_parts`], for a certificate
//! of its own or for one of a chain ([`BrInput::Edge`]), which fixes the
//! keys, names and validity, and the extensions that path validation reads
//! (see [`BrEdge`]).
//!
//! Owns the generation of conforming certificates, their parts for a chain
//! and the signing-time rules of the generator. Must not contain the rules
//! ([`check_br`]), the violations or the chain's graph.

use super::aia::{AccessDescription, AuthorityInfoAccess};
use super::algorithm::signature_algorithm;
use super::alt_name::{GeneralName, SubjectAltName};
use super::br_catalog::br_catalog;
use super::br_rules::{
    BrRole, DOMAIN_VALIDATED, RESERVED_POLICIES, check_br, max_leaf_validity_days,
};
use super::catalog::Built;
use super::catalog::set;
use super::certificate::Extension;
use super::crl_dp::{CrlDistributionPoints, DistributionPoint};
use super::encoding::build as build_encoded;
use super::extensions::{BasicConstraints, ExtKeyUsage, KeyUsage};
use super::generate::{CertParts, http_uri, issuer_algorithms, serials, sign_parts_node, text};
use super::key_id::{AuthorityKeyIdentifier, SubjectKeyIdentifier, key_identifier};
use super::keys::{KeyKind, KeyPool, PoolError, key_indices};
use super::name::{Attribute, Name, Rdn};
use super::oid;
use super::policies::{CertificatePolicies, PolicyInformation};
use super::profile::{
    Case, KeyPair, Picked, Profile, Violations, config_string, make_case, pick_violation,
    signing_times,
};
use super::serial::Serial;
use super::signer::{SignedWith, Signer};
use super::time::{Time, Validity};
use super::{Tbs, ViolationError};
use crate::asn1::{Label, Node};
use crate::engine::{Generator, Stop, TestCase, booleans, integers, vec};

/// The profile id of [`BrRoot`].
pub const BR_ROOT: &str = "br-root";
/// The profile id of [`BrIntermediate`].
pub const BR_INTERMEDIATE: &str = "br-intermediate";
/// The profile id of [`BrLeaf`].
pub const BR_LEAF: &str = "br-leaf";

const DAY: i64 = 86_400;
const LDH: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";

/// Why a Baseline Requirements profile cannot be built.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BrError {
    /// The key kind is not one 6.1.5 permits: RSA of at least 2048 bits
    /// and a multiple of 8, or ECDSA on P-256, P-384 or P-521. Ed25519,
    /// ML-DSA, DSA, short RSA keys and RSA with the exponent 3 are not.
    #[error("{0:?} is not a key the Baseline Requirements permit")]
    KeyKind(KeyKind),
}

/// Whether the Baseline Requirements permit keys of `kind` (6.1.5).
///
/// # Errors
///
/// [`BrError::KeyKind`] if they do not.
pub fn check_key_kind(kind: KeyKind) -> Result<(), BrError> {
    #[cfg(feature = "ec")]
    if matches!(kind, KeyKind::Ecdsa(_)) {
        return Ok(());
    }
    #[cfg(feature = "rsa")]
    if let KeyKind::Rsa(bits) = kind
        && bits >= 2048
        && bits % 8 == 0
    {
        return Ok(());
    }
    Err(BrError::KeyKind(kind))
}

pub(super) fn is_rsa(kind: KeyKind) -> bool {
    kind.name().starts_with("rsa")
}

/// The names of a subscriber certificate, from which its subject and
/// subjectAltName follow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeafNames {
    /// The subjectAltName entries; the first is a dNSName.
    pub names: Vec<GeneralName>,
    /// The countryName of the subject, if any.
    pub country: Option<String>,
    /// The commonName of the subject, if any.
    pub common_name: Option<String>,
}

impl LeafNames {
    /// The subject with the attributes in the order of 7.1.4.2.
    pub fn subject(&self) -> Name {
        let mut rdns = Vec::new();
        if let Some(country) = &self.country {
            rdns.push(Rdn::single(Attribute::new(oid::COUNTRY_NAME, country)));
        }
        if let Some(name) = &self.common_name {
            rdns.push(Rdn::single(Attribute::new(oid::COMMON_NAME, name)));
        }
        Name(rdns)
    }

    /// The text of the first dNSName, which a commonName may repeat.
    pub fn first_dns(&self) -> Option<String> {
        self.names.iter().find_map(|name| match name {
            GeneralName::Dns(octets) => Some(String::from_utf8_lossy(octets).into_owned()),
            _ => None,
        })
    }
}

/// A certificate before it is signed, with what the violations of the
/// Baseline Requirements need to know about it.
#[derive(Clone, Debug)]
pub struct BrParts {
    /// The TBSCertificate and the keys.
    pub parts: CertParts,
    /// The profile.
    pub role: BrRole,
    /// The signing time of the case.
    pub signing: Time,
    /// The kind of the subject's key.
    pub subject_kind: KeyKind,
    /// The kind of the issuer's key, which signs.
    pub issuer_kind: KeyKind,
    /// `notBefore`, in Unix seconds.
    pub not_before: i64,
    /// `notAfter`, in Unix seconds.
    pub not_after: i64,
    /// The names of a subscriber certificate.
    pub leaf: Option<LeafNames>,
    /// Labels that the tree does not show (they depend on the signing
    /// time) and the violation claims.
    pub claims: Vec<Label>,
}

impl BrParts {
    /// Sets `notBefore` and `notAfter`, in Unix seconds.
    ///
    /// # Errors
    ///
    /// [`ViolationError::NotApplicable`] if a time is outside the years a
    /// certificate can name.
    pub fn set_validity(&mut self, not_before: i64, not_after: i64) -> Result<(), ViolationError> {
        let time =
            |seconds| Time::from_unix_seconds(seconds).map_err(|_| ViolationError::NotApplicable);
        let validity = Validity {
            not_before: time(not_before)?,
            not_after: time(not_after)?,
        };
        self.parts.tbs.validity = validity.to_node();
        self.not_before = not_before;
        self.not_after = not_after;
        Ok(())
    }

    /// Makes `names` the names of a subscriber certificate: the subject is
    /// `subject` or follows from the names, and the subjectAltName is
    /// critical exactly when it is empty.
    ///
    /// # Errors
    ///
    /// [`ViolationError`] if an extension cannot be encoded.
    pub fn install_leaf(
        &mut self,
        names: LeafNames,
        subject: Option<Name>,
    ) -> Result<(), ViolationError> {
        let subject = subject.unwrap_or_else(|| names.subject());
        let san = SubjectAltName {
            names: names.names.clone(),
        };
        self.parts.tbs.subject = subject.to_node();
        set(&mut self.parts, &san.to_extension(subject.0.is_empty()))?;
        self.leaf = Some(names);
        Ok(())
    }

    /// Makes `name` the subject of a CA certificate, and the issuer of a
    /// root.
    pub fn install_ca_subject(&mut self, name: &Name) {
        self.parts.tbs.subject = name.to_node();
        if self.role == BrRole::Root {
            self.parts.tbs.issuer = name.to_node();
        }
    }

    /// Signs the parts last with the issuer's key.
    ///
    /// # Errors
    ///
    /// [`Stop`] if the key is missing or the certificate cannot be built.
    pub fn sign(&self, tc: &mut TestCase, pool: &KeyPool) -> Result<Node, Stop> {
        Ok(sign_parts_node(tc, pool, self.issuer_kind, &self.parts)?.0)
    }

    /// What [`Self::sign`] signs with.
    ///
    /// # Errors
    ///
    /// [`PoolError`] if the pool has no issuer key of the parts.
    pub fn signed_with(&self, pool: &KeyPool) -> Result<SignedWith, PoolError> {
        Ok(self
            .parts
            .issuer_signer(pool, self.issuer_kind)?
            .signed_with())
    }

    /// The subject's key and the issuer's key, each as its kind and pool
    /// index.
    pub fn keys(&self) -> KeyPair {
        (
            (self.subject_kind, self.parts.subject_index),
            (self.issuer_kind, self.parts.issuer_index),
        )
    }
}

/// Real ISO 3166-1 alpha-2 codes: 7.1.4.2.1 asks a CA to check a countryName
/// against that list, and random letters are mostly not assigned.
const COUNTRIES: &[&str] = &[
    "US", "DE", "FR", "GB", "JP", "CA", "AU", "NL", "SE", "CH", "BR", "IN", "IT", "ES", "NO",
];

/// Real top-level domains: a dNSName must end in a public suffix (3.2.2.4
/// validates the Domain Name against the Public Suffix List), and random
/// letters are mostly not delegated.
const TLDS: &[&str] = &[
    "com", "net", "org", "io", "de", "uk", "fr", "nl", "jp", "ca",
];

fn pick(list: &'static [&'static str]) -> impl Generator<&'static str> {
    move |tc: &mut TestCase| {
        let last = u64::try_from(list.len().saturating_sub(1)).map_err(|_| Stop::Invalid)?;
        let at = usize::try_from(integers(0..=last).draw(tc)?).map_err(|_| Stop::Invalid)?;
        list.get(at).copied().ok_or(Stop::Invalid)
    }
}

fn ca_names() -> impl Generator<Name> {
    |tc: &mut TestCase| {
        let country = pick(COUNTRIES).draw(tc)?;
        let organization = text(1..=12, super::generate::ALPHABET).draw(tc)?;
        let common = text(1..=12, super::generate::ALPHABET).draw(tc)?;
        Ok(ca_name(country, &organization, &common))
    }
}

/// A CA name of the attributes 7.1.2.10.2 requires, in the order of
/// 7.1.4.2.
pub fn ca_name(country: &str, organization: &str, common_name: &str) -> Name {
    Name(vec![
        Rdn::single(Attribute::new(oid::COUNTRY_NAME, country)),
        Rdn::single(Attribute::new(oid::ORGANIZATION_NAME, organization)),
        Rdn::single(Attribute::new(oid::COMMON_NAME, common_name)),
    ])
}

fn dns_names() -> impl Generator<String> {
    |tc: &mut TestCase| {
        let wildcard = booleans().draw(tc)?;
        let mut labels = vec(1..=2, text(1..=8, LDH)).draw(tc)?;
        labels.push(pick(TLDS).draw(tc)?.to_owned());
        let name = labels.join(".");
        Ok(if wildcard { format!("*.{name}") } else { name })
    }
}

/// A dNSName, an IPv4 address or an IPv6 address that is not reserved
/// (7.1.2.7.12): the first octet of an IPv4 address is 11 to 99, an IPv6
/// address is in 2606::/16.
fn san_names() -> impl Generator<GeneralName> {
    |tc: &mut TestCase| {
        let kind = integers(0..=2).draw(tc)?;
        let dns = dns_names().draw(tc)?;
        let first = integers(11..=99).draw(tc)?;
        let rest = crate::engine::bytes(14..=14).draw(tc)?;
        Ok(match kind {
            0 => GeneralName::dns(&dns),
            1 => {
                let mut octets = vec![u8::try_from(first).map_err(|_| Stop::Invalid)?];
                octets.extend(rest.get(..3).unwrap_or_default());
                GeneralName::Ip(octets)
            }
            _ => {
                let mut octets = vec![0x26, 0x06];
                octets.extend(rest);
                GeneralName::Ip(octets)
            }
        })
    }
}

fn leaf_names() -> impl Generator<LeafNames> {
    |tc: &mut TestCase| {
        let first = dns_names().draw(tc)?;
        let more = vec(0..=2, san_names()).draw(tc)?;
        let with_name = booleans().draw(tc)?;
        let with_country = booleans().draw(tc)?;
        let country = pick(COUNTRIES).draw(tc)?;
        let mut names = vec![GeneralName::dns(&first)];
        names.extend(more);
        Ok(LeafNames {
            names,
            country: with_country.then(|| country.to_owned()),
            common_name: with_name.then_some(first),
        })
    }
}

/// The longest validity period a subscriber certificate may have if it is
/// signed at `signing`, in days (the MUST NOT limit of 6.3.2; generated
/// certificates stay one day under it, at the SHOULD NOT limit).
pub fn leaf_validity_days(signing: Time) -> i64 {
    max_leaf_validity_days(signing.unix_seconds())
}

fn crl_distribution_points() -> impl Generator<CrlDistributionPoints> {
    |tc: &mut TestCase| {
        let names = vec(1..=2, http_uri()).draw(tc)?;
        Ok(CrlDistributionPoints {
            points: vec![DistributionPoint::full_name(names)],
        })
    }
}

fn authority_info_access(with_ocsp: bool) -> impl Generator<AuthorityInfoAccess> {
    move |tc: &mut TestCase| {
        let issuer = http_uri().draw(tc)?;
        let responder = http_uri().draw(tc)?;
        let mut descriptions = vec![AccessDescription {
            method: oid::AD_CA_ISSUERS.to_vec(),
            location: issuer,
        }];
        if with_ocsp {
            descriptions.push(AccessDescription {
                method: oid::AD_OCSP.to_vec(),
                location: responder,
            });
        }
        Ok(AuthorityInfoAccess { descriptions })
    }
}

fn extension(tc: &mut TestCase, e: Extension) -> Result<Node, Stop> {
    e.to_node().map_err(|_| tc.reject())
}

/// What a chain decides about one of its certificates
/// ([`BrInput::Edge`]): the keys, the names, the validity and the signing
/// time. What path validation reads of the extensions is fixed rather
/// than drawn, so that reachability knows it: a CA asserts the
/// domain-validated policy (2.23.140.1.2.1, the one a Subscriber
/// certificate asserts) and has no pathLenConstraint, and the extKeyUsage
/// of a CA or a leaf has serverAuth and clientAuth. Then no purpose of the
/// context and no pathLenConstraint stops a path through it (the context's
/// depth limit still may), and an explicit policy is
/// met if the user-initial-policy-set is any-policy or holds the
/// domain-validated policy; a set of other policies is not met, which
/// reachability expects. The rest is drawn as for one certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrEdge {
    /// The signing time of the chain.
    pub signing: Time,
    /// The subject's key, as its kind and pool index.
    pub subject: (KeyKind, u8),
    /// The issuer's key, which signs (the subject's, for a root).
    pub issuer: (KeyKind, u8),
    /// The subject of a CA certificate; for a leaf, the subject follows
    /// from `leaf`.
    pub subject_name: Name,
    /// The issuer name (the subject's, for a root).
    pub issuer_name: Name,
    /// The names of a subscriber certificate, which a leaf needs.
    pub leaf: Option<LeafNames>,
    /// `notBefore` and `notAfter`, in Unix seconds.
    pub validity: (i64, i64),
    /// The index of the certificate among the chain's, which sets the first
    /// octet of its serial number.
    pub link: usize,
}

/// What [`generate_parts`] is given; it draws everything else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BrInput {
    /// One certificate, as the single-certificate profiles make it: the key
    /// kinds and, if given, the signing time; the keys, the names and the
    /// validity are drawn.
    Drawn {
        /// The kind of the subject's key.
        subject: KeyKind,
        /// The kind of the issuer's key.
        issuer: KeyKind,
        /// The signing time, drawn between 2016 and 2035 if `None`.
        signing: Option<Time>,
    },
    /// A certificate of a chain.
    Edge(BrEdge),
}

/// The notBefore and notAfter, in Unix seconds, of a certificate of `role`
/// signed at `signing`, drawn as 6.3.2 and the profile tables allow.
fn drawn_validity(tc: &mut TestCase, role: BrRole, signing: Time) -> Result<(i64, i64), Stop> {
    let signing_seconds = signing.unix_seconds();
    Ok(match role {
        BrRole::Root => {
            let back = i64::try_from(integers(0..=86_400).draw(tc)?).map_err(|_| Stop::Invalid)?;
            let days = i64::try_from(integers(2923..=9131).draw(tc)?).map_err(|_| Stop::Invalid)?;
            (signing_seconds - back, signing_seconds - back + days * DAY)
        }
        BrRole::Intermediate => {
            let back = i64::try_from(integers(0..=86_400).draw(tc)?).map_err(|_| Stop::Invalid)?;
            let days = i64::try_from(integers(2..=3650).draw(tc)?).map_err(|_| Stop::Invalid)?;
            (signing_seconds - back, signing_seconds - back + days * DAY)
        }
        BrRole::Leaf => {
            let offset = i64::try_from(integers(0..=2 * DAY.unsigned_abs() - 1).draw(tc)?)
                .map_err(|_| Stop::Invalid)?;
            let early = booleans().draw(tc)?;
            // The inclusive count of days is one more than `days` (the
            // period is counted through the last second of notAfter), and
            // it may not exceed what 6.3.2 says SHOULD NOT be exceeded.
            let not_recommended = leaf_validity_days(signing) - 1;
            let days = i64::try_from(integers(1..=not_recommended.unsigned_abs() - 1).draw(tc)?)
                .map_err(|_| Stop::Invalid)?;
            let start = signing_seconds + if early { -offset } else { offset };
            (start, start + days * DAY)
        }
    })
}

/// The validity of a chain's certificate of `role` signed at `signing`
/// (Unix seconds): from a day before signing, ten years for a root, five
/// for a subordinate CA and, for a leaf, two days less than the longest
/// 6.3.2 allows at the signing time, so that its inclusive count stays at
/// the SHOULD NOT bound as [`generate_parts`] draws it. Every validity
/// holds the signing time and [`edge_time_days`] days after it.
//= .duvet/specifications/cabforum/BR.md#6-3-2-certificate-operational-periods-and-key-pair-usage-periods
//= type=implementation
//# For the purpose of calculations, a day is measured as 86,400 seconds. Any amount of time greater than this, including fractional seconds and/or leap seconds, shall represent an additional day. For this reason, Subscriber Certificates SHOULD NOT be issued for the maximum permissible time by default, in order to account for such adjustments.
pub(super) fn edge_validity(role: BrRole, signing: i64) -> (i64, i64) {
    let days = match role {
        BrRole::Root => 3650,
        BrRole::Intermediate => 1825,
        BrRole::Leaf => max_leaf_validity_days(signing) - 2,
    };
    let start = signing - DAY;
    (start, start + days * DAY)
}

/// The most whole days after `signing` (Unix seconds) that a time is inside
/// the validity of every certificate of [`edge_validity`].
pub(super) fn edge_time_days(signing: i64) -> u64 {
    // A day before the leaf's notAfter, which is the longest validity less
    // three days after signing.
    (max_leaf_validity_days(signing) - 4).unsigned_abs()
}

/// The CA name of 7.1.2.10.2 for an entity of a chain named `name`: a
/// countryName and an organizationName before its attributes, in the order
/// of 7.1.4.2. Different names stay different.
//= .duvet/specifications/cabforum/BR.md#7-1-2-10-2-ca-certificate-naming
//= type=implementation
//# | `countryName`            | MUST            | The two-letter ISO 3166-1 country code for the country in which the CA's place of business is located. | [Section 3.2.2.3](#3223-verification-of-country) |
//= .duvet/specifications/cabforum/BR.md#7-1-2-10-2-ca-certificate-naming
//= type=implementation
//# | `organizationName`       | MUST            | The CA's name or DBA. The CA MAY include information in this field that differs slightly from the verified name, such as common variations or abbreviations, provided that the CA documents the difference and any abbreviations used are locally accepted abbreviations; e.g. if the official record shows "Company Name Incorporated", the CA MAY use "Company Name Inc." or "Company Name". | [Section 3.2.2.2](#3222-dbatradename) |
//= .duvet/specifications/cabforum/BR.md#7-1-2-10-2-ca-certificate-naming
//= type=implementation
//# | `commonName`             | MUST            | The contents SHOULD be an identifier for the certificate such that the certificate's Name is unique across all certificates issued by the issuing certificate. | |
pub(super) fn entity_ca_name(name: &Name) -> Name {
    let mut rdns = vec![
        Rdn::single(Attribute::new(oid::COUNTRY_NAME, "US")),
        Rdn::single(Attribute::new(oid::ORGANIZATION_NAME, "certfuzz")),
    ];
    rdns.extend(name.0.iter().cloned());
    Name(rdns)
}

/// `drawn` with its first octet replaced by one more than `link`, so that
/// no two certificates of a chain share a serial number (RFC 5280 4.1.2.2:
/// unique per issuer), also when shrinking draws the same serial for all.
/// The drawn octets after the first are kept, which are at least 64 bits
/// (7.1.2: at least 64 bits of CSPRNG output, non-sequential), and the
/// first octet stays below 0x80, so the serial stays positive and as long
/// as drawn (at most 20 octets).
fn edge_serial(drawn: &Serial, link: usize) -> Result<Serial, Stop> {
    let first = link
        .checked_add(1)
        .and_then(|b| u8::try_from(b).ok())
        .filter(|&b| b < 0x80)
        .ok_or(Stop::Invalid)?;
    let mut magnitude = drawn.contents().to_vec();
    *magnitude.first_mut().ok_or(Stop::Invalid)? = first;
    Serial::from_magnitude(&magnitude).map_err(|_| Stop::Invalid)
}

/// The parts of a conforming certificate of `role` from `input`: for
/// [`BrInput::Drawn`], a subject's key of its subject kind and an issuer's
/// key of its issuer kind (the subject's own, for a root), names, validity
/// and extensions all drawn; for [`BrInput::Edge`], the chain's keys,
/// names and validity, and the extensions as [`BrEdge`] says.
///
/// # Errors
///
/// [`Stop`] if the case ends or is rejected.
pub fn generate_parts(
    tc: &mut TestCase,
    pool: &KeyPool,
    role: BrRole,
    input: &BrInput,
) -> Result<BrParts, Stop> {
    let edge = match input {
        BrInput::Drawn { .. } => None,
        BrInput::Edge(edge) => Some(edge),
    };
    let (subject, issuer, signing) = match input {
        BrInput::Drawn {
            subject,
            issuer,
            signing,
        } => {
            let signing = match signing {
                Some(time) => *time,
                None => signing_times(2016..=2035).draw(tc)?,
            };
            (*subject, *issuer, signing)
        }
        BrInput::Edge(edge) => (edge.subject.0, edge.issuer.0, edge.signing),
    };
    let (subject_index, subject_key) = match edge {
        Some(edge) => (
            edge.subject.1,
            pool.signer(subject, edge.subject.1)
                .map_err(|_| tc.reject())?,
        ),
        None => pool.draw(tc, subject)?,
    };
    let issuer_index = match edge {
        Some(edge) => edge.issuer.1,
        None if role == BrRole::Root => subject_index,
        None => key_indices().draw(tc)?,
    };
    let issuer_key = pool.signer(issuer, issuer_index).map_err(|_| tc.reject())?;
    let mut serial = serials().draw(tc)?;
    if let Some(edge) = edge {
        serial = edge_serial(&serial, edge.link)?;
    }
    let subject_spki = subject_key.subject_public_key_info();
    let issuer_spki = issuer_key.subject_public_key_info();

    let (issuer_name, (not_before, not_after), subject_name, names) = match edge {
        Some(edge) => {
            if role == BrRole::Leaf && edge.leaf.is_none() {
                return Err(tc.reject());
            }
            (
                edge.issuer_name.clone(),
                edge.validity,
                edge.subject_name.clone(),
                edge.leaf.clone().filter(|_| role == BrRole::Leaf),
            )
        }
        None => {
            let issuer_name = ca_names().draw(tc)?;
            let validity = drawn_validity(tc, role, signing)?;
            let subject_name = ca_names().draw(tc)?;
            let names = if role == BrRole::Leaf {
                Some(leaf_names().draw(tc)?)
            } else {
                None
            };
            (issuer_name, validity, subject_name, names)
        }
    };
    let (Ok(from), Ok(to)) = (
        Time::from_unix_seconds(not_before),
        Time::from_unix_seconds(not_after),
    ) else {
        return Err(tc.reject());
    };
    let validity = Validity {
        not_before: from,
        not_after: to,
    };

    let (subject_node, issuer_node) = match (role, &names) {
        (BrRole::Root, _) => (subject_name.to_node(), subject_name.to_node()),
        (_, Some(names)) => (names.subject().to_node(), issuer_name.to_node()),
        (_, None) => (subject_name.to_node(), issuer_name.to_node()),
    };
    let mut tbs = Tbs::new(
        issuer_key.signature_algorithm(),
        serial.to_node(),
        issuer_node,
        validity.to_node(),
        subject_node,
        subject_spki.clone(),
    );

    let ski = SubjectKeyIdentifier::from_spki(&subject_spki).ok_or_else(|| tc.reject())?;
    let aki = key_identifier(&issuer_spki)
        .map(AuthorityKeyIdentifier::from_key_id)
        .ok_or_else(|| tc.reject())?;
    let with_clients = match edge {
        Some(_) => true,
        None => booleans().draw(tc)?,
    };
    let purposes: &[&[u64]] = if with_clients {
        &[oid::KP_SERVER_AUTH, oid::KP_CLIENT_AUTH]
    } else {
        &[oid::KP_SERVER_AUTH]
    };
    let mut extensions = Vec::new();
    match role {
        BrRole::Root => {
            let with_aki = booleans().draw(tc)?;
            let digital = booleans().draw(tc)?;
            if with_aki {
                extensions.push(aki.to_extension());
            }
            extensions.push(Extension::new(
                oid::BASIC_CONSTRAINTS,
                true,
                BasicConstraints::ca(None).value(),
            ));
            extensions.push(ca_key_usage(digital).to_extension());
            extensions.push(ski.to_extension());
        }
        BrRole::Intermediate => {
            let digital = booleans().draw(tc)?;
            let (path_len, policy) = match edge {
                //= .duvet/specifications/cabforum/BR.md#7-1-2-10-5-ca-certificate-certificate-policies
                //= type=implementation
                //# The Policy Restricted profile RECOMMENDS that the first `PolicyInformation` value within the Certificate Policies extension contains the Reserved Certificate Policy Identifier (see [7.1.6.1](#7161-reserved-certificate-policy-identifiers))[^first_policy_note]. Regardless of the order of `PolicyInformation` values, the Certificate Policies extension MUST contain exactly one Reserved Certificate Policy Identifier.
                // Fixed for a chain: a drawn pathLenConstraint, anyPolicy or
                // other reserved policy would change which paths are valid.
                Some(_) => (None, DOMAIN_VALIDATED),
                None => {
                    let with_path_len = booleans().draw(tc)?;
                    let path_len = integers(0..=5).draw(tc)?;
                    let any = booleans().draw(tc)?;
                    let reserved = integers(0..=2).draw(tc)?;
                    let policy = if any {
                        oid::ANY_POLICY
                    } else {
                        let at = usize::try_from(reserved).map_err(|_| Stop::Invalid)?;
                        RESERVED_POLICIES
                            .get(at)
                            .copied()
                            .ok_or_else(|| tc.reject())?
                    };
                    (with_path_len.then_some(path_len), policy)
                }
            };
            let with_ocsp = booleans().draw(tc)?;
            let access = authority_info_access(with_ocsp).draw(tc)?;
            let points = crl_distribution_points().draw(tc)?;
            extensions.push(aki.to_extension());
            extensions.push(BasicConstraints::ca(path_len).to_extension());
            extensions.push(
                CertificatePolicies {
                    policies: vec![PolicyInformation::new(policy)],
                }
                .to_extension(),
            );
            extensions.push(points.to_extension());
            extensions.push(ca_key_usage(digital).to_extension());
            extensions.push(ski.to_extension());
            extensions.push(ExtKeyUsage::new(purposes).to_extension());
            extensions.push(access.to_extension());
        }
        BrRole::Leaf => {
            let with_ocsp = booleans().draw(tc)?;
            let access = authority_info_access(with_ocsp).draw(tc)?;
            let points = crl_distribution_points().draw(tc)?;
            let with_points = booleans().draw(tc)?;
            let with_other = booleans().draw(tc)?;
            let with_constraints = booleans().draw(tc)?;
            let mut policies = vec![PolicyInformation::new(DOMAIN_VALIDATED)];
            if with_other {
                policies.push(PolicyInformation::new(&[1, 3, 6, 1, 4, 1, 32473, 3]));
            }
            // Both bits together are NOT RECOMMENDED for RSA (7.1.2.7.11),
            // and digitalSignature is the one the table says SHOULD be set.
            let usage = KeyUsage::DIGITAL_SIGNATURE.bits();
            extensions.push(aki.to_extension());
            extensions.push(CertificatePolicies { policies }.to_extension());
            extensions.push(ExtKeyUsage::new(purposes).to_extension());
            extensions.push(KeyUsage::from_bits(usage).to_extension());
            extensions.push(access.to_extension());
            if with_constraints {
                extensions.push(Extension::new(
                    oid::BASIC_CONSTRAINTS,
                    true,
                    BasicConstraints::end_entity().value(),
                ));
            }
            // A certificate without an OCSP URL that is not short-lived
            // needs a CRL; the validity of a certificate is not looked at.
            if with_points || !with_ocsp {
                extensions.push(points.to_extension());
            }
        }
    }
    for e in extensions {
        tbs.extensions.push(extension(tc, e)?);
    }
    // BR 7.1.3.2.1 permits every algorithm an RSA key draws.
    let issuer_algorithm = issuer_algorithms(issuer_key).draw(tc)?;
    if let Some(algorithm) = issuer_algorithm {
        tbs.signature = signature_algorithm(algorithm);
    }
    let mut b = BrParts {
        parts: CertParts {
            tbs,
            subject_index,
            issuer_index,
            issuer_spki,
            issuer_algorithm,
        },
        role,
        signing,
        subject_kind: subject,
        issuer_kind: issuer,
        not_before,
        not_after,
        leaf: None,
        claims: Vec::new(),
    };
    if let Some(names) = names {
        b.install_leaf(names, None).map_err(|_| tc.reject())?;
    }
    Ok(b)
}

fn ca_key_usage(digital_signature: bool) -> KeyUsage {
    let mut bits = (KeyUsage::KEY_CERT_SIGN | KeyUsage::CRL_SIGN).bits();
    if digital_signature {
        bits |= KeyUsage::DIGITAL_SIGNATURE.bits();
    }
    KeyUsage::from_bits(bits)
}

/// Labels `certificate`, the Certificate SEQUENCE built from `claims` and
/// the tree: every `br.*` label [`check_br`] decides, and the claims.
pub fn label_br(role: BrRole, certificate: &mut Node, claims: &[Label]) {
    let mut labels = check_br(role, certificate);
    for claim in claims {
        if !labels.iter().any(|l| l.id == claim.id) {
            labels.push(*claim);
        }
    }
    certificate.content_labels.extend(labels);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BrProfile {
    role: BrRole,
    subject: KeyKind,
    issuer: KeyKind,
    violations: Violations,
}

impl BrProfile {
    fn new(role: BrRole, kind: KeyKind) -> Result<Self, BrError> {
        check_key_kind(kind)?;
        Ok(Self {
            role,
            subject: kind,
            issuer: kind,
            violations: Violations::Random,
        })
    }

    fn with_issuer(self, issuer: KeyKind) -> Result<Self, BrError> {
        check_key_kind(issuer)?;
        Ok(Self { issuer, ..self })
    }

    fn id(&self) -> &'static str {
        match self.role {
            BrRole::Root => BR_ROOT,
            BrRole::Intermediate => BR_INTERMEDIATE,
            BrRole::Leaf => BR_LEAF,
        }
    }

    fn config(&self) -> String {
        config_string(self.id(), self.subject, self.issuer, self.violations)
    }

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
    fn generate(&self, tc: &mut TestCase, pool: &KeyPool) -> Result<Case, Stop> {
        let input = BrInput::Drawn {
            subject: self.subject,
            issuer: self.issuer,
            signing: None,
        };
        let b = generate_parts(tc, pool, self.role, &input)?;
        let entries = br_catalog();
        let applicable: Vec<usize> = entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.roles.contains(&self.role))
            .map(|(i, _)| i)
            .collect();
        let (mut certificate, signed_with, claims, keys, extras, violation) =
            match pick_violation(tc, self.violations, &applicable, entries.len())? {
                Picked::Nothing => {
                    let signed_with = b.signed_with(pool).map_err(|_| tc.reject())?;
                    (
                        b.sign(tc, pool)?,
                        signed_with,
                        Vec::new(),
                        b.keys(),
                        None,
                        None,
                    )
                }
                Picked::Entry(index) => {
                    let entry = entries.get(index).ok_or_else(|| tc.reject())?;
                    if !entry.roles.contains(&self.role) {
                        return Err(tc.reject());
                    }
                    let (certificate, claims, keys, signed_with) = entry.build(tc, pool, b)?;
                    (
                        certificate,
                        signed_with,
                        claims,
                        keys,
                        None,
                        Some(entry.label.id),
                    )
                }
                Picked::Encoding(only) => {
                    let keys = b.keys();
                    let built = build_encoded(tc, pool, b.issuer_kind, &b.parts, only)?;
                    let certificate = built.certificate.clone();
                    let violation = built.violation;
                    (
                        certificate,
                        built.signed_with,
                        Vec::new(),
                        keys,
                        Some(built),
                        violation,
                    )
                }
            };
        label_br(self.role, &mut certificate, &claims);
        let built = match extras {
            Some(built) => Built {
                certificate,
                ..built
            },
            None => {
                let signer = pool.signer(keys.1.0, keys.1.1).map_err(|_| tc.reject())?;
                Built {
                    signed_with,
                    violation,
                    ..Built::plain(certificate, signer)
                }
            }
        };
        make_case(&self.config(), pool, tc, built, keys)
    }
}

macro_rules! br_profile {
    ($(#[$meta:meta])* $name:ident, $role:expr) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct $name(BrProfile);

        impl $name {
            /// The profile for keys of `kind`, for the subject and the
            /// issuer, with a random violation.
            ///
            /// # Errors
            ///
            /// [`BrError::KeyKind`] if the Baseline Requirements do not
            /// permit keys of `kind`.
            pub fn new(kind: KeyKind) -> Result<Self, BrError> {
                BrProfile::new($role, kind).map(Self)
            }

            /// The same profile with another choice of violation: an
            /// index into [`br_catalog`], of an entry that applies to this
            /// profile.
            #[must_use]
            pub fn with_violations(self, violations: Violations) -> Self {
                Self(BrProfile {
                    violations,
                    ..self.0
                })
            }
        }

        impl Profile for $name {
            fn id(&self) -> &'static str {
                self.0.id()
            }

            fn config(&self) -> String {
                self.0.config()
            }

            fn generate(&self, tc: &mut TestCase, pool: &KeyPool) -> Result<Case, Stop> {
                self.0.generate(tc, pool)
            }

            fn check(&self, cert: &Node) -> Vec<Label> {
                check_br($role, cert)
            }
        }
    };
}

br_profile!(
    /// A Root CA certificate (7.1.2.1): self-signed, valid 2922 to 9132
    /// days from a notBefore within a day before signing, with
    /// basicConstraints, keyUsage and subjectKeyIdentifier, optionally an
    /// authorityKeyIdentifier, and nothing else.
    BrRoot,
    BrRole::Root
);
br_profile!(
    /// A TLS Subordinate CA certificate (7.1.2.6): authorityKeyIdentifier,
    /// basicConstraints (with a pathLenConstraint at times),
    /// certificatePolicies (one Reserved Certificate Policy Identifier, or
    /// anyPolicy alone), cRLDistributionPoints, keyUsage,
    /// subjectKeyIdentifier, extKeyUsage with serverAuth (and at times
    /// clientAuth) and authorityInfoAccess; no nameConstraints.
    BrIntermediate,
    BrRole::Intermediate
);
br_profile!(
    /// A domain validated Subscriber certificate (7.1.2.7): subject of a
    /// countryName and a commonName at most, a subjectAltName of dNSNames
    /// and iPAddresses, and authorityKeyIdentifier, certificatePolicies
    /// (2.23.140.1.2.1), extKeyUsage with serverAuth, keyUsage,
    /// authorityInfoAccess and, as 7.1.2.11.2 requires, cRLDistributionPoints
    /// unless there is an OCSP URL.
    BrLeaf,
    BrRole::Leaf
);

impl BrIntermediate {
    /// The same profile with an issuer key of another kind.
    ///
    /// # Errors
    ///
    /// [`BrError::KeyKind`] if the Baseline Requirements do not permit keys
    /// of `issuer`.
    pub fn with_issuer(self, issuer: KeyKind) -> Result<Self, BrError> {
        self.0.with_issuer(issuer).map(Self)
    }
}

impl BrLeaf {
    /// The same profile with an issuer key of another kind.
    ///
    /// # Errors
    ///
    /// [`BrError::KeyKind`] if the Baseline Requirements do not permit keys
    /// of `issuer`.
    pub fn with_issuer(self, issuer: KeyKind) -> Result<Self, BrError> {
        self.0.with_issuer(issuer).map(Self)
    }
}

/// The DER of `node`, for the comparisons of the violations.
#[cfg(all(
    test,
    feature = "ed25519",
    feature = "ec",
    feature = "rsa",
    feature = "weak-crypto"
))]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::asn1::{
        Body, CivilTime, Class, Limits, Tag, bit_string, integer_bytes, integer_u64, octet_string,
        parse, sequence, set as asn1_set, utf8,
    };
    use crate::engine::{Budget, Failure, RunConfig, StopReason, Tail, run};
    use crate::pki::br_rules::{BR_LABELS, BR_NOT_CHECKED, br_level};
    use crate::pki::encoding::has_encoding_deviation;
    use crate::pki::tbs_view::der;
    use crate::pki::testing::{facts, python_loads, python_runs};
    use crate::pki::{Curve, Rfc5280, Serial};

    const ROLES: [BrRole; 3] = [BrRole::Root, BrRole::Intermediate, BrRole::Leaf];

    fn profile(role: BrRole, kind: KeyKind, violations: Violations) -> Box<dyn Profile> {
        match role {
            BrRole::Root => Box::new(
                BrRoot::new(kind)
                    .expect("a BR key")
                    .with_violations(violations),
            ),
            BrRole::Intermediate => Box::new(
                BrIntermediate::new(kind)
                    .expect("a BR key")
                    .with_violations(violations),
            ),
            BrRole::Leaf => Box::new(
                BrLeaf::new(kind)
                    .expect("a BR key")
                    .with_violations(violations),
            ),
        }
    }

    fn case_of(profile: &dyn Profile, pool: &KeyPool, seed: u64) -> Result<Case, Stop> {
        profile.generate(&mut TestCase::random(seed, Budget::default()), pool)
    }

    fn tree(case: &Case) -> Node {
        parse(&case.der, Limits::default())
            .expect("parses")
            .to_node()
            .expect("one root")
    }

    fn claimed(case: &Case) -> BTreeSet<&'static str> {
        case.labels.iter().map(|(_, l)| l.id).collect()
    }

    fn ids(labels: &[Label]) -> BTreeSet<&'static str> {
        labels.iter().map(|l| l.id).collect()
    }

    fn br_only(labels: BTreeSet<&'static str>) -> BTreeSet<&'static str> {
        labels
            .into_iter()
            .filter(|id| id.starts_with("br."))
            .collect()
    }

    /// The labels, besides its own, that the change of an entry may make
    /// the tree carry: what the same change breaks in RFC 5280 or in
    /// another rule of the table.
    fn extras(label: &str) -> &'static [&'static str] {
        match label {
            "br.version.not-v3" => &["pki.version.not-v3-with-extensions"],
            "br.serial.out-of-range" => &["pki.serial.non-positive", "pki.serial.zero"],
            "br.unique-id.present" => &["pki.unique-id.present"],
            // A root signs with its own key, so a key that cannot be used
            // is both.
            "br.signature.algorithm-not-allowed" => &["br.key.algorithm-not-allowed"],
            "br.key.algorithm-not-allowed" => &["br.signature.algorithm-not-allowed"],
            "br.signature.algorithm-mismatch" => &[
                "pki.algorithm.mismatch",
                "br.signature.ecdsa-algorithm-mismatch",
            ],
            "br.ca.basic-constraints-invalid" => &[
                "pki.basic-constraints.ca-not-critical",
                "pki.key-usage.cert-sign-without-ca",
            ],
            "br.ca.ski-missing" => &["pki.ski.missing-in-ca"],
            "br.aki.missing" => &["pki.aki.missing"],
            "br.leaf.san-no-dns-or-ip" => &["br.leaf.san-other-name-type"],
            // The subject may be empty.
            "br.leaf.san-criticality" => &["pki.san.not-critical-with-empty-subject"],
            // The point it builds has reasons, which RFC 5280 recommends
            // against.
            "br.crl-dp.reasons-or-issuer" => &["pki.crl-dp.reasons-present"],
            "br.leaf.validity-too-long" => &["br.leaf.validity-not-recommended"],
            "br.leaf.name-constraints-present" => &["pki.name-constraints.in-end-entity"],
            "br.leaf.basic-constraints-invalid" => &[
                "pki.basic-constraints.pathlen-without-ca",
                "pki.ski.missing-in-ca",
            ],
            _ => &[],
        }
    }

    /// The seeds for keys of `kind`: signing with the larger RSA keys and
    /// with P-521 takes longest in a debug build.
    fn seeds_for(kind: KeyKind) -> u64 {
        match kind {
            KeyKind::Rsa(3072) => 60,
            KeyKind::Rsa(4096) => 30,
            KeyKind::Ecdsa(Curve::P521) => 120,
            _ => 300,
        }
    }

    const PYTHON_BR: &str = "
import sys
from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID
role = sys.argv[1]
def ext(c, cls):
    try:
        return c.extensions.get_extension_for_class(cls)
    except x509.ExtensionNotFound:
        return None
n = 0
for line in sys.stdin:
    try:
        c = x509.load_der_x509_certificate(bytes.fromhex(line.strip()))
        days = (c.not_valid_after - c.not_valid_before).days
        assert c.version == x509.Version.v3
        assert c.serial_number > 0 and c.serial_number.bit_length() >= 64 and c.serial_number.bit_length() < 160
        bc, ku, eku = (ext(c, x509.BasicConstraints), ext(c, x509.KeyUsage), ext(c, x509.ExtendedKeyUsage))
        if role == 'root':
            assert c.subject == c.issuer and 2922 <= days <= 9132
            assert bc.critical and bc.value.ca and ku.critical and ku.value.key_cert_sign and ku.value.crl_sign
            assert eku is None and ext(c, x509.CertificatePolicies) is None
        else:
            assert ku is not None and ku.critical
            assert ExtendedKeyUsageOID.SERVER_AUTH in eku.value
            policies = [p.policy_identifier.dotted_string for p in ext(c, x509.CertificatePolicies).value]
            assert len(policies) >= 1
            assert ext(c, x509.AuthorityKeyIdentifier) is not None
        if role == 'intermediate':
            assert bc.critical and bc.value.ca and ku.value.key_cert_sign and ku.value.crl_sign
            assert ext(c, x509.CRLDistributionPoints) is not None
        if role == 'leaf':
            assert days <= 398
            san = ext(c, x509.SubjectAlternativeName)
            assert all(isinstance(g, (x509.DNSName, x509.IPAddress)) for g in san.value)
            assert san.critical == (len(c.subject) == 0)
            assert policies.count('2.23.140.1.2.1') == 1
            assert ext(c, x509.NameConstraints) is None and ext(c, x509.SubjectKeyIdentifier) is None
            assert bc is None or (bc.critical and not bc.value.ca)
            assert not (ku.value.key_cert_sign or ku.value.crl_sign or ku.value.content_commitment)
            assert ku.value.digital_signature or ku.value.key_encipherment
            if len(c.subject):
                assert [a.oid.dotted_string for a in c.subject][-1] == '2.5.4.3' or len(c.subject) == 1
    except Exception as e:
        print('FAIL', n, repr(e))
        sys.exit(1)
    n += 1
print('OK', n)
";

    fn conforming(kind: KeyKind) {
        let pool = KeyPool::new(1);
        for role in ROLES {
            let profile = profile(role, kind, Violations::Never);
            let mut ders = Vec::new();
            for seed in 0..seeds_for(kind) {
                let case = case_of(profile.as_ref(), &pool, seed).expect("generates");
                let at = format!("{role:?} {kind:?} seed {seed}");
                assert!(case.labels.is_empty(), "{at}: {:?}", claimed(&case));
                assert_eq!(facts(&case.der), 0, "{at}");
                assert_eq!(ids(&profile.check(&tree(&case))), BTreeSet::new(), "{at}");
                assert_eq!(case.profile, profile.config());
                ders.push(case.der);
            }
            let refs: Vec<&[u8]> = ders.iter().map(Vec::as_slice).collect();
            let name = match role {
                BrRole::Root => "root",
                BrRole::Intermediate => "intermediate",
                BrRole::Leaf => "leaf",
            };
            for result in [python_loads(&refs), python_runs(PYTHON_BR, &[name], &refs)] {
                match result {
                    Some(result) => assert_eq!(result, Ok(ders.len()), "{role:?} {kind:?}"),
                    None => eprintln!("python3 cryptography is not available: skipped"),
                }
            }
        }
    }

    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn conforming_certificates_of_p256_have_no_label_fact_or_check() {
        conforming(KeyKind::Ecdsa(Curve::P256));
    }

    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn conforming_certificates_of_p384_have_no_label_fact_or_check() {
        conforming(KeyKind::Ecdsa(Curve::P384));
    }

    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn conforming_certificates_of_p521_have_no_label_fact_or_check() {
        conforming(KeyKind::Ecdsa(Curve::P521));
    }

    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn conforming_certificates_of_rsa_2048_have_no_label_fact_or_check() {
        conforming(KeyKind::Rsa(2048));
    }

    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn conforming_certificates_of_rsa_3072_have_no_label_fact_or_check() {
        conforming(KeyKind::Rsa(3072));
    }

    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn conforming_certificates_of_rsa_4096_have_no_label_fact_or_check() {
        conforming(KeyKind::Rsa(4096));
    }

    #[test]
    fn the_issuer_key_may_be_of_another_family() {
        let pool = KeyPool::new(1);
        let (ec, rsa) = (KeyKind::Ecdsa(Curve::P256), KeyKind::Rsa(2048));
        for (subject, issuer) in [(ec, rsa), (rsa, ec)] {
            let intermediate = BrIntermediate::new(subject)
                .and_then(|p| p.with_issuer(issuer))
                .expect("BR keys")
                .with_violations(Violations::Never);
            let leaf = BrLeaf::new(subject)
                .and_then(|p| p.with_issuer(issuer))
                .expect("BR keys")
                .with_violations(Violations::Never);
            for seed in 0..20 {
                for profile in [&intermediate as &dyn Profile, &leaf] {
                    let case = case_of(profile, &pool, seed).expect("generates");
                    assert!(
                        case.labels.is_empty(),
                        "{subject:?} by {issuer:?} seed {seed}"
                    );
                    assert!(profile.check(&tree(&case)).is_empty());
                }
            }
        }
    }

    #[test]
    fn keys_the_baseline_requirements_do_not_permit_are_refused() {
        let refused = [
            KeyKind::Ed25519,
            KeyKind::Rsa(1024),
            KeyKind::Rsa(512),
            KeyKind::RsaExponent3(2048),
            KeyKind::RsaExponent3(1024),
            #[cfg(feature = "ml-dsa")]
            KeyKind::MlDsa(crate::pki::Level::L44),
            #[cfg(feature = "dsa")]
            KeyKind::Dsa,
        ];
        for kind in refused {
            assert_eq!(
                BrRoot::new(kind).err(),
                Some(BrError::KeyKind(kind)),
                "{kind:?}"
            );
            assert_eq!(
                BrIntermediate::new(kind).err(),
                Some(BrError::KeyKind(kind))
            );
            assert_eq!(BrLeaf::new(kind).err(), Some(BrError::KeyKind(kind)));
            let good = KeyKind::Rsa(2048);
            assert_eq!(
                BrLeaf::new(good).and_then(|p| p.with_issuer(kind)).err(),
                Some(BrError::KeyKind(kind))
            );
        }
        for kind in [
            KeyKind::Rsa(2048),
            KeyKind::Rsa(3072),
            KeyKind::Rsa(4096),
            KeyKind::Ecdsa(Curve::P256),
            KeyKind::Ecdsa(Curve::P384),
            KeyKind::Ecdsa(Curve::P521),
        ] {
            assert!(check_key_kind(kind).is_ok(), "{kind:?}");
        }
    }

    fn forced(role: BrRole) {
        let pool = KeyPool::new(1);
        let kinds = [
            (KeyKind::Ecdsa(Curve::P256), 4),
            (KeyKind::Rsa(2048), 2),
            (KeyKind::Ecdsa(Curve::P384), 1),
            (KeyKind::Ecdsa(Curve::P521), 1),
        ];
        for (kind, seeds) in kinds {
            for (index, entry) in br_catalog().iter().enumerate() {
                if !entry.roles.contains(&role) {
                    continue;
                }
                let profile = profile(role, kind, Violations::Entry(index));
                for seed in 0..seeds {
                    let at = format!("{role:?} {kind:?} {} seed {seed}", entry.label.id);
                    let case = case_of(profile.as_ref(), &pool, seed)
                        .unwrap_or_else(|e| panic!("{at}: {e:?}"));
                    let labels = claimed(&case);
                    assert!(labels.contains(entry.label.id), "{at}: {labels:?}");
                    let allowed: BTreeSet<&str> = extras(entry.label.id)
                        .iter()
                        .copied()
                        .chain([entry.label.id])
                        .collect();
                    let unexpected: Vec<_> = labels.difference(&allowed).collect();
                    assert!(unexpected.is_empty(), "{at}: {unexpected:?}");
                    assert_eq!(facts(&case.der), 0, "{at}");
                    // The tree read back from the bytes says what the
                    // generator claimed, but for the rules that need the
                    // signing time.
                    let found = ids(&profile.check(&tree(&case)));
                    let wanted: BTreeSet<&str> = br_only(labels)
                        .into_iter()
                        .filter(|id| !BR_NOT_CHECKED.contains(id))
                        .collect();
                    assert_eq!(found, wanted, "{at}");
                    assert!(br_level(entry.label.id).is_some());
                }
            }
        }
    }

    #[test]
    fn every_root_violation_yields_its_label_and_check_agrees() {
        forced(BrRole::Root);
    }

    #[test]
    fn every_intermediate_violation_yields_its_label_and_check_agrees() {
        forced(BrRole::Intermediate);
    }

    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn every_leaf_violation_yields_its_label_and_check_agrees() {
        forced(BrRole::Leaf);
    }

    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn a_br_case_is_replayed_from_its_profile_configuration_alone() {
        let pool = KeyPool::new(5);
        let (ec, rsa) = (KeyKind::Ecdsa(Curve::P256), KeyKind::Rsa(2048));
        for role in ROLES {
            for violations in [Violations::Never, Violations::Random, Violations::Entry(5)] {
                for (subject, issuer) in [(ec, ec), (ec, rsa), (rsa, rsa)] {
                    // A root signs with its own key.
                    let issuer = if role == BrRole::Root {
                        subject
                    } else {
                        issuer
                    };
                    let config = format!(
                        "{};subject={};issuer={};violations={}",
                        match role {
                            BrRole::Root => BR_ROOT,
                            BrRole::Intermediate => BR_INTERMEDIATE,
                            BrRole::Leaf => BR_LEAF,
                        },
                        subject.config_name(),
                        issuer.config_name(),
                        match violations {
                            Violations::Never => "never".to_owned(),
                            Violations::Random => "random".to_owned(),
                            Violations::Entry(i) => format!("entry={i}"),
                        }
                    );
                    let profile = crate::pki::profile_from_config(&config).expect("a profile");
                    assert_eq!(profile.config(), config);
                    for seed in 0..3 {
                        let Ok(case) = case_of(profile.as_ref(), &pool, seed) else {
                            continue;
                        };
                        assert_eq!(case.profile, config);
                        let again = crate::pki::profile_from_config(&case.profile)
                            .expect("a profile")
                            .generate(
                                &mut TestCase::replay(
                                    case.choices.clone(),
                                    Tail::Simplest,
                                    Budget::default(),
                                ),
                                &KeyPool::new(case.pool_seed),
                            )
                            .expect("replays");
                        assert_eq!(again, case, "{config} seed {seed}");
                    }
                }
            }
        }
        // A root has one key, and a key the Baseline Requirements do not
        // permit is not a profile.
        for config in [
            "br-root;subject=ecdsa-p256;issuer=rsa-2048;violations=never",
            "br-leaf;subject=ed25519;issuer=ed25519;violations=never",
            "br-leaf;subject=rsa-1024;issuer=rsa-2048;violations=never",
        ] {
            assert!(crate::pki::profile_from_config(config).is_err(), "{config}");
        }
    }

    #[test]
    fn a_case_is_a_function_of_its_seed() {
        let pool = KeyPool::new(1);
        for role in ROLES {
            let profile = profile(role, KeyKind::Ecdsa(Curve::P256), Violations::Random);
            for seed in 0..30 {
                let a = case_of(profile.as_ref(), &pool, seed);
                let b = case_of(profile.as_ref(), &pool, seed);
                assert_eq!(a, b, "{role:?} seed {seed}");
            }
        }
    }

    fn at(year: u16, month: u8, day: u8, hour: u8, minute: u8, second: u8) -> Time {
        Time::new(CivilTime {
            year,
            month,
            day,
            hour,
            minute,
            second,
            nanos: 0,
        })
        .expect("a date")
    }

    #[test]
    fn the_longest_validity_follows_the_date_of_issue_of_6_3_2() {
        let cases = [
            (at(2016, 1, 1, 0, 0, 0), 398),
            (at(2026, 3, 14, 23, 59, 59), 398),
            (at(2026, 3, 15, 0, 0, 0), 200),
            (at(2027, 3, 14, 23, 59, 59), 200),
            (at(2027, 3, 15, 0, 0, 0), 100),
            (at(2029, 3, 14, 23, 59, 59), 100),
            (at(2029, 3, 15, 0, 0, 0), 47),
            (at(2035, 12, 31, 23, 59, 59), 47),
        ];
        for (time, days) in cases {
            assert_eq!(leaf_validity_days(time), days, "{time:?}");
        }
    }

    /// Signing times at, a day around and a second around the dates of
    /// 6.3.2, and in the middle of each band.
    fn signing_times_around_the_bands() -> Vec<Time> {
        let mut times = vec![
            at(2016, 1, 1, 0, 0, 0),
            at(2025, 6, 1, 12, 0, 0),
            at(2026, 6, 1, 12, 0, 0),
            at(2028, 1, 1, 0, 0, 0),
            at(2035, 12, 31, 23, 59, 59),
        ];
        for (year, month) in [(2024, 3), (2026, 3), (2027, 3), (2029, 3)] {
            let day = at(year, month, 15, 0, 0, 0);
            for shift in [
                -172_801, -86_401, -1, 0, 1, 86_399, 172_799, 172_800, 172_801,
            ] {
                times.push(day.add_seconds(shift).expect("in range"));
            }
        }
        times
    }

    fn leaf_at(signing: Time, seed: u64, pool: &KeyPool) -> (BrParts, TestCase) {
        let mut tc = TestCase::random(seed, Budget::default());
        let kind = KeyKind::Ecdsa(Curve::P256);
        let b = generate_parts(
            &mut tc,
            pool,
            BrRole::Leaf,
            &BrInput::Drawn {
                subject: kind,
                issuer: kind,
                signing: Some(signing),
            },
        )
        .expect("builds");
        (b, tc)
    }

    #[test]
    fn a_generated_validity_stays_under_the_limit_of_the_signing_time() {
        let pool = KeyPool::new(1);
        for signing in signing_times_around_the_bands() {
            let longest = leaf_validity_days(signing);
            for seed in 0..20 {
                let (b, mut tc) = leaf_at(signing, seed, &pool);
                // The inclusive count of days: through the last second of notAfter.
                let period = b.not_after - b.not_before + 1;
                assert!(period <= (longest - 1) * DAY, "{signing:?} seed {seed}");
                assert!(period >= DAY);
                assert!((b.not_before - signing.unix_seconds()).abs() < 2 * DAY);
                let cert = b.sign(&mut tc, &pool).expect("signs");
                assert!(
                    check_br(BrRole::Leaf, &cert).is_empty(),
                    "{signing:?} {seed}"
                );
            }
        }
    }

    #[test]
    fn a_validity_at_the_limits_is_flagged_by_the_level_it_exceeds() {
        let pool = KeyPool::new(1);
        for signing in signing_times_around_the_bands() {
            let start = signing.unix_seconds();
            // check does not know the signing time: it allows what the
            // earliest time within 48 hours of notBefore allows.
            let longest = max_leaf_validity_days(start - 2 * DAY);
            // (notAfter - notBefore relative to `longest` days, MUST NOT
            // limit exceeded, SHOULD NOT limit exceeded)
            let cases = [
                (-DAY - 1, false, false),
                (-DAY, false, true),
                (-1, false, true),
                (0, true, true),
            ];
            for (extra, too_long, not_recommended) in cases {
                let (mut b, mut tc) = leaf_at(signing, 0, &pool);
                b.set_validity(start, start + longest * DAY + extra)
                    .expect("times");
                let cert = b.sign(&mut tc, &pool).expect("signs");
                let found = ids(&check_br(BrRole::Leaf, &cert));
                let at = format!("{signing:?} {extra}");
                assert_eq!(
                    found.contains("br.leaf.validity-too-long"),
                    too_long,
                    "{at}"
                );
                assert_eq!(
                    found.contains("br.leaf.validity-not-recommended"),
                    not_recommended,
                    "{at}"
                );
            }
        }
    }

    #[test]
    fn an_rsa_leaf_with_digital_signature_and_key_encipherment_is_not_recommended() {
        let pool = KeyPool::new(1);
        let kind = KeyKind::Rsa(2048);
        let bits = |usage: KeyUsage| usage.bits();
        let cases = [
            (bits(KeyUsage::DIGITAL_SIGNATURE), false),
            (bits(KeyUsage::KEY_ENCIPHERMENT), false),
            (
                bits(KeyUsage::DIGITAL_SIGNATURE | KeyUsage::KEY_ENCIPHERMENT),
                true,
            ),
        ];
        for (usage, flagged) in cases {
            let mut tc = TestCase::random(0, Budget::default());
            let mut b = generate_parts(
                &mut tc,
                &pool,
                BrRole::Leaf,
                &BrInput::Drawn {
                    subject: kind,
                    issuer: kind,
                    signing: None,
                },
            )
            .expect("builds");
            set(&mut b.parts, &KeyUsage::from_bits(usage).to_extension()).expect("sets");
            let cert = b.sign(&mut tc, &pool).expect("signs");
            let found = ids(&check_br(BrRole::Leaf, &cert));
            assert_eq!(found.contains("br.leaf.key-usage-not-recommended"), flagged);
            assert!(!found.contains("br.leaf.key-usage-bits"));
        }
    }

    #[test]
    fn a_leaf_without_an_ocsp_url_needs_a_crl_unless_it_is_short_lived() {
        let pool = KeyPool::new(1);
        // (signing time, longest short-lived validity in days)
        let cases = [
            (at(2023, 6, 1, 0, 0, 0), 0),
            (at(2025, 6, 1, 0, 0, 0), 10),
            (at(2026, 6, 1, 0, 0, 0), 7),
            // Within 48 hours of the dates the definition changes, check
            // allows the larger.
            (at(2024, 3, 15, 0, 0, 0), 10),
            (at(2026, 3, 15, 0, 0, 0), 10),
        ];
        for (signing, days) in cases {
            let start = signing.unix_seconds();
            for (period, flagged) in [(days * DAY, false), (days * DAY + 1, true)] {
                if period == 0 {
                    continue;
                }
                let (mut b, mut tc) = leaf_at(signing, 3, &pool);
                remove(&mut b.parts, oid::CRL_DISTRIBUTION_POINTS);
                let issuers = AuthorityInfoAccess {
                    descriptions: vec![AccessDescription {
                        method: oid::AD_CA_ISSUERS.to_vec(),
                        location: GeneralName::uri("http://ca.example/ca.crt"),
                    }],
                };
                set(&mut b.parts, &issuers.to_extension()).expect("sets");
                b.set_validity(start, start + period - 1).expect("times");
                let cert = b.sign(&mut tc, &pool).expect("signs");
                let found = ids(&check_br(BrRole::Leaf, &cert));
                assert_eq!(
                    found.contains("br.crl-dp.missing"),
                    flagged,
                    "{signing:?} {period}"
                );
            }
        }
    }

    use super::super::catalog::{remove, set};

    fn rsa_modulus_of_bits(bits: usize) -> Node {
        // The leading zero octet keeps the INTEGER positive.
        let mut modulus = vec![0, 0xff];
        modulus.extend(vec![0xff; bits / 8 - 1]);
        if !bits.is_multiple_of(8) {
            modulus = vec![0, 1 << (bits % 8 - 1)];
            modulus.extend(vec![0xff; bits / 8]);
        }
        let key = sequence(vec![integer_bytes(&modulus), integer_u64(65_537)]);
        let der = der(&key).expect("encodes");
        sequence(vec![
            crate::pki::public_key_algorithm(crate::pki::PublicKeyAlgorithm::Rsa),
            bit_string(&der, 0),
        ])
    }

    fn with_spki(cert: &Node, spki: Node) -> Node {
        let mut cert = cert.clone();
        let Body::Constructed(parts) = &mut cert.body else {
            panic!("a SEQUENCE");
        };
        let Body::Constructed(tbs) = &mut parts[0].body else {
            panic!("a SEQUENCE");
        };
        tbs[6] = spki;
        cert
    }

    /// A string of type `tag` whose octets are two segments, as BER allows.
    fn constructed(class: Class, number: u32, text: &[u8]) -> Node {
        let (first, second) = text.split_at(text.len() / 2);
        let tag = Tag {
            class,
            constructed: true,
            number,
        };
        Node::new(
            tag,
            Body::Constructed(vec![octet_string(first), octet_string(second)]),
        )
    }

    fn context_node(number: u32, children: Vec<Node>) -> Node {
        let tag = Tag {
            class: Class::ContextSpecific,
            constructed: true,
            number,
        };
        Node::new(tag, Body::Constructed(children))
    }

    fn names_of(dns: &str) -> LeafNames {
        LeafNames {
            names: vec![GeneralName::dns(dns)],
            country: None,
            common_name: Some(dns.to_owned()),
        }
    }

    fn leaf_parts(pool: &KeyPool) -> (BrParts, TestCase) {
        let mut tc = TestCase::random(0, Budget::default());
        let kind = KeyKind::Ecdsa(Curve::P256);
        let b = generate_parts(
            &mut tc,
            pool,
            BrRole::Leaf,
            &BrInput::Drawn {
                subject: kind,
                issuer: kind,
                signing: None,
            },
        )
        .expect("builds");
        (b, tc)
    }

    fn labels_of(mut b: BrParts, tc: &mut TestCase, pool: &KeyPool) -> BTreeSet<&'static str> {
        let cert = b.sign(tc, pool).expect("signs");
        b.claims.clear();
        ids(&check_br(BrRole::Leaf, &cert))
    }

    #[test]
    fn generated_names_end_in_a_real_tld_and_use_a_real_country() {
        for seed in 0..200 {
            let mut tc = TestCase::random(seed, Budget::default());
            let name = dns_names().draw(&mut tc).expect("draws");
            let tld = name.rsplit('.').next().expect("a label");
            assert!(TLDS.contains(&tld), "{name}");
            let names = leaf_names().draw(&mut tc).expect("draws");
            assert!(
                names
                    .country
                    .is_none_or(|c| COUNTRIES.contains(&c.as_str()))
            );
        }
    }

    #[test]
    fn check_accepts_an_ipv6_common_name_in_the_text_of_rfc_5952() {
        let pool = KeyPool::new(1);
        let address = "2606:4700::1111";
        let octets = address.parse::<std::net::Ipv6Addr>().expect("an address");
        for (names, common) in [
            (vec![GeneralName::Ip(octets.octets().to_vec())], address),
            (
                vec![GeneralName::Ip(vec![93, 184, 216, 34])],
                "93.184.216.34",
            ),
        ] {
            let (mut b, mut tc) = leaf_parts(&pool);
            let leaf = LeafNames {
                names,
                country: None,
                common_name: Some(common.to_owned()),
            };
            b.install_leaf(leaf, None).expect("installs");
            assert_eq!(labels_of(b, &mut tc, &pool), BTreeSet::new(), "{common}");
        }
        let (mut b, mut tc) = leaf_parts(&pool);
        let leaf = LeafNames {
            names: vec![GeneralName::Ip(octets.octets().to_vec())],
            country: None,
            common_name: Some("2606:4700:0:0:0:0:0:1111".to_owned()),
        };
        b.install_leaf(leaf, None).expect("installs");
        assert!(labels_of(b, &mut tc, &pool).contains("br.leaf.common-name-not-in-san"));
    }

    #[test]
    fn a_constructed_dns_name_is_read_through_its_segments() {
        let pool = KeyPool::new(1);
        for (name, malformed) in [("www.example.com", false), ("a..example.com", true)] {
            let (mut b, mut tc) = leaf_parts(&pool);
            b.install_leaf(names_of(name), None).expect("installs");
            let value = sequence(vec![constructed(
                Class::ContextSpecific,
                2,
                name.as_bytes(),
            )]);
            set(
                &mut b.parts,
                &Extension::new(oid::SUBJECT_ALT_NAME, false, value),
            )
            .expect("sets");
            let found = labels_of(b, &mut tc, &pool);
            assert_eq!(
                found.contains("br.leaf.san-dns-name-malformed"),
                malformed,
                "{name}"
            );
            assert!(!found.contains("br.leaf.common-name-not-in-san"), "{name}");
        }
    }

    #[test]
    fn a_constructed_common_name_is_read_through_its_segments() {
        let pool = KeyPool::new(1);
        let (mut b, mut tc) = leaf_parts(&pool);
        b.install_leaf(names_of("www.example.com"), None)
            .expect("installs");
        let value = constructed(Class::Universal, 12, b"www.example.com");
        let attribute = sequence(vec![crate::asn1::oid(oid::COMMON_NAME), value]);
        b.parts.tbs.subject = sequence(vec![asn1_set(vec![attribute])]);
        assert_eq!(labels_of(b, &mut tc, &pool), BTreeSet::new());
        let (mut b, mut tc) = leaf_parts(&pool);
        b.install_leaf(names_of("www.example.com"), None)
            .expect("installs");
        let attribute = sequence(vec![
            crate::asn1::oid(oid::COMMON_NAME),
            utf8("other.example"),
        ]);
        b.parts.tbs.subject = sequence(vec![asn1_set(vec![attribute])]);
        assert!(labels_of(b, &mut tc, &pool).contains("br.leaf.common-name-not-in-san"));
    }

    #[test]
    fn a_constructed_crl_uri_is_read_through_its_segments() {
        let pool = KeyPool::new(1);
        for (uri, http) in [("http://crl.example/ca.crl", true), ("ldap://x/y", false)] {
            let (mut b, mut tc) = leaf_parts(&pool);
            let name = constructed(Class::ContextSpecific, 6, uri.as_bytes());
            let point = sequence(vec![context_node(0, vec![context_node(0, vec![name])])]);
            set(
                &mut b.parts,
                &Extension::new(oid::CRL_DISTRIBUTION_POINTS, false, sequence(vec![point])),
            )
            .expect("sets");
            let found = labels_of(b, &mut tc, &pool);
            assert_eq!(found.contains("br.crl-dp.not-http-uri"), !http, "{uri}");
        }
    }

    #[test]
    fn a_constructed_key_identifier_is_read_through_its_segments() {
        let pool = KeyPool::new(1);
        for (id, differs) in [(None, false), (Some(vec![1, 2, 3, 4]), true)] {
            let mut tc = TestCase::random(0, Budget::default());
            let kind = KeyKind::Ecdsa(Curve::P256);
            let mut b = generate_parts(
                &mut tc,
                &pool,
                BrRole::Root,
                &BrInput::Drawn {
                    subject: kind,
                    issuer: kind,
                    signing: None,
                },
            )
            .expect("builds");
            let id = id.unwrap_or_else(|| key_identifier(&b.parts.issuer_spki).expect("an id"));
            let value = sequence(vec![constructed(Class::ContextSpecific, 0, &id)]);
            set(
                &mut b.parts,
                &Extension::new(oid::AUTHORITY_KEY_IDENTIFIER, false, value),
            )
            .expect("sets");
            let cert = b.sign(&mut tc, &pool).expect("signs");
            let found = ids(&check_br(BrRole::Root, &cert));
            assert_eq!(found.contains("br.aki.contents"), differs);
        }
    }

    fn root_parts(pool: &KeyPool, kind: KeyKind) -> (BrParts, TestCase) {
        let mut tc = TestCase::random(0, Budget::default());
        let b = generate_parts(
            &mut tc,
            pool,
            BrRole::Root,
            &BrInput::Drawn {
                subject: kind,
                issuer: kind,
                signing: None,
            },
        )
        .expect("builds");
        (b, tc)
    }

    fn found_in(
        role: BrRole,
        mut b: BrParts,
        tc: &mut TestCase,
        pool: &KeyPool,
    ) -> BTreeSet<&'static str> {
        let cert = b.sign(tc, pool).expect("signs");
        b.claims.clear();
        ids(&check_br(role, &cert))
    }

    #[test]
    fn a_dns_name_may_not_have_a_reserved_ldh_label_unless_it_is_an_xn_label() {
        let pool = KeyPool::new(1);
        for (name, flagged) in [
            ("ab--cd.example.com", true),
            ("*.ab--cd.example.com", true),
            ("www.ab--cd.example.com", true),
            ("xn--bcher-kva.example.com", false),
            ("XN--bcher-kva.example.com", false),
            ("a-b--c.example.com", false),
            ("a--b.example.com", false),
        ] {
            let (mut b, mut tc) = leaf_parts(&pool);
            b.install_leaf(names_of(name), None).expect("installs");
            let found = labels_of(b, &mut tc, &pool);
            assert_eq!(
                found.contains("br.leaf.san-dns-name-reserved-ldh"),
                flagged,
                "{name}"
            );
        }
    }

    #[test]
    fn a_reserved_ip_address_in_the_san_is_flagged() {
        let pool = KeyPool::new(1);
        let v6 = |text: &str| {
            text.parse::<std::net::Ipv6Addr>()
                .expect("an address")
                .octets()
                .to_vec()
        };
        let cases = [
            (vec![10, 1, 2, 3], true),
            (vec![11, 1, 2, 3], false),
            (vec![100, 64, 0, 1], true),
            (vec![100, 128, 0, 1], false),
            (vec![127, 0, 0, 1], true),
            (vec![169, 254, 0, 1], true),
            (vec![172, 16, 0, 1], true),
            (vec![172, 31, 255, 255], true),
            (vec![172, 32, 0, 1], false),
            (vec![192, 168, 0, 1], true),
            (vec![192, 169, 0, 1], false),
            (vec![198, 19, 0, 1], true),
            (vec![198, 20, 0, 1], false),
            (vec![203, 0, 113, 9], true),
            (vec![224, 0, 0, 1], false),
            (vec![240, 0, 0, 1], true),
            (vec![255, 255, 255, 255], true),
            (v6("::1"), true),
            (v6("::"), true),
            (v6("::ffff:10.0.0.1"), true),
            (v6("fe80::1"), true),
            (v6("fd00::1"), true),
            (v6("2001:db8::1"), true),
            (v6("2002::1"), true),
            (v6("2606:4700::1111"), false),
            (v6("2001:4860:4860::8888"), false),
        ];
        for (address, flagged) in cases {
            let (mut b, mut tc) = leaf_parts(&pool);
            let leaf = LeafNames {
                names: vec![GeneralName::Ip(address.clone())],
                country: None,
                common_name: None,
            };
            b.install_leaf(leaf, None).expect("installs");
            let found = labels_of(b, &mut tc, &pool);
            assert_eq!(
                found.contains("br.leaf.san-reserved-ip"),
                flagged,
                "{address:?}"
            );
        }
    }

    #[test]
    fn two_common_names_are_flagged_even_when_both_are_in_the_san() {
        let pool = KeyPool::new(1);
        for (count, flagged) in [(1, false), (2, true)] {
            let (mut b, mut tc) = leaf_parts(&pool);
            b.install_leaf(names_of("www.example.com"), None)
                .expect("installs");
            let name = Name(
                (0..count)
                    .map(|_| Rdn::single(Attribute::new(oid::COMMON_NAME, "www.example.com")))
                    .collect(),
            );
            b.parts.tbs.subject = name.to_node();
            let found = labels_of(b, &mut tc, &pool);
            assert_eq!(found.contains("br.leaf.common-name-multiple"), flagged);
            assert!(!found.contains("br.leaf.common-name-not-in-san"));
        }
    }

    #[test]
    fn a_ca_certificate_that_ends_before_it_starts_is_flagged() {
        let pool = KeyPool::new(1);
        let kind = KeyKind::Ecdsa(Curve::P256);
        for role in [BrRole::Root, BrRole::Intermediate] {
            for (extra, flagged) in [(2, false), (1, false), (0, false), (-1, true)] {
                let mut tc = TestCase::random(0, Budget::default());
                let mut b = generate_parts(
                    &mut tc,
                    &pool,
                    role,
                    &BrInput::Drawn {
                        subject: kind,
                        issuer: kind,
                        signing: None,
                    },
                )
                .expect("builds");
                let start = b.not_before;
                // notAfter == notBefore is a period of one second.
                b.set_validity(start, start + extra).expect("times");
                let found = found_in(role, b, &mut tc, &pool);
                assert_eq!(
                    found.contains("br.ca.validity-reversed"),
                    flagged,
                    "{role:?}"
                );
            }
        }
    }

    #[test]
    fn the_validity_of_a_root_is_counted_through_the_last_second() {
        let pool = KeyPool::new(1);
        let kind = KeyKind::Ecdsa(Curve::P256);
        // 2922 days less a second is 2922 days; one second less is 2921.
        for (period, flagged) in [
            (2922 * DAY - 2, true),
            (2922 * DAY - 1, false),
            (9132 * DAY - 1, false),
            (9132 * DAY, true),
        ] {
            let (mut b, mut tc) = root_parts(&pool, kind);
            let start = b.not_before;
            b.set_validity(start, start + period).expect("times");
            let found = found_in(BrRole::Root, b, &mut tc, &pool);
            assert_eq!(
                found.contains("br.root.validity-out-of-range"),
                flagged,
                "{period}"
            );
        }
    }

    #[test]
    fn a_root_signed_with_the_wrong_hash_for_its_curve_is_flagged() {
        let pool = KeyPool::new(1);
        for (kind, curve) in [
            (KeyKind::Ecdsa(Curve::P256), Curve::P256),
            (KeyKind::Ecdsa(Curve::P384), Curve::P384),
        ] {
            for other in [Curve::P256, Curve::P384, Curve::P521] {
                let (mut b, mut tc) = root_parts(&pool, kind);
                b.parts.tbs.signature =
                    crate::pki::signature_algorithm(crate::pki::SignatureAlgorithm::Ecdsa(other));
                let found = found_in(BrRole::Root, b, &mut tc, &pool);
                assert_eq!(
                    found.contains("br.signature.ecdsa-algorithm-mismatch"),
                    other != curve,
                    "{kind:?} {other:?}"
                );
            }
        }
        let (b, mut tc) = root_parts(&pool, KeyKind::Rsa(2048));
        let found = found_in(BrRole::Root, b, &mut tc, &pool);
        assert!(!found.contains("br.signature.ecdsa-algorithm-mismatch"));
    }

    #[test]
    fn a_serial_number_has_low_entropy_only_below_eight_octets() {
        let pool = KeyPool::new(1);
        let cases = [
            (vec![0x7f; 7], true),
            (vec![1, 2, 3, 4, 5, 6, 7], true),
            // A 64-bit draw may start with a small octet: 57 bits.
            (vec![1, 2, 3, 4, 5, 6, 7, 8], false),
            (vec![0x80, 2, 3, 4, 5, 6, 7, 8], false),
            (vec![0x7f; 20], false),
        ];
        for (magnitude, flagged) in cases {
            let (mut b, mut tc) = leaf_parts(&pool);
            b.parts.tbs.serial = Serial::from_magnitude(&magnitude)
                .expect("a serial")
                .to_node();
            let found = labels_of(b, &mut tc, &pool);
            assert_eq!(
                found.contains("br.serial.low-entropy"),
                flagged,
                "{magnitude:?}"
            );
        }
    }

    fn from_hex(hex: &str) -> Node {
        let digits: Vec<u8> = hex.bytes().filter(u8::is_ascii_hexdigit).collect();
        let der: Vec<u8> = digits
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).expect("ascii"), 16))
            .collect::<Result<_, _>>()
            .expect("hex");
        parse(&der, Limits::default())
            .expect("parses")
            .to_node()
            .expect("one root")
    }

    /// Both algorithm fields of `cert` made `algorithm`.
    fn with_algorithm(cert: &Node, algorithm: &Node) -> Node {
        let mut cert = cert.clone();
        let Body::Constructed(parts) = &mut cert.body else {
            panic!("a SEQUENCE");
        };
        let Body::Constructed(tbs) = &mut parts[0].body else {
            panic!("a SEQUENCE");
        };
        tbs[2] = algorithm.clone();
        parts[1] = algorithm.clone();
        cert
    }

    #[test]
    fn check_accepts_the_signature_algorithms_of_7_1_3_2_byte_for_byte() {
        //= .duvet/specifications/cabforum/BR.md#7-1-3-2-1-rsa
        //= type=test
        //# 304106092a864886f70d01010a3034a00f300d0609608648016503040201
        //# 0500a11c301a06092a864886f70d010108300d0609608648016503040201
        //# 0500a203020120
        //= .duvet/specifications/cabforum/BR.md#7-1-3-2-1-rsa
        //= type=test
        //# 304106092a864886f70d01010a3034a00f300d0609608648016503040202
        //# 0500a11c301a06092a864886f70d010108300d0609608648016503040202
        //# 0500a203020130
        //= .duvet/specifications/cabforum/BR.md#7-1-3-2-1-rsa
        //= type=test
        //# 304106092a864886f70d01010a3034a00f300d0609608648016503040203
        //# 0500a11c301a06092a864886f70d010108300d0609608648016503040203
        //# 0500a203020140
        let pool = KeyPool::new(1);
        let (b, mut tc) = leaf_parts(&pool);
        let cert = b.sign(&mut tc, &pool).expect("signs");
        let accepted = [
            "304106092a864886f70d01010a3034a00f300d0609608648016503040201
             0500a11c301a06092a864886f70d010108300d0609608648016503040201
             0500a203020120",
            "304106092a864886f70d01010a3034a00f300d0609608648016503040202
             0500a11c301a06092a864886f70d010108300d0609608648016503040202
             0500a203020130",
            "304106092a864886f70d01010a3034a00f300d0609608648016503040203
             0500a11c301a06092a864886f70d010108300d0609608648016503040203
             0500a203020140",
            "300d06092a864886f70d01010b0500",
            "300a06082a8648ce3d040302",
        ];
        for hex in accepted {
            let found = ids(&check_br(
                BrRole::Leaf,
                &with_algorithm(&cert, &from_hex(hex)),
            ));
            assert!(
                !found.contains("br.signature.algorithm-not-allowed"),
                "{hex}"
            );
            assert!(!found.contains("br.signature.algorithm-mismatch"), "{hex}");
        }
        // The salt length of PSS with SHA-384 is 48 bytes, not 47 or 64.
        for salt in ["2f", "40"] {
            let hex = format!(
                "304106092a864886f70d01010a3034a00f300d0609608648016503040202
                 0500a11c301a06092a864886f70d010108300d0609608648016503040202
                 0500a2030201{salt}"
            );
            let found = ids(&check_br(
                BrRole::Leaf,
                &with_algorithm(&cert, &from_hex(&hex)),
            ));
            assert!(
                found.contains("br.signature.algorithm-not-allowed"),
                "{salt}"
            );
        }
    }

    #[test]
    fn a_root_whose_key_is_written_differently_from_its_issuers_is_still_self_signed() {
        let pool = KeyPool::new(1);
        let kind = KeyKind::Ecdsa(Curve::P256);
        let (mut b, mut tc) = root_parts(&pool, kind);
        remove(&mut b.parts, oid::AUTHORITY_KEY_IDENTIFIER);
        let Body::Constructed(spki) = &mut b.parts.tbs.spki.body else {
            panic!("a SEQUENCE");
        };
        let Body::Constructed(algorithm) = &mut spki[0].body else {
            panic!("a SEQUENCE");
        };
        algorithm.truncate(1);
        assert_ne!(b.parts.tbs.spki, b.parts.issuer_spki);
        let cert = b.sign(&mut tc, &pool).expect("signs");
        let labels: BTreeSet<_> = crate::asn1::collect_labels(&cert)
            .into_iter()
            .map(|(_, label)| label.id)
            .collect();
        assert!(!labels.contains("pki.aki.missing"), "{labels:?}");
    }

    #[test]
    fn the_size_of_an_rsa_modulus_is_checked() {
        let pool = KeyPool::new(1);
        let profile = BrLeaf::new(KeyKind::Rsa(2048))
            .expect("a BR key")
            .with_violations(Violations::Never);
        let case = case_of(&profile, &pool, 0).expect("generates");
        let cert = tree(&case);
        for (bits, small, odd) in [
            (2048, false, false),
            (4096, false, false),
            (2056, false, false),
            (2049, false, true),
            (2040, true, false),
            (1025, true, true),
            (512, true, false),
        ] {
            let found = ids(&check_br(
                BrRole::Leaf,
                &with_spki(&cert, rsa_modulus_of_bits(bits)),
            ));
            assert_eq!(found.contains("br.key.rsa-too-small"), small, "{bits}");
            assert_eq!(
                found.contains("br.key.rsa-modulus-not-multiple-of-8"),
                odd,
                "{bits}"
            );
        }
    }

    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn the_engine_runs_each_profile_and_a_conforming_case_passes_every_oracle() {
        let pool = KeyPool::new(7);
        for role in ROLES {
            for kind in [
                KeyKind::Ecdsa(Curve::P256),
                KeyKind::Ecdsa(Curve::P384),
                KeyKind::Rsa(2048),
            ] {
                let profile = profile(role, kind, Violations::Never);
                let cfg = RunConfig {
                    seed: 11,
                    max_cases: 30,
                    ..RunConfig::default()
                };
                let report = run(
                    &cfg,
                    &|tc: &mut TestCase| profile.generate(tc, &pool),
                    |case: &Case| {
                        let fail = |what: &str| Failure {
                            message: format!("{what}: {case:?}"),
                            origin: what.to_owned(),
                        };
                        if facts(&case.der) != 0 {
                            return Err(fail("the reader found a fact"));
                        }
                        if !profile.check(&tree(case)).is_empty() {
                            return Err(fail("check found a label"));
                        }
                        if !case.labels.is_empty() {
                            return Err(fail("the tree has a label"));
                        }
                        Ok(())
                    },
                );
                assert_eq!(
                    report.stop_reason,
                    StopReason::Completed,
                    "{role:?} {kind:?}"
                );
                assert_eq!(report.cases_run, 30);
                assert_eq!(report.invalid + report.overrun, 0, "{role:?} {kind:?}");
            }
        }
    }

    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn random_violations_come_up_for_each_profile_and_check_agrees_with_the_tree() {
        let pool = KeyPool::new(7);
        for role in ROLES {
            let profile = profile(role, KeyKind::Ecdsa(Curve::P256), Violations::Random);
            let seen = std::cell::RefCell::new(BTreeSet::new());
            let report = run(
                &RunConfig {
                    max_cases: 600,
                    ..RunConfig::default()
                },
                &|tc: &mut TestCase| profile.generate(tc, &pool),
                |case: &Case| {
                    seen.borrow_mut().extend(br_only(claimed(case)));
                    if has_encoding_deviation(&case.labels) {
                        return Ok(());
                    }
                    let wanted: BTreeSet<&str> = br_only(claimed(case))
                        .into_iter()
                        .filter(|id| !BR_NOT_CHECKED.contains(id))
                        .collect();
                    let found = ids(&profile.check(&tree(case)));
                    if found == wanted {
                        Ok(())
                    } else {
                        Err(Failure {
                            message: format!("{found:?} != {wanted:?}"),
                            origin: "check disagrees".to_owned(),
                        })
                    }
                },
            );
            assert_eq!(
                report.stop_reason,
                StopReason::Completed,
                "{role:?} {report:?}"
            );
            let seen = seen.into_inner();
            let possible: BTreeSet<&str> = br_catalog()
                .iter()
                .filter(|e| e.roles.contains(&role))
                .map(|e| e.label.id)
                .collect();
            let missing: Vec<_> = possible.difference(&seen).collect();
            assert!(missing.len() < 6, "{role:?} never made {missing:?}");
        }
    }

    /// Runs the profile under the engine until a case has `label`, shrinks
    /// it, and returns the labels of the shrunk case.
    fn shrunk_labels(
        role: BrRole,
        kind: KeyKind,
        pool: &KeyPool,
        label: &'static str,
    ) -> BTreeSet<&'static str> {
        let profile = profile(role, kind, Violations::Random);
        let report = run(
            &RunConfig {
                seed: 3,
                max_cases: 20_000,
                ..RunConfig::default()
            },
            &|tc: &mut TestCase| profile.generate(tc, pool),
            |case: &Case| {
                // Another route to the label, an encoding deviation that
                // leaves nothing to read, is a different case.
                if claimed(case).contains(label) && !has_encoding_deviation(&case.labels) {
                    Err(Failure {
                        message: format!("has {label}"),
                        origin: label.to_owned(),
                    })
                } else {
                    Ok(())
                }
            },
        );
        let failure = report
            .failure
            .unwrap_or_else(|| panic!("{label} never came up"));
        let mut tc = TestCase::replay(failure.case.choices, Tail::Simplest, Budget::default());
        claimed(&profile.generate(&mut tc, pool).expect("replays"))
    }

    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn a_failing_violation_shrinks_to_a_certificate_with_only_that_violation() {
        let pool = KeyPool::new(7);
        let kind = KeyKind::Ecdsa(Curve::P256);
        let cases = [
            (
                BrRole::Leaf,
                "br.leaf.validity-too-long",
                vec!["br.leaf.validity-not-recommended"],
            ),
            (BrRole::Leaf, "br.eku.forbidden-purpose", vec![]),
            (BrRole::Leaf, "br.aki.missing", vec!["pki.aki.missing"]),
            (BrRole::Leaf, "br.leaf.not-before-out-of-range", vec![]),
            (BrRole::Intermediate, "br.crl-dp.missing", vec![]),
            (BrRole::Intermediate, "br.policy.reserved-count", vec![]),
            (BrRole::Root, "br.root.eku-present", vec![]),
            (BrRole::Root, "br.root.validity-out-of-range", vec![]),
        ];
        for (role, label, implied) in cases {
            let labels = shrunk_labels(role, kind, &pool, label);
            let mut want = BTreeSet::from([label]);
            want.extend(implied);
            assert_eq!(labels, want, "{role:?} {label}");
        }
    }

    #[test]
    fn the_simplest_certificate_of_each_entry_carries_only_its_own_labels() {
        let pool = KeyPool::new(1);
        let kind = KeyKind::Ecdsa(Curve::P256);
        for role in ROLES {
            for (index, entry) in br_catalog().iter().enumerate() {
                if !entry.roles.contains(&role) {
                    continue;
                }
                let profile = profile(role, kind, Violations::Entry(index));
                let mut tc = TestCase::replay(Vec::new(), Tail::Simplest, Budget::default());
                let case = profile.generate(&mut tc, &pool).expect("generates");
                let labels = claimed(&case);
                assert!(
                    labels.contains(entry.label.id),
                    "{role:?} {}",
                    entry.label.id
                );
                let allowed: BTreeSet<&str> = extras(entry.label.id)
                    .iter()
                    .copied()
                    .chain([entry.label.id])
                    .collect();
                assert!(
                    labels.is_subset(&allowed),
                    "{role:?} {}: {labels:?}",
                    entry.label.id
                );
            }
        }
    }

    #[test]
    fn every_label_has_a_level_and_a_clause_in_the_baseline_requirements() {
        for (label, _) in BR_LABELS {
            assert!(label.id.starts_with("br."));
            assert!(!label.clause.is_empty(), "{}", label.id);
            for clause in label.clause {
                assert!(
                    clause.starts_with(".duvet/specifications/cabforum/BR.md#"),
                    "{}",
                    label.id
                );
            }
        }
        let unique: BTreeSet<_> = BR_LABELS.iter().map(|(l, _)| l.id).collect();
        assert_eq!(unique.len(), BR_LABELS.len());
    }

    #[test]
    fn the_generic_profile_does_not_use_the_br_signing_years() {
        // The Rfc5280 profile still draws from 2000 to 2060.
        let pool = KeyPool::new(1);
        let profile = Rfc5280::new(KeyKind::Ed25519).with_violations(Violations::Never);
        assert!(case_of(&profile, &pool, 1).is_ok());
    }
}
