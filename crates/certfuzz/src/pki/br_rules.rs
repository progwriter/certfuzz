// SPDX-License-Identifier: Apache-2.0
//! The CA/Browser Forum Baseline Requirements (v2.3.1) as rules: the
//! `br.*` labels, each with the level of its keyword, and [`check_br`],
//! which decides them from a certificate tree.
//!
//! A `br.*` label is one rule of one profile table, and says nothing about
//! RFC 5280; a certificate that breaks a rule of RFC 5280 as well carries
//! the `pki.*` label too. Which keyword a rule has is [`BrLevel`]: a MUST
//! (NOT) is [`BrLevel::Must`], a SHOULD, [`BrLevel::Should`], and a SHOULD NOT
//! or NOT RECOMMENDED, [`BrLevel::NotRecommended`].
//!
//! # Known gaps
//!
//! Rules of the profiles that [`check_br`] does not decide yet:
//!
//! - a dNSName that ends in `in-addr.arpa` or `ip6.arpa` (effective 2026-03-15);
//! - the contents of the certificatePolicies of a root (it is only flagged as
//!   present), and the policy qualifiers beyond their type;
//! - the string types and lengths of the subject attributes (7.1.4.2);
//! - the `minimum` and `maximum` of a nameConstraints subtree;
//! - an authorityInfoAccess or cRLDistributionPoints location that is not a
//!   URI (the point of the CRL is, an AIA location is not looked at);
//! - the hash a subordinate or subscriber certificate is signed with for its
//!   issuer's ECDSA curve: the issuer's key is not in the certificate, so only
//!   a root's is decided.
//!
//! Owns the labels, their levels and the decision of each from a tree.
//! Must not contain generators or the violation entries.

use std::net::{Ipv4Addr, Ipv6Addr};

use super::algorithm::{
    Curve, Hash, PublicKeyAlgorithm, SignatureAlgorithm, public_key_algorithm, signature_algorithm,
};
use super::alt_name::context;
use super::oid::{self, Arcs};
use super::tbs_view::{
    Decoded, basic_constraints, extension_list, find_extension, is_v3, key_usage, string_octets,
    value_root,
};
use super::{KeyUsage, Time};
use crate::asn1::{
    Body, CivilTime, Class, EncodeLimits, Label, LabelKind, Node, Visibility, encode,
    oid as oid_node,
};

/// How strong the keyword of a Baseline Requirements rule is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BrLevel {
    /// MUST or MUST NOT.
    Must,
    /// SHOULD.
    Should,
    /// SHOULD NOT or NOT RECOMMENDED.
    NotRecommended,
}

/// Which certificate profile of the Baseline Requirements.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BrRole {
    /// A Root CA certificate (7.1.2.1).
    Root,
    /// A TLS Subordinate CA certificate (7.1.2.6).
    Intermediate,
    /// A domain validated Subscriber certificate (7.1.2.7, 7.1.2.7.2).
    Leaf,
}

//= .duvet/specifications/cabforum/BR.md#7-1-1-version-number-s
//= type=test
//# Certificates MUST be of type X.509 v3.
/// The version is not v3.
pub(super) const VERSION_NOT_V3: Label = Label {
    id: "br.version.not-v3",
    clause: &[".duvet/specifications/cabforum/BR.md#7-1-1-version-number-s"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-1-root-ca-certificate-profile
//= type=test
//# |     `serialNumber`         | MUST be a non-sequential number greater than zero (0) and less than 2¹⁵⁹ containing at least 64 bits of output from a CSPRNG. |
//= .duvet/specifications/cabforum/BR.md#7-1-2-6-tls-subordinate-ca-certificate-profile
//= type=test
//# |     `serialNumber`         | MUST be a non-sequential number greater than zero (0) and less than 2¹⁵⁹ containing at least 64 bits of output from a CSPRNG. |
//= .duvet/specifications/cabforum/BR.md#7-1-2-7-subscriber-server-certificate-profile
//= type=test
//# |     `serialNumber`         | MUST be a non-sequential number greater than zero (0) and less than 2¹⁵⁹ containing at least 64 bits of output from a CSPRNG. |
/// The serial number is not greater than zero and less than 2^159.
pub(super) const SERIAL_OUT_OF_RANGE: Label = Label {
    id: "br.serial.out-of-range",
    clause: &[
        ".duvet/specifications/cabforum/BR.md#7-1-2-1-root-ca-certificate-profile",
        ".duvet/specifications/cabforum/BR.md#7-1-2-6-tls-subordinate-ca-certificate-profile",
        ".duvet/specifications/cabforum/BR.md#7-1-2-7-subscriber-server-certificate-profile",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

/// The serial number has fewer than 8 octets (at most 56 bits), so it cannot hold 64 bits from a CSPRNG even with a small leading octet.
pub(super) const SERIAL_LOW_ENTROPY: Label = Label {
    id: "br.serial.low-entropy",
    clause: &[
        ".duvet/specifications/cabforum/BR.md#7-1-2-1-root-ca-certificate-profile",
        ".duvet/specifications/cabforum/BR.md#7-1-2-6-tls-subordinate-ca-certificate-profile",
        ".duvet/specifications/cabforum/BR.md#7-1-2-7-subscriber-server-certificate-profile",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-1-root-ca-certificate-profile
//= type=test
//# |     `issuerUniqueID`       | MUST NOT be present |
//= .duvet/specifications/cabforum/BR.md#7-1-2-1-root-ca-certificate-profile
//= type=test
//# |     `subjectUniqueID`      | MUST NOT be present |
//= .duvet/specifications/cabforum/BR.md#7-1-2-6-tls-subordinate-ca-certificate-profile
//= type=test
//# |     `issuerUniqueID`       | MUST NOT be present |
//= .duvet/specifications/cabforum/BR.md#7-1-2-6-tls-subordinate-ca-certificate-profile
//= type=test
//# |     `subjectUniqueID`      | MUST NOT be present |
//= .duvet/specifications/cabforum/BR.md#7-1-2-7-subscriber-server-certificate-profile
//= type=test
//# |     `issuerUniqueID`       | MUST NOT be present |
//= .duvet/specifications/cabforum/BR.md#7-1-2-7-subscriber-server-certificate-profile
//= type=test
//# |     `subjectUniqueID`      | MUST NOT be present |
/// A unique identifier is present.
pub(super) const UNIQUE_ID_PRESENT: Label = Label {
    id: "br.unique-id.present",
    clause: &[
        ".duvet/specifications/cabforum/BR.md#7-1-2-1-root-ca-certificate-profile",
        ".duvet/specifications/cabforum/BR.md#7-1-2-6-tls-subordinate-ca-certificate-profile",
        ".duvet/specifications/cabforum/BR.md#7-1-2-7-subscriber-server-certificate-profile",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-3-2-signature-algorithmidentifier
//= type=test
//# No other encodings are permitted for these fields.
/// A signature AlgorithmIdentifier is not one of the byte strings of 7.1.3.2.
pub(super) const SIGNATURE_ALGORITHM_NOT_ALLOWED: Label = Label {
    id: "br.signature.algorithm-not-allowed",
    clause: &[".duvet/specifications/cabforum/BR.md#7-1-3-2-signature-algorithmidentifier"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-1-root-ca-certificate-profile
//= type=test
//# | `signatureAlgorithm`       | Encoded value MUST be byte-for-byte identical to the `tbsCertificate.signature` |
//= .duvet/specifications/cabforum/BR.md#7-1-2-6-tls-subordinate-ca-certificate-profile
//= type=test
//# | `signatureAlgorithm`       | Encoded value MUST be byte-for-byte identical to the `tbsCertificate.signature`. |
//= .duvet/specifications/cabforum/BR.md#7-1-2-7-subscriber-server-certificate-profile
//= type=test
//# | `signatureAlgorithm`       | Encoded value MUST be byte-for-byte identical to the `tbsCertificate.signature`. |
/// The signatureAlgorithm differs byte for byte from the signature field of the TBSCertificate.
pub(super) const SIGNATURE_ALGORITHM_MISMATCH: Label = Label {
    id: "br.signature.algorithm-mismatch",
    clause: &[
        ".duvet/specifications/cabforum/BR.md#7-1-2-1-root-ca-certificate-profile",
        ".duvet/specifications/cabforum/BR.md#7-1-2-6-tls-subordinate-ca-certificate-profile",
        ".duvet/specifications/cabforum/BR.md#7-1-2-7-subscriber-server-certificate-profile",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#6-1-5-key-sizes
//= type=test
//# No other algorithms or key sizes are permitted.
//= .duvet/specifications/cabforum/BR.md#7-1-3-1-subjectpublickeyinfo
//= type=test
//# The following requirements apply to the `subjectPublicKeyInfo` field within a Certificate or Precertificate. No other encodings are permitted.
/// The key is not an RSA or ECDSA key of a permitted family (6.1.5, 7.1.3.1).
pub(super) const KEY_ALGORITHM_NOT_ALLOWED: Label = Label {
    id: "br.key.algorithm-not-allowed",
    clause: &[
        ".duvet/specifications/cabforum/BR.md#6-1-5-key-sizes",
        ".duvet/specifications/cabforum/BR.md#7-1-3-1-subjectpublickeyinfo",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-3-1-1-rsa
//= type=test
//# When encoded, the `AlgorithmIdentifier` for RSA keys MUST be byte-for-byte identical with the following hex-encoded bytes: `300d06092a864886f70d0101010500`
//= .duvet/specifications/cabforum/BR.md#7-1-3-1-2-ecdsa
//= type=test
//# When encoded, the `AlgorithmIdentifier` for ECDSA keys MUST be byte-for-byte identical with the following hex-encoded bytes:
/// The AlgorithmIdentifier of an RSA or ECDSA key is not byte for byte one of 7.1.3.1.
pub(super) const KEY_ALGORITHM_ENCODING: Label = Label {
    id: "br.key.algorithm-encoding",
    clause: &[
        ".duvet/specifications/cabforum/BR.md#7-1-3-1-1-rsa",
        ".duvet/specifications/cabforum/BR.md#7-1-3-1-2-ecdsa",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#6-1-5-key-sizes
//= type=test
//# - Ensure that the modulus size, when encoded, is at least 2048 bits, and;
/// An RSA modulus has fewer than 2048 bits.
pub(super) const KEY_RSA_TOO_SMALL: Label = Label {
    id: "br.key.rsa-too-small",
    clause: &[".duvet/specifications/cabforum/BR.md#6-1-5-key-sizes"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#6-1-5-key-sizes
//= type=test
//# - Ensure that the modulus size, in bits, is evenly divisible by 8.
/// The size of an RSA modulus in bits is not divisible by 8.
pub(super) const KEY_RSA_MODULUS_NOT_MULTIPLE_OF_8: Label = Label {
    id: "br.key.rsa-modulus-not-multiple-of-8",
    clause: &[".duvet/specifications/cabforum/BR.md#6-1-5-key-sizes"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-4-1-name-encoding
//= type=test
//# - Each `RelativeDistinguishedName` MUST contain exactly one `AttributeTypeAndValue`.
/// A RelativeDistinguishedName has more or fewer than one attribute.
pub(super) const NAME_MULTI_VALUED_RDN: Label = Label {
    id: "br.name.multi-valued-rdn",
    clause: &[".duvet/specifications/cabforum/BR.md#7-1-4-1-name-encoding"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-4-1-name-encoding
//= type=test
//# - Each `RelativeDistinguishedName`, if present, is encoded within the `RDNSequence` in the order that it appears in [Section 7.1.4.2](#7142-subject-attribute-encoding).
/// The RDNs are not in the order of 7.1.4.2.
pub(super) const NAME_ATTRIBUTE_ORDER: Label = Label {
    id: "br.name.attribute-order",
    clause: &[".duvet/specifications/cabforum/BR.md#7-1-4-1-name-encoding"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-7-6-subscriber-certificate-extensions
//= type=test
//# | Any other extension               | NOT RECOMMENDED | -            | See [Section 7.1.2.11.5](#712115-other-extensions) |
/// An extension that the profile does not list.
pub(super) const EXTENSION_OTHER: Label = Label {
    id: "br.extension.other",
    clause: &[".duvet/specifications/cabforum/BR.md#7-1-2-7-6-subscriber-certificate-extensions"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-1-3-root-ca-authority-key-identifier
//= type=test
//# | `keyIdentifier`             | MUST be present. MUST be identical to the `subjectKeyIdentifier` field. |
//= .duvet/specifications/cabforum/BR.md#7-1-2-1-3-root-ca-authority-key-identifier
//= type=test
//# | `authorityCertIssuer`       | MUST NOT be present |
//= .duvet/specifications/cabforum/BR.md#7-1-2-1-3-root-ca-authority-key-identifier
//= type=test
//# | `authorityCertSerialNumber` | MUST NOT be present |
//= .duvet/specifications/cabforum/BR.md#7-1-2-11-1-authority-key-identifier
//= type=test
//# | `authorityCertIssuer`       | MUST NOT be present |
//= .duvet/specifications/cabforum/BR.md#7-1-2-11-1-authority-key-identifier
//= type=test
//# | `authorityCertSerialNumber` | MUST NOT be present |
/// An authorityKeyIdentifier has no keyIdentifier, has authorityCertIssuer or authorityCertSerialNumber, or (in a root) a keyIdentifier that is not the subjectKeyIdentifier.
pub(super) const AKI_CONTENTS: Label = Label {
    id: "br.aki.contents",
    clause: &[
        ".duvet/specifications/cabforum/BR.md#7-1-2-1-3-root-ca-authority-key-identifier",
        ".duvet/specifications/cabforum/BR.md#7-1-2-11-1-authority-key-identifier",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-1-1-root-ca-validity
//= type=test
//# | `notBefore` | One day prior to the time of signing | The time of signing |
//= .duvet/specifications/cabforum/BR.md#7-1-2-10-1-ca-certificate-validity
//= type=test
//# | `notBefore` | One day prior to the time of signing | The time of signing |
//= .duvet/specifications/cabforum/BR.md#7-1-2-10-1-ca-certificate-validity
//= type=test
//# | `notAfter`  | The time of signing | Unspecified |
/// A CA certificate whose notBefore is not between one day before signing and signing, or whose notAfter is before signing.
pub(super) const CA_NOT_BEFORE_OUT_OF_RANGE: Label = Label {
    id: "br.ca.not-before-out-of-range",
    clause: &[
        ".duvet/specifications/cabforum/BR.md#7-1-2-1-1-root-ca-validity",
        ".duvet/specifications/cabforum/BR.md#7-1-2-10-1-ca-certificate-validity",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-1-2-root-ca-extensions
//= type=test
//# | `basicConstraints`                | MUST            | Y            | See [Section 7.1.2.1.4](#71214-root-ca-basic-constraints) |
//= .duvet/specifications/cabforum/BR.md#7-1-2-6-1-tls-subordinate-ca-extensions
//= type=test
//# | `basicConstraints`                | MUST            | Y                     | See [Section 7.1.2.10.4](#712104-ca-certificate-basic-constraints) |
//= .duvet/specifications/cabforum/BR.md#7-1-2-1-4-root-ca-basic-constraints
//= type=test
//# | `cA`                | MUST be set TRUE |
//= .duvet/specifications/cabforum/BR.md#7-1-2-10-4-ca-certificate-basic-constraints
//= type=test
//# | `cA`                | MUST be set TRUE |
/// A CA certificate whose basicConstraints is absent, not critical or has cA FALSE.
pub(super) const CA_BASIC_CONSTRAINTS_INVALID: Label = Label {
    id: "br.ca.basic-constraints-invalid",
    clause: &[
        ".duvet/specifications/cabforum/BR.md#7-1-2-1-2-root-ca-extensions",
        ".duvet/specifications/cabforum/BR.md#7-1-2-6-1-tls-subordinate-ca-extensions",
        ".duvet/specifications/cabforum/BR.md#7-1-2-1-4-root-ca-basic-constraints",
        ".duvet/specifications/cabforum/BR.md#7-1-2-10-4-ca-certificate-basic-constraints",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-1-2-root-ca-extensions
//= type=test
//# | `keyUsage`                        | MUST            | Y            | See [Section 7.1.2.10.7](#712107-ca-certificate-key-usage) |
//= .duvet/specifications/cabforum/BR.md#7-1-2-6-1-tls-subordinate-ca-extensions
//= type=test
//# | `keyUsage`                        | MUST            | Y                     | See [Section 7.1.2.10.7](#712107-ca-certificate-key-usage) |
/// A CA certificate without keyUsage.
pub(super) const CA_KEY_USAGE_MISSING: Label = Label {
    id: "br.ca.key-usage-missing",
    clause: &[
        ".duvet/specifications/cabforum/BR.md#7-1-2-1-2-root-ca-extensions",
        ".duvet/specifications/cabforum/BR.md#7-1-2-6-1-tls-subordinate-ca-extensions",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

/// A CA certificate whose keyUsage is not critical.
pub(super) const CA_KEY_USAGE_NOT_CRITICAL: Label = Label {
    id: "br.ca.key-usage-not-critical",
    clause: &[
        ".duvet/specifications/cabforum/BR.md#7-1-2-1-2-root-ca-extensions",
        ".duvet/specifications/cabforum/BR.md#7-1-2-6-1-tls-subordinate-ca-extensions",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-10-7-ca-certificate-key-usage
//= type=test
//# | `digitalSignature` | Y             | N[^ocsp_signing] |
//= .duvet/specifications/cabforum/BR.md#7-1-2-10-7-ca-certificate-key-usage
//= type=test
//# | `keyEncipherment`  | N             | --               |
//= .duvet/specifications/cabforum/BR.md#7-1-2-10-7-ca-certificate-key-usage
//= type=test
//# | `keyCertSign`      | Y             | Y                |
//= .duvet/specifications/cabforum/BR.md#7-1-2-10-7-ca-certificate-key-usage
//= type=test
//# | `cRLSign`          | Y             | Y                |
/// A CA keyUsage without keyCertSign or cRLSign, or with a bit besides digitalSignature.
pub(super) const CA_KEY_USAGE_BITS: Label = Label {
    id: "br.ca.key-usage-bits",
    clause: &[".duvet/specifications/cabforum/BR.md#7-1-2-10-7-ca-certificate-key-usage"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-1-2-root-ca-extensions
//= type=test
//# | `subjectKeyIdentifier`            | MUST            | N            | See [Section 7.1.2.11.4](#712114-subject-key-identifier) |
//= .duvet/specifications/cabforum/BR.md#7-1-2-6-1-tls-subordinate-ca-extensions
//= type=test
//# | `subjectKeyIdentifier`            | MUST            | N                     | See [Section 7.1.2.11.4](#712114-subject-key-identifier) |
/// A CA certificate without subjectKeyIdentifier.
pub(super) const CA_SKI_MISSING: Label = Label {
    id: "br.ca.ski-missing",
    clause: &[
        ".duvet/specifications/cabforum/BR.md#7-1-2-1-2-root-ca-extensions",
        ".duvet/specifications/cabforum/BR.md#7-1-2-6-1-tls-subordinate-ca-extensions",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-10-2-ca-certificate-naming
//= type=test
//# | `countryName`            | MUST            | The two-letter ISO 3166-1 country code for the country in which the CA's place of business is located. | [Section 3.2.2.3](#3223-verification-of-country) |
//= .duvet/specifications/cabforum/BR.md#7-1-2-10-2-ca-certificate-naming
//= type=test
//# | `organizationName`       | MUST            | The CA's name or DBA. The CA MAY include information in this field that differs slightly from the verified name, such as common variations or abbreviations, provided that the CA documents the difference and any abbreviations used are locally accepted abbreviations; e.g. if the official record shows "Company Name Incorporated", the CA MAY use "Company Name Inc." or "Company Name". | [Section 3.2.2.2](#3222-dbatradename) |
//= .duvet/specifications/cabforum/BR.md#7-1-2-10-2-ca-certificate-naming
//= type=test
//# | `organizationalUnitName`  | This attribute MUST NOT be included in Root CA Certificates defined in [Section 7.1.2.1](#7121-root-ca-certificate-profile) or TLS Subordinate CA Certificates defined in [Section 7.1.2.5](#7125-technically-constrained-tls-subordinate-ca-certificate-profile) or Technically-Constrained TLS Subordinate CA Certificates defined in [Section 7.1.2.6](#7126-tls-subordinate-ca-certificate-profile). This attribute SHOULD NOT be included in other types of CA Certificates. | -           | -           |
//= .duvet/specifications/cabforum/BR.md#7-1-2-10-2-ca-certificate-naming
//= type=test
//# | `commonName`             | MUST            | The contents SHOULD be an identifier for the certificate such that the certificate's Name is unique across all certificates issued by the issuing certificate. | |
/// A CA subject without countryName, organizationName or commonName, or with organizationalUnitName.
pub(super) const CA_SUBJECT_ATTRIBUTES: Label = Label {
    id: "br.ca.subject-attributes",
    clause: &[".duvet/specifications/cabforum/BR.md#7-1-2-10-2-ca-certificate-naming"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-6-1-tls-subordinate-ca-extensions
//= type=test
//# | `authorityKeyIdentifier`          | MUST            | N                     | See [Section 7.1.2.11.1](#712111-authority-key-identifier) |
//= .duvet/specifications/cabforum/BR.md#7-1-2-7-6-subscriber-certificate-extensions
//= type=test
//# | `authorityKeyIdentifier`          | MUST            | N            | See [Section 7.1.2.11.1](#712111-authority-key-identifier) |
/// A certificate that is not a root has no authorityKeyIdentifier.
pub(super) const AKI_MISSING: Label = Label {
    id: "br.aki.missing",
    clause: &[
        ".duvet/specifications/cabforum/BR.md#7-1-2-6-1-tls-subordinate-ca-extensions",
        ".duvet/specifications/cabforum/BR.md#7-1-2-7-6-subscriber-certificate-extensions",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-6-1-tls-subordinate-ca-extensions
//= type=test
//# | `certificatePolicies`             | MUST            | N                     | See [Section 7.1.2.10.5](#712105-ca-certificate-certificate-policies) |
//= .duvet/specifications/cabforum/BR.md#7-1-2-7-6-subscriber-certificate-extensions
//= type=test
//# | `certificatePolicies`             | MUST            | N            | See [Section 7.1.2.7.9](#71279-subscriber-certificate-certificate-policies) |
/// A subordinate CA or subscriber certificate without certificatePolicies.
pub(super) const POLICIES_MISSING: Label = Label {
    id: "br.policies.missing",
    clause: &[
        ".duvet/specifications/cabforum/BR.md#7-1-2-6-1-tls-subordinate-ca-extensions",
        ".duvet/specifications/cabforum/BR.md#7-1-2-7-6-subscriber-certificate-extensions",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-7-9-subscriber-certificate-certificate-policies
//= type=test
//# |     `anyPolicy`          | MUST NOT        | The `anyPolicy` Policy Identifier MUST NOT be present. |
//= .duvet/specifications/cabforum/BR.md#7-1-2-10-5-ca-certificate-certificate-policies
//= type=test
//# |     `anyPolicy`          | MUST NOT        | The `anyPolicy` Policy Identifier MUST NOT be present. |
/// anyPolicy in a subscriber certificate, or beside another policy in a CA certificate.
pub(super) const POLICY_ANY_POLICY: Label = Label {
    id: "br.policy.any-policy",
    clause: &[
        ".duvet/specifications/cabforum/BR.md#7-1-2-7-9-subscriber-certificate-certificate-policies",
        ".duvet/specifications/cabforum/BR.md#7-1-2-10-5-ca-certificate-certificate-policies",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-7-9-subscriber-certificate-certificate-policies
//= type=test
//# This Profile RECOMMENDS that the first `PolicyInformation` value within the Certificate Policies extension contains the Reserved Certificate Policy Identifier (see [7.1.6.1](#7161-reserved-certificate-policy-identifiers))[^first_policy_note]. Regardless of the order of `PolicyInformation` values, the Certificate Policies extension MUST contain exactly one Reserved Certificate Policy Identifier.
//= .duvet/specifications/cabforum/BR.md#7-1-2-10-5-ca-certificate-certificate-policies
//= type=test
//# The Policy Restricted profile RECOMMENDS that the first `PolicyInformation` value within the Certificate Policies extension contains the Reserved Certificate Policy Identifier (see [7.1.6.1](#7161-reserved-certificate-policy-identifiers))[^first_policy_note]. Regardless of the order of `PolicyInformation` values, the Certificate Policies extension MUST contain exactly one Reserved Certificate Policy Identifier.
/// The policies do not hold exactly one Reserved Certificate Policy Identifier.
pub(super) const POLICY_RESERVED_COUNT: Label = Label {
    id: "br.policy.reserved-count",
    clause: &[
        ".duvet/specifications/cabforum/BR.md#7-1-2-7-9-subscriber-certificate-certificate-policies",
        ".duvet/specifications/cabforum/BR.md#7-1-2-10-5-ca-certificate-certificate-policies",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-7-9-subscriber-certificate-certificate-policies
//= type=test
//# | Any other qualifier                  | MUST NOT     | -              | -             |
//= .duvet/specifications/cabforum/BR.md#7-1-2-10-5-ca-certificate-certificate-policies
//= type=test
//# | Any other qualifier                  | MUST NOT     | -              | -             |
/// A policy qualifier other than id-qt-cps.
pub(super) const POLICY_QUALIFIER_NOT_ALLOWED: Label = Label {
    id: "br.policy.qualifier-not-allowed",
    clause: &[
        ".duvet/specifications/cabforum/BR.md#7-1-2-7-9-subscriber-certificate-certificate-policies",
        ".duvet/specifications/cabforum/BR.md#7-1-2-10-5-ca-certificate-certificate-policies",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-7-2-domain-validated
//= type=test
//# | `certificatePolicies` | MUST be present. MUST assert the [Reserved Certificate Policy Identifier](#7161-reserved-certificate-policy-identifiers) of `2.23.140.1.2.1` as a `policyIdentifier`. See [Section 7.1.2.7.9](#71279-subscriber-certificate-certificate-policies). |
/// A domain validated subscriber certificate that does not assert 2.23.140.1.2.1.
pub(super) const LEAF_POLICY_NOT_DV: Label = Label {
    id: "br.leaf.policy-not-dv",
    clause: &[".duvet/specifications/cabforum/BR.md#7-1-2-7-2-domain-validated"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-6-1-tls-subordinate-ca-extensions
//= type=test
//# | `extKeyUsage`                     | MUST[^eku_ca]   | N                     | See [Section 7.1.2.10.6](#712106-ca-certificate-extended-key-usage) |
//= .duvet/specifications/cabforum/BR.md#7-1-2-7-6-subscriber-certificate-extensions
//= type=test
//# | `extKeyUsage`                     | MUST            | N            | See [Section 7.1.2.7.10](#712710-subscriber-certificate-extended-key-usage) |
/// A subordinate CA or subscriber certificate without extKeyUsage.
pub(super) const EKU_MISSING: Label = Label {
    id: "br.eku.missing",
    clause: &[
        ".duvet/specifications/cabforum/BR.md#7-1-2-6-1-tls-subordinate-ca-extensions",
        ".duvet/specifications/cabforum/BR.md#7-1-2-7-6-subscriber-certificate-extensions",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-7-10-subscriber-certificate-extended-key-usage
//= type=test
//# | `id-kp-serverAuth`                 | 1.3.6.1.5.5.7.3.1       | MUST            |
//= .duvet/specifications/cabforum/BR.md#7-1-2-10-6-ca-certificate-extended-key-usage
//= type=test
//# | `id-kp-serverAuth`                 | 1.3.6.1.5.5.7.3.1       | MUST            |
/// extKeyUsage without id-kp-serverAuth.
pub(super) const EKU_SERVER_AUTH_MISSING: Label = Label {
    id: "br.eku.server-auth-missing",
    clause: &[
        ".duvet/specifications/cabforum/BR.md#7-1-2-7-10-subscriber-certificate-extended-key-usage",
        ".duvet/specifications/cabforum/BR.md#7-1-2-10-6-ca-certificate-extended-key-usage",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-7-10-subscriber-certificate-extended-key-usage
//= type=test
//# | `id-kp-codeSigning`                | 1.3.6.1.5.5.7.3.3       | MUST NOT        |
//= .duvet/specifications/cabforum/BR.md#7-1-2-7-10-subscriber-certificate-extended-key-usage
//= type=test
//# | `id-kp-emailProtection`            | 1.3.6.1.5.5.7.3.4       | MUST NOT        |
//= .duvet/specifications/cabforum/BR.md#7-1-2-7-10-subscriber-certificate-extended-key-usage
//= type=test
//# | `id-kp-timeStamping`               | 1.3.6.1.5.5.7.3.8       | MUST NOT        |
//= .duvet/specifications/cabforum/BR.md#7-1-2-7-10-subscriber-certificate-extended-key-usage
//= type=test
//# | `id-kp-OCSPSigning`                | 1.3.6.1.5.5.7.3.9       | MUST NOT        |
//= .duvet/specifications/cabforum/BR.md#7-1-2-7-10-subscriber-certificate-extended-key-usage
//= type=test
//# | `anyExtendedKeyUsage`              | 2.5.29.37.0             | MUST NOT        |
//= .duvet/specifications/cabforum/BR.md#7-1-2-7-10-subscriber-certificate-extended-key-usage
//= type=test
//# | Precertificate Signing Certificate | 1.3.6.1.4.1.11129.2.4.4 | MUST NOT        |
//= .duvet/specifications/cabforum/BR.md#7-1-2-10-6-ca-certificate-extended-key-usage
//= type=test
//# | `id-kp-codeSigning`                | 1.3.6.1.5.5.7.3.3       | MUST NOT        |
//= .duvet/specifications/cabforum/BR.md#7-1-2-10-6-ca-certificate-extended-key-usage
//= type=test
//# | `id-kp-emailProtection`            | 1.3.6.1.5.5.7.3.4       | MUST NOT        |
//= .duvet/specifications/cabforum/BR.md#7-1-2-10-6-ca-certificate-extended-key-usage
//= type=test
//# | `id-kp-timeStamping`               | 1.3.6.1.5.5.7.3.8       | MUST NOT        |
//= .duvet/specifications/cabforum/BR.md#7-1-2-10-6-ca-certificate-extended-key-usage
//= type=test
//# | `id-kp-OCSPSigning`                | 1.3.6.1.5.5.7.3.9       | MUST NOT        |
//= .duvet/specifications/cabforum/BR.md#7-1-2-10-6-ca-certificate-extended-key-usage
//= type=test
//# | `anyExtendedKeyUsage`              | 2.5.29.37.0             | MUST NOT        |
//= .duvet/specifications/cabforum/BR.md#7-1-2-10-6-ca-certificate-extended-key-usage
//= type=test
//# | Precertificate Signing Certificate | 1.3.6.1.4.1.11129.2.4.4 | MUST NOT        |
/// extKeyUsage with a purpose that the profile forbids.
pub(super) const EKU_FORBIDDEN_PURPOSE: Label = Label {
    id: "br.eku.forbidden-purpose",
    clause: &[
        ".duvet/specifications/cabforum/BR.md#7-1-2-7-10-subscriber-certificate-extended-key-usage",
        ".duvet/specifications/cabforum/BR.md#7-1-2-10-6-ca-certificate-extended-key-usage",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-7-10-subscriber-certificate-extended-key-usage
//= type=test
//# | Any other value                    | -                       | NOT RECOMMENDED |
//= .duvet/specifications/cabforum/BR.md#7-1-2-10-6-ca-certificate-extended-key-usage
//= type=test
//# | Any other value                    | -                       | NOT RECOMMENDED |
/// extKeyUsage with a purpose besides serverAuth, clientAuth and the forbidden ones.
pub(super) const EKU_OTHER_PURPOSE: Label = Label {
    id: "br.eku.other-purpose",
    clause: &[
        ".duvet/specifications/cabforum/BR.md#7-1-2-7-10-subscriber-certificate-extended-key-usage",
        ".duvet/specifications/cabforum/BR.md#7-1-2-10-6-ca-certificate-extended-key-usage",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-6-1-tls-subordinate-ca-extensions
//= type=test
//# | `authorityInformationAccess`      | SHOULD          | N                     | See [Section 7.1.2.10.3](#712103-ca-certificate-authority-information-access) |
//= .duvet/specifications/cabforum/BR.md#7-1-2-7-6-subscriber-certificate-extensions
//= type=test
//# | `authorityInformationAccess`      | SHOULD          | N            | See [Section 7.1.2.7.7](#71277-subscriber-certificate-authority-information-access) |
/// A subordinate CA or subscriber certificate without authorityInfoAccess.
pub(super) const AIA_MISSING: Label = Label {
    id: "br.aia.missing",
    clause: &[
        ".duvet/specifications/cabforum/BR.md#7-1-2-6-1-tls-subordinate-ca-extensions",
        ".duvet/specifications/cabforum/BR.md#7-1-2-7-6-subscriber-certificate-extensions",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-7-7-subscriber-certificate-authority-information-access
//= type=test
//# | Any other value                             | -                           | MUST NOT     | -           | No other `accessMethod`s may be used. |
//= .duvet/specifications/cabforum/BR.md#7-1-2-10-3-ca-certificate-authority-information-access
//= type=test
//# | Any other value                             | -                           | MUST NOT     | -          | No other `accessMethod`s may be used. |
/// An accessMethod besides id-ad-ocsp and id-ad-caIssuers.
pub(super) const AIA_METHOD_NOT_ALLOWED: Label = Label {
    id: "br.aia.method-not-allowed",
    clause: &[
        ".duvet/specifications/cabforum/BR.md#7-1-2-7-7-subscriber-certificate-authority-information-access",
        ".duvet/specifications/cabforum/BR.md#7-1-2-10-3-ca-certificate-authority-information-access",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-11-2-crl-distribution-points
//= type=test
//# - Subordinate CA Certificates; and
//= .duvet/specifications/cabforum/BR.md#7-1-2-11-2-crl-distribution-points
//= type=test
//# - Subscriber Certificates that 1) do not qualify as "Short-lived Subscriber Certificates" and 2) do not include an Authority Information Access extension with an `id-ad-ocsp` accessMethod.
/// A subordinate CA certificate, or a subscriber certificate that is not short-lived and has no OCSP URL, without cRLDistributionPoints.
pub(super) const CRL_DP_MISSING: Label = Label {
    id: "br.crl-dp.missing",
    clause: &[".duvet/specifications/cabforum/BR.md#7-1-2-11-2-crl-distribution-points"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-11-2-crl-distribution-points
//= type=test
//# | `reasons`           | MUST NOT        |                 |
//= .duvet/specifications/cabforum/BR.md#7-1-2-11-2-crl-distribution-points
//= type=test
//# | `cRLIssuer`         | MUST NOT        |                 |
/// A DistributionPoint with reasons or cRLIssuer.
pub(super) const CRL_DP_REASONS_OR_ISSUER: Label = Label {
    id: "br.crl-dp.reasons-or-issuer",
    clause: &[".duvet/specifications/cabforum/BR.md#7-1-2-11-2-crl-distribution-points"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-11-2-crl-distribution-points
//= type=test
//# | `distributionPoint` | MUST            | The `DistributionPointName` MUST be a `fullName` formatted as described below. |
//= .duvet/specifications/cabforum/BR.md#7-1-2-11-2-crl-distribution-points
//= type=test
//# A `fullName` MUST contain at least one `GeneralName`; it MAY contain more than one. All `GeneralName`s MUST be of type `uniformResourceIdentifier`, and the scheme of each MUST be "http". The first `GeneralName` must contain the HTTP URL of the Issuing CA's CRL service for this certificate.
/// A DistributionPoint without a fullName of http URIs.
pub(super) const CRL_DP_NOT_HTTP_URI: Label = Label {
    id: "br.crl-dp.not-http-uri",
    clause: &[".duvet/specifications/cabforum/BR.md#7-1-2-11-2-crl-distribution-points"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-11-2-crl-distribution-points
//= type=test
//# When present, the CRL Distribution Points extension MUST contain at least one `DistributionPoint`; containing more than one is NOT RECOMMENDED. All `DistributionPoint` items must be formatted as follows:
/// More than one DistributionPoint.
pub(super) const CRL_DP_MULTIPLE_POINTS: Label = Label {
    id: "br.crl-dp.multiple-points",
    clause: &[".duvet/specifications/cabforum/BR.md#7-1-2-11-2-crl-distribution-points"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-1-root-ca-certificate-profile
//= type=test
//# |     `issuer`               | Encoded value MUST be byte-for-byte identical to the encoded `subject` |
/// A root whose issuer is not byte for byte its subject.
pub(super) const ROOT_ISSUER_NOT_SUBJECT: Label = Label {
    id: "br.root.issuer-not-subject",
    clause: &[".duvet/specifications/cabforum/BR.md#7-1-2-1-root-ca-certificate-profile"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-1-1-root-ca-validity
//= type=test
//# | `notAfter`  | 2922 days (approx. 8 years) | 9132 days (approx. 25 years) |
/// A root whose validity period is not 2922 to 9132 days.
pub(super) const ROOT_VALIDITY_OUT_OF_RANGE: Label = Label {
    id: "br.root.validity-out-of-range",
    clause: &[".duvet/specifications/cabforum/BR.md#7-1-2-1-1-root-ca-validity"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-1-2-root-ca-extensions
//= type=test
//# | `extKeyUsage`                     | MUST NOT        | -            | - |
/// A root with extKeyUsage.
pub(super) const ROOT_EKU_PRESENT: Label = Label {
    id: "br.root.eku-present",
    clause: &[".duvet/specifications/cabforum/BR.md#7-1-2-1-2-root-ca-extensions"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-1-2-root-ca-extensions
//= type=test
//# | `certificatePolicies`             | NOT RECOMMENDED | N            | See [Section 7.1.2.10.5](#712105-ca-certificate-certificate-policies) |
/// A root with certificatePolicies.
pub(super) const ROOT_POLICIES_PRESENT: Label = Label {
    id: "br.root.policies-present",
    clause: &[".duvet/specifications/cabforum/BR.md#7-1-2-1-2-root-ca-extensions"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-1-4-root-ca-basic-constraints
//= type=test
//# | `pathLenConstraint` | NOT RECOMMENDED |
/// A root with a pathLenConstraint.
pub(super) const ROOT_PATH_LEN_PRESENT: Label = Label {
    id: "br.root.path-len-present",
    clause: &[".duvet/specifications/cabforum/BR.md#7-1-2-1-4-root-ca-basic-constraints"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-11-2-crl-distribution-points
//= type=test
//# The CRL Distribution Points extension SHOULD NOT be present in:
//= .duvet/specifications/cabforum/BR.md#7-1-2-11-2-crl-distribution-points
//= type=test
//# - Root CA Certificates.
/// A root with cRLDistributionPoints.
pub(super) const ROOT_CRL_DP_PRESENT: Label = Label {
    id: "br.root.crl-dp-present",
    clause: &[".duvet/specifications/cabforum/BR.md#7-1-2-11-2-crl-distribution-points"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-7-subscriber-server-certificate-profile
//= type=test
//# |          `notBefore`       | A value within 48 hours of the certificate signing operation. |
/// A subscriber certificate whose notBefore is not within 48 hours of signing.
pub(super) const LEAF_NOT_BEFORE_OUT_OF_RANGE: Label = Label {
    id: "br.leaf.not-before-out-of-range",
    clause: &[".duvet/specifications/cabforum/BR.md#7-1-2-7-subscriber-server-certificate-profile"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#6-3-2-certificate-operational-periods-and-key-pair-usage-periods
//= type=test
//# Subscriber Certificates issued before 2026-03-15 SHOULD NOT have a Validity Period greater than 397 days and MUST NOT have a Validity Period greater than 398 days.
//= .duvet/specifications/cabforum/BR.md#6-3-2-certificate-operational-periods-and-key-pair-usage-periods
//= type=test
//# Subscriber Certificates issued on or after 2026-03-15 and before 2027-03-15 SHOULD NOT have a Validity Period greater than 199 days and MUST NOT have a Validity Period greater than 200 days.
//= .duvet/specifications/cabforum/BR.md#6-3-2-certificate-operational-periods-and-key-pair-usage-periods
//= type=test
//# Subscriber Certificates issued on or after 2027-03-15 and before 2029-03-15 SHOULD NOT have a Validity Period greater than 99 days and MUST NOT have a Validity Period greater than 100 days.
//= .duvet/specifications/cabforum/BR.md#6-3-2-certificate-operational-periods-and-key-pair-usage-periods
//= type=test
//# Subscriber Certificates issued on or after 2029-03-15 SHOULD NOT have a Validity Period greater than 46 days and MUST NOT have a Validity Period greater than 47 days.
/// A subscriber certificate valid for longer than 6.3.2 allows for the date it was issued.
pub(super) const LEAF_VALIDITY_TOO_LONG: Label = Label {
    id: "br.leaf.validity-too-long",
    clause: &[
        ".duvet/specifications/cabforum/BR.md#6-3-2-certificate-operational-periods-and-key-pair-usage-periods",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#6-3-2-certificate-operational-periods-and-key-pair-usage-periods
//= type=test
//# Subscriber Certificates issued before 2026-03-15 SHOULD NOT have a Validity Period greater than 397 days and MUST NOT have a Validity Period greater than 398 days.
//= .duvet/specifications/cabforum/BR.md#6-3-2-certificate-operational-periods-and-key-pair-usage-periods
//= type=test
//# Subscriber Certificates issued on or after 2026-03-15 and before 2027-03-15 SHOULD NOT have a Validity Period greater than 199 days and MUST NOT have a Validity Period greater than 200 days.
//= .duvet/specifications/cabforum/BR.md#6-3-2-certificate-operational-periods-and-key-pair-usage-periods
//= type=test
//# Subscriber Certificates issued on or after 2027-03-15 and before 2029-03-15 SHOULD NOT have a Validity Period greater than 99 days and MUST NOT have a Validity Period greater than 100 days.
//= .duvet/specifications/cabforum/BR.md#6-3-2-certificate-operational-periods-and-key-pair-usage-periods
//= type=test
//# Subscriber Certificates issued on or after 2029-03-15 SHOULD NOT have a Validity Period greater than 46 days and MUST NOT have a Validity Period greater than 47 days.
/// A subscriber certificate valid for as long as the MUST NOT limit of 6.3.2 allows but longer than its SHOULD NOT limit (one day less).
pub(super) const LEAF_VALIDITY_NOT_RECOMMENDED: Label = Label {
    id: "br.leaf.validity-not-recommended",
    clause: &[
        ".duvet/specifications/cabforum/BR.md#6-3-2-certificate-operational-periods-and-key-pair-usage-periods",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-7-12-subscriber-certificate-subject-alternative-name
//= type=test
//# For Subscriber Certificates, the Subject Alternative Name MUST be present and MUST contain at least one `dNSName` or `iPAddress` `GeneralName`. See below for further requirements about the permitted fields and their validation requirements.
/// A subscriber certificate without subjectAltName.
pub(super) const LEAF_SAN_MISSING: Label = Label {
    id: "br.leaf.san-missing",
    clause: &[
        ".duvet/specifications/cabforum/BR.md#7-1-2-7-12-subscriber-certificate-subject-alternative-name",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

/// A subjectAltName without a dNSName or iPAddress.
pub(super) const LEAF_SAN_NO_DNS_OR_IP: Label = Label {
    id: "br.leaf.san-no-dns-or-ip",
    clause: &[
        ".duvet/specifications/cabforum/BR.md#7-1-2-7-12-subscriber-certificate-subject-alternative-name",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-7-12-subscriber-certificate-subject-alternative-name
//= type=test
//# | `otherName`                 | N             | -              |
//= .duvet/specifications/cabforum/BR.md#7-1-2-7-12-subscriber-certificate-subject-alternative-name
//= type=test
//# | `rfc822Name`                | N             | -              |
//= .duvet/specifications/cabforum/BR.md#7-1-2-7-12-subscriber-certificate-subject-alternative-name
//= type=test
//# | `x400Address`               | N             | -              |
//= .duvet/specifications/cabforum/BR.md#7-1-2-7-12-subscriber-certificate-subject-alternative-name
//= type=test
//# | `directoryName`             | N             | -              |
//= .duvet/specifications/cabforum/BR.md#7-1-2-7-12-subscriber-certificate-subject-alternative-name
//= type=test
//# | `ediPartyName`              | N             | -              |
//= .duvet/specifications/cabforum/BR.md#7-1-2-7-12-subscriber-certificate-subject-alternative-name
//= type=test
//# | `uniformResourceIdentifier` | N             | -              |
//= .duvet/specifications/cabforum/BR.md#7-1-2-7-12-subscriber-certificate-subject-alternative-name
//= type=test
//# | `registeredID`              | N             | -              |
/// A subjectAltName with a name that is neither a dNSName nor an iPAddress.
pub(super) const LEAF_SAN_OTHER_NAME_TYPE: Label = Label {
    id: "br.leaf.san-other-name-type",
    clause: &[
        ".duvet/specifications/cabforum/BR.md#7-1-2-7-12-subscriber-certificate-subject-alternative-name",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-7-12-subscriber-certificate-subject-alternative-name
//= type=test
//# If the `subject` field of the certificate is an empty SEQUENCE, this extension MUST be marked critical, as specified in [RFC 5280, Section 4.2.1.6](https://datatracker.ietf.org/doc/html/rfc5280#section-4.2.1.6). Otherwise, this extension MUST NOT be marked critical.
/// A subjectAltName that is critical with a subject that is not empty, or not critical with an empty one.
pub(super) const LEAF_SAN_CRITICALITY: Label = Label {
    id: "br.leaf.san-criticality",
    clause: &[
        ".duvet/specifications/cabforum/BR.md#7-1-2-7-12-subscriber-certificate-subject-alternative-name",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-7-12-subscriber-certificate-subject-alternative-name
//= type=test
//# | `dNSName`                   | Y             | The entry MUST contain either a Fully-Qualified Domain Name or Wildcard Domain Name that the CA has validated in accordance with [Section 3.2.2.4](#3224-validation-of-domain-authorization-or-control). Wildcard Domain Names MUST be validated for consistency with [Section 3.2.2.6](#3226-wildcard-domain-validation). The entry MUST NOT contain an Internal Name. Effective 2026-03-15, the entry MUST NOT contain a Domain Name that ends in an IP Address Reverse Zone Suffix. The Fully-Qualified Domain Name or the FQDN portion of the Wildcard Domain Name contained in the entry MUST be composed entirely of P-Labels or Non-Reserved LDH Labels joined together by a U+002E FULL STOP (".") character. The zero-length Domain Label representing the root zone of the Internet Domain Name System MUST NOT be included (e.g. "example.com" MUST be encoded as "example.com" and MUST NOT be encoded as "example.com."). |
/// A dNSName that is not a fully-qualified domain name or a wildcard one of LDH labels, such as one with a trailing dot.
pub(super) const LEAF_SAN_DNS_NAME_MALFORMED: Label = Label {
    id: "br.leaf.san-dns-name-malformed",
    clause: &[
        ".duvet/specifications/cabforum/BR.md#7-1-2-7-12-subscriber-certificate-subject-alternative-name",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-7-6-subscriber-certificate-extensions
//= type=test
//# | `nameConstraints`                 | MUST NOT        | -            | - |
/// A subscriber certificate with nameConstraints.
pub(super) const LEAF_NAME_CONSTRAINTS_PRESENT: Label = Label {
    id: "br.leaf.name-constraints-present",
    clause: &[".duvet/specifications/cabforum/BR.md#7-1-2-7-6-subscriber-certificate-extensions"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-7-6-subscriber-certificate-extensions
//= type=test
//# | `keyUsage`                        | SHOULD          | Y            | See [Section 7.1.2.7.11](#712711-subscriber-certificate-key-usage) |
/// A subscriber certificate without keyUsage.
pub(super) const LEAF_KEY_USAGE_MISSING: Label = Label {
    id: "br.leaf.key-usage-missing",
    clause: &[".duvet/specifications/cabforum/BR.md#7-1-2-7-6-subscriber-certificate-extensions"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

/// A subscriber keyUsage that is not critical.
pub(super) const LEAF_KEY_USAGE_NOT_CRITICAL: Label = Label {
    id: "br.leaf.key-usage-not-critical",
    clause: &[".duvet/specifications/cabforum/BR.md#7-1-2-7-6-subscriber-certificate-extensions"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-7-11-subscriber-certificate-key-usage
//= type=test
//# **Note**: At least one Key Usage MUST be set for RSA Public Keys. The `digitalSignature` bit is REQUIRED for use with modern protocols, such as TLS 1.3, and secure ciphersuites, while the `keyEncipherment` bit MAY be asserted to support older protocols, such as TLS 1.2, when using insecure ciphersuites. Subscribers MAY wish to ensure key separation to limit the risk from such legacy protocols, and thus a CA MAY issue a Subscriber certificate that only asserts the `keyEncipherment` bit. For most Subscribers, the `digitalSignature` bit is sufficient, while Subscribers that want to mix insecure and secure ciphersuites with the same algorithm may choose to assert both `digitalSignature` and `keyEncipherment` within the same certificate, although this is NOT RECOMMENDED. The `dataEncipherment` bit is currently permitted, although setting it is NOT RECOMMENDED, as it is a Pending Prohibition (<https://github.com/cabforum/servercert/issues/384>).
//= .duvet/specifications/cabforum/BR.md#7-1-2-7-11-subscriber-certificate-key-usage
//= type=test
//# | `digitalSignature` | Y             | MUST             |
/// A subscriber keyUsage with a bit the key type does not permit, none for an RSA key, or no digitalSignature for an ECC key.
pub(super) const LEAF_KEY_USAGE_BITS: Label = Label {
    id: "br.leaf.key-usage-bits",
    clause: &[".duvet/specifications/cabforum/BR.md#7-1-2-7-11-subscriber-certificate-key-usage"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-7-11-subscriber-certificate-key-usage
//= type=test
//# **Note**: At least one Key Usage MUST be set for RSA Public Keys. The `digitalSignature` bit is REQUIRED for use with modern protocols, such as TLS 1.3, and secure ciphersuites, while the `keyEncipherment` bit MAY be asserted to support older protocols, such as TLS 1.2, when using insecure ciphersuites. Subscribers MAY wish to ensure key separation to limit the risk from such legacy protocols, and thus a CA MAY issue a Subscriber certificate that only asserts the `keyEncipherment` bit. For most Subscribers, the `digitalSignature` bit is sufficient, while Subscribers that want to mix insecure and secure ciphersuites with the same algorithm may choose to assert both `digitalSignature` and `keyEncipherment` within the same certificate, although this is NOT RECOMMENDED. The `dataEncipherment` bit is currently permitted, although setting it is NOT RECOMMENDED, as it is a Pending Prohibition (<https://github.com/cabforum/servercert/issues/384>).
//= .duvet/specifications/cabforum/BR.md#7-1-2-7-11-subscriber-certificate-key-usage
//= type=test
//# **Note**: The `keyAgreement` bit is currently permitted, although setting it is NOT RECOMMENDED, as it is a Pending Prohibition (<https://github.com/cabforum/servercert/issues/384>).
/// A subscriber keyUsage with dataEncipherment, or digitalSignature with keyEncipherment (RSA), or keyAgreement (ECC).
pub(super) const LEAF_KEY_USAGE_NOT_RECOMMENDED: Label = Label {
    id: "br.leaf.key-usage-not-recommended",
    clause: &[".duvet/specifications/cabforum/BR.md#7-1-2-7-11-subscriber-certificate-key-usage"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-7-8-subscriber-certificate-basic-constraints
//= type=test
//# | `cA`                | MUST be FALSE |
//= .duvet/specifications/cabforum/BR.md#7-1-2-7-8-subscriber-certificate-basic-constraints
//= type=test
//# | `pathLenConstraint` | MUST NOT be present |
//= .duvet/specifications/cabforum/BR.md#7-1-2-7-6-subscriber-certificate-extensions
//= type=test
//# | `basicConstraints`                | MAY             | Y            | See [Section 7.1.2.7.8](#71278-subscriber-certificate-basic-constraints) |
/// A subscriber basicConstraints that is not critical, has cA TRUE or has a pathLenConstraint.
pub(super) const LEAF_BASIC_CONSTRAINTS_INVALID: Label = Label {
    id: "br.leaf.basic-constraints-invalid",
    clause: &[
        ".duvet/specifications/cabforum/BR.md#7-1-2-7-8-subscriber-certificate-basic-constraints",
        ".duvet/specifications/cabforum/BR.md#7-1-2-7-6-subscriber-certificate-extensions",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-7-6-subscriber-certificate-extensions
//= type=test
//# | `subjectKeyIdentifier`            | NOT RECOMMENDED | N            | See [Section 7.1.2.11.4](#712114-subject-key-identifier) |
/// A subscriber certificate with subjectKeyIdentifier.
pub(super) const LEAF_SKI_PRESENT: Label = Label {
    id: "br.leaf.ski-present",
    clause: &[".duvet/specifications/cabforum/BR.md#7-1-2-7-6-subscriber-certificate-extensions"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-7-2-domain-validated
//= type=test
//# | Any other attribute      | MUST NOT        | -           | -                |
/// A domain validated subject with an attribute besides countryName and commonName.
pub(super) const LEAF_SUBJECT_ATTRIBUTE_NOT_ALLOWED: Label = Label {
    id: "br.leaf.subject-attribute-not-allowed",
    clause: &[".duvet/specifications/cabforum/BR.md#7-1-2-7-2-domain-validated"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-4-3-subscriber-certificate-common-name-attribute
//= type=test
//# If present, this attribute MUST contain exactly one entry that is one of the values contained in the Certificate's `subjectAltName` extension (see [Section 7.1.2.7.12](#712712-subscriber-certificate-subject-alternative-name)). The value of the field MUST be encoded as follows:
/// A commonName that is not one of the values of the subjectAltName.
pub(super) const LEAF_COMMON_NAME_NOT_IN_SAN: Label = Label {
    id: "br.leaf.common-name-not-in-san",
    clause: &[
        ".duvet/specifications/cabforum/BR.md#7-1-4-3-subscriber-certificate-common-name-attribute",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
//= .duvet/specifications/cabforum/BR.md#7-1-2-7-12-subscriber-certificate-subject-alternative-name
//= type=test
//# | `dNSName`                   | Y             | The entry MUST contain either a Fully-Qualified Domain Name or Wildcard Domain Name that the CA has validated in accordance with [Section 3.2.2.4](#3224-validation-of-domain-authorization-or-control). Wildcard Domain Names MUST be validated for consistency with [Section 3.2.2.6](#3226-wildcard-domain-validation). The entry MUST NOT contain an Internal Name. Effective 2026-03-15, the entry MUST NOT contain a Domain Name that ends in an IP Address Reverse Zone Suffix. The Fully-Qualified Domain Name or the FQDN portion of the Wildcard Domain Name contained in the entry MUST be composed entirely of P-Labels or Non-Reserved LDH Labels joined together by a U+002E FULL STOP (".") character. The zero-length Domain Label representing the root zone of the Internet Domain Name System MUST NOT be included (e.g. "example.com" MUST be encoded as "example.com" and MUST NOT be encoded as "example.com."). |
/// A dNSName with a Reserved LDH Label (hyphens in the third and fourth positions) that is not an XN-Label.
pub(super) const LEAF_SAN_DNS_NAME_RESERVED_LDH: Label = Label {
    id: "br.leaf.san-dns-name-reserved-ldh",
    clause: &[
        ".duvet/specifications/cabforum/BR.md#7-1-2-7-12-subscriber-certificate-subject-alternative-name",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-7-12-subscriber-certificate-subject-alternative-name
//= type=test
//# | `iPAddress`                 | Y             | The entry MUST contain the IPv4 or IPv6 address that the CA has confirmed the Applicant controls or has been granted the right to use through a method specified in [Section 3.2.2.5](#3225-authentication-for-an-ip-address). The entry MUST NOT contain a Reserved IP Address. |
/// An iPAddress in the address block of an entry of the IANA special-purpose address registries.
pub(super) const LEAF_SAN_RESERVED_IP: Label = Label {
    id: "br.leaf.san-reserved-ip",
    clause: &[
        ".duvet/specifications/cabforum/BR.md#7-1-2-7-12-subscriber-certificate-subject-alternative-name",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-4-3-subscriber-certificate-common-name-attribute
//= type=test
//# If present, this attribute MUST contain exactly one entry that is one of the values contained in the Certificate's `subjectAltName` extension (see [Section 7.1.2.7.12](#712712-subscriber-certificate-subject-alternative-name)). The value of the field MUST be encoded as follows:
/// A subject with more than one commonName.
pub(super) const LEAF_COMMON_NAME_MULTIPLE: Label = Label {
    id: "br.leaf.common-name-multiple",
    clause: &[
        ".duvet/specifications/cabforum/BR.md#7-1-4-3-subscriber-certificate-common-name-attribute",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-2-10-1-ca-certificate-validity
//= type=test
//# | `notAfter`  | The time of signing | Unspecified |
/// A CA certificate whose notAfter is before its notBefore, and so before the time of signing.
pub(super) const CA_VALIDITY_REVERSED: Label = Label {
    id: "br.ca.validity-reversed",
    clause: &[".duvet/specifications/cabforum/BR.md#7-1-2-10-1-ca-certificate-validity"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

//= .duvet/specifications/cabforum/BR.md#7-1-3-2-2-ecdsa
//= type=test
//# If the signing key is P-256, the signature MUST use ECDSA with SHA-256. When encoded, the `AlgorithmIdentifier` MUST be byte-for-byte identical with the following hex-encoded bytes: `300a06082a8648ce3d040302`.
//= .duvet/specifications/cabforum/BR.md#7-1-3-2-2-ecdsa
//= type=test
//# If the signing key is P-384, the signature MUST use ECDSA with SHA-384. When encoded, the `AlgorithmIdentifier` MUST be byte-for-byte identical with the following hex-encoded bytes: `300a06082a8648ce3d040303`.
//= .duvet/specifications/cabforum/BR.md#7-1-3-2-2-ecdsa
//= type=test
//# If the signing key is P-521, the signature MUST use ECDSA with SHA-512. When encoded, the `AlgorithmIdentifier` MUST be byte-for-byte identical with the following hex-encoded bytes: `300a06082a8648ce3d040304`.
/// A certificate signed with an ECDSA key (decided for a root, whose key is its subject's) whose signature algorithm is not the one 7.1.3.2.2 requires for the curve.
pub(super) const SIGNATURE_ECDSA_ALGORITHM_MISMATCH: Label = Label {
    id: "br.signature.ecdsa-algorithm-mismatch",
    clause: &[".duvet/specifications/cabforum/BR.md#7-1-3-2-2-ecdsa"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

/// Every label of the Baseline Requirements profiles with its level.
pub const BR_LABELS: &[(Label, BrLevel)] = &[
    (VERSION_NOT_V3, BrLevel::Must),
    (SERIAL_OUT_OF_RANGE, BrLevel::Must),
    (SERIAL_LOW_ENTROPY, BrLevel::Must),
    (UNIQUE_ID_PRESENT, BrLevel::Must),
    (SIGNATURE_ALGORITHM_NOT_ALLOWED, BrLevel::Must),
    (SIGNATURE_ALGORITHM_MISMATCH, BrLevel::Must),
    (KEY_ALGORITHM_NOT_ALLOWED, BrLevel::Must),
    (KEY_ALGORITHM_ENCODING, BrLevel::Must),
    (KEY_RSA_TOO_SMALL, BrLevel::Must),
    (KEY_RSA_MODULUS_NOT_MULTIPLE_OF_8, BrLevel::Must),
    (NAME_MULTI_VALUED_RDN, BrLevel::Must),
    (NAME_ATTRIBUTE_ORDER, BrLevel::Must),
    (EXTENSION_OTHER, BrLevel::NotRecommended),
    (AKI_CONTENTS, BrLevel::Must),
    (CA_NOT_BEFORE_OUT_OF_RANGE, BrLevel::Must),
    (CA_BASIC_CONSTRAINTS_INVALID, BrLevel::Must),
    (CA_KEY_USAGE_MISSING, BrLevel::Must),
    (CA_KEY_USAGE_NOT_CRITICAL, BrLevel::Must),
    (CA_KEY_USAGE_BITS, BrLevel::Must),
    (CA_SKI_MISSING, BrLevel::Must),
    (CA_SUBJECT_ATTRIBUTES, BrLevel::Must),
    (AKI_MISSING, BrLevel::Must),
    (POLICIES_MISSING, BrLevel::Must),
    (POLICY_ANY_POLICY, BrLevel::Must),
    (POLICY_RESERVED_COUNT, BrLevel::Must),
    (POLICY_QUALIFIER_NOT_ALLOWED, BrLevel::Must),
    (LEAF_POLICY_NOT_DV, BrLevel::Must),
    (EKU_MISSING, BrLevel::Must),
    (EKU_SERVER_AUTH_MISSING, BrLevel::Must),
    (EKU_FORBIDDEN_PURPOSE, BrLevel::Must),
    (EKU_OTHER_PURPOSE, BrLevel::NotRecommended),
    (AIA_MISSING, BrLevel::Should),
    (AIA_METHOD_NOT_ALLOWED, BrLevel::Must),
    (CRL_DP_MISSING, BrLevel::Must),
    (CRL_DP_REASONS_OR_ISSUER, BrLevel::Must),
    (CRL_DP_NOT_HTTP_URI, BrLevel::Must),
    (CRL_DP_MULTIPLE_POINTS, BrLevel::NotRecommended),
    (ROOT_ISSUER_NOT_SUBJECT, BrLevel::Must),
    (ROOT_VALIDITY_OUT_OF_RANGE, BrLevel::Must),
    (ROOT_EKU_PRESENT, BrLevel::Must),
    (ROOT_POLICIES_PRESENT, BrLevel::NotRecommended),
    (ROOT_PATH_LEN_PRESENT, BrLevel::NotRecommended),
    (ROOT_CRL_DP_PRESENT, BrLevel::NotRecommended),
    (LEAF_NOT_BEFORE_OUT_OF_RANGE, BrLevel::Must),
    (LEAF_VALIDITY_TOO_LONG, BrLevel::Must),
    (LEAF_VALIDITY_NOT_RECOMMENDED, BrLevel::NotRecommended),
    (LEAF_SAN_MISSING, BrLevel::Must),
    (LEAF_SAN_NO_DNS_OR_IP, BrLevel::Must),
    (LEAF_SAN_OTHER_NAME_TYPE, BrLevel::Must),
    (LEAF_SAN_CRITICALITY, BrLevel::Must),
    (LEAF_SAN_DNS_NAME_MALFORMED, BrLevel::Must),
    (LEAF_NAME_CONSTRAINTS_PRESENT, BrLevel::Must),
    (LEAF_KEY_USAGE_MISSING, BrLevel::Should),
    (LEAF_KEY_USAGE_NOT_CRITICAL, BrLevel::Must),
    (LEAF_KEY_USAGE_BITS, BrLevel::Must),
    (LEAF_KEY_USAGE_NOT_RECOMMENDED, BrLevel::NotRecommended),
    (LEAF_BASIC_CONSTRAINTS_INVALID, BrLevel::Must),
    (LEAF_SKI_PRESENT, BrLevel::NotRecommended),
    (LEAF_SUBJECT_ATTRIBUTE_NOT_ALLOWED, BrLevel::Must),
    (LEAF_COMMON_NAME_NOT_IN_SAN, BrLevel::Must),
    (LEAF_SAN_DNS_NAME_RESERVED_LDH, BrLevel::Must),
    (LEAF_SAN_RESERVED_IP, BrLevel::Must),
    (LEAF_COMMON_NAME_MULTIPLE, BrLevel::Must),
    (CA_VALIDITY_REVERSED, BrLevel::Must),
    (SIGNATURE_ECDSA_ALGORITHM_MISMATCH, BrLevel::Must),
];
/// The ids of the labels that [`check_br`] cannot decide, because they
/// depend on the time of signing, which a certificate does not hold.
pub const BR_NOT_CHECKED: &[&str] = &[
    "br.ca.not-before-out-of-range",
    "br.leaf.not-before-out-of-range",
];

/// The level of the label `id`, or `None` if it is no label of [`BR_LABELS`].
pub fn br_level(id: &str) -> Option<BrLevel> {
    BR_LABELS
        .iter()
        .find(|(label, _)| label.id == id)
        .map(|(_, level)| *level)
}

const DAY: i64 = 86_400;

fn der(node: &Node) -> Option<Vec<u8>> {
    encode(node, &EncodeLimits::default()).ok()
}

fn arcs_der(arcs: Arcs) -> Vec<u8> {
    contents(&oid_node(arcs)).to_vec()
}

fn children(node: &Node) -> &[Node] {
    match &node.body {
        Body::Constructed(children) => children,
        _ => &[],
    }
}

fn contents(node: &Node) -> &[u8] {
    match &node.body {
        Body::Primitive(contents) => contents,
        _ => &[],
    }
}

fn date(year: u16, month: u8, day: u8) -> i64 {
    Time::new(CivilTime {
        year,
        month,
        day,
        hour: 0,
        minute: 0,
        second: 0,
        nanos: 0,
    })
    .map_or(0, |t| t.unix_seconds())
}

/// The longest validity period of a subscriber certificate issued at
/// `issued` (Unix seconds), in days (6.3.2: the MUST NOT limit; the SHOULD
/// NOT limit is one day less).
pub fn max_leaf_validity_days(issued: i64) -> i64 {
    if issued < date(2026, 3, 15) {
        398
    } else if issued < date(2027, 3, 15) {
        200
    } else if issued < date(2029, 3, 15) {
        100
    } else {
        47
    }
}

/// The longest validity period, in days, of a Short-lived Subscriber
/// Certificate issued at `issued` (Unix seconds); zero before the
/// definition took effect.
fn short_lived_days(issued: i64) -> i64 {
    if issued < date(2024, 3, 15) {
        0
    } else if issued < date(2026, 3, 15) {
        10
    } else {
        7
    }
}

/// The time of a UTCTime or GeneralizedTime node, in Unix seconds.
fn time_seconds(node: &Node) -> Option<i64> {
    let text = contents(node);
    let digits = text.strip_suffix(b"Z")?;
    let year_width = match node.tag.number {
        23 => 2,
        24 => 4,
        _ => return None,
    };
    if digits.len() != year_width + 10 || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let number = |at: usize, len: usize| -> Option<u16> {
        let part = digits.get(at..at + len)?;
        std::str::from_utf8(part).ok()?.parse().ok()
    };
    let mut year = number(0, year_width)?;
    if year_width == 2 {
        year += if year >= 50 { 1900 } else { 2000 };
    }
    let at = year_width;
    let field = |i: usize| u8::try_from(number(at + 2 * i, 2)?).ok();
    let civil = CivilTime {
        year,
        month: field(0)?,
        day: field(1)?,
        hour: field(2)?,
        minute: field(3)?,
        second: field(4)?,
        nanos: 0,
    };
    Time::new(civil).ok().map(|t| t.unix_seconds())
}

/// The bit length of the positive INTEGER contents `bytes`, `None` if it is
/// negative or zero.
fn positive_bits(bytes: &[u8]) -> Option<usize> {
    if bytes.first()? & 0x80 != 0 {
        return None;
    }
    let skip = bytes.iter().take_while(|&&b| b == 0).count();
    let magnitude = bytes.get(skip..)?;
    let first = magnitude.first()?;
    Some((magnitude.len() - 1) * 8 + (8 - first.leading_zeros() as usize))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Family {
    Rsa,
    Ec,
    Other,
}

fn key_labels(spki: &Node, out: &mut Vec<Label>) -> Family {
    let parts = children(spki);
    let algorithm = parts.first();
    let exact = |arcs: PublicKeyAlgorithm| der(&public_key_algorithm(arcs));
    let given = algorithm.and_then(der);
    let rsa = exact(PublicKeyAlgorithm::Rsa);
    let ec = [Curve::P256, Curve::P384, Curve::P521]
        .map(|curve| exact(PublicKeyAlgorithm::Ecdsa(curve)));
    if given.is_some() && given == rsa {
        let key = parts.get(1).map(contents).and_then(|bits| bits.get(1..));
        let modulus = key
            .and_then(|key| crate::asn1::parse(key, crate::asn1::Limits::default()).ok())
            .and_then(|parsed| parsed.to_node())
            .and_then(|root| children(&root).first().map(|n| contents(n).to_vec()))
            .and_then(|n| positive_bits(&n));
        if let Some(bits) = modulus {
            if bits < 2048 {
                out.push(KEY_RSA_TOO_SMALL);
            }
            if bits % 8 != 0 {
                out.push(KEY_RSA_MODULUS_NOT_MULTIPLE_OF_8);
            }
        }
        return Family::Rsa;
    }
    if given.is_some() && ec.contains(&given) {
        return Family::Ec;
    }
    let oid_of = |node: &Node| children(node).first().map(|o| contents(o).to_vec());
    let named = algorithm.and_then(oid_of);
    let known = [arcs_der(oid::RSA_ENCRYPTION), arcs_der(oid::EC_PUBLIC_KEY)];
    if named.is_some_and(|name| known.contains(&name)) {
        out.push(KEY_ALGORITHM_ENCODING);
    } else {
        out.push(KEY_ALGORITHM_NOT_ALLOWED);
    }
    Family::Other
}

/// The rank of an attribute type in the order of 7.1.4.2, `None` if the
/// table does not list it.
fn rank(attribute: &[u8]) -> Option<usize> {
    const ORDER: &[Arcs] = &[
        oid::DOMAIN_COMPONENT,
        oid::COUNTRY_NAME,
        oid::STATE_OR_PROVINCE_NAME,
        oid::LOCALITY_NAME,
        oid::POSTAL_CODE,
        oid::STREET_ADDRESS,
        oid::ORGANIZATION_NAME,
        &[2, 5, 4, 4],
        &[2, 5, 4, 42],
        oid::ORGANIZATIONAL_UNIT_NAME,
        oid::COMMON_NAME,
    ];
    ORDER.iter().position(|arcs| arcs_der(arcs) == attribute)
}

/// The attribute types of a Name, with the number of attributes of each
/// RDN.
fn attribute_types(name: &Node) -> Vec<(usize, Vec<u8>)> {
    let mut out = Vec::new();
    for rdn in children(name) {
        let attributes = children(rdn);
        for attribute in attributes {
            let kind = children(attribute).first().map(|o| contents(o).to_vec());
            out.push((attributes.len(), kind.unwrap_or_default()));
        }
        if attributes.is_empty() {
            out.push((0, Vec::new()));
        }
    }
    out
}

fn name_labels(name: &Node, out: &mut Vec<Label>) {
    let types = attribute_types(name);
    if types.iter().any(|(count, _)| *count != 1) {
        out.push(NAME_MULTI_VALUED_RDN);
    }
    let ranks: Vec<usize> = types.iter().filter_map(|(_, kind)| rank(kind)).collect();
    if ranks.windows(2).any(|pair| pair[0] > pair[1]) {
        out.push(NAME_ATTRIBUTE_ORDER);
    }
}

/// The values of the attributes of type `kind` in `name`; `None` for a
/// value that cannot be read.
fn attribute_values(name: &Node, kind: Arcs) -> Vec<Option<Vec<u8>>> {
    let want = arcs_der(kind);
    let mut out = Vec::new();
    for rdn in children(name) {
        for attribute in children(rdn) {
            if let [type_id, value] = children(attribute)
                && contents(type_id) == want
            {
                out.push(string_octets(value));
            }
        }
    }
    out
}

pub(super) const FORBIDDEN_PURPOSES: &[Arcs] = &[
    oid::KP_CODE_SIGNING,
    oid::KP_EMAIL_PROTECTION,
    oid::KP_TIME_STAMPING,
    oid::KP_OCSP_SIGNING,
    oid::ANY_EXTENDED_KEY_USAGE,
    PRECERT_SIGNING,
];

/// The extended key usage of a Precertificate Signing Certificate (RFC
/// 6962 3.1), which the profiles forbid.
pub(super) const PRECERT_SIGNING: Arcs = &[1, 3, 6, 1, 4, 1, 11129, 2, 4, 4];

/// The OIDs of the Reserved Certificate Policy Identifiers (7.1.6.1).
pub(super) const RESERVED_POLICIES: &[Arcs] = &[
    &[2, 23, 140, 1, 2, 1],
    &[2, 23, 140, 1, 2, 2],
    &[2, 23, 140, 1, 2, 3],
    &[2, 23, 140, 1, 1],
];

/// The domain validated Reserved Certificate Policy Identifier.
pub(super) const DOMAIN_VALIDATED: Arcs = &[2, 23, 140, 1, 2, 1];

fn eku_labels(exts: &[Node], out: &mut Vec<Label>) {
    let Some((extension, _)) = find_extension(exts, oid::EXT_KEY_USAGE) else {
        out.push(EKU_MISSING);
        return;
    };
    let Some(root) = value_root(extension) else {
        return;
    };
    let purposes: Vec<&[u8]> = children(&root).iter().map(contents).collect();
    let has = |arcs: Arcs| purposes.contains(&arcs_der(arcs).as_slice());
    if !has(oid::KP_SERVER_AUTH) {
        out.push(EKU_SERVER_AUTH_MISSING);
    }
    if FORBIDDEN_PURPOSES.iter().any(|arcs| has(arcs)) {
        out.push(EKU_FORBIDDEN_PURPOSE);
    }
    let known: Vec<Vec<u8>> = [oid::KP_SERVER_AUTH, oid::KP_CLIENT_AUTH]
        .iter()
        .chain(FORBIDDEN_PURPOSES)
        .map(|arcs| arcs_der(arcs))
        .collect();
    if purposes.iter().any(|p| !known.iter().any(|k| k == p)) {
        out.push(EKU_OTHER_PURPOSE);
    }
}

fn policy_labels(role: BrRole, exts: &[Node], out: &mut Vec<Label>) {
    let Some((extension, _)) = find_extension(exts, oid::CERTIFICATE_POLICIES) else {
        out.push(POLICIES_MISSING);
        return;
    };
    let Some(root) = value_root(extension) else {
        return;
    };
    let policies: Vec<(&[u8], Vec<&[u8]>)> = children(&root)
        .iter()
        .map(|info| {
            let parts = children(info);
            let id = parts.first().map_or(&[][..], contents);
            let qualifiers = parts.get(1).map_or(Vec::new(), |list| {
                children(list)
                    .iter()
                    .map(|q| children(q).first().map_or(&[][..], contents))
                    .collect()
            });
            (id, qualifiers)
        })
        .collect();
    let any = arcs_der(oid::ANY_POLICY);
    let is_any = |id: &[u8]| id == any.as_slice();
    let any_count = policies.iter().filter(|(id, _)| is_any(id)).count();
    // An affiliated CA may assert anyPolicy alone (7.1.2.10.5).
    let any_only = role == BrRole::Intermediate && policies.len() == 1 && any_count == 1;
    if any_count > 0 && !any_only {
        out.push(POLICY_ANY_POLICY);
    }
    if !any_only {
        let reserved: Vec<Vec<u8>> = RESERVED_POLICIES.iter().map(|a| arcs_der(a)).collect();
        let count = policies
            .iter()
            .filter(|(id, _)| reserved.iter().any(|r| r == id))
            .count();
        if count != 1 {
            out.push(POLICY_RESERVED_COUNT);
        }
    }
    let dv = arcs_der(DOMAIN_VALIDATED);
    if role == BrRole::Leaf && !policies.iter().any(|(id, _)| *id == dv.as_slice()) {
        out.push(LEAF_POLICY_NOT_DV);
    }
    let cps = arcs_der(oid::QT_CPS);
    if policies
        .iter()
        .any(|(_, qualifiers)| qualifiers.iter().any(|q| *q != cps.as_slice()))
    {
        out.push(POLICY_QUALIFIER_NOT_ALLOWED);
    }
}

fn aia_labels(exts: &[Node], out: &mut Vec<Label>) -> bool {
    let Some((extension, _)) = find_extension(exts, oid::AUTHORITY_INFO_ACCESS) else {
        out.push(AIA_MISSING);
        return false;
    };
    let Some(root) = value_root(extension) else {
        return false;
    };
    let ocsp = arcs_der(oid::AD_OCSP);
    let issuers = arcs_der(oid::AD_CA_ISSUERS);
    let methods: Vec<&[u8]> = children(&root)
        .iter()
        .map(|d| children(d).first().map_or(&[][..], contents))
        .collect();
    if methods
        .iter()
        .any(|m| *m != ocsp.as_slice() && *m != issuers.as_slice())
    {
        out.push(AIA_METHOD_NOT_ALLOWED);
    }
    methods.contains(&ocsp.as_slice())
}

/// Whether the cRLDistributionPoints extension holds a point, and the
/// labels of the points.
fn crl_labels(extension: &Node, out: &mut Vec<Label>) -> bool {
    let Some(root) = value_root(extension) else {
        return false;
    };
    let points = children(&root);
    if points.len() > 1 {
        out.push(CRL_DP_MULTIPLE_POINTS);
    }
    for point in points {
        let mut full_name = None;
        for field in children(point) {
            match field.tag.number {
                0 => {
                    // distributionPoint [0] is EXPLICIT; fullName is [0].
                    full_name = children(field).first().filter(|n| n.tag.number == 0);
                }
                1 | 2 if field.tag.class == Class::ContextSpecific => {
                    out.push(CRL_DP_REASONS_OR_ISSUER);
                }
                _ => {}
            }
        }
        // A URI that cannot be read decides nothing.
        let http = |name: &Node| {
            name.tag.class == Class::ContextSpecific
                && name.tag.number == 6
                && string_octets(name).is_none_or(|uri| {
                    uri.get(..7)
                        .is_some_and(|scheme| scheme.eq_ignore_ascii_case(b"http://"))
                })
        };
        let good = full_name
            .is_some_and(|names| !children(names).is_empty() && children(names).iter().all(http));
        if !good {
            out.push(CRL_DP_NOT_HTTP_URI);
        }
    }
    !points.is_empty()
}

/// Whether `name` is a fully-qualified domain name or a wildcard one made
/// of LDH labels, without the trailing dot (7.1.2.7.12).
fn dns_name_ok(name: &[u8]) -> bool {
    if name.is_empty() || name.len() > 253 || !name.is_ascii() {
        return false;
    }
    let mut labels: Vec<&[u8]> = name.split(|&b| b == b'.').collect();
    if labels.first() == Some(&&b"*"[..]) && labels.len() > 1 {
        labels.remove(0);
    }
    labels.iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label.first() != Some(&b'-')
            && label.last() != Some(&b'-')
            && label
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// Whether a label of `name` has hyphens in its third and fourth positions
/// and is not an XN-Label: a Reserved LDH Label, which a dNSName may not
/// have (7.1.2.7.12).
fn has_reserved_ldh_label(name: &[u8]) -> bool {
    name.split(|&b| b == b'.').any(|label| {
        label.get(2..4) == Some(b"--")
            && label
                .get(..2)
                .is_some_and(|prefix| !prefix.eq_ignore_ascii_case(b"xn"))
    })
}

/// The blocks of the IANA IPv4 special-purpose address registry (as
/// published in 2025), each as its first address and prefix length. A block
/// that another contains (192.0.0.9/32 in 192.0.0.0/24, 255.255.255.255/32
/// in 240.0.0.0/4) is not listed again.
const RESERVED_V4: &[(Ipv4Addr, u32)] = &[
    (Ipv4Addr::new(0, 0, 0, 0), 8),
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 0, 0, 0), 24),
    (Ipv4Addr::new(192, 0, 2, 0), 24),
    (Ipv4Addr::new(192, 31, 196, 0), 24),
    (Ipv4Addr::new(192, 52, 193, 0), 24),
    (Ipv4Addr::new(192, 88, 99, 0), 24),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(192, 175, 48, 0), 24),
    (Ipv4Addr::new(198, 18, 0, 0), 15),
    (Ipv4Addr::new(198, 51, 100, 0), 24),
    (Ipv4Addr::new(203, 0, 113, 0), 24),
    (Ipv4Addr::new(240, 0, 0, 0), 4),
];

/// The blocks of the IANA IPv6 special-purpose address registry (as
/// published in 2025), as for [`RESERVED_V4`]. 2001::/23 holds the
/// registry's Teredo (2001::/32), the anycast addresses 2001:1::1, 2001:1::2
/// and 2001:1::3 (each a /128), 2001:2::/48, 2001:3::/32, 2001:4:112::/48,
/// the deprecated ORCHID 2001:10::/28, ORCHIDv2 2001:20::/28 and DETs
/// 2001:30::/28.
const RESERVED_V6: &[(Ipv6Addr, u32)] = &[
    (Ipv6Addr::UNSPECIFIED, 128),
    (Ipv6Addr::LOCALHOST, 128),
    (Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0), 96),
    (Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0), 96),
    (Ipv6Addr::new(0x64, 0xff9b, 1, 0, 0, 0, 0, 0), 48),
    (Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 0), 64),
    (Ipv6Addr::new(0x100, 0, 0, 1, 0, 0, 0, 0), 64),
    (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23),
    (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32),
    (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),
    (Ipv6Addr::new(0x2620, 0x4f, 0x8000, 0, 0, 0, 0, 0), 48),
    (Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20),
    (Ipv6Addr::new(0x5f00, 0, 0, 0, 0, 0, 0, 0), 16),
    (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
    (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
];

/// Whether the iPAddress `octets` is a Reserved IP Address (1.6.1).
/// `None` if it is not a 4 or 16 octet address.
fn is_reserved_ip(octets: &[u8]) -> Option<bool> {
    match octets.len() {
        4 => {
            let address = u32::from(Ipv4Addr::from(<[u8; 4]>::try_from(octets).ok()?));
            Some(RESERVED_V4.iter().any(|&(block, prefix)| {
                address >> (32 - prefix) == u32::from(block) >> (32 - prefix)
            }))
        }
        16 => {
            let address = u128::from(Ipv6Addr::from(<[u8; 16]>::try_from(octets).ok()?));
            Some(RESERVED_V6.iter().any(|&(block, prefix)| {
                address >> (128 - prefix) == u128::from(block) >> (128 - prefix)
            }))
        }
        _ => None,
    }
}

/// The curve of an ECDSA SubjectPublicKeyInfo in the exact encoding of
/// 7.1.3.1.
fn ec_curve(spki: &Node) -> Option<Curve> {
    let given = der(children(spki).first()?);
    [Curve::P256, Curve::P384, Curve::P521]
        .into_iter()
        .find(|&curve| der(&public_key_algorithm(PublicKeyAlgorithm::Ecdsa(curve))) == given)
}

/// The text of an iPAddress entry as a commonName writes it: dotted
/// decimal, or the RFC 5952 form of an IPv6 address, which is what the
/// `Display` of [`Ipv6Addr`] gives.
fn ip_text(octets: &[u8]) -> Option<String> {
    match octets.len() {
        4 => Some(Ipv4Addr::from(<[u8; 4]>::try_from(octets).ok()?).to_string()),
        16 => Some(Ipv6Addr::from(<[u8; 16]>::try_from(octets).ok()?).to_string()),
        _ => None,
    }
}

fn san_labels(subject: &Node, exts: &[Node], out: &mut Vec<Label>) {
    let Some((extension, critical)) = find_extension(exts, oid::SUBJECT_ALT_NAME) else {
        out.push(LEAF_SAN_MISSING);
        return;
    };
    if critical != children(subject).is_empty() {
        out.push(LEAF_SAN_CRITICALITY);
    }
    let Some(root) = value_root(extension) else {
        return;
    };
    let names = children(&root);
    let (mut dns, mut ip, mut other) = (false, false, false);
    for name in names {
        match (name.tag.class, name.tag.number) {
            (Class::ContextSpecific, 2) => {
                dns = true;
                let text = string_octets(name);
                if text.as_deref().is_some_and(|text| !dns_name_ok(text)) {
                    out.push(LEAF_SAN_DNS_NAME_MALFORMED);
                }
                if text.as_deref().is_some_and(has_reserved_ldh_label) {
                    out.push(LEAF_SAN_DNS_NAME_RESERVED_LDH);
                }
            }
            (Class::ContextSpecific, 7) => {
                ip = true;
                if string_octets(name).is_some_and(|octets| is_reserved_ip(&octets) == Some(true)) {
                    out.push(LEAF_SAN_RESERVED_IP);
                }
            }
            _ => other = true,
        }
    }
    if !dns && !ip {
        out.push(LEAF_SAN_NO_DNS_OR_IP);
    }
    if other {
        out.push(LEAF_SAN_OTHER_NAME_TYPE);
    }
    let common_names = attribute_values(subject, oid::COMMON_NAME);
    if common_names.len() > 1 {
        out.push(LEAF_COMMON_NAME_MULTIPLE);
    }
    for common_name in common_names {
        let Some(common_name) = common_name else {
            continue;
        };
        // An entry that cannot be read might be the name.
        let listed = names.iter().any(|name| match name.tag.number {
            2 => string_octets(name).is_none_or(|text| text == common_name),
            7 => string_octets(name).is_none_or(|octets| {
                ip_text(&octets).is_some_and(|text| text.as_bytes() == common_name)
            }),
            _ => false,
        });
        if !listed {
            out.push(LEAF_COMMON_NAME_NOT_IN_SAN);
        }
    }
}

fn leaf_key_usage(family: Family, exts: &[Node], out: &mut Vec<Label>) {
    let Some((_, critical)) = find_extension(exts, oid::KEY_USAGE) else {
        out.push(LEAF_KEY_USAGE_MISSING);
        return;
    };
    if !critical {
        out.push(LEAF_KEY_USAGE_NOT_CRITICAL);
    }
    let Decoded::Value(bits) = key_usage(exts) else {
        return;
    };
    let has = |usage: KeyUsage| bits & usage.bits() != 0;
    let (signature, encipherment, data, agreement) = (
        KeyUsage::DIGITAL_SIGNATURE,
        KeyUsage::KEY_ENCIPHERMENT,
        KeyUsage::DATA_ENCIPHERMENT,
        KeyUsage::KEY_AGREEMENT,
    );
    match family {
        Family::Rsa => {
            let permitted = (signature | encipherment | data).bits();
            if bits == 0 || bits & !permitted != 0 {
                out.push(LEAF_KEY_USAGE_BITS);
            }
            if has(data) || (has(signature) && has(encipherment)) {
                out.push(LEAF_KEY_USAGE_NOT_RECOMMENDED);
            }
        }
        Family::Ec => {
            let permitted = (signature | agreement).bits();
            if !has(signature) || bits & !permitted != 0 {
                out.push(LEAF_KEY_USAGE_BITS);
            }
            if has(agreement) {
                out.push(LEAF_KEY_USAGE_NOT_RECOMMENDED);
            }
        }
        Family::Other => {}
    }
}

fn ca_key_usage(exts: &[Node], out: &mut Vec<Label>) {
    let Some((_, critical)) = find_extension(exts, oid::KEY_USAGE) else {
        out.push(CA_KEY_USAGE_MISSING);
        return;
    };
    if !critical {
        out.push(CA_KEY_USAGE_NOT_CRITICAL);
    }
    let Decoded::Value(bits) = key_usage(exts) else {
        return;
    };
    let required = (KeyUsage::KEY_CERT_SIGN | KeyUsage::CRL_SIGN).bits();
    let permitted = required | KeyUsage::DIGITAL_SIGNATURE.bits();
    if bits & required != required || bits & !permitted != 0 {
        out.push(CA_KEY_USAGE_BITS);
    }
}

fn aki_labels(role: BrRole, exts: &[Node], out: &mut Vec<Label>) {
    let Some((extension, _)) = find_extension(exts, oid::AUTHORITY_KEY_IDENTIFIER) else {
        if role != BrRole::Root {
            out.push(AKI_MISSING);
        }
        return;
    };
    let Some(root) = value_root(extension) else {
        return;
    };
    let field = |number: u32| {
        children(&root)
            .iter()
            .find(|n| n.tag.class == Class::ContextSpecific && n.tag.number == number)
    };
    let key_id = field(0);
    let mut bad = key_id.is_none() || field(1).is_some() || field(2).is_some();
    if role == BrRole::Root {
        let ski = find_extension(exts, oid::SUBJECT_KEY_IDENTIFIER)
            .and_then(|(e, _)| value_root(e))
            .map(|n| string_octets(&n));
        // A missing subjectKeyIdentifier has its own label, and a value
        // that cannot be read decides nothing.
        if let (Some(key_id), Some(Some(ski))) = (key_id, ski)
            && string_octets(key_id).is_some_and(|id| id != ski)
        {
            bad = true;
        }
    }
    if bad {
        out.push(AKI_CONTENTS);
    }
}

fn allowed_extensions(role: BrRole) -> Vec<Arcs> {
    const SCT: Arcs = &[1, 3, 6, 1, 4, 1, 11129, 2, 4, 2];
    let mut list = vec![
        oid::AUTHORITY_KEY_IDENTIFIER,
        oid::BASIC_CONSTRAINTS,
        oid::KEY_USAGE,
        oid::SUBJECT_KEY_IDENTIFIER,
        oid::EXT_KEY_USAGE,
        oid::CERTIFICATE_POLICIES,
        SCT,
    ];
    // A root's cRLDistributionPoints has a label of its own.
    list.push(oid::CRL_DISTRIBUTION_POINTS);
    if role != BrRole::Root {
        list.extend([oid::AUTHORITY_INFO_ACCESS, oid::NAME_CONSTRAINTS]);
    }
    if role == BrRole::Leaf {
        list.push(oid::SUBJECT_ALT_NAME);
    }
    list
}

/// The rules of the Baseline Requirements profile `role` that the
/// Certificate SEQUENCE `cert` breaks, decided from the tree alone, as
/// labels of [`BR_LABELS`] without repeats. Labels already on the tree are
/// ignored, so the tree of a certificate that was read back gives the same
/// answer as the tree that was built.
///
/// The rules that need the time of signing are not decided
/// ([`BR_NOT_CHECKED`]), and those that depend on it are decided with what
/// every time within 48 hours of the notBefore allows: a subscriber
/// certificate is too long only if it is too long for each, and needs
/// cRLDistributionPoints only if it is short-lived for none. Not decided
/// either: the rules about what the CA has verified (the names, the
/// domains), the entropy of a serial number beyond its length (a serial of
/// fewer than 8 octets is flagged, as 64 random bits with a small leading
/// octet still fill 8), the keyIdentifier of the issuer, the criticality of the
/// extensions whose table only says N, the uniqueness of subject key
/// identifiers and names across certificates, and the content of an
/// issuer name (it is the subject of the issuing CA, which is not here).
pub fn check_br(role: BrRole, cert: &Node) -> Vec<Label> {
    let [tbs, outer, _] = children(cert) else {
        return Vec::new();
    };
    let fields = children(tbs);
    let base = usize::from(fields.first().is_some_and(|c| c.tag == context(0, true)));
    let at = |n: usize| fields.get(base + n);
    let (Some(serial), Some(signature), Some(issuer), Some(validity), Some(subject), Some(spki)) =
        (at(0), at(1), at(2), at(3), at(4), at(5))
    else {
        return Vec::new();
    };
    let exts = extension_list(tbs).unwrap_or(&[]);
    let mut out = Vec::new();

    if !is_v3(tbs) {
        out.push(VERSION_NOT_V3);
    }
    let value = contents(serial);
    match positive_bits(value) {
        Some(bits) if bits <= 159 => {
            // 64 random bits are 8 octets, or 7 and a few bits when the top
            // octet is small, so only fewer octets than that cannot hold them.
            if bits <= 56 {
                out.push(SERIAL_LOW_ENTROPY);
            }
        }
        _ => out.push(SERIAL_OUT_OF_RANGE),
    }
    if fields.iter().any(|f| {
        f.tag.class == Class::ContextSpecific && matches!(f.tag.number, 1 | 2) && !f.tag.constructed
    }) {
        out.push(UNIQUE_ID_PRESENT);
    }
    let allowed: Vec<Option<Vec<u8>>> = [Hash::Sha256, Hash::Sha384, Hash::Sha512]
        .iter()
        .flat_map(|&hash| {
            [
                SignatureAlgorithm::RsaPkcs1(hash),
                SignatureAlgorithm::RsaPss(hash),
            ]
        })
        .chain([Curve::P256, Curve::P384, Curve::P521].map(SignatureAlgorithm::Ecdsa))
        .map(|algorithm| der(&signature_algorithm(algorithm)))
        .collect();
    let (inner, outer) = (der(signature), der(outer));
    if !allowed.contains(&inner) || !allowed.contains(&outer) {
        out.push(SIGNATURE_ALGORITHM_NOT_ALLOWED);
    }
    if inner != outer {
        out.push(SIGNATURE_ALGORITHM_MISMATCH);
    }
    let family = key_labels(spki, &mut out);
    name_labels(subject, &mut out);
    name_labels(issuer, &mut out);
    let list = allowed_extensions(role);
    let known: Vec<Vec<u8>> = list.iter().map(|a| arcs_der(a)).collect();
    let unlisted = exts.iter().any(|e| {
        let id = children(e).first().map(contents);
        id.is_some_and(|id| !known.iter().any(|k| k == id))
    });
    if unlisted {
        out.push(EXTENSION_OTHER);
    }
    aki_labels(role, exts, &mut out);

    let period = match children(validity) {
        [from, to] => time_seconds(from)
            .zip(time_seconds(to))
            .map(|(from, to)| (from, to - from + 1)),
        _ => None,
    };
    let ext = |arcs: Arcs| find_extension(exts, arcs);
    match role {
        BrRole::Root => {
            if der(issuer) != der(subject) {
                out.push(ROOT_ISSUER_NOT_SUBJECT);
            }
            if period.is_some_and(|(_, secs)| !(2922 * DAY..=9132 * DAY).contains(&secs)) {
                out.push(ROOT_VALIDITY_OUT_OF_RANGE);
            }
            // Only a root's signing key is in the certificate.
            if let Some(curve) = ec_curve(spki) {
                let required = der(&signature_algorithm(SignatureAlgorithm::Ecdsa(curve)));
                if inner != required || outer != required {
                    out.push(SIGNATURE_ECDSA_ALGORITHM_MISMATCH);
                }
            }
            if ext(oid::EXT_KEY_USAGE).is_some() {
                out.push(ROOT_EKU_PRESENT);
            }
            if ext(oid::CERTIFICATE_POLICIES).is_some() {
                out.push(ROOT_POLICIES_PRESENT);
            }
            if ext(oid::CRL_DISTRIBUTION_POINTS).is_some() {
                out.push(ROOT_CRL_DP_PRESENT);
            }
        }
        BrRole::Intermediate => {
            policy_labels(role, exts, &mut out);
            eku_labels(exts, &mut out);
            aia_labels(exts, &mut out);
            let listed =
                ext(oid::CRL_DISTRIBUTION_POINTS).is_some_and(|(e, _)| crl_labels(e, &mut out));
            if !listed {
                out.push(CRL_DP_MISSING);
            }
        }
        BrRole::Leaf => {
            policy_labels(role, exts, &mut out);
            eku_labels(exts, &mut out);
            let ocsp = aia_labels(exts, &mut out);
            let listed =
                ext(oid::CRL_DISTRIBUTION_POINTS).is_some_and(|(e, _)| crl_labels(e, &mut out));
            if let Some((from, secs)) = period {
                let window = 2 * DAY;
                let longest = max_leaf_validity_days(from - window) * DAY;
                if secs > longest {
                    out.push(LEAF_VALIDITY_TOO_LONG);
                }
                if secs > longest - DAY {
                    out.push(LEAF_VALIDITY_NOT_RECOMMENDED);
                }
                let short = short_lived_days(from - window).max(short_lived_days(from + window));
                if !listed && !ocsp && secs > short * DAY {
                    out.push(CRL_DP_MISSING);
                }
            }
            san_labels(subject, exts, &mut out);
            leaf_key_usage(family, exts, &mut out);
            if ext(oid::NAME_CONSTRAINTS).is_some() {
                out.push(LEAF_NAME_CONSTRAINTS_PRESENT);
            }
            if ext(oid::SUBJECT_KEY_IDENTIFIER).is_some() {
                out.push(LEAF_SKI_PRESENT);
            }
            if ext(oid::BASIC_CONSTRAINTS).is_some_and(|(e, critical)| {
                !critical || basic_constraints(e).is_some_and(|(ca, length)| ca || length)
            }) {
                out.push(LEAF_BASIC_CONSTRAINTS_INVALID);
            }
            let types = attribute_types(subject);
            let country = arcs_der(oid::COUNTRY_NAME);
            let name = arcs_der(oid::COMMON_NAME);
            if types
                .iter()
                .any(|(_, kind)| *kind != country && *kind != name)
            {
                out.push(LEAF_SUBJECT_ATTRIBUTE_NOT_ALLOWED);
            }
        }
    }
    if role != BrRole::Leaf {
        if period.is_some_and(|(_, secs)| secs <= 0) {
            out.push(CA_VALIDITY_REVERSED);
        }
        ca_labels(role, subject, exts, &mut out);
    }
    let mut seen = Vec::new();
    out.retain(|label| {
        let fresh = !seen.contains(&label.id);
        seen.push(label.id);
        fresh
    });
    out
}

fn ca_labels(role: BrRole, subject: &Node, exts: &[Node], out: &mut Vec<Label>) {
    match find_extension(exts, oid::BASIC_CONSTRAINTS) {
        Some((extension, critical)) => {
            // A value that cannot be decoded decides nothing about cA.
            let value = basic_constraints(extension);
            if !critical || value.is_some_and(|(ca, _)| !ca) {
                out.push(CA_BASIC_CONSTRAINTS_INVALID);
            }
            if role == BrRole::Root && value.is_some_and(|(_, length)| length) {
                out.push(ROOT_PATH_LEN_PRESENT);
            }
        }
        None => out.push(CA_BASIC_CONSTRAINTS_INVALID),
    }
    ca_key_usage(exts, out);
    if find_extension(exts, oid::SUBJECT_KEY_IDENTIFIER).is_none() {
        out.push(CA_SKI_MISSING);
    }
    let types: Vec<Vec<u8>> = attribute_types(subject)
        .into_iter()
        .map(|(_, k)| k)
        .collect();
    let has = |arcs: Arcs| types.contains(&arcs_der(arcs));
    if !has(oid::COUNTRY_NAME)
        || !has(oid::ORGANIZATION_NAME)
        || !has(oid::COMMON_NAME)
        || has(oid::ORGANIZATIONAL_UNIT_NAME)
    {
        out.push(CA_SUBJECT_ATTRIBUTES);
    }
}
