// SPDX-License-Identifier: Apache-2.0
//! Layer 1: PKI.
//!
//! Owns the key pool and `Signer` (all key and signature randomness drawn
//! from the seed), certificate/CSR/CRL models, chain graph, validation
//! context, profiles and API, the violation catalog (labels and clause
//! citations), metamorphic input transforms, and `Case` (version,
//! profile, seed, choice sequence, DER, metadata).
//!
//! Implemented so far:
//!
//! - the object identifiers the builders need ([`oid`]);
//! - `AlgorithmIdentifier` builders with the exact bytes of the CA/Browser
//!   Forum Baseline Requirements 7.1.3 ([`public_key_algorithm`],
//!   [`signature_algorithm`]);
//! - builders for [`Name`], [`Time`], [`Validity`] and [`Serial`], each
//!   conforming to RFC 5280 by default, and the labeled violations
//!   ([`TimeViolation`], [`SerialViolation`], [`empty_issuer`],
//!   [`Name::to_node_with_empty_rdn`]) whose labels are `pki.*` with kind
//!   [`LabelKind::ValidDer`]: the bytes are valid DER, a rule of the profile
//!   is broken;
//! - engine generators for them ([`generate`]), and for minimal conforming
//!   v3 certificates ([`generate::certificates`], built from
//!   [`generate::tbs_parts`] and [`generate::sign_parts`]);
//! - [`SeedRng`], a `rand_core` 0.10 source over a 32-byte seed from a
//!   case, on the engine's pinned PRNG, for key material and signatures;
//! - the [`Signer`] trait with its [`KeySigner`] enum, and [`SignedWith`], the
//!   scheme and key size a signer really signs with, and the [`KeyPool`]
//!   that derives and keeps the keys, from which a case draws an index
//!   only; Ed25519 (RFC 8410) behind the `ed25519` feature, and ECDSA on
//!   P-256, P-384 and P-521 (RFC 5480, RFC 6979, `EcdsaSigner`) behind
//!   `ec`, which also gives the signature value as two integers; RSA
//!   (RFC 8017, `RsaSigner`) behind `rsa`: PKCS#1 v1.5 and PSS signatures
//!   with SHA-256, SHA-384 and SHA-512; ML-DSA-44, -65 and -87 (FIPS 204,
//!   RFC 9881, `MlDsaSigner`) behind `ml-dsa`, deterministic by default;
//!   DSA with SHA-256 (RFC 3279, RFC 5758, RFC 6979, `DsaSigner`) behind
//!   `dsa`, on fixed 2048/256 domain parameters; and X25519 and X448
//!   (RFC 8410, `AgreementKey`) behind `ed25519`, subject keys that do not
//!   sign;
//! - typed extensions with the criticality a conforming CA uses and their
//!   labeled violations (`pki.basic-constraints.*`, `pki.key-usage.*`,
//!   `pki.ext-key-usage.empty`): [`BasicConstraints`], [`KeyUsage`] and
//!   [`ExtKeyUsage`], and engine generators for them;
//! - subjectAltName ([`SubjectAltName`] of [`GeneralName`]s,
//!   `pki.san.*`), authorityKeyIdentifier and subjectKeyIdentifier
//!   (`pki.aki.*`, `pki.ski.critical`; identifiers are SHA-256 truncated to
//!   160 bits, [`key_identifier`]), and the certificate-level labels
//!   [`label_noncritical_san`] and [`label_missing_aki`];
//! - the other labels of rules that compare extensions with each other or
//!   with the subject, put on a built TBSCertificate by
//!   [`label_ca_not_critical`], [`label_cert_sign_without_ca`],
//!   [`label_pathlen_without_key_cert_sign`], [`label_missing_ski_in_ca`],
//!   [`label_aki_without_key_id`], [`label_missing_san`],
//!   [`label_empty_subject_ca`], [`label_critical_extensions`] and
//!   [`label_email_without_rfc822_name`];
//! - certificatePolicies ([`CertificatePolicies`],
//!   `pki.certificate-policies.*`) and nameConstraints
//!   ([`NameConstraints`], `pki.name-constraints.*`, with the
//!   certificate-level [`label_name_constraints_in_end_entity`]),
//!   cRLDistributionPoints ([`CrlDistributionPoints`], `pki.crl-dp.*`) and
//!   authorityInfoAccess ([`AuthorityInfoAccess`], `pki.aia.*`), and
//!   generators for them;
//! - issuerAltName ([`IssuerAltName`]), policyMappings ([`PolicyMappings`]),
//!   policyConstraints ([`PolicyConstraints`]), inhibitAnyPolicy
//!   ([`InhibitAnyPolicy`]), subjectDirectoryAttributes
//!   ([`SubjectDirectoryAttributes`]), subjectInfoAccess
//!   ([`SubjectInfoAccess`]) and freshestCRL
//!   ([`CrlDistributionPoints::to_freshest_crl_extension`]), with the
//!   criticality a conforming CA uses, and generators for them; marking
//!   one critical is labeled by [`label_critical_extensions`];
//! - the TBSCertificate ([`Tbs`]) as plain `Node` fields that any node can
//!   replace, and [`Extension`], with the labels that follow from the fields
//!   (`pki.version.*`, `pki.extension.*`, `pki.unique-id.present`);
//! - [`assemble`], which encodes the TBS once, signs those bytes and builds
//!   the Certificate (`pki.algorithm.mismatch` when the two algorithm
//!   identifiers differ), [`deviate_signed`] to change a node afterwards,
//!   which leaves the signature stale (`pki.signature.stale`), and
//!   [`resign`];
//! - the violation [`catalog`]: one [`CatalogEntry`] for every `pki.*`
//!   label (or a reason on [`EXCLUDED`]), which applies it to the
//!   [`generate::CertParts`] of a conforming certificate or to the signed
//!   certificate, and [`label_certificate_rules`] and [`check_certificate`],
//!   which decide the labels about a whole certificate from its tree. The
//!   entries of one certificate include a negative pathLenConstraint, an
//!   empty CA subject, wrong
//!   country, PrintableString and email attributes, empty, space-bearing
//!   and relative subjectAltName names, an unknown version, a serial number
//!   at its length limit, a reversed validity, wrong AlgorithmIdentifier
//!   parameter forms and the SHOULD NOT forms of cRLDistributionPoints. They
//!   are drawn for a single certificate only, not on a chain edge;
//! - encoding deviations at chosen nodes ([`deviations`], [`build_encoded`]): the
//!   framing and content deviations of `asn1` applied to one node of the TBS
//!   before it is signed, so the signature covers the deviant bytes, or of the
//!   signed certificate, which leaves the signature stale, or to a node of the
//!   value of an extension, which is encoded into its `extnValue` again, and
//!   three structural ones (`pki.sequence.trailing-element`,
//!   `pki.extensions.empty`, `pki.certificate.trailing-data`); and the catalog
//!   entries that need a kind
//!   of key (`pki.algorithm.pss-params-mismatch`, `pki.signature.ecdsa-hash-mismatch`,
//!   `pki.spki.algorithm-key-mismatch`, [`KeyFamily`]), among them the edits of
//!   the signature value after signing (`signature_form`: the forms of an
//!   ECDSA-Sig-Value, `pki.signature.ecdsa-*`, and the length of an RSA
//!   signature, `pki.signature.rsa-length`), which a lenient verifier may
//!   still accept, so none of them says the signature does not verify;
//!   and the encodings of the subject's key (`spki_form`: ECDSA points and
//!   parameters, `pki.spki.ec-*`, and RSA moduli and exponents,
//!   `pki.spki.rsa-*`, and the length of an Ed25519 or ML-DSA key,
//!   `pki.spki.{ed25519,ml-dsa}-bad-length`), which carry the key family of the subject
//!   ([`SubjectKey`]) beside that of the issuer;
//! - the [`Profile`] trait, [`Case`] (version, profile, pool seed, choices,
//!   DER, labels) and [`Rfc5280`], which generates conforming v3
//!   certificates with a signing time of the case and at most one violation
//!   of the catalog, picked by one engine choice;
//! - the Baseline Requirements (v2.3.1) profiles [`BrRoot`],
//!   [`BrIntermediate`] and [`BrLeaf`], which draw a signing time from the
//!   case and generate certificates that conform at every level
//!   ([`BrLevel`]), [`check_br`], which decides the `br.*` rules of
//!   [`BR_LABELS`] from a tree, and [`br_catalog`], the violations of the
//!   profiles, each of which makes one rule fail. The parts of each role come
//!   from [`generate_parts`], which a chain uses too ([`BrInput::Edge`]).
//! - the chain backbone ([`ChainGraph`] of [`Entity`]s and [`Edge`]s, a
//!   certificate each) and [`ChainProfile`], which generates a straight
//!   chain from a root through CAs (up to four by default, [`DEPTH_LIMIT`]
//!   at most) to a leaf, edited by graph [`Extra`]s (cross-signs, same-name
//!   decoys, more trust anchors, a CA certificate as anchor, loops,
//!   bridges; two by default, [`EXTRAS_LIMIT`] at most), as a [`PathCase`],
//!   with the reachability a validator should find ([`Expectation`]) and the
//!   [`ChainContext`] to ask it in (time, purpose, peer name, depth, policy).
//!   [`EdgeDefect`]s change one edge each, most of them to break a step of
//!   RFC 5280 section 6 (a purpose or a peer name the leaf lacks is the
//!   application's rule, labelled on the case), and the expectation then
//!   names the labels that stop every path. Optionally
//!   ([`ChainProfile::with_violations_max`]) catalog entries and encoding
//!   deviations ([`CertViolation`]) go on single certificates too, labelled
//!   on them; one that breaks a rule of section 6 counts as the defect of
//!   that rule. The certificates are minimal
//!   or, with [`ChainProfile::br`], those of the Baseline Requirements for
//!   each role ([`EdgeProfile`]). [`bettertls_cases`] builds the explicit
//!   test cases of the BetterTLS path-building suite (Netflix) on its
//!   LINEAR, TWO_ROOTS and FIGURE_SEVEN [`TrustGraph`]s as chain cases.
//!
//! - the violation table ([`violations`]): one [`Violation`] row for every
//!   label (but the reader facts of `asn1.reader.*`) with the level of its
//!   rule, whom it binds, what a conforming target answers in each
//!   operation and how a case gets the label ([`Trigger`]).
//!
//! Must not contain stacks under test or I/O. May use `asn1` and
//! `engine`.

#[cfg(feature = "ed25519")]
mod agreement;
mod aia;
mod algorithm;
mod alt_name;
mod br;
mod br_catalog;
mod br_rules;
mod catalog;
mod certificate;
mod chain;
mod chain_constraints;
mod chain_context;
mod chain_defect;
mod chain_extra;
mod chain_fixture;
mod chain_names;
mod chain_policy;
mod chain_reach;
mod chain_violation;
mod crl_dp;
mod directory_attributes;
#[cfg(feature = "dsa")]
mod dsa;
#[cfg(feature = "ec")]
mod ecdsa;
#[cfg(feature = "ed25519")]
mod ed25519;
mod encoding;
mod extensions;
pub mod generate;
mod inhibit_any_policy;
mod int_form;
mod key_id;
mod keys;
#[cfg(feature = "ml-dsa")]
mod ml_dsa;
mod name;
mod name_constraints;
pub mod oid;
mod policies;
mod policy_constraints;
mod policy_mappings;
mod profile;
mod rng;
#[cfg(feature = "rsa")]
mod rsa;
mod rules;
mod serial;
mod signature_form;
mod signer;
mod spki_form;
mod tbs_view;
#[cfg(all(test, feature = "ed25519"))]
mod testing;
mod time;
mod violation;

#[cfg(feature = "ed25519")]
pub use agreement::{AgreementCurve, AgreementKey};
pub use aia::{
    AccessDescription, AuthorityInfoAccess, AuthorityInfoAccessViolation, SubjectInfoAccess,
};
pub use algorithm::{
    Curve, Hash, Level, PublicKeyAlgorithm, SignatureAlgorithm, public_key_algorithm,
    signature_algorithm,
};
pub use alt_name::{
    EdiPartyName, GeneralName, IssuerAltName, OrAddress, SubjectAltName, label_missing_san,
    label_noncritical_san,
};
pub use br::{
    BR_INTERMEDIATE, BR_LEAF, BR_ROOT, BrEdge, BrError, BrInput, BrIntermediate, BrLeaf, BrParts,
    BrRoot, LeafNames, ca_name, check_key_kind, generate_parts, label_br, leaf_validity_days,
};
pub use br_catalog::{BR_EXCLUDED, BrEntry, BrFn, br_catalog};
pub use br_rules::{
    BR_LABELS, BR_NOT_CHECKED, BrLevel, BrRole, br_level, check_br, max_leaf_validity_days,
};
pub use catalog::{
    Apply, Built, CatalogEntry, EXCLUDED, KeyFamily, PartsFn, Scope, SignedFn, Signing, SubjectKey,
    catalog,
};
pub use certificate::{
    Extension, Tbs, Version, assemble, assemble_with, deviate_signed, resign, unique_id,
};
pub use chain::{
    AkiMode, Anchor, CHAIN, ChainGraph, ChainProfile, DEFAULT_DEFECTS_MAX, DEFAULT_DEPTH_MAX,
    DEPTH_LIMIT, Edge, EdgeProfile, Entity, EntityId, Expectation, PathCase, Role,
    SelfIssuedCounted, chain_cases,
};
pub use chain_context::{ChainContext, PeerName, PolicyInput, Purpose};
pub use chain_defect::EdgeDefect;
pub use chain_extra::{DEFAULT_EXTRAS_MAX, EXTRAS_LIMIT, Extra, ExtraKind};
pub use chain_fixture::{
    BETTERTLS, BETTERTLS_CASES, BetterTlsCase, InvalidReason, TrustGraph, bettertls_case,
    bettertls_case_from_config, bettertls_cases,
};
pub use chain_names::{NameKinds, NamePair, NameScan};
pub use chain_reach::SEARCH_LIMIT;
pub use chain_violation::CertViolation;
pub use crl_dp::{CrlDistributionPoints, DistributionPoint, DistributionPointName, ReasonFlags};
pub use directory_attributes::{DirectoryAttribute, SubjectDirectoryAttributes};
#[cfg(feature = "dsa")]
pub use dsa::{DsaParameters, DsaSignature, DsaSigner};
#[cfg(feature = "ec")]
pub use ecdsa::{EcdsaSignature, EcdsaSigner};
#[cfg(feature = "ed25519")]
pub use ed25519::Ed25519Signer;
pub use encoding::{Deviation, build as build_encoded, deviations};
pub use extensions::{
    BasicConstraints, BasicConstraintsViolation, ExtKeyUsage, KeyUsage, KeyUsageViolation,
    label_ca_not_critical, label_cert_sign_without_ca, label_critical_extensions,
    label_pathlen_without_key_cert_sign,
};
pub use generate::PolicyCriticality;
pub use inhibit_any_policy::{InhibitAnyPolicy, InhibitAnyPolicyViolation};
pub use key_id::{
    AuthorityKeyIdentifier, AuthorityKeyIdentifierViolation, SubjectKeyIdentifier,
    SubjectKeyIdentifierViolation, key_identifier, label_aki_without_key_id, label_missing_aki,
    label_missing_ski_in_ca,
};
pub use keys::{KEY_SLOTS, KEYS_PER_KIND, KeyKind, KeyPool, PoolError, key_indices};
#[cfg(feature = "ml-dsa")]
pub use ml_dsa::MlDsaSigner;
pub use name::{
    Attribute, EmptyRdn, Name, Rdn, StringType, empty_issuer, label_email_without_rfc822_name,
    label_empty_subject_ca, preferred_string_type,
};
pub use name_constraints::{
    GeneralSubtree, NameConstraints, NameConstraintsViolation, ip_range,
    label_name_constraints_in_end_entity,
};
pub use policies::{
    CertificatePolicies, DisplayText, NoticeReference, PolicyInformation, PolicyQualifier,
    UserNotice,
};
pub use policy_constraints::{PolicyConstraints, PolicyConstraintsViolation};
pub use policy_mappings::{PolicyMapping, PolicyMappings};
pub use profile::{
    Case, ConfigError, KeyPair, Profile, RFC5280, Rfc5280, Violations, profile_from_config,
    profile_from_options,
};
pub use rng::SeedRng;
#[cfg(feature = "rsa")]
pub use rsa::{RsaPublicKey, RsaSigner};
pub use rules::{
    CHECKED, check_certificate, label_certificate_rules, label_certificate_rules_with_keys,
};
pub use serial::{SERIAL_MAX_OCTETS, Serial, SerialError, SerialViolation};
pub use signer::{KeySigner, SigScheme, SignError, SignedWith, Signer};
pub use tbs_view::{has_critical_policy_extension, labels_in_optional_extension_values};
pub use time::{Time, TimeError, TimeViolation, Validity, validity};
pub use violation::{
    Expect, Expected, Party, RuleLevel, TargetFeature, Trigger, Violation, violations,
};

// The path differential matches these labels by id; naming the constants
// rather than copying their ids keeps a renamed label from silently
// falling out of its model.
pub(crate) use certificate::SIGNATURE_STALE;
#[cfg(all(test, feature = "ed25519"))]
pub(crate) use chain_defect::POLICY_MAPPING_ANY_POLICY;
pub(crate) use chain_defect::{
    BAD_SIGNATURE, CA_NO_KEY_USAGE, EKU_MISSING_SERVER_AUTH, EXPIRED, EXPLICIT_POLICY_UNMET,
    LEAF_PEER_NAME_MISMATCH, MAX_DEPTH_EXCEEDED, NAME_CONSTRAINTS_EXCLUDE,
    NAME_CONSTRAINTS_PERMITTED, NO_BASIC_CONSTRAINTS, NO_KEY_CERT_SIGN, NOT_CA, NOT_YET_VALID,
    PATH_LEN_EXCEEDED, WRONG_ISSUER_NAME,
};
pub(crate) use chain_extra::{AKI_NAMES_DECOY, AMBIGUOUS_ISSUER};
#[cfg(all(test, feature = "ed25519"))]
pub(crate) use chain_violation::TBS_ENCODING_DEVIATION;
#[cfg(all(test, feature = "ed25519"))]
pub(crate) use extensions::PATHLEN_WITHOUT_KEY_CERT_SIGN;
pub(crate) use key_id::{AKI_MISSING, SKI_MISSING_IN_CA};
pub(crate) use name::{EMPTY_ISSUER, EMPTY_RDN};

#[cfg(doc)]
use crate::asn1::LabelKind;

/// Why a violation could not be applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ViolationError {
    /// The value does not suit the violation, for example a year through
    /// 2049 for [`TimeViolation::UtcAfter2049`].
    #[error("violation does not apply to this value")]
    NotApplicable,
    /// The result could not be encoded.
    #[error("{0}")]
    Encode(#[from] crate::asn1::EncodeError),
    /// The case ended while a value for the violation was drawn.
    #[error("{0}")]
    Draw(#[from] crate::engine::Stop),
}
