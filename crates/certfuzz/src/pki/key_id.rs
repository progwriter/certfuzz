// SPDX-License-Identifier: Apache-2.0
//! The authorityKeyIdentifier and subjectKeyIdentifier extensions
//! (RFC 5280 4.2.1.1, 4.2.1.2).
//!
//! A key identifier is derived from the subjectPublicKey with SHA-256
//! truncated to its leftmost 160 bits ([`key_identifier`]), the method
//! RFC 7093 2 (method 1) gives as the first way to build one with a hash
//! other than SHA-1. RFC 5280 4.2.1.2 only gives the 160-bit SHA-1 hash as one of two
//! "common methods", permits any method that makes unique values, and
//! recommends "a similar method that uses a different hash algorithm";
//! SHA-256 keeps SHA-1 out of the default build, where it is a
//! `weak-crypto` material.

use sha2::{Digest, Sha256};

use super::alt_name::{GeneralName, context};
use super::certificate::Extension;
use super::serial::Serial;
use super::tbs_view::{
    ca_asserted, extension_flags, extension_list, extensions_mut, find_extension, is_v3, value_root,
};
use super::{ViolationError, oid};
use crate::asn1::{
    Body, Class, Label, LabelKind, Node, Visibility, implicit, octet_string, sequence,
};

/// The universal tag number of BIT STRING.
const BIT_STRING: u32 = 3;

/// The octets of a SHA-256 hash that a key identifier keeps: 160 bits, the
/// length of the SHA-1 hash RFC 5280 describes.
const KEY_IDENTIFIER_OCTETS: usize = 20;

pub(super) const AKI_CRITICAL: Label = Label {
    id: "pki.aki.critical",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.1"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(crate) const AKI_MISSING: Label = Label {
    id: "pki.aki.missing",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.1"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(super) const AKI_NO_KEY_ID: Label = Label {
    id: "pki.aki.no-key-identifier",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.1"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(crate) const SKI_MISSING_IN_CA: Label = Label {
    id: "pki.ski.missing-in-ca",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.2"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(super) const SKI_CRITICAL: Label = Label {
    id: "pki.ski.critical",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.2"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

/// The contents of the subjectPublicKey BIT STRING of the
/// SubjectPublicKeyInfo `spki`, without the count of unused bits; `None` if
/// `spki` is not a SEQUENCE whose second child is a primitive BIT STRING
/// with contents.
fn public_key_bits(spki: &Node) -> Option<&[u8]> {
    let Body::Constructed(children) = &spki.body else {
        return None;
    };
    let key = children.get(1)?;
    if key.tag.class != Class::Universal || key.tag.number != BIT_STRING {
        return None;
    }
    let Body::Primitive(contents) = &key.body else {
        return None;
    };
    contents.get(1..)
}

/// Whether two SubjectPublicKeyInfo nodes hold the same key: the same
/// subjectPublicKey bits, however the AlgorithmIdentifier is written (RFC
/// 5280 6.1 compares keys, not encodings). Nodes whose bits cannot be read
/// are the same only if they are equal.
pub(super) fn same_public_key(a: &Node, b: &Node) -> bool {
    match (public_key_bits(a), public_key_bits(b)) {
        (Some(a), Some(b)) => a == b,
        _ => a == b,
    }
}

/// The key identifier of the SubjectPublicKeyInfo `spki`: the leftmost 160
/// bits of the SHA-256 hash of the contents of its subjectPublicKey BIT
/// STRING, without the tag, the length and the count of unused bits.
///
/// `None` if `spki` is not a SEQUENCE whose second child is a primitive
/// BIT STRING with contents.
pub fn key_identifier(spki: &Node) -> Option<Vec<u8>> {
    //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.2
    //= type=implementation
    //# Where a key identifier has not been previously established, this
    //# specification RECOMMENDS use of one of these methods for generating
    //# keyIdentifiers or use of a similar method that uses a different hash
    //# algorithm.
    let hash = Sha256::digest(public_key_bits(spki)?);
    Some(hash.get(..KEY_IDENTIFIER_OCTETS)?.to_vec())
}

/// The value of an authorityKeyIdentifier extension.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorityKeyIdentifier {
    /// `keyIdentifier [0]`.
    pub key_id: Option<Vec<u8>>,
    /// `authorityCertIssuer [1]`.
    pub issuer: Option<Vec<GeneralName>>,
    /// `authorityCertSerialNumber [2]`.
    pub serial: Option<Serial>,
}

impl AuthorityKeyIdentifier {
    /// The value with only a `keyIdentifier`, which RFC 5280 requires.
    pub fn from_key_id(key_id: Vec<u8>) -> Self {
        Self {
            key_id: Some(key_id),
            issuer: None,
            serial: None,
        }
    }

    /// The `AuthorityKeyIdentifier` SEQUENCE; the fields are implicitly
    /// tagged.
    pub fn value(&self) -> Node {
        let mut children = Vec::new();
        if let Some(key_id) = &self.key_id {
            children.push(implicit(context(0, false), octet_string(key_id)));
        }
        if let Some(issuer) = &self.issuer {
            let names = sequence(issuer.iter().map(GeneralName::to_node).collect());
            children.push(implicit(context(1, true), names));
        }
        if let Some(serial) = &self.serial {
            children.push(implicit(context(2, false), serial.to_node()));
        }
        sequence(children)
    }

    /// The extension, not critical.
    pub fn to_extension(&self) -> Extension {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.1
        //= type=implementation
        //# Conforming CAs MUST mark this extension as non-critical.
        Extension::new(oid::AUTHORITY_KEY_IDENTIFIER, false, self.value())
    }
}

/// A way to break a rule on authorityKeyIdentifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorityKeyIdentifierViolation {
    /// The extension marked critical, labeled `pki.aki.critical`.
    Critical,
}

impl AuthorityKeyIdentifierViolation {
    /// The extension SEQUENCE of `value` with this violation.
    ///
    /// # Errors
    ///
    /// [`ViolationError::Encode`] if the extension cannot be encoded.
    pub fn apply(self, value: &AuthorityKeyIdentifier) -> Result<Node, ViolationError> {
        let mut node =
            Extension::new(oid::AUTHORITY_KEY_IDENTIFIER, true, value.value()).to_node()?;
        node.content_labels.push(AKI_CRITICAL);
        Ok(node)
    }
}

/// Labels the built TBSCertificate `tbs`, which must not be that of a
/// self-signed certificate, `pki.aki.missing`: it has no
/// authorityKeyIdentifier. The label sits on the TBSCertificate SEQUENCE,
/// as an absence has no node.
///
/// # Errors
///
/// [`ViolationError::NotApplicable`] if `tbs` is not a SEQUENCE, has an
/// authorityKeyIdentifier, or is not a v3 TBSCertificate: extensions are a
/// v3 field, so the lack of one in a v1 or v2 certificate is the version's
/// matter (`pki.version.not-v3-with-extensions`), not the extension's.
pub fn label_missing_aki(tbs: &mut Node) -> Result<(), ViolationError> {
    if !matches!(tbs.body, Body::Constructed(_)) || !is_v3(tbs) {
        return Err(ViolationError::NotApplicable);
    }
    let present = extensions_mut(tbs).is_some_and(|extensions| {
        extensions
            .iter()
            .any(|e| extension_flags(e, oid::AUTHORITY_KEY_IDENTIFIER).is_some())
    });
    if present {
        return Err(ViolationError::NotApplicable);
    }
    tbs.content_labels.push(AKI_MISSING);
    Ok(())
}

/// Labels the authorityKeyIdentifier of the built TBSCertificate `tbs`
/// `pki.aki.no-key-identifier`: its value has no `keyIdentifier`, which RFC
/// 5280 asks of every certificate its CA generates.
///
/// # Errors
///
/// [`ViolationError::NotApplicable`] if `tbs` has no authorityKeyIdentifier
/// or its value has a `keyIdentifier`.
pub fn label_aki_without_key_id(tbs: &mut Node) -> Result<(), ViolationError> {
    let extensions = extensions_mut(tbs).ok_or(ViolationError::NotApplicable)?;
    let aki = extensions
        .iter_mut()
        .find(|e| {
            extension_flags(e, oid::AUTHORITY_KEY_IDENTIFIER).is_some()
                && value_root(e).is_some_and(|root| match &root.body {
                    // The keyIdentifier is an implicit OCTET STRING, which BER
                    // may make constructed.
                    Body::Constructed(fields) => !fields
                        .iter()
                        .any(|f| f.tag.class == Class::ContextSpecific && f.tag.number == 0),
                    _ => false,
                })
        })
        .ok_or(ViolationError::NotApplicable)?;
    aki.content_labels.push(AKI_NO_KEY_ID);
    Ok(())
}

/// Labels the built TBSCertificate `tbs` of a CA certificate (a
/// basicConstraints that asserts `cA`) `pki.ski.missing-in-ca`: it has no
/// subjectKeyIdentifier. The label sits on the TBSCertificate SEQUENCE, as
/// an absence has no node.
///
/// # Errors
///
/// [`ViolationError::NotApplicable`] if `tbs` is not a CA certificate or
/// has a subjectKeyIdentifier.
pub fn label_missing_ski_in_ca(tbs: &mut Node) -> Result<(), ViolationError> {
    let list = extension_list(tbs).ok_or(ViolationError::NotApplicable)?;
    if ca_asserted(list) != Some(true)
        || find_extension(list, oid::SUBJECT_KEY_IDENTIFIER).is_some()
    {
        return Err(ViolationError::NotApplicable);
    }
    tbs.content_labels.push(SKI_MISSING_IN_CA);
    Ok(())
}

/// The value of a subjectKeyIdentifier extension: a `KeyIdentifier`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubjectKeyIdentifier(pub Vec<u8>);

impl SubjectKeyIdentifier {
    /// The identifier of the SubjectPublicKeyInfo `spki`, see
    /// [`key_identifier`].
    pub fn from_spki(spki: &Node) -> Option<Self> {
        key_identifier(spki).map(Self)
    }

    /// The `KeyIdentifier` OCTET STRING.
    pub fn value(&self) -> Node {
        octet_string(&self.0)
    }

    /// The extension, not critical.
    pub fn to_extension(&self) -> Extension {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.2
        //= type=implementation
        //# Conforming CAs MUST mark this extension as non-critical.
        Extension::new(oid::SUBJECT_KEY_IDENTIFIER, false, self.value())
    }
}

/// A way to break a rule on subjectKeyIdentifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubjectKeyIdentifierViolation {
    /// The extension marked critical, labeled `pki.ski.critical`.
    Critical,
}

impl SubjectKeyIdentifierViolation {
    /// The extension SEQUENCE of `value` with this violation.
    ///
    /// # Errors
    ///
    /// [`ViolationError::Encode`] if the extension cannot be encoded.
    pub fn apply(self, value: &SubjectKeyIdentifier) -> Result<Node, ViolationError> {
        let mut node =
            Extension::new(oid::SUBJECT_KEY_IDENTIFIER, true, value.value()).to_node()?;
        node.content_labels.push(SKI_CRITICAL);
        Ok(node)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asn1::{
        EncodeLimits, Limits, bit_string, collect_labels, encode, integer_u64, octet_string,
        oid as oid_node, parse,
    };
    use crate::pki::{Attribute, BasicConstraints, Name, Rdn, Tbs};

    fn der(node: &Node) -> Vec<u8> {
        encode(node, &EncodeLimits::default()).expect("encodes")
    }

    fn ids(node: &Node) -> Vec<&'static str> {
        collect_labels(node).iter().map(|(_, l)| l.id).collect()
    }

    fn facts(node: &Node) -> usize {
        let bytes = der(node);
        let parsed = parse(&bytes, Limits::default()).expect("parses");
        parsed.nodes().iter().map(|n| n.facts.len()).sum()
    }

    fn assert_der_round_trip(node: &Node) {
        assert!(collect_labels(node).is_empty());
        let bytes = der(node);
        let parsed = parse(&bytes, Limits::default()).expect("parses");
        assert!(parsed.nodes().iter().all(|n| n.facts.is_empty()));
        assert_eq!(der(&parsed.to_node().expect("one root")), bytes);
    }

    fn spki(key: &[u8]) -> Node {
        sequence(vec![
            sequence(vec![oid_node(oid::ED25519)]),
            bit_string(key, 0),
        ])
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn the_key_identifier_is_160_bits_of_the_sha256_of_the_key_bits() {
        // sha256("abc") from FIPS 180-4, cut to 20 octets; the unused-bits
        // octet is not hashed.
        let id = key_identifier(&spki(b"abc")).expect("an identifier");
        assert_eq!(hex(&id), "ba7816bf8f01cfea414140de5dae2223b00361a3");
        assert!(key_identifier(&sequence(Vec::new())).is_none());
        assert!(key_identifier(&sequence(vec![sequence(Vec::new()), integer_u64(1)])).is_none());
    }

    #[test]
    fn the_same_key_is_the_same_however_its_algorithm_is_written() {
        let key = bit_string(&[1, 2, 3], 0);
        let spki = |algorithm: Node, key: Node| sequence(vec![algorithm, key]);
        let full = sequence(vec![oid_node(oid::ED25519), crate::asn1::null()]);
        let bare = sequence(vec![oid_node(oid::ED25519)]);
        assert!(same_public_key(
            &spki(full.clone(), key.clone()),
            &spki(bare.clone(), key.clone())
        ));
        assert!(!same_public_key(
            &spki(full.clone(), key.clone()),
            &spki(full.clone(), bit_string(&[1, 2, 4], 0))
        ));
        // Bits that cannot be read are compared as nodes.
        assert!(same_public_key(&bare, &bare));
        assert!(!same_public_key(&bare, &full));
    }

    #[test]
    fn subject_key_identifier_golden_encodings() {
        let ski = SubjectKeyIdentifier(vec![1, 2, 3, 4]);
        assert_eq!(der(&ski.value()), [0x04, 0x04, 1, 2, 3, 4]);
        assert_der_round_trip(&ski.value());
        assert_eq!(
            der(&ski.to_extension().to_node().expect("encodes")),
            [
                0x30, 0x0d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x06, 0x04, 0x04, 1, 2, 3, 4
            ]
        );
        assert!(!ski.to_extension().critical);
    }

    #[test]
    fn authority_key_identifier_golden_encodings() {
        let key_id = AuthorityKeyIdentifier::from_key_id(vec![1, 2, 3, 4]);
        assert_eq!(der(&key_id.value()), [0x30, 0x06, 0x80, 0x04, 1, 2, 3, 4]);
        assert_eq!(
            der(&key_id.to_extension().to_node().expect("encodes")),
            [
                0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x08, 0x30, 0x06, 0x80, 0x04, 1, 2,
                3, 4
            ]
        );
        assert!(!key_id.to_extension().critical);
        // All three fields: [1] holds GeneralNames as a constructed
        // implicit tag, [2] the serial number as a primitive one.
        let full = AuthorityKeyIdentifier {
            key_id: Some(vec![9]),
            issuer: Some(vec![GeneralName::dns("a")]),
            serial: Serial::from_magnitude(&[0x80]).ok(),
        };
        assert_eq!(
            der(&full.value()),
            [
                0x30, 0x0c, 0x80, 0x01, 9, 0xa1, 0x03, 0x82, 0x01, b'a', 0x82, 0x02, 0x00, 0x80
            ]
        );
        assert_der_round_trip(&full.value());
    }

    #[test]
    fn a_critical_key_identifier_extension_is_labeled() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.1
        //= type=test
        //# Conforming CAs MUST mark this extension as non-critical.
        let aki = AuthorityKeyIdentifierViolation::Critical
            .apply(&AuthorityKeyIdentifier::from_key_id(vec![1]))
            .expect("applies");
        assert_eq!(ids(&aki), ["pki.aki.critical"]);
        assert_eq!(facts(&aki), 0);
        assert_eq!(
            der(&aki),
            [
                0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03,
                0x80, 0x01, 0x01
            ]
        );
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.2
        //= type=test
        //# Conforming CAs MUST mark this extension as non-critical.
        let ski = SubjectKeyIdentifierViolation::Critical
            .apply(&SubjectKeyIdentifier(vec![1]))
            .expect("applies");
        assert_eq!(ids(&ski), ["pki.ski.critical"]);
        assert_eq!(facts(&ski), 0);
    }

    #[test]
    fn an_aki_without_key_identifier_and_a_ca_without_ski_are_labeled() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.1
        //= type=test
        //# The keyIdentifier field of the authorityKeyIdentifier extension MUST
        //# be included in all certificates generated by conforming CAs to
        //# facilitate certification path construction.
        let no_id = AuthorityKeyIdentifier {
            key_id: None,
            issuer: Some(vec![GeneralName::dns("a")]),
            serial: Serial::from_magnitude(&[1]).ok(),
        };
        let mut node = tbs_with(vec![no_id.to_extension().to_node().unwrap()]);
        label_aki_without_key_id(&mut node).expect("applies");
        assert_eq!(ids(&node), ["pki.aki.no-key-identifier"]);
        assert_eq!(facts(&node), 0);
        // A constructed [0] is a keyIdentifier too (BER).
        let segments = Node::new(
            super::super::alt_name::context(0, true),
            Body::Constructed(vec![octet_string(&[1]), octet_string(&[2])]),
        );
        let ext = Extension::new(
            oid::AUTHORITY_KEY_IDENTIFIER,
            false,
            sequence(vec![segments]),
        );
        let mut constructed = tbs_with(vec![ext.to_node().unwrap()]);
        assert_eq!(
            label_aki_without_key_id(&mut constructed),
            Err(ViolationError::NotApplicable)
        );
        let mut with_id = tbs(true);
        assert_eq!(
            label_aki_without_key_id(&mut with_id),
            Err(ViolationError::NotApplicable)
        );
        let mut none = tbs(false);
        assert_eq!(
            label_aki_without_key_id(&mut none),
            Err(ViolationError::NotApplicable)
        );
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.2
        //= type=test
        //# To facilitate certification path construction, this extension MUST
        //# appear in all conforming CA certificates, that is, all certificates
        //# including the basic constraints extension (Section 4.2.1.9) where the
        //# value of cA is TRUE.
        let ca = BasicConstraints::ca(None).to_extension().to_node().unwrap();
        let ski = SubjectKeyIdentifier(vec![1])
            .to_extension()
            .to_node()
            .unwrap();
        let mut ca_without = tbs_with(vec![ca.clone()]);
        label_missing_ski_in_ca(&mut ca_without).expect("applies");
        assert_eq!(ids(&ca_without), ["pki.ski.missing-in-ca"]);
        let mut ca_with = tbs_with(vec![ca, ski.clone()]);
        assert_eq!(
            label_missing_ski_in_ca(&mut ca_with),
            Err(ViolationError::NotApplicable)
        );
        let mut end_entity = tbs_with(vec![ski]);
        assert_eq!(
            label_missing_ski_in_ca(&mut end_entity),
            Err(ViolationError::NotApplicable)
        );
    }

    fn tbs(with_aki: bool) -> Node {
        let aki = AuthorityKeyIdentifier::from_key_id(vec![1]);
        let extensions = if with_aki {
            vec![aki.to_extension().to_node().expect("encodes")]
        } else {
            Vec::new()
        };
        tbs_with(extensions)
    }

    fn tbs_with(extensions: Vec<Node>) -> Node {
        let mut tbs = Tbs::new(
            sequence(vec![oid_node(oid::ED25519)]),
            integer_u64(7),
            sequence(Vec::new()),
            sequence(Vec::new()),
            Name(vec![Rdn::single(Attribute::new(oid::COMMON_NAME, "a"))]).to_node(),
            sequence(Vec::new()),
        );
        tbs.extensions = extensions;
        tbs.to_node()
    }

    #[test]
    fn a_certificate_without_aki_is_labeled_on_the_tbs() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.1
        //= type=test
        //# The keyIdentifier field of the authorityKeyIdentifier extension MUST
        //# be included in all certificates generated by conforming CAs to
        //# facilitate certification path construction.
        let mut node = tbs(false);
        label_missing_aki(&mut node).expect("applies");
        assert_eq!(ids(&node), ["pki.aki.missing"]);
        // With other extensions and none at all.
        let mut with_other = tbs_with(vec![
            SubjectKeyIdentifier(vec![1])
                .to_extension()
                .to_node()
                .unwrap(),
        ]);
        label_missing_aki(&mut with_other).expect("applies");
        assert_eq!(ids(&with_other), ["pki.aki.missing"]);
        let mut present = tbs(true);
        assert_eq!(
            label_missing_aki(&mut present),
            Err(ViolationError::NotApplicable)
        );
        assert!(ids(&present).is_empty());
        // A v1 certificate cannot have extensions, so it lacks none.
        let mut v1 = Tbs::new(
            sequence(vec![oid_node(oid::ED25519)]),
            integer_u64(7),
            sequence(Vec::new()),
            sequence(Vec::new()),
            sequence(Vec::new()),
            sequence(Vec::new()),
        );
        v1.version = crate::pki::Version::V1;
        let mut v1 = v1.to_node();
        assert_eq!(
            label_missing_aki(&mut v1),
            Err(ViolationError::NotApplicable)
        );
    }
}
