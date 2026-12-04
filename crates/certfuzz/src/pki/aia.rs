// SPDX-License-Identifier: Apache-2.0
//! The authorityInfoAccess extension (RFC 5280 4.2.2.1) and the labels of
//! the rules about it, and the subjectInfoAccess extension (4.2.2.2), which
//! has the same syntax.

use super::alt_name::GeneralName;
use super::certificate::Extension;
use super::{ViolationError, oid};
use crate::asn1::{Label, LabelKind, Node, Visibility, oid as oid_node, sequence};

pub(super) const CRITICAL: Label = Label {
    id: "pki.aia.critical",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.2.1"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(super) const EMPTY: Label = Label {
    id: "pki.aia.empty",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.2.1"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

/// An `AccessDescription`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessDescription {
    /// The `accessMethod` arcs: [`oid::AD_OCSP`] or [`oid::AD_CA_ISSUERS`]
    /// in an authorityInfoAccess, [`oid::AD_CA_REPOSITORY`] or
    /// [`oid::AD_TIME_STAMPING`] in a subjectInfoAccess.
    pub method: Vec<u64>,
    /// The `accessLocation`.
    pub location: GeneralName,
}

impl AccessDescription {
    /// An `id-ad-ocsp` description of the responder at `uri`.
    pub fn ocsp(uri: &str) -> Self {
        Self {
            method: oid::AD_OCSP.to_vec(),
            location: GeneralName::uri(uri),
        }
    }

    /// An `id-ad-caIssuers` description of the certificates at `uri`.
    pub fn ca_issuers(uri: &str) -> Self {
        Self {
            method: oid::AD_CA_ISSUERS.to_vec(),
            location: GeneralName::uri(uri),
        }
    }

    /// An `id-ad-caRepository` description of the repository at `uri`.
    pub fn ca_repository(uri: &str) -> Self {
        Self {
            method: oid::AD_CA_REPOSITORY.to_vec(),
            location: GeneralName::uri(uri),
        }
    }

    /// An `id-ad-timeStamping` description of the service at `uri`.
    pub fn time_stamping(uri: &str) -> Self {
        Self {
            method: oid::AD_TIME_STAMPING.to_vec(),
            location: GeneralName::uri(uri),
        }
    }

    fn node(&self) -> Node {
        sequence(vec![oid_node(&self.method), self.location.to_node()])
    }
}

/// The value of an authorityInfoAccess extension.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorityInfoAccess {
    /// The descriptions in order; none is labeled `pki.aia.empty`.
    pub descriptions: Vec<AccessDescription>,
}

impl AuthorityInfoAccess {
    /// The `AuthorityInfoAccessSyntax` SEQUENCE.
    pub fn value(&self) -> Node {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.2.1
        //= type=implementation
        //# AuthorityInfoAccessSyntax  ::=
        //#         SEQUENCE SIZE (1..MAX) OF AccessDescription
        let mut node = sequence(
            self.descriptions
                .iter()
                .map(AccessDescription::node)
                .collect(),
        );
        if self.descriptions.is_empty() {
            node.content_labels.push(EMPTY);
        }
        node
    }

    /// The extension, not critical.
    pub fn to_extension(&self) -> Extension {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.2.1
        //= type=implementation
        //# Conforming CAs MUST mark this
        //# extension as non-critical.
        Extension::new(oid::AUTHORITY_INFO_ACCESS, false, self.value())
    }
}

/// The value of a subjectInfoAccess extension. An empty list is not
/// conforming and carries no label.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubjectInfoAccess {
    /// The descriptions in order.
    pub descriptions: Vec<AccessDescription>,
}

impl SubjectInfoAccess {
    /// The `SubjectInfoAccessSyntax` SEQUENCE.
    pub fn value(&self) -> Node {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.2.2
        //= type=implementation
        //# SubjectInfoAccessSyntax  ::=
        //#         SEQUENCE SIZE (1..MAX) OF AccessDescription
        sequence(
            self.descriptions
                .iter()
                .map(AccessDescription::node)
                .collect(),
        )
    }

    /// The extension, not critical.
    pub fn to_extension(&self) -> Extension {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.2.2
        //= type=implementation
        //# Conforming CAs MUST mark
        //# this extension as non-critical.
        Extension::new(oid::SUBJECT_INFO_ACCESS, false, self.value())
    }
}

/// A way to break a rule on authorityInfoAccess.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorityInfoAccessViolation {
    /// The extension marked critical, labeled `pki.aia.critical`.
    Critical,
}

impl AuthorityInfoAccessViolation {
    /// The extension SEQUENCE of `value` with this violation.
    ///
    /// # Errors
    ///
    /// [`ViolationError::Encode`] if the extension cannot be encoded.
    pub fn apply(self, value: &AuthorityInfoAccess) -> Result<Node, ViolationError> {
        let mut node = Extension::new(oid::AUTHORITY_INFO_ACCESS, true, value.value()).to_node()?;
        node.content_labels.push(CRITICAL);
        Ok(node)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asn1::{EncodeLimits, Limits, collect_labels, encode, parse};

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

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
            .collect()
    }

    fn value() -> AuthorityInfoAccess {
        AuthorityInfoAccess {
            descriptions: vec![
                AccessDescription::ocsp("http://o.example"),
                AccessDescription::ca_issuers("http://a.example/ca.der"),
            ],
        }
    }

    // The golden was produced by python `cryptography` 36 and checked by
    // hand against the ASN.1 of RFC 5280 4.2.2.1.
    #[test]
    fn golden_encoding() {
        let extension = value().to_extension();
        assert_eq!(
            der(&extension.to_node().expect("encodes")),
            unhex(concat!(
                "305106082b0601050507010104453043301c06082b060105050730018610687474",
                "703a2f2f6f2e6578616d706c65302306082b060105050730028617687474703a2f",
                "2f612e6578616d706c652f63612e646572"
            ))
        );
        assert!(!extension.critical);
        assert!(collect_labels(&value().value()).is_empty());
        let bytes = der(&value().value());
        let parsed = parse(&bytes, Limits::default()).expect("parses");
        assert!(parsed.nodes().iter().all(|n| n.facts.is_empty()));
    }

    #[test]
    fn a_critical_extension_is_labeled() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.2.1
        //= type=test
        //# Conforming CAs MUST mark this
        //# extension as non-critical.
        let node = AuthorityInfoAccessViolation::Critical
            .apply(&value())
            .expect("applies");
        assert_eq!(ids(&node), ["pki.aia.critical"]);
        assert_eq!(facts(&node), 0);
        let bytes = der(&node);
        // The critical BOOLEAN follows the extnID.
        assert_eq!(bytes.get(12..15), Some(&[0x01, 0x01, 0xff][..]));
    }

    #[test]
    fn an_empty_list_is_labeled() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.2.1
        //= type=test
        //# AuthorityInfoAccessSyntax  ::=
        //#         SEQUENCE SIZE (1..MAX) OF AccessDescription
        let node = AuthorityInfoAccess {
            descriptions: Vec::new(),
        }
        .value();
        assert_eq!(ids(&node), ["pki.aia.empty"]);
        assert_eq!(der(&node), [0x30, 0x00]);
        assert_eq!(facts(&node), 0);
    }

    // The golden was produced by python `cryptography` 36
    // (`SubjectInformationAccess.public_bytes`).
    #[test]
    fn subject_info_access_golden_encoding_and_criticality() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.2.2
        //= type=test
        //# SubjectInfoAccessSyntax  ::=
        //#         SEQUENCE SIZE (1..MAX) OF AccessDescription
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.2.2
        //= type=test
        //# Conforming CAs MUST mark
        //# this extension as non-critical.
        let value = SubjectInfoAccess {
            descriptions: vec![AccessDescription::ca_repository("http://a.example/r")],
        };
        assert_eq!(
            der(&value.value()),
            unhex(concat!(
                "3020301e06082b060105050730058612687474703a2f2f612e6578616d706c65",
                "2f72"
            ))
        );
        let stamping = AccessDescription::time_stamping("http://a.example/t");
        assert_eq!(stamping.method, [1, 3, 6, 1, 5, 5, 7, 48, 3]);
        for value in [
            value,
            SubjectInfoAccess {
                descriptions: vec![stamping],
            },
        ] {
            let extension = value.to_extension();
            assert!(!extension.critical);
            assert_eq!(extension.oid, oid::SUBJECT_INFO_ACCESS);
            let node = extension.to_node().expect("encodes");
            assert!(collect_labels(&node).is_empty());
            let bytes = der(&node);
            let parsed = parse(&bytes, Limits::default()).expect("parses");
            assert!(parsed.nodes().iter().all(|n| n.facts.is_empty()));
            assert_eq!(der(&parsed.to_node().expect("one root")), bytes);
        }
    }

    #[test]
    fn violation_labels_have_their_kind_and_clauses() {
        for label in [CRITICAL, EMPTY] {
            assert_eq!(label.kind, LabelKind::ValidDer, "{}", label.id);
            assert_eq!(label.visibility, Visibility::Schema);
            assert!(!label.clause.is_empty());
        }
    }
}
