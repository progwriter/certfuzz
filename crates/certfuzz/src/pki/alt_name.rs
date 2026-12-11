// SPDX-License-Identifier: Apache-2.0
//! `GeneralName`s, the subjectAltName extension (RFC 5280 4.2.1.6) and the
//! issuerAltName extension (4.2.1.7), and the labels of the
//! certificate-level rules about the subjectAltName.
//!
//! The labels that follow from a name or from the list (an IP address of
//! the wrong length, a dNSName outside IA5String, an empty list) are added
//! by the builders. The criticality of the extension depends on the
//! subject, so [`label_noncritical_san`] checks a built TBSCertificate.

use super::certificate::Extension;
use super::name::Name;
use super::tbs_view::{
    extension_flags, extension_list, extensions_mut, fields, find_extension, name_is_empty,
};
use super::{ViolationError, oid};
use crate::asn1::{
    Body, Class, Label, LabelKind, Node, Tag, Visibility, explicit, ia5, implicit, octet_string,
    oid as oid_node, printable, sequence, utf8,
};

pub(super) const EMPTY: Label = Label {
    id: "pki.san.empty",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(super) const NOT_CRITICAL_WITH_EMPTY_SUBJECT: Label = Label {
    id: "pki.san.not-critical-with-empty-subject",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(super) const MISSING_WITH_EMPTY_SUBJECT: Label = Label {
    id: "pki.san.missing-with-empty-subject",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// `ValidDer`: an empty string is a valid IA5String; the rule is 4.2.1.6's.
pub(super) const EMPTY_GENERAL_NAME: Label = Label {
    id: "pki.san.empty-general-name",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(super) const DNS_SPACE: Label = Label {
    id: "pki.san.dns-space",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(super) const URI_RELATIVE: Label = Label {
    id: "pki.san.uri-relative",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(super) const IP_BAD_LENGTH: Label = Label {
    id: "pki.san.ip-bad-length",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// `Schema`: the contents sit in an IA5String of a GeneralName, inside an
/// OCTET STRING the reader does not look into. `InvalidBer`: an IA5String
/// holds ASCII only (X.680 41.4), so the bytes are not a valid IA5String.
pub(super) const DNS_NOT_IA5: Label = Label {
    id: "pki.san.dns-not-ia5",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6"],
    kind: LabelKind::InvalidBer,
    visibility: Visibility::Schema,
};
pub(super) const RFC822_NOT_IA5: Label = Label {
    id: "pki.san.rfc822-not-ia5",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6"],
    kind: LabelKind::InvalidBer,
    visibility: Visibility::Schema,
};
pub(super) const URI_NOT_IA5: Label = Label {
    id: "pki.san.uri-not-ia5",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6"],
    kind: LabelKind::InvalidBer,
    visibility: Visibility::Schema,
};

pub(super) fn context(number: u32, constructed: bool) -> Tag {
    Tag {
        class: Class::ContextSpecific,
        constructed,
        number,
    }
}

/// A `GeneralName`. The text variants hold octets, so that a value outside
/// IA5String can be built; each of [`GeneralName::Rfc822`],
/// [`GeneralName::Dns`] and [`GeneralName::Uri`] labels it with its own id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GeneralName {
    /// `otherName [0]`: the `type-id` and the `value`, which goes inside
    /// `[0] EXPLICIT` as given.
    Other {
        /// The `type-id` arcs.
        type_id: Vec<u64>,
        /// The `value`.
        value: Node,
    },
    /// `rfc822Name [1]`; an octet of 0x80 or more is labeled
    /// `pki.san.rfc822-not-ia5`.
    Rfc822(Vec<u8>),
    /// `dNSName [2]`; an octet of 0x80 or more is labeled
    /// `pki.san.dns-not-ia5`.
    Dns(Vec<u8>),
    /// `directoryName [4]`, explicitly tagged as a CHOICE must be.
    Directory(Name),
    /// `uniformResourceIdentifier [6]`; an octet of 0x80 or more is labeled
    /// `pki.san.uri-not-ia5`.
    Uri(Vec<u8>),
    /// `iPAddress [7]`: four or sixteen octets, else labeled
    /// `pki.san.ip-bad-length`.
    Ip(Vec<u8>),
    /// `x400Address [3]`.
    X400(OrAddress),
    /// `ediPartyName [5]`.
    EdiParty(EdiPartyName),
    /// `registeredID [8]`: the arcs.
    RegisteredId(Vec<u64>),
}

/// An `ORAddress` of built-in standard attributes only (RFC 5280 A.1),
/// each a PrintableString: the `country-name` as an ISO 3166 alpha-2
/// code, the `administration-domain-name` and the `organization-name`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct OrAddress {
    /// The two-letter country code.
    pub country: String,
    /// The administration domain name, at most 16 characters.
    pub administration_domain: String,
    /// The organization name, 1 to 64 characters.
    pub organization: String,
}

impl OrAddress {
    /// The `ORAddress` SEQUENCE.
    pub fn to_node(&self) -> Node {
        let application = |number: u32| Tag {
            class: Class::Application,
            constructed: true,
            number,
        };
        //= https://www.rfc-editor.org/rfc/rfc5280#appendix-A.1
        //= type=implementation
        //# ORAddress ::= SEQUENCE {
        //#    built-in-standard-attributes BuiltInStandardAttributes,
        //= https://www.rfc-editor.org/rfc/rfc5280#appendix-A.1
        //= type=implementation
        //# CountryName ::= [APPLICATION 1] CHOICE {
        //= https://www.rfc-editor.org/rfc/rfc5280#appendix-A.1
        //= type=implementation
        //# AdministrationDomainName ::= [APPLICATION 2] CHOICE {
        //= https://www.rfc-editor.org/rfc/rfc5280#appendix-A.1
        //= type=implementation
        //# organization-name         [3] IMPLICIT OrganizationName OPTIONAL,
        sequence(vec![sequence(vec![
            explicit(application(1), printable(self.country.as_bytes())),
            explicit(
                application(2),
                printable(self.administration_domain.as_bytes()),
            ),
            implicit(context(3, false), printable(self.organization.as_bytes())),
        ])])
    }
}

/// An `EDIPartyName` whose DirectoryStrings are UTF8Strings.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EdiPartyName {
    /// The `nameAssigner`, if any.
    pub name_assigner: Option<String>,
    /// The `partyName`.
    pub party_name: String,
}

impl EdiPartyName {
    /// The `EDIPartyName` SEQUENCE; its fields are explicitly tagged, as a
    /// DirectoryString is a CHOICE.
    pub fn to_node(&self) -> Node {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
        //= type=implementation
        //# EDIPartyName ::= SEQUENCE {
        //#      nameAssigner            [0]     DirectoryString OPTIONAL,
        //#      partyName               [1]     DirectoryString }
        let mut fields = Vec::new();
        if let Some(assigner) = &self.name_assigner {
            fields.push(explicit(context(0, true), utf8(assigner)));
        }
        fields.push(explicit(context(1, true), utf8(&self.party_name)));
        sequence(fields)
    }
}

/// A `[number] IMPLICIT IA5String` of `octets`, with `label` if an octet
/// is 0x80 or more.
fn ia5_name(number: u32, octets: &[u8], label: Label) -> Node {
    let mut node = implicit(context(number, false), ia5(octets));
    if !octets.is_ascii() {
        node.content_labels.push(label);
    }
    node
}

impl GeneralName {
    /// A dNSName.
    pub fn dns(name: &str) -> Self {
        Self::Dns(name.as_bytes().to_vec())
    }

    /// An rfc822Name.
    pub fn rfc822(mailbox: &str) -> Self {
        Self::Rfc822(mailbox.as_bytes().to_vec())
    }

    /// A uniformResourceIdentifier.
    pub fn uri(uri: &str) -> Self {
        Self::Uri(uri.as_bytes().to_vec())
    }

    /// The `GeneralName`.
    pub fn to_node(&self) -> Node {
        match self {
            Self::Other { type_id, value } => implicit(
                context(0, true),
                sequence(vec![
                    oid_node(type_id),
                    explicit(context(0, true), value.clone()),
                ]),
            ),
            Self::Rfc822(octets) => ia5_name(1, octets, RFC822_NOT_IA5),
            Self::Dns(octets) => {
                //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
                //= type=implementation
                //# When the subjectAltName extension contains a domain name system
                //# label, the domain name MUST be stored in the dNSName (an IA5String).
                ia5_name(2, octets, DNS_NOT_IA5)
            }
            Self::Directory(name) => explicit(context(4, true), name.to_node()),
            Self::Uri(octets) => ia5_name(6, octets, URI_NOT_IA5),
            Self::Ip(octets) => Self::ip_node(octets, &[4, 16], IP_BAD_LENGTH),
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
            //= type=implementation
            //# x400Address                     [3]     ORAddress,
            Self::X400(address) => implicit(context(3, true), address.to_node()),
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
            //= type=implementation
            //# ediPartyName                    [5]     EDIPartyName,
            Self::EdiParty(party) => implicit(context(5, true), party.to_node()),
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
            //= type=implementation
            //# registeredID                    [8]     OBJECT IDENTIFIER }
            Self::RegisteredId(arcs) => implicit(context(8, false), oid_node(arcs)),
        }
    }

    /// The `GeneralName` of a subtree base in a name constraint, whose
    /// iPAddress is an address and a mask of eight or 32 octets; any other
    /// length gets `bad_length`.
    pub(super) fn to_constraint_node(&self, bad_length: Label) -> Node {
        match self {
            Self::Ip(octets) => {
                //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10
                //= type=implementation
                //# For IPv4
                //# addresses, the iPAddress field of GeneralName MUST contain eight (8)
                //# octets, encoded in the style of RFC 4632 (CIDR) to represent an
                //# address range [RFC4632].  For IPv6 addresses, the iPAddress field
                //# MUST contain 32 octets similarly encoded.
                Self::ip_node(octets, &[8, 32], bad_length)
            }
            _ => self.to_node(),
        }
    }

    fn ip_node(octets: &[u8], lengths: &[usize], bad_length: Label) -> Node {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
        //= type=implementation
        //# exactly four octets.  For IP version 6, as specified in
        //# [RFC2460], the octet string MUST contain exactly sixteen octets.
        let mut node = implicit(context(7, false), octet_string(octets));
        if !lengths.contains(&octets.len()) {
            node.content_labels.push(bad_length);
        }
        node
    }
}

/// The value of a subjectAltName extension: `GeneralNames`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubjectAltName {
    /// The names in order; none is labeled `pki.san.empty`.
    pub names: Vec<GeneralName>,
}

impl SubjectAltName {
    /// The `GeneralNames` SEQUENCE.
    pub fn value(&self) -> Node {
        let mut node = sequence(self.names.iter().map(GeneralName::to_node).collect());
        if self.names.is_empty() {
            node.content_labels.push(EMPTY);
        }
        node
    }

    /// The extension of a certificate with a subject, not critical, with
    /// `labels` on the name at index `at`: for a rule that a name breaks
    /// only in a subjectAltName, which a name constraint may hold in the
    /// same form, so the name does not label itself.
    ///
    /// # Errors
    ///
    /// [`ViolationError::NotApplicable`] if there is no name at `at`.
    pub fn to_extension_with_labels(
        &self,
        at: usize,
        labels: &[Label],
    ) -> Result<Extension, ViolationError> {
        let mut value = self.value();
        let Body::Constructed(names) = &mut value.body else {
            return Err(ViolationError::NotApplicable);
        };
        names
            .get_mut(at)
            .ok_or(ViolationError::NotApplicable)?
            .content_labels
            .extend_from_slice(labels);
        Ok(Extension::new(oid::SUBJECT_ALT_NAME, false, value))
    }

    /// The extension: critical exactly when the certificate's subject is
    /// empty, as RFC 5280 requires, and not critical otherwise, as it
    /// recommends.
    pub fn to_extension(&self, subject_is_empty: bool) -> Extension {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
        //= type=implementation
        //# If the subject field
        //# contains an empty sequence, then the issuing CA MUST include a
        //# subjectAltName extension that is marked as critical.
        Extension::new(oid::SUBJECT_ALT_NAME, subject_is_empty, self.value())
    }
}

/// The value of an issuerAltName extension: `GeneralNames`, built as a
/// subjectAltName's. The names carry the labels of
/// [`GeneralName::to_node`]; an empty list is not conforming and carries no
/// label.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuerAltName {
    /// The names in order.
    pub names: Vec<GeneralName>,
}

impl IssuerAltName {
    /// The `GeneralNames` SEQUENCE.
    pub fn value(&self) -> Node {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.7
        //= type=implementation
        //# Issuer alternative
        //# name MUST be encoded as in 4.2.1.6.
        sequence(self.names.iter().map(GeneralName::to_node).collect())
    }

    /// The extension, not critical.
    pub fn to_extension(&self) -> Extension {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.7
        //= type=implementation
        //# Where present, conforming CAs SHOULD mark this extension as non-
        //# critical.
        Extension::new(oid::ISSUER_ALT_NAME, false, self.value())
    }
}

/// Labels the subjectAltName of the built TBSCertificate `tbs`
/// `pki.san.not-critical-with-empty-subject`, if it is not critical and the
/// subject is the empty sequence.
///
/// # Errors
///
/// [`ViolationError::NotApplicable`] if `tbs` is not a TBSCertificate with
/// extensions, has no subjectAltName, the extension is critical or the
/// subject is not empty.
pub fn label_noncritical_san(tbs: &mut Node) -> Result<(), ViolationError> {
    let fields = fields(tbs).ok_or(ViolationError::NotApplicable)?;
    if !name_is_empty(tbs, fields.subject) {
        return Err(ViolationError::NotApplicable);
    }
    let extensions = extensions_mut(tbs).ok_or(ViolationError::NotApplicable)?;
    let san = extensions
        .iter_mut()
        .find(|e| extension_flags(e, oid::SUBJECT_ALT_NAME) == Some(false))
        .ok_or(ViolationError::NotApplicable)?;
    san.content_labels.push(NOT_CRITICAL_WITH_EMPTY_SUBJECT);
    Ok(())
}

/// Labels the built TBSCertificate `tbs`, whose subject is the empty
/// sequence, `pki.san.missing-with-empty-subject`: it has no
/// subjectAltName. The label sits on the TBSCertificate SEQUENCE, as an
/// absence has no node.
///
/// # Errors
///
/// [`ViolationError::NotApplicable`] if `tbs` is not a TBSCertificate, its
/// subject is not empty, or it has a subjectAltName.
pub fn label_missing_san(tbs: &mut Node) -> Result<(), ViolationError> {
    let fields = fields(tbs).ok_or(ViolationError::NotApplicable)?;
    let has_san = extension_list(tbs)
        .is_some_and(|list| find_extension(list, oid::SUBJECT_ALT_NAME).is_some());
    if !name_is_empty(tbs, fields.subject) || has_san {
        return Err(ViolationError::NotApplicable);
    }
    tbs.content_labels.push(MISSING_WITH_EMPTY_SUBJECT);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asn1::{EncodeLimits, Limits, collect_labels, encode, integer_u64, parse, utf8};
    use crate::pki::{Attribute, Rdn, Tbs};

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

    #[test]
    fn general_names_golden_encodings() {
        let common_name = Name(vec![Rdn::single(Attribute::new(oid::COMMON_NAME, "a"))]);
        let cases: [(GeneralName, &[u8]); 7] = [
            (
                GeneralName::dns("a.example"),
                &[
                    0x82, 0x09, b'a', b'.', b'e', b'x', b'a', b'm', b'p', b'l', b'e',
                ],
            ),
            (GeneralName::rfc822("a@b"), &[0x81, 0x03, b'a', b'@', b'b']),
            (GeneralName::uri("x:y"), &[0x86, 0x03, b'x', b':', b'y']),
            (
                GeneralName::Ip(vec![192, 0, 2, 1]),
                &[0x87, 0x04, 192, 0, 2, 1],
            ),
            (
                GeneralName::Ip(vec![
                    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
                ]),
                &[
                    0x87, 0x10, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
                ],
            ),
            // directoryName is a CHOICE, so [4] is explicit: A4, then the
            // Name SEQUENCE with one RDN SET with CN=a as a UTF8String.
            (
                GeneralName::Directory(common_name),
                &[
                    0xa4, 0x0e, 0x30, 0x0c, 0x31, 0x0a, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03,
                    0x0c, 0x01, b'a',
                ],
            ),
            // otherName is [0] IMPLICIT SEQUENCE { type-id, [0] EXPLICIT
            // value }.
            (
                GeneralName::Other {
                    type_id: vec![1, 3, 6, 1, 4, 1, 32473, 2],
                    value: utf8("u"),
                },
                &[
                    0xa0, 0x10, 0x06, 0x09, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x81, 0xfd, 0x59, 0x02,
                    0xa0, 0x03, 0x0c, 0x01, b'u',
                ],
            ),
        ];
        for (name, want) in cases {
            let node = name.to_node();
            assert_eq!(der(&node), want, "{name:?}");
            assert_der_round_trip(&node);
        }
    }

    #[test]
    fn x400_edi_party_and_registered_id_golden_encodings() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
        //= type=test
        //# x400Address                     [3]     ORAddress,
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
        //= type=test
        //# ediPartyName                    [5]     EDIPartyName,
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
        //= type=test
        //# registeredID                    [8]     OBJECT IDENTIFIER }
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
        //= type=test
        //# EDIPartyName ::= SEQUENCE {
        //#      nameAssigner            [0]     DirectoryString OPTIONAL,
        //#      partyName               [1]     DirectoryString }
        //= https://www.rfc-editor.org/rfc/rfc5280#appendix-A.1
        //= type=test
        //# ORAddress ::= SEQUENCE {
        //#    built-in-standard-attributes BuiltInStandardAttributes,
        //= https://www.rfc-editor.org/rfc/rfc5280#appendix-A.1
        //= type=test
        //# CountryName ::= [APPLICATION 1] CHOICE {
        //= https://www.rfc-editor.org/rfc/rfc5280#appendix-A.1
        //= type=test
        //# AdministrationDomainName ::= [APPLICATION 2] CHOICE {
        //= https://www.rfc-editor.org/rfc/rfc5280#appendix-A.1
        //= type=test
        //# organization-name         [3] IMPLICIT OrganizationName OPTIONAL,
        // The encodings OpenSSL's `asn1parse -genconf` gives for the same
        // structures.
        let cases: [(GeneralName, &str); 4] = [
            (
                GeneralName::X400(OrAddress {
                    country: "US".to_string(),
                    administration_domain: " ".to_string(),
                    organization: "org".to_string(),
                }),
                "a3123010610413025553620313012083036f7267",
            ),
            (
                GeneralName::EdiParty(EdiPartyName {
                    name_assigner: Some("a".to_string()),
                    party_name: "p".to_string(),
                }),
                "a50aa0030c0161a1030c0170",
            ),
            (
                GeneralName::EdiParty(EdiPartyName {
                    name_assigner: None,
                    party_name: "p".to_string(),
                }),
                "a505a1030c0170",
            ),
            (
                GeneralName::RegisteredId(vec![1, 3, 6, 1, 4, 1, 32473, 7]),
                "88092b0601040181fd5907",
            ),
        ];
        for (name, want) in cases {
            let node = name.to_node();
            let hex: String = der(&node).iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(hex, want, "{name:?}");
            assert_der_round_trip(&node);
        }
    }

    #[test]
    fn subject_alt_name_golden_extension() {
        let san = SubjectAltName {
            names: vec![GeneralName::dns("a.example")],
        };
        // Not critical with a subject, critical without one.
        assert_eq!(
            der(&san.to_extension(false).to_node().expect("encodes")),
            [
                0x30, 0x14, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x0d, 0x30, 0x0b, 0x82, 0x09, b'a',
                b'.', b'e', b'x', b'a', b'm', b'p', b'l', b'e'
            ]
        );
        assert!(san.to_extension(true).critical);
        assert!(!san.to_extension(false).critical);
    }

    #[test]
    fn an_empty_list_is_labeled() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
        //= type=test
        //# If the subjectAltName extension is present, the sequence MUST contain
        //# at least one entry.
        let node = SubjectAltName { names: Vec::new() }.value();
        assert_eq!(ids(&node), ["pki.san.empty"]);
        assert_eq!(der(&node), [0x30, 0x00]);
        assert_eq!(facts(&node), 0);
    }

    #[test]
    fn an_ip_address_of_the_wrong_length_is_labeled() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
        //= type=test
        //# exactly four octets.  For IP version 6, as specified in
        //# [RFC2460], the octet string MUST contain exactly sixteen octets.
        for length in [0usize, 1, 3, 5, 8, 15, 17, 32] {
            let name = GeneralName::Ip(vec![1; length]);
            assert_eq!(
                ids(&name.to_node()),
                ["pki.san.ip-bad-length"],
                "{length} octets"
            );
            assert_eq!(facts(&name.to_node()), 0);
        }
        for length in [4usize, 16] {
            assert!(ids(&GeneralName::Ip(vec![1; length]).to_node()).is_empty());
        }
    }

    #[test]
    fn a_dns_name_outside_ia5_is_labeled() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
        //= type=test
        //# When the subjectAltName extension contains a domain name system
        //# label, the domain name MUST be stored in the dNSName (an IA5String).
        let name = GeneralName::dns("b\u{fc}cher.example");
        assert_eq!(ids(&name.to_node()), ["pki.san.dns-not-ia5"]);
        assert_eq!(facts(&name.to_node()), 0);
        assert!(ids(&GeneralName::dns("\u{7f}").to_node()).is_empty());
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
        //= type=test
        //# When the subjectAltName extension contains a URI, the name MUST be
        //# stored in the uniformResourceIdentifier (an IA5String).
        let uri = GeneralName::uri("http://b\u{fc}cher.example");
        assert_eq!(ids(&uri.to_node()), ["pki.san.uri-not-ia5"]);
        assert_eq!(facts(&uri.to_node()), 0);
        let mailbox = GeneralName::rfc822("b\u{fc}@example.com");
        assert_eq!(ids(&mailbox.to_node()), ["pki.san.rfc822-not-ia5"]);
        assert_eq!(facts(&mailbox.to_node()), 0);
        assert!(ids(&GeneralName::uri("http://a").to_node()).is_empty());
        assert!(ids(&GeneralName::rfc822("a@b").to_node()).is_empty());
        for label in [DNS_NOT_IA5, RFC822_NOT_IA5, URI_NOT_IA5] {
            assert_eq!(label.kind, LabelKind::InvalidBer);
        }
    }

    #[test]
    fn an_empty_subject_without_a_san_is_labeled_on_the_tbs() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
        //= type=test
        //# If the subject field
        //# contains an empty sequence, then the issuing CA MUST include a
        //# subjectAltName extension that is marked as critical.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
        //= type=test
        //# Further, if the only subject identity included in the certificate is
        //# an alternative name form (e.g., an electronic mail address), then the
        //# subject distinguished name MUST be empty (an empty sequence), and the
        //# subjectAltName extension MUST be present.
        let mut node = Tbs::new(
            sequence(Vec::new()),
            integer_u64(7),
            sequence(Vec::new()),
            sequence(Vec::new()),
            sequence(Vec::new()),
            sequence(Vec::new()),
        )
        .to_node();
        label_missing_san(&mut node).expect("applies");
        assert_eq!(ids(&node), ["pki.san.missing-with-empty-subject"]);
        assert_eq!(facts(&node), 0);
        let mut with_san = tbs(Name(Vec::new()), true);
        assert_eq!(
            label_missing_san(&mut with_san),
            Err(ViolationError::NotApplicable)
        );
        let named = Name(vec![Rdn::single(Attribute::new(oid::COMMON_NAME, "a"))]);
        let mut with_subject = tbs(named, true);
        assert_eq!(
            label_missing_san(&mut with_subject),
            Err(ViolationError::NotApplicable)
        );
    }

    fn tbs(subject: Name, san_critical: bool) -> Node {
        let mut tbs = Tbs::new(
            sequence(vec![oid_node(&[1, 3, 101, 112])]),
            integer_u64(7),
            sequence(Vec::new()),
            sequence(Vec::new()),
            subject.to_node(),
            sequence(Vec::new()),
        );
        let san = SubjectAltName {
            names: vec![GeneralName::dns("a")],
        };
        tbs.extensions.push(
            Extension::new(oid::SUBJECT_ALT_NAME, san_critical, san.value())
                .to_node()
                .expect("encodes"),
        );
        tbs.to_node()
    }

    #[test]
    fn a_non_critical_san_with_an_empty_subject_is_labeled() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
        //= type=test
        //# If the subject field
        //# contains an empty sequence, then the issuing CA MUST include a
        //# subjectAltName extension that is marked as critical.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.6
        //= type=test
        //# If subject
        //# naming information is present only in the subjectAltName extension
        //# (e.g., a key bound only to an email address or URI), then the subject
        //# name MUST be an empty sequence and the subjectAltName extension MUST
        //# be critical.
        let mut node = tbs(Name(Vec::new()), false);
        label_noncritical_san(&mut node).expect("applies");
        assert_eq!(ids(&node), ["pki.san.not-critical-with-empty-subject"]);
        assert_eq!(facts(&node), 0);
    }

    #[test]
    fn the_criticality_label_needs_an_empty_subject_and_a_non_critical_san() {
        let named = Name(vec![Rdn::single(Attribute::new(oid::COMMON_NAME, "a"))]);
        for (subject, critical) in [
            (Name(Vec::new()), true),
            (named.clone(), false),
            (named, true),
        ] {
            let mut node = tbs(subject, critical);
            assert_eq!(
                label_noncritical_san(&mut node),
                Err(ViolationError::NotApplicable)
            );
            assert!(ids(&node).is_empty());
        }
    }

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
            .collect()
    }

    // The golden was produced by python `cryptography` 36
    // (`IssuerAlternativeName.public_bytes`).
    #[test]
    fn issuer_alt_name_is_general_names_and_not_critical() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.7
        //= type=test
        //# Issuer alternative
        //# name MUST be encoded as in 4.2.1.6.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.7
        //= type=test
        //# Where present, conforming CAs SHOULD mark this extension as non-
        //# critical.
        let names = vec![
            GeneralName::dns("a.example"),
            GeneralName::uri("http://a.example/"),
        ];
        let issuer = IssuerAltName {
            names: names.clone(),
        };
        assert_eq!(
            der(&issuer.value()),
            unhex("301e8209612e6578616d706c658611687474703a2f2f612e6578616d706c652f")
        );
        assert_eq!(der(&issuer.value()), der(&SubjectAltName { names }.value()));
        assert_der_round_trip(&issuer.value());
        let extension = issuer.to_extension();
        assert!(!extension.critical);
        assert_eq!(extension.oid, oid::ISSUER_ALT_NAME);
        assert_der_round_trip(&extension.to_node().expect("encodes"));
    }
}
