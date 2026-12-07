// SPDX-License-Identifier: Apache-2.0
//! Distinguished names (RFC 5280 4.1.2.4): an RDNSequence of SET OF
//! AttributeTypeAndValue.

use super::ViolationError;
use super::oid::{self, Arcs};
use super::tbs_view::{
    ca_asserted, der, extension_list, fields, find_extension, name_is_empty, value_root,
};
use crate::asn1::{
    Body, Class, Label, LabelKind, Node, Visibility, bmp, ia5, oid as oid_node, printable,
    sequence, set_of, teletex, universal, utf8,
};

pub(crate) const EMPTY_ISSUER: Label = Label {
    id: "pki.name.empty-issuer",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.4"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

/// `ValidDer`: RFC 5280 binds the CA that issues the certificate; the
/// subject of a CA must be non-empty so that it can match the issuer field
/// of the certificates it issues.
pub(super) const EMPTY_SUBJECT_CA: Label = Label {
    id: "pki.name.empty-subject-ca",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.6"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

/// `ValidDer`: the string is valid whatever it holds; the rule broken is
/// the syntax of `X520countryName`, `PrintableString (SIZE (2))`.
pub(super) const COUNTRY_SYNTAX: Label = Label {
    id: "pki.name.country-syntax",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#appendix-A.1"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// `InvalidBer`, as `asn1.string.outside-alphabet`, which the same node
/// carries and the reader reports: a PrintableString holds the characters
/// of X.680 Table 10 only. The `pki` label says where a CA gets it wrong,
/// in the value of an attribute of a name, which RFC 5280 4.1.2.6 asks to
/// be a PrintableString or a UTF8String.
pub(super) const PRINTABLE_OUTSIDE_ALPHABET: Label = Label {
    id: "pki.name.printable-outside-alphabet",
    clause: &[
        "https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.6",
        ".duvet/specifications/itu/x680.md#41-4",
    ],
    kind: LabelKind::InvalidBer,
    visibility: Visibility::Schema,
};
/// `ValidDer`: 4.1.2.6 permits the emailAddress attribute in a subject
/// ("deprecated but permitted") next to an rfc822Name; what it forbids is
/// describing an electronic mail address with the attribute alone. Decided
/// from the tree by [`label_email_without_rfc822_name`].
pub(super) const EMAIL_WITHOUT_RFC822_NAME: Label = Label {
    id: "pki.name.email-without-rfc822-name",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.6"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

pub(crate) const EMPTY_RDN: Label = Label {
    id: "pki.name.empty-rdn",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.4"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

/// The string type of an attribute value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StringType {
    /// PrintableString.
    Printable,
    /// UTF8String.
    Utf8,
    /// IA5String.
    Ia5,
    /// TeletexString (the octets are the UTF-8 of the text).
    Teletex,
    /// BMPString (UTF-16 code units).
    Bmp,
    /// UniversalString (code points).
    Universal,
}

/// The string type a certificate uses for the attribute `oid`:
/// PrintableString for country and serial number (X.520), IA5String for
/// the e-mail address and domain component (PKCS #9, RFC 4519), UTF8String
/// for the rest.
pub fn preferred_string_type(oid: &[u64]) -> StringType {
    if oid == oid::COUNTRY_NAME || oid == oid::JURISDICTION_COUNTRY || oid == oid::SERIAL_NUMBER {
        StringType::Printable
    } else if oid == oid::EMAIL_ADDRESS || oid == oid::DOMAIN_COMPONENT {
        StringType::Ia5
    } else {
        StringType::Utf8
    }
}

/// An AttributeTypeAndValue whose value is a string.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Attribute {
    /// The attribute type.
    pub oid: Vec<u64>,
    /// How the value is encoded.
    pub string_type: StringType,
    /// The value. Characters the string type cannot hold are encoded as
    /// they are (as UTF-8 for the byte-oriented types); the character set
    /// check is `asn1::check_charset`'s.
    pub value: String,
}

impl Attribute {
    /// An attribute of the type `oid` with the [`preferred_string_type`].
    pub fn new(oid: Arcs, value: &str) -> Self {
        Self::with_type(oid, preferred_string_type(oid), value)
    }

    /// An attribute with the given string type.
    pub fn with_type(oid: Arcs, string_type: StringType, value: &str) -> Self {
        Self {
            oid: oid.to_vec(),
            string_type,
            value: value.to_owned(),
        }
    }

    fn value_node(&self) -> Node {
        let text = self.value.as_str();
        match self.string_type {
            StringType::Printable => printable(text.as_bytes()),
            StringType::Utf8 => utf8(text),
            StringType::Ia5 => ia5(text.as_bytes()),
            StringType::Teletex => teletex(text.as_bytes()),
            StringType::Bmp => bmp(&text.encode_utf16().collect::<Vec<u16>>()),
            StringType::Universal => universal(&text.chars().map(u32::from).collect::<Vec<u32>>()),
        }
    }

    /// The AttributeTypeAndValue SEQUENCE.
    pub fn to_node(&self) -> Node {
        sequence(vec![oid_node(&self.oid), self.value_node()])
    }
}

/// An [`Rdn`] was given no attribute.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("an RDN needs at least one attribute")]
pub struct EmptyRdn;

/// A RelativeDistinguishedName: a SET OF at least one attribute (more than
/// one makes a multi-valued RDN). The encoder sorts the elements.
///
/// The constructor refuses an empty RDN, so that [`Rdn::to_node`] is always
/// conforming; [`Name::to_node_with_empty_rdn`] makes the labeled violation.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Rdn(Vec<Attribute>);

impl Rdn {
    /// An RDN of `attributes`.
    ///
    /// # Errors
    ///
    /// [`EmptyRdn`] if `attributes` is empty.
    pub fn new(attributes: Vec<Attribute>) -> Result<Self, EmptyRdn> {
        if attributes.is_empty() {
            Err(EmptyRdn)
        } else {
            Ok(Self(attributes))
        }
    }

    /// An RDN of one attribute.
    pub fn single(attribute: Attribute) -> Self {
        Self(vec![attribute])
    }

    /// The attributes, at least one.
    pub fn attributes(&self) -> &[Attribute] {
        &self.0
    }

    /// The SET OF AttributeTypeAndValue.
    pub fn to_node(&self) -> Node {
        set_of(self.0.iter().map(Attribute::to_node).collect())
    }
}

/// A Name: a sequence of RDNs, the most significant first. An empty name
/// is a valid subject (with a subjectAltName) but not a valid issuer.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Name(pub Vec<Rdn>);

impl Name {
    /// The RDNSequence.
    pub fn to_node(&self) -> Node {
        sequence(self.0.iter().map(Rdn::to_node).collect())
    }

    /// The RDNSequence with an empty RDN (`31 00`) inserted before the RDN
    /// at index `at`, or last if `at` is the number of RDNs. RFC 5280 4.1.2.4
    /// forbids it; the bytes are valid DER.
    ///
    /// # Errors
    ///
    /// [`ViolationError::NotApplicable`] if `at` is beyond the end.
    pub fn to_node_with_empty_rdn(&self, at: usize) -> Result<Node, ViolationError> {
        if at > self.0.len() {
            return Err(ViolationError::NotApplicable);
        }
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.4
        //= type=test
        //# RelativeDistinguishedName ::=
        //#   SET SIZE (1..MAX) OF AttributeTypeAndValue
        let mut empty = set_of(Vec::new());
        empty.content_labels.push(EMPTY_RDN);
        let mut children: Vec<Node> = self.0.iter().map(Rdn::to_node).collect();
        children.insert(at, empty);
        Ok(sequence(children))
    }
}

impl Name {
    /// The RDNSequence, with `labels` on the value of the first attribute
    /// of the RDN at index `at`.
    ///
    /// # Errors
    ///
    /// [`ViolationError::NotApplicable`] if there is no such RDN.
    pub fn to_node_with_labels(&self, at: usize, labels: &[Label]) -> Result<Node, ViolationError> {
        let mut node = self.to_node();
        let Body::Constructed(rdns) = &mut node.body else {
            return Err(ViolationError::NotApplicable);
        };
        let value = rdns
            .get_mut(at)
            .and_then(|rdn| match &mut rdn.body {
                Body::Constructed(attributes) => attributes.first_mut(),
                _ => None,
            })
            .and_then(|attribute| match &mut attribute.body {
                Body::Constructed(parts) => parts.get_mut(1),
                _ => None,
            })
            .ok_or(ViolationError::NotApplicable)?;
        value.content_labels.extend_from_slice(labels);
        Ok(node)
    }
}

/// An empty issuer Name, which RFC 5280 4.1.2.4 forbids. The bytes are
/// valid DER.
pub fn empty_issuer() -> Node {
    //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.4
    //= type=test
    //# The issuer field MUST contain a non-empty distinguished
    //# name (DN).
    let mut node = Name::default().to_node();
    node.content_labels.push(EMPTY_ISSUER);
    node
}

/// Labels the subject of the built TBSCertificate `tbs`
/// `pki.name.empty-subject-ca`: it is the empty sequence and the
/// basicConstraints asserts `cA`.
///
/// # Errors
///
/// [`ViolationError::NotApplicable`] if `tbs` is not a TBSCertificate, its
/// subject is not empty, or it does not assert `cA` (or its
/// basicConstraints cannot be decoded).
pub fn label_empty_subject_ca(tbs: &mut Node) -> Result<(), ViolationError> {
    let subject = fields(tbs).ok_or(ViolationError::NotApplicable)?.subject;
    let ca = extension_list(tbs).and_then(ca_asserted) == Some(true);
    if !ca || !name_is_empty(tbs, subject) {
        return Err(ViolationError::NotApplicable);
    }
    let Body::Constructed(children) = &mut tbs.body else {
        return Err(ViolationError::NotApplicable);
    };
    children
        .get_mut(subject)
        .ok_or(ViolationError::NotApplicable)?
        .content_labels
        .push(EMPTY_SUBJECT_CA);
    Ok(())
}

/// Labels each emailAddress attribute of the subject of the built
/// TBSCertificate `tbs` `pki.name.email-without-rfc822-name` when its
/// subjectAltName has no rfc822Name; the label is on the value.
///
/// # Errors
///
/// [`ViolationError::NotApplicable`] if `tbs` is not a TBSCertificate, its
/// subject has no emailAddress attribute or its subjectAltName has an
/// rfc822Name.
pub fn label_email_without_rfc822_name(tbs: &mut Node) -> Result<(), ViolationError> {
    let subject = fields(tbs).ok_or(ViolationError::NotApplicable)?.subject;
    let has_rfc822 = extension_list(tbs)
        .and_then(|extensions| find_extension(extensions, oid::SUBJECT_ALT_NAME))
        .and_then(|(extension, _)| value_root(extension))
        .is_some_and(|root| {
            matches!(&root.body, Body::Constructed(names) if names.iter().any(|n| {
                n.tag.class == Class::ContextSpecific && n.tag.number == 1
            }))
        });
    if has_rfc822 {
        return Err(ViolationError::NotApplicable);
    }
    let email = der(&oid_node(oid::EMAIL_ADDRESS));
    let Body::Constructed(children) = &mut tbs.body else {
        return Err(ViolationError::NotApplicable);
    };
    let Some(Body::Constructed(rdns)) = children.get_mut(subject).map(|n| &mut n.body) else {
        return Err(ViolationError::NotApplicable);
    };
    let mut labeled = false;
    for rdn in rdns {
        let Body::Constructed(attributes) = &mut rdn.body else {
            continue;
        };
        for attribute in attributes {
            let Body::Constructed(parts) = &mut attribute.body else {
                continue;
            };
            if parts.first().map(der) != Some(email.clone()) {
                continue;
            }
            if let Some(value) = parts.get_mut(1) {
                value.content_labels.push(EMAIL_WITHOUT_RFC822_NAME);
                labeled = true;
            }
        }
    }
    if labeled {
        Ok(())
    } else {
        Err(ViolationError::NotApplicable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asn1::{EncodeLimits, Limits, collect_labels, encode, parse};

    fn der(node: &Node) -> Vec<u8> {
        encode(node, &EncodeLimits::default()).expect("encodes")
    }

    fn assert_no_facts(bytes: &[u8]) {
        let parsed = parse(bytes, Limits::default()).expect("parses");
        assert!(parsed.nodes().iter().all(|n| n.facts.is_empty()));
    }

    #[test]
    fn an_email_attribute_needs_an_rfc822_name_beside_it() {
        use crate::pki::{Extension, GeneralName, SubjectAltName, Tbs};
        let build = |names: Option<Vec<GeneralName>>| {
            let subject = Name(vec![Rdn::single(Attribute::new(
                oid::EMAIL_ADDRESS,
                "a@example.com",
            ))]);
            let mut tbs = Tbs::new(
                sequence(vec![oid_node(&[1, 3, 101, 112])]),
                crate::asn1::integer_u64(7),
                sequence(Vec::new()),
                sequence(Vec::new()),
                subject.to_node(),
                sequence(Vec::new()),
            );
            if let Some(names) = names {
                let san = SubjectAltName { names };
                tbs.extensions.push(
                    Extension::new(oid::SUBJECT_ALT_NAME, false, san.value())
                        .to_node()
                        .expect("encodes"),
                );
            }
            tbs.to_node()
        };
        for names in [None, Some(vec![GeneralName::dns("a")])] {
            let mut tbs = build(names);
            label_email_without_rfc822_name(&mut tbs).expect("applies");
            let ids: Vec<_> = collect_labels(&tbs).iter().map(|(_, l)| l.id).collect();
            assert_eq!(ids, ["pki.name.email-without-rfc822-name"]);
        }
        let mut with = build(Some(vec![
            GeneralName::dns("a"),
            GeneralName::Rfc822(b"a@example.com".to_vec()),
        ]));
        assert_eq!(
            label_email_without_rfc822_name(&mut with),
            Err(ViolationError::NotApplicable)
        );
        assert!(collect_labels(&with).is_empty());
    }

    #[test]
    fn a_name_is_a_sequence_of_sets_of_sequences() {
        let name = Name(vec![
            Rdn::single(Attribute::new(oid::COUNTRY_NAME, "US")),
            Rdn::single(Attribute::new(oid::COMMON_NAME, "a")),
        ]);
        assert_eq!(
            der(&name.to_node()),
            [
                0x30, 0x19, // Name
                0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, b'U', b'S', 0x31,
                0x0a, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x01, b'a',
            ]
        );
    }

    #[test]
    fn the_string_type_follows_the_attribute() {
        let tag_of = |a: &Attribute| a.value_node().tag.number;
        assert_eq!(tag_of(&Attribute::new(oid::COUNTRY_NAME, "US")), 19);
        assert_eq!(tag_of(&Attribute::new(oid::SERIAL_NUMBER, "1")), 19);
        assert_eq!(tag_of(&Attribute::new(oid::COMMON_NAME, "a")), 12);
        assert_eq!(tag_of(&Attribute::new(oid::DOMAIN_COMPONENT, "a")), 22);
        assert_eq!(tag_of(&Attribute::new(oid::EMAIL_ADDRESS, "a@b")), 22);
        let chosen = Attribute::with_type(oid::COMMON_NAME, StringType::Printable, "a");
        assert_eq!(tag_of(&chosen), 19);
    }

    #[test]
    fn every_string_type_encodes_its_text() {
        let text = "a\u{e9}\u{1f600}";
        let value = |t| Attribute::with_type(oid::COMMON_NAME, t, text).value_node();
        let body = |n: Node| match n.body {
            crate::asn1::Body::Primitive(ref c) => c.clone(),
            _ => unreachable!(),
        };
        assert_eq!(body(value(StringType::Utf8)), text.as_bytes());
        assert_eq!(body(value(StringType::Printable)), text.as_bytes());
        assert_eq!(body(value(StringType::Ia5)), text.as_bytes());
        assert_eq!(body(value(StringType::Teletex)), text.as_bytes());
        assert_eq!(
            body(value(StringType::Bmp)),
            [0, b'a', 0, 0xe9, 0xd8, 0x3d, 0xde, 0x00]
        );
        assert_eq!(
            body(value(StringType::Universal)),
            [0, 0, 0, b'a', 0, 0, 0, 0xe9, 0, 1, 0xf6, 0x00]
        );
    }

    #[test]
    fn a_multi_valued_rdn_is_one_set_with_sorted_elements() {
        let rdn = Rdn::new(vec![
            Attribute::new(oid::ORGANIZATION_NAME, "z"),
            Attribute::new(oid::COMMON_NAME, "a"),
        ])
        .unwrap();
        let name = Name(vec![rdn]);
        let bytes = der(&name.to_node());
        // SET OF orders the elements by encoding: commonName (55 04 03)
        // before organizationName (55 04 0a).
        assert_eq!(&bytes[..4], [0x30, 0x16, 0x31, 0x14]);
        assert_eq!(&bytes[4..6], [0x30, 0x08]);
        assert_eq!(bytes[10], 0x03);
        assert_no_facts(&bytes);
        assert!(collect_labels(&name.to_node()).is_empty());
    }

    #[test]
    fn an_empty_name_is_an_empty_sequence() {
        assert_eq!(der(&Name::default().to_node()), [0x30, 0x00]);
    }

    #[test]
    fn the_empty_issuer_is_labeled_valid_der() {
        let node = empty_issuer();
        assert_eq!(der(&node), [0x30, 0x00]);
        let labels = collect_labels(&node);
        assert_eq!(labels.len(), 1);
        assert_eq!(labels[0].1.id, "pki.name.empty-issuer");
        assert_eq!(labels[0].1.kind, LabelKind::ValidDer);
        assert_eq!(labels[0].1.visibility, Visibility::Schema);
        assert_no_facts(&der(&node));
    }

    #[test]
    fn an_rdn_needs_an_attribute() {
        assert_eq!(Rdn::new(Vec::new()), Err(EmptyRdn));
        assert_eq!(
            Rdn::single(Attribute::new(oid::COMMON_NAME, "a"))
                .attributes()
                .len(),
            1
        );
    }

    #[test]
    fn an_empty_rdn_is_labeled_valid_der_and_placed_where_asked() {
        let name = Name(vec![
            Rdn::single(Attribute::new(oid::COUNTRY_NAME, "US")),
            Rdn::single(Attribute::new(oid::COMMON_NAME, "a")),
        ]);
        let conforming = der(&name.to_node());
        for (at, offset) in [(0, 2), (1, 15), (2, 27)] {
            let node = name.to_node_with_empty_rdn(at).unwrap();
            let bytes = der(&node);
            assert_eq!(&bytes[offset..offset + 2], [0x31, 0x00], "at {at}");
            assert_eq!(bytes.len(), conforming.len() + 2);
            let labels = collect_labels(&node);
            assert_eq!(labels.len(), 1);
            assert_eq!(labels[0].1.id, "pki.name.empty-rdn");
            assert_eq!(labels[0].1.kind, LabelKind::ValidDer);
            assert_eq!(labels[0].1.visibility, Visibility::Schema);
            assert_no_facts(&bytes);
        }
        assert_eq!(
            Name::default().to_node_with_empty_rdn(0).map(|n| der(&n)),
            Ok(vec![0x30, 0x02, 0x31, 0x00])
        );
        assert_eq!(
            name.to_node_with_empty_rdn(3),
            Err(ViolationError::NotApplicable)
        );
    }
}
