// SPDX-License-Identifier: Apache-2.0
//! The TBSCertificate and its extensions (RFC 5280 4.1, 4.2) and the labeled
//! violations they carry.
//!
//! The fields are plain [`Node`]s, so a deviation is a field replaced by any
//! node. Labels that follow from what the fields hold (a v1 version with
//! extensions, a duplicated extension, a unique identifier) are added by
//! [`Tbs::to_node`]; labels of the other deviations travel on the nodes
//! that carry them.

use crate::asn1::Body;
use crate::asn1::{
    Class, EncodeError, EncodeLimits, Label, LabelKind, Node, Tag, Visibility, bit_string, boolean,
    collect_labels, encode, explicit, implicit, integer_u64, octet_string, oid, sequence,
};

const NOT_V3_WITH_EXTENSIONS: Label = Label {
    id: "pki.version.not-v3-with-extensions",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.1"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
const V1_EXPLICIT: Label = Label {
    id: "pki.version.v1-explicit",
    clause: &[".duvet/specifications/itu/x690.md#11-5"],
    kind: LabelKind::BerNotDer,
    visibility: Visibility::Schema,
};
const EXTENSION_DUPLICATE: Label = Label {
    id: "pki.extension.duplicate",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
const CRITICAL_FALSE_EXPLICIT: Label = Label {
    id: "pki.extension.critical-false-explicit",
    clause: &[".duvet/specifications/itu/x690.md#11-5"],
    kind: LabelKind::BerNotDer,
    visibility: Visibility::Schema,
};
const UNIQUE_ID_PRESENT: Label = Label {
    id: "pki.unique-id.present",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.8"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
const UNIQUE_ID_V1: Label = Label {
    id: "pki.unique-id.v1",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.8"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

fn context(number: u32, constructed: bool) -> Tag {
    Tag {
        class: Class::ContextSpecific,
        constructed,
        number,
    }
}

/// The `version` of a TBSCertificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Version {
    /// v1, the DEFAULT: the field is omitted.
    V1,
    /// v1 encoded although it is the DEFAULT, labeled
    /// `pki.version.v1-explicit`.
    V1Explicit,
    /// v2.
    V2,
    /// v3.
    V3,
    /// Any INTEGER, inside `[0] EXPLICIT`, without a label.
    Other(Node),
}

/// A certificate extension.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Extension {
    /// The `extnID` arcs.
    pub oid: Vec<u64>,
    /// The `critical` flag; FALSE is the DEFAULT and is omitted.
    pub critical: bool,
    /// The extension value, whose DER is the contents of `extnValue`. A
    /// [`Body::Raw`] node puts arbitrary octets there.
    pub value: Node,
}

impl Extension {
    /// An extension whose `extnValue` holds the DER of `value`.
    pub fn new(oid: &[u64], critical: bool, value: Node) -> Self {
        Self {
            oid: oid.to_vec(),
            critical,
            value,
        }
    }

    /// An extension whose `extnValue` holds `contents` as they are, valid
    /// DER or not.
    pub fn raw(oid: &[u64], critical: bool, contents: Vec<u8>) -> Self {
        let value = Node::new(context(0, false), Body::Raw(contents));
        Self::new(oid, critical, value)
    }

    /// The `Extension` SEQUENCE. The labels of the value tree are carried
    /// by the `extnValue` OCTET STRING, as the value is encoded into it.
    ///
    /// # Errors
    ///
    /// [`EncodeError`] if the value cannot be encoded.
    pub fn to_node(&self) -> Result<Node, EncodeError> {
        self.build(boolean(false), false)
    }

    /// Like [`Extension::to_node`], but a FALSE `critical` is encoded
    /// although it is the DEFAULT, labeled `pki.extension.critical-false-explicit`.
    /// Has no effect on a critical extension.
    ///
    /// # Errors
    ///
    /// [`EncodeError`] if the value cannot be encoded.
    pub fn to_node_with_explicit_false(&self) -> Result<Node, EncodeError> {
        let mut flag = boolean(false);
        flag.content_labels.push(CRITICAL_FALSE_EXPLICIT);
        self.build(flag, true)
    }

    fn build(&self, false_flag: Node, write_false: bool) -> Result<Node, EncodeError> {
        let mut value = octet_string(&encode(&self.value, &EncodeLimits::default())?);
        // The reader cannot look into an OCTET STRING, so the labels of the
        // value tree are Schema labels on the extnValue whatever they are
        // inside it.
        value
            .content_labels
            .extend(collect_labels(&self.value).into_iter().map(|(_, mut l)| {
                l.visibility = Visibility::Schema;
                l
            }));
        let mut children = vec![oid(&self.oid)];
        if self.critical {
            children.push(boolean(true));
        } else if write_false {
            children.push(false_flag);
        }
        children.push(value);
        Ok(sequence(children))
    }
}

/// The fields of a TBSCertificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tbs {
    /// `version`.
    pub version: Version,
    /// `serialNumber`.
    pub serial: Node,
    /// `signature`, which must equal the `signatureAlgorithm` of the
    /// certificate.
    pub signature: Node,
    /// `issuer`.
    pub issuer: Node,
    /// `validity`.
    pub validity: Node,
    /// `subject`.
    pub subject: Node,
    /// `subjectPublicKeyInfo`.
    pub spki: Node,
    /// `issuerUniqueID`, `[1] IMPLICIT BIT STRING`, see [`unique_id`].
    pub issuer_unique_id: Option<Node>,
    /// `subjectUniqueID`, `[2] IMPLICIT BIT STRING`, see [`unique_id`].
    pub subject_unique_id: Option<Node>,
    /// The `Extension`s in order, omitted from the encoding when empty.
    pub extensions: Vec<Node>,
}

/// A `[number] IMPLICIT UniqueIdentifier` of `bits` whole octets, for
/// [`Tbs::issuer_unique_id`] (number 1) and [`Tbs::subject_unique_id`] (2).
pub fn unique_id(number: u32, bits: &[u8]) -> Node {
    implicit(context(number, false), bit_string(bits, 0))
}

impl Tbs {
    /// A v3 TBSCertificate without extensions or unique identifiers.
    pub fn new(
        signature: Node,
        serial: Node,
        issuer: Node,
        validity: Node,
        subject: Node,
        spki: Node,
    ) -> Self {
        Self {
            version: Version::V3,
            serial,
            signature,
            issuer,
            validity,
            subject,
            spki,
            issuer_unique_id: None,
            subject_unique_id: None,
            extensions: Vec::new(),
        }
    }

    /// The index of the `signature` field among the children of the
    /// SEQUENCE that [`Tbs::to_node`] builds.
    pub fn signature_index(&self) -> usize {
        if self.version == Version::V1 { 1 } else { 2 }
    }

    /// The TBSCertificate SEQUENCE.
    ///
    /// Labels added here: `pki.version.not-v3-with-extensions` on the
    /// `[3]` node when a v1 or v2 certificate has extensions;
    /// `pki.version.v1-explicit` on the version when it is written as the
    /// INTEGER 0, whether by [`Version::V1Explicit`] or [`Version::Other`];
    /// `pki.extension.duplicate` on every extension whose OID an earlier
    /// one has; `pki.unique-id.present` on each unique identifier, and
    /// `pki.unique-id.v1` on it too when the version is 1.
    pub fn to_node(&self) -> Node {
        let mut children = Vec::new();
        let version = match &self.version {
            Version::V1 => None,
            Version::V1Explicit => {
                let mut zero = integer_u64(0);
                zero.content_labels.push(V1_EXPLICIT);
                Some(zero)
            }
            Version::V2 => Some(integer_u64(1)),
            Version::V3 => Some(integer_u64(2)),
            Version::Other(node) => {
                let mut node = node.clone();
                if is_integer_zero(&node) && !node.content_labels.contains(&V1_EXPLICIT) {
                    node.content_labels.push(V1_EXPLICIT);
                }
                Some(node)
            }
        };
        let is_v1 = match &self.version {
            Version::V1 | Version::V1Explicit => true,
            Version::Other(node) => is_integer_zero(node),
            Version::V2 | Version::V3 => false,
        };
        if let Some(version) = version {
            children.push(explicit(context(0, true), version));
        }
        children.extend([
            self.serial.clone(),
            self.signature.clone(),
            self.issuer.clone(),
            self.validity.clone(),
            self.subject.clone(),
            self.spki.clone(),
        ]);
        for unique in [&self.issuer_unique_id, &self.subject_unique_id]
            .into_iter()
            .flatten()
        {
            let mut unique = unique.clone();
            unique.content_labels.push(UNIQUE_ID_PRESENT);
            if is_v1 {
                //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.8
                //= type=implementation
                //# These fields MUST only appear if the version is 2 or 3 (Section
                //# 4.1.2.1).  These fields MUST NOT appear if the version is 1.
                unique.content_labels.push(UNIQUE_ID_V1);
            }
            children.push(unique);
        }
        if !self.extensions.is_empty() {
            let mut seen: Vec<Vec<u8>> = Vec::new();
            let mut list = Vec::new();
            for extension in &self.extensions {
                let mut extension = extension.clone();
                if let Some(id) = extension_id(&extension).map(<[u8]>::to_vec) {
                    if seen.contains(&id) {
                        extension.content_labels.push(EXTENSION_DUPLICATE);
                    }
                    seen.push(id);
                }
                list.push(extension);
            }
            let mut wrapped = explicit(context(3, true), sequence(list));
            if matches!(
                self.version,
                Version::V1 | Version::V1Explicit | Version::V2
            ) {
                wrapped.content_labels.push(NOT_V3_WITH_EXTENSIONS);
            }
            children.push(wrapped);
        }
        sequence(children)
    }
}

/// Whether `node` is the INTEGER 0, the DEFAULT version.
fn is_integer_zero(node: &Node) -> bool {
    node.tag.class == Class::Universal
        && !node.tag.constructed
        && node.tag.number == 2
        && matches!(&node.body, Body::Primitive(contents) if contents == &[0])
}

/// The contents octets of the `extnID` of an `Extension` node.
fn extension_id(extension: &Node) -> Option<&[u8]> {
    let Body::Constructed(children) = &extension.body else {
        return None;
    };
    match &children.first()?.body {
        Body::Primitive(contents) => Some(contents),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asn1::{
        LengthForm, Limits, Path, check_default_absent, collect_labels, encode, node_at, null,
        parse,
    };

    const ED25519: &[u64] = &[1, 3, 101, 112];
    const TEST_EXTENSION: &[u64] = &[1, 3, 6, 1, 4, 1, 99999, 1];

    fn der(node: &Node) -> Vec<u8> {
        encode(node, &EncodeLimits::default()).expect("encodes")
    }

    fn tbs() -> Tbs {
        Tbs::new(
            sequence(vec![oid(ED25519)]),
            integer_u64(7),
            sequence(Vec::new()),
            sequence(Vec::new()),
            sequence(Vec::new()),
            sequence(Vec::new()),
        )
    }

    fn extension(oid: &[u64]) -> Node {
        Extension::new(oid, false, octet_string(b"x"))
            .to_node()
            .expect("encodes")
    }

    fn ids(node: &Node) -> Vec<&'static str> {
        collect_labels(node).iter().map(|(_, l)| l.id).collect()
    }

    fn child(node: &Node, index: usize) -> &Node {
        node_at(node, &Path(vec![index])).expect("a child")
    }

    #[test]
    fn a_v3_tbs_has_the_fields_in_order_and_no_labels() {
        let node = tbs().to_node();
        assert!(ids(&node).is_empty());
        let Body::Constructed(children) = &node.body else {
            panic!("a SEQUENCE");
        };
        assert_eq!(children.len(), 7);
        assert_eq!(der(&children[0]), [0xa0, 0x03, 0x02, 0x01, 0x02]);
        assert_eq!(der(&children[1]), [0x02, 0x01, 0x07]);
        assert_eq!(tbs().signature_index(), 2);
    }

    #[test]
    fn v1_omits_the_version_and_v2_writes_one() {
        let mut t = tbs();
        t.version = Version::V1;
        let node = t.to_node();
        assert_eq!(der(child(&node, 0)), [0x02, 0x01, 0x07]);
        assert_eq!(t.signature_index(), 1);
        t.version = Version::V2;
        assert_eq!(der(child(&t.to_node(), 0)), [0xa0, 0x03, 0x02, 0x01, 0x01]);
    }

    #[test]
    fn extensions_are_wrapped_in_context_tag_3_and_omitted_when_empty() {
        let mut t = tbs();
        assert_eq!(collect_len(&t.to_node()), 7);
        t.extensions = vec![extension(TEST_EXTENSION)];
        let node = t.to_node();
        assert_eq!(collect_len(&node), 8);
        let wrapped = der(child(&node, 7));
        assert_eq!(wrapped[0], 0xa3);
        assert_eq!(wrapped[2], 0x30);
        assert!(ids(&node).is_empty());
    }

    fn collect_len(node: &Node) -> usize {
        match &node.body {
            Body::Constructed(c) => c.len(),
            _ => 0,
        }
    }

    #[test]
    fn version_labels_when_v1_explicit() {
        //~ .duvet/specifications/itu/x690.md#11-5
        //~ type=test
        //% The encoding of a set value or sequence value shall not include an encoding for any component value which is equal to its
        //% default value.
        let mut t = tbs();
        t.version = Version::V1Explicit;
        let node = t.to_node();
        assert_eq!(ids(&node), ["pki.version.v1-explicit"]);
        assert_eq!(der(child(&node, 0)), [0xa0, 0x03, 0x02, 0x01, 0x00]);
        // The generic checker finds the same fault in the bytes.
        assert_eq!(
            check_default_absent(child(&node, 0), &[0xa0, 0x03, 0x02, 0x01, 0x00]).len(),
            1
        );
    }

    #[test]
    fn an_other_version_of_integer_zero_is_labeled_like_v1_explicit() {
        //~ .duvet/specifications/itu/x690.md#11-5
        //~ type=test
        //% The encoding of a set value or sequence value shall not include an encoding for any component value which is equal to its
        //% default value.
        let mut t = tbs();
        t.version = Version::Other(integer_u64(0));
        assert_eq!(ids(&t.to_node()), ["pki.version.v1-explicit"]);
        for other in [integer_u64(1), integer_u64(2), integer_u64(3), null()] {
            t.version = Version::Other(other);
            assert!(ids(&t.to_node()).is_empty());
        }
        let mut already = integer_u64(0);
        already.content_labels.push(V1_EXPLICIT);
        t.version = Version::Other(already);
        assert_eq!(ids(&t.to_node()), ["pki.version.v1-explicit"]);
    }

    #[test]
    fn unique_identifiers_on_a_v1_certificate_are_labeled() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.8
        //= type=test
        //# These fields MUST only appear if the version is 2 or 3 (Section
        //# 4.1.2.1).  These fields MUST NOT appear if the version is 1.
        for (version, v1) in [
            (Version::V1, true),
            (Version::V1Explicit, true),
            (Version::Other(integer_u64(0)), true),
            (Version::V2, false),
            (Version::V3, false),
            (Version::Other(integer_u64(2)), false),
        ] {
            let mut t = tbs();
            t.version = version.clone();
            t.subject_unique_id = Some(unique_id(2, &[0x01]));
            let found: Vec<_> = ids(&t.to_node())
                .into_iter()
                .filter(|id| id.starts_with("pki.unique-id"))
                .collect();
            let want: &[&str] = if v1 {
                &["pki.unique-id.present", "pki.unique-id.v1"]
            } else {
                &["pki.unique-id.present"]
            };
            assert_eq!(found, want, "{version:?}");
        }
    }

    #[test]
    fn extension_value_labels_are_schema_labels_on_the_extn_value() {
        // A value whose own framing is non-minimal carries a Bytes label
        // that the reader cannot see through the OCTET STRING around it.
        let mut value = octet_string(b"x");
        value.encoding.length = LengthForm::Long { octets: 1 };
        let labels = collect_labels(&value);
        assert_eq!(labels.len(), 1);
        assert_eq!(labels[0].1.visibility, Visibility::Bytes);
        let node = Extension::new(&[2, 5, 29, 19], false, value)
            .to_node()
            .expect("encodes");
        let copied = collect_labels(&node);
        assert_eq!(copied.len(), 1);
        assert_eq!(copied[0].1.id, labels[0].1.id);
        assert_eq!(copied[0].1.kind, labels[0].1.kind);
        assert_eq!(copied[0].1.clause, labels[0].1.clause);
        assert_eq!(copied[0].1.visibility, Visibility::Schema);
        assert_eq!(copied[0].0, Path(vec![1]));
    }

    #[test]
    fn extensions_with_a_version_below_3_are_labeled_once() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.1
        //= type=test
        //# When
        //# extensions are used, as expected in this profile, version MUST be 3
        //# (value is 2).
        for version in [Version::V1, Version::V1Explicit, Version::V2] {
            let mut t = tbs();
            t.version = version.clone();
            t.extensions = vec![extension(TEST_EXTENSION)];
            let found = ids(&t.to_node());
            assert_eq!(
                found
                    .iter()
                    .filter(|id| id.ends_with("not-v3-with-extensions"))
                    .count(),
                1,
                "{version:?}"
            );
        }
        let mut t = tbs();
        t.version = Version::V2;
        assert!(ids(&t.to_node()).is_empty(), "no extensions, no label");
    }

    #[test]
    fn a_repeated_extension_is_labeled_on_the_later_one() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2
        //= type=test
        //# A certificate MUST NOT include more
        //# than one instance of a particular extension.
        let mut t = tbs();
        t.extensions = vec![
            extension(TEST_EXTENSION),
            extension(&[1, 3, 6, 1, 4, 1, 99999, 2]),
            extension(TEST_EXTENSION),
        ];
        let node = t.to_node();
        let labels = collect_labels(&node);
        assert_eq!(labels.len(), 1);
        assert_eq!(labels[0].1.id, "pki.extension.duplicate");
        assert_eq!(labels[0].0, Path(vec![7, 0, 2]));
    }

    #[test]
    fn unique_identifiers_are_context_tagged_bit_strings_with_a_label() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.8
        //= type=test
        //# CAs conforming to this profile MUST NOT generate
        //# certificates with unique identifiers.
        let mut t = tbs();
        t.issuer_unique_id = Some(unique_id(1, &[0xab]));
        t.subject_unique_id = Some(unique_id(2, &[0xcd, 0xef]));
        let node = t.to_node();
        assert_eq!(ids(&node), ["pki.unique-id.present"; 2]);
        assert_eq!(der(child(&node, 7)), [0x81, 0x02, 0x00, 0xab]);
        assert_eq!(der(child(&node, 8)), [0x82, 0x03, 0x00, 0xcd, 0xef]);
    }

    #[test]
    fn an_extension_encodes_its_value_into_an_octet_string() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2
        //= type=implementation
        //# the OID appears as the field
        //# extnID and the corresponding ASN.1 DER encoded structure is the value
        //# of the octet string extnValue.
        let e = Extension::new(&[2, 5, 29, 19], true, sequence(Vec::new()));
        assert_eq!(
            der(&e.to_node().unwrap()),
            [
                0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30, 0x00
            ]
        );
        let e = Extension::new(&[2, 5, 29, 19], false, sequence(Vec::new()));
        let bytes = der(&e.to_node().unwrap());
        assert_eq!(
            bytes,
            [
                0x30, 0x09, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x04, 0x02, 0x30, 0x00
            ]
        );
        parse(&bytes, Limits::default()).expect("parses");
    }

    #[test]
    fn critical_false_can_be_written_out_with_a_label() {
        //~ .duvet/specifications/itu/x690.md#11-5
        //~ type=test
        //% The encoding of a set value or sequence value shall not include an encoding for any component value which is equal to its
        //% default value.
        let e = Extension::new(&[2, 5, 29, 19], false, sequence(Vec::new()));
        let node = e.to_node_with_explicit_false().unwrap();
        assert_eq!(ids(&node), ["pki.extension.critical-false-explicit"]);
        assert_eq!(
            der(&node),
            [
                0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0x00, 0x04, 0x02, 0x30, 0x00
            ]
        );
        let critical = Extension::new(&[2, 5, 29, 19], true, sequence(Vec::new()));
        assert!(ids(&critical.to_node_with_explicit_false().unwrap()).is_empty());
    }

    #[test]
    fn raw_extensions_carry_their_octets_unchecked() {
        let e = Extension::raw(&[1, 3, 6, 1, 4, 1, 99999, 1], false, vec![0xff, 0x00, 0x13]);
        let bytes = der(&e.to_node().unwrap());
        assert_eq!(bytes[bytes.len() - 5..], [0x04, 0x03, 0xff, 0x00, 0x13]);
    }

    #[test]
    fn labels_of_the_value_tree_are_kept_on_the_octet_string() {
        let mut value = sequence(Vec::new());
        value.content_labels.push(UNIQUE_ID_PRESENT);
        let node = Extension::new(&[2, 5, 29, 19], false, value)
            .to_node()
            .unwrap();
        assert_eq!(ids(&node), ["pki.unique-id.present"]);
    }
}
