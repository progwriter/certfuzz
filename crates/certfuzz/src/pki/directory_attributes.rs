// SPDX-License-Identifier: Apache-2.0
//! The subjectDirectoryAttributes extension (RFC 5280 4.2.1.8).
//!
//! Owns the value and its extension with the criticality a conforming CA
//! uses. Must not contain labels: a value that breaks a rule (no
//! attribute, an attribute without a value) is built as given, unlabeled.

use super::certificate::Extension;
use super::oid;
use crate::asn1::{Node, oid as oid_node, sequence, set_of};

/// An `Attribute`: a type and its values, which the encoder puts in DER
/// order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryAttribute {
    /// The `type` arcs.
    pub attribute_type: Vec<u64>,
    /// The values, each the DER of an `AttributeValue`.
    pub values: Vec<Node>,
}

/// The value of a subjectDirectoryAttributes extension.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubjectDirectoryAttributes {
    /// The attributes in order.
    pub attributes: Vec<DirectoryAttribute>,
}

impl SubjectDirectoryAttributes {
    /// The `SubjectDirectoryAttributes` SEQUENCE.
    pub fn value(&self) -> Node {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.8
        //= type=implementation
        //# SubjectDirectoryAttributes ::= SEQUENCE SIZE (1..MAX) OF Attribute
        sequence(
            self.attributes
                .iter()
                .map(|a| sequence(vec![oid_node(&a.attribute_type), set_of(a.values.clone())]))
                .collect(),
        )
    }

    /// The extension, not critical.
    pub fn to_extension(&self) -> Extension {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.8
        //= type=implementation
        //# Conforming CAs MUST mark this extension as non-critical.
        Extension::new(oid::SUBJECT_DIRECTORY_ATTRIBUTES, false, self.value())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asn1::{EncodeLimits, Limits, collect_labels, encode, parse, printable, utf8};

    fn der(node: &Node) -> Vec<u8> {
        encode(node, &EncodeLimits::default()).expect("encodes")
    }

    // Checked by hand against the ASN.1 of RFC 5280 4.2.1.8 and appendix
    // A.1 and with `openssl asn1parse`: the SET OF values is in DER order,
    // so the UTF8String (tag 0x0c) comes before the PrintableString (0x13)
    // it was given after.
    #[test]
    fn attributes_are_types_with_a_set_of_values_in_a_non_critical_extension() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.8
        //= type=test
        //# SubjectDirectoryAttributes ::= SEQUENCE SIZE (1..MAX) OF Attribute
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.8
        //= type=test
        //# Conforming CAs MUST mark this extension as non-critical.
        let value = SubjectDirectoryAttributes {
            attributes: vec![DirectoryAttribute {
                attribute_type: oid::TITLE.to_vec(),
                values: vec![printable(b"b"), utf8("a")],
            }],
        };
        assert_eq!(
            der(&value.value()),
            [
                0x30, 0x0f, 0x30, 0x0d, 0x06, 0x03, 0x55, 0x04, 0x0c, 0x31, 0x06, 0x0c, 0x01, b'a',
                0x13, 0x01, b'b'
            ]
        );
        let extension = value.to_extension();
        assert!(!extension.critical);
        assert_eq!(extension.oid, oid::SUBJECT_DIRECTORY_ATTRIBUTES);
        let node = extension.to_node().expect("encodes");
        assert!(collect_labels(&node).is_empty());
        let bytes = der(&node);
        let parsed = parse(&bytes, Limits::default()).expect("parses");
        assert!(parsed.nodes().iter().all(|n| n.facts.is_empty()));
        assert_eq!(der(&parsed.to_node().expect("one root")), bytes);
    }
}
