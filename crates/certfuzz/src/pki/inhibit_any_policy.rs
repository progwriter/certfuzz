// SPDX-License-Identifier: Apache-2.0
//! The inhibitAnyPolicy extension (RFC 5280 4.2.1.14).
//!
//! Owns the value and its extension with the criticality a conforming CA
//! uses, and the label of the rule about the criticality (an
//! [`InhibitAnyPolicyViolation`]).

use super::certificate::Extension;
use super::{ViolationError, oid};
use crate::asn1::{Label, LabelKind, Node, Visibility, integer_u64};

pub(super) const NOT_CRITICAL: Label = Label {
    id: "pki.inhibit-any-policy.not-critical",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.14"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

/// The value of an inhibitAnyPolicy extension: the `SkipCerts`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InhibitAnyPolicy(pub u64);

impl InhibitAnyPolicy {
    /// The `InhibitAnyPolicy` INTEGER.
    pub fn value(self) -> Node {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.14
        //= type=implementation
        //# InhibitAnyPolicy ::= SkipCerts
        integer_u64(self.0)
    }

    /// The extension, critical.
    pub fn to_extension(self) -> Extension {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.14
        //= type=implementation
        //# Conforming CAs MUST mark this extension as critical.
        Extension::new(oid::INHIBIT_ANY_POLICY, true, self.value())
    }
}

/// A way to break a rule on inhibitAnyPolicy that a value alone cannot
/// show.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InhibitAnyPolicyViolation {
    /// The extension not critical, labeled `pki.inhibit-any-policy.not-critical`.
    NotCritical,
}

impl InhibitAnyPolicyViolation {
    /// The extension SEQUENCE of `value` with this violation.
    ///
    /// # Errors
    ///
    /// [`ViolationError::Encode`] if the extension cannot be encoded.
    pub fn apply(self, value: InhibitAnyPolicy) -> Result<Node, ViolationError> {
        let mut node = Extension::new(oid::INHIBIT_ANY_POLICY, false, value.value()).to_node()?;
        node.content_labels.push(NOT_CRITICAL);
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

    // The golden of 3 was produced by python `cryptography` 36
    // (`InhibitAnyPolicy.public_bytes`).
    #[test]
    fn the_value_is_an_integer_in_a_critical_extension() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.14
        //= type=test
        //# InhibitAnyPolicy ::= SkipCerts
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.14
        //= type=test
        //# Conforming CAs MUST mark this extension as critical.
        assert_eq!(der(&InhibitAnyPolicy(3).value()), [0x02, 0x01, 0x03]);
        assert_eq!(der(&InhibitAnyPolicy(0).value()), [0x02, 0x01, 0x00]);
        assert_eq!(
            der(&InhibitAnyPolicy(128).value()),
            [0x02, 0x02, 0x00, 0x80]
        );
        let extension = InhibitAnyPolicy(3).to_extension();
        assert!(extension.critical);
        assert_eq!(extension.oid, oid::INHIBIT_ANY_POLICY);
        let node = extension.to_node().expect("encodes");
        assert!(collect_labels(&node).is_empty());
        let bytes = der(&node);
        let parsed = parse(&bytes, Limits::default()).expect("parses");
        assert!(parsed.nodes().iter().all(|n| n.facts.is_empty()));
        assert_eq!(der(&parsed.to_node().expect("one root")), bytes);
    }

    #[test]
    fn a_non_critical_extension_is_labeled() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.14
        //= type=test
        //# Conforming CAs MUST mark this extension as critical.
        let node = InhibitAnyPolicyViolation::NotCritical
            .apply(InhibitAnyPolicy(0))
            .expect("encodes");
        let found: Vec<_> = collect_labels(&node).iter().map(|(_, l)| l.id).collect();
        assert_eq!(found, ["pki.inhibit-any-policy.not-critical"]);
        assert_eq!(
            crate::pki::tbs_view::extension_flags(&node, oid::INHIBIT_ANY_POLICY),
            Some(false)
        );
        assert_eq!(NOT_CRITICAL.kind, LabelKind::ValidDer);
        assert_eq!(NOT_CRITICAL.visibility, Visibility::Schema);
    }
}
