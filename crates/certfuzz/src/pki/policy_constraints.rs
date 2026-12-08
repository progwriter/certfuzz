// SPDX-License-Identifier: Apache-2.0
//! The policyConstraints extension (RFC 5280 4.2.1.11).
//!
//! Owns the value and its extension with the criticality a conforming CA
//! uses, and the labels of the rules about it: an empty SEQUENCE
//! (`pki.policy-constraints.empty`, on the value) and the criticality (a
//! [`PolicyConstraintsViolation`]). `tbs_view` reads the fields back from a
//! certificate.

use super::alt_name::context;
use super::certificate::Extension;
use super::{ViolationError, oid};
use crate::asn1::{Label, LabelKind, Node, Visibility, implicit, integer_u64, sequence};

pub(super) const EMPTY: Label = Label {
    id: "pki.policy-constraints.empty",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.11"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(super) const NOT_CRITICAL: Label = Label {
    id: "pki.policy-constraints.not-critical",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.11"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

/// The value of a policyConstraints extension: each field a `SkipCerts`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyConstraints {
    /// `requireExplicitPolicy [0]`.
    pub require_explicit_policy: Option<u64>,
    /// `inhibitPolicyMapping [1]`.
    pub inhibit_policy_mapping: Option<u64>,
}

impl PolicyConstraints {
    /// The `PolicyConstraints` SEQUENCE, labeled `pki.policy-constraints.empty`
    /// without either field; the fields are implicitly tagged.
    pub fn value(&self) -> Node {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.11
        //= type=implementation
        //# PolicyConstraints ::= SEQUENCE {
        //#      requireExplicitPolicy           [0] SkipCerts OPTIONAL,
        //#      inhibitPolicyMapping            [1] SkipCerts OPTIONAL }
        let fields = [self.require_explicit_policy, self.inhibit_policy_mapping];
        let mut node = sequence(
            (0..)
                .zip(fields)
                .filter_map(|(number, skip)| {
                    skip.map(|skip| implicit(context(number, false), integer_u64(skip)))
                })
                .collect(),
        );
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.11
        //= type=implementation
        //# Conforming CAs MUST NOT issue certificates where policy constraints
        //# is an empty sequence.
        if fields.iter().all(Option::is_none) {
            node.content_labels.push(EMPTY);
        }
        node
    }

    /// The extension, critical.
    pub fn to_extension(&self) -> Extension {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.11
        //= type=implementation
        //# Conforming CAs MUST mark this extension as critical.
        Extension::new(oid::POLICY_CONSTRAINTS, true, self.value())
    }
}

/// A way to break a rule on policyConstraints that a value alone cannot
/// show.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyConstraintsViolation {
    /// The extension not critical, labeled `pki.policy-constraints.not-critical`.
    NotCritical,
}

impl PolicyConstraintsViolation {
    /// The extension SEQUENCE of `value` with this violation.
    ///
    /// # Errors
    ///
    /// [`ViolationError::Encode`] if the extension cannot be encoded.
    pub fn apply(self, value: &PolicyConstraints) -> Result<Node, ViolationError> {
        let mut node = Extension::new(oid::POLICY_CONSTRAINTS, false, value.value()).to_node()?;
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

    // The goldens were produced by python `cryptography` 36
    // (`PolicyConstraints.public_bytes`).
    #[test]
    fn the_fields_are_implicit_skip_certs_in_a_critical_extension() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.11
        //= type=test
        //# PolicyConstraints ::= SEQUENCE {
        //#      requireExplicitPolicy           [0] SkipCerts OPTIONAL,
        //#      inhibitPolicyMapping            [1] SkipCerts OPTIONAL }
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.11
        //= type=test
        //# Conforming CAs MUST mark this extension as critical.
        let cases: [(Option<u64>, Option<u64>, &[u8]); 3] = [
            (
                Some(0),
                Some(2),
                &[0x30, 0x06, 0x80, 0x01, 0x00, 0x81, 0x01, 0x02],
            ),
            (Some(200), None, &[0x30, 0x04, 0x80, 0x02, 0x00, 0xc8]),
            (None, Some(1), &[0x30, 0x03, 0x81, 0x01, 0x01]),
        ];
        for (require, inhibit, want) in cases {
            let value = PolicyConstraints {
                require_explicit_policy: require,
                inhibit_policy_mapping: inhibit,
            };
            assert_eq!(der(&value.value()), want, "{value:?}");
            let extension = value.to_extension();
            assert!(extension.critical);
            assert_eq!(extension.oid, oid::POLICY_CONSTRAINTS);
            let node = extension.to_node().expect("encodes");
            assert!(collect_labels(&node).is_empty());
            let bytes = der(&node);
            let parsed = parse(&bytes, Limits::default()).expect("parses");
            assert!(parsed.nodes().iter().all(|n| n.facts.is_empty()));
            assert_eq!(der(&parsed.to_node().expect("one root")), bytes);
        }
    }

    fn ids(node: &Node) -> Vec<&'static str> {
        collect_labels(node).iter().map(|(_, l)| l.id).collect()
    }

    #[test]
    fn a_sequence_without_either_field_is_labeled_empty() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.11
        //= type=test
        //# Conforming CAs MUST NOT issue certificates where policy constraints
        //# is an empty sequence.
        let empty = PolicyConstraints {
            require_explicit_policy: None,
            inhibit_policy_mapping: None,
        };
        assert_eq!(der(&empty.value()), [0x30, 0x00]);
        assert_eq!(
            ids(&empty.to_extension().to_node().expect("encodes")),
            ["pki.policy-constraints.empty"]
        );
        for (require, inhibit) in [(Some(0), None), (None, Some(0)), (Some(1), Some(1))] {
            let value = PolicyConstraints {
                require_explicit_policy: require,
                inhibit_policy_mapping: inhibit,
            };
            assert!(ids(&value.to_extension().to_node().expect("encodes")).is_empty());
        }
    }

    #[test]
    fn a_non_critical_extension_is_labeled() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.11
        //= type=test
        //# Conforming CAs MUST mark this extension as critical.
        let value = PolicyConstraints {
            require_explicit_policy: Some(0),
            inhibit_policy_mapping: None,
        };
        let node = PolicyConstraintsViolation::NotCritical
            .apply(&value)
            .expect("encodes");
        assert_eq!(ids(&node), ["pki.policy-constraints.not-critical"]);
        assert_eq!(
            crate::pki::tbs_view::extension_flags(&node, oid::POLICY_CONSTRAINTS),
            Some(false)
        );
        assert_eq!(NOT_CRITICAL.kind, LabelKind::ValidDer);
        assert_eq!(EMPTY.visibility, Visibility::Schema);
    }
}
