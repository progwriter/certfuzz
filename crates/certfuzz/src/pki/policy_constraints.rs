// SPDX-License-Identifier: Apache-2.0
//! The policyConstraints extension (RFC 5280 4.2.1.11).
//!
//! Owns the value and its extension with the criticality a conforming CA
//! uses. Must not contain labels: a value that breaks a rule (neither
//! field) is built as given, unlabeled. `tbs_view` reads
//! requireExplicitPolicy back from a certificate.

use super::alt_name::context;
use super::certificate::Extension;
use super::oid;
use crate::asn1::{Node, implicit, integer_u64, sequence};

/// The value of a policyConstraints extension: each field a `SkipCerts`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyConstraints {
    /// `requireExplicitPolicy [0]`.
    pub require_explicit_policy: Option<u64>,
    /// `inhibitPolicyMapping [1]`.
    pub inhibit_policy_mapping: Option<u64>,
}

impl PolicyConstraints {
    /// The `PolicyConstraints` SEQUENCE; the fields are implicitly tagged.
    pub fn value(&self) -> Node {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.11
        //= type=implementation
        //# PolicyConstraints ::= SEQUENCE {
        //#      requireExplicitPolicy           [0] SkipCerts OPTIONAL,
        //#      inhibitPolicyMapping            [1] SkipCerts OPTIONAL }
        let fields = [self.require_explicit_policy, self.inhibit_policy_mapping];
        sequence(
            (0..)
                .zip(fields)
                .filter_map(|(number, skip)| {
                    skip.map(|skip| implicit(context(number, false), integer_u64(skip)))
                })
                .collect(),
        )
    }

    /// The extension, critical.
    pub fn to_extension(&self) -> Extension {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.11
        //= type=implementation
        //# Conforming CAs MUST mark this extension as critical.
        Extension::new(oid::POLICY_CONSTRAINTS, true, self.value())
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
}
