// SPDX-License-Identifier: Apache-2.0
//! The policyMappings extension (RFC 5280 4.2.1.5).
//!
//! Owns the value and its extension with the criticality a conforming CA
//! uses, and the label of the rule that a mapping to or from anyPolicy
//! breaks. Must not contain labels of other rules: an empty list is built as
//! given, unlabeled.

use super::certificate::Extension;
use super::oid;
use crate::asn1::{Label, LabelKind, Node, Visibility, oid as oid_node, sequence};

/// A mapping whose issuerDomainPolicy or subjectDomainPolicy is anyPolicy
/// (RFC 5280 4.2.1.5).
pub(super) const ANY_POLICY: Label = Label {
    id: "pki.policy-mappings.any-policy",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.5"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

/// One mapping: the issuing CA takes its `issuer_domain_policy` as
/// equivalent to the subject CA's `subject_domain_policy`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyMapping {
    /// The `issuerDomainPolicy` arcs.
    pub issuer_domain_policy: Vec<u64>,
    /// The `subjectDomainPolicy` arcs.
    pub subject_domain_policy: Vec<u64>,
}

/// The value of a policyMappings extension.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyMappings {
    /// The mappings in order.
    pub mappings: Vec<PolicyMapping>,
}

impl PolicyMappings {
    /// The `PolicyMappings` SEQUENCE, labeled `pki.policy-mappings.any-policy`
    /// if a mapping is to or from anyPolicy.
    pub fn value(&self) -> Node {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.5
        //= type=implementation
        //# PolicyMappings ::= SEQUENCE SIZE (1..MAX) OF SEQUENCE {
        //#      issuerDomainPolicy      CertPolicyId,
        //#      subjectDomainPolicy     CertPolicyId }
        let mut node = sequence(
            self.mappings
                .iter()
                .map(|m| {
                    sequence(vec![
                        oid_node(&m.issuer_domain_policy),
                        oid_node(&m.subject_domain_policy),
                    ])
                })
                .collect(),
        );
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.5
        //= type=implementation
        //# Policies MUST NOT be mapped either to or from the
        //# special value anyPolicy (Section 4.2.1.4).
        if self.mappings.iter().any(|m| {
            m.issuer_domain_policy == oid::ANY_POLICY || m.subject_domain_policy == oid::ANY_POLICY
        }) {
            node.content_labels.push(ANY_POLICY);
        }
        node
    }

    /// The extension, critical.
    pub fn to_extension(&self) -> Extension {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.5
        //= type=implementation
        //# Conforming CAs SHOULD mark this extension as critical.
        Extension::new(oid::POLICY_MAPPINGS, true, self.value())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asn1::{EncodeLimits, Limits, collect_labels, encode, parse};

    fn der(node: &Node) -> Vec<u8> {
        encode(node, &EncodeLimits::default()).expect("encodes")
    }

    // Checked by hand against the ASN.1 of RFC 5280 4.2.1.5 and with
    // `openssl asn1parse`: a SEQUENCE of one SEQUENCE of the OIDs
    // 2.23.140.1.2.1 and 1.3.6.1.4.1.32473.3.
    #[test]
    fn mappings_are_pairs_of_policy_identifiers_in_a_critical_extension() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.5
        //= type=test
        //# PolicyMappings ::= SEQUENCE SIZE (1..MAX) OF SEQUENCE {
        //#      issuerDomainPolicy      CertPolicyId,
        //#      subjectDomainPolicy     CertPolicyId }
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.5
        //= type=test
        //# Conforming CAs SHOULD mark this extension as critical.
        let value = PolicyMappings {
            mappings: vec![PolicyMapping {
                issuer_domain_policy: vec![2, 23, 140, 1, 2, 1],
                subject_domain_policy: vec![1, 3, 6, 1, 4, 1, 32473, 3],
            }],
        };
        assert_eq!(
            der(&value.value()),
            [
                0x30, 0x15, 0x30, 0x13, 0x06, 0x06, 0x67, 0x81, 0x0c, 0x01, 0x02, 0x01, 0x06, 0x09,
                0x2b, 0x06, 0x01, 0x04, 0x01, 0x81, 0xfd, 0x59, 0x03
            ]
        );
        let extension = value.to_extension();
        assert!(extension.critical);
        assert_eq!(extension.oid, oid::POLICY_MAPPINGS);
        let node = extension.to_node().expect("encodes");
        assert!(collect_labels(&node).is_empty());
        let bytes = der(&node);
        let parsed = parse(&bytes, Limits::default()).expect("parses");
        assert!(parsed.nodes().iter().all(|n| n.facts.is_empty()));
        assert_eq!(der(&parsed.to_node().expect("one root")), bytes);
    }

    fn labels(value: &PolicyMappings) -> Vec<&'static str> {
        collect_labels(&value.to_extension().to_node().expect("encodes"))
            .iter()
            .map(|(_, label)| label.id)
            .collect()
    }

    #[test]
    fn a_mapping_to_or_from_any_policy_is_labeled() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.5
        //= type=test
        //# Policies MUST NOT be mapped either to or from the
        //# special value anyPolicy (Section 4.2.1.4).
        let private = vec![1, 3, 6, 1, 4, 1, 32473, 3];
        let mapping = |from: &[u64], to: &[u64]| PolicyMappings {
            mappings: vec![
                PolicyMapping {
                    issuer_domain_policy: private.clone(),
                    subject_domain_policy: private.clone(),
                },
                PolicyMapping {
                    issuer_domain_policy: from.to_vec(),
                    subject_domain_policy: to.to_vec(),
                },
            ],
        };
        assert!(labels(&mapping(&private, &private)).is_empty());
        for value in [
            mapping(oid::ANY_POLICY, &private),
            mapping(&private, oid::ANY_POLICY),
            mapping(oid::ANY_POLICY, oid::ANY_POLICY),
        ] {
            assert_eq!(labels(&value), ["pki.policy-mappings.any-policy"]);
        }
        assert_eq!(ANY_POLICY.kind, LabelKind::ValidDer);
        assert_eq!(ANY_POLICY.visibility, Visibility::Schema);
    }
}
