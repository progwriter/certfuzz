// SPDX-License-Identifier: Apache-2.0
//! The certificatePolicies extension (RFC 5280 4.2.1.4): policies with the
//! CPS pointer and user notice qualifiers, and the labels of the rules
//! about them.
//!
//! Every label follows from the fields of the value, so the builders add
//! them; there is no violation enum.

use super::certificate::Extension;
use super::oid;
use crate::asn1::{
    Label, LabelKind, Node, Visibility, bmp, ia5, integer_u64, oid as oid_node, sequence, utf8,
    visible,
};

pub(super) const EMPTY: Label = Label {
    id: "pki.certificate-policies.empty",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.4"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(super) const DUPLICATE_POLICY: Label = Label {
    id: "pki.certificate-policies.duplicate-policy",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.4"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(super) const EXPLICIT_TEXT_TOO_LONG: Label = Label {
    id: "pki.certificate-policies.explicit-text-too-long",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.4"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(super) const DISPLAY_TEXT_EMPTY: Label = Label {
    id: "pki.certificate-policies.display-text-empty",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.4"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(super) const ORGANIZATION_TOO_LONG: Label = Label {
    id: "pki.certificate-policies.organization-too-long",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.4"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// RFC 6818 3 replaces the paragraph of RFC 5280 4.2.1.4 on `explicitText`:
/// IA5String is the type a conforming CA must not use, and VisibleString
/// and BMPString are acceptable (UTF8String is still recommended).
pub(super) const EXPLICIT_TEXT_TYPE: Label = Label {
    id: "pki.certificate-policies.explicit-text-type",
    clause: &["https://www.rfc-editor.org/rfc/rfc6818#section-3"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

/// The longest `DisplayText`, in characters (`SIZE (1..200)`).
const DISPLAY_TEXT_MAX: usize = 200;

/// A `DisplayText`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum DisplayText {
    /// UTF8String, which RFC 5280 recommends.
    Utf8(String),
    /// IA5String, which `explicitText` must not use (RFC 6818 3).
    Ia5(Vec<u8>),
    /// VisibleString, an acceptable but less preferred type of
    /// `explicitText` (RFC 6818 3).
    Visible(Vec<u8>),
    /// BMPString of UCS-2 code units, acceptable like VisibleString.
    Bmp(Vec<u16>),
}

impl DisplayText {
    /// The length in characters: scalar values of a UTF8String, octets of
    /// the single-octet types, code units of a BMPString.
    pub fn len(&self) -> usize {
        match self {
            Self::Utf8(text) => text.chars().count(),
            Self::Ia5(octets) | Self::Visible(octets) => octets.len(),
            Self::Bmp(units) => units.len(),
        }
    }

    /// Whether the text has no characters.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The string, labeled `pki.certificate-policies.display-text-empty`
    /// if it has no character, as every alternative of `DisplayText` is
    /// `SIZE (1..200)`.
    fn node(&self) -> Node {
        let mut node = match self {
            Self::Utf8(text) => utf8(text),
            Self::Ia5(octets) => ia5(octets),
            Self::Visible(octets) => visible(octets),
            Self::Bmp(units) => bmp(units),
        };
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.4
        //= type=implementation
        //# ia5String        IA5String      (SIZE (1..200)),
        //# visibleString    VisibleString  (SIZE (1..200)),
        //# bmpString        BMPString      (SIZE (1..200)),
        //# utf8String       UTF8String     (SIZE (1..200)) }
        if self.is_empty() {
            node.content_labels.push(DISPLAY_TEXT_EMPTY);
        }
        node
    }
}

/// A `NoticeReference`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct NoticeReference {
    /// The `organization`; longer than 200 characters is labeled
    /// `pki.certificate-policies.organization-too-long`, and empty
    /// `pki.certificate-policies.display-text-empty`.
    pub organization: DisplayText,
    /// The `noticeNumbers`.
    pub numbers: Vec<u64>,
}

/// A `UserNotice`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Default)]
pub struct UserNotice {
    /// The `noticeRef`, which RFC 5280 says conforming CAs SHOULD NOT use.
    pub notice_ref: Option<NoticeReference>,
    /// The `explicitText`: longer than 200 characters is labeled
    /// `pki.certificate-policies.explicit-text-too-long`, empty
    /// `pki.certificate-policies.display-text-empty`, an IA5String
    /// `pki.certificate-policies.explicit-text-type` (RFC 6818 3 updates
    /// RFC 5280 4.2.1.4: VisibleString and BMPString are allowed).
    pub explicit_text: Option<DisplayText>,
}

impl UserNotice {
    /// A notice with a UTF8String `explicitText` only.
    pub fn text(text: &str) -> Self {
        Self {
            notice_ref: None,
            explicit_text: Some(DisplayText::Utf8(text.to_owned())),
        }
    }

    fn node(&self) -> Node {
        let mut children = Vec::new();
        if let Some(reference) = &self.notice_ref {
            let mut organization = reference.organization.node();
            if reference.organization.len() > DISPLAY_TEXT_MAX {
                organization.content_labels.push(ORGANIZATION_TOO_LONG);
            }
            children.push(sequence(vec![
                organization,
                sequence(reference.numbers.iter().map(|n| integer_u64(*n)).collect()),
            ]));
        }
        if let Some(text) = &self.explicit_text {
            let mut node = text.node();
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.4
            //= type=implementation
            //# The explicitText field is a string with a
            //# maximum size of 200 characters.
            if text.len() > DISPLAY_TEXT_MAX {
                node.content_labels.push(EXPLICIT_TEXT_TOO_LONG);
            }
            //= https://www.rfc-editor.org/rfc/rfc6818#section-3
            //= type=implementation
            //# MUST NOT encode explicitText as IA5String.
            if matches!(text, DisplayText::Ia5(_)) {
                node.content_labels.push(EXPLICIT_TEXT_TYPE);
            }
            children.push(node);
        }
        sequence(children)
    }
}

/// A `PolicyQualifierInfo`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum PolicyQualifier {
    /// `id-qt-cps` with a `CPSuri` (IA5String).
    Cps(Vec<u8>),
    /// `id-qt-unotice` with a `UserNotice`.
    UserNotice(UserNotice),
}

impl PolicyQualifier {
    /// A CPS pointer to `uri`.
    pub fn cps(uri: &str) -> Self {
        Self::Cps(uri.as_bytes().to_vec())
    }

    fn node(&self) -> Node {
        match self {
            Self::Cps(uri) => sequence(vec![oid_node(oid::QT_CPS), ia5(uri)]),
            Self::UserNotice(notice) => sequence(vec![oid_node(oid::QT_UNOTICE), notice.node()]),
        }
    }
}

/// A `PolicyInformation`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PolicyInformation {
    /// The `policyIdentifier` arcs, [`oid::ANY_POLICY`] for anyPolicy.
    pub policy: Vec<u64>,
    /// The `policyQualifiers`; none omits the field, which is `SIZE
    /// (1..MAX)` when present.
    pub qualifiers: Vec<PolicyQualifier>,
}

impl PolicyInformation {
    /// A policy with no qualifiers.
    pub fn new(policy: &[u64]) -> Self {
        Self {
            policy: policy.to_vec(),
            qualifiers: Vec::new(),
        }
    }

    fn node(&self) -> Node {
        let mut children = vec![oid_node(&self.policy)];
        if !self.qualifiers.is_empty() {
            children.push(sequence(
                self.qualifiers.iter().map(PolicyQualifier::node).collect(),
            ));
        }
        sequence(children)
    }
}

/// The value of a certificatePolicies extension.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CertificatePolicies {
    /// The policies in order; none is labeled
    /// `pki.certificate-policies.empty`, and a policy that repeats an
    /// earlier one `pki.certificate-policies.duplicate-policy`.
    pub policies: Vec<PolicyInformation>,
}

impl CertificatePolicies {
    /// The `certificatePolicies` SEQUENCE.
    pub fn value(&self) -> Node {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.4
        //= type=implementation
        //# certificatePolicies ::= SEQUENCE SIZE (1..MAX) OF PolicyInformation
        let mut children: Vec<Node> = Vec::new();
        for (index, policy) in self.policies.iter().enumerate() {
            let mut node = policy.node();
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.4
            //= type=implementation
            //# A certificate policy OID MUST NOT appear more than once in a
            //# certificate policies extension.
            if self
                .policies
                .iter()
                .take(index)
                .any(|p| p.policy == policy.policy)
            {
                node.content_labels.push(DUPLICATE_POLICY);
            }
            children.push(node);
        }
        let mut node = sequence(children);
        if self.policies.is_empty() {
            node.content_labels.push(EMPTY);
        }
        node
    }

    /// The extension, not critical.
    pub fn to_extension(&self) -> Extension {
        Extension::new(oid::CERTIFICATE_POLICIES, false, self.value())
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

    fn assert_der_round_trip(node: &Node) {
        assert!(collect_labels(node).is_empty());
        let bytes = der(node);
        let parsed = parse(&bytes, Limits::default()).expect("parses");
        assert!(parsed.nodes().iter().all(|n| n.facts.is_empty()));
        assert_eq!(der(&parsed.to_node().expect("one root")), bytes);
    }

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
            .collect()
    }

    fn extension_der(policies: &CertificatePolicies) -> Vec<u8> {
        der(&policies.to_extension().to_node().expect("encodes"))
    }

    fn notice_policy(text: DisplayText) -> CertificatePolicies {
        CertificatePolicies {
            policies: vec![PolicyInformation {
                policy: vec![1, 3, 6, 1, 4, 1, 99999, 3],
                qualifiers: vec![PolicyQualifier::UserNotice(UserNotice {
                    notice_ref: None,
                    explicit_text: Some(text),
                })],
            }],
        }
    }

    // The goldens were produced by python `cryptography` 36 (extension
    // DER from a signed certificate) and checked by hand against the
    // ASN.1 of RFC 5280 4.2.1.4.
    #[test]
    fn golden_encodings() {
        let any = CertificatePolicies {
            policies: vec![PolicyInformation::new(oid::ANY_POLICY)],
        };
        assert_eq!(
            extension_der(&any),
            unhex("30110603551d20040a300830060604551d2000")
        );
        let cps_and_notice = CertificatePolicies {
            policies: vec![PolicyInformation {
                policy: vec![2, 23, 140, 1, 2, 1],
                qualifiers: vec![
                    PolicyQualifier::cps("https://example.com/cps"),
                    PolicyQualifier::UserNotice(UserNotice::text("Notice")),
                ],
            }],
        };
        assert_eq!(
            extension_der(&cps_and_notice),
            unhex(concat!(
                "30500603551d20044930473045060667810c010201303b302306082b0601050507",
                "0201161768747470733a2f2f6578616d706c652e636f6d2f637073301406082b06",
                "01050507020230080c064e6f74696365"
            ))
        );
        let with_reference = CertificatePolicies {
            policies: vec![PolicyInformation {
                policy: vec![1, 3, 6, 1, 4, 1, 99999, 3],
                qualifiers: vec![PolicyQualifier::UserNotice(UserNotice {
                    notice_ref: Some(NoticeReference {
                        organization: DisplayText::Utf8("Org".to_owned()),
                        numbers: vec![1, 2],
                    }),
                    explicit_text: None,
                })],
            }],
        };
        assert_eq!(
            extension_der(&with_reference),
            unhex(concat!(
                "30350603551d20042e302c302a06092b06010401868d1f03301d301b06082b0601",
                "0505070202300f300d0c034f72673006020101020102"
            ))
        );
        for value in [&any, &cps_and_notice, &with_reference] {
            assert_der_round_trip(&value.value());
            assert_der_round_trip(&value.to_extension().to_node().expect("encodes"));
            assert!(!value.to_extension().critical);
        }
    }

    #[test]
    fn explicit_text_types_encode_to_their_tags() {
        // UserNotice SEQUENCE { DisplayText } for each choice.
        let cases: [(DisplayText, &[u8]); 4] = [
            (
                DisplayText::Utf8("hi".to_owned()),
                &[0x30, 4, 0x0c, 2, b'h', b'i'],
            ),
            (
                DisplayText::Ia5(b"hi".to_vec()),
                &[0x30, 4, 0x16, 2, b'h', b'i'],
            ),
            (
                DisplayText::Visible(b"hi".to_vec()),
                &[0x30, 4, 0x1a, 2, b'h', b'i'],
            ),
            (
                DisplayText::Bmp(vec![0x68, 0x69]),
                &[0x30, 6, 0x1e, 4, 0, b'h', 0, b'i'],
            ),
        ];
        for (text, want) in cases {
            let notice = UserNotice {
                notice_ref: None,
                explicit_text: Some(text),
            };
            assert_eq!(der(&notice.node()), want);
        }
    }

    #[test]
    fn a_repeated_policy_is_labeled_on_the_later_one() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.4
        //= type=test
        //# A certificate policy OID MUST NOT appear more than once in a
        //# certificate policies extension.
        let value = CertificatePolicies {
            policies: vec![
                PolicyInformation::new(&[2, 23, 140, 1, 2, 1]),
                PolicyInformation::new(oid::ANY_POLICY),
                PolicyInformation::new(&[2, 23, 140, 1, 2, 1]),
            ],
        };
        let node = value.value();
        let labels = collect_labels(&node);
        assert_eq!(ids(&node), ["pki.certificate-policies.duplicate-policy"]);
        assert_eq!(labels[0].0.0, [2]);
        assert_eq!(facts(&node), 0);
        let again = CertificatePolicies {
            policies: vec![value.policies[1].clone(), value.policies[1].clone()],
        };
        assert_eq!(ids(&again.value()), ids(&node));
    }

    #[test]
    fn an_empty_list_is_labeled() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.4
        //= type=test
        //# certificatePolicies ::= SEQUENCE SIZE (1..MAX) OF PolicyInformation
        let node = CertificatePolicies {
            policies: Vec::new(),
        }
        .value();
        assert_eq!(ids(&node), ["pki.certificate-policies.empty"]);
        assert_eq!(der(&node), [0x30, 0x00]);
        assert_eq!(facts(&node), 0);
    }

    #[test]
    fn explicit_text_over_200_characters_is_labeled() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.4
        //= type=test
        //# The explicitText field is a string with a
        //# maximum size of 200 characters.
        let cases = [
            (DisplayText::Utf8("a".repeat(200)), false),
            (DisplayText::Utf8("a".repeat(201)), true),
            // 200 characters of two octets each: characters, not octets.
            (DisplayText::Utf8("\u{e9}".repeat(200)), false),
            (DisplayText::Utf8("\u{e9}".repeat(201)), true),
            (DisplayText::Visible(vec![b'a'; 200]), false),
            (DisplayText::Visible(vec![b'a'; 201]), true),
        ];
        for (text, too_long) in cases {
            let node = notice_policy(text.clone()).value();
            let want: &[&str] = if too_long {
                &["pki.certificate-policies.explicit-text-too-long"]
            } else {
                &[]
            };
            assert_eq!(ids(&node), want, "{} characters", text.len());
            assert_eq!(facts(&node), 0);
        }
        // The label sits on the string, 201 octets of content.
        let node = notice_policy(DisplayText::Visible(vec![b'a'; 201])).value();
        let labels = collect_labels(&node);
        assert_eq!(labels[0].0.0, [0, 1, 0, 1, 0]);
    }

    #[test]
    fn ia5_explicit_text_is_labeled_and_visible_and_bmp_are_not() {
        //= https://www.rfc-editor.org/rfc/rfc6818#section-3
        //= type=test
        //# MUST NOT encode explicitText as IA5String.
        let node = notice_policy(DisplayText::Ia5(b"a".to_vec())).value();
        assert_eq!(ids(&node), ["pki.certificate-policies.explicit-text-type"]);
        assert_eq!(facts(&node), 0);
        // RFC 5280 forbade these two; RFC 6818 allows them.
        for text in [
            DisplayText::Utf8("a".to_owned()),
            DisplayText::Visible(b"a".to_vec()),
            DisplayText::Bmp(vec![97]),
        ] {
            assert!(ids(&notice_policy(text).value()).is_empty());
        }
        // The organization of a noticeRef is not explicitText.
        let notice = UserNotice {
            notice_ref: Some(NoticeReference {
                organization: DisplayText::Ia5(b"o".to_vec()),
                numbers: vec![1],
            }),
            explicit_text: None,
        };
        assert!(collect_labels(&notice.node()).is_empty());
    }

    #[test]
    fn display_text_needs_one_to_200_characters_wherever_it_is() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.4
        //= type=test
        //# ia5String        IA5String      (SIZE (1..200)),
        //# visibleString    VisibleString  (SIZE (1..200)),
        //# bmpString        BMPString      (SIZE (1..200)),
        //# utf8String       UTF8String     (SIZE (1..200)) }
        for text in [
            DisplayText::Utf8(String::new()),
            DisplayText::Ia5(Vec::new()),
            DisplayText::Visible(Vec::new()),
            DisplayText::Bmp(Vec::new()),
        ] {
            let node = notice_policy(text.clone()).value();
            let mut ids = ids(&node);
            ids.retain(|id| id.ends_with("display-text-empty"));
            assert_eq!(ids, ["pki.certificate-policies.display-text-empty"]);
            assert_eq!(facts(&node), 0);
            // The organization of a noticeRef is DisplayText too.
            let notice = UserNotice {
                notice_ref: Some(NoticeReference {
                    organization: text,
                    numbers: Vec::new(),
                }),
                explicit_text: None,
            };
            let labels = collect_labels(&notice.node());
            assert_eq!(labels.len(), 1);
            assert_eq!(
                labels[0].1.id,
                "pki.certificate-policies.display-text-empty"
            );
            assert_eq!(labels[0].0.0, [0, 0]);
        }
        for (organization, long) in [
            (DisplayText::Utf8("a".repeat(200)), false),
            (DisplayText::Utf8("a".repeat(201)), true),
            (DisplayText::Bmp(vec![97; 201]), true),
        ] {
            let notice = UserNotice {
                notice_ref: Some(NoticeReference {
                    organization,
                    numbers: vec![1],
                }),
                explicit_text: None,
            };
            let found = ids(&notice.node());
            let want: &[&str] = if long {
                &["pki.certificate-policies.organization-too-long"]
            } else {
                &[]
            };
            assert_eq!(found, want);
        }
    }

    #[test]
    fn violation_labels_have_their_kind_and_clauses() {
        for label in [
            EMPTY,
            DUPLICATE_POLICY,
            EXPLICIT_TEXT_TOO_LONG,
            EXPLICIT_TEXT_TYPE,
            DISPLAY_TEXT_EMPTY,
            ORGANIZATION_TOO_LONG,
        ] {
            assert_eq!(label.kind, LabelKind::ValidDer, "{}", label.id);
            assert_eq!(label.visibility, Visibility::Schema);
            assert!(!label.clause.is_empty());
        }
    }
}
