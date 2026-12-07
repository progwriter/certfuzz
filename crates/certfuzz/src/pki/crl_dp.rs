// SPDX-License-Identifier: Apache-2.0
//! The cRLDistributionPoints extension (RFC 5280 4.2.1.13) and the labels
//! of the rules about it, and the freshestCRL extension (4.2.1.15), which
//! has the same syntax. The labels follow from the fields, so the builders
//! add them.

use super::alt_name::{GeneralName, context};
use super::certificate::Extension;
use super::extensions::der_bit_list;
use super::name::Rdn;
use super::oid;
use crate::asn1::{Label, LabelKind, Node, Visibility, bit_string, explicit, implicit, sequence};

pub(super) const EMPTY: Label = Label {
    id: "pki.crl-dp.empty",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.13"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(super) const EMPTY_GENERAL_NAMES: Label = Label {
    id: "pki.crl-dp.empty-general-names",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(super) const RELATIVE_NAME_WITH_MULTIPLE_ISSUERS: Label = Label {
    id: "pki.crl-dp.relative-name-with-multiple-issuers",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.13"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(super) const EMPTY_POINT: Label = Label {
    id: "pki.crl-dp.empty-point",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.13"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// A SHOULD NOT: a point with a relative name carries it wherever it is
/// built, so a violation that uses one has this label as well.
pub(super) const RELATIVE_NAME: Label = Label {
    id: "pki.crl-dp.relative-name",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.13"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// RFC 5280 only RECOMMENDS against it, and a certificate with another
/// point that covers all reasons breaks no MUST. A point with `reasons`
/// carries it wherever it is built; whether another point covers all
/// reasons is not decided.
pub(super) const REASONS_PRESENT: Label = Label {
    id: "pki.crl-dp.reasons-present",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.13"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

/// The bits of a `ReasonFlags`: `unused` is bit 0, `aACompromise` bit 8.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ReasonFlags(u16);

impl ReasonFlags {
    /// `keyCompromise (1)`.
    pub const KEY_COMPROMISE: Self = Self(1 << 1);
    /// `cACompromise (2)`.
    pub const CA_COMPROMISE: Self = Self(1 << 2);
    /// `affiliationChanged (3)`.
    pub const AFFILIATION_CHANGED: Self = Self(1 << 3);
    /// `superseded (4)`.
    pub const SUPERSEDED: Self = Self(1 << 4);
    /// `cessationOfOperation (5)`.
    pub const CESSATION_OF_OPERATION: Self = Self(1 << 5);
    /// `certificateHold (6)`.
    pub const CERTIFICATE_HOLD: Self = Self(1 << 6);
    /// `privilegeWithdrawn (7)`.
    pub const PRIVILEGE_WITHDRAWN: Self = Self(1 << 7);
    /// `aACompromise (8)`.
    pub const AA_COMPROMISE: Self = Self(1 << 8);

    /// The flags with bit `n` of the named bit list set for each set bit
    /// `n` of `bits`; bits above 8 are dropped.
    pub fn from_bits(bits: u16) -> Self {
        Self(bits & 0x1ff)
    }

    /// The set bits, bit `n` of the named bit list being bit `n` here.
    pub fn bits(self) -> u16 {
        self.0
    }

    fn node(self) -> Node {
        der_bit_list(self.0).unwrap_or_else(|| bit_string(&[], 0))
    }
}

impl std::ops::BitOr for ReasonFlags {
    type Output = Self;

    fn bitor(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// A `DistributionPointName`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DistributionPointName {
    /// `fullName [0]`: `GeneralNames`.
    Full(Vec<GeneralName>),
    /// `nameRelativeToCRLIssuer [1]`, which RFC 5280 says conforming CAs
    /// SHOULD NOT use.
    RelativeToIssuer(Rdn),
}

/// A `DistributionPoint`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DistributionPoint {
    /// `distributionPoint [0]`; a `fullName` without a name is labeled
    /// `pki.crl-dp.empty-general-names`, and a relative name with more than
    /// one directoryName in `crl_issuer`
    /// `pki.crl-dp.relative-name-with-multiple-issuers`.
    pub name: Option<DistributionPointName>,
    /// `reasons [1]`; present is labeled `pki.crl-dp.reasons-present`, and a
    /// relative name `pki.crl-dp.relative-name`.
    pub reasons: Option<ReasonFlags>,
    /// `cRLIssuer [2]`; empty is labeled `pki.crl-dp.empty-general-names`.
    pub crl_issuer: Option<Vec<GeneralName>>,
}

impl DistributionPoint {
    /// A point with the full name `names` only.
    pub fn full_name(names: Vec<GeneralName>) -> Self {
        Self {
            name: Some(DistributionPointName::Full(names)),
            reasons: None,
            crl_issuer: None,
        }
    }

    fn node(&self) -> Node {
        let general_names = |names: &[GeneralName]| {
            let mut node = sequence(names.iter().map(GeneralName::to_node).collect());
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
            //= type=implementation
            //# GeneralNames ::= SEQUENCE SIZE (1..MAX) OF GeneralName
            if names.is_empty() {
                node.content_labels.push(EMPTY_GENERAL_NAMES);
            }
            node
        };
        let mut children = Vec::new();
        if let Some(name) = &self.name {
            // DistributionPointName is a CHOICE, so [0] is explicit.
            let choice = match name {
                DistributionPointName::Full(names) => {
                    implicit(context(0, true), general_names(names))
                }
                DistributionPointName::RelativeToIssuer(rdn) => {
                    implicit(context(1, true), rdn.to_node())
                }
            };
            children.push(explicit(context(0, true), choice));
        }
        if let Some(reasons) = self.reasons {
            children.push(implicit(context(1, false), reasons.node()));
        }
        if let Some(issuer) = &self.crl_issuer {
            children.push(implicit(context(2, true), general_names(issuer)));
        }
        let mut node = sequence(children);
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.13
        //= type=implementation
        //# Conforming CAs SHOULD NOT use
        //# nameRelativeToCRLIssuer to specify distribution point names.
        if matches!(self.name, Some(DistributionPointName::RelativeToIssuer(_))) {
            node.content_labels.push(RELATIVE_NAME);
        }
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.13
        //= type=implementation
        //# This profile
        //# RECOMMENDS against segmenting CRLs by reason code.
        if self.reasons.is_some() {
            node.content_labels.push(REASONS_PRESENT);
        }
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.13
        //= type=implementation
        //# While each of these fields is optional, a DistributionPoint MUST NOT
        //# consist of only the reasons field; either distributionPoint or
        //# cRLIssuer MUST be present.
        if self.name.is_none() && self.crl_issuer.is_none() {
            node.content_labels.push(EMPTY_POINT);
        }
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.13
        //= type=implementation
        //# The
        //# DistributionPointName MUST NOT use the nameRelativeToCRLIssuer
        //# alternative when cRLIssuer contains more than one distinguished name.
        let issuer_names = self.crl_issuer.iter().flatten();
        let distinguished = issuer_names
            .filter(|name| matches!(name, GeneralName::Directory(_)))
            .count();
        if matches!(self.name, Some(DistributionPointName::RelativeToIssuer(_)))
            && distinguished > 1
        {
            node.content_labels
                .push(RELATIVE_NAME_WITH_MULTIPLE_ISSUERS);
        }
        node
    }
}

/// The value of a cRLDistributionPoints extension.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrlDistributionPoints {
    /// The points in order; none is labeled `pki.crl-dp.empty`, and a point
    /// with neither a name nor an issuer `pki.crl-dp.empty-point`.
    pub points: Vec<DistributionPoint>,
}

impl CrlDistributionPoints {
    /// The `CRLDistributionPoints` SEQUENCE.
    pub fn value(&self) -> Node {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.13
        //= type=implementation
        //# CRLDistributionPoints ::= SEQUENCE SIZE (1..MAX) OF DistributionPoint
        let mut node = sequence(self.points.iter().map(DistributionPoint::node).collect());
        if self.points.is_empty() {
            node.content_labels.push(EMPTY);
        }
        node
    }

    /// The extension, not critical.
    pub fn to_extension(&self) -> Extension {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.13
        //= type=implementation
        //# The extension SHOULD be non-critical, but this profile
        //# RECOMMENDS support for this extension by CAs and applications.
        Extension::new(oid::CRL_DISTRIBUTION_POINTS, false, self.value())
    }

    /// The points as a freshestCRL extension, not critical.
    pub fn to_freshest_crl_extension(&self) -> Extension {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.15
        //= type=implementation
        //# The extension MUST be marked as non-critical by conforming
        //# CAs.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.15
        //= type=implementation
        //# FreshestCRL ::= CRLDistributionPoints
        Extension::new(oid::FRESHEST_CRL, false, self.value())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asn1::{EncodeLimits, Limits, collect_labels, encode, parse};
    use crate::pki::{Attribute, Name};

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

    fn assert_der_round_trip(node: &Node, labels: &[&str]) {
        assert_eq!(ids(node), labels);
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

    fn common_name(value: &str) -> Rdn {
        Rdn::single(Attribute::new(oid::COMMON_NAME, value))
    }

    fn directory(value: &str) -> GeneralName {
        GeneralName::Directory(Name(vec![common_name(value)]))
    }

    fn url() -> GeneralName {
        GeneralName::uri("http://a.example/c.crl")
    }

    // The goldens were produced by python `cryptography` 36 and checked by
    // hand against the ASN.1 of RFC 5280 4.2.1.13: distributionPoint is a
    // CHOICE, so its [0] is explicit around the implicit [0] fullName.
    #[test]
    fn golden_encodings() {
        let simple = CrlDistributionPoints {
            points: vec![DistributionPoint::full_name(vec![url()])],
        };
        assert_eq!(
            der(&simple.to_extension().to_node().expect("encodes")),
            unhex(concat!(
                "30270603551d1f0420301e301ca01aa0188616687474703a2f2f612e6578616d",
                "706c652f632e63726c"
            ))
        );
        let all_fields = CrlDistributionPoints {
            points: vec![
                DistributionPoint {
                    name: Some(DistributionPointName::Full(vec![url()])),
                    reasons: Some(ReasonFlags::KEY_COMPROMISE | ReasonFlags::CA_COMPROMISE),
                    crl_issuer: Some(vec![directory("a")]),
                },
                DistributionPoint {
                    name: None,
                    reasons: None,
                    crl_issuer: Some(vec![GeneralName::dns("b")]),
                },
                DistributionPoint {
                    name: Some(DistributionPointName::RelativeToIssuer(common_name("r"))),
                    reasons: None,
                    crl_issuer: Some(vec![directory("a")]),
                },
            ],
        };
        assert_eq!(
            der(&all_fields.to_extension().to_node().expect("encodes")),
            unhex(concat!(
                "30660603551d1f045f305d3032a01aa0188616687474703a2f2f612e6578616d",
                "706c652f632e63726c81020560a210a40e300c310a300806035504030c016130",
                "05a2038201623020a00ca10a300806035504030c0172a210a40e300c310a3008",
                "06035504030c0161"
            ))
        );
        assert_der_round_trip(&simple.value(), &[]);
        assert_der_round_trip(
            &all_fields.value(),
            &["pki.crl-dp.reasons-present", "pki.crl-dp.relative-name"],
        );
        for value in [&simple, &all_fields] {
            assert!(!value.to_extension().critical);
        }
    }

    #[test]
    fn reason_flags_are_a_der_named_bit_list() {
        let cases: [(ReasonFlags, &[u8]); 3] = [
            (ReasonFlags::KEY_COMPROMISE, &[0x03, 0x02, 0x06, 0x40]),
            (
                ReasonFlags::from_bits(0x1ff),
                &[0x03, 0x03, 0x07, 0xff, 0x80],
            ),
            (ReasonFlags::AA_COMPROMISE, &[0x03, 0x03, 0x07, 0x00, 0x80]),
        ];
        for (flags, want) in cases {
            assert_eq!(der(&flags.node()), want, "{flags:?}");
            assert_der_round_trip(&flags.node(), &[]);
        }
        assert_eq!(ReasonFlags::from_bits(0xfe00), ReasonFlags::default());
        assert_eq!(
            (ReasonFlags::SUPERSEDED | ReasonFlags::CERTIFICATE_HOLD).bits(),
            0x50
        );
    }

    #[test]
    fn a_point_with_neither_name_nor_issuer_is_labeled() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.13
        //= type=test
        //# While each of these fields is optional, a DistributionPoint MUST NOT
        //# consist of only the reasons field; either distributionPoint or
        //# cRLIssuer MUST be present.
        let reasons_only = DistributionPoint {
            name: None,
            reasons: Some(ReasonFlags::KEY_COMPROMISE),
            crl_issuer: None,
        };
        let nothing = DistributionPoint {
            name: None,
            reasons: None,
            crl_issuer: None,
        };
        for point in [reasons_only, nothing.clone()] {
            let node = CrlDistributionPoints {
                points: vec![DistributionPoint::full_name(vec![url()]), point.clone()],
            }
            .value();
            let labels = collect_labels(&node);
            let mut want = vec!["pki.crl-dp.empty-point"];
            if point.reasons.is_some() {
                want.insert(0, "pki.crl-dp.reasons-present");
            }
            assert_eq!(ids(&node), want);
            assert_eq!(labels[0].0.0, [1]);
            assert_eq!(facts(&node), 0);
        }
        assert_eq!(der(&nothing.node()), [0x30, 0x00]);
        // Either one makes the point valid.
        for point in [
            DistributionPoint::full_name(vec![url()]),
            DistributionPoint {
                crl_issuer: Some(vec![directory("a")]),
                ..nothing
            },
        ] {
            assert!(collect_labels(&point.node()).is_empty());
        }
    }

    #[test]
    fn an_empty_general_names_is_labeled_where_it_is() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
        //= type=test
        //# GeneralNames ::= SEQUENCE SIZE (1..MAX) OF GeneralName
        let full = DistributionPoint::full_name(Vec::new());
        let issuer = DistributionPoint {
            name: None,
            reasons: None,
            crl_issuer: Some(Vec::new()),
        };
        for point in [full, issuer] {
            let node = point.node();
            assert_eq!(ids(&node), ["pki.crl-dp.empty-general-names"]);
            assert_eq!(facts(&node), 0);
        }
        // The issuer alone is a valid point, so the empty point label is not
        // added for it.
        let both = DistributionPoint {
            name: Some(DistributionPointName::Full(vec![url()])),
            reasons: None,
            crl_issuer: Some(vec![directory("a")]),
        };
        assert!(ids(&both.node()).is_empty());
    }

    #[test]
    fn a_relative_name_needs_at_most_one_issuer_name() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.13
        //= type=test
        //# The
        //# DistributionPointName MUST NOT use the nameRelativeToCRLIssuer
        //# alternative when cRLIssuer contains more than one distinguished name.
        let relative = Some(DistributionPointName::RelativeToIssuer(Rdn::single(
            Attribute::new(oid::COMMON_NAME, "a"),
        )));
        let point = |issuers: Vec<GeneralName>, name| DistributionPoint {
            name,
            reasons: None,
            crl_issuer: Some(issuers),
        };
        let two = vec![directory("a"), directory("b")];
        let node = point(two.clone(), relative.clone()).node();
        assert_eq!(
            ids(&node),
            [
                "pki.crl-dp.relative-name",
                "pki.crl-dp.relative-name-with-multiple-issuers"
            ]
        );
        assert_eq!(facts(&node), 0);
        // One name, or a full name, or names that are not distinguished
        // names, break only what a relative name does.
        let only_relative = ["pki.crl-dp.relative-name"];
        assert_eq!(
            ids(&point(vec![directory("a")], relative.clone()).node()),
            only_relative
        );
        assert!(ids(&point(two, Some(DistributionPointName::Full(vec![url()]))).node()).is_empty());
        assert_eq!(
            ids(&point(vec![url(), url()], relative).node()),
            only_relative
        );
    }

    #[test]
    fn an_empty_list_is_labeled() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.13
        //= type=test
        //# CRLDistributionPoints ::= SEQUENCE SIZE (1..MAX) OF DistributionPoint
        let node = CrlDistributionPoints { points: Vec::new() }.value();
        assert_eq!(ids(&node), ["pki.crl-dp.empty"]);
        assert_eq!(der(&node), [0x30, 0x00]);
        assert_eq!(facts(&node), 0);
    }

    #[test]
    fn the_extension_is_not_critical() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.13
        //= type=test
        //# The extension SHOULD be non-critical, but this profile
        //# RECOMMENDS support for this extension by CAs and applications.
        let value = CrlDistributionPoints {
            points: vec![DistributionPoint::full_name(vec![url()])],
        };
        assert!(!value.to_extension().critical);
    }

    // The golden was produced by python `cryptography` 36
    // (`FreshestCRL.public_bytes`).
    #[test]
    fn a_freshest_crl_has_the_syntax_of_the_distribution_points() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.15
        //= type=test
        //# The extension MUST be marked as non-critical by conforming
        //# CAs.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.15
        //= type=test
        //# FreshestCRL ::= CRLDistributionPoints
        let value = CrlDistributionPoints {
            points: vec![DistributionPoint::full_name(vec![GeneralName::uri(
                "http://a.example/d.crl",
            )])],
        };
        let extension = value.to_freshest_crl_extension();
        assert!(!extension.critical);
        assert_eq!(extension.oid, oid::FRESHEST_CRL);
        assert_eq!(
            der(&extension.value),
            unhex("301e301ca01aa0188616687474703a2f2f612e6578616d706c652f642e63726c")
        );
        assert_eq!(der(&extension.value), der(&value.value()));
        assert_der_round_trip(&extension.to_node().expect("encodes"), &[]);
    }

    #[test]
    fn violation_labels_have_their_kind_and_clauses() {
        for label in [EMPTY, EMPTY_POINT] {
            assert_eq!(label.kind, LabelKind::ValidDer, "{}", label.id);
            assert_eq!(label.visibility, Visibility::Schema);
            assert!(!label.clause.is_empty());
        }
    }
}
