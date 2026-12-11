// SPDX-License-Identifier: Apache-2.0
//! The nameConstraints extension (RFC 5280 4.2.1.10) and the labels of the
//! rules about it.
//!
//! The labels that follow from the fields (no subtree, a `minimum` or
//! `maximum`, an iPAddress of the wrong length) are added by the value
//! builder; the criticality is a [`NameConstraintsViolation`], and the
//! rule that the extension belongs to CA certificates only is checked on a
//! built TBSCertificate by [`label_name_constraints_in_end_entity`].

use super::alt_name::{GeneralName, context};
use super::certificate::Extension;
use super::tbs_view::{ca_asserted, extension_flags, extensions_mut};
use super::{ViolationError, oid};
use crate::asn1::{Label, LabelKind, Node, Visibility, implicit, integer_u64, sequence};

pub(super) const NOT_CRITICAL: Label = Label {
    id: "pki.name-constraints.not-critical",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(super) const EMPTY: Label = Label {
    id: "pki.name-constraints.empty",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(super) const EMPTY_SUBTREES: Label = Label {
    id: "pki.name-constraints.empty-subtrees",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// The mask of an iPAddress constraint is not a run of one bits followed by
/// zero bits. RFC 5280 4.2.1.10 asks for the address range to be "encoded
/// in the style of RFC 4632 (CIDR)", which is a statement of style: it has
/// no BCP 14 keyword, so this is a style rule, not a MUST.
pub(super) const IP_MASK_NON_CONTIGUOUS: Label = Label {
    id: "pki.name-constraints.ip-mask-non-contiguous",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// The address of an iPAddress constraint has a bit set that its mask
/// clears, which a CIDR prefix does not (RFC 4632 3.1). Like
/// [`IP_MASK_NON_CONTIGUOUS`], a style rule of RFC 5280 4.2.1.10 with no
/// BCP 14 keyword.
pub(super) const IP_HOST_BITS_SET: Label = Label {
    id: "pki.name-constraints.ip-host-bits-set",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(super) const MINIMUM_ZERO_EXPLICIT: Label = Label {
    id: "pki.name-constraints.minimum-zero-explicit",
    clause: &[".duvet/specifications/itu/x690.md#11-5"],
    kind: LabelKind::BerNotDer,
    visibility: Visibility::Schema,
};
pub(super) const MINIMUM_NON_ZERO: Label = Label {
    id: "pki.name-constraints.minimum-non-zero",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(super) const MAXIMUM_PRESENT: Label = Label {
    id: "pki.name-constraints.maximum-present",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(super) const IP_BAD_LENGTH: Label = Label {
    id: "pki.name-constraints.ip-bad-length",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(super) const IN_END_ENTITY: Label = Label {
    id: "pki.name-constraints.in-end-entity",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

/// An iPAddress constraint: the range of the first `prefix` bits of
/// `address`, as the octets `address || mask` (RFC 5280 4.2.1.10, RFC
/// 4632). The bits of `address` outside the mask are cleared, as a range
/// is named by its network address.
///
/// `None` if `address` is not four or 16 octets, or `prefix` is more than
/// its bits.
pub fn ip_range(address: &[u8], prefix: u32) -> Option<GeneralName> {
    if !matches!(address.len(), 4 | 16) || prefix > u32::try_from(address.len() * 8).ok()? {
        return None;
    }
    let mut network = Vec::new();
    let mut mask = Vec::new();
    for (index, octet) in address.iter().enumerate() {
        let bits = prefix.saturating_sub(u32::try_from(index * 8).ok()?).min(8);
        let keep = 0xffu8.checked_shl(8 - bits).unwrap_or(0);
        network.push(octet & keep);
        mask.push(keep);
    }
    network.extend(mask);
    Some(GeneralName::Ip(network))
}

/// The labels of an iPAddress constraint `address || mask` of eight or 32
/// octets that is not a CIDR range: a mask that is not a run of one bits
/// followed by zero bits, and an address with a bit set that the mask
/// clears (RFC 4632 3.1: a prefix names its network address). Both are
/// rules of style, as RFC 5280 4.2.1.10 words them, without a BCP 14
/// keyword.
fn cidr_labels(octets: &[u8]) -> Vec<Label> {
    let mut labels = Vec::new();
    if !matches!(octets.len(), 8 | 32) {
        return labels;
    }
    let (address, mask) = octets.split_at(octets.len() / 2);
    let mut zero_seen = false;
    let mut contiguous = true;
    for bit in mask
        .iter()
        .flat_map(|octet| (0..8).rev().map(move |n| octet >> n & 1 == 1))
    {
        if bit && zero_seen {
            contiguous = false;
        }
        zero_seen |= !bit;
    }
    if !contiguous {
        labels.push(IP_MASK_NON_CONTIGUOUS);
    }
    if address.iter().zip(mask).any(|(a, m)| a & !m != 0) {
        labels.push(IP_HOST_BITS_SET);
    }
    labels
}

/// A `GeneralSubtree`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GeneralSubtree {
    /// The `base`. An [`GeneralName::Ip`] is an address and a mask, eight
    /// or 32 octets, else labeled `pki.name-constraints.ip-bad-length`.
    pub base: GeneralName,
    /// `minimum`; `None` omits it, as its DEFAULT 0 requires. `Some(0)`
    /// writes the default out (labeled
    /// `pki.name-constraints.minimum-zero-explicit`, BER); any other value
    /// is labeled `pki.name-constraints.minimum-non-zero`.
    pub minimum: Option<u64>,
    /// `maximum`, labeled `pki.name-constraints.maximum-present` when set.
    pub maximum: Option<u64>,
}

impl GeneralSubtree {
    /// A subtree of `base` with no `minimum` and no `maximum`.
    pub fn new(base: GeneralName) -> Self {
        Self {
            base,
            minimum: None,
            maximum: None,
        }
    }

    fn node(&self) -> Node {
        let mut base = self.base.to_constraint_node(IP_BAD_LENGTH);
        if let GeneralName::Ip(octets) = &self.base {
            base.content_labels.extend(cidr_labels(octets));
        }
        let mut children = vec![base];
        if let Some(minimum) = self.minimum {
            let mut node = implicit(context(0, false), integer_u64(minimum));
            if minimum == 0 {
                //~ .duvet/specifications/itu/x690.md#11-5
                //~ type=implementation
                //% The encoding of a set value or sequence value shall not include an encoding for any component value which is equal to its
                //% default value.
                node.content_labels.push(MINIMUM_ZERO_EXPLICIT);
            } else {
                node.content_labels.push(MINIMUM_NON_ZERO);
            }
            children.push(node);
        }
        if let Some(maximum) = self.maximum {
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10
            //= type=implementation
            //# Within this profile, the minimum and maximum fields are not used with
            //# any name forms, thus, the minimum MUST be zero, and maximum MUST be
            //# absent.
            let mut node = implicit(context(1, false), integer_u64(maximum));
            node.content_labels.push(MAXIMUM_PRESENT);
            children.push(node);
        }
        sequence(children)
    }
}

/// The value of a nameConstraints extension.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameConstraints {
    /// `permittedSubtrees [0]`; `None` omits it.
    pub permitted: Option<Vec<GeneralSubtree>>,
    /// `excludedSubtrees [1]`; `None` omits it.
    pub excluded: Option<Vec<GeneralSubtree>>,
}

impl NameConstraints {
    /// The `NameConstraints` SEQUENCE; the subtrees are implicitly tagged.
    /// With both fields omitted it is labeled `pki.name-constraints.empty`;
    /// a field that is present without a subtree is labeled
    /// `pki.name-constraints.empty-subtrees`, whatever the other holds.
    pub fn value(&self) -> Node {
        let subtrees = |list: &[GeneralSubtree], number: u32| {
            let mut node = implicit(
                context(number, true),
                sequence(list.iter().map(GeneralSubtree::node).collect()),
            );
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10
            //= type=implementation
            //# GeneralSubtrees ::= SEQUENCE SIZE (1..MAX) OF GeneralSubtree
            if list.is_empty() {
                node.content_labels.push(EMPTY_SUBTREES);
            }
            node
        };
        let mut children = Vec::new();
        if let Some(list) = &self.permitted {
            children.push(subtrees(list, 0));
        }
        if let Some(list) = &self.excluded {
            children.push(subtrees(list, 1));
        }
        let mut node = sequence(children);
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10
        //= type=implementation
        //# Conforming CAs MUST NOT
        //# issue certificates where name constraints is an empty sequence.  That
        //# is, either the permittedSubtrees field or the excludedSubtrees MUST
        //# be present.
        if self.permitted.is_none() && self.excluded.is_none() {
            node.content_labels.push(EMPTY);
        }
        node
    }

    /// The extension, critical.
    pub fn to_extension(&self) -> Extension {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10
        //= type=implementation
        //# Conforming CAs MUST mark this extension as
        //# critical and SHOULD NOT impose name constraints on the x400Address,
        //# ediPartyName, or registeredID name forms.
        Extension::new(oid::NAME_CONSTRAINTS, true, self.value())
    }
}

/// A way to break a rule on nameConstraints that a value alone cannot show.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameConstraintsViolation {
    /// The extension not critical, labeled `pki.name-constraints.not-critical`.
    NotCritical,
}

impl NameConstraintsViolation {
    /// The extension SEQUENCE of `value` with this violation.
    ///
    /// # Errors
    ///
    /// [`ViolationError::Encode`] if the extension cannot be encoded.
    pub fn apply(self, value: &NameConstraints) -> Result<Node, ViolationError> {
        let mut node = Extension::new(oid::NAME_CONSTRAINTS, false, value.value()).to_node()?;
        node.content_labels.push(NOT_CRITICAL);
        Ok(node)
    }
}

/// Labels the nameConstraints extension of the built TBSCertificate `tbs`
/// `pki.name-constraints.in-end-entity` if the certificate is not a CA
/// certificate, that is, has no basicConstraints with `cA` asserted.
///
/// # Errors
///
/// [`ViolationError::NotApplicable`] if `tbs` is not a TBSCertificate with
/// extensions, has no nameConstraints, or asserts `cA`.
pub fn label_name_constraints_in_end_entity(tbs: &mut Node) -> Result<(), ViolationError> {
    //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10
    //= type=implementation
    //# The name constraints extension, which MUST be used only in a CA
    //# certificate, indicates a name space within which all subject names in
    //# subsequent certificates in a certification path MUST be located.
    let extensions = extensions_mut(tbs).ok_or(ViolationError::NotApplicable)?;
    // A basicConstraints that cannot be decoded decides nothing.
    if ca_asserted(extensions).is_none_or(|ca| ca) {
        return Err(ViolationError::NotApplicable);
    }
    let constraints = extensions
        .iter_mut()
        .find(|e| extension_flags(e, oid::NAME_CONSTRAINTS).is_some())
        .ok_or(ViolationError::NotApplicable)?;
    constraints.content_labels.push(IN_END_ENTITY);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asn1::{
        EncodeLimits, Limits, collect_labels, encode, integer_u64, oid as oid_node, parse,
    };
    use crate::pki::{Attribute, BasicConstraints, Name, Rdn, Tbs};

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

    fn permitted(base: GeneralName) -> NameConstraints {
        NameConstraints {
            permitted: Some(vec![GeneralSubtree::new(base)]),
            excluded: None,
        }
    }

    // The goldens were produced by python `cryptography` 36 and checked by
    // hand against the ASN.1 of RFC 5280 4.2.1.10.
    #[test]
    fn golden_encodings() {
        let dns_and_ip = NameConstraints {
            permitted: Some(vec![GeneralSubtree::new(GeneralName::dns(".example.com"))]),
            excluded: Some(vec![GeneralSubtree::new(
                ip_range(&[192, 0, 2, 0], 24).expect("a range"),
            )]),
        };
        assert_eq!(
            der(&dns_and_ip.to_extension().to_node().expect("encodes")),
            unhex(concat!(
                "302c0603551d1e0101ff04223020a010300e820c2e6578616d706c652e636f6d",
                "a10c300a8708c0000200ffffff00"
            ))
        );
        let v6_and_directory = NameConstraints {
            permitted: Some(vec![
                GeneralSubtree::new(
                    ip_range(
                        &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                        32,
                    )
                    .expect("a range"),
                ),
                GeneralSubtree::new(GeneralName::Directory(Name(vec![Rdn::single(
                    Attribute::new(oid::COMMON_NAME, "a"),
                )]))),
            ]),
            excluded: None,
        };
        assert_eq!(
            der(&v6_and_directory.to_extension().to_node().expect("encodes")),
            unhex(concat!(
                "30440603551d1e0101ff043a3038a0363022872020010db80000000000000000",
                "00000000ffffffff0000000000000000000000003010a40e300c310a30080603",
                "5504030c0161"
            ))
        );
        for value in [&dns_and_ip, &v6_and_directory] {
            assert_der_round_trip(&value.value());
            assert_der_round_trip(&value.to_extension().to_node().expect("encodes"));
            assert!(value.to_extension().critical);
        }
    }

    #[test]
    fn ip_ranges_are_an_address_and_a_mask() {
        let octets = |name: Option<GeneralName>| match name {
            Some(GeneralName::Ip(octets)) => Some(octets),
            _ => None,
        };
        // RFC 5280 4.2.1.10: 192.0.2.0/24 is C0 00 02 00 FF FF FF 00.
        assert_eq!(
            octets(ip_range(&[192, 0, 2, 0], 24)),
            Some(vec![0xc0, 0, 2, 0, 0xff, 0xff, 0xff, 0])
        );
        assert_eq!(
            octets(ip_range(&[10, 0, 0, 0], 20)),
            Some(vec![10, 0, 0, 0, 0xff, 0xff, 0xf0, 0])
        );
        assert_eq!(
            octets(ip_range(&[0; 4], 0)),
            Some(vec![0, 0, 0, 0, 0, 0, 0, 0])
        );
        assert_eq!(
            octets(ip_range(&[0; 4], 32)).map(|o| o[4..].to_vec()),
            Some(vec![0xff; 4])
        );
        assert_eq!(octets(ip_range(&[0; 16], 128)).map(|o| o.len()), Some(32));
        assert_eq!(
            octets(ip_range(&[10, 1, 2, 3], 12)),
            Some(vec![10, 0, 0, 0, 0xff, 0xf0, 0, 0])
        );
        assert_eq!(ip_range(&[0; 4], 33), None);
        assert_eq!(ip_range(&[0; 5], 8), None);
    }

    #[test]
    fn a_non_critical_extension_is_labeled() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10
        //= type=test
        //# Conforming CAs MUST mark this extension as
        //# critical and SHOULD NOT impose name constraints on the x400Address,
        //# ediPartyName, or registeredID name forms.
        let node = NameConstraintsViolation::NotCritical
            .apply(&permitted(GeneralName::dns("a")))
            .expect("applies");
        assert_eq!(ids(&node), ["pki.name-constraints.not-critical"]);
        assert_eq!(
            der(&node),
            [
                0x30, 0x10, 0x06, 0x03, 0x55, 0x1d, 0x1e, 0x04, 0x09, 0x30, 0x07, 0xa0, 0x05, 0x30,
                0x03, 0x82, 0x01, b'a'
            ]
        );
        assert_eq!(facts(&node), 0);
    }

    #[test]
    fn no_subtree_at_all_is_labeled() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10
        //= type=test
        //# Conforming CAs MUST NOT
        //# issue certificates where name constraints is an empty sequence.  That
        //# is, either the permittedSubtrees field or the excludedSubtrees MUST
        //# be present.
        let node = NameConstraints {
            permitted: None,
            excluded: None,
        }
        .value();
        assert_eq!(ids(&node), ["pki.name-constraints.empty"]);
        assert_eq!(der(&node), [0x30, 0x00]);
        assert_eq!(facts(&node), 0);
        // A present list needs a subtree (GeneralSubtrees is SIZE
        // (1..MAX)), whatever the other list holds.
        let node = NameConstraints {
            permitted: Some(Vec::new()),
            excluded: Some(Vec::new()),
        }
        .value();
        assert_eq!(
            ids(&node),
            [
                "pki.name-constraints.empty-subtrees",
                "pki.name-constraints.empty-subtrees"
            ]
        );
        assert_eq!(der(&node), [0x30, 0x04, 0xa0, 0x00, 0xa1, 0x00]);
        assert_eq!(facts(&node), 0);
        let one = vec![GeneralSubtree::new(GeneralName::dns("a"))];
        for (permitted, excluded, at) in [
            (Some(Vec::new()), Some(one.clone()), 0),
            (Some(one.clone()), Some(Vec::new()), 1),
        ] {
            let node = NameConstraints {
                permitted,
                excluded,
            }
            .value();
            let labels = collect_labels(&node);
            assert_eq!(labels.len(), 1);
            assert_eq!(labels[0].1.id, "pki.name-constraints.empty-subtrees");
            assert_eq!(labels[0].0.0, [at]);
        }
        // Either list alone is enough.
        for value in [
            permitted(GeneralName::dns("a")),
            NameConstraints {
                permitted: None,
                excluded: Some(vec![GeneralSubtree::new(GeneralName::dns("a"))]),
            },
        ] {
            assert!(ids(&value.value()).is_empty());
        }
    }

    fn subtree_with(minimum: Option<u64>, maximum: Option<u64>) -> NameConstraints {
        NameConstraints {
            permitted: Some(vec![GeneralSubtree {
                base: GeneralName::dns("a"),
                minimum,
                maximum,
            }]),
            excluded: None,
        }
    }

    #[test]
    fn a_minimum_is_labeled_by_what_it_breaks() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10
        //= type=test
        //# Within this profile, the minimum and maximum fields are not used with
        //# any name forms, thus, the minimum MUST be zero, and maximum MUST be
        //# absent.
        //~ .duvet/specifications/itu/x690.md#11-5
        //~ type=test
        //% The encoding of a set value or sequence value shall not include an encoding for any component value which is equal to its
        //% default value.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10
        //= type=test
        //# However, if an application encounters a critical name
        //# constraints extension that specifies other values for minimum or
        //# maximum for a name form that appears in a subsequent certificate, the
        //# application MUST either process these fields or reject the
        //# certificate.
        let zero = subtree_with(Some(0), None).value();
        assert_eq!(ids(&zero), ["pki.name-constraints.minimum-zero-explicit"]);
        assert_eq!(collect_labels(&zero)[0].1.kind, LabelKind::BerNotDer);
        assert_eq!(
            der(&zero),
            [
                0x30, 0x0a, 0xa0, 0x08, 0x30, 0x06, 0x82, 0x01, b'a', 0x80, 0x01, 0x00
            ]
        );
        let non_zero = subtree_with(Some(3), None).value();
        assert_eq!(ids(&non_zero), ["pki.name-constraints.minimum-non-zero"]);
        assert_eq!(collect_labels(&non_zero)[0].1.kind, LabelKind::ValidDer);
        assert_eq!(
            der(&non_zero),
            [
                0x30, 0x0a, 0xa0, 0x08, 0x30, 0x06, 0x82, 0x01, b'a', 0x80, 0x01, 0x03
            ]
        );
        assert_eq!(facts(&zero), 0);
        assert_eq!(facts(&non_zero), 0);
        assert!(ids(&subtree_with(None, None).value()).is_empty());
    }

    #[test]
    fn a_maximum_is_labeled() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10
        //= type=test
        //# Within this profile, the minimum and maximum fields are not used with
        //# any name forms, thus, the minimum MUST be zero, and maximum MUST be
        //# absent.
        let node = subtree_with(None, Some(5)).value();
        assert_eq!(ids(&node), ["pki.name-constraints.maximum-present"]);
        assert_eq!(
            der(&node),
            [
                0x30, 0x0a, 0xa0, 0x08, 0x30, 0x06, 0x82, 0x01, b'a', 0x81, 0x01, 0x05
            ]
        );
        let both = subtree_with(Some(1), Some(2)).value();
        assert_eq!(
            ids(&both),
            [
                "pki.name-constraints.minimum-non-zero",
                "pki.name-constraints.maximum-present"
            ]
        );
        assert_eq!(facts(&both), 0);
    }

    #[test]
    fn an_ip_constraint_needs_eight_or_32_octets() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10
        //= type=test
        //# For IPv4
        //# addresses, the iPAddress field of GeneralName MUST contain eight (8)
        //# octets, encoded in the style of RFC 4632 (CIDR) to represent an
        //# address range [RFC4632].  For IPv6 addresses, the iPAddress field
        //# MUST contain 32 octets similarly encoded.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10
        //= type=test
        //# The syntax of iPAddress MUST be as described in Section 4.2.1.6 with
        //# the following additions specifically for name constraints.
        for length in [0usize, 4, 7, 9, 16, 31, 33] {
            let node = permitted(GeneralName::Ip(vec![1; length])).value();
            assert_eq!(
                ids(&node),
                ["pki.name-constraints.ip-bad-length"],
                "{length} octets"
            );
            assert_eq!(facts(&node), 0);
        }
        for length in [8usize, 32] {
            let mut octets = vec![0; length];
            octets[length / 2..length / 2 + 1].fill(0xff);
            assert!(ids(&permitted(GeneralName::Ip(octets)).value()).is_empty());
        }
        // Outside a name constraint the lengths are the other way round.
        assert_eq!(
            ids(&GeneralName::Ip(vec![1; 8]).to_node()),
            ["pki.san.ip-bad-length"]
        );
    }

    #[test]
    fn an_ip_constraint_must_be_a_cidr_range() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10
        //= type=test
        //# For IPv4
        //# addresses, the iPAddress field of GeneralName MUST contain eight (8)
        //# octets, encoded in the style of RFC 4632 (CIDR) to represent an
        //# address range [RFC4632].  For IPv6 addresses, the iPAddress field
        //# MUST contain 32 octets similarly encoded.
        let label_of = |octets: Vec<u8>| ids(&permitted(GeneralName::Ip(octets)).value());
        assert!(label_of(vec![10, 0, 0, 0, 255, 0, 0, 0]).is_empty());
        assert!(label_of(vec![0; 8]).is_empty());
        assert!(label_of(vec![255; 8]).is_empty());
        assert_eq!(
            label_of(vec![10, 0, 0, 0, 255, 0, 255, 0]),
            ["pki.name-constraints.ip-mask-non-contiguous"]
        );
        assert_eq!(
            label_of(vec![10, 0, 0, 1, 255, 0, 0, 0]),
            ["pki.name-constraints.ip-host-bits-set"]
        );
        assert_eq!(
            label_of(vec![0, 0, 0, 2, 0x55, 0x55, 0x55, 0x55]),
            [
                "pki.name-constraints.ip-mask-non-contiguous",
                "pki.name-constraints.ip-host-bits-set"
            ]
        );
        // The octets of a longer mask, in the second half.
        let mut v6 = vec![0u8; 32];
        v6[16..24].fill(0xff);
        assert!(label_of(v6.clone()).is_empty());
        v6[20] = 0x7f;
        assert_eq!(
            label_of(v6),
            ["pki.name-constraints.ip-mask-non-contiguous"]
        );
        // A wrong length is only a wrong length.
        assert_eq!(label_of(vec![1; 7]), ["pki.name-constraints.ip-bad-length"]);
        // ip_range always makes a range.
        for prefix in 0..=32 {
            let range = ip_range(&[10, 255, 1, 7], prefix).expect("a range");
            assert!(ids(&permitted(range).value()).is_empty(), "/{prefix}");
        }
    }

    #[test]
    fn a_ber_ca_flag_still_counts_as_a_ca() {
        let ber_true = crate::asn1::boolean_with(true, crate::asn1::BooleanDeviation::NonFfTrue(1))
            .expect("applies");
        let mut tbs = Tbs::new(
            sequence(Vec::new()),
            integer_u64(7),
            sequence(Vec::new()),
            sequence(Vec::new()),
            sequence(Vec::new()),
            sequence(Vec::new()),
        );
        tbs.extensions.push(
            Extension::new(oid::BASIC_CONSTRAINTS, true, sequence(vec![ber_true]))
                .to_node()
                .expect("encodes"),
        );
        tbs.extensions.push(
            permitted(GeneralName::dns("a"))
                .to_extension()
                .to_node()
                .expect("encodes"),
        );
        let mut node = tbs.to_node();
        assert_eq!(
            label_name_constraints_in_end_entity(&mut node),
            Err(ViolationError::NotApplicable)
        );
    }

    fn tbs(basic: Option<BasicConstraints>, constraints: bool) -> Node {
        let mut tbs = Tbs::new(
            sequence(vec![oid_node(&[1, 3, 101, 112])]),
            integer_u64(7),
            sequence(Vec::new()),
            sequence(Vec::new()),
            sequence(Vec::new()),
            sequence(Vec::new()),
        );
        if let Some(basic) = basic {
            tbs.extensions
                .push(basic.to_extension().to_node().expect("encodes"));
        }
        if constraints {
            tbs.extensions.push(
                permitted(GeneralName::dns("a"))
                    .to_extension()
                    .to_node()
                    .expect("encodes"),
            );
        }
        tbs.to_node()
    }

    #[test]
    fn constraints_in_an_end_entity_certificate_are_labeled_on_the_extension() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10
        //= type=test
        //# The name constraints extension, which MUST be used only in a CA
        //# certificate, indicates a name space within which all subject names in
        //# subsequent certificates in a certification path MUST be located.
        for basic in [None, Some(BasicConstraints::end_entity())] {
            let mut node = tbs(basic, true);
            label_name_constraints_in_end_entity(&mut node).expect("applies");
            assert_eq!(ids(&node), ["pki.name-constraints.in-end-entity"]);
            assert_eq!(facts(&node), 0);
            // The label is on the extension SEQUENCE, the last one.
            let labels = collect_labels(&node);
            assert_eq!(
                labels[0].0.0.last().copied(),
                Some(usize::from(basic.is_some()))
            );
        }
    }

    #[test]
    fn a_ca_or_a_missing_extension_leaves_the_certificate_alone() {
        for (basic, constraints) in [
            (Some(BasicConstraints::ca(None)), true),
            (Some(BasicConstraints::ca(Some(2))), true),
            (None, false),
            (Some(BasicConstraints::end_entity()), false),
        ] {
            let mut node = tbs(basic, constraints);
            assert_eq!(
                label_name_constraints_in_end_entity(&mut node),
                Err(ViolationError::NotApplicable)
            );
            assert!(ids(&node).is_empty());
        }
        let mut not_a_tbs = sequence(Vec::new());
        assert_eq!(
            label_name_constraints_in_end_entity(&mut not_a_tbs),
            Err(ViolationError::NotApplicable)
        );
    }

    #[test]
    fn violation_labels_have_their_kind_and_clauses() {
        for (label, kind) in [
            (NOT_CRITICAL, LabelKind::ValidDer),
            (EMPTY, LabelKind::ValidDer),
            (EMPTY_SUBTREES, LabelKind::ValidDer),
            (IP_MASK_NON_CONTIGUOUS, LabelKind::ValidDer),
            (IP_HOST_BITS_SET, LabelKind::ValidDer),
            (MINIMUM_ZERO_EXPLICIT, LabelKind::BerNotDer),
            (MINIMUM_NON_ZERO, LabelKind::ValidDer),
            (MAXIMUM_PRESENT, LabelKind::ValidDer),
            (IP_BAD_LENGTH, LabelKind::ValidDer),
            (IN_END_ENTITY, LabelKind::ValidDer),
        ] {
            assert_eq!(label.kind, kind, "{}", label.id);
            assert_eq!(label.visibility, Visibility::Schema);
            assert!(!label.clause.is_empty());
        }
    }
}
