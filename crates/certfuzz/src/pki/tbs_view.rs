// SPDX-License-Identifier: Apache-2.0
//! Reading a built TBSCertificate node: where its fields are, and what its
//! extensions say, for the labels and checks that look at a whole
//! certificate rather than at one value.
//!
//! Owns the positions of the TBSCertificate fields and the decoding of the
//! few extension values those rules need (cA, a path length, the keyUsage
//! bits, requireExplicitPolicy, how many names a subjectAltName and
//! subtrees a nameConstraints holds). The decoding reads what BER allows too (a
//! BOOLEAN that is any non-zero octet, a constructed OCTET STRING or BIT
//! STRING, a BIT STRING with unused bits), and a value that cannot be
//! decoded is [`Decoded::Unreadable`], not absent: a rule that needs it is
//! skipped. Must not contain labels or builders.

use super::alt_name::context;
use super::oid;
use std::collections::BTreeSet;

use crate::asn1::{
    Body, Class, EncodeLimits, Label, Limits, Node, Path, StringKind, Tag, UniversalKind,
    decode_integer, encode, node_at, oid as oid_node, parse,
};

/// The index of the subject and the `[3]` extensions wrapper among the
/// children of the TBSCertificate SEQUENCE `tbs`; the wrapper only if there
/// are extensions.
pub(super) struct Fields {
    pub(super) subject: usize,
    pub(super) extensions: Option<usize>,
}

/// The positions of the fields of a built TBSCertificate, which has the
/// `[0]` version unless it is v1.
pub(super) fn fields(tbs: &Node) -> Option<Fields> {
    let Body::Constructed(children) = &tbs.body else {
        return None;
    };
    let versioned = children.first().is_some_and(|c| c.tag == context(0, true));
    let subject = usize::from(versioned) + 4;
    children.get(subject)?;
    Some(Fields {
        subject,
        extensions: children.iter().rposition(|c| c.tag == context(3, true)),
    })
}

/// The extension SEQUENCEs of a built TBSCertificate.
pub(super) fn extension_list(tbs: &Node) -> Option<&[Node]> {
    let wrapper = fields(tbs)?.extensions;
    let Body::Constructed(children) = &tbs.body else {
        return None;
    };
    let Body::Constructed(list) = &children.get(wrapper?)?.body else {
        return None;
    };
    let Body::Constructed(extensions) = &list.first()?.body else {
        return None;
    };
    Some(extensions)
}

/// The mutable extension SEQUENCEs of a built TBSCertificate.
pub(super) fn extensions_mut(tbs: &mut Node) -> Option<&mut Vec<Node>> {
    let wrapper = fields(tbs)?.extensions?;
    let Body::Constructed(children) = &mut tbs.body else {
        return None;
    };
    let Body::Constructed(list) = &mut children.get_mut(wrapper)?.body else {
        return None;
    };
    let Body::Constructed(extensions) = &mut list.first_mut()?.body else {
        return None;
    };
    Some(extensions)
}

/// The encoding of `node` under the default limits, `None` when it cannot
/// be encoded; for comparing nodes by their bytes.
pub(super) fn der(node: &Node) -> Option<Vec<u8>> {
    encode(node, &EncodeLimits::default()).ok()
}

/// Whether the SEQUENCE child `index` of `tbs` (a Name) has no RDN.
pub(super) fn name_is_empty(tbs: &Node, index: usize) -> bool {
    matches!(
        &tbs.body,
        Body::Constructed(children)
            if matches!(
                children.get(index).map(|n| &n.body),
                Some(Body::Constructed(rdns)) if rdns.is_empty()
            )
    )
}

/// Whether `extension` has the extnID `arcs`, and its `critical` flag.
pub(super) fn extension_flags(extension: &Node, arcs: &[u64]) -> Option<bool> {
    let Body::Constructed(parts) = &extension.body else {
        return None;
    };
    let want = oid_node(arcs);
    let (Body::Primitive(want), Body::Primitive(have)) = (&want.body, &parts.first()?.body) else {
        return None;
    };
    if want != have {
        return None;
    }
    // BER: any non-zero octet is TRUE.
    let critical = parts.len() == 3
        && matches!(
            parts.get(1).map(|p| &p.body),
            Some(Body::Primitive(flag)) if flag.iter().any(|&b| b != 0)
        );
    Some(critical)
}

/// The first extension with the extnID `arcs` and whether it is critical.
pub(super) fn find_extension<'a>(extensions: &'a [Node], arcs: &[u64]) -> Option<(&'a Node, bool)> {
    extensions
        .iter()
        .find_map(|e| extension_flags(e, arcs).map(|critical| (e, critical)))
}

/// The extnIDs of the four policy extensions, which a validator that does
/// not process them refuses when one is critical (RFC 5280 4.2).
const POLICY_EXTENSIONS: [oid::Arcs; 4] = [
    oid::CERTIFICATE_POLICIES,
    oid::POLICY_MAPPINGS,
    oid::POLICY_CONSTRAINTS,
    oid::INHIBIT_ANY_POLICY,
];

/// Whether the certificate `der` marks certificatePolicies, policyMappings,
/// policyConstraints or inhibitAnyPolicy critical, which a target that
/// processes none of them refuses (RFC 5280 4.2). Read from the bytes, so
/// it holds for a case made again by a replay or a shrinker. A certificate
/// the reader of [`crate::asn1`] cannot read, or whose extensions it cannot
/// find, has none: the bytes decide for the targets, not this reader.
pub fn has_critical_policy_extension(der: &[u8]) -> bool {
    let Some(tree) = parse(der, Limits::default())
        .ok()
        .and_then(|parsed| parsed.to_node())
    else {
        return false;
    };
    let Body::Constructed(parts) = &tree.body else {
        return false;
    };
    let Some(extensions) = parts.first().and_then(extension_list) else {
        return false;
    };
    POLICY_EXTENSIONS.into_iter().any(|arcs| {
        extensions
            .iter()
            .any(|e| extension_flags(e, arcs).is_some() && marked_critical(e))
    })
}

/// The extensions whose value RFC 5280 4.2 requires every application to
/// recognise: keyUsage, certificatePolicies, subjectAltName, basicConstraints,
/// nameConstraints, policyConstraints, extKeyUsage and inhibitAnyPolicy. A
/// malformed value of any other extension may never be decoded by a target.
const REQUIRED_EXTENSIONS: [oid::Arcs; 8] = [
    oid::KEY_USAGE,
    oid::CERTIFICATE_POLICIES,
    oid::SUBJECT_ALT_NAME,
    oid::BASIC_CONSTRAINTS,
    oid::NAME_CONSTRAINTS,
    oid::POLICY_CONSTRAINTS,
    oid::EXT_KEY_USAGE,
    oid::INHIBIT_ANY_POLICY,
];

/// The ids of those of `labels` that sit on the extnValue of an extension
/// that a target may never decode: not one RFC 5280 4.2 requires to be
/// recognised and not marked critical, which a target that cannot process it
/// must refuse (RFC 5280 4.2). The extension is found in the certificate
/// `der` as the SEQUENCE, beginning with an OBJECT IDENTIFIER, whose last
/// element is the OCTET STRING the label's path ends at. Read from the
/// bytes, as a label does not say which extension it is in. A certificate
/// the reader of [`crate::asn1`] cannot read, and an extension whose
/// critical flag is not a BOOLEAN, have none, which keeps the rows strict.
#[must_use]
pub fn labels_in_optional_extension_values(
    der: &[u8],
    labels: &[(Path, Label)],
) -> BTreeSet<&'static str> {
    let Some(root) = parse(der, Limits::default())
        .ok()
        .and_then(|parsed| parsed.to_node())
    else {
        return BTreeSet::new();
    };
    let mut ids = BTreeSet::new();
    for (path, label) in labels {
        let Some((last, parent)) = path.0.split_last() else {
            continue;
        };
        let Some(extension) = node_at(&root, &Path(parent.to_vec())) else {
            continue;
        };
        let Body::Constructed(parts) = &extension.body else {
            continue;
        };
        let is_value = parts.len().checked_sub(1) == Some(*last)
            && parts.get(*last).is_some_and(|v| is_primitive(v, 4))
            && parts.first().is_some_and(|id| is_primitive(id, 6))
            && not_critical(parts);
        if is_value
            && !REQUIRED_EXTENSIONS
                .iter()
                .any(|arcs| extension_flags(extension, arcs).is_some())
        {
            ids.insert(label.id);
        }
    }
    ids
}

/// Whether `node` is a primitive universal element of tag `number`.
fn is_primitive(node: &Node, number: u32) -> bool {
    node.tag.class == Class::Universal
        && node.tag.number == number
        && !node.tag.constructed
        && matches!(node.body, Body::Primitive(_))
}

/// Whether the parts of an Extension say that it is not critical: no
/// critical element, or a BOOLEAN of only zero octets. Anything else, a
/// critical BOOLEAN or an element that is no BOOLEAN, is not.
fn not_critical(parts: &[Node]) -> bool {
    match parts {
        [_, _] => true,
        [_, flag, _] => {
            is_primitive(flag, 1)
                && matches!(&flag.body, Body::Primitive(v) if !v.is_empty() && v.iter().all(|&b| b == 0))
        }
        _ => false,
    }
}

/// Whether `extension` is `{extnID, BOOLEAN true, extnValue}`. Unlike
/// [`extension_flags`] it checks that the second element is a BOOLEAN: a
/// target refuses an extension whose second element is something else for
/// its encoding, not for being critical, so that reject is not excused.
fn marked_critical(extension: &Node) -> bool {
    let Body::Constructed(parts) = &extension.body else {
        return false;
    };
    let boolean = Tag {
        class: Class::Universal,
        constructed: false,
        number: 1,
    };
    parts.len() == 3
        && parts.get(1).is_some_and(|flag| {
            flag.tag == boolean
                && matches!(&flag.body, Body::Primitive(v) if v.iter().any(|&b| b != 0))
        })
}

/// What a reader makes of a value that may be absent or not decodable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Decoded<T> {
    /// The extension is not there.
    Absent,
    /// The extension is there but its value cannot be decoded, so no rule
    /// that needs it can be decided.
    Unreadable,
    /// The value.
    Value(T),
}

/// The octets of the extnValue of `extension`, joined if its OCTET STRING
/// is constructed (BER).
fn extn_value(extension: &Node) -> Option<Vec<u8>> {
    let Body::Constructed(parts) = &extension.body else {
        return None;
    };
    let value = parts.last()?;
    if value.tag.class != Class::Universal || value.tag.number != 4 {
        return None;
    }
    let segments = value.segments(UniversalKind::String(StringKind::OctetString));
    Some(segments.flatten().copied().collect())
}

/// The tree of the DER in the `extnValue` of `extension`.
pub(super) fn value_root(extension: &Node) -> Option<Node> {
    parse(&extn_value(extension)?, Limits::default())
        .ok()?
        .to_node()
}

/// The policyIdentifier of each PolicyInformation of the
/// certificatePolicies among `extensions`, as OID contents octets, in
/// order; empty without the extension or if its value cannot be read.
/// Reachability reads it from certificates the generator built, which are
/// canonical, so an unreadable value does not come up there; it would read
/// as no policy, which stops an explicit policy rather than meeting one.
pub(super) fn policy_ids(extensions: &[Node]) -> Vec<Vec<u8>> {
    let Some(root) = find_extension(extensions, oid::CERTIFICATE_POLICIES)
        .and_then(|(extension, _)| value_root(extension))
    else {
        return Vec::new();
    };
    let Body::Constructed(infos) = &root.body else {
        return Vec::new();
    };
    infos
        .iter()
        .filter_map(|info| match &info.body {
            Body::Constructed(parts) => match &parts.first()?.body {
                Body::Primitive(id) => Some(id.clone()),
                _ => None,
            },
            _ => None,
        })
        .collect()
}

/// The octets of a string value, of any tag (an implicitly tagged name,
/// say): the contents of a primitive node, or the joined segments of a
/// constructed one (BER). `None` if they cannot be read, so a rule that
/// needs them is skipped: a node that was not parsed as a value, or a
/// primitive one whose contents are not a value.
pub(super) fn string_octets(node: &Node) -> Option<Vec<u8>> {
    let mut segments = node.segments(UniversalKind::String(StringKind::OctetString));
    match &node.body {
        Body::Raw(_) => None,
        Body::Primitive(_) => segments.next().map(<[u8]>::to_vec),
        Body::Constructed(_) => Some(segments.flatten().copied().collect()),
    }
}

fn is_universal(node: &Node, number: u32) -> bool {
    node.tag.class == Class::Universal && !node.tag.constructed && node.tag.number == number
}

/// What a basicConstraints extension asserts: `cA` and whether a
/// `pathLenConstraint` is present. The value is decoded, so BER forms of
/// the BOOLEAN (any non-zero octet is TRUE) read as TRUE; `None` if the
/// value is not a SEQUENCE.
pub(super) fn basic_constraints(extension: &Node) -> Option<(bool, bool)> {
    let root = value_root(extension)?;
    let Body::Constructed(children) = &root.body else {
        return None;
    };
    let ca = children.first().is_some_and(|first| {
        is_universal(first, 1)
            && matches!(&first.body, Body::Primitive(c) if c.iter().any(|&b| b != 0))
    });
    let path_len = children.iter().any(|child| is_universal(child, 2));
    Some((ca, path_len))
}

/// The `pathLenConstraint` of the basicConstraints extension among
/// `extensions`: `None` without the extension, without the field, or if it
/// cannot be decoded as a non-negative INTEGER that fits in a `u64`.
pub(super) fn path_len_constraint(extensions: &[Node]) -> Option<u64> {
    let (extension, _) = find_extension(extensions, oid::BASIC_CONSTRAINTS)?;
    let root = value_root(extension)?;
    let Body::Constructed(children) = &root.body else {
        return None;
    };
    let field = children.iter().find(|child| is_universal(child, 2))?;
    let Body::Primitive(contents) = &field.body else {
        return None;
    };
    u64::try_from(decode_integer(contents).value?).ok()
}

/// Whether the basicConstraints extension among `extensions` asserts `cA`:
/// `Some(false)` without the extension, `None` if its value cannot be
/// decoded.
pub(super) fn ca_asserted(extensions: &[Node]) -> Option<bool> {
    match find_extension(extensions, oid::BASIC_CONSTRAINTS) {
        None => Some(false),
        Some((extension, _)) => basic_constraints(extension).map(|(ca, _)| ca),
    }
}

/// The bits of the keyUsage extension among `extensions`, bit `n` of the
/// named bit list being bit `n`, as [`KeyUsage::bits`] numbers them. A bit
/// beyond the length of the BIT STRING (its unused bits are not part of
/// the value) is clear. The BIT STRING may be constructed.
///
/// [`KeyUsage::bits`]: super::KeyUsage::bits
pub(super) fn key_usage(extensions: &[Node]) -> Decoded<u16> {
    let Some((extension, _)) = find_extension(extensions, oid::KEY_USAGE) else {
        return Decoded::Absent;
    };
    let Some(root) = value_root(extension) else {
        return Decoded::Unreadable;
    };
    let Some((octets, unused)) = bit_string_octets(&root) else {
        return Decoded::Unreadable;
    };
    let length = octets.len() * 8 - usize::from(unused);
    let mut bits = 0u16;
    for n in 0u8..16 {
        let octet = octets.get(usize::from(n / 8)).copied().unwrap_or(0);
        if usize::from(n) < length && octet & (0x80 >> (n % 8)) != 0 {
            bits |= 1 << n;
        }
    }
    Decoded::Value(bits)
}

/// The octets of a BIT STRING node, joined if it is constructed, and the
/// number of unused bits of the last; `None` if it is not a BIT STRING,
/// its header does not match its body (a primitive body under a
/// constructed bit or an indefinite length), or its segments are not well
/// formed (an unused-bits octet of 8 or more, one before the last segment,
/// or one on an empty segment).
fn bit_string_octets(node: &Node) -> Option<(Vec<u8>, u8)> {
    if node.tag.class != Class::Universal || node.tag.number != 3 {
        return None;
    }
    let mut segments = node.segments(UniversalKind::BitString).peekable();
    // Such a primitive body yields no segment, which would otherwise read as
    // an empty BIT STRING.
    if segments.peek().is_none() && !matches!(node.body, Body::Constructed(_)) {
        return None;
    }
    let mut octets = Vec::new();
    let mut unused = 0;
    while let Some(segment) = segments.next() {
        let (&count, rest) = segment.split_first()?;
        if count > 7 || (rest.is_empty() && count != 0) || (unused != 0 && !rest.is_empty()) {
            return None;
        }
        // Only the last segment may have unused bits.
        if segments.peek().is_some() && count != 0 {
            return None;
        }
        unused = count;
        octets.extend_from_slice(rest);
    }
    Some((octets, unused))
}

/// Whether the version of the built TBSCertificate `tbs` is v3: a `[0]`
/// holding the INTEGER 2. Extensions are a v3 field (RFC 5280 4.1.2.1), so
/// the rules about which extensions a certificate has apply to v3
/// certificates.
pub(super) fn is_v3(tbs: &Node) -> bool {
    let Body::Constructed(children) = &tbs.body else {
        return false;
    };
    let Some(Body::Constructed(version)) = children
        .first()
        .filter(|c| c.tag == context(0, true))
        .map(|c| &c.body)
    else {
        return false;
    };
    version
        .first()
        .is_some_and(|n| is_universal(n, 2) && matches!(&n.body, Body::Primitive(c) if c == &[2]))
}

impl super::Edge {
    /// Whether the certificate has a subjectKeyIdentifier extension.
    pub fn has_subject_key_identifier(&self) -> bool {
        find_extension(&self.parts.tbs.extensions, oid::SUBJECT_KEY_IDENTIFIER).is_some()
    }

    /// The number of GeneralNames in the certificate's subjectAltName
    /// (RFC 5280 4.2.1.6): 0 without the extension, `None` if its value
    /// cannot be read.
    pub fn subject_alt_name_count(&self) -> Option<usize> {
        let Some((extension, _)) =
            find_extension(&self.parts.tbs.extensions, oid::SUBJECT_ALT_NAME)
        else {
            return Some(0);
        };
        match &value_root(extension)?.body {
            Body::Constructed(names) => Some(names.len()),
            _ => None,
        }
    }

    /// The number of GeneralSubtrees in the permittedSubtrees and the
    /// excludedSubtrees of the certificate's nameConstraints (RFC 5280
    /// 4.2.1.10): 0 without the extension, `None` if its value cannot be
    /// read.
    pub fn name_constraint_subtree_count(&self) -> Option<usize> {
        let Some((extension, _)) =
            find_extension(&self.parts.tbs.extensions, oid::NAME_CONSTRAINTS)
        else {
            return Some(0);
        };
        let root = value_root(extension)?;
        let Body::Constructed(fields) = &root.body else {
            return None;
        };
        fields.iter().try_fold(0, |count, field| match &field.body {
            Body::Constructed(subtrees)
                if field.tag == context(0, true) || field.tag == context(1, true) =>
            {
                Some(count + subtrees.len())
            }
            _ => None,
        })
    }

    /// The requireExplicitPolicy SkipCerts of the certificate's
    /// policyConstraints (RFC 5280 4.2.1.11), `None` without the
    /// extension, without the field or if it cannot be read.
    pub fn require_explicit_policy(&self) -> Option<u64> {
        let (extension, _) = find_extension(&self.parts.tbs.extensions, oid::POLICY_CONSTRAINTS)?;
        let root = value_root(extension)?;
        let Body::Constructed(fields) = &root.body else {
            return None;
        };
        let field = fields.iter().find(|f| f.tag == context(0, false))?;
        let Body::Primitive(octets) = &field.body else {
            return None;
        };
        if octets.is_empty() || octets.len() > 9 || octets[0] & 0x80 != 0 {
            return None;
        }
        let mut value: u64 = 0;
        for &octet in octets {
            value = value.checked_mul(256)?.checked_add(u64::from(octet))?;
        }
        Some(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pki::{CertificatePolicies, PolicyInformation};

    fn extension_bytes(id: u8) -> Vec<u8> {
        vec![
            0x30, 0x0c, 0x30, 0x0a, 0x06, 0x03, 0x55, 0x1d, id, 0x04, 0x03, 0xaa, 0xbb, 0xcc,
        ]
    }

    fn label_at(path: &[usize]) -> (Path, Label) {
        (Path(path.to_vec()), crate::pki::catalog()[0].label)
    }

    #[test]
    fn a_label_on_the_value_of_an_extension_is_in_an_optional_one_unless_required() {
        // The label of a value is on its extnValue, here at [0, 1].
        let labels = [label_at(&[0, 1])];
        for (id, required) in [
            (0x23, false),
            (0x0e, false),
            (0x1f, false),
            (0x0f, true),
            (0x11, true),
            (0x13, true),
            (0x1e, true),
            (0x20, true),
            (0x24, true),
            (0x25, true),
            (0x36, true),
        ] {
            let found = labels_in_optional_extension_values(&extension_bytes(id), &labels);
            assert_eq!(found.is_empty(), required, "extnID 2.5.29.{id}");
        }
    }

    #[test]
    fn a_label_elsewhere_or_in_bytes_that_cannot_be_read_is_not_in_an_optional_extension() {
        let der = extension_bytes(0x23);
        for path in [&[][..], &[0][..], &[0, 0][..], &[1][..], &[0, 1, 0][..]] {
            let found = labels_in_optional_extension_values(&der, &[label_at(path)]);
            assert!(found.is_empty(), "{path:?}");
        }
        let found = labels_in_optional_extension_values(&der[..5], &[label_at(&[0, 1])]);
        assert!(found.is_empty());
    }

    #[test]
    fn a_critical_optional_extension_or_an_unreadable_flag_is_not_relaxed() {
        let tail = [0x04, 0x03, 0xaa, 0xbb, 0xcc];
        let with = |flag: &[u8]| {
            let mut ext = vec![0x06, 0x03, 0x55, 0x1d, 0x23];
            ext.extend_from_slice(flag);
            ext.extend_from_slice(&tail);
            let mut der = vec![0x30, u8::try_from(ext.len() + 2).unwrap(), 0x30];
            der.push(u8::try_from(ext.len()).unwrap());
            der.extend(ext);
            der
        };
        let labels = [label_at(&[0, 2])];
        let found = |flag: &[u8]| labels_in_optional_extension_values(&with(flag), &labels);
        assert!(found(&[0x01, 0x01, 0xff]).is_empty(), "critical");
        assert!(found(&[0x01, 0x01, 0x01]).is_empty(), "BER critical");
        assert!(found(&[0x02, 0x01, 0x00]).is_empty(), "not a BOOLEAN");
        assert!(found(&[0x01, 0x00]).is_empty(), "empty BOOLEAN");
        assert!(!found(&[0x01, 0x01, 0x00]).is_empty(), "explicit FALSE");
    }

    #[test]
    fn a_path_index_past_the_end_is_not_a_value() {
        let der = extension_bytes(0x23);
        let found = labels_in_optional_extension_values(&der, &[label_at(&[0, usize::MAX])]);
        assert!(found.is_empty());
        let found = labels_in_optional_extension_values(&der, &[label_at(&[usize::MAX])]);
        assert!(found.is_empty());
    }

    #[cfg(feature = "ed25519")]
    #[test]
    fn the_labels_of_generated_extn_value_cases_are_found_in_their_extension() {
        use crate::engine::{Budget, TestCase};
        use crate::pki::{KeyKind, KeyPool, Profile, Rfc5280, Violations};
        let pool = KeyPool::new(1);
        let profile = Rfc5280::new(KeyKind::Ed25519).with_violations(Violations::Random);
        let (mut optional, mut required) = (0, 0);
        for seed in 0..1500 {
            let Ok(case) = profile.generate(&mut TestCase::random(seed, Budget::default()), &pool)
            else {
                continue;
            };
            if case.violation != Some("extn-value") {
                continue;
            }
            if labels_in_optional_extension_values(&case.der, &case.labels).is_empty() {
                required += 1;
            } else {
                optional += 1;
            }
        }
        assert!(optional > 0 && required > 0, "{optional} {required}");
    }

    #[test]
    fn a_primitive_key_usage_under_a_constructed_bit_is_unreadable() {
        // keyUsage, critical, whose BIT STRING 03 03 07 08 80 has the
        // constructed bit set (0x23), as asn1.constructed-bit.mismatch does.
        let der = [
            0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x05, 0x23, 0x03,
            0x07, 0x08, 0x80,
        ];
        let extension = parse(&der, Limits::default())
            .ok()
            .and_then(|p| p.to_node())
            .expect("parses");
        assert!(matches!(
            key_usage(std::slice::from_ref(&extension)),
            Decoded::Unreadable
        ));
        let mut fixed = der;
        fixed[12] = 0x03;
        let extension = parse(&fixed, Limits::default())
            .ok()
            .and_then(|p| p.to_node())
            .expect("parses");
        assert!(matches!(
            key_usage(std::slice::from_ref(&extension)),
            Decoded::Value(0x0110)
        ));
    }

    #[cfg(feature = "ed25519")]
    #[test]
    fn require_explicit_policy_is_read_from_policy_constraints() {
        use crate::asn1::{implicit, integer_u64, sequence};
        use crate::engine::{Budget, TestCase};
        use crate::pki::{ChainProfile, Extension, KeyKind, KeyPool};
        let case = ChainProfile::new(vec![KeyKind::Ed25519])
            .expect("kinds")
            .generate(
                &mut TestCase::random(0, Budget::default()),
                &KeyPool::new(1),
            )
            .expect("generates");
        let plain = case.graph.edges[case.graph.leaf].clone();
        assert_eq!(plain.require_explicit_policy(), None);
        let with = |fields: Vec<Node>| {
            let mut edge = plain.clone();
            let value = sequence(fields);
            let extension = Extension::new(oid::POLICY_CONSTRAINTS, true, value);
            edge.parts
                .tbs
                .extensions
                .push(extension.to_node().expect("encodes"));
            edge.require_explicit_policy()
        };
        for skip in [0, 3, 300, u64::MAX] {
            let field = implicit(context(0, false), integer_u64(skip));
            assert_eq!(with(vec![field]), Some(skip), "{skip}");
        }
        // inhibitPolicyMapping alone.
        assert_eq!(
            with(vec![implicit(context(1, false), integer_u64(0))]),
            None
        );
    }

    #[cfg(feature = "ed25519")]
    #[test]
    fn a_subject_key_identifier_is_found_among_the_extensions() {
        use crate::engine::{Budget, TestCase};
        use crate::pki::{ChainProfile, KeyKind, KeyPool};
        let case = ChainProfile::new(vec![KeyKind::Ed25519])
            .expect("kinds")
            .generate(
                &mut TestCase::random(0, Budget::default()),
                &KeyPool::new(1),
            )
            .expect("generates");
        let mut edge = case.graph.edges[case.graph.leaf].clone();
        assert!(edge.has_subject_key_identifier());
        edge.parts
            .tbs
            .extensions
            .retain(|e| extension_flags(e, oid::SUBJECT_KEY_IDENTIFIER).is_none());
        assert!(!edge.has_subject_key_identifier());
    }

    #[cfg(feature = "ed25519")]
    #[test]
    fn names_and_subtrees_are_counted_and_zero_without_the_extension() {
        use crate::engine::{Budget, TestCase};
        use crate::pki::{
            ChainProfile, GeneralName, GeneralSubtree, KeyKind, KeyPool, NameConstraints,
        };
        let case = ChainProfile::new(vec![KeyKind::Ed25519])
            .expect("kinds")
            .generate(
                &mut TestCase::random(0, Budget::default()),
                &KeyPool::new(1),
            )
            .expect("generates");
        let mut edge = case.graph.edges[case.graph.leaf].clone();
        assert_eq!(
            edge.subject_alt_name_count(),
            Some(case.graph.leaf_names.len() + usize::from(case.graph.leaf_uri.is_some()))
        );
        assert_eq!(edge.name_constraint_subtree_count(), Some(0));
        let subtree = |name| GeneralSubtree::new(GeneralName::dns(name));
        let constraints = NameConstraints {
            permitted: Some(vec![subtree("a.example")]),
            excluded: Some(vec![subtree("b.example"), subtree("c.example")]),
        };
        edge.parts
            .tbs
            .extensions
            .push(constraints.to_extension().to_node().expect("encodes"));
        assert_eq!(edge.name_constraint_subtree_count(), Some(3));
        edge.parts
            .tbs
            .extensions
            .retain(|e| extension_flags(e, oid::SUBJECT_ALT_NAME).is_none());
        assert_eq!(edge.subject_alt_name_count(), Some(0));
    }

    #[test]
    fn policy_ids_are_read_in_order_and_absent_without_the_extension() {
        let policies = CertificatePolicies {
            policies: vec![
                PolicyInformation::new(&[2, 23, 140, 1, 2, 1]),
                PolicyInformation::new(oid::ANY_POLICY),
            ],
        };
        let node = policies.to_extension().to_node().expect("encodes");
        assert_eq!(
            policy_ids(&[node]),
            [
                vec![0x67, 0x81, 0x0c, 0x01, 0x02, 0x01],
                vec![0x55, 0x1d, 0x20, 0x00]
            ]
        );
        assert!(policy_ids(&[]).is_empty());
    }

    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        assert!(content.len() < 0x80);
        let mut out = vec![tag, u8::try_from(content.len()).expect("short")];
        out.extend_from_slice(content);
        out
    }

    /// A certificate shell with the extensions `(extnID content, critical
    /// flag octet)`; the flag is left out when it is `None`.
    fn certificate(extensions: &[(&[u8], Option<u8>)]) -> Vec<u8> {
        let raw: Vec<Vec<u8>> = extensions
            .iter()
            .map(|(id, critical)| {
                let mut parts = tlv(0x06, id);
                if let Some(flag) = critical {
                    parts.extend(tlv(0x01, &[*flag]));
                }
                parts.extend(tlv(0x04, &tlv(0x30, &[])));
                tlv(0x30, &parts)
            })
            .collect();
        certificate_of(&raw)
    }

    /// A certificate shell with these encoded Extension SEQUENCEs.
    fn certificate_of(extensions: &[Vec<u8>]) -> Vec<u8> {
        let list: Vec<u8> = extensions.concat();
        let mut tbs = tlv(0xa0, &tlv(0x02, &[2]));
        tbs.extend(tlv(0x02, &[1]));
        for _ in 0..5 {
            tbs.extend(tlv(0x30, &[]));
        }
        tbs.extend(tlv(0xa3, &tlv(0x30, &list)));
        let mut cert = tlv(0x30, &tbs);
        cert.extend(tlv(0x30, &[]));
        cert.extend(tlv(0x03, &[0]));
        tlv(0x30, &cert)
    }

    const POLICY_IDS: [&[u8]; 4] = [
        &[0x55, 0x1d, 0x20],
        &[0x55, 0x1d, 0x21],
        &[0x55, 0x1d, 0x24],
        &[0x55, 0x1d, 0x36],
    ];
    const SUBJECT_KEY_IDENTIFIER: &[u8] = &[0x55, 0x1d, 0x0e];

    #[test]
    fn each_of_the_four_policy_extensions_is_found_when_critical() {
        for id in POLICY_IDS {
            let der = certificate(&[(SUBJECT_KEY_IDENTIFIER, Some(0)), (id, Some(0xff))]);
            assert!(has_critical_policy_extension(&der), "{id:02x?}");
            // BER reads any non-zero octet as TRUE.
            let der = certificate(&[(id, Some(0x01))]);
            assert!(has_critical_policy_extension(&der), "{id:02x?}");
        }
    }

    #[test]
    fn a_policy_extension_that_is_not_critical_is_not_found() {
        for id in POLICY_IDS {
            for critical in [None, Some(0x00)] {
                let der = certificate(&[(id, critical)]);
                assert!(!has_critical_policy_extension(&der), "{id:02x?}");
            }
        }
    }

    /// The second element must be a BOOLEAN: a target refuses the other
    /// forms for their encoding, which a critical flag does not excuse.
    #[test]
    fn a_second_element_that_is_not_a_boolean_is_not_a_critical_flag() {
        let value = tlv(0x04, &tlv(0x30, &[]));
        for id in POLICY_IDS {
            let oid = tlv(0x06, id);
            let forms = [
                // {OID, OCTET STRING, NULL}: a trailing element.
                [oid.clone(), value.clone(), tlv(0x05, &[])].concat(),
                // {OID, INTEGER 0xff, OCTET STRING}.
                [oid.clone(), tlv(0x02, &[0xff]), value.clone()].concat(),
                // {OID, constructed BOOLEAN, OCTET STRING}.
                [oid.clone(), tlv(0x21, &[0xff]), value.clone()].concat(),
                // {OID, [1] 0xff, OCTET STRING}.
                [oid.clone(), tlv(0x81, &[0xff]), value.clone()].concat(),
            ];
            for form in forms {
                let der = certificate_of(&[tlv(0x30, &form)]);
                assert!(
                    !has_critical_policy_extension(&der),
                    "{id:02x?} {form:02x?}"
                );
            }
            let genuine = [oid, tlv(0x01, &[0xff]), value.clone()].concat();
            assert!(has_critical_policy_extension(&certificate_of(&[tlv(
                0x30, &genuine
            )])));
        }
    }

    #[test]
    fn another_critical_extension_is_not_found() {
        let der = certificate(&[
            (SUBJECT_KEY_IDENTIFIER, Some(0xff)),
            // basicConstraints, keyUsage, an unassigned id next to the
            // policy ones (2.5.29.35 is the AKI).
            (&[0x55, 0x1d, 0x13], Some(0xff)),
            (&[0x55, 0x1d, 0x0f], Some(0xff)),
            (&[0x55, 0x1d, 0x23], Some(0xff)),
        ]);
        assert!(!has_critical_policy_extension(&der));
        assert!(!has_critical_policy_extension(&certificate(&[])));
    }

    #[test]
    fn a_certificate_the_reader_cannot_read_has_no_critical_policy_extension() {
        let der = certificate(&[(POLICY_IDS[0], Some(0xff))]);
        assert!(has_critical_policy_extension(&der));
        assert!(!has_critical_policy_extension(&der[..der.len() - 1]));
        assert!(!has_critical_policy_extension(b"not a certificate"));
        assert!(!has_critical_policy_extension(&[]));
    }
}
