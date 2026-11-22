// SPDX-License-Identifier: Apache-2.0
//! Reading a built TBSCertificate node: where its fields are, and what its
//! extensions say, for the labels and checks that look at a whole
//! certificate rather than at one value.
//!
//! Owns the positions of the TBSCertificate fields and the decoding of the
//! few extension values those rules need (cA, a path length, the keyUsage
//! bits). Must not contain labels or builders.

use super::alt_name::context;
use super::oid;
use crate::asn1::{Body, Class, Limits, Node, oid as oid_node, parse};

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
    let critical = matches!(
        parts.get(1).map(|p| &p.body),
        Some(Body::Primitive(flag)) if flag == &[0xff] && parts.len() == 3
    );
    Some(critical)
}

/// The first extension with the extnID `arcs` and whether it is critical.
pub(super) fn find_extension<'a>(extensions: &'a [Node], arcs: &[u64]) -> Option<(&'a Node, bool)> {
    extensions
        .iter()
        .find_map(|e| extension_flags(e, arcs).map(|critical| (e, critical)))
}

/// The tree of the DER in the `extnValue` of `extension`.
pub(super) fn value_root(extension: &Node) -> Option<Node> {
    let Body::Constructed(parts) = &extension.body else {
        return None;
    };
    let Body::Primitive(contents) = &parts.last()?.body else {
        return None;
    };
    parse(contents, Limits::default()).ok()?.to_node()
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

/// Whether the basicConstraints extension among `extensions` asserts `cA`.
pub(super) fn ca_asserted(extensions: &[Node]) -> bool {
    find_extension(extensions, oid::BASIC_CONSTRAINTS)
        .and_then(|(e, _)| basic_constraints(e))
        .is_some_and(|(ca, _)| ca)
}

/// The bits of the keyUsage extension among `extensions`, bit `n` of the
/// named bit list being bit `n`, as [`KeyUsage::bits`] numbers them; `None`
/// if there is no keyUsage or it is not a BIT STRING.
///
/// [`KeyUsage::bits`]: super::KeyUsage::bits
pub(super) fn key_usage_bits(extensions: &[Node]) -> Option<u16> {
    let (extension, _) = find_extension(extensions, oid::KEY_USAGE)?;
    let root = value_root(extension)?;
    if !is_universal(&root, 3) {
        return None;
    }
    let Body::Primitive(contents) = &root.body else {
        return None;
    };
    let mut bits = 0u16;
    for n in 0u8..16 {
        let octet = contents.get(1 + usize::from(n / 8)).copied().unwrap_or(0);
        if octet & (0x80 >> (n % 8)) != 0 {
            bits |= 1 << n;
        }
    }
    Some(bits)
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
