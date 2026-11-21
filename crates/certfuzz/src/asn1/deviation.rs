// SPDX-License-Identifier: Apache-2.0
//! Shared plumbing of the typed constructors: the error of the `deviate_*`
//! and `deviate_*_as` functions and helpers for building and editing
//! universal-class nodes.

use super::label::Label;
use super::node::{Body, Node};
use super::tag::{Class, Tag};

/// Why a content deviation could not be applied. The node is left unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DeviationError {
    /// The node is not a primitive node of the type the function handles:
    /// for `deviate_*`, a universal node with that type's tag number; for
    /// `deviate_*_as`, a node of any tag class, except that a universal one
    /// must have that type's tag number.
    #[error("node is not of the expected type")]
    WrongType,
    /// The node has the right type but its contents (or the requested
    /// argument) make the deviation meaningless, for example a non-zero
    /// padding request on a BIT STRING without padding bits, or would leave
    /// the contents byte-identical.
    #[error("deviation does not apply to these contents")]
    NotApplicable,
}

/// Universal tag numbers of the types the constructors build (X.680 Table 1).
pub(super) mod number {
    pub const BOOLEAN: u32 = 1;
    pub const INTEGER: u32 = 2;
    pub const BIT_STRING: u32 = 3;
    pub const OCTET_STRING: u32 = 4;
    pub const NULL: u32 = 5;
    pub const OBJECT_IDENTIFIER: u32 = 6;
    pub const ENUMERATED: u32 = 10;
    pub const UTF8_STRING: u32 = 12;
    pub const RELATIVE_OID: u32 = 13;
    pub const SEQUENCE: u32 = 16;
    pub const SET: u32 = 17;
    pub const NUMERIC_STRING: u32 = 18;
    pub const PRINTABLE_STRING: u32 = 19;
    pub const TELETEX_STRING: u32 = 20;
    pub const IA5_STRING: u32 = 22;
    pub const UTC_TIME: u32 = 23;
    pub const GENERALIZED_TIME: u32 = 24;
    pub const VISIBLE_STRING: u32 = 26;
    pub const UNIVERSAL_STRING: u32 = 28;
    pub const BMP_STRING: u32 = 30;
}

pub(super) fn universal(number: u32, constructed: bool) -> Tag {
    Tag {
        class: Class::Universal,
        constructed,
        number,
    }
}

/// A primitive universal node with DER framing.
pub(super) fn primitive(number: u32, contents: Vec<u8>) -> Node {
    Node::new(universal(number, false), Body::Primitive(contents))
}

/// A primitive universal node with DER framing that carries `label`.
pub(super) fn labeled_primitive(number: u32, contents: Vec<u8>, label: Label) -> Node {
    let mut node = primitive(number, contents);
    node.content_labels.push(label);
    node
}

/// The contents of a primitive universal node whose tag number is one of
/// `numbers`.
pub(super) fn contents_of<'a>(node: &'a Node, numbers: &[u32]) -> Result<&'a [u8], DeviationError> {
    match &node.body {
        Body::Primitive(bytes)
            if node.tag.class == Class::Universal && numbers.contains(&node.tag.number) =>
        {
            Ok(bytes)
        }
        _ => Err(DeviationError::WrongType),
    }
}

/// The contents of a primitive node that is either not universal (an
/// implicitly tagged node, whose underlying type the caller names) or a
/// universal node whose tag number is `number`.
pub(super) fn contents_as(node: &Node, number: u32) -> Result<&[u8], DeviationError> {
    match &node.body {
        Body::Primitive(bytes)
            if node.tag.class != Class::Universal || node.tag.number == number =>
        {
            Ok(bytes)
        }
        _ => Err(DeviationError::WrongType),
    }
}

fn unchanged(node: &Node, contents: &[u8]) -> bool {
    matches!(&node.body, Body::Primitive(current) if current == contents)
}

/// Replaces the contents of a primitive node and appends the label. Fails
/// without touching the node if the contents would not change.
pub(super) fn replace_contents(
    node: &mut Node,
    contents: Vec<u8>,
    label: Label,
) -> Result<(), DeviationError> {
    if unchanged(node, &contents) {
        return Err(DeviationError::NotApplicable);
    }
    node.body = Body::Primitive(contents);
    node.content_labels.push(label);
    Ok(())
}

/// Like [`replace_contents`] for a deviation that rewrites the entire
/// contents: the labels recorded for the old contents no longer describe
/// anything, so the new label replaces them.
pub(super) fn rewrite_contents(
    node: &mut Node,
    contents: Vec<u8>,
    label: Label,
) -> Result<(), DeviationError> {
    if unchanged(node, &contents) {
        return Err(DeviationError::NotApplicable);
    }
    node.body = Body::Primitive(contents);
    node.content_labels.clear();
    node.content_labels.push(label);
    Ok(())
}

/// Turns a primitive node into a constructed one made of the given segments
/// and records the label. Labels already on the node stay on it, which is
/// right for labels of the whole string (the reader joins the segments to
/// check it); callers move labels that describe one segment. The node is
/// constructed afterwards, so later deviations fail with `WrongType`.
pub(super) fn segment(node: &mut Node, segments: Vec<Node>, label: Label) {
    node.tag.constructed = true;
    node.body = Body::Constructed(segments);
    node.content_labels.push(label);
}

#[cfg(test)]
pub(super) fn der(node: &Node) -> Vec<u8> {
    super::encode::encode(node, &super::encode::EncodeLimits::default()).expect("encodable")
}
