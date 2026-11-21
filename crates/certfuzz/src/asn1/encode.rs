// SPDX-License-Identifier: Apache-2.0
//! The tree encoder: two iterative passes, no recursion.
//!
//! The size pass visits the tree depth first and records, for every node in
//! pre-order, how long its encoding is; the write pass then emits into a
//! buffer reserved up front. Neither pass keeps per-level state on the call
//! stack, so deliberately deep trees are safe.

use super::node::{Body, Node};

/// Resource bounds for [`encode`] and [`encode_into`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncodeLimits {
    /// Largest number of octets one call may append. The check applies to
    /// every node's encoding as well as the whole tree.
    pub max_output: usize,
}

impl Default for EncodeLimits {
    /// 64 MiB: orders of magnitude above any real certificate and above the
    /// multi-megabyte trees that resource-exhaustion cases build, yet finite
    /// so a runaway generator cannot exhaust memory.
    fn default() -> Self {
        EncodeLimits {
            max_output: 64 * 1024 * 1024,
        }
    }
}

/// Why encoding failed. Encoding never fails because a tree is not valid
/// ASN.1, only because of resources.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum EncodeError {
    /// A size does not fit in `usize` (or a length in `u64`).
    #[error("encoded size overflows")]
    SizeOverflow,
    /// The output would exceed [`EncodeLimits::max_output`].
    #[error("encoded size exceeds the limit of {limit} octets")]
    OutputTooLarge {
        /// The limit that was exceeded.
        limit: usize,
    },
    /// The output buffer could not be allocated.
    #[error("cannot allocate the output buffer")]
    Allocation,
}

/// Encodes `root` into a new buffer.
pub fn encode(root: &Node, limits: &EncodeLimits) -> Result<Vec<u8>, EncodeError> {
    let mut out = Vec::new();
    encode_into(root, limits, &mut out)?;
    Ok(out)
}

/// Appends the encoding of `root` to `out`. On error `out` is unchanged.
pub fn encode_into(
    root: &Node,
    limits: &EncodeLimits,
    out: &mut Vec<u8>,
) -> Result<(), EncodeError> {
    let metas = measure(root, limits)?;
    let total = metas.first().map_or(0, |m| m.total);
    out.try_reserve_exact(total)
        .map_err(|_| EncodeError::Allocation)?;
    write_subtree(root, 0, &metas, out);
    Ok(())
}

/// Sizes of one node, stored in pre-order.
#[derive(Clone, Copy, Debug, Default)]
struct Meta {
    /// Octets between the header and the end-of-contents octets.
    contents: usize,
    /// Octets of the whole encoding of the node.
    total: usize,
    /// Pre-order index one past the node's last descendant.
    end: usize,
}

fn meta(metas: &[Meta], index: usize) -> Meta {
    // Every index comes from the pre-order numbering built by `measure`, so
    // the fallback is unreachable; it only avoids an indexing panic.
    metas.get(index).copied().unwrap_or_default()
}

fn children_of(node: &Node) -> &[Node] {
    match &node.body {
        Body::Constructed(children) => children,
        Body::Primitive(_) | Body::Raw(_) => &[],
    }
}

fn leaf_len(node: &Node) -> usize {
    match &node.body {
        Body::Primitive(bytes) | Body::Raw(bytes) => bytes.len(),
        Body::Constructed(_) => 0,
    }
}

/// Total encoded length of `node` whose contents take `contents` octets.
fn total_len(node: &Node, contents: usize) -> Result<usize, EncodeError> {
    if matches!(node.body, Body::Raw(_)) {
        return Ok(contents);
    }
    let contents_u64 = u64::try_from(contents).map_err(|_| EncodeError::SizeOverflow)?;
    node.encoding
        .identifier_len(&node.tag)
        .checked_add(node.encoding.length_len(contents_u64))
        .and_then(|n| n.checked_add(contents))
        .and_then(|n| n.checked_add(node.encoding.trailer_len()))
        .ok_or(EncodeError::SizeOverflow)
}

struct SizeFrame<'a> {
    node: &'a Node,
    index: usize,
    children: &'a [Node],
    next: usize,
    contents: usize,
}

fn measure(root: &Node, limits: &EncodeLimits) -> Result<Vec<Meta>, EncodeError> {
    let mut metas = vec![Meta::default()];
    let mut stack = vec![SizeFrame {
        node: root,
        index: 0,
        children: children_of(root),
        next: 0,
        contents: leaf_len(root),
    }];
    while let Some(top) = stack.last_mut() {
        if let Some(child) = top.children.get(top.next) {
            top.next += 1;
            let index = metas.len();
            metas.push(Meta::default());
            stack.push(SizeFrame {
                node: child,
                index,
                children: children_of(child),
                next: 0,
                contents: leaf_len(child),
            });
            continue;
        }
        let Some(done) = stack.pop() else { break };
        let total = total_len(done.node, done.contents)?;
        if total > limits.max_output {
            return Err(EncodeError::OutputTooLarge {
                limit: limits.max_output,
            });
        }
        let end = metas.len();
        if let Some(slot) = metas.get_mut(done.index) {
            *slot = Meta {
                contents: done.contents,
                total,
                end,
            };
        }
        if let Some(parent) = stack.last_mut() {
            parent.contents = parent
                .contents
                .checked_add(total)
                .ok_or(EncodeError::SizeOverflow)?;
        }
    }
    Ok(metas)
}

struct WriteFrame<'a> {
    node: &'a Node,
    children: &'a [Node],
    next: usize,
    next_index: usize,
}

/// Appends the encoding of the subtree rooted at pre-order `index` of
/// `metas`.
fn write_subtree(root: &Node, index: usize, metas: &[Meta], out: &mut Vec<u8>) {
    let mut stack = Vec::new();
    open(root, index, metas, out, &mut stack);
    while let Some(top) = stack.last_mut() {
        if let Some(child) = top.children.get(top.next) {
            top.next += 1;
            let child_index = top.next_index;
            top.next_index = meta(metas, child_index).end;
            open(child, child_index, metas, out, &mut stack);
            continue;
        }
        if let Some(done) = stack.pop() {
            done.node.encoding.write_trailer(out);
        }
    }
}

/// Writes the header or raw bytes of `node`; pushes a frame when its
/// children and trailer still follow.
fn open<'a>(
    node: &'a Node,
    index: usize,
    metas: &[Meta],
    out: &mut Vec<u8>,
    stack: &mut Vec<WriteFrame<'a>>,
) {
    match &node.body {
        Body::Raw(bytes) => out.extend_from_slice(bytes),
        Body::Primitive(bytes) => {
            write_header(node, meta(metas, index).contents, out);
            out.extend_from_slice(bytes);
            node.encoding.write_trailer(out);
        }
        Body::Constructed(children) => {
            write_header(node, meta(metas, index).contents, out);
            stack.push(WriteFrame {
                node,
                children,
                next: 0,
                next_index: index + 1,
            });
        }
    }
}

fn write_header(node: &Node, contents: usize, out: &mut Vec<u8>) {
    node.encoding.write_identifier(&node.tag, out);
    // `contents` fit `u64` when the size pass computed the length octets.
    node.encoding
        .write_length(u64::try_from(contents).unwrap_or(u64::MAX), out);
}

#[cfg(test)]
mod tests {
    use super::super::encoding::{ConstructedBit, Encoding};
    use super::super::length::LengthForm;
    use super::super::tag::{Class, Tag, TagForm};
    use super::*;

    fn tag(class: Class, constructed: bool, number: u32) -> Tag {
        Tag {
            class,
            constructed,
            number,
        }
    }

    fn seq(children: Vec<Node>) -> Node {
        Node::new(tag(Class::Universal, true, 16), Body::Constructed(children))
    }

    fn prim(number: u32, bytes: &[u8]) -> Node {
        Node::new(
            tag(Class::Universal, false, number),
            Body::Primitive(bytes.to_vec()),
        )
    }

    fn raw(bytes: &[u8]) -> Node {
        Node::new(tag(Class::Universal, false, 0), Body::Raw(bytes.to_vec()))
    }

    fn with_length(mut node: Node, length: LengthForm) -> Node {
        node.encoding.length = length;
        node
    }

    fn enc(node: &Node) -> Vec<u8> {
        encode(node, &EncodeLimits::default()).unwrap()
    }

    #[test]
    fn empty_sequence_encodes_as_3000() {
        assert_eq!(enc(&seq(vec![])), [0x30, 0x00]);
    }

    #[test]
    fn nested_sequences_encode_with_computed_lengths() {
        let inner = seq(vec![prim(2, &[0x05])]);
        let outer = seq(vec![inner, prim(5, &[]), seq(vec![])]);
        assert_eq!(
            enc(&outer),
            [
                0x30, 0x09, 0x30, 0x03, 0x02, 0x01, 0x05, 0x05, 0x00, 0x30, 0x00
            ]
        );
    }

    #[test]
    fn primitive_encodes_with_every_length_form() {
        let body = [0xAA; 3];
        let cases: [(LengthForm, &[u8]); 6] = [
            (LengthForm::Minimal, &[0x04, 0x03]),
            (LengthForm::Long { octets: 1 }, &[0x04, 0x81, 0x03]),
            (LengthForm::Long { octets: 3 }, &[0x04, 0x83, 0, 0, 0x03]),
            (LengthForm::Indefinite { eoc: true }, &[0x04, 0x80]),
            (LengthForm::Indefinite { eoc: false }, &[0x04, 0x80]),
            (LengthForm::Declared(200), &[0x04, 0x81, 0xC8]),
        ];
        for (form, header) in cases {
            let out = enc(&with_length(prim(4, &body), form));
            let mut expected = header.to_vec();
            expected.extend_from_slice(&body);
            if form == (LengthForm::Indefinite { eoc: true }) {
                expected.extend_from_slice(&[0, 0]);
            }
            assert_eq!(out, expected, "{form:?}");
        }
    }

    #[test]
    fn minimal_length_switches_to_long_form_at_128_contents_octets() {
        let out = enc(&prim(4, &[7; 128]));
        assert_eq!(out[..3], [0x04, 0x81, 0x80]);
        assert_eq!(out.len(), 131);
        assert_eq!(enc(&prim(4, &[7; 127]))[..2], [0x04, 0x7F]);
    }

    #[test]
    fn indefinite_constructed_emits_end_of_contents_only_when_asked() {
        let child = prim(2, &[1]);
        let with = |eoc| {
            enc(&with_length(
                seq(vec![child.clone()]),
                LengthForm::Indefinite { eoc },
            ))
        };
        assert_eq!(with(true), [0x30, 0x80, 0x02, 0x01, 0x01, 0x00, 0x00]);
        assert_eq!(with(false), [0x30, 0x80, 0x02, 0x01, 0x01]);
    }

    #[test]
    fn indefinite_length_counts_end_of_contents_in_the_parent() {
        let inner = with_length(seq(vec![]), LengthForm::Indefinite { eoc: true });
        assert_eq!(enc(&seq(vec![inner])), [0x30, 0x04, 0x30, 0x80, 0x00, 0x00]);
    }

    #[test]
    fn declared_length_that_lies_is_written_as_declared() {
        let longer = with_length(seq(vec![prim(5, &[])]), LengthForm::Declared(9));
        assert_eq!(enc(&longer), [0x30, 0x09, 0x05, 0x00]);
        let shorter = with_length(prim(4, &[1, 2, 3]), LengthForm::Declared(0));
        assert_eq!(enc(&shorter), [0x04, 0x00, 1, 2, 3]);
    }

    #[test]
    fn parent_length_uses_actual_not_declared_child_size() {
        let lying = with_length(prim(4, &[1, 2, 3]), LengthForm::Declared(0));
        assert_eq!(enc(&seq(vec![lying])), [0x30, 0x05, 0x04, 0x00, 1, 2, 3]);
    }

    #[test]
    fn constructed_bit_override_applies_regardless_of_body() {
        let mut cleared = seq(vec![prim(5, &[])]);
        cleared.encoding.constructed_bit = ConstructedBit::Clear;
        assert_eq!(enc(&cleared), [0x10, 0x02, 0x05, 0x00]);
        let mut set = prim(4, &[1]);
        set.encoding.constructed_bit = ConstructedBit::Set;
        assert_eq!(enc(&set), [0x24, 0x01, 0x01]);
    }

    #[test]
    fn high_tag_form_is_used_for_identifier_and_length_accounting() {
        let mut node = prim(4, &[1]);
        node.encoding.tag_form = TagForm::HighForm { padding: 2 };
        assert_eq!(
            enc(&seq(vec![node])),
            [0x30, 0x06, 0x1F, 0x80, 0x80, 0x04, 0x01, 0x01]
        );
        assert_eq!(enc(&prim(31, &[])), [0x1F, 0x1F, 0x00]);
    }

    #[test]
    fn raw_is_emitted_verbatim_in_the_middle_of_a_sequence() {
        let mut middle = raw(&[0xDE, 0xAD]);
        middle.encoding.length = LengthForm::Declared(77);
        middle.tag = tag(Class::Private, true, 9);
        let out = enc(&seq(vec![prim(2, &[1]), middle, prim(5, &[])]));
        assert_eq!(out, [0x30, 0x07, 0x02, 0x01, 0x01, 0xDE, 0xAD, 0x05, 0x00]);
    }

    #[test]
    fn raw_at_top_level_is_emitted_without_header() {
        assert_eq!(enc(&raw(&[0x01, 0x02, 0x03])), [1, 2, 3]);
        assert_eq!(enc(&raw(&[])), Vec::<u8>::new());
    }

    #[test]
    fn encode_into_appends_and_leaves_output_unchanged_on_error() {
        let mut out = vec![0xFF];
        encode_into(&seq(vec![]), &EncodeLimits::default(), &mut out).unwrap();
        assert_eq!(out, [0xFF, 0x30, 0x00]);
        let tight = EncodeLimits { max_output: 1 };
        assert!(encode_into(&seq(vec![]), &tight, &mut out).is_err());
        assert_eq!(out, [0xFF, 0x30, 0x00]);
    }

    #[test]
    fn output_above_max_output_is_an_error_and_at_max_is_fine() {
        let node = seq(vec![prim(4, &[0; 10])]);
        let size = enc(&node).len();
        let at = EncodeLimits { max_output: size };
        assert_eq!(encode(&node, &at).unwrap().len(), size);
        let below = EncodeLimits {
            max_output: size - 1,
        };
        assert_eq!(
            encode(&node, &below),
            Err(EncodeError::OutputTooLarge { limit: size - 1 })
        );
    }

    #[test]
    fn oversized_inner_node_fails_before_the_whole_tree_is_measured() {
        let limits = EncodeLimits { max_output: 20 };
        let big = prim(4, &[0; 100]);
        assert!(matches!(
            encode(&seq(vec![big]), &limits),
            Err(EncodeError::OutputTooLarge { .. })
        ));
    }

    #[test]
    fn encoder_never_rejects_a_total_but_invalid_tree() {
        let mut weird = prim(5, &[1, 2]);
        weird.encoding = Encoding {
            tag_form: TagForm::HighForm { padding: 255 },
            length: LengthForm::Long { octets: 255 },
            constructed_bit: ConstructedBit::Set,
            ..Encoding::default()
        };
        let out = enc(&weird);
        assert_eq!(out.len(), 257 + 128 + 2);
    }

    #[test]
    fn deep_tree_encodes_without_stack_overflow() {
        const DEPTH: usize = 100_000;
        let mut node = prim(5, &[]);
        for _ in 0..DEPTH {
            node = seq(vec![node]);
        }
        let out = enc(&node);
        let declared = usize::from(out[2]) << 16 | usize::from(out[3]) << 8 | usize::from(out[4]);
        assert_eq!(out[..2], [0x30, 0x83]);
        assert_eq!(out.len(), 5 + declared);
        assert_eq!(out[out.len() - 4..], [0x30, 0x02, 0x05, 0x00]);
    }
}
