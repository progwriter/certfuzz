// SPDX-License-Identifier: Apache-2.0
//! The tree encoder: two iterative passes, no recursion.
//!
//! The size pass visits the tree depth first and records, for every node in
//! pre-order, how long its encoding is; the write pass then emits into a
//! buffer reserved up front. Neither pass keeps per-level state on the call
//! stack, so deliberately deep trees are safe.
//!
//! DER ordering of SET and SET OF children is decided in the size pass, in
//! post-order, so a SET OF can compare the final encodings of its elements.
//! Each [`SetOf`](SetKind::SetOf) node with [`Order::Der`] re-encodes its
//! whole subtree into a scratch buffer to sort it, so a chain of nested
//! SET OFs costs about depth times size (8,000 levels take about 1.8 s in a
//! release build); sorting itself is O(n log n) in the element count. This
//! bound is accepted: real structures nest SET OF two or three levels, and
//! generators must cap SET OF nesting.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use super::encoding::Order;
use super::node::{Body, Node, SetKind};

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
    let Layout { sizes, orders } = measure(root, limits)?;
    let total = sizes.first().map_or(0, |m| m.total);
    out.try_reserve_exact(total)
        .map_err(|_| EncodeError::Allocation)?;
    write_subtree(root, 0, &sizes, &orders, out);
    Ok(())
}

/// Sizes of one node, computed by the size pass.
///
/// The size pass stores one `NodeSizes` per node in a flat `Vec`, in pre-order
/// (a parent before its children, children left to right). A node's position
/// in that walk is its *pre-order index*. The flat layout lets both passes run
/// with an explicit stack instead of recursion, and lets the write pass find a
/// node's sizes, and skip its whole subtree via `end`, by index alone.
#[derive(Clone, Copy, Debug, Default)]
struct NodeSizes {
    /// Octets between the header and the end-of-contents octets.
    contents: usize,
    /// Octets of the whole encoding of the node.
    total: usize,
    /// Pre-order index one past the node's last descendant.
    end: usize,
}

/// One child of a SET or SET OF whose DER order differs from the order given.
///
/// The write pass emits such children in sorted order, so for each one it needs
/// both the child `Node` to emit (`child`, its position in the parent's
/// children) and where that child's sizes live in the pre-order `NodeSizes`
/// array (`index`); after sorting, the two no longer line up.
#[derive(Clone, Copy, Debug)]
struct Slot {
    /// Position of the child among its parent's children, as given.
    child: usize,
    /// Pre-order index of the child (see [`NodeSizes`]).
    index: usize,
}

/// Emission order of the children of every node whose DER order differs from
/// the order given, by pre-order index.
type Orders = BTreeMap<usize, Vec<Slot>>;

/// The result of the size pass.
pub(super) struct Layout {
    sizes: Vec<NodeSizes>,
    orders: Orders,
}

impl Layout {
    /// Contents octets of the node at pre-order `index`, excluding any
    /// end-of-contents octets.
    pub(super) fn contents_len(&self, index: usize) -> u64 {
        u64::try_from(sizes_at(&self.sizes, index).contents).unwrap_or(u64::MAX)
    }

    /// Whether the DER order of the children of `node` (at pre-order
    /// `index`) differs from the order given.
    pub(super) fn der_order_differs(&self, node: &Node, index: usize) -> bool {
        der_permutation(node, index, &self.sizes, &self.orders).is_some()
    }

    /// The children of `root`, which this layout was built from, in the
    /// order the encoder emits them, each with its pre-order index (for
    /// [`Self::write_subtree`]).
    pub(super) fn emitted_children<'a>(&self, root: &'a Node) -> Vec<(&'a Node, usize)> {
        let children = children_of(root);
        if let Some(slots) = self.orders.get(&0) {
            return slots
                .iter()
                .filter_map(|slot| children.get(slot.child).map(|c| (c, slot.index)))
                .collect();
        }
        let mut next = 1;
        children
            .iter()
            .map(|child| {
                let entry = (child, next);
                next = sizes_at(&self.sizes, next).end;
                entry
            })
            .collect()
    }

    /// The encoding of the subtree rooted at pre-order `index`.
    pub(super) fn write_subtree(&self, node: &Node, index: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(sizes_at(&self.sizes, index).total);
        write_subtree(node, index, &self.sizes, &self.orders, &mut out);
        out
    }
}

/// The key SET components sort by (X.690 10.3, X.680 8.6): class, then
/// tag number.
pub(super) fn set_sort_key(node: &Node) -> (u8, u32) {
    (node.tag.class.bits(), node.tag.number)
}

/// Sizes the tree without a limit; `None` only if a size overflows.
pub(super) fn layout(root: &Node) -> Option<Layout> {
    let unlimited = EncodeLimits {
        max_output: usize::MAX,
    };
    measure(root, &unlimited).ok()
}

/// Sizes of the node at pre-order `index`.
///
/// Indices always come from the numbering `measure` builds, so the entry
/// exists. `get` is used instead of `sizes[index]` because library code must
/// not panic on indexing (AGENTS.md §3.1); a missing entry would yield zero
/// sizes rather than a panic.
fn sizes_at(sizes: &[NodeSizes], index: usize) -> NodeSizes {
    sizes.get(index).copied().unwrap_or_default()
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

/// One entry of the size pass's explicit stack: a node whose children are
/// still being sized.
struct SizeFrame<'a> {
    /// The node being sized.
    node: &'a Node,
    /// Its pre-order index (see [`NodeSizes`]).
    index: usize,
    /// Its children (empty for primitive and raw nodes).
    children: &'a [Node],
    /// Position of the next child to size.
    next: usize,
    /// Contents octets accumulated so far: the body length for a leaf, the sum
    /// of the children's total lengths for a constructed node.
    contents: usize,
}

fn measure(root: &Node, limits: &EncodeLimits) -> Result<Layout, EncodeError> {
    let mut sizes = vec![NodeSizes::default()];
    let mut orders = Orders::new();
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
            let index = sizes.len();
            sizes.push(NodeSizes::default());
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
        let end = sizes.len();
        if let Some(entry) = sizes.get_mut(done.index) {
            *entry = NodeSizes {
                contents: done.contents,
                total,
                end,
            };
        }
        if done.node.encoding.order == Order::Der
            && let Some(slots) = der_permutation(done.node, done.index, &sizes, &orders)
        {
            orders.insert(done.index, slots);
        }
        if let Some(parent) = stack.last_mut() {
            parent.contents = parent
                .contents
                .checked_add(total)
                .ok_or(EncodeError::SizeOverflow)?;
        }
    }
    Ok(Layout { sizes, orders })
}

/// The DER emission order of `node`'s children when it differs from the
/// order given. `index` is the node's pre-order index; the sizes and orders
/// of its descendants must be final.
///
/// SET components sort by tag (X.690 10.3), SET OF elements by encoding
/// (X.690 11.6). Both sorts are stable. A [`Body::Raw`] child sorts by its
/// `tag` field although that is not emitted, because a SET has nothing else
/// to order it by.
fn der_permutation(
    node: &Node,
    index: usize,
    sizes: &[NodeSizes],
    orders: &Orders,
) -> Option<Vec<Slot>> {
    let children = children_of(node);
    if node.set_kind == SetKind::Plain || children.len() < 2 {
        return None;
    }
    let mut slots = Vec::with_capacity(children.len());
    let mut next = index + 1;
    for child in 0..children.len() {
        slots.push(Slot { child, index: next });
        next = sizes_at(sizes, next).end;
    }
    match node.set_kind {
        SetKind::Plain => return None,
        SetKind::Set => slots.sort_by_key(|slot| children.get(slot.child).map(set_sort_key)),
        SetKind::SetOf => {
            let mut scratch = Vec::with_capacity(sizes_at(sizes, index).contents);
            let mut ranges = Vec::with_capacity(slots.len());
            for slot in &slots {
                let from = scratch.len();
                if let Some(child) = children.get(slot.child) {
                    write_subtree(child, slot.index, sizes, orders, &mut scratch);
                }
                ranges.push(from..scratch.len());
            }
            let bytes = |slot: &Slot| {
                ranges
                    .get(slot.child)
                    .and_then(|r| scratch.get(r.clone()))
                    .unwrap_or_default()
            };
            slots.sort_by(|a, b| cmp_zero_padded(bytes(a), bytes(b)));
        }
    }
    if slots.iter().enumerate().all(|(i, slot)| slot.child == i) {
        None
    } else {
        Some(slots)
    }
}

/// Compares as octet strings, the shorter one padded at its trailing end
/// with zero octets (X.690 11.6).
pub(super) fn cmp_zero_padded(a: &[u8], b: &[u8]) -> Ordering {
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        match x.cmp(&y) {
            Ordering::Equal => {}
            other => return other,
        }
    }
    Ordering::Equal
}

struct WriteFrame<'a> {
    node: &'a Node,
    children: &'a [Node],
    order: Option<&'a [Slot]>,
    next: usize,
    next_index: usize,
}

/// Appends the encoding of the subtree rooted at pre-order `index` of
/// `sizes`.
fn write_subtree(
    root: &Node,
    index: usize,
    sizes: &[NodeSizes],
    orders: &Orders,
    out: &mut Vec<u8>,
) {
    let mut stack = Vec::new();
    open(root, index, sizes, orders, out, &mut stack);
    while let Some(top) = stack.last_mut() {
        let step = match top.order {
            Some(order) => order
                .get(top.next)
                .and_then(|slot| top.children.get(slot.child).map(|c| (c, slot.index))),
            None => top.children.get(top.next).map(|c| (c, top.next_index)),
        };
        if let Some((child, child_index)) = step {
            top.next += 1;
            top.next_index = sizes_at(sizes, child_index).end;
            open(child, child_index, sizes, orders, out, &mut stack);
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
    sizes: &[NodeSizes],
    orders: &'a Orders,
    out: &mut Vec<u8>,
    stack: &mut Vec<WriteFrame<'a>>,
) {
    match &node.body {
        Body::Raw(bytes) => out.extend_from_slice(bytes),
        Body::Primitive(bytes) => {
            write_header(node, sizes_at(sizes, index).contents, out);
            out.extend_from_slice(bytes);
            node.encoding.write_trailer(out);
        }
        Body::Constructed(children) => {
            write_header(node, sizes_at(sizes, index).contents, out);
            stack.push(WriteFrame {
                node,
                children,
                order: orders.get(&index).map(Vec::as_slice),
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
    use super::super::encoding::{ConstructedBit, Encoding, Order};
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

    fn set(kind: SetKind, order: Order, children: Vec<Node>) -> Node {
        let mut node = Node::new(tag(Class::Universal, true, 17), Body::Constructed(children));
        node.set_kind = kind;
        node.encoding.order = order;
        node
    }

    fn ctx(number: u32, bytes: &[u8]) -> Node {
        Node::new(
            tag(Class::ContextSpecific, false, number),
            Body::Primitive(bytes.to_vec()),
        )
    }

    fn app(number: u32, bytes: &[u8]) -> Node {
        Node::new(
            tag(Class::Application, false, number),
            Body::Primitive(bytes.to_vec()),
        )
    }

    fn private(number: u32, bytes: &[u8]) -> Node {
        Node::new(
            tag(Class::Private, false, number),
            Body::Primitive(bytes.to_vec()),
        )
    }

    fn set_of(order: Order, children: Vec<Node>) -> Node {
        set(SetKind::SetOf, order, children)
    }

    #[test]
    fn set_sorts_components_by_class_then_number() {
        let node = set(
            SetKind::Set,
            Order::Der,
            vec![
                private(0, &[1]),
                ctx(1, &[2]),
                ctx(0, &[3]),
                app(9, &[4]),
                prim(4, &[5]),
                prim(2, &[6]),
            ],
        );
        assert_eq!(
            enc(&node),
            [
                0x31, 0x12, 0x02, 0x01, 0x06, 0x04, 0x01, 0x05, 0x49, 0x01, 0x04, 0x80, 0x01, 0x03,
                0x81, 0x01, 0x02, 0xC0, 0x01, 0x01
            ]
        );
    }

    #[test]
    fn set_sorts_by_tag_number_not_by_encoded_bytes() {
        let node = set(SetKind::Set, Order::Der, vec![ctx(31, &[]), ctx(2, &[])]);
        assert_eq!(enc(&node), [0x31, 0x05, 0x82, 0x00, 0x9F, 0x1F, 0x00]);
    }

    #[test]
    fn set_keeps_given_order_of_equal_tags() {
        let node = set(
            SetKind::Set,
            Order::Der,
            vec![ctx(1, &[9]), ctx(0, &[8]), ctx(1, &[7]), ctx(0, &[6])],
        );
        assert_eq!(
            enc(&node),
            [
                0x31, 0x0C, 0x80, 0x01, 0x08, 0x80, 0x01, 0x06, 0x81, 0x01, 0x09, 0x81, 0x01, 0x07
            ]
        );
    }

    #[test]
    fn as_given_keeps_the_given_order_for_set_and_set_of() {
        let given = vec![ctx(1, &[]), ctx(0, &[])];
        assert_eq!(
            enc(&set(SetKind::Set, Order::AsGiven, given.clone())),
            [0x31, 0x04, 0x81, 0x00, 0x80, 0x00]
        );
        let given = vec![prim(5, &[]), prim(2, &[1])];
        assert_eq!(
            enc(&set_of(Order::AsGiven, given)),
            [0x31, 0x05, 0x05, 0x00, 0x02, 0x01, 0x01]
        );
    }

    #[test]
    fn plain_constructed_nodes_are_never_sorted() {
        let mut node = seq(vec![ctx(1, &[]), ctx(0, &[])]);
        node.encoding.order = Order::Der;
        assert_eq!(enc(&node), [0x30, 0x04, 0x81, 0x00, 0x80, 0x00]);
    }

    #[test]
    fn set_of_sorts_elements_by_encoding() {
        let node = set_of(
            Order::Der,
            vec![
                prim(4, &[2]),
                prim(4, &[1]),
                prim(2, &[5]),
                prim(4, &[1, 0]),
            ],
        );
        assert_eq!(
            enc(&node),
            [
                0x31, 0x0D, 0x02, 0x01, 0x05, 0x04, 0x01, 0x01, 0x04, 0x01, 0x02, 0x04, 0x02, 0x01,
                0x00
            ]
        );
    }

    #[test]
    fn set_of_orders_by_octets_not_by_length() {
        // DER orders NULL (`05 00`, padded to `05 00 00`) after OCTET STRING
        // `00` (`04 01 00`) because 0x04 < 0x05, although the NULL is shorter;
        // an ordering that puts shorter encodings first would emit NULL first.
        let node = set_of(Order::Der, vec![prim(5, &[]), prim(4, &[0])]);
        assert_eq!(enc(&node), [0x31, 0x05, 0x04, 0x01, 0x00, 0x05, 0x00]);
    }

    #[test]
    fn set_of_pads_the_shorter_encoding_with_zero_octets() {
        // `02 01 00` padded to `02 01 00 00` equals the longer encoding, so
        // plain lexicographic order (prefix first) would swap these two
        // while X.690 11.6 treats them as equal and keeps the given order.
        let long_first = set_of(
            Order::Der,
            vec![raw(&[0x02, 0x01, 0x00, 0x00]), raw(&[0x02, 0x01, 0x00])],
        );
        assert_eq!(
            enc(&long_first),
            [0x31, 0x07, 0x02, 0x01, 0x00, 0x00, 0x02, 0x01, 0x00]
        );
        let short_first = set_of(
            Order::Der,
            vec![raw(&[0x02, 0x01, 0x00]), raw(&[0x02, 0x01, 0x00, 0x00])],
        );
        assert_eq!(
            enc(&short_first),
            [0x31, 0x07, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x00]
        );
        // A non-zero tail makes the longer encoding greater.
        let tail = set_of(
            Order::Der,
            vec![raw(&[0x02, 0x01, 0x00, 0x01]), raw(&[0x02, 0x01, 0x00])],
        );
        assert_eq!(
            enc(&tail),
            [0x31, 0x07, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x01]
        );
    }

    #[test]
    fn set_of_keeps_duplicates_and_is_stable_for_equal_encodings() {
        let dup = set_of(
            Order::Der,
            vec![prim(2, &[1]), prim(2, &[1]), prim(2, &[0])],
        );
        assert_eq!(
            enc(&dup),
            [
                0x31, 0x09, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01
            ]
        );
    }

    #[test]
    fn set_of_compares_the_sorted_encodings_of_nested_sets() {
        let unsorted_inner = set_of(Order::Der, vec![prim(2, &[9]), prim(2, &[1])]);
        let other = set_of(Order::Der, vec![prim(2, &[5]), prim(2, &[5])]);
        let outer = set_of(Order::Der, vec![other, unsorted_inner]);
        assert_eq!(
            enc(&outer),
            [
                0x31, 0x10, 0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x09, 0x31, 0x06, 0x02, 0x01,
                0x05, 0x02, 0x01, 0x05
            ]
        );
    }

    #[test]
    fn sorting_does_not_change_sizes_or_lengths() {
        let inner = set_of(Order::Der, vec![prim(4, &[1; 200]), prim(2, &[1])]);
        let out = enc(&seq(vec![inner]));
        assert_eq!(out[..2], [0x30, 0x81]);
        assert_eq!(out.len(), usize::from(out[2]) + 3);
        assert_eq!(out[3..5], [0x31, 0x81]);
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
