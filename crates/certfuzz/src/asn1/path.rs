// SPDX-License-Identifier: Apache-2.0
//! Addressing nodes by child indices and listing the labels of a tree.

use super::encode::{Layout, layout};
use super::encoding::Order;
use super::label::{FrameContext, Label, ORDER_AS_GIVEN};
use super::node::{Body, Node};

/// Location of a node: child indices from the root (empty is the root).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Path(pub Vec<usize>);

/// The node at `path`, or `None` if the path leaves the tree.
pub fn node_at<'a>(root: &'a Node, path: &Path) -> Option<&'a Node> {
    let mut node = root;
    for &index in &path.0 {
        let Body::Constructed(children) = &node.body else {
            return None;
        };
        node = children.get(index)?;
    }
    Some(node)
}

/// The node at `path`, mutably, or `None` if the path leaves the tree.
pub fn node_at_mut<'a>(root: &'a mut Node, path: &Path) -> Option<&'a mut Node> {
    let mut node = root;
    for &index in &path.0 {
        let Body::Constructed(children) = &mut node.body else {
            return None;
        };
        node = children.get_mut(index)?;
    }
    Some(node)
}

struct Frame<'a> {
    children: &'a [Node],
    next: usize,
}

/// Every label of the tree with the path of its node, nodes in pre-order.
///
/// For each node: its framing labels ([`Encoding::labels`], none for
/// [`Body::Raw`]), then `asn1.order.as-given` if the node has
/// [`Order::AsGiven`] and its children are not in DER order, then its
/// `content_labels`. Deterministic; iterative, so deep trees are fine.
///
/// Labels carry a [`Visibility`](super::Visibility): a reader parsing the
/// emitted bytes is expected to report every `Bytes` label at a node of
/// visible universal type, and not the `Schema` ones.
///
/// Framing and order labels need the node sizes; if a size overflows
/// `usize` (unreachable on 64-bit targets) only content labels are listed.
///
/// Memory is O(nodes) for the traversal plus the output, where every
/// label owns a copy of its path: O(labels x depth) in the worst case. A
/// chain of 100,000 nodes that all carry a label therefore needs about
/// 40 GB of paths; use [`collect_label_indices`] for trees like that.
///
/// [`Encoding::labels`]: super::Encoding::labels
pub fn collect_labels(root: &Node) -> Vec<(Path, Label)> {
    let mut labels = Vec::new();
    walk(root, &mut |_, path, label| {
        labels.push((Path(path.to_vec()), label));
    });
    labels
}

/// Like [`collect_labels`], but locates each label by the pre-order index
/// of its node (the root is 0, then each node before its children, the
/// same numbering as [`Parsed::nodes`]) instead of a path.
///
/// Memory is O(nodes + labels) whatever the depth. Turn an index into a
/// [`Path`] with [`path_of_index`].
///
/// [`Parsed::nodes`]: super::Parsed::nodes
pub fn collect_label_indices(root: &Node) -> Vec<(usize, Label)> {
    let mut labels = Vec::new();
    walk(root, &mut |index, _, label| labels.push((index, label)));
    labels
}

/// The path of the node with pre-order `index` (see
/// [`collect_label_indices`]), or `None` if the tree has fewer nodes.
/// Iterative, O(nodes).
pub fn path_of_index(root: &Node, index: usize) -> Option<Path> {
    let mut found = None;
    let mut counter = 0;
    let mut path = Vec::new();
    let mut stack = Vec::new();
    if index == 0 {
        return Some(Path(path));
    }
    push_children(root, &mut stack);
    counter += 1;
    while let Some(top) = stack.last_mut() {
        let Some(child) = top.children.get(top.next) else {
            stack.pop();
            path.pop();
            continue;
        };
        path.push(top.next);
        top.next += 1;
        if counter == index {
            found = Some(Path(path));
            break;
        }
        counter += 1;
        let depth = stack.len();
        push_children(child, &mut stack);
        if stack.len() == depth {
            path.pop();
        }
    }
    found
}

fn push_children<'a>(node: &'a Node, stack: &mut Vec<Frame<'a>>) {
    if let Body::Constructed(children) = &node.body {
        stack.push(Frame { children, next: 0 });
    }
}

fn walk(root: &Node, emit: &mut dyn FnMut(usize, &[usize], Label)) {
    let layout = layout(root);
    let mut path = Vec::new();
    let mut stack = Vec::new();
    let mut counter = 0;
    visit(root, &mut counter, layout.as_ref(), &path, emit);
    push_children(root, &mut stack);
    while let Some(top) = stack.last_mut() {
        let Some(child) = top.children.get(top.next) else {
            stack.pop();
            path.pop();
            continue;
        };
        path.push(top.next);
        top.next += 1;
        let depth = stack.len();
        visit(child, &mut counter, layout.as_ref(), &path, emit);
        push_children(child, &mut stack);
        if stack.len() == depth {
            path.pop();
        }
    }
}

fn visit(
    node: &Node,
    counter: &mut usize,
    layout: Option<&Layout>,
    path: &[usize],
    emit: &mut dyn FnMut(usize, &[usize], Label),
) {
    let index = *counter;
    *counter += 1;
    if let Some(layout) = layout {
        if !matches!(node.body, Body::Raw(_)) {
            let ctx = FrameContext {
                tag: node.tag,
                body_constructed: matches!(node.body, Body::Constructed(_)),
                contents_len: layout.contents_len(index),
            };
            for label in node.encoding.labels(&ctx) {
                emit(index, path, label);
            }
        }
        //~ .duvet/specifications/itu/x690.md#10-3
        //~ type=test
        //% The encodings of the component values of a set value shall appear in an order determined by their tags
        //~ .duvet/specifications/itu/x690.md#11-6
        //~ type=test
        //% shall appear in ascending order, the encodings being compared as
        //% octet strings with the shorter components being padded at their trailing end with 0-octets.
        if node.encoding.order == Order::AsGiven && layout.der_order_differs(node, index) {
            emit(index, path, ORDER_AS_GIVEN);
        }
    }
    for label in &node.content_labels {
        emit(index, path, *label);
    }
}

#[cfg(test)]
mod tests {
    use super::super::encoding::Encoding;
    use super::super::label::{LabelKind, Visibility};
    use super::super::length::LengthForm;
    use super::super::node::SetKind;
    use super::super::tag::{Class, Tag};
    use super::*;

    const CONTENT: Label = Label {
        id: "test.content",
        clause: &[],
        kind: LabelKind::BerNotDer,
        visibility: Visibility::Bytes,
    };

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

    fn set(kind: SetKind, order: Order, children: Vec<Node>) -> Node {
        let mut node = Node::new(tag(Class::Universal, true, 17), Body::Constructed(children));
        node.set_kind = kind;
        node.encoding.order = order;
        node
    }

    fn ctx(number: u32) -> Node {
        Node::new(
            tag(Class::ContextSpecific, false, number),
            Body::Primitive(Vec::new()),
        )
    }

    fn found(root: &Node) -> Vec<(Vec<usize>, &'static str)> {
        collect_labels(root)
            .into_iter()
            .map(|(path, label)| (path.0, label.id))
            .collect()
    }

    #[test]
    fn der_tree_without_content_labels_has_no_labels() {
        let tree = seq(vec![prim(2, &[1]), seq(vec![prim(5, &[])])]);
        assert!(collect_labels(&tree).is_empty());
    }

    #[test]
    fn labels_are_listed_in_pre_order_with_their_paths() {
        let mut lying = prim(2, &[1]);
        lying.encoding.length = LengthForm::Declared(9);
        let mut tagged = prim(5, &[]);
        tagged.content_labels.push(CONTENT);
        let mut indefinite = seq(vec![tagged, prim(2, &[2])]);
        indefinite.encoding.length = LengthForm::Indefinite { eoc: true };
        let mut root = seq(vec![lying, indefinite, prim(5, &[])]);
        root.content_labels.push(CONTENT);
        assert_eq!(
            found(&root),
            [
                (vec![], "test.content"),
                (vec![0], "asn1.length.declared-mismatch"),
                (vec![1], "asn1.length.indefinite"),
                (vec![1, 0], "test.content"),
            ]
        );
    }

    #[test]
    fn framing_labels_come_before_content_labels_of_the_same_node() {
        let mut node = prim(2, &[1]);
        node.encoding.length = LengthForm::Long { octets: 1 };
        node.content_labels.push(CONTENT);
        assert_eq!(
            found(&node),
            [
                (vec![], "asn1.length.long-form-short"),
                (vec![], "test.content"),
            ]
        );
    }

    #[test]
    fn framing_labels_use_the_actual_contents_length() {
        let declared_128 = |filler: usize| {
            let mut node = seq(vec![prim(2, &vec![1; filler])]);
            node.encoding.length = LengthForm::Declared(128);
            seq(vec![node])
        };
        // Contents are the 2 header octets of the child plus the filler.
        assert!(found(&declared_128(126)).is_empty());
        assert_eq!(
            found(&declared_128(125)),
            [(vec![0], "asn1.length.declared-mismatch")]
        );
        assert_eq!(found(&declared_128(127)).len(), 1);
    }

    #[test]
    fn raw_nodes_have_no_framing_labels_but_keep_content_labels() {
        let mut node = Node::new(tag(Class::Universal, false, 2), Body::Raw(vec![1]));
        node.encoding = Encoding {
            length: LengthForm::Declared(5),
            order: Order::AsGiven,
            ..Encoding::default()
        };
        assert!(collect_labels(&node).is_empty());
        node.content_labels.push(CONTENT);
        assert_eq!(found(&node), [(vec![], "test.content")]);
    }

    #[test]
    fn constructed_bit_mismatch_is_judged_against_the_body() {
        let mut node = seq(vec![]);
        node.encoding.constructed_bit = super::super::ConstructedBit::Clear;
        assert_eq!(found(&node), [(vec![], "asn1.constructed-bit.mismatch")]);
    }

    #[test]
    fn as_given_set_is_labeled_only_when_its_order_differs_from_der() {
        let unsorted = set(SetKind::Set, Order::AsGiven, vec![ctx(1), ctx(0)]);
        assert_eq!(found(&unsorted), [(vec![], "asn1.order.as-given")]);
        let sorted = set(SetKind::Set, Order::AsGiven, vec![ctx(0), ctx(1)]);
        assert!(found(&sorted).is_empty());
        let ties = set(SetKind::Set, Order::AsGiven, vec![ctx(0), ctx(0)]);
        assert!(found(&ties).is_empty());
        let single = set(SetKind::Set, Order::AsGiven, vec![ctx(1)]);
        assert!(found(&single).is_empty());
    }

    #[test]
    fn der_ordered_set_is_never_labeled_even_when_input_was_unsorted() {
        let node = set(SetKind::Set, Order::Der, vec![ctx(1), ctx(0)]);
        assert!(found(&node).is_empty());
    }

    #[test]
    fn plain_constructed_node_is_never_labeled_for_order() {
        let mut node = seq(vec![ctx(1), ctx(0)]);
        node.encoding.order = Order::AsGiven;
        assert!(found(&node).is_empty());
    }

    #[test]
    fn as_given_set_of_is_labeled_by_encoding_order() {
        let unsorted = set(
            SetKind::SetOf,
            Order::AsGiven,
            vec![prim(5, &[]), prim(4, &[0])],
        );
        assert_eq!(found(&unsorted), [(vec![], "asn1.order.as-given")]);
        let sorted = set(
            SetKind::SetOf,
            Order::AsGiven,
            vec![prim(4, &[0]), prim(5, &[])],
        );
        assert!(found(&sorted).is_empty());
        let duplicates = set(
            SetKind::SetOf,
            Order::AsGiven,
            vec![prim(2, &[1]), prim(2, &[1])],
        );
        assert!(found(&duplicates).is_empty());
    }

    #[test]
    fn set_of_padding_ties_are_not_an_order_difference() {
        let raw =
            |bytes: &[u8]| Node::new(tag(Class::Universal, false, 0), Body::Raw(bytes.to_vec()));
        let tied = set(
            SetKind::SetOf,
            Order::AsGiven,
            vec![raw(&[2, 1, 0, 0]), raw(&[2, 1, 0])],
        );
        assert!(found(&tied).is_empty());
    }

    #[test]
    fn order_label_follows_framing_and_precedes_content_labels() {
        let mut node = set(SetKind::Set, Order::AsGiven, vec![ctx(1), ctx(0)]);
        node.encoding.length = LengthForm::Long { octets: 1 };
        node.content_labels.push(CONTENT);
        let ids: Vec<_> = found(&node).into_iter().map(|(_, id)| id).collect();
        assert_eq!(
            ids,
            [
                "asn1.length.long-form-short",
                "asn1.order.as-given",
                "test.content"
            ]
        );
    }

    #[test]
    fn nested_set_of_order_is_judged_on_sorted_inner_encodings() {
        let inner = |a, b| {
            set(
                SetKind::SetOf,
                Order::Der,
                vec![prim(2, &[a]), prim(2, &[b])],
            )
        };
        let outer = set(
            SetKind::SetOf,
            Order::AsGiven,
            vec![inner(1, 9), inner(5, 5)],
        );
        assert!(found(&outer).is_empty());
        let swapped = set(
            SetKind::SetOf,
            Order::AsGiven,
            vec![inner(5, 5), inner(9, 1)],
        );
        assert_eq!(found(&swapped), [(vec![], "asn1.order.as-given")]);
    }

    #[test]
    fn node_at_follows_child_indices() {
        let tree = seq(vec![prim(2, &[1]), seq(vec![prim(5, &[]), prim(2, &[7])])]);
        assert_eq!(node_at(&tree, &Path(vec![])), Some(&tree));
        let leaf = node_at(&tree, &Path(vec![1, 1]));
        assert_eq!(leaf, Some(&prim(2, &[7])));
        assert_eq!(node_at(&tree, &Path(vec![2])), None);
        assert_eq!(node_at(&tree, &Path(vec![0, 0])), None);
        assert_eq!(node_at(&tree, &Path(vec![1, 2])), None);
    }

    #[test]
    fn node_at_mut_allows_editing_the_addressed_node() {
        let mut tree = seq(vec![prim(2, &[1]), seq(vec![prim(5, &[])])]);
        let target = node_at_mut(&mut tree, &Path(vec![1, 0])).unwrap();
        target.content_labels.push(CONTENT);
        assert_eq!(found(&tree), [(vec![1, 0], "test.content")]);
        assert!(node_at_mut(&mut tree, &Path(vec![0, 0])).is_none());
        assert!(node_at_mut(&mut tree, &Path(vec![3])).is_none());
        node_at_mut(&mut tree, &Path(vec![])).unwrap().tag.number = 17;
        assert_eq!(tree.tag.number, 17);
    }

    #[test]
    fn collect_labels_paths_resolve_with_node_at() {
        let mut leaf = prim(5, &[]);
        leaf.content_labels.push(CONTENT);
        let tree = seq(vec![seq(vec![prim(2, &[1]), leaf.clone()]), leaf.clone()]);
        let labels = collect_labels(&tree);
        assert_eq!(labels.len(), 2);
        for (path, _) in &labels {
            assert_eq!(node_at(&tree, path), Some(&leaf));
        }
    }

    #[test]
    fn collect_labels_handles_a_very_deep_tree() {
        const DEPTH: usize = 100_000;
        let mut node = prim(5, &[]);
        node.content_labels.push(CONTENT);
        for _ in 0..DEPTH {
            node = seq(vec![node]);
        }
        let labels = collect_labels(&node);
        assert_eq!(labels.len(), 1);
        assert_eq!(labels[0].0.0.len(), DEPTH);
        assert!(labels[0].0.0.iter().all(|i| *i == 0));
    }

    #[test]
    fn label_indices_are_pre_order_and_resolve_to_paths() {
        let mut leaf = prim(5, &[]);
        leaf.content_labels.push(CONTENT);
        let mut mid = seq(vec![prim(2, &[1]), leaf.clone()]);
        mid.encoding.length = LengthForm::Indefinite { eoc: true };
        let tree = seq(vec![mid, leaf]);
        let indices: Vec<_> = collect_label_indices(&tree)
            .into_iter()
            .map(|(i, l)| (i, l.id))
            .collect();
        assert_eq!(
            indices,
            [
                (1, "asn1.length.indefinite"),
                (3, "test.content"),
                (4, "test.content")
            ]
        );
        let paths: Vec<_> = (0..6)
            .map(|i| path_of_index(&tree, i).map(|p| p.0))
            .collect();
        assert_eq!(
            paths,
            [
                Some(vec![]),
                Some(vec![0]),
                Some(vec![0, 0]),
                Some(vec![0, 1]),
                Some(vec![1]),
                None
            ]
        );
        for (path, _) in collect_labels(&tree) {
            assert!(node_at(&tree, &path).is_some());
        }
    }

    #[test]
    fn label_indices_stay_linear_when_every_node_of_a_deep_chain_is_labeled() {
        // collect_labels would need depth^2 / 2 path entries here (~40 GB).
        const DEPTH: usize = 100_000;
        let mut node = prim(5, &[]);
        for _ in 0..DEPTH {
            node = seq(vec![node]);
            node.encoding.length = LengthForm::Indefinite { eoc: true };
        }
        let labels = collect_label_indices(&node);
        assert_eq!(labels.len(), DEPTH);
        assert_eq!(labels[DEPTH - 1].0, DEPTH - 1);
        assert_eq!(path_of_index(&node, DEPTH).map(|p| p.0.len()), Some(DEPTH));
    }

    #[test]
    fn collect_labels_on_a_deep_chain_with_few_labels_is_cheap() {
        const DEPTH: usize = 100_000;
        let mut leaf = prim(5, &[]);
        leaf.content_labels.push(CONTENT);
        let mut node = leaf;
        for _ in 0..DEPTH {
            node = seq(vec![node]);
        }
        node.content_labels.push(CONTENT);
        let labels = collect_labels(&node);
        assert_eq!(labels.len(), 2);
        assert!(labels[0].0.0.is_empty());
        assert_eq!(labels[1].0.0.len(), DEPTH);
    }
}
