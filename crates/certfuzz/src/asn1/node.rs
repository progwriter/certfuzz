// SPDX-License-Identifier: Apache-2.0
//! The raw ASN.1 tree: [`Node`] and [`Body`].

use super::encoding::Encoding;
use super::label::Label;
use super::tag::Tag;

/// Which DER ordering rule the encoder applies to a constructed node's
/// children when [`Order::Der`](super::Order::Der) is in effect.
///
/// SET and SET OF share universal tag 17, so the tree cannot tell them
/// apart; whoever builds the node says which one it is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum SetKind {
    /// Not a SET or SET OF: children are always emitted as given.
    #[default]
    Plain,
    /// SET: components sorted by tag (X.690 10.3). A [`Body::Raw`] child
    /// has no emitted tag and sorts by its `tag` field, which is otherwise
    /// ignored.
    Set,
    /// SET OF: elements sorted by their encodings (X.690 11.6).
    SetOf,
}

/// What a node contains.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    /// Contents octets, verbatim.
    Primitive(Vec<u8>),
    /// Child nodes.
    Constructed(Vec<Node>),
    /// Emitted verbatim with no header; the node's tag and encoding are
    /// ignored.
    Raw(Vec<u8>),
}

/// One node of the raw tree.
///
/// The encoder never rejects a node: any combination of fields is emitted
/// as described. `Clone`, `Debug` and `PartialEq` recurse over the children
/// and can overflow the stack on pathologically deep trees; encoding,
/// dropping and `collect_labels` do not.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    /// Identifier (ignored for [`Body::Raw`], except as the sort key in a
    /// [`SetKind::Set`] parent).
    pub tag: Tag,
    /// Contents.
    pub body: Body,
    /// Framing (ignored for [`Body::Raw`]); `Encoding::default()` is DER.
    pub encoding: Encoding,
    /// Which ordering rule [`Encoding::order`] selects between for the
    /// children of a constructed node.
    pub set_kind: SetKind,
    /// Content deviations baked into this node's body.
    pub content_labels: Vec<Label>,
}

impl Node {
    /// A node with DER framing, no ordering rule and no content labels.
    pub fn new(tag: Tag, body: Body) -> Self {
        Node {
            tag,
            body,
            encoding: Encoding::default(),
            set_kind: SetKind::Plain,
            content_labels: Vec::new(),
        }
    }
}

impl Drop for Node {
    /// Unlinks descendants iteratively; the derived drop glue would recurse
    /// once per nesting level.
    fn drop(&mut self) {
        let Body::Constructed(children) = &mut self.body else {
            return;
        };
        let mut pending = std::mem::take(children);
        while let Some(mut node) = pending.pop() {
            if let Body::Constructed(grandchildren) = &mut node.body {
                pending.append(grandchildren);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::tag::Class;
    use super::*;

    const SEQUENCE: Tag = Tag {
        class: Class::Universal,
        constructed: true,
        number: 16,
    };

    #[test]
    fn new_node_is_der_framed_without_ordering_or_labels() {
        let node = Node::new(SEQUENCE, Body::Constructed(Vec::new()));
        assert_eq!(node.encoding, Encoding::default());
        assert_eq!(node.set_kind, SetKind::Plain);
        assert!(node.content_labels.is_empty());
    }

    #[test]
    fn dropping_a_very_deep_tree_does_not_overflow_the_stack() {
        let mut node = Node::new(SEQUENCE, Body::Constructed(Vec::new()));
        for _ in 0..1_000_000 {
            node = Node::new(SEQUENCE, Body::Constructed(vec![node]));
        }
        drop(node);
    }

    #[test]
    fn dropping_a_wide_and_deep_tree_drops_every_node() {
        let mut node = Node::new(SEQUENCE, Body::Constructed(Vec::new()));
        for _ in 0..1000 {
            let leaf = Node::new(SEQUENCE, Body::Raw(vec![0]));
            node = Node::new(SEQUENCE, Body::Constructed(vec![leaf, node]));
        }
        drop(node);
    }
}
