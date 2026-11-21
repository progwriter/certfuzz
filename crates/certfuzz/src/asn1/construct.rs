// SPDX-License-Identifier: Apache-2.0
//! Constructors for SEQUENCE, SET, SET OF and the two kinds of tagging.
//!
//! Clause numbers refer to ITU-T X.690 (02/2021) and were checked against
//! its text. These constructors have no content deviations: their
//! deviations are framing, set on [`Node::encoding`](super::Node::encoding)
//! (for example `order: Order::AsGiven` for an unsorted SET OF, or
//! `constructed_bit: ConstructedBit::Clear` for an explicit tag whose outer
//! node claims to be primitive), and are reported by `collect_labels`.

use super::deviation::{number, universal};
use super::node::{Body, Node, SetKind};
use super::tag::Tag;

/// SEQUENCE of `children` in the order given (X.690 8.9).
pub fn sequence(children: Vec<Node>) -> Node {
    Node::new(
        universal(number::SEQUENCE, true),
        Body::Constructed(children),
    )
}

/// SET of `children`; the encoder orders the components by tag (X.690 8.11,
/// 10.3) unless the node's `encoding.order` is `AsGiven`.
pub fn set(children: Vec<Node>) -> Node {
    let mut node = Node::new(universal(number::SET, true), Body::Constructed(children));
    node.set_kind = SetKind::Set;
    node
}

/// SET OF `children`; the encoder orders the elements by their encodings
/// (X.690 8.12, 11.6) unless the node's `encoding.order` is `AsGiven`.
/// Duplicate elements are kept.
pub fn set_of(children: Vec<Node>) -> Node {
    let mut node = set(children);
    node.set_kind = SetKind::SetOf;
    node
}

/// Explicit tagging (X.690 8.14.3): a constructed node with `tag` (its
/// `constructed` field is ignored) whose only child is `inner`.
pub fn explicit(tag: Tag, inner: Node) -> Node {
    let tag = Tag {
        constructed: true,
        ..tag
    };
    Node::new(tag, Body::Constructed(vec![inner]))
}

/// Implicit tagging (X.690 8.14.4): `inner` with its tag replaced by `tag`.
/// The constructed bit of `inner`'s tag is kept (`tag.constructed` is
/// ignored), and so are its body, framing, set kind and content labels.
///
/// The result is no longer a universal node, so the plain `deviate_*`
/// functions reject it. Apply further content deviations with the `_as`
/// functions, which name the underlying universal type: `deviate_string_as`,
/// `deviate_time_as`, `deviate_boolean_as`, `deviate_integer_as`,
/// `deviate_null_as`, `deviate_oid_as` and `deviate_bit_string_as`. Or
/// deviate `inner` before tagging it.
pub fn implicit(tag: Tag, inner: Node) -> Node {
    let mut node = inner;
    node.tag = Tag {
        constructed: node.tag.constructed,
        ..tag
    };
    node
}

#[cfg(test)]
mod tests {
    use super::super::deviation::der;
    use super::super::encoding::{ConstructedBit, Encoding, Order};
    use super::super::path::collect_labels;
    use super::super::tag::Class;
    use super::super::{
        BitStringDeviation, BooleanDeviation, DeviationError, IntegerDeviation, StringDeviation,
        StringKind, TimeDeviation, TimeKind, bit_string, boolean, boolean_with, deviate_bit_string,
        deviate_bit_string_as, deviate_boolean, deviate_boolean_as, deviate_integer,
        deviate_integer_as, deviate_string, deviate_string_as, deviate_time, deviate_time_as, ia5,
        integer_u64, null, octet_string, printable, utc_time, visible,
    };
    use super::*;

    fn tagged(class: Class, number: u32) -> Tag {
        Tag {
            class,
            constructed: false,
            number,
        }
    }

    #[test]
    fn sequence_keeps_the_order_given() {
        let node = sequence(vec![integer_u64(2), integer_u64(1), null()]);
        assert_eq!(
            der(&node),
            [0x30, 0x08, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01, 0x05, 0x00]
        );
        assert_eq!(der(&sequence(Vec::new())), [0x30, 0x00]);
        assert_eq!(node.set_kind, SetKind::Plain);
    }

    #[test]
    fn set_is_emitted_in_tag_order() {
        let node = set(vec![null(), integer_u64(1), boolean(true)]);
        assert_eq!(
            der(&node),
            [0x31, 0x08, 0x01, 0x01, 0xFF, 0x02, 0x01, 0x01, 0x05, 0x00]
        );
        assert_eq!(node.set_kind, SetKind::Set);
    }

    #[test]
    fn set_orders_by_class_before_number() {
        let context = explicit(tagged(Class::ContextSpecific, 0), null());
        let application = implicit(tagged(Class::Application, 1), null());
        let private = implicit(tagged(Class::Private, 0), null());
        let node = set(vec![private, context, application, null()]);
        assert_eq!(
            der(&node),
            [
                0x31, 0x0A, 0x05, 0x00, 0x41, 0x00, 0xA0, 0x02, 0x05, 0x00, 0xC0, 0x00
            ]
        );
    }

    #[test]
    fn set_of_is_emitted_in_encoding_order_and_keeps_duplicates() {
        let node = set_of(vec![
            integer_u64(2),
            integer_u64(1),
            integer_u64(2),
            integer_u64(256),
        ]);
        assert_eq!(
            der(&node),
            [
                0x31, 0x0D, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x02, 0x01, 0x02, 0x02, 0x02, 0x01,
                0x00
            ]
        );
        assert_eq!(node.set_kind, SetKind::SetOf);
    }

    #[test]
    fn unsorted_set_of_is_a_labeled_framing_deviation() {
        let mut node = set_of(vec![integer_u64(2), integer_u64(1)]);
        node.encoding.order = Order::AsGiven;
        assert_eq!(der(&node), [0x31, 0x06, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01]);
        let labels = collect_labels(&node);
        assert_eq!(labels.len(), 1);
        assert_eq!(labels[0].1.id, "asn1.order.as-given");
    }

    #[test]
    fn set_of_sorts_elements_deviated_after_construction() {
        let mut low = integer_u64(1);
        super::super::deviate_integer(&mut low, super::super::IntegerDeviation::Empty).unwrap();
        let node = set_of(vec![integer_u64(1), low]);
        // 02 00 sorts before 02 01 01 even though it was given second.
        assert_eq!(der(&node), [0x31, 0x05, 0x02, 0x00, 0x02, 0x01, 0x01]);
    }

    #[test]
    fn tagging_matches_the_x690_example() {
        // X.690 8.14.4: Type2 ::= [APPLICATION 3] IMPLICIT VisibleString
        let jones = [0x4A, 0x6F, 0x6E, 0x65, 0x73];
        let type2 = implicit(tagged(Class::Application, 3), visible(b"Jones"));
        assert_eq!(der(&type2), [&[0x43, 0x05][..], &jones].concat());
        // Type3 ::= [2] Type2
        let type3 = explicit(tagged(Class::ContextSpecific, 2), type2.clone());
        assert_eq!(
            der(&type3),
            [&[0xA2, 0x07, 0x43, 0x05][..], &jones].concat()
        );
        // Type4 ::= [APPLICATION 7] IMPLICIT Type3
        let type4 = implicit(tagged(Class::Application, 7), type3);
        assert_eq!(
            der(&type4),
            [&[0x67, 0x07, 0x43, 0x05][..], &jones].concat()
        );
        // Type5 ::= [2] IMPLICIT Type2
        let type5 = implicit(tagged(Class::ContextSpecific, 2), type2);
        assert_eq!(der(&type5), [&[0x82, 0x05][..], &jones].concat());
    }

    #[test]
    fn implicitly_tagged_strings_are_deviated_by_the_underlying_kind() {
        let tag = tagged(Class::ContextSpecific, 2);
        let node = implicit(tag, ia5(b"a"));
        let mut outside = node.clone();
        assert_eq!(
            deviate_string(&mut outside, StringDeviation::OutsideAlphabet),
            Err(DeviationError::WrongType)
        );
        assert_eq!(outside, node);
        deviate_string_as(
            &mut outside,
            StringKind::Ia5,
            StringDeviation::OutsideAlphabet,
        )
        .unwrap();
        assert_eq!(der(&outside), [0x82, 0x02, b'a', 0x80]);
        assert_eq!(outside.content_labels[0].id, "asn1.string.outside-alphabet");

        // IA5String admits NUL, so EmbeddedNul needs a type that excludes it.
        let mut nul = node.clone();
        assert_eq!(
            deviate_string_as(&mut nul, StringKind::Ia5, StringDeviation::EmbeddedNul),
            Err(DeviationError::NotApplicable)
        );
        assert_eq!(nul, node);
        let mut nul = implicit(tag, printable(b"abcd"));
        deviate_string_as(
            &mut nul,
            StringKind::Printable,
            StringDeviation::EmbeddedNul,
        )
        .unwrap();
        assert_eq!(der(&nul), [0x82, 0x05, b'a', b'b', 0, b'c', b'd']);
        assert_eq!(nul.content_labels[0].id, "asn1.string.embedded-nul");
    }

    #[test]
    fn implicitly_tagged_times_booleans_integers_and_bit_strings_use_the_as_functions() {
        let tag = tagged(Class::ContextSpecific, 1);
        let mut node = implicit(tag, boolean(true));
        assert_eq!(
            deviate_boolean(&mut node, BooleanDeviation::NonFfTrue(1)),
            Err(DeviationError::WrongType)
        );
        deviate_boolean_as(&mut node, BooleanDeviation::NonFfTrue(1)).unwrap();
        assert_eq!(der(&node), [0x81, 0x01, 0x01]);

        let mut node = implicit(tagged(Class::ContextSpecific, 0), integer_u64(5));
        assert_eq!(
            deviate_integer(&mut node, IntegerDeviation::RedundantLeadingOctet),
            Err(DeviationError::WrongType)
        );
        deviate_integer_as(&mut node, IntegerDeviation::RedundantLeadingOctet).unwrap();
        assert_eq!(der(&node), [0x80, 0x02, 0x00, 0x05]);
        deviate_integer_as(&mut node, IntegerDeviation::Empty).unwrap();
        assert_eq!(der(&node), [0x80, 0x00]);
        assert_eq!(node.content_labels.len(), 1);

        let mut node = implicit(tag, bit_string(&[0xF0], 4));
        assert_eq!(
            deviate_bit_string(&mut node, BitStringDeviation::NonZeroPadding),
            Err(DeviationError::WrongType)
        );
        deviate_bit_string_as(&mut node, BitStringDeviation::NonZeroPadding).unwrap();
        assert_eq!(der(&node), [0x81, 0x02, 0x04, 0xFF]);

        let mut node = implicit(tag, utc_time(&Default::default()));
        assert_eq!(
            deviate_time(&mut node, TimeDeviation::NoZone),
            Err(DeviationError::WrongType)
        );
        deviate_time_as(&mut node, TimeKind::Utc, TimeDeviation::NoZone).unwrap();
        assert_eq!(node.content_labels[0].id, "asn1.time.utc-no-zone");
    }

    #[test]
    fn as_functions_reject_universal_nodes_of_another_type() {
        let mut universal_integer = integer_u64(1);
        let before = universal_integer.clone();
        assert_eq!(
            deviate_boolean_as(&mut universal_integer, BooleanDeviation::Empty),
            Err(DeviationError::WrongType)
        );
        assert_eq!(
            deviate_string_as(
                &mut universal_integer,
                StringKind::Ia5,
                StringDeviation::OutsideAlphabet
            ),
            Err(DeviationError::WrongType)
        );
        assert_eq!(universal_integer, before);
    }

    #[test]
    fn explicit_ignores_the_constructed_flag_of_the_tag_given() {
        let mut tag = tagged(Class::ContextSpecific, 0);
        tag.constructed = false;
        assert_eq!(der(&explicit(tag, null())), [0xA0, 0x02, 0x05, 0x00]);
    }

    #[test]
    fn implicit_keeps_the_inner_constructed_bit_and_node_properties() {
        let mut tag = tagged(Class::ContextSpecific, 3);
        tag.constructed = true;
        let primitive = implicit(tag, null());
        assert_eq!(der(&primitive), [0x83, 0x00]);
        let constructed = implicit(tagged(Class::ContextSpecific, 3), sequence(vec![null()]));
        assert_eq!(der(&constructed), [0xA3, 0x02, 0x05, 0x00]);

        let inner = boolean_with(true, BooleanDeviation::NonFfTrue(1)).unwrap();
        let retagged = implicit(tagged(Class::ContextSpecific, 1), inner.clone());
        assert_eq!(retagged.content_labels, inner.content_labels);
        assert_eq!(der(&retagged), [0x81, 0x01, 0x01]);

        let retagged_set = implicit(
            tagged(Class::ContextSpecific, 1),
            set_of(vec![integer_u64(2), integer_u64(1)]),
        );
        assert_eq!(retagged_set.set_kind, SetKind::SetOf);
        assert_eq!(
            der(&retagged_set),
            [0xA1, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02]
        );
        let mut framed = octet_string(b"a");
        framed.encoding = Encoding::default();
        framed.encoding.constructed_bit = ConstructedBit::Set;
        assert_eq!(
            implicit(tagged(Class::Private, 1), framed.clone()).encoding,
            framed.encoding
        );
    }

    #[test]
    fn explicit_tag_with_cleared_constructed_bit_is_a_framing_deviation() {
        let mut node = explicit(tagged(Class::ContextSpecific, 0), boolean(true));
        node.encoding.constructed_bit = ConstructedBit::Clear;
        assert_eq!(der(&node), [0x80, 0x03, 0x01, 0x01, 0xFF]);
        let labels = collect_labels(&node);
        assert_eq!(labels.len(), 1);
        assert_eq!(labels[0].1.id, "asn1.constructed-bit.mismatch");
    }

    #[test]
    fn collect_labels_lists_content_labels_in_nested_nodes_by_path() {
        let deviated = boolean_with(true, BooleanDeviation::Empty).unwrap();
        let tree = sequence(vec![
            integer_u64(1),
            explicit(
                tagged(Class::ContextSpecific, 0),
                set_of(vec![integer_u64(1), deviated]),
            ),
        ]);
        let labels = collect_labels(&tree);
        assert_eq!(labels.len(), 1);
        assert_eq!(labels[0].0.0, [1, 0, 1]);
        assert_eq!(labels[0].1.id, "asn1.boolean.wrong-length");
    }

    #[test]
    fn der_constructed_tree_has_no_labels() {
        let tree = sequence(vec![
            integer_u64(1),
            set_of(vec![integer_u64(2), integer_u64(1)]),
            explicit(tagged(Class::ContextSpecific, 0), null()),
        ]);
        assert!(collect_labels(&tree).is_empty());
    }
}
