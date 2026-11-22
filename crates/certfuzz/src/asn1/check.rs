// SPDX-License-Identifier: Apache-2.0
//! Checkers: DER rules the reader cannot decide because they depend on the
//! schema (which SET OF a node is, which type an implicitly tagged node
//! has, what a DEFAULT is).
//!
//! A checker takes a [`Node`] (built, or [`Parsed::to_node`]) and returns
//! the labels of the rules it breaks; it never mutates. Judgements are
//! about the bytes the encoder would emit, so a node with
//! [`Order::Der`](super::Order::Der) and the matching
//! [`SetKind`](super::SetKind) is sorted by construction. Clause numbers
//! are X.690 (02/2021) and X.680 (02/2021) and were checked against their
//! text.
//!
//! [`Parsed::to_node`]: super::Parsed::to_node

use std::cmp::Ordering;

use super::content::{
    FORM_WRONG_FOR_TYPE, Form, STRING_WRONG_SEGMENT_TYPE, bit_string_segment, constructed_fact,
    needs_joined, primitive_facts, universal_form,
};
use super::deviation::number;
use super::encode::{EncodeLimits, cmp_zero_padded, encode, layout, set_sort_key};
use super::encoding::Encoding;
use super::label::{CONSTRUCTED_BIT_MISMATCH, Label, LabelKind, Visibility};
use super::length::LengthForm;
use super::node::{Body, Node};
use super::reader::{Limits, parse};
use super::string::StringKind;
use super::tag::Class;
use super::time::TimeKind;

/// Children of a SET are not in ascending tag order (X.690 10.3, with the
/// canonical order of X.680 8.6; Table 1 sits under 8.6 only in the pypdf
/// conversion that `fetch-specs` makes). Valid BER: 8.11.2 leaves the order
/// to the sender. `Schema`: only the schema says which SET is meant to be
/// sorted.
pub const ORDER_SET_UNSORTED: Label = Label {
    id: "asn1.order.set-unsorted",
    clause: &[
        ".duvet/specifications/itu/x690.md#10-3",
        ".duvet/specifications/itu/x680.md#8-6",
    ],
    kind: LabelKind::BerNotDer,
    visibility: Visibility::Schema,
};

/// Elements of a SET OF are not in ascending order of their encodings
/// (X.690 11.6). Valid BER: 8.12.3 says the order need not be preserved.
/// `Schema`: only the schema says a SET is a SET OF.
pub const ORDER_SET_OF_UNSORTED: Label = Label {
    id: "asn1.order.set-of-unsorted",
    clause: &[".duvet/specifications/itu/x690.md#11-6"],
    kind: LabelKind::BerNotDer,
    visibility: Visibility::Schema,
};

/// A SET or SEQUENCE component encoded although it equals its DEFAULT
/// (X.690 11.5). Valid BER: 8.11.3 allows it. `Schema`: only the schema
/// knows the DEFAULT.
pub const DEFAULT_VALUE_PRESENT: Label = Label {
    id: "asn1.default-value-present",
    clause: &[".duvet/specifications/itu/x690.md#11-5"],
    kind: LabelKind::BerNotDer,
    visibility: Visibility::Schema,
};

/// The type of a node whose own tag does not say it, for
/// [`check_universal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UniversalKind {
    /// BOOLEAN.
    Boolean,
    /// INTEGER. Also right for ENUMERATED, which has the same content
    /// rules (X.690 8.4); the reader reports the same facts for a
    /// universal ENUMERATED.
    Integer,
    /// BIT STRING.
    BitString,
    /// NULL.
    Null,
    /// OBJECT IDENTIFIER.
    Oid,
    /// OCTET STRING or a restricted character string.
    String(StringKind),
    /// UTCTime or GeneralizedTime.
    Time(TimeKind),
}

impl UniversalKind {
    fn number(self) -> u32 {
        match self {
            UniversalKind::Boolean => number::BOOLEAN,
            UniversalKind::Integer => number::INTEGER,
            UniversalKind::BitString => number::BIT_STRING,
            UniversalKind::Null => number::NULL,
            UniversalKind::Oid => number::OBJECT_IDENTIFIER,
            UniversalKind::String(kind) => kind.number(),
            UniversalKind::Time(kind) => kind.number(),
        }
    }

    /// Whether the type has no constructed form: a primitive body under a
    /// set constructed bit is still its value. The table is the reader's.
    fn fixed_form(self) -> bool {
        universal_form(self.number()) == Some(Form::Primitive)
    }
}

/// The encodings of `node`'s children, in the order they are emitted.
fn emitted_encodings(node: &Node) -> Vec<Vec<u8>> {
    let Some(layout) = layout(node) else {
        return Vec::new();
    };
    layout
        .emitted_children(node)
        .into_iter()
        .map(|(child, index)| layout.write_subtree(child, index))
        .collect()
}

//~ .duvet/specifications/itu/x690.md#11-6
//~ type=test
//% shall appear in ascending order, the encodings being compared as
//% octet strings with the shorter components being padded at their trailing end with 0-octets.
/// Whether the elements of the SET OF `node` are in ascending order of
/// their encodings, compared as octet strings with the shorter padded at
/// its trailing end with zero octets (X.690 11.6). Equal encodings
/// (duplicates, or ones that differ only by trailing zero octets) are in
/// order. Every child counts as an element, whatever the node's tag or
/// [`SetKind`](super::SetKind); none for a node without children.
pub fn check_set_of(node: &Node) -> Vec<Label> {
    let encodings = emitted_encodings(node);
    let unsorted = encodings
        .windows(2)
        .any(|pair| matches!(pair, [a, b] if cmp_zero_padded(a, b) == Ordering::Greater));
    if unsorted {
        vec![ORDER_SET_OF_UNSORTED]
    } else {
        Vec::new()
    }
}

//~ .duvet/specifications/itu/x690.md#10-3
//~ type=test
//% The encodings of the component values of a set value shall appear in an order determined by their tags
//~ .duvet/specifications/itu/x680.md#8-6
//~ type=test
//% a) those elements or alternatives with universal class tags shall appear first, followed by those with
/// Whether the components of the SET `node` are in ascending order of
/// their tags: class (universal, application, context-specific, private),
/// then number (X.690 10.3, X.680 8.6). Components with equal tags are in
/// order.
///
/// The tag compared is the child's `tag` field, the one the encoder sorts
/// by; for a [`Body::Raw`] child that is not necessarily what its bytes
/// say. The reader saturates the tag number of a Raw node whose tag number
/// overflowed to `u32::MAX`, so such nodes of the same class compare
/// equal whatever their bytes. An untagged CHOICE component sorts by the tag of the alternative
/// chosen, which is what its node carries, so it needs no special care.
pub fn check_set(node: &Node) -> Vec<Label> {
    let Some(layout) = layout(node) else {
        return Vec::new();
    };
    let children = layout.emitted_children(node);
    let unsorted = children
        .windows(2)
        .any(|pair| matches!(pair, [(a, _), (b, _)] if set_sort_key(a) > set_sort_key(b)));
    if unsorted {
        vec![ORDER_SET_UNSORTED]
    } else {
        Vec::new()
    }
}

//~ .duvet/specifications/itu/x690.md#11-5
//~ type=test
//% The encoding of a set value or sequence value shall not include an encoding for any component value which is equal to its
//% default value.
/// Whether `node`, a SET or SEQUENCE component, is encoded although it
/// equals its DEFAULT (X.690 11.5). `default_encoding` is the complete
/// encoding (identifier, length and contents) of the default value as it
/// would appear in this position, with the component's tag; it is parsed
/// with the reader's default [`Limits`], and a default that does not parse
/// as exactly one TLV gives no labels.
///
/// Both sides are compared after normalising their framing: every node of
/// `node` and of the parsed default gets the default [`Encoding`] (minimal
/// tag and length, DER order, no indefinite length) and the constructed
/// bit of its body, and the results are encoded and compared. A default
/// that is encoded in BER (`01 81 01 00` for `01 01 00`) is therefore
/// reported, its framing being the business of its own labels. Equality of
/// values beyond encoding (the trailing zero bits of a named-bit BIT
/// STRING, say) needs the schema and is not judged. Content labels are not
/// compared.
///
/// The label is `asn1.default-value-present`, not a `pki.` one: the check
/// is generic, and pki only supplies the default.
pub fn check_default_absent(node: &Node, default_encoding: &[u8]) -> Vec<Label> {
    let limits = EncodeLimits {
        max_output: default_encoding.len(),
    };
    let Ok(parsed) = parse(default_encoding, Limits::default()) else {
        return Vec::new();
    };
    let Some(default) = parsed.to_node() else {
        return Vec::new();
    };
    let (Some(default), Some(node)) = (normalised(&default), normalised(node)) else {
        return Vec::new();
    };
    match (encode(&default, &limits), encode(&node, &limits)) {
        (Ok(default), Ok(node)) if default == node => vec![DEFAULT_VALUE_PRESENT],
        _ => Vec::new(),
    }
}

/// A copy of `root` with the default [`Encoding`] on every node and the
/// constructed bit of its body in its tag (a [`Body::Raw`] node keeps its
/// tag, which is not emitted), content labels dropped. Iterative.
fn normalised(root: &Node) -> Option<Node> {
    let mut stack: Vec<(&Node, Vec<Node>)> = vec![(root, Vec::new())];
    while let Some((source, done)) = stack.last() {
        let source: &Node = source;
        if let Body::Constructed(children) = &source.body
            && let Some(child) = children.get(done.len())
        {
            stack.push((child, Vec::new()));
            continue;
        }
        let (source, done) = stack.pop()?;
        let body = match &source.body {
            Body::Primitive(bytes) => Body::Primitive(bytes.clone()),
            Body::Raw(bytes) => Body::Raw(bytes.clone()),
            Body::Constructed(_) => Body::Constructed(done),
        };
        let mut tag = source.tag;
        match body {
            Body::Primitive(_) => tag.constructed = false,
            Body::Constructed(_) => tag.constructed = true,
            Body::Raw(_) => {}
        }
        let copy = Node {
            tag,
            body,
            encoding: Encoding::default(),
            set_kind: source.set_kind,
            content_labels: Vec::new(),
        };
        match stack.last_mut() {
            Some((_, siblings)) => siblings.push(copy),
            None => return Some(copy),
        }
    }
    None
}

/// The content labels of a string of type `kind`, whatever the tag of
/// `node` (an implicitly tagged string, say). Same as
/// `check_universal(node, UniversalKind::String(kind))`.
pub fn check_charset(node: &Node, kind: StringKind) -> Vec<Label> {
    check_universal(node, UniversalKind::String(kind))
}

/// The content labels of `node` read as a value of type `kind`, whatever
/// its tag: the labels the reader reports as facts for a universal node of
/// that type, so an implicitly tagged node can be judged like the
/// universal one.
///
/// A primitive node is judged on its contents, and gets the wrong-form
/// fact if its type is fixed-form and the emitted constructed bit is set.
/// A constructed node of a segmented type (BIT STRING, OCTET STRING, the character strings, the
/// time types) gets the label for the constructed form (forbidden by X.690
/// 10.2), `asn1.string.wrong-segment-type` if a component is not a segment,
/// and the content labels of the segments joined; nested constructed
/// segments add the constructed label once each, and the segments of a BIT
/// STRING their own labels.
///
/// A constructed node of a type that has no constructed form (BOOLEAN,
/// INTEGER, NULL, OBJECT IDENTIFIER) is judged like the universal node with
/// the same octets: the reader reads that as a primitive node with the
/// constructed bit set. It gets `asn1.constructed-bit.mismatch` (X.690
/// 8.1.2.5, which is the label the reader gives; the fixed-form rules 8.2.1,
/// 8.3.1, 8.4, 8.8.1 and 8.19.1 are not in its clause) and
/// `asn1.form.wrong-for-type` (those rules) if the emitted constructed bit
/// is set, and the content labels of the encodings of its
/// children taken as contents octets: `a0 02 05 00` as `[0] IMPLICIT
/// BOOLEAN` gets the mismatch and `asn1.boolean.wrong-length`, as `21 02 05
/// 00` does when parsed.
///
/// [`Body::Raw`] nodes, nodes with an indefinite length (except for the
/// mismatch above), and primitive nodes of a segmented type with the
/// constructed bit (contents that are not TLVs) have no value to judge and
/// give no labels.
pub fn check_universal(node: &Node, kind: UniversalKind) -> Vec<Label> {
    let tag_number = kind.number();
    match &node.body {
        Body::Raw(_) => Vec::new(),
        Body::Primitive(bytes) => {
            let bit = node.encoding.resolved_constructed_bit(&node.tag);
            let mut facts = Vec::new();
            if bit && kind.fixed_form() {
                facts.push(FORM_WRONG_FOR_TYPE);
            }
            let skipped = matches!(node.encoding.length, LengthForm::Indefinite { .. })
                || (bit && !kind.fixed_form());
            if !skipped {
                facts.extend(primitive_facts(tag_number, bytes));
            }
            facts
        }
        Body::Constructed(_) if kind.fixed_form() => fixed_form_constructed(node, tag_number),
        Body::Constructed(children) => segmented(children, tag_number),
    }
}

/// A constructed body under a type that has no constructed form: the
/// reader sees the same octets as a universal node of that type with the
/// constructed bit set, whose contents are the encodings of the children.
/// So the facts are the constructed-bit mismatch and the wrong-form fact,
/// if the bit is set in the emitted identifier, and the content facts of
/// those octets.
fn fixed_form_constructed(node: &Node, tag_number: u32) -> Vec<Label> {
    let mut facts = Vec::new();
    if node.encoding.resolved_constructed_bit(&node.tag) {
        facts.push(CONSTRUCTED_BIT_MISMATCH);
        facts.push(FORM_WRONG_FOR_TYPE);
    }
    if !matches!(node.encoding.length, LengthForm::Indefinite { .. }) {
        let contents: Vec<u8> = emitted_encodings(node).concat();
        facts.extend(primitive_facts(tag_number, &contents));
    }
    facts
}

fn segmented(children: &[Node], tag_number: u32) -> Vec<Label> {
    let bit_string = tag_number == number::BIT_STRING;
    let Some(constructed) = constructed_fact(tag_number) else {
        return Vec::new();
    };
    let segment_number = if bit_string {
        number::BIT_STRING
    } else {
        number::OCTET_STRING
    };
    let join = needs_joined(tag_number);
    let mut wrong_type = false;
    let mut nested = 0;
    let mut joined = Vec::new();
    let mut primitives: Vec<&[u8]> = Vec::new();
    let mut stack: Vec<&Node> = children.iter().rev().collect();
    while let Some(current) = stack.pop() {
        let is_segment = !matches!(current.body, Body::Raw(_))
            && current.tag.class == Class::Universal
            && current.tag.number == segment_number;
        if !is_segment {
            wrong_type = true;
            continue;
        }
        match &current.body {
            Body::Constructed(inner) => {
                nested += 1;
                stack.extend(inner.iter().rev());
            }
            Body::Primitive(bytes)
                if !current.encoding.resolved_constructed_bit(&current.tag)
                    && !matches!(current.encoding.length, LengthForm::Indefinite { .. }) =>
            {
                primitives.push(bytes);
                if join {
                    joined.extend_from_slice(bytes);
                }
            }
            Body::Primitive(_) | Body::Raw(_) => {}
        }
    }
    let mut facts = vec![constructed];
    //~ .duvet/specifications/itu/x690.md#8-6-4-1
    //~ type=test
    //% In this recursive application, each segment is treated as if it were a bitstring value.
    //~ .duvet/specifications/itu/x690.md#8-7-3-2
    //~ type=test
    //% In this recursive application, each segment is treated as if it were an octetstring value.
    //~ .duvet/specifications/itu/x690.md#8-23-3
    //~ type=test
    //% Each character string type shall be encoded as if it had been declared:
    if wrong_type {
        facts.push(STRING_WRONG_SEGMENT_TYPE);
    }
    if join {
        facts.extend(primitive_facts(tag_number, &joined));
    }
    facts.extend(std::iter::repeat_n(constructed, nested));
    if bit_string {
        for (position, contents) in primitives.iter().enumerate() {
            let last = position + 1 == primitives.len();
            facts.extend(bit_string_segment(contents, last));
        }
    }
    facts
}

#[cfg(test)]
mod tests {
    use super::super::construct::{implicit, sequence, set, set_of};
    use super::super::encoding::{ConstructedBit, Order};
    use super::super::node::SetKind;
    use super::super::primitive::{
        BitStringDeviation, BooleanDeviation, IntegerDeviation, OidDeviation, bit_string,
        bit_string_with, boolean, boolean_with, integer_u64, integer_with, null, oid, oid_with,
    };
    use super::super::reader::{Limits, parse};
    use super::super::string::{StringDeviation, ia5, octet_string, printable, string_with, utf8};
    use super::super::tag::Tag;
    use super::super::time::{CivilTime, TimeDeviation, generalized_time, utc_time, utc_time_with};
    use super::*;

    fn ids(labels: &[Label]) -> Vec<&'static str> {
        labels.iter().map(|l| l.id).collect()
    }

    fn raw(bytes: &[u8]) -> Node {
        Node::new(
            Tag {
                class: Class::Universal,
                constructed: false,
                number: 0,
            },
            Body::Raw(bytes.to_vec()),
        )
    }

    fn tagged(class: Class, number: u32) -> Node {
        Node::new(
            Tag {
                class,
                constructed: false,
                number,
            },
            Body::Primitive(Vec::new()),
        )
    }

    fn as_given(kind: SetKind, children: Vec<Node>) -> Node {
        let mut node = sequence(children);
        node.set_kind = kind;
        node.encoding.order = Order::AsGiven;
        node
    }

    fn time() -> CivilTime {
        CivilTime {
            year: 2025,
            month: 3,
            day: 4,
            hour: 5,
            minute: 6,
            second: 7,
            nanos: 0,
        }
    }

    #[test]
    fn set_of_in_ascending_order_is_accepted() {
        let node = as_given(
            SetKind::SetOf,
            vec![integer_u64(1), integer_u64(2), octet_string(b"a")],
        );
        assert!(check_set_of(&node).is_empty());
    }

    #[test]
    fn set_of_out_of_order_is_reported() {
        let node = as_given(SetKind::SetOf, vec![integer_u64(2), integer_u64(1)]);
        assert_eq!(ids(&check_set_of(&node)), ["asn1.order.set-of-unsorted"]);
    }

    #[test]
    fn set_of_duplicates_are_in_order() {
        let node = as_given(SetKind::SetOf, vec![integer_u64(1), integer_u64(1)]);
        assert!(check_set_of(&node).is_empty());
    }

    #[test]
    fn set_of_pads_the_shorter_encoding_with_zero_octets() {
        let ordered =
            |a: &[u8], b: &[u8]| check_set_of(&as_given(SetKind::SetOf, vec![raw(a), raw(b)]));
        // Equal after padding: in order either way, although plain
        // lexicographic comparison would put [1, 2] first.
        assert!(ordered(&[1, 2, 0], &[1, 2]).is_empty());
        assert!(ordered(&[1, 2], &[1, 2, 0]).is_empty());
        assert!(ordered(&[1, 2, 0, 0], &[1, 2, 0]).is_empty());
        // A non-zero octet after the shared prefix decides.
        assert!(ordered(&[1, 2], &[1, 2, 1]).is_empty());
        assert_eq!(ordered(&[1, 2, 1], &[1, 2]).len(), 1);
        // A longer encoding does not sort after a shorter one by length.
        assert_eq!(ordered(&[1, 3], &[1, 2, 9]).len(), 1);
        assert!(ordered(&[1, 2, 9], &[1, 3]).is_empty());
    }

    #[test]
    fn set_of_compares_the_encodings_as_emitted() {
        // 02 81 01 01 sorts after 02 01 05 although its value is smaller.
        let mut long = integer_u64(1);
        long.encoding.length = super::super::LengthForm::Long { octets: 1 };
        let node = as_given(SetKind::SetOf, vec![long, integer_u64(5)]);
        assert_eq!(check_set_of(&node).len(), 1);
    }

    #[test]
    fn set_of_with_der_order_is_sorted_by_construction() {
        assert!(check_set_of(&set_of(vec![integer_u64(9), integer_u64(1)])).is_empty());
    }

    #[test]
    fn set_of_checker_ignores_the_set_kind_and_childless_nodes() {
        let mut node = sequence(vec![integer_u64(2), integer_u64(1)]);
        assert_eq!(check_set_of(&node).len(), 1);
        node.tag.number = 17;
        assert_eq!(check_set_of(&node).len(), 1);
        assert!(check_set_of(&sequence(Vec::new())).is_empty());
        assert!(check_set_of(&integer_u64(1)).is_empty());
    }

    #[test]
    fn set_of_parsed_from_bytes_is_judged() {
        let sorted = [0x31, 6, 2, 1, 1, 2, 1, 2];
        let unsorted = [0x31, 6, 2, 1, 2, 2, 1, 1];
        let judged = |bytes: &[u8]| {
            let parsed = parse(bytes, Limits::default()).unwrap();
            check_set_of(&parsed.to_node().unwrap())
        };
        assert!(judged(&sorted).is_empty());
        assert_eq!(judged(&unsorted).len(), 1);
    }

    #[test]
    fn set_in_ascending_tag_order_is_accepted() {
        let node = as_given(
            SetKind::Set,
            vec![
                tagged(Class::Universal, 9),
                tagged(Class::Application, 0),
                tagged(Class::ContextSpecific, 0),
                tagged(Class::ContextSpecific, 1),
                tagged(Class::Private, 0),
            ],
        );
        assert!(check_set(&node).is_empty());
    }

    #[test]
    fn set_out_of_tag_order_is_reported() {
        let by_number = as_given(
            SetKind::Set,
            vec![
                tagged(Class::ContextSpecific, 1),
                tagged(Class::ContextSpecific, 0),
            ],
        );
        assert_eq!(ids(&check_set(&by_number)), ["asn1.order.set-unsorted"]);
        let by_class = as_given(
            SetKind::Set,
            vec![
                tagged(Class::ContextSpecific, 0),
                tagged(Class::Application, 5),
            ],
        );
        assert_eq!(check_set(&by_class).len(), 1);
        let universal_last = as_given(
            SetKind::Set,
            vec![tagged(Class::Private, 0), tagged(Class::Universal, 30)],
        );
        assert_eq!(check_set(&universal_last).len(), 1);
    }

    #[test]
    fn set_compares_tags_not_encodings() {
        // Tag 31 is longer than tag 2 but sorts after it; the encodings
        // would compare the other way.
        let node = as_given(
            SetKind::Set,
            vec![
                tagged(Class::ContextSpecific, 2),
                tagged(Class::ContextSpecific, 31),
            ],
        );
        assert!(check_set(&node).is_empty());
    }

    #[test]
    fn set_with_equal_tags_or_der_order_is_accepted() {
        let ties = as_given(
            SetKind::Set,
            vec![
                tagged(Class::ContextSpecific, 1),
                tagged(Class::ContextSpecific, 1),
            ],
        );
        assert!(check_set(&ties).is_empty());
        let der = set(vec![
            tagged(Class::ContextSpecific, 1),
            tagged(Class::Universal, 2),
        ]);
        assert!(check_set(&der).is_empty());
        assert!(check_set(&null()).is_empty());
    }

    #[test]
    fn set_tags_beyond_u32_of_one_class_compare_equal() {
        // Private tags 0x91 80 80 80 00 then 0x90 80 80 80 00, both beyond
        // u32: out of order by their octets, equal by the saturated tag.
        let input = [
            0x31, 0x10, 0xDF, 0x91, 0x80, 0x80, 0x80, 0x00, 0x01, 0xAA, 0xDF, 0x90, 0x80, 0x80,
            0x80, 0x00, 0x01, 0xBB,
        ];
        let parsed = parse(&input, Limits::default()).unwrap();
        let mut node = parsed.to_node().unwrap();
        node.set_kind = SetKind::Set;
        assert!(check_set(&node).is_empty());
    }

    #[test]
    fn default_value_present_is_reported() {
        let default = [0x02, 0x01, 0x00];
        assert_eq!(
            ids(&check_default_absent(&integer_u64(0), &default)),
            ["asn1.default-value-present"]
        );
        assert!(check_default_absent(&integer_u64(1), &default).is_empty());
        assert!(check_default_absent(&boolean(false), &default).is_empty());
        assert!(check_default_absent(&sequence(vec![integer_u64(0)]), &default).is_empty());
    }

    #[test]
    fn default_comparison_ignores_how_the_node_is_framed() {
        let default = [0x01, 0x01, 0x00];
        assert_eq!(check_default_absent(&boolean(false), &default).len(), 1);
        let mut long = boolean(false);
        long.encoding.length = super::super::LengthForm::Long { octets: 1 };
        assert_eq!(check_default_absent(&long, &default).len(), 1);
        let mut padded = boolean(false);
        padded.encoding.tag_form = super::super::TagForm::HighForm { padding: 2 };
        assert_eq!(check_default_absent(&padded, &default).len(), 1);
        let mut bit = boolean(false);
        bit.encoding.constructed_bit = ConstructedBit::Set;
        assert_eq!(check_default_absent(&bit, &default).len(), 1);
        assert!(check_default_absent(&boolean(true), &default).is_empty());
    }

    #[test]
    fn default_encoded_in_ber_is_still_the_default() {
        let long_default = [0x01, 0x81, 0x01, 0x00];
        assert_eq!(
            check_default_absent(&boolean(false), &long_default).len(),
            1
        );
        let mut long = boolean(false);
        long.encoding.length = super::super::LengthForm::Long { octets: 1 };
        assert_eq!(check_default_absent(&long, &long_default).len(), 1);
        assert!(check_default_absent(&boolean(true), &long_default).is_empty());
        // 30 80 02 01 00 00 00: an indefinite-length SEQUENCE.
        let indefinite = [0x30, 0x80, 0x02, 0x01, 0x00, 0x00, 0x00];
        let node = sequence(vec![integer_u64(0)]);
        assert_eq!(check_default_absent(&node, &indefinite).len(), 1);
        assert!(check_default_absent(&sequence(vec![integer_u64(1)]), &indefinite).is_empty());
    }

    #[test]
    fn default_in_a_set_of_is_compared_in_der_order() {
        let default = [0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02];
        let node = set_of(vec![integer_u64(2), integer_u64(1)]);
        assert_eq!(check_default_absent(&node, &default).len(), 1);
        let mut as_given = node;
        as_given.encoding.order = Order::AsGiven;
        assert_eq!(check_default_absent(&as_given, &default).len(), 1);
    }

    #[test]
    fn default_that_does_not_parse_gives_no_labels() {
        let node = boolean(false);
        assert!(check_default_absent(&node, &[]).is_empty());
        assert!(check_default_absent(&node, &[0x01, 0x01]).is_empty());
        // Two TLVs are not one default.
        assert!(check_default_absent(&node, &[0x01, 0x01, 0x00, 0x01, 0x01, 0x00]).is_empty());
    }

    #[test]
    fn default_checker_judges_an_implicitly_tagged_component() {
        let tag = Tag {
            class: Class::ContextSpecific,
            constructed: false,
            number: 1,
        };
        let node = implicit(tag, boolean(false));
        assert_eq!(check_default_absent(&node, &[0x81, 0x01, 0x00]).len(), 1);
        assert!(check_default_absent(&node, &[0x01, 0x01, 0x00]).is_empty());
    }

    fn context(number: u32, node: Node) -> Node {
        implicit(
            Tag {
                class: Class::ContextSpecific,
                constructed: false,
                number,
            },
            node,
        )
    }

    #[test]
    fn charset_of_an_implicitly_tagged_string_follows_the_given_kind() {
        let bad = string_with(printable(b"a"), StringDeviation::OutsideAlphabet).unwrap();
        let tagged = context(0, bad);
        assert_eq!(
            ids(&check_charset(&tagged, StringKind::Printable)),
            ["asn1.string.outside-alphabet"]
        );
        assert!(check_charset(&tagged, StringKind::Teletex).is_empty());
        assert!(check_charset(&context(0, printable(b"a b")), StringKind::Printable).is_empty());
        assert!(check_charset(&context(0, ia5(b"a@b")), StringKind::Printable).len() == 1);
    }

    #[test]
    fn charset_reports_every_string_rule() {
        let utf = |deviation| string_with(utf8("x"), deviation).unwrap();
        let cases = [
            (
                utf(StringDeviation::Utf8Overlong),
                StringKind::Utf8,
                "asn1.string.utf8-overlong",
            ),
            (
                utf(StringDeviation::Utf8Surrogate),
                StringKind::Utf8,
                "asn1.string.utf8-surrogate",
            ),
            (
                utf(StringDeviation::Utf8Invalid),
                StringKind::Utf8,
                "asn1.string.utf8-invalid",
            ),
        ];
        for (node, kind, id) in cases {
            assert_eq!(ids(&check_charset(&context(1, node), kind)), [id]);
        }
        let nul = string_with(printable(b"abc"), StringDeviation::EmbeddedNul).unwrap();
        assert_eq!(
            ids(&check_charset(&context(1, nul), StringKind::Printable)),
            ["asn1.string.embedded-nul"]
        );
    }

    #[test]
    fn charset_joins_the_segments_of_a_constructed_string() {
        // U+00E9 is C3 A9; split over two segments it is still one valid
        // character.
        let split = string_with(
            utf8("\u{e9}"),
            StringDeviation::Constructed { max_segment: 1 },
        )
        .unwrap();
        assert_eq!(
            ids(&check_charset(&context(2, split), StringKind::Utf8)),
            ["asn1.string.constructed"]
        );
        let bad = string_with(printable(b"ab"), StringDeviation::OutsideAlphabet).unwrap();
        let bad = string_with(bad, StringDeviation::Constructed { max_segment: 1 }).unwrap();
        assert_eq!(
            ids(&check_charset(&context(2, bad), StringKind::Printable)),
            ["asn1.string.constructed", "asn1.string.outside-alphabet"]
        );
    }

    #[test]
    fn charset_reports_components_that_are_not_segments() {
        let node = Node::new(
            Tag {
                class: Class::ContextSpecific,
                constructed: true,
                number: 3,
            },
            Body::Constructed(vec![octet_string(b"a"), ia5(b"b")]),
        );
        assert_eq!(
            ids(&check_charset(&node, StringKind::Ia5)),
            ["asn1.string.constructed", "asn1.string.wrong-segment-type"]
        );
    }

    #[test]
    fn nested_constructed_segments_add_the_constructed_label() {
        let inner = string_with(
            octet_string(b"ab"),
            StringDeviation::Constructed { max_segment: 1 },
        )
        .unwrap();
        let mut outer = Node::new(
            inner.tag,
            Body::Constructed(vec![inner, octet_string(b"c")]),
        );
        outer.encoding.constructed_bit = ConstructedBit::FromTag;
        assert_eq!(
            ids(&check_charset(&outer, StringKind::OctetString)),
            ["asn1.string.constructed", "asn1.string.constructed"]
        );
    }

    #[test]
    fn charset_ignores_values_it_cannot_judge() {
        assert!(check_charset(&raw(b"\xff"), StringKind::Utf8).is_empty());
        let mut indefinite = utf8("\u{e9}");
        indefinite.body = Body::Primitive(vec![0xFF]);
        indefinite.encoding.length = super::super::LengthForm::Indefinite { eoc: true };
        assert!(check_charset(&indefinite, StringKind::Utf8).is_empty());
    }

    #[test]
    fn universal_checks_cover_fixed_size_types_under_any_tag() {
        let check = |node: Node, kind| ids(&check_universal(&context(4, node), kind));
        assert!(check(boolean(true), UniversalKind::Boolean).is_empty());
        assert_eq!(
            check(
                boolean_with(true, BooleanDeviation::NonFfTrue(1)).unwrap(),
                UniversalKind::Boolean
            ),
            ["asn1.boolean.non-ff-true"]
        );
        assert_eq!(
            check(
                integer_with(&[5], IntegerDeviation::RedundantLeadingOctet).unwrap(),
                UniversalKind::Integer
            ),
            ["asn1.integer.redundant-leading-octet"]
        );
        assert!(check(integer_u64(5), UniversalKind::Integer).is_empty());
        assert!(check(oid(&[1, 2, 3]), UniversalKind::Oid).is_empty());
        assert_eq!(
            check(
                oid_with(&[1, 2, 3], OidDeviation::UnterminatedLast).unwrap(),
                UniversalKind::Oid
            ),
            ["asn1.oid.unterminated-last"]
        );
        assert!(check(bit_string(&[0xF0], 4), UniversalKind::BitString).is_empty());
        assert_eq!(
            check(
                bit_string_with(&[0xF0], 4, BitStringDeviation::NonZeroPadding).unwrap(),
                UniversalKind::BitString
            ),
            ["asn1.bit-string.non-zero-padding"]
        );
        assert_eq!(
            check(boolean(true), UniversalKind::Null),
            ["asn1.null.non-empty"]
        );
    }

    #[test]
    fn universal_checks_judge_times_by_the_given_kind() {
        let bad = utc_time_with(&time(), TimeDeviation::MissingSeconds).unwrap();
        let kind = UniversalKind::Time(TimeKind::Utc);
        assert_eq!(
            ids(&check_universal(&context(0, bad), kind)),
            ["asn1.time.missing-seconds"]
        );
        let good = generalized_time(&time());
        assert!(
            check_universal(
                &context(0, good.clone()),
                UniversalKind::Time(TimeKind::Generalized)
            )
            .is_empty()
        );
        // The same text is not a UTCTime.
        assert_eq!(
            ids(&check_universal(&context(0, good), kind)),
            ["asn1.time.malformed"]
        );
        assert!(check_universal(&context(0, utc_time(&time())), kind).is_empty());
    }

    #[test]
    fn constructed_bit_set_on_a_primitive_body_is_judged_by_type() {
        let mut integer = integer_u64(1);
        integer.body = Body::Primitive(Vec::new());
        integer.encoding.constructed_bit = ConstructedBit::Set;
        assert_eq!(
            ids(&check_universal(&integer, UniversalKind::Integer)),
            ["asn1.form.wrong-for-type", "asn1.integer.empty"]
        );
        let mut string = octet_string(b"x");
        string.encoding.constructed_bit = ConstructedBit::Set;
        assert!(check_universal(&string, UniversalKind::String(StringKind::Utf8)).is_empty());
    }

    fn reader_facts_of_the_universal_form(node: &Node, number: u8) -> Vec<&'static str> {
        let mut bytes = encode(node, &EncodeLimits::default()).unwrap();
        bytes[0] = (bytes[0] & 0x20) | number;
        let parsed = parse(&bytes, Limits::default()).unwrap();
        ids(&parsed.node(0).unwrap().facts)
    }

    #[test]
    fn constructed_bodies_of_fixed_form_types_match_the_reader_on_the_universal_form() {
        let implicit_constructed = |children: Vec<Node>| {
            Node::new(
                Tag {
                    class: Class::ContextSpecific,
                    constructed: true,
                    number: 0,
                },
                Body::Constructed(children),
            )
        };
        let kinds = [
            (UniversalKind::Boolean, 1),
            (UniversalKind::Integer, 2),
            (UniversalKind::Integer, 10),
            (UniversalKind::Null, 5),
            (UniversalKind::Oid, 6),
        ];
        let bodies = || {
            [
                Vec::new(),
                vec![null()],
                vec![raw(&[0xFF, 0x81, 0x00, 0x00])],
                vec![integer_u64(1), integer_u64(2)],
                vec![boolean(true)],
            ]
        };
        for (kind, number) in kinds {
            for children in bodies() {
                for bit in [ConstructedBit::FromTag, ConstructedBit::Clear] {
                    let mut node = implicit_constructed(children.clone());
                    node.encoding.constructed_bit = bit;
                    assert_eq!(
                        ids(&check_universal(&node, kind)),
                        reader_facts_of_the_universal_form(&node, number),
                        "{kind:?} {bit:?} {children:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn implicit_constructed_forms_of_fixed_form_types_are_reported() {
        let constructed = |children: Vec<Node>| {
            Node::new(
                Tag {
                    class: Class::ContextSpecific,
                    constructed: true,
                    number: 0,
                },
                Body::Constructed(children),
            )
        };
        let check = |children: Vec<Node>, kind| ids(&check_universal(&constructed(children), kind));
        let mismatch = "asn1.constructed-bit.mismatch";
        let form = "asn1.form.wrong-for-type";
        // a0 02 05 00
        assert_eq!(
            check(vec![null()], UniversalKind::Boolean),
            [mismatch, form, "asn1.boolean.wrong-length"]
        );
        // a0 00
        assert_eq!(
            check(Vec::new(), UniversalKind::Boolean),
            [mismatch, form, "asn1.boolean.wrong-length"]
        );
        assert_eq!(
            check(Vec::new(), UniversalKind::Integer),
            [mismatch, form, "asn1.integer.empty"]
        );
        // a0 04 ff 81 00 00
        assert_eq!(
            check(vec![raw(&[0xFF, 0x81, 0x00, 0x00])], UniversalKind::Integer),
            [mismatch, form, "asn1.integer.redundant-leading-octet"]
        );
        let mut indefinite = constructed(vec![null()]);
        indefinite.encoding.length = LengthForm::Indefinite { eoc: true };
        assert_eq!(
            ids(&check_universal(&indefinite, UniversalKind::Boolean)),
            [mismatch, form]
        );
    }

    #[test]
    fn checkers_agree_with_the_reader_on_universal_nodes() {
        let t = time();
        let nodes = [
            boolean(true),
            boolean_with(true, BooleanDeviation::NonFfTrue(1)).unwrap(),
            integer_u64(300),
            integer_with(&[5], IntegerDeviation::RedundantLeadingOctet).unwrap(),
            oid(&[1, 2, 840]),
            oid_with(&[1, 2, 3], OidDeviation::UnterminatedLast).unwrap(),
            bit_string(&[0xF0], 4),
            bit_string_with(&[0xF0], 4, BitStringDeviation::NonZeroPadding).unwrap(),
            utf8("ok"),
            string_with(utf8("x"), StringDeviation::Utf8Invalid).unwrap(),
            string_with(printable(b"ab"), StringDeviation::EmbeddedNul).unwrap(),
            string_with(ia5(b"abc"), StringDeviation::Constructed { max_segment: 2 }).unwrap(),
            utc_time(&t),
            utc_time_with(&t, TimeDeviation::MissingSeconds).unwrap(),
            utc_time_with(&t, TimeDeviation::UtcFraction).unwrap(),
            generalized_time(&t),
        ];
        for node in nodes {
            let kind = match node.tag.number {
                1 => UniversalKind::Boolean,
                2 => UniversalKind::Integer,
                3 => UniversalKind::BitString,
                6 => UniversalKind::Oid,
                22 => UniversalKind::String(StringKind::Ia5),
                23 => UniversalKind::Time(TimeKind::Utc),
                24 => UniversalKind::Time(TimeKind::Generalized),
                number => UniversalKind::String(StringKind::from_number(number).unwrap()),
            };
            let bytes = encode(&node, &EncodeLimits::default()).unwrap();
            let parsed = parse(&bytes, Limits::default()).unwrap();
            let fact = parsed.nodes().first().unwrap();
            assert_eq!(
                check_universal(&parsed.to_node().unwrap(), kind),
                fact.content_facts(),
                "{bytes:02x?}"
            );
        }
    }

    #[test]
    fn bit_string_segments_are_checked_for_unused_bits() {
        use super::super::primitive::bit_string;
        let mut outer = Node::new(
            Tag {
                class: Class::ContextSpecific,
                constructed: true,
                number: 0,
            },
            Body::Constructed(vec![bit_string(&[0xF0], 4), bit_string(&[0xF0], 4)]),
        );
        outer.encoding.constructed_bit = ConstructedBit::FromTag;
        assert_eq!(
            ids(&check_universal(&outer, UniversalKind::BitString)),
            [
                "asn1.bit-string.constructed",
                "asn1.bit-string.unused-in-non-final-segment"
            ]
        );
    }
}
