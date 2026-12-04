// SPDX-License-Identifier: Apache-2.0
//! Constructors and content deviations for OCTET STRING and the restricted
//! character string types.
//!
//! Clause numbers refer to ITU-T X.690 (02/2021) and were checked against
//! its text; the character repertoires themselves are defined by X.680 41
//! (Tables 8 to 10), which X.690 8.23 refers to and which was checked
//! against X.680 (02/2021).
//! Constructors take the characters as the type's own code units and do not
//! validate them: DER-ness of the contents is the caller's input, and
//! [`StringDeviation`] is the labeled way to break the character rules.
//!
//! [`deviate_string`] edits a node carrying the universal tag of its type;
//! [`deviate_string_as`] takes the type as a [`StringKind`] and also accepts
//! an implicitly tagged node (see [`implicit`](super::implicit)), whose tag
//! no longer says which string it is.

use super::content::STRING_WRONG_SEGMENT_TYPE;
use super::deviation::{
    DeviationError, contents_as, contents_of, number, primitive, replace_contents, segment,
};
use super::label::{Label, LabelKind, Visibility};
use super::node::Node;

pub(super) const STRING_CONSTRUCTED: Label = Label {
    id: "asn1.string.constructed",
    clause: &[".duvet/specifications/itu/x690.md#10-2"],
    kind: LabelKind::BerNotDer,
    visibility: Visibility::Bytes,
};
pub(super) const UTF8_OVERLONG: Label = Label {
    id: "asn1.string.utf8-overlong",
    clause: &[".duvet/specifications/itu/x690.md#8-23-10"],
    kind: LabelKind::InvalidBer,
    visibility: Visibility::Bytes,
};
pub(super) const UTF8_SURROGATE: Label = Label {
    id: "asn1.string.utf8-surrogate",
    clause: &[".duvet/specifications/itu/x690.md#8-23-10"],
    kind: LabelKind::InvalidBer,
    visibility: Visibility::Bytes,
};
pub(super) const UTF8_INVALID: Label = Label {
    id: "asn1.string.utf8-invalid",
    clause: &[".duvet/specifications/itu/x690.md#8-23-10"],
    kind: LabelKind::InvalidBer,
    visibility: Visibility::Bytes,
};
pub(super) const BMP_ODD_LENGTH: Label = Label {
    id: "asn1.string.bmp-odd-length",
    clause: &[".duvet/specifications/itu/x690.md#8-23-8"],
    kind: LabelKind::InvalidBer,
    visibility: Visibility::Bytes,
};
pub(super) const UNIVERSAL_BAD_LENGTH: Label = Label {
    id: "asn1.string.universal-bad-length",
    clause: &[".duvet/specifications/itu/x690.md#8-23-7"],
    kind: LabelKind::InvalidBer,
    visibility: Visibility::Bytes,
};
pub(super) const OUTSIDE_ALPHABET: Label = Label {
    id: "asn1.string.outside-alphabet",
    clause: &[
        ".duvet/specifications/itu/x690.md#8-23-1",
        ".duvet/specifications/itu/x680.md#41",
        ".duvet/specifications/itu/x680.md#41-2",
        ".duvet/specifications/itu/x680.md#41-4",
    ],
    kind: LabelKind::InvalidBer,
    visibility: Visibility::Bytes,
};
pub(super) const EMBEDDED_NUL: Label = Label {
    id: "asn1.string.embedded-nul",
    clause: &[
        ".duvet/specifications/itu/x690.md#8-23-1",
        ".duvet/specifications/itu/x680.md#41",
        ".duvet/specifications/itu/x680.md#41-2",
        ".duvet/specifications/itu/x680.md#41-4",
    ],
    kind: LabelKind::InvalidBer,
    visibility: Visibility::Bytes,
};

/// The OCTET STRING or restricted character string type of a node, for
/// [`deviate_string_as`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StringKind {
    /// OCTET STRING.
    OctetString,
    /// UTF8String.
    Utf8,
    /// NumericString.
    Numeric,
    /// PrintableString.
    Printable,
    /// TeletexString.
    Teletex,
    /// IA5String.
    Ia5,
    /// VisibleString.
    Visible,
    /// UniversalString.
    Universal,
    /// BMPString.
    Bmp,
}

impl StringKind {
    pub(super) fn number(self) -> u32 {
        match self {
            StringKind::OctetString => number::OCTET_STRING,
            StringKind::Utf8 => number::UTF8_STRING,
            StringKind::Numeric => number::NUMERIC_STRING,
            StringKind::Printable => number::PRINTABLE_STRING,
            StringKind::Teletex => number::TELETEX_STRING,
            StringKind::Ia5 => number::IA5_STRING,
            StringKind::Visible => number::VISIBLE_STRING,
            StringKind::Universal => number::UNIVERSAL_STRING,
            StringKind::Bmp => number::BMP_STRING,
        }
    }

    pub(super) fn from_number(tag_number: u32) -> Option<StringKind> {
        [
            StringKind::OctetString,
            StringKind::Utf8,
            StringKind::Numeric,
            StringKind::Printable,
            StringKind::Teletex,
            StringKind::Ia5,
            StringKind::Visible,
            StringKind::Universal,
            StringKind::Bmp,
        ]
        .into_iter()
        .find(|kind| kind.number() == tag_number)
    }
}

/// Content deviations of OCTET STRING and the restricted character string
/// types (UTF8String, NumericString, PrintableString, TeletexString,
/// IA5String, VisibleString, UniversalString, BMPString). Character-set
/// deviations append (or, for NUL, insert) octets to the current contents
/// and are not applicable to types they do not make sense for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StringDeviation {
    /// Constructed form (BER only, X.690 8.7.3, 8.23.6, forbidden by 10.2):
    /// the contents are split into primitive OCTET STRING segments of at
    /// most `max_segment` octets; an empty string has no segments.
    Constructed {
        /// Largest segment, in octets; 0 is treated as 1.
        max_segment: usize,
    },
    /// UTF8String only: append the overlong encoding `C0 80` of U+0000.
    Utf8Overlong,
    /// UTF8String only: append the encoded surrogate `ED A0 80`.
    Utf8Surrogate,
    /// UTF8String only: append the octet `FF`, which never occurs in UTF-8.
    Utf8Invalid,
    /// BMPString only: append one octet so the length is odd. Not
    /// applicable if it already is.
    BmpOddLength,
    /// UniversalString only: append one octet so the length is not a
    /// multiple of four. Not applicable if it already is not.
    UniversalBadLength,
    /// Append one character outside the repertoire: `*` for
    /// PrintableString, `A` for NumericString, `0x7F` for VisibleString,
    /// `0x80` for IA5String. Not applicable to other types.
    OutsideAlphabet,
    /// NumericString, PrintableString and VisibleString only (their
    /// repertoires exclude NUL): insert a NUL octet in the middle of the
    /// contents.
    EmbeddedNul,
    /// Constructed form as [`Self::Constructed`], but the segments carry
    /// the string's own universal tag instead of OCTET STRING (X.690
    /// 8.23.3). The node carries the label of the constructed form and this
    /// one. Not applicable to OCTET STRING, whose segments have its tag, or
    /// to an empty string, which has no segments.
    WrongSegmentType {
        /// Largest segment, in octets; 0 is treated as 1.
        max_segment: usize,
    },
}

impl StringDeviation {
    /// The label this deviation records.
    pub fn label(&self) -> Label {
        match self {
            //~ .duvet/specifications/itu/x690.md#10-2
            //~ type=test
            //% For bitstring, octetstring and restricted character string types, the constructed form of encoding shall not be used.
            StringDeviation::Constructed { .. } => STRING_CONSTRUCTED,
            //~ .duvet/specifications/itu/x690.md#8-23-10
            //~ type=test
            //% each character shall be encoded in the smallest number of octets available for that
            StringDeviation::Utf8Overlong => UTF8_OVERLONG,
            //~ .duvet/specifications/itu/x690.md#8-23-10
            //~ type=test
            //% For the UTF8String type, the octet string shall contain the octets specified in ISO/IEC 10646, Annex D.
            StringDeviation::Utf8Surrogate => UTF8_SURROGATE,
            //~ .duvet/specifications/itu/x690.md#8-23-10
            //~ type=test
            //% For the UTF8String type, the octet string shall contain the octets specified in ISO/IEC 10646, Annex D.
            StringDeviation::Utf8Invalid => UTF8_INVALID,
            //~ .duvet/specifications/itu/x690.md#8-23-8
            //~ type=test
            //% For the BMPString type, the octet string shall contain the octets specified in ISO/IEC 10646, using the 2-octet BMP
            StringDeviation::BmpOddLength => BMP_ODD_LENGTH,
            //~ .duvet/specifications/itu/x690.md#8-23-7
            //~ type=test
            //% octet canonical form (see 13.2 of ISO/IEC 10646). Signatures shall not be used.
            StringDeviation::UniversalBadLength => UNIVERSAL_BAD_LENGTH,
            //~ .duvet/specifications/itu/x690.md#8-23-1
            //~ type=test
            //% The data value consists of a string of characters from the character set specified in the ASN.1 type definition.
            //~ .duvet/specifications/itu/x680.md#41
            //~ type=test
            //% VisibleString (ISO646String) 26 6 + SPACE
            //~ .duvet/specifications/itu/x680.md#41-2
            //~ type=test
            //% Table 9 lists the characters which can appear in the NumericString type and NumericString character abstract syntax.
            //~ .duvet/specifications/itu/x680.md#41-4
            //~ type=test
            //% Table 10 lists the characters which can appear in the PrintableString type and PrintableString character abstract syntax.
            StringDeviation::OutsideAlphabet => OUTSIDE_ALPHABET,
            //~ .duvet/specifications/itu/x690.md#8-23-1
            //~ type=test
            //% The data value consists of a string of characters from the character set specified in the ASN.1 type definition.
            //~ .duvet/specifications/itu/x680.md#41
            //~ type=test
            //% VisibleString (ISO646String) 26 6 + SPACE
            //~ .duvet/specifications/itu/x680.md#41-2
            //~ type=test
            //% Table 9 lists the characters which can appear in the NumericString type and NumericString character abstract syntax.
            //~ .duvet/specifications/itu/x680.md#41-4
            //~ type=test
            //% Table 10 lists the characters which can appear in the PrintableString type and PrintableString character abstract syntax.
            StringDeviation::EmbeddedNul => EMBEDDED_NUL,
            StringDeviation::WrongSegmentType { .. } => STRING_WRONG_SEGMENT_TYPE,
        }
    }
}

/// OCTET STRING, primitive (X.690 8.7.2, 10.2).
pub fn octet_string(bytes: &[u8]) -> Node {
    primitive(number::OCTET_STRING, bytes.to_vec())
}

/// UTF8String of `text`.
pub fn utf8(text: &str) -> Node {
    primitive(number::UTF8_STRING, text.as_bytes().to_vec())
}

/// PrintableString with the given octets, verbatim.
pub fn printable(bytes: &[u8]) -> Node {
    primitive(number::PRINTABLE_STRING, bytes.to_vec())
}

/// IA5String with the given octets, verbatim.
pub fn ia5(bytes: &[u8]) -> Node {
    primitive(number::IA5_STRING, bytes.to_vec())
}

/// BMPString from UCS-2 code units, two octets each, big-endian (X.690
/// 8.23.8).
pub fn bmp(units: &[u16]) -> Node {
    let contents = units.iter().flat_map(|unit| unit.to_be_bytes()).collect();
    primitive(number::BMP_STRING, contents)
}

/// TeletexString with the given octets, verbatim.
pub fn teletex(bytes: &[u8]) -> Node {
    primitive(number::TELETEX_STRING, bytes.to_vec())
}

/// UniversalString from UCS-4 code points, four octets each, big-endian
/// (X.690 8.23.7).
pub fn universal(code_points: &[u32]) -> Node {
    let contents = code_points
        .iter()
        .flat_map(|code_point| code_point.to_be_bytes())
        .collect();
    primitive(number::UNIVERSAL_STRING, contents)
}

/// VisibleString with the given octets, verbatim.
pub fn visible(bytes: &[u8]) -> Node {
    primitive(number::VISIBLE_STRING, bytes.to_vec())
}

/// NumericString with the given octets, verbatim.
pub fn numeric(bytes: &[u8]) -> Node {
    primitive(number::NUMERIC_STRING, bytes.to_vec())
}

/// Applies a deviation to `node`, a string built by one of the constructors
/// of this module, and returns it.
pub fn string_with(mut node: Node, deviation: StringDeviation) -> Result<Node, DeviationError> {
    deviate_string(&mut node, deviation)?;
    Ok(node)
}

/// Applies a deviation to a primitive universal OCTET STRING or restricted
/// character string node.
pub fn deviate_string(node: &mut Node, deviation: StringDeviation) -> Result<(), DeviationError> {
    let kind = StringKind::from_number(node.tag.number).ok_or(DeviationError::WrongType)?;
    contents_of(node, &[kind.number()])?;
    apply_string(node, kind, deviation)
}

/// Applies a deviation to a primitive node whose underlying type is `kind`,
/// whatever its tag class (an implicitly tagged string, say). A universal
/// node must have the tag of `kind`. Kind-dependent rules (alphabets, code
/// unit widths, which types exclude NUL) follow `kind`.
pub fn deviate_string_as(
    node: &mut Node,
    kind: StringKind,
    deviation: StringDeviation,
) -> Result<(), DeviationError> {
    apply_string(node, kind, deviation)
}

fn apply_string(
    node: &mut Node,
    kind: StringKind,
    deviation: StringDeviation,
) -> Result<(), DeviationError> {
    let current = contents_as(node, kind.number())?;
    let appended = |tail: &[u8]| {
        let mut contents = current.to_vec();
        contents.extend_from_slice(tail);
        contents
    };
    let contents = match deviation {
        StringDeviation::Constructed { max_segment } => {
            let segments = current
                .chunks(max_segment.max(1))
                .map(|chunk| primitive(number::OCTET_STRING, chunk.to_vec()))
                .collect();
            segment(node, segments, deviation.label());
            return Ok(());
        }
        StringDeviation::WrongSegmentType { max_segment }
            if kind != StringKind::OctetString && !current.is_empty() =>
        {
            let segments = current
                .chunks(max_segment.max(1))
                .map(|chunk| primitive(kind.number(), chunk.to_vec()))
                .collect();
            segment(node, segments, STRING_CONSTRUCTED);
            node.content_labels.push(deviation.label());
            return Ok(());
        }
        StringDeviation::Utf8Overlong if kind == StringKind::Utf8 => appended(&[0xC0, 0x80]),
        StringDeviation::Utf8Surrogate if kind == StringKind::Utf8 => appended(&[0xED, 0xA0, 0x80]),
        StringDeviation::Utf8Invalid if kind == StringKind::Utf8 => appended(&[0xFF]),
        StringDeviation::BmpOddLength
            if kind == StringKind::Bmp && current.len().is_multiple_of(2) =>
        {
            appended(&[0x00])
        }
        StringDeviation::UniversalBadLength
            if kind == StringKind::Universal && current.len().is_multiple_of(4) =>
        {
            appended(&[0x00])
        }
        StringDeviation::OutsideAlphabet => match kind {
            StringKind::Printable => appended(b"*"),
            StringKind::Numeric => appended(b"A"),
            StringKind::Visible => appended(&[0x7F]),
            StringKind::Ia5 => appended(&[0x80]),
            _ => return Err(DeviationError::NotApplicable),
        },
        StringDeviation::EmbeddedNul
            if matches!(
                kind,
                StringKind::Numeric | StringKind::Printable | StringKind::Visible
            ) =>
        {
            let (head, tail) = current.split_at(current.len() / 2);
            [head, &[0x00], tail].concat()
        }
        _ => return Err(DeviationError::NotApplicable),
    };
    replace_contents(node, contents, deviation.label())
}

#[cfg(test)]
mod tests {
    use super::super::deviation::{der, universal as universal_tag};
    use super::super::integer_u64;
    use super::super::node::Body;
    use super::super::path::collect_labels;
    use super::super::tag::Class;
    use super::*;

    fn contents(node: &Node) -> Vec<u8> {
        match &node.body {
            Body::Primitive(bytes) => bytes.clone(),
            _ => panic!("expected a primitive node"),
        }
    }

    #[test]
    fn string_constructors_use_their_universal_tag() {
        let cases: [(Node, u8); 9] = [
            (octet_string(b"a"), 0x04),
            (utf8("a"), 0x0C),
            (numeric(b"1"), 0x12),
            (printable(b"a"), 0x13),
            (teletex(b"a"), 0x14),
            (ia5(b"a"), 0x16),
            (visible(b"a"), 0x1A),
            (universal(&[0x61]), 0x1C),
            (bmp(&[0x61]), 0x1E),
        ];
        for (node, tag) in cases {
            assert_eq!(der(&node)[0], tag);
            assert!(node.content_labels.is_empty());
        }
    }

    #[test]
    fn visible_string_matches_the_x690_example() {
        // X.690 8.14.4 example, Type1: "Jones".
        assert_eq!(
            der(&visible(b"Jones")),
            [0x1A, 0x05, 0x4A, 0x6F, 0x6E, 0x65, 0x73]
        );
    }

    #[test]
    fn character_strings_encode_their_code_units() {
        assert_eq!(der(&utf8("é")), [0x0C, 0x02, 0xC3, 0xA9]);
        assert_eq!(
            der(&bmp(&[0x0041, 0x20AC])),
            [0x1E, 0x04, 0x00, 0x41, 0x20, 0xAC]
        );
        assert_eq!(
            der(&universal(&[0x41, 0x1F600])),
            [0x1C, 0x08, 0, 0, 0, 0x41, 0, 0x01, 0xF6, 0x00]
        );
        assert_eq!(der(&printable(b"")), [0x13, 0x00]);
        assert_eq!(der(&octet_string(&[0, 255])), [0x04, 0x02, 0x00, 0xFF]);
    }

    #[test]
    fn constructed_form_splits_into_octet_string_segments() {
        let node = string_with(
            utf8("abcde"),
            StringDeviation::Constructed { max_segment: 2 },
        )
        .unwrap();
        assert_eq!(
            der(&node),
            [
                0x2C, 0x0B, 0x04, 0x02, b'a', b'b', 0x04, 0x02, b'c', b'd', 0x04, 0x01, b'e'
            ][..]
        );
        assert_eq!(node.content_labels, [STRING_CONSTRUCTED]);
        assert_eq!(STRING_CONSTRUCTED.kind, LabelKind::BerNotDer);
    }

    #[test]
    fn constructed_form_edge_cases() {
        let node = string_with(
            octet_string(b""),
            StringDeviation::Constructed { max_segment: 4 },
        )
        .unwrap();
        assert_eq!(der(&node), [0x24, 0x00]);
        let node =
            string_with(ia5(b"ab"), StringDeviation::Constructed { max_segment: 0 }).unwrap();
        assert_eq!(der(&node), [0x36, 0x06, 0x04, 0x01, b'a', 0x04, 0x01, b'b']);
    }

    #[test]
    fn wrong_segment_type_uses_the_strings_own_tag_for_its_segments() {
        let node = string_with(
            printable(b"abc"),
            StringDeviation::WrongSegmentType { max_segment: 2 },
        )
        .unwrap();
        assert_eq!(
            der(&node),
            [0x33, 0x07, 0x13, 0x02, b'a', b'b', 0x13, 0x01, b'c'][..]
        );
        assert_eq!(
            node.content_labels,
            [STRING_CONSTRUCTED, STRING_WRONG_SEGMENT_TYPE]
        );
        for node in [octet_string(b"ab"), utf8("")] {
            assert_eq!(
                string_with(node, StringDeviation::WrongSegmentType { max_segment: 1 }),
                Err(DeviationError::NotApplicable)
            );
        }
    }

    #[test]
    fn utf8_deviations_append_invalid_sequences() {
        let cases = [
            (
                StringDeviation::Utf8Overlong,
                &[0xC0, 0x80][..],
                UTF8_OVERLONG,
            ),
            (
                StringDeviation::Utf8Surrogate,
                &[0xED, 0xA0, 0x80],
                UTF8_SURROGATE,
            ),
            (StringDeviation::Utf8Invalid, &[0xFF], UTF8_INVALID),
        ];
        for (deviation, tail, label) in cases {
            let node = string_with(utf8("a"), deviation).unwrap();
            assert_eq!(contents(&node), [b"a", tail].concat());
            assert_eq!(node.content_labels, [label]);
            assert_eq!(label.kind, LabelKind::InvalidBer);
            assert!(std::str::from_utf8(&contents(&node)).is_err());
        }
    }

    #[test]
    fn utf8_deviations_do_not_apply_to_other_strings() {
        for deviation in [
            StringDeviation::Utf8Overlong,
            StringDeviation::Utf8Surrogate,
            StringDeviation::Utf8Invalid,
        ] {
            assert_eq!(
                string_with(ia5(b"a"), deviation),
                Err(DeviationError::NotApplicable)
            );
        }
    }

    #[test]
    fn bmp_and_universal_length_deviations_break_the_code_unit_width() {
        let node = string_with(bmp(&[0x41]), StringDeviation::BmpOddLength).unwrap();
        assert_eq!(der(&node), [0x1E, 0x03, 0x00, 0x41, 0x00]);
        assert_eq!(node.content_labels, [BMP_ODD_LENGTH]);
        let node = string_with(universal(&[0x41]), StringDeviation::UniversalBadLength).unwrap();
        assert_eq!(der(&node), [0x1C, 0x05, 0, 0, 0, 0x41, 0x00]);
        assert_eq!(node.content_labels, [UNIVERSAL_BAD_LENGTH]);
    }

    #[test]
    fn width_deviations_are_not_applicable_when_already_broken_or_misplaced() {
        let mut broken = string_with(bmp(&[]), StringDeviation::BmpOddLength).unwrap();
        assert_eq!(
            deviate_string(&mut broken, StringDeviation::BmpOddLength),
            Err(DeviationError::NotApplicable)
        );
        assert_eq!(
            string_with(utf8("a"), StringDeviation::BmpOddLength),
            Err(DeviationError::NotApplicable)
        );
        assert_eq!(
            string_with(bmp(&[1]), StringDeviation::UniversalBadLength),
            Err(DeviationError::NotApplicable)
        );
    }

    #[test]
    fn outside_alphabet_appends_a_character_the_type_forbids() {
        let cases = [
            (printable(b"a"), &b"a*"[..]),
            (numeric(b"1"), b"1A"),
            (visible(b"a"), &[b'a', 0x7F]),
            (ia5(b"a"), &[b'a', 0x80]),
        ];
        for (node, expected) in cases {
            let node = string_with(node, StringDeviation::OutsideAlphabet).unwrap();
            assert_eq!(contents(&node), expected);
            assert_eq!(node.content_labels, [OUTSIDE_ALPHABET]);
        }
        for node in [
            utf8("a"),
            teletex(b"a"),
            bmp(&[1]),
            universal(&[1]),
            octet_string(b"a"),
        ] {
            assert_eq!(
                string_with(node, StringDeviation::OutsideAlphabet),
                Err(DeviationError::NotApplicable)
            );
        }
    }

    #[test]
    fn embedded_nul_goes_in_the_middle_of_strings_that_exclude_it() {
        let node = string_with(printable(b"abcd"), StringDeviation::EmbeddedNul).unwrap();
        assert_eq!(contents(&node), b"ab\0cd");
        assert_eq!(node.content_labels, [EMBEDDED_NUL]);
        let node = string_with(visible(b""), StringDeviation::EmbeddedNul).unwrap();
        assert_eq!(contents(&node), [0x00]);
        for node in [utf8("a"), ia5(b"a"), bmp(&[1]), octet_string(b"a")] {
            assert_eq!(
                string_with(node, StringDeviation::EmbeddedNul),
                Err(DeviationError::NotApplicable)
            );
        }
    }

    #[test]
    fn deviate_string_rejects_other_types_and_forms() {
        let mut node = integer_u64(1);
        assert_eq!(
            deviate_string(&mut node, StringDeviation::Utf8Invalid),
            Err(DeviationError::WrongType)
        );
        let mut node =
            string_with(utf8("a"), StringDeviation::Constructed { max_segment: 1 }).unwrap();
        let before = node.clone();
        assert_eq!(
            deviate_string(&mut node, StringDeviation::Utf8Invalid),
            Err(DeviationError::WrongType)
        );
        assert_eq!(node, before);
    }

    fn retagged(mut node: Node, class: Class, number: u32) -> Node {
        node.tag.class = class;
        node.tag.number = number;
        node
    }

    #[test]
    fn deviate_string_as_edits_a_node_by_the_kind_given() {
        let mut node = retagged(ia5(b"a"), Class::ContextSpecific, 2);
        assert_eq!(
            deviate_string(&mut node, StringDeviation::OutsideAlphabet),
            Err(DeviationError::WrongType)
        );
        deviate_string_as(&mut node, StringKind::Ia5, StringDeviation::OutsideAlphabet).unwrap();
        assert_eq!(der(&node), [0x82, 0x02, b'a', 0x80]);
        assert_eq!(node.content_labels, [OUTSIDE_ALPHABET]);

        // The kind, not the tag, decides what applies.
        let mut node = retagged(printable(b"abcd"), Class::Application, 5);
        let mut as_ia5 = node.clone();
        assert_eq!(
            deviate_string_as(&mut as_ia5, StringKind::Ia5, StringDeviation::EmbeddedNul),
            Err(DeviationError::NotApplicable)
        );
        assert_eq!(as_ia5, node);
        deviate_string_as(
            &mut node,
            StringKind::Printable,
            StringDeviation::EmbeddedNul,
        )
        .unwrap();
        assert_eq!(contents(&node), b"ab\0cd");

        let mut node = retagged(bmp(&[1]), Class::Private, 0);
        deviate_string_as(&mut node, StringKind::Bmp, StringDeviation::BmpOddLength).unwrap();
        assert_eq!(der(&node), [0xC0, 0x03, 0x00, 0x01, 0x00]);
        let mut node = retagged(utf8("a"), Class::ContextSpecific, 1);
        deviate_string_as(
            &mut node,
            StringKind::Utf8,
            StringDeviation::Constructed { max_segment: 1 },
        )
        .unwrap();
        assert_eq!(der(&node), [0xA1, 0x03, 0x04, 0x01, b'a']);
    }

    #[test]
    fn deviate_string_as_checks_the_universal_tag_and_the_form() {
        let mut node = utf8("a");
        let before = node.clone();
        assert_eq!(
            deviate_string_as(&mut node, StringKind::Ia5, StringDeviation::OutsideAlphabet),
            Err(DeviationError::WrongType)
        );
        assert_eq!(
            deviate_string_as(&mut node, StringKind::Utf8, StringDeviation::Utf8Invalid),
            Ok(())
        );
        assert_ne!(node, before);
        let mut node = integer_u64(1);
        let before = node.clone();
        assert_eq!(
            deviate_string_as(
                &mut node,
                StringKind::OctetString,
                StringDeviation::Utf8Invalid
            ),
            Err(DeviationError::WrongType)
        );
        assert_eq!(node, before);

        let mut node = retagged(ia5(b"a"), Class::ContextSpecific, 2);
        node.tag.constructed = true;
        node.body = Body::Constructed(Vec::new());
        let before = node.clone();
        assert_eq!(
            deviate_string_as(&mut node, StringKind::Ia5, StringDeviation::OutsideAlphabet),
            Err(DeviationError::WrongType)
        );
        assert_eq!(node, before);
    }

    #[test]
    fn deviate_string_rejects_a_string_with_another_class() {
        let mut node = retagged(utf8("a"), Class::ContextSpecific, 12);
        let before = node.clone();
        assert_eq!(
            deviate_string(&mut node, StringDeviation::Utf8Invalid),
            Err(DeviationError::WrongType)
        );
        assert_eq!(node, before);
    }

    #[test]
    fn collect_labels_reports_the_string_label_at_its_path() {
        let root = Node::new(
            universal_tag(16, true),
            Body::Constructed(vec![
                utf8("a"),
                string_with(utf8("b"), StringDeviation::Utf8Invalid).unwrap(),
            ]),
        );
        let labels = collect_labels(&root);
        assert_eq!(labels.len(), 1);
        assert_eq!(labels[0].0.0, [1]);
        assert_eq!(labels[0].1, UTF8_INVALID);
    }
}
