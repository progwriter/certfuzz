// SPDX-License-Identifier: Apache-2.0
//! Content facts the reader reports for universal types: the checks that
//! mirror the content deviations of the typed constructors, run on bytes.
//!
//! Every rule reuses the label constants of the constructor that records
//! the deviation, so a node built with a deviation and parsed back carries
//! that label. Clause numbers are in the labels. The checks cover exactly
//! the deviations of `primitive.rs`, `string.rs` and `time.rs`, plus
//! `asn1.form.wrong-for-type`, which follows from the identifier
//! ([`form_fact`]); nothing else about a value is validated here.

use super::deviation::number;
use super::label::{Label, LabelKind, Visibility};
use super::primitive::{
    BIT_STRING_CONSTRUCTED, BIT_STRING_MISSING_INITIAL_OCTET, BIT_STRING_NON_ZERO_PADDING,
    BIT_STRING_UNUSED_IN_NON_FINAL, BIT_STRING_UNUSED_ON_EMPTY, BIT_STRING_UNUSED_TOO_LARGE,
    BOOLEAN_NON_FF_TRUE, BOOLEAN_WRONG_LENGTH, INTEGER_EMPTY, INTEGER_REDUNDANT_LEADING,
    NULL_NON_EMPTY, OID_EMPTY, OID_LEADING_0X80, OID_UNTERMINATED,
};
use super::string::{
    BMP_ODD_LENGTH, EMBEDDED_NUL, OUTSIDE_ALPHABET, STRING_CONSTRUCTED, StringKind,
    UNIVERSAL_BAD_LENGTH, UTF8_INVALID, UTF8_OVERLONG, UTF8_SURROGATE,
};
use super::tag::{Class, Tag};
use super::time::{
    COMMA_SEPARATOR, FRACTION_TRAILING_ZERO, HOUR_24, LOWERCASE_Z, MISSING_SECONDS, NO_ZONE,
    OFFSET_INSTEAD_OF_Z, SECOND_60, UTC_FRACTION, UTC_NO_ZONE,
};

/// Reported on a constructed string (or BIT STRING) with a component that
/// is not a segment of the right universal type: OCTET STRING (4) for
/// OCTET STRING, the restricted character strings and the useful types,
/// BIT STRING (3) for BIT STRING.
pub(super) const STRING_WRONG_SEGMENT_TYPE: Label = Label {
    id: "asn1.string.wrong-segment-type",
    clause: &[
        ".duvet/specifications/itu/x690.md#8-6-4-1",
        ".duvet/specifications/itu/x690.md#8-7-3-2",
        ".duvet/specifications/itu/x690.md#8-23-3",
    ],
    kind: LabelKind::InvalidBer,
    visibility: Visibility::Bytes,
};
/// Time text that is not a UTCTime or GeneralizedTime value and that no
/// more specific time label covers.
pub(super) const TIME_MALFORMED: Label = Label {
    id: "asn1.time.malformed",
    clause: &[
        ".duvet/specifications/itu/x680.md#46-3",
        ".duvet/specifications/itu/x680.md#47-3",
    ],
    kind: LabelKind::InvalidBer,
    visibility: Visibility::Bytes,
};

// Universal tag numbers (X.680 Table 1) of string types that have no
// constructor or `StringKind` here but whose constructed form is checked.
const OBJECT_DESCRIPTOR: u32 = 7;
const REAL: u32 = 9;
const TIME: u32 = 14;
const VIDEOTEX_STRING: u32 = 21;
const GRAPHIC_STRING: u32 = 25;
const GENERAL_STRING: u32 = 27;
const DATE: u32 = 31;
const TIME_OF_DAY: u32 = 32;
const DATE_TIME: u32 = 33;
const DURATION: u32 = 34;
const OID_IRI: u32 = 35;
const RELATIVE_OID_IRI: u32 = 36;

/// The form X.690 requires of a universal type's encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Form {
    Primitive,
    Constructed,
}

/// Reported on a universal node of a fixed-form type whose identifier has
/// the other form: a primitive type with the constructed bit set, or
/// SEQUENCE or SET with it clear (tags 16 and 17 also carry SEQUENCE OF and
/// SET OF, which have the same rule). It breaks the rule of the type
/// (`asn1.form.wrong-for-type`), whereas `asn1.constructed-bit.mismatch`
/// (X.690 8.1.2.5) says only that the bit disagrees with the body, which
/// also happens to types whose form is not fixed. The reader reports both.
pub(super) const FORM_WRONG_FOR_TYPE: Label = Label {
    id: "asn1.form.wrong-for-type",
    clause: &[
        ".duvet/specifications/itu/x690.md#8-2-1",
        ".duvet/specifications/itu/x690.md#8-3-1",
        ".duvet/specifications/itu/x690.md#8-4",
        ".duvet/specifications/itu/x690.md#8-5-1",
        ".duvet/specifications/itu/x690.md#8-8-1",
        ".duvet/specifications/itu/x690.md#8-9-1",
        ".duvet/specifications/itu/x690.md#8-10-1",
        ".duvet/specifications/itu/x690.md#8-11-1",
        ".duvet/specifications/itu/x690.md#8-12-1",
        ".duvet/specifications/itu/x690.md#8-19-1",
        ".duvet/specifications/itu/x690.md#8-20-1",
        ".duvet/specifications/itu/x690.md#8-21-1",
        ".duvet/specifications/itu/x690.md#8-22-1",
        ".duvet/specifications/itu/x690.md#8-26-1-1",
        ".duvet/specifications/itu/x690.md#8-26-2-1",
        ".duvet/specifications/itu/x690.md#8-26-3-1",
        ".duvet/specifications/itu/x690.md#8-26-4-1",
        ".duvet/specifications/itu/x690.md#8-26-5-1",
    ],
    kind: LabelKind::InvalidBer,
    visibility: Visibility::Bytes,
};

//~ .duvet/specifications/itu/x690.md#8-2-1
//~ type=test
//% The encoding of a boolean value shall be primitive. The contents octets shall consist of a single octet.
//~ .duvet/specifications/itu/x690.md#8-3-1
//~ type=test
//% The encoding of an integer value shall be primitive. The contents octets shall consist of one or more octets.
//~ .duvet/specifications/itu/x690.md#8-4
//~ type=test
//% The encoding of an enumerated value shall be that of the integer value with which it is associated.
//~ .duvet/specifications/itu/x690.md#8-5-1
//~ type=test
//% The encoding of a real value shall be primitive.
//~ .duvet/specifications/itu/x690.md#8-8-1
//~ type=test
//% The encoding of a null value shall be primitive.
//~ .duvet/specifications/itu/x690.md#8-9-1
//~ type=test
//% The encoding of a sequence value shall be constructed.
//~ .duvet/specifications/itu/x690.md#8-10-1
//~ type=test
//% The encoding of a sequence-of value shall be constructed.
//~ .duvet/specifications/itu/x690.md#8-11-1
//~ type=test
//% The encoding of a set value shall be constructed.
//~ .duvet/specifications/itu/x690.md#8-12-1
//~ type=test
//% The encoding of a set-of value shall be constructed.
//~ .duvet/specifications/itu/x690.md#8-19-1
//~ type=test
//% The encoding of an object identifier value shall be primitive.
//~ .duvet/specifications/itu/x690.md#8-20-1
//~ type=test
//% The encoding of a relative object identifier value shall be primitive.
//~ .duvet/specifications/itu/x690.md#8-21-1
//~ type=test
//% The encoding of an OID internationalized resource identifier value shall be primitive.
//~ .duvet/specifications/itu/x690.md#8-22-1
//~ type=test
//% The encoding of a relative OID internationalized resource identifier value shall be primitive.
//~ .duvet/specifications/itu/x690.md#8-26-1-1
//~ type=test
//% The encoding of the TIME type shall be primitive.
//~ .duvet/specifications/itu/x690.md#8-26-2-1
//~ type=test
//% The encoding of the DATE type shall be primitive.
//~ .duvet/specifications/itu/x690.md#8-26-3-1
//~ type=test
//% The encoding of the TIME-OF-DAY type shall be primitive.
//~ .duvet/specifications/itu/x690.md#8-26-4-1
//~ type=test
//% The encoding of the DATE-TIME type shall be primitive.
//~ .duvet/specifications/itu/x690.md#8-26-5-1
//~ type=test
//% The encoding of the DURATION type shall be primitive.
/// The form X.690 requires of the universal type `tag_number`, if it is
/// fixed. Primitive: BOOLEAN, INTEGER, ENUMERATED, REAL, NULL, OBJECT
/// IDENTIFIER, RELATIVE-OID, OID-IRI, RELATIVE-OID-IRI and the 8.26 time
/// types TIME, DATE, TIME-OF-DAY, DATE-TIME and DURATION (8.2.1, 8.3.1,
/// 8.4, 8.5.1, 8.8.1, 8.19.1, 8.20.1, 8.21.1, 8.22.1, 8.26). Constructed:
/// SEQUENCE and SEQUENCE OF, SET and SET OF, which share tags 16 and 17
/// (8.9.1, 8.10.1, 8.11.1, 8.12.1). The string types may be either. The
/// reader and the checkers share this table.
pub(super) fn universal_form(tag_number: u32) -> Option<Form> {
    match tag_number {
        number::BOOLEAN
        | number::INTEGER
        | number::ENUMERATED
        | number::NULL
        | number::OBJECT_IDENTIFIER
        | number::RELATIVE_OID
        | REAL
        | TIME
        | DATE
        | TIME_OF_DAY
        | DATE_TIME
        | DURATION
        | OID_IRI
        | RELATIVE_OID_IRI => Some(Form::Primitive),
        number::SEQUENCE | number::SET => Some(Form::Constructed),
        _ => None,
    }
}

/// `asn1.form.wrong-for-type` if `tag` is universal, its type has a fixed
/// form (BOOLEAN, INTEGER, NULL, OBJECT IDENTIFIER and the other
/// primitive-only types; SEQUENCE and SET) and an identifier whose
/// constructed bit is `constructed` has the other form. A built node whose
/// emitted bit is wrong carries it among its content labels, where the
/// reader puts it.
pub fn form_fact(tag: &Tag, constructed: bool) -> Option<Label> {
    let wrong = tag.class == Class::Universal
        && universal_form(tag.number)
            .is_some_and(|form| (form == Form::Constructed) != constructed);
    wrong.then_some(FORM_WRONG_FOR_TYPE)
}

/// Facts about the contents octets of a primitive universal node with tag
/// number `tag_number` (none for types without content rules). INTEGER and
/// ENUMERATED share their rules (X.690 8.4).
pub(super) fn primitive_facts(tag_number: u32, contents: &[u8]) -> Vec<Label> {
    match tag_number {
        number::BOOLEAN => boolean(contents),
        number::INTEGER | number::ENUMERATED => integer(contents),
        number::BIT_STRING => bit_string(contents),
        number::NULL => {
            if contents.is_empty() {
                Vec::new()
            } else {
                vec![NULL_NON_EMPTY]
            }
        }
        number::OBJECT_IDENTIFIER => oid(contents),
        number::UTC_TIME => time(contents, true),
        number::GENERALIZED_TIME => time(contents, false),
        other => {
            StringKind::from_number(other).map_or_else(Vec::new, |kind| string(kind, contents))
        }
    }
}

/// Whether the constructed form of the type is a sequence of OCTET STRING
/// segments (X.690 8.7.3, 8.23.3, 8.25): OCTET STRING, the restricted
/// character strings, ObjectDescriptor, UTCTime and GeneralizedTime.
pub(super) fn is_octet_segmented(tag_number: u32) -> bool {
    StringKind::from_number(tag_number).is_some()
        || matches!(
            tag_number,
            OBJECT_DESCRIPTOR
                | VIDEOTEX_STRING
                | GRAPHIC_STRING
                | GENERAL_STRING
                | number::UTC_TIME
                | number::GENERALIZED_TIME
        )
}

//~ .duvet/specifications/itu/x690.md#10-2
//~ type=test
//% For bitstring, octetstring and restricted character string types, the constructed form of encoding shall not be used.
/// The fact for the constructed form of a universal type, if the type has
/// one in this model (BIT STRING and the octet-segmented types).
pub(super) fn constructed_fact(tag_number: u32) -> Option<Label> {
    if tag_number == number::BIT_STRING {
        Some(BIT_STRING_CONSTRUCTED)
    } else if is_octet_segmented(tag_number) {
        Some(STRING_CONSTRUCTED)
    } else {
        None
    }
}

/// Whether the contents of `tag_number` have rules that need the whole
/// value, so that a constructed form must be joined before checking.
pub(super) fn needs_joined(tag_number: u32) -> bool {
    matches!(tag_number, number::UTC_TIME | number::GENERALIZED_TIME)
        || StringKind::from_number(tag_number)
            .is_some_and(|kind| !matches!(kind, StringKind::OctetString | StringKind::Teletex))
}

//~ .duvet/specifications/itu/x690.md#8-6-4
//~ type=test
//% of the value, and with the possible exception of the last, shall contain a number of bits which is a multiple of eight.
/// Facts of one primitive segment of a constructed BIT STRING; `last` is
/// whether no primitive segment follows it.
pub(super) fn bit_string_segment(contents: &[u8], last: bool) -> Vec<Label> {
    let mut facts = bit_string(contents);
    if !last
        && contents.len() > 1
        && contents
            .first()
            .is_some_and(|unused| (1..=7).contains(unused))
    {
        facts.push(BIT_STRING_UNUSED_IN_NON_FINAL);
    }
    facts
}

//~ .duvet/specifications/itu/x690.md#11-1
//~ type=test
//% If the encoding represents the boolean value TRUE, its single contents octet shall have all eight bits set to one.
//~ .duvet/specifications/itu/x690.md#8-2-1
//~ type=test
//% The encoding of a boolean value shall be primitive. The contents octets shall consist of a single octet.
fn boolean(contents: &[u8]) -> Vec<Label> {
    match contents {
        [0x00 | 0xFF] => Vec::new(),
        [_] => vec![BOOLEAN_NON_FF_TRUE],
        _ => vec![BOOLEAN_WRONG_LENGTH],
    }
}

//~ .duvet/specifications/itu/x690.md#8-3-1
//~ type=test
//% The encoding of an integer value shall be primitive. The contents octets shall consist of one or more octets.
//~ .duvet/specifications/itu/x690.md#8-3-2
//~ type=test
//% If the contents octets of an integer value encoding consist of more than one octet, then the bits of the first octet and
//% bit 8 of the second octet:
fn integer(contents: &[u8]) -> Vec<Label> {
    match contents {
        [] => vec![INTEGER_EMPTY],
        [0x00, next, ..] if next & 0x80 == 0 => vec![INTEGER_REDUNDANT_LEADING],
        [0xFF, next, ..] if next & 0x80 != 0 => vec![INTEGER_REDUNDANT_LEADING],
        _ => Vec::new(),
    }
}

//~ .duvet/specifications/itu/x690.md#8-19-2
//~ type=test
//% encoded in the fewest possible octets, that is, the leading octet of the subidentifier shall not have the value 8016.
//~ .duvet/specifications/itu/x690.md#8-19-2
//~ type=test
//% Each subidentifier is represented as a series of (one or more) octets.
//~ .duvet/specifications/itu/x690.md#8-19-3
//~ type=test
//% be one less than the number of object identifier components in the object
//% identifier value being encoded.
fn oid(contents: &[u8]) -> Vec<Label> {
    if contents.is_empty() {
        return vec![OID_EMPTY];
    }
    let mut facts = Vec::new();
    let mut at_start = true;
    for octet in contents {
        if at_start && *octet == 0x80 && !facts.contains(&OID_LEADING_0X80) {
            facts.push(OID_LEADING_0X80);
        }
        at_start = octet & 0x80 == 0;
    }
    if contents.last().is_some_and(|last| last & 0x80 != 0) {
        facts.push(OID_UNTERMINATED);
    }
    facts
}

//~ .duvet/specifications/itu/x690.md#8-6-2
//~ type=test
//% The contents octets for the primitive encoding shall contain an initial octet followed by zero, one or more subsequent
//% octets.
//~ .duvet/specifications/itu/x690.md#8-6-2-2
//~ type=test
//% The number shall be in the range zero to seven.
//~ .duvet/specifications/itu/x690.md#8-6-2-3
//~ type=test
//% If the bitstring is empty, there shall be no subsequent octets, and the initial octet shall be zero.
//~ .duvet/specifications/itu/x690.md#11-2-1
//~ type=test
//% Each unused bit in the final octet of the encoding of a bit string value shall be set to zero.
fn bit_string(contents: &[u8]) -> Vec<Label> {
    let Some((&unused, data)) = contents.split_first() else {
        return vec![BIT_STRING_MISSING_INITIAL_OCTET];
    };
    if unused > 7 {
        vec![BIT_STRING_UNUSED_TOO_LARGE]
    } else if data.is_empty() {
        if unused == 0 {
            Vec::new()
        } else {
            vec![BIT_STRING_UNUSED_ON_EMPTY]
        }
    } else if data
        .last()
        .is_some_and(|last| last & !(0xFFu8 << unused) != 0)
    {
        vec![BIT_STRING_NON_ZERO_PADDING]
    } else {
        Vec::new()
    }
}

//~ .duvet/specifications/itu/x690.md#8-23-8
//~ type=test
//% For the BMPString type, the octet string shall contain the octets specified in ISO/IEC 10646, using the 2-octet BMP
//~ .duvet/specifications/itu/x690.md#8-23-7
//~ type=test
//% octet canonical form (see 13.2 of ISO/IEC 10646). Signatures shall not be used.
/// Content facts of a character string (or OCTET STRING) given as one
/// contiguous octet string.
fn string(kind: StringKind, contents: &[u8]) -> Vec<Label> {
    let mut facts = Vec::new();
    match kind {
        StringKind::Utf8 => facts.extend(utf8(contents)),
        StringKind::Bmp if !contents.len().is_multiple_of(2) => facts.push(BMP_ODD_LENGTH),
        StringKind::Universal if !contents.len().is_multiple_of(4) => {
            facts.push(UNIVERSAL_BAD_LENGTH);
        }
        StringKind::Numeric => alphabet(contents, true, numeric_char, &mut facts),
        StringKind::Printable => alphabet(contents, true, printable_char, &mut facts),
        StringKind::Visible => alphabet(contents, true, visible_char, &mut facts),
        StringKind::Ia5 => alphabet(contents, false, ia5_char, &mut facts),
        _ => {}
    }
    facts
}

/// X.680 Table 9.
fn numeric_char(octet: u8) -> bool {
    octet.is_ascii_digit() || octet == b' '
}

/// X.680 Table 10.
fn printable_char(octet: u8) -> bool {
    octet.is_ascii_alphanumeric() || b" '()+,-./:=?".contains(&octet)
}

/// X.680 Table 8: register 6 (graphic characters) and SPACE.
fn visible_char(octet: u8) -> bool {
    (0x20..=0x7E).contains(&octet)
}

/// X.680 Table 8: registers 1 and 6, SPACE and DELETE.
fn ia5_char(octet: u8) -> bool {
    octet < 0x80
}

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
/// NUL is reported separately where the repertoire excludes it, so it is
/// not also an out-of-alphabet octet.
fn alphabet(contents: &[u8], nul_excluded: bool, allowed: fn(u8) -> bool, facts: &mut Vec<Label>) {
    if nul_excluded && contents.contains(&0x00) {
        facts.push(EMBEDDED_NUL);
    }
    let outside = |octet: &u8| !allowed(*octet) && !(nul_excluded && *octet == 0x00);
    if contents.iter().any(outside) {
        facts.push(OUTSIDE_ALPHABET);
    }
}

//~ .duvet/specifications/itu/x690.md#8-23-10
//~ type=test
//% each character shall be encoded in the smallest number of octets available for that
//~ .duvet/specifications/itu/x690.md#8-23-10
//~ type=test
//% For the UTF8String type, the octet string shall contain the octets specified in ISO/IEC 10646, Annex D.
/// Classifies the malformed sequences of a UTF8String (X.690 8.23.10): the
/// sequence length comes from the leading octet; a sequence that is the
/// right length with continuation octets is overlong, a surrogate or too
/// large, anything else is invalid. Each category is reported once.
fn utf8(contents: &[u8]) -> Vec<Label> {
    let (mut overlong, mut surrogate, mut invalid) = (false, false, false);
    let mut rest = contents;
    while let Some((&lead, tail)) = rest.split_first() {
        let (len, min) = match lead {
            0x00..=0x7F => (1, 0),
            0xC0..=0xDF => (2, 0x80),
            0xE0..=0xEF => (3, 0x800),
            0xF0..=0xF4 => (4, 0x1_0000),
            _ => {
                invalid = true;
                rest = tail;
                continue;
            }
        };
        let continuations = rest
            .get(1..len)
            .filter(|c| c.iter().all(|b| b & 0xC0 == 0x80));
        let Some(continuations) = continuations else {
            invalid = true;
            rest = tail;
            continue;
        };
        let lead_bits = match len {
            1 => u32::from(lead),
            2 => u32::from(lead & 0x1F),
            3 => u32::from(lead & 0x0F),
            _ => u32::from(lead & 0x07),
        };
        let code_point = continuations
            .iter()
            .fold(lead_bits, |acc, b| (acc << 6) | u32::from(b & 0x3F));
        if code_point < min {
            overlong = true;
        } else if (0xD800..=0xDFFF).contains(&code_point) {
            surrogate = true;
        } else if code_point > 0x10_FFFF {
            invalid = true;
        }
        rest = rest.get(len..).unwrap_or_default();
    }
    let mut facts = Vec::new();
    if overlong {
        facts.push(UTF8_OVERLONG);
    }
    if surrogate {
        facts.push(UTF8_SURROGATE);
    }
    if invalid {
        facts.push(UTF8_INVALID);
    }
    facts
}

/// Splits `n` leading ASCII digits off `rest` and returns their value.
pub(super) fn take_digits(rest: &mut &[u8], n: usize) -> Option<u32> {
    let (head, tail) = rest.split_at_checked(n)?;
    if !head.iter().all(u8::is_ascii_digit) {
        return None;
    }
    *rest = tail;
    Some(head.iter().fold(0, |acc, d| acc * 10 + u32::from(d - b'0')))
}

/// The `hhmm` after the sign of a zone offset; GeneralizedTime may omit
/// `mm`.
fn valid_offset(mut offset: &[u8], utc: bool) -> bool {
    if !take_digits(&mut offset, 2).is_some_and(|hours| hours <= 23) {
        return false;
    }
    if offset.is_empty() {
        return !utc;
    }
    take_digits(&mut offset, 2).is_some_and(|minutes| minutes <= 59) && offset.is_empty()
}

//~ .duvet/specifications/itu/x690.md#11-7-1
//~ type=test
//% The encoding shall terminate with a "Z"
//~ .duvet/specifications/itu/x690.md#11-8-1
//~ type=test
//% The encoding shall terminate with "Z"
//~ .duvet/specifications/itu/x690.md#11-7-2
//~ type=test
//% The seconds element shall always be present.
//~ .duvet/specifications/itu/x690.md#11-8-2
//~ type=test
//% The seconds element shall always be present.
//~ .duvet/specifications/itu/x690.md#11-7-3
//~ type=test
//% The fractional-seconds elements, if present, shall omit all trailing zeros;
//~ .duvet/specifications/itu/x690.md#11-7-4
//~ type=test
//% The decimal point element, if present, shall be the point option
//~ .duvet/specifications/itu/x680.md#46-2
//~ type=test
//% a) a local time of day, including midnight at the start of a day, but excluding midnight at the end of a day, to
//~ .duvet/specifications/itu/x680.md#46-3
//~ type=test
//% upper-case letter Z; or
//~ .duvet/specifications/itu/x680.md#46-3
//~ type=test
//% with the values of the VisibleString restricted to strings of characters which are either:
//~ .duvet/specifications/itu/x680.md#47-3
//~ type=test
//% 1) the character Z; or
//~ .duvet/specifications/itu/x680.md#47-3
//~ type=test
//% 1) the four digits hhmm where hh is hour (00 to 23) and mm is minutes (00 to 59); or
//~ .duvet/specifications/itu/x680.md#47-3
//~ type=test
//% 2) the six digits hhmmss where hh and mm are as in 1) above, and ss is seconds (00 to 59); and
//~ .duvet/specifications/itu/x680.md#47-3
//~ type=test
//% with the values of the VisibleString restricted to strings of characters which are the juxtaposition of:
/// UTCTime (`utc`, X.680 47.3) or GeneralizedTime (X.680 46.3) text:
/// date, hour, optional minutes and seconds (UTCTime always has minutes),
/// optional fraction, zone. Anything else that no specific label covers is
/// `TIME_MALFORMED`: wrong digit counts, a month outside 01-12, a day
/// outside 01-31, minutes or seconds past 59 (UTCTime seconds 60 and hour
/// 24 have their own labels, GeneralizedTime seconds 60 is a leap second
/// and allowed), a fraction mark without digits, an offset that is not
/// `+hhmm` (or `+hh` in GeneralizedTime), and octets after the zone.
/// Parsing stops at the first structural failure.
fn time(contents: &[u8], utc: bool) -> Vec<Label> {
    let mut facts = Vec::new();
    let mut malformed = false;
    let mut rest = contents;
    let date = take_digits(&mut rest, if utc { 2 } else { 4 })
        .and_then(|_| Some((take_digits(&mut rest, 2)?, take_digits(&mut rest, 2)?)));
    let Some((month, day)) = date else {
        return vec![TIME_MALFORMED];
    };
    malformed |= !(1..=12).contains(&month) || !(1..=31).contains(&day);
    let Some(hour) = take_digits(&mut rest, 2) else {
        return vec![TIME_MALFORMED];
    };
    if hour == 24 {
        facts.push(HOUR_24);
    }
    malformed |= hour > 24;
    let minute = take_digits(&mut rest, 2);
    if let Some(minute) = minute {
        malformed |= minute > 59;
    } else if utc {
        return vec![TIME_MALFORMED];
    }
    let second = minute.and_then(|_| take_digits(&mut rest, 2));
    match second {
        Some(60) if utc => facts.push(SECOND_60),
        Some(second) => malformed |= second > if utc { 59 } else { 60 },
        None => {
            if rest.first().is_some_and(u8::is_ascii_digit) {
                return vec![TIME_MALFORMED];
            }
            facts.push(MISSING_SECONDS);
        }
    }
    if let [separator @ (b'.' | b','), tail @ ..] = rest {
        let digits = tail.iter().take_while(|b| b.is_ascii_digit()).count();
        if utc {
            facts.push(UTC_FRACTION);
        } else {
            if *separator == b',' {
                facts.push(COMMA_SEPARATOR);
            }
            if digits > 0 && tail.get(digits - 1) == Some(&b'0') {
                facts.push(FRACTION_TRAILING_ZERO);
            }
        }
        malformed |= digits == 0;
        rest = tail.get(digits..).unwrap_or_default();
    }
    match rest {
        b"Z" => {}
        b"z" => facts.push(LOWERCASE_Z),
        [] => facts.push(if utc { UTC_NO_ZONE } else { NO_ZONE }),
        [b'+' | b'-', offset @ ..] => {
            if valid_offset(offset, utc) {
                facts.push(OFFSET_INSTEAD_OF_Z);
            } else {
                malformed = true;
            }
        }
        _ => malformed = true,
    }
    if malformed {
        facts.push(TIME_MALFORMED);
    }
    facts
}
