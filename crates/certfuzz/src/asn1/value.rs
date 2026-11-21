// SPDX-License-Identifier: Apache-2.0
//! Tolerant value decoders for normalising values before a diff.
//!
//! Each `decode_*` function takes the contents octets of one value (join
//! the segments of a constructed string first, see [`Node::segments`] and
//! [`Parsed::segments`]) and never fails or panics: it decodes as much as
//! it can and reports in `valid` whether the contents are valid BER for the
//! type, that is, free of [`LabelKind::InvalidBer`] content labels. Contents
//! that are valid BER but not DER (a time without seconds) are `valid`; the
//! checkers and facts say what is not DER. A value that is not `valid` may
//! still decode, so that two implementations that disagree about a
//! malformed value can be compared on what each made of it.
//!
//! A [`Node`] gives its contents in `Body::Primitive`; a [`ParsedNode`]
//! gives them as `parsed.bytes(&node.contents)`.
//!
//! [`Parsed`]: super::Parsed
//! [`ParsedNode`]: super::ParsedNode

use std::ops::Range;
use std::slice;

use super::check::UniversalKind;
use super::content::{primitive_facts, take_digits};
use super::deviation::number;
use super::label::{Label, LabelKind};
use super::length::LengthForm;
use super::node::{Body, Node};
use super::reader::{Parsed, ParsedKind, ParsedNode};
use super::string::StringKind;
use super::tag::{Class, Tag};
use super::time::{CivilTime, TimeKind};

fn has_invalid_ber(labels: &[Label]) -> bool {
    labels
        .iter()
        .any(|label| label.kind == LabelKind::InvalidBer)
}

/// A decoded INTEGER (X.690 8.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IntegerValue<'a> {
    /// The contents octets as given: a two's complement number, big endian.
    pub bytes: &'a [u8],
    /// The value, if the contents are not empty and the value fits in an
    /// `i128`. Redundant leading octets (`00` before a non-negative
    /// octet, `FF` before a negative one) do not count against the size.
    pub value: Option<i128>,
    /// Whether the contents are valid BER: not empty, no redundant leading
    /// octet (8.3.1, 8.3.2).
    pub valid: bool,
}

/// Decodes the contents of an INTEGER or ENUMERATED.
pub fn decode_integer(contents: &[u8]) -> IntegerValue<'_> {
    let mut significant = contents;
    loop {
        match significant {
            [0x00, rest @ ..] if rest.first().is_some_and(|next| next & 0x80 == 0) => {
                significant = rest;
            }
            [0xFF, rest @ ..] if rest.first().is_some_and(|next| next & 0x80 != 0) => {
                significant = rest;
            }
            _ => break,
        }
    }
    let value = match significant.first() {
        Some(first) if significant.len() <= 16 => {
            let start: i128 = if first & 0x80 != 0 { -1 } else { 0 };
            Some(
                significant
                    .iter()
                    .fold(start, |acc, octet| (acc << 8) | i128::from(*octet)),
            )
        }
        _ => None,
    };
    IntegerValue {
        bytes: contents,
        value,
        valid: !has_invalid_ber(&primitive_facts(number::INTEGER, contents)),
    }
}

/// A decoded OBJECT IDENTIFIER (X.690 8.19).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidValue {
    /// The arcs. The first subidentifier is split into two arcs (8.19.4:
    /// below 40 it is `0.y`, below 80 `1.(y-40)`, otherwise `2.(y-80)`).
    /// An arc that does not fit in a `u128` is `None`; if the first
    /// subidentifier does not fit, the arcs are `2` and `None`. A last
    /// subidentifier that never ends is dropped.
    pub arcs: Vec<Option<u128>>,
    /// Whether some arc did not fit in a `u128`.
    pub overflow: bool,
    /// Whether the contents are valid BER: not empty, no subidentifier
    /// with a leading `0x80` octet, last subidentifier terminated (8.19.2).
    pub valid: bool,
}

/// Decodes the contents of an OBJECT IDENTIFIER.
pub fn decode_oid(contents: &[u8]) -> OidValue {
    let mut subidentifiers: Vec<Option<u128>> = Vec::new();
    let mut current = Some(0u128);
    for octet in contents {
        current = current
            .and_then(|value| value.checked_mul(128))
            .and_then(|value| value.checked_add(u128::from(octet & 0x7F)));
        if octet & 0x80 == 0 {
            subidentifiers.push(current);
            current = Some(0);
        }
    }
    let mut arcs = Vec::with_capacity(subidentifiers.len() + 1);
    let mut rest = subidentifiers.iter();
    match rest.next() {
        Some(Some(first)) => {
            let (x, y) = match *first {
                0..=39 => (0, *first),
                40..=79 => (1, *first - 40),
                _ => (2, *first - 80),
            };
            arcs.extend([Some(x), Some(y)]);
        }
        Some(None) => arcs.extend([Some(2), None]),
        None => {}
    }
    arcs.extend(rest.copied());
    OidValue {
        overflow: arcs.contains(&None),
        arcs,
        valid: !has_invalid_ber(&primitive_facts(number::OBJECT_IDENTIFIER, contents)),
    }
}

/// The zone of a time (X.680 46.3, 47.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Zone {
    /// `Z` (or the invalid `z`).
    Utc,
    /// No zone: local time. Only GeneralizedTime may have it.
    Local,
    /// Local time with the offset from UTC in minutes, positive when
    /// ahead of UTC.
    Offset {
        /// Minutes ahead of UTC.
        minutes: i16,
    },
}

/// The last time component present in the text; a fraction applies to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeUnit {
    /// Hours only.
    Hour,
    /// Hours and minutes.
    Minute,
    /// Hours, minutes and seconds.
    Second,
}

/// The parts of a time text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeFields<'a> {
    /// Date and time of day as written. The year is the two digits of a
    /// UTCTime as they are (the century is a profile decision), the four of
    /// a GeneralizedTime. Absent minutes and seconds are 0. Nothing is
    /// range-checked (month 13 stays 13). A fraction is added in as
    /// nanoseconds, minutes and seconds, from its first 18 digits,
    /// rounded down; a fraction of an hour or minute carries into minute
    /// and second.
    pub time: CivilTime,
    /// The last component present, which a fraction refines.
    pub precision: TimeUnit,
    /// The digits after the decimal sign, as written (empty if there is no
    /// fraction).
    pub fraction: &'a [u8],
    /// Whether the decimal sign was a comma.
    pub comma: bool,
    /// The zone.
    pub zone: Zone,
}

/// A decoded UTCTime or GeneralizedTime (X.680 46, 47; X.690 11.7, 11.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeValue<'a> {
    /// The text as given.
    pub text: &'a [u8],
    /// The type the text was read as.
    pub kind: TimeKind,
    /// The parts, or `None` if the text does not have the shape of the
    /// type: wrong digit counts, non-digits, a fraction mark without
    /// digits, an offset that is not `hh` or `hhmm`, octets after the zone.
    pub fields: Option<TimeFields<'a>>,
    /// Whether the text is valid BER: it has [`Self::fields`] and no
    /// [`LabelKind::InvalidBer`] content label (so month 13, hour 24, a
    /// UTCTime without zone and the like are not valid).
    pub valid: bool,
}

/// Decodes the contents of a UTCTime or GeneralizedTime. Accepts the BER
/// forms: GeneralizedTime without seconds or without minutes, with a
/// comma, with a fraction of an hour or minute, local or with an offset;
/// UTCTime without seconds or with an offset.
pub fn decode_time(contents: &[u8], kind: TimeKind) -> TimeValue<'_> {
    let fields = time_fields(contents, kind);
    let labels = primitive_facts(kind.number(), contents);
    TimeValue {
        text: contents,
        kind,
        valid: fields.is_some() && !has_invalid_ber(&labels),
        fields,
    }
}

const NANOS_PER_SECOND: u128 = 1_000_000_000;
const NANOS_PER_MINUTE: u128 = 60 * NANOS_PER_SECOND;
const NANOS_PER_HOUR: u128 = 60 * NANOS_PER_MINUTE;

fn time_fields(text: &[u8], kind: TimeKind) -> Option<TimeFields<'_>> {
    let mut rest = text;
    let year = take_digits(&mut rest, if kind == TimeKind::Utc { 2 } else { 4 })?;
    let month = take_digits(&mut rest, 2)?;
    let day = take_digits(&mut rest, 2)?;
    let hour = take_digits(&mut rest, 2)?;
    let mut precision = TimeUnit::Hour;
    let mut minute = 0;
    let mut second = 0;
    if let Some(value) = take_digits(&mut rest, 2) {
        minute = value;
        precision = TimeUnit::Minute;
        if let Some(value) = take_digits(&mut rest, 2) {
            second = value;
            precision = TimeUnit::Second;
        }
    }
    let mut fraction: &[u8] = &[];
    let mut comma = false;
    if let [separator @ (b'.' | b','), tail @ ..] = rest {
        let digits = tail.iter().take_while(|b| b.is_ascii_digit()).count();
        if digits == 0 {
            return None;
        }
        comma = *separator == b',';
        let (head, after) = tail.split_at(digits);
        fraction = head;
        rest = after;
    }
    let zone = match rest {
        b"Z" | b"z" => Zone::Utc,
        [] => Zone::Local,
        [sign @ (b'+' | b'-'), offset @ ..] => offset_zone(*sign, offset)?,
        _ => return None,
    };
    let (extra_minutes, extra_seconds, nanos) = fraction_parts(fraction, precision);
    let field =
        |value: u32, extra: u128| u8::try_from(u128::from(value) + extra).unwrap_or(u8::MAX);
    Some(TimeFields {
        time: CivilTime {
            year: u16::try_from(year).ok()?,
            month: field(month, 0),
            day: field(day, 0),
            hour: field(hour, 0),
            minute: field(minute, extra_minutes),
            second: field(second, extra_seconds),
            nanos: u32::try_from(nanos).unwrap_or(0),
        },
        precision,
        fraction,
        comma,
        zone,
    })
}

/// `hh` or `hhmm` after the sign of a zone offset.
fn offset_zone(sign: u8, mut offset: &[u8]) -> Option<Zone> {
    let hours = i16::try_from(take_digits(&mut offset, 2)?).ok()?;
    let minutes = if offset.is_empty() {
        0
    } else {
        let value = i16::try_from(take_digits(&mut offset, 2)?).ok()?;
        if !offset.is_empty() {
            return None;
        }
        value
    };
    let total = hours * 60 + minutes;
    Some(Zone::Offset {
        minutes: if sign == b'-' { -total } else { total },
    })
}

/// A fraction of the last time component as whole minutes, whole seconds
/// and nanoseconds to add to the minute, second and nanosecond fields.
fn fraction_parts(fraction: &[u8], precision: TimeUnit) -> (u128, u128, u128) {
    let used = fraction.get(..18).unwrap_or(fraction);
    let numerator = used
        .iter()
        .fold(0u128, |acc, digit| acc * 10 + u128::from(digit - b'0'));
    let scale = 10u128.pow(u32::try_from(used.len()).unwrap_or(0));
    let unit = match precision {
        TimeUnit::Hour => NANOS_PER_HOUR,
        TimeUnit::Minute => NANOS_PER_MINUTE,
        TimeUnit::Second => NANOS_PER_SECOND,
    };
    let total = numerator * unit / scale;
    let minutes = total / NANOS_PER_MINUTE;
    let seconds = total % NANOS_PER_MINUTE / NANOS_PER_SECOND;
    (minutes, seconds, total % NANOS_PER_SECOND)
}

/// A decoded OCTET STRING or restricted character string.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StringValue<'a> {
    /// The contents octets as given.
    pub bytes: &'a [u8],
    /// The type the contents were read as.
    pub kind: StringKind,
    /// Whether the contents are valid BER for the type: well-formed UTF-8,
    /// an even number of octets for BMPString, a multiple of four for
    /// UniversalString, characters within the repertoire for the ASCII
    /// types, no NUL where the repertoire excludes it.
    pub valid: bool,
}

/// Decodes the contents of a string of type `kind`; the octets are not
/// interpreted beyond validity. As in the reader, a BMPString is valid
/// with lone surrogates: only its length is checked.
pub fn decode_string(contents: &[u8], kind: StringKind) -> StringValue<'_> {
    StringValue {
        bytes: contents,
        kind,
        valid: !has_invalid_ber(&primitive_facts(kind.number(), contents)),
    }
}

/// The segment type of `kind`: BIT STRING segments for a BIT STRING,
/// OCTET STRING segments for the other segmented types (X.690 8.6.4,
/// 8.7.3, 8.23.3), none for types without a constructed form.
fn segment_number(kind: UniversalKind) -> Option<u32> {
    match kind {
        UniversalKind::BitString => Some(number::BIT_STRING),
        UniversalKind::String(_) | UniversalKind::Time(_) => Some(number::OCTET_STRING),
        _ => None,
    }
}

fn is_segment(tag: &Tag, raw: bool, segment_number: u32) -> bool {
    !raw && tag.class == Class::Universal && tag.number == segment_number
}

/// The primitive segments of a [`Node`], in order; see [`Node::segments`].
#[derive(Clone, Debug)]
pub struct NodeSegments<'a> {
    segment_number: Option<u32>,
    only: Option<&'a [u8]>,
    stack: Vec<slice::Iter<'a, Node>>,
}

impl Node {
    /// The contents of the primitive segments of the string or time of type
    /// `kind` in this node, in order: the node itself if it is primitive,
    /// otherwise the segments of a constructed node. For a BIT STRING each
    /// segment starts with its unused-bits octet.
    ///
    /// These are the segments the reader and
    /// [`check_universal`](super::check_universal) join, and no others: a
    /// component counts only if it is a universal OCTET STRING (a BIT
    /// STRING for [`UniversalKind::BitString`]) that is not [`Body::Raw`],
    /// and constructed components of that type are entered; any other
    /// component, with what is inside it, is skipped (the checker reports
    /// it as `asn1.string.wrong-segment-type`). A constructed node of a type
    /// without a constructed form has no segments. Primitive segments with
    /// an indefinite length or the constructed bit (whose contents are not
    /// a value) yield nothing. Iterative; the iterator holds one entry per
    /// nesting level.
    pub fn segments(&self, kind: UniversalKind) -> NodeSegments<'_> {
        let mut segments = NodeSegments {
            segment_number: segment_number(kind),
            only: None,
            stack: Vec::new(),
        };
        segments.only = segments.enter(self, true);
        segments
    }
}

impl<'a> NodeSegments<'a> {
    fn enter(&mut self, node: &'a Node, root: bool) -> Option<&'a [u8]> {
        match &node.body {
            Body::Primitive(bytes)
                if !node.encoding.resolved_constructed_bit(&node.tag)
                    && !matches!(node.encoding.length, LengthForm::Indefinite { .. })
                    && (root || self.is_segment(node)) =>
            {
                Some(bytes)
            }
            Body::Constructed(children) if root || self.is_segment(node) => {
                if self.segment_number.is_some() {
                    self.stack.push(children.iter());
                }
                None
            }
            Body::Primitive(_) | Body::Constructed(_) | Body::Raw(_) => None,
        }
    }

    fn is_segment(&self, node: &Node) -> bool {
        self.segment_number
            .is_some_and(|number| is_segment(&node.tag, false, number))
    }
}

impl<'a> Iterator for NodeSegments<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        if let Some(bytes) = self.only.take() {
            return Some(bytes);
        }
        while let Some(top) = self.stack.last_mut() {
            let Some(child) = top.next() else {
                self.stack.pop();
                continue;
            };
            if let Some(bytes) = self.enter(child, false) {
                return Some(bytes);
            }
        }
        None
    }
}

/// The primitive segments of a parsed node, in order; see
/// [`Parsed::segments`].
#[derive(Clone, Debug)]
pub struct ParsedSegments<'p, 'a> {
    parsed: &'p Parsed<'a>,
    segment_number: Option<u32>,
    only: Option<Range<usize>>,
    stack: Vec<slice::Iter<'p, usize>>,
}

impl<'a> Parsed<'a> {
    /// The contents of the primitive segments of `node`, read as a value of
    /// type `kind`, in order, with the same rules as [`Node::segments`]; the
    /// slices borrow the input.
    pub fn segments<'p>(
        &'p self,
        node: &'p ParsedNode,
        kind: UniversalKind,
    ) -> ParsedSegments<'p, 'a> {
        let mut segments = ParsedSegments {
            parsed: self,
            segment_number: segment_number(kind),
            only: None,
            stack: Vec::new(),
        };
        segments.only = segments.enter(node, true);
        segments
    }
}

impl<'p> ParsedSegments<'p, '_> {
    fn enter(&mut self, node: &'p ParsedNode, root: bool) -> Option<Range<usize>> {
        match node.kind {
            ParsedKind::Primitive
                if !node.tag.constructed
                    && !matches!(node.encoding.length, LengthForm::Indefinite { .. })
                    && (root || self.is_segment(node)) =>
            {
                Some(node.contents.clone())
            }
            ParsedKind::Constructed if root || self.is_segment(node) => {
                if self.segment_number.is_some() {
                    self.stack.push(self.parsed.children(node).iter());
                }
                None
            }
            ParsedKind::Primitive | ParsedKind::Constructed | ParsedKind::Raw => None,
        }
    }

    fn is_segment(&self, node: &ParsedNode) -> bool {
        self.segment_number
            .is_some_and(|number| is_segment(&node.tag, node.kind == ParsedKind::Raw, number))
    }
}

impl<'a> Iterator for ParsedSegments<'_, 'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        if let Some(range) = self.only.take() {
            return Some(self.parsed.bytes(&range));
        }
        while let Some(top) = self.stack.last_mut() {
            let Some(index) = top.next() else {
                self.stack.pop();
                continue;
            };
            let Some(child) = self.parsed.node(*index) else {
                continue;
            };
            if let Some(range) = self.enter(child, false) {
                return Some(self.parsed.bytes(&range));
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::super::construct::sequence;
    use super::super::encode::{EncodeLimits, encode};
    use super::super::primitive::{BitStringDeviation, bit_string, bit_string_with};
    use super::super::reader::{Limits, parse};
    use super::super::string::{StringDeviation, octet_string, printable, string_with, utf8};
    use super::super::tag::{Class, Tag};
    use super::*;

    #[test]
    fn integers_decode_to_i128_when_they_fit() {
        let value = |bytes: &[u8]| decode_integer(bytes).value;
        assert_eq!(value(&[0x00]), Some(0));
        assert_eq!(value(&[0x7F]), Some(127));
        assert_eq!(value(&[0x00, 0x80]), Some(128));
        assert_eq!(value(&[0x80]), Some(-128));
        assert_eq!(value(&[0xFF, 0x7F]), Some(-129));
        assert_eq!(value(&[0x01, 0x00]), Some(256));
        let mut min = vec![0x80];
        min.extend([0; 15]);
        assert_eq!(value(&min), Some(i128::MIN));
        let mut max = vec![0x7F];
        max.extend([0xFF; 15]);
        assert_eq!(value(&max), Some(i128::MAX));
        assert!(decode_integer(&min).valid && decode_integer(&max).valid);
    }

    #[test]
    fn integers_that_do_not_fit_or_are_empty_have_no_value() {
        let mut big = vec![0x01];
        big.extend([0; 16]);
        let decoded = decode_integer(&big);
        assert_eq!((decoded.value, decoded.valid), (None, true));
        assert_eq!(decoded.bytes, &big[..]);
        let mut negative = vec![0x80];
        negative.extend([0; 16]);
        assert_eq!(decode_integer(&negative).value, None);
        let empty = decode_integer(&[]);
        assert_eq!((empty.value, empty.valid), (None, false));
    }

    #[test]
    fn redundant_leading_octets_decode_but_are_not_valid() {
        let padded = decode_integer(&[0x00, 0x05]);
        assert_eq!((padded.value, padded.valid), (Some(5), false));
        let padded = decode_integer(&[0xFF, 0xFF, 0x80]);
        assert_eq!((padded.value, padded.valid), (Some(-128), false));
        // Padding does not count against the 16 octets of an i128.
        let mut long = vec![0x00; 20];
        long.push(0x07);
        assert_eq!(decode_integer(&long).value, Some(7));
        let mut long = vec![0xFF; 20];
        long.push(0xFE);
        assert_eq!(decode_integer(&long).value, Some(-2));
    }

    fn arcs(contents: &[u8]) -> Vec<Option<u128>> {
        decode_oid(contents).arcs
    }

    #[test]
    fn oids_split_the_first_subidentifier() {
        // X.690 8.19.4 example: {2 999 3} is 88 37 03.
        let decoded = decode_oid(&[0x88, 0x37, 0x03]);
        assert_eq!(decoded.arcs, [Some(2), Some(999), Some(3)]);
        assert!(decoded.valid && !decoded.overflow);
        assert_eq!(arcs(&[0x27]), [Some(0), Some(39)]);
        assert_eq!(arcs(&[0x28]), [Some(1), Some(0)]);
        assert_eq!(arcs(&[0x4F]), [Some(1), Some(39)]);
        assert_eq!(arcs(&[0x50]), [Some(2), Some(0)]);
        assert_eq!(arcs(&[0x00]), [Some(0), Some(0)]);
        assert_eq!(
            arcs(&[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D]),
            [Some(1), Some(2), Some(840), Some(113_549)]
        );
    }

    #[test]
    fn oid_arcs_wider_than_64_bits_decode() {
        // 2^64 as a subidentifier: 1 followed by nine groups of seven bits.
        let decoded = decode_oid(&[
            0x2A, 0x82, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00,
        ]);
        assert_eq!(decoded.arcs, [Some(1), Some(2), Some(1 << 64)]);
        assert!(decoded.valid);
    }

    #[test]
    fn oid_arcs_beyond_u128_are_reported_as_overflow() {
        let huge = [0xFF; 20];
        let mut contents = vec![0x2A];
        contents.extend(huge);
        contents.push(0x7F);
        contents.push(0x03);
        let decoded = decode_oid(&contents);
        assert_eq!(decoded.arcs, [Some(1), Some(2), None, Some(3)]);
        assert!(decoded.overflow && decoded.valid);
        // An overflowing first subidentifier is under arc 2.
        let mut contents = huge.to_vec();
        contents.push(0x7F);
        assert_eq!(arcs(&contents), [Some(2), None]);
        // u128::MAX still fits: 2^128 - 1 is 19 groups of seven bits.
        let mut max = vec![0x2A, 0x83];
        max.extend([0xFF; 17]);
        max.push(0x7F);
        assert_eq!(arcs(&max), [Some(1), Some(2), Some(u128::MAX)]);
        max[1] = 0x84;
        assert_eq!(arcs(&max), [Some(1), Some(2), None]);
    }

    #[test]
    fn malformed_oids_decode_what_they_can() {
        let empty = decode_oid(&[]);
        assert_eq!((empty.arcs.len(), empty.valid), (0, false));
        let padded = decode_oid(&[0x2A, 0x80, 0x03]);
        assert_eq!(
            (padded.arcs, padded.valid),
            (vec![Some(1), Some(2), Some(3)], false)
        );
        let unterminated = decode_oid(&[0x2A, 0x03, 0x81]);
        assert_eq!(
            (unterminated.arcs, unterminated.valid),
            (vec![Some(1), Some(2), Some(3)], false)
        );
        let only_continuation = decode_oid(&[0x81]);
        assert_eq!(
            (only_continuation.arcs.len(), only_continuation.valid),
            (0, false)
        );
    }

    fn fields(text: &str, kind: TimeKind) -> TimeFields<'_> {
        decode_time(text.as_bytes(), kind).fields.expect("shape")
    }

    fn civil(year: u16, month: u8, day: u8, hour: u8, minute: u8, second: u8) -> CivilTime {
        CivilTime {
            year,
            month,
            day,
            hour,
            minute,
            second,
            nanos: 0,
        }
    }

    #[test]
    fn utc_time_decodes_with_its_two_digit_year() {
        let decoded = decode_time(b"250304050607Z", TimeKind::Utc);
        assert!(decoded.valid);
        assert_eq!(decoded.text, b"250304050607Z");
        let fields = decoded.fields.unwrap();
        assert_eq!(fields.time, civil(25, 3, 4, 5, 6, 7));
        assert_eq!(fields.zone, Zone::Utc);
        assert_eq!(fields.precision, TimeUnit::Second);
        assert!(fields.fraction.is_empty());
    }

    #[test]
    fn utc_time_ber_forms() {
        let no_seconds = decode_time(b"2503040506Z", TimeKind::Utc);
        assert!(no_seconds.valid);
        let f = no_seconds.fields.unwrap();
        assert_eq!(
            (f.time, f.precision),
            (civil(25, 3, 4, 5, 6, 0), TimeUnit::Minute)
        );
        let offset = fields("250304050607+0530", TimeKind::Utc);
        assert_eq!(offset.zone, Zone::Offset { minutes: 330 });
        let behind = fields("2503040506-0800", TimeKind::Utc);
        assert_eq!(behind.zone, Zone::Offset { minutes: -480 });
        assert!(decode_time(b"250304050607+0530", TimeKind::Utc).valid);
    }

    #[test]
    fn invalid_utc_time_forms_decode_but_are_not_valid() {
        for text in [
            "250304050607",
            "250304050607z",
            "250304050607.5Z",
            "250304240000Z",
            "250304050660Z",
            "251304050607Z",
        ] {
            let decoded = decode_time(text.as_bytes(), TimeKind::Utc);
            assert!(decoded.fields.is_some() && !decoded.valid, "{text}");
        }
        assert_eq!(fields("250304050607", TimeKind::Utc).zone, Zone::Local);
        assert_eq!(fields("250304050607z", TimeKind::Utc).zone, Zone::Utc);
        let month_13 = fields("251304050607Z", TimeKind::Utc);
        assert_eq!(month_13.time.month, 13);
    }

    #[test]
    fn generalized_time_decodes_fractions_of_seconds() {
        let decoded = decode_time(b"20250304050607.25Z", TimeKind::Generalized);
        assert!(decoded.valid);
        let f = decoded.fields.unwrap();
        assert_eq!(
            f.time,
            CivilTime {
                nanos: 250_000_000,
                ..civil(2025, 3, 4, 5, 6, 7)
            }
        );
        assert_eq!(
            (f.fraction, f.comma, f.precision),
            (&b"25"[..], false, TimeUnit::Second)
        );
        let comma = fields("20250304050607,5Z", TimeKind::Generalized);
        assert!(comma.comma);
        assert_eq!(comma.time.nanos, 500_000_000);
        assert!(decode_time(b"20250304050607,5Z", TimeKind::Generalized).valid);
        let trailing_zero = decode_time(b"20250304050607.50Z", TimeKind::Generalized);
        assert!(trailing_zero.valid);
        assert_eq!(trailing_zero.fields.unwrap().fraction, b"50");
    }

    #[test]
    fn generalized_time_decodes_fractions_of_minutes_and_hours() {
        // X.680 46.3 examples d) and e).
        let minute = fields("198511062106.456", TimeKind::Generalized);
        assert_eq!(minute.precision, TimeUnit::Minute);
        assert_eq!(
            minute.time,
            CivilTime {
                nanos: 360_000_000,
                ..civil(1985, 11, 6, 21, 6, 27)
            }
        );
        let hour = fields("1985110621.14159", TimeKind::Generalized);
        assert_eq!(hour.precision, TimeUnit::Hour);
        // 0.14159 h = 8 min 29.724 s.
        assert_eq!(
            hour.time,
            CivilTime {
                nanos: 724_000_000,
                ..civil(1985, 11, 6, 21, 8, 29)
            }
        );
        let plain_hour = decode_time(b"2025030405Z", TimeKind::Generalized);
        assert!(plain_hour.valid);
        assert_eq!(plain_hour.fields.unwrap().time, civil(2025, 3, 4, 5, 0, 0));
    }

    #[test]
    fn generalized_time_zones() {
        // X.680 46.3 examples a) to c).
        assert_eq!(
            fields("19851106210627.3", TimeKind::Generalized).zone,
            Zone::Local
        );
        assert_eq!(
            fields("19851106210627.3Z", TimeKind::Generalized).zone,
            Zone::Utc
        );
        let behind = fields("19851106210627.3-0500", TimeKind::Generalized);
        assert_eq!(behind.zone, Zone::Offset { minutes: -300 });
        let hours_only = fields("19851106210627+01", TimeKind::Generalized);
        assert_eq!(hours_only.zone, Zone::Offset { minutes: 60 });
        assert!(decode_time(b"19851106210627.3", TimeKind::Generalized).valid);
        assert!(decode_time(b"19851106210627+01", TimeKind::Generalized).valid);
        assert!(!decode_time(b"19851106210627z", TimeKind::Generalized).valid);
    }

    #[test]
    fn generalized_time_leap_second_is_valid_and_hour_24_is_not() {
        let leap = decode_time(b"20161231235960Z", TimeKind::Generalized);
        assert!(leap.valid);
        assert_eq!(leap.fields.unwrap().time.second, 60);
        assert!(!decode_time(b"20250304240000Z", TimeKind::Generalized).valid);
        assert!(!decode_time(b"20251304050607Z", TimeKind::Generalized).valid);
    }

    #[test]
    fn malformed_times_have_no_fields() {
        for (text, kind) in [
            ("", TimeKind::Utc),
            ("25", TimeKind::Utc),
            ("2503040506078Z", TimeKind::Utc),
            ("250304050607ZZ", TimeKind::Utc),
            ("250304050607+053", TimeKind::Utc),
            ("250304050607+05300", TimeKind::Utc),
            ("20250304050607.Z", TimeKind::Generalized),
            ("20250304050607.5 Z", TimeKind::Generalized),
            ("2025030405060Z", TimeKind::Generalized),
            ("2025-03-04Z", TimeKind::Generalized),
            ("20250304050607+ab", TimeKind::Generalized),
        ] {
            let decoded = decode_time(text.as_bytes(), kind);
            assert_eq!((decoded.fields, decoded.valid), (None, false), "{text:?}");
            assert_eq!(decoded.text, text.as_bytes());
        }
        let short_offset = decode_time(b"250304050607+05", TimeKind::Utc);
        assert!(short_offset.fields.is_some() && !short_offset.valid);
        let non_ascii = decode_time(&[0xFF, 0xFE], TimeKind::Utc);
        assert_eq!(non_ascii.fields, None);
    }

    #[test]
    fn long_fractions_use_the_first_18_digits() {
        let text = "20250304050607.5000000000000000000000001Z";
        let f = fields(text, TimeKind::Generalized);
        assert_eq!(f.time.nanos, 500_000_000);
        assert_eq!(f.fraction.len(), 25);
    }

    #[test]
    fn strings_report_validity_per_kind() {
        let valid = |bytes: &[u8], kind| decode_string(bytes, kind).valid;
        assert!(valid("h\u{e9}".as_bytes(), StringKind::Utf8));
        assert!(!valid(&[0xC0, 0x80], StringKind::Utf8));
        assert!(!valid(&[0xED, 0xA0, 0x80], StringKind::Utf8));
        assert!(valid(b"Example 1", StringKind::Printable));
        assert!(!valid(b"a*b", StringKind::Printable));
        assert!(!valid(b"a\0b", StringKind::Printable));
        assert!(valid(b"a@b", StringKind::Ia5));
        assert!(!valid(&[0x80], StringKind::Ia5));
        assert!(valid(&[0, 65], StringKind::Bmp));
        assert!(!valid(&[0, 65, 0], StringKind::Bmp));
        assert!(valid(&[0, 0, 0, 65], StringKind::Universal));
        assert!(!valid(&[0, 0, 65], StringKind::Universal));
        assert!(valid(&[0xFF, 0x00], StringKind::OctetString));
        assert!(valid(&[0xFF, 0x00], StringKind::Teletex));
        let decoded = decode_string(b"12 3", StringKind::Numeric);
        assert_eq!(
            (decoded.bytes, decoded.kind, decoded.valid),
            (&b"12 3"[..], StringKind::Numeric, true)
        );
        assert!(!valid(b"12a", StringKind::Numeric));
    }

    #[test]
    fn decoders_never_panic_on_any_short_input() {
        for len in 0..=3usize {
            let total = 256usize.pow(u32::try_from(len).unwrap());
            for n in (0..total).step_by(if len == 3 { 251 } else { 1 }) {
                let bytes: Vec<u8> = (0..len)
                    .map(|i| u8::try_from((n >> (8 * i)) & 0xFF).unwrap())
                    .collect();
                let _ = decode_integer(&bytes);
                let _ = decode_oid(&bytes);
                let _ = decode_time(&bytes, TimeKind::Utc);
                let _ = decode_time(&bytes, TimeKind::Generalized);
                let _ = decode_string(&bytes, StringKind::Utf8);
            }
        }
        for text in [
            "99999999999999999999",
            "+++",
            "20250304050607.99999999999999999999999999999+9999",
            "99999999999999.99999999999999999999Z",
        ] {
            let _ = decode_time(text.as_bytes(), TimeKind::Generalized);
        }
    }

    const OCTETS: UniversalKind = UniversalKind::String(StringKind::OctetString);
    const BITS: UniversalKind = UniversalKind::BitString;

    fn slices<'a>(segments: impl Iterator<Item = &'a [u8]>) -> Vec<Vec<u8>> {
        segments.map(<[u8]>::to_vec).collect()
    }

    fn encoded(node: &Node) -> Vec<u8> {
        encode(node, &EncodeLimits::default()).unwrap()
    }

    #[test]
    fn a_primitive_node_is_its_own_segment() {
        let node = octet_string(b"abc");
        assert_eq!(slices(node.segments(OCTETS)), [b"abc".to_vec()]);
        let bytes = encoded(&node);
        let parsed = parse(&bytes, Limits::default()).unwrap();
        let root = parsed.node(0).unwrap();
        assert_eq!(slices(parsed.segments(root, OCTETS)), [b"abc".to_vec()]);
        assert_eq!(
            slices(octet_string(b"").segments(OCTETS)),
            [Vec::<u8>::new()]
        );
    }

    #[test]
    fn constructed_strings_yield_their_segments_in_order() {
        let node = string_with(
            utf8("\u{e9}ab"),
            StringDeviation::Constructed { max_segment: 1 },
        )
        .unwrap();
        let expected: Vec<Vec<u8>> = vec![vec![0xC3], vec![0xA9], vec![b'a'], vec![b'b']];
        assert_eq!(slices(node.segments(OCTETS)), expected);
        let bytes = encoded(&node);
        let parsed = parse(&bytes, Limits::default()).unwrap();
        assert_eq!(
            slices(parsed.segments(parsed.node(0).unwrap(), OCTETS)),
            expected
        );
        let none = string_with(
            octet_string(b""),
            StringDeviation::Constructed { max_segment: 1 },
        )
        .unwrap();
        assert_eq!(slices(none.segments(OCTETS)).len(), 0);
    }

    #[test]
    fn nested_constructed_segments_are_flattened_in_order() {
        // 24 80 (04 01 'a') (24 80 (04 01 'b') (04 01 'c') 00 00) (04 01 'd') 00 00
        let input = [
            0x24, 0x80, 0x04, 0x01, b'a', 0x24, 0x80, 0x04, 0x01, b'b', 0x04, 0x01, b'c', 0x00,
            0x00, 0x04, 0x01, b'd', 0x00, 0x00,
        ];
        let parsed = parse(&input, Limits::default()).unwrap();
        let expected: Vec<Vec<u8>> = b"abcd".iter().map(|b| vec![*b]).collect();
        assert_eq!(
            slices(parsed.segments(parsed.node(0).unwrap(), OCTETS)),
            expected
        );
        let node = parsed.to_node().unwrap();
        assert_eq!(slices(node.segments(OCTETS)), expected);
        // The nested segment, asked for alone, yields its own.
        assert_eq!(
            slices(parsed.segments(parsed.node(2).unwrap(), OCTETS)),
            [b"b".to_vec(), b"c".to_vec()]
        );
    }

    #[test]
    fn bit_string_segments_keep_their_unused_bits_octet() {
        let node = bit_string_with(
            &[0xAA, 0xBB],
            4,
            BitStringDeviation::Constructed { max_segment: 1 },
        )
        .unwrap();
        assert_eq!(slices(node.segments(BITS)), [vec![0, 0xAA], vec![4, 0xB0]]);
        assert_eq!(
            slices(bit_string(&[0xF0], 4).segments(BITS)),
            [vec![4, 0xF0]]
        );
    }

    #[test]
    fn segments_skip_raw_indefinite_and_opaque_nodes() {
        let raw = Node::new(
            Tag {
                class: Class::Universal,
                constructed: false,
                number: 4,
            },
            Body::Raw(vec![1, 2]),
        );
        assert_eq!(raw.segments(OCTETS).count(), 0);
        let wrapper = sequence(vec![raw, octet_string(b"x")]);
        assert_eq!(slices(wrapper.segments(OCTETS)), [b"x".to_vec()]);
        let mut indefinite = octet_string(b"y");
        indefinite.encoding.length = LengthForm::Indefinite { eoc: true };
        assert_eq!(indefinite.segments(OCTETS).count(), 0);
        // Constructed bit with contents that are not TLVs.
        let input = [0x24, 0x02, 0xFF, 0xFF];
        let parsed = parse(&input, Limits::default()).unwrap();
        assert_eq!(parsed.segments(parsed.node(0).unwrap(), OCTETS).count(), 0);
        let node = parsed.to_node().unwrap();
        assert_eq!(node.segments(OCTETS).count(), 0);
        let mut ia5 = printable(b"z");
        ia5.encoding.constructed_bit = super::super::ConstructedBit::Set;
        assert_eq!(ia5.segments(OCTETS).count(), 0);
    }

    #[test]
    fn bmp_strings_accept_lone_surrogates_like_the_reader() {
        assert!(decode_string(&[0xD8, 0x00], StringKind::Bmp).valid);
        assert!(!decode_string(&[0xD8], StringKind::Bmp).valid);
    }

    #[test]
    fn segments_are_the_components_the_checker_joins() {
        let slices_of = |input: &[u8], kind| {
            let parsed = parse(input, Limits::default()).unwrap();
            let from_parsed = slices(parsed.segments(parsed.node(0).unwrap(), kind));
            let node = parsed.to_node().unwrap();
            assert_eq!(slices(node.segments(kind)), from_parsed);
            from_parsed
        };
        // An INTEGER component is not a segment.
        let mixed = [0x24, 0x06, 0x04, 0x01, 0x41, 0x02, 0x01, 0x42];
        assert_eq!(slices_of(&mixed, OCTETS), [b"A".to_vec()]);
        // Neither is what is inside a component of another type.
        let hidden = [0x24, 0x08, 0x30, 0x03, 0x04, 0x01, 0x41, 0x04, 0x01, 0x42];
        assert_eq!(slices_of(&hidden, OCTETS), [b"B".to_vec()]);
        // Nor is an OCTET STRING in a BIT STRING, or the other way round.
        let bits = [0x23, 0x06, 0x04, 0x01, 0x41, 0x03, 0x01, 0x00];
        assert_eq!(slices_of(&bits, BITS), [vec![0]]);
        assert_eq!(slices_of(&bits, OCTETS), [b"A".to_vec()]);
        // A constructed component of the wrong type is skipped whole.
        let wrong_nested = [0x24, 0x07, 0x23, 0x05, 0x03, 0x01, 0x00, 0x04, 0x00];
        assert_eq!(slices_of(&wrong_nested, OCTETS), Vec::<Vec<u8>>::new());
        // A type without a constructed form has no segments.
        let boolean = [0xA0, 0x03, 0x04, 0x01, 0x41];
        assert_eq!(
            slices_of(&boolean, UniversalKind::Boolean),
            Vec::<Vec<u8>>::new()
        );
    }

    #[test]
    fn segments_of_a_very_deep_chain_do_not_recurse() {
        const DEPTH: usize = 100_000;
        let mut input = Vec::new();
        for _ in 0..DEPTH {
            input.extend([0x24, 0x80]);
        }
        input.extend([0x04, 0x01, b'x']);
        for _ in 0..DEPTH {
            input.extend([0x00, 0x00]);
        }
        let limits = Limits {
            max_depth: DEPTH + 1,
            ..Limits::default()
        };
        let parsed = parse(&input, limits).unwrap();
        assert_eq!(
            slices(parsed.segments(parsed.node(0).unwrap(), OCTETS)),
            [b"x".to_vec()]
        );
        let node = parsed.to_node().unwrap();
        assert_eq!(slices(node.segments(OCTETS)), [b"x".to_vec()]);
    }
}
