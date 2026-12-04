// SPDX-License-Identifier: Apache-2.0
//! Constructors and content deviations for BOOLEAN, INTEGER, NULL, OBJECT
//! IDENTIFIER and BIT STRING.
//!
//! Clause numbers refer to ITU-T X.690 (02/2021) and were checked against
//! its text. Every constructor without `_with` yields the DER contents; a
//! deviation changes the contents and records its [`Label`] in
//! [`Node::content_labels`]. Nothing here is validated on the way in beyond
//! what each function documents; lengths of length and tag forms are the
//! encoder's business ([`Encoding`](super::Encoding)).
//!
//! A deviation that would leave the contents byte-identical is
//! [`DeviationError::NotApplicable`] and records nothing. A deviation that
//! rewrites the entire contents replaces the node's content labels (the old
//! ones describe contents that are gone); the others append.
//!
//! `deviate_x` accepts only a primitive node with the universal tag of `x`.
//! `deviate_x_as` also accepts a node of any other tag class (an implicitly
//! tagged `x`, see [`implicit`](super::implicit)); a universal node must
//! still carry the tag number of `x`.

use super::deviation::{
    DeviationError, contents_as, contents_of, labeled_primitive, number, primitive,
    replace_contents, rewrite_contents, segment,
};
use super::label::{Label, LabelKind, Visibility};
use super::node::{Body, Node};

pub(super) const BOOLEAN_NON_FF_TRUE: Label = Label {
    id: "asn1.boolean.non-ff-true",
    clause: &[".duvet/specifications/itu/x690.md#11-1"],
    kind: LabelKind::BerNotDer,
    visibility: Visibility::Bytes,
};
pub(super) const BOOLEAN_WRONG_LENGTH: Label = Label {
    id: "asn1.boolean.wrong-length",
    clause: &[".duvet/specifications/itu/x690.md#8-2-1"],
    kind: LabelKind::InvalidBer,
    visibility: Visibility::Bytes,
};
pub(super) const INTEGER_REDUNDANT_LEADING: Label = Label {
    id: "asn1.integer.redundant-leading-octet",
    clause: &[".duvet/specifications/itu/x690.md#8-3-2"],
    kind: LabelKind::InvalidBer,
    visibility: Visibility::Bytes,
};
pub(super) const INTEGER_EMPTY: Label = Label {
    id: "asn1.integer.empty",
    clause: &[".duvet/specifications/itu/x690.md#8-3-1"],
    kind: LabelKind::InvalidBer,
    visibility: Visibility::Bytes,
};
pub(super) const NULL_NON_EMPTY: Label = Label {
    id: "asn1.null.non-empty",
    clause: &[".duvet/specifications/itu/x690.md#8-8-2"],
    kind: LabelKind::InvalidBer,
    visibility: Visibility::Bytes,
};
pub(super) const OID_LEADING_0X80: Label = Label {
    id: "asn1.oid.leading-0x80",
    clause: &[".duvet/specifications/itu/x690.md#8-19-2"],
    kind: LabelKind::InvalidBer,
    visibility: Visibility::Bytes,
};
pub(super) const OID_UNTERMINATED: Label = Label {
    id: "asn1.oid.unterminated-last",
    clause: &[".duvet/specifications/itu/x690.md#8-19-2"],
    kind: LabelKind::InvalidBer,
    visibility: Visibility::Bytes,
};
pub(super) const OID_EMPTY: Label = Label {
    id: "asn1.oid.empty",
    clause: &[".duvet/specifications/itu/x690.md#8-19-3"],
    kind: LabelKind::InvalidBer,
    visibility: Visibility::Bytes,
};
pub(super) const BIT_STRING_UNUSED_TOO_LARGE: Label = Label {
    id: "asn1.bit-string.unused-over-7",
    clause: &[".duvet/specifications/itu/x690.md#8-6-2-2"],
    kind: LabelKind::InvalidBer,
    visibility: Visibility::Bytes,
};
pub(super) const BIT_STRING_NON_ZERO_PADDING: Label = Label {
    id: "asn1.bit-string.non-zero-padding",
    clause: &[".duvet/specifications/itu/x690.md#11-2-1"],
    kind: LabelKind::BerNotDer,
    visibility: Visibility::Bytes,
};
pub(super) const BIT_STRING_UNUSED_ON_EMPTY: Label = Label {
    id: "asn1.bit-string.unused-on-empty",
    clause: &[".duvet/specifications/itu/x690.md#8-6-2-3"],
    kind: LabelKind::InvalidBer,
    visibility: Visibility::Bytes,
};
pub(super) const BIT_STRING_MISSING_INITIAL_OCTET: Label = Label {
    id: "asn1.bit-string.missing-initial-octet",
    clause: &[".duvet/specifications/itu/x690.md#8-6-2"],
    kind: LabelKind::InvalidBer,
    visibility: Visibility::Bytes,
};
/// Reported on a primitive segment of a constructed BIT STRING that has
/// unused bits although another segment follows it.
pub(super) const BIT_STRING_UNUSED_IN_NON_FINAL: Label = Label {
    id: "asn1.bit-string.unused-in-non-final-segment",
    clause: &[".duvet/specifications/itu/x690.md#8-6-4"],
    kind: LabelKind::InvalidBer,
    visibility: Visibility::Bytes,
};
pub(super) const BIT_STRING_CONSTRUCTED: Label = Label {
    id: "asn1.bit-string.constructed",
    clause: &[".duvet/specifications/itu/x690.md#10-2"],
    kind: LabelKind::BerNotDer,
    visibility: Visibility::Bytes,
};

/// Content deviations of BOOLEAN.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BooleanDeviation {
    /// TRUE encoded as the given octet instead of `0xFF` (valid BER, X.690
    /// 8.2.2; DER forbids it, 11.1). This sets the value: applied to a
    /// FALSE node (`boolean_with(false, NonFfTrue(x))`) it produces TRUE.
    /// Not applicable for `0x00` (that is FALSE) or `0xFF` (that is DER), or
    /// if the contents already are the single octet. Replaces earlier
    /// content labels.
    NonFfTrue(u8),
    /// No contents octet (X.690 8.2.1 requires exactly one). Replaces
    /// earlier content labels; not applicable if already empty.
    Empty,
    /// Two contents octets, both the first octet of the current contents
    /// (`0xFF` if there are none). Replaces earlier content labels; not
    /// applicable if the contents already are those two octets.
    TwoOctets,
}

impl BooleanDeviation {
    /// The label this deviation records.
    pub fn label(&self) -> Label {
        match self {
            //~ .duvet/specifications/itu/x690.md#11-1
            //~ type=test
            //% If the encoding represents the boolean value TRUE, its single contents octet shall have all eight bits set to one.
            BooleanDeviation::NonFfTrue(_) => BOOLEAN_NON_FF_TRUE,
            //~ .duvet/specifications/itu/x690.md#8-2-1
            //~ type=test
            //% The encoding of a boolean value shall be primitive. The contents octets shall consist of a single octet.
            BooleanDeviation::Empty | BooleanDeviation::TwoOctets => BOOLEAN_WRONG_LENGTH,
        }
    }
}

/// Content deviations of INTEGER.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntegerDeviation {
    /// One redundant sign-extension octet in front (`0x00` before a
    /// non-negative value, `0xFF` before a negative one). Not applicable to
    /// empty contents.
    RedundantLeadingOctet,
    /// No contents octets. Replaces earlier content labels (a redundant
    /// octet that is gone cannot be reported); not applicable if already
    /// empty.
    Empty,
}

impl IntegerDeviation {
    /// The label this deviation records.
    pub fn label(&self) -> Label {
        match self {
            //~ .duvet/specifications/itu/x690.md#8-3-2
            //~ type=test
            //% If the contents octets of an integer value encoding consist of more than one octet, then the bits of the first octet and
            //% bit 8 of the second octet:
            IntegerDeviation::RedundantLeadingOctet => INTEGER_REDUNDANT_LEADING,
            //~ .duvet/specifications/itu/x690.md#8-3-1
            //~ type=test
            //% The encoding of an integer value shall be primitive. The contents octets shall consist of one or more octets.
            IntegerDeviation::Empty => INTEGER_EMPTY,
        }
    }
}

/// Content deviations of NULL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NullDeviation {
    /// One contents octet with the given value. Replaces earlier content
    /// labels; not applicable if the contents already are that octet.
    NonEmpty(u8),
}

impl NullDeviation {
    /// The label this deviation records.
    pub fn label(&self) -> Label {
        //~ .duvet/specifications/itu/x690.md#8-8-2
        //~ type=test
        //% The contents octets shall not contain any octets.
        NULL_NON_EMPTY
    }
}

/// Content deviations of OBJECT IDENTIFIER that change its octets.
/// Subidentifiers wider than 64 bits and other raw contents go through
/// [`oid_der`]; first or second arcs out of range are expressed with
/// [`oid`] (see there).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OidDeviation {
    /// A leading `0x80` octet in front of the subidentifier with the given
    /// index (0 is the first subidentifier, which packs the first two arcs).
    /// Not applicable if there is no such subidentifier.
    LeadingPadding {
        /// Index of the subidentifier.
        subidentifier: usize,
    },
    /// Bit 8 of the last octet set, so the last subidentifier never ends.
    /// Not applicable to empty contents or if that bit is already set.
    UnterminatedLast,
    /// No contents octets. Replaces earlier content labels; not applicable
    /// if already empty.
    Empty,
}

impl OidDeviation {
    /// The label this deviation records.
    pub fn label(&self) -> Label {
        match self {
            //~ .duvet/specifications/itu/x690.md#8-19-2
            //~ type=test
            //% encoded in the fewest possible octets, that is, the leading octet of the subidentifier shall not have the value 8016.
            OidDeviation::LeadingPadding { .. } => OID_LEADING_0X80,
            //~ .duvet/specifications/itu/x690.md#8-19-2
            //~ type=test
            //% Each subidentifier is represented as a series of (one or more) octets.
            OidDeviation::UnterminatedLast => OID_UNTERMINATED,
            //~ .duvet/specifications/itu/x690.md#8-19-3
            //~ type=test
            //% be one less than the number of object identifier components in the object
            //% identifier value being encoded.
            OidDeviation::Empty => OID_EMPTY,
        }
    }
}

/// Content deviations of BIT STRING. The contents are read as the initial
/// (unused-bits) octet followed by the data octets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BitStringDeviation {
    /// The unused-bits octet replaced by a value above 7. Not applicable
    /// for values of 7 or less, or if the octet already has that value.
    UnusedOverSeven(u8),
    /// The unused bits of the last octet set to one. Not applicable without
    /// data octets or unused bits, or if they are all set already.
    NonZeroPadding,
    /// A non-zero unused-bits octet (1..=7) on a bit string without data
    /// octets. Not applicable if there are data octets, the value is out
    /// of range or the contents already are that octet. Replaces earlier
    /// content labels.
    UnusedOnEmpty(u8),
    /// Constructed form (BER only): the data is split into primitive
    /// segments of at most `max_segment` octets (at least one), and the
    /// unused bits belong to the last segment. Not applicable if the
    /// unused-bits octet is above 7, or is non-zero with no data octets.
    /// Content labels recorded earlier (non-zero padding) describe the
    /// unused bits and move to the last segment; the reader reports them
    /// there. Segmenting is final: a constructed node accepts no further
    /// content deviation, so no label is added after it.
    Constructed {
        /// Largest segment, in data octets; 0 is treated as 1.
        max_segment: usize,
    },
    /// No contents at all, not even the unused-bits octet. Not applicable
    /// if the contents are already empty. Replaces earlier content labels.
    MissingInitialOctet,
    /// Constructed form as [`Self::Constructed`], but the first segment
    /// claims `unused` unused bits although another segment follows, and
    /// those bits of its last octet are cleared. The node carries the label
    /// of the constructed form, the first segment this one. Not applicable
    /// unless `unused` is 1..=7 and the data makes at least two segments,
    /// or under the conditions of [`Self::Constructed`].
    UnusedInNonFinalSegment {
        /// Largest segment, in data octets; 0 is treated as 1.
        max_segment: usize,
        /// The unused-bits octet of the first segment.
        unused: u8,
    },
}

impl BitStringDeviation {
    /// The label this deviation records.
    pub fn label(&self) -> Label {
        match self {
            //~ .duvet/specifications/itu/x690.md#8-6-2-2
            //~ type=test
            //% The number shall be in the range zero to seven.
            BitStringDeviation::UnusedOverSeven(_) => BIT_STRING_UNUSED_TOO_LARGE,
            //~ .duvet/specifications/itu/x690.md#11-2-1
            //~ type=test
            //% Each unused bit in the final octet of the encoding of a bit string value shall be set to zero.
            BitStringDeviation::NonZeroPadding => BIT_STRING_NON_ZERO_PADDING,
            //~ .duvet/specifications/itu/x690.md#8-6-2-3
            //~ type=test
            //% If the bitstring is empty, there shall be no subsequent octets, and the initial octet shall be zero.
            BitStringDeviation::UnusedOnEmpty(_) => BIT_STRING_UNUSED_ON_EMPTY,
            //~ .duvet/specifications/itu/x690.md#10-2
            //~ type=test
            //% For bitstring, octetstring and restricted character string types, the constructed form of encoding shall not be used.
            BitStringDeviation::Constructed { .. } => BIT_STRING_CONSTRUCTED,
            BitStringDeviation::MissingInitialOctet => BIT_STRING_MISSING_INITIAL_OCTET,
            BitStringDeviation::UnusedInNonFinalSegment { .. } => BIT_STRING_UNUSED_IN_NON_FINAL,
        }
    }
}

/// BOOLEAN: `0xFF` for TRUE, `0x00` for FALSE (X.690 8.2.2, 11.1).
pub fn boolean(value: bool) -> Node {
    primitive(number::BOOLEAN, vec![if value { 0xFF } else { 0x00 }])
}

/// A BOOLEAN with a content deviation. Note that
/// [`BooleanDeviation::NonFfTrue`] yields TRUE whatever `value` is.
pub fn boolean_with(value: bool, deviation: BooleanDeviation) -> Result<Node, DeviationError> {
    let mut node = boolean(value);
    deviate_boolean(&mut node, deviation)?;
    Ok(node)
}

/// Applies a deviation to a primitive universal BOOLEAN node.
pub fn deviate_boolean(node: &mut Node, deviation: BooleanDeviation) -> Result<(), DeviationError> {
    contents_of(node, &[number::BOOLEAN])?;
    apply_boolean(node, deviation)
}

/// Applies a deviation to a primitive BOOLEAN node of any tag class, such as
/// an implicitly tagged one. A universal node must have the BOOLEAN tag.
pub fn deviate_boolean_as(
    node: &mut Node,
    deviation: BooleanDeviation,
) -> Result<(), DeviationError> {
    apply_boolean(node, deviation)
}

fn apply_boolean(node: &mut Node, deviation: BooleanDeviation) -> Result<(), DeviationError> {
    let first = contents_as(node, number::BOOLEAN)?
        .first()
        .copied()
        .unwrap_or(0xFF);
    let contents = match deviation {
        BooleanDeviation::NonFfTrue(0x00 | 0xFF) => return Err(DeviationError::NotApplicable),
        BooleanDeviation::NonFfTrue(octet) => vec![octet],
        BooleanDeviation::Empty => Vec::new(),
        BooleanDeviation::TwoOctets => vec![first, first],
    };
    rewrite_contents(node, contents, deviation.label())
}

/// INTEGER from two's complement octets, most significant first, reduced to
/// the minimal form (X.690 8.3.2). Empty input is the value zero.
pub fn integer_bytes(twos_complement: &[u8]) -> Node {
    let mut rest = twos_complement;
    while let [first, second, ..] = rest {
        let redundant =
            (*first == 0x00 && second & 0x80 == 0) || (*first == 0xFF && second & 0x80 != 0);
        if !redundant {
            break;
        }
        rest = rest.get(1..).unwrap_or_default();
    }
    let contents = if rest.is_empty() {
        vec![0x00]
    } else {
        rest.to_vec()
    };
    primitive(number::INTEGER, contents)
}

/// INTEGER from an unsigned value, minimal DER.
pub fn integer_u64(value: u64) -> Node {
    let bytes = value.to_be_bytes();
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    let digits = bytes.get(start..).unwrap_or_default();
    let mut contents = Vec::with_capacity(digits.len() + 1);
    if digits.first().is_none_or(|b| b & 0x80 != 0) {
        contents.push(0x00);
    }
    contents.extend_from_slice(digits);
    primitive(number::INTEGER, contents)
}

/// INTEGER from a signed value, minimal DER.
pub fn integer_i64(value: i64) -> Node {
    integer_bytes(&value.to_be_bytes())
}

/// An INTEGER with a content deviation, applied to the minimal encoding of
/// the given two's complement octets.
pub fn integer_with(
    twos_complement: &[u8],
    deviation: IntegerDeviation,
) -> Result<Node, DeviationError> {
    let mut node = integer_bytes(twos_complement);
    deviate_integer(&mut node, deviation)?;
    Ok(node)
}

/// Applies a deviation to a primitive universal INTEGER node.
pub fn deviate_integer(node: &mut Node, deviation: IntegerDeviation) -> Result<(), DeviationError> {
    contents_of(node, &[number::INTEGER])?;
    apply_integer(node, deviation)
}

/// Applies a deviation to a primitive INTEGER node of any tag class, such as
/// an implicitly tagged one. A universal node must have the INTEGER tag.
pub fn deviate_integer_as(
    node: &mut Node,
    deviation: IntegerDeviation,
) -> Result<(), DeviationError> {
    apply_integer(node, deviation)
}

fn apply_integer(node: &mut Node, deviation: IntegerDeviation) -> Result<(), DeviationError> {
    let current = contents_as(node, number::INTEGER)?;
    match deviation {
        IntegerDeviation::RedundantLeadingOctet => {
            let first = current.first().ok_or(DeviationError::NotApplicable)?;
            let extension = if first & 0x80 == 0 { 0x00 } else { 0xFF };
            let mut contents = Vec::with_capacity(current.len() + 1);
            contents.push(extension);
            contents.extend_from_slice(current);
            replace_contents(node, contents, deviation.label())
        }
        IntegerDeviation::Empty => rewrite_contents(node, Vec::new(), deviation.label()),
    }
}

/// NULL: empty contents (X.690 8.8.2).
pub fn null() -> Node {
    primitive(number::NULL, Vec::new())
}

/// A NULL with a content deviation.
pub fn null_with(deviation: NullDeviation) -> Result<Node, DeviationError> {
    let mut node = null();
    deviate_null(&mut node, deviation)?;
    Ok(node)
}

/// Applies a deviation to a primitive universal NULL node.
pub fn deviate_null(node: &mut Node, deviation: NullDeviation) -> Result<(), DeviationError> {
    contents_of(node, &[number::NULL])?;
    apply_null(node, deviation)
}

/// Applies a deviation to a primitive NULL node of any tag class, such as an
/// implicitly tagged one. A universal node must have the NULL tag.
pub fn deviate_null_as(node: &mut Node, deviation: NullDeviation) -> Result<(), DeviationError> {
    apply_null(node, deviation)
}

fn apply_null(node: &mut Node, deviation: NullDeviation) -> Result<(), DeviationError> {
    contents_as(node, number::NULL)?;
    let NullDeviation::NonEmpty(octet) = deviation;
    rewrite_contents(node, vec![octet], deviation.label())
}

/// Appends `value` in base 128, most significant group first, with bit 8 set
/// on every octet but the last (X.690 8.19.2).
fn push_subidentifier(out: &mut Vec<u8>, mut value: u128) {
    let mut groups = Vec::new();
    loop {
        groups.push(u8::try_from(value & 0x7F).expect("masked to 7 bits"));
        value >>= 7;
        if value == 0 {
            break;
        }
    }
    for (index, group) in groups.iter().enumerate().rev() {
        out.push(if index == 0 { *group } else { group | 0x80 });
    }
}

/// The contents octets for `arcs`: the first two arcs packed as `40 * X + Y`
/// (X.690 8.19.4), then one subidentifier per remaining arc. A missing
/// second arc counts as zero.
fn oid_contents(arcs: &[u64]) -> Vec<u8> {
    let mut out = Vec::new();
    let Some((&first, rest)) = arcs.split_first() else {
        return out;
    };
    let (second, rest) = match rest.split_first() {
        Some((&second, rest)) => (second, rest),
        None => (0, rest),
    };
    push_subidentifier(&mut out, u128::from(first) * 40 + u128::from(second));
    for &arc in rest {
        push_subidentifier(&mut out, u128::from(arc));
    }
    out
}

/// OBJECT IDENTIFIER from its arcs, minimal DER (X.690 8.19).
///
/// The arcs are packed as given and never labeled, except that no arcs give
/// empty contents (label `asn1.oid.empty`; X.690 8.19.3 requires at least
/// one subidentifier). The first two arcs share one subidentifier, `40 * X +
/// Y` (8.19.4), so arcs that are out of range (a first arc above 2, or a
/// second arc of 40 or more under first arc 0 or 1) and a single arc are
/// byte-identical to an encoding of some other, valid OID: `oid(&[0, 40,
/// 1])` is `oid(&[1, 0, 1])`, and `oid(&[1])` is `oid(&[0, 40])`. The
/// contents are valid BER, so there is nothing to label; use this function
/// to express these cases. A missing second arc counts as zero.
pub fn oid(arcs: &[u64]) -> Node {
    if arcs.is_empty() {
        labeled_primitive(number::OBJECT_IDENTIFIER, Vec::new(), OID_EMPTY)
    } else {
        primitive(number::OBJECT_IDENTIFIER, oid_contents(arcs))
    }
}

/// OBJECT IDENTIFIER with the given contents octets, verbatim and unlabeled.
/// This is how subidentifiers wider than 64 bits and any other malformed
/// contents are produced.
pub fn oid_der(contents: &[u8]) -> Node {
    primitive(number::OBJECT_IDENTIFIER, contents.to_vec())
}

/// An OBJECT IDENTIFIER with a content deviation, applied to the DER
/// encoding of `arcs`.
pub fn oid_with(arcs: &[u64], deviation: OidDeviation) -> Result<Node, DeviationError> {
    let mut node = oid(arcs);
    deviate_oid(&mut node, deviation)?;
    Ok(node)
}

/// Applies a deviation to a primitive universal OBJECT IDENTIFIER node.
pub fn deviate_oid(node: &mut Node, deviation: OidDeviation) -> Result<(), DeviationError> {
    contents_of(node, &[number::OBJECT_IDENTIFIER])?;
    apply_oid(node, deviation)
}

/// Applies a deviation to a primitive OBJECT IDENTIFIER node of any tag
/// class, such as an implicitly tagged one. A universal node must have the
/// OBJECT IDENTIFIER tag.
pub fn deviate_oid_as(node: &mut Node, deviation: OidDeviation) -> Result<(), DeviationError> {
    apply_oid(node, deviation)
}

fn apply_oid(node: &mut Node, deviation: OidDeviation) -> Result<(), DeviationError> {
    let current = contents_as(node, number::OBJECT_IDENTIFIER)?;
    let contents = match deviation {
        OidDeviation::LeadingPadding { subidentifier } => {
            let mut starts = Vec::new();
            let mut at_start = true;
            for (index, octet) in current.iter().enumerate() {
                if at_start {
                    starts.push(index);
                }
                at_start = octet & 0x80 == 0;
            }
            let start = *starts
                .get(subidentifier)
                .ok_or(DeviationError::NotApplicable)?;
            let mut contents = current.to_vec();
            contents.insert(start, 0x80);
            contents
        }
        OidDeviation::UnterminatedLast => {
            let mut contents = current.to_vec();
            let last = contents.last_mut().ok_or(DeviationError::NotApplicable)?;
            if *last & 0x80 != 0 {
                return Err(DeviationError::NotApplicable);
            }
            *last |= 0x80;
            contents
        }
        OidDeviation::Empty => return rewrite_contents(node, Vec::new(), deviation.label()),
    };
    replace_contents(node, contents, deviation.label())
}

/// Clears the `unused` low bits of `octet`.
fn clear_low_bits(octet: u8, unused: u8) -> u8 {
    octet & 0xFFu8.checked_shl(u32::from(unused)).unwrap_or(0)
}

/// BIT STRING of `bytes` whose last octet has `unused` unused bits, in DER
/// form: `unused` is limited to 7 and forced to 0 when `bytes` is empty,
/// and the unused bits are cleared (X.690 8.6.2, 11.2.1). Use
/// [`BitStringDeviation`] for anything else.
pub fn bit_string(bytes: &[u8], unused: u8) -> Node {
    let unused = if bytes.is_empty() { 0 } else { unused.min(7) };
    let mut contents = Vec::with_capacity(bytes.len() + 1);
    contents.push(unused);
    contents.extend_from_slice(bytes);
    if let Some(last) = contents.last_mut().filter(|_| !bytes.is_empty()) {
        *last = clear_low_bits(*last, unused);
    }
    primitive(number::BIT_STRING, contents)
}

/// A BIT STRING with a content deviation, applied to [`bit_string`]`(bytes,
/// unused)`.
pub fn bit_string_with(
    bytes: &[u8],
    unused: u8,
    deviation: BitStringDeviation,
) -> Result<Node, DeviationError> {
    let mut node = bit_string(bytes, unused);
    deviate_bit_string(&mut node, deviation)?;
    Ok(node)
}

/// Applies a deviation to a primitive universal BIT STRING node.
pub fn deviate_bit_string(
    node: &mut Node,
    deviation: BitStringDeviation,
) -> Result<(), DeviationError> {
    contents_of(node, &[number::BIT_STRING])?;
    apply_bit_string(node, deviation)
}

/// Applies a deviation to a primitive BIT STRING node of any tag class, such
/// as an implicitly tagged one. A universal node must have the BIT STRING
/// tag.
pub fn deviate_bit_string_as(
    node: &mut Node,
    deviation: BitStringDeviation,
) -> Result<(), DeviationError> {
    apply_bit_string(node, deviation)
}

fn apply_bit_string(node: &mut Node, deviation: BitStringDeviation) -> Result<(), DeviationError> {
    let current = contents_as(node, number::BIT_STRING)?;
    let (&unused, data) = current.split_first().ok_or(DeviationError::NotApplicable)?;
    match deviation {
        BitStringDeviation::UnusedOverSeven(value) if value > 7 => {
            let mut contents = current.to_vec();
            contents.splice(..1, [value]);
            replace_contents(node, contents, deviation.label())
        }
        BitStringDeviation::NonZeroPadding if (1..=7).contains(&unused) && !data.is_empty() => {
            let mut contents = current.to_vec();
            if let Some(last) = contents.last_mut() {
                let padding = !clear_low_bits(0xFF, unused);
                *last |= padding;
            }
            replace_contents(node, contents, deviation.label())
        }
        BitStringDeviation::UnusedOnEmpty(value) if (1..=7).contains(&value) && data.is_empty() => {
            rewrite_contents(node, vec![value], deviation.label())
        }
        BitStringDeviation::Constructed { max_segment } if unused <= 7 => {
            if data.is_empty() && unused != 0 {
                return Err(DeviationError::NotApplicable);
            }
            let mut segments = bit_string_segments(unused, data, max_segment);
            move_labels_to_last(node, &mut segments);
            segment(node, segments, deviation.label());
            Ok(())
        }
        BitStringDeviation::MissingInitialOctet => {
            rewrite_contents(node, Vec::new(), deviation.label())
        }
        BitStringDeviation::UnusedInNonFinalSegment {
            max_segment,
            unused: first_unused,
        } if unused <= 7 && (1..=7).contains(&first_unused) && data.len() > max_segment.max(1) => {
            let mut segments = bit_string_segments(unused, data, max_segment);
            move_labels_to_last(node, &mut segments);
            if let Some(Body::Primitive(contents)) =
                segments.first_mut().map(|first| &mut first.body)
            {
                if let Some(initial) = contents.first_mut() {
                    *initial = first_unused;
                }
                if let Some(last) = contents.last_mut() {
                    *last = clear_low_bits(*last, first_unused);
                }
            }
            if let Some(first) = segments.first_mut() {
                first.content_labels.push(deviation.label());
            }
            segment(node, segments, BIT_STRING_CONSTRUCTED);
            Ok(())
        }
        _ => Err(DeviationError::NotApplicable),
    }
}

/// The primitive segments of the constructed form of a BIT STRING whose
/// unused-bits octet is `unused`: `data` in chunks of at most
/// `max_segment` octets (at least one), the unused bits in the last.
fn bit_string_segments(unused: u8, data: &[u8], max_segment: usize) -> Vec<Node> {
    let size = max_segment.max(1);
    let count = data.chunks(size).count();
    data.chunks(size)
        .enumerate()
        .map(|(index, chunk)| {
            let last = index + 1 == count;
            let mut contents = vec![if last { unused } else { 0 }];
            contents.extend_from_slice(chunk);
            primitive(number::BIT_STRING, contents)
        })
        .collect()
}

/// Moves the content labels of `node`, which describe the unused bits, to
/// the last of its `segments`.
fn move_labels_to_last(node: &mut Node, segments: &mut [Node]) {
    if let Some(last) = segments.last_mut() {
        last.content_labels = std::mem::take(&mut node.content_labels);
    }
}

#[cfg(test)]
mod tests {
    use super::super::deviation::{der, universal};
    use super::super::node::Body;
    use super::super::path::collect_labels;
    use super::super::tag::Class;
    use super::*;

    #[test]
    fn boolean_is_ff_for_true_and_00_for_false() {
        assert_eq!(der(&boolean(true)), [0x01, 0x01, 0xFF]);
        assert_eq!(der(&boolean(false)), [0x01, 0x01, 0x00]);
        assert!(boolean(true).content_labels.is_empty());
    }

    #[test]
    fn boolean_deviations_change_contents_and_record_labels() {
        let node = boolean_with(true, BooleanDeviation::NonFfTrue(0x01)).unwrap();
        assert_eq!(der(&node), [0x01, 0x01, 0x01]);
        assert_eq!(node.content_labels, [BOOLEAN_NON_FF_TRUE]);
        assert_eq!(BOOLEAN_NON_FF_TRUE.kind, LabelKind::BerNotDer);

        let node = boolean_with(true, BooleanDeviation::Empty).unwrap();
        assert_eq!(der(&node), [0x01, 0x00]);
        assert_eq!(node.content_labels, [BOOLEAN_WRONG_LENGTH]);
        assert_eq!(BOOLEAN_WRONG_LENGTH.kind, LabelKind::InvalidBer);

        let node = boolean_with(false, BooleanDeviation::TwoOctets).unwrap();
        assert_eq!(der(&node), [0x01, 0x02, 0x00, 0x00]);
    }

    #[test]
    fn boolean_non_ff_true_rejects_false_and_der_true_octets() {
        for octet in [0x00, 0xFF] {
            assert_eq!(
                boolean_with(true, BooleanDeviation::NonFfTrue(octet)),
                Err(DeviationError::NotApplicable)
            );
        }
    }

    #[test]
    fn integer_u64_is_minimal_twos_complement() {
        let cases: [(u64, &[u8]); 6] = [
            (0, &[0x02, 0x01, 0x00]),
            (127, &[0x02, 0x01, 0x7F]),
            (128, &[0x02, 0x02, 0x00, 0x80]),
            (256, &[0x02, 0x02, 0x01, 0x00]),
            (0xFFFF, &[0x02, 0x03, 0x00, 0xFF, 0xFF]),
            (
                u64::MAX,
                &[
                    0x02, 0x09, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                ],
            ),
        ];
        for (value, expected) in cases {
            assert_eq!(der(&integer_u64(value)), expected, "{value}");
        }
    }

    #[test]
    fn integer_i64_is_minimal_twos_complement() {
        let cases: [(i64, &[u8]); 7] = [
            (0, &[0x02, 0x01, 0x00]),
            (-1, &[0x02, 0x01, 0xFF]),
            (-128, &[0x02, 0x01, 0x80]),
            (-129, &[0x02, 0x02, 0xFF, 0x7F]),
            (128, &[0x02, 0x02, 0x00, 0x80]),
            (-256, &[0x02, 0x02, 0xFF, 0x00]),
            (i64::MIN, &[0x02, 0x08, 0x80, 0, 0, 0, 0, 0, 0, 0]),
        ];
        for (value, expected) in cases {
            assert_eq!(der(&integer_i64(value)), expected, "{value}");
        }
    }

    #[test]
    fn integer_bytes_strips_redundant_octets_and_treats_empty_as_zero() {
        assert_eq!(der(&integer_bytes(&[0x00, 0x00, 0x7F])), [0x02, 0x01, 0x7F]);
        assert_eq!(der(&integer_bytes(&[0x00, 0x80])), [0x02, 0x02, 0x00, 0x80]);
        assert_eq!(der(&integer_bytes(&[0xFF, 0xFF, 0x80])), [0x02, 0x01, 0x80]);
        assert_eq!(der(&integer_bytes(&[0xFF, 0x7F])), [0x02, 0x02, 0xFF, 0x7F]);
        assert_eq!(der(&integer_bytes(&[0x00, 0x00])), [0x02, 0x01, 0x00]);
        assert_eq!(der(&integer_bytes(&[])), [0x02, 0x01, 0x00]);
    }

    #[test]
    fn integer_deviations_sign_extend_or_empty_the_contents() {
        let node = integer_with(&[0x7F], IntegerDeviation::RedundantLeadingOctet).unwrap();
        assert_eq!(der(&node), [0x02, 0x02, 0x00, 0x7F]);
        assert_eq!(node.content_labels, [INTEGER_REDUNDANT_LEADING]);
        let node = integer_with(&[0x80], IntegerDeviation::RedundantLeadingOctet).unwrap();
        assert_eq!(der(&node), [0x02, 0x02, 0xFF, 0x80]);
        let node = integer_with(&[0x05], IntegerDeviation::Empty).unwrap();
        assert_eq!(der(&node), [0x02, 0x00]);
        assert_eq!(node.content_labels, [INTEGER_EMPTY]);
        assert_eq!(INTEGER_EMPTY.kind, LabelKind::InvalidBer);
    }

    #[test]
    fn redundant_leading_octet_is_not_applicable_to_empty_contents() {
        let mut node = integer_u64(1);
        deviate_integer(&mut node, IntegerDeviation::Empty).unwrap();
        assert_eq!(
            deviate_integer(&mut node, IntegerDeviation::RedundantLeadingOctet),
            Err(DeviationError::NotApplicable)
        );
        assert_eq!(node.content_labels, [INTEGER_EMPTY]);
    }

    #[test]
    fn null_is_empty_and_non_empty_deviation_adds_an_octet() {
        assert_eq!(der(&null()), [0x05, 0x00]);
        let node = null_with(NullDeviation::NonEmpty(0x07)).unwrap();
        assert_eq!(der(&node), [0x05, 0x01, 0x07]);
        assert_eq!(node.content_labels, [NULL_NON_EMPTY]);
    }

    #[test]
    fn oid_matches_the_x690_example() {
        // X.690 8.19.5: {2 999 3} has subidentifiers 1079 and 3.
        assert_eq!(der(&oid(&[2, 999, 3])), [0x06, 0x03, 0x88, 0x37, 0x03]);
    }

    #[test]
    fn oid_encodes_common_arcs_in_minimal_base_128() {
        // 1.2.840.113549.1.1.11
        assert_eq!(
            der(&oid(&[1, 2, 840, 113549, 1, 1, 11])),
            [
                0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B
            ]
        );
        assert_eq!(der(&oid(&[0, 0])), [0x06, 0x01, 0x00]);
        assert!(oid(&[1, 3, 6]).content_labels.is_empty());
    }

    #[test]
    fn oid_handles_arcs_up_to_u64_max() {
        let node = oid(&[2, u64::MAX]);
        // 80 + (2^64 - 1) = 2^64 + 79 needs 65 bits: ten base-128 groups,
        // the top one 2, the bottom one 79.
        assert_eq!(
            der(&node),
            [
                0x06, 0x0A, 0x82, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x4F
            ]
        );
    }

    #[test]
    fn oid_without_arcs_is_labeled_and_other_arc_lists_are_not() {
        let node = oid(&[]);
        assert_eq!(der(&node), [0x06, 0x00]);
        assert_eq!(node.content_labels, [OID_EMPTY]);
        let node = oid(&[1]);
        assert_eq!(der(&node), [0x06, 0x01, 0x28]);
        assert!(node.content_labels.is_empty());
    }

    #[test]
    fn oid_out_of_range_and_single_arcs_alias_other_oids() {
        // 8.19.4: the packed value 40 * X + Y does not tell X.Y apart from
        // an out-of-range pair, so the bytes are valid and nothing is labeled.
        let cases: [(&[u64], &[u64]); 3] = [
            (&[0, 40, 1], &[1, 0, 1]),
            (&[3, 1], &[0, 121]),
            (&[1], &[0, 40]),
        ];
        for (arcs, same_as) in cases {
            let node = oid(arcs);
            assert_eq!(node, oid(same_as));
            assert!(node.content_labels.is_empty());
        }
        assert_eq!(der(&oid(&[0, 40, 1])), [0x06, 0x02, 0x28, 0x01]);
    }

    #[test]
    fn oid_der_is_verbatim_and_unlabeled() {
        let node = oid_der(&[
            0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01,
        ]);
        assert_eq!(der(&node)[..2], [0x06, 0x0C]);
        assert!(node.content_labels.is_empty());
    }

    #[test]
    fn oid_deviations_pad_unterminate_or_empty() {
        let node = oid_with(
            &[2, 999, 3],
            OidDeviation::LeadingPadding { subidentifier: 0 },
        )
        .unwrap();
        assert_eq!(der(&node), [0x06, 0x04, 0x80, 0x88, 0x37, 0x03]);
        assert_eq!(node.content_labels, [OID_LEADING_0X80]);
        let node = oid_with(
            &[2, 999, 3],
            OidDeviation::LeadingPadding { subidentifier: 1 },
        )
        .unwrap();
        assert_eq!(der(&node), [0x06, 0x04, 0x88, 0x37, 0x80, 0x03]);
        let node = oid_with(&[2, 999, 3], OidDeviation::UnterminatedLast).unwrap();
        assert_eq!(der(&node), [0x06, 0x03, 0x88, 0x37, 0x83]);
        assert_eq!(node.content_labels, [OID_UNTERMINATED]);
        let node = oid_with(&[2, 999, 3], OidDeviation::Empty).unwrap();
        assert_eq!(der(&node), [0x06, 0x00]);
        assert_eq!(node.content_labels, [OID_EMPTY]);
    }

    #[test]
    fn oid_deviations_report_when_they_do_not_apply() {
        assert_eq!(
            oid_with(&[1, 3], OidDeviation::LeadingPadding { subidentifier: 1 }),
            Err(DeviationError::NotApplicable)
        );
        let mut node = oid(&[1, 3]);
        deviate_oid(&mut node, OidDeviation::UnterminatedLast).unwrap();
        assert_eq!(
            deviate_oid(&mut node, OidDeviation::UnterminatedLast),
            Err(DeviationError::NotApplicable)
        );
        let mut node = oid_der(&[]);
        assert_eq!(
            deviate_oid(&mut node, OidDeviation::UnterminatedLast),
            Err(DeviationError::NotApplicable)
        );
    }

    #[test]
    fn bit_string_matches_the_x690_example() {
        // X.690 8.6.4.2: '0A3B5F291CD'H, 44 bits, 4 unused.
        let node = bit_string(&[0x0A, 0x3B, 0x5F, 0x29, 0x1C, 0xD0], 4);
        assert_eq!(
            der(&node),
            [0x03, 0x07, 0x04, 0x0A, 0x3B, 0x5F, 0x29, 0x1C, 0xD0]
        );
    }

    #[test]
    fn bit_string_is_normalized_to_der() {
        assert_eq!(der(&bit_string(&[], 0)), [0x03, 0x01, 0x00]);
        assert_eq!(der(&bit_string(&[], 5)), [0x03, 0x01, 0x00]);
        assert_eq!(der(&bit_string(&[0xFF], 3)), [0x03, 0x02, 0x03, 0xF8]);
        assert_eq!(der(&bit_string(&[0xFF], 200)), [0x03, 0x02, 0x07, 0x80]);
        assert!(bit_string(&[0xFF], 200).content_labels.is_empty());
    }

    #[test]
    fn bit_string_deviations_break_the_unused_bits_rules() {
        let node = bit_string_with(&[0xF0], 4, BitStringDeviation::UnusedOverSeven(8)).unwrap();
        assert_eq!(der(&node), [0x03, 0x02, 0x08, 0xF0]);
        assert_eq!(node.content_labels, [BIT_STRING_UNUSED_TOO_LARGE]);
        let node = bit_string_with(&[0xF0], 4, BitStringDeviation::NonZeroPadding).unwrap();
        assert_eq!(der(&node), [0x03, 0x02, 0x04, 0xFF]);
        assert_eq!(node.content_labels, [BIT_STRING_NON_ZERO_PADDING]);
        assert_eq!(BIT_STRING_NON_ZERO_PADDING.kind, LabelKind::BerNotDer);
        let node = bit_string_with(&[], 0, BitStringDeviation::UnusedOnEmpty(3)).unwrap();
        assert_eq!(der(&node), [0x03, 0x01, 0x03]);
        assert_eq!(node.content_labels, [BIT_STRING_UNUSED_ON_EMPTY]);
    }

    #[test]
    fn bit_string_constructed_form_segments_the_data() {
        let node = bit_string_with(
            &[0x01, 0x02, 0x03],
            4,
            BitStringDeviation::Constructed { max_segment: 2 },
        )
        .unwrap();
        // The data octet 0x03 loses its four unused bits first.
        assert_eq!(
            der(&node),
            [
                0x23, 0x09, 0x03, 0x03, 0x00, 0x01, 0x02, 0x03, 0x02, 0x04, 0x00
            ]
        );
        assert_eq!(node.content_labels, [BIT_STRING_CONSTRUCTED]);
        assert_eq!(BIT_STRING_CONSTRUCTED.kind, LabelKind::BerNotDer);
        assert_eq!(node.tag.class, Class::Universal);
    }

    #[test]
    fn missing_initial_octet_empties_the_contents() {
        let mut node = bit_string_with(&[0xF0], 4, BitStringDeviation::NonZeroPadding).unwrap();
        deviate_bit_string(&mut node, BitStringDeviation::MissingInitialOctet).unwrap();
        assert_eq!(der(&node), [0x03, 0x00]);
        assert_eq!(node.content_labels, [BIT_STRING_MISSING_INITIAL_OCTET]);
        assert_eq!(
            deviate_bit_string(&mut node, BitStringDeviation::MissingInitialOctet),
            Err(DeviationError::NotApplicable)
        );
    }

    #[test]
    fn unused_bits_in_a_non_final_segment_are_labeled_on_that_segment() {
        let node = bit_string_with(
            &[0xFF, 0x02, 0x03],
            4,
            BitStringDeviation::UnusedInNonFinalSegment {
                max_segment: 1,
                unused: 3,
            },
        )
        .unwrap();
        // The first segment claims three unused bits, which are cleared.
        assert_eq!(
            der(&node),
            [
                0x23, 0x0C, 0x03, 0x02, 0x03, 0xF8, 0x03, 0x02, 0x00, 0x02, 0x03, 0x02, 0x04, 0x00
            ]
        );
        assert_eq!(node.content_labels, [BIT_STRING_CONSTRUCTED]);
        let Body::Constructed(segments) = &node.body else {
            panic!("constructed");
        };
        assert_eq!(segments[0].content_labels, [BIT_STRING_UNUSED_IN_NON_FINAL]);
        assert!(segments[1].content_labels.is_empty());
        for (data, deviation) in [
            (
                &[0x01][..],
                BitStringDeviation::UnusedInNonFinalSegment {
                    max_segment: 1,
                    unused: 3,
                },
            ),
            (
                &[0x01, 0x02][..],
                BitStringDeviation::UnusedInNonFinalSegment {
                    max_segment: 1,
                    unused: 0,
                },
            ),
            (
                &[0x01, 0x02][..],
                BitStringDeviation::UnusedInNonFinalSegment {
                    max_segment: 1,
                    unused: 8,
                },
            ),
        ] {
            assert_eq!(
                bit_string_with(data, 0, deviation),
                Err(DeviationError::NotApplicable),
                "{data:?} {deviation:?}"
            );
        }
    }

    #[test]
    fn segmenting_moves_padding_label_to_the_last_segment() {
        let mut node = bit_string(&[0xAA, 0xF0], 4);
        deviate_bit_string(&mut node, BitStringDeviation::NonZeroPadding).unwrap();
        deviate_bit_string(
            &mut node,
            BitStringDeviation::Constructed { max_segment: 1 },
        )
        .unwrap();
        assert_eq!(node.content_labels, [BIT_STRING_CONSTRUCTED]);
        let Body::Constructed(segments) = &node.body else {
            panic!("constructed");
        };
        assert!(segments[0].content_labels.is_empty());
        assert_eq!(segments[1].content_labels, [BIT_STRING_NON_ZERO_PADDING]);
        assert_eq!(
            deviate_bit_string(&mut node, BitStringDeviation::NonZeroPadding),
            Err(DeviationError::WrongType)
        );
    }

    const ALL_BIT_STRING_DEVIATIONS: [BitStringDeviation; 5] = [
        BitStringDeviation::UnusedOverSeven(9),
        BitStringDeviation::NonZeroPadding,
        BitStringDeviation::UnusedOnEmpty(1),
        BitStringDeviation::Constructed { max_segment: 1 },
        BitStringDeviation::UnusedOverSeven(7),
    ];

    #[test]
    fn bit_string_deviations_report_when_they_do_not_apply() {
        for deviation in [
            BitStringDeviation::UnusedOverSeven(7),
            BitStringDeviation::NonZeroPadding,
            BitStringDeviation::UnusedOnEmpty(1),
            BitStringDeviation::UnusedOnEmpty(8),
        ] {
            let mut node = bit_string(&[0xAA], 0);
            let before = node.clone();
            assert_eq!(
                deviate_bit_string(&mut node, deviation),
                Err(DeviationError::NotApplicable),
                "{deviation:?}"
            );
            assert_eq!(node, before);
        }
        let mut node = bit_string_with(&[], 0, BitStringDeviation::UnusedOnEmpty(2)).unwrap();
        assert_eq!(
            deviate_bit_string(
                &mut node,
                BitStringDeviation::Constructed { max_segment: 1 }
            ),
            Err(DeviationError::NotApplicable)
        );
    }

    #[test]
    fn bit_string_deviations_do_not_apply_to_malformed_contents() {
        let cases: [(&[u8], &[BitStringDeviation]); 3] = [
            (&[], &ALL_BIT_STRING_DEVIATIONS),
            (&[0x09, 0xFF], &ALL_BIT_STRING_DEVIATIONS),
            (
                &[0x03],
                &[
                    BitStringDeviation::UnusedOverSeven(7),
                    BitStringDeviation::NonZeroPadding,
                    BitStringDeviation::Constructed { max_segment: 1 },
                ],
            ),
        ];
        for (contents, deviations) in cases {
            for &deviation in deviations {
                let mut node = oid_der(contents);
                node.tag.number = number::BIT_STRING;
                let before = node.clone();
                assert_eq!(
                    deviate_bit_string(&mut node, deviation),
                    Err(DeviationError::NotApplicable),
                    "{contents:?} {deviation:?}"
                );
                assert_eq!(node, before);
            }
        }
    }

    #[test]
    fn bit_string_deviations_reject_several_wrong_node_types() {
        let wrong = [
            integer_u64(1),
            boolean(true),
            null(),
            oid(&[1, 3]),
            Node::new(
                universal(number::BIT_STRING, true),
                Body::Constructed(vec![]),
            ),
            Node::new(universal(number::BIT_STRING, false), Body::Raw(vec![0x00])),
        ];
        for original in wrong {
            for deviation in ALL_BIT_STRING_DEVIATIONS {
                let mut node = original.clone();
                assert_eq!(
                    deviate_bit_string(&mut node, deviation),
                    Err(DeviationError::WrongType)
                );
                assert_eq!(
                    deviate_bit_string_as(&mut node, deviation),
                    Err(DeviationError::WrongType)
                );
                assert_eq!(node, original);
            }
        }
    }

    #[test]
    fn deviations_reject_nodes_of_the_wrong_type() {
        let mut other = integer_u64(1);
        let before = other.clone();
        assert_eq!(
            deviate_boolean(&mut other, BooleanDeviation::Empty),
            Err(DeviationError::WrongType)
        );
        assert_eq!(
            deviate_null(&mut other, NullDeviation::NonEmpty(0)),
            Err(DeviationError::WrongType)
        );
        assert_eq!(
            deviate_oid(&mut other, OidDeviation::Empty),
            Err(DeviationError::WrongType)
        );
        assert_eq!(
            deviate_bit_string(&mut other, BitStringDeviation::NonZeroPadding),
            Err(DeviationError::WrongType)
        );
        assert_eq!(other, before);

        let mut context_tagged = boolean(true);
        context_tagged.tag.class = Class::ContextSpecific;
        assert_eq!(
            deviate_boolean(&mut context_tagged, BooleanDeviation::Empty),
            Err(DeviationError::WrongType)
        );
        let mut constructed = Node::new(boolean(true).tag, Body::Constructed(Vec::new()));
        assert_eq!(
            deviate_boolean(&mut constructed, BooleanDeviation::Empty),
            Err(DeviationError::WrongType)
        );
        let mut raw = Node::new(boolean(true).tag, Body::Raw(vec![0xFF]));
        assert_eq!(
            deviate_boolean(&mut raw, BooleanDeviation::Empty),
            Err(DeviationError::WrongType)
        );
    }

    fn retagged(mut node: Node, class: Class, number: u32) -> Node {
        node.tag.class = class;
        node.tag.number = number;
        node
    }

    #[test]
    fn as_functions_accept_nodes_of_any_non_universal_class() {
        for (class, identifier) in [
            (Class::ContextSpecific, 0x81),
            (Class::Application, 0x41),
            (Class::Private, 0xC1),
        ] {
            let mut node = retagged(boolean(true), class, 1);
            assert_eq!(
                deviate_boolean(&mut node, BooleanDeviation::NonFfTrue(1)),
                Err(DeviationError::WrongType)
            );
            deviate_boolean_as(&mut node, BooleanDeviation::NonFfTrue(1)).unwrap();
            assert_eq!(der(&node), [identifier, 0x01, 0x01]);
        }
        let mut node = retagged(integer_u64(5), Class::ContextSpecific, 0);
        assert_eq!(
            deviate_integer(&mut node, IntegerDeviation::RedundantLeadingOctet),
            Err(DeviationError::WrongType)
        );
        deviate_integer_as(&mut node, IntegerDeviation::RedundantLeadingOctet).unwrap();
        assert_eq!(der(&node), [0x80, 0x02, 0x00, 0x05]);
        assert_eq!(node.content_labels, [INTEGER_REDUNDANT_LEADING]);

        let mut node = retagged(null(), Class::Application, 7);
        deviate_null_as(&mut node, NullDeviation::NonEmpty(1)).unwrap();
        assert_eq!(der(&node), [0x47, 0x01, 0x01]);
        let mut node = retagged(oid(&[1, 3]), Class::Private, 2);
        deviate_oid_as(&mut node, OidDeviation::UnterminatedLast).unwrap();
        assert_eq!(der(&node), [0xC2, 0x01, 0xAB]);
        let mut node = retagged(bit_string(&[0xF0], 4), Class::ContextSpecific, 3);
        deviate_bit_string_as(&mut node, BitStringDeviation::NonZeroPadding).unwrap();
        assert_eq!(der(&node), [0x83, 0x02, 0x04, 0xFF]);
    }

    #[test]
    fn as_functions_still_check_the_universal_tag_and_the_form() {
        let mut other = integer_u64(1);
        let before = other.clone();
        assert_eq!(
            deviate_boolean_as(&mut other, BooleanDeviation::Empty),
            Err(DeviationError::WrongType)
        );
        assert_eq!(
            deviate_null_as(&mut other, NullDeviation::NonEmpty(0)),
            Err(DeviationError::WrongType)
        );
        assert_eq!(
            deviate_oid_as(&mut other, OidDeviation::Empty),
            Err(DeviationError::WrongType)
        );
        assert_eq!(
            deviate_integer_as(&mut boolean(true), IntegerDeviation::Empty),
            Err(DeviationError::WrongType)
        );
        assert_eq!(other, before);

        let mut constructed = Node::new(
            retagged(boolean(true), Class::ContextSpecific, 1).tag,
            Body::Constructed(Vec::new()),
        );
        let before = constructed.clone();
        assert_eq!(
            deviate_boolean_as(&mut constructed, BooleanDeviation::Empty),
            Err(DeviationError::WrongType)
        );
        assert_eq!(constructed, before);
        let mut raw = Node::new(
            retagged(boolean(true), Class::ContextSpecific, 1).tag,
            Body::Raw(vec![0xFF]),
        );
        assert_eq!(
            deviate_boolean_as(&mut raw, BooleanDeviation::Empty),
            Err(DeviationError::WrongType)
        );
    }

    #[test]
    fn deviations_that_change_nothing_are_not_applicable_and_record_nothing() {
        let mut node = boolean_with(true, BooleanDeviation::NonFfTrue(1)).unwrap();
        let before = node.clone();
        assert_eq!(
            deviate_boolean(&mut node, BooleanDeviation::NonFfTrue(1)),
            Err(DeviationError::NotApplicable)
        );
        assert_eq!(node, before);
        let mut node = boolean_with(true, BooleanDeviation::Empty).unwrap();
        let before = node.clone();
        assert_eq!(
            deviate_boolean(&mut node, BooleanDeviation::Empty),
            Err(DeviationError::NotApplicable)
        );
        assert_eq!(node, before);
        let mut node = boolean_with(true, BooleanDeviation::TwoOctets).unwrap();
        assert_eq!(
            deviate_boolean(&mut node, BooleanDeviation::TwoOctets),
            Err(DeviationError::NotApplicable)
        );

        let mut node = integer_with(&[1], IntegerDeviation::Empty).unwrap();
        assert_eq!(
            deviate_integer(&mut node, IntegerDeviation::Empty),
            Err(DeviationError::NotApplicable)
        );
        assert_eq!(node.content_labels, [INTEGER_EMPTY]);
        let mut node = oid_with(&[1, 3], OidDeviation::Empty).unwrap();
        assert_eq!(
            deviate_oid(&mut node, OidDeviation::Empty),
            Err(DeviationError::NotApplicable)
        );
        assert_eq!(node.content_labels, [OID_EMPTY]);
        let mut node = null_with(NullDeviation::NonEmpty(2)).unwrap();
        assert_eq!(
            deviate_null(&mut node, NullDeviation::NonEmpty(2)),
            Err(DeviationError::NotApplicable)
        );
        assert_eq!(node.content_labels, [NULL_NON_EMPTY]);

        let mut node = bit_string_with(&[0xF0], 4, BitStringDeviation::NonZeroPadding).unwrap();
        assert_eq!(
            deviate_bit_string(&mut node, BitStringDeviation::NonZeroPadding),
            Err(DeviationError::NotApplicable)
        );
        assert_eq!(node.content_labels, [BIT_STRING_NON_ZERO_PADDING]);
        let mut node = bit_string_with(&[0xF0], 4, BitStringDeviation::UnusedOverSeven(9)).unwrap();
        assert_eq!(
            deviate_bit_string(&mut node, BitStringDeviation::UnusedOverSeven(9)),
            Err(DeviationError::NotApplicable)
        );
        deviate_bit_string(&mut node, BitStringDeviation::UnusedOverSeven(10)).unwrap();
        assert_eq!(der(&node), [0x03, 0x02, 0x0A, 0xF0]);
        let mut node = bit_string_with(&[], 0, BitStringDeviation::UnusedOnEmpty(3)).unwrap();
        assert_eq!(
            deviate_bit_string(&mut node, BitStringDeviation::UnusedOnEmpty(3)),
            Err(DeviationError::NotApplicable)
        );
    }

    #[test]
    fn whole_content_rewrites_replace_earlier_content_labels() {
        let mut node = integer_with(&[0x05], IntegerDeviation::RedundantLeadingOctet).unwrap();
        assert_eq!(node.content_labels, [INTEGER_REDUNDANT_LEADING]);
        deviate_integer(&mut node, IntegerDeviation::Empty).unwrap();
        assert_eq!(node.content_labels, [INTEGER_EMPTY]);

        let mut node = oid_with(&[2, 999], OidDeviation::UnterminatedLast).unwrap();
        deviate_oid(&mut node, OidDeviation::Empty).unwrap();
        assert_eq!(node.content_labels, [OID_EMPTY]);

        let mut node = boolean_with(true, BooleanDeviation::NonFfTrue(1)).unwrap();
        deviate_boolean(&mut node, BooleanDeviation::Empty).unwrap();
        assert_eq!(node.content_labels, [BOOLEAN_WRONG_LENGTH]);

        let mut node = null_with(NullDeviation::NonEmpty(1)).unwrap();
        deviate_null(&mut node, NullDeviation::NonEmpty(2)).unwrap();
        assert_eq!(node.content_labels, [NULL_NON_EMPTY]);

        let mut node = bit_string(&[], 0);
        deviate_bit_string(&mut node, BitStringDeviation::UnusedOnEmpty(1)).unwrap();
        deviate_bit_string(&mut node, BitStringDeviation::UnusedOnEmpty(2)).unwrap();
        assert_eq!(node.content_labels, [BIT_STRING_UNUSED_ON_EMPTY]);
    }

    #[test]
    fn non_ff_true_on_a_false_boolean_yields_true() {
        let node = boolean_with(false, BooleanDeviation::NonFfTrue(0x01)).unwrap();
        assert_eq!(der(&node), [0x01, 0x01, 0x01]);
    }

    #[test]
    fn collect_labels_lists_content_labels_at_their_paths() {
        let mut root = Node::new(
            universal(16, true),
            Body::Constructed(vec![
                boolean(true),
                boolean_with(true, BooleanDeviation::NonFfTrue(1)).unwrap(),
            ]),
        );
        let labels = collect_labels(&root);
        assert_eq!(labels.len(), 1);
        assert_eq!(labels[0].0.0, [1]);
        assert_eq!(labels[0].1, BOOLEAN_NON_FF_TRUE);
        if let Body::Constructed(children) = &mut root.body {
            deviate_boolean(&mut children[0], BooleanDeviation::Empty).unwrap();
        }
        let ids: Vec<_> = collect_labels(&root)
            .into_iter()
            .map(|(p, l)| (p.0, l.id))
            .collect();
        assert_eq!(
            ids,
            [
                (vec![0], "asn1.boolean.wrong-length"),
                (vec![1], "asn1.boolean.non-ff-true")
            ]
        );
    }
}
