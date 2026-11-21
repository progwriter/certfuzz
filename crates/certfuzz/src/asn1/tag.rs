// SPDX-License-Identifier: Apache-2.0
//! Tags and identifier-octet encoding (X.690 8.1.2).

/// Tag class: who defined the tag number (X.690 Table 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Class {
    /// Standard types (INTEGER = 2, SEQUENCE = 16, ...).
    Universal,
    /// Application-defined.
    Application,
    /// Numbered fields inside one structure.
    ContextSpecific,
    /// Privately defined.
    Private,
}

impl Class {
    /// The class in bits 8 and 7 of the leading identifier octet.
    pub(super) const fn bits(self) -> u8 {
        match self {
            Class::Universal => 0x00,
            Class::Application => 0x40,
            Class::ContextSpecific => 0x80,
            Class::Private => 0xC0,
        }
    }
}

/// An ASN.1 tag plus the constructed flag of its identifier octet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Tag {
    /// Tag class.
    pub class: Class,
    /// Constructed bit used when the encoding says [`ConstructedBit::FromTag`].
    ///
    /// [`ConstructedBit::FromTag`]: super::ConstructedBit::FromTag
    pub constructed: bool,
    /// Tag number.
    pub number: u32,
}

/// How the tag number is written in the identifier octets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum TagForm {
    /// Low form for numbers 0..=30, high form otherwise (DER).
    #[default]
    Minimal,
    /// High form even for numbers below 31, preceded by `padding` octets
    /// of `0x80` (leading zero groups) after the `0x1F` marker.
    HighForm {
        /// Number of leading `0x80` octets.
        padding: u8,
    },
}

/// Number of base-128 groups needed for `number` (at least one).
fn group_count(number: u32) -> u32 {
    (u32::BITS - number.leading_zeros()).div_ceil(7).max(1)
}

/// Low seven bits of `value` as an octet.
fn low7(value: u32) -> u8 {
    (value & 0x7F).to_be_bytes()[3]
}

/// Number of identifier octets for `tag` in `form`.
pub(super) fn identifier_len(tag: &Tag, form: TagForm) -> usize {
    match form {
        TagForm::Minimal if tag.number < 31 => 1,
        TagForm::Minimal => 1 + group_len(tag.number),
        TagForm::HighForm { padding } => 1 + usize::from(padding) + group_len(tag.number),
    }
}

fn group_len(number: u32) -> usize {
    usize::try_from(group_count(number)).unwrap_or(5)
}

/// Appends the identifier octets for `tag` in `form`; `constructed` is the
/// already resolved constructed bit.
pub(super) fn write_identifier(tag: &Tag, form: TagForm, constructed: bool, out: &mut Vec<u8>) {
    let lead = tag.class.bits() | if constructed { 0x20 } else { 0x00 };
    let high = match form {
        TagForm::Minimal if tag.number < 31 => {
            out.push(lead | low7(tag.number));
            return;
        }
        TagForm::Minimal => 0,
        TagForm::HighForm { padding } => usize::from(padding),
    };
    out.push(lead | 0x1F);
    out.extend(std::iter::repeat_n(0x80, high));
    let groups = group_count(tag.number);
    for i in (0..groups).rev() {
        let group = low7(tag.number >> (7 * i));
        out.push(if i == 0 { group } else { group | 0x80 });
    }
}
