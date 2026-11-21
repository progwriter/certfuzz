// SPDX-License-Identifier: Apache-2.0
//! The framing description of a node (X.690 8.1.2, 8.1.3, 8.1.5).

use super::length::LengthForm;
use super::tag::{Tag, TagForm, identifier_len, write_identifier};

/// Where the constructed bit of the identifier octet comes from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ConstructedBit {
    /// [`Tag::constructed`].
    #[default]
    FromTag,
    /// Forced to one regardless of the body.
    Set,
    /// Forced to zero regardless of the body.
    Clear,
}

/// Order in which a constructed node's children are emitted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Order {
    /// DER sorting. [`Node::set_kind`](super::Node::set_kind) chooses the
    /// rule: SET components by tag, SET OF elements by encoding.
    /// [`SetKind::Plain`](super::SetKind::Plain) is never sorted.
    #[default]
    Der,
    /// Children in the order given.
    AsGiven,
}

/// Framing of one node. `Encoding::default()` is DER.
///
/// Every value is encodable; nothing here is validated or repaired.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Encoding {
    /// Tag number form.
    pub tag_form: TagForm,
    /// Length form.
    pub length: LengthForm,
    /// Source of the constructed bit.
    pub constructed_bit: ConstructedBit,
    /// Child order (constructed nodes only).
    pub order: Order,
}

impl Encoding {
    /// The constructed bit that [`Self::write_identifier`] emits for `tag`.
    pub fn resolved_constructed_bit(&self, tag: &Tag) -> bool {
        match self.constructed_bit {
            ConstructedBit::FromTag => tag.constructed,
            ConstructedBit::Set => true,
            ConstructedBit::Clear => false,
        }
    }

    /// Number of identifier octets for `tag`.
    pub fn identifier_len(&self, tag: &Tag) -> usize {
        identifier_len(tag, self.tag_form)
    }

    /// Appends the identifier octets for `tag`.
    pub fn write_identifier(&self, tag: &Tag, out: &mut Vec<u8>) {
        write_identifier(tag, self.tag_form, self.resolved_constructed_bit(tag), out);
    }

    /// Number of length octets for contents of `contents_len` octets.
    pub fn length_len(&self, contents_len: u64) -> usize {
        self.length.len(contents_len)
    }

    /// Appends the length octets for contents of `contents_len` octets.
    pub fn write_length(&self, contents_len: u64, out: &mut Vec<u8>) {
        self.length.write(contents_len, out);
    }

    /// Number of end-of-contents octets that follow the contents.
    pub fn trailer_len(&self) -> usize {
        self.length.trailer_len()
    }

    /// Appends the end-of-contents octets, if any.
    pub fn write_trailer(&self, out: &mut Vec<u8>) {
        self.length.write_trailer(out);
    }
}

#[cfg(test)]
mod tests {
    use super::super::tag::Class;
    use super::*;

    fn tag(class: Class, constructed: bool, number: u32) -> Tag {
        Tag {
            class,
            constructed,
            number,
        }
    }

    fn id(enc: &Encoding, t: &Tag) -> Vec<u8> {
        let mut out = Vec::new();
        enc.write_identifier(t, &mut out);
        assert_eq!(out.len(), enc.identifier_len(t));
        out
    }

    fn len(form: LengthForm, contents_len: u64) -> Vec<u8> {
        let enc = Encoding {
            length: form,
            ..Encoding::default()
        };
        let mut out = Vec::new();
        enc.write_length(contents_len, &mut out);
        assert_eq!(out.len(), enc.length_len(contents_len));
        out
    }

    fn high(padding: u8) -> Encoding {
        Encoding {
            tag_form: TagForm::HighForm { padding },
            ..Encoding::default()
        }
    }

    #[test]
    fn default_encoding_is_der() {
        let enc = Encoding::default();
        assert_eq!(enc.tag_form, TagForm::Minimal);
        assert_eq!(enc.length, LengthForm::Minimal);
        assert_eq!(enc.constructed_bit, ConstructedBit::FromTag);
        assert_eq!(enc.order, Order::Der);
    }

    #[test]
    fn identifier_encodes_every_class() {
        let enc = Encoding::default();
        assert_eq!(id(&enc, &tag(Class::Universal, false, 2)), [0x02]);
        assert_eq!(id(&enc, &tag(Class::Universal, true, 16)), [0x30]);
        assert_eq!(id(&enc, &tag(Class::Application, false, 1)), [0x41]);
        assert_eq!(id(&enc, &tag(Class::ContextSpecific, true, 0)), [0xA0]);
        assert_eq!(id(&enc, &tag(Class::ContextSpecific, false, 2)), [0x82]);
        assert_eq!(id(&enc, &tag(Class::Private, true, 5)), [0xE5]);
    }

    #[test]
    fn identifier_encodes_tag_numbers_at_boundaries() {
        let enc = Encoding::default();
        let u = |n| id(&enc, &tag(Class::Universal, false, n));
        assert_eq!(u(0), [0x00]);
        assert_eq!(u(30), [0x1E]);
        assert_eq!(u(31), [0x1F, 0x1F]);
        assert_eq!(u(127), [0x1F, 0x7F]);
        assert_eq!(u(128), [0x1F, 0x81, 0x00]);
        assert_eq!(u(16383), [0x1F, 0xFF, 0x7F]);
        assert_eq!(u(16384), [0x1F, 0x81, 0x80, 0x00]);
        assert_eq!(u(u32::MAX), [0x1F, 0x8F, 0xFF, 0xFF, 0xFF, 0x7F]);
    }

    #[test]
    fn identifier_high_number_keeps_class_and_constructed_bits() {
        let enc = Encoding::default();
        assert_eq!(
            id(&enc, &tag(Class::ContextSpecific, true, 31)),
            [0xBF, 0x1F]
        );
        assert_eq!(id(&enc, &tag(Class::Private, false, 31)), [0xDF, 0x1F]);
        assert_eq!(id(&enc, &tag(Class::Application, true, 31)), [0x7F, 0x1F]);
    }

    #[test]
    fn high_form_encodes_low_numbers_in_one_group() {
        let u = |n| tag(Class::Universal, false, n);
        assert_eq!(id(&high(0), &u(5)), [0x1F, 0x05]);
        assert_eq!(id(&high(0), &u(0)), [0x1F, 0x00]);
        assert_eq!(id(&high(0), &u(30)), [0x1F, 0x1E]);
        assert_eq!(
            id(&high(0), &tag(Class::ContextSpecific, true, 3)),
            [0xBF, 0x03]
        );
    }

    #[test]
    fn high_form_padding_prepends_0x80_octets() {
        let u = |n| tag(Class::Universal, false, n);
        assert_eq!(id(&high(2), &u(5)), [0x1F, 0x80, 0x80, 0x05]);
        assert_eq!(id(&high(1), &u(31)), [0x1F, 0x80, 0x1F]);
        assert_eq!(id(&high(1), &u(128)), [0x1F, 0x80, 0x81, 0x00]);
        assert_eq!(
            id(&high(1), &tag(Class::ContextSpecific, true, 3)),
            [0xBF, 0x80, 0x03]
        );
        let long = id(&high(255), &u(5));
        assert_eq!(long.len(), 257);
        assert_eq!(long[0], 0x1F);
        assert!(long[1..256].iter().all(|b| *b == 0x80));
        assert_eq!(long[256], 0x05);
    }

    #[test]
    fn constructed_bit_override_changes_only_bit_6() {
        let prim = tag(Class::Universal, false, 2);
        let cons = tag(Class::Universal, true, 16);
        let with = |constructed_bit| Encoding {
            constructed_bit,
            ..Encoding::default()
        };
        assert_eq!(id(&with(ConstructedBit::FromTag), &prim), [0x02]);
        assert_eq!(id(&with(ConstructedBit::FromTag), &cons), [0x30]);
        assert_eq!(id(&with(ConstructedBit::Set), &prim), [0x22]);
        assert_eq!(id(&with(ConstructedBit::Set), &cons), [0x30]);
        assert_eq!(id(&with(ConstructedBit::Clear), &prim), [0x02]);
        assert_eq!(id(&with(ConstructedBit::Clear), &cons), [0x10]);
        let long_prim = tag(Class::ContextSpecific, false, 31);
        assert_eq!(id(&with(ConstructedBit::Set), &long_prim), [0xBF, 0x1F]);
    }

    #[test]
    fn minimal_lengths_encode_at_boundaries() {
        let m = |n| len(LengthForm::Minimal, n);
        assert_eq!(m(0), [0x00]);
        assert_eq!(m(127), [0x7F]);
        assert_eq!(m(128), [0x81, 0x80]);
        assert_eq!(m(255), [0x81, 0xFF]);
        assert_eq!(m(256), [0x82, 0x01, 0x00]);
        assert_eq!(m(65535), [0x82, 0xFF, 0xFF]);
        assert_eq!(m(65536), [0x83, 0x01, 0x00, 0x00]);
        assert_eq!(
            m(u64::from(u32::MAX) + 1),
            [0x85, 0x01, 0x00, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            m(u64::MAX),
            [0x88, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]
        );
    }

    #[test]
    fn long_length_is_padded_with_leading_zeros() {
        let l = |octets, n| len(LengthForm::Long { octets }, n);
        assert_eq!(l(0, 5), [0x81, 0x05]);
        assert_eq!(l(0, 0), [0x81, 0x00]);
        assert_eq!(l(1, 5), [0x81, 0x05]);
        assert_eq!(l(2, 5), [0x82, 0x00, 0x05]);
        assert_eq!(l(1, 128), [0x81, 0x80]);
        assert_eq!(l(1, 256), [0x82, 0x01, 0x00]);
        assert_eq!(l(2, 65536), [0x83, 0x01, 0x00, 0x00]);
        assert_eq!(l(8, 5), [0x88, 0, 0, 0, 0, 0, 0, 0, 0x05]);
        assert_eq!(l(9, 5), [0x89, 0, 0, 0, 0, 0, 0, 0, 0, 0x05]);
        assert_eq!(l(0, u64::MAX), len(LengthForm::Minimal, u64::MAX));
    }

    #[test]
    fn long_length_is_clamped_to_127_octets() {
        for octets in [126u8, 127, 128, 200, 255] {
            let out = len(LengthForm::Long { octets }, 5);
            let expected = usize::from(octets.min(127));
            assert_eq!(out.len(), 1 + expected, "octets {octets}");
            assert_eq!(out[0], 0x80 | octets.min(127));
            assert!(out[1..out.len() - 1].iter().all(|b| *b == 0));
            assert_eq!(out[out.len() - 1], 0x05);
        }
        assert_eq!(len(LengthForm::Long { octets: 127 }, 5)[0], 0xFF);
        assert_eq!(len(LengthForm::Long { octets: 126 }, 5)[0], 0xFE);
        assert_eq!(
            len(LengthForm::Long { octets: 255 }, 5),
            len(LengthForm::Long { octets: 127 }, 5)
        );
    }

    #[test]
    fn indefinite_length_emits_end_of_contents_only_when_asked() {
        for n in [0, 5, u64::MAX] {
            assert_eq!(len(LengthForm::Indefinite { eoc: true }, n), [0x80]);
            assert_eq!(len(LengthForm::Indefinite { eoc: false }, n), [0x80]);
        }
        let with = |eoc| Encoding {
            length: LengthForm::Indefinite { eoc },
            ..Encoding::default()
        };
        let mut out = Vec::new();
        with(true).write_trailer(&mut out);
        assert_eq!(out, [0x00, 0x00]);
        assert_eq!(with(true).trailer_len(), 2);
        out.clear();
        with(false).write_trailer(&mut out);
        assert!(out.is_empty());
        assert_eq!(with(false).trailer_len(), 0);
    }

    #[test]
    fn definite_lengths_emit_no_end_of_contents() {
        for length in [
            LengthForm::Minimal,
            LengthForm::Long { octets: 3 },
            LengthForm::Declared(4),
        ] {
            let enc = Encoding {
                length,
                ..Encoding::default()
            };
            let mut out = Vec::new();
            enc.write_trailer(&mut out);
            assert!(out.is_empty());
            assert_eq!(enc.trailer_len(), 0);
        }
    }

    #[test]
    fn declared_length_ignores_actual_contents() {
        assert_eq!(len(LengthForm::Declared(5), 100), [0x05]);
        assert_eq!(len(LengthForm::Declared(0), 100), [0x00]);
        assert_eq!(len(LengthForm::Declared(127), 0), [0x7F]);
        assert_eq!(len(LengthForm::Declared(200), 3), [0x81, 0xC8]);
        assert_eq!(len(LengthForm::Declared(256), 3), [0x82, 0x01, 0x00]);
        assert_eq!(
            len(LengthForm::Declared(u64::MAX), 3),
            len(LengthForm::Minimal, u64::MAX)
        );
    }
}
