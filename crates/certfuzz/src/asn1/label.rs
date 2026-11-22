// SPDX-License-Identifier: Apache-2.0
//! Deviation labels and the framing labels an [`Encoding`] implies.
//!
//! Each [`Label`] is [`Visibility::Bytes`] (the emitted bytes of a node of
//! visible universal type determine it, so the reader reports it) or
//! [`Visibility::Schema`] (the bytes do not decide it: it depends on intent
//! or schema, as when a SEQUENCE with a primitive body and the constructed
//! bit set emits `30 02 05 00`, valid DER on its face, or on an extent the
//! reader cannot reproduce from the bytes, as with a lying length).
//!
//! Clauses are Duvet targets into ITU-T X.690 and X.680 (02/2021) and were
//! checked against their text; see [`Label::clause`].

use super::encoding::Encoding;
use super::length::LengthForm;
use super::tag::{Tag, TagForm};

/// What a deviation leaves valid: BER, nothing the model can represent, or
/// DER (with a rule above the encoding broken).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LabelKind {
    /// Valid BER that DER forbids.
    BerNotDer,
    /// Not valid BER either.
    InvalidBer,
    /// Outside the model, no encoding rule broken: the bytes may be valid
    /// DER but the model cannot represent them (a tag number beyond
    /// `u32`). Checks for DER conformance must ignore these labels.
    Unrepresentable,
    /// Valid DER: no encoding rule is broken, a rule above the encoding is
    /// (a profile's, as in `pki`). Checks for DER conformance must ignore
    /// these labels, and the reader never reports one.
    ValidDer,
}

/// Whether a reader can tell a label applies from the bytes alone.
///
/// A built tree is compared with what the reader finds in its emitted
/// bytes, so the split decides which labels that comparison may demand.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Visibility {
    /// The bytes of a node whose universal type is visible determine the
    /// label: the reader reports it there, and a built tree whose node
    /// carries it must be read back with it. Content labels, framing
    /// labels that follow from the identifier and length octets, and the
    /// `asn1.reader.*` labels (which exist only as reader facts) are
    /// `Bytes`.
    Bytes,
    /// The bytes do not decide the label: it depends on intent or on the
    /// schema (several different trees emit the same bytes), or on an
    /// extent that the reader cannot reproduce (it frames a lying length
    /// as another node). The reader may still report it where it happens
    /// to be visible (`asn1.constructed-bit.mismatch` on a node it frames
    /// against the bit, say), and checkers confirm it where they know the
    /// schema, but a reader that lacks it has not failed.
    Schema,
}

/// A named deviation from DER and the rule it breaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Label {
    /// Stable identifier, e.g. `asn1.length.non-minimal`.
    pub id: &'static str,
    /// The violated clauses as Duvet targets, e.g.
    /// `.duvet/specifications/itu/x690.md#10-1` for X.690 10.1 (the ITU-T
    /// texts are cited by the converted file and the clause number with `.`
    /// replaced by `-`; an RFC by its URL and section, as in
    /// `https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.2`). Empty for
    /// [`LabelKind::Unrepresentable`], where no rule is broken. Each target
    /// has a `type=test` annotation, quoting the rule, somewhere under
    /// `crates/` (by convention in the code that produces the label), which
    /// `cargo xtask duvet` checks.
    pub clause: &'static [&'static str],
    /// What the result still is: BER, DER, or outside the model.
    pub kind: LabelKind,
    /// Whether the bytes alone decide the label.
    pub visibility: Visibility,
}

/// Facts about a node that decide which framing labels apply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameContext {
    /// The node's tag.
    pub tag: Tag,
    /// Whether the body is constructed (children) rather than primitive.
    pub body_constructed: bool,
    /// Actual number of contents octets (excluding end-of-contents).
    pub contents_len: u64,
}

const HIGH_FORM_LOW_NUMBER: Label = Label {
    id: "asn1.tag.high-form-low-number",
    clause: &[".duvet/specifications/itu/x690.md#8-1-2-2"],
    kind: LabelKind::InvalidBer,
    visibility: Visibility::Bytes,
};
pub(super) const LEADING_0X80: Label = Label {
    id: "asn1.tag.leading-0x80",
    clause: &[".duvet/specifications/itu/x690.md#8-1-2-4-2"],
    kind: LabelKind::InvalidBer,
    visibility: Visibility::Bytes,
};
/// The identifier's constructed bit disagrees with the body, whatever the
/// type. A fixed-form type in the wrong form also breaks the rule of its
/// type, which `asn1.form.wrong-for-type` names (see
/// [`FORM_WRONG_FOR_TYPE`](super::content::FORM_WRONG_FOR_TYPE)).
///
/// `Schema`: a SEQUENCE built with a primitive body and the bit set emits
/// `30 02 05 00`, valid DER on its face; the reader frames it by type and
/// finds a well-formed SEQUENCE, as it does an EXPLICIT tag whose bit is
/// clear.
pub(super) const CONSTRUCTED_BIT_MISMATCH: Label = Label {
    id: "asn1.constructed-bit.mismatch",
    clause: &[".duvet/specifications/itu/x690.md#8-1-2-5"],
    kind: LabelKind::InvalidBer,
    visibility: Visibility::Schema,
};
const LONG_FORM_SHORT: Label = Label {
    id: "asn1.length.long-form-short",
    clause: &[".duvet/specifications/itu/x690.md#10-1"],
    kind: LabelKind::BerNotDer,
    visibility: Visibility::Bytes,
};
const NON_MINIMAL: Label = Label {
    id: "asn1.length.non-minimal",
    clause: &[".duvet/specifications/itu/x690.md#10-1"],
    kind: LabelKind::BerNotDer,
    visibility: Visibility::Bytes,
};
const RESERVED_0XFF: Label = Label {
    id: "asn1.length.reserved-0xff",
    clause: &[".duvet/specifications/itu/x690.md#8-1-3-5"],
    kind: LabelKind::InvalidBer,
    visibility: Visibility::Bytes,
};
const INDEFINITE: Label = Label {
    id: "asn1.length.indefinite",
    clause: &[".duvet/specifications/itu/x690.md#10-1"],
    kind: LabelKind::BerNotDer,
    visibility: Visibility::Bytes,
};
/// `Bytes`: a clear constructed bit with the length octet `0x80` is all it
/// takes, and the reader reports it at every node it frames that way. That
/// the node's extent then survives is another matter: the contents must
/// frame as TLVs for the reader to find the end, so a tree whose primitive
/// body does not is not read back (see `Visibility::Schema` labels).
const INDEFINITE_PRIMITIVE: Label = Label {
    id: "asn1.length.indefinite-primitive",
    clause: &[".duvet/specifications/itu/x690.md#8-1-3-2"],
    kind: LabelKind::InvalidBer,
    visibility: Visibility::Bytes,
};
/// `Schema`: the extent is not reproducible from the bytes. The reader
/// cannot tell an omitted end-of-contents from the end of an enclosing
/// node, and fails to frame such input or frames a different extent.
const MISSING_EOC: Label = Label {
    id: "asn1.length.missing-eoc",
    clause: &[".duvet/specifications/itu/x690.md#8-1-3-6-2"],
    kind: LabelKind::InvalidBer,
    visibility: Visibility::Schema,
};
/// `Schema`: the extent is not reproducible from the bytes. The reader
/// frames by the stated length, so a lie reads as a different extent, not
/// as a mismatch.
const DECLARED_MISMATCH: Label = Label {
    id: "asn1.length.declared-mismatch",
    clause: &[".duvet/specifications/itu/x690.md#8-1-3-3"],
    kind: LabelKind::InvalidBer,
    visibility: Visibility::Schema,
};
//~ .duvet/specifications/itu/x690.md#10-3
//~ type=test
//% The encodings of the component values of a set value shall appear in an order determined by their tags
//~ .duvet/specifications/itu/x690.md#11-6
//~ type=test
//% shall appear in ascending order, the encodings being compared as
//% octet strings with the shorter components being padded at their trailing end with 0-octets.
/// Reported by `collect_labels`, not by [`Encoding::labels`], when children
/// are emitted in an order that differs from DER order.
///
/// `Schema`: whether children were meant to be sorted is not in the bytes.
pub(super) const ORDER_AS_GIVEN: Label = Label {
    id: "asn1.order.as-given",
    clause: &[
        ".duvet/specifications/itu/x690.md#10-3",
        ".duvet/specifications/itu/x690.md#11-6",
    ],
    kind: LabelKind::BerNotDer,
    visibility: Visibility::Schema,
};

impl Encoding {
    /// Framing labels this encoding implies in `ctx`, in a fixed order (tag,
    /// constructed bit, length). DER framing yields none. The result mixes
    /// [`Visibility::Bytes`] and [`Visibility::Schema`] labels: the reader
    /// reports only the former reliably.
    ///
    /// Only deviations that the encoding itself guarantees in the emitted
    /// bytes are reported. The order label (`asn1.order.as-given`) is not: whether
    /// the output differs from DER order depends on the children, so
    /// [`collect_labels`](super::collect_labels) reports it only when the
    /// emitted order differs.
    pub fn labels(&self, ctx: &FrameContext) -> Vec<Label> {
        let mut labels = Vec::new();

        //~ .duvet/specifications/itu/x690.md#8-1-2-2
        //~ type=test
        //% For tags with a number ranging from zero to 30 (inclusive), the identifier octets shall comprise a single octet
        //~ .duvet/specifications/itu/x690.md#8-1-2-4-2
        //~ type=test
        //% bits 7 to 1 of the first subsequent octet shall not all be zero.
        if let TagForm::HighForm { padding } = self.tag_form {
            if ctx.tag.number < 31 {
                labels.push(HIGH_FORM_LOW_NUMBER);
            }
            // Tag number 0 in high form is a single 0x00 group, whose bits
            // 7-1 are all zero, which 8.1.2.4.2 c) forbids like padding does.
            if padding > 0 || ctx.tag.number == 0 {
                labels.push(LEADING_0X80);
            }
        }

        //~ .duvet/specifications/itu/x690.md#8-1-2-5
        //~ type=test
        //% Bit 6 shall be set to zero if the encoding is primitive, and shall be set to one if the encoding is constructed.
        if self.resolved_constructed_bit(&ctx.tag) != ctx.body_constructed {
            labels.push(CONSTRUCTED_BIT_MISMATCH);
        }

        match self.length {
            LengthForm::Minimal => {}
            //~ .duvet/specifications/itu/x690.md#10-1
            //~ type=test
            //% The definite form of length encoding shall be used, encoded in the minimum number of octets.
            //~ .duvet/specifications/itu/x690.md#8-1-3-5
            //~ type=test
            //% the value 111111112 shall not be used.
            LengthForm::Long { .. } => {
                let used = self.length_len(ctx.contents_len) - 1;
                if ctx.contents_len < 128 {
                    labels.push(LONG_FORM_SHORT);
                } else if used > LengthForm::Minimal.len(ctx.contents_len) - 1 {
                    labels.push(NON_MINIMAL);
                }
                if used == 127 {
                    labels.push(RESERVED_0XFF);
                }
            }
            //~ .duvet/specifications/itu/x690.md#10-1
            //~ type=test
            //% The definite form of length encoding shall be used, encoded in the minimum number of octets.
            //~ .duvet/specifications/itu/x690.md#8-1-3-2
            //~ type=test
            //% use the definite form (see 8.1.3.3) if the encoding is primitive;
            //~ .duvet/specifications/itu/x690.md#8-1-3-6-2
            //~ type=test
            //% If this form of length is used, then end-of-contents octets (see 8.1.5) shall be present in the encoding following the
            //% contents octets.
            LengthForm::Indefinite { eoc } => {
                // 8.1.3.2 a) keys primitive vs constructed on the bit written.
                labels.push(if self.resolved_constructed_bit(&ctx.tag) {
                    INDEFINITE
                } else {
                    INDEFINITE_PRIMITIVE
                });
                if !eoc {
                    labels.push(MISSING_EOC);
                }
            }
            //~ .duvet/specifications/itu/x690.md#8-1-3-3
            //~ type=test
            //% For the definite form, the length octets shall consist of one or more octets
            LengthForm::Declared(n) => {
                if n != ctx.contents_len {
                    labels.push(DECLARED_MISMATCH);
                }
            }
        }
        labels
    }
}

#[cfg(test)]
mod tests {
    use super::super::length::LengthForm;
    use super::super::tag::Class;
    use super::*;
    use crate::asn1::{ConstructedBit, Order};

    fn ctx(number: u32, body_constructed: bool, contents_len: u64) -> FrameContext {
        FrameContext {
            tag: Tag {
                class: Class::Universal,
                constructed: body_constructed,
                number,
            },
            body_constructed,
            contents_len,
        }
    }

    fn ids(enc: &Encoding, ctx: &FrameContext) -> Vec<&'static str> {
        enc.labels(ctx).iter().map(|l| l.id).collect()
    }

    fn with_length(length: LengthForm) -> Encoding {
        Encoding {
            length,
            ..Encoding::default()
        }
    }

    #[test]
    fn der_framing_has_no_labels() {
        let enc = Encoding::default();
        for c in [
            ctx(2, false, 0),
            ctx(2, false, 127),
            ctx(16, true, 128),
            ctx(31, true, 70000),
        ] {
            assert!(enc.labels(&c).is_empty());
        }
    }

    #[test]
    fn long_length_matching_der_has_no_labels() {
        let enc = with_length(LengthForm::Long { octets: 2 });
        assert!(enc.labels(&ctx(2, false, 256)).is_empty());
        let enc = with_length(LengthForm::Long { octets: 1 });
        assert!(enc.labels(&ctx(2, false, 128)).is_empty());
        let enc = with_length(LengthForm::Declared(7));
        assert!(enc.labels(&ctx(2, false, 7)).is_empty());
    }

    #[test]
    fn high_form_on_low_number_is_invalid_ber() {
        let enc = Encoding {
            tag_form: TagForm::HighForm { padding: 0 },
            ..Encoding::default()
        };
        assert_eq!(
            ids(&enc, &ctx(5, false, 0)),
            ["asn1.tag.high-form-low-number"]
        );
        assert_eq!(
            ids(&enc, &ctx(30, false, 0)),
            ["asn1.tag.high-form-low-number"]
        );
        assert!(enc.labels(&ctx(31, false, 0)).is_empty());
        assert!(enc.labels(&ctx(u32::MAX, false, 0)).is_empty());
    }

    #[test]
    fn high_form_padding_is_invalid_ber() {
        let enc = Encoding {
            tag_form: TagForm::HighForm { padding: 1 },
            ..Encoding::default()
        };
        assert_eq!(ids(&enc, &ctx(31, false, 0)), ["asn1.tag.leading-0x80"]);
        assert_eq!(
            ids(&enc, &ctx(5, false, 0)),
            ["asn1.tag.high-form-low-number", "asn1.tag.leading-0x80"]
        );
        assert_eq!(
            enc.labels(&ctx(31, false, 0))[0].kind,
            LabelKind::InvalidBer
        );
    }

    #[test]
    fn high_form_on_tag_zero_has_a_zero_group_even_without_padding() {
        let enc = Encoding {
            tag_form: TagForm::HighForm { padding: 0 },
            ..Encoding::default()
        };
        assert_eq!(
            ids(&enc, &ctx(0, false, 0)),
            ["asn1.tag.high-form-low-number", "asn1.tag.leading-0x80"]
        );
        assert_eq!(
            ids(&enc, &ctx(1, false, 0)),
            ["asn1.tag.high-form-low-number"]
        );
    }

    #[test]
    fn constructed_bit_mismatch_follows_the_body() {
        let set = Encoding {
            constructed_bit: ConstructedBit::Set,
            ..Encoding::default()
        };
        let clear = Encoding {
            constructed_bit: ConstructedBit::Clear,
            ..Encoding::default()
        };
        assert_eq!(
            ids(&set, &ctx(2, false, 0)),
            ["asn1.constructed-bit.mismatch"]
        );
        assert!(set.labels(&ctx(16, true, 0)).is_empty());
        assert_eq!(
            ids(&clear, &ctx(16, true, 0)),
            ["asn1.constructed-bit.mismatch"]
        );
        assert!(clear.labels(&ctx(2, false, 0)).is_empty());
    }

    #[test]
    fn constructed_bit_from_tag_disagreeing_with_body_is_a_mismatch() {
        let mut c = ctx(16, true, 0);
        c.tag.constructed = false;
        assert_eq!(
            ids(&Encoding::default(), &c),
            ["asn1.constructed-bit.mismatch"]
        );
    }

    #[test]
    fn long_form_for_short_length_is_ber_not_der() {
        let enc = with_length(LengthForm::Long { octets: 1 });
        let labels = enc.labels(&ctx(2, false, 5));
        assert_eq!(labels.len(), 1);
        assert_eq!(labels[0].id, "asn1.length.long-form-short");
        assert_eq!(labels[0].kind, LabelKind::BerNotDer);
        assert_eq!(
            ids(
                &with_length(LengthForm::Long { octets: 0 }),
                &ctx(2, false, 127)
            ),
            ["asn1.length.long-form-short"]
        );
        assert_eq!(
            ids(
                &with_length(LengthForm::Long { octets: 0 }),
                &ctx(2, false, 0)
            ),
            ["asn1.length.long-form-short"]
        );
    }

    #[test]
    fn padded_long_length_is_ber_not_der() {
        let enc = with_length(LengthForm::Long { octets: 3 });
        assert_eq!(ids(&enc, &ctx(2, false, 128)), ["asn1.length.non-minimal"]);
        assert_eq!(ids(&enc, &ctx(2, false, 255)), ["asn1.length.non-minimal"]);
        assert!(enc.labels(&ctx(2, false, 65536)).is_empty());
    }

    #[test]
    fn clamped_127_octet_length_is_reserved_0xff() {
        for octets in [127u8, 200, 255] {
            let enc = with_length(LengthForm::Long { octets });
            assert_eq!(
                ids(&enc, &ctx(2, false, 300)),
                ["asn1.length.non-minimal", "asn1.length.reserved-0xff"]
            );
        }
        let enc = with_length(LengthForm::Long { octets: 126 });
        assert_eq!(ids(&enc, &ctx(2, false, 300)), ["asn1.length.non-minimal"]);
        let label = with_length(LengthForm::Long { octets: 127 }).labels(&ctx(2, false, 300))[1];
        assert_eq!(label.kind, LabelKind::InvalidBer);
        assert_eq!(label.clause, [".duvet/specifications/itu/x690.md#8-1-3-5"]);
    }

    #[test]
    fn indefinite_length_on_primitive_is_invalid_ber() {
        let enc = with_length(LengthForm::Indefinite { eoc: true });
        assert_eq!(ids(&enc, &ctx(16, true, 10)), ["asn1.length.indefinite"]);
        assert_eq!(enc.labels(&ctx(16, true, 10))[0].kind, LabelKind::BerNotDer);
        assert_eq!(
            ids(&enc, &ctx(2, false, 10)),
            ["asn1.length.indefinite-primitive"]
        );
        assert_eq!(
            enc.labels(&ctx(2, false, 10))[0].kind,
            LabelKind::InvalidBer
        );
    }

    #[test]
    fn indefinite_length_follows_the_written_constructed_bit() {
        let enc = |constructed_bit| Encoding {
            length: LengthForm::Indefinite { eoc: true },
            constructed_bit,
            ..Encoding::default()
        };
        assert_eq!(
            ids(&enc(ConstructedBit::Clear), &ctx(16, true, 10)),
            [
                "asn1.constructed-bit.mismatch",
                "asn1.length.indefinite-primitive"
            ]
        );
        assert_eq!(
            ids(&enc(ConstructedBit::Set), &ctx(2, false, 10)),
            ["asn1.constructed-bit.mismatch", "asn1.length.indefinite"]
        );
    }

    #[test]
    fn indefinite_without_eoc_is_invalid_ber() {
        let enc = with_length(LengthForm::Indefinite { eoc: false });
        assert_eq!(
            ids(&enc, &ctx(16, true, 10)),
            ["asn1.length.indefinite", "asn1.length.missing-eoc"]
        );
        assert_eq!(
            ids(&enc, &ctx(2, false, 10)),
            [
                "asn1.length.indefinite-primitive",
                "asn1.length.missing-eoc"
            ]
        );
    }

    #[test]
    fn declared_length_labels_only_a_lie() {
        let enc = with_length(LengthForm::Declared(6));
        assert_eq!(
            ids(&enc, &ctx(2, false, 5)),
            ["asn1.length.declared-mismatch"]
        );
        assert_eq!(enc.labels(&ctx(2, false, 5))[0].kind, LabelKind::InvalidBer);
        assert!(enc.labels(&ctx(2, false, 6)).is_empty());
        let enc = with_length(LengthForm::Declared(u64::MAX));
        assert_eq!(
            ids(&enc, &ctx(2, false, 0)),
            ["asn1.length.declared-mismatch"]
        );
    }

    #[test]
    fn order_is_never_reported_by_framing_labels() {
        let enc = Encoding {
            order: Order::AsGiven,
            ..Encoding::default()
        };
        assert!(enc.labels(&ctx(17, true, 0)).is_empty());
        assert_eq!(ORDER_AS_GIVEN.kind, LabelKind::BerNotDer);
    }

    #[test]
    fn labels_come_in_fixed_order() {
        let enc = Encoding {
            tag_form: TagForm::HighForm { padding: 1 },
            length: LengthForm::Indefinite { eoc: false },
            constructed_bit: ConstructedBit::Clear,
            order: Order::AsGiven,
        };
        assert_eq!(
            ids(&enc, &ctx(5, true, 0)),
            [
                "asn1.tag.high-form-low-number",
                "asn1.tag.leading-0x80",
                "asn1.constructed-bit.mismatch",
                "asn1.length.indefinite-primitive",
                "asn1.length.missing-eoc",
            ]
        );
    }

    #[test]
    fn only_labels_the_bytes_do_not_decide_are_schema() {
        for label in [
            HIGH_FORM_LOW_NUMBER,
            LEADING_0X80,
            LONG_FORM_SHORT,
            NON_MINIMAL,
            RESERVED_0XFF,
            INDEFINITE,
            INDEFINITE_PRIMITIVE,
        ] {
            assert_eq!(label.visibility, Visibility::Bytes, "{}", label.id);
        }
        for label in [
            CONSTRUCTED_BIT_MISMATCH,
            MISSING_EOC,
            DECLARED_MISMATCH,
            ORDER_AS_GIVEN,
        ] {
            assert_eq!(label.visibility, Visibility::Schema, "{}", label.id);
        }
    }

    #[test]
    fn every_label_cites_a_clause_under_the_asn1_namespace() {
        for l in [
            HIGH_FORM_LOW_NUMBER,
            LEADING_0X80,
            CONSTRUCTED_BIT_MISMATCH,
            LONG_FORM_SHORT,
            NON_MINIMAL,
            RESERVED_0XFF,
            INDEFINITE,
            INDEFINITE_PRIMITIVE,
            MISSING_EOC,
            DECLARED_MISMATCH,
            ORDER_AS_GIVEN,
        ] {
            assert!(l.id.starts_with("asn1."));
            assert!(!l.clause.is_empty());
            assert!(
                l.clause
                    .iter()
                    .all(|t| t.starts_with(".duvet/specifications/itu/x690.md#"))
            );
        }
    }
}
