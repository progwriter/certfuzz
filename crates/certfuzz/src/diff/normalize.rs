// SPDX-License-Identifier: Apache-2.0
//! Normalisation of field views, so that targets can be compared.
//!
//! Owns the rendering of a [`FieldView`] field as text that is equal exactly
//! when two targets agree, through the tolerant reader of [`asn1`]. It must
//! not contain target calls, verdicts or grouping.
//!
//! The rules (design 0005 section 3):
//!
//! - names are compared as DER bytes when every compared name is
//!   [`Provenance::Original`], and by the parsed structure (tags and
//!   contents, not lengths) when any is [`Provenance::Reencoded`];
//! - times are compared by Unix seconds when any compared time has no TLV,
//!   and by TLV and Unix seconds when all have one;
//! - extensions are compared by (OID, critical, value), in order.
//!
//! [`asn1`]: crate::asn1

use crate::asn1::{Limits, Parsed, ParsedNode, parse};
use certfuzz_target::{Bytes, Field, FieldView, Provenance, Time};
use std::fmt::Write as _;

/// The fields in the order a report lists them.
pub(super) const FIELDS: [Field; 10] = [
    Field::Serial,
    Field::Issuer,
    Field::Subject,
    Field::Validity,
    Field::Spki,
    Field::Extensions,
    Field::BasicConstraints,
    Field::KeyUsage,
    Field::ExtKeyUsage,
    Field::SubjectAltName,
];

/// The normalised text of `field` for each view that reports it, with the
/// index of the view in `views`. Empty or one entry when fewer than two
/// views report it.
pub(super) fn values(field: Field, views: &[&FieldView]) -> Vec<(usize, String)> {
    let reported: Vec<(usize, &FieldView)> = views
        .iter()
        .enumerate()
        .filter(|(_, view)| reports(field, view))
        .map(|(i, view)| (i, *view))
        .collect();
    let name_of = |v: &FieldView| match field {
        Field::Issuer => v.issuer.clone(),
        Field::Subject => v.subject.clone(),
        _ => None,
    };
    let reencoded = reported
        .iter()
        .any(|(_, v)| name_of(v).is_some_and(|b| b.provenance == Provenance::Reencoded));
    let unix_only = reported.iter().any(|(_, v)| {
        v.validity
            .as_ref()
            .is_some_and(|v| v.not_before.tlv.is_none() || v.not_after.tlv.is_none())
    });
    reported
        .into_iter()
        .filter_map(|(i, view)| render(field, view, reencoded, unix_only).map(|text| (i, text)))
        .collect()
}

fn reports(field: Field, view: &FieldView) -> bool {
    match field {
        Field::Serial => view.serial.is_some(),
        Field::Issuer => view.issuer.is_some(),
        Field::Subject => view.subject.is_some(),
        Field::Validity => view.validity.is_some(),
        Field::Spki => view.spki.is_some(),
        Field::Extensions => view.extensions.is_some(),
        Field::BasicConstraints => view.basic_constraints.is_some(),
        Field::KeyUsage => view.key_usage.is_some(),
        Field::ExtKeyUsage => view.ext_key_usage.is_some(),
        Field::SubjectAltName => view.subject_alt_name.is_some(),
    }
}

fn render(field: Field, view: &FieldView, reencoded: bool, unix_only: bool) -> Option<String> {
    Some(match field {
        Field::Serial => hex(view.serial.as_deref()?),
        Field::Issuer => name(view.issuer.as_ref()?, reencoded),
        Field::Subject => name(view.subject.as_ref()?, reencoded),
        Field::Validity => {
            let v = view.validity.as_ref()?;
            format!(
                "{} .. {}",
                time(&v.not_before, unix_only),
                time(&v.not_after, unix_only)
            )
        }
        Field::Spki => hex(view.spki.as_deref()?),
        Field::Extensions => view
            .extensions
            .as_ref()?
            .iter()
            .map(|e| format!("{}:{}:{}", hex(&e.oid), u8::from(e.critical), hex(&e.value)))
            .collect::<Vec<_>>()
            .join(" "),
        Field::BasicConstraints => format!("{:?}", view.basic_constraints.as_ref()?),
        Field::KeyUsage => format!("{:?}", view.key_usage.as_ref()?),
        Field::ExtKeyUsage => format!("{:?}", view.ext_key_usage.as_ref()?),
        Field::SubjectAltName => format!("{:?}", view.subject_alt_name.as_ref()?),
    })
}

fn time(t: &Time, unix_only: bool) -> String {
    match (&t.tlv, unix_only) {
        (Some(tlv), false) => format!("{} = {}", hex(tlv), t.unix),
        _ => t.unix.to_string(),
    }
}

fn name(b: &Bytes, structural: bool) -> String {
    if !structural {
        return hex(&b.der);
    }
    let Ok(parsed) = parse(&b.der, Limits::default()) else {
        return format!("unreadable {}", hex(&b.der));
    };
    let mut out = String::new();
    for &root in parsed.roots() {
        if let Some(node) = parsed.node(root) {
            tree(&parsed, node, &mut out);
        }
    }
    out
}

/// The tags and contents of a node and its children, without the lengths
/// and the other framing a re-encoding may change.
fn tree(parsed: &Parsed<'_>, node: &ParsedNode, out: &mut String) {
    let tag = node.tag;
    let _ = write!(out, "{:?}.{}", tag.class, tag.number);
    if node.tag.constructed {
        out.push('(');
        for &child in parsed.children(node) {
            if let Some(child) = parsed.node(child) {
                tree(parsed, child, out);
            }
        }
        out.push(')');
    } else {
        let _ = write!(out, ":{}", hex(parsed.bytes(&node.contents)));
    }
    out.push(' ');
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use certfuzz_target::{Extension, Validity};

    fn original(der: &[u8]) -> Bytes {
        Bytes {
            der: der.to_vec(),
            provenance: Provenance::Original,
        }
    }

    fn view_with_issuer(b: Bytes) -> FieldView {
        FieldView {
            issuer: Some(b),
            ..FieldView::default()
        }
    }

    // SEQUENCE { SET { SEQUENCE { OID 2.5.4.3, UTF8String "a" } } }
    const NAME: [u8; 14] = [
        0x30, 0x0c, 0x31, 0x0a, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x01, b'a',
    ];

    #[test]
    fn originals_are_compared_by_their_bytes() {
        let mut other = NAME;
        other[13] = b'b';
        let a = view_with_issuer(original(&NAME));
        let b = view_with_issuer(original(&other));
        let v = values(Field::Issuer, &[&a, &b]);
        assert_eq!(v.len(), 2);
        assert_ne!(v[0].1, v[1].1);
    }

    #[test]
    fn a_reencoded_name_is_compared_by_structure_not_by_framing() {
        // The same name with a long-form length the re-encoding dropped.
        let long = [
            0x30, 0x81, 0x0c, 0x31, 0x0a, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x01,
            b'a',
        ];
        let a = view_with_issuer(original(&long));
        let b = view_with_issuer(Bytes {
            der: NAME.to_vec(),
            provenance: Provenance::Reencoded,
        });
        let v = values(Field::Issuer, &[&a, &b]);
        assert_eq!(v[0].1, v[1].1);
        // Both original: the framing is part of the comparison.
        let c = view_with_issuer(original(&NAME));
        let v = values(Field::Issuer, &[&a, &c]);
        assert_ne!(v[0].1, v[1].1);
    }

    #[test]
    fn a_reencoded_name_with_another_value_differs() {
        let mut other = NAME;
        other[13] = b'b';
        let a = view_with_issuer(original(&NAME));
        let b = view_with_issuer(Bytes {
            der: other.to_vec(),
            provenance: Provenance::Reencoded,
        });
        let v = values(Field::Issuer, &[&a, &b]);
        assert_ne!(v[0].1, v[1].1);
    }

    fn validity(tlv: Option<&[u8]>, unix: i64) -> FieldView {
        let t = Time {
            tlv: tlv.map(<[u8]>::to_vec),
            unix,
        };
        FieldView {
            validity: Some(Validity {
                not_before: t.clone(),
                not_after: t,
            }),
            ..FieldView::default()
        }
    }

    #[test]
    fn times_without_a_tlv_are_compared_by_unix_seconds_only() {
        let a = validity(Some(b"\x17\x0d200101000000Z"), 1_577_836_800);
        let b = validity(None, 1_577_836_800);
        let v = values(Field::Validity, &[&a, &b]);
        assert_eq!(v[0].1, v[1].1);
        let c = validity(None, 1_577_836_801);
        let v = values(Field::Validity, &[&a, &c]);
        assert_ne!(v[0].1, v[1].1);
    }

    #[test]
    fn times_that_all_have_a_tlv_are_compared_by_tlv_and_unix_seconds() {
        let a = validity(Some(b"\x17\x0d200101000000Z"), 1_577_836_800);
        let b = validity(Some(b"\x17\x0b2001010000Z"), 1_577_836_800);
        let v = values(Field::Validity, &[&a, &b]);
        assert_ne!(v[0].1, v[1].1);
    }

    #[test]
    fn extensions_are_compared_by_oid_critical_and_value() {
        let ext = |critical| FieldView {
            extensions: Some(vec![Extension {
                oid: vec![0x55, 0x1d, 0x13],
                critical,
                value: vec![0x30, 0x00],
            }]),
            ..FieldView::default()
        };
        let (a, b) = (ext(true), ext(false));
        let v = values(Field::Extensions, &[&a, &b]);
        assert_ne!(v[0].1, v[1].1);
        let v = values(Field::Extensions, &[&a, &a]);
        assert_eq!(v[0].1, v[1].1);
    }

    #[test]
    fn a_view_that_does_not_report_a_field_is_left_out() {
        let a = view_with_issuer(original(&NAME));
        let b = FieldView::default();
        let v = values(Field::Issuer, &[&a, &b]);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].0, 0);
    }
}
