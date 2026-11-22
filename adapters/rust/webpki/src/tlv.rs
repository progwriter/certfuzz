// SPDX-License-Identifier: Apache-2.0
//! Positions of the top-level TBSCertificate fields in the input.
//!
//! webpki's reader is private and hands out only the contents of the fields
//! the adapter reports, so the adapter walks the same bytes to find the
//! enclosing TLVs and to classify rejects. It runs on input webpki accepted,
//! or, on the reject path, on input webpki refused, and answers `None` for
//! anything it cannot follow. It decides nothing about validity.

use std::ops::Range;

/// One TLV: its tag byte and where it and its contents lie in the input.
#[derive(Clone, Debug)]
pub(crate) struct Tlv {
    pub(crate) tag: u8,
    pub(crate) whole: Range<usize>,
    pub(crate) contents: Range<usize>,
}

/// The TLV at `pos`: single-byte tag, definite length of up to four octets.
fn read(der: &[u8], pos: usize) -> Option<Tlv> {
    let tag = *der.get(pos)?;
    let first = *der.get(pos.checked_add(1)?)?;
    let (length, header) = if first & 0x80 == 0 {
        (usize::from(first), 2)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 {
            return None;
        }
        let octets = der.get(pos + 2..pos.checked_add(2 + count)?)?;
        let length = octets
            .iter()
            .fold(0usize, |n, &b| (n << 8) | usize::from(b));
        (length, 2 + count)
    };
    let start = pos.checked_add(header)?;
    let end = start.checked_add(length)?;
    der.get(..end)?;
    Some(Tlv {
        tag,
        whole: pos..end,
        contents: start..end,
    })
}

/// The fields of the TBSCertificate, as far as the walk got.
#[derive(Debug, Default)]
pub(crate) struct Tbs {
    pub(crate) serial: Option<Tlv>,
    pub(crate) issuer: Option<Tlv>,
    pub(crate) subject: Option<Tlv>,
    pub(crate) spki: Option<Tlv>,
    /// The tag byte that follows the SPKI, if anything does.
    pub(crate) after_spki: Option<u8>,
}

/// Walks `der` down to the field after the SPKI, stopping where it cannot
/// follow. An explicit `[0]` version is skipped when present.
pub(crate) fn walk(der: &[u8]) -> Tbs {
    let mut tbs = Tbs::default();
    let _ = fill(der, &mut tbs);
    tbs
}

fn fill(der: &[u8], tbs: &mut Tbs) -> Option<()> {
    let cert = read(der, 0)?;
    let body = read(der, cert.contents.start)?;
    let mut pos = body.contents.start;
    let next = |pos: &mut usize| -> Option<Tlv> {
        let tlv = read(der, *pos)?;
        *pos = tlv.whole.end;
        Some(tlv)
    };
    let mut first = next(&mut pos)?;
    if first.tag == 0xa0 {
        first = next(&mut pos)?;
    }
    tbs.serial = Some(first);
    next(&mut pos)?;
    tbs.issuer = Some(next(&mut pos)?);
    next(&mut pos)?;
    tbs.subject = Some(next(&mut pos)?);
    tbs.spki = Some(next(&mut pos)?);
    tbs.after_spki = der.get(pos).copied().filter(|_| pos < body.contents.end);
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_short_and_long_lengths() {
        let tlv = read(&[0x30, 0x02, 0xaa, 0xbb], 0).expect("short");
        assert_eq!((tlv.whole, tlv.contents), (0..4, 2..4));
        let mut long = vec![0x04, 0x82, 0x01, 0x00];
        long.extend([0; 256]);
        let tlv = read(&long, 0).expect("long");
        assert_eq!((tlv.whole, tlv.contents), (0..260, 4..260));
    }

    #[test]
    fn refuses_what_it_cannot_follow() {
        assert!(read(&[], 0).is_none());
        assert!(read(&[0x30], 0).is_none());
        assert!(read(&[0x30, 0x05, 0x00], 0).is_none(), "short contents");
        assert!(read(&[0x30, 0x80, 0x00, 0x00], 0).is_none(), "indefinite");
        assert!(
            read(&[0x30, 0x85, 0, 0, 0, 0, 0], 0).is_none(),
            "wide length"
        );
        assert!(read(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff], 0).is_none());
    }

    #[test]
    fn walks_a_minimal_tbs() {
        // SEQUENCE { SEQUENCE { [0] { INTEGER 2 }, INTEGER 5, 5 x SEQUENCE {}, [1] } }
        let der = [
            0x30, 0x17, 0x30, 0x15, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01, 0x05, 0x30, 0x00,
            0x30, 0x00, 0x30, 0x00, 0x30, 0x00, 0x30, 0x00, 0x81, 0x01, 0x00,
        ];
        let tbs = walk(&der);
        assert_eq!(tbs.serial.expect("serial").contents, 11..12);
        assert_eq!(tbs.issuer.expect("issuer").whole, 14..16);
        assert_eq!(tbs.subject.expect("subject").whole, 18..20);
        assert_eq!(tbs.spki.expect("spki").whole, 20..22);
        assert_eq!(tbs.after_spki, Some(0x81));
    }
}
