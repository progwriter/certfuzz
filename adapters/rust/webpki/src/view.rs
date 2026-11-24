// SPDX-License-Identifier: Apache-2.0
//! The field view of a certificate webpki accepted.
//!
//! webpki reports the contents of the serial, issuer, subject and SPKI
//! fields. The adapter cuts the enclosing TLVs from the input and checks that
//! the bytes webpki reports are those of the input at that place (by address
//! for the serial and the names, by contents for the SPKI, which webpki
//! rebuilds), so names are `Original` and an
//! adapter mistake becomes a reject instead of a wrong view. Validity and the
//! extensions are kept private by webpki, and the name accessors filter, so
//! none of those is reported.

use crate::reject;
use crate::tlv::{Tlv, walk};
use certfuzz_adapter::{Bytes, FieldView, Provenance, Reject};
use webpki::EndEntityCert;

/// The whole TLV of `field` in `der`, provided webpki's `reported` bytes are
/// its contents (`whole` false) or the whole TLV (`whole` true).
///
/// The contents of a serial or a name are slices of the input, and are
/// checked by address: an equal copy from elsewhere in the certificate (a
/// name that is repeated, say) would pass a comparison of contents and
/// describe the wrong field. webpki builds the whole SPKI anew (it returns
/// an owned TLV), so for that one only the contents can be compared.
fn cut(
    der: &[u8],
    field: Option<&Tlv>,
    reported: &[u8],
    whole: bool,
    what: &str,
) -> Result<Vec<u8>, Reject> {
    let mismatch = || reject::other(format!("shim: cannot locate the {what} in the input"));
    let tlv = field.ok_or_else(mismatch)?;
    let tlv_bytes = der.get(tlv.whole.clone()).ok_or_else(mismatch)?;
    let same = if whole {
        reported == tlv_bytes
    } else {
        let start = reported.as_ptr().addr().checked_sub(der.as_ptr().addr());
        let range = start.and_then(|s| Some(s..s.checked_add(reported.len())?));
        range == Some(tlv.contents.clone())
    };
    if same {
        Ok(tlv_bytes.to_vec())
    } else {
        Err(mismatch())
    }
}

/// The view of `cert`, which was parsed from `der`.
pub(crate) fn field_view(der: &[u8], cert: &EndEntityCert<'_>) -> Result<FieldView, Reject> {
    let tbs = walk(der);
    let name = |field: Option<&Tlv>, reported: &[u8], what: &str| -> Result<Bytes, Reject> {
        Ok(Bytes {
            der: cut(der, field, reported, false, what)?,
            provenance: Provenance::Original,
        })
    };
    // Only the contents are compared; the serial is reported as contents.
    cut(der, tbs.serial.as_ref(), cert.serial(), false, "serial")?;
    Ok(FieldView {
        serial: Some(cert.serial().to_vec()),
        issuer: Some(name(tbs.issuer.as_ref(), cert.issuer(), "issuer")?),
        subject: Some(name(tbs.subject.as_ref(), cert.subject(), "subject")?),
        spki: Some(cut(
            der,
            tbs.spki.as_ref(),
            cert.subject_public_key_info().as_ref(),
            true,
            "SPKI",
        )?),
        ..FieldView::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two equal TLVs in a row: the first is the field, the second an equal
    /// copy that webpki did not report.
    fn twin() -> (Vec<u8>, Tlv) {
        let der = vec![0x04, 0x01, 0xaa, 0x04, 0x01, 0xaa];
        let tlv = Tlv {
            tag: 0x04,
            whole: 0..3,
            contents: 2..3,
        };
        (der, tlv)
    }

    #[test]
    fn contents_that_are_the_input_at_the_place_are_cut() {
        let (der, tlv) = twin();
        assert_eq!(
            cut(&der, Some(&tlv), &der[2..3], false, "x"),
            Ok(vec![4, 1, 0xaa])
        );
    }

    #[test]
    fn an_equal_copy_from_another_place_is_not_the_field() {
        let (der, tlv) = twin();
        let copy = der[5..6].to_vec();
        assert_eq!(copy, &der[2..3]);
        assert!(cut(&der, Some(&tlv), &copy, false, "x").is_err());
        assert!(cut(&der, Some(&tlv), &der[5..6], false, "x").is_err());
    }

    /// A field the adapter cannot locate is its own reject, which the diff
    /// layer tells from webpki's by the detail's prefix.
    #[test]
    fn a_field_the_adapter_cannot_locate_is_marked_as_the_shims() {
        let (der, tlv) = twin();
        let reject = cut(&der, Some(&tlv), &der[5..6], false, "x").expect_err("not the field");
        assert!(
            reject
                .detail
                .starts_with(certfuzz::diff::ADAPTER_DETAIL_PREFIX),
            "{}",
            reject.detail
        );
    }

    #[test]
    fn a_whole_tlv_is_compared_by_contents() {
        let (der, tlv) = twin();
        let rebuilt = der[0..3].to_vec();
        assert_eq!(cut(&der, Some(&tlv), &rebuilt, true, "x"), Ok(rebuilt));
        assert!(cut(&der, Some(&tlv), &der[2..3], true, "x").is_err());
    }
}
