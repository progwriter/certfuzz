// SPDX-License-Identifier: Apache-2.0
//! The field view of a certificate x509-cert accepted.
//!
//! x509-cert re-encodes everything it reports, so the bytes come from the
//! input instead: the input is a valid DER certificate by now, and its
//! elements are cut out in encoded order.

use certfuzz_adapter::{
    Bytes, Extension, FieldView, Provenance, Reject, RejectClass, Time, Validity,
};
use x509_cert::Certificate;
use x509_cert::der::asn1::AnyRef;
use x509_cert::der::{Decode, Reader, SliceReader, Tag, Tagged};

use crate::reject;

/// The elements of the SEQUENCE `tlv`, each as a whole TLV.
pub(crate) fn elements(tlv: &[u8]) -> Result<Vec<&[u8]>, Reject> {
    let fail = |what: &str| reject::new(RejectClass::Other, format!("shim: {what}"));
    let sequence = AnyRef::from_der(tlv).map_err(|_| fail("cannot read the SEQUENCE"))?;
    if sequence.tag() != Tag::Sequence {
        return Err(fail("not a SEQUENCE"));
    }
    let mut reader = SliceReader::new(sequence.value()).map_err(|_| fail("cannot read"))?;
    let mut out = Vec::new();
    while !reader.is_finished() {
        out.push(
            reader
                .tlv_bytes()
                .map_err(|_| fail("cannot read an element"))?,
        );
    }
    Ok(out)
}

/// The content octets of a TLV of the input.
fn content(tlv: &[u8]) -> Result<&[u8], Reject> {
    AnyRef::from_der(tlv)
        .map(|any| any.value())
        .map_err(|_| reject::new(RejectClass::Other, "shim: cannot read a TLV"))
}

fn original(tlv: &[u8]) -> Bytes {
    Bytes {
        der: tlv.to_vec(),
        provenance: Provenance::Original,
    }
}

fn time(tlv: &[u8], time: x509_cert::time::Time) -> Result<Time, Reject> {
    // x509-cert cannot hold a date before 1970 (UTCTime and DateTime reject
    // it while decoding), so the duration always exists.
    let unix = i64::try_from(time.to_unix_duration().as_secs())
        .map_err(|_| reject::new(RejectClass::Time, "shim: time out of range"))?;
    Ok(Time {
        tlv: Some(tlv.to_vec()),
        unix,
    })
}

/// The view of `cert`, which was parsed from `der`.
pub(crate) fn field_view(der: &[u8], cert: &Certificate) -> Result<FieldView, Reject> {
    let tbs = *elements(der)?
        .first()
        .ok_or_else(|| reject::new(RejectClass::Other, "shim: no TBSCertificate"))?;
    let mut fields = elements(tbs)?.into_iter().peekable();
    // The optional [0] version.
    if fields.peek().is_some_and(|f| f.first() == Some(&0xa0)) {
        fields.next();
    }
    let mut next = |what: &str| {
        fields
            .next()
            .ok_or_else(|| reject::new(RejectClass::Other, format!("shim: no {what}")))
    };
    let serial = next("serial")?;
    next("signature")?;
    let issuer = next("issuer")?;
    let validity = elements(next("validity")?)?;
    let subject = next("subject")?;
    let spki = next("SPKI")?;
    let [not_before, not_after] = validity[..] else {
        return Err(reject::new(RejectClass::Other, "shim: validity shape"));
    };
    let parsed = &cert.tbs_certificate();
    Ok(FieldView {
        serial: Some(content(serial)?.to_vec()),
        issuer: Some(original(issuer)),
        subject: Some(original(subject)),
        validity: Some(Validity {
            not_before: time(not_before, parsed.validity().not_before)?,
            not_after: time(not_after, parsed.validity().not_after)?,
        }),
        spki: Some(spki.to_vec()),
        extensions: Some(
            parsed
                .extensions()
                .map_or(&[][..], Vec::as_slice)
                .iter()
                .map(|e| Extension {
                    oid: e.extn_id.as_bytes().to_vec(),
                    critical: e.critical,
                    value: e.extn_value.as_bytes().to_vec(),
                })
                .collect(),
        ),
        ..FieldView::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the adapter cannot read is its own reject, which the diff layer
    /// tells from x509-cert's by the detail's prefix.
    #[test]
    fn a_shape_the_adapter_cannot_read_is_marked_as_the_shims() {
        let reject = elements(&[0x02, 0x01, 0x00]).expect_err("not a SEQUENCE");
        assert!(
            reject
                .detail
                .starts_with(certfuzz::diff::ADAPTER_DETAIL_PREFIX),
            "{}",
            reject.detail
        );
    }
}
