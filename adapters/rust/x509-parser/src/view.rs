// SPDX-License-Identifier: Apache-2.0
//! The field view of a certificate x509-parser accepted.
//!
//! Names and the SPKI are cut from the input, not taken from the parser's
//! `raw` slices: those stop where the parser stopped, and the parser ignores
//! anything left inside a SEQUENCE after its last element, so a slice can be
//! shorter than the TLV it came from.

use certfuzz_target::{
    Bytes, Extension, FieldView, Provenance, Reject, RejectClass, Time, Validity,
};
use x509_parser::asn1_rs::{FromDer as _, Header};
use x509_parser::certificate::X509Certificate;

/// The whole TLV that starts at `part`, a subslice of `der`.
fn tlv<'a>(der: &'a [u8], part: &[u8]) -> Option<&'a [u8]> {
    let start = part.as_ptr().addr().checked_sub(der.as_ptr().addr())?;
    let from = der.get(start..)?;
    let (after_header, header) = Header::from_der(from).ok()?;
    let header_len = from.len().checked_sub(after_header.len())?;
    let len = header.length().definite().ok()?;
    from.get(..header_len.checked_add(len)?)
}

fn cut(der: &[u8], part: &[u8], what: &str) -> Result<Vec<u8>, Reject> {
    tlv(der, part).map(<[u8]>::to_vec).ok_or_else(|| Reject {
        class: RejectClass::Other,
        detail: format!("adapter: cannot locate the {what} TLV in the input"),
    })
}

fn name(der: &[u8], raw: &[u8], what: &str) -> Result<Bytes, Reject> {
    Ok(Bytes {
        der: cut(der, raw, what)?,
        provenance: Provenance::Original,
    })
}

/// The view of `cert`, which was parsed from `der`.
pub(crate) fn field_view(der: &[u8], cert: &X509Certificate<'_>) -> Result<FieldView, Reject> {
    let tbs = &cert.tbs_certificate;
    let time = |t: x509_parser::time::ASN1Time| Time {
        tlv: None,
        unix: t.timestamp(),
    };
    Ok(FieldView {
        serial: Some(tbs.raw_serial().to_vec()),
        issuer: Some(name(der, tbs.issuer.as_raw(), "issuer")?),
        subject: Some(name(der, tbs.subject.as_raw(), "subject")?),
        validity: Some(Validity {
            not_before: time(tbs.validity.not_before),
            not_after: time(tbs.validity.not_after),
        }),
        spki: Some(cut(der, tbs.subject_pki.raw, "SPKI")?),
        extensions: Some(
            cert.extensions()
                .iter()
                .map(|e| Extension {
                    oid: e.oid.as_bytes().to_vec(),
                    critical: e.critical,
                    value: e.value.to_vec(),
                })
                .collect(),
        ),
        ..FieldView::default()
    })
}
