// SPDX-License-Identifier: Apache-2.0
//! Mapping of webpki's parse errors to [`Reject`]s. The class is for grouping
//! only; the detail is webpki's own error name.
//!
//! webpki reads the first element of the TBSCertificate as the version and
//! reports anything it cannot read there, a malformed or absent first
//! element included, as `UnsupportedCertVersion`, which this maps to
//! [`RejectClass::Policy`]. A rejection of that kind is therefore not
//! evidence that the version field was the problem.

use crate::tlv;
use certfuzz_adapter::{Reject, RejectClass};
use webpki::{DerTypeId, Error};

/// Whether the bytes after the SPKI start an issuer or subject unique ID.
/// webpki refuses them but reports only that the `[3]` extensions are not
/// where it expects them, which it also says for any other stray element.
fn has_unique_id(der: &[u8]) -> bool {
    matches!(tlv::walk(der).after_spki, Some(tag) if matches!(tag & 0xdf, 0x81 | 0x82))
}

/// The rejection for a parse error from webpki, with `der` the input it
/// refused.
pub(crate) fn from_error(error: &Error, der: &[u8]) -> Reject {
    let mut detail = format!("{error:?}");
    let class = match error {
        Error::BadDer => RejectClass::Encoding,
        Error::BadDerTime => RejectClass::Time,
        Error::TrailingData(DerTypeId::Certificate | DerTypeId::SignedData) => {
            RejectClass::Encoding
        }
        Error::TrailingData(DerTypeId::CertificateExtensions) if has_unique_id(der) => {
            detail.push_str(" (adapter: unique ID after the SPKI)");
            RejectClass::Policy
        }
        Error::TrailingData(_) | Error::MalformedExtensions => RejectClass::Structure,
        Error::UnsupportedCertVersion
        | Error::UnsupportedCriticalExtension
        | Error::ExtensionValueInvalid => RejectClass::Policy,
        Error::SignatureAlgorithmMismatch => RejectClass::Algorithm,
        _ => RejectClass::Other,
    };
    Reject { class, detail }
}

pub(crate) fn other(detail: String) -> Reject {
    Reject {
        class: RejectClass::Other,
        detail,
    }
}
