// SPDX-License-Identifier: Apache-2.0
//! Mapping of the `der` crate's errors to [`Reject`]s. The class is for
//! grouping only; the detail is the stack's own message.

use certfuzz_adapter::{Reject, RejectClass};
use x509_cert::der::{Error, ErrorKind, Tag};

/// The class of a decoding error.
pub(crate) fn class(error: &Error) -> RejectClass {
    match error.kind() {
        ErrorKind::DateTime
        | ErrorKind::Value {
            tag: Tag::UtcTime | Tag::GeneralizedTime,
        } => RejectClass::Time,
        ErrorKind::TagUnexpected { .. }
        | ErrorKind::TagUnknown { .. }
        | ErrorKind::SetOrdering
        | ErrorKind::Value { .. } => RejectClass::Structure,
        ErrorKind::EncodingRules
        | ErrorKind::Incomplete { .. }
        | ErrorKind::IndefiniteLength
        | ErrorKind::Length { .. }
        | ErrorKind::NestingDepth
        | ErrorKind::Noncanonical { .. }
        | ErrorKind::OidMalformed
        | ErrorKind::Overflow
        | ErrorKind::Overlength
        | ErrorKind::Reader
        | ErrorKind::TagNumberInvalid
        | ErrorKind::TrailingData { .. }
        | ErrorKind::Utf8(_) => RejectClass::Encoding,
        _ => RejectClass::Other,
    }
}

pub(crate) fn from_der(error: &Error) -> Reject {
    Reject {
        class: class(error),
        detail: error.to_string(),
    }
}

pub(crate) fn new(class: RejectClass, detail: impl Into<String>) -> Reject {
    Reject {
        class,
        detail: detail.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use x509_cert::der::Decode;
    use x509_cert::der::asn1::Null;

    fn kind_of(bytes: &[u8]) -> Error {
        Null::from_der(bytes).expect_err("malformed")
    }

    #[test]
    fn maps_representative_errors() {
        // Wrong tag, truncated, trailing byte, non-empty NULL.
        assert_eq!(class(&kind_of(&[0x02, 0x00])), RejectClass::Structure);
        assert_eq!(class(&kind_of(&[0x05])), RejectClass::Encoding);
        assert_eq!(class(&kind_of(&[0x05, 0x00, 0x00])), RejectClass::Encoding);
        assert_eq!(class(&kind_of(&[0x05, 0x01, 0x00])), RejectClass::Encoding);
    }

    #[test]
    fn keeps_the_stacks_message() {
        let r = from_der(&kind_of(&[0x05, 0x00, 0x00]));
        assert!(!r.detail.is_empty());
        assert_eq!(new(RejectClass::Time, "x").class, RejectClass::Time);
    }
}
