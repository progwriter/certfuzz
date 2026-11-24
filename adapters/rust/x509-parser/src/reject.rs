// SPDX-License-Identifier: Apache-2.0
//! Mapping of x509-parser's errors to [`Reject`]s. The class is for grouping
//! only; the detail is the stack's own message.

use certfuzz_adapter::{Reject, RejectClass};
use x509_parser::error::X509Error;
use x509_parser::nom::Err;

/// The class of an x509-parser error.
pub(crate) fn class(error: &X509Error) -> RejectClass {
    match error {
        X509Error::Der(_) | X509Error::NomError(_) => RejectClass::Encoding,
        X509Error::InvalidVersion
        | X509Error::InvalidSerial
        | X509Error::InvalidX509Name
        | X509Error::InvalidSPKI
        | X509Error::InvalidSubjectUID
        | X509Error::InvalidIssuerUID
        | X509Error::InvalidExtensions
        | X509Error::InvalidAttributes
        | X509Error::InvalidSignatureValue
        | X509Error::InvalidTbsCertificate
        | X509Error::InvalidUserCertificate
        | X509Error::InvalidCertificate => RejectClass::Structure,
        X509Error::DuplicateExtensions | X509Error::DuplicateAttributes => RejectClass::Policy,
        X509Error::InvalidAlgorithmIdentifier | X509Error::SignatureUnsupportedAlgorithm => {
            RejectClass::Algorithm
        }
        X509Error::InvalidDate => RejectClass::Time,
        X509Error::SignatureVerificationError => RejectClass::Signature,
        X509Error::Generic | X509Error::InvalidNumber => RejectClass::Other,
    }
}

pub(crate) fn from_error(error: &X509Error) -> Reject {
    Reject {
        class: class(error),
        detail: format!("{error:?}"),
    }
}

/// A rejection from a nom result; `Incomplete` means the input ended early.
pub(crate) fn from_nom(error: &Err<X509Error>) -> Reject {
    match error {
        Err::Error(e) | Err::Failure(e) => from_error(e),
        Err::Incomplete(needed) => Reject {
            class: RejectClass::Encoding,
            detail: format!("Incomplete({needed:?})"),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use x509_parser::error::X509Error as E;
    use x509_parser::nom::error::ErrorKind;

    #[test]
    fn maps_representative_errors() {
        assert_eq!(
            class(&E::SignatureVerificationError),
            RejectClass::Signature
        );
        assert_eq!(
            class(&E::SignatureUnsupportedAlgorithm),
            RejectClass::Algorithm
        );
        assert_eq!(class(&E::InvalidDate), RejectClass::Time);
        assert_eq!(class(&E::DuplicateExtensions), RejectClass::Policy);
        assert_eq!(class(&E::InvalidSerial), RejectClass::Structure);
        assert_eq!(class(&E::NomError(ErrorKind::Eof)), RejectClass::Encoding);
    }

    #[test]
    fn keeps_the_stacks_detail_and_maps_nom_wrappers() {
        let r = from_nom(&Err::Error(E::InvalidSerial));
        assert_eq!(
            (r.class, r.detail.as_str()),
            (RejectClass::Structure, "InvalidSerial")
        );
        let r = from_nom(&Err::Failure(E::InvalidDate));
        assert_eq!(r.class, RejectClass::Time);
        let r = from_nom(&Err::Incomplete(x509_parser::nom::Needed::Unknown));
        assert_eq!(r.class, RejectClass::Encoding);
        assert!(r.detail.starts_with("Incomplete"), "{}", r.detail);
    }
}
