// SPDX-License-Identifier: Apache-2.0
//! Signing keys behind one trait, and the built-in key families.

use crate::asn1::Node;

/// Why a signature could not be made.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SignError {
    /// The key or the backend refused to sign.
    #[error("signing failed: {0}")]
    Failed(String),
    /// The key is too small for the padding of the signature scheme, which
    /// needs `needed` octets where the key has `available`.
    #[error("key too small: the encoded message needs {needed} octets, the key gives {available}")]
    KeyTooSmall {
        /// The octets the encoded message needs.
        needed: usize,
        /// The octets the key's modulus allows for it.
        available: usize,
    },
}

/// A key that signs and describes itself, so that a certificate can be built
/// around it.
///
/// [`KeySigner`] holds the built-in keys. The trait exists for a second
/// implementation, a signer injected by the issuance differential, which
/// signs with a stack under test.
pub trait Signer {
    /// The `AlgorithmIdentifier` of the signatures, for the `signature` field
    /// of the TBSCertificate and for `signatureAlgorithm`.
    fn signature_algorithm(&self) -> Node;

    /// The SubjectPublicKeyInfo of the key.
    fn subject_public_key_info(&self) -> Node;

    /// The signature over `message`, which the signatureValue BIT STRING
    /// holds: for Ed25519 its 64 octets, for ECDSA the DER of the
    /// `ECDSA-Sig-Value`, for RSA the `k` octets of the modulus length, for ML-DSA the raw
    /// signature. A caller that wants another encoding of it (a
    /// non-minimal INTEGER) takes the parts from the key type instead, for
    /// example `EcdsaSigner::sign_parts`.
    ///
    /// # Errors
    ///
    /// [`SignError`] if the key cannot sign.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError>;
}

/// The INTEGER of a non-negative big-endian magnitude, minimal.
#[cfg(any(feature = "ec", feature = "rsa", feature = "dsa"))]
pub(super) fn unsigned(magnitude: &[u8]) -> Node {
    let mut twos_complement = vec![0];
    twos_complement.extend_from_slice(magnitude);
    crate::asn1::integer_bytes(&twos_complement)
}

/// `octets` without the leading zeros of a fixed-width integer, which is the
/// magnitude [`unsigned`] takes.
#[cfg(any(feature = "rsa", feature = "dsa"))]
pub(super) fn magnitude(octets: &[u8]) -> Vec<u8> {
    let zeros = octets.iter().take_while(|&&b| b == 0).count();
    octets.get(zeros..).unwrap_or_default().to_vec()
}

/// The built-in keys, one variant per enabled family. The keys are boxed:
/// they range from tens of octets to hundreds, so unboxed the enum would
/// be as large as its largest enabled family, in every pool slot.
///
/// Without any family feature there is no value of this type.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum KeySigner {
    /// An Ed25519 key.
    #[cfg(feature = "ed25519")]
    Ed25519(Box<super::ed25519::Ed25519Signer>),
    /// An ECDSA key.
    #[cfg(feature = "ec")]
    Ecdsa(Box<super::ecdsa::EcdsaSigner>),
    /// An RSA key.
    #[cfg(feature = "rsa")]
    Rsa(Box<super::rsa::RsaSigner>),
    /// An ML-DSA key.
    #[cfg(feature = "ml-dsa")]
    MlDsa(super::ml_dsa::MlDsaSigner),
    /// A DSA key.
    #[cfg(feature = "dsa")]
    Dsa(Box<super::dsa::DsaSigner>),
}

impl KeySigner {
    fn key(&self) -> &dyn Signer {
        match self {
            #[cfg(feature = "ed25519")]
            Self::Ed25519(key) => key.as_ref(),
            #[cfg(feature = "ec")]
            Self::Ecdsa(key) => key.as_ref(),
            #[cfg(feature = "rsa")]
            Self::Rsa(key) => key.as_ref(),
            #[cfg(feature = "ml-dsa")]
            Self::MlDsa(key) => key,
            #[cfg(feature = "dsa")]
            Self::Dsa(key) => key.as_ref(),
            #[cfg(not(any(
                feature = "ed25519",
                feature = "ec",
                feature = "rsa",
                feature = "ml-dsa",
                feature = "dsa"
            )))]
            _ => match *self {},
        }
    }
}

impl Signer for KeySigner {
    fn signature_algorithm(&self) -> Node {
        self.key().signature_algorithm()
    }

    fn subject_public_key_info(&self) -> Node {
        self.key().subject_public_key_info()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        self.key().sign(message)
    }
}
