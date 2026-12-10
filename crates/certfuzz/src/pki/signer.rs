// SPDX-License-Identifier: Apache-2.0
//! Signing keys behind one trait, and the built-in key families.

use super::algorithm::{Curve, Hash, Level};
use crate::asn1::Node;

/// What a signature was really made with, whatever the `AlgorithmIdentifier`
/// of the certificate says.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SigScheme {
    /// RSASSA-PKCS1-v1_5 with this hash.
    RsaPkcs1(Hash),
    /// RSASSA-PSS with this hash, MGF-1 on the same hash and a salt as long
    /// as the digest.
    RsaPss(Hash),
    /// ECDSA on this curve with this hash, which is the curve's own unless
    /// the signer was told otherwise.
    Ecdsa(Curve, Hash),
    /// Ed25519 in pure mode.
    Ed25519,
    /// ML-DSA of this parameter set.
    MlDsa(Level),
    /// DSA with SHA-256.
    Dsa,
}

/// The scheme and key size of a signer: what a verifier needs to be able to
/// check a signature, as opposed to what the certificate claims.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SignedWith {
    /// The scheme of the signatures.
    pub scheme: SigScheme,
    /// The size of the key in bits: the modulus for RSA, `p` for DSA, 0 for
    /// the schemes whose key size is fixed.
    pub bits: u32,
}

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

    /// What [`Signer::sign`] signs with, which may differ from what
    /// [`Signer::signature_algorithm`] says.
    fn signed_with(&self) -> SignedWith;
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
    /// The RSA key, if this is one.
    #[cfg(feature = "rsa")]
    pub fn rsa(&self) -> Option<&super::rsa::RsaSigner> {
        match self {
            Self::Rsa(key) => Some(key),
            #[cfg_attr(
                not(any(
                    feature = "ed25519",
                    feature = "ec",
                    feature = "ml-dsa",
                    feature = "dsa"
                )),
                expect(unreachable_patterns, reason = "RSA is the only family")
            )]
            _ => None,
        }
    }

    /// The same key signing with `algorithm` instead of its own, if it is
    /// an RSA key large enough for it (`RsaSigner::fits`).
    #[cfg_attr(
        not(feature = "rsa"),
        expect(unused_variables, reason = "only RSA keys sign in another scheme")
    )]
    pub fn signing_as(&self, algorithm: super::algorithm::SignatureAlgorithm) -> Option<Self> {
        #[cfg(feature = "rsa")]
        if let Some(rsa) = self.rsa().filter(|rsa| rsa.fits(algorithm)) {
            return Some(Self::Rsa(Box::new(rsa.clone().with_algorithm(algorithm))));
        }
        None
    }

    /// The DSA key, if this is one.
    #[cfg(feature = "dsa")]
    pub fn dsa(&self) -> Option<&super::dsa::DsaSigner> {
        match self {
            Self::Dsa(key) => Some(key),
            #[cfg_attr(
                not(any(
                    feature = "ed25519",
                    feature = "ec",
                    feature = "rsa",
                    feature = "ml-dsa"
                )),
                expect(unreachable_patterns, reason = "DSA is the only family")
            )]
            _ => None,
        }
    }

    /// The ECDSA key, if this is one.
    #[cfg(feature = "ec")]
    pub fn ecdsa(&self) -> Option<&super::ecdsa::EcdsaSigner> {
        match self {
            Self::Ecdsa(key) => Some(key),
            #[cfg_attr(
                not(any(
                    feature = "ed25519",
                    feature = "rsa",
                    feature = "ml-dsa",
                    feature = "dsa"
                )),
                expect(unreachable_patterns, reason = "ECDSA is the only family")
            )]
            _ => None,
        }
    }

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

    fn signed_with(&self) -> SignedWith {
        self.key().signed_with()
    }
}
