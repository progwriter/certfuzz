// SPDX-License-Identifier: Apache-2.0
//! The signature algorithm and key size of a key kind.
//!
//! Owns the mapping from [`KeyKind`] to what a target must declare to verify
//! the signature of that key. It must not contain request building or any
//! comparison.

#[cfg(feature = "ec")]
use crate::pki::Curve;
use crate::pki::KeyKind;
#[cfg(feature = "ml-dsa")]
use crate::pki::Level;
use certfuzz_target::SigAlg;

/// The [`SigAlg`] a key of `kind` signs with and its size in bits, as
/// [`Capabilities::supports`](certfuzz_target::Capabilities::supports) takes
/// them.
///
/// The pool's RSA keys always sign PKCS#1 v1.5 with SHA-256 whatever the
/// encoded AlgorithmIdentifier says. The size is the modulus or `p` for RSA
/// and DSA and 0 for the kinds whose size the algorithm fixes.
#[must_use]
pub fn signing(kind: KeyKind) -> (SigAlg, u32) {
    match kind {
        #[cfg(feature = "ed25519")]
        KeyKind::Ed25519 => (SigAlg::Ed25519, 0),
        #[cfg(feature = "ec")]
        KeyKind::Ecdsa(Curve::P256) => (SigAlg::EcdsaP256Sha256, 0),
        #[cfg(feature = "ec")]
        KeyKind::Ecdsa(Curve::P384) => (SigAlg::EcdsaP384Sha384, 0),
        #[cfg(feature = "ec")]
        KeyKind::Ecdsa(Curve::P521) => (SigAlg::EcdsaP521Sha512, 0),
        #[cfg(feature = "rsa")]
        KeyKind::Rsa(bits) => (SigAlg::RsaPkcs1Sha256, u32::from(bits)),
        #[cfg(feature = "weak-crypto")]
        KeyKind::RsaExponent3(bits) => (SigAlg::RsaPkcs1Sha256, u32::from(bits)),
        #[cfg(feature = "ml-dsa")]
        KeyKind::MlDsa(Level::L44) => (SigAlg::MlDsa44, 0),
        #[cfg(feature = "ml-dsa")]
        KeyKind::MlDsa(Level::L65) => (SigAlg::MlDsa65, 0),
        #[cfg(feature = "ml-dsa")]
        KeyKind::MlDsa(Level::L87) => (SigAlg::MlDsa87, 0),
        #[cfg(feature = "dsa")]
        KeyKind::Dsa => (SigAlg::DsaSha256, 2048),
    }
}

#[cfg(all(test, feature = "ed25519"))]
mod tests {
    use super::*;

    #[test]
    fn ed25519_signs_with_ed25519() {
        assert_eq!(signing(KeyKind::Ed25519), (SigAlg::Ed25519, 0));
    }

    #[cfg(feature = "rsa")]
    #[test]
    fn rsa_signs_pkcs1_sha256_and_keeps_its_size() {
        assert_eq!(signing(KeyKind::Rsa(3072)), (SigAlg::RsaPkcs1Sha256, 3072));
    }

    #[cfg(feature = "ec")]
    #[test]
    fn each_curve_signs_with_its_own_hash() {
        assert_eq!(
            signing(KeyKind::Ecdsa(Curve::P384)),
            (SigAlg::EcdsaP384Sha384, 0)
        );
        assert_eq!(
            signing(KeyKind::Ecdsa(Curve::P521)),
            (SigAlg::EcdsaP521Sha512, 0)
        );
    }
}
