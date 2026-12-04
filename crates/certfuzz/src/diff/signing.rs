// SPDX-License-Identifier: Apache-2.0
//! The signature algorithm and key size of a signature scheme.
//!
//! Owns the mapping from what a case was signed with to what a target must
//! declare to verify it. It must not contain request building or any
//! comparison.

use crate::pki::{Curve, Hash, Level, SigScheme, SignedWith};
use certfuzz_adapter::SigAlg;

/// The [`SigAlg`] a certificate signed with `signed_with` needs a target to
/// declare, and the key size in bits, as
/// [`Capabilities::supports`](certfuzz_adapter::Capabilities::supports) takes
/// them.
///
/// This is what the signer did, not what the `AlgorithmIdentifier` says. A
/// [`SigAlg`] names only the curve and hash pairs of the Baseline
/// Requirements, so ECDSA with another hash is gated as the curve's own
/// algorithm, and also by the algorithm of the hash (`extra_hash`): a target that cannot do the hash
/// at all has not seen the case, and a `Unsupported` answer from one that
/// declares both is a contract violation like any other.
#[must_use]
pub fn signing(signed_with: &SignedWith) -> (SigAlg, u32) {
    let alg = match signed_with.scheme {
        #[cfg(feature = "weak-crypto")]
        SigScheme::RsaPkcs1(Hash::Sha1) => SigAlg::RsaPkcs1Sha1,
        SigScheme::RsaPkcs1(Hash::Sha256) => SigAlg::RsaPkcs1Sha256,
        SigScheme::RsaPkcs1(Hash::Sha384) => SigAlg::RsaPkcs1Sha384,
        SigScheme::RsaPkcs1(Hash::Sha512) => SigAlg::RsaPkcs1Sha512,
        #[cfg(feature = "weak-crypto")]
        SigScheme::RsaPss(Hash::Sha1) => SigAlg::RsaPssSha1,
        SigScheme::RsaPss(Hash::Sha256) => SigAlg::RsaPssSha256,
        SigScheme::RsaPss(Hash::Sha384) => SigAlg::RsaPssSha384,
        SigScheme::RsaPss(Hash::Sha512) => SigAlg::RsaPssSha512,
        SigScheme::Ecdsa(Curve::P256, _) => SigAlg::EcdsaP256Sha256,
        SigScheme::Ecdsa(Curve::P384, _) => SigAlg::EcdsaP384Sha384,
        SigScheme::Ecdsa(Curve::P521, _) => SigAlg::EcdsaP521Sha512,
        SigScheme::Ed25519 => SigAlg::Ed25519,
        SigScheme::MlDsa(Level::L44) => SigAlg::MlDsa44,
        SigScheme::MlDsa(Level::L65) => SigAlg::MlDsa65,
        SigScheme::MlDsa(Level::L87) => SigAlg::MlDsa87,
        SigScheme::Dsa => SigAlg::DsaSha256,
    };
    (alg, signed_with.bits)
}

/// For ECDSA signed with a hash that is not the curve's own, the
/// [`SigAlg`] of the Baseline Requirements pair that uses that hash, which
/// a target must declare as well. `None` for the curve's own hash, other
/// schemes and a hash that no pair uses (SHA-1).
pub(super) fn extra_hash(signed_with: &SignedWith) -> Option<SigAlg> {
    let SigScheme::Ecdsa(_, hash) = signed_with.scheme else {
        return None;
    };
    let alg = match hash {
        #[cfg(feature = "weak-crypto")]
        Hash::Sha1 => return None,
        Hash::Sha256 => SigAlg::EcdsaP256Sha256,
        Hash::Sha384 => SigAlg::EcdsaP384Sha384,
        Hash::Sha512 => SigAlg::EcdsaP521Sha512,
    };
    (alg != signing(signed_with).0).then_some(alg)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(scheme: SigScheme, bits: u32) -> SignedWith {
        SignedWith { scheme, bits }
    }

    #[test]
    fn the_scheme_and_the_bits_of_the_signer_are_what_a_target_needs() {
        assert_eq!(signing(&with(SigScheme::Ed25519, 0)), (SigAlg::Ed25519, 0));
        assert_eq!(
            signing(&with(SigScheme::RsaPkcs1(Hash::Sha256), 3072)),
            (SigAlg::RsaPkcs1Sha256, 3072)
        );
        assert_eq!(
            signing(&with(SigScheme::RsaPss(Hash::Sha384), 4096)),
            (SigAlg::RsaPssSha384, 4096)
        );
        assert_eq!(
            signing(&with(SigScheme::Dsa, 2048)),
            (SigAlg::DsaSha256, 2048)
        );
    }

    #[test]
    fn ecdsa_is_gated_by_its_curve_whatever_the_hash() {
        assert_eq!(
            signing(&with(SigScheme::Ecdsa(Curve::P384, Hash::Sha384), 0)),
            (SigAlg::EcdsaP384Sha384, 0)
        );
        assert_eq!(
            signing(&with(SigScheme::Ecdsa(Curve::P256, Hash::Sha384), 0)),
            (SigAlg::EcdsaP256Sha256, 0)
        );
    }

    #[test]
    fn a_mismatched_hash_needs_the_algorithm_of_that_hash_too() {
        let ecdsa = |curve, hash| extra_hash(&with(SigScheme::Ecdsa(curve, hash), 0));
        assert_eq!(ecdsa(Curve::P256, Hash::Sha256), None);
        assert_eq!(ecdsa(Curve::P384, Hash::Sha384), None);
        assert_eq!(
            ecdsa(Curve::P256, Hash::Sha384),
            Some(SigAlg::EcdsaP384Sha384)
        );
        assert_eq!(
            ecdsa(Curve::P384, Hash::Sha256),
            Some(SigAlg::EcdsaP256Sha256)
        );
        assert_eq!(extra_hash(&with(SigScheme::Ed25519, 0)), None);
    }

    #[cfg(all(feature = "ed25519", feature = "rsa"))]
    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn a_case_records_what_its_issuer_key_signs_with() {
        use crate::engine::{Budget, Tail, TestCase};
        use crate::pki::{KeyKind, KeyPool, Profile, Rfc5280, Violations};

        let pool = KeyPool::new(1);
        for (kind, want) in [
            (KeyKind::Ed25519, (SigAlg::Ed25519, 0)),
            (KeyKind::Rsa(2048), (SigAlg::RsaPkcs1Sha256, 2048)),
        ] {
            let profile = Rfc5280::new(kind).with_violations(Violations::Never);
            let mut tc = TestCase::replay(Vec::new(), Tail::Simplest, Budget::default());
            let case = profile.generate(&mut tc, &pool).expect("generates");
            assert_eq!(signing(&case.signed_with), want, "{kind:?}");
        }
        // An RSA key that signs with another algorithm is gated by that one.
        let profile = Rfc5280::new(KeyKind::Rsa(2048)).with_violations(Violations::Never);
        let mut seen = std::collections::BTreeSet::new();
        for seed in 0..200 {
            let mut tc = TestCase::random(seed, Budget::default());
            let case = profile.generate(&mut tc, &pool).expect("generates");
            let (alg, bits) = signing(&case.signed_with);
            assert_eq!(bits, 2048);
            seen.insert(alg.as_str());
        }
        let want = [
            "rsa-pkcs1-sha256",
            "rsa-pkcs1-sha384",
            "rsa-pkcs1-sha512",
            "rsa-pss-sha256",
            "rsa-pss-sha384",
            "rsa-pss-sha512",
        ];
        assert_eq!(seen, want.into_iter().collect());
    }
}
