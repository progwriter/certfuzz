// SPDX-License-Identifier: Apache-2.0
//! ML-DSA keys and signatures (FIPS 204, RFC 9881) on the RustCrypto
//! `ml-dsa` crate.
//!
//! A key is its 32-octet seed (`ML-DSA.KeyGen_internal`), so the pool needs
//! no more than 32 octets from the stream of the key. Signatures are
//! deterministic by default (`rnd` is 32 zero octets) with the empty context
//! string, as RFC 9881 section 3 prescribes; [`MlDsaSigner::sign_hedged`]
//! draws `rnd` from a caller's source instead. The crate's `sign_mu_*`
//! functions are never used: the deterministic one panics when the rejection
//! loop gives up.
//!
//! The crate is built without its `pkcs8` and `getrandom` features: the
//! SubjectPublicKeyInfo is encoded here and nothing can draw OS randomness.

use super::algorithm::{Level, PublicKeyAlgorithm, SignatureAlgorithm};
use super::signer::{SigScheme, SignError, SignedWith, Signer};
use super::{public_key_algorithm, signature_algorithm};
use crate::asn1::{Node, bit_string, sequence};
use ::ml_dsa::{ExpandedSigningKey, MlDsa44, MlDsa65, MlDsa87, Seed};

// Boxed: an expanded ML-DSA-87 key is about 100 KiB, which would make every
// slot of the `KeyPool` (one `KeySigner` per slot) that large.
#[derive(Clone, Debug)]
enum Key {
    L44(Box<ExpandedSigningKey<MlDsa44>>),
    L65(Box<ExpandedSigningKey<MlDsa65>>),
    L87(Box<ExpandedSigningKey<MlDsa87>>),
}

/// Runs `$body` with `$key` bound to the key of whichever parameter set
/// `$signer` holds.
macro_rules! with_key {
    ($signer:expr, $key:ident => $body:expr) => {
        match &$signer.key {
            Key::L44($key) => $body,
            Key::L65($key) => $body,
            Key::L87($key) => $body,
        }
    };
}

/// An ML-DSA key. Signing is deterministic: the same key and message always
/// give the same signature.
#[derive(Clone, Debug)]
pub struct MlDsaSigner {
    key: Key,
}

fn failed(error: impl std::fmt::Display) -> SignError {
    SignError::Failed(error.to_string())
}

impl MlDsaSigner {
    /// The key of `level` whose seed (`xi` of FIPS 204 Algorithm 6) is
    /// `seed`.
    pub fn from_seed(level: Level, seed: &[u8; 32]) -> Self {
        let seed = Seed::from(*seed);
        let key = match level {
            Level::L44 => Key::L44(Box::new(ExpandedSigningKey::from_seed(&seed))),
            Level::L65 => Key::L65(Box::new(ExpandedSigningKey::from_seed(&seed))),
            Level::L87 => Key::L87(Box::new(ExpandedSigningKey::from_seed(&seed))),
        };
        Self { key }
    }

    /// A key of `level` whose seed is 32 octets from `rng`.
    pub fn generate(level: Level, rng: &mut impl rand_core::Rng) -> Self {
        let mut seed = [0; 32];
        rng.fill_bytes(&mut seed);
        Self::from_seed(level, &seed)
    }

    /// The parameter set of the key.
    pub fn level(&self) -> Level {
        match self.key {
            Key::L44(_) => Level::L44,
            Key::L65(_) => Level::L65,
            Key::L87(_) => Level::L87,
        }
    }

    /// The public key in the raw encoding of FIPS 204 Algorithm 22
    /// (`pkEncode`): 1312, 1952 or 2592 octets.
    pub fn public_key(&self) -> Vec<u8> {
        with_key!(self, key => key.verifying_key().encode().as_slice().to_vec())
    }

    /// The hedged signature of `message` (FIPS 204 Algorithm 2, the default
    /// variant): `rnd` is the first 32 octets `rng` yields, and the context
    /// string is empty.
    ///
    /// # Errors
    ///
    /// [`SignError`] if `rng` fails or the rejection loop of the signature
    /// gives up.
    pub fn sign_hedged(
        &self,
        message: &[u8],
        rng: &mut impl rand_core::TryCryptoRng,
    ) -> Result<Vec<u8>, SignError> {
        with_key!(self, key => key
            .sign_randomized(message, &[], rng)
            .map(|signature| signature.encode().as_slice().to_vec())
            .map_err(failed))
    }
}

impl Signer for MlDsaSigner {
    fn signature_algorithm(&self) -> Node {
        signature_algorithm(SignatureAlgorithm::MlDsa(self.level()))
    }

    fn subject_public_key_info(&self) -> Node {
        //= https://www.rfc-editor.org/rfc/rfc9881#section-4
        //= type=implementation
        //# Algorithm 22 in Section 7.2 of [FIPS204] defines the raw byte string
        //# encoding of an ML-DSA public key.  When used in a
        //# SubjectPublicKeyInfo type, the subjectPublicKey BIT STRING contains
        //# this raw byte string encoding of the public key.
        sequence(vec![
            public_key_algorithm(PublicKeyAlgorithm::MlDsa(self.level())),
            bit_string(&self.public_key(), 0),
        ])
    }

    /// The raw signature of FIPS 204 Algorithm 26 (`sigEncode`), which the
    /// BIT STRING of the signature holds: 2420, 3309 or 4627 octets.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        //= https://www.rfc-editor.org/rfc/rfc9881#section-3
        //= type=implementation
        //# The optional context string (ctx) parameter as defined in
        //# Section 5.2 of [FIPS204] is left to its default value: the empty
        //# string.
        with_key!(self, key => key
            .sign_deterministic(message, &[])
            .map(|signature| signature.encode().as_slice().to_vec())
            .map_err(failed))
    }

    fn signed_with(&self) -> SignedWith {
        SignedWith {
            scheme: SigScheme::MlDsa(self.level()),
            bits: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asn1::{EncodeLimits, Limits, collect_labels, encode, parse};
    use crate::pki::{KeyKind, KeyPool, SeedRng};
    use ::ml_dsa::{Signature, VerifyingKey};
    use rand_core::SeedableRng as _;
    use sha2::{Digest, Sha256};

    fn der(node: &Node) -> Vec<u8> {
        assert!(collect_labels(node).is_empty());
        encode(node, &EncodeLimits::default()).expect("encodes")
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    const LEVELS: [Level; 3] = [Level::L44, Level::L65, Level::L87];

    fn verifies_with<P: ::ml_dsa::MlDsaParams>(
        key: &VerifyingKey<P>,
        message: &[u8],
        signature: &[u8],
    ) -> bool {
        Signature::<P>::try_from(signature)
            .is_ok_and(|signature| key.verify_with_context(message, &[], &signature))
    }

    fn verifies(signer: &MlDsaSigner, message: &[u8], signature: &[u8]) -> bool {
        with_key!(signer, key => verifies_with(&key.verifying_key(), message, signature))
    }

    fn hex(text: &str) -> Vec<u8> {
        text.as_bytes()
            .chunks(2)
            .map(|pair| {
                u8::from_str_radix(std::str::from_utf8(pair).expect("ascii"), 16)
                    .expect("hex digits")
            })
            .collect()
    }

    fn rfc_seed() -> [u8; 32] {
        std::array::from_fn(|i| u8::try_from(i).expect("below 32"))
    }

    #[test]
    fn the_seed_of_rfc_9881_gives_the_public_keys_of_its_appendix_c_2() {
        //= https://www.rfc-editor.org/rfc/rfc9881#section-4
        //= type=test
        //# Algorithm 22 in Section 7.2 of [FIPS204] defines the raw byte string
        //# encoding of an ML-DSA public key.  When used in a
        //# SubjectPublicKeyInfo type, the subjectPublicKey BIT STRING contains
        //# this raw byte string encoding of the public key.
        // The SHA-256 of the DER of each public key of appendix C.2, which
        // the RFC derives from the seed 000102...1e1f.
        for (level, size, want) in [
            (
                Level::L44,
                1334,
                "837832708c5236d951581f1fddf2b79991b3424a0486d16da1ddad0fd69701be",
            ),
            (
                Level::L65,
                1974,
                "b8b62131bfbe84433efb2273d7f5b87f7a22854a2cfd366fc2aead86d837c52d",
            ),
            (
                Level::L87,
                2614,
                "07e57c4f14dbad1267f621ec3777b4e2e6c4fbc4c22fbb87510ff8e0b3c6a642",
            ),
        ] {
            let spki = der(&MlDsaSigner::from_seed(level, &rfc_seed()).subject_public_key_info());
            assert_eq!(spki.len(), size, "{level:?}");
            assert_eq!(sha256_hex(&spki), want, "{level:?}");
        }
    }

    #[test]
    fn the_signature_over_the_example_certificate_of_rfc_9881_is_ours() {
        //= https://www.rfc-editor.org/rfc/rfc9881#section-3
        //= type=test
        //# The optional context string (ctx) parameter as defined in
        //# Section 5.2 of [FIPS204] is left to its default value: the empty
        //# string.
        // The TBSCertificate of each self-signed example of appendix C.3 is
        // a prefix, the SubjectPublicKeyInfo of C.2 and a suffix (the
        // extensions); the prefix and the suffix are the RFC's octets. The
        // signatureValue of the RFC is deterministic ML-DSA with the empty
        // context, so signing the TBSCertificate reproduces it: the SHA-256
        // of its octets is below.
        let prefix = |oid_tail: &str, length: &str| {
            format!(
                "{length}a0030201020214159ffe6f22fd5cc42c524df6fd5e28d0de38f34e300b0609608648016503040{oid_tail}\
                 3022310d300b060355040a1304494554463111300f060355040313084c414d5053205747\
                 301e170d3230303230333034333231305a170d3430303132393034333231305a\
                 3022310d300b060355040a1304494554463111300f060355040313084c414d5053205747"
            )
        };
        let suffix = |key_identifier: &str| {
            format!(
                "a3423040300e0603551d0f0101ff040403020186300f0603551d130101ff040530030101ff\
                 301d0603551d0e0416041{key_identifier}"
            )
        };
        let cases = [
            (
                Level::L44,
                prefix("311", "3082060a"),
                suffix("4329a07b1fabb48f52a309f11a1898f848e2322ff"),
                "64b6618f3e11592680a1c85c5a01317f5e8f1f63f5d7ec23c5d8e52c78b1a517",
            ),
            (
                Level::L65,
                prefix("312", "3082088a"),
                suffix("41b0563e3cd3346149c8c9ebcf23b0a4e5a900eea"),
                "ec33ebaedbfbce8d249e4a65d2bdba48e620b2769ec9816ca878e273eb29c15d",
            ),
            (
                Level::L87,
                prefix("313", "30820b0a"),
                suffix("489886750b57c24db3fc012e61ede59753337374f"),
                "2d51357c1b3b41b07f4670ba60ee1227351dc495062fa05d827309e78537501b",
            ),
        ];
        for (level, prefix, suffix, want) in cases {
            let key = MlDsaSigner::from_seed(level, &rfc_seed());
            let mut tbs = hex(&prefix);
            tbs.extend(der(&key.subject_public_key_info()));
            tbs.extend(hex(&suffix));
            let signature = key.sign(&tbs).expect("signs");
            assert_eq!(sha256_hex(&signature), want, "{level:?}");
            assert!(verifies(&key, &tbs, &signature));
        }
    }

    #[test]
    fn signatures_have_the_sizes_of_the_parameter_sets_and_verify_with_the_crates_verifier() {
        for (level, public, signature_size) in [
            (Level::L44, 1312, 2420),
            (Level::L65, 1952, 3309),
            (Level::L87, 2592, 4627),
        ] {
            let key = MlDsaSigner::from_seed(level, &[9; 32]);
            assert_eq!(key.level(), level);
            assert_eq!(key.public_key().len(), public, "{level:?}");
            let signature = key.sign(b"tbs").expect("signs");
            assert_eq!(signature.len(), signature_size, "{level:?}");
            assert!(verifies(&key, b"tbs", &signature), "{level:?}");
            assert!(!verifies(&key, b"other", &signature), "{level:?}");
            let mut flipped = signature;
            flipped[0] ^= 1;
            assert!(!verifies(&key, b"tbs", &flipped), "{level:?}");
        }
    }

    #[test]
    fn signing_is_deterministic_and_a_function_of_the_message() {
        let key = MlDsaSigner::from_seed(Level::L44, &[1; 32]);
        let first = key.sign(b"tbs").expect("signs");
        assert_eq!(key.sign(b"tbs").expect("signs"), first);
        assert_ne!(key.sign(b"other").expect("signs"), first);
        let other = MlDsaSigner::from_seed(Level::L44, &[2; 32]);
        assert_ne!(other.sign(b"tbs").expect("signs"), first);
        assert_eq!(
            der(&key.signature_algorithm()),
            hex("300b0609608648016503040311")
        );
    }

    #[test]
    fn hedged_signatures_follow_the_stream_and_verify() {
        let key = MlDsaSigner::from_seed(Level::L44, &[1; 32]);
        let hedged = |seed: u8| {
            key.sign_hedged(b"tbs", &mut SeedRng::from_seed([seed; 32]))
                .expect("signs")
        };
        let first = hedged(7);
        assert_eq!(hedged(7), first);
        assert_ne!(hedged(8), first);
        assert_ne!(first, key.sign(b"tbs").expect("signs"));
        assert!(verifies(&key, b"tbs", &first));
        assert!(verifies(&key, b"tbs", &hedged(8)));
    }

    #[test]
    fn keys_read_back_as_der_without_facts() {
        for level in LEVELS {
            let key = MlDsaSigner::from_seed(level, &[5; 32]);
            let spki = der(&key.subject_public_key_info());
            let parsed = parse(&spki, Limits::default()).expect("parses");
            assert!(parsed.nodes().iter().all(|n| n.facts.is_empty()));
        }
    }

    #[test]
    fn the_pool_gives_the_same_key_for_the_same_seed_and_index() {
        let spki = |seed: u64, index: u8, level: Level| {
            der(&KeyPool::new(seed)
                .signer(KeyKind::MlDsa(level), index)
                .expect("in range")
                .subject_public_key_info())
        };
        for level in LEVELS {
            assert_eq!(spki(1, 2, level), spki(1, 2, level));
            assert_ne!(spki(1, 2, level), spki(1, 3, level));
            assert_ne!(spki(1, 2, level), spki(2, 2, level));
        }
        assert_ne!(spki(1, 2, Level::L44), spki(1, 2, Level::L65)[..1334]);
    }

    #[test]
    fn key_zero_of_pool_zero_is_pinned() {
        // A change of these values is a change of every stored key: a
        // Cargo.lock bump (ml-dsa) or a code change altered key derivation.
        // Each is the SHA-256 of the SubjectPublicKeyInfo.
        let pool = KeyPool::new(0);
        for (level, want) in [
            (
                Level::L44,
                "c46f9b632c32cd8c86a0381b5617b3f0de05ee735072b3b18d8bfdea10b2252b",
            ),
            (
                Level::L65,
                "d75c24a1e094c391753bfd6ea5bc9573071dd559c94a560e8c8b36063abe379c",
            ),
            (
                Level::L87,
                "42e0d1300ebbb78da6567f454ed2e6f2f9c15fc293aaeada084c824807bffd81",
            ),
        ] {
            let key = pool.signer(KeyKind::MlDsa(level), 0).expect("in range");
            let got = sha256_hex(&der(&key.subject_public_key_info()));
            assert_eq!(got, want, "{level:?}");
        }
    }
}
