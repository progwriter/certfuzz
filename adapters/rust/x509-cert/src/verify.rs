// SPDX-License-Identifier: Apache-2.0
//! The verify dispatch: the RustCrypto verifier for the certificate's
//! signature algorithm, over the TBSCertificate bytes of the input.
//!
//! x509-cert has no verification, so this is certfuzz's reference oracle and
//! its policy is the adapter's, not the stack's:
//!
//! - The signatureAlgorithm element must be one of the encodings of a declared
//!   algorithm: the Baseline Requirements 7.1.3.2 identifier certfuzz's `pki`
//!   emits, or, for RSASSA-PKCS1-v1_5 and the hash and MGF1 hash identifiers
//!   of RSASSA-PSS, the same with the NULL parameters absent, which RFC 4055
//!   (sections 2.1 and 5) says a verifier MUST accept. Any other encoding of
//!   the same algorithm (explicit PSS defaults, ECDSA with a NULL) is
//!   rejected as unknown.
//! - TBSCertificate.signature must name the same algorithm (RFC 5280
//!   4.1.1.2).
//! - The issuer key must be of the matching kind with the parameters its
//!   algorithm takes: RSA with NULL, EC with the named curve of the
//!   algorithm, Ed25519 and ML-DSA with none, DSA with p, q and g.
//! - Ed25519 verifies with `verify_strict`, which refuses small-order keys
//!   and non-canonical signatures that RFC 8032 permits.
//! - RSA keys go through `rsa::PublicKey::new`, which takes moduli of 1024
//!   to 8192 bits and refuses an exponent above 2^33 - 1.
//! - DSA keys must have a modulus of exactly 2048 bits and g and y below it.
//!   There is no domain check beyond that: g = 1 and g = p - 1 are accepted
//!   as parameters (FIPS 186-4 4.1 asks for 1 < g < p and g of order q, which
//!   the `dsa` crate does not check either), so the verdict on such a key is
//!   the crate's, not a statement about DSA.
//! - An issuer key whose AlgorithmIdentifier is id-RSASSA-PSS (RFC 4055
//!   section 1.2 allows it, to restrict a key to PSS) is rejected: the only
//!   RSA key OID the adapter takes is rsaEncryption, which is what the
//!   Baseline Requirements allow and what certfuzz generates.

use certfuzz_target::{KeySizes, Reject, RejectClass, SigAlg};
use x509_cert::Certificate;
use x509_cert::der::Any;
use x509_cert::der::asn1::{AnyRef, UintRef};
use x509_cert::der::oid::ObjectIdentifier;
use x509_cert::der::{Decode, Encode, Reader, SliceReader, Tag, Tagged};
use x509_cert::spki::SubjectPublicKeyInfoOwned;

use crate::reject::new;
use crate::view::elements;

const RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const SECP256R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const SECP521R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");
const ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
const ML_DSA_44: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.17");
const ML_DSA_65: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.18");
const ML_DSA_87: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.19");
const DSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10040.4.1");

/// What the RustCrypto verifiers accept for [`certfuzz_target::Op::Verify`].
///
/// RSA: `rsa::PublicKey::new` takes moduli of 1024 to 8192 bits. RSASSA-PSS
/// with SHA-512 needs an encoded message of at least 2 * 64 + 2 = 130 octets
/// (RFC 8017 9.1.1 step 3), so a modulus of at least 1034 bits. DSA: `dsa`
/// takes `p` of 1024 (q of 160 bits), 2048 or 3072 bits; only the 2048-bit
/// set of certfuzz's keys is declared, which the tests exercise.
pub(crate) fn algorithms() -> Vec<(SigAlg, Option<KeySizes>)> {
    SigAlg::ALL
        .iter()
        .map(|&alg| {
            let sizes = |min_bits, max_bits| Some(KeySizes { min_bits, max_bits });
            let key_sizes = match alg {
                SigAlg::RsaPssSha512 => sizes(1034, 8192),
                SigAlg::DsaSha256 => sizes(2048, 2048),
                _ if alg.has_key_sizes() => sizes(1024, 8192),
                _ => None,
            };
            (alg, key_sizes)
        })
        .collect()
}

/// The AlgorithmIdentifier TLVs `alg` is accepted as: first the encoding
/// certfuzz's `pki` emits, then the ones RFC 4055 requires a verifier to
/// accept, with the NULL parameter of a hash or MGF1 hash identifier absent.
fn identifiers(alg: SigAlg) -> Vec<Vec<u8>> {
    let tlv = |tag: u8, parts: &[&[u8]]| -> Vec<u8> {
        let body: Vec<u8> = parts.concat();
        let len = u8::try_from(body.len()).expect("identifiers are short");
        [&[tag, len][..], &body].concat()
    };
    let oid = |content: &[u8]| tlv(0x06, &[content]);
    let null = [0x05, 0x00];
    let rsa = |last: u8| oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, last]);
    let sha2 = |last: u8| oid(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, last]);
    let hash_id = |hash: u8, with_null: bool| {
        let id = sha2(hash);
        if with_null {
            tlv(0x30, &[&id, &null])
        } else {
            tlv(0x30, &[&id])
        }
    };
    let pss = |hash: u8, salt: u8| -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for (hash_null, mgf_null) in [(true, true), (false, true), (true, false), (false, false)] {
            let hash_alg = hash_id(hash, hash_null);
            let mgf = tlv(0x30, &[&rsa(0x08), &hash_id(hash, mgf_null)]);
            let params = tlv(
                0x30,
                &[
                    &tlv(0xa0, &[&hash_alg]),
                    &tlv(0xa1, &[&mgf]),
                    &tlv(0xa2, &[&tlv(0x02, &[&[salt]])]),
                ],
            );
            out.push(tlv(0x30, &[&rsa(0x0a), &params]));
        }
        out
    };
    let pkcs1 = |last: u8| vec![tlv(0x30, &[&rsa(last), &null]), tlv(0x30, &[&rsa(last)])];
    let alone = |content: &[u8]| vec![tlv(0x30, &[&oid(content)])];
    let ecdsa = |last: u8| alone(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, last]);
    let nist = |last: u8| alone(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, last]);
    match alg {
        SigAlg::RsaPkcs1Sha1 => pkcs1(0x05),
        SigAlg::RsaPkcs1Sha256 => pkcs1(0x0b),
        SigAlg::RsaPkcs1Sha384 => pkcs1(0x0c),
        SigAlg::RsaPkcs1Sha512 => pkcs1(0x0d),
        // With SHA-1 every PSS parameter is its default, so the parameters
        // are an empty SEQUENCE.
        SigAlg::RsaPssSha1 => vec![tlv(0x30, &[&rsa(0x0a), &tlv(0x30, &[])])],
        SigAlg::RsaPssSha256 => pss(0x01, 32),
        SigAlg::RsaPssSha384 => pss(0x02, 48),
        SigAlg::RsaPssSha512 => pss(0x03, 64),
        SigAlg::EcdsaP256Sha256 => ecdsa(0x02),
        SigAlg::EcdsaP384Sha384 => ecdsa(0x03),
        SigAlg::EcdsaP521Sha512 => ecdsa(0x04),
        SigAlg::Ed25519 => alone(&[0x2b, 0x65, 0x70]),
        SigAlg::MlDsa44 => nist(0x11),
        SigAlg::MlDsa65 => nist(0x12),
        SigAlg::MlDsa87 => nist(0x13),
        SigAlg::DsaSha256 => nist(0x02),
    }
}

/// The algorithm an AlgorithmIdentifier TLV encodes.
fn algorithm_of(identifier: &[u8]) -> Option<SigAlg> {
    SigAlg::ALL
        .iter()
        .copied()
        .find(|&alg| identifiers(alg).iter().any(|i| i == identifier))
}

/// The OID a key of the algorithm's family has in a SubjectPublicKeyInfo,
/// and for EC the curve.
fn key_oid(alg: SigAlg) -> (ObjectIdentifier, Option<ObjectIdentifier>) {
    match alg {
        SigAlg::RsaPkcs1Sha1
        | SigAlg::RsaPkcs1Sha256
        | SigAlg::RsaPkcs1Sha384
        | SigAlg::RsaPkcs1Sha512
        | SigAlg::RsaPssSha1
        | SigAlg::RsaPssSha256
        | SigAlg::RsaPssSha384
        | SigAlg::RsaPssSha512 => (RSA_ENCRYPTION, None),
        SigAlg::EcdsaP256Sha256 => (EC_PUBLIC_KEY, Some(SECP256R1)),
        SigAlg::EcdsaP384Sha384 => (EC_PUBLIC_KEY, Some(SECP384R1)),
        SigAlg::EcdsaP521Sha512 => (EC_PUBLIC_KEY, Some(SECP521R1)),
        SigAlg::Ed25519 => (ED25519, None),
        SigAlg::MlDsa44 => (ML_DSA_44, None),
        SigAlg::MlDsa65 => (ML_DSA_65, None),
        SigAlg::MlDsa87 => (ML_DSA_87, None),
        SigAlg::DsaSha256 => (DSA, None),
    }
}

/// The unsigned INTEGERs of the SEQUENCE `tlv`, which must hold `count`.
fn uints(tlv: &[u8], count: usize) -> Option<Vec<&[u8]>> {
    let sequence = AnyRef::from_der(tlv).ok()?;
    if sequence.tag() != Tag::Sequence {
        return None;
    }
    let mut reader = SliceReader::new(sequence.value()).ok()?;
    let mut out = Vec::with_capacity(count);
    while !reader.is_finished() {
        out.push(UintRef::decode(&mut reader).ok()?.as_bytes());
    }
    (out.len() == count).then_some(out)
}

fn malformed(what: &str) -> Reject {
    new(RejectClass::Encoding, format!("malformed {what}"))
}

fn bad_signature(detail: &str) -> Reject {
    new(RejectClass::Signature, detail)
}

/// The parameters of the issuer key's AlgorithmIdentifier, for the families
/// whose parameters are fixed: NULL for RSA (RFC 3279 2.3.1), none for
/// Ed25519 (RFC 8410 3) and ML-DSA. EC curves and DSA parameters are checked
/// where they are used.
fn check_key_parameters(alg: SigAlg, parameters: Option<&Any>) -> Result<(), Reject> {
    let (_, curve) = key_oid(alg);
    let fits = match (alg, curve) {
        (_, Some(_)) | (SigAlg::DsaSha256, _) => true,
        (SigAlg::Ed25519 | SigAlg::MlDsa44 | SigAlg::MlDsa65 | SigAlg::MlDsa87, _) => {
            parameters.is_none()
        }
        _ => parameters.is_some_and(|p| p.tag() == Tag::Null && p.value().is_empty()),
    };
    if fits {
        Ok(())
    } else {
        Err(new(
            RejectClass::Algorithm,
            format!("issuer key parameters do not fit {alg:?}"),
        ))
    }
}

/// Verifies the signature of `cert`, parsed from `der`, under `spki`.
pub(crate) fn verify(der: &[u8], cert: &Certificate, spki: &[u8]) -> Result<(), Reject> {
    let parts = elements(der)?;
    let [tbs, algorithm, _] = parts[..] else {
        return Err(new(RejectClass::Other, "adapter: certificate shape"));
    };
    let unknown = |which: &str| {
        new(
            RejectClass::Algorithm,
            format!("{which} signature algorithm unknown to the adapter"),
        )
    };
    let alg = algorithm_of(algorithm).ok_or_else(|| unknown("outer"))?;
    let inner = cert
        .tbs_certificate()
        .signature()
        .to_der()
        .map_err(|e| crate::reject::from_der(&e))?;
    let inner_alg = algorithm_of(&inner).ok_or_else(|| unknown("TBSCertificate"))?;
    if inner_alg != alg {
        return Err(new(
            RejectClass::Algorithm,
            format!("TBSCertificate.signature is {inner_alg:?}, the outer algorithm {alg:?}"),
        ));
    }
    let key = SubjectPublicKeyInfoOwned::from_der(spki).map_err(|e| crate::reject::from_der(&e))?;
    let (oid, curve) = key_oid(alg);
    if key.algorithm.oid != oid {
        return Err(new(
            RejectClass::Algorithm,
            format!("issuer key {} does not fit {alg:?}", key.algorithm.oid),
        ));
    }
    if let Some(curve) = curve {
        let named = key
            .algorithm
            .parameters
            .as_ref()
            .and_then(|p| p.decode_as::<ObjectIdentifier>().ok());
        if named != Some(curve) {
            return Err(new(
                RejectClass::Algorithm,
                format!("issuer key curve does not fit {alg:?}"),
            ));
        }
    }
    check_key_parameters(alg, key.algorithm.parameters.as_ref())?;
    let public = key
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| malformed("issuer key BIT STRING"))?;
    let signature = cert
        .signature()
        .as_bytes()
        .ok_or_else(|| malformed("signature BIT STRING"))?;
    let params = key
        .algorithm
        .parameters
        .as_ref()
        .map(Encode::to_der)
        .transpose()
        .map_err(|e| crate::reject::from_der(&e))?;
    dispatch(alg, public, params.as_deref(), tbs, signature)
}

fn dispatch(
    alg: SigAlg,
    public: &[u8],
    params: Option<&[u8]>,
    message: &[u8],
    signature: &[u8],
) -> Result<(), Reject> {
    match alg {
        SigAlg::RsaPkcs1Sha1 => rsa::pkcs1::<sha1::Sha1>(public, message, signature),
        SigAlg::RsaPkcs1Sha256 => rsa::pkcs1::<sha2::Sha256>(public, message, signature),
        SigAlg::RsaPkcs1Sha384 => rsa::pkcs1::<sha2::Sha384>(public, message, signature),
        SigAlg::RsaPkcs1Sha512 => rsa::pkcs1::<sha2::Sha512>(public, message, signature),
        SigAlg::RsaPssSha1 => rsa::pss::<sha1::Sha1>(public, message, signature, 20),
        SigAlg::RsaPssSha256 => rsa::pss::<sha2::Sha256>(public, message, signature, 32),
        SigAlg::RsaPssSha384 => rsa::pss::<sha2::Sha384>(public, message, signature, 48),
        SigAlg::RsaPssSha512 => rsa::pss::<sha2::Sha512>(public, message, signature, 64),
        SigAlg::EcdsaP256Sha256 => ec::p256(public, message, signature),
        SigAlg::EcdsaP384Sha384 => ec::p384(public, message, signature),
        SigAlg::EcdsaP521Sha512 => ec::p521(public, message, signature),
        SigAlg::Ed25519 => ed25519(public, message, signature),
        SigAlg::MlDsa44 => ml_dsa::verify::<::ml_dsa::MlDsa44>(public, message, signature),
        SigAlg::MlDsa65 => ml_dsa::verify::<::ml_dsa::MlDsa65>(public, message, signature),
        SigAlg::MlDsa87 => ml_dsa::verify::<::ml_dsa::MlDsa87>(public, message, signature),
        SigAlg::DsaSha256 => dsa::verify(public, params, message, signature),
    }
}

mod rsa {
    use super::*;
    use ::rsa::{BoxedUint, Pkcs1v15Sign, Pss, PublicKey};
    use sha2::Digest;
    use sha2::digest::FixedOutputReset;
    use x509_cert::der::oid::AssociatedOid;

    pub(super) fn integer(octets: &[u8]) -> Result<BoxedUint, Reject> {
        let bits = octets.len().div_ceil(8) * 64;
        u32::try_from(bits)
            .ok()
            .and_then(|bits| BoxedUint::from_be_slice(octets, bits).ok())
            .ok_or_else(|| malformed("integer"))
    }

    /// The key of an RSAPublicKey. `PublicKey::new` refuses an exponent
    /// above 2^33 - 1, which RFC 8017 allows, so such a key is a policy
    /// reject here.
    fn key(public: &[u8]) -> Result<PublicKey, Reject> {
        let [n, e] = uints(public, 2).ok_or_else(|| malformed("RSAPublicKey"))?[..] else {
            return Err(malformed("RSAPublicKey"));
        };
        PublicKey::new(integer(n)?, integer(e)?)
            .map_err(|e| new(RejectClass::Policy, format!("RSA key refused: {e}")))
    }

    fn outcome(result: ::rsa::Result<()>) -> Result<(), Reject> {
        result.map_err(|e| bad_signature(&format!("RSA: {e}")))
    }

    pub(super) fn pkcs1<H: Digest + AssociatedOid>(
        public: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), Reject> {
        let key = key(public)?;
        outcome(key.verify(Pkcs1v15Sign::new::<H>(), &H::digest(message), signature))
    }

    /// The salt is as long as the hash, as the identifiers certfuzz emits say.
    pub(super) fn pss<H: Digest + FixedOutputReset>(
        public: &[u8],
        message: &[u8],
        signature: &[u8],
        salt: usize,
    ) -> Result<(), Reject> {
        let key = key(public)?;
        outcome(key.verify(
            Pss::<H>::new_with_salt(salt),
            &H::digest(message),
            signature,
        ))
    }
}

mod ec {
    use super::*;
    use ::p256::ecdsa::signature::Verifier as _;

    macro_rules! curve {
        ($name:ident, $krate:ident) => {
            pub(super) fn $name(
                public: &[u8],
                message: &[u8],
                signature: &[u8],
            ) -> Result<(), Reject> {
                let key = ::$krate::ecdsa::VerifyingKey::from_sec1_bytes(public)
                    .map_err(|_| malformed("EC point"))?;
                let signature = ::$krate::ecdsa::Signature::from_der(signature)
                    .map_err(|_| malformed("ECDSA signature"))?;
                key.verify(message, &signature)
                    .map_err(|e| bad_signature(&format!("ECDSA: {e}")))
            }
        };
    }
    curve!(p256, p256);
    curve!(p384, p384);
    curve!(p521, p521);
}

fn ed25519(public: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Reject> {
    let key: [u8; 32] = public.try_into().map_err(|_| malformed("Ed25519 key"))?;
    let key =
        ed25519_dalek::VerifyingKey::from_bytes(&key).map_err(|_| malformed("Ed25519 key"))?;
    let signature = ed25519_dalek::Signature::from_slice(signature)
        .map_err(|_| malformed("Ed25519 signature"))?;
    key.verify_strict(message, &signature)
        .map_err(|e| bad_signature(&format!("Ed25519: {e}")))
}

mod ml_dsa {
    use super::*;
    use ::ml_dsa::{EncodedVerifyingKey, MlDsaParams, Signature, VerifyingKey};

    pub(super) fn verify<P: MlDsaParams>(
        public: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), Reject> {
        let key = EncodedVerifyingKey::<P>::try_from(public)
            .map(|encoded| VerifyingKey::<P>::decode(&encoded))
            .map_err(|_| malformed("ML-DSA key"))?;
        let signature =
            Signature::<P>::try_from(signature).map_err(|_| malformed("ML-DSA signature"))?;
        if key.verify_with_context(message, &[], &signature) {
            Ok(())
        } else {
            Err(bad_signature("ML-DSA: signature does not verify"))
        }
    }
}

mod dsa {
    use super::*;
    use ::dsa::signature::Verifier as _;
    use ::dsa::{Components, Signature, VerifyingKey};
    use ::rsa::BoxedUint;

    /// The only modulus size declared (see [`algorithms`]).
    const P_BITS: u32 = 2048;

    /// The number of significant bits of an unsigned big-endian integer.
    fn bit_width(octets: &[u8]) -> u32 {
        let zeros = octets.iter().take_while(|&&b| b == 0).count();
        match octets.get(zeros) {
            None => 0,
            Some(&first) => {
                let rest = u32::try_from(octets.len() - zeros - 1).unwrap_or(u32::MAX);
                rest.saturating_mul(8)
                    .saturating_add(8 - first.leading_zeros())
            }
        }
    }

    /// `octets` at the precision of `p`. The `dsa` crate and crypto-bigint
    /// assert, and so panic, when the precisions of the operands differ, so
    /// every value the key checks work on is brought to the one of `p`.
    fn at_precision(octets: &[u8], what: &str) -> Result<BoxedUint, Reject> {
        if bit_width(octets) > P_BITS {
            return Err(new(
                RejectClass::Policy,
                format!("DSA {what} is longer than the modulus"),
            ));
        }
        BoxedUint::from_be_slice(octets, P_BITS).map_err(|_| malformed("integer"))
    }

    pub(super) fn verify(
        public: &[u8],
        params: Option<&[u8]>,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), Reject> {
        let parms = params
            .and_then(|p| uints(p, 3))
            .ok_or_else(|| malformed("DSA parameters"))?;
        let y = UintRef::from_der(public)
            .map_err(|_| malformed("DSA key"))?
            .as_bytes();
        // The modulus first: its real width decides the precision of the rest.
        let width = bit_width(parms[0]);
        if width != P_BITS {
            return Err(new(
                RejectClass::Policy,
                format!("DSA modulus of {width} bits refused; {P_BITS} declared"),
            ));
        }
        let int = super::rsa::integer;
        let p = at_precision(parms[0], "modulus")?;
        let y = at_precision(y, "public key")?;
        if y >= p {
            return Err(new(RejectClass::Policy, "DSA public key is not below p"));
        }
        let components =
            Components::from_components(p, int(parms[1])?, at_precision(parms[2], "generator")?)
                .map_err(|_| new(RejectClass::Policy, "DSA parameters refused"))?;
        let key = VerifyingKey::from_components(components, y)
            .map_err(|_| new(RejectClass::Policy, "DSA key refused"))?;
        let rs = uints(signature, 2).ok_or_else(|| malformed("DSA signature"))?;
        let signature = Signature::from_components(int(rs[0])?, int(rs[1])?)
            .ok_or_else(|| malformed("DSA signature"))?;
        key.verify(message, &signature)
            .map_err(|e| bad_signature(&format!("DSA: {e}")))
    }
}
