// SPDX-License-Identifier: Apache-2.0
//! DSA keys and signatures (FIPS 186-4, RFC 3279, RFC 5758) on the
//! RustCrypto `dsa` crate.
//!
//! The domain parameters are fixed: generating a 2048/256 set takes about 5
//! s in a release build and over a minute in a debug one, so the keys of
//! the pool share the set of RFC 6979 appendix A.2.2 (p of 2048 bits, q of
//! 256 bits), a published one. A key is a function of the stream of its
//! source, but the draw of the private value `x` is the `dsa` crate's, so a
//! `Cargo.lock` bump can change the keys of a pool seed: the pinned key-0
//! test catches it, as it does for RSA.
//!
//! Signatures are SHA-256 with the deterministic nonce of RFC 6979. The
//! crate is built without its `pkcs8` and `getrandom` features: the
//! SubjectPublicKeyInfo and the signature value are encoded here, with the
//! `asn1` module, and nothing can draw OS randomness.

use super::algorithm::SignatureAlgorithm;
use super::signer::{SigScheme, SignError, SignedWith, Signer, magnitude, unsigned};
use super::{oid, signature_algorithm};
use crate::asn1::{EncodeLimits, Node, bit_string, encode, oid as oid_node, sequence};
use ::dsa::{BoxedUint, Components, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

/// The prime `p`, the subprime `q` and the generator `g` of RFC 6979
/// appendix A.2.2 (DSA, 2048 bits, with q of 256 bits).
const P: [u8; 256] = [
    0x9d, 0xb6, 0xfb, 0x59, 0x51, 0xb6, 0x6b, 0xb6, 0xfe, 0x1e, 0x14, 0x0f, 0x1d, 0x2c, 0xe5, 0x50,
    0x23, 0x74, 0x16, 0x1f, 0xd6, 0x53, 0x8d, 0xf1, 0x64, 0x82, 0x18, 0x64, 0x2f, 0x0b, 0x5c, 0x48,
    0xc8, 0xf7, 0xa4, 0x1a, 0xad, 0xfa, 0x18, 0x73, 0x24, 0xb8, 0x76, 0x74, 0xfa, 0x18, 0x22, 0xb0,
    0x0f, 0x1e, 0xcf, 0x81, 0x36, 0x94, 0x3d, 0x7c, 0x55, 0x75, 0x72, 0x64, 0xe5, 0xa1, 0xa4, 0x4f,
    0xfe, 0x01, 0x2e, 0x99, 0x36, 0xe0, 0x0c, 0x1d, 0x3e, 0x93, 0x10, 0xb0, 0x1c, 0x7d, 0x17, 0x98,
    0x05, 0xd3, 0x05, 0x8b, 0x2a, 0x9f, 0x4b, 0xb6, 0xf9, 0x71, 0x6b, 0xfe, 0x61, 0x17, 0xc6, 0xb5,
    0xb3, 0xcc, 0x4d, 0x9b, 0xe3, 0x41, 0x10, 0x4a, 0xd4, 0xa8, 0x0a, 0xd6, 0xc9, 0x4e, 0x00, 0x5f,
    0x4b, 0x99, 0x3e, 0x14, 0xf0, 0x91, 0xeb, 0x51, 0x74, 0x3b, 0xf3, 0x30, 0x50, 0xc3, 0x8d, 0xe2,
    0x35, 0x56, 0x7e, 0x1b, 0x34, 0xc3, 0xd6, 0xa5, 0xc0, 0xce, 0xaa, 0x1a, 0x0f, 0x36, 0x82, 0x13,
    0xc3, 0xd1, 0x98, 0x43, 0xd0, 0xb4, 0xb0, 0x9d, 0xcb, 0x9f, 0xc7, 0x2d, 0x39, 0xc8, 0xde, 0x41,
    0xf1, 0xbf, 0x14, 0xd4, 0xbb, 0x45, 0x63, 0xca, 0x28, 0x37, 0x16, 0x21, 0xca, 0xd3, 0x32, 0x4b,
    0x6a, 0x2d, 0x39, 0x21, 0x45, 0xbe, 0xbf, 0xac, 0x74, 0x88, 0x05, 0x23, 0x6f, 0x5c, 0xa2, 0xfe,
    0x92, 0xb8, 0x71, 0xcd, 0x8f, 0x9c, 0x36, 0xd3, 0x29, 0x2b, 0x55, 0x09, 0xca, 0x8c, 0xaa, 0x77,
    0xa2, 0xad, 0xfc, 0x7b, 0xfd, 0x77, 0xdd, 0xa6, 0xf7, 0x11, 0x25, 0xa7, 0x45, 0x6f, 0xea, 0x15,
    0x3e, 0x43, 0x32, 0x56, 0xa2, 0x26, 0x1c, 0x6a, 0x06, 0xed, 0x36, 0x93, 0x79, 0x7e, 0x79, 0x95,
    0xfa, 0xd5, 0xaa, 0xbb, 0xcf, 0xbe, 0x3e, 0xda, 0x27, 0x41, 0xe3, 0x75, 0x40, 0x4a, 0xe2, 0x5b,
];

const Q: [u8; 32] = [
    0xf2, 0xc3, 0x11, 0x93, 0x74, 0xce, 0x76, 0xc9, 0x35, 0x69, 0x90, 0xb4, 0x65, 0x37, 0x4a, 0x17,
    0xf2, 0x3f, 0x9e, 0xd3, 0x50, 0x89, 0xbd, 0x96, 0x9f, 0x61, 0xc6, 0xdd, 0xe9, 0x99, 0x8c, 0x1f,
];

const G: [u8; 256] = [
    0x5c, 0x7f, 0xf6, 0xb0, 0x6f, 0x8f, 0x14, 0x3f, 0xe8, 0x28, 0x84, 0x33, 0x49, 0x3e, 0x47, 0x69,
    0xc4, 0xd9, 0x88, 0xac, 0xe5, 0xbe, 0x25, 0xa0, 0xe2, 0x48, 0x09, 0x67, 0x07, 0x16, 0xc6, 0x13,
    0xd7, 0xb0, 0xce, 0xe6, 0x93, 0x2f, 0x8f, 0xaa, 0x7c, 0x44, 0xd2, 0xcb, 0x24, 0x52, 0x3d, 0xa5,
    0x3f, 0xbe, 0x4f, 0x6e, 0xc3, 0x59, 0x58, 0x92, 0xd1, 0xaa, 0x58, 0xc4, 0x32, 0x8a, 0x06, 0xc4,
    0x6a, 0x15, 0x66, 0x2e, 0x7e, 0xaa, 0x70, 0x3a, 0x1d, 0xec, 0xf8, 0xbb, 0xb2, 0xd0, 0x5d, 0xbe,
    0x2e, 0xb9, 0x56, 0xc1, 0x42, 0xa3, 0x38, 0x66, 0x1d, 0x10, 0x46, 0x1c, 0x0d, 0x13, 0x54, 0x72,
    0x08, 0x50, 0x57, 0xf3, 0x49, 0x43, 0x09, 0xff, 0xa7, 0x3c, 0x61, 0x1f, 0x78, 0xb3, 0x2a, 0xdb,
    0xb5, 0x74, 0x0c, 0x36, 0x1c, 0x9f, 0x35, 0xbe, 0x90, 0x99, 0x7d, 0xb2, 0x01, 0x4e, 0x2e, 0xf5,
    0xaa, 0x61, 0x78, 0x2f, 0x52, 0xab, 0xeb, 0x8b, 0xd6, 0x43, 0x2c, 0x4d, 0xd0, 0x97, 0xbc, 0x54,
    0x23, 0xb2, 0x85, 0xda, 0xfb, 0x60, 0xdc, 0x36, 0x4e, 0x81, 0x61, 0xf4, 0xa2, 0xa3, 0x5a, 0xca,
    0x3a, 0x10, 0xb1, 0xc4, 0xd2, 0x03, 0xcc, 0x76, 0xa4, 0x70, 0xa3, 0x3a, 0xfd, 0xcb, 0xdd, 0x92,
    0x95, 0x98, 0x59, 0xab, 0xd8, 0xb5, 0x6e, 0x17, 0x25, 0x25, 0x2d, 0x78, 0xea, 0xc6, 0x6e, 0x71,
    0xba, 0x9a, 0xe3, 0xf1, 0xdd, 0x24, 0x87, 0x19, 0x98, 0x74, 0x39, 0x3c, 0xd4, 0xd8, 0x32, 0x18,
    0x68, 0x00, 0x65, 0x47, 0x60, 0xe1, 0xe3, 0x4c, 0x09, 0xe4, 0xd1, 0x55, 0x17, 0x9f, 0x9e, 0xc0,
    0xdc, 0x44, 0x73, 0xf9, 0x96, 0xbd, 0xce, 0x6e, 0xed, 0x1c, 0xab, 0xed, 0x8b, 0x6f, 0x11, 0x6f,
    0x7a, 0xd9, 0xcf, 0x50, 0x5d, 0xf0, 0xf9, 0x98, 0xe3, 0x4a, 0xb2, 0x75, 0x14, 0xb0, 0xff, 0xe7,
];

/// The domain parameters of a DSA key, `p`, `q` and `g`, as big-endian
/// magnitudes, so that the encoding of each INTEGER is chosen by whoever
/// builds them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DsaParameters {
    /// The prime modulus, `p`.
    pub p: Vec<u8>,
    /// The prime divisor of `p - 1`, `q`.
    pub q: Vec<u8>,
    /// The generator, `g`.
    pub g: Vec<u8>,
}

impl DsaParameters {
    /// The set of RFC 6979 appendix A.2.2, 2048/256, which the pool uses.
    pub fn standard() -> Self {
        Self {
            p: P.to_vec(),
            q: Q.to_vec(),
            g: G.to_vec(),
        }
    }

    /// `Dss-Parms ::= SEQUENCE { p INTEGER, q INTEGER, g INTEGER }` in
    /// minimal DER.
    pub fn to_node(&self) -> Node {
        //= https://www.rfc-editor.org/rfc/rfc3279#section-2.3.2
        //= type=implementation
        //# Dss-Parms  ::=  SEQUENCE  {
        //#     p             INTEGER,
        //#     q             INTEGER,
        //#     g             INTEGER  }
        sequence(vec![
            unsigned(&self.p),
            unsigned(&self.q),
            unsigned(&self.g),
        ])
    }

    fn components(&self) -> Result<Components, SignError> {
        Components::from_components(integer(&self.p)?, integer(&self.q)?, integer(&self.g)?)
            .map_err(failed)
    }
}

/// The two integers of a DSA signature, as big-endian magnitudes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DsaSignature {
    /// The first integer, `r`.
    pub r: Vec<u8>,
    /// The second integer, `s`.
    pub s: Vec<u8>,
}

impl DsaSignature {
    /// `Dss-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }` in minimal DER.
    pub fn to_node(&self) -> Node {
        //= https://www.rfc-editor.org/rfc/rfc3279#section-2.2.2
        //= type=implementation
        //# Dss-Sig-Value  ::=  SEQUENCE  {
        //#         r       INTEGER,
        //#         s       INTEGER  }
        sequence(vec![unsigned(&self.r), unsigned(&self.s)])
    }

    /// The DER of [`Self::to_node`], which is what the signatureValue BIT
    /// STRING holds.
    ///
    /// # Errors
    ///
    /// [`SignError`] if the encoder refuses the value, which a signature of
    /// a standard size never causes.
    pub fn to_der(&self) -> Result<Vec<u8>, SignError> {
        encode(&self.to_node(), &EncodeLimits::default()).map_err(failed)
    }
}

/// A DSA key, signing with SHA-256 and the nonce of RFC 6979, so that the
/// same key and message always give the same signature.
#[derive(Clone, Debug)]
pub struct DsaSigner {
    key: SigningKey,
}

fn failed(error: impl std::fmt::Display) -> SignError {
    SignError::Failed(error.to_string())
}

fn integer(octets: &[u8]) -> Result<BoxedUint, SignError> {
    let bits = u32::try_from(octets.len() * 8).map_err(failed)?;
    BoxedUint::from_be_slice(octets, bits).map_err(failed)
}

impl DsaSigner {
    /// A key on [`DsaParameters::standard`] whose private value is drawn
    /// from `rng` by the `dsa` crate (uniform in `1..q`).
    ///
    /// # Errors
    ///
    /// [`SignError`] if `rng` fails.
    pub fn generate(rng: &mut impl rand_core::TryCryptoRng) -> Result<Self, SignError> {
        let components = DsaParameters::standard().components()?;
        let key =
            SigningKey::try_generate_from_rng_with_components(rng, components).map_err(failed)?;
        Ok(Self { key })
    }

    /// The key of the given parameters, public value `y` and private value
    /// `x`, big-endian.
    ///
    /// The parameters must be of one of the sizes the `dsa` crate accepts
    /// (1024/160, 2048/224, 2048/256 and 3072/256 bits), and `y` is taken
    /// as given: it is not checked to be `g^x mod p`.
    ///
    /// # Errors
    ///
    /// [`SignError`] if they do not make a key.
    pub fn from_components(
        parameters: &DsaParameters,
        y: &[u8],
        x: &[u8],
    ) -> Result<Self, SignError> {
        let public =
            VerifyingKey::from_components(parameters.components()?, integer(y)?).map_err(failed)?;
        let key = SigningKey::from_components(public, integer(x)?).map_err(failed)?;
        Ok(Self { key })
    }

    /// The domain parameters of the key.
    pub fn parameters(&self) -> DsaParameters {
        let components = self.key.verifying_key().components();
        DsaParameters {
            p: magnitude(&components.p().as_ref().to_be_bytes()),
            q: magnitude(&components.q().as_ref().to_be_bytes()),
            g: magnitude(&components.g().as_ref().to_be_bytes()),
        }
    }

    /// The public value `y` as a big-endian magnitude.
    pub fn public_key(&self) -> Vec<u8> {
        magnitude(&self.key.verifying_key().y().as_ref().to_be_bytes())
    }

    /// The signature of `message` (RFC 6979 with SHA-256), as its two
    /// integers.
    ///
    /// # Errors
    ///
    /// [`SignError`] if the backend refuses to sign.
    pub fn sign_parts(&self, message: &[u8]) -> Result<DsaSignature, SignError> {
        let signature = self
            .key
            .sign_prehashed_rfc6979::<Sha256>(&Sha256::digest(message))
            .map_err(failed)?;
        Ok(DsaSignature {
            r: magnitude(&signature.r().as_ref().to_be_bytes()),
            s: magnitude(&signature.s().as_ref().to_be_bytes()),
        })
    }
}

impl DsaSigner {
    /// The SubjectPublicKeyInfo of the key without its domain parameters:
    /// the AlgorithmIdentifier is `id-dsa` alone, and a verifier takes the
    /// parameters of the issuer, which must be a DSA key with the same
    /// parameters (every key of the pool has [`DsaParameters::standard`]).
    pub fn inherited_public_key_info(&self) -> Node {
        //= https://www.rfc-editor.org/rfc/rfc3279#section-2.3.2
        //= type=implementation
        //# When
        //# omitted, the parameters component MUST be omitted entirely.  That is,
        //# the AlgorithmIdentifier MUST be a SEQUENCE of one component: the
        //# OBJECT IDENTIFIER id-dsa.
        sequence(vec![
            sequence(vec![oid_node(oid::DSA)]),
            self.public_key_bits(),
        ])
    }

    fn public_key_bits(&self) -> Node {
        //= https://www.rfc-editor.org/rfc/rfc3279#section-2.3.2
        //= type=implementation
        //# The DSA public key MUST be ASN.1 DER encoded as an INTEGER; this
        //# encoding shall be used as the contents (i.e., the value) of the
        //# subjectPublicKey component (a BIT STRING) of the SubjectPublicKeyInfo
        //# data element.
        let public_key = encode(&unsigned(&self.public_key()), &EncodeLimits::default())
            .expect("an INTEGER is far below the default limit");
        bit_string(&public_key, 0)
    }
}

impl Signer for DsaSigner {
    fn signature_algorithm(&self) -> Node {
        signature_algorithm(SignatureAlgorithm::Dsa)
    }

    fn subject_public_key_info(&self) -> Node {
        sequence(vec![
            sequence(vec![oid_node(oid::DSA), self.parameters().to_node()]),
            self.public_key_bits(),
        ])
    }

    /// The DER of the `Dss-Sig-Value`, which the BIT STRING of the
    /// signature holds.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        self.sign_parts(message)?.to_der()
    }

    fn signed_with(&self) -> SignedWith {
        SignedWith {
            scheme: SigScheme::Dsa,
            bits: 2048,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asn1::{Limits, collect_labels, parse};
    use crate::pki::{KeyKind, KeyPool};
    use ::dsa::signature::Verifier as _;

    // The private value and the public value of the key of RFC 6979
    // appendix A.2.2.
    const X: &str = "69c7548c21d0dfea6b9a51c9ead4e27c33d3b3f180316e5bcab92c933f0e4dbc";

    const Y: &str = concat!(
        "667098c654426c78d7f8201eac6c203ef030d43605032c2f1fa937e5237dbd94",
        "9f34a0a2564fe126dc8b715c5141802ce0979c8246463c40e6b6bdaa2513fa61",
        "1728716c2e4fd53bc95b89e69949d96512e873b9c8f8dfd499cc312882561ade",
        "cb31f658e934c0c197f2c4d96b05cbad67381e7b768891e4da3843d24d94cdfb",
        "5126e9b8bf21e8358ee0e0a30ef13fd6a664c0dce3731f7fb49a4845a4fd8254",
        "687972a2d382599c9bac4e0ed7998193078913032558134976410b89d2c171d1",
        "23ac35fd977219597aa7d15c1a9a428e59194f75c721ebcbcfae44696a499afa",
        "74e04299f132026601638cb87ab79190d4a0986315da8eec6561c938996beadf"
    );

    fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
        digits
            .chunks(2)
            .map(|pair| {
                u8::from_str_radix(std::str::from_utf8(pair).expect("ascii"), 16)
                    .expect("hex digits")
            })
            .collect()
    }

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

    fn rfc_key() -> DsaSigner {
        DsaSigner::from_components(&DsaParameters::standard(), &hex(Y), &hex(X)).expect("a key")
    }

    #[test]
    fn the_standard_parameters_are_those_of_rfc_6979_with_2048_and_256_bits() {
        let parameters = DsaParameters::standard();
        assert_eq!(parameters.p.len(), 256);
        assert_eq!(parameters.p[0], 0x9d);
        assert_eq!(
            parameters.q,
            hex("f2c3119374ce76c9356990b465374a17f23f9ed35089bd969f61c6dde9998c1f")
        );
        assert_eq!(parameters.g.len(), 256);
        assert_eq!(rfc_key().parameters(), parameters);
        assert_eq!(rfc_key().public_key(), hex(Y));
    }

    #[test]
    fn signatures_equal_the_sha_256_vectors_of_rfc_6979_a_2_2() {
        // The RFC's k, r and s for SHA-256: the nonce is the RFC's, so
        // r and s are, whatever the implementation.
        let key = rfc_key();
        for (message, r, s) in [
            (
                &b"sample"[..],
                "eace8bdbbe353c432a795d9ec556c6d021f7a03f42c36e9bc87e4ac7932cc809",
                "7081e175455f9247b812b74583e9e94f9ea79bd640dc962533b0680793a38d53",
            ),
            (
                b"test",
                "8190012a1969f9957d56fccaad223186f423398d58ef5b3cefd5a4146a4476f0",
                "7452a53f7075d417b4b013b278d1bb8bbd21863f5e7b1cee679cf2188e1ab19e",
            ),
        ] {
            let signature = key.sign_parts(message).expect("signs");
            assert_eq!(signature.r, hex(r));
            assert_eq!(signature.s, hex(s));
        }
    }

    #[test]
    fn the_signature_value_is_the_der_python_cryptography_encodes() {
        //= https://www.rfc-editor.org/rfc/rfc3279#section-2.2.2
        //= type=test
        //# Dss-Sig-Value  ::=  SEQUENCE  {
        //#         r       INTEGER,
        //#         s       INTEGER  }
        // encode_dss_signature(r, s) of python3 cryptography for the
        // r and s of "sample"; r has its high bit set, so it has a leading
        // zero octet.
        let want = hex(concat!(
            "3045022100eace8bdbbe353c432a795d9ec556c6d021f7a03f42c36e9bc87e4ac7",
            "932cc80902207081e175455f9247b812b74583e9e94f9ea79bd640dc962533b068",
            "0793a38d53",
        ));
        assert_eq!(rfc_key().sign(b"sample").expect("signs"), want);
        let parsed = parse(&want, Limits::default()).expect("parses");
        assert!(parsed.nodes().iter().all(|n| n.facts.is_empty()));
    }

    #[test]
    fn the_public_key_info_is_the_one_python_cryptography_encodes() {
        //= https://www.rfc-editor.org/rfc/rfc3279#section-2.3.2
        //= type=test
        //# Dss-Parms  ::=  SEQUENCE  {
        //#     p             INTEGER,
        //#     q             INTEGER,
        //#     g             INTEGER  }
        //= https://www.rfc-editor.org/rfc/rfc3279#section-2.3.2
        //= type=test
        //# The DSA public key MUST be ASN.1 DER encoded as an INTEGER; this
        //# encoding shall be used as the contents (i.e., the value) of the
        //# subjectPublicKey component (a BIT STRING) of the SubjectPublicKeyInfo
        //# data element.
        // The SHA-256 of the SubjectPublicKeyInfo that python3 cryptography
        // (DSAPublicNumbers(y, DSAParameterNumbers(p, q, g)).public_key())
        // makes for the same numbers.
        let spki = der(&rfc_key().subject_public_key_info());
        assert_eq!(spki.len(), 842);
        assert_eq!(
            sha256_hex(&spki),
            "8980acb6687303451269fd221433fbae2c7bf169b0f2cdc44d48bedb2a824d88"
        );
        // id-dsa first, then the Dss-Parms, then the BIT STRING of the INTEGER y.
        assert_eq!(spki[8..17], hex("06072a8648ce380401")[..]);
        let parsed = parse(&spki, Limits::default()).expect("parses");
        assert!(parsed.nodes().iter().all(|n| n.facts.is_empty()));
    }

    #[test]
    fn the_signature_algorithm_is_dsa_with_sha256_without_parameters() {
        assert_eq!(
            der(&rfc_key().signature_algorithm()),
            hex("300b0609608648016503040302")
        );
    }

    #[test]
    fn signatures_verify_with_the_crates_verifier() {
        let key = rfc_key();
        let public = key.key.verifying_key();
        let parts = key.sign_parts(b"sample").expect("signs");
        let signature = ::dsa::Signature::from_components(
            integer(&parts.r).expect("integer"),
            integer(&parts.s).expect("integer"),
        )
        .expect("non-zero");
        assert!(public.verify(b"sample", &signature).is_ok());
        assert!(public.verify(b"samples", &signature).is_err());
    }

    #[test]
    fn the_inherited_public_key_info_omits_only_the_parameters() {
        //= https://www.rfc-editor.org/rfc/rfc3279#section-2.3.2
        //= type=test
        //# When
        //# omitted, the parameters component MUST be omitted entirely.  That is,
        //# the AlgorithmIdentifier MUST be a SEQUENCE of one component: the
        //# OBJECT IDENTIFIER id-dsa.
        let key = rfc_key();
        let inherited = der(&key.inherited_public_key_info());
        let full = der(&key.subject_public_key_info());
        // SEQUENCE { SEQUENCE { id-dsa }, BIT STRING }.
        assert_eq!(inherited[4..15], hex("300906072a8648ce380401")[..]);
        let bits = |spki: &[u8]| {
            let parsed = parse(spki, Limits::default()).expect("parses");
            assert!(parsed.nodes().iter().all(|n| n.facts.is_empty()));
            let root = parsed.nodes().first().expect("a root");
            let key = parsed.node(parsed.children(root)[1]).expect("a BIT STRING");
            parsed.bytes(&key.contents).to_vec()
        };
        assert_eq!(bits(&inherited), bits(&full));
        // The public value with the issuer's parameters, which every key of
        // the pool shares, is the key: it verifies the key's signatures.
        let y = &bits(&inherited)[1..];
        let integer_y = parse(y, Limits::default()).expect("an INTEGER");
        let root = integer_y.nodes().first().expect("a root");
        let issuer = DsaParameters::standard();
        let public = VerifyingKey::from_components(
            issuer.components().expect("valid"),
            integer(integer_y.bytes(&root.contents)).expect("integer"),
        )
        .expect("a key");
        let parts = key.sign_parts(b"sample").expect("signs");
        let signature = ::dsa::Signature::from_components(
            integer(&parts.r).expect("integer"),
            integer(&parts.s).expect("integer"),
        )
        .expect("non-zero");
        assert!(public.verify(b"sample", &signature).is_ok());
    }

    #[test]
    fn a_key_that_does_not_fit_is_refused() {
        let parameters = DsaParameters::standard();
        assert!(DsaSigner::from_components(&parameters, &hex(Y), &[0]).is_err());
        let small = DsaParameters {
            p: parameters.p[..128].to_vec(),
            ..parameters
        };
        assert!(DsaSigner::from_components(&small, &hex(Y), &hex(X)).is_err());
    }

    #[test]
    fn the_pool_gives_the_same_key_for_the_same_seed_and_index() {
        let spki = |seed: u64, index: u8| {
            der(&KeyPool::new(seed)
                .signer(KeyKind::Dsa, index)
                .expect("in range")
                .subject_public_key_info())
        };
        assert_eq!(spki(1, 2), spki(1, 2));
        assert_ne!(spki(1, 2), spki(1, 3));
        assert_ne!(spki(1, 2), spki(2, 2));
        let spki = spki(1, 2);
        assert_eq!(spki.len(), 842);
        let pool = KeyPool::new(1);
        let key = pool.signer(KeyKind::Dsa, 2).expect("in range");
        let first = key.sign(b"tbs").expect("signs");
        assert_eq!(key.sign(b"tbs").expect("signs"), first);
        assert_ne!(key.sign(b"other").expect("signs"), first);
        let parsed = parse(&first, Limits::default()).expect("parses");
        assert!(parsed.nodes().iter().all(|n| n.facts.is_empty()));
    }

    #[test]
    fn key_zero_of_pool_zero_is_pinned() {
        // A change of this value is a change of every stored key: a
        // Cargo.lock bump (dsa, crypto-bigint) or a code change altered key
        // derivation. It is the SHA-256 of the SubjectPublicKeyInfo.
        let pool = KeyPool::new(0);
        let key = pool.signer(KeyKind::Dsa, 0).expect("in range");
        assert_eq!(
            sha256_hex(&der(&key.subject_public_key_info())),
            "1dda171fe24fdc830f5618c97bbc093993fc16763dd85987e2ec03922538f29b"
        );
    }
}
