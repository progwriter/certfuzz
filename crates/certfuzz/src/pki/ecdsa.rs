// SPDX-License-Identifier: Apache-2.0
//! ECDSA keys on P-256, P-384 and P-521 (RFC 5480, RFC 6979) on the
//! RustCrypto curve crates.
//!
//! The curve crates are used for arithmetic and the hash only: the
//! SubjectPublicKeyInfo and the signature value are encoded here, with the
//! `asn1` module, so that their encodings can be varied. The curve crates
//! are built without their `std` feature, which keeps `getrandom` out of the
//! build, so nothing here can draw OS randomness.

use super::algorithm::ecdsa_with;
use super::algorithm::{Curve, Hash, PublicKeyAlgorithm, SignatureAlgorithm};
use super::signer::{SigScheme, SignError, SignedWith, Signer, unsigned};
use super::{public_key_algorithm, signature_algorithm};
use crate::asn1::{
    EncodeLimits, Node, bit_string, encode, integer_u64, octet_string, oid, sequence,
};
use p256::ecdsa::signature::hazmat::PrehashSigner as _;
use p256::ecdsa::signature::{RandomizedSigner as _, Signer as _};
use sha2::{Digest, Sha256, Sha384, Sha512};

#[derive(Clone, Debug)]
enum Key {
    P256(p256::ecdsa::SigningKey),
    P384(p384::ecdsa::SigningKey),
    P521(p521::ecdsa::SigningKey),
}

/// Runs `$body` with `$k` bound to the signing key and, if given, `$c`
/// naming the curve crate of its variant: the three crates have the same
/// API, but their types are unrelated.
macro_rules! on_key {
    ($key:expr, $k:ident => $body:expr) => {
        match $key {
            Key::P256($k) => $body,
            Key::P384($k) => $body,
            Key::P521($k) => $body,
        }
    };
    ($key:expr, $k:ident, $c:ident => $body:expr) => {
        match $key {
            Key::P256($k) => {
                use p256 as $c;
                $body
            }
            Key::P384($k) => {
                use p384 as $c;
                $body
            }
            Key::P521($k) => {
                use p521 as $c;
                $body
            }
        }
    };
}

/// The two integers of an `ECDSA-Sig-Value`, as the fixed-width big-endian
/// octets of the curve (32, 48 or 66), so that the encoding of each is
/// chosen by whoever builds the INTEGERs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EcdsaSignature {
    /// The first integer, `r`.
    pub r: Vec<u8>,
    /// The second integer, `s`.
    pub s: Vec<u8>,
}

impl EcdsaSignature {
    /// `ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }` in minimal
    /// DER.
    pub fn to_node(&self) -> Node {
        sequence(vec![unsigned(&self.r), unsigned(&self.s)])
    }

    /// The DER of [`Self::to_node`].
    ///
    /// # Errors
    ///
    /// [`SignError`] if the encoder refuses the value, which a signature of
    /// a curve never causes.
    pub fn to_der(&self) -> Result<Vec<u8>, SignError> {
        encode(&self.to_node(), &EncodeLimits::default())
            .map_err(|e| SignError::Failed(e.to_string()))
    }
}

/// The octets of a private scalar (and of `r` and `s`) on `curve`: the width
/// of the field, 32, 48 or 66.
pub(super) fn scalar_width(curve: Curve) -> usize {
    match curve {
        Curve::P256 => 32,
        Curve::P384 => 48,
        Curve::P521 => 66,
    }
}

/// The order `n` of the group of `curve`, as big-endian octets without
/// leading zeros: a signature integer below it is in range.
pub(super) fn group_order(curve: Curve) -> Vec<u8> {
    use p256::elliptic_curve::Curve as _;
    let octets = match curve {
        Curve::P256 => p256::NistP256::ORDER.to_be_bytes().as_ref().to_vec(),
        Curve::P384 => p384::NistP384::ORDER.to_be_bytes().as_ref().to_vec(),
        Curve::P521 => p521::NistP521::ORDER.to_be_bytes().as_ref().to_vec(),
    };
    let zeros = octets.iter().take_while(|&&b| b == 0).count();
    octets.get(zeros..).unwrap_or_default().to_vec()
}

/// The key of the SEC1 point `point` (any form) on `curve` as the
/// uncompressed point `04 || X || Y`, or `None` if it is not a point of the
/// curve.
pub(super) fn uncompressed_point(curve: Curve, point: &[u8]) -> Option<Vec<u8>> {
    match curve {
        Curve::P256 => p256::ecdsa::VerifyingKey::from_sec1_bytes(point)
            .ok()
            .map(|key| key.to_sec1_point(false).as_bytes().to_vec()),
        Curve::P384 => p384::ecdsa::VerifyingKey::from_sec1_bytes(point)
            .ok()
            .map(|key| key.to_sec1_point(false).as_bytes().to_vec()),
        Curve::P521 => p521::ecdsa::VerifyingKey::from_sec1_bytes(point)
            .ok()
            .map(|key| key.to_sec1_point(false).as_bytes().to_vec()),
    }
}

/// The SpecifiedECDomain of X9.62 for `curve`: version 1, the prime field,
/// the coefficients a and b (the seed is optional and left out), the base
/// point as the uncompressed point, the order and the cofactor 1, which is
/// what the curve crates hold. It is the value `ECParameters` of RFC 5480
/// 2.1.1 allows as `specifiedCurve` and forbids in PKIX.
pub(super) fn specified_domain(curve: Curve) -> Node {
    match curve {
        Curve::P256 => domain::<p256::NistP256>(group_order(curve)),
        Curve::P384 => domain::<p384::NistP384>(group_order(curve)),
        Curve::P521 => domain::<p521::NistP521>(group_order(curve)),
    }
}

fn domain<C: primeorder::PrimeCurveParams>(order: Vec<u8>) -> Node {
    use p256::elliptic_curve::ff::Field as _;
    const PRIME_FIELD: &[u64] = &[1, 2, 840, 10_045, 1, 1];
    fn octets<F: primeorder::PrimeFieldExt>(element: &F) -> Vec<u8> {
        element.to_be_repr().as_ref().to_vec()
    }
    fn unsigned_node(magnitude: &[u8]) -> Node {
        super::signer::unsigned(magnitude)
    }
    // p is -1 plus one, so the modulus needs no parsing of a hex string.
    let mut prime = octets(&-C::FieldElement::ONE);
    for octet in prime.iter_mut().rev() {
        let (sum, carry) = octet.overflowing_add(1);
        *octet = sum;
        if !carry {
            break;
        }
    }
    let (x, y) = C::GENERATOR;
    let mut base = vec![4];
    base.extend(octets(&x));
    base.extend(octets(&y));
    sequence(vec![
        integer_u64(1),
        sequence(vec![oid(PRIME_FIELD), unsigned_node(&strip(&prime))]),
        sequence(vec![
            octet_string(&octets(&C::EQUATION_A)),
            octet_string(&octets(&C::EQUATION_B)),
        ]),
        octet_string(&base),
        unsigned_node(&order),
        integer_u64(1),
    ])
}

fn strip(octets: &[u8]) -> Vec<u8> {
    let zeros = octets.iter().take_while(|&&b| b == 0).count();
    octets.get(zeros..).unwrap_or_default().to_vec()
}

/// The hash that goes with `curve` (BR 7.1.3.2.2): SHA-256 for P-256,
/// SHA-384 for P-384, SHA-512 for P-521.
pub(super) fn curve_hash(curve: Curve) -> Hash {
    match curve {
        Curve::P256 => Hash::Sha256,
        Curve::P384 => Hash::Sha384,
        Curve::P521 => Hash::Sha512,
    }
}

fn digest(hash: Hash, message: &[u8]) -> Vec<u8> {
    match hash {
        #[cfg(feature = "weak-crypto")]
        Hash::Sha1 => sha1::Sha1::digest(message).to_vec(),
        Hash::Sha256 => Sha256::digest(message).to_vec(),
        Hash::Sha384 => Sha384::digest(message).to_vec(),
        Hash::Sha512 => Sha512::digest(message).to_vec(),
    }
}

/// An ECDSA key on one of the curves of the Baseline Requirements. Signing
/// is deterministic (RFC 6979) with the hash that goes with the curve:
/// SHA-256 for P-256, SHA-384 for P-384, SHA-512 for P-521, unless
/// [`EcdsaSigner::with_hash`] chose another.
#[derive(Clone, Debug)]
pub struct EcdsaSigner {
    key: Key,
    hash: Hash,
}

impl EcdsaSigner {
    /// A key whose scalar is drawn from `rng` by rejection sampling: it is
    /// in `1..n` with every value equally likely.
    ///
    /// The derivation is owned here, not left to the curve crates, so that a
    /// key is a function of the stream of `rng` and of the curve alone, and
    /// a dependency update cannot change it: the width of the curve in
    /// octets is read from `rng` (big-endian, as one `fill_bytes` call), the
    /// top octet of P-521 is masked to `0x01` so that the candidate has 521
    /// bits, and the candidate is tried with [`Self::from_scalar`], which
    /// accepts exactly `1..n`. A rejected candidate is replaced by the next
    /// octets of `rng`. Rejection is rare (below 2^-31 for P-256, P-384 and
    /// P-521 alike), so the loop ends at once for any rng that is not
    /// constant.
    pub fn generate(curve: Curve, rng: &mut impl rand_core::CryptoRng) -> Self {
        let mut candidate = vec![0; scalar_width(curve)];
        loop {
            rng.fill_bytes(&mut candidate);
            if curve == Curve::P521 {
                candidate[0] &= 0x01;
            }
            if let Ok(key) = Self::from_scalar(curve, &candidate) {
                return key;
            }
        }
    }

    /// The key whose private scalar is the big-endian `scalar`, which must
    /// have the width of the curve and lie in `1..n`.
    ///
    /// # Errors
    ///
    /// [`SignError`] if it does not.
    pub fn from_scalar(curve: Curve, scalar: &[u8]) -> Result<Self, SignError> {
        let width = scalar_width(curve);
        if scalar.len() != width {
            return Err(SignError::Failed(format!(
                "a private scalar of {curve:?} has {width} octets, not {}",
                scalar.len()
            )));
        }
        let rejected = |_| SignError::Failed("not a private scalar of the curve".to_owned());
        let key = match curve {
            Curve::P256 => {
                Key::P256(p256::ecdsa::SigningKey::from_slice(scalar).map_err(rejected)?)
            }
            Curve::P384 => {
                Key::P384(p384::ecdsa::SigningKey::from_slice(scalar).map_err(rejected)?)
            }
            Curve::P521 => {
                Key::P521(p521::ecdsa::SigningKey::from_slice(scalar).map_err(rejected)?)
            }
        };
        Ok(Self {
            key,
            hash: curve_hash(curve),
        })
    }

    /// The same key, signing with `hash` from now on, whatever the curve:
    /// the digest is truncated or left-padded to the field as ECDSA says
    /// (SEC 1 section 4.1.3), so a P-256 key can sign with SHA-384.
    /// [`Signer::signature_algorithm`] then names that hash
    /// (`ecdsa-with-SHA384`), which does not match the curve of the Baseline
    /// Requirements (7.1.3.2.2).
    #[must_use]
    pub fn with_hash(mut self, hash: Hash) -> Self {
        self.hash = hash;
        self
    }

    /// The hash [`Self::sign_parts`] signs with.
    pub fn hash(&self) -> Hash {
        self.hash
    }

    /// The curve of the key.
    pub fn curve(&self) -> Curve {
        match self.key {
            Key::P256(_) => Curve::P256,
            Key::P384(_) => Curve::P384,
            Key::P521(_) => Curve::P521,
        }
    }

    /// The public key as the uncompressed SEC1 point: `04 || X || Y`.
    pub fn public_point(&self) -> Vec<u8> {
        on_key!(&self.key, key => key.verifying_key().to_sec1_point(false).as_bytes().to_vec())
    }

    /// The public key as the compressed SEC1 point: `02 || X` for an even
    /// `Y`, `03 || X` for an odd one.
    pub fn compressed_point(&self) -> Vec<u8> {
        on_key!(&self.key, key => key.verifying_key().to_sec1_point(true).as_bytes().to_vec())
    }

    /// The SubjectPublicKeyInfo of the key with the compressed point
    /// ([`Self::compressed_point`]), which RFC 5480 section 2.2 permits
    /// besides the uncompressed one of [`Signer::subject_public_key_info`].
    pub fn compressed_public_key_info(&self) -> Node {
        //= https://www.rfc-editor.org/rfc/rfc5480#section-2.2
        //= type=implementation
        //# The first octet of the OCTET STRING indicates whether the key is
        //# compressed or uncompressed.  The uncompressed form is indicated
        //# by 0x04 and the compressed form is indicated by either 0x02 or
        //# 0x03 (see 2.3.3 in [SEC1]).
        spki(self.curve(), &self.compressed_point())
    }

    /// The deterministic signature (RFC 6979) of `message`, as its two
    /// integers.
    ///
    /// # Errors
    ///
    /// [`SignError`] if the backend refuses to sign.
    pub fn sign_parts(&self, message: &[u8]) -> Result<EcdsaSignature, SignError> {
        if self.hash != curve_hash(self.curve()) {
            let prehash = digest(self.hash, message);
            return on_key!(&self.key, key, c => {
                let signature: c::ecdsa::Signature = key
                    .sign_prehash(&prehash)
                    .map_err(|e| SignError::Failed(e.to_string()))?;
                let (r, s) = signature.split_bytes();
                Ok(EcdsaSignature { r: r.to_vec(), s: s.to_vec() })
            });
        }
        on_key!(&self.key, key, c => {
            let signature: c::ecdsa::Signature = key
                .try_sign(message)
                .map_err(|e| SignError::Failed(e.to_string()))?;
            let (r, s) = signature.split_bytes();
            Ok(EcdsaSignature { r: r.to_vec(), s: s.to_vec() })
        })
    }

    /// A hedged signature of `message` with the hash of the curve (not
    /// [`Self::with_hash`]): RFC 6979 with one field element's
    /// worth of octets from `rng` (32, 48 or 66 by curve) mixed into the
    /// nonce derivation (section 3.6), so that the same message gives
    /// another signature whenever `rng` is at another state.
    ///
    /// # Errors
    ///
    /// [`SignError`] if the backend refuses to sign.
    pub fn sign_hedged_parts(
        &self,
        message: &[u8],
        rng: &mut impl rand_core::TryCryptoRng,
    ) -> Result<EcdsaSignature, SignError> {
        on_key!(&self.key, key, c => {
            let signature: c::ecdsa::Signature = key
                .try_sign_with_rng(rng, message)
                .map_err(|e| SignError::Failed(e.to_string()))?;
            let (r, s) = signature.split_bytes();
            Ok(EcdsaSignature { r: r.to_vec(), s: s.to_vec() })
        })
    }
}

/// The SubjectPublicKeyInfo of the SEC1 point `point` on `curve`.
fn spki(curve: Curve, point: &[u8]) -> Node {
    //= https://www.rfc-editor.org/rfc/rfc5480#section-2.2
    //= type=implementation
    //# Implementations of Elliptic Curve Cryptography according to this
    //# document MUST support the uncompressed form and MAY support the
    //# compressed form of the ECC public key.
    sequence(vec![
        public_key_algorithm(PublicKeyAlgorithm::Ecdsa(curve)),
        bit_string(point, 0),
    ])
}

impl Signer for EcdsaSigner {
    fn signature_algorithm(&self) -> Node {
        //= .duvet/specifications/cabforum/BR.md#7-1-3-2-2-ecdsa
        //= type=implementation
        //# If the signing key is P-256, the signature MUST use ECDSA with SHA-256. When encoded, the `AlgorithmIdentifier` MUST be byte-for-byte identical with the following hex-encoded bytes: `300a06082a8648ce3d040302`.
        //= .duvet/specifications/cabforum/BR.md#7-1-3-2-2-ecdsa
        //= type=implementation
        //# If the signing key is P-384, the signature MUST use ECDSA with SHA-384. When encoded, the `AlgorithmIdentifier` MUST be byte-for-byte identical with the following hex-encoded bytes: `300a06082a8648ce3d040303`.
        //= .duvet/specifications/cabforum/BR.md#7-1-3-2-2-ecdsa
        //= type=implementation
        //# If the signing key is P-521, the signature MUST use ECDSA with SHA-512. When encoded, the `AlgorithmIdentifier` MUST be byte-for-byte identical with the following hex-encoded bytes: `300a06082a8648ce3d040304`.
        if self.hash == curve_hash(self.curve()) {
            signature_algorithm(SignatureAlgorithm::Ecdsa(self.curve()))
        } else {
            ecdsa_with(self.hash)
        }
    }

    fn subject_public_key_info(&self) -> Node {
        spki(self.curve(), &self.public_point())
    }

    /// The DER `ECDSA-Sig-Value`, which is what the BIT STRING of the
    /// signature holds.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        self.sign_parts(message)?.to_der()
    }

    fn signed_with(&self) -> SignedWith {
        SignedWith {
            scheme: SigScheme::Ecdsa(self.curve(), self.hash),
            bits: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asn1::{Limits, ParsedKind, collect_labels, parse};
    use crate::pki::{KeyKind, KeyPool};
    use p256::ecdsa::signature::Verifier as _;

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

    struct Vector {
        curve: Curve,
        scalar: &'static str,
        x: &'static str,
        y: &'static str,
        k: &'static str,
        r: &'static str,
        s: &'static str,
    }

    /// RFC 6979 appendix A.2.5 (P-256, SHA-256), A.2.6 (P-384, SHA-384) and
    /// A.2.7 (P-521, SHA-512): the key and the signature of "sample".
    /// `r` is the x coordinate of `kG`, which pins the nonce `k` the RFC
    /// derives.
    fn vectors() -> [Vector; 3] {
        [
            Vector {
                curve: Curve::P256,
                scalar: "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721",
                x: "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6",
                y: "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299",
                k: "A6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60",
                r: "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716",
                s: "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8",
            },
            Vector {
                curve: Curve::P384,
                scalar: "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5",
                x: "EC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64DEF8F0EA9055866064A254515480BC13",
                y: "8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1288B231C3AE0D4FE7344FD2533264720",
                k: "94ED910D1A099DAD3254E9242AE85ABDE4BA15168EAF0CA87A555FD56D10FBCA2907E3E83BA95368623B8C4686915CF9",
                r: "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46",
                s: "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8",
            },
            Vector {
                curve: Curve::P521,
                scalar: "00FAD06DAA62BA3B25D2FB40133DA757205DE67F5BB0018FEE8C86E1B68C7E75CAA896EB32F1F47C70855836A6D16FCC1466F6D8FBEC67DB89EC0C08B0E996B83538",
                x: "01894550D0785932E00EAA23B694F213F8C3121F86DC97A04E5A7167DB4E5BCD371123D46E45DB6B5D5370A7F20FB633155D38FFA16D2BD761DCAC474B9A2F5023A4",
                y: "00493101C962CD4D2FDDF782285E64584139C2F91B47F87FF82354D6630F746A28A0DB25741B5B34A828008B22ACC23F924FAAFBD4D33F81EA66956DFEAA2BFDFCF5",
                k: "01DAE2EA071F8110DC26882D4D5EAE0621A3256FC8847FB9022E2B7D28E6F10198B1574FDD03A9053C08A1854A168AA5A57470EC97DD5CE090124EF52A2F7ECBFFD3",
                r: "00C328FAFCBD79DD77850370C46325D987CB525569FB63C5D3BC53950E6D4C5F174E25A1EE9017B5D450606ADD152B534931D7D4E8455CC91F9B15BF05EC36E377FA",
                s: "00617CCE7CF5064806C467F678D3B4080D6F1CC50AF26CA209417308281B68AF282623EAA63E5B5C0723D8B8C37FF0777B1A20F8CCB1DCCC43997F1EE0E44DA4A67A",
            },
        ]
    }

    fn signer(v: &Vector) -> EcdsaSigner {
        EcdsaSigner::from_scalar(v.curve, &hex(v.scalar)).expect("valid scalar")
    }

    #[test]
    fn another_hash_signs_the_truncated_or_padded_digest_and_is_recorded() {
        use p256::ecdsa::signature::hazmat::PrehashVerifier as _;
        let v = vectors()
            .into_iter()
            .find(|v| v.curve == Curve::P256)
            .expect("a P-256 vector");
        let own = signer(&v);
        assert_eq!(
            own.signed_with().scheme,
            SigScheme::Ecdsa(Curve::P256, Hash::Sha256)
        );
        let other = signer(&v).with_hash(Hash::Sha384);
        assert_eq!(
            other.signed_with().scheme,
            SigScheme::Ecdsa(Curve::P256, Hash::Sha384)
        );
        let signature = other.sign(b"sample").expect("signs");
        let parsed = p256::ecdsa::Signature::from_der(&signature).expect("a DER signature");
        let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&own.public_point()).expect("a key");
        key.verify_prehash(&Sha384::digest(b"sample"), &parsed)
            .expect("the SHA-384 digest verifies");
        assert!(
            key.verify(b"sample", &parsed).is_err(),
            "not the SHA-256 one"
        );
        assert_ne!(signature, own.sign(b"sample").expect("signs"));
    }

    #[test]
    fn rfc_6979_deterministic_signatures_of_sample() {
        for v in vectors() {
            let signer = signer(&v);
            let mut point = vec![4];
            point.extend(hex(v.x));
            point.extend(hex(v.y));
            assert_eq!(signer.public_point(), point, "{:?}", v.curve);
            let signature = signer.sign_parts(b"sample").expect("signs");
            let nonce_point = EcdsaSigner::from_scalar(v.curve, &hex(v.k))
                .expect("valid nonce")
                .public_point();
            assert_eq!(
                nonce_point[1..=signature.r.len()],
                signature.r[..],
                "{:?} k",
                v.curve
            );
            assert_eq!(signature.r, hex(v.r), "{:?} r", v.curve);
            assert_eq!(signature.s, hex(v.s), "{:?} s", v.curve);
        }
    }

    #[test]
    fn the_public_key_info_is_the_named_curve_identifier_and_the_uncompressed_point() {
        //= https://www.rfc-editor.org/rfc/rfc5480#section-2.2
        //= type=test
        //# Implementations of Elliptic Curve Cryptography according to this
        //# document MUST support the uncompressed form and MAY support the
        //# compressed form of the ECC public key.
        //= https://www.rfc-editor.org/rfc/rfc5480#section-2.1.1
        //= type=test
        //# The parameter for id-ecPublicKey is as follows and MUST always be
        //# present:
        let v = &vectors()[0];
        let spki = der(&signer(v).subject_public_key_info());
        // SEQUENCE { AlgorithmIdentifier (BR 7.1.3.1.2 bytes for P-256),
        // BIT STRING (no unused bits) of the 65-octet point }.
        let mut want = hex("3059301306072a8648ce3d020106082a8648ce3d030107034200");
        want.push(4);
        want.extend(hex(v.x));
        want.extend(hex(v.y));
        assert_eq!(spki, want);
    }

    #[test]
    fn the_public_key_info_of_p384_and_p521_has_the_br_algorithm_and_the_point() {
        // The BR 7.1.3.1.2 AlgorithmIdentifiers of secp384r1 and secp521r1,
        // then the BIT STRING of the point: P-521's contents are 134 octets,
        // which need the long length form `81 86`, and so does the SEQUENCE
        // (`81 9b`).
        let vectors = vectors();
        for (v, prefix) in [
            (
                &vectors[1],
                "3076301006072a8648ce3d020106052b81040022036200",
            ),
            (
                &vectors[2],
                "30819b301006072a8648ce3d020106052b8104002303818600",
            ),
        ] {
            let mut want = hex(prefix);
            want.push(4);
            want.extend(hex(v.x));
            want.extend(hex(v.y));
            assert_eq!(
                der(&signer(v).subject_public_key_info()),
                want,
                "{:?}",
                v.curve
            );
        }
    }

    #[test]
    fn the_signer_describes_itself_with_the_br_signature_identifier() {
        for (v, golden) in vectors().iter().zip([
            "300a06082a8648ce3d040302",
            "300a06082a8648ce3d040303",
            "300a06082a8648ce3d040304",
        ]) {
            assert_eq!(der(&signer(v).signature_algorithm()), hex(golden));
        }
    }

    #[test]
    fn signatures_are_minimal_der_that_reads_back_without_facts() {
        for v in vectors() {
            let signer = signer(&v);
            for message in [&b"sample"[..], b"test", b""] {
                let bytes = signer.sign(message).expect("signs");
                let parsed = parse(&bytes, Limits::default()).expect("parses");
                assert!(parsed.nodes().iter().all(|n| n.facts.is_empty()));
                let root = parsed.nodes().first().expect("a root");
                let ints: Vec<_> = parsed
                    .children(root)
                    .iter()
                    .map(|&i| parsed.node(i).expect("child"))
                    .collect();
                assert_eq!(ints.len(), 2);
                assert!(ints.iter().all(|n| n.kind != ParsedKind::Raw));
                let sig = signer.sign_parts(message).expect("signs");
                for (node, magnitude) in ints.iter().zip([&sig.r, &sig.s]) {
                    let contents = parsed.bytes(&node.contents);
                    let digits = contents.strip_prefix(&[0]).unwrap_or(contents);
                    let trimmed = &magnitude[magnitude.iter().take_while(|&&b| b == 0).count()..];
                    assert_eq!(digits, trimmed);
                }
            }
        }
    }

    #[test]
    fn the_compressed_point_is_the_key_and_verifies_its_signatures() {
        //= https://www.rfc-editor.org/rfc/rfc5480#section-2.2
        //= type=test
        //# The first octet of the OCTET STRING indicates whether the key is
        //# compressed or uncompressed.  The uncompressed form is indicated
        //# by 0x04 and the compressed form is indicated by either 0x02 or
        //# 0x03 (see 2.3.3 in [SEC1]).
        for v in vectors() {
            let signer = signer(&v);
            let point = signer.compressed_point();
            let uncompressed = signer.public_point();
            let width = uncompressed.len() / 2;
            assert_eq!(point.len(), width + 1, "{:?}", v.curve);
            assert_eq!(point[1..], uncompressed[1..=width]);
            let odd = uncompressed.last().expect("Y") & 1;
            assert_eq!(point[0], 2 + odd);
            let spki = der(&signer.compressed_public_key_info());
            let parsed = parse(&spki, Limits::default()).expect("parses");
            assert!(parsed.nodes().iter().all(|n| n.facts.is_empty()));
            let algorithm = |spki: Node| match &spki.body {
                crate::asn1::Body::Constructed(children) => children[0].clone(),
                _ => panic!("a SEQUENCE"),
            };
            assert_eq!(
                algorithm(signer.compressed_public_key_info()),
                algorithm(signer.subject_public_key_info())
            );
        }
        let v = &vectors()[0];
        let signer = signer(v);
        let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&signer.compressed_point())
            .expect("a point of the curve");
        let sig = signer.sign_parts(b"sample").expect("signs");
        let signature = p256::ecdsa::Signature::from_scalars(
            <[u8; 32]>::try_from(sig.r).expect("32 octets"),
            <[u8; 32]>::try_from(sig.s).expect("32 octets"),
        )
        .expect("a signature");
        assert!(key.verify(b"sample", &signature).is_ok());
    }

    #[test]
    fn signatures_verify_with_the_curve_crates() {
        let v = &vectors()[0];
        let signer = signer(v);
        let Key::P256(key) = &signer.key else {
            panic!("P-256 key")
        };
        let sig = signer.sign_parts(b"sample").expect("signs");
        let signature = p256::ecdsa::Signature::from_scalars(
            <[u8; 32]>::try_from(sig.r).expect("32 octets"),
            <[u8; 32]>::try_from(sig.s).expect("32 octets"),
        )
        .expect("scalars");
        assert!(key.verifying_key().verify(b"sample", &signature).is_ok());
        assert!(key.verifying_key().verify(b"samples", &signature).is_err());
    }

    #[test]
    fn hedged_signatures_differ_from_deterministic_ones_and_verify_on_every_curve() {
        use rand_core::SeedableRng as _;
        for v in vectors() {
            let signer = signer(&v);
            let plain = signer.sign_parts(b"sample").expect("signs");
            let hedged = signer
                .sign_hedged_parts(b"sample", &mut crate::pki::SeedRng::from_seed([7; 32]))
                .expect("signs");
            assert_ne!(hedged, plain, "{:?}", v.curve);
            let again = signer
                .sign_hedged_parts(b"sample", &mut crate::pki::SeedRng::from_seed([7; 32]))
                .expect("signs");
            assert_eq!(
                hedged, again,
                "{:?}: the same seed, the same signature",
                v.curve
            );
            let other = signer
                .sign_hedged_parts(b"sample", &mut crate::pki::SeedRng::from_seed([8; 32]))
                .expect("signs");
            assert_ne!(hedged, other, "{:?}", v.curve);
            let width = scalar_width(v.curve);
            assert_eq!((hedged.r.len(), hedged.s.len()), (width, width));
            let joined = [hedged.r.clone(), hedged.s.clone()].concat();
            on_key!(&signer.key, key, c => {
                let signature = c::ecdsa::Signature::from_slice(&joined).expect("scalars");
                assert!(key.verifying_key().verify(b"sample", &signature).is_ok(), "{:?}", v.curve);
                assert!(key.verifying_key().verify(b"other", &signature).is_err(), "{:?}", v.curve);
            });
        }
    }

    /// An rng that replays `octets` then repeats the last byte.
    struct Script(Vec<u8>);

    impl rand_core::TryRng for Script {
        type Error = std::convert::Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            unreachable!("generate reads bytes only")
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            unreachable!("generate reads bytes only")
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            for byte in dst {
                *byte = if self.0.len() > 1 {
                    self.0.remove(0)
                } else {
                    self.0[0]
                };
            }
            Ok(())
        }
    }

    impl rand_core::TryCryptoRng for Script {}

    #[test]
    fn generate_takes_the_octets_of_the_rng_as_the_scalar() {
        for curve in [Curve::P256, Curve::P384, Curve::P521] {
            let mut octets = vec![0x11; scalar_width(curve)];
            if curve == Curve::P521 {
                octets[0] = 0xFF;
            }
            let key = EcdsaSigner::generate(curve, &mut Script(octets.clone()));
            if curve == Curve::P521 {
                octets[0] = 0x01;
            }
            let want = EcdsaSigner::from_scalar(curve, &octets).expect("valid");
            assert_eq!(key.public_point(), want.public_point(), "{curve:?}");
        }
    }

    #[test]
    fn generate_draws_again_after_a_rejected_candidate() {
        for curve in [Curve::P256, Curve::P384, Curve::P521] {
            let width = scalar_width(curve);
            // Zero is not a scalar, and neither is 0x01FF...FF, which is
            // what an all-ones P-521 candidate becomes after the mask: it is
            // above the group order.
            let mut octets = if curve == Curve::P521 {
                vec![0xFF; width]
            } else {
                vec![0; width]
            };
            octets.extend(vec![0x22; width]);
            let key = EcdsaSigner::generate(curve, &mut Script(octets));
            let mut accepted = vec![0x22; width];
            if curve == Curve::P521 {
                accepted[0] = 0;
            }
            let want = EcdsaSigner::from_scalar(curve, &accepted).expect("valid");
            assert_eq!(key.public_point(), want.public_point(), "{curve:?}");
        }
    }

    #[test]
    fn key_zero_of_pool_zero_is_pinned_on_every_curve() {
        // A change of these values is a change of every stored key: a
        // Cargo.lock bump or a code change altered key derivation.
        let pool = KeyPool::new(0);
        for (curve, want) in [
            (
                Curve::P256,
                concat!(
                    "3059301306072a8648ce3d020106082a8648ce3d030107034200046f9e4cabff",
                    "78a545da46d1d445716ecde514cd8ad3ede10139833e975cbd48cf7bce817ee8",
                    "bd872b299347a227203efd4ca1d8ed481040f8aeefd02c5a745bf1"
                ),
            ),
            (
                Curve::P384,
                concat!(
                    "3076301006072a8648ce3d020106052b8104002203620004fc95b0cd46138983",
                    "ecb203db3e54b580a3dd2077488b36a42456ca29cb9d203232a3aaa3b2d5330d",
                    "f047722352364390ab3e324e7f2c0b39761e4d1eeff01c7fcdf7bf9096eacc66",
                    "7fa1f41091345198c927c9f6aa033c128b2f916d85c2b570"
                ),
            ),
            (
                Curve::P521,
                concat!(
                    "30819b301006072a8648ce3d020106052b810400230381860004017437bd21a4",
                    "fad43b0bd0989c535e014ef8e12e75f9d32c0e41de7e18c81d238047aa3d839f",
                    "957a9b7c10024827a4d535116c137b1822b8dcd100b0a6c515a55fa001406f1c",
                    "09f4d63485072af1ace566c51ef308b5d13bcddb08ee72f0cb0814f5e4d724c1",
                    "fa53b759f98ac0b9dfa4c58913f2a36ce55b1dd17985a7bf58169abb04ab"
                ),
            ),
        ] {
            let key = pool.signer(KeyKind::Ecdsa(curve), 0).expect("in range");
            let got: String = der(&key.subject_public_key_info())
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            assert_eq!(got, want, "{curve:?}");
        }
    }

    #[test]
    fn a_scalar_of_zero_or_the_wrong_width_is_rejected() {
        assert!(EcdsaSigner::from_scalar(Curve::P256, &[0; 32]).is_err());
        assert!(EcdsaSigner::from_scalar(Curve::P256, &[1; 31]).is_err());
        assert!(EcdsaSigner::from_scalar(Curve::P384, &[0xFF; 48]).is_err());
    }

    #[test]
    fn the_pool_gives_the_same_ecdsa_key_for_the_same_seed_and_index() {
        for curve in [Curve::P256, Curve::P384, Curve::P521] {
            let kind = KeyKind::Ecdsa(curve);
            let spki = |seed: u64, index: u8| {
                der(&KeyPool::new(seed)
                    .signer(kind, index)
                    .expect("in range")
                    .subject_public_key_info())
            };
            assert_eq!(spki(1, 2), spki(1, 2), "{curve:?}");
            assert_ne!(spki(1, 2), spki(1, 3), "{curve:?}");
            assert_ne!(spki(1, 2), spki(2, 2), "{curve:?}");
        }
    }

    #[test]
    fn a_leading_zero_octet_is_kept_only_when_the_top_bit_is_set() {
        let signature = EcdsaSignature {
            r: vec![0x00, 0x7F, 0x01],
            s: vec![0x80, 0x00, 0x00],
        };
        assert_eq!(
            der(&signature.to_node()),
            [
                0x30, 0x0A, 0x02, 0x02, 0x7F, 0x01, 0x02, 0x04, 0x00, 0x80, 0x00, 0x00
            ]
        );
        let signature = EcdsaSignature {
            r: vec![0x00, 0x00, 0x80],
            s: vec![0x00, 0x00, 0x00, 0x01],
        };
        assert_eq!(
            der(&signature.to_node()),
            [0x30, 0x07, 0x02, 0x02, 0x00, 0x80, 0x02, 0x01, 0x01]
        );
        let zero = EcdsaSignature {
            r: vec![0x00, 0x00],
            s: vec![0x7F],
        };
        assert_eq!(
            der(&zero.to_node()),
            [0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x7F]
        );
    }
}
