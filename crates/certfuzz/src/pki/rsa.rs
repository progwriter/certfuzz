// SPDX-License-Identifier: Apache-2.0
//! RSA keys and signatures (RFC 8017) on the RustCrypto `rsa` crate.
//!
//! RSASSA-PSS needs a salt per signature (BR 7.1.3.2.1: as long as the
//! digest). Here it comes from `SeedRng`, never from the OS: [`Signer::sign`]
//! derives a source from the key and the message, so that signing stays a
//! function of its inputs, and [`RsaSigner::sign_pss_with_rng`] takes the
//! source from the caller, whose stream then decides the salt.
//!
//! The `rsa` crate does the big-integer arithmetic, the key generation, the
//! padding and the hashes: it is built without its `encoding` feature, so
//! the SubjectPublicKeyInfo and the `RSAPublicKey` inside it are encoded
//! here, with the `asn1` module, and its default `getrandom` feature is off,
//! so nothing here can draw OS randomness.

use super::algorithm::{Hash, PublicKeyAlgorithm, SignatureAlgorithm};
use super::rng::SeedRng;
use super::signer::{SigScheme, SignError, SignedWith, Signer, magnitude, unsigned};
use super::{public_key_algorithm, signature_algorithm};
use crate::asn1::{EncodeLimits, Node, bit_string, encode, sequence};
use ::rsa::sha2::digest::FixedOutputReset;
use ::rsa::sha2::digest::const_oid::AssociatedOid;
use ::rsa::sha2::{Digest, Sha256, Sha384, Sha512};
use ::rsa::traits::PublicKeyParts;
use ::rsa::{BoxedUint, Pkcs1v15Sign, PrivateKey, Pss};
use rand_core::SeedableRng as _;
#[cfg(feature = "weak-crypto")]
use sha1::Sha1;

/// The two integers of an `RSAPublicKey`, as big-endian magnitudes, so that
/// the encoding of each is chosen by whoever builds the INTEGERs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RsaPublicKey {
    /// The modulus, `n`.
    pub modulus: Vec<u8>,
    /// The public exponent, `e`.
    pub exponent: Vec<u8>,
}

impl RsaPublicKey {
    /// `RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER
    /// }` in minimal DER.
    pub fn to_node(&self) -> Node {
        //= https://www.rfc-editor.org/rfc/rfc8017#appendix-A.1.1
        //= type=implementation
        //# RSAPublicKey ::= SEQUENCE {
        //#     modulus           INTEGER,  -- n
        //#     publicExponent    INTEGER   -- e
        //# }
        sequence(vec![unsigned(&self.modulus), unsigned(&self.exponent)])
    }

    /// The DER of [`Self::to_node`], which is what the BIT STRING of the
    /// SubjectPublicKeyInfo holds.
    pub fn to_der(&self) -> Vec<u8> {
        encode(&self.to_node(), &EncodeLimits::default())
            .expect("a SEQUENCE of two INTEGERs is far below the default limit")
    }
}

/// An RSA key with the signature algorithm it signs with, by default
/// RSASSA-PKCS1-v1_5 with SHA-256; RSASSA-PSS is the other family.
///
/// Signatures are the raw `k` octets of the signature representative (`k`
/// is the length of the modulus), as the signatureValue BIT STRING holds
/// them.
#[derive(Clone, Debug)]
pub struct RsaSigner {
    key: PrivateKey,
    algorithm: SignatureAlgorithm,
}

fn failed(error: impl std::fmt::Display) -> SignError {
    SignError::Failed(error.to_string())
}

fn integer(octets: &[u8]) -> Result<BoxedUint, SignError> {
    let bits = u32::try_from(octets.len() * 8).map_err(failed)?;
    BoxedUint::from_be_slice(octets, bits).map_err(failed)
}

impl RsaSigner {
    /// A key of `bits` bits and the public exponent 65537, generated from
    /// `rng` by the `rsa` crate (`PrivateKey::new`).
    ///
    /// Generation takes tens of milliseconds, which is why [`KeyPool`]
    /// keeps its keys. The key is a function of the stream of `rng` and of
    /// the versions of `rsa`, `crypto-primes` and `crypto-bigint`, which
    /// own prime generation: unlike ECDSA's, the derivation is not ours
    /// (owning it would mean writing a prime sieve and primality tests),
    /// so a `Cargo.lock` bump can change the keys of a pool seed.
    ///
    /// # Errors
    ///
    /// [`SignError`] if `bits` is below 1024, which `rsa` refuses.
    ///
    /// [`KeyPool`]: super::KeyPool
    pub fn generate(
        bits: usize,
        rng: &mut impl rand_core::TryCryptoRng,
    ) -> Result<Self, SignError> {
        let key = PrivateKey::new(rng, bits).map_err(failed)?;
        Ok(Self::new(key))
    }

    /// The key of the given components, big-endian: modulus, public and
    /// private exponent and the two primes.
    ///
    /// # Errors
    ///
    /// [`SignError`] if they do not make a valid key.
    pub fn from_components(
        n: &[u8],
        e: &[u8],
        d: &[u8],
        p: &[u8],
        q: &[u8],
    ) -> Result<Self, SignError> {
        let primes = vec![integer(p)?, integer(q)?];
        let key = PrivateKey::from_components(integer(n)?, integer(e)?, integer(d)?, primes)
            .map_err(failed)?;
        Ok(Self::new(key))
    }

    /// A key of `bits` bits, however small, and the public exponent
    /// `exponent` (3 is the classic broken one), from `rng`: material the
    /// Baseline Requirements forbid (keys below 2048 bits, exponents below
    /// 65537), for certificates that must be rejected. With the exponent
    /// 65537 and a size [`Self::generate`] accepts, the key is the one it
    /// makes.
    ///
    /// # Errors
    ///
    /// [`SignError`] if `rsa` cannot make a key of that size and exponent
    /// (the exponent must be odd, and the size at least 16 bits).
    #[cfg(feature = "weak-crypto")]
    pub fn generate_weak(
        bits: usize,
        exponent: u32,
        rng: &mut impl rand_core::TryCryptoRng,
    ) -> Result<Self, SignError> {
        let key =
            PrivateKey::new_with_exp_unchecked(rng, bits, BoxedUint::from(u64::from(exponent)))
                .map_err(failed)?;
        Ok(Self::new(key))
    }

    fn new(key: PrivateKey) -> Self {
        Self {
            key,
            algorithm: SignatureAlgorithm::RsaPkcs1(Hash::Sha256),
        }
    }

    /// The same key, signing with `algorithm` from now on.
    ///
    /// `algorithm` is checked when signing, so that a key can carry any
    /// identifier.
    #[must_use]
    pub fn with_algorithm(mut self, algorithm: SignatureAlgorithm) -> Self {
        self.algorithm = algorithm;
        self
    }

    /// The algorithm the key signs with.
    pub fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }

    /// The length `k` of the modulus in octets, which is the length of every
    /// signature.
    pub fn size(&self) -> usize {
        self.key.size()
    }

    /// The public key as its two integers.
    pub fn public_key(&self) -> RsaPublicKey {
        RsaPublicKey {
            modulus: magnitude(&self.key.n().as_ref().to_be_bytes()),
            exponent: magnitude(&self.key.e().to_be_bytes()),
        }
    }

    /// The signature of `message` with `algorithm` instead of the key's own.
    ///
    /// # Errors
    ///
    /// [`SignError`] if the algorithm is not an RSA one, or the key is too
    /// small for it (the padded hash must fit in `k` octets).
    pub fn sign_as(
        &self,
        algorithm: SignatureAlgorithm,
        message: &[u8],
    ) -> Result<Vec<u8>, SignError> {
        match algorithm {
            #[cfg(feature = "weak-crypto")]
            SignatureAlgorithm::RsaPkcs1(Hash::Sha1) => self.pkcs1v15::<Sha1>(message),
            SignatureAlgorithm::RsaPkcs1(Hash::Sha256) => self.pkcs1v15::<Sha256>(message),
            SignatureAlgorithm::RsaPkcs1(Hash::Sha384) => self.pkcs1v15::<Sha384>(message),
            SignatureAlgorithm::RsaPkcs1(Hash::Sha512) => self.pkcs1v15::<Sha512>(message),
            SignatureAlgorithm::RsaPss(hash) => {
                let mut rng = self.salt_rng(hash, message);
                self.sign_pss_with_rng(hash, message, &mut rng)
            }
            other => Err(SignError::Failed(format!(
                "{other:?} is not signed by RSA keys"
            ))),
        }
    }

    /// A salt source for one PSS signature, seeded from a hash of the
    /// modulus, the digest length and the message: the signatures of a key
    /// over a message are reproducible, those over other messages (or of
    /// other keys) have other salts.
    fn salt_rng(&self, hash: Hash, message: &[u8]) -> SeedRng {
        let mut seed = Sha256::new();
        seed.update(b"certfuzz rsa-pss salt v1");
        seed.update(self.public_key().modulus);
        seed.update(hash.digest_len().to_be_bytes());
        seed.update(message);
        SeedRng::from_seed(seed.finalize().into())
    }

    /// RSASSA-PSS with MGF-1 on `hash` and a salt as long as the digest
    /// (BR 7.1.3.2.1), whose octets are the first octets `rng` yields.
    ///
    /// Nothing else is drawn from `rng`: blinding, which would consume more
    /// of it and does not change the signature, is off.
    ///
    /// # Errors
    ///
    /// [`SignError`] if the key is too small for the hash and the salt, or
    /// `rng` fails.
    pub fn sign_pss_with_rng(
        &self,
        hash: Hash,
        message: &[u8],
        rng: &mut impl rand_core::TryCryptoRng,
    ) -> Result<Vec<u8>, SignError> {
        match hash {
            #[cfg(feature = "weak-crypto")]
            Hash::Sha1 => self.pss::<Sha1>(message, rng),
            Hash::Sha256 => self.pss::<Sha256>(message, rng),
            Hash::Sha384 => self.pss::<Sha384>(message, rng),
            Hash::Sha512 => self.pss::<Sha512>(message, rng),
        }
    }

    fn pss<D: Digest + FixedOutputReset>(
        &self,
        message: &[u8],
        rng: &mut impl rand_core::TryCryptoRng,
    ) -> Result<Vec<u8>, SignError> {
        //= https://www.rfc-editor.org/rfc/rfc8017#section-8.1.1
        //= type=implementation
        //# c.  Convert the signature representative s to a signature S of
        //#     length k octets (see Section 4.1):
        //#
        //#        S = I2OSP (s, k).
        //= https://www.rfc-editor.org/rfc/rfc8017#section-9.1.1
        //= type=implementation
        //# 4.   Generate a random octet string salt of length sLen; if sLen =
        //#      0, then salt is the empty string.
        // The encoded message is emLen = ceil((modBits - 1) / 8) octets
        // (RFC 8017 section 8.1.1) and must hold hash, salt and 2 more
        // octets (section 9.1.1, step 3); `rsa` reports the shortfall only
        // as an internal error.
        let (needed, available) = self.pss_room(<D as Digest>::output_size());
        if available < needed {
            return Err(SignError::KeyTooSmall { needed, available });
        }
        let mut scheme = Pss::<D>::new();
        scheme.blinded = false;
        self.key
            .sign_with_rng(rng, scheme, &D::digest(message))
            .map_err(failed)
    }

    /// The octets RSASSA-PSS with a digest of `digest_len` octets and a
    /// salt as long needs in the encoded message, and the octets the key
    /// gives it.
    fn pss_room(&self, digest_len: usize) -> (usize, usize) {
        let modulus = self.public_key().modulus;
        let leading = modulus.first().map_or(0, |b| b.leading_zeros() as usize);
        let bits = modulus.len() * 8 - leading;
        (2 * digest_len + 2, bits.saturating_sub(1).div_ceil(8))
    }

    /// Whether the key is large enough to sign with `algorithm`: for
    /// RSASSA-PSS the hash, the salt and 2 octets must fit in the encoded
    /// message, for RSASSA-PKCS1-v1_5 the `DigestInfo` and 11 octets of
    /// padding in `k` octets. `false` for an algorithm that is not RSA.
    pub fn fits(&self, algorithm: SignatureAlgorithm) -> bool {
        match algorithm {
            SignatureAlgorithm::RsaPss(hash) => {
                let digest_len = usize::try_from(hash.digest_len()).unwrap_or(usize::MAX);
                let (needed, available) = self.pss_room(digest_len);
                needed <= available
            }
            //= https://www.rfc-editor.org/rfc/rfc8017#section-9.2
            //= type=implementation
            //# 3.  If emLen < tLen + 11, output "intended encoded message length
            //#     too short" and stop.
            SignatureAlgorithm::RsaPkcs1(hash) => {
                // The DigestInfo of SHA-1 has a 15-octet prefix, those of
                // the SHA-2 hashes a 19-octet one (RFC 8017 section 9.2,
                // note 1).
                let prefix = match hash {
                    #[cfg(feature = "weak-crypto")]
                    Hash::Sha1 => 15,
                    Hash::Sha256 | Hash::Sha384 | Hash::Sha512 => 19,
                };
                let digest_len = usize::try_from(hash.digest_len()).unwrap_or(usize::MAX);
                prefix + digest_len + 11 <= self.size()
            }
            _ => false,
        }
    }

    /// RSASSA-PKCS1-v1_5: deterministic, and without blinding, which would
    /// need randomness and does not change the signature.
    fn pkcs1v15<D: Digest + AssociatedOid>(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        //= https://www.rfc-editor.org/rfc/rfc8017#section-8.2.1
        //= type=implementation
        //# c.  Convert the signature representative s to a signature S of
        //#     length k octets (see Section 4.1):
        //#
        //#        S = I2OSP (s, k).
        self.key
            .sign(Pkcs1v15Sign::new::<D>(), &D::digest(message))
            .map_err(failed)
    }
}

impl Signer for RsaSigner {
    fn signature_algorithm(&self) -> Node {
        signature_algorithm(self.algorithm)
    }

    fn subject_public_key_info(&self) -> Node {
        sequence(vec![
            public_key_algorithm(PublicKeyAlgorithm::Rsa),
            bit_string(&self.public_key().to_der(), 0),
        ])
    }

    /// The `k` octets of the signature, which the BIT STRING of the
    /// signature holds.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        self.sign_as(self.algorithm, message)
    }

    fn signed_with(&self) -> SignedWith {
        let scheme = match self.algorithm {
            SignatureAlgorithm::RsaPss(hash) => SigScheme::RsaPss(hash),
            SignatureAlgorithm::RsaPkcs1(hash) => SigScheme::RsaPkcs1(hash),
            _ => SigScheme::RsaPkcs1(Hash::Sha256),
        };
        SignedWith {
            scheme,
            bits: u32::try_from(self.size() * 8).unwrap_or(u32::MAX),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asn1::{Limits, collect_labels, parse};
    use crate::pki::{KeyKind, KeyPool};

    // A 2048-bit key made by python3 `cryptography`
    // (rsa.generate_private_key(65537, 2048)), its SubjectPublicKeyInfo as
    // that library encodes it, and its PKCS#1 v1.5 signatures of "sample".
    // None of it comes from the code under test.
    const N: &str = concat!(
        "9ec284355c6e2fbc89a73b5ee4a76125159bd3b4ca76710f6fdc99c2c427f376",
        "55651aadcbca0594fe8b08902dbffaf5ded0242b6f4103773da941295ec41326",
        "519de3edcad98fb2fcef3f81e02d00c65fdd11bf5d1b4a6b610ab5abd909996f",
        "ab19d109e9c6a1186d796bd8e999b33c03a3acfc428b304725b73177135b6a9e",
        "260dfd482b56888923ba6382ab2fe91792f5bbaf313fc1eb09be9565c2f22ff0",
        "3a21260877f359add8a0e4f25270c83a2ae4c5f56c85fec89760581bbe60209d",
        "96d4205ea2589ceb7608942f8a36a10b4cd8af4f008815010b9282594d09ac10",
        "5ab58c598a6530934d1c24db3a95030d5f3040ba5a572874dc36066a79e156f1",
    );

    const E: &str = "010001";

    const D: &str = concat!(
        "06462daf662dbc9938df710b39021c66b8c9e5bdf95a60f1793c409f5fdd2c53",
        "fadffa03f04fd594a3d29ece03e0d86c2b1812b5dcb9b707595a7d06c3860033",
        "bd79fdee01dc433f919b6ae91910ee3ce8c0f5d8983761e3887c41ddbec0105e",
        "4766c7ca1a810d10c812ca5e522d0ed64a568799988fa3a2cc2cc739ab7c2b64",
        "70b0c8a79bb223d99e3c20c452d3de737a909242cacfb3a7d0696687e4a3d201",
        "1b098d46c6a99d59489b3cfa71711d36f09da01ce03e7ae616aa10e090134853",
        "6b630b904f9cc85912da2ba701463535d54f09890c23cc60f0a0cb18ab521ebb",
        "73b398e8b19f69c12b437fd15c2bd682f9edfba06473283116fd280249505cb9",
    );

    const P: &str = concat!(
        "cce3910c08faf914884acb7d38552820def5fcfe8f91c6fd98ac5bb0d0fc151a",
        "60948f39146fd231f84dc2fdaa34a6929d2b93a2b477b5b857eab675257da74a",
        "80ef039fb236bae4334cddb4ba182a81e5aa59dcee59abf094500214e2af7fe7",
        "d4e404b479dd8505676a30e821e0c0bcaa73c1a56b52ae3ad88e7ef1a4c9862f",
    );

    const Q: &str = concat!(
        "c65d182e430013ed622200bfb4dc9aad75b949b96bdc63bf5ff34b2c3aef51e5",
        "c25af086a5b2f8dd894adef8f6f4e68ab566e365dbe6702609476b39c6f5cea7",
        "8654b59e66d4fced71761410c358edeef60521d783c40167be0e899c8a7f2251",
        "014452d5a462f66b33b6c9c21275216b59826bde902c8b33f7924747ad18ccdf",
    );

    const SPKI: &str = concat!(
        "30820122300d06092a864886f70d01010105000382010f003082010a02820101",
        "009ec284355c6e2fbc89a73b5ee4a76125159bd3b4ca76710f6fdc99c2c427f3",
        "7655651aadcbca0594fe8b08902dbffaf5ded0242b6f4103773da941295ec413",
        "26519de3edcad98fb2fcef3f81e02d00c65fdd11bf5d1b4a6b610ab5abd90999",
        "6fab19d109e9c6a1186d796bd8e999b33c03a3acfc428b304725b73177135b6a",
        "9e260dfd482b56888923ba6382ab2fe91792f5bbaf313fc1eb09be9565c2f22f",
        "f03a21260877f359add8a0e4f25270c83a2ae4c5f56c85fec89760581bbe6020",
        "9d96d4205ea2589ceb7608942f8a36a10b4cd8af4f008815010b9282594d09ac",
        "105ab58c598a6530934d1c24db3a95030d5f3040ba5a572874dc36066a79e156",
        "f10203010001",
    );

    const PKCS1_SHA256: &str = concat!(
        "0f645ff309b9cf43a201587ee19bd224307dc5806a228fcbf8f0d7ac8085a08b",
        "08b5ba7ca28e8b87d80f3a74db3ab2599c635be237c92a9f52c8b0c300bfd419",
        "b91cb90f2447d63e76d3f96c7e2e436265632030b5f9779fb0b1b46ff44102d5",
        "4432f629fa3f796366d5891ba48311bc75a54663e2d6daa5bbefc3e3f6d76f8e",
        "690994da41e89b9b2209a05b9e6b1bb84794f4a661841056c1d8a8bed6241932",
        "604ab7744ea8ceeb25e8df72266447b332f6b8d8379c5e2974a1b1036d63f911",
        "e3228d50f5f8a7847500387be5366e1aa32c3f1124fef9738bd02272fa40ff3e",
        "5a0d77e4b15f8881d1b741c4ff0e997face8469f8b9ffbd31d488eac0a1db769",
    );

    const PKCS1_SHA384: &str = concat!(
        "7f29f7e49887bd221bcaa6f88583e6e6c91e0b8ca6e5ae72bf9d9de27a0b91e3",
        "ddc7d02149ff98f60c2e3ee1187f1728a88f973aeea668aa347d71ec5213d6d1",
        "b5c2cb550c881f6e92b472131f1a399e4e4032e800c6b2c3bcae0547bc325151",
        "66a62ab7f3e01ee7dd7449f88a5d986cf2f8d6ce90bff82d7f7b3b41622d66fd",
        "51c9db96676561d85285e9f15c12681976e134ace99af5c8a583adbcc0ce3960",
        "691e286d7ee3b795038a92ed267788c783d39e3b70bc86e0ac709ea317739fb9",
        "190840834bab009552e7a742f8d1b807dd0a3d25699acde00b52fb49277312aa",
        "c38bc0fb11362a4cc1ae0f08e2cb88bd8a2095cd73032adb5cb7b1f4940e0b79",
    );

    const PKCS1_SHA512: &str = concat!(
        "9977bf2a74a0cfb3f2c1107d9380fc8127b1af55599b0ad402b7ebe14b121221",
        "c708b62e660323b8bcbf850cfb051424c77a52f74ee97c0c6b7cebc4a645e0a7",
        "8fbac7dbca82ce9f82334c0a27838df7442177fae34b703893361a362e2a9410",
        "0332a6d80ae2256275b66958bde4ed0e9899e4c744cea3b0846595f0c7cc8d6b",
        "cd4612f5c6eed4ce138ddd0a5877b974d0d55aceb2afcdf6983cb27a4df38405",
        "9e62a06f5dde9280156a91db98b24df3a68078bc41dedd273453775b8b5716fd",
        "126a6e109e200b7dff5086f761e2d92ff91c51e7329f26a7e31d52983cd695cc",
        "0fb99ec887af743dd69cd9eb32a26673dd9af03b2733fd15fba231161027c785",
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

    // The PSS signature of "sample" under SHA-256 with the salt that
    // Signer::sign derives; python3 cryptography verifies it with a 32-octet
    // salt. It pins the derivation, which a replayed case depends on.
    const PSS_SHA256: &str = concat!(
        "22535b61b78ece46ced01ee7f7e4beedcb43c9b10576c2af9ba7bee7132997ec",
        "8939a6202d699a40c00f6d3e96968da28c4c85fdb31ddff0a276195da718df02",
        "68c129793e0ab946f739a8c2a96c2700282f1866239811c5a7867933fe1ac3d8",
        "87c2997c7cfc5744f963b7456388247a5148772ec6b20fdfb86a513ca8576494",
        "ff4788605fbc51a03ca911a4bd6ec9e41cd65a24aa1201ce5e7af95aee2c172e",
        "a6194e8277887a93faef65cb8f9bddc44e4d02146336c8b0d8ca8bb3917c183d",
        "78c2d58349d9fc9c6a640ec241a486c472dd5fc23c9e0aec8400766c0e40812c",
        "f6e18948d293d3e21aea2310d5b763800dfdfe18dbde36f71bd03f751bde309b",
    );

    fn fixed() -> RsaSigner {
        RsaSigner::from_components(&hex(N), &hex(E), &hex(D), &hex(P), &hex(Q)).expect("valid key")
    }

    #[test]
    fn pkcs1_v1_5_signatures_equal_those_of_an_independent_implementation() {
        //= https://www.rfc-editor.org/rfc/rfc8017#section-8.2.1
        //= type=test
        //# c.  Convert the signature representative s to a signature S of
        //#     length k octets (see Section 4.1):
        //#
        //#        S = I2OSP (s, k).
        let key = fixed();
        for (hash, golden) in [
            (Hash::Sha256, PKCS1_SHA256),
            (Hash::Sha384, PKCS1_SHA384),
            (Hash::Sha512, PKCS1_SHA512),
        ] {
            let signature = key
                .sign_as(SignatureAlgorithm::RsaPkcs1(hash), b"sample")
                .expect("signs");
            assert_eq!(signature, hex(golden), "{hash:?}");
            assert_eq!(signature.len(), key.size());
        }
    }

    #[test]
    fn the_default_algorithm_is_pkcs1_v1_5_with_sha_256_and_signing_is_deterministic() {
        let key = fixed();
        assert_eq!(key.algorithm(), SignatureAlgorithm::RsaPkcs1(Hash::Sha256));
        assert_eq!(
            der(&key.signature_algorithm()),
            hex("300d06092a864886f70d01010b0500")
        );
        let signature = key.sign(b"sample").expect("signs");
        assert_eq!(signature, hex(PKCS1_SHA256));
        assert_eq!(key.sign(b"sample").expect("signs"), signature);
        assert_ne!(key.sign(b"other").expect("signs"), signature);
    }

    #[test]
    fn signatures_verify_with_the_rsa_crates_verifier() {
        let key = fixed();
        let public = key.key.to_public_key();
        let hashed = Sha384::digest(b"sample");
        let signature = key
            .sign_as(SignatureAlgorithm::RsaPkcs1(Hash::Sha384), b"sample")
            .expect("signs");
        assert!(
            public
                .verify(Pkcs1v15Sign::new::<Sha384>(), &hashed, &signature)
                .is_ok()
        );
        let other = Sha384::digest(b"samples");
        assert!(
            public
                .verify(Pkcs1v15Sign::new::<Sha384>(), &other, &signature)
                .is_err()
        );
    }

    #[test]
    fn the_public_key_info_is_rsa_encryption_with_null_and_the_rsa_public_key() {
        //= https://www.rfc-editor.org/rfc/rfc8017#appendix-A.1.1
        //= type=test
        //# RSAPublicKey ::= SEQUENCE {
        //#     modulus           INTEGER,  -- n
        //#     publicExponent    INTEGER   -- e
        //# }
        let spki = der(&fixed().subject_public_key_info());
        // The AlgorithmIdentifier is the BR 7.1.3.1.1 bytes.
        assert_eq!(spki[4..19], hex("300d06092a864886f70d0101010500")[..]);
        assert_eq!(spki, hex(SPKI));
    }

    #[test]
    fn the_public_key_reads_back_as_minimal_der_without_facts() {
        let key = fixed().public_key();
        let bytes = der(&key.to_node());
        let parsed = parse(&bytes, Limits::default()).expect("parses");
        assert!(parsed.nodes().iter().all(|n| n.facts.is_empty()));
        assert_eq!(key.modulus, hex(N));
        assert_eq!(key.exponent, hex(E));
        let spki = der(&fixed().subject_public_key_info());
        let parsed = parse(&spki, Limits::default()).expect("parses");
        assert!(parsed.nodes().iter().all(|n| n.facts.is_empty()));
    }

    /// Yields `salt`, then `rest` forever.
    struct Fixed {
        salt: Vec<u8>,
        rest: u8,
    }

    impl rand_core::TryRng for Fixed {
        type Error = std::convert::Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            unreachable!("PSS reads bytes only")
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            unreachable!("PSS reads bytes only")
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            for byte in dst {
                *byte = if self.salt.is_empty() {
                    self.rest
                } else {
                    self.salt.remove(0)
                };
            }
            Ok(())
        }
    }

    impl rand_core::TryCryptoRng for Fixed {}

    fn pss_verifies<D: Digest + FixedOutputReset>(
        key: &RsaSigner,
        message: &[u8],
        signature: &[u8],
    ) -> bool {
        let salt_len = <D as Digest>::output_size();
        key.key
            .to_public_key()
            .verify(
                Pss::<D>::new_with_salt(salt_len),
                &D::digest(message),
                signature,
            )
            .is_ok()
    }

    #[test]
    fn pss_signatures_verify_with_the_rsa_crates_verifier_with_a_digest_long_salt() {
        //= https://www.rfc-editor.org/rfc/rfc8017#section-8.1.1
        //= type=test
        //# c.  Convert the signature representative s to a signature S of
        //#     length k octets (see Section 4.1):
        //#
        //#        S = I2OSP (s, k).
        let key = fixed();
        let algorithm = |hash| SignatureAlgorithm::RsaPss(hash);
        let sha256 = key
            .sign_as(algorithm(Hash::Sha256), b"sample")
            .expect("signs");
        let sha384 = key
            .sign_as(algorithm(Hash::Sha384), b"sample")
            .expect("signs");
        let sha512 = key
            .sign_as(algorithm(Hash::Sha512), b"sample")
            .expect("signs");
        for signature in [&sha256, &sha384, &sha512] {
            assert_eq!(signature.len(), key.size());
        }
        assert!(pss_verifies::<Sha256>(&key, b"sample", &sha256));
        assert!(pss_verifies::<Sha384>(&key, b"sample", &sha384));
        assert!(pss_verifies::<Sha512>(&key, b"sample", &sha512));
        assert!(!pss_verifies::<Sha256>(&key, b"samples", &sha256));
        assert!(!pss_verifies::<Sha384>(&key, b"sample", &sha256));
        // The salt length is part of what verifies: a key signing with
        // another one would not pass.
        let other_salt = key.key.to_public_key().verify(
            Pss::<Sha256>::new_with_salt(20),
            &Sha256::digest(b"sample"),
            &sha256,
        );
        assert!(other_salt.is_err());
    }

    #[test]
    fn the_pss_salt_of_signer_sign_is_a_function_of_key_and_message() {
        let key = fixed().with_algorithm(SignatureAlgorithm::RsaPss(Hash::Sha256));
        let first = key.sign(b"sample").expect("signs");
        assert_eq!(first, hex(PSS_SHA256));
        assert_eq!(key.sign(b"sample").expect("signs"), first);
        assert_ne!(key.sign(b"other").expect("signs"), first);
        assert_eq!(
            der(&key.signature_algorithm()),
            hex(
                "304106092a864886f70d01010a3034a00f300d0609608648016503040201
                 0500a11c301a06092a864886f70d010108300d0609608648016503040201
                 0500a203020120"
            )
        );
    }

    #[test]
    fn the_pss_salt_is_the_first_digest_length_octets_of_the_rng_and_nothing_else_is_drawn() {
        //= https://www.rfc-editor.org/rfc/rfc8017#section-9.1.1
        //= type=test
        //# 4.   Generate a random octet string salt of length sLen; if sLen =
        //#      0, then salt is the empty string.
        let key = fixed();
        let sign = |salt: u8, rest: u8| {
            let mut rng = Fixed {
                salt: vec![salt; 32],
                rest,
            };
            key.sign_pss_with_rng(Hash::Sha256, b"sample", &mut rng)
                .expect("signs")
        };
        assert_eq!(sign(1, 0), sign(1, 0));
        assert_eq!(
            sign(1, 0),
            sign(1, 0xFF),
            "octets after the salt are not read"
        );
        assert_ne!(sign(1, 0), sign(2, 0));
        let mut seeded = crate::pki::SeedRng::from_seed([7; 32]);
        let one = key
            .sign_pss_with_rng(Hash::Sha256, b"sample", &mut seeded)
            .expect("signs");
        let mut again = crate::pki::SeedRng::from_seed([7; 32]);
        let two = key
            .sign_pss_with_rng(Hash::Sha256, b"sample", &mut again)
            .expect("signs");
        assert_eq!(one, two);
        assert!(pss_verifies::<Sha256>(&key, b"sample", &one));
    }

    #[test]
    fn a_key_too_small_for_pss_is_a_named_error_and_a_fitting_one_signs() {
        //= https://www.rfc-editor.org/rfc/rfc8017#section-9.1.1
        //= type=test
        //# 3.   If emLen < hLen + sLen + 2, output "encoding error" and stop.
        // 1024 bits are 128 octets: SHA-384 needs 2 * 48 + 2 = 98, SHA-512
        // 2 * 64 + 2 = 130.
        let key = RsaSigner::generate(1024, &mut crate::pki::SeedRng::from_seed([4; 32]))
            .expect("1024 bits is the smallest size of `generate`");
        assert_eq!(
            key.sign_as(SignatureAlgorithm::RsaPss(Hash::Sha512), b"x"),
            Err(SignError::KeyTooSmall {
                needed: 130,
                available: 128
            })
        );
        let signature = key
            .sign_as(SignatureAlgorithm::RsaPss(Hash::Sha384), b"x")
            .expect("98 octets fit in 128");
        assert!(pss_verifies::<Sha384>(&key, b"x", &signature));
    }

    #[test]
    fn a_signature_algorithm_that_is_not_rsa_is_refused() {
        let key = fixed();
        assert!(key.sign_as(SignatureAlgorithm::Ed25519, b"x").is_err());
    }

    #[test]
    fn a_key_from_components_that_do_not_fit_is_refused() {
        assert!(RsaSigner::from_components(&hex(N), &hex(E), &hex(D), &hex(P), &hex(P)).is_err());
    }

    #[test]
    fn the_pool_gives_the_same_2048_bit_key_for_the_same_seed_and_index() {
        let spki = |seed: u64, index: u8| {
            der(&KeyPool::new(seed)
                .signer(KeyKind::Rsa(2048), index)
                .expect("in range")
                .subject_public_key_info())
        };
        assert_eq!(spki(1, 2), spki(1, 2));
        assert_ne!(spki(1, 2), spki(1, 3));
        assert_ne!(spki(1, 2), spki(2, 2));
        // 294 octets: the 24-octet header, the 270-octet RSAPublicKey; the
        // exponent 65537 closes it.
        let spki = spki(1, 2);
        assert_eq!(spki.len(), 294);
        assert_eq!(spki[spki.len() - 5..], hex("0203010001")[..]);
        let pool = KeyPool::new(1);
        let key = pool.signer(KeyKind::Rsa(2048), 2).expect("in range");
        assert_eq!(key.sign(b"tbs").expect("signs").len(), 256);
    }

    #[test]
    fn key_zero_of_pool_zero_is_pinned() {
        // A change of this value is a change of every stored key: a
        // Cargo.lock bump (rsa, crypto-primes, crypto-bigint) or a code
        // change altered key derivation. It is the SHA-256 of the
        // SubjectPublicKeyInfo.
        let pool = KeyPool::new(0);
        let key = pool.signer(KeyKind::Rsa(2048), 0).expect("in range");
        let digest = Sha256::digest(der(&key.subject_public_key_info()));
        let got: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            got,
            "a505085b933cf6f09af7b4636da9be62ab80513dd6c32323c92b0c3738986d05"
        );
    }

    #[test]
    fn a_key_fits_an_algorithm_when_its_padding_does() {
        //= https://www.rfc-editor.org/rfc/rfc8017#section-9.2
        //= type=test
        //# 3.  If emLen < tLen + 11, output "intended encoded message length
        //#     too short" and stop.
        let key = fixed();
        for hash in [Hash::Sha256, Hash::Sha384, Hash::Sha512] {
            assert!(key.fits(SignatureAlgorithm::RsaPkcs1(hash)));
            assert!(key.fits(SignatureAlgorithm::RsaPss(hash)));
        }
        assert!(!key.fits(SignatureAlgorithm::Ed25519));
        // 1024 bits are 128 octets: PSS with SHA-512 needs 130, PKCS#1
        // v1.5 with SHA-512 19 + 64 + 11 = 94.
        let small =
            RsaSigner::generate(1024, &mut crate::pki::SeedRng::from_seed([4; 32])).expect("a key");
        assert!(!small.fits(SignatureAlgorithm::RsaPss(Hash::Sha512)));
        assert!(small.fits(SignatureAlgorithm::RsaPss(Hash::Sha384)));
        assert!(small.fits(SignatureAlgorithm::RsaPkcs1(Hash::Sha512)));
        for algorithm in [
            SignatureAlgorithm::RsaPss(Hash::Sha512),
            SignatureAlgorithm::RsaPss(Hash::Sha384),
            SignatureAlgorithm::RsaPkcs1(Hash::Sha512),
        ] {
            assert_eq!(
                small.fits(algorithm),
                small.sign_as(algorithm, b"x").is_ok(),
                "{algorithm:?}"
            );
        }
    }

    /// Whether the RSA key `issuer` verifies `signature` of `tbs` in `scheme`,
    /// with the rsa crate, which checks the length of the signature.
    fn verifies_as(issuer: &RsaSigner, scheme: SigScheme, tbs: &[u8], signature: &[u8]) -> bool {
        let public = issuer.key.to_public_key();
        match scheme {
            SigScheme::RsaPkcs1(Hash::Sha256) => public
                .verify(
                    Pkcs1v15Sign::new::<Sha256>(),
                    &Sha256::digest(tbs),
                    signature,
                )
                .is_ok(),
            SigScheme::RsaPkcs1(Hash::Sha384) => public
                .verify(
                    Pkcs1v15Sign::new::<Sha384>(),
                    &Sha384::digest(tbs),
                    signature,
                )
                .is_ok(),
            SigScheme::RsaPkcs1(Hash::Sha512) => public
                .verify(
                    Pkcs1v15Sign::new::<Sha512>(),
                    &Sha512::digest(tbs),
                    signature,
                )
                .is_ok(),
            SigScheme::RsaPss(Hash::Sha256) => pss_verifies::<Sha256>(issuer, tbs, signature),
            SigScheme::RsaPss(Hash::Sha384) => pss_verifies::<Sha384>(issuer, tbs, signature),
            SigScheme::RsaPss(Hash::Sha512) => pss_verifies::<Sha512>(issuer, tbs, signature),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn conforming_certificates_of_rsa_issuers_use_every_algorithm_and_verify() {
        use crate::engine::{Budget, TestCase};
        use crate::pki::certificate::signature_octets;
        use crate::pki::{Profile, Rfc5280, Violations};
        use std::collections::BTreeSet;

        let pool = KeyPool::new(1);
        let profile = Rfc5280::new(KeyKind::Rsa(2048)).with_violations(Violations::Never);
        let mut seen = BTreeSet::new();
        for seed in 0..120 {
            let mut tc = TestCase::random(seed, Budget::default());
            let case = profile.generate(&mut tc, &pool).expect("generates");
            assert!(case.labels.is_empty(), "seed {seed}: {:?}", case.labels);
            let parsed = parse(&case.der, Limits::default()).expect("parses");
            assert!(
                parsed.nodes().iter().all(|n| n.facts.is_empty()),
                "seed {seed}"
            );
            let certificate = parsed.to_node().expect("one root");
            let crate::asn1::Body::Constructed(children) = &certificate.body else {
                panic!("a SEQUENCE");
            };
            let tbs = der(&children[0]);
            let signature = signature_octets(&children[2]).expect("a BIT STRING");
            let issuer = pool
                .signer(case.issuer.0, case.issuer.1)
                .expect("a key")
                .rsa()
                .expect("an RSA key");
            let verifies = verifies_as(issuer, case.signed_with.scheme, &tbs, &signature);
            assert!(verifies, "seed {seed}: {:?}", case.signed_with);
            // The certificate names the algorithm it was signed with.
            let scheme = match case.signed_with.scheme {
                SigScheme::RsaPss(hash) => SignatureAlgorithm::RsaPss(hash),
                SigScheme::RsaPkcs1(hash) => SignatureAlgorithm::RsaPkcs1(hash),
                other => panic!("{other:?}"),
            };
            assert_eq!(
                der(&children[1]),
                der(&signature_algorithm(scheme)),
                "seed {seed}"
            );
            seen.insert(format!("{:?}", case.signed_with.scheme));
        }
        assert_eq!(seen.len(), 6, "{seen:?}");
        // The same seed makes the same certificate.
        let again = |seed| {
            let mut tc = TestCase::random(seed, Budget::default());
            profile.generate(&mut tc, &pool).expect("generates").der
        };
        assert_eq!(again(7), again(7));
    }

    #[test]
    fn a_signature_of_another_length_than_the_modulus_fails_the_length_check_and_may_be_the_same_integer()
     {
        use crate::engine::{Budget, TestCase};
        use crate::pki::certificate::signature_octets;
        use crate::pki::signature_form::RSA_LENGTH;
        use crate::pki::{Profile, Rfc5280, Violations, catalog};
        use std::collections::BTreeSet;

        //= https://www.rfc-editor.org/rfc/rfc8017#section-8.2.2
        //= type=test
        //# 1.  Length checking: If the length of the signature S is not k
        //#     octets, output "invalid signature" and stop.
        //= https://www.rfc-editor.org/rfc/rfc8017#section-8.1.2
        //= type=test
        //# 1.  Length checking: If the length of the signature S is not k
        //#     octets, output "invalid signature" and stop.
        let pool = KeyPool::new(1);
        let kind = KeyKind::Rsa(2048);
        let index = catalog()
            .iter()
            .position(|e| e.label == RSA_LENGTH)
            .expect("in the catalog");
        let profile = Rfc5280::new(kind).with_violations(Violations::Entry(index));
        let (mut lengths, mut same, mut different) = (BTreeSet::new(), 0, 0);
        for seed in 0..80 {
            let mut tc = TestCase::random(seed, Budget::default());
            let case = profile.generate(&mut tc, &pool).expect("generates");
            let labels: Vec<&str> = case.labels.iter().map(|(_, l)| l.id).collect();
            assert_eq!(labels, [RSA_LENGTH.id], "seed {seed}");
            let certificate = parse(&case.der, Limits::default())
                .expect("parses")
                .to_node()
                .expect("one root");
            let crate::asn1::Body::Constructed(children) = &certificate.body else {
                panic!("a SEQUENCE");
            };
            let tbs = der(&children[0]);
            let signature = signature_octets(&children[2]).expect("a BIT STRING");
            let issuer = pool
                .signer(case.issuer.0, case.issuer.1)
                .expect("a key")
                .rsa()
                .expect("an RSA key");
            let k = issuer.size();
            assert_ne!(signature.len(), k, "seed {seed}");
            let scheme = case.signed_with.scheme;
            assert!(
                !verifies_as(issuer, scheme, &tbs, &signature),
                "seed {seed}"
            );
            lengths.insert(signature.len().abs_diff(k));
            // The same octets as an integer of k octets, if there is one.
            let zeros = signature.iter().take_while(|&&b| b == 0).count();
            let magnitude = &signature[zeros..];
            if magnitude.len() > k {
                different += 1;
                continue;
            }
            let mut fitted = vec![0; k - magnitude.len()];
            fitted.extend_from_slice(magnitude);
            if verifies_as(issuer, scheme, &tbs, &fitted) {
                same += 1;
            } else {
                different += 1;
            }
        }
        assert_eq!(lengths, BTreeSet::from([1]));
        assert!(same > 0 && different > 0, "{same} {different}");
    }

    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn random_draws_reach_the_length_violation_of_an_rsa_issuer() {
        use crate::engine::{Budget, TestCase};
        use crate::pki::signature_form::RSA_LENGTH;
        use crate::pki::{Profile, Rfc5280, Violations};

        let pool = KeyPool::new(1);
        let profile = Rfc5280::new(KeyKind::Rsa(2048)).with_violations(Violations::Random);
        let hits = (0..3000)
            .filter_map(|seed| {
                let mut tc = TestCase::random(seed, Budget::default());
                profile.generate(&mut tc, &pool).ok()
            })
            .filter(|case| case.labels.iter().any(|(_, l)| *l == RSA_LENGTH))
            .count();
        assert!(hits >= 3, "{hits} of 3000");
    }

    #[test]
    fn a_size_the_pool_does_not_hold_is_an_unknown_kind() {
        let pool = KeyPool::new(0);
        assert_eq!(
            pool.signer(KeyKind::Rsa(1000), 0).err(),
            Some(crate::pki::PoolError::UnknownKind(KeyKind::Rsa(1000)))
        );
    }

    #[cfg(feature = "weak-crypto")]
    mod weak {
        use super::*;
        use crate::pki::SeedRng;

        // python3 cryptography's PKCS1v15 signature of "sample" under
        // SHA-1 with the fixed key.
        const PKCS1_SHA1: &str = concat!(
            "95f2c8b41bb621c3732a1df26c7cc74dbd8a3b12065e11d193ba3c61fb21ca5e",
            "3932205b567dc961813e90bb77cfd36c55e62df677113a6716ae12a5c4db7c81",
            "d058492e953fa1e3daf98e2a9a6beb5e184408f319d82bec6792f143c3424d27",
            "51105480eb7a1eb00245d7b6ca9128bf4159785134c548cc3df3a3906dc0a598",
            "72ec355ffbf922d1c6fcf540f066d8407952838b4be2d8a809a67f44b6858a5b",
            "3d81fdcc3463a1df825111a5196dac9fd84989386316bf746f8d008f6c4746e2",
            "c177d14d0a1240662161634e93f9578dfc2af606c4cb16e759c1dd1ad66d1d85",
            "6c393fa20fb3705121b62d7b3f4d98116e4907a159a99b1c35680b4e8a8a9c31",
        );

        fn weak_key(bits: usize, exponent: u32) -> RsaSigner {
            let mut rng = SeedRng::from_seed([3; 32]);
            RsaSigner::generate_weak(bits, exponent, &mut rng).expect("key")
        }

        fn verifies(key: &RsaSigner, hash: Hash, message: &[u8], signature: &[u8]) -> bool {
            let Hash::Sha256 = hash else {
                panic!("only SHA-256 is checked here");
            };
            key.key
                .to_public_key()
                .verify(
                    Pkcs1v15Sign::new::<Sha256>(),
                    &Sha256::digest(message),
                    signature,
                )
                .is_ok()
        }

        #[test]
        fn pkcs1_v1_5_with_sha1_equals_an_independent_implementation() {
            //= .duvet/specifications/cabforum/BR.md#7-1-3-2-1-rsa
            //= type=test
            //# `300d06092a864886f70d0101050500`
            let key = fixed().with_algorithm(SignatureAlgorithm::RsaPkcs1(Hash::Sha1));
            assert_eq!(key.sign(b"sample").expect("signs"), hex(PKCS1_SHA1));
            assert_eq!(
                der(&key.signature_algorithm()),
                hex("300d06092a864886f70d0101050500")
            );
        }

        #[test]
        fn pss_with_sha1_signs_and_verifies() {
            let key = fixed();
            let signature = key
                .sign_as(SignatureAlgorithm::RsaPss(Hash::Sha1), b"sample")
                .expect("signs");
            assert!(
                key.key
                    .to_public_key()
                    .verify(
                        Pss::<Sha1>::new_with_salt(20),
                        &Sha1::digest(b"sample"),
                        &signature
                    )
                    .is_ok()
            );
        }

        #[test]
        fn small_keys_sign_when_the_hash_fits() {
            for (bits, size) in [(512, 64), (1024, 128)] {
                let key = weak_key(bits, 65_537);
                assert_eq!(key.size(), size);
                let signature = key.sign(b"tbs").expect("SHA-256 PKCS#1 fits");
                assert!(verifies(&key, Hash::Sha256, b"tbs", &signature));
                assert!(!verifies(&key, Hash::Sha256, b"other", &signature));
            }
            // PSS with SHA-512 needs 2 * 64 + 2 = 130 octets of encoded
            // message, more than a 512-bit key has.
            let key = weak_key(512, 65_537);
            assert_eq!(
                key.sign_as(SignatureAlgorithm::RsaPss(Hash::Sha512), b"x"),
                Err(SignError::KeyTooSmall {
                    needed: 130,
                    available: 64
                })
            );
            assert!(
                key.sign_as(SignatureAlgorithm::RsaPss(Hash::Sha1), b"x")
                    .is_ok()
            );
        }

        #[test]
        fn exponent_3_keys_have_the_exponent_3_in_the_public_key_info() {
            for bits in [1024, 2048] {
                let key = weak_key(bits, 3);
                assert_eq!(key.public_key().exponent, [3]);
                let spki = der(&key.subject_public_key_info());
                assert_eq!(spki[spki.len() - 3..], [0x02, 0x01, 0x03]);
                let signature = key.sign(b"tbs").expect("signs");
                assert!(verifies(&key, Hash::Sha256, b"tbs", &signature));
            }
        }

        #[test]
        fn the_pool_holds_the_weak_kinds() {
            let pool = KeyPool::new(3);
            for (kind, modulus_octets, exponent_tail) in [
                (KeyKind::Rsa(512), 64, [0x01, 0x00, 0x01]),
                (KeyKind::Rsa(1024), 128, [0x01, 0x00, 0x01]),
                (KeyKind::RsaExponent3(1024), 128, [0x02, 0x01, 0x03]),
                (KeyKind::RsaExponent3(2048), 256, [0x02, 0x01, 0x03]),
            ] {
                let key = pool.signer(kind, 0).expect("in range");
                assert_eq!(key.sign(b"tbs").expect("signs").len(), modulus_octets);
                let spki = der(&key.subject_public_key_info());
                assert_eq!(spki[spki.len() - 3..], exponent_tail, "{kind:?}");
            }
            assert_eq!(
                pool.signer(KeyKind::RsaExponent3(4096), 0).err(),
                Some(crate::pki::PoolError::UnknownKind(KeyKind::RsaExponent3(
                    4096
                )))
            );
        }

        #[test]
        fn weak_key_zero_of_pool_zero_is_pinned() {
            // As `key_zero_of_pool_zero_is_pinned`: the SHA-256 of the
            // SubjectPublicKeyInfo, which changes only if key derivation does.
            let pool = KeyPool::new(0);
            for (kind, want) in [
                (
                    KeyKind::Rsa(512),
                    "c0e02fd5f69121e29c7063d94745962e9d1a88b0c1ff0a6b6f61eaa6aef5dd43",
                ),
                (
                    KeyKind::RsaExponent3(1024),
                    "0f21ee365ccb7520185452d630a753a0d8a9ae8b1a905edd1b1c2a17d964aec4",
                ),
            ] {
                let key = pool.signer(kind, 0).expect("in range");
                let digest = Sha256::digest(der(&key.subject_public_key_info()));
                let got: String = digest.iter().map(|b| format!("{b:02x}")).collect();
                assert_eq!(got, want, "{kind:?}");
            }
        }

        #[test]
        fn the_unchecked_generator_makes_the_key_of_the_checked_one() {
            let checked = RsaSigner::generate(1024, &mut SeedRng::from_seed([5; 32])).expect("key");
            let unchecked =
                RsaSigner::generate_weak(1024, 65_537, &mut SeedRng::from_seed([5; 32]))
                    .expect("key");
            assert_eq!(checked.public_key(), unchecked.public_key());
            assert!(RsaSigner::generate(512, &mut SeedRng::from_seed([5; 32])).is_err());
        }

        #[test]
        fn weak_keys_read_back_as_minimal_der_without_facts() {
            for key in [weak_key(512, 65_537), weak_key(1024, 3)] {
                let spki = der(&key.subject_public_key_info());
                let parsed = parse(&spki, Limits::default()).expect("parses");
                assert!(parsed.nodes().iter().all(|n| n.facts.is_empty()));
            }
        }
    }
}
