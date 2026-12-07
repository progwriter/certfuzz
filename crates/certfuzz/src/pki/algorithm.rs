// SPDX-License-Identifier: Apache-2.0
//! `AlgorithmIdentifier` builders for the SubjectPublicKeyInfo and signature
//! algorithms the CA/Browser Forum Baseline Requirements permit (7.1.3),
//! encoded byte for byte as they prescribe, and Ed25519 (RFC 8410) and ML-DSA
//! (RFC 9881), and DSA with SHA-256 (RFC 5758).

use super::oid::{self, Arcs};
use crate::asn1::{
    Body, Class, Label, Node, Tag, explicit, integer_u64, null, oid as oid_node, sequence,
};

/// A hash function of the signature algorithms the Baseline Requirements
/// permit, and SHA-1 with `weak-crypto`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Hash {
    /// SHA-1, which the Baseline Requirements no longer permit in
    /// certificates (BR 7.1.3.2.1, sunset 2026-09-15).
    #[cfg(feature = "weak-crypto")]
    Sha1,
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

impl Hash {
    fn arcs(self) -> Arcs {
        match self {
            #[cfg(feature = "weak-crypto")]
            Hash::Sha1 => oid::SHA1,
            Hash::Sha256 => oid::SHA256,
            Hash::Sha384 => oid::SHA384,
            Hash::Sha512 => oid::SHA512,
        }
    }

    /// The digest length in octets, which is also the PSS salt length the
    /// Baseline Requirements prescribe.
    pub(super) fn digest_len(self) -> u64 {
        match self {
            #[cfg(feature = "weak-crypto")]
            Hash::Sha1 => 20,
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
            Hash::Sha512 => 64,
        }
    }
}

/// An elliptic curve of the permitted ECDSA keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Curve {
    /// P-256 (secp256r1).
    P256,
    /// P-384 (secp384r1).
    P384,
    /// P-521 (secp521r1).
    P521,
}

/// An ML-DSA parameter set (FIPS 204), named by its NIST security category.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    /// ML-DSA-44 (category 2): 1312-octet public keys, 2420-octet
    /// signatures.
    L44,
    /// ML-DSA-65 (category 3): 1952-octet public keys, 3309-octet
    /// signatures.
    L65,
    /// ML-DSA-87 (category 5): 2592-octet public keys, 4627-octet
    /// signatures.
    L87,
}

impl Level {
    fn arcs(self) -> Arcs {
        match self {
            Level::L44 => oid::ML_DSA_44,
            Level::L65 => oid::ML_DSA_65,
            Level::L87 => oid::ML_DSA_87,
        }
    }
}

/// The algorithm of a subject public key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PublicKeyAlgorithm {
    /// RSA, always `rsaEncryption`, never RSASSA-PSS.
    Rsa,
    /// ECDSA on a named curve.
    Ecdsa(Curve),
    /// Ed25519 (RFC 8410), which the Baseline Requirements do not list.
    Ed25519,
    /// X25519 (RFC 8410), a key-agreement key, which the Baseline
    /// Requirements do not list.
    X25519,
    /// X448 (RFC 8410), a key-agreement key, which the Baseline
    /// Requirements do not list.
    X448,
    /// ML-DSA (RFC 9881), which the Baseline Requirements do not list.
    MlDsa(Level),
}

/// A signature algorithm with the parameters the Baseline Requirements fix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SignatureAlgorithm {
    /// RSASSA-PKCS1-v1_5.
    RsaPkcs1(Hash),
    /// RSASSA-PSS with MGF-1 on the same hash and a salt as long as the
    /// digest.
    RsaPss(Hash),
    /// ECDSA with the hash that goes with the signing key's curve: SHA-256
    /// for P-256, SHA-384 for P-384, SHA-512 for P-521.
    Ecdsa(Curve),
    /// Ed25519 in pure mode (RFC 8410), which the Baseline Requirements do
    /// not list.
    Ed25519,
    /// ML-DSA (RFC 9881) with the empty context string, which the
    /// Baseline Requirements do not list.
    MlDsa(Level),
    /// DSA with SHA-256 (RFC 5758 section 3.1), which the Baseline
    /// Requirements do not list. The `AlgorithmIdentifier` of a DSA public
    /// key carries the domain parameters of the key, so it is built with the
    /// key (`DsaSigner`), not by [`public_key_algorithm`].
    Dsa,
}

fn context(number: u32) -> Tag {
    Tag {
        class: Class::ContextSpecific,
        constructed: true,
        number,
    }
}

/// `AlgorithmIdentifier` with an explicit NULL as parameters.
fn with_null(algorithm: Arcs) -> Node {
    sequence(vec![oid_node(algorithm), null()])
}

/// `AlgorithmIdentifier` of `hash` with an explicit NULL as parameters.
fn hash_identifier(hash: Hash) -> Node {
    with_null(hash.arcs())
}

//= .duvet/specifications/cabforum/BR.md#7-1-3-1-1-rsa
//= type=implementation
//# The CA SHALL indicate an RSA key using the `rsaEncryption` (OID: 1.2.840.113549.1.1.1) algorithm identifier. The parameters MUST be present, and MUST be an explicit NULL.
//= .duvet/specifications/cabforum/BR.md#7-1-3-1-1-rsa
//= type=implementation
//# When encoded, the `AlgorithmIdentifier` for RSA keys MUST be byte-for-byte identical with the following hex-encoded bytes: `300d06092a864886f70d0101010500`
fn rsa_key() -> Node {
    with_null(oid::RSA_ENCRYPTION)
}

//= https://www.rfc-editor.org/rfc/rfc5480#section-2.1.1
//= type=implementation
//# The parameter for id-ecPublicKey is as follows and MUST always be
//# present:
//= .duvet/specifications/cabforum/BR.md#7-1-3-1-2-ecdsa
//= type=implementation
//# The CA SHALL indicate an ECDSA key using the `id-ecPublicKey` (OID: 1.2.840.10045.2.1) algorithm identifier. The parameters MUST use the `namedCurve` encoding.
fn ecdsa_key(curve: Curve) -> Node {
    let named_curve = match curve {
        Curve::P256 => oid::SECP256R1,
        Curve::P384 => oid::SECP384R1,
        Curve::P521 => oid::SECP521R1,
    };
    sequence(vec![oid_node(oid::EC_PUBLIC_KEY), oid_node(named_curve)])
}

//= https://www.rfc-editor.org/rfc/rfc8410#section-3
//= type=implementation
//# all of the OIDs, the parameters MUST be absent.
fn ed25519() -> Node {
    sequence(vec![oid_node(oid::ED25519)])
}

fn x25519() -> Node {
    sequence(vec![oid_node(oid::X25519)])
}

fn x448() -> Node {
    sequence(vec![oid_node(oid::X448)])
}

//= https://www.rfc-editor.org/rfc/rfc9881#section-3
//= type=implementation
//# The parameters of these signature
//# algorithms MUST be absent, as explained in Section 2.  That is, the
//# AlgorithmIdentifier SHALL be a SEQUENCE of one component, the OID id-
//# ml-dsa-*, where * is 44, 65, or 87 -- see Section 2.
fn ml_dsa(level: Level) -> Node {
    sequence(vec![oid_node(level.arcs())])
}

//= https://www.rfc-editor.org/rfc/rfc5758#section-3.1
//= type=implementation
//# When the id-dsa-with-sha224 or id-dsa-with-sha256 algorithm
//# identifier appears in the algorithm field as an AlgorithmIdentifier,
//# the encoding SHALL omit the parameters field.  That is, the
//# AlgorithmIdentifier SHALL be a SEQUENCE of one component, the OID id-
//# dsa-with-sha224 or id-dsa-with-sha256.
fn dsa_sha256() -> Node {
    sequence(vec![oid_node(oid::DSA_WITH_SHA256)])
}

/// The `AlgorithmIdentifier` of a SubjectPublicKeyInfo (BR 7.1.3.1; RFC 8410
/// section 3 for Ed25519, X25519 and X448; RFC 9881 section 4 for ML-DSA).
pub fn public_key_algorithm(algorithm: PublicKeyAlgorithm) -> Node {
    match algorithm {
        PublicKeyAlgorithm::Rsa => rsa_key(),
        PublicKeyAlgorithm::Ecdsa(curve) => ecdsa_key(curve),
        PublicKeyAlgorithm::Ed25519 => ed25519(),
        PublicKeyAlgorithm::X25519 => x25519(),
        PublicKeyAlgorithm::X448 => x448(),
        PublicKeyAlgorithm::MlDsa(level) => ml_dsa(level),
    }
}

//= .duvet/specifications/cabforum/BR.md#7-1-3-2-1-rsa
//= type=implementation
//# The CA SHALL use one of the following signature algorithms and encodings. When encoded, the `AlgorithmIdentifier` MUST be byte-for-byte identical with the specified hex-encoded bytes.
fn rsa_pkcs1(hash: Hash) -> Node {
    with_null(match hash {
        #[cfg(feature = "weak-crypto")]
        Hash::Sha1 => oid::SHA1_WITH_RSA,
        Hash::Sha256 => oid::SHA256_WITH_RSA,
        Hash::Sha384 => oid::SHA384_WITH_RSA,
        Hash::Sha512 => oid::SHA512_WITH_RSA,
    })
}

// PSS-params of RFC 4055 with the hash, MGF-1 with the same hash and the
// salt length of the digest; the default trailerField is omitted. With SHA-1
// all three fields are the defaults, so the parameters are an empty SEQUENCE.
fn rsa_pss(hash: Hash) -> Node {
    //= https://www.rfc-editor.org/rfc/rfc8017#appendix-A.2.3
    //= type=implementation
    //# RSASSA-PSS-params ::= SEQUENCE {
    //#     hashAlgorithm      [0] HashAlgorithm      DEFAULT sha1,
    //#     maskGenAlgorithm   [1] MaskGenAlgorithm   DEFAULT mgf1SHA1,
    //#     saltLength         [2] INTEGER            DEFAULT 20,
    //~ .duvet/specifications/itu/x690.md#11-5
    //~ type=implementation
    //% The encoding of a set value or sequence value shall not include an encoding for any component value which is equal to its
    //% default value.
    #[cfg(feature = "weak-crypto")]
    if hash == Hash::Sha1 {
        return sequence(vec![oid_node(oid::RSASSA_PSS), sequence(Vec::new())]);
    }
    pss_with(hash, hash, hash.digest_len())
}

/// The `AlgorithmIdentifier` of RSASSA-PSS with `hash`, MGF-1 on `mask_hash`
/// and `salt_length`, every field written out. [`signature_algorithm`] has
/// the same hash for both and the digest length; another combination is a
/// parameter set that a signature made with the standard one does not
/// satisfy.
pub(super) fn pss_with(hash: Hash, mask_hash: Hash, salt_length: u64) -> Node {
    let hash_algorithm = explicit(context(0), hash_identifier(hash));
    let mask_generation = explicit(
        context(1),
        sequence(vec![oid_node(oid::MGF1), hash_identifier(mask_hash)]),
    );
    let salt_length = explicit(context(2), integer_u64(salt_length));
    sequence(vec![
        oid_node(oid::RSASSA_PSS),
        sequence(vec![hash_algorithm, mask_generation, salt_length]),
    ])
}

#[cfg_attr(
    not(feature = "rsa"),
    expect(dead_code, reason = "only the RSA entries of the catalog use it")
)]
/// [`pss_with`] with the same hash for the mask, a salt as long as the
/// digest, and `trailerField [3]` written out as 1, the DEFAULT, which DER
/// leaves out. `label` goes on the trailer field.
pub(super) fn pss_with_explicit_trailer(hash: Hash, label: Label) -> Node {
    let mut algorithm = pss_with(hash, hash, hash.digest_len());
    let mut trailer = explicit(context(3), integer_u64(1));
    trailer.content_labels.push(label);
    if let Body::Constructed(children) = &mut algorithm.body
        && let Some(Body::Constructed(params)) = children.get_mut(1).map(|c| &mut c.body)
    {
        params.push(trailer);
    }
    algorithm
}

//= .duvet/specifications/cabforum/BR.md#7-1-3-2-2-ecdsa
//= type=implementation
//# The CA SHALL use the appropriate signature algorithm and encoding based upon the signing key used.
fn ecdsa(curve: Curve) -> Node {
    ecdsa_with(match curve {
        Curve::P256 => Hash::Sha256,
        Curve::P384 => Hash::Sha384,
        Curve::P521 => Hash::Sha512,
    })
}

/// The `AlgorithmIdentifier` of ECDSA with `hash` whatever the key's
/// curve (RFC 5758 section 3.2): the identifier does not name the curve.
pub(super) fn ecdsa_with(hash: Hash) -> Node {
    sequence(vec![oid_node(match hash {
        #[cfg(feature = "weak-crypto")]
        Hash::Sha1 => oid::ECDSA_WITH_SHA1,
        Hash::Sha256 => oid::ECDSA_WITH_SHA256,
        Hash::Sha384 => oid::ECDSA_WITH_SHA384,
        Hash::Sha512 => oid::ECDSA_WITH_SHA512,
    })])
}

//= https://www.rfc-editor.org/rfc/rfc8410#section-6
//= type=implementation
//# The same algorithm identifiers are used for signatures as are used
//# for public keys.  When used to identify signature algorithms, the
//# parameters MUST be absent.
/// The signature `AlgorithmIdentifier` of a certificate (BR 7.1.3.2; RFC
/// 8410 sections 3 and 6 for Ed25519; RFC 9881 section 3 for ML-DSA; RFC
/// 5758 section 3.1 for DSA): both the `signature` field of the
/// TBSCertificate and `signatureAlgorithm`.
pub fn signature_algorithm(algorithm: SignatureAlgorithm) -> Node {
    match algorithm {
        SignatureAlgorithm::RsaPkcs1(hash) => rsa_pkcs1(hash),
        SignatureAlgorithm::RsaPss(hash) => rsa_pss(hash),
        SignatureAlgorithm::Ecdsa(curve) => ecdsa(curve),
        SignatureAlgorithm::Ed25519 => ed25519(),
        SignatureAlgorithm::MlDsa(level) => ml_dsa(level),
        SignatureAlgorithm::Dsa => dsa_sha256(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asn1::{EncodeLimits, Limits, collect_labels, encode, parse};

    /// Hex text of the Baseline Requirements, possibly broken across lines.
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

    //= .duvet/specifications/cabforum/BR.md#7-1-3-1-1-rsa
    //= type=test
    //# When encoded, the `AlgorithmIdentifier` for RSA keys MUST be byte-for-byte identical with the following hex-encoded bytes: `300d06092a864886f70d0101010500`
    //= .duvet/specifications/cabforum/BR.md#7-1-3-1-2-ecdsa
    //= type=test
    //# For P-256 keys, `301306072a8648ce3d020106082a8648ce3d030107`.
    //= .duvet/specifications/cabforum/BR.md#7-1-3-1-2-ecdsa
    //= type=test
    //# For P-384 keys, `301006072a8648ce3d020106052b81040022`.
    //= .duvet/specifications/cabforum/BR.md#7-1-3-1-2-ecdsa
    //= type=test
    //# For P-521 keys, `301006072a8648ce3d020106052b81040023`.
    #[test]
    fn public_key_algorithms_are_the_bytes_of_br_7_1_3_1() {
        let cases = [
            (PublicKeyAlgorithm::Rsa, "300d06092a864886f70d0101010500"),
            (
                PublicKeyAlgorithm::Ecdsa(Curve::P256),
                "301306072a8648ce3d020106082a8648ce3d030107",
            ),
            (
                PublicKeyAlgorithm::Ecdsa(Curve::P384),
                "301006072a8648ce3d020106052b81040022",
            ),
            (
                PublicKeyAlgorithm::Ecdsa(Curve::P521),
                "301006072a8648ce3d020106052b81040023",
            ),
        ];
        for (algorithm, golden) in cases {
            assert_eq!(
                der(&public_key_algorithm(algorithm)),
                hex(golden),
                "{algorithm:?}"
            );
        }
    }

    //= .duvet/specifications/cabforum/BR.md#7-1-3-2-1-rsa
    //= type=test
    //# `300d06092a864886f70d01010b0500`.
    //= .duvet/specifications/cabforum/BR.md#7-1-3-2-1-rsa
    //= type=test
    //# `300d06092a864886f70d01010c0500`.
    //= .duvet/specifications/cabforum/BR.md#7-1-3-2-1-rsa
    //= type=test
    //# `300d06092a864886f70d01010d0500`.
    #[test]
    fn pkcs1_signature_algorithms_are_the_bytes_of_br_7_1_3_2_1() {
        let cases = [
            (Hash::Sha256, "300d06092a864886f70d01010b0500"),
            (Hash::Sha384, "300d06092a864886f70d01010c0500"),
            (Hash::Sha512, "300d06092a864886f70d01010d0500"),
        ];
        for (hash, golden) in cases {
            let node = signature_algorithm(SignatureAlgorithm::RsaPkcs1(hash));
            assert_eq!(der(&node), hex(golden), "{hash:?}");
        }
    }

    //= .duvet/specifications/cabforum/BR.md#7-1-3-2-1-rsa
    //= type=test
    //# 304106092a864886f70d01010a3034a00f300d0609608648016503040201
    //# 0500a11c301a06092a864886f70d010108300d0609608648016503040201
    //# 0500a203020120
    //= .duvet/specifications/cabforum/BR.md#7-1-3-2-1-rsa
    //= type=test
    //# 304106092a864886f70d01010a3034a00f300d0609608648016503040202
    //# 0500a11c301a06092a864886f70d010108300d0609608648016503040202
    //# 0500a203020130
    //= .duvet/specifications/cabforum/BR.md#7-1-3-2-1-rsa
    //= type=test
    //# 304106092a864886f70d01010a3034a00f300d0609608648016503040203
    //# 0500a11c301a06092a864886f70d010108300d0609608648016503040203
    //# 0500a203020140
    #[test]
    fn pss_signature_algorithms_are_the_hexdumps_of_br_7_1_3_2_1() {
        let cases = [
            (
                Hash::Sha256,
                "304106092a864886f70d01010a3034a00f300d0609608648016503040201
                 0500a11c301a06092a864886f70d010108300d0609608648016503040201
                 0500a203020120",
            ),
            (
                Hash::Sha384,
                "304106092a864886f70d01010a3034a00f300d0609608648016503040202
                 0500a11c301a06092a864886f70d010108300d0609608648016503040202
                 0500a203020130",
            ),
            (
                Hash::Sha512,
                "304106092a864886f70d01010a3034a00f300d0609608648016503040203
                 0500a11c301a06092a864886f70d010108300d0609608648016503040203
                 0500a203020140",
            ),
        ];
        for (hash, golden) in cases {
            let node = signature_algorithm(SignatureAlgorithm::RsaPss(hash));
            assert_eq!(der(&node), hex(golden), "{hash:?}");
        }
    }

    #[cfg(feature = "weak-crypto")]
    #[test]
    fn pss_with_sha1_omits_the_default_parameters() {
        //= https://www.rfc-editor.org/rfc/rfc8017#appendix-A.2.3
        //= type=test
        //# RSASSA-PSS-params ::= SEQUENCE {
        //#     hashAlgorithm      [0] HashAlgorithm      DEFAULT sha1,
        //#     maskGenAlgorithm   [1] MaskGenAlgorithm   DEFAULT mgf1SHA1,
        //#     saltLength         [2] INTEGER            DEFAULT 20,
        //~ .duvet/specifications/itu/x690.md#11-5
        //~ type=test
        //% The encoding of a set value or sequence value shall not include an encoding for any component value which is equal to its
        //% default value.
        let node = signature_algorithm(SignatureAlgorithm::RsaPss(Hash::Sha1));
        assert_eq!(der(&node), hex("300d06092a864886f70d01010a3000"));
    }

    //= .duvet/specifications/cabforum/BR.md#7-1-3-2-2-ecdsa
    //= type=test
    //# If the signing key is P-256, the signature MUST use ECDSA with SHA-256. When encoded, the `AlgorithmIdentifier` MUST be byte-for-byte identical with the following hex-encoded bytes: `300a06082a8648ce3d040302`.
    //= .duvet/specifications/cabforum/BR.md#7-1-3-2-2-ecdsa
    //= type=test
    //# If the signing key is P-384, the signature MUST use ECDSA with SHA-384. When encoded, the `AlgorithmIdentifier` MUST be byte-for-byte identical with the following hex-encoded bytes: `300a06082a8648ce3d040303`.
    //= .duvet/specifications/cabforum/BR.md#7-1-3-2-2-ecdsa
    //= type=test
    //# If the signing key is P-521, the signature MUST use ECDSA with SHA-512. When encoded, the `AlgorithmIdentifier` MUST be byte-for-byte identical with the following hex-encoded bytes: `300a06082a8648ce3d040304`.
    #[test]
    fn ecdsa_signature_algorithms_are_the_bytes_of_br_7_1_3_2_2() {
        let cases = [
            (Curve::P256, "300a06082a8648ce3d040302"),
            (Curve::P384, "300a06082a8648ce3d040303"),
            (Curve::P521, "300a06082a8648ce3d040304"),
        ];
        for (curve, golden) in cases {
            let node = signature_algorithm(SignatureAlgorithm::Ecdsa(curve));
            assert_eq!(der(&node), hex(golden), "{curve:?}");
        }
    }

    #[test]
    fn ed25519_identifiers_are_the_oid_alone_for_keys_and_signatures() {
        //= https://www.rfc-editor.org/rfc/rfc8410#section-3
        //= type=test
        //# all of the OIDs, the parameters MUST be absent.
        let want = [0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];
        assert_eq!(
            der(&public_key_algorithm(PublicKeyAlgorithm::Ed25519)),
            want
        );
        assert_eq!(der(&signature_algorithm(SignatureAlgorithm::Ed25519)), want);
    }

    #[test]
    fn ml_dsa_identifiers_are_the_oid_alone_for_keys_and_signatures() {
        //= https://www.rfc-editor.org/rfc/rfc9881#section-3
        //= type=test
        //# The parameters of these signature
        //# algorithms MUST be absent, as explained in Section 2.  That is, the
        //# AlgorithmIdentifier SHALL be a SEQUENCE of one component, the OID id-
        //# ml-dsa-*, where * is 44, 65, or 87 -- see Section 2.
        // The bytes of the example certificates of RFC 9881 appendix C.3.
        for (level, want) in [
            (Level::L44, "300b0609608648016503040311"),
            (Level::L65, "300b0609608648016503040312"),
            (Level::L87, "300b0609608648016503040313"),
        ] {
            let want = hex(want);
            let key = public_key_algorithm(PublicKeyAlgorithm::MlDsa(level));
            let signature = signature_algorithm(SignatureAlgorithm::MlDsa(level));
            assert_eq!(der(&key), want, "{level:?}");
            assert_eq!(der(&signature), want, "{level:?}");
        }
    }

    #[test]
    fn dsa_with_sha256_is_the_oid_alone() {
        //= https://www.rfc-editor.org/rfc/rfc5758#section-3.1
        //= type=test
        //# When the id-dsa-with-sha224 or id-dsa-with-sha256 algorithm
        //# identifier appears in the algorithm field as an AlgorithmIdentifier,
        //# the encoding SHALL omit the parameters field.  That is, the
        //# AlgorithmIdentifier SHALL be a SEQUENCE of one component, the OID id-
        //# dsa-with-sha224 or id-dsa-with-sha256.
        assert_eq!(
            der(&signature_algorithm(SignatureAlgorithm::Dsa)),
            hex("300b0609608648016503040302")
        );
    }

    #[test]
    fn every_identifier_parses_back_without_facts() {
        let mut nodes = vec![
            public_key_algorithm(PublicKeyAlgorithm::Rsa),
            public_key_algorithm(PublicKeyAlgorithm::Ed25519),
            signature_algorithm(SignatureAlgorithm::Dsa),
            signature_algorithm(SignatureAlgorithm::Ed25519),
        ];
        for level in [Level::L44, Level::L65, Level::L87] {
            nodes.push(public_key_algorithm(PublicKeyAlgorithm::MlDsa(level)));
            nodes.push(signature_algorithm(SignatureAlgorithm::MlDsa(level)));
        }
        for curve in [Curve::P256, Curve::P384, Curve::P521] {
            nodes.push(public_key_algorithm(PublicKeyAlgorithm::Ecdsa(curve)));
            nodes.push(signature_algorithm(SignatureAlgorithm::Ecdsa(curve)));
        }
        let hashes = [
            #[cfg(feature = "weak-crypto")]
            Hash::Sha1,
            Hash::Sha256,
            Hash::Sha384,
            Hash::Sha512,
        ];
        for hash in hashes {
            nodes.push(signature_algorithm(SignatureAlgorithm::RsaPkcs1(hash)));
            nodes.push(signature_algorithm(SignatureAlgorithm::RsaPss(hash)));
        }
        for node in nodes {
            let bytes = der(&node);
            let parsed = parse(&bytes, Limits::default()).expect("parses");
            assert!(parsed.nodes().iter().all(|n| n.facts.is_empty()));
        }
    }
}
