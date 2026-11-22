// SPDX-License-Identifier: Apache-2.0
//! What a target declares about itself.
//!
//! This module owns the declaration types and the checks that compare a
//! declaration with a request. It must not contain request or verdict types.

use std::collections::{BTreeMap, BTreeSet};

use crate::Request;

/// The version of this contract, sent in every [`Handshake`]. It changes when
/// a type or a rule here changes incompatibly.
pub const CONTRACT_VERSION: u32 = 1;

/// An operation a target can perform.
///
/// Path validation is added when a target needs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Op {
    /// Decode a certificate and report whether the stack accepts it.
    Parse,
    /// Check a certificate's signature against an issuer public key.
    Verify,
}

/// A signature algorithm certfuzz can produce, with its parameters fixed.
///
/// ECDSA is named by curve and hash so that a target can declare any
/// combination; certfuzz itself signs only the pairs the Baseline
/// Requirements permit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SigAlg {
    /// RSASSA-PKCS1-v1_5 with SHA-1.
    RsaPkcs1Sha1,
    /// RSASSA-PKCS1-v1_5 with SHA-256.
    RsaPkcs1Sha256,
    /// RSASSA-PKCS1-v1_5 with SHA-384.
    RsaPkcs1Sha384,
    /// RSASSA-PKCS1-v1_5 with SHA-512.
    RsaPkcs1Sha512,
    /// RSASSA-PSS with SHA-1.
    RsaPssSha1,
    /// RSASSA-PSS with SHA-256.
    RsaPssSha256,
    /// RSASSA-PSS with SHA-384.
    RsaPssSha384,
    /// RSASSA-PSS with SHA-512.
    RsaPssSha512,
    /// ECDSA on P-256 with SHA-256.
    EcdsaP256Sha256,
    /// ECDSA on P-256 with SHA-384.
    EcdsaP256Sha384,
    /// ECDSA on P-256 with SHA-512.
    EcdsaP256Sha512,
    /// ECDSA on P-384 with SHA-256.
    EcdsaP384Sha256,
    /// ECDSA on P-384 with SHA-384.
    EcdsaP384Sha384,
    /// ECDSA on P-384 with SHA-512.
    EcdsaP384Sha512,
    /// ECDSA on P-521 with SHA-256.
    EcdsaP521Sha256,
    /// ECDSA on P-521 with SHA-384.
    EcdsaP521Sha384,
    /// ECDSA on P-521 with SHA-512.
    EcdsaP521Sha512,
    /// Ed25519 in pure mode.
    Ed25519,
    /// ML-DSA-44.
    MlDsa44,
    /// ML-DSA-65.
    MlDsa65,
    /// ML-DSA-87.
    MlDsa87,
    /// DSA with SHA-256.
    DsaSha256,
}

impl SigAlg {
    /// The stable name used in reports and replay records.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            SigAlg::RsaPkcs1Sha1 => "rsa-pkcs1-sha1",
            SigAlg::RsaPkcs1Sha256 => "rsa-pkcs1-sha256",
            SigAlg::RsaPkcs1Sha384 => "rsa-pkcs1-sha384",
            SigAlg::RsaPkcs1Sha512 => "rsa-pkcs1-sha512",
            SigAlg::RsaPssSha1 => "rsa-pss-sha1",
            SigAlg::RsaPssSha256 => "rsa-pss-sha256",
            SigAlg::RsaPssSha384 => "rsa-pss-sha384",
            SigAlg::RsaPssSha512 => "rsa-pss-sha512",
            SigAlg::EcdsaP256Sha256 => "ecdsa-p256-sha256",
            SigAlg::EcdsaP256Sha384 => "ecdsa-p256-sha384",
            SigAlg::EcdsaP256Sha512 => "ecdsa-p256-sha512",
            SigAlg::EcdsaP384Sha256 => "ecdsa-p384-sha256",
            SigAlg::EcdsaP384Sha384 => "ecdsa-p384-sha384",
            SigAlg::EcdsaP384Sha512 => "ecdsa-p384-sha512",
            SigAlg::EcdsaP521Sha256 => "ecdsa-p521-sha256",
            SigAlg::EcdsaP521Sha384 => "ecdsa-p521-sha384",
            SigAlg::EcdsaP521Sha512 => "ecdsa-p521-sha512",
            SigAlg::Ed25519 => "ed25519",
            SigAlg::MlDsa44 => "ml-dsa-44",
            SigAlg::MlDsa65 => "ml-dsa-65",
            SigAlg::MlDsa87 => "ml-dsa-87",
            SigAlg::DsaSha256 => "dsa-sha256",
        }
    }
}

/// An inclusive range of public key sizes in bits that a target handles for
/// an algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeySizes {
    /// The smallest key size accepted, in bits.
    pub min_bits: u32,
    /// The largest key size accepted, in bits.
    pub max_bits: u32,
}

impl KeySizes {
    /// Whether `bits` lies in the range.
    #[must_use]
    pub fn contains(self, bits: u32) -> bool {
        (self.min_bits..=self.max_bits).contains(&bits)
    }
}

/// A certificate field a target reports in a [`FieldView`](crate::FieldView).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Field {
    /// The serial number.
    Serial,
    /// The issuer name.
    Issuer,
    /// The subject name.
    Subject,
    /// The validity period.
    Validity,
    /// The SubjectPublicKeyInfo.
    Spki,
    /// The raw extension list.
    Extensions,
    /// The basicConstraints extension.
    BasicConstraints,
    /// The keyUsage extension.
    KeyUsage,
    /// The extKeyUsage extension.
    ExtKeyUsage,
    /// The subjectAltName extension.
    SubjectAltName,
}

/// A behaviour a target declares beyond operations and algorithms.
///
/// This list grows by need: a variant is added together with the code that
/// requires it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Feature {
    /// The parser rejects bytes after the certificate. A target that does not
    /// declare this accepts them, or the adapter treats them as accepted.
    RejectsTrailingData,
}

/// What a target could not do, as reported in
/// [`Verdict::Unsupported`](crate::Verdict::Unsupported).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Capability {
    /// The operation that was requested.
    pub op: Op,
    /// The signature algorithm that was not supported, if that was the cause.
    pub sig_alg: Option<SigAlg>,
    /// The feature that was missing, if that was the cause.
    pub feature: Option<Feature>,
}

/// The operations, algorithms, fields and features a target declares.
///
/// The harness derives each case's requirements and never sends a request
/// outside this declaration.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Capabilities {
    /// The operations the target performs.
    pub ops: BTreeSet<Op>,
    /// The algorithms the target handles per operation, with the key sizes it
    /// accepts. `None` means any size.
    pub sig_algs: BTreeMap<(Op, SigAlg), Option<KeySizes>>,
    /// The fields the target reports in an accepted parse.
    pub fields: BTreeSet<Field>,
    /// The behaviours the target declares.
    pub features: BTreeSet<Feature>,
}

impl Capabilities {
    /// Whether the target declares `op` with `sig_alg` for a public key of
    /// `key_bits` bits.
    #[must_use]
    pub fn supports(&self, op: Op, sig_alg: SigAlg, key_bits: u32) -> bool {
        if !self.ops.contains(&op) {
            return false;
        }
        match self.sig_algs.get(&(op, sig_alg)) {
            None => false,
            Some(None) => true,
            Some(Some(sizes)) => sizes.contains(key_bits),
        }
    }

    /// Whether `request`, whose certificate is signed with `sig_alg` and
    /// whose signing key has `key_bits` bits, lies inside the declaration.
    #[must_use]
    pub fn allows(&self, request: &Request<'_>, sig_alg: SigAlg, key_bits: u32) -> bool {
        self.supports(request.op(), sig_alg, key_bits)
    }

    /// Whether the target reports `field` in an accepted parse.
    #[must_use]
    pub fn reports(&self, field: Field) -> bool {
        self.fields.contains(&field)
    }

    /// Whether the target declares `feature`.
    #[must_use]
    pub fn has(&self, feature: Feature) -> bool {
        self.features.contains(&feature)
    }
}

/// A target's self-description, sent once before any request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Handshake {
    /// The contract version the target was built against; the harness refuses
    /// a mismatch with [`CONTRACT_VERSION`].
    pub contract_version: u32,
    /// The name of the stack under test.
    pub name: String,
    /// The version of the stack under test.
    pub version: String,
    /// A free-form build description: features, backend, commit.
    pub build: String,
    /// What the target declares.
    pub capabilities: Capabilities,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caps() -> Capabilities {
        let mut c = Capabilities::default();
        c.ops.insert(Op::Parse);
        c.ops.insert(Op::Verify);
        c.sig_algs.insert((Op::Parse, SigAlg::Ed25519), None);
        c.sig_algs.insert(
            (Op::Verify, SigAlg::RsaPkcs1Sha256),
            Some(KeySizes {
                min_bits: 2048,
                max_bits: 4096,
            }),
        );
        c.fields.insert(Field::Serial);
        c.features.insert(Feature::RejectsTrailingData);
        c
    }

    #[test]
    fn supports_any_key_size_when_unbounded() {
        assert!(caps().supports(Op::Parse, SigAlg::Ed25519, 256));
        assert!(caps().supports(Op::Parse, SigAlg::Ed25519, 0));
    }

    #[test]
    fn supports_checks_key_size_bounds_inclusively() {
        let c = caps();
        let alg = SigAlg::RsaPkcs1Sha256;
        assert!(!c.supports(Op::Verify, alg, 2047));
        assert!(c.supports(Op::Verify, alg, 2048));
        assert!(c.supports(Op::Verify, alg, 4096));
        assert!(!c.supports(Op::Verify, alg, 4097));
    }

    #[test]
    fn supports_is_per_op() {
        let c = caps();
        assert!(!c.supports(Op::Verify, SigAlg::Ed25519, 256));
        assert!(!c.supports(Op::Parse, SigAlg::RsaPkcs1Sha256, 2048));
    }

    #[test]
    fn supports_requires_the_op_to_be_declared() {
        let mut c = caps();
        c.ops.remove(&Op::Verify);
        assert!(!c.supports(Op::Verify, SigAlg::RsaPkcs1Sha256, 2048));
    }

    #[test]
    fn allows_uses_the_request_op() {
        let c = caps();
        let parse = Request::Parse { der: &[] };
        let verify = Request::Verify {
            cert: &[],
            issuer_spki: &[],
        };
        assert!(c.allows(&parse, SigAlg::Ed25519, 256));
        assert!(!c.allows(&verify, SigAlg::Ed25519, 256));
        assert!(c.allows(&verify, SigAlg::RsaPkcs1Sha256, 3072));
        assert!(!c.allows(&parse, SigAlg::RsaPkcs1Sha256, 3072));
    }

    #[test]
    fn reports_and_has_reflect_the_declaration() {
        let c = caps();
        assert!(c.reports(Field::Serial));
        assert!(!c.reports(Field::Issuer));
        assert!(c.has(Feature::RejectsTrailingData));
        assert!(!Capabilities::default().has(Feature::RejectsTrailingData));
    }

    #[test]
    fn sig_alg_names_are_unique() {
        use SigAlg::*;
        let all = [
            RsaPkcs1Sha1,
            RsaPkcs1Sha256,
            RsaPkcs1Sha384,
            RsaPkcs1Sha512,
            RsaPssSha1,
            RsaPssSha256,
            RsaPssSha384,
            RsaPssSha512,
            EcdsaP256Sha256,
            EcdsaP256Sha384,
            EcdsaP256Sha512,
            EcdsaP384Sha256,
            EcdsaP384Sha384,
            EcdsaP384Sha512,
            EcdsaP521Sha256,
            EcdsaP521Sha384,
            EcdsaP521Sha512,
            Ed25519,
            MlDsa44,
            MlDsa65,
            MlDsa87,
            DsaSha256,
        ];
        let names: BTreeSet<&str> = all.iter().map(|a| a.as_str()).collect();
        assert_eq!(names.len(), all.len());
    }
}
