// SPDX-License-Identifier: Apache-2.0
//! What a target declares about itself.
//!
//! This module owns the declaration types and the checks of a declaration
//! against an operation, an algorithm and a key size. It must not contain
//! request, verdict or field-view types; it only names them in documentation.

use std::collections::{BTreeMap, BTreeSet};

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
/// A `SigAlg` (and the key size next to it) names the algorithm and the key
/// the signer actually used, whatever the AlgorithmIdentifier says as
/// encoded: a deviation that rewrites the identifier does not change it.
/// ECDSA appears only as the curve and hash pairs certfuzz signs.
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
    /// ECDSA on P-384 with SHA-384.
    EcdsaP384Sha384,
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
    /// Every variant, in declaration order.
    pub const ALL: [SigAlg; 16] = [
        SigAlg::RsaPkcs1Sha1,
        SigAlg::RsaPkcs1Sha256,
        SigAlg::RsaPkcs1Sha384,
        SigAlg::RsaPkcs1Sha512,
        SigAlg::RsaPssSha1,
        SigAlg::RsaPssSha256,
        SigAlg::RsaPssSha384,
        SigAlg::RsaPssSha512,
        SigAlg::EcdsaP256Sha256,
        SigAlg::EcdsaP384Sha384,
        SigAlg::EcdsaP521Sha512,
        SigAlg::Ed25519,
        SigAlg::MlDsa44,
        SigAlg::MlDsa65,
        SigAlg::MlDsa87,
        SigAlg::DsaSha256,
    ];

    /// Whether the key size gates this algorithm: RSA and DSA keys come in
    /// sizes, the others have the one the algorithm fixes.
    #[must_use]
    pub fn has_key_sizes(self) -> bool {
        matches!(
            self,
            SigAlg::RsaPkcs1Sha1
                | SigAlg::RsaPkcs1Sha256
                | SigAlg::RsaPkcs1Sha384
                | SigAlg::RsaPkcs1Sha512
                | SigAlg::RsaPssSha1
                | SigAlg::RsaPssSha256
                | SigAlg::RsaPssSha384
                | SigAlg::RsaPssSha512
                | SigAlg::DsaSha256
        )
    }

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
            SigAlg::EcdsaP384Sha384 => "ecdsa-p384-sha384",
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
///
/// The size is the RSA modulus or the DSA `p` in bits. It is ignored for
/// ECDSA, Ed25519 and ML-DSA, where the algorithm fixes the size, so those
/// are declared with `None` sizes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeySizes {
    /// The smallest key size for which the target verifies a valid
    /// signature, in bits. It is not a policy minimum: a signature does not
    /// fit in a smaller modulus, so for the keys a host makes the two
    /// coincide.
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
///
/// A target declares a field only if it reports it completely and exactly. A
/// declared field is `Some` in the view of every accepted parse and an
/// undeclared field is always `None`; anything else is a contract violation.
/// Bytes the adapter wraps or rebuilds are [`Provenance::Reencoded`](crate::Provenance::Reencoded).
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

impl Field {
    /// Every variant, in declaration order.
    pub const ALL: [Field; 10] = [
        Field::Serial,
        Field::Issuer,
        Field::Subject,
        Field::Validity,
        Field::Spki,
        Field::Extensions,
        Field::BasicConstraints,
        Field::KeyUsage,
        Field::ExtKeyUsage,
        Field::SubjectAltName,
    ];
}

/// A behaviour a target declares beyond operations and algorithms.
///
/// This list grows by need: a variant is added together with the code that
/// requires it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Feature {
    /// The target, or its adapter, rejects bytes after the certificate. A
    /// target that does not declare this accepts them.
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
    /// The key size in bits that lay outside the declared range for
    /// `sig_alg`, if that was the cause.
    pub key_bits: Option<u32>,
    /// The feature that was missing, if that was the cause.
    pub feature: Option<Feature>,
}

/// An inconsistent [`Capabilities`], from [`Capabilities::validate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum InvalidCapabilities {
    /// `sig_algs` has an entry for an operation missing from `ops`.
    #[error("sig_algs declares {1:?} for {0:?}, which is not in ops")]
    UndeclaredOp(Op, SigAlg),
    /// `sig_algs` has an entry for parsing, which algorithms do not gate.
    #[error("sig_algs declares {0:?} for parse, which is not gated by algorithm")]
    ParseAlgorithm(SigAlg),
    /// `sig_algs` gives key sizes for an algorithm whose size the algorithm
    /// fixes (ECDSA, Ed25519, ML-DSA), which are declared with `None`.
    #[error("sig_algs declares key sizes for {0:?}, whose key size is fixed")]
    FixedKeySize(SigAlg),
    /// `sig_algs` has a range whose minimum exceeds its maximum.
    #[error("sig_algs declares an empty key size range for {0:?}")]
    EmptyKeySizes(SigAlg),
}

/// The operations, algorithms, fields and features a target declares.
///
/// The harness derives each case's requirements and never sends a request
/// outside this declaration.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Capabilities {
    /// The operations the target performs.
    pub ops: BTreeSet<Op>,
    /// The algorithms the target verifies, with the key sizes it accepts;
    /// `None` means any size. Only [`Op::Verify`] has entries: parsing is not
    /// gated by algorithm. [`validate`](Capabilities::validate) rejects entries
    /// of an operation that is not in `ops`, and entries for `Op::Parse`.
    pub sig_algs: BTreeMap<(Op, SigAlg), Option<KeySizes>>,
    /// The fields the target reports in an accepted parse.
    pub fields: BTreeSet<Field>,
    /// The behaviours the target declares.
    pub features: BTreeSet<Feature>,
}

impl Capabilities {
    /// Whether the target declares `op` for a certificate signed with
    /// `sig_alg` over a public key of `key_bits` bits (see [`SigAlg`] and
    /// [`KeySizes`] for what those mean).
    ///
    /// Parsing depends on the declared operation only; the algorithm and the
    /// key size gate [`Op::Verify`].
    #[must_use]
    pub fn supports(&self, op: Op, sig_alg: SigAlg, key_bits: u32) -> bool {
        if !self.ops.contains(&op) {
            return false;
        }
        match op {
            Op::Parse => true,
            Op::Verify => match self.sig_algs.get(&(op, sig_alg)) {
                None => false,
                Some(None) => true,
                Some(Some(sizes)) => !sig_alg.has_key_sizes() || sizes.contains(key_bits),
            },
        }
    }

    /// Checks that the declaration is consistent. The harness calls it on the
    /// handshake before sending any request.
    ///
    /// # Errors
    ///
    /// Returns the first inconsistency found: an algorithm entry of an
    /// operation that is not declared, or an entry for [`Op::Parse`], which
    /// the algorithm does not gate, key sizes for an algorithm of a fixed key
    /// size, or a range with `min_bits > max_bits`.
    pub fn validate(&self) -> Result<(), InvalidCapabilities> {
        for (&(op, sig_alg), sizes) in &self.sig_algs {
            if op == Op::Parse {
                return Err(InvalidCapabilities::ParseAlgorithm(sig_alg));
            }
            if !self.ops.contains(&op) {
                return Err(InvalidCapabilities::UndeclaredOp(op, sig_alg));
            }
            if let Some(sizes) = sizes {
                if !sig_alg.has_key_sizes() {
                    return Err(InvalidCapabilities::FixedKeySize(sig_alg));
                }
                if sizes.min_bits > sizes.max_bits {
                    return Err(InvalidCapabilities::EmptyKeySizes(sig_alg));
                }
            }
        }
        Ok(())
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
        c.sig_algs.insert((Op::Verify, SigAlg::Ed25519), None);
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
        assert!(caps().supports(Op::Verify, SigAlg::Ed25519, 256));
        assert!(caps().supports(Op::Verify, SigAlg::Ed25519, 0));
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
        assert!(!c.supports(Op::Verify, SigAlg::MlDsa44, 0));
    }

    #[test]
    fn parse_is_gated_by_the_op_only() {
        let mut c = caps();
        assert!(c.supports(Op::Parse, SigAlg::RsaPkcs1Sha256, 512));
        assert!(c.supports(Op::Parse, SigAlg::MlDsa44, 0));
        c.ops.remove(&Op::Parse);
        assert!(!c.supports(Op::Parse, SigAlg::Ed25519, 256));
    }

    #[test]
    fn supports_requires_the_op_to_be_declared() {
        let mut c = caps();
        c.ops.remove(&Op::Verify);
        assert!(!c.supports(Op::Verify, SigAlg::RsaPkcs1Sha256, 2048));
    }

    #[test]
    fn validate_accepts_a_consistent_declaration() {
        let c = caps();
        assert_eq!(c.validate(), Ok(()));
        assert_eq!(Capabilities::default().validate(), Ok(()));
    }

    #[test]
    fn validate_rejects_algorithms_of_an_undeclared_op() {
        let mut c = caps();
        c.ops.remove(&Op::Verify);
        assert_eq!(
            c.validate(),
            Err(InvalidCapabilities::UndeclaredOp(
                Op::Verify,
                SigAlg::RsaPkcs1Sha256
            ))
        );
    }

    #[test]
    fn validate_rejects_parse_algorithm_entries() {
        let mut c = caps();
        c.sig_algs.insert((Op::Parse, SigAlg::Ed25519), None);
        assert_eq!(
            c.validate(),
            Err(InvalidCapabilities::ParseAlgorithm(SigAlg::Ed25519))
        );
    }

    #[test]
    fn validate_rejects_sizes_for_fixed_size_algorithms_and_empty_ranges() {
        let sizes = Some(KeySizes {
            min_bits: 1,
            max_bits: 2,
        });
        let mut c = caps();
        c.sig_algs
            .insert((Op::Verify, SigAlg::EcdsaP256Sha256), sizes);
        assert_eq!(
            c.validate(),
            Err(InvalidCapabilities::FixedKeySize(SigAlg::EcdsaP256Sha256))
        );
        let mut c = caps();
        let empty = Some(KeySizes {
            min_bits: 4096,
            max_bits: 2048,
        });
        c.sig_algs.insert((Op::Verify, SigAlg::RsaPssSha256), empty);
        assert_eq!(
            c.validate(),
            Err(InvalidCapabilities::EmptyKeySizes(SigAlg::RsaPssSha256))
        );
    }

    #[test]
    fn supports_ignores_the_key_size_of_fixed_size_algorithms() {
        let mut c = caps();
        c.sig_algs.insert(
            (Op::Verify, SigAlg::EcdsaP384Sha384),
            Some(KeySizes {
                min_bits: 1,
                max_bits: 2,
            }),
        );
        assert!(c.supports(Op::Verify, SigAlg::EcdsaP384Sha384, 384));
    }

    #[test]
    fn only_rsa_and_dsa_have_key_sizes() {
        for alg in SigAlg::ALL {
            let sized = alg.as_str().starts_with("rsa") || alg.as_str().starts_with("dsa");
            assert_eq!(alg.has_key_sizes(), sized, "{alg:?}");
        }
    }

    #[test]
    fn reports_and_has_reflect_the_declaration() {
        let c = caps();
        assert!(c.reports(Field::Serial));
        assert!(!c.reports(Field::Issuer));
        assert!(c.has(Feature::RejectsTrailingData));
        assert!(!Capabilities::default().has(Feature::RejectsTrailingData));
    }

    /// Exhaustive on purpose: adding a variant fails to compile here until
    /// it is also added to `SigAlg::ALL`.
    fn index(a: SigAlg) -> usize {
        use SigAlg::*;
        match a {
            RsaPkcs1Sha1 => 0,
            RsaPkcs1Sha256 => 1,
            RsaPkcs1Sha384 => 2,
            RsaPkcs1Sha512 => 3,
            RsaPssSha1 => 4,
            RsaPssSha256 => 5,
            RsaPssSha384 => 6,
            RsaPssSha512 => 7,
            EcdsaP256Sha256 => 8,
            EcdsaP384Sha384 => 9,
            EcdsaP521Sha512 => 10,
            Ed25519 => 11,
            MlDsa44 => 12,
            MlDsa65 => 13,
            MlDsa87 => 14,
            DsaSha256 => 15,
        }
    }

    /// Exhaustive on purpose: adding a variant fails to compile here until
    /// it is also added to `Field::ALL`.
    fn field_index(f: Field) -> usize {
        use Field::*;
        match f {
            Serial => 0,
            Issuer => 1,
            Subject => 2,
            Validity => 3,
            Spki => 4,
            Extensions => 5,
            BasicConstraints => 6,
            KeyUsage => 7,
            ExtKeyUsage => 8,
            SubjectAltName => 9,
        }
    }

    #[test]
    fn field_all_lists_every_variant_once_in_order() {
        let indices: Vec<usize> = Field::ALL.iter().map(|&f| field_index(f)).collect();
        assert_eq!(indices, (0..Field::ALL.len()).collect::<Vec<_>>());
    }

    #[test]
    fn all_lists_every_variant_once_in_order() {
        let indices: Vec<usize> = SigAlg::ALL.iter().map(|&a| index(a)).collect();
        assert_eq!(indices, (0..SigAlg::ALL.len()).collect::<Vec<_>>());
    }

    #[test]
    fn sig_alg_names_are_unique() {
        let names: BTreeSet<&str> = SigAlg::ALL.iter().map(|a| a.as_str()).collect();
        assert_eq!(names.len(), SigAlg::ALL.len());
    }

    #[test]
    fn capability_can_name_an_out_of_range_key_size() {
        let c = Capability {
            op: Op::Verify,
            sig_alg: Some(SigAlg::RsaPkcs1Sha256),
            key_bits: Some(1024),
            feature: None,
        };
        assert_eq!(c.key_bits, Some(1024));
    }
}
