// SPDX-License-Identifier: Apache-2.0
//! Violations in the SubjectPublicKeyInfo of the subject: how an ECDSA key
//! (RFC 5480 2.1.1 and 2.2), an RSA key (RFC 8017 3.1 and A.1.1), an
//! Ed25519 key (RFC 8410 4) or an ML-DSA key (RFC 9881 4) is written in the
//! `algorithm` and the `subjectPublicKey` BIT STRING.
//!
//! Each edits `parts.tbs.spki` before the certificate is signed, so the
//! signature is valid over the key as it is written. Only the subject's key
//! changes: the issuer's SubjectPublicKeyInfo, which a verifier is given,
//! keeps the key as it is, so the certificate verifies and what a parser
//! does with the subject's key is what differs. The label sits on the BIT
//! STRING, or on the `parameters` of an ECDSA key. The reader does not look
//! inside a BIT STRING, so the labels are [`Visibility::Schema`]; the
//! certificate is valid DER, so their kind is [`LabelKind::ValidDer`].
//!
//! An entry makes the certificate not self-signed if the key it edits was
//! the issuer's too, so that a missing authorityKeyIdentifier is not a
//! second violation.
//!
//! Owns the labels, their draws and how each edits the key. Must not
//! contain the catalog entries (they are in `catalog`), signing or the
//! conforming forms of a key.

use super::ViolationError;
#[cfg(feature = "ec")]
use super::algorithm::Curve;
use super::algorithm::{Level, PublicKeyAlgorithm, public_key_algorithm};
use super::catalog::restore_aki;
use super::generate::CertParts;
use super::int_form::{integer_with, negative, padded, positive, two_integers};
use super::tbs_view::der;
use crate::asn1::{
    Body, EncodeLimits, Label, LabelKind, Node, Visibility, bit_string, encode, sequence,
};
use crate::engine::{Generator, TestCase, booleans, integers};

/// The hybrid form of an ECDSA point, whose first octet is 6 or 7.
///
/// RFC 5480 2.2: "The hybrid form of the ECC public key from [X9.62] MUST NOT
/// be used." The point is the key's own, with its Y coordinate after X as in
/// the uncompressed form, so a parser that reads the hybrid form reads the
/// key.
pub(super) const EC_HYBRID: Label = Label {
    id: "pki.spki.ec-hybrid",
    clause: &["https://www.rfc-editor.org/rfc/rfc5480#section-2.2"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// An uncompressed ECDSA point that is not on the curve: the key's Y (or X)
/// coordinate with its last bit flipped.
///
/// RFC 5480 4 says the arithmetic properties of a candidate public key
/// "must be validated" in lower case, so it is a recommendation of the
/// security considerations and not a BCP 14 requirement; the group is the
/// one named by the algorithm.
pub(super) const EC_OFF_CURVE: Label = Label {
    id: "pki.spki.ec-off-curve",
    clause: &["https://www.rfc-editor.org/rfc/rfc5480#section-4"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// The point at infinity, the single octet 0, as an ECDSA public key.
///
/// RFC 5480 2.2: "The public key MUST be rejected if any other value is
/// included in the first octet" than those of the uncompressed and the
/// compressed forms.
pub(super) const EC_INFINITY: Label = Label {
    id: "pki.spki.ec-infinity",
    clause: &["https://www.rfc-editor.org/rfc/rfc5480#section-2.2"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// An ECDSA point of the wrong length for its first octet: one octet short,
/// one octet long, or the uncompressed tag with only an X coordinate.
///
/// The lengths of the forms are SEC1's (2.3.3, not pinned); RFC 5480 2.2 is
/// the nearest pinned clause, which says what the first octet means.
pub(super) const EC_BAD_LENGTH: Label = Label {
    id: "pki.spki.ec-bad-length",
    clause: &["https://www.rfc-editor.org/rfc/rfc5480#section-2.2"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// An ECDSA key whose parameters are a SpecifiedECDomain with the values of
/// the named curve, not its object identifier.
///
/// RFC 5480 2.1.1: "specifiedCurve ... MUST NOT be used".
pub(super) const EC_SPECIFIED_CURVE: Label = Label {
    id: "pki.spki.ec-specified-curve",
    clause: &["https://www.rfc-editor.org/rfc/rfc5480#section-2.1.1"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// An ECDSA key whose parameters are NULL, the implicitCurve of the ASN.1
/// comment of ECParameters.
///
/// RFC 5480 2.1.1: "implicitCurve ... MUST NOT be used".
pub(super) const EC_IMPLICIT_CURVE: Label = Label {
    id: "pki.spki.ec-implicit-curve",
    clause: &["https://www.rfc-editor.org/rfc/rfc5480#section-2.1.1"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

/// An RSA modulus that is a negative INTEGER: the zero octet that keeps it
/// positive is left out, or the value is the modulus negated.
///
/// RFC 8017 3.1: "n the RSA modulus, a positive integer". The contents
/// without the zero octet, read as unsigned, are the modulus, which a parser
/// that does so accepts.
pub(super) const RSA_NEGATIVE_MODULUS: Label = Label {
    id: "pki.spki.rsa-negative-modulus",
    clause: &["https://www.rfc-editor.org/rfc/rfc8017#section-3.1"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// An RSA modulus with one or two redundant leading zero octets, which is not
/// valid BER either (X.690 8.3.2) and is no encoding of the RSAPublicKey of
/// RFC 8017 A.1.1.
pub(super) const RSA_PADDED_MODULUS: Label = Label {
    id: "pki.spki.rsa-padded-modulus",
    clause: &[
        "https://www.rfc-editor.org/rfc/rfc8017#appendix-A.1.1",
        ".duvet/specifications/itu/x690.md#8-3-2",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// An RSA public exponent that is even: e + 1, 2 or n - 1.
///
/// RFC 8017 3.1: e is "an integer between 3 and n - 1 satisfying GCD(e,
/// lambda(n)) = 1", and lambda(n) of a product of odd primes is even.
pub(super) const RSA_EVEN_EXPONENT: Label = Label {
    id: "pki.spki.rsa-even-exponent",
    clause: &["https://www.rfc-editor.org/rfc/rfc8017#section-3.1"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// An RSA public exponent of 1, below the 3 of RFC 8017 3.1.
pub(super) const RSA_EXPONENT_ONE: Label = Label {
    id: "pki.spki.rsa-exponent-one",
    clause: &["https://www.rfc-editor.org/rfc/rfc8017#section-3.1"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

/// An Ed25519 public key that is not 32 octets: one octet short, one octet
/// long or empty.
///
/// RFC 8410 section 4: "subjectPublicKey contains the byte stream of the
/// public key". The 32 octets are RFC 8032's, which is not pinned.
pub(super) const ED25519_BAD_LENGTH: Label = Label {
    id: "pki.spki.ed25519-bad-length",
    clause: &["https://www.rfc-editor.org/rfc/rfc8410#section-4"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// An ML-DSA public key that is not the size of its parameter set (1312,
/// 1952 or 2592 octets): one octet short, one octet long or empty.
///
/// RFC 9881 section 4: the key is `OCTET STRING (SIZE (1312))` (likewise
/// 1952 and 2592) and "the subjectPublicKey BIT STRING contains this raw
/// byte string encoding of the public key".
pub(super) const ML_DSA_BAD_LENGTH: Label = Label {
    id: "pki.spki.ml-dsa-bad-length",
    clause: &["https://www.rfc-editor.org/rfc/rfc9881#section-4"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

/// The algorithm and the subjectPublicKey of `spki`.
fn key_nodes(spki: &mut Node) -> Result<(&mut Node, &mut Node), ViolationError> {
    let Body::Constructed(children) = &mut spki.body else {
        return Err(ViolationError::NotApplicable);
    };
    let [algorithm, key] = children.as_mut_slice() else {
        return Err(ViolationError::NotApplicable);
    };
    Ok((algorithm, key))
}

/// The octets of the BIT STRING `key`, without the count of unused bits.
fn key_octets(key: &Node) -> Result<&[u8], ViolationError> {
    match &key.body {
        Body::Primitive(contents) => contents.get(1..).ok_or(ViolationError::NotApplicable),
        _ => Err(ViolationError::NotApplicable),
    }
}

/// Replaces the subjectPublicKey of the subject with a BIT STRING of
/// `octets` that carries `label`.
fn set_key(parts: &mut CertParts, octets: &[u8], label: Label) -> Result<(), ViolationError> {
    let (_, key) = key_nodes(&mut parts.tbs.spki)?;
    let mut edited = bit_string(octets, 0);
    edited.content_labels.push(label);
    *key = edited;
    restore_aki(parts)
}

/// The curve of the subject's ECDSA key and its point as the uncompressed
/// SEC1 octets `04 || X || Y`, whatever form the key has.
#[cfg(feature = "ec")]
fn ec_key(parts: &mut CertParts) -> Result<(Curve, Vec<u8>), ViolationError> {
    let (algorithm, key) = key_nodes(&mut parts.tbs.spki)?;
    let algorithm = der(algorithm).ok_or(ViolationError::NotApplicable)?;
    let curve = [Curve::P256, Curve::P384, Curve::P521]
        .into_iter()
        .find(|&curve| {
            der(&public_key_algorithm(PublicKeyAlgorithm::Ecdsa(curve))).as_ref()
                == Some(&algorithm)
        })
        .ok_or(ViolationError::NotApplicable)?;
    let point = super::ecdsa::uncompressed_point(curve, key_octets(key)?)
        .ok_or(ViolationError::NotApplicable)?;
    Ok((curve, point))
}

/// The hybrid form of the subject's ECDSA key (first octet 6 for an even Y,
/// 7 for an odd one).
pub(super) fn ec_hybrid(parts: &mut CertParts, _: &mut TestCase) -> Result<(), ViolationError> {
    #[cfg(feature = "ec")]
    {
        let (_, mut point) = ec_key(parts)?;
        let odd = point.last().is_some_and(|y| y & 1 == 1);
        *point.first_mut().ok_or(ViolationError::NotApplicable)? = if odd { 7 } else { 6 };
        set_key(parts, &point, EC_HYBRID)
    }
    #[cfg(not(feature = "ec"))]
    {
        let _ = parts;
        Err(ViolationError::NotApplicable)
    }
}

/// The subject's uncompressed point with the last bit of its Y, or of its
/// X, flipped.
pub(super) fn ec_off_curve(parts: &mut CertParts, tc: &mut TestCase) -> Result<(), ViolationError> {
    #[cfg(feature = "ec")]
    {
        let in_x = integers(0..=1).draw(tc)? == 1;
        let (curve, mut point) = ec_key(parts)?;
        let width = super::ecdsa::scalar_width(curve);
        let at = if in_x { width } else { 2 * width };
        *point.get_mut(at).ok_or(ViolationError::NotApplicable)? ^= 1;
        set_key(parts, &point, EC_OFF_CURVE)
    }
    #[cfg(not(feature = "ec"))]
    {
        let _ = (parts, tc);
        Err(ViolationError::NotApplicable)
    }
}

/// The point at infinity (the octet 0) for the subject's ECDSA key.
pub(super) fn ec_infinity(parts: &mut CertParts, _: &mut TestCase) -> Result<(), ViolationError> {
    #[cfg(feature = "ec")]
    {
        ec_key(parts)?;
        set_key(parts, &[0], EC_INFINITY)
    }
    #[cfg(not(feature = "ec"))]
    {
        let _ = parts;
        Err(ViolationError::NotApplicable)
    }
}

/// The subject's uncompressed point one octet short, one octet long (a
/// zero), or cut to the tag and X.
pub(super) fn ec_bad_length(
    parts: &mut CertParts,
    tc: &mut TestCase,
) -> Result<(), ViolationError> {
    #[cfg(feature = "ec")]
    {
        let form = integers(0..=2).draw(tc)?;
        let (curve, mut point) = ec_key(parts)?;
        match form {
            0 => drop(point.pop()),
            1 => point.push(0),
            _ => point.truncate(1 + super::ecdsa::scalar_width(curve)),
        }
        set_key(parts, &point, EC_BAD_LENGTH)
    }
    #[cfg(not(feature = "ec"))]
    {
        let _ = (parts, tc);
        Err(ViolationError::NotApplicable)
    }
}

/// Replaces the `parameters` of the subject's ECDSA key with `parameters`,
/// which carries `label`.
#[cfg(feature = "ec")]
fn set_parameters(
    parts: &mut CertParts,
    label: Label,
    parameters: impl FnOnce(Curve) -> Node,
) -> Result<(), ViolationError> {
    let (curve, _) = ec_key(parts)?;
    let (algorithm, _) = key_nodes(&mut parts.tbs.spki)?;
    let Body::Constructed(fields) = &mut algorithm.body else {
        return Err(ViolationError::NotApplicable);
    };
    let [_, slot] = fields.as_mut_slice() else {
        return Err(ViolationError::NotApplicable);
    };
    let mut edited = parameters(curve);
    edited.content_labels.push(label);
    *slot = edited;
    restore_aki(parts)
}

/// The curve of the subject's ECDSA key written as a SpecifiedECDomain.
pub(super) fn ec_specified_curve(
    parts: &mut CertParts,
    _: &mut TestCase,
) -> Result<(), ViolationError> {
    #[cfg(feature = "ec")]
    {
        set_parameters(parts, EC_SPECIFIED_CURVE, super::ecdsa::specified_domain)
    }
    #[cfg(not(feature = "ec"))]
    {
        let _ = parts;
        Err(ViolationError::NotApplicable)
    }
}

/// The curve of the subject's ECDSA key left to be inherited (NULL).
pub(super) fn ec_implicit_curve(
    parts: &mut CertParts,
    _: &mut TestCase,
) -> Result<(), ViolationError> {
    #[cfg(feature = "ec")]
    {
        set_parameters(parts, EC_IMPLICIT_CURVE, |_| crate::asn1::null())
    }
    #[cfg(not(feature = "ec"))]
    {
        let _ = parts;
        Err(ViolationError::NotApplicable)
    }
}

/// The subject's key one octet short, one octet long (a zero) or empty,
/// if its algorithm is one of `algorithms`.
fn bad_length(
    parts: &mut CertParts,
    tc: &mut TestCase,
    algorithms: &[PublicKeyAlgorithm],
    label: Label,
) -> Result<(), ViolationError> {
    let form = integers(0..=2).draw(tc)?;
    let (algorithm, key) = key_nodes(&mut parts.tbs.spki)?;
    if !algorithms
        .iter()
        .any(|a| der(algorithm) == der(&public_key_algorithm(*a)))
    {
        return Err(ViolationError::NotApplicable);
    }
    let mut octets = key_octets(key)?.to_vec();
    match form {
        0 => drop(octets.pop()),
        1 => octets.push(0),
        _ => octets.clear(),
    }
    set_key(parts, &octets, label)
}

/// An Ed25519 key of 31, 33 or 0 octets.
pub(super) fn ed25519_bad_length(
    parts: &mut CertParts,
    tc: &mut TestCase,
) -> Result<(), ViolationError> {
    bad_length(
        parts,
        tc,
        &[PublicKeyAlgorithm::Ed25519],
        ED25519_BAD_LENGTH,
    )
}

/// An ML-DSA key one octet off the size of its parameter set, or empty.
pub(super) fn ml_dsa_bad_length(
    parts: &mut CertParts,
    tc: &mut TestCase,
) -> Result<(), ViolationError> {
    let levels = [Level::L44, Level::L65, Level::L87].map(PublicKeyAlgorithm::MlDsa);
    bad_length(parts, tc, &levels, ML_DSA_BAD_LENGTH)
}

/// The modulus and the exponent of the subject's RSA key as magnitudes.
fn rsa_key(parts: &mut CertParts) -> Result<[Vec<u8>; 2], ViolationError> {
    let (algorithm, key) = key_nodes(&mut parts.tbs.spki)?;
    if der(algorithm) != der(&public_key_algorithm(PublicKeyAlgorithm::Rsa)) {
        return Err(ViolationError::NotApplicable);
    }
    two_integers(key_octets(key)?)
}

/// Replaces the RSAPublicKey of the subject with the SEQUENCE of two
/// INTEGERs that `change` makes of the modulus and the exponent.
fn edit_rsa(
    parts: &mut CertParts,
    label: Label,
    change: impl FnOnce(&[u8], &[u8]) -> Result<[Node; 2], ViolationError>,
) -> Result<(), ViolationError> {
    let [modulus, exponent] = rsa_key(parts)?;
    let key = sequence(change(&modulus, &exponent)?.into());
    let octets = encode(&key, &EncodeLimits::default())?;
    set_key(parts, &octets, label)
}

/// The modulus without the zero octet that makes it positive, or negated.
pub(super) fn rsa_negative_modulus(
    parts: &mut CertParts,
    tc: &mut TestCase,
) -> Result<(), ViolationError> {
    let without_pad = booleans().draw(tc)?;
    edit_rsa(parts, RSA_NEGATIVE_MODULUS, |n, e| {
        Ok([negative(n, without_pad), positive(e)])
    })
}

/// The modulus with one or two redundant zero octets in front.
pub(super) fn rsa_padded_modulus(
    parts: &mut CertParts,
    tc: &mut TestCase,
) -> Result<(), ViolationError> {
    let extra =
        usize::try_from(integers(1..=2).draw(tc)?).map_err(|_| ViolationError::NotApplicable)?;
    edit_rsa(parts, RSA_PADDED_MODULUS, |n, e| {
        Ok([padded(n, extra), positive(e)])
    })
}

/// The exponent as e + 1, 2 or n - 1, whichever the case draws.
pub(super) fn rsa_even_exponent(
    parts: &mut CertParts,
    tc: &mut TestCase,
) -> Result<(), ViolationError> {
    let form = integers(0..=2).draw(tc)?;
    edit_rsa(parts, RSA_EVEN_EXPONENT, |n, e| {
        let even = match form {
            0 => increment(e),
            1 => vec![2],
            _ => decrement(n),
        };
        Ok([positive(n), positive(&even)])
    })
}

/// The exponent 1.
pub(super) fn rsa_exponent_one(
    parts: &mut CertParts,
    _: &mut TestCase,
) -> Result<(), ViolationError> {
    edit_rsa(parts, RSA_EXPONENT_ONE, |n, _| {
        Ok([positive(n), integer_with(vec![1])])
    })
}

/// `magnitude + 1`.
fn increment(magnitude: &[u8]) -> Vec<u8> {
    let mut out = magnitude.to_vec();
    for octet in out.iter_mut().rev() {
        let (sum, carry) = octet.overflowing_add(1);
        *octet = sum;
        if !carry {
            return out;
        }
    }
    out.insert(0, 1);
    out
}

/// `magnitude - 1`, for a magnitude of at least 1, without leading zeros.
fn decrement(magnitude: &[u8]) -> Vec<u8> {
    let mut out = magnitude.to_vec();
    for octet in out.iter_mut().rev() {
        let (diff, borrow) = octet.overflowing_sub(1);
        *octet = diff;
        if !borrow {
            break;
        }
    }
    let zeros = out.iter().take_while(|&&b| b == 0).count();
    out.split_off(zeros)
}

#[cfg(all(test, feature = "ec"))]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::asn1::{Limits, collect_labels, parse};
    use crate::engine::Budget;
    use crate::pki::catalog;
    use crate::pki::generate::tbs_parts;
    use crate::pki::keys::{KeyKind, KeyPool};
    use crate::pki::profile::{Case, Profile, Rfc5280, Violations};
    use crate::pki::tbs_view::{der, fields};

    const CURVES: [Curve; 3] = [Curve::P256, Curve::P384, Curve::P521];

    fn index_of(label: Label) -> usize {
        catalog()
            .iter()
            .position(|e| e.label == label)
            .expect("in the catalog")
    }

    fn forced(kind: KeyKind, label: Label, seed: u64) -> Case {
        let pool = KeyPool::new(1);
        Rfc5280::new(kind)
            .with_violations(Violations::Entry(index_of(label)))
            .generate(&mut TestCase::random(seed, Budget::default()), &pool)
            .expect("generates")
    }

    fn ids(case: &Case) -> BTreeSet<&'static str> {
        case.labels.iter().map(|(_, l)| l.id).collect()
    }

    /// The subject's SubjectPublicKeyInfo of `case` as the reader reads it.
    fn subject_spki(case: &Case) -> Node {
        let tree = parse(&case.der, Limits::default())
            .expect("parses")
            .to_node()
            .expect("one root");
        let Body::Constructed(children) = &tree.body else {
            panic!("a SEQUENCE");
        };
        let tbs = &children[0];
        let Body::Constructed(fields_of) = &tbs.body else {
            panic!("a SEQUENCE");
        };
        fields_of[fields(tbs).expect("fields").subject + 1].clone()
    }

    fn point_of(spki: &Node) -> Vec<u8> {
        let Body::Constructed(children) = &spki.body else {
            panic!("a SEQUENCE");
        };
        key_octets(&children[1]).expect("a BIT STRING").to_vec()
    }

    fn own_point(curve: Curve, case: &Case) -> Vec<u8> {
        let pool = KeyPool::new(1);
        pool.signer(KeyKind::Ecdsa(curve), case.subject.1)
            .expect("a key")
            .ecdsa()
            .expect("ecdsa")
            .public_point()
    }

    fn width(curve: Curve) -> usize {
        super::super::ecdsa::scalar_width(curve)
    }

    /// Forces each form on `curve` and checks what the curve crate and the
    /// bytes say of it.
    fn each_form_on(curve: Curve) {
        //= https://www.rfc-editor.org/rfc/rfc5480#section-2.2
        //= type=test
        //# The hybrid form of the ECC
        //# public key from [X9.62] MUST NOT be used.
        //= https://www.rfc-editor.org/rfc/rfc5480#section-2.2
        //= type=test
        //# The public key MUST be rejected
        //# if any other value is included in the first octet.
        //= https://www.rfc-editor.org/rfc/rfc5480#section-4
        //= type=test
        //# Additionally, either a) all of the arithmetic properties of a
        //# candidate ECC public key must be validated to ensure that it has the
        //# unique correct representation in the correct (additive) subgroup (and
        //# therefore is also in the correct EC group) specified by the
        //# associated ECC domain parameters, or b) some of the arithmetic
        //# properties of a candidate ECC public key must be validated to ensure
        //# that it is in the correct group (but not necessarily the correct
        //# subgroup) specified by the associated ECC domain parameters
        //# [SP800-56A].
        let mut flipped = BTreeSet::new();
        let mut lengths = BTreeSet::new();
        {
            let (kind, w) = (KeyKind::Ecdsa(curve), width(curve));
            for seed in 0..12 {
                for label in [
                    EC_HYBRID,
                    EC_OFF_CURVE,
                    EC_INFINITY,
                    EC_BAD_LENGTH,
                    EC_SPECIFIED_CURVE,
                    EC_IMPLICIT_CURVE,
                ] {
                    let case = forced(kind, label, seed);
                    let at = format!("{curve:?} {} seed {seed}", label.id);
                    assert_eq!(ids(&case), BTreeSet::from([label.id]), "{at}");
                    let spki = subject_spki(&case);
                    let point = point_of(&spki);
                    let own = own_point(curve, &case);
                    let decoded = super::super::ecdsa::uncompressed_point(curve, &point);
                    match label.id {
                        "pki.spki.ec-hybrid" => {
                            assert!(matches!(point[0], 6 | 7), "{at}");
                            assert_eq!(point.len(), 1 + 2 * w);
                            assert_eq!(decoded, None, "{at}");
                            assert_eq!(point[1..], own[1..], "the key's own coordinates");
                            let mut plain = point.clone();
                            plain[0] = 4;
                            assert_eq!(plain, own, "{at}");
                            assert_eq!(point[0] & 1, own[2 * w] & 1, "the tag follows Y");
                        }
                        "pki.spki.ec-off-curve" => {
                            assert_eq!(point.len(), own.len());
                            assert_eq!(point[0], 4);
                            assert_eq!(decoded, None, "{at}");
                            let differing: Vec<usize> =
                                (0..point.len()).filter(|&i| point[i] != own[i]).collect();
                            assert_eq!(differing.len(), 1, "{at}");
                            flipped.insert(differing[0] > w);
                        }
                        "pki.spki.ec-infinity" => {
                            assert_eq!(point, [0], "{at}");
                            assert_eq!(decoded, None, "{at}");
                        }
                        "pki.spki.ec-bad-length" => {
                            assert_eq!(point[0], 4);
                            assert_ne!(point.len(), 1 + 2 * w, "{at}");
                            assert_eq!(decoded, None, "{at}");
                            lengths.insert((w, point.len()));
                        }
                        _ => {
                            assert_eq!(decoded.as_deref(), Some(own.as_slice()), "{at}");
                        }
                    }
                }
            }
        }
        assert_eq!(flipped, BTreeSet::from([false, true]));
        assert_eq!(lengths.len(), 3, "{lengths:?}");
    }

    #[test]
    fn each_form_carries_exactly_its_label_and_the_curve_crate_sees_what_it_claims() {
        each_form_on(Curve::P256);
    }

    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn each_form_does_on_the_other_curves_too() {
        each_form_on(Curve::P384);
        each_form_on(Curve::P521);
    }

    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn random_draws_reach_every_ec_form() {
        let pool = KeyPool::new(1);
        let profile = Rfc5280::new(KeyKind::Ecdsa(Curve::P256)).with_violations(Violations::Random);
        let mut counts = std::collections::BTreeMap::new();
        for seed in 0..3000 {
            let Ok(case) = profile.generate(&mut TestCase::random(seed, Budget::default()), &pool)
            else {
                continue;
            };
            for id in ids(&case) {
                *counts.entry(id).or_insert(0usize) += 1;
            }
        }
        for label in [
            EC_HYBRID,
            EC_OFF_CURVE,
            EC_INFINITY,
            EC_BAD_LENGTH,
            EC_SPECIFIED_CURVE,
            EC_IMPLICIT_CURVE,
        ] {
            assert!(
                counts.get(label.id).is_some_and(|n| *n >= 3),
                "{}",
                label.id
            );
        }
    }

    #[test]
    fn the_parameters_are_a_specified_domain_or_null() {
        //= https://www.rfc-editor.org/rfc/rfc5480#section-2.1.1
        //= type=test
        //# o specifiedCurve, which is of type SpecifiedECDomain type (defined
        //# in [X9.62]), allows all of the elliptic curve domain parameters
        //# to be explicitly specified.  This choice MUST NOT be used.
        //= https://www.rfc-editor.org/rfc/rfc5480#section-2.1.1
        //= type=test
        //# o implicitCurve allows the elliptic curve domain parameters to be
        //# inherited.  This choice MUST NOT be used.
        for curve in CURVES {
            let kind = KeyKind::Ecdsa(curve);
            let parameters = |case: &Case| {
                let spki = subject_spki(case);
                let Body::Constructed(children) = &spki.body else {
                    panic!("a SEQUENCE");
                };
                let Body::Constructed(algorithm) = &children[0].body else {
                    panic!("a SEQUENCE");
                };
                algorithm[1].clone()
            };
            let implicit = parameters(&forced(kind, EC_IMPLICIT_CURVE, 1));
            assert_eq!(implicit.tag.number, 5, "NULL");
            let specified = parameters(&forced(kind, EC_SPECIFIED_CURVE, 1));
            let Body::Constructed(fields) = &specified.body else {
                panic!("a SEQUENCE");
            };
            assert_eq!(fields.len(), 6);
            let der_of = |node: &Node| der(node).expect("encodes");
            assert_eq!(der_of(&fields[0]), [2, 1, 1], "version 1");
            // Base point, order and cofactor of the curve.
            let own = own_point(curve, &forced(kind, EC_IMPLICIT_CURVE, 1));
            assert_eq!(own.len(), 1 + 2 * width(curve));
            let Body::Primitive(base) = &fields[3].body else {
                panic!("an OCTET STRING");
            };
            assert_eq!(base.len(), 1 + 2 * width(curve));
            assert_eq!(base[0], 4);
            let Body::Primitive(order) = &fields[4].body else {
                panic!("an INTEGER");
            };
            let wanted = super::super::ecdsa::group_order(curve);
            assert_eq!(
                order
                    .iter()
                    .skip_while(|&&b| b == 0)
                    .copied()
                    .collect::<Vec<_>>(),
                wanted
            );
            assert_eq!(der_of(&fields[5]), [2, 1, 1], "cofactor 1");
        }
    }

    /// What `openssl pkey` makes of the SubjectPublicKeyInfo `spki`, or
    /// `None` if there is no openssl.
    fn openssl_reads(spki: &Node) -> Option<String> {
        use std::io::Write as _;
        use std::process::{Command, Stdio};
        let mut child = Command::new("openssl")
            .args(["pkey", "-pubin", "-inform", "DER", "-noout", "-text"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .ok()?;
        child.stdin.take()?.write_all(&der(spki)?).ok()?;
        let out = child.wait_with_output().ok()?;
        Some(format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ))
    }

    #[test]
    fn openssl_reads_the_specified_domain_with_the_values_of_the_named_curve() {
        // The coefficient b of each curve (FIPS 186-4 D.1.2) as openssl
        // prints the explicit parameters it read.
        for (curve, b) in [
            (Curve::P256, "5a:c6:35:d8:aa:3a:93:e7"),
            (Curve::P384, "b3:31:2f:a7:e2:3e:e7:e4"),
            (Curve::P521, "95:3e:b9:61:8e:1c:9a:1f"),
        ] {
            let case = forced(KeyKind::Ecdsa(curve), EC_SPECIFIED_CURVE, 1);
            let Some(text) = openssl_reads(&subject_spki(&case)) else {
                eprintln!("skipped: no openssl");
                return;
            };
            let text: String = text.split_whitespace().collect();
            assert!(text.contains("FieldType:prime-field"), "{curve:?}: {text}");
            assert!(text.contains(b), "{curve:?}: {text}");
            assert!(text.contains("Cofactor:1(0x1)"), "{curve:?}: {text}");
        }
    }

    #[test]
    fn a_compressed_key_has_the_same_forms() {
        let pool = KeyPool::new(1);
        let kind = KeyKind::Ecdsa(Curve::P256);
        let key = pool.signer(kind, 1).expect("a key").ecdsa().expect("ecdsa");
        for label in [EC_HYBRID, EC_OFF_CURVE, EC_BAD_LENGTH] {
            let entry = catalog()[index_of(label)];
            let mut tc = TestCase::random(1, Budget::default());
            let mut parts = tbs_parts(&pool, kind, (kind, 0))
                .draw(&mut tc)
                .expect("draws");
            parts.tbs.spki = key.compressed_public_key_info();
            let certificate = entry.build(&mut tc, &pool, kind, parts).expect("builds");
            let point = {
                let found = collect_labels(&certificate);
                assert!(found.iter().any(|(_, l)| *l == label));
                let Body::Constructed(children) = &certificate.body else {
                    panic!("a SEQUENCE");
                };
                let tbs = &children[0];
                let Body::Constructed(fields_of) = &tbs.body else {
                    panic!("a SEQUENCE");
                };
                point_of(&fields_of[fields(tbs).expect("fields").subject + 1])
            };
            assert!(point.len() >= 33);
            assert!(point[0] != 2 && point[0] != 3, "{}", label.id);
        }
    }

    #[test]
    fn editing_the_key_of_a_self_signed_certificate_does_not_also_miss_the_aki() {
        use crate::pki::oid;
        use crate::pki::tbs_view::extension_flags;

        let pool = KeyPool::new(1);
        let kind = KeyKind::Ecdsa(Curve::P256);
        for label in [EC_HYBRID, EC_SPECIFIED_CURVE] {
            let entry = catalog()[index_of(label)];
            let mut tc = TestCase::random(1, Budget::default());
            let mut parts = tbs_parts(&pool, kind, (kind, 0))
                .draw(&mut tc)
                .expect("draws");
            parts.tbs.spki = parts.issuer_spki.clone();
            parts.tbs.issuer = parts.tbs.subject.clone();
            parts
                .tbs
                .extensions
                .retain(|e| extension_flags(e, oid::AUTHORITY_KEY_IDENTIFIER).is_none());
            let certificate = entry.build(&mut tc, &pool, kind, parts).expect("builds");
            let found: BTreeSet<&str> = collect_labels(&certificate)
                .iter()
                .map(|(_, l)| l.id)
                .collect();
            assert_eq!(found, BTreeSet::from([label.id]));
        }
    }

    #[test]
    #[cfg(feature = "ed25519")]
    fn an_ec_entry_does_not_apply_to_another_kind_of_subject() {
        let pool = KeyPool::new(1);
        let kind = KeyKind::Ed25519;
        for label in [EC_HYBRID, EC_INFINITY, EC_SPECIFIED_CURVE] {
            let entry = catalog()[index_of(label)];
            assert!(!entry.subject.fits(kind));
            let mut tc = TestCase::random(1, Budget::default());
            let parts = tbs_parts(&pool, kind, (kind, 0))
                .draw(&mut tc)
                .expect("draws");
            assert!(entry.build(&mut tc, &pool, kind, parts).is_err());
        }
    }
}

#[cfg(all(test, feature = "rsa"))]
mod rsa_tests {
    use std::collections::BTreeSet;

    use ::rsa::BoxedUint;

    use super::*;
    use crate::asn1::{DerVerdict, Limits, parse};
    use crate::engine::Budget;
    use crate::pki::catalog;
    use crate::pki::keys::{KeyKind, KeyPool};
    use crate::pki::profile::{Case, Profile, Rfc5280, Violations};
    use crate::pki::tbs_view::fields;

    const KIND: KeyKind = KeyKind::Rsa(2048);

    fn index_of(label: Label) -> usize {
        catalog()
            .iter()
            .position(|e| e.label == label)
            .expect("in the catalog")
    }

    fn forced(pool: &KeyPool, label: Label, seed: u64) -> Case {
        Rfc5280::new(KIND)
            .with_violations(Violations::Entry(index_of(label)))
            .generate(&mut TestCase::random(seed, Budget::default()), pool)
            .expect("generates")
    }

    /// The octets of the subjectPublicKey of the subject of `case`.
    fn key_bits(case: &Case) -> Vec<u8> {
        let tree = parse(&case.der, Limits::default())
            .expect("parses")
            .to_node()
            .expect("one root");
        let Body::Constructed(children) = &tree.body else {
            panic!("a SEQUENCE");
        };
        let tbs = &children[0];
        let Body::Constructed(tbs_fields) = &tbs.body else {
            panic!("a SEQUENCE");
        };
        let Body::Constructed(spki) = &tbs_fields[fields(tbs).expect("fields").subject + 1].body
        else {
            panic!("a SEQUENCE");
        };
        key_octets(&spki[1]).expect("a BIT STRING").to_vec()
    }

    /// The contents of the two INTEGERs of the RSAPublicKey `bits`, and what
    /// the reader says of the encoding.
    fn contents(bits: &[u8]) -> ([Vec<u8>; 2], DerVerdict, BTreeSet<&'static str>) {
        let parsed = parse(bits, Limits::default()).expect("parses");
        let root = parsed.node(parsed.roots()[0]).expect("a root");
        let ints: Vec<Vec<u8>> = parsed
            .children(root)
            .iter()
            .map(|&i| {
                parsed
                    .bytes(&parsed.node(i).expect("a node").contents)
                    .to_vec()
            })
            .collect();
        let facts = parsed
            .nodes()
            .iter()
            .flat_map(|n| n.facts.iter().map(|l| l.id))
            .collect();
        (
            [ints[0].clone(), ints[1].clone()],
            parsed.framing_and_universal_der_verdict(),
            facts,
        )
    }

    fn unsigned(octets: &[u8]) -> Vec<u8> {
        let zeros = octets.iter().take_while(|&&b| b == 0).count();
        octets[zeros..].to_vec()
    }

    /// Whether the rsa crate accepts the key of these magnitudes.
    fn crate_accepts(n: &[u8], e: &[u8]) -> bool {
        let integer = |octets: &[u8]| {
            let bits = u32::try_from(octets.len().div_ceil(8) * 64).expect("small");
            BoxedUint::from_be_slice(octets, bits).expect("fits")
        };
        ::rsa::PublicKey::new(integer(n), integer(e)).is_ok()
    }

    fn own_key(pool: &KeyPool, case: &Case) -> [Vec<u8>; 2] {
        let key = pool
            .signer(KIND, case.subject.1)
            .expect("a key")
            .rsa()
            .expect("rsa")
            .public_key();
        [key.modulus, key.exponent]
    }

    #[test]
    fn each_rsa_form_carries_exactly_its_label_and_the_key_reads_as_claimed() {
        //= https://www.rfc-editor.org/rfc/rfc8017#section-3.1
        //= type=test
        //# the RSA modulus, a positive integer
        //= https://www.rfc-editor.org/rfc/rfc8017#section-3.1
        //= type=test
        //# public exponent e is an integer between 3 and n - 1 satisfying
        //# GCD(e,\lambda(n)) = 1, where \lambda(n) = LCM(r_1 - 1, ..., r_u - 1).
        //= https://www.rfc-editor.org/rfc/rfc8017#appendix-A.1.1
        //= type=test
        //# RSAPublicKey ::= SEQUENCE {
        //#     modulus           INTEGER,  -- n
        //#     publicExponent    INTEGER   -- e
        //# }
        let pool = KeyPool::new(1);
        let (mut dropped, mut negated, mut exponents) = (0, 0, BTreeSet::new());
        for seed in 0..16 {
            for label in [
                RSA_NEGATIVE_MODULUS,
                RSA_PADDED_MODULUS,
                RSA_EVEN_EXPONENT,
                RSA_EXPONENT_ONE,
            ] {
                let case = forced(&pool, label, seed);
                let at = format!("{} seed {seed}", label.id);
                let ids: BTreeSet<&str> = case.labels.iter().map(|(_, l)| l.id).collect();
                assert_eq!(ids, BTreeSet::from([label.id]), "{at}");
                let [n, e] = own_key(&pool, &case);
                assert!(crate_accepts(&n, &e), "the unedited key is accepted");
                let ([n_octets, e_octets], verdict, facts) = contents(&key_bits(&case));
                match label.id {
                    "pki.spki.rsa-negative-modulus" => {
                        assert_eq!(verdict, DerVerdict::Der, "{at}");
                        assert!(n_octets[0] & 0x80 != 0, "{at}");
                        assert_eq!(unsigned(&e_octets), e);
                        if unsigned(&n_octets) == n {
                            dropped += 1;
                        } else {
                            negated += 1;
                        }
                    }
                    "pki.spki.rsa-padded-modulus" => {
                        assert_eq!(verdict, DerVerdict::NotDer, "{at}");
                        assert!(facts.contains("asn1.integer.redundant-leading-octet"));
                        assert_eq!(unsigned(&n_octets), n, "{at}");
                    }
                    "pki.spki.rsa-even-exponent" => {
                        assert_eq!(verdict, DerVerdict::Der, "{at}");
                        let even = unsigned(&e_octets);
                        assert_eq!(even.last().expect("an octet") & 1, 0, "{at}");
                        assert!(!crate_accepts(&n, &even), "{at}");
                        exponents.insert(even.len().min(4));
                    }
                    _ => {
                        assert_eq!(e_octets, [1], "{at}");
                        assert!(!crate_accepts(&n, &e_octets), "{at}");
                        assert_eq!(unsigned(&n_octets), n);
                    }
                }
            }
        }
        assert!(dropped > 0 && negated > 0, "{dropped} {negated}");
        assert_eq!(exponents.len(), 3, "{exponents:?}");
    }

    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn random_draws_reach_every_rsa_form() {
        let pool = KeyPool::new(1);
        let profile = Rfc5280::new(KIND).with_violations(Violations::Random);
        let mut counts = std::collections::BTreeMap::new();
        for seed in 0..3000 {
            let Ok(case) = profile.generate(&mut TestCase::random(seed, Budget::default()), &pool)
            else {
                continue;
            };
            for (_, label) in &case.labels {
                *counts.entry(label.id).or_insert(0usize) += 1;
            }
        }
        for label in [
            RSA_NEGATIVE_MODULUS,
            RSA_PADDED_MODULUS,
            RSA_EVEN_EXPONENT,
            RSA_EXPONENT_ONE,
        ] {
            assert!(
                counts.get(label.id).is_some_and(|n| *n >= 3),
                "{}",
                label.id
            );
        }
    }

    #[test]
    #[cfg(feature = "ed25519")]
    fn an_rsa_entry_does_not_apply_to_another_kind_of_subject() {
        let pool = KeyPool::new(1);
        let kind = KeyKind::Ed25519;
        for label in [RSA_NEGATIVE_MODULUS, RSA_EXPONENT_ONE] {
            let entry = catalog()[index_of(label)];
            assert!(!entry.subject.fits(kind));
            let mut tc = TestCase::random(1, Budget::default());
            let parts = crate::pki::generate::tbs_parts(&pool, kind, (kind, 0))
                .draw(&mut tc)
                .expect("draws");
            assert!(entry.build(&mut tc, &pool, kind, parts).is_err());
        }
    }

    #[test]
    fn the_helpers_do_arithmetic_on_octets() {
        assert_eq!(increment(&[0x01, 0x00, 0x01]), [0x01, 0x00, 0x02]);
        assert_eq!(increment(&[0xff]), [0x01, 0x00]);
        assert_eq!(decrement(&[0x01, 0x00]), [0xff]);
        assert_eq!(decrement(&[0x03]), [0x02]);
    }
}

#[cfg(all(test, feature = "ed25519"))]
mod length_tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::asn1::{Limits, parse};
    use crate::engine::Budget;
    use crate::pki::catalog;
    use crate::pki::keys::{KeyKind, KeyPool};
    use crate::pki::profile::{Case, Profile, Rfc5280, Violations};
    use crate::pki::tbs_view::fields;

    fn index_of(label: Label) -> usize {
        catalog()
            .iter()
            .position(|e| e.label == label)
            .expect("in the catalog")
    }

    fn generate(kind: KeyKind, violations: Violations, seed: u64, pool: &KeyPool) -> Case {
        Rfc5280::new(kind)
            .with_violations(violations)
            .generate(&mut TestCase::random(seed, Budget::default()), pool)
            .expect("generates")
    }

    /// The count of octets of the subject's key and the labels of `case`.
    fn key_length(case: &Case) -> (usize, BTreeSet<&'static str>) {
        let tree = parse(&case.der, Limits::default())
            .expect("parses")
            .to_node()
            .expect("one root");
        let Body::Constructed(children) = &tree.body else {
            panic!("a SEQUENCE");
        };
        let tbs = &children[0];
        let Body::Constructed(tbs_fields) = &tbs.body else {
            panic!("a SEQUENCE");
        };
        let Body::Constructed(spki) = &tbs_fields[fields(tbs).expect("fields").subject + 1].body
        else {
            panic!("a SEQUENCE");
        };
        let octets = key_octets(&spki[1]).expect("a BIT STRING").len();
        let labels = case.labels.iter().map(|(_, l)| l.id).collect();
        (octets, labels)
    }

    fn each_length(kind: KeyKind, label: Label, size: usize) {
        //= https://www.rfc-editor.org/rfc/rfc8410#section-4
        //= type=test
        //# subjectPublicKey contains the byte stream of the public key.  The
        //# algorithms defined in this document always encode the public key
        //# as an exact multiple of 8 bits.
        //= https://www.rfc-editor.org/rfc/rfc9881#section-4
        //= type=test
        //# Algorithm 22 in Section 7.2 of [FIPS204] defines the raw byte string
        //# encoding of an ML-DSA public key.  When used in a
        //# SubjectPublicKeyInfo type, the subjectPublicKey BIT STRING contains
        //# this raw byte string encoding of the public key.
        let pool = KeyPool::new(1);
        let (conforming, labels) = key_length(&generate(kind, Violations::Never, 3, &pool));
        assert_eq!((conforming, labels.len()), (size, 0));
        let mut lengths = BTreeSet::new();
        for seed in 0..200 {
            let case = generate(kind, Violations::Entry(index_of(label)), seed, &pool);
            let (length, labels) = key_length(&case);
            assert_eq!(labels, BTreeSet::from([label.id]));
            assert!([size - 1, size + 1, 0].contains(&length), "{length}");
            lengths.insert(length);
        }
        assert_eq!(lengths.len(), 3, "{lengths:?}");
    }

    #[test]
    fn an_ed25519_key_is_one_octet_off_or_empty_and_carries_exactly_its_label() {
        each_length(KeyKind::Ed25519, ED25519_BAD_LENGTH, 32);
    }

    #[test]
    #[cfg(feature = "ml-dsa")]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn an_ml_dsa_key_is_one_octet_off_or_empty_and_carries_exactly_its_label() {
        use crate::pki::algorithm::Level;

        for (level, size) in [(Level::L44, 1312), (Level::L65, 1952), (Level::L87, 2592)] {
            each_length(KeyKind::MlDsa(level), ML_DSA_BAD_LENGTH, size);
        }
    }

    #[test]
    fn a_length_entry_does_not_apply_to_another_kind_of_subject() {
        let pool = KeyPool::new(1);
        let kind = KeyKind::Ed25519;
        let entry = catalog()[index_of(ML_DSA_BAD_LENGTH)];
        assert!(!entry.subject.fits(kind));
        let mut tc = TestCase::random(1, Budget::default());
        let parts = crate::pki::generate::tbs_parts(&pool, kind, (kind, 0))
            .draw(&mut tc)
            .expect("draws");
        assert!(entry.build(&mut tc, &pool, kind, parts).is_err());
    }

    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn random_draws_reach_the_length_violation_of_an_ed25519_key() {
        let pool = KeyPool::new(1);
        let hits = (0..3000)
            .filter(|seed| {
                let mut tc = TestCase::random(*seed, Budget::default());
                Rfc5280::new(KeyKind::Ed25519)
                    .with_violations(Violations::Random)
                    .generate(&mut tc, &pool)
                    .is_ok_and(|case| case.labels.iter().any(|(_, l)| *l == ED25519_BAD_LENGTH))
            })
            .count();
        eprintln!("ed25519-bad-length {hits} of 3000");
        assert!(hits >= 3, "{hits}");
    }
}
