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
#[cfg(feature = "ec")]
use super::catalog::restore_aki;
use super::generate::CertParts;
#[cfg(feature = "ec")]
use crate::asn1::{Body, Node, bit_string};
use crate::asn1::{Label, LabelKind, Visibility};
use crate::engine::TestCase;
#[cfg(feature = "ec")]
use crate::engine::{Generator, integers};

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

/// The algorithm and the subjectPublicKey of `spki`.
#[cfg(feature = "ec")]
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
#[cfg(feature = "ec")]
fn key_octets(key: &Node) -> Result<&[u8], ViolationError> {
    match &key.body {
        Body::Primitive(contents) => contents.get(1..).ok_or(ViolationError::NotApplicable),
        _ => Err(ViolationError::NotApplicable),
    }
}

/// Replaces the subjectPublicKey of the subject with a BIT STRING of
/// `octets` that carries `label`.
#[cfg(feature = "ec")]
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
    use super::algorithm::{PublicKeyAlgorithm, public_key_algorithm};
    use super::tbs_view::der;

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
