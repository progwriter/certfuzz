// SPDX-License-Identifier: Apache-2.0
//! Rules that hold or not for a whole certificate, and the labels that say
//! so: [`label_certificate_rules`], which labels a built TBSCertificate with
//! every one that is broken, and [`check_certificate`], which finds them
//! again in any certificate tree.
//!
//! Owns the list of certificate-level rules and how each is decided from a
//! tree. Must not contain builders, nor decide what a profile generates.

use super::alt_name::context;
use super::certificate::{
    ALGORITHM_MISMATCH, CRITICAL_FALSE_EXPLICIT, EXTENSION_DUPLICATE, NOT_V3_WITH_EXTENSIONS,
    UNIQUE_ID_PRESENT, UNIQUE_ID_V1, UNKNOWN_VERSION, V1_EXPLICIT, is_unknown_version_value,
    same_algorithm,
};
use super::tbs_view::{der, extension_list, fields};
use super::{
    ViolationError, label_aki_without_key_id, label_ca_not_critical, label_cert_sign_without_ca,
    label_critical_extensions, label_email_without_rfc822_name, label_empty_subject_ca,
    label_missing_aki, label_missing_san, label_missing_ski_in_ca,
    label_name_constraints_in_end_entity, label_noncritical_san,
    label_pathlen_without_key_cert_sign,
};
use crate::asn1::{Body, Class, Label, Node, collect_labels};

/// The rules of [`label_certificate_rules`], each the function of the same
/// name that decides from the tree.
type Rule = fn(&mut Node) -> Result<(), ViolationError>;

/// Every rule but [`label_missing_aki`], which only a certificate that is
/// not self-signed must meet and [`apply_rules`] calls on its own.
const RULES: &[Rule] = &[
    label_noncritical_san,
    label_name_constraints_in_end_entity,
    label_ca_not_critical,
    label_cert_sign_without_ca,
    label_pathlen_without_key_cert_sign,
    label_missing_ski_in_ca,
    label_aki_without_key_id,
    label_missing_san,
    label_empty_subject_ca,
    label_critical_extensions,
    label_email_without_rfc822_name,
];

/// Labels the built TBSCertificate `tbs` with every rule of a whole
/// certificate that is broken in it: [`label_missing_aki`] (not for a
/// certificate whose issuer and subject names are equal, which is taken as
/// self-signed and may omit the extension, RFC 5280 4.2.1.1),
/// [`label_noncritical_san`], [`label_name_constraints_in_end_entity`],
/// [`label_ca_not_critical`], [`label_cert_sign_without_ca`],
/// [`label_pathlen_without_key_cert_sign`], [`label_missing_ski_in_ca`],
/// [`label_aki_without_key_id`], [`label_missing_san`],
/// [`label_empty_subject_ca`], [`label_critical_extensions`] and
/// [`label_email_without_rfc822_name`]. A rule that does not apply is
/// skipped; a rule that does is labeled once.
///
/// The tree does not say whether the keys of a self-issued certificate
/// match, so it is taken as self-signed. A caller that knows both keys
/// uses [`label_certificate_rules_with_keys`].
pub fn label_certificate_rules(tbs: &mut Node) {
    label_rules(tbs, None);
}

/// Like [`label_certificate_rules`], for a caller that knows whether the
/// key of the subject is the key of the issuer: a certificate is
/// self-signed, and may omit the authorityKeyIdentifier, only if the
/// names are equal and the keys are the same (RFC 5280 6.1).
pub fn label_certificate_rules_with_keys(tbs: &mut Node, same_key: bool) {
    label_rules(tbs, Some(same_key));
}

fn label_rules(tbs: &mut Node, same_key: Option<bool>) {
    let self_issued = fields(tbs).is_some_and(|f| {
        let Body::Constructed(children) = &tbs.body else {
            return false;
        };
        children
            .get(f.subject - 2)
            .zip(children.get(f.subject))
            .is_some_and(|(issuer, subject)| der(issuer) == der(subject))
    });
    let self_signed = self_issued && same_key != Some(false);
    apply_rules(tbs, self_signed, RULES);
}

fn apply_rules(tbs: &mut Node, self_signed: bool, rules: &[Rule]) {
    if !self_signed {
        let _ = label_missing_aki(tbs);
    }
    for rule in rules {
        let _ = rule(tbs);
    }
}

/// The ids of the labels [`check_certificate`] can find: the rules it
/// decides from the tree of a certificate, which needs no decoding of an
/// extension value beyond cA, the path length, the keyUsage bits, the
/// purposes of an extKeyUsage and the first fields of the
/// authorityKeyIdentifier.
pub const CHECKED: &[&str] = &[
    "pki.version.not-v3-with-extensions",
    "pki.version.v1-explicit",
    "pki.version.unknown",
    "pki.unique-id.present",
    "pki.unique-id.v1",
    "pki.extension.duplicate",
    "pki.extension.critical-false-explicit",
    "pki.algorithm.mismatch",
    "pki.aki.missing",
    "pki.aki.no-key-identifier",
    "pki.san.not-critical-with-empty-subject",
    "pki.san.missing-with-empty-subject",
    "pki.name-constraints.in-end-entity",
    "pki.basic-constraints.ca-not-critical",
    "pki.basic-constraints.pathlen-without-key-cert-sign",
    "pki.key-usage.cert-sign-without-ca",
    "pki.ski.missing-in-ca",
    "pki.name.empty-subject-ca",
    "pki.freshest-crl.critical",
    "pki.subject-directory-attributes.critical",
    "pki.subject-info-access.critical",
    "pki.ext-key-usage.critical-with-any",
    "pki.name.email-without-rfc822-name",
];

/// Removes the content labels of `node` and every node below it.
fn strip_labels(node: &mut Node) {
    node.content_labels.clear();
    if let Body::Constructed(children) = &mut node.body {
        for child in children {
            strip_labels(child);
        }
    }
}

fn integer_contents(node: &Node) -> Option<&[u8]> {
    match (&node.body, node.tag.class, node.tag.number) {
        (Body::Primitive(contents), Class::Universal, 2) => Some(contents),
        _ => None,
    }
}

/// The version and unique identifier labels of a TBSCertificate.
fn field_labels(tbs: &Node, found: &mut Vec<Label>) {
    let Body::Constructed(children) = &tbs.body else {
        return;
    };
    let version = children
        .first()
        .filter(|c| c.tag == context(0, true))
        .map(|wrapper| match &wrapper.body {
            Body::Constructed(inner) => inner.first().and_then(integer_contents),
            _ => None,
        });
    // An absent version is v1; a `[0]` that does not hold an INTEGER is
    // not any version.
    let (is_v1, is_v3) = match version {
        None => (true, false),
        Some(Some(contents)) => (contents == [0], contents == [2]),
        Some(None) => (false, false),
    };
    if version.is_some() && is_v1 {
        found.push(V1_EXPLICIT);
    }
    if let Some(Some(contents)) = version
        && is_unknown_version_value(contents)
    {
        found.push(UNKNOWN_VERSION);
    }
    for child in children {
        let unique = child.tag.class == Class::ContextSpecific
            && matches!(child.tag.number, 1 | 2)
            && !child.tag.constructed;
        if unique {
            found.push(UNIQUE_ID_PRESENT);
            if is_v1 {
                found.push(UNIQUE_ID_V1);
            }
        }
    }
    if !is_v3 && extension_list(tbs).is_some_and(|list| !list.is_empty()) {
        found.push(NOT_V3_WITH_EXTENSIONS);
    }
}

/// The extension labels that follow from the extension SEQUENCEs alone.
fn extension_labels(tbs: &Node, found: &mut Vec<Label>) {
    let Some(list) = extension_list(tbs) else {
        return;
    };
    let mut seen: Vec<&[u8]> = Vec::new();
    for extension in list {
        let Body::Constructed(parts) = &extension.body else {
            continue;
        };
        if let Some(Body::Primitive(id)) = parts.first().map(|p| &p.body) {
            if seen.contains(&id.as_slice()) {
                found.push(EXTENSION_DUPLICATE);
            }
            seen.push(id);
        }
        let explicit_false = parts.len() == 3
            && matches!(parts.get(1).map(|p| &p.body), Some(Body::Primitive(flag)) if flag == &[0]);
        if explicit_false {
            found.push(CRITICAL_FALSE_EXPLICIT);
        }
    }
}

/// The profile rules that can be decided from the tree of `cert`, a
/// Certificate SEQUENCE (built, or read back with `Parsed::to_node`), as
/// labels; the ids are [`CHECKED`]. Labels already on the tree are
/// ignored: they are what a generator claimed, and this is the check of
/// that claim from the structure.
///
/// A certificate whose issuer and subject names are equal is taken as
/// self-signed and may omit the authorityKeyIdentifier (RFC 5280 4.2.1.1);
/// whether the keys match is not checked. Rules about an extension that
/// is absent (or a name that is missing) are decided from the tree, so a
/// value that cannot be read from the tree never makes a rule hold or
/// fail.
///
/// Not checked: the labels of one value (an empty list, a string type), the
/// serial number and time labels, the signature labels (`pki.signature.*`),
/// which need the signer, and anything about the algorithm of the key.
pub fn check_certificate(cert: &Node) -> Vec<Label> {
    let Body::Constructed(parts) = &cert.body else {
        return Vec::new();
    };
    let [tbs, algorithm, _] = parts.as_slice() else {
        return Vec::new();
    };
    let mut tbs = tbs.clone();
    strip_labels(&mut tbs);
    let mut found = Vec::new();
    field_labels(&tbs, &mut found);
    extension_labels(&tbs, &mut found);
    let signature_index = usize::from(
        matches!(&tbs.body, Body::Constructed(c) if c.first().is_some_and(|f| f.tag == context(0, true))),
    ) + 1;
    if let Body::Constructed(fields) = &tbs.body
        && fields
            .get(signature_index)
            .is_some_and(|field| !same_algorithm(field, algorithm))
    {
        found.push(ALGORITHM_MISMATCH);
    }
    label_certificate_rules(&mut tbs);
    found.extend(collect_labels(&tbs).into_iter().map(|(_, label)| label));
    found
}

#[cfg(all(test, feature = "ed25519"))]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::asn1::{EncodeLimits, Limits, encode, parse};
    use crate::engine::{Budget, Generator, TestCase};
    use crate::pki::Extension;
    use crate::pki::catalog;
    use crate::pki::generate::{CertParts, sign_parts_node, tbs_parts};
    use crate::pki::keys::{KeyKind, KeyPool, key_indices};

    const KIND: KeyKind = KeyKind::Ed25519;

    fn ids(labels: &[Label]) -> BTreeSet<&'static str> {
        labels.iter().map(|l| l.id).collect()
    }

    fn conforming(pool: &KeyPool, seed: u64) -> (TestCase, CertParts) {
        let mut tc = TestCase::random(seed, Budget::default());
        let issuer = key_indices().draw(&mut tc).expect("draws");
        let parts = tbs_parts(pool, KIND, (KIND, issuer))
            .draw(&mut tc)
            .expect("draws");
        (tc, parts)
    }

    fn read_back(certificate: &Node) -> Node {
        let der = encode(certificate, &EncodeLimits::default()).expect("encodes");
        parse(&der, Limits::default())
            .expect("parses")
            .to_node()
            .expect("one root")
    }

    #[test]
    fn conforming_certificates_have_no_label_and_read_back_the_same() {
        let pool = KeyPool::new(1);
        for seed in 0..200 {
            let (mut tc, parts) = conforming(&pool, seed);
            let (certificate, _) = sign_parts_node(&mut tc, &pool, KIND, &parts).expect("signs");
            assert!(collect_labels(&certificate).is_empty(), "seed {seed}");
            assert!(check_certificate(&certificate).is_empty(), "seed {seed}");
            assert!(
                check_certificate(&read_back(&certificate)).is_empty(),
                "seed {seed}"
            );
        }
    }

    #[test]
    fn check_finds_each_checked_rule_in_the_tree_and_in_the_bytes_read_back() {
        let pool = KeyPool::new(1);
        let mut checked = BTreeSet::new();
        for entry in catalog() {
            if !CHECKED.contains(&entry.label.id) {
                continue;
            }
            let mut found = false;
            for seed in 0..20 {
                let (mut tc, parts) = conforming(&pool, seed);
                let Ok(certificate) = entry.build(&mut tc, &pool, KIND, parts) else {
                    continue;
                };
                found = true;
                let claimed: BTreeSet<&str> = collect_labels(&certificate)
                    .iter()
                    .map(|(_, l)| l.id)
                    .filter(|id| CHECKED.contains(id))
                    .collect();
                // The labels on the tree and what the structure says agree.
                assert_eq!(ids(&check_certificate(&certificate)), claimed, "{seed}");
                assert!(claimed.contains(entry.label.id), "{}", entry.label.id);
                // The reader's tree has no labels, and check needs none.
                let read = check_certificate(&read_back(&certificate));
                assert_eq!(ids(&read), claimed, "{} seed {seed}", entry.label.id);
            }
            assert!(found, "{} never built", entry.label.id);
            checked.insert(entry.label.id);
        }
        // Every id of CHECKED is a catalog label that was exercised.
        assert_eq!(checked, CHECKED.iter().copied().collect());
    }

    #[test]
    fn a_self_issued_certificate_may_omit_the_aki_and_a_missing_one_is_found_otherwise() {
        let pool = KeyPool::new(1);
        let (mut tc, mut parts) = conforming(&pool, 3);
        parts.tbs.issuer = parts.tbs.subject.clone();
        parts.tbs.extensions.retain(|e| {
            crate::pki::tbs_view::extension_flags(e, crate::pki::oid::AUTHORITY_KEY_IDENTIFIER)
                .is_none()
        });
        let (certificate, _) = sign_parts_node(&mut tc, &pool, KIND, &parts).expect("signs");
        assert!(check_certificate(&certificate).is_empty());
        parts.tbs.issuer = crate::pki::Name::default().to_node();
        let (certificate, _) = sign_parts_node(&mut tc, &pool, KIND, &parts).expect("signs");
        assert!(ids(&check_certificate(&certificate)).contains("pki.aki.missing"));
    }

    /// A self-issued certificate with `extensions`, as the reader would
    /// see it: encoded, then parsed.
    fn self_issued(pool: &KeyPool, extensions: Vec<Node>) -> Node {
        use crate::asn1::integer_u64;
        use crate::pki::{Attribute, Name, Rdn, Signer, Tbs, Time, Validity, assemble, oid};
        let signer = pool.signer(KIND, 0).expect("a key");
        let name = Name(vec![Rdn::single(Attribute::new(oid::COMMON_NAME, "ca"))]).to_node();
        let time = |year| {
            Time::new(crate::asn1::CivilTime {
                year,
                month: 1,
                day: 1,
                hour: 0,
                minute: 0,
                second: 0,
                nanos: 0,
            })
            .expect("a time")
        };
        let validity = Validity {
            not_before: time(2020),
            not_after: time(2030),
        };
        let mut tbs = Tbs::new(
            signer.signature_algorithm(),
            integer_u64(1),
            name.clone(),
            validity.to_node(),
            name,
            signer.subject_public_key_info(),
        );
        tbs.extensions = extensions;
        let index = tbs.signature_index();
        let certificate = assemble(tbs.to_node(), index, signer).expect("signs");
        read_back(&certificate)
    }

    fn ca_extensions(pool: &KeyPool) -> Vec<Extension> {
        use crate::pki::{BasicConstraints, KeyUsage, Signer, SubjectKeyIdentifier, oid};
        let signer = pool.signer(KIND, 0).expect("a key");
        let ski = SubjectKeyIdentifier::from_spki(&signer.subject_public_key_info());
        let usage = KeyUsage::KEY_CERT_SIGN;
        let mut extensions = vec![
            BasicConstraints::ca(Some(0)).to_extension(),
            usage.to_extension(),
        ];
        extensions.extend(ski.map(|ski| ski.to_extension()));
        assert_eq!(extensions[0].oid, oid::BASIC_CONSTRAINTS);
        extensions
    }

    fn nodes(extensions: &[Extension]) -> Vec<Node> {
        extensions
            .iter()
            .map(|e| e.to_node().expect("encodes"))
            .collect()
    }

    #[test]
    fn a_conforming_ca_with_every_extension_in_its_usual_form_has_no_label() {
        let pool = KeyPool::new(1);
        let list = ca_extensions(&pool);
        let cert = self_issued(&pool, nodes(&list));
        assert!(check_certificate(&cert).is_empty());
    }

    #[test]
    fn a_ber_true_for_critical_is_critical() {
        // `01 01 01` is TRUE in BER; only `ff` was taken for it.
        let pool = KeyPool::new(1);
        let list = ca_extensions(&pool);
        let mut extensions = nodes(&list);
        let Body::Constructed(parts) = &mut extensions[0].body else {
            panic!("a SEQUENCE");
        };
        parts[1].body = Body::Primitive(vec![0x01]);
        let cert = self_issued(&pool, extensions);
        assert!(
            check_certificate(&cert).is_empty(),
            "{:?}",
            ids(&check_certificate(&cert))
        );
    }

    #[test]
    fn a_constructed_key_usage_is_read_through_its_segments() {
        use crate::pki::oid;
        // keyCertSign (bit 5) in the first segment, a second segment with
        // seven unused bits, as `23 80 ... 00 00`.
        let pool = KeyPool::new(1);
        let mut list = ca_extensions(&pool);
        let value = vec![
            0x23, 0x80, 0x03, 0x02, 0x00, 0x04, 0x03, 0x02, 0x07, 0x00, 0x00, 0x00,
        ];
        list[1] = Extension::raw(oid::KEY_USAGE, true, value);
        let cert = self_issued(&pool, nodes(&list));
        assert!(
            check_certificate(&cert).is_empty(),
            "{:?}",
            ids(&check_certificate(&cert))
        );
    }

    #[test]
    fn a_constructed_extn_value_is_read_through_its_segments() {
        use crate::asn1::{Class, Tag, octet_string};
        use crate::pki::{BasicConstraints, oid};
        let pool = KeyPool::new(1);
        let list = ca_extensions(&pool);
        let mut extensions = nodes(&list);
        let value = encode(
            &BasicConstraints::ca(Some(0)).value(),
            &EncodeLimits::default(),
        )
        .expect("encodes");
        let (first, second) = value.split_at(2);
        let constructed = Node::new(
            Tag {
                class: Class::Universal,
                constructed: true,
                number: 4,
            },
            Body::Constructed(vec![octet_string(first), octet_string(second)]),
        );
        let extension = crate::asn1::sequence(vec![
            crate::asn1::oid(oid::BASIC_CONSTRAINTS),
            crate::asn1::boolean(true),
            constructed,
        ]);
        extensions[0] = extension;
        let cert = self_issued(&pool, extensions);
        assert!(
            check_certificate(&cert).is_empty(),
            "{:?}",
            ids(&check_certificate(&cert))
        );
    }

    #[test]
    fn the_unused_bits_of_a_key_usage_are_not_bits() {
        use crate::pki::oid;
        // `03 02 07 84` has digitalSignature only: the bit `04` of the
        // octet is one of the seven unused bits, not keyCertSign.
        let pool = KeyPool::new(1);
        let list = ca_extensions(&pool);
        let mut extensions = nodes(&list);
        extensions.remove(0);
        extensions[0] = Extension::raw(oid::KEY_USAGE, true, vec![0x03, 0x02, 0x07, 0x84])
            .to_node()
            .expect("encodes");
        let cert = self_issued(&pool, extensions);
        assert!(
            check_certificate(&cert).is_empty(),
            "{:?}",
            ids(&check_certificate(&cert))
        );
    }

    #[test]
    fn a_value_that_cannot_be_decoded_decides_no_rule() {
        use crate::pki::oid;
        let pool = KeyPool::new(1);
        // A keyUsage with keyCertSign and a basicConstraints that is not a
        // SEQUENCE: whether the certificate is a CA is not known.
        let mut list = ca_extensions(&pool);
        list[0] = Extension::raw(oid::BASIC_CONSTRAINTS, true, vec![0x02, 0x01, 0x01]);
        let cert = self_issued(&pool, nodes(&list));
        assert!(
            check_certificate(&cert).is_empty(),
            "{:?}",
            ids(&check_certificate(&cert))
        );
        // A path length and a keyUsage that is not a BIT STRING.
        let mut list = ca_extensions(&pool);
        list[1] = Extension::raw(oid::KEY_USAGE, true, vec![0x04, 0x01, 0x00]);
        let cert = self_issued(&pool, nodes(&list));
        assert!(
            check_certificate(&cert).is_empty(),
            "{:?}",
            ids(&check_certificate(&cert))
        );
        // A nameConstraints in a certificate whose basicConstraints cannot
        // be decoded.
        let mut list = ca_extensions(&pool);
        list[0] = Extension::raw(oid::BASIC_CONSTRAINTS, true, vec![0x02, 0x01, 0x01]);
        list.push(Extension::raw(
            oid::NAME_CONSTRAINTS,
            true,
            vec![0x30, 0x00],
        ));
        let cert = self_issued(&pool, nodes(&list));
        assert!(
            check_certificate(&cert).is_empty(),
            "{:?}",
            ids(&check_certificate(&cert))
        );
    }

    #[test]
    fn the_order_of_the_rules_does_not_change_the_labels() {
        let pool = KeyPool::new(1);
        let (mut tc, mut parts) = conforming(&pool, 3);
        parts.tbs.issuer = parts.tbs.subject.clone();
        parts.tbs.extensions.retain(|e| {
            crate::pki::tbs_view::extension_flags(e, crate::pki::oid::AUTHORITY_KEY_IDENTIFIER)
                .is_none()
        });
        let (certificate, _) = sign_parts_node(&mut tc, &pool, KIND, &parts).expect("signs");
        let Body::Constructed(fields) = &certificate.body else {
            panic!("a certificate is a SEQUENCE");
        };
        let mut tbs = fields.first().expect("a TBSCertificate").clone();
        strip_labels(&mut tbs);
        let labels = |self_signed: bool, rules: &[Rule]| {
            let mut tbs = tbs.clone();
            apply_rules(&mut tbs, self_signed, rules);
            ids(&collect_labels(&tbs)
                .into_iter()
                .map(|(_, l)| l)
                .collect::<Vec<_>>())
        };
        let reversed: Vec<Rule> = RULES.iter().rev().copied().collect();
        for self_signed in [false, true] {
            assert_eq!(
                labels(self_signed, RULES),
                labels(self_signed, &reversed),
                "self-signed {self_signed}"
            );
            assert_eq!(
                labels(self_signed, RULES).contains("pki.aki.missing"),
                !self_signed
            );
        }
    }

    #[test]
    fn the_name_of_the_subject_with_another_key_is_not_self_signed() {
        use crate::pki::Signer;
        let pool = KeyPool::new(1);
        let signed = |parts: &CertParts, tc: &mut TestCase| {
            let (certificate, _) = sign_parts_node(tc, &pool, KIND, parts).expect("signs");
            ids(&collect_labels(&certificate)
                .into_iter()
                .map(|(_, l)| l)
                .collect::<Vec<_>>())
        };
        let (mut tc, mut parts) = (3..)
            .map(|seed| conforming(&pool, seed))
            .find(|(_, parts)| parts.issuer_spki != parts.tbs.spki)
            .expect("a pair of keys that differ");
        parts.tbs.issuer = parts.tbs.subject.clone();
        parts.tbs.extensions.retain(|e| {
            crate::pki::tbs_view::extension_flags(e, crate::pki::oid::AUTHORITY_KEY_IDENTIFIER)
                .is_none()
        });
        // The names are equal and the keys differ: another key signed it.
        assert!(signed(&parts, &mut tc).contains("pki.aki.missing"));
        // Signed with the key of the subject, it is self-signed.
        parts.issuer_index = parts.subject_index;
        parts.issuer_spki = parts.tbs.spki.clone();
        parts.tbs.signature = pool
            .signer(KIND, parts.issuer_index)
            .expect("a key")
            .signature_algorithm();
        assert!(!signed(&parts, &mut tc).contains("pki.aki.missing"));
    }

    #[test]
    fn check_ignores_what_it_does_not_decide() {
        // The labels of one value are not rules of the certificate.
        let pool = KeyPool::new(1);
        for entry in catalog() {
            if CHECKED.contains(&entry.label.id) || entry.label.id.starts_with("pki.signature.") {
                continue;
            }
            let (mut tc, parts) = conforming(&pool, 5);
            let Ok(certificate) = entry.build(&mut tc, &pool, KIND, parts) else {
                continue;
            };
            let found = check_certificate(&certificate);
            assert!(
                !ids(&found).contains(entry.label.id),
                "{} is claimed to be unchecked",
                entry.label.id
            );
        }
        assert!(check_certificate(&crate::asn1::sequence(Vec::new())).is_empty());
    }
}
