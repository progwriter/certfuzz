// SPDX-License-Identifier: Apache-2.0
//! The webpki adapter against certificates made by certfuzz's `pki`:
//! conforming ones (`Rfc5280` with `Violations::Never`) per key kind, then
//! the rejects the adapter classifies.

mod behaviours;
mod common;

use crate::common::{
    POOL_SEED, caps, conforming, kinds, parse as run_parse, readable, run, seeds, unreadable,
};
use certfuzz::asn1::{
    Body, Class, EncodeLimits, Limits, Node, Parsed, ParsedNode, Path, Tag, encode, node_at_mut,
    parse,
};
use certfuzz::engine::Rng;
use certfuzz::pki::{
    CertificatePolicies, Curve, Extension, InhibitAnyPolicy, KeyKind, KeyPool, PolicyConstraints,
    PolicyInformation, PolicyMapping, PolicyMappings, oid,
};
use certfuzz_adapter::{Adapter, Feature, Field, Op, RejectClass, Request, Response, Verdict};
use certfuzz_adapter_webpki::WebpkiAdapter;

/// What the reader of `certfuzz::asn1` makes of the declared fields.
#[derive(Debug, PartialEq)]
struct Expected {
    serial: Vec<u8>,
    issuer: Vec<u8>,
    subject: Vec<u8>,
    spki: Vec<u8>,
}

fn is(node: &ParsedNode, class: Class, number: u32) -> bool {
    node.tag.class == class && node.tag.number == number
}

fn expected(der: &[u8]) -> Expected {
    let parsed: Parsed<'_> = parse(der, Limits::default()).expect("parses");
    let node = |i: usize| parsed.node(i).expect("node");
    let kids = |n: &ParsedNode| parsed.children(n).to_vec();
    let cert = node(parsed.roots()[0]);
    let tbs = node(kids(cert)[0]);
    let mut fields = kids(tbs).into_iter().map(node).peekable();
    if fields
        .peek()
        .is_some_and(|n| is(n, Class::ContextSpecific, 0))
    {
        fields.next();
    }
    let serial = fields.next().expect("serial");
    fields.next().expect("signature");
    let issuer = fields.next().expect("issuer");
    fields.next().expect("validity");
    let subject = fields.next().expect("subject");
    let spki = fields.next().expect("spki");
    Expected {
        serial: parsed.bytes(&serial.contents).to_vec(),
        issuer: parsed.tlv_bytes(issuer).to_vec(),
        subject: parsed.tlv_bytes(subject).to_vec(),
        spki: parsed.tlv_bytes(spki).to_vec(),
    }
}

#[test]
fn declaration_is_valid_and_has_parse_and_path_only() {
    let c = caps();
    assert_eq!(c.validate(), Ok(()));
    assert_eq!(
        c.ops.iter().copied().collect::<Vec<_>>(),
        [Op::Parse, Op::Path]
    );
    assert!(c.sig_algs.keys().all(|(op, _)| *op == Op::Path));
    assert_eq!(
        c.features.iter().copied().collect::<Vec<_>>(),
        [
            Feature::RejectsTrailingData,
            Feature::PeerNameDns,
            Feature::PeerNameIp,
            Feature::PurposeCheck,
            Feature::NameConstraintsDns,
            Feature::NameConstraintsIp,
            Feature::AnchorOfferedAsIntermediate,
            Feature::CaCertAsAnchor,
            Feature::BacktrackingPathBuilder,
            Feature::ReportsChain,
        ]
    );
}

#[test]
fn declared_fields_are_exactly_the_reported_ones() {
    let c = caps();
    let declared = [Field::Serial, Field::Issuer, Field::Subject, Field::Spki];
    for field in declared {
        assert!(c.reports(field), "{field:?}");
    }
    assert_eq!(c.fields.len(), declared.len());
}

/// webpki reads no key material at parse time, so every key kind parses,
/// including the ones it cannot verify (DSA, small RSA). The conforming
/// forms webpki cannot read ([`unreadable`]) are skipped, and must stay a
/// small share.
#[test]
fn parse_accepts_conforming_certificates_of_every_key_kind() {
    let pool = KeyPool::new(POOL_SEED);
    let (mut cases, mut skipped) = (0, 0);
    for kind in kinds() {
        for seed in 0..seeds(kind) {
            let (case, _) = conforming(&pool, kind, seed);
            let at = format!("{kind:?} seed {seed}");
            cases += 1;
            if !unreadable(&case.der).is_empty() {
                skipped += 1;
                continue;
            }
            let Verdict::Accept(Response::Parsed(view)) = run_parse(&case.der) else {
                panic!("{at}: not accepted: {:?}", run_parse(&case.der));
            };
            let want = expected(&case.der);
            assert_eq!(view.serial.as_deref(), Some(want.serial.as_slice()), "{at}");
            let issuer = view.issuer.as_ref().expect("issuer");
            let subject = view.subject.as_ref().expect("subject");
            assert_eq!(issuer.der, want.issuer, "{at}");
            assert_eq!(subject.der, want.subject, "{at}");
            assert_eq!(
                (issuer.provenance, subject.provenance),
                (
                    certfuzz_adapter::Provenance::Original,
                    certfuzz_adapter::Provenance::Original
                ),
                "{at}"
            );
            assert_eq!(view.spki.as_deref(), Some(want.spki.as_slice()), "{at}");
            // Undeclared fields stay None.
            assert!(view.validity.is_none() && view.extensions.is_none(), "{at}");
            assert!(
                view.basic_constraints.is_none() && view.key_usage.is_none(),
                "{at}"
            );
            assert!(
                view.ext_key_usage.is_none() && view.subject_alt_name.is_none(),
                "{at}"
            );
        }
    }
    assert!(
        skipped * 5 <= cases,
        "{skipped} of {cases} cases unreadable"
    );
}

/// The conforming forms [`unreadable`] skips elsewhere: webpki rejects
/// them, which a differential reports as an unlabeled split.
#[test]
fn conforming_forms_webpki_cannot_read_are_rejected() {
    let pool = KeyPool::new(POOL_SEED);
    let forms = [
        (
            "certificatePolicies",
            CertificatePolicies {
                policies: vec![PolicyInformation::new(oid::ANY_POLICY)],
            }
            .to_extension(),
        ),
        (
            "policyMappings",
            PolicyMappings {
                mappings: vec![PolicyMapping {
                    issuer_domain_policy: vec![1, 3, 6, 1, 4, 1, 32473, 2, 1],
                    subject_domain_policy: vec![1, 3, 6, 1, 4, 1, 32473, 2, 2],
                }],
            }
            .to_extension(),
        ),
        (
            "policyConstraints",
            PolicyConstraints {
                require_explicit_policy: Some(0),
                inhibit_policy_mapping: None,
            }
            .to_extension(),
        ),
        ("inhibitAnyPolicy", InhibitAnyPolicy(0).to_extension()),
    ];
    let base = (1..=200)
        .map(|seed| conforming(&pool, KeyKind::Ed25519, seed).0)
        .find(|case| unreadable(&case.der).is_empty() && has_extensions(&case.der))
        .expect("no readable case with extensions in seeds 1 to 200");
    for (form, extension) in forms {
        let case = (0..=200)
            .map(|seed| conforming(&pool, KeyKind::Ed25519, seed).0)
            .find(|case| unreadable(&case.der).contains(&form))
            .unwrap_or_else(|| panic!("no conforming case with a critical {form} in 201 seeds"));
        assert!(case.labels.is_empty(), "{form}");
        assert!(
            matches!(run_parse(&case.der), Verdict::Reject(_)),
            "a critical {form} accepted"
        );
        // Alone, the critical form is the reason for the rejection; not
        // critical, it is read.
        for critical in [true, false] {
            let der = with_extension(
                &base.der,
                &Extension {
                    critical,
                    ..extension.clone()
                },
            );
            if !critical {
                assert!(unreadable(&der).is_empty(), "{form}");
                assert!(matches!(run_parse(&der), Verdict::Accept(_)), "{form}");
                continue;
            }
            assert_eq!(unreadable(&der), [form]);
            let Verdict::Reject(reject) = run_parse(&der) else {
                panic!("a critical {form} accepted");
            };
            assert_eq!(reject.class, RejectClass::Policy, "{form}");
            assert_eq!(reject.detail, "UnsupportedCriticalExtension", "{form}");
        }
    }
    // The generator draws such a case about one time in thirteen (7.8% of
    // 2000 Ed25519 seeds); more than one in five means the predicate
    // matches what webpki can read.
    let unread = (0..300)
        .filter(|&seed| !unreadable(&conforming(&pool, KeyKind::Ed25519, seed).0.der).is_empty())
        .count();
    assert!(unread * 5 <= 300, "{unread} of 300 cases unreadable");
    // The non-critical certificatePolicies of a conforming case is read.
    let case = (0..=200)
        .map(|seed| conforming(&pool, KeyKind::Ed25519, seed).0)
        .find(|case| {
            let policies = [0x06, 0x03, 0x55, 0x1d, 0x20, 0x04];
            case.der.windows(policies.len()).any(|w| w == policies)
        })
        .expect("a non-critical certificatePolicies in 201 seeds");
    assert!(unreadable(&case.der).is_empty());
    assert!(matches!(run_parse(&case.der), Verdict::Accept(_)));
}

/// Whether the certificate `der` has an extensions field.
fn has_extensions(der: &[u8]) -> bool {
    let tree = parse(der, Limits::default())
        .expect("parses")
        .to_node()
        .expect("one root");
    matches!(&tree.body, Body::Constructed(c) if matches!(&c[0].body, Body::Constructed(tbs) if tbs.len() == 8))
}

/// The certificate `der` with `extension` appended to its extensions; the
/// signature is not recomputed, which the parse does not check.
fn with_extension(der: &[u8], extension: &Extension) -> Vec<u8> {
    let mut tree = parse(der, Limits::default())
        .expect("parses")
        .to_node()
        .expect("one root");
    let list = node_at_mut(&mut tree, &Path(vec![0, 7, 0])).expect("extensions");
    let Body::Constructed(extensions) = &mut list.body else {
        panic!("extensions");
    };
    extensions.push(extension.to_node().expect("encodes"));
    encode(&tree, &EncodeLimits::default()).expect("encodes")
}

/// An Ed25519 certificate re-encoded after `edit` changed its tree.
fn edited(edit: impl FnOnce(&mut Node)) -> Vec<u8> {
    let pool = KeyPool::new(POOL_SEED);
    let (case, _) = readable(&pool, KeyKind::Ed25519, 1);
    let mut tree = parse(&case.der, Limits::default())
        .expect("parses")
        .to_node()
        .expect("one root");
    edit(&mut tree);
    encode(&tree, &EncodeLimits::default()).expect("encodes")
}

fn reject_of(der: &[u8]) -> certfuzz_adapter::Reject {
    match run_parse(der) {
        Verdict::Reject(reject) => reject,
        other => panic!("not rejected: {other:?}"),
    }
}

#[test]
fn v1_certificate_is_rejected_as_policy() {
    let der = edited(|cert| {
        let Body::Constructed(tbs) = &mut node_at_mut(cert, &Path(vec![0])).expect("tbs").body
        else {
            panic!("tbs");
        };
        tbs.remove(0);
    });
    let reject = reject_of(&der);
    assert_eq!(reject.class, RejectClass::Policy);
    assert_eq!(reject.detail, "UnsupportedCertVersion");
}

#[test]
fn explicit_non_v3_version_is_rejected_as_policy() {
    // [0] { INTEGER 1 }: v2.
    let der = edited(|cert| {
        let version = node_at_mut(cert, &Path(vec![0, 0, 0])).expect("version");
        version.body = Body::Primitive(vec![1]);
    });
    let reject = reject_of(&der);
    assert_eq!(reject.class, RejectClass::Policy);
    assert_eq!(reject.detail, "UnsupportedCertVersion");
}

fn with_unique_id(number: u32) -> Vec<u8> {
    edited(|cert| {
        let Body::Constructed(tbs) = &mut node_at_mut(cert, &Path(vec![0])).expect("tbs").body
        else {
            panic!("tbs");
        };
        // After the SPKI (index 6) and before the extensions.
        let id = Node::new(
            Tag {
                class: Class::ContextSpecific,
                constructed: false,
                number,
            },
            Body::Primitive(vec![0, 0xaa]),
        );
        tbs.insert(7, id);
    })
}

#[test]
fn unique_ids_are_rejected_as_policy() {
    for number in [1, 2] {
        let reject = reject_of(&with_unique_id(number));
        assert_eq!(reject.class, RejectClass::Policy, "[{number}]");
        assert!(
            reject
                .detail
                .starts_with("TrailingData(CertificateExtensions)")
                && reject.detail.contains("unique ID"),
            "{}",
            reject.detail
        );
    }
}

#[test]
fn a_stray_element_after_the_spki_is_structure_not_policy() {
    let der = edited(|cert| {
        let Body::Constructed(tbs) = &mut node_at_mut(cert, &Path(vec![0])).expect("tbs").body
        else {
            panic!("tbs");
        };
        tbs.insert(
            7,
            Node::new(
                Tag {
                    class: Class::ContextSpecific,
                    constructed: false,
                    number: 5,
                },
                Body::Primitive(vec![1]),
            ),
        );
    });
    let reject = reject_of(&der);
    assert_eq!(reject.class, RejectClass::Structure);
    assert_eq!(reject.detail, "TrailingData(CertificateExtensions)");
}

#[test]
fn signature_algorithm_mismatch_is_an_algorithm_reject() {
    let der = edited(|cert| {
        let outer = node_at_mut(cert, &Path(vec![1])).expect("algorithm");
        let Body::Constructed(parts) = &mut outer.body else {
            panic!("algorithm");
        };
        // Ed448 instead of Ed25519: 1.3.101.113.
        parts[0].body = Body::Primitive(vec![0x2b, 0x65, 0x71]);
    });
    let reject = reject_of(&der);
    assert_eq!(reject.class, RejectClass::Algorithm);
    assert_eq!(reject.detail, "SignatureAlgorithmMismatch");
}

#[test]
fn unknown_critical_extension_is_a_policy_reject() {
    let der = edited(|cert| {
        let list = node_at_mut(cert, &Path(vec![0, 7, 0])).expect("extensions");
        let Body::Constructed(exts) = &mut list.body else {
            panic!("extensions");
        };
        // 1.3.6.1.4.1.32473.1, critical, empty SEQUENCE.
        let oid = Node::new(
            universal(6),
            Body::Primitive(vec![0x2b, 6, 1, 4, 1, 0x81, 0xfd, 0x59, 1]),
        );
        let critical = Node::new(universal(1), Body::Primitive(vec![0xff]));
        let value = Node::new(universal(4), Body::Primitive(vec![0x30, 0]));
        exts.push(Node::new(
            Tag {
                class: Class::Universal,
                constructed: true,
                number: 16,
            },
            Body::Constructed(vec![oid, critical, value]),
        ));
    });
    let reject = reject_of(&der);
    assert_eq!(reject.class, RejectClass::Policy);
    assert_eq!(reject.detail, "UnsupportedCriticalExtension");
}

fn universal(number: u32) -> Tag {
    Tag {
        class: Class::Universal,
        constructed: false,
        number,
    }
}

#[test]
fn trailing_data_is_rejected_as_encoding() {
    let pool = KeyPool::new(POOL_SEED);
    let (case, _) = readable(&pool, KeyKind::Ed25519, 1);
    let mut der = case.der.clone();
    assert!(matches!(run_parse(&der), Verdict::Accept(_)));
    der.push(0);
    let reject = reject_of(&der);
    assert_eq!(reject.class, RejectClass::Encoding);
    assert_eq!(reject.detail, "TrailingData(Certificate)");
}

#[test]
fn garbage_is_rejected_with_a_class_and_detail() {
    for der in [
        &b""[..],
        &[0x30],
        &[0x30, 0x03, 0x01, 0x01, 0xff],
        &[0xff; 40],
    ] {
        let reject = reject_of(der);
        assert!(!reject.detail.is_empty());
    }
}

#[test]
fn verify_is_unsupported() {
    let verdict = run(Request::Verify {
        cert: &[],
        issuer_spki: &[],
    });
    assert!(matches!(verdict, Verdict::Unsupported(c) if c.op == Op::Verify));
}

#[test]
fn mutated_certificates_never_panic() {
    let pool = KeyPool::new(POOL_SEED);
    let (case, _) = readable(&pool, KeyKind::Ecdsa(Curve::P256), 7);
    let mut rng = Rng::new(0x5eed);
    let mut accepted = 0;
    let mut target = WebpkiAdapter;
    for _ in 0..8000 {
        let mut der = case.der.clone();
        for _ in 0..=rng.next_u64() % 4 {
            let at = usize::try_from(rng.next_u64() % der.len() as u64).expect("fits");
            match rng.next_u64() % 4 {
                0 => der[at] ^= 1 << (rng.next_u64() % 8),
                1 => der[at] = rng.next_u64().to_le_bytes()[0],
                2 => {
                    der.remove(at);
                }
                _ => der.insert(at, rng.next_u64().to_le_bytes()[0]),
            }
        }
        if rng.next_u64().is_multiple_of(8) {
            der.truncate(usize::try_from(rng.next_u64() % der.len() as u64).expect("fits"));
        }
        let mut out = Vec::new();
        target.run(&[Request::Parse { der: &der }], &mut out);
        assert_eq!(out.len(), 1);
        if let Verdict::Accept(Response::Parsed(view)) = &out[0] {
            // An accepted mutant still reports a view of its own bytes.
            assert_eq!(
                view.serial.as_deref(),
                Some(expected(&der).serial.as_slice())
            );
            accepted += 1;
        }
    }
    eprintln!("accepted {accepted} of 8000 mutated requests");
}
