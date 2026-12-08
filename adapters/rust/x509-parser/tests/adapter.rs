// SPDX-License-Identifier: Apache-2.0
//! The x509-parser adapter against certificates made by certfuzz's `pki`:
//! conforming ones (`Rfc5280` with `Violations::Never`) per key kind, signed
//! with every algorithm the adapter declares.

use certfuzz::asn1::{
    Body, Class, EncodeLimits, Limits, Node, Parsed, ParsedNode, Path, Tag, encode, node_at_mut,
    parse,
};
use certfuzz::diff::ADAPTER_DETAIL_PREFIX;
use certfuzz::engine::{Budget, Choice, Generator, Rng, TestCase};
use certfuzz::pki::generate::tbs_parts;
use certfuzz::pki::{
    Case, Curve, Hash, KeyKind, KeyPool, KeySigner, Level, Profile, Rfc5280, SignatureAlgorithm,
    Signer, Violations, assemble, key_indices,
};
use certfuzz_adapter::{
    Adapter, Capabilities, Feature, Field, Op, RejectClass, Request, Response, SigAlg, Verdict,
};
use certfuzz_adapter_x509_parser::X509ParserAdapter;

const POOL_SEED: u64 = 1;

fn run(request: Request<'_>) -> Verdict {
    let mut out = Vec::new();
    X509ParserAdapter.run(&[request], &mut out);
    assert_eq!(out.len(), 1);
    out.remove(0)
}

fn caps() -> Capabilities {
    X509ParserAdapter.handshake().capabilities
}

fn spki_of(signer: &KeySigner) -> Vec<u8> {
    encode(&signer.subject_public_key_info(), &EncodeLimits::default()).expect("encodes")
}

fn conforming(pool: &KeyPool, kind: KeyKind, seed: u64) -> (Case, Vec<u8>) {
    let profile = Rfc5280::new(kind).with_violations(Violations::Never);
    let case = profile
        .generate(&mut TestCase::random(seed, Budget::default()), pool)
        .expect("generates");
    // The first choice of the profile is the issuer's key index.
    let Some(Choice::Integer(index)) = case.choices.first() else {
        panic!("no issuer index");
    };
    let issuer = pool
        .signer(kind, u8::try_from(*index).expect("an index"))
        .expect("a key");
    let spki = spki_of(issuer);
    (case, spki)
}

/// The key kinds to parse, one of each family and size the pool holds.
fn kinds() -> Vec<KeyKind> {
    vec![
        KeyKind::Ed25519,
        KeyKind::Ecdsa(Curve::P256),
        KeyKind::Ecdsa(Curve::P384),
        KeyKind::Ecdsa(Curve::P521),
        KeyKind::Rsa(1024),
        KeyKind::Rsa(2048),
        KeyKind::Rsa(3072),
        KeyKind::Rsa(4096),
        KeyKind::RsaExponent3(1024),
        KeyKind::RsaExponent3(2048),
        KeyKind::MlDsa(Level::L44),
        KeyKind::MlDsa(Level::L65),
        KeyKind::MlDsa(Level::L87),
        KeyKind::Dsa,
    ]
}

fn seeds(kind: KeyKind) -> u64 {
    match kind {
        KeyKind::Rsa(_) | KeyKind::RsaExponent3(_) | KeyKind::MlDsa(_) | KeyKind::Dsa => 5,
        _ => 20,
    }
}

/// What the reader of `certfuzz::asn1` makes of a certificate.
#[derive(Debug, PartialEq)]
struct Expected {
    serial: Vec<u8>,
    issuer: Vec<u8>,
    subject: Vec<u8>,
    not_before: i64,
    not_after: i64,
    spki: Vec<u8>,
    extensions: Vec<(Vec<u8>, bool, Vec<u8>)>,
}

fn is(node: &ParsedNode, class: Class, number: u32) -> bool {
    node.tag.class == class && node.tag.number == number
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// UTCTime `YYMMDDHHMMSSZ` or GeneralizedTime `YYYYMMDDHHMMSSZ` to seconds.
fn unix(text: &[u8]) -> i64 {
    let s = std::str::from_utf8(text).expect("ascii");
    let (year, rest) = if s.len() == 13 {
        let yy: i64 = s[..2].parse().expect("digits");
        (if yy < 50 { 2000 + yy } else { 1900 + yy }, &s[2..])
    } else {
        (s[..4].parse().expect("digits"), &s[4..])
    };
    let n = |i: usize| -> i64 { rest[i..i + 2].parse().expect("digits") };
    days_from_civil(year, n(0), n(2)) * 86_400 + n(4) * 3600 + n(6) * 60 + n(8)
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
    let validity = fields.next().expect("validity");
    let subject = fields.next().expect("subject");
    let spki = fields.next().expect("spki");
    let times: Vec<i64> = kids(validity)
        .into_iter()
        .map(|i| unix(parsed.bytes(&node(i).contents)))
        .collect();
    let mut extensions = Vec::new();
    for field in fields.filter(|n| is(n, Class::ContextSpecific, 3)) {
        for list in kids(field) {
            for ext in kids(node(list)) {
                let parts: Vec<&ParsedNode> = kids(node(ext)).into_iter().map(node).collect();
                let critical = parts.len() == 3 && parsed.bytes(&parts[1].contents) == [0xff];
                extensions.push((
                    parsed.bytes(&parts[0].contents).to_vec(),
                    critical,
                    parsed.bytes(&parts[parts.len() - 1].contents).to_vec(),
                ));
            }
        }
    }
    Expected {
        serial: parsed.bytes(&serial.contents).to_vec(),
        issuer: parsed.tlv_bytes(issuer).to_vec(),
        subject: parsed.tlv_bytes(subject).to_vec(),
        not_before: times[0],
        not_after: times[1],
        spki: parsed.tlv_bytes(spki).to_vec(),
        extensions,
    }
}

#[test]
fn declaration_is_valid() {
    assert_eq!(caps().validate(), Ok(()));
}

#[test]
fn parse_accepts_conforming_certificates_and_reports_the_readers_view() {
    let pool = KeyPool::new(POOL_SEED);
    for kind in kinds() {
        for seed in 0..seeds(kind) {
            let (case, _) = conforming(&pool, kind, seed);
            let at = format!("{kind:?} seed {seed}");
            let Verdict::Accept(Response::Parsed(view)) = run(Request::Parse { der: &case.der })
            else {
                panic!("{at}: not accepted");
            };
            let want = expected(&case.der);
            assert_eq!(view.serial.as_deref(), Some(want.serial.as_slice()), "{at}");
            let issuer = view.issuer.as_ref().expect("issuer");
            let subject = view.subject.as_ref().expect("subject");
            assert_eq!(issuer.der, want.issuer, "{at}");
            assert_eq!(subject.der, want.subject, "{at}");
            let validity = view.validity.as_ref().expect("validity");
            assert_eq!(validity.not_before.unix, want.not_before, "{at}");
            assert_eq!(validity.not_after.unix, want.not_after, "{at}");
            assert_eq!(view.spki.as_deref(), Some(want.spki.as_slice()), "{at}");
            let got: Vec<_> = view
                .extensions
                .as_ref()
                .expect("extensions")
                .iter()
                .map(|e| (e.oid.clone(), e.critical, e.value.clone()))
                .collect();
            assert_eq!(got, want.extensions, "{at}");
            // Undeclared fields stay None.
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
}

#[test]
fn declared_fields_are_exactly_the_reported_ones() {
    let c = caps();
    let declared = [
        Field::Serial,
        Field::Issuer,
        Field::Subject,
        Field::Validity,
        Field::Spki,
        Field::Extensions,
    ];
    for field in declared {
        assert!(c.reports(field), "{field:?}");
    }
    assert_eq!(c.fields.len(), declared.len());
    assert!(c.has(Feature::RejectsTrailingData));
    assert!(c.has(Feature::PolicyExtensions));
}

/// A certificate of `kind`'s keys signed with `algorithm` instead of the
/// key's own, and the SPKI of the signing key.
fn signed(
    pool: &KeyPool,
    kind: KeyKind,
    algorithm: Option<SignatureAlgorithm>,
    seed: u64,
) -> (Vec<u8>, Vec<u8>) {
    let mut tc = TestCase::random(seed, Budget::default());
    let issuer_index = key_indices().draw(&mut tc).expect("an index");
    let mut parts = tbs_parts(pool, kind, (kind, issuer_index))
        .draw(&mut tc)
        .expect("parts");
    let mut signer = pool.signer(kind, issuer_index).expect("a key").clone();
    if let (KeySigner::Rsa(key), Some(algorithm)) = (&signer, algorithm) {
        signer = KeySigner::Rsa(Box::new(key.as_ref().clone().with_algorithm(algorithm)));
    }
    parts.tbs.signature = signer.signature_algorithm();
    let certificate =
        assemble(parts.tbs_node(), parts.tbs.signature_index(), &signer).expect("signs");
    let der = encode(&certificate, &EncodeLimits::default()).expect("encodes");
    (der, spki_of(&signer))
}

/// How each declared algorithm is produced, with the key sizes to try.
fn recipes() -> Vec<(SigAlg, Vec<KeyKind>, Option<SignatureAlgorithm>)> {
    let rsa = |sizes: &[u16]| sizes.iter().map(|&b| KeyKind::Rsa(b)).collect::<Vec<_>>();
    let pkcs1 = |h| Some(SignatureAlgorithm::RsaPkcs1(h));
    let pss = |h| Some(SignatureAlgorithm::RsaPss(h));
    vec![
        (SigAlg::RsaPkcs1Sha1, rsa(&[1024, 2048]), pkcs1(Hash::Sha1)),
        (
            SigAlg::RsaPkcs1Sha256,
            rsa(&[2048, 3072, 4096]),
            pkcs1(Hash::Sha256),
        ),
        (
            SigAlg::RsaPkcs1Sha384,
            rsa(&[2048, 4096]),
            pkcs1(Hash::Sha384),
        ),
        (
            SigAlg::RsaPkcs1Sha512,
            rsa(&[2048, 4096]),
            pkcs1(Hash::Sha512),
        ),
        (SigAlg::RsaPssSha256, rsa(&[2048, 3072]), pss(Hash::Sha256)),
        (SigAlg::RsaPssSha384, rsa(&[2048, 4096]), pss(Hash::Sha384)),
        (SigAlg::RsaPssSha512, rsa(&[2048, 4096]), pss(Hash::Sha512)),
        (
            SigAlg::EcdsaP256Sha256,
            vec![KeyKind::Ecdsa(Curve::P256)],
            None,
        ),
        (
            SigAlg::EcdsaP384Sha384,
            vec![KeyKind::Ecdsa(Curve::P384)],
            None,
        ),
        (SigAlg::Ed25519, vec![KeyKind::Ed25519], None),
    ]
}

#[test]
fn recipes_cover_exactly_the_declared_algorithms() {
    let c = caps();
    let mut covered: Vec<SigAlg> = recipes().iter().map(|r| r.0).collect();
    covered.sort();
    let mut declared: Vec<SigAlg> = c.sig_algs.keys().map(|k| k.1).collect();
    declared.sort();
    assert_eq!(covered, declared);
    assert!(c.sig_algs.keys().all(|k| k.0 == Op::Verify));
}

#[test]
fn verify_accepts_every_declared_algorithm_and_rejects_a_wrong_key() {
    let pool = KeyPool::new(POOL_SEED);
    let c = caps();
    for (alg, kinds, algorithm) in recipes() {
        for kind in kinds {
            let bits = match kind {
                KeyKind::Rsa(b) => u32::from(b),
                _ => 0,
            };
            assert!(c.supports(Op::Verify, alg, bits), "{alg:?} {kind:?}");
            let (der, spki) = signed(&pool, kind, algorithm, 3);
            let at = format!("{alg:?} {kind:?}");
            assert_eq!(
                run(Request::Verify {
                    cert: &der,
                    issuer_spki: &spki
                }),
                Verdict::Accept(Response::Verified),
                "{at}"
            );
            // Another key of the same kind.
            let other = (0..8u8)
                .map(|i| spki_of(pool.signer(kind, i).expect("a key")))
                .find(|s| *s != spki)
                .expect("a different key");
            let Verdict::Reject(reject) = run(Request::Verify {
                cert: &der,
                issuer_spki: &other,
            }) else {
                panic!("{at}: accepted under the wrong key");
            };
            assert_eq!(
                reject.class,
                RejectClass::Signature,
                "{at}: {}",
                reject.detail
            );
        }
    }
}

#[test]
fn key_size_bounds_match_ring() {
    let pool = KeyPool::new(POOL_SEED);
    let c = caps();
    // SHA-256 needs 2048 bits; ring rejects the same signature from a
    // 1024-bit key, and SHA-1 accepts it.
    assert!(!c.supports(Op::Verify, SigAlg::RsaPkcs1Sha256, 1024));
    let (der, spki) = signed(
        &pool,
        KeyKind::Rsa(1024),
        Some(SignatureAlgorithm::RsaPkcs1(Hash::Sha256)),
        3,
    );
    assert!(matches!(
        run(Request::Verify {
            cert: &der,
            issuer_spki: &spki
        }),
        Verdict::Reject(_)
    ));
    assert!(c.supports(Op::Verify, SigAlg::RsaPkcs1Sha1, 1024));
    assert!(!c.supports(Op::Verify, SigAlg::RsaPkcs1Sha1, 1023));
    assert!(!c.supports(Op::Verify, SigAlg::RsaPkcs1Sha256, 8193));
}

#[test]
fn undeclared_algorithms_are_excluded() {
    let c = caps();
    for alg in [
        SigAlg::EcdsaP521Sha512,
        SigAlg::MlDsa44,
        SigAlg::MlDsa65,
        SigAlg::MlDsa87,
        SigAlg::DsaSha256,
        SigAlg::RsaPssSha1,
    ] {
        for bits in [0, 1024, 2048, 4096] {
            assert!(!c.supports(Op::Verify, alg, bits), "{alg:?}");
        }
    }
}

/// The exclusions are real: x509-parser and ring cannot verify these.
#[test]
fn undeclared_algorithms_do_not_verify() {
    let pool = KeyPool::new(POOL_SEED);
    for kind in [
        KeyKind::Ecdsa(Curve::P521),
        KeyKind::MlDsa(Level::L44),
        KeyKind::Dsa,
    ] {
        let (der, spki) = signed(&pool, kind, None, 3);
        let Verdict::Reject(reject) = run(Request::Verify {
            cert: &der,
            issuer_spki: &spki,
        }) else {
            panic!("{kind:?} verified");
        };
        assert_eq!(
            reject.class,
            RejectClass::Algorithm,
            "{kind:?}: {}",
            reject.detail
        );
    }
    let (der, spki) = signed(
        &pool,
        KeyKind::Rsa(2048),
        Some(SignatureAlgorithm::RsaPss(Hash::Sha1)),
        3,
    );
    assert!(matches!(
        run(Request::Verify {
            cert: &der,
            issuer_spki: &spki
        }),
        Verdict::Reject(_)
    ));
}

#[test]
fn trailing_data_is_rejected_for_parse_and_verify() {
    let pool = KeyPool::new(POOL_SEED);
    let (case, spki) = conforming(&pool, KeyKind::Ed25519, 1);
    let mut der = case.der.clone();
    assert!(matches!(
        run(Request::Parse { der: &der }),
        Verdict::Accept(_)
    ));
    der.push(0);
    for verdict in [
        run(Request::Parse { der: &der }),
        run(Request::Verify {
            cert: &der,
            issuer_spki: &spki,
        }),
    ] {
        let Verdict::Reject(reject) = verdict else {
            panic!("accepted trailing data");
        };
        assert_eq!(reject.class, RejectClass::Encoding);
        assert!(reject.detail.contains("trailing"), "{}", reject.detail);
        // x509-parser hands the rest back; the adapter rejects it, so the
        // reject is the shim's (`TargetReport::adapter_reject`).
        assert!(
            reject.detail.starts_with(ADAPTER_DETAIL_PREFIX),
            "{}",
            reject.detail
        );
    }
    let mut padded = spki.clone();
    padded.push(0);
    let Verdict::Reject(reject) = run(Request::Verify {
        cert: &case.der,
        issuer_spki: &padded,
    }) else {
        panic!("accepted trailing data after the SPKI");
    };
    assert_eq!(reject.class, RejectClass::Encoding);
    assert!(
        reject.detail.starts_with(ADAPTER_DETAIL_PREFIX),
        "{}",
        reject.detail
    );
}

#[test]
fn garbage_is_rejected_with_a_class_and_detail() {
    for der in [
        &b""[..],
        &[0x30],
        &[0x30, 0x03, 0x01, 0x01, 0xff],
        &[0xff; 40],
    ] {
        let Verdict::Reject(reject) = run(Request::Parse { der }) else {
            panic!("accepted {der:?}");
        };
        assert!(!reject.detail.is_empty());
    }
}

/// A certificate of Ed25519 keys whose TBS `change` has edited, signed again.
fn edited(change: impl FnOnce(&mut certfuzz::pki::generate::CertParts)) -> Vec<u8> {
    let pool = KeyPool::new(POOL_SEED);
    let kind = KeyKind::Ed25519;
    let mut tc = TestCase::random(1, Budget::default());
    let issuer_index = key_indices().draw(&mut tc).expect("an index");
    let mut parts = tbs_parts(&pool, kind, (kind, issuer_index))
        .draw(&mut tc)
        .expect("parts");
    change(&mut parts);
    let signer = pool.signer(kind, issuer_index).expect("a key");
    let certificate =
        assemble(parts.tbs_node(), parts.tbs.signature_index(), signer).expect("signs");
    encode(&certificate, &EncodeLimits::default()).expect("encodes")
}

#[test]
fn a_utc_time_reads_with_the_pivot_of_rfc_5280_and_before_1970() {
    // RFC 5280 4.1.2.5.1: YY of 50 or more is 19YY, below 50 is 20YY.
    use certfuzz::asn1::{CivilTime, sequence, utc_time};
    let at = |year: u16| CivilTime {
        year,
        month: 1,
        day: 1,
        hour: 0,
        minute: 0,
        second: 0,
        nanos: 0,
    };
    for (not_before, not_after) in [(1950, 2049), (1969, 2000), (2049, 1999)] {
        let der = edited(|parts| {
            parts.tbs.validity =
                sequence(vec![utc_time(&at(not_before)), utc_time(&at(not_after))]);
        });
        let want = |year: i64| days_from_civil(year, 1, 1) * 86_400;
        match run(Request::Parse { der: &der }) {
            Verdict::Accept(Response::Parsed(view)) => {
                let validity = view.validity.expect("validity");
                assert_eq!(validity.not_before.unix, want(i64::from(not_before)));
                assert_eq!(validity.not_after.unix, want(i64::from(not_after)));
            }
            // x509-parser reads through the `time` crate, whose range
            // includes 1950; a stack that refuses it would split here.
            other => panic!("{not_before}/{not_after}: {other:?}"),
        }
    }
}

#[test]
fn a_serial_that_is_not_der_is_reported_as_it_is_encoded() {
    // X6: x509-parser reads the serial as BER. The view is the contents
    // octets, not a normalised integer.
    for contents in [vec![0x00, 0x00, 0x7f], vec![0xff, 0xfe], vec![0x00]] {
        let want = contents.clone();
        let der = edited(|parts| {
            parts.tbs.serial = Node::new(
                Tag {
                    class: Class::Universal,
                    constructed: false,
                    number: 2,
                },
                Body::Primitive(contents),
            );
        });
        let Verdict::Accept(Response::Parsed(view)) = run(Request::Parse { der: &der }) else {
            panic!("{want:02x?}: not accepted");
        };
        assert_eq!(view.serial.as_deref(), Some(want.as_slice()));
    }
}

#[test]
fn name_and_spki_keep_their_full_length_when_the_parser_stops_early() {
    // x509-parser ignores bytes left inside a SEQUENCE after its last
    // element, so its own `raw` slice of such a name or SPKI is short.
    let pool = KeyPool::new(POOL_SEED);
    let (case, _) = conforming(&pool, KeyKind::Ed25519, 1);
    // Paths in a v3 certificate: 0.3 issuer, 0.5 subject, 0.6 SPKI.
    for (path, name) in [(3, "issuer"), (5, "subject"), (6, "spki")] {
        let mut tree = parse(&case.der, Limits::default())
            .expect("parses")
            .to_node()
            .expect("one root");
        let node = node_at_mut(&mut tree, &Path(vec![0, path])).expect("node");
        let Body::Constructed(children) = &mut node.body else {
            panic!("{name} is not constructed");
        };
        children.push(Node::new(
            Tag {
                class: Class::Universal,
                constructed: false,
                number: 31,
            },
            Body::Raw(vec![0xde, 0xad]),
        ));
        let der = encode(&tree, &EncodeLimits::default()).expect("encodes");
        let Verdict::Accept(Response::Parsed(view)) = run(Request::Parse { der: &der }) else {
            panic!("{name}: not accepted");
        };
        let want = expected(&der);
        let (got, want) = match name {
            "issuer" => (view.issuer.expect("issuer").der, want.issuer),
            "subject" => (view.subject.expect("subject").der, want.subject),
            _ => (view.spki.expect("spki"), want.spki),
        };
        assert!(want.ends_with(&[0xde, 0xad]), "{name}");
        assert_eq!(got, want, "{name}");
    }
}

#[test]
fn mutated_certificates_never_panic() {
    let pool = KeyPool::new(POOL_SEED);
    let (case, spki) = conforming(&pool, KeyKind::Ecdsa(Curve::P256), 7);
    let mut rng = Rng::new(0x5eed);
    let mut accepted = 0;
    let mut target = X509ParserAdapter;
    for _ in 0..4000 {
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
        target.run(
            &[
                Request::Parse { der: &der },
                Request::Verify {
                    cert: &der,
                    issuer_spki: &spki,
                },
            ],
            &mut out,
        );
        assert_eq!(out.len(), 2);
        accepted += out
            .iter()
            .filter(|v| matches!(v, Verdict::Accept(_)))
            .count();
    }
    eprintln!("accepted {accepted} of 8000 mutated requests");
}
