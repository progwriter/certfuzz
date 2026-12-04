// SPDX-License-Identifier: Apache-2.0
//! The x509-cert adapter against certificates made by certfuzz's `pki`:
//! conforming ones (`Rfc5280` with `Violations::Never`) per key kind, signed
//! with every algorithm the adapter declares.

use certfuzz::asn1::{
    Body, Class, EncodeLimits, Limits, Node, Parsed, ParsedNode, Path, Tag, encode, node_at_mut,
    parse,
};
use certfuzz::engine::{Budget, Choice, Generator, Rng, TestCase};
use certfuzz::pki::generate::{CertParts, tbs_parts};
use certfuzz::pki::{
    Case, Curve, Hash, KeyKind, KeyPool, KeySigner, Level, Profile, Rfc5280, RsaSigner, SeedRng,
    SignatureAlgorithm, Signer, Violations, assemble, assemble_with, key_indices,
    signature_algorithm,
};
use certfuzz_adapter::{
    Adapter, Capabilities, Feature, Field, Op, Provenance, RejectClass, Request, Response, SigAlg,
    Verdict,
};
use certfuzz_adapter_x509_cert::X509CertAdapter;
use rand_core::SeedableRng as _;

const POOL_SEED: u64 = 1;

fn run(request: Request<'_>) -> Verdict {
    let mut out = Vec::new();
    X509CertAdapter.run(&[request], &mut out);
    assert_eq!(out.len(), 1);
    out.remove(0)
}

fn caps() -> Capabilities {
    X509CertAdapter.handshake().capabilities
}

fn spki_of(signer: &KeySigner) -> Vec<u8> {
    encode(&signer.subject_public_key_info(), &EncodeLimits::default()).expect("encodes")
}

/// What x509-cert cannot read in a conforming certificate, if `der` has
/// it: a UniversalString value (its DirectoryString has none).
/// `conforming_forms_x509_cert_cannot_read_are_rejected` pins it.
fn unreadable(der: &[u8]) -> Option<&'static str> {
    let parsed = parse(der, Limits::default()).ok()?;
    parsed.nodes().iter().find_map(|n| {
        let universal = n.tag.class == Class::Universal && !n.tag.constructed;
        (universal && n.tag.number == 28).then_some("UniversalString")
    })
}

/// The conforming case of the first seed from `seed` on that x509-cert can
/// read ([`unreadable`]), and its issuer's SPKI.
fn conforming(pool: &KeyPool, kind: KeyKind, seed: u64) -> (Case, Vec<u8>) {
    let profile = Rfc5280::new(kind).with_violations(Violations::Never);
    let case = (seed..)
        .map(|seed| {
            profile
                .generate(&mut TestCase::random(seed, Budget::default()), pool)
                .expect("generates")
        })
        .take(200)
        .find(|case| unreadable(&case.der).is_none())
        .unwrap_or_else(|| panic!("no case x509-cert can read in 200 seeds from {seed}"));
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

/// The parts drawn from the first seed from `seed` on whose TBS x509-cert
/// can read ([`unreadable`]), with the issuer's key index the seed drew
/// first when `issuer` is `None`.
fn readable_parts(pool: &KeyPool, kind: KeyKind, issuer: Option<u8>, seed: u64) -> (CertParts, u8) {
    (seed..)
        .map(|seed| {
            let mut tc = TestCase::random(seed, Budget::default());
            let index = match issuer {
                Some(index) => index,
                None => key_indices().draw(&mut tc).expect("an index"),
            };
            let parts = tbs_parts(pool, kind, (kind, index))
                .draw(&mut tc)
                .expect("parts");
            (parts, index)
        })
        .take(200)
        .find(|(parts, _)| {
            let tbs = encode(&parts.tbs_node(), &EncodeLimits::default()).expect("encodes");
            unreadable(&tbs).is_none()
        })
        .unwrap_or_else(|| panic!("no parts x509-cert can read in 200 seeds from {seed}"))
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
        KeyKind::MlDsa(Level::L44),
        KeyKind::MlDsa(Level::L65),
        KeyKind::MlDsa(Level::L87),
        KeyKind::Dsa,
    ]
}

fn seeds(kind: KeyKind) -> u64 {
    match kind {
        KeyKind::Rsa(_) | KeyKind::MlDsa(_) | KeyKind::Dsa => 5,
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
            assert_eq!(issuer.provenance, Provenance::Original, "{at}");
            assert_eq!(subject.provenance, Provenance::Original, "{at}");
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
}

/// A certificate of `kind`'s keys signed with `algorithm` instead of the
/// key's own, and the SPKI of the signing key.
fn signed(
    pool: &KeyPool,
    kind: KeyKind,
    algorithm: Option<SignatureAlgorithm>,
    seed: u64,
) -> (Vec<u8>, Vec<u8>) {
    let (mut parts, issuer_index) = readable_parts(pool, kind, None, seed);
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
    let own = |alg, kind| (alg, vec![kind], None);
    vec![
        (SigAlg::RsaPkcs1Sha1, rsa(&[1024, 2048]), pkcs1(Hash::Sha1)),
        (
            SigAlg::RsaPkcs1Sha256,
            rsa(&[1024, 2048, 3072, 4096]),
            pkcs1(Hash::Sha256),
        ),
        (
            SigAlg::RsaPkcs1Sha384,
            rsa(&[1024, 2048, 4096]),
            pkcs1(Hash::Sha384),
        ),
        (
            SigAlg::RsaPkcs1Sha512,
            rsa(&[1024, 2048, 4096]),
            pkcs1(Hash::Sha512),
        ),
        (SigAlg::RsaPssSha1, rsa(&[1024, 2048]), pss(Hash::Sha1)),
        (
            SigAlg::RsaPssSha256,
            rsa(&[1024, 2048, 3072]),
            pss(Hash::Sha256),
        ),
        (
            SigAlg::RsaPssSha384,
            rsa(&[1024, 2048, 4096]),
            pss(Hash::Sha384),
        ),
        (
            SigAlg::RsaPssSha512,
            rsa(&[2048, 3072, 4096]),
            pss(Hash::Sha512),
        ),
        own(SigAlg::EcdsaP256Sha256, KeyKind::Ecdsa(Curve::P256)),
        own(SigAlg::EcdsaP384Sha384, KeyKind::Ecdsa(Curve::P384)),
        own(SigAlg::EcdsaP521Sha512, KeyKind::Ecdsa(Curve::P521)),
        own(SigAlg::Ed25519, KeyKind::Ed25519),
        own(SigAlg::MlDsa44, KeyKind::MlDsa(Level::L44)),
        own(SigAlg::MlDsa65, KeyKind::MlDsa(Level::L65)),
        own(SigAlg::MlDsa87, KeyKind::MlDsa(Level::L87)),
        own(SigAlg::DsaSha256, KeyKind::Dsa),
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
                KeyKind::Dsa => 2048,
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
fn declares_all_sixteen_algorithms_and_the_crates_key_sizes() {
    let c = caps();
    assert_eq!(c.sig_algs.len(), SigAlg::ALL.len());
    assert!(c.supports(Op::Verify, SigAlg::RsaPkcs1Sha1, 1024));
    assert!(!c.supports(Op::Verify, SigAlg::RsaPkcs1Sha1, 1023));
    assert!(c.supports(Op::Verify, SigAlg::RsaPkcs1Sha256, 8192));
    assert!(!c.supports(Op::Verify, SigAlg::RsaPkcs1Sha256, 8193));
    assert!(c.supports(Op::Verify, SigAlg::RsaPssSha384, 1024));
    assert!(!c.supports(Op::Verify, SigAlg::RsaPssSha512, 1033));
    assert!(c.supports(Op::Verify, SigAlg::RsaPssSha512, 1034));
    assert!(c.supports(Op::Verify, SigAlg::DsaSha256, 2048));
    assert!(!c.supports(Op::Verify, SigAlg::DsaSha256, 1024));
}

/// The smallest modulus PSS with SHA-512 fits is 1034 bits.
#[test]
fn pss_sha512_bound_is_exact() {
    let mut rng = SeedRng::seed_from_u64(7);
    for (bits, fits) in [(1033, false), (1034, true)] {
        let key = RsaSigner::generate_weak(bits, 65537, &mut rng).expect("a key");
        let signer = KeySigner::Rsa(Box::new(
            key.with_algorithm(SignatureAlgorithm::RsaPss(Hash::Sha512)),
        ));
        let (mut parts, _) = readable_parts(&KeyPool::new(POOL_SEED), KeyKind::Ed25519, Some(0), 3);
        parts.tbs.signature = signer.signature_algorithm();
        let certificate = assemble(parts.tbs_node(), parts.tbs.signature_index(), &signer);
        let Ok(certificate) = certificate else {
            assert!(!fits, "{bits}: cannot sign");
            continue;
        };
        let der = encode(&certificate, &EncodeLimits::default()).expect("encodes");
        let accepted = matches!(
            run(Request::Verify {
                cert: &der,
                issuer_spki: &spki_of(&signer)
            }),
            Verdict::Accept(_)
        );
        assert_eq!(accepted, fits, "{bits}");
    }
}

/// A certificate whose signatureAlgorithm is `claimed` while `signer` made
/// the signature, and the signer's SPKI.
fn claiming(signer: &KeySigner, kind: KeyKind, claimed: SignatureAlgorithm) -> (Vec<u8>, Vec<u8>) {
    let pool = KeyPool::new(POOL_SEED);
    let (mut parts, _) = readable_parts(&pool, kind, Some(0), 3);
    parts.tbs.signature = signature_algorithm(claimed);
    let certificate = assemble_with(
        parts.tbs_node(),
        parts.tbs.signature_index(),
        signature_algorithm(claimed),
        signer,
    )
    .expect("signs");
    let der = encode(&certificate, &EncodeLimits::default()).expect("encodes");
    (der, spki_of(signer))
}

fn rsa_signer(bits: u16, algorithm: SignatureAlgorithm) -> KeySigner {
    let KeySigner::Rsa(key) = KeyPool::new(POOL_SEED)
        .signer(KeyKind::Rsa(bits), 0)
        .expect("a key")
        .clone()
    else {
        panic!("not RSA");
    };
    KeySigner::Rsa(Box::new(key.as_ref().clone().with_algorithm(algorithm)))
}

#[test]
fn a_signature_under_another_algorithm_than_claimed_is_rejected() {
    // PSS claimed, PKCS#1 signed, and the reverse.
    let pkcs1 = SignatureAlgorithm::RsaPkcs1(Hash::Sha256);
    let pss = SignatureAlgorithm::RsaPss(Hash::Sha256);
    for (signed_with, claimed) in [
        (pkcs1, pss),
        (pss, pkcs1),
        (pss, SignatureAlgorithm::RsaPss(Hash::Sha384)),
        (pkcs1, SignatureAlgorithm::RsaPkcs1(Hash::Sha384)),
    ] {
        let signer = rsa_signer(2048, signed_with);
        let (der, spki) = claiming(&signer, KeyKind::Rsa(2048), claimed);
        let Verdict::Reject(reject) = run(Request::Verify {
            cert: &der,
            issuer_spki: &spki,
        }) else {
            panic!("{signed_with:?} accepted as {claimed:?}");
        };
        assert_eq!(reject.class, RejectClass::Signature, "{}", reject.detail);
    }
}

#[test]
fn an_algorithm_that_does_not_fit_the_issuer_key_is_rejected_before_verifying() {
    let pool = KeyPool::new(POOL_SEED);
    let key = |kind| pool.signer(kind, 0).expect("a key").clone();
    let p256 = key(KeyKind::Ecdsa(Curve::P256));
    for (signer, kind, claimed) in [
        // Curve and hash pair mismatch, EC for RSA, Ed25519 for ML-DSA, and
        // RSA for ECDSA.
        (
            p256.clone(),
            KeyKind::Ecdsa(Curve::P256),
            SignatureAlgorithm::Ecdsa(Curve::P384),
        ),
        (
            p256.clone(),
            KeyKind::Ecdsa(Curve::P256),
            SignatureAlgorithm::RsaPkcs1(Hash::Sha256),
        ),
        (
            key(KeyKind::Ed25519),
            KeyKind::Ed25519,
            SignatureAlgorithm::MlDsa(Level::L44),
        ),
        (
            key(KeyKind::Rsa(2048)),
            KeyKind::Rsa(2048),
            SignatureAlgorithm::Ecdsa(Curve::P256),
        ),
    ] {
        let (der, spki) = claiming(&signer, kind, claimed);
        let Verdict::Reject(reject) = run(Request::Verify {
            cert: &der,
            issuer_spki: &spki,
        }) else {
            panic!("{kind:?} accepted as {claimed:?}");
        };
        assert_eq!(reject.class, RejectClass::Algorithm, "{}", reject.detail);
    }
}

#[test]
fn an_unknown_signature_algorithm_is_rejected() {
    let pool = KeyPool::new(POOL_SEED);
    let (case, spki) = conforming(&pool, KeyKind::Ed25519, 1);
    // Ed25519's identifier, 1.3.101.112, becomes X448's, 1.3.101.111.
    let mut der = case.der.clone();
    let id = [0x06, 0x03, 0x2b, 0x65, 0x70];
    let tail = der.len() - 80;
    let at = der[tail..]
        .windows(id.len())
        .position(|w| w == id)
        .map(|p| p + tail)
        .expect("the outer identifier");
    der[at + 4] = 0x6f;
    let Verdict::Reject(reject) = run(Request::Verify {
        cert: &der,
        issuer_spki: &spki,
    }) else {
        panic!("accepted");
    };
    assert_eq!(reject.class, RejectClass::Algorithm, "{}", reject.detail);
}

/// The conforming forms [`unreadable`] skips elsewhere: x509-cert rejects
/// them, which a differential reports as an unlabeled split.
#[test]
fn conforming_forms_x509_cert_cannot_read_are_rejected() {
    let pool = KeyPool::new(POOL_SEED);
    let profile = Rfc5280::new(KeyKind::Ed25519).with_violations(Violations::Never);
    let forms: &[(&str, RejectClass)] = &[("UniversalString", RejectClass::Structure)];
    for &(form, class) in forms {
        let case = (0..300)
            .map(|seed| {
                profile
                    .generate(&mut TestCase::random(seed, Budget::default()), &pool)
                    .expect("generates")
            })
            .find(|case| unreadable(&case.der) == Some(form))
            .unwrap_or_else(|| panic!("no conforming case with {form}"));
        assert!(case.labels.is_empty(), "{form}");
        let Verdict::Reject(reject) = run(Request::Parse { der: &case.der }) else {
            panic!("{form} accepted");
        };
        assert_eq!(reject.class, class, "{form}: {}", reject.detail);
    }
    // The generator draws such a case at most one time in twenty (5.3% of
    // 5000 Ed25519 seeds); more than one in five means the predicate
    // matches what x509-cert can read.
    let unread = (0..300)
        .filter(|&seed| {
            let case = profile
                .generate(&mut TestCase::random(seed, Budget::default()), &pool)
                .expect("generates");
            unreadable(&case.der).is_some()
        })
        .count();
    assert!(unread * 5 <= 300, "{unread} of 300 cases unreadable");
}

#[test]
fn certificates_dated_before_1970_are_rejected_not_misreported() {
    let pool = KeyPool::new(POOL_SEED);
    let (case, _) = conforming(&pool, KeyKind::Ed25519, 1);
    for text in [&b"19691231235959Z"[..], b"19000101000000Z"] {
        let mut tree = parse(&case.der, Limits::default())
            .expect("parses")
            .to_node()
            .expect("one root");
        // Validity is 0.4 in a v3 certificate; its first element is
        // notBefore.
        let node = node_at_mut(&mut tree, &Path(vec![0, 4, 0])).expect("notBefore");
        *node = Node::new(
            Tag {
                class: Class::Universal,
                constructed: false,
                number: 24,
            },
            Body::Raw([&[0x18, u8::try_from(text.len()).expect("short")][..], text].concat()),
        );
        let der = encode(&tree, &EncodeLimits::default()).expect("encodes");
        let Verdict::Reject(reject) = run(Request::Parse { der: &der }) else {
            panic!("{text:?} accepted");
        };
        assert_eq!(reject.class, RejectClass::Time, "{}", reject.detail);
    }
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
    }
    let mut padded = spki.clone();
    padded.push(0);
    assert!(matches!(
        run(Request::Verify {
            cert: &case.der,
            issuer_spki: &padded
        }),
        Verdict::Reject(_)
    ));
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

#[test]
fn bytes_left_inside_a_name_or_the_spki_are_rejected() {
    // x509-cert, unlike x509-parser, does not ignore them, so there is no
    // short slice to report.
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
        assert!(
            matches!(run(Request::Parse { der: &der }), Verdict::Reject(_)),
            "{name}"
        );
    }
}

#[test]
fn mutated_certificates_never_panic() {
    let pool = KeyPool::new(POOL_SEED);
    let (case, spki) = conforming(&pool, KeyKind::Ecdsa(Curve::P256), 7);
    let mut rng = Rng::new(0x5eed);
    let mut accepted = 0;
    let mut target = X509CertAdapter;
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

/// DER INTEGER contents of an unsigned big-endian value.
fn integer_contents(octets: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if octets.first().is_none_or(|&b| b >= 0x80) {
        out.push(0);
    }
    out.extend_from_slice(octets);
    out
}

/// A TLV of `tag` with the minimal length encoding, for up to 65535 octets.
fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let len = u16::try_from(contents.len()).expect("fits");
    let header = match len {
        0..=127 => vec![tag, len.to_be_bytes()[1]],
        128..=255 => vec![tag, 0x81, len.to_be_bytes()[1]],
        _ => [&[tag, 0x82][..], &len.to_be_bytes()].concat(),
    };
    [&header[..], contents].concat()
}

fn integer_tlv(octets: &[u8]) -> Vec<u8> {
    tlv(0x02, &integer_contents(octets))
}

fn set_primitive(tree: &mut Node, path: &[usize], contents: Vec<u8>) {
    node_at_mut(tree, &Path(path.to_vec())).expect("node").body = Body::Primitive(contents);
}

/// A DSA issuer SPKI from the pool's key with p, q, g or y replaced.
fn dsa_spki(p: Option<&[u8]>, g: Option<&[u8]>, y: Option<&[u8]>) -> Vec<u8> {
    let pool = KeyPool::new(POOL_SEED);
    let key = pool.signer(KeyKind::Dsa, 0).expect("a key");
    let mut tree = key.subject_public_key_info();
    if let Some(p) = p {
        set_primitive(&mut tree, &[0, 1, 0], integer_contents(p));
    }
    if let Some(g) = g {
        set_primitive(&mut tree, &[0, 1, 2], integer_contents(g));
    }
    if let Some(y) = y {
        set_primitive(&mut tree, &[1], [&[0][..], &integer_tlv(y)].concat());
    }
    encode(&tree, &EncodeLimits::default()).expect("encodes")
}

fn dsa_certificate() -> Vec<u8> {
    let pool = KeyPool::new(POOL_SEED);
    conforming(&pool, KeyKind::Dsa, 1).0.der
}

fn rejects(cert: &[u8], spki: &[u8], at: &str) {
    assert!(
        matches!(
            run(Request::Verify {
                cert,
                issuer_spki: spki
            }),
            Verdict::Reject(_)
        ),
        "{at}"
    );
}

#[test]
fn dsa_issuer_keys_of_the_wrong_precision_are_rejected_without_a_panic() {
    let cert = dsa_certificate();
    let wide = [0x7f; 257];
    let odd_p = [0xff; 250];
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("y = 2", dsa_spki(None, None, Some(&[2]))),
        ("short y", dsa_spki(None, None, Some(&[5, 5, 5]))),
        ("wide y", dsa_spki(None, None, Some(&wide))),
        ("g = 2", dsa_spki(None, Some(&[2]), None)),
        ("short g", dsa_spki(None, Some(&[7, 7]), None)),
        ("wide g", dsa_spki(None, Some(&wide), None)),
        (
            "2000-bit p, short g and y",
            dsa_spki(Some(&odd_p), Some(&[2]), Some(&[2])),
        ),
        ("1-octet p", dsa_spki(Some(&[7]), Some(&[2]), Some(&[2]))),
        ("wide p", dsa_spki(Some(&wide), None, None)),
    ];
    for (at, spki) in &cases {
        rejects(&cert, spki, at);
    }
}

#[test]
fn dsa_modulus_must_be_exactly_2048_bits() {
    let cert = dsa_certificate();
    let mut p = [0xff; 250];
    p[249] = 0xfb;
    let spki = dsa_spki(Some(&p), None, None);
    let Verdict::Reject(reject) = run(Request::Verify {
        cert: &cert,
        issuer_spki: &spki,
    }) else {
        panic!("accepted");
    };
    assert_eq!(reject.class, RejectClass::Policy);
    assert!(reject.detail.contains("2000 bits"), "{}", reject.detail);
}

#[test]
fn dsa_signatures_of_odd_size_are_rejected_without_a_panic() {
    let pool = KeyPool::new(POOL_SEED);
    let (case, spki) = conforming(&pool, KeyKind::Dsa, 1);
    let accepted = run(Request::Verify {
        cert: &case.der,
        issuer_spki: &spki,
    });
    assert!(matches!(accepted, Verdict::Accept(_)), "{accepted:?}");
    for (at, r, s) in [
        ("short r and s", vec![1u8], vec![1u8]),
        ("wide r", vec![0x7f; 300], vec![1]),
        ("wide s", vec![1], vec![0x7f; 300]),
        ("zero r", vec![0], vec![1]),
    ] {
        let mut tree = parse(&case.der, Limits::default())
            .expect("parses")
            .to_node()
            .expect("one root");
        let sequence = [&integer_tlv(&r)[..], &integer_tlv(&s)[..]].concat();
        let der_sequence = tlv(0x30, &sequence);
        set_primitive(&mut tree, &[2], [&[0][..], &der_sequence].concat());
        let der = encode(&tree, &EncodeLimits::default()).expect("encodes");
        rejects(&der, &spki, at);
    }
}

/// A certificate signed by `signer` whose outer signatureAlgorithm is
/// `outer` and whose TBSCertificate.signature is `inner`, and the signer's
/// SPKI.
fn with_identifiers(
    signer: &KeySigner,
    kind: KeyKind,
    inner: Node,
    outer: Node,
) -> (Vec<u8>, Vec<u8>) {
    let pool = KeyPool::new(POOL_SEED);
    let (mut parts, _) = readable_parts(&pool, kind, Some(0), 3);
    parts.tbs.signature = inner;
    let certificate =
        assemble_with(parts.tbs_node(), parts.tbs.signature_index(), outer, signer).expect("signs");
    let der = encode(&certificate, &EncodeLimits::default()).expect("encodes");
    (der, spki_of(signer))
}

fn children_mut<'a>(tree: &'a mut Node, path: &[usize]) -> &'a mut Vec<Node> {
    let Body::Constructed(children) =
        &mut node_at_mut(tree, &Path(path.to_vec())).expect("node").body
    else {
        panic!("not constructed");
    };
    children
}

fn accepts(der: &[u8], spki: &[u8], at: &str) {
    let verdict = run(Request::Verify {
        cert: der,
        issuer_spki: spki,
    });
    assert!(matches!(verdict, Verdict::Accept(_)), "{at}: {verdict:?}");
}

#[test]
fn rfc_4055_absent_null_parameters_are_accepted() {
    let pkcs1 = SignatureAlgorithm::RsaPkcs1(Hash::Sha256);
    let signer = rsa_signer(2048, pkcs1);
    let kind = KeyKind::Rsa(2048);
    let mut id = signature_algorithm(pkcs1);
    children_mut(&mut id, &[]).pop();
    let (der, spki) = with_identifiers(&signer, kind, id.clone(), id);
    accepts(&der, &spki, "PKCS#1 without NULL");

    let pss = SignatureAlgorithm::RsaPss(Hash::Sha256);
    let signer = rsa_signer(2048, pss);
    // The hash identifier is at [1, 0, 0] and the MGF1 hash one at
    // [1, 1, 0, 1].
    for (at, path) in [
        ("PSS hash without NULL", vec![1, 0, 0]),
        ("PSS MGF1 hash without NULL", vec![1, 1, 0, 1]),
    ] {
        let mut id = signature_algorithm(pss);
        children_mut(&mut id, &path).pop();
        let (der, spki) = with_identifiers(&signer, kind, id.clone(), id);
        accepts(&der, &spki, at);
    }
}

#[test]
fn tbs_signature_must_name_the_outer_algorithm() {
    let sha256 = SignatureAlgorithm::RsaPkcs1(Hash::Sha256);
    let signer = rsa_signer(2048, sha256);
    let kind = KeyKind::Rsa(2048);
    let (der, spki) = with_identifiers(
        &signer,
        kind,
        signature_algorithm(SignatureAlgorithm::RsaPkcs1(Hash::Sha384)),
        signature_algorithm(sha256),
    );
    let Verdict::Reject(reject) = run(Request::Verify {
        cert: &der,
        issuer_spki: &spki,
    }) else {
        panic!("accepted");
    };
    assert_eq!(reject.class, RejectClass::Algorithm, "{}", reject.detail);
    assert!(
        reject.detail.contains("TBSCertificate"),
        "{}",
        reject.detail
    );
    // The same algorithm in both places, with and without the NULL, is fine.
    let mut bare = signature_algorithm(sha256);
    children_mut(&mut bare, &[]).pop();
    let (der, spki) = with_identifiers(&signer, kind, signature_algorithm(sha256), bare);
    accepts(&der, &spki, "same algorithm, NULL differs");
}

#[test]
fn issuer_key_parameters_must_fit_the_algorithm() {
    let pool = KeyPool::new(POOL_SEED);
    let encode_spki = |tree: &Node| encode(tree, &EncodeLimits::default()).expect("encodes");
    let (case, rsa_spki) = conforming(&pool, KeyKind::Rsa(2048), 1);
    accepts(&case.der, &rsa_spki, "RSA with NULL");
    let mut tree = pool
        .signer(KeyKind::Rsa(2048), 0)
        .expect("a key")
        .subject_public_key_info();
    children_mut(&mut tree, &[0]).pop();
    let (case, _) = conforming(&pool, KeyKind::Rsa(2048), 1);
    let spki = encode_spki(&tree);
    let Verdict::Reject(reject) = run(Request::Verify {
        cert: &case.der,
        issuer_spki: &spki,
    }) else {
        panic!("RSA without NULL accepted");
    };
    assert_eq!(reject.class, RejectClass::Algorithm);
    let (case, ed_spki) = conforming(&pool, KeyKind::Ed25519, 1);
    accepts(&case.der, &ed_spki, "Ed25519 without parameters");
    let mut tree = pool
        .signer(KeyKind::Ed25519, 0)
        .expect("a key")
        .subject_public_key_info();
    children_mut(&mut tree, &[0]).push(Node::new(
        Tag {
            class: Class::Universal,
            constructed: false,
            number: 5,
        },
        Body::Primitive(vec![]),
    ));
    let spki = encode_spki(&tree);
    let Verdict::Reject(reject) = run(Request::Verify {
        cert: &case.der,
        issuer_spki: &spki,
    }) else {
        panic!("Ed25519 with NULL accepted");
    };
    assert_eq!(reject.class, RejectClass::Algorithm);
}
