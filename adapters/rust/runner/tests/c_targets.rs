// SPDX-License-Identifier: Apache-2.0
//! The C shims for AWS-LC, OpenSSL and BoringSSL (`adapters/c`) through
//! `driver::subprocess`, against certificates made by certfuzz's `pki`.
//!
//! The workers are built by `cargo xtask build-c-adapters` into
//! `target/c/<lib>/plain/certfuzz-worker`; a library that is not built is
//! skipped with a note. The libraries are built in the plain variant only
//! (the instrumented one comes with M11), so there is no sanitizer run.
#![cfg(target_os = "linux")]

use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use certfuzz::asn1::{
    Body, Class, ConstructedBit, EncodeLimits, LengthForm, Limits, Node, Parsed, ParsedNode, Path,
    Tag, TagForm, encode, node_at_mut, parse,
};
use certfuzz::diff::{ADAPTER_DETAIL_PREFIX, Differential};
use certfuzz::driver::{Subprocess, SubprocessLimits};
use certfuzz::engine::{Budget, Choice, Generator, Rng, TestCase};
use certfuzz::pki::generate::tbs_parts;
use certfuzz::pki::{
    AccessDescription, AuthorityInfoAccess, AuthorityKeyIdentifier, BasicConstraints, Case, Curve,
    ExtKeyUsage, Extension, GeneralName, GeneralSubtree, Hash, KeyKind, KeyPool, KeySigner,
    KeyUsage, Level, NameConstraints, Profile, Rfc5280, RsaSigner, SeedRng, SignatureAlgorithm,
    Signer as _, SubjectKeyIdentifier, Violations, assemble, catalog, deviations,
    has_critical_policy_extension, key_identifier, key_indices, oid, profile_from_config,
};
use certfuzz_adapter::{
    Capabilities, Feature, Field, Op, Outcome, Provenance, RejectClass, Request, Response, SigAlg,
    Verdict,
};
use certfuzz_rust::{SubprocessDriver, Unreproduced};
use rand_core::SeedableRng as _;

const POOL_SEED: u64 = 1;
const LIBS: [&str; 5] = [
    "aws-lc",
    "aws-lc-5.12",
    "aws-lc-fips-3.6",
    "openssl",
    "boringssl",
];

fn worker(lib: &str) -> Option<PathBuf> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../target/c")
        .join(lib)
        .join("plain/certfuzz-worker");
    if path.exists() {
        Some(path)
    } else {
        eprintln!(
            "skipped: {lib}: {} is not built (cargo xtask fetch-c-libs, then build-c-adapters)",
            path.display()
        );
        None
    }
}

fn limits() -> SubprocessLimits {
    SubprocessLimits {
        request_timeout: Duration::from_secs(30),
        ..SubprocessLimits::default()
    }
}

/// A started worker of `lib`.
fn driver(lib: &str) -> Option<Subprocess> {
    let path = worker(lib)?;
    Some(Subprocess::spawn(Command::new(path), limits()).expect("the worker starts"))
}

fn each_lib(mut test: impl FnMut(&str, &mut Subprocess)) {
    for lib in LIBS {
        if let Some(mut driver) = driver(lib) {
            test(lib, &mut driver);
        }
    }
}

fn run1(driver: &mut Subprocess, request: Request<'_>) -> Outcome {
    driver.run(&[request]).remove(0)
}

fn verdict(outcome: Outcome) -> Verdict {
    match outcome {
        Outcome::Returned(v) => v,
        other => panic!("not a verdict: {other:?}"),
    }
}

fn parse_of(driver: &mut Subprocess, der: &[u8]) -> Verdict {
    verdict(run1(driver, Request::Parse { der }))
}

fn verify_of(driver: &mut Subprocess, cert: &[u8], issuer_spki: &[u8]) -> Verdict {
    verdict(run1(driver, Request::Verify { cert, issuer_spki }))
}

fn accepted(v: &Verdict) -> bool {
    matches!(v, Verdict::Accept(_))
}

fn caps(driver: &Subprocess) -> &Capabilities {
    &driver.handshake().capabilities
}

fn spki_of(signer: &KeySigner) -> Vec<u8> {
    encode(&signer.subject_public_key_info(), &EncodeLimits::default()).expect("encodes")
}

fn conforming(pool: &KeyPool, kind: KeyKind, seed: u64) -> (Case, Vec<u8>) {
    let profile = Rfc5280::new(kind).with_violations(Violations::Never);
    let case = profile
        .generate(&mut TestCase::random(seed, Budget::default()), pool)
        .expect("generates");
    let Some(Choice::Integer(index)) = case.choices.first() else {
        panic!("no issuer index");
    };
    let issuer = pool
        .signer(kind, u8::try_from(*index).expect("an index"))
        .expect("a key");
    let spki = spki_of(issuer);
    (case, spki)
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

/// A certificate signed by a fresh RSA key of `bits` bits (public exponent
/// 65537) with `algorithm`, and its SPKI; `None` if the signature does not
/// fit the modulus.
fn rsa_certificate(bits: usize, algorithm: SignatureAlgorithm) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut rng = SeedRng::seed_from_u64(7);
    let key = RsaSigner::generate_weak(bits, 65537, &mut rng).expect("a key");
    let signer = KeySigner::Rsa(Box::new(key.with_algorithm(algorithm)));
    let mut tc = TestCase::random(3, Budget::default());
    let mut parts = tbs_parts(
        &KeyPool::new(POOL_SEED),
        KeyKind::Ed25519,
        (KeyKind::Ed25519, 0),
    )
    .draw(&mut tc)
    .expect("parts");
    parts.tbs.signature = signer.signature_algorithm();
    let certificate = assemble(parts.tbs_node(), parts.tbs.signature_index(), &signer).ok()?;
    let der = encode(&certificate, &EncodeLimits::default()).expect("encodes");
    Some((der, spki_of(&signer)))
}

/// The key kinds to parse: one of each family and size the pool holds.
fn kinds() -> Vec<KeyKind> {
    vec![
        KeyKind::Ed25519,
        KeyKind::Ecdsa(Curve::P256),
        KeyKind::Ecdsa(Curve::P384),
        KeyKind::Ecdsa(Curve::P521),
        KeyKind::Rsa(512),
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
        KeyKind::Rsa(_) | KeyKind::RsaExponent3(_) | KeyKind::MlDsa(_) | KeyKind::Dsa => 4,
        _ => 12,
    }
}

fn key_bits(kind: KeyKind) -> u32 {
    match kind {
        KeyKind::Rsa(b) | KeyKind::RsaExponent3(b) => u32::from(b),
        KeyKind::Dsa => 2048,
        _ => 0,
    }
}

/// What the reader of `certfuzz::asn1` makes of a certificate.
#[derive(Debug, PartialEq)]
struct Expected {
    serial: Vec<u8>,
    issuer: Vec<u8>,
    subject: Vec<u8>,
    not_before: (i64, Vec<u8>),
    not_after: (i64, Vec<u8>),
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
    let times: Vec<(i64, Vec<u8>)> = kids(validity)
        .into_iter()
        .map(|i| {
            (
                unix(parsed.bytes(&node(i).contents)),
                parsed.tlv_bytes(node(i)).to_vec(),
            )
        })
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
        not_before: times[0].clone(),
        not_after: times[1].clone(),
        spki: parsed.tlv_bytes(spki).to_vec(),
        extensions,
    }
}

fn tag(class: Class, constructed: bool, number: u32) -> Tag {
    Tag {
        class,
        constructed,
        number,
    }
}

/// The extensions of the base certificate, in order: basicConstraints,
/// keyUsage, extKeyUsage, subjectKeyIdentifier, authorityKeyIdentifier,
/// nameConstraints, authorityInfoAccess and the opaque private one, the
/// rows of X4 in the `X_*` tables (as in webpki's behaviours test).
const BASE_EXTENSIONS: &[&[u8]] = &[
    &[0x55, 0x1d, 0x13],
    &[0x55, 0x1d, 0x0f],
    &[0x55, 0x1d, 0x25],
    &[0x55, 0x1d, 0x0e],
    &[0x55, 0x1d, 0x23],
    &[0x55, 0x1d, 0x1e],
    &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01],
    &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x81, 0xfd, 0x59, 0x01],
];

/// The OID contents of each extension of `tree`, none if it has no
/// extensions.
fn extensions_of(tree: &mut Node) -> Vec<Vec<u8>> {
    let Body::Constructed(tbs) = &at(tree, &[0]).body else {
        return Vec::new();
    };
    if tbs.len() < 8 {
        return Vec::new();
    }
    let mut ids = Vec::new();
    for extension in children(tree, &[0, 7, 0]) {
        let Body::Constructed(parts) = &extension.body else {
            panic!("extension");
        };
        let Body::Primitive(oid) = &parts[0].body else {
            panic!("oid");
        };
        ids.push(oid.clone());
    }
    ids
}

/// The extensions of [`BASE_EXTENSIONS`], built for a certificate of the
/// key `spki` issued by the key `issuer_spki`.
fn base_extensions(spki: &Node, issuer_spki: &Node) -> Vec<Node> {
    let ski = SubjectKeyIdentifier::from_spki(spki).expect("a key identifier");
    let aki = AuthorityKeyIdentifier::from_key_id(key_identifier(issuer_spki).expect("a key"));
    let constraints = NameConstraints {
        permitted: Some(vec![GeneralSubtree::new(GeneralName::dns("example.com"))]),
        excluded: None,
    };
    let access = AuthorityInfoAccess {
        descriptions: vec![AccessDescription::ocsp("http://o.example/")],
    };
    let opaque = Extension::new(
        &[1, 3, 6, 1, 4, 1, 32473, 1],
        false,
        certfuzz::asn1::octet_string(&[1]),
    );
    [
        BasicConstraints::ca(None).to_extension(),
        (KeyUsage::DIGITAL_SIGNATURE | KeyUsage::KEY_CERT_SIGN).to_extension(),
        ExtKeyUsage::new(&[oid::KP_SERVER_AUTH]).to_extension(),
        ski.to_extension(),
        aki.to_extension(),
        constraints.to_extension(),
        access.to_extension(),
        opaque,
    ]
    .iter()
    .map(|extension| extension.to_node().expect("encodes"))
    .collect()
}

/// The tree of the conforming Ed25519 certificate of the first seed from 1
/// on with extensions, which are replaced with [`base_extensions`] (a CA's,
/// so that nameConstraints belongs), so that the inputs stay the same
/// whatever else a change to generation does to the extensions.
fn base() -> Node {
    let pool = KeyPool::new(POOL_SEED);
    let (mut tree, issuer_spki) = (1..=200)
        .map(|seed| {
            let (case, issuer_spki) = conforming(&pool, KeyKind::Ed25519, seed);
            let tree = parse(&case.der, Limits::default())
                .expect("parses")
                .to_node()
                .expect("one root");
            (tree, issuer_spki)
        })
        .find(|(tree, _)| !extensions_of(&mut tree.clone()).is_empty())
        .expect("no certificate with extensions in seeds 1 to 200");
    let issuer_spki = parse(&issuer_spki, Limits::default())
        .expect("parses")
        .to_node()
        .expect("one root");
    let spki = at(&mut tree, &[0, 6]).clone();
    *children(&mut tree, &[0, 7, 0]) = base_extensions(&spki, &issuer_spki);
    assert_eq!(extensions_of(&mut tree.clone()), BASE_EXTENSIONS);
    tree
}

/// A conforming Ed25519 certificate's tree, edited and re-encoded.
fn edited(edit: impl FnOnce(&mut Node)) -> Vec<u8> {
    let mut tree = base();
    edit(&mut tree);
    encode(&tree, &EncodeLimits::default()).expect("encodes")
}

fn at<'a>(root: &'a mut Node, path: &[usize]) -> &'a mut Node {
    node_at_mut(root, &Path(path.to_vec())).expect("node")
}

fn children<'a>(root: &'a mut Node, path: &[usize]) -> &'a mut Vec<Node> {
    let Body::Constructed(children) = &mut at(root, path).body else {
        panic!("{path:?} is not constructed");
    };
    children
}

fn junk() -> Node {
    Node::new(
        tag(Class::Universal, false, 31),
        Body::Raw(vec![0xde, 0xad]),
    )
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The OID contents of each extension of the base certificate.
fn extension_ids() -> Vec<Vec<u8>> {
    extensions_of(&mut base())
}

/// Every (behaviour, variant, input) triple.
fn cases() -> Vec<(&'static str, &'static str, Vec<u8>)> {
    let mut out: Vec<(&str, &str, Vec<u8>)> = Vec::new();
    let mut add = |id, variant, der| out.push((id, variant, der));

    add(
        "X1",
        "bytes after signatureValue inside the Certificate SEQUENCE",
        edited(|c| children(c, &[]).push(junk())),
    );
    for (variant, path) in [
        ("extra element in issuer Name", vec![0, 3]),
        ("extra element in SPKI", vec![0, 6]),
        ("extra element in an Extension", vec![0, 7, 0, 0]),
    ] {
        add("X2", variant, edited(|c| children(c, &path).push(junk())));
    }
    for declared in [1u64, 0x7f] {
        add(
            "X3",
            if declared == 1 {
                "[3] declares 1"
            } else {
                "[3] declares 127"
            },
            edited(|c| at(c, &[0, 7]).encoding.length = LengthForm::Declared(declared)),
        );
    }
    // One variant per extension of the base certificate: webpki keeps
    // some by OID and ignores the rest, so they differ.
    for (index, oid) in extension_ids().into_iter().enumerate() {
        add(
            "X4",
            Box::leak(format!("extension {index} (OID {}) twice", hex(&oid)).into_boxed_str()),
            edited(|c| {
                let list = children(c, &[0, 7, 0]);
                let copy = list[index].clone();
                list.insert(index, copy);
            }),
        );
    }
    add(
        "X5",
        "empty Extensions SEQUENCE",
        edited(|c| children(c, &[0, 7, 0]).clear()),
    );
    let serial = |edit: fn(&mut Node)| edited(move |c| edit(at(c, &[0, 1])));
    add(
        "X6",
        "serial tagged [2]",
        serial(|n| n.tag = tag(Class::ContextSpecific, false, 2)),
    );
    add(
        "X6",
        "serial high-tag form 1f 02",
        serial(|n| n.encoding.tag_form = TagForm::HighForm { padding: 0 }),
    );
    add(
        "X6",
        "serial with the constructed bit",
        serial(|n| n.encoding.constructed_bit = ConstructedBit::Set),
    );
    add(
        "X6",
        "serial indefinite length",
        serial(|n| n.encoding.length = LengthForm::Indefinite { eoc: true }),
    );
    add(
        "X6",
        "empty serial",
        serial(|n| n.body = Body::Primitive(vec![])),
    );
    add(
        "X6",
        "padded serial 00 00 05",
        serial(|n| n.body = Body::Primitive(vec![0, 0, 5])),
    );
    add(
        "X6",
        "negative serial",
        serial(|n| n.body = Body::Primitive(vec![0x80])),
    );
    add(
        "X6",
        "40-octet serial",
        serial(|n| n.body = Body::Primitive(vec![0x7f; 40])),
    );
    add(
        "X7",
        "issuer SEQUENCE with high-tag form 3f 10",
        edited(|c| at(c, &[0, 3]).encoding.tag_form = TagForm::HighForm { padding: 0 }),
    );
    let validity = |first: &'static [u8], number: u32| {
        edited(move |c| {
            let times = children(c, &[0, 4]);
            times[0] = Node::new(
                tag(Class::Universal, false, number),
                Body::Primitive(first.to_vec()),
            );
        })
    };
    add(
        "X8",
        "UTCTime with offset",
        validity(b"250101000000+0100", 23),
    );
    add(
        "X8",
        "UTCTime without seconds",
        validity(b"2501010000Z", 23),
    );
    add(
        "X8",
        "GeneralizedTime with fractions",
        validity(b"20250101000000.5Z", 24),
    );
    // Extension 0 is basicConstraints in an RFC 5280 profile certificate;
    // whatever it is, the BOOLEAN sits at child 1 only if critical.
    add(
        "X9",
        "critical BOOLEAN TRUE as 01",
        edited(|c| {
            let ext = children(c, &[0, 7, 0, 0]);
            let critical = ext.len() == 3;
            let boolean = Node::new(tag(Class::Universal, false, 1), Body::Primitive(vec![1]));
            if critical {
                ext[1] = boolean;
            } else {
                ext.insert(1, boolean);
            }
        }),
    );
    add(
        "X9",
        "explicit critical FALSE (DEFAULT encoded)",
        edited(|c| {
            let ext = children(c, &[0, 7, 0, 0]);
            let boolean = Node::new(tag(Class::Universal, false, 1), Body::Primitive(vec![0]));
            if ext.len() == 3 {
                ext[1] = boolean;
            } else {
                ext.insert(1, boolean);
            }
        }),
    );
    add(
        "X10",
        "TBS signature differs from the outer signatureAlgorithm",
        edited(|c| {
            // 1.3.101.113 (Ed448) in the TBS, Ed25519 outside.
            let alg = children(c, &[0, 2]);
            alg[0].body = Body::Primitive(vec![0x2b, 0x65, 0x71]);
        }),
    );
    out
}

// ---- Declarations ----

fn undeclared(lib: &str) -> &'static [SigAlg] {
    match lib {
        "boringssl" => &[SigAlg::RsaPssSha1, SigAlg::DsaSha256],
        "aws-lc-fips-3.6" => &[
            SigAlg::MlDsa44,
            SigAlg::MlDsa65,
            SigAlg::MlDsa87,
            SigAlg::DsaSha256,
        ],
        _ => &[],
    }
}

#[test]
fn the_declarations_are_valid_and_name_the_library() {
    each_lib(|lib, driver| {
        let h = driver.handshake();
        let version = match lib {
            "aws-lc" => "5.15.0",
            "aws-lc-5.12" => "5.12.0",
            "aws-lc-fips-3.6" => "3.6.0",
            "openssl" => "3.5.9",
            _ => "0.20261105.0",
        };
        assert_eq!((h.name.as_str(), h.version.as_str()), (lib, version));
        assert!(h.build.starts_with("plain, "), "{}", h.build);
        let c = caps(driver);
        assert_eq!(c.validate(), Ok(()), "{lib}");
        assert_eq!(
            c.ops.iter().copied().collect::<Vec<_>>(),
            [Op::Parse, Op::Verify, Op::Path]
        );
        let fields = [
            Field::Serial,
            Field::Issuer,
            Field::Subject,
            Field::Validity,
            Field::Spki,
            Field::Extensions,
        ];
        assert_eq!(
            c.fields.iter().copied().collect::<Vec<_>>(),
            fields,
            "{lib}"
        );
        assert!(c.has(Feature::RejectsTrailingData));
        assert!(c.has(Feature::PolicyExtensions), "{lib}");
        for alg in SigAlg::ALL {
            let want = !undeclared(lib).contains(&alg);
            assert_eq!(
                c.sig_algs.contains_key(&(Op::Verify, alg)),
                want,
                "{lib} {alg:?}"
            );
        }
    });
}

// ---- Parse ----

/// Each library recognises the four policy extensions (its
/// `X509_supported_extension`), and parse and verify never look at the
/// critical flag, so a conforming certificate with one of them critical is
/// accepted: the library declares `PolicyExtensions`.
#[test]
fn a_critical_policy_extension_is_accepted_by_parse_and_verify() {
    let pool = KeyPool::new(POOL_SEED);
    let (case, spki) = (0..=200)
        .map(|seed| conforming(&pool, KeyKind::Ed25519, seed))
        .find(|(case, _)| has_critical_policy_extension(&case.der))
        .expect("a conforming case with a critical policy extension in 201 seeds");
    each_lib(|lib, driver| {
        assert!(caps(driver).has(Feature::PolicyExtensions), "{lib}");
        let parsed = parse_of(driver, &case.der);
        assert!(accepted(&parsed), "{lib}: {parsed:?}");
        let verified = verify_of(driver, &case.der, &spki);
        assert!(accepted(&verified), "{lib}: {verified:?}");
    });
}

#[test]
fn parse_reports_the_readers_view_of_every_key_kind() {
    let pool = KeyPool::new(POOL_SEED);
    each_lib(|lib, driver| {
        for kind in kinds() {
            for seed in 0..seeds(kind) {
                let (case, _) = conforming(&pool, kind, seed);
                let at = format!("{lib} {kind:?} seed {seed}");
                let Verdict::Accept(Response::Parsed(view)) = parse_of(driver, &case.der) else {
                    panic!("{at}: not accepted");
                };
                let want = expected(&case.der);
                assert_eq!(view.serial.as_deref(), Some(want.serial.as_slice()), "{at}");
                let issuer = view.issuer.as_ref().expect("issuer");
                let subject = view.subject.as_ref().expect("subject");
                assert_eq!(issuer.der, want.issuer, "{at}");
                assert_eq!(subject.der, want.subject, "{at}");
                let provenance = name_provenance(lib);
                assert_eq!(issuer.provenance, provenance, "{at}");
                assert_eq!(subject.provenance, provenance, "{at}");
                let validity = view.validity.as_ref().expect("validity");
                assert_eq!(validity.not_before.unix, want.not_before.0, "{at}");
                assert_eq!(validity.not_after.unix, want.not_after.0, "{at}");
                assert_eq!(
                    validity.not_before.tlv.as_deref(),
                    Some(want.not_before.1.as_slice()),
                    "{at}"
                );
                assert_eq!(
                    validity.not_after.tlv.as_deref(),
                    Some(want.not_after.1.as_slice()),
                    "{at}"
                );
                assert_eq!(view.spki.as_deref(), Some(want.spki.as_slice()), "{at}");
                let got: Vec<_> = view
                    .extensions
                    .as_ref()
                    .expect("extensions")
                    .iter()
                    .map(|e| (e.oid.clone(), e.critical, e.value.clone()))
                    .collect();
                assert_eq!(got, want.extensions, "{at}");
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
    });
}

/// How `lib` reports a name: BoringSSL encodes it again from what it
/// parsed, which is the bytes received only for a name in DER.
fn name_provenance(lib: &str) -> Provenance {
    if lib == "boringssl" {
        Provenance::Reencoded
    } else {
        Provenance::Original
    }
}

#[test]
fn a_name_is_reported_with_the_provenance_of_its_bytes() {
    let universal =
        |constructed, number, body| Node::new(tag(Class::Universal, constructed, number), body);
    let attribute = |type_last: u8| {
        universal(
            true,
            16,
            Body::Constructed(vec![
                universal(false, 6, Body::Primitive(vec![0x55, 0x04, type_last])),
                universal(false, 12, Body::Primitive(b"a".to_vec())),
            ]),
        )
    };
    // organizationName before commonName, which DER sorts first.
    let rdn = universal(
        true,
        17,
        Body::Constructed(vec![attribute(0x0a), attribute(0x03)]),
    );
    let name = universal(true, 16, Body::Constructed(vec![rdn]));
    let given = encode(&name, &EncodeLimits::default()).expect("encodes");
    let der = edited(|c| *at(c, &[0, 5]) = name.clone());
    assert!(
        der.windows(given.len()).any(|w| w == given.as_slice()),
        "the SET OF is kept unsorted"
    );
    each_lib(|lib, driver| {
        let view = view_of(driver, &der).unwrap_or_else(|| panic!("{lib}: not accepted"));
        let subject = view.subject.expect("subject");
        assert_eq!(subject.provenance, name_provenance(lib), "{lib}");
        assert_eq!(
            subject.der == given,
            subject.provenance == Provenance::Original,
            "{lib}"
        );
    });
}

/// The view of the parse of `der` if it is accepted.
fn view_of(driver: &mut Subprocess, der: &[u8]) -> Option<certfuzz_adapter::FieldView> {
    match parse_of(driver, der) {
        Verdict::Accept(Response::Parsed(view)) => Some(*view),
        _ => None,
    }
}

#[test]
fn serials_are_reported_as_their_content_octets_whatever_the_sign() {
    each_lib(|lib, driver| {
        for content in [
            vec![0x05],
            vec![0x00],
            vec![0x00, 0x80],
            vec![0x80],
            vec![0xff],
            vec![0xff, 0x7f],
            vec![0xfe, 0x00],
            vec![0x7f; 40],
            vec![0x80; 25],
        ] {
            let der = edited(|c| at(c, &[0, 1]).body = Body::Primitive(content.clone()));
            let view = view_of(driver, &der).unwrap_or_else(|| panic!("{lib}: {content:02x?}"));
            assert_eq!(view.serial.as_deref(), Some(content.as_slice()), "{lib}");
        }
    });
}

#[test]
fn extensions_keep_their_order_duplicates_and_critical_flags() {
    each_lib(|lib, driver| {
        let base = edited(|_| {});
        let want = expected(&base).extensions;
        let doubled = edited(|c| {
            let list = children(c, &[0, 7, 0]);
            let copy = list[1].clone();
            list.insert(1, copy);
        });
        let view = view_of(driver, &doubled).expect("accepted");
        let got: Vec<_> = view
            .extensions
            .expect("extensions")
            .into_iter()
            .map(|e| (e.oid, e.critical, e.value))
            .collect();
        let mut with_copy = want.clone();
        with_copy.insert(1, want[1].clone());
        assert_eq!(got, with_copy, "{lib}");
        let empty = edited(|c| children(c, &[0, 7, 0]).clear());
        assert_eq!(
            view_of(driver, &empty).expect("accepted").extensions,
            Some(vec![]),
            "{lib}"
        );
        // A critical flag written as 01 is a TRUE to the libraries that take it.
        let one = edited(|c| {
            let ext = children(c, &[0, 7, 0, 0]);
            let boolean = Node::new(tag(Class::Universal, false, 1), Body::Primitive(vec![1]));
            if ext.len() == 3 {
                ext[1] = boolean;
            } else {
                ext.insert(1, boolean);
            }
        });
        let view = view_of(driver, &one).expect("accepted");
        assert!(view.extensions.expect("extensions")[0].critical, "{lib}");
    });
}

#[test]
fn times_are_read_as_the_library_reads_them() {
    each_lib(|lib, driver| {
        for (text, number) in [
            (&b"500101000000Z"[..], 23),
            (b"491231235959Z", 23),
            (b"691231235959Z", 23),
            (b"19500101000000Z", 24),
            (b"20500101000000Z", 24),
            (b"21001231235959Z", 24),
        ] {
            let der = edited(|c| {
                children(c, &[0, 4])[0] = Node::new(
                    tag(Class::Universal, false, number),
                    Body::Primitive(text.to_vec()),
                );
            });
            let view = view_of(driver, &der).unwrap_or_else(|| panic!("{lib}: {text:?}"));
            let validity = view.validity.expect("validity");
            assert_eq!(validity.not_before.unix, unix(text), "{lib} {text:?}");
            let mut tlv = vec![
                u8::try_from(number).expect("small"),
                u8::try_from(text.len()).expect("small"),
            ];
            tlv.extend_from_slice(text);
            assert_eq!(validity.not_before.tlv, Some(tlv), "{lib}");
        }
    });
}

/// A non-minimal length where DER wants the short form: the libraries that
/// take it must report the Name as the input has it.
#[test]
fn names_are_the_bytes_of_the_input_even_when_they_are_not_der() {
    let variants: Vec<(&str, Vec<u8>)> = vec![
        (
            "issuer RDN with a two-octet length",
            edited(|c| at(c, &[0, 3, 0]).encoding.length = LengthForm::Long { octets: 2 }),
        ),
        (
            "subject with a long-form length",
            edited(|c| at(c, &[0, 5]).encoding.length = LengthForm::Long { octets: 3 }),
        ),
        (
            "issuer with the high-tag form",
            edited(|c| at(c, &[0, 3]).encoding.tag_form = TagForm::HighForm { padding: 0 }),
        ),
    ];
    each_lib(|lib, driver| {
        for (name, der) in &variants {
            let Some(view) = view_of(driver, der) else {
                eprintln!("{lib}: rejects {name}");
                continue;
            };
            let want = expected(der);
            eprintln!("{lib}: accepts {name}");
            let issuer = view.issuer.expect("issuer");
            assert_eq!(issuer.der, want.issuer, "{lib}: {name}");
            assert_eq!(issuer.provenance, Provenance::Original);
            assert_eq!(
                view.subject.expect("subject").der,
                want.subject,
                "{lib}: {name}"
            );
        }
    });
}

#[test]
fn trailing_data_is_rejected_for_parse_and_verify() {
    let pool = KeyPool::new(POOL_SEED);
    let (case, spki) = conforming(&pool, KeyKind::Ed25519, 1);
    each_lib(|lib, driver| {
        let mut der = case.der.clone();
        assert!(accepted(&parse_of(driver, &der)));
        der.push(0);
        for v in [parse_of(driver, &der), verify_of(driver, &der, &spki)] {
            let Verdict::Reject(reject) = v else {
                panic!("{lib}: accepted trailing data");
            };
            assert_eq!(reject.class, RejectClass::Encoding, "{lib}");
            assert!(reject.detail.contains("trailing"), "{}", reject.detail);
            // The shim's reject, which the differential marks as such
            // (`TargetReport::adapter_reject`).
            assert!(
                reject.detail.starts_with(ADAPTER_DETAIL_PREFIX),
                "{}",
                reject.detail
            );
        }
        let mut padded = spki.clone();
        padded.push(0);
        let Verdict::Reject(reject) = verify_of(driver, &case.der, &padded) else {
            panic!("{lib}: accepted trailing data after the SPKI");
        };
        assert_eq!(reject.class, RejectClass::Encoding, "{lib}");
        assert!(
            reject.detail.starts_with(ADAPTER_DETAIL_PREFIX),
            "{}",
            reject.detail
        );
    });
}

#[test]
fn garbage_is_rejected_with_a_class_and_the_librarys_text() {
    each_lib(|lib, driver| {
        for der in [
            &b""[..],
            &[0x30],
            &[0x30, 0x03, 0x01, 0x01, 0xff],
            &[0xff; 40],
            &[0x30, 0x84, 0xff, 0xff, 0xff, 0xff],
        ] {
            let Verdict::Reject(reject) = parse_of(driver, der) else {
                panic!("{lib}: accepted {der:?}");
            };
            assert!(!reject.detail.is_empty(), "{lib}");
            assert!(
                matches!(reject.class, RejectClass::Encoding | RejectClass::Structure),
                "{lib}: {reject:?}"
            );
        }
        let Verdict::Reject(reject) = parse_of(driver, &[0x30, 0x00]) else {
            panic!("{lib}");
        };
        // The text is the library's own.
        assert!(reject.detail.contains("error:"), "{lib}: {}", reject.detail);
    });
}

// ---- Verify ----

/// How each algorithm is produced, with the key kinds to try.
fn recipes() -> Vec<(SigAlg, Vec<KeyKind>, Option<SignatureAlgorithm>)> {
    let rsa = |sizes: &[u16]| sizes.iter().map(|&b| KeyKind::Rsa(b)).collect::<Vec<_>>();
    let pkcs1 = |h| Some(SignatureAlgorithm::RsaPkcs1(h));
    let pss = |h| Some(SignatureAlgorithm::RsaPss(h));
    let own = |alg, kind| (alg, vec![kind], None);
    vec![
        (
            SigAlg::RsaPkcs1Sha1,
            rsa(&[512, 1024, 2048, 4096]),
            pkcs1(Hash::Sha1),
        ),
        (
            SigAlg::RsaPkcs1Sha256,
            rsa(&[512, 1024, 2048, 3072, 4096]),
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
        (
            SigAlg::RsaPssSha1,
            rsa(&[512, 1024, 2048, 4096]),
            pss(Hash::Sha1),
        ),
        (
            SigAlg::RsaPssSha256,
            rsa(&[1024, 2048, 3072, 4096]),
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
fn recipes_cover_every_algorithm() {
    let mut covered: Vec<SigAlg> = recipes().iter().map(|r| r.0).collect();
    covered.sort();
    let mut all = SigAlg::ALL.to_vec();
    all.sort();
    assert_eq!(covered, all);
}

/// Every declared algorithm verifies a signature of it at the key sizes
/// tried, a wrong key gives a Signature reject, and an algorithm that is not
/// declared is not verified.
#[test]
fn verify_accepts_every_declared_algorithm_and_only_those() {
    let pool = KeyPool::new(POOL_SEED);
    each_lib(|lib, driver| {
        let c = caps(driver).clone();
        for (alg, kinds, algorithm) in recipes() {
            for kind in kinds {
                let bits = key_bits(kind);
                let at = format!("{lib} {alg:?} {kind:?}");
                let (der, spki) = signed(&pool, kind, algorithm, 3);
                let got = verify_of(driver, &der, &spki);
                if !c.supports(Op::Verify, alg, bits) {
                    assert!(undeclared(lib).contains(&alg), "{at}: undeclared size");
                    let Verdict::Reject(reject) = got else {
                        panic!("{at}: verified although not declared");
                    };
                    assert_eq!(
                        reject.class,
                        RejectClass::Algorithm,
                        "{at}: {}",
                        reject.detail
                    );
                    continue;
                }
                assert_eq!(got, Verdict::Accept(Response::Verified), "{at}");
                let other = (0..8u8)
                    .map(|i| spki_of(pool.signer(kind, i).expect("a key")))
                    .find(|s| *s != spki)
                    .expect("a different key");
                let Verdict::Reject(reject) = verify_of(driver, &der, &other) else {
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
    });
}

/// The minimum of every declared RSA range is the smallest key whose
/// signature fits (verifies there), and, where a signature fits below it,
/// that is rejected.
#[test]
fn the_declared_rsa_minimums_are_exact() {
    let algorithms = [
        (
            SigAlg::RsaPkcs1Sha1,
            SignatureAlgorithm::RsaPkcs1(Hash::Sha1),
        ),
        (
            SigAlg::RsaPkcs1Sha256,
            SignatureAlgorithm::RsaPkcs1(Hash::Sha256),
        ),
        (
            SigAlg::RsaPkcs1Sha384,
            SignatureAlgorithm::RsaPkcs1(Hash::Sha384),
        ),
        (
            SigAlg::RsaPkcs1Sha512,
            SignatureAlgorithm::RsaPkcs1(Hash::Sha512),
        ),
        (SigAlg::RsaPssSha1, SignatureAlgorithm::RsaPss(Hash::Sha1)),
        (
            SigAlg::RsaPssSha256,
            SignatureAlgorithm::RsaPss(Hash::Sha256),
        ),
        (
            SigAlg::RsaPssSha384,
            SignatureAlgorithm::RsaPss(Hash::Sha384),
        ),
        (
            SigAlg::RsaPssSha512,
            SignatureAlgorithm::RsaPss(Hash::Sha512),
        ),
    ];
    each_lib(|lib, driver| {
        let c = caps(driver).clone();
        for (alg, algorithm) in algorithms {
            let Some(Some(sizes)) = c.sig_algs.get(&(Op::Verify, alg)) else {
                continue;
            };
            let min = usize::try_from(sizes.min_bits).expect("small");
            let (der, spki) = rsa_certificate(min, algorithm)
                .unwrap_or_else(|| panic!("{lib} {alg:?}: no signature at {min} bits"));
            assert_eq!(
                verify_of(driver, &der, &spki),
                Verdict::Accept(Response::Verified),
                "{lib} {alg:?} at {min}"
            );
            if let Some((der, spki)) = rsa_certificate(min - 1, algorithm) {
                let v = verify_of(driver, &der, &spki);
                assert!(!accepted(&v), "{lib} {alg:?} verified at {}", min - 1);
            }
        }
    });
}

/// DER of an unsigned integer.
fn integer(octets: &[u8]) -> Vec<u8> {
    let mut contents = Vec::new();
    if octets.first().is_none_or(|&b| b >= 0x80) {
        contents.push(0);
    }
    contents.extend_from_slice(octets);
    tlv(0x02, &contents)
}

fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let len = contents.len();
    let header = match len {
        0..=127 => vec![tag, u8::try_from(len).expect("short")],
        128..=255 => vec![tag, 0x81, u8::try_from(len).expect("short")],
        _ => {
            let n = u16::try_from(len).expect("fits");
            [&[tag, 0x82][..], &n.to_be_bytes()].concat()
        }
    };
    [&header[..], contents].concat()
}

/// A certificate and an issuer SPKI whose RSA modulus has `bits` bits (not a
/// product of primes), with a signature value of the length of the modulus:
/// a verifier gets as far as the modulus check, whatever the signature is.
fn fake_modulus(bits: usize) -> (Vec<u8>, Vec<u8>) {
    let len = bits.div_ceil(8);
    let mut n = vec![0xa5; len];
    n[0] = 1 << ((bits - 1) % 8);
    *n.last_mut().expect("a modulus") |= 1;
    let rsa_key = tlv(0x30, &[integer(&n), integer(&[1, 0, 1])].concat());
    let rsa_oid = tlv(
        0x06,
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01],
    );
    let algorithm = tlv(0x30, &[rsa_oid, vec![0x05, 0x00]].concat());
    let spki = tlv(
        0x30,
        &[algorithm, tlv(0x03, &[&[0u8][..], &rsa_key].concat())].concat(),
    );
    let (der, _) =
        rsa_certificate(1024, SignatureAlgorithm::RsaPkcs1(Hash::Sha256)).expect("signs");
    let mut tree = parse(&der, Limits::default())
        .expect("parses")
        .to_node()
        .expect("one root");
    let mut signature = vec![0u8; len];
    signature[len - 1] = 1;
    at(&mut tree, &[2]).body = Body::Primitive([&[0u8][..], &signature].concat());
    (
        encode(&tree, &EncodeLimits::default()).expect("encodes"),
        spki,
    )
}

#[test]
fn the_rsa_modulus_limit_is_16384_bits() {
    each_lib(|lib, driver| {
        let (der, spki) = fake_modulus(16384);
        let Verdict::Reject(at_limit) = verify_of(driver, &der, &spki) else {
            panic!("{lib}: a made-up signature verified");
        };
        assert_eq!(
            at_limit.class,
            RejectClass::Signature,
            "{lib}: {}",
            at_limit.detail
        );
        let (der, spki) = fake_modulus(16385);
        let Verdict::Reject(over) = verify_of(driver, &der, &spki) else {
            panic!("{lib}: a made-up signature verified");
        };
        assert_eq!(over.class, RejectClass::Algorithm, "{lib}: {}", over.detail);
        assert!(
            over.detail
                .to_lowercase()
                .replace('_', " ")
                .contains("modulus too large"),
            "{}",
            over.detail
        );
    });
}

/// The largest real key of the declaration that is worth the time: 8192 bits
/// (generating it takes a while).
#[test]
#[ignore = "generates an 8192-bit RSA key"]
fn an_8192_bit_key_verifies() {
    let (der, spki) =
        rsa_certificate(8192, SignatureAlgorithm::RsaPkcs1(Hash::Sha256)).expect("signs");
    each_lib(|lib, driver| {
        assert_eq!(
            verify_of(driver, &der, &spki),
            Verdict::Accept(Response::Verified),
            "{lib}"
        );
    });
}

// ---- Robustness ----

/// Mutated certificates go through parse and verify of every library; none
/// may crash, hang or break the contract. A crash is a finding: the input is
/// in the message.
#[test]
fn mutated_certificates_do_not_crash_the_libraries() {
    let pool = KeyPool::new(POOL_SEED);
    let bases: Vec<(Vec<u8>, Vec<u8>)> = [
        KeyKind::Ed25519,
        KeyKind::Ecdsa(Curve::P256),
        KeyKind::Rsa(2048),
    ]
    .into_iter()
    .map(|kind| {
        let (case, spki) = conforming(&pool, kind, 7);
        (case.der, spki)
    })
    .collect();
    // CERTFUZZ_C_MUTATIONS raises the count for a longer manual run.
    let mutations: usize = std::env::var("CERTFUZZ_C_MUTATIONS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1500);
    each_lib(|lib, driver| {
        let mut rng = Rng::new(0x5eed);
        let mut batch = Vec::new();
        for (base, spki) in &bases {
            for _ in 0..mutations {
                let mut der = base.clone();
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
                batch.push((der, spki.clone()));
            }
        }
        let requests: Vec<Request<'_>> = batch
            .iter()
            .flat_map(|(der, spki)| {
                [
                    Request::Parse { der },
                    Request::Verify {
                        cert: der,
                        issuer_spki: spki,
                    },
                ]
            })
            .collect();
        let outcomes = driver.run(&requests);
        let mut accepted_count = 0;
        for (request, outcome) in requests.iter().zip(&outcomes) {
            match outcome {
                Outcome::Returned(Verdict::Accept(_)) => accepted_count += 1,
                Outcome::Returned(Verdict::Reject(reject)) => {
                    assert!(
                        !reject.detail.contains("cannot find the SPKI"),
                        "{lib}: the shim cannot place the SPKI of an input the library parsed: {reject:?}"
                    );
                }
                Outcome::Returned(_) => {}
                other => {
                    let input = match request {
                        Request::Parse { der } => hex(der),
                        Request::Verify { cert, issuer_spki } => {
                            format!("{} with spki {}", hex(cert), hex(issuer_spki))
                        }
                        Request::Path { .. } => unreachable!("the test sends no path"),
                    };
                    panic!("{lib}: {other:?} on {input}");
                }
            }
        }
        assert_eq!(driver.restarts(), 0, "{lib}");
        eprintln!(
            "{lib}: accepted {accepted_count} of {} mutated requests",
            requests.len()
        );
    });
}

// ---- The behaviours of findings.md (X1 to X13) ----

/// `behaviour<TAB>variant<TAB>outcome` of every library, in the order of
/// [`cases`]: the table of `docs/design/findings.md`.
fn x_table(lib: &str, driver: &mut Subprocess) -> String {
    let _ = lib;
    cases()
        .into_iter()
        .map(|(id, variant, der)| {
            let text = match parse_of(driver, &der) {
                Verdict::Accept(_) => "accept".to_owned(),
                Verdict::Reject(r) => format!("reject {:?}", r.class),
                other => panic!("{other:?}"),
            };
            format!("{id}\t{variant}\t{text}\n")
        })
        .collect()
}

#[test]
#[ignore = "prints the tables pinned below"]
fn print_x_tables() {
    each_lib(|lib, driver| eprintln!("=={lib}\n{}", x_table(lib, driver)));
}

#[test]
fn x_behaviours_through_the_c_libraries() {
    each_lib(|lib, driver| {
        let got = x_table(lib, driver);
        let want = match lib {
            "aws-lc" | "aws-lc-5.12" | "aws-lc-fips-3.6" => X_AWS_LC,
            "openssl" => X_OPENSSL,
            _ => X_BORINGSSL,
        };
        assert_eq!(got, want, "{lib}");
    });
}

const X_AWS_LC: &str = "\
X1	bytes after signatureValue inside the Certificate SEQUENCE	reject Encoding
X2	extra element in issuer Name	reject Encoding
X2	extra element in SPKI	reject Encoding
X2	extra element in an Extension	reject Encoding
X3	[3] declares 1	reject Encoding
X3	[3] declares 127	reject Encoding
X4	extension 0 (OID 551d13) twice	accept
X4	extension 1 (OID 551d0f) twice	accept
X4	extension 2 (OID 551d25) twice	accept
X4	extension 3 (OID 551d0e) twice	accept
X4	extension 4 (OID 551d23) twice	accept
X4	extension 5 (OID 551d1e) twice	accept
X4	extension 6 (OID 2b06010505070101) twice	accept
X4	extension 7 (OID 2b0601040181fd5901) twice	accept
X5	empty Extensions SEQUENCE	accept
X6	serial tagged [2]	reject Structure
X6	serial high-tag form 1f 02	reject Encoding
X6	serial with the constructed bit	reject Structure
X6	serial indefinite length	reject Encoding
X6	empty serial	reject Encoding
X6	padded serial 00 00 05	reject Encoding
X6	negative serial	accept
X6	40-octet serial	accept
X7	issuer SEQUENCE with high-tag form 3f 10	reject Encoding
X8	UTCTime with offset	reject Time
X8	UTCTime without seconds	reject Time
X8	GeneralizedTime with fractions	reject Time
X9	critical BOOLEAN TRUE as 01	accept
X9	explicit critical FALSE (DEFAULT encoded)	accept
X10	TBS signature differs from the outer signatureAlgorithm	accept
";
const X_OPENSSL: &str = "\
X1	bytes after signatureValue inside the Certificate SEQUENCE	reject Encoding
X2	extra element in issuer Name	reject Encoding
X2	extra element in SPKI	reject Encoding
X2	extra element in an Extension	reject Encoding
X3	[3] declares 1	reject Encoding
X3	[3] declares 127	reject Encoding
X4	extension 0 (OID 551d13) twice	accept
X4	extension 1 (OID 551d0f) twice	accept
X4	extension 2 (OID 551d25) twice	accept
X4	extension 3 (OID 551d0e) twice	accept
X4	extension 4 (OID 551d23) twice	accept
X4	extension 5 (OID 551d1e) twice	accept
X4	extension 6 (OID 2b06010505070101) twice	accept
X4	extension 7 (OID 2b0601040181fd5901) twice	accept
X5	empty Extensions SEQUENCE	accept
X6	serial tagged [2]	reject Structure
X6	serial high-tag form 1f 02	accept
X6	serial with the constructed bit	reject Structure
X6	serial indefinite length	reject Encoding
X6	empty serial	reject Structure
X6	padded serial 00 00 05	reject Encoding
X6	negative serial	accept
X6	40-octet serial	accept
X7	issuer SEQUENCE with high-tag form 3f 10	accept
X8	UTCTime with offset	accept
X8	UTCTime without seconds	reject Structure
X8	GeneralizedTime with fractions	accept
X9	critical BOOLEAN TRUE as 01	accept
X9	explicit critical FALSE (DEFAULT encoded)	accept
X10	TBS signature differs from the outer signatureAlgorithm	accept
";
const X_BORINGSSL: &str = "\
X1	bytes after signatureValue inside the Certificate SEQUENCE	reject Encoding
X2	extra element in issuer Name	reject Encoding
X2	extra element in SPKI	reject Encoding
X2	extra element in an Extension	reject Encoding
X3	[3] declares 1	reject Encoding
X3	[3] declares 127	reject Encoding
X4	extension 0 (OID 551d13) twice	accept
X4	extension 1 (OID 551d0f) twice	accept
X4	extension 2 (OID 551d25) twice	accept
X4	extension 3 (OID 551d0e) twice	accept
X4	extension 4 (OID 551d23) twice	accept
X4	extension 5 (OID 551d1e) twice	accept
X4	extension 6 (OID 2b06010505070101) twice	accept
X4	extension 7 (OID 2b0601040181fd5901) twice	accept
X5	empty Extensions SEQUENCE	accept
X6	serial tagged [2]	reject Encoding
X6	serial high-tag form 1f 02	reject Encoding
X6	serial with the constructed bit	reject Encoding
X6	serial indefinite length	reject Encoding
X6	empty serial	reject Encoding
X6	padded serial 00 00 05	reject Encoding
X6	negative serial	accept
X6	40-octet serial	accept
X7	issuer SEQUENCE with high-tag form 3f 10	reject Encoding
X8	UTCTime with offset	reject Time
X8	UTCTime without seconds	reject Encoding
X8	GeneralizedTime with fractions	reject Encoding
X9	critical BOOLEAN TRUE as 01	accept
X9	explicit critical FALSE (DEFAULT encoded)	accept
X10	TBS signature differs from the outer signatureAlgorithm	accept
";

/// The differential over the C workers that are built: the verify outcomes of
/// forced catalog entries.
fn c_differential() -> (Vec<String>, Differential<SubprocessDriver>) {
    let unreproduced = Unreproduced::default();
    let mut names = Vec::new();
    let mut drivers = Vec::new();
    for lib in LIBS {
        if let Some(driver) = driver(lib) {
            names.push(lib.to_owned());
            drivers.push(SubprocessDriver::new(driver, &unreproduced));
        }
    }
    (names, Differential::new(drivers))
}

fn entry_index(label: &str) -> usize {
    catalog()
        .iter()
        .position(|entry| entry.label.id == label)
        .unwrap_or_else(|| panic!("{label} is not in the catalog"))
}

/// How many of `cases` forced cases of the catalog entry `label` each
/// library accepted and rejected in verify, as `(accepted, rejected,
/// otherwise)`.
fn forced_verify(kind: KeyKind, label: &str, cases: u64) -> Vec<(String, [usize; 3])> {
    use certfuzz::diff::Observed;
    let name = kind.config_name();
    let config = format!(
        "rfc5280;subject={name};issuer={name};violations=entry={}",
        entry_index(label)
    );
    let profile = profile_from_config(&config).expect("a profile");
    let pool = KeyPool::new(POOL_SEED);
    let made: Vec<Case> = (1..=cases)
        .filter_map(|seed| {
            profile
                .generate(&mut TestCase::random(seed, Budget::default()), &pool)
                .ok()
        })
        .collect();
    let (names, mut differential) = c_differential();
    let results = differential.run_cases(&pool, &made);
    let mut counts = vec![[0usize; 3]; names.len()];
    for result in &results {
        for (i, target) in result.targets.iter().enumerate() {
            let slot = match &target.verify {
                Some(Observed::Ran(Outcome::Returned(Verdict::Accept(_)))) => 0,
                Some(Observed::Ran(Outcome::Returned(Verdict::Reject(_)))) => 1,
                _ => 2,
            };
            counts[i][slot] += 1;
        }
    }
    names.into_iter().zip(counts).collect()
}

/// X10 to X13 of `docs/design/findings.md`, which are about verification: 60
/// forced cases of the catalog entry each, `[accepted, rejected, not run]`.
#[test]
fn x10_to_x13_through_the_c_libraries() {
    let all = |counts: [usize; 3]| {
        LIBS.iter()
            .filter(|lib| worker(lib).is_some())
            .map(|lib| ((*lib).to_owned(), counts))
            .collect::<Vec<_>>()
    };
    let rejected = all([0, 60, 0]);
    let accepted = all([60, 0, 0]);
    // The TBS and the outer algorithm differ: all three compare them.
    assert_eq!(
        forced_verify(KeyKind::Ed25519, "pki.algorithm.mismatch", 60),
        rejected
    );
    // PSS parameters that do not say what the signature used.
    assert_eq!(
        forced_verify(KeyKind::Rsa(2048), "pki.algorithm.pss-params-mismatch", 60),
        rejected
    );
    // An issuer SPKI that names another algorithm than its key.
    for kind in [
        KeyKind::Ed25519,
        KeyKind::Ecdsa(Curve::P256),
        KeyKind::Rsa(2048),
    ] {
        assert_eq!(
            forced_verify(kind, "pki.spki.algorithm-key-mismatch", 60),
            rejected,
            "{kind:?}"
        );
    }
    // P-256 with SHA-384 or SHA-512: the hash of the identifier is used, so
    // the signature verifies (x509-parser verifies the SHA-384 case only).
    assert_eq!(
        forced_verify(
            KeyKind::Ecdsa(Curve::P256),
            "pki.signature.ecdsa-hash-mismatch",
            60
        ),
        accepted
    );
}

/// The generator's `tag.high-form` deviation reaches the `[0]` of the version
/// (`bf 00`), which OpenSSL accepts: its view must still be found in the input.
#[test]
fn a_high_form_version_from_the_generator_is_not_a_shim_reject() {
    let config = format!(
        "rfc5280;subject=ed25519;issuer=ed25519;violations=entry={}",
        catalog().len()
            + deviations()
                .iter()
                .position(|d| d.id == "tag.high-form")
                .expect("the deviation exists")
    );
    let profile = profile_from_config(&config).expect("a profile");
    let pool = KeyPool::new(POOL_SEED);
    let high_version = |der: &[u8]| {
        let parsed = parse(der, Limits::default()).expect("parses");
        let cert = parsed.node(parsed.roots()[0]).expect("node");
        let tbs = parsed.node(parsed.children(cert)[0]).expect("node");
        let version = parsed.node(parsed.children(tbs)[0]).expect("node");
        is(version, Class::ContextSpecific, 0) && parsed.tlv_bytes(version)[0] == 0xbf
    };
    let mut hit = false;
    each_lib(|lib, driver| {
        for seed in 1..=400 {
            let Ok(case) = profile.generate(&mut TestCase::random(seed, Budget::default()), &pool)
            else {
                continue;
            };
            let high = high_version(&case.der);
            if let Verdict::Reject(reject) = parse_of(driver, &case.der) {
                assert!(
                    !reject.detail.starts_with("shim:"),
                    "{lib}: seed {seed}: {}",
                    reject.detail
                );
            } else if lib == "openssl" {
                hit |= high;
            }
        }
    });
    if worker("openssl").is_some() {
        assert!(
            hit,
            "OpenSSL accepted no certificate with a high-form version"
        );
    }
}

/// AWS-LC and OpenSSL accept lengths that DER does not and keep the decoded
/// value: the SPKI and the times must still be the octets of the input.
#[test]
fn the_spki_and_the_times_are_the_octets_of_the_input_when_they_are_not_der() {
    let pool = KeyPool::new(POOL_SEED);
    let (case, _) = conforming(&pool, KeyKind::Rsa(2048), 1);
    let edit = |f: &dyn Fn(&mut Node)| {
        let mut tree = parse(&case.der, Limits::default())
            .expect("parses")
            .to_node()
            .expect("one root");
        f(&mut tree);
        encode(&tree, &EncodeLimits::default()).expect("encodes")
    };
    let long = |octets| LengthForm::Long { octets };
    let variants: Vec<(&str, Vec<u8>)> = vec![
        (
            "SPKI with a long length",
            edit(&|c| at(c, &[0, 6]).encoding.length = long(3)),
        ),
        (
            "AlgorithmIdentifier with a long length",
            edit(&|c| at(c, &[0, 6, 0]).encoding.length = long(2)),
        ),
        (
            "OID with a long length",
            edit(&|c| at(c, &[0, 6, 0, 0]).encoding.length = long(2)),
        ),
        (
            "NULL with a long length",
            edit(&|c| at(c, &[0, 6, 0, 1]).encoding.length = long(2)),
        ),
        (
            "absent NULL",
            edit(&|c| children(c, &[0, 6, 0]).truncate(1)),
        ),
        (
            "notBefore with a long length",
            edit(&|c| at(c, &[0, 4, 0]).encoding.length = long(2)),
        ),
        (
            "notAfter with a long length",
            edit(&|c| at(c, &[0, 4, 1]).encoding.length = long(4)),
        ),
        (
            "validity with an indefinite length",
            edit(&|c| at(c, &[0, 4]).encoding.length = LengthForm::Indefinite { eoc: true }),
        ),
        (
            "TBS with an indefinite length",
            edit(&|c| at(c, &[0]).encoding.length = LengthForm::Indefinite { eoc: true }),
        ),
        (
            "version with a high-form tag",
            edit(&|c| at(c, &[0, 0]).encoding.tag_form = TagForm::HighForm { padding: 0 }),
        ),
        (
            "version with a high-form tag padded past five octets",
            edit(&|c| at(c, &[0, 0]).encoding.tag_form = TagForm::HighForm { padding: 7 }),
        ),
        (
            "serial with a high-form tag padded past five octets",
            edit(&|c| at(c, &[0, 1]).encoding.tag_form = TagForm::HighForm { padding: 40 }),
        ),
        (
            "serial with more than eight length octets",
            edit(&|c| at(c, &[0, 1]).encoding.length = long(9)),
        ),
        (
            "SPKI with more than eight length octets",
            edit(&|c| at(c, &[0, 6]).encoding.length = long(20)),
        ),
        (
            "notAfter with more than eight length octets",
            edit(&|c| at(c, &[0, 4, 1]).encoding.length = long(12)),
        ),
        (
            "indefinite lengths nested deeper than 32",
            edit(&|c| {
                let indefinite = LengthForm::Indefinite { eoc: true };
                let mut inner = Node::new(tag(Class::Universal, false, 5), Body::Primitive(vec![]));
                for _ in 0..40 {
                    let mut seq = Node::new(
                        tag(Class::Universal, true, 16),
                        Body::Constructed(vec![inner]),
                    );
                    seq.encoding.length = indefinite;
                    inner = seq;
                }
                children(c, &[0, 5, 0, 0]).truncate(1);
                children(c, &[0, 5, 0, 0]).push(inner);
                for path in [&[0][..], &[0, 5], &[0, 5, 0], &[0, 5, 0, 0]] {
                    at(c, path).encoding.length = indefinite;
                }
            }),
        ),
    ];
    let mut accepting = std::collections::BTreeMap::new();
    let mut openssl_accepted = Vec::new();
    each_lib(|lib, driver| {
        for (name, der) in &variants {
            let view = match parse_of(driver, der) {
                Verdict::Accept(Response::Parsed(view)) => *view,
                // A reject is the library's to give; one of the shim's is a
                // part that it could not find.
                Verdict::Reject(reject) => {
                    assert!(
                        !reject.detail.starts_with("shim:"),
                        "{lib}: {name}: {}",
                        reject.detail
                    );
                    continue;
                }
                other => panic!("{lib}: {name}: {other:?}"),
            };
            *accepting.entry(lib.to_owned()).or_insert(0) += 1;
            if lib == "openssl" {
                openssl_accepted.push(*name);
            }
            let want = expected(der);
            assert_eq!(
                view.spki.as_deref(),
                Some(want.spki.as_slice()),
                "{lib}: {name}"
            );
            let validity = view.validity.expect("validity");
            assert_eq!(
                validity.not_before.tlv.as_deref(),
                Some(want.not_before.1.as_slice()),
                "{lib}: {name}"
            );
            assert_eq!(
                validity.not_after.tlv.as_deref(),
                Some(want.not_after.1.as_slice()),
                "{lib}: {name}"
            );
        }
    });
    // OpenSSL takes all of these, so none of them may go unchecked.
    if worker("openssl").is_some() {
        let all: Vec<&str> = variants.iter().map(|(name, _)| *name).collect();
        assert_eq!(openssl_accepted, all);
    }
    // The test has teeth only where the libraries take such input.
    for lib in ["aws-lc", "aws-lc-5.12", "aws-lc-fips-3.6", "openssl"] {
        if worker(lib).is_some() {
            assert!(
                accepting.get(lib).copied().unwrap_or(0) >= 5,
                "{lib}: {accepting:?}"
            );
        }
    }
}
