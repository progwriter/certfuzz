// SPDX-License-Identifier: Apache-2.0
//! The BouncyCastle targets `bc-fips` and `bcprov` (`adapters/java/bc`) and
//! their verify-only `+received-tbs` siblings through `driver::subprocess`,
//! started as the runner starts them (`certfuzz_rust::java_target_command`),
//! against certificates made by certfuzz's `pki`, like `c_targets.rs` for the
//! C shims. Their path operation is in `java_path.rs`.
//!
//! The JVM workers are built by `cargo xtask fetch-java-libs` and
//! `cargo xtask build-java-adapters` into `target/java/<flavour>/worker.args`;
//! a flavour that is not built is skipped with a note.
#![cfg(target_os = "linux")]

use std::path::PathBuf;
use std::time::Duration;

use certfuzz::asn1::{
    Body, Class, EncodeLimits, LengthForm, Limits, Node, Parsed, ParsedNode, Path, Tag, encode,
    node_at_mut, parse,
};
use certfuzz::diff::ADAPTER_DETAIL_PREFIX;
use certfuzz::driver::{MemoryLimit, SpawnError, Subprocess, SubprocessLimits};
use certfuzz::engine::{Budget, Choice, Generator, Rng, TestCase};
use certfuzz::pki::generate::tbs_parts;
use certfuzz::pki::{
    Case, Curve, Hash, KeyKind, KeyPool, KeySigner, Level, Profile, Rfc5280, RsaSigner, SeedRng,
    SignatureAlgorithm, Signer as _, Violations, assemble, has_critical_policy_extension,
    key_indices,
};
use certfuzz_adapter::{
    Capabilities, Feature, Field, Op, Outcome, Provenance, RejectClass, Request, Response, SigAlg,
    Verdict,
};
use certfuzz_rust::{
    JAVA_LIBS, Options, RECEIVED_TBS, java_command, java_target_command, plan, run_measured,
};
use rand_core::SeedableRng as _;

const POOL_SEED: u64 = 1;

fn args_file(lib: &str) -> Option<PathBuf> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../target/java")
        .join(lib)
        .join("worker.args");
    if path.exists() {
        Some(path)
    } else {
        eprintln!(
            "skipped: {lib}: {} is not built (cargo xtask fetch-java-libs, then build-java-adapters)",
            path.display()
        );
        None
    }
}

/// A started worker of `lib`, with the runner's command (`-Xmx1024m`) and
/// memory limit, and deadlines that a parallel `cargo test` does not reach.
fn driver(lib: &str) -> Option<Subprocess> {
    target_driver(lib, lib)
}

/// A started worker of the JVM target `target` of flavour `lib`.
fn target_driver(target: &str, lib: &str) -> Option<Subprocess> {
    let path = args_file(lib)?;
    let limits = SubprocessLimits {
        start_timeout: Duration::from_secs(60),
        request_timeout: Duration::from_secs(30),
        memory: MemoryLimit::Worker,
        ..SubprocessLimits::default()
    };
    Some(
        Subprocess::spawn(
            java_target_command(&Options::default(), target, &path),
            limits,
        )
        .expect("the worker starts"),
    )
}

/// Each flavour with its started worker and that of its `+received-tbs`
/// sibling.
fn each_pair(mut test: impl FnMut(&str, &mut Subprocess, &mut Subprocess)) {
    for lib in JAVA_LIBS {
        let sibling = format!("{lib}{RECEIVED_TBS}");
        if let (Some(mut plain), Some(mut received)) = (driver(lib), target_driver(&sibling, lib)) {
            test(lib, &mut plain, &mut received);
        }
    }
}

fn each_lib(mut test: impl FnMut(&str, &mut Subprocess)) {
    for lib in JAVA_LIBS {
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

/// Whether `tree` can be the base of [`edited`]: at least two extensions,
/// which the extension tests copy and reorder, and a first issuer
/// attribute whose value is a UTF8String or PrintableString, to which
/// the multi-valued RDN test gives two-octet values.
fn is_base(tree: &Node) -> bool {
    let node = |path: &[usize]| certfuzz::asn1::node_at(tree, &Path(path.to_vec()));
    let extensions = match node(&[0, 7, 0]).map(|n| &n.body) {
        Some(Body::Constructed(list)) => list.len(),
        _ => 0,
    };
    let value = node(&[0, 3, 0, 0, 1]).map(|n| (n.tag.class, n.tag.number));
    extensions >= 2 && matches!(value, Some((Class::Universal, 12 | 19)))
}

/// The tree of the conforming Ed25519 certificate of the first seed from 1
/// on that [`is_base`], so that the inputs stay the same whatever else a
/// change to generation does to the seeds.
fn base() -> Node {
    let pool = KeyPool::new(POOL_SEED);
    (1..=200)
        .map(|seed| {
            let (case, _) = conforming(&pool, KeyKind::Ed25519, seed);
            parse(&case.der, Limits::default())
                .expect("parses")
                .to_node()
                .expect("one root")
        })
        .find(is_base)
        .expect("no base certificate in seeds 1 to 200")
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

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ---- Declarations ----

fn undeclared(lib: &str) -> &'static [SigAlg] {
    match lib {
        "bc-fips" => &[SigAlg::MlDsa44, SigAlg::MlDsa65, SigAlg::MlDsa87],
        _ => &[],
    }
}

fn rsa_max(lib: &str) -> u32 {
    if lib == "bc-fips" { 15360 } else { 16384 }
}

#[test]
fn the_declarations_are_valid_and_name_the_flavour() {
    each_lib(|lib, driver| {
        let h = driver.handshake();
        let (version, provider, mode, jars) = match lib {
            "bc-fips" => (
                "2.0.0",
                "provider BCFIPS 2.0",
                "approved-only off",
                "jars bc-fips-2.0.0.jar 2.0.0, bcutil-fips-2.0.8.jar 2.0.8, bcpkix-fips-2.0.13.jar 2.0.13",
            ),
            _ => (
                "1.87",
                "provider BC 1.87",
                "no approved-only mode",
                "jars bcprov-jdk18on-1.87.jar 1.87, bcutil-jdk18on-1.87.jar 1.87, bcpkix-jdk18on-1.87.jar 1.87",
            ),
        };
        assert_eq!((h.name.as_str(), h.version.as_str()), (lib, version));
        for part in [
            "JDK ",
            provider,
            mode,
            jars,
            "verify: X509Certificate.verify",
        ] {
            assert!(h.build.contains(part), "{lib}: {part}: {}", h.build);
        }
        let c = caps(driver);
        assert_eq!(c.validate(), Ok(()), "{lib}");
        assert_eq!(
            c.ops.iter().copied().collect::<Vec<_>>(),
            [Op::Parse, Op::Verify, Op::Path]
        );
        assert_eq!(
            c.fields.iter().copied().collect::<Vec<_>>(),
            [
                Field::Serial,
                Field::Issuer,
                Field::Subject,
                Field::Validity,
                Field::Extensions,
            ],
            "{lib}"
        );
        assert!(c.has(Feature::RejectsTrailingData), "{lib}");
        assert!(c.has(Feature::PolicyExtensions), "{lib}");
        for alg in SigAlg::ALL {
            let want = !undeclared(lib).contains(&alg);
            assert_eq!(
                c.sig_algs.contains_key(&(Op::Verify, alg)),
                want,
                "{lib} {alg:?}"
            );
            // The path validator verifies with X509Certificate.verify too.
            assert_eq!(
                c.sig_algs.get(&(Op::Path, alg)),
                c.sig_algs.get(&(Op::Verify, alg)),
                "{lib} {alg:?}"
            );
        }
        for (key, sizes) in &c.sig_algs {
            if let Some(sizes) = sizes
                && key.1 != SigAlg::DsaSha256
            {
                assert_eq!(sizes.max_bits, rsa_max(lib), "{lib} {key:?}");
            }
        }
    });
}

/// `--list-targets` lists the JVM targets with the others, siblings
/// included, from their handshakes.
#[test]
fn list_targets_lists_the_jvm_targets() {
    let options = Options {
        targets: vec!["java".to_owned()],
        ..Options::default()
    };
    let plan = plan(&options).expect("`java` skips what is not built");
    if plan.java.is_empty() {
        eprintln!("skipped: {}", plan.skipped.join("; "));
        return;
    }
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_certfuzz-rust"))
        .args(["--targets", "java", "--list-targets"])
        .output()
        .expect("runs");
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8(out.stdout).expect("UTF-8");
    for (target, _) in &plan.java {
        assert!(
            text.lines().any(|l| l.starts_with(&format!("{target} "))),
            "{target}: {text}"
        );
    }
}

/// bc-fips runs in its default mode: started in approved-only mode (its
/// argfile with the flag turned around), the worker refuses to start with an
/// ERROR after its preamble.
#[test]
fn bc_fips_refuses_to_start_in_approved_only_mode() {
    let Some(path) = args_file("bc-fips") else {
        return;
    };
    let text = std::fs::read_to_string(&path).expect("reads");
    let flag = "\"-Dorg.bouncycastle.fips.approved_only=false\"";
    assert_eq!(text.matches(flag).count(), 1, "{text}");
    let dir = std::env::temp_dir().join(format!("certfuzz-approved-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("creates");
    let approved = dir.join("worker.args");
    std::fs::write(
        &approved,
        text.replace(flag, "\"-Dorg.bouncycastle.fips.approved_only=true\""),
    )
    .expect("writes");
    let limits = SubprocessLimits {
        start_timeout: Duration::from_secs(60),
        ..SubprocessLimits::default()
    };
    let refused = Subprocess::spawn(java_command(&Options::default(), &approved), limits);
    std::fs::remove_dir_all(&dir).expect("cleans up");
    let Err(SpawnError::Failed(text)) = refused else {
        panic!("{:?}", refused.map(|d| d.handshake().clone()));
    };
    assert!(text.contains("bc-fips is in approved-only mode"), "{text}");
}

/// What can switch bc-fips to approved-only mode past the argfile's
/// `-Dorg.bouncycastle.fips.approved_only=false` (`JVM_ENVIRONMENT`): the
/// property itself cannot, given in `JAVA_TOOL_OPTIONS` or
/// `JDK_JAVA_OPTIONS` (the argfile's comes later and wins), but a
/// `java.security` file that sets it, named by
/// `-Djava.security.properties`, can, and the worker's start check then
/// refuses to start.
#[test]
fn only_a_security_file_switches_bc_fips_to_approved_only_mode() {
    let Some(path) = args_file("bc-fips") else {
        return;
    };
    let dir = std::env::temp_dir().join(format!("certfuzz-security-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("creates");
    let file = dir.join("approved.security");
    std::fs::write(&file, "org.bouncycastle.fips.approved_only=true\n").expect("writes");
    let limits = || SubprocessLimits {
        start_timeout: Duration::from_secs(60),
        ..SubprocessLimits::default()
    };
    let property = "-Dorg.bouncycastle.fips.approved_only=true".to_owned();
    let security = format!("-Djava.security.properties={}", file.display());
    let started = |var: &str, value: &str| {
        let mut cmd = java_command(&Options::default(), &path);
        cmd.env(var, value);
        Subprocess::spawn(cmd, limits())
    };
    for var in ["JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS"] {
        let driver = started(var, &property).expect("starts in the default mode");
        assert!(
            driver.handshake().build.contains("approved-only off"),
            "{var}: {}",
            driver.handshake().build
        );
    }
    let refused = started("JAVA_TOOL_OPTIONS", &security);
    std::fs::remove_dir_all(&dir).expect("cleans up");
    let Err(SpawnError::Failed(text)) = refused else {
        panic!("{:?}", refused.map(|d| d.handshake().clone()));
    };
    assert!(text.contains("bc-fips is in approved-only mode"), "{text}");
}

// ---- Parse ----

/// Neither flavour's parse or verify looks at the critical flag, so a
/// conforming certificate with a policy extension critical is accepted; the
/// path validator takes the four off the critical extensions it refuses,
/// which is what `PolicyExtensions` says.
#[test]
fn a_critical_policy_extension_is_accepted_by_parse_and_verify() {
    let pool = KeyPool::new(POOL_SEED);
    let (case, spki) = (0..=200)
        .map(|seed| conforming(&pool, KeyKind::Ed25519, seed))
        .find(|(case, _)| has_critical_policy_extension(&case.der))
        .expect("a conforming case with a critical policy extension in 201 seeds");
    each_pair(|lib, plain, received| {
        for driver in [&mut *plain, &mut *received] {
            assert!(caps(driver).has(Feature::PolicyExtensions), "{lib}");
        }
        let parsed = parse_of(plain, &case.der);
        assert!(accepted(&parsed), "{lib}: {parsed:?}");
        let verified = verify_of(plain, &case.der, &spki);
        assert!(accepted(&verified), "{lib}: {verified:?}");
    });
}

#[test]
fn parse_reports_the_view_of_every_key_kind_with_reencoded_names() {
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
                assert_eq!(issuer.provenance, Provenance::Reencoded, "{at}");
                assert_eq!(subject.provenance, Provenance::Reencoded, "{at}");
                let validity = view.validity.as_ref().expect("validity");
                assert_eq!(validity.not_before.unix, want.not_before.0, "{at}");
                assert_eq!(validity.not_after.unix, want.not_after.0, "{at}");
                assert_eq!(validity.not_before.tlv, None, "{at}");
                assert_eq!(validity.not_after.tlv, None, "{at}");
                assert_eq!(view.spki, None, "{at}");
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
        // BC refuses an INTEGER that is not minimal, so the minimal two's
        // complement the adapter reports is the received content.
        for content in [vec![0x00, 0x05], vec![0xff, 0x80], vec![]] {
            let der = edited(|c| at(c, &[0, 1]).body = Body::Primitive(content.clone()));
            let Verdict::Reject(reject) = parse_of(driver, &der) else {
                panic!("{lib}: accepted the serial {content:02x?}");
            };
            assert!(
                !reject.detail.starts_with(ADAPTER_DETAIL_PREFIX),
                "{lib}: {}",
                reject.detail
            );
        }
    });
}

#[test]
fn extensions_keep_their_order_and_critical_flags_and_a_repeated_one_is_refused() {
    each_lib(|lib, driver| {
        let base = edited(|_| {});
        let want = expected(&base).extensions;
        let got: Vec<_> = view_of(driver, &base)
            .expect("accepted")
            .extensions
            .expect("extensions")
            .into_iter()
            .map(|e| (e.oid, e.critical, e.value))
            .collect();
        assert_eq!(got, want, "{lib}");
        let doubled = edited(|c| {
            let list = children(c, &[0, 7, 0]);
            let copy = list[1].clone();
            list.insert(1, copy);
        });
        let Verdict::Reject(reject) = parse_of(driver, &doubled) else {
            panic!("{lib}: accepted a repeated extension");
        };
        assert!(
            reject.detail.contains("repeated extension"),
            "{lib}: {}",
            reject.detail
        );
        let empty = edited(|c| children(c, &[0, 7, 0]).clear());
        assert_eq!(
            view_of(driver, &empty).expect("accepted").extensions,
            Some(vec![]),
            "{lib}"
        );
        let one = edited(|c| {
            let ext = children(c, &[0, 7, 0, 0]);
            let boolean = Node::new(tag(Class::Universal, false, 1), Body::Primitive(vec![1]));
            if ext.len() == 3 {
                ext[1] = boolean;
            } else {
                ext.insert(1, boolean);
            }
        });
        // A critical flag written as 01 is a TRUE to BC.
        let view = view_of(driver, &one).expect("accepted");
        assert!(view.extensions.expect("extensions")[0].critical, "{lib}");
    });
}

#[test]
fn times_are_read_as_bc_reads_them() {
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
            assert_eq!(validity.not_before.tlv, None, "{lib}");
        }
    });
}

/// BC accepts lengths that DER does not and reports the Names as its DER
/// re-encoding: the canonical Name, not the input's octets.
#[test]
fn names_are_bcs_der_reencoding_when_the_input_is_not_der() {
    let canonical = expected(&edited(|_| {}));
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
            "issuer with an indefinite length",
            edited(|c| at(c, &[0, 3]).encoding.length = LengthForm::Indefinite { eoc: true }),
        ),
    ];
    each_lib(|lib, driver| {
        for (name, der) in &variants {
            let view = view_of(driver, der).unwrap_or_else(|| panic!("{lib}: rejects {name}"));
            let issuer = view.issuer.expect("issuer");
            let subject = view.subject.expect("subject");
            assert_eq!(issuer.provenance, Provenance::Reencoded);
            assert_eq!(issuer.der, canonical.issuer, "{lib}: {name}");
            assert_eq!(subject.der, canonical.subject, "{lib}: {name}");
            let input = expected(der);
            assert_ne!(
                (input.issuer, input.subject),
                (issuer.der, subject.der),
                "{lib}: {name}: the input is not DER"
            );
        }
    });
}

/// BC re-encodes a Name to DER, which sorts the elements of a SET OF: a
/// multi-valued RDN whose AVAs are not in DER order comes back sorted, so
/// the differential compares re-encoded names with their SETs sorted.
#[test]
fn a_multi_valued_rdn_comes_back_with_its_set_sorted() {
    let ava = |root: &mut Node, value: &[u8]| {
        let mut ava = at(root, &[0, 3, 0, 0]).clone();
        let Body::Constructed(parts) = &mut ava.body else {
            panic!("an AVA is a SEQUENCE");
        };
        parts[1].body = Body::Primitive(value.to_vec());
        ava
    };
    let unsorted = edited(|c| {
        let (zz, aa) = (ava(c, b"zz"), ava(c, b"aa"));
        *children(c, &[0, 3, 0]) = vec![zz, aa];
    });
    let sorted = edited(|c| {
        let (zz, aa) = (ava(c, b"zz"), ava(c, b"aa"));
        *children(c, &[0, 3, 0]) = vec![aa, zz];
    });
    let (input, canonical) = (expected(&unsorted).issuer, expected(&sorted).issuer);
    assert_ne!(input, canonical);
    each_lib(|lib, driver| {
        let view = view_of(driver, &unsorted).unwrap_or_else(|| panic!("{lib}: rejects"));
        let issuer = view.issuer.expect("issuer");
        assert_eq!(issuer.provenance, Provenance::Reencoded);
        assert_eq!(hex(&issuer.der), hex(&canonical), "{lib}");
    });
}

#[test]
fn trailing_data_is_rejected_for_parse_and_verify() {
    let pool = KeyPool::new(POOL_SEED);
    let (case, spki) = conforming(&pool, KeyKind::Ed25519, 1);
    each_lib(|lib, driver| {
        let mut der = case.der.clone();
        assert!(accepted(&parse_of(driver, &der)));
        assert!(accepted(&verify_of(driver, &der, &spki)));
        der.push(0);
        for v in [parse_of(driver, &der), verify_of(driver, &der, &spki)] {
            let Verdict::Reject(reject) = v else {
                panic!("{lib}: accepted trailing data");
            };
            assert_eq!(reject.class, RejectClass::Encoding, "{lib}");
            assert_eq!(
                reject.detail,
                "shim: 1 bytes of trailing data after the certificate"
            );
        }
        let mut padded = spki.clone();
        padded.extend_from_slice(&[0, 0]);
        let Verdict::Reject(reject) = verify_of(driver, &case.der, &padded) else {
            panic!("{lib}: accepted trailing data after the SPKI");
        };
        assert_eq!(reject.class, RejectClass::Encoding, "{lib}");
        assert_eq!(
            reject.detail,
            "shim: 2 bytes of trailing data after the issuer SPKI"
        );
    });
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                let six = usize::try_from((n >> (18 - 6 * i)) & 63).expect("small");
                out.push(char::from(ALPHABET[six]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// `CertificateFactory` reads an input that does not start with a SEQUENCE
/// as PEM, so the adapter refuses it before BC sees it: the PEM of a
/// certificate that parses must not.
#[test]
fn an_input_that_does_not_start_with_a_sequence_is_refused_by_the_adapter() {
    let pool = KeyPool::new(POOL_SEED);
    let (case, spki) = conforming(&pool, KeyKind::Ed25519, 1);
    let pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        base64(&case.der)
    );
    each_lib(|lib, driver| {
        for der in [pem.as_bytes(), b"", &[0x31, 0x00], &case.der[1..]] {
            for v in [parse_of(driver, der), verify_of(driver, der, &spki)] {
                let Verdict::Reject(reject) = v else {
                    panic!("{lib}: accepted {der:02x?}");
                };
                assert_eq!(reject.class, RejectClass::Encoding, "{lib}");
                assert!(
                    reject
                        .detail
                        .starts_with("shim: the input does not start with a SEQUENCE"),
                    "{lib}: {}",
                    reject.detail
                );
            }
        }
    });
}

/// `CertificateFactory` reads a SEQUENCE whose first element is the
/// content type of a SignedData (PKCS#7, and for bcprov the SM2 one) as a
/// SignedData and returns its first certificate, which a certificate
/// parser asked for one certificate must not: the adapter refuses it.
#[test]
fn a_signed_data_that_holds_a_certificate_is_refused_by_the_adapter() {
    use certfuzz::asn1::{integer_u64, oid, sequence, set, set_of};
    let pool = KeyPool::new(POOL_SEED);
    let (case, spki) = conforming(&pool, KeyKind::Ed25519, 1);
    let certificate = parse(&case.der, Limits::default())
        .expect("parses")
        .to_node()
        .expect("one root");
    let context = |number: u32| Tag {
        class: Class::ContextSpecific,
        constructed: true,
        number,
    };
    let signed_data = |content_type: &[u64]| {
        let content = sequence(vec![
            integer_u64(1),
            set(Vec::new()),
            sequence(vec![oid(&[1, 2, 840, 113_549, 1, 7, 1])]),
            certfuzz::asn1::implicit(context(0), set_of(vec![certificate.clone()])),
            set(Vec::new()),
        ]);
        let info = sequence(vec![
            oid(content_type),
            certfuzz::asn1::explicit(context(0), content),
        ]);
        encode(&info, &EncodeLimits::default()).expect("encodes")
    };
    let pkcs7 = signed_data(&[1, 2, 840, 113_549, 1, 7, 2]);
    let sm2 = signed_data(&[1, 2, 156, 10197, 6, 1, 4, 2, 2]);
    each_lib(|lib, driver| {
        for der in [&pkcs7, &sm2] {
            for v in [parse_of(driver, der), verify_of(driver, der, &spki)] {
                let Verdict::Reject(reject) = v else {
                    panic!("{lib}: accepted the SignedData of {} octets", der.len());
                };
                assert_eq!(reject.class, RejectClass::Structure, "{lib}");
                assert!(
                    reject.detail.starts_with("shim: a SignedData"),
                    "{lib}: {}",
                    reject.detail
                );
            }
        }
    });
}

/// 20000 nested indefinite-length SEQUENCEs (`30 80`), each closed by its
/// end-of-contents: bc-fips 2.0.0's reader recurses once per level and
/// overflows the worker's stack (`-Xss4m`), a `StackOverflowError` and so
/// a crash of the worker; bcprov stops at its nesting limit ("maximum
/// nested construction level reached") and rejects. A finding of bc-fips.
/// Unclosed, the same 20000 levels are a reject of bc-fips too (an
/// `IllegalStateException`); 200000 overflow it either way.
#[test]
fn deeply_nested_indefinite_lengths_overflow_the_stack_of_bc_fips() {
    let mut der = [0x30, 0x80].repeat(20_000);
    der.extend([0x00, 0x00].repeat(20_000));
    each_lib(|lib, driver| {
        let outcome = run1(driver, Request::Parse { der: &der });
        if lib == "bc-fips" {
            assert!(
                matches!(&outcome, Outcome::Crash { detail } if detail.contains("StackOverflowError")),
                "{lib}: {outcome:?}"
            );
        } else {
            assert!(
                matches!(&outcome, Outcome::Returned(Verdict::Reject(r))
                    if r.detail.contains("maximum nested construction level reached")),
                "{lib}: {outcome:?}"
            );
        }
    });
}

#[test]
fn garbage_is_rejected_with_a_class_and_bcs_text() {
    each_lib(|lib, driver| {
        for der in [
            &[0x30][..],
            &[0x30, 0x00],
            &[0x30, 0x03, 0x01, 0x01, 0xff],
            &[0x30, 0x84, 0xff, 0xff, 0xff, 0xff],
            &[0x30, 0x80, 0x00, 0x00],
        ] {
            let Verdict::Reject(reject) = parse_of(driver, der) else {
                panic!("{lib}: accepted {der:?}");
            };
            assert!(
                matches!(reject.class, RejectClass::Encoding | RejectClass::Other),
                "{lib}: {reject:?}"
            );
            assert!(
                reject.detail.starts_with("java.")
                    || reject.detail.starts_with("org.bouncycastle."),
                "{lib}: {}",
                reject.detail
            );
        }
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
/// declared is an Algorithm reject.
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
                panic!("{lib} {alg:?}: no size range");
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

/// The declared RSA maximum is BC's: a modulus of that size reaches the
/// signature check, one bit more is refused as a key.
#[test]
fn the_rsa_modulus_limit_is_the_declared_maximum() {
    each_lib(|lib, driver| {
        let max = usize::try_from(rsa_max(lib)).expect("small");
        let (der, spki) = fake_modulus(max);
        let Verdict::Reject(at_limit) = verify_of(driver, &der, &spki) else {
            panic!("{lib}: a made-up signature verified");
        };
        assert_eq!(
            at_limit.class,
            RejectClass::Signature,
            "{lib}: {}",
            at_limit.detail
        );
        let (der, spki) = fake_modulus(max + 1);
        let Verdict::Reject(over) = verify_of(driver, &der, &spki) else {
            panic!("{lib}: a made-up signature verified");
        };
        assert_eq!(over.class, RejectClass::Algorithm, "{lib}: {}", over.detail);
        // bc-fips: "modulus value out of range"; bcprov: "RSA modulus out of
        // range".
        assert!(
            over.detail
                .starts_with("java.security.spec.InvalidKeySpecException: ")
                && over.detail.contains("modulus")
                && over.detail.contains("out of range"),
            "{lib}: {}",
            over.detail
        );
    });
}

/// BC checks a signature over its own DER re-encoding of the TBS
/// (`X509CertificateImpl.checkSignature`), not over the received octets: a
/// TBS with a non-minimal length, signed over exactly its octets, parses
/// and fails verify. Pinned as BC's behaviour; certfuzz signs what it emits.
#[test]
fn a_tbs_that_is_not_der_fails_verify_because_bc_verifies_its_reencoding() {
    let pool = KeyPool::new(POOL_SEED);
    let kind = KeyKind::Ecdsa(Curve::P256);
    let make = |length: LengthForm| {
        let mut tc = TestCase::random(5, Budget::default());
        let issuer_index = key_indices().draw(&mut tc).expect("an index");
        let parts = tbs_parts(&pool, kind, (kind, issuer_index))
            .draw(&mut tc)
            .expect("parts");
        let signer = pool.signer(kind, issuer_index).expect("a key");
        let mut tbs = parts.tbs_node();
        tbs.encoding.length = length;
        let certificate = assemble(tbs, parts.tbs.signature_index(), signer).expect("signs");
        (
            encode(&certificate, &EncodeLimits::default()).expect("encodes"),
            spki_of(signer),
        )
    };
    let (canonical, spki) = make(LengthForm::Minimal);
    let (long, same_spki) = make(LengthForm::Long { octets: 3 });
    assert_eq!(spki, same_spki);
    assert_ne!(canonical, long);
    each_lib(|lib, driver| {
        assert!(accepted(&parse_of(driver, &canonical)), "{lib}");
        assert_eq!(
            verify_of(driver, &canonical, &spki),
            Verdict::Accept(Response::Verified),
            "{lib}"
        );
        assert!(
            accepted(&parse_of(driver, &long)),
            "{lib}: BC takes the BER length"
        );
        let Verdict::Reject(reject) = verify_of(driver, &long, &spki) else {
            panic!("{lib}: verified the received TBS");
        };
        assert_eq!(
            reject.class,
            RejectClass::Signature,
            "{lib}: {}",
            reject.detail
        );
    });
}

// ---- The received-TBS siblings ----

/// The sibling is the flavour's worker, verify only, with the flavour's
/// algorithms, and says that it verifies over the received TBS.
#[test]
fn the_siblings_declare_verify_only_with_the_flavours_algorithms() {
    each_pair(|lib, plain, received| {
        let h = received.handshake();
        assert_eq!(h.name, format!("{lib}{RECEIVED_TBS}"));
        assert_eq!(h.version, plain.handshake().version);
        assert!(h.build.contains("verify over received TBS"), "{}", h.build);
        let c = caps(received);
        assert_eq!(c.validate(), Ok(()), "{lib}");
        assert_eq!(c.ops.iter().copied().collect::<Vec<_>>(), [Op::Verify]);
        assert!(c.fields.is_empty(), "{lib}");
        assert_eq!(
            c.features.iter().copied().collect::<Vec<_>>(),
            [Feature::RejectsTrailingData, Feature::PolicyExtensions]
        );
        let verify: Vec<_> = caps(plain)
            .sig_algs
            .iter()
            .filter(|(k, _)| k.0 == Op::Verify)
            .collect();
        assert_eq!(c.sig_algs.iter().collect::<Vec<_>>(), verify, "{lib}");
    });
}

/// A P-256 certificate whose TBS has the length form `length`, signed over
/// exactly its octets, and the issuer SPKI.
fn signed_with_tbs_length(length: LengthForm) -> (Vec<u8>, Vec<u8>) {
    let pool = KeyPool::new(POOL_SEED);
    let kind = KeyKind::Ecdsa(Curve::P256);
    let mut tc = TestCase::random(5, Budget::default());
    let issuer_index = key_indices().draw(&mut tc).expect("an index");
    let parts = tbs_parts(&pool, kind, (kind, issuer_index))
        .draw(&mut tc)
        .expect("parts");
    let signer = pool.signer(kind, issuer_index).expect("a key");
    let mut tbs = parts.tbs_node();
    tbs.encoding.length = length;
    let certificate = assemble(tbs, parts.tbs.signature_index(), signer).expect("signs");
    (
        encode(&certificate, &EncodeLimits::default()).expect("encodes"),
        spki_of(signer),
    )
}

/// The sibling verifies the octets it received: a TBS that is not DER and
/// is signed over its own octets (non-minimal or indefinite length) is
/// rejected by the flavour, which verifies over its re-encoding, and
/// accepted by the sibling; the canonical certificate by both.
#[test]
fn a_tbs_signed_as_received_is_accepted_by_the_sibling_only() {
    let (canonical, spki) = signed_with_tbs_length(LengthForm::Minimal);
    let others = [
        signed_with_tbs_length(LengthForm::Long { octets: 3 }),
        signed_with_tbs_length(LengthForm::Indefinite { eoc: true }),
    ];
    each_pair(|lib, plain, received| {
        assert_eq!(
            verify_of(plain, &canonical, &spki),
            Verdict::Accept(Response::Verified)
        );
        assert_eq!(
            verify_of(received, &canonical, &spki),
            Verdict::Accept(Response::Verified),
            "{lib}"
        );
        for (der, same) in &others {
            assert_eq!(&spki, same);
            let Verdict::Reject(reject) = verify_of(plain, der, &spki) else {
                panic!("{lib}: the flavour verified the received TBS");
            };
            assert_eq!(
                reject.class,
                RejectClass::Signature,
                "{lib}: {}",
                reject.detail
            );
            assert_eq!(
                verify_of(received, der, &spki),
                Verdict::Accept(Response::Verified),
                "{lib}: {}",
                hex(der)
            );
        }
    });
}

/// The other way round, as the parse and verify differential finds it
/// (findings where BC alone accepts): a certificate signed over its DER
/// TBS, whose TBS is then sent with a non-minimal length and the stale
/// signature, verifies on the flavour, whose DER re-encoding is exactly the
/// signed octets, and not on the sibling, which takes the octets received.
#[test]
fn a_stale_signature_over_the_der_tbs_is_accepted_by_the_flavour_only() {
    let (canonical, spki) = signed_with_tbs_length(LengthForm::Minimal);
    let mut tree = parse(&canonical, Limits::default())
        .expect("parses")
        .to_node()
        .expect("one root");
    at(&mut tree, &[0]).encoding.length = LengthForm::Long { octets: 3 };
    let stale = encode(&tree, &EncodeLimits::default()).expect("encodes");
    assert_ne!(stale, canonical);
    each_pair(|lib, plain, received| {
        assert_eq!(
            verify_of(plain, &stale, &spki),
            Verdict::Accept(Response::Verified),
            "{lib}: BC verifies over its re-encoding"
        );
        let Verdict::Reject(reject) = verify_of(received, &stale, &spki) else {
            panic!("{lib}: the sibling verified a signature over other octets");
        };
        assert_eq!(
            reject.class,
            RejectClass::Signature,
            "{lib}: {}",
            reject.detail
        );
        assert!(
            !reject.detail.starts_with(ADAPTER_DETAIL_PREFIX),
            "{lib}: {}",
            reject.detail
        );
    });
}

/// The sibling refuses what the flavour refuses before the signature:
/// trailing data, an input that is not a certificate, and a TBS signature
/// algorithm that is not the outer one, which X509Certificate.verify
/// checks and the content verifier would not.
#[test]
fn the_sibling_rejects_what_the_flavour_rejects_before_the_signature() {
    let (canonical, spki) = signed_with_tbs_length(LengthForm::Minimal);
    let mut trailing = canonical.clone();
    trailing.push(0);
    // A TBS whose signature algorithm (TBS child 2) names another OID than
    // the outer one, signed correctly over its own octets with the outer
    // algorithm.
    let mismatch = {
        let pool = KeyPool::new(POOL_SEED);
        let kind = KeyKind::Ecdsa(Curve::P256);
        let mut tc = TestCase::random(5, Budget::default());
        let issuer_index = key_indices().draw(&mut tc).expect("an index");
        let parts = tbs_parts(&pool, kind, (kind, issuer_index))
            .draw(&mut tc)
            .expect("parts");
        let signer = pool.signer(kind, issuer_index).expect("a key");
        let mut tbs = parts.tbs_node();
        let Body::Primitive(oid) = &mut at(&mut tbs, &[2, 0]).body else {
            panic!("the TBS signature OID is primitive");
        };
        *oid.last_mut().expect("an OID") ^= 1;
        let certificate = assemble(tbs, parts.tbs.signature_index(), signer).expect("signs");
        encode(&certificate, &EncodeLimits::default()).expect("encodes")
    };
    each_pair(|lib, plain, received| {
        for (name, der) in [
            ("trailing data", &trailing),
            ("garbage", &vec![0x30, 0x03, 0x02, 0x01, 0x00]),
            ("an algorithm mismatch", &mismatch),
        ] {
            let p = verify_of(plain, der, &spki);
            let r = verify_of(received, der, &spki);
            assert!(!accepted(&p), "{lib}: {name}");
            assert!(!accepted(&r), "{lib}: {name}: {r:?}");
        }
    });
}

// ---- Robustness ----

/// Mutated certificates go through parse and verify of both flavours; none
/// may crash, hang or break the contract, and no worker may restart. A
/// crash is a finding: the input is in the message. The rejects by an
/// unchecked exception (class Other) are counted by class and printed.
#[test]
fn mutated_certificates_do_not_crash_the_jvm_workers() {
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
    // CERTFUZZ_JAVA_MUTATIONS raises the count for a longer manual run.
    let mutations: usize = std::env::var("CERTFUZZ_JAVA_MUTATIONS")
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
        let mut unchecked = std::collections::BTreeMap::new();
        for (request, outcome) in requests.iter().zip(&outcomes) {
            match outcome {
                Outcome::Returned(Verdict::Accept(_)) => accepted_count += 1,
                Outcome::Returned(Verdict::Reject(reject))
                    if reject.class == RejectClass::Other =>
                {
                    let class = reject.detail.split(':').next().unwrap_or_default();
                    *unchecked.entry(class.to_owned()).or_insert(0) += 1;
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
            "{lib}: accepted {accepted_count} of {} mutated requests; unchecked exceptions: {unchecked:?}",
            requests.len()
        );
    });
}

// ---- The differential ----

/// The parse and verify differential over every built target, the Rust
/// adapters, the C workers and both flavours, with the runner's options:
/// no target may crash, time out, run out of memory, break the contract or
/// leave a request unrun, and the JVM workers count their rejects by an
/// unchecked exception.
#[test]
fn the_differential_over_every_target_runs_clean() {
    for kind in [
        KeyKind::Ed25519,
        KeyKind::Ecdsa(Curve::P256),
        KeyKind::Rsa(2048),
    ] {
        let options = Options {
            targets: vec!["all".to_owned()],
            kind,
            cases: 150,
            seed: 3,
            ..Options::default()
        };
        let plan = plan(&options).expect("`all` skips what is not built");
        if plan.java.is_empty() {
            eprintln!("skipped: {}", plan.skipped.join("; "));
            return;
        }
        let (names, report, unreproduced, stats) = run_measured(&options).expect("runs");
        for lib in &plan.java {
            assert!(names.contains(&lib.0), "{names:?}");
            assert!(stats.borrow()[&lib.0].unchecked.is_some(), "{}", lib.0);
        }
        assert_eq!(report.crashes().count(), 0, "{kind:?}");
        assert_eq!(report.violations().count(), 0, "{kind:?}");
        for t in &report.targets {
            for s in [&t.parse, &t.verify] {
                assert_eq!(
                    s.crash + s.timeout + s.resource + s.violation + s.not_run,
                    0,
                    "{kind:?} {}",
                    t.target
                );
            }
        }
        assert!(unreproduced.borrow().is_empty());
    }
}
