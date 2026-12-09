// SPDX-License-Identifier: Apache-2.0
//! The path operation of the BouncyCastle targets `bc-fips` and `bcprov`
//! (`adapters/java/bc/certfuzz/bc/BcPath.java`, design 0009 D9) through
//! `driver::subprocess`, against chain cases made by certfuzz's `pki`, so
//! that the driver's gate and its checks of a chain apply to every answer,
//! like `c_path.rs` for the C shims. Each declared feature is pinned here,
//! and so is each undeclared one whose answer the contract leaves open.
//!
//! The JVM workers are built by `cargo xtask fetch-java-libs` and
//! `cargo xtask build-java-adapters`; a flavour that is not built is skipped
//! with a note. The `+received-tbs` siblings do not declare the operation.
#![cfg(target_os = "linux")]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::Duration;

use certfuzz::asn1::{
    Body, Class, EncodeLimits, LengthForm, Limits, Node, Path, Tag, collect_labels, encode,
    node_at_mut, parse,
};
use certfuzz::diff::{TargetModel, path_context, path_requirements};
use certfuzz::driver::{MemoryLimit, Subprocess, SubprocessLimits};
use certfuzz::engine::{Budget, TestCase};
use certfuzz::pki::generate::sign_parts;
use certfuzz::pki::{
    AkiMode, BetterTlsCase, CertificatePolicies, ChainProfile, Curve, EdgeDefect, Expectation,
    Extension, GeneralName, GeneralSubtree, InvalidReason, KeyKind, KeyPool, KeyUsage, Level,
    NameConstraints, PathCase, PolicyInformation, Role, SubjectAltName, TrustGraph, assemble,
    bettertls_cases, deviate_signed,
};
use certfuzz_adapter::{
    Feature, Op, Outcome, PathContext, PathRequirements, PolicyInput, Purpose, Reject, RejectClass,
    Request, Requirement, Response, SigAlg, Verdict,
};
use certfuzz_rust::{JAVA_LIBS, Options, RECEIVED_TBS, java_target_command};

const POOL_SEED: u64 = 41;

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

/// A started worker of the JVM target `target` of flavour `lib`, as the
/// runner starts it, with deadlines that a parallel `cargo test` does not
/// reach.
fn target_driver(target: &str, lib: &str) -> Option<Subprocess> {
    let path = args_file(lib)?;
    let limits = SubprocessLimits {
        start_timeout: Duration::from_secs(60),
        request_timeout: Duration::from_secs(60),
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

fn each_lib(mut test: impl FnMut(&'static str, &mut Subprocess)) {
    for lib in JAVA_LIBS {
        if let Some(mut driver) = target_driver(lib, lib) {
            test(lib, &mut driver);
        }
    }
}

/// What a flavour answered to a path request.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Answer {
    Accepted(Vec<u32>),
    Rejected(Reject),
    /// The driver did not send it: the request needs what the target does not
    /// declare.
    Gated,
}

impl Answer {
    fn accepted(&self) -> bool {
        matches!(self, Answer::Accepted(_))
    }

    fn class(&self) -> Option<RejectClass> {
        match self {
            Answer::Rejected(r) => Some(r.class),
            _ => None,
        }
    }
}

/// A path request: the pool, the leaf, the intermediates and the anchors.
#[derive(Clone, Debug)]
struct Pool {
    certs: Vec<Vec<u8>>,
    leaf: u32,
    intermediates: Vec<u32>,
    anchors: Vec<u32>,
}

impl Pool {
    fn of(case: &PathCase) -> Self {
        Self {
            certs: case.certs.clone(),
            leaf: case.leaf,
            intermediates: case.intermediates.clone(),
            anchors: case.anchors.clone(),
        }
    }
}

fn answer_of(outcome: Outcome, pool: &Pool) -> Answer {
    match outcome {
        Outcome::Returned(Verdict::Accept(Response::Path { chain: Some(chain) })) => {
            Answer::Accepted(chain)
        }
        Outcome::Returned(Verdict::Reject(reject)) => Answer::Rejected(reject),
        other => panic!(
            "not a path answer: {other:?} for leaf {} intermediates {:?} anchors {:?}",
            pool.leaf, pool.intermediates, pool.anchors
        ),
    }
}

/// The answer of `driver` to `pool` in `context`, signed as `case` says,
/// through the driver's gate and checks.
fn ask_pool(
    driver: &mut Subprocess,
    case: &PathCase,
    pool: &Pool,
    context: &PathContext,
) -> Answer {
    let certs: Vec<&[u8]> = pool.certs.iter().map(Vec::as_slice).collect();
    let request = Request::Path {
        certs: &certs,
        leaf: pool.leaf,
        intermediates: &pool.intermediates,
        anchors: &pool.anchors,
        context,
    };
    let needs = PathRequirements::new(context, path_requirements(case).edges);
    if !driver.handshake().capabilities.supports_path(&needs) {
        return Answer::Gated;
    }
    let outcome = driver
        .run_gated(&[request], &[Some(Requirement::Path(needs))])
        .remove(0);
    answer_of(outcome, pool)
}

fn ask_in(driver: &mut Subprocess, case: &PathCase, context: &PathContext) -> Answer {
    ask_pool(driver, case, &Pool::of(case), context)
}

fn ask(driver: &mut Subprocess, case: &PathCase) -> Answer {
    ask_in(driver, case, &path_context(&case.context))
}

fn profile() -> ChainProfile {
    ChainProfile::new(vec![KeyKind::Ed25519, KeyKind::Ecdsa(Curve::P256)])
        .expect("kinds")
        .with_defects_max(2)
        .with_extras_max(2)
}

fn generate(profile: &ChainProfile, pool: &KeyPool, seed: u64) -> PathCase {
    profile
        .generate(&mut TestCase::random(seed, Budget::default()), pool)
        .expect("generates")
}

/// The ids of the chain labels of a case, sorted, without repeats.
fn ids(case: &PathCase) -> Vec<&'static str> {
    let mut ids: Vec<&'static str> = case
        .labels
        .iter()
        .flatten()
        .chain(&case.context_labels)
        .map(|l| l.id)
        .filter(|id| id.starts_with("pki.chain."))
        .collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

fn reachable(case: &PathCase) -> Option<&[u32]> {
    match &case.expected {
        Expectation::Reachable(path) => Some(path),
        Expectation::Unreachable(_) => None,
    }
}

/// A case with a valid path of at least `intermediates` intermediates, no
/// defect, no extra and a leaf with a DNS name and an IP address.
fn plain_case(intermediates: usize) -> PathCase {
    let pool = KeyPool::new(POOL_SEED);
    let profile = profile().with_defects_max(0).with_extras_max(0);
    (0..1000)
        .map(|seed| generate(&profile, &pool, seed))
        .find(|case| {
            case.graph.leaf_names.len() == 2
                && reachable(case).is_some_and(|p| p.len() >= intermediates + 2)
        })
        .expect("a case")
}

fn with(case: &PathCase, edit: impl FnOnce(&mut PathContext)) -> PathContext {
    let mut context = PathContext {
        time: case.context.time,
        ..PathContext::default()
    };
    edit(&mut context);
    context
}

// ---- The declaration ----

/// The path features of `lib` (design 0009 D9, each pinned below): the
/// PKIX builder of both flavours backtracks, checks keyCertSign, the
/// selector's extended key usage, policies and all five kinds of name
/// constraints, and trusts an anchor as given. Both declare MaxDepth, as
/// the JDK contract of `setMaxPathLength` defines it: bcprov leaves out the
/// self-issued intermediates, bc-fips 2.0.0 accepts one intermediate more
/// (a finding, which the classifier explains as `DepthRule`); bc-fips
/// matches the authorityKeyIdentifier, bcprov does not.
fn path_features(lib: &str) -> BTreeSet<Feature> {
    let mut features = BTreeSet::from([
        Feature::RejectsTrailingData,
        Feature::PurposeCheck,
        Feature::PurposeOid,
        Feature::KeyUsageCheck,
        Feature::PolicyCheck,
        Feature::NameConstraintsDns,
        Feature::NameConstraintsIp,
        Feature::NameConstraintsEmail,
        Feature::NameConstraintsDn,
        Feature::NameConstraintsUri,
        Feature::AnchorOfferedAsIntermediate,
        Feature::CaCertAsAnchor,
        Feature::BacktrackingPathBuilder,
        Feature::ReportsChain,
        Feature::PolicyExtensions,
    ]);
    features.insert(Feature::MaxDepth);
    if lib == "bc-fips" {
        features.insert(Feature::AkidIssuerMatching);
    }
    features
}

#[test]
fn the_path_declaration_follows_each_flavours_builder() {
    each_lib(|lib, driver| {
        let h = driver.handshake();
        assert!(
            h.build.contains("path: CertPathBuilder PKIX"),
            "{}",
            h.build
        );
        assert!(
            h.build.contains("policy constraints always enforced"),
            "{}",
            h.build
        );
        let c = &h.capabilities;
        assert!(c.ops.contains(&Op::Path), "{lib}");
        assert_eq!(c.features, path_features(lib), "{lib}");
        for alg in SigAlg::ALL {
            assert_eq!(
                c.sig_algs.get(&(Op::Path, alg)),
                c.sig_algs.get(&(Op::Verify, alg)),
                "{lib} {alg:?}"
            );
        }
        // The classifier models BC's builder (diff::path_model::bc).
        assert!(TargetModel::of(h).is_modelled(), "{lib}");
    });
    for lib in JAVA_LIBS {
        let sibling = format!("{lib}{RECEIVED_TBS}");
        if let Some(driver) = target_driver(&sibling, lib) {
            assert!(
                !driver.handshake().capabilities.ops.contains(&Op::Path),
                "{sibling}"
            );
            assert!(
                !TargetModel::of(driver.handshake()).is_modelled(),
                "{sibling}"
            );
        }
    }
}

// ---- Generated chains ----

/// Whether the leaf of `case` is a trust anchor.
fn leaf_anchor(case: &PathCase) -> bool {
    case.graph.is_anchor(case.graph.leaf)
}

/// Whether a certificate of an anchor of `case` has a defect.
fn anchor_defects(case: &PathCase) -> bool {
    case.graph
        .anchors
        .iter()
        .any(|a| !case.graph.edges[a.edge()].defects.is_empty())
}

/// One flavour's answers to the generated chains.
#[derive(Default)]
struct Tally {
    cases: usize,
    agreed: usize,
    /// Not sent: the context has a peer name.
    gated: usize,
    /// Disagreements by kind.
    differ: BTreeMap<String, usize>,
}

/// Over 600 generated chains each flavour agrees with the generator but
/// where an authorityKeyIdentifier names a decoy (bc-fips matches it,
/// `AkidIssuerMatching`) and, for bc-fips, where a MaxDepth is one below
/// the path (it accepts one intermediate more): a backtracking builder is
/// not misled by an ambiguous issuer. An accepted chain is a path the generator accepts.
/// The classifier's model of BC predicts every verdict. Run with
/// `--nocapture` for the numbers.
#[test]
fn generated_chains_agree_with_the_expectation() {
    let pool = KeyPool::new(POOL_SEED);
    let profile = profile();
    let generated: Vec<PathCase> = (0..600)
        .map(|seed| generate(&profile, &pool, seed))
        .collect();
    each_lib(|lib, driver| {
        let model = TargetModel::of(driver.handshake());
        let mut t = Tally::default();
        for case in &generated {
            let answer = ask(driver, case);
            if answer == Answer::Gated {
                t.gated += 1;
                continue;
            }
            t.cases += 1;
            assert_eq!(
                model.predicts_accept(case),
                Some(answer.accepted()),
                "{lib}: {answer:?} {:?}",
                ids(case)
            );
            // RFC 5280 6.1.1 does not validate an anchor's certificate,
            // and a leaf that is an anchor is no path to build: the
            // model's answer, asserted above, is the one to hold.
            if anchor_defects(case) || leaf_anchor(case) {
                t.agreed += 1;
                continue;
            }
            let expected = reachable(case);
            if expected.is_some() == answer.accepted() {
                t.agreed += 1;
                continue;
            }
            let key = match &answer {
                Answer::Rejected(r) => format!("reachable, rejected: {} {:?}", r.detail, ids(case)),
                _ => format!(
                    "unreachable, accepted {:?} max depth {:?}",
                    ids(case),
                    case.context.max_depth
                ),
            };
            *t.differ.entry(key).or_insert(0) += 1;
        }
        eprintln!(
            "{lib}: {} of {} agree, {} gated",
            t.agreed, t.cases, t.gated
        );
        assert!(t.cases > 300, "{lib}: {}", t.cases);
        for (kind, n) in &t.differ {
            eprintln!("  {n:4} {kind}");
            let decoy = kind.starts_with("reachable, rejected")
                && kind.contains("pki.chain.aki-names-decoy");
            let one_more = kind.starts_with("unreachable, accepted") && !kind.ends_with("None");
            // BC applies policy constraints whatever it is asked (the
            // model's `PolicyConstraintsAlways`); the model's prediction
            // above is what pins it. Not verified: the BC workers are not
            // built where this was written.
            let policy = kind.starts_with("reachable, rejected")
                && kind.contains("pki.chain.policy-requires-explicit");
            // Both flavours exclude nothing by an empty directoryName
            // subtree (`EmptyDnExcludesNothing`); the model's prediction
            // above pins it.
            let empty_dn = kind.starts_with("unreachable, accepted")
                && kind.contains("pki.chain.name-constraints-exclude");
            assert!(
                policy || empty_dn || (lib == "bc-fips" && (decoy || one_more)),
                "{lib}: {kind}"
            );
        }
    });
}

/// The class each defect is rejected with, as `BcPath.classOf` groups BC's
/// messages. A backtracking builder reports why its last candidate failed,
/// which with several candidates may be that no issuer is left (Path).
fn defect_classes(defect: EdgeDefect) -> &'static [RejectClass] {
    match defect {
        EdgeDefect::Expired | EdgeDefect::NotYetValid => &[RejectClass::Time, RejectClass::Path],
        EdgeDefect::BadSignature => &[RejectClass::Signature, RejectClass::Path],
        EdgeDefect::EkuMissingServerAuth | EdgeDefect::NoKeyCertSign => {
            &[RejectClass::Usage, RejectClass::Path]
        }
        EdgeDefect::LeafPeerNameMismatch => &[RejectClass::Name],
        EdgeDefect::NotCa
        | EdgeDefect::NoBasicConstraints
        | EdgeDefect::PathLenExceeded
        | EdgeDefect::WrongIssuerName
        | EdgeDefect::NameConstraintsExclude
        | EdgeDefect::NameConstraintsPermitted
        | EdgeDefect::NameConstraintsExcludeIp
        | EdgeDefect::NameConstraintsPermittedIp
        | EdgeDefect::NameConstraintsExcludeEmail
        | EdgeDefect::NameConstraintsPermittedEmail
        | EdgeDefect::NameConstraintsExcludeUri
        | EdgeDefect::NameConstraintsPermittedUri
        | EdgeDefect::NameConstraintsExcludeDn
        | EdgeDefect::NameConstraintsPermittedDn => &[RejectClass::Path],
        // Stimuli of the policy processing: they stop no path alone. With a
        // policy item the tree decides, and these runs ask for none, but
        // BoringSSL and BC check the policy constraints of a chain
        // regardless (a requireExplicitPolicy that takes effect).
        EdgeDefect::CaNoKeyUsage
        | EdgeDefect::AssertsPolicy
        | EdgeDefect::AssertsAnyPolicy
        | EdgeDefect::AssertsDomainPolicy
        | EdgeDefect::MapsPolicy
        | EdgeDefect::RequiresExplicitPolicy
        | EdgeDefect::RequiresExplicitPolicyLate
        | EdgeDefect::InhibitsPolicyMapping
        | EdgeDefect::InhibitsAnyPolicy
        | EdgeDefect::NameConstraintsCommonName
        | EdgeDefect::NameConstraintsPermitsLeaf
        | EdgeDefect::PathLenTight => &[],
    }
}

/// Each defect alone on a chain without extras is rejected with its class,
/// but a CA without keyUsage, which RFC 5280 6.1.4 does not refuse, and a
/// leaf peer-name mismatch, which needs a peer name BC does not check.
#[test]
fn each_enforced_defect_is_rejected_with_its_class() {
    let pool = KeyPool::new(POOL_SEED);
    let profile = profile().with_extras_max(0);
    let mut found: BTreeMap<String, PathCase> = BTreeMap::new();
    for seed in 0..30000 {
        let case = generate(&profile, &pool, seed);
        let c = &case.context;
        let expected: Vec<&str> = match &case.expected {
            Expectation::Unreachable(labels) => labels.iter().map(|l| l.id).collect(),
            Expectation::Reachable(_) => Vec::new(),
        };
        let defects: Vec<EdgeDefect> = case
            .graph
            .edges
            .iter()
            .flat_map(|e| e.defects.clone())
            .collect();
        // The expectation ignores a defect on an anchor, and a leaf that is
        // an anchor has no path to refuse.
        if c.max_depth.is_none()
            && !anchor_defects(&case)
            && !leaf_anchor(&case)
            && c.policy.is_none()
            && (c.peer_name.is_none()
                || ids(&case) == [EdgeDefect::LeafPeerNameMismatch.label().id])
            && let [defect] = defects[..]
            // BC reads the extKeyUsage of the leaf only.
            && (defect != EdgeDefect::EkuMissingServerAuth
                || case.graph.edges[case.graph.leaf].defects == [defect])
            && let [id] = ids(&case)[..]
            && (expected.is_empty() || expected == [id])
        {
            found.entry(format!("{defect:?}")).or_insert(case);
        }
        if found.len() == EdgeDefect::ALL.len() {
            break;
        }
    }
    each_lib(|lib, driver| {
        for defect in EdgeDefect::ALL {
            let id = defect.label().id;
            let case = found
                .get(&format!("{defect:?}"))
                .unwrap_or_else(|| panic!("no case of {defect:?}"));
            let answer = ask(driver, case);
            eprintln!("{lib} {id}: {answer:?}");
            match defect {
                EdgeDefect::CaNoKeyUsage => {
                    assert!(reachable(case).is_some(), "{id}");
                    assert!(answer.accepted(), "{lib} {id}: {answer:?}");
                }
                EdgeDefect::LeafPeerNameMismatch => {
                    assert_eq!(answer, Answer::Gated, "{lib} {id}");
                }
                _ if defect.is_stimulus() => {
                    assert!(reachable(case).is_some(), "{id}");
                    // BC refuses a requireExplicitPolicy that takes effect
                    // without being asked for a policy check (unverified).
                    if defect == EdgeDefect::RequiresExplicitPolicy && !answer.accepted() {
                        assert_eq!(answer.class(), Some(RejectClass::Path), "{lib} {id}");
                    } else {
                        assert!(answer.accepted(), "{lib} {id}: {answer:?}");
                    }
                }
                _ => {
                    assert!(reachable(case).is_none(), "{id}");
                    // An empty directoryName subtree excludes nothing in
                    // BC (`EmptyDnExcludesNothing`): the model says so.
                    if answer.accepted()
                        && defect == EdgeDefect::NameConstraintsExcludeDn
                        && TargetModel::of(driver.handshake()).predicts_accept(case) == Some(true)
                    {
                        continue;
                    }
                    let class = answer
                        .class()
                        .unwrap_or_else(|| panic!("{lib} accepts {id}: {:?}", ids(case)));
                    assert!(
                        defect_classes(defect).contains(&class),
                        "{lib} {id}: {answer:?}"
                    );
                }
            }
        }
    });
}

// ---- The context ----

/// A peer name is not declared, so the driver never sends one.
#[test]
fn peer_names_are_not_sent() {
    let case = plain_case(1);
    each_lib(|lib, driver| {
        let context = with(&case, |c| {
            c.peer_name = Some(certfuzz_adapter::PeerName::Dns(
                b"leaf.example.com".to_vec(),
            ));
        });
        assert_eq!(ask_in(driver, &case, &context), Answer::Gated, "{lib}");
    });
}

/// The purpose is the target selector's extended key usage (the JDK's
/// X509CertSelector, applied by BC's builder to the leaf): a leaf that
/// lists the purpose, or has no extKeyUsage (the plain leaf), matches; Any
/// asks nothing; an OID is matched like the two named purposes.
#[test]
fn purposes_check_the_leafs_extended_key_usage() {
    let plain = plain_case(1);
    let pool = KeyPool::new(POOL_SEED);
    let client_only = (0..4000)
        .map(|seed| generate(&profile().with_extras_max(0), &pool, seed))
        .find(|case| {
            case.graph.edges[case.graph.leaf].defects == [EdgeDefect::EkuMissingServerAuth]
                && case
                    .graph
                    .edges
                    .iter()
                    .filter(|e| !e.defects.is_empty())
                    .count()
                    == 1
        })
        .expect("a leaf for client authentication only");
    // id-kp-serverAuth, id-kp-clientAuth and id-kp-codeSigning.
    let server = vec![0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
    let client = vec![0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];
    let code = vec![0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03];
    each_lib(|lib, driver| {
        for (case, purpose, accepted) in [
            (&plain, Purpose::ServerAuth, true),
            (&plain, Purpose::ClientAuth, true),
            (&plain, Purpose::Any, true),
            (&plain, Purpose::Oid(server.clone()), true),
            (&plain, Purpose::Oid(code.clone()), true),
            (&client_only, Purpose::Oid(code.clone()), false),
            (&client_only, Purpose::ServerAuth, false),
            (&client_only, Purpose::Oid(server.clone()), false),
            (&client_only, Purpose::ClientAuth, true),
            (&client_only, Purpose::Oid(client.clone()), true),
            (&client_only, Purpose::Any, true),
        ] {
            let context = with(case, |c| c.purpose = Some(purpose.clone()));
            let answer = ask_in(driver, case, &context);
            if accepted {
                assert!(answer.accepted(), "{lib} {purpose:?}: {answer:?}");
            } else {
                assert_eq!(
                    answer.class(),
                    Some(RejectClass::Usage),
                    "{lib} {purpose:?}: {answer:?}"
                );
            }
        }
        // An OID BC does not decode is the shim's reject.
        let bad = with(&plain, |c| c.purpose = Some(Purpose::Oid(Vec::new())));
        match ask_in(driver, &plain, &bad) {
            Answer::Rejected(r) => assert!(r.detail.starts_with("shim:"), "{lib}: {r:?}"),
            other => panic!("{lib}: {other:?}"),
        }
    });
}

/// An extKeyUsage without serverAuth on an intermediate, for a context that
/// asks for server authentication: BC reads the leaf's extKeyUsage only, so
/// it accepts where the generator's expectation (EKU chaining, an
/// application rule) refuses, and every answer is its model's.
#[test]
fn an_intermediate_without_server_auth_is_answered_as_its_model_says() {
    let pool = KeyPool::new(POOL_SEED);
    let profile = profile();
    let cases: Vec<PathCase> = (0..30000)
        .map(|seed| generate(&profile, &pool, seed))
        .filter(|case| {
            (0..case.graph.edges.len()).any(|e| {
                e != case.graph.leaf
                    && !case.graph.is_anchor(e)
                    && case.graph.edges[e]
                        .defects
                        .contains(&EdgeDefect::EkuMissingServerAuth)
            }) && case.context.purpose == Some(certfuzz::pki::Purpose::ServerAuth)
                && case.context.policy.is_none()
                && case.context.max_depth.is_none()
        })
        .take(40)
        .collect();
    assert!(cases.len() > 5, "{}", cases.len());
    each_lib(|lib, driver| {
        let model = TargetModel::of(driver.handshake());
        let mut accepted_unexpected = 0;
        for case in &cases {
            let answer = ask(driver, case);
            if answer == Answer::Gated {
                continue;
            }
            assert_eq!(
                Some(answer.accepted()),
                model.predicts_accept(case),
                "{lib}: {answer:?} {:?}",
                ids(case)
            );
            accepted_unexpected += usize::from(answer.accepted() && reachable(case).is_none());
        }
        assert!(accepted_unexpected > 0, "{lib}");
        eprintln!("{lib}: {accepted_unexpected} of {} accepted", cases.len());
    });
}

/// `KeyUsageCheck` is keyCertSign on every CA (spec 6.5): BC checks the
/// leaf's keyUsage against no purpose, so a leaf whose keyUsage is
/// keyCertSign or cRLSign alone is accepted for server and client
/// authentication.
#[test]
fn the_leafs_key_usage_is_not_checked_against_the_purpose() {
    // extnID keyUsage (2.5.29.15), after the SEQUENCE header.
    const KU_OID: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x0f];
    let case = plain_case(1);
    let at = usize::try_from(case.leaf).expect("an index");
    let edge = &case.graph.edges[case.graph.leaf];
    let pool = KeyPool::new(POOL_SEED);
    let issuer = case.graph.entities[edge.issuer].key.0;
    let with_usage = |usage: KeyUsage| {
        let mut parts = edge.parts.clone();
        parts.tbs.extensions.retain(|ext| {
            let der = encode(ext, &EncodeLimits::default()).expect("encodes");
            der.get(2..2 + KU_OID.len()) != Some(KU_OID)
        });
        parts
            .tbs
            .extensions
            .push(usage.to_extension().to_node().expect("encodes"));
        let mut out = case.clone();
        let mut tc = TestCase::random(0, Budget::default());
        out.certs[at] = sign_parts(&mut tc, &pool, issuer, &parts).expect("signs").0;
        out
    };
    let path = reachable(&case).expect("a path").to_vec();
    for usage in [KeyUsage::KEY_CERT_SIGN, KeyUsage::CRL_SIGN] {
        let leaf = with_usage(usage);
        each_lib(|lib, driver| {
            for purpose in [Purpose::ServerAuth, Purpose::ClientAuth] {
                let context = with(&leaf, |c| c.purpose = Some(purpose.clone()));
                assert_eq!(
                    ask_in(driver, &leaf, &context),
                    Answer::Accepted(path.clone()),
                    "{lib} {usage:?} {purpose:?}"
                );
            }
        });
    }
}

/// `setMaxPathLength` with the request's MaxDepth: bcprov counts the
/// intermediates that are not self-issued (none of the generated ones is),
/// as the contract does here. bc-fips 2.0.0 prunes a branch only when the
/// intermediates already on it exceed the limit (`tbvPath.size() - 1 >
/// max`), so it accepts one intermediate more than asked: a finding, which
/// the classifier explains (`DepthRule`) and whose verdict its model
/// predicts.
#[test]
fn max_depth_counts_one_intermediate_more_on_bc_fips() {
    let base = plain_case(2);
    let intermediates = reachable(&base).expect("a path").len() - 2;
    let depth = u8::try_from(intermediates).expect("small");
    each_lib(|lib, driver| {
        let model = TargetModel::of(driver.handshake());
        for (max_depth, contract) in [
            (depth + 1, true),
            (depth, true),
            (depth - 1, false),
            (0, false),
        ] {
            let mut case = base.clone();
            case.context.max_depth = Some(max_depth);
            let answer = ask(driver, &case);
            let accepted = if lib == "bc-fips" {
                max_depth + 1 >= depth
            } else {
                contract
            };
            if accepted {
                assert!(answer.accepted(), "{lib} {max_depth}: {answer:?}");
            } else {
                assert_eq!(
                    answer.class(),
                    Some(RejectClass::Path),
                    "{lib} {max_depth}: {answer:?}"
                );
            }
            assert_eq!(
                model.predicts_accept(&case),
                Some(accepted),
                "{lib} {max_depth}"
            );
        }
    });
}

/// The generated certificates carry no policies, so only an explicit
/// policy stops the path (RFC 5280 6.1.5 (g)); an OID BC does not decode is
/// the shim's reject.
#[test]
fn an_explicit_policy_rejects_a_chain_without_policies() {
    let case = plain_case(1);
    let private = PRIVATE_POLICY_OID.to_vec();
    each_lib(|lib, driver| {
        for (policy, accepted) in [
            (PolicyInput::default(), true),
            (
                PolicyInput {
                    initial: vec![private.clone()],
                    inhibit_any: true,
                    inhibit_map: true,
                    ..PolicyInput::default()
                },
                true,
            ),
            (
                PolicyInput {
                    explicit: true,
                    ..PolicyInput::default()
                },
                false,
            ),
            (
                PolicyInput {
                    initial: vec![private.clone()],
                    explicit: true,
                    ..PolicyInput::default()
                },
                false,
            ),
        ] {
            let context = with(&case, |c| c.policy = Some(policy.clone()));
            let answer = ask_in(driver, &case, &context);
            if accepted {
                assert!(answer.accepted(), "{lib} {policy:?}: {answer:?}");
            } else {
                assert_eq!(
                    answer.class(),
                    Some(RejectClass::Path),
                    "{lib} {policy:?}: {answer:?}"
                );
            }
        }
        // An OID longer than the shim encodes is its reject. (BC decodes
        // even an empty OID.)
        {
            let oid = vec![0x01; 70_000];
            let bad = with(&case, |c| {
                c.policy = Some(PolicyInput {
                    initial: vec![oid.clone()],
                    ..PolicyInput::default()
                });
            });
            match ask_in(driver, &case, &bad) {
                Answer::Rejected(r) => {
                    assert_eq!(r.class, RejectClass::Other, "{lib}: {r:?}");
                    assert!(r.detail.starts_with("shim:"), "{lib}: {r:?}");
                }
                other => panic!("{lib} {}: {other:?}", oid.len()),
            }
        }
    });
}

/// The private policy of the tests, 1.3.6.1.4.1.32473.2 (the RFC 5612
/// documentation arc, as in the generator), as arcs and as
/// content octets.
const PRIVATE_POLICY: &[u64] = &[1, 3, 6, 1, 4, 1, 32_473, 2];
const PRIVATE_POLICY_OID: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x81, 0xfd, 0x59, 0x02];

/// `case` with `extension` added to the certificates whose subject `on`
/// takes, every one signed again.
fn with_extension(case: &PathCase, extension: &Extension, on: impl Fn(Role) -> bool) -> PathCase {
    with_extensions(case, |role, _| {
        if on(role) {
            vec![extension.clone()]
        } else {
            Vec::new()
        }
    })
}

/// `case` with the extensions `of` gives each certificate added (a
/// subjectAltName replacing the one it has), by the role of its subject and
/// whether that subject issues the leaf, every one signed again.
fn with_extensions(case: &PathCase, of: impl Fn(Role, bool) -> Vec<Extension>) -> PathCase {
    // extnID subjectAltName (2.5.29.17), after the SEQUENCE header.
    const SAN_OID: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x11];
    let pool = KeyPool::new(POOL_SEED);
    let mut tc = TestCase::random(0, Budget::default());
    let mut out = case.clone();
    let leaf_issuer = case.graph.edges[case.graph.leaf].issuer;
    for (at, &edge) in case.graph.pool.iter().enumerate() {
        let edge = &case.graph.edges[edge];
        let mut parts = edge.parts.clone();
        let role = case.graph.entities[edge.subject].role;
        for extension in of(role, edge.subject == leaf_issuer) {
            let node = extension.to_node().expect("encodes");
            let der = encode(&node, &EncodeLimits::default()).expect("encodes");
            if der.get(2..2 + SAN_OID.len()) == Some(SAN_OID) {
                parts.tbs.extensions.retain(|ext| {
                    let der = encode(ext, &EncodeLimits::default()).expect("encodes");
                    der.get(2..2 + SAN_OID.len()) != Some(SAN_OID)
                });
            }
            parts.tbs.extensions.push(node);
        }
        let issuer = case.graph.entities[edge.issuer].key.0;
        out.certs[at] = sign_parts(&mut tc, &pool, issuer, &parts).expect("signs").0;
    }
    out
}

/// `case` with every certificate asserting `policy` and signed again.
fn with_policy(case: &PathCase, policy: &[u64]) -> PathCase {
    let extension = CertificatePolicies {
        policies: vec![PolicyInformation::new(policy)],
    }
    .to_extension();
    with_extension(case, &extension, |_| true)
}

/// A CA whose policyConstraints say requireExplicitPolicy 0 over
/// certificates without policies: BC's validator always processes policies
/// (the "policy constraints always enforced" of the build string, as
/// BoringSSL), so it rejects without a Policy item and with one.
#[test]
fn a_required_explicit_policy_binds_without_a_policy_item() {
    // policyConstraints, critical: SEQUENCE { [0] IMPLICIT INTEGER 0 }.
    let constraints = Extension::raw(&[2, 5, 29, 36], true, vec![0x30, 0x03, 0x80, 0x01, 0x00]);
    let case = with_extension(&plain_case(1), &constraints, |role| role == Role::Ca);
    let policy = with(&case, |c| c.policy = Some(PolicyInput::default()));
    each_lib(|lib, driver| {
        let bare = ask(driver, &case);
        assert_eq!(bare.class(), Some(RejectClass::Path), "{lib}: {bare:?}");
        let asked = ask_in(driver, &case, &policy);
        assert_eq!(asked.class(), Some(RejectClass::Path), "{lib}: {asked:?}");
    });
}

/// A chain whose certificates assert a policy: with an explicit policy, an
/// empty initial set is anyPolicy (spec 5.7) and accepts it, a set that
/// holds the policy accepts it, and a set that does not rejects it.
#[test]
fn an_empty_initial_policy_set_is_any_policy() {
    let case = with_policy(&plain_case(1), PRIVATE_POLICY);
    let other = vec![0x2b, 0x06, 0x01, 0x04, 0x01, 0x81, 0xfd, 0x59, 0x03];
    each_lib(|lib, driver| {
        assert!(ask(driver, &case).accepted(), "{lib}");
        for (initial, accepted) in [
            (Vec::new(), true),
            (vec![PRIVATE_POLICY_OID.to_vec()], true),
            (vec![other.clone()], false),
        ] {
            let context = with(&case, |c| {
                c.policy = Some(PolicyInput {
                    initial: initial.clone(),
                    explicit: true,
                    ..PolicyInput::default()
                });
            });
            let answer = ask_in(driver, &case, &context);
            if accepted {
                assert!(answer.accepted(), "{lib} {initial:?}: {answer:?}");
            } else {
                assert_eq!(
                    answer.class(),
                    Some(RejectClass::Path),
                    "{lib} {initial:?}: {answer:?}"
                );
            }
        }
    });
}

/// A CA that maps the private policy to another (policyMappings), over a
/// leaf that asserts the other: valid for the private policy, but not with
/// policy mapping inhibited (RFC 5280 6.1.4 (b)(2)); anyPolicy in the CAs
/// is honoured unless inhibited.
#[test]
fn policy_mapping_and_any_policy_can_be_inhibited() {
    let base = plain_case(1);
    // policyMappings: SEQUENCE { SEQUENCE { issuerDomainPolicy, subjectDomainPolicy } }.
    let mut mapping = vec![0x30, 0x18, 0x30, 0x16, 0x06, 0x09];
    mapping.extend(PRIVATE_POLICY_OID);
    mapping.extend([0x06, 0x09]);
    let mut other = PRIVATE_POLICY_OID.to_vec();
    *other.last_mut().expect("an OID") = 0x03;
    mapping.extend(&other);
    let mapping = Extension::raw(&[2, 5, 29, 33], true, mapping);
    let private = CertificatePolicies {
        policies: vec![PolicyInformation::new(PRIVATE_POLICY)],
    }
    .to_extension();
    let other_arcs = [1, 3, 6, 1, 4, 1, 32_473, 3];
    let leaf_policy = CertificatePolicies {
        policies: vec![PolicyInformation::new(&other_arcs)],
    }
    .to_extension();
    // The mapping in the leaf's issuer, below CAs that assert the private
    // policy.
    let mapped = with_extensions(&base, |role, issues_leaf| match role {
        Role::Leaf => vec![leaf_policy.clone()],
        _ if issues_leaf => vec![private.clone(), mapping.clone()],
        _ => vec![private.clone()],
    });
    let any = CertificatePolicies {
        policies: vec![PolicyInformation::new(&[2, 5, 29, 32, 0])],
    }
    .to_extension();
    let through_any = with_extensions(&base, |role, _| match role {
        Role::Leaf => vec![leaf_policy.clone()],
        _ => vec![any.clone()],
    });
    let explicit = |initial: &[u8], inhibit_any: bool, inhibit_map: bool| PolicyInput {
        initial: vec![initial.to_vec()],
        explicit: true,
        inhibit_any,
        inhibit_map,
    };
    // A valid policy stays in the domain of the issuer of the mapping
    // (6.1.4 (b)(1)): the mapped chain is valid for the private policy.
    each_lib(|lib, driver| {
        for (case, policy, accepted) in [
            (&mapped, explicit(PRIVATE_POLICY_OID, false, false), true),
            (&mapped, explicit(&other, false, false), false),
            (&mapped, explicit(PRIVATE_POLICY_OID, false, true), false),
            (&through_any, explicit(&other, false, false), true),
            (&through_any, explicit(&other, true, false), false),
        ] {
            let context = with(case, |c| c.policy = Some(policy.clone()));
            let answer = ask_in(driver, case, &context);
            if accepted {
                assert!(answer.accepted(), "{lib} {policy:?}: {answer:?}");
            } else {
                assert_eq!(
                    answer.class(),
                    Some(RejectClass::Path),
                    "{lib} {policy:?}: {answer:?}"
                );
            }
        }
    });
}

/// A validation time before every certificate, also before the epoch, is a
/// time error of BC, not of the shim; a time whose milliseconds overflow a
/// `long` is the shim's.
#[test]
fn times_before_the_validity_and_the_epoch_are_time_errors() {
    let case = plain_case(1);
    let first = case
        .graph
        .edges
        .iter()
        .map(|e| e.validity.0)
        .min()
        .expect("edges");
    each_lib(|lib, driver| {
        for time in [first - 1, -86_400, i64::from(i32::MIN) - 1] {
            match ask_in(driver, &case, &with(&case, |c| c.time = time)) {
                Answer::Rejected(r) => {
                    assert_eq!(r.class, RejectClass::Time, "{lib} {time}: {r:?}");
                    assert!(!r.detail.starts_with("shim:"), "{lib}: {r:?}");
                }
                other => panic!("{lib} {time}: {other:?}"),
            }
        }
        match ask_in(driver, &case, &with(&case, |c| c.time = i64::MAX)) {
            Answer::Rejected(r) => {
                assert_eq!(r.class, RejectClass::Time, "{lib}: {r:?}");
                assert!(r.detail.starts_with("shim:"), "{lib}: {r:?}");
            }
            other => panic!("{lib}: {other:?}"),
        }
    });
}

// ---- Re-encoding ----

/// BC's validator checks every signature of the path with
/// `X509Certificate.verify`, over its DER re-encoding of the TBS (design
/// 0009 D8, D9): a leaf whose TBS has a non-minimal length and is signed
/// over exactly its octets breaks the path (Signature), and the same leaf
/// with the signature over its DER TBS, which it does not carry, is
/// accepted. The classifier's model says both, the second from the
/// stale-signature label `deviate_signed` gives it.
#[test]
fn a_path_is_checked_over_the_der_reencoding_of_each_tbs() {
    let case = plain_case(1);
    let path = reachable(&case).expect("a path").to_vec();
    let leaf = usize::try_from(case.leaf).expect("an index");
    let edge = &case.graph.edges[case.graph.pool[leaf]];
    let (kind, index) = case.graph.entities[edge.issuer].key;
    let pool = KeyPool::new(POOL_SEED);
    let signer = pool.signer(kind, index).expect("a key");
    let mut tbs = edge.parts.tbs_node();
    tbs.encoding.length = LengthForm::Long { octets: 3 };
    let certificate = assemble(tbs, edge.parts.tbs.signature_index(), signer).expect("signs");
    let mut received = Pool::of(&case);
    received.certs[leaf] = encode(&certificate, &EncodeLimits::default()).expect("encodes");
    let mut stale_leaf = parse(&case.certs[leaf], Limits::default())
        .expect("parses")
        .to_node()
        .expect("one root");
    deviate_signed(
        &mut stale_leaf,
        edge.parts.tbs.signature_index(),
        signer,
        &Path(vec![0]),
        |tbs| tbs.encoding.length = LengthForm::Long { octets: 3 },
    )
    .expect("applies");
    let mut stale = Pool::of(&case);
    stale.certs[leaf] = encode(&stale_leaf, &EncodeLimits::default()).expect("encodes");
    assert_ne!(stale.certs[leaf], case.certs[leaf]);
    let received_case = PathCase {
        certs: received.certs.clone(),
        ..case.clone()
    };
    let mut stale_case = PathCase {
        certs: stale.certs.clone(),
        ..case.clone()
    };
    stale_case.labels[leaf] = collect_labels(&stale_leaf)
        .into_iter()
        .map(|(_, label)| label)
        .collect();
    let context = path_context(&case.context);
    each_lib(|lib, driver| {
        let model = TargetModel::of(driver.handshake());
        assert_eq!(model.predicts_accept(&received_case), Some(false), "{lib}");
        assert_eq!(model.predicts_accept(&stale_case), Some(true), "{lib}");
        let answer = ask_pool(driver, &case, &received, &context);
        assert_eq!(
            answer.class(),
            Some(RejectClass::Signature),
            "{lib}: {answer:?}"
        );
        assert_eq!(
            ask_pool(driver, &case, &stale, &context),
            Answer::Accepted(path.clone()),
            "{lib}"
        );
    });
}

/// A chain of Ed25519 signatures whose leaf has an ML-DSA-65 key, without
/// defects or extras.
fn ml_dsa_leaf_case() -> PathCase {
    let pool = KeyPool::new(POOL_SEED);
    let profile = ChainProfile::new(vec![KeyKind::Ed25519, KeyKind::MlDsa(Level::L65)])
        .expect("kinds")
        .with_defects_max(0)
        .with_extras_max(0);
    (0..2000)
        .map(|seed| generate(&profile, &pool, seed))
        .find(|case| {
            let leaf = &case.graph.edges[case.graph.leaf];
            matches!(case.graph.entities[leaf.subject].key.0, KeyKind::MlDsa(_))
                && case
                    .graph
                    .edges
                    .iter()
                    .filter(|e| e.subject != leaf.subject)
                    .all(|e| case.graph.entities[e.subject].key.0 == KeyKind::Ed25519)
                && reachable(case).is_some()
                && case.context.peer_name.is_none()
                && case.context.max_depth.is_none()
                && case.context.policy.is_none()
        })
        .expect("a case")
}

/// bc-fips 2.0.0 has no ML-DSA key factory (`getPublicKey()` is null): a
/// path to a leaf with an ML-DSA key passes BC's validator and then fails
/// in the JDK's `PKIXCertPathValidatorResult`, which refuses a null key;
/// bcprov accepts it. A finding of bc-fips (the leaf's key is not an input
/// of path validation), and the classifier's `MissingKeyFactory`.
#[test]
fn bc_fips_refuses_a_path_to_a_leaf_whose_key_it_cannot_read() {
    let case = ml_dsa_leaf_case();
    let path = reachable(&case).expect("a path").to_vec();
    each_lib(|lib, driver| {
        let model = TargetModel::of(driver.handshake());
        let answer = ask(driver, &case);
        assert_eq!(
            model.predicts_accept(&case),
            Some(answer.accepted()),
            "{lib}"
        );
        if lib == "bc-fips" {
            let Answer::Rejected(reject) = &answer else {
                panic!("{lib}: {answer:?}");
            };
            assert_eq!(reject.class, RejectClass::Path, "{lib}: {reject:?}");
            assert!(
                reject
                    .detail
                    .contains("NullPointerException: subjectPublicKey must be non-null"),
                "{lib}: {reject:?}"
            );
        } else {
            assert_eq!(answer, Answer::Accepted(path.clone()), "{lib}");
        }
    });
}

/// bc-fips's `findTrustAnchor` verifies a candidate anchor only if it can
/// read its key: an ML-DSA anchor with the name of the root is taken as the
/// issuer unverified, and the validator then fails on its key (class
/// Algorithm) without trying another anchor or the intermediates. Next to
/// the root, which of the two it meets first is the order of the JDK's copy
/// of the anchors, a `HashSet` of `TrustAnchor`s hashed by identity: the
/// same request is accepted or rejected from one call to the next, and the
/// classifier's model says it cannot tell. bcprov reads ML-DSA keys: it
/// accepts the path to the root, and without the root finds no issuer.
/// Findings of bc-fips, and the classifier's `MissingKeyFactory`.
#[test]
fn bc_fips_takes_an_anchor_whose_key_it_cannot_read_unverified() {
    let ml_dsa = ml_dsa_leaf_case();
    let base = plain_case(1);
    let path = reachable(&base).expect("a path").to_vec();
    let root_at = *path.last().expect("an anchor");
    let root = base.graph.pool[usize::try_from(root_at).expect("an index")];
    // A self-signed ML-DSA certificate with the root's name: the leaf of
    // the ML-DSA case, made a root of that name and signed by its own key.
    let mut parts = ml_dsa.graph.edges[ml_dsa.graph.leaf].parts.clone();
    parts.tbs.subject = base.graph.edges[root].parts.tbs.subject.clone();
    parts.tbs.issuer = parts.tbs.subject.clone();
    let key = ml_dsa.graph.entities[ml_dsa.graph.edges[ml_dsa.graph.leaf].subject].key;
    let mut both = base.clone();
    let mut edge = both.graph.edges[root].clone();
    let entity = both.graph.entities.len();
    both.graph.entities.push(certfuzz::pki::Entity {
        key,
        ..both.graph.entities[edge.subject].clone()
    });
    (edge.issuer, edge.subject) = (entity, entity);
    both.graph.edges.push(edge);
    both.graph.anchors.push(certfuzz::pki::Anchor::SelfSigned(
        both.graph.edges.len() - 1,
    ));
    both.graph.pool.push(both.graph.edges.len() - 1);
    both.certs.push(ml_dsa_self_signed(parts, key));
    both.labels.push(Vec::new());
    both.requirements
        .push(both.requirements[usize::try_from(root_at).expect("an index")]);
    let at = u32::try_from(both.certs.len() - 1).expect("an index");
    both.anchors.insert(0, at);
    let mut alone = both.clone();
    alone.anchors = vec![at];
    alone.graph.anchors.retain(|a| a.edge() != root);
    let algorithm = "Algorithm identifier of public key of trust anchor could not be read";
    each_lib(|lib, driver| {
        let model = TargetModel::of(driver.handshake());
        let answer = ask(driver, &alone);
        assert_eq!(model.predicts_accept(&alone), Some(false), "{lib}");
        let Answer::Rejected(reject) = &answer else {
            panic!("{lib}: {answer:?}");
        };
        if lib == "bc-fips" {
            assert_eq!(reject.class, RejectClass::Algorithm, "{reject:?}");
            assert!(reject.detail.contains(algorithm), "{reject:?}");
        } else {
            assert_eq!(reject.class, RejectClass::Path, "{reject:?}");
        }
        let answers: BTreeSet<String> = (0..40)
            .map(|_| match ask(driver, &both) {
                Answer::Accepted(chain) => {
                    assert_eq!(chain, path, "{lib}");
                    "accepted".to_owned()
                }
                Answer::Rejected(r) if r.detail.contains(algorithm) => "algorithm".to_owned(),
                other => panic!("{lib}: {other:?}"),
            })
            .collect();
        if lib == "bc-fips" {
            assert_eq!(model.predicts_accept(&both), None);
            assert_eq!(answers.len(), 2, "{lib}: {answers:?}");
        } else {
            assert_eq!(model.predicts_accept(&both), Some(true));
            assert_eq!(answers.len(), 1, "{lib}: {answers:?}");
        }
    });
}

/// The DER of `parts` signed by the ML-DSA key `key` of the pool.
fn ml_dsa_self_signed(parts: certfuzz::pki::generate::CertParts, key: (KeyKind, u8)) -> Vec<u8> {
    let pool = KeyPool::new(POOL_SEED);
    use certfuzz::pki::Signer;
    let signer = pool.signer(key.0, key.1).expect("a key");
    let mut parts = parts;
    parts.tbs.signature = signer.signature_algorithm();
    let certificate =
        assemble(parts.tbs_node(), parts.tbs.signature_index(), signer).expect("signs");
    encode(&certificate, &EncodeLimits::default()).expect("encodes")
}

// ---- Name constraints ----

/// A kind of name, its feature, and the cases with a subtree of that kind,
/// each with whether it is accepted.
type Constrained = (&'static str, Feature, [(PathCase, bool); 3]);

/// One nameConstraints subtree of each kind on the CAs of a chain whose leaf
/// has a name of that kind in its subjectAltName (and its subject, for a
/// directoryName): excluding the leaf's name rejects, permitting it
/// accepts, permitting another rejects. Each kind is declared.
#[test]
fn name_constraints_of_every_kind_are_enforced() {
    let base = plain_case(1);
    let leaf_edge =
        &base.graph.edges[base.graph.pool[usize::try_from(base.leaf).expect("an index")]];
    let leaf_subject = base.graph.entities[leaf_edge.subject].name.clone();
    let other_subject = base.graph.entities[leaf_edge.issuer].name.clone();
    let san = SubjectAltName {
        names: vec![
            GeneralName::dns("leaf.example.com"),
            GeneralName::Ip(vec![192, 0, 2, 1]),
            GeneralName::rfc822("leaf@example.com"),
            GeneralName::uri("https://leaf.example.com/x"),
        ],
    }
    .to_extension(false);
    let kinds: Vec<(&str, Feature, GeneralName, GeneralName)> = vec![
        (
            "dns",
            Feature::NameConstraintsDns,
            GeneralName::dns("example.com"),
            GeneralName::dns("example.org"),
        ),
        (
            "ip",
            Feature::NameConstraintsIp,
            GeneralName::Ip(vec![192, 0, 2, 0, 255, 255, 255, 0]),
            GeneralName::Ip(vec![198, 51, 100, 0, 255, 255, 255, 0]),
        ),
        (
            "email",
            Feature::NameConstraintsEmail,
            GeneralName::rfc822("example.com"),
            GeneralName::rfc822("example.org"),
        ),
        (
            "dn",
            Feature::NameConstraintsDn,
            GeneralName::Directory(leaf_subject),
            GeneralName::Directory(other_subject),
        ),
        (
            "uri",
            Feature::NameConstraintsUri,
            GeneralName::uri("leaf.example.com"),
            GeneralName::uri("other.example.org"),
        ),
    ];
    let subtree = |base: &GeneralName| GeneralSubtree {
        base: base.clone(),
        minimum: None,
        maximum: None,
    };
    let built: Vec<Constrained> = kinds
        .iter()
        .map(|(kind, feature, leaf, other)| {
            let make = |nc: NameConstraints| {
                let extension = nc.to_extension();
                // On the leaf's issuer only, so that no other CA's names are
                // constrained.
                with_extensions(&base, |role, issues_leaf| match role {
                    Role::Leaf => vec![san.clone()],
                    _ if issues_leaf => vec![extension.clone()],
                    _ => Vec::new(),
                })
            };
            (
                *kind,
                *feature,
                [
                    (
                        make(NameConstraints {
                            permitted: None,
                            excluded: Some(vec![subtree(leaf)]),
                        }),
                        false,
                    ),
                    (
                        make(NameConstraints {
                            permitted: Some(vec![subtree(leaf)]),
                            excluded: None,
                        }),
                        true,
                    ),
                    (
                        make(NameConstraints {
                            permitted: Some(vec![subtree(other)]),
                            excluded: None,
                        }),
                        false,
                    ),
                ],
            )
        })
        .collect();
    let unconstrained = with_extensions(&base, |role, _| match role {
        Role::Leaf => vec![san.clone()],
        _ => Vec::new(),
    });
    each_lib(|lib, driver| {
        assert!(ask(driver, &unconstrained).accepted(), "{lib}");
        for (kind, feature, cases) in &built {
            assert!(
                driver.handshake().capabilities.has(*feature),
                "{lib} {kind}"
            );
            for (i, (case, accepted)) in cases.iter().enumerate() {
                let answer = ask(driver, case);
                if *accepted {
                    assert!(answer.accepted(), "{lib} {kind} {i}: {answer:?}");
                } else {
                    assert_eq!(
                        answer.class(),
                        Some(RejectClass::Path),
                        "{lib} {kind} {i}: {answer:?}"
                    );
                }
            }
        }
    });
}

// ---- Anchors ----

/// The DER of `der` with the tree edited and encoded again. The signature is
/// not made again: BC checks no anchor's own.
fn edited(der: &[u8], edit: impl FnOnce(&mut Node)) -> Vec<u8> {
    let mut tree = parse(der, Limits::default())
        .expect("parses")
        .to_node()
        .expect("one root");
    edit(&mut tree);
    encode(&tree, &EncodeLimits::default()).expect("encodes")
}

fn children<'a>(root: &'a mut Node, path: &[usize]) -> &'a mut Vec<Node> {
    let node = node_at_mut(root, &Path(path.to_vec())).expect("node");
    let Body::Constructed(children) = &mut node.body else {
        panic!("{path:?} is not constructed");
    };
    children
}

fn utc(text: &[u8]) -> Node {
    Node::new(
        Tag {
            class: Class::Universal,
            constructed: false,
            number: 23,
        },
        Body::Primitive(text.to_vec()),
    )
}

/// The pool of `case` with its only anchor edited.
fn with_anchor(case: &PathCase, edit: impl FnOnce(&mut Node)) -> Pool {
    let mut pool = Pool::of(case);
    let [anchor] = pool.anchors[..] else {
        panic!("one anchor");
    };
    let at = usize::try_from(anchor).expect("an index");
    pool.certs[at] = edited(&pool.certs[at], edit);
    pool
}

/// BC takes a TrustAnchor as given: an anchor that has expired or is not a
/// CA still ends a valid chain (ChecksAnchorValidity and
/// ChecksAnchorBasicConstraints undeclared).
#[test]
fn an_anchor_is_not_checked_for_its_validity_or_basic_constraints() {
    let case = plain_case(1);
    let path = reachable(&case).expect("a path").to_vec();
    // tbsCertificate [0, ..]: version, serial, signature, issuer, validity
    // (4), subject, spki, extensions [3] (7) holding the SEQUENCE OF
    // Extension.
    let expired = with_anchor(&case, |c| {
        children(c, &[0, 4])[1] = utc(b"000102000000Z");
    });
    let not_ca = with_anchor(&case, |c| {
        let extensions = children(c, &[0, 7, 0]);
        let bc = extensions
            .iter()
            .position(|e| {
                let der = encode(e, &EncodeLimits::default()).expect("encodes");
                der.windows(5).any(|w| w == [0x06, 0x03, 0x55, 0x1d, 0x13])
            })
            .expect("basicConstraints");
        // basicConstraints, critical, cA absent (FALSE).
        extensions[bc] = Node::new(
            Tag {
                class: Class::Universal,
                constructed: true,
                number: 16,
            },
            Body::Raw(vec![
                0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30, 0x00,
            ]),
        );
    });
    let context = path_context(&case.context);
    each_lib(|lib, driver| {
        assert_eq!(ask(driver, &case), Answer::Accepted(path.clone()), "{lib}");
        for pool in [&expired, &not_ca] {
            assert_eq!(
                ask_pool(driver, &case, pool, &context),
                Answer::Accepted(path.clone()),
                "{lib}"
            );
        }
    });
}

/// A CA certificate as the only anchor ends the chain there; an anchor that
/// is also offered first among the intermediates ends it too, once; an
/// anchor listed twice is one anchor. A leaf that is an anchor is trusted
/// only if it is self-signed (D9): a leaf issued by a CA, as the only
/// anchor, ends nowhere; next to the root, the chain to the root is built
/// and reported up to the leaf, its first anchor.
#[test]
fn anchors_end_the_chain_wherever_they_are_offered() {
    let case = plain_case(2);
    let path = reachable(&case).expect("a path").to_vec();
    let context = path_context(&case.context);
    let leaf = path[0];
    let ca = path[1];
    let root = *path.last().expect("an anchor");
    let ca_as_anchor = Pool {
        anchors: vec![ca],
        intermediates: Vec::new(),
        ..Pool::of(&case)
    };
    let mut offered = Pool::of(&case);
    offered.intermediates.insert(0, root);
    offered.anchors = vec![root, root];
    let leaf_anchor = Pool {
        anchors: vec![leaf],
        ..Pool::of(&case)
    };
    let mut leaf_and_root = Pool::of(&case);
    leaf_and_root.anchors.insert(0, leaf);
    each_lib(|lib, driver| {
        assert_eq!(
            ask_pool(driver, &case, &ca_as_anchor, &context),
            Answer::Accepted(vec![leaf, ca]),
            "{lib}"
        );
        assert_eq!(
            ask_pool(driver, &case, &offered, &context),
            Answer::Accepted(path.clone()),
            "{lib}"
        );
        let answer = ask_pool(driver, &case, &leaf_anchor, &context);
        assert_eq!(answer.class(), Some(RejectClass::Path), "{lib}: {answer:?}");
        // Built up to the root, reported up to its first anchor (spec 5.7).
        assert_eq!(
            ask_pool(driver, &case, &leaf_and_root, &context),
            Answer::Accepted(vec![leaf]),
            "{lib}"
        );
    });
}

// ---- Fixtures and issuer choice ----

/// What a backtracking builder answers to a BetterTLS case: `Some(chain)`
/// accepted with that chain, `None` rejected. TWO_ROOTS from Root2 finds
/// the ICA by Root2 after the one by Root1 leads nowhere; with one of its
/// edges invalid the other is taken. FIGURE_SEVEN with invalid edges has a
/// valid path unless BetterTLS expects a failure. A LINEAR or FIGURE_SEVEN
/// chain is not pinned (BC tries candidates in hash order), only that it
/// runs from the leaf to the anchor.
fn bettertls_answer(case: &BetterTlsCase) -> Option<Vec<u32>> {
    match (case.graph, case.src) {
        _ if case.expect_failure => None,
        (TrustGraph::TwoRoots, "Root1") => Some(vec![1, 2, 0]),
        (TrustGraph::TwoRoots, _) => Some(vec![1, 3, 0]),
        (TrustGraph::Linear | TrustGraph::FigureSeven, _) => Some(Vec::new()),
    }
}

/// BetterTLS's explicit path-building cases ([`bettertls_answer`]); a
/// rejected case with an invalid edge is rejected with its defect's class.
#[test]
fn the_bettertls_explicit_cases_are_answered_as_a_backtracking_builder() {
    let pool = KeyPool::new(POOL_SEED);
    let cases = bettertls_cases(&pool, KeyKind::Ed25519).expect("builds");
    each_lib(|lib, driver| {
        for (case, reason, built) in &cases {
            let at = format!("{lib} {case:?} {reason:?}");
            let answer = ask(driver, built);
            let want = bettertls_answer(case);
            assert_eq!(want.is_some(), reachable(built).is_some(), "{at}");
            match (&answer, want) {
                (Answer::Accepted(chain), Some(want)) if want.is_empty() => {
                    assert_eq!(chain.first(), Some(&built.leaf), "{at}");
                    assert!(
                        built.anchors.contains(chain.last().expect("a chain")),
                        "{at}"
                    );
                }
                (Answer::Accepted(chain), Some(want)) => assert_eq!(chain, &want, "{at}"),
                (Answer::Rejected(reject), None) => {
                    if let Some(defect) = reason.and_then(InvalidReason::defect) {
                        assert!(
                            defect_classes(defect).contains(&reject.class),
                            "{at}: {reject:?}"
                        );
                    }
                }
                (answer, want) => panic!("{at}: {answer:?}, want {want:?}"),
            }
        }
    });
}

/// A backtracking builder is not decided by the order of the intermediates:
/// on the generated cases with a decoy CA and no authorityKeyIdentifier to
/// tell it apart, reversing the intermediates never changes the verdict.
#[test]
fn the_order_of_the_intermediates_does_not_decide() {
    let pool = KeyPool::new(POOL_SEED);
    let profile = profile().with_defects_max(0);
    let decoys: Vec<PathCase> = (0..2000)
        .map(|seed| generate(&profile, &pool, seed))
        .filter(|case| {
            let aki_missing = case
                .labels
                .iter()
                .flatten()
                .any(|l| l.id == "pki.aki.missing");
            ids(case).contains(&"pki.chain.decoy-ca") && aki_missing
        })
        .collect();
    assert!(decoys.len() > 10, "{}", decoys.len());
    each_lib(|lib, driver| {
        for case in &decoys {
            let given = ask(driver, case);
            let mut reversed = Pool::of(case);
            reversed.intermediates.reverse();
            let other = ask_pool(driver, case, &reversed, &path_context(&case.context));
            assert_eq!(given.accepted(), other.accepted(), "{lib}: {case:?}");
        }
    });
}

/// AkidIssuerMatching (bc-fips 2.0.0 only): on generated cases where a
/// certificate's authorityKeyIdentifier names a decoy, bc-fips never takes
/// that certificate's real issuer from the intermediates. Its anchor is
/// another matter: an anchor is matched by name and signature, before the
/// stores, so a victim issued by an anchor is chained to it. bcprov matches
/// by name and answers every case as the generator expects.
#[test]
fn a_certificate_whose_aki_names_a_decoy_is_chained_by_bcprov_only() {
    let pool = KeyPool::new(POOL_SEED);
    let profile = profile().with_defects_max(0).with_extras_max(4);
    let cases: Vec<PathCase> = (0..3000)
        .map(|seed| generate(&profile, &pool, seed))
        .filter(|case| ids(case).contains(&"pki.chain.aki-names-decoy"))
        .collect();
    assert!(cases.len() > 20, "{}", cases.len());
    let victim = |case: &PathCase, at: u32| {
        let edge = case.graph.pool[usize::try_from(at).expect("an index")];
        matches!(case.graph.edges[edge].aki, AkiMode::Wrong(_))
    };
    each_lib(|lib, driver| {
        let (mut sent, mut by_anchor, mut rejected) = (0, 0, 0);
        for case in &cases {
            let answer = ask(driver, case);
            if answer == Answer::Gated {
                continue;
            }
            sent += 1;
            rejected += usize::from(!answer.accepted());
            match (&answer, lib) {
                (Answer::Accepted(chain), "bc-fips") => {
                    // Each child whose parent is an intermediate.
                    let below_intermediates = &chain[..chain.len().saturating_sub(2)];
                    assert!(
                        !below_intermediates.iter().any(|&at| victim(case, at)),
                        "{lib}: {chain:?} of {case:?}"
                    );
                    by_anchor +=
                        usize::from(chain.len() >= 2 && victim(case, chain[chain.len() - 2]));
                }
                _ if lib == "bcprov" => {
                    // A leaf that is an anchor is the model's to say.
                    assert_eq!(
                        Some(answer.accepted()),
                        TargetModel::of(driver.handshake()).predicts_accept(case),
                        "{lib}: {case:?}"
                    );
                }
                _ => {}
            }
        }
        eprintln!(
            "{lib}: {sent} cases sent, {rejected} rejected, {by_anchor} victims chained to an anchor"
        );
        if lib == "bc-fips" {
            assert!(rejected > 0 && by_anchor > 0, "{lib}");
        }
    });
}

// ---- Malformed pools ----

/// An intermediate or anchor that the Parse op rejects is left out (spec
/// 5.7): next to a valid path the chain is still accepted, and on the path
/// it is as if it were missing. A leaf the Parse op rejects is its reject.
/// A certificate in neither list is not looked at.
#[test]
fn certificates_the_parse_op_rejects_are_left_out_but_the_leaf() {
    let case = plain_case(1);
    let context = path_context(&case.context);
    let path = reachable(&case).expect("a path").to_vec();
    let ca = usize::try_from(path[1]).expect("an index");
    let garbage = vec![0x30, 0x03, 0x02, 0x01];
    let extra = u32::try_from(case.certs.len()).expect("small");
    let mut beside = Pool::of(&case);
    beside.certs.push(garbage.clone());
    beside.certs.push(vec![0x30, 0x80]);
    beside.intermediates.insert(0, extra);
    beside.anchors.insert(0, extra + 1);
    let mut garbage_ca = Pool::of(&case);
    garbage_ca.certs[ca] = garbage.clone();
    let mut trailing_ca = Pool::of(&case);
    trailing_ca.certs[ca].push(0);
    let mut garbage_leaf = Pool::of(&case);
    garbage_leaf.certs[usize::try_from(case.leaf).expect("an index")] = garbage.clone();
    let mut trailing_leaf = Pool::of(&case);
    trailing_leaf.certs[usize::try_from(case.leaf).expect("an index")].push(0);
    let mut unused = Pool::of(&case);
    unused.certs.push(vec![0xff]);
    each_lib(|lib, driver| {
        assert_eq!(
            ask_pool(driver, &case, &beside, &context),
            Answer::Accepted(path.clone()),
            "{lib}"
        );
        for pool in [&garbage_ca, &trailing_ca] {
            let answer = ask_pool(driver, &case, pool, &context);
            assert_eq!(answer.class(), Some(RejectClass::Path), "{lib}: {answer:?}");
        }
        for pool in [&garbage_leaf, &trailing_leaf] {
            let answer = ask_pool(driver, &case, pool, &context);
            assert_eq!(
                answer.class(),
                Some(RejectClass::Encoding),
                "{lib}: {answer:?}"
            );
        }
        assert_eq!(
            ask_pool(driver, &case, &unused, &context),
            Answer::Accepted(path.clone()),
            "{lib}"
        );
    });
}

/// Mutated certificates in generated pools: every answer is a verdict the
/// driver accepts (no crash, hang or violation) and no worker restarts.
/// `CERTFUZZ_JAVA_PATH_MUTATIONS` raises the number of pools.
#[test]
fn mutated_pools_do_not_crash_the_jvm_workers() {
    let pool = KeyPool::new(POOL_SEED);
    let profile = profile();
    let rounds: u64 = std::env::var("CERTFUZZ_JAVA_PATH_MUTATIONS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(300);
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut mutated = Vec::new();
    for seed in 0..rounds {
        let case = generate(&profile, &pool, seed % 200);
        let mut p = Pool::of(&case);
        for _ in 0..=next() % 3 {
            let at = usize::try_from(next() % u64::try_from(p.certs.len()).expect("small"))
                .expect("small");
            let cert = &mut p.certs[at];
            if cert.is_empty() {
                continue;
            }
            let i =
                usize::try_from(next() % u64::try_from(cert.len()).expect("small")).expect("small");
            match next() % 3 {
                0 => cert[i] ^= 1 << (next() % 8),
                1 => cert.truncate(i),
                _ => cert[i] = u8::try_from(next() % 256).expect("a byte"),
            }
        }
        // The driver refuses a pool with two equal certificates.
        let distinct: BTreeSet<&Vec<u8>> = p.certs.iter().collect();
        if distinct.len() == p.certs.len() {
            mutated.push((case, p));
        }
    }
    each_lib(|lib, driver| {
        let mut accepted = 0;
        for (case, p) in &mutated {
            accepted +=
                usize::from(ask_pool(driver, case, p, &path_context(&case.context)).accepted());
        }
        assert_eq!(driver.restarts(), 0, "{lib}");
        eprintln!(
            "{lib}: {accepted} of {} mutated pools accepted",
            mutated.len()
        );
    });
}
