// SPDX-License-Identifier: Apache-2.0
//! The path operation of the C shims for AWS-LC, OpenSSL and BoringSSL
//! (`adapters/c/common/ossl.c`) through `driver::subprocess`, against chain cases
//! made by certfuzz's `pki`, so that the driver's gate and its checks of a
//! chain apply to every answer.
//!
//! The workers are built by `cargo xtask build-c-adapters`; a library that is
//! not built is skipped with a note. The libraries are built in the plain
//! variant only, so there is no sanitizer run.
#![cfg(target_os = "linux")]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use certfuzz::asn1::{
    Body, Class, EncodeLimits, Limits, Node, Path, Tag, encode, node_at_mut, parse,
};
use certfuzz::diff::{TargetModel, path_context, path_requirements};
use certfuzz::driver::{Subprocess, SubprocessLimits};
use certfuzz::engine::{Budget, TestCase};
use certfuzz::pki::generate::sign_parts;
use certfuzz::pki::{
    AkiMode, AuthorityKeyIdentifier, BetterTlsCase, CertificatePolicies, ChainProfile, Curve,
    EdgeDefect, Expectation, Extension, GeneralName, InvalidReason, KeyKind, KeyPool, PathCase,
    PolicyInformation, Role, Serial, TrustGraph, Version, bettertls_cases,
};
use certfuzz_adapter::{
    Feature, Op, Outcome, PathContext, PathRequirements, PeerName, PolicyInput, Purpose, Reject,
    RejectClass, Request, Requirement, Response, SigAlg, Verdict,
};

const LIBS: [&str; 5] = [
    "aws-lc",
    "aws-lc-5.12",
    "aws-lc-fips-3.6",
    "openssl",
    "boringssl",
];
const POOL_SEED: u64 = 41;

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

fn driver(lib: &str) -> Option<Subprocess> {
    let limits = SubprocessLimits {
        request_timeout: Duration::from_secs(30),
        ..SubprocessLimits::default()
    };
    let path = worker(lib)?;
    Some(Subprocess::spawn(Command::new(path), limits).expect("the worker starts"))
}

fn each_lib(mut test: impl FnMut(&'static str, &mut Subprocess)) {
    for lib in LIBS {
        if let Some(mut driver) = driver(lib) {
            test(lib, &mut driver);
        }
    }
}

/// What a library answered to a path request.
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

/// Whether the issuer a library picks may not be the one on the
/// generator's path: an issuer ambiguous by name, or a decoy that a
/// certificate's authorityKeyIdentifier names (the libraries match it).
fn ambiguous(case: &PathCase) -> bool {
    let ids = ids(case);
    ids.contains(&"pki.chain.ambiguous-issuer") || ids.contains(&"pki.chain.aki-names-decoy")
}

fn reachable(case: &PathCase) -> Option<&[u32]> {
    match &case.expected {
        Expectation::Reachable(path) => Some(path),
        Expectation::Unreachable(_) => None,
    }
}

/// A case with a valid path of at least `intermediates` intermediates, no
/// defect, no extra and a leaf with an IP address.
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

// ---- The declaration ----

/// The features of `lib`'s path, as its shim's comment derives them from the
/// library's source.
fn path_features(lib: &str) -> BTreeSet<Feature> {
    let mut features = BTreeSet::from([
        Feature::RejectsTrailingData,
        Feature::PeerNameDns,
        Feature::PeerNameIp,
        Feature::PeerNameEmail,
        Feature::PurposeCheck,
        Feature::KeyUsageCheck,
        Feature::MaxDepth,
        Feature::PolicyCheck,
        Feature::NameConstraintsDns,
        Feature::NameConstraintsEmail,
        Feature::NameConstraintsDn,
        Feature::NameConstraintsUri,
        Feature::ChecksAnchorValidity,
        Feature::ChecksAnchorBasicConstraints,
        Feature::AnchorOfferedAsIntermediate,
        Feature::CaCertAsAnchor,
        Feature::ReportsChain,
        Feature::AkidIssuerMatching,
        Feature::PolicyExtensions,
    ]);
    // BoringSSL and the AWS-LC FIPS 3.6 branch know no iPAddress subtree;
    // that branch checks the extensions of the untrusted certificates only.
    if !matches!(lib, "boringssl" | "aws-lc-fips-3.6") {
        features.insert(Feature::NameConstraintsIp);
    }
    if lib == "aws-lc-fips-3.6" {
        features.remove(&Feature::ChecksAnchorBasicConstraints);
    }
    features
}

#[test]
fn the_path_declaration_follows_each_librarys_source() {
    each_lib(|lib, driver| {
        let h = driver.handshake();
        assert!(h.build.contains("PARTIAL_CHAIN"), "{}", h.build);
        assert_eq!(
            h.build.contains("X509_STRICT"),
            lib == "openssl",
            "{}",
            h.build
        );
        assert_eq!(
            h.build.contains("policy constraints always enforced"),
            lib == "boringssl",
            "{}",
            h.build
        );
        let c = &h.capabilities;
        assert!(c.ops.contains(&Op::Path), "{lib}");
        assert_eq!(c.features, path_features(lib), "{lib}");
        for alg in SigAlg::ALL {
            let verify = c.sig_algs.get(&(Op::Verify, alg));
            let path = c.sig_algs.get(&(Op::Path, alg));
            if lib == "boringssl" && alg == SigAlg::RsaPkcs1Sha1 {
                assert!(verify.is_some() && path.is_none(), "{lib} {alg:?}");
            } else {
                assert_eq!(path, verify, "{lib} {alg:?}");
            }
        }
    });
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

/// One library's answers to the generated chains.
#[derive(Default)]
struct Tally {
    cases: usize,
    agreed: usize,
    plain: usize,
    plain_agreed: usize,
    /// Leaf-anchor cases the model leaves undetermined.
    undetermined: usize,
    /// Disagreements by kind.
    differ: BTreeMap<String, usize>,
}

/// Every library's answers to `cases` generated chains, against the
/// generator's expectation.
fn tallies(cases: u64) -> BTreeMap<&'static str, Tally> {
    let pool = KeyPool::new(POOL_SEED);
    let profile = profile();
    let generated: Vec<PathCase> = (0..cases)
        .map(|seed| generate(&profile, &pool, seed))
        .collect();
    let mut out = BTreeMap::new();
    each_lib(|lib, driver| {
        let mut t = Tally::default();
        for case in &generated {
            let answer = ask(driver, case);
            assert_ne!(answer, Answer::Gated, "{lib}: {case:?}");
            t.cases += 1;
            let greedy = ambiguous(case);
            t.plain += usize::from(!greedy);
            let expected = reachable(case);
            // RFC 5280 6.1.1 does not validate an anchor's certificate,
            // which some libraries do: their model gives the answer.
            let model = TargetModel::of(driver.handshake()).predicts_accept(case);
            if (anchor_defects(case) || leaf_anchor(case)) && model == Some(answer.accepted()) {
                t.agreed += 1;
                t.plain_agreed += usize::from(!greedy);
                continue;
            }
            // The libraries that build above a leaf that is an anchor
            // are undetermined (`ModelUndetermined(LeafIsAnchor)`):
            // counted apart, not held to the expectation.
            assert!(
                model.is_some() || !leaf_anchor(case) || lib != "boringssl",
                "{lib}: a leaf anchor is BoringSSL's model to say"
            );
            if leaf_anchor(case) && model.is_none() {
                t.undetermined += 1;
                continue;
            }
            if expected.is_some() == answer.accepted() {
                t.agreed += 1;
                t.plain_agreed += usize::from(!greedy);
                if let (Some(path), Answer::Accepted(chain), false) = (expected, &answer, greedy) {
                    assert_eq!(chain, path, "{lib}: the chain of {case:?}");
                }
                continue;
            }
            let key = match (&answer, greedy) {
                (Answer::Rejected(r), true) => {
                    format!("ambiguous issuer, reachable, rejected: {}", r.detail)
                }
                (Answer::Rejected(r), false) => {
                    format!("reachable, rejected: {} {:?}", r.detail, ids(case))
                }
                (_, true) => "ambiguous issuer, unreachable, accepted".to_owned(),
                (_, false) => format!("unreachable, accepted {:?}", ids(case)),
            };
            *t.differ.entry(key).or_insert(0) += 1;
        }
        out.insert(lib, t);
    });
    out
}

/// Over 1000 generated chains each library agrees with the generator on
/// every case without an ambiguous issuer, except OpenSSL's X509_STRICT
/// refusal of a CA without keyUsage (RFC 5280 4.2.1.3 says a CA's
/// certificate MUST have it; 6.1.4 (n) does not ask for it) and BoringSSL's
/// refusal of a chain whose requireExplicitPolicy takes effect, which it
/// applies without being asked for a policy check, and the name-constraint
/// refusals of BoringSSL and AWS-LC FIPS 3.6; it accepts no
/// chain the generator expects unreachable, and where the path is unique it
/// reports the generator's path. Greedy issuer choices are counted, not
/// asserted (`BacktrackingPathBuilder` is not declared). Run with
/// `--nocapture` for the numbers.
#[test]
fn generated_chains_agree_with_the_expectation_but_for_greedy_choices() {
    for (lib, t) in tallies(1000) {
        eprintln!(
            "{lib}: {} of {} agree; without an ambiguous issuer {} of {}; {} undetermined",
            t.agreed, t.cases, t.plain_agreed, t.plain, t.undetermined
        );
        assert!(t.undetermined > 0 || lib == "boringssl", "{lib}");
        for (kind, n) in &t.differ {
            eprintln!("  {n:4} {kind}");
            assert!(
                !kind.contains("accepted"),
                "{lib} accepts an unreachable chain: {kind}"
            );
            assert!(
                kind.starts_with("ambiguous")
                    || (lib == "openssl"
                        && kind.contains("CA cert does not include key usage extension")
                        && kind.contains("pki.chain.ca-no-key-usage"))
                    || (lib == "boringssl"
                        && kind.contains("no explicit policy")
                        && kind.contains("pki.chain.policy-requires-explicit"))
                    // BoringSSL and AWS-LC FIPS 3.6 have no iPAddress
                    // matching, and refuse a leaf with only a commonName
                    // under any constraints.
                    || (no_ip_matching(lib)
                        && kind.contains("unsupported name constraint type")
                        && kind.contains("pki.chain.name-constraints-permits-leaf"))
                    || (no_ip_matching(lib)
                        && kind.contains("leaf has no SANs")
                        && (kind.contains("pki.chain.name-constraints-common-name")
                            || kind.contains("pki.chain.name-constraints-permits-leaf"))),
                "{lib}: {kind}"
            );
        }
        assert!(t.plain > 300, "{lib}: {}", t.plain);
    }
}

/// Whether `lib` refuses an iPAddress name constraint
/// (`nc_match_single` has no iPAddress case) and a CN-only leaf under met
/// constraints.
fn no_ip_matching(lib: &str) -> bool {
    matches!(lib, "boringssl" | "aws-lc-fips-3.6")
}

/// The class each defect is rejected with, as the libraries' error codes
/// map (`VERIFY_ERRORS` in ossl.c). A CA without keyCertSign is not a CA to
/// any of them, whether its issuer lookup or its extensions find it first.
fn defect_classes(defect: EdgeDefect) -> &'static [RejectClass] {
    match defect {
        EdgeDefect::Expired | EdgeDefect::NotYetValid => &[RejectClass::Time],
        EdgeDefect::BadSignature => &[RejectClass::Signature],
        EdgeDefect::EkuMissingServerAuth => &[RejectClass::Usage],
        EdgeDefect::LeafPeerNameMismatch => &[RejectClass::Name],
        EdgeDefect::NoKeyCertSign => &[RejectClass::Path, RejectClass::Usage],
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

/// Each defect alone on a chain without extras: rejected with its class,
/// but the CA without keyUsage, which only OpenSSL's X509_STRICT refuses.
#[test]
fn each_enforced_defect_is_rejected_with_its_class() {
    let pool = KeyPool::new(POOL_SEED);
    let profile = profile().with_extras_max(0);
    let mut found: BTreeMap<String, PathCase> = BTreeMap::new();
    for seed in 0..12000 {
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
        if c.max_depth.is_none()
            && c.policy.is_none()
            && !anchor_defects(&case)
            && let [defect] = defects[..]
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
            if defect == EdgeDefect::CaNoKeyUsage {
                assert!(reachable(case).is_some(), "{id}");
                match lib {
                    "openssl" => assert_eq!(answer.class(), Some(RejectClass::Policy), "{lib}"),
                    _ => assert!(answer.accepted(), "{lib} {id}: {answer:?}"),
                }
                continue;
            }
            if defect.is_stimulus() {
                assert!(reachable(case).is_some(), "{id}");
                // The model gives each library's verdict on the names.
                if matches!(
                    defect,
                    EdgeDefect::NameConstraintsPermitsLeaf | EdgeDefect::NameConstraintsCommonName
                ) {
                    let model = TargetModel::of(driver.handshake());
                    assert_eq!(
                        Some(answer.accepted()),
                        model.predicts_accept(case),
                        "{lib} {id}: {answer:?}"
                    );
                    continue;
                }
                // BoringSSL checks policy constraints whatever it is asked.
                if lib == "boringssl" && defect == EdgeDefect::RequiresExplicitPolicy {
                    assert_eq!(answer.class(), Some(RejectClass::Path), "{lib} {id}");
                } else {
                    assert!(answer.accepted(), "{lib} {id}: {answer:?}");
                }
                continue;
            }
            assert!(reachable(case).is_none(), "{id}");
            let class = answer
                .class()
                .unwrap_or_else(|| panic!("{lib} accepts {id}: {case:?}"));
            assert!(
                defect_classes(defect).contains(&class),
                "{lib} {id}: {answer:?}"
            );
        }
    });
}

// ---- The context ----

fn with(case: &PathCase, edit: impl FnOnce(&mut PathContext)) -> PathContext {
    let mut context = PathContext {
        time: case.context.time,
        ..PathContext::default()
    };
    edit(&mut context);
    context
}

#[test]
fn peer_names_are_matched_against_the_subject_alt_name_only() {
    let case = plain_case(1);
    each_lib(|lib, driver| {
        for (name, accepted) in [
            (PeerName::Dns(b"leaf.example.com".to_vec()), true),
            (PeerName::Dns(b"LEAF.example.COM".to_vec()), true),
            (PeerName::Dns(b"other.example.com".to_vec()), false),
            (PeerName::Dns(Vec::new()), false),
            (PeerName::Ip(vec![192, 0, 2, 1]), true),
            (PeerName::Ip(vec![192, 0, 2, 2]), false),
            (PeerName::Ip([0; 16].to_vec()), false),
            (PeerName::Email(b"leaf@example.com".to_vec()), false),
            (PeerName::Email(Vec::new()), false),
            // OpenSSL would drop the final NUL and match (x509_vpm.c);
            // the shim refuses a NUL in a name for all three.
            (PeerName::Dns(b"leaf.example.com\0".to_vec()), false),
            (PeerName::Dns(b"\0".to_vec()), false),
            (PeerName::Dns(b"leaf\0.example.com".to_vec()), false),
            (PeerName::Email(b"leaf@example.com\0".to_vec()), false),
        ] {
            let context = with(&case, |c| c.peer_name = Some(name.clone()));
            let answer = ask_in(driver, &case, &context);
            let shim = match &name {
                PeerName::Dns(n) | PeerName::Email(n) => n.is_empty() || n.contains(&0),
                PeerName::Ip(_) => false,
            };
            if let Answer::Rejected(r) = &answer {
                assert_eq!(r.detail.starts_with("shim:"), shim, "{lib} {name:?}: {r:?}");
            }
            if accepted {
                assert!(answer.accepted(), "{lib} {name:?}: {answer:?}");
            } else {
                assert_eq!(answer.class(), Some(RejectClass::Name), "{lib} {name:?}");
            }
        }
    });
}

#[test]
fn purposes_check_the_extended_key_usage() {
    let plain = plain_case(1);
    let pool = KeyPool::new(POOL_SEED);
    let client_only = (0..4000)
        .map(|seed| generate(&profile().with_extras_max(0), &pool, seed))
        .find(|case| {
            case.graph
                .edges
                .iter()
                .any(|e| e.defects == [EdgeDefect::EkuMissingServerAuth])
                && case
                    .graph
                    .edges
                    .iter()
                    .filter(|e| !e.defects.is_empty())
                    .count()
                    == 1
        })
        .expect("a leaf for client authentication only");
    each_lib(|lib, driver| {
        for (case, purpose, accepted) in [
            (&plain, Purpose::ServerAuth, true),
            (&plain, Purpose::ClientAuth, true),
            (&plain, Purpose::Any, true),
            (&client_only, Purpose::ServerAuth, false),
            (&client_only, Purpose::ClientAuth, true),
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
                    "{lib} {purpose:?}"
                );
            }
        }
        let oid = with(&plain, |c| {
            c.purpose = Some(Purpose::Oid(vec![0x2b, 0x06, 0x01]));
        });
        assert_eq!(ask_in(driver, &plain, &oid), Answer::Gated, "{lib}");
    });
}

/// The libraries' depth counts the intermediates, as the contract's
/// `MaxDepth` does.
#[test]
fn max_depth_counts_the_intermediates() {
    let case = plain_case(2);
    let intermediates = reachable(&case).expect("a path").len() - 2;
    let depth = u8::try_from(intermediates).expect("small");
    each_lib(|lib, driver| {
        for (max_depth, accepted) in [
            (depth, true),
            (depth + 1, true),
            (depth - 1, false),
            (0, false),
        ] {
            let context = with(&case, |c| c.max_depth = Some(max_depth));
            let answer = ask_in(driver, &case, &context);
            if accepted {
                assert!(answer.accepted(), "{lib} {max_depth}: {answer:?}");
            } else {
                assert_eq!(answer.class(), Some(RejectClass::Path), "{lib} {max_depth}");
            }
        }
    });
}

/// The generated certificates carry no policies, so only an explicit policy
/// stops the path (RFC 5280 6.1.5 (g)).
#[test]
fn an_explicit_policy_rejects_a_chain_without_policies() {
    let case = plain_case(1);
    let private = vec![0x2b, 0x06, 0x01, 0x04, 0x01, 0x81, 0xfd, 0x59, 0x02];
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
                assert_eq!(answer.class(), Some(RejectClass::Path), "{lib} {policy:?}");
            }
        }
        // An OID the library does not decode is the shim's reject.
        let bad = with(&case, |c| {
            c.policy = Some(PolicyInput {
                initial: vec![vec![0x80]],
                ..PolicyInput::default()
            });
        });
        match ask_in(driver, &case, &bad) {
            Answer::Rejected(r) => assert!(r.detail.starts_with("shim:"), "{lib}: {r:?}"),
            other => panic!("{lib}: {other:?}"),
        }
    });
}

/// An OID longer than the shim encodes is the shim's reject, with its own
/// detail.
#[test]
fn a_policy_oid_too_long_for_the_shim_is_its_reject() {
    let case = plain_case(1);
    let long = with(&case, |c| {
        c.policy = Some(PolicyInput {
            initial: vec![vec![0x01; 70_000]],
            ..PolicyInput::default()
        });
    });
    each_lib(|lib, driver| match ask_in(driver, &case, &long) {
        Answer::Rejected(r) => {
            assert_eq!(r.class, RejectClass::Other, "{lib}: {r:?}");
            assert!(
                r.detail.starts_with("shim:") && r.detail.contains("65535"),
                "{lib}: {r:?}"
            );
        }
        other => panic!("{lib}: {other:?}"),
    });
}

/// A leaf whose TBS signature algorithm has a NULL parameter that its
/// signatureAlgorithm has not (same algorithm, so the issuer's key still
/// matches): OpenSSL's X509_STRICT says
/// X509_V_ERR_SIGNATURE_ALGORITHM_INCONSISTENCY before it checks the
/// signature, which the shim maps to Policy like the other profile checks;
/// the other two reject it too.
#[test]
fn an_inconsistent_signature_algorithm_is_openssls_policy_reject() {
    let case = plain_case(1);
    let mut pool = Pool::of(&case);
    let leaf = usize::try_from(case.leaf).expect("an index");
    pool.certs[leaf] = edited(&pool.certs[leaf], |c| {
        children(c, &[0, 2]).push(Node::new(
            Tag {
                class: Class::Universal,
                constructed: false,
                number: 5,
            },
            Body::Primitive(Vec::new()),
        ));
    });
    let context = path_context(&case.context);
    each_lib(|lib, driver| {
        let answer = ask_pool(driver, &case, &pool, &context);
        eprintln!("{lib}: {answer:?}");
        match lib {
            "openssl" => {
                assert_eq!(answer.class(), Some(RejectClass::Policy), "{answer:?}");
                let Answer::Rejected(r) = &answer else {
                    unreachable!()
                };
                // X509_verify_cert_error_string of the inconsistency.
                assert!(r.detail.contains("cert info signature"), "{r:?}");
            }
            _ => assert!(answer.class().is_some(), "{lib}: {answer:?}"),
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
    let pool = KeyPool::new(POOL_SEED);
    let mut tc = TestCase::random(0, Budget::default());
    let mut out = case.clone();
    let extension = extension.to_node().expect("encodes");
    for (at, &edge) in case.graph.pool.iter().enumerate() {
        let edge = &case.graph.edges[edge];
        let mut parts = edge.parts.clone();
        if on(case.graph.entities[edge.subject].role) {
            parts.tbs.extensions.push(extension.clone());
        }
        let issuer = case.graph.entities[edge.issuer].key.0;
        out.certs[at] = sign_parts(&mut tc, &pool, issuer, &parts).expect("signs").0;
    }
    out
}

/// `case` with the leaf's authorityKeyIdentifier replaced by `aki`, or
/// left out if `None`, and the leaf signed again.
fn with_leaf_aki(case: &PathCase, aki: Option<&AuthorityKeyIdentifier>) -> PathCase {
    // extnID authorityKeyIdentifier (2.5.29.35), after the SEQUENCE header.
    const AKI_OID: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x23];
    let pool = KeyPool::new(POOL_SEED);
    let mut tc = TestCase::random(0, Budget::default());
    let mut out = case.clone();
    let leaf = usize::try_from(case.leaf).expect("an index");
    let edge = &case.graph.edges[case.graph.pool[leaf]];
    let mut parts = edge.parts.clone();
    parts.tbs.extensions.retain(|ext| {
        let der = encode(ext, &EncodeLimits::default()).expect("encodes");
        der.get(2..2 + AKI_OID.len()) != Some(AKI_OID)
    });
    if let Some(aki) = aki {
        parts
            .tbs
            .extensions
            .push(aki.to_extension().to_node().expect("encodes"));
    }
    let issuer = case.graph.entities[edge.issuer].key.0;
    out.certs[leaf] = sign_parts(&mut tc, &pool, issuer, &parts).expect("signs").0;
    out
}

/// The authorityCertIssuer and authorityCertSerialNumber that name the
/// certificate at pool index `at`: its issuer's name and its serial.
fn issuer_and_serial(case: &PathCase, at: u32) -> AuthorityKeyIdentifier {
    let edge = &case.graph.edges[case.graph.pool[usize::try_from(at).expect("an index")]];
    let serial = encode(&edge.parts.tbs.serial, &EncodeLimits::default()).expect("encodes");
    AuthorityKeyIdentifier {
        key_id: None,
        issuer: Some(vec![GeneralName::Directory(
            case.graph.entities[edge.issuer].name.clone(),
        )]),
        // 02, a one-octet length, then the contents.
        serial: Some(Serial::from_magnitude(&serial[2..]).expect("a serial")),
    }
}

/// AkidIssuerMatching: X509_check_issued() runs X509_check_akid() on every
/// candidate (aws-lc v3_purp.c:540, openssl v3_purp.c:997 through
/// ossl_x509_likely_issued, boringssl v3_purp.cc:441), which refuses a
/// keyIdentifier other than the candidate's subjectKeyIdentifier and an
/// authorityCertSerialNumber or authorityCertIssuer other than the
/// candidate's serial and issuer name. So a leaf whose AKI names another key,
/// or another serial, finds no issuer although its issuer's name and key are
/// right; an AKI of the right issuer and serial without a keyIdentifier, or
/// no AKI, finds it by name (OpenSSL's X509_STRICT asks for the
/// keyIdentifier, finding P5).
#[test]
fn an_issuer_the_authority_key_identifier_does_not_name_is_not_taken() {
    let case = plain_case(1);
    let path = reachable(&case).expect("a path").to_vec();
    let right = issuer_and_serial(&case, path[1]);
    let mut other_serial = right.clone();
    other_serial.serial = Some(Serial::from_magnitude(&[0x7e; 9]).expect("a serial"));
    let wrong_key = with_leaf_aki(
        &case,
        Some(&AuthorityKeyIdentifier::from_key_id(vec![0x5a; 20])),
    );
    let wrong_serial = with_leaf_aki(&case, Some(&other_serial));
    let issuer_serial = with_leaf_aki(&case, Some(&right));
    let absent = with_leaf_aki(&case, None);
    each_lib(|lib, driver| {
        assert_eq!(ask(driver, &case), Answer::Accepted(path.clone()), "{lib}");
        for wrong in [&wrong_key, &wrong_serial] {
            let answer = ask(driver, wrong);
            assert_eq!(answer.class(), Some(RejectClass::Path), "{lib}: {answer:?}");
        }
        for by_name in [&issuer_serial, &absent] {
            let answer = ask(driver, by_name);
            if lib == "openssl" {
                assert_eq!(
                    answer.class(),
                    Some(RejectClass::Policy),
                    "{lib}: {answer:?}"
                );
            } else {
                assert_eq!(answer, Answer::Accepted(path.clone()), "{lib}");
            }
        }
    });
}

/// On generated cases where a certificate's authorityKeyIdentifier names a
/// decoy (`AkiMode::Wrong`, `pki.chain.aki-names-decoy`), its real issuer
/// matches by name but not by AKI, and the decoy matches by name and AKI but
/// did not sign it. A builder that matches by AKI takes the decoy or nothing,
/// so no accepted chain has such a certificate below its anchor, and cases
/// whose expected path does (the generator matches by name) are rejected.
#[test]
fn a_certificate_whose_aki_names_a_decoy_is_never_chained_to_its_real_issuer() {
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
        let (mut accepted, mut through_victim, mut rejected) = (0, 0, 0);
        for case in &cases {
            let answer = ask(driver, case);
            if let Answer::Accepted(chain) = &answer {
                // An anchor ends the chain, so its own AKI is not matched.
                let issued = chain.split_last().map_or(&[][..], |(_, below)| below);
                assert!(
                    !issued.iter().any(|&at| victim(case, at)),
                    "{lib}: {chain:?} of {case:?}"
                );
                accepted += 1;
            }
            let expected = reachable(case).unwrap_or_default();
            let below = expected.split_last().map_or(&[][..], |(_, below)| below);
            if below.iter().any(|&at| victim(case, at)) {
                through_victim += 1;
                rejected += usize::from(!answer.accepted());
            }
        }
        eprintln!(
            "{lib}: {} cases, {accepted} accepted; {rejected} of {through_victim} whose expected \
             path goes through a certificate whose AKI names a decoy rejected",
            cases.len()
        );
        assert!(accepted > 0 && rejected > 0, "{lib}");
    });
}

/// `case` with every certificate asserting `policy` and signed again.
fn with_policy(case: &PathCase, policy: &[u64]) -> PathCase {
    let extension = CertificatePolicies {
        policies: vec![PolicyInformation::new(policy)],
    }
    .to_extension();
    with_extension(case, &extension, |_| true)
}

/// Finding P10: a CA whose policyConstraints say requireExplicitPolicy 0
/// over certificates without policies. RFC 5280 6.1.5 (g) fails such a
/// path whenever policies are processed; BoringSSL always processes them
/// (check_policy() in X509_verify_cert, the "policy constraints always
/// enforced" of its build string), so it rejects without a Policy item,
/// where AWS-LC and OpenSSL check policies only under POLICY_CHECK, which
/// the shim sets only for a Policy item. With one, all three reject.
#[test]
fn a_required_explicit_policy_binds_boringssl_without_a_policy_item() {
    // policyConstraints, critical: SEQUENCE { [0] IMPLICIT INTEGER 0 }.
    let constraints = Extension::raw(&[2, 5, 29, 36], true, vec![0x30, 0x03, 0x80, 0x01, 0x00]);
    let case = with_extension(&plain_case(1), &constraints, |role| role == Role::Ca);
    let policy = with(&case, |c| c.policy = Some(PolicyInput::default()));
    each_lib(|lib, driver| {
        let bare = ask(driver, &case);
        eprintln!("{lib}: {bare:?}");
        if lib == "boringssl" {
            assert_eq!(bare.class(), Some(RejectClass::Path), "{bare:?}");
        } else {
            assert!(bare.accepted(), "{lib}: {bare:?}");
        }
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
                assert_eq!(answer.class(), Some(RejectClass::Path), "{lib} {initial:?}");
            }
        }
    });
}

/// A validation time before every certificate, also before the epoch and
/// before 1901, is a time error of the library, not of the shim.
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
            let answer = ask_in(driver, &case, &with(&case, |c| c.time = time));
            match answer {
                Answer::Rejected(r) => {
                    assert_eq!(r.class, RejectClass::Time, "{lib} {time}: {r:?}");
                    assert!(!r.detail.starts_with("shim:"), "{lib}: {r:?}");
                }
                other => panic!("{lib} {time}: {other:?}"),
            }
        }
    });
}

// ---- Anchors ----

/// The DER of `der` with the tree edited and encoded again. The signature is
/// not made again: no library checks an anchor's own.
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

/// Every library checks the validity of an anchor, and its basicConstraints
/// where it declares that it does (all but the AWS-LC FIPS 3.6 branch).
#[test]
fn an_anchor_is_checked_for_its_validity_and_basic_constraints() {
    let case = plain_case(1);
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
        assert!(ask(driver, &case).accepted(), "{lib}");
        let answer = ask_pool(driver, &case, &expired, &context);
        assert_eq!(answer.class(), Some(RejectClass::Time), "{lib}: {answer:?}");
        let answer = ask_pool(driver, &case, &not_ca, &context);
        if driver
            .handshake()
            .capabilities
            .has(Feature::ChecksAnchorBasicConstraints)
        {
            assert_eq!(answer.class(), Some(RejectClass::Path), "{lib}: {answer:?}");
        } else {
            assert!(answer.accepted(), "{lib}: {answer:?}");
        }
    });
}

/// A CA certificate as the only anchor ends the chain there; an anchor that
/// is also offered first among the intermediates ends it too, once; an
/// anchor listed twice is one anchor; a leaf that is an anchor is a chain of
/// one.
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
        assert_eq!(
            ask_pool(driver, &case, &leaf_anchor, &context),
            Answer::Accepted(vec![leaf]),
            "{lib}"
        );
    });
}

// ---- Fixtures and issuer choice ----

/// What `lib` answers to a BetterTLS case: `Some(chain)` accepted with that
/// chain, `None` rejected. LINEAR is answered as BetterTLS expects. The
/// libraries are greedy and, with TRUSTED_FIRST, build no alternative
/// chain (aws-lc x509_vfy.c:375, openssl x509_vfy.c:3374), so TWO_ROOTS
/// from Root2 is rejected: the leaf's issuer ICA has two certificates and
/// the first, by Root1, leads nowhere. AWS-LC and OpenSSL prefer an issuer
/// valid at the time (find_issuer, get0_best_issuer_sk), so with Root1>ICA
/// expired they take Root2>ICA; BoringSSL takes the first and rejects.
/// FIGURE_SEVEN with invalid edges is rejected: the first issuer picked at
/// some step is the invalid one.
fn bettertls_answer(
    lib: &str,
    case: &BetterTlsCase,
    reason: Option<InvalidReason>,
) -> Option<Vec<u32>> {
    let clean = case.invalid.is_empty();
    match (case.graph, case.src) {
        _ if case.expect_failure => None,
        (TrustGraph::Linear, _) => Some(Vec::new()),
        (TrustGraph::TwoRoots, "Root1") => Some(vec![1, 2, 0]),
        (TrustGraph::TwoRoots, _) if clean => None,
        (TrustGraph::TwoRoots, _) => {
            (reason == Some(InvalidReason::Expired) && lib != "boringssl").then(|| vec![1, 3, 0])
        }
        (TrustGraph::FigureSeven, _) if clean => Some(vec![1, 2, 5, 4, 6, 0]),
        (TrustGraph::FigureSeven, _) => None,
    }
}

/// BetterTLS's explicit path-building cases, pinned per library
/// ([`bettertls_answer`]; a LINEAR chain is not pinned, only that it runs
/// from the leaf to the anchor). A rejected FIGURE_SEVEN case with invalid
/// edges is rejected with its defect's class. The differential's model of
/// each library (`diff::TargetModel`) predicts the same verdicts.
#[test]
fn the_bettertls_explicit_cases_are_answered_as_each_library_builds() {
    let pool = KeyPool::new(POOL_SEED);
    let cases = bettertls_cases(&pool, KeyKind::Ed25519).expect("builds");
    each_lib(|lib, driver| {
        let model = TargetModel::of(driver.handshake());
        for (case, reason, built) in &cases {
            let at = format!("{lib} {case:?} {reason:?}");
            let answer = ask(driver, built);
            let want = bettertls_answer(lib, case, *reason);
            assert_eq!(model.predicts_accept(built), Some(want.is_some()), "{at}");
            match (&answer, want) {
                (Answer::Accepted(chain), Some(want)) if want.is_empty() => {
                    assert_eq!(chain.first(), Some(&built.leaf), "{at}");
                    assert_eq!(chain.last(), built.anchors.first(), "{at}");
                }
                (Answer::Accepted(chain), Some(want)) => assert_eq!(chain, &want, "{at}"),
                (Answer::Rejected(reject), None) => {
                    if case.graph == TrustGraph::FigureSeven {
                        let defect = reason.and_then(InvalidReason::defect).expect("a defect");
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

/// Validity, CA-ness and name-constraint defects on an anchor's
/// certificate, which RFC 5280 6.1.1 does not validate: each library's
/// answer is its model's (`AnchorChecks`, `NameConstraintsAnchor`), and
/// some library refuses a case the generator expects reachable.
#[test]
fn a_defect_on_an_anchor_is_answered_as_its_model_says() {
    let pool = KeyPool::new(POOL_SEED);
    let profile = profile();
    let cases: Vec<PathCase> = (0..3000)
        .map(|seed| generate(&profile, &pool, seed))
        .filter(|case| {
            let on_anchor = |e: usize| case.graph.anchors.iter().any(|a| a.edge() == e);
            let mut defects = case
                .graph
                .edges
                .iter()
                .enumerate()
                .filter(|(_, e)| !e.defects.is_empty());
            !leaf_anchor(case) && anchor_defects(case) && defects.all(|(e, _)| on_anchor(e))
        })
        .collect();
    assert!(cases.len() > 20, "{}", cases.len());
    each_lib(|lib, driver| {
        let model = TargetModel::of(driver.handshake());
        let (mut refused, mut determined) = (0, 0);
        for case in &cases {
            let answer = ask(driver, case);
            // Two anchors that match the leaf's issuer, one without a
            // subjectKeyIdentifier to compare, leave the model undetermined.
            let Some(accept) = model.predicts_accept(case) else {
                continue;
            };
            determined += 1;
            assert_eq!(
                accept,
                answer.accepted(),
                "{lib}: {answer:?} {:?} {case:?}",
                ids(case)
            );
            refused += usize::from(reachable(case).is_some() && !answer.accepted());
        }
        eprintln!("{lib}: {refused} of {determined} determined refused");
        assert!(determined > 20, "{lib}: {determined}");
        assert!(refused > 0, "{lib}");
    });
}

/// The cases of the seeds of the profile with violations that `keep` keeps
/// (a seed whose violation leaves no label is rejected), with one violation
/// at most: the model of a case with several is the classifier's to leave
/// undetermined, not these tests'.
fn violated_cases(seeds: u64, keep: impl Fn(&PathCase) -> bool) -> Vec<PathCase> {
    let pool = KeyPool::new(POOL_SEED);
    let profile = ChainProfile::from_config(&format!("{};violations-max=3", profile().config()))
        .expect("a profile");
    (0..seeds)
        .filter_map(|seed| {
            profile
                .generate(&mut TestCase::random(seed, Budget::default()), &pool)
                .ok()
        })
        .filter(|case| {
            case.graph
                .edges
                .iter()
                .map(|e| e.violations.len())
                .sum::<usize>()
                <= 1
                && keep(case)
        })
        .collect()
}

/// Whether `edge` is self-issued by name and signed by another key, as a
/// key rollover is.
fn is_rollover(edge: &certfuzz::pki::Edge) -> bool {
    edge.issuer != edge.subject && edge.parts.tbs.subject == edge.parts.tbs.issuer
}

/// Each library's answers to `cases` are its model's; `rule` says which
/// libraries have the rule under test, and for those at least one answer
/// differs from the generator's expectation, so the model's rule is what
/// the answers pin.
fn answered_as_the_model_says(cases: &[PathCase], rule: impl Fn(&str) -> bool) {
    assert!(cases.len() > 3, "{}", cases.len());
    each_lib(|lib, driver| {
        let model = TargetModel::of(driver.handshake());
        let (mut differing, mut determined) = (0, 0);
        for case in cases {
            let answer = ask(driver, case);
            // Several matching anchors leave the model undetermined.
            let Some(accept) = model.predicts_accept(case) else {
                continue;
            };
            determined += 1;
            assert_eq!(
                accept,
                answer.accepted(),
                "{lib}: {answer:?} {:?} {case:?}",
                ids(case)
            );
            differing += usize::from(reachable(case).is_some() != answer.accepted());
        }
        eprintln!("{lib}: {differing} of {determined} differ from the expectation");
        assert!(determined > 3, "{lib}: {determined}");
        assert!(!rule(lib) || differing > 0, "{lib}");
    });
}

/// A key rollover on the path with a depth limit of the intermediates that
/// are not self-issued: RFC 5280 6.1.4 (l) counts no more, the libraries
/// count the rollover too and refuse, and the model says so (`DepthRule`).
#[test]
fn a_rollover_under_a_depth_limit_is_answered_as_its_model_says() {
    let pool = KeyPool::new(POOL_SEED);
    let profile = profile();
    let cases: Vec<PathCase> = (0..6000)
        .map(|seed| generate(&profile, &pool, seed))
        .filter_map(|mut case| {
            let path = reachable(&case)?;
            if leaf_anchor(&case) || anchor_defects(&case) || case.context.policy.is_some() {
                return None;
            }
            let inner: Vec<usize> = path
                .get(1..path.len() - 1)?
                .iter()
                .map(|&at| case.graph.pool[usize::try_from(at).expect("an index")])
                .collect();
            let plain = inner
                .iter()
                .filter(|&&e| {
                    case.graph.edges[e].parts.tbs.subject != case.graph.edges[e].parts.tbs.issuer
                })
                .count();
            if plain == inner.len() {
                return None;
            }
            case.context.max_depth = Some(u8::try_from(plain).expect("small"));
            Some(case)
        })
        .collect();
    answered_as_the_model_says(&cases, |_| true);
}

/// A rollover without a subjectKeyIdentifier, or without an
/// authorityKeyIdentifier on its child: the OpenSSL family marks a
/// certificate self-signed by its names (EXFLAG_SS), comparing the
/// identifiers only when both exist, and ends the chain there; the model
/// says so (`SelfSignedByNames`).
#[test]
fn a_rollover_without_key_identifiers_is_answered_as_its_model_says() {
    let without_ski = |case: &PathCase| {
        case.graph
            .edges
            .iter()
            .any(|e| is_rollover(e) && !e.has_subject_key_identifier())
    };
    let without_aki = |case: &PathCase| {
        case.graph
            .edges
            .iter()
            .any(|e| is_rollover(e) && e.aki == AkiMode::Absent)
    };
    for missing in [&without_ski as &dyn Fn(&PathCase) -> bool, &without_aki] {
        // Not with a version 1 certificate in the pool: a self-signed
        // looking decoy without extensions ahead of the rollover is picked
        // differently by the model (the version 1 tests hold those).
        let cases = violated_cases(30000, |case| {
            missing(case)
                && !leaf_anchor(case)
                && !anchor_defects(case)
                && case
                    .graph
                    .edges
                    .iter()
                    .all(|e| !matches!(e.parts.tbs.version, Version::V1 | Version::V1Explicit))
        });
        answered_as_the_model_says(&cases, |_| false);
    }
}

/// A self-signed version 1 anchor, which has no basicConstraints: the
/// OpenSSL family takes it as a CA (V1_ROOT), so a library that checks the
/// CA-ness of its anchors still accepts it.
#[test]
fn a_version_1_anchor_is_answered_as_its_model_says() {
    let v1_anchor = |case: &PathCase| {
        case.graph.anchors.iter().any(|a| {
            let e = &case.graph.edges[a.edge()];
            e.issuer == e.subject
                && matches!(e.parts.tbs.version, Version::V1 | Version::V1Explicit)
        })
    };
    // A violation elsewhere than on the anchor is the classifier's: the
    // model predicts the path.
    let cases = violated_cases(12000, |case| {
        v1_anchor(case)
            && !leaf_anchor(case)
            && case.graph.edges.iter().enumerate().all(|(at, e)| {
                e.violations.is_empty() || case.graph.anchors.iter().any(|a| a.edge() == at)
            })
    });
    assert!(cases.len() > 5, "{}", cases.len());
    each_lib(|lib, driver| {
        let model = TargetModel::of(driver.handshake());
        let mut taken = 0;
        for case in &cases {
            let answer = ask(driver, case);
            let Some(accept) = model.predicts_accept(case) else {
                continue;
            };
            assert_eq!(
                accept,
                answer.accepted(),
                "{lib}: {answer:?} {:?} {case:?}",
                ids(case)
            );
            let lacks = case.graph.anchors.iter().any(|a| {
                case.graph
                    .edge_blocks(a.edge(), &case.context)
                    .iter()
                    .any(|l| l.id == "pki.chain.issuer-no-basic-constraints")
            });
            taken += usize::from(lacks && answer.accepted());
        }
        eprintln!("{lib}: {taken} of {} taken as a CA", cases.len());
        assert!(taken > 0, "{lib}");
    });
}

/// A leaf that is a trust anchor: BoringSSL trusts it at once and its model
/// says every answer (the libraries that build above it first are
/// undetermined).
#[test]
fn a_leaf_that_is_an_anchor_is_answered_as_boringssls_model_says() {
    let pool = KeyPool::new(POOL_SEED);
    let profile = profile();
    let cases: Vec<PathCase> = (0..3000)
        .map(|seed| generate(&profile, &pool, seed))
        .filter(leaf_anchor)
        .collect();
    assert!(cases.len() > 5, "{}", cases.len());
    each_lib(|lib, driver| {
        if lib != "boringssl" {
            return;
        }
        let model = TargetModel::of(driver.handshake());
        for case in &cases {
            let answer = ask(driver, case);
            assert_eq!(
                model.predicts_accept(case),
                Some(answer.accepted()),
                "{lib}: {answer:?} {:?}",
                ids(case)
            );
        }
    });
}

/// An extKeyUsage without serverAuth on an intermediate, for a context that
/// asks for server authentication: RFC 5280 does not read it down the
/// chain, but the libraries read it there: every answer is its model's.
#[test]
fn an_intermediate_without_server_auth_is_answered_as_its_model_says() {
    let pool = KeyPool::new(POOL_SEED);
    let profile = profile();
    let cases: Vec<PathCase> = (0..30000)
        .map(|seed| generate(&profile, &pool, seed))
        .filter(|case| {
            let on_ca: Vec<usize> = (0..case.graph.edges.len())
                .filter(|&e| {
                    e != case.graph.leaf
                        && case.graph.edges[e]
                            .defects
                            .contains(&EdgeDefect::EkuMissingServerAuth)
                })
                .collect();
            !on_ca.is_empty()
                && case.context.purpose == Some(certfuzz::pki::Purpose::ServerAuth)
                && case.context.policy.is_none()
                && case.context.max_depth.is_none()
        })
        .collect();
    assert!(cases.len() > 5, "{}", cases.len());
    each_lib(|lib, driver| {
        let model = TargetModel::of(driver.handshake());
        let mut refused = 0;
        for case in &cases {
            let answer = ask(driver, case);
            assert_eq!(
                Some(answer.accepted()),
                model.predicts_accept(case),
                "{lib}: {answer:?} {:?}",
                ids(case)
            );
            refused += usize::from(!answer.accepted());
        }
        assert!(refused > 0, "{lib}");
        eprintln!("{lib}: {refused} of {} refused", cases.len());
    });
}

/// The libraries take the first issuer that matches by name and key
/// identifier, so the order of the intermediates decides a chain whose
/// decoy has no authorityKeyIdentifier to tell it apart: the generated
/// cases where reversing the intermediates turns a reject into an accept.
/// None of them backtracks.
#[test]
fn the_order_of_the_intermediates_decides_a_greedy_choice() {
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
        let mut flips = 0;
        for case in &decoys {
            let given = ask(driver, case);
            let mut reversed = Pool::of(case);
            reversed.intermediates.reverse();
            let other = ask_pool(driver, case, &reversed, &path_context(&case.context));
            flips += usize::from(given.accepted() != other.accepted());
        }
        eprintln!("{lib}: {flips} of {} decoy cases flip", decoys.len());
        assert!(flips > 0, "{lib}");
    });
}

// ---- Malformed pools ----

/// An intermediate or anchor that does not decode, or that has trailing
/// bytes, is left out (spec 5.7): next to a valid path the chain is still
/// accepted, and on the path it is as if it were missing. A leaf that does
/// not decode is the library's Encoding reject. A certificate in neither
/// list is not looked at.
#[test]
fn certificates_that_do_not_decode_are_left_out_but_the_leaf() {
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
        let answer = ask_pool(driver, &case, &garbage_leaf, &context);
        assert_eq!(
            answer.class(),
            Some(RejectClass::Encoding),
            "{lib}: {answer:?}"
        );
        assert_eq!(
            ask_pool(driver, &case, &unused, &context),
            Answer::Accepted(path.clone()),
            "{lib}"
        );
    });
}

/// Mutated certificates in generated pools: every answer is a verdict the
/// driver accepts (no crash, hang or violation). `CERTFUZZ_C_PATH_MUTATIONS`
/// raises the number of pools per library.
#[test]
fn mutated_pools_do_not_crash_the_libraries() {
    let pool = KeyPool::new(POOL_SEED);
    let profile = profile();
    let rounds: u64 = std::env::var("CERTFUZZ_C_PATH_MUTATIONS")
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
        eprintln!(
            "{lib}: {accepted} of {} mutated pools accepted",
            mutated.len()
        );
    });
}
