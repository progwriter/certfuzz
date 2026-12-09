// SPDX-License-Identifier: Apache-2.0
//! The webpki adapter's path operation against chains made by certfuzz's
//! `pki`, run through the in-process driver so that its checks (the refusals,
//! the chain rule, `UnsupportedButDeclared`) apply to every answer.
//!
//! The reachability label of a case is an intent, not a gate; where webpki
//! answers otherwise, the test names the webpki behaviour that explains it
//! and fails on any disagreement it cannot explain.

use std::collections::BTreeMap;

use certfuzz::asn1::{Body, EncodeLimits, Limits, Node, encode, parse};
use certfuzz::diff::{TargetModel, path_context, path_requirements};
use certfuzz::driver::InProcess;
use certfuzz::engine::{Budget, TestCase};
use certfuzz::pki::Signer as _;
use certfuzz::pki::{
    ChainContext, ChainProfile, Curve, EdgeDefect, Expectation, Hash, KeyKind, KeyPool, Level,
    PathCase, PeerName, SelfIssuedCounted, SigScheme, SignatureAlgorithm, SignedWith,
    bettertls_cases, resign, signature_algorithm,
};
use certfuzz_adapter::{
    Adapter, Feature, Outcome, PathContext, RejectClass, Request, Requirement, Response, Verdict,
};
use certfuzz_adapter_webpki::{DEPTH_CAP_DETAIL, SIGNATURE_BUDGET_DETAIL, WebpkiAdapter};

/// `MAX_SUB_CA_COUNT` of webpki's verify_cert.rs.
const WEBPKI_MAX_INTERMEDIATES: u8 = 6;

type Driver = InProcess<fn() -> Box<dyn Adapter>>;

fn driver() -> Driver {
    fn build() -> Box<dyn Adapter> {
        Box::new(WebpkiAdapter)
    }
    InProcess::new(build as fn() -> Box<dyn Adapter>).expect("the handshake is valid")
}

/// The outcome of `case` asked with `context`, or `None` when the case
/// needs what webpki does not declare (the harness would not send it).
fn ask_with(driver: &mut Driver, case: &PathCase, context: &PathContext) -> Option<Outcome> {
    let mut needs = path_requirements(case);
    needs.features = certfuzz_adapter::PathRequirements::new(context, []).features;
    if !driver.handshake().capabilities.supports_path(&needs) {
        return None;
    }
    let certs: Vec<&[u8]> = case.certs.iter().map(Vec::as_slice).collect();
    let request = Request::Path {
        certs: &certs,
        leaf: case.leaf,
        intermediates: &case.intermediates,
        anchors: &case.anchors,
        context,
    };
    let mut outcomes = driver.run_gated(&[request], &[Some(Requirement::Path(needs))]);
    assert_eq!(outcomes.len(), 1);
    outcomes.pop()
}

/// webpki checks no email address, so a case that asks for one is asked
/// without a peer name.
fn drop_email_peer(case: &mut PathCase) {
    if matches!(case.context.peer_name, Some(PeerName::Email(_))) {
        case.context.peer_name = None;
    }
}

fn ask(driver: &mut Driver, case: &PathCase) -> Option<Outcome> {
    ask_with(driver, case, &path_context(&case.context))
}

/// The chain of an accepted path, or the reject; anything else (a crash, a
/// driver violation, a request not run) fails the test.
fn answer(outcome: Option<Outcome>, at: &str) -> Result<Vec<u32>, certfuzz_adapter::Reject> {
    match outcome {
        Some(Outcome::Returned(Verdict::Accept(Response::Path { chain: Some(chain) }))) => {
            Ok(chain)
        }
        Some(Outcome::Returned(Verdict::Reject(reject))) => Err(reject),
        other => panic!("{at}: {other:?}"),
    }
}

fn kinds() -> Vec<KeyKind> {
    vec![
        KeyKind::Ed25519,
        KeyKind::Ecdsa(Curve::P256),
        KeyKind::Ecdsa(Curve::P384),
        KeyKind::Ecdsa(Curve::P521),
        KeyKind::MlDsa(Level::L44),
        KeyKind::Rsa(2048),
    ]
}

fn has_label(labels: &[certfuzz::asn1::Label], id: &str) -> bool {
    labels.iter().any(|l| l.id == id)
}

fn ambiguous(case: &PathCase) -> bool {
    case.labels
        .iter()
        .any(|l| has_label(l, "pki.chain.ambiguous-issuer"))
}

/// Whether each certificate of `chain` (pool indices) is issued by the
/// subject of the next one: same name and same key. The driver checks that a
/// chain is made of the offered certificates; this checks that the adapter
/// mapped webpki's choice back to the right ones, among namesakes too.
fn issued_in_order(case: &PathCase, chain: &[u32]) -> bool {
    let edge = |at: u32| {
        usize::try_from(at)
            .ok()
            .and_then(|at| case.graph.pool.get(at))
            .map(|&e| &case.graph.edges[e])
    };
    chain.windows(2).all(|pair| {
        let (Some(child), Some(parent)) = (edge(pair[0]), edge(pair[1])) else {
            return false;
        };
        let (issuer, subject) = (
            &case.graph.entities[child.issuer],
            &case.graph.entities[parent.subject],
        );
        issuer.key == subject.key && child.parts.tbs.issuer == parent.parts.tbs.subject
    })
}

#[derive(Default, Debug)]
struct Tally {
    agreed_reachable: usize,
    agreed_unreachable: usize,
    /// Accepted where a path is blocked only by a missing keyCertSign,
    /// which webpki does not check.
    ignores_key_usage: usize,
    /// Rejected where every path has more than webpki's six
    /// intermediates.
    depth_cap: usize,
    /// Of those, how many name the cap in the detail (webpki reports the
    /// error of another branch when it ranks higher).
    depth_cap_named: usize,
    /// Asked for a depth limit or policies, which webpki does not declare.
    gated: usize,
    /// As generated, asking for no context item at all.
    no_context_feature: usize,
    /// Where webpki's refusal of a certificate with a critical policy
    /// extension, which RFC 5280 6.1 processes, changes the answer.
    critical_policy: usize,
    /// The reachability search gave up; not compared.
    search_limit: usize,
    /// With a constraint kind webpki does not follow RFC 5280 for, where
    /// the model gave a verdict, and webpki's was it.
    names_modelled: usize,
    unexplained: Vec<String>,
}

/// Generated chains: the answer agrees with the reachability label except
/// where a known webpki behaviour explains it, every accepted chain passes
/// the driver's chain check, and with the pool lists reversed webpki answers
/// the same (it backtracks, so the order does not decide).
#[test]
fn generated_chains_agree_with_the_reachability_label() {
    let pool = KeyPool::new(41);
    // The default profile, and the largest graphs the generator makes.
    let profiles = [(4, 2, 2), (8, 3, 4)].map(|(depth, defects, extras)| {
        ChainProfile::new(kinds())
            .expect("kinds")
            .with_depth_max(depth)
            .with_defects_max(defects)
            .with_extras_max(extras)
    });
    let mut driver = driver();
    let mut tally = Tally::default();
    let mut per_label: BTreeMap<&'static str, (usize, usize)> = BTreeMap::new();
    // Cases with a certificate of two candidate issuers that webpki should
    // accept, and how many it does.
    let mut ambiguous_reachable = (0, 0);
    for (profile, seed) in profiles
        .iter()
        .flat_map(|p| (0..1000).map(move |seed| (p, seed)))
    {
        let at = format!("{} seed {seed}", profile.config());
        let original = profile
            .generate(&mut TestCase::random(seed, Budget::default()), &pool)
            .expect("generates");
        if ask(&mut driver, &original).is_none() {
            tally.gated += 1;
        }
        tally.no_context_feature += usize::from(path_requirements(&original).features.is_empty());
        let mut case = original;
        case.context.max_depth = None;
        drop_email_peer(&mut case);
        case.context.policy = None;
        // webpki's rules for names are its own (the path model's
        // `NameRules`): where a case has a kind of constraint it does not
        // follow RFC 5280 for, its verdict is the model's.
        // It applies the constraints of an anchor and of a self-issued
        // certificate too (`NameConstraintsAnchor`, `NameConstraintsSelfIssued`).
        let anchor_constraints = case.graph.anchors.iter().any(|a| {
            case.graph.edges[a.edge()]
                .defects
                .iter()
                .any(|d| d.is_name_constraint())
        });
        let self_issued_constraints = case
            .graph
            .extras
            .iter()
            .any(|e| matches!(e, certfuzz::pki::Extra::SelfIssued { .. }))
            && case
                .graph
                .edges
                .iter()
                .flat_map(|e| &e.defects)
                .any(|d| d.is_name_constraint());
        if anchor_constraints
            || self_issued_constraints
            || case.graph.edges.iter().flat_map(|e| &e.defects).any(|d| {
                matches!(
                    d,
                    EdgeDefect::NameConstraintsPermitted
                        | EdgeDefect::NameConstraintsExcludeIp
                        | EdgeDefect::NameConstraintsPermittedIp
                        | EdgeDefect::NameConstraintsExcludeEmail
                        | EdgeDefect::NameConstraintsPermittedEmail
                        | EdgeDefect::NameConstraintsExcludeUri
                        | EdgeDefect::NameConstraintsPermittedUri
                        | EdgeDefect::NameConstraintsExcludeDn
                        | EdgeDefect::NameConstraintsPermittedDn
                        | EdgeDefect::NameConstraintsCommonName
                        | EdgeDefect::NameConstraintsPermitsLeaf
                )
            })
        {
            let got = answer(ask(&mut driver, &case), &at);
            let predicted = TargetModel::of(driver.handshake()).predicts_accept(&case);
            if let Some(predicted) = predicted {
                assert_eq!(got.is_ok(), predicted, "{at}: {got:?}");
                tally.names_modelled += 1;
            }
            continue;
        }
        let expected = case.graph.reachable(&case.context);
        // What webpki should answer: it ignores keyUsage, so it may take a
        // path that only a missing keyCertSign blocks, and it stops at six
        // intermediates.
        let mut blind = case.graph.clone();
        for edge in &mut blind.edges {
            edge.defects.retain(|d| *d != EdgeDefect::NoKeyCertSign);
        }
        // webpki counts a self-issued intermediate against the cap and a
        // pathLenConstraint, and builds above a leaf that is an anchor
        // (`SelfIssuedCounted`, `ModelUndetermined(LeafIsAnchor)` is for the
        // libraries that trust it).
        blind.counts = SelfIssuedCounted {
            depth: true,
            path_len: true,
        };
        let leaf = blind.leaf;
        blind.anchors.retain(|anchor| anchor.edge() != leaf);
        let capped = ChainContext {
            max_depth: Some(WEBPKI_MAX_INTERMEDIATES),
            ..case.context.clone()
        };
        // webpki supports no policy extension, so it refuses a certificate
        // that marks one critical: a leaf ends the search, and an
        // intermediate or anchor is not offered as an issuer.
        let model_rfc = blind.reachable(&capped);
        for edge in 0..blind.edges.len() {
            if blind.edges[edge].has_critical_policy_extension() {
                blind.edges[edge].validity = (i64::MAX, i64::MAX);
                blind.anchors.retain(|anchor| anchor.edge() != edge);
            }
        }
        let model = blind.reachable(&capped);
        if let Err(labels) = &expected
            && has_label(labels, "pki.chain.search-limit")
        {
            tally.search_limit += 1;
            continue;
        }
        let got = answer(ask(&mut driver, &case), &at);

        let mut reversed = case.clone();
        reversed.intermediates.reverse();
        reversed.anchors.reverse();
        let again = answer(ask(&mut driver, &reversed), &at);
        assert_eq!(got.is_ok(), again.is_ok(), "{at}: {got:?} vs {again:?}");

        if let Err(labels) = &expected
            && let [label] = labels.as_slice()
        {
            let entry = per_label.entry(label.id).or_default();
            if got.is_ok() {
                entry.0 += 1;
            } else {
                entry.1 += 1;
            }
        }
        if model.is_ok() && expected.is_ok() && ambiguous(&case) {
            ambiguous_reachable.0 += 1;
            ambiguous_reachable.1 += usize::from(got.is_ok());
        }
        if let Ok(chain) = &got {
            assert!(issued_in_order(&case, chain), "{at}: {chain:?}");
        }
        assert_eq!(got.is_ok(), model.is_ok(), "{at}: {got:?} vs {model:?}");
        if model.is_ok() != model_rfc.is_ok() {
            tally.critical_policy += 1;
            continue;
        }
        match (&expected, &got) {
            (Ok(_), Ok(chain)) => {
                assert!(chain.len() <= 8, "{at}: {chain:?}");
                tally.agreed_reachable += 1;
            }
            (Err(_), Err(_)) => tally.agreed_unreachable += 1,
            // The model only adds paths blocked by keyUsage alone and only
            // removes paths over the cap, so each side has one cause.
            (Err(_), Ok(_)) if model.is_ok() => tally.ignores_key_usage += 1,
            (Ok(_), Err(reject)) if model.is_err() => {
                tally.depth_cap += 1;
                tally.depth_cap_named += usize::from(reject.detail == DEPTH_CAP_DETAIL);
            }
            (expected, got) => tally.unexplained.push(format!(
                "{at}: expected {expected:?}, got {got:?}, extras {:?}",
                case.graph.extras
            )),
        }
    }
    eprintln!("{tally:#?}\nsingle blocking label (accepted, rejected): {per_label:#?}");
    eprintln!("ambiguous issuer, reachable (cases, accepted): {ambiguous_reachable:?}");
    assert!(tally.unexplained.is_empty(), "{:#?}", tally.unexplained);
    assert!(tally.agreed_reachable > 100, "{tally:?}");
    assert!(tally.agreed_unreachable > 100, "{tally:?}");
    assert!(tally.gated > 0, "{tally:?}");
    assert!(tally.critical_policy > 0, "{tally:?}");
    assert!(tally.names_modelled > 100, "{tally:?}");
    assert!(ambiguous_reachable.0 > 100, "{ambiguous_reachable:?}");
    assert_eq!(ambiguous_reachable.0, ambiguous_reachable.1);

    // Every defect webpki enforces is seen alone and rejected; keyUsage is
    // seen and ignored.
    for id in [
        "pki.chain.expired",
        "pki.chain.not-yet-valid",
        "pki.chain.issuer-not-ca",
        "pki.chain.issuer-no-basic-constraints",
        "pki.chain.path-len-exceeded",
        "pki.chain.bad-signature",
        "pki.chain.wrong-issuer-name",
        "pki.chain.eku-missing-server-auth",
        "pki.chain.name-constraints-exclude",
        "pki.chain.leaf-peer-name-mismatch",
    ] {
        let (accepted, rejected) = per_label.get(id).copied().unwrap_or_default();
        assert!(
            rejected > 0 && accepted == 0,
            "{id}: {accepted} accepted, {rejected} rejected"
        );
    }
    // A reject of a case that keyUsage alone blocks is a policy extension or
    // the depth cap, which the model above has already checked.
    let (accepted, _) = per_label
        .get("pki.chain.issuer-no-key-cert-sign")
        .copied()
        .unwrap_or_default();
    assert!(accepted > 0, "no-key-cert-sign: {accepted}");
}

/// The simplest chain of `kind` with `depth` intermediates and nothing
/// else: no defects, no extras, an empty context but for the time.
fn plain(pool: &KeyPool, kind: KeyKind, depth: usize) -> PathCase {
    let profile = ChainProfile::new(vec![kind])
        .expect("kinds")
        .with_defects_max(0)
        .with_extras_max(0);
    for seed in 0.. {
        let mut case = profile
            .generate(&mut TestCase::random(seed, Budget::default()), pool)
            .expect("generates");
        if case.intermediates.len() == depth && matches!(case.expected, Expectation::Reachable(_)) {
            // Dropping every optional item keeps the path valid.
            case.context = ChainContext {
                time: case.context.time,
                purpose: None,
                peer_name: None,
                max_depth: None,
                policy: None,
            };
            return case;
        }
    }
    unreachable!("the profile draws every depth")
}

#[test]
fn the_reported_chain_runs_from_the_leaf_through_the_intermediates_to_the_anchor() {
    let pool = KeyPool::new(1);
    let mut driver = driver();
    let case = plain(&pool, KeyKind::Ed25519, 2);
    let Expectation::Reachable(want) = case.expected.clone() else {
        panic!("a plain chain is reachable");
    };
    assert_eq!(answer(ask(&mut driver, &case), "plain"), Ok(want));
}

#[test]
fn peer_names_of_the_leaf_match_and_others_do_not() {
    let pool = KeyPool::new(1);
    let mut driver = driver();
    let profile = ChainProfile::new(vec![KeyKind::Ed25519])
        .expect("kinds")
        .with_defects_max(0)
        .with_extras_max(0);
    let mut seen_ip = false;
    for seed in 0..40 {
        let case = profile
            .generate(&mut TestCase::random(seed, Budget::default()), &pool)
            .expect("generates");
        let base = PathContext {
            time: case.context.time,
            ..PathContext::default()
        };
        for name in &case.graph.leaf_names {
            let peer = match name {
                PeerName::Dns(n) => certfuzz_adapter::PeerName::Dns(n.clone()),
                PeerName::Ip(a) => {
                    seen_ip = true;
                    certfuzz_adapter::PeerName::Ip(a.clone())
                }
                // webpki checks no email address against a certificate.
                PeerName::Email(_) => continue,
            };
            let context = PathContext {
                peer_name: Some(peer),
                ..base.clone()
            };
            let got = answer(ask_with(&mut driver, &case, &context), "match");
            assert!(got.is_ok(), "seed {seed} {name:?}: {got:?}");
        }
        for peer in [
            certfuzz_adapter::PeerName::Dns(b"other.example.com".to_vec()),
            certfuzz_adapter::PeerName::Ip(vec![198, 51, 100, 1]),
            certfuzz_adapter::PeerName::Ip(vec![
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 99,
            ]),
        ] {
            let context = PathContext {
                peer_name: Some(peer.clone()),
                ..base.clone()
            };
            let got = answer(ask_with(&mut driver, &case, &context), "mismatch");
            let Err(reject) = got else {
                panic!("seed {seed} {peer:?}: accepted");
            };
            assert_eq!(reject.class, RejectClass::Name, "{reject:?}");
        }
    }
    assert!(seen_ip, "no leaf with an IP address in 40 seeds");
}

/// The leaf of a plain chain has no extKeyUsage, so every standard purpose
/// is met; with an extKeyUsage of clientAuth only, server authentication is
/// not, and the others are.
#[test]
fn purposes_are_checked_against_the_leafs_extended_key_usage() {
    let pool = KeyPool::new(1);
    let mut driver = driver();
    let case = plain(&pool, KeyKind::Ed25519, 1);
    let purposes = [
        None,
        Some(certfuzz_adapter::Purpose::ServerAuth),
        Some(certfuzz_adapter::Purpose::ClientAuth),
        Some(certfuzz_adapter::Purpose::Any),
    ];
    for purpose in &purposes {
        let context = PathContext {
            time: case.context.time,
            purpose: purpose.clone(),
            ..PathContext::default()
        };
        let got = answer(ask_with(&mut driver, &case, &context), "plain");
        assert!(got.is_ok(), "{purpose:?}: {got:?}");
    }

    let profile = ChainProfile::new(vec![KeyKind::Ed25519])
        .expect("kinds")
        .with_defects_max(1)
        .with_extras_max(0);
    let client_only = (0..)
        .map(|seed| {
            profile
                .generate(&mut TestCase::random(seed, Budget::default()), &pool)
                .expect("generates")
        })
        .find(|case| {
            let defects: Vec<EdgeDefect> = case
                .graph
                .edges
                .iter()
                .flat_map(|e| e.defects.clone())
                .collect();
            defects == [EdgeDefect::EkuMissingServerAuth]
        })
        .expect("a leaf with clientAuth only");
    for purpose in &purposes {
        let context = PathContext {
            time: client_only.context.time,
            purpose: purpose.clone(),
            ..PathContext::default()
        };
        let got = answer(ask_with(&mut driver, &client_only, &context), "client only");
        if *purpose == Some(certfuzz_adapter::Purpose::ServerAuth) {
            let Err(reject) = got else {
                panic!("server authentication accepted");
            };
            assert_eq!(reject.class, RejectClass::Usage, "{reject:?}");
        } else {
            assert!(got.is_ok(), "{purpose:?}: {got:?}");
        }
    }
}

#[test]
fn a_time_before_the_epoch_is_rejected_by_the_shim() {
    let pool = KeyPool::new(1);
    let mut driver = driver();
    let case = plain(&pool, KeyKind::Ed25519, 0);
    let context = PathContext {
        time: -1,
        ..PathContext::default()
    };
    let Err(reject) = answer(ask_with(&mut driver, &case, &context), "negative") else {
        panic!("accepted");
    };
    assert_eq!(reject.class, RejectClass::Time);
    assert!(reject.detail.starts_with("shim:"), "{}", reject.detail);
}

/// BetterTLS's explicit path-building cases: webpki answers as BetterTLS
/// expects on every case built, and an accepted chain ends at the source
/// node, the only anchor.
#[test]
fn the_bettertls_explicit_cases_are_answered_as_bettertls_expects() {
    let pool = KeyPool::new(1);
    let mut driver = driver();
    let mut count = 0;
    for kind in [
        KeyKind::Ed25519,
        KeyKind::Ecdsa(Curve::P256),
        KeyKind::Rsa(2048),
    ] {
        for (case, reason, built) in bettertls_cases(&pool, kind).expect("builds") {
            let at = format!("{case:?} {reason:?} {kind:?}");
            let got = answer(ask(&mut driver, &built), &at);
            assert_eq!(got.is_err(), case.expect_failure, "{at}: {got:?}");
            if let Ok(chain) = got {
                assert_eq!(chain.first(), Some(&built.leaf), "{at}");
                assert_eq!(chain.last(), built.anchors.first(), "{at}");
                assert!(issued_in_order(&built, &chain), "{at}: {chain:?}");
            }
            count += 1;
        }
    }
    assert_eq!(count, 3 * 36);
}

/// A plain chain whose leaf's issuer is also a trust anchor: offered in both
/// lists, webpki stops at it; offered as an anchor only, webpki accepts it
/// although it is not self-signed.
#[test]
fn an_issuing_ca_is_an_anchor_whether_or_not_it_is_also_offered() {
    let pool = KeyPool::new(1);
    let mut driver = driver();
    let case = plain(&pool, KeyKind::Ed25519, 2);
    let Expectation::Reachable(path) = &case.expected else {
        panic!("a plain chain is reachable");
    };
    let issuer = path[1];

    let mut both = case.clone();
    both.anchors.push(issuer);
    let got = answer(ask(&mut driver, &both), "both");
    assert_eq!(got, Ok(vec![case.leaf, issuer]));
    assert!(
        driver
            .handshake()
            .capabilities
            .has(Feature::AnchorOfferedAsIntermediate)
    );

    let mut anchor_only = both;
    anchor_only.intermediates.retain(|&at| at != issuer);
    anchor_only.anchors = vec![issuer];
    let got = answer(ask(&mut driver, &anchor_only), "anchor only");
    assert_eq!(got, Ok(vec![case.leaf, issuer]));
    assert!(driver.handshake().capabilities.has(Feature::CaCertAsAnchor));
}

/// Two candidate issuers of one name, the first in the pool with another
/// key: webpki tries it, fails the signature and takes the second.
#[test]
fn a_decoy_issuer_first_in_the_pool_does_not_stop_the_path() {
    let pool = KeyPool::new(1);
    let mut driver = driver();
    let profile = ChainProfile::new(vec![KeyKind::Ed25519])
        .expect("kinds")
        .with_defects_max(0)
        .with_extras_max(1);
    let mut seen = 0;
    for seed in 0..400 {
        let mut case = profile
            .generate(&mut TestCase::random(seed, Budget::default()), &pool)
            .expect("generates");
        case.context.max_depth = None;
        drop_email_peer(&mut case);
        case.context.policy = None;
        if !has_label(
            &case
                .graph
                .extras
                .iter()
                .map(|e| e.label())
                .collect::<Vec<_>>(),
            "pki.chain.decoy-ca",
        ) || case.graph.reachable(&case.context).is_err()
        {
            continue;
        }
        let at = format!("seed {seed}");
        let forward = answer(ask(&mut driver, &case), &at);
        let mut reversed = case.clone();
        reversed.intermediates.reverse();
        let backward = answer(ask(&mut driver, &reversed), &at);
        assert!(
            forward.is_ok() && backward.is_ok(),
            "{at}: {forward:?} {backward:?}"
        );
        seen += 1;
    }
    assert!(seen > 5, "{seen} decoy cases");
}

fn children(node: &mut Node) -> &mut Vec<Node> {
    let Body::Constructed(children) = &mut node.body else {
        panic!("not constructed");
    };
    children
}

/// No chain profile signs with RSA-PSS, so the declared PSS algorithms are
/// checked on a plain RSA chain whose leaf is signed again with PSS: the
/// identifiers certfuzz writes are the ones webpki matches.
#[test]
fn a_leaf_signed_with_rsa_pss_is_verified() {
    let pool = KeyPool::new(1);
    let mut driver = driver();
    let kind = KeyKind::Rsa(2048);
    let base = plain(&pool, kind, 0);
    let root = base.graph.edges[base.graph.anchors[0].edge()].subject;
    let key = base.graph.entities[root].key;
    for hash in [Hash::Sha256, Hash::Sha384, Hash::Sha512] {
        let algorithm = SignatureAlgorithm::RsaPss(hash);
        let signer = pool
            .signer(key.0, key.1)
            .expect("a key")
            .rsa()
            .expect("an RSA key")
            .clone()
            .with_algorithm(algorithm);
        let leaf = usize::try_from(base.leaf).expect("an index");
        let mut tree = parse(&base.certs[leaf], Limits::default())
            .expect("parses")
            .to_node()
            .expect("one root");
        let identifier = signature_algorithm(algorithm);
        children(&mut children(&mut tree)[0])[2] = identifier.clone();
        children(&mut tree)[1] = identifier;
        resign(&mut tree, 2, &signer).expect("signs");
        let mut case = base.clone();
        case.certs[leaf] = encode(&tree, &EncodeLimits::default()).expect("encodes");
        case.requirements[leaf] = SignedWith {
            scheme: SigScheme::RsaPss(hash),
            bits: 2048,
        };
        let got = answer(ask(&mut driver, &case), &format!("{hash:?}"));
        assert_eq!(got, Ok(vec![base.leaf, base.anchors[0]]), "{hash:?}");

        // The same leaf with a signature by another key is a bad signature,
        // so the accept above is a verification.
        let mut wrong = case.clone();
        let other = pool
            .signer(kind, key.1 + 1)
            .expect("a key")
            .rsa()
            .expect("an RSA key")
            .clone()
            .with_algorithm(algorithm);
        resign(&mut tree, 2, &other).expect("signs");
        wrong.certs[leaf] = encode(&tree, &EncodeLimits::default()).expect("encodes");
        let Err(reject) = answer(ask(&mut driver, &wrong), "wrong key") else {
            panic!("{hash:?}: a wrong signature accepted");
        };
        assert_eq!(reject.class, RejectClass::Signature, "{reject:?}");
    }
}

/// RSA keys of 1024 bits and DSA are not declared for the path operation,
/// so the harness does not send a chain signed with them.
#[test]
fn chains_with_undeclared_keys_are_not_sent() {
    let pool = KeyPool::new(1);
    let mut driver = driver();
    for kind in [KeyKind::Rsa(1024), KeyKind::Dsa] {
        let case = plain(&pool, kind, 0);
        assert!(ask(&mut driver, &case).is_none(), "{kind:?}");
    }
}

/// An anchor webpki cannot read is left out, and the anchor after it is
/// still reported by its own index.
#[test]
fn an_unreadable_anchor_is_skipped() {
    let pool = KeyPool::new(1);
    let mut driver = driver();
    let mut case = plain(&pool, KeyKind::Ed25519, 1);
    let Expectation::Reachable(want) = case.expected.clone() else {
        panic!("a plain chain is reachable");
    };
    let garbage = u32::try_from(case.certs.len()).expect("an index");
    case.certs.push(vec![0x30, 0x03, 0x02, 0x01, 0x00]);
    case.requirements.push(case.requirements[0]);
    case.anchors.insert(0, garbage);
    assert_eq!(answer(ask(&mut driver, &case), "garbage first"), Ok(want));
}

/// Spec 5.7: an intermediate webpki cannot decode (garbage, or a
/// certificate with bytes after it) is left out, and the answer is the one
/// without it, the reject's class and detail included (webpki would rank
/// its decoding error above `UnknownIssuer`); an anchor it cannot decode is
/// left out too, and a leaf it cannot decode is an Encoding reject.
#[test]
fn certificates_that_do_not_decode_are_left_out_but_the_leaf() {
    let pool = KeyPool::new(1);
    let mut driver = driver();
    let case = plain(&pool, KeyKind::Ed25519, 1);
    let Expectation::Reachable(want) = case.expected.clone() else {
        panic!("a plain chain is reachable");
    };
    let at = u32::try_from(case.certs.len()).expect("an index");
    let mut trailing =
        case.certs[usize::try_from(case.intermediates[0]).expect("an index")].clone();
    trailing.push(0);
    for bad in [vec![0x30, 0x03, 0x02, 0x01, 0x00], trailing] {
        let mut with = case.clone();
        with.certs.push(bad.clone());
        with.requirements.push(with.requirements[0]);
        with.intermediates.insert(0, at);
        assert_eq!(answer(ask(&mut driver, &with), "valid"), Ok(want.clone()));
        let mut without = with.clone();
        without.intermediates.retain(|&i| i == at);
        let mut alone = case.clone();
        alone.intermediates.clear();
        let want_reject = answer(ask(&mut driver, &alone), "no issuer").expect_err("no issuer");
        assert_eq!(
            answer(ask(&mut driver, &without), "undecodable only"),
            Err(want_reject),
            "{bad:02x?}"
        );
        let mut anchor = with.clone();
        anchor.intermediates.remove(0);
        anchor.anchors.insert(0, at);
        assert_eq!(
            answer(ask(&mut driver, &anchor), "anchor"),
            Ok(want.clone())
        );
        let mut leaf = with;
        leaf.intermediates.remove(0);
        leaf.leaf = at;
        let reject = answer(ask(&mut driver, &leaf), "leaf").expect_err("an undecodable leaf");
        assert_eq!(reject.class, RejectClass::Encoding, "{reject:?}");
    }
}

/// A plain chain of seven intermediates is valid but over webpki's cap:
/// the reject is of class Path and names the cap.
#[test]
fn a_chain_over_the_depth_cap_is_rejected_naming_the_cap() {
    let pool = KeyPool::new(1);
    let mut driver = driver();
    let profile = ChainProfile::new(vec![KeyKind::Ed25519])
        .expect("kinds")
        .with_depth_max(8)
        .with_defects_max(0)
        .with_extras_max(0);
    let mut seen = 0;
    for seed in 0..200 {
        let mut case = profile
            .generate(&mut TestCase::random(seed, Budget::default()), &pool)
            .expect("generates");
        case.context.max_depth = None;
        drop_email_peer(&mut case);
        case.context.policy = None;
        let depth = case.intermediates.len();
        if !matches!(case.expected, Expectation::Reachable(_)) {
            continue;
        }
        let got = answer(ask(&mut driver, &case), &format!("seed {seed}"));
        if depth <= usize::from(WEBPKI_MAX_INTERMEDIATES) {
            assert!(got.is_ok(), "seed {seed}, depth {depth}: {got:?}");
        } else {
            let Err(reject) = got else {
                panic!("seed {seed}, depth {depth}: accepted");
            };
            assert_eq!(
                (reject.class, reject.detail.as_str()),
                (RejectClass::Path, DEPTH_CAP_DETAIL),
                "seed {seed}"
            );
            seen += 1;
        }
    }
    assert!(seen > 0, "no chain over the cap in 200 seeds");
}

/// A leaf whose extKeyUsage holds an INTEGER where a key purpose OID
/// belongs is malformed whatever the purpose asked: webpki decodes the
/// purposes for server and client authentication, and the adapter's
/// unrestricted check for Any and no purpose decodes them too (found in
/// the review of 339f30d: it returned without reading them).
#[test]
fn a_malformed_extended_key_usage_is_rejected_for_every_purpose() {
    let pool = KeyPool::new(1);
    let mut driver = driver();
    let profile = ChainProfile::new(vec![KeyKind::Ed25519])
        .expect("kinds")
        .with_defects_max(1)
        .with_extras_max(0);
    let mut case = (0..)
        .map(|seed| {
            profile
                .generate(&mut TestCase::random(seed, Budget::default()), &pool)
                .expect("generates")
        })
        .find(|case| {
            let defects: Vec<EdgeDefect> = case
                .graph
                .edges
                .iter()
                .flat_map(|e| e.defects.clone())
                .collect();
            defects == [EdgeDefect::EkuMissingServerAuth]
        })
        .expect("a leaf with clientAuth only");
    let leaf = usize::try_from(case.leaf).expect("an index");
    let client_auth = [0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];
    let mut der = case.certs[leaf].clone();
    let at = der
        .windows(client_auth.len())
        .position(|w| w == client_auth)
        .expect("the clientAuth purpose");
    der[at] = 0x02;
    let mut tree = parse(&der, Limits::default())
        .expect("parses")
        .to_node()
        .expect("one root");
    let issuer = case.graph.entities[case.graph.edges[case.graph.leaf].issuer].key;
    let signer = pool.signer(issuer.0, issuer.1).expect("a key");
    resign(&mut tree, 2, signer).expect("signs");
    case.certs[leaf] = encode(&tree, &EncodeLimits::default()).expect("encodes");
    for purpose in [
        None,
        Some(certfuzz_adapter::Purpose::Any),
        Some(certfuzz_adapter::Purpose::ServerAuth),
        Some(certfuzz_adapter::Purpose::ClientAuth),
    ] {
        let context = PathContext {
            time: case.context.time,
            purpose: purpose.clone(),
            ..PathContext::default()
        };
        let Err(reject) = answer(ask_with(&mut driver, &case, &context), "malformed") else {
            panic!("{purpose:?}: accepted");
        };
        assert_eq!(
            (reject.class, reject.detail.as_str()),
            (RejectClass::Encoding, "BadDer"),
            "{purpose:?}"
        );
    }
}

/// Backtracking holds only within webpki's budget of 100 signature checks:
/// 101 anchors with the root's name and other keys before the real one use
/// it up and the search stops, while the same anchors after the real one
/// leave a path. The reject names the budget (found in the review of
/// 339f30d).
#[test]
fn the_signature_budget_lets_the_pool_order_decide() {
    let pool = KeyPool::new(1);
    let mut driver = driver();
    let mut case = plain(&pool, KeyKind::Ed25519, 0);
    let root = usize::try_from(case.anchors[0]).expect("an index");
    let tree = parse(&case.certs[root], Limits::default())
        .expect("parses")
        .to_node()
        .expect("one root");
    let root_key = case.graph.entities[case.graph.edges[case.graph.anchors[0].edge()].subject].key;
    let keys = [
        KeyKind::Ed25519,
        KeyKind::Ecdsa(Curve::P256),
        KeyKind::Ecdsa(Curve::P384),
        KeyKind::Ecdsa(Curve::P521),
    ]
    .into_iter()
    .flat_map(|kind| (0..32u8).map(move |index| (kind, index)))
    .filter(|&key| key != root_key)
    .take(101);
    let mut decoys = Vec::new();
    for (kind, index) in keys {
        // An anchor is its subject and key; its signature is not read.
        let mut decoy = tree.clone();
        let spki = pool
            .signer(kind, index)
            .expect("a key")
            .subject_public_key_info();
        children(&mut children(&mut decoy)[0])[6] = spki;
        decoys.push(u32::try_from(case.certs.len()).expect("an index"));
        case.certs
            .push(encode(&decoy, &EncodeLimits::default()).expect("encodes"));
        case.requirements.push(case.requirements[root]);
    }
    assert_eq!(decoys.len(), 101);

    let mut first = case.clone();
    first.anchors = decoys.iter().copied().chain([case.anchors[0]]).collect();
    let Err(reject) = answer(ask(&mut driver, &first), "decoys first") else {
        panic!("accepted past the budget");
    };
    assert_eq!(
        (reject.class, reject.detail.as_str()),
        (RejectClass::Path, SIGNATURE_BUDGET_DETAIL)
    );

    let mut last = case.clone();
    last.anchors = [case.anchors[0]].into_iter().chain(decoys).collect();
    let got = answer(ask(&mut driver, &last), "decoys last");
    assert_eq!(got, Ok(vec![case.leaf, case.anchors[0]]));
}

/// Every case of `cases` that webpki is asked is answered as its model
/// says, and `differs` of them are not the generator's expectation.
fn answered_as_the_model_says(cases: &[PathCase], differs: usize) {
    let mut driver = driver();
    let (mut answered, mut differing) = (0, 0);
    for (at, case) in cases.iter().enumerate() {
        let mut case = case.clone();
        drop_email_peer(&mut case);
        let Some(outcome) = ask(&mut driver, &case) else {
            continue;
        };
        let got = answer(Some(outcome), &format!("case {at}"));
        let Some(predicted) = TargetModel::of(driver.handshake()).predicts_accept(&case) else {
            continue;
        };
        assert_eq!(got.is_ok(), predicted, "case {at}: {got:?}");
        answered += 1;
        differing += usize::from(got.is_ok() != matches!(case.expected, Expectation::Reachable(_)));
    }
    assert!(answered > 5, "{answered}");
    assert!(differing >= differs, "{differing} of {answered}");
}

/// The generated cases with a reachable path whose anchors include a
/// version 1 certificate for which `keep` holds, with at most `violations`
/// violations (the model predicts the path, not a violation).
fn cases_with_a_version_1_anchor(
    violations: usize,
    keep: impl Fn(&certfuzz::pki::Edge) -> bool,
) -> Vec<PathCase> {
    use certfuzz::pki::Version;
    let pool = KeyPool::new(41);
    let profile = ChainProfile::new(kinds())
        .expect("kinds")
        .with_depth_max(4)
        .with_defects_max(2)
        .with_extras_max(2)
        .with_violations_max(3);
    (0..12000)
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
                <= violations
                && case.graph.anchors.iter().any(|a| {
                    let edge = &case.graph.edges[a.edge()];
                    matches!(edge.parts.tbs.version, Version::V1 | Version::V1Explicit)
                        && keep(edge)
                })
                && matches!(case.expected, Expectation::Reachable(_))
        })
        .collect()
}

/// webpki reads a version 3 anchor, or a version 1 one with nothing after
/// its key (`extract_trust_anchor_from_v1_cert_der`); any other version 1
/// anchor is no anchor to it, and the model says so.
#[test]
fn a_version_1_anchor_with_extensions_is_left_out() {
    use certfuzz::pki::Version;
    let cases = cases_with_a_version_1_anchor(1, |e| {
        e.parts.tbs.version == Version::V1Explicit || !e.parts.tbs.extensions.is_empty()
    });
    answered_as_the_model_says(&cases, 1);
}

/// A version 1 anchor with no extensions and no unique identifiers is read
/// by webpki's parser for them, which the path through it relies on.
#[test]
fn a_bare_version_1_anchor_is_trusted() {
    use certfuzz::pki::Version;
    let cases = cases_with_a_version_1_anchor(0, |e| {
        e.parts.tbs.version == Version::V1
            && e.parts.tbs.extensions.is_empty()
            && e.parts.tbs.issuer_unique_id.is_none()
            && e.parts.tbs.subject_unique_id.is_none()
    });
    answered_as_the_model_says(&cases, 0);
}

/// webpki counts a self-issued CA against a pathLenConstraint above it
/// (`sub_ca_count`), which RFC 5280 6.1.4 (l) does not: a path whose limit
/// is exactly its other intermediates is refused when a rollover is among
/// them, and the model says so.
#[test]
fn a_rollover_under_a_tight_path_length_is_refused() {
    let pool = KeyPool::new(41);
    let profile = ChainProfile::new(kinds())
        .expect("kinds")
        .with_depth_max(5)
        .with_defects_max(3)
        .with_extras_max(3);
    let cases: Vec<PathCase> = (0..8000)
        .map(|seed| {
            profile
                .generate(&mut TestCase::random(seed, Budget::default()), &pool)
                .expect("generates")
        })
        .filter(|case| {
            matches!(case.expected, Expectation::Reachable(_))
                && case
                    .graph
                    .edges
                    .iter()
                    .flat_map(|e| &e.defects)
                    .any(|d| *d == EdgeDefect::PathLenTight)
                && case
                    .graph
                    .edges
                    .iter()
                    .any(|e| e.issuer != e.subject && e.parts.tbs.subject == e.parts.tbs.issuer)
        })
        .collect();
    answered_as_the_model_says(&cases, 1);
}
