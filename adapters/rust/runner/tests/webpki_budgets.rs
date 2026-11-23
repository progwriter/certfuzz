// SPDX-License-Identifier: Apache-2.0
//! webpki's search budgets against the model of its search
//! (`diff::path_model`): requests built from generated chains whose anchors
//! and intermediates are repeated so that the search runs out of a budget
//! or stops just short of it, answered by webpki itself.

use certfuzz::diff::{Differential, Explanation, PathClass, PathKind, TargetModel};
use certfuzz::engine::{Budget, TestCase};
use certfuzz::pki::{Anchor, ChainProfile, Expectation, Extra, KeyPool, PathCase};
use certfuzz_rust::Hosted;
use certfuzz_target::{Op, Outcome, Reject, RejectClass, Verdict};

const SIGNATURE_BUDGET: &str = "MaximumSignatureChecksExceeded";
const CALL_BUDGET: &str = "MaximumPathBuildCallsExceeded";

fn webpki() -> Differential<Hosted> {
    let mut differential = certfuzz_rust::differential().expect("the targets start");
    differential.retain(|h| h.capabilities.ops.contains(&Op::Path));
    assert_eq!(differential.names(), ["rustls-webpki"]);
    differential
}

/// The first case of `config` that `keep` keeps, among those webpki is
/// sent (no policy, no depth limit).
fn find(config: &str, keep: impl Fn(&PathCase) -> bool) -> PathCase {
    let profile = ChainProfile::from_config(config).expect("a profile");
    let pool = KeyPool::new(41);
    (0..5000)
        .map(|seed| {
            profile
                .generate(&mut TestCase::random(seed, Budget::default()), &pool)
                .expect("generates")
        })
        .find(|c| c.context.policy.is_none() && c.context.max_depth.is_none() && keep(c))
        .expect("a case")
}

fn path(case: &PathCase) -> Vec<u32> {
    match &case.expected {
        Expectation::Reachable(path) => path.clone(),
        Expectation::Unreachable(_) => panic!("unreachable"),
    }
}

fn position(case: &PathCase, edge: usize) -> u32 {
    let at = case.graph.pool.iter().position(|&e| e == edge);
    u32::try_from(at.expect("in the pool")).expect("an index")
}

/// `case` with the anchors `anchors` (pool indices, repeats allowed) and
/// the expectation of the anchors among them.
fn with_anchors(case: &PathCase, anchors: Vec<u32>) -> PathCase {
    let mut case = case.clone();
    let edges: Vec<usize> = anchors
        .iter()
        .map(|&at| case.graph.pool[usize::try_from(at).expect("an index")])
        .collect();
    case.graph.anchors.retain(|a| edges.contains(&a.edge()));
    case.anchors = anchors;
    case.expected = match case.graph.reachable(&case.context) {
        Ok(edges) => Expectation::Reachable(edges.iter().map(|&e| position(&case, e)).collect()),
        Err(labels) => Expectation::Unreachable(labels),
    };
    case
}

/// webpki's answer: `None` for an accept.
fn answer(differential: &mut Differential<Hosted>, case: &PathCase) -> Option<Reject> {
    let result = differential.run_path_case(case);
    match &result.targets[0].observed {
        certfuzz::diff::Observed::Ran(Outcome::Returned(Verdict::Accept(_))) => None,
        certfuzz::diff::Observed::Ran(Outcome::Returned(Verdict::Reject(reject))) => {
            Some(reject.clone())
        }
        other => panic!("{other:?}"),
    }
}

/// A leaf, a CA and the root, and an alternate root of the root's name
/// with a key of its own, offered `count` times before the root: each
/// costs webpki one signature check (the CA's), the root two. With 98 the
/// path is found on the 100th check; with 99 the 101st runs out, a reject
/// the model explains by the budget. Without the root the 100th check
/// fails as a bad signature and the 101st runs out.
#[test]
fn the_signature_budget_runs_out_where_the_model_says() {
    let base = find(
        "chain;depth-max=1;defects-max=0;extras-max=1;kinds=ed25519",
        |c| {
            matches!(&c.expected, Expectation::Reachable(p) if p.len() == 3)
                && c.graph
                    .extras
                    .iter()
                    .any(|e| matches!(e, Extra::AlternateRoot { .. }))
        },
    );
    let root = *path(&base).last().expect("an anchor");
    let alternate = base
        .graph
        .anchors
        .iter()
        .map(|a| position(&base, a.edge()))
        .find(|&at| at != root)
        .expect("the alternate root");
    assert!(
        base.graph
            .anchors
            .iter()
            .all(|a| matches!(a, Anchor::SelfSigned(_)))
    );
    let mut differential = webpki();
    let model = TargetModel::of(&differential.handshakes()[0]);
    for (count, with_root, want) in [
        (98, true, None),
        (99, true, Some(SIGNATURE_BUDGET)),
        (100, false, Some("InvalidSignatureForPublicKey")),
        (101, false, Some(SIGNATURE_BUDGET)),
    ] {
        let mut anchors = vec![alternate; count];
        if with_root {
            anchors.push(root);
        }
        let case = with_anchors(&base, anchors);
        assert_eq!(
            matches!(case.expected, Expectation::Reachable(_)),
            with_root
        );
        let got = answer(&mut differential, &case);
        assert_eq!(
            got.as_ref()
                .map(|r| r.detail.split(' ').next().expect("a word")),
            want,
            "{count}"
        );
        assert_eq!(
            model.predicts_accept(&case),
            Some(want.is_none()),
            "{count}"
        );
        let findings = differential.run_path_case(&case).findings;
        if with_root && want.is_some() {
            assert_eq!(findings.len(), 1, "{count}: {findings:?}");
            assert_eq!(findings[0].kind, PathKind::VsExpectation);
            assert_eq!(
                findings[0].explanation,
                Explanation::Expected(vec![PathClass::Budget])
            );
        } else {
            assert!(findings.is_empty(), "{count}: {findings:?}");
        }
    }
}

/// A leaf and six CAs without an anchor, each CA offered several times:
/// webpki pushes every copy of each CA under every copy of the one
/// below, one call each. With 200 000 pushes it reports the issuer it did
/// not find, with 200 001 the budget.
#[test]
fn the_path_building_budget_runs_out_where_the_model_says() {
    let base = find(
        "chain;depth-max=6;defects-max=0;extras-max=0;kinds=ed25519",
        |c| matches!(&c.expected, Expectation::Reachable(p) if p.len() == 8),
    );
    let cas = path(&base)[1..7].to_vec();
    let mut differential = webpki();
    let model = TargetModel::of(&differential.handshakes()[0]);
    // 10 + 10*7 + ... + 10*7*7*11*6*5 = 200 000, and the same of
    // 3, 6, 10, 10, 10, 10 is 200 001.
    for (copies, want) in [
        ([10, 7, 7, 11, 6, 5], "UnknownIssuer"),
        ([3, 6, 10, 10, 10, 10], CALL_BUDGET),
    ] {
        let mut case = with_anchors(&base, Vec::new());
        case.intermediates = cas
            .iter()
            .zip(copies)
            .flat_map(|(&at, n)| std::iter::repeat_n(at, n))
            .collect();
        let got = answer(&mut differential, &case).expect("a reject");
        assert_eq!(got.class, RejectClass::Path);
        assert!(got.detail.starts_with(want), "{copies:?}: {got:?}");
        assert_eq!(model.predicts_accept(&case), Some(false));
    }
}
