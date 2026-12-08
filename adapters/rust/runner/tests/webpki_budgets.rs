// SPDX-License-Identifier: Apache-2.0
//! webpki's search budgets against the model of its search
//! (`diff::path_model`): requests built from generated chains whose anchors
//! and intermediates are repeated so that the search runs out of a budget
//! or stops just short of it, answered by webpki itself, and by a fake of
//! the same handshake that answers the other reject.

use certfuzz::diff::{
    Differential, Driver, Explanation, Observed, PathCaseResult, PathClass, PathKind, Requirement,
    TargetModel,
};
use certfuzz::engine::{Budget, TestCase};
use certfuzz::pki::{Anchor, ChainProfile, Expectation, Extra, KeyPool, PathCase, PeerName};
use certfuzz_adapter::{Handshake, Op, Outcome, Reject, RejectClass, Request, Verdict};
use certfuzz_adapter_webpki::{
    BUILD_BUDGET_DETAIL, NAME_CONSTRAINT_BUDGET_DETAIL, SIGNATURE_BUDGET_DETAIL,
};
use certfuzz_rust::InProcessDriver;

fn webpki() -> Differential<InProcessDriver> {
    let mut differential = certfuzz_rust::differential().expect("the targets start");
    differential.retain(|h| h.capabilities.ops.contains(&Op::Path));
    assert_eq!(differential.names(), ["rustls-webpki"]);
    differential
}

/// A target of `handshake` that rejects every request with `reject`.
struct Fake {
    handshake: Handshake,
    reject: Reject,
}

impl Driver for Fake {
    fn handshake(&self) -> &Handshake {
        &self.handshake
    }

    fn run_gated(&mut self, batch: &[Request<'_>], _: &[Option<Requirement>]) -> Vec<Outcome> {
        batch
            .iter()
            .map(|_| Outcome::Returned(Verdict::Reject(self.reject.clone())))
            .collect()
    }
}

/// The kinds of the findings of `result`.
fn kinds(result: &PathCaseResult) -> Vec<PathKind> {
    result.findings.iter().map(|f| f.kind.clone()).collect()
}

/// The kinds of the findings when a fake of webpki's handshake answers
/// `case` with `reject`.
fn faked(handshake: &Handshake, case: &PathCase, reject: Reject) -> Vec<PathKind> {
    let fake = Fake {
        handshake: handshake.clone(),
        reject,
    };
    kinds(&Differential::new(vec![fake]).run_path_case(case))
}

/// The first case of `config` that `keep` keeps, among those webpki is
/// sent (no policy, no depth limit, no email peer name).
fn find(config: &str, keep: impl Fn(&PathCase) -> bool) -> PathCase {
    let profile = ChainProfile::from_config(config).expect("a profile");
    let pool = KeyPool::new(41);
    (0..5000)
        .map(|seed| {
            profile
                .generate(&mut TestCase::random(seed, Budget::default()), &pool)
                .expect("generates")
        })
        .find(|c| {
            c.context.policy.is_none()
                && c.context.max_depth.is_none()
                // webpki checks no email address.
                && !matches!(c.context.peer_name, Some(PeerName::Email(_)))
                && keep(c)
        })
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

/// webpki's answer (`None` for an accept) and the findings.
fn answer(
    differential: &mut Differential<InProcessDriver>,
    case: &PathCase,
) -> (Option<Reject>, PathCaseResult) {
    let result = differential.run_path_case(case);
    let reject = match &result.targets[0].observed {
        Observed::Ran(Outcome::Returned(Verdict::Accept(_))) => None,
        Observed::Ran(Outcome::Returned(Verdict::Reject(reject))) => Some(reject.clone()),
        other => panic!("{other:?}"),
    };
    (reject, result)
}

/// A leaf, a CA and the root, and an alternate root of the root's name
/// with a key of its own, offered `count` times before the root: each
/// costs webpki one signature check (the CA's), the root two. With 98 the
/// path is found on the 100th check; with 99 the 101st runs out, a reject
/// the model explains by the budget. Without the root the 100th check
/// fails as a bad signature and the 101st runs out: each reject agrees
/// with the expectation, and the other one would be a model mismatch.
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
    let handshake = differential.handshakes()[0].clone();
    let model = TargetModel::of(&handshake);
    let signature = Reject {
        class: RejectClass::Signature,
        detail: "InvalidSignatureForPublicKey".to_owned(),
    };
    let budget = Reject {
        class: RejectClass::Path,
        detail: SIGNATURE_BUDGET_DETAIL.to_owned(),
    };
    for (count, with_root, want) in [
        (98, true, None),
        (99, true, Some(&budget)),
        (100, false, Some(&signature)),
        (101, false, Some(&budget)),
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
        let (got, result) = answer(&mut differential, &case);
        assert_eq!(got.as_ref(), want, "{count}");
        assert_eq!(
            model.predicts_accept(&case),
            Some(want.is_none()),
            "{count}"
        );
        if with_root && want.is_some() {
            assert_eq!(kinds(&result), [PathKind::VsExpectation], "{count}");
            assert_eq!(
                result.findings[0].explanation,
                Explanation::Expected(vec![PathClass::Budget])
            );
        } else {
            assert!(result.findings.is_empty(), "{count}: {:?}", result.findings);
        }
        if !with_root {
            let other = if want == Some(&budget) {
                &signature
            } else {
                &budget
            };
            assert_eq!(
                faked(&handshake, &case, other.clone()),
                [PathKind::ModelMismatch],
                "{count}"
            );
        }
    }
}

/// A leaf and six CAs without an anchor, each CA offered several times:
/// webpki pushes every copy of each CA under every copy of the one
/// below, one call each. With 200 000 pushes it reports the issuer it did
/// not find, with 200 001 the budget; the other reject would be a model
/// mismatch.
#[test]
fn the_path_building_budget_runs_out_where_the_model_says() {
    let base = find(
        "chain;depth-max=6;defects-max=0;extras-max=0;kinds=ed25519",
        |c| matches!(&c.expected, Expectation::Reachable(p) if p.len() == 8),
    );
    let cas = path(&base)[1..7].to_vec();
    let mut differential = webpki();
    let handshake = differential.handshakes()[0].clone();
    let model = TargetModel::of(&handshake);
    let unknown = Reject {
        class: RejectClass::Path,
        detail: "UnknownIssuer".to_owned(),
    };
    let budget = Reject {
        class: RejectClass::Path,
        detail: BUILD_BUDGET_DETAIL.to_owned(),
    };
    // 10 + 10*7 + ... + 10*7*7*11*6*5 = 200 000, and the same of
    // 3, 6, 10, 10, 10, 10 is 200 001.
    for (copies, want, other) in [
        ([10, 7, 7, 11, 6, 5], &unknown, &budget),
        ([3, 6, 10, 10, 10, 10], &budget, &unknown),
    ] {
        let mut case = with_anchors(&base, Vec::new());
        case.intermediates = cas
            .iter()
            .zip(copies)
            .flat_map(|(&at, n)| std::iter::repeat_n(at, n))
            .collect();
        let (got, result) = answer(&mut differential, &case);
        assert_eq!(got.as_ref(), Some(want), "{copies:?}");
        assert_eq!(model.predicts_accept(&case), Some(false));
        assert!(result.findings.is_empty(), "{:?}", result.findings);
        assert_eq!(
            faked(&handshake, &case, other.clone()),
            [PathKind::ModelMismatch],
            "{copies:?}"
        );
    }
}

/// The model, which cannot depend on the adapter, knows webpki's budget
/// errors by the start of the adapter's details: a search that ends for
/// want of an issuer allows any Path reject but a budget's, so each
/// detail of the adapter is a model mismatch there.
#[test]
fn the_model_knows_each_budget_detail_of_the_adapter() {
    let base = find(
        "chain;depth-max=1;defects-max=0;extras-max=0;kinds=ed25519",
        |c| matches!(c.expected, Expectation::Reachable(_)),
    );
    let case = with_anchors(&base, Vec::new());
    let handshake = webpki().handshakes()[0].clone();
    let path = |detail: &str| Reject {
        class: RejectClass::Path,
        detail: detail.to_owned(),
    };
    assert_eq!(faked(&handshake, &case, path("UnknownIssuer")), []);
    for detail in [
        SIGNATURE_BUDGET_DETAIL,
        BUILD_BUDGET_DETAIL,
        NAME_CONSTRAINT_BUDGET_DETAIL,
    ] {
        assert_eq!(
            faked(&handshake, &case, path(detail)),
            [PathKind::ModelMismatch],
            "{detail}"
        );
    }
}
