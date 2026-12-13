// SPDX-License-Identifier: Apache-2.0
//! The path differential.
//!
//! Owns building the path request of a [`PathCase`], gating it per target by
//! its [`PathRequirements`], checking each accepted chain against the
//! case's graph, and deciding which answers disagree: with each other (a
//! split of accept against reject) and with the case's [`Expectation`]. It
//! must not contain transports or report counting.
//!
//! The expectation holds one path found by a depth-first search, and a
//! case can have several, so an accepted chain is not compared with it: it
//! must be a valid path of the graph (`ChainGraph::check_path`: issued in
//! order by name and key, every rule of the search kept), and one that is
//! not is a finding of its own ([`PathKind::InvalidChain`]). The driver has
//! already checked that it starts at the leaf, ends at an anchor and passes
//! only offered intermediates.

use super::differential::{Differential, Driver, Observed, in_batches, violation_name};
use super::path::{path_context, path_requirements};
use super::path_model::{Explanation, PathClass, TargetModel};
use super::path_report::{
    PathCaseResult, PathFinding, PathKind, PathReport, PathTargetReport, PathTargetResult,
};
use super::report::is_adapter_reject;
use crate::pki::{self, ChainProfile, Expectation, KeyPool, PathCase, SEARCH_LIMIT};
use certfuzz_adapter::{
    Capabilities, Capability, Op, Outcome, PathContext, PathRequirements, Request, Requirement,
    Response, Verdict, Violation,
};

impl<D: Driver> Differential<D> {
    /// Generates `count` chains of `profile`, the first of seed
    /// `first_seed` and the others of the seeds after it, with keys of
    /// `pool`, and runs them through every target that declares
    /// [`Op::Path`]. A case the profile does not produce is counted in
    /// [`PathReport::ungenerated`].
    pub fn run_chain_profile(
        &mut self,
        profile: &ChainProfile,
        pool: &KeyPool,
        first_seed: u64,
        count: u64,
    ) -> PathReport {
        self.run_chain_profile_observed(profile, pool, first_seed, count, |_, _, _| {})
    }

    /// Like [`Differential::run_chain_profile`], and passes every case with
    /// its result to `observe` as it is counted, with its number: the
    /// offset of its seed from `first_seed`, which a seed the profile made
    /// no case for leaves a gap in.
    pub fn run_chain_profile_observed(
        &mut self,
        profile: &ChainProfile,
        pool: &KeyPool,
        first_seed: u64,
        count: u64,
        mut observe: impl FnMut(u64, &PathCase, &PathCaseResult),
    ) -> PathReport {
        let mut report = PathReport::new(&self.names());
        let ungenerated = in_batches(
            first_seed,
            count,
            |tc| profile.generate(tc, pool).ok(),
            |numbers, cases| {
                let results = self.run_path_cases(cases);
                for ((case, number), result) in cases.iter().zip(numbers).zip(results) {
                    report.add(&result);
                    observe(*number, case, &result);
                }
            },
        );
        report.ungenerated = ungenerated;
        report
    }

    /// Runs one path case.
    pub fn run_path_case(&mut self, case: &PathCase) -> PathCaseResult {
        self.run_path_cases(std::slice::from_ref(case))
            .pop()
            .expect("one result per case")
    }

    /// Runs one path case on the target named `target` only. What a target
    /// answers, and the findings about it (against the expectation, its
    /// model and the chain it accepted), do not depend on the other
    /// targets; only a split of accept against reject does, and no cell of
    /// the matrix reads it.
    pub fn run_path_case_on(&mut self, case: &PathCase, target: &str) -> PathCaseResult {
        self.run_path_cases_on(std::slice::from_ref(case), Some(target))
            .pop()
            .expect("one result per case")
    }

    /// Runs `cases`, one batch per target. A target is sent a case only if
    /// it declares [`Op::Path`], the algorithm and key size of every
    /// signature the case needs checked and every feature its context needs
    /// ([`path_requirements`]); otherwise its result is
    /// [`Observed::Skipped`] with what was missing.
    pub fn run_path_cases(&mut self, cases: &[PathCase]) -> Vec<PathCaseResult> {
        self.run_path_cases_on(cases, None)
    }

    fn run_path_cases_on(&mut self, cases: &[PathCase], only: Option<&str>) -> Vec<PathCaseResult> {
        let contexts: Vec<PathContext> = cases.iter().map(|c| path_context(&c.context)).collect();
        let needs: Vec<PathRequirements> = cases.iter().map(path_requirements).collect();
        let pools: Vec<Vec<&[u8]>> = cases
            .iter()
            .map(|c| c.certs.iter().map(Vec::as_slice).collect())
            .collect();
        let mut per_target = Vec::new();
        let mut models = Vec::new();
        let mut names = Vec::new();
        let selected = |d: &D| only.is_none_or(|name| d.handshake().name == name);
        for driver in self.drivers_mut().iter_mut().filter(|d| selected(d)) {
            models.push(TargetModel::of(driver.handshake()));
            names.push(driver.handshake().name.clone());
            per_target.push(run_driver(driver, cases, &pools, &contexts, &needs));
        }
        let mut per_target: Vec<_> = per_target.into_iter().map(Vec::into_iter).collect();
        cases
            .iter()
            .map(|case| {
                let targets: Vec<PathTargetResult> = per_target
                    .iter_mut()
                    .zip(&names)
                    .map(|(results, name)| PathTargetResult {
                        target: name.clone(),
                        observed: results.next().expect("one result per case and target"),
                    })
                    .collect();
                let findings = analyze(case, &targets, &models);
                PathCaseResult { targets, findings }
            })
            .collect()
    }
}

fn run_driver<D: Driver>(
    driver: &mut D,
    cases: &[PathCase],
    pools: &[Vec<&[u8]>],
    contexts: &[PathContext],
    needs: &[PathRequirements],
) -> Vec<Observed> {
    let caps = driver.handshake().capabilities.clone();
    let mut results: Vec<Option<Observed>> = vec![None; cases.len()];
    let mut batch = Vec::new();
    let mut requirements = Vec::new();
    let mut slots = Vec::new();
    let each = cases.iter().zip(pools).zip(contexts).zip(needs);
    for (i, (((case, pool), context), need)) in each.enumerate() {
        if !caps.supports_path(need) {
            if let Some(result) = results.get_mut(i) {
                *result = Some(Observed::Skipped(missing(&caps, need)));
            }
            continue;
        }
        batch.push(Request::Path {
            certs: pool,
            leaf: case.leaf,
            intermediates: &case.intermediates,
            anchors: &case.anchors,
            context,
        });
        requirements.push(Some(Requirement::Path(need.clone())));
        slots.push(i);
    }
    let mut outcomes = if batch.is_empty() {
        Vec::new()
    } else {
        driver.run_gated(&batch, &requirements)
    };
    if outcomes.len() != slots.len() {
        let violation = Violation::WrongVerdictCount {
            expected: slots.len(),
            got: outcomes.len(),
        };
        outcomes = slots
            .iter()
            .map(|_| Outcome::Violation(violation.clone()))
            .collect();
    }
    for (i, outcome) in slots.into_iter().zip(outcomes) {
        if let Some(result) = results.get_mut(i) {
            *result = Some(Observed::Ran(outcome));
        }
    }
    results
        .into_iter()
        .map(|r| r.expect("every case is skipped or run"))
        .collect()
}

/// What a path request needed that the target did not declare: the
/// operation, else the first signature it cannot check, else the first
/// missing feature.
fn missing(caps: &Capabilities, needs: &PathRequirements) -> Capability {
    let mut capability = Capability {
        op: Op::Path,
        sig_alg: None,
        key_bits: None,
        feature: None,
    };
    if !caps.ops.contains(&Op::Path) {
        return capability;
    }
    if let Some(&(alg, bits)) = needs
        .edges
        .iter()
        .find(|&&(alg, bits)| !caps.supports(Op::Path, alg, bits))
    {
        let declared = caps.sig_algs.contains_key(&(Op::Path, alg));
        capability.sig_alg = (!declared).then_some(alg);
        capability.key_bits = (declared && alg.has_key_sizes()).then_some(bits);
        return capability;
    }
    capability.feature = needs.features.iter().copied().find(|&f| !caps.has(f));
    capability
}

/// Whether `case` has a valid path, or `None` when the search gave up and
/// it is not known.
pub(super) fn expected_reachable(case: &PathCase) -> Option<bool> {
    match &case.expected {
        Expectation::Reachable(_) => Some(true),
        Expectation::Unreachable(labels) if labels.contains(&SEARCH_LIMIT) => None,
        Expectation::Unreachable(_) => Some(false),
    }
}

/// The ids of the rules the chain `chain` (indices into the pool) breaks as
/// a path of the graph of `case`, or `None` when it is a valid path.
pub(super) fn chain_breaks(case: &PathCase, chain: &[u32]) -> Option<Vec<&'static str>> {
    let edges: Option<Vec<usize>> = chain
        .iter()
        .map(|&at| {
            usize::try_from(at)
                .ok()
                .and_then(|at| case.graph.pool.get(at))
                .copied()
        })
        .collect();
    let Some(edges) = edges else {
        return Some(vec![pki::WRONG_ISSUER_NAME.id]);
    };
    case.graph
        .check_path(&edges, &case.context)
        .err()
        .map(|labels| labels.iter().map(|l| l.id).collect())
}

fn report(target: &PathTargetResult) -> PathTargetReport {
    PathTargetReport {
        target: target.target.clone(),
        observed: target.observed.clone(),
        adapter_reject: is_adapter_reject(&target.observed),
        chain_breaks: Vec::new(),
        explanation: None,
    }
}

/// The explanation of what `target` answered to `case`, a verdict that is
/// not the expectation.
fn explain(case: &PathCase, target: &PathTargetResult, model: &TargetModel) -> Explanation {
    match &target.observed {
        Observed::Ran(Outcome::Returned(Verdict::Accept(_))) => model.explain_verdict(case, None),
        Observed::Ran(Outcome::Returned(Verdict::Reject(reject))) => {
            model.explain_verdict(case, Some(reject))
        }
        _ => Explanation::Unexplained,
    }
}

/// Every finding of one case: the crashes and violations, the split of
/// accept against reject, each verdict against the expectation, each
/// verdict that agrees with the expectation but not with the target's
/// model (the other verdict, or a reject for a reason the model does not
/// give), then each accepted chain that is not a valid path, each
/// explained by the model of its target.
fn analyze(
    case: &PathCase,
    targets: &[PathTargetResult],
    models: &[TargetModel],
) -> Vec<PathFinding> {
    let mut findings = Vec::new();
    let one = |kind: PathKind, report: PathTargetReport| {
        let explanation = report
            .explanation
            .clone()
            .unwrap_or(Explanation::Unexplained);
        PathFinding::new(case, kind, explanation, vec![report], vec![0])
    };
    let expected = expected_reachable(case);
    let against = |target: &PathTargetResult, model: &TargetModel| {
        let mut report = report(target);
        report.explanation = Some(explain(case, target, model));
        report
    };
    let (mut accepting, mut rejecting) = (Vec::new(), Vec::new());
    for (target, model) in targets.iter().zip(models) {
        let kind = match &target.observed {
            Observed::Ran(Outcome::Crash { .. }) => PathKind::Crash,
            Observed::Ran(Outcome::Timeout { .. }) => PathKind::Timeout,
            Observed::Ran(Outcome::Resource { .. }) => PathKind::Resource,
            Observed::Ran(Outcome::Violation(v)) => PathKind::Violation(violation_name(v)),
            Observed::Ran(Outcome::Returned(Verdict::Accept(_))) => {
                accepting.push((target, model));
                continue;
            }
            Observed::Ran(Outcome::Returned(Verdict::Reject(_))) => {
                rejecting.push((target, model));
                continue;
            }
            Observed::Ran(Outcome::Returned(Verdict::Unsupported(_)) | Outcome::NotRun { .. })
            | Observed::Skipped(_) => continue,
        };
        findings.push(one(kind, report(target)));
    }
    if !accepting.is_empty() && !rejecting.is_empty() {
        let reports: Vec<PathTargetReport> = accepting
            .iter()
            .map(|&(t, m)| (t, m, true))
            .chain(rejecting.iter().map(|&(t, m)| (t, m, false)))
            .map(|(t, m, accepted)| match expected {
                Some(reachable) if reachable != accepted => against(t, m),
                _ => report(t),
            })
            .collect();
        let explanation = match expected {
            None => Explanation::Expected(vec![PathClass::SearchLimit]),
            Some(_) => reports
                .iter()
                .filter_map(|r| r.explanation.clone())
                .reduce(Explanation::and)
                .unwrap_or(Explanation::Unexplained),
        };
        let classes = accepting
            .iter()
            .map(|_| 0)
            .chain(rejecting.iter().map(|_| 1))
            .collect();
        findings.push(PathFinding::new(
            case,
            PathKind::Split,
            explanation,
            reports,
            classes,
        ));
    }
    if let Some(reachable) = expected {
        let (wrong, right) = if reachable {
            (&rejecting, &accepting)
        } else {
            (&accepting, &rejecting)
        };
        for &(target, model) in wrong {
            findings.push(one(PathKind::VsExpectation, against(target, model)));
        }
        for &(target, model) in right {
            let reject = match &target.observed {
                Observed::Ran(Outcome::Returned(Verdict::Reject(reject))) => Some(reject),
                _ => None,
            };
            if model.contradicts(case, reject) {
                findings.push(one(PathKind::ModelMismatch, report(target)));
            }
        }
    }
    for &(target, model) in &accepting {
        let Observed::Ran(Outcome::Returned(Verdict::Accept(Response::Path {
            chain: Some(chain),
        }))) = &target.observed
        else {
            continue;
        };
        if let Some(breaks) = chain_breaks(case, chain) {
            let mut report = report(target);
            report.explanation = Some(model.explain_chain(case, chain, &breaks));
            report.chain_breaks = breaks;
            findings.push(one(PathKind::InvalidChain, report));
        }
    }
    findings
}

#[cfg(all(test, feature = "ed25519"))]
mod tests {
    use super::*;
    use crate::engine::{Budget, TestCase};
    use crate::pki::EdgeDefect;
    use crate::pki::KeyKind;
    use certfuzz_adapter::{Feature, Handshake, Reject, RejectClass, SigAlg};

    /// A target that answers every path request with `answer(request)`.
    struct Mock {
        handshake: Handshake,
        answer: Box<dyn FnMut(&Request<'_>) -> Outcome>,
        sent: usize,
    }

    impl Driver for Mock {
        fn handshake(&self) -> &Handshake {
            &self.handshake
        }

        fn run_gated(
            &mut self,
            batch: &[Request<'_>],
            requirements: &[Option<Requirement>],
        ) -> Vec<Outcome> {
            assert_eq!(batch.len(), requirements.len());
            self.sent += batch.len();
            batch.iter().map(|r| (self.answer)(r)).collect()
        }
    }

    fn caps(features: &[Feature]) -> Capabilities {
        let mut caps = Capabilities::default();
        caps.ops.insert(Op::Path);
        caps.sig_algs.insert((Op::Path, SigAlg::Ed25519), None);
        caps.features.extend(features.iter().copied());
        caps
    }

    fn mock(
        name: &str,
        features: &[Feature],
        answer: impl FnMut(&Request<'_>) -> Outcome + 'static,
    ) -> Mock {
        Mock {
            handshake: Handshake {
                contract_version: certfuzz_adapter::CONTRACT_VERSION,
                name: name.to_owned(),
                version: "1".to_owned(),
                build: String::new(),
                capabilities: caps(features),
            },
            answer: Box::new(answer),
            sent: 0,
        }
    }

    fn accept(chain: Vec<u32>) -> Outcome {
        Outcome::Returned(Verdict::Accept(Response::Path { chain: Some(chain) }))
    }

    fn reject() -> Outcome {
        Outcome::Returned(Verdict::Reject(Reject {
            class: RejectClass::Path,
            detail: "no".to_owned(),
        }))
    }

    /// The first generated chain of `profile` whose expectation and context
    /// `keep` keeps.
    fn case_where(keep: impl Fn(&PathCase) -> bool) -> PathCase {
        let pool = KeyPool::new(41);
        let profile = ChainProfile::new(vec![KeyKind::Ed25519]).expect("kinds");
        (0..2000)
            .map(|seed| {
                profile
                    .generate(&mut TestCase::random(seed, Budget::default()), &pool)
                    .expect("generates")
            })
            .find(|case| keep(case))
            .expect("a case")
    }

    fn plain(case: &PathCase) -> bool {
        path_requirements(case).features.is_empty()
    }

    fn expected_path(case: &PathCase) -> Vec<u32> {
        match &case.expected {
            Expectation::Reachable(path) => path.clone(),
            Expectation::Unreachable(_) => panic!("unreachable"),
        }
    }

    fn kinds(result: &PathCaseResult) -> Vec<PathKind> {
        result.findings.iter().map(|f| f.kind.clone()).collect()
    }

    #[test]
    fn agreement_with_the_expectation_is_no_finding() {
        let case = case_where(|c| plain(c) && matches!(c.expected, Expectation::Reachable(_)));
        let path = expected_path(&case);
        let answer = move |_: &Request<'_>| accept(path.clone());
        let mut differential =
            Differential::new(vec![mock("a", &[], answer.clone()), mock("b", &[], answer)]);
        let result = differential.run_path_case(&case);
        assert!(result.findings.is_empty(), "{:?}", result.findings);
    }

    #[test]
    fn a_split_is_a_finding_and_the_rejection_is_against_the_expectation() {
        let case = case_where(|c| plain(c) && matches!(c.expected, Expectation::Reachable(_)));
        let path = expected_path(&case);
        let mut differential = Differential::new(vec![
            mock("b", &[], move |_| accept(path.clone())),
            mock("a", &[], |_| reject()),
        ]);
        let result = differential.run_path_case(&case);
        assert_eq!(kinds(&result), [PathKind::Split, PathKind::VsExpectation]);
        let split = &result.findings[0];
        assert_eq!(
            split.partition(),
            [("a".to_owned(), 1), ("b".to_owned(), 0)]
        );
        assert_eq!(result.findings[1].targets[0].target, "a");
        assert_eq!(split.replay.certs, case.certs);
        assert_eq!(split.replay.profile, case.profile);
    }

    #[test]
    fn accepting_an_unreachable_case_is_against_the_expectation() {
        let case = case_where(|c| plain(c) && matches!(c.expected, Expectation::Unreachable(_)));
        let leaf = case.leaf;
        let anchor = case.anchors[0];
        let mut differential =
            Differential::new(vec![mock("a", &[], move |_| accept(vec![leaf, anchor]))]);
        let result = differential.run_path_case(&case);
        assert!(
            kinds(&result).contains(&PathKind::VsExpectation),
            "{:?}",
            kinds(&result)
        );
    }

    #[test]
    fn a_chain_that_is_not_a_valid_path_is_a_finding_of_its_own() {
        let case = case_where(|c| {
            plain(c) && matches!(&c.expected, Expectation::Reachable(p) if p.len() >= 3)
        });
        let path = expected_path(&case);
        // The leaf straight to the anchor skips its issuer.
        let short = vec![path[0], path[path.len() - 1]];
        let mut differential =
            Differential::new(vec![mock("a", &[], move |_| accept(short.clone()))]);
        let result = differential.run_path_case(&case);
        assert_eq!(kinds(&result), [PathKind::InvalidChain]);
        let breaks = &result.findings[0].targets[0].chain_breaks;
        assert!(breaks.contains(&pki::WRONG_ISSUER_NAME.id), "{breaks:?}");
        // A chain the target does not report is not checked.
        let mut differential = Differential::new(vec![mock("a", &[], |_| {
            Outcome::Returned(Verdict::Accept(Response::Path { chain: None }))
        })]);
        assert!(differential.run_path_case(&case).findings.is_empty());
    }

    #[test]
    fn a_target_that_lacks_a_context_feature_or_the_algorithm_is_skipped() {
        let case = case_where(|c| c.context.purpose.is_some());
        let mut differential = Differential::new(vec![
            mock("a", &[], |_| panic!("not sent")),
            mock(
                "b",
                &[
                    Feature::PurposeCheck,
                    Feature::PeerNameDns,
                    Feature::PeerNameIp,
                    Feature::MaxDepth,
                    Feature::PolicyCheck,
                ],
                |_| reject(),
            ),
        ]);
        let result = differential.run_path_case(&case);
        let Observed::Skipped(missing) = &result.targets[0].observed else {
            panic!("{:?}", result.targets[0]);
        };
        assert_eq!(missing.op, Op::Path);
        assert!(missing.feature.is_some(), "{missing:?}");
        assert!(matches!(result.targets[1].observed, Observed::Ran(_)));
        // No Ed25519 for path: skipped for the algorithm.
        let mut target = mock("c", &[], |_| panic!("not sent"));
        target.handshake.capabilities.sig_algs.clear();
        let case = case_where(plain);
        let mut differential = Differential::new(vec![target]);
        let result = differential.run_path_case(&case);
        assert_eq!(
            result.targets[0].observed,
            Observed::Skipped(Capability {
                op: Op::Path,
                sig_alg: Some(SigAlg::Ed25519),
                key_bits: None,
                feature: None,
            })
        );
        assert!(result.findings.is_empty());
    }

    /// A split is explained when every target against the expectation is,
    /// by its model: webpki's acceptance of a path that only a missing
    /// keyCertSign blocks is, another target's is not.
    #[test]
    fn a_split_is_explained_only_when_every_target_against_the_expectation_is() {
        let case = case_where(|c| {
            plain(c)
                && matches!(&c.expected, Expectation::Unreachable(l)
                    if l.len() == 1 && l[0].id == pki::NO_KEY_CERT_SIGN.id)
                && !c
                    .graph
                    .edges
                    .iter()
                    .any(pki::Edge::has_critical_policy_extension)
        });
        let unreported = || Outcome::Returned(Verdict::Accept(Response::Path { chain: None }));
        let webpki = || {
            mock(
                "rustls-webpki",
                &[Feature::BacktrackingPathBuilder],
                move |_| unreported(),
            )
        };
        let mut differential = Differential::new(vec![
            webpki(),
            mock("aws-lc", &[Feature::KeyUsageCheck], |_| reject()),
        ]);
        let result = differential.run_path_case(&case);
        let ignored = Explanation::Expected(vec![PathClass::KeyUsageIgnored]);
        assert_eq!(kinds(&result), [PathKind::Split, PathKind::VsExpectation]);
        assert!(
            result.findings.iter().all(|f| f.explanation == ignored),
            "{:?}",
            result.findings
        );
        assert_eq!(result.findings[0].targets[0].explanation, Some(ignored));
        assert_eq!(result.findings[0].targets[1].explanation, None);
        let mut differential = Differential::new(vec![
            webpki(),
            mock("other", &[Feature::KeyUsageCheck], move |_| unreported()),
            mock("aws-lc", &[Feature::KeyUsageCheck], |_| reject()),
        ]);
        let result = differential.run_path_case(&case);
        assert_eq!(result.findings[0].kind, PathKind::Split);
        assert_eq!(result.findings[0].explanation, Explanation::Unexplained);
        assert_eq!(
            result.findings[0].key().explanation,
            Explanation::Unexplained
        );
    }

    /// A verdict that is the expectation but not what the target's model
    /// predicts is a finding about the model, unexplained.
    #[test]
    fn a_verdict_the_model_does_not_predict_is_a_model_mismatch() {
        let ossl = [
            Feature::KeyUsageCheck,
            Feature::AkidIssuerMatching,
            Feature::ChecksAnchorValidity,
            Feature::ChecksAnchorBasicConstraints,
        ];
        let case = case_where(|c| {
            plain(c)
                && matches!(c.expected, Expectation::Reachable(_))
                && TargetModel::of(&mock("boringssl", &ossl, |_| reject()).handshake)
                    .predicts_accept(c)
                    == Some(false)
        });
        let path = expected_path(&case);
        let mut differential = Differential::new(vec![mock("boringssl", &ossl, move |_| {
            accept(path.clone())
        })]);
        let result = differential.run_path_case(&case);
        assert_eq!(kinds(&result), [PathKind::ModelMismatch]);
        assert_eq!(result.findings[0].explanation, Explanation::Unexplained);
        // A target without a model has nothing to contradict.
        let path = expected_path(&case);
        let mut differential =
            Differential::new(vec![mock("other", &ossl, move |_| accept(path.clone()))]);
        assert!(differential.run_path_case(&case).findings.is_empty());
    }

    /// A reject that agrees with the expectation is checked for its
    /// reason too: of a class the model does not give, or a budget webpki
    /// does not run out of, it is a model mismatch.
    #[test]
    fn a_reject_for_a_reason_the_model_does_not_give_is_a_model_mismatch() {
        let case = case_where(|c| {
            plain(c)
                // Another defect may be one webpki refuses for its own reason.
                && c.graph.edges.iter().flat_map(|e| &e.defects).all(|d| *d == EdgeDefect::BadSignature)
                && matches!(&c.expected, Expectation::Unreachable(l)
                    if l.len() == 1 && l[0].id == pki::BAD_SIGNATURE.id)
        });
        let rejecting = |class: RejectClass, detail: &'static str| {
            move |_: &Request<'_>| {
                Outcome::Returned(Verdict::Reject(Reject {
                    class,
                    detail: detail.to_owned(),
                }))
            }
        };
        let ossl = [
            Feature::KeyUsageCheck,
            Feature::AkidIssuerMatching,
            Feature::ChecksAnchorValidity,
            Feature::ChecksAnchorBasicConstraints,
        ];
        let budget = "MaximumSignatureChecksExceeded (webpki budget: 100 signature checks)";
        for (name, features) in [
            ("boringssl", &ossl[..]),
            ("rustls-webpki", &[Feature::BacktrackingPathBuilder][..]),
        ] {
            for (class, detail, mismatch) in [
                (RejectClass::Signature, "bad signature", false),
                (RejectClass::Name, "hostname mismatch", true),
                (RejectClass::Time, "expired", true),
                (RejectClass::Path, budget, true),
            ] {
                let mut differential =
                    Differential::new(vec![mock(name, features, rejecting(class, detail))]);
                let result = differential.run_path_case(&case);
                let want: &[PathKind] = if mismatch {
                    &[PathKind::ModelMismatch]
                } else {
                    &[]
                };
                assert_eq!(kinds(&result), want, "{name} {class:?}");
            }
        }
        // A target without a model has no reason to contradict.
        let mut differential = Differential::new(vec![mock(
            "other",
            &ossl,
            rejecting(RejectClass::Name, "hostname mismatch"),
        )]);
        assert!(differential.run_path_case(&case).findings.is_empty());
    }

    #[test]
    fn crashes_and_violations_are_findings_and_take_no_side() {
        let case = case_where(|c| plain(c) && matches!(c.expected, Expectation::Reachable(_)));
        let path = expected_path(&case);
        let mut differential = Differential::new(vec![
            mock("a", &[], |_| Outcome::Crash {
                detail: "boom".to_owned(),
            }),
            mock("b", &[], |_| {
                Outcome::Violation(Violation::WrongResponseKind)
            }),
            mock("c", &[], move |_| accept(path.clone())),
        ]);
        let result = differential.run_path_case(&case);
        assert_eq!(
            kinds(&result),
            [
                PathKind::Crash,
                PathKind::Violation("response kind does not match the request".to_owned())
            ]
        );
    }

    #[test]
    fn a_driver_that_returns_too_few_outcomes_violates_for_every_case() {
        let pool = KeyPool::new(41);
        let profile = ChainProfile::new(vec![KeyKind::Ed25519]).expect("kinds");
        let cases: Vec<PathCase> = (0..200)
            .map(|seed| {
                profile
                    .generate(&mut TestCase::random(seed, Budget::default()), &pool)
                    .expect("generates")
            })
            .filter(plain)
            .take(3)
            .collect();
        struct Short(Handshake);
        impl Driver for Short {
            fn handshake(&self) -> &Handshake {
                &self.0
            }
            fn run_gated(&mut self, _: &[Request<'_>], _: &[Option<Requirement>]) -> Vec<Outcome> {
                vec![reject()]
            }
        }
        let handshake = mock("a", &[], |_| reject()).handshake;
        let mut differential = Differential::new(vec![Short(handshake)]);
        for result in differential.run_path_cases(&cases) {
            assert!(matches!(
                result.targets[0].observed,
                Observed::Ran(Outcome::Violation(Violation::WrongVerdictCount {
                    expected: 3,
                    got: 1
                }))
            ));
        }
    }

    #[test]
    fn a_profile_run_counts_every_target_and_groups_by_kind_and_labels() {
        let pool = KeyPool::new(41);
        let profile = ChainProfile::new(vec![KeyKind::Ed25519]).expect("kinds");
        let mut differential = Differential::new(vec![
            mock(
                "a",
                &[
                    Feature::PurposeCheck,
                    Feature::PeerNameDns,
                    Feature::PeerNameIp,
                    Feature::MaxDepth,
                    Feature::PolicyCheck,
                ],
                |_| reject(),
            ),
            mock("b", &[], |_| reject()),
        ]);
        let report = differential.run_chain_profile(&profile, &pool, 0, 40);
        assert_eq!(report.cases + report.ungenerated, 40);
        let a = report.targets[0].path;
        let b = report.targets[1].path;
        assert_eq!(a.reject, report.cases);
        assert_eq!(b.reject + b.skipped, report.cases);
        assert!(b.skipped > 0);
        let against: u64 = report
            .divergences()
            .filter(|(k, _)| k.kind == PathKind::VsExpectation)
            .map(|(_, g)| g.count)
            .sum();
        assert!(against > 0);
        assert!(
            report
                .groups
                .keys()
                .all(|k| k.labels.windows(2).all(|w| w[0] < w[1]))
        );
    }

    #[test]
    fn an_observer_sees_every_case_with_its_seed_offset() {
        let pool = KeyPool::new(41);
        let profile = ChainProfile::new(vec![KeyKind::Ed25519]).expect("kinds");
        let mut differential = Differential::new(vec![mock("a", &[], |_| reject())]);
        let mut seen = Vec::new();
        let report = differential.run_chain_profile_observed(
            &profile,
            &pool,
            10,
            30,
            |number, case, result| {
                assert_eq!(result.targets.len(), 1);
                seen.push((number, case.pool_seed));
            },
        );
        assert_eq!(u64::try_from(seen.len()).expect("fits"), report.cases);
        assert!(seen.windows(2).all(|w| w[0].0 < w[1].0));
        assert!(seen.iter().all(|&(number, _)| number < 30));
        let plain = differential.run_chain_profile(&profile, &pool, 10, 30);
        assert_eq!(plain.cases, report.cases);
    }
}
