// SPDX-License-Identifier: Apache-2.0
//! The parse and verify differential.
//!
//! Owns building the requests of a case, gating them by what each target
//! declared, and deciding which outcomes disagree. It must not contain
//! transports, normalisation rules or report counting.

use super::matrix::feature_name;
use super::normalize::{FIELDS, values};
use super::report::{Finding, Kind, Report, TargetReport, is_adapter_reject};
use super::signing::{extra_hash, signing};
use crate::asn1::{EncodeLimits, encode};
use crate::engine::{Budget, TestCase};
use crate::pki::{Case, KeyKind, KeyPool, Profile, Signer, has_critical_policy_extension};
use certfuzz_adapter::{
    Capability, Feature, FieldView, Handshake, Op, Outcome, Request, Response, SigAlg, Verdict,
    Violation,
};
use std::collections::BTreeMap;

pub use certfuzz_adapter::Requirement;

/// A target as the differential sees it: a handshake and a batch call with
/// requirements. `certfuzz::driver::InProcess` is not one: `diff` never depends
/// on `driver`, so the code that runs the targets (the runner of the adapters)
/// wraps it in a type that implements this trait.
pub trait Driver {
    /// The handshake taken when the target was set up.
    fn handshake(&self) -> &Handshake;

    /// Runs a batch and returns one outcome per request, in order.
    /// `requirements` has one entry per request: the algorithm and key size
    /// of a verification, the requirements of a path, `None` for a parse.
    fn run_gated(
        &mut self,
        batch: &[Request<'_>],
        requirements: &[Option<Requirement>],
    ) -> Vec<Outcome>;
}

impl Driver for Box<dyn Driver> {
    fn handshake(&self) -> &Handshake {
        (**self).handshake()
    }

    fn run_gated(
        &mut self,
        batch: &[Request<'_>],
        requirements: &[Option<Requirement>],
    ) -> Vec<Outcome> {
        (**self).run_gated(batch, requirements)
    }
}

/// What happened to one request of one target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Observed {
    /// The harness did not call the target: it did not declare the
    /// operation, the algorithm or the key size the case needs. The
    /// capability names what was missing.
    Skipped(Capability),
    /// The target was called.
    Ran(Outcome),
}

/// What one target did with one case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetResult {
    /// The handshake name.
    pub target: String,
    /// The parse.
    pub parse: Observed,
    /// The verification, `None` when the issuer's key is not known.
    pub verify: Option<Observed>,
    /// The parse reject was set aside as expected: the target does not
    /// declare [`Feature::PolicyExtensions`] and the case has a critical
    /// policy extension.
    pub parse_excused: bool,
    /// The same for the verification.
    pub verify_excused: bool,
}

/// What a case produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaseResult {
    /// One entry per target, in the order the targets were given.
    pub targets: Vec<TargetResult>,
    /// The disagreements, crashes and violations.
    pub findings: Vec<Finding>,
}

/// Runs generated cases through several targets and compares what they do.
pub struct Differential<D: Driver> {
    drivers: Vec<D>,
    spkis: BTreeMap<(u64, KeyKind, u8), Option<Vec<u8>>>,
}

/// What a verify request of a case needs.
struct Verification {
    /// The signature algorithm and the issuer key size in bits.
    requirement: (SigAlg, u32),
    /// A second algorithm the target must declare (see [`extra_hash`]).
    extra: Option<SigAlg>,
    issuer_spki: Vec<u8>,
}

/// Generates `count` cases with `generate`, the first from seed
/// `first_seed` and the others from the seeds after it, and passes them
/// to `run` in batches, each with the offsets of the cases' seeds from
/// `first_seed`. Returns how many seeds `generate` produced no case for.
pub(super) fn in_batches<C>(
    first_seed: u64,
    count: u64,
    mut generate: impl FnMut(&mut TestCase) -> Option<C>,
    mut run: impl FnMut(&[u64], &[C]),
) -> u64 {
    const BATCH: u64 = 32;
    let mut ungenerated = 0;
    let mut next = 0;
    while next < count {
        let upto = (next + BATCH).min(count);
        let mut numbers = Vec::new();
        let mut cases = Vec::new();
        for i in next..upto {
            let mut tc = TestCase::random(first_seed.wrapping_add(i), Budget::default());
            match generate(&mut tc) {
                Some(case) => {
                    numbers.push(i);
                    cases.push(case);
                }
                None => ungenerated += 1,
            }
        }
        run(&numbers, &cases);
        next = upto;
    }
    ungenerated
}

impl<D: Driver> Differential<D> {
    /// A differential over `drivers`. Their order is the order of the results.
    #[must_use]
    pub fn new(drivers: Vec<D>) -> Self {
        Self {
            drivers,
            spkis: BTreeMap::new(),
        }
    }

    /// The drivers, in order, for the path differential.
    pub(super) fn drivers_mut(&mut self) -> &mut [D] {
        &mut self.drivers
    }

    /// Keeps the targets whose handshake `keep` accepts, in order: for the
    /// path differential, those that declare the path operation.
    pub fn retain(&mut self, keep: impl Fn(&Handshake) -> bool) {
        self.drivers.retain(|h| keep(h.handshake()));
    }

    /// The handshakes of the targets, in order.
    #[must_use]
    pub fn handshakes(&self) -> Vec<Handshake> {
        self.drivers.iter().map(|h| h.handshake().clone()).collect()
    }

    /// The handshake names of the targets, in order.
    #[must_use]
    pub fn names(&self) -> Vec<String> {
        self.drivers
            .iter()
            .map(|h| h.handshake().name.clone())
            .collect()
    }

    /// Generates `count` cases of `profile`, the first of seed `first_seed`
    /// and the others of the seeds after it, signs them with keys of `pool`
    /// and runs them. A case the profile does not produce is counted in
    /// [`Report::ungenerated`].
    pub fn run_profile(
        &mut self,
        profile: &dyn Profile,
        pool: &KeyPool,
        first_seed: u64,
        count: u64,
    ) -> Report {
        self.run_profile_observed(profile, pool, first_seed, count, |_, _, _| {})
    }

    /// Like [`Differential::run_profile`], and passes every case with its
    /// result to `observe` as it is counted, with its number: the offset of
    /// its seed from `first_seed`, which a seed the profile made no case for
    /// leaves a gap in.
    pub fn run_profile_observed(
        &mut self,
        profile: &dyn Profile,
        pool: &KeyPool,
        first_seed: u64,
        count: u64,
        mut observe: impl FnMut(u64, &Case, &CaseResult),
    ) -> Report {
        let mut report = Report::new(&self.names());
        let ungenerated = in_batches(
            first_seed,
            count,
            |tc| profile.generate(tc, pool).ok(),
            |numbers, cases| {
                let results = self.run_cases(pool, cases);
                for ((case, number), result) in cases.iter().zip(numbers).zip(results) {
                    report.add(&result);
                    observe(*number, case, &result);
                }
            },
        );
        report.ungenerated = ungenerated;
        report
    }

    /// Runs one case.
    pub fn run_case(&mut self, pool: &KeyPool, case: &Case) -> CaseResult {
        self.run_cases(pool, std::slice::from_ref(case))
            .pop()
            .expect("one result per case")
    }

    /// Runs one case on the target named `target` only, the others are not
    /// asked. What a target answers does not depend on the others, so its
    /// result is the one [`Differential::run_case`] has for it; there is
    /// just no other target to split with.
    pub fn run_case_on(&mut self, pool: &KeyPool, case: &Case, target: &str) -> CaseResult {
        self.run_cases_on(pool, std::slice::from_ref(case), Some(target))
            .pop()
            .expect("one result per case")
    }

    /// Runs `cases`, one batch per target. A verification is requested only
    /// when the case's issuer key is a key of `pool` (the pool seed of the
    /// case is the pool's); otherwise the issuer's key is not known.
    pub fn run_cases(&mut self, pool: &KeyPool, cases: &[Case]) -> Vec<CaseResult> {
        self.run_cases_on(pool, cases, None)
    }

    fn run_cases_on(
        &mut self,
        pool: &KeyPool,
        cases: &[Case],
        only: Option<&str>,
    ) -> Vec<CaseResult> {
        let verifications: Vec<Option<Verification>> = cases
            .iter()
            .map(|case| self.verification(pool, case))
            .collect();
        let mut per_target: Vec<Vec<TargetResult>> = Vec::with_capacity(self.drivers.len());
        let selected = |d: &D| only.is_none_or(|name| d.handshake().name == name);
        for driver in self.drivers.iter_mut().filter(|d| selected(d)) {
            per_target.push(run_driver(driver, cases, &verifications));
        }
        let names: Vec<String> = self
            .drivers
            .iter()
            .filter(|d| selected(d))
            .map(|d| d.handshake().name.clone())
            .collect();
        let processes_policy: Vec<bool> = self
            .drivers
            .iter()
            .filter(|d| selected(d))
            .map(|d| {
                let features = &d.handshake().capabilities.features;
                features.contains(&Feature::PolicyExtensions)
            })
            .collect();
        let mut per_target: Vec<_> = per_target.into_iter().map(Vec::into_iter).collect();
        cases
            .iter()
            .zip(&verifications)
            .map(|(case, verification)| {
                let targets: Vec<TargetResult> = per_target
                    .iter_mut()
                    .map(|results| results.next().expect("one result per case and target"))
                    .collect();
                let mut targets = targets;
                let critical_policy = !excused_without(case).is_empty();
                for (target, &processes) in targets.iter_mut().zip(&processes_policy) {
                    target.parse_excused = excused(critical_policy, processes, &target.parse);
                    target.verify_excused = target
                        .verify
                        .as_ref()
                        .is_some_and(|v| excused(critical_policy, processes, v));
                }
                let mut findings = analyze(case, &names, &processes_policy, &targets);
                for finding in &mut findings {
                    if matches!(
                        finding.kind,
                        Kind::Split(Op::Verify)
                            | Kind::Crash(Op::Verify)
                            | Kind::Timeout(Op::Verify)
                            | Kind::Resource(Op::Verify)
                            | Kind::Violation(Op::Verify, _)
                    ) {
                        finding.replay.issuer_spki =
                            verification.as_ref().map(|v| v.issuer_spki.clone());
                    }
                }
                CaseResult { targets, findings }
            })
            .collect()
    }

    /// The issuer SPKI the targets are given to verify `case`, `None` when
    /// the issuer's key is not a key of `pool`.
    pub fn issuer_spki(&mut self, pool: &KeyPool, case: &Case) -> Option<Vec<u8>> {
        self.verification(pool, case).map(|v| v.issuer_spki)
    }

    fn verification(&mut self, pool: &KeyPool, case: &Case) -> Option<Verification> {
        if case.pool_seed != pool.seed() {
            return None;
        }
        let (kind, index) = case.issuer;
        let issuer_spki = match &case.issuer_spki {
            Some(spki) => spki.clone(),
            None => self
                .spkis
                .entry((case.pool_seed, kind, index))
                .or_insert_with(|| {
                    let spki = pool.signer(kind, index).ok()?.subject_public_key_info();
                    encode(&spki, &EncodeLimits::default()).ok()
                })
                .clone()?,
        };
        Some(Verification {
            requirement: signing(&case.signed_with),
            extra: extra_hash(&case.signed_with),
            issuer_spki,
        })
    }
}

/// Where the outcome of a request goes once the batch has run.
enum Slot {
    Parse(usize),
    Verify(usize),
}

fn run_driver<D: Driver>(
    driver: &mut D,
    cases: &[Case],
    verifications: &[Option<Verification>],
) -> Vec<TargetResult> {
    let handshake = driver.handshake().clone();
    let caps = &handshake.capabilities;
    let mut results: Vec<TargetResult> = cases
        .iter()
        .map(|_| TargetResult {
            target: handshake.name.clone(),
            parse: Observed::Skipped(Capability {
                op: Op::Parse,
                sig_alg: None,
                key_bits: None,
                feature: None,
            }),
            verify: None,
            parse_excused: false,
            verify_excused: false,
        })
        .collect();
    let mut batch = Vec::new();
    let mut requirements = Vec::new();
    let mut slots = Vec::new();
    for (i, (case, verification)) in cases.iter().zip(verifications).enumerate() {
        if caps.ops.contains(&Op::Parse) {
            batch.push(Request::Parse { der: &case.der });
            requirements.push(None);
            slots.push(Slot::Parse(i));
        }
        let Some(v) = verification else { continue };
        let (alg, bits) = v.requirement;
        let missing_extra = v
            .extra
            .filter(|extra| !caps.supports(Op::Verify, *extra, 0));
        if let Some(extra) = missing_extra {
            results[i].verify = Some(Observed::Skipped(missing(caps, extra, 0)));
        } else if caps.supports(Op::Verify, alg, bits) {
            batch.push(Request::Verify {
                cert: &case.der,
                issuer_spki: &v.issuer_spki,
            });
            requirements.push(Some(Requirement::Verify(alg, bits)));
            slots.push(Slot::Verify(i));
        } else {
            results[i].verify = Some(Observed::Skipped(missing(caps, alg, bits)));
        }
    }
    let mut outcomes = driver.run_gated(&batch, &requirements);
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
    for (slot, outcome) in slots.into_iter().zip(outcomes) {
        match slot {
            Slot::Parse(i) => results[i].parse = Observed::Ran(outcome),
            Slot::Verify(i) => results[i].verify = Some(Observed::Ran(outcome)),
        }
    }
    results
}

/// What a verification needed that the target did not declare.
fn missing(caps: &certfuzz_adapter::Capabilities, alg: SigAlg, bits: u32) -> Capability {
    if !caps.ops.contains(&Op::Verify) {
        return Capability {
            op: Op::Verify,
            sig_alg: None,
            key_bits: None,
            feature: None,
        };
    }
    let algorithm_declared = caps.sig_algs.contains_key(&(Op::Verify, alg));
    Capability {
        op: Op::Verify,
        sig_alg: (!algorithm_declared).then_some(alg),
        key_bits: (algorithm_declared && alg.has_key_sizes()).then_some(bits),
        feature: None,
    }
}

/// The kind of a violation without the numbers of the batch it was found
/// in, so that the same breach has the same key whatever the batch size.
pub(super) fn violation_name(violation: &Violation) -> String {
    match violation {
        Violation::UnsupportedButDeclared => "unsupported answer to a declared request",
        Violation::WrongVerdictCount { .. } => "wrong number of verdicts",
        Violation::WrongResponseKind => "response kind does not match the request",
        Violation::BadChain(_) => "invalid chain",
        Violation::FieldViewMismatch(_) => "field view does not match the declaration",
        Violation::InvalidCapabilities(_) => "invalid declaration",
        Violation::HandshakeVersion { .. } => "wrong contract version",
        Violation::Protocol(_) => "protocol error",
        Violation::HandshakeChanged => "handshake changed after a restart",
    }
    .to_owned()
}

fn parsed(observed: &Observed) -> Option<&FieldView> {
    match observed {
        Observed::Ran(Outcome::Returned(Verdict::Accept(Response::Parsed(view)))) => Some(view),
        _ => None,
    }
}

/// The features (by [`feature_name`]) that a target must declare for its
/// reject of `case` not to be excused, sorted: it is the one feature
/// [`Feature::PolicyExtensions`] when the case has a critical policy
/// extension and none otherwise. `excused` is the judgement of one answer
/// by what this says.
#[must_use]
pub fn excused_without(case: &Case) -> Vec<&'static str> {
    if has_critical_policy_extension(&case.der) {
        vec![feature_name(Feature::PolicyExtensions)]
    } else {
        Vec::new()
    }
}

/// Whether `observed` is a reject that a case with a critical policy
/// extension (`critical_policy`) explains in a target that does not
/// (`processes` is false) declare [`Feature::PolicyExtensions`].
pub(super) fn excused(critical_policy: bool, processes: bool, observed: &Observed) -> bool {
    critical_policy
        && !processes
        && matches!(
            observed,
            Observed::Ran(Outcome::Returned(Verdict::Reject(_)))
        )
}

/// Every finding of one case: for each operation the crashes, the
/// violations and the split of accept against reject, then the field
/// mismatches.
///
/// `processes_policy` says per target whether it declared
/// [`Feature::PolicyExtensions`]. One that did not may refuse a certificate
/// that marks a policy extension critical, as RFC 5280 4.2 has a validator
/// refuse an extension it does not recognise: its reject of such a case is
/// expected, so it takes no part in the split. Whatever else the case holds
/// is judged among the other targets.
fn analyze(
    case: &Case,
    names: &[String],
    processes_policy: &[bool],
    targets: &[TargetResult],
) -> Vec<Finding> {
    let critical_policy = !excused_without(case).is_empty();
    let mut findings = Vec::new();
    for op in [Op::Parse, Op::Verify] {
        let observed: Vec<(usize, &Observed)> = targets
            .iter()
            .enumerate()
            .filter_map(|(i, t)| match op {
                Op::Parse => Some((i, &t.parse)),
                Op::Verify => t.verify.as_ref().map(|v| (i, v)),
                // A `Case` has no path request; `PathCase`s go through the
                // path differential.
                Op::Path => None,
            })
            .collect();
        let report = |i: usize, o: &Observed| TargetReport {
            target: names[i].clone(),
            observed: o.clone(),
            value: None,
            adapter_reject: is_adapter_reject(o),
            rejected_parse: op == Op::Verify
                && matches!(
                    targets[i].parse,
                    Observed::Ran(Outcome::Returned(Verdict::Reject(_)))
                ),
        };
        let (mut accepting, mut rejecting) = (Vec::new(), Vec::new());
        for &(i, o) in &observed {
            let kind = match o {
                Observed::Ran(Outcome::Crash { .. }) => Kind::Crash(op),
                Observed::Ran(Outcome::Timeout { .. }) => Kind::Timeout(op),
                Observed::Ran(Outcome::Resource { .. }) => Kind::Resource(op),
                Observed::Ran(Outcome::Violation(v)) => Kind::Violation(op, violation_name(v)),
                Observed::Ran(Outcome::Returned(Verdict::Accept(_))) => {
                    accepting.push((i, o));
                    continue;
                }
                Observed::Ran(Outcome::Returned(Verdict::Reject(_))) => {
                    if !excused(critical_policy, processes_policy[i], o) {
                        rejecting.push((i, o));
                    }
                    continue;
                }
                // Not findings: a skipped or unsupported request, and one that
                // the driver could not run.
                Observed::Ran(
                    Outcome::Returned(Verdict::Unsupported(_)) | Outcome::NotRun { .. },
                )
                | Observed::Skipped(_) => continue,
            };
            findings.push(Finding::new(case, kind, vec![report(i, o)], vec![0]));
        }
        if !accepting.is_empty() && !rejecting.is_empty() {
            let mut reports = Vec::new();
            let mut classes = Vec::new();
            for (class, side) in [&accepting, &rejecting].into_iter().enumerate() {
                for &(i, o) in side {
                    reports.push(report(i, o));
                    classes.push(class);
                }
            }
            findings.push(Finding::new(case, Kind::Split(op), reports, classes));
        }
    }
    findings.extend(field_findings(case, names, targets));
    findings
}

fn field_findings(case: &Case, names: &[String], targets: &[TargetResult]) -> Vec<Finding> {
    let accepted: Vec<(usize, &FieldView)> = targets
        .iter()
        .enumerate()
        .filter_map(|(i, t)| parsed(&t.parse).map(|view| (i, view)))
        .collect();
    if accepted.len() < 2 {
        return Vec::new();
    }
    let views: Vec<&FieldView> = accepted.iter().map(|(_, v)| *v).collect();
    let mut findings = Vec::new();
    for field in FIELDS {
        let rendered = values(field, &views);
        if rendered.len() < 2 {
            continue;
        }
        let mut distinct: Vec<&str> = Vec::new();
        let mut classes = Vec::new();
        for (_, text) in &rendered {
            let class = distinct.iter().position(|d| d == text).unwrap_or_else(|| {
                distinct.push(text);
                distinct.len() - 1
            });
            classes.push(class);
        }
        if distinct.len() < 2 {
            continue;
        }
        let reports = rendered
            .iter()
            .map(|(at, text)| {
                let i = accepted[*at].0;
                TargetReport {
                    target: names[i].clone(),
                    observed: targets[i].parse.clone(),
                    value: Some(text.clone()),
                    rejected_parse: false,
                    adapter_reject: false,
                }
            })
            .collect();
        findings.push(Finding::new(case, Kind::Field(field), reports, classes));
    }
    findings
}

#[cfg(all(test, feature = "ed25519"))]
mod tests {
    use super::*;
    use crate::diff::GroupKey;
    use crate::pki::{KeyKind, Rfc5280, Violations};
    use certfuzz_adapter::{
        CONTRACT_VERSION, Capabilities, Field, KeySizes, Reject, RejectClass, Violation,
    };
    use std::cell::RefCell;
    use std::rc::Rc;

    type Seen = Rc<RefCell<Vec<(Op, Option<Vec<u8>>)>>>;

    /// A scripted target: `answer` gives the outcome of each request.
    struct Mock {
        handshake: Handshake,
        answer: Box<dyn Fn(&Request<'_>) -> Outcome>,
        seen: Seen,
        /// How many outcomes to leave out of every batch.
        short_by: usize,
    }

    fn caps(verify: Option<SigAlg>) -> Capabilities {
        let mut c = Capabilities::default();
        c.ops.insert(Op::Parse);
        c.fields.extend(FIELDS);
        if let Some(alg) = verify {
            c.ops.insert(Op::Verify);
            c.sig_algs.insert((Op::Verify, alg), None);
        }
        c
    }

    fn mock(
        name: &str,
        capabilities: Capabilities,
        answer: impl Fn(&Request<'_>) -> Outcome + 'static,
    ) -> Mock {
        Mock {
            handshake: Handshake {
                contract_version: CONTRACT_VERSION,
                name: name.into(),
                version: "0".into(),
                build: String::new(),
                capabilities,
            },
            answer: Box::new(answer),
            seen: Rc::default(),
            short_by: 0,
        }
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
            let mut outcomes: Vec<Outcome> = batch
                .iter()
                .map(|r| {
                    let spki = match r {
                        Request::Verify { issuer_spki, .. } => Some(issuer_spki.to_vec()),
                        Request::Parse { .. } => None,
                        Request::Path { .. } => unreachable!("no case has a path"),
                    };
                    self.seen.borrow_mut().push((r.op(), spki));
                    (self.answer)(r)
                })
                .collect();
            outcomes.truncate(outcomes.len().saturating_sub(self.short_by));
            outcomes
        }
    }

    fn accept(view: FieldView) -> Outcome {
        Outcome::Returned(Verdict::Accept(Response::Parsed(Box::new(view))))
    }

    fn reject() -> Outcome {
        Outcome::Returned(Verdict::Reject(Reject {
            class: RejectClass::Policy,
            detail: "no".into(),
        }))
    }

    fn verified() -> Outcome {
        Outcome::Returned(Verdict::Accept(Response::Verified))
    }

    fn accept_all(r: &Request<'_>) -> Outcome {
        match r {
            Request::Parse { .. } => accept(FieldView::default()),
            Request::Verify { .. } => verified(),
            Request::Path { .. } => unreachable!("no case has a path"),
        }
    }

    fn setup(violations: Violations) -> (KeyPool, Case) {
        let pool = KeyPool::new(9);
        let case = Rfc5280::new(KeyKind::Ed25519)
            .with_violations(violations)
            .generate(&mut TestCase::random(4, Budget::default()), &pool)
            .expect("generates");
        (pool, case)
    }

    fn run(drivers: Vec<Mock>, violations: Violations) -> (CaseResult, Case) {
        let (pool, case) = setup(violations);
        let result = Differential::new(drivers).run_case(&pool, &case);
        (result, case)
    }

    #[test]
    fn an_observer_sees_every_case_with_its_seed_offset() {
        let profile = Rfc5280::new(KeyKind::Ed25519);
        let pool = KeyPool::new(9);
        let target = mock("a", caps(None), accept_all);
        let mut differential = Differential::new(vec![target]);
        let mut seen = Vec::new();
        let report =
            differential.run_profile_observed(&profile, &pool, 40, 70, |n, case, result| {
                let again = profile
                    .generate(&mut TestCase::random(40 + n, Budget::default()), &pool)
                    .expect("the seed makes the case again");
                assert_eq!(again.der, case.der);
                assert_eq!(result.targets.len(), 1);
                seen.push(n);
            });
        assert_eq!(
            u64::try_from(seen.len()).expect("fits") + report.ungenerated,
            70
        );
        assert!(seen.windows(2).all(|w| w[0] < w[1]));
        assert_eq!(report.cases, u64::try_from(seen.len()).expect("fits"));
        assert!(seen.len() > 1);
    }

    #[test]
    fn a_driver_that_returns_the_wrong_number_of_outcomes_violates_for_every_request() {
        let mut short = mock("short", caps(Some(SigAlg::Ed25519)), accept_all);
        short.short_by = 1;
        let ok = mock("ok", caps(Some(SigAlg::Ed25519)), accept_all);
        let (result, _) = run(vec![short, ok], Violations::Never);
        let target = &result.targets[0];
        let wrong = Outcome::Violation(Violation::WrongVerdictCount {
            expected: 2,
            got: 1,
        });
        assert_eq!(target.parse, Observed::Ran(wrong.clone()));
        assert_eq!(target.verify, Some(Observed::Ran(wrong)));
        let kinds: Vec<_> = result.findings.iter().map(|f| f.kind.clone()).collect();
        assert_eq!(
            kinds,
            [
                Kind::Violation(Op::Parse, "wrong number of verdicts".into()),
                Kind::Violation(Op::Verify, "wrong number of verdicts".into())
            ]
        );
    }

    #[test]
    fn a_verification_that_follows_a_rejected_parse_is_marked() {
        let a = mock("a", caps(Some(SigAlg::Ed25519)), accept_all);
        let b = mock("b", caps(Some(SigAlg::Ed25519)), |_| reject());
        let (result, _) = run(vec![a, b], Violations::Never);
        let verify = result
            .findings
            .iter()
            .find(|f| f.kind == Kind::Split(Op::Verify))
            .expect("a verify split");
        let marked: Vec<_> = verify
            .targets
            .iter()
            .map(|t| (t.target.as_str(), t.rejected_parse))
            .collect();
        assert_eq!(marked, [("a", false), ("b", true)]);
        assert!(
            verify
                .replay
                .issuer_spki
                .as_ref()
                .is_some_and(|s| !s.is_empty())
        );
        let parse = result
            .findings
            .iter()
            .find(|f| f.kind == Kind::Split(Op::Parse))
            .expect("a parse split");
        assert!(parse.targets.iter().all(|t| !t.rejected_parse));
        assert_eq!(parse.replay.issuer_spki, None);
    }

    #[test]
    fn a_rejection_that_the_adapter_made_is_marked() {
        let own = |detail: &'static str| {
            move |r: &Request<'_>| match r {
                Request::Parse { .. } => Outcome::Returned(Verdict::Reject(Reject {
                    class: RejectClass::Other,
                    detail: detail.into(),
                })),
                Request::Verify { .. } => verified(),
                Request::Path { .. } => unreachable!("no case has a path"),
            }
        };
        let a = mock("a", caps(Some(SigAlg::Ed25519)), accept_all);
        let b = mock(
            "b",
            caps(Some(SigAlg::Ed25519)),
            own("shim: cannot find the SPKI"),
        );
        let c = mock(
            "c",
            caps(Some(SigAlg::Ed25519)),
            own("error: shim: not at the start"),
        );
        let (result, _) = run(vec![a, b, c], Violations::Never);
        let split = result
            .findings
            .iter()
            .find(|f| f.kind == Kind::Split(Op::Parse))
            .expect("a parse split");
        let marked: Vec<_> = split
            .targets
            .iter()
            .map(|t| (t.target.as_str(), t.adapter_reject))
            .collect();
        assert_eq!(marked, [("a", false), ("b", true), ("c", false)]);
    }

    #[test]
    fn a_target_that_declares_no_verify_is_skipped_for_the_operation() {
        let a = mock("a", caps(None), accept_all);
        let (result, _) = run(vec![a], Violations::Never);
        let Some(Observed::Skipped(missing)) = &result.targets[0].verify else {
            panic!("{:?}", result.targets[0].verify);
        };
        assert_eq!(
            (missing.op, missing.sig_alg, missing.key_bits),
            (Op::Verify, None, None)
        );
    }

    #[test]
    fn a_split_of_accept_and_reject_is_a_finding_with_the_replay_record() {
        let a = mock("a", caps(None), |_| accept(FieldView::default()));
        let b = mock("b", caps(None), |_| reject());
        let c = mock("c", caps(None), |_| accept(FieldView::default()));
        let (result, case) = run(vec![a, b, c], Violations::Entry(0));
        let [finding] = result.findings.as_slice() else {
            panic!("{:?}", result.findings);
        };
        assert_eq!(finding.kind, Kind::Split(Op::Parse));
        assert!(!finding.labels.is_empty());
        assert_eq!(
            finding.partition(),
            [("a".into(), 0), ("b".into(), 1), ("c".into(), 0)]
        );
        assert_eq!(finding.replay.profile, case.profile);
        assert_eq!(finding.replay.pool_seed, 9);
        assert_eq!(finding.replay.choices, case.choices);
        assert_eq!(finding.targets[2].observed.describe(), "reject Policy: no");
    }

    /// The first conforming case, of the seeds from 0, that does or does not
    /// mark a policy extension critical.
    fn conforming(critical_policy: bool) -> (KeyPool, Case) {
        let pool = KeyPool::new(9);
        let profile = Rfc5280::new(KeyKind::Ed25519).with_violations(Violations::Never);
        let case = (0..500)
            .filter_map(|seed| {
                profile
                    .generate(&mut TestCase::random(seed, Budget::default()), &pool)
                    .ok()
            })
            .find(|case| has_critical_policy_extension(&case.der) == critical_policy)
            .expect("a case within 500 seeds");
        (pool, case)
    }

    fn policy_caps(verify: Option<SigAlg>, declares: bool) -> Capabilities {
        let mut c = caps(verify);
        if declares {
            c.features.insert(Feature::PolicyExtensions);
        }
        c
    }

    fn rejects_everything(r: &Request<'_>) -> Outcome {
        match r {
            Request::Parse { .. } | Request::Verify { .. } => reject(),
            Request::Path { .. } => unreachable!("no case has a path"),
        }
    }

    #[test]
    fn a_critical_policy_reject_of_a_target_without_the_feature_is_expected() {
        let (pool, case) = conforming(true);
        let drivers = vec![
            mock("a", policy_caps(Some(SigAlg::Ed25519), true), accept_all),
            mock(
                "b",
                policy_caps(Some(SigAlg::Ed25519), false),
                rejects_everything,
            ),
        ];
        let result = Differential::new(drivers).run_case(&pool, &case);
        assert!(result.findings.is_empty(), "{:?}", result.findings);
        let [_, b] = result.targets.as_slice() else {
            panic!("{:?}", result.targets);
        };
        assert!(matches!(
            b.parse,
            Observed::Ran(Outcome::Returned(Verdict::Reject(_)))
        ));
        assert!(matches!(
            b.verify,
            Some(Observed::Ran(Outcome::Returned(Verdict::Reject(_))))
        ));
    }

    #[test]
    fn the_report_counts_per_target_the_rejects_it_set_aside() {
        let (pool, critical) = conforming(true);
        let (_, plain) = conforming(false);
        let run = |declares: bool, case: &Case| {
            let drivers = vec![
                mock("a", policy_caps(Some(SigAlg::Ed25519), true), accept_all),
                mock(
                    "b",
                    policy_caps(Some(SigAlg::Ed25519), declares),
                    rejects_everything,
                ),
            ];
            Differential::new(drivers).run_case(&pool, case)
        };
        let names = ["a".to_owned(), "b".to_owned()];
        let excused = |results: &[CaseResult]| {
            let mut report = Report::new(&names);
            results.iter().for_each(|r| report.add(r));
            report
                .targets
                .iter()
                .map(|t| (t.parse.excused, t.verify.excused, t.parse.reject))
                .collect::<Vec<_>>()
        };
        // Set aside in parse and verify, and still counted as a reject.
        assert_eq!(
            excused(&[run(false, &critical), run(false, &critical)]),
            [(0, 0, 0), (2, 2, 2)]
        );
        // Not set aside: the target declares the feature, or the case has no
        // critical policy extension.
        assert_eq!(
            excused(&[run(true, &critical), run(false, &plain)]),
            [(0, 0, 0), (0, 0, 2)]
        );
    }

    #[test]
    fn the_same_reject_of_a_target_with_the_feature_is_a_split() {
        let (pool, case) = conforming(true);
        let drivers = vec![
            mock("a", policy_caps(Some(SigAlg::Ed25519), true), accept_all),
            mock(
                "b",
                policy_caps(Some(SigAlg::Ed25519), true),
                rejects_everything,
            ),
        ];
        let result = Differential::new(drivers).run_case(&pool, &case);
        let kinds: Vec<&Kind> = result.findings.iter().map(|f| &f.kind).collect();
        assert_eq!(kinds, [&Kind::Split(Op::Parse), &Kind::Split(Op::Verify)]);
    }

    #[test]
    fn a_reject_of_a_case_without_a_critical_policy_extension_is_a_split_either_way() {
        let (pool, case) = conforming(false);
        for declares in [false, true] {
            let drivers = vec![
                mock("a", policy_caps(None, true), accept_all),
                mock("b", policy_caps(None, declares), rejects_everything),
            ];
            let result = Differential::new(drivers).run_case(&pool, &case);
            let kinds: Vec<&Kind> = result.findings.iter().map(|f| &f.kind).collect();
            assert_eq!(kinds, [&Kind::Split(Op::Parse)], "declares {declares}");
        }
    }

    #[test]
    fn a_target_without_the_feature_is_left_out_of_a_split_the_others_make() {
        let (pool, case) = conforming(true);
        let drivers = vec![
            mock("a", policy_caps(None, true), accept_all),
            mock("b", policy_caps(None, false), rejects_everything),
            mock("c", policy_caps(None, true), rejects_everything),
        ];
        let result = Differential::new(drivers).run_case(&pool, &case);
        let [finding] = result.findings.as_slice() else {
            panic!("{:?}", result.findings);
        };
        assert_eq!(finding.kind, Kind::Split(Op::Parse));
        assert_eq!(finding.partition(), [("a".into(), 0), ("c".into(), 1)]);
    }

    #[test]
    fn only_a_reject_is_excused_by_a_missing_policy_feature() {
        let (pool, case) = conforming(true);
        let drivers = vec![
            mock("a", policy_caps(None, true), accept_all),
            mock("b", policy_caps(None, false), |_| Outcome::Crash {
                detail: "boom".into(),
            }),
        ];
        let result = Differential::new(drivers).run_case(&pool, &case);
        let kinds: Vec<&Kind> = result.findings.iter().map(|f| &f.kind).collect();
        assert_eq!(kinds, [&Kind::Crash(Op::Parse)]);
    }

    #[test]
    fn agreement_is_no_finding() {
        let drivers = vec![
            mock("a", caps(None), |_| reject()),
            mock("b", caps(None), |_| reject()),
        ];
        assert!(run(drivers, Violations::Never).0.findings.is_empty());
    }

    #[test]
    fn a_mismatched_hash_is_verified_only_by_a_target_that_declares_both_algorithms() {
        use crate::pki::{Curve, Hash, SigScheme, SignedWith};
        let (pool, mut case) = setup(Violations::Never);
        case.signed_with = SignedWith {
            scheme: SigScheme::Ecdsa(Curve::P256, Hash::Sha384),
            bits: 0,
        };
        let with_both = {
            let mut c = caps(Some(SigAlg::EcdsaP256Sha256));
            c.sig_algs
                .insert((Op::Verify, SigAlg::EcdsaP384Sha384), None);
            c
        };
        let only_curve = mock("curve", caps(Some(SigAlg::EcdsaP256Sha256)), accept_all);
        let both = mock("both", with_both, accept_all);
        let seen = only_curve.seen.clone();
        let seen_both = both.seen.clone();
        let result = Differential::new(vec![only_curve, both]).run_case(&pool, &case);
        let Some(Observed::Skipped(missing)) = &result.targets[0].verify else {
            panic!("{:?}", result.targets[0].verify);
        };
        assert_eq!(missing.sig_alg, Some(SigAlg::EcdsaP384Sha384));
        assert!(seen.borrow().iter().all(|(op, _)| *op == Op::Parse));
        assert!(matches!(
            result.targets[1].verify,
            Some(Observed::Ran(Outcome::Returned(Verdict::Accept(
                Response::Verified
            ))))
        ));
        assert!(seen_both.borrow().iter().any(|(op, _)| *op == Op::Verify));
    }

    #[test]
    fn a_target_that_did_not_declare_the_algorithm_is_skipped_and_not_called() {
        let a = mock("a", caps(Some(SigAlg::Ed25519)), accept_all);
        let b = mock("b", caps(Some(SigAlg::EcdsaP256Sha256)), |r| match r {
            Request::Parse { .. } => accept(FieldView::default()),
            Request::Verify { .. } => reject(),
            Request::Path { .. } => unreachable!("no case has a path"),
        });
        let c = mock("c", caps(None), |_| verified());
        let (a_seen, b_seen, c_seen) = (a.seen.clone(), b.seen.clone(), c.seen.clone());
        let (result, _) = run(vec![a, b, c], Violations::Never);
        assert_eq!(a_seen.borrow().len(), 2);
        assert_eq!(b_seen.borrow().len(), 1);
        assert_eq!(c_seen.borrow().len(), 1);
        let Some(Observed::Skipped(missing)) = &result.targets[1].verify else {
            panic!("{:?}", result.targets[1]);
        };
        assert_eq!(missing.op, Op::Verify);
        assert_eq!(missing.sig_alg, Some(SigAlg::Ed25519));
        assert!(matches!(
            &result.targets[2].verify,
            Some(Observed::Skipped(_))
        ));
        assert!(
            result.findings.is_empty(),
            "a skipped target is not a rejection: {:?}",
            result.findings
        );
    }

    #[test]
    fn a_key_size_outside_the_declared_range_names_the_size() {
        let mut declared = caps(Some(SigAlg::RsaPkcs1Sha256));
        declared.sig_algs.insert(
            (Op::Verify, SigAlg::RsaPkcs1Sha256),
            Some(KeySizes {
                min_bits: 1024,
                max_bits: 2048,
            }),
        );
        let missing = missing(&declared, SigAlg::RsaPkcs1Sha256, 4096);
        assert_eq!(missing.sig_alg, None);
        assert_eq!(missing.key_bits, Some(4096));
    }

    #[test]
    fn the_verify_request_carries_the_issuers_spki_from_the_pool() {
        let a = mock("a", caps(Some(SigAlg::Ed25519)), accept_all);
        let seen = a.seen.clone();
        let (pool, case) = setup(Violations::Never);
        Differential::new(vec![a]).run_case(&pool, &case);
        let (kind, index) = case.issuer;
        let expected = encode(
            &pool
                .signer(kind, index)
                .expect("a key")
                .subject_public_key_info(),
            &EncodeLimits::default(),
        )
        .expect("encodes");
        assert_eq!(
            seen.borrow().as_slice(),
            [(Op::Parse, None), (Op::Verify, Some(expected))]
        );
    }

    #[test]
    fn a_case_of_another_pool_gets_no_verify_request() {
        let a = mock("a", caps(Some(SigAlg::Ed25519)), accept_all);
        let seen = a.seen.clone();
        let (_, case) = setup(Violations::Never);
        let result = Differential::new(vec![a]).run_case(&KeyPool::new(10), &case);
        assert_eq!(seen.borrow().len(), 1);
        assert_eq!(result.targets[0].verify, None);
    }

    #[test]
    fn a_verify_split_is_found_apart_from_a_parse_agreement() {
        let a = mock("a", caps(Some(SigAlg::Ed25519)), accept_all);
        let b = mock("b", caps(Some(SigAlg::Ed25519)), |r| match r {
            Request::Parse { .. } => accept(FieldView::default()),
            Request::Verify { .. } => reject(),
            Request::Path { .. } => unreachable!("no case has a path"),
        });
        let (result, _) = run(vec![a, b], Violations::Never);
        let kinds: Vec<&Kind> = result.findings.iter().map(|f| &f.kind).collect();
        assert_eq!(kinds, [&Kind::Split(Op::Verify)]);
    }

    #[test]
    fn crashes_and_violations_are_findings_of_their_own_and_no_split() {
        let a = mock("a", caps(None), |_| Outcome::Crash {
            detail: "boom".into(),
        });
        let b = mock("b", caps(None), |_| {
            Outcome::Violation(Violation::WrongResponseKind)
        });
        let c = mock("c", caps(None), |_| reject());
        let (result, _) = run(vec![a, b, c], Violations::Never);
        let kinds: Vec<Kind> = result.findings.iter().map(|f| f.kind.clone()).collect();
        assert_eq!(
            kinds,
            [
                Kind::Crash(Op::Parse),
                Kind::Violation(Op::Parse, Violation::WrongResponseKind.to_string())
            ]
        );
        assert_eq!(
            result.findings[0].targets[0].observed.describe(),
            "crash: boom"
        );
    }

    #[test]
    fn a_request_the_driver_did_not_run_is_counted_and_is_no_finding_and_no_split() {
        let a = mock("a", caps(None), |_| Outcome::NotRun {
            reason: "no worker".into(),
        });
        let b = mock("b", caps(None), |_| reject());
        let (result, _) = run(vec![a, b], Violations::Never);
        assert!(result.findings.is_empty(), "{:?}", result.findings);
        assert_eq!(result.targets[0].parse.describe(), "not run: no worker");
    }

    #[test]
    fn timeouts_and_resource_kills_are_findings_of_their_own_and_no_split() {
        let a = mock("a", caps(None), |_| Outcome::Timeout {
            deadline: std::time::Duration::from_millis(1500),
        });
        let b = mock("b", caps(None), |_| Outcome::Resource {
            detail: "SIGABRT".into(),
        });
        let c = mock("c", caps(None), |_| reject());
        let (result, _) = run(vec![a, b, c], Violations::Never);
        let kinds: Vec<Kind> = result.findings.iter().map(|f| f.kind.clone()).collect();
        assert_eq!(kinds, [Kind::Timeout(Op::Parse), Kind::Resource(Op::Parse)]);
        assert_eq!(
            result.findings[0].targets[0].observed.describe(),
            "timeout after 1.5s"
        );
        assert_eq!(
            result.findings[1].targets[0].observed.describe(),
            "resource: SIGABRT"
        );
    }

    #[test]
    fn a_field_that_two_accepting_targets_report_differently_is_a_finding() {
        let with_serial = |serial: &'static [u8]| {
            move |_: &Request<'_>| {
                accept(FieldView {
                    serial: Some(serial.to_vec()),
                    ..FieldView::default()
                })
            }
        };
        let a = mock("a", caps(None), with_serial(&[1]));
        let b = mock("b", caps(None), with_serial(&[1]));
        let c = mock("c", caps(None), with_serial(&[2]));
        let (result, _) = run(vec![a, b, c], Violations::Never);
        let [finding] = result.findings.as_slice() else {
            panic!("{:?}", result.findings);
        };
        assert_eq!(finding.kind, Kind::Field(Field::Serial));
        assert_eq!(finding.classes, [0, 0, 1]);
        assert_eq!(finding.targets[2].value.as_deref(), Some("02"));
    }

    #[test]
    fn a_field_only_one_target_reports_is_not_compared() {
        let a = mock("a", caps(None), |_| {
            accept(FieldView {
                serial: Some(vec![1]),
                ..FieldView::default()
            })
        });
        let b = mock("b", caps(None), |_| accept(FieldView::default()));
        assert!(run(vec![a, b], Violations::Never).0.findings.is_empty());
    }

    #[test]
    fn the_group_key_ignores_targets_that_took_no_part() {
        let pool = KeyPool::new(9);
        let profile = Rfc5280::new(KeyKind::Ed25519).with_violations(Violations::Entry(0));
        let split = |extra: bool| {
            let mut drivers = vec![
                mock("a", caps(None), |_| accept(FieldView::default())),
                mock("b", caps(None), |_| reject()),
            ];
            if extra {
                drivers.push(mock("c", caps(Some(SigAlg::Ed25519)), |_| reject()));
                drivers[2].handshake.capabilities.ops.remove(&Op::Parse);
            }
            Differential::new(drivers).run_profile(&profile, &pool, 0, 6)
        };
        let keys = |report: &Report| -> Vec<GroupKey> { report.groups.keys().cloned().collect() };
        let (small, large) = (split(false), split(true));
        assert!(!small.groups.is_empty());
        assert_eq!(keys(&small), keys(&large));
        let total: u64 = small.groups.values().map(|g| g.count).sum();
        assert_eq!(total + small.ungenerated, 6);
        assert_eq!(small.targets[0].parse.accept, 6 - small.ungenerated);
    }
}
