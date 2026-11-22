// SPDX-License-Identifier: Apache-2.0
//! The expected-divergence classifier of the path differential (design
//! 0007 decision F).
//!
//! Owns the classes that explain a path verdict that is not the case's
//! expectation ([`PathClass`], [`Explanation`]) and the models of the
//! targets' path builders that decide whether a class explains it: a
//! backtracking builder (webpki: keyUsage ignored, at most six
//! intermediates, search budgets) and the greedy builders of the OpenSSL
//! family (AWS-LC: trusted first, the first issuer valid at the time else
//! the last match, keyCertSign in the match; OpenSSL: the first valid at
//! the time else the latest notAfter, a key of the signature's type in the
//! match, X509_STRICT; BoringSSL: the first match, keyCertSign in the
//! match, policy constraints always applied). It must not contain request
//! building, target calls or report counting.
//!
//! The model of a target is chosen by its handshake name (the target's
//! identity: `rustls-webpki`, `aws-lc`, `openssl`, `boringssl`) and refined
//! by its declaration; a target of another name has no model and is
//! explained by its declared features and the case's labels alone, which
//! the explanation says ([`Explanation::FeatureOnly`]). Where a model
//! cannot tell the verdict (several matching anchors, a leaf that is an
//! anchor), the class is [`PathClass::ModelUndetermined`] with the reason. A class explains a verdict only
//! when the model predicts that verdict and the class is the reason it
//! differs from the expectation: a verdict the model does not predict is
//! unexplained even if the case's labels suggest a class.

use super::path_diff::expected_reachable;
use super::path_report::case_labels;
use crate::pki::{AkiMode, ChainContext, ChainGraph, EdgeDefect, KeyKind, PathCase};
use certfuzz_target::{Feature, Handshake, Reject, RejectClass};
use std::collections::BTreeSet;

/// Why a target's verdict on a path case may differ from the expectation
/// without a bug: a documented behaviour of its path builder.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PathClass {
    /// The target's model cannot tell its verdict, for the reason given:
    /// explained, but flagged (first among the classes, so that such
    /// groups follow the unexplained ones).
    ModelUndetermined(Undetermined),
    /// A builder that takes one issuer among the candidates of the same
    /// name and does not try the others missed the valid path
    /// (`pki.chain.ambiguous-issuer`; the target does not declare
    /// [`Feature::BacktrackingPathBuilder`]).
    GreedyBuilder,
    /// A builder that matches the authorityKeyIdentifier took the decoy it
    /// names, or found no issuer (`pki.chain.aki-names-decoy`; the target
    /// declares [`Feature::AkidIssuerMatching`]).
    AkidIssuerMatching,
    /// A target that does not check keyUsage
    /// ([`Feature::KeyUsageCheck`] undeclared) accepted a path through a CA
    /// without keyCertSign.
    KeyUsageIgnored,
    /// Every valid path has more intermediates than the target's fixed cap
    /// (webpki: six).
    DepthCap,
    /// The target's search ran out of a fatal budget (webpki's signature,
    /// path-building or name-constraint budget), as its reject says.
    Budget,
    /// OpenSSL's `X509_STRICT` profile checks: a CA certificate without
    /// keyUsage, a certificate below the anchor without an AKI key
    /// identifier, a CA without a subjectKeyIdentifier.
    X509Strict,
    /// The target validates the trust anchor's certificate too
    /// ([`Feature::ChecksAnchorValidity`],
    /// [`Feature::ChecksAnchorBasicConstraints`]), which path validation
    /// takes as input (RFC 5280 6.1.1).
    AnchorChecks,
    /// The target applies policy constraints without being asked for a
    /// policy check (BoringSSL, as its build string says), and a
    /// requireExplicitPolicy on the chain it builds takes effect with no
    /// policy common to the certificates below the anchor.
    PolicyConstraintsAlways,
    /// The leaf is a trust anchor: BoringSSL trusts it at once, AWS-LC and
    /// OpenSSL build and check above it first. Given only to a target
    /// without a model; the models say
    /// `ModelUndetermined(Undetermined::LeafIsAnchor)`.
    AnchorAsLeaf,
    /// The reachability search gave up, so the expectation is not known.
    SearchLimit,
}

/// Why a model cannot tell a target's verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Undetermined {
    /// Several trust anchors match a step and the picks disagree: the
    /// order of the library's trust store, not of the request, decides.
    SeveralAnchors,
    /// The leaf is an anchor, and the library builds and checks above it
    /// before it trusts it (AWS-LC, OpenSSL; findings P1).
    LeafIsAnchor,
}

/// Whether a divergence has an expected cause.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Explanation {
    /// No class explains it: a finding to look at.
    Unexplained,
    /// The target has no model (`TargetModel` knows targets by handshake
    /// name only), so these classes come from its declared features and
    /// the case's labels alone, not from a prediction of its verdict:
    /// flagged.
    FeatureOnly(Vec<PathClass>),
    /// These classes explain it, sorted, without repeats.
    Expected(Vec<PathClass>),
}

impl Explanation {
    fn of(classes: Vec<PathClass>) -> Self {
        Self::Expected(classes).normalized()
    }

    fn normalized(self) -> Self {
        let (feature_only, mut classes) = match self {
            Self::Unexplained => return self,
            Self::FeatureOnly(c) => (true, c),
            Self::Expected(c) => (false, c),
        };
        if classes.is_empty() {
            return Self::Unexplained;
        }
        classes.sort_unstable();
        classes.dedup();
        if feature_only {
            Self::FeatureOnly(classes)
        } else {
            Self::Expected(classes)
        }
    }

    /// Both explained, with the classes of both (feature-only if either
    /// is); else unexplained.
    pub(super) fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::Expected(mut a), Self::Expected(b)) => {
                a.extend(b);
                Self::Expected(a).normalized()
            }
            (
                Self::FeatureOnly(mut a) | Self::Expected(mut a),
                Self::FeatureOnly(b) | Self::Expected(b),
            ) => {
                a.extend(b);
                Self::FeatureOnly(a).normalized()
            }
            _ => Self::Unexplained,
        }
    }

    /// Explained, but not by a model's prediction: feature-only, or by a
    /// model that cannot tell ([`PathClass::ModelUndetermined`]).
    #[must_use]
    pub fn is_flagged(&self) -> bool {
        match self {
            Self::Unexplained => false,
            Self::FeatureOnly(_) => true,
            Self::Expected(classes) => classes
                .iter()
                .any(|c| matches!(c, PathClass::ModelUndetermined(_))),
        }
    }
}

/// The handshake name of the webpki adapter.
const WEBPKI: &str = "rustls-webpki";
/// webpki's `MAX_SUB_CA_COUNT`.
const WEBPKI_MAX_INTERMEDIATES: u8 = 6;
/// The starts of webpki's fatal budget errors, as its adapter reports them,
/// with the size of each budget (webpki's `Budget::default`).
const WEBPKI_BUDGETS: [(&str, u64); 3] = [
    ("MaximumSignatureChecksExceeded", 100),
    ("MaximumPathBuildCallsExceeded", 200_000),
    ("MaximumNameConstraintComparisonsExceeded", 250_000),
];

const AMBIGUOUS_ISSUER: &str = "pki.chain.ambiguous-issuer";
const AKI_NAMES_DECOY: &str = "pki.chain.aki-names-decoy";
const NO_KEY_CERT_SIGN: &str = "pki.chain.issuer-no-key-cert-sign";
const CA_NO_KEY_USAGE: &str = "pki.chain.ca-no-key-usage";
const AKI_MISSING: &str = "pki.aki.missing";
const SKI_MISSING_IN_CA: &str = "pki.ski.missing-in-ca";

/// How a greedy builder picks one issuer among the matching candidates of
/// a list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Selection {
    /// The first (BoringSSL).
    First,
    /// The first valid at the time, else the last (AWS-LC's find_issuer).
    TimeValidElseLast,
    /// The first valid at the time, else the one with the latest notAfter
    /// (OpenSSL's get0_best_issuer_sk).
    TimeValidElseLatest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Builder {
    /// Tries every candidate until a path is valid.
    Backtracking,
    /// Takes one candidate per step, trust anchors first; `None` when the
    /// target's selection rule is not modelled.
    Greedy(Option<Selection>),
}

/// What the classifier knows of one target's path builder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetModel {
    builder: Builder,
    key_usage: bool,
    akid: bool,
    anchor_validity: bool,
    anchor_basic_constraints: bool,
    strict: bool,
    policy_always: bool,
    depth_cap: Option<u8>,
    budgets: bool,
    key_cert_sign_in_match: bool,
    key_type_in_match: bool,
    trusts_leaf_anchor: bool,
    modelled: bool,
}

/// What a model says a target answers, and why that differs from the
/// expectation.
struct Prediction {
    /// Accept or reject; `None` when the model cannot tell (the order of
    /// the library's trust store decides).
    accept: Option<bool>,
    causes: Vec<PathClass>,
    /// For a reject, what the target's reject may be: one of these.
    reasons: Vec<Reason>,
}

/// A reject the model allows: its class and, if not empty, one of the
/// texts its detail holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Reason {
    class: RejectClass,
    texts: &'static [&'static str],
}

impl Reason {
    const fn class(class: RejectClass) -> Self {
        Self { class, texts: &[] }
    }

    fn allows(self, reject: &Reject) -> bool {
        reject.class == self.class
            && (self.texts.is_empty() || self.texts.iter().any(|t| reject.detail.contains(t)))
    }
}

/// OpenSSL's errors of the `X509_STRICT` checks the model knows
/// (`X509_verify_cert_error_string`), in the order check_extensions tests
/// them on one certificate (openssl 3.5.9 x509_vfy.c:648-700).
static STRICT_TEXTS: [&str; 4] = [
    "Path length given without key usage keyCertSign",
    "CA cert does not include key usage extension",
    "Missing Authority Key Identifier",
    "Missing Subject Key Identifier",
];

/// The reject classes a library gives for a rule a path breaks, as the
/// shims map its errors (`VERIFY_ERRORS` in adapters/c/common/ossl.c): a
/// CA without keyCertSign is not found as an issuer or is not a CA (Path),
/// or is refused for its keyUsage (Usage).
fn label_reasons(id: &str) -> Vec<Reason> {
    let classes: &[RejectClass] = match id {
        "pki.chain.bad-signature" => &[RejectClass::Signature],
        "pki.chain.expired" | "pki.chain.not-yet-valid" => &[RejectClass::Time],
        NO_KEY_CERT_SIGN => &[RejectClass::Path, RejectClass::Usage],
        "pki.chain.eku-missing-server-auth" => &[RejectClass::Usage],
        "pki.chain.leaf-peer-name-mismatch" => &[RejectClass::Name],
        _ => &[RejectClass::Path],
    };
    classes.iter().map(|&c| Reason::class(c)).collect()
}

impl TargetModel {
    /// The model of the target of `handshake`.
    #[must_use]
    pub fn of(handshake: &Handshake) -> Self {
        let caps = &handshake.capabilities;
        let name = handshake.name.as_str();
        let selection = match name {
            "boringssl" => Some(Selection::First),
            "aws-lc" => Some(Selection::TimeValidElseLast),
            "openssl" => Some(Selection::TimeValidElseLatest),
            _ => None,
        };
        Self {
            builder: if caps.has(Feature::BacktrackingPathBuilder) {
                Builder::Backtracking
            } else {
                Builder::Greedy(selection)
            },
            key_usage: caps.has(Feature::KeyUsageCheck),
            akid: caps.has(Feature::AkidIssuerMatching),
            anchor_validity: caps.has(Feature::ChecksAnchorValidity),
            anchor_basic_constraints: caps.has(Feature::ChecksAnchorBasicConstraints),
            strict: handshake.build.contains("X509_STRICT"),
            policy_always: handshake
                .build
                .contains("policy constraints always enforced"),
            depth_cap: (name == WEBPKI).then_some(WEBPKI_MAX_INTERMEDIATES),
            budgets: name == WEBPKI,
            key_cert_sign_in_match: matches!(name, "aws-lc" | "boringssl"),
            key_type_in_match: name == "openssl",
            trusts_leaf_anchor: name == "boringssl",
            modelled: name == WEBPKI || selection.is_some(),
        }
    }

    /// Whether the target has a model of its own (its handshake name is
    /// one the classifier knows); otherwise its divergences are explained
    /// from its features alone ([`Explanation::FeatureOnly`]).
    #[must_use]
    pub fn is_modelled(&self) -> bool {
        self.modelled
    }

    /// The explanation of a verdict that is not the expectation of
    /// `case`: an accept (`None`) or this reject. A reject is explained only
    /// if the model predicts one, and of a class (and, for X509_STRICT and
    /// policy constraints, a text) the model's reason for it gives: a
    /// reject for another reason is unexplained, not flagged.
    pub(super) fn explain_verdict(&self, case: &PathCase, reject: Option<&Reject>) -> Explanation {
        let accepted = reject.is_none();
        let detail = reject.map_or("", |r| r.detail.as_str());
        if expected_reachable(case).is_none() {
            return Explanation::of(vec![PathClass::SearchLimit]);
        }
        if !accepted && self.budgets {
            let work = webpki_work(case);
            let reached = WEBPKI_BUDGETS
                .iter()
                .zip([work.signatures, work.calls, work.comparisons])
                .any(|((name, budget), spent)| detail.starts_with(name) && spent >= *budget);
            if reached {
                return Explanation::of(vec![PathClass::Budget]);
            }
        }
        match self.predict(case) {
            Some(Prediction {
                accept: None,
                causes,
                ..
            }) => Explanation::of(causes),
            Some(Prediction {
                accept: Some(accept),
                causes,
                reasons,
            }) if accept == accepted => match reject {
                Some(reject) if !reasons.iter().any(|r| r.allows(reject)) => {
                    Explanation::Unexplained
                }
                _ => Explanation::of(causes),
            },
            Some(_) => Explanation::Unexplained,
            None => self.by_features(case, accepted),
        }
    }

    /// The explanation of an accepted chain that breaks the rules
    /// `breaks` (label ids) as a path of the case's graph.
    pub(super) fn explain_chain(&self, breaks: &[&str]) -> Explanation {
        if !self.key_usage && !breaks.is_empty() && breaks.iter().all(|&b| b == NO_KEY_CERT_SIGN) {
            Explanation::of(vec![PathClass::KeyUsageIgnored])
        } else {
            Explanation::Unexplained
        }
    }

    /// Whether the model says the target accepts `case`: `None` when it
    /// cannot tell (the expectation is not known, the target's selection
    /// is not modelled, or the order of a library's trust store decides).
    /// The budgets and policy constraints of a target are not modelled.
    #[must_use]
    pub fn predicts_accept(&self, case: &PathCase) -> Option<bool> {
        self.predict(case).and_then(|p| p.accept)
    }

    /// What the model says the target answers, or `None` for a greedy
    /// target whose selection is not modelled.
    fn predict(&self, case: &PathCase) -> Option<Prediction> {
        let expected = expected_reachable(case)?;
        match self.builder {
            Builder::Backtracking => Some(self.backtracking(case, expected)),
            Builder::Greedy(Some(selection)) => Some(self.greedy(case, expected, selection)),
            Builder::Greedy(None) => None,
        }
    }

    /// The reachability with keyUsage ignored (when the target does not
    /// check it) and the depth capped (when the target has a cap).
    fn backtracking(&self, case: &PathCase, expected: bool) -> Prediction {
        let blind = (!self.key_usage).then(|| {
            let mut graph = case.graph.clone();
            for edge in &mut graph.edges {
                edge.defects.retain(|d| *d != EdgeDefect::NoKeyCertSign);
            }
            graph
        });
        let capped = self.depth_cap.map(|cap| ChainContext {
            max_depth: Some(case.context.max_depth.map_or(cap, |d| d.min(cap))),
            ..case.context.clone()
        });
        let reach = |graph: &ChainGraph, context: &ChainContext| graph.reachable(context).is_ok();
        let accept = reach(
            blind.as_ref().unwrap_or(&case.graph),
            capped.as_ref().unwrap_or(&case.context),
        );
        let mut causes = Vec::new();
        if accept != expected {
            if let Some(blind) = &blind
                && reach(blind, &case.context) != expected
            {
                causes.push(PathClass::KeyUsageIgnored);
            }
            if let Some(capped) = &capped
                && reach(&case.graph, capped) != expected
            {
                causes.push(PathClass::DepthCap);
            }
            if causes.is_empty() {
                // Only both together change the answer.
                causes.extend(blind.map(|_| PathClass::KeyUsageIgnored));
                causes.extend(capped.map(|_| PathClass::DepthCap));
            }
        }
        // webpki reports the most specific error of all the branches it
        // tried and ranks its cap (MaximumPathDepthExceeded, Path) below
        // every rule, so a reject may be the error of a shorter branch:
        // any rule a branch within the cap breaks.
        let mut reasons = vec![Reason::class(RejectClass::Path)];
        if !accept {
            for id in webpki_work(case).rules {
                reasons.extend(label_reasons(id));
            }
        }
        Prediction {
            accept: Some(accept),
            causes,
            reasons,
        }
    }

    fn greedy(&self, case: &PathCase, expected: bool, selection: Selection) -> Prediction {
        let graph = &case.graph;
        let edge = |at: &u32| {
            usize::try_from(*at)
                .ok()
                .and_then(|at| graph.pool.get(at).copied())
        };
        let mut anchors: Vec<usize> = Vec::new();
        for anchor in case.anchors.iter().filter_map(edge) {
            if !anchors.contains(&anchor) {
                anchors.push(anchor);
            }
        }
        let untrusted: Vec<usize> = case.intermediates.iter().filter_map(edge).collect();
        let chains = if anchors.contains(&graph.leaf) {
            if !self.trusts_leaf_anchor {
                return Prediction {
                    accept: None,
                    causes: vec![PathClass::ModelUndetermined(Undetermined::LeafIsAnchor)],
                    reasons: Vec::new(),
                };
            }
            vec![(vec![graph.leaf], true)]
        } else {
            self.build(case, &anchors, untrusted, selection)
        };
        // The chains are those of the library: a constraint on another
        // certificate of the pool does not apply.
        let outcomes: Vec<(bool, Vec<PathClass>, Vec<Reason>)> = chains
            .iter()
            .map(|(chain, trusted)| self.evaluate(case, chain, *trusted))
            .collect();
        let accept = outcomes.first().is_some_and(|(ok, _, _)| *ok);
        if outcomes.iter().any(|(ok, _, _)| *ok != accept) {
            return Prediction {
                accept: None,
                causes: vec![PathClass::ModelUndetermined(Undetermined::SeveralAnchors)],
                reasons: Vec::new(),
            };
        }
        // The library names the first error it meets: any of the chain's.
        let reasons = outcomes
            .iter()
            .flat_map(|(_, _, reasons)| reasons.iter().copied())
            .collect();
        let causes = if accept == expected {
            Vec::new()
        } else {
            outcomes
                .into_iter()
                .next()
                .map(|(_, c, _)| c)
                .unwrap_or_default()
        };
        Prediction {
            accept: Some(accept),
            causes,
            reasons,
        }
    }

    /// The chains the builder makes from the leaf: one, or one per trust
    /// anchor it may take where several match (the order of a library's
    /// trust store is not the request's), each with whether it ends at an
    /// anchor.
    fn build(
        &self,
        case: &PathCase,
        anchors: &[usize],
        mut untrusted: Vec<usize>,
        selection: Selection,
    ) -> Vec<(Vec<usize>, bool)> {
        let graph = &case.graph;
        let time = case.context.time;
        let valid_now = |e: usize| {
            graph
                .edges
                .get(e)
                .is_some_and(|e| e.validity.0 <= time && time <= e.validity.1)
        };
        let mut chain = vec![graph.leaf];
        // A chain longer than every pool ends any loop the rules allow.
        while chain.len() <= graph.edges.len() + 1 {
            let Some(&current) = chain.last() else { break };
            let trusted: Vec<usize> = anchors
                .iter()
                .copied()
                .filter(|&a| self.issued(graph, current, a))
                .collect();
            if !trusted.is_empty() {
                let picks: Vec<usize> = match selection {
                    Selection::First => trusted,
                    Selection::TimeValidElseLast | Selection::TimeValidElseLatest => {
                        let now: Vec<usize> =
                            trusted.iter().copied().filter(|&a| valid_now(a)).collect();
                        if now.is_empty() { trusted } else { now }
                    }
                };
                return picks
                    .into_iter()
                    .map(|anchor| {
                        let mut ended = chain.clone();
                        ended.push(anchor);
                        (ended, true)
                    })
                    .collect();
            }
            if graph
                .edges
                .get(current)
                .is_some_and(|e| e.issuer == e.subject)
            {
                break;
            }
            let candidates: Vec<usize> = untrusted
                .iter()
                .copied()
                .filter(|&c| self.issued(graph, current, c) && !chain.contains(&c))
                .collect();
            let pick = match selection {
                Selection::First => candidates.first().copied(),
                Selection::TimeValidElseLast => candidates
                    .iter()
                    .copied()
                    .find(|&c| valid_now(c))
                    .or(candidates.last().copied()),
                Selection::TimeValidElseLatest => candidates
                    .iter()
                    .copied()
                    .find(|&c| valid_now(c))
                    .or_else(|| {
                        candidates.iter().copied().reduce(|best, c| {
                            let after =
                                |e: usize| graph.edges.get(e).map_or(i64::MIN, |e| e.validity.1);
                            if after(c) > after(best) { c } else { best }
                        })
                    }),
            };
            let Some(pick) = pick else { break };
            chain.push(pick);
            if let Some(at) = untrusted.iter().position(|&u| u == pick) {
                untrusted.remove(at);
            }
        }
        vec![(chain, false)]
    }

    /// Whether the builder takes the certificate of `candidate` as a
    /// possible issuer of the one of `child`: the name, and as the library
    /// matches them the authorityKeyIdentifier, keyCertSign and the key
    /// type of the signature.
    fn issued(&self, graph: &ChainGraph, child: usize, candidate: usize) -> bool {
        let (Some(child), Some(parent)) = (graph.edges.get(child), graph.edges.get(candidate))
        else {
            return false;
        };
        let key = |entity: usize| graph.entities.get(entity).map(|e| e.key);
        if parent.parts.tbs.subject != child.parts.tbs.issuer {
            return false;
        }
        // X509_check_akid compares the AKI's keyIdentifier only with a
        // candidate that has a subjectKeyIdentifier.
        let named = !parent.has_subject_key_identifier()
            || match child.aki {
                AkiMode::Match => key(parent.subject) == key(child.issuer),
                AkiMode::Absent => true,
                AkiMode::Wrong(decoy) => key(parent.subject) == key(decoy),
            };
        if self.akid && !named {
            return false;
        }
        if self.key_cert_sign_in_match && parent.defects.contains(&EdgeDefect::NoKeyCertSign) {
            return false;
        }
        if self.key_type_in_match
            && key(parent.subject).map(|k| key_type(k.0))
                != key(child.issuer).map(|k| key_type(k.0))
        {
            return false;
        }
        true
    }

    /// Whether the target accepts `chain` (edges), and, if it does not,
    /// the classes of why a valid path may still exist.
    fn evaluate(
        &self,
        case: &PathCase,
        chain: &[usize],
        trusted: bool,
    ) -> (bool, Vec<PathClass>, Vec<Reason>) {
        let mut causes = Vec::new();
        let mut reasons = Vec::new();
        // No anchor reached: the library finds no issuer.
        let breaks = if trusted {
            case.graph.check_path(chain, &case.context).err()
        } else {
            reasons.push(Reason::class(RejectClass::Path));
            Some(Vec::new())
        };
        let valid = breaks.is_none();
        if let Some(breaks) = breaks {
            causes.push(self.wrong_issuer(case, chain));
            reasons.extend(breaks.iter().flat_map(|l| label_reasons(l.id)));
        }
        let anchor_bad = trusted
            && chain
                .last()
                .is_some_and(|&anchor| self.anchor_rejected(case, anchor));
        if anchor_bad {
            causes.push(PathClass::AnchorChecks);
            if let Some(&anchor) = chain.last() {
                reasons.extend(
                    case.graph
                        .edge_blocks(anchor, &case.context)
                        .iter()
                        .flat_map(|l| label_reasons(l.id)),
                );
            }
        }
        if trusted && self.strict {
            reasons.extend(strict_texts(case, chain).into_iter().map(|texts| Reason {
                class: RejectClass::Policy,
                texts,
            }));
        }
        let strict_bad = trusted && self.strict && strict_rejected(case, chain);
        if strict_bad {
            causes.push(PathClass::X509Strict);
        }
        // With a Policy item check_path has applied the user's explicit
        // policy; a library that applies policy constraints unasked also
        // fails a chain whose own requireExplicitPolicy takes effect.
        let policy_bad = trusted
            && self.policy_always
            && case.context.policy.is_none()
            && explicit_policy_unmet(&case.graph, chain);
        if policy_bad {
            causes.push(PathClass::PolicyConstraintsAlways);
            reasons.push(Reason {
                class: RejectClass::Path,
                texts: &["explicit policy"],
            });
        }
        (
            valid && !anchor_bad && !strict_bad && !policy_bad,
            causes,
            reasons,
        )
    }

    /// Why a greedy chain is not a valid path: an authorityKeyIdentifier
    /// that named a decoy, which the builder followed or found nothing
    /// for, else a greedy choice among namesakes.
    fn wrong_issuer(&self, case: &PathCase, chain: &[usize]) -> PathClass {
        let graph = &case.graph;
        let followed_decoy = chain.iter().enumerate().any(|(at, &e)| {
            let Some(AkiMode::Wrong(decoy)) = graph.edges.get(e).map(|e| e.aki) else {
                return false;
            };
            match chain.get(at + 1) {
                Some(&next) => graph.edges.get(next).is_some_and(|n| n.subject == decoy),
                None => true,
            }
        });
        if self.akid && followed_decoy {
            PathClass::AkidIssuerMatching
        } else {
            PathClass::GreedyBuilder
        }
    }

    /// Whether the target refuses the anchor `anchor` (an edge) itself:
    /// its time, basicConstraints or keyCertSign, as far as it declares
    /// checking them.
    fn anchor_rejected(&self, case: &PathCase, anchor: usize) -> bool {
        case.graph
            .edge_blocks(anchor, &case.context)
            .iter()
            .any(|label| match label.id {
                "pki.chain.expired" | "pki.chain.not-yet-valid" => self.anchor_validity,
                "pki.chain.issuer-not-ca" | "pki.chain.issuer-no-basic-constraints" => {
                    self.anchor_basic_constraints
                }
                NO_KEY_CERT_SIGN => self.anchor_basic_constraints && self.key_usage,
                _ => false,
            })
    }

    /// The explanation of a target without a model: the classes its
    /// declaration and the case's labels allow.
    fn by_features(&self, case: &PathCase, accepted: bool) -> Explanation {
        let labels = case_labels(case);
        let mut classes = Vec::new();
        if accepted {
            let only_key_usage = matches!(
                &case.expected,
                crate::pki::Expectation::Unreachable(blocks)
                    if !blocks.is_empty() && blocks.iter().all(|l| l.id == NO_KEY_CERT_SIGN)
            );
            if !self.key_usage && only_key_usage {
                classes.push(PathClass::KeyUsageIgnored);
            }
        } else {
            if matches!(self.builder, Builder::Greedy(_)) && labels.contains(&AMBIGUOUS_ISSUER) {
                classes.push(PathClass::GreedyBuilder);
            }
            if self.akid && labels.contains(&AKI_NAMES_DECOY) {
                classes.push(PathClass::AkidIssuerMatching);
            }
            if case
                .graph
                .anchors
                .iter()
                .any(|a| self.anchor_rejected(case, a.edge()))
            {
                classes.push(PathClass::AnchorChecks);
            }
            let every: Vec<usize> = (0..case.graph.edges.len()).collect();
            if self.strict && strict_rejected(case, &every) {
                classes.push(PathClass::X509Strict);
            }
            if case.graph.is_anchor(case.graph.leaf) {
                classes.push(PathClass::AnchorAsLeaf);
            }
        }
        Explanation::FeatureOnly(classes).normalized()
    }
}

/// An upper bound of what webpki's path search spends on `case`: every
/// path of name matches from the leaf (no certificate's entity twice, at
/// most six intermediates) is tried to the end, where webpki stops at the
/// first valid one and at the first certificate that fails on its own.
/// At each certificate it tries the anchors of the issuer's name, checking
/// the signature of every certificate of the path (and comparing each
/// leaf name with each name-constrained certificate of it), then recurses
/// into the intermediates of that name.
#[derive(Default)]
struct WebpkiWork {
    signatures: u64,
    calls: u64,
    comparisons: u64,
    /// The ids of the rules the branches it tries break (keyUsage left
    /// out, which webpki does not check): the errors it may report, since
    /// it reports the most specific error of all its branches.
    rules: BTreeSet<&'static str>,
}

/// [`WebpkiWork`] of `case`, counted up to the largest budget.
fn webpki_work(case: &PathCase) -> WebpkiWork {
    let graph = &case.graph;
    let edges = |list: &[u32]| -> Vec<usize> {
        list.iter()
            .filter_map(|&at| {
                usize::try_from(at)
                    .ok()
                    .and_then(|at| graph.pool.get(at).copied())
            })
            .collect()
    };
    let (anchors, intermediates) = (edges(&case.anchors), edges(&case.intermediates));
    let names = u64::try_from(graph.leaf_names.len()).unwrap_or(u64::MAX);
    let mut work = WebpkiWork::default();
    let mut path = vec![graph.leaf];
    let walk = Walk {
        graph,
        context: &case.context,
        anchors: &anchors,
        intermediates: &intermediates,
        names,
    };
    work.note(graph.edge_blocks(graph.leaf, &case.context));
    walk.from(&mut path, &mut work);
    work
}

impl WebpkiWork {
    fn note(&mut self, labels: Vec<crate::asn1::Label>) {
        self.rules.extend(
            labels
                .iter()
                .map(|l| l.id)
                .filter(|&id| id != NO_KEY_CERT_SIGN),
        );
    }
}

/// What webpki's search walks over.
struct Walk<'a> {
    graph: &'a ChainGraph,
    context: &'a ChainContext,
    anchors: &'a [usize],
    intermediates: &'a [usize],
    names: u64,
}

impl Walk<'_> {
    fn from(&self, path: &mut Vec<usize>, work: &mut WebpkiWork) {
        let (graph, anchors, intermediates, names) =
            (self.graph, self.anchors, self.intermediates, self.names);
        const LIMIT: u64 = 250_000;
        if work.calls >= LIMIT {
            return;
        }
        work.calls += 1;
        let Some(head) = path.last().and_then(|&e| graph.edges.get(e)) else {
            return;
        };
        let issuer = &head.parts.tbs.issuer;
        let length = u64::try_from(path.len()).unwrap_or(u64::MAX);
        let constrained = u64::try_from(
            path.iter()
                .filter(|&&e| {
                    graph
                        .edges
                        .get(e)
                        .is_some_and(|e| e.defects.contains(&EdgeDefect::NameConstraintsExclude))
                })
                .count(),
        )
        .unwrap_or(u64::MAX);
        for &anchor in anchors {
            if graph
                .edges
                .get(anchor)
                .is_some_and(|a| &a.parts.tbs.subject == issuer)
            {
                work.signatures = work.signatures.saturating_add(length);
                work.comparisons = work
                    .comparisons
                    .saturating_add(constrained.saturating_mul(names));
                path.push(anchor);
                if let Err(labels) = graph.check_path(path, self.context) {
                    work.note(labels);
                }
                path.pop();
            }
        }
        // The leaf and at most six intermediates.
        if path.len() > usize::from(WEBPKI_MAX_INTERMEDIATES) {
            return;
        }
        for &next in intermediates {
            let Some(candidate) = graph.edges.get(next) else {
                continue;
            };
            let looped = path.iter().any(|&e| {
                graph
                    .edges
                    .get(e)
                    .is_some_and(|e| e.subject == candidate.subject)
            });
            if &candidate.parts.tbs.subject == issuer && !looped {
                work.note(graph.edge_blocks(next, self.context));
                path.push(next);
                self.from(path, work);
                path.pop();
            }
        }
    }
}

/// Whether a requireExplicitPolicy of a certificate of `chain` (edges,
/// anchor last) takes effect within it while no policy is asserted by
/// every certificate below the anchor, so that the path fails with
/// explicit_policy 0 and an empty valid_policy_tree (RFC 5280 6.1.4 (h),
/// (i), 6.1.5 (a), (g)). A requireExplicitPolicy of SkipCerts n takes
/// effect when at least n certificates follow it towards the leaf
/// (self-issued certificates, which do not count, are not modelled).
/// anyPolicy matches every policy; no certificate maps policies.
fn explicit_policy_unmet(graph: &ChainGraph, chain: &[usize]) -> bool {
    let below_anchor = &chain[..chain.len().saturating_sub(1)];
    let required = below_anchor.iter().enumerate().any(|(below, &edge)| {
        graph
            .edges
            .get(edge)
            .and_then(crate::pki::Edge::require_explicit_policy)
            .is_some_and(|skip| u64::try_from(below).is_ok_and(|below| skip <= below))
    });
    if !required {
        return false;
    }
    let mut valid: Option<Vec<&Vec<u8>>> = None;
    for edge in below_anchor.iter().filter_map(|&e| graph.edges.get(e)) {
        if edge.policies.iter().any(|p| p.as_slice() == ANY_POLICY) {
            continue;
        }
        valid = Some(match valid {
            None => edge.policies.iter().collect(),
            Some(valid) => valid
                .into_iter()
                .filter(|p| edge.policies.contains(p))
                .collect(),
        });
    }
    valid.is_some_and(|v| v.is_empty())
}

/// The contents octets of anyPolicy (2.5.29.32.0).
const ANY_POLICY: &[u8] = &[0x55, 0x1d, 0x20, 0x00];

/// Whether OpenSSL's `X509_STRICT` checks refuse a certificate of `chain`
/// (edges, anchor last): a CA without keyUsage anywhere, a missing AKI key
/// identifier below the last, a CA without a subjectKeyIdentifier.
/// The texts OpenSSL's `X509_STRICT` checks can refuse a certificate of
/// `chain` (edges, anchor last) with, each a one-text slice of
/// [`STRICT_TEXTS`]. A CA with a pathLenConstraint and no keyCertSign
/// (none in its keyUsage, or no keyUsage at all, where OpenSSL leaves
/// `ex_kusage` 0) is refused for that first, so its missing keyUsage is not
/// the text. A CA whose keyUsage lacks keyCertSign is refused by check_ca
/// (invalid CA, Path, which check_path's rules give) before the strict
/// checks; the pathLen text is allowed for it too.
fn strict_texts(case: &PathCase, chain: &[usize]) -> Vec<&'static [&'static str]> {
    let mut texts = Vec::new();
    if chain.len() < 2 {
        return texts;
    }
    for (at, &edge) in chain.iter().enumerate() {
        let (Some(certificate), Some(labels)) = (
            case.graph.edges.get(edge),
            case.graph
                .pool
                .iter()
                .position(|&e| e == edge)
                .and_then(|at| case.labels.get(at)),
        ) else {
            continue;
        };
        let has = |id: &str| labels.iter().any(|l| l.id == id);
        let no_key_usage = has(CA_NO_KEY_USAGE);
        let no_cert_sign = no_key_usage || certificate.defects.contains(&EdgeDefect::NoKeyCertSign);
        if certificate.path_len.is_some() && no_cert_sign {
            texts.push(&STRICT_TEXTS[0..1]);
        } else if no_key_usage {
            texts.push(&STRICT_TEXTS[1..2]);
        }
        if has(AKI_MISSING) && at + 1 < chain.len() {
            texts.push(&STRICT_TEXTS[2..3]);
        }
        if has(SKI_MISSING_IN_CA) {
            texts.push(&STRICT_TEXTS[3..4]);
        }
    }
    texts.dedup();
    texts
}

fn strict_rejected(case: &PathCase, chain: &[usize]) -> bool {
    if chain.len() < 2 {
        return false;
    }
    let labels = |edge: usize| {
        case.graph
            .pool
            .iter()
            .position(|&e| e == edge)
            .and_then(|at| case.labels.get(at))
    };
    chain.iter().enumerate().any(|(at, &edge)| {
        labels(edge).is_some_and(|labels| {
            labels.iter().any(|l| {
                l.id == CA_NO_KEY_USAGE
                    || l.id == SKI_MISSING_IN_CA
                    || (l.id == AKI_MISSING && at + 1 < chain.len())
            })
        })
    })
}

/// The key type OpenSSL compares with the one of a signature's algorithm
/// (an `EVP_PKEY` type): every ECDSA curve is one, every RSA modulus and
/// exponent one, each ML-DSA parameter set its own.
fn key_type(kind: KeyKind) -> KeyKind {
    match kind {
        #[cfg(feature = "ed25519")]
        KeyKind::Ed25519 => KeyKind::Ed25519,
        #[cfg(feature = "ec")]
        KeyKind::Ecdsa(_) => KeyKind::Ecdsa(crate::pki::Curve::P256),
        #[cfg(feature = "rsa")]
        KeyKind::Rsa(_) => KeyKind::Rsa(2048),
        #[cfg(feature = "weak-crypto")]
        KeyKind::RsaExponent3(_) => KeyKind::Rsa(2048),
        #[cfg(feature = "ml-dsa")]
        KeyKind::MlDsa(level) => KeyKind::MlDsa(level),
        #[cfg(feature = "dsa")]
        KeyKind::Dsa => KeyKind::Dsa,
    }
}

#[cfg(all(test, feature = "ed25519"))]
mod tests {
    use super::*;
    use crate::engine::{Budget, TestCase};
    use crate::pki::{Anchor, ChainProfile, Expectation, KeyPool, SEARCH_LIMIT};
    use certfuzz_target::{CONTRACT_VERSION, Capabilities, Op};

    fn handshake(name: &str, build: &str, features: &[Feature]) -> Handshake {
        let mut capabilities = Capabilities::default();
        capabilities.ops.insert(Op::Path);
        capabilities.features.extend(features.iter().copied());
        Handshake {
            contract_version: CONTRACT_VERSION,
            name: name.to_owned(),
            version: "1".to_owned(),
            build: build.to_owned(),
            capabilities,
        }
    }

    /// The path features of the OpenSSL-family shims (adapters/c), less
    /// those that gate.
    const OSSL: &[Feature] = &[
        Feature::KeyUsageCheck,
        Feature::ChecksAnchorValidity,
        Feature::ChecksAnchorBasicConstraints,
        Feature::AnchorOfferedAsIntermediate,
        Feature::CaCertAsAnchor,
        Feature::ReportsChain,
        Feature::AkidIssuerMatching,
    ];

    fn webpki() -> TargetModel {
        TargetModel::of(&handshake(
            WEBPKI,
            "",
            &[
                Feature::AnchorOfferedAsIntermediate,
                Feature::CaCertAsAnchor,
                Feature::BacktrackingPathBuilder,
                Feature::ReportsChain,
            ],
        ))
    }

    fn aws_lc() -> TargetModel {
        TargetModel::of(&handshake("aws-lc", "PARTIAL_CHAIN", OSSL))
    }

    fn openssl() -> TargetModel {
        TargetModel::of(&handshake("openssl", "PARTIAL_CHAIN X509_STRICT", OSSL))
    }

    fn boringssl() -> TargetModel {
        TargetModel::of(&handshake(
            "boringssl",
            "PARTIAL_CHAIN; policy constraints always enforced",
            OSSL,
        ))
    }

    /// A reject of `class` with `detail`.
    fn rejected(class: RejectClass, detail: &str) -> Reject {
        Reject {
            class,
            detail: detail.to_owned(),
        }
    }

    /// A reject of the first reason `model` gives for rejecting `case`
    /// (Path for one it does not reject).
    fn predicted(model: &TargetModel, case: &PathCase) -> Reject {
        let reason = model
            .predict(case)
            .and_then(|p| p.reasons.first().copied())
            .unwrap_or(Reason::class(RejectClass::Path));
        rejected(reason.class, reason.texts.first().copied().unwrap_or("x"))
    }

    fn expected(classes: &[PathClass]) -> Explanation {
        Explanation::Expected(classes.to_vec())
    }

    fn labelled(case: &PathCase, id: &str) -> bool {
        case_labels(case).contains(&id)
    }

    /// The first case of the profile (Ed25519 keys) with these limits that
    /// `keep` keeps.
    fn find(depth: u8, defects: u8, extras: u8, keep: impl Fn(&PathCase) -> bool) -> PathCase {
        let pool = KeyPool::new(41);
        let profile = ChainProfile::new(vec![KeyKind::Ed25519])
            .expect("kinds")
            .with_depth_max(depth)
            .with_defects_max(defects)
            .with_extras_max(extras);
        (0..4000)
            .map(|seed| {
                profile
                    .generate(&mut TestCase::random(seed, Budget::default()), &pool)
                    .expect("generates")
            })
            .find(|case| keep(case))
            .expect("a case")
    }

    fn reachable(case: &PathCase) -> bool {
        matches!(case.expected, Expectation::Reachable(_))
    }

    #[test]
    fn a_greedy_choice_among_namesakes_is_explained_for_a_greedy_builder_only() {
        let case = find(4, 0, 2, |c| {
            reachable(c)
                && labelled(c, AMBIGUOUS_ISSUER)
                && !labelled(c, AKI_NAMES_DECOY)
                && boringssl().predicts_accept(c) == Some(false)
        });
        let greedy = expected(&[PathClass::GreedyBuilder]);
        assert_eq!(
            boringssl().explain_verdict(&case, Some(&predicted(&boringssl(), &case))),
            greedy
        );
        assert_eq!(webpki().predicts_accept(&case), Some(true));
        assert_eq!(
            webpki().explain_verdict(&case, Some(&predicted(&webpki(), &case))),
            Explanation::Unexplained
        );
        // A target without a model is explained by its declaration and the
        // case's labels.
        let other = TargetModel::of(&handshake("other", "", &[]));
        assert!(!other.is_modelled());
        for model in [webpki(), aws_lc(), openssl(), boringssl()] {
            assert!(model.is_modelled());
        }
        assert_eq!(other.predicts_accept(&case), None);
        assert_eq!(
            other.explain_verdict(&case, Some(&predicted(&other, &case))),
            Explanation::FeatureOnly(vec![PathClass::GreedyBuilder])
        );
        assert!(
            other
                .explain_verdict(&case, Some(&predicted(&other, &case)))
                .is_flagged()
        );
        assert!(!greedy.is_flagged());
        let plain = find(2, 0, 0, reachable);
        assert_eq!(
            other.explain_verdict(&plain, Some(&predicted(&other, &plain))),
            Explanation::Unexplained
        );
    }

    #[test]
    fn an_aki_naming_a_decoy_is_explained_for_an_akid_matching_builder() {
        let case = find(4, 0, 2, |c| {
            reachable(c)
                && labelled(c, AKI_NAMES_DECOY)
                && !labelled(c, AMBIGUOUS_ISSUER)
                && aws_lc().predicts_accept(c) == Some(false)
        });
        assert_eq!(
            aws_lc().explain_verdict(&case, Some(&predicted(&aws_lc(), &case))),
            expected(&[PathClass::AkidIssuerMatching])
        );
        assert_eq!(
            webpki().explain_verdict(&case, Some(&predicted(&webpki(), &case))),
            Explanation::Unexplained
        );
    }

    /// An AKI key identifier that names another key rules out an issuer
    /// that has a subjectKeyIdentifier, not one without (X509_check_akid
    /// skips the comparison).
    #[test]
    fn an_issuer_without_a_subject_key_identifier_matches_any_aki_key_identifier() {
        let mut case = find(
            2,
            0,
            0,
            |c| matches!(&c.expected, Expectation::Reachable(p) if p.len() == 3),
        );
        let graph = &mut case.graph;
        let root = graph.anchors[0].edge();
        let leaf = graph.leaf;
        graph.edges[leaf].aki = AkiMode::Wrong(graph.edges[root].subject);
        for model in [aws_lc(), openssl(), boringssl()] {
            assert_eq!(model.predicts_accept(&case), Some(false));
        }
        let ca = (0..case.graph.edges.len())
            .find(|&e| e != root && e != leaf)
            .expect("the CA");
        case.graph.edges[ca].parts.tbs.extensions.retain(|e| {
            let ski = crate::asn1::oid(crate::pki::oid::SUBJECT_KEY_IDENTIFIER);
            !matches!(&e.body, crate::asn1::Body::Constructed(parts)
                    if parts.first().is_some_and(|id| id.body == ski.body))
        });
        assert!(!case.graph.edges[ca].has_subject_key_identifier());
        for model in [aws_lc(), openssl(), boringssl()] {
            assert_eq!(model.predicts_accept(&case), Some(true));
        }
    }

    /// A reject is explained only for a reason the model gives: the class
    /// of a rule the greedy chain breaks, OpenSSL's strict texts, a path
    /// rule for webpki's cap.
    #[test]
    fn a_reject_for_another_reason_than_the_models_is_unexplained() {
        let greedy = find(4, 0, 2, |c| {
            reachable(c)
                && labelled(c, AMBIGUOUS_ISSUER)
                && !labelled(c, AKI_NAMES_DECOY)
                && boringssl().predicts_accept(c) == Some(false)
        });
        let name = rejected(RejectClass::Name, "hostname mismatch");
        assert_eq!(
            boringssl().explain_verdict(&greedy, Some(&name)),
            Explanation::Unexplained
        );
        let strict = find(4, 1, 0, |c| reachable(c) && labelled(c, CA_NO_KEY_USAGE));
        assert_eq!(
            openssl().explain_verdict(&strict, Some(&rejected(RejectClass::Policy, "x"))),
            Explanation::Unexplained
        );
        let text = rejected(
            RejectClass::Policy,
            "CA cert does not include key usage extension",
        );
        assert_eq!(
            openssl().explain_verdict(&strict, Some(&text)),
            expected(&[PathClass::X509Strict])
        );
        let deep = find(
            8,
            0,
            0,
            |c| matches!(&c.expected, Expectation::Reachable(p) if p.len() > 8),
        );
        assert_eq!(
            webpki().explain_verdict(&deep, Some(&rejected(RejectClass::Time, "CertExpired"))),
            Explanation::Unexplained
        );
    }

    /// Cases of the M6.10 smoke run (pool seed 15000000, c8-ec) where
    /// webpki rejected a chain over its cap with the error of a shorter
    /// branch, which it ranks above the cap: each such error is a rule a
    /// branch within the cap breaks, so the depth cap explains it, and an
    /// error no branch produces does not.
    #[cfg(feature = "ec")]
    #[test]
    fn a_shorter_branchs_error_is_a_reason_of_the_depth_cap() {
        use crate::engine::{Choice, Tail};
        let profile = ChainProfile::from_config(
            "chain;depth-max=8;defects-max=3;extras-max=4;kinds=ecdsa-p256,ecdsa-p384,ecdsa-p521",
        )
        .expect("a profile");
        let pool = KeyPool::new(15_000_000);
        let cases = [
            (
                "i2,b1,i1,b1,i2,b1,i0,b1,i2,b1,i1,b1,i0,b1,i1,b0,i0,b1,i5,i16,i30,b1,i4,i14,i40,b1,i3,\
                 i15,i25,b1,i5,i16,i53,i2027,i7,i7,i19,i26,i35,b1,b1,i5,i44,b1,i2,i17,b1,i11,i11,i110,\
                 i4,i1,i8,i2,i1,i2,i4,i0,i5,i2,i3,i2,i4,i1,i1,i0",
                RejectClass::Path,
                "PathLenConstraintViolated",
            ),
            (
                "i2,b1,i0,b1,i0,b1,i0,b1,i2,b1,i1,b1,i1,b1,i1,b1,i2,i2,b1,i5,i1,i39,b1,i3,i17,i53,b1,i2,\
                 i61,i6,b1,i5,i28,i31,i2019,i9,i10,i19,i51,i16,b1,b1,i0,i62,b0,i260,i2,i1,i4,i0,i11,\
                 i12,i3,i2,i0,i8,i6,i2,i0,i4,i2,i0,i0",
                RejectClass::Time,
                "CertExpired",
            ),
            (
                "i0,b1,i2,b1,i1,b1,i2,b1,i1,b1,i2,b1,i0,b1,i0,b1,i1,i1,b1,i5,i8,i62,b1,i3,i20,i27,b1,\
                 i4,i42,i47,b1,i1,i49,i6,i2032,i11,i17,i20,i14,i49,b0,b0,i226,i0,i6,i0,i6,i8,i10,i6,\
                 i3,i5,i4,i2,i2,i5,i3,i1,i2,i0",
                RejectClass::Signature,
                "InvalidSignatureForPublicKey",
            ),
        ];
        for (choices, class, detail) in cases {
            let choices: Vec<Choice> = choices
                .split(',')
                .map(|c| match c.split_at(1) {
                    ("b", v) => Choice::Boolean(v == "1"),
                    (_, v) => Choice::Integer(v.parse().expect("an integer")),
                })
                .collect();
            let mut tc = TestCase::replay(choices, Tail::Simplest, Budget::default());
            let case = profile.generate(&mut tc, &pool).expect("replays");
            assert_eq!(webpki().predicts_accept(&case), Some(false), "{detail}");
            assert_eq!(
                webpki().explain_verdict(&case, Some(&rejected(class, detail))),
                expected(&[PathClass::DepthCap]),
                "{detail}"
            );
            assert_eq!(
                webpki().explain_verdict(&case, Some(&rejected(RejectClass::Name, "x"))),
                Explanation::Unexplained,
                "{detail}"
            );
        }
    }

    /// A case of the M6.10 smoke rerun (c4-ed-1, pool seed 3000000): the
    /// greedy chain passes a bridge CA with pathLenConstraint 0 and no
    /// keyUsage; OpenSSL refuses it with the pathLen text (it leaves
    /// ex_kusage 0 without the extension and tests the pathLen first), not
    /// with the missing-keyUsage one.
    #[test]
    fn a_ca_with_a_path_length_and_no_key_usage_is_refused_for_the_path_length() {
        use crate::engine::{Choice, Tail};
        let profile =
            ChainProfile::from_config("chain;depth-max=4;defects-max=2;extras-max=2;kinds=ed25519")
                .expect("a profile");
        let choices: Vec<Choice> = "i0,b1,i0,b1,i0,b1,i0,b1,i0,i0,b1,i6,i54,i9,b1,i2,i50,i11,\
                                    i2015,i6,i27,i7,i1,i3,b0,b1,i11,i46,b1,i5,i18,i338,i3,i4,i8,i2,\
                                    i1,i0,i7,i3,i4,i4,i0,i0,i0"
            .split(',')
            .map(|c| match c.split_at(1) {
                ("b", v) => Choice::Boolean(v == "1"),
                (_, v) => Choice::Integer(v.parse().expect("an integer")),
            })
            .collect();
        let mut tc = TestCase::replay(choices, Tail::Simplest, Budget::default());
        let case = profile
            .generate(&mut tc, &KeyPool::new(3_000_000))
            .expect("replays");
        assert!(labelled(&case, CA_NO_KEY_USAGE));
        assert!(labelled(
            &case,
            "pki.basic-constraints.pathlen-without-key-cert-sign"
        ));
        assert_eq!(openssl().predicts_accept(&case), Some(false));
        let path_len = rejected(
            RejectClass::Policy,
            "Path length given without key usage keyCertSign",
        );
        let explanation = openssl().explain_verdict(&case, Some(&path_len));
        assert!(
            matches!(&explanation, Explanation::Expected(c) if c.contains(&PathClass::X509Strict)),
            "{explanation:?}"
        );
        let key_usage = rejected(
            RejectClass::Policy,
            "CA cert does not include key usage extension",
        );
        assert_eq!(
            openssl().explain_verdict(&case, Some(&key_usage)),
            Explanation::Unexplained
        );
    }

    /// OpenSSL's X509_STRICT refuses a pathLenConstraint without
    /// keyCertSign (class Policy) before check_ca refuses the CA: a reason
    /// of a chain through such a CA.
    #[test]
    fn a_path_length_without_key_cert_sign_is_an_openssl_strict_reason() {
        let mut case = find(
            2,
            0,
            0,
            |c| matches!(&c.expected, Expectation::Reachable(p) if p.len() == 3),
        );
        let Expectation::Reachable(path) = case.expected.clone() else {
            unreachable!("reachable");
        };
        let chain: Vec<usize> = path
            .iter()
            .map(|&at| case.graph.pool[usize::try_from(at).expect("an index")])
            .collect();
        let ca = &mut case.graph.edges[chain[1]];
        ca.defects.push(EdgeDefect::NoKeyCertSign);
        ca.path_len = Some(1);
        let text = rejected(
            RejectClass::Policy,
            "Path length given without key usage keyCertSign",
        );
        let (ok, _, reasons) = openssl().evaluate(&case, &chain, true);
        assert!(!ok);
        assert!(reasons.iter().any(|r| r.allows(&text)), "{reasons:?}");
        let (_, _, reasons) = aws_lc().evaluate(&case, &chain, true);
        assert!(!reasons.iter().any(|r| r.allows(&text)), "{reasons:?}");
    }

    #[test]
    fn a_ca_without_key_cert_sign_is_explained_for_a_target_that_ignores_key_usage() {
        let case = find(4, 1, 0, |c| {
            matches!(&c.expected, Expectation::Unreachable(l)
                if l.len() == 1 && l[0].id == NO_KEY_CERT_SIGN)
        });
        let ignored = expected(&[PathClass::KeyUsageIgnored]);
        assert_eq!(webpki().predicts_accept(&case), Some(true));
        assert_eq!(webpki().explain_verdict(&case, None), ignored);
        assert_eq!(
            aws_lc().explain_verdict(&case, None),
            Explanation::Unexplained
        );
        assert_eq!(webpki().explain_chain(&[NO_KEY_CERT_SIGN]), ignored);
        assert_eq!(
            webpki().explain_chain(&[NO_KEY_CERT_SIGN, "pki.chain.expired"]),
            Explanation::Unexplained
        );
        assert_eq!(webpki().explain_chain(&[]), Explanation::Unexplained);
        assert_eq!(
            aws_lc().explain_chain(&[NO_KEY_CERT_SIGN]),
            Explanation::Unexplained
        );
    }

    #[test]
    fn a_path_over_six_intermediates_is_explained_for_webpki() {
        let case = find(
            8,
            0,
            0,
            |c| matches!(&c.expected, Expectation::Reachable(p) if p.len() > 8),
        );
        assert_eq!(webpki().predicts_accept(&case), Some(false));
        assert_eq!(
            webpki().explain_verdict(&case, Some(&predicted(&webpki(), &case))),
            expected(&[PathClass::DepthCap])
        );
        assert_eq!(
            aws_lc().explain_verdict(&case, Some(&predicted(&aws_lc(), &case))),
            Explanation::Unexplained
        );
        let short = find(
            6,
            0,
            0,
            |c| matches!(&c.expected, Expectation::Reachable(p) if p.len() == 8),
        );
        assert_eq!(webpki().predicts_accept(&short), Some(true));
    }

    /// A budget reject is explained only where webpki's search can spend
    /// the budget: not on a short chain, but with a hundred namesake
    /// anchors over the leaf's issuer.
    #[test]
    fn a_budget_reject_is_explained_where_the_search_can_spend_the_budget() {
        let mut case = find(
            2,
            0,
            0,
            |c| matches!(&c.expected, Expectation::Reachable(p) if p.len() == 3),
        );
        let detail = "MaximumSignatureChecksExceeded (webpki budget: 100 signature checks)";
        assert_eq!(
            webpki().explain_verdict(&case, Some(&rejected(RejectClass::Path, detail))),
            Explanation::Unexplained
        );
        let graph = &mut case.graph;
        let root = graph.anchors[0].edge();
        for _ in 0..60 {
            let namesake = graph.entities.len();
            graph.entities.push(crate::pki::Entity {
                key: (KeyKind::Ed25519, 30),
                ..graph.entities[graph.edges[root].subject].clone()
            });
            let mut other = graph.edges[root].clone();
            (other.issuer, other.subject) = (namesake, namesake);
            graph.edges.push(other);
            graph
                .anchors
                .push(Anchor::SelfSigned(graph.edges.len() - 1));
            graph.pool.push(graph.edges.len() - 1);
            case.anchors
                .push(u32::try_from(graph.pool.len() - 1).expect("an index"));
        }
        // 61 anchors over the CA, each costing the leaf's and the CA's
        // signatures: 122 checks at most.
        assert_eq!(webpki_work(&case).signatures, 122);
        assert_eq!(
            webpki().explain_verdict(&case, Some(&rejected(RejectClass::Path, detail))),
            expected(&[PathClass::Budget])
        );
        let calls = "MaximumPathBuildCallsExceeded (webpki budget: 200000 path-building calls)";
        assert_eq!(
            webpki().explain_verdict(&case, Some(&rejected(RejectClass::Path, calls))),
            Explanation::Unexplained
        );
        assert_eq!(
            aws_lc().explain_verdict(&case, Some(&rejected(RejectClass::Path, detail))),
            Explanation::Unexplained
        );
        assert_eq!(
            webpki().explain_verdict(&case, Some(&rejected(RejectClass::Encoding, "BadDer"))),
            Explanation::Unexplained
        );
    }

    #[test]
    fn a_ca_without_key_usage_is_explained_for_x509_strict() {
        let case = find(4, 1, 0, |c| reachable(c) && labelled(c, CA_NO_KEY_USAGE));
        assert_eq!(openssl().predicts_accept(&case), Some(false));
        assert_eq!(
            openssl().explain_verdict(&case, Some(&predicted(&openssl(), &case))),
            expected(&[PathClass::X509Strict])
        );
        assert_eq!(aws_lc().predicts_accept(&case), Some(true));
        assert_eq!(
            aws_lc().explain_verdict(&case, Some(&predicted(&aws_lc(), &case))),
            Explanation::Unexplained
        );
    }

    #[test]
    fn an_expired_anchor_is_explained_for_a_target_that_checks_anchors() {
        let mut case = find(2, 0, 0, reachable);
        let anchor = case.graph.anchors[0].edge();
        let time = case.context.time;
        case.graph.edges[anchor].validity = (time - 2, time - 1);
        assert!(case.graph.reachable(&case.context).is_ok());
        assert_eq!(aws_lc().predicts_accept(&case), Some(false));
        assert_eq!(
            aws_lc().explain_verdict(&case, Some(&predicted(&aws_lc(), &case))),
            expected(&[PathClass::AnchorChecks])
        );
        assert_eq!(
            webpki().explain_verdict(&case, Some(&predicted(&webpki(), &case))),
            Explanation::Unexplained
        );
    }

    /// `edge` with a critical policyConstraints whose requireExplicitPolicy
    /// is `skip`.
    fn require_explicit_policy(edge: &mut crate::pki::Edge, skip: u64) {
        use crate::asn1::{Class, Tag, implicit, integer_u64, sequence};
        let tag = Tag {
            class: Class::ContextSpecific,
            constructed: false,
            number: 0,
        };
        let value = sequence(vec![implicit(tag, integer_u64(skip))]);
        let extension = crate::pki::Extension::new(&[2, 5, 29, 36], true, value);
        edge.parts
            .tbs
            .extensions
            .push(extension.to_node().expect("encodes"));
    }

    /// The reject text alone does not explain a policy reject: a
    /// requireExplicitPolicy on BoringSSL's chain must take effect, with
    /// no policy common to the certificates below the anchor.
    #[test]
    fn a_policy_reject_without_a_policy_item_is_explained_for_boringssl() {
        let mut case = find(2, 0, 0, |c| {
            matches!(&c.expected, Expectation::Reachable(p) if p.len() == 4)
                && c.context.policy.is_none()
        });
        let detail = "no explicit policy";
        assert_eq!(boringssl().predicts_accept(&case), Some(true));
        assert_eq!(
            boringssl().explain_verdict(&case, Some(&rejected(RejectClass::Path, detail))),
            Explanation::Unexplained
        );
        let Expectation::Reachable(path) = case.expected.clone() else {
            unreachable!("reachable");
        };
        let edge_at = |at: usize| case.graph.pool[usize::try_from(path[at]).expect("an index")];
        let (leaf, upper_ca) = (edge_at(0), edge_at(2));
        for edge in &mut case.graph.edges {
            edge.policies.clear();
        }
        // SkipCerts 2 on the CA right below the anchor: two certificates
        // follow it, so it takes effect.
        require_explicit_policy(&mut case.graph.edges[upper_ca], 2);
        assert_eq!(boringssl().predicts_accept(&case), Some(false));
        assert_eq!(
            boringssl().explain_verdict(&case, Some(&rejected(RejectClass::Path, detail))),
            expected(&[PathClass::PolicyConstraintsAlways])
        );
        assert_eq!(
            openssl().explain_verdict(&case, Some(&rejected(RejectClass::Path, detail))),
            Explanation::Unexplained
        );
        // A policy every certificate below the anchor asserts meets it.
        let policy = vec![0x2b, 0x06, 0x01, 0x04, 0x01, 0x81, 0xfd, 0x59, 0x02];
        let mut met = case.clone();
        for edge in &mut met.graph.edges {
            edge.policies = vec![policy.clone()];
        }
        assert_eq!(boringssl().predicts_accept(&met), Some(true));
        // SkipCerts 3 is more than the certificates below it.
        let mut later = case.clone();
        later.graph.edges[upper_ca].parts.tbs.extensions.pop();
        require_explicit_policy(&mut later.graph.edges[upper_ca], 3);
        assert_eq!(boringssl().predicts_accept(&later), Some(true));
        // On the leaf, 0 takes effect at once.
        let mut on_leaf = later;
        require_explicit_policy(&mut on_leaf.graph.edges[leaf], 0);
        assert_eq!(boringssl().predicts_accept(&on_leaf), Some(false));
    }

    #[test]
    fn a_leaf_that_is_an_anchor_is_explained_where_the_library_builds_above_it() {
        let mut case = find(2, 0, 0, reachable);
        let leaf = case.graph.leaf;
        case.graph.anchors.push(Anchor::Certificate(leaf));
        case.anchors.push(case.leaf);
        case.expected = Expectation::Reachable(vec![case.leaf]);
        assert_eq!(openssl().predicts_accept(&case), None);
        assert_eq!(
            openssl().explain_verdict(&case, Some(&predicted(&openssl(), &case))),
            expected(&[PathClass::ModelUndetermined(Undetermined::LeafIsAnchor)])
        );
        assert_eq!(boringssl().predicts_accept(&case), Some(true));
        assert_eq!(
            boringssl().explain_verdict(&case, Some(&predicted(&boringssl(), &case))),
            Explanation::Unexplained
        );
    }

    /// Two anchors of the same name match the step above a CA whose AKI is
    /// absent; through one the path is valid, through the other the
    /// signature is not: the store's order decides, and the model says so.
    #[test]
    fn two_matching_anchors_whose_picks_disagree_leave_the_model_undetermined() {
        let mut case = find(
            2,
            0,
            0,
            |c| matches!(&c.expected, Expectation::Reachable(p) if p.len() == 3),
        );
        let graph = &mut case.graph;
        let root = graph.anchors[0].edge();
        let ca = (0..graph.edges.len())
            .find(|&e| e != root && graph.edges[e].issuer == graph.edges[root].subject)
            .expect("the CA under the root");
        graph.edges[ca].aki = AkiMode::Absent;
        let namesake = graph.entities.len();
        graph.entities.push(crate::pki::Entity {
            key: (KeyKind::Ed25519, 20),
            ..graph.entities[graph.edges[root].subject].clone()
        });
        let mut other = graph.edges[root].clone();
        (other.issuer, other.subject) = (namesake, namesake);
        graph.edges.push(other);
        graph
            .anchors
            .push(Anchor::SelfSigned(graph.edges.len() - 1));
        graph.pool.push(graph.edges.len() - 1);
        case.anchors
            .push(u32::try_from(graph.pool.len() - 1).expect("an index"));
        let undetermined = expected(&[PathClass::ModelUndetermined(Undetermined::SeveralAnchors)]);
        for model in [aws_lc(), openssl(), boringssl()] {
            assert_eq!(model.predicts_accept(&case), None);
            assert_eq!(
                model.explain_verdict(&case, Some(&predicted(&model, &case))),
                undetermined
            );
        }
        assert!(undetermined.is_flagged());
        assert_eq!(webpki().predicts_accept(&case), Some(true));
    }

    #[test]
    fn a_case_whose_search_gave_up_is_explained_by_the_search_limit() {
        let mut case = find(2, 0, 0, reachable);
        case.expected = Expectation::Unreachable(vec![SEARCH_LIMIT]);
        for model in [webpki(), aws_lc(), openssl(), boringssl()] {
            assert_eq!(model.predicts_accept(&case), None);
            assert_eq!(
                model.explain_verdict(&case, None),
                expected(&[PathClass::SearchLimit])
            );
        }
    }

    #[test]
    fn explanations_combine_only_when_both_are_explained() {
        let a = expected(&[PathClass::X509Strict]);
        let b = expected(&[PathClass::GreedyBuilder, PathClass::X509Strict]);
        assert_eq!(
            a.clone().and(b),
            expected(&[PathClass::GreedyBuilder, PathClass::X509Strict])
        );
        assert_eq!(
            a.clone().and(Explanation::Unexplained),
            Explanation::Unexplained
        );
        assert_eq!(
            a.clone()
                .and(Explanation::FeatureOnly(vec![PathClass::GreedyBuilder])),
            Explanation::FeatureOnly(vec![PathClass::GreedyBuilder, PathClass::X509Strict])
        );
        assert!(
            Explanation::FeatureOnly(vec![PathClass::GreedyBuilder])
                < expected(&[PathClass::ModelUndetermined(Undetermined::SeveralAnchors)])
        );
        assert!(
            expected(&[PathClass::ModelUndetermined(Undetermined::LeafIsAnchor)])
                < expected(&[PathClass::GreedyBuilder])
        );
        assert_eq!(Explanation::Unexplained.and(a), Explanation::Unexplained);
        assert!(Explanation::Unexplained < expected(&[PathClass::GreedyBuilder]));
    }

    #[test]
    fn the_key_type_of_openssls_match_ignores_the_curve_and_the_modulus() {
        #[cfg(feature = "ec")]
        assert_eq!(
            key_type(KeyKind::Ecdsa(crate::pki::Curve::P384)),
            key_type(KeyKind::Ecdsa(crate::pki::Curve::P256))
        );
        #[cfg(feature = "rsa")]
        assert_eq!(key_type(KeyKind::Rsa(4096)), key_type(KeyKind::Rsa(2048)));
        #[cfg(feature = "ml-dsa")]
        assert_ne!(
            key_type(KeyKind::MlDsa(crate::pki::Level::L44)),
            key_type(KeyKind::MlDsa(crate::pki::Level::L65))
        );
        assert_eq!(key_type(KeyKind::Ed25519), KeyKind::Ed25519);
    }
}
