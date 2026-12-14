// SPDX-License-Identifier: Apache-2.0
//! The expected-divergence classifier of the path differential (design
//! 0007 decision F).
//!
//! Owns the classes that explain a path verdict that is not the case's
//! expectation ([`PathClass`], [`Explanation`]) and the models of the
//! targets' path builders that decide whether a class explains it: a
//! backtracking builder (webpki: keyUsage ignored, at most six
//! intermediates, and its search simulated in its order for its budgets)
//! and the greedy builders of the OpenSSL
//! family (AWS-LC: trusted first, the first issuer valid at the time else
//! the last match, keyCertSign in the match; OpenSSL: the first valid at
//! the time else the latest notAfter, a key of the signature's type in the
//! match, X509_STRICT; BoringSSL: the first match, keyCertSign in the
//! match, policy constraints always applied), and BouncyCastle's
//! backtracking PKIX builder (`bc`: an anchor that verifies a certificate
//! ends the branch there, signatures over the DER re-encoding of each TBS,
//! policy constraints always applied, its count against a MaxDepth). It
//! must not contain request building, target calls or report counting.
//!
//! The model of a target is chosen by its handshake name (the target's
//! identity: `rustls-webpki`, `aws-lc`, `openssl`, `boringssl`, `bcprov`,
//! `bc-fips`; a pinned AWS-LC version such as `aws-lc-5.12` or
//! `aws-lc-fips-3.6` has the model of `aws-lc`) and refined by its
//! declaration; a target of another name has no model and is explained by
//! its declared features and the case's labels alone, which the
//! explanation says ([`Explanation::FeatureOnly`]). Where a model cannot
//! tell the verdict (several matching anchors, a leaf that is an anchor,
//! webpki's name-constraint comparisons that may run out, a BC search past
//! the nodes the model walks, a stale signature over a TBS whose deviation
//! BC's re-encoding may not undo), the class is
//! [`PathClass::ModelUndetermined`] with the reason. A class
//! explains a verdict only when the model predicts that verdict and the
//! class is the reason it differs from the expectation: a verdict the
//! model does not predict is unexplained even if the case's labels suggest
//! a class.

mod bc;
mod names;

use self::names::NameRules;
use super::path_diff::expected_reachable;
use super::path_report::case_labels;
use crate::asn1::Label;
use crate::pki::{
    self, AkiMode, CertViolation, ChainContext, ChainGraph, EdgeDefect, KeyKind, PathCase,
    br_catalog, catalog,
};
use certfuzz_adapter::{Feature, Handshake, Reject, RejectClass};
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
    /// policy check (BoringSSL and BC, as their build strings say), and a
    /// requireExplicitPolicy on the chain it builds takes effect with no
    /// policy common to the certificates below the anchor (for BC: none of
    /// them in the initial set, when the request gives one).
    PolicyConstraintsAlways,
    /// OpenSSL reads a certificate's policyMappings and inhibitAnyPolicy
    /// only when it has certificatePolicies (`policy_cache_new` returns at
    /// an absent one), so a mapping to anyPolicy or an inhibitAnyPolicy on
    /// such a certificate does not take effect, where AWS-LC and BoringSSL
    /// refuse it.
    PoliciesGateMappings,
    /// The leaf is a trust anchor: BoringSSL trusts it at once, AWS-LC and
    /// OpenSSL build and check above it first, BC trusts it only as its own
    /// issuer (a self-signed leaf, whose validity it checks). Given to a
    /// target without a model and to BC; the OpenSSL-family models say
    /// `ModelUndetermined(Undetermined::LeafIsAnchor)`.
    AnchorAsLeaf,
    /// BC verifies each signature over its DER re-encoding of the TBS
    /// (design 0009 D8): a certificate whose TBS is not DER, signed over
    /// its octets as certfuzz signs them, does not verify.
    ReEncodedSignature,
    /// The target counts the certificates of a path against a depth limit
    /// or a pathLenConstraint otherwise than RFC 5280 6.1.4 (l), which does
    /// not count a self-issued one: bc-fips allows one more than the depth
    /// asked, the OpenSSL family counts the self-issued certificates against
    /// the depth (`max_depth` of `build_chain`; AWS-LC and BoringSSL's
    /// `max_chain`), webpki against both (`sub_ca_count`).
    DepthRule,
    /// bc-fips 2.0.0 has no key factory for ML-DSA: it refuses every path
    /// to a leaf with such a key, and an anchor with such a key that names
    /// an issuer ends the branch unverified.
    MissingKeyFactory,
    /// BC reads the extKeyUsage of the leaf only (the target selector of
    /// its builder), not of an intermediate: it accepts a path whose
    /// intermediate lacks serverAuth, which the expectation refuses as
    /// every library that chains the extension does.
    IntermediateEkuIgnored,
    /// BC excludes nothing by a directoryName subtree with an empty base,
    /// which RFC 5280 4.2.1.10 makes every name below it (both flavours,
    /// verified against the workers).
    EmptyDnExcludesNothing,
    /// webpki supports none of the policy extensions, so it refuses a
    /// certificate that marks one critical: the leaf with
    /// UnsupportedCriticalExtension, an intermediate or anchor by leaving
    /// it out of the path search.
    UnsupportedCritical,
    /// A subtree of a kind of name the target does not enforce (the
    /// `NameConstraints*` feature undeclared) that a name of the kind
    /// meets is refused, whatever it says: BoringSSL for an iPAddress
    /// subtree, webpki for rfc822Name and URI subtrees and, since it
    /// presents a directoryName for every certificate, for any
    /// directoryName subtree (RFC 5280 4.2.1.10 would let the names pass).
    NameConstraintsFailClosed,
    /// The target applies the constraints of a self-issued certificate to
    /// the certificates below it that are self-issued (webpki), where RFC
    /// 5280 6.1.3 (b) and (c) leave their names out unless the certificate
    /// is the last.
    NameConstraintsSelfIssued,
    /// The target applies the nameConstraints of the trust anchor's
    /// certificate, which RFC 5280 6.1.1 takes from its input.
    NameConstraintsAnchor,
    /// BoringSSL and AWS-LC FIPS 3.6 refuse a leaf without a
    /// subjectAltName whose commonName looks like a host name when any
    /// constraints were met, since a constraint cannot be applied to the
    /// identity a verifier would take from it.
    NameConstraintsWithoutSan,
    /// The OpenSSL family marks a certificate self-signed (`EXFLAG_SS`)
    /// when its subject and issuer names are equal and its
    /// authorityKeyIdentifier is absent or names its own key, without
    /// looking at the signature, so a self-issued certificate of a key
    /// rollover without an authorityKeyIdentifier ends the chain it is on
    /// ("self-signed certificate in certificate chain") unless it is
    /// trusted, where RFC 5280 6.1.4 (h) and (l) treat it as one more
    /// certificate of the path.
    SelfSignedByNames,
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
    /// before it trusts it (AWS-LC, OpenSSL; findings P1), or BC may build
    /// above it and meet a certificate whose key it cannot read.
    LeafIsAnchor,
    /// The bound of webpki's name-constraint comparisons exceeds their
    /// budget, so whether its search runs out of it is not known.
    ComparisonBudget,
    /// BC's search goes past the nodes the model walks (bcprov's budget):
    /// where bcprov's budget runs out, and whether bc-fips, which has none,
    /// ends in time, depends on the hash order of its candidates.
    SearchBound,
    /// A certificate of the pool has a TBS that is not DER for another
    /// reason than a length and a stale signature, or, for bc-fips, one
    /// made over it as received: whether BC's re-encoding gives back the
    /// octets that were signed depends on the deviation.
    ReEncoding,
    /// Two names are the same under RFC 5280 7.1 but differ in their bytes,
    /// or a violation changes the keyUsage of a self-issued certificate:
    /// whether the library takes the certificate for the issuer, or for
    /// self-signed, is its comparison's and not the model's.
    NameOrKeyUsageForm,
    /// The target rejected where the model predicts an accept, or for a
    /// reason the model does not give, and a certificate the model's path
    /// builder uses carries a single-certificate violation
    /// ([`Edge::violations`]) that could cause a reject of that class: a
    /// rule of the profile that path validation does not check, or an
    /// encoding deviation, which the model does not know whether the
    /// library enforces.
    ///
    /// [`Edge::violations`]: crate::pki::Edge::violations
    CertificateViolation,
}

impl PathClass {
    /// The kebab-case name of the class, as the results matrix writes it
    /// (`model-undetermined` for every reason; [`Undetermined::name`] names
    /// the reason).
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::ModelUndetermined(_) => "model-undetermined",
            Self::GreedyBuilder => "greedy-builder",
            Self::AkidIssuerMatching => "akid-issuer-matching",
            Self::KeyUsageIgnored => "keyusage-ignored",
            Self::DepthCap => "depth-cap",
            Self::Budget => "budget",
            Self::X509Strict => "x509-strict",
            Self::AnchorChecks => "anchor-checks",
            Self::PolicyConstraintsAlways => "policy-constraints-always",
            Self::PoliciesGateMappings => "policies-gate-mappings",
            Self::AnchorAsLeaf => "anchor-as-leaf",
            Self::ReEncodedSignature => "reencoded-signature",
            Self::DepthRule => "depth-rule",
            Self::MissingKeyFactory => "missing-key-factory",
            Self::IntermediateEkuIgnored => "intermediate-eku-ignored",
            Self::EmptyDnExcludesNothing => "empty-dn-excludes-nothing",
            Self::UnsupportedCritical => "unsupported-critical",
            Self::NameConstraintsFailClosed => "name-constraints-fail-closed",
            Self::NameConstraintsSelfIssued => "name-constraints-self-issued",
            Self::NameConstraintsAnchor => "name-constraints-anchor",
            Self::NameConstraintsWithoutSan => "name-constraints-without-san",
            Self::SelfSignedByNames => "self-signed-by-names",
            Self::SearchLimit => "search-limit",
        }
    }
}

impl Undetermined {
    /// The kebab-case name of the reason, as the results matrix writes it.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::SeveralAnchors => "several-anchors",
            Self::LeafIsAnchor => "leaf-is-anchor",
            Self::ComparisonBudget => "comparison-budget",
            Self::SearchBound => "search-bound",
            Self::ReEncoding => "re-encoding",
            Self::NameOrKeyUsageForm => "name-or-key-usage-form",
            Self::CertificateViolation => "certificate-violation",
        }
    }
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

/// A fatal budget of webpki's search (verify_cert.rs `Budget`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WebpkiBudget {
    Signatures,
    Calls,
    Comparisons,
}

impl WebpkiBudget {
    const ALL: [Self; 3] = [Self::Signatures, Self::Calls, Self::Comparisons];

    /// Its size (`Budget::default`).
    const fn size(self) -> u64 {
        match self {
            Self::Signatures => 100,
            Self::Calls => 200_000,
            Self::Comparisons => 250_000,
        }
    }

    /// The start of its error as the adapter reports it (its
    /// `*_BUDGET_DETAIL`, which the adapters workspace tests against this),
    /// as a one-text slice for a [`Reason`].
    const fn error(self) -> &'static [&'static str] {
        match self {
            Self::Signatures => &["MaximumSignatureChecksExceeded"],
            Self::Calls => &["MaximumPathBuildCallsExceeded"],
            Self::Comparisons => &["MaximumNameConstraintComparisonsExceeded"],
        }
    }

    /// Whether `detail` is its error.
    fn reports(self, detail: &str) -> bool {
        self.error().iter().any(|e| detail.starts_with(e))
    }
}

// `&str` copies of the pki labels' ids, so that they can be match patterns.
const AMBIGUOUS_ISSUER: &str = pki::AMBIGUOUS_ISSUER.id;
const BAD_SIGNATURE: &str = pki::BAD_SIGNATURE.id;
const PATH_LEN_EXCEEDED: &str = pki::PATH_LEN_EXCEEDED.id;
const NAME_CONSTRAINTS_EXCLUDE: &str = pki::NAME_CONSTRAINTS_EXCLUDE.id;
const NAME_CONSTRAINTS_PERMITTED: &str = pki::NAME_CONSTRAINTS_PERMITTED.id;
const PEER_NAME_MISMATCH: &str = pki::LEAF_PEER_NAME_MISMATCH.id;
const AKI_NAMES_DECOY: &str = pki::AKI_NAMES_DECOY.id;
const NO_KEY_CERT_SIGN: &str = pki::NO_KEY_CERT_SIGN.id;
const CA_NO_KEY_USAGE: &str = pki::CA_NO_KEY_USAGE.id;
const AKI_MISSING: &str = pki::AKI_MISSING.id;
const MAX_DEPTH_EXCEEDED: &str = pki::MAX_DEPTH_EXCEEDED.id;
const SKI_MISSING_IN_CA: &str = pki::SKI_MISSING_IN_CA.id;
const EXPIRED: &str = pki::EXPIRED.id;
const NOT_YET_VALID: &str = pki::NOT_YET_VALID.id;
const EKU_MISSING_SERVER_AUTH: &str = pki::EKU_MISSING_SERVER_AUTH.id;
const NOT_CA: &str = pki::NOT_CA.id;
const NO_BASIC_CONSTRAINTS: &str = pki::NO_BASIC_CONSTRAINTS.id;
const EXPLICIT_POLICY_UNMET: &str = pki::EXPLICIT_POLICY_UNMET.id;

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
    /// See [`PathClass::PoliciesGateMappings`].
    policies_gate_mappings: bool,
    depth_cap: Option<u8>,
    /// The target is webpki, whose search, budgets and error ranking
    /// [`WebpkiSearch`] models.
    webpki: bool,
    /// The target is BouncyCastle of this flavour, whose search `bc`
    /// models.
    bc: Option<bc::Bc>,
    key_cert_sign_in_match: bool,
    key_type_in_match: bool,
    /// Which limits count a self-issued certificate
    /// ([`PathClass::DepthRule`]).
    counts: pki::SelfIssuedCounted,
    /// See [`PathClass::SelfSignedByNames`]; AWS-LC and BoringSSL also
    /// need the keyUsage not to reject keyCertSign.
    self_signed_by_names: bool,
    trusts_leaf_anchor: bool,
    /// See [`NameRules`].
    names: NameRules,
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
    /// The id of the rule of the graph it is the reject for, if any (else
    /// a reject for want of an issuer, or of a rule of the library's own).
    rule: Option<&'static str>,
}

impl Reason {
    const fn class(class: RejectClass) -> Self {
        Self {
            class,
            texts: &[],
            rule: None,
        }
    }

    const fn texts(class: RejectClass, texts: &'static [&'static str]) -> Self {
        Self {
            class,
            texts,
            rule: None,
        }
    }

    /// This reason for the rule `rule` (a label id).
    const fn of_rule(self, rule: &'static str) -> Self {
        Self {
            rule: Some(rule),
            ..self
        }
    }

    /// Whether `reject` is of this reason as the library of `family`
    /// reports it: a Path reason without texts allows only that library's
    /// text of its rule ([`rule_texts`]), or, with no rule, a refusal's
    /// ([`REFUSAL_TEXTS`]).
    fn allows_as(self, reject: &Reject, family: Family) -> bool {
        if self.class != RejectClass::Path || !self.texts.is_empty() {
            return self.allows(reject);
        }
        let texts = self
            .rule
            .map_or(REFUSAL_TEXTS, |rule| rule_texts(rule, family));
        Self::texts(self.class, texts).allows(reject) && !texts.is_empty()
    }

    /// Whether `reject` is of this reason. A reason without texts does not
    /// allow a webpki budget error: only the prediction that the search
    /// runs out of that budget does.
    fn allows(self, reject: &Reject) -> bool {
        let budget = WebpkiBudget::ALL.iter().any(|b| b.reports(&reject.detail));
        reject.class == self.class
            && if self.texts.is_empty() {
                !budget
            } else {
                self.texts.iter().any(|t| reject.detail.contains(t))
            }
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
fn label_reasons(id: &'static str) -> Vec<Reason> {
    let classes: &[RejectClass] = match id {
        BAD_SIGNATURE => &[RejectClass::Signature],
        EXPIRED | NOT_YET_VALID => &[RejectClass::Time],
        NO_KEY_CERT_SIGN => &[RejectClass::Path, RejectClass::Usage],
        EKU_MISSING_SERVER_AUTH => &[RejectClass::Usage],
        PEER_NAME_MISMATCH => &[RejectClass::Name],
        _ => &[RejectClass::Path],
    };
    classes
        .iter()
        .map(|&c| Reason::class(c).of_rule(id))
        .collect()
}

/// The libraries whose reject texts the classifier tells apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Family {
    Webpki,
    Bc,
    /// OpenSSL, AWS-LC and BoringSSL, through the C shims.
    Ossl,
}

/// The texts of a Path reject for the rule `rule` (a label id) by a library
/// of `family`, as the path targets gave them for chains that this rule
/// alone made unreachable (no violation, one defect, 4000 chains each of
/// straight, deep and BR chains); none for a rule a library reports as no
/// issuer.
fn rule_texts(rule: &str, family: Family) -> &'static [&'static str] {
    use Family::{Bc, Ossl, Webpki};
    match (rule, family) {
        (PATH_LEN_EXCEEDED, Ossl) => &["path length constraint exceeded"],
        (PATH_LEN_EXCEEDED, Webpki) => &["PathLenConstraintViolated"],
        (PATH_LEN_EXCEEDED, Bc) => &["Max path length not greater than zero"],
        (NAME_CONSTRAINTS_EXCLUDE, Ossl) => &["excluded subtree violation"],
        (NAME_CONSTRAINTS_PERMITTED, Ossl) => &["permitted subtree violation"],
        (NAME_CONSTRAINTS_EXCLUDE | NAME_CONSTRAINTS_PERMITTED, Webpki) => {
            &["NameConstraintViolation"]
        }
        (NAME_CONSTRAINTS_EXCLUDE | NAME_CONSTRAINTS_PERMITTED, Bc) => {
            &["Subtree check for certificate"]
        }
        (EXPLICIT_POLICY_UNMET, Ossl) => &["no explicit policy"],
        (EXPLICIT_POLICY_UNMET, Bc) => &[
            "No valid policy tree found when one expected",
            "Path processing failed on policy",
        ],
        (NOT_CA | NO_BASIC_CONSTRAINTS | NO_KEY_CERT_SIGN, Ossl) => &["invalid CA certificate"],
        (NOT_CA | NO_BASIC_CONSTRAINTS, Webpki) => &["EndEntityUsedAsCa"],
        (NOT_CA, Bc) => &["Not a CA certificate"],
        (NO_BASIC_CONSTRAINTS, Bc) => &["Intermediate certificate lacks BasicConstraints"],
        (MAX_DEPTH_EXCEEDED, Ossl) => &["certificate chain too long"],
        _ => &[],
    }
}

/// The name whose model a target of handshake name `name` has: every
/// pinned AWS-LC version (`aws-lc-<version>`) selects and matches issuers as
/// `aws-lc` does (find_issuer() and X509_check_issued() are the same in
/// 5.12.0, 5.15.0 and FIPS 3.6.0); what differs between them, they declare.
fn model_name(name: &str) -> &str {
    if name.starts_with("aws-lc-") {
        "aws-lc"
    } else {
        name
    }
}

/// What the library counts a self-issued certificate against: the OpenSSL
/// family every certificate of the chain against its depth (`max_depth`
/// of `build_chain`, AWS-LC and BoringSSL's `max_chain`) but not against
/// a pathLenConstraint (`plen`), webpki both (`sub_ca_count`); BC is
/// modelled by its own search.
fn counts_self_issued(family: Family) -> pki::SelfIssuedCounted {
    match family {
        Family::Ossl => pki::SelfIssuedCounted {
            depth: true,
            path_len: false,
        },
        Family::Webpki => pki::SelfIssuedCounted {
            depth: true,
            path_len: true,
        },
        _ => pki::SelfIssuedCounted::default(),
    }
}

impl TargetModel {
    /// The model of the target of `handshake`.
    #[must_use]
    pub fn of(handshake: &Handshake) -> Self {
        let caps = &handshake.capabilities;
        let name = model_name(handshake.name.as_str());
        let bc = bc::Bc::of(name);
        let family = if name == WEBPKI {
            Family::Webpki
        } else if bc.is_some() {
            Family::Bc
        } else {
            Family::Ossl
        };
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
            policies_gate_mappings: name == "openssl",
            depth_cap: (name == WEBPKI).then_some(WEBPKI_MAX_INTERMEDIATES),
            webpki: name == WEBPKI,
            bc,
            key_cert_sign_in_match: matches!(name, "aws-lc" | "boringssl"),
            key_type_in_match: name == "openssl",
            counts: if selection.is_some() || name == WEBPKI {
                counts_self_issued(family)
            } else {
                pki::SelfIssuedCounted::default()
            },
            self_signed_by_names: selection.is_some(),
            trusts_leaf_anchor: name == "boringssl",
            names: NameRules::of(handshake.name.as_str(), family, caps),
            modelled: name == WEBPKI || selection.is_some() || bc.is_some(),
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
        if expected_reachable(case).is_none() {
            return Explanation::of(vec![PathClass::SearchLimit]);
        }
        let violated = reject.is_some_and(|r| self.violation_explains(case, Some(r)));
        let violation = || {
            Explanation::of(vec![PathClass::ModelUndetermined(
                Undetermined::CertificateViolation,
            )])
        };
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
                    if violated {
                        violation()
                    } else {
                        Explanation::Unexplained
                    }
                }
                _ => Explanation::of(causes),
            },
            Some(_) if violated => violation(),
            Some(_) => Explanation::Unexplained,
            None => self.by_features(case, reject),
        }
    }

    /// Whether the model contradicts a verdict of the target that is the
    /// expectation of `case`, an accept (`None`) or this reject: it
    /// predicts the other verdict, or a reject for none of this one's
    /// reasons (its class and, where the model gives texts, its text).
    /// Not when a violation on a certificate the model uses could explain
    /// the verdict ([`Undetermined::CertificateViolation`]).
    pub(super) fn contradicts(&self, case: &PathCase, reject: Option<&Reject>) -> bool {
        let Some(Prediction {
            accept: Some(accept),
            reasons,
            ..
        }) = self.predict(case)
        else {
            return false;
        };
        // The model does not know whether a library refuses to read, or to
        // take as an issuer, a certificate with a violation that its
        // builder uses (Undetermined::CertificateViolation).
        if self.violation_explains(case, reject) {
            return false;
        }
        match reject {
            None => !accept,
            Some(reject) => accept || !reasons.iter().any(|r| r.allows(reject)),
        }
    }

    /// The explanation of the accepted chain `chain` (indices into the
    /// pool of `case`) that breaks the rules `breaks` (label ids) as a path
    /// of the case's graph.
    pub(super) fn explain_chain(
        &self,
        case: &PathCase,
        chain: &[u32],
        breaks: &[&str],
    ) -> Explanation {
        let only = |id: &str| !breaks.is_empty() && breaks.iter().all(|&b| b == id);
        let edges: Vec<usize> = chain
            .iter()
            .filter_map(|&at| usize::try_from(at).ok())
            .filter_map(|at| case.graph.pool.get(at).copied())
            .collect();
        if !self.key_usage && only(NO_KEY_CERT_SIGN) {
            Explanation::of(vec![PathClass::KeyUsageIgnored])
        } else if only(MAX_DEPTH_EXCEEDED)
            && self
                .bc
                .is_some_and(|flavour| bc::within_depth(case, chain, flavour.depth()))
        {
            Explanation::of(vec![PathClass::DepthRule])
        } else if let Some(classes) = self
            .bc
            .and_then(|_| bc::accepting_rules(case, &edges))
            .filter(|_| !breaks.is_empty())
        {
            Explanation::of(classes)
        } else if let Some(graph) = self.policy_view(case, &edges)
            && graph.check_path(&edges, &case.context).is_ok()
        {
            Explanation::of(vec![PathClass::PoliciesGateMappings])
        } else if let Some(class) = only(BAD_SIGNATURE)
            .then_some(self.bc)
            .flatten()
            .and_then(|flavour| bc::reencoded_chain(case, chain, flavour))
        {
            Explanation::of(vec![class])
        } else {
            Explanation::Unexplained
        }
    }

    /// Whether a violation on a certificate the model's builder uses could
    /// explain `reject` (`None`: an accept) of `case`. A reject: one the
    /// violation could cause ([`violation_on`]), or one the model gives for
    /// the case with those certificates (all, or one of them) left out of
    /// the pool, as a library that refuses them builds without them and
    /// reports what the other paths break, or with those it uses refused:
    /// their signature broken where the violation could make a library
    /// refuse it ([`RejectClass::Signature`]), else their path broken,
    /// which a Path reject then names ([`REFUSAL_TEXTS`]). A Path reason
    /// the model gives for such a case counts in the library's words
    /// ([`Reason::allows_as`]): for a rule left, that rule's text, for no
    /// issuer left, a refusal's. An accept: one the model gives for the
    /// case with those certificates left out, as a library that refuses
    /// them builds another path. For a certificate the library cannot take
    /// as an issuer at all ([`refused_as_issuer`]), also one that a
    /// violation on a certificate its builder uses in the case left without
    /// it could cause, as it builds through that one instead.
    fn violation_explains(&self, case: &PathCase, reject: Option<&Reject>) -> bool {
        let used = self.used_edges(case);
        let violated: Vec<u32> = used
            .iter()
            .filter(|&&e| {
                e != case.graph.leaf
                    && case
                        .graph
                        .edges
                        .get(e)
                        .is_some_and(|edge| !edge.violations.is_empty())
            })
            .filter_map(|&e| case.graph.pool.iter().position(|&p| p == e))
            .filter_map(|at| u32::try_from(at).ok())
            .collect();
        // The library may refuse all of them or only one.
        let left_out = |out: &[u32]| {
            let mut without = case.clone();
            without.intermediates.retain(|at| !out.contains(at));
            without.anchors.retain(|at| !out.contains(at));
            without
        };
        let mut withouts: Vec<PathCase> = Vec::new();
        if !violated.is_empty() {
            withouts.push(left_out(&violated));
        }
        if violated.len() > 1 {
            withouts.extend(violated.iter().map(|&at| left_out(&[at])));
        }
        let Some(reject) = reject else {
            return withouts.iter().any(|without| {
                self.predict(without)
                    .is_some_and(|p| p.accept == Some(true))
            });
        };
        if violation_on(case, &used, Some(reject)) {
            return true;
        }
        // What the model gives for a case changed so is the reject of a
        // rule of what is left, as the library words it, or of no issuer
        // left: an untexted Path reason for any rule would explain any
        // Path reject.
        let family = if self.webpki {
            Family::Webpki
        } else if self.bc.is_some() {
            Family::Bc
        } else {
            Family::Ossl
        };
        let gives = |case: &PathCase| {
            self.predict(case).is_some_and(|p| {
                p.accept == Some(false) && p.reasons.iter().any(|r| r.allows_as(reject, family))
            })
        };
        if withouts.iter().any(gives) {
            return true;
        }
        // A library that cannot take a violated certificate as an issuer
        // builds through another, whose own violation may be what it
        // reports. Any violation may refuse a certificate in validation,
        // which the arms above cover, but only these leave it out of the
        // search: a library that builds through it reports what that
        // certificate breaks, so another's violation would be a finding.
        let unusable: Vec<u32> = violated
            .iter()
            .copied()
            .filter(|&at| {
                usize::try_from(at)
                    .ok()
                    .and_then(|at| case.graph.pool.get(at))
                    .and_then(|&e| case.graph.edges.get(e))
                    .is_some_and(|edge| edge.violations.iter().any(|&v| refused_as_issuer(v)))
            })
            .collect();
        let mut taken_instead: Vec<PathCase> = Vec::new();
        if !unusable.is_empty() {
            taken_instead.push(left_out(&unusable));
        }
        if unusable.len() > 1 {
            taken_instead.extend(unusable.iter().map(|&at| left_out(&[at])));
        }
        if taken_instead
            .iter()
            .any(|without| violation_on(without, &self.used_edges(without), Some(reject)))
        {
            return true;
        }
        // A library that refuses a certificate for its violation while it
        // builds goes on to the other branches and may report what one of
        // them breaks: refusing its signature (BC verifies none whose TBS
        // signature algorithm is not the outer one) is a bad signature,
        // which sends the search to the other issuers of the certificate;
        // refusing it in the validation of a path (an unhandled critical
        // extension), a defect that blocks every path through it with a
        // reject of class Path (not a CA: `edge_blocks` does not ask
        // whether the certificate is an issuer), which explains a Path
        // reject only with a refusal's text.
        let broken = |defect: EdgeDefect, refuses: &dyn Fn(CertViolation) -> bool| {
            let mut broken = case.clone();
            let mut any = false;
            for &e in &used {
                if let Some(edge) = broken.graph.edges.get_mut(e)
                    && !edge.defects.contains(&defect)
                    && edge.violations.iter().any(|&v| refuses(v))
                {
                    edge.defects.push(defect);
                    any = true;
                }
            }
            any && gives(&broken)
        };
        let refusal = Reason::texts(RejectClass::Path, REFUSAL_TEXTS);
        // webpki reads the subtrees of a nameConstraints (a minimum that is
        // not zero is BadDer) only when it checks the names of a path it
        // has found, so the other branches' errors, which it ranks higher
        // (a signature that does not verify with an alternate root's key),
        // are what it reports for a certificate it refuses there.
        let reported_by_another_branch = self.webpki && reject.class == RejectClass::Signature;
        broken(EdgeDefect::BadSignature, &|v| {
            reported_by_another_branch
                || violation_classes(v, &[]).contains(&RejectClass::Signature)
        }) || ((reject.class != RejectClass::Path || refusal.allows(reject))
            && broken(EdgeDefect::NotCa, &|_| true))
    }

    /// The certificates (edges) the model's builder uses on `case`: for
    /// webpki and BC every certificate their search enters, for a modelled
    /// greedy builder the chains it builds, else every certificate.
    fn used_edges(&self, case: &PathCase) -> BTreeSet<usize> {
        let every = || (0..case.graph.edges.len()).collect();
        if self.webpki {
            return webpki_search(case).entered;
        }
        if let Some(flavour) = self.bc {
            return self.bc_entered(case, flavour);
        }
        let Builder::Greedy(Some(selection)) = self.builder else {
            return every();
        };
        let graph = &case.graph;
        let edge = |at: &u32| {
            usize::try_from(*at)
                .ok()
                .and_then(|at| graph.pool.get(at).copied())
        };
        let anchors: Vec<usize> = case.anchors.iter().filter_map(edge).collect();
        if anchors.contains(&graph.leaf) {
            return BTreeSet::from([graph.leaf]);
        }
        let untrusted: Vec<usize> = case.intermediates.iter().filter_map(edge).collect();
        self.build(case, &anchors, untrusted, selection)
            .into_iter()
            .flat_map(|(chain, _)| chain)
            .collect()
    }

    /// Whether the model says the target accepts `case`: `None` when it
    /// cannot tell (the expectation is not known, the target's selection
    /// is not modelled, the order of a library's trust store decides, or
    /// webpki's name-constraint comparisons may run out).
    #[must_use]
    pub fn predicts_accept(&self, case: &PathCase) -> Option<bool> {
        self.predict(case).and_then(|p| p.accept)
    }

    /// What the model says the target answers, or `None` for a target
    /// without a model, whatever its builder: the generic rules of a
    /// backtracking builder are not the rules of a library they were not
    /// written for.
    fn predict(&self, case: &PathCase) -> Option<Prediction> {
        if !self.modelled {
            return None;
        }
        let expected = expected_reachable(case)?;
        if let Some(flavour) = self.bc {
            return Some(self.bc_predict(case, expected, flavour));
        }
        match self.builder {
            Builder::Backtracking => Some(self.backtracking(case, expected)),
            Builder::Greedy(Some(selection)) => Some(self.greedy(case, expected, selection)),
            Builder::Greedy(None) => None,
        }
    }

    /// The reachability with keyUsage ignored (when the target does not
    /// check it) and the depth capped (when the target has a cap), and a
    /// reject for any rule that leaves no path; for webpki, the verdict and
    /// the errors of its search ([`WebpkiSearch`]), which also runs out of
    /// its budgets.
    fn backtracking(&self, case: &PathCase, expected: bool) -> Prediction {
        let counting = self.counting_graph(&case.graph);
        let blinded = |graph: &ChainGraph| {
            let mut graph = graph.clone();
            for edge in &mut graph.edges {
                edge.defects.retain(|d| *d != EdgeDefect::NoKeyCertSign);
            }
            graph
        };
        // The causes are told apart on RFC 5280's reading of the graph; the
        // verdict is the one with every deviation of the target.
        let blind = (!self.key_usage).then(|| blinded(&case.graph));
        let seen = match (&counting, &blind) {
            (Some(counting), Some(_)) => Some(blinded(counting)),
            (Some(graph), None) => Some(graph.clone()),
            (None, blind) => blind.clone(),
        };
        let capped = self.depth_cap.map(|cap| ChainContext {
            max_depth: Some(case.context.max_depth.map_or(cap, |d| d.min(cap))),
            ..case.context.clone()
        });
        let reach = |graph: &ChainGraph, context: &ChainContext| graph.reachable(context).is_ok();
        let search = self.webpki.then(|| webpki_search(case));
        let end = search.as_ref().map(|s| s.end);
        let accept = match end {
            Some(SearchEnd::ComparisonsUnbounded) => {
                return Prediction {
                    accept: None,
                    causes: vec![PathClass::ModelUndetermined(Undetermined::ComparisonBudget)],
                    reasons: Vec::new(),
                };
            }
            Some(
                SearchEnd::Budget(_)
                | SearchEnd::Exhausted
                | SearchEnd::LeafUndecodable
                | SearchEnd::LeafUnsupportedCritical,
            ) => false,
            Some(SearchEnd::Found) => case
                .context
                .peer_name
                .as_ref()
                .is_none_or(|name| case.graph.leaf_names.contains(name)),
            None => reach(
                blind.as_ref().or(counting.as_ref()).unwrap_or(&case.graph),
                capped.as_ref().unwrap_or(&case.context),
            ),
        };
        let mut causes = Vec::new();
        if accept != expected && matches!(end, Some(SearchEnd::Budget(_))) {
            causes.push(PathClass::Budget);
        } else if accept != expected && end == Some(SearchEnd::LeafUnsupportedCritical) {
            causes.push(PathClass::UnsupportedCritical);
        } else if accept != expected && end != Some(SearchEnd::LeafUndecodable) {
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
            if let Some(counting) = &counting
                && reach(counting, &case.context) != expected
            {
                causes.push(PathClass::DepthRule);
            }
            if self.webpki
                && case
                    .graph
                    .edges
                    .iter()
                    .any(crate::pki::Edge::has_critical_policy_extension)
            {
                causes.push(PathClass::UnsupportedCritical);
            }
            if let Some(search) = &search {
                causes.extend(search.name_causes.iter().copied());
            }
            if causes.is_empty() {
                // Only both together change the answer.
                causes.extend(blind.as_ref().map(|_| PathClass::KeyUsageIgnored));
                causes.extend(capped.as_ref().map(|_| PathClass::DepthCap));
                causes.extend(counting.as_ref().map(|_| PathClass::DepthRule));
            }
        }
        // Another backtracking builder may report any rule that leaves no
        // path, or no issuer. webpki returns a budget error as it is, and
        // a path it found fails only for the peer name. Otherwise it
        // reports the most specific error of all the branches it tried and
        // ranks its cap (MaximumPathDepthExceeded, Path) below every rule,
        // so a reject may be the error of a shorter branch: any rule a
        // branch broke, or the cap a branch reached. UnknownIssuer ranks
        // below every other error, so it is reported only when no branch
        // failed but for want of an issuer.
        let reasons = match &search {
            None => {
                let mut reasons = vec![Reason::class(RejectClass::Path)];
                if let Err(labels) = seen
                    .as_ref()
                    .unwrap_or(&case.graph)
                    .reachable(capped.as_ref().unwrap_or(&case.context))
                {
                    reasons.extend(labels.iter().flat_map(|l| label_reasons(l.id)));
                }
                reasons
            }
            Some(search) => match search.end {
                SearchEnd::Budget(budget) => vec![Reason::texts(RejectClass::Path, budget.error())],
                SearchEnd::Found => label_reasons(PEER_NAME_MISMATCH),
                SearchEnd::LeafUndecodable => vec![Reason::class(RejectClass::Encoding)],
                SearchEnd::LeafUnsupportedCritical => {
                    vec![Reason::texts(
                        RejectClass::Policy,
                        &["UnsupportedCriticalExtension"],
                    )]
                }
                SearchEnd::Exhausted | SearchEnd::ComparisonsUnbounded => {
                    let mut reasons: Vec<Reason> = search
                        .rules
                        .iter()
                        .flat_map(|id| label_reasons(id))
                        .collect();
                    if search.capped || search.rules.is_empty() {
                        reasons.push(Reason::class(RejectClass::Path));
                    }
                    reasons
                }
            },
        };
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
        if (self.self_signed_by_names && graph.has_canonical_name_variants())
            || (self.key_cert_sign_in_match
                && graph.edges.iter().any(|e| {
                    e.parts.tbs.subject == e.parts.tbs.issuer && e.violation_changes_key_usage()
                }))
        {
            return Prediction {
                accept: None,
                causes: vec![PathClass::ModelUndetermined(
                    Undetermined::NameOrKeyUsageForm,
                )],
                reasons: Vec::new(),
            };
        }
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
            // An untrusted certificate that looks self-signed is matched
            // against the trust store only by being the same certificate
            // (x509_vfy.c `X509_cmp(curr, issuer)`, 3.5.9 line 3522).
            let mimic = self.marks_self_signed(graph, current) && !anchors.contains(&current);
            let trusted: Vec<usize> = anchors
                .iter()
                .copied()
                .filter(|&a| !mimic && self.issued(graph, current, a))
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
            if self.marks_self_signed(graph, current) {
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

    /// Whether the library takes the certificate of `edge` for self-signed
    /// and builds no further: the entity signed itself, or
    /// [`PathClass::SelfSignedByNames`].
    fn marks_self_signed(&self, graph: &ChainGraph, edge: usize) -> bool {
        graph.edges.get(edge).is_some_and(|e| {
            e.issuer == e.subject || (self.self_signed_by_names && self.by_names(e))
        })
    }

    /// Whether the certificate has equal names and no authorityKeyIdentifier
    /// to say another key signed it, which is how EXFLAG_SS reads it:
    /// X509_check_akid compares the key identifiers only if the certificate
    /// has a subjectKeyIdentifier. AWS-LC and BoringSSL also have it fail
    /// the keyUsage check (`ku_reject` in v3_purp.c and v3_purp.cc);
    /// OpenSSL does not (`check_sig_alg_match`).
    fn by_names(&self, edge: &crate::pki::Edge) -> bool {
        edge.parts.tbs.subject == edge.parts.tbs.issuer
            && (edge.aki == AkiMode::Absent || !edge.has_subject_key_identifier())
            && !(self.key_cert_sign_in_match && edge.defects.contains(&EdgeDefect::NoKeyCertSign))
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

    /// The graph as the target counts the self-issued certificates of a
    /// path against its limits, if that differs from RFC 5280's
    /// ([`PathClass::DepthRule`]) and the graph has one.
    fn counting_graph(&self, graph: &ChainGraph) -> Option<ChainGraph> {
        let has_self_issued = graph
            .edges
            .iter()
            .any(|e| e.issuer != e.subject && e.parts.tbs.subject == e.parts.tbs.issuer);
        (self.counts != pki::SelfIssuedCounted::default() && has_self_issued).then(|| {
            let mut graph = graph.clone();
            graph.counts = self.counts;
            graph
        })
    }

    /// The graph as the target reads the policy extensions of `chain`, if
    /// that differs from the certificates' ([`PathClass::PoliciesGateMappings`]).
    fn policy_view(&self, case: &PathCase, chain: &[usize]) -> Option<ChainGraph> {
        if !self.policies_gate_mappings {
            return None;
        }
        let mut graph = case.graph.clone();
        let mut dropped = false;
        for &edge in chain {
            dropped |= graph
                .edges
                .get_mut(edge)
                .is_some_and(crate::pki::Edge::drop_extensions_read_with_policies);
        }
        dropped.then_some(graph)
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
        let mut names = names::NameVerdict::default();
        let mut depth_rule = false;
        let breaks = if trusted {
            let rfc = case.graph.check_path(chain, &case.context).err();
            let counting = self.counting_graph(&case.graph);
            let counted = counting.as_ref().map_or_else(
                || rfc.clone(),
                |graph| graph.check_path(chain, &case.context).err(),
            );
            let seen = match self.policy_view(case, chain) {
                Some(mut graph) => {
                    graph.counts = self.counts;
                    let seen = graph.check_path(chain, &case.context).err();
                    if seen.is_none() != counted.is_none() {
                        causes.push(PathClass::PoliciesGateMappings);
                    }
                    seen
                }
                None => counted,
            };
            depth_rule = rfc.is_none()
                && seen
                    .as_ref()
                    .is_some_and(|b| !b.is_empty() && b.iter().all(|l| l.id == MAX_DEPTH_EXCEEDED));
            names = self
                .names
                .judge(&case.graph.name_scan(chain), chain.len().saturating_sub(1));
            seen
        } else {
            reasons.push(Reason::class(RejectClass::Path));
            Some(Vec::new())
        };
        let not_names =
            |l: &&Label| l.id != NAME_CONSTRAINTS_EXCLUDE && l.id != NAME_CONSTRAINTS_PERMITTED;
        let valid = trusted
            && breaks
                .as_ref()
                .is_none_or(|labels| labels.iter().all(|l| !not_names(&l)))
            && !names.refused;
        if depth_rule {
            causes.push(PathClass::DepthRule);
        }
        if let Some(breaks) = breaks {
            if !depth_rule {
                causes.push(self.wrong_issuer(case, chain));
            }
            reasons.extend(
                breaks
                    .iter()
                    .filter(not_names)
                    .flat_map(|l| label_reasons(l.id)),
            );
        }
        causes.extend(names.causes.iter().copied());
        reasons.extend(names.reasons());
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
            reasons.extend(
                strict_texts(case, chain)
                    .into_iter()
                    .map(|texts| Reason::texts(RejectClass::Policy, texts)),
            );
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
            && case.graph.policy_fails_unasked(chain, &[]);
        if policy_bad {
            causes.push(PathClass::PolicyConstraintsAlways);
            reasons.push(Reason::texts(RejectClass::Path, &["explicit policy"]));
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
        let ended_by_names = chain.last().is_some_and(|&last| {
            graph.edges.get(last).is_some_and(|e| e.issuer != e.subject)
                && self.marks_self_signed(graph, last)
        });
        if ended_by_names {
            PathClass::SelfSignedByNames
        } else if self.akid && followed_decoy {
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
                EXPIRED | NOT_YET_VALID => self.anchor_validity,
                // The OpenSSL family takes a version 1 certificate that it
                // marks self-signed, which has no extensions, as a CA
                // (V1_ROOT in check_ca of v3_purp.c), but not under
                // X509_STRICT, which wants the answer 1.
                NOT_CA | NO_BASIC_CONSTRAINTS => {
                    self.anchor_basic_constraints && !self.v1_root(case, anchor)
                }
                NO_KEY_CERT_SIGN => self.anchor_basic_constraints && self.key_usage,
                _ => false,
            })
    }

    /// Whether the library takes the anchor `anchor` for a CA although it
    /// has no basicConstraints: a version 1 certificate it marks
    /// self-signed, unless strict.
    fn v1_root(&self, case: &PathCase, anchor: usize) -> bool {
        !self.strict
            && self.self_signed_by_names
            && case.graph.edges.get(anchor).is_some_and(|e| {
                matches!(
                    e.parts.tbs.version,
                    crate::pki::Version::V1 | crate::pki::Version::V1Explicit
                ) && self.marks_self_signed(&case.graph, anchor)
            })
    }

    /// The explanation of a target without a model: the classes its
    /// declaration and the case's labels allow.
    fn by_features(&self, case: &PathCase, reject: Option<&Reject>) -> Explanation {
        let accepted = reject.is_none();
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
            let every: BTreeSet<usize> = (0..case.graph.edges.len()).collect();
            if reject.is_some_and(|r| violation_on(case, &every, Some(r))) {
                classes.push(PathClass::ModelUndetermined(
                    Undetermined::CertificateViolation,
                ));
            }
        }
        Explanation::FeatureOnly(classes).normalized()
    }
}

/// Whether a certificate among `used` (edges) carries a violation that
/// could make a target reject as `reject` does ([`violation_reasons`]), or,
/// for an accept (`None`), any violation: the library may have left the
/// certificate out and built another path.
fn violation_on(case: &PathCase, used: &BTreeSet<usize>, reject: Option<&Reject>) -> bool {
    used.iter().any(|&edge| {
        let Some(certificate) = case.graph.edges.get(edge) else {
            return false;
        };
        let mut labels: Vec<&str> = case
            .graph
            .pool
            .iter()
            .position(|&e| e == edge)
            .and_then(|at| case.labels.get(at))
            .map(|labels| labels.iter().map(|l| l.id).collect())
            .unwrap_or_default();
        if case
            .graph
            .pool
            .iter()
            .position(|&e| e == edge)
            .and_then(|at| case.certs.get(at))
            .is_some_and(|der| algorithm_identifiers_differ(der))
        {
            labels.push(ALGORITHMS_DIFFER);
        }
        certificate.violations.iter().any(|&violation| {
            reject.is_none_or(|r| {
                violation_reasons(violation, &labels)
                    .iter()
                    .any(|reason| reason.allows(r))
            })
        })
    })
}

/// The catalog entries that make OpenSSL's `ossl_x509v3_cache_extensions`
/// mark a certificate it parses invalid (EXFLAG_INVALID), so that
/// `X509_check_issued` takes it as no one's issuer. Found by checking a CA
/// certificate of every entry the chains draw with the openssl 3.5.8 CLI
/// (`verify` reports "ossl_x509v3_cache_extensions:invalid certificate");
/// AWS-LC and BoringSSL, whose `x509v3_cache_extensions` derives from the
/// same code, were not checked.
const CACHE_INVALIDATING: &[&str] = &[
    "pki.crl-dp.empty-point",
    "pki.extension.duplicate",
    "pki.key-usage.empty",
];

/// Whether `violation` may keep a library from taking the certificate as
/// an issuer: an encoding deviation (OpenSSL 3.5.8 cannot parse a CA of
/// any of those the chains draw) or an entry of [`CACHE_INVALIDATING`].
fn refused_as_issuer(violation: CertViolation) -> bool {
    match violation {
        CertViolation::Encoding => true,
        CertViolation::Entry(index) => catalog()
            .get(index)
            .is_some_and(|e| CACHE_INVALIDATING.contains(&e.label.id)),
        CertViolation::Br(_) => false,
    }
}

/// The texts of a Path reject by a library that refused a certificate: it
/// found no issuer for the certificate below it, or no path ("unable to
/// get (local) issuer certificate", webpki's UnknownIssuer, BC's "No issuer
/// certificate" and "Unable to find certificate chain"), or it refused the
/// certificate for an unhandled critical extension or as a CA.
const REFUSAL_TEXTS: &[&str] = &[
    "unable to get local issuer certificate",
    "unable to get issuer certificate",
    "unhandled critical extension",
    "invalid CA certificate",
    "UnknownIssuer",
    "UnsupportedCriticalExtension",
    "No issuer certificate for certificate in certification path found",
    "Unable to find certificate chain",
    "unsupported critical extension",
];

/// Stands among the label ids of a certificate for a fact of its bytes:
/// the signature algorithm in its TBSCertificate is not the one outside it,
/// which webpki and OpenSSL refuse (SignatureAlgorithmMismatch) whatever
/// deviation, an OID's or a trailing element's, made them differ.
const ALGORITHMS_DIFFER: &str = "<algorithm-identifiers-differ>";

/// Whether the AlgorithmIdentifier in the TBSCertificate of `der` and the
/// signatureAlgorithm of the certificate are not the same bytes; `false`
/// for what cannot be read.
fn algorithm_identifiers_differ(der: &[u8]) -> bool {
    use crate::asn1::{Body, EncodeLimits, Limits, encode, parse};
    let node = |n: &crate::asn1::Node| encode(n, &EncodeLimits::default()).ok();
    let Some(root) = parse(der, Limits::default())
        .ok()
        .and_then(|parsed| parsed.to_node())
    else {
        return false;
    };
    let Body::Constructed(parts) = &root.body else {
        return false;
    };
    let (Some(tbs), Some(outer)) = (parts.first(), parts.get(1)) else {
        return false;
    };
    let Body::Constructed(fields) = &tbs.body else {
        return false;
    };
    // After the optional [0] version and the serial number.
    let inner = fields
        .iter()
        .find(|field| field.tag.class == crate::asn1::Class::Universal && field.tag.number == 16);
    match (inner.and_then(node), node(outer)) {
        (Some(inner), Some(outer)) => inner != outer,
        _ => false,
    }
}

/// The reasons a library may give for rejecting because of `violation` on
/// a certificate with the label ids `labels`: each class of
/// [`violation_classes`], Path only with a text of a refusal
/// ([`REFUSAL_TEXTS`]) or of the violation's own family (BoringSSL's
/// "invalid or inconsistent certificate policy extension", BC's for a
/// public key or a name constraints extension it cannot read), not for a
/// rule of the path (a pathLen, a name constraint) that the certificate's
/// violation does not break; and for a malformed dNSName webpki's Name
/// reject of it (MalformedDnsIdentifier), not any name error.
fn violation_reasons(violation: CertViolation, labels: &[&str]) -> Vec<Reason> {
    let id = match violation {
        CertViolation::Entry(index) => catalog().get(index).map_or("", |e| e.label.id),
        CertViolation::Encoding | CertViolation::Br(_) => "",
    };
    let family = match violation {
        CertViolation::Encoding => "",
        CertViolation::Entry(_) => id.split('.').nth(1).unwrap_or(""),
        // A Baseline Requirements entry is of the family of its rule.
        CertViolation::Br(_) => "",
    };
    let own: &'static [&'static str] = match family {
        // BC checks RFC 5280 6.1.4 (a) on every CA of a path, whether or
        // not the request asks for policy processing, which the
        // reachability of a case applies only when it does.
        "policy-mappings" => &[
            "invalid or inconsistent certificate policy extension",
            "IssuerDomainPolicy is anyPolicy",
            "SubjectDomainPolicy is anyPolicy",
        ],
        "certificate-policies" | "policy-constraints" | "inhibit-any-policy" => {
            &["invalid or inconsistent certificate policy extension"]
        }
        // bcprov reads GeneralSubtrees as SIZE (1..MAX) and refuses a CA
        // whose permittedSubtrees or excludedSubtrees is empty.
        "name-constraints" => &["Name constraints extension could not be decoded"],
        "spki" => &[
            "Unable to parse public key",
            "failed to recover public key",
            "Invalid point",
            // bc-fips reading a DSA key, an INTEGER, as the structure of
            // the key of the algorithm the identifier names.
            "unknown object in getInstance",
        ],
        _ => &[],
    };
    // webpki reads the dNSNames of every certificate of a path to check
    // them against the name constraints above it.
    let malformed_dns = matches!(id, "pki.san.dns-not-ia5" | "pki.san.dns-space");
    let name = malformed_dns.then(|| Reason::texts(RejectClass::Name, &["MalformedDnsIdentifier"]));
    violation_classes(violation, labels)
        .into_iter()
        .flat_map(|class| {
            if class == RejectClass::Path {
                vec![
                    Reason::texts(class, REFUSAL_TEXTS),
                    Reason::texts(class, own),
                ]
                .into_iter()
                .filter(|r| !r.texts.is_empty())
                .collect()
            } else {
                vec![Reason::class(class)]
            }
        })
        .chain(name)
        .collect()
}

/// The reject classes a library may give for `violation` on a certificate
/// with the label ids `labels`, as the targets were seen to (one violation
/// per chain, 6000 chains each of straight, deep, BR and defective chains,
/// the path targets). Path for each: a library that refuses to read a
/// certificate, or to take it as an issuer, finds no path, and the shims
/// class an unhandled critical extension as Path ([`violation_reasons`]
/// asks for a refusal's text). Then: the parse and profile rules of the
/// certificate as a whole are Encoding, Structure, Policy (webpki's
/// UnsupportedCertVersion, TrailingData) or Other (a key that does not
/// decode), and an SPKI also Signature (a key BC cannot read verifies
/// nothing below it); the time rules Time or Encoding; the signature
/// rules Signature, Algorithm or Policy (OpenSSL's "signature algorithm
/// mismatch"); of the extensions, basicConstraints, subjectAltName and
/// nameConstraints Policy (OpenSSL's X509_STRICT) or Structure (an
/// extension BoringSSL and AWS-LC flag invalid), keyUsage and
/// extKeyUsage Usage, a critical authorityInfoAccess or
/// subjectKeyIdentifier and a missing authorityKeyIdentifier Policy
/// (webpki's UnsupportedCriticalExtension, OpenSSL's X509_STRICT), and
/// the rest (crlDistributionPoints, certificatePolicies) none but Path; an
/// encoding deviation Encoding, Structure, Policy, Other or Signature,
/// with Time for one in a time and Algorithm for one in an OID or one that
/// makes the two algorithm identifiers of the certificate differ.
fn violation_classes(violation: CertViolation, labels: &[&str]) -> Vec<RejectClass> {
    use RejectClass::{
        Algorithm, Encoding, Other, Path, Policy, Signature, Structure, Time, Usage,
    };
    let mut classes = vec![Path];
    let id = match violation {
        CertViolation::Encoding => {
            classes.extend([Encoding, Structure, Policy, Other, Signature]);
            if labels.iter().any(|l| l.starts_with("asn1.time.")) {
                classes.push(Time);
            }
            if labels.iter().any(|l| l.starts_with("asn1.oid."))
                || labels.contains(&ALGORITHMS_DIFFER)
            {
                classes.push(Algorithm);
            }
            return classes;
        }
        CertViolation::Entry(index) => catalog().get(index).map_or("", |e| e.label.id),
        CertViolation::Br(index) => {
            let id = br_catalog().get(index).map_or("", |e| e.label.id);
            let has = |part: &str| id.contains(part);
            let more: &[RejectClass] = if has("validity") || has("not-before") {
                &[Time, Encoding]
            } else if has("key-usage") || has("eku") {
                &[Usage]
            } else if has("signature") || has("br.key.") {
                &[Signature, Algorithm, Policy, Encoding, Structure, Other]
            } else if has("serial") || has("version") || has("unique-id") || has("extension") {
                &[Encoding, Structure, Policy, Other]
            } else if has("ski") || has("aki") || has("aia") {
                &[Policy]
            } else if has("basic-constraints") || has("san") || has("name") || has("subject") {
                &[Policy, Structure]
            } else {
                &[]
            };
            classes.extend_from_slice(more);
            return classes;
        }
    };
    let family = id.split('.').nth(1).unwrap_or("");
    classes.extend_from_slice(match family {
        "time" => &[Time, Encoding][..],
        "signature" | "algorithm" => &[Signature, Algorithm, Policy],
        "version" | "unique-id" | "extension" | "serial" => &[Encoding, Structure, Policy, Other],
        "spki" => &[Encoding, Structure, Policy, Other, Signature],
        // bcprov refuses to parse a certificate with an empty issuer name.
        "name" if id == pki::EMPTY_RDN.id || id == pki::EMPTY_ISSUER.id => &[Encoding, Structure],
        "name" => &[],
        "basic-constraints" | "san" | "name-constraints" => &[Policy, Structure],
        "key-usage" | "ext-key-usage" => &[Usage],
        "aia" | "ski" | "aki" => &[Policy],
        _ => &[],
    });
    classes
}

/// How webpki's search of a case ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SearchEnd {
    /// At a path whose signatures and name constraints hold (the peer name
    /// is checked after the search).
    Found,
    /// Every branch failed.
    Exhausted,
    /// This budget ran out.
    Budget(WebpkiBudget),
    /// The bound of the name-constraint comparisons exceeds their budget,
    /// so whether it runs out is not known.
    ComparisonsUnbounded,
    /// The leaf has a subjectAltName or nameConstraints that cannot be
    /// read, so webpki does not decode it (BadDer).
    LeafUndecodable,
    /// The leaf marks a policy extension critical (UnsupportedCriticalExtension).
    LeafUnsupportedCritical,
}

/// What webpki 0.103.17's path search (verify_cert.rs `build_chain_inner`)
/// does on a case, in its order: from the leaf, it checks each certificate
/// on its own (validity, basicConstraints with the pathLenConstraint, the
/// purpose; keyUsage is ignored) and stops the branch at the first that
/// fails; then it tries the offered anchors of the issuer's name in order,
/// checking the signatures from the head down to the leaf (each one
/// consuming one of the signature budget before it is verified, the first
/// bad one ending the try) and the name constraints of the anchor and of
/// every certificate of the path over the ones below it; then the offered
/// intermediates of that name in order, leaving out one whose key and name
/// a certificate of the path has (RFC 4158 5.2), each consuming one
/// path-building call before the push, which fails past six
/// intermediates. It stops at the first path that holds and at the first
/// budget that runs out (the consumption that finds it at 0), which ends
/// the search with that error.
///
/// The signatures and calls are counted exactly. The name-constraint
/// comparisons are an upper bound: each constraint holder costs its
/// subtrees for each subjectAltName and the directoryName of each
/// certificate below it, where webpki stops at the first violation.
struct WebpkiSearch {
    end: SearchEnd,
    signatures: u64,
    calls: u64,
    comparisons: u64,
    /// The ids of the rules the branches it tried broke: the errors it may
    /// report, since it reports the most specific error of all of them.
    rules: BTreeSet<&'static str>,
    /// Why a path that RFC 5280 lets through was refused for its names.
    name_causes: BTreeSet<PathClass>,
    /// Whether a branch reached the cap of six intermediates.
    capped: bool,
    /// The certificates (edges) the search entered, the leaf first.
    entered: BTreeSet<usize>,
}

/// [`WebpkiSearch`] of `case`, over its anchors and intermediates in the
/// order the request gives them.
fn webpki_search(case: &PathCase) -> WebpkiSearch {
    let graph = &case.graph;
    let decodable = |edge: usize| {
        graph.edges.get(edge).is_some_and(|e| {
            e.subject_alt_name_count().is_some()
                && e.name_constraint_subtree_count().is_some()
                && !e.has_critical_policy_extension()
        })
    };
    // The adapter leaves out an anchor or intermediate webpki cannot
    // decode, or that is not version 3 (`version3` of cert.rs). An anchor
    // that fails there is read by a parser for version 1 certificates
    // (`extract_trust_anchor_from_v1_cert_der`), which takes the implicit
    // encoding if nothing follows the key: an anchor of that kind is kept.
    let edges = |list: &[u32], anchors: bool| -> Vec<usize> {
        list.iter()
            .filter_map(|&at| {
                usize::try_from(at)
                    .ok()
                    .and_then(|at| graph.pool.get(at).copied())
            })
            .filter(|&edge| {
                let tbs = &graph.edges[edge].parts.tbs;
                let bare_v1 = tbs.version == crate::pki::Version::V1
                    && tbs.extensions.is_empty()
                    && tbs.issuer_unique_id.is_none()
                    && tbs.subject_unique_id.is_none();
                decodable(edge) && (tbs.version == crate::pki::Version::V3 || anchors && bare_v1)
            })
            .collect()
    };
    let walk = Walk {
        graph,
        context: &case.context,
        anchors: edges(&case.anchors, true),
        intermediates: edges(&case.intermediates, false),
    };
    let mut search = WebpkiSearch {
        end: SearchEnd::Exhausted,
        signatures: 0,
        calls: 0,
        comparisons: 0,
        rules: BTreeSet::new(),
        name_causes: BTreeSet::new(),
        capped: false,
        entered: BTreeSet::from([graph.leaf]),
    };
    let leaf = graph.edges.get(graph.leaf);
    search.end = if leaf.is_some_and(|e| e.has_critical_policy_extension()) {
        SearchEnd::LeafUnsupportedCritical
    } else if decodable(graph.leaf) {
        walk.from(&mut vec![graph.leaf], 0, &mut search)
    } else {
        SearchEnd::LeafUndecodable
    };
    search
}

/// What webpki's search walks over.
struct Walk<'a> {
    graph: &'a ChainGraph,
    context: &'a ChainContext,
    anchors: Vec<usize>,
    intermediates: Vec<usize>,
}

impl Walk<'_> {
    fn edge(&self, edge: usize) -> Option<&crate::pki::Edge> {
        self.graph.edges.get(edge)
    }

    /// The search from the head of `path`, with `sub_cas` intermediates
    /// below it: `Exhausted` when this branch fails.
    fn from(&self, path: &mut Vec<usize>, sub_cas: usize, search: &mut WebpkiSearch) -> SearchEnd {
        let Some(&head) = path.last() else {
            return SearchEnd::Exhausted;
        };
        let Some(certificate) = self.edge(head) else {
            return SearchEnd::Exhausted;
        };
        search.entered.insert(head);
        let mut blocks: Vec<&'static str> = self
            .graph
            .edge_blocks(head, self.context)
            .iter()
            .map(|l| l.id)
            .filter(|&id| id != NO_KEY_CERT_SIGN)
            .collect();
        if path.len() > 1
            && certificate
                .path_len
                .is_some_and(|limit| u64::try_from(sub_cas).is_ok_and(|n| n > limit))
        {
            blocks.push(PATH_LEN_EXCEEDED);
        }
        if !blocks.is_empty() {
            search.rules.extend(blocks);
            return SearchEnd::Exhausted;
        }
        let issuer = &certificate.parts.tbs.issuer;
        for &anchor in &self.anchors {
            if self
                .edge(anchor)
                .is_none_or(|a| &a.parts.tbs.subject != issuer)
            {
                continue;
            }
            match self.try_anchor(path, anchor, search) {
                SearchEnd::Exhausted => {}
                end => return end,
            }
        }
        let next_sub_cas = if path.len() > 1 { sub_cas + 1 } else { sub_cas };
        for &next in &self.intermediates {
            let Some(candidate) = self.edge(next) else {
                continue;
            };
            if &candidate.parts.tbs.subject != issuer
                || path.iter().any(|&e| self.same_key_and_name(e, next))
            {
                continue;
            }
            if search.calls == WebpkiBudget::Calls.size() {
                return SearchEnd::Budget(WebpkiBudget::Calls);
            }
            search.calls += 1;
            // webpki's push fails past MAX_SUB_CA_COUNT, after the call.
            if path.len() > usize::from(WEBPKI_MAX_INTERMEDIATES) {
                search.capped = true;
                continue;
            }
            path.push(next);
            let end = self.from(path, next_sub_cas, search);
            path.pop();
            if end != SearchEnd::Exhausted {
                return end;
            }
        }
        SearchEnd::Exhausted
    }

    /// webpki's try of `anchor` over `path`: its signatures from the head
    /// down, then the name constraints (check_signed_chain,
    /// check_signed_chain_name_constraints).
    fn try_anchor(&self, path: &[usize], anchor: usize, search: &mut WebpkiSearch) -> SearchEnd {
        let mut signer = anchor;
        for &certificate in path.iter().rev() {
            if search.signatures == WebpkiBudget::Signatures.size() {
                return SearchEnd::Budget(WebpkiBudget::Signatures);
            }
            search.signatures += 1;
            if !self.signs(signer, certificate) {
                search.rules.insert(BAD_SIGNATURE);
                return SearchEnd::Exhausted;
            }
            signer = certificate;
        }
        // The anchor's constraints apply to the whole path, each
        // certificate's to the ones below it.
        let mut bound: u64 = 0;
        for (below, &holder) in path.iter().chain([&anchor]).enumerate().skip(1) {
            // webpki_search left out the certificates whose counts
            // cannot be read.
            let subtrees = self
                .edge(holder)
                .and_then(crate::pki::Edge::name_constraint_subtree_count)
                .unwrap_or(0);
            for &certificate in path.iter().take(below) {
                let names = self
                    .edge(certificate)
                    .and_then(crate::pki::Edge::subject_alt_name_count)
                    .unwrap_or(0);
                let cost = u64::try_from(subtrees.saturating_mul(names.saturating_add(1)))
                    .unwrap_or(u64::MAX);
                bound = bound.saturating_add(cost);
            }
        }
        search.comparisons = search.comparisons.saturating_add(bound);
        if search.comparisons > WebpkiBudget::Comparisons.size() {
            return SearchEnd::ComparisonsUnbounded;
        }
        let mut chain = path.to_vec();
        chain.push(anchor);
        let verdict =
            NameRules::webpki().judge(&self.graph.name_scan(&chain), chain.len().saturating_sub(1));
        if verdict.refused {
            // Every refusal is NameConstraintViolation, which either rule
            // gives.
            search.rules.insert(NAME_CONSTRAINTS_EXCLUDE);
            search.name_causes.extend(verdict.causes);
            return SearchEnd::Exhausted;
        }
        SearchEnd::Found
    }

    /// Whether the key of `signer`'s subject made the signature of
    /// `certificate`.
    fn signs(&self, signer: usize, certificate: usize) -> bool {
        let key = |entity: usize| self.graph.entities.get(entity).map(|e| e.key);
        match (self.edge(signer), self.edge(certificate)) {
            (Some(signer), Some(certificate)) => {
                let signed_by =
                    key(certificate.issuer).map(|k| (k.0, certificate.parts.issuer_index));
                signed_by.is_some()
                    && signed_by == key(signer.subject)
                    && certificate.signature_intact()
            }
            _ => false,
        }
    }

    /// Whether the certificates of `a` and `b` have the same subject name
    /// and key, webpki's loop check.
    fn same_key_and_name(&self, a: usize, b: usize) -> bool {
        let key = |entity: usize| self.graph.entities.get(entity).map(|e| e.key);
        match (self.edge(a), self.edge(b)) {
            (Some(a), Some(b)) => {
                a.parts.tbs.subject == b.parts.tbs.subject && key(a.subject) == key(b.subject)
            }
            _ => false,
        }
    }
}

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

/// Whether OpenSSL's `X509_STRICT` checks refuse a certificate of `chain`
/// (edges, anchor last): a CA without keyUsage anywhere, a missing AKI key
/// identifier below the last, a CA without a subjectKeyIdentifier.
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
        #[cfg(feature = "ed25519")]
        KeyKind::X25519 => KeyKind::X25519,
        #[cfg(feature = "ed25519")]
        KeyKind::X448 => KeyKind::X448,
    }
}

#[cfg(all(test, feature = "ed25519"))]
mod tests {
    use super::*;
    use crate::engine::{Budget, TestCase};
    use crate::pki::{Anchor, ChainProfile, Expectation, KeyPool, SEARCH_LIMIT, oid};
    use certfuzz_adapter::{CONTRACT_VERSION, Capabilities, Op};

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
        Feature::NameConstraintsDns,
        Feature::NameConstraintsEmail,
        Feature::NameConstraintsDn,
        Feature::NameConstraintsUri,
    ];

    /// What the OpenSSL-family shims that enforce iPAddress constraints
    /// declare more (BoringSSL does not).
    fn with_ip(features: &[Feature]) -> Vec<Feature> {
        features
            .iter()
            .copied()
            .chain([Feature::NameConstraintsIp])
            .collect()
    }

    fn webpki() -> TargetModel {
        TargetModel::of(&handshake(
            WEBPKI,
            "",
            &[
                Feature::AnchorOfferedAsIntermediate,
                Feature::CaCertAsAnchor,
                Feature::BacktrackingPathBuilder,
                Feature::ReportsChain,
                Feature::NameConstraintsDns,
                Feature::NameConstraintsIp,
            ],
        ))
    }

    fn aws_lc() -> TargetModel {
        TargetModel::of(&handshake("aws-lc", "PARTIAL_CHAIN", &with_ip(OSSL)))
    }

    fn openssl() -> TargetModel {
        TargetModel::of(&handshake(
            "openssl",
            "PARTIAL_CHAIN X509_STRICT",
            &with_ip(OSSL),
        ))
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

    /// The case of `seed` of the profile of [`find`].
    fn find_seeded(seed: u64, depth: u8, defects: u8, extras: u8) -> Option<PathCase> {
        let pool = KeyPool::new(41);
        ChainProfile::new(vec![KeyKind::Ed25519])
            .expect("kinds")
            .with_depth_max(depth)
            .with_defects_max(defects)
            .with_extras_max(extras)
            .generate(&mut TestCase::random(seed, Budget::default()), &pool)
            .ok()
    }

    fn reachable(case: &PathCase) -> bool {
        matches!(case.expected, Expectation::Reachable(_))
    }

    /// A backtracking target of a name the classifier does not know gets
    /// no prediction, so its divergences are explained by its features
    /// alone and flagged, and it is never contradicted: an accept through
    /// a CA without keyCertSign is feature-only, not a prediction of the
    /// generic backtracking rules.
    #[test]
    fn an_unnamed_backtracking_target_gets_no_prediction() {
        let case = find(2, 1, 0, |c| {
            matches!(&c.expected, Expectation::Unreachable(l)
                if l.len() == 1 && l[0].id == NO_KEY_CERT_SIGN)
                && c.context.peer_name.is_none()
        });
        let other = TargetModel::of(&handshake("other", "", &[Feature::BacktrackingPathBuilder]));
        assert!(!other.is_modelled());
        assert_eq!(other.predicts_accept(&case), None);
        assert!(!other.contradicts(&case, None));
        assert_eq!(
            other.explain_verdict(&case, None),
            Explanation::FeatureOnly(vec![PathClass::KeyUsageIgnored])
        );
    }

    fn has_defect(case: &PathCase, defect: EdgeDefect) -> bool {
        case.graph.edges.iter().any(|e| e.defects.contains(&defect))
    }

    /// A reachable case with a stimulus that permits the leaf, whose leaf
    /// has a name that `names` picks, and nothing else to explain.
    fn permitted_leaf(names: impl Fn(&[crate::pki::PeerName]) -> bool) -> PathCase {
        find(4, 2, 0, |c| {
            reachable(c)
                && has_defect(c, EdgeDefect::NameConstraintsPermitsLeaf)
                && names(&c.graph.leaf_names)
                && c.graph.leaf_uri.is_none()
                && c.context.peer_name.is_none()
                && c.context.max_depth.is_none()
                && c.context.policy.is_none()
                && c.context.purpose.is_none()
                && c.graph.edges.iter().all(|e| {
                    e.defects.iter().all(|d| {
                        matches!(
                            d,
                            EdgeDefect::NameConstraintsPermitsLeaf | EdgeDefect::CaNoKeyUsage
                        )
                    })
                })
        })
    }

    #[test]
    fn webpki_refuses_an_email_name_that_a_permitting_subtree_would_let_through() {
        use crate::pki::PeerName;
        let case = permitted_leaf(|n| {
            n.iter().any(|n| matches!(n, PeerName::Email(_)))
                && !n.iter().any(|n| matches!(n, PeerName::Ip(_)))
        });
        assert_eq!(webpki().predicts_accept(&case), Some(false));
        let reject = rejected(RejectClass::Path, "NameConstraintViolation");
        assert_eq!(
            webpki().explain_verdict(&case, Some(&reject)),
            expected(&[PathClass::NameConstraintsFailClosed])
        );
        // The libraries that match rfc822Name constraints take it.
        for model in [aws_lc(), openssl(), boringssl()] {
            assert_eq!(model.predicts_accept(&case), Some(true));
        }
    }

    #[test]
    fn boringssl_refuses_an_address_that_a_permitting_subtree_would_let_through() {
        use crate::pki::PeerName;
        let case = permitted_leaf(|n| {
            n.iter().any(|n| matches!(n, PeerName::Ip(_)))
                && !n.iter().any(|n| matches!(n, PeerName::Email(_)))
        });
        assert_eq!(boringssl().predicts_accept(&case), Some(false));
        let reject = rejected(RejectClass::Path, "unsupported name constraint type");
        assert_eq!(
            boringssl().explain_verdict(&case, Some(&reject)),
            expected(&[PathClass::NameConstraintsFailClosed])
        );
        // The text is BoringSSL's own: another is no explanation.
        let other = rejected(RejectClass::Path, "permitted subtree violation");
        assert_eq!(
            boringssl().explain_verdict(&case, Some(&other)),
            Explanation::Unexplained
        );
        for model in [webpki(), aws_lc(), openssl()] {
            assert_eq!(model.predicts_accept(&case), Some(true));
        }
    }

    #[test]
    fn boringssl_refuses_a_leaf_without_a_san_under_name_constraints() {
        // The leaf names itself by its commonName alone.
        let case = find(4, 1, 0, |c| {
            reachable(c)
                && has_defect(c, EdgeDefect::NameConstraintsCommonName)
                && c.graph.leaf_names.is_empty()
                && c.graph.leaf_uri.is_none()
                && c.context.peer_name.is_none()
                && c.context.max_depth.is_none()
                && c.context.policy.is_none()
                && c.context.purpose.is_none()
                && c.graph.edges.iter().all(|e| {
                    e.defects
                        .iter()
                        .all(|d| matches!(d, EdgeDefect::NameConstraintsCommonName))
                })
        });
        assert_eq!(boringssl().predicts_accept(&case), Some(false));
        let reject = rejected(
            RejectClass::Path,
            "Issuer has name constraints but leaf has no SANs",
        );
        assert_eq!(
            boringssl().explain_verdict(&case, Some(&reject)),
            expected(&[PathClass::NameConstraintsWithoutSan])
        );
        // Neither RFC 5280 nor the others match the commonName.
        for model in [webpki(), aws_lc(), openssl()] {
            assert_eq!(model.predicts_accept(&case), Some(true));
        }
    }

    /// A case of a straight chain with one violation, the entry of `id`,
    /// and what it expects.
    fn violated(id: &str, keep: impl Fn(&PathCase) -> bool) -> PathCase {
        let pool = KeyPool::new(41);
        let profile = ChainProfile::new(vec![KeyKind::Ed25519])
            .expect("kinds")
            .with_defects_max(0)
            .with_extras_max(0)
            .with_violations_max(1);
        let entry = crate::pki::catalog()
            .iter()
            .position(|e| e.label.id == id)
            .map(crate::pki::CertViolation::Entry)
            .expect("an entry");
        (0..4000)
            .filter_map(|seed| {
                profile
                    .generate(&mut TestCase::random(seed, Budget::default()), &pool)
                    .ok()
            })
            .find(|case| {
                case.graph.edges.iter().any(|e| e.violations == [entry])
                    && case.context.purpose.is_none()
                    && case.context.peer_name.is_none()
                    && case.context.max_depth.is_none()
                    && case.context.policy.is_none()
                    && keep(case)
            })
            .expect("a case")
    }

    #[test]
    fn a_reject_of_a_case_with_a_violation_is_undetermined_and_an_accept_is_not() {
        let undetermined = expected(&[PathClass::ModelUndetermined(
            Undetermined::CertificateViolation,
        )]);
        // A profile rule section 6 does not check: the models predict an
        // accept, and a library that enforces the rule rejects.
        let case = violated("pki.aia.critical", reachable);
        let reject = rejected(RejectClass::Path, "unhandled critical extension");
        for model in [
            webpki(),
            aws_lc(),
            openssl(),
            boringssl(),
            bcprov(),
            bc_fips(),
        ] {
            assert_eq!(model.predicts_accept(&case), Some(true));
            assert_eq!(model.explain_verdict(&case, Some(&reject)), undetermined);
            assert!(undetermined.is_flagged());
            assert!(!model.contradicts(&case, Some(&reject)));
            assert!(!model.contradicts(&case, None));
        }
        let other = TargetModel::of(&handshake("other", "", &[]));
        assert_eq!(
            other.explain_verdict(&case, Some(&reject)),
            Explanation::FeatureOnly(vec![PathClass::ModelUndetermined(
                Undetermined::CertificateViolation
            )])
        );
        // Without the violation the same reject is unexplained.
        let mut plain = case.clone();
        for edge in &mut plain.graph.edges {
            edge.violations.clear();
        }
        for model in [
            webpki(),
            aws_lc(),
            openssl(),
            boringssl(),
            bcprov(),
            bc_fips(),
        ] {
            assert_eq!(
                model.explain_verdict(&plain, Some(&reject)),
                Explanation::Unexplained
            );
            assert!(model.contradicts(&plain, Some(&reject)));
        }
        // A reject of a class the violation could not cause stays
        // unexplained: a peer name (Name), or a time when no violation
        // touches the validity.
        for unrelated in [
            rejected(RejectClass::Name, "peer name mismatch"),
            rejected(RejectClass::Time, "certificate has expired"),
        ] {
            for model in [
                webpki(),
                aws_lc(),
                openssl(),
                boringssl(),
                bcprov(),
                bc_fips(),
                other.clone(),
            ] {
                assert_eq!(
                    model.explain_verdict(&case, Some(&unrelated)),
                    Explanation::Unexplained,
                    "{unrelated:?}"
                );
            }
        }
        // A violation that breaks a rule of section 6 is expected to stop
        // the path; an accept stays unexplained.
        // A reject for a reason the model does not give but the violation
        // could cause does not contradict it either; one the violation
        // could not cause does.
        let blocked = violated("pki.signature.stale", |c| !reachable(c));
        let unread = rejected(RejectClass::Policy, "signature algorithm mismatch");
        let unrelated = rejected(RejectClass::Encoding, "not DER");
        for model in [
            webpki(),
            aws_lc(),
            openssl(),
            boringssl(),
            bcprov(),
            bc_fips(),
        ] {
            assert_eq!(model.predicts_accept(&blocked), Some(false));
            assert_eq!(
                model.explain_verdict(&blocked, None),
                Explanation::Unexplained
            );
            assert!(!model.contradicts(&blocked, Some(&unread)));
            assert!(model.contradicts(&blocked, Some(&unrelated)));
            let mut plain = blocked.clone();
            for edge in &mut plain.graph.edges {
                edge.violations.clear();
            }
            assert!(model.contradicts(&plain, Some(&unread)));
        }
    }

    #[test]
    fn a_violation_off_the_path_the_model_builds_explains_no_reject() {
        let aia = crate::pki::catalog()
            .iter()
            .position(|e| e.label.id == "pki.aia.critical")
            .map(crate::pki::CertViolation::Entry)
            .expect("an entry");
        let reject = rejected(RejectClass::Path, "unhandled critical extension");
        let undetermined = expected(&[PathClass::ModelUndetermined(
            Undetermined::CertificateViolation,
        )]);
        for model in [
            webpki(),
            aws_lc(),
            openssl(),
            boringssl(),
            bcprov(),
            bc_fips(),
        ] {
            // A reachable case the model accepts with a certificate its
            // builder does not use.
            let case = find(4, 0, 2, |c| {
                reachable(c)
                    && model.predicts_accept(c) == Some(true)
                    && model.used_edges(c).len() < c.graph.edges.len()
            });
            let used = model.used_edges(&case);
            let unused = (0..case.graph.edges.len())
                .find(|e| !used.contains(e))
                .expect("an unused certificate");
            let on = *used.iter().next().expect("the leaf");
            let mut off_path = case.clone();
            off_path.graph.edges[unused].violations = vec![aia];
            assert_eq!(
                model.explain_verdict(&off_path, Some(&reject)),
                Explanation::Unexplained
            );
            let mut on_path = case.clone();
            on_path.graph.edges[on].violations = vec![aia];
            assert_eq!(model.explain_verdict(&on_path, Some(&reject)), undetermined);
        }
    }

    #[test]
    fn a_reject_of_the_paths_left_without_a_violated_certificate_is_undetermined() {
        let ski = crate::pki::catalog()
            .iter()
            .position(|e| e.label.id == "pki.ski.critical")
            .map(crate::pki::CertViolation::Entry)
            .expect("an entry");
        let model = webpki();
        let left_out = |case: &PathCase, edge: usize| {
            let at = case.graph.pool.iter().position(|&e| e == edge);
            let mut without = case.clone();
            without
                .intermediates
                .retain(|&i| usize::try_from(i).ok() != at);
            without
        };
        // A reachable case where leaving out one certificate webpki's
        // search enters leaves a path with a bad signature (a decoy).
        let (case, edge) = (0..20000)
            .find_map(|seed| {
                let case = find_seeded(seed, 4, 0, 2)?;
                if !reachable(&case) || model.predicts_accept(&case) != Some(true) {
                    return None;
                }
                let edge = model.used_edges(&case).into_iter().find(|&e| {
                    e != case.graph.leaf
                        && model.predict(&left_out(&case, e)).is_some_and(|p| {
                            p.accept == Some(false)
                                && p.reasons.iter().all(|r| r.class == RejectClass::Signature)
                        })
                })?;
                Some((case, edge))
            })
            .expect("a case");
        let signature = rejected(RejectClass::Signature, "InvalidSignatureForPublicKey");
        let mut violated = case.clone();
        violated.graph.edges[edge].violations = vec![ski];
        assert_eq!(
            model.explain_verdict(&violated, Some(&signature)),
            expected(&[PathClass::ModelUndetermined(
                Undetermined::CertificateViolation
            )])
        );
        assert_eq!(
            model.explain_verdict(&violated, Some(&rejected(RejectClass::Name, "x"))),
            Explanation::Unexplained
        );
        assert_eq!(
            model.explain_verdict(&case, Some(&signature)),
            Explanation::Unexplained
        );
    }

    /// OpenSSL takes no certificate whose extensions it cannot cache as an
    /// issuer (an empty DistributionPoint makes it invalid), so it builds
    /// through the other namesake and reports that one's violation: the
    /// path left without the refused certificate explains the reject.
    #[test]
    fn a_violation_on_the_issuer_taken_instead_of_a_violated_one_is_undetermined() {
        for id in CACHE_INVALIDATING {
            assert!(
                crate::pki::catalog().iter().any(|e| e.label.id == *id),
                "{id} is not a catalog entry"
            );
        }
        let entry = |id: &str| {
            crate::pki::catalog()
                .iter()
                .position(|e| e.label.id == id)
                .map(crate::pki::CertViolation::Entry)
                .expect("an entry")
        };
        let (empty_point, not_critical) = (
            entry("pki.crl-dp.empty-point"),
            entry("pki.basic-constraints.ca-not-critical"),
        );
        let model = openssl();
        let left_out = |case: &PathCase, edge: usize| {
            let at = case.graph.pool.iter().position(|&e| e == edge);
            let mut without = case.clone();
            without
                .intermediates
                .retain(|&i| usize::try_from(i).ok() != at);
            without
        };
        // A case the model accepts where leaving out an intermediate of
        // its chain makes it build through one it did not use.
        let (case, refused, taken) = (0..4000)
            .find_map(|seed| {
                let case = find_seeded(seed, 4, 0, 2)?;
                if model.predicts_accept(&case) != Some(true) {
                    return None;
                }
                let used = model.used_edges(&case);
                used.iter().copied().find_map(|e| {
                    if e == case.graph.leaf
                        || case.anchors.iter().any(|&a| {
                            usize::try_from(a).ok().and_then(|a| case.graph.pool.get(a)) == Some(&e)
                        })
                    {
                        return None;
                    }
                    let other = model
                        .used_edges(&left_out(&case, e))
                        .into_iter()
                        .find(|o| !used.contains(o))?;
                    Some((case.clone(), e, other))
                })
            })
            .expect("a case");
        let reject = rejected(
            RejectClass::Policy,
            "Basic Constraints of CA cert not marked critical",
        );
        let mut violated = case.clone();
        violated.graph.edges[refused].violations = vec![empty_point];
        violated.graph.edges[taken].violations = vec![not_critical];
        assert_eq!(
            model.explain_verdict(&violated, Some(&reject)),
            expected(&[PathClass::ModelUndetermined(
                Undetermined::CertificateViolation
            )])
        );
        // A violation that does not keep OpenSSL from taking the first
        // issuer explains no reject that names the other one.
        let other_purpose = crate::pki::br_catalog()
            .iter()
            .position(|e| e.label.id == "br.eku.other-purpose")
            .map(crate::pki::CertViolation::Br)
            .expect("an entry");
        let mut usable = violated.clone();
        usable.graph.edges[refused].violations = vec![other_purpose];
        assert_eq!(
            model.explain_verdict(&usable, Some(&reject)),
            Explanation::Unexplained
        );
        // Without the violation on the certificate taken instead, nothing
        // explains it.
        violated.graph.edges[taken].violations.clear();
        assert_eq!(
            model.explain_verdict(&violated, Some(&reject)),
            Explanation::Unexplained
        );
    }

    /// BC refuses a CA whose policyMappings maps anyPolicy (RFC 5280 6.1.4
    /// (a)) even when the request asks for no policy processing, for which
    /// the case's path stays reachable: the violation explains that reject
    /// on a certificate BC's search enters.
    #[test]
    fn a_mapping_of_any_policy_explains_bcs_refusal_of_the_ca() {
        let any_policy = crate::pki::catalog()
            .iter()
            .position(|e| e.label.id == "pki.policy-mappings.any-policy")
            .map(crate::pki::CertViolation::Entry)
            .expect("an entry");
        let model = bcprov();
        let case = find(4, 0, 0, |c| {
            reachable(c)
                && model.predicts_accept(c) == Some(true)
                && c.context.policy.is_none()
                && c.graph.edges.len() > 2
        });
        let used = model.used_edges(&case);
        let ca = used
            .iter()
            .copied()
            .find(|&e| e != case.graph.leaf && !case.graph.is_anchor(e))
            .expect("an intermediate");
        let mut mapped = case.clone();
        mapped.graph.edges[ca].violations = vec![any_policy];
        for text in [
            "SubjectDomainPolicy is anyPolicy",
            "IssuerDomainPolicy is anyPolicy",
        ] {
            let reject = rejected(
                RejectClass::Path,
                &format!(
                    "java.security.cert.CertPathBuilderException: Certification path could not \
                     be validated.; caused by java.security.cert.CertPathValidatorException: {text}"
                ),
            );
            assert_eq!(
                model.explain_verdict(&mapped, Some(&reject)),
                expected(&[PathClass::ModelUndetermined(
                    Undetermined::CertificateViolation
                )])
            );
            assert_eq!(
                model.explain_verdict(&case, Some(&reject)),
                Explanation::Unexplained
            );
        }
    }

    #[test]
    fn empty_name_constraint_subtrees_explain_bcs_refusal_of_the_ca() {
        let empty = crate::pki::catalog()
            .iter()
            .position(|e| e.label.id == "pki.name-constraints.empty-subtrees")
            .map(crate::pki::CertViolation::Entry)
            .expect("an entry");
        let model = bcprov();
        let case = find(4, 0, 0, |c| {
            reachable(c) && model.predicts_accept(c) == Some(true) && c.graph.edges.len() > 2
        });
        let ca = model
            .used_edges(&case)
            .iter()
            .copied()
            .find(|&e| e != case.graph.leaf && !case.graph.is_anchor(e))
            .expect("an intermediate");
        let mut constrained = case.clone();
        constrained.graph.edges[ca].violations = vec![empty];
        let reject = rejected(
            RejectClass::Path,
            "java.security.cert.CertPathBuilderException: Certification path could not be \
             validated.; caused by java.security.cert.CertPathValidatorException: Name \
             constraints extension could not be decoded.; caused by \
             java.lang.IllegalArgumentException: sequence may not be empty",
        );
        assert_eq!(
            model.explain_verdict(&constrained, Some(&reject)),
            expected(&[PathClass::ModelUndetermined(
                Undetermined::CertificateViolation
            )])
        );
        assert_eq!(
            model.explain_verdict(&case, Some(&reject)),
            Explanation::Unexplained
        );
    }

    #[test]
    fn a_malformed_san_explains_webpkis_name_error_on_a_ca() {
        let not_ia5 = crate::pki::catalog()
            .iter()
            .position(|e| e.label.id == "pki.san.dns-not-ia5")
            .map(crate::pki::CertViolation::Entry)
            .expect("an entry");
        let model = webpki();
        let case = find(4, 0, 0, |c| {
            reachable(c) && model.predicts_accept(c) == Some(true) && c.graph.edges.len() > 2
        });
        let ca = model
            .used_edges(&case)
            .iter()
            .copied()
            .find(|&e| e != case.graph.leaf && !case.graph.is_anchor(e))
            .expect("an intermediate");
        let with = |violation| {
            let mut violated = case.clone();
            violated.graph.edges[ca].violations = vec![violation];
            violated
        };
        let reject = rejected(RejectClass::Name, "MalformedDnsIdentifier");
        assert_eq!(
            model.explain_verdict(&with(not_ia5), Some(&reject)),
            expected(&[PathClass::ModelUndetermined(
                Undetermined::CertificateViolation
            )])
        );
        assert_eq!(
            model.explain_verdict(&case, Some(&reject)),
            Explanation::Unexplained
        );
        // Neither another name error nor another subjectAltName entry.
        let empty = crate::pki::catalog()
            .iter()
            .position(|e| e.label.id == "pki.san.empty")
            .map(crate::pki::CertViolation::Entry)
            .expect("an entry");
        let mismatch = rejected(RejectClass::Name, "CertNotValidForName");
        assert_eq!(
            model.explain_verdict(&with(not_ia5), Some(&mismatch)),
            Explanation::Unexplained
        );
        assert_eq!(
            model.explain_verdict(&with(empty), Some(&reject)),
            Explanation::Unexplained
        );
    }

    /// A trailing element in the AlgorithmIdentifier of the TBSCertificate
    /// makes it differ from the one outside it, and webpki refuses the
    /// certificate for that (SignatureAlgorithmMismatch): an Algorithm
    /// reject that the encoding violation explains, as it does one for an
    /// OID's deviation. The certificate searched for has an encoding
    /// violation, and nothing else on it explains an Algorithm reject, so
    /// that only the differing identifiers can.
    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn an_encoding_deviation_that_makes_the_algorithm_identifiers_differ_explains_an_algorithm_reject()
     {
        let profile = ChainProfile::from_config(
            "chain;depth-max=4;defects-max=2;extras-max=2;kinds=ed25519;violations-max=2",
        )
        .expect("a profile");
        let pool = KeyPool::new(41);
        let mismatch = rejected(RejectClass::Algorithm, "SignatureAlgorithmMismatch");
        let (case, edge) = (0..20000)
            .find_map(|seed| {
                let case = profile
                    .generate(&mut TestCase::random(seed, Budget::default()), &pool)
                    .ok()?;
                let edge = (0..case.graph.pool.len()).find_map(|at| {
                    let edge = case.graph.pool[at];
                    let violations = &case.graph.edges.get(edge)?.violations;
                    let labels: Vec<&str> = case.labels.get(at)?.iter().map(|l| l.id).collect();
                    let alone = violations.iter().any(|&v| {
                        violation_reasons(v, &labels)
                            .iter()
                            .any(|reason| reason.allows(&mismatch))
                    });
                    (algorithm_identifiers_differ(&case.certs[at])
                        && violations.contains(&CertViolation::Encoding)
                        && !alone)
                        .then_some(edge)
                })?;
                Some((case, edge))
            })
            .expect("a certificate whose encoding violation makes the identifiers differ");
        let used = BTreeSet::from([edge]);
        assert!(violation_on(&case, &used, Some(&mismatch)));
        let mut plain = case.clone();
        for edge in &mut plain.graph.edges {
            edge.violations.clear();
        }
        assert!(!violation_on(&plain, &used, Some(&mismatch)));
    }

    /// A violation explains a Path reject only with the text of a refusal
    /// (or of its own family): a pathLen or name-constraint reject of a
    /// case whose only violation is on the leaf's crlDistributionPoints is
    /// not one, whatever library reports it; and an extension family gets
    /// only the classes its triage showed.
    #[test]
    fn a_path_reject_is_a_violations_only_with_a_refusal_text() {
        let entry = |id: &str| {
            crate::pki::catalog()
                .iter()
                .position(|e| e.label.id == id)
                .map(CertViolation::Entry)
                .expect("an entry")
        };
        let case = find(4, 0, 2, reachable);
        let leaf = case.graph.leaf;
        let mut violated = case.clone();
        violated.graph.edges[leaf].violations = vec![entry("pki.crl-dp.empty-point")];
        let used = BTreeSet::from([leaf]);
        for text in [
            "path length constraint exceeded",
            "PathLenConstraintViolated",
            "NameConstraintViolation",
            "permitted subtree violation",
        ] {
            let fake = rejected(RejectClass::Path, text);
            assert!(!violation_on(&violated, &used, Some(&fake)), "{text}");
        }
        for text in [
            "unable to get local issuer certificate",
            "UnknownIssuer",
            "java.security.cert.CertPathBuilderException: No issuer certificate for \
             certificate in certification path found",
        ] {
            let refusal = rejected(RejectClass::Path, text);
            assert!(violation_on(&violated, &used, Some(&refusal)), "{text}");
            assert!(!violation_on(&case, &used, Some(&refusal)), "{text}");
        }
        for class in [
            RejectClass::Policy,
            RejectClass::Usage,
            RejectClass::Structure,
        ] {
            assert!(
                !violation_on(&violated, &used, Some(&rejected(class, "x"))),
                "{class:?}"
            );
        }
        let policies = entry("pki.certificate-policies.empty");
        let own = rejected(
            RejectClass::Path,
            "invalid or inconsistent certificate policy extension",
        );
        assert!(
            violation_reasons(policies, &[])
                .iter()
                .any(|r| r.allows(&own))
        );
        assert!(
            !violation_reasons(entry("pki.crl-dp.empty"), &[])
                .iter()
                .any(|r| r.allows(&own))
        );
        let spki = entry("pki.spki.algorithm-key-mismatch");
        for text in [
            "caused by java.lang.IllegalArgumentException: Unable to parse public key: x",
            "caused by java.lang.IllegalStateException: failed to recover public key: x",
            "caused by java.lang.IllegalArgumentException: Invalid point coordinates",
            "caused by java.lang.IllegalArgumentException: unknown object in getInstance: \
             org.bouncycastle.asn1.ASN1Integer",
        ] {
            let unread = rejected(RejectClass::Path, text);
            assert!(
                violation_reasons(spki, &[])
                    .iter()
                    .any(|r| r.allows(&unread))
            );
            assert!(
                !violation_reasons(policies, &[])
                    .iter()
                    .any(|r| r.allows(&unread))
            );
        }
        let usage = rejected(RejectClass::Usage, "unsupported certificate purpose");
        assert!(
            violation_reasons(entry("pki.key-usage.empty"), &[])
                .iter()
                .any(|r| r.allows(&usage))
        );
        assert!(
            !violation_reasons(entry("pki.ski.critical"), &[])
                .iter()
                .any(|r| r.allows(&usage))
        );
    }

    #[test]
    fn the_classes_of_a_violation_follow_what_it_breaks() {
        use crate::pki::CertViolation;
        let entry = |id: &str| {
            CertViolation::Entry(
                crate::pki::catalog()
                    .iter()
                    .position(|e| e.label.id == id)
                    .expect("an entry"),
            )
        };
        let has = |v, labels: &[&str], class| violation_classes(v, labels).contains(&class);
        for v in [
            entry("pki.ski.critical"),
            entry("pki.time.fractional-seconds"),
            CertViolation::Encoding,
        ] {
            assert!(has(v, &[], RejectClass::Path), "{v:?}");
            assert!(!has(v, &[], RejectClass::Name), "{v:?}");
        }
        assert!(has(
            entry("pki.time.fractional-seconds"),
            &[],
            RejectClass::Time
        ));
        assert!(!has(entry("pki.ski.critical"), &[], RejectClass::Time));
        assert!(has(
            entry("pki.signature.stale"),
            &[],
            RejectClass::Signature
        ));
        assert!(!has(entry("pki.crl-dp.empty"), &[], RejectClass::Signature));
        assert!(!has(
            CertViolation::Encoding,
            &["asn1.length.long-form"],
            RejectClass::Time
        ));
        assert!(has(
            CertViolation::Encoding,
            &["asn1.time.no-zone"],
            RejectClass::Time
        ));
        assert!(has(
            CertViolation::Encoding,
            &["asn1.oid.leading-0x80"],
            RejectClass::Algorithm
        ));
        assert!(!has(CertViolation::Encoding, &[], RejectClass::Usage));
        assert!(has(
            entry("pki.name.empty-issuer"),
            &[],
            RejectClass::Encoding
        ));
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
        // A pinned AWS-LC version has the model of aws-lc, but for FIPS 3.6's
        // refusal of a leaf without a subjectAltName; a name that only
        // begins like it does not.
        let pinned =
            |name: &str| TargetModel::of(&handshake(name, "PARTIAL_CHAIN", &with_ip(OSSL)));
        assert_eq!(pinned("aws-lc-5.12"), aws_lc());
        let mut fips = pinned("aws-lc-fips-3.6");
        assert_ne!(fips, aws_lc());
        fips.names = aws_lc().names;
        assert_eq!(fips, aws_lc());
        assert!(!TargetModel::of(&handshake("aws-lcx", "PARTIAL_CHAIN", OSSL)).is_modelled());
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

    /// The cases of the search below, pinned by their choices so that the
    /// fast tier covers each error class.
    #[cfg(feature = "ec")]
    #[test]
    fn a_shorter_branchs_error_is_a_reason_of_the_depth_cap() {
        use crate::engine::{Choice, Tail};
        let profile = ChainProfile::from_config(
            "chain;depth-max=8;defects-max=3;extras-max=4;kinds=ecdsa-p256,ecdsa-p384,ecdsa-p521",
        )
        .expect("a profile");
        let pinned = [
            (
                RejectClass::Path,
                "PathLenConstraintViolated",
                "i2,b1,i0,b1,i0,b1,i2,b1,i1,b1,i1,b1,i1,b1,i2,b0,i1,b0,i2002,i10,i3,i7,i17,i56,b1,i3,i1,i1,i1,b0,i342,i6,i0,i0,i0,i2,i6,i0,i3,i2,i4,i3,i0,i0",
            ),
            (
                RejectClass::Time,
                "CertExpired",
                "i0,b1,i0,b1,i1,b1,i1,b1,i0,b1,i1,b1,i1,b1,i0,b1,i2,i2,b1,i5,i40,i20,b1,i5,i51,i21,b1,i3,i12,i9,b1,i4,i22,i8,i2010,i5,i4,i1,i42,i24,b0,i2,i0,i0,i2,b1,i1,i11,b0,i4,i1,i2,i3,i1,i1,i11,i6,i0,i1,i7,i7,i4,i2,i1,i0,i2,i0",
            ),
            (
                RejectClass::Signature,
                "InvalidSignatureForPublicKey",
                "i0,b1,i0,b1,i0,b1,i0,b1,i1,b1,i1,b1,i2,b1,i0,b1,i2,i1,b1,i3,i59,i38,b1,i3,i59,i47,b1,i6,i23,i53,b1,i2,i31,i12,i2005,i4,i30,i22,i27,i24,b0,i0,i0,i1,i5,b1,i12,i8,b0,i68,i4,i2,i7,i5,i12,i12,i10,i0,i1,i5,i7,i1,i5,i4,i3,i1,i1,i1",
            ),
        ];
        for (class, detail, choices) in pinned {
            let choices: Vec<Choice> = choices
                .split(',')
                .map(|c| match c.split_at(1) {
                    ("b", v) => Choice::Boolean(v == "1"),
                    (_, v) => Choice::Integer(v.parse().expect("an integer")),
                })
                .collect();
            let mut tc = TestCase::replay(choices, Tail::Simplest, Budget::default());
            let case = profile
                .generate(&mut tc, &KeyPool::new(15_000_000))
                .expect("replays");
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

    /// Cases (pool seed 15000000, c8-ec) where webpki rejects a chain
    /// over its cap with the error of a shorter branch, which it ranks
    /// above the cap: each such error is a rule a branch within the cap
    /// breaks, so the depth cap explains it, and an error no branch
    /// produces does not. Each error class must turn up within the seeds.
    #[cfg(feature = "ec")]
    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn a_shorter_branchs_error_is_a_reason_of_the_depth_cap_over_seeds() {
        let profile = ChainProfile::from_config(
            "chain;depth-max=8;defects-max=3;extras-max=4;kinds=ecdsa-p256,ecdsa-p384,ecdsa-p521",
        )
        .expect("a profile");
        let pool = KeyPool::new(15_000_000);
        let errors = [
            (RejectClass::Path, "PathLenConstraintViolated"),
            (RejectClass::Time, "CertExpired"),
            (RejectClass::Signature, "InvalidSignatureForPublicKey"),
        ];
        let mut found = [false; 3];
        for seed in 0..20000 {
            if found == [true; 3] {
                break;
            }
            let case = profile
                .generate(&mut TestCase::random(seed, Budget::default()), &pool)
                .expect("generates");
            if webpki().predicts_accept(&case) != Some(false) {
                continue;
            }
            for (at, (class, detail)) in errors.into_iter().enumerate() {
                if webpki().explain_verdict(&case, Some(&rejected(class, detail)))
                    != expected(&[PathClass::DepthCap])
                {
                    continue;
                }
                found[at] = true;
                assert_eq!(
                    webpki().explain_verdict(&case, Some(&rejected(RejectClass::Name, "x"))),
                    Explanation::Unexplained,
                    "{detail} seed {seed}"
                );
            }
        }
        assert_eq!(found, [true; 3]);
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
                                    i2015,i6,i27,i7,i1,i3,b0,i0,i0,i0,i0,b1,i11,i46,b1,i5,i18,i338,i3,i4,i8,i2,\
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
        assert!(labelled(&case, pki::PATHLEN_WITHOUT_KEY_CERT_SIGN.id));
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
        assert_eq!(
            webpki().explain_chain(&case, &[], &[NO_KEY_CERT_SIGN]),
            ignored
        );
        assert_eq!(
            webpki().explain_chain(&case, &[], &[NO_KEY_CERT_SIGN, EXPIRED]),
            Explanation::Unexplained
        );
        assert_eq!(
            webpki().explain_chain(&case, &[], &[]),
            Explanation::Unexplained
        );
        assert_eq!(
            aws_lc().explain_chain(&case, &[], &[NO_KEY_CERT_SIGN]),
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

    /// `case` with `count` more trust anchors of the name of its anchor
    /// over the leaf's issuer, each with a key that signed nothing, offered
    /// before the anchors of the case if `first`, else after them.
    fn with_namesake_anchors(case: &PathCase, count: usize, first: bool) -> PathCase {
        let mut case = case.clone();
        let graph = &mut case.graph;
        let root = graph.anchors[0].edge();
        let mut added = Vec::new();
        for _ in 0..count {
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
            added.push(u32::try_from(graph.pool.len() - 1).expect("an index"));
        }
        if first {
            added.extend(case.anchors.iter().copied());
            case.anchors = added;
        } else {
            case.anchors.extend(added);
        }
        case
    }

    /// A leaf, one CA and the root, valid, without a peer name.
    fn short() -> PathCase {
        find(2, 0, 0, |c| {
            matches!(&c.expected, Expectation::Reachable(p) if p.len() == 3)
                && c.context.peer_name.is_none()
        })
    }

    const SIGNATURE_BUDGET: &str =
        "MaximumSignatureChecksExceeded (webpki budget: 100 signature checks)";

    /// webpki checks one signature (the CA's) for each namesake anchor
    /// before the root, then two through the root: with 98 namesakes the
    /// path is found on the 100th check, with 99 the 101st runs out.
    #[test]
    fn the_signature_budget_runs_out_on_the_hundred_and_first_check() {
        let case = short();
        for (count, signatures, end) in [
            (0, 2, SearchEnd::Found),
            (98, 100, SearchEnd::Found),
            (99, 100, SearchEnd::Budget(WebpkiBudget::Signatures)),
            (120, 100, SearchEnd::Budget(WebpkiBudget::Signatures)),
        ] {
            let case = with_namesake_anchors(&case, count, true);
            let search = webpki_search(&case);
            assert_eq!(
                (search.signatures, search.end),
                (signatures, end),
                "{count}"
            );
            // The leaf's own call is not counted, the CA's push is.
            assert_eq!(search.calls, 1, "{count}");
            let budget = end != SearchEnd::Found;
            assert_eq!(webpki().predicts_accept(&case), Some(!budget), "{count}");
            let reject = rejected(RejectClass::Path, SIGNATURE_BUDGET);
            assert_eq!(
                webpki().explain_verdict(&case, Some(&reject)),
                if budget {
                    expected(&[PathClass::Budget])
                } else {
                    Explanation::Unexplained
                },
                "{count}"
            );
        }
        let case = with_namesake_anchors(&case, 99, true);
        // The budget's error, of another class or another budget's, is
        // not the one webpki returns.
        for reject in [
            rejected(RejectClass::Encoding, SIGNATURE_BUDGET),
            rejected(
                RejectClass::Path,
                "MaximumPathBuildCallsExceeded (webpki budget: 200000 path-building calls)",
            ),
            rejected(RejectClass::Signature, "InvalidSignatureForPublicKey"),
        ] {
            assert_eq!(
                webpki().explain_verdict(&case, Some(&reject)),
                Explanation::Unexplained,
                "{reject:?}"
            );
        }
        assert_eq!(
            aws_lc().explain_verdict(&case, Some(&rejected(RejectClass::Path, SIGNATURE_BUDGET))),
            Explanation::Unexplained
        );
    }

    /// With the namesakes after the root, webpki finds the path through
    /// the root first and never checks them: a budget reject is not
    /// explained, though every branch together would cost 122 checks.
    #[test]
    fn a_budget_reject_after_the_first_valid_path_is_unexplained() {
        let case = with_namesake_anchors(&short(), 60, false);
        let search = webpki_search(&case);
        assert_eq!((search.signatures, search.end), (2, SearchEnd::Found));
        assert_eq!(
            webpki().explain_verdict(&case, Some(&rejected(RejectClass::Path, SIGNATURE_BUDGET))),
            Explanation::Unexplained
        );
    }

    /// A case like the one of the review that the bound over every branch
    /// explained, where webpki's search finds the path after 40 signature
    /// checks, well inside its budget of 100 (the review's had 108 over all
    /// its branches and 46 to the path).
    #[test]
    fn the_reviews_fake_budget_reject_is_unexplained() {
        let profile =
            ChainProfile::from_config("chain;depth-max=8;defects-max=6;extras-max=6;kinds=ed25519")
                .expect("a profile");
        let case = profile
            .generate(
                &mut TestCase::random(2198, Budget::default()),
                &KeyPool::new(41),
            )
            .expect("generates");
        assert_eq!(webpki().predicts_accept(&case), Some(true));
        let search = webpki_search(&case);
        assert_eq!(search.end, SearchEnd::Found);
        assert!(search.signatures <= 100, "{}", search.signatures);
        assert_eq!(
            webpki().explain_verdict(&case, Some(&rejected(RejectClass::Path, SIGNATURE_BUDGET))),
            Explanation::Unexplained
        );
    }

    /// A budget that runs out on a case without a valid path is the
    /// expected reject, though webpki would accept it with budget left
    /// (it ignores the missing keyCertSign): the model predicts the reject.
    #[test]
    fn a_budget_reject_of_an_unreachable_case_is_predicted() {
        let base = find(2, 1, 0, |c| {
            matches!(&c.expected, Expectation::Unreachable(l)
                if l.len() == 1 && l[0].id == NO_KEY_CERT_SIGN)
                && c.intermediates.len() == 1
                && c.context.peer_name.is_none()
        });
        assert_eq!(webpki().predicts_accept(&base), Some(true));
        let case = with_namesake_anchors(&base, 99, true);
        assert_eq!(
            webpki_search(&case).end,
            SearchEnd::Budget(WebpkiBudget::Signatures)
        );
        assert_eq!(webpki().predicts_accept(&case), Some(false));
        let prediction = webpki().predict(&case).expect("a prediction");
        assert!(prediction.causes.is_empty());
        assert!(
            prediction
                .reasons
                .iter()
                .any(|r| r.allows(&rejected(RejectClass::Path, SIGNATURE_BUDGET)))
        );
    }

    /// The errors of webpki's search are webpki's: a model of another
    /// backtracking builder that checks keyUsage lets it refuse a CA without keyCertSign
    /// for its keyUsage, which webpki ignores.
    #[test]
    fn another_backtracking_builder_has_the_reasons_of_the_rules() {
        let case = find(2, 1, 0, |c| {
            matches!(&c.expected, Expectation::Unreachable(l)
                if l.len() == 1 && l[0].id == NO_KEY_CERT_SIGN)
                && c.context.peer_name.is_none()
        });
        // No such target has a model yet: the generic rules, as a model of
        // one would use them.
        let backtracking = TargetModel {
            modelled: true,
            ..TargetModel::of(&handshake(
                "other",
                "",
                &[Feature::BacktrackingPathBuilder, Feature::KeyUsageCheck],
            ))
        };
        assert_eq!(backtracking.predicts_accept(&case), Some(false));
        let usage = rejected(RejectClass::Usage, "keyCertSign");
        assert!(!backtracking.contradicts(&case, Some(&usage)));
        assert!(backtracking.contradicts(&case, Some(&rejected(RejectClass::Time, "expired"))));
    }

    /// Each push of an intermediate costs a call, the one past six
    /// intermediates too, and the leaf's own none; a branch stops at its
    /// first certificate that fails on its own.
    #[test]
    fn path_building_calls_are_counted_per_push() {
        let deep = find(8, 0, 0, |c| {
            matches!(&c.expected, Expectation::Reachable(p) if p.len() == 9)
                && c.context.peer_name.is_none()
        });
        // Seven CAs: six pushed, the seventh's push fails at the cap.
        let search = webpki_search(&deep);
        assert_eq!(
            (search.calls, search.signatures, search.end),
            (7, 0, SearchEnd::Exhausted)
        );
        // Without anchors, each copy of each CA is tried under each copy
        // of the one below: 3 + 3*2 + 3*2*2 calls for three levels.
        let three = find(3, 0, 0, |c| {
            matches!(&c.expected, Expectation::Reachable(p) if p.len() == 5)
                && c.context.peer_name.is_none()
        });
        let Expectation::Reachable(path) = three.expected.clone() else {
            unreachable!("reachable");
        };
        let mut copied = three.clone();
        copied.anchors.clear();
        copied.intermediates = [3, 2, 2]
            .iter()
            .zip(&path[1..4])
            .flat_map(|(&n, &at)| std::iter::repeat_n(at, n))
            .collect();
        let search = webpki_search(&copied);
        assert_eq!(
            (search.calls, search.signatures, search.end),
            (3 + 6 + 12, 0, SearchEnd::Exhausted)
        );
        // An expired leaf ends the search before any call.
        let mut expired = three.clone();
        let leaf = expired.graph.leaf;
        let time = expired.context.time;
        expired.graph.edges[leaf].validity = (time - 2, time - 1);
        let search = webpki_search(&expired);
        assert_eq!((search.calls, search.signatures), (0, 0));
        assert!(search.rules.contains(EXPIRED));
    }

    /// webpki reports UnknownIssuer only when no branch failed otherwise,
    /// since it ranks it below every other error: a search whose only
    /// failure is an expired leaf reports CertExpired, and one that finds
    /// no issuer of the leaf's name reports UnknownIssuer.
    #[test]
    fn unknown_issuer_is_a_reason_only_when_no_branch_failed_otherwise() {
        let unknown = rejected(RejectClass::Path, "UnknownIssuer");
        let expired_reject = rejected(RejectClass::Time, "CertExpired { .. }");
        let mut expired = short();
        let leaf = expired.graph.leaf;
        let time = expired.context.time;
        expired.graph.edges[leaf].validity = (time - 2, time - 1);
        let search = webpki_search(&expired);
        assert_eq!(search.end, SearchEnd::Exhausted);
        assert!(!search.capped);
        assert!(webpki().contradicts(&expired, Some(&unknown)));
        assert!(!webpki().contradicts(&expired, Some(&expired_reject)));
        let mut orphan = short();
        orphan.anchors.clear();
        orphan.intermediates.clear();
        let search = webpki_search(&orphan);
        assert_eq!(search.end, SearchEnd::Exhausted);
        assert!(search.rules.is_empty());
        assert!(!webpki().contradicts(&orphan, Some(&unknown)));
        assert!(webpki().contradicts(&orphan, Some(&expired_reject)));
    }

    /// Name constraints cost a comparison per subtree for each name of
    /// each certificate below their holder, as a bound; a bound that
    /// exceeds the budget leaves the model undetermined.
    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn name_constraint_comparisons_are_bounded() {
        use crate::pki::{GeneralName, GeneralSubtree, NameConstraints};
        let case = short();
        assert_eq!(webpki_search(&case).comparisons, 0);
        let constrained = |subtrees: usize| {
            let mut case = case.clone();
            let root = case.graph.anchors[0].edge();
            let constraints = NameConstraints {
                permitted: None,
                excluded: Some(vec![
                    GeneralSubtree::new(GeneralName::dns("other.example"));
                    subtrees
                ]),
            };
            case.graph.edges[root]
                .parts
                .tbs
                .extensions
                .push(constraints.to_extension().to_node().expect("encodes"));
            case
        };
        let names = |case: &PathCase, edge: usize| {
            u64::try_from(
                case.graph.edges[edge]
                    .subject_alt_name_count()
                    .expect("a readable subjectAltName"),
            )
            .expect("fits")
        };
        let two = constrained(2);
        let ca = (0..two.graph.edges.len())
            .find(|&e| e != two.graph.leaf && !two.graph.is_anchor(e))
            .expect("the CA");
        let below = names(&two, two.graph.leaf) + 1 + names(&two, ca) + 1;
        let search = webpki_search(&two);
        assert_eq!(
            (search.comparisons, search.end),
            (2 * below, SearchEnd::Found)
        );
        let many = constrained(usize::try_from(250_000 / below + 1).expect("fits"));
        assert_eq!(webpki_search(&many).end, SearchEnd::ComparisonsUnbounded);
        assert_eq!(webpki().predicts_accept(&many), None);
        assert_eq!(
            webpki().explain_verdict(&many, None),
            expected(&[PathClass::ModelUndetermined(Undetermined::ComparisonBudget)])
        );
    }

    /// A certificate whose subjectAltName or nameConstraints cannot be
    /// read is one webpki does not decode: the adapter leaves out such an
    /// anchor or intermediate, so the leaf has no issuer (UnknownIssuer),
    /// and refuses such a leaf with a decode error. Neither is the
    /// comparison budget.
    #[test]
    fn a_certificate_with_an_unreadable_name_extension_is_not_decoded() {
        use crate::pki::Extension;
        let case = short();
        let root = case.graph.anchors[0].edge();
        let ca = (0..case.graph.edges.len())
            .find(|&e| e != case.graph.leaf && !case.graph.is_anchor(e))
            .expect("the CA");
        let unknown = rejected(RejectClass::Path, "UnknownIssuer");
        let bad_der = rejected(RejectClass::Encoding, "BadDer");
        for (edge, id, reject, other) in [
            (root, oid::NAME_CONSTRAINTS, &unknown, &bad_der),
            (ca, oid::SUBJECT_ALT_NAME, &unknown, &bad_der),
            (case.graph.leaf, oid::NAME_CONSTRAINTS, &bad_der, &unknown),
        ] {
            let mut broken = case.clone();
            let certificate = &mut broken.graph.edges[edge];
            assert_eq!(
                certificate.name_constraint_subtree_count(),
                Some(0),
                "{id:?}"
            );
            certificate.parts.tbs.extensions.push(
                Extension::new(id, false, crate::asn1::null())
                    .to_node()
                    .expect("encodes"),
            );
            assert!(
                certificate.subject_alt_name_count().is_none()
                    || certificate.name_constraint_subtree_count().is_none(),
                "{id:?}"
            );
            let search = webpki_search(&broken);
            assert_ne!(search.end, SearchEnd::ComparisonsUnbounded, "{id:?}");
            assert_eq!(webpki().predicts_accept(&broken), Some(false), "{id:?}");
            assert!(!webpki().contradicts(&broken, Some(reject)), "{id:?}");
            assert!(webpki().contradicts(&broken, Some(other)), "{id:?}");
        }
    }

    /// Without a budget that runs out, webpki's search accepts exactly
    /// the cases that have a valid path with keyUsage ignored and at most
    /// six intermediates.
    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn the_search_agrees_with_reachability_within_the_budgets() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.4
        //= type=test
        //# Recognize and process any other critical extension present in the
        //# certificate. Process any other recognized non-critical extension
        //# present in the certificate that is relevant to path processing.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.5
        //= type=test
        //# Recognize and process any other critical extension present in the
        //# certificate n. Process any other recognized non-critical extension
        //# present in certificate n that is relevant to path processing.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2
        //= type=test
        //# A
        //# certificate-using system MUST reject the certificate if it encounters
        //# a critical extension it does not recognize or a critical extension
        //# that contains information that it cannot process.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1
        //= type=test
        //# Note that
        //# clients MUST reject the certificate if it contains an unsupported
        //# critical extension.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.4
        //= type=test
        //# If this extension is
        //# critical, the path validation software MUST be able to interpret this
        //# extension (including the optional qualifier), or MUST reject the
        //# certificate.
        let pool = KeyPool::new(41);
        let (mut with_constraints, mut explained_by_names) = (0, 0);
        let (mut critical_leaf, mut critical_other) = (0, 0);
        let mut leaf_anchors = 0;
        let (mut budgets, mut total) = (0, 0);
        for (depth, defects, extras) in [(4, 2, 2), (8, 3, 4), (8, 0, 8)] {
            let profile = ChainProfile::new(vec![KeyKind::Ed25519])
                .expect("kinds")
                .with_depth_max(depth)
                .with_defects_max(defects)
                .with_extras_max(extras);
            for seed in 0..1000 {
                let case = profile
                    .generate(&mut TestCase::random(seed, Budget::default()), &pool)
                    .expect("generates");
                // webpki's adapter answers neither a policy nor a depth.
                if expected_reachable(&case).is_none()
                    || case.context.policy.is_some()
                    || case.context.max_depth.is_some()
                {
                    continue;
                }
                total += 1;
                let search = webpki_search(&case);
                // A budget that runs out ends the search with its error,
                // which is a refusal whatever the graph says.
                if let SearchEnd::Budget(_) = search.end {
                    budgets += 1;
                    assert_eq!(
                        webpki().predicts_accept(&case),
                        Some(false),
                        "{depth}/{defects}/{extras} seed {seed}"
                    );
                    continue;
                }
                let mut graph = case.graph.clone();
                for edge in &mut graph.edges {
                    edge.defects.retain(|d| *d != EdgeDefect::NoKeyCertSign);
                }
                // webpki refuses a certificate with a critical policy
                // extension, which RFC 5280 6.1 processes: its search
                // leaves it out, so reachability must too. A leaf with one
                // ends the search at once.
                let critical: Vec<usize> = (0..graph.edges.len())
                    .filter(|&e| graph.edges[e].has_critical_policy_extension())
                    .collect();
                if critical.contains(&graph.leaf) {
                    critical_leaf += 1;
                    assert_eq!(
                        search.end,
                        SearchEnd::LeafUnsupportedCritical,
                        "{depth}/{defects}/{extras} seed {seed}"
                    );
                    continue;
                }
                critical_other += usize::from(!critical.is_empty());
                for &edge in &critical {
                    graph.edges[edge].validity = (i64::MAX, i64::MAX);
                }
                graph
                    .anchors
                    .retain(|anchor| !critical.contains(&anchor.edge()));
                // webpki checks the leaf as an end entity and builds
                // above it, whether or not it is an anchor too.
                let leaf = graph.leaf;
                leaf_anchors += usize::from(graph.is_anchor(leaf));
                graph.anchors.retain(|anchor| anchor.edge() != leaf);
                let context = ChainContext {
                    max_depth: Some(WEBPKI_MAX_INTERMEDIATES),
                    ..case.context.clone()
                };
                let peer = case
                    .context
                    .peer_name
                    .as_ref()
                    .is_none_or(|n| case.graph.leaf_names.contains(n));
                let found = search.end == SearchEnd::Found && peer;
                // webpki counts a self-issued intermediate against both
                // the path length and the depth.
                graph.counts = crate::pki::SelfIssuedCounted {
                    depth: true,
                    path_len: true,
                };
                let reach = graph.reachable(&context).is_ok();
                // webpki's name constraints are stricter than RFC 5280's
                // (it applies them to the anchor and to self-issued
                // certificates, and refuses kinds it does not match);
                // `NameRules` names the cause of each such refusal.
                if found != reach {
                    assert!(
                        !found && !search.name_causes.is_empty(),
                        "{depth}/{defects}/{extras} seed {seed}"
                    );
                    explained_by_names += 1;
                }
                with_constraints += usize::from(
                    case.graph
                        .edges
                        .iter()
                        .flat_map(|e| &e.defects)
                        .any(|d| d.is_name_constraint()),
                );
            }
        }
        eprintln!("{budgets} of {total} cases end in a budget");
        assert!(budgets * 100 < total, "{budgets} of {total}");
        assert!(with_constraints > 0 && explained_by_names > 0 && leaf_anchors > 0);
        assert!(
            critical_leaf > 0 && critical_other > 0,
            "{critical_leaf} {critical_other}"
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

    /// webpki refuses a nameConstraints with a minimum that is not zero
    /// only when it checks the names of a path it has found, so a signature
    /// that fails on an alternate root's key, in another branch, is the
    /// error it reports: the violation explains it.
    #[test]
    fn a_name_constraint_violation_is_explained_by_the_signature_error_of_another_branch() {
        let pool = KeyPool::new(12_000);
        let profile = ChainProfile::new(vec![KeyKind::Ed25519])
            .expect("kinds")
            .with_depth_max(4)
            .with_defects_max(0)
            .with_extras_max(3)
            .with_violations_max(2);
        let reject = rejected(RejectClass::Signature, "InvalidSignatureForPublicKey");
        let mut explained = 0;
        for seed in 0..20_000 {
            let case = profile
                .generate(&mut TestCase::random(seed, Budget::default()), &pool)
                .expect("generates");
            if !labelled(&case, "pki.chain.alternate-root")
                || !labelled(&case, "pki.name-constraints.minimum-non-zero")
                || webpki().predicts_accept(&case) != Some(true)
                || !webpki_search(&case).rules.contains(BAD_SIGNATURE)
                || !webpki_search(&case).entered.iter().any(|&e| {
                    case.graph.edges[e]
                        .labels
                        .iter()
                        .any(|l| l.id == "pki.name-constraints.minimum-non-zero")
                })
            {
                continue;
            }
            assert_ne!(
                webpki().explain_verdict(&case, Some(&reject)),
                Explanation::Unexplained,
                "seed {seed}"
            );
            explained += 1;
            if explained == 3 {
                break;
            }
        }
        assert!(explained > 0);
    }

    /// A key rollover below a CA with name constraints is exempt under
    /// RFC 5280 6.1.3 (b), (c) and refused by webpki, which applies them
    /// to a self-issued certificate: generated chains reach
    /// `NameConstraintsSelfIssued`.
    #[test]
    fn a_generated_rollover_below_constraints_is_a_webpki_name_cause() {
        let case = find(4, 3, 4, |c| {
            labelled(c, "pki.chain.self-issued")
                && !c.graph.is_anchor(c.graph.leaf)
                && reachable(c)
                && webpki().predicts_accept(c) == Some(false)
                && webpki_search(c)
                    .name_causes
                    .contains(&PathClass::NameConstraintsSelfIssued)
        });
        assert_eq!(webpki().predicts_accept(&case), Some(false));
        assert!(case.graph.reachable(&case.context).is_ok());
    }

    /// Generated chains put validity defects on the anchor's certificate,
    /// which RFC 5280 6.1.1 does not validate: a target that checks its
    /// anchors refuses them, webpki does not.
    #[test]
    fn a_generated_expired_anchor_is_an_anchor_check_reason() {
        let expired = |c: &PathCase| {
            c.graph.anchors.iter().any(|a| {
                c.graph.edges[a.edge()]
                    .defects
                    .contains(&EdgeDefect::Expired)
            })
        };
        let case = find(3, 3, 0, |c| {
            let defects: usize = c.graph.edges.iter().map(|e| e.defects.len()).sum();
            reachable(c) && expired(c) && defects == 1
        });
        assert!(case.graph.reachable(&case.context).is_ok());
        assert_eq!(aws_lc().predicts_accept(&case), Some(false));
        let reasons = aws_lc().explain_verdict(&case, Some(&predicted(&aws_lc(), &case)));
        assert!(
            matches!(&reasons, Explanation::Expected(c) if c.contains(&PathClass::AnchorChecks)),
            "{reasons:?}"
        );
        assert_eq!(webpki().predicts_accept(&case), Some(true));
    }

    /// A version 1 self-signed anchor, which has no basicConstraints: the
    /// OpenSSL family takes it as a CA (V1_ROOT), a target that checks
    /// anchors and has no such rule refuses it, and webpki leaves it out
    /// of its search, as it reads only version 3.
    #[test]
    fn a_version_1_anchor_is_a_ca_for_the_openssl_family_and_unknown_to_webpki() {
        let mut case = find(2, 0, 0, |c| {
            reachable(c)
                && c.graph.anchors.len() == 1
                && c.graph.edges[c.graph.anchors[0].edge()].issuer
                    == c.graph.edges[c.graph.anchors[0].edge()].subject
        });
        assert_eq!(webpki().predicts_accept(&case), Some(true));
        let anchor = case.graph.anchors[0].edge();
        case.graph.edges[anchor].parts.tbs.version = crate::pki::Version::V1;
        assert_eq!(webpki().predicts_accept(&case), Some(false));
        let before = aws_lc().anchor_rejected(&case, anchor);
        assert!(!before);
        case.graph.edges[anchor]
            .defects
            .push(EdgeDefect::NoBasicConstraints);
        assert!(!aws_lc().anchor_rejected(&case, anchor));
        // OpenSSL asks for X509_STRICT, which wants a CA of kind 1: it
        // refuses the version 1 root the others take.
        assert!(openssl().anchor_rejected(&case, anchor));
        // The names mark it self-signed whichever key signed it.
        let other = (0..case.graph.entities.len())
            .find(|&e| e != case.graph.edges[anchor].subject)
            .expect("another entity");
        case.graph.edges[anchor].issuer = other;
        case.graph.edges[anchor].parts.tbs.extensions.clear();
        assert!(!aws_lc().anchor_rejected(&case, anchor));
        case.graph.edges[anchor].parts.tbs.version = crate::pki::Version::V3;
        assert!(aws_lc().anchor_rejected(&case, anchor));
    }

    /// A CA without basicConstraints may be a conforming version 1
    /// certificate (no version field, no extensions, no unique
    /// identifiers), so that RFC 5280 6.1.4 (k) is stimulated by one that
    /// breaks no rule of its encoding: no label of the tree says so, and
    /// every library refuses the path, webpki because it reads only
    /// version 3.
    #[test]
    fn a_ca_without_basic_constraints_may_be_a_conforming_version_1_certificate() {
        let version_1 = |c: &PathCase| {
            c.graph.edges.iter().enumerate().any(|(at, e)| {
                at != c.graph.leaf
                    && !c.graph.is_anchor(at)
                    && e.parts.tbs.version == crate::pki::Version::V1
                    && e.defects == [EdgeDefect::NoBasicConstraints]
            })
        };
        let case = find(3, 2, 0, |c| version_1(c) && !reachable(c));
        let edge = case
            .graph
            .edges
            .iter()
            .find(|e| e.parts.tbs.version == crate::pki::Version::V1 && !e.defects.is_empty())
            .expect("a version 1 CA");
        assert!(edge.parts.tbs.extensions.is_empty());
        assert!(
            edge.parts.tbs.issuer_unique_id.is_none() && edge.parts.tbs.subject_unique_id.is_none()
        );
        assert!(
            edge.labels.iter().all(|l| {
                !l.id.starts_with("pki.version") && !l.id.starts_with("pki.unique-id")
            })
        );
        for model in [webpki(), aws_lc(), openssl(), boringssl()] {
            assert_eq!(model.predicts_accept(&case), Some(false));
        }
    }

    /// A name that is the same under RFC 5280 7.1 and differs in its bytes,
    /// or a violation of the keyUsage of a self-issued certificate: whether
    /// a library takes it for the issuer, or self-signed, is its
    /// comparison's, so the greedy models are undetermined.
    #[test]
    fn a_name_equal_only_canonically_or_a_key_usage_violation_is_undetermined() {
        fn upper(node: &mut crate::asn1::Node) {
            match &mut node.body {
                crate::asn1::Body::Primitive(octets) => octets.make_ascii_uppercase(),
                crate::asn1::Body::Constructed(children) => children.iter_mut().for_each(upper),
                crate::asn1::Body::Raw(_) => {}
            }
        }
        let case = find(3, 0, 4, |c| {
            self_issued(c)
                && reachable(c)
                && c.graph
                    .edges
                    .iter()
                    .any(|e| e.parts.tbs.subject == e.parts.tbs.issuer && e.issuer != e.subject)
        });
        assert!(
            case.graph
                .edges
                .iter()
                .all(|e| !e.violation_changes_key_usage())
        );
        assert!(!case.graph.has_canonical_name_variants());
        assert!(aws_lc().predicts_accept(&case).is_some());
        let mut varied = case.clone();
        let leaf = varied.graph.leaf;
        let name = varied.graph.edges[leaf].parts.tbs.issuer.clone();
        let mut folded = name.clone();
        // A name is a SEQUENCE of RDNs; the upper-cased values and the OIDs
        // are all that differs, and the OID octets must stay as they are.
        if let crate::asn1::Body::Constructed(rdns) = &mut folded.body {
            for rdn in rdns {
                if let crate::asn1::Body::Constructed(attributes) = &mut rdn.body {
                    for attribute in attributes {
                        if let crate::asn1::Body::Constructed(parts) = &mut attribute.body
                            && let Some(value) = parts.get_mut(1)
                        {
                            upper(value);
                        }
                    }
                }
            }
        }
        assert_ne!(folded, name);
        varied.graph.edges[leaf].parts.tbs.issuer = folded;
        assert!(varied.graph.has_canonical_name_variants());
        for model in [aws_lc(), openssl(), boringssl()] {
            assert_eq!(model.predicts_accept(&varied), None);
        }
        let mut changed = case.clone();
        let rollover = (0..changed.graph.edges.len())
            .find(|&e| {
                let e = &changed.graph.edges[e];
                e.parts.tbs.subject == e.parts.tbs.issuer && e.issuer != e.subject
            })
            .expect("a rollover");
        let entry = (0..crate::pki::catalog().len())
            .find(|&i| {
                changed.graph.edges[rollover].violations = vec![CertViolation::Entry(i)];
                changed.graph.edges[rollover].violation_changes_key_usage()
            })
            .expect("an entry that changes the keyUsage");
        assert!(entry < crate::pki::catalog().len());
        // The libraries that read keyCertSign into the match are undetermined.
        assert_eq!(aws_lc().predicts_accept(&changed), None);
        assert_eq!(boringssl().predicts_accept(&changed), None);
        assert!(openssl().predicts_accept(&changed).is_some());
    }

    /// The case of one defect `defect`, on a certificate that is not the
    /// leaf nor an anchor, that `keep` keeps.
    fn find_with_one_defect(defect: EdgeDefect, keep: impl Fn(&PathCase) -> bool) -> PathCase {
        find(3, 1, 0, |c| {
            let all: Vec<(usize, EdgeDefect)> = c
                .graph
                .edges
                .iter()
                .enumerate()
                .flat_map(|(at, e)| e.defects.iter().map(move |&d| (at, d)))
                .collect();
            matches!(all[..], [(at, d)] if d == defect
                && at != c.graph.leaf && !c.graph.is_anchor(at))
                && c.context.max_depth.is_none()
                && c.context.policy.is_none()
                && keep(c)
        })
    }

    /// BC reads the extKeyUsage of the leaf only: it accepts a path whose
    /// intermediate lacks serverAuth for a context that asks for it, which
    /// the other libraries refuse.
    #[test]
    fn bc_ignores_the_extended_key_usage_of_an_intermediate() {
        let mut case = find(3, 0, 0, |c| {
            reachable(c)
                && c.graph.anchors.len() == 1
                && c.context.max_depth.is_none()
                && c.context.policy.is_none()
                && c.graph
                    .edges
                    .iter()
                    .enumerate()
                    .any(|(at, _)| at != c.graph.leaf && !c.graph.is_anchor(at))
        });
        let ca = (0..case.graph.edges.len())
            .find(|&at| at != case.graph.leaf && !case.graph.is_anchor(at))
            .expect("an intermediate");
        case.graph.edges[ca]
            .defects
            .push(EdgeDefect::EkuMissingServerAuth);
        case.context.purpose = Some(crate::pki::Purpose::ServerAuth);
        let Expectation::Reachable(chain) = case.expected.clone() else {
            unreachable!("kept reachable")
        };
        case.expected = Expectation::Unreachable(
            case.graph
                .reachable(&case.context)
                .expect_err("the defect blocks the path"),
        );
        assert!(!reachable(&case));
        assert_eq!(aws_lc().predicts_accept(&case), Some(false));
        assert_eq!(bcprov().predicts_accept(&case), Some(true));
        assert_eq!(bc_fips().predicts_accept(&case), Some(true));
        let reasons = bcprov().explain_verdict(&case, None);
        assert!(
            matches!(&reasons, Explanation::Expected(c)
                if c.contains(&PathClass::IntermediateEkuIgnored)),
            "{reasons:?}"
        );
        let accepted =
            bcprov().explain_chain(&case, &chain, &["pki.chain.eku-missing-server-auth"]);
        assert!(
            matches!(&accepted, Explanation::Expected(c)
                if c.contains(&PathClass::IntermediateEkuIgnored)),
            "{accepted:?}"
        );
        let other = aws_lc().explain_chain(&case, &chain, &["pki.chain.eku-missing-server-auth"]);
        assert!(!matches!(other, Explanation::Expected(_)), "{other:?}");
    }

    /// BC excludes nothing by a directoryName subtree with an empty base,
    /// which every other library takes as every name; with the subject as
    /// base it excludes the certificate like the others.
    #[test]
    fn bc_excludes_nothing_by_an_empty_directory_name_subtree() {
        let empty = find_with_one_defect(EdgeDefect::NameConstraintsExcludeDn, |c| {
            bcprov().predicts_accept(c) == Some(true)
        });
        for model in [bcprov(), bc_fips()] {
            assert_eq!(model.predicts_accept(&empty), Some(true));
        }
        assert_eq!(aws_lc().predicts_accept(&empty), Some(false));
        let reasons = bcprov().explain_verdict(&empty, None);
        assert!(
            matches!(&reasons, Explanation::Expected(c)
                if c.contains(&PathClass::EmptyDnExcludesNothing)),
            "{reasons:?}"
        );
        let subject = find_with_one_defect(EdgeDefect::NameConstraintsExcludeDn, |c| {
            bcprov().predicts_accept(c) == Some(false)
        });
        assert_eq!(bc_fips().predicts_accept(&subject), Some(false));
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

    /// Generated chains reach `PolicyConstraintsAlways`: a path whose
    /// requireExplicitPolicy takes effect that BoringSSL, asked for no
    /// policy check, still refuses, and OpenSSL accepts.
    #[test]
    fn generated_chains_reach_the_class_of_a_library_that_applies_policy_constraints_unasked() {
        let case = find(4, 3, 0, |c| {
            reachable(c)
                && c.context.policy.is_none()
                && boringssl().predicts_accept(c) == Some(false)
        });
        assert_eq!(
            boringssl().explain_verdict(
                &case,
                Some(&rejected(RejectClass::Path, "no explicit policy"))
            ),
            expected(&[PathClass::PolicyConstraintsAlways])
        );
        assert_eq!(openssl().predicts_accept(&case), Some(true));
    }

    /// The families of the policy extensions give BoringSSL's text for an
    /// extension it finds invalid.
    #[test]
    fn a_violation_of_a_policy_extension_may_be_refused_as_an_invalid_policy_extension() {
        let entry = |id: &str| {
            crate::pki::catalog()
                .iter()
                .position(|e| e.label.id == id)
                .map(CertViolation::Entry)
                .expect("an entry")
        };
        for id in [
            "pki.policy-mappings.any-policy",
            "pki.policy-constraints.empty",
            "pki.inhibit-any-policy.not-critical",
        ] {
            let reasons = violation_reasons(entry(id), &[]);
            assert!(
                reasons.iter().any(|r| r.allows(&rejected(
                    RejectClass::Path,
                    "invalid or inconsistent certificate policy extension"
                ))),
                "{id}"
            );
        }
    }

    /// OpenSSL's `policy_cache_new` returns at an absent certificatePolicies
    /// before it parses policyMappings, so a mapping to anyPolicy on such a
    /// CA is not refused, where AWS-LC and BoringSSL refuse it.
    #[test]
    fn openssl_ignores_a_mapping_to_any_policy_on_a_certificate_without_policies() {
        use crate::asn1::{oid as oid_node, sequence};
        let mut case = find(2, 0, 0, |c| {
            matches!(&c.expected, Expectation::Reachable(p) if p.len() == 4)
                && c.context.policy.is_none()
        });
        let Expectation::Reachable(path) = case.expected.clone() else {
            unreachable!("reachable");
        };
        let ca = case.graph.pool[usize::try_from(path[2]).expect("an index")];
        for edge in &mut case.graph.edges {
            edge.policies.clear();
        }
        let any = crate::pki::oid::ANY_POLICY;
        let pair = sequence(vec![oid_node(any), oid_node(any)]);
        let mappings = crate::pki::Extension::new(&[2, 5, 29, 33], true, sequence(vec![pair]));
        case.graph.edges[ca]
            .parts
            .tbs
            .extensions
            .push(mappings.to_node().expect("encodes"));
        case.context.policy = Some(crate::pki::PolicyInput::default());
        assert_eq!(aws_lc().predicts_accept(&case), Some(false));
        assert_eq!(openssl().predicts_accept(&case), Some(true));
        assert_eq!(
            openssl().explain_chain(&case, &path, &[crate::pki::POLICY_MAPPING_ANY_POLICY.id]),
            expected(&[PathClass::PoliciesGateMappings])
        );
        assert_eq!(
            aws_lc().explain_chain(&case, &path, &[crate::pki::POLICY_MAPPING_ANY_POLICY.id]),
            Explanation::Unexplained
        );
        // With certificatePolicies it reads the mapping and refuses.
        case.graph.edges[ca].policies = vec![match &oid_node(any).body {
            crate::asn1::Body::Primitive(octets) => octets.clone(),
            _ => unreachable!("an OID"),
        }];
        assert_eq!(openssl().predicts_accept(&case), Some(false));
        assert_eq!(
            openssl().explain_chain(&case, &path, &[crate::pki::POLICY_MAPPING_ANY_POLICY.id]),
            Explanation::Unexplained
        );
    }

    /// webpki supports no policy extension: a critical one on the leaf is
    /// its UnsupportedCriticalExtension, on an intermediate the certificate
    /// is left out and the path has no issuer.
    #[test]
    fn webpki_refuses_a_critical_policy_extension() {
        let case = find(2, 0, 0, |c| {
            matches!(&c.expected, Expectation::Reachable(p) if p.len() == 4)
                && c.context.policy.is_none()
        });
        let Expectation::Reachable(path) = case.expected.clone() else {
            unreachable!("reachable");
        };
        let edge_at = |at: usize| case.graph.pool[usize::try_from(path[at]).expect("an index")];
        assert_eq!(webpki().predicts_accept(&case), Some(true));
        let unsupported = rejected(RejectClass::Policy, "UnsupportedCriticalExtension");
        let unknown = rejected(RejectClass::Path, "UnknownIssuer");

        let mut on_leaf = case.clone();
        require_explicit_policy(&mut on_leaf.graph.edges[edge_at(0)], 5);
        assert_eq!(webpki().predicts_accept(&on_leaf), Some(false));
        assert_eq!(
            webpki().explain_verdict(&on_leaf, Some(&predicted(&webpki(), &on_leaf))),
            expected(&[PathClass::UnsupportedCritical])
        );
        assert_eq!(
            webpki().explain_verdict(&on_leaf, Some(&unsupported)),
            expected(&[PathClass::UnsupportedCritical])
        );
        assert_eq!(
            webpki().explain_verdict(&on_leaf, Some(&unknown)),
            Explanation::Unexplained
        );

        let mut on_ca = case.clone();
        require_explicit_policy(&mut on_ca.graph.edges[edge_at(1)], 5);
        assert_eq!(webpki().predicts_accept(&on_ca), Some(false));
        assert_eq!(
            webpki().explain_verdict(&on_ca, Some(&unknown)),
            expected(&[PathClass::UnsupportedCritical])
        );
        // OpenSSL processes the extension.
        assert_eq!(openssl().predicts_accept(&on_ca), Some(true));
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
        // anyPolicy (2.5.29.32.0) matches every policy.
        let mut any = case.clone();
        for edge in &mut any.graph.edges {
            edge.policies = vec![vec![0x55, 0x1d, 0x20, 0x00]];
        }
        assert_eq!(boringssl().predicts_accept(&any), Some(true));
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
    fn a_generated_leaf_anchor_is_undetermined_for_a_library_that_builds_above_it() {
        let case = find(3, 0, 3, |c| {
            c.graph.extras.contains(&crate::pki::Extra::LeafAnchor)
                && matches!(c.expected, Expectation::Reachable(_))
        });
        assert_eq!(openssl().predicts_accept(&case), None);
        assert_eq!(boringssl().predicts_accept(&case), Some(true));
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

    /// A BouncyCastle target as its worker declares it
    /// (`adapters/java/*/Main.java`): bcprov with MaxDepth, bc-fips with
    /// AKI matching instead.
    fn bc(name: &str) -> TargetModel {
        let mut features = vec![
            Feature::PurposeCheck,
            Feature::PurposeOid,
            Feature::KeyUsageCheck,
            Feature::PolicyCheck,
            Feature::NameConstraintsDns,
            Feature::AnchorOfferedAsIntermediate,
            Feature::CaCertAsAnchor,
            Feature::BacktrackingPathBuilder,
            Feature::ReportsChain,
        ];
        features.push(if name == bc::BCPROV {
            Feature::MaxDepth
        } else {
            Feature::AkidIssuerMatching
        });
        TargetModel::of(&handshake(
            name,
            "path: CertPathBuilder PKIX, policy constraints always enforced",
            &features,
        ))
    }

    fn bcprov() -> TargetModel {
        bc(bc::BCPROV)
    }

    fn bc_fips() -> TargetModel {
        bc(bc::BC_FIPS)
    }

    /// `case` with its expectation as the graph's reachability says, after
    /// an edit of the graph or the context.
    fn reexpected(mut case: PathCase) -> PathCase {
        case.expected = match case.graph.reachable(&case.context) {
            Ok(_) => Expectation::Reachable(Vec::new()),
            Err(labels) => Expectation::Unreachable(labels),
        };
        case
    }

    /// The edges of the leaf, the CA and the root of [`short`].
    fn short_edges(case: &PathCase) -> (usize, usize, usize) {
        let root = case.graph.anchors[0].edge();
        let leaf = case.graph.leaf;
        let ca = (0..case.graph.edges.len())
            .find(|&e| e != root && e != leaf)
            .expect("the CA");
        (leaf, ca, root)
    }

    #[test]
    fn the_bouncycastle_targets_have_a_model_by_name() {
        let case = short();
        for model in [bcprov(), bc_fips()] {
            assert!(model.is_modelled());
            assert_eq!(model.predicts_accept(&case), Some(true));
        }
        for name in ["bcprov+received-tbs", "bc", "bc-fips-2.0.2"] {
            assert!(!bc(name).is_modelled(), "{name}");
        }
    }

    /// A straight chain with one violation drawn, `entry` (an encoding
    /// deviation if `None`), on a certificate `keep` keeps (given its pool
    /// index and edge), and that edge.
    fn one_violation(
        entry: Option<&str>,
        keep: impl Fn(&PathCase, usize, usize) -> bool,
    ) -> (PathCase, usize) {
        let pool = KeyPool::new(41);
        let profile = ChainProfile::new(vec![KeyKind::Ed25519])
            .expect("kinds")
            .with_defects_max(0)
            .with_extras_max(0)
            .with_violations_max(1);
        let violation = entry.map_or(crate::pki::CertViolation::Encoding, |id| {
            crate::pki::catalog()
                .iter()
                .position(|e| e.label.id == id)
                .map(crate::pki::CertViolation::Entry)
                .expect("an entry")
        });
        (0..40_000)
            .filter_map(|seed| {
                profile
                    .generate(&mut TestCase::random(seed, Budget::default()), &pool)
                    .ok()
            })
            .find_map(|case| {
                if case.context.purpose.is_some()
                    || case.context.peer_name.is_some()
                    || case.context.max_depth.is_some()
                    || case.context.policy.is_some()
                {
                    return None;
                }
                let (_, &edge) = case.graph.pool.iter().enumerate().find(|&(at, &edge)| {
                    case.graph.edges[edge].violations == [violation] && keep(&case, at, edge)
                })?;
                Some((case, edge))
            })
            .expect("a case")
    }

    /// The pool indices of the path the generic rules find in `case` once
    /// `edge`'s signature is good again.
    fn path_with_good_signature(case: &PathCase, edge: usize) -> Vec<u32> {
        let mut good = case.clone();
        good.graph.edges[edge]
            .defects
            .retain(|d| *d != EdgeDefect::BadSignature);
        let path = good.graph.reachable(&good.context).expect("a path");
        path.iter()
            .map(|e| {
                let at = good.graph.pool.iter().position(|p| p == e).expect("pooled");
                u32::try_from(at).expect("fits")
            })
            .collect()
    }

    /// An encoding deviation made after signing leaves a stale signature,
    /// a bad one for the generic rules; when its deviations are all
    /// lengths, BC reads the certificate, re-encodes the TBS to the DER
    /// that was signed and verifies it, so it accepts the chain. Not when
    /// a catalog entry broke the signature itself.
    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn bc_verifies_a_stale_signature_its_reencoding_gives_back() {
        const LENGTHS: [&str; 3] = [
            "asn1.length.long-form-short",
            "asn1.length.non-minimal",
            "asn1.length.indefinite",
        ];
        let (case, edge) = one_violation(None, |case, at, edge| {
            let ids: Vec<&str> = case.labels[at].iter().map(|l| l.id).collect();
            let asn1: Vec<&str> = ids
                .iter()
                .copied()
                .filter(|i| i.starts_with("asn1."))
                .collect();
            !case.graph.edges[edge].signature_intact()
                && ids.contains(&pki::SIGNATURE_STALE.id)
                && !asn1.is_empty()
                && asn1.iter().all(|i| LENGTHS.contains(i))
        });
        assert!(matches!(&case.expected, Expectation::Unreachable(l)
            if l.len() == 1 && l[0].id == BAD_SIGNATURE));
        let chain = path_with_good_signature(&case, edge);
        let reencoded = expected(&[PathClass::ReEncodedSignature]);
        for model in [bcprov(), bc_fips()] {
            assert_eq!(model.predicts_accept(&case), Some(true));
            assert_eq!(model.explain_verdict(&case, None), reencoded);
            assert_eq!(
                model.explain_chain(&case, &chain, &[BAD_SIGNATURE]),
                reencoded
            );
        }
        assert_eq!(webpki().predicts_accept(&case), Some(false));
        assert_eq!(
            webpki().explain_chain(&case, &chain, &[BAD_SIGNATURE]),
            Explanation::Unexplained
        );
        // A signature flipped after signing, of a certificate the root
        // issued: the root's key no longer verifies it, so BC does not take
        // the root as its anchor and finds no other issuer ("No issuer
        // certificate", Path), and does not validate a path to the root.
        let (flipped, edge) = one_violation(Some(pki::SIGNATURE_STALE.id), |case, _, edge| {
            let root = case.graph.anchors[0].edge();
            !case.graph.edges[edge].signature_intact()
                && case.graph.edges[edge].issuer == case.graph.edges[root].subject
        });
        let chain = path_with_good_signature(&flipped, edge);
        for model in [bcprov(), bc_fips()] {
            assert_eq!(model.predicts_accept(&flipped), Some(false));
            let reasons = model.predict(&flipped).expect("a prediction").reasons;
            assert_eq!(reasons, [Reason::class(RejectClass::Path)]);
            assert_eq!(
                model.explain_chain(&flipped, &chain, &[BAD_SIGNATURE]),
                Explanation::Unexplained
            );
        }
    }

    /// A certificate signed as received over a TBS with an encoding
    /// deviation (`pki.chain.tbs-encoding-deviation`) is on a valid path for
    /// the generic rules. BC verifies its DER re-encoding: a length in a
    /// longer form than needed is re-encoded, so the signature fails for
    /// both flavours and the certificate has no issuer; bcprov re-encodes
    /// or refuses other deviations the reader sees too, while whether
    /// bc-fips keeps them depends on the deviation; a deviation inside an
    /// extnValue, which BC keeps as received, verifies.
    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn bc_refuses_a_signature_over_a_tbs_with_a_deviation() {
        const LENGTHS: [&str; 3] = [
            "asn1.length.long-form-short",
            "asn1.length.non-minimal",
            "asn1.length.indefinite",
        ];
        let received = |pick: fn(&[&str]) -> bool| {
            one_violation(None, move |case, at, _| {
                let ids: Vec<&str> = case.labels[at].iter().map(|l| l.id).collect();
                ids.contains(&pki::TBS_ENCODING_DEVIATION.id) && pick(&ids)
            })
            .0
        };
        let lengths = received(|ids| {
            let found: Vec<String> = ids
                .iter()
                .filter(|i| i.starts_with("asn1."))
                .map(|i| (*i).to_owned())
                .collect();
            !found.is_empty() && found.iter().all(|i| LENGTHS.contains(&i.as_str()))
        });
        let utc = received(|ids| ids.contains(&"asn1.time.utc-fraction"));
        let unseen = received(|ids| ids.contains(&"pki.sequence.trailing-element"));
        let reencoded = |model: &TargetModel, case: &PathCase| {
            model.explain_verdict(case, Some(&predicted(model, case)))
        };
        for case in [&lengths, &utc, &unseen] {
            assert!(reachable(case));
            assert_eq!(webpki().predicts_accept(case), Some(true));
        }
        for model in [bcprov(), bc_fips()] {
            assert_eq!(model.predicts_accept(&lengths), Some(false));
            assert_eq!(
                reencoded(&model, &lengths),
                expected(&[PathClass::ReEncodedSignature])
            );
            assert_eq!(model.predicts_accept(&unseen), Some(true));
        }
        assert_eq!(bcprov().predicts_accept(&utc), Some(false));
        assert_eq!(
            reencoded(&bcprov(), &utc),
            expected(&[PathClass::ReEncodedSignature])
        );
        assert_eq!(bc_fips().predicts_accept(&utc), None);
        assert_eq!(
            bc_fips().explain_verdict(&utc, None),
            expected(&[PathClass::ModelUndetermined(Undetermined::ReEncoding)])
        );
    }

    /// The model's reject for the case with a violated intermediate left
    /// out explains a Path reject only as the library words the rule that
    /// stops what is left: with nothing left, a refusal's text, not a
    /// pathLen one; with a pathLen defect left, that library's pathLen
    /// text, not another library's.
    #[test]
    fn a_path_reject_without_the_violated_names_the_rule_left() {
        let crl = crate::pki::catalog()
            .iter()
            .position(|e| e.label.id == "pki.crl-dp.empty-point")
            .map(CertViolation::Entry)
            .expect("an entry");
        let undetermined = expected(&[PathClass::ModelUndetermined(
            Undetermined::CertificateViolation,
        )]);
        let model = aws_lc();
        let ossl = rejected(RejectClass::Path, "path length constraint exceeded");
        let webpki_text = rejected(RejectClass::Path, "PathLenConstraintViolated");
        let refusal = rejected(RejectClass::Path, "unable to get local issuer certificate");
        let left = |case: &PathCase, edge: usize| {
            let at = case.graph.pool.iter().position(|&e| e == edge);
            let mut without = case.clone();
            without
                .intermediates
                .retain(|&i| usize::try_from(i).ok() != at);
            model.predict(&without)
        };
        let (mut nothing, mut path_len) = (None, None);
        for seed in 0..4000 {
            if nothing.is_some() && path_len.is_some() {
                break;
            }
            let Some(case) = find_seeded(seed, 4, 2, 2) else {
                continue;
            };
            if !reachable(&case) || model.predicts_accept(&case) != Some(true) {
                continue;
            }
            for edge in model.used_edges(&case) {
                if edge == case.graph.leaf || case.graph.is_anchor(edge) {
                    continue;
                }
                let Some(p) = left(&case, edge) else { continue };
                if p.accept != Some(false) {
                    continue;
                }
                let mut violated = case.clone();
                violated.graph.edges[edge].violations = vec![crl];
                if p.reasons.iter().all(|r| r.rule.is_none()) {
                    nothing.get_or_insert(violated);
                } else if p.reasons.iter().any(|r| r.rule == Some(PATH_LEN_EXCEEDED)) {
                    path_len.get_or_insert(violated);
                }
            }
        }
        let nothing = nothing.expect("a case with no path left");
        assert_eq!(
            model.explain_verdict(&nothing, Some(&ossl)),
            Explanation::Unexplained
        );
        assert_eq!(
            model.explain_verdict(&nothing, Some(&refusal)),
            undetermined
        );
        let path_len = path_len.expect("a case with a pathLen defect left");
        assert_eq!(model.explain_verdict(&path_len, Some(&ossl)), undetermined);
        assert_eq!(
            model.explain_verdict(&path_len, Some(&webpki_text)),
            Explanation::Unexplained
        );
    }

    /// A library may refuse one of two violated certificates and keep the
    /// other: webpki refused an intermediate with a fractional-seconds
    /// time and reported the name-constraint violation of the branch
    /// through a violated bridge. A rule left with only one of them out
    /// explains the reject though nothing is left with both out.
    #[test]
    fn a_path_reject_with_one_violated_certificate_out_is_explained() {
        let crl = crate::pki::catalog()
            .iter()
            .position(|e| e.label.id == "pki.crl-dp.empty-point")
            .map(CertViolation::Entry)
            .expect("an entry");
        let model = aws_lc();
        let ossl = rejected(RejectClass::Path, "path length constraint exceeded");
        let out = |case: &PathCase, edges: &[usize]| {
            let ats: Vec<u32> = edges
                .iter()
                .filter_map(|&e| case.graph.pool.iter().position(|&p| p == e))
                .filter_map(|at| u32::try_from(at).ok())
                .collect();
            let mut without = case.clone();
            without.intermediates.retain(|i| !ats.contains(i));
            model.predict(&without)
        };
        let rule_left = |p: Option<Prediction>, rule: &str| {
            p.is_some_and(|p| {
                p.accept == Some(false) && p.reasons.iter().any(|r| r.rule == Some(rule))
            })
        };
        let violated = (0..4000)
            .find_map(|seed| {
                let case = find_seeded(seed, 4, 2, 2)?;
                if !reachable(&case) || model.predicts_accept(&case) != Some(true) {
                    return None;
                }
                let used: Vec<usize> = model
                    .used_edges(&case)
                    .into_iter()
                    .filter(|&e| e != case.graph.leaf && !case.graph.is_anchor(e))
                    .collect();
                used.iter().find_map(|&a| {
                    used.iter().find_map(|&b| {
                        (a != b
                            && rule_left(out(&case, &[a]), PATH_LEN_EXCEEDED)
                            && !rule_left(out(&case, &[a, b]), PATH_LEN_EXCEEDED)
                            && !rule_left(out(&case, &[b]), PATH_LEN_EXCEEDED))
                        .then(|| {
                            let mut violated = case.clone();
                            violated.graph.edges[a].violations = vec![crl];
                            violated.graph.edges[b].violations = vec![crl];
                            violated
                        })
                    })
                })
            })
            .expect("a case");
        assert_eq!(
            model.explain_verdict(&violated, Some(&ossl)),
            expected(&[PathClass::ModelUndetermined(
                Undetermined::CertificateViolation
            )])
        );
    }

    /// An accept the model contradicts is spared only when the model
    /// accepts the case with the violated certificates it uses left out:
    /// BC accepting a chain whose intermediate was signed as received over a
    /// TBS with a non-minimal length is a model mismatch (nothing else
    /// leads to the root), while a greedy builder that accepts where its
    /// model takes a certificate whose signature a violation broke may have
    /// refused it and built through another.
    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn an_accept_is_spared_only_where_the_model_accepts_without_the_violated() {
        const LENGTHS: [&str; 3] = [
            "asn1.length.long-form-short",
            "asn1.length.non-minimal",
            "asn1.length.indefinite",
        ];
        let (case, _) = one_violation(None, |case, at, edge| {
            let ids: Vec<&str> = case.labels[at].iter().map(|l| l.id).collect();
            let asn1: Vec<&str> = ids
                .iter()
                .copied()
                .filter(|i| i.starts_with("asn1."))
                .collect();
            edge != case.graph.leaf
                && ids.contains(&pki::TBS_ENCODING_DEVIATION.id)
                && !asn1.is_empty()
                && asn1.iter().all(|i| LENGTHS.contains(i))
        });
        assert!(reachable(&case));
        for model in [bcprov(), bc_fips()] {
            assert_eq!(model.predicts_accept(&case), Some(false));
            assert!(model.contradicts(&case, None));
        }
        let stale = crate::pki::catalog()
            .iter()
            .position(|e| e.label.id == pki::SIGNATURE_STALE.id)
            .map(CertViolation::Entry)
            .expect("an entry");
        let model = aws_lc();
        let (broken, plain) = (0..4000)
            .find_map(|seed| {
                let case = find_seeded(seed, 4, 0, 2)?;
                model.used_edges(&case).into_iter().find_map(|edge| {
                    if edge == case.graph.leaf || case.graph.is_anchor(edge) {
                        return None;
                    }
                    let mut plain = case.clone();
                    plain.graph.edges[edge]
                        .defects
                        .push(EdgeDefect::BadSignature);
                    let plain = reexpected(plain);
                    let mut broken = plain.clone();
                    broken.graph.edges[edge].violations = vec![stale];
                    (reachable(&plain)
                        && model.predicts_accept(&plain) == Some(false)
                        && model.contradicts(&plain, None)
                        && !model.contradicts(&broken, None))
                    .then_some((broken, plain))
                })
            })
            .expect("a case");
        assert!(model.contradicts(&plain, None));
        assert!(!model.contradicts(&broken, None));
    }

    /// A refused certificate explains a Path reject only with a refusal's
    /// text: a reject for a pathLen or a name constraint of a case whose
    /// only violation is on the leaf's crlDistributionPoints stays
    /// unexplained for every model, while "no issuer" is the violation's.
    #[test]
    fn a_fake_path_reject_past_a_violated_leaf_is_unexplained() {
        let crl = crate::pki::catalog()
            .iter()
            .position(|e| e.label.id == "pki.crl-dp.empty-point")
            .map(CertViolation::Entry)
            .expect("an entry");
        let undetermined = expected(&[PathClass::ModelUndetermined(
            Undetermined::CertificateViolation,
        )]);
        for model in [
            webpki(),
            aws_lc(),
            openssl(),
            boringssl(),
            bcprov(),
            bc_fips(),
        ] {
            let case = find(4, 0, 2, |c| {
                reachable(c) && model.predicts_accept(c) == Some(true)
            });
            let mut violated = case.clone();
            violated.graph.edges[violated.graph.leaf].violations = vec![crl];
            for text in [
                "path length constraint exceeded",
                "PathLenConstraintViolated",
            ] {
                assert_eq!(
                    model.explain_verdict(&violated, Some(&rejected(RejectClass::Path, text))),
                    Explanation::Unexplained,
                    "{text}"
                );
            }
            for text in ["unable to get local issuer certificate", "UnknownIssuer"] {
                assert_eq!(
                    model.explain_verdict(&violated, Some(&rejected(RejectClass::Path, text))),
                    undetermined,
                    "{text}"
                );
            }
        }
    }

    /// A library that refuses a certificate for its violation goes on to
    /// the other branches of its search and may report what one of them
    /// breaks: BC refused a leaf with a critical authorityInfoAccess while
    /// it validated the path through its issuer and reported the bad
    /// signature of the branch through a same-name decoy, and refused the
    /// signature of a leaf whose TBS signature algorithm is not the outer
    /// one and reported the missing keyCertSign of the decoy it tried
    /// next. The reject is explained though the violation could not cause
    /// its class, and not without the violation.
    #[test]
    fn a_reject_from_another_branch_past_a_refused_certificate_is_undetermined() {
        let undetermined = expected(&[PathClass::ModelUndetermined(
            Undetermined::CertificateViolation,
        )]);
        for (id, class) in [
            ("pki.aia.critical", RejectClass::Signature),
            ("pki.algorithm.mismatch", RejectClass::Usage),
        ] {
            let violation = crate::pki::catalog()
                .iter()
                .position(|e| e.label.id == id)
                .map(CertViolation::Entry)
                .expect("an entry");
            assert!(!violation_classes(violation, &[]).contains(&class), "{id}");
            let reject = rejected(class, "x");
            let model = bcprov();
            let (case, violated) = (0..4000)
                .find_map(|seed| {
                    let case = find_seeded(seed, 4, 2, 2)?;
                    if !reachable(&case) || model.predicts_accept(&case) != Some(true) {
                        return None;
                    }
                    let mut violated = case.clone();
                    violated.graph.edges[violated.graph.leaf].violations = vec![violation];
                    (model.explain_verdict(&violated, Some(&reject)) == undetermined)
                        .then_some((case, violated))
                })
                .expect("a case");
            assert_eq!(
                model.explain_verdict(&case, Some(&reject)),
                Explanation::Unexplained,
                "{id}"
            );
            assert_eq!(
                model.explain_verdict(&violated, Some(&rejected(RejectClass::Name, "x"))),
                Explanation::Unexplained,
                "{id}"
            );
        }
    }

    /// BC verifies a signature over its DER re-encoding of the TBS: a leaf
    /// whose TBS has a non-minimal length, signed over those octets, does
    /// not verify for BC, which rejects with Signature; a non-minimal outer
    /// length leaves the TBS as signed.
    #[test]
    fn bc_verifies_each_signature_over_the_der_of_the_tbs() {
        use crate::asn1::{EncodeLimits, LengthForm, Limits, Path, encode, parse};
        let case = short();
        let at = usize::try_from(case.leaf).expect("an index");
        let edge = &case.graph.edges[case.graph.leaf];
        let (kind, index) = case.graph.entities[edge.issuer].key;
        let pool = KeyPool::new(41);
        let signer = pool.signer(kind, index).expect("a key");
        let with_leaf = |edit: &dyn Fn(&mut crate::asn1::Node), resign: bool| {
            let mut case = case.clone();
            let certificate = if resign {
                let mut tbs = edge.parts.tbs_node();
                edit(&mut tbs);
                crate::pki::assemble(tbs, edge.parts.tbs.signature_index(), signer).expect("signs")
            } else {
                let mut certificate = parse(&case.certs[at], Limits::default())
                    .expect("parses")
                    .to_node()
                    .expect("one certificate");
                edit(&mut certificate);
                certificate
            };
            case.certs[at] = encode(&certificate, &EncodeLimits::default()).expect("encodes");
            case
        };
        let long = |node: &mut crate::asn1::Node| {
            node.encoding.length = LengthForm::Long { octets: 3 };
        };
        let received = with_leaf(&long, true);
        assert_ne!(received.certs[at], case.certs[at]);
        let signature = rejected(RejectClass::Signature, "certificate does not verify");
        for model in [bcprov(), bc_fips()] {
            assert_eq!(model.predicts_accept(&received), Some(false));
            assert_eq!(
                model.explain_verdict(&received, Some(&signature)),
                expected(&[PathClass::ReEncodedSignature])
            );
            assert_eq!(
                model.explain_verdict(&received, Some(&rejected(RejectClass::Path, "x"))),
                Explanation::Unexplained
            );
        }
        assert_eq!(webpki().predicts_accept(&received), Some(true));
        let outer = with_leaf(&long, false);
        assert_ne!(outer.certs[at], case.certs[at]);
        assert_eq!(bcprov().predicts_accept(&outer), Some(true));
        // A stale signature: over the DER before a deviation inside the
        // TBS (`deviate_signed` labels it). BC's re-encoding undoes a
        // length; another deviation, the model cannot tell.
        let stale = |path: Vec<usize>, change: &dyn Fn(&mut crate::asn1::Node)| {
            let mut case = case.clone();
            let mut certificate = parse(&case.certs[at], Limits::default())
                .expect("parses")
                .to_node()
                .expect("one certificate");
            crate::pki::deviate_signed(
                &mut certificate,
                edge.parts.tbs.signature_index(),
                signer,
                &Path(path),
                change,
            )
            .expect("applies");
            case.certs[at] = encode(&certificate, &EncodeLimits::default()).expect("encodes");
            case.labels[at] = crate::asn1::collect_labels(&certificate)
                .into_iter()
                .map(|(_, label)| label)
                .collect();
            assert!(
                case.labels[at]
                    .iter()
                    .any(|l| l.id == pki::SIGNATURE_STALE.id)
            );
            case
        };
        let length = stale(vec![0], &long);
        assert_eq!(bcprov().predicts_accept(&length), Some(true));
        let tag = stale(vec![0, 1], &|serial: &mut crate::asn1::Node| {
            serial.encoding.tag_form = crate::asn1::TagForm::HighForm { padding: 0 };
        });
        assert_eq!(bcprov().predicts_accept(&tag), None);
        assert_eq!(
            bcprov().explain_verdict(&tag, None),
            expected(&[PathClass::ModelUndetermined(Undetermined::ReEncoding)])
        );
        // Without the label, the same octets were signed as received.
        let mut unlabelled = length.clone();
        unlabelled.labels[at] = case.labels[at].clone();
        assert_eq!(bcprov().predicts_accept(&unlabelled), Some(false));
    }

    /// BC processes policies on every path: a requireExplicitPolicy that
    /// takes effect binds without a policy input, and with an initial set
    /// that is not anyPolicy a policy of that set must remain.
    #[test]
    fn bc_applies_policy_constraints_without_a_policy_input() {
        let mut case = find(2, 0, 0, |c| {
            matches!(&c.expected, Expectation::Reachable(p) if p.len() == 4)
                && c.context.policy.is_none()
                && c.context.max_depth.is_none()
        });
        let Expectation::Reachable(path) = case.expected.clone() else {
            unreachable!("reachable");
        };
        let upper_ca = case.graph.pool[usize::try_from(path[2]).expect("an index")];
        for edge in &mut case.graph.edges {
            edge.policies.clear();
        }
        require_explicit_policy(&mut case.graph.edges[upper_ca], 2);
        let case = reexpected(case);
        assert!(reachable(&case));
        let policy_reject = rejected(
            RejectClass::Path,
            "No valid policy tree found when one expected.",
        );
        for model in [bcprov(), bc_fips()] {
            assert_eq!(model.predicts_accept(&case), Some(false));
            assert_eq!(
                model.explain_verdict(&case, Some(&policy_reject)),
                expected(&[PathClass::PolicyConstraintsAlways])
            );
            assert_eq!(
                model.explain_verdict(&case, Some(&rejected(RejectClass::Path, "x"))),
                Explanation::Unexplained
            );
        }
        let ours = vec![0x2b, 0x06, 0x01, 0x04, 0x01, 0x81, 0xfd, 0x59, 0x02];
        let other = vec![0x2b, 0x06, 0x01, 0x04, 0x01, 0x81, 0xfd, 0x59, 0x03];
        let mut asserted = case.clone();
        for edge in &mut asserted.graph.edges {
            edge.policies = vec![ours.clone()];
        }
        assert_eq!(bcprov().predicts_accept(&asserted), Some(true));
        for (initial, accept) in [(vec![ours.clone()], true), (vec![other], false)] {
            let mut input = asserted.clone();
            input.context.policy = Some(crate::pki::PolicyInput {
                initial,
                ..crate::pki::PolicyInput::default()
            });
            let input = reexpected(input);
            // The chain's own requireExplicitPolicy binds once a policy
            // item asks for processing, so the expectation agrees.
            assert_eq!(reachable(&input), accept);
            assert_eq!(bcprov().predicts_accept(&input), Some(accept));
        }
    }

    /// bcprov counts the intermediates that are not self-issued against a
    /// MaxDepth, bc-fips allows one more than asked.
    #[test]
    fn bc_counts_the_intermediates_by_its_flavours_rule() {
        let mut case = find(2, 0, 0, |c| {
            matches!(&c.expected, Expectation::Reachable(p) if p.len() == 4)
                && c.context.peer_name.is_none()
                && c.context.policy.is_none()
        });
        let Expectation::Reachable(path) = case.expected.clone() else {
            unreachable!("reachable");
        };
        case.context.max_depth = Some(1);
        let case = reexpected(case);
        assert!(!reachable(&case));
        assert_eq!(bcprov().predicts_accept(&case), Some(false));
        assert_eq!(bc_fips().predicts_accept(&case), Some(true));
        assert_eq!(
            bc_fips().explain_verdict(&case, None),
            expected(&[PathClass::DepthRule])
        );
        // Its chain has one intermediate past the limit: explained for
        // bc-fips, not for bcprov, and not two past it.
        let depth = [MAX_DEPTH_EXCEEDED];
        assert_eq!(
            bc_fips().explain_chain(&case, &path, &depth),
            expected(&[PathClass::DepthRule])
        );
        assert_eq!(
            bcprov().explain_chain(&case, &path, &depth),
            Explanation::Unexplained
        );
        let mut zero = case.clone();
        zero.context.max_depth = Some(0);
        assert_eq!(bc_fips().predicts_accept(&zero), Some(false));
        assert_eq!(
            bc_fips().explain_chain(&zero, &path, &depth),
            Explanation::Unexplained
        );
        // A CA whose issuer is its subject name (self-issued) does not count
        // against a depth, as RFC 5280 6.1.4 (l) has it: bcprov agrees with
        // the expectation, bc-fips allows one more, the OpenSSL family
        // counts it.
        let mut issued = short();
        let (leaf, ca, root) = short_edges(&issued);
        let root_name = issued.graph.edges[root].parts.tbs.subject.clone();
        issued.graph.edges[ca].parts.tbs.subject = root_name.clone();
        issued.graph.edges[leaf].parts.tbs.issuer = root_name;
        issued.context.max_depth = Some(0);
        let issued = reexpected(issued);
        assert!(reachable(&issued));
        assert_eq!(bcprov().predicts_accept(&issued), Some(true));
        assert_eq!(bc_fips().predicts_accept(&issued), Some(true));
        for model in [aws_lc(), openssl(), boringssl()] {
            assert_eq!(model.predicts_accept(&issued), Some(false));
            assert_eq!(
                model.explain_verdict(
                    &issued,
                    Some(&rejected(RejectClass::Path, "certificate chain too long"))
                ),
                expected(&[PathClass::DepthRule])
            );
        }
    }

    /// Whether the expected path of `case` passes through the certificate
    /// of `edge`.
    fn on_expected_path(case: &PathCase, edge: usize) -> bool {
        matches!(&case.expected, Expectation::Reachable(path)
            if path.iter().any(|&at| usize::try_from(at).ok()
                .and_then(|at| case.graph.pool.get(at)) == Some(&edge)))
    }

    fn self_issued(case: &PathCase) -> bool {
        case.graph
            .extras
            .iter()
            .any(|e| matches!(e, crate::pki::Extra::SelfIssued { .. }))
    }

    /// A rollover certificate without an authorityKeyIdentifier (the decoy
    /// of its CA has none to name) is self-signed to the OpenSSL family,
    /// whatever its signature, so the chain ends there unless it is
    /// trusted.
    #[test]
    fn a_self_issued_certificate_without_an_aki_ends_the_chain_of_the_openssl_family() {
        let case = find(3, 0, 4, |c| {
            reachable(c)
                && self_issued(c)
                && c.context.peer_name.is_none()
                && c.context.max_depth.is_none()
                && c.context.policy.is_none()
                && c.graph.edges.iter().enumerate().any(|(at, e)| {
                    e.parts.tbs.subject == e.parts.tbs.issuer
                        && e.issuer != e.subject
                        && e.aki == AkiMode::Absent
                        && !c.graph.is_anchor(at)
                        && on_expected_path(c, at)
                })
                && !c.graph.is_anchor(c.graph.leaf)
        });
        let reject = rejected(
            RejectClass::Path,
            "self-signed certificate in certificate chain",
        );
        for model in [aws_lc(), openssl(), boringssl()] {
            assert_eq!(model.predicts_accept(&case), Some(false));
            let explanation = model.explain_verdict(&case, Some(&reject));
            assert!(
                matches!(&explanation, Explanation::Expected(c) if c.contains(&PathClass::SelfSignedByNames)),
                "{explanation:?}"
            );
        }
        // Another key identifier is what tells the certificate apart.
        let mut named = case.clone();
        for edge in &mut named.graph.edges {
            if edge.parts.tbs.subject == edge.parts.tbs.issuer && edge.issuer != edge.subject {
                edge.aki = AkiMode::Match;
            }
        }
        for model in [aws_lc(), openssl(), boringssl()] {
            assert_ne!(
                model.explain_verdict(&named, Some(&reject)),
                expected(&[PathClass::SelfSignedByNames])
            );
        }
    }

    /// X509_check_akid compares the key identifiers only if the certificate
    /// has a subjectKeyIdentifier: without one, an AKI does not tell a
    /// rollover from a self-signed certificate either.
    #[test]
    fn a_self_issued_certificate_without_a_ski_is_self_signed_whatever_its_aki() {
        let case = find(3, 0, 4, |c| {
            self_issued(c)
                && c.graph.edges.iter().any(|e| {
                    e.parts.tbs.subject == e.parts.tbs.issuer
                        && e.issuer != e.subject
                        && e.aki == AkiMode::Match
                        && e.has_subject_key_identifier()
                })
        });
        let mut edge = case
            .graph
            .edges
            .iter()
            .find(|e| {
                e.parts.tbs.subject == e.parts.tbs.issuer
                    && e.issuer != e.subject
                    && e.aki == AkiMode::Match
            })
            .expect("a rollover")
            .clone();
        assert!(!openssl().by_names(&edge));
        let at = (0..edge.parts.tbs.extensions.len())
            .find(|&at| {
                let mut without = edge.clone();
                without.parts.tbs.extensions.remove(at);
                !without.has_subject_key_identifier()
            })
            .expect("a subjectKeyIdentifier");
        edge.parts.tbs.extensions.remove(at);
        assert!(openssl().by_names(&edge));
        // AWS-LC and BoringSSL fail the keyUsage check of a certificate
        // without keyCertSign; OpenSSL does not look at it.
        edge.defects.push(EdgeDefect::NoKeyCertSign);
        assert!(openssl().by_names(&edge));
        assert!(!aws_lc().by_names(&edge));
        assert!(!boringssl().by_names(&edge));
    }

    /// webpki counts a self-issued CA against a pathLenConstraint above it
    /// (`sub_ca_count`), which RFC 5280 6.1.4 (l) does not.
    #[test]
    fn webpki_counts_a_self_issued_ca_against_a_path_length() {
        let case = find(4, 3, 4, |c| {
            reachable(c)
                && self_issued(c)
                && c.context.peer_name.is_none()
                && c.context.max_depth.is_none()
                && c.context.policy.is_none()
                && c.context.purpose.is_none()
                && webpki().predicts_accept(c) == Some(false)
                && c.graph.edges.iter().any(|e| e.path_len.is_some())
                && c.graph
                    .edges
                    .iter()
                    .all(|e| e.violations.is_empty() && !e.has_critical_policy_extension())
        });
        assert_eq!(
            webpki().explain_verdict(&case, Some(&predicted(&webpki(), &case))),
            expected(&[PathClass::DepthRule])
        );
    }

    /// bc-fips takes an intermediate only if its subjectKeyIdentifier is
    /// the AKI's keyIdentifier, so it misses a path past a decoy the AKI
    /// names, and one through an issuer without a subjectKeyIdentifier; an
    /// anchor is matched by name and signature alone. bcprov matches by
    /// name.
    #[test]
    fn bc_fips_matches_the_aki_among_the_intermediates_only() {
        let decoy = find(4, 0, 2, |c| {
            reachable(c)
                && labelled(c, AKI_NAMES_DECOY)
                && c.context.max_depth.is_none()
                && bc_fips().predicts_accept(c) == Some(false)
        });
        assert_eq!(bcprov().predicts_accept(&decoy), Some(true));
        assert_eq!(
            bc_fips().explain_verdict(&decoy, Some(&predicted(&bc_fips(), &decoy))),
            expected(&[PathClass::AkidIssuerMatching])
        );
        let mut no_ski = short();
        let (_, ca, root) = short_edges(&no_ski);
        no_ski.graph.edges[ca].parts.tbs.extensions.retain(|e| {
            let ski = crate::asn1::oid(oid::SUBJECT_KEY_IDENTIFIER);
            !matches!(&e.body, crate::asn1::Body::Constructed(parts)
                    if parts.first().is_some_and(|id| id.body == ski.body))
        });
        assert!(!no_ski.graph.edges[ca].has_subject_key_identifier());
        assert_eq!(bc_fips().predicts_accept(&no_ski), Some(false));
        assert_eq!(bcprov().predicts_accept(&no_ski), Some(true));
        assert_eq!(aws_lc().predicts_accept(&no_ski), Some(true));
        let mut wrong = short();
        let leaf_entity = wrong.graph.edges[wrong.graph.leaf].subject;
        wrong.graph.edges[ca].aki = AkiMode::Wrong(leaf_entity);
        assert_eq!(
            wrong.graph.edges[ca].issuer,
            wrong.graph.edges[root].subject
        );
        assert_eq!(bc_fips().predicts_accept(&wrong), Some(true));
    }

    /// bc-fips 2.0.0 has no ML-DSA key factory: it refuses a path to a
    /// leaf with an ML-DSA key, and takes an ML-DSA anchor of the issuer's
    /// name unverified, whose key the validator then cannot read.
    #[cfg(feature = "ml-dsa")]
    #[test]
    fn bc_fips_reads_no_ml_dsa_key() {
        let ml_dsa = (KeyKind::MlDsa(crate::pki::Level::L65), 0);
        let mut leaf = short();
        let entity = leaf.graph.edges[leaf.graph.leaf].subject;
        leaf.graph.entities[entity].key = ml_dsa;
        assert_eq!(bcprov().predicts_accept(&leaf), Some(true));
        assert_eq!(bc_fips().predicts_accept(&leaf), Some(false));
        let null = rejected(
            RejectClass::Path,
            "caused by java.lang.NullPointerException: subjectPublicKey must be non-null",
        );
        assert_eq!(
            bc_fips().explain_verdict(&leaf, Some(&null)),
            expected(&[PathClass::MissingKeyFactory])
        );
        // With a decoy the AKI names too, only both rules together make
        // the reject: each is a cause.
        let mut both = find(4, 0, 2, |c| {
            reachable(c)
                && labelled(c, AKI_NAMES_DECOY)
                && c.context.max_depth.is_none()
                && bc_fips().predicts_accept(c) == Some(false)
        });
        let entity = both.graph.edges[both.graph.leaf].subject;
        both.graph.entities[entity].key = ml_dsa;
        assert_eq!(
            bc_fips().predict(&both).map(|p| (p.accept, p.causes)),
            Some((
                Some(false),
                vec![PathClass::AkidIssuerMatching, PathClass::MissingKeyFactory]
            ))
        );
        // Next to the root, which of the two the JDK's set yields first
        // decides; alone, it ends the search.
        let mut case = with_namesake_anchors(&short(), 1, true);
        let namesake = case.graph.edges.len() - 1;
        let entity = case.graph.edges[namesake].subject;
        case.graph.entities[entity].key = ml_dsa;
        assert_eq!(bcprov().predicts_accept(&case), Some(true));
        assert_eq!(bc_fips().predicts_accept(&case), None);
        assert_eq!(
            bc_fips().explain_verdict(&case, None),
            expected(&[PathClass::ModelUndetermined(Undetermined::SeveralAnchors)])
        );
        case.anchors.truncate(1);
        case.graph.anchors.remove(0);
        let alone = reexpected(case);
        assert!(!reachable(&alone));
        assert_eq!(bc_fips().predicts_accept(&alone), Some(false));
        let algorithm = rejected(
            RejectClass::Algorithm,
            "Algorithm identifier of public key of trust anchor could not be read.",
        );
        assert!(!bc_fips().contradicts(&alone, Some(&algorithm)));
        assert!(bc_fips().contradicts(&alone, Some(&rejected(RejectClass::Path, "x"))));
        assert!(bcprov().contradicts(&alone, Some(&algorithm)));
    }

    /// BC trusts a leaf among the anchors only as its own issuer: a leaf
    /// issued by a CA is built above, so a path that breaks above it is
    /// refused, where the generic rule trusts the leaf as it is.
    #[test]
    fn bc_trusts_a_leaf_anchor_only_as_its_own_issuer() {
        let mut case = short();
        let (leaf, ca, _) = short_edges(&case);
        case.graph.anchors.push(Anchor::Certificate(leaf));
        case.anchors.push(case.leaf);
        case.expected = Expectation::Reachable(vec![case.leaf]);
        assert_eq!(bcprov().predicts_accept(&case), Some(true));
        let time = case.context.time;
        case.graph.edges[ca].validity = (time - 2, time - 1);
        assert!(reachable(&reexpected(case.clone())));
        assert_eq!(bcprov().predicts_accept(&case), Some(false));
        let expired = rejected(RejectClass::Time, "certificate expired");
        assert_eq!(
            bcprov().explain_verdict(&case, Some(&expired)),
            expected(&[PathClass::AnchorAsLeaf])
        );
    }

    /// A leaf that is an anchor, in a pool with a certificate whose key
    /// bc-fips cannot read: which error it reports first is the order of
    /// the JDK's sets, so its refusal is left undetermined, where
    /// bcprov's is not.
    #[cfg(feature = "ml-dsa")]
    #[test]
    fn bc_fips_leaves_a_leaf_anchor_with_an_unreadable_key_undetermined() {
        let mut case = short();
        let (leaf, ca, _) = short_edges(&case);
        case.graph.anchors.push(Anchor::Certificate(leaf));
        case.anchors.push(case.leaf);
        case.expected = Expectation::Reachable(vec![case.leaf]);
        let time = case.context.time;
        case.graph.edges[leaf].validity = (time - 2, time - 1);
        let entity = case.graph.edges[ca].subject;
        case.graph.entities[entity].key = (KeyKind::MlDsa(crate::pki::Level::L65), 0);
        assert_eq!(bcprov().predicts_accept(&case), Some(false));
        assert_eq!(bc_fips().predicts_accept(&case), None);
        assert_eq!(
            bc_fips().explain_verdict(&case, Some(&rejected(RejectClass::Path, "x"))),
            expected(&[PathClass::ModelUndetermined(Undetermined::LeafIsAnchor)])
        );
        case.graph.entities[entity].key = (KeyKind::Ed25519, 0);
        assert_eq!(bc_fips().predicts_accept(&case), Some(false));
    }

    /// A reject is BC's for a failure its search meets: an expired leaf is
    /// Time, a bad signature below the CA under the anchor Signature, and
    /// one by the anchor leaves no issuer (Path), since BC matches an
    /// anchor by its signature.
    #[test]
    fn bc_rejects_for_the_failures_of_its_search() {
        let path = rejected(RejectClass::Path, "No issuer certificate");
        let signature = rejected(RejectClass::Signature, "does not verify");
        let time = rejected(RejectClass::Time, "expired");
        let mut expired = short();
        let (leaf, ca, _) = short_edges(&expired);
        let now = expired.context.time;
        expired.graph.edges[leaf].validity = (now - 2, now - 1);
        let expired = reexpected(expired);
        assert!(!bcprov().contradicts(&expired, Some(&time)));
        assert!(bcprov().contradicts(&expired, Some(&path)));
        assert!(bcprov().contradicts(&expired, None));
        let mut below = short();
        below.graph.edges[leaf].parts.issuer_index = crate::pki::KEY_SLOTS - 1;
        let below = reexpected(below);
        assert!(!bcprov().contradicts(&below, Some(&signature)));
        assert!(bcprov().contradicts(&below, Some(&path)));
        let mut by_anchor = short();
        by_anchor.graph.edges[ca].parts.issuer_index = crate::pki::KEY_SLOTS - 1;
        let by_anchor = reexpected(by_anchor);
        assert!(!bcprov().contradicts(&by_anchor, Some(&path)));
        assert!(bcprov().contradicts(&by_anchor, Some(&signature)));
        // Two CAs of one name, one expired and one the anchor did not
        // sign: BC reports the last failure, Time or no issuer.
        let mut both = short();
        let mut other = both.graph.edges[ca].clone();
        other.parts.issuer_index = crate::pki::KEY_SLOTS - 1;
        both.graph.edges.push(other);
        both.graph.pool.push(both.graph.edges.len() - 1);
        both.intermediates
            .push(u32::try_from(both.graph.pool.len() - 1).expect("an index"));
        both.graph.edges[ca].validity = (now - 2, now - 1);
        let both = reexpected(both);
        assert_eq!(bcprov().predicts_accept(&both), Some(false));
        assert!(!bcprov().contradicts(&both, Some(&time)));
        assert!(!bcprov().contradicts(&both, Some(&path)));
        assert!(bcprov().contradicts(&both, Some(&signature)));
    }

    /// A search past the calls the model walks leaves it undetermined: the
    /// short chain takes two, the leaf's and the CA's.
    #[test]
    fn a_bc_search_past_the_bound_is_undetermined() {
        let case = short();
        for (limit, accept) in [(1, None), (2, Some(true))] {
            let prediction = bcprov().bc_predict_within(&case, true, bc::Bc::Prov, limit);
            assert_eq!(prediction.accept, accept, "{limit}");
            if accept.is_none() {
                assert_eq!(
                    prediction.causes,
                    [PathClass::ModelUndetermined(Undetermined::SearchBound)]
                );
            }
        }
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
