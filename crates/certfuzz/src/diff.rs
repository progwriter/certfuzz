// SPDX-License-Identifier: Apache-2.0
//! Differential and metamorphic testing.
//!
//! Owns oracles (differential, metamorphic checks, resource), normalization
//! of field views via the tolerant reader, the group key, the same-group
//! shrink predicate, the expectations file, the requirement x stack matrix
//! and triage weights.
//!
//! Implemented so far: the parse and verify differential
//! ([`Differential`]) and the path differential (below). The first asks
//! every target of a case, skipping the targets that did not declare what
//! the case needs, and reports
//!
//! - a split of accept against reject for an operation,
//! - a mismatch of a field between targets that both accepted the parse and
//!   both report the field, compared after normalisation, and
//! - every crash and contract violation, which are findings of their own.
//!
//! The example of a cause is shrunk by [`shrink_cause`] (parse and verify) or
//! [`shrink_path_cause`] (path): a candidate runs on the target of the cause
//! alone and counts if the one-case matrix still flags the same cause.
//!
//! A target that did not declare `Feature::PolicyExtensions` may refuse a
//! certificate that marks certificatePolicies, policyMappings,
//! policyConstraints or inhibitAnyPolicy critical (RFC 5280 4.2), so its
//! reject of such a case takes no part in the split: the case is judged
//! among the other targets.
//!
//! Each [`Finding`] carries the labels of the case and what every target
//! said, and a [`Replay`] record (profile configuration, pool seed, choices)
//! that makes the case again. [`Report`] counts findings per [`GroupKey`].
//! The key is the kind and the label set, so it does not depend on which
//! targets are present; which of them agreed with which is the
//! [`Partition`] of a finding, counted inside the group
//! ([`Group::partitions`]). A rejection of a verification by a target that
//! rejected the parse of the case is marked ([`TargetReport::rejected_parse`]),
//! and so is a rejection that the adapter made itself rather than the
//! library ([`TargetReport::adapter_reject`]).
//! A real grouping (M9) is needed before the counts mean one cause each.
//!
//! The results matrix ([`Matrix`]) counts what every target did with every
//! parse, verify and path case per violation, with the flags that say where a
//! target accepted what a row expects to be rejected or rejected what it
//! expects to be accepted; with the `serde` feature it serializes to JSON.
//!
//! The causes of a run ([`Matrix::causes`]) are its flagged cells that fail a
//! run (a target accepting what a row expects rejected, a crash, an
//! unexplained path divergence, ...), keyed by target, operation, row and
//! flag; a run's causes are classified as new, gone or suppressed against
//! the causes files of earlier runs ([`Causes::classify`]).
//!
//! The path differential ([`Differential::run_path_cases`],
//! [`Differential::run_chain_profile`]) runs chain cases (`pki::PathCase`)
//! through every target that declares the path operation and what the case
//! needs, and reports a split of accept against reject, each verdict that
//! is not the case's expectation, and each accepted chain that is not a
//! valid path of the case's graph, in a [`PathReport`] grouped by
//! [`PathGroupKey`]. Each such divergence is classified (design 0007
//! decision F) by a [`TargetModel`] of every target that answered against
//! the expectation: a [`PathClass`] explains it when the model predicts
//! the target's verdict and names why it is not the expectation (a greedy
//! issuer choice, an authorityKeyIdentifier that names a decoy, keyUsage
//! ignored, webpki's depth cap or budgets, OpenSSL's X509_STRICT, anchor
//! checks, BoringSSL's and BC's policy constraints, a leaf that is an
//! anchor, BC's signatures over the DER re-encoding of each TBS, its count
//! against a MaxDepth and bc-fips's missing ML-DSA key factory). The
//! [`Explanation::Unexplained`] groups come first: they are the findings.
//! Next come the flagged ones: a target without a model (models are known
//! by handshake name) is explained from its features and the case's labels
//! alone ([`Explanation::FeatureOnly`]), and a model that cannot tell the
//! verdict says why ([`PathClass::ModelUndetermined`]). A reject is
//! explained only for a reason the model gives it: its class and, where the
//! model knows the library's text, that text. A verdict that is the
//! expectation is checked against the model too: the other verdict, or a
//! reject for a reason the model does not give, is a
//! [`PathKind::ModelMismatch`], a finding about the model that the report
//! lists in a section of its own ([`PathReport::model_mismatches`]).
//!
//! A verdict of `x509-cert+certfuzz-verify` for [`Op::Verify`] is certfuzz's
//! own policy, not the stack's, and its name says so.
//!
//! The differential drives targets through [`Driver`], which `diff` defines
//! and the code that runs the targets implements (the runner of the adapters
//! wraps `driver::InProcess` in a type that does): `diff` never depends on the
//! `driver` module.
//!
//! Must not contain transports. May use `certfuzz_adapter`, `engine`,
//! `pki`, `asn1` and `io`.

mod causes;
mod corpus;
mod differential;
mod external_needs;
mod matrix;
mod normalize;
mod path;
mod path_diff;
mod path_model;
mod path_report;
mod report;
mod shrink;
mod signing;

pub use causes::{CAUSES_FORMAT, Cause, CauseCount, CauseFile, CauseFlag, Causes, Classification};
pub use corpus::{CorpusReport, Examples, InputResult, InputTally, InputTarget, SplitKey};
pub use differential::{
    CaseResult, Differential, Driver, Observed, Requirement, TargetResult, excused_without,
};
pub use matrix::{
    CONFORMING, Cell, CellCause, CorpusCell, Counts, ExpectView, ExpectedView, ExternalCell,
    FORMAT, Flag, Matrix, MatrixOp, MatrixRow, MatrixTarget, PathCounts, Resolved, case_expect,
    case_rows, expect_view, feature_name, relaxed_rows, row_relaxed,
};
pub use path::{exercised_features, path_context, path_requirements};
pub use path_model::{Explanation, PathClass, TargetModel, Undetermined};
pub use path_report::{
    PathCaseResult, PathFinding, PathGroup, PathGroupKey, PathKind, PathReplay, PathReport,
    PathTargetReport, PathTargetResult, PathTargetStats,
};
pub use report::{
    ADAPTER_DETAIL_PREFIX, Finding, Group, GroupKey, Kind, OpStats, Partition, Replay, Report,
    TargetReport, TargetStats,
};
pub use shrink::{
    CauseShrink, PathCauseShrink, PathDrift, PathStanding, ShrinkEnd, label_ids, path_label_ids,
    path_standings, shrink_cause, shrink_or_reuse, shrink_path_cause, shrink_path_or_reuse,
};
pub use signing::signing;

#[cfg(doc)]
use certfuzz_adapter::Op;
