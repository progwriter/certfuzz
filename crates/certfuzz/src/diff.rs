// SPDX-License-Identifier: Apache-2.0
//! Differential and metamorphic testing.
//!
//! Owns oracles (differential, metamorphic checks, resource), normalization
//! of field views via the tolerant reader, the group key, the same-group
//! shrink predicate, the expectations file, the requirement x stack matrix
//! and triage weights.
//!
//! Implemented so far: the parse and verify differential
//! ([`Differential`]). It asks every target of a case, skipping the targets
//! that did not declare what the case needs, and reports
//!
//! - a split of accept against reject for an operation,
//! - a mismatch of a field between targets that both accepted the parse and
//!   both report the field, compared after normalisation, and
//! - every crash and contract violation, which are findings of their own.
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
//! A verdict of `x509-cert+certfuzz-verify` for [`Op::Verify`] is certfuzz's
//! own policy, not the stack's, and its name says so.
//!
//! The differential drives targets through [`Host`], which `diff` defines
//! and the code that runs the targets implements (the runner of the adapters
//! wraps `host::InProcess` in a type that does): `diff` never depends on the
//! `host` module.
//!
//! Must not contain transports. May use `certfuzz_target`, `engine`,
//! `pki`, `asn1` and `io`.

mod differential;
mod normalize;
mod path;
mod report;
mod signing;

pub use differential::{CaseResult, Differential, Host, Observed, Requirement, TargetResult};
pub use path::{exercised_features, path_context, path_requirements};
pub use report::{
    ADAPTER_DETAIL_PREFIX, Finding, Group, GroupKey, Kind, OpStats, Partition, Replay, Report,
    TargetReport, TargetStats,
};
pub use signing::signing;

#[cfg(doc)]
use certfuzz_target::Op;
