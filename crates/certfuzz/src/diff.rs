// SPDX-License-Identifier: Apache-2.0
//! Differential and metamorphic testing.
//!
//! Owns oracles (differential, metamorphic checks, resource), normalization
//! of field views via the tolerant reader, the group key, the same-group
//! shrink predicate, the expectations file, the requirement x stack matrix
//! and triage weights.
//!
//! Must not contain transports. May use `certfuzz_target`, `engine`,
//! `pki`, `asn1` and `io`.
