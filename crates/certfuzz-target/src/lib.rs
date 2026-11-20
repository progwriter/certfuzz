// SPDX-License-Identifier: Apache-2.0
//! The adapter contract between certfuzz and the X.509 stacks it tests.
//!
//! An adapter wraps one stack (a Rust crate, a C library behind a shim, or a
//! subprocess) and exposes it through the operations, request/outcome types,
//! capability handshake and `Target` trait defined here. All data is
//! byte-oriented: fields are named byte slices and OIDs are DER, so adapters
//! never need the generator, the PKI model or any crypto.
//!
//! # Dependency policy
//!
//! This crate must not depend on any other certfuzz crate. Its non-dev
//! dependencies are limited to an allowlist: `thiserror`, and optionally
//! `serde` behind a feature. It must not contain processes, threads,
//! generation or crypto.
//!
//! The contract itself is not defined yet.

#![warn(missing_docs)]
