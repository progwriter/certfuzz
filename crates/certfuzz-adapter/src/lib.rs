// SPDX-License-Identifier: Apache-2.0
//! The adapter contract between certfuzz and the X.509 stacks it tests.
//!
//! An adapter wraps one stack (a Rust crate, a C library behind a shim, or a
//! subprocess) and exposes it through the operations, request/outcome types,
//! capability handshake and `Adapter` trait defined here. All data is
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
//! # Layout
//!
//! - [`Capabilities`] and [`Handshake`]: what a target declares.
//! - [`Request`]: what the harness sends (a [`PathContext`] comes with a
//!   path validation), and [`Verdict`]: what the adapter answers.
//!   [`Outcome`] wraps a verdict with the failures only the harness can
//!   observe: crashes and [`Violation`]s of the contract.
//! - [`FieldView`]: the fields an accepted parse reports, as DER bytes.
//! - [`Adapter`]: the trait an adapter implements.
//!
//! - [`codec`]: the wire format of the process transport, specified in
//!   `spec/adapter-protocol.md`.

#![warn(missing_docs)]

mod adapter;
mod capability;
pub mod codec;
mod field;
mod verdict;

pub use adapter::{Adapter, InvalidPeerName, PathContext, PeerName, PolicyInput, Purpose, Request};
pub use capability::{
    CONTRACT_VERSION, Capabilities, Capability, Feature, Field, Handshake, InvalidCapabilities,
    KeySizes, Op, PathRequirements, Requirement, SigAlg,
};
pub use field::{
    BasicConstraints, Bytes, Extension, FieldView, GeneralName, Provenance, Time, Validity,
};
pub use verdict::{Outcome, Reject, RejectClass, Response, Verdict, Violation};
