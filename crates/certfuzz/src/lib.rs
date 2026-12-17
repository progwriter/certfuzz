// SPDX-License-Identifier: Apache-2.0
//! certfuzz generates X.509 certificates, chains and related structures,
//! feeds them to multiple implementations through the `certfuzz-adapter`
//! contract, and reports disagreements.
//!
//! # Layering
//!
//! Modules form a DAG (`->` means "may use"); the engine and ASN.1 layers
//! know nothing of each other:
//!
//! ```text
//! asn1                  (no other certfuzz module)
//! engine                (no other certfuzz module)
//! pki    -> asn1, engine
//! driver -> certfuzz_adapter
//! io     -> pki, engine
//! diff   -> certfuzz_adapter, engine, pki, asn1, io
//! cli    -> everything (the `certfuzz` binary: emit, explain)
//! ```
//!
//! Code under test never appears in this crate's dependency graph; stacks
//! are reachable only through adapters in a separate workspace.

#![warn(missing_docs)]

/// The version of certfuzz: what a case records as the one that made it.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub mod asn1;
#[cfg(feature = "cli")]
pub mod cli;
pub mod diff;
pub mod driver;
pub mod engine;
pub mod io;
pub mod pki;
