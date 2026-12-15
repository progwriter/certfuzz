// SPDX-License-Identifier: Apache-2.0
//! The cases of an external corpus.
//!
//! Owns what a path case is when no graph made it (certificates, a context
//! and a verdict that a corpus states) and what a parse input is (bytes a
//! corpus holds, with no verdict). It must not contain a reader of any
//! corpus or a target call.

use crate::pki::ChainContext;

/// A path case that a corpus stated, as opposed to a [`PathCase`] that
/// certfuzz generated: it has no graph, choices or labels, so nothing says
/// why a validator should answer as the corpus does, and the differential
/// can only compare a target with the verdict.
///
/// [`PathCase`]: crate::pki::PathCase
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalPathCase {
    /// The profile that names the corpus (`limbo`); with [`Self::id`] it
    /// names the case.
    pub source: &'static str,
    /// The id the corpus gives the case.
    pub id: String,
    /// The DER of every certificate, without repeats, in pool order: the
    /// leaf, the intermediates, then the trust anchors, a certificate that
    /// is in several roles at its first place.
    pub certs: Vec<Vec<u8>>,
    /// The index in `certs` of the end-entity certificate.
    pub leaf: u32,
    /// The indices in `certs` offered as intermediates, in order.
    pub intermediates: Vec<u32>,
    /// The indices in `certs` of the trust anchors, in order.
    pub anchors: Vec<u32>,
    /// What a validator is asked besides the certificates.
    pub context: ChainContext,
    /// Whether the corpus says a valid path exists; if not, none does.
    pub expect_reachable: bool,
}

impl ExternalPathCase {
    /// The profile string that names the case for a replay:
    /// `<source>;id=<id>`.
    #[must_use]
    pub fn profile(&self) -> String {
        format!("{};id={}", self.source, self.id)
    }
}

/// One parse input of a corpus of files: bytes that may or may not be a
/// certificate, with no expectation of what a parser does with them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseInput {
    /// The name the corpus gives the input (a file name); it is the row of a
    /// cause about the input.
    pub name: String,
    /// The bytes handed to the parse operation.
    pub der: Vec<u8>,
}
