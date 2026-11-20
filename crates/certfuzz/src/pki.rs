// SPDX-License-Identifier: Apache-2.0
//! Layer 1: PKI.
//!
//! Owns the key pool and `Signer` (all key and signature randomness drawn
//! from the seed), certificate/CSR/CRL models, chain graph, validation
//! context, profiles and API, the violation catalog (labels and clause
//! citations), metamorphic input transforms, and `Case` (version,
//! profile, seed, choice sequence, DER, metadata).
//!
//! Must not contain stacks under test or I/O. May use `asn1` and
//! `engine`.
