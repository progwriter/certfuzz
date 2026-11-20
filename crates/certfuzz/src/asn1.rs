// SPDX-License-Identifier: Apache-2.0
//! Layer 0: ASN.1.
//!
//! Owns the TLV tree, canonical DER, deviation hooks (BER indefinite
//! length, non-minimal length/INTEGER, BOOLEAN other than 0xFF, SET OF
//! order, string tag, constructed forms, OID arcs, trailing bytes), the
//! tolerant reader and the schema DSL.
//!
//! Must not contain randomness, crypto or PKI semantics. May not use any
//! other certfuzz module.
