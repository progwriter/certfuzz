// SPDX-License-Identifier: Apache-2.0
//! Layer 0: ASN.1.
//!
//! Owns the TLV tree, canonical DER, deviation hooks (BER indefinite
//! length, non-minimal length/INTEGER, BOOLEAN other than 0xFF, SET OF
//! order, string tag, constructed forms, OID arcs, trailing bytes), the
//! tolerant reader and the schema DSL. So far it contains the framing
//! layer: tags, the [`Encoding`] of identifier and length octets, pure
//! functions that size and write them.
//!
//! Must not contain randomness, crypto or PKI semantics. May not use any
//! other certfuzz module.

mod encoding;
mod length;
mod tag;

pub use encoding::{ConstructedBit, Encoding, Order};
pub use length::LengthForm;
pub use tag::{Class, Tag, TagForm};
