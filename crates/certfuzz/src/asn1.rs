// SPDX-License-Identifier: Apache-2.0
//! Layer 0: ASN.1.
//!
//! Owns the TLV tree, canonical DER, deviation hooks (BER indefinite
//! length, non-minimal length/INTEGER, BOOLEAN other than 0xFF, SET OF
//! order, string tag, constructed forms, OID arcs, trailing bytes), the
//! tolerant reader. So far it contains the framing layer: tags, the
//! [`Encoding`] of identifier and length octets, pure functions that size
//! and write them, the framing [`Label`]s an encoding implies, and the raw
//! tree ([`Node`], [`Body`]).
//!
//! Must not contain randomness, crypto or PKI semantics. May not use any
//! other certfuzz module.

mod encode;
mod encoding;
mod label;
mod length;
mod node;
mod tag;

pub use encode::{EncodeError, EncodeLimits, encode, encode_into};
pub use encoding::{ConstructedBit, Encoding, Order};
pub use label::{FrameContext, Label, LabelKind, ORDER_AS_GIVEN};
pub use length::LengthForm;
pub use node::{Body, Node, SetKind};
pub use tag::{Class, Tag, TagForm};
