// SPDX-License-Identifier: Apache-2.0
//! Layer 0: ASN.1.
//!
//! Owns the TLV tree, canonical DER, deviation hooks (BER indefinite
//! length, non-minimal length/INTEGER, BOOLEAN other than 0xFF, SET OF
//! order, string tag, constructed forms, OID arcs, trailing bytes) and the
//! tolerant reader. It contains the framing layer: tags, the
//! [`Encoding`] of identifier and length octets, pure functions that size
//! and write them, the framing [`Label`]s an encoding implies, the raw
//! tree ([`Node`], [`Body`]), its encoder ([`encode`]), addressing of
//! nodes by [`Path`], and typed constructors for universal types with
//! their content deviations (`boolean`, `boolean_with`, `deviate_boolean`
//! and so on; each deviation records a [`Label`] on the node). Tag number 0
//! as an ordinary tag, tag numbers beyond `u32` and lengths of length above
//! 127 are not constructors: build them with [`Body::Raw`].
//!
//! The reader ([`parse`]) frames bytes into an arena of [`ParsedNode`]s that
//! record how each node was encoded, reports every framing deviation as a
//! fact, and converts back to a [`Node`] tree that encodes to the same
//! bytes ([`Parsed::to_nodes`]). Only input that cannot be framed, or that
//! exceeds a [`Limits`] bound, is a [`ParseError`]. For universal-class
//! nodes it also reports the content deviations of the typed constructors
//! as facts with the same labels; labels whose [`Visibility`] is `Schema`
//! (constructed-bit mismatch, order, defaults, lying or missing extents) are
//! not decided by the bytes, so the reader need not report them. [`Parsed::framing_and_universal_der_verdict`]
//! summarises them. What needs the schema is left to explicit checkers over
//! a [`Node`] ([`check_set`], [`check_set_of`], [`check_default_absent`],
//! [`check_charset`], [`check_universal`]). Tolerant value decoders for diff
//! normalisation ([`decode_integer`], [`decode_oid`], [`decode_time`],
//! [`decode_string`]) and iterators over the segments of constructed strings
//! ([`Node::segments`], [`Parsed::segments`]) report validity instead of
//! failing.
//!
//! Must not contain randomness, crypto or PKI semantics. May not use any
//! other certfuzz module.

mod check;
mod construct;
mod content;
mod deviation;
mod encode;
mod encoding;
mod label;
mod length;
mod node;
mod path;
mod primitive;
mod reader;
mod string;
mod tag;
mod time;
mod value;

pub use check::{
    DEFAULT_VALUE_PRESENT, ORDER_SET_OF_UNSORTED, ORDER_SET_UNSORTED, UniversalKind, check_charset,
    check_default_absent, check_set, check_set_of, check_universal,
};
pub use construct::{explicit, implicit, sequence, set, set_of};
pub use content::form_fact;
pub use deviation::DeviationError;
pub use encode::{EncodeError, EncodeLimits, encode, encode_into};
pub use encoding::{ConstructedBit, Encoding, Order};
pub use label::{FrameContext, Label, LabelKind, Visibility};
pub use length::LengthForm;
pub use node::{Body, Node, SetKind};
pub use path::{Path, collect_label_indices, collect_labels, node_at, node_at_mut, path_of_index};
pub use primitive::{
    BitStringDeviation, BooleanDeviation, IntegerDeviation, NullDeviation, OidDeviation,
    bit_string, bit_string_with, boolean, boolean_with, deviate_bit_string, deviate_bit_string_as,
    deviate_boolean, deviate_boolean_as, deviate_integer, deviate_integer_as, deviate_null,
    deviate_null_as, deviate_oid, deviate_oid_as, integer_bytes, integer_i64, integer_u64,
    integer_with, null, null_with, oid, oid_der, oid_with,
};
pub use reader::{DerVerdict, Limits, ParseError, Parsed, ParsedKind, ParsedNode, parse};
pub use string::{
    StringDeviation, StringKind, bmp, deviate_string, deviate_string_as, ia5, numeric,
    octet_string, printable, string_with, teletex, universal, utf8, visible,
};
pub use tag::{Class, Tag, TagForm};
pub use time::{
    CivilTime, TimeDeviation, TimeKind, deviate_time, deviate_time_as, generalized_time,
    generalized_time_with, utc_time, utc_time_with,
};
pub use value::{
    IntegerValue, NodeSegments, OidValue, ParsedSegments, StringValue, TimeFields, TimeUnit,
    TimeValue, Zone, decode_integer, decode_oid, decode_string, decode_time,
};
