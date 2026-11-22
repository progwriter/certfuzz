// SPDX-License-Identifier: Apache-2.0
//! The fields an accepted parse reports.
//!
//! Values are DER bytes or content octets, never parsed forms, so adapters
//! need no PKI model. Every [`FieldView`] member is an `Option` where `None`
//! means the target does not declare that field; the nested `Option` of the
//! extension members means "the extension is absent". A target declares a
//! field only if it reports it completely and exactly (see
//! [`Field`](crate::Field)): a declared field is `Some` on every accepted
//! parse, an undeclared one is always `None`.
//!
//! This module owns the view types only. It must not contain decoding,
//! normalization or comparison logic, and no request, verdict or capability
//! types.

/// Whether name bytes are the certificate's own or rebuilt by the adapter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Provenance {
    /// The bytes were sliced from the input.
    Original,
    /// The stack or the adapter decoded the name, or wrapped parts of it, and
    /// encoded it again, so the bytes may differ from the input.
    Reencoded,
}

/// DER bytes with their provenance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bytes {
    /// The DER encoding, including the outer tag and length.
    pub der: Vec<u8>,
    /// Where the bytes came from.
    pub provenance: Provenance,
}

/// One end of a validity period.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Time {
    /// The original UTCTime or GeneralizedTime TLV, if the target exposes it.
    pub tlv: Option<Vec<u8>>,
    /// The instant in seconds since the Unix epoch, as the target interprets
    /// the time: fractional seconds are floored, and a non-`Z` offset or a
    /// second of 60 is reported as the target resolves it.
    pub unix: i64,
}

/// The validity period.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Validity {
    /// notBefore.
    pub not_before: Time,
    /// notAfter.
    pub not_after: Time,
}

/// One entry of the extension list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Extension {
    /// The OID content octets, without tag and length.
    pub oid: Vec<u8>,
    /// The critical flag, `false` when absent from the encoding. An explicit
    /// DEFAULT FALSE (`01 01 00`) is not told apart from an absent flag; the
    /// accept/reject differential still sees it.
    pub critical: bool,
    /// The contents of the extnValue OCTET STRING, without its tag and
    /// length.
    pub value: Vec<u8>,
}

/// The decoded basicConstraints extension.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BasicConstraints {
    /// The cA flag, `false` when absent from the encoding. An explicit
    /// DEFAULT FALSE is not told apart from an absent flag; the accept/reject
    /// differential still sees it.
    pub ca: bool,
    /// The INTEGER content octets of pathLenConstraint, if present. Octets
    /// rather than a number: a deviation can encode a negative or oversized
    /// value.
    pub path_len: Option<Vec<u8>>,
}

/// One GeneralName of a subjectAltName.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GeneralName {
    /// The context-specific tag number of the choice in low-tag form, for
    /// example 2 for dNSName and 7 for iPAddress. A name with a higher tag
    /// number cannot be reported, so a target that meets one rejects the
    /// certificate or does not declare the field.
    pub tag: u8,
    /// The content octets of the name, without tag and length. For a
    /// constructed choice such as `[4]` directoryName this is the inner
    /// TLV(s). It carries no provenance: an adapter that rebuilds names must
    /// slice the raw bytes or not declare subjectAltName.
    pub value: Vec<u8>,
}

/// The fields of an accepted certificate, as far as the target reports them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FieldView {
    /// The INTEGER content octets of the serial number.
    pub serial: Option<Vec<u8>>,
    /// The issuer Name.
    pub issuer: Option<Bytes>,
    /// The subject Name.
    pub subject: Option<Bytes>,
    /// The validity period.
    pub validity: Option<Validity>,
    /// The full SubjectPublicKeyInfo TLV.
    pub spki: Option<Vec<u8>>,
    /// The extensions in encoded order. An absent `[3]` and an empty one both
    /// report an empty `Vec`. When an extension occurs more than once, the
    /// typed fields below report the first in encoded order.
    pub extensions: Option<Vec<Extension>>,
    /// basicConstraints: the outer `None` is "not reported", the inner
    /// `None` is "extension absent".
    pub basic_constraints: Option<Option<BasicConstraints>>,
    /// keyUsage as the BIT STRING contents: the unused-bits octet followed by
    /// the bit octets. Octets rather than a bit set: a deviation can encode
    /// more bits than a `u16` holds. The outer `None` is "not reported", the
    /// inner `None` is "extension absent".
    pub key_usage: Option<Option<Vec<u8>>>,
    /// extKeyUsage as OID content octets, in encoded order with duplicates
    /// kept: the outer `None` is "not reported", the inner `None` is
    /// "extension absent".
    pub ext_key_usage: Option<Option<Vec<Vec<u8>>>>,
    /// subjectAltName: the outer `None` is "not reported", the inner `None`
    /// is "extension absent".
    pub subject_alt_name: Option<Option<Vec<GeneralName>>>,
}
