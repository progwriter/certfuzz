// SPDX-License-Identifier: Apache-2.0
//! The fields an accepted parse reports.
//!
//! Values are DER bytes, never parsed forms, so adapters need no PKI model.
//! Every [`FieldView`] member is an `Option` where `None` means the target
//! does not report that field; the nested `Option` of the extension members
//! means "the extension is absent".

/// Whether name bytes are the certificate's own or rebuilt by the stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Provenance {
    /// The bytes were sliced from the input.
    Original,
    /// The stack decoded the name and encoded it again, so the bytes may
    /// differ from the input.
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
    /// The UTCTime or GeneralizedTime TLV, if the target exposes it.
    pub tlv: Option<Vec<u8>>,
    /// The instant in seconds since the Unix epoch.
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
    /// The critical flag, `false` when absent from the encoding.
    pub critical: bool,
    /// The contents of the extnValue OCTET STRING, without its tag and
    /// length.
    pub value: Vec<u8>,
}

/// The decoded basicConstraints extension.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BasicConstraints {
    /// The cA flag, `false` when absent from the encoding.
    pub ca: bool,
    /// pathLenConstraint, if present.
    pub path_len: Option<u32>,
}

/// One GeneralName of a subjectAltName.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GeneralName {
    /// The context-specific tag number of the choice, for example 2 for
    /// dNSName and 7 for iPAddress.
    pub tag: u8,
    /// The content octets of the name, without tag and length.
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
    /// The extensions in encoded order.
    pub extensions: Option<Vec<Extension>>,
    /// basicConstraints: the outer `None` is "not reported", the inner
    /// `None` is "extension absent".
    pub basic_constraints: Option<Option<BasicConstraints>>,
    /// keyUsage as a bit set where bit `n` of the RFC 5280 KeyUsage
    /// BIT STRING (digitalSignature is 0, keyCertSign is 5) is bit `n` of
    /// the `u16`, counted from the least significant bit. The outer `None`
    /// is "not reported", the inner `None` is "extension absent".
    pub key_usage: Option<Option<u16>>,
    /// extKeyUsage as OID content octets: the outer `None` is "not
    /// reported", the inner `None` is "extension absent".
    pub ext_key_usage: Option<Option<Vec<Vec<u8>>>>,
    /// subjectAltName: the outer `None` is "not reported", the inner `None`
    /// is "extension absent".
    pub subject_alt_name: Option<Option<Vec<GeneralName>>>,
}
