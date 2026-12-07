// SPDX-License-Identifier: Apache-2.0
//! The basicConstraints, keyUsage and extKeyUsage extensions (RFC 5280
//! 4.2.1.9, 4.2.1.3, 4.2.1.12): value builders in RFC 5280 ASN.1, the
//! [`Extension`] with the criticality a conforming CA uses, and the labeled
//! violations.
//!
//! Labels that follow from the fields of a value (an empty keyUsage, an
//! empty extKeyUsage, a pathLenConstraint without cA) are added by the
//! value builder; a non-DER encoding of the same value is applied by a
//! violation, which returns the whole `Extension` SEQUENCE. The rules that
//! compare extensions with each other (a CA that is not critical, keyCertSign
//! without cA, a path length without keyCertSign) hold or not for a whole
//! certificate, so they are labeled on a built TBSCertificate by
//! [`label_ca_not_critical`], [`label_cert_sign_without_ca`] and
//! [`label_pathlen_without_key_cert_sign`].

use std::ops::BitOr;

use super::certificate::Extension;
use super::tbs_view::{
    Decoded, basic_constraints, ca_asserted, der, extension_flags, extensions_mut, key_usage,
    value_root,
};
use super::{ViolationError, oid};
use crate::asn1::{
    Body, EncodeError, Label, LabelKind, Node, Visibility, bit_string, boolean, integer_bytes,
    integer_u64, oid as oid_node, sequence,
};

pub(super) const CA_NOT_CRITICAL: Label = Label {
    id: "pki.basic-constraints.ca-not-critical",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.9"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(crate) const PATHLEN_WITHOUT_KEY_CERT_SIGN: Label = Label {
    id: "pki.basic-constraints.pathlen-without-key-cert-sign",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.9"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// `ValidDer`: a negative INTEGER is valid DER, and the rule it breaks is
/// the one on the value of the field.
pub(super) const PATHLEN_NEGATIVE: Label = Label {
    id: "pki.basic-constraints.pathlen-negative",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.9"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(super) const PATHLEN_WITHOUT_CA: Label = Label {
    id: "pki.basic-constraints.pathlen-without-ca",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.9"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(super) const CA_FALSE_EXPLICIT: Label = Label {
    id: "pki.basic-constraints.ca-false-explicit",
    clause: &[".duvet/specifications/itu/x690.md#11-5"],
    kind: LabelKind::BerNotDer,
    visibility: Visibility::Schema,
};
pub(super) const KEY_USAGE_EMPTY: Label = Label {
    id: "pki.key-usage.empty",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.3"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(super) const KEY_USAGE_TRAILING_ZERO_BITS: Label = Label {
    id: "pki.key-usage.trailing-zero-bits",
    clause: &[".duvet/specifications/itu/x690.md#11-2-2"],
    kind: LabelKind::BerNotDer,
    visibility: Visibility::Schema,
};
pub(super) const CERT_SIGN_WITHOUT_CA: Label = Label {
    id: "pki.key-usage.cert-sign-without-ca",
    clause: &[
        "https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.3",
        "https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.9",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(super) const EXT_KEY_USAGE_EMPTY: Label = Label {
    id: "pki.ext-key-usage.empty",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.12"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(super) const FRESHEST_CRL_CRITICAL: Label = Label {
    id: "pki.freshest-crl.critical",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.15"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(super) const SUBJECT_DIRECTORY_ATTRIBUTES_CRITICAL: Label = Label {
    id: "pki.subject-directory-attributes.critical",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.8"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(super) const SUBJECT_INFO_ACCESS_CRITICAL: Label = Label {
    id: "pki.subject-info-access.critical",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.2.2"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// A SHOULD NOT, not a MUST NOT: a critical extKeyUsage is conforming
/// without anyExtendedKeyUsage.
pub(super) const EXT_KEY_USAGE_CRITICAL_WITH_ANY: Label = Label {
    id: "pki.ext-key-usage.critical-with-any",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.12"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

/// The value of a basicConstraints extension.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BasicConstraints {
    /// `cA`; FALSE is the DEFAULT and is omitted from the encoding.
    pub ca: bool,
    /// `pathLenConstraint`. Without `ca` the value is labeled
    /// `pki.basic-constraints.pathlen-without-ca`.
    pub path_len: Option<u64>,
}

impl BasicConstraints {
    /// `cA` TRUE with the given `pathLenConstraint`.
    pub fn ca(path_len: Option<u64>) -> Self {
        Self { ca: true, path_len }
    }

    /// The empty value of an end-entity certificate: `cA` FALSE, omitted.
    pub fn end_entity() -> Self {
        Self {
            ca: false,
            path_len: None,
        }
    }

    fn node(&self, explicit_false: bool) -> Node {
        let mut children = Vec::new();
        if self.ca {
            children.push(boolean(true));
        } else if explicit_false {
            let mut flag = boolean(false);
            flag.content_labels.push(CA_FALSE_EXPLICIT);
            children.push(flag);
        }
        if let Some(path_len) = self.path_len {
            let mut length = integer_u64(path_len);
            if !self.ca {
                length.content_labels.push(PATHLEN_WITHOUT_CA);
            }
            children.push(length);
        }
        sequence(children)
    }

    /// The `BasicConstraints` SEQUENCE.
    pub fn value(&self) -> Node {
        //~ .duvet/specifications/itu/x690.md#11-5
        //~ type=implementation
        //% The encoding of a set value or sequence value shall not include an encoding for any component value which is equal to its
        //% default value.
        self.node(false)
    }

    /// The extension, critical when `ca` is set.
    pub fn to_extension(&self) -> Extension {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.9
        //= type=implementation
        //# Conforming CAs MUST include this extension in all CA certificates
        //# that contain public keys used to validate digital signatures on
        //# certificates and MUST mark the extension as critical in such
        //# certificates.
        Extension::new(oid::BASIC_CONSTRAINTS, self.ca, self.value())
    }
}

/// A way to break a rule on basicConstraints that a value alone cannot
/// show.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BasicConstraintsViolation {
    /// `cA` FALSE written out although it is the DEFAULT, labeled
    /// `pki.basic-constraints.ca-false-explicit`; the bytes are BER, not
    /// DER. Needs `ca` unset.
    CaFalseExplicit,
    /// A `pathLenConstraint` below zero, labeled
    /// `pki.basic-constraints.pathlen-negative`: -1 minus the path length
    /// of the value modulo 128, so that the one octet is -1 to -128. Needs
    /// `ca` set.
    PathLenNegative,
}

impl BasicConstraintsViolation {
    /// The critical extension of a CA whose `pathLenConstraint` has these
    /// INTEGER contents octets, which carry `label`.
    fn path_len_extension(contents: &[u8], label: Label) -> Result<Node, EncodeError> {
        let mut length = integer_bytes(contents);
        length.content_labels.push(label);
        let value = sequence(vec![boolean(true), length]);
        Extension::new(oid::BASIC_CONSTRAINTS, true, value).to_node()
    }

    /// The extension SEQUENCE of `value` with this violation.
    ///
    /// # Errors
    ///
    /// [`ViolationError::NotApplicable`] if `value.ca` is not what the
    /// violation needs.
    pub fn apply(self, value: &BasicConstraints) -> Result<Node, ViolationError> {
        match self {
            Self::CaFalseExplicit if !value.ca => {
                Ok(Extension::new(oid::BASIC_CONSTRAINTS, false, value.node(true)).to_node()?)
            }
            Self::PathLenNegative if value.ca => {
                let magnitude = value.path_len.unwrap_or(0) % 128;
                // 0xff is -1, 0x80 is -128.
                let contents = [0xff - u8::try_from(magnitude).unwrap_or(0)];
                Ok(Self::path_len_extension(&contents, PATHLEN_NEGATIVE)?)
            }
            Self::CaFalseExplicit | Self::PathLenNegative => Err(ViolationError::NotApplicable),
        }
    }
}

/// Labels the basicConstraints of the built TBSCertificate `tbs`
/// `pki.basic-constraints.ca-not-critical`: it asserts `cA` and is not
/// critical. Whether a certificate is a CA is a fact about the whole
/// extension, so the label sits on the extension, not on a value.
///
/// # Errors
///
/// [`ViolationError::NotApplicable`] if `tbs` has no basicConstraints that
/// asserts `cA` without being critical.
pub fn label_ca_not_critical(tbs: &mut Node) -> Result<(), ViolationError> {
    let extensions = extensions_mut(tbs).ok_or(ViolationError::NotApplicable)?;
    let extension = extensions
        .iter_mut()
        .find(|e| {
            extension_flags(e, oid::BASIC_CONSTRAINTS) == Some(false)
                && basic_constraints(e).is_some_and(|(ca, _)| ca)
        })
        .ok_or(ViolationError::NotApplicable)?;
    extension.content_labels.push(CA_NOT_CRITICAL);
    Ok(())
}

/// Whether the extKeyUsage `extension` lists anyExtendedKeyUsage.
fn lists_any_purpose(extension: &Node) -> bool {
    let any = der(&oid_node(oid::ANY_EXTENDED_KEY_USAGE));
    let Some(root) = value_root(extension) else {
        return false;
    };
    let Body::Constructed(purposes) = &root.body else {
        return false;
    };
    purposes.iter().any(|p| der(p) == any)
}

/// Labels each extension of the built TBSCertificate `tbs` that is marked
/// critical against a rule about its criticality: freshestCRL
/// (`pki.freshest-crl.critical`), subjectDirectoryAttributes
/// (`pki.subject-directory-attributes.critical`), subjectInfoAccess
/// (`pki.subject-info-access.critical`) and extKeyUsage that lists
/// anyExtendedKeyUsage (`pki.ext-key-usage.critical-with-any`).
///
/// # Errors
///
/// [`ViolationError::NotApplicable`] if `tbs` has no such extension.
pub fn label_critical_extensions(tbs: &mut Node) -> Result<(), ViolationError> {
    let extensions = extensions_mut(tbs).ok_or(ViolationError::NotApplicable)?;
    let mut labeled = false;
    for extension in extensions {
        let label = if extension_flags(extension, oid::FRESHEST_CRL) == Some(true) {
            FRESHEST_CRL_CRITICAL
        } else if extension_flags(extension, oid::SUBJECT_DIRECTORY_ATTRIBUTES) == Some(true) {
            SUBJECT_DIRECTORY_ATTRIBUTES_CRITICAL
        } else if extension_flags(extension, oid::SUBJECT_INFO_ACCESS) == Some(true) {
            SUBJECT_INFO_ACCESS_CRITICAL
        } else if extension_flags(extension, oid::EXT_KEY_USAGE) == Some(true)
            && lists_any_purpose(extension)
        {
            EXT_KEY_USAGE_CRITICAL_WITH_ANY
        } else {
            continue;
        };
        extension.content_labels.push(label);
        labeled = true;
    }
    if labeled {
        Ok(())
    } else {
        Err(ViolationError::NotApplicable)
    }
}

/// Whether the keyUsage among `extensions` asserts keyCertSign (`false`
/// without a keyUsage), `None` if its value cannot be decoded.
fn cert_sign_asserted(extensions: &[Node]) -> Option<bool> {
    match key_usage(extensions) {
        Decoded::Absent => Some(false),
        Decoded::Unreadable => None,
        Decoded::Value(bits) => Some(KeyUsage::from_bits(bits).contains(KeyUsage::KEY_CERT_SIGN)),
    }
}

/// Labels the keyUsage of the built TBSCertificate `tbs`
/// `pki.key-usage.cert-sign-without-ca`: it asserts keyCertSign and the
/// certificate has no basicConstraints that asserts `cA`.
///
/// # Errors
///
/// [`ViolationError::NotApplicable`] if `tbs` has no keyUsage with
/// keyCertSign, or has a basicConstraints that asserts `cA`.
pub fn label_cert_sign_without_ca(tbs: &mut Node) -> Result<(), ViolationError> {
    let extensions = extensions_mut(tbs).ok_or(ViolationError::NotApplicable)?;
    // A value that cannot be decoded decides nothing.
    let cert_sign = cert_sign_asserted(extensions).ok_or(ViolationError::NotApplicable)?;
    let ca = ca_asserted(extensions).ok_or(ViolationError::NotApplicable)?;
    if !cert_sign || ca {
        return Err(ViolationError::NotApplicable);
    }
    let usage = extensions
        .iter_mut()
        .find(|e| extension_flags(e, oid::KEY_USAGE).is_some())
        .ok_or(ViolationError::NotApplicable)?;
    usage.content_labels.push(CERT_SIGN_WITHOUT_CA);
    Ok(())
}

/// Labels the basicConstraints of the built TBSCertificate `tbs`
/// `pki.basic-constraints.pathlen-without-key-cert-sign`: it asserts `cA`
/// and has a `pathLenConstraint`, and the certificate has no keyUsage with
/// keyCertSign (a certificate without keyUsage has none). A path length
/// without `cA` is `pki.basic-constraints.pathlen-without-ca`, which sits
/// on the value.
///
/// # Errors
///
/// [`ViolationError::NotApplicable`] if `tbs` has no such basicConstraints,
/// or keyUsage asserts keyCertSign.
pub fn label_pathlen_without_key_cert_sign(tbs: &mut Node) -> Result<(), ViolationError> {
    let extensions = extensions_mut(tbs).ok_or(ViolationError::NotApplicable)?;
    if cert_sign_asserted(extensions).is_none_or(|asserted| asserted) {
        return Err(ViolationError::NotApplicable);
    }
    let extension = extensions
        .iter_mut()
        .find(|e| {
            extension_flags(e, oid::BASIC_CONSTRAINTS).is_some()
                && basic_constraints(e).is_some_and(|(ca, path_len)| ca && path_len)
        })
        .ok_or(ViolationError::NotApplicable)?;
    extension.content_labels.push(PATHLEN_WITHOUT_KEY_CERT_SIGN);
    Ok(())
}

/// The highest set bit of a named bit list, if any.
fn highest_bit(bits: u16) -> Option<u8> {
    (0u8..16).rev().find(|n| bits >> n & 1 == 1)
}

/// The first `len` octets of a named bit list; bit `n` is bit `n % 8` from
/// the top of octet `n / 8`.
fn bit_octets(bits: u16, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    for n in 0u8..16 {
        if bits >> n & 1 == 1
            && let Some(octet) = out.get_mut(usize::from(n / 8))
        {
            *octet |= 0x80 >> (n % 8);
        }
    }
    out
}

/// The DER BIT STRING of a named bit list with trailing zero bits removed;
/// `None` if no bit is set.
pub(super) fn der_bit_list(bits: u16) -> Option<Node> {
    let highest = highest_bit(bits)?;
    //~ .duvet/specifications/itu/x690.md#11-2-2
    //~ type=implementation
    //% Where Rec. ITU-T X.680 | ISO/IEC 8824-1, 22.7, applies, the bitstring shall have all trailing 0 bits removed before
    //% it is encoded.
    Some(bit_string(
        &bit_octets(bits, usize::from(highest / 8) + 1),
        7 - highest % 8,
    ))
}

/// The bits of a keyUsage extension: digitalSignature is bit 0 of the
/// named bit list, decipherOnly bit 8.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct KeyUsage(u16);

impl KeyUsage {
    /// `digitalSignature (0)`.
    pub const DIGITAL_SIGNATURE: Self = Self(1);
    /// `nonRepudiation (1)`.
    pub const NON_REPUDIATION: Self = Self(1 << 1);
    /// `keyEncipherment (2)`.
    pub const KEY_ENCIPHERMENT: Self = Self(1 << 2);
    /// `dataEncipherment (3)`.
    pub const DATA_ENCIPHERMENT: Self = Self(1 << 3);
    /// `keyAgreement (4)`.
    pub const KEY_AGREEMENT: Self = Self(1 << 4);
    /// `keyCertSign (5)`.
    pub const KEY_CERT_SIGN: Self = Self(1 << 5);
    /// `cRLSign (6)`.
    pub const CRL_SIGN: Self = Self(1 << 6);
    /// `encipherOnly (7)`.
    pub const ENCIPHER_ONLY: Self = Self(1 << 7);
    /// `decipherOnly (8)`.
    pub const DECIPHER_ONLY: Self = Self(1 << 8);

    /// No bit set, which RFC 5280 forbids in a keyUsage extension.
    pub const NONE: Self = Self(0);

    /// The usage with bit `n` of the named bit list set for each set bit
    /// `n` of `bits`; bits above 8 are dropped.
    pub fn from_bits(bits: u16) -> Self {
        Self(bits & 0x1ff)
    }

    /// The set bits, bit `n` of the named bit list being bit `n` here.
    pub fn bits(self) -> u16 {
        self.0
    }

    /// Whether every bit of `other` is set.
    pub fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// The BIT STRING; with `pad` the 16 bits of two octets, trailing zero
    /// bits included.
    fn node(self, pad: bool) -> Node {
        if self == Self::NONE {
            let mut empty = bit_string(&[], 0);
            empty.content_labels.push(KEY_USAGE_EMPTY);
            return empty;
        }
        if pad {
            let mut node = bit_string(&bit_octets(self.0, 2), 0);
            node.content_labels.push(KEY_USAGE_TRAILING_ZERO_BITS);
            return node;
        }
        der_bit_list(self.0).unwrap_or_else(|| bit_string(&[], 0))
    }

    /// The `KeyUsage` BIT STRING in DER, trailing zero bits removed; an
    /// empty usage is `03 01 00`, labeled `pki.key-usage.empty`.
    pub fn value(self) -> Node {
        self.node(false)
    }

    /// The extension, critical.
    pub fn to_extension(self) -> Extension {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.3
        //= type=implementation
        //# When present, conforming CAs
        //# SHOULD mark this extension as critical.
        Extension::new(oid::KEY_USAGE, true, self.value())
    }
}

impl BitOr for KeyUsage {
    type Output = Self;

    fn bitor(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// A way to break a rule on keyUsage that the bits alone do not show.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyUsageViolation {
    /// The bit list written as 16 bits, trailing zero bits kept, labeled
    /// `pki.key-usage.trailing-zero-bits`; the bytes are BER, not DER.
    /// Needs a bit set.
    TrailingZeroBits,
}

impl KeyUsageViolation {
    /// The extension SEQUENCE of `usage` with this violation.
    ///
    /// # Errors
    ///
    /// [`ViolationError::NotApplicable`] if `usage` is empty and the
    /// violation needs a bit.
    pub fn apply(self, usage: KeyUsage) -> Result<Node, ViolationError> {
        match self {
            Self::TrailingZeroBits if usage != KeyUsage::NONE => {
                Ok(Extension::new(oid::KEY_USAGE, true, usage.node(true)).to_node()?)
            }
            Self::TrailingZeroBits => Err(ViolationError::NotApplicable),
        }
    }
}

/// The value of an extKeyUsage extension.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ExtKeyUsage {
    /// The `KeyPurposeId` arcs in order; none is labeled
    /// `pki.ext-key-usage.empty`.
    pub purposes: Vec<Vec<u64>>,
}

impl ExtKeyUsage {
    /// The usage for the given purposes, such as [`oid::KP_SERVER_AUTH`].
    pub fn new(purposes: &[&[u64]]) -> Self {
        Self {
            purposes: purposes.iter().map(|p| p.to_vec()).collect(),
        }
    }

    /// The `ExtKeyUsageSyntax` SEQUENCE.
    pub fn value(&self) -> Node {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.12
        //= type=implementation
        //# ExtKeyUsageSyntax ::= SEQUENCE SIZE (1..MAX) OF KeyPurposeId
        let mut node = sequence(self.purposes.iter().map(|p| oid_node(p)).collect());
        if self.purposes.is_empty() {
            node.content_labels.push(EXT_KEY_USAGE_EMPTY);
        }
        node
    }

    /// The extension, non-critical.
    pub fn to_extension(&self) -> Extension {
        Extension::new(oid::EXT_KEY_USAGE, false, self.value())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asn1::{EncodeLimits, Limits, collect_labels, encode, integer_u64, parse};
    use crate::pki::Tbs;

    fn der(node: &Node) -> Vec<u8> {
        encode(node, &EncodeLimits::default()).expect("encodes")
    }

    fn ids(node: &Node) -> Vec<&'static str> {
        collect_labels(node).iter().map(|(_, l)| l.id).collect()
    }

    fn facts(node: &Node) -> usize {
        let bytes = der(node);
        let parsed = parse(&bytes, Limits::default()).expect("parses");
        parsed.nodes().iter().map(|n| n.facts.len()).sum()
    }

    fn assert_der_round_trip(node: &Node) {
        assert!(collect_labels(node).is_empty());
        let bytes = der(node);
        let parsed = parse(&bytes, Limits::default()).expect("parses");
        assert!(parsed.nodes().iter().all(|n| n.facts.is_empty()));
        assert_eq!(der(&parsed.to_node().expect("one root")), bytes);
    }

    fn extension_der(extension: &Extension) -> Vec<u8> {
        der(&extension.to_node().expect("encodes"))
    }

    #[test]
    fn basic_constraints_golden_encodings() {
        assert_eq!(
            extension_der(&BasicConstraints::ca(None).to_extension()),
            [
                0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03,
                0x01, 0x01, 0xff
            ]
        );
        assert_eq!(
            extension_der(&BasicConstraints::ca(Some(0)).to_extension()),
            [
                0x30, 0x12, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x08, 0x30, 0x06,
                0x01, 0x01, 0xff, 0x02, 0x01, 0x00
            ]
        );
        // cA is the DEFAULT, so an end entity has an empty SEQUENCE and the
        // extension is not critical.
        assert_eq!(
            extension_der(&BasicConstraints::end_entity().to_extension()),
            [
                0x30, 0x09, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x04, 0x02, 0x30, 0x00
            ]
        );
    }

    #[test]
    fn basic_constraints_are_der_and_critical_for_a_ca() {
        for value in [
            BasicConstraints::ca(None),
            BasicConstraints::ca(Some(3)),
            BasicConstraints::ca(Some(300)),
            BasicConstraints::end_entity(),
        ] {
            assert_der_round_trip(&value.value());
            let extension = value.to_extension();
            assert_eq!(extension.critical, value.ca);
            assert_der_round_trip(&extension.to_node().expect("encodes"));
        }
    }

    /// A built TBSCertificate with the extensions `values`, each critical
    /// or not as given.
    fn tbs_with(extensions: &[(&[u64], bool, Node)]) -> Node {
        let mut tbs = Tbs::new(
            sequence(Vec::new()),
            integer_u64(1),
            sequence(Vec::new()),
            sequence(Vec::new()),
            sequence(Vec::new()),
            sequence(Vec::new()),
        );
        for (arcs, critical, value) in extensions {
            tbs.extensions.push(
                Extension::new(arcs, *critical, value.clone())
                    .to_node()
                    .unwrap(),
            );
        }
        tbs.to_node()
    }

    #[test]
    fn only_a_critical_ext_key_usage_that_lists_any_purpose_is_labeled() {
        let with_any =
            ExtKeyUsage::new(&[oid::KP_SERVER_AUTH, oid::ANY_EXTENDED_KEY_USAGE]).value();
        let without = ExtKeyUsage::new(&[oid::KP_SERVER_AUTH]).value();
        let mut tbs = tbs_with(&[(oid::EXT_KEY_USAGE, true, with_any.clone())]);
        label_critical_extensions(&mut tbs).expect("applies");
        assert_eq!(ids(&tbs), ["pki.ext-key-usage.critical-with-any"]);
        for (critical, value) in [(true, without), (false, with_any)] {
            let mut tbs = tbs_with(&[(oid::EXT_KEY_USAGE, critical, value)]);
            assert_eq!(
                label_critical_extensions(&mut tbs),
                Err(ViolationError::NotApplicable)
            );
            assert!(ids(&tbs).is_empty());
        }
    }

    #[test]
    fn a_critical_extension_of_each_kind_is_labeled_once() {
        let mut tbs = tbs_with(&[
            (oid::FRESHEST_CRL, true, sequence(Vec::new())),
            (
                oid::SUBJECT_DIRECTORY_ATTRIBUTES,
                true,
                sequence(Vec::new()),
            ),
            (oid::SUBJECT_INFO_ACCESS, true, sequence(Vec::new())),
            (oid::AUTHORITY_INFO_ACCESS, false, sequence(Vec::new())),
        ]);
        label_critical_extensions(&mut tbs).expect("applies");
        assert_eq!(
            ids(&tbs),
            [
                "pki.freshest-crl.critical",
                "pki.subject-directory-attributes.critical",
                "pki.subject-info-access.critical"
            ]
        );
    }

    #[test]
    fn a_non_critical_ca_is_labeled_on_the_extension() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.9
        //= type=test
        //# Conforming CAs MUST include this extension in all CA certificates
        //# that contain public keys used to validate digital signatures on
        //# certificates and MUST mark the extension as critical in such
        //# certificates.
        let ca = BasicConstraints::ca(Some(1)).value();
        let mut tbs = tbs_with(&[(oid::BASIC_CONSTRAINTS, false, ca.clone())]);
        label_ca_not_critical(&mut tbs).expect("applies");
        assert_eq!(ids(&tbs), ["pki.basic-constraints.ca-not-critical"]);
        assert_eq!(facts(&tbs), 0);
        let mut critical = tbs_with(&[(oid::BASIC_CONSTRAINTS, true, ca)]);
        assert_eq!(
            label_ca_not_critical(&mut critical),
            Err(ViolationError::NotApplicable)
        );
        let mut end_entity = tbs_with(&[(
            oid::BASIC_CONSTRAINTS,
            false,
            BasicConstraints::end_entity().value(),
        )]);
        assert_eq!(
            label_ca_not_critical(&mut end_entity),
            Err(ViolationError::NotApplicable)
        );
        assert!(ids(&end_entity).is_empty());
    }

    #[test]
    fn cert_sign_without_ca_is_decided_from_the_decoded_extensions() {
        // A BER cA (any non-zero octet is TRUE) is a CA.
        let ber_ca = sequence(vec![
            crate::asn1::boolean_with(true, crate::asn1::BooleanDeviation::NonFfTrue(0x01))
                .unwrap(),
        ]);
        let usage = KeyUsage::KEY_CERT_SIGN.value();
        let mut ber = tbs_with(&[
            (oid::KEY_USAGE, true, usage.clone()),
            (oid::BASIC_CONSTRAINTS, true, ber_ca),
        ]);
        assert_eq!(
            label_cert_sign_without_ca(&mut ber),
            Err(ViolationError::NotApplicable)
        );
        // cA FALSE written out is not.
        let explicit_false = sequence(vec![crate::asn1::boolean(false)]);
        let mut tbs = tbs_with(&[
            (oid::KEY_USAGE, true, usage.clone()),
            (oid::BASIC_CONSTRAINTS, false, explicit_false),
        ]);
        label_cert_sign_without_ca(&mut tbs).expect("applies");
        assert_eq!(ids(&tbs), ["pki.key-usage.cert-sign-without-ca"]);
        // No basicConstraints at all, and a usage without keyCertSign.
        let mut bare = tbs_with(&[(oid::KEY_USAGE, true, usage)]);
        label_cert_sign_without_ca(&mut bare).expect("applies");
        let mut other = tbs_with(&[(oid::KEY_USAGE, true, KeyUsage::DIGITAL_SIGNATURE.value())]);
        assert_eq!(
            label_cert_sign_without_ca(&mut other),
            Err(ViolationError::NotApplicable)
        );
    }

    #[test]
    fn a_path_length_needs_ca_and_key_cert_sign() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.9
        //= type=test
        //# CAs MUST NOT include the pathLenConstraint field unless the cA
        //# boolean is asserted and the key usage extension asserts the
        //# keyCertSign bit.
        let ca = BasicConstraints::ca(Some(2)).value();
        let signs = KeyUsage::KEY_CERT_SIGN | KeyUsage::DIGITAL_SIGNATURE;
        let mut without_usage = tbs_with(&[(oid::BASIC_CONSTRAINTS, true, ca.clone())]);
        label_pathlen_without_key_cert_sign(&mut without_usage).expect("applies");
        assert_eq!(
            ids(&without_usage),
            ["pki.basic-constraints.pathlen-without-key-cert-sign"]
        );
        let mut wrong_usage = tbs_with(&[
            (oid::KEY_USAGE, true, KeyUsage::DIGITAL_SIGNATURE.value()),
            (oid::BASIC_CONSTRAINTS, true, ca.clone()),
        ]);
        label_pathlen_without_key_cert_sign(&mut wrong_usage).expect("applies");
        let mut fine = tbs_with(&[
            (oid::KEY_USAGE, true, signs.value()),
            (oid::BASIC_CONSTRAINTS, true, ca),
        ]);
        assert_eq!(
            label_pathlen_without_key_cert_sign(&mut fine),
            Err(ViolationError::NotApplicable)
        );
        let mut no_length = tbs_with(&[(
            oid::BASIC_CONSTRAINTS,
            true,
            BasicConstraints::ca(None).value(),
        )]);
        assert_eq!(
            label_pathlen_without_key_cert_sign(&mut no_length),
            Err(ViolationError::NotApplicable)
        );
    }

    #[test]
    fn a_path_length_without_ca_is_labeled() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.9
        //= type=test
        //# CAs MUST NOT include the pathLenConstraint field unless the cA
        //# boolean is asserted and the key usage extension asserts the
        //# keyCertSign bit.
        let value = BasicConstraints {
            ca: false,
            path_len: Some(2),
        };
        let node = value.value();
        assert_eq!(ids(&node), ["pki.basic-constraints.pathlen-without-ca"]);
        assert_eq!(der(&node), [0x30, 0x03, 0x02, 0x01, 0x02]);
        assert_eq!(facts(&node), 0);
        assert_eq!(
            ids(&value.to_extension().to_node().expect("encodes")),
            ["pki.basic-constraints.pathlen-without-ca"]
        );
    }

    #[test]
    fn ca_false_can_be_written_out_with_a_label() {
        //~ .duvet/specifications/itu/x690.md#11-5
        //~ type=test
        //% The encoding of a set value or sequence value shall not include an encoding for any component value which is equal to its
        //% default value.
        let node = BasicConstraintsViolation::CaFalseExplicit
            .apply(&BasicConstraints::end_entity())
            .expect("applies");
        assert_eq!(ids(&node), ["pki.basic-constraints.ca-false-explicit"]);
        assert_eq!(
            der(&node),
            [
                0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0x00
            ]
        );
        assert_eq!(
            BasicConstraintsViolation::CaFalseExplicit.apply(&BasicConstraints::ca(None)),
            Err(ViolationError::NotApplicable)
        );
    }

    #[test]
    fn key_usage_golden_encodings() {
        let cases: [(KeyUsage, &[u8]); 5] = [
            (KeyUsage::DIGITAL_SIGNATURE, &[0x03, 0x02, 0x07, 0x80]),
            (
                KeyUsage::KEY_CERT_SIGN | KeyUsage::CRL_SIGN,
                &[0x03, 0x02, 0x01, 0x06],
            ),
            (
                KeyUsage::KEY_AGREEMENT | KeyUsage::DECIPHER_ONLY,
                &[0x03, 0x03, 0x07, 0x08, 0x80],
            ),
            (KeyUsage::DECIPHER_ONLY, &[0x03, 0x03, 0x07, 0x00, 0x80]),
            (KeyUsage::from_bits(0xffff), &[0x03, 0x03, 0x07, 0xff, 0x80]),
        ];
        for (usage, want) in cases {
            assert_eq!(der(&usage.value()), want, "{usage:?}");
            assert_der_round_trip(&usage.value());
        }
        // keyUsage is critical by default.
        assert_eq!(
            extension_der(&KeyUsage::DIGITAL_SIGNATURE.to_extension()),
            [
                0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02,
                0x07, 0x80
            ]
        );
    }

    #[test]
    fn key_usage_bits_combine_and_are_masked() {
        let both = KeyUsage::KEY_CERT_SIGN | KeyUsage::CRL_SIGN;
        assert_eq!(both.bits(), 0x60);
        assert!(both.contains(KeyUsage::CRL_SIGN));
        assert!(!both.contains(KeyUsage::DIGITAL_SIGNATURE));
        assert_eq!(KeyUsage::from_bits(0xfe00), KeyUsage::NONE);
    }

    #[test]
    fn an_empty_key_usage_is_labeled() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.3
        //= type=test
        //# When the
        //# keyUsage extension appears in a certificate, at least one of the bits
        //# MUST be set to 1.
        let node = KeyUsage::NONE.value();
        assert_eq!(ids(&node), ["pki.key-usage.empty"]);
        // X.690 11.2.2 NOTE 2: no 1 bits is a length of 1 and a zero octet.
        assert_eq!(der(&node), [0x03, 0x01, 0x00]);
        assert_eq!(facts(&node), 0);
    }

    #[test]
    fn trailing_zero_bits_are_kept_with_a_label() {
        //~ .duvet/specifications/itu/x690.md#11-2-2
        //~ type=test
        //% Where Rec. ITU-T X.680 | ISO/IEC 8824-1, 22.7, applies, the bitstring shall have all trailing 0 bits removed before
        //% it is encoded.
        let node = KeyUsageViolation::TrailingZeroBits
            .apply(KeyUsage::DIGITAL_SIGNATURE)
            .expect("applies");
        assert_eq!(ids(&node), ["pki.key-usage.trailing-zero-bits"]);
        assert_eq!(
            der(&node),
            [
                0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x05, 0x03, 0x03,
                0x00, 0x80, 0x00
            ]
        );
        assert_eq!(
            KeyUsageViolation::TrailingZeroBits.apply(KeyUsage::NONE),
            Err(ViolationError::NotApplicable)
        );
    }

    #[test]
    fn cert_sign_is_labeled_as_requiring_ca() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.3
        //= type=test
        //# If the keyCertSign bit is asserted, then the cA bit in the basic
        //# constraints extension (Section 4.2.1.9) MUST also be asserted.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.9
        //= type=test
        //# If the cA boolean is not asserted,
        //# then the keyCertSign bit in the key usage extension MUST NOT be
        //# asserted.
        let mut tbs = tbs_with(&[
            (oid::KEY_USAGE, true, KeyUsage::KEY_CERT_SIGN.value()),
            (
                oid::BASIC_CONSTRAINTS,
                false,
                BasicConstraints::end_entity().value(),
            ),
        ]);
        label_cert_sign_without_ca(&mut tbs).expect("applies");
        assert_eq!(ids(&tbs), ["pki.key-usage.cert-sign-without-ca"]);
        assert_eq!(facts(&tbs), 0);
        let mut ca = tbs_with(&[
            (oid::KEY_USAGE, true, KeyUsage::KEY_CERT_SIGN.value()),
            (
                oid::BASIC_CONSTRAINTS,
                true,
                BasicConstraints::ca(None).value(),
            ),
        ]);
        assert_eq!(
            label_cert_sign_without_ca(&mut ca),
            Err(ViolationError::NotApplicable)
        );
    }

    #[test]
    fn ext_key_usage_golden_encodings() {
        let usage = ExtKeyUsage::new(&[oid::KP_SERVER_AUTH]);
        assert_eq!(
            extension_der(&usage.to_extension()),
            [
                0x30, 0x13, 0x06, 0x03, 0x55, 0x1d, 0x25, 0x04, 0x0c, 0x30, 0x0a, 0x06, 0x08, 0x2b,
                0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01
            ]
        );
        let two = ExtKeyUsage::new(&[oid::KP_SERVER_AUTH, oid::KP_CLIENT_AUTH]);
        assert_eq!(
            der(&two.value()),
            [
                0x30, 0x14, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01, 0x06, 0x08,
                0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02
            ]
        );
        assert_der_round_trip(&two.value());
        assert!(!two.to_extension().critical);
    }

    #[test]
    fn an_empty_ext_key_usage_is_labeled() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.12
        //= type=test
        //# ExtKeyUsageSyntax ::= SEQUENCE SIZE (1..MAX) OF KeyPurposeId
        let node = ExtKeyUsage::new(&[]).value();
        assert_eq!(ids(&node), ["pki.ext-key-usage.empty"]);
        assert_eq!(der(&node), [0x30, 0x00]);
        assert_eq!(facts(&node), 0);
    }

    #[test]
    fn violation_labels_have_their_kind_and_clauses() {
        for (label, kind) in [
            (CA_NOT_CRITICAL, LabelKind::ValidDer),
            (PATHLEN_WITHOUT_CA, LabelKind::ValidDer),
            (PATHLEN_WITHOUT_KEY_CERT_SIGN, LabelKind::ValidDer),
            (CA_FALSE_EXPLICIT, LabelKind::BerNotDer),
            (KEY_USAGE_EMPTY, LabelKind::ValidDer),
            (KEY_USAGE_TRAILING_ZERO_BITS, LabelKind::BerNotDer),
            (CERT_SIGN_WITHOUT_CA, LabelKind::ValidDer),
            (EXT_KEY_USAGE_EMPTY, LabelKind::ValidDer),
        ] {
            assert_eq!(label.kind, kind, "{}", label.id);
            assert_eq!(label.visibility, Visibility::Schema);
            assert!(!label.clause.is_empty());
        }
    }
}
