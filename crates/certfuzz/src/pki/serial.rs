// SPDX-License-Identifier: Apache-2.0
//! Certificate serial numbers (RFC 5280 4.1.2.2) and their violations.

use crate::asn1::{Label, LabelKind, Node, Visibility, integer_bytes, integer_u64};

/// The most octets RFC 5280 allows in the INTEGER of a serial number.
pub const SERIAL_MAX_OCTETS: usize = 20;

pub(super) const TOO_LONG: Label = Label {
    id: "pki.serial.too-long",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.2"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// `ValidDer`: a 160-bit serial number whose top bit is set needs a leading
/// zero octet to stay positive, which makes 21 octets of contents. 4.1.2.2
/// says "longer than 20 octets" and does not say whether the sign octet
/// counts; certfuzz counts the contents (as `SERIAL_MAX_OCTETS` does), so
/// the label comes with `pki.serial.too-long`, and marks the boundary
/// that a decoder that counts the octets of the value reads the other way.
pub(super) const SIGN_OCTET_AT_LIMIT: Label = Label {
    id: "pki.serial.sign-octet-at-limit",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.2"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(super) const NON_POSITIVE: Label = Label {
    id: "pki.serial.non-positive",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.2"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(super) const ZERO: Label = Label {
    id: "pki.serial.zero",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.2"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

/// Why a serial number could not be built.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SerialError {
    /// The value is zero, which is not positive.
    #[error("serial number is zero")]
    Zero,
    /// The INTEGER would need more than [`SERIAL_MAX_OCTETS`] octets.
    #[error("serial number needs more than {SERIAL_MAX_OCTETS} octets")]
    TooLong,
}

/// A positive serial number of at most [`SERIAL_MAX_OCTETS`] octets.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Serial {
    /// The contents octets of the INTEGER: two's complement, minimal, with
    /// a leading zero octet when the magnitude has its top bit set.
    contents: Vec<u8>,
}

impl Serial {
    /// The serial number with the given big-endian magnitude; leading zero
    /// octets are ignored.
    ///
    /// # Errors
    ///
    /// [`SerialError::Zero`] if the value is zero, [`SerialError::TooLong`]
    /// if its INTEGER (with the zero octet a set top bit needs) would be
    /// longer than [`SERIAL_MAX_OCTETS`].
    pub fn from_magnitude(magnitude: &[u8]) -> Result<Self, SerialError> {
        let start = magnitude
            .iter()
            .position(|&b| b != 0)
            .ok_or(SerialError::Zero)?;
        let digits = magnitude.get(start..).unwrap_or_default();
        let mut contents = Vec::with_capacity(digits.len() + 1);
        if digits.first().is_some_and(|b| b & 0x80 != 0) {
            contents.push(0);
        }
        contents.extend_from_slice(digits);
        if contents.len() > SERIAL_MAX_OCTETS {
            return Err(SerialError::TooLong);
        }
        Ok(Self { contents })
    }

    /// The contents octets of the INTEGER.
    pub fn contents(&self) -> &[u8] {
        &self.contents
    }

    /// The INTEGER.
    pub fn to_node(&self) -> Node {
        integer_bytes(&self.contents)
    }
}

/// A way to break the rule of RFC 5280 4.1.2.2 on serial numbers. Every
/// result is valid DER.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SerialViolation {
    /// The INTEGER has 21 octets: the serial number with zero octets
    /// appended to its contents.
    TooLong,
    /// A zero octet and 20 octets of value whose top bit is set: 21 octets
    /// of contents, the 20 of the limit and the sign octet. Labeled
    /// `pki.serial.sign-octet-at-limit` and `pki.serial.too-long`.
    SignOctetAtLimit,
    /// The negated value, labeled `pki.serial.non-positive`.
    Negative,
    /// The value zero, labeled `pki.serial.non-positive` and
    /// `pki.serial.zero`.
    Zero,
}

impl SerialViolation {
    /// The labels this violation records on the INTEGER.
    pub fn labels(self) -> Vec<Label> {
        match self {
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.2
            //= type=test
            //# Conforming CAs MUST NOT
            //# use serialNumber values longer than 20 octets.
            SerialViolation::TooLong => vec![TOO_LONG],
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.2
            //= type=test
            //# Conforming CAs MUST NOT
            //# use serialNumber values longer than 20 octets.
            SerialViolation::SignOctetAtLimit => vec![TOO_LONG, SIGN_OCTET_AT_LIMIT],
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.2
            //= type=test
            //# The serial number MUST be a positive integer assigned by the CA to
            //# each certificate.
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.2
            //= type=test
            //# CAs MUST force the serialNumber to be a non-negative
            //# integer.
            SerialViolation::Negative => vec![NON_POSITIVE],
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.2
            //= type=test
            //# The serial number MUST be a positive integer assigned by the CA to
            //# each certificate.
            SerialViolation::Zero => vec![NON_POSITIVE, ZERO],
        }
    }

    /// The INTEGER of `serial` with this violation applied. Only
    /// [`SerialViolation::TooLong`], [`SerialViolation::SignOctetAtLimit`]
    /// and [`SerialViolation::Negative`] depend on `serial`; zero replaces
    /// its value.
    pub fn apply(self, serial: &Serial) -> Node {
        let mut node = match self {
            SerialViolation::TooLong => {
                let mut contents = serial.contents.clone();
                contents.resize(SERIAL_MAX_OCTETS + 1, 0);
                integer_bytes(&contents)
            }
            SerialViolation::SignOctetAtLimit => {
                // The magnitude without the sign octet it may have, padded
                // to 20 octets with its top bit set, and a sign octet.
                let magnitude = serial
                    .contents
                    .strip_prefix(&[0])
                    .unwrap_or(&serial.contents);
                let mut contents = magnitude.to_vec();
                contents.resize(SERIAL_MAX_OCTETS, 0);
                if let Some(first) = contents.first_mut() {
                    *first |= 0x80;
                }
                contents.insert(0, 0);
                integer_bytes(&contents)
            }
            SerialViolation::Negative => integer_bytes(&negate(&serial.contents)),
            SerialViolation::Zero => integer_u64(0),
        };
        node.content_labels.extend(self.labels());
        node
    }
}

/// Two's complement negation of a positive value, one octet wider.
fn negate(contents: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = std::iter::once(0)
        .chain(contents.iter().copied())
        .map(|b| !b)
        .collect();
    for octet in out.iter_mut().rev() {
        let (sum, carry) = octet.overflowing_add(1);
        *octet = sum;
        if !carry {
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asn1::{Body, EncodeLimits, Limits, collect_labels, decode_integer, encode, parse};

    fn serial(magnitude: &[u8]) -> Serial {
        Serial::from_magnitude(magnitude).expect("valid serial")
    }

    fn contents(node: &Node) -> Vec<u8> {
        match &node.body {
            Body::Primitive(c) => c.clone(),
            _ => unreachable!("an INTEGER is primitive"),
        }
    }

    fn ids(node: &Node) -> Vec<&'static str> {
        collect_labels(node).iter().map(|(_, l)| l.id).collect()
    }

    fn parsed_facts(node: &Node) -> usize {
        let bytes = encode(node, &EncodeLimits::default()).expect("encodes");
        let parsed = parse(&bytes, Limits::default()).expect("parses");
        parsed.nodes().iter().map(|n| n.facts.len()).sum()
    }

    #[test]
    fn a_positive_serial_is_a_minimal_integer_without_labels() {
        let s = serial(&[0, 0, 0x7f, 0x01]);
        assert_eq!(s.contents(), [0x7f, 0x01]);
        assert_eq!(contents(&s.to_node()), [0x7f, 0x01]);
        assert!(ids(&s.to_node()).is_empty());
        assert_eq!(parsed_facts(&s.to_node()), 0);
        // A set top bit needs a zero octet to stay positive.
        assert_eq!(serial(&[0x80]).contents(), [0x00, 0x80]);
    }

    #[test]
    fn zero_and_overlong_magnitudes_are_rejected() {
        assert_eq!(Serial::from_magnitude(&[]), Err(SerialError::Zero));
        assert_eq!(Serial::from_magnitude(&[0, 0]), Err(SerialError::Zero));
        let mut twenty = vec![0x7f];
        twenty.resize(SERIAL_MAX_OCTETS, 1);
        assert!(Serial::from_magnitude(&twenty).is_ok());
        let mut high = vec![0x80];
        high.resize(SERIAL_MAX_OCTETS, 1);
        assert_eq!(Serial::from_magnitude(&high), Err(SerialError::TooLong));
        twenty.push(1);
        assert_eq!(Serial::from_magnitude(&twenty), Err(SerialError::TooLong));
    }

    #[test]
    fn too_long_has_21_octets_valid_der_and_its_label() {
        let node = SerialViolation::TooLong.apply(&serial(&[0x12, 0x34]));
        let mut want = vec![0x12, 0x34];
        want.resize(21, 0);
        assert_eq!(contents(&node), want);
        assert_eq!(ids(&node), ["pki.serial.too-long"]);
        assert_eq!(parsed_facts(&node), 0);
    }

    #[test]
    fn a_sign_octet_at_the_limit_is_zero_then_20_octets_with_the_top_bit_set() {
        for magnitude in [&[0x12, 0x34][..], &[0x80; 19], &[0x7f; 20]] {
            let node = SerialViolation::SignOctetAtLimit.apply(&serial(magnitude));
            let bytes = contents(&node);
            assert_eq!(bytes.len(), SERIAL_MAX_OCTETS + 1, "{magnitude:x?}");
            assert_eq!(bytes[0], 0);
            assert!(bytes[1] & 0x80 != 0, "{magnitude:x?}");
            assert!(decode_integer(&bytes).valid, "{magnitude:x?}");
            assert_eq!(
                ids(&node),
                ["pki.serial.too-long", "pki.serial.sign-octet-at-limit"]
            );
            assert_eq!(parsed_facts(&node), 0);
        }
    }

    #[test]
    fn negative_negates_the_value() {
        for magnitude in [&[0x01][..], &[0x80], &[0x12, 0x34], &[0xff, 0xff]] {
            let node = SerialViolation::Negative.apply(&serial(magnitude));
            let bytes = contents(&node);
            let got = decode_integer(&bytes);
            assert!(got.valid, "{magnitude:x?}");
            let positive = serial(magnitude);
            let positive = decode_integer(positive.contents());
            assert_eq!(got.value, positive.value.map(|v| -v), "{magnitude:x?}");
            assert_eq!(ids(&node), ["pki.serial.non-positive"]);
            assert_eq!(parsed_facts(&node), 0);
        }
    }

    #[test]
    fn zero_is_non_positive_and_zero() {
        let node = SerialViolation::Zero.apply(&serial(&[5]));
        assert_eq!(contents(&node), [0]);
        assert_eq!(ids(&node), ["pki.serial.non-positive", "pki.serial.zero"]);
        assert_eq!(parsed_facts(&node), 0);
    }

    #[test]
    fn labels_are_schema_der_with_rfc_5280_targets() {
        for violation in [
            SerialViolation::TooLong,
            SerialViolation::SignOctetAtLimit,
            SerialViolation::Negative,
            SerialViolation::Zero,
        ] {
            for label in violation.labels() {
                assert_eq!(label.kind, LabelKind::ValidDer);
                assert_eq!(label.visibility, Visibility::Schema);
                assert_eq!(
                    label.clause,
                    ["https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.2"]
                );
            }
        }
    }
}
