// SPDX-License-Identifier: Apache-2.0
//! The INTEGERs of the values that the violations of a signature or a key
//! write another way than their value says: the two of an ECDSA-Sig-Value
//! and of an RSAPublicKey, as a SEQUENCE of two INTEGERs.
//!
//! Owns how those INTEGERs are read and the encodings of a magnitude that DER
//! forbids (redundant leading octets), or that are another value (negative).
//! Must not contain labels, draws or what the INTEGERs are for.

use super::ViolationError;
use crate::asn1::{Body, Limits, Node, integer_bytes, parse};

/// The magnitude of a primitive INTEGER's octets, read as unsigned and
/// without leading zeros.
fn magnitude_of(integer: &Node) -> Result<Vec<u8>, ViolationError> {
    let Body::Primitive(contents) = &integer.body else {
        return Err(ViolationError::NotApplicable);
    };
    let zeros = contents.iter().take_while(|&&b| b == 0).count();
    Ok(contents.get(zeros..).unwrap_or_default().to_vec())
}

/// The magnitudes of the two INTEGERs of the DER SEQUENCE `octets`.
pub(super) fn two_integers(octets: &[u8]) -> Result<[Vec<u8>; 2], ViolationError> {
    let root = parse(octets, Limits::default())
        .ok()
        .and_then(|parsed| parsed.to_node())
        .ok_or(ViolationError::NotApplicable)?;
    let Body::Constructed(children) = &root.body else {
        return Err(ViolationError::NotApplicable);
    };
    let [first, second] = children.as_slice() else {
        return Err(ViolationError::NotApplicable);
    };
    Ok([magnitude_of(first)?, magnitude_of(second)?])
}

/// A positive INTEGER of `magnitude` in minimal DER.
pub(super) fn positive(magnitude: &[u8]) -> Node {
    let mut twos_complement = vec![0];
    twos_complement.extend_from_slice(magnitude);
    integer_bytes(&twos_complement)
}

/// An INTEGER whose contents are exactly `contents`, whatever they say.
pub(super) fn integer_with(contents: Vec<u8>) -> Node {
    let mut node = integer_bytes(&[0]);
    node.body = Body::Primitive(contents);
    node
}

/// The INTEGER of `magnitude` with `extra` redundant zero octets in front,
/// which X.690 8.3.2 forbids.
pub(super) fn padded(magnitude: &[u8], extra: usize) -> Node {
    let mut contents = vec![0; extra];
    if let Body::Primitive(minimal) = &positive(magnitude).body {
        contents.extend_from_slice(minimal);
    }
    integer_with(contents)
}

/// A negative INTEGER from `magnitude`: with `without_pad`, if its top bit
/// is set, the contents of `magnitude` as they are, without the zero octet
/// that keeps a DER INTEGER positive (read as unsigned, they are the
/// magnitude); otherwise, and when that would be a redundant leading octet
/// of a negative INTEGER, the value `-magnitude` in minimal DER.
pub(super) fn negative(magnitude: &[u8], without_pad: bool) -> Node {
    if let [first, rest @ ..] = magnitude
        && without_pad
        && first & 0x80 != 0
        && !(*first == 0xff && rest.first().is_some_and(|b| b & 0x80 != 0))
    {
        return integer_with(magnitude.to_vec());
    }
    let mut twos_complement = vec![0];
    twos_complement.extend_from_slice(magnitude);
    for octet in &mut twos_complement {
        *octet = !*octet;
    }
    for octet in twos_complement.iter_mut().rev() {
        let (sum, carry) = octet.overflowing_add(1);
        *octet = sum;
        if !carry {
            break;
        }
    }
    integer_bytes(&twos_complement)
}
