// SPDX-License-Identifier: Apache-2.0
//! What the x509-cert tests share.

use certfuzz::asn1::{Class, Limits, parse};

/// What x509-cert cannot read in a conforming certificate, if `der` has
/// it: a UniversalString value (its DirectoryString has none; a finding of
/// M16) or a time before 1970 (its `DateTime` starts there; finding C1).
/// `conforming_forms_x509_cert_cannot_read_are_rejected` pins both.
pub fn unreadable(der: &[u8]) -> Option<&'static str> {
    let parsed = parse(der, Limits::default()).ok()?;
    parsed.nodes().iter().find_map(|n| {
        if n.tag.class != Class::Universal || n.tag.constructed {
            return None;
        }
        match n.tag.number {
            28 => Some("UniversalString"),
            23 => parsed
                .bytes(&n.contents)
                .get(..2)
                .filter(|yy| (&b"50"[..]..=&b"69"[..]).contains(yy))
                .map(|_| "a time before 1970"),
            _ => None,
        }
    })
}
