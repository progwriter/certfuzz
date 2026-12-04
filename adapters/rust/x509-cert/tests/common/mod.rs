// SPDX-License-Identifier: Apache-2.0
//! What the x509-cert tests share.

use certfuzz::asn1::{Class, Limits, parse};

/// What x509-cert cannot read in a conforming certificate, if `der` has
/// it: a UniversalString value (its DirectoryString has none; a finding of
/// M16). `conforming_forms_x509_cert_cannot_read_are_rejected` pins it.
pub fn unreadable(der: &[u8]) -> Option<&'static str> {
    let parsed = parse(der, Limits::default()).ok()?;
    parsed.nodes().iter().find_map(|n| {
        let universal = n.tag.class == Class::Universal && !n.tag.constructed;
        (universal && n.tag.number == 28).then_some("UniversalString")
    })
}
