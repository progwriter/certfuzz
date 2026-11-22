// SPDX-License-Identifier: Apache-2.0
//! The id enums of the C header (`adapters/c/include/certfuzz_target.h`)
//! against the Rust tables of `certfuzz_target::codec`, which the spec's
//! section 6 pins: every id of a table is in the header under its name, and
//! the header has no other nonzero member with that prefix.

use std::fmt::Debug;

use certfuzz_target::codec::WireId;
use certfuzz_target::{Feature, Field, Op, Provenance, RejectClass, SigAlg};

fn header() -> String {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../adapters/c/include/certfuzz_target.h"
    );
    std::fs::read_to_string(path).expect("reads the C header")
}

/// `RejectsTrailingData` as `REJECTS_TRAILING_DATA`: an underscore before
/// each capital but the first; digits stay with the word before them.
fn screaming(name: &str) -> String {
    let mut out = String::new();
    for (i, c) in name.chars().enumerate() {
        if c.is_ascii_uppercase() && i > 0 {
            out.push('_');
        }
        out.push(c.to_ascii_uppercase());
    }
    out
}

/// The members `CF_<prefix>_<NAME> = <id>` of the header with a nonzero
/// value, as (name, id), in the order of the header.
fn members(header: &str, prefix: &str) -> Vec<(String, u8)> {
    let start = format!("CF_{prefix}_");
    header
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with(&start))
        .filter_map(|line| {
            let (name, rest) = line.split_once(" = ")?;
            let value = rest.split(',').next()?.trim();
            let id: u8 = value.parse().ok()?;
            (id != 0).then(|| (name.to_owned(), id))
        })
        .collect()
}

fn check<T: WireId + Debug>(header: &str, prefix: &str, rename: &[(&str, &str)]) {
    let expected: Vec<(String, u8)> = T::TABLE
        .iter()
        .map(|&(variant, id)| {
            let rust = format!("{variant:?}");
            let name = rename
                .iter()
                .find(|(from, _)| *from == rust)
                .map_or_else(|| screaming(&rust), |(_, to)| (*to).to_owned());
            (format!("CF_{prefix}_{name}"), id)
        })
        .collect();
    assert_eq!(members(header, prefix), expected, "{}", T::NAME);
}

#[test]
fn the_id_enums_of_the_c_header_match_the_wire_tables() {
    let header = header();
    check::<Op>(&header, "OP", &[]);
    check::<SigAlg>(
        &header,
        "SIG",
        &[
            ("MlDsa44", "ML_DSA_44"),
            ("MlDsa65", "ML_DSA_65"),
            ("MlDsa87", "ML_DSA_87"),
        ],
    );
    check::<Field>(&header, "FIELD", &[]);
    check::<Feature>(&header, "FEATURE", &[]);
    check::<RejectClass>(&header, "REJECT", &[]);
    check::<Provenance>(&header, "PROV", &[]);
    // The purpose and peer-name kinds have no public table; these are the
    // ids of spec tables 6.9 and 6.10, which the codec's tests pin.
    assert_eq!(
        members(&header, "PURPOSE"),
        [
            ("CF_PURPOSE_SERVER_AUTH".to_owned(), 1),
            ("CF_PURPOSE_CLIENT_AUTH".to_owned(), 2),
            ("CF_PURPOSE_ANY".to_owned(), 3),
            ("CF_PURPOSE_OID".to_owned(), 4),
        ]
    );
    assert_eq!(
        members(&header, "PEER"),
        [
            ("CF_PEER_DNS".to_owned(), 1),
            ("CF_PEER_IP".to_owned(), 2),
            ("CF_PEER_EMAIL".to_owned(), 3),
        ]
    );
}

#[test]
fn a_header_that_drifts_from_a_table_is_caught() {
    let header = header();
    for (from, to) in [
        // A renumbered member, a renamed one, a dropped one, an extra one.
        (
            "CF_FEATURE_AKID_ISSUER_MATCHING = 21,",
            "CF_FEATURE_AKID_ISSUER_MATCHING = 22,",
        ),
        (
            "CF_FEATURE_PEER_NAME_DNS = 2,",
            "CF_FEATURE_PEER_NAME_CHECK = 2,",
        ),
        ("\tCF_FEATURE_PURPOSE_OID = 6,\n", ""),
        (
            "CF_FEATURE_AKID_ISSUER_MATCHING = 21,",
            "CF_FEATURE_AKID_ISSUER_MATCHING = 21,\n\tCF_FEATURE_EXTRA = 22,",
        ),
    ] {
        assert!(header.contains(from), "{from:?}");
        let drifted = header.replace(from, to);
        let caught = std::panic::catch_unwind(|| check::<Feature>(&drifted, "FEATURE", &[]));
        assert!(caught.is_err(), "{from:?} -> {to:?}");
    }
}
