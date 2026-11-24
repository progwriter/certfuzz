// SPDX-License-Identifier: Apache-2.0
//! The id enums of the C header (`adapters/c/include/certfuzz_adapter.h`)
//! and of the worker's own ids (`adapters/c/worker/ids.h`) against the Rust
//! tables of `certfuzz_adapter::codec`, which the spec's section 6 pins:
//! every id of a table is in the header under its name, and the header has
//! no other nonzero member with that prefix. Every line that names a
//! checked prefix must be a plain member `CF_<PREFIX>_<NAME> = <decimal>,`
//! once comments and `#if 0` blocks are taken out, so a member without a
//! value, an alias or a `#define` cannot hide an id. Also the contract
//! version, the worker's `CF_FIELD_MAX` and its stderr marker.

use std::fmt::Debug;

use certfuzz_adapter::codec::{MsgType, STDERR_MARKER, WireId};
use certfuzz_adapter::{CONTRACT_VERSION, Feature, Field, Op, Provenance, RejectClass, SigAlg};

fn read(relative: &str) -> String {
    let path = format!("{}/../../adapters/c/{relative}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("reads {path}: {e}"))
}

fn header() -> String {
    read("include/certfuzz_adapter.h")
}

fn ids_header() -> String {
    read("worker/ids.h")
}

/// `text` without its `/* */` and `//` comments and without the lines of
/// `#if 0` blocks (nested `#if`s counted), line breaks kept.
fn code(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find("/*") {
        out.push_str(&rest[..at]);
        let end = rest[at..].find("*/").map_or(rest.len(), |e| at + e + 2);
        out.extend(rest[at..end].chars().filter(|&c| c == '\n'));
        rest = &rest[end..];
    }
    out.push_str(rest);
    let mut kept = Vec::new();
    let mut skipping = 0usize;
    for line in out.lines() {
        let line = line.split("//").next().unwrap_or_default();
        let directive = line.trim_start().strip_prefix('#').map(str::trim_start);
        match directive {
            Some(d) if skipping > 0 && d.starts_with("if") => skipping += 1,
            Some(d) if skipping > 0 && d.starts_with("endif") => skipping -= 1,
            Some(d) if d.split_whitespace().collect::<Vec<_>>() == ["if", "0"] => skipping = 1,
            _ if skipping > 0 => {}
            _ => kept.push(line),
        }
        if skipping > 0 {
            kept.push("");
        }
    }
    kept.join("\n")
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

/// The members `CF_<prefix>_<NAME> = <id>,` of the header with a nonzero
/// value, as (name, id), in the order of the header.
///
/// # Panics
///
/// On a line of the code that names the prefix in any other form.
fn members(header: &str, prefix: &str) -> Vec<(String, u8)> {
    let start = format!("CF_{prefix}_");
    let mut out = Vec::new();
    for line in code(header).lines().map(str::trim) {
        if !line.contains(&start) {
            continue;
        }
        let member = line
            .strip_suffix(',')
            .and_then(|l| l.split_once(" = "))
            .filter(|(name, value)| {
                name.strip_prefix(&start).is_some_and(|rest| {
                    !rest.is_empty()
                        && rest
                            .chars()
                            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
                }) && !value.is_empty()
                    && value.chars().all(|c| c.is_ascii_digit())
            });
        let Some((name, value)) = member else {
            panic!("not a plain member of {start}: {line:?}");
        };
        let id: u8 = value
            .parse()
            .unwrap_or_else(|_| panic!("not an id: {line:?}"));
        if id != 0 {
            out.push((name.to_owned(), id));
        }
    }
    out
}

/// The octets of `#define CF_STDERR_MARKER { ... }`, each `0` or a
/// character literal.
fn stderr_marker(header: &str) -> Vec<u8> {
    let code = code(header);
    let line = code
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("#define CF_STDERR_MARKER "))
        .expect("the marker define");
    let list = line
        .split_once('{')
        .and_then(|(_, rest)| rest.split_once('}'))
        .map(|(list, _)| list)
        .unwrap_or_else(|| panic!("not a brace list: {line:?}"));
    list.split(',')
        .map(str::trim)
        .map(|item| match item.as_bytes() {
            [b'0'] => 0,
            [b'\'', c, b'\''] => *c,
            _ => panic!("not 0 or a plain character: {item:?}"),
        })
        .collect()
}

/// The value of `#define <name> <decimal>[u]` in `header`.
fn define(header: &str, name: &str) -> u64 {
    let lines: Vec<String> = code(header)
        .lines()
        .map(str::trim)
        .filter(|l| l.split_whitespace().nth(1) == Some(name))
        .map(str::to_owned)
        .collect();
    let [line] = lines.as_slice() else {
        panic!("{name}: {lines:?}");
    };
    let words: Vec<&str> = line.split_whitespace().collect();
    let ["#define", _, value] = words[..] else {
        panic!("not a plain define: {line:?}");
    };
    value
        .trim_end_matches('u')
        .parse()
        .unwrap_or_else(|_| panic!("not a decimal: {line:?}"))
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
    assert_eq!(
        define(&header, "CERTFUZZ_CONTRACT_VERSION"),
        u64::from(CONTRACT_VERSION)
    );
}

#[test]
fn the_worker_ids_match_the_wire_tables() {
    let ids = ids_header();
    check::<MsgType>(&ids, "MSG", &[]);
    // The verdict kinds and context items have no public table; these are
    // the ids of spec tables 6.7 and 6.11, which the codec's tests pin.
    let named = |pairs: &[(&str, u8)]| -> Vec<(String, u8)> {
        pairs.iter().map(|&(n, id)| (n.to_owned(), id)).collect()
    };
    assert_eq!(
        members(&ids, "KIND"),
        named(&[
            ("CF_KIND_PARSED", 1),
            ("CF_KIND_VERIFIED", 2),
            ("CF_KIND_REJECT", 3),
            ("CF_KIND_UNSUPPORTED", 4),
            ("CF_KIND_PATH_OK", 5),
        ])
    );
    assert_eq!(
        members(&ids, "ITEM"),
        named(&[
            ("CF_ITEM_PURPOSE", 1),
            ("CF_ITEM_PEER_NAME", 2),
            ("CF_ITEM_MAX_DEPTH", 3),
            ("CF_ITEM_POLICY", 4),
        ])
    );
    assert_eq!(stderr_marker(&ids), STDERR_MARKER);
    let last = Field::TABLE
        .iter()
        .map(|&(_, id)| id)
        .max()
        .expect("fields");
    assert_eq!(
        define(&read("worker/sink.h"), "CF_FIELD_MAX"),
        u64::from(last)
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
        // A member without an explicit value, one hidden in #if 0 or in a
        // comment block, an alias, a define, a hex value.
        (
            "CF_FEATURE_AKID_ISSUER_MATCHING = 21,",
            "CF_FEATURE_AKID_ISSUER_MATCHING = 21,\n\tCF_FEATURE_EXTRA,",
        ),
        (
            "\tCF_FEATURE_PURPOSE_OID = 6,\n",
            "#if 0\n\tCF_FEATURE_PURPOSE_OID = 6,\n#endif\n",
        ),
        (
            "\tCF_FEATURE_PURPOSE_OID = 6,\n",
            "/*\n\tCF_FEATURE_PURPOSE_OID = 6,\n*/\n",
        ),
        (
            "CF_FEATURE_AKID_ISSUER_MATCHING = 21,",
            "CF_FEATURE_AKID_ISSUER_MATCHING = 21,\n\tCF_FEATURE_EXTRA = CF_FEATURE_PURPOSE_OID,",
        ),
        (
            "\tCF_FEATURE_PURPOSE_OID = 6,\n",
            "\tCF_FEATURE_PURPOSE_OID = 0x6,\n",
        ),
        (
            "} cf_feature;",
            "} cf_feature;\n#define CF_FEATURE_EXTRA 22",
        ),
    ] {
        assert!(header.contains(from), "{from:?}");
        let drifted = header.replace(from, to);
        let caught = std::panic::catch_unwind(|| check::<Feature>(&drifted, "FEATURE", &[]));
        assert!(caught.is_err(), "{from:?} -> {to:?}");
    }
    // What the code does not see may say anything.
    let commented = header.replace(
        "} cf_feature;",
        "} cf_feature;\n/* CF_FEATURE_EXTRA = 22, */\n#if 0\nCF_FEATURE_X\n#endif",
    );
    check::<Feature>(&commented, "FEATURE", &[]);
    let drifted = ids_header().replace("CF_KIND_PATH_OK = 5,", "CF_KIND_PATH_OK = 6,");
    assert!(std::panic::catch_unwind(|| members(&drifted, "KIND")).is_ok());
    assert_ne!(members(&drifted, "KIND"), members(&ids_header(), "KIND"));
    let marker = ids_header().replace("'z', 'z', 0 }", "'z', 'y', 0 }");
    assert_ne!(stderr_marker(&marker), STDERR_MARKER);
    let contract = header.replace(
        "#define CERTFUZZ_CONTRACT_VERSION 1u",
        "#define CERTFUZZ_CONTRACT_VERSION 2u",
    );
    assert_ne!(
        define(&contract, "CERTFUZZ_CONTRACT_VERSION"),
        u64::from(CONTRACT_VERSION)
    );
}
