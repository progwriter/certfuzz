// SPDX-License-Identifier: Apache-2.0
//! The C libraries inside the runner's differential: the splits that
//! `docs/design/findings.md` records for them (N8, N9, N11), found again
//! from forced deviations through `differential_for`, next to the Rust
//! adapters (not the JVM workers, which `java_targets.rs` adds). Skipped
//! when the C workers are not built.
#![cfg(target_os = "linux")]

use certfuzz::diff::{CaseResult, Differential, Driver, Observed};
use certfuzz::engine::{Budget, TestCase};
use certfuzz::pki::{Case, KeyKind, KeyPool, catalog, deviations, profile_from_config};
use certfuzz_adapter::{Outcome, RejectClass, Verdict};
use certfuzz_run::{Options, Stats, Unreproduced, differential_for, plan};

/// Every pinned AWS-LC version; they share the shim, and each split below
/// holds for every one of them.
const AWS_LCS: [&str; 3] = ["aws-lc", "aws-lc-5.12", "aws-lc-fips-3.6"];
const OPENSSL: &str = "openssl";
const BORINGSSL: &str = "boringssl";
const ISSUER: [usize; 2] = [0, 3];
const SUBJECT: [usize; 2] = [0, 5];
const VALIDITY: [usize; 2] = [0, 4];

/// What a target said, with the reject class when it rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Said {
    Accept,
    Reject(RejectClass),
    Other,
}

fn said(observed: &Observed) -> Said {
    match observed {
        Observed::Ran(Outcome::Returned(Verdict::Accept(_))) => Said::Accept,
        Observed::Ran(Outcome::Returned(Verdict::Reject(r))) => Said::Reject(r.class),
        _ => Said::Other,
    }
}

/// The options that select the C libraries and the three Rust
/// adapters, or `None` (with a note) when a worker is not built.
fn options() -> Option<Options> {
    let options = Options {
        targets: vec!["rust".to_owned(), "c".to_owned()],
        ..Options::default()
    };
    let plan = plan(&options).expect("a group skips what is not built");
    if plan.skipped.is_empty() {
        Some(options)
    } else {
        eprintln!("skipped: {}", plan.skipped.join("; "));
        None
    }
}

fn deviation_index(id: &str) -> usize {
    catalog().len()
        + deviations()
            .iter()
            .position(|d| d.id == id)
            .unwrap_or_else(|| panic!("{id} is not a deviation"))
}

/// What every target said to the cases of seeds 1..=`cases` of the forced
/// deviation `id` that have `label` at a node whose path satisfies `at`: the
/// distinct `(parse, verify)` answers of each target, by handshake name.
fn answers(
    options: &Options,
    id: &str,
    label: &str,
    at: impl Fn(&[usize]) -> bool,
    cases: u64,
) -> Vec<Vec<(String, Said, Said)>> {
    let kind = KeyKind::Ed25519;
    let name = kind.config_name();
    let config = format!(
        "rfc5280;subject={name};issuer={name};violations=entry={}",
        deviation_index(id)
    );
    let profile = profile_from_config(&config).expect("a profile");
    let pool = KeyPool::new(1);
    let made: Vec<Case> = (1..=cases)
        .filter_map(|seed| {
            profile
                .generate(&mut TestCase::random(seed, Budget::default()), &pool)
                .ok()
        })
        .filter(|case| case.labels.iter().any(|(p, l)| l.id == label && at(&p.0)))
        .collect();
    assert!(!made.is_empty(), "{id}: no case has {label} at the node");
    let mut differential: Differential<Box<dyn Driver>> =
        differential_for(options, &Unreproduced::default(), &Stats::default()).expect("starts");
    let results: Vec<CaseResult> = differential.run_cases(&pool, &made);
    let mut found: Vec<Vec<(String, Said, Said)>> = Vec::new();
    for result in &results {
        let row: Vec<_> = result
            .targets
            .iter()
            .map(|t| {
                (
                    t.target.clone(),
                    said(&t.parse),
                    t.verify.as_ref().map_or(Said::Other, said),
                )
            })
            .collect();
        if !found.contains(&row) {
            found.push(row);
        }
    }
    found
}

fn of<'a>(row: &'a [(String, Said, Said)], target: &str) -> &'a (String, Said, Said) {
    row.iter()
        .find(|(name, _, _)| name == target)
        .unwrap_or_else(|| panic!("no target {target}"))
}

#[test]
fn the_runner_starts_the_targets_in_a_fixed_order() {
    let Some(options) = options() else { return };
    let differential =
        differential_for(&options, &Unreproduced::default(), &Stats::default()).expect("starts");
    assert_eq!(
        differential.names(),
        [
            "rustls-webpki",
            "x509-parser",
            "x509-cert+certfuzz-verify",
            AWS_LCS[0],
            AWS_LCS[1],
            AWS_LCS[2],
            OPENSSL,
            BORINGSSL
        ]
    );
}

/// N8: OpenSSL accepts a high-tag-number form of the Name SEQUENCE, which
/// AWS-LC and BoringSSL reject.
#[test]
fn openssl_alone_among_the_c_libraries_accepts_a_high_tag_name() {
    let Some(options) = options() else { return };
    for path in [ISSUER, SUBJECT] {
        let rows = answers(
            &options,
            "tag.high-form",
            "asn1.tag.high-form-low-number",
            |p| p == path,
            300,
        );
        assert!(
            rows.iter().any(|row| {
                of(row, OPENSSL).1 == Said::Accept
                    && AWS_LCS
                        .iter()
                        .all(|&a| matches!(of(row, a).1, Said::Reject(RejectClass::Encoding)))
                    && matches!(of(row, BORINGSSL).1, Said::Reject(RejectClass::Encoding))
            }),
            "{path:?}: {rows:?}"
        );
    }
}

/// N11: BoringSSL rejects a Name whose length is not minimal DER, where
/// AWS-LC and OpenSSL accept it.
#[test]
fn boringssl_rejects_a_name_that_is_not_der() {
    let Some(options) = options() else { return };
    let mut seen = false;
    for path in [ISSUER, SUBJECT] {
        let rows = answers(
            &options,
            "length.long-form",
            "asn1.length.long-form-short",
            |p| p == path,
            300,
        );
        seen |= rows.iter().any(|row| {
            AWS_LCS.iter().all(|&a| of(row, a).1 == Said::Accept)
                && of(row, OPENSSL).1 == Said::Accept
                && matches!(of(row, BORINGSSL).1, Said::Reject(RejectClass::Encoding))
        });
    }
    assert!(
        seen,
        "no Name with a long-form length split BoringSSL from the others"
    );
}

/// N9: a UTCTime with an offset is decoded by AWS-LC and BoringSSL and then
/// cannot be read, which the shim reports as a Time reject (it is not the
/// library's); OpenSSL accepts it.
#[test]
fn a_utctime_offset_is_a_shim_time_reject_for_aws_lc_and_boringssl() {
    let Some(options) = options() else { return };
    let rows = answers(
        &options,
        "time",
        "asn1.time.offset-instead-of-z",
        |p| p.starts_with(&VALIDITY),
        600,
    );
    assert!(
        rows.iter().any(|row| {
            AWS_LCS
                .iter()
                .all(|&a| of(row, a).1 == Said::Reject(RejectClass::Time))
                && of(row, BORINGSSL).1 == Said::Reject(RejectClass::Time)
                && of(row, OPENSSL).1 == Said::Accept
        }),
        "{rows:?}"
    );
}

/// The run of `docs/design/findings.md` over the Rust and C targets: 3000 random RFC 5280
/// cases per key kind. No target may crash, time out, run out of resources
/// or break the contract.
/// `cargo test --release -p certfuzz-run --test c_differential -- --ignored --nocapture`.
#[test]
#[ignore = "a larger run; prints the summary"]
fn every_target_run_with_three_thousand_cases_per_key_kind() {
    let Some(options) = options() else { return };
    for kind in [
        KeyKind::Ed25519,
        KeyKind::Ecdsa(certfuzz::pki::Curve::P256),
        KeyKind::Rsa(2048),
    ] {
        let options = Options {
            kind,
            cases: 3000,
            seed: 1,
            ..options.clone()
        };
        let (names, report, unreproduced) = certfuzz_run::run(&options).expect("runs");
        assert_eq!(names.len(), 3 + certfuzz_run::C_LIBS.len());
        println!(
            "{}",
            certfuzz_run::render(
                &options,
                &certfuzz_run::RunMeta {
                    handshakes: Vec::new(),
                    profile: options.profile.clone(),
                    seed: options.seed
                },
                &report,
                false
            )
        );
        assert_eq!(report.crashes().count(), 0);
        assert_eq!(report.violations().count(), 0);
        for t in &report.targets {
            for s in [&t.parse, &t.verify] {
                assert_eq!(
                    s.crash + s.timeout + s.resource + s.violation + s.not_run,
                    0
                );
            }
        }
        assert!(unreproduced.borrow().is_empty());
    }
}
