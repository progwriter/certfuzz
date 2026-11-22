// SPDX-License-Identifier: Apache-2.0
//! The first real experiment: the parse and verify differential over the
//! three adapters, on generated RFC 5280 certificates with random
//! violations, must find the splits that review found by hand
//! (`docs/design/findings.md`) among the ones the generator can make.

use certfuzz::diff::{Finding, Kind, Report};
use certfuzz::pki::{KeyKind, KeyPool, catalog, profile_from_config};
use certfuzz_rust::differential;
use certfuzz_target::Op;

const WEBPKI: &str = "rustls-webpki";
const PARSER: &str = "x509-parser";
const CERT: &str = "x509-cert+certfuzz-verify";

fn run(kind: KeyKind, violations: &str, cases: u64) -> Report {
    let name = kind.config_name();
    let config = format!("rfc5280;subject={name};issuer={name};violations={violations}");
    let profile = profile_from_config(&config).expect("a profile");
    let pool = KeyPool::new(1);
    differential()
        .expect("handshakes are valid")
        .run_profile(profile.as_ref(), &pool, 1, cases)
}

fn kinds() -> [KeyKind; 3] {
    [
        KeyKind::Ed25519,
        KeyKind::Ecdsa(certfuzz::pki::Curve::P256),
        KeyKind::Rsa(2048),
    ]
}

/// A run of `cases` cases that all have the violation of the catalog entry
/// with the label `label`.
fn run_entry(kind: KeyKind, label: &str, cases: u64) -> Report {
    let index = catalog()
        .iter()
        .position(|entry| entry.label.id == label)
        .unwrap_or_else(|| panic!("{label} is not in the catalog"));
    run(kind, &format!("entry={index}"), cases)
}

/// The example of a split of `op` whose labels are exactly `labels`.
fn split<'a>(report: &'a Report, op: Op, labels: &[&str]) -> Option<&'a Finding> {
    report
        .divergences()
        .find(|(key, _)| key.kind == Kind::Split(op) && key.labels == labels)
        .map(|(_, group)| &group.example)
}

/// The names of the targets of the finding that the class contains.
fn class(finding: &Finding, class: usize) -> Vec<&str> {
    let mut names: Vec<&str> = finding
        .targets
        .iter()
        .zip(&finding.classes)
        .filter(|(_, c)| **c == class)
        .map(|(t, _)| t.target.as_str())
        .collect();
    names.sort_unstable();
    names
}

/// The splits that review found by hand, each from the violation that makes
/// them (a random run finds them too, but by luck).
fn assert_known_splits(kind: KeyKind) {
    let at = kind.config_name();
    // X4: duplicate extensions. webpki rejects a duplicate of the extensions
    // it tracks; the other two accept.
    let report = run_entry(kind, "pki.extension.duplicate", 60);
    let duplicate = split(&report, Op::Parse, &["pki.extension.duplicate"])
        .unwrap_or_else(|| panic!("{at}: no split for duplicate extensions"));
    assert_eq!(class(duplicate, 0), [CERT, PARSER], "{at}");
    assert_eq!(class(duplicate, 1), [WEBPKI], "{at}");
    assert_eq!(duplicate.replay.pool_seed, 1);
    assert!(duplicate.replay.profile.starts_with("rfc5280;"));

    // X10: the signature algorithm inside the TBS is not compared with the
    // outer one by x509-parser's verify; webpki compares at parse time and
    // the x509-cert adapter at verify.
    let report = run_entry(kind, "pki.algorithm.mismatch", 60);
    let parse = split(&report, Op::Parse, &["pki.algorithm.mismatch"])
        .unwrap_or_else(|| panic!("{at}: no parse split for an algorithm mismatch"));
    assert_eq!(class(parse, 1), [WEBPKI], "{at}");
    let verify = split(&report, Op::Verify, &["pki.algorithm.mismatch"])
        .unwrap_or_else(|| panic!("{at}: no verify split for an algorithm mismatch"));
    assert_eq!(class(verify, 0), [PARSER], "{at}");
    assert_eq!(class(verify, 1), [CERT], "{at}");

    // webpki accepts a fractional-seconds GeneralizedTime (validity is not
    // read at parse time); the two others reject it.
    let report = run_entry(kind, "pki.time.fractional-seconds", 60);
    let fractions = split(&report, Op::Parse, &["pki.time.fractional-seconds"])
        .unwrap_or_else(|| panic!("{at}: no split for fractional seconds"));
    assert_eq!(class(fractions, 0), [WEBPKI], "{at}");

    // C1: the notAfter of 2050 or later is a UTCTime whose YY reads as
    // 1950 to 1969, which x509-cert alone rejects.
    let report = run_entry(kind, "pki.time.utc-after-2049", 120);
    let utc = split(&report, Op::Parse, &["pki.time.utc-after-2049"])
        .unwrap_or_else(|| panic!("{at}: no split for a UTCTime after 2049"));
    assert_eq!(class(utc, 1), [CERT], "{at}");
}

fn assert_no_crash_or_violation(report: &Report, at: &str) {
    assert_eq!(report.crashes().count(), 0, "{at}");
    assert_eq!(report.violations().count(), 0, "{at}");
    for t in &report.targets {
        assert_eq!(t.parse.crash + t.verify.crash, 0, "{at} {}", t.target);
        assert_eq!(
            t.parse.violation + t.verify.violation,
            0,
            "{at} {}",
            t.target
        );
    }
}

#[test]
fn rediscovers_the_known_splits_in_a_short_run() {
    for kind in kinds() {
        let at = kind.config_name();
        let report = run(kind, "random", 500);
        assert_eq!(report.cases + report.ungenerated, 500, "{at}");
        assert_no_crash_or_violation(&report, &at);
        assert_known_splits(kind);
        let webpki = &report.targets[0];
        assert_eq!(webpki.target, WEBPKI);
        assert_eq!(
            webpki.verify.skipped, report.cases,
            "webpki declares no verify"
        );
    }
}

#[test]
fn conforming_certificates_verify_against_the_recorded_issuer_key() {
    for kind in kinds() {
        let at = kind.config_name();
        let report = run(kind, "never", 40);
        assert_eq!(
            report.groups.len(),
            0,
            "{at}: {:?}",
            report.groups.keys().collect::<Vec<_>>()
        );
        for t in &report.targets[1..] {
            assert_eq!(t.parse.accept, report.cases, "{at} {}", t.target);
            assert_eq!(t.verify.accept, report.cases, "{at} {}", t.target);
        }
    }
}

/// A larger run for the record in `docs/design/findings.md`:
/// `cargo test -p certfuzz-rust --test differential -- --ignored --nocapture`.
#[test]
#[ignore = "a larger run; prints the summary"]
fn first_run_with_three_thousand_cases_per_key_kind() {
    for kind in kinds() {
        let report = run(kind, "random", 3000);
        let options = certfuzz_rust::Options {
            kind,
            cases: 3000,
            seed: 1,
            ..certfuzz_rust::Options::default()
        };
        println!("{}", certfuzz_rust::render(&options, &report, false));
        assert_known_splits(kind);
        assert_no_crash_or_violation(&report, &kind.config_name());
    }
}
