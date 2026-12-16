// SPDX-License-Identifier: Apache-2.0
//! The first real experiment: the parse and verify differential over the
//! three adapters, on generated RFC 5280 certificates with random
//! violations, must find the splits that review found by hand
//! (`docs/design/findings.md`) among the ones the generator can make.

use certfuzz::diff::{CaseResult, Finding, Kind, Observed, Report};
use certfuzz::engine::{Budget, TestCase};
use certfuzz::pki::{
    Case, KeyKind, KeyPool, catalog, deviations, has_critical_policy_extension, profile_from_config,
};
use certfuzz_adapter::{Op, Outcome, Verdict};
use certfuzz_run::{differential, x509_cert_reads};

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

/// The index of the catalog entry with the label `label`.
fn entry_index(label: &str) -> usize {
    catalog()
        .iter()
        .position(|entry| entry.label.id == label)
        .unwrap_or_else(|| panic!("{label} is not in the catalog"))
}

/// The `Violations::Entry` index of the encoding deviation `id`.
fn deviation_index(id: &str) -> usize {
    catalog().len()
        + deviations()
            .iter()
            .position(|d| d.id == id)
            .unwrap_or_else(|| panic!("{id} is not a deviation"))
}

/// A run of `cases` cases that all have the violation of the catalog entry
/// with the label `label`.
fn run_entry(kind: KeyKind, label: &str, cases: u64) -> Report {
    run(kind, &format!("entry={}", entry_index(label)), cases)
}

/// What a target said: a verdict, or something else (not asked, a crash),
/// or, for x509-cert on a case it cannot read ([`x509_cert_reads`]) and
/// webpki on one with a critical policy extension, a rejection that says
/// nothing about the deviation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Said {
    Accept,
    Reject,
    Other,
    Gap,
}

use Said::{Accept as A, Gap, Other as O, Reject as R};

/// Whether `got` is `want`, where a [`Gap`] stands for any verdict.
fn fits(got: [Said; 3], want: [Said; 3]) -> bool {
    got.iter().zip(want).all(|(&g, w)| g == Gap || g == w)
}

/// The most of a set of cases x509-cert, or webpki, may be unable to read:
/// one in five. The generator draws such a case at most one time in
/// twenty for x509-cert (on 5000 Ed25519 seeds, 2.6% have a
/// UniversalString and 2.7% a time before 1970, 5.3% either) and about
/// one time in twelve for webpki (8.7% of 2000 Ed25519 seeds have a
/// critical policy extension); a predicate that matches too much fails the
/// test instead of emptying it.
const MAX_GAPS: (usize, usize) = (1, 5);

fn assert_few_gaps(gaps: usize, cases: usize, at: &str) {
    assert!(
        gaps * MAX_GAPS.1 <= cases * MAX_GAPS.0,
        "{at}: a target cannot read {gaps} of {cases} cases"
    );
}

fn said(observed: &Observed) -> Said {
    match observed {
        Observed::Ran(Outcome::Returned(Verdict::Accept(_))) => A,
        Observed::Ran(Outcome::Returned(Verdict::Reject(_))) => R,
        _ => O,
    }
}

/// What the three targets said to the parse, in the order
/// webpki, x509-parser, x509-cert.
fn parse_of(result: &CaseResult) -> [Said; 3] {
    [0, 1, 2].map(|i| said(&result.targets[i].parse))
}

/// What the three targets said to the verification.
fn verify_of(result: &CaseResult) -> [Said; 3] {
    [0, 1, 2].map(|i| result.targets[i].verify.as_ref().map_or(O, said))
}

/// The cases of seeds `seeds` of `config`, with what the targets said.
fn generated(config: &str, seeds: std::ops::RangeInclusive<u64>) -> Vec<(Case, CaseResult)> {
    let profile = profile_from_config(config).expect("a profile");
    let pool = KeyPool::new(1);
    let made: Vec<Case> = seeds
        .filter_map(|seed| {
            profile
                .generate(&mut TestCase::random(seed, Budget::default()), &pool)
                .ok()
        })
        .collect();
    let results = differential()
        .expect("handshakes are valid")
        .run_cases(&pool, &made);
    made.into_iter().zip(results).collect()
}

/// `cases` cases of seeds 1.. of the profile with the violation `entry=N`,
/// with what the targets said.
fn forced(kind: KeyKind, entry: usize, cases: u64) -> Vec<(Case, CaseResult)> {
    let name = kind.config_name();
    let config = format!("rfc5280;subject={name};issuer={name};violations=entry={entry}");
    generated(&config, 1..=cases)
}

/// What the three targets said to every case that has `label` at a node whose
/// path satisfies `at`, as `(parse, verify)`, without repeats. On a case
/// x509-cert cannot read, or webpki given a critical policy extension, the
/// target must reject the parse, and it says [`Gap`].
fn said_at(
    cases: &[(Case, CaseResult)],
    label: &str,
    at: impl Fn(&[usize]) -> bool,
) -> Vec<([Said; 3], [Said; 3])> {
    let mut found = Vec::new();
    let (mut matched, mut gaps, mut webpki_gaps) = (0, 0, 0);
    for (case, result) in cases {
        if case.labels.iter().any(|(p, l)| l.id == label && at(&p.0)) {
            let (mut parse, mut verify) = (parse_of(result), verify_of(result));
            matched += 1;
            if !x509_cert_reads(&case.der) {
                gaps += 1;
                assert_eq!(parse[2], R, "{label}: x509-cert read a case it cannot");
                (parse[2], verify[2]) = (Gap, Gap);
            }
            if has_critical_policy_extension(&case.der) {
                webpki_gaps += 1;
                assert_eq!(parse[0], R, "{label}: webpki read a case it cannot");
                parse[0] = Gap;
            }
            if !found.contains(&(parse, verify)) {
                found.push((parse, verify));
            }
        }
    }
    assert_few_gaps(gaps, matched, label);
    assert_few_gaps(webpki_gaps, matched, label);
    found
}

/// The example of a split of `op` whose labels are exactly `labels` and whose
/// targets split as `accept` and `reject`.
fn split<'a>(
    report: &'a Report,
    op: Op,
    labels: &[&str],
    accept: &[&str],
    reject: &[&str],
) -> Option<&'a Finding> {
    report
        .divergences()
        .filter(|(key, _)| key.kind == Kind::Split(op) && key.labels == labels)
        .flat_map(|(_, group)| group.partitions.values())
        .map(|(_, finding)| finding)
        .find(|finding| class(finding, 0) == accept && class(finding, 1) == reject)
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
    let labels = ["pki.extension.duplicate"];
    let duplicate = split(&report, Op::Parse, &labels, &[CERT, PARSER], &[WEBPKI])
        .unwrap_or_else(|| panic!("{at}: no split for duplicate extensions"));
    assert_eq!(duplicate.replay.pool_seed, 1);
    assert!(duplicate.replay.profile.starts_with("rfc5280;"));

    // X10: the signature algorithm inside the TBS is not compared with the
    // outer one by x509-parser's verify; webpki compares at parse time and
    // the x509-cert adapter at verify.
    let report = run_entry(kind, "pki.algorithm.mismatch", 60);
    let labels = ["pki.algorithm.mismatch"];
    assert!(
        split(&report, Op::Parse, &labels, &[CERT, PARSER], &[WEBPKI]).is_some(),
        "{at}: no parse split for an algorithm mismatch"
    );
    assert!(
        split(&report, Op::Verify, &labels, &[PARSER], &[CERT]).is_some(),
        "{at}: no verify split for an algorithm mismatch"
    );

    // webpki accepts a fractional-seconds GeneralizedTime (validity is not
    // read at parse time). x509-parser reads at most three digits of the
    // fraction, as x509-cert reads none: with one to three digits it
    // accepts, with more it rejects.
    let report = run_entry(kind, "pki.time.fractional-seconds", 200);
    let labels = ["pki.time.fractional-seconds"];
    assert!(
        split(&report, Op::Parse, &labels, &[WEBPKI], &[CERT, PARSER]).is_some(),
        "{at}: no split for a long fraction"
    );
    assert!(
        split(&report, Op::Parse, &labels, &[WEBPKI, PARSER], &[CERT]).is_some(),
        "{at}: no split for a short fraction"
    );

    // C1: the notAfter of 2050 or later is a UTCTime whose YY reads as
    // 1950 to 1969, which x509-cert alone rejects.
    let report = run_entry(kind, "pki.time.utc-after-2049", 120);
    let labels = ["pki.time.utc-after-2049"];
    assert!(
        split(&report, Op::Parse, &labels, &[WEBPKI, PARSER], &[CERT]).is_some(),
        "{at}: no split for a UTCTime after 2049"
    );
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

/// The paths of the TBS fields of a v3 certificate, as the profile builds
/// it (path `[0, i]` is the i-th child of the TBSCertificate).
const ISSUER: [usize; 2] = [0, 3];
const SERIAL: [usize; 2] = [0, 1];
const SUBJECT: [usize; 2] = [0, 5];
const SPKI: [usize; 2] = [0, 6];
const EXTENSIONS: [usize; 2] = [0, 7];

fn is(path: &[usize], want: &[usize]) -> bool {
    path == want
}

/// X1 to X3 and X5 to X9: each from the deviation that makes it, at the node
/// where review found it, with what the three targets say.
fn assert_encoding_splits(kind: KeyKind) {
    let at = kind.config_name();
    let sequence = deviation_index("sequence.trailing-element");
    let trailing = forced(kind, sequence, 900);
    let label = "pki.sequence.trailing-element";
    // X1: octets after signatureValue inside the Certificate SEQUENCE.
    // webpki: TrailingData(SignedData); x509-parser ignores them.
    let said = said_at(&trailing, label, |p| p.is_empty());
    assert!(!said.is_empty(), "{at}: no X1 case");
    assert!(
        said.iter().all(|(parse, _)| fits(*parse, [R, A, R])),
        "{at} X1 {said:?}"
    );
    // X2: octets after the last element of a Name or an SPKI. x509-parser
    // and webpki ignore them, x509-cert rejects.
    for (what, field) in [("issuer", ISSUER), ("subject", SUBJECT), ("spki", SPKI)] {
        let said = said_at(&trailing, label, |p| is(p, &field));
        assert!(!said.is_empty(), "{at}: no X2 case at the {what}");
        assert!(
            said.iter().all(|(parse, _)| fits(*parse, [A, A, R])),
            "{at} X2 {what} {said:?}"
        );
    }
    // X2: after the last element of an Extension, webpki rejects.
    let said = said_at(&trailing, label, |p| p.len() == 4 && p[..2] == EXTENSIONS);
    assert!(!said.is_empty(), "{at}: no X2 case at an extension");
    assert!(
        said.iter().all(|(parse, _)| fits(*parse, [R, A, parse[2]])),
        "{at} X2 ext {said:?}"
    );

    // X3: the length of `[3]` is not what the contents are. x509-parser
    // takes the extensions whatever it says.
    let declared = forced(kind, deviation_index("length.declared"), 900);
    let said = said_at(&declared, "asn1.length.declared-mismatch", |p| {
        is(p, &EXTENSIONS)
    });
    assert!(!said.is_empty(), "{at}: no X3 case");
    assert!(
        said.iter().any(|(parse, _)| parse[1] == A),
        "{at} X3 {said:?}"
    );
    assert!(
        said.iter().all(|(parse, _)| fits(*parse, [R, parse[1], R])),
        "{at} X3 {said:?}"
    );

    // X5: an empty Extensions SEQUENCE is accepted by all three.
    let empty = forced(kind, deviation_index("extensions.empty"), 100);
    let said = said_at(&empty, "pki.extensions.empty", |_| true);
    assert!(!said.is_empty(), "{at}: no X5 case");
    assert!(
        said.iter().all(|(parse, _)| fits(*parse, [A, A, A])),
        "{at} X5 {said:?}"
    );

    // X6: a padded or empty serial INTEGER. webpki and x509-parser read it
    // as BER; x509-cert rejects.
    for (id, label) in [
        (
            "integer.redundant-leading-octet",
            "asn1.integer.redundant-leading-octet",
        ),
        ("integer.empty", "asn1.integer.empty"),
    ] {
        let cases = forced(kind, deviation_index(id), 600);
        let said = said_at(&cases, label, |p| is(p, &SERIAL));
        assert!(!said.is_empty(), "{at}: no X6 case for {id}");
        assert!(
            said.iter().all(|(parse, _)| fits(*parse, [A, A, R])),
            "{at} X6 {id} {said:?}"
        );
    }

    // X7: a high-tag-number SEQUENCE as a Name. x509-parser accepts it.
    let high = forced(kind, deviation_index("tag.high-form"), 900);
    for (what, field) in [("issuer", ISSUER), ("subject", SUBJECT)] {
        let said = said_at(&high, "asn1.tag.high-form-low-number", |p| is(p, &field));
        assert!(!said.is_empty(), "{at}: no X7 case at the {what}");
        assert!(
            said.iter().any(|(parse, _)| fits(*parse, [R, A, R])),
            "{at} X7 {what} {said:?}"
        );
    }

    // X8: a UTCTime without seconds or with an offset, and a short fraction:
    // x509-parser and webpki accept, x509-cert rejects.
    let times = forced(kind, deviation_index("time"), 900);
    let said = said_at(&times, "asn1.time.missing-seconds", |_| true);
    assert!(!said.is_empty(), "{at}: no X8 case");
    assert!(
        said.iter().all(|(parse, _)| fits(*parse, [A, A, R])),
        "{at} X8 {said:?}"
    );

    // X9: TRUE as `01`. x509-parser accepts it.
    let booleans = forced(kind, deviation_index("boolean.non-ff"), 900);
    let said = said_at(&booleans, "asn1.boolean.non-ff-true", |_| true);
    assert!(!said.is_empty(), "{at}: no X9 case");
    assert!(
        said.iter().all(|(parse, _)| fits(*parse, [R, A, R])),
        "{at} X9 {said:?}"
    );
}

#[test]
fn rediscovers_the_encoding_splits_at_the_nodes_where_review_found_them() {
    assert_encoding_splits(KeyKind::Ed25519);
    assert_encoding_splits(KeyKind::Ecdsa(certfuzz::pki::Curve::P256));
}

/// X11 to X13: the algorithm entries, whose verification x509-parser accepts
/// and the verify oracle of x509-cert refuses (webpki has no verify).
#[test]
fn rediscovers_the_algorithm_splits() {
    let cases = [
        (KeyKind::Rsa(2048), "pki.algorithm.pss-params-mismatch"),
        (
            KeyKind::Ecdsa(certfuzz::pki::Curve::P256),
            "pki.signature.ecdsa-hash-mismatch",
        ),
    ];
    for (kind, label) in cases {
        let report = run_entry(kind, label, 60);
        let labels: Vec<&str> = report
            .divergences()
            .filter(|(key, _)| key.kind == Kind::Split(Op::Verify))
            .flat_map(|(key, _)| key.labels.iter().copied())
            .collect();
        assert!(
            labels.contains(&label),
            "{}: {label} {labels:?}",
            kind.config_name()
        );
        let group = report
            .divergences()
            .find(|(key, _)| key.kind == Kind::Split(Op::Verify) && key.labels.contains(&label))
            .map(|(_, group)| group)
            .expect("a group");
        assert!(
            group
                .partitions
                .values()
                .any(|(_, f)| class(f, 0) == [PARSER] && class(f, 1) == [CERT]),
            "{}: {label}",
            kind.config_name()
        );
    }
    // X12: a key described by another algorithm; x509-parser verifies with
    // the key's bits, whatever the identifier says, except for an EC key
    // (described as RSA), which it refuses like the verify oracle does.
    for kind in kinds() {
        let report = run_entry(kind, "pki.spki.algorithm-key-mismatch", 60);
        let split = report
            .divergences()
            .find(|(key, _)| key.kind == Kind::Split(Op::Verify))
            .map(|(_, group)| group);
        let Some(group) = split else {
            assert!(matches!(kind, KeyKind::Ecdsa(_)), "{}", kind.config_name());
            continue;
        };
        assert!(
            group
                .partitions
                .values()
                .any(|(_, f)| class(f, 0) == [PARSER] && class(f, 1) == [CERT]),
            "{}",
            kind.config_name()
        );
    }
}

#[test]
fn conforming_certificates_verify_against_the_recorded_issuer_key() {
    for kind in kinds() {
        let at = kind.config_name();
        let config = format!("rfc5280;subject={at};issuer={at};violations=never");
        let cases = generated(&config, 1..=40);
        assert_eq!(cases.len(), 40, "{at}");
        let mut report = Report::new(&differential().expect("handshakes are valid").names());
        let (mut gaps, mut webpki_gaps) = (0, 0);
        for (case, result) in &cases {
            report.add(result);
            let (parse, verify) = (parse_of(result), verify_of(result));
            // webpki has no verify.
            assert_eq!((parse[1], verify[1]), (A, A), "{at}: {:?}", case.choices);
            if has_critical_policy_extension(&case.der) {
                webpki_gaps += 1;
                assert_eq!(parse[0], R, "{at}: {:?}", case.choices);
            } else {
                assert_eq!(parse[0], A, "{at}: {:?}", case.choices);
            }
            if x509_cert_reads(&case.der) {
                assert_eq!((parse[2], verify[2]), (A, A), "{at}: {:?}", case.choices);
            } else {
                gaps += 1;
                assert_eq!(parse[2], R, "{at}: {:?}", case.choices);
            }
        }
        assert_few_gaps(gaps, cases.len(), &at);
        assert_few_gaps(webpki_gaps, cases.len(), &at);
        // No field mismatch, and no split but x509-cert rejecting what it
        // cannot read: webpki's reject of a critical policy extension is
        // expected, not a split.
        for (key, group) in &report.groups {
            assert!(matches!(key.kind, Kind::Split(_)), "{at}: {key:?}");
            for (_, finding) in group.partitions.values() {
                let rejecting = class(finding, 1);
                assert!(rejecting == [CERT], "{at}: {key:?}");
            }
        }
    }
}

/// Every encoding deviation, each forced: no target crashes or breaks the
/// contract on any of them (a NULL only comes with RSA).
#[test]
fn no_encoding_deviation_crashes_a_target() {
    for deviation in deviations() {
        let kind = if deviation.id == "null.non-empty" {
            KeyKind::Rsa(2048)
        } else {
            KeyKind::Ed25519
        };
        let report = run(
            kind,
            &format!("entry={}", deviation_index(deviation.id)),
            60,
        );
        assert!(report.cases > 0, "{}", deviation.id);
        assert_no_crash_or_violation(&report, deviation.id);
    }
}

/// A larger run for the record in `docs/design/findings.md`:
/// `cargo test -p certfuzz-run --test differential -- --ignored --nocapture`.
#[test]
#[ignore = "a larger run; prints the summary"]
fn first_run_with_three_thousand_cases_per_key_kind() {
    for kind in kinds() {
        let report = run(kind, "random", 3000);
        let options = certfuzz_run::Options {
            kind,
            cases: 3000,
            seed: 1,
            ..certfuzz_run::Options::default()
        };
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
        assert_known_splits(kind);
        assert_no_crash_or_violation(&report, &kind.config_name());
    }
}
