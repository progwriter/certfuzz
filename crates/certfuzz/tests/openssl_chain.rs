// SPDX-License-Identifier: Apache-2.0
//! An independent check of the chain generator's reachability against the
//! `openssl verify` command (non-strict, `-partial_chain`, as the limbo
//! harness runs OpenSSL): where no certificate has an ambiguous issuer or
//! an AKI naming a decoy, OpenSSL finds a path exactly when the generator
//! expects one, and answers BetterTLS's explicit cases as BetterTLS
//! expects. For chains of Baseline Requirements certificates the depth
//! limit and the policy inputs are passed too.
//!
//! Ignored by default because it needs the `openssl` binary and spawns one
//! process per case: `cargo test --test openssl_chain -- --ignored`. It
//! writes its files under the system temporary directory (`TMPDIR`).
#![cfg(feature = "ed25519")]

use std::path::Path;
use std::process::Command;

use certfuzz::diff::TargetModel;
use certfuzz::engine::{Budget, TestCase};
use certfuzz::pki::{ChainProfile, KeyKind, KeyPool, PathCase, PeerName, Purpose, bettertls_cases};

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn pem(der: &[u8]) -> String {
    let mut text = String::new();
    for chunk in der.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, &b)| acc | (u32::from(b) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= chunk.len() {
                let digit = usize::try_from((n >> (18 - 6 * i)) & 63).expect("six bits");
                text.push(char::from(BASE64[digit]));
            } else {
                text.push('=');
            }
        }
    }
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in text.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).expect("ascii"));
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

fn write(path: &Path, case: &PathCase, indices: &[u32]) {
    let text: String = indices
        .iter()
        .map(|&at| pem(&case.certs[at as usize]))
        .collect();
    std::fs::write(path, text).expect("writes");
}

/// The dotted text of the OID with contents octets `octets`.
fn dotted(octets: &[u8]) -> String {
    let mut arcs = Vec::new();
    let mut value = 0u64;
    for &byte in octets {
        value = (value << 7) | u64::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            arcs.push(value);
            value = 0;
        }
    }
    let first = arcs.first().copied().expect("an OID");
    let (a, b) = if first < 80 {
        (first / 40, first % 40)
    } else {
        (2, first - 80)
    };
    let mut text = vec![a.to_string(), b.to_string()];
    text.extend(arcs.iter().skip(1).map(u64::to_string));
    text.join(".")
}

/// Whether `openssl verify` accepts the leaf of `case` in its context. The
/// depth limit is `-verify_depth` (the intermediates it allows) and the
/// policy inputs are `-policy_check` with `-policy`, `-explicit_policy`,
/// `-inhibit_any` and `-inhibit_map`. An empty user-initial-policy-set is
/// any-policy, as the contract says, which is `-policy` anyPolicy: OpenSSL
/// reads no policy as no acceptable policy and fails an explicit one.
fn openssl_accepts(case: &PathCase, dir: &Path) -> bool {
    openssl_verify(case, dir).status.success()
}

/// What `openssl verify` says of the leaf of `case` ([`openssl_accepts`]).
fn openssl_verify(case: &PathCase, dir: &Path) -> std::process::Output {
    let context = &case.context;
    let (leaf, untrusted, anchors) = (
        dir.join("leaf.pem"),
        dir.join("untrusted.pem"),
        dir.join("anchors.pem"),
    );
    write(&leaf, case, &[case.leaf]);
    write(&untrusted, case, &case.intermediates);
    write(&anchors, case, &case.anchors);
    let mut command = Command::new("openssl");
    command
        .arg("verify")
        .args(["-no-CApath", "-no-CAstore", "-partial_chain"])
        .arg("-CAfile")
        .arg(&anchors)
        .args(["-attime", &context.time.to_string()]);
    if !case.intermediates.is_empty() {
        command.arg("-untrusted").arg(&untrusted);
    }
    match context.purpose {
        Some(Purpose::ServerAuth) => command.args(["-purpose", "sslserver"]),
        Some(Purpose::ClientAuth) => command.args(["-purpose", "sslclient"]),
        Some(Purpose::Any) => command.args(["-purpose", "any"]),
        None => &mut command,
    };
    if let Some(depth) = context.max_depth {
        command.args(["-verify_depth", &depth.to_string()]);
    }
    if let Some(policy) = &context.policy {
        command.arg("-policy_check");
        for oid in &policy.initial {
            command.args(["-policy", &dotted(oid)]);
        }
        if policy.initial.is_empty() {
            command.args(["-policy", "2.5.29.32.0"]);
        }
        for (set, flag) in [
            (policy.explicit, "-explicit_policy"),
            (policy.inhibit_any, "-inhibit_any"),
            (policy.inhibit_map, "-inhibit_map"),
        ] {
            if set {
                command.arg(flag);
            }
        }
    }
    match &context.peer_name {
        Some(PeerName::Dns(name)) => {
            command.args([
                "-verify_hostname",
                std::str::from_utf8(name).expect("ascii"),
            ]);
        }
        Some(PeerName::Ip(ip)) if ip.len() == 16 => {
            let groups: Vec<String> = ip
                .chunks(2)
                .map(|pair| format!("{:x}", u16::from_be_bytes([pair[0], pair[1]])))
                .collect();
            command.args(["-verify_ip", &groups.join(":")]);
        }
        Some(PeerName::Ip(ip)) => {
            let text: Vec<String> = ip.iter().map(u8::to_string).collect();
            command.args(["-verify_ip", &text.join(".")]);
        }
        Some(PeerName::Email(mailbox)) => {
            command.args([
                "-verify_email",
                std::str::from_utf8(mailbox).expect("ascii"),
            ]);
        }
        None => {}
    }
    command.arg(&leaf).output().expect("runs openssl")
}

fn labelled(case: &PathCase, id: &str) -> bool {
    case.labels.iter().flatten().any(|l| l.id == id)
}

/// Whether the issuer of a step may be one the generator does not take: an
/// issuer step with more than one candidate by name (OpenSSL takes the
/// first time-valid, AKID-matching one, trust store first, where the
/// generator backtracks), or an AKI that names a decoy (OpenSSL matches
/// issuers by AKID and takes the decoy). Counted only.
fn greedy(case: &PathCase) -> bool {
    labelled(case, "pki.chain.ambiguous-issuer") || labelled(case, "pki.chain.aki-names-decoy")
}

/// Whether the path model of the differential (`diff::path_model`, checked
/// against the libraries by the c_path tests) names a deviation of OpenSSL
/// from the generator in the case: a leaf that is an anchor, which it builds
/// above (`LeafIsAnchor`), and a self-issued certificate without an AKI or a
/// subjectKeyIdentifier, which it takes for self-signed
/// (`SelfSignedByNames`). The model's answer is asserted.
fn named_by_the_model(case: &PathCase) -> bool {
    let graph = &case.graph;
    graph.is_anchor(graph.leaf)
        || graph.edges.iter().any(|e| {
            e.parts.tbs.subject == e.parts.tbs.issuer
                && e.issuer != e.subject
                && (e.aki == certfuzz::pki::AkiMode::Absent || !e.has_subject_key_identifier())
        })
}

/// Whether a defect sits on the certificate of an anchor, which `openssl
/// verify` checks without X509_STRICT where the shim of adapters/c, which
/// the model describes, checks with it (a CA without basicConstraints but
/// with keyUsage is tolerated by `check_ca` unless strict): counted only.
fn anchor_defect(case: &PathCase) -> bool {
    case.graph
        .anchors
        .iter()
        .any(|a| !case.graph.edges[a.edge()].defects.is_empty())
}

/// Whether the case is one that the generator's answer is not held to.
fn ambiguous(case: &PathCase) -> bool {
    greedy(case) || named_by_the_model(case) || anchor_defect(case)
}

/// The path model of the `openssl verify` command: non-strict, with
/// `-partial_chain`, and the features the shims of adapters/c declare.
fn model() -> TargetModel {
    use certfuzz_adapter::{Capabilities, Feature, Handshake, Op};
    let mut capabilities = Capabilities::default();
    capabilities.ops.insert(Op::Path);
    capabilities.features.extend([
        Feature::KeyUsageCheck,
        Feature::ChecksAnchorValidity,
        Feature::ChecksAnchorBasicConstraints,
        Feature::AnchorOfferedAsIntermediate,
        Feature::CaCertAsAnchor,
        Feature::ReportsChain,
        Feature::AkidIssuerMatching,
        Feature::NameConstraintsDns,
        Feature::NameConstraintsEmail,
        Feature::NameConstraintsDn,
        Feature::NameConstraintsUri,
        Feature::NameConstraintsIp,
    ]);
    TargetModel::of(&Handshake {
        contract_version: certfuzz_adapter::CONTRACT_VERSION,
        name: "openssl".to_owned(),
        version: "3.5".to_owned(),
        build: "PARTIAL_CHAIN".to_owned(),
        capabilities,
    })
}

/// Asserts the model's answer for `case` where it has one; whether it had.
fn holds_the_model(case: &PathCase, accepted: bool, seed: u64) -> bool {
    let Some(predicted) = model().predicts_accept(case) else {
        return false;
    };
    assert_eq!(predicted, accepted, "seed {seed}: the model, for {case:?}");
    true
}

#[test]
#[ignore = "runs the openssl command once per case"]
fn openssl_finds_a_path_where_the_generator_expects_one() {
    let dir = std::env::temp_dir().join(format!("certfuzz-openssl-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("creates the directory");
    let pool = KeyPool::new(41);
    let profile = ChainProfile::new(vec![
        KeyKind::Ed25519,
        #[cfg(feature = "ec")]
        KeyKind::Ecdsa(certfuzz::pki::Curve::P256),
    ])
    .expect("kinds")
    .with_defects_max(2)
    .with_extras_max(2);
    let (mut agreed, mut unreachable, mut modelled) = (0, 0, 0);
    let (mut ambiguous_cases, mut ambiguous_agreed) = (0, 0);
    let mut differ = std::collections::BTreeMap::new();
    for seed in 0..1_000 {
        let mut case = profile
            .generate(&mut TestCase::random(seed, Budget::default()), &pool)
            .expect("generates");
        // Without the inputs the command line does not map, and with the
        // answer for the context that is left.
        case.context.max_depth = None;
        case.context.policy = None;
        let reachable = case.graph.reachable(&case.context).is_ok();
        let accepted = openssl_accepts(&case, &dir);
        if ambiguous(&case) {
            if !greedy(&case) && !anchor_defect(&case) {
                modelled += usize::from(holds_the_model(&case, accepted, seed));
            }
            // Greedy and backtracking builders may differ: counted only.
            ambiguous_cases += 1;
            ambiguous_agreed += usize::from(accepted == reachable);
            if accepted != reachable {
                let mut kinds: Vec<&str> = case.graph.extras.iter().map(|e| e.label().id).collect();
                kinds.sort_unstable();
                *differ
                    .entry(format!("{kinds:?} expected reachable: {reachable}"))
                    .or_insert(0) += 1;
            }
            continue;
        }
        match reachable {
            true => {
                assert!(accepted, "seed {seed}: openssl rejects {case:?}");
                agreed += 1;
            }
            false => {
                assert!(!accepted, "seed {seed}: openssl accepts {case:?}");
                unreachable += 1;
            }
        }
    }
    // A rollover without a subjectKeyIdentifier or an authorityKeyIdentifier
    // comes of a violation: the same checks over chains with one.
    let violated = profile.clone().with_violations_max(3);
    for seed in 0..6_000 {
        let Ok(mut case) = violated.generate(&mut TestCase::random(seed, Budget::default()), &pool)
        else {
            continue;
        };
        if case
            .graph
            .edges
            .iter()
            .map(|e| e.violations.len())
            .sum::<usize>()
            > 1
            || !named_by_the_model(&case)
            || case.graph.is_anchor(case.graph.leaf)
            || greedy(&case)
            || anchor_defect(&case)
        {
            continue;
        }
        case.context.max_depth = None;
        case.context.policy = None;
        let accepted = openssl_accepts(&case, &dir);
        modelled += usize::from(holds_the_model(&case, accepted, seed));
    }
    // BetterTLS's explicit cases: as BetterTLS expects, but where an issuer
    // is ambiguous (TWO_ROOTS, FIGURE_SEVEN), which is counted only.
    let mut fixtures_differ = Vec::new();
    for (case, reason, built) in bettertls_cases(&pool, KeyKind::Ed25519).expect("builds") {
        let accepted = openssl_accepts(&built, &dir);
        if ambiguous(&built) {
            if accepted == case.expect_failure {
                fixtures_differ.push(format!(
                    "{} src={} {:?} {reason:?}",
                    case.graph.name(),
                    case.src,
                    case.invalid
                ));
            }
            continue;
        }
        assert_eq!(accepted, !case.expect_failure, "{case:?} {reason:?}");
    }
    std::fs::remove_dir_all(&dir).expect("removes the directory");
    eprintln!(
        "reachable and accepted: {agreed}; unreachable and rejected: \
         {unreachable}; ambiguous issuer or AKI naming a decoy, same answer: \
         {ambiguous_agreed} of {ambiguous_cases}, of which {modelled} held to the \
         path model; differing: {differ:#?}; \
         BetterTLS cases otherwise answered: {fixtures_differ:#?}"
    );
    assert!(agreed > 100, "{agreed}");
    assert!(unreachable > 100, "{unreachable}");
}

#[cfg(all(feature = "ec", feature = "rsa"))]
#[test]
#[ignore = "runs the openssl command once per case"]
fn openssl_finds_a_path_through_br_chains_where_the_generator_expects_one() {
    use certfuzz::pki::Curve;
    let dir = std::env::temp_dir().join(format!("certfuzz-openssl-br-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("creates the directory");
    let pool = KeyPool::new(43);
    let profile = ChainProfile::br(vec![
        KeyKind::Ecdsa(Curve::P256),
        KeyKind::Rsa(2048),
        KeyKind::Ecdsa(Curve::P384),
    ])
    .expect("kinds")
    .with_defects_max(2)
    .with_extras_max(2);
    let (mut agreed, mut unreachable_agreed, mut unreachable) = (0, 0, 0);
    let (mut ambiguous_cases, mut ambiguous_agreed) = (0, 0);
    let (mut explicit, mut explicit_agreed) = (0, 0);
    let mut differ = std::collections::BTreeMap::new();
    for seed in 0..1_000 {
        let case = profile
            .generate(&mut TestCase::random(seed, Budget::default()), &pool)
            .expect("generates");
        let reachable = case.graph.reachable(&case.context).is_ok();
        let accepted = openssl_accepts(&case, &dir);
        if case.context.policy.as_ref().is_some_and(|p| p.explicit) {
            explicit += 1;
            explicit_agreed += usize::from(accepted == reachable);
        }
        let is_ambiguous = ambiguous(&case);
        if is_ambiguous && !greedy(&case) && !anchor_defect(&case) {
            holds_the_model(&case, accepted, seed);
        }
        if accepted != reachable {
            *differ
                .entry(format!(
                    "ambiguous: {is_ambiguous}, expected reachable: {reachable}"
                ))
                .or_insert(0) += 1;
        }
        if is_ambiguous {
            // Greedy and backtracking builders may differ: counted only.
            ambiguous_cases += 1;
            ambiguous_agreed += usize::from(accepted == reachable);
            continue;
        }
        match reachable {
            true => {
                let out = openssl_verify(&case, &dir);
                assert!(
                    out.status.success(),
                    "seed {seed}: openssl rejects: {}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                agreed += 1;
            }
            false => {
                unreachable += 1;
                unreachable_agreed += usize::from(!accepted);
            }
        }
    }
    std::fs::remove_dir_all(&dir).expect("removes the directory");
    eprintln!(
        "reachable and accepted: {agreed}; unreachable and rejected: \
         {unreachable_agreed} of {unreachable}; ambiguous issuer, same answer: \
         {ambiguous_agreed} of {ambiguous_cases}; explicit policy, same answer: \
         {explicit_agreed} of {explicit}; differing: {differ:#?}"
    );
    assert!(agreed > 100, "{agreed}");
}

/// A certificate violation that breaks a rule of path validation (a CA
/// certificate whose keyUsage is empty, so without keyCertSign; a signature
/// left stale) makes the generator expect no path, and OpenSSL finds none;
/// the same chains with the violation dropped verify.
#[test]
#[ignore = "runs the openssl command once per case"]
fn openssl_rejects_a_chain_whose_violation_breaks_path_validation() {
    use certfuzz::pki::{CertViolation, Expectation, catalog};
    let dir = std::env::temp_dir().join(format!("certfuzz-openssl-cv-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("creates the directory");
    let pool = KeyPool::new(41);
    let base = ChainProfile::new(vec![KeyKind::Ed25519])
        .expect("kinds")
        .with_defects_max(0)
        .with_extras_max(0);
    let profile = base.clone().with_violations_max(1);
    let entry = |id: &str| {
        CertViolation::Entry(
            catalog()
                .iter()
                .position(|e| e.label.id == id)
                .expect("an entry"),
        )
    };
    let enforced = [entry("pki.key-usage.empty"), entry("pki.signature.stale")];
    let mut checked = [0; 2];
    for seed in 0..3_000 {
        let Ok(mut case) = profile.generate(&mut TestCase::random(seed, Budget::default()), &pool)
        else {
            continue;
        };
        let violations: Vec<(usize, CertViolation)> = case
            .graph
            .edges
            .iter()
            .enumerate()
            .flat_map(|(at, e)| e.violations.iter().map(move |&v| (at, v)))
            .collect();
        let [(edge, violation)] = violations[..] else {
            continue;
        };
        let Some(kind) = enforced.iter().position(|&v| v == violation) else {
            continue;
        };
        // Signing an empty keyUsage on the leaf breaks no rule of section 6.
        if kind == 0 && edge == case.graph.leaf {
            continue;
        }
        case.context.max_depth = None;
        case.context.policy = None;
        let mut tc = TestCase::replay(
            case.choices.clone(),
            certfuzz::engine::Tail::Simplest,
            Budget::default(),
        );
        let mut without = base.generate(&mut tc, &pool).expect("replays");
        without.context = case.context.clone();
        if without.graph.reachable(&without.context).is_err() {
            continue;
        }
        assert!(
            matches!(case.expected, Expectation::Unreachable(_))
                || case.graph.reachable(&case.context).is_err(),
            "seed {seed}"
        );
        let out = openssl_verify(&case, &dir);
        assert!(
            !out.status.success(),
            "seed {seed}: openssl accepts {violation:?} on edge {edge}"
        );
        assert!(openssl_accepts(&without, &dir), "seed {seed}: without it");
        checked[kind] += 1;
    }
    std::fs::remove_dir_all(&dir).expect("removes the directory");
    eprintln!("checked (keyUsage empty, stale signature): {checked:?}");
    assert!(checked.iter().all(|&n| n >= 10), "{checked:?}");
}
