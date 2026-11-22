// SPDX-License-Identifier: Apache-2.0
//! An independent check of the chain generator's reachability against the
//! `openssl verify` command (non-strict, `-partial_chain`, as the limbo
//! harness runs OpenSSL): where no certificate has an ambiguous issuer or
//! an AKI naming a decoy, OpenSSL finds a path exactly when the generator
//! expects one, and answers BetterTLS's explicit cases as BetterTLS
//! expects.
//!
//! Ignored by default because it needs the `openssl` binary and spawns one
//! process per case: `cargo test --test openssl_chain -- --ignored`. It
//! writes its files under the system temporary directory (`TMPDIR`).
#![cfg(feature = "ed25519")]

use std::path::Path;
use std::process::Command;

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

/// Whether `openssl verify` accepts the leaf of `case` in its context,
/// which must ask for no depth limit and no policy (the command line does
/// not map them as the contract does).
fn openssl_accepts(case: &PathCase, dir: &Path) -> bool {
    let context = &case.context;
    assert!(context.max_depth.is_none() && context.policy.is_none());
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
    match &context.peer_name {
        Some(PeerName::Dns(name)) => {
            command.args([
                "-verify_hostname",
                std::str::from_utf8(name).expect("ascii"),
            ]);
        }
        Some(PeerName::Ip(ip)) => {
            let text: Vec<String> = ip.iter().map(u8::to_string).collect();
            command.args(["-verify_ip", &text.join(".")]);
        }
        None => {}
    }
    let out = command.arg(&leaf).output().expect("runs openssl");
    out.status.success()
}

fn labelled(case: &PathCase, id: &str) -> bool {
    case.labels.iter().flatten().any(|l| l.id == id)
}

/// Whether OpenSSL and the generator may differ by design: an issuer step
/// with more than one candidate by name (OpenSSL takes the first
/// time-valid, AKID-matching one, trust store first, where the generator
/// backtracks), or an AKI that names a decoy (OpenSSL matches issuers by
/// AKID and takes the decoy).
fn ambiguous(case: &PathCase) -> bool {
    labelled(case, "pki.chain.ambiguous-issuer") || labelled(case, "pki.chain.aki-names-decoy")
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
    let (mut agreed, mut unreachable) = (0, 0);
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
         {ambiguous_agreed} of {ambiguous_cases}; differing: {differ:#?}; \
         BetterTLS cases otherwise answered: {fixtures_differ:#?}"
    );
    assert!(agreed > 100, "{agreed}");
    assert!(unreachable > 100, "{unreachable}");
}
