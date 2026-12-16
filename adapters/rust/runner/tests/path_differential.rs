// SPDX-License-Identifier: Apache-2.0
//! The path differential over the targets that declare the path operation:
//! rustls-webpki in process, the workers of every pinned AWS-LC version,
//! OpenSSL and BoringSSL, and the JVM workers of bc-fips and bcprov (each
//! skipped, with a note, when its worker is not built).
//!
//! Every divergence of a generated chain or a BetterTLS case must be
//! explained (`diff::path_model`), but for the known findings of
//! [`ALLOWLIST`], and each target's model must predict its verdict on
//! every case it was sent, not only on the divergences, and give the
//! reason of each of its rejects.

use std::collections::BTreeMap;

use certfuzz::diff::{
    Differential, Driver, Explanation, Observed, PathKind, PathReport, TargetModel,
};
use certfuzz::engine::{Budget, TestCase};
use certfuzz::pki::{ChainProfile, Expectation, KeyKind, KeyPool, PathCase, bettertls_cases};
use certfuzz_adapter::{Outcome, Verdict};
use certfuzz_run::{
    Options, Stats, Unreproduced, differential_for, explanation_text, export_path, plan, run_path,
};

const POOL_SEED: u64 = 41;
/// The chains of each profile; `CERTFUZZ_PATH_CASES` sets another number.
fn cases() -> u64 {
    std::env::var("CERTFUZZ_PATH_CASES")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(300)
}

/// Unexplained divergences that are known findings, by the labels of the
/// case and the target, with the finding that explains them: none so far.
const ALLOWLIST: &[(&str, &str, &str)] = &[];

fn options() -> Options {
    Options {
        targets: vec!["all".to_owned()],
        ..Options::default()
    }
}

/// The targets with path validation, each with a model of its own. The
/// `+received-tbs` siblings of the JVM targets verify only.
const PATH_TARGETS: [&str; 8] = [
    "rustls-webpki",
    "aws-lc",
    "aws-lc-5.12",
    "aws-lc-fips-3.6",
    "openssl",
    "boringssl",
    "bc-fips",
    "bcprov",
];

/// The differential over every target with path validation; the C
/// libraries and JVM flavours whose worker is not built are left out with
/// a note.
fn differential() -> Differential<Box<dyn Driver>> {
    let options = options();
    let plan = plan(&options).expect("a plan");
    for note in &plan.skipped {
        eprintln!("skipped: {note}");
    }
    let mut differential = differential_for(&options, &Unreproduced::default(), &Stats::default())
        .expect("the targets start");
    differential.retain(|h| h.capabilities.ops.contains(&certfuzz_adapter::Op::Path));
    // Every target that is built is one of these and has a model; the
    // C libraries and JVM flavours are there unless their worker is not
    // built.
    let names = differential.names();
    let want: Vec<&str> = PATH_TARGETS
        .iter()
        .copied()
        .filter(|&t| {
            t == "rustls-webpki"
                || plan.c.iter().any(|(lib, _)| lib == t)
                || plan.java.iter().any(|(target, _)| target == t)
        })
        .collect();
    assert_eq!(names, want);
    for handshake in differential.handshakes() {
        assert!(
            TargetModel::of(&handshake).is_modelled(),
            "{}",
            handshake.name
        );
    }
    differential
}

/// What a run found besides the report: per target how many verdicts its
/// model predicted and how many it could not tell, and the verdicts it
/// predicted wrong.
#[derive(Default)]
struct Model {
    predicted: BTreeMap<String, (u64, u64)>,
    wrong: Vec<String>,
    /// Verdicts the models of the libraries that build above a leaf that
    /// is an anchor leave undetermined by design (`LeafIsAnchor`).
    leaf_anchor: u64,
}

fn run(
    differential: &mut Differential<Box<dyn Driver>>,
    cases: &[PathCase],
) -> (PathReport, Model) {
    let models: Vec<(String, TargetModel)> = differential
        .handshakes()
        .iter()
        .map(|h| (h.name.clone(), TargetModel::of(h)))
        .collect();
    let mut report = PathReport::new(&differential.names());
    let mut model = Model::default();
    for (case, result) in cases.iter().zip(differential.run_path_cases(cases)) {
        report.add(&result);
        // Which certificates with a violation a library reads and takes is
        // what its model does not know. Where it predicts a verdict, a
        // different one must be the violation's: a divergence from the
        // expectation the classifier explains; an expected accept that the
        // model gives once the violated certificates (but the leaf) are left
        // out of the pool, as a library that refused them builds; or an
        // expected reject that the classifier does not count as a model
        // mismatch.
        let violated: Vec<u32> = (0..case.graph.edges.len())
            .filter(|&e| e != case.graph.leaf && !case.graph.edges[e].violations.is_empty())
            .filter_map(|e| case.graph.pool.iter().position(|&p| p == e))
            .map(|at| u32::try_from(at).expect("fits"))
            .collect();
        let has_violations = case.graph.edges.iter().any(|e| !e.violations.is_empty());
        let leaf_anchor = case.graph.is_anchor(case.graph.leaf);
        let mut without = case.clone();
        without.intermediates.retain(|at| !violated.contains(at));
        without.anchors.retain(|at| !violated.contains(at));
        for (target, (name, target_model)) in result.targets.iter().zip(&models) {
            let accepted = match &target.observed {
                Observed::Ran(Outcome::Returned(Verdict::Accept(_))) => true,
                Observed::Ran(Outcome::Returned(Verdict::Reject(_))) => false,
                _ => continue,
            };
            let entry = model.predicted.entry(name.clone()).or_default();
            let violation_explains = || {
                let of_target = |kind: PathKind| {
                    result.findings.iter().filter(move |f| {
                        f.kind == kind && f.targets.iter().any(|t| &t.target == name)
                    })
                };
                match (matches!(case.expected, Expectation::Reachable(_)), accepted) {
                    (true, true) => {
                        !violated.is_empty() && target_model.predicts_accept(&without) == Some(true)
                    }
                    (false, false) => of_target(PathKind::ModelMismatch).next().is_none(),
                    _ => of_target(PathKind::VsExpectation).any(|f| {
                        f.targets.iter().any(|t| {
                            &t.target == name
                                && t.explanation
                                    .as_ref()
                                    .is_some_and(|e| *e != Explanation::Unexplained)
                        })
                    }),
                }
            };
            match target_model.predicts_accept(case) {
                Some(predicted) if predicted == accepted => entry.0 += 1,
                Some(_) if has_violations && violation_explains() => {}
                None if has_violations => {}
                None if leaf_anchor => model.leaf_anchor += 1,
                Some(_) => model.wrong.push(format!(
                    "{name}: {} choices {:?}: {}",
                    case.profile,
                    case.choices.len(),
                    target.observed.describe()
                )),
                None => entry.1 += 1,
            }
        }
    }
    (report, model)
}

/// The findings by kind and explanation, per target.
fn classes(report: &PathReport) -> BTreeMap<(String, String), u64> {
    let mut out = BTreeMap::new();
    for (key, group) in report.divergences() {
        if key.kind == PathKind::Split {
            continue;
        }
        for (count, example) in group.partitions.values() {
            for target in &example.targets {
                let name = format!("{:?} [{}]", key.kind, explanation_text(&key.explanation));
                *out.entry((target.target.clone(), name)).or_insert(0) += count;
            }
        }
    }
    out
}

fn allowed(labels: &[&str], target: &str) -> bool {
    ALLOWLIST
        .iter()
        .any(|(l, t, _)| *t == target && labels.join(",") == *l)
}

fn check(name: &str, report: &PathReport, model: &Model) {
    eprintln!("{name}: {} cases", report.cases);
    for t in &report.targets {
        eprintln!(
            "  {:<28} accept {} reject {} gated {}",
            t.target, t.path.accept, t.path.reject, t.path.skipped
        );
    }
    for ((target, class), n) in classes(report) {
        eprintln!("  {n:5} {target}: {class}");
    }
    for (target, (predicted, unknown)) in &model.predicted {
        eprintln!("  model {target}: {predicted} predicted, {unknown} not told");
        // Over 1000 deep chains AWS-LC and BoringSSL each had one case
        // their model could not tell (two matching anchors).
        assert!(
            *unknown <= (predicted + unknown) / 100 + 1,
            "{name}: {target}: {unknown} of {} not told",
            predicted + unknown
        );
    }
    if name.starts_with("chain") {
        assert!(model.leaf_anchor > 0, "{name}: no leaf anchor");
    }
    assert_eq!(report.crashes().count(), 0, "{name}: crashes");
    assert_eq!(
        report.model_mismatches().count(),
        0,
        "{name}: model mismatches"
    );
    assert_eq!(report.violations().count(), 0, "{name}: violations");
    let unexplained: Vec<String> = report
        .unexplained()
        .flat_map(|(key, group)| {
            group.partitions.values().filter_map(move |(_, example)| {
                let targets: Vec<&str> =
                    example.targets.iter().map(|t| t.target.as_str()).collect();
                (!targets.iter().all(|t| allowed(&key.labels, t))).then(|| {
                    format!(
                        "{:?} {:?} {} {:?}: {:?}",
                        key.kind,
                        key.labels,
                        example.replay.profile,
                        example.replay.choices,
                        example
                            .targets
                            .iter()
                            .map(|t| (t.target.as_str(), t.observed.describe()))
                            .collect::<Vec<_>>()
                    )
                })
            })
        })
        .collect();
    let flagged: u64 = report.flagged().map(|(_, g)| g.count).sum();
    eprintln!("  {flagged} flagged findings (feature-only or model undetermined)");
    assert!(unexplained.is_empty(), "{name}: {unexplained:#?}");
    assert!(model.wrong.is_empty(), "{name}: {:#?}", model.wrong);
}

/// The cases of the seeds below `cases`; with violations a few are
/// rejected (an encoding deviation that leaves no label).
fn generated(config: &str, cases: u64) -> Vec<PathCase> {
    let profile = ChainProfile::from_config(config).expect("a profile");
    let pool = KeyPool::new(POOL_SEED);
    let generated: Vec<PathCase> = (0..cases)
        .filter_map(|seed| {
            profile
                .generate(&mut TestCase::random(seed, Budget::default()), &pool)
                .ok()
        })
        .collect();
    let made = u64::try_from(generated.len()).expect("fits");
    assert!(made >= cases - cases / 100, "{config}");
    generated
}

/// A few hundred chains of each chain profile through every target that
/// declares the path operation: no unexplained divergence, no crash, no
/// violation, and every verdict the models predict is the target's.
#[test]
fn generated_chains_have_no_unexplained_divergence() {
    let mut differential = differential();
    for config in [
        "chain;depth-max=4;defects-max=2;extras-max=2;kinds=ed25519,ecdsa-p256",
        "chain;depth-max=8;defects-max=3;extras-max=4;kinds=ed25519,ecdsa-p384,rsa-2048,ml-dsa-65",
        "chain;profile=br;depth-max=4;defects-max=2;extras-max=2;kinds=ecdsa-p256,rsa-2048,ecdsa-p384",
    ] {
        let cases = generated(config, cases());
        let (report, model) = run(&mut differential, &cases);
        check(config, &report, &model);
        assert!(report.targets.iter().any(|t| t.path.accept > 0), "{config}");
    }
}

/// Chains whose certificates carry single-certificate violations: no
/// unexplained divergence, no crash, no model mismatch, and the models
/// predict every verdict on the cases without one.
#[test]
fn chains_with_certificate_violations_have_no_unexplained_divergence() {
    let mut differential = differential();
    let config =
        "chain;depth-max=4;defects-max=2;extras-max=2;kinds=ed25519,ecdsa-p256;violations-max=2";
    let cases = generated(config, cases());
    let (report, model) = run(&mut differential, &cases);
    check(config, &report, &model);
    assert!(report.flagged().count() > 0, "{config}");
}

/// The BetterTLS explicit cases: the same, with webpki answering each as
/// BetterTLS expects.
#[test]
fn the_bettertls_cases_have_no_unexplained_divergence() {
    let mut differential = differential();
    let pool = KeyPool::new(POOL_SEED);
    let cases: Vec<PathCase> = bettertls_cases(&pool, KeyKind::Ed25519)
        .expect("builds")
        .into_iter()
        .map(|(_, _, case)| case)
        .collect();
    let (report, model) = run(&mut differential, &cases);
    check("bettertls", &report, &model);
    let against_webpki = report
        .divergences()
        .filter(|(k, _)| k.kind == PathKind::VsExpectation)
        .flat_map(|(_, g)| g.partitions.keys())
        .filter(|p| p.iter().any(|(t, _)| t == "rustls-webpki"))
        .count();
    assert_eq!(against_webpki, 0);
}

/// An exported example of a chain run and of a fixture run replays to the
/// same case and the same finding.
#[test]
fn exported_examples_replay_to_the_same_finding() {
    for profile in [
        "chain;depth-max=4;defects-max=2;extras-max=2;kinds=ed25519".to_owned(),
        "bettertls".to_owned(),
    ] {
        // The webpki adapter answers every BetterTLS case as expected, so
        // the fixtures need the C libraries for a finding to export.
        let targets = if profile == "bettertls" {
            "all"
        } else {
            "rust"
        };
        let options = Options {
            profile: profile.clone(),
            cases: 200,
            seed: POOL_SEED,
            targets: vec![targets.to_owned()],
            ..Options::default()
        };
        if plan(&options).expect("a plan").c.is_empty() && targets == "all" {
            eprintln!("skipped: {profile}: no C worker is built");
            continue;
        }
        let dir = std::env::temp_dir().join(format!(
            "certfuzz-path-export-{}-{}",
            std::process::id(),
            profile.len()
        ));
        let (_, report) =
            run_path(&options, &Unreproduced::default(), &Stats::default()).expect("runs");
        let written = export_path(&dir, &report).expect("writes");
        assert!(written > 0, "{profile}: a finding to export");
        let (key, group) = report.groups.iter().next().expect("a group");
        let example = &group.partitions.values().next().expect("an example").1;
        for (at, der) in example.replay.certs.iter().enumerate() {
            assert_eq!(
                &std::fs::read(dir.join(format!("000.{at}.der"))).expect("a DER"),
                der
            );
        }
        let sidecar = std::fs::read_to_string(dir.join("000.case.txt")).expect("the sidecar");
        assert!(
            sidecar.contains(&format!("leaf={}\n", example.replay.leaf)),
            "{sidecar}"
        );
        assert!(sidecar.contains("expected="), "{sidecar}");
        let replayed = Options {
            replay: Some(dir.join("000.replay")),
            ..options
        };
        let (_, again) =
            run_path(&replayed, &Unreproduced::default(), &Stats::default()).expect("replays");
        assert_eq!(again.cases, 1);
        let same = again.groups.get(key).expect("the same finding again");
        let replayed_example = &same.partitions.values().next().expect("an example").1;
        assert_eq!(
            replayed_example.replay.certs, example.replay.certs,
            "{profile}"
        );
        assert_eq!(replayed_example.replay.profile, example.replay.profile);
        std::fs::remove_dir_all(&dir).expect("cleans up");
    }
}

/// The binary runs a chain profile and prints the path report and, with
/// `--stats`, the per-target counts.
#[test]
fn the_runner_runs_a_chain_profile() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_certfuzz-run"))
        .args([
            "run",
            "--profile",
            "chain",
            "--cases",
            "30",
            "--seed",
            "3",
            "--targets",
            "rust",
            "--stats",
        ])
        .output()
        .expect("runs");
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.starts_with("path profile chain kind ed25519 seed 3: 30 cases"),
        "{stdout}"
    );
    assert!(
        stdout.contains("unexplained divergences: 0 groups"),
        "{stdout}"
    );
    assert!(stdout.contains("flagged divergences"), "{stdout}");
    assert!(stdout.contains("model mismatches"), "{stdout}");
    // Targets without path validation are not listed.
    assert!(stdout.contains("rustls-webpki"), "{stdout}");
    assert!(
        !stdout.contains("x509-parser") && !stdout.contains("x509-cert"),
        "{stdout}"
    );
    assert!(
        stderr.contains("rustls-webpki") && stderr.contains("gated"),
        "{stderr}"
    );
}
