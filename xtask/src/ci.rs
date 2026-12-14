// SPDX-License-Identifier: Apache-2.0
//! `ci`: the local pipeline, stopping at the first failure. The fast tier
//! (`cargo xtask ci`) is the green build every commit passes; the full tier
//! (`cargo xtask ci --full`) adds everything else and gates a branch tip.

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::{Outcome, adapters, c_adapters, duvet, java_adapters, layers, release};

const MSRV_TOOLCHAIN: &str = "1.98";

enum Action {
    Cargo {
        args: Vec<String>,
        env: Vec<(&'static str, &'static str)>,
    },
    Adapters,
    CAdapters,
    JavaAdapters,
    Layers,
    Duvet,
    ReleaseCheck,
}

struct Step {
    name: String,
    action: Action,
}

fn cargo(name: &str, args: &[&str]) -> Step {
    cargo_env(name, args, &[])
}

/// Subcommands that resolve dependencies and so must not rewrite `Cargo.lock`.
const LOCKED_SUBCOMMANDS: &[&str] = &["build", "check", "clippy", "test", "doc", "nextest"];

/// Inserts `--locked` after the subcommand (and any `+toolchain`) of the
/// resolving subcommands, so a stale `Cargo.lock` fails the step. For
/// `nextest` it goes after its own subcommand (`nextest run --locked`):
/// `cargo nextest` takes the cargo options only there and rejects
/// `cargo nextest --locked run`.
fn with_locked(args: &[&str]) -> Vec<String> {
    let mut out: Vec<String> = args.iter().map(|&a| a.to_owned()).collect();
    if let Some(i) = out.iter().position(|a| !a.starts_with('+'))
        && LOCKED_SUBCOMMANDS.contains(&out[i].as_str())
    {
        let at = if out[i] == "nextest" { i + 2 } else { i + 1 };
        out.insert(at.min(out.len()), "--locked".to_owned());
    }
    out
}

fn cargo_env(name: &str, args: &[&str], env: &[(&'static str, &'static str)]) -> Step {
    Step {
        name: name.to_owned(),
        action: Action::Cargo {
            args: with_locked(args),
            env: env.to_vec(),
        },
    }
}

fn has_nextest() -> bool {
    crate::succeeds("cargo", &["nextest", "--version"])
}

/// Which checks a run makes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tier {
    /// fmt, clippy, check-layers and the unit tests, without the ones marked
    /// slow: what every commit passes, in a minute or two when warm.
    Fast,
    /// Every step, the slow tests included.
    Full,
}

/// The unit tests of the fast tier, or every test of the full tier, the
/// `#[ignore]`d slow ones included.
fn test_steps(tier: Tier, nextest: bool) -> Vec<Step> {
    let targets: &[&str] = match tier {
        Tier::Fast => &["--lib", "--bins", "--examples"],
        Tier::Full => &[],
    };
    if nextest {
        let mut args = vec!["nextest", "run", "--workspace", "--all-features"];
        args.extend_from_slice(targets);
        if tier == Tier::Full {
            args.extend_from_slice(&["--run-ignored", "all"]);
        }
        let mut v = vec![cargo("tests (cargo nextest)", &args)];
        if tier == Tier::Full {
            v.push(cargo(
                "doctests",
                &["test", "--workspace", "--all-features", "--doc"],
            ));
        }
        v
    } else {
        let mut args = vec!["test", "--workspace", "--all-features"];
        args.extend_from_slice(targets);
        if tier == Tier::Full {
            args.extend_from_slice(&["--", "--include-ignored"]);
        }
        vec![cargo("tests (cargo test)", &args)]
    }
}

fn clippy_all_features() -> Step {
    cargo(
        "clippy (all features)",
        &[
            "clippy",
            "--workspace",
            "--all-targets",
            "--all-features",
            "--",
            "-D",
            "warnings",
        ],
    )
}

fn layers_step() -> Step {
    Step {
        name: "check-layers".to_owned(),
        action: Action::Layers,
    }
}

fn steps(tier: Tier, nextest: bool) -> Vec<Step> {
    if tier == Tier::Fast {
        let mut v = vec![
            cargo("fmt", &["fmt", "--all", "--check"]),
            clippy_all_features(),
            layers_step(),
        ];
        v.extend(test_steps(tier, nextest));
        return v;
    }
    full_steps(nextest)
}

fn full_steps(nextest: bool) -> Vec<Step> {
    let mut v = vec![
        cargo("fmt", &["fmt", "--all", "--check"]),
        clippy_all_features(),
        // Code behind features compiles differently with the default ones
        // than with all or none: a `mut` used only by a feature-gated push
        // warns only here.
        cargo(
            "clippy (default features)",
            &[
                "clippy",
                "--workspace",
                "--all-targets",
                "--",
                "-D",
                "warnings",
            ],
        ),
        cargo(
            "clippy (no default features)",
            &[
                "clippy",
                "--workspace",
                "--all-targets",
                "--no-default-features",
                "--",
                "-D",
                "warnings",
            ],
        ),
    ];
    // Before the tests: the process tests run the dummy C and Java workers
    // these build.
    v.push(Step {
        name: "c-adapters".to_owned(),
        action: Action::CAdapters,
    });
    v.push(Step {
        name: "java-adapters".to_owned(),
        action: Action::JavaAdapters,
    });
    v.extend(test_steps(Tier::Full, nextest));
    // The tests above build with all features, so a test that needs one the
    // default build lacks passes there and fails for a user. The ignored slow
    // tests run too, since they are the ones that draw from profiles. `--lib`
    // is required: it keeps tests/parity.rs, whose ignored `bless` rewrites
    // its golden file (which depends on the features), from being built.
    v.push(cargo(
        "tests (default features)",
        &["test", "-p", "certfuzz", "--lib", "--", "--include-ignored"],
    ));
    // The digests of generated certificates must not depend on the features
    // the crate is built with; the tests above build it with all of them.
    v.push(cargo(
        "parity (default features)",
        &["test", "-p", "certfuzz", "--test", "parity"],
    ));
    v.push(cargo_env(
        "doc",
        &["doc", "--workspace", "--no-deps"],
        &[("RUSTDOCFLAGS", "-D warnings")],
    ));
    v.push(cargo("deny", &["deny", "check"]));
    v.push(Step {
        name: "adapters".to_owned(),
        action: Action::Adapters,
    });
    v.push(layers_step());
    v.push(Step {
        name: "duvet".to_owned(),
        action: Action::Duvet,
    });
    // rustup >= 1.28 honors RUSTUP_AUTO_INSTALL; `0` makes a missing toolchain
    // an error instead of a silent download.
    v.push(cargo_env(
        &format!("msrv ({MSRV_TOOLCHAIN})"),
        &[
            &format!("+{MSRV_TOOLCHAIN}"),
            "check",
            "--workspace",
            "--all-features",
        ],
        &[("RUSTUP_AUTO_INSTALL", "0")],
    ));
    v.push(Step {
        name: "release-check".to_owned(),
        action: Action::ReleaseCheck,
    });
    v
}

/// Whether `rustup toolchain list` output names the toolchain that
/// `cargo +<version>` resolves to: `<version>-<host>`. An installed
/// `1.98.1-<host>` does not satisfy `+1.98`.
fn toolchain_listed(list: &str, version: &str) -> bool {
    list.lines()
        .filter_map(|l| l.split_whitespace().next())
        .any(|name| {
            name.strip_prefix(version)
                .is_some_and(|rest| rest.starts_with('-'))
        })
}

/// Probes with `rustup toolchain list` because `cargo +<version>` would
/// install a missing toolchain.
fn toolchain_installed(version: &str) -> bool {
    Command::new("rustup")
        .args(["toolchain", "list"])
        .stderr(Stdio::null())
        .output()
        .is_ok_and(|o| {
            o.status.success() && toolchain_listed(&String::from_utf8_lossy(&o.stdout), version)
        })
}

/// Returns an install hint when the step's required tool is missing.
fn missing_tool_hint(step: &Step) -> Option<String> {
    let Action::Cargo { args, .. } = &step.action else {
        return None;
    };
    if args.first().map(String::as_str) == Some("deny")
        && !crate::succeeds("cargo", &["deny", "--version"])
    {
        return Some("cargo-deny is not installed; run `cargo install --locked cargo-deny`".into());
    }
    if args
        .first()
        .is_some_and(|a| a == &format!("+{MSRV_TOOLCHAIN}"))
        && !toolchain_installed(MSRV_TOOLCHAIN)
    {
        return Some(format!(
            "toolchain {MSRV_TOOLCHAIN} is not installed; run `rustup toolchain install {MSRV_TOOLCHAIN} --profile minimal`"
        ));
    }
    None
}

fn execute(step: &Step, root: &Path) -> Result<Outcome, String> {
    if let Some(hint) = missing_tool_hint(step) {
        return Err(hint);
    }
    match &step.action {
        Action::Cargo { args, env } => {
            let status = Command::new("cargo")
                .args(args)
                .envs(env.iter().copied())
                .current_dir(root)
                .status()
                .map_err(|e| format!("failed to run cargo: {e}"))?;
            if status.success() {
                Ok(Outcome::Ran)
            } else {
                Err(format!("`cargo {}` failed ({status})", args.join(" ")))
            }
        }
        Action::Adapters => adapters::run(root),
        Action::CAdapters => c_adapters::run(root),
        Action::JavaAdapters => java_adapters::run(root),
        Action::Layers => layers::run(root).map(|()| Outcome::Ran),
        Action::Duvet => duvet::run(root, false),
        Action::ReleaseCheck => release::run(root),
    }
}

enum Status {
    Pass,
    /// The step passed without part of its checks.
    Skip(String),
    Fail,
}

fn summary_line(name: &str, status: &Status, took: Duration) -> String {
    let secs = took.as_secs_f32();
    match status {
        Status::Pass => format!("  PASS  {name:<32} {secs:.1}s"),
        Status::Skip(reason) => format!("  SKIP  {name:<32} {secs:.1}s ({reason})"),
        Status::Fail => format!("  FAIL  {name:<32} {secs:.1}s"),
    }
}

pub fn run(root: &Path, tier: Tier) -> Result<(), String> {
    let plan = steps(tier, has_nextest());
    let mut results: Vec<(String, Status, Duration)> = Vec::new();
    let mut failure = None;

    for step in &plan {
        eprintln!("\n==> {}", step.name);
        let start = Instant::now();
        let (status, error) = match execute(step, root) {
            Ok(Outcome::Ran) => (Status::Pass, None),
            Ok(Outcome::Skipped(reason)) => (Status::Skip(reason), None),
            Err(e) => (Status::Fail, Some(e)),
        };
        results.push((step.name.clone(), status, start.elapsed()));
        if error.is_some() {
            failure = error;
            break;
        }
    }

    println!("\nci summary ({tier:?} tier)");
    for (name, status, took) in &results {
        println!("{}", summary_line(name, status, *took));
    }
    for step in plan.iter().skip(results.len()) {
        println!("  ----  {}  (not run)", step.name);
    }

    match failure {
        None => {
            let skipped = results
                .iter()
                .filter(|(_, s, _)| matches!(s, Status::Skip(_)))
                .count();
            if skipped == 0 {
                println!("ci: all {} steps passed", results.len());
            } else {
                println!(
                    "ci: {} steps passed, {skipped} of them with skipped checks",
                    results.len()
                );
            }
            Ok(())
        }
        Some(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(nextest: bool) -> Vec<String> {
        steps(Tier::Full, nextest)
            .into_iter()
            .map(|s| s.name)
            .collect()
    }

    #[test]
    fn parity_runs_without_all_features() {
        let plan = steps(Tier::Full, false);
        let step = plan
            .iter()
            .find(|s| s.name == "parity (default features)")
            .expect("a parity step");
        let Action::Cargo { args, .. } = &step.action else {
            panic!("a cargo step");
        };
        assert!(!args.iter().any(|a| a == "--all-features"));
        assert!(args.iter().any(|a| a == "--locked"));
        assert!(args.iter().any(|a| a == "parity"));
    }

    #[test]
    fn nextest_adds_doctest_step() {
        assert!(names(true).contains(&"doctests".to_owned()));
        assert!(!names(false).contains(&"doctests".to_owned()));
    }

    #[test]
    fn tests_and_doctests_use_all_features() {
        for nextest in [false, true] {
            for step in test_steps(Tier::Full, nextest) {
                let Action::Cargo { args, .. } = step.action else {
                    panic!("test step must be a cargo invocation");
                };
                assert!(args.iter().any(|a| a == "--all-features"), "{}", step.name);
            }
        }
    }

    const LIST: &str = "stable-x86_64-unknown-linux-gnu (default)\n1.97.1-x86_64-unknown-linux-gnu\n1.100.0-x86_64-unknown-linux-gnu (active)\n";

    #[test]
    fn toolchain_listed_absent() {
        assert!(!toolchain_listed(LIST, "1.98"));
        assert!(!toolchain_listed("", "1.98"));
    }

    #[test]
    fn toolchain_listed_present() {
        let bare = format!("{LIST}1.98-x86_64-unknown-linux-gnu\n");
        assert!(toolchain_listed(&bare, "1.98"));
    }

    #[test]
    fn toolchain_listed_rejects_patch_release_and_bare_name() {
        let patch = format!("{LIST}1.98.1-x86_64-unknown-linux-gnu (override)\n");
        assert!(!toolchain_listed(&patch, "1.98"));
        assert!(!toolchain_listed("1.98\n", "1.98"));
    }

    #[test]
    fn toolchain_listed_rejects_longer_version() {
        let list = format!("{LIST}1.980-x86_64-unknown-linux-gnu\n1.981.0\n");
        assert!(!toolchain_listed(&list, "1.98"));
    }

    #[test]
    fn msrv_step_disables_rustup_auto_install() {
        let step = steps(Tier::Full, false)
            .into_iter()
            .find(|s| s.name.starts_with("msrv"))
            .unwrap();
        let Action::Cargo { env, .. } = step.action else {
            panic!("msrv step must be a cargo invocation");
        };
        assert!(env.contains(&("RUSTUP_AUTO_INSTALL", "0")));
    }

    #[test]
    fn with_locked_inserts_after_subcommand() {
        assert_eq!(
            with_locked(&["clippy", "--workspace", "--", "-D", "warnings"]),
            ["clippy", "--locked", "--workspace", "--", "-D", "warnings"]
        );
        assert_eq!(
            with_locked(&["+1.98", "check", "--workspace"]),
            ["+1.98", "check", "--locked", "--workspace"]
        );
        assert_eq!(
            with_locked(&["nextest", "run", "--workspace"]),
            ["nextest", "run", "--locked", "--workspace"]
        );
    }

    #[test]
    fn with_locked_leaves_other_subcommands_alone() {
        assert_eq!(with_locked(&["fmt", "--all"]), ["fmt", "--all"]);
        assert_eq!(with_locked(&["deny", "check"]), ["deny", "check"]);
    }

    #[test]
    fn every_resolving_step_is_locked() {
        for nextest in [false, true] {
            for step in steps(Tier::Full, nextest) {
                let Action::Cargo { args, .. } = &step.action else {
                    continue;
                };
                let sub = args.iter().find(|a| !a.starts_with('+')).unwrap();
                if LOCKED_SUBCOMMANDS.contains(&sub.as_str()) {
                    assert!(args.iter().any(|a| a == "--locked"), "{}", step.name);
                }
            }
        }
        assert!(names(false).iter().any(|n| n.starts_with("msrv")));
    }

    #[test]
    fn the_lib_tests_also_run_with_default_features_including_the_ignored_ones() {
        for nextest in [false, true] {
            let step = steps(Tier::Full, nextest)
                .into_iter()
                .find(|s| s.name == "tests (default features)")
                .expect("a default-features test step");
            let Action::Cargo { args, .. } = step.action else {
                panic!("a cargo invocation");
            };
            assert_eq!(
                args,
                [
                    "test",
                    "--locked",
                    "-p",
                    "certfuzz",
                    "--lib",
                    "--",
                    "--include-ignored"
                ]
            );
        }
        assert!(
            !steps(Tier::Fast, false)
                .iter()
                .any(|s| s.name == "tests (default features)")
        );
    }

    #[test]
    fn duvet_gate_runs_before_release_check() {
        let n = names(false);
        let duvet = n.iter().position(|s| s == "duvet").unwrap();
        assert!(duvet < n.len() - 1);
    }

    #[test]
    fn a_skipped_step_is_never_summarised_as_pass() {
        let took = Duration::from_millis(100);
        let line = summary_line(
            "duvet",
            &Status::Skip("duvet 0.4.3 is not installed".into()),
            took,
        );
        assert!(line.contains("SKIP"), "{line}");
        assert!(line.contains("(duvet 0.4.3 is not installed)"), "{line}");
        assert!(!line.contains("PASS"), "{line}");
        assert!(summary_line("fmt", &Status::Pass, took).contains("PASS"));
        assert!(summary_line("fmt", &Status::Fail, took).contains("FAIL"));
    }

    #[test]
    fn c_adapters_are_built_before_the_tests_that_run_them() {
        let n = names(false);
        let build = n.iter().position(|s| s == "c-adapters").unwrap();
        let tests = n.iter().position(|s| s.starts_with("tests")).unwrap();
        assert!(build < tests);
    }

    #[test]
    fn java_adapters_are_built_after_the_c_ones_and_before_the_tests() {
        let n = names(false);
        let c = n.iter().position(|s| s == "c-adapters").unwrap();
        let java = n.iter().position(|s| s == "java-adapters").unwrap();
        let tests = n.iter().position(|s| s.starts_with("tests")).unwrap();
        assert_eq!(java, c + 1);
        assert!(java < tests);
    }

    #[test]
    fn adapters_step_runs_after_deny() {
        let n = names(false);
        let deny = n.iter().position(|s| s == "deny").unwrap();
        assert_eq!(n[deny + 1], "adapters");
    }

    #[test]
    fn release_check_runs_last() {
        assert_eq!(
            names(false).last().map(String::as_str),
            Some("release-check")
        );
    }

    fn args_of(step: &Step) -> &[String] {
        let Action::Cargo { args, .. } = &step.action else {
            panic!("{} is not a cargo step", step.name);
        };
        args
    }

    #[test]
    fn the_fast_tier_is_fmt_clippy_layers_and_unit_tests() {
        for nextest in [false, true] {
            let names: Vec<String> = steps(Tier::Fast, nextest)
                .into_iter()
                .map(|s| s.name)
                .collect();
            let tests = if nextest {
                "tests (cargo nextest)"
            } else {
                "tests (cargo test)"
            };
            assert_eq!(
                names,
                ["fmt", "clippy (all features)", "check-layers", tests]
            );
        }
    }

    #[test]
    fn the_fast_tier_runs_unit_tests_without_the_slow_ones() {
        for nextest in [false, true] {
            for step in test_steps(Tier::Fast, nextest) {
                let args = args_of(&step);
                for target in ["--lib", "--bins", "--examples"] {
                    assert!(args.iter().any(|a| a == target), "{}", step.name);
                }
                assert!(
                    !args
                        .iter()
                        .any(|a| a == "--include-ignored" || a == "--run-ignored")
                );
                assert!(args.iter().any(|a| a == "--locked"), "{}", step.name);
            }
        }
    }

    #[test]
    fn the_full_tier_runs_every_test_with_the_slow_ones() {
        let plain = test_steps(Tier::Full, false);
        let args = args_of(&plain[0]);
        assert!(!args.iter().any(|a| a == "--lib"));
        assert_eq!(&args[args.len() - 2..], ["--", "--include-ignored"]);
        let nextest = test_steps(Tier::Full, true);
        let args = args_of(&nextest[0]);
        assert!(args.windows(2).any(|w| w == ["--run-ignored", "all"]));
        assert!(!args.iter().any(|a| a == "--lib"));
    }

    #[test]
    fn the_full_tier_runs_clippy_with_all_default_and_no_features() {
        let plan = steps(Tier::Full, false);
        let features = |name: &str| -> Vec<String> {
            let step = plan.iter().find(|s| s.name == name).expect(name);
            args_of(step)
                .iter()
                .filter(|a| a.ends_with("-features"))
                .cloned()
                .collect()
        };
        assert_eq!(features("clippy (all features)"), ["--all-features"]);
        assert!(features("clippy (default features)").is_empty());
        assert_eq!(
            features("clippy (no default features)"),
            ["--no-default-features"]
        );
    }

    #[test]
    fn the_full_tier_is_a_superset_of_the_fast_one() {
        for nextest in [false, true] {
            let full: Vec<String> = steps(Tier::Full, nextest)
                .into_iter()
                .map(|s| s.name)
                .collect();
            for step in steps(Tier::Fast, nextest) {
                assert!(full.contains(&step.name), "{}", step.name);
            }
        }
    }
}
