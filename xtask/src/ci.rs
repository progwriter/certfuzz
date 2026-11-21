// SPDX-License-Identifier: Apache-2.0
//! `ci`: the full local pipeline, stopping at the first failure.

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::{layers, release};

const MSRV_TOOLCHAIN: &str = "1.98";

enum Action {
    Cargo {
        args: Vec<String>,
        env: Vec<(&'static str, &'static str)>,
    },
    Layers,
    ReleaseCheck,
}

struct Step {
    name: String,
    action: Action,
}

fn cargo(name: &str, args: &[&str]) -> Step {
    cargo_env(name, args, &[])
}

fn cargo_env(name: &str, args: &[&str], env: &[(&'static str, &'static str)]) -> Step {
    Step {
        name: name.to_owned(),
        action: Action::Cargo {
            args: args.iter().map(|&a| a.to_owned()).collect(),
            env: env.to_vec(),
        },
    }
}

fn succeeds(program: &str, args: &[&str]) -> bool {
    Command::new(program)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn has_nextest() -> bool {
    succeeds("cargo", &["nextest", "--version"])
}

fn test_steps(nextest: bool) -> Vec<Step> {
    if nextest {
        vec![
            cargo(
                "tests (cargo nextest)",
                &["nextest", "run", "--workspace", "--all-features"],
            ),
            cargo(
                "doctests",
                &["test", "--workspace", "--all-features", "--doc"],
            ),
        ]
    } else {
        vec![cargo(
            "tests (cargo test)",
            &["test", "--workspace", "--all-features"],
        )]
    }
}

fn steps(nextest: bool) -> Vec<Step> {
    let mut v = vec![
        cargo("fmt", &["fmt", "--all", "--check"]),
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
    v.extend(test_steps(nextest));
    v.push(cargo_env(
        "doc",
        &["doc", "--workspace", "--no-deps"],
        &[("RUSTDOCFLAGS", "-D warnings")],
    ));
    v.push(cargo("deny", &["deny", "check"]));
    v.push(Step {
        name: "check-layers".to_owned(),
        action: Action::Layers,
    });
    v.push(cargo(
        &format!("msrv ({MSRV_TOOLCHAIN})"),
        &[
            &format!("+{MSRV_TOOLCHAIN}"),
            "check",
            "--workspace",
            "--all-features",
        ],
    ));
    v.push(Step {
        name: "release-check".to_owned(),
        action: Action::ReleaseCheck,
    });
    v
}

/// Returns an install hint when the step's required tool is missing.
fn missing_tool_hint(step: &Step) -> Option<String> {
    let Action::Cargo { args, .. } = &step.action else {
        return None;
    };
    if args.first().map(String::as_str) == Some("deny")
        && !succeeds("cargo", &["deny", "--version"])
    {
        return Some("cargo-deny is not installed; run `cargo install --locked cargo-deny`".into());
    }
    if args
        .first()
        .is_some_and(|a| a == &format!("+{MSRV_TOOLCHAIN}"))
        && !succeeds("cargo", &[&format!("+{MSRV_TOOLCHAIN}"), "--version"])
    {
        return Some(format!(
            "toolchain {MSRV_TOOLCHAIN} is not installed; run `rustup toolchain install {MSRV_TOOLCHAIN} --profile minimal`"
        ));
    }
    None
}

fn execute(step: &Step, root: &Path) -> Result<(), String> {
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
                Ok(())
            } else {
                Err(format!("`cargo {}` failed ({status})", args.join(" ")))
            }
        }
        Action::Layers => layers::run(root),
        Action::ReleaseCheck => release::run(root),
    }
}

pub fn run(root: &Path) -> Result<(), String> {
    let plan = steps(has_nextest());
    let mut results: Vec<(String, bool, Duration)> = Vec::new();
    let mut failure = None;

    for step in &plan {
        eprintln!("\n==> {}", step.name);
        let start = Instant::now();
        match execute(step, root) {
            Ok(()) => results.push((step.name.clone(), true, start.elapsed())),
            Err(e) => {
                results.push((step.name.clone(), false, start.elapsed()));
                failure = Some(e);
                break;
            }
        }
    }

    println!("\nci summary");
    for (name, ok, took) in &results {
        let status = if *ok { "PASS" } else { "FAIL" };
        println!("  {status}  {name:<32} {:.1}s", took.as_secs_f32());
    }
    for step in plan.iter().skip(results.len()) {
        println!("  SKIP  {}", step.name);
    }

    match failure {
        None => {
            println!("ci: all {} steps passed", results.len());
            Ok(())
        }
        Some(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(nextest: bool) -> Vec<String> {
        steps(nextest).into_iter().map(|s| s.name).collect()
    }

    #[test]
    fn nextest_adds_doctest_step() {
        assert!(names(true).contains(&"doctests".to_owned()));
        assert!(!names(false).contains(&"doctests".to_owned()));
    }

    #[test]
    fn tests_and_doctests_use_all_features() {
        for nextest in [false, true] {
            for step in test_steps(nextest) {
                let Action::Cargo { args, .. } = step.action else {
                    panic!("test step must be a cargo invocation");
                };
                assert!(args.iter().any(|a| a == "--all-features"), "{}", step.name);
            }
        }
    }

    #[test]
    fn release_check_runs_last() {
        assert_eq!(
            names(false).last().map(String::as_str),
            Some("release-check")
        );
    }
}
