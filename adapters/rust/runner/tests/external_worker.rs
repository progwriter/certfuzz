// SPDX-License-Identifier: Apache-2.0
//! `--worker NAME=PATH` with the dummy C worker of `adapters/c/dummy`, which
//! `cargo xtask build-c-adapters` builds into `target/c/dummy`; without it
//! the tests are skipped with a note.
#![cfg(target_os = "linux")]

use std::path::PathBuf;
use std::process::{Command, Output};

fn dummy() -> Option<PathBuf> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../target/c/dummy/plain/certfuzz-worker");
    if path.exists() {
        Some(path.canonicalize().expect("a path"))
    } else {
        eprintln!(
            "skipped: {} is not built (cargo xtask build-c-adapters)",
            path.display()
        );
        None
    }
}

fn runner(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_certfuzz-run"))
        .args(args)
        .output()
        .expect("certfuzz-run starts")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn a_registered_worker_runs_when_selected_and_is_reported() {
    let Some(path) = dummy() else { return };
    let spec = format!("dummy={}", path.display());
    let out = runner(&[
        "run",
        "--worker",
        &spec,
        "--targets",
        "rust,dummy",
        "--seed",
        "1",
        "--cases",
        "10",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("  dummy "), "{text}");
    assert!(
        text.contains("replay with the same --targets and --worker flags")
            && text.contains(&format!("--worker {spec}")),
        "{text}"
    );

    let out = runner(&[
        "run",
        "--worker",
        &spec,
        "--targets",
        "workers",
        "--cases",
        "4",
        "--format",
        "json",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("JSON");
    assert_eq!(
        json["run"]["workers"],
        serde_json::json!([{ "name": "dummy", "path": path.display().to_string() }])
    );
    let names: Vec<_> = json["targets"]
        .as_array()
        .expect("targets")
        .iter()
        .map(|t| t["name"].as_str().expect("a name"))
        .collect();
    assert_eq!(names, ["dummy"]);

    // Registered but not selected: the default is the Rust targets.
    let out = runner(&["run", "--worker", &spec, "--cases", "4", "--format", "json"]);
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("JSON");
    assert_eq!(json["run"]["workers"], serde_json::json!([]));
    assert!(!stdout(&out).contains("\"dummy\""));
}

#[test]
fn targets_lists_the_registered_workers_with_their_handshake() {
    let Some(path) = dummy() else { return };
    let spec = format!("dummy={}", path.display());
    let out = runner(&["targets", "--worker", &spec]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.lines()
            .any(|l| l.starts_with("dummy 0 (contract 1) certfuzz C worker test shim")),
        "{text}"
    );
    assert!(text.contains("rustls-webpki"), "{text}");
}

#[test]
fn replay_takes_the_same_worker_flags() {
    let Some(path) = dummy() else { return };
    let spec = format!("dummy={}", path.display());
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("external-worker-replay");
    let _ = std::fs::remove_dir_all(&dir);
    let out = runner(&[
        "run",
        "--worker",
        &spec,
        "--targets",
        "rust,dummy",
        "--seed",
        "1",
        "--cases",
        "60",
        "--der-out",
        &dir.display().to_string(),
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let replay = dir.join("000.replay");
    assert!(
        replay.exists(),
        "the run wrote no example: {}",
        stdout(&out)
    );
    let file = replay.display().to_string();
    let out = runner(&[
        "replay",
        &file,
        "--worker",
        &spec,
        "--targets",
        "rust,dummy",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stdout(&out).contains("  dummy "), "{}", stdout(&out));
    // Without the flags the replay cannot name the target.
    let out = runner(&["replay", &file, "--targets", "rust,dummy"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("not a target"), "{}", stderr(&out));
}

#[test]
fn a_name_that_is_not_the_handshake_name_is_refused() {
    let Some(path) = dummy() else { return };
    let spec = format!("other={}", path.display());
    let out = runner(&[
        "run",
        "--worker",
        &spec,
        "--targets",
        "other",
        "--cases",
        "2",
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr(&out).contains("--worker other: the worker says it is dummy"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn bad_registrations_exit_with_a_usage_error() {
    let out = runner(&["run", "--worker", "x=/nonexistent/worker"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("does not exist"), "{}", stderr(&out));
    for name in ["x509-parser", "rustls-webpki"] {
        let out = runner(&["run", "--worker", &format!("{name}=/bin/sh")]);
        assert_eq!(out.status.code(), Some(2), "{name}");
        assert!(stderr(&out).contains("built-in"), "{}", stderr(&out));
    }
    let out = runner(&["run", "--targets", "nope"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr(&out).contains("registered workers: none"),
        "{}",
        stderr(&out)
    );
}
