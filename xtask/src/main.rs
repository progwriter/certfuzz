// SPDX-License-Identifier: Apache-2.0
//! Repository automation, invoked as `cargo xtask <subcommand>`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

mod adapters;
mod annotations;
mod c_adapters;
mod c_libs;
mod ci;
mod coverage;
mod duvet;
mod fetch;
mod java_adapters;
mod java_libs;
mod labels;
mod layers;
mod limbo;
mod pinned;
mod release;
mod specs;

/// Held by every test that writes an executable or starts a process: a
/// process started while another thread has an executable open for writing
/// inherits that descriptor until it execs, and the other thread's exec then
/// fails with "Text file busy".
#[cfg(test)]
pub(crate) fn exec_lock() -> std::sync::MutexGuard<'static, ()> {
    static EXEC: std::sync::Mutex<()> = std::sync::Mutex::new(());
    EXEC.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Whether `program` with `args` runs and exits successfully, its output
/// discarded.
pub(crate) fn succeeds(program: &str, args: &[&str]) -> bool {
    std::process::Command::new(program)
        .args(args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

const IMPLEMENTED: &[(&str, &str)] = &[
    ("check-layers", "verify module and crate dependency rules"),
    ("release-check", "pre-release gates"),
    (
        "duvet",
        "check the Duvet snapshot and the RFC 5280 MUST coverage gate (--update rewrites the snapshot)",
    ),
    (
        "fetch-specs",
        "download and convert the ITU-T X.680/X.690 texts",
    ),
    (
        "adapters",
        "fmt, clippy, test and deny for adapters/rust, and the unwind check",
    ),
    (
        "build-c-adapters",
        "build the C workers of adapters/c and the fetched C libraries",
    ),
    (
        "build-java-adapters",
        "build the JVM worker, the dummy and the BouncyCastle adapters of adapters/java",
    ),
    (
        "fetch-c-libs",
        "download, verify and extract the pinned C libraries",
    ),
    (
        "fetch-java-libs",
        "download and verify the pinned BouncyCastle jars (--from DIR: copy verified ones from DIR first)",
    ),
    (
        "fetch-limbo",
        "download and verify the pinned x509-limbo test suite into target/limbo/",
    ),
    (
        "ci",
        "run the green build: fmt, clippy, check-layers, unit tests (--full: every check)",
    ),
];

const PLANNED: &[(&str, &str)] = &[
    ("fetch-corpora", "fetch pinned test corpora"),
    ("bench", "run benchmarks"),
];

fn usage() -> String {
    let mut s = String::from("usage: cargo xtask <subcommand>\n\nsubcommands:\n");
    for (name, about) in IMPLEMENTED {
        s.push_str(&format!("  {name:<18} {about}\n"));
    }
    for (name, about) in PLANNED {
        s.push_str(&format!("  {name:<18} {about} (planned)\n"));
    }
    s
}

fn repo_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .map_or(manifest_dir.clone(), PathBuf::from)
}

/// What a step did when it did not fail.
pub enum Outcome {
    /// Every check of the step ran.
    Ran,
    /// The step ran without part of its checks, for the reason given.
    Skipped(String),
}

fn report<T>(result: Result<T, String>) -> ExitCode {
    match result {
        Ok(_) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        None | Some("-h" | "--help" | "help") => {
            print!("{}", usage());
            ExitCode::SUCCESS
        }
        Some("check-layers") => report(layers::run(&repo_root())),
        Some("release-check") => report(release::run(&repo_root())),
        Some("duvet") => match args.next().as_deref() {
            None => report(duvet::run(&repo_root(), false)),
            Some("--update") if args.next().is_none() => report(duvet::run(&repo_root(), true)),
            Some(_) => {
                eprintln!("usage: cargo xtask duvet [--update]");
                ExitCode::FAILURE
            }
        },
        Some("fetch-specs") => report(fetch::run(&repo_root())),
        Some("adapters") => report(adapters::run(&repo_root())),
        Some("build-c-adapters") => report(c_adapters::run(&repo_root())),
        Some("fetch-c-libs") => report(c_libs::run(&repo_root())),
        Some("fetch-limbo") => report(limbo::run(&repo_root())),
        Some("build-java-adapters") => report(java_adapters::run(&repo_root())),
        Some("fetch-java-libs") => match (args.next(), args.next(), args.next()) {
            (None, _, _) => report(java_libs::run(&repo_root(), None)),
            (Some(flag), Some(dir), None) if flag == "--from" => {
                report(java_libs::run(&repo_root(), Some(Path::new(&dir))))
            }
            _ => {
                eprintln!("usage: cargo xtask fetch-java-libs [--from DIR]");
                ExitCode::FAILURE
            }
        },
        Some("ci") => match (args.next().as_deref(), args.next()) {
            (None, _) => report(ci::run(&repo_root(), ci::Tier::Fast)),
            (Some("--full"), None) => report(ci::run(&repo_root(), ci::Tier::Full)),
            _ => {
                eprintln!("usage: cargo xtask ci [--full]");
                ExitCode::FAILURE
            }
        },
        Some(other) => {
            eprintln!("error: unknown subcommand `{other}`\n");
            eprint!("{}", usage());
            ExitCode::FAILURE
        }
    }
}
