// SPDX-License-Identifier: Apache-2.0
//! Repository automation, invoked as `cargo xtask <subcommand>`.

use std::path::PathBuf;
use std::process::ExitCode;

mod ci;
mod duvet;
mod layers;
mod release;
mod specs;

const IMPLEMENTED: &[(&str, &str)] = &[
    ("check-layers", "verify module and crate dependency rules"),
    ("release-check", "pre-release gates"),
    ("duvet", "check the Duvet snapshot (--update rewrites it)"),
    ("ci", "run the full local CI pipeline"),
];

const PLANNED: &[(&str, &str)] = &[
    ("build-c-adapters", "build the C adapters"),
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

fn report(result: Result<(), String>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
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
        Some("ci") => report(ci::run(&repo_root())),
        Some(other) => {
            eprintln!("error: unknown subcommand `{other}`\n");
            eprint!("{}", usage());
            ExitCode::FAILURE
        }
    }
}
