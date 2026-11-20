// SPDX-License-Identifier: Apache-2.0
//! Repository automation, invoked as `cargo xtask <subcommand>`.

use std::process::ExitCode;

const PLANNED: &[(&str, &str)] = &[
    ("check-layers", "verify module and crate dependency rules"),
    ("release-check", "pre-release gates"),
    ("ci", "run the full local CI pipeline"),
    ("build-c-adapters", "build the C adapters"),
    ("fetch-corpora", "fetch pinned test corpora"),
    ("duvet", "extract RFC requirements"),
    ("bench", "run benchmarks"),
];

fn usage() -> String {
    let mut s = String::from("usage: cargo xtask <subcommand>\n\nsubcommands:\n");
    for (name, about) in PLANNED {
        s.push_str(&format!("  {name:<18} {about} (planned)\n"));
    }
    s
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        None | Some("-h" | "--help" | "help") => {
            print!("{}", usage());
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("error: unknown subcommand `{other}`\n");
            eprint!("{}", usage());
            ExitCode::FAILURE
        }
    }
}
