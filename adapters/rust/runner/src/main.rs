// SPDX-License-Identifier: Apache-2.0
//! The `certfuzz-rust` binary: see the library for what it does.

use std::process::ExitCode;
use std::time::Instant;

use certfuzz_rust::{
    Options, USAGE, describe, export, plan, render, render_stats, render_unreproduced,
    run_measured, targets,
};

fn main() -> ExitCode {
    let options = match Options::parse(std::env::args().skip(1)) {
        Ok(options) => options,
        Err(message) => {
            eprintln!("certfuzz-rust: {message}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match plan(&options) {
        Ok(plan) => {
            for note in &plan.skipped {
                eprintln!("certfuzz-rust: skipped {note}");
            }
        }
        Err(message) => {
            eprintln!("certfuzz-rust: {message}");
            return ExitCode::FAILURE;
        }
    }
    if options.list_targets {
        match listed(&options) {
            Ok(text) => print!("{text}"),
            Err(message) => {
                eprintln!("certfuzz-rust: {message}");
                return ExitCode::FAILURE;
            }
        }
        return ExitCode::SUCCESS;
    }
    let start = Instant::now();
    match run_measured(&options) {
        Ok((_, report, unreproduced, stats)) => {
            if options.stats {
                eprint!("{}", render_stats(&stats, start.elapsed(), report.cases));
            }
            print!("{}", render(&options, &report, options.show_choices));
            print!("{}", render_unreproduced(&unreproduced));
            if let Some(dir) = &options.der_out {
                let written = match export(dir, &report) {
                    Ok(count) => count,
                    Err(message) => {
                        eprintln!("certfuzz-rust: {message}");
                        return ExitCode::FAILURE;
                    }
                };
                eprintln!(
                    "certfuzz-rust: wrote {written} examples to {}",
                    dir.display()
                );
            }
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("certfuzz-rust: {message}");
            ExitCode::FAILURE
        }
    }
}

/// The handshakes of the selected targets, one line each.
fn listed(options: &Options) -> Result<String, String> {
    let plan = plan(options)?;
    let mut handshakes = Vec::new();
    if plan.rust {
        handshakes.extend(targets().iter().map(|t| t.handshake()));
    }
    for (lib, path) in &plan.c {
        let process = certfuzz::host::process::Process::spawn(
            std::process::Command::new(path),
            certfuzz::host::process::ProcessLimits::default(),
        )
        .map_err(|e| format!("{lib}: {e}"))?;
        handshakes.push(process.handshake().clone());
    }
    Ok(describe(&handshakes))
}
