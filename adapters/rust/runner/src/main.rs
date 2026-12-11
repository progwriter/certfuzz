// SPDX-License-Identifier: Apache-2.0
//! The `certfuzz-rust` binary: see the library for what it does.

use std::process::ExitCode;
use std::time::Instant;

use certfuzz_rust::{
    MatrixRun, Options, Stats, USAGE, Unreproduced, describe, differential_for, export,
    export_path, plan, render, render_path, render_path_stats, render_stats, render_unreproduced,
    run_path_with_matrix, run_with_matrix, wants_path, write_matrix,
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
    match wants_path(&options) {
        Ok(true) => return main_path(&options, start),
        Ok(false) => {}
        Err(message) => {
            eprintln!("certfuzz-rust: {message}");
            return ExitCode::FAILURE;
        }
    }
    match run_with_matrix(&options) {
        Ok(MatrixRun {
            report,
            unreproduced,
            stats,
            matrix,
            ..
        }) => {
            if options.stats {
                eprint!("{}", render_stats(&stats, start.elapsed(), report.cases));
            }
            print!("{}", render(&options, &report, options.show_choices));
            print!("{}", render_unreproduced(&unreproduced));
            if let (Some(path), Some(matrix)) = (&options.matrix, &matrix) {
                if let Err(message) = write_matrix(path, matrix) {
                    eprintln!("certfuzz-rust: {message}");
                    return ExitCode::FAILURE;
                }
                eprintln!("certfuzz-rust: wrote the matrix to {}", path.display());
            }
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

/// The path differential: like the parse and verify run, with the path
/// report and export.
fn main_path(options: &Options, start: Instant) -> ExitCode {
    let unreproduced = Unreproduced::default();
    let stats = Stats::default();
    let (report, matrix) = match run_path_with_matrix(options, &unreproduced, &stats) {
        Ok((_, report, matrix)) => (report, matrix),
        Err(message) => {
            eprintln!("certfuzz-rust: {message}");
            return ExitCode::FAILURE;
        }
    };
    if options.stats {
        eprint!("{}", render_stats(&stats, start.elapsed(), report.cases));
        eprint!("{}", render_path_stats(&report));
    }
    print!("{}", render_path(options, &report, options.show_choices));
    print!("{}", render_unreproduced(&unreproduced));
    if let (Some(path), Some(matrix)) = (&options.matrix, &matrix) {
        if let Err(message) = write_matrix(path, matrix) {
            eprintln!("certfuzz-rust: {message}");
            return ExitCode::FAILURE;
        }
        eprintln!("certfuzz-rust: wrote the matrix to {}", path.display());
    }
    if let Some(dir) = &options.der_out {
        match export_path(dir, &report) {
            Ok(written) => eprintln!(
                "certfuzz-rust: wrote {written} examples to {}",
                dir.display()
            ),
            Err(message) => {
                eprintln!("certfuzz-rust: {message}");
                return ExitCode::FAILURE;
            }
        }
    }
    ExitCode::SUCCESS
}

/// The handshakes of the selected targets, one line each.
fn listed(options: &Options) -> Result<String, String> {
    let differential = differential_for(options, &Unreproduced::default(), &Stats::default())?;
    Ok(describe(&differential.handshakes()))
}
