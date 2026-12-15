// SPDX-License-Identifier: Apache-2.0
//! The `certfuzz-rust` binary: see the library for what it does.

use std::process::ExitCode;
use std::time::Instant;

use certfuzz::diff::{CauseFile, Matrix};
use certfuzz_rust::{
    MatrixRun, Options, Stats, Triage, USAGE, Unreproduced, describe, differential_for, export,
    export_corpus, export_path, plan, read_causes, render, render_corpus, render_limbo,
    render_path, render_path_stats, render_stats, render_triage, render_unreproduced, run_corpus,
    run_path_live, run_with_matrix, shrink_new, shrink_new_path, triage, wants_corpus, wants_path,
    write_causes, write_matrix, write_shrunk,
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
            return ExitCode::from(2);
        }
    }
    if options.list_targets {
        match listed(&options) {
            Ok(text) => print!("{text}"),
            Err(message) => {
                eprintln!("certfuzz-rust: {message}");
                return ExitCode::from(2);
            }
        }
        return ExitCode::SUCCESS;
    }
    let suppress = match options
        .suppress
        .iter()
        .map(|path| read_causes(path))
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(files) => files,
        Err(message) => {
            eprintln!("certfuzz-rust: {message}");
            return ExitCode::from(2);
        }
    };
    let start = Instant::now();
    match wants_corpus(&options) {
        Ok(true) => return main_corpus(&options, &suppress, start),
        Ok(false) => {}
        Err(message) => {
            eprintln!("certfuzz-rust: {message}");
            return ExitCode::from(2);
        }
    }
    match wants_path(&options) {
        Ok(true) => return main_path(&options, &suppress, start),
        Ok(false) => {}
        Err(message) => {
            eprintln!("certfuzz-rust: {message}");
            return ExitCode::from(2);
        }
    }
    match run_with_matrix(&options) {
        Ok(MatrixRun {
            report,
            unreproduced,
            stats,
            matrix,
            live,
            ..
        }) => {
            if options.stats {
                eprint!("{}", render_stats(&stats, start.elapsed(), report.cases));
            }
            let triage = matrix
                .as_ref()
                .map(|m| triage(m, &options.kind.config_name(), &suppress));
            let mut shrunk = match (live, &triage) {
                (Some(mut live), Some(triage)) => shrink_new(
                    &mut live,
                    &unreproduced,
                    options.seed,
                    triage
                        .classification
                        .as_ref()
                        .map_or(&[][..], |c| &c.new[..]),
                    options.shrink_calls,
                    options.shrink_secs,
                ),
                _ => Vec::new(),
            };
            if let Some(dir) = &options.der_out
                && let Err(message) = write_shrunk(dir, &mut shrunk)
            {
                eprintln!("certfuzz-rust: {message}");
                return ExitCode::from(2);
            }
            print!(
                "{}",
                triage
                    .as_ref()
                    .map_or_else(String::new, |t| render_triage(t, &shrunk))
            );
            print!("{}", render(&options, &report, options.show_choices));
            print!("{}", render_unreproduced(&unreproduced));
            if let Err(message) = write_outputs(&options, matrix.as_ref(), triage.as_ref()) {
                eprintln!("certfuzz-rust: {message}");
                return ExitCode::from(2);
            }
            if let Some(dir) = &options.der_out {
                let written = match export(dir, &report) {
                    Ok(count) => count,
                    Err(message) => {
                        eprintln!("certfuzz-rust: {message}");
                        return ExitCode::from(2);
                    }
                };
                eprintln!(
                    "certfuzz-rust: wrote {written} examples to {}",
                    dir.display()
                );
            }
            exit_status(triage.as_ref())
        }
        Err(message) => {
            eprintln!("certfuzz-rust: {message}");
            ExitCode::from(2)
        }
    }
}

/// The corpus run: the parse operation over the files of a directory, with
/// the corpus report and export.
fn main_corpus(options: &Options, suppress: &[CauseFile], start: Instant) -> ExitCode {
    let unreproduced = Unreproduced::default();
    let stats = Stats::default();
    let run = match run_corpus(options, &unreproduced, &stats) {
        Ok(run) => run,
        Err(message) => {
            eprintln!("certfuzz-rust: {message}");
            return ExitCode::from(2);
        }
    };
    if options.stats {
        eprint!(
            "{}",
            render_stats(&stats, start.elapsed(), run.report.inputs)
        );
    }
    let triage = run.matrix.as_ref().map(|m| triage(m, "", suppress));
    print!(
        "{}",
        triage
            .as_ref()
            .map_or_else(String::new, |t| render_triage(t, &[]))
    );
    print!("{}", render_corpus(&run));
    print!("{}", render_unreproduced(&unreproduced));
    if let Err(message) = write_outputs(options, run.matrix.as_ref(), triage.as_ref()) {
        eprintln!("certfuzz-rust: {message}");
        return ExitCode::from(2);
    }
    if let Some(dir) = &options.der_out {
        match export_corpus(dir, &run) {
            Ok(written) => eprintln!(
                "certfuzz-rust: wrote {written} replay files to {}",
                dir.display()
            ),
            Err(message) => {
                eprintln!("certfuzz-rust: {message}");
                return ExitCode::from(2);
            }
        }
    }
    exit_status(triage.as_ref())
}

/// The path differential: like the parse and verify run, with the path
/// report and export.
fn main_path(options: &Options, suppress: &[CauseFile], start: Instant) -> ExitCode {
    let unreproduced = Unreproduced::default();
    let stats = Stats::default();
    let (report, matrix, live, limbo) = match run_path_live(options, &unreproduced, &stats) {
        Ok(run) => (run.report, run.matrix, run.live, run.limbo),
        Err(message) => {
            eprintln!("certfuzz-rust: {message}");
            return ExitCode::from(2);
        }
    };
    if options.stats {
        eprint!("{}", render_stats(&stats, start.elapsed(), report.cases));
        eprint!("{}", render_path_stats(&report));
    }
    let triage = matrix
        .as_ref()
        .map(|m| triage(m, &options.kind.config_name(), suppress));
    let mut shrunk = match (live, &triage) {
        (Some(mut live), Some(triage)) => shrink_new_path(
            &mut live,
            &unreproduced,
            options.seed,
            triage
                .classification
                .as_ref()
                .map_or(&[][..], |c| &c.new[..]),
            options.shrink_calls,
            options.shrink_secs,
        ),
        _ => Vec::new(),
    };
    if let Some(dir) = &options.der_out
        && let Err(message) = write_shrunk(dir, &mut shrunk)
    {
        eprintln!("certfuzz-rust: {message}");
        return ExitCode::from(2);
    }
    print!(
        "{}",
        triage
            .as_ref()
            .map_or_else(String::new, |t| render_triage(t, &shrunk))
    );
    if let Some(limbo) = &limbo {
        print!("{}", render_limbo(limbo));
    }
    print!("{}", render_path(options, &report, options.show_choices));
    print!("{}", render_unreproduced(&unreproduced));
    if let Err(message) = write_outputs(options, matrix.as_ref(), triage.as_ref()) {
        eprintln!("certfuzz-rust: {message}");
        return ExitCode::from(2);
    }
    if let Some(dir) = &options.der_out {
        match export_path(dir, &report) {
            Ok(written) => eprintln!(
                "certfuzz-rust: wrote {written} examples to {}",
                dir.display()
            ),
            Err(message) => {
                eprintln!("certfuzz-rust: {message}");
                return ExitCode::from(2);
            }
        }
    }
    exit_status(triage.as_ref())
}

/// Writes the matrix and the causes file that the options ask for.
fn write_outputs(
    options: &Options,
    matrix: Option<&Matrix>,
    triage: Option<&Triage>,
) -> Result<(), String> {
    if let (Some(path), Some(matrix)) = (&options.matrix, matrix) {
        write_matrix(path, matrix)?;
        eprintln!("certfuzz-rust: wrote the matrix to {}", path.display());
    }
    if let (Some(path), Some(triage)) = (&options.causes_out, triage) {
        write_causes(path, &triage.causes.file())?;
        eprintln!("certfuzz-rust: wrote the causes to {}", path.display());
    }
    Ok(())
}

/// 1 if `--suppress` was given and the run has a new cause, else 0 (any error
/// is 2, as a usage error always was).
fn exit_status(triage: Option<&Triage>) -> ExitCode {
    if triage.is_some_and(Triage::has_new) {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

/// The handshakes of the selected targets, one line each.
fn listed(options: &Options) -> Result<String, String> {
    let differential = differential_for(options, &Unreproduced::default(), &Stats::default())?;
    Ok(describe(&differential.handshakes()))
}
