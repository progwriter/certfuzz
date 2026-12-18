// SPDX-License-Identifier: Apache-2.0
//! The `certfuzz-run` binary: see the library for what it does.

use std::path::Path;
use std::process::ExitCode;
use std::time::Instant;

use certfuzz::diff::{CauseFile, Matrix};
use certfuzz_run::{
    Body, Document, Format, Invocation, MatrixRun, Options, RunMeta, ShrunkCause, Stats, Triage,
    Unreproduced, WriteError, describe, differential_for, export, export_corpus, export_path,
    hint_for, keep_written, parse_command, plan, read_causes, render, render_corpus, render_json,
    render_limbo, render_path, render_path_stats, render_stats, render_triage, render_unreproduced,
    run_corpus, run_path_live, run_with_matrix, selected_workers, shrink_new, shrink_new_path,
    stage_shrunk, triage, wants_corpus, wants_path, write_causes, write_matrix, write_staged,
};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match parse_command(args.clone()) {
        Ok(Invocation::Help(text)) => {
            println!("{text}");
            ExitCode::SUCCESS
        }
        Ok(Invocation::Targets(options)) => list_targets(&options),
        Ok(Invocation::Run(options)) => run(&options, "run"),
        Ok(Invocation::Replay(options)) => run(&options, "replay"),
        Err(message) => fail(&format!("{message}\n{}", hint_for(&args))),
    }
}

/// Reports an error on stderr; every error exits with 2.
fn fail(message: &str) -> ExitCode {
    eprintln!("certfuzz-run: {message}");
    ExitCode::from(2)
}

fn list_targets(options: &Options) -> ExitCode {
    if let Err(message) = plan(options).map(|plan| {
        for note in &plan.skipped {
            eprintln!("certfuzz-run: skipped {note}");
        }
    }) {
        return fail(&message);
    }
    match differential_for(options, &Unreproduced::default(), &Stats::default()) {
        Ok(differential) => {
            print!("{}", describe(&differential.handshakes()));
            ExitCode::SUCCESS
        }
        Err(message) => fail(&message),
    }
}

fn run(options: &Options, command: &'static str) -> ExitCode {
    match plan(options) {
        Ok(plan) => {
            for note in &plan.skipped {
                eprintln!("certfuzz-run: skipped {note}");
            }
        }
        Err(message) => return fail(&message),
    }
    let suppress = match options
        .suppress
        .iter()
        .map(|path| read_causes(path))
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(files) => files,
        Err(message) => return fail(&message),
    };
    let start = Instant::now();
    let result = match wants_corpus(options) {
        Ok(true) => run_corpus_command(options, command, &suppress, start),
        Ok(false) => match wants_path(options) {
            Ok(true) => run_path_command(options, command, &suppress, start),
            Ok(false) => run_parse_command(options, command, &suppress, start),
            Err(message) => Err(message),
        },
        Err(message) => Err(message),
    };
    match result {
        Ok(status) => {
            if options.format == Format::Text {
                print_workers_note(options);
            }
            ExitCode::from(status)
        }
        Err(message) => fail(&message),
    }
}

/// Says how to replay a case of a run that used registered workers: the
/// replay files hold no targets, so `replay` needs the same flags.
fn print_workers_note(options: &Options) {
    let workers = selected_workers(options);
    if workers.is_empty() {
        return;
    }
    let flags: Vec<String> = workers
        .iter()
        .map(|w| format!("--worker {}={}", w.name, w.path.display()))
        .collect();
    println!(
        "replay files hold no targets: replay with the same --targets and --worker flags ({})",
        flags.join(" ")
    );
}

/// The exit status, or an error that stopped the run before any output.
type Finished = Result<u8, String>;

/// The files a run could not write, which it went on without.
#[derive(Default)]
struct Writes {
    errors: Vec<WriteError>,
}

impl Writes {
    fn record<T>(&mut self, path: &Path, result: Result<T, String>) -> Option<T> {
        match result {
            Ok(value) => Some(value),
            Err(error) => {
                self.errors.push(WriteError {
                    path: path.display().to_string(),
                    error,
                });
                None
            }
        }
    }

    /// The matrix and the causes file that the options ask for, and the
    /// shrunk cases staged for `--der-out`.
    fn outputs(
        &mut self,
        options: &Options,
        matrix: Option<&Matrix>,
        triage: Option<&Triage>,
        shrunk: &mut [ShrunkCause],
        staged: &[(String, Vec<u8>)],
    ) {
        if let (Some(path), Some(matrix)) = (&options.matrix, matrix)
            && self.record(path, write_matrix(path, matrix)).is_some()
        {
            eprintln!("certfuzz-run: wrote the matrix to {}", path.display());
        }
        if let (Some(path), Some(triage)) = (&options.causes_out, triage)
            && self
                .record(path, write_causes(path, &triage.causes.file()))
                .is_some()
        {
            eprintln!("certfuzz-run: wrote the causes to {}", path.display());
        }
        if let Some(dir) = &options.der_out {
            let (written, errors) = write_staged(dir, staged);
            self.errors.extend(errors);
            keep_written(shrunk, &written);
        }
    }

    fn export(&mut self, dir: &Path, result: Result<usize, String>, what: &str) {
        if let Some(count) = self.record(dir, result) {
            eprintln!("certfuzz-run: wrote {count} {what} to {}", dir.display());
        }
    }

    /// The exit status: 2 if anything could not be written, else `status`.
    fn status(&self, status: u8) -> u8 {
        if self.errors.is_empty() { status } else { 2 }
    }

    /// Prints the report, then the errors on stderr.
    fn finish(&self, out: &str, status: u8) -> u8 {
        print!("{out}");
        let _ = std::io::Write::flush(&mut std::io::stdout());
        for error in &self.errors {
            eprintln!("certfuzz-run: {}", error.error);
        }
        status
    }
}

/// The parse and verify run (or the replay of one case).
fn run_parse_command(
    options: &Options,
    command: &'static str,
    suppress: &[CauseFile],
    start: Instant,
) -> Finished {
    let MatrixRun {
        report,
        unreproduced,
        stats,
        matrix,
        live,
        meta,
        ..
    } = run_with_matrix(options)?;
    if options.stats {
        eprint!("{}", render_stats(&stats, start.elapsed(), report.cases));
    }
    let triage = matrix
        .as_ref()
        .map(|m| triage(m, &options.kind.config_name(), suppress));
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
    let staged = options
        .der_out
        .as_ref()
        .map(|_| stage_shrunk(&mut shrunk))
        .unwrap_or_default();
    let mut writes = Writes::default();
    writes.outputs(
        options,
        matrix.as_ref(),
        triage.as_ref(),
        &mut shrunk,
        &staged,
    );
    if let Some(dir) = &options.der_out {
        writes.export(dir, export(dir, &report), "examples");
    }
    let status = writes.status(exit_status(triage.as_ref()));
    let out = match options.format {
        Format::Text => format!(
            "{}{}{}",
            triage
                .as_ref()
                .map_or_else(String::new, |t| render_triage(t, &shrunk)),
            render(options, &meta, &report, options.show_choices),
            render_unreproduced(&unreproduced)
        ),
        Format::Json => json(
            options,
            command,
            &meta,
            Body::ParseVerify(&report),
            triage.as_ref(),
            &shrunk,
            &unreproduced,
            &writes.errors,
            status,
        )?,
    };
    Ok(writes.finish(&out, status))
}

/// The corpus run: the parse operation over the files of a directory, with
/// the corpus report and export.
fn run_corpus_command(
    options: &Options,
    command: &'static str,
    suppress: &[CauseFile],
    start: Instant,
) -> Finished {
    let unreproduced = Unreproduced::default();
    let stats = Stats::default();
    let run = run_corpus(options, &unreproduced, &stats)?;
    if options.stats {
        eprint!(
            "{}",
            render_stats(&stats, start.elapsed(), run.report.inputs)
        );
    }
    let triage = run.matrix.as_ref().map(|m| triage(m, "", suppress));
    let mut writes = Writes::default();
    writes.outputs(options, run.matrix.as_ref(), triage.as_ref(), &mut [], &[]);
    if let Some(dir) = &options.der_out {
        writes.export(dir, export_corpus(dir, &run), "replay files");
    }
    let status = writes.status(exit_status(triage.as_ref()));
    let out = match options.format {
        Format::Text => format!(
            "{}{}{}",
            triage
                .as_ref()
                .map_or_else(String::new, |t| render_triage(t, &[])),
            render_corpus(&run),
            render_unreproduced(&unreproduced)
        ),
        Format::Json => json(
            options,
            command,
            &run.meta,
            Body::Corpus(&run),
            triage.as_ref(),
            &[],
            &unreproduced,
            &writes.errors,
            status,
        )?,
    };
    Ok(writes.finish(&out, status))
}

/// The path differential: like the parse and verify run, with the path
/// report and export.
fn run_path_command(
    options: &Options,
    command: &'static str,
    suppress: &[CauseFile],
    start: Instant,
) -> Finished {
    let unreproduced = Unreproduced::default();
    let stats = Stats::default();
    let run = run_path_live(options, &unreproduced, &stats)?;
    let (report, matrix, live, limbo, meta) =
        (run.report, run.matrix, run.live, run.limbo, run.meta);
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
    let staged = options
        .der_out
        .as_ref()
        .map(|_| stage_shrunk(&mut shrunk))
        .unwrap_or_default();
    let mut writes = Writes::default();
    writes.outputs(
        options,
        matrix.as_ref(),
        triage.as_ref(),
        &mut shrunk,
        &staged,
    );
    if let Some(dir) = &options.der_out {
        writes.export(dir, export_path(dir, &report), "examples");
    }
    let status = writes.status(exit_status(triage.as_ref()));
    let out = match options.format {
        Format::Text => format!(
            "{}{}{}{}",
            triage
                .as_ref()
                .map_or_else(String::new, |t| render_triage(t, &shrunk)),
            limbo.as_ref().map_or_else(String::new, render_limbo),
            render_path(options, &meta, &report, options.show_choices),
            render_unreproduced(&unreproduced)
        ),
        Format::Json => json(
            options,
            command,
            &meta,
            Body::Path(&report, limbo.as_ref()),
            triage.as_ref(),
            &shrunk,
            &unreproduced,
            &writes.errors,
            status,
        )?,
    };
    Ok(writes.finish(&out, status))
}

#[expect(clippy::too_many_arguments, reason = "the parts of one document")]
fn json(
    options: &Options,
    command: &'static str,
    meta: &RunMeta,
    body: Body<'_>,
    triage: Option<&Triage>,
    shrunk: &[ShrunkCause],
    unreproduced: &Unreproduced,
    write_errors: &[WriteError],
    exit_status: u8,
) -> Result<String, String> {
    render_json(&Document {
        command,
        options,
        meta,
        body,
        triage,
        shrunk,
        unreproduced,
        exit_status,
        write_errors,
    })
}

/// 1 if `--suppress` was given and the run has a new cause, else 0 (any error
/// is 2, as a usage error always was).
fn exit_status(triage: Option<&Triage>) -> u8 {
    u8::from(triage.is_some_and(Triage::has_new))
}
