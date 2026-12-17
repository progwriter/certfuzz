// SPDX-License-Identifier: Apache-2.0
//! The `certfuzz` binary: prints what [`certfuzz::cli::run`] returns and sets
//! the exit status (0, or 2 for any error).

use std::io::Write;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match certfuzz::cli::run(args) {
        Ok(output) => {
            let _ = std::io::stderr().write_all(output.stderr.as_bytes());
            match std::io::stdout().write_all(output.stdout.as_bytes()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("certfuzz: stdout: {e}");
                    ExitCode::from(2)
                }
            }
        }
        Err(error) => {
            let _ = std::io::stderr().write_all(error.notes.as_bytes());
            eprintln!("certfuzz: {error}\n{}", error.hint());
            ExitCode::from(2)
        }
    }
}
