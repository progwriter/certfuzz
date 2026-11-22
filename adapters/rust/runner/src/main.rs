// SPDX-License-Identifier: Apache-2.0
//! The `certfuzz-rust` binary: see the library for what it does.

use std::process::ExitCode;

use certfuzz_rust::{Options, USAGE, describe, render, run, targets};

fn main() -> ExitCode {
    let options = match Options::parse(std::env::args().skip(1)) {
        Ok(options) => options,
        Err(message) => {
            eprintln!("certfuzz-rust: {message}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    if options.list_targets {
        let handshakes: Vec<_> = targets().iter().map(|t| t.handshake()).collect();
        print!("{}", describe(&handshakes));
        return ExitCode::SUCCESS;
    }
    match run(&options) {
        Ok((_, report)) => {
            print!("{}", render(&options, &report, options.show_choices));
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("certfuzz-rust: {message}");
            ExitCode::FAILURE
        }
    }
}
