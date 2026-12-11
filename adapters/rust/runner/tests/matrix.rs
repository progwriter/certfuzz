// SPDX-License-Identifier: Apache-2.0
//! `--matrix`: the results matrix of the parse and verify run, over the Rust
//! adapters, as JSON.

use std::path::PathBuf;
use std::process::Command;

use certfuzz::diff::{CONFORMING, FORMAT, MatrixOp};
use certfuzz_rust::{Options, run_with_matrix, write_matrix};

fn options(matrix: &str, cases: u64) -> Options {
    let mut options = Options::parse(
        [
            "--seed",
            "1",
            "--cases",
            &cases.to_string(),
            "--matrix",
            matrix,
        ]
        .map(str::to_owned),
    )
    .expect("options");
    options.targets = vec!["rust".to_owned()];
    options
}

fn out(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name)
}

#[test]
fn the_flag_is_read_and_without_it_there_is_no_matrix() {
    assert_eq!(
        options("m.json", 1).matrix.as_deref(),
        Some(std::path::Path::new("m.json"))
    );
    let mut options = options("m.json", 1);
    options.matrix = None;
    assert!(run_with_matrix(&options).expect("runs").matrix.is_none());
}

#[test]
fn the_matrix_counts_every_case_for_every_target_and_is_the_same_twice() {
    let path = out("matrix-a.json");
    let options = options(path.to_str().expect("utf-8"), 80);
    let run = run_with_matrix(&options).expect("runs");
    let (names, report) = (run.names, run.report);
    let matrix = run.matrix.expect("a matrix was asked for");
    assert_eq!(matrix.format, FORMAT);
    assert_eq!(matrix.cases, report.cases);
    assert_eq!(matrix.seed, 1);
    let mut sorted = names.clone();
    sorted.sort();
    let targets: Vec<_> = matrix.targets.iter().map(|t| t.name.clone()).collect();
    assert_eq!(targets, sorted);
    let conforming = &matrix.rows[CONFORMING];
    assert!(conforming.cases > 0);
    for target in &names {
        let cell = &conforming.cells[&(target.clone(), MatrixOp::Parse)];
        let counted = cell.counts.accept
            + cell.counts.reject.values().sum::<u64>()
            + cell.counts.excused
            + cell.counts.gated
            + cell.counts.unsupported;
        assert_eq!(counted, conforming.cases, "{target}");
    }
    // Every case counts in a row, so the cases of the rows cover the run.
    assert!(matrix.rows.values().map(|r| r.cases).sum::<u64>() >= matrix.cases);
    assert!(
        matrix
            .rows
            .values()
            .flat_map(|r| r.cells.values())
            .all(|c| c.flags.is_empty() == c.example_case.is_none())
    );

    write_matrix(&path, &matrix).expect("writes");
    let first = std::fs::read_to_string(&path).expect("reads");
    let again = run_with_matrix(&options).expect("runs again").matrix;
    write_matrix(&path, &again.expect("a matrix")).expect("writes");
    assert_eq!(first, std::fs::read_to_string(&path).expect("reads"));
    let json: serde_json::Value = serde_json::from_str(&first).expect("json");
    assert_eq!(json["format"], 1);
    assert_eq!(json["cases"], report.cases);
    assert_eq!(json["targets"].as_array().map(Vec::len), Some(names.len()));
    assert!(first.ends_with("}\n"));
}

#[test]
fn a_path_profile_is_refused() {
    let path = out("matrix-path.json");
    let output = Command::new(env!("CARGO_BIN_EXE_certfuzz-rust"))
        .args(["--profile", "chain", "--cases", "1", "--matrix"])
        .arg(&path)
        .output()
        .expect("runs");
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("--matrix is for the parse and verify")
    );
    assert!(!path.exists());
}
