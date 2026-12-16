// SPDX-License-Identifier: Apache-2.0
//! `--matrix`: the results matrix of the parse and verify run and of the path run,
//! over the Rust adapters, as JSON.

use std::path::PathBuf;
use std::process::Command;

use certfuzz::diff::{CONFORMING, FORMAT, MatrixOp};
use certfuzz::pki::{ChainProfile, KeyKind};
use certfuzz_run::{
    Options, Stats, Unreproduced, run_path_with_matrix, run_with_matrix, wants_path, write_matrix,
};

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

/// The sections of every path cell cover what its target answered.
fn check_path_cells(matrix: &certfuzz::diff::Matrix) -> u64 {
    let mut answered = 0;
    for row in matrix.rows.values() {
        for cell in row.cells.values() {
            assert_eq!(cell.op, MatrixOp::Path);
            let path = cell.path.as_ref().expect("a path cell");
            let counts = &cell.counts;
            let answers = counts.accept + counts.reject.values().sum::<u64>();
            assert_eq!(path.agree + path.disagree + path.undecided, answers);
            assert_eq!(
                path.disagree,
                path.unexplained + path.flagged + path.explained
            );
            assert!(path.model_mismatch <= path.agree);
            assert_eq!(counts.excused, 0);
            assert_eq!(
                cell.flags.is_empty(),
                cell.example_case.is_none(),
                "{} {}",
                row.id,
                cell.target
            );
            answered += answers;
        }
    }
    answered
}

#[test]
fn the_path_matrix_counts_every_chain_case_for_every_path_target_and_is_the_same_twice() {
    let path = out("matrix-path-a.json");
    let profile = format!(
        "{};violations-max=2",
        ChainProfile::new(vec![KeyKind::Ed25519])
            .expect("kinds")
            .config()
    );
    let mut options = Options::parse(
        [
            "--profile",
            &profile,
            "--seed",
            "3",
            "--cases",
            "60",
            "--matrix",
            path.to_str().expect("utf-8"),
        ]
        .map(str::to_owned),
    )
    .expect("options");
    options.targets = vec!["rust".to_owned()];
    assert!(wants_path(&options).expect("path"));
    let (names, report, matrix) =
        run_path_with_matrix(&options, &Unreproduced::default(), &Stats::default()).expect("runs");
    let matrix = matrix.expect("a matrix was asked for");
    // x509-parser and x509-cert have no path validation and no column.
    assert_eq!(names, ["rustls-webpki"]);
    let targets: Vec<_> = matrix.targets.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(targets, ["rustls-webpki"]);
    assert_eq!((matrix.cases, matrix.seed), (report.cases, 3));
    assert_eq!(matrix.profile, profile);
    assert!(report.cases > 0);
    assert!(check_path_cells(&matrix) > 0);
    assert!(matrix.rows.values().map(|r| r.cases).sum::<u64>() >= matrix.cases);
    // The groups a cell counts are the groups of the report.
    let total: u64 = matrix
        .rows
        .values()
        .flat_map(|r| r.cells.values())
        .map(|c| c.groups)
        .sum();
    assert!(report.groups.is_empty() || total > 0);

    write_matrix(&path, &matrix).expect("writes");
    let first = std::fs::read_to_string(&path).expect("reads");
    let again = run_path_with_matrix(&options, &Unreproduced::default(), &Stats::default())
        .expect("runs again")
        .2;
    write_matrix(&path, &again.expect("a matrix")).expect("writes");
    assert_eq!(first, std::fs::read_to_string(&path).expect("reads"));
    let json: serde_json::Value = serde_json::from_str(&first).expect("json");
    assert_eq!(json["format"], 1);
    let cell = json["rows"]
        .as_array()
        .expect("rows")
        .iter()
        .flat_map(|r| r["cells"].as_array().expect("cells"))
        .next()
        .expect("a cell");
    assert_eq!(cell["op"], "path");
    assert!(cell["path"]["agree"].is_u64());
}

#[test]
fn the_bettertls_cases_count_in_the_path_matrix_by_their_place() {
    let mut options =
        Options::parse(["--profile", "bettertls", "--matrix", "unused.json"].map(str::to_owned))
            .expect("options");
    options.targets = vec!["rust".to_owned()];
    let (_, report, matrix) =
        run_path_with_matrix(&options, &Unreproduced::default(), &Stats::default()).expect("runs");
    let matrix = matrix.expect("a matrix");
    assert_eq!((matrix.cases, report.cases), (36, 36));
    assert_eq!(matrix.profile, "bettertls;kind=ed25519");
    assert!(check_path_cells(&matrix) > 0);
    let examples = matrix
        .rows
        .values()
        .flat_map(|r| r.cells.values())
        .filter_map(|c| c.example_case);
    assert!(examples.into_iter().all(|n| n < 36));
}

#[test]
fn without_the_flag_a_path_run_has_no_matrix() {
    let options =
        Options::parse(["--profile", "chain", "--cases", "3"].map(str::to_owned)).expect("options");
    let mut options = options;
    options.targets = vec!["rust".to_owned()];
    let run =
        run_path_with_matrix(&options, &Unreproduced::default(), &Stats::default()).expect("runs");
    assert!(run.2.is_none());
}

#[test]
fn the_binary_writes_the_matrix_of_a_path_profile() {
    let path = out("matrix-path-bin.json");
    let _ = std::fs::remove_file(&path);
    let output = Command::new(env!("CARGO_BIN_EXE_certfuzz-run"))
        .args(["run", "--profile", "chain", "--cases", "10", "--matrix"])
        .arg(&path)
        .output()
        .expect("runs");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).expect("written")).expect("json");
    assert_eq!(json["format"], 1);
    assert!(
        json["profile"]
            .as_str()
            .is_some_and(|p| p.starts_with("chain;"))
    );
}
