// SPDX-License-Identifier: Apache-2.0
//! The `limbo` profile over the Rust adapters: the x509-limbo testcases of
//! the pinned file, which `cargo xtask fetch-limbo` downloads (the tests
//! that need it pass without running when it is missing), and of small
//! files written here.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use certfuzz::diff::CauseFlag;
use certfuzz_run::read_causes;

fn out(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name)
}

fn runner(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_certfuzz-run"))
        .arg("run")
        .args(args)
        .output()
        .expect("runs")
}

fn replayer(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_certfuzz-run"))
        .arg("replay")
        .args(args)
        .output()
        .expect("runs")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn pinned() -> Option<PathBuf> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../target/limbo/limbo.json");
    path.exists().then_some(path)
}

fn text(path: &Path) -> &str {
    path.to_str().expect("a UTF-8 path")
}

/// A testcase of the schema that is skipped before its certificates are
/// read, so that they can be empty.
fn skipped_testcase(id: &str, kind: &str, crls: &str) -> String {
    format!(
        r#"{{"id": "{id}", "validation_kind": "{kind}", "trusted_certs": [], "untrusted_intermediates": [],
        "peer_certificate": "", "validation_time": null, "expected_result": "FAILURE",
        "expected_peer_name": null, "max_chain_depth": null, "crls": {crls}}}"#
    )
}

#[test]
fn the_limbo_flag_takes_a_file_and_needs_a_value() {
    let read = |args: &[&str]| certfuzz_run::Options::parse(args.iter().map(|s| (*s).to_owned()));
    assert_eq!(
        read(&["--limbo", "/x/limbo.json"]).unwrap().limbo,
        Some(PathBuf::from("/x/limbo.json"))
    );
    assert_eq!(read(&[]).unwrap().limbo, None);
    assert!(read(&["--limbo"]).is_err());
}

#[test]
fn the_skipped_testcases_are_counted_by_reason() {
    let json = format!(
        r#"{{"version": 1, "testcases": [{}, {}, {}, {}]}}"#,
        skipped_testcase("a::1", "CLIENT", "[]"),
        skipped_testcase("a::2", "CLIENT", "[]"),
        skipped_testcase("a::3", "SERVER", r#"["crl"]"#),
        skipped_testcase("b::4", "CLIENT", "[]"),
    );
    let file = out("limbo-skips.json");
    std::fs::write(&file, json).unwrap();
    let output = runner(&["--profile", "limbo;id=a::", "--limbo", text(&file)]);
    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(
        text.contains(
            "limbo: 3 testcases selected, 0 run, 3 skipped: crl 1, client-validation 2\n"
        ),
        "{text}"
    );
    assert!(text.contains("path profile limbo;id=a:: "), "{text}");
    assert!(text.contains(": 0 cases"), "{text}");
}

#[test]
fn a_missing_or_malformed_file_is_an_error_that_says_what_to_do() {
    let missing = out("limbo-missing.json");
    let _ = std::fs::remove_file(&missing);
    let output = runner(&["--profile", "limbo", "--limbo", text(&missing)]);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        stderr(&output).contains("cargo xtask fetch-limbo"),
        "{}",
        stderr(&output)
    );
    let bad = out("limbo-bad.json");
    std::fs::write(&bad, "{").unwrap();
    let output = runner(&["--profile", "limbo", "--limbo", text(&bad)]);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        stderr(&output).contains("limbo-bad.json: limbo.json:"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn a_replay_of_an_id_that_the_file_does_not_have_is_an_error() {
    let file = out("limbo-empty.json");
    std::fs::write(&file, r#"{"version": 1, "testcases": []}"#).unwrap();
    let replay = out("limbo-unknown.replay");
    std::fs::write(
        &replay,
        "certfuzz_version=0\nprofile=limbo;id=a::1\npool_seed=0\nchoices=\n",
    )
    .unwrap();
    let output = replayer(&[text(&replay), "--limbo", text(&file)]);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        stderr(&output).contains("no testcase a::1 that can run"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn some_of_the_pinned_testcases_run_and_replay_by_id() {
    let Some(_) = pinned() else {
        return;
    };
    let causes = out("limbo-pathlen.causes.json");
    let output = runner(&[
        "--profile",
        "limbo;id=pathlen::",
        "--causes-out",
        text(&causes),
    ]);
    assert!(output.status.success(), "{}", stderr(&output));
    let report = stdout(&output);
    let selected = report
        .lines()
        .find(|l| l.starts_with("limbo: "))
        .expect("the skip line");
    assert!(selected.contains(" run, "), "{report}");
    assert!(
        report.contains("path profile limbo;id=pathlen:: "),
        "{report}"
    );
    let file = read_causes(&causes).unwrap();
    assert_eq!(file.profile, "limbo;id=pathlen::");
    assert!(file.causes.iter().all(|c| c.row.starts_with("pathlen::")));
    assert!(
        file.causes
            .iter()
            .all(|c| c.flag == CauseFlag::PathUnexplained)
    );
    let replay = out("limbo-one.replay");
    std::fs::write(
        &replay,
        "certfuzz_version=0\nprofile=limbo;id=pathlen::max-chain-depth-0\npool_seed=0\nchoices=\n",
    )
    .unwrap();
    let output = replayer(&[text(&replay)]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stdout(&output).contains(": 1 cases"), "{}", stdout(&output));
}

#[test]
fn an_unreadable_testcase_is_counted_and_named_and_does_not_stop_the_run() {
    let bad = skipped_testcase("a::1", "SERVER", "[]").replace(
        r#""peer_certificate": """#,
        r#""peer_certificate": "not pem""#,
    );
    let json = format!(
        r#"{{"version": 1, "testcases": [{bad}, {}]}}"#,
        skipped_testcase("a::2", "CLIENT", "[]")
    );
    let file = out("limbo-unreadable.json");
    std::fs::write(&file, json).unwrap();
    let output = runner(&["--profile", "limbo", "--limbo", text(&file)]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        stdout(&output).contains(
            "2 testcases selected, 0 run, 2 skipped: client-validation 1, unreadable 1\n"
        ),
        "{}",
        stdout(&output)
    );
    assert!(
        stderr(&output).contains("limbo testcase a::1 is unreadable: bad PEM"),
        "{}",
        stderr(&output)
    );
}

/// A testcase that is run: its certificates are not certificates, so every
/// target rejects it and the finding against its SUCCESS is exported.
fn synthetic_file(leaf_pem_body: &str) -> String {
    format!(
        r#"{{"version": 1, "testcases": [{{"id": "synthetic::one", "validation_kind": "SERVER",
        "trusted_certs": ["-----BEGIN CERTIFICATE-----\nMAMCAQA=\n-----END CERTIFICATE-----"],
        "untrusted_intermediates": [],
        "peer_certificate": "-----BEGIN CERTIFICATE-----\n{leaf_pem_body}\n-----END CERTIFICATE-----",
        "validation_time": "2024-01-01T00:00:00Z", "expected_result": "SUCCESS",
        "expected_peer_name": {{"kind": "DNS", "value": "example.com"}}, "max_chain_depth": null,
        "crls": []}}]}}"#
    )
}

#[test]
fn an_exported_limbo_example_replays_without_a_version_warning_and_only_against_the_same_certificates()
 {
    let file = out("limbo-synthetic.json");
    std::fs::write(&file, synthetic_file("MAMCAQE=")).unwrap();
    let dir = out("limbo-export");
    let _ = std::fs::remove_dir_all(&dir);
    let output = runner(&[
        "--profile",
        "limbo",
        "--limbo",
        text(&file),
        "--der-out",
        text(&dir),
    ]);
    assert!(output.status.success(), "{}", stderr(&output));
    let replay = dir.join("000.replay");
    assert!(
        replay.exists(),
        "an example is exported: {}",
        stdout(&output)
    );
    let recorded = std::fs::read_to_string(&replay).unwrap();
    assert!(recorded.contains("\ncerts_sha256="), "{recorded}");
    let output = replayer(&[text(&replay), "--limbo", text(&file)]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        !stderr(&output).contains("written by certfuzz"),
        "{}",
        stderr(&output)
    );
    // Another version of the corpus under the same id; the files beside
    // the replay file play no part.
    std::fs::remove_file(dir.join("000.0.der")).unwrap();
    let other = out("limbo-synthetic-other.json");
    std::fs::write(&other, synthetic_file("MAMCAQI=")).unwrap();
    let output = replayer(&[text(&replay), "--limbo", text(&other)]);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        stderr(&output).contains("differ from those the replay was written for"),
        "{}",
        stderr(&output)
    );
    // A replay of another certfuzz version warns and still runs.
    let old = recorded.replace(
        recorded.lines().next().unwrap(),
        "certfuzz_version=0.0.0-other",
    );
    let old_replay = out("limbo-old.replay");
    std::fs::write(&old_replay, old).unwrap();
    let output = replayer(&[text(&old_replay), "--limbo", text(&file)]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("the replay was written by certfuzz 0.0.0-other"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn the_limbo_counts_are_in_the_json_report() {
    let json = format!(
        r#"{{"version": 1, "testcases": [{}, {}, {}, {}]}}"#,
        skipped_testcase("a::1", "CLIENT", "[]"),
        skipped_testcase("a::2", "CLIENT", "[]"),
        skipped_testcase("a::3", "SERVER", r#"["crl"]"#),
        skipped_testcase("b::4", "CLIENT", "[]"),
    );
    let file = out("limbo-json.json");
    std::fs::write(&file, json).unwrap();
    let args = ["--profile", "limbo;id=a::", "--limbo", text(&file)];
    let with = |format: &str| {
        let output = runner(&[&args[..], &["--format", format]].concat());
        assert!(output.status.success(), "{}", stderr(&output));
        output
    };
    let output = with("json");
    assert_eq!(output.stdout, with("json").stdout);
    let doc: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(doc["report"], "path");
    assert_eq!(doc["run"]["profile"], "limbo;id=a::");
    assert!(doc["run"]["kind"].is_null());
    assert_eq!(doc["run"]["limbo"], text(&file));
    assert_eq!(doc["limbo"]["selected"], 3);
    assert_eq!(doc["limbo"]["run"], 0);
    assert_eq!(
        doc["limbo"]["skipped"],
        serde_json::json!([
            {"reason": "crl", "count": 1},
            {"reason": "client-validation", "count": 2},
        ])
    );
    assert!(
        stdout(&with("text")).contains(
            "limbo: 3 testcases selected, 0 run, 3 skipped: crl 1, client-validation 2\n"
        )
    );
}
