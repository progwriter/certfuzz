// SPDX-License-Identifier: Apache-2.0
//! `--format json`: the document parses, its numbers are those of the text
//! report, and it is the same bytes every time.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::{Command, Output};

use serde_json::Value;

fn out(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name)
}

fn certfuzz_run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_certfuzz-run"))
        .args(args)
        .output()
        .expect("runs")
}

/// The JSON document and the text report of the same arguments; the JSON is
/// asked for twice and must be the same bytes.
fn both(args: &[&str]) -> (Value, String, i32) {
    let with = |format: &str| -> Output {
        let mut full = args.to_vec();
        full.extend(["--format", format]);
        certfuzz_run(&full)
    };
    let json = with("json");
    let again = with("json");
    let text = with("text");
    assert_eq!(
        json.stdout, again.stdout,
        "two runs of {args:?} differ in their JSON"
    );
    assert_eq!(json.status.code(), text.status.code(), "{args:?}");
    let code = json.status.code().expect("an exit status");
    let value: Value = serde_json::from_slice(&json.stdout).unwrap_or_else(|e| {
        panic!(
            "{args:?}: not JSON: {e}\n{}",
            String::from_utf8_lossy(&json.stderr)
        )
    });
    (value, String::from_utf8(text.stdout).expect("UTF-8"), code)
}

/// The per-target count lines of the text report: `(target, op)` to the
/// counts by name.
fn text_counts(text: &str) -> BTreeMap<(String, String), BTreeMap<String, u64>> {
    let mut counts = BTreeMap::new();
    for line in text.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        let Some(accept) = words.iter().position(|w| *w == "accept") else {
            continue;
        };
        if accept != 2 {
            continue;
        }
        let mut map = BTreeMap::new();
        let mut at = accept;
        while at + 1 < words.len() {
            let (name, skip) = if words[at] == "not" {
                ("not_run", 2)
            } else {
                (words[at], 1)
            };
            map.insert(name.to_owned(), words[at + skip].parse().expect("a count"));
            at += skip + 1;
        }
        counts.insert((words[0].to_owned(), words[1].to_owned()), map);
    }
    counts
}

/// `title: G groups, F findings` lines of the text report.
fn text_sections(text: &str) -> BTreeMap<String, (u64, u64)> {
    text.lines()
        .filter_map(|line| {
            let (title, rest) = line.split_once(": ")?;
            let words: Vec<&str> = rest.split_whitespace().collect();
            let [groups, "groups,", findings, "findings"] = words[..] else {
                return None;
            };
            Some((
                title.to_owned(),
                (groups.parse().ok()?, findings.parse().ok()?),
            ))
        })
        .collect()
}

fn number(value: &Value, path: &str) -> u64 {
    path.split('.')
        .fold(value, |v, key| &v[key])
        .as_u64()
        .unwrap_or_else(|| panic!("{path} is not a number in {value}"))
}

/// What every document has, whatever the run.
fn check_envelope(doc: &Value, command: &str, report: &str) {
    assert_eq!(doc["format"], 1);
    assert_eq!(doc["command"], command);
    assert_eq!(doc["report"], report);
    assert_eq!(doc["certfuzz_version"], certfuzz::VERSION);
    let targets = doc["targets"].as_array().expect("targets");
    assert!(!targets.is_empty());
    for target in targets {
        for key in ["name", "version", "build"] {
            assert!(target[key].is_string(), "{target}");
        }
        assert!(target["contract_version"].is_u64());
    }
    for key in [
        "run",
        "counts",
        "sections",
        "limbo",
        "corpus",
        "triage",
        "shrunk",
        "unreproduced",
        "exit_status",
    ] {
        assert!(doc.get(key).is_some(), "no {key} in {doc}");
    }
}

fn check_counts(doc: &Value, text: &str, ops: &[&str]) {
    let counts = text_counts(text);
    let mut seen = 0;
    for target in doc["counts"]["targets"].as_array().expect("targets") {
        let name = target["target"].as_str().expect("a name");
        for op in ops {
            let expected = &counts[&(name.to_owned(), (*op).to_owned())];
            for (key, n) in expected {
                assert_eq!(target[op][key], *n, "{name} {op} {key}\n{text}");
            }
            seen += 1;
        }
    }
    assert_eq!(seen, counts.len(), "{text}");
}

fn check_sections(doc: &Value, text: &str, titles: &[(&str, &str)]) {
    let sections = text_sections(text);
    for (title, name) in titles {
        let (groups, findings) = sections[*title];
        assert_eq!(number(doc, &format!("sections.{name}.groups")), groups);
        assert_eq!(number(doc, &format!("sections.{name}.findings")), findings);
        assert_eq!(
            doc["sections"][name]["list"]
                .as_array()
                .expect("list")
                .len() as u64,
            groups
        );
    }
}

/// The first line of the text report, which names the run.
fn header(text: &str) -> &str {
    text.lines().next().expect("a header")
}

/// The structured fields of every group and every observation of a
/// document, against the text they accompany.
fn check_structure(doc: &Value) {
    let classes = [
        "split",
        "field",
        "crash",
        "timeout",
        "resource",
        "violation",
        "path-expectation",
        "invalid-chain",
        "model-mismatch",
    ];
    let mut groups = 0;
    for section in doc["sections"].as_object().expect("sections").values() {
        for group in section["list"].as_array().expect("list") {
            groups += 1;
            let class = group["class"].as_str().expect("a class");
            assert!(classes.contains(&class), "{group}");
            let kind = group["kind"].as_str().unwrap();
            assert!(
                kind.starts_with(class)
                    || class == "path-expectation"
                    || class == "invalid-chain"
                    || class == "model-mismatch",
                "{kind} {class}"
            );
            assert!(group["op"].is_string(), "{group}");
            assert_eq!(group["field"].is_string(), class == "field", "{group}");
            assert_eq!(group["detail"].is_string(), class == "violation", "{group}");
            for partition in group["partitions"].as_array().unwrap() {
                for target in partition["example"]["targets"].as_array().unwrap() {
                    check_observation(target);
                }
            }
        }
    }
    assert!(groups > 0, "nothing to check");
}

fn check_observation(target: &Value) {
    let verdict = target["verdict"].as_str().expect("a verdict");
    let observed = target["observed"].as_str().expect("the text");
    let known = [
        "accept",
        "reject",
        "unsupported",
        "skipped",
        "crash",
        "timeout",
        "resource",
        "violation",
        "not_run",
    ];
    assert!(known.contains(&verdict), "{target}");
    assert!(
        observed.starts_with(&verdict.replace('_', " ")),
        "{verdict} {observed}"
    );
    assert_eq!(
        target["reject_class"].is_string(),
        verdict == "reject",
        "{target}"
    );
    if let Some(class) = target["reject_class"].as_str() {
        assert!(
            observed
                .to_lowercase()
                .starts_with(&format!("reject {class}")),
            "{class} {observed}"
        );
    }
}

const PARSE_VERIFY_SECTIONS: [(&str, &str); 3] = [
    ("divergences", "divergences"),
    ("crashes", "crashes"),
    ("violations", "violations"),
];

const PATH_SECTIONS: [(&str, &str); 4] = [
    ("unexplained divergences", "unexplained"),
    (
        "flagged divergences (feature-only or model undetermined)",
        "flagged",
    ),
    ("explained divergences", "explained"),
    ("crashes", "crashes"),
];

#[test]
fn a_generated_parse_and_verify_run_matches_its_text_report() {
    let (doc, text, code) = both(&[
        "run",
        "--profile",
        "rfc5280",
        "--cases",
        "60",
        "--seed",
        "1",
    ]);
    assert_eq!(code, 0);
    check_envelope(&doc, "run", "parse-verify");
    assert_eq!(doc["run"]["profile"], "rfc5280");
    assert_eq!(doc["run"]["kind"], "ed25519");
    assert_eq!(doc["run"]["violations"], "random");
    assert_eq!(doc["run"]["seed"], 1);
    assert_eq!(doc["run"]["cases"], 60);
    assert_eq!(number(&doc, "counts.cases"), 60);
    assert!(text.contains("60 cases"), "{text}");
    check_counts(&doc, &text, &["parse", "verify"]);
    check_sections(&doc, &text, &PARSE_VERIFY_SECTIONS);
    assert!(
        number(&doc, "sections.divergences.groups") > 0,
        "the run has nothing to compare:\n{text}"
    );
    let group = &doc["sections"]["divergences"]["list"][0];
    assert!(group["kind"].is_string() && group["labels"].is_array());
    let partition = &group["partitions"][0];
    assert!(partition["classes"].as_array().expect("classes").len() >= 2);
    assert!(partition["example"]["targets"][0]["observed"].is_string());
    assert!(partition["example"]["choices"].is_u64());
    assert!(partition["example"].get("choices_text").is_none());
    assert_eq!(doc["exit_status"], 0);
    assert!(doc["triage"].is_null() && doc["limbo"].is_null() && doc["corpus"].is_null());
    assert!(doc["run"]["der_out"].is_null());
    assert_eq!(
        header(&text),
        "profile rfc5280 kind ed25519 violations random seed 1: 60 cases (0 not generated)"
    );
    check_structure(&doc);
}

#[test]
fn show_choices_adds_the_choices_to_the_examples() {
    let (doc, _, _) = both(&[
        "run",
        "--profile",
        "rfc5280",
        "--cases",
        "60",
        "--seed",
        "1",
        "--show-choices",
    ]);
    let example = &doc["sections"]["divergences"]["list"][0]["partitions"][0]["example"];
    assert!(example["choices_text"].is_string(), "{example}");
}

#[test]
fn a_path_run_matches_its_text_report() {
    let (doc, text, code) = both(&["run", "--profile", "chain", "--cases", "20", "--seed", "2"]);
    assert_eq!(code, 0);
    check_envelope(&doc, "run", "path");
    assert_eq!(number(&doc, "counts.cases"), 20);
    assert!(doc["run"]["violations"].is_null());
    check_counts(&doc, &text, &["path"]);
    check_sections(&doc, &text, &PATH_SECTIONS);
    assert_eq!(
        header(&text),
        "path profile chain kind ed25519 seed 2: 20 cases (0 not generated)"
    );
    check_structure(&doc);
}

#[test]
fn the_chain_breaks_of_a_path_example_are_those_of_the_text() {
    let (doc, text, _) = both(&[
        "run",
        "--profile",
        "chain;depth-max=8;defects-max=3;extras-max=4;kinds=ed25519",
        "--cases",
        "200",
        "--seed",
        "1",
    ]);
    let mut with_breaks = 0;
    for section in doc["sections"].as_object().unwrap().values() {
        for group in section["list"].as_array().unwrap() {
            for partition in group["partitions"].as_array().unwrap() {
                for target in partition["example"]["targets"].as_array().unwrap() {
                    let breaks: Vec<&str> = target["chain_breaks"]
                        .as_array()
                        .expect("a list")
                        .iter()
                        .map(|b| b.as_str().unwrap())
                        .collect();
                    if !breaks.is_empty() {
                        with_breaks += 1;
                        assert!(
                            text.contains(&format!(" breaks {}", breaks.join(","))),
                            "{text}"
                        );
                    }
                }
            }
        }
    }
    assert!(with_breaks > 0, "no example breaks a chain:\n{text}");
    assert!(text.contains(" breaks "), "{text}");
}

#[test]
fn explained_and_flagged_path_groups_carry_their_explanation() {
    let (doc, _, _) = both(&["run", "--profile", "chain", "--cases", "40", "--seed", "5"]);
    let groups = doc["sections"]["explained"]["list"]
        .as_array()
        .expect("list")
        .iter()
        .chain(doc["sections"]["flagged"]["list"].as_array().expect("list"));
    for group in groups {
        assert!(group["explanation"].is_string(), "{group}");
        assert!(group["partitions"][0]["example"]["expected"].is_string());
    }
}

#[test]
fn a_replay_matches_its_text_report() {
    let dir = out("json-replay");
    let _ = std::fs::remove_dir_all(&dir);
    let exported = certfuzz_run(&[
        "run",
        "--profile",
        "rfc5280",
        "--cases",
        "60",
        "--seed",
        "1",
        "--der-out",
        dir.to_str().unwrap(),
    ]);
    assert!(exported.status.success());
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "replay"))
        .collect();
    files.sort();
    let file = files.first().expect("an exported replay");
    let (doc, text, code) = both(&["replay", file.to_str().unwrap()]);
    assert_eq!(code, 0);
    check_envelope(&doc, "replay", "parse-verify");
    assert_eq!(number(&doc, "counts.cases"), 1);
    assert!(doc["run"]["kind"].is_null() && doc["run"]["violations"].is_null());
    assert_eq!(doc["run"]["replay"], file.to_str().unwrap());
    assert!(
        doc["run"]["profile"]
            .as_str()
            .unwrap()
            .starts_with("rfc5280;"),
        "{doc}"
    );
    check_counts(&doc, &text, &["parse", "verify"]);
    check_sections(&doc, &text, &PARSE_VERIFY_SECTIONS);
    assert_eq!(
        header(&text),
        format!(
            "profile {} seed {}: 1 cases (0 not generated)",
            doc["run"]["profile"].as_str().unwrap(),
            doc["run"]["seed"]
        )
    );
}

#[test]
fn the_exit_status_and_the_classification_are_in_the_document() {
    let causes = out("json-causes.json");
    let first = certfuzz_run(&[
        "run",
        "--profile",
        "rfc5280",
        "--cases",
        "200",
        "--seed",
        "1",
        "--causes-out",
        causes.to_str().unwrap(),
    ]);
    assert!(first.status.success());
    let mut file: Value = serde_json::from_slice(&std::fs::read(&causes).unwrap()).unwrap();
    let all = file["causes"].as_array().expect("causes").len();
    assert!(all > 0, "the run has no cause to suppress");
    let known = out("json-known.json");
    std::fs::write(&known, serde_json::to_vec(&file).unwrap()).unwrap();
    file["causes"] = Value::Array(Vec::new());
    let none = out("json-none.json");
    std::fs::write(&none, serde_json::to_vec(&file).unwrap()).unwrap();

    let args = |suppress: &PathBuf| -> Vec<String> {
        [
            "run",
            "--profile",
            "rfc5280",
            "--cases",
            "200",
            "--seed",
            "1",
            "--suppress",
        ]
        .into_iter()
        .map(str::to_owned)
        .chain([suppress.to_str().unwrap().to_owned()])
        .collect()
    };
    let run = |suppress: &PathBuf| {
        let args = args(suppress);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        both(&args)
    };
    let (doc, text, code) = run(&known);
    assert_eq!(code, 0);
    assert_eq!(doc["exit_status"], 0);
    let classification = &doc["triage"]["classification"];
    assert_eq!(classification["new"].as_array().expect("new").len(), 0);
    assert_eq!(
        number(&doc, "triage.classification.suppressed_causes"),
        all as u64
    );
    assert!(text.contains("new (0)"), "{text}");
    let reported = format!(
        "reported: split {} cell",
        number(&doc, "triage.split_cells")
    );
    assert!(text.contains(&reported), "{reported}\n{text}");
    assert!(
        text.contains(&format!(
            "explained/flagged path {} finding",
            number(&doc, "triage.explained_path_findings")
        )),
        "{text}"
    );

    let (doc, text, code) = run(&none);
    assert_eq!(code, 1);
    assert_eq!(doc["exit_status"], 1);
    let new = doc["triage"]["classification"]["new"]
        .as_array()
        .expect("new");
    assert_eq!(new.len(), all);
    assert!(text.contains(&format!("new ({all})")), "{text}");
    for count in new {
        for key in ["target", "op", "row", "flag"] {
            assert!(count["cause"][key].is_string(), "{count}");
        }
        assert!(count["cases"].is_u64() && count["example"].is_u64());
    }
    assert_eq!(
        doc["triage"]["causes"].as_array().expect("causes").len(),
        all
    );
}

#[test]
fn an_error_prints_no_document() {
    let output = certfuzz_run(&[
        "run",
        "--format",
        "json",
        "--targets",
        "aws-lc",
        "--c-workers",
        "/no",
    ]);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
}

/// A path that cannot be a directory or a file: under a regular file.
fn blocked(name: &str) -> PathBuf {
    let file = out(name);
    std::fs::write(&file, b"in the way").unwrap();
    file.join("sub")
}

const SHRINKING: [&str; 6] = [
    "--shrink",
    "--shrink-calls",
    "60",
    "--shrink-secs",
    "60",
    "--seed",
];

#[test]
fn failed_writes_are_reported_after_a_complete_report_and_make_the_status_2() {
    let none = out("json-write-none.json");
    let first = certfuzz_run(&[
        "run",
        "--profile",
        "rfc5280",
        "--cases",
        "80",
        "--seed",
        "1",
        "--causes-out",
        none.to_str().unwrap(),
    ]);
    assert!(first.status.success());
    let mut file: Value = serde_json::from_slice(&std::fs::read(&none).unwrap()).unwrap();
    file["causes"] = Value::Array(Vec::new());
    std::fs::write(&none, serde_json::to_vec(&file).unwrap()).unwrap();
    let none = none.to_str().unwrap().to_owned();
    let mut shrink = vec!["run", "--profile", "rfc5280", "--cases", "80"];
    shrink.extend(SHRINKING);
    shrink.extend(["1", "--suppress", &none]);
    for (name, base) in [
        (
            "generated",
            vec![
                "run",
                "--profile",
                "rfc5280",
                "--cases",
                "20",
                "--seed",
                "1",
            ],
        ),
        (
            "path",
            vec!["run", "--profile", "chain", "--cases", "20", "--seed", "1"],
        ),
        ("shrink", shrink),
    ] {
        let causes = blocked(&format!("json-w-causes-{name}"));
        let dir = blocked(&format!("json-w-dir-{name}"));
        let matrix = blocked(&format!("json-w-matrix-{name}"));
        for (flag, path) in [
            ("--causes-out", &causes),
            ("--der-out", &dir),
            ("--matrix", &matrix),
        ] {
            let mut args = base.clone();
            args.extend([flag, path.to_str().unwrap()]);
            let text = certfuzz_run(&[&args[..], &["--format", "text"]].concat());
            let json = certfuzz_run(&[&args[..], &["--format", "json"]].concat());
            assert_eq!(text.status.code(), Some(2), "{name} {flag}");
            assert_eq!(json.status.code(), Some(2), "{name} {flag}");
            let stdout = String::from_utf8(text.stdout).unwrap();
            assert!(stdout.contains(" cases ("), "{name} {flag}: {stdout}");
            let stderr = String::from_utf8_lossy(&text.stderr);
            assert!(stderr.contains(path.to_str().unwrap()), "{stderr}");
            let doc: Value = serde_json::from_slice(&json.stdout).expect("the whole document");
            assert_eq!(doc["exit_status"], 2, "{name} {flag}");
            let errors = doc["write_errors"].as_array().unwrap();
            assert!(!errors.is_empty(), "{name} {flag}");
            for error in errors {
                assert!(
                    error["path"]
                        .as_str()
                        .unwrap()
                        .starts_with(path.to_str().unwrap()),
                    "{error}"
                );
                assert!(error["error"].is_string());
            }
            for item in doc["shrunk"].as_array().unwrap() {
                let files = item["files"].as_array().unwrap();
                assert!(files.is_empty(), "{name} {flag}: {item}");
            }
        }
    }
}

#[test]
fn a_run_with_a_failed_write_lists_only_the_files_that_exist() {
    let none = out("json-partial-none.json");
    let first = certfuzz_run(&[
        "run",
        "--profile",
        "rfc5280",
        "--cases",
        "80",
        "--seed",
        "1",
        "--causes-out",
        none.to_str().unwrap(),
    ]);
    assert!(first.status.success());
    let mut file: Value = serde_json::from_slice(&std::fs::read(&none).unwrap()).unwrap();
    file["causes"] = Value::Array(Vec::new());
    std::fs::write(&none, serde_json::to_vec(&file).unwrap()).unwrap();
    let dir = out("json-partial-dir");
    let _ = std::fs::remove_dir_all(&dir);
    let matrix = blocked("json-partial-matrix");
    let mut args = vec!["run", "--profile", "rfc5280", "--cases", "80"];
    args.extend(SHRINKING);
    args.extend([
        "1",
        "--suppress",
        none.to_str().unwrap(),
        "--format",
        "json",
        "--der-out",
        dir.to_str().unwrap(),
        "--matrix",
        matrix.to_str().unwrap(),
    ]);
    let output = certfuzz_run(&args);
    assert_eq!(output.status.code(), Some(2));
    let doc: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(doc["exit_status"], 2);
    assert_eq!(doc["write_errors"].as_array().unwrap().len(), 1);
    let items = doc["shrunk"].as_array().unwrap();
    assert!(!items.is_empty());
    for item in items {
        let files = item["files"].as_array().unwrap();
        assert!(!files.is_empty(), "{item}");
        for file in files {
            assert!(dir.join(file.as_str().unwrap()).exists(), "{file}");
        }
    }
}

#[test]
fn the_files_of_an_export_are_named_in_the_run_block() {
    let dir = out("json-der-out");
    let _ = std::fs::remove_dir_all(&dir);
    let (doc, _, _) = both(&[
        "run",
        "--profile",
        "rfc5280",
        "--cases",
        "60",
        "--seed",
        "1",
        "--der-out",
        dir.to_str().unwrap(),
    ]);
    assert_eq!(doc["run"]["der_out"], dir.to_str().unwrap());
}

#[test]
fn the_explained_path_findings_of_the_triage_are_those_of_the_text() {
    let args = ["run", "--profile", "chain", "--cases", "60", "--seed", "4"];
    let causes = out("json-path-causes.json");
    let first = certfuzz_run(&[&args[..], &["--causes-out", causes.to_str().unwrap()]].concat());
    assert!(first.status.success());
    let mut file: Value = serde_json::from_slice(&std::fs::read(&causes).unwrap()).unwrap();
    file["causes"] = Value::Array(Vec::new());
    let none = out("json-path-none.json");
    std::fs::write(&none, serde_json::to_vec(&file).unwrap()).unwrap();
    let (doc, text, _) = both(&[&args[..], &["--suppress", none.to_str().unwrap()]].concat());
    let explained = number(&doc, "triage.explained_path_findings");
    assert!(explained > 0, "{text}");
    assert!(
        text.contains(&format!("explained/flagged path {explained} finding")),
        "{text}"
    );
}
