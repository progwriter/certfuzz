// SPDX-License-Identifier: Apache-2.0
//! The commands of the `certfuzz` binary: `emit` and `explain`.

#![cfg(feature = "cli")]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use certfuzz::asn1::{Limits, parse};
use certfuzz::cli::{self, Output};
use serde_json::Value;

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_owned()).collect()
}

/// A directory of this test that does not exist yet.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("certfuzz-cli-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn emit(dir: &Path, rest: &[&str]) -> Output {
    let mut line = args(&["emit", "--out"]);
    line.push(dir.display().to_string());
    line.extend(args(rest));
    cli::run(line).expect("emits")
}

fn files(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    std::fs::read_dir(dir)
        .expect("lists")
        .map(|entry| {
            let entry = entry.expect("entry");
            (
                entry.file_name().to_string_lossy().into_owned(),
                std::fs::read(entry.path()).expect("reads"),
            )
        })
        .collect()
}

fn json_of(dir: &Path, name: &str) -> Value {
    serde_json::from_slice(&std::fs::read(dir.join(name)).expect("reads")).expect("is JSON")
}

#[test]
fn emit_is_a_function_of_its_arguments() {
    let (a, b) = (scratch("det-a"), scratch("det-b"));
    let line = ["--cases", "12", "--seed", "5"];
    let first = emit(&a, &line);
    let second = emit(&b, &line);
    assert_eq!(files(&a), files(&b));
    assert_eq!(
        first.stdout.replace(&a.display().to_string(), "DIR"),
        second.stdout.replace(&b.display().to_string(), "DIR")
    );
    assert!(files(&a).len() >= 12 * 4);
    let other = scratch("det-c");
    emit(&other, &["--cases", "12", "--seed", "6"]);
    assert_ne!(files(&a), files(&other));
    for dir in [a, b, other] {
        std::fs::remove_dir_all(dir).expect("cleans up");
    }
}

#[test]
fn emit_refuses_what_it_would_mix_with_or_cannot_emit() {
    let dir = scratch("refuse");
    std::fs::create_dir_all(&dir).expect("creates");
    emit(&dir, &["--cases", "1"]);
    let before = files(&dir);
    let error = cli::run(args(&["emit", "--out", &dir.display().to_string()])).unwrap_err();
    assert!(error.message.contains("is not empty"), "{error}");
    assert_eq!(files(&dir), before);
    let file = dir.join("000000.der");
    let error = cli::run(args(&["emit", "--out", &file.display().to_string()])).unwrap_err();
    assert!(!error.message.is_empty());
    let fresh = scratch("refuse-fresh");
    let out = fresh.display().to_string();
    for (flag, value) in [
        ("--profile", "chain"),
        ("--profile", "br-chain"),
        ("--profile", "bettertls"),
        ("--profile", "limbo;id=x"),
        ("--profile", "corpus"),
        ("--profile", "nonsense"),
        ("--violations", "sometimes"),
        ("--violations", "entry=999999"),
    ] {
        let error = cli::run(args(&["emit", "--out", &out, flag, value])).unwrap_err();
        assert!(!error.message.is_empty(), "{flag} {value}");
        assert!(!fresh.exists(), "{flag} {value} created the directory");
    }
    std::fs::remove_dir_all(dir).expect("cleans up");
}

#[test]
fn every_emitted_certificate_reads_back() {
    let dir = scratch("reads");
    emit(&dir, &["--cases", "40", "--seed", "11"]);
    let all = files(&dir);
    let mut checked = 0;
    for (name, der) in all
        .iter()
        .filter(|(n, _)| n.ends_with(".der") && !n.contains("issuer"))
    {
        let stem = name.trim_end_matches(".der");
        let description: Value =
            serde_json::from_slice(&all[&format!("{stem}.json")]).expect("JSON");
        // The reader keeps what DER forbids as facts of the tree, so a case
        // with an encoding deviation reads too.
        parse(der, Limits::default()).unwrap_or_else(|e| panic!("{name}: {e}"));
        let pem = std::str::from_utf8(&all[&format!("{stem}.pem")]).expect("text");
        let (label, decoded) = pem_rfc7468::decode_vec(pem.as_bytes()).expect("PEM");
        assert_eq!(label, "CERTIFICATE");
        assert_eq!(&decoded, der, "{name}");
        assert_eq!(
            description["replay"].as_str().expect("replay").as_bytes(),
            all[&format!("{stem}.replay")].as_slice()
        );
        let spki = &all[&format!("{stem}.issuer.der")];
        parse(spki, Limits::default()).unwrap_or_else(|e| panic!("{name} issuer: {e}"));
        checked += 1;
    }
    assert_eq!(checked, 40);
    std::fs::remove_dir_all(dir).expect("cleans up");
}

#[test]
fn the_json_of_a_case_has_its_documented_fields() {
    let dir = scratch("fields");
    emit(&dir, &["--cases", "30", "--seed", "2"]);
    let mut violations = 0;
    for index in 0..30 {
        let doc = json_of(&dir, &format!("{index:06}.json"));
        assert_eq!(doc["format"], 1);
        assert_eq!(doc["index"], index);
        assert_eq!(doc["seed"], 2 + index);
        assert_eq!(doc["pool_seed"], 2);
        for field in [
            "certfuzz_version",
            "profile",
            "subject_kind",
            "issuer_kind",
            "violation",
            "choices",
            "labels",
            "rows",
            "files",
            "replay",
        ] {
            assert!(doc.get(field).is_some(), "{index}: no {field}");
        }
        let rows = doc["rows"].as_array().expect("rows");
        assert!(!rows.is_empty());
        for row in rows {
            for field in ["id", "level", "party", "clause", "expect"] {
                assert!(row.get(field).is_some(), "{index}: row has no {field}");
            }
            for op in ["parse", "verify", "path"] {
                let verdict = row["expect"][op]["verdict"].as_str().expect("verdict");
                assert!(["accept", "reject", "either"].contains(&verdict));
            }
        }
        if doc["labels"].as_array().expect("labels").is_empty() {
            assert_eq!(rows[0]["id"], "conforming");
            assert_eq!(rows[0]["clause"], serde_json::json!([]));
        } else {
            violations += 1;
            assert!(rows.iter().all(|r| r["id"] != "conforming"));
            assert!(!rows[0]["clause"].as_array().expect("clause").is_empty());
        }
    }
    assert!(violations > 0, "no violation among 30 random cases");
    std::fs::remove_dir_all(dir).expect("cleans up");
}

#[test]
fn a_conforming_run_has_only_the_conforming_row() {
    let dir = scratch("never");
    emit(&dir, &["--cases", "5", "--violations", "never"]);
    for index in 0..5 {
        let doc = json_of(&dir, &format!("{index:06}.json"));
        assert_eq!(doc["violation"], Value::Null);
        assert_eq!(doc["rows"][0]["id"], "conforming");
        assert_eq!(doc["rows"][0]["expect"]["parse"]["verdict"], "accept");
    }
    std::fs::remove_dir_all(dir).expect("cleans up");
}

#[test]
fn the_manifest_lists_the_files_of_every_case() {
    let dir = scratch("manifest");
    let output = emit(&dir, &["--cases", "4", "--format", "json"]);
    let manifest: Value = serde_json::from_str(&output.stdout).expect("JSON");
    assert_eq!(manifest["format"], 1);
    assert_eq!(manifest["out"], dir.display().to_string());
    let cases = manifest["cases"].as_array().expect("cases");
    assert_eq!(
        cases.len() + manifest["skipped"].as_array().expect("skipped").len(),
        4
    );
    for case in cases {
        for file in case["files"].as_object().expect("files").values() {
            assert!(dir.join(file.as_str().expect("name")).is_file(), "{file}");
        }
    }
    let text = emit(&scratch("manifest-text"), &["--cases", "4"]);
    assert_eq!(text.stdout.lines().count(), 1, "{}", text.stdout);
    std::fs::remove_dir_all(dir).expect("cleans up");
}

fn explain(target: &Path, rest: &[&str]) -> Output {
    let mut line = args(&["explain", &target.display().to_string()]);
    line.extend(args(rest));
    cli::run(line).expect("explains")
}

#[test]
fn explain_of_an_emitted_replay_agrees_with_the_emitted_json() {
    let dir = scratch("explain");
    emit(&dir, &["--cases", "25", "--seed", "9"]);
    for index in 0..25 {
        let emitted = json_of(&dir, &format!("{index:06}.json"));
        let output = explain(
            &dir.join(format!("{index:06}.replay")),
            &["--format", "json"],
        );
        let explained: Value = serde_json::from_str(&output.stdout).expect("JSON");
        assert_eq!(output.stderr, "");
        assert_eq!(explained["command"], "explain");
        assert_eq!(explained["input"]["kind"], "replay");
        for field in [
            "format",
            "certfuzz_version",
            "profile",
            "pool_seed",
            "subject_kind",
            "issuer_kind",
            "violation",
            "choices",
            "labels",
            "rows",
        ] {
            assert_eq!(explained[field], emitted[field], "{index}: {field}");
        }
        let text = explain(&dir.join(format!("{index:06}.replay")), &[]).stdout;
        for row in emitted["rows"].as_array().expect("rows") {
            assert!(text.contains(row["id"].as_str().expect("id")), "{text}");
        }
        for label in emitted["labels"].as_array().expect("labels") {
            assert!(text.contains(label["id"].as_str().expect("id")), "{text}");
        }
    }
    std::fs::remove_dir_all(dir).expect("cleans up");
}

#[test]
fn explain_of_a_row_says_the_rule_and_what_a_target_does() {
    let rows = certfuzz::pki::violations();
    assert!(rows.len() > 10);
    let row = rows
        .iter()
        .find(|row| row.id == "pki.version.unknown")
        .expect("a row of the table");
    let text = cli::run(args(&["explain", "--row", row.id]))
        .expect("explains")
        .stdout;
    assert!(text.contains("RFC 5280 section 4.1.2.1"), "{text}");
    assert!(text.contains("level must"), "{text}");
    assert!(text.contains("parse"), "{text}");
    let json: Value = serde_json::from_str(
        &cli::run(args(&["explain", "--row", row.id, "--format", "json"]))
            .expect("explains")
            .stdout,
    )
    .expect("JSON");
    assert_eq!(json["format"], 1);
    assert_eq!(json["input"]["kind"], "row");
    assert_eq!(json["row"]["id"], row.id);
    assert_eq!(json["row"]["clause"][0], row.clause[0]);
    // Every row of the table can be explained.
    for row in rows {
        let output = cli::run(args(&["explain", "--row", row.id])).expect(row.id);
        assert!(output.stdout.starts_with(row.id), "{}", row.id);
    }
    let conforming = cli::run(args(&["explain", "--row", "conforming"])).expect("explains");
    assert!(
        conforming.stdout.contains("parse accept"),
        "{}",
        conforming.stdout
    );
}

/// The triggers of a row are alternatives, so a row with several says so once
/// and lists them, and never repeats "a case gets it from" as if each line
/// were a separate rule.
#[test]
fn explain_of_a_row_lists_several_triggers_as_alternatives() {
    let mut several = 0;
    for row in certfuzz::pki::violations() {
        let text = cli::run(args(&["explain", "--row", row.id]))
            .expect(row.id)
            .stdout;
        let json: Value = serde_json::from_str(
            &cli::run(args(&["explain", "--row", row.id, "--format", "json"]))
                .expect(row.id)
                .stdout,
        )
        .expect("JSON");
        let triggers = json["triggers"].as_array().expect("triggers").len();
        assert_eq!(
            text.matches("a case gets it from").count(),
            triggers.min(1),
            "{text}"
        );
        if triggers > 1 {
            several += 1;
            assert!(text.contains("a case gets it from any one of:"), "{text}");
            assert_eq!(text.matches("\n    - ").count(), triggers, "{text}");
        }
    }
    assert!(several > 0, "no row with more than one trigger");
}

#[test]
fn explain_refuses_what_it_cannot_read() {
    let dir = scratch("refuse-explain");
    std::fs::create_dir_all(&dir).expect("creates");
    let write = |name: &str, text: &str| {
        let path = dir.join(name);
        std::fs::write(&path, text).expect("writes");
        path.display().to_string()
    };
    let limbo = write(
        "limbo.replay",
        "profile=limbo;id=x\npool_seed=1\nchoices=\n",
    );
    let chain = write(
        "chain.replay",
        "profile=chain;depth-max=2\npool_seed=1\nchoices=\n",
    );
    let corpus = write("corpus.replay", "profile=corpus\npool_seed=1\nchoices=\n");
    let no_seed = write("noseed.replay", "profile=corpus\ncorpus_file=x\n");
    let broken = write("broken.replay", "profile=rfc5280\n");
    let unknown = write(
        "unknown.replay",
        "profile=nonsense\npool_seed=1\nchoices=\n",
    );
    for path in [&limbo, &chain, &corpus, &no_seed] {
        let error = cli::run(args(&["explain", path])).unwrap_err();
        assert!(error.message.contains("certfuzz-run replay"), "{error}");
    }
    for path in [&broken, &unknown] {
        assert!(cli::run(args(&["explain", path])).is_err(), "{path}");
    }
    let error = cli::run(args(&["explain", "--row", "no.such.row"])).unwrap_err();
    assert!(error.message.contains("not the id of a row"), "{error}");
    std::fs::remove_dir_all(dir).expect("cleans up");
}

#[test]
fn explain_notes_a_replay_of_another_version() {
    let dir = scratch("version");
    emit(&dir, &["--cases", "1", "--violations", "never"]);
    let path = dir.join("000000.replay");
    let text = std::fs::read_to_string(&path).expect("reads");
    let other = text.replacen(
        &format!("certfuzz_version={}", certfuzz::VERSION),
        "certfuzz_version=0.0.0-other",
        1,
    );
    assert_ne!(text, other);
    std::fs::write(&path, other).expect("writes");
    let output = explain(&path, &[]);
    assert!(output.stderr.contains("0.0.0-other"), "{}", output.stderr);
    assert!(output.stdout.contains("conforms"), "{}", output.stdout);
    std::fs::remove_dir_all(dir).expect("cleans up");
}

#[test]
fn the_binary_exits_0_and_2() {
    let run = |list: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_certfuzz"))
            .args(list)
            .output()
            .expect("runs")
    };
    for list in [
        &["help"][..],
        &["--help"],
        &["emit", "--help"],
        &["explain", "--row", "conforming"],
    ] {
        let output = run(list);
        assert_eq!(output.status.code(), Some(0), "{list:?}");
        assert!(output.stderr.is_empty(), "{list:?}");
        assert!(!output.stdout.is_empty(), "{list:?}");
    }
    for list in [
        &[][..],
        &["nope"],
        &["emit"],
        &["emit", "--nope"],
        &["explain", "--row", "nope"],
    ] {
        let output = run(list);
        assert_eq!(output.status.code(), Some(2), "{list:?}");
        assert!(output.stdout.is_empty(), "{list:?}");
        let stderr = String::from_utf8(output.stderr).expect("text");
        assert!(stderr.starts_with("certfuzz: "), "{stderr}");
        assert!(stderr.contains("see `certfuzz help"), "{stderr}");
        assert_eq!(stderr.lines().count(), 2, "{stderr}");
    }
}

#[test]
fn a_file_named_like_a_row_is_a_file_and_the_row_needs_its_flag() {
    let dir = scratch("forms");
    std::fs::create_dir_all(&dir).expect("creates");
    let named = dir.join("conforming");
    std::fs::write(&named, "not a replay file\n").expect("writes");
    let by_file = cli::run(args(&["explain", &named.display().to_string()]));
    assert!(by_file.unwrap_err().message.contains("replay file"));
    let by_row = cli::run(args(&["explain", "--row", "conforming"])).expect("explains");
    assert!(by_row.stdout.contains("conforming"), "{}", by_row.stdout);
    for line in [
        &["explain", "conforming"][..],
        &["explain", "--row", "conforming", "x"],
    ] {
        // "conforming" alone is a file name: it does not exist here.
        assert!(cli::run(args(line)).is_err(), "{line:?}");
    }
    std::fs::remove_dir_all(dir).expect("cleans up");
}

#[test]
fn explain_reads_at_most_one_mebibyte() {
    let dir = scratch("bound");
    std::fs::create_dir_all(&dir).expect("creates");
    let limit = usize::try_from(cli::MAX_REPLAY_BYTES).expect("fits");
    let write = |name: &str, size: usize| {
        let path = dir.join(name);
        std::fs::write(&path, vec![b'a'; size]).expect("writes");
        path.display().to_string()
    };
    let over = cli::run(args(&["explain", &write("over.replay", limit + 1)])).unwrap_err();
    assert!(over.message.contains("larger than"), "{over}");
    // At the limit the file is read, and refused as what it is.
    let at = cli::run(args(&["explain", &write("at.replay", limit)])).unwrap_err();
    assert!(!at.message.contains("larger than"), "{at}");
    std::fs::remove_dir_all(dir).expect("cleans up");
}

#[test]
fn emit_refuses_a_link_and_a_count_it_caps() {
    let dir = scratch("link");
    std::fs::create_dir_all(&dir).expect("creates");
    let target = dir.join("target");
    std::fs::create_dir_all(&target).expect("creates");
    let link = dir.join("link");
    let dangling = dir.join("dangling");
    std::os::unix::fs::symlink(&target, &link).expect("links");
    std::os::unix::fs::symlink(dir.join("missing"), &dangling).expect("links");
    for path in [&link, &dangling] {
        let error = cli::run(args(&["emit", "--out", &path.display().to_string()])).unwrap_err();
        assert!(error.message.contains("symbolic link"), "{error}");
    }
    assert!(!dir.join("missing").exists());
    assert_eq!(std::fs::read_dir(&target).expect("lists").count(), 0);
    let out = dir.join("capped").display().to_string();
    let over = (cli::MAX_CASES + 1).to_string();
    let error = cli::run(args(&["emit", "--out", &out, "--cases", &over])).unwrap_err();
    assert!(error.message.contains("at most"), "{error}");
    assert!(!dir.join("capped").exists());
    std::fs::remove_dir_all(dir).expect("cleans up");
}

#[test]
fn a_write_error_stops_emit_and_keeps_what_was_written() {
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("readonly");
    std::fs::create_dir_all(&dir).expect("creates");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).expect("chmod");
    let result = cli::run(args(&[
        "emit",
        "--out",
        &dir.display().to_string(),
        "--cases",
        "3",
    ]));
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    // A user who may write anywhere (root) cannot make the write fail.
    if let Err(error) = result {
        assert!(error.message.contains("denied"), "{error}");
        assert_eq!(error.command, Some("emit"));
    }
    std::fs::remove_dir_all(dir).expect("cleans up");
}

#[test]
fn a_relaxed_case_says_so_and_expects_no_more_than_either_of_a_parse() {
    let dir = scratch("relaxed");
    emit(&dir, &["--cases", "200", "--seed", "0"]);
    let mut relaxed = Vec::new();
    for index in 0..200 {
        let name = format!("{index:06}.json");
        if !dir.join(&name).exists() {
            continue;
        }
        let doc = json_of(&dir, &name);
        let rows = doc["rows"].as_array().expect("rows");
        let mut parse = Vec::new();
        for row in rows {
            parse.push((
                row["relaxed"].as_bool().expect("a flag"),
                &row["expect"]["parse"]["verdict"],
            ));
        }
        if parse.iter().any(|(relaxed, _)| *relaxed) {
            // The case-level expectation is what the matrix judges by: no
            // row that was relaxed keeps its reject.
            let verdict = &doc["expect"]["parse"]["verdict"];
            let hard = rows
                .iter()
                .any(|r| r["relaxed"] == false && r["expect"]["parse"]["verdict"] == "reject");
            assert_eq!(verdict, if hard { "reject" } else { "either" }, "{name}");
            relaxed.push(index);
        } else {
            assert!(rows.iter().all(|r| r["relaxed"] == false));
        }
    }
    assert!(
        relaxed.contains(&146),
        "case 146 of seed 0 is relaxed: {relaxed:?}"
    );
    let doc = json_of(&dir, "000146.json");
    assert!(
        doc["rows"]
            .as_array()
            .expect("rows")
            .iter()
            .any(|r| r["relaxed"] == true && r["expect"]["parse"]["verdict"] == "reject"),
        "a row that expects a reject is relaxed"
    );
    assert_ne!(doc["expect"]["parse"]["verdict"], "reject");
    let text = explain(&dir.join("000146.replay"), &[]).stdout;
    assert!(text.contains("relaxed in this case"), "{text}");
    assert!(text.contains("with this case: parse either"), "{text}");
    std::fs::remove_dir_all(dir).expect("cleans up");
}

/// A case with a critical policy extension may be rejected by a target that
/// does not process policy extensions, and the differential excuses that: the
/// JSON says so next to an `expect` that is accept.
#[test]
fn a_case_with_a_critical_policy_extension_names_the_feature_that_excuses_a_reject() {
    let dir = scratch("excused");
    emit(&dir, &["--cases", "100", "--seed", "0"]);
    let excused = json_of(&dir, "000049.json");
    assert_eq!(
        excused["excused_without"],
        serde_json::json!(["policy-extensions"])
    );
    assert_eq!(excused["expect"]["parse"]["verdict"], "accept");
    let mut named = 0;
    for index in 0..100 {
        let name = format!("{index:06}.json");
        if dir.join(&name).exists() {
            let doc = json_of(&dir, &name);
            let list = doc["excused_without"].as_array().expect("a list");
            assert!(list.len() <= 1, "{name}");
            named += list.len();
        }
    }
    assert!(named > 1 && named < 100, "{named}");
    std::fs::remove_dir_all(dir).expect("cleans up");
}

/// A row is relaxed only where relaxing changes what it expects of a parse,
/// so that nothing is marked relaxed under a verdict that is already `either`.
#[test]
#[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
fn only_a_row_that_expects_a_reject_is_marked_relaxed() {
    let dir = scratch("relaxed-rows");
    emit(&dir, &["--cases", "1500", "--seed", "0"]);
    let (mut relaxed, mut either) = (0, 0);
    for index in 0..1500 {
        let name = format!("{index:06}.json");
        if !dir.join(&name).exists() {
            continue;
        }
        for row in json_of(&dir, &name)["rows"].as_array().expect("rows") {
            let parse = &row["expect"]["parse"];
            if row["relaxed"] == true {
                relaxed += 1;
                assert!(
                    parse["verdict"] == "reject" || parse["feature"].is_string(),
                    "{name}: {} is relaxed under {parse}",
                    row["id"]
                );
            } else if parse["verdict"] == "reject" {
                continue;
            } else if row["id"] == "asn1.length.indefinite" {
                either += 1;
            }
        }
    }
    assert!(relaxed > 0 && either > 0, "{relaxed} {either}");
    for (index, id) in [
        (146, "asn1.length.indefinite"),
        (691, "asn1.length.indefinite"),
        (1492, "asn1.length.indefinite"),
        (232, "asn1.length.long-form-short"),
        (980, "asn1.length.long-form-short"),
    ] {
        let doc = json_of(&dir, &format!("{index:06}.json"));
        let row = doc["rows"]
            .as_array()
            .expect("rows")
            .iter()
            .find(|r| r["id"] == id)
            .unwrap_or_else(|| panic!("case {index} has no {id}"));
        assert_eq!(row["relaxed"], false, "case {index}: {id}");
    }
    std::fs::remove_dir_all(dir).expect("cleans up");
}

#[test]
fn explain_of_an_emitted_case_says_who_may_reject_it_and_a_row_name_gets_a_hint() {
    let dir = scratch("hint");
    emit(&dir, &["--cases", "50", "--seed", "0"]);
    let text = explain(&dir.join("000049.replay"), &[]).stdout;
    assert!(
        text.contains("does not declare policy-extensions may reject it"),
        "{text}"
    );
    let plain = explain(&dir.join("000000.replay"), &[]).stdout;
    assert!(!plain.contains("may reject it"), "{plain}");
    let error = cli::run(args(&["explain", "pki.version.unknown"])).unwrap_err();
    assert!(
        error.message.contains("use --row pki.version.unknown"),
        "{error}"
    );
    let error = cli::run(args(&["explain", "no.such.thing"])).unwrap_err();
    assert!(!error.message.contains("--row"), "{error}");
    std::fs::remove_dir_all(dir).expect("cleans up");
}
