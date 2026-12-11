// SPDX-License-Identifier: Apache-2.0
//! `--causes-out` and `--suppress`: the causes file of a run, the report
//! section about what is new, and the exit status, over the Rust adapters.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use certfuzz::diff::{CAUSES_FORMAT, Cause, CauseFile, CauseFlag, MatrixOp};
use certfuzz_rust::{Options, read_causes};

fn out(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name)
}

fn runner(args: &[&str], files: &[(&str, &Path)]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_certfuzz-rust"));
    command.args(args);
    for (flag, path) in files {
        command.arg(flag).arg(path);
    }
    command.output().expect("runs")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

const PV: [&str; 4] = ["--seed", "1", "--cases", "80"];
const PATH: [&str; 4] = ["--profile", "chain", "--cases", "10"];

fn write(name: &str, text: &str) -> PathBuf {
    let path = out(name);
    std::fs::write(&path, text).expect("written");
    path
}

#[test]
fn the_flags_are_read_and_either_makes_the_run_compute_the_matrix() {
    let options = |args: &[&str]| Options::parse(args.iter().map(|s| (*s).to_owned())).unwrap();
    assert!(!options(&[]).wants_matrix());
    let both = options(&[
        "--causes-out",
        "c.json",
        "--suppress",
        "a",
        "--suppress",
        "b",
    ]);
    assert_eq!(both.causes_out.as_deref(), Some(Path::new("c.json")));
    assert_eq!(both.suppress, [PathBuf::from("a"), PathBuf::from("b")]);
    assert!(both.wants_matrix());
    assert!(options(&["--causes-out", "c.json"]).wants_matrix());
    assert!(options(&["--suppress", "a"]).wants_matrix());
}

#[test]
fn a_parse_and_verify_run_writes_causes_that_are_the_same_twice() {
    let (a, b) = (out("causes-pv-a.json"), out("causes-pv-b.json"));
    for path in [&a, &b] {
        let output = runner(&PV, &[("--causes-out", path)]);
        assert!(output.status.success(), "{}", stderr(&output));
        assert!(
            !stdout(&output).starts_with("new ("),
            "no section without --suppress"
        );
    }
    let (first, second) = (
        std::fs::read_to_string(&a).unwrap(),
        std::fs::read_to_string(&b).unwrap(),
    );
    assert_eq!(first, second);
    let file = read_causes(&a).expect("reads back");
    assert_eq!((file.format, file.seed), (CAUSES_FORMAT, 1));
    assert!(file.profile.starts_with("rfc5280;"));
    assert_eq!(file.kind, "ed25519");
    assert!(file.targets.contains(&"rustls-webpki".to_owned()));
    assert!(file.targets.windows(2).all(|w| w[0] < w[1]));
    assert!(!file.causes.is_empty());
    assert!(file.causes.windows(2).all(|w| w[0] < w[1]));
}

#[test]
fn suppressing_the_causes_of_the_same_run_reports_nothing_new_and_exits_0() {
    let known = out("causes-known.json");
    assert!(runner(&PV, &[("--causes-out", &known)]).status.success());
    let output = runner(&PV, &[("--suppress", &known)]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let text = stdout(&output);
    let causes = read_causes(&known).unwrap().causes.len();
    assert!(
        text.starts_with("new (0)\ngone (0)\nsuppressed: "),
        "{text}"
    );
    assert!(text.contains(&format!("suppressed: {causes} causes, ")));
    assert!(text.contains("reported: split "));
    assert!(
        text.contains("\nprofile rfc5280 "),
        "the group report follows"
    );
}

#[test]
fn a_cause_that_no_file_lists_is_new_and_exits_1_and_a_listed_one_that_is_missing_is_gone() {
    let empty = write(
        "causes-empty.json",
        r#"{"format":1,"certfuzz_version":"0","profile":"p","kind":"k","seed":0,"targets":[],"causes":[]}"#,
    );
    let output = runner(&PV, &[("--suppress", &empty)]);
    assert_eq!(output.status.code(), Some(1));
    let text = stdout(&output);
    let causes = text
        .lines()
        .filter(|l| l.contains("accepts-must-reject"))
        .count();
    assert!(text.starts_with("new ("), "{text}");
    assert!(
        causes > 0 && text.contains(" cases  example case "),
        "{text}"
    );
    assert!(!text.contains(" 1 cases"), "{text}");
    assert!(text.contains(" 1 case  example case "), "{text}");

    // A file of another run still suppresses but is not about this one.
    let known = out("causes-gone-base.json");
    assert!(runner(&PV, &[("--causes-out", &known)]).status.success());
    let mut file = read_causes(&known).unwrap();
    let ran = file.targets[0].clone();
    for target in [ran.clone(), "not-in-this-run".to_owned()] {
        file.causes.push(Cause {
            target,
            op: MatrixOp::Verify,
            row: "conforming".to_owned(),
            flag: CauseFlag::Crash,
        });
    }
    file.targets.push("not-in-this-run".to_owned());
    file.causes.sort();
    let write_file = |name: &str, file: &CauseFile| {
        let path = out(name);
        std::fs::write(&path, serde_json::to_string(file).unwrap()).unwrap();
        path
    };
    let same = write_file("causes-gone-same.json", &file);
    let output = runner(&PV, &[("--suppress", &same)]);
    assert_eq!(output.status.code(), Some(0), "{}", stdout(&output));
    assert!(
        stdout(&output).contains(&format!("gone (1)\n  {ran} verify conforming crash\n")),
        "a cause of a target that did not run is not gone: {}",
        stdout(&output)
    );
    file.kind = "rsa-2048".to_owned();
    let other = write_file("causes-gone-other.json", &file);
    let output = runner(&PV, &[("--suppress", &other)]);
    assert_eq!(output.status.code(), Some(0), "{}", stdout(&output));
    assert!(stdout(&output).starts_with("new (0)\ngone (0)\n"));
}

#[test]
fn several_suppress_files_are_united() {
    let known = out("causes-two-a.json");
    assert!(runner(&PV, &[("--causes-out", &known)]).status.success());
    let mut all: CauseFile = read_causes(&known).unwrap();
    let (first, second) = all.causes.split_at(all.causes.len() / 2);
    let halves = [first.to_vec(), second.to_vec()];
    let paths: Vec<PathBuf> = halves
        .into_iter()
        .enumerate()
        .map(|(i, causes)| {
            all.causes = causes;
            let path = out(&format!("causes-half-{i}.json"));
            std::fs::write(&path, serde_json::to_string(&all).unwrap()).unwrap();
            path
        })
        .collect();
    let one = runner(&PV, &[("--suppress", &paths[0])]);
    assert_eq!(one.status.code(), Some(1));
    let both = runner(&PV, &[("--suppress", &paths[0]), ("--suppress", &paths[1])]);
    assert_eq!(both.status.code(), Some(0), "{}", stdout(&both));
}

#[test]
fn a_path_run_writes_and_suppresses_causes_too() {
    let known = out("causes-path.json");
    let output = runner(&PATH, &[("--causes-out", &known)]);
    assert!(output.status.success(), "{}", stderr(&output));
    let mut file = read_causes(&known).unwrap();
    assert!(file.profile.starts_with("chain;"));
    let output = runner(&PATH, &[("--suppress", &known)]);
    assert_eq!(output.status.code(), Some(0));
    assert!(stdout(&output).starts_with("new (0)\n"));
    // No run of the Rust targets alone has a path cause (webpki is the one
    // path target), so a listed cause the run does not produce is the way
    // to see the path section: it is gone, and the run is not failed.
    file.causes.push(Cause {
        target: file.targets[0].clone(),
        op: MatrixOp::Path,
        row: "conforming".to_owned(),
        flag: CauseFlag::PathUnexplained,
    });
    let listed = out("causes-path-listed.json");
    std::fs::write(&listed, serde_json::to_string(&file).unwrap()).unwrap();
    let output = runner(&PATH, &[("--suppress", &listed)]);
    assert_eq!(output.status.code(), Some(0));
    let text = stdout(&output);
    let expected = format!(
        "new (0)\ngone (1)\n  {} path conforming path-unexplained\n",
        file.targets[0]
    );
    assert!(text.starts_with(&expected), "{text}");
}

#[test]
fn a_file_of_another_format_or_that_is_not_a_causes_file_is_refused_before_the_run() {
    for (name, text, message) in [
        (
            "causes-format-2.json",
            r#"{"format":2,"certfuzz_version":"0","profile":"p","kind":"k","seed":0,"targets":[],"causes":[]}"#,
            "causes format 2",
        ),
        ("causes-no-format.json", r#"{"causes":[]}"#, "no format"),
        (
            "causes-format-text.json",
            r#"{"format":"1","causes":[]}"#,
            "format is \"1\", not an unsigned integer",
        ),
        ("causes-text.json", "not json", "not JSON"),
        (
            "causes-bad-flag.json",
            r#"{"format":1,"certfuzz_version":"0","profile":"p","kind":"k","seed":0,"targets":[],"causes":[
                {"target":"t","op":"parse","row":"conforming","flag":"split"}]}"#,
            "not a causes file",
        ),
    ] {
        let path = write(name, text);
        assert!(read_causes(&path).unwrap_err().contains(message), "{name}");
        let output = runner(&PV, &[("--suppress", &path)]);
        assert_eq!(output.status.code(), Some(2), "{name}");
        assert!(stderr(&output).contains(message), "{name}");
        assert!(
            stdout(&output).is_empty(),
            "no run before the refusal: {name}"
        );
    }
    let missing = out("causes-missing.json");
    let _ = std::fs::remove_file(&missing);
    let output = runner(&PV, &[("--suppress", &missing)]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("causes-missing.json"));
    assert!(stdout(&output).is_empty());
}

#[test]
fn any_other_error_exits_2_too() {
    let output = runner(&["--profile", "no-such-profile"], &[]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
}
