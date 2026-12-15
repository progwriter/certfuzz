// SPDX-License-Identifier: Apache-2.0
//! The `corpus` profile over the Rust adapters: a directory of files, each a
//! parse input with no expectation, read under bounds and replayed by path
//! and digest.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use certfuzz::diff::{Cause, CauseFlag, MatrixOp};
use certfuzz::engine::{Budget, TestCase};
use certfuzz::pki::{KeyKind, KeyPool, Profile as _, Rfc5280, Violations};
use certfuzz_rust::{
    CorpusBounds, CorpusSkip, Options, corpus_digest, read_corpus_dir, read_corpus_dir_within,
};

fn scratch(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("corpus-{name}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn runner(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_certfuzz-rust"))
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

fn text(path: &Path) -> &str {
    path.to_str().expect("a UTF-8 path")
}

fn certificate() -> Vec<u8> {
    let pool = KeyPool::new(1);
    let profile = Rfc5280::new(KeyKind::Ed25519).with_violations(Violations::Never);
    (0..50)
        .find_map(|seed| {
            profile
                .generate(&mut TestCase::random(seed, Budget::default()), &pool)
                .ok()
        })
        .expect("a certificate")
        .der
}

/// Certificates with random violations, among which the Rust targets split.
fn deviant(count: u64) -> Vec<Vec<u8>> {
    let pool = KeyPool::new(1);
    let profile = Rfc5280::new(KeyKind::Ed25519).with_violations(Violations::Random);
    (0..count)
        .filter_map(|seed| {
            profile
                .generate(&mut TestCase::random(seed, Budget::default()), &pool)
                .ok()
        })
        .map(|case| case.der)
        .collect()
}

/// A certificate, bytes that are no certificate, an empty file and
/// certificates with random violations, on which the Rust targets split.
fn synthetic(name: &str) -> PathBuf {
    let dir = scratch(name);
    let der = certificate();
    std::fs::write(dir.join("cert"), &der).unwrap();
    std::fs::write(dir.join("garbage"), b"not a certificate").unwrap();
    std::fs::write(dir.join("truncated"), &der[..der.len() / 2]).unwrap();
    std::fs::write(dir.join("empty"), b"").unwrap();
    for (i, der) in deviant(60).into_iter().enumerate() {
        std::fs::write(dir.join(format!("deviant-{i:02}")), der).unwrap();
    }
    dir
}

fn parse(args: &[&str]) -> Result<Options, String> {
    Options::parse(args.iter().map(|s| (*s).to_owned()))
}

#[test]
fn the_flags_of_the_corpus_profile_are_checked() {
    let options = parse(&["--profile", "corpus", "--corpus", "/x"]).unwrap();
    assert_eq!(options.corpus, Some(PathBuf::from("/x")));
    assert!(
        parse(&["--profile", "corpus"])
            .unwrap_err()
            .contains("--corpus DIR")
    );
    assert!(
        parse(&["--corpus", "/x"])
            .unwrap_err()
            .contains("--profile corpus")
    );
    assert!(parse(&["--profile", "corpus", "--corpus"]).is_err());
    let shrink = parse(&[
        "--profile",
        "corpus",
        "--corpus",
        "/x",
        "--suppress",
        "/s",
        "--shrink",
    ]);
    assert!(shrink.unwrap_err().contains("never shrinks"));
    assert!(parse(&["--profile", "corpus", "--replay", "/r"]).is_ok());
    for flag in [
        ["--kind", "ed25519"],
        ["--seed", "1"],
        ["--cases", "5"],
        ["--violations", "never"],
    ] {
        let error =
            parse(&["--profile", "corpus", "--corpus", "/x", flag[0], flag[1]]).unwrap_err();
        assert!(
            error.contains(flag[0]) && error.contains("does not apply"),
            "{error}"
        );
    }
    let both = parse(&["--profile", "corpus", "--corpus", "/x", "--replay", "/r"]);
    assert!(both.unwrap_err().contains("do not go together"));
}

#[test]
fn the_files_are_read_in_name_order_and_the_other_entries_are_counted() {
    let dir = scratch("read");
    std::fs::write(dir.join("b"), [2]).unwrap();
    std::fs::write(dir.join("a"), [1]).unwrap();
    std::fs::create_dir(dir.join("sub")).unwrap();
    std::fs::write(dir.join("sub").join("inner"), [9]).unwrap();
    let read = read_corpus_dir(&dir).unwrap();
    let names: Vec<&str> = read.inputs.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(names, ["a", "b"], "a subdirectory is not entered");
    assert_eq!(read.skipped.get(&CorpusSkip::NotAFile), Some(&1));
}

#[test]
fn a_file_over_the_size_bound_is_skipped_and_one_at_it_is_read() {
    let dir = scratch("size");
    std::fs::write(dir.join("at"), [0; 8]).unwrap();
    std::fs::write(dir.join("over"), [0; 9]).unwrap();
    let bounds = CorpusBounds {
        file_bytes: 8,
        ..CorpusBounds::default()
    };
    let read = read_corpus_dir_within(&dir, &bounds).unwrap();
    assert_eq!(read.inputs.len(), 1);
    assert_eq!(read.inputs[0].name, "at");
    assert_eq!(read.skipped.get(&CorpusSkip::TooLarge), Some(&1));
}

#[test]
fn more_entries_or_bytes_than_the_bounds_is_an_error() {
    let dir = scratch("count");
    for i in 0..4 {
        std::fs::write(dir.join(format!("f{i}")), [1, 2, 3]).unwrap();
    }
    let entries = CorpusBounds {
        entries: 3,
        ..CorpusBounds::default()
    };
    let error = read_corpus_dir_within(&dir, &entries).unwrap_err();
    assert!(error.contains("more than 3 entries"), "{error}");
    let ok = CorpusBounds {
        entries: 4,
        ..CorpusBounds::default()
    };
    assert_eq!(read_corpus_dir_within(&dir, &ok).unwrap().inputs.len(), 4);
    let total = CorpusBounds {
        total_bytes: 11,
        ..CorpusBounds::default()
    };
    let error = read_corpus_dir_within(&dir, &total).unwrap_err();
    assert!(error.contains("more than 11 bytes"), "{error}");
}

#[cfg(unix)]
#[test]
fn a_symlink_is_never_followed_and_a_bad_name_is_skipped() {
    use std::os::unix::ffi::OsStrExt as _;
    let outside = scratch("outside");
    std::fs::write(outside.join("secret"), b"outside").unwrap();
    let dir = scratch("links");
    std::fs::write(dir.join("plain"), [1]).unwrap();
    std::os::unix::fs::symlink(outside.join("secret"), dir.join("to-file")).unwrap();
    std::os::unix::fs::symlink(&outside, dir.join("to-dir")).unwrap();
    std::os::unix::fs::symlink(dir.join("missing"), dir.join("dangling")).unwrap();
    std::fs::write(dir.join("two\nlines"), [2]).unwrap();
    std::fs::write(dir.join(std::ffi::OsStr::from_bytes(b"bad-\xff")), [3]).unwrap();
    let read = read_corpus_dir(&dir).unwrap();
    let names: Vec<&str> = read.inputs.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(names, ["plain"]);
    assert_eq!(read.skipped.get(&CorpusSkip::Symlink), Some(&3));
    assert_eq!(read.skipped.get(&CorpusSkip::UnusableName), Some(&2));
}

#[test]
fn a_missing_directory_is_an_error_naming_it() {
    let output = runner(&["--profile", "corpus", "--corpus", "/no/such/corpus"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        stderr(&output).contains("/no/such/corpus"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn a_run_reports_the_splits_of_the_targets_and_does_not_fail_on_them() {
    let dir = synthetic("run");
    let output = runner(&[
        "--profile",
        "corpus",
        "--corpus",
        text(&dir),
        "--targets",
        "rust",
    ]);
    assert!(output.status.success(), "{}", stderr(&output));
    let out = stdout(&output);
    assert!(out.contains(" inputs run, 0 skipped"), "{out}");
    assert!(!out.contains("splits: 0 inputs"), "{out}");
    assert!(out.contains("splits: "), "{out}");
    assert!(out.contains("failures: 0 groups"), "{out}");
}

/// The dummy C worker, which crashes on an input that is the word `abort`,
/// installed as the `openssl` target of a workers directory. `None` (the
/// test passes without running) when it is not built.
fn dummy_workers(name: &str) -> Option<PathBuf> {
    let worker = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../target/c/dummy/plain/certfuzz-worker");
    if !worker.exists() {
        eprintln!("skipped: the dummy C worker is not built (cargo xtask build-c-adapters)");
        return None;
    }
    let dir = scratch(name).join("openssl/plain");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::copy(&worker, dir.join("certfuzz-worker")).unwrap();
    Some(dir.parent().unwrap().parent().unwrap().to_path_buf())
}

#[test]
fn a_failure_of_a_target_is_a_cause_that_the_causes_file_suppresses() {
    let Some(workers) = dummy_workers("dummy-workers") else {
        return;
    };
    let dir = scratch("gating");
    std::fs::write(dir.join("boom"), b"abort").unwrap();
    std::fs::write(dir.join("fine"), b"anything else").unwrap();
    let common = [
        "--profile",
        "corpus",
        "--corpus",
        text(&dir),
        "--targets",
        "openssl",
        "--c-workers",
        text(&workers),
    ];
    let causes = dir.with_extension("causes.json");
    let run = |extra: &[&str]| {
        let mut args = common.to_vec();
        args.extend_from_slice(extra);
        runner(&args)
    };
    let first = run(&["--causes-out", text(&causes)]);
    assert!(first.status.success(), "{}", stderr(&first));
    assert!(
        stdout(&first).contains("dummy crash: 1 inputs, e.g. boom"),
        "{}",
        stdout(&first)
    );
    let file = certfuzz_rust::read_causes(&causes).unwrap();
    assert_eq!(file.profile, "corpus");
    assert_eq!(file.kind, "");
    assert_eq!(
        file.causes,
        [Cause {
            target: "dummy".to_owned(),
            op: MatrixOp::Parse,
            row: "corpus:boom".to_owned(),
            flag: CauseFlag::Crash,
        }]
    );
    let suppressed = run(&["--suppress", text(&causes)]);
    assert_eq!(suppressed.status.code(), Some(0), "{}", stdout(&suppressed));
    assert!(
        stdout(&suppressed).starts_with("new (0)\ngone (0)\n"),
        "{}",
        stdout(&suppressed)
    );
    let empty = dir.with_extension("empty.json");
    std::fs::write(
        &empty,
        r#"{"format":1,"certfuzz_version":"0","profile":"corpus","kind":"","seed":0,"targets":[],"causes":[]}"#,
    )
    .unwrap();
    let new = run(&["--suppress", text(&empty)]);
    assert_eq!(new.status.code(), Some(1), "{}", stdout(&new));
    assert!(
        stdout(&new).contains("dummy parse corpus:boom crash"),
        "{}",
        stdout(&new)
    );
    let listed = run(&["--der-out", text(&dir.with_extension("out"))]);
    assert!(listed.status.success(), "{}", stderr(&listed));
    let replay = std::fs::read_to_string(dir.with_extension("out").join("boom.replay")).unwrap();
    assert!(
        replay.contains(&format!("corpus_sha256={}\n", corpus_digest(b"abort"))),
        "{replay}"
    );
}

#[test]
fn a_corpus_run_with_no_failure_has_an_empty_causes_file() {
    let dir = synthetic("no-failure");
    let causes = dir.with_extension("causes.json");
    let first = runner(&[
        "--profile",
        "corpus",
        "--corpus",
        text(&dir),
        "--causes-out",
        text(&causes),
    ]);
    assert!(first.status.success(), "{}", stderr(&first));
    assert!(
        certfuzz_rust::read_causes(&causes)
            .unwrap()
            .causes
            .is_empty()
    );
    let again = runner(&[
        "--profile",
        "corpus",
        "--corpus",
        text(&dir),
        "--suppress",
        text(&causes),
    ]);
    assert!(again.status.success(), "{}", stderr(&again));
}

#[test]
fn the_replay_directory_may_not_be_the_corpus_directory_or_inside_it() {
    let dir = synthetic("overlap");
    for out in [
        dir.clone(),
        dir.join("sub"),
        dir.join("a/b"),
        dir.join("../corpus-overlap"),
    ] {
        let output = runner(&[
            "--profile",
            "corpus",
            "--corpus",
            text(&dir),
            "--der-out",
            text(&out),
        ]);
        assert_eq!(output.status.code(), Some(2), "{}", out.display());
        assert!(stderr(&output).contains("inside it"), "{}", stderr(&output));
    }
    assert!(!dir.join("sub").exists());
    let unresolvable = dir.join("missing/../elsewhere");
    let output = runner(&[
        "--profile",
        "corpus",
        "--corpus",
        text(&dir),
        "--der-out",
        text(&unresolvable),
    ]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    let beside = dir.with_extension("beside");
    let output = runner(&[
        "--profile",
        "corpus",
        "--corpus",
        text(&dir),
        "--der-out",
        text(&beside),
    ]);
    assert!(output.status.success(), "{}", stderr(&output));
}

#[cfg(unix)]
#[test]
fn a_directory_whose_path_no_replay_line_can_hold_is_refused() {
    let parent = scratch("odd-newline");
    let dir = parent.join("two\nlines");
    std::fs::create_dir(&dir).unwrap();
    for (i, der) in deviant(60).into_iter().enumerate() {
        std::fs::write(dir.join(format!("deviant-{i:02}")), der).unwrap();
    }
    let out = parent.join("out");
    let output = runner(&[
        "--profile",
        "corpus",
        "--corpus",
        text(&dir),
        "--der-out",
        text(&out),
    ]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("no replay file can name it"),
        "{}",
        stderr(&output)
    );
}

fn replay_of_a_split(dir: &Path) -> PathBuf {
    let out = dir.with_extension("replays");
    let _ = std::fs::remove_dir_all(&out);
    let run = runner(&[
        "--profile",
        "corpus",
        "--corpus",
        text(dir),
        "--der-out",
        text(&out),
    ]);
    assert!(run.status.success(), "{}", stderr(&run));
    let mut files: Vec<PathBuf> = std::fs::read_dir(&out)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    files.sort();
    assert!(
        !files.is_empty(),
        "no split in the synthetic corpus: {}",
        stdout(&run)
    );
    files.remove(0)
}

#[test]
fn an_example_is_replayed_by_path_and_digest() {
    let dir = synthetic("replay");
    let replay = replay_of_a_split(&dir);
    let written = std::fs::read_to_string(&replay).unwrap();
    let name = replay.file_stem().unwrap().to_str().unwrap();
    let bytes = std::fs::read(dir.join(name)).unwrap();
    assert!(written.contains("profile=corpus\n"), "{written}");
    assert!(
        written.contains(&format!("corpus_sha256={}\n", corpus_digest(&bytes))),
        "{written}"
    );
    let output = runner(&["--replay", text(&replay)]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        stdout(&output).contains("1 inputs run"),
        "{}",
        stdout(&output)
    );
    assert!(
        !stderr(&output).contains("written by certfuzz"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn a_replay_of_a_changed_file_or_a_symlink_is_refused() {
    let dir = synthetic("replay-refused");
    let replay = replay_of_a_split(&dir);
    let name = replay.file_stem().unwrap().to_str().unwrap().to_owned();
    let file = dir.join(&name);
    let original = std::fs::read(&file).unwrap();
    let mut changed = original.clone();
    changed.push(1);
    std::fs::write(&file, &changed).unwrap();
    let output = runner(&["--replay", text(&replay)]);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        stderr(&output).contains("differs from the one the replay was written for"),
        "{}",
        stderr(&output)
    );
    #[cfg(unix)]
    {
        std::fs::remove_file(&file).unwrap();
        let elsewhere = dir.with_extension("elsewhere");
        std::fs::write(&elsewhere, &original).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &file).unwrap();
        let output = runner(&["--replay", text(&replay)]);
        assert_eq!(output.status.code(), Some(2));
        assert!(stderr(&output).contains("symlink"), "{}", stderr(&output));
    }
}

#[test]
fn a_replay_file_without_the_digest_is_refused() {
    let dir = synthetic("replay-bare");
    let replay = dir.with_extension("bare.replay");
    std::fs::write(
        &replay,
        format!(
            "profile=corpus\ncorpus_file={}\n",
            dir.join("cert").display()
        ),
    )
    .unwrap();
    let output = runner(&["--replay", text(&replay)]);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        stderr(&output).contains("corpus_sha256"),
        "{}",
        stderr(&output)
    );
}
