// SPDX-License-Identifier: Apache-2.0
//! `--causes-out` and `--suppress`: the causes file of a run, the report
//! section about what is new, and the exit status, over the Rust adapters.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use certfuzz::diff::{CAUSES_FORMAT, Cause, CauseFile, CauseFlag, MatrixOp};
use certfuzz_run::{Options, read_causes};

fn out(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name)
}

fn runner(args: &[&str], files: &[(&str, &Path)]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_certfuzz-run"));
    command.arg("run").args(args);
    for (flag, path) in files {
        command.arg(flag).arg(path);
    }
    command.output().expect("runs")
}

fn replayer(replay: &Path, args: &[&str], files: &[(&str, &Path)]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_certfuzz-run"));
    command.arg("replay").arg(replay).args(args);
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

fn options(args: &[&str]) -> Result<Options, String> {
    Options::parse(args.iter().map(|s| (*s).to_owned()))
}

/// A causes file that lists nothing, of its own per test: tests run in
/// parallel and a write that another test reads half done is not JSON.
fn no_causes(name: &str) -> PathBuf {
    write(
        &format!("causes-none-{name}.json"),
        r#"{"format":1,"certfuzz_version":"0","profile":"p","kind":"k","seed":0,"targets":[],"causes":[]}"#,
    )
}

#[test]
fn the_shrink_flags_are_read_and_refused_where_they_make_no_sense() {
    let o = options(&[
        "--shrink",
        "--suppress",
        "a",
        "--shrink-calls",
        "50",
        "--shrink-secs",
        "7",
    ])
    .unwrap();
    assert!(o.shrink);
    assert_eq!((o.shrink_calls, o.shrink_secs), (50, 7));
    let defaults = options(&["--shrink", "--suppress", "a"]).unwrap();
    assert_eq!((defaults.shrink_calls, defaults.shrink_secs), (10_000, 60));
    assert!(!options(&[]).unwrap().shrink);
    for bad in [
        &["--shrink"][..],
        &["--shrink-calls", "5", "--suppress", "a"],
        &["--shrink-secs", "5"],
        &["--shrink", "--suppress", "a", "--shrink-calls", "0"],
        &["--shrink", "--suppress", "a", "--shrink-secs", "x"],
    ] {
        assert!(options(bad).is_err(), "{bad:?}");
    }
    let output = runner(&["--shrink"], &[]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("--shrink needs --suppress"));
}

#[test]
fn a_path_run_takes_shrink_and_has_nothing_to_shrink_without_a_new_cause() {
    let none = no_causes("path");
    for profile in [&PATH[..], &["--profile", "bettertls"][..]] {
        let output = runner(&[profile, &["--shrink"]].concat(), &[("--suppress", &none)]);
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        assert!(
            stdout(&output).starts_with("new (0)\n"),
            "{}",
            stdout(&output)
        );
    }
}

/// A target that rejects every chain, which makes every chain with a valid
/// path an unexplained divergence, and counts what it is asked.
struct Rejecting(
    certfuzz_adapter::Handshake,
    std::rc::Rc<std::cell::Cell<usize>>,
);

impl certfuzz::diff::Driver for Rejecting {
    fn handshake(&self) -> &certfuzz_adapter::Handshake {
        &self.0
    }

    fn run_gated(
        &mut self,
        batch: &[certfuzz_adapter::Request<'_>],
        _: &[Option<certfuzz::diff::Requirement>],
    ) -> Vec<certfuzz_adapter::Outcome> {
        use certfuzz_adapter::{Outcome, Reject, RejectClass, Verdict};
        self.1.set(self.1.get() + batch.len());
        batch
            .iter()
            .map(|_| {
                Outcome::Returned(Verdict::Reject(Reject {
                    class: RejectClass::Path,
                    detail: "no".into(),
                }))
            })
            .collect()
    }
}

/// The causes of 60 chains of `source` through a `Rejecting` target named
/// `m`, as a run finds them, with the live targets to shrink them.
fn rejected_chains(
    source: certfuzz_run::PathSource,
) -> (
    certfuzz_run::PathLive,
    Vec<certfuzz::diff::CauseCount>,
    std::rc::Rc<std::cell::Cell<usize>>,
) {
    use certfuzz::diff::{Differential, Matrix};
    use certfuzz::pki::{KeyPool, bettertls_cases};
    use certfuzz_adapter::{CONTRACT_VERSION, Capabilities, Handshake, Op, SigAlg};

    let mut capabilities = Capabilities::default();
    capabilities.ops.insert(Op::Path);
    capabilities
        .sig_algs
        .insert((Op::Path, SigAlg::Ed25519), None);
    let handshake = Handshake {
        contract_version: CONTRACT_VERSION,
        name: "m".into(),
        version: "0".into(),
        build: String::new(),
        capabilities,
    };
    let asked = std::rc::Rc::new(std::cell::Cell::new(0));
    let driver = Rejecting(handshake, std::rc::Rc::clone(&asked));
    let mut differential =
        Differential::new(vec![Box::new(driver) as Box<dyn certfuzz::diff::Driver>]);
    let pool = KeyPool::new(1);
    let mut matrix = Matrix::new("p", 0, &differential.handshakes());
    match &source {
        certfuzz_run::PathSource::Profile(profile) => {
            differential.run_chain_profile_observed(profile, &pool, 0, 60, |n, case, result| {
                matrix.add_path(n, case, result);
            });
        }
        certfuzz_run::PathSource::BetterTls(kind) => {
            let cases: Vec<_> = bettertls_cases(&pool, *kind)
                .expect("builds")
                .into_iter()
                .map(|(_, _, case)| case)
                .collect();
            for (n, (case, result)) in cases
                .iter()
                .zip(differential.run_path_cases(&cases))
                .enumerate()
            {
                matrix.add_path(u64::try_from(n).unwrap(), case, &result);
            }
        }
        certfuzz_run::PathSource::Limbo { .. } => {
            let cases: Vec<_> = (0..3)
                .map(|n| certfuzz::io::ExternalPathCase {
                    source: "limbo",
                    id: format!("x::{n}"),
                    certs: vec![vec![1], vec![2]],
                    leaf: 0,
                    intermediates: vec![],
                    anchors: vec![1],
                    context: certfuzz::pki::ChainContext {
                        time: 0,
                        purpose: None,
                        peer_name: None,
                        max_depth: None,
                        policy: None,
                    },
                    expect_reachable: true,
                })
                .collect();
            differential.run_external_cases_observed(&cases, |n, case, result| {
                matrix.add_external(n, case, result);
            });
        }
    }
    let causes = matrix.causes("ed25519").list;
    let live = certfuzz_run::PathLive {
        differential,
        source,
        pool,
    };
    (live, causes, asked)
}

#[test]
fn a_path_cause_is_shrunk_and_written_with_every_certificate_of_its_chain() {
    use certfuzz::diff::CauseFlag;
    use certfuzz::pki::{ChainProfile, KeyKind};
    let profile = ChainProfile::new(vec![KeyKind::Ed25519])
        .unwrap()
        .with_violations_max(2);
    let (mut live, causes, _) = rejected_chains(certfuzz_run::PathSource::Profile(profile));
    let new: Vec<_> = causes
        .into_iter()
        .filter(|c| c.cause.flag == CauseFlag::PathUnexplained && c.cause.row != "conforming")
        .take(3)
        .collect();
    assert!(!new.is_empty());
    let unreproduced = certfuzz_run::Unreproduced::default();
    let mut shrunk = certfuzz_run::shrink_new_path(&mut live, &unreproduced, 0, &new, 2_000, 600);
    assert_eq!(shrunk.len(), new.len());
    let dir = out("shrink-path");
    let _ = std::fs::remove_dir_all(&dir);
    certfuzz_run::write_shrunk(&dir, &mut shrunk).expect("writes");
    for (at, item) in shrunk.iter().enumerate() {
        let Ok(certfuzz_run::Shrunk::Path(found)) = &item.shrink else {
            panic!("{:?}", item.shrink);
        };
        let (before, after) = (found.before.choices.len(), found.after.choices.len());
        assert!(after <= before, "{before} -> {after}");
        let name = format!("new-{}", at + 1);
        assert_eq!(item.files.as_deref(), Some(format!("{name}.*").as_str()));
        for (k, der) in found.after.certs.iter().enumerate() {
            assert_eq!(
                &std::fs::read(dir.join(format!("{name}.{k}.der"))).unwrap(),
                der
            );
        }
        assert!(
            !dir.join(format!("{name}.{}.der", found.after.certs.len()))
                .exists(),
            "one file per certificate"
        );
        let text = std::fs::read_to_string(dir.join(format!("{name}.case.txt"))).unwrap();
        assert!(
            text.starts_with(&format!("cause=m path {}", item.count.cause.row)),
            "{text}"
        );
        assert!(text.contains("\nanswer=m path: reject"), "{text}");
        let replay = std::fs::read_to_string(dir.join(format!("{name}.replay"))).unwrap();
        assert!(replay.starts_with("certfuzz_version="), "{replay}");
        assert!(
            replay.contains(&format!("\nprofile={}\n", found.after.profile)),
            "{replay}"
        );
        let replayed = certfuzz_run::replay_path_case(
            &found.after.profile,
            &certfuzz::pki::KeyPool::new(found.after.pool_seed),
            found.after.choices.clone(),
        )
        .unwrap();
        assert_eq!(replayed.certs, found.after.certs);
    }
    let text = certfuzz_run::render_triage(
        &certfuzz_run::Triage {
            causes: certfuzz::diff::Matrix::new("p", 0, &[]).causes(""),
            classification: Some(certfuzz::diff::Classification {
                new: new.clone(),
                gone: Vec::new(),
                suppressed_causes: 0,
                suppressed_cases: 0,
            }),
        },
        &shrunk,
    );
    assert_eq!(
        text.matches("      shrunk: labels [").count(),
        new.len(),
        "{text}"
    );
}

#[test]
fn a_bettertls_fixture_is_never_shrunk_and_its_target_is_not_asked_again() {
    use certfuzz::pki::KeyKind;
    let (mut live, causes, asked) =
        rejected_chains(certfuzz_run::PathSource::BetterTls(KeyKind::Ed25519));
    assert!(!causes.is_empty());
    let before = asked.get();
    let unreproduced = certfuzz_run::Unreproduced::default();
    let mut shrunk =
        certfuzz_run::shrink_new_path(&mut live, &unreproduced, 0, &causes, 2_000, 600);
    assert_eq!(shrunk.len(), causes.len());
    for item in &shrunk {
        let message = item.shrink.as_ref().expect_err("not shrunk");
        assert!(message.contains("no choices"), "{message}");
        assert!(item.answers.is_empty());
    }
    assert_eq!(asked.get(), before);
    assert_not_applicable(&shrunk, "BetterTLS fixtures have no choices");
    let dir = out("shrink-fixture");
    let _ = std::fs::remove_dir_all(&dir);
    certfuzz_run::write_shrunk(&dir, &mut shrunk).expect("writes");
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
}

#[test]
fn a_limbo_testcase_is_never_shrunk_and_its_cause_is_named_by_its_id() {
    let source = certfuzz_run::PathSource::Limbo {
        id_prefix: String::new(),
    };
    let (mut live, causes, asked) = rejected_chains(source);
    let rows: Vec<&str> = causes.iter().map(|c| c.cause.row.as_str()).collect();
    assert_eq!(rows, ["x::0", "x::1", "x::2"]);
    let before = asked.get();
    let unreproduced = certfuzz_run::Unreproduced::default();
    let shrunk = certfuzz_run::shrink_new_path(&mut live, &unreproduced, 0, &causes, 2_000, 600);
    assert_eq!(shrunk.len(), 3);
    for item in &shrunk {
        let message = item.shrink.as_ref().expect_err("not shrunk");
        assert!(
            message.contains("limbo testcases have no choices"),
            "{message}"
        );
    }
    assert_eq!(asked.get(), before);
    assert_not_applicable(&shrunk, "limbo testcases have no choices");
}

/// The `shrunk` list of the JSON document of a run whose shrinks are these.
fn shrunk_json(shrunk: &[certfuzz_run::ShrunkCause]) -> Vec<serde_json::Value> {
    let options = Options::default();
    let text = certfuzz_run::render_json(&certfuzz_run::Document {
        command: "run",
        options: &options,
        meta: &certfuzz_run::RunMeta {
            handshakes: Vec::new(),
            profile: "p".to_owned(),
            seed: 0,
        },
        body: certfuzz_run::Body::Path(&certfuzz::diff::PathReport::new(&[]), None),
        triage: None,
        shrunk,
        unreproduced: &certfuzz_run::Unreproduced::default(),
        exit_status: 0,
        write_errors: &[],
    })
    .expect("renders");
    let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
    doc["shrunk"].as_array().unwrap().clone()
}

fn assert_not_applicable(shrunk: &[certfuzz_run::ShrunkCause], reason: &str) {
    for item in shrunk {
        assert!(item.not_applicable);
    }
    let items = shrunk_json(shrunk);
    assert_eq!(items.len(), shrunk.len());
    for item in items {
        assert_eq!(item["shrink_status"], "not-applicable", "{item}");
        assert!(item["reason"].as_str().unwrap().contains(reason), "{item}");
        assert!(item["shrink"].is_null());
        assert_eq!(item["files"], serde_json::json!([]));
        assert_eq!(item["answer_records"], serde_json::json!([]));
    }
}

const SHRINK: [&str; 8] = [
    "--seed",
    "1",
    "--cases",
    "80",
    "--shrink",
    "--shrink-calls",
    "120",
    "--shrink-secs",
];

fn shrink_run(dir: &Path) -> Output {
    let none = no_causes(&dir.file_name().unwrap().to_string_lossy());
    let _ = std::fs::remove_dir_all(dir);
    runner(
        &[&SHRINK[..], &["600"]].concat(),
        &[("--suppress", &none), ("--der-out", dir)],
    )
}

#[test]
fn every_new_cause_is_shrunk_to_a_case_that_replays() {
    let dir = out("shrink-files");
    let output = shrink_run(&dir);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    let text = stdout(&output);
    let new: usize = text
        .strip_prefix("new (")
        .and_then(|rest| rest.split(')').next())
        .and_then(|n| n.parse().ok())
        .expect("a count of new causes");
    assert!(new > 1, "{text}");
    assert_eq!(
        text.matches("      shrunk: labels [").count(),
        new,
        "{text}"
    );
    for at in 1..=new {
        for extension in ["replay", "der"] {
            assert!(dir.join(format!("new-{at}.{extension}")).exists(), "{at}");
        }
        assert!(text.contains(&format!("new-{at}.*")), "{text}");
    }
    assert!(!text.contains("not reproduced"), "{text}");
    assert!(
        text.contains("; reused; new-"),
        "targets that share an example share a shrink: {text}"
    );
    assert!(!text.contains("not shrunk"), "{text}");
    let first = text
        .lines()
        .nth(1)
        .and_then(|line| line.trim().split("  ").next())
        .expect("a first cause");
    let [target, op, row, flag] = first.split(' ').collect::<Vec<_>>()[..] else {
        panic!("{first:?} is not a cause");
    };
    let causes = out("shrink-replay-causes.json");
    let replayed = replayer(&dir.join("new-1.replay"), &[], &[("--causes-out", &causes)]);
    assert!(replayed.status.success(), "{}", stderr(&replayed));
    assert!(
        read_causes(&causes).unwrap().causes.iter().any(|c| {
            (c.target.as_str(), c.row.as_str(), c.flag.name()) == (target, row, flag)
                && format!("{:?}", c.op).to_lowercase() == op
        }),
        "the shrunk case of {first} does not raise it"
    );
    let replay = std::fs::read_to_string(dir.join("new-1.replay")).unwrap();
    assert!(replay.starts_with("certfuzz_version="), "{replay}");
    let replayed = replayer(&dir.join("new-1.replay"), &[], &[]);
    assert!(replayed.status.success(), "{}", stderr(&replayed));
    assert!(
        stdout(&replayed).contains("1 cases"),
        "{}",
        stdout(&replayed)
    );
    let verify = text
        .split("\ngone (")
        .next()
        .unwrap()
        .lines()
        .filter(|line| {
            line.starts_with("  ") && !line.starts_with("   ") && line.contains(" verify ")
        })
        .count();
    let issuers = std::fs::read_dir(&dir)
        .unwrap()
        .filter(|e| {
            let name = e.as_ref().unwrap().file_name();
            let name = name.to_string_lossy();
            name.starts_with("new-") && name.ends_with(".issuer.der")
        })
        .count();
    assert_eq!(issuers, verify, "{text}");
}

#[test]
fn the_same_inputs_shrink_to_the_same_bytes() {
    let (a, b) = (out("shrink-a"), out("shrink-b"));
    let (first, second) = (shrink_run(&a), shrink_run(&b));
    assert_eq!(stdout(&first), stdout(&second));
    let names = |dir: &Path| {
        let mut names: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        names.sort();
        names
    };
    assert_eq!(names(&a), names(&b));
    for name in names(&a) {
        assert_eq!(
            std::fs::read(a.join(&name)).unwrap(),
            std::fs::read(b.join(&name)).unwrap(),
            "{name:?}"
        );
    }
}

#[test]
fn a_shrink_with_no_time_says_so_for_every_cause() {
    let none = no_causes("time");
    let options = Options {
        seed: 1,
        cases: 80,
        shrink: true,
        suppress: vec![none.clone()],
        ..Options::default()
    };
    let mut run = certfuzz_run::run_with_matrix(&options).expect("runs");
    let matrix = run.matrix.take().expect("a matrix");
    let triage = certfuzz_run::triage(&matrix, "ed25519", &[read_causes(&none).unwrap()]);
    let new = triage.classification.expect("classified").new;
    let mut live = run.live.take().expect("live targets");
    let shrunk = certfuzz_run::shrink_new(&mut live, &run.unreproduced, 1, &new, 100, 0);
    assert_eq!(shrunk.len(), new.len());
    assert!(!shrunk.is_empty());
    use certfuzz::diff::ShrinkEnd::{Reused, TimeUp};
    for item in &shrunk {
        let found = item.shrink.as_ref().expect("a result");
        // What an earlier cause's shrunk case already raises needs no time.
        assert!(matches!(found.end(), TimeUp | Reused), "{:?}", found.end());
        assert_eq!(found.calls(), 1);
    }
    assert_eq!(shrunk[0].shrink.as_ref().unwrap().end(), TimeUp);
    let text = certfuzz_run::render_triage(
        &certfuzz_run::triage(&matrix, "ed25519", &[read_causes(&none).unwrap()]),
        &shrunk,
    );
    assert!(text.contains("1 call; time cap"), "{text}");
    let statuses = shrunk_json(&shrunk);
    assert_eq!(statuses[0]["shrink_status"], "budget");
    assert_eq!(statuses[0]["reason"], "time cap");
    assert_eq!(statuses[0]["shrink"]["end"], "time cap");
    for item in &statuses[1..] {
        let status = item["shrink_status"].as_str().unwrap();
        assert_eq!(
            status,
            if item["shrink"]["end"] == "reused" {
                "shrunk"
            } else {
                "budget"
            }
        );
    }
    let mut shrunk = shrunk;
    let Ok(certfuzz_run::Shrunk::Case(first)) = shrunk[0].shrink.as_mut() else {
        panic!("a shrunk case");
    };
    first.end = certfuzz::diff::ShrinkEnd::NotReproduced;
    let failed = shrunk_json(&shrunk);
    assert_eq!(failed[0]["shrink_status"], "not-reproduced");
    assert_eq!(failed[0]["shrink"]["reproduced"], false);
    assert!(
        failed[0]["reason"]
            .as_str()
            .unwrap()
            .contains("did not raise")
    );
    let text = certfuzz_run::render_triage(
        &certfuzz_run::triage(&matrix, "ed25519", &[read_causes(&none).unwrap()]),
        &shrunk,
    );
    assert!(
        text.contains("      not reproduced; example written unshrunk: labels ["),
        "{text}"
    );
    assert_eq!(
        text.matches("      shrunk: labels [").count(),
        shrunk.len() - 1
    );
}

#[test]
fn the_files_of_a_shrunk_verify_cause_include_its_issuer() {
    use certfuzz::diff::{Cause, CauseCount, CauseFlag, CauseShrink, MatrixOp, ShrinkEnd};
    use certfuzz::engine::{Budget, TestCase};
    use certfuzz::pki::{KeyKind, KeyPool, Profile, Rfc5280};
    use std::rc::Rc;

    let pool = KeyPool::new(3);
    let case = Rfc5280::new(KeyKind::Ed25519)
        .generate(&mut TestCase::random(5, Budget::default()), &pool)
        .expect("generates");
    let item = |op, spki: Option<Vec<u8>>| certfuzz_run::ShrunkCause {
        count: CauseCount {
            cause: Cause {
                target: "t".into(),
                op,
                row: "conforming".into(),
                flag: CauseFlag::RejectsBenign,
            },
            cases: 1,
            example: 5,
        },
        shrink: Ok(certfuzz_run::Shrunk::Case(CauseShrink {
            example: 5,
            cause: Cause {
                target: "t".into(),
                op,
                row: "conforming".into(),
                flag: CauseFlag::RejectsBenign,
            },
            before: Rc::new(case.clone()),
            after: Rc::new(case.clone()),
            issuer_spki: spki,
            calls: 1,
            end: ShrinkEnd::FixedPoint,
        })),
        answers: Vec::new(),
        records: Vec::new(),
        not_applicable: false,
        panics: Vec::new(),
        files: None,
        file_names: Vec::new(),
    };
    let dir = out("shrink-issuer");
    let _ = std::fs::remove_dir_all(&dir);
    let mut items = [
        item(MatrixOp::Verify, Some(vec![1, 2, 3])),
        item(MatrixOp::Parse, Some(vec![4])),
        item(MatrixOp::Verify, None),
    ];
    certfuzz_run::write_shrunk(&dir, &mut items).expect("writes");
    assert_eq!(
        std::fs::read(dir.join("new-1.issuer.der")).unwrap(),
        [1, 2, 3]
    );
    assert!(!dir.join("new-2.issuer.der").exists());
    assert!(!dir.join("new-3.issuer.der").exists());
    for at in 1..=3 {
        assert_eq!(
            std::fs::read(dir.join(format!("new-{at}.der"))).unwrap(),
            case.der
        );
        let text = std::fs::read_to_string(dir.join(format!("new-{at}.replay"))).unwrap();
        assert!(text.starts_with(&format!("certfuzz_version={}\n", case.certfuzz_version)));
    }
    assert_eq!(items[0].files.as_deref(), Some("new-1.*"));
}

#[test]
fn panics_that_no_replay_reproduced_during_a_shrink_are_the_causes_and_not_the_runs() {
    use certfuzz::diff::{Cause, CauseCount, CauseFlag, Differential, MatrixOp};
    use certfuzz::engine::{Budget, TestCase};
    use certfuzz::pki::{KeyKind, KeyPool, Profile, Rfc5280, Violations};
    use certfuzz_adapter::{
        CONTRACT_VERSION, Capabilities, Handshake, Op, Outcome, Request, Response, Verdict,
    };

    /// Accepts every parse and notes a panic that no replay reproduced, as
    /// the in-process driver does, whenever it is asked.
    struct Noting(Handshake, certfuzz_run::Unreproduced);

    impl certfuzz::diff::Driver for Noting {
        fn handshake(&self) -> &Handshake {
            &self.0
        }

        fn run_gated(
            &mut self,
            batch: &[Request<'_>],
            _: &[Option<certfuzz::diff::Requirement>],
        ) -> Vec<Outcome> {
            let mut notes = self.1.borrow_mut();
            notes.entry("noting".into()).or_insert((0, "boom".into())).0 += 1;
            batch
                .iter()
                .map(|_| Outcome::Returned(Verdict::Accept(Response::Parsed(Box::default()))))
                .collect()
        }
    }

    let mut capabilities = Capabilities::default();
    capabilities.ops.insert(Op::Parse);
    let handshake = Handshake {
        contract_version: CONTRACT_VERSION,
        name: "noting".into(),
        version: "0".into(),
        build: String::new(),
        capabilities,
    };
    let unreproduced = certfuzz_run::Unreproduced::default();
    unreproduced
        .borrow_mut()
        .insert("earlier".into(), (3, "from the run".into()));
    let pool = KeyPool::new(1);
    let profile = Rfc5280::new(KeyKind::Ed25519).with_violations(Violations::Random);
    let row = "asn1.integer.empty";
    let example = (0..3000)
        .find(|seed| {
            profile
                .generate(&mut TestCase::random(*seed, Budget::default()), &pool)
                .is_ok_and(|case| case.labels.iter().any(|(_, label)| label.id == row))
        })
        .expect("a case with the label");
    let mut live = certfuzz_run::Live {
        differential: Differential::new(vec![
            Box::new(Noting(handshake, unreproduced.clone())) as Box<dyn certfuzz::diff::Driver>
        ]),
        profile: Box::new(profile),
        pool,
    };
    let new = [CauseCount {
        cause: Cause {
            target: "noting".into(),
            op: MatrixOp::Parse,
            row: row.into(),
            flag: CauseFlag::AcceptsMustReject,
        },
        cases: 1,
        example,
    }];
    let shrunk = certfuzz_run::shrink_new(&mut live, &unreproduced, 0, &new, 20, 600);
    assert_eq!(shrunk[0].panics.len(), 1, "{:?}", shrunk[0].panics);
    assert!(
        shrunk[0].panics[0].starts_with("noting: "),
        "{:?}",
        shrunk[0].panics
    );
    let kept = unreproduced.borrow();
    assert_eq!(kept.len(), 1, "{kept:?}");
    assert_eq!(kept["earlier"], (3, "from the run".to_owned()));
}

/// Case 506 of this run is accepted by AWS-LC although a self-issued CA
/// with pathLenConstraint 0 has four CAs below it, which BoringSSL and
/// OpenSSL refuse: AWS-LC skips the check for a self-issued certificate
/// (`crypto/x509/x509_vfy.c`). Needs the AWS-LC worker.
#[test]
#[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
fn a_path_cause_of_aws_lc_is_shrunk_to_a_chain_that_replays_the_accept() {
    let worker = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../target/c/aws-lc/plain/certfuzz-worker");
    if !worker.exists() {
        eprintln!("skipped: {} is not built", worker.display());
        return;
    }
    let none = no_causes("path-aws-lc");
    let (a, b) = (out("shrink-path-aws-lc-a"), out("shrink-path-aws-lc-b"));
    let run = |dir: &Path| {
        let _ = std::fs::remove_dir_all(dir);
        runner(
            &[
                "--profile",
                "chain;depth-max=4;defects-max=2;extras-max=2;kinds=ecdsa-p384;violations-max=2",
                "--kind",
                "ecdsa-p384",
                "--seed",
                "191000000",
                "--cases",
                "507",
                "--targets",
                "aws-lc",
                "--shrink",
                "--shrink-calls",
                "2000",
                "--shrink-secs",
                "3600",
            ],
            &[("--suppress", &none), ("--der-out", dir)],
        )
    };
    let (first, second) = (run(&a), run(&b));
    assert_eq!(first.status.code(), Some(1), "{}", stderr(&first));
    let text = stdout(&first);
    assert!(
        text.contains("aws-lc path pki.chain.self-issued path-unexplained"),
        "{text}"
    );
    assert!(!text.contains("not shrunk"), "{text}");
    assert_eq!(stdout(&second), text);
    let sidecar = std::fs::read_to_string(a.join("new-1.case.txt")).unwrap();
    assert!(sidecar.contains("answer=aws-lc path: accept"), "{sidecar}");
    let replayed = replayer(
        &a.join("new-1.replay"),
        &[
            "--targets",
            "aws-lc,boringssl,openssl",
            "--causes-out",
            out("shrink-path-aws-lc-replay.json").to_str().unwrap(),
        ],
        &[],
    );
    assert!(replayed.status.success(), "{}", stderr(&replayed));
    let causes = read_causes(&out("shrink-path-aws-lc-replay.json")).unwrap();
    assert!(
        causes
            .causes
            .iter()
            .any(|c| (c.target.as_str(), c.row.as_str(), c.flag)
                == (
                    "aws-lc",
                    "pki.chain.self-issued",
                    CauseFlag::PathUnexplained
                )),
        "{causes:?}"
    );
}

#[test]
fn a_drifted_path_shrink_says_which_targets_stand_otherwise_in_the_report_and_the_files() {
    use certfuzz::diff::{CauseFlag, PathDrift, PathStanding};
    use certfuzz::pki::{ChainProfile, KeyKind};
    let profile = ChainProfile::new(vec![KeyKind::Ed25519]).unwrap();
    let (mut live, causes, _) = rejected_chains(certfuzz_run::PathSource::Profile(profile));
    let new: Vec<_> = causes
        .into_iter()
        .filter(|c| c.cause.flag == CauseFlag::PathUnexplained)
        .take(2)
        .collect();
    assert_eq!(new.len(), 2);
    let unreproduced = certfuzz_run::Unreproduced::default();
    let mut shrunk = certfuzz_run::shrink_new_path(&mut live, &unreproduced, 0, &new, 200, 600);
    for item in &shrunk {
        let Ok(certfuzz_run::Shrunk::Path(found)) = &item.shrink else {
            panic!("{:?}", item.shrink);
        };
        assert_eq!(found.drift, [], "one target cannot drift from itself");
    }
    // Only the first shrink drifted.
    let Ok(certfuzz_run::Shrunk::Path(first)) = shrunk[0].shrink.as_mut() else {
        panic!("a path shrink");
    };
    first.drift = vec![PathDrift {
        target: "other".into(),
        before: PathStanding::Agrees,
        after: PathStanding::DisagreesUnexplained,
    }];
    let dir = out("shrink-drift");
    let _ = std::fs::remove_dir_all(&dir);
    certfuzz_run::write_shrunk(&dir, &mut shrunk).expect("writes");
    let sidecar =
        |at: usize| std::fs::read_to_string(dir.join(format!("new-{at}.case.txt"))).unwrap();
    assert!(
        sidecar(1).contains("\ndrift.other=agrees -> disagrees (unexplained)\n"),
        "{}",
        sidecar(1)
    );
    assert!(!sidecar(2).contains("drift."), "{}", sidecar(2));
    let text = certfuzz_run::render_triage(
        &certfuzz_run::Triage {
            causes: certfuzz::diff::Matrix::new("p", 0, &[]).causes(""),
            classification: Some(certfuzz::diff::Classification {
                new,
                gone: Vec::new(),
                suppressed_causes: 0,
                suppressed_cases: 0,
            }),
        },
        &shrunk,
    );
    assert_eq!(
        text.matches("drifted (the shrunk chain stands otherwise on other targets): other agrees -> disagrees (unexplained)\n")
            .count(),
        1,
        "{text}"
    );
    assert_eq!(text.matches("drifted").count(), 1, "{text}");

    let triage = certfuzz_run::Triage {
        causes: certfuzz::diff::Matrix::new("p", 0, &[]).causes(""),
        classification: None,
    };
    let options = Options::default();
    let document = certfuzz_run::render_json(&certfuzz_run::Document {
        command: "run",
        options: &options,
        meta: &certfuzz_run::RunMeta {
            handshakes: Vec::new(),
            profile: "p".to_owned(),
            seed: 0,
        },
        body: certfuzz_run::Body::Path(&certfuzz::diff::PathReport::new(&[]), None),
        triage: Some(&triage),
        shrunk: &shrunk,
        unreproduced: &unreproduced,
        exit_status: 1,
        write_errors: &[],
    })
    .expect("renders");
    let doc: serde_json::Value = serde_json::from_str(&document).unwrap();
    let items = doc["shrunk"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(
        items[0]["shrink"]["drift"],
        serde_json::json!([{
            "target": "other",
            "before": "agrees",
            "after": "disagrees (unexplained)",
        }])
    );
    assert_eq!(items[1]["shrink"]["drift"], serde_json::json!([]));
    for item in items {
        assert!(item["shrink"]["calls"].is_u64() && item["shrink"]["end"].is_string());
        assert_eq!(item["shrink"]["reproduced"], true);
        assert!(item["error"].is_null());
        assert!(item["cause"]["flag"].is_string());
    }
}

#[test]
fn the_json_report_has_a_shrink_for_every_new_cause_and_is_deterministic() {
    let run = |dir: &Path, format: &str| {
        let none = no_causes(&dir.file_name().unwrap().to_string_lossy());
        let _ = std::fs::remove_dir_all(dir);
        runner(
            &[&SHRINK[..], &["600", "--format", format]].concat(),
            &[("--suppress", &none), ("--der-out", dir)],
        )
    };
    let (a, t) = (out("shrink-json-a"), out("shrink-json-t"));
    let (first, second, text) = (run(&a, "json"), run(&a, "json"), run(&t, "text"));
    assert_eq!(first.status.code(), Some(1), "{}", stderr(&first));
    assert_eq!(first.stdout, second.stdout);
    let doc: serde_json::Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(doc["exit_status"], 1);
    let new = doc["triage"]["classification"]["new"].as_array().unwrap();
    let shrunk = doc["shrunk"].as_array().unwrap();
    assert!(new.len() > 1);
    assert_eq!(shrunk.len(), new.len());
    let text = stdout(&text);
    assert_eq!(
        text.matches("      shrunk: labels [").count()
            + text
                .matches("      not reproduced; example written unshrunk")
                .count(),
        shrunk.iter().filter(|s| !s["shrink"].is_null()).count(),
        "{text}"
    );
    for item in shrunk {
        let found = &item["shrink"];
        assert!(found["labels_after"].is_array(), "{item}");
        assert!(found["choices_after"].as_u64() <= found["choices_before"].as_u64());
        let files = item["files"].as_array().unwrap();
        assert!(
            !files.is_empty()
                && files
                    .iter()
                    .all(|f| f.as_str().unwrap().starts_with("new-")),
            "{item}"
        );
        for file in files {
            assert!(a.join(file.as_str().unwrap()).exists(), "{item}");
        }
        assert!(
            ["shrunk", "budget", "not-reproduced"]
                .contains(&item["shrink_status"].as_str().unwrap()),
            "{item}"
        );
        let records = item["answer_records"].as_array().unwrap();
        assert!(!records.is_empty());
        assert_eq!(records.len(), item["answers"].as_array().unwrap().len());
        for record in records {
            assert!(record["target"].is_string() && record["observed"].is_string());
            assert!(["parse", "verify"].contains(&record["op"].as_str().unwrap()));
            assert!(record["verdict"].is_string(), "{record}");
            assert_eq!(
                record["reject_class"].is_string(),
                record["verdict"] == "reject",
                "{record}"
            );
        }
        assert!(item["panics"].is_array());
    }
    assert_eq!(doc["run"]["der_out"], a.to_str().unwrap());
}
