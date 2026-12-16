// SPDX-License-Identifier: Apache-2.0
//! The subcommands: which flags each takes, the refusal of the flat form that
//! predates them, and what the binary does with a refused command line.

use std::process::{Command, Output};

use certfuzz_run::{Invocation, parse_command};

fn parse(args: &[&str]) -> Result<Invocation, String> {
    parse_command(args.iter().map(|s| (*s).to_owned()))
}

fn binary(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_certfuzz-run"))
        .args(args)
        .output()
        .expect("runs")
}

#[test]
fn every_subcommand_parses_its_flags() {
    let Ok(Invocation::Run(options)) = parse(&[
        "run",
        "--profile",
        "chain",
        "--cases",
        "5",
        "--format",
        "json",
    ]) else {
        panic!("run does not parse");
    };
    assert_eq!((options.profile.as_str(), options.cases), ("chain", 5));
    assert_eq!(options.format, certfuzz_run::Format::Json);
    assert!(matches!(parse(&["run"]), Ok(Invocation::Run(_))));
    let Ok(Invocation::Replay(options)) = parse(&[
        "replay",
        "x.replay",
        "--targets",
        "rust",
        "--format",
        "json",
    ]) else {
        panic!("replay does not parse");
    };
    assert_eq!(options.replay.as_deref(), Some("x.replay".as_ref()));
    let Ok(Invocation::Targets(options)) = parse(&["targets", "--targets", "rust"]) else {
        panic!("targets does not parse");
    };
    assert_eq!(options.targets, ["rust"]);
}

#[test]
fn help_has_a_usage_per_command() {
    let help = |args: &[&str]| match parse(args) {
        Ok(Invocation::Help(text)) => text,
        other => panic!("{args:?}: {other:?}"),
    };
    assert!(help(&["help"]).contains("commands:"));
    assert!(help(&["--help"]).contains("commands:"));
    assert!(help(&["help", "run"]).starts_with("usage: certfuzz-run run "));
    assert!(help(&["run", "--help"]).starts_with("usage: certfuzz-run run "));
    assert!(help(&["help", "replay"]).starts_with("usage: certfuzz-run replay FILE"));
    assert!(help(&["replay", "-h"]).starts_with("usage: certfuzz-run replay FILE"));
    assert!(help(&["help", "targets"]).starts_with("usage: certfuzz-run targets "));
    assert!(parse(&["help", "nope"]).is_err());
}

#[test]
fn an_unknown_or_missing_command_is_refused() {
    assert!(parse(&[]).unwrap_err().contains("a command is needed"));
    assert!(parse(&["fuzz"]).unwrap_err().contains("not a command"));
    assert!(parse(&["Run"]).unwrap_err().contains("not a command"));
}

#[test]
fn the_flat_form_is_refused_with_the_command_to_use() {
    let error = parse(&["--profile", "chain", "--cases", "3"]).unwrap_err();
    assert!(error.contains("certfuzz-run run --profile"), "{error}");
    let error = parse(&["--list-targets"]).unwrap_err();
    assert!(error.contains("certfuzz-run targets"), "{error}");
    let error = parse(&["--replay", "x.replay"]).unwrap_err();
    assert!(error.contains("certfuzz-run replay FILE"), "{error}");
}

#[test]
fn a_command_refuses_the_flags_of_the_others() {
    for args in [
        &["replay", "f", "--profile", "chain"][..],
        &["replay", "f", "--kind", "ed25519"],
        &["replay", "f", "--seed", "1"],
        &["replay", "f", "--cases", "1"],
        &["replay", "f", "--violations", "never"],
        &["replay", "f", "--shrink"],
        &["replay", "f", "--corpus", "d"],
        &["targets", "--cases", "1"],
        &["targets", "--format", "json"],
        &["targets", "--der-out", "d"],
    ] {
        let error = parse(args).unwrap_err();
        assert!(error.contains("does not apply to"), "{args:?}: {error}");
    }
}

#[test]
fn replay_needs_exactly_one_file_and_run_none() {
    assert!(
        parse(&["replay"])
            .unwrap_err()
            .contains("needs a replay FILE")
    );
    assert!(
        parse(&["replay", "a", "b"])
            .unwrap_err()
            .contains("unknown argument")
    );
    assert!(
        parse(&["run", "a"])
            .unwrap_err()
            .contains("unknown argument")
    );
    assert!(
        parse(&["run", "--format", "yaml"])
            .unwrap_err()
            .contains("text or json")
    );
    assert!(
        parse(&["run", "--format"])
            .unwrap_err()
            .contains("needs a value")
    );
}

#[test]
fn the_binary_exits_2_on_a_refused_command_line() {
    for args in [
        &[][..],
        &["--cases", "3"],
        &["--list-targets"],
        &["bogus"],
        &["run", "--nope"],
        &["replay"],
        &["replay", "/no/such/file"],
    ] {
        let output = binary(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.starts_with("certfuzz-run: "), "{args:?}: {stderr}");
    }
}

#[test]
fn the_binary_prints_help_on_stdout_and_lists_targets() {
    for args in [
        &["help"][..],
        &["--help"],
        &["run", "--help"],
        &["help", "replay"],
    ] {
        let output = binary(args);
        assert_eq!(output.status.code(), Some(0), "{args:?}");
        assert!(String::from_utf8_lossy(&output.stdout).starts_with("usage: certfuzz-run"));
        assert!(output.stderr.is_empty(), "{args:?}");
    }
    let output = binary(&["targets"]);
    assert_eq!(output.status.code(), Some(0));
    let text = String::from_utf8_lossy(&output.stdout);
    for name in ["webpki", "x509-parser", "x509-cert"] {
        assert!(text.contains(name), "{text}");
    }
}

#[test]
fn a_flag_cannot_be_the_value_of_another_and_help_takes_one_command() {
    assert_eq!(
        parse(&["run", "--der-out", "--help"]).unwrap_err(),
        "--der-out needs a value"
    );
    assert!(
        parse(&["help", "run", "extra"])
            .unwrap_err()
            .contains("at most one command")
    );
    assert!(parse(&["help", "nope", "extra"]).is_err());
}

#[test]
fn limbo_and_bettertls_refuse_the_flags_that_choose_generated_cases() {
    for (profile, flag, value) in [
        ("limbo", "--kind", "ed25519"),
        ("limbo", "--cases", "5"),
        ("limbo", "--seed", "1"),
        ("limbo;id=a::", "--cases", "5"),
        ("bettertls", "--cases", "5"),
    ] {
        let error = parse(&["run", "--profile", profile, flag, value]).unwrap_err();
        assert!(
            error.contains(flag) && error.contains("does not apply to the"),
            "{profile} {flag}: {error}"
        );
    }
    for args in [
        &[
            "run",
            "--profile",
            "limbo",
            "--limbo",
            "f",
            "--targets",
            "rust",
        ][..],
        &["run", "--profile", "bettertls", "--kind", "ecdsa-p256"],
    ] {
        assert!(parse(args).is_ok(), "{args:?}");
    }
}

/// The parser looks every `-` argument up in the table before it reads it,
/// so a flag that only a match arm knows is unknown.
#[test]
fn a_dash_argument_that_is_not_in_the_table_is_unknown_on_every_command() {
    for command in [&["run"][..], &["replay", "f"], &["targets"]] {
        let mut args = command.to_vec();
        args.push("--zzz");
        assert!(
            parse(&args).unwrap_err().contains("unknown argument"),
            "{args:?}"
        );
    }
}
