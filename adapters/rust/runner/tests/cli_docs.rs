// SPDX-License-Identifier: Apache-2.0
//! `docs/cli.md` is the usage text of the two binaries, so that the page and
//! the programs cannot disagree. After a change to a usage text, regenerate it
//! with `CERTFUZZ_UPDATE_CLI_DOCS=1 cargo test --manifest-path
//! adapters/rust/Cargo.toml -p certfuzz-run --test cli_docs`.

use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::Command;

type Program = fn(&[&str]) -> String;

const UPDATE: &str = "CERTFUZZ_UPDATE_CLI_DOCS";

fn page_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../docs/cli.md")
}

fn certfuzz(args: &[&str]) -> String {
    let out = certfuzz::cli::run(args.iter().map(|a| (*a).to_owned()))
        .unwrap_or_else(|e| panic!("certfuzz {args:?}: {}", e.message));
    out.stdout
}

fn certfuzz_run(args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_certfuzz-run"))
        .args(args)
        .output()
        .expect("certfuzz-run starts");
    assert!(out.status.success(), "certfuzz-run {args:?} fails");
    String::from_utf8(out.stdout).expect("usage text is UTF-8")
}

/// The usage of `command` as `help` prints it, checked against `--help`,
/// which the usage says is the same.
fn usage(program: Program, command: Option<&str>) -> String {
    let Some(command) = command else {
        let text = program(&["help"]);
        assert_eq!(text, program(&["--help"]));
        return text;
    };
    let text = program(&["help", command]);
    assert_eq!(text, program(&[command, "--help"]), "{command}");
    text
}

fn render() -> String {
    let mut page = String::from(
        "# Command-line reference\n\n\
         The usage text of `certfuzz` and `certfuzz-run`, as `help` prints it. This page is generated: change the\n\
         usage text in the source and regenerate it with\n\
         `CERTFUZZ_UPDATE_CLI_DOCS=1 cargo test --manifest-path adapters/rust/Cargo.toml -p certfuzz-run --test cli_docs`.\n\
         The files that the commands read and write are described in [formats.md](formats.md), and the tasks in\n\
         [getting-started.md](getting-started.md) and [test-your-library.md](test-your-library.md).\n",
    );
    let sections: [(&str, Program, Option<&str>); 7] = [
        ("certfuzz", certfuzz, None),
        ("certfuzz emit", certfuzz, Some("emit")),
        ("certfuzz explain", certfuzz, Some("explain")),
        ("certfuzz-run", certfuzz_run, None),
        ("certfuzz-run run", certfuzz_run, Some("run")),
        ("certfuzz-run replay", certfuzz_run, Some("replay")),
        ("certfuzz-run targets", certfuzz_run, Some("targets")),
    ];
    for (title, program, command) in sections {
        let text = usage(program, command);
        write!(
            page,
            "\n## `{title}`\n\n```text\n{}\n```\n",
            text.trim_end()
        )
        .expect("string write");
    }
    page
}

#[test]
fn cli_page_matches_the_binaries() {
    let expected = render();
    let path = page_path();
    if std::env::var_os(UPDATE).is_some() {
        std::fs::write(&path, &expected).expect("writes docs/cli.md");
        return;
    }
    let committed = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        committed == expected,
        "docs/cli.md is out of date; regenerate it with `{UPDATE}=1 cargo test --manifest-path \
         adapters/rust/Cargo.toml -p certfuzz-run --test cli_docs`"
    );
}
