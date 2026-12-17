// SPDX-License-Identifier: Apache-2.0
//! The commands that the docs show run as written, and the output they show
//! is the output they give. Every `console` block of the pages below is a list
//! of `$ command` lines. A `certfuzz-run` or `certfuzz` command runs for real,
//! in order, in one scratch directory per page, and its exit status must be the
//! one the line says (`# exit N`, 0 by default). `certfuzz` is a binary built
//! from the core workspace with its default features, which is what
//! `cargo install` gives a reader. A `cargo install` command is not run but is
//! checked against the manifests.
//!
//! A `text` block shows output, and the output of the last command of the
//! `console` block before it must contain its lines, in order and next to each
//! other. A line that is only `...` stands for any number of lines, and a line
//! that ends in `...` stands for the rest of that line; trailing spaces do not
//! count. The pages say so where they shorten output.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use pulldown_cmark::{CodeBlockKind, Event, Parser, Tag, TagEnd};

/// The pages whose commands are run. A page with a `console` block that is not
/// listed fails `every_console_block_is_in_a_listed_page`.
const PAGES: &[&str] = &[
    "README.md",
    "docs/getting-started.md",
    "docs/test-your-library.md",
];

/// The prefix with which a docs page runs the runner from a checkout; what
/// follows it is the command line of `certfuzz-run`.
const CARGO_RUN: &[&str] = &[
    "cargo",
    "run",
    "--release",
    "--manifest-path",
    "adapters/rust/Cargo.toml",
    "-p",
    "certfuzz-run",
    "--",
];

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

#[derive(Debug)]
struct DocCommand {
    page: &'static str,
    line: String,
    words: Vec<String>,
    redirect: Option<String>,
    exit: i32,
}

/// The fenced blocks of `markdown` whose info string is `console` or `text`,
/// in order, as (info string, text).
fn blocks(markdown: &str) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let mut current: Option<(String, String)> = None;
    for event in Parser::new(markdown) {
        match event {
            Event::Start(Tag::CodeBlock(CodeBlockKind::Fenced(kind)))
                if matches!(&*kind, "console" | "text") =>
            {
                current = Some((kind.to_string(), String::new()));
            }
            Event::Text(text) => {
                if let Some((_, block)) = current.as_mut() {
                    block.push_str(&text);
                }
            }
            Event::End(TagEnd::CodeBlock) => found.extend(current.take()),
            _ => {}
        }
    }
    found
}

fn has_console_block(markdown: &str) -> bool {
    blocks(markdown).iter().any(|(info, _)| info == "console")
}

fn commands(page: &'static str, block: &str) -> Vec<DocCommand> {
    let mut out = Vec::new();
    for line in block.lines() {
        let command = line
            .strip_prefix("$ ")
            .unwrap_or_else(|| panic!("{page}: a console line without `$ `: {line}"));
        let (command, exit) = match command.rsplit_once("  # exit ") {
            Some((command, n)) => (command, n.parse().expect("an exit status")),
            None => (command, 0),
        };
        assert!(
            !command.contains(['\'', '"', '\\', '|', ';', '&', '`', '$', '*']),
            "{page}: `{command}` uses shell syntax that this test does not run"
        );
        let mut words: Vec<String> = command.split_whitespace().map(str::to_owned).collect();
        let redirect = match words.len().checked_sub(2) {
            Some(at) if words[at] == ">" => {
                let file = words.pop().expect("a file name");
                words.pop();
                Some(file)
            }
            _ => None,
        };
        assert!(!words.iter().any(|w| w.contains('>')), "{page}: {command}");
        out.push(DocCommand {
            page,
            line: command.to_owned(),
            words,
            redirect,
            exit,
        });
    }
    out
}

/// The packages of both workspaces with their binaries and repository.
fn packages() -> Vec<serde_json::Value> {
    let mut all = Vec::new();
    for manifest in ["Cargo.toml", "adapters/rust/Cargo.toml"] {
        let out = Command::new(env!("CARGO"))
            .args([
                "metadata",
                "--no-deps",
                "--format-version",
                "1",
                "--offline",
            ])
            .arg("--manifest-path")
            .arg(repo().join(manifest))
            .output()
            .expect("cargo metadata runs");
        assert!(out.status.success(), "cargo metadata {manifest}");
        let value: serde_json::Value =
            serde_json::from_slice(&out.stdout).expect("metadata is JSON");
        all.extend(
            value["packages"]
                .as_array()
                .expect("packages")
                .iter()
                .cloned(),
        );
    }
    all
}

/// Checks a `cargo install --locked --git URL PACKAGE` line against the
/// manifests: `--locked` is required, so that the install uses the lock file
/// that was tested, the URL is the repository of the core workspace and the
/// package has a binary.
fn check_install(command: &DocCommand) {
    let [_, _, "--locked", "--git", url, package] =
        command.words.iter().map(String::as_str).collect::<Vec<_>>()[..]
    else {
        panic!(
            "{}: `{}` is not `cargo install --locked --git URL PACKAGE`",
            command.page, command.line
        );
    };
    let packages = packages();
    let repository = packages
        .iter()
        .find(|p| p["name"] == "certfuzz")
        .and_then(|p| p["repository"].as_str())
        .expect("the certfuzz package names its repository");
    assert_eq!(url, repository, "{}", command.line);
    let has_bin = packages.iter().any(|p| {
        p["name"] == package
            && p["targets"]
                .as_array()
                .expect("targets")
                .iter()
                .any(|t| t["kind"] == serde_json::json!(["bin"]) && t["name"] == package)
    });
    assert!(
        has_bin,
        "{}: no package {package} with a binary of that name",
        command.line
    );
}

fn finish(out: std::process::Output, program: &str, command: &DocCommand) -> (i32, String) {
    let code = out
        .status
        .code()
        .unwrap_or_else(|| panic!("{program} exits"));
    assert!(
        command.exit != 0 || code == 0,
        "{}: `{}` exits {code}: {}",
        command.page,
        command.line,
        String::from_utf8_lossy(&out.stderr)
    );
    (code, String::from_utf8_lossy(&out.stdout).into_owned())
}

fn run_runner(args: &[String], dir: &Path, command: &DocCommand) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_certfuzz-run"))
        .args(args)
        .current_dir(dir)
        .output()
        .expect("certfuzz-run starts");
    finish(out, "certfuzz-run", command)
}

/// The `certfuzz` binary as `cargo install` builds it: the core workspace with
/// the default features of the package, not the feature set that this
/// workspace's own build unifies, so that a flag or key kind that the default
/// build lacks fails here as it fails for a reader.
fn certfuzz_binary() -> &'static Path {
    static BINARY: OnceLock<PathBuf> = OnceLock::new();
    BINARY.get_or_init(|| {
        let target = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("certfuzz-default");
        let out = Command::new(env!("CARGO"))
            .args([
                "build",
                "--locked",
                "--quiet",
                "--message-format=json",
                "-p",
                "certfuzz",
                "--bin",
                "certfuzz",
            ])
            .arg("--manifest-path")
            .arg(repo().join("Cargo.toml"))
            .arg("--target-dir")
            .arg(&target)
            .output()
            .expect("cargo builds certfuzz");
        assert!(
            out.status.success(),
            "building certfuzz with its default features: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        // Cargo says where it put the binary, which depends on `build.target`,
        // `CARGO_BUILD_TARGET` and the profile.
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .filter(|message| {
                message["reason"] == "compiler-artifact"
                    && message["target"]["name"] == "certfuzz"
                    && message["target"]["kind"] == serde_json::json!(["bin"])
            })
            .find_map(|message| message["executable"].as_str().map(PathBuf::from))
            .expect("cargo reports the executable of certfuzz")
    })
}

fn run_certfuzz(args: &[String], dir: &Path, command: &DocCommand) -> (i32, String) {
    let out = Command::new(certfuzz_binary())
        .args(args)
        .current_dir(dir)
        .output()
        .expect("certfuzz starts");
    finish(out, "certfuzz", command)
}

/// The least text that a line must show before a closing `...`, so that
/// `c...` cannot stand for any line that starts with a c.
const MIN_SHOWN: usize = 8;

/// Whether `shown` (a line of a `text` block) matches the line `actual` of the
/// output: equal, or, if it ends in `...`, a prefix of it.
fn line_matches(shown: &str, actual: &str) -> bool {
    let shown = shown.trim_end();
    let actual = actual.trim_end();
    match shown.strip_suffix("...") {
        Some(prefix) => {
            assert!(
                prefix.trim().chars().count() >= MIN_SHOWN,
                "`{shown}` shows less than {MIN_SHOWN} characters before its `...`"
            );
            actual.starts_with(prefix)
        }
        None => shown == actual,
    }
}

/// Checks a `text` block against the output of the command before it (see the
/// top of this file for the rules).
fn check_output(page: &str, shown: &str, output: Option<&str>) {
    let output = output.unwrap_or_else(|| {
        panic!("{page}: a text block that follows no command with output:\n{shown}")
    });
    let lines: Vec<&str> = shown.lines().collect();
    assert!(
        lines.iter().any(|l| l.trim() != "..."),
        "{page}: a text block that shows no line of output:\n{shown}"
    );
    let mut actual: Vec<&str> = output.lines().collect();
    while actual.last().is_some_and(|l| l.trim().is_empty()) {
        actual.pop();
    }
    let mut at = 0;
    let mut gap = lines.first().is_some_and(|l| l.trim() == "...");
    for line in &lines {
        if line.trim() == "..." {
            gap = true;
            continue;
        }
        let found = if gap {
            (at..actual.len()).find(|&i| line_matches(line, actual[i]))
        } else {
            (at < actual.len() && line_matches(line, actual[at])).then_some(at)
        };
        let Some(found) = found else {
            panic!(
                "{page}: the output does not have the line `{}` where the text block puts it.\n\
                 text block:\n{shown}\noutput:\n{output}",
                line.trim_end()
            );
        };
        at = found + 1;
        gap = false;
    }
    let open_end = lines.last().is_some_and(|l| l.trim() == "...");
    assert!(
        open_end || at == actual.len(),
        "{page}: the output goes on after the last line of the text block; end the block with `...` if that is meant.\n\
         text block:\n{shown}\noutput:\n{output}"
    );
}

fn run_page(page: &'static str) {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("docs-{}", page.replace(['/', '.'], "-")));
    if dir.exists() {
        std::fs::remove_dir_all(&dir).expect("removes the scratch directory of an earlier run");
    }
    std::fs::create_dir_all(&dir).expect("creates the scratch directory");
    let text = std::fs::read_to_string(repo().join(page)).expect("the page exists");
    assert!(has_console_block(&text), "{page} has no console block");
    let mut output: Option<String> = None;
    for (info, block) in blocks(&text) {
        if info == "text" {
            check_output(page, &block, output.as_deref());
            continue;
        }
        for command in commands(page, &block) {
            let words = &command.words;
            let (code, stdout) = match words.first().map(String::as_str) {
                Some("certfuzz-run") => run_runner(&words[1..], &dir, &command),
                Some("certfuzz") => run_certfuzz(&words[1..], &dir, &command),
                Some("cargo")
                    if words.starts_with(
                        &CARGO_RUN
                            .iter()
                            .map(|w| (*w).to_owned())
                            .collect::<Vec<_>>(),
                    ) =>
                {
                    run_runner(&words[CARGO_RUN.len()..], &dir, &command)
                }
                Some("cargo") => {
                    check_install(&command);
                    output = None;
                    continue;
                }
                other => panic!(
                    "{page}: `{}`: {other:?} is not a command this test knows",
                    command.line
                ),
            };
            assert_eq!(code, command.exit, "{page}: `{}`", command.line);
            output = match &command.redirect {
                Some(file) => {
                    std::fs::write(dir.join(file), stdout).expect("writes the redirect target");
                    None
                }
                None => Some(stdout),
            };
        }
    }
}

#[test]
fn every_command_in_the_docs_runs_as_written() {
    for page in PAGES {
        run_page(page);
    }
}

/// The Markdown files that could show a command: the README, DEVELOPMENT.md,
/// everything under `docs` and the READMEs under `adapters`.
fn markdown_files() -> Vec<PathBuf> {
    fn walk(dir: &Path, only_readmes: bool, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("a directory") {
            let path = entry.expect("an entry").path();
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if path.is_dir() {
                if name != "target" && !name.starts_with('.') {
                    walk(&path, only_readmes, out);
                }
            } else if name.ends_with(".md") && (!only_readmes || name == "README.md") {
                out.push(path);
            }
        }
    }
    let mut files = vec![repo().join("README.md"), repo().join("DEVELOPMENT.md")];
    walk(&repo().join("docs"), false, &mut files);
    walk(&repo().join("adapters"), true, &mut files);
    files
}

#[test]
fn every_console_block_is_in_a_listed_page() {
    for path in markdown_files() {
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        if !has_console_block(&text) {
            continue;
        }
        let relative = path.strip_prefix(repo()).expect("under the repository");
        assert!(
            PAGES
                .iter()
                .any(|p| Path::new(p) == relative.components().as_path()),
            "{} has a console block and is not in PAGES",
            relative.display()
        );
    }
}
