// SPDX-License-Identifier: Apache-2.0
//! The commands that the docs and the agent skills show run as written, and
//! the output they show is the output they give. Every `console` block of the
//! pages below is a list of `$ command` lines. A `certfuzz-run` or `certfuzz`
//! command runs for real, in order, in one scratch directory per page, and its
//! exit status must be the one the line says (`# exit N`, 0 by default).
//! `certfuzz` is a binary built from the core workspace with its default
//! features, which is what `cargo install` gives a reader, from crates.io or
//! from git. A `cargo install` command is not run but is checked against the
//! manifests: `--locked` is required, and a package that is not published
//! (the runner) may only be installed with `--git`.
//!
//! A `text` block shows output, and the output of the last command of the
//! `console` block before it must contain its lines, in order and next to each
//! other. A line that is only `...` stands for any number of lines, and a line
//! that ends in `...` stands for the rest of that line; trailing spaces do not
//! count. The pages say so where they shorten output.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use pulldown_cmark::{CodeBlockKind, Event, MetadataBlockKind, Options, Parser, Tag, TagEnd};
use yaml_rust2::{Yaml, YamlLoader};

/// The pages whose commands are run. A page with a `console` block that is not
/// listed fails `every_console_block_is_in_a_listed_page`.
const PAGES: &[&str] = &[
    "README.md",
    "docs/getting-started.md",
    "docs/test-your-library.md",
    "skills/certfuzz-add-target/SKILL.md",
    "skills/certfuzz-emit-corpus/SKILL.md",
    "skills/certfuzz-triage/SKILL.md",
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

/// Reads Markdown with the YAML metadata block that a skill starts with, so
/// that the block is not mistaken for a heading and a rule.
fn parser(markdown: &str) -> Parser<'_> {
    Parser::new_ext(markdown, Options::ENABLE_YAML_STYLE_METADATA_BLOCKS)
}

/// Whether `block`, of a fenced block tagged `info`, is a shell block that
/// runs `certfuzz` or `certfuzz-run`: a loop over files, say, that a `console`
/// block cannot show. The test runs it ([`run_shell_block`]).
fn is_certfuzz_shell_block(info: &str, block: &str) -> bool {
    info == "sh" && block.lines().any(is_certfuzz_command)
}

/// The fenced blocks of `markdown` that a page test reads, in order, as (info
/// string, text): `console` and `text` blocks and the `sh` blocks that run
/// certfuzz.
fn blocks(markdown: &str) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let mut current: Option<(String, String)> = None;
    for event in parser(markdown) {
        match event {
            Event::Start(Tag::CodeBlock(CodeBlockKind::Fenced(kind)))
                if matches!(&*kind, "console" | "text" | "sh") =>
            {
                current = Some((kind.to_string(), String::new()));
            }
            Event::Text(text) => {
                if let Some((_, block)) = current.as_mut() {
                    block.push_str(&text);
                }
            }
            Event::End(TagEnd::CodeBlock) => found.extend(
                current
                    .take()
                    .filter(|(info, block)| info != "sh" || is_certfuzz_shell_block(info, block)),
            ),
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

/// Whether `package` (an entry of `cargo metadata`) is a member of the
/// adapters workspace, whose packages are never published.
fn is_adapters_package(package: &serde_json::Value) -> bool {
    let adapters = repo()
        .join("adapters/rust")
        .canonicalize()
        .expect("adapters/rust exists");
    package["manifest_path"]
        .as_str()
        .is_some_and(|m| Path::new(m).starts_with(&adapters))
}

/// Checks a `cargo install` line against the manifests. It is one of two
/// forms, and `--locked` is required in both, so that the install uses the
/// lock file that was tested:
///
/// - `cargo install --locked --git URL PACKAGE`: the URL is the repository of
///   the core workspace and the package has a binary of its name;
/// - `cargo install --locked PACKAGE`, from crates.io: the package is of the
///   core workspace, is published (`publish` is not `false`, which a package
///   of the adapters workspace never is) and has a binary of its name.
fn check_install(command: &DocCommand) -> Result<(), String> {
    let words: Vec<&str> = command.words.iter().map(String::as_str).collect();
    let packages = packages();
    let (from_git, package) = match words[..] {
        [_, _, "--locked", "--git", url, package] => {
            let repository = packages
                .iter()
                .find(|p| p["name"] == "certfuzz")
                .and_then(|p| p["repository"].as_str())
                .expect("the certfuzz package names its repository");
            if url != repository {
                return Err(format!("`{url}` is not the repository {repository}"));
            }
            (true, package)
        }
        [_, _, "--locked", package] if !package.starts_with('-') => (false, package),
        _ => {
            return Err(
                "not `cargo install --locked --git URL PACKAGE` or `cargo install --locked PACKAGE`"
                    .to_owned(),
            );
        }
    };
    let found = packages
        .iter()
        .find(|p| p["name"] == package)
        .ok_or_else(|| format!("no package {package}"))?;
    if !from_git && (is_adapters_package(found) || found["publish"] == serde_json::json!([])) {
        return Err(format!(
            "{package} is not published to crates.io; install it with --git"
        ));
    }
    let has_bin = found["targets"]
        .as_array()
        .expect("targets")
        .iter()
        .any(|t| t["kind"] == serde_json::json!(["bin"]) && t["name"] == package);
    if has_bin {
        Ok(())
    } else {
        Err(format!("no package {package} with a binary of that name"))
    }
}

fn install_command(line: &str) -> DocCommand {
    DocCommand {
        page: "test",
        line: line.to_owned(),
        words: line.split_whitespace().map(str::to_owned).collect(),
        redirect: None,
        exit: 0,
    }
}

#[test]
fn install_lines_are_checked_against_the_manifests() {
    let repository = "https://github.com/progwriter/certfuzz";
    for (line, accepted) in [
        ("cargo install --locked certfuzz", None),
        (
            &format!("cargo install --locked --git {repository} certfuzz-run"),
            None,
        ),
        (
            &format!("cargo install --locked --git {repository} certfuzz"),
            None,
        ),
        // The runner is not published, so the crates.io form is refused.
        ("cargo install --locked certfuzz-run", Some("not published")),
        ("cargo install --locked xtask", Some("not published")),
        ("cargo install --locked certfuzz-adapter", Some("binary")),
        ("cargo install --locked nonesuch", Some("no package")),
        ("cargo install certfuzz", Some("--locked")),
        (
            &format!("cargo install --git {repository} certfuzz"),
            Some("--locked"),
        ),
        (
            "cargo install --locked --git https://example.com/other certfuzz",
            Some("not the repository"),
        ),
        (
            &format!("cargo install --locked --git {repository} nonesuch"),
            Some("no package"),
        ),
        (
            "cargo install --locked --version 0.2.0 certfuzz",
            Some("--locked"),
        ),
    ] {
        let result = check_install(&install_command(line));
        match accepted {
            None => assert_eq!(result, Ok(()), "{line}"),
            Some(why) => {
                let error = result.expect_err(line);
                assert!(error.contains(why), "{line}: {error}");
            }
        }
    }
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

/// Checks a `cargo test --manifest-path adapters/rust/Cargo.toml -p PACKAGE`
/// line against the manifests: the package is one of the adapters workspace.
/// The tests are not run here; `cargo xtask adapters` runs them.
fn check_test(command: &DocCommand) {
    let [
        _,
        _,
        "--manifest-path",
        "adapters/rust/Cargo.toml",
        "-p",
        package,
    ] = command.words.iter().map(String::as_str).collect::<Vec<_>>()[..]
    else {
        panic!(
            "{}: `{}` is not `cargo test --manifest-path adapters/rust/Cargo.toml -p PACKAGE`",
            command.page, command.line
        );
    };
    let adapters = repo()
        .join("adapters/rust")
        .canonicalize()
        .expect("adapters/rust exists");
    let in_adapters = packages().iter().any(|p| {
        p["name"] == package
            && p["manifest_path"]
                .as_str()
                .is_some_and(|m| Path::new(m).starts_with(&adapters))
    });
    assert!(
        in_adapters,
        "{}: `{package}` is not a package of adapters/rust",
        command.line
    );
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

/// Words that a line of a `sh` block may start with once `do`, `then` and
/// `else` are taken off: the loop and condition keywords and the two programs.
const SHELL_KEYWORDS: &[&str] = &["for", "if", "done", "fi"];

/// Whether a word of a `sh` block could name a path outside the scratch
/// directory: absolute, under the home directory, or going up.
fn leaves_the_directory(word: &str) -> bool {
    let word = word.trim_start_matches(|c: char| c.is_ascii_digit() || c == '>');
    let word = word.trim_matches(['"', '\'']);
    word.starts_with(['/', '~']) || word.contains("..")
}

/// Refuses a `sh` block that is more than a loop or condition around the
/// certfuzz commands of a page. The block runs with `sh -e` and `HOME` set to
/// the scratch directory, but a shell can do anything, so the test only runs
/// what it can read: every command is `certfuzz` or `certfuzz-run`, nothing
/// can turn a failure into success (`||`, `set +e`, `true`), there are no
/// subshells or substitutions, and no word names a path outside the scratch
/// directory (which also covers redirections and `--der-out`).
fn refuse_shell_block(block: &str) -> Result<(), String> {
    for forbidden in ["||", "(", ")", "`"] {
        if block.contains(forbidden) {
            return Err(format!("`{forbidden}` is not allowed in a sh block"));
        }
    }
    for segment in block.split(['\n', ';', '&', '|']) {
        let mut words: Vec<&str> = segment.split_whitespace().collect();
        while words
            .first()
            .is_some_and(|w| ["do", "then", "else"].contains(w))
        {
            words.remove(0);
        }
        let Some(first) = words.first().copied() else {
            continue;
        };
        let known = SHELL_KEYWORDS.contains(&first) || program_named(first).is_some();
        if !known || first.contains('/') {
            return Err(format!("`{first}` is not a command a sh block may run"));
        }
        match first {
            "done" | "fi" if words.len() > 1 => {
                return Err(format!("`{}` follows `{first}`", words[1..].join(" ")));
            }
            "for" if words.get(2) != Some(&"in") || words.len() < 4 => {
                return Err(format!("`{}` is not `for NAME in WORDS`", words.join(" ")));
            }
            "if" => {
                let command = words.get(1).copied().unwrap_or_default();
                if program_named(command).is_none() || command.contains('/') {
                    return Err(format!("`if {command}` does not test a certfuzz command"));
                }
            }
            _ => {}
        }
        if let Some(word) = words.iter().find(|w| leaves_the_directory(w)) {
            return Err(format!(
                "`{word}` names a path outside the scratch directory"
            ));
        }
    }
    Ok(())
}

/// The command that runs a `sh` block in `dir`: `sh -e` with an empty
/// environment but for a `PATH` of the two programs' directories and the
/// system's, and `HOME` set to `dir`.
fn shell_command(block: &str, dir: &Path) -> Command {
    let programs = [
        certfuzz_binary()
            .parent()
            .expect("the binary has a directory")
            .to_path_buf(),
        Path::new(env!("CARGO_BIN_EXE_certfuzz-run"))
            .parent()
            .expect("the binary has a directory")
            .to_path_buf(),
        PathBuf::from("/usr/bin"),
        PathBuf::from("/bin"),
    ];
    let mut command = Command::new("/bin/sh");
    command
        .args(["-e", "-c", block])
        .current_dir(dir)
        .env_clear()
        .env("PATH", std::env::join_paths(programs).expect("a PATH"))
        .env("HOME", dir);
    command
}

/// Runs a `sh` block of a page in the scratch directory of the page (see
/// [`refuse_shell_block`] and [`shell_command`]), so that a failing command
/// fails the test.
fn run_shell_block(page: &str, block: &str, dir: &Path) {
    if let Err(why) = refuse_shell_block(block) {
        panic!("{page}: the sh block is refused: {why}\n{block}");
    }
    let out = shell_command(block, dir).output().expect("sh starts");
    assert!(
        out.status.success(),
        "{page}: the sh block fails:\n{block}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn sh_blocks_are_refused_unless_they_are_only_certfuzz_commands_in_a_loop() {
    for block in [
        "for f in new/new-*.replay; do certfuzz explain \"$f\" --format json > \"${f%.replay}.json\"; done\n",
        "if certfuzz-run targets; then\n  certfuzz explain a.replay\nfi\n",
        "certfuzz emit --out cases --cases 2\n",
    ] {
        assert_eq!(refuse_shell_block(block), Ok(()), "{block}");
    }
    for (block, why) in [
        ("certfuzz explain f > /tmp/escape.json", "outside"),
        ("certfuzz explain f >> ../escape.json", "outside"),
        ("certfuzz explain f 2>~/x", "outside"),
        ("certfuzz emit --out /tmp/corpus", "outside"),
        ("certfuzz explain f || true", "`||`"),
        ("set +e\ncertfuzz explain f", "`set`"),
        ("true", "`true`"),
        ("certfuzz explain f; true", "`true`"),
        ("(certfuzz explain f)", "`(`"),
        ("certfuzz explain $(rm -rf x)", "`(`"),
        ("certfuzz explain `rm x`", "```"),
        ("rm -rf x", "`rm`"),
        ("echo hi", "`echo`"),
        ("for f in a; do rm \"$f\"; done", "`rm`"),
        (
            "for f in /etc/*; do certfuzz explain \"$f\"; done",
            "outside",
        ),
        ("for f; do certfuzz explain \"$f\"; done", "not `for"),
        ("if true; then certfuzz explain f; fi", "does not test"),
        ("FOO=1 certfuzz explain f", "`FOO=1`"),
        ("./certfuzz explain f", "`./certfuzz`"),
        ("/usr/bin/curl x", "`/usr/bin/curl`"),
        ("certfuzz explain f | sh", "`sh`"),
    ] {
        let error = refuse_shell_block(block).expect_err(block);
        assert!(error.contains(why), "{block}: {error}");
    }
}

#[test]
fn sh_blocks_run_in_an_empty_environment_with_home_in_the_scratch_directory() {
    let dir = Path::new("/scratch");
    let command = shell_command("certfuzz targets", dir);
    let mut vars: Vec<(String, String)> = command
        .get_envs()
        .map(|(k, v)| {
            (
                k.to_string_lossy().into_owned(),
                v.expect("set").to_string_lossy().into_owned(),
            )
        })
        .collect();
    vars.sort();
    assert_eq!(vars.len(), 2, "{vars:?}");
    assert_eq!(vars[0].0, "HOME");
    assert_eq!(vars[0].1, "/scratch");
    assert_eq!(vars[1].0, "PATH");
    assert!(vars[1].1.ends_with(":/usr/bin:/bin"), "{vars:?}");
    assert_eq!(command.get_program(), "/bin/sh");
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
        if info == "sh" {
            run_shell_block(page, &block, &dir);
            output = None;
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
                    match words.get(1).map(String::as_str) {
                        Some("test") => check_test(&command),
                        _ => {
                            if let Err(why) = check_install(&command) {
                                panic!("{page}: `{}`: {why}", command.line);
                            }
                        }
                    }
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
/// everything under `docs` and `skills` and the READMEs under `adapters`.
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
    walk(&repo().join("skills"), false, &mut files);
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

/// The anchors that GitHub makes of the headings of `markdown`: lower case,
/// spaces as hyphens, and no punctuation but `-` and `_`.
fn anchors(markdown: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut heading: Option<String> = None;
    for event in parser(markdown) {
        match event {
            Event::Start(Tag::Heading { .. }) => heading = Some(String::new()),
            Event::Text(text) | Event::Code(text) => {
                if let Some(h) = heading.as_mut() {
                    h.push_str(&text);
                }
            }
            Event::End(TagEnd::Heading(_)) => {
                if let Some(h) = heading.take() {
                    found.push(
                        h.to_lowercase()
                            .chars()
                            .filter_map(|c| match c {
                                ' ' => Some('-'),
                                c if c.is_alphanumeric() || c == '-' || c == '_' => Some(c),
                                _ => None,
                            })
                            .collect(),
                    );
                }
            }
            _ => {}
        }
    }
    found
}

/// The destinations of the links of `markdown`.
fn links(markdown: &str) -> Vec<String> {
    parser(markdown)
        .filter_map(|event| match event {
            Event::Start(Tag::Link { dest_url, .. }) => Some(dest_url.to_string()),
            _ => None,
        })
        .collect()
}

/// What follows the repository's address in `link`, and whether the link is
/// `https`, if `link` is an address of the repository. GitHub ignores the case
/// of the host, of the owner and of the name, and `www.` is the same host, so
/// they are not compared as written.
fn after_repository<'a>(link: &'a str, repository: &str) -> Option<(bool, &'a str)> {
    fn bare(url: &str) -> Option<(bool, String)> {
        let lower = url.to_ascii_lowercase();
        let (secure, rest) = match lower.strip_prefix("https://") {
            Some(rest) => (true, rest),
            None => (false, lower.strip_prefix("http://")?),
        };
        Some((secure, rest.strip_prefix("www.").unwrap_or(rest).to_owned()))
    }
    let (secure, rest) = bare(link)?;
    let (_, own) = bare(repository).expect("the repository is a URL");
    let tail = rest.strip_prefix(&own)?;
    // ASCII lower-casing keeps every length, so the tail is the end of `link`.
    let tail = &link[link.len() - tail.len()..];
    (tail.is_empty() || tail.starts_with(['/', '#'])).then_some((secure, tail))
}

#[test]
fn repository_addresses_are_recognised_as_written_or_not() {
    let repository = "https://github.com/owner/certfuzz";
    let cases = [
        ("https://github.com/owner/certfuzz", Some((true, ""))),
        (
            "https://www.github.com/owner/certfuzz/blob/main/a.md",
            Some((true, "/blob/main/a.md")),
        ),
        (
            "HTTPS://GitHub.com/OWNER/Certfuzz/blob/main/A.md#x",
            Some((true, "/blob/main/A.md#x")),
        ),
        (
            "http://github.com/owner/certfuzz/blob/main/a.md",
            Some((false, "/blob/main/a.md")),
        ),
        ("https://github.com/owner/certfuzz-run/blob/main/a.md", None),
        ("https://github.com/owner/other", None),
        ("https://example.com/owner/certfuzz", None),
        ("docs/runner.md", None),
    ];
    for (link, expected) in cases {
        assert_eq!(after_repository(link, repository), expected, "{link}");
    }
}

/// A skill is copied away from this repository, so it links the docs by their
/// address on GitHub. Every such link, in any page, is `https`, and names a file
/// (`blob/main`) or a directory (`tree/main`) that exists here, and a heading if
/// it has an anchor, so that a moved page breaks the build and not the reader.
/// Any other link into the repository is refused, so that none escapes the
/// check.
#[test]
fn repository_links_name_files_that_exist() {
    let packages = packages();
    let repository = packages
        .iter()
        .find(|p| p["name"] == "certfuzz")
        .and_then(|p| p["repository"].as_str())
        .expect("the certfuzz package names its repository");
    let mut seen = 0;
    for path in markdown_files() {
        let text = std::fs::read_to_string(&path).expect("a readable page");
        let in_skills = path.starts_with(repo().join("skills"));
        for link in links(&text) {
            let Some((secure, tail)) = after_repository(&link, repository) else {
                assert!(
                    !in_skills || link.to_ascii_lowercase().starts_with("https://"),
                    "{}: `{link}` is not an https link, and a relative link breaks when the skill is copied",
                    path.display()
                );
                continue;
            };
            assert!(
                secure,
                "{}: `{link}` is a link into the repository over http; use https",
                path.display()
            );
            if tail.is_empty() {
                continue;
            }
            let blob = tail.strip_prefix("/blob/main/");
            let tree = tail.strip_prefix("/tree/main/");
            let Some(rest) = blob.or(tree) else {
                panic!(
                    "{}: `{link}` is a link into the repository that this test does not map to a file",
                    path.display()
                );
            };
            seen += 1;
            let (file, anchor) = rest.split_once('#').unwrap_or((rest, ""));
            let target = repo().join(file.trim_end_matches('/'));
            if blob.is_some() {
                assert!(
                    target.is_file(),
                    "{}: `{link}` names no file",
                    path.display()
                );
            } else {
                assert!(
                    target.is_dir() && anchor.is_empty(),
                    "{}: `{link}` names no directory",
                    path.display()
                );
            }
            if !anchor.is_empty() {
                let page = std::fs::read_to_string(&target).expect("a readable target");
                assert!(
                    anchors(&page).iter().any(|a| a == anchor),
                    "{}: `{link}` names no heading",
                    path.display()
                );
            }
        }
    }
    assert!(seen > 0, "no page links to the repository");
}

/// The frontmatter that agents read: a YAML mapping with exactly the string
/// keys `name` (the folder, which the Agent Skills specification limits to 64
/// lowercase letters, digits and single hyphens) and `description` (what the
/// skill does, then when to use it, at most 1,024 characters). Those two are
/// the only fields that every agent that reads the format accepts: the others
/// that Claude Code reads (`allowed-tools`, `when_to_use` and so on) are
/// ignored or refused elsewhere, and the skills need none. A skill is a
/// folder with one file.
#[test]
fn every_skill_has_valid_frontmatter() {
    let mut count = 0;
    for entry in std::fs::read_dir(repo().join("skills")).expect("skills exists") {
        let dir = entry.expect("an entry").path();
        let folder = dir
            .file_name()
            .and_then(|n| n.to_str())
            .expect("a UTF-8 name")
            .to_owned();
        let files: Vec<_> = std::fs::read_dir(&dir)
            .expect("a skill is a directory")
            .map(|e| e.expect("an entry").file_name())
            .collect();
        assert_eq!(files, ["SKILL.md"], "{folder}: a skill is one SKILL.md");
        let text = std::fs::read_to_string(dir.join("SKILL.md")).expect("SKILL.md");
        assert!(text.starts_with("---\n"), "{folder}: no frontmatter");
        assert!(text.lines().count() < 500, "{folder}: 500 lines or more");
        let mut events = parser(&text);
        assert!(
            matches!(
                events.next(),
                Some(Event::Start(Tag::MetadataBlock(
                    MetadataBlockKind::YamlStyle
                )))
            ),
            "{folder}: the frontmatter is not a YAML block"
        );
        let Some(Event::Text(yaml)) = events.next() else {
            panic!("{folder}: an empty frontmatter");
        };
        let documents = YamlLoader::load_from_str(&yaml)
            .unwrap_or_else(|e| panic!("{folder}: the frontmatter is not YAML: {e}"));
        let [Yaml::Hash(map)] = &documents[..] else {
            panic!("{folder}: the frontmatter is not one mapping");
        };
        let key = |name: &str| Yaml::String(name.to_owned());
        assert_eq!(map.len(), 2, "{folder}: exactly name and description");
        assert_eq!(map.get(&key("name")), Some(&key(&folder)), "{folder}: name");
        assert!(
            (1..=64).contains(&folder.len())
                && folder
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
                && !folder.starts_with('-')
                && !folder.ends_with('-')
                && !folder.contains("--"),
            "{folder}: not a name that the Agent Skills specification allows"
        );
        let Some(Yaml::String(description)) = map.get(&key("description")) else {
            panic!("{folder}: no string description");
        };
        assert!(
            description.trim().len() > 20 && description.chars().count() <= 1024,
            "{folder}: description"
        );
        assert!(
            description.find("Use when").is_some_and(|at| at > 0),
            "{folder}: the description says what the skill does, then `Use when ...`"
        );
        count += 1;
    }
    assert!(count > 0, "no skill");
}

/// The fenced blocks of `markdown` whose info string is neither `console` nor
/// `text`, as (info string, text).
fn other_blocks(markdown: &str) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let mut current: Option<(String, String)> = None;
    for event in parser(markdown) {
        match event {
            Event::Start(Tag::CodeBlock(kind)) => {
                let info = match kind {
                    CodeBlockKind::Fenced(info) => info.to_string(),
                    CodeBlockKind::Indented => String::new(),
                };
                current = (!matches!(&*info, "console" | "text")).then_some((info, String::new()));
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

#[derive(Clone, Copy, Debug, PartialEq)]
enum Program {
    Certfuzz,
    Runner,
}

/// A command of a shell line or code span that runs `certfuzz` or
/// `certfuzz-run`; `args` follow the program, or the `--` of `cargo run`.
#[derive(Debug)]
struct Invocation<'a> {
    program: Program,
    cargo: bool,
    args: Vec<&'a str>,
}

/// A word that may come before the program of a command: a `NAME=value`
/// assignment, a wrapper or the keyword that opens the body of a loop or
/// condition.
fn is_prefix_word(word: &str) -> bool {
    matches!(
        word,
        "time" | "env" | "exec" | "sudo" | "do" | "then" | "else"
    ) || word.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

/// The program that `word` names, by the last component of its path, so that
/// `./target/release/certfuzz-run` is the runner. A directory of the
/// repository, such as `crates/certfuzz` in a listing, is not a program.
fn program_named(word: &str) -> Option<Program> {
    if word.contains('/') && repo().join(word).is_dir() {
        return None;
    }
    match word.rsplit('/').next()? {
        "certfuzz" => Some(Program::Certfuzz),
        "certfuzz-run" => Some(Program::Runner),
        _ => None,
    }
}

/// The `certfuzz` and `certfuzz-run` commands of `line`: each command of a
/// list joined with `;`, `&&`, `||` or `|`, after its `NAME=value` and
/// wrapper words, whether it names the program or goes through `cargo run`.
fn invocations(line: &str) -> Vec<Invocation<'_>> {
    let line = line.trim().trim_start_matches("$ ");
    line.split([';', '&', '|'])
        .filter_map(|segment| {
            let words: Vec<&str> = segment
                .split_whitespace()
                .skip_while(|w| is_prefix_word(w))
                .collect();
            let (first, rest) = words.split_first()?;
            if let Some(program) = program_named(first) {
                return Some(Invocation {
                    program,
                    cargo: false,
                    args: rest.to_vec(),
                });
            }
            if *first == "cargo" && rest.first() == Some(&"run") {
                let dashes = rest.iter().position(|w| *w == "--");
                let before = &rest[..dashes.unwrap_or(rest.len())];
                let program = if before.contains(&"certfuzz-run") {
                    Program::Runner
                } else if before.contains(&"certfuzz") {
                    Program::Certfuzz
                } else {
                    return None;
                };
                return Some(Invocation {
                    program,
                    cargo: true,
                    args: dashes.map_or_else(Vec::new, |at| rest[at + 1..].to_vec()),
                });
            }
            None
        })
        .collect()
}

/// Whether `line` runs a `certfuzz` or `certfuzz-run` command, directly,
/// after assignments or `cd dir &&`, by a path, or through `cargo run`.
fn is_certfuzz_command(line: &str) -> bool {
    invocations(line).iter().any(|i| {
        i.cargo
            || i.args
                .first()
                .is_some_and(|w| w.starts_with(|c: char| c.is_ascii_lowercase() || c == '-'))
    })
}

/// Only `console` blocks and the `sh` blocks of the listed pages run, so a
/// command in a block of another kind (an untagged block, an `sh` block of a
/// page that is not listed) would show a flag that nothing checks.
#[test]
fn no_certfuzz_command_hides_outside_console_blocks() {
    for path in markdown_files() {
        let text = std::fs::read_to_string(&path).expect("a readable page");
        let relative = path.strip_prefix(repo()).expect("under the repository");
        let listed = PAGES.iter().any(|p| Path::new(p) == relative);
        for (info, block) in other_blocks(&text) {
            if listed && is_certfuzz_shell_block(&info, &block) {
                continue;
            }
            if let Some(line) = block.lines().find(|l| is_certfuzz_command(l)) {
                panic!(
                    "{}: `{line}` is in a `{info}` block, which is not run; use a `console` block",
                    path.display()
                );
            }
        }
    }
}

#[test]
fn certfuzz_commands_are_recognised_outside_console_blocks() {
    for line in [
        "certfuzz emit --out corpus",
        "$ certfuzz-run run --seed 1",
        "cargo run --release -p certfuzz-run -- run",
        "RUST_LOG=1 certfuzz-run run --seed 1",
        "time certfuzz emit --out corpus",
        "cd work && certfuzz-run run --seed 1",
        "make; certfuzz-run run --seed 1",
        "make | certfuzz-run run --seed 1",
        "./target/release/certfuzz-run run --seed 1",
        "FOO=1 BAR=2 /usr/bin/certfuzz emit --out corpus",
        "cd work && RUST_LOG=1 cargo run -p certfuzz -- emit",
        "for f in a b; do certfuzz explain \"$f\" --format json; done",
        "if true; then certfuzz-run targets; fi",
    ] {
        assert!(is_certfuzz_command(line), "{line}");
    }
    for line in [
        "cargo install --locked --git URL certfuzz-run",
        "cp -r skills/certfuzz-triage .",
        "cd certfuzz && ls",
        "echo certfuzz-run run",
        "cargo test -p certfuzz-run",
        "crates/certfuzz          the library: asn1, engine",
    ] {
        assert!(!is_certfuzz_command(line), "{line}");
    }
}

/// The flags in the synopsis of a help text: the `usage:` line and the lines
/// after it that are indented. The prose below it mentions flags of other
/// commands and of the pages' neighbours, which the command need not accept.
fn synopsis_flags(help: &str) -> Vec<String> {
    assert!(
        help.starts_with("usage:"),
        "a help text without a synopsis: {help}"
    );
    let synopsis: Vec<&str> = help
        .lines()
        .enumerate()
        .take_while(|(i, l)| *i == 0 || l.starts_with(' '))
        .map(|(_, l)| l)
        .collect();
    let mut flags = vec!["--help".to_owned()];
    for word in synopsis
        .join(" ")
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
    {
        if word.starts_with("--") && word.len() > 2 {
            flags.push(word.to_owned());
        }
    }
    flags
}

#[test]
fn synopsis_flags_ignore_the_prose() {
    let help = "usage: tool run [--seed N] [--format text|json]\n       tool run --row ID\n\
                defaults: --seed 0\nA prose line that mentions --other and --seed.\n  --indented in prose\n";
    assert_eq!(
        synopsis_flags(help),
        ["--help", "--seed", "--format", "--row"]
    );
}

/// The flags that `program command --help` lists in its synopsis.
fn flags_of(program: &Path, command: &str) -> Vec<String> {
    let out = Command::new(program)
        .args([command, "--help"])
        .output()
        .expect("the program starts");
    assert!(
        out.status.success(),
        "`{} {command} --help` fails: {}",
        program.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    synopsis_flags(&String::from_utf8_lossy(&out.stdout))
}

/// The flags of the `certfuzz` and `certfuzz-run` commands that a page shows in
/// running text, such as `certfuzz-run run --shrink`, are flags of that
/// command, read from its own help text. The command may come after `NAME=value`
/// words, `cd dir &&`, a path or `cargo run ... --`.
#[test]
fn flags_in_inline_commands_exist() {
    let mut checked = 0;
    for path in markdown_files() {
        let text = std::fs::read_to_string(&path).expect("a readable page");
        for event in parser(&text) {
            let Event::Code(span) = event else { continue };
            for invocation in invocations(&span) {
                let program = match invocation.program {
                    Program::Certfuzz => certfuzz_binary(),
                    Program::Runner => Path::new(env!("CARGO_BIN_EXE_certfuzz-run")),
                };
                let Some((command, flags)) = invocation.args.split_first().filter(|(w, _)| {
                    **w != "help" && w.starts_with(|c: char| c.is_ascii_lowercase())
                }) else {
                    continue;
                };
                let allowed = flags_of(program, command);
                for word in flags {
                    let flag = word.split('=').next().expect("a word");
                    if flag.starts_with("--") && flag.len() > 2 {
                        assert!(
                            allowed.iter().any(|a| a == flag),
                            "{}: `{span}` uses {flag}, which `{:?} {command}` does not have",
                            path.display(),
                            invocation.program
                        );
                        checked += 1;
                    }
                }
            }
        }
    }
    assert!(checked > 0, "no inline command with a flag");
}

/// The `sh` blocks of the getting-started guide that install a skill run in a
/// scratch directory with `HOME` set to another, and every skill that they
/// install ends up as a folder with its `SKILL.md`, in the user's directory
/// and in the one of a project.
#[test]
fn install_blocks_put_skills_in_place() {
    let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("skill-install");
    if base.exists() {
        std::fs::remove_dir_all(&base).expect("removes an earlier run");
    }
    let home = base.join("home");
    let checkout = base.join("work/certfuzz");
    std::fs::create_dir_all(&home).expect("creates HOME");
    std::fs::create_dir_all(&checkout).expect("creates the checkout directory");
    #[cfg(unix)]
    std::os::unix::fs::symlink(repo().join("skills"), checkout.join("skills"))
        .expect("links the skills");
    let text = std::fs::read_to_string(repo().join("docs/getting-started.md")).expect("the guide");
    let mut ran = 0;
    for (info, block) in other_blocks(&text) {
        if info != "sh" || !block.contains(".claude/skills") {
            continue;
        }
        for line in block.lines() {
            assert!(
                matches!(line.split_whitespace().next(), Some("mkdir" | "cp" | "ln")),
                "`{line}` is not a line that this test runs"
            );
        }
        let out = Command::new("sh")
            .args(["-e", "-c", &block])
            .current_dir(&checkout)
            .env("HOME", &home)
            .output()
            .expect("sh starts");
        assert!(
            out.status.success(),
            "the install block fails: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        ran += 1;
    }
    assert!(
        ran >= 2,
        "the guide has an install block for HOME and one for a project"
    );
    for dir in [
        home.join(".claude/skills"),
        base.join("work/my-project/.claude/skills"),
    ] {
        let installed: Vec<_> = std::fs::read_dir(&dir)
            .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
            .map(|e| e.expect("an entry").path())
            .collect();
        assert!(
            !installed.is_empty(),
            "{}: nothing installed",
            dir.display()
        );
        for skill in installed {
            assert!(
                repo()
                    .join("skills")
                    .join(skill.file_name().expect("a name"))
                    .is_dir()
                    && skill.join("SKILL.md").is_file(),
                "{}: not an installed skill",
                skill.display()
            );
        }
    }
}
