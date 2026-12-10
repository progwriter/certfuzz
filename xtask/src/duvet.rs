// SPDX-License-Identifier: Apache-2.0
//! `duvet`: the spec-traceability gate.
//!
//! Runs `duvet report` with the snapshot gate. The committed
//! `.duvet/snapshot.txt` lists every cited specification line; any
//! difference fails the run, so a changed annotation, spec text or
//! requirement set is a visible diff. Duvet is an installed tool, not a
//! dependency, pinned to [`DUVET_VERSION`]; without it the gate is skipped
//! with a warning, and `ci --full` reports the step as skipped.
//!
//! Before Duvet runs, [`annotations`] applies the annotation rules (see
//! there), [`labels`] checks that every clause of every label has a
//! `type=test` annotation, and the committed snapshot must not hold ITU-T
//! text; the same is checked again after the run, so `--update` cannot
//! commit such text.
//!
//! ITU-T annotations (`//~` and `//%` lines, read only by `.duvet/itu.toml`)
//! are checked in a second run against the untracked texts that
//! `cargo xtask fetch-specs` produces; that run has no snapshot, so nothing
//! about those texts is committed. Without the texts it is skipped.
//!
//! Duvet reuses whatever it finds in `.duvet/requirements/` for
//! specifications that are no longer configured, which changes the snapshot,
//! so that directory is removed before every run.
//!
//! Duvet itself turns on the same check whenever the `CI` environment
//! variable is set and a snapshot is configured. This module does not rely
//! on that: it always passes `--ci=true` (or `--ci=false` for `--update`), so
//! local and CI runs behave alike and `CI` has no extra effect.

use std::fs;
use std::io;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::{Outcome, annotations, fetch, labels, specs};

/// The Duvet release this gate is written and tested against. Duvet has no
/// `--version`; [`installed_version`] finds it through `cargo install`.
const DUVET_VERSION: &str = "0.4.3";

const CONFIG: &str = ".duvet/config.toml";
const ITU_CONFIG: &str = ".duvet/itu.toml";
const SUMS: &str = ".duvet/specifications/SHA256SUMS";
const SNAPSHOT: &str = ".duvet/snapshot.txt";
const REQUIREMENTS: &str = ".duvet/requirements";

/// Arguments of one `duvet report` run.
fn report_args(config: &str, ci: bool) -> Vec<String> {
    vec![
        "report".to_owned(),
        "--config-path".to_owned(),
        config.to_owned(),
        format!("--ci={ci}"),
    ]
}

fn installed() -> bool {
    crate::succeeds("duvet", &["--help"])
}

/// Version of `duvet` in `cargo install --list` output (`duvet v0.4.3:`).
fn installed_version(list: &str) -> Option<String> {
    list.lines()
        .find_map(|l| l.strip_prefix("duvet v"))
        .and_then(|rest| rest.split([' ', ':']).next())
        .map(str::to_owned)
}

/// Warns when the installed Duvet is not the pinned one or cannot be told.
fn check_version() {
    let list = Command::new("cargo")
        .args(["install", "--list"])
        .stderr(Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
    match list.as_deref().and_then(installed_version) {
        Some(v) if v == DUVET_VERSION => {}
        Some(v) => eprintln!(
            "warning: duvet {v} is installed but this gate is pinned to duvet {DUVET_VERSION}; results may differ"
        ),
        None => eprintln!(
            "warning: cannot tell the installed duvet version from `cargo install --list`; this gate is pinned to duvet {DUVET_VERSION}"
        ),
    }
}

/// Removes the extracted requirements of every earlier run.
fn clear_requirements(dir: &Path) -> Result<(), String> {
    match fs::remove_dir_all(dir.join(REQUIREMENTS)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("{REQUIREMENTS}: {e}")),
    }
}

/// Runs `duvet report` in `dir` with the extra environment `env`; output is
/// shown only on failure.
fn report_with_env(dir: &Path, config: &str, ci: bool, env: &[(&str, &str)]) -> Result<(), String> {
    clear_requirements(dir)?;
    let out = Command::new("duvet")
        .args(report_args(config, ci))
        .envs(env.iter().copied())
        .current_dir(dir)
        .output()
        .map_err(|e| format!("failed to run duvet {DUVET_VERSION}: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    eprint!("{}", String::from_utf8_lossy(&out.stdout));
    eprint!("{}", String::from_utf8_lossy(&out.stderr));
    Err(format!(
        "duvet {DUVET_VERSION} report ({config}) failed ({}); after an intended change, run `cargo xtask duvet --update` and commit the snapshot",
        out.status
    ))
}

fn report(dir: &Path, config: &str, ci: bool) -> Result<(), String> {
    report_with_env(dir, config, ci, &[])
}

/// Fails when a specification of the snapshot is not a free one (see
/// [`annotations::is_free_target`]): an ITU-T text is not redistributable,
/// however its path is spelled.
fn check_snapshot_specifications(root: &Path, snapshot: &str) -> Result<(), String> {
    let pinned = annotations::pinned_files(root)?;
    for (i, line) in snapshot.lines().enumerate() {
        let Some(target) = line.strip_prefix("SPECIFICATION:") else {
            continue;
        };
        // Duvet writes a titled specification as `[title](path)`.
        let target = target.trim();
        let target = match target.strip_suffix(')').and_then(|t| t.rsplit_once("](")) {
            Some((_, path)) => path,
            None => target,
        };
        if !annotations::is_free_target(target, &pinned) {
            return Err(format!(
                "{SNAPSHOT}:{}: specification {target} is neither an https://www.rfc-editor.org/ URL nor a pinned file; \
                 an ITU-T text is not redistributable, so cite its clauses with `//~` and `//%` only",
                i + 1
            ));
        }
    }
    Ok(())
}

/// Fails when the snapshot holds ITU-T text, which is not redistributable.
fn check_snapshot_has_no_itu_text(root: &Path) -> Result<(), String> {
    let path = root.join(SNAPSHOT);
    match fs::read_to_string(&path) {
        Ok(text) if text.contains("specifications/itu/") => Err(format!(
            "{SNAPSHOT} cites an ITU-T text, which is not redistributable; cite ITU-T clauses with `//~` and `//%` only"
        )),
        Ok(text) => check_snapshot_specifications(root, &text),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// `update` rewrites the snapshot (and the list of ITU-T citations) instead
/// of comparing against them.
pub fn run(root: &Path, update: bool) -> Result<Outcome, String> {
    specs::verify_sums(&root.join(SUMS))?;
    let found = annotations::check_rules(root)?;
    let labels = labels::check(root, &found)?;
    println!("duvet: {labels} labels, each clause annotated");
    annotations::sync_inventory(root, &found, update)?;
    if !update {
        check_snapshot_has_no_itu_text(root)?;
    }
    if !installed() {
        let reason = format!("duvet {DUVET_VERSION} is not installed");
        eprintln!(
            "warning: {reason}; skipping the spec-traceability gate (`cargo install --locked duvet --version {DUVET_VERSION}`)"
        );
        return Ok(Outcome::Skipped(reason));
    }
    check_version();
    report(root, CONFIG, !update)?;
    check_snapshot_has_no_itu_text(root)?;
    let mut outcome = Outcome::Ran;
    if fetch::converted_present(root) {
        report(root, ITU_CONFIG, false)?;
    } else {
        let reason = "ITU-T texts not fetched".to_owned();
        eprintln!(
            "warning: {reason} (run `cargo xtask fetch-specs`); skipping the check of their quotes"
        );
        outcome = Outcome::Skipped(reason);
    }
    println!("duvet: {}", if update { "snapshot updated" } else { "ok" });
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::specs::tests::scratch;
    use std::path::PathBuf;

    /// Whether the duvet tests can run. Rust's test harness cannot mark a
    /// test skipped at run time, so without duvet they print this message and
    /// pass vacuously; `cargo test -- --nocapture` shows it.
    fn have_duvet() -> Option<std::sync::MutexGuard<'static, ()>> {
        let exec = crate::exec_lock();
        if !installed() {
            eprintln!("SKIPPED (counted as passed): duvet {DUVET_VERSION} is not installed");
            return None;
        }
        Some(exec)
    }

    #[test]
    fn gate_is_explicit_in_both_directions() {
        assert!(report_args("c.toml", true).contains(&"--ci=true".to_owned()));
        assert!(report_args("c.toml", false).contains(&"--ci=false".to_owned()));
    }

    #[test]
    fn installed_version_is_read_from_cargo_install_list() {
        let list = "cargo-deny v0.19.0:\n    cargo-deny\nduvet v0.4.3:\n    duvet\nduvet-extra v9.9.9:\n    x\n";
        assert_eq!(installed_version(list).as_deref(), Some("0.4.3"));
        assert_eq!(
            installed_version("duvet v0.5.0 (/src/duvet):\n").as_deref(),
            Some("0.5.0")
        );
        assert_eq!(installed_version("cargo-deny v0.19.0:\n"), None);
        assert_eq!(installed_version(""), None);
    }

    const SPEC: &str =
        "# Spec\n\n## 1 Rules\n\nThe widget MUST be red.\n\nThe widget MUST be round.\n";
    const CONFIG_TOML: &str = "'$schema' = \"https://awslabs.github.io/duvet/config/v0.4.0.json\"\n\
        [[source]]\npattern = \"crates/**/*.rs\"\n\
        [[specification]]\nsource = \".duvet/specifications/s.md\"\n\
        [report.html]\nenabled = false\n\
        [report.snapshot]\nenabled = true\n";
    const NO_SPEC_TOML: &str = "'$schema' = \"https://awslabs.github.io/duvet/config/v0.4.0.json\"\n\
        [[source]]\npattern = \"crates/**/*.rs\"\n\
        [report.html]\nenabled = false\n\
        [report.snapshot]\nenabled = true\n";
    const ITU_TOML: &str = "'$schema' = \"https://awslabs.github.io/duvet/config/v0.4.0.json\"\n\
        [[source]]\npattern = \"crates/**/*.rs\"\ncomment-style = { meta = \"//~\", content = \"//%\" }\n\
        [report.html]\nenabled = false\n\
        [report.snapshot]\nenabled = false\n";
    const ITU_SPEC: &str = "# X\n\n## 8.3.2\n\nThe contents octets shall be minimal.\n";
    const ITU_CITE: &str =
        "//~ .duvet/specifications/itu/x.md#8-3-2\n//% The contents octets shall be minimal.\n";
    const ITU_BAD_CITE: &str =
        "//~ .duvet/specifications/itu/x.md#8-3-2\n//% The contents octets shall be maximal.\n";
    const ITU_CITE_TEST: &str = "//~ .duvet/specifications/itu/x.md#8-3-2\n//~ type=test\n//% The contents octets shall be minimal.\n";
    const CITE: &str = "//= .duvet/specifications/s.md#1-rules\n//# The widget MUST be red.\n";
    const SOURCE: &str = "crates/x/a.rs";

    fn project(name: &str) -> PathBuf {
        let dir = scratch(name);
        fs::create_dir_all(dir.join(".duvet/specifications")).unwrap();
        fs::create_dir_all(dir.join("crates/x")).unwrap();
        fs::write(dir.join(".duvet/specifications/s.md"), SPEC).unwrap();
        fs::write(dir.join(CONFIG), CONFIG_TOML).unwrap();
        dir
    }

    /// A project that `run` accepts: the specs are pinned and the citations listed.
    fn full_project(name: &str, source: &str) -> PathBuf {
        let dir = project(name);
        let hash = specs::sha256_file(&dir.join(".duvet/specifications/s.md")).unwrap();
        fs::write(dir.join(SUMS), format!("{hash}  s.md\n")).unwrap();
        fs::write(dir.join(SOURCE), source).unwrap();
        annotations::check(&dir, true).unwrap();
        dir
    }

    #[test]
    fn snapshot_gate_accepts_an_unchanged_snapshot() {
        let Some(_exec) = have_duvet() else {
            return;
        };
        let dir = project("duvet-ok");
        fs::write(dir.join(SOURCE), CITE).unwrap();
        report(&dir, CONFIG, false).unwrap();
        report(&dir, CONFIG, true).unwrap();
        let snapshot = fs::read_to_string(dir.join(SNAPSHOT)).unwrap();
        assert!(snapshot.contains("The widget MUST be red."), "{snapshot}");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn snapshot_gate_rejects_a_changed_citation() {
        let Some(_exec) = have_duvet() else {
            return;
        };
        let dir = project("duvet-diff");
        fs::write(dir.join(SOURCE), "").unwrap();
        report(&dir, CONFIG, false).unwrap();
        fs::write(dir.join(SOURCE), CITE).unwrap();
        assert!(report(&dir, CONFIG, true).is_err());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn the_ci_variable_does_not_change_the_gate() {
        let Some(_exec) = have_duvet() else {
            return;
        };
        let dir = project("duvet-ci-var");
        fs::write(dir.join(SOURCE), "").unwrap();
        report(&dir, CONFIG, false).unwrap();
        fs::write(dir.join(SOURCE), CITE).unwrap();
        // `--ci=false` wins over CI=true: the stale snapshot is rewritten.
        report_with_env(&dir, CONFIG, false, &[("CI", "true")]).unwrap();
        report_with_env(&dir, CONFIG, true, &[("CI", "true")]).unwrap();
        // And `--ci=true` fails without the variable.
        fs::write(dir.join(SOURCE), "").unwrap();
        assert!(report_with_env(&dir, CONFIG, true, &[("CI", "")]).is_err());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn stale_requirements_do_not_reach_the_snapshot() {
        let Some(_exec) = have_duvet() else {
            return;
        };
        let dir = project("duvet-stale");
        fs::write(dir.join(SOURCE), CITE).unwrap();
        // A run that configures the spec extracts its requirements.
        report(&dir, CONFIG, false).unwrap();
        let snapshot = fs::read_to_string(dir.join(SNAPSHOT)).unwrap();
        assert!(snapshot.contains("The widget MUST be round."), "{snapshot}");
        fs::write(dir.join(CONFIG), NO_SPEC_TOML).unwrap();
        // Without clearing them, Duvet keeps listing the uncited lines.
        let leaked = Command::new("duvet")
            .args(report_args(CONFIG, false))
            .current_dir(&dir)
            .output()
            .unwrap();
        assert!(leaked.status.success());
        let snapshot = fs::read_to_string(dir.join(SNAPSHOT)).unwrap();
        assert!(snapshot.contains("The widget MUST be round."), "{snapshot}");
        // `report` clears them, so only the cited line remains.
        report(&dir, CONFIG, false).unwrap();
        let snapshot = fs::read_to_string(dir.join(SNAPSHOT)).unwrap();
        assert!(snapshot.contains("The widget MUST be red."), "{snapshot}");
        assert!(!snapshot.contains("round"), "{snapshot}");
        report(&dir, CONFIG, true).unwrap();
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn requirements_are_cleared_even_when_nothing_else_is() {
        let dir = scratch("duvet-clear");
        clear_requirements(&dir).unwrap();
        fs::create_dir_all(dir.join(REQUIREMENTS).join("a")).unwrap();
        fs::write(dir.join(REQUIREMENTS).join("a/b"), "x").unwrap();
        clear_requirements(&dir).unwrap();
        assert!(!dir.join(REQUIREMENTS).exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn a_missing_snapshot_fails_the_gate() {
        let Some(_exec) = have_duvet() else {
            return;
        };
        let dir = project("duvet-nosnap");
        assert!(report(&dir, CONFIG, true).is_err());
        let _ = fs::remove_dir_all(dir);
    }

    fn itu_project(name: &str, source: &str) -> PathBuf {
        let dir = project(name);
        fs::create_dir_all(dir.join(".duvet/specifications/itu")).unwrap();
        fs::write(dir.join(".duvet/specifications/itu/x.md"), ITU_SPEC).unwrap();
        fs::write(dir.join(ITU_CONFIG), ITU_TOML).unwrap();
        fs::write(dir.join(SOURCE), source).unwrap();
        dir
    }

    #[test]
    fn itu_annotations_stay_out_of_the_snapshot() {
        let Some(_exec) = have_duvet() else {
            return;
        };
        let dir = itu_project("duvet-itu-snap", &format!("{CITE}{ITU_CITE}"));
        // The text may be absent where the snapshot is checked.
        fs::remove_file(dir.join(".duvet/specifications/itu/x.md")).unwrap();
        report(&dir, CONFIG, false).unwrap();
        report(&dir, CONFIG, true).unwrap();
        let snapshot = fs::read_to_string(dir.join(SNAPSHOT)).unwrap();
        assert!(snapshot.contains("The widget MUST be red."), "{snapshot}");
        assert!(!snapshot.contains("contents octets"), "{snapshot}");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn itu_pass_accepts_a_quote_that_is_in_the_text() {
        let Some(_exec) = have_duvet() else {
            return;
        };
        let dir = itu_project("duvet-itu-ok", ITU_CITE);
        report(&dir, ITU_CONFIG, false).unwrap();
        assert!(!dir.join(SNAPSHOT).exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn converted_clauses_are_citable_by_number() {
        let Some(_exec) = have_duvet() else {
            return;
        };
        let text = "1 Scope\n2 Rules\n2.3 Integer\n2.3.2 If the first octet and\nthe second octet are ones, it shall fail.\n";
        let cite = "//~ .duvet/specifications/itu/x.md#2-3-2\n//% If the first octet and\n//% the second octet are ones, it shall fail.\n";
        let dir = itu_project("duvet-itu-conv", cite);
        fs::write(
            dir.join(".duvet/specifications/itu/x.md"),
            fetch::with_header(&fetch::to_duvet_markdown("X", text), "pypdf", "0", "ab"),
        )
        .unwrap();
        report(&dir, ITU_CONFIG, false).unwrap();
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn itu_pass_rejects_a_quote_that_is_not_in_the_text() {
        let Some(_exec) = have_duvet() else {
            return;
        };
        let dir = itu_project("duvet-itu-bad", ITU_BAD_CITE);
        assert!(report(&dir, ITU_CONFIG, false).is_err());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn duvet_would_write_itu_text_into_the_snapshot_if_cited_with_the_snapshot_style() {
        let Some(_exec) = have_duvet() else {
            return;
        };
        let cite = ITU_CITE.replace("//~", "//=").replace("//%", "//#");
        let dir = itu_project("duvet-itu-leak", &cite);
        fs::write(
            dir.join(CONFIG),
            CONFIG_TOML.replace(
                ".duvet/specifications/s.md",
                ".duvet/specifications/itu/x.md",
            ),
        )
        .unwrap();
        report(&dir, CONFIG, false).unwrap();
        let snapshot = fs::read_to_string(dir.join(SNAPSHOT)).unwrap();
        assert!(snapshot.contains("contents octets"), "{snapshot}");
        assert!(check_snapshot_has_no_itu_text(&dir).is_err());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn snapshot_check_accepts_free_specs_and_a_missing_snapshot() {
        let dir = scratch("duvet-snapcheck");
        check_snapshot_has_no_itu_text(&dir).unwrap();
        fs::create_dir_all(dir.join(".duvet")).unwrap();
        fs::write(
            dir.join(SNAPSHOT),
            "SPECIFICATION: https://www.rfc-editor.org/rfc/rfc5280\n",
        )
        .unwrap();
        check_snapshot_has_no_itu_text(&dir).unwrap();
        fs::write(
            dir.join(SNAPSHOT),
            "SPECIFICATION: .duvet/specifications/itu/x690.md\n  SECTION: [x](#8-3-2)\n",
        )
        .unwrap();
        let e = check_snapshot_has_no_itu_text(&dir).unwrap_err();
        assert!(e.contains("not redistributable"), "{e}");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn snapshot_check_rejects_another_spelling_of_an_itu_path_and_accepts_a_pinned_file() {
        let dir = scratch("duvet-snapspell");
        fs::create_dir_all(dir.join(".duvet/specifications")).unwrap();
        fs::write(
            dir.join(SUMS),
            format!("{}  cabforum/BR.md\n", "a".repeat(64)),
        )
        .unwrap();
        for target in [
            ".duvet/specifications/./itu/x690.md",
            ".duvet/specifications//itu/x690.md",
            ".duvet/specifications/cabforum/../itu/x690.md",
        ] {
            for spec in [target.to_owned(), format!("[Spec]({target})")] {
                fs::write(dir.join(SNAPSHOT), format!("SPECIFICATION: {spec}\n")).unwrap();
                let e = check_snapshot_has_no_itu_text(&dir).unwrap_err();
                assert!(e.contains("not redistributable"), "{spec}: {e}");
            }
        }
        fs::write(
            dir.join(SNAPSHOT),
            "SPECIFICATION: [Spec](.duvet/specifications/cabforum/BR.md)\n  SECTION: [x](#7-1)\n",
        )
        .unwrap();
        check_snapshot_has_no_itu_text(&dir).unwrap();
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn run_rejects_an_itu_citation_in_the_snapshot_style_before_running_duvet() {
        let _exec = crate::exec_lock();
        let cite = ITU_CITE.replace("//~", "//=").replace("//%", "//#");
        let dir = full_project("duvet-run-b1", "");
        fs::write(dir.join(SOURCE), cite).unwrap();
        for update in [false, true] {
            let e = run(&dir, update).err().expect("must fail");
            assert!(e.contains("`//~` and `//%`"), "{e}");
        }
        assert!(!dir.join(SNAPSHOT).exists(), "duvet must not have run");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn run_rejects_a_committed_snapshot_with_itu_text() {
        let _exec = crate::exec_lock();
        let dir = full_project("duvet-run-snap", "");
        fs::write(
            dir.join(SNAPSHOT),
            "SPECIFICATION: .duvet/specifications/itu/x690.md\n",
        )
        .unwrap();
        let e = run(&dir, false).err().expect("must fail");
        assert!(e.contains("not redistributable"), "{e}");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn run_fails_when_an_itu_annotation_is_deleted_until_update() {
        let _exec = crate::exec_lock();
        let dir = full_project("duvet-run-inv", ITU_CITE);
        fs::write(dir.join(SOURCE), "").unwrap();
        let e = run(&dir, false).err().expect("must fail");
        assert!(e.contains("itu-citations.txt"), "{e}");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn run_fails_on_an_unannotated_label_and_does_not_rewrite_the_list_for_it() {
        let _exec = crate::exec_lock();
        let label = "const L: Label = Label {\n    id: \"asn1.x\",\n    clause: &[\".duvet/specifications/itu/x.md#8-3-2\"],\n    kind: LabelKind::InvalidBer,\n};\n";
        let dir = full_project("duvet-run-label", "");
        fs::write(dir.join(SOURCE), label).unwrap();
        let before = fs::read_to_string(dir.join(".duvet/itu-citations.txt")).unwrap();
        for update in [false, true] {
            let e = run(&dir, update).err().expect("must fail");
            assert!(e.contains("label asn1.x cites"), "{e}");
        }
        let after = fs::read_to_string(dir.join(".duvet/itu-citations.txt")).unwrap();
        assert_eq!(before, after);
        let row = "const R: Violation = Violation::new(\"asn1.x\", L, P, E, &[]);\n";
        fs::write(dir.join(SOURCE), format!("{ITU_CITE_TEST}{label}{row}")).unwrap();
        run(&dir, true).unwrap();
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn run_fails_on_a_label_without_a_row_of_the_violation_table() {
        let _exec = crate::exec_lock();
        let label = "const L: Label = Label {\n    id: \"asn1.x\",\n    clause: &[\".duvet/specifications/itu/x.md#8-3-2\"],\n    kind: LabelKind::InvalidBer,\n};\n";
        let dir = full_project("duvet-run-row", "");
        fs::write(dir.join(SOURCE), format!("{ITU_CITE_TEST}{label}")).unwrap();
        for update in [false, true] {
            let e = run(&dir, update).err().expect("must fail");
            assert!(e.contains("label asn1.x has no row"), "{e}");
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn run_reports_a_skip_instead_of_a_pass_when_a_prerequisite_is_missing() {
        let _exec = crate::exec_lock();
        let dir = full_project("duvet-run-skip", CITE);
        let outcome = run(&dir, true).unwrap();
        // No ITU texts in this project, and perhaps no duvet either.
        assert!(matches!(outcome, Outcome::Skipped(_)));
        if installed() {
            fs::create_dir_all(dir.join(".duvet/specifications/itu")).unwrap();
            for id in ["x680", "x690"] {
                fs::write(
                    dir.join(format!(".duvet/specifications/itu/{id}.md")),
                    "# X\n",
                )
                .unwrap();
            }
            fs::write(dir.join(ITU_CONFIG), ITU_TOML).unwrap();
            assert!(matches!(run(&dir, false).unwrap(), Outcome::Ran));
        }
        let _ = fs::remove_dir_all(dir);
    }
}
