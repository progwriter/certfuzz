// SPDX-License-Identifier: Apache-2.0
//! `duvet`: the spec-traceability gate.
//!
//! Runs `duvet report` with the snapshot gate. The committed
//! `.duvet/snapshot.txt` lists every cited specification line; any
//! difference fails the run, so a changed annotation, spec text or
//! requirement set is a visible diff. Duvet is an installed tool, not a
//! dependency; without it the gate is skipped with a warning.
//!
//! Duvet itself turns on the same check whenever the `CI` environment
//! variable is set and a snapshot is configured. This module does not rely
//! on that: it always passes `--ci=true` (or `--ci=false` for `--update`), so
//! local and CI runs behave alike and `CI` has no extra effect.

use std::path::Path;
use std::process::{Command, Stdio};

use crate::specs;

const CONFIG: &str = ".duvet/config.toml";
const SUMS: &str = ".duvet/specifications/SHA256SUMS";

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
    Command::new("duvet")
        .arg("--help")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Runs `duvet report` in `dir`; output is shown only on failure.
fn report(dir: &Path, config: &str, ci: bool) -> Result<(), String> {
    let out = Command::new("duvet")
        .args(report_args(config, ci))
        .current_dir(dir)
        .output()
        .map_err(|e| format!("failed to run duvet: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    eprint!("{}", String::from_utf8_lossy(&out.stdout));
    eprint!("{}", String::from_utf8_lossy(&out.stderr));
    Err(format!(
        "duvet report ({config}) failed ({}); after an intended change, run `cargo xtask duvet --update` and commit the snapshot",
        out.status
    ))
}

/// `update` rewrites the snapshot instead of comparing against it.
pub fn run(root: &Path, update: bool) -> Result<(), String> {
    specs::verify_sums(&root.join(SUMS))?;
    if !installed() {
        eprintln!("warning: duvet is not installed; skipping the spec-traceability gate");
        return Ok(());
    }
    report(root, CONFIG, !update)?;
    println!("duvet: {}", if update { "snapshot updated" } else { "ok" });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::specs::tests::scratch;
    use std::fs;

    #[test]
    fn gate_is_explicit_in_both_directions() {
        assert!(report_args("c.toml", true).contains(&"--ci=true".to_owned()));
        assert!(report_args("c.toml", false).contains(&"--ci=false".to_owned()));
    }

    const SPEC: &str = "# Spec\n\n## 1 Rules\n\nThe widget MUST be red.\n";
    const CONFIG_TOML: &str = "'$schema' = \"https://awslabs.github.io/duvet/config/v0.4.0.json\"\n\
        [[source]]\npattern = \"src/**/*.rs\"\n\
        [[specification]]\nsource = \".duvet/specifications/s.md\"\n\
        [report.html]\nenabled = false\n\
        [report.snapshot]\nenabled = true\n";
    const CITE: &str = "//= .duvet/specifications/s.md#1-rules\n//# The widget MUST be red.\n";

    fn project(name: &str) -> std::path::PathBuf {
        let dir = scratch(name);
        fs::create_dir_all(dir.join(".duvet/specifications")).unwrap();
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(dir.join(".duvet/specifications/s.md"), SPEC).unwrap();
        fs::write(dir.join(CONFIG), CONFIG_TOML).unwrap();
        dir
    }

    #[test]
    fn snapshot_gate_accepts_an_unchanged_snapshot() {
        if !installed() {
            eprintln!("skipped: duvet is not installed");
            return;
        }
        let dir = project("duvet-ok");
        fs::write(dir.join("src/a.rs"), CITE).unwrap();
        report(&dir, CONFIG, false).unwrap();
        report(&dir, CONFIG, true).unwrap();
        let snapshot = fs::read_to_string(dir.join(".duvet/snapshot.txt")).unwrap();
        assert!(snapshot.contains("The widget MUST be red."), "{snapshot}");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn snapshot_gate_rejects_a_changed_citation() {
        if !installed() {
            eprintln!("skipped: duvet is not installed");
            return;
        }
        let dir = project("duvet-diff");
        fs::write(dir.join("src/a.rs"), "").unwrap();
        report(&dir, CONFIG, false).unwrap();
        fs::write(dir.join("src/a.rs"), CITE).unwrap();
        assert!(report(&dir, CONFIG, true).is_err());
        // The gate is explicit: the CI variable does not matter.
        report(&dir, CONFIG, false).unwrap();
        report(&dir, CONFIG, true).unwrap();
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn a_missing_snapshot_fails_the_gate() {
        if !installed() {
            eprintln!("skipped: duvet is not installed");
            return;
        }
        let dir = project("duvet-nosnap");
        assert!(report(&dir, CONFIG, true).is_err());
        let _ = fs::remove_dir_all(dir);
    }
}
