// SPDX-License-Identifier: Apache-2.0
//! `adapters`: the checks of the adapters workspace (`adapters/rust`).
//!
//! That workspace is excluded from the root one, so `cargo xtask ci`'s
//! workspace-wide steps never see it; this subcommand runs the same gates
//! there, with the policy in `adapters/rust/deny.toml`.

use std::fs;
use std::io;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::Outcome;

const MANIFEST: &str = "adapters/rust/Cargo.toml";
const LOCKFILE: &str = "adapters/rust/Cargo.lock";
const DENY_CONFIG: &str = "adapters/rust/deny.toml";
/// The cargo config of the adapters workspace. Cargo finds configs from the
/// working directory, which is the repository root here, so the steps that
/// build pass this one explicitly.
const CARGO_CONFIG: &str = "adapters/rust/.cargo/config.toml";

/// Manifests and cargo configs that can define `[profile.*]` tables, for both
/// workspaces. Member manifests cannot: Cargo ignores their profiles.
const PROFILE_FILES: &[&str] = &[
    "Cargo.toml",
    ".cargo/config.toml",
    "adapters/rust/Cargo.toml",
    "adapters/rust/.cargo/config.toml",
];

/// The crates whose build needs a C compiler. aws-lc-sys builds with its `cc`
/// builder on platforms with pregenerated bindings (x86_64 Linux among them),
/// so cmake is not required there.
const C_BUILD_CRATES: &[&str] = &["aws-lc-sys", "ring"];

/// Profiles with `panic = "abort"`, as `profile` names. The driver contains an
/// adapter panic and reports it as a crash outcome, which `abort` would turn
/// into a dead driver.
fn abort_profiles(text: &str) -> Result<Vec<String>, String> {
    let doc: toml::Table = text.parse().map_err(|e: toml::de::Error| e.to_string())?;
    let Some(profiles) = doc.get("profile").and_then(toml::Value::as_table) else {
        return Ok(Vec::new());
    };
    Ok(profiles
        .iter()
        .filter(|(_, p)| p.get("panic").and_then(toml::Value::as_str) == Some("abort"))
        .map(|(name, _)| name.clone())
        .collect())
}

/// Whether a rustflags value (a string or an array of strings) sets
/// `-C panic=abort`, in either spelling (`-C panic=abort`, `-Cpanic=abort`).
fn flags_abort(value: &toml::Value) -> bool {
    let words: Vec<String> = match value {
        toml::Value::String(s) => s.split_whitespace().map(str::to_owned).collect(),
        toml::Value::Array(a) => a
            .iter()
            .filter_map(|v| v.as_str())
            .flat_map(str::split_whitespace)
            .map(str::to_owned)
            .collect(),
        _ => return false,
    };
    words
        .iter()
        .any(|w| w.strip_prefix("-C").unwrap_or(w).trim() == "panic=abort")
        || words
            .windows(2)
            .any(|w| w[0] == "-C" && w[1] == "panic=abort")
}

/// Sections of a cargo config that set rustflags with `-C panic=abort`:
/// `build.rustflags` and `target.*.rustflags`.
fn abort_rustflags(text: &str) -> Result<Vec<String>, String> {
    let doc: toml::Table = text.parse().map_err(|e: toml::de::Error| e.to_string())?;
    let mut found = Vec::new();
    if doc
        .get("build")
        .and_then(|b| b.get("rustflags"))
        .is_some_and(flags_abort)
    {
        found.push("build.rustflags".to_owned());
    }
    if let Some(targets) = doc.get("target").and_then(toml::Value::as_table) {
        for (name, t) in targets {
            if t.get("rustflags").is_some_and(flags_abort) {
                found.push(format!("target.{name}.rustflags"));
            }
        }
    }
    Ok(found)
}

fn check_panic_strategy(root: &Path) -> Result<(), String> {
    for file in PROFILE_FILES {
        let text = match fs::read_to_string(root.join(file)) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("{file}: {e}")),
        };
        let aborting = abort_profiles(&text).map_err(|e| format!("{file}: {e}"))?;
        if !aborting.is_empty() {
            return Err(format!(
                "{file}: profile `{}` sets panic = \"abort\"; the panic strategy must be unwind",
                aborting.join("`, `")
            ));
        }
        if file.ends_with("config.toml") {
            let flags = abort_rustflags(&text).map_err(|e| format!("{file}: {e}"))?;
            if !flags.is_empty() {
                return Err(format!(
                    "{file}: `{}` sets -C panic=abort; the panic strategy must be unwind",
                    flags.join("`, `")
                ));
            }
        }
    }
    Ok(())
}

fn succeeds(program: &str, args: &[&str]) -> bool {
    Command::new(program)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Why the C build prerequisites are missing, when the lockfile needs them.
fn missing_c_toolchain(lock: &str, have_cc: bool) -> Option<String> {
    let needed = C_BUILD_CRATES
        .iter()
        .find(|c| lock.contains(&format!("name = \"{c}\"")))?;
    (!have_cc).then(|| format!("{needed} needs a C compiler (cc), which is not installed"))
}

/// The cargo invocations, in order. Each gets `--manifest-path`, and every one
/// that resolves dependencies gets `--locked`, so a stale lockfile fails the
/// step. `cargo fmt` takes no `--locked` and resolves nothing.
fn cargo_steps() -> Vec<(&'static str, Vec<String>)> {
    let with = |args: &[&str]| -> Vec<String> {
        let mut v: Vec<String> = args.iter().map(|&a| a.to_owned()).collect();
        let locked: &[&str] = if args[0] == "fmt" { &[] } else { &["--locked"] };
        v.splice(
            1..1,
            ["--manifest-path", MANIFEST]
                .iter()
                .chain(locked)
                .map(|&a| a.to_owned()),
        );
        v
    };
    vec![
        ("fmt", with(&["fmt", "--all", "--check"])),
        (
            "clippy",
            with(&[
                "clippy",
                "--workspace",
                "--all-targets",
                "--all-features",
                "--",
                "-D",
                "warnings",
            ]),
        ),
        ("test", with(&["test", "--workspace", "--all-features"])),
        // `--config` is a global option, so it precedes `check`.
        ("deny", with(&["deny", "--config", DENY_CONFIG, "check"])),
    ]
}

/// `args` with the adapters' cargo config added for the steps that build, if
/// the file exists. It sits right after the subcommand, before any `--`.
fn with_cargo_config(name: &str, args: &[String], present: bool) -> Vec<String> {
    let mut args = args.to_vec();
    if present && matches!(name, "clippy" | "test") {
        args.splice(1..1, ["--config".to_owned(), CARGO_CONFIG.to_owned()]);
    }
    args
}

/// The variables of `vars` that steer the build of aws-lc-sys, other than
/// the one the cargo config pins (`AWS_LC_SYS_USE_SYSTEM`, which the config
/// forces). A per-target `AWS_LC_SYS_USE_SYSTEM_<TARGET>` or another
/// `AWS_LC_SYS_*` setting in the environment could still make the adapters'
/// results come from another AWS-LC than the one the lockfile records.
fn aws_lc_overrides(vars: impl IntoIterator<Item = (String, String)>) -> Vec<String> {
    let mut names: Vec<String> = vars
        .into_iter()
        .map(|(name, _)| name)
        .filter(|name| name.starts_with("AWS_LC_SYS_") && name != "AWS_LC_SYS_USE_SYSTEM")
        .collect();
    names.sort();
    names
}

pub fn run(root: &Path) -> Result<Outcome, String> {
    run_with(root, None)
}

/// [`run`] with a private cargo target directory, which keeps concurrent runs
/// (the tests below) from sharing build artifacts.
fn run_with(root: &Path, target_dir: Option<&Path>) -> Result<Outcome, String> {
    if !root.join(MANIFEST).is_file() {
        return Ok(Outcome::Skipped(format!("{MANIFEST} is absent")));
    }
    check_panic_strategy(root)?;
    let overrides = aws_lc_overrides(std::env::vars());
    if !overrides.is_empty() {
        return Err(format!(
            "{} set in the environment: they can make aws-lc-sys link another AWS-LC than the bundled one; unset them",
            overrides.join(", ")
        ));
    }
    let lock = fs::read_to_string(root.join(LOCKFILE)).map_err(|e| format!("{LOCKFILE}: {e}"))?;
    if let Some(reason) = missing_c_toolchain(&lock, succeeds("cc", &["--version"])) {
        eprintln!("warning: adapters checks skipped: {reason}");
        return Ok(Outcome::Skipped(reason));
    }
    if !succeeds("cargo", &["deny", "--version"]) {
        return Err("cargo-deny is not installed; run `cargo install --locked cargo-deny`".into());
    }
    for (name, args) in cargo_steps() {
        eprintln!("\n--> adapters: {name}");
        let args = with_cargo_config(name, &args, root.join(CARGO_CONFIG).is_file());
        let mut command = Command::new("cargo");
        command.args(&args).current_dir(root);
        if let Some(dir) = target_dir {
            command.env("CARGO_TARGET_DIR", dir);
        }
        let status = command
            .status()
            .map_err(|e| format!("failed to run cargo: {e}"))?;
        if !status.success() {
            return Err(format!(
                "adapters {name}: `cargo {}` failed ({status})",
                args.join(" ")
            ));
        }
    }
    Ok(Outcome::Ran)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn finds_abort_in_any_profile() {
        let text = "[profile.release]\npanic = \"abort\"\n[profile.dev]\npanic = \"unwind\"\n[profile.custom]\ninherits = \"dev\"\n";
        assert_eq!(abort_profiles(text).unwrap(), ["release"]);
        assert!(
            abort_profiles("[profile.dev]\nopt-level = 1\n")
                .unwrap()
                .is_empty()
        );
        assert!(abort_profiles("[workspace]\n").unwrap().is_empty());
    }

    #[test]
    fn rejects_unparsable_toml() {
        assert!(abort_profiles("[profile.dev\n").is_err());
    }

    #[test]
    fn c_compiler_is_only_required_for_c_building_crates() {
        let plain = "[[package]]\nname = \"serde\"\n";
        let aws = "[[package]]\nname = \"aws-lc-sys\"\nversion = \"0.1.0\"\n";
        let ring = "[[package]]\nname = \"ring\"\nversion = \"0.17.0\"\n";
        assert_eq!(missing_c_toolchain(plain, false), None);
        assert_eq!(missing_c_toolchain(aws, true), None);
        let reason = missing_c_toolchain(aws, false).unwrap();
        assert!(
            reason.contains("aws-lc-sys") && reason.contains("compiler"),
            "{reason}"
        );
        assert!(!reason.contains("cmake"), "{reason}");
        assert!(missing_c_toolchain(ring, false).unwrap().contains("ring"));
    }

    #[test]
    fn finds_panic_abort_in_cargo_config_rustflags() {
        for text in [
            "[build]\nrustflags = [\"-C\", \"panic=abort\"]\n",
            "[build]\nrustflags = [\"-Cpanic=abort\"]\n",
            "[build]\nrustflags = \"-C panic=abort -O\"\n",
            "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C panic=abort\"]\n",
        ] {
            assert_eq!(abort_rustflags(text).unwrap().len(), 1, "{text}");
        }
        for text in [
            "[build]\nrustflags = [\"-C\", \"panic=unwind\"]\n",
            "[build]\nrustflags = [\"-Ctarget-cpu=native\"]\n",
            "[build]\njobs = 4\n",
        ] {
            assert!(abort_rustflags(text).unwrap().is_empty(), "{text}");
        }
    }

    #[test]
    fn abort_rustflags_in_a_config_fail_the_check() {
        let f = Fixture::new("abort-flags", CLEAN);
        fs::create_dir_all(f.0.join("adapters/rust/.cargo")).unwrap();
        fs::write(
            f.0.join("adapters/rust/.cargo/config.toml"),
            "[build]\nrustflags = [\"-C\", \"panic=abort\"]\n",
        )
        .unwrap();
        let err = check_panic_strategy(&f.0).unwrap_err();
        assert!(err.contains("build.rustflags"), "{err}");
    }

    #[test]
    fn every_step_names_the_manifest_and_is_locked() {
        let steps = cargo_steps();
        let names: Vec<&str> = steps.iter().map(|(n, _)| *n).collect();
        assert_eq!(names, ["fmt", "clippy", "test", "deny"]);
        for (name, args) in &steps {
            let pos = args.iter().position(|a| a == "--manifest-path").unwrap();
            assert_eq!(args[pos + 1], MANIFEST, "{name}");
            assert_eq!(
                args.iter().any(|a| a == "--locked"),
                *name != "fmt",
                "{name}"
            );
        }
        let clippy = &steps[1].1;
        assert!(clippy.windows(2).any(|w| w == ["-D", "warnings"]));
        assert!(clippy.iter().any(|a| a == "--all-targets"));
    }

    #[test]
    fn building_steps_get_the_cargo_config_when_it_exists() {
        for (name, args) in cargo_steps() {
            let with = with_cargo_config(name, &args, true);
            let has = with.windows(2).any(|w| w == ["--config", CARGO_CONFIG]);
            assert_eq!(has, name == "clippy" || name == "test", "{name}");
            if has {
                let at = with.iter().position(|a| a == "--config").unwrap();
                assert_eq!(at, 1, "{name}: right after the subcommand");
                assert!(with.iter().position(|a| a == "--").is_none_or(|d| d > at));
            }
            assert_eq!(with_cargo_config(name, &args, false), args, "{name}");
        }
    }

    #[test]
    fn an_aws_lc_override_in_the_environment_is_found_except_the_pinned_one() {
        let vars = |names: &[&str]| {
            names
                .iter()
                .map(|n| ((*n).to_owned(), "1".to_owned()))
                .collect::<Vec<_>>()
        };
        assert!(
            aws_lc_overrides(vars(&["PATH", "AWS_LC_SYS_USE_SYSTEM", "AWS_LC_RS_X"])).is_empty()
        );
        assert_eq!(
            aws_lc_overrides(vars(&[
                "AWS_LC_SYS_USE_SYSTEM_X86_64_UNKNOWN_LINUX_GNU",
                "HOME",
                "AWS_LC_SYS_STATIC",
                "AWS_LC_SYS_USE_SYSTEM"
            ])),
            [
                "AWS_LC_SYS_STATIC",
                "AWS_LC_SYS_USE_SYSTEM_X86_64_UNKNOWN_LINUX_GNU"
            ]
        );
    }

    #[test]
    fn the_repository_pins_aws_lc_sys_to_its_bundled_source() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let text = fs::read_to_string(root.join(CARGO_CONFIG)).unwrap();
        let doc: toml::Table = text.parse().unwrap();
        let pin = &doc["env"]["AWS_LC_SYS_USE_SYSTEM"];
        assert_eq!(pin["value"].as_str(), Some("0"));
        assert_eq!(pin["force"].as_bool(), Some(true));
    }

    /// A throwaway repo root with a one-crate adapters workspace and the real
    /// adapters policy.
    struct Fixture(PathBuf);

    impl Fixture {
        /// Runs the checks with a target directory of the fixture's own: the
        /// fixtures share a package name, so shared artifacts would clash
        /// when `CARGO_TARGET_DIR` is set.
        fn run(&self) -> Result<Outcome, String> {
            let _exec = crate::exec_lock();
            run_with(&self.0, Some(&self.0.join("target")))
        }

        fn new(name: &str, lib: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("certfuzz-adapters-{}-{name}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            let rust = dir.join("adapters/rust");
            fs::create_dir_all(rust.join("m/src")).unwrap();
            fs::write(
                dir.join("Cargo.toml"),
                "[workspace]\nmembers = []\nexclude = [\"adapters\"]\n",
            )
            .unwrap();
            fs::write(
                rust.join("Cargo.toml"),
                "[workspace]\nresolver = \"3\"\nmembers = [\"m\"]\n",
            )
            .unwrap();
            fs::write(
                rust.join("m/Cargo.toml"),
                "[package]\nname = \"m\"\nversion = \"0.0.0\"\nedition = \"2024\"\nlicense = \"Apache-2.0\"\npublish = false\n",
            )
            .unwrap();
            fs::write(rust.join("m/src/lib.rs"), lib).unwrap();
            fs::write(
                rust.join("Cargo.lock"),
                "version = 4\n\n[[package]]\nname = \"m\"\nversion = \"0.0.0\"\n",
            )
            .unwrap();
            fs::write(
                rust.join("deny.toml"),
                include_str!("../../adapters/rust/deny.toml"),
            )
            .unwrap();
            Self(dir)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const CLEAN: &str = "pub fn one() -> u32 {\n    1\n}\n";

    #[test]
    fn clean_workspace_passes() {
        let f = Fixture::new("clean", CLEAN);
        assert!(matches!(f.run(), Ok(Outcome::Ran)));
    }

    #[test]
    fn missing_workspace_is_skipped_with_a_reason() {
        let dir =
            std::env::temp_dir().join(format!("certfuzz-adapters-{}-none", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let Ok(Outcome::Skipped(reason)) = run(&dir) else {
            panic!("expected a skip");
        };
        assert!(reason.contains("absent"), "{reason}");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn bad_formatting_fails_the_fmt_step() {
        let f = Fixture::new("fmt", "pub fn one()->u32{1}\n");
        let err = f.run().err().expect("must fail");
        assert!(err.starts_with("adapters fmt:"), "{err}");
    }

    #[test]
    fn clippy_warning_fails_the_clippy_step() {
        let f = Fixture::new("clippy", "pub fn one(x: u64) -> u32 {\n    x as u32\n}\n");
        fs::write(
            f.0.join("adapters/rust/Cargo.toml"),
            "[workspace]\nresolver = \"3\"\nmembers = [\"m\"]\n[workspace.lints.clippy]\ncast_possible_truncation = \"warn\"\n",
        )
        .unwrap();
        fs::write(
            f.0.join("adapters/rust/m/Cargo.toml"),
            "[package]\nname = \"m\"\nversion = \"0.0.0\"\nedition = \"2024\"\nlicense = \"Apache-2.0\"\npublish = false\n[lints]\nworkspace = true\n",
        )
        .unwrap();
        let err = f.run().err().expect("must fail");
        assert!(err.starts_with("adapters clippy:"), "{err}");
    }

    #[test]
    fn failing_test_fails_the_test_step() {
        let f = Fixture::new("test", "#[test]\nfn fails() {\n    panic!();\n}\n");
        let err = f.run().err().expect("must fail");
        assert!(err.starts_with("adapters test:"), "{err}");
    }

    #[test]
    fn deny_violation_fails_the_deny_step() {
        let f = Fixture::new("deny", CLEAN);
        let deny = f.0.join(DENY_CONFIG);
        let text = fs::read_to_string(&deny)
            .unwrap()
            .replace("[bans]\n", "[bans]\ndeny = [{ crate = \"m\" }]\n");
        fs::write(&deny, text).unwrap();
        let err = f.run().err().expect("must fail");
        assert!(err.starts_with("adapters deny:"), "{err}");
    }

    #[test]
    fn abort_in_the_adapters_workspace_fails_before_cargo_runs() {
        let f = Fixture::new("abort-adapters", CLEAN);
        let manifest = f.0.join(MANIFEST);
        let mut text = fs::read_to_string(&manifest).unwrap();
        text.push_str("[profile.release]\npanic = \"abort\"\n");
        fs::write(&manifest, text).unwrap();
        let err = f.run().err().expect("must fail");
        assert!(
            err.starts_with(MANIFEST) && err.contains("release"),
            "{err}"
        );
    }

    #[test]
    fn abort_in_the_root_workspace_or_a_cargo_config_fails() {
        let f = Fixture::new("abort-root", CLEAN);
        let root = f.0.join("Cargo.toml");
        let mut text = fs::read_to_string(&root).unwrap();
        text.push_str("[profile.dev]\npanic = \"abort\"\n");
        fs::write(&root, text).unwrap();
        let err = check_panic_strategy(&f.0).unwrap_err();
        assert!(
            err.starts_with("Cargo.toml:") && err.contains("dev"),
            "{err}"
        );

        let g = Fixture::new("abort-config", CLEAN);
        fs::create_dir_all(g.0.join(".cargo")).unwrap();
        fs::write(
            g.0.join(".cargo/config.toml"),
            "[profile.test]\npanic = \"abort\"\n",
        )
        .unwrap();
        let err = check_panic_strategy(&g.0).unwrap_err();
        assert!(err.starts_with(".cargo/config.toml:"), "{err}");
    }

    #[test]
    fn the_repository_keeps_the_unwind_strategy() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        check_panic_strategy(root).unwrap();
    }
}
