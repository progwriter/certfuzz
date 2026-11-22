// SPDX-License-Identifier: Apache-2.0
//! `build-c-adapters`: builds the C workers of `adapters/c` with cmake and
//! ninja into `target/c/<lib>/<variant>/certfuzz-worker`.
//!
//! The variants are `plain` and `asan` (AddressSanitizer and UBSan, which the
//! tests run the codec under). Only the dummy shim exists so far; fetching
//! and building the libraries comes with their shims.

use std::path::Path;
use std::process::{Command, Stdio};

use crate::Outcome;

const SOURCE_DIR: &str = "adapters/c";
const OUT_ROOT: &str = "target/c";
const VARIANTS: &[&str] = &["plain", "asan"];
const TOOLS: &[(&str, &str)] = &[
    ("cmake", "--version"),
    ("ninja", "--version"),
    ("cc", "--version"),
];

fn works(program: &str, flag: &str) -> bool {
    Command::new(program)
        .arg(flag)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// The tools of `TOOLS` that `present` does not find.
fn missing_tools(present: impl Fn(&str, &str) -> bool) -> Vec<&'static str> {
    TOOLS
        .iter()
        .filter(|(program, flag)| !present(program, flag))
        .map(|(program, _)| *program)
        .collect()
}

fn configure_args(root: &Path, variant: &str) -> Vec<String> {
    vec![
        "-S".to_owned(),
        root.join(SOURCE_DIR).display().to_string(),
        "-B".to_owned(),
        root.join(OUT_ROOT)
            .join("build")
            .join(variant)
            .display()
            .to_string(),
        "-G".to_owned(),
        "Ninja".to_owned(),
        "-DCMAKE_BUILD_TYPE=RelWithDebInfo".to_owned(),
        format!("-DCF_VARIANT={variant}"),
        format!("-DCF_ROOT={}", root.join(OUT_ROOT).display()),
    ]
}

fn run_tool(program: &str, args: &[String]) -> Result<(), String> {
    let status = Command::new(program)
        .args(args)
        .status()
        .map_err(|e| format!("failed to run {program}: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("`{program} {}` failed ({status})", args.join(" ")))
    }
}

pub fn run(root: &Path) -> Result<Outcome, String> {
    let missing = missing_tools(works);
    if !missing.is_empty() {
        let reason = format!("{} not installed", missing.join(", "));
        eprintln!("warning: build-c-adapters skipped: {reason}");
        return Ok(Outcome::Skipped(reason));
    }
    for variant in VARIANTS {
        run_tool("cmake", &configure_args(root, variant))?;
        let build_dir = root.join(OUT_ROOT).join("build").join(variant);
        run_tool("ninja", &["-C".to_owned(), build_dir.display().to_string()])?;
    }
    println!("build-c-adapters: ok ({})", VARIANTS.join(", "));
    Ok(Outcome::Ran)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_tool_is_named() {
        assert_eq!(missing_tools(|p, _| p != "ninja"), ["ninja"]);
        assert_eq!(missing_tools(|_, _| false), ["cmake", "ninja", "cc"]);
        assert!(missing_tools(|_, _| true).is_empty());
    }

    #[test]
    fn each_variant_has_its_own_build_directory_and_the_shared_output_root() {
        let root = Path::new("/r");
        let plain = configure_args(root, "plain");
        let asan = configure_args(root, "asan");
        assert!(plain.contains(&"/r/target/c/build/plain".to_owned()));
        assert!(asan.contains(&"/r/target/c/build/asan".to_owned()));
        assert!(asan.contains(&"-DCF_VARIANT=asan".to_owned()));
        assert!(asan.contains(&"-DCF_ROOT=/r/target/c".to_owned()));
    }
}
