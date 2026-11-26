// SPDX-License-Identifier: Apache-2.0
//! `release-check`: pre-release gates over the git-tracked tree.

use std::fs;
use std::io;
use std::path::Path;
use std::process::Command;

use regex::Regex;

use crate::Outcome;

const PATTERNS_FILE: &str = ".release-check-patterns";
const SPDX_HEADER: &str = "// SPDX-License-Identifier: Apache-2.0";
const SPDX_HEADER_C: &str = "/* SPDX-License-Identifier: Apache-2.0 */";
const SPDX_HEADER_CMAKE: &str = "# SPDX-License-Identifier: Apache-2.0";

/// The first line a tracked file must have, by its name.
fn required_header(file: &str) -> Option<&'static str> {
    let name = file.rsplit('/').next().unwrap_or(file);
    if file.ends_with(".rs") || file.ends_with(".java") {
        Some(SPDX_HEADER)
    } else if file.ends_with(".c") || file.ends_with(".h") {
        Some(SPDX_HEADER_C)
    } else if name == "CMakeLists.txt" || file.ends_with(".cmake") {
        Some(SPDX_HEADER_CMAKE)
    } else {
        None
    }
}

/// Parses one regex per line; blank lines and `#` comments are skipped.
pub fn parse_patterns(text: &str) -> Result<Vec<Regex>, String> {
    text.lines()
        .enumerate()
        .map(|(i, l)| (i + 1, l.trim()))
        .filter(|(_, l)| !l.is_empty() && !l.starts_with('#'))
        .map(|(n, l)| Regex::new(l).map_err(|e| format!("{PATTERNS_FILE}:{n}: invalid regex: {e}")))
        .collect()
}

/// Lines of `text` matching any pattern, as 1-based line numbers.
pub fn matching_lines(patterns: &[Regex], text: &str) -> Vec<usize> {
    text.lines()
        .enumerate()
        .filter(|(_, l)| patterns.iter().any(|p| p.is_match(l)))
        .map(|(i, _)| i + 1)
        .collect()
}

pub fn has_header(text: &str, header: &str) -> bool {
    text.lines().next() == Some(header)
}

fn tracked_files(root: &Path) -> Result<Vec<String>, String> {
    let out = Command::new("git")
        .args(["ls-files", "-z"])
        .current_dir(root)
        .output()
        .map_err(|e| format!("failed to run git ls-files: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git ls-files failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .split('\0')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect())
}

pub fn run(root: &Path) -> Result<Outcome, String> {
    let mut errors = Vec::new();
    let mut skipped = None;
    let files = tracked_files(root)?;

    let patterns = match fs::read_to_string(root.join(PATTERNS_FILE)) {
        Ok(text) => Some(parse_patterns(&text)?),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            eprintln!("warning: {PATTERNS_FILE} not found; skipping the forbidden-pattern gate");
            skipped = Some(format!("{PATTERNS_FILE} not found"));
            None
        }
        Err(e) => return Err(format!("{PATTERNS_FILE}: {e}")),
    };

    for file in &files {
        let bytes = match fs::read(root.join(file)) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                eprintln!("warning: {file} is tracked but missing from the working tree; skipped");
                continue;
            }
            Err(e) => {
                errors.push(format!("{file}: cannot read: {e}"));
                continue;
            }
        };
        let text = String::from_utf8_lossy(&bytes);
        if let Some(header) = required_header(file)
            && !has_header(&text, header)
        {
            errors.push(format!("{file}:1: missing `{header}` header"));
        }
        if let Some(patterns) = &patterns {
            for line in matching_lines(patterns, &text) {
                errors.push(format!("{file}:{line}: matches a forbidden pattern"));
            }
        }
    }

    if !files.iter().any(|f| f == "LICENSE") {
        errors.push("LICENSE: file is not tracked by git".to_owned());
    }

    if errors.is_empty() {
        println!("release-check: ok ({} tracked files)", files.len());
        return Ok(skipped.map_or(Outcome::Ran, Outcome::Skipped));
    }
    for e in &errors {
        eprintln!("error: {e}");
    }
    Err(format!("release-check: {} problem(s)", errors.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns_skip_comments_and_blanks() {
        let p = parse_patterns("# c\n\nfoo+\n  bar  \n").unwrap();
        assert_eq!(p.len(), 2);
        assert_eq!(matching_lines(&p, "a\nfooo\nx\nbar\n"), vec![2, 4]);
    }

    #[test]
    fn invalid_pattern_names_its_line() {
        let e = parse_patterns("ok\n(\n").unwrap_err();
        assert!(e.contains(":2:"));
    }

    #[test]
    fn spdx_header_must_be_first_line() {
        assert!(has_header(
            &format!("{SPDX_HEADER}\nfn main() {{}}\n"),
            SPDX_HEADER
        ));
        assert!(!has_header(&format!("\n{SPDX_HEADER}\n"), SPDX_HEADER));
        assert!(!has_header("//! docs\n", SPDX_HEADER));
    }

    #[test]
    fn each_source_kind_needs_its_own_header_style() {
        assert_eq!(required_header("a/b.rs"), Some(SPDX_HEADER));
        assert_eq!(required_header("adapters/c/x.c"), Some(SPDX_HEADER_C));
        assert_eq!(
            required_header("adapters/c/include/x.h"),
            Some(SPDX_HEADER_C)
        );
        assert_eq!(
            required_header("adapters/c/CMakeLists.txt"),
            Some(SPDX_HEADER_CMAKE)
        );
        assert_eq!(
            required_header("adapters/java/worker/certfuzz/worker/Worker.java"),
            Some(SPDX_HEADER)
        );
        assert_eq!(required_header("adapters/java/worker.args"), None);
        assert_eq!(required_header("README.md"), None);
        assert_eq!(required_header("docs/CMakeLists.txt.md"), None);
        // A C file with the Rust style, or a CMake file with the C style, fails.
        assert!(!has_header(SPDX_HEADER, SPDX_HEADER_C));
        assert!(!has_header(SPDX_HEADER_C, SPDX_HEADER_CMAKE));
        assert!(has_header(
            &format!("{SPDX_HEADER_C}\n#include <x.h>\n"),
            SPDX_HEADER_C
        ));
    }
}
