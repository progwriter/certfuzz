// SPDX-License-Identifier: Apache-2.0
//! Pinned downloads: `sha256sum`-format manifests, hashing and fetching.
//!
//! Hashing and downloading shell out because the repository takes no hash
//! or HTTP dependency for build automation.

use std::fs;
use std::path::Path;
use std::process::Command;

/// Downloads `url` to `to` with curl, retrying transient failures (a
/// timeout, HTTP 408, 429, 500, 502, 503, 504): Maven Central answers bursts
/// of requests with HTTP 429 for tens of seconds. Without `--retry-delay`,
/// curl waits 1, 2, 4, ... seconds, or what a `Retry-After` header asks.
/// Other errors are not retried (`--retry-all-errors` would make every
/// missing file cost a minute).
pub fn download(url: &str, to: &Path) -> Result<(), String> {
    let status = Command::new("curl")
        .args([
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--retry",
            "6",
            "--output",
        ])
        .arg(to)
        .arg(url)
        .status()
        .map_err(|e| format!("failed to run curl: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("curl failed for {url} ({status})"))
    }
}

/// Hex SHA-256 of a file, from `sha256sum` or, where that is missing,
/// `shasum -a 256`.
pub fn sha256_file(path: &Path) -> Result<String, String> {
    let attempts: [(&str, &[&str]); 2] = [("sha256sum", &[]), ("shasum", &["-a", "256"])];
    for (program, args) in attempts {
        let Ok(out) = Command::new(program).args(args).arg(path).output() else {
            continue;
        };
        if !out.status.success() {
            return Err(format!(
                "{}: {program} failed: {}",
                path.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let hash = text.split_whitespace().next().unwrap_or_default();
        return if is_sha256(hash) {
            Ok(hash.to_owned())
        } else {
            Err(format!("{}: unexpected {program} output", path.display()))
        };
    }
    Err("neither `sha256sum` nor `shasum` is installed".to_owned())
}

pub fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Parses `sha256sum` lines (`<hash>  <path>`); blank lines and `#` comments
/// are skipped. Returns `(hash, path)` pairs.
pub fn parse_sums(text: &str) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (hash, path) = line
            .split_once(char::is_whitespace)
            .map(|(h, p)| (h, p.trim_start_matches([' ', '*'])))
            .filter(|(h, p)| is_sha256(h) && !p.is_empty())
            .ok_or_else(|| format!("line {}: expected `<sha256>  <path>`", i + 1))?;
        out.push((hash.to_owned(), path.to_owned()));
    }
    Ok(out)
}

/// Names of the manifest's own directory that are not pinned: the ITU texts
/// are not redistributable and so are not committed (see `fetch`).
const UNPINNED_DIRS: &[&str] = &["itu"];

/// Relative paths (with `/`) of the files under `dir`, except the manifest
/// itself and the unpinned directories at its top level.
fn spec_files(dir: &Path, manifest_name: &str) -> Result<Vec<String>, String> {
    fn walk(dir: &Path, rel: &str, top: bool, out: &mut Vec<String>) -> Result<(), String> {
        let entries = fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path();
            let rel_name = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };
            if path.is_dir() {
                if !(top && UNPINNED_DIRS.contains(&name.as_str())) {
                    walk(&path, &rel_name, false, out)?;
                }
            } else {
                out.push(rel_name);
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    walk(dir, "", true, &mut out)?;
    out.retain(|f| f != manifest_name);
    out.sort();
    Ok(out)
}

/// Checks every file listed in `manifest` (paths relative to its directory),
/// and that the manifest is not empty and lists every specification file
/// beside it, so a file that is added without a pin is an error.
pub fn verify_sums(manifest: &Path) -> Result<(), String> {
    let text = fs::read_to_string(manifest).map_err(|e| format!("{}: {e}", manifest.display()))?;
    let sums = parse_sums(&text).map_err(|e| format!("{}:{e}", manifest.display()))?;
    if sums.is_empty() {
        return Err(format!("{}: lists no files", manifest.display()));
    }
    let dir = manifest.parent().unwrap_or(Path::new("."));
    let mut errors = Vec::new();
    for (want, rel) in &sums {
        let path = dir.join(rel);
        match sha256_file(&path) {
            Ok(got) if got == *want => {}
            Ok(got) => errors.push(format!(
                "{}: sha256 is {got}, expected {want}",
                path.display()
            )),
            Err(e) => errors.push(e),
        }
    }
    let manifest_name = manifest
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    for file in spec_files(dir, &manifest_name)? {
        if !sums.iter().any(|(_, rel)| *rel == file) {
            errors.push(format!(
                "{}: {file} is not listed in the manifest",
                manifest.display()
            ));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("\n"))
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::path::PathBuf;

    /// An empty directory unique to this process and test.
    pub fn scratch(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("certfuzz-xtask-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    #[test]
    fn parse_sums_reads_lines_and_skips_comments() {
        let text = format!("# note\n\n{ABC}  a/b.txt\n{ABC} *c.txt\n");
        assert_eq!(
            parse_sums(&text).unwrap(),
            [
                (ABC.to_owned(), "a/b.txt".to_owned()),
                (ABC.to_owned(), "c.txt".to_owned())
            ]
        );
    }

    #[test]
    fn parse_sums_rejects_malformed_lines() {
        assert!(parse_sums("abc  file\n").unwrap_err().starts_with("line 1"));
        assert!(parse_sums(&format!("{ABC}\n")).is_err());
        assert!(parse_sums(&format!("{}  f\n", ABC.to_uppercase())).is_err());
    }

    #[test]
    fn verify_sums_accepts_a_matching_file() {
        let dir = scratch("sums-ok");
        fs::write(dir.join("f"), "abc").unwrap();
        fs::write(dir.join("SHA256SUMS"), format!("{ABC}  f\n")).unwrap();
        verify_sums(&dir.join("SHA256SUMS")).unwrap();
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn verify_sums_rejects_a_changed_or_missing_file() {
        let dir = scratch("sums-bad");
        fs::write(dir.join("f"), "abd").unwrap();
        fs::write(dir.join("SHA256SUMS"), format!("{ABC}  f\n{ABC}  gone\n")).unwrap();
        let e = verify_sums(&dir.join("SHA256SUMS")).unwrap_err();
        assert!(e.contains("expected"), "{e}");
        assert_eq!(e.lines().count(), 2, "{e}");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn verify_sums_rejects_an_empty_manifest() {
        let dir = scratch("sums-empty");
        fs::write(dir.join("SHA256SUMS"), "# nothing pinned\n").unwrap();
        let e = verify_sums(&dir.join("SHA256SUMS")).unwrap_err();
        assert!(e.contains("lists no files"), "{e}");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn verify_sums_rejects_an_unlisted_file_but_not_an_itu_text() {
        let dir = scratch("sums-unlisted");
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::create_dir_all(dir.join("itu")).unwrap();
        fs::write(dir.join("f"), "abc").unwrap();
        fs::write(dir.join("sub/extra"), "x").unwrap();
        fs::write(dir.join("itu/x690.md"), "x").unwrap();
        fs::write(dir.join("SHA256SUMS"), format!("{ABC}  f\n")).unwrap();
        let e = verify_sums(&dir.join("SHA256SUMS")).unwrap_err();
        assert!(e.contains("sub/extra is not listed"), "{e}");
        assert!(!e.contains("itu"), "{e}");
        fs::remove_file(dir.join("sub/extra")).unwrap();
        verify_sums(&dir.join("SHA256SUMS")).unwrap();
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn itu_directory_is_only_exempt_at_the_top_level() {
        let dir = scratch("sums-itu-nested");
        fs::create_dir_all(dir.join("a/itu")).unwrap();
        fs::write(dir.join("f"), "abc").unwrap();
        fs::write(dir.join("a/itu/y"), "x").unwrap();
        fs::write(dir.join("SHA256SUMS"), format!("{ABC}  f\n")).unwrap();
        let e = verify_sums(&dir.join("SHA256SUMS")).unwrap_err();
        assert!(e.contains("a/itu/y is not listed"), "{e}");
        let _ = fs::remove_dir_all(dir);
    }
}
