// SPDX-License-Identifier: Apache-2.0
//! Pinned artifacts: the entries of a `fetch.toml` manifest (name, version,
//! url, sha256, licence) and the download that checks a file against its pin.
//!
//! Shared by `fetch-c-libs` and `fetch-java-libs`. What is done with a file
//! once it is verified (extracting a tarball, placing a jar) belongs to the
//! callers, not here.

use std::fs;
use std::path::{Path, PathBuf};

use crate::specs;

/// The fields every entry of a manifest has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pin {
    pub name: String,
    pub version: String,
    pub url: String,
    pub sha256: String,
    pub license: String,
}

pub fn string_field(table: &toml::Table, key: &str, at: &str) -> Result<String, String> {
    match table.get(key) {
        Some(toml::Value::String(s)) if !s.is_empty() => Ok(s.clone()),
        Some(_) => Err(format!("{at}: `{key}` must be a non-empty string")),
        None => Err(format!("{at}: missing `{key}`")),
    }
}

/// Parses the `[[key]]` entries of the manifest text `text`; `manifest` names
/// it in errors. Each entry's pin is checked (sha256 form, https, unique name)
/// and returned with its table, from which the caller reads its own fields.
pub fn parse_entries(
    text: &str,
    manifest: &str,
    key: &str,
) -> Result<Vec<(Pin, toml::Table)>, String> {
    let doc: toml::Table = text.parse().map_err(|e| format!("{manifest}: {e}"))?;
    let Some(toml::Value::Array(entries)) = doc.get(key) else {
        return Err(format!("{manifest}: no [[{key}]] entries"));
    };
    let mut out: Vec<(Pin, toml::Table)> = Vec::new();
    for (i, entry) in entries.iter().enumerate() {
        let at = format!("{manifest}: {key} #{}", i + 1);
        let toml::Value::Table(t) = entry else {
            return Err(format!("{at}: not a table"));
        };
        let pin = Pin {
            name: string_field(t, "name", &at)?,
            version: string_field(t, "version", &at)?,
            url: string_field(t, "url", &at)?,
            sha256: string_field(t, "sha256", &at)?,
            license: string_field(t, "license", &at)?,
        };
        if !specs::is_sha256(&pin.sha256) {
            return Err(format!("{at}: `sha256` is not 64 hexadecimal digits"));
        }
        if !pin.url.starts_with("https://") {
            return Err(format!("{at}: `url` must be https"));
        }
        if out.iter().any(|(p, _)| p.name == pin.name) {
            return Err(format!("{at}: duplicate {key} `{}`", pin.name));
        }
        out.push((pin, t.clone()));
    }
    Ok(out)
}

/// Errors unless the file at `path` has the sha256 `expected`.
pub fn verify(path: &Path, expected: &str) -> Result<(), String> {
    let got = specs::sha256_file(path)?;
    if got == expected {
        Ok(())
    } else {
        Err(format!(
            "{}: sha256 is {got}, expected {expected}",
            path.display()
        ))
    }
}

/// Whether `path` is a file with the sha256 `expected`.
pub fn is_verified(path: &Path, expected: &str) -> bool {
    path.is_file() && verify(path, expected).is_ok()
}

/// `path` with `.part` appended to its file name.
fn part_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".part");
    path.with_file_name(name)
}

/// Downloads `url` to `dest` through `<dest>.part`, which is renamed over
/// `dest` only once its sha256 is `sha256`; on a mismatch it is deleted, so
/// `dest` is never a file that has not been verified.
pub fn download_verified(url: &str, sha256: &str, dest: &Path) -> Result<(), String> {
    place_verified(sha256, dest, |part| specs::download(url, part))
}

/// Copies the file `src` to `dest` as [`download_verified`] downloads, so
/// `dest` is never a file that has not been verified.
pub fn copy_verified(src: &Path, sha256: &str, dest: &Path) -> Result<(), String> {
    place_verified(sha256, dest, |part| {
        fs::copy(src, part)
            .map(drop)
            .map_err(|e| format!("{}: {e}", src.display()))
    })
}

/// Writes `<dest>.part` with `write`, then renames it over `dest` if its
/// sha256 is `sha256`, else deletes it.
fn place_verified(
    sha256: &str,
    dest: &Path,
    write: impl FnOnce(&Path) -> Result<(), String>,
) -> Result<(), String> {
    if let Some(dir) = dest.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let part = part_path(dest);
    if let Err(e) = write(&part).and_then(|()| verify(&part, sha256)) {
        let _ = fs::remove_file(&part);
        return Err(e);
    }
    fs::rename(&part, dest).map_err(|e| format!("{}: {e}", dest.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::specs::tests::scratch;

    const HELLO: &str = "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03";

    #[test]
    fn a_wrong_sha256_is_an_error_and_the_right_one_is_not() {
        let dir = scratch("pinned-verify");
        let file = dir.join("t.tar.gz");
        fs::write(&file, b"hello\n").unwrap();
        verify(&file, HELLO).unwrap();
        assert!(is_verified(&file, HELLO));
        let err = verify(&file, &"0".repeat(64)).unwrap_err();
        assert!(err.contains(HELLO) && err.contains("expected"), "{err}");
        assert!(!is_verified(&file, &"0".repeat(64)));
        assert!(!is_verified(&dir.join("missing"), HELLO));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_part_file_is_named_after_the_whole_file_name() {
        assert_eq!(
            part_path(Path::new("a/b-1.tar.gz")),
            Path::new("a/b-1.tar.gz.part")
        );
    }

    #[test]
    fn a_verified_download_replaces_the_destination() {
        let _exec = crate::exec_lock();
        let dir = scratch("pinned-download");
        let src = dir.join("src");
        fs::write(&src, b"hello\n").unwrap();
        let dest = dir.join("out/sub/f.jar");
        download_verified(&format!("file://{}", src.display()), HELLO, &dest).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"hello\n");
        assert!(!part_path(&dest).exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_mismatched_download_is_deleted_and_leaves_the_destination_alone() {
        let _exec = crate::exec_lock();
        let dir = scratch("pinned-mismatch");
        let src = dir.join("src");
        fs::write(&src, b"hello\n").unwrap();
        let dest = dir.join("f.jar");
        fs::write(&dest, b"old").unwrap();
        let err = download_verified(&format!("file://{}", src.display()), &"0".repeat(64), &dest)
            .unwrap_err();
        assert!(err.contains("expected"), "{err}");
        assert!(!part_path(&dest).exists());
        assert_eq!(fs::read(&dest).unwrap(), b"old");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_verified_copy_replaces_the_destination_and_a_mismatched_one_does_not() {
        let dir = scratch("pinned-copy");
        let src = dir.join("src");
        fs::write(&src, b"hello\n").unwrap();
        let dest = dir.join("out/f.jar");
        copy_verified(&src, HELLO, &dest).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"hello\n");
        assert!(!part_path(&dest).exists());
        fs::write(&dest, b"old").unwrap();
        let err = copy_verified(&src, &"0".repeat(64), &dest).unwrap_err();
        assert!(err.contains("expected"), "{err}");
        assert!(!part_path(&dest).exists());
        assert_eq!(fs::read(&dest).unwrap(), b"old");
        let err = copy_verified(&dir.join("missing"), HELLO, &dest).unwrap_err();
        assert!(err.contains("missing"), "{err}");
        assert!(!part_path(&dest).exists());
        fs::remove_dir_all(&dir).unwrap();
    }
}
