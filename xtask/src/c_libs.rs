// SPDX-License-Identifier: Apache-2.0
//! `fetch-c-libs`: download the C libraries pinned in `adapters/c/fetch.toml`
//! into `target/c/src/` and extract them.
//!
//! Each tarball is checked against its sha256 before it is used, so a changed
//! upstream archive is an error, not a silent update. The libraries are
//! fetched at build time and never vendored.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::{Outcome, specs};

const MANIFEST: &str = "adapters/c/fetch.toml";
const SRC_DIR: &str = "target/c/src";
/// Written into an extracted tree: the sha256 of the tarball it came from.
const EXTRACTED_STAMP: &str = ".certfuzz-sha256";

/// One pinned library of `fetch.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Library {
    pub name: String,
    pub version: String,
    pub url: String,
    pub sha256: String,
    pub license: String,
    /// What the version line printed by the probe must contain, if anything.
    pub probe_version: Option<String>,
}

impl Library {
    pub fn tarball(&self, root: &Path) -> PathBuf {
        root.join(SRC_DIR)
            .join(format!("{}-{}.tar.gz", self.name, self.version))
    }

    pub fn source_dir(&self, root: &Path) -> PathBuf {
        root.join(SRC_DIR)
            .join(format!("{}-{}", self.name, self.version))
    }
}

fn string_field(table: &toml::Table, key: &str, at: &str) -> Result<String, String> {
    match table.get(key) {
        Some(toml::Value::String(s)) if !s.is_empty() => Ok(s.clone()),
        Some(_) => Err(format!("{at}: `{key}` must be a non-empty string")),
        None => Err(format!("{at}: missing `{key}`")),
    }
}

/// Parses the text of `fetch.toml`.
pub fn parse_manifest(text: &str) -> Result<Vec<Library>, String> {
    let doc: toml::Table = text.parse().map_err(|e| format!("{MANIFEST}: {e}"))?;
    let Some(toml::Value::Array(entries)) = doc.get("library") else {
        return Err(format!("{MANIFEST}: no [[library]] entries"));
    };
    let mut libs: Vec<Library> = Vec::new();
    for (i, entry) in entries.iter().enumerate() {
        let at = format!("{MANIFEST}: library #{}", i + 1);
        let toml::Value::Table(t) = entry else {
            return Err(format!("{at}: not a table"));
        };
        let lib = Library {
            name: string_field(t, "name", &at)?,
            version: string_field(t, "version", &at)?,
            url: string_field(t, "url", &at)?,
            sha256: string_field(t, "sha256", &at)?,
            license: string_field(t, "license", &at)?,
            probe_version: match t.get("probe-version") {
                None => None,
                Some(_) => Some(string_field(t, "probe-version", &at)?),
            },
        };
        if !specs::is_sha256(&lib.sha256) {
            return Err(format!("{at}: `sha256` is not 64 hexadecimal digits"));
        }
        if !lib.url.starts_with("https://") {
            return Err(format!("{at}: `url` must be https"));
        }
        if libs.iter().any(|l| l.name == lib.name) {
            return Err(format!("{at}: duplicate library `{}`", lib.name));
        }
        libs.push(lib);
    }
    Ok(libs)
}

pub fn load_manifest(root: &Path) -> Result<Vec<Library>, String> {
    let path = root.join(MANIFEST);
    let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    parse_manifest(&text)
}

/// Errors unless the file at `path` has the sha256 `expected`.
fn verify(path: &Path, expected: &str) -> Result<(), String> {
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

/// What `fetch-c-libs` has to do for one library.
#[derive(Debug, PartialEq, Eq)]
enum Step {
    Download,
    Extract,
    Nothing,
}

fn plan(tarball_verified: bool, extracted: bool) -> Step {
    if !tarball_verified {
        Step::Download
    } else if extracted {
        Step::Nothing
    } else {
        Step::Extract
    }
}

/// Whether the extracted source of `lib` exists and comes from the pinned tarball.
pub fn is_fetched(root: &Path, lib: &Library) -> bool {
    fs::read_to_string(lib.source_dir(root).join(EXTRACTED_STAMP))
        .is_ok_and(|s| s.trim() == lib.sha256)
}

fn download(url: &str, to: &Path) -> Result<(), String> {
    let status = Command::new("curl")
        .args([
            "--fail",
            "--silent",
            "--show-error",
            "--location",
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

fn extract(lib: &Library, root: &Path) -> Result<(), String> {
    let dir = lib.source_dir(root);
    let part = dir.with_extension("part");
    for d in [&dir, &part] {
        if d.exists() {
            fs::remove_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
        }
    }
    fs::create_dir_all(&part).map_err(|e| format!("{}: {e}", part.display()))?;
    let status = Command::new("tar")
        .arg("-xzf")
        .arg(lib.tarball(root))
        .arg("-C")
        .arg(&part)
        .arg("--strip-components=1")
        .status()
        .map_err(|e| format!("failed to run tar: {e}"))?;
    if !status.success() {
        return Err(format!("tar failed for {} ({status})", lib.name));
    }
    fs::write(part.join(EXTRACTED_STAMP), &lib.sha256)
        .map_err(|e| format!("{}: {e}", part.display()))?;
    fs::rename(&part, &dir).map_err(|e| format!("{}: {e}", dir.display()))
}

fn fetch_one(lib: &Library, root: &Path) -> Result<(), String> {
    let tarball = lib.tarball(root);
    let verified = tarball.is_file() && verify(&tarball, &lib.sha256).is_ok();
    let step = plan(verified, is_fetched(root, lib));
    if step == Step::Nothing {
        println!(
            "fetch-c-libs: {} {} present ({})",
            lib.name, lib.version, lib.license
        );
        return Ok(());
    }
    if step == Step::Download {
        println!("fetch-c-libs: downloading {}", lib.url);
        let part = tarball.with_extension("gz.part");
        fs::create_dir_all(root.join(SRC_DIR)).map_err(|e| e.to_string())?;
        download(&lib.url, &part)?;
        if let Err(e) = verify(&part, &lib.sha256) {
            let _ = fs::remove_file(&part);
            return Err(e);
        }
        fs::rename(&part, &tarball).map_err(|e| format!("{}: {e}", tarball.display()))?;
    }
    println!("fetch-c-libs: extracting {} {}", lib.name, lib.version);
    extract(lib, root)
}

pub fn run(root: &Path) -> Result<Outcome, String> {
    for lib in load_manifest(root)? {
        fetch_one(&lib, root)?;
    }
    println!("fetch-c-libs: ok");
    Ok(Outcome::Ran)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = r#"
[[library]]
name = "a"
version = "1"
url = "https://example.org/a.tar.gz"
sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
license = "Apache-2.0"
probe-version = "1.0"

[[library]]
name = "b"
version = "2"
url = "https://example.org/b.tar.gz"
sha256 = "1111111111111111111111111111111111111111111111111111111111111111"
license = "ISC"
"#;

    fn scratch(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("certfuzz-c-libs-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn parses_the_fields_of_every_entry() {
        let libs = parse_manifest(GOOD).unwrap();
        assert_eq!(libs.len(), 2);
        assert_eq!(libs[0].name, "a");
        assert_eq!(libs[0].probe_version.as_deref(), Some("1.0"));
        assert_eq!(libs[1].probe_version, None);
        assert_eq!(libs[1].license, "ISC");
    }

    #[test]
    fn rejects_a_malformed_manifest() {
        let cases = [
            ("", "no [[library]]"),
            (
                &GOOD.replace("sha256 = \"0000", "sha256 = \"zzzz"),
                "64 hexadecimal",
            ),
            (
                &GOOD.replace("https://example.org/a", "http://example.org/a"),
                "https",
            ),
            (&GOOD.replace("name = \"b\"", "name = \"a\""), "duplicate"),
            (
                &GOOD.replace("license = \"ISC\"\n", ""),
                "missing `license`",
            ),
            (
                &GOOD.replace("version = \"1\"", "version = 1"),
                "`version` must be",
            ),
            ("[[library]\n", "fetch.toml"),
        ];
        for (text, expect) in cases {
            let err = parse_manifest(text).unwrap_err();
            assert!(err.contains(expect), "{err} does not contain {expect}");
        }
    }

    #[test]
    fn the_committed_manifest_parses_and_pins_every_library() {
        let libs = load_manifest(&crate::repo_root()).unwrap();
        let names: Vec<_> = libs.iter().map(|l| l.name.as_str()).collect();
        assert_eq!(names, ["aws-lc", "openssl", "boringssl"]);
    }

    #[test]
    fn a_wrong_sha256_is_an_error_and_the_right_one_is_not() {
        let dir = scratch("verify");
        let file = dir.join("t.tar.gz");
        fs::write(&file, b"hello\n").unwrap();
        let hello = "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03";
        verify(&file, hello).unwrap();
        let err = verify(&file, &"0".repeat(64)).unwrap_err();
        assert!(err.contains(hello) && err.contains("expected"), "{err}");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_verified_tarball_and_a_matching_extraction_need_nothing() {
        assert_eq!(plan(false, true), Step::Download);
        assert_eq!(plan(false, false), Step::Download);
        assert_eq!(plan(true, false), Step::Extract);
        assert_eq!(plan(true, true), Step::Nothing);
    }

    #[test]
    fn a_tree_is_fetched_only_when_its_stamp_names_the_pinned_hash() {
        let root = scratch("fetched");
        let lib = parse_manifest(GOOD).unwrap().remove(0);
        assert!(!is_fetched(&root, &lib));
        let dir = lib.source_dir(&root);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(EXTRACTED_STAMP), "other").unwrap();
        assert!(!is_fetched(&root, &lib));
        fs::write(dir.join(EXTRACTED_STAMP), &lib.sha256).unwrap();
        assert!(is_fetched(&root, &lib));
        fs::remove_dir_all(&root).unwrap();
    }

    fn archive(dir: &Path) -> (PathBuf, String) {
        let tree = dir.join("tree");
        fs::create_dir_all(tree.join("pkg-1")).unwrap();
        fs::write(tree.join("pkg-1/README"), b"hi").unwrap();
        let file = dir.join("pkg.tar.gz");
        let status = Command::new("tar")
            .arg("-czf")
            .arg(&file)
            .arg("-C")
            .arg(&tree)
            .arg("pkg-1")
            .status()
            .unwrap();
        assert!(status.success());
        let sha = specs::sha256_file(&file).unwrap();
        (file, sha)
    }

    fn local_lib(file: &Path, sha256: &str) -> Library {
        Library {
            name: "pkg".to_owned(),
            version: "1".to_owned(),
            url: format!("file://{}", file.display()),
            sha256: sha256.to_owned(),
            license: "Apache-2.0".to_owned(),
            probe_version: None,
        }
    }

    #[test]
    fn a_download_with_the_wrong_hash_is_refused_and_leaves_nothing() {
        let _exec = crate::exec_lock();
        let dir = scratch("mismatch");
        let (file, _) = archive(&dir);
        let root = dir.join("root");
        let lib = local_lib(&file, &"0".repeat(64));
        let err = fetch_one(&lib, &root).unwrap_err();
        assert!(err.contains("expected"), "{err}");
        assert!(!lib.tarball(&root).exists());
        assert!(!is_fetched(&root, &lib));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn fetching_downloads_extracts_and_then_skips() {
        let _exec = crate::exec_lock();
        let dir = scratch("fetch");
        let (file, sha) = archive(&dir);
        let root = dir.join("root");
        let lib = local_lib(&file, &sha);
        fetch_one(&lib, &root).unwrap();
        assert!(is_fetched(&root, &lib));
        let readme = lib.source_dir(&root).join("README");
        assert_eq!(fs::read(&readme).unwrap(), b"hi");

        // A second run must not touch the tree, even with the source gone.
        fs::remove_file(&file).unwrap();
        fs::write(&readme, b"edited").unwrap();
        fetch_one(&lib, &root).unwrap();
        assert_eq!(fs::read(&readme).unwrap(), b"edited");

        // A corrupted tarball is fetched again, which fails without the source.
        fs::write(lib.tarball(&root), b"junk").unwrap();
        assert!(fetch_one(&lib, &root).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }
}
