// SPDX-License-Identifier: Apache-2.0
//! `fetch-limbo`: download the x509-limbo test suite pinned in
//! `corpora/fetch.toml` into `target/limbo/limbo.json`.
//!
//! The file is checked against its sha256 before it is placed, so a changed
//! upstream file is an error, not a silent update. It is fetched on request
//! and never vendored; `ci` never calls this, and the tests that read the
//! file skip when it is missing.

use std::path::{Path, PathBuf};

use crate::Outcome;
use crate::pinned::{self, Pin};

const MANIFEST: &str = "corpora/fetch.toml";
/// The entry of the manifest for x509-limbo.
const NAME: &str = "x509-limbo";
/// Where the file goes, relative to the repository root.
pub const LIMBO_FILE: &str = "target/limbo/limbo.json";

/// Parses the text of `corpora/fetch.toml` and returns the pin of x509-limbo.
pub fn parse_manifest(text: &str) -> Result<Pin, String> {
    pinned::parse_entries(text, MANIFEST, "corpus")?
        .into_iter()
        .map(|(pin, _)| pin)
        .find(|pin| pin.name == NAME)
        .ok_or_else(|| format!("{MANIFEST}: no [[corpus]] named {NAME}"))
}

fn load_manifest(root: &Path) -> Result<Pin, String> {
    let path = root.join(MANIFEST);
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    parse_manifest(&text)
}

/// Places the pinned file at `dest` unless it is there and verified.
fn fetch_to(pin: &Pin, dest: &Path) -> Result<bool, String> {
    if pinned::is_verified(dest, &pin.sha256) {
        return Ok(false);
    }
    pinned::download_verified(&pin.url, &pin.sha256, dest)?;
    Ok(true)
}

pub fn run(root: &Path) -> Result<Outcome, String> {
    let pin = load_manifest(root)?;
    let dest: PathBuf = root.join(LIMBO_FILE);
    if fetch_to(&pin, &dest)? {
        println!("fetch-limbo: downloaded {} ({})", pin.url, pin.license);
    } else {
        println!(
            "fetch-limbo: {} {} present ({})",
            pin.name, pin.version, pin.license
        );
    }
    println!("fetch-limbo: ok");
    Ok(Outcome::Ran)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::specs::tests::scratch;

    const HELLO: &str = "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03";

    fn pin(url: &str, sha256: &str) -> Pin {
        Pin {
            name: "x".into(),
            version: "1".into(),
            url: url.into(),
            sha256: sha256.into(),
            license: "Apache-2.0".into(),
        }
    }

    #[test]
    fn the_checked_in_manifest_pins_one_commit_and_a_hash() {
        let text = std::fs::read_to_string(crate::repo_root().join(MANIFEST)).unwrap();
        let pin = parse_manifest(&text).unwrap();
        assert_eq!(pin.name, "x509-limbo");
        assert!(pin.url.contains(&pin.version), "{}", pin.url);
        assert_eq!(pin.version.len(), 40);
    }

    #[test]
    fn finds_the_limbo_entry_among_others_and_refuses_a_manifest_without_it() {
        let entry = |name: &str| {
            format!(
                "[[corpus]]\nname = \"{name}\"\nversion = \"1\"\nurl = \"https://e.org/a\"\n\
                 sha256 = \"{}\"\nlicense = \"MIT\"\n",
                "0".repeat(64)
            )
        };
        let both = format!("{}{}", entry("other"), entry(NAME));
        assert_eq!(parse_manifest(&both).unwrap().name, NAME);
        assert!(parse_manifest(&entry("other")).unwrap_err().contains(NAME));
        assert!(parse_manifest("").unwrap_err().contains("no [[corpus]]"));
    }

    #[test]
    fn downloads_once_and_then_finds_the_file_present() {
        let _exec = crate::exec_lock();
        let dir = scratch("limbo-fetch");
        let src = dir.join("src.json");
        std::fs::write(&src, b"hello\n").unwrap();
        let dest = dir.join("target/limbo/limbo.json");
        let pin = pin(&format!("file://{}", src.display()), HELLO);
        assert!(fetch_to(&pin, &dest).unwrap());
        assert_eq!(std::fs::read(&dest).unwrap(), b"hello\n");
        std::fs::remove_file(&src).unwrap();
        assert!(!fetch_to(&pin, &dest).unwrap(), "no second download");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_file_that_does_not_match_the_pin_is_refused_and_not_placed() {
        let _exec = crate::exec_lock();
        let dir = scratch("limbo-mismatch");
        let src = dir.join("src.json");
        std::fs::write(&src, b"hello\n").unwrap();
        let dest = dir.join("limbo.json");
        let pin = pin(&format!("file://{}", src.display()), &"0".repeat(64));
        assert!(fetch_to(&pin, &dest).unwrap_err().contains("expected"));
        assert!(!dest.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
