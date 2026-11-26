// SPDX-License-Identifier: Apache-2.0
//! `fetch-java-libs`: download the jars pinned in `adapters/java/fetch.toml`
//! into `target/java/libs/<flavour>/`, or with `--from DIR` copy those that
//! `DIR` holds as `<name>-<version>.jar` (for a host that a repository
//! rate-limits).
//!
//! Each jar is checked against its sha256 before it is placed, and its licence
//! against the allowlist of `deny.toml`. A flavour's directory holds exactly
//! that flavour's pinned jars: anything else in it is removed, so a class path
//! built from the directory never mixes the FIPS and the regular BouncyCastle
//! jars. The jars are fetched at build time and never vendored.

use std::fs;
use std::path::{Path, PathBuf};

use crate::Outcome;
use crate::pinned::{self, Pin, string_field};

const MANIFEST: &str = "adapters/java/fetch.toml";
const LIB_DIR: &str = "target/java/libs";
const DENY: &str = "deny.toml";
/// The flavours a jar may belong to; each is one worker's class path.
const FLAVOURS: &[&str] = &["bc-fips", "bcprov"];

/// One pinned jar of `fetch.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Jar {
    pin: Pin,
    flavour: String,
}

impl Jar {
    fn file_name(&self) -> String {
        format!("{}-{}.jar", self.pin.name, self.pin.version)
    }

    fn path(&self, root: &Path) -> PathBuf {
        flavour_dir(root, &self.flavour).join(self.file_name())
    }
}

fn flavour_dir(root: &Path, flavour: &str) -> PathBuf {
    root.join(LIB_DIR).join(flavour)
}

/// Whether `s` can be part of a file name without naming another directory.
fn is_plain_name(s: &str) -> bool {
    !s.starts_with('.')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// The `[licenses] allow` list of the text of `deny.toml`.
fn allowed_licences(deny: &str) -> Result<Vec<String>, String> {
    let doc: toml::Table = deny.parse().map_err(|e| format!("{DENY}: {e}"))?;
    let allow = doc
        .get("licenses")
        .and_then(|l| l.get("allow"))
        .and_then(toml::Value::as_array)
        .ok_or_else(|| format!("{DENY}: no [licenses] allow list"))?;
    allow
        .iter()
        .map(|v| {
            v.as_str()
                .map(str::to_owned)
                .ok_or_else(|| format!("{DENY}: [licenses] allow holds a non-string"))
        })
        .collect()
}

/// Parses the text of `fetch.toml`; every licence must be one of `allowed`.
fn parse_manifest(text: &str, allowed: &[String]) -> Result<Vec<Jar>, String> {
    let mut jars = Vec::new();
    for (i, (pin, t)) in pinned::parse_entries(text, MANIFEST, "jar")?
        .into_iter()
        .enumerate()
    {
        let at = format!("{MANIFEST}: jar #{}", i + 1);
        let flavour = string_field(&t, "flavour", &at)?;
        if !FLAVOURS.contains(&flavour.as_str()) {
            return Err(format!(
                "{at}: unknown flavour `{flavour}` (expected one of {})",
                FLAVOURS.join(", ")
            ));
        }
        for (key, value) in [("name", &pin.name), ("version", &pin.version)] {
            if !is_plain_name(value) {
                return Err(format!(
                    "{at}: `{key}` may hold only letters, digits, `.`, `-` and `_` and not start with `.`"
                ));
            }
        }
        if !allowed.contains(&pin.license) {
            return Err(format!(
                "{at}: licence `{}` is not on the allowlist of {DENY}",
                pin.license
            ));
        }
        jars.push(Jar { pin, flavour });
    }
    Ok(jars)
}

fn read(root: &Path, rel: &str) -> Result<String, String> {
    let path = root.join(rel);
    fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))
}

fn load_manifest(root: &Path) -> Result<Vec<Jar>, String> {
    parse_manifest(
        &read(root, MANIFEST)?,
        &allowed_licences(&read(root, DENY)?)?,
    )
}

/// Removes everything in the flavour directories that is not a jar of that
/// flavour in `jars`.
fn prune(jars: &[Jar], root: &Path) -> Result<(), String> {
    for flavour in FLAVOURS {
        let dir = flavour_dir(root, flavour);
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries {
            let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if jars
                .iter()
                .any(|j| j.flavour == *flavour && j.file_name() == name)
            {
                continue;
            }
            let path = entry.path();
            println!("fetch-java-libs: removing {}", path.display());
            let removed = if path.is_dir() {
                fs::remove_dir_all(&path)
            } else {
                fs::remove_file(&path)
            };
            removed.map_err(|e| format!("{}: {e}", path.display()))?;
        }
    }
    Ok(())
}

/// Places every jar that is not present and verified: copied from `from`
/// if that directory holds it with its sha256, else downloaded.
fn fetch(jars: &[Jar], root: &Path, from: Option<&Path>) -> Result<(), String> {
    for jar in jars {
        let path = jar.path(root);
        if pinned::is_verified(&path, &jar.pin.sha256) {
            println!(
                "fetch-java-libs: {} {} present ({})",
                jar.pin.name, jar.pin.version, jar.pin.license
            );
            continue;
        }
        let local = from.map(|dir| dir.join(jar.file_name()));
        let copied = match &local {
            Some(src) if src.is_file() => {
                match pinned::copy_verified(src, &jar.pin.sha256, &path) {
                    Ok(()) => {
                        println!("fetch-java-libs: copied {}", src.display());
                        true
                    }
                    Err(e) => {
                        println!("fetch-java-libs: not taken: {e}");
                        false
                    }
                }
            }
            _ => false,
        };
        if !copied {
            println!("fetch-java-libs: downloading {}", jar.pin.url);
            pinned::download_verified(&jar.pin.url, &jar.pin.sha256, &path)?;
        }
    }
    prune(jars, root)
}

/// A pinned jar of a flavour, present and verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub path: PathBuf,
    /// `<name>-<version>.jar`.
    pub file: String,
    pub version: String,
}

/// The pinned jars of `flavour`, in manifest order, if each is present with
/// its sha256; otherwise `Ok(Err(why))`. The outer error is a broken
/// manifest.
pub fn flavour_jars(root: &Path, flavour: &str) -> Result<Result<Vec<Verified>, String>, String> {
    let jars = load_manifest(root)?;
    Ok(verified(&jars, root, flavour))
}

fn verified(jars: &[Jar], root: &Path, flavour: &str) -> Result<Vec<Verified>, String> {
    let mut out = Vec::new();
    for jar in jars.iter().filter(|j| j.flavour == flavour) {
        let path = jar.path(root);
        if !path.is_file() {
            return Err(format!(
                "{} is not fetched (cargo xtask fetch-java-libs)",
                path.display()
            ));
        }
        pinned::verify(&path, &jar.pin.sha256)?;
        out.push(Verified {
            path,
            file: jar.file_name(),
            version: jar.pin.version.clone(),
        });
    }
    if out.is_empty() {
        return Err(format!("{MANIFEST} pins no jar of the flavour {flavour}"));
    }
    Ok(out)
}

/// Fetches the pinned jars, from the directory `from` where it holds them.
pub fn run(root: &Path, from: Option<&Path>) -> Result<Outcome, String> {
    if let Some(dir) = from
        && !dir.is_dir()
    {
        return Err(format!("--from {}: not a directory", dir.display()));
    }
    fetch(&load_manifest(root)?, root, from)?;
    println!("fetch-java-libs: ok");
    Ok(Outcome::Ran)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::specs::tests::scratch;

    const GOOD: &str = r#"
[[jar]]
name = "a"
flavour = "bc-fips"
version = "1"
url = "https://example.org/a.jar"
sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
license = "MIT"

[[jar]]
name = "b"
flavour = "bcprov"
version = "2.0"
url = "https://example.org/b.jar"
sha256 = "1111111111111111111111111111111111111111111111111111111111111111"
license = "MIT"
"#;

    fn mit() -> Vec<String> {
        vec!["MIT".to_owned()]
    }

    #[test]
    fn parses_the_fields_of_every_entry() {
        let jars = parse_manifest(GOOD, &mit()).unwrap();
        assert_eq!(jars.len(), 2);
        assert_eq!(
            (jars[0].pin.name.as_str(), jars[0].flavour.as_str()),
            ("a", "bc-fips")
        );
        assert_eq!(jars[1].file_name(), "b-2.0.jar");
        assert_eq!(
            jars[1].path(Path::new("r")),
            Path::new("r/target/java/libs/bcprov/b-2.0.jar")
        );
    }

    #[test]
    fn rejects_a_malformed_manifest() {
        let cases = [
            ("", "no [[jar]]"),
            ("[[library]]\nname = \"a\"\n", "no [[jar]]"),
            (
                &GOOD.replace("sha256 = \"0000", "sha256 = \"zzzz"),
                "64 hexadecimal",
            ),
            (&GOOD.replace("sha256 = \"0000", "sha256 = \"000"), "64"),
            (
                &GOOD.replace("https://example.org/a", "http://example.org/a"),
                "https",
            ),
            (&GOOD.replace("name = \"b\"", "name = \"a\""), "duplicate"),
            (
                &GOOD.replace("flavour = \"bcprov\"\n", ""),
                "jar #2: missing `flavour`",
            ),
            (
                &GOOD.replace("url = \"https://example.org/b.jar\"\n", ""),
                "missing `url`",
            ),
            (
                &GOOD.replace("flavour = \"bcprov\"", "flavour = \"other\""),
                "unknown flavour `other`",
            ),
            (
                &GOOD.replace("flavour = \"bcprov\"", "flavour = \"../bcprov\""),
                "unknown flavour",
            ),
            (
                &GOOD.replace("name = \"b\"", "name = \"../b\""),
                "`name` may hold only",
            ),
            (
                &GOOD.replace("version = \"1\"", "version = \".hidden\""),
                "`version` may hold only",
            ),
            (
                &GOOD.replace("version = \"1\"", "version = 1"),
                "`version` must be",
            ),
            ("[[jar]\n", "fetch.toml"),
        ];
        for (text, expect) in cases {
            let err = parse_manifest(text, &mit()).unwrap_err();
            assert!(err.contains(expect), "{err} does not contain {expect}");
        }
    }

    #[test]
    fn a_licence_off_the_allowlist_is_refused() {
        let gpl = GOOD.replace(
            "license = \"MIT\"\n\n[[jar]]",
            "license = \"GPL-3.0\"\n\n[[jar]]",
        );
        let err = parse_manifest(&gpl, &mit()).unwrap_err();
        assert!(
            err.contains("jar #1: licence `GPL-3.0` is not on the allowlist"),
            "{err}"
        );
        // The match is exact: a licence expression is not split.
        let expr = GOOD.replace(
            "license = \"MIT\"\n\n[[jar]]",
            "license = \"MIT OR GPL-3.0\"\n\n[[jar]]",
        );
        assert!(parse_manifest(&expr, &mit()).is_err());
        assert!(parse_manifest(GOOD, &["Apache-2.0".to_owned()]).is_err());
    }

    #[test]
    fn the_allowlist_is_read_from_deny_toml() {
        let allowed = allowed_licences("[licenses]\nallow = [\"MIT\", \"ISC\"]\n").unwrap();
        assert_eq!(allowed, ["MIT", "ISC"]);
        assert!(allowed_licences("[bans]\n").is_err());
        assert!(allowed_licences("[licenses]\nallow = [1]\n").is_err());
        let committed = allowed_licences(&read(&crate::repo_root(), DENY).unwrap()).unwrap();
        assert!(committed.iter().any(|l| l == "MIT"), "{committed:?}");
    }

    #[test]
    fn the_committed_manifest_pins_three_jars_per_flavour() {
        let jars = load_manifest(&crate::repo_root()).unwrap();
        let names = |flavour: &str| -> Vec<String> {
            jars.iter()
                .filter(|j| j.flavour == flavour)
                .map(|j| j.file_name())
                .collect()
        };
        assert_eq!(
            names("bc-fips"),
            [
                "bc-fips-2.0.0.jar",
                "bcutil-fips-2.0.8.jar",
                "bcpkix-fips-2.0.13.jar"
            ]
        );
        assert_eq!(
            names("bcprov"),
            [
                "bcprov-jdk18on-1.87.jar",
                "bcutil-jdk18on-1.87.jar",
                "bcpkix-jdk18on-1.87.jar"
            ]
        );
        for j in &jars {
            assert!(
                j.pin
                    .url
                    .starts_with("https://repo1.maven.org/maven2/org/bouncycastle/"),
                "{}",
                j.pin.url
            );
            assert!(
                j.pin.url.ends_with(&format!("/{}", j.file_name())),
                "{}",
                j.pin.url
            );
        }
    }

    /// A jar of `flavour` served from a local file with the given content.
    fn local_jar(dir: &Path, name: &str, flavour: &str, content: &[u8]) -> Jar {
        let src = dir.join(format!("src-{name}"));
        fs::write(&src, content).unwrap();
        Jar {
            pin: Pin {
                name: name.to_owned(),
                version: "1".to_owned(),
                url: format!("file://{}", src.display()),
                sha256: crate::specs::sha256_file(&src).unwrap(),
                license: "MIT".to_owned(),
            },
            flavour: flavour.to_owned(),
        }
    }

    fn listing(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn each_flavour_directory_holds_exactly_its_own_jars() {
        let _exec = crate::exec_lock();
        let dir = scratch("java-flavours");
        let root = dir.join("root");
        let jars = [
            local_jar(&dir, "fips", "bc-fips", b"f"),
            local_jar(&dir, "prov", "bcprov", b"p"),
            local_jar(&dir, "util", "bcprov", b"u"),
        ];
        // Left over from another version, another flavour or a broken run.
        let fips_dir = flavour_dir(&root, "bc-fips");
        let prov_dir = flavour_dir(&root, "bcprov");
        fs::create_dir_all(&fips_dir).unwrap();
        fs::create_dir_all(prov_dir.join("sub")).unwrap();
        fs::write(fips_dir.join("fips-0.jar"), b"old").unwrap();
        fs::write(fips_dir.join("prov-1.jar"), b"p").unwrap();
        fs::write(prov_dir.join("util-1.jar.part"), b"u").unwrap();
        fetch(&jars, &root, None).unwrap();
        assert_eq!(listing(&fips_dir), ["fips-1.jar"]);
        assert_eq!(listing(&prov_dir), ["prov-1.jar", "util-1.jar"]);
        assert_eq!(fs::read(prov_dir.join("util-1.jar")).unwrap(), b"u");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_flavour_is_built_only_from_its_present_and_verified_jars() {
        let _exec = crate::exec_lock();
        let dir = scratch("java-verified");
        let root = dir.join("root");
        let jars = [
            local_jar(&dir, "fips", "bc-fips", b"f"),
            local_jar(&dir, "prov", "bcprov", b"p"),
            local_jar(&dir, "util", "bcprov", b"u"),
        ];
        let err = verified(&jars, &root, "bcprov").unwrap_err();
        assert!(err.contains("prov-1.jar is not fetched"), "{err}");
        fetch(&jars, &root, None).unwrap();
        let got = verified(&jars, &root, "bcprov").unwrap();
        let files: Vec<&str> = got.iter().map(|v| v.file.as_str()).collect();
        assert_eq!(files, ["prov-1.jar", "util-1.jar"]);
        assert_eq!(got[0].path, flavour_dir(&root, "bcprov").join("prov-1.jar"));
        assert_eq!(got[1].version, "1");
        fs::write(jars[2].path(&root), b"changed").unwrap();
        let err = verified(&jars, &root, "bcprov").unwrap_err();
        assert!(err.contains("util-1.jar: sha256 is"), "{err}");
        assert_eq!(verified(&jars, &root, "bc-fips").unwrap().len(), 1);
        assert!(verified(&jars, &root, "other").is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_hash_mismatch_fails_and_leaves_no_jar() {
        let _exec = crate::exec_lock();
        let dir = scratch("java-mismatch");
        let root = dir.join("root");
        let mut jar = local_jar(&dir, "fips", "bc-fips", b"f");
        jar.pin.sha256 = "0".repeat(64);
        let err = fetch(std::slice::from_ref(&jar), &root, None).unwrap_err();
        assert!(err.contains("expected"), "{err}");
        assert_eq!(
            listing(&flavour_dir(&root, "bc-fips")),
            Vec::<String>::new()
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_verified_jar_is_not_downloaded_again_and_a_corrupted_one_is() {
        let _exec = crate::exec_lock();
        let dir = scratch("java-again");
        let root = dir.join("root");
        let jar = local_jar(&dir, "prov", "bcprov", b"p");
        let jars = std::slice::from_ref(&jar);
        fetch(jars, &root, None).unwrap();
        let src = dir.join("src-prov");
        fs::remove_file(&src).unwrap();
        fetch(jars, &root, None).unwrap();
        assert_eq!(fs::read(jar.path(&root)).unwrap(), b"p");

        fs::write(jar.path(&root), b"junk").unwrap();
        assert!(fetch(jars, &root, None).is_err());
        fs::write(&src, b"p").unwrap();
        fetch(jars, &root, None).unwrap();
        assert_eq!(fs::read(jar.path(&root)).unwrap(), b"p");
        fs::remove_dir_all(&dir).unwrap();
    }
    /// With `--from`, a jar the directory holds with its sha256 is copied and
    /// not downloaded; one whose copy there does not match is downloaded,
    /// and so is one the directory lacks.
    #[test]
    fn jars_are_taken_from_a_local_directory_before_they_are_downloaded() {
        let _exec = crate::exec_lock();
        let dir = scratch("java-from");
        let root = dir.join("root");
        let from = dir.join("from");
        fs::create_dir_all(&from).unwrap();
        let jars = [
            local_jar(&dir, "fips", "bc-fips", b"f"),
            local_jar(&dir, "prov", "bcprov", b"p"),
            local_jar(&dir, "util", "bcprov", b"u"),
        ];
        // The copy of fips is good, its download gone; the one of prov is
        // corrupted; util has none.
        fs::write(from.join("fips-1.jar"), b"f").unwrap();
        fs::remove_file(dir.join("src-fips")).unwrap();
        fs::write(from.join("prov-1.jar"), b"junk").unwrap();
        fetch(&jars, &root, Some(&from)).unwrap();
        for (jar, content) in jars.iter().zip([b"f", b"p", b"u"]) {
            assert_eq!(fs::read(jar.path(&root)).unwrap(), content);
        }
        assert_eq!(
            listing(&flavour_dir(&root, "bcprov")),
            ["prov-1.jar", "util-1.jar"]
        );
        assert_eq!(fs::read(from.join("prov-1.jar")).unwrap(), b"junk");
        // Without the directory the missing download is an error.
        let again = dir.join("again");
        assert!(fetch(&jars, &again, None).is_err());
        assert!(matches!(
            run(&root, Some(&dir.join("absent"))),
            Err(e) if e.contains("not a directory")
        ));
        fs::remove_dir_all(&dir).unwrap();
    }
}
