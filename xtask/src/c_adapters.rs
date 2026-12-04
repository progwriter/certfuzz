// SPDX-License-Identifier: Apache-2.0
//! `build-c-adapters`: builds the C workers of `adapters/c` with cmake and
//! ninja into `target/c/<lib>/<variant>/certfuzz-worker`.
//!
//! The variants are `plain` and `asan` (AddressSanitizer and UBSan, which the
//! tests run the codec under; a compiler that cannot link the sanitizers
//! skips it with a notice). The dummy shim is built for both; the shim of each
//! library (`adapters/c/<lib>/shim.c`, `adapters/c/aws-lc/shim.c` for every
//! AWS-LC version) is built in the `plain` variant only, against the library
//! of the same variant, into `target/c/<lib>/plain/certfuzz-worker`.
//!
//! It also builds the libraries that `fetch-c-libs` has extracted, in the
//! `plain` variant only, into `target/c/<lib>/plain/{include,lib/libcrypto.a}`,
//! and runs the probe (`adapters/c/probe`) against each. A library that has
//! not been fetched, or whose build needs a tool that is not installed (Perl
//! and make for OpenSSL, Go and Perl for the AWS-LC FIPS module), is skipped
//! with a notice, so an offline `ci --full` still passes;
//! a library is rebuilt only when its tarball hash or its recipe changes.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use crate::Outcome;
use crate::c_libs::{self, Library};

const SOURCE_DIR: &str = "adapters/c";
const OUT_ROOT: &str = "target/c";
const VARIANTS: &[&str] = &["plain", "asan"];
/// The variant the libraries are built in; the instrumented one comes with M11.
const LIB_VARIANT: &str = "plain";
const BUILT_STAMP: &str = ".certfuzz-built";
const TOOLS: &[(&str, &str)] = &[
    ("cmake", "--version"),
    ("ninja", "--version"),
    ("cc", "--version"),
];

fn works(program: &str, flag: &str) -> bool {
    crate::succeeds(program, &[flag])
}

/// The tools of `TOOLS` that `present` does not find.
fn missing_tools(present: impl Fn(&str, &str) -> bool) -> Vec<&'static str> {
    TOOLS
        .iter()
        .filter(|(program, flag)| !present(program, flag))
        .map(|(program, _)| *program)
        .collect()
}

/// Whether `cc` compiles and links a program with the sanitizers of the
/// `asan` variant; a compiler that lacks the runtimes (libasan, libubsan)
/// fails here, and the variant is skipped instead of failing the build.
fn sanitizers_work(cc: &str, scratch: &Path) -> bool {
    let Ok(()) = fs::create_dir_all(scratch) else {
        return false;
    };
    let source = scratch.join("sanitizer-check.c");
    let out = scratch.join("sanitizer-check");
    if fs::write(&source, "int main(void) { return 0; }\n").is_err() {
        return false;
    }
    Command::new(cc)
        .args(["-fsanitize=address,undefined", "-o"])
        .arg(&out)
        .arg(&source)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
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

/// How a library is built.
#[derive(Debug, PartialEq, Eq)]
enum Recipe {
    /// cmake and ninja with these flags; `lib` is `libcrypto.a` relative to
    /// the build directory; `go`: the build runs Go and Perl tools.
    CMake {
        flags: &'static [&'static str],
        lib: &'static str,
        go: bool,
    },
    /// `Configure` and `make` out of tree.
    OpenSsl,
}

const OPENSSL_FLAGS: &[&str] = &["no-shared", "no-tests", "no-docs", "no-apps"];

fn recipe(name: &str) -> Option<Recipe> {
    match name {
        "aws-lc" | "aws-lc-5.12" => Some(Recipe::CMake {
            flags: &[
                "-DBUILD_LIBSSL=OFF",
                "-DBUILD_TOOL=OFF",
                "-DDISABLE_GO=ON",
                "-DDISABLE_PERL=ON",
                "-DBUILD_TESTING=OFF",
                "-DBUILD_SHARED_LIBS=OFF",
            ],
            lib: "crypto/libcrypto.a",
            go: false,
        }),
        // The static FIPS module is delocated and hashed by Go and Perl
        // tools, which DISABLE_GO and DISABLE_PERL would refuse.
        "aws-lc-fips-3.6" => Some(Recipe::CMake {
            flags: &[
                "-DFIPS=1",
                "-DBUILD_LIBSSL=OFF",
                "-DBUILD_TOOL=OFF",
                "-DBUILD_TESTING=OFF",
                "-DBUILD_SHARED_LIBS=OFF",
            ],
            lib: "crypto/libcrypto.a",
            go: true,
        }),
        "boringssl" => Some(Recipe::CMake {
            flags: &["-DBUILD_TESTING=OFF", "-DBUILD_SHARED_LIBS=OFF"],
            lib: "libcrypto.a",
            go: false,
        }),
        "openssl" => Some(Recipe::OpenSsl),
        _ => None,
    }
}

/// What identifies a build: the pinned tarball and everything that shapes it.
fn build_key(lib: &Library, recipe: &Recipe) -> String {
    let flags = match recipe {
        Recipe::CMake { flags, lib, .. } => format!("cmake {} {lib}", flags.join(" ")),
        Recipe::OpenSsl => format!("openssl {}", OPENSSL_FLAGS.join(" ")),
    };
    format!("{} {flags}", lib.sha256)
}

/// Whether a library must be built, given the stamp of its last build.
fn needs_build(stamp: Option<&str>, key: &str, output_exists: bool) -> bool {
    !output_exists || stamp.and_then(|s| s.lines().next()) != Some(key)
}

fn recorded_seconds(stamp: &str) -> Option<&str> {
    stamp.lines().find_map(|l| l.strip_prefix("seconds="))
}

/// The tools besides `TOOLS` that `recipe` needs and `present` does not find.
fn extra_tools(recipe: &Recipe, present: impl Fn(&str, &str) -> bool) -> Vec<&'static str> {
    let needed: &[(&str, &str)] = match recipe {
        Recipe::CMake { go: false, .. } => &[],
        Recipe::CMake { go: true, .. } => &[("go", "version"), ("perl", "-v")],
        Recipe::OpenSsl => &[("perl", "-v"), ("make", "--version")],
    };
    needed
        .iter()
        .filter(|(p, f)| !present(p, f))
        .map(|(p, _)| *p)
        .collect()
}

/// Runs a build step with its output in `log`, which the error quotes the end of.
fn run_logged(
    program: &str,
    args: &[String],
    cwd: &Path,
    env: &[(&str, String)],
    log: &Path,
) -> Result<(), String> {
    let file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log)
        .map_err(|e| format!("{}: {e}", log.display()))?;
    let status = Command::new(program)
        .args(args)
        .current_dir(cwd)
        .envs(env.iter().map(|(k, v)| (k, v)))
        .stdout(file.try_clone().map_err(|e| e.to_string())?)
        .stderr(file)
        .status()
        .map_err(|e| format!("failed to run {program}: {e}"))?;
    if status.success() {
        return Ok(());
    }
    let text = fs::read_to_string(log).unwrap_or_default();
    let lines: Vec<&str> = text.lines().collect();
    let tail = lines[lines.len().saturating_sub(20)..].join("\n");
    Err(format!(
        "`{program} {}` failed ({status}); see {}:\n{tail}",
        args.join(" "),
        log.display()
    ))
}

fn copy_dir(from: &Path, to: &Path) -> Result<(), String> {
    fs::create_dir_all(to).map_err(|e| format!("{}: {e}", to.display()))?;
    for entry in fs::read_dir(from).map_err(|e| format!("{}: {e}", from.display()))? {
        let entry = entry.map_err(|e| e.to_string())?;
        let target = to.join(entry.file_name());
        if entry.path().is_dir() {
            copy_dir(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), &target)
                .map_err(|e| format!("{}: {e}", entry.path().display()))?;
        }
    }
    Ok(())
}

fn jobs() -> String {
    std::thread::available_parallelism()
        .map_or(1, std::num::NonZero::get)
        .to_string()
}

/// The environment of a build that runs Go: offline, with the installed
/// toolchain, and with its module and build caches in `dir`, so that it
/// downloads and installs nothing and writes nothing outside `target/`.
fn go_env(dir: &Path) -> Vec<(&'static str, String)> {
    vec![
        ("GOPROXY", "off".to_owned()),
        ("GOTOOLCHAIN", "local".to_owned()),
        ("GOPATH", dir.join("gopath").display().to_string()),
        ("GOCACHE", dir.join("gocache").display().to_string()),
    ]
}

fn build_with_cmake(
    lib: &Library,
    root: &Path,
    flags: &[&str],
    built_lib: &str,
    go: bool,
    log: &Path,
) -> Result<(), String> {
    let src = lib.source_dir(root);
    let build = root
        .join(OUT_ROOT)
        .join("build")
        .join(format!("{}-{LIB_VARIANT}", lib.name));
    let out = root.join(OUT_ROOT).join(&lib.name).join(LIB_VARIANT);
    let env = if go { go_env(&build) } else { Vec::new() };
    let mut configure = vec![
        "-S".to_owned(),
        src.display().to_string(),
        "-B".to_owned(),
        build.display().to_string(),
        "-G".to_owned(),
        "Ninja".to_owned(),
        "-DCMAKE_BUILD_TYPE=Release".to_owned(),
    ];
    configure.extend(flags.iter().map(|f| (*f).to_owned()));
    run_logged("cmake", &configure, root, &env, log)?;
    let ninja = [
        "-C".to_owned(),
        build.display().to_string(),
        "crypto".to_owned(),
    ];
    run_logged("ninja", &ninja, root, &env, log)?;
    fs::create_dir_all(out.join("lib")).map_err(|e| e.to_string())?;
    fs::copy(build.join(built_lib), out.join("lib/libcrypto.a"))
        .map_err(|e| format!("{}: {e}", build.join(built_lib).display()))?;
    copy_dir(&src.join("include"), &out.join("include"))
}

fn build_with_openssl(lib: &Library, root: &Path, log: &Path) -> Result<(), String> {
    let build = root
        .join(OUT_ROOT)
        .join("build")
        .join(format!("{}-{LIB_VARIANT}", lib.name));
    let out = root.join(OUT_ROOT).join(&lib.name).join(LIB_VARIANT);
    // Out-of-tree, so that the extracted source stays as pinned.
    fs::create_dir_all(&build).map_err(|e| e.to_string())?;
    let mut configure: Vec<String> = OPENSSL_FLAGS.iter().map(|f| (*f).to_owned()).collect();
    configure.push(format!("--prefix={}", out.display()));
    configure.push("--libdir=lib".to_owned());
    let script = lib.source_dir(root).join("Configure");
    run_logged(&script.display().to_string(), &configure, &build, &[], log)?;
    let jobs = ["-j".to_owned(), jobs()];
    let make = [&jobs[..], &["build_libs".to_owned()]].concat();
    run_logged("make", &make, &build, &[], log)?;
    run_logged("make", &["install_dev".to_owned()], &build, &[], log)
}

/// The log of the build of library `name`, beside its build directory.
fn build_log(root: &Path, name: &str) -> PathBuf {
    root.join(OUT_ROOT)
        .join("build")
        .join(format!("{name}-{LIB_VARIANT}.log"))
}

/// Builds one library unless its stamp says it is up to date.
fn build_library(lib: &Library, recipe: &Recipe, root: &Path) -> Result<(), String> {
    let out = root.join(OUT_ROOT).join(&lib.name).join(LIB_VARIANT);
    let stamp_path = out.join(BUILT_STAMP);
    let stamp = fs::read_to_string(&stamp_path).ok();
    let key = build_key(lib, recipe);
    if !needs_build(
        stamp.as_deref(),
        &key,
        out.join("lib/libcrypto.a").is_file(),
    ) {
        let secs = stamp.as_deref().and_then(recorded_seconds).unwrap_or("?");
        println!(
            "build-c-adapters: {} {} up to date (built in {secs} s)",
            lib.name, lib.version
        );
        return Ok(());
    }
    println!("build-c-adapters: building {} {}", lib.name, lib.version);
    let build = root
        .join(OUT_ROOT)
        .join("build")
        .join(format!("{}-{LIB_VARIANT}", lib.name));
    for d in [&build, &out] {
        if d.exists() {
            fs::remove_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
        }
    }
    fs::create_dir_all(&build).map_err(|e| e.to_string())?;
    fs::create_dir_all(&out).map_err(|e| e.to_string())?;
    let log = build_log(root, &lib.name);
    let _ = fs::remove_file(&log);
    let start = Instant::now();
    match recipe {
        Recipe::CMake {
            flags,
            lib: built,
            go,
        } => build_with_cmake(lib, root, flags, built, *go, &log)?,
        Recipe::OpenSsl => build_with_openssl(lib, root, &log)?,
    }
    let secs = format!("{:.1}", start.elapsed().as_secs_f64());
    println!(
        "build-c-adapters: {} {} built in {secs} s",
        lib.name, lib.version
    );
    fs::write(&stamp_path, format!("{key}\nseconds={secs}\n"))
        .map_err(|e| format!("{}: {e}", stamp_path.display()))
}

/// Builds every fetched library; returns the ones built and a note per library skipped.
fn build_libraries(root: &Path) -> Result<(Vec<Library>, Vec<String>), String> {
    let mut built = Vec::new();
    let mut skipped = Vec::new();
    for lib in c_libs::load_manifest(root)? {
        let recipe = recipe(&lib.name)
            .ok_or_else(|| format!("no build recipe for library `{}`", lib.name))?;
        let missing = extra_tools(&recipe, works);
        if !missing.is_empty() {
            skipped.push(format!(
                "{}: {} not installed",
                lib.name,
                missing.join(", ")
            ));
        } else if !c_libs::is_fetched(root, &lib) {
            skipped.push(format!("{}: not fetched", lib.name));
        } else {
            build_library(&lib, &recipe, root)?;
            built.push(lib);
        }
    }
    Ok((built, skipped))
}

/// Runs the probe of each built library and checks the version it prints.
fn run_probes(root: &Path, libs: &[Library]) -> Result<(), String> {
    for lib in libs {
        let probe = root
            .join(OUT_ROOT)
            .join(&lib.name)
            .join(LIB_VARIANT)
            .join("certfuzz-probe");
        let out = Command::new(&probe)
            .output()
            .map_err(|e| format!("{}: {e}", probe.display()))?;
        let text = String::from_utf8_lossy(&out.stdout);
        if !out.status.success() {
            return Err(format!(
                "{}: probe failed ({}): {}",
                lib.name,
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        if let Some(want) = lib.probe_version.as_deref()
            && !text.contains(want)
        {
            return Err(format!(
                "{}: probe reported `{}`, expected it to contain `{want}`",
                lib.name,
                text.trim()
            ));
        }
        println!("build-c-adapters: probe {}: {}", lib.name, text.trim());
    }
    Ok(())
}

pub fn run(root: &Path) -> Result<Outcome, String> {
    let missing = missing_tools(works);
    if !missing.is_empty() {
        let reason = format!("{} not installed", missing.join(", "));
        eprintln!("warning: build-c-adapters skipped: {reason}");
        return Ok(Outcome::Skipped(reason));
    }
    let (libs, mut skipped) = build_libraries(root)?;
    let mut built_variants = Vec::new();
    for variant in VARIANTS {
        if *variant == "asan"
            && !sanitizers_work("cc", &root.join(OUT_ROOT).join("build/sanitizer-check"))
        {
            skipped.push("asan variant: cc cannot link -fsanitize=address,undefined".to_owned());
            continue;
        }
        built_variants.push(*variant);
        run_tool("cmake", &configure_args(root, variant))?;
        let build_dir = root.join(OUT_ROOT).join("build").join(variant);
        run_tool("ninja", &["-C".to_owned(), build_dir.display().to_string()])?;
    }
    run_probes(root, &libs)?;
    println!("build-c-adapters: ok ({})", built_variants.join(", "));
    if skipped.is_empty() {
        return Ok(Outcome::Ran);
    }
    let reason = format!(
        "skipped ({}); `cargo xtask fetch-c-libs` fetches the libraries",
        skipped.join("; ")
    );
    eprintln!("warning: build-c-adapters: {reason}");
    Ok(Outcome::Skipped(reason))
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
    fn a_compiler_without_the_sanitizer_runtimes_is_detected() {
        let _exec = crate::exec_lock();
        let dir = std::env::temp_dir().join(format!("certfuzz-c-san-{}", std::process::id()));
        // `false` stands for a cc that cannot link the sanitizers.
        assert!(!sanitizers_work("false", &dir));
        assert!(sanitizers_work("true", &dir));
        fs::remove_dir_all(&dir).unwrap();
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

    fn lib(sha: &str) -> Library {
        Library {
            name: "x".to_owned(),
            version: "1".to_owned(),
            url: "https://example.org/x".to_owned(),
            sha256: sha.to_owned(),
            license: "Apache-2.0".to_owned(),
            probe_version: None,
        }
    }

    #[test]
    fn a_library_is_rebuilt_only_when_its_hash_recipe_or_output_changes() {
        let r = recipe("openssl").unwrap();
        let key = build_key(&lib("aa"), &r);
        let stamp = format!("{key}\nseconds=1.0\n");
        assert!(!needs_build(Some(&stamp), &key, true));
        assert!(needs_build(Some(&stamp), &key, false), "output gone");
        assert!(needs_build(None, &key, true), "never built");
        assert!(
            needs_build(Some(&stamp), &build_key(&lib("bb"), &r), true),
            "new tarball"
        );
        let other = recipe("boringssl").unwrap();
        assert!(
            needs_build(Some(&stamp), &build_key(&lib("aa"), &other), true),
            "new recipe"
        );
        assert_eq!(recorded_seconds(&stamp), Some("1.0"));
    }

    #[test]
    fn the_fips_module_needs_go_and_perl_and_the_others_do_not() {
        let fips = recipe("aws-lc-fips-3.6").unwrap();
        assert_eq!(extra_tools(&fips, |p, _| p != "go"), ["go"]);
        assert_eq!(extra_tools(&fips, |_, _| false), ["go", "perl"]);
        assert!(extra_tools(&fips, |_, _| true).is_empty());
        for name in ["aws-lc", "aws-lc-5.12", "boringssl"] {
            assert!(extra_tools(&recipe(name).unwrap(), |_, _| false).is_empty());
        }
    }

    #[test]
    fn a_dotted_library_name_keeps_its_whole_log_name() {
        let root = Path::new("/r");
        assert_eq!(
            build_log(root, "aws-lc-5.12"),
            Path::new("/r/target/c/build/aws-lc-5.12-plain.log")
        );
        assert_ne!(build_log(root, "a-1.2"), build_log(root, "a-1.3"));
    }

    #[test]
    fn every_pinned_library_has_a_recipe() {
        for l in c_libs::load_manifest(&crate::repo_root()).unwrap() {
            assert!(recipe(&l.name).is_some(), "{}", l.name);
        }
    }

    #[test]
    fn libraries_that_were_not_fetched_are_skipped_with_a_note() {
        let root = std::env::temp_dir().join(format!("certfuzz-c-skip-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("adapters/c")).unwrap();
        fs::copy(
            crate::repo_root().join("adapters/c/fetch.toml"),
            root.join("adapters/c/fetch.toml"),
        )
        .unwrap();
        let (built, skipped) = build_libraries(&root).unwrap();
        assert!(built.is_empty());
        assert_eq!(skipped.len(), 5);
        assert!(
            skipped.iter().all(|s| s.ends_with("not fetched")),
            "{skipped:?}"
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_probe_must_succeed_and_report_the_pinned_version() {
        use std::os::unix::fs::PermissionsExt;
        let _exec = crate::exec_lock();
        let root = std::env::temp_dir().join(format!("certfuzz-c-probe-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let dir = root.join(OUT_ROOT).join("x").join(LIB_VARIANT);
        fs::create_dir_all(&dir).unwrap();
        let probe = |script: &str| {
            let path = dir.join("certfuzz-probe");
            let _ = fs::remove_file(&path);
            fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        };
        let mut l = lib("aa");
        l.probe_version = Some("1.2.3".to_owned());

        probe("echo 'v1.2.3 ok'");
        run_probes(&root, std::slice::from_ref(&l)).unwrap();
        probe("echo 'v1.2.4 ok'");
        let err = run_probes(&root, std::slice::from_ref(&l)).unwrap_err();
        assert!(err.contains("expected it to contain `1.2.3`"), "{err}");
        probe("echo 'v1.2.3'; echo broken >&2; exit 1");
        let err = run_probes(&root, std::slice::from_ref(&l)).unwrap_err();
        assert!(
            err.contains("probe failed") && err.contains("broken"),
            "{err}"
        );
        l.probe_version = None;
        probe("echo 'anything'");
        run_probes(&root, std::slice::from_ref(&l)).unwrap();
        fs::remove_dir_all(&root).unwrap();
    }
}
