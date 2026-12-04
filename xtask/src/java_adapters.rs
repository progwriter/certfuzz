// SPDX-License-Identifier: Apache-2.0
//! `build-java-adapters`: compiles the JVM worker of `adapters/java/worker`
//! with `javac` into `target/java/worker`, then each adapter into
//! `target/java/<adapter>/classes` and writes `target/java/<adapter>/worker.args`,
//! the `java @argfile` that starts it with the fixed JVM flags: the dummy of
//! `adapters/java/dummy`, and the BouncyCastle targets `bc-fips` and `bcprov`
//! (the shared `adapters/java/bc` and the flavour's `Main`), each against its
//! flavour's jars of `target/java/libs/<flavour>/` only, so that no class path
//! holds both flavours. A flavour whose jars are not fetched or do not match
//! their sha256 is skipped with a note and its old build removed. Each built
//! flavour's `Main --probe` runs through its argfile and must name exactly the
//! pinned jars, with the versions of their manifests, and pass its self-test.
//!
//! The flags make a run deterministic and its failures readable: one GC
//! thread, an out-of-memory error that ends the JVM at once with its message
//! on stderr, the JVM's own log warnings on stderr and no hsperfdata file
//! (both would otherwise reach stdout, which carries the frames), crash reports under `target/java/crash` instead of the current
//! directory, and the time zone and locale that exception texts depend on.
//! What varies per run (`-Xmx`, `-XX:-CreateCoredumpOnCrash`) goes on the
//! command line before the argfile.
//!
//! Everything is rebuilt every time (a few seconds). Without `java` or
//! `javac`, or with one older than 21, the step is skipped with the reason,
//! so `ci --full` passes without a JDK.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::{Outcome, java_libs};

const SOURCE_DIR: &str = "adapters/java";
const OUT_ROOT: &str = "target/java";
/// The oldest JDK the sources are written for, and the `--release` they are
/// compiled with.
const MIN_JAVA: u32 = 21;
const JAVAC_FLAGS: &[&str] = &[
    "--release",
    "21",
    "-Xlint:all",
    "-Werror",
    "-encoding",
    "UTF-8",
];

/// The flags of every JVM worker, before the main class. `{crash}` is the
/// directory of the crash reports.
const JVM_FLAGS: &[&str] = &[
    "-XX:+UseSerialGC",
    "-XX:+ExitOnOutOfMemoryError",
    "-XX:+DisplayVMOutputToStderr",
    // Unified logging writes its warnings to stdout unless told otherwise
    // (seen: an hsperfdata file of a reused pid "locked by another process"),
    // and the hsperfdata file is what collides.
    "-Xlog:disable",
    "-Xlog:all=warning:stderr",
    "-XX:-UsePerfData",
    "-XX:ErrorFile={crash}/hs_err_pid%p.log",
    "-Xss4m",
    "-Duser.timezone=UTC",
    "-Duser.language=en",
    "-Duser.country=US",
];

/// An adapter compiled against the worker: the directories of its sources
/// under `SOURCE_DIR`, its main class, the flavour of `fetch.toml` whose jars
/// it is compiled and run with, and its own JVM flags.
struct Adapter {
    name: &'static str,
    main: &'static str,
    sources: &'static [&'static str],
    flavour: Option<&'static str>,
    flags: &'static [&'static str],
}

const ADAPTERS: &[Adapter] = &[
    Adapter {
        name: "dummy",
        main: "certfuzz.dummy.Main",
        sources: &["dummy"],
        flavour: None,
        flags: &[],
    },
    Adapter {
        name: "bc-fips",
        main: "certfuzz.bc.fips.Main",
        sources: &["bc", "bc-fips"],
        flavour: Some("bc-fips"),
        // The default mode, whatever a security property file says; the
        // worker checks it at start.
        flags: &["-Dorg.bouncycastle.fips.approved_only=false"],
    },
    Adapter {
        name: "bcprov",
        main: "certfuzz.bc.prov.Main",
        sources: &["bc", "bcprov"],
        flavour: Some("bcprov"),
        flags: &[],
    },
];

/// The major version in the output of `javac -version` (`javac 21.0.13`) or
/// `java -version` (`openjdk version "21.0.13" ...`, `java version "1.8.0_402"`).
fn major_version(output: &str) -> Option<u32> {
    let line = output.lines().find(|l| !l.starts_with("Picked up"))?;
    let version = match line.split_once('"') {
        Some((_, rest)) => rest.split('"').next()?,
        None => line.strip_prefix("javac ")?.split_whitespace().next()?,
    };
    let mut parts = version.split(['.', '_', '-', '+']);
    let first: u32 = parts.next()?.parse().ok()?;
    if first == 1 {
        parts.next()?.parse().ok()
    } else {
        Some(first)
    }
}

/// What `program -version` prints, stdout and stderr together, or why it
/// could not run.
fn version_output(program: &str) -> Result<String, String> {
    let out = Command::new(program)
        .arg("-version")
        .env_remove("JAVA_TOOL_OPTIONS")
        .env_remove("JDK_JAVA_OPTIONS")
        .env_remove("_JAVA_OPTIONS")
        .output()
        .map_err(|e| format!("{program} not installed ({e})"))?;
    if !out.status.success() {
        return Err(format!("`{program} -version` failed ({})", out.status));
    }
    Ok(format!(
        "{}{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    ))
}

/// Why the JDK cannot build the adapters, or `None` if it can; `probe` gives
/// what `<program> -version` prints.
fn unusable_jdk(probe: impl Fn(&str) -> Result<String, String>) -> Option<String> {
    for program in ["java", "javac"] {
        match probe(program).map(|o| major_version(&o)) {
            Err(reason) => return Some(reason),
            Ok(None) => return Some(format!("cannot read the version of {program}")),
            Ok(Some(v)) if v < MIN_JAVA => {
                return Some(format!("{program} {v} is older than {MIN_JAVA}"));
            }
            Ok(Some(_)) => {}
        }
    }
    None
}

/// The `.java` files under `dir`, sorted, so that the command does not depend
/// on the order of the directory.
fn java_sources(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(d) = pending.pop() {
        for entry in fs::read_dir(&d).map_err(|e| format!("{}: {e}", d.display()))? {
            let path = entry.map_err(|e| e.to_string())?.path();
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().is_some_and(|x| x == "java") {
                out.push(path);
            }
        }
    }
    out.sort();
    if out.is_empty() {
        return Err(format!("{}: no .java files", dir.display()));
    }
    Ok(out)
}

/// Compiles `sources` into `out` (emptied first) against `classpath`.
fn javac(sources: &[PathBuf], classpath: &[PathBuf], out: &Path) -> Result<(), String> {
    if out.exists() {
        fs::remove_dir_all(out).map_err(|e| format!("{}: {e}", out.display()))?;
    }
    fs::create_dir_all(out).map_err(|e| format!("{}: {e}", out.display()))?;
    let mut cmd = Command::new("javac");
    cmd.args(JAVAC_FLAGS)
        .arg("-d")
        .arg(out)
        .env_remove("JAVA_TOOL_OPTIONS")
        .env_remove("JDK_JAVA_OPTIONS")
        .env_remove("_JAVA_OPTIONS")
        .env_remove("CLASSPATH");
    if !classpath.is_empty() {
        cmd.arg("-cp").arg(join_classpath(classpath));
    }
    let status = cmd
        .args(sources)
        .status()
        .map_err(|e| format!("failed to run javac: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("javac failed ({status}) for {}", out.display()))
    }
}

fn join_classpath(classpath: &[PathBuf]) -> String {
    classpath
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(":")
}

/// One argument of a `java @argfile`, quoted: inside double quotes the
/// launcher reads `\` as an escape, so `\` and `"` are escaped.
fn quote(arg: &str) -> String {
    let mut s = String::from("\"");
    for c in arg.chars() {
        if c == '\\' || c == '"' {
            s.push('\\');
        }
        s.push(c);
    }
    s.push('"');
    s
}

/// The argfile of a worker: the class path, the fixed flags, the adapter's
/// own flags and the main class, one quoted argument per line.
fn args_file(classpath: &[PathBuf], crash: &Path, flags: &[&str], main: &str) -> String {
    let crash = crash.display().to_string();
    let mut args = vec!["-cp".to_owned(), join_classpath(classpath)];
    args.extend(JVM_FLAGS.iter().map(|f| f.replace("{crash}", &crash)));
    args.extend(flags.iter().map(|f| (*f).to_owned()));
    args.push(main.to_owned());
    args.iter().map(|a| quote(a) + "\n").collect()
}

pub fn run(root: &Path) -> Result<Outcome, String> {
    if let Some(reason) = unusable_jdk(version_output) {
        eprintln!("warning: build-java-adapters skipped: {reason}");
        return Ok(Outcome::Skipped(reason));
    }
    let out = root.join(OUT_ROOT);
    let worker = out.join("worker");
    javac(
        &java_sources(&root.join(SOURCE_DIR).join("worker"))?,
        &[],
        &worker,
    )?;
    let crash = out.join("crash");
    fs::create_dir_all(&crash).map_err(|e| format!("{}: {e}", crash.display()))?;
    for adapter in ADAPTERS {
        let dir = out.join(adapter.name);
        let jars = match adapter.flavour {
            None => Vec::new(),
            Some(flavour) => match java_libs::flavour_jars(root, flavour)? {
                Ok(jars) => jars,
                Err(why) => {
                    if dir.exists() {
                        fs::remove_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
                    }
                    eprintln!(
                        "warning: build-java-adapters: {} skipped: {why}",
                        adapter.name
                    );
                    continue;
                }
            },
        };
        let classes = dir.join("classes");
        let mut sources = Vec::new();
        for sub in adapter.sources {
            sources.extend(java_sources(&root.join(SOURCE_DIR).join(sub))?);
        }
        sources.sort();
        let mut classpath = vec![worker.clone()];
        classpath.extend(jars.iter().map(|j| j.path.clone()));
        javac(&sources, &classpath, &classes)?;
        classpath.insert(1, classes);
        let args = dir.join("worker.args");
        fs::write(
            &args,
            args_file(&classpath, &crash, adapter.flags, adapter.main),
        )
        .map_err(|e| format!("{}: {e}", args.display()))?;
        if !jars.is_empty() {
            let probe = probe(&args)?;
            check_probe(&probe, &jars).map_err(|e| format!("{}: {e}\n{probe}", adapter.name))?;
            let provider = probe.lines().next().unwrap_or_default();
            println!(
                "build-java-adapters: probe {}: {provider}, self-test ok",
                adapter.name
            );
        }
        println!("build-java-adapters: {} ({})", adapter.name, args.display());
    }
    Ok(Outcome::Ran)
}

/// What `java @args --probe` prints.
fn probe(args: &Path) -> Result<String, String> {
    let out = Command::new("java")
        .arg(format!("@{}", args.display()))
        .arg("--probe")
        .env_remove("JAVA_TOOL_OPTIONS")
        .env_remove("JDK_JAVA_OPTIONS")
        .env_remove("_JAVA_OPTIONS")
        .env_remove("CLASSPATH")
        .output()
        .map_err(|e| format!("failed to run java: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "the probe of {} failed ({}): {}",
            args.display(),
            out.status,
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    String::from_utf8(out.stdout).map_err(|_| "the probe printed non-UTF-8".to_owned())
}

/// The probe must list exactly the flavour's pinned jars (`jar <file>
/// <version>`, the version of the jar's manifest) and end its self-test.
fn check_probe(probe: &str, jars: &[java_libs::Verified]) -> Result<(), String> {
    let mut listed: Vec<&str> = probe
        .lines()
        .filter_map(|l| l.strip_prefix("jar "))
        .collect();
    listed.sort_unstable();
    let mut pinned: Vec<String> = jars
        .iter()
        .map(|j| format!("{} {}", j.file, j.version))
        .collect();
    pinned.sort();
    if listed != pinned {
        return Err(format!(
            "the class path holds {listed:?}, but fetch.toml pins {pinned:?}"
        ));
    }
    if !probe.lines().any(|l| l == "self-test ok") {
        return Err("the probe did not pass its self-test".to_owned());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_major_version_is_read_from_both_tools() {
        assert_eq!(major_version("javac 21.0.13.1\n"), Some(21));
        assert_eq!(major_version("javac 17\n"), Some(17));
        assert_eq!(
            major_version(
                "openjdk version \"21.0.13.1\" 2026-11-17 LTS\nOpenJDK Runtime Environment\n"
            ),
            Some(21)
        );
        assert_eq!(
            major_version("java version \"1.8.0_402\"\nJava(TM) SE Runtime\n"),
            Some(8)
        );
        assert_eq!(
            major_version("Picked up JAVA_TOOL_OPTIONS: -Xmx1m\nopenjdk version \"22-ea\"\n"),
            Some(22)
        );
        assert_eq!(major_version("javac\n"), None);
        assert_eq!(major_version("something else\n"), None);
        assert_eq!(major_version(""), None);
    }

    #[test]
    fn a_missing_or_old_jdk_is_a_skip_with_its_reason() {
        let probe = |java: &'static str, javac: &'static str| {
            move |program: &str| -> Result<String, String> {
                let out = if program == "java" { java } else { javac };
                if out.is_empty() {
                    Err(format!("{program} not installed"))
                } else {
                    Ok(out.to_owned())
                }
            }
        };
        let java21 = "openjdk version \"21.0.1\"\n";
        assert_eq!(unusable_jdk(probe(java21, "javac 21.0.1\n")), None);
        assert_eq!(
            unusable_jdk(probe("", "javac 21.0.1\n")).as_deref(),
            Some("java not installed")
        );
        assert_eq!(
            unusable_jdk(probe(java21, "")).as_deref(),
            Some("javac not installed")
        );
        assert_eq!(
            unusable_jdk(probe(java21, "javac 17.0.2\n")).as_deref(),
            Some("javac 17 is older than 21")
        );
        assert_eq!(
            unusable_jdk(probe("java version \"1.8.0_1\"\n", "javac 21\n")).as_deref(),
            Some("java 8 is older than 21")
        );
        assert_eq!(
            unusable_jdk(probe(java21, "garbage\n")).as_deref(),
            Some("cannot read the version of javac")
        );
    }

    #[test]
    fn the_argfile_quotes_every_argument_and_ends_with_the_main_class() {
        let text = args_file(
            &[PathBuf::from("/a b/w"), PathBuf::from("/c\"d\\e")],
            Path::new("/t/crash"),
            &["-Dflavour=1"],
            "x.Main",
        );
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "\"-cp\"");
        assert_eq!(lines[1], "\"/a b/w:/c\\\"d\\\\e\"");
        assert!(lines.contains(&"\"-XX:ErrorFile=/t/crash/hs_err_pid%p.log\""));
        for flag in [
            "-XX:+UseSerialGC",
            "-XX:+ExitOnOutOfMemoryError",
            "-XX:+DisplayVMOutputToStderr",
            "-Xlog:all=warning:stderr",
            "-XX:-UsePerfData",
            "-Duser.timezone=UTC",
        ] {
            assert!(lines.contains(&quote(flag).as_str()), "{flag}");
        }
        assert_eq!(lines[lines.len() - 2], "\"-Dflavour=1\"");
        assert_eq!(lines.last(), Some(&"\"x.Main\""));
        assert!(!text.contains("{crash}"));
    }

    /// The argfile as `java` reads it, and `-Werror` failing the build: both
    /// need a JDK, and the test passes with a note without one.
    #[test]
    fn javac_fails_on_a_lint_warning_and_java_reads_the_argfile() {
        let _exec = crate::exec_lock();
        if let Some(reason) = unusable_jdk(version_output) {
            eprintln!("skipped: {reason}");
            return;
        }
        let dir = std::env::temp_dir().join(format!("certfuzz-java-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let src = dir.join("src dir/p");
        fs::create_dir_all(&src).unwrap();
        // A raw type: a warning of -Xlint:rawtypes.
        fs::write(
            src.join("Main.java"),
            "package p;\npublic class Main {\n    public static void main(String[] a) {\n        \
             java.util.List l = new java.util.ArrayList<String>();\n        \
             System.out.println(l.size() + \" \" + System.getProperty(\"user.timezone\") + \" \" + a.length);\n    }\n}\n",
        )
        .unwrap();
        let classes = dir.join("out classes");
        let err = javac(&java_sources(&dir).unwrap(), &[], &classes).unwrap_err();
        assert!(err.contains("javac failed"), "{err}");

        fs::write(
            src.join("Main.java"),
            "package p;\npublic class Main {\n    public static void main(String[] a) {\n        \
             System.out.println(System.getProperty(\"user.timezone\") + \" \" + String.join(\",\", a));\n    }\n}\n",
        )
        .unwrap();
        javac(&java_sources(&dir).unwrap(), &[], &classes).unwrap();
        let args = dir.join("worker.args");
        fs::write(
            &args,
            args_file(std::slice::from_ref(&classes), &dir, &[], "p.Main"),
        )
        .unwrap();
        let out = Command::new("java")
            .arg(format!("@{}", args.display()))
            .arg("--no-core-dumps")
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "UTC --no-core-dumps\n"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    fn pinned(file: &str, version: &str) -> java_libs::Verified {
        java_libs::Verified {
            path: PathBuf::from(file),
            file: file.to_owned(),
            version: version.to_owned(),
        }
    }

    #[test]
    fn the_probe_must_list_exactly_the_pinned_jars_and_pass_its_self_test() {
        let jars = [pinned("a-1.jar", "1"), pinned("b-2.jar", "2")];
        let good = "provider P 1\njar b-2.jar 2\njar a-1.jar 1\nmode m\nself-test ok\n";
        assert_eq!(check_probe(good, &jars), Ok(()));
        for (bad, why) in [
            ("jar a-1.jar 1\nself-test ok\n", "holds"),
            (
                "jar a-1.jar 1\njar b-2.jar 2\njar c-3.jar 3\nself-test ok\n",
                "holds",
            ),
            ("jar a-1.jar 1\njar b-2.jar 2.1\nself-test ok\n", "holds"),
            ("jar a-1.jar 1\njar b-2.jar 2\n", "self-test"),
            (
                "jar a-1.jar 1\njar b-2.jar 2\nself-test failed\n",
                "self-test",
            ),
        ] {
            let err = check_probe(bad, &jars).unwrap_err();
            assert!(err.contains(why), "{bad:?}: {err}");
        }
    }

    #[test]
    fn each_flavour_is_built_from_the_shared_sources_and_its_own_jars() {
        let flavours: Vec<_> = ADAPTERS.iter().filter(|a| a.flavour.is_some()).collect();
        let names: Vec<&str> = flavours.iter().map(|a| a.name).collect();
        assert_eq!(names, ["bc-fips", "bcprov"]);
        for a in flavours {
            assert_eq!(a.flavour, Some(a.name));
            assert_eq!(a.sources, ["bc", a.name]);
            for dir in a.sources {
                assert!(java_sources(&crate::repo_root().join(SOURCE_DIR).join(dir)).is_ok());
            }
        }
    }

    #[test]
    fn the_sources_are_found_in_sorted_order() {
        let root = crate::repo_root().join(SOURCE_DIR).join("worker");
        let sources = java_sources(&root).unwrap();
        assert!(sources.windows(2).all(|w| w[0] < w[1]));
        assert!(
            sources
                .iter()
                .any(|p| p.ends_with("certfuzz/worker/Worker.java"))
        );
        assert!(java_sources(&crate::repo_root().join("xtask")).is_err());
    }
}
