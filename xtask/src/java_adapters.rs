// SPDX-License-Identifier: Apache-2.0
//! `build-java-adapters`: compiles the JVM worker of `adapters/java/worker`
//! and the dummy adapter of `adapters/java/dummy` with `javac` into
//! `target/java/worker` and `target/java/dummy/classes`, and writes
//! `target/java/dummy/worker.args`, the `java @argfile` that starts the
//! dummy with the fixed JVM flags.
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
//! so `ci` passes without a JDK.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::Outcome;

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

/// An adapter compiled against the worker: its sources under `SOURCE_DIR`,
/// its main class.
struct Adapter {
    name: &'static str,
    main: &'static str,
}

const ADAPTERS: &[Adapter] = &[Adapter {
    name: "dummy",
    main: "certfuzz.dummy.Main",
}];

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

/// The argfile of a worker: the class path, the fixed flags and the main
/// class, one quoted argument per line.
fn args_file(classpath: &[PathBuf], crash: &Path, main: &str) -> String {
    let crash = crash.display().to_string();
    let mut args = vec!["-cp".to_owned(), join_classpath(classpath)];
    args.extend(JVM_FLAGS.iter().map(|f| f.replace("{crash}", &crash)));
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
        let classes = dir.join("classes");
        let sources = java_sources(&root.join(SOURCE_DIR).join(adapter.name))?;
        javac(&sources, std::slice::from_ref(&worker), &classes)?;
        let args = dir.join("worker.args");
        fs::write(
            &args,
            args_file(&[worker.clone(), classes], &crash, adapter.main),
        )
        .map_err(|e| format!("{}: {e}", args.display()))?;
        println!("build-java-adapters: {} ({})", adapter.name, args.display());
    }
    Ok(Outcome::Ran)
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
            args_file(std::slice::from_ref(&classes), &dir, "p.Main"),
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
