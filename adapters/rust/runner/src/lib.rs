// SPDX-License-Identifier: Apache-2.0
//! `certfuzz-run`: runs the parse and verify differential, and the path
//! differential of chain profiles and BetterTLS cases (`path`), over the
//! Rust stack adapters, the C workers and the JVM workers.
//!
//! Owns the list of registered adapters ([`targets`]), the wrappers that
//! make `certfuzz::driver::InProcess` and `certfuzz::driver::Subprocess`
//! implement `certfuzz::diff::Driver`, the command line and the text report
//! of the parse and verify differential. Wiring this into `certfuzz::cli::run`
//! waits for that function to exist.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::rc::Rc;
use std::time::{Duration, Instant};

use certfuzz::diff::{Differential, Driver, Group, GroupKey, Kind, Matrix, Report, Requirement};
use certfuzz::driver::InProcess;
use certfuzz::driver::{MemoryLimit, Subprocess, SubprocessLimits};
use certfuzz::engine::{Budget, Tail, TestCase};
use certfuzz::pki::{KeyKind, KeyPool, Profile, profile_from_config, profile_from_options};
use certfuzz_adapter::{Adapter, Handshake, Op, Outcome, RejectClass, Request, Verdict};
use certfuzz_adapter_webpki::WebpkiAdapter;
use certfuzz_adapter_x509_cert::X509CertAdapter;
use certfuzz_adapter_x509_parser::X509ParserAdapter;

mod cli;
mod corpus;
mod json;
mod path;
mod shrink;
mod triage;

pub use cli::{Format, Invocation, Subcommand, USAGE, hint_for, parse_command};
pub use corpus::{
    Bounds as CorpusBounds, CORPUS_PROFILE, CorpusCounts, CorpusDir, CorpusRun, MAX_ENTRIES,
    MAX_FILE_BYTES, MAX_TOTAL_BYTES, Skip as CorpusSkip, digest as corpus_digest, export_corpus,
    read_corpus_dir, read_corpus_dir_within, render_corpus, run_corpus, wants_corpus,
};
pub use json::{Body, Document, FORMAT as JSON_FORMAT, WriteError, render_json};
pub use path::{
    BETTERTLS_PROFILE, BR_CHAIN_PROFILE, CHAIN_PROFILE, LIMBO_PROFILE, LimboCounts, PathRun,
    PathSource, explanation_text, export_path, is_path_profile, path_source, render_limbo,
    render_path, render_path_stats, replay_limbo_case, replay_path_case, run_path, run_path_live,
    run_path_with_matrix,
};
pub use shrink::{
    Answer, Live, PathLive, Shrunk, ShrunkCause, keep_written, shrink_new, shrink_new_path,
    stage_shrunk, write_shrunk, write_staged,
};
pub use triage::{Triage, read_causes, render_triage, triage, write_causes};

/// A factory of one adapter, which the driver calls again to rebuild it after
/// a crash.
pub type Factory = Box<dyn FnMut() -> Box<dyn Adapter>>;

/// The factories of the adapters built into this binary.
#[must_use]
pub fn factories() -> Vec<Factory> {
    vec![
        Box::new(|| Box::new(WebpkiAdapter)),
        Box::new(|| Box::new(X509ParserAdapter)),
        Box::new(|| Box::new(X509CertAdapter)),
    ]
}

/// The adapters built into this binary.
#[must_use]
pub fn targets() -> Vec<Box<dyn Adapter>> {
    factories().into_iter().map(|mut f| f()).collect()
}

/// The panics that a replay did not reproduce (see
/// [`InProcess::unreproduced`]), by target: how many batches and the first
/// panic. The outcomes of those batches say the targets returned, so this
/// is the only trace of them.
pub type Unreproduced = Rc<RefCell<BTreeMap<String, (u64, String)>>>;

/// An in-process driver seen as a `diff::Driver`.
pub struct InProcessDriver {
    driver: InProcess<Factory>,
    unreproduced: Unreproduced,
}

impl Driver for InProcessDriver {
    fn handshake(&self) -> &Handshake {
        self.driver.handshake()
    }

    fn run_gated(
        &mut self,
        batch: &[Request<'_>],
        requirements: &[Option<Requirement>],
    ) -> Vec<Outcome> {
        let outcomes = self.driver.run_gated(batch, requirements);
        if let Some(detail) = self.driver.unreproduced() {
            let name = self.driver.handshake().name.clone();
            let mut notes = self.unreproduced.borrow_mut();
            let entry = notes.entry(name).or_insert_with(|| (0, detail.to_owned()));
            entry.0 += 1;
        }
        outcomes
    }
}

/// A worker process seen as a `diff::Driver`. The crashes of the worker that a
/// replay did not reproduce are noted in `unreproduced`, under the name of
/// the worker, like those of [`InProcessDriver`].
pub struct SubprocessDriver {
    driver: Subprocess,
    unreproduced: Unreproduced,
}

impl SubprocessDriver {
    /// Wraps a started worker.
    #[must_use]
    pub fn new(driver: Subprocess, unreproduced: &Unreproduced) -> Self {
        SubprocessDriver {
            driver,
            unreproduced: Rc::clone(unreproduced),
        }
    }
}

impl Driver for SubprocessDriver {
    fn handshake(&self) -> &Handshake {
        self.driver.handshake()
    }

    fn run_gated(
        &mut self,
        batch: &[Request<'_>],
        requirements: &[Option<Requirement>],
    ) -> Vec<Outcome> {
        let outcomes = self.driver.run_gated(batch, requirements);
        if let Some(detail) = self.driver.unreproduced() {
            let name = self.driver.handshake().name.clone();
            let mut notes = self.unreproduced.borrow_mut();
            let entry = notes.entry(name).or_insert_with(|| (0, detail.to_owned()));
            entry.0 += 1;
        }
        outcomes
    }
}

/// Whether x509-cert can read the conforming forms of `der`. It cannot
/// read a UniversalString value (a finding of M16: RFC 5280 4.1.2.4 lets
/// an issuer keep the type) or a time before 1970 (finding C1, a limit
/// the der crate documents), so a case with either splits x509-cert from
/// the other targets whatever else it holds;
/// `conforming_forms_x509_cert_cannot_read_are_rejected` in x509-cert's
/// tests pins both. Tests that expect no split skip such cases for
/// x509-cert alone. A tree the reader of `certfuzz::asn1` cannot read
/// counts as readable.
#[must_use]
pub fn x509_cert_reads(der: &[u8]) -> bool {
    use certfuzz::asn1::{Class, Limits, parse};

    let Ok(parsed) = parse(der, Limits::default()) else {
        return true;
    };
    !parsed.nodes().iter().any(|n| {
        n.tag.class == Class::Universal
            && !n.tag.constructed
            && match n.tag.number {
                28 => true,
                23 => parsed
                    .bytes(&n.contents)
                    .get(..2)
                    .is_some_and(|yy| (&b"50"[..]..=&b"69"[..]).contains(&yy)),
                _ => false,
            }
    })
}

/// The differential over the adapters of [`factories`].
///
/// # Errors
///
/// The description of the contract violation of the first adapter whose
/// handshake is refused.
pub fn differential() -> Result<Differential<InProcessDriver>, String> {
    differential_noting(&Unreproduced::default())
}

/// Like [`differential`], and the drivers note in `unreproduced` the panics
/// that their replays did not reproduce.
///
/// # Errors
///
/// As [`differential`].
pub fn differential_noting(
    unreproduced: &Unreproduced,
) -> Result<Differential<InProcessDriver>, String> {
    rust_drivers(unreproduced).map(Differential::new)
}

fn rust_drivers(unreproduced: &Unreproduced) -> Result<Vec<InProcessDriver>, String> {
    factories()
        .into_iter()
        .map(|f| {
            InProcess::new(f)
                .map(|driver| InProcessDriver {
                    driver,
                    unreproduced: Rc::clone(unreproduced),
                })
                .map_err(|violation| format!("handshake refused: {violation}"))
        })
        .collect()
}

/// The C libraries, in the order of the report, with the directory name
/// their worker is built into (`<dir>/<lib>/plain/certfuzz-worker`).
pub const C_LIBS: [&str; 5] = [
    "aws-lc",
    "aws-lc-5.12",
    "aws-lc-fips-3.6",
    "openssl",
    "boringssl",
];

/// The BouncyCastle flavours, in the order of the report, with the directory
/// name their JVM worker is built into (`<dir>/<lib>/worker.args`).
pub const JAVA_LIBS: [&str; 2] = ["bc-fips", "bcprov"];

/// The suffix of a flavour's verify-only sibling (design 0009 D8): the same
/// JVM worker started with [`RECEIVED_TBS_ARG`], which verifies over the TBS
/// octets as received instead of BC's DER re-encoding of them.
pub const RECEIVED_TBS: &str = "+received-tbs";

/// The worker argument that starts the [`RECEIVED_TBS`] sibling.
pub const RECEIVED_TBS_ARG: &str = "--verify=received-tbs";

/// The JVM targets, in the order of the report: each flavour of
/// [`JAVA_LIBS`] and then its [`RECEIVED_TBS`] sibling, with the flavour.
#[must_use]
pub fn java_targets() -> Vec<(String, &'static str)> {
    JAVA_LIBS
        .iter()
        .flat_map(|&lib| [(lib.to_owned(), lib), (format!("{lib}{RECEIVED_TBS}"), lib)])
        .collect()
}

/// The variables that add options to every JVM or change its class path,
/// which the runner removes from the environment of a JVM worker. The
/// argfile of bc-fips sets `-Dorg.bouncycastle.fips.approved_only=false`
/// after the options of these variables, so the same property given in
/// them does not switch bc-fips to approved-only mode, but a
/// `-Djava.security.properties=<file>` whose file sets it does (and the
/// worker's start check then refuses to start).
pub const JVM_ENVIRONMENT: [&str; 4] = [
    "JAVA_TOOL_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "_JAVA_OPTIONS",
    "CLASSPATH",
];

/// The targets a run uses, as [`plan`] resolves them from the options.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    /// Whether the Rust adapters take part.
    pub rust: bool,
    /// The C libraries whose worker exists, with the path of the worker.
    pub c: Vec<(String, PathBuf)>,
    /// The JVM targets ([`java_targets`]) whose worker exists, with the path
    /// of its flavour's argfile.
    pub java: Vec<(String, PathBuf)>,
    /// The registered workers that the run selects, in the order of
    /// registration.
    pub workers: Vec<ExternalWorker>,
    /// One message per C library or flavour that was asked for as part of a
    /// group and whose worker is not built.
    pub skipped: Vec<String>,
}

/// The directory of the C workers when `--c-workers` is not given: the
/// `target/c` of the repository this binary was built in.
fn default_workers_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../target/c")
}

/// The directory of the JVM workers when `--java-workers` is not given.
fn default_java_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../target/java")
}

/// The registered workers that `options.targets` selects: by name, by
/// `workers` or by `all`. A name given twice selects the worker once.
#[must_use]
pub fn selected_workers(options: &Options) -> Vec<ExternalWorker> {
    let wants = |name: &str| options.targets.iter().any(|t| t == name);
    options
        .workers
        .iter()
        .filter(|w| wants(&w.name) || wants(WORKERS_GROUP) || wants("all"))
        .cloned()
        .collect()
}

/// Resolves `options.targets` to the targets of this run.
///
/// # Errors
///
/// A message when a C library or a flavour that `--targets` names on its
/// own has no worker: a group (`c`, `java`, `all`) skips it instead.
pub fn plan(options: &Options) -> Result<Plan, String> {
    let wants = |name: &str| options.targets.iter().any(|t| t == name);
    let dir = options
        .c_workers
        .clone()
        .unwrap_or_else(default_workers_dir);
    let mut plan = Plan {
        rust: wants("rust") || wants("all"),
        c: Vec::new(),
        java: Vec::new(),
        workers: selected_workers(options),
        skipped: Vec::new(),
    };
    for lib in C_LIBS {
        let named = wants(lib);
        if !(named || wants("c") || wants("all")) {
            continue;
        }
        let path = dir.join(lib).join("plain/certfuzz-worker");
        if path.exists() {
            plan.c.push((lib.to_owned(), path));
        } else {
            let message = format!(
                "{lib}: the worker {} is not built (cargo xtask fetch-c-libs, then cargo xtask build-c-adapters, or give --c-workers)",
                path.display()
            );
            if named {
                return Err(message);
            }
            plan.skipped.push(message);
        }
    }
    let java_dir = options
        .java_workers
        .clone()
        .unwrap_or_else(default_java_dir);
    for (target, lib) in java_targets() {
        let named = wants(&target);
        if !(named || wants("java") || wants("all")) {
            continue;
        }
        let path = java_dir.join(lib).join("worker.args");
        if path.exists() {
            plan.java.push((target, path));
        } else {
            let message = format!(
                "{target}: the JVM worker {} is not built (cargo xtask fetch-java-libs, then cargo xtask build-java-adapters, or give --java-workers)",
                path.display()
            );
            if named {
                return Err(message);
            }
            plan.skipped.push(message);
        }
    }
    Ok(plan)
}

/// What a driver did over a run, by target: the batches it was given, the
/// requests in them and the time it took to answer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DriverStats {
    /// How many `run_gated` calls.
    pub batches: u64,
    /// How many requests in them.
    pub requests: u64,
    /// The time spent in them.
    pub time: Duration,
    /// For a JVM worker, how many of its rejects came from an unchecked
    /// exception: the BouncyCastle adapter gives class Other to those and
    /// only those. Robustness bugs of the library, which are rejects rather
    /// than crashes so that each does not cost a JVM restart; `None` for
    /// the other targets.
    pub unchecked: Option<u64>,
}

/// The [`DriverStats`] of every target of a run.
pub type Stats = Rc<RefCell<BTreeMap<String, DriverStats>>>;

/// A driver that adds its batches to a [`Stats`], and for a JVM worker
/// (`jvm`) counts its rejects of class Other.
struct Measured {
    inner: Box<dyn Driver>,
    stats: Stats,
    jvm: bool,
}

impl Driver for Measured {
    fn handshake(&self) -> &Handshake {
        self.inner.handshake()
    }

    fn run_gated(
        &mut self,
        batch: &[Request<'_>],
        requirements: &[Option<Requirement>],
    ) -> Vec<Outcome> {
        let start = Instant::now();
        let outcomes = self.inner.run_gated(batch, requirements);
        let elapsed = start.elapsed();
        let mut stats = self.stats.borrow_mut();
        let entry = stats
            .entry(self.inner.handshake().name.clone())
            .or_default();
        entry.batches += 1;
        entry.requests += batch.len() as u64;
        entry.time += elapsed;
        if self.jvm {
            let unchecked = outcomes
                .iter()
                .filter(|o| {
                    matches!(o, Outcome::Returned(Verdict::Reject(r)) if r.class == RejectClass::Other)
                })
                .count() as u64;
            *entry.unchecked.get_or_insert(0) += unchecked;
        }
        outcomes
    }
}

/// The longest start of a JVM worker: the JVM, the provider and the warm-up
/// take under a second alone, several seconds next to a parallel build.
const JVM_START_TIMEOUT: Duration = Duration::from_secs(30);

/// The limits the options give a JVM worker: it bounds its own heap
/// (`-Xmx`, see [`java_command`]), so the driver sets no address-space limit,
/// which a JVM cannot start under, and reads an exhausted heap as a
/// resource kill.
fn java_limits(options: &Options) -> SubprocessLimits {
    SubprocessLimits {
        start_timeout: JVM_START_TIMEOUT,
        request_timeout: Duration::from_secs(options.request_timeout_secs),
        memory: if options.memory_mib > 0 {
            MemoryLimit::Worker
        } else {
            MemoryLimit::None
        },
        ..SubprocessLimits::default()
    }
}

/// The command of the JVM worker whose argfile is `args`: `java`, the flags
/// of the run (`-Xmx` from `--memory-mib`, no core dumps), then the argfile,
/// in an environment without [`JVM_ENVIRONMENT`].
#[must_use]
pub fn java_command(options: &Options, args: &Path) -> Command {
    let mut cmd = Command::new(
        options
            .java
            .clone()
            .unwrap_or_else(|| PathBuf::from("java")),
    );
    for var in JVM_ENVIRONMENT {
        cmd.env_remove(var);
    }
    if options.memory_mib > 0 {
        cmd.arg(format!("-Xmx{}m", options.memory_mib));
    }
    // The runner never asks for core dumps, and the worker refuses
    // --no-core-dumps unless the JVM is started not to write them.
    cmd.arg("-XX:-CreateCoredumpOnCrash")
        .arg(format!("@{}", args.display()));
    cmd
}

/// The command of the JVM target `target` ([`java_targets`]) whose flavour's
/// argfile is `args`: [`java_command`], and [`RECEIVED_TBS_ARG`] for a
/// sibling.
#[must_use]
pub fn java_target_command(options: &Options, target: &str, args: &Path) -> Command {
    let mut cmd = java_command(options, args);
    if target.ends_with(RECEIVED_TBS) {
        cmd.arg(RECEIVED_TBS_ARG);
    }
    cmd
}

/// The limits the options give a C worker.
fn subprocess_limits(options: &Options) -> SubprocessLimits {
    SubprocessLimits {
        request_timeout: Duration::from_secs(options.request_timeout_secs),
        memory: if options.memory_mib > 0 {
            MemoryLimit::AddressSpace(options.memory_mib.saturating_mul(1 << 20))
        } else {
            MemoryLimit::None
        },
        ..SubprocessLimits::default()
    }
}

/// The differential over the targets of [`plan`]: the Rust adapters, the C
/// workers, the JVM workers, then the registered workers, each worker started
/// with the limits of the options.
/// The drivers note unreproduced crashes in `unreproduced` and their batches
/// in `stats`.
///
/// # Errors
///
/// The plan's error, or a message when a handshake is refused or a worker
/// does not start.
pub fn differential_for(
    options: &Options,
    unreproduced: &Unreproduced,
    stats: &Stats,
) -> Result<Differential<Box<dyn Driver>>, String> {
    let plan = plan(options)?;
    let measured = |inner: Box<dyn Driver>, jvm: bool| -> Box<dyn Driver> {
        Box::new(Measured {
            inner,
            stats: Rc::clone(stats),
            jvm,
        })
    };
    let mut drivers: Vec<Box<dyn Driver>> = Vec::new();
    if plan.rust {
        for driver in rust_drivers(unreproduced)? {
            drivers.push(measured(Box::new(driver), false));
        }
    }
    for (lib, path) in &plan.c {
        let process = Subprocess::spawn(Command::new(path), subprocess_limits(options))
            .map_err(|e| format!("{lib}: {}: {e}", path.display()))?;
        drivers.push(measured(
            Box::new(SubprocessDriver::new(process, unreproduced)),
            false,
        ));
    }
    for (lib, path) in &plan.java {
        let process = Subprocess::spawn(
            java_target_command(options, lib, path),
            java_limits(options),
        )
        .map_err(|e| format!("{lib}: {}: {e}", path.display()))?;
        drivers.push(measured(
            Box::new(SubprocessDriver::new(process, unreproduced)),
            true,
        ));
    }
    for worker in &plan.workers {
        let process = Subprocess::spawn(Command::new(&worker.path), subprocess_limits(options))
            .map_err(|e| format!("{}: {}: {e}", worker.name, worker.path.display()))?;
        let driver = SubprocessDriver::new(process, unreproduced);
        let says = driver.handshake().name.clone();
        if says != worker.name {
            return Err(format!(
                "--worker {}: the worker says it is {says}; the name before `=` must be the name in its handshake",
                worker.name
            ));
        }
        drivers.push(measured(Box::new(driver), false));
    }
    refuse_duplicate_names(drivers.iter().map(|d| d.handshake().name.as_str()))?;
    if drivers.is_empty() {
        return Err("--targets selects no target that can run".to_owned());
    }
    Ok(Differential::new(drivers))
}

/// One line per handshake: name, version, contract version and build.
#[must_use]
pub fn describe(handshakes: &[Handshake]) -> String {
    handshakes
        .iter()
        .map(|h| {
            format!(
                "{} {} (contract {}) {}\n",
                h.name, h.version, h.contract_version, h.build
            )
        })
        .collect()
}

/// A worker that `--worker NAME=PATH` registers: a program in any language
/// that speaks the adapter protocol, started with the argument
/// `--no-core-dumps` (spec section 9) and no other.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalWorker {
    /// The name that `--targets` selects it by, which is also the `name` of
    /// its handshake: reports and causes files name a target by that field.
    pub name: String,
    /// The absolute path of the program.
    pub path: PathBuf,
}

/// The group of `--targets` that selects every registered [`ExternalWorker`].
pub const WORKERS_GROUP: &str = "workers";

/// Whether `name` is a group or a built-in target, which a worker may not
/// take: the names of the groups, of the C and JVM targets and of the
/// handshakes of the Rust adapters, which name those targets in reports and
/// causes files.
fn is_builtin_target(name: &str) -> bool {
    ["rust", "c", "java", "all", WORKERS_GROUP].contains(&name)
        || C_LIBS.contains(&name)
        || java_targets().iter().any(|(target, _)| target == name)
        || targets().iter().any(|t| t.handshake().name == name)
}

/// Refuses a run in which two targets say the same name, whatever they are:
/// reports and causes files tell targets apart by that name, so the results
/// of both would merge.
fn refuse_duplicate_names<'a>(names: impl IntoIterator<Item = &'a str>) -> Result<(), String> {
    let mut seen = std::collections::BTreeSet::new();
    for name in names {
        if !seen.insert(name) {
            return Err(format!(
                "two targets of this run say they are {name:?}; reports and causes files tell targets apart by that name"
            ));
        }
    }
    Ok(())
}

/// Reads the value of `--worker`: `NAME=PATH`, with a name that is lower case
/// letters, digits, `.`, `_` and `-` (starting with a letter or digit), is
/// not a built-in target and is not in `registered`, and the path of an
/// executable file, made absolute so that a report says which program ran.
fn parse_worker(spec: &str, registered: &[ExternalWorker]) -> Result<ExternalWorker, String> {
    let (name, path) = spec
        .split_once('=')
        .ok_or_else(|| format!("--worker {spec:?} is not NAME=PATH"))?;
    let name_char = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
    if !name.starts_with(name_char) || !name.chars().all(|c| name_char(c) || "._-".contains(c)) {
        return Err(format!(
            "--worker name {name:?} is not lower case letters, digits, '.', '_' and '-', starting with a letter or digit"
        ));
    }
    if is_builtin_target(name) {
        return Err(format!(
            "--worker name {name:?} is a built-in target or group; choose another"
        ));
    }
    if registered.iter().any(|w| w.name == name) {
        return Err(format!("--worker {name} is given twice"));
    }
    let metadata = std::fs::metadata(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            format!("--worker {name}: {path} does not exist")
        } else {
            format!("--worker {name}: {path}: {e}")
        }
    })?;
    if !metadata.is_file() {
        return Err(format!("--worker {name}: {path} is not a file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if metadata.permissions().mode() & 0o111 == 0 {
            return Err(format!("--worker {name}: {path} is not executable"));
        }
    }
    let path = std::path::absolute(path).map_err(|e| format!("--worker {name}: {path}: {e}"))?;
    Ok(ExternalWorker {
        name: name.to_owned(),
        path,
    })
}

/// What a run does, from the command line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    /// The profile id: `rfc5280`, `br-leaf`, `br-intermediate` or `br-root`
    /// for the parse and verify differential, which `rfc5280` takes with
    /// `;policy-critical=off` after it; `chain`, `br-chain`,
    /// `bettertls`, a chain configuration (`chain;…`), `limbo` or
    /// `limbo;id=PREFIX` for the path differential ([`is_path_profile`]).
    pub profile: String,
    /// The kind of the subject's and the issuer's keys.
    pub kind: KeyKind,
    /// `never`, `random` or `entry=N` (the catalog entry N, or the encoding
    /// deviation N less the length of the catalog).
    pub violations: String,
    /// The pool seed, and the seed of the first case.
    pub seed: u64,
    /// How many cases.
    pub cases: u64,
    /// Print the choices of each example in full.
    pub show_choices: bool,
    /// Run the one case of this replay file (see [`export`]) instead of
    /// generating cases; the `replay` subcommand sets it.
    pub replay: Option<PathBuf>,
    /// How the report is written on stdout.
    pub format: Format,
    /// Write the DER, the replay file and, for verify findings, the issuer
    /// SPKI of the example of every group of divergences, crashes and
    /// violations to this directory.
    pub der_out: Option<PathBuf>,
    /// The workers that `--worker NAME=PATH` registered. They run only when
    /// `targets` names one, or `workers` or `all`.
    pub workers: Vec<ExternalWorker>,
    /// The targets: `rust`, `c`, `java`, `workers`, `all`, or the name of a C
    /// library
    /// (one of [`C_LIBS`]) or of a JVM target (a BouncyCastle flavour of
    /// [`JAVA_LIBS`] or its sibling, [`java_targets`]) or of a registered
    /// worker. A worker that is not built is skipped when it is part of a
    /// group and an error when named; `all` includes the registered workers.
    pub targets: Vec<String>,
    /// The directory the C workers are built into (`<dir>/<lib>/plain`).
    pub c_workers: Option<PathBuf>,
    /// The directory the JVM workers are built into
    /// (`<dir>/<lib>/worker.args`).
    pub java_workers: Option<PathBuf>,
    /// The `java` that starts the JVM workers; `java` on the `PATH` if not
    /// given.
    pub java: Option<PathBuf>,
    /// The deadline of each verdict of a C or JVM worker, in seconds; the
    /// start of a C worker has the default `start_timeout`, that of a JVM
    /// worker 30 s.
    pub request_timeout_secs: u64,
    /// The memory limit of a worker in MiB, 0 for none: the address-space
    /// limit of a C worker, the `-Xmx` of a JVM worker.
    pub memory_mib: u64,
    /// Report the batches and the time per request of every target on
    /// stderr.
    pub stats: bool,
    /// Write the results matrix of the run, parse and verify or path, as JSON
    /// to this file ([`write_matrix`]).
    pub matrix: Option<PathBuf>,
    /// Write the causes of the run as JSON to this file ([`write_causes`]).
    pub causes_out: Option<PathBuf>,
    /// The causes files of earlier runs ([`read_causes`]): the causes they
    /// list are known, any other cause of the run is new and fails the run.
    pub suppress: Vec<PathBuf>,
    /// Shrink the example of each new cause ([`shrink_new`] for parse and
    /// verify, [`shrink_new_path`] for path); needs `suppress`, since
    /// without it every cause is new.
    pub shrink: bool,
    /// Most replays of a candidate for one cause's shrink.
    pub shrink_calls: u64,
    /// Most seconds of wall-clock time for one cause's shrink.
    pub shrink_secs: u64,
    /// The `limbo.json` of the `limbo` profile; `target/limbo/limbo.json`,
    /// which `cargo xtask fetch-limbo` writes, if not given.
    pub limbo: Option<PathBuf>,
    /// The directory of the `corpus` profile: every file in it is a parse
    /// input.
    pub corpus: Option<PathBuf>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            profile: "rfc5280".to_owned(),
            kind: KeyKind::Ed25519,
            violations: "random".to_owned(),
            seed: 0,
            cases: 100,
            show_choices: false,
            replay: None,
            format: Format::Text,
            der_out: None,
            workers: Vec::new(),
            targets: vec!["rust".to_owned()],
            c_workers: None,
            java_workers: None,
            java: None,
            request_timeout_secs: 5,
            memory_mib: 1024,
            stats: false,
            matrix: None,
            causes_out: None,
            suppress: Vec::new(),
            shrink: false,
            shrink_calls: 10_000,
            shrink_secs: 60,
            limbo: None,
            corpus: None,
        }
    }
}

impl Options {
    /// Checks that every name of `--targets` is a group, a built-in target or
    /// a registered worker. It runs after all flags are read, so the order of
    /// `--worker` and `--targets` on the command line does not matter.
    fn check_targets(&self) -> Result<(), String> {
        let java: Vec<String> = java_targets().into_iter().map(|(t, _)| t).collect();
        let Some(bad) = self.targets.iter().find(|t| {
            !["rust", "c", "java", "all", WORKERS_GROUP].contains(&t.as_str())
                && !C_LIBS.contains(&t.as_str())
                && !java.contains(t)
                && !self.workers.iter().any(|w| &w.name == *t)
        }) else {
            return if self.targets.iter().any(|t| t == WORKERS_GROUP) && self.workers.is_empty() {
                Err("--targets workers needs a --worker NAME=PATH".to_owned())
            } else {
                Ok(())
            };
        };
        let registered = if self.workers.is_empty() {
            "none; --worker NAME=PATH registers one".to_owned()
        } else {
            self.workers
                .iter()
                .map(|w| w.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };
        Err(format!(
            "{bad:?} is not a target: rust, c, java, workers, all or one of {}, {}; registered workers: {registered}",
            C_LIBS.join(", "),
            java.join(", ")
        ))
    }

    /// Reads the arguments after the program name.
    ///
    /// # Errors
    ///
    /// A message for an unknown flag, a missing or malformed value.
    pub fn parse(args: impl IntoIterator<Item = String>) -> Result<Self, String> {
        Self::parse_for(Subcommand::Run, args)
    }

    /// Reads the arguments after the subcommand `sub`, which allows only
    /// its own flags (and, for `replay`, the one positional replay file).
    ///
    /// # Errors
    ///
    /// A message for an unknown flag, one the subcommand does not take, a
    /// missing or malformed value.
    pub fn parse_for(
        sub: Subcommand,
        args: impl IntoIterator<Item = String>,
    ) -> Result<Self, String> {
        let mut options = Self::default();
        let mut shrink_limits = false;
        let mut targets_given = false;
        let mut chosen: Vec<&'static str> = Vec::new();
        let mut args = args.into_iter().peekable();
        while let Some(flag) = args.next() {
            let mut value = |name: &str| {
                args.next_if(|next| !cli::is_flag_like(next))
                    .ok_or_else(|| format!("{name} needs a value"))
            };
            if flag.starts_with('-') {
                match cli::flag_spec(&flag) {
                    None => return Err(format!("unknown argument {flag:?}")),
                    Some(spec) if !sub.allows(spec) => {
                        return Err(format!("{flag} does not apply to {}", sub.name()));
                    }
                    Some(_) => {}
                }
            }
            match flag.as_str() {
                "--profile" => options.profile = value("--profile")?,
                "--kind" => {
                    chosen.push("--kind");
                    let name = value("--kind")?;
                    options.kind = KeyKind::from_config_name(&name)
                        .ok_or_else(|| format!("{name:?} is not a key kind of this build"))?;
                }
                "--violations" => {
                    chosen.push("--violations");
                    options.violations = value("--violations")?;
                }
                "--seed" => {
                    chosen.push("--seed");
                    options.seed = value("--seed")?
                        .parse()
                        .map_err(|_| "--seed needs an unsigned integer".to_owned())?;
                }
                "--cases" => {
                    chosen.push("--cases");
                    options.cases = value("--cases")?
                        .parse()
                        .map_err(|_| "--cases needs an unsigned integer".to_owned())?;
                }
                "--show-choices" => options.show_choices = true,
                "--format" => options.format = Format::parse(&value("--format")?)?,
                "--der-out" => options.der_out = Some(PathBuf::from(value("--der-out")?)),
                "--matrix" => options.matrix = Some(PathBuf::from(value("--matrix")?)),
                "--causes-out" => {
                    options.causes_out = Some(PathBuf::from(value("--causes-out")?));
                }
                "--suppress" => options.suppress.push(PathBuf::from(value("--suppress")?)),
                "--limbo" => options.limbo = Some(PathBuf::from(value("--limbo")?)),
                "--corpus" => options.corpus = Some(PathBuf::from(value("--corpus")?)),
                "--shrink" => options.shrink = true,
                "--shrink-calls" => {
                    options.shrink_calls = positive("--shrink-calls", value("--shrink-calls")?)?;
                    shrink_limits = true;
                }
                "--shrink-secs" => {
                    options.shrink_secs = positive("--shrink-secs", value("--shrink-secs")?)?;
                    shrink_limits = true;
                }
                "--targets" => {
                    let list = value("--targets")?;
                    options.targets = list.split(',').map(str::to_owned).collect();
                    targets_given = true;
                }
                "--worker" => {
                    let spec = value("--worker")?;
                    options.workers.push(parse_worker(&spec, &options.workers)?);
                }
                "--c-workers" => options.c_workers = Some(PathBuf::from(value("--c-workers")?)),
                "--java-workers" => {
                    options.java_workers = Some(PathBuf::from(value("--java-workers")?));
                }
                "--java" => options.java = Some(PathBuf::from(value("--java")?)),
                "--request-timeout" => {
                    options.request_timeout_secs = value("--request-timeout")?
                        .parse()
                        .ok()
                        .filter(|secs| *secs > 0)
                        .ok_or_else(|| {
                            "--request-timeout needs a positive number of seconds".to_owned()
                        })?;
                }
                "--memory-mib" => {
                    options.memory_mib = value("--memory-mib")?
                        .parse()
                        .map_err(|_| "--memory-mib needs an unsigned integer".to_owned())?;
                }
                "--stats" => options.stats = true,
                _ if sub == Subcommand::Replay
                    && !flag.starts_with('-')
                    && options.replay.is_none() =>
                {
                    options.replay = Some(PathBuf::from(flag));
                }
                _ => return Err(format!("unknown argument {flag:?}")),
            }
        }
        if sub == Subcommand::Replay && options.replay.is_none() {
            return Err("replay needs a replay FILE".to_owned());
        }
        options.check_targets()?;
        if sub == Subcommand::Targets && !targets_given && !options.workers.is_empty() {
            options.targets.push(WORKERS_GROUP.to_owned());
        }
        if sub != Subcommand::Run {
            return Ok(options);
        }
        if options.shrink && options.suppress.is_empty() {
            return Err("--shrink needs --suppress: without it every cause is new".to_owned());
        }
        if options.corpus.is_some() && options.profile != corpus::CORPUS_PROFILE {
            return Err("--corpus needs --profile corpus".to_owned());
        }
        if options.profile == corpus::CORPUS_PROFILE {
            if options.shrink {
                return Err(
                    "--shrink does not apply to the corpus profile, which never shrinks".to_owned(),
                );
            }
            if let Some(flag) = chosen.first() {
                return Err(format!("{flag} does not apply to the corpus profile"));
            }
            if options.corpus.is_none() {
                return Err("--profile corpus needs --corpus DIR".to_owned());
            }
        }
        if is_path_profile(&options.profile) && chosen.contains(&"--violations") {
            return Err(
                "--violations does not apply to the path profiles: a chain configuration takes ;violations-max=V"
                    .to_owned(),
            );
        }
        let refused: &[&str] = match options.profile.as_str() {
            path::BETTERTLS_PROFILE => &["--cases"],
            path::LIMBO_PROFILE => &["--kind", "--cases", "--seed"],
            other if other.starts_with("limbo;id=") => &["--kind", "--cases", "--seed"],
            _ => &[],
        };
        if let Some(flag) = chosen.iter().find(|flag| refused.contains(flag)) {
            return Err(format!(
                "{flag} does not apply to the {} profile, which runs a fixed set of cases",
                if options.profile == path::BETTERTLS_PROFILE {
                    "bettertls"
                } else {
                    "limbo"
                }
            ));
        }
        if shrink_limits && !options.shrink {
            return Err("--shrink-calls and --shrink-secs need --shrink".to_owned());
        }
        let entry = options
            .violations
            .strip_prefix("entry=")
            .is_some_and(|n| n.parse::<usize>().is_ok());
        if !(matches!(options.violations.as_str(), "never" | "random") || entry) {
            return Err("--violations is never, random or entry=N".to_owned());
        }
        Ok(options)
    }

    /// Whether the run computes the results matrix: it is written, or its
    /// causes are.
    #[must_use]
    pub fn wants_matrix(&self) -> bool {
        self.matrix.is_some() || self.causes_out.is_some() || !self.suppress.is_empty()
    }

    /// The profile these options name.
    ///
    /// # Errors
    ///
    /// The message of the configuration error: an unknown profile, or a key
    /// kind the profile does not allow.
    pub fn profile(&self) -> Result<Box<dyn Profile>, String> {
        profile_from_options(&self.profile, self.kind, &self.violations).map_err(|e| e.to_string())
    }
}

fn positive(name: &str, text: String) -> Result<u64, String> {
    text.parse()
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(|| format!("{name} needs a positive integer"))
}

/// Whether the options ask for the path differential: a path profile
/// ([`is_path_profile`]), or a replay file of a path case.
///
/// # Errors
///
/// A message when the replay file cannot be read.
pub fn wants_path(options: &Options) -> Result<bool, String> {
    match &options.replay {
        Some(path) => std::fs::read_to_string(path)
            .map(|text| path::is_path_replay(&text))
            .map_err(|e| format!("{}: {e}", path.display())),
        None => Ok(is_path_profile(&options.profile)),
    }
}

/// Runs the differential the options describe: the cases of the profile, or
/// the one case of [`Options::replay`]. Returns the target names, the report
/// and the panics that no replay reproduced (see [`render_unreproduced`]).
///
/// # Errors
///
/// A message when the profile, a handshake or the replay file is refused.
pub fn run(options: &Options) -> Result<(Vec<String>, Report, Unreproduced), String> {
    let (names, report, unreproduced, _) = run_measured(options)?;
    Ok((names, report, unreproduced))
}

/// Like [`run`], and returns the [`Stats`] of the targets too.
///
/// # Errors
///
/// As [`run`].
pub fn run_measured(
    options: &Options,
) -> Result<(Vec<String>, Report, Unreproduced, Stats), String> {
    let run = run_with_matrix(options)?;
    Ok((run.names, run.report, run.unreproduced, run.stats))
}

/// The key kind a report names: that of a run which draws keys by it, not of
/// a replay (the file records its own), a corpus or the limbo testcases.
pub(crate) fn run_kind(options: &Options, meta: &RunMeta) -> Option<String> {
    (options.replay.is_none()
        && options.profile != corpus::CORPUS_PROFILE
        && !meta.profile.starts_with(path::LIMBO_PROFILE))
    .then(|| options.kind.config_name())
}

/// What a report names about its run besides the counts: the targets as
/// they declared themselves, and the profile and seed the cases came from (a
/// replay's are the replay file's).
#[derive(Clone, Debug)]
pub struct RunMeta {
    /// The handshakes of the targets, in order.
    pub handshakes: Vec<Handshake>,
    /// The profile configuration.
    pub profile: String,
    /// The seed of the first case, or the pool seed of a replay.
    pub seed: u64,
}

/// What [`run_with_matrix`] returns.
pub struct MatrixRun {
    /// The targets, profile and seed.
    pub meta: RunMeta,
    /// The target names.
    pub names: Vec<String>,
    /// The report.
    pub report: Report,
    /// The panics that no replay reproduced (see [`render_unreproduced`]).
    pub unreproduced: Unreproduced,
    /// The batches and times of the targets.
    pub stats: Stats,
    /// The results matrix, if [`Options::matrix`] asked for one.
    pub matrix: Option<Matrix>,
    /// The targets, profile and key pool of the run, if [`Options::shrink`]
    /// asks for the new causes to be shrunk.
    pub live: Option<Live>,
}

/// Like [`run_measured`], and returns the results [`Matrix`] of the run if
/// [`Options::matrix`] asks for one.
///
/// # Errors
///
/// As [`run`].
pub fn run_with_matrix(options: &Options) -> Result<MatrixRun, String> {
    let unreproduced = Unreproduced::default();
    let stats = Stats::default();
    if let Some(path) = &options.replay {
        let (meta, report, matrix) = replay(path, options, &unreproduced, &stats)?;
        return Ok(MatrixRun {
            names: meta.handshakes.iter().map(|h| h.name.clone()).collect(),
            meta,
            report,
            unreproduced,
            stats,
            matrix,
            live: None,
        });
    }
    let profile = options.profile()?;
    let mut differential = differential_for(options, &unreproduced, &stats)?;
    let pool = KeyPool::new(options.seed);
    let mut matrix = options
        .wants_matrix()
        .then(|| Matrix::new(&profile.config(), options.seed, &differential.handshakes()));
    let report = differential.run_profile_observed(
        profile.as_ref(),
        &pool,
        options.seed,
        options.cases,
        |number, case, result| {
            if let Some(matrix) = &mut matrix {
                matrix.add(number, case, result);
            }
        },
    );
    let names = differential.names();
    let meta = RunMeta {
        handshakes: differential.handshakes(),
        profile: options.profile.clone(),
        seed: options.seed,
    };
    let live = options.shrink.then(|| Live {
        differential,
        profile,
        pool,
    });
    Ok(MatrixRun {
        meta,
        names,
        report,
        unreproduced,
        stats,
        matrix,
        live,
    })
}

/// Writes `matrix` as JSON to `path`.
///
/// # Errors
///
/// The message of the failed serialization or file operation.
pub fn write_matrix(path: &Path, matrix: &Matrix) -> Result<(), String> {
    let mut text = serde_json::to_string_pretty(matrix).map_err(|e| e.to_string())?;
    text.push('\n');
    std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))
}

/// The case of the replay file `path`, as [`export`] writes it, through the
/// differential.
fn replay(
    path: &Path,
    options: &Options,
    unreproduced: &Unreproduced,
    stats: &Stats,
) -> Result<(RunMeta, Report, Option<Matrix>), String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let file = read_replay(&text)?;
    let pool_seed = file.pool_seed;
    let profile = profile_from_config(&file.profile).map_err(|e| e.to_string())?;
    let pool = KeyPool::new(pool_seed);
    let mut tc = TestCase::replay(file.choices, Tail::Simplest, Budget::default());
    let case = profile
        .generate(&mut tc, &pool)
        .map_err(|stop| format!("the replay does not generate a case: {stop:?}"))?;
    warn_version(
        path,
        file.certfuzz_version.as_deref(),
        &case.certfuzz_version,
    );
    let mut differential = differential_for(options, unreproduced, stats)?;
    let mut report = Report::new(&differential.names());
    let result = differential.run_case(&pool, &case);
    report.add(&result);
    let matrix = options.wants_matrix().then(|| {
        let mut matrix = Matrix::new(&case.profile, pool_seed, &differential.handshakes());
        matrix.add(0, &case, &result);
        matrix
    });
    let meta = RunMeta {
        handshakes: differential.handshakes(),
        profile: case.profile.clone(),
        seed: pool_seed,
    };
    Ok((meta, report, matrix))
}

pub(crate) use certfuzz::io::{ReplayFile, choices_text, replay_text};

/// Reads a replay file, with the message of the refusal as a string.
pub(crate) fn read_replay(text: &str) -> Result<ReplayFile, String> {
    certfuzz::io::read_replay(text).map_err(|e| e.to_string())
}

/// The warning for a replay file that a different certfuzz version wrote:
/// the choices may then draw something else. A file without a version is
/// from before the line existed and says nothing.
pub(crate) fn version_note(file: Option<&str>, running: &str) -> Option<String> {
    file.filter(|version| *version != running).map(|version| {
        format!(
            "the replay was written by certfuzz {version}, this is {running}; the case may differ"
        )
    })
}

pub(crate) fn warn_version(path: &Path, file: Option<&str>, running: &str) {
    if let Some(note) = version_note(file, running) {
        eprintln!("certfuzz-run: {}: {note}", path.display());
    }
}

/// Writes, for the example of every partition of every group of `report`,
/// the DER (`NNN.der`), a replay file (`NNN.replay`: the profile
/// configuration, the pool seed and the choices, which `replay` reads)
/// and, for a finding about a verification, the issuer SPKI the targets were
/// given (`NNN.issuer.der`, for inspection) to `dir`, which is created. Returns how many examples were written.
///
/// # Errors
///
/// The message of the failed file operation.
pub fn export(dir: &Path, report: &Report) -> Result<usize, String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut count = 0;
    for group in report.groups.values() {
        for (_, example) in group.partitions.values() {
            let name = format!("{count:03}");
            let replay = &example.replay;
            let text = replay_text(
                &replay.certfuzz_version,
                &replay.profile,
                replay.pool_seed,
                &replay.choices,
            );
            let issuer = replay
                .issuer_spki
                .as_deref()
                .map(|spki| ("issuer.der", spki));
            let files = [("der", replay.der.as_slice()), ("replay", text.as_bytes())];
            for (extension, bytes) in files.into_iter().chain(issuer) {
                let path = dir.join(format!("{name}.{extension}"));
                std::fs::write(&path, bytes).map_err(|e| format!("{}: {e}", path.display()))?;
            }
            count += 1;
        }
    }
    Ok(count)
}

pub(crate) fn cut(text: &str, limit: usize) -> String {
    match text.char_indices().nth(limit) {
        Some((at, _)) => format!("{}...", &text[..at]),
        None => text.to_owned(),
    }
}

fn kind_text(kind: &Kind) -> String {
    let op = |op: &Op| match op {
        Op::Parse => "parse",
        Op::Verify => "verify",
        Op::Path => "path",
    };
    match kind {
        Kind::Split(o) => format!("split {}", op(o)),
        Kind::Field(f) => format!("field {f:?}"),
        Kind::Crash(o) => format!("crash {}", op(o)),
        Kind::Timeout(o) => format!("timeout {}", op(o)),
        Kind::Resource(o) => format!("resource {}", op(o)),
        Kind::Violation(o, text) => format!("violation {}: {text}", op(o)),
    }
}

fn describe_group(out: &mut String, key: &GroupKey, group: &Group, full: bool) {
    let _ = writeln!(
        out,
        "  {:>6}  {}\n          labels: {}",
        group.count,
        kind_text(&key.kind),
        key.labels.join(", ")
    );
    for (partition, (count, example)) in &group.partitions {
        let sides = |class: usize| -> Vec<&str> {
            partition
                .iter()
                .filter(|(_, c)| *c == class)
                .map(|(t, _)| t.as_str())
                .collect()
        };
        let classes = partition.iter().map(|(_, c)| *c).max().map_or(0, |m| m + 1);
        let _ = writeln!(out, "          {count} with");
        for class in 0..classes {
            let _ = writeln!(
                out,
                "            class {class}: {}",
                sides(class).join(", ")
            );
        }
        let _ = writeln!(
            out,
            "            example: profile {} pool_seed {} choices {}",
            example.replay.profile,
            example.replay.pool_seed,
            example.replay.choices.len()
        );
        if full {
            let _ = writeln!(
                out,
                "            choices: {}",
                choices_text(&example.replay.choices)
            );
        }
        for t in &example.targets {
            let value = t
                .value
                .as_ref()
                .map_or(String::new(), |v| format!(" = {}", cut(v, 160)));
            let parse = if t.rejected_parse {
                " (it rejected the parse)"
            } else {
                ""
            };
            let shim = if t.adapter_reject {
                " [made by the adapter, not the library]"
            } else {
                ""
            };
            let _ = writeln!(
                out,
                "              {}: {}{shim}{parse}{value}",
                t.target,
                cut(&t.observed.describe(), 160)
            );
        }
    }
}

/// The text report of a run.
#[must_use]
pub fn render(options: &Options, meta: &RunMeta, report: &Report, full: bool) -> String {
    let mut out = String::new();
    let violations = options
        .replay
        .is_none()
        .then(|| format!(" violations {}", options.violations));
    let _ = writeln!(
        out,
        "profile {}{}{} seed {}: {} cases ({} not generated)",
        meta.profile,
        run_kind(options, meta).map_or(String::new(), |kind| format!(" kind {kind}")),
        violations.unwrap_or_default(),
        meta.seed,
        report.cases,
        report.ungenerated
    );
    let _ = writeln!(out, "targets:");
    for t in &report.targets {
        for (op, s) in [("parse", &t.parse), ("verify", &t.verify)] {
            let _ = writeln!(
                out,
                "  {:<28} {op:<6} accept {} reject {} skipped {} crash {} timeout {} resource {} violation {} not run {} excused {}",
                t.target,
                s.accept,
                s.reject,
                s.skipped,
                s.crash,
                s.timeout,
                s.resource,
                s.violation,
                s.not_run,
                s.excused
            );
        }
    }
    let sections: [(&str, Vec<_>); 3] = [
        ("divergences", report.divergences().collect()),
        ("crashes", report.crashes().collect()),
        ("violations", report.violations().collect()),
    ];
    for (title, groups) in sections {
        let findings: u64 = groups.iter().map(|(_, g)| g.count).sum();
        let _ = writeln!(out, "{title}: {} groups, {findings} findings", groups.len());
        for (key, group) in groups {
            describe_group(&mut out, key, group, full);
        }
    }
    out
}

/// The batches and the time per request of every target, one line each,
/// and for a JVM worker the rejects that an unchecked exception made.
#[must_use]
pub fn render_stats(stats: &Stats, elapsed: Duration, cases: u64) -> String {
    let mut out = String::new();
    for (target, s) in stats.borrow().iter() {
        let per_request = s.time.as_secs_f64() * 1e6 / s.requests.max(1) as f64;
        let per_batch = s.requests as f64 / s.batches.max(1) as f64;
        let unchecked = s.unchecked.map_or(String::new(), |n| {
            format!(", {n} rejects by an unchecked exception")
        });
        let _ = writeln!(
            out,
            "  {target:<28} {} batches, {} requests ({per_batch:.1} per batch), {:.2} s in the target, {per_request:.1} us per request{unchecked}",
            s.batches,
            s.requests,
            s.time.as_secs_f64()
        );
    }
    let _ = writeln!(
        out,
        "  total {:.2} s for {cases} cases: {:.0} cases/s",
        elapsed.as_secs_f64(),
        cases as f64 / elapsed.as_secs_f64().max(1e-9)
    );
    out
}

/// The panics of a run that no replay reproduced, or an empty text if there
/// were none: a batch of requests panicked, but one request at a time on a
/// fresh instance did not, so every request of the batch counts as returned
/// in the report.
#[must_use]
pub fn render_unreproduced(unreproduced: &Unreproduced) -> String {
    let notes = unreproduced.borrow();
    if notes.is_empty() {
        return String::new();
    }
    let mut out =
        String::from("unreproduced panics (the report counts these batches as returned):\n");
    for (target, (batches, detail)) in notes.iter() {
        let _ = writeln!(
            out,
            "  {target}: {batches} batches, first: {}",
            cut(detail, 200)
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use certfuzz::pki::has_critical_policy_extension;
    use certfuzz_adapter::{CONTRACT_VERSION, Capabilities};

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    fn handshake(name: &str) -> Handshake {
        Handshake {
            contract_version: CONTRACT_VERSION,
            name: name.into(),
            version: "1.2.3".into(),
            build: "ring".into(),
            capabilities: Capabilities::default(),
        }
    }

    #[test]
    fn describes_each_handshake_on_its_own_line() {
        let text = describe(&[handshake("a"), handshake("b")]);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("a 1.2.3 (contract "), "{text}");
        assert!(lines[1].ends_with(" ring"), "{text}");
    }

    #[test]
    fn registers_the_adapters_with_valid_declarations() {
        let handshakes: Vec<Handshake> = targets().iter().map(|t| t.handshake()).collect();
        let names: Vec<&str> = handshakes.iter().map(|h| h.name.as_str()).collect();
        assert_eq!(
            names,
            ["rustls-webpki", "x509-parser", "x509-cert+certfuzz-verify"]
        );
        for h in &handshakes {
            assert_eq!(h.capabilities.validate(), Ok(()), "{}", h.name);
        }
    }

    #[test]
    fn reads_the_target_and_process_flags() {
        let o = Options::parse(args(&[
            "--targets",
            "rust,openssl",
            "--c-workers",
            "/w",
            "--request-timeout",
            "2",
            "--memory-mib",
            "0",
            "--stats",
        ]))
        .expect("parses");
        assert_eq!(o.targets, ["rust", "openssl"]);
        assert_eq!(o.c_workers, Some(PathBuf::from("/w")));
        assert_eq!(
            (o.request_timeout_secs, o.memory_mib, o.stats),
            (2, 0, true)
        );
        assert_eq!(subprocess_limits(&o).memory, MemoryLimit::None);
        assert_eq!(java_limits(&o).memory, MemoryLimit::None);
        let d = Options::default();
        assert_eq!((d.request_timeout_secs, d.memory_mib), (5, 1024));
        assert_eq!(
            subprocess_limits(&d).memory,
            MemoryLimit::AddressSpace(1 << 30)
        );
        assert_eq!(java_limits(&d).memory, MemoryLimit::Worker);
        assert_eq!(java_limits(&d).start_timeout, JVM_START_TIMEOUT);
        let o = Options::parse(args(&[
            "--targets",
            "java,bcprov,bc-fips+received-tbs,c",
            "--java-workers",
            "/j",
            "--java",
            "/jdk/bin/java",
        ]))
        .expect("parses");
        assert_eq!(o.targets, ["java", "bcprov", "bc-fips+received-tbs", "c"]);
        assert_eq!(o.java_workers, Some(PathBuf::from("/j")));
        assert_eq!(o.java, Some(PathBuf::from("/jdk/bin/java")));
        for bad in [
            &["--targets", "rust,go"][..],
            &["--targets", "bouncycastle"],
            &["--targets", "openssl+received-tbs"],
            &["--java"],
            &["--java-workers"],
            &["--targets", ""],
            &["--request-timeout", "0"],
            &["--memory-mib", "-1"],
        ] {
            assert!(Options::parse(args(bad)).is_err(), "{bad:?}");
        }
    }

    /// An executable file that is never started, for the tests of `--worker`.
    fn fake_worker(dir: &Path, name: &str, mode: u32) -> PathBuf {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::create_dir_all(dir).expect("creates");
        let path = dir.join(name);
        std::fs::write(&path, b"#!/bin/sh\n").expect("writes");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("chmod");
        path
    }

    fn parse_run(extra: &[&str]) -> Result<Options, String> {
        Options::parse(extra.iter().map(|a| (*a).to_owned()))
    }

    #[test]
    fn worker_registers_a_program_by_name_and_is_selected_by_name_group_or_all() {
        let dir = std::env::temp_dir().join(format!("certfuzz-worker-{}", std::process::id()));
        let one = fake_worker(&dir, "one", 0o755);
        let two = fake_worker(&dir, "two", 0o755);
        let spec = |name: &str, path: &Path| format!("{name}={}", path.display());
        let (a, b) = (spec("alpha", &one), spec("beta.1", &two));
        let o = parse_run(&["--worker", &a, "--worker", &b]).expect("two workers");
        assert_eq!(o.workers.len(), 2);
        assert_eq!(o.workers[0].name, "alpha");
        assert!(o.workers[0].path.is_absolute());
        assert!(
            selected_workers(&o).is_empty(),
            "unselected: default is rust"
        );
        let names = |targets: &str| -> Vec<String> {
            let o =
                parse_run(&["--worker", &a, "--worker", &b, "--targets", targets]).expect("parses");
            selected_workers(&o).into_iter().map(|w| w.name).collect()
        };
        assert_eq!(names("beta.1"), ["beta.1"]);
        assert_eq!(
            names("alpha,alpha,rust"),
            ["alpha"],
            "a name given twice runs once"
        );
        assert_eq!(names("workers"), ["alpha", "beta.1"]);
        assert_eq!(names("all"), ["alpha", "beta.1"]);
        assert_eq!(names("rust,c"), Vec::<String>::new());
        // The order of the flags does not matter.
        let late = parse_run(&["--targets", "alpha", "--worker", &a]).expect("parses");
        assert_eq!(selected_workers(&late).len(), 1);
        // `targets` lists the registered workers without --targets.
        let listed = Options::parse_for(Subcommand::Targets, ["--worker".to_owned(), a.clone()])
            .expect("parses");
        assert_eq!(selected_workers(&listed).len(), 1);
        assert_eq!(plan(&o).expect("plans").workers, []);
        std::fs::remove_dir_all(&dir).expect("cleans up");
    }

    #[test]
    fn worker_refuses_a_bad_name_a_clash_a_duplicate_and_a_bad_path() {
        let dir = std::env::temp_dir().join(format!("certfuzz-worker-bad-{}", std::process::id()));
        let ok = fake_worker(&dir, "ok", 0o755);
        let plain = fake_worker(&dir, "plain", 0o644);
        let ok = ok.display();
        for (args, wants) in [
            (vec!["--worker", "noequals"], "is not NAME=PATH"),
            (vec!["--worker", &format!("Upper={ok}")], "lower case"),
            (vec!["--worker", &format!("-lead={ok}")], "lower case"),
            (vec!["--worker", &format!("a,b={ok}")], "lower case"),
            (vec!["--worker", &format!("a+b={ok}")], "lower case"),
            (vec!["--worker", &format!("={ok}")], "lower case"),
            (vec!["--worker", &format!("openssl={ok}")], "built-in"),
            (
                vec!["--worker", &format!("bcprov+received-tbs={ok}")],
                "lower case",
            ),
            (vec!["--worker", &format!("bc-fips={ok}")], "built-in"),
            (vec!["--worker", &format!("rust={ok}")], "built-in"),
            (vec!["--worker", &format!("all={ok}")], "built-in"),
            (vec!["--worker", &format!("rustls-webpki={ok}")], "built-in"),
            (vec!["--worker", &format!("x509-parser={ok}")], "built-in"),
            (vec!["--worker", &format!("workers={ok}")], "built-in"),
            (
                vec![
                    "--worker",
                    &format!("a={ok}"),
                    "--worker",
                    &format!("a={ok}"),
                ],
                "twice",
            ),
            (
                vec!["--worker", "a=/nonexistent/certfuzz-worker"],
                "does not exist",
            ),
            (
                vec!["--worker", &format!("a={}", dir.display())],
                "is not a file",
            ),
            (
                vec!["--worker", &format!("a={}", plain.display())],
                "is not executable",
            ),
            (vec!["--worker"], "needs a value"),
            (vec!["--targets", "workers"], "needs a --worker"),
            (vec!["--targets", "nope"], "registered workers: none"),
        ] {
            let error = parse_run(&args).expect_err(&format!("{args:?}"));
            assert!(error.contains(wants), "{args:?}: {error}");
        }
        let error = parse_run(&["--worker", &format!("good={ok}"), "--targets", "nope"])
            .expect_err("unknown target");
        assert!(error.contains("registered workers: good"), "{error}");
        std::fs::remove_dir_all(&dir).expect("cleans up");
    }

    #[test]
    fn two_targets_that_say_the_same_name_are_refused() {
        assert_eq!(refuse_duplicate_names(["a", "b", "c"]), Ok(()));
        let error = refuse_duplicate_names(["x509-parser", "dummy", "x509-parser"])
            .expect_err("a duplicate");
        assert!(error.contains("\"x509-parser\""), "{error}");
    }

    #[test]
    fn every_rust_adapter_name_is_taken_by_a_builtin() {
        let names: Vec<String> = targets().iter().map(|t| t.handshake().name).collect();
        assert!(names.len() >= 3, "{names:?}");
        for name in names {
            assert!(is_builtin_target(&name), "{name}");
        }
    }

    #[test]
    fn a_missing_worker_is_skipped_in_a_group_and_an_error_when_named() {
        let dir = std::env::temp_dir().join(format!("certfuzz-plan-{}", std::process::id()));
        let worker = dir.join("openssl/plain");
        std::fs::create_dir_all(&worker).expect("creates");
        std::fs::write(worker.join("certfuzz-worker"), b"").expect("writes");
        let jvm = dir.join("bcprov");
        std::fs::create_dir_all(&jvm).expect("creates");
        std::fs::write(jvm.join("worker.args"), b"").expect("writes");
        let with = |targets: &[&str]| Options {
            targets: targets.iter().map(|t| (*t).to_owned()).collect(),
            c_workers: Some(dir.clone()),
            java_workers: Some(dir.clone()),
            ..Options::default()
        };
        let all = plan(&with(&["all"])).expect("a group skips");
        assert!(all.rust);
        let built: Vec<&str> = all.c.iter().map(|(lib, _)| lib.as_str()).collect();
        assert_eq!(built, ["openssl"]);
        assert_eq!(
            all.java,
            [
                ("bcprov".to_owned(), jvm.join("worker.args")),
                ("bcprov+received-tbs".to_owned(), jvm.join("worker.args")),
            ]
        );
        assert_eq!(all.skipped.len(), C_LIBS.len() - 1 + 2);
        assert!(
            all.skipped[0].starts_with("aws-lc: the worker "),
            "{:?}",
            all.skipped
        );
        assert!(
            all.skipped
                .last()
                .is_some_and(|m| m.starts_with("bc-fips+received-tbs: the JVM worker ")),
            "{:?}",
            all.skipped
        );
        let only_c = plan(&with(&["c"])).expect("a group skips");
        assert!(!only_c.rust);
        assert_eq!(only_c.java, []);
        let only_java = plan(&with(&["java"])).expect("a group skips");
        assert!(!only_java.rust && only_java.c.is_empty());
        assert_eq!(only_java.java.len(), 2);
        assert_eq!(only_java.skipped.len(), 2);
        assert_eq!(plan(&with(&["rust"])).expect("rust").c, []);
        assert!(plan(&with(&["openssl"])).is_ok());
        assert!(plan(&with(&["bcprov"])).is_ok());
        let message = plan(&with(&["openssl", "boringssl"])).expect_err("named");
        assert!(message.starts_with("boringssl: the worker "), "{message}");
        let message = plan(&with(&["bc-fips"])).expect_err("named");
        assert!(message.starts_with("bc-fips: the JVM worker "), "{message}");
        let message = plan(&with(&["bc-fips+received-tbs"])).expect_err("named");
        assert!(
            message.starts_with("bc-fips+received-tbs: the JVM worker "),
            "{message}"
        );
        let sibling = plan(&with(&["bcprov+received-tbs"])).expect("built");
        assert_eq!(sibling.java.len(), 1);
        let none = differential_for(&with(&["c"]), &Unreproduced::default(), &Stats::default());
        assert!(none.is_err(), "the empty worker does not handshake");
        let none = differential_for(
            &Options {
                java: Some(dir.join("no-such-java")),
                ..with(&["java"])
            },
            &Unreproduced::default(),
            &Stats::default(),
        );
        assert!(none.is_err(), "no java to start");
        std::fs::remove_dir_all(&dir).expect("cleans up");
    }

    #[test]
    fn a_jvm_worker_gets_its_heap_and_no_core_dumps_in_a_clean_environment() {
        let path = Path::new("/w/bcprov/worker.args");
        let cmd = java_command(&Options::default(), path);
        assert_eq!(cmd.get_program(), "java");
        let argv: Vec<&std::ffi::OsStr> = cmd.get_args().collect();
        assert_eq!(
            argv,
            [
                "-Xmx1024m",
                "-XX:-CreateCoredumpOnCrash",
                "@/w/bcprov/worker.args"
            ]
        );
        for var in JVM_ENVIRONMENT {
            assert!(
                cmd.get_envs().any(|(k, v)| k == var && v.is_none()),
                "{var} is not removed"
            );
        }
        let unbounded = Options {
            memory_mib: 0,
            java: Some(PathBuf::from("/jdk/bin/java")),
            ..Options::default()
        };
        let cmd = java_command(&unbounded, path);
        assert_eq!(cmd.get_program(), "/jdk/bin/java");
        assert_eq!(cmd.get_args().count(), 2);
        // A sibling is its flavour's worker with one argument after the
        // argfile; the flavour gets none.
        let sibling = java_target_command(&unbounded, "bcprov+received-tbs", path);
        let argv: Vec<&std::ffi::OsStr> = sibling.get_args().collect();
        assert_eq!(
            argv,
            [
                "-XX:-CreateCoredumpOnCrash",
                "@/w/bcprov/worker.args",
                "--verify=received-tbs"
            ]
        );
        assert_eq!(
            java_target_command(&unbounded, "bcprov", path)
                .get_args()
                .count(),
            2
        );
    }

    /// A JVM worker's rejects of class Other are counted (the BouncyCastle
    /// adapter gives that class to unchecked exceptions only); other targets
    /// count none.
    #[test]
    fn the_rejects_of_a_jvm_worker_by_an_unchecked_exception_are_counted() {
        use certfuzz_adapter::{Reject, Response};
        struct Answers(Handshake);
        impl Driver for Answers {
            fn handshake(&self) -> &Handshake {
                &self.0
            }
            fn run_gated(
                &mut self,
                batch: &[Request<'_>],
                _: &[Option<Requirement>],
            ) -> Vec<Outcome> {
                let reject = |class, detail: &str| {
                    Outcome::Returned(Verdict::Reject(Reject {
                        class,
                        detail: detail.to_owned(),
                    }))
                };
                [
                    reject(RejectClass::Other, "java.lang.IllegalStateException: x"),
                    reject(
                        RejectClass::Encoding,
                        "java.security.cert.CertificateException",
                    ),
                    Outcome::Returned(Verdict::Accept(Response::Verified)),
                    reject(RejectClass::Other, "java.lang.IllegalArgumentException"),
                ]
                .into_iter()
                .take(batch.len())
                .collect()
            }
        }
        let stats = Stats::default();
        let verify = Request::Verify {
            cert: b"x",
            issuer_spki: b"y",
        };
        for (name, jvm) in [("bcprov", true), ("openssl", false)] {
            let mut driver = Measured {
                inner: Box::new(Answers(handshake(name))),
                stats: Rc::clone(&stats),
                jvm,
            };
            driver.run_gated(&[verify; 4], &[None, None, None, None]);
            driver.run_gated(&[verify], &[None]);
        }
        assert_eq!(stats.borrow()["bcprov"].unchecked, Some(3));
        assert_eq!(stats.borrow()["openssl"].unchecked, None);
        let text = render_stats(&stats, Duration::from_secs(1), 1);
        assert!(text.contains("5 requests"), "{text}");
        assert!(
            text.contains(", 3 rejects by an unchecked exception\n"),
            "{text}"
        );
        assert_eq!(text.matches("unchecked").count(), 1, "{text}");
    }

    #[test]
    fn describes_no_targets_as_empty() {
        assert_eq!(describe(&[]), "");
    }

    #[test]
    fn reads_every_flag() {
        let o = Options::parse(args(&[
            "--profile",
            "br-leaf",
            "--kind",
            "ecdsa-p256",
            "--violations",
            "never",
            "--seed",
            "7",
            "--cases",
            "9",
            "--show-choices",
        ]))
        .expect("parses");
        assert_eq!(o.profile, "br-leaf");
        assert_eq!(o.kind.config_name(), "ecdsa-p256");
        assert_eq!((o.violations.as_str(), o.seed, o.cases), ("never", 7, 9));
        assert!(o.show_choices);
        assert_eq!(Options::parse(args(&[])), Ok(Options::default()));
    }

    #[test]
    fn refuses_what_it_cannot_read() {
        for bad in [
            &["--seed"][..],
            &["--seed", "x"],
            &["--cases", "-1"],
            &["--kind", "rot13"],
            &["--violations", "sometimes"],
            &["--cases", "1", "extra"],
            &["--format"],
            &["--der-out"],
        ] {
            assert!(Options::parse(args(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_profile_that_the_key_kind_does_not_suit_is_an_error() {
        let o =
            Options::parse(args(&["--profile", "br-leaf", "--kind", "ed25519"])).expect("flags");
        assert!(o.profile().is_err());
        let o = Options::parse(args(&["--profile", "nope"])).expect("flags");
        assert!(o.profile().is_err());
        assert!(Options::default().profile().is_ok());
    }

    #[test]
    fn the_policy_critical_option_follows_the_profile_id() {
        let off = |profile: &str| {
            Options::parse(args(&["--profile", profile]))
                .expect("flags")
                .profile()
        };
        let profile = off("rfc5280;policy-critical=off").expect("a profile");
        assert!(profile.config().ends_with(";policy-critical=off"));
        assert!(off("rfc5280").is_ok());
        for bad in [
            "rfc5280;policy-critical=on",
            "rfc5280;policy-critical",
            "rfc5280;violations=never",
            "rfc5280;",
            "rfc5280;policy-critical=off;",
            "br-leaf;policy-critical=off",
        ] {
            let message = off(bad).err().expect(bad);
            assert!(message.contains(&format!("{bad:?}")), "{message}");
        }
    }

    #[test]
    fn an_entry_past_the_end_is_a_configuration_error() {
        let o = Options::parse(args(&["--violations", "entry=999999"])).expect("flags");
        let message = o.profile().err().expect("refused");
        assert!(message.contains("out of range"), "{message}");
        let o = Options::parse(args(&["--violations", "entry=0"])).expect("flags");
        assert!(o.profile().is_ok());
    }

    #[test]
    fn a_panic_that_no_replay_reproduces_is_noted_and_rendered() {
        use certfuzz_adapter::Response;
        /// Panics when it gets two requests at once.
        struct Stateful;
        impl Adapter for Stateful {
            fn handshake(&self) -> Handshake {
                let mut capabilities = Capabilities::default();
                capabilities.ops.insert(Op::Verify);
                capabilities
                    .sig_algs
                    .insert((Op::Verify, certfuzz_adapter::SigAlg::Ed25519), None);
                Handshake {
                    capabilities,
                    ..handshake("stateful")
                }
            }
            fn run(&mut self, batch: &[Request<'_>], out: &mut Vec<Verdict>) {
                assert!(batch.len() < 2, "needs the earlier requests");
                out.extend(batch.iter().map(|_| Verdict::Accept(Response::Verified)));
            }
        }
        let unreproduced = Unreproduced::default();
        let factory: Factory = Box::new(|| Box::new(Stateful));
        let mut driver = InProcessDriver {
            driver: InProcess::new(factory).expect("valid"),
            unreproduced: Rc::clone(&unreproduced),
        };
        assert_eq!(render_unreproduced(&unreproduced), "");
        let verify = Request::Verify {
            cert: b"x",
            issuer_spki: b"y",
        };
        let outcomes = driver.run_gated(&[verify, verify], &[None, None]);
        assert!(outcomes.iter().all(|o| matches!(o, Outcome::Returned(_))));
        let text = render_unreproduced(&unreproduced);
        assert!(text.contains("stateful: 1 batches"), "{text}");
        assert!(text.contains("needs the earlier requests"), "{text}");
    }

    #[test]
    fn webpki_rejects_the_conforming_cases_with_a_critical_policy_extension_and_no_others() {
        let profile =
            profile_from_config("rfc5280;subject=ed25519;issuer=ed25519;violations=never")
                .expect("a profile");
        let pool = KeyPool::new(1);
        let (mut read, mut unread) = (0, 0);
        for seed in 1..=200 {
            let case = profile
                .generate(&mut TestCase::random(seed, Budget::default()), &pool)
                .expect("generates");
            let mut out = Vec::new();
            WebpkiAdapter.run(&[Request::Parse { der: &case.der }], &mut out);
            let accepted = matches!(out.as_slice(), [Verdict::Accept(_)]);
            assert_eq!(
                has_critical_policy_extension(&case.der),
                !accepted,
                "seed {seed}: {out:?}"
            );
            if accepted {
                read += 1;
            } else {
                unread += 1;
            }
        }
        assert!(read > 0 && unread > 0, "{read} read, {unread} not");
        assert!(!has_critical_policy_extension(b"not a certificate"));
    }

    #[test]
    fn a_small_run_reports_every_target() {
        // The first run of four conforming cases that x509-cert can read
        // ([`x509_cert_reads`]), so that no target may split: webpki's
        // reject of a critical policy extension is expected.
        let profile =
            profile_from_config("rfc5280;subject=ed25519;issuer=ed25519;violations=never")
                .expect("a profile");
        let seed = (1..=200)
            .find(|&seed| {
                let pool = KeyPool::new(seed);
                (seed..seed + 4).all(|case| {
                    profile
                        .generate(&mut TestCase::random(case, Budget::default()), &pool)
                        .is_ok_and(|c| x509_cert_reads(&c.der))
                })
            })
            .expect("no run of four readable cases from seeds 1 to 200");
        let options = Options {
            cases: 4,
            seed,
            violations: "never".to_owned(),
            ..Options::default()
        };
        let (names, report, _) = run(&options).expect("runs");
        assert_eq!(names.len(), 3);
        assert_eq!(report.cases, 4);
        let meta = RunMeta {
            handshakes: Vec::new(),
            profile: options.profile.clone(),
            seed: options.seed,
        };
        let text = render(&options, &meta, &report, false);
        assert!(text.contains("4 cases"), "{text}");
        assert!(text.contains("x509-parser"), "{text}");
        assert!(text.contains("divergences: 0 groups"), "{text}");
    }

    /// Case `i` of `certfuzz emit` is case `i` of `run`: the same options
    /// name the same seeds, pool and generator, so the same replay file and
    /// certificate. Cases that the profile makes no case for leave the same
    /// gaps.
    #[test]
    fn certfuzz_emit_writes_the_cases_that_run_runs() {
        let dir = std::env::temp_dir().join(format!("certfuzz-emit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let runs = [
            ("rfc5280", "ed25519", "random", 0),
            ("rfc5280;policy-critical=off", "ed25519", "never", 7),
            ("rfc5280", "ecdsa-p256", "random", 3),
            ("br-leaf", "ecdsa-p256", "random", 1),
        ];
        for (n, (profile, kind, violations, seed)) in runs.into_iter().enumerate() {
            let out = dir.join(n.to_string());
            let seed_text = seed.to_string();
            let emitted = certfuzz::cli::run(
                [
                    "emit",
                    "--out",
                    &out.display().to_string(),
                    "--profile",
                    profile,
                    "--kind",
                    kind,
                    "--violations",
                    violations,
                    "--seed",
                    &seed_text,
                    "--cases",
                    "40",
                ]
                .map(str::to_owned),
            )
            .expect("emits");
            let options = Options {
                profile: profile.to_owned(),
                kind: KeyKind::from_config_name(kind).expect("a kind"),
                violations: violations.to_owned(),
                seed,
                cases: 40,
                ..Options::default()
            };
            let mut differential =
                differential_for(&options, &Unreproduced::default(), &Stats::default())
                    .expect("targets");
            let mut ran = Vec::new();
            differential.run_profile_observed(
                options.profile().expect("a profile").as_ref(),
                &KeyPool::new(options.seed),
                options.seed,
                options.cases,
                |number, case, _| {
                    let text = replay_text(
                        &case.certfuzz_version,
                        &case.profile,
                        case.pool_seed,
                        &case.choices,
                    );
                    ran.push((number, text, case.der.clone()));
                },
            );
            assert!(!ran.is_empty(), "{profile}");
            for (number, text, der) in &ran {
                let stem = dir.join(n.to_string()).join(format!("{number:06}"));
                let read = |extension: &str| {
                    std::fs::read(stem.with_extension(extension)).expect("an emitted file")
                };
                assert_eq!(read("replay"), text.as_bytes(), "{profile} case {number}");
                assert_eq!(&read("der"), der, "{profile} case {number}");
            }
            let written = std::fs::read_dir(&out)
                .expect("lists")
                .filter(|e| {
                    e.as_ref()
                        .is_ok_and(|e| e.path().extension().is_some_and(|x| x == "replay"))
                })
                .count();
            assert_eq!(written, ran.len(), "{profile}: the same cases, no more");
            assert_eq!(
                emitted.stderr.lines().count(),
                40 - ran.len(),
                "{profile}: one note per case that was skipped"
            );
        }
        std::fs::remove_dir_all(&dir).expect("cleans up");
    }

    /// A row whose parse cell the matrix counts as relaxed in a case is one
    /// that `certfuzz emit` calls relaxed in the JSON of that case.
    #[test]
    fn the_relaxed_rows_of_an_emitted_case_are_those_of_the_matrix() {
        let dir = std::env::temp_dir().join(format!("certfuzz-relaxed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        certfuzz::cli::run(
            [
                "emit",
                "--out",
                &dir.display().to_string(),
                "--cases",
                "200",
            ]
            .map(str::to_owned),
        )
        .expect("emits");
        let (mut relaxed_cases, mut checked) = (0, 0);
        for index in 0..200 {
            let json = dir.join(format!("{index:06}.json"));
            let Ok(text) = std::fs::read_to_string(&json) else {
                continue;
            };
            let doc: serde_json::Value = serde_json::from_str(&text).expect("JSON");
            let options = Options {
                replay: Some(dir.join(format!("{index:06}.replay"))),
                matrix: Some(dir.join("matrix.json")),
                ..Options::default()
            };
            let matrix = run_with_matrix(&options)
                .expect("replays")
                .matrix
                .expect("a matrix");
            for row in doc["rows"].as_array().expect("rows") {
                let id = row["id"].as_str().expect("id");
                let counted = matrix.rows[id].cells.iter().any(|((_, op), cell)| {
                    *op == certfuzz::diff::MatrixOp::Parse && cell.counts.relaxed > 0
                });
                assert_eq!(
                    row["relaxed"].as_bool().expect("a flag") && counted,
                    counted,
                    "case {index}, row {id}: the matrix relaxes what the JSON does not"
                );
                relaxed_cases += usize::from(counted);
            }
            checked += 1;
        }
        assert!(checked > 100);
        assert!(relaxed_cases > 0, "no case of seed 0 is relaxed");
        std::fs::remove_dir_all(&dir).expect("cleans up");
    }

    /// An answer that the differential excuses is on a case whose
    /// `excused_without` (what `certfuzz emit` writes) names a feature that
    /// the target does not declare, and no case that names one is excused
    /// for a target that has it.
    #[test]
    fn every_excused_answer_is_on_a_case_that_names_the_missing_feature() {
        let options = Options {
            cases: 200,
            ..Options::default()
        };
        let mut differential =
            differential_for(&options, &Unreproduced::default(), &Stats::default())
                .expect("targets");
        let declared: BTreeMap<String, Vec<&'static str>> = differential
            .handshakes()
            .iter()
            .map(|h| {
                let features = h.capabilities.features.iter();
                (
                    h.name.clone(),
                    features.map(|f| certfuzz::diff::feature_name(*f)).collect(),
                )
            })
            .collect();
        let (mut excused, mut named) = (0, 0);
        differential.run_profile_observed(
            options.profile().expect("a profile").as_ref(),
            &KeyPool::new(options.seed),
            options.seed,
            options.cases,
            |_, case, result| {
                let without = certfuzz::diff::excused_without(case);
                named += usize::from(!without.is_empty());
                for target in &result.targets {
                    let lacks = without
                        .iter()
                        .any(|f| !declared[&target.target].contains(f));
                    if target.parse_excused || target.verify_excused {
                        excused += 1;
                        assert!(lacks, "{}: excused with {without:?}", target.target);
                    }
                    if !lacks {
                        assert!(!target.parse_excused && !target.verify_excused);
                    }
                }
            },
        );
        assert!(
            named > 0,
            "no case of seed 0 has a critical policy extension"
        );
        assert!(excused > 0, "no answer was excused");
    }

    #[test]
    fn an_exported_example_replays_to_the_same_certificate() {
        let dir = std::env::temp_dir().join(format!("certfuzz-export-{}", std::process::id()));
        let options = Options {
            cases: 200,
            seed: 1,
            ..Options::default()
        };
        let (_, report, _) = run(&options).expect("runs");
        let written = export(&dir, &report).expect("writes");
        assert!(written > 0, "a 200-case run has a divergence");
        let replay_file = dir.join("000.replay");
        let (_, again, _) = run(&Options {
            replay: Some(replay_file),
            ..Options::default()
        })
        .expect("replays");
        let der = std::fs::read(dir.join("000.der")).expect("the DER");
        let first = report
            .groups
            .values()
            .next()
            .and_then(|g| g.partitions.values().next())
            .expect("an example");
        assert_eq!(first.1.replay.der, der);
        assert_eq!(again.cases, 1);
        let replayed = again
            .groups
            .values()
            .next()
            .and_then(|g| g.partitions.values().next())
            .expect("the replay finds it again");
        assert_eq!(replayed.1.replay.der, der);
        std::fs::remove_dir_all(&dir).expect("cleans up");
    }

    #[test]
    fn a_verify_example_is_exported_with_its_issuer_spki() {
        let dir = std::env::temp_dir().join(format!("certfuzz-spki-{}", std::process::id()));
        let options = Options {
            cases: 300,
            seed: 1,
            ..Options::default()
        };
        let (_, report, _) = run(&options).expect("runs");
        let verify_groups = report
            .groups
            .iter()
            .filter(|(key, _)| key.kind == Kind::Split(Op::Verify))
            .count();
        assert!(verify_groups > 0, "a 300-case run has a verify split");
        let written = export(&dir, &report).expect("writes");
        let spkis = (0..written)
            .filter(|n| dir.join(format!("{n:03}.issuer.der")).exists())
            .count();
        let examples: usize = report.groups.values().map(|g| g.partitions.len()).sum();
        assert_eq!(written, examples);
        let verify_examples: usize = report
            .groups
            .iter()
            .filter(|(key, _)| {
                matches!(
                    key.kind,
                    Kind::Split(Op::Verify)
                        | Kind::Crash(Op::Verify)
                        | Kind::Timeout(Op::Verify)
                        | Kind::Resource(Op::Verify)
                        | Kind::Violation(Op::Verify, _)
                )
            })
            .map(|(_, g)| g.partitions.len())
            .sum();
        assert_eq!(spkis, verify_examples);
        std::fs::remove_dir_all(&dir).expect("cleans up");
    }

    #[test]
    fn only_a_replay_of_another_version_is_warned_about() {
        assert_eq!(version_note(None, "1"), None);
        assert_eq!(version_note(Some("1"), "1"), None);
        let note = version_note(Some("0.9"), "1").expect("a warning");
        assert!(note.contains("0.9") && note.contains('1'), "{note}");
    }

    #[test]
    fn a_replay_of_another_version_or_none_still_runs_the_case() {
        let dir = std::env::temp_dir().join(format!("certfuzz-versions-{}", std::process::id()));
        let options = Options {
            cases: 200,
            seed: 1,
            ..Options::default()
        };
        let (_, report, _) = run(&options).expect("runs");
        export(&dir, &report).expect("writes");
        let text = std::fs::read_to_string(dir.join("000.replay")).expect("the replay");
        assert!(text.starts_with("certfuzz_version="), "{text}");
        let der = |version: Option<&str>| {
            let kept: Vec<&str> = text
                .lines()
                .filter(|line| !line.starts_with("certfuzz_version="))
                .collect();
            let head = version.map_or(String::new(), |v| format!("certfuzz_version={v}\n"));
            let file = dir.join("variant.replay");
            std::fs::write(&file, format!("{head}{}\n", kept.join("\n"))).expect("writes");
            let (_, report, _) = run(&Options {
                replay: Some(file),
                ..Options::default()
            })
            .expect("replays");
            assert_eq!(report.cases, 1);
            report
                .groups
                .values()
                .flat_map(|g| g.partitions.values())
                .map(|(_, example)| example.replay.der.clone())
                .collect::<Vec<_>>()
        };
        let without = der(None);
        assert!(!without.is_empty());
        assert_eq!(der(Some("0.0.0-other")), without);
        std::fs::remove_dir_all(&dir).expect("cleans up");
    }

    #[test]
    fn cuts_long_text_at_a_character() {
        assert_eq!(cut("abcdef", 3), "abc...");
        assert_eq!(cut("abc", 3), "abc");
        assert_eq!(cut("ééé", 2), "éé...");
    }
}
