// SPDX-License-Identifier: Apache-2.0
//! The path differential of `certfuzz-run`: chain profiles, the BetterTLS
//! fixtures and the x509-limbo testcases through every target, the replay of
//! one path case from its configuration, the text report and the export.
//!
//! Owns the reading of a path profile from the options, the replay of a
//! path case (`chain;…` from its choices, `bettertls;…` from its
//! configuration alone, `limbo;id=…` from the testcase id) and the
//! rendering and export of a `PathReport`.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use certfuzz::diff::{
    Cause, Explanation, Matrix, MatrixOp, PathCaseResult, PathClass, PathDrift, PathFinding,
    PathGroup, PathGroupKey, PathKind, PathReport, Undetermined,
};
use certfuzz::engine::{Budget, Choice, Tail, TestCase};
use certfuzz::io::{ExternalPathCase, LIMBO_PROFILE as LIMBO, Limbo, read_limbo};
use certfuzz::pki::{
    BETTERTLS, CHAIN, ChainContext, ChainProfile, Expectation, KeyKind, KeyPool, PathCase,
    PeerName, Purpose, bettertls_case_from_config, bettertls_cases,
};
use certfuzz_adapter::Op;
use sha2::{Digest, Sha256};

use crate::{
    Options, PathLive, RunMeta, Stats, Unreproduced, choices_text, cut, differential_for,
    read_replay, replay_text, warn_version,
};

/// The profile id of the minimal chains with the default limits.
pub const CHAIN_PROFILE: &str = CHAIN;
/// The profile id of the Baseline Requirements chains with the default
/// limits.
pub const BR_CHAIN_PROFILE: &str = "br-chain";
/// The profile id of the BetterTLS explicit path-building cases.
pub const BETTERTLS_PROFILE: &str = BETTERTLS;

/// The profile id of the x509-limbo testcases.
pub const LIMBO_PROFILE: &str = LIMBO;
/// What follows `limbo;` in the profile that selects testcases by the prefix
/// of their id, and names one by its id in a replay.
const LIMBO_ID: &str = "limbo;id=";

/// What a path run generates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PathSource {
    /// Chains of a chain profile.
    Profile(ChainProfile),
    /// Every built BetterTLS case, with keys of this kind.
    BetterTls(KeyKind),
    /// The x509-limbo testcases whose id starts with the prefix.
    Limbo {
        /// The prefix of the ids; empty for every testcase.
        id_prefix: String,
    },
}

/// Whether `profile` (the `--profile` value) names a path run: `chain`,
/// `br-chain`, `bettertls`, a chain configuration (`chain;…`), `limbo` or
/// `limbo;id=PREFIX`.
#[must_use]
pub fn is_path_profile(profile: &str) -> bool {
    profile == BR_CHAIN_PROFILE
        || profile == BETTERTLS_PROFILE
        || profile == CHAIN_PROFILE
        || profile == LIMBO_PROFILE
        || profile.starts_with("chain;")
        || profile.starts_with(LIMBO_ID)
}

/// What the options' path profile generates: `chain` and `br-chain` with
/// the default limits and `--kind` for every entity, `bettertls` with
/// `--kind`, `limbo` with the testcases its id prefix selects, a chain
/// configuration as it says.
///
/// # Errors
///
/// The message of the configuration error.
pub fn path_source(options: &Options) -> Result<PathSource, String> {
    let kinds = vec![options.kind];
    match options.profile.as_str() {
        CHAIN_PROFILE => ChainProfile::new(kinds).map(PathSource::Profile),
        BR_CHAIN_PROFILE => ChainProfile::br(kinds).map(PathSource::Profile),
        BETTERTLS_PROFILE => Ok(PathSource::BetterTls(options.kind)),
        LIMBO_PROFILE => Ok(PathSource::Limbo {
            id_prefix: String::new(),
        }),
        limbo if limbo.starts_with(LIMBO_ID) => Ok(PathSource::Limbo {
            id_prefix: limbo[LIMBO_ID.len()..].to_owned(),
        }),
        config => ChainProfile::from_config(config).map(PathSource::Profile),
    }
    .map_err(|e| e.to_string())
}

/// The file the limbo testcases are read from: `--limbo`, else the file
/// `cargo xtask fetch-limbo` writes.
fn limbo_file(options: &Options) -> PathBuf {
    options.limbo.clone().unwrap_or_else(|| {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../target/limbo/limbo.json")
    })
}

/// The limbo testcases whose id starts with `id_prefix`, from the file the
/// options name.
fn read_limbo_file(options: &Options, id_prefix: &str) -> Result<Limbo, String> {
    let path = limbo_file(options);
    let json = std::fs::read(&path).map_err(|e| {
        format!(
            "{}: {e} (`cargo xtask fetch-limbo` downloads it)",
            path.display()
        )
    })?;
    read_limbo(&json, id_prefix).map_err(|e| format!("{}: {e}", path.display()))
}

/// The limbo testcase `id`, as an external case.
///
/// # Errors
///
/// A message when the file cannot be read or has no testcase of this id
/// that can run.
pub fn replay_limbo_case(options: &Options, id: &str) -> Result<ExternalPathCase, String> {
    read_limbo_file(options, id)?
        .cases
        .into_iter()
        .find(|case| case.id == id)
        .ok_or_else(|| format!("the limbo file has no testcase {id} that can run"))
}

/// The digest of the certificates of a pool, in order, that a replay file of
/// a limbo testcase records: SHA-256 over each certificate's length (eight
/// octets, big-endian) and bytes, in lowercase hexadecimal.
pub(crate) fn pool_digest(certs: &[Vec<u8>]) -> String {
    let mut hash = Sha256::new();
    for cert in certs {
        hash.update(u64::try_from(cert.len()).unwrap_or(u64::MAX).to_be_bytes());
        hash.update(cert);
    }
    hash.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Checks the digest that the replay file recorded against the
/// certificates of `case`, which the limbo file gives now: a different file
/// would otherwise replay another case under the same id. A file without the
/// digest (one written by hand) is not checked.
fn check_pool_digest(
    replay: &Path,
    recorded: Option<&str>,
    case: &ExternalPathCase,
) -> Result<(), String> {
    match recorded {
        Some(recorded) if recorded != pool_digest(&case.certs) => Err(format!(
            "{}: the certificates of testcase {} in the limbo file differ from those the replay was written for: it is another version of the corpus",
            replay.display(),
            case.id,
        )),
        _ => Ok(()),
    }
}

/// How many testcases of a limbo run were selected and which were not run,
/// by reason.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LimboCounts {
    /// The testcases the id prefix selected.
    pub selected: u64,
    /// The testcases that ran.
    pub run: u64,
    /// The testcases that did not, per reason, in the order of the reasons.
    pub skipped: Vec<(String, u64)>,
}

impl LimboCounts {
    fn of(limbo: &Limbo) -> Self {
        Self {
            selected: limbo.selected,
            run: u64::try_from(limbo.cases.len()).unwrap_or(u64::MAX),
            skipped: limbo.skipped.iter().map(|(s, n)| (s.name(), *n)).collect(),
        }
    }
}

/// One line: the testcases selected and run, and those skipped per reason.
#[must_use]
pub fn render_limbo(counts: &LimboCounts) -> String {
    let skipped: u64 = counts.skipped.iter().map(|(_, n)| n).sum();
    let reasons: Vec<String> = counts
        .skipped
        .iter()
        .map(|(reason, n)| format!("{reason} {n}"))
        .collect();
    let reasons = if reasons.is_empty() {
        String::new()
    } else {
        format!(": {}", reasons.join(", "))
    };
    format!(
        "limbo: {} testcases selected, {} run, {skipped} skipped{reasons}\n",
        counts.selected, counts.run
    )
}

/// The path case that `profile` (a [`PathCase::profile`]), the pool and
/// the choices make: a chain from its choices, a BetterTLS fixture from its
/// configuration alone.
///
/// # Errors
///
/// A message when the configuration is not one or the choices do not make
/// a case.
pub fn replay_path_case(
    profile: &str,
    pool: &KeyPool,
    choices: Vec<Choice>,
) -> Result<PathCase, String> {
    if profile.starts_with("bettertls;") {
        return bettertls_case_from_config(profile, pool).map_err(|e| e.to_string());
    }
    let chain = ChainProfile::from_config(profile).map_err(|e| e.to_string())?;
    let mut tc = TestCase::replay(choices, Tail::Simplest, Budget::default());
    chain
        .generate(&mut tc, pool)
        .map_err(|stop| format!("the replay does not generate a case: {stop:?}"))
}

/// Whether the replay file `text` is of a path case.
pub(crate) fn is_path_replay(text: &str) -> bool {
    text.lines()
        .find_map(|line| line.strip_prefix("profile="))
        .is_some_and(|p| {
            p.starts_with("chain;") || p.starts_with("bettertls;") || p.starts_with(LIMBO_ID)
        })
}

/// Runs the path differential the options describe: the cases of the path
/// profile, or the one case of [`Options::replay`].
///
/// # Errors
///
/// A message when the profile, a handshake or the replay file is refused.
pub fn run_path(
    options: &Options,
    unreproduced: &Unreproduced,
    stats: &Stats,
) -> Result<(Vec<String>, PathReport), String> {
    run_path_with_matrix(options, unreproduced, stats).map(|(names, report, _)| (names, report))
}

/// Like [`run_path`], and returns the results [`Matrix`] of the run if
/// [`Options::matrix`] asks for one. A BetterTLS run is named by its
/// profile and key kind, the number of a case is its place among the
/// fixtures, and a replay is case 0 of the seed of its pool.
///
/// # Errors
///
/// As [`run_path`].
pub fn run_path_with_matrix(
    options: &Options,
    unreproduced: &Unreproduced,
    stats: &Stats,
) -> Result<(Vec<String>, PathReport, Option<Matrix>), String> {
    run_path_live(options, unreproduced, stats).map(|run| (run.names, run.report, run.matrix))
}

/// What [`run_path_live`] returns.
pub struct PathRun {
    /// The targets, profile and seed.
    pub meta: RunMeta,
    /// The target names.
    pub names: Vec<String>,
    /// The report.
    pub report: PathReport,
    /// The results matrix, if [`Options::matrix`] asked for one.
    pub matrix: Option<Matrix>,
    /// The targets, source and key pool of the run, if [`Options::shrink`]
    /// asks for the new causes to be shrunk.
    pub live: Option<PathLive>,
    /// For a limbo run, how many testcases ran and which were skipped.
    pub limbo: Option<LimboCounts>,
}

/// Like [`run_path_with_matrix`], and keeps the targets of the run running
/// if [`Options::shrink`] asks for the new causes to be shrunk.
///
/// # Errors
///
/// As [`run_path`].
pub fn run_path_live(
    options: &Options,
    unreproduced: &Unreproduced,
    stats: &Stats,
) -> Result<PathRun, String> {
    let mut differential = differential_for(options, unreproduced, stats)?;
    // x509-parser and x509-cert have no path validation: they would count
    // every case as gated.
    differential.retain(|h| h.capabilities.ops.contains(&Op::Path));
    if differential.names().is_empty() {
        return Err("--targets selects no target that declares the path operation".to_owned());
    }
    let handshakes = differential.handshakes();
    let new_matrix = |profile: &str, seed: u64| {
        options
            .wants_matrix()
            .then(|| Matrix::new(profile, seed, &handshakes))
    };
    if let Some(path) = &options.replay {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let file = read_replay(&text)?;
        if let Some(id) = file.profile.strip_prefix(LIMBO_ID) {
            let case = replay_limbo_case(options, id)?;
            check_pool_digest(path, file.certs_sha256.as_deref(), &case)?;
            warn_version(path, file.certfuzz_version.as_deref(), certfuzz::VERSION);
            let mut report = PathReport::new(&differential.names());
            let result = differential
                .run_external_cases(std::slice::from_ref(&case))
                .remove(0);
            report.add(&result);
            let mut matrix = new_matrix(&file.profile, 0);
            if let Some(matrix) = &mut matrix {
                matrix.add_external(0, &case, &result);
            }
            return Ok(PathRun {
                meta: RunMeta {
                    handshakes: differential.handshakes(),
                    profile: file.profile.clone(),
                    seed: 0,
                },
                names: differential.names(),
                report,
                matrix,
                live: None,
                limbo: None,
            });
        }
        let pool_seed = file.pool_seed;
        let case = replay_path_case(&file.profile, &KeyPool::new(pool_seed), file.choices)?;
        warn_version(
            path,
            file.certfuzz_version.as_deref(),
            &case.certfuzz_version,
        );
        let mut report = PathReport::new(&differential.names());
        let result = differential.run_path_case(&case);
        report.add(&result);
        let mut matrix = new_matrix(&case.profile, pool_seed);
        if let Some(matrix) = &mut matrix {
            matrix.add_path(0, &case, &result);
        }
        return Ok(PathRun {
            meta: RunMeta {
                handshakes: differential.handshakes(),
                profile: case.profile.clone(),
                seed: pool_seed,
            },
            names: differential.names(),
            report,
            matrix,
            live: None,
            limbo: None,
        });
    }
    let pool = KeyPool::new(options.seed);
    let source = path_source(options)?;
    let mut limbo_counts = None;
    let (report, matrix) = match &source {
        PathSource::Profile(profile) => {
            let mut matrix = new_matrix(&profile.config(), options.seed);
            let report = differential.run_chain_profile_observed(
                profile,
                &pool,
                options.seed,
                options.cases,
                |number, case, result| {
                    if let Some(matrix) = &mut matrix {
                        matrix.add_path(number, case, result);
                    }
                },
            );
            (report, matrix)
        }
        PathSource::BetterTls(kind) => {
            let kind = *kind;
            let cases: Vec<PathCase> = bettertls_cases(&pool, kind)
                .map_err(|stop| format!("the BetterTLS cases do not build: {stop:?}"))?
                .into_iter()
                .map(|(_, _, case)| case)
                .collect();
            let mut matrix = new_matrix(
                &format!("{BETTERTLS_PROFILE};kind={}", kind.config_name()),
                options.seed,
            );
            let mut report = PathReport::new(&differential.names());
            let results = differential.run_path_cases(&cases);
            for ((case, result), number) in cases.iter().zip(results).zip(0_u64..) {
                report.add(&result);
                if let Some(matrix) = &mut matrix {
                    matrix.add_path(number, case, &result);
                }
            }
            (report, matrix)
        }
        PathSource::Limbo { id_prefix } => {
            let limbo = read_limbo_file(options, id_prefix)?;
            for (id, reason) in &limbo.unreadable {
                eprintln!("certfuzz-run: limbo testcase {id} is unreadable: {reason}");
            }
            limbo_counts = Some(LimboCounts::of(&limbo));
            let mut matrix = new_matrix(&options.profile, options.seed);
            let report =
                differential.run_external_cases_observed(&limbo.cases, |number, case, result| {
                    if let Some(matrix) = &mut matrix {
                        matrix.add_external(number, case, result);
                    }
                });
            (report, matrix)
        }
    };
    let names = differential.names();
    let meta = RunMeta {
        handshakes: differential.handshakes(),
        profile: options.profile.clone(),
        seed: options.seed,
    };
    let live = options.shrink.then(|| PathLive {
        differential,
        source,
        pool,
    });
    Ok(PathRun {
        meta,
        names,
        report,
        matrix,
        live,
        limbo: limbo_counts,
    })
}

pub(crate) fn kind_text(kind: &PathKind) -> String {
    match kind {
        PathKind::Split => "split path".to_owned(),
        PathKind::VsExpectation => "path vs expectation".to_owned(),
        PathKind::InvalidChain => "invalid chain".to_owned(),
        PathKind::ModelMismatch => "model mismatch".to_owned(),
        PathKind::Crash => "crash path".to_owned(),
        PathKind::Timeout => "timeout path".to_owned(),
        PathKind::Resource => "resource path".to_owned(),
        PathKind::Violation(text) => format!("violation path: {text}"),
    }
}

/// The text of a class: its name in the library, and for a model that cannot
/// tell the reason in words.
fn class_text(class: PathClass) -> &'static str {
    match class {
        PathClass::ModelUndetermined(Undetermined::SeveralAnchors) => {
            "model-undetermined (several matching anchors)"
        }
        PathClass::ModelUndetermined(Undetermined::LeafIsAnchor) => {
            "model-undetermined (the leaf is an anchor)"
        }
        PathClass::ModelUndetermined(Undetermined::ComparisonBudget) => {
            "model-undetermined (name-constraint comparisons may run out)"
        }
        PathClass::ModelUndetermined(Undetermined::SearchBound) => {
            "model-undetermined (the search passes the nodes the model walks)"
        }
        PathClass::ModelUndetermined(Undetermined::ReEncoding) => {
            "model-undetermined (a signature over a TBS BC may not re-encode back)"
        }
        PathClass::ModelUndetermined(Undetermined::NameOrKeyUsageForm) => {
            "model-undetermined (names equal only canonically, or a keyUsage violation)"
        }
        PathClass::ModelUndetermined(Undetermined::CertificateViolation) => {
            "model-undetermined (a certificate violation the library may enforce)"
        }
        other => other.name(),
    }
}

/// `UNEXPLAINED`, `expected: ` and the classes, or `feature-only (…): `
/// and the classes.
#[must_use]
pub fn explanation_text(explanation: &Explanation) -> String {
    match explanation {
        Explanation::Unexplained => "UNEXPLAINED".to_owned(),
        Explanation::Expected(classes) => {
            let names: Vec<&str> = classes.iter().map(|&c| class_text(c)).collect();
            format!("expected: {}", names.join(", "))
        }
        Explanation::FeatureOnly(classes) => {
            let names: Vec<&str> = classes.iter().map(|&c| class_text(c)).collect();
            format!(
                "feature-only (no model of the target): {}",
                names.join(", ")
            )
        }
    }
}

pub(crate) fn expected_text(expected: &Expectation) -> String {
    match expected {
        Expectation::Reachable(path) => format!("reachable {}", indices(path)),
        Expectation::Unreachable(labels) => {
            let ids: Vec<&str> = labels.iter().map(|l| l.id).collect();
            format!("unreachable {}", ids.join(","))
        }
    }
}

fn indices(list: &[u32]) -> String {
    list.iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

fn describe_group(out: &mut String, key: &PathGroupKey, group: &PathGroup, full: bool) {
    let _ = writeln!(
        out,
        "  {:>6}  {} [{}]\n          labels: {}",
        group.count,
        kind_text(&key.kind),
        explanation_text(&key.explanation),
        key.labels.join(", ")
    );
    for (partition, (count, example)) in &group.partitions {
        let classes = partition.iter().map(|(_, c)| *c).max().map_or(0, |m| m + 1);
        let _ = writeln!(out, "          {count} with");
        for class in 0..classes {
            let side: Vec<&str> = partition
                .iter()
                .filter(|(_, c)| *c == class)
                .map(|(t, _)| t.as_str())
                .collect();
            let _ = writeln!(out, "            class {class}: {}", side.join(", "));
        }
        let replay = &example.replay;
        let _ = writeln!(
            out,
            "            example: profile {} pool_seed {} choices {} expected {}",
            replay.profile,
            replay.pool_seed,
            replay.choices.len(),
            expected_text(&replay.expected)
        );
        if full {
            let _ = writeln!(
                out,
                "            choices: {}",
                choices_text(&replay.choices)
            );
        }
        for t in &example.targets {
            let shim = if t.adapter_reject {
                " [made by the adapter, not the library]"
            } else {
                ""
            };
            let breaks = if t.chain_breaks.is_empty() {
                String::new()
            } else {
                format!(" breaks {}", t.chain_breaks.join(","))
            };
            let why = t
                .explanation
                .as_ref()
                .map_or(String::new(), |e| format!(" [{}]", explanation_text(e)));
            let _ = writeln!(
                out,
                "              {}: {}{shim}{breaks}{why}",
                t.target,
                cut(&t.observed.describe(), 160)
            );
        }
    }
}

/// The text report of a path run.
#[must_use]
pub fn render_path(options: &Options, meta: &RunMeta, report: &PathReport, full: bool) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "path profile {}{} seed {}: {} cases ({} not generated)",
        meta.profile,
        crate::run_kind(options, meta).map_or(String::new(), |kind| format!(" kind {kind}")),
        meta.seed,
        report.cases,
        report.ungenerated
    );
    let _ = writeln!(out, "targets:");
    for t in &report.targets {
        let s = &t.path;
        let _ = writeln!(
            out,
            "  {:<28} path   accept {} reject {} skipped {} crash {} timeout {} resource {} violation {} not run {}",
            t.target,
            s.accept,
            s.reject,
            s.skipped,
            s.crash,
            s.timeout,
            s.resource,
            s.violation,
            s.not_run
        );
    }
    let sections: [(&str, Vec<_>); 6] = [
        ("unexplained divergences", report.unexplained().collect()),
        (
            "model mismatches (verdict as expected, but not the model's verdict or reason)",
            report.model_mismatches().collect(),
        ),
        (
            "flagged divergences (feature-only or model undetermined)",
            report.flagged().collect(),
        ),
        (
            "explained divergences",
            report
                .divergences()
                .filter(|(k, _)| {
                    k.explanation != Explanation::Unexplained && !k.explanation.is_flagged()
                })
                .collect(),
        ),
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

/// Per target of a path run: what it answered and how many of its own
/// findings (against the expectation, invalid chains, crashes,
/// violations) there are of each kind and explanation, one line each.
#[must_use]
pub fn render_path_stats(report: &PathReport) -> String {
    let mut out = String::new();
    for t in &report.targets {
        let mut kinds: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
        for (key, group) in &report.groups {
            if key.kind == PathKind::Split {
                continue;
            }
            for (partition, (count, _)) in &group.partitions {
                if partition.iter().any(|(name, _)| *name == t.target) {
                    let name = format!(
                        "{} [{}]",
                        kind_text(&key.kind),
                        explanation_text(&key.explanation)
                    );
                    *kinds.entry(name).or_insert(0) += count;
                }
            }
        }
        let kinds: Vec<String> = kinds.iter().map(|(k, n)| format!("{k} {n}")).collect();
        let _ = writeln!(
            out,
            "  {:<28} path accept {} reject {} gated {}; {}",
            t.target,
            t.path.accept,
            t.path.reject,
            t.path.skipped,
            if kinds.is_empty() {
                "no findings".to_owned()
            } else {
                kinds.join(", ")
            }
        );
    }
    out
}

fn context_lines(out: &mut String, context: &ChainContext) {
    let _ = writeln!(out, "time={}", context.time);
    let purpose = context.purpose.map_or("", |p| match p {
        Purpose::ServerAuth => "server-auth",
        Purpose::ClientAuth => "client-auth",
        Purpose::Any => "any",
    });
    let _ = writeln!(out, "purpose={purpose}");
    let peer = match &context.peer_name {
        None => String::new(),
        Some(PeerName::Dns(name)) => format!("dns:{}", String::from_utf8_lossy(name)),
        Some(PeerName::Ip(octets)) => format!("ip:{}", hex(octets)),
        Some(PeerName::Email(address)) => format!("email:{}", String::from_utf8_lossy(address)),
    };
    let _ = writeln!(out, "peer_name={peer}");
    let _ = writeln!(
        out,
        "max_depth={}",
        context.max_depth.map_or(String::new(), |d| d.to_string())
    );
    let policy = context.policy.as_ref().map_or(String::new(), |p| {
        let initial: Vec<String> = p.initial.iter().map(|oid| hex(oid)).collect();
        format!(
            "initial={} explicit={} inhibit_any={} inhibit_map={}",
            initial.join(","),
            p.explicit,
            p.inhibit_any,
            p.inhibit_map
        )
    });
    let _ = writeln!(out, "policy={policy}");
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The sidecar of an exported path example: one `key=value` line each for
/// the finding, the lists, the context, the expectation, every
/// certificate's labels and every target's answer.
fn sidecar(key: &PathGroupKey, example: &PathFinding) -> String {
    let replay = &example.replay;
    let mut out = String::new();
    let _ = writeln!(out, "finding={}", kind_text(&key.kind));
    let _ = writeln!(out, "explanation={}", explanation_text(&key.explanation));
    let _ = writeln!(out, "labels={}", key.labels.join(","));
    let _ = writeln!(out, "leaf={}", replay.leaf);
    let _ = writeln!(out, "intermediates={}", indices(&replay.intermediates));
    let _ = writeln!(out, "anchors={}", indices(&replay.anchors));
    context_lines(&mut out, &replay.context);
    let _ = writeln!(out, "expected={}", expected_text(&replay.expected));
    for (at, labels) in replay.cert_labels.iter().enumerate() {
        let _ = writeln!(out, "cert.{at}.labels={}", labels.join(","));
    }
    for t in &example.targets {
        let _ = writeln!(
            out,
            "target.{}={}{}{}",
            t.target,
            t.observed.describe(),
            if t.chain_breaks.is_empty() {
                String::new()
            } else {
                format!(" breaks {}", t.chain_breaks.join(","))
            },
            t.explanation
                .as_ref()
                .map_or(String::new(), |e| format!(" [{}]", explanation_text(e)))
        );
    }
    out
}

/// What each target did with a path case, one line per target, with what
/// the differential found about it (the kind of finding and its
/// explanation).
pub(crate) fn path_answer_lines(result: &PathCaseResult) -> Vec<String> {
    result
        .targets
        .iter()
        .map(|target| {
            let findings: Vec<String> = result
                .findings
                .iter()
                .filter(|f| f.targets.iter().any(|t| t.target == target.target))
                .map(|f| {
                    format!(
                        "{}: {}",
                        kind_text(&f.kind),
                        explanation_text(&f.explanation)
                    )
                })
                .collect();
            let notes = if findings.is_empty() {
                String::new()
            } else {
                format!(" [{}]", findings.join("; "))
            };
            format!(
                "{} path: {}{notes}",
                target.target,
                target.observed.describe()
            )
        })
        .collect()
}

/// The `new-<i>.case.txt` of a shrunk path cause: the cause, the leaf, the
/// intermediates and anchors, the context, the expectation, every
/// certificate's labels and every target's answer, as one `key=value` line
/// each (the layout of the sidecar of an exported finding).
pub(crate) fn shrunk_sidecar(
    cause: &Cause,
    case: &PathCase,
    drift: &[PathDrift],
    answers: &[String],
) -> String {
    let op = match cause.op {
        MatrixOp::Parse => "parse",
        MatrixOp::Verify => "verify",
        MatrixOp::Path => "path",
    };
    let mut out = String::new();
    let _ = writeln!(
        out,
        "cause={} {op} {} {}",
        cause.target,
        cause.row,
        cause.flag.name()
    );
    let _ = writeln!(out, "leaf={}", case.leaf);
    let _ = writeln!(out, "intermediates={}", indices(&case.intermediates));
    let _ = writeln!(out, "anchors={}", indices(&case.anchors));
    context_lines(&mut out, &case.context);
    let _ = writeln!(out, "expected={}", expected_text(&case.expected));
    for (at, labels) in case.labels.iter().enumerate() {
        let ids: Vec<&str> = labels.iter().map(|l| l.id).collect();
        let _ = writeln!(out, "cert.{at}.labels={}", ids.join(","));
    }
    let context: Vec<&str> = case.context_labels.iter().map(|l| l.id).collect();
    let _ = writeln!(out, "context.labels={}", context.join(","));
    for d in drift {
        let _ = writeln!(
            out,
            "drift.{}={} -> {}",
            d.target,
            d.before.name(),
            d.after.name()
        );
    }
    for line in answers {
        let _ = writeln!(out, "answer={line}");
    }
    out
}

/// Writes, for the example of every partition of every group of `report`,
/// a replay file (`NNN.replay`, which `replay` reads), every certificate
/// of the pool (`NNN.K.der`, K its index) and a sidecar (`NNN.case.txt`:
/// the finding, the leaf, intermediates and anchors, the context, the
/// expectation, each certificate's labels and each target's answer) to
/// `dir`, which is created. Returns how many examples were written.
///
/// # Errors
///
/// The message of the failed file operation.
pub fn export_path(dir: &Path, report: &PathReport) -> Result<usize, String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut count = 0;
    for (key, group) in &report.groups {
        for (_, example) in group.partitions.values() {
            let name = format!("{count:03}");
            let replay = &example.replay;
            let mut text = replay_text(
                &replay.certfuzz_version,
                &replay.profile,
                replay.pool_seed,
                &replay.choices,
            );
            if replay.profile.starts_with(LIMBO_ID) {
                let _ = writeln!(text, "certs_sha256={}", pool_digest(&replay.certs));
            }
            let mut files = vec![
                (format!("{name}.replay"), text.into_bytes()),
                (
                    format!("{name}.case.txt"),
                    sidecar(key, example).into_bytes(),
                ),
            ];
            for (at, der) in replay.certs.iter().enumerate() {
                files.push((format!("{name}.{at}.der"), der.clone()));
            }
            for (file, bytes) in files {
                let path = dir.join(file);
                std::fs::write(&path, bytes).map_err(|e| format!("{}: {e}", path.display()))?;
            }
            count += 1;
        }
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use certfuzz::pki::bettertls_cases;

    #[test]
    fn the_pool_digest_depends_on_the_order_and_the_boundaries_of_the_certificates() {
        let a = vec![b"ab".to_vec(), b"c".to_vec()];
        assert_eq!(pool_digest(&a), pool_digest(&a.clone()));
        assert_ne!(
            pool_digest(&a),
            pool_digest(&[b"a".to_vec(), b"bc".to_vec()])
        );
        assert_ne!(
            pool_digest(&a),
            pool_digest(&[b"c".to_vec(), b"ab".to_vec()])
        );
        assert_eq!(pool_digest(&a).len(), 64);
    }

    #[test]
    fn path_profiles_are_told_from_the_others() {
        for profile in [
            "chain",
            "br-chain",
            "bettertls",
            "limbo",
            "limbo;id=webpki::",
            "chain;depth-max=1;defects-max=0;extras-max=0;kinds=ed25519",
        ] {
            assert!(is_path_profile(profile), "{profile}");
        }
        for profile in [
            "rfc5280",
            "br-leaf",
            "chains",
            "bettertls;graph=X",
            "limbos",
            "limbo;kind=x",
        ] {
            assert!(!is_path_profile(profile), "{profile}");
        }
    }

    #[test]
    fn a_path_profile_reads_its_kinds_and_limits() {
        let options = |profile: &str| Options {
            profile: profile.to_owned(),
            kind: KeyKind::Ed25519,
            ..Options::default()
        };
        let Ok(PathSource::Profile(chain)) = path_source(&options("chain")) else {
            panic!("chain");
        };
        assert_eq!(
            chain,
            ChainProfile::new(vec![KeyKind::Ed25519]).expect("kinds")
        );
        let p256 = KeyKind::Ecdsa(certfuzz::pki::Curve::P256);
        let Ok(PathSource::Profile(br)) = path_source(&Options {
            kind: p256,
            ..options("br-chain")
        }) else {
            panic!("br-chain");
        };
        assert_eq!(br, ChainProfile::br(vec![p256]).expect("kinds"));
        let config = "chain;depth-max=1;defects-max=0;extras-max=3;kinds=ed25519,ecdsa-p256";
        let Ok(PathSource::Profile(from)) = path_source(&options(config)) else {
            panic!("config");
        };
        assert_eq!(from.config(), config);
        assert_eq!(
            path_source(&options("bettertls")),
            Ok(PathSource::BetterTls(KeyKind::Ed25519))
        );
        assert!(
            path_source(&options(
                "chain;depth-max=99;defects-max=0;extras-max=0;kinds=ed25519"
            ))
            .is_err()
        );
        // The Baseline Requirements allow no Ed25519 key.
        assert!(path_source(&options("br-chain")).is_err());
    }

    #[test]
    fn the_limbo_profile_selects_testcases_by_the_prefix_of_their_id() {
        let source = |profile: &str| {
            path_source(&Options {
                profile: profile.to_owned(),
                ..Options::default()
            })
        };
        let limbo = |id_prefix: &str| {
            Ok(PathSource::Limbo {
                id_prefix: id_prefix.to_owned(),
            })
        };
        assert_eq!(source("limbo"), limbo(""));
        assert_eq!(source("limbo;id="), limbo(""));
        assert_eq!(source("limbo;id=webpki::eku::"), limbo("webpki::eku::"));
        assert!(is_path_replay("profile=limbo;id=a::b\npool_seed=0\n"));
        assert!(!is_path_replay("profile=rfc5280\npool_seed=0\n"));
    }

    #[test]
    fn the_limbo_counts_say_what_was_skipped_and_why() {
        let counts = LimboCounts {
            selected: 9,
            run: 5,
            skipped: vec![("crl".to_owned(), 1), ("feature pedantic-x".to_owned(), 3)],
        };
        assert_eq!(
            render_limbo(&counts),
            "limbo: 9 testcases selected, 5 run, 4 skipped: crl 1, feature pedantic-x 3\n"
        );
        let none = LimboCounts {
            selected: 2,
            run: 2,
            skipped: Vec::new(),
        };
        assert_eq!(
            render_limbo(&none),
            "limbo: 2 testcases selected, 2 run, 0 skipped\n"
        );
    }

    /// A chain is made again from its configuration and choices, a
    /// fixture from its configuration alone, byte for byte.
    #[test]
    fn chains_and_fixtures_replay_from_their_configuration() {
        let pool = KeyPool::new(7);
        for config in [
            "chain;depth-max=4;defects-max=2;extras-max=2;kinds=ed25519,ecdsa-p256",
            "chain;profile=br;depth-max=4;defects-max=2;extras-max=2;kinds=ecdsa-p256",
        ] {
            let profile = ChainProfile::from_config(config).expect("a profile");
            for seed in 0..20 {
                let case = profile
                    .generate(&mut TestCase::random(seed, Budget::default()), &pool)
                    .expect("generates");
                let again =
                    replay_path_case(&case.profile, &pool, case.choices.clone()).expect("replays");
                assert_eq!(again, case, "{config} seed {seed}");
            }
        }
        for (_, _, case) in bettertls_cases(&pool, KeyKind::Ed25519).expect("builds") {
            let again = replay_path_case(&case.profile, &pool, Vec::new()).expect("replays");
            assert_eq!(again, case, "{}", case.profile);
        }
        assert!(replay_path_case("rfc5280;subject=ed25519", &pool, Vec::new()).is_err());
    }
}
