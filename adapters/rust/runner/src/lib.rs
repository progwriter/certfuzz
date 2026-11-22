// SPDX-License-Identifier: Apache-2.0
//! `certfuzz-rust`: runs the parse and verify differential over the Rust
//! stack adapters.
//!
//! Owns the list of registered targets, the adapters from
//! `certfuzz::host::InProcess` and `certfuzz::host::process::Process` to
//! `certfuzz::diff::Host`, the command line
//! and the text report. Wiring this into `certfuzz::cli::run` waits for that
//! function to exist; the adapters are added to [`targets`] as they land.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use certfuzz::diff::{Differential, Group, GroupKey, Host, Kind, Report, Requirement};
use certfuzz::engine::{Budget, Choice, Tail, TestCase};
use certfuzz::host::InProcess;
use certfuzz::host::process::Process;
use certfuzz::pki::{KeyKind, KeyPool, Profile, profile_from_config};
use certfuzz_adapter_webpki::WebpkiTarget;
use certfuzz_adapter_x509_cert::X509CertTarget;
use certfuzz_adapter_x509_parser::X509ParserTarget;
use certfuzz_target::{Handshake, Op, Outcome, Request, Target};

/// A factory of one adapter, which the host calls again to rebuild it after
/// a crash.
pub type Factory = Box<dyn FnMut() -> Box<dyn Target>>;

/// The factories of the adapters built into this binary.
#[must_use]
pub fn factories() -> Vec<Factory> {
    vec![
        Box::new(|| Box::new(WebpkiTarget)),
        Box::new(|| Box::new(X509ParserTarget)),
        Box::new(|| Box::new(X509CertTarget)),
    ]
}

/// The adapters built into this binary.
#[must_use]
pub fn targets() -> Vec<Box<dyn Target>> {
    factories().into_iter().map(|mut f| f()).collect()
}

/// The panics that a replay did not reproduce (see
/// [`InProcess::unreproduced`]), by target: how many batches and the first
/// panic. The outcomes of those batches say the targets returned, so this
/// is the only trace of them.
pub type Unreproduced = Rc<RefCell<BTreeMap<String, (u64, String)>>>;

/// An in-process host seen as a `diff::Host`.
pub struct Hosted {
    host: InProcess<Factory>,
    unreproduced: Unreproduced,
}

impl Host for Hosted {
    fn handshake(&self) -> &Handshake {
        self.host.handshake()
    }

    fn run_gated(
        &mut self,
        batch: &[Request<'_>],
        requirements: &[Option<Requirement>],
    ) -> Vec<Outcome> {
        let outcomes = self.host.run_gated(batch, requirements);
        if let Some(detail) = self.host.unreproduced() {
            let name = self.host.handshake().name.clone();
            let mut notes = self.unreproduced.borrow_mut();
            let entry = notes.entry(name).or_insert_with(|| (0, detail.to_owned()));
            entry.0 += 1;
        }
        outcomes
    }
}

/// A worker process seen as a `diff::Host`. The crashes of the worker that a
/// replay did not reproduce are noted in `unreproduced`, under the name of
/// the worker, like those of [`Hosted`].
pub struct ProcessHosted {
    host: Process,
    unreproduced: Unreproduced,
}

impl ProcessHosted {
    /// Wraps a started worker.
    #[must_use]
    pub fn new(host: Process, unreproduced: &Unreproduced) -> Self {
        ProcessHosted {
            host,
            unreproduced: Rc::clone(unreproduced),
        }
    }
}

impl Host for ProcessHosted {
    fn handshake(&self) -> &Handshake {
        self.host.handshake()
    }

    fn run_gated(
        &mut self,
        batch: &[Request<'_>],
        requirements: &[Option<Requirement>],
    ) -> Vec<Outcome> {
        let outcomes = self.host.run_gated(batch, requirements);
        if let Some(detail) = self.host.unreproduced() {
            let name = self.host.handshake().name.clone();
            let mut notes = self.unreproduced.borrow_mut();
            let entry = notes.entry(name).or_insert_with(|| (0, detail.to_owned()));
            entry.0 += 1;
        }
        outcomes
    }
}

/// The differential over the adapters of [`factories`].
///
/// # Errors
///
/// The description of the contract violation of the first adapter whose
/// handshake is refused.
pub fn differential() -> Result<Differential<Hosted>, String> {
    differential_noting(&Unreproduced::default())
}

/// Like [`differential`], and the hosts note in `unreproduced` the panics
/// that their replays did not reproduce.
///
/// # Errors
///
/// As [`differential`].
pub fn differential_noting(unreproduced: &Unreproduced) -> Result<Differential<Hosted>, String> {
    let hosts = factories()
        .into_iter()
        .map(|f| {
            InProcess::new(f)
                .map(|host| Hosted {
                    host,
                    unreproduced: Rc::clone(unreproduced),
                })
                .map_err(|violation| format!("handshake refused: {violation}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Differential::new(hosts))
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

/// What a run does, from the command line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    /// The profile id: `rfc5280`, `br-leaf`, `br-intermediate` or `br-root`.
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
    /// Print the handshakes and exit.
    pub list_targets: bool,
    /// Run the one case of this replay file (see [`export`]) instead of
    /// generating cases.
    pub replay: Option<PathBuf>,
    /// Write the DER, the replay file and, for verify findings, the issuer
    /// SPKI of the example of every group of divergences, crashes and
    /// violations to this directory.
    pub der_out: Option<PathBuf>,
}

/// The usage text.
pub const USAGE: &str = "usage: certfuzz-rust [--profile rfc5280|br-leaf|br-intermediate|br-root] \
[--kind KEY_KIND] [--violations never|random|entry=N] [--seed N] [--cases N] [--show-choices] [--list-targets] [--replay FILE] [--der-out DIR]
defaults: --profile rfc5280 --kind ed25519 --violations random --seed 0 --cases 100
KEY_KIND is a name such as ed25519, ecdsa-p256, ecdsa-p384, rsa-2048, ml-dsa-44, dsa-2048-256.";

impl Default for Options {
    fn default() -> Self {
        Self {
            profile: "rfc5280".to_owned(),
            kind: KeyKind::Ed25519,
            violations: "random".to_owned(),
            seed: 0,
            cases: 100,
            show_choices: false,
            list_targets: false,
            replay: None,
            der_out: None,
        }
    }
}

impl Options {
    /// Reads the arguments after the program name.
    ///
    /// # Errors
    ///
    /// A message for an unknown flag, a missing or malformed value.
    pub fn parse(args: impl IntoIterator<Item = String>) -> Result<Self, String> {
        let mut options = Self::default();
        let mut args = args.into_iter();
        while let Some(flag) = args.next() {
            let mut value = |name: &str| args.next().ok_or_else(|| format!("{name} needs a value"));
            match flag.as_str() {
                "--profile" => options.profile = value("--profile")?,
                "--kind" => {
                    let name = value("--kind")?;
                    options.kind = KeyKind::from_config_name(&name)
                        .ok_or_else(|| format!("{name:?} is not a key kind of this build"))?;
                }
                "--violations" => options.violations = value("--violations")?,
                "--seed" => {
                    options.seed = value("--seed")?
                        .parse()
                        .map_err(|_| "--seed needs an unsigned integer".to_owned())?;
                }
                "--cases" => {
                    options.cases = value("--cases")?
                        .parse()
                        .map_err(|_| "--cases needs an unsigned integer".to_owned())?;
                }
                "--show-choices" => options.show_choices = true,
                "--list-targets" => options.list_targets = true,
                "--replay" => options.replay = Some(PathBuf::from(value("--replay")?)),
                "--der-out" => options.der_out = Some(PathBuf::from(value("--der-out")?)),
                _ => return Err(format!("unknown argument {flag:?}")),
            }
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

    /// The profile these options name.
    ///
    /// # Errors
    ///
    /// The message of the configuration error: an unknown profile, or a key
    /// kind the profile does not allow.
    pub fn profile(&self) -> Result<Box<dyn Profile>, String> {
        let kind = self.kind.config_name();
        let config = format!(
            "{};subject={kind};issuer={kind};violations={}",
            self.profile, self.violations
        );
        profile_from_config(&config).map_err(|e| e.to_string())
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
    let unreproduced = Unreproduced::default();
    if let Some(path) = &options.replay {
        let (names, report) = replay(path, &unreproduced)?;
        return Ok((names, report, unreproduced));
    }
    let profile = options.profile()?;
    let mut differential = differential_noting(&unreproduced)?;
    let pool = KeyPool::new(options.seed);
    let report = differential.run_profile(profile.as_ref(), &pool, options.seed, options.cases);
    Ok((differential.names(), report, unreproduced))
}

/// The case of the replay file `path`, as [`export`] writes it, through the
/// differential.
fn replay(path: &Path, unreproduced: &Unreproduced) -> Result<(Vec<String>, Report), String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let (profile, pool_seed, choices) = read_replay(&text)?;
    let profile = profile_from_config(&profile).map_err(|e| e.to_string())?;
    let pool = KeyPool::new(pool_seed);
    let mut tc = TestCase::replay(choices, Tail::Simplest, Budget::default());
    let case = profile
        .generate(&mut tc, &pool)
        .map_err(|stop| format!("the replay does not generate a case: {stop:?}"))?;
    let mut differential = differential_noting(unreproduced)?;
    let mut report = Report::new(&differential.names());
    report.add(&differential.run_case(&pool, &case));
    Ok((differential.names(), report))
}

/// The profile configuration, the pool seed and the choices of a replay
/// file: the lines `profile=`, `pool_seed=` and `choices=`.
fn read_replay(text: &str) -> Result<(String, u64, Vec<Choice>), String> {
    let field = |name: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(name).and_then(|v| v.strip_prefix('=')))
            .ok_or_else(|| format!("the replay file has no {name} line"))
    };
    let pool_seed = field("pool_seed")?
        .parse()
        .map_err(|_| "pool_seed is not an unsigned integer".to_owned())?;
    Ok((
        field("profile")?.to_owned(),
        pool_seed,
        parse_choices(field("choices")?)?,
    ))
}

fn parse_choices(text: &str) -> Result<Vec<Choice>, String> {
    let bad = |item: &str| format!("{item:?} is not a choice");
    text.split(',')
        .filter(|item| !item.is_empty())
        .map(|item| {
            let (kind, rest) = item.split_at(1);
            match kind {
                "i" => rest.parse().map(Choice::Integer).map_err(|_| bad(item)),
                "b" => match rest {
                    "0" => Ok(Choice::Boolean(false)),
                    "1" => Ok(Choice::Boolean(true)),
                    _ => Err(bad(item)),
                },
                "x" if rest.len() % 2 == 0 => (0..rest.len())
                    .step_by(2)
                    .map(|at| u8::from_str_radix(&rest[at..at + 2], 16))
                    .collect::<Result<Vec<u8>, _>>()
                    .map(Choice::Bytes)
                    .map_err(|_| bad(item)),
                _ => Err(bad(item)),
            }
        })
        .collect()
}

/// Writes, for the example of every partition of every group of `report`,
/// the DER (`NNN.der`), a replay file (`NNN.replay`: the profile
/// configuration, the pool seed and the choices, which `--replay` reads)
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
            let text = format!(
                "profile={}\npool_seed={}\nchoices={}\n",
                replay.profile,
                replay.pool_seed,
                choices_text(&replay.choices)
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

fn choices_text(choices: &[Choice]) -> String {
    choices
        .iter()
        .map(|c| match c {
            Choice::Integer(n) => format!("i{n}"),
            Choice::Boolean(b) => format!("b{}", u8::from(*b)),
            Choice::Bytes(bytes) => {
                let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
                format!("x{hex}")
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn cut(text: &str, limit: usize) -> String {
    match text.char_indices().nth(limit) {
        Some((at, _)) => format!("{}...", &text[..at]),
        None => text.to_owned(),
    }
}

fn kind_text(kind: &Kind) -> String {
    let op = |op: &Op| match op {
        Op::Parse => "parse",
        Op::Verify => "verify",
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
            let _ = writeln!(
                out,
                "              {}: {}{parse}{value}",
                t.target,
                cut(&t.observed.describe(), 160)
            );
        }
    }
}

/// The text report of a run.
#[must_use]
pub fn render(options: &Options, report: &Report, full: bool) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "profile {} kind {} violations {} seed {}: {} cases ({} not generated)",
        options.profile,
        options.kind.config_name(),
        options.violations,
        options.seed,
        report.cases,
        report.ungenerated
    );
    let _ = writeln!(out, "targets:");
    for t in &report.targets {
        for (op, s) in [("parse", &t.parse), ("verify", &t.verify)] {
            let _ = writeln!(
                out,
                "  {:<28} {op:<6} accept {} reject {} skipped {} crash {} timeout {} resource {} violation {} not run {}",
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
    use certfuzz_target::{CONTRACT_VERSION, Capabilities};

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
        assert!(o.show_choices && !o.list_targets);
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
            &["--replay"],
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
    fn an_entry_past_the_end_is_a_configuration_error() {
        let o = Options::parse(args(&["--violations", "entry=999999"])).expect("flags");
        let message = o.profile().err().expect("refused");
        assert!(message.contains("out of range"), "{message}");
        let o = Options::parse(args(&["--violations", "entry=0"])).expect("flags");
        assert!(o.profile().is_ok());
    }

    #[test]
    fn a_panic_that_no_replay_reproduces_is_noted_and_rendered() {
        use certfuzz_target::{Response, Verdict};
        /// Panics when it gets two requests at once.
        struct Stateful;
        impl Target for Stateful {
            fn handshake(&self) -> Handshake {
                let mut capabilities = Capabilities::default();
                capabilities.ops.insert(Op::Verify);
                capabilities
                    .sig_algs
                    .insert((Op::Verify, certfuzz_target::SigAlg::Ed25519), None);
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
        let mut hosted = Hosted {
            host: InProcess::new(factory).expect("valid"),
            unreproduced: Rc::clone(&unreproduced),
        };
        assert_eq!(render_unreproduced(&unreproduced), "");
        let verify = Request::Verify {
            cert: b"x",
            issuer_spki: b"y",
        };
        let outcomes = hosted.run_gated(&[verify, verify], &[None, None]);
        assert!(outcomes.iter().all(|o| matches!(o, Outcome::Returned(_))));
        let text = render_unreproduced(&unreproduced);
        assert!(text.contains("stateful: 1 batches"), "{text}");
        assert!(text.contains("needs the earlier requests"), "{text}");
    }

    #[test]
    fn a_small_run_reports_every_target() {
        let options = Options {
            cases: 4,
            violations: "never".to_owned(),
            ..Options::default()
        };
        let (names, report, _) = run(&options).expect("runs");
        assert_eq!(names.len(), 3);
        assert_eq!(report.cases, 4);
        let text = render(&options, &report, false);
        assert!(text.contains("4 cases"), "{text}");
        assert!(text.contains("x509-parser"), "{text}");
        assert!(text.contains("divergences: 0 groups"), "{text}");
    }

    #[test]
    fn choices_read_back_as_they_are_written() {
        let choices = vec![
            Choice::Integer(u64::MAX),
            Choice::Boolean(true),
            Choice::Boolean(false),
            Choice::Bytes(vec![0, 255, 16]),
            Choice::Bytes(Vec::new()),
        ];
        assert_eq!(parse_choices(&choices_text(&choices)), Ok(choices));
        assert_eq!(parse_choices(""), Ok(Vec::new()));
        for bad in ["i-1", "b2", "xz0", "x123", "q1", "i"] {
            assert!(parse_choices(bad).is_err(), "{bad}");
        }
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
    fn a_replay_file_that_is_not_one_is_an_error() {
        assert!(read_replay("profile=x\npool_seed=1\n").is_err());
        assert!(read_replay("profile=x\npool_seed=q\nchoices=\n").is_err());
    }

    #[test]
    fn cuts_long_text_at_a_character() {
        assert_eq!(cut("abcdef", 3), "abc...");
        assert_eq!(cut("abc", 3), "abc");
        assert_eq!(cut("ééé", 2), "éé...");
    }
}
