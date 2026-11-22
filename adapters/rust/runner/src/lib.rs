// SPDX-License-Identifier: Apache-2.0
//! `certfuzz-rust`: runs the parse and verify differential over the Rust
//! stack adapters.
//!
//! Owns the list of registered targets, the adapter from
//! `certfuzz::host::InProcess` to `certfuzz::diff::Host`, the command line
//! and the text report. Wiring this into `certfuzz::cli::run` waits for that
//! function to exist; the adapters are added to [`targets`] as they land.

use std::fmt::Write as _;

use certfuzz::diff::{Differential, Finding, GroupKey, Host, Kind, Report, Requirement};
use certfuzz::engine::Choice;
use certfuzz::host::InProcess;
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

/// An in-process host seen as a `diff::Host`.
pub struct Hosted(InProcess<Factory>);

impl Host for Hosted {
    fn handshake(&self) -> &Handshake {
        self.0.handshake()
    }

    fn run_gated(
        &mut self,
        batch: &[Request<'_>],
        requirements: &[Option<Requirement>],
    ) -> Vec<Outcome> {
        self.0.run_gated(batch, requirements)
    }
}

/// The differential over the adapters of [`factories`].
///
/// # Errors
///
/// The description of the contract violation of the first adapter whose
/// handshake is refused.
pub fn differential() -> Result<Differential<Hosted>, String> {
    let hosts = factories()
        .into_iter()
        .map(|f| {
            InProcess::new(f)
                .map(Hosted)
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
    /// `never` or `random`.
    pub violations: String,
    /// The pool seed, and the seed of the first case.
    pub seed: u64,
    /// How many cases.
    pub cases: u64,
    /// Print the choices of each example in full.
    pub show_choices: bool,
    /// Print the handshakes and exit.
    pub list_targets: bool,
}

/// The usage text.
pub const USAGE: &str = "usage: certfuzz-rust [--profile rfc5280|br-leaf|br-intermediate|br-root] \
[--kind KEY_KIND] [--violations never|random] [--seed N] [--cases N] [--show-choices] [--list-targets]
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
                _ => return Err(format!("unknown argument {flag:?}")),
            }
        }
        if !matches!(options.violations.as_str(), "never" | "random") {
            return Err("--violations is never or random".to_owned());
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

/// Runs the differential the options describe.
///
/// # Errors
///
/// A message when the profile or a handshake is refused.
pub fn run(options: &Options) -> Result<(Vec<String>, Report), String> {
    let profile = options.profile()?;
    let mut differential = differential()?;
    let pool = KeyPool::new(options.seed);
    let report = differential.run_profile(profile.as_ref(), &pool, options.seed, options.cases);
    Ok((differential.names(), report))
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
        Kind::Violation(o, text) => format!("violation {}: {text}", op(o)),
    }
}

fn describe_group(out: &mut String, key: &GroupKey, count: u64, example: &Finding, full: bool) {
    let _ = writeln!(out, "  {count:>6}  {}", kind_text(&key.kind));
    let sides = |class: usize| -> Vec<&str> {
        key.partition
            .iter()
            .filter(|(_, c)| *c == class)
            .map(|(t, _)| t.as_str())
            .collect()
    };
    let classes = key
        .partition
        .iter()
        .map(|(_, c)| *c)
        .max()
        .map_or(0, |m| m + 1);
    for class in 0..classes {
        let _ = writeln!(out, "          class {class}: {}", sides(class).join(", "));
    }
    let _ = writeln!(out, "          labels: {}", key.labels.join(", "));
    let _ = writeln!(
        out,
        "          example: profile {} pool_seed {} choices {}",
        example.replay.profile,
        example.replay.pool_seed,
        example.replay.choices.len()
    );
    if full {
        let _ = writeln!(
            out,
            "          choices: {}",
            choices_text(&example.replay.choices)
        );
    }
    for t in &example.targets {
        let value = t
            .value
            .as_ref()
            .map_or(String::new(), |v| format!(" = {}", cut(v, 160)));
        let _ = writeln!(
            out,
            "            {}: {}{value}",
            t.target,
            cut(&t.observed.describe(), 160)
        );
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
                "  {:<28} {op:<6} accept {} reject {} skipped {} crash {} violation {}",
                t.target, s.accept, s.reject, s.skipped, s.crash, s.violation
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
            describe_group(&mut out, key, group.count, &group.example, full);
        }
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
    fn a_small_run_reports_every_target() {
        let options = Options {
            cases: 4,
            violations: "never".to_owned(),
            ..Options::default()
        };
        let (names, report) = run(&options).expect("runs");
        assert_eq!(names.len(), 3);
        assert_eq!(report.cases, 4);
        let text = render(&options, &report, false);
        assert!(text.contains("4 cases"), "{text}");
        assert!(text.contains("x509-parser"), "{text}");
        assert!(text.contains("divergences: 0 groups"), "{text}");
    }

    #[test]
    fn cuts_long_text_at_a_character() {
        assert_eq!(cut("abcdef", 3), "abc...");
        assert_eq!(cut("abc", 3), "abc");
        assert_eq!(cut("ééé", 2), "éé...");
    }
}
