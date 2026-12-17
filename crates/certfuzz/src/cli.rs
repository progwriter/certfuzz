// SPDX-License-Identifier: Apache-2.0
//! Command-line front end (feature `cli`).
//!
//! Owns the arguments of the `certfuzz` binary (one table of flags drives the
//! parser, the refusal of a flag on the wrong command and the scan for
//! `--help`), the usage texts, and the command that turns a case into files:
//! `emit` writes a corpus of cases for another test suite.
//!
//! The functions return the text for stdout and stderr instead of printing
//! it, so that the library never prints and the commands can be tested; the
//! binary prints and sets the exit status. Must not contain what generates a
//! case, which belongs to `pki`, or the differential, which `certfuzz-run`
//! owns. May use every other module.

mod describe;
mod emit;

use std::path::PathBuf;

use crate::pki::KeyKind;

pub use emit::EmitOptions;

/// The usage of `certfuzz`.
pub const USAGE: &str = "usage: certfuzz <command> [flags]
commands:
  emit     write generated certificates (DER, PEM and a JSON description each) for another test suite
  help     certfuzz help [emit] prints the usage of a command
`certfuzz <command> --help` is the same. Results go to stdout, every error to stderr with exit status 2.
To run the generated cases through the targets use `certfuzz-run`.";

/// The usage of `certfuzz emit`.
pub const EMIT_USAGE: &str = "usage: certfuzz emit --out DIR [--profile rfc5280[;policy-critical=off]|br-leaf|br-intermediate|br-root] \
[--kind KEY_KIND] [--violations never|random|entry=N] [--seed N] [--cases N, at most 1000000] [--format text|json]
defaults: --profile rfc5280 --kind ed25519 --violations random --seed 0 --cases 100 --format text
Writes case i of `certfuzz-run run` with the same profile, kind, violations and seed, for i from 0 to N-1, to DIR
(created if missing; refused if it is not empty or is a symbolic link):
  NNNNNN.der         the certificate
  NNNNNN.pem         the same as PEM
  NNNNNN.issuer.der  the SubjectPublicKeyInfo of the key that signed it, as a verifier should be given it
  NNNNNN.replay      the replay file, which `certfuzz-run replay` reads
  NNNNNN.json        what the case is: its labels, the rules they break and what a conforming target does
A seed for which the profile makes no case leaves a gap in the numbering and is noted on stderr. An error while
writing stops the command (exit status 2); the files already written stay. The output is a
function of the arguments and the version of certfuzz. KEY_KIND is a name such as ed25519, ecdsa-p256, rsa-2048.
Path profiles (chain, br-chain, bettertls, limbo) and corpus are not emitted: run them with `certfuzz-run`.
stdout is one summary line; --format json prints {format, out, cases: [{index, files, violation}], skipped} instead.
The JSON of a case is documented in the README.";

/// A command line that cannot be carried out.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct CliError {
    /// What is wrong, in lowercase and without a period.
    pub message: String,
    /// The command whose usage to point at, if the arguments named one.
    pub command: Option<&'static str>,
    /// What the command had to say on stderr before it failed, which goes
    /// before the error.
    pub notes: String,
}

impl CliError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            command: None,
            notes: String::new(),
        }
    }

    /// The line after the message that says where to read the usage.
    #[must_use]
    pub fn hint(&self) -> String {
        match self.command {
            Some(command) => format!("see `certfuzz help {command}`"),
            None => "see `certfuzz help`".to_owned(),
        }
    }
}

/// What a command prints.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Output {
    /// For stdout.
    pub stdout: String,
    /// For stderr: notes that are not errors.
    pub stderr: String,
}

/// How a result goes to stdout.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Format {
    /// Words.
    #[default]
    Text,
    /// One JSON document of `format` 1.
    Json,
}

/// The version of the JSON that `emit` writes. Fields are only
/// added; a change that is not an addition raises it.
pub const FORMAT: u64 = 1;

/// The most cases one `emit` writes: five files each, so a mistyped count
/// cannot fill a disk before anyone notices.
pub const MAX_CASES: u64 = 1_000_000;

/// A subcommand of `certfuzz`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Subcommand {
    Emit,
}

impl Subcommand {
    fn name(self) -> &'static str {
        match self {
            Self::Emit => "emit",
        }
    }

    fn usage(self) -> &'static str {
        match self {
            Self::Emit => EMIT_USAGE,
        }
    }
}

/// One flag: whether it takes a value and which commands accept it. The
/// parser refuses every argument that starts with `-` and is not in this
/// table before it looks at it, and a unit test parses every entry, so a flag
/// cannot be listed without being handled nor handled without being listed.
struct FlagSpec {
    name: &'static str,
    takes_value: bool,
    commands: &'static [Subcommand],
}

const EMIT: &[Subcommand] = &[Subcommand::Emit];

const FLAGS: &[FlagSpec] = &[
    FlagSpec {
        name: "--out",
        takes_value: true,
        commands: EMIT,
    },
    FlagSpec {
        name: "--profile",
        takes_value: true,
        commands: EMIT,
    },
    FlagSpec {
        name: "--kind",
        takes_value: true,
        commands: EMIT,
    },
    FlagSpec {
        name: "--violations",
        takes_value: true,
        commands: EMIT,
    },
    FlagSpec {
        name: "--seed",
        takes_value: true,
        commands: EMIT,
    },
    FlagSpec {
        name: "--cases",
        takes_value: true,
        commands: EMIT,
    },
    FlagSpec {
        name: "--format",
        takes_value: true,
        commands: EMIT,
    },
];

fn flag_spec(name: &str) -> Option<&'static FlagSpec> {
    FLAGS.iter().find(|spec| spec.name == name)
}

/// Whether `arg` is a flag or a help request, which can never be the value
/// of another flag (so `--out --help` is a missing value).
fn is_flag_like(arg: &str) -> bool {
    arg == "-h" || arg == "--help" || flag_spec(arg).is_some()
}

/// Whether `args` ask for help: `--help` or `-h` somewhere that is not the
/// value of a flag.
fn asks_for_help(args: &[String]) -> bool {
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if arg == "--help" || arg == "-h" {
            return true;
        }
        if flag_spec(arg).is_some_and(|spec| spec.takes_value) {
            args.next();
        }
    }
    false
}

/// What the command line asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Invocation {
    Help(&'static str),
    Emit(EmitOptions),
}

fn parse_format(name: &str) -> Result<Format, CliError> {
    match name {
        "text" => Ok(Format::Text),
        "json" => Ok(Format::Json),
        _ => Err(CliError::new("--format is text or json")),
    }
}

/// The flags and the positional arguments of one subcommand.
struct Parsed {
    flags: Vec<(&'static str, String)>,
    positional: Vec<String>,
}

fn parse_flags(sub: Subcommand, args: Vec<String>) -> Result<Parsed, CliError> {
    let fail = |message: String| CliError {
        command: Some(sub.name()),
        ..CliError::new(message)
    };
    let mut parsed = Parsed {
        flags: Vec::new(),
        positional: Vec::new(),
    };
    let mut args = args.into_iter().peekable();
    while let Some(arg) = args.next() {
        if !arg.starts_with('-') {
            parsed.positional.push(arg);
            continue;
        }
        let Some(spec) = flag_spec(&arg) else {
            return Err(fail(format!("unknown argument {arg:?}")));
        };
        if !spec.commands.contains(&sub) {
            return Err(fail(format!("{arg} does not apply to {}", sub.name())));
        }
        let value = if spec.takes_value {
            args.next_if(|next| !is_flag_like(next))
                .ok_or_else(|| fail(format!("{arg} needs a value")))?
        } else {
            String::new()
        };
        if parsed.flags.iter().any(|(name, _)| *name == spec.name) {
            return Err(fail(format!("{arg} is given twice")));
        }
        parsed.flags.push((spec.name, value));
    }
    Ok(parsed)
}

fn parse_command(args: Vec<String>) -> Result<Invocation, CliError> {
    let mut args = args.into_iter();
    let sub = match args.next().as_deref() {
        None => {
            return Err(CliError::new("a command is needed: emit or help"));
        }
        Some("-h" | "--help") => return Ok(Invocation::Help(USAGE)),
        Some("help") => {
            return match args.next().as_deref() {
                None => Ok(Invocation::Help(USAGE)),
                Some(_) if args.next().is_some() => {
                    Err(CliError::new("help takes at most one command"))
                }
                Some("emit") => Ok(Invocation::Help(EMIT_USAGE)),
                Some(other) => Err(CliError::new(format!("help: {other:?} is not a command"))),
            };
        }
        Some("emit") => Subcommand::Emit,
        Some(flag) if flag.starts_with('-') => {
            return Err(CliError::new(format!(
                "{flag}: flags need a command, e.g. `certfuzz emit {flag} ...`"
            )));
        }
        Some(other) => {
            return Err(CliError::new(format!(
                "{other:?} is not a command: emit or help"
            )));
        }
    };
    let rest: Vec<String> = args.collect();
    if asks_for_help(&rest) {
        return Ok(Invocation::Help(sub.usage()));
    }
    let fail = |message: String| CliError {
        command: Some(sub.name()),
        ..CliError::new(message)
    };
    let Parsed { flags, positional } = parse_flags(sub, rest)?;
    let flag = |name: &str| {
        flags
            .iter()
            .find(|(flag, _)| *flag == name)
            .map(|(_, value)| value.as_str())
    };
    let format = flag("--format")
        .map(parse_format)
        .transpose()
        .map_err(|e| fail(e.message))?
        .unwrap_or_default();
    match sub {
        Subcommand::Emit => {
            if let Some(extra) = positional.first() {
                return Err(fail(format!("unknown argument {extra:?}")));
            }
            let number = |name: &str, default: u64| -> Result<u64, CliError> {
                flag(name).map_or(Ok(default), |text| {
                    text.parse()
                        .map_err(|_| fail(format!("{name} needs an unsigned integer")))
                })
            };
            let cases = number("--cases", 100)?;
            if cases == 0 {
                return Err(fail("--cases needs a positive integer".to_owned()));
            }
            if cases > MAX_CASES {
                return Err(fail(format!("--cases is at most {MAX_CASES}")));
            }
            let kind = match flag("--kind") {
                None => KeyKind::from_config_name("ed25519").ok_or_else(|| {
                    fail("this build has no ed25519 keys, name a --kind".to_owned())
                })?,
                Some(name) => KeyKind::from_config_name(name)
                    .ok_or_else(|| fail(format!("{name:?} is not a key kind of this build")))?,
            };
            let out = flag("--out")
                .map(PathBuf::from)
                .ok_or_else(|| fail("emit needs --out DIR".to_owned()))?;
            Ok(Invocation::Emit(EmitOptions {
                profile: flag("--profile").unwrap_or("rfc5280").to_owned(),
                kind,
                violations: flag("--violations").unwrap_or("random").to_owned(),
                seed: number("--seed", 0)?,
                cases,
                out,
                format,
            }))
        }
    }
}

/// Runs the command that `args`, the arguments after the program name,
/// name.
///
/// # Errors
///
/// A [`CliError`] for a command line that is wrong and for what a command
/// cannot do: a profile it refuses, a directory that is not empty, a file
/// that cannot be read or written.
pub fn run(args: impl IntoIterator<Item = String>) -> Result<Output, CliError> {
    match parse_command(args.into_iter().collect())? {
        Invocation::Help(text) => Ok(Output {
            stdout: format!("{text}\n"),
            stderr: String::new(),
        }),
        Invocation::Emit(options) => emit::emit(&options).map_err(|mut e| {
            e.command.get_or_insert("emit");
            e
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn every_flag_of_the_table_is_parsed() {
        for spec in FLAGS {
            let mut line = args(&["emit", spec.name]);
            if spec.takes_value {
                line.push("1".to_owned());
            }
            let error = parse_command(line.clone())
                .err()
                .map_or_else(String::new, |e| e.message);
            assert!(!error.contains("unknown argument"), "{line:?}: {error}");
            assert!(!error.contains("needs a value"), "{line:?}: {error}");
            assert!(!error.contains("does not apply to"), "{line:?}: {error}");
        }
    }

    #[test]
    fn unknown_commands_and_flags_are_errors() {
        for line in [
            &[][..],
            &["nope"],
            &["--out", "x"],
            &["emit", "--nope"],
            &["emit", "--out", "d", "extra"],
            &["help", "nope"],
            &["help", "emit", "emit"],
        ] {
            assert!(parse_command(args(line)).is_err(), "{line:?}");
        }
    }

    #[test]
    fn a_flag_is_never_the_value_of_another() {
        for flag in ["--help", "-h", "--format", "--out"] {
            let error = parse_command(args(&["emit", "--out", flag])).unwrap_err();
            assert_eq!(error.message, "--out needs a value", "{flag}");
        }
    }

    #[test]
    fn help_is_asked_for_outside_the_values_of_flags_only() {
        assert!(asks_for_help(&args(&["--cases", "3", "--help"])));
        assert!(asks_for_help(&args(&["-h"])));
        assert!(!asks_for_help(&args(&["--out", "--help"])));
        assert_eq!(
            parse_command(args(&["emit", "--help"])),
            Ok(Invocation::Help(EMIT_USAGE))
        );
    }

    #[test]
    fn a_flag_given_twice_and_bad_values_are_errors() {
        for line in [
            &["emit", "--out", "d", "--out", "e"][..],
            &["emit", "--out", "d", "--cases", "0"],
            &["emit", "--out", "d", "--cases", "x"],
            &["emit", "--out", "d", "--seed", "-1"],
            &["emit", "--out", "d", "--kind", "nope"],
            &["emit", "--out", "d", "--format", "yaml"],
            &["emit"],
        ] {
            assert!(parse_command(args(line)).is_err(), "{line:?}");
        }
    }

    #[test]
    fn emit_defaults_follow_the_runner() {
        let Ok(Invocation::Emit(options)) = parse_command(args(&["emit", "--out", "d"])) else {
            panic!("emit does not parse");
        };
        assert_eq!(
            (options.profile.as_str(), options.violations.as_str()),
            ("rfc5280", "random")
        );
        assert_eq!((options.seed, options.cases), (0, 100));
    }
}
