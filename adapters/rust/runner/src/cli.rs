// SPDX-License-Identifier: Apache-2.0
//! The subcommands of `certfuzz-run` and their usage texts.
//!
//! Owns the choice of subcommand, which flags each takes, the usage text of
//! each and the refusal of the flat form that predates subcommands. It must
//! not contain the reading of a flag's value (see [`Options::parse_for`]) or
//! anything that runs.

use std::sync::OnceLock;

use crate::Options;

/// The usage of `certfuzz-run`.
pub const USAGE: &str = "usage: certfuzz-run <command> [flags]
commands:
  run      generate cases (or read a corpus or the x509-limbo testcases) and report where the targets differ
  replay   run the one case of a replay file that `run --der-out` wrote
  targets  list the targets, one line each, with their version and build
  help     certfuzz-run help [run|replay|targets] prints the usage of a command
`certfuzz-run <command> --help` is the same. Every error goes to stderr with exit status 2.";

/// The usage of `certfuzz-run run`, with `@TARGETS@` where the names of the
/// targets go ([`run_usage`] fills them in from the lists in `lib.rs`, so a
/// library added to `C_LIBS` or `JAVA_LIBS` shows up here without an edit).
const RUN_USAGE_TEMPLATE: &str = "usage: certfuzz-run run [--profile rfc5280[;policy-critical=off]|br-leaf|br-intermediate|br-root|chain|br-chain|bettertls|chain;...|limbo|limbo;id=PREFIX|corpus] \
[--kind KEY_KIND] [--violations never|random|entry=N, parse and verify profiles only] [--seed N] [--cases N] [--show-choices] [--format text|json] [--der-out DIR] \
[--targets @TARGETS@,...] [--c-workers DIR] [--java-workers DIR] [--java PATH] [--worker NAME=PATH]... \
[--request-timeout SECS] [--memory-mib MIB] [--limbo FILE] [--corpus DIR] [--stats] [--matrix FILE] [--causes-out FILE] [--suppress FILE]... [--shrink [--shrink-calls N] [--shrink-secs S]]
defaults: --profile rfc5280 --kind ed25519 --violations random --seed 0 --cases 100 --targets rust --request-timeout 5 --memory-mib 1024
--shrink-calls 10000 --shrink-secs 60
--c-workers DIR holds <lib>/plain/certfuzz-worker (default: target/c of this repository); --java-workers DIR holds
<lib>/worker.args (default: target/java), started with --java (default: java on the PATH); a +received-tbs target is its
flavour's worker verifying over the received TBS (verify only); --worker NAME=PATH (repeatable) registers a program
in any language that speaks the adapter protocol (spec/adapter-protocol.md) as a target, started with the argument --no-core-dumps (spec section 9; a wrapper script must pass \"$@\" on):
NAME is lower case letters, digits, '.', '_' and '-', is not a built-in target or group, and must be the `name` in the
worker's handshake (the name that reports and causes files use), and PATH must be an executable file (it is made
absolute); a registered worker runs only if --targets names it, or `workers` (every registered worker) or `all`, and
`replay` needs the same --worker and --targets as the run; --memory-mib is the address-space
limit of a C worker or a --worker worker and the -Xmx of a JVM worker, 0 for none. --matrix FILE writes the results matrix of the run, parse
and verify or path (a count per violation, target and operation, with flags), as JSON. --causes-out FILE writes the
causes of the run (the flagged cells of the matrix that fail a run: target, operation, row, flag) as JSON; each
--suppress FILE (repeatable) reads such a file of an earlier run, the report then starts with the causes that no file
lists (new), those a file lists and the run did not produce (gone) and a count of the rest, and the exit status is 1
if any is new. Either flag makes the run compute the matrix. --shrink (it needs --suppress) shrinks the example of each
new cause to the smallest case (a chain, for a path cause) that still raises the same cause on that target alone, with
at most --shrink-calls replays and --shrink-secs seconds per cause; the report gives the labels and the number of
choices before and after, the calls and how the shrink ended, and what every target did with the shrunk case. --der-out
DIR gets new-<i>.replay, new-<i>.der and, for a verify cause, new-<i>.issuer.der; for a path cause it gets
new-<i>.replay, new-<i>.K.der for every certificate K of the chain's pool and new-<i>.case.txt (the leaf, intermediates,
anchors, context, expectation, labels per certificate and each target's answer). A target other than the cause's that
stands otherwise on the shrunk chain than on the example is reported as drifted. BetterTLS fixtures have no choices and
are reported as not shrunk. Causes that differ in the target only (the same example case, operation, row and flag) share
one shrink where its shrunk case raises them all (reused); a cause whose example no longer raises it is reported as not
reproduced and its example is written unshrunk.
KEY_KIND is a name such as ed25519, ecdsa-p256, ecdsa-p384, rsa-2048, ml-dsa-44, dsa-2048-256.
rfc5280;policy-critical=off draws no critical certificatePolicies, policyMappings, policyConstraints or inhibitAnyPolicy
in conforming certificates (a CA then has no policy controls), so that a target without policy processing (webpki) still
judges every other violation; without it about one conforming certificate in ten has one, and that target's reject of
it is expected, not a split (PolicyExtensions).
chain, br-chain and bettertls run the path differential with --kind for every key (bettertls: its 36 cases, --cases
is refused); chain;depth-max=N;defects-max=M;extras-max=E;kinds=a,b (chain;profile=br;... for BR) sets the limits, and
a trailing ;violations-max=V puts up to V single-certificate violations on the chain's certificates.
limbo runs the x509-limbo testcases of FILE (--limbo, default target/limbo/limbo.json, which `cargo xtask fetch-limbo`
downloads) through the path targets, those that can be asked (--cases, --kind and --seed are refused); limbo;id=PREFIX runs
those whose id starts with PREFIX. The report says how many testcases were skipped for each reason (CRLs, client
validation, a key usage or signature algorithm list, an extended key usage that is not one purpose, a feature
limbo marks as not runnable, a conflicting pair's other side, a validation time with a fraction of a second, an
unreadable testcase). A target that answers otherwise than the testcase expects is an unexplained divergence, and a cause whose row is the testcase id.
Limbo cases have no choices and are reported as not shrunk; `certfuzz-run replay` of an exported one reads the testcase again by id
and fails if its certificates are not those the replay file recorded (certs_sha256).
corpus runs the parse operation of the targets over every file directly in DIR (--corpus; --cases, --kind, --seed and
--violations are refused): each file is an input with no expectation, e.g. AWS-LC's fuzz/cert_corpus. A symlink (never
followed), a directory, a file over 1 MiB, a file that cannot be opened, is swapped for another between listing and
opening or grows past the bound, and a name that is not UTF-8 or has a control character are skipped and counted; more
than 10000 entries or 256 MiB of files is an error. The report counts what each target did and the inputs on which
targets split (some accept, others reject), by who accepted and who rejected, which never gate; a crash, timeout,
resource limit or contract violation of a target is a cause with the row corpus:NAME (--causes-out, --suppress; the
causes file has no key kind, and is meaningful for the directory it was made from). --der-out DIR (not DIR itself or
inside it) gets NAME.replay for the examples of every split group and of every failed target and flag (ten each),
holding the path of the file and the sha256 of the bytes that ran; `certfuzz-run replay` reads it and refuses a file
that has changed. A corpus run never shrinks.
--format json writes the whole report as one JSON document on stdout instead of the text (see docs/formats.md of the
certfuzz repository); diagnostics stay on stderr.
Exit status: 0; 1 if --suppress was given and the run has a new cause; 2 for a usage error or any other error (an
unreadable or refused file, a target or configuration that does not start).";

/// The names that `--targets` takes: the groups, every C library and every JVM
/// target, from the lists that decide what runs.
fn target_names() -> String {
    ["rust", "c", "java", crate::WORKERS_GROUP, "all"]
        .into_iter()
        .map(str::to_owned)
        .chain(crate::C_LIBS.iter().map(|lib| (*lib).to_owned()))
        .chain(crate::java_targets().into_iter().map(|(name, _)| name))
        .collect::<Vec<_>>()
        .join("|")
}

/// The usage of `certfuzz-run run`.
#[must_use]
pub fn run_usage() -> &'static str {
    static TEXT: OnceLock<String> = OnceLock::new();
    TEXT.get_or_init(|| RUN_USAGE_TEMPLATE.replace("@TARGETS@", &target_names()))
}

/// The usage of `certfuzz-run replay`.
pub const REPLAY_USAGE: &str = "usage: certfuzz-run replay FILE [--targets LIST] [--c-workers DIR] [--java-workers DIR] [--java PATH] [--worker NAME=PATH]... \
[--request-timeout SECS] [--memory-mib MIB] [--limbo FILE] [--show-choices] [--format text|json] [--der-out DIR] [--stats] \
[--matrix FILE] [--causes-out FILE] [--suppress FILE]...
FILE is a replay file (NNN.replay, new-<i>.replay or NAME.replay) that `run --der-out DIR` wrote: it names the profile,
the pool seed and the choices of a generated case, the id of an x509-limbo testcase, or the file and sha256 of a corpus
input, and the profile, key kind and seed are read from it, so the flags that choose them are refused. The case runs
through the targets once, is never shrunk, and the report is that of a run of one case. A limbo replay needs --limbo
as the run had it; a corpus replay refuses a file that has changed. The other flags are those of `run` (see
`certfuzz-run help run`). Exit status as for `run`.";

/// The usage of `certfuzz-run targets`.
pub const TARGETS_USAGE: &str = "usage: certfuzz-run targets [--targets LIST] [--c-workers DIR] [--java-workers DIR] [--java PATH] [--worker NAME=PATH]... \
[--request-timeout SECS] [--memory-mib MIB]
Starts the selected targets (default rust, and every worker registered with --worker) and prints one line per target with its name, version and build.
The flags are those of `run` (see `certfuzz-run help run`).";

/// A subcommand of `certfuzz-run`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Subcommand {
    /// Generate cases, or read a corpus or the limbo testcases.
    Run,
    /// Run the one case of a replay file.
    Replay,
    /// List the targets.
    Targets,
}

/// One flag: whether it takes a value and which commands accept it. The
/// parser refuses every argument that starts with `-` and is not in this
/// table before it looks at the argument, so a match arm without an entry
/// cannot be reached, and a unit test parses every entry to catch an entry
/// without an arm. The table also drives the refusal of a flag on the wrong command
/// and the scan for `--help`.
pub(crate) struct FlagSpec {
    pub name: &'static str,
    pub takes_value: bool,
    commands: &'static [Subcommand],
}

const RUN: &[Subcommand] = &[Subcommand::Run];
const RUN_REPLAY: &[Subcommand] = &[Subcommand::Run, Subcommand::Replay];
const ALL: &[Subcommand] = &[Subcommand::Run, Subcommand::Replay, Subcommand::Targets];

const fn flag(name: &'static str, takes_value: bool, commands: &'static [Subcommand]) -> FlagSpec {
    FlagSpec {
        name,
        takes_value,
        commands,
    }
}

/// Every flag of `certfuzz-run`. A replay takes its profile, kind, seed and
/// cases from its file, so the flags that choose them are `run` only.
pub(crate) const FLAGS: &[FlagSpec] = &[
    flag("--profile", true, RUN),
    flag("--kind", true, RUN),
    flag("--violations", true, RUN),
    flag("--seed", true, RUN),
    flag("--cases", true, RUN),
    flag("--corpus", true, RUN),
    flag("--shrink", false, RUN),
    flag("--shrink-calls", true, RUN),
    flag("--shrink-secs", true, RUN),
    flag("--targets", true, ALL),
    flag("--c-workers", true, ALL),
    flag("--java-workers", true, ALL),
    flag("--java", true, ALL),
    flag("--worker", true, ALL),
    flag("--request-timeout", true, ALL),
    flag("--memory-mib", true, ALL),
    flag("--show-choices", false, RUN_REPLAY),
    flag("--format", true, RUN_REPLAY),
    flag("--der-out", true, RUN_REPLAY),
    flag("--limbo", true, RUN_REPLAY),
    flag("--stats", false, RUN_REPLAY),
    flag("--matrix", true, RUN_REPLAY),
    flag("--causes-out", true, RUN_REPLAY),
    flag("--suppress", true, RUN_REPLAY),
];

pub(crate) fn flag_spec(name: &str) -> Option<&'static FlagSpec> {
    FLAGS.iter().find(|spec| spec.name == name)
}

/// Whether `arg` is a flag or a help request, which can never be the value
/// of another flag (so `--der-out --help` is a missing value).
pub(crate) fn is_flag_like(arg: &str) -> bool {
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

impl Subcommand {
    /// The name on the command line.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Run => "run",
            Self::Replay => "replay",
            Self::Targets => "targets",
        }
    }

    /// The usage text.
    #[must_use]
    pub fn usage(self) -> &'static str {
        match self {
            Self::Run => run_usage(),
            Self::Replay => REPLAY_USAGE,
            Self::Targets => TARGETS_USAGE,
        }
    }

    /// Whether this subcommand takes the flag of `spec`.
    pub(crate) fn allows(self, spec: &FlagSpec) -> bool {
        spec.commands.contains(&self)
    }
}

/// How the report goes to stdout.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Format {
    /// The text report.
    #[default]
    Text,
    /// One JSON document (see docs/formats.md).
    Json,
}

impl Format {
    pub(crate) fn parse(name: &str) -> Result<Self, String> {
        match name {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            _ => Err("--format is text or json".to_owned()),
        }
    }
}

/// What the command line asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Invocation {
    /// Print this text on stdout and exit 0.
    Help(&'static str),
    /// Run, with these options.
    Run(Options),
    /// Replay one case, with these options (`replay` is set).
    Replay(Options),
    /// List the targets, with these options.
    Targets(Options),
}

/// Reads the arguments after the program name.
///
/// # Errors
///
/// A message for no or an unknown subcommand, the flat form that predates
/// subcommands (with the command to use instead), and any error of the flags
/// of the subcommand.
pub fn parse_command(args: impl IntoIterator<Item = String>) -> Result<Invocation, String> {
    let mut args = args.into_iter();
    let Some(first) = args.next() else {
        return Err("a command is needed: run, replay, targets or help".to_owned());
    };
    let sub = match first.as_str() {
        "-h" | "--help" => return Ok(Invocation::Help(USAGE)),
        "help" => {
            return match args.next().as_deref() {
                None => Ok(Invocation::Help(USAGE)),
                Some(_) if args.next().is_some() => {
                    Err("help takes at most one command".to_owned())
                }
                Some("run") => Ok(Invocation::Help(run_usage())),
                Some("replay") => Ok(Invocation::Help(REPLAY_USAGE)),
                Some("targets") => Ok(Invocation::Help(TARGETS_USAGE)),
                Some(other) => Err(format!("help: {other:?} is not a command")),
            };
        }
        "run" => Subcommand::Run,
        "replay" => Subcommand::Replay,
        "targets" => Subcommand::Targets,
        "--list-targets" => {
            return Err("--list-targets is now the command `certfuzz-run targets`".to_owned());
        }
        "--replay" => {
            return Err("--replay FILE is now the command `certfuzz-run replay FILE`".to_owned());
        }
        flag if flag.starts_with('-') => {
            return Err(format!(
                "{flag}: flags need a command now, e.g. `certfuzz-run run {flag} ...`"
            ));
        }
        other => {
            return Err(format!(
                "{other:?} is not a command: run, replay, targets or help"
            ));
        }
    };
    let rest: Vec<String> = args.collect();
    if asks_for_help(&rest) {
        return Ok(Invocation::Help(sub.usage()));
    }
    let options = Options::parse_for(sub, rest)?;
    Ok(match sub {
        Subcommand::Run => Invocation::Run(options),
        Subcommand::Replay => Invocation::Replay(options),
        Subcommand::Targets => Invocation::Targets(options),
    })
}

/// What an error message is followed by: where to read the usage of the
/// command `args` name, or of `certfuzz-run`.
#[must_use]
pub fn hint_for(args: &[String]) -> &'static str {
    match args.first().map(String::as_str) {
        Some("run") => "see `certfuzz-run help run`",
        Some("replay") => "see `certfuzz-run help replay`",
        Some("targets") => "see `certfuzz-run help targets`",
        _ => "see `certfuzz-run help`",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    /// The usage lists exactly the names that `--targets` accepts, so a library
    /// added to a list cannot be missing from it.
    #[test]
    fn the_run_usage_lists_every_target_name_that_targets_accepts() {
        let usage = run_usage();
        let names = target_names();
        assert!(!usage.contains("@TARGETS@"));
        assert!(
            usage.contains(&format!("[--targets {names},...]")),
            "{usage}"
        );
        for name in names.split('|') {
            // `workers` needs a registered worker, which the test of
            // `--worker` in lib.rs covers.
            let accepted = Options::parse_for(Subcommand::Run, args(&["--targets", name])).is_ok();
            assert_eq!(accepted, name != crate::WORKERS_GROUP, "{name}");
        }
        for lib in crate::C_LIBS {
            assert!(names.split('|').any(|n| n == lib), "{lib}");
        }
        for (target, _) in crate::java_targets() {
            assert!(names.split('|').any(|n| n == target), "{target}");
        }
    }

    /// Every flag of the table reaches its arm in the parser on the commands
    /// that take it and is refused on the others, so that a flag cannot be
    /// listed without being handled, nor handled without being listed.
    #[test]
    fn every_flag_of_the_table_is_parsed_where_it_is_allowed_and_refused_elsewhere() {
        for spec in FLAGS {
            for sub in [Subcommand::Run, Subcommand::Replay, Subcommand::Targets] {
                let mut line = vec![sub.name().to_owned()];
                if sub == Subcommand::Replay {
                    line.push("f".to_owned());
                }
                line.push(spec.name.to_owned());
                if spec.takes_value {
                    line.push("1".to_owned());
                }
                let result = parse_command(line.clone());
                let error = result.err().unwrap_or_default();
                assert!(!error.contains("unknown argument"), "{line:?}: {error}");
                assert!(!error.contains("needs a value"), "{line:?}: {error}");
                assert_eq!(
                    error.contains("does not apply to"),
                    !sub.allows(spec),
                    "{line:?}: {error}"
                );
            }
        }
    }

    #[test]
    fn a_flag_that_is_not_in_the_table_is_unknown() {
        assert!(flag_spec("--nope").is_none());
        assert!(
            parse_command(args(&["run", "--nope"]))
                .unwrap_err()
                .contains("unknown argument")
        );
    }

    #[test]
    fn a_flag_is_never_the_value_of_another() {
        for flag in ["--help", "-h", "--stats", "--der-out"] {
            let error = parse_command(args(&["run", "--der-out", flag])).unwrap_err();
            assert_eq!(error, "--der-out needs a value", "{flag}");
        }
    }

    #[test]
    fn help_is_asked_for_outside_the_values_of_flags_only() {
        assert!(asks_for_help(&args(&["--cases", "3", "--help"])));
        assert!(asks_for_help(&args(&["--stats", "-h"])));
        assert!(!asks_for_help(&args(&["--der-out", "--help"])));
    }
}
