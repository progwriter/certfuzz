// SPDX-License-Identifier: Apache-2.0
//! The `corpus` profile of `certfuzz-run`: a directory of files, each a
//! parse input with no expectation, through the parse operation of every
//! target.
//!
//! Owns reading the directory under bounds (file size, file count, total
//! size, no symlinks), the replay of one file by path and digest, and the
//! text report and export. The comparison of the targets is
//! `certfuzz::diff::CorpusReport`; this module must not contain it.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use certfuzz::diff::{CorpusReport, Matrix};
use certfuzz::io::ParseInput;
use certfuzz_adapter::Op;
use sha2::{Digest, Sha256};

use crate::{Options, RunMeta, Stats, Unreproduced, differential_for, warn_version};

/// The profile id of a directory of parse inputs.
pub const CORPUS_PROFILE: &str = "corpus";

/// What a corpus directory may hold; the defaults are [`MAX_FILE_BYTES`],
/// [`MAX_ENTRIES`] and [`MAX_TOTAL_BYTES`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bounds {
    /// The largest file read; a larger one is skipped.
    pub file_bytes: u64,
    /// The most directory entries; more is an error.
    pub entries: usize,
    /// The most bytes of files in all; more is an error.
    pub total_bytes: u64,
}

/// The largest file read by default; AWS-LC's `cert_corpus` has none above
/// a few KiB.
pub const MAX_FILE_BYTES: u64 = 1 << 20;
/// The most directory entries read by default.
pub const MAX_ENTRIES: usize = 10_000;
/// The most bytes read in all by default.
pub const MAX_TOTAL_BYTES: u64 = 256 << 20;

impl Default for Bounds {
    fn default() -> Self {
        Self {
            file_bytes: MAX_FILE_BYTES,
            entries: MAX_ENTRIES,
            total_bytes: MAX_TOTAL_BYTES,
        }
    }
}

/// Why an entry of the directory is not an input.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Skip {
    /// A symbolic link: never followed, so that a corpus cannot make a run
    /// read a file outside its directory.
    Symlink,
    /// A directory or a special file.
    NotAFile,
    /// Larger than [`Bounds::file_bytes`].
    TooLarge,
    /// Could not be opened or read, or is not the file that was looked at
    /// when it was opened (another inode: it was swapped in between). A file
    /// that is rewritten in place is not detected: the bytes that were read
    /// are the ones that run and the ones the replay digest covers.
    Unreadable,
    /// A name that is not UTF-8 or has a control character, so that it
    /// cannot be a cause's row or a line of a replay file.
    UnusableName,
}

impl Skip {
    /// The name in the report.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Symlink => "symlink",
            Self::NotAFile => "not-a-file",
            Self::TooLarge => "too-large",
            Self::Unreadable => "unreadable",
            Self::UnusableName => "unusable-name",
        }
    }
}

/// The inputs of a directory, and the entries that were not.
#[derive(Debug, PartialEq, Eq)]
pub struct CorpusDir {
    /// The inputs, sorted by name.
    pub inputs: Vec<ParseInput>,
    /// How many entries were skipped, by reason.
    pub skipped: BTreeMap<Skip, u64>,
}

#[cfg(unix)]
fn same_file(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    a.dev() == b.dev() && a.ino() == b.ino()
}

#[cfg(not(unix))]
fn same_file(_: &std::fs::Metadata, _: &std::fs::Metadata) -> bool {
    true
}

/// Opens `path` without following a symlink and without blocking on a
/// FIFO that was swapped in after it was looked at.
fn open_plain(path: &Path) -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
    }
    #[cfg(not(unix))]
    {
        std::fs::File::open(path)
    }
}

/// Whether `error` is the refusal of `O_NOFOLLOW` to open a symlink.
fn is_symlink_refusal(error: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        error.raw_os_error() == Some(libc::ELOOP)
    }
    #[cfg(not(unix))]
    {
        let _ = error;
        false
    }
}

/// The bytes of the regular file `path`, which is not followed if it is a
/// symlink (it is looked at, then opened with `O_NOFOLLOW` where the
/// platform has it). The file that is opened is checked to be the one that
/// was looked at (same device and inode on Unix), so that a swap in between
/// is not followed either, and at most `max` bytes and one more are read, so
/// a file that grew past the bound is skipped.
fn read_regular(path: &Path, max: u64) -> Result<Vec<u8>, Skip> {
    let before = std::fs::symlink_metadata(path).map_err(|_| Skip::Unreadable)?;
    if before.file_type().is_symlink() {
        return Err(Skip::Symlink);
    }
    if !before.is_file() {
        return Err(Skip::NotAFile);
    }
    if before.len() > max {
        return Err(Skip::TooLarge);
    }
    let file = open_plain(path).map_err(|e| {
        if is_symlink_refusal(&e) {
            Skip::Symlink
        } else {
            Skip::Unreadable
        }
    })?;
    let after = file.metadata().map_err(|_| Skip::Unreadable)?;
    if !after.is_file() || !same_file(&before, &after) {
        return Err(Skip::Unreadable);
    }
    let mut bytes = Vec::new();
    file.take(max.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| Skip::Unreadable)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max {
        return Err(Skip::TooLarge);
    }
    Ok(bytes)
}

/// Reads the files directly in `dir` (subdirectories are not entered) as
/// parse inputs, in name order, within the default [`Bounds`].
///
/// # Errors
///
/// As [`read_corpus_dir_within`].
pub fn read_corpus_dir(dir: &Path) -> Result<CorpusDir, String> {
    read_corpus_dir_within(dir, &Bounds::default())
}

/// Like [`read_corpus_dir`], within `bounds`.
///
/// # Errors
///
/// A message when `dir` cannot be read, has more than `bounds.entries`
/// entries or more than `bounds.total_bytes` of files.
pub fn read_corpus_dir_within(dir: &Path, bounds: &Bounds) -> Result<CorpusDir, String> {
    let fail = |e: std::io::Error| format!("{}: {e}", dir.display());
    let mut names = Vec::new();
    let mut skipped: BTreeMap<Skip, u64> = BTreeMap::new();
    let mut entries = 0_usize;
    for entry in std::fs::read_dir(dir).map_err(fail)? {
        entries += 1;
        if entries > bounds.entries {
            return Err(format!(
                "{}: more than {} entries; split the corpus",
                dir.display(),
                bounds.entries
            ));
        }
        let name = entry.map_err(fail)?.file_name();
        match name.into_string() {
            Ok(name) if !name.chars().any(char::is_control) => names.push(name),
            _ => *skipped.entry(Skip::UnusableName).or_default() += 1,
        }
    }
    names.sort();
    let mut inputs = Vec::new();
    let mut total = 0_u64;
    for name in names {
        match read_regular(&dir.join(&name), bounds.file_bytes) {
            Ok(der) => {
                total += u64::try_from(der.len()).unwrap_or(u64::MAX);
                if total > bounds.total_bytes {
                    return Err(format!(
                        "{}: more than {} bytes of files; split the corpus",
                        dir.display(),
                        bounds.total_bytes
                    ));
                }
                inputs.push(ParseInput { name, der });
            }
            Err(skip) => *skipped.entry(skip).or_default() += 1,
        }
    }
    Ok(CorpusDir { inputs, skipped })
}

/// The lowercase hex SHA-256 of `bytes`.
#[must_use]
pub fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The text of the replay file of the input `file`, which holds `bytes`:
/// the version, the profile, the path and the digest, which `replay`
/// reads.
///
/// # Errors
///
/// A message when the path is not UTF-8 or has a control character, since
/// the file is one line of `key=value` lines and the path is read back as it
/// is written.
fn replay_file_text(version: &str, file: &Path, sha256: &str) -> Result<String, String> {
    let path = file
        .to_str()
        .filter(|path| !path.chars().any(char::is_control))
        .ok_or_else(|| {
            format!(
                "{}: the path is not UTF-8 or has a control character, so no replay file can name it",
                file.display()
            )
        })?;
    Ok(format!(
        "certfuzz_version={version}\nprofile={CORPUS_PROFILE}\ncorpus_file={path}\ncorpus_sha256={sha256}\n"
    ))
}

/// What a corpus replay file says.
struct Replay {
    version: Option<String>,
    file: PathBuf,
    sha256: String,
}

/// Whether the replay file `text` is of a corpus input.
pub(crate) fn is_corpus_replay(text: &str) -> bool {
    text.lines()
        .find_map(|line| line.strip_prefix("profile="))
        .is_some_and(|profile| profile == CORPUS_PROFILE)
}

fn read_replay_file(text: &str) -> Result<Replay, String> {
    let find = |name: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(name).and_then(|v| v.strip_prefix('=')))
    };
    let field =
        |name: &str| find(name).ok_or_else(|| format!("the replay file has no {name} line"));
    Ok(Replay {
        version: find("certfuzz_version").map(str::to_owned),
        file: PathBuf::from(field("corpus_file")?),
        sha256: field("corpus_sha256")?.to_owned(),
    })
}

/// Whether the options ask for a corpus run: the `corpus` profile, or a
/// replay file of a corpus input.
///
/// # Errors
///
/// A message when the replay file cannot be read.
pub fn wants_corpus(options: &Options) -> Result<bool, String> {
    match &options.replay {
        Some(path) => std::fs::read_to_string(path)
            .map(|text| is_corpus_replay(&text))
            .map_err(|e| format!("{}: {e}", path.display())),
        None => Ok(options.profile == CORPUS_PROFILE),
    }
}

/// How many entries of the directory ran and which did not, by reason.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CorpusCounts {
    /// The inputs that ran.
    pub run: u64,
    /// The entries that did not, per reason.
    pub skipped: Vec<(&'static str, u64)>,
}

/// What [`run_corpus`] returns.
pub struct CorpusRun {
    /// The targets, profile and seed.
    pub meta: RunMeta,
    /// The target names.
    pub names: Vec<String>,
    /// The report.
    pub report: CorpusReport,
    /// The results matrix, if the options ask for one.
    pub matrix: Option<Matrix>,
    /// The directory the inputs are in, which a [`export_corpus`] names the
    /// replay files' paths from.
    pub dir: PathBuf,
    /// What ran and what was skipped.
    pub counts: CorpusCounts,
    /// The SHA-256 of the bytes of each input that ran, by name: what a
    /// replay file records, so that it covers the bytes the targets saw and
    /// not a later read of the file.
    pub digests: BTreeMap<String, String>,
}

/// Runs the parse operation of the targets over the corpus the options
/// name: the files of `--corpus`, or the one file of `replay`.
///
/// # Errors
///
/// A message when the directory, the replay file or the file it names
/// cannot be read, the file's digest is not the recorded one, or no target
/// declares the parse operation.
pub fn run_corpus(
    options: &Options,
    unreproduced: &Unreproduced,
    stats: &Stats,
) -> Result<CorpusRun, String> {
    if let (Some(out), Some(dir)) = (&options.der_out, &options.corpus) {
        refuse_overlap(dir, out)?;
    }
    let mut differential = differential_for(options, unreproduced, stats)?;
    differential.retain(|h| h.capabilities.ops.contains(&Op::Parse));
    if differential.names().is_empty() {
        return Err("--targets selects no target that declares the parse operation".to_owned());
    }
    let handshakes = differential.handshakes();
    let mut matrix = options
        .wants_matrix()
        .then(|| Matrix::new(CORPUS_PROFILE, 0, &handshakes));
    let (inputs, skipped, dir) = if let Some(path) = &options.replay {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let replay = read_replay_file(&text)?;
        let der = read_regular(&replay.file, MAX_FILE_BYTES).map_err(|skip| {
            format!(
                "{}: the file cannot be replayed ({})",
                replay.file.display(),
                skip.name()
            )
        })?;
        if digest(&der) != replay.sha256 {
            return Err(format!(
                "{}: the file differs from the one the replay was written for (sha256 {} then, {} now)",
                replay.file.display(),
                replay.sha256,
                digest(&der)
            ));
        }
        warn_version(path, replay.version.as_deref(), certfuzz::VERSION);
        let name = replay
            .file
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("{}: has no file name", replay.file.display()))?
            .to_owned();
        let dir = replay
            .file
            .parent()
            .map_or_else(PathBuf::new, Path::to_path_buf);
        (vec![ParseInput { name, der }], BTreeMap::new(), dir)
    } else {
        let dir = options
            .corpus
            .clone()
            .ok_or_else(|| "--profile corpus needs --corpus DIR".to_owned())?;
        let read = read_corpus_dir(&dir)?;
        (read.inputs, read.skipped, dir)
    };
    let report = differential.run_parse_inputs_observed(&inputs, |number, input, result| {
        if let Some(matrix) = &mut matrix {
            matrix.add_parse_input(number, input, result);
        }
    });
    let digests = inputs
        .iter()
        .map(|input| (input.name.clone(), digest(&input.der)))
        .collect();
    Ok(CorpusRun {
        meta: RunMeta {
            handshakes: differential.handshakes(),
            profile: CORPUS_PROFILE.to_owned(),
            seed: 0,
        },
        names: differential.names(),
        report,
        matrix,
        dir,
        counts: CorpusCounts {
            run: u64::try_from(inputs.len()).unwrap_or(u64::MAX),
            skipped: skipped.into_iter().map(|(s, n)| (s.name(), n)).collect(),
        },
        digests,
    })
}

/// The text report: what was read, what each target did, the splits and the
/// failures.
#[must_use]
pub fn render_corpus(run: &CorpusRun) -> String {
    let mut out = String::new();
    let skipped: u64 = run.counts.skipped.iter().map(|(_, n)| n).sum();
    let reasons: Vec<String> = run
        .counts
        .skipped
        .iter()
        .map(|(reason, n)| format!("{reason} {n}"))
        .collect();
    let reasons = if reasons.is_empty() {
        String::new()
    } else {
        format!(": {}", reasons.join(", "))
    };
    let _ = writeln!(
        out,
        "corpus {}: {} inputs run, {skipped} skipped{reasons}",
        run.dir.display(),
        run.counts.run
    );
    let report = &run.report;
    for t in &report.tallies {
        let _ = writeln!(
            out,
            "  {}: accepted {}, rejected {}, excused {}, failed {}, other {}",
            t.target, t.accepted, t.rejected, t.excused, t.failed, t.other
        );
    }
    let _ = writeln!(
        out,
        "splits: {} inputs in {} groups (reported, never gated)",
        report.split_inputs(),
        report.splits.len()
    );
    let mut groups: Vec<_> = report.splits.iter().collect();
    groups.sort_by(|a, b| b.1.count.cmp(&a.1.count).then_with(|| a.0.cmp(b.0)));
    for (key, examples) in groups {
        let _ = writeln!(
            out,
            "  accepted by {} / rejected by {}: {} inputs, e.g. {}",
            key.accepting.join(", "),
            key.rejecting.join(", "),
            examples.count,
            examples.names.join(", ")
        );
    }
    let mut pairs: Vec<_> = report.pairs().into_iter().collect();
    pairs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    if !pairs.is_empty() {
        let _ = writeln!(out, "split pairs (accepting / rejecting):");
        for ((accepting, rejecting), count) in pairs {
            let _ = writeln!(out, "  {accepting} / {rejecting}: {count}");
        }
    }
    let _ = writeln!(out, "failures: {} groups", report.failures.len());
    for ((target, flag), examples) in &report.failures {
        let _ = writeln!(
            out,
            "  {target} {}: {} inputs, e.g. {}",
            flag.name(),
            examples.count,
            examples.names.join(", ")
        );
    }
    out
}

/// `path` made absolute with every existing part of it resolved (symlinks
/// and `..` included), and the part that does not exist yet appended.
fn resolve(path: &Path) -> Result<PathBuf, String> {
    let absolute = std::path::absolute(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut missing = Vec::new();
    let mut at = absolute.as_path();
    loop {
        if let Ok(mut resolved) = at.canonicalize() {
            resolved.extend(missing.iter().rev());
            return Ok(resolved);
        }
        let (Some(name), Some(parent)) = (at.file_name(), at.parent()) else {
            return Err(format!(
                "{}: cannot be resolved (a `..` after a part that does not exist)",
                path.display()
            ));
        };
        missing.push(name);
        at = parent;
    }
}

/// Refuses an output directory that is the corpus directory or inside it:
/// the next run would read the replay files as inputs.
fn refuse_overlap(corpus: &Path, out: &Path) -> Result<(), String> {
    if resolve(out)?.starts_with(resolve(corpus)?) {
        return Err(format!(
            "--der-out {} is the corpus directory or inside it; the replay files would be read as inputs",
            out.display()
        ));
    }
    Ok(())
}

/// Writes `NAME.replay` to `dir`, which is created, for every input that
/// the report names as an example of a split (the first ten of each group)
/// or a failure (the first ten of each target and flag), with the digest of
/// the bytes that ran. Returns how many were written.
///
/// # Errors
///
/// The message of the failed file operation, or of a path that no replay
/// file can name.
pub fn export_corpus(dir: &Path, run: &CorpusRun) -> Result<usize, String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let names: BTreeSet<&String> = run
        .report
        .splits
        .values()
        .chain(run.report.failures.values())
        .flat_map(|examples| &examples.names)
        .collect();
    let base = std::path::absolute(&run.dir).map_err(|e| format!("{}: {e}", run.dir.display()))?;
    for name in &names {
        let file = base.join(name);
        let sha256 = run
            .digests
            .get(*name)
            .ok_or_else(|| format!("{name}: has no digest"))?;
        let text = replay_file_text(certfuzz::VERSION, &file, sha256)?;
        let target = dir.join(format!("{name}.replay"));
        std::fs::write(&target, text).map_err(|e| format!("{}: {e}", target.display()))?;
    }
    Ok(names.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_replay_file_names_only_a_path_it_can_hold() {
        let ok = replay_file_text("1", Path::new("/a/b"), "ab").unwrap();
        assert_eq!(
            ok,
            "certfuzz_version=1\nprofile=corpus\ncorpus_file=/a/b\ncorpus_sha256=ab\n"
        );
        let newline = replay_file_text("1", Path::new("/a\nb"), "ab").unwrap_err();
        assert!(newline.contains("no replay file can name it"), "{newline}");
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt as _;
            let bad = Path::new(std::ffi::OsStr::from_bytes(b"/a\xffb"));
            assert!(replay_file_text("1", bad, "ab").is_err());
        }
    }

    #[test]
    fn the_overlap_of_two_directories_is_resolved_through_missing_parts() {
        let base = std::env::temp_dir().join(format!("certfuzz-resolve-{}", std::process::id()));
        std::fs::create_dir_all(&base).unwrap();
        assert!(refuse_overlap(&base, &base.join("x/y")).is_err());
        assert!(
            refuse_overlap(
                &base,
                &base.join(format!(
                    "../{}/x",
                    base.file_name().unwrap().to_str().unwrap()
                ))
            )
            .is_err()
        );
        assert!(refuse_overlap(&base, &base.with_extension("other")).is_ok());
        assert!(refuse_overlap(&base, &base.join("missing/../x")).is_err());
        std::fs::remove_dir_all(&base).unwrap();
    }
}
