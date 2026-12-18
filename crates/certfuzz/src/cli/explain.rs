// SPDX-License-Identifier: Apache-2.0
//! `certfuzz explain`: says what a replay file or a row of the violation
//! table means.
//!
//! Owns the choice between a file and a row id and the refusal of a replay
//! that `certfuzz-run` owns. It must not contain the text of a description,
//! which `describe` owns.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use super::describe::{case_fields, case_text, row, row_json, row_text, trigger_text};
use super::{CliError, FORMAT, Format, Output};
use crate::diff::CONFORMING;
use crate::engine::{Budget, Tail, TestCase};
use crate::io::{ReplayFile, read_replay};
use crate::pki::{KeyPool, profile_from_config};

/// The ids of the profiles of replays that only `certfuzz-run` can run.
const NOT_EXPLAINED: &[&str] = &["chain", "br-chain", "bettertls", "limbo", "corpus"];

/// The note for a replay written by another version of certfuzz, whose
/// choices may draw something else.
fn version_note(file: &ReplayFile) -> Option<String> {
    file.certfuzz_version
        .as_deref()
        .filter(|version| *version != crate::VERSION)
        .map(|version| {
            format!(
                "certfuzz: the replay was written by certfuzz {version}, this is {}; the case may differ\n",
                crate::VERSION
            )
        })
}

fn finish(document: Value, text: String, format: Format) -> Result<String, CliError> {
    match format {
        Format::Text => Ok(text),
        Format::Json => {
            let mut text = serde_json::to_string_pretty(&document)
                .map_err(|e| CliError::new(e.to_string()))?;
            text.push('\n');
            Ok(text)
        }
    }
}

/// The largest replay file read: the longest one that certfuzz writes is
/// tens of kilobytes, and a file that is not one should not be read whole.
pub const MAX_REPLAY_BYTES: u64 = 1 << 20;

fn read_bounded(path: &Path) -> Result<String, CliError> {
    let fail = |e: &dyn std::fmt::Display| CliError::new(format!("{}: {e}", path.display()));
    let mut bytes = Vec::new();
    fs::File::open(path)
        .and_then(|file| file.take(MAX_REPLAY_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|e| fail(&e))?;
    if u64::try_from(bytes.len()).map_or(true, |len| len > MAX_REPLAY_BYTES) {
        return Err(fail(&format!(
            "is not a replay file: it is larger than {MAX_REPLAY_BYTES} bytes"
        )));
    }
    String::from_utf8(bytes).map_err(|_| fail(&"is not a replay file: it is not text"))
}

fn explain_replay(path: &Path, format: Format) -> Result<Output, CliError> {
    let text = read_bounded(path)?;
    // The profile decides whether this command can read the file at all, so
    // it is looked at before the lines that only a generated case has.
    let profile_line = text
        .lines()
        .find_map(|line| line.strip_prefix("profile="))
        .unwrap_or_default();
    let id = profile_line.split(';').next().unwrap_or_default();
    if NOT_EXPLAINED.contains(&id) {
        return Err(CliError::new(format!(
            "{}: a {id} replay is run by `certfuzz-run replay`, which this command does not read",
            path.display()
        )));
    }
    let file = read_replay(&text).map_err(|e| CliError::new(format!("{}: {e}", path.display())))?;
    let profile = profile_from_config(&file.profile)
        .map_err(|e| CliError::new(format!("{}: {e}", path.display())))?;
    let pool = KeyPool::new(file.pool_seed);
    let mut tc = TestCase::replay(file.choices.clone(), Tail::Simplest, Budget::default());
    let case = profile.generate(&mut tc, &pool).map_err(|stop| {
        CliError::new(format!(
            "{}: the replay does not generate a case: {stop:?}",
            path.display()
        ))
    })?;
    let mut fields = case_fields(&case);
    let words = case_text(&case, &fields);
    fields.insert("format".to_owned(), json!(FORMAT));
    fields.insert("command".to_owned(), json!("explain"));
    fields.insert(
        "input".to_owned(),
        json!({ "kind": "replay", "file": path.display().to_string() }),
    );
    Ok(Output {
        stdout: finish(Value::Object(fields), words, format)?,
        stderr: version_note(&file).unwrap_or_default(),
    })
}

/// The lines that say how a case gets a row's label. The triggers of a row
/// are alternatives: any one of them gives the label, so several are listed
/// as such and not as repeated lines of the same sentence.
fn triggers_text(triggers: &[String]) -> String {
    match triggers {
        [] => String::new(),
        [only] => format!("  a case gets it from: {only}\n"),
        several => {
            let mut text = "  a case gets it from any one of:\n".to_owned();
            for trigger in several {
                text.push_str(&format!("    - {trigger}\n"));
            }
            text
        }
    }
}

fn explain_row(id: &str, format: Format) -> Result<Output, CliError> {
    let triggers: Vec<String> = row(id)
        .map(|row| row.triggers.iter().map(trigger_text).collect())
        .unwrap_or_default();
    let row = row_json(id);
    let mut words = row_text(&row);
    words.push_str(&triggers_text(&triggers));
    let document = json!({
        "format": FORMAT,
        "command": "explain",
        "input": { "kind": "row", "id": id },
        "row": row,
        "triggers": triggers,
    });
    Ok(Output {
        stdout: finish(document, words, format)?,
        stderr: String::new(),
    })
}

/// What `explain` was asked about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// A replay file.
    Replay(PathBuf),
    /// The id of a row of the violation table (or `conforming`).
    Row(String),
}

/// Explains `target`.
pub(super) fn explain(target: &Target, format: Format) -> Result<Output, CliError> {
    match target {
        Target::Replay(path) => {
            let named = path.to_str().unwrap_or_default();
            if !path.exists() && (named == CONFORMING || row(named).is_some()) {
                return Err(CliError::new(format!(
                    "{named}: no such file; to explain the row, use --row {named}"
                )));
            }
            explain_replay(path, format)
        }
        Target::Row(id) if id == CONFORMING || row(id).is_some() => explain_row(id, format),
        Target::Row(id) => Err(CliError::new(format!(
            "{id:?} is not the id of a row of the violation table"
        ))),
    }
}
