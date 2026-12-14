// SPDX-License-Identifier: Apache-2.0
//! The causes files of a run (`--causes-out`, `--suppress`) and the report
//! section that says what is new.
//!
//! Owns reading and writing a [`CauseFile`], refusing a file of another
//! format, and the text of the `new`, `gone` and `suppressed` section. Must
//! not contain what a cause is or how a run's causes are classified (that is
//! `certfuzz::diff`).

use std::fmt::Write as _;
use std::path::Path;

use certfuzz::diff::{
    CAUSES_FORMAT, Cause, CauseFile, Causes, Classification, Matrix, MatrixOp, ShrinkEnd,
};

use crate::{ShrunkCause, cut};

/// Reads the causes file `path`.
///
/// # Errors
///
/// The message of a failed read, text that is not a causes file, or a
/// `format` other than [`CAUSES_FORMAT`].
pub fn read_causes(path: &Path) -> Result<CauseFile, String> {
    let name = path.display();
    let text = std::fs::read_to_string(path).map_err(|e| format!("{name}: {e}"))?;
    let value: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("{name}: not JSON: {e}"))?;
    match value.get("format") {
        Some(format) if format.as_u64() == Some(u64::from(CAUSES_FORMAT)) => {}
        Some(format) if format.is_u64() => {
            return Err(format!(
                "{name}: causes format {format}, this build reads format {CAUSES_FORMAT}"
            ));
        }
        Some(format) => {
            return Err(format!(
                "{name}: not a causes file: format is {format}, not an unsigned integer"
            ));
        }
        None => return Err(format!("{name}: not a causes file: no format")),
    }
    serde_json::from_value(value).map_err(|e| format!("{name}: not a causes file: {e}"))
}

/// Writes `file` as JSON to `path`.
///
/// # Errors
///
/// The message of the failed serialization or file operation.
pub fn write_causes(path: &Path, file: &CauseFile) -> Result<(), String> {
    let mut text = serde_json::to_string_pretty(file).map_err(|e| e.to_string())?;
    text.push('\n');
    std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))
}

/// What a run's causes come to, with the counts that never gate.
pub struct Triage {
    /// The causes of the run.
    pub causes: Causes,
    /// Their classification against the suppress files, if any were given.
    pub classification: Option<Classification>,
}

impl Triage {
    /// Whether the run has a cause that no suppress file lists.
    #[must_use]
    pub fn has_new(&self) -> bool {
        self.classification
            .as_ref()
            .is_some_and(|c| !c.new.is_empty())
    }
}

/// The causes of `matrix`, a run with the key kind `kind`, and, if
/// `suppress` is not empty, their classification against it.
#[must_use]
pub fn triage(matrix: &Matrix, kind: &str, suppress: &[CauseFile]) -> Triage {
    let causes = matrix.causes(kind);
    let classification = (!suppress.is_empty()).then(|| causes.classify(suppress));
    Triage {
        causes,
        classification,
    }
}

fn plural(n: u64) -> &'static str {
    if n == 1 { "" } else { "s" }
}

fn cause_text(cause: &Cause) -> String {
    let op = match cause.op {
        MatrixOp::Parse => "parse",
        MatrixOp::Verify => "verify",
        MatrixOp::Path => "path",
    };
    format!("{} {op} {} {}", cause.target, cause.row, cause.flag.name())
}

fn labels_text(ids: &[&str]) -> String {
    if ids.is_empty() {
        "none".to_owned()
    } else {
        ids.join(", ")
    }
}

fn render_shrunk(out: &mut String, item: &ShrunkCause) {
    let found = match &item.shrink {
        Ok(found) => found,
        Err(message) => {
            let _ = writeln!(out, "      not shrunk: {message}");
            for line in &item.panics {
                let _ = writeln!(out, "      unreproduced panic while shrinking, {line}");
            }
            return;
        }
    };
    let ((labels_before, labels_after), (choices_before, choices_after)) =
        (found.labels(), found.choices());
    let files = item
        .files
        .as_ref()
        .map_or(String::new(), |files| format!("; {files}"));
    if found.end() == ShrinkEnd::NotReproduced {
        let _ = writeln!(
            out,
            "      not reproduced; example written unshrunk: labels [{}]; choices {choices_before}{files}",
            labels_text(&labels_before),
        );
    } else {
        let _ = writeln!(
            out,
            "      shrunk: labels [{}] -> [{}]; choices {choices_before} -> {choices_after}; {} call{}; {}{files}",
            labels_text(&labels_before),
            labels_text(&labels_after),
            found.calls(),
            plural(found.calls()),
            found.end().name()
        );
    }
    let drift: Vec<String> = found
        .drift()
        .iter()
        .map(|d| format!("{} {} -> {}", d.target, d.before.name(), d.after.name()))
        .collect();
    if !drift.is_empty() {
        let _ = writeln!(
            out,
            "      drifted (the shrunk chain stands otherwise on other targets): {}",
            drift.join("; ")
        );
    }
    for line in &item.answers {
        let _ = writeln!(out, "        {}", cut(line, 160));
    }
    for line in &item.panics {
        let _ = writeln!(out, "      unreproduced panic while shrinking, {line}");
    }
}

/// The section of the report before the group report: the new causes, the
/// gone ones, and the count of the suppressed ones beside the counts that
/// are reported and never gate. Each new cause that was shrunk (`shrunk`,
/// see `--shrink`) is followed by what the shrink found. Empty without a
/// classification.
#[must_use]
pub fn render_triage(triage: &Triage, shrunk: &[ShrunkCause]) -> String {
    let Some(classification) = &triage.classification else {
        return String::new();
    };
    let mut out = String::new();
    let _ = writeln!(out, "new ({})", classification.new.len());
    for count in &classification.new {
        let _ = writeln!(
            out,
            "  {}  {} case{}  example case {}",
            cause_text(&count.cause),
            count.cases,
            plural(count.cases),
            count.example
        );
        if let Some(item) = shrunk.iter().find(|s| s.count.cause == count.cause) {
            render_shrunk(&mut out, item);
        }
    }
    let _ = writeln!(out, "gone ({})", classification.gone.len());
    for cause in &classification.gone {
        let _ = writeln!(out, "  {}", cause_text(cause));
    }
    let _ = writeln!(
        out,
        "suppressed: {} cause{}, {} case{}    reported: split {} cell{}; explained/flagged path {} finding{}\n",
        classification.suppressed_causes,
        plural(classification.suppressed_causes),
        classification.suppressed_cases,
        plural(classification.suppressed_cases),
        triage.causes.split_cells,
        plural(triage.causes.split_cells),
        triage.causes.explained_path_findings,
        plural(triage.causes.explained_path_findings)
    );
    out
}
