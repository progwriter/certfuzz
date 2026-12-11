// SPDX-License-Identifier: Apache-2.0
//! The Duvet coverage gate over `duvet report --json`.
//!
//! Owns: reading the JSON of `.duvet/coverage.toml` (which, unlike
//! `config.toml`, lists the specifications, so the report has every
//! requirement), counting how each MUST of RFC 5280 4.1, 4.2 and 6.1 is
//! covered, failing when one is not, and checking the exception, todo and
//! step files. It must not contain: running Duvet (see `duvet`) or anything
//! about the snapshot.
//!
//! A requirement is covered when any annotation overlaps it: a `test`, a
//! citation (`type=implementation`), an `implication`, or an `exception` or
//! `todo` of `.duvet/exceptions/` and `.duvet/todos/`. Partial coverage by a
//! test (the JSON's `incomplete`) counts as covered and is only reported: a
//! quote often covers one sentence of a longer requirement. An exception or
//! todo must quote the whole requirement, and must not overlap a requirement
//! that a test or citation covers (it would be stale). The BR 7.1
//! requirements and the SHOULDs of the gated sections are counted and never
//! fail the gate.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::annotations;

const RFC5280: &str = "https://www.rfc-editor.org/rfc/rfc5280";
/// The sections of RFC 5280 whose MUSTs are gated, with their subsections.
const GATED: [&str; 3] = ["4.1", "4.2", "6.1"];
/// The section of the BR whose requirements are reported.
const BR_SECTION: &str = "7-1-";
const BR_FILE: &str = "BR.md";
/// The directories of Duvet's exception and todo files.
const TRIAGE_DIRS: [&str; 2] = [".duvet/exceptions", ".duvet/todos"];
/// The directory of the hand-written requirements, where each `[[spec]]`
/// is one requirement of the gate.
const STEPS_DIR: &str = ".duvet/steps";
/// Problems named in an error; the rest are counted.
const LISTED: usize = 20;

/// How the requirements of a set are covered; each counted once, by the first
/// of test, implication, exception, todo that applies.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub total: usize,
    pub tested: usize,
    pub implications: usize,
    pub exceptions: usize,
    pub todos: usize,
    pub uncovered: usize,
    /// Tested or implied requirements whose text a quote covers only in
    /// part. Todos are not counted: Duvet marks every todo incomplete.
    pub partial: usize,
}

impl Counts {
    fn add(&mut self, how: Coverage, partial: bool) {
        self.total += 1;
        match how {
            Coverage::Tested => self.tested += 1,
            Coverage::Implication => self.implications += 1,
            Coverage::Exception => self.exceptions += 1,
            Coverage::Todo => self.todos += 1,
            Coverage::Uncovered => self.uncovered += 1,
        }
        if partial && matches!(how, Coverage::Tested | Coverage::Implication) {
            self.partial += 1;
        }
    }

    fn line(&self) -> String {
        format!(
            "{} tested, {} implied, {} exceptions, {} todos, {} uncovered; {} of the covered only partly quoted",
            self.tested,
            self.implications,
            self.exceptions,
            self.todos,
            self.uncovered,
            self.partial
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Coverage {
    Tested,
    Implication,
    Exception,
    Todo,
    Uncovered,
}

/// What the report says of the requirements.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// The MUSTs of each gated section of RFC 5280 (`4.1`, `4.2`, `6.1`).
    pub musts: BTreeMap<String, Counts>,
    /// The SHOULDs of the gated sections of RFC 5280, reported only.
    pub shoulds: Counts,
    /// The MUSTs of BR 7.1, reported only.
    pub br_musts: Counts,
    /// The SHOULDs of BR 7.1, reported only.
    pub br_shoulds: Counts,
    /// `section: text` of every uncovered MUST of the gated sections.
    pub uncovered: Vec<String>,
    /// Gated MUSTs whose exception or todo quotes only part of them.
    pub partial_triage: Vec<String>,
    /// Gated MUSTs that an exception or todo overlaps and a test or citation
    /// covers too.
    pub stale: Vec<String>,
    /// `file:line section` of exceptions and todos that no gated MUST
    /// overlaps. Reported only.
    pub dead: Vec<String>,
}

impl Report {
    /// The lines `cargo xtask duvet` prints.
    pub fn summary(&self) -> String {
        let mut out = String::new();
        for (section, counts) in &self.musts {
            out.push_str(&format!(
                "duvet coverage: RFC 5280 {section}: {} MUSTs: {}\n",
                counts.total,
                counts.line()
            ));
        }
        out.push_str(&format!(
            "duvet coverage (report only): RFC 5280 {} SHOULDs: {}\n",
            self.shoulds.total,
            self.shoulds.line()
        ));
        out.push_str(&format!(
            "duvet coverage (report only): BR 7.1 {} MUSTs: {}\n",
            self.br_musts.total,
            self.br_musts.line()
        ));
        out.push_str(&format!(
            "duvet coverage (report only): BR 7.1 {} SHOULDs: {}\n",
            self.br_shoulds.total,
            self.br_shoulds.line()
        ));
        if !self.dead.is_empty() {
            out.push_str(&format!(
                "duvet coverage (report only): {} exceptions or todos overlap no MUST of the gated sections:\n  {}\n",
                self.dead.len(),
                self.dead.join("\n  ")
            ));
        }
        out
    }

    /// Fails when a MUST of a gated section has no coverage, or an exception
    /// or todo is partial or stale.
    pub fn check(&self) -> Result<(), String> {
        let mut problems = Vec::new();
        for (list, what) in [
            (
                &self.uncovered,
                "MUSTs of RFC 5280 4.1, 4.2 and 6.1 have no test, citation, implication, exception or todo; \
                 annotate a test, or add an entry to .duvet/exceptions/ (certfuzz will not generate it) or \
                 .duvet/todos/ (planned)",
            ),
            (
                &self.partial_triage,
                "MUSTs have an exception or todo that quotes only part of them; quote the whole requirement",
            ),
            (
                &self.stale,
                "MUSTs have an exception or todo and a test or citation; delete the exception or todo",
            ),
        ] {
            if list.is_empty() {
                continue;
            }
            let mut shown: Vec<&str> = list.iter().take(LISTED).map(String::as_str).collect();
            if list.len() > LISTED {
                shown.push("...");
            }
            problems.push(format!("{} {what}:\n  {}", list.len(), shown.join("\n  ")));
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(problems.join("\n"))
        }
    }
}

/// The gated section (`4.1`, `4.2` or `6.1`) of a Duvet section id such as
/// `section-4.2.1.10`; `None` for any other section, `section-4.10` included.
fn gated_section(id: &str) -> Option<&'static str> {
    let number = id.strip_prefix("section-")?;
    let mut parts = number.split('.');
    let head = format!("{}.{}", parts.next()?, parts.next()?);
    GATED.into_iter().find(|g| *g == head)
}

/// How the status of a requirement covers it, whether a test or citation and
/// an exception or todo both do (`stale`), and whether a triage entry covers
/// only part of it.
struct Status {
    how: Coverage,
    partial: bool,
    stale: bool,
    partial_triage: bool,
}

fn status(status: Option<&Value>) -> Status {
    let chars = |key: &str| {
        status
            .and_then(|s| s.get(key))
            .and_then(Value::as_u64)
            .unwrap_or(0)
    };
    let spec = chars("spec");
    let triage = chars("exception").max(chars("todo"));
    let how = if chars("test") > 0 || chars("citation") > 0 {
        Coverage::Tested
    } else if chars("implication") > 0 {
        Coverage::Implication
    } else if chars("exception") > 0 {
        Coverage::Exception
    } else if chars("todo") > 0 {
        Coverage::Todo
    } else {
        Coverage::Uncovered
    };
    Status {
        how,
        partial: chars("incomplete") > 0,
        stale: triage > 0 && (chars("test") > 0 || chars("citation") > 0),
        partial_triage: (chars("exception") > 0 && chars("exception") < spec)
            || (chars("todo") > 0 && chars("todo") < spec),
    }
}

fn first_line(comment: &str) -> String {
    let flat: Vec<&str> = comment.split_whitespace().collect();
    let text = flat.join(" ");
    match text.char_indices().nth(90) {
        Some((end, _)) => format!("{}...", &text[..end]),
        None => text,
    }
}

/// The number of `[[spec]]` requirements of the files of `.duvet/steps/`.
pub fn count_steps(root: &Path) -> Result<usize, String> {
    let mut files = Vec::new();
    toml_files(&root.join(STEPS_DIR), &mut files)?;
    let mut steps = 0;
    for path in files {
        let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let table: toml::Table = text
            .parse()
            .map_err(|e| format!("{}: {e}", path.display()))?;
        steps += table
            .get("spec")
            .and_then(toml::Value::as_array)
            .map_or(0, Vec::len);
    }
    Ok(steps)
}

/// Counts the coverage of `json`, the output of `duvet report --json`, in
/// which the files of `.duvet/steps/` must make `steps` requirements.
pub fn evaluate(json: &str, steps: usize) -> Result<Report, String> {
    let value: Value =
        serde_json::from_str(json).map_err(|e| format!("duvet coverage report: {e}"))?;
    let annotations = value
        .get("annotations")
        .and_then(Value::as_array)
        .ok_or("duvet coverage report: no `annotations` array")?;
    let statuses = value.get("statuses");
    let mut report = Report::default();
    let mut step_requirements = 0;
    let mut reached: BTreeSet<u64> = BTreeSet::new();
    for (index, annotation) in annotations.iter().enumerate() {
        if annotation.get("type").and_then(Value::as_str) != Some("SPEC") {
            continue;
        }
        let text = |key: &str| annotation.get(key).and_then(Value::as_str).unwrap_or("");
        if text("source").starts_with(STEPS_DIR) {
            step_requirements += 1;
        }
        let entry = statuses.and_then(|s| s.get(index.to_string()));
        let found = status(entry);
        let (path, section, level) = (text("target_path"), text("target_section"), text("level"));
        if path == RFC5280 {
            let Some(gated) = gated_section(section) else {
                continue;
            };
            let named = || format!("{section}: {}", first_line(text("comment")));
            match level {
                "MUST" => {
                    report
                        .musts
                        .entry(gated.to_owned())
                        .or_default()
                        .add(found.how, found.partial);
                    reached.extend(
                        entry
                            .and_then(|s| s.get("related"))
                            .and_then(Value::as_array)
                            .into_iter()
                            .flatten()
                            .filter_map(Value::as_u64),
                    );
                    if found.how == Coverage::Uncovered {
                        report.uncovered.push(named());
                    }
                    if found.partial_triage {
                        report.partial_triage.push(named());
                    }
                    if found.stale {
                        report.stale.push(named());
                    }
                }
                "SHOULD" => report.shoulds.add(found.how, found.partial),
                _ => {}
            }
        } else if path.ends_with(BR_FILE) && section.starts_with(BR_SECTION) {
            match level {
                "MUST" => report.br_musts.add(found.how, found.partial),
                "SHOULD" => report.br_shoulds.add(found.how, found.partial),
                _ => {}
            }
        }
    }
    for gated in GATED {
        if !report.musts.contains_key(gated) {
            return Err(format!(
                "duvet coverage report: no MUST in RFC 5280 {gated}; is RFC 5280 a \
                 `[[specification]]` of .duvet/coverage.toml?"
            ));
        }
    }
    if step_requirements != steps {
        return Err(format!(
            "duvet coverage report: {step_requirements} requirements from {STEPS_DIR}/ but the files have {steps} `[[spec]]`; \
             is .duvet/coverage.toml reading them, and do their quotes and targets parse?"
        ));
    }
    for (index, annotation) in annotations.iter().enumerate() {
        let kind = annotation.get("type").and_then(Value::as_str);
        if matches!(kind, Some("EXCEPTION" | "TODO"))
            && !u64::try_from(index).is_ok_and(|i| reached.contains(&i))
        {
            let text = |key: &str| annotation.get(key).and_then(Value::as_str).unwrap_or("");
            report.dead.push(format!(
                "{}:{} {}",
                text("source"),
                annotation.get("line").and_then(Value::as_u64).unwrap_or(0),
                text("target_section")
            ));
        }
    }
    Ok(report)
}

fn toml_files(dir: &Path, found: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    };
    for entry in entries {
        let path = entry.map_err(|e| format!("{}: {e}", dir.display()))?.path();
        if path.is_dir() {
            toml_files(&path, found)?;
        } else if path.extension().is_some_and(|e| e == "toml") {
            found.push(path);
        }
    }
    found.sort();
    Ok(())
}

/// Problems of one exception or todo file: an entry without a quote, a todo
/// without a reason, a target that is not a free specification.
fn triage_problems(file: &str, text: &str, pinned: &[String]) -> Vec<String> {
    let table: toml::Table = match text.parse() {
        Ok(table) => table,
        Err(e) => return vec![format!("{file}: {e}")],
    };
    let file_target = table.get("target").and_then(toml::Value::as_str);
    let mut problems = Vec::new();
    for kind in ["exception", "todo"] {
        let Some(entries) = table.get(kind).and_then(toml::Value::as_array) else {
            continue;
        };
        for (n, entry) in entries.iter().enumerate() {
            let field = |key: &str| {
                entry
                    .get(key)
                    .and_then(toml::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            };
            let at = format!("{file}: [[{kind}]] #{}", n + 1);
            if field("quote").is_none() {
                problems.push(format!("{at}: no quote"));
            }
            if field("reason").is_none() {
                problems.push(format!(
                    "{at}: no reason; say why it is not covered by a test"
                ));
            }
            match entry
                .get("target")
                .and_then(toml::Value::as_str)
                .or(file_target)
            {
                None => problems.push(format!("{at}: no target")),
                Some(target) if !annotations::is_free_target(target, pinned) => {
                    problems.push(format!(
                        "{at}: target {target} is neither an RFC URL of a pinned text nor a pinned file; \
                         an ITU-T text is not redistributable and has no exceptions or todos"
                    ));
                }
                Some(_) => {}
            }
        }
    }
    problems
}

/// Checks every file of `.duvet/exceptions/` and `.duvet/todos/`.
pub fn check_triage_files(root: &Path) -> Result<(), String> {
    let pinned = annotations::pinned_files(root)?;
    let mut files = Vec::new();
    for dir in TRIAGE_DIRS {
        toml_files(&root.join(dir), &mut files)?;
    }
    let mut problems = Vec::new();
    for path in files {
        let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let name = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .display()
            .to_string();
        problems.extend(triage_problems(&name, &text, &pinned));
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::specs::tests::scratch;
    use serde_json::json;

    const BR: &str = ".duvet/specifications/cabforum/BR.md";

    const RFC_URL: &str = "https://www.rfc-editor.org/rfc/rfc5280";

    /// One annotation of the JSON: a requirement of `path`, with the status
    /// Duvet writes for it (`{}` for none).
    struct Row {
        path: &'static str,
        section: &'static str,
        level: &'static str,
        source: &'static str,
        status: Value,
    }

    fn row(path: &'static str, section: &'static str, level: &'static str, status: Value) -> Row {
        Row {
            path,
            section,
            level,
            source: "x.toml",
            status,
        }
    }

    fn must(section: &'static str, status: Value) -> Row {
        row(RFC_URL, section, "MUST", status)
    }

    /// Duvet's JSON for `rows` and the exceptions and todos at `triage`
    /// (their annotation indexes follow the rows).
    fn json_of(rows: &[Row], triage: &[(&str, &str)]) -> String {
        let mut annotations = Vec::new();
        let mut statuses = serde_json::Map::new();
        for (index, r) in rows.iter().enumerate() {
            annotations.push(json!({
                "source": r.source, "target_path": r.path, "target_section": r.section,
                "line": 1, "type": "SPEC", "level": r.level, "comment": "The thing MUST be so.\nReally.",
            }));
            statuses.insert(index.to_string(), r.status.clone());
        }
        for (kind, section) in triage {
            annotations.push(json!({
                "source": ".duvet/todos/x.toml", "target_path": RFC_URL, "target_section": section,
                "line": 7, "type": kind, "comment": "because",
            }));
        }
        json!({ "annotations": annotations, "statuses": statuses }).to_string()
    }

    /// The three gated sections, each with one tested MUST, and `rows`.
    fn gated(mut rows: Vec<Row>) -> Vec<Row> {
        let mut all = vec![
            must("section-4.1.2.1", json!({"spec": 9, "test": 9})),
            must("section-4.2.1.1", json!({"spec": 9, "test": 9})),
            must("section-6.1.1", json!({"spec": 9, "test": 9})),
        ];
        all.append(&mut rows);
        all
    }

    fn evaluate_rows(rows: Vec<Row>) -> Result<Report, String> {
        evaluate(&json_of(&gated(rows), &[]), 0)
    }

    fn evaluate_musts(items: &[(&'static str, Value)]) -> Result<Report, String> {
        evaluate_rows(items.iter().map(|(s, v)| must(s, v.clone())).collect())
    }

    #[test]
    fn an_uncovered_must_fails_the_gate() {
        let r = evaluate_musts(&[
            ("section-4.1.2.2", json!({"spec": 20, "incomplete": 20})),
            ("section-4.1.2.3", json!({"spec": 20, "test": 20})),
        ])
        .unwrap();
        assert_eq!(r.musts["4.1"].uncovered, 1);
        let e = r.check().unwrap_err();
        assert!(
            e.contains("section-4.1.2.2: The thing MUST be so. Really."),
            "{e}"
        );
        assert!(!e.contains("4.1.2.3"), "{e}");
    }

    #[test]
    fn a_requirement_without_a_status_is_uncovered() {
        let r = evaluate_musts(&[("section-4.2.1.3", json!(null))]).unwrap();
        assert_eq!(r.musts["4.2"].uncovered, 1);
        assert!(r.check().is_err());
    }

    /// What Duvet writes for a requirement `key` covers entirely, and for one
    /// it covers `part` characters of.
    fn status_of(key: &str, part: u64) -> Value {
        let mut s = json!({"spec": 20, key: part});
        // Duvet marks a todo incomplete over its whole text, and any other
        // requirement over what no annotation covers.
        if key == "todo" {
            s["incomplete"] = json!(20);
        } else if part < 20 {
            s["incomplete"] = json!(20 - part);
        }
        s
    }

    #[test]
    fn every_kind_of_coverage_passes() {
        for key in ["test", "citation", "implication", "exception", "todo"] {
            let r = evaluate_musts(&[
                ("section-4.2.1.3", status_of(key, 20)),
                ("section-6.1.3", status_of(key, 20)),
            ])
            .unwrap();
            r.check().unwrap_or_else(|e| panic!("{key}: {e}"));
            assert_eq!(r.musts["4.2"].uncovered, 0, "{key}");
        }
    }

    #[test]
    fn a_partial_test_is_covered_and_reported_but_a_partial_triage_entry_fails() {
        for key in ["test", "citation", "implication"] {
            let r = evaluate_musts(&[("section-4.2.1.3", status_of(key, 5))]).unwrap();
            r.check().unwrap_or_else(|e| panic!("{key}: {e}"));
            assert_eq!(r.musts["4.2"].partial, 1, "{key}");
        }
        for key in ["exception", "todo"] {
            let r = evaluate_musts(&[("section-4.2.1.3", status_of(key, 5))]).unwrap();
            let e = r.check().unwrap_err();
            assert!(
                e.contains("quotes only part") && e.contains("section-4.2.1.3"),
                "{key}: {e}"
            );
            assert_eq!(r.musts["4.2"].partial, 0, "{key}");
        }
    }

    #[test]
    fn todos_are_not_counted_as_partly_quoted() {
        // Duvet marks a todo incomplete over its whole requirement.
        let r = evaluate_musts(&[(
            "section-4.2.1.3",
            json!({"spec": 20, "todo": 20, "incomplete": 20}),
        )])
        .unwrap();
        r.check().unwrap();
        assert_eq!((r.musts["4.2"].todos, r.musts["4.2"].partial), (1, 0));
        assert!(
            r.summary().contains("0 of the covered only partly quoted"),
            "{}",
            r.summary()
        );
    }

    #[test]
    fn an_exception_or_todo_next_to_a_test_or_citation_is_stale() {
        for (triage, tested) in [
            ("exception", "test"),
            ("todo", "test"),
            ("exception", "citation"),
            ("todo", "citation"),
        ] {
            let r = evaluate_musts(&[(
                "section-4.2.1.3",
                json!({"spec": 20, triage: 20, tested: 5, "incomplete": 15}),
            )])
            .unwrap();
            let e = r.check().unwrap_err();
            assert!(
                e.contains("delete the exception or todo") && e.contains("4.2.1.3"),
                "{triage} {tested}: {e}"
            );
        }
        // An implication next to a triage entry is not a test.
        let ok = evaluate_musts(&[(
            "section-4.2.1.3",
            json!({"spec": 20, "exception": 20, "implication": 20}),
        )])
        .unwrap();
        ok.check().unwrap();
    }

    #[test]
    fn each_kind_is_counted_once_by_its_precedence() {
        let r = evaluate_rows(vec![
            must(
                "section-4.1.2.1",
                json!({"spec": 9, "test": 9, "incomplete": 4}),
            ),
            must("section-4.1.2.2", json!({"spec": 9, "citation": 9})),
            must("section-4.1.2.3", json!({"spec": 9, "implication": 9})),
            must("section-4.1.2.4", json!({"spec": 9, "exception": 9})),
            must(
                "section-4.1.2.5",
                json!({"spec": 9, "todo": 9, "incomplete": 9}),
            ),
            must("section-4.1.2.6", json!({"spec": 9, "incomplete": 9})),
        ])
        .unwrap();
        assert_eq!(
            r.musts["4.1"],
            Counts {
                total: 7,
                tested: 3,
                implications: 1,
                exceptions: 1,
                todos: 1,
                uncovered: 1,
                partial: 1,
            }
        );
    }

    #[test]
    fn sections_outside_the_gate_do_not_fail_it() {
        let uncovered = json!({"spec": 20, "incomplete": 20});
        let r = evaluate_rows(vec![
            // Not subsections of 4.1, 4.2 or 6.1.
            must("section-4.10", uncovered.clone()),
            must("section-4.3", uncovered.clone()),
            must("section-5.1.2.3", uncovered.clone()),
            must("section-6", uncovered.clone()),
            must("section-6.2", uncovered.clone()),
            must("appendix-A.1", uncovered.clone()),
            // Another specification's section of the same number.
            row(
                "https://www.rfc-editor.org/rfc/rfc6818",
                "section-4.1",
                "MUST",
                uncovered.clone(),
            ),
            row(BR, "6-1-5-key-sizes", "MUST", uncovered),
        ])
        .unwrap();
        r.check().unwrap();
        assert_eq!(r.musts.len(), 3);
        assert_eq!(r.musts["4.1"].total, 1);
    }

    #[test]
    fn a_section_whose_number_starts_like_a_gated_one_is_not_gated() {
        for section in [
            "section-4.11",
            "section-4.20.1",
            "section-6.10",
            "section-4",
            "section-41.2",
        ] {
            assert_eq!(gated_section(section), None, "{section}");
        }
        for (section, gated) in [
            ("section-4.1", "4.1"),
            ("section-4.1.2.6", "4.1"),
            ("section-4.2.1.10", "4.2"),
            ("section-6.1.5", "6.1"),
        ] {
            assert_eq!(gated_section(section), Some(gated), "{section}");
        }
    }

    #[test]
    fn shoulds_and_the_br_are_counted_and_never_fail() {
        let uncovered = json!({"spec": 20, "incomplete": 20});
        let r = evaluate_rows(vec![
            row(RFC_URL, "section-4.2.1.3", "SHOULD", uncovered.clone()),
            row(
                RFC_URL,
                "section-4.2.1.4",
                "SHOULD",
                json!({"spec": 1, "test": 1}),
            ),
            row(RFC_URL, "section-4.2.1.4", "MAY", uncovered.clone()),
            row(BR, "7-1-2-1-1-root-ca-validity", "MUST", uncovered.clone()),
            row(
                BR,
                "7-1-2-1-1-root-ca-validity",
                "MUST",
                json!({"spec": 1, "test": 1}),
            ),
            row(BR, "7-1-1-version-number-s", "SHOULD", uncovered.clone()),
            row(BR, "7-2-crl-profile", "MUST", uncovered),
        ])
        .unwrap();
        r.check().unwrap();
        assert_eq!(
            (r.shoulds.total, r.shoulds.uncovered, r.shoulds.tested),
            (2, 1, 1)
        );
        assert_eq!((r.br_musts.total, r.br_musts.uncovered), (2, 1));
        assert_eq!((r.br_shoulds.total, r.br_shoulds.uncovered), (1, 1));
        let summary = r.summary();
        assert!(summary.contains("RFC 5280 4.1: 1 MUSTs"), "{summary}");
        assert!(
            summary.contains("(report only): BR 7.1 2 MUSTs"),
            "{summary}"
        );
    }

    #[test]
    fn a_gated_section_without_musts_fails() {
        let full = gated(Vec::new());
        for skip in ["section-4.1.2.1", "section-4.2.1.1", "section-6.1.1"] {
            let rows: Vec<Row> = full
                .iter()
                .filter(|r| r.section != skip)
                .map(|r| must(r.section, r.status.clone()))
                .collect();
            let e = evaluate(&json_of(&rows, &[]), 0).unwrap_err();
            assert!(e.contains("no MUST in RFC 5280"), "{skip}: {e}");
        }
        for json in [
            json_of(&[], &[]),
            json_of(
                &[row(
                    RFC_URL,
                    "section-4.1.2.2",
                    "SHOULD",
                    json!({"spec": 1, "test": 1}),
                )],
                &[],
            ),
            json_of(&[row(BR, "7-1-1-version-number-s", "MUST", json!({}))], &[]),
        ] {
            assert!(
                evaluate(&json, 0)
                    .unwrap_err()
                    .contains("no MUST in RFC 5280")
            );
        }
    }

    #[test]
    fn the_steps_of_the_files_must_all_be_in_the_report() {
        let mut rows = gated(Vec::new());
        for _ in 0..2 {
            rows.push(Row {
                source: ".duvet/steps/rfc5280-6.toml",
                ..must("section-6.1.3", json!({"spec": 9, "test": 9}))
            });
        }
        let json = json_of(&rows, &[]);
        evaluate(&json, 2).unwrap();
        for expected in [0, 1, 3] {
            let e = evaluate(&json, expected).unwrap_err();
            assert!(
                e.contains("2 requirements from .duvet/steps/"),
                "{expected}: {e}"
            );
        }
    }

    #[test]
    fn steps_are_counted_from_the_spec_tables_of_every_file() {
        let dir = scratch("steps-count");
        assert_eq!(count_steps(&dir).unwrap(), 0);
        fs::create_dir_all(dir.join(".duvet/steps/sub")).unwrap();
        let spec = "[[spec]]\ntarget = \"t\"\nlevel = \"MUST\"\nquote = \"q\"\n";
        fs::write(
            dir.join(".duvet/steps/a.toml"),
            format!("# c\n{spec}{spec}"),
        )
        .unwrap();
        fs::write(dir.join(".duvet/steps/sub/b.toml"), spec).unwrap();
        fs::write(dir.join(".duvet/steps/notes.txt"), spec).unwrap();
        assert_eq!(count_steps(&dir).unwrap(), 3);
        fs::write(dir.join(".duvet/steps/c.toml"), "[[spec]\n").unwrap();
        assert!(count_steps(&dir).is_err());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn triage_entries_that_overlap_no_gated_must_are_listed() {
        let mut rows = gated(Vec::new());
        // The todo is annotation 4 and the exception 5; only the todo is
        // related to a MUST (a SHOULD does not count).
        rows[0].status = json!({"spec": 9, "todo": 9, "incomplete": 9, "related": [4]});
        rows.push(row(
            RFC_URL,
            "section-4.2.1.2",
            "SHOULD",
            json!({"spec": 9, "exception": 9, "related": [5]}),
        ));
        let json = json_of(
            &rows,
            &[
                ("TODO", "section-4.1.2.1"),
                ("EXCEPTION", "section-4.2.1.2"),
            ],
        );
        let r = evaluate(&json, 0).unwrap();
        r.check().unwrap();
        assert_eq!(r.dead, [".duvet/todos/x.toml:7 section-4.2.1.2"]);
        assert!(
            r.summary()
                .contains("1 exceptions or todos overlap no MUST"),
            "{}",
            r.summary()
        );
    }

    #[test]
    fn malformed_reports_fail() {
        for json in ["", "[]", "{}", "{\"annotations\": 3}", "not json"] {
            assert!(evaluate(json, 0).is_err(), "{json}");
        }
    }

    #[test]
    fn the_error_lists_at_most_twenty_requirements() {
        let rows: Vec<(&str, Value)> = (0..25)
            .map(|_| ("section-4.1.2.2", json!({"spec": 1, "incomplete": 1})))
            .collect();
        let e = evaluate_musts(&rows).unwrap().check().unwrap_err();
        assert!(e.starts_with("25 MUSTs"), "{e}");
        assert_eq!(e.matches("section-4.1.2.2").count(), 20, "{e}");
        assert!(e.ends_with("..."), "{e}");
    }

    const PINNED_SUMS: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  cabforum/BR.md\n\
         ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  www.rfc-editor.org/rfc/rfc5280.txt\n";
    const OK_URL: &str = "https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.2";

    fn pinned() -> Vec<String> {
        vec![
            ".duvet/specifications/cabforum/BR.md".to_owned(),
            ".duvet/specifications/www.rfc-editor.org/rfc/rfc5280.txt".to_owned(),
        ]
    }

    fn problems(text: &str) -> Vec<String> {
        triage_problems("t.toml", text, &pinned())
    }

    #[test]
    fn complete_entries_pass() {
        let text = format!(
            "[[exception]]\ntarget = \"{OK_URL}\"\nquote = \"q\"\nreason = \"r\"\n\
             [[todo]]\ntarget = \"{OK_URL}\"\nquote = \"q\"\nreason = \"r\"\n"
        );
        assert_eq!(problems(&text), Vec::<String>::new());
        let shared = format!(
            "target = \"{OK_URL}\"\n[[todo]]\nquote = \"q\"\nreason = \"r\"\n\
             [[exception]]\nquote = \"q\"\nreason = \"r\"\n"
        );
        assert_eq!(problems(&shared), Vec::<String>::new());
        let br = "[[todo]]\ntarget = \".duvet/specifications/cabforum/BR.md#7-1-1\"\nquote = \"q\"\nreason = \"r\"\n";
        assert_eq!(problems(br), Vec::<String>::new());
    }

    #[test]
    fn a_todo_without_a_reason_fails() {
        for reason in ["", "reason = \"\"\n", "reason = \"   \"\n", "reason = 3\n"] {
            let text = format!("[[todo]]\ntarget = \"{OK_URL}\"\nquote = \"q\"\n{reason}");
            let p = problems(&text);
            assert_eq!(p.len(), 1, "{reason:?}: {p:?}");
            assert!(p[0].contains("[[todo]] #1: no reason"), "{p:?}");
        }
    }

    #[test]
    fn an_exception_without_a_reason_or_quote_fails() {
        let p = problems(&format!(
            "[[exception]]\ntarget = \"{OK_URL}\"\nquote = \"q\"\n"
        ));
        assert!(p[0].contains("[[exception]] #1: no reason"), "{p:?}");
        let p = problems(&format!(
            "[[todo]]\ntarget = \"{OK_URL}\"\nreason = \"r\"\n"
        ));
        assert!(p[0].contains("no quote"), "{p:?}");
    }

    #[test]
    fn an_entry_without_a_target_fails() {
        let p = problems("[[todo]]\nquote = \"q\"\nreason = \"r\"\n");
        assert!(p[0].contains("no target"), "{p:?}");
    }

    #[test]
    fn an_itu_target_fails_however_it_is_spelled() {
        for target in [
            ".duvet/specifications/itu/x690.md#8-3-2",
            "./.duvet/specifications/itu/x690.md#8-3-2",
            ".duvet/specifications/cabforum/../itu/x690.md#8-3-2",
            "/abs/.duvet/specifications/itu/x680.md#1",
            "https://example.com/rfc/rfc5280#section-4.1",
        ] {
            for kind in ["exception", "todo"] {
                let entry =
                    format!("[[{kind}]]\ntarget = \"{target}\"\nquote = \"q\"\nreason = \"r\"\n");
                let p = problems(&entry);
                assert_eq!(p.len(), 1, "{kind} {target}: {p:?}");
                assert!(p[0].contains("ITU-T"), "{p:?}");
                let file_wide = format!(
                    "target = \"{target}\"\n{}",
                    entry.replace(&format!("target = \"{target}\"\n"), "")
                );
                assert_eq!(problems(&file_wide).len(), 1, "{file_wide}");
            }
        }
    }

    #[test]
    fn an_rfc_url_must_be_of_a_pinned_rfc() {
        for kind in ["exception", "todo"] {
            let entry = |target: &str| {
                format!("[[{kind}]]\ntarget = \"{target}\"\nquote = \"q\"\nreason = \"r\"\n")
            };
            assert_eq!(problems(&entry(OK_URL)), Vec::<String>::new());
            let p = problems(&entry(
                "https://www.rfc-editor.org/rfc/rfc3279#section-2.2.2",
            ));
            assert_eq!(p.len(), 1, "{kind}: {p:?}");
            assert!(
                p[0].contains("neither an RFC URL of a pinned text"),
                "{p:?}"
            );
        }
    }

    #[test]
    fn an_unparsable_file_fails() {
        let p = problems("[[todo]\n");
        assert_eq!(p.len(), 1);
        assert!(p[0].starts_with("t.toml:"), "{p:?}");
    }

    #[test]
    fn the_files_of_both_directories_are_checked_recursively() {
        let dir = scratch("triage-files");
        fs::create_dir_all(dir.join(".duvet/specifications")).unwrap();
        fs::write(dir.join(".duvet/specifications/SHA256SUMS"), PINNED_SUMS).unwrap();
        check_triage_files(&dir).unwrap();
        let ok = format!("[[todo]]\ntarget = \"{OK_URL}\"\nquote = \"q\"\nreason = \"r\"\n");
        let bad = format!("[[todo]]\ntarget = \"{OK_URL}\"\nquote = \"q\"\n");
        fs::create_dir_all(dir.join(".duvet/todos/deep/er")).unwrap();
        fs::create_dir_all(dir.join(".duvet/exceptions")).unwrap();
        fs::write(dir.join(".duvet/todos/a.toml"), &ok).unwrap();
        fs::write(dir.join(".duvet/todos/notes.txt"), "[[todo]]").unwrap();
        check_triage_files(&dir).unwrap();
        fs::write(dir.join(".duvet/todos/deep/er/b.toml"), &bad).unwrap();
        let e = check_triage_files(&dir).unwrap_err();
        assert!(
            e.contains(".duvet/todos/deep/er/b.toml") && e.contains("no reason"),
            "{e}"
        );
        fs::remove_file(dir.join(".duvet/todos/deep/er/b.toml")).unwrap();
        fs::write(
            dir.join(".duvet/exceptions/c.toml"),
            bad.replace("todo", "exception"),
        )
        .unwrap();
        let e = check_triage_files(&dir).unwrap_err();
        assert!(e.contains(".duvet/exceptions/c.toml"), "{e}");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn nothing_to_check_passes() {
        let dir = scratch("triage-none");
        check_triage_files(&dir).unwrap();
        let _ = fs::remove_dir_all(dir);
    }
}
