// SPDX-License-Identifier: Apache-2.0
//! What a case or a row of the violation table is, as JSON and as words.
//!
//! Owns the shared description that `emit` writes next to a certificate and
//! `explain` prints, the names of fields and verdicts (those of the report of
//! `certfuzz-run`), and how a clause target reads as a citation. It must not
//! contain the generation of a case or the reading of the command line.

use serde_json::{Map, Value, json};

use crate::diff::{case_expect, excused_without, row_relaxed};
use crate::diff::{case_rows, expect_view};
use crate::pki::{Case, Expect, Expected, Trigger, Violation, violations};

/// The row of the violation table with this id.
pub(super) fn row(id: &str) -> Option<&'static Violation> {
    violations().iter().find(|row| row.id == id)
}

/// The expectation of the conforming certificate: accepted everywhere.
const CONFORMING_EXPECT: Expect = Expect {
    parse: Expected::Accept,
    verify: Expected::Accept,
    path: Expected::Accept,
};

/// The JSON of a row: its id, how strongly the specification asks for the
/// rule, whom it binds, the clause targets and what a conforming target
/// answers per operation.
pub(super) fn row_json(id: &str) -> Value {
    let (level, party, clause, expect) = match row(id) {
        Some(row) => (
            json!(row.level),
            json!(row.party),
            row.clause.to_vec(),
            row.expect,
        ),
        None => (Value::Null, Value::Null, Vec::new(), CONFORMING_EXPECT),
    };
    json!({
        "id": id,
        "level": level,
        "party": party,
        "clause": clause,
        "expect": expect_view(expect),
    })
}

/// The fields that describe `case`, which the JSON of `emit` and of
/// `explain` both start with.
pub(super) fn case_fields(case: &Case) -> Map<String, Value> {
    let labels: Vec<Value> = case
        .labels
        .iter()
        .map(|(path, label)| json!({ "id": label.id, "path": path.0 }))
        .collect();
    let rows: Vec<Value> = case_rows(case)
        .into_iter()
        .map(|id| {
            let mut row = row_json(id);
            row["relaxed"] = json!(row_relaxed(case, id));
            row
        })
        .collect();
    let Value::Object(map) = json!({
        "certfuzz_version": case.certfuzz_version,
        "profile": case.profile,
        "pool_seed": case.pool_seed,
        "subject_kind": case.subject.0.config_name(),
        "issuer_kind": case.issuer.0.config_name(),
        "violation": case.violation,
        "choices": case.choices.len(),
        "labels": labels,
        "rows": rows,
        "expect": case_expect(case),
        "excused_without": excused_without(case),
    }) else {
        unreachable!("json! of an object is an object")
    };
    map
}

/// How a clause target reads: `https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.1`
/// as `RFC 5280 section 4.1.2.1`, the converted ITU texts and the Baseline
/// Requirements by their clause number. A target of another shape is kept
/// as it is.
pub(super) fn citation(target: &str) -> String {
    let clause_number = |slug: &str| -> String {
        let numbers: Vec<&str> = slug
            .split('-')
            .take_while(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
            .collect();
        numbers.join(".")
    };
    if let Some((text, section)) = target.split_once('#') {
        if let Some(number) = text.strip_prefix("https://www.rfc-editor.org/rfc/rfc") {
            let section = section.strip_prefix("section-").unwrap_or(section);
            return format!("RFC {number} section {section}");
        }
        for (name, label) in [
            ("itu/x690.md", "X.690"),
            ("itu/x680.md", "X.680"),
            ("cabforum/BR.md", "TLS Baseline Requirements"),
        ] {
            if text.ends_with(name) {
                let number = clause_number(section);
                if !number.is_empty() {
                    return format!("{label} {number}");
                }
            }
        }
    }
    target.to_owned()
}

/// How a case gets the label of a row, in words.
pub(super) fn trigger_text(trigger: &Trigger) -> String {
    match trigger {
        Trigger::Entry => "an entry of the catalog".to_owned(),
        Trigger::BrEntry => "an entry of the Baseline Requirements catalog".to_owned(),
        Trigger::Deviation(id) => format!("the encoding deviation {id}"),
        Trigger::Implied => {
            "decided from what was built, or added with another violation".to_owned()
        }
        Trigger::Edge(_) => "a defect of a chain".to_owned(),
        Trigger::Extra(_) => "an extra of a chain's graph".to_owned(),
    }
}

/// The text of one row: id, level and party, the citations and what a
/// conforming target answers.
pub(super) fn row_text(row: &Value) -> String {
    let word = |value: &Value| value.as_str().unwrap_or("-").to_owned();
    let clauses: Vec<String> = row["clause"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(|target| format!("  cites: {} ({target})\n", citation(target)))
        .collect();
    let relaxed = if row["relaxed"] == json!(true) {
        "  relaxed in this case: a parse may accept (an extension value that targets need not recognise)\n"
    } else {
        ""
    };
    format!(
        "{}: level {}, binds {}\n{}  as the table says: {}\n{relaxed}",
        word(&row["id"]),
        word(&row["level"]),
        word(&row["party"]),
        clauses.concat(),
        verdicts_text(&row["expect"]),
    )
}

/// `parse X, verify Y, path Z` for an `expect` object; a feature that decides
/// a verdict follows it.
fn verdicts_text(expect: &Value) -> String {
    let word = |value: &Value| value.as_str().unwrap_or("-").to_owned();
    let verdict = |op: &str| match expect[op]["feature"].as_str() {
        Some(feature) => format!(
            "{} (reject if the target has {feature})",
            word(&expect[op]["verdict"])
        ),
        None => word(&expect[op]["verdict"]),
    };
    format!(
        "parse {}, verify {}, path {}",
        verdict("parse"),
        verdict("verify"),
        verdict("path")
    )
}

/// The text that `explain` prints for a case.
pub(super) fn case_text(case: &Case, fields: &Map<String, Value>) -> String {
    let mut text = format!(
        "certfuzz {}\nprofile {}\npool seed {}\nkeys: subject {}, issuer {}\nchoices: {}\n",
        case.certfuzz_version,
        case.profile,
        case.pool_seed,
        case.subject.0.config_name(),
        case.issuer.0.config_name(),
        case.choices.len(),
    );
    text.push_str(&match case.violation {
        Some(id) => format!("violation applied: {id}\n"),
        None => "violation applied: none\n".to_owned(),
    });
    if case.labels.is_empty() {
        text.push_str("labels: none, the certificate conforms\n");
    } else {
        text.push_str("labels:\n");
        for (path, label) in &case.labels {
            let at: Vec<String> = path.0.iter().map(usize::to_string).collect();
            text.push_str(&format!("  {} at /{}\n", label.id, at.join("/")));
        }
    }
    text.push_str(&format!(
        "what a conforming target does with this case: {}\n",
        verdicts_text(&fields["expect"])
    ));
    if let Some(features) = fields["excused_without"]
        .as_array()
        .filter(|f| !f.is_empty())
    {
        let names: Vec<&str> = features.iter().filter_map(Value::as_str).collect();
        text.push_str(&format!(
            "a target that does not declare {} may reject it; certfuzz-run excuses that\n",
            names.join(", ")
        ));
    }
    text.push_str("the rules, each as the table says:\n");
    for row in fields["rows"].as_array().into_iter().flatten() {
        for line in row_text(row).lines() {
            text.push_str(&format!("  {line}\n"));
        }
    }
    text
}
