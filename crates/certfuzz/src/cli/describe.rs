// SPDX-License-Identifier: Apache-2.0
//! What a case or a row of the violation table is, as JSON.
//!
//! Owns the description that `emit` writes next to a certificate and the
//! names of its fields and verdicts (those of the report of `certfuzz-run`).
//! It must not contain the generation of a case or the reading of the
//! command line.

use serde_json::{Map, Value, json};

use crate::diff::{case_expect, excused_without, row_relaxed};
use crate::diff::{case_rows, expect_view};
use crate::pki::{Case, Expect, Expected, Violation, violations};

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
