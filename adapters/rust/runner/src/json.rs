// SPDX-License-Identifier: Apache-2.0
//! The report of a run as one JSON document (`--format json`).
//!
//! Owns the document's shape ([`FORMAT`]) and its conversion from the report
//! types. It must not contain anything that runs a target or decides what a
//! finding is, and nothing that varies between two runs of the same
//! arguments: no times, no batch counts (those are `--stats`, on stderr).

use serde_json::{Map, Value, json};

use certfuzz::diff::{
    Cause, CauseCount, CorpusReport, Explanation, Finding, Group, GroupKey, Kind, Observed,
    OpStats, PathFinding, PathGroup, PathGroupKey, PathKind, PathReport, Report, ShrinkEnd,
    feature_name,
};
use certfuzz_adapter::{Capability, Field, Op, Outcome, RejectClass, Response, SigAlg, Verdict};

use crate::path::{expected_text, kind_text as path_kind_text};
use crate::{
    CorpusRun, LimboCounts, Options, RunMeta, ShrunkCause, Triage, Unreproduced, choices_text,
    explanation_text, kind_text,
};

/// The `format` of the document. Fields are only added within a format
/// version; renaming, removing or changing the meaning of one is a new one.
pub const FORMAT: u32 = 1;

/// A file the run was asked to write and could not.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriteError {
    /// The file or directory.
    pub path: String,
    /// What failed.
    pub error: String,
}

impl WriteError {
    /// The failure `error` of the operation on `path`.
    #[must_use]
    pub fn new(path: &std::path::Path, error: &dyn std::fmt::Display) -> Self {
        Self {
            path: path.display().to_string(),
            error: format!("{}: {error}", path.display()),
        }
    }
}

/// What the report of the run is about.
pub enum Body<'a> {
    /// The parse and verify differential.
    ParseVerify(&'a Report),
    /// The path differential, with the counts of a limbo run.
    Path(&'a PathReport, Option<&'a LimboCounts>),
    /// A directory of parse inputs.
    Corpus(&'a CorpusRun),
}

/// Everything the document is made of.
pub struct Document<'a> {
    /// `run` or `replay`.
    pub command: &'static str,
    /// The options of the run.
    pub options: &'a Options,
    /// The targets, profile and seed.
    pub meta: &'a RunMeta,
    /// The report.
    pub body: Body<'a>,
    /// The causes and their classification, if the run computed the matrix.
    pub triage: Option<&'a Triage>,
    /// The shrinks of the new causes.
    pub shrunk: &'a [ShrunkCause],
    /// The panics that no replay reproduced.
    pub unreproduced: &'a Unreproduced,
    /// The exit status of the process: 2 if a write failed.
    pub exit_status: u8,
    /// The files that could not be written, which the run went on without.
    pub write_errors: &'a [WriteError],
}

fn op_name(op: Op) -> &'static str {
    match op {
        Op::Parse => "parse",
        Op::Verify => "verify",
        Op::Path => "path",
    }
}

fn field_name(field: Field) -> &'static str {
    match field {
        Field::Serial => "serial",
        Field::Issuer => "issuer",
        Field::Subject => "subject",
        Field::Validity => "validity",
        Field::Spki => "spki",
        Field::Extensions => "extensions",
        Field::BasicConstraints => "basic-constraints",
        Field::KeyUsage => "key-usage",
        Field::ExtKeyUsage => "ext-key-usage",
        Field::SubjectAltName => "subject-alt-name",
    }
}

fn reject_class_name(class: RejectClass) -> &'static str {
    match class {
        RejectClass::Encoding => "encoding",
        RejectClass::Structure => "structure",
        RejectClass::Policy => "policy",
        RejectClass::Signature => "signature",
        RejectClass::Algorithm => "algorithm",
        RejectClass::Time => "time",
        RejectClass::Usage => "usage",
        RejectClass::Name => "name",
        RejectClass::Path => "path",
        RejectClass::Other => "other",
    }
}

/// The verdict of an observation (`accept`, `reject`, `unsupported`,
/// `crash`, `timeout`, `resource`, `violation`, `not-run` or `skipped`) and
/// the class of a reject.
fn verdict_of(observed: &Observed) -> (&'static str, Option<&'static str>) {
    match observed {
        Observed::Skipped(_) => ("skipped", None),
        Observed::Ran(Outcome::Returned(Verdict::Accept(_))) => ("accept", None),
        Observed::Ran(Outcome::Returned(Verdict::Reject(r))) => {
            ("reject", Some(reject_class_name(r.class)))
        }
        Observed::Ran(Outcome::Returned(Verdict::Unsupported(_))) => ("unsupported", None),
        Observed::Ran(Outcome::Crash { .. }) => ("crash", None),
        Observed::Ran(Outcome::Timeout { .. }) => ("timeout", None),
        Observed::Ran(Outcome::Resource { .. }) => ("resource", None),
        Observed::Ran(Outcome::Violation(_)) => ("violation", None),
        Observed::Ran(Outcome::NotRun { .. }) => ("not_run", None),
    }
}

/// `class`, `op`, `field` and `detail` of a parse and verify group's kind.
fn kind_fields(kind: &Kind) -> Value {
    let (class, op, field, detail) = match kind {
        Kind::Split(op) => ("split", Some(op_name(*op)), None, None),
        Kind::Field(field) => ("field", Some("parse"), Some(field_name(*field)), None),
        Kind::Crash(op) => ("crash", Some(op_name(*op)), None, None),
        Kind::Timeout(op) => ("timeout", Some(op_name(*op)), None, None),
        Kind::Resource(op) => ("resource", Some(op_name(*op)), None, None),
        Kind::Violation(op, text) => ("violation", Some(op_name(*op)), None, Some(text.as_str())),
    };
    json!({ "class": class, "op": op, "field": field, "detail": detail })
}

fn path_kind_fields(kind: &PathKind) -> Value {
    let (class, detail) = match kind {
        PathKind::Split => ("split", None),
        PathKind::VsExpectation => ("path-expectation", None),
        PathKind::InvalidChain => ("invalid-chain", None),
        PathKind::ModelMismatch => ("model-mismatch", None),
        PathKind::Crash => ("crash", None),
        PathKind::Timeout => ("timeout", None),
        PathKind::Resource => ("resource", None),
        PathKind::Violation(text) => ("violation", Some(text.as_str())),
    };
    json!({ "class": class, "op": "path", "field": null, "detail": detail })
}

fn observation(target: &str, observed: &Observed) -> Map<String, Value> {
    let (verdict, class) = verdict_of(observed);
    let mut map = Map::new();
    map.insert("target".to_owned(), json!(target));
    map.insert("observed".to_owned(), json!(observed.describe()));
    map.insert("verdict".to_owned(), json!(verdict));
    map.insert("reject_class".to_owned(), json!(class));
    let chain = match observed {
        Observed::Ran(Outcome::Returned(Verdict::Accept(Response::Path { chain }))) => {
            chain.clone()
        }
        _ => None,
    };
    map.insert("path".to_owned(), json!(chain));
    let missing = match observed {
        Observed::Skipped(capability)
        | Observed::Ran(Outcome::Returned(Verdict::Unsupported(capability))) => {
            Some(capability_json(capability))
        }
        _ => None,
    };
    map.insert("capability".to_owned(), json!(missing));
    map
}

fn sig_alg_name(alg: SigAlg) -> &'static str {
    match alg {
        SigAlg::RsaPkcs1Sha1 => "rsa-pkcs1-sha1",
        SigAlg::RsaPkcs1Sha256 => "rsa-pkcs1-sha256",
        SigAlg::RsaPkcs1Sha384 => "rsa-pkcs1-sha384",
        SigAlg::RsaPkcs1Sha512 => "rsa-pkcs1-sha512",
        SigAlg::RsaPssSha1 => "rsa-pss-sha1",
        SigAlg::RsaPssSha256 => "rsa-pss-sha256",
        SigAlg::RsaPssSha384 => "rsa-pss-sha384",
        SigAlg::RsaPssSha512 => "rsa-pss-sha512",
        SigAlg::EcdsaP256Sha256 => "ecdsa-p256-sha256",
        SigAlg::EcdsaP384Sha384 => "ecdsa-p384-sha384",
        SigAlg::EcdsaP521Sha512 => "ecdsa-p521-sha512",
        SigAlg::Ed25519 => "ed25519",
        SigAlg::MlDsa44 => "ml-dsa-44",
        SigAlg::MlDsa65 => "ml-dsa-65",
        SigAlg::MlDsa87 => "ml-dsa-87",
        SigAlg::DsaSha256 => "dsa-sha256",
    }
}

/// What a target did not declare: the operation and, as far as it is the
/// cause, the signature algorithm, the key size and the feature.
fn capability_json(capability: &Capability) -> Value {
    json!({
        "op": op_name(capability.op),
        "sig_alg": capability.sig_alg.map(sig_alg_name),
        "key_bits": capability.key_bits,
        "feature": capability.feature.map(feature_name),
    })
}

fn merged(mut base: Value, extra: Value) -> Value {
    if let (Some(base), Value::Object(extra)) = (base.as_object_mut(), extra) {
        base.extend(extra);
    }
    base
}

fn op_stats(s: &OpStats, with_excused: bool) -> Value {
    let mut map = Map::new();
    for (name, n) in [
        ("accept", s.accept),
        ("reject", s.reject),
        ("skipped", s.skipped),
        ("crash", s.crash),
        ("timeout", s.timeout),
        ("resource", s.resource),
        ("violation", s.violation),
        ("not_run", s.not_run),
    ] {
        map.insert(name.to_owned(), json!(n));
    }
    if with_excused {
        map.insert("excused".to_owned(), json!(s.excused));
    }
    Value::Object(map)
}

fn partition_json(partition: &[(String, usize)]) -> Value {
    let classes = partition.iter().map(|(_, c)| *c).max().map_or(0, |m| m + 1);
    Value::Array(
        (0..classes)
            .map(|class| {
                partition
                    .iter()
                    .filter(|(_, c)| *c == class)
                    .map(|(t, _)| json!(t))
                    .collect()
            })
            .collect(),
    )
}

fn choices_json(map: &mut Map<String, Value>, choices: &[certfuzz::engine::Choice], full: bool) {
    map.insert("choices".to_owned(), json!(choices.len()));
    if full {
        map.insert("choices_text".to_owned(), json!(choices_text(choices)));
    }
}

fn finding_json(example: &Finding, full: bool) -> Value {
    let replay = &example.replay;
    let mut map = Map::new();
    map.insert(
        "certfuzz_version".to_owned(),
        json!(replay.certfuzz_version),
    );
    map.insert("profile".to_owned(), json!(replay.profile));
    map.insert("pool_seed".to_owned(), json!(replay.pool_seed));
    choices_json(&mut map, &replay.choices, full);
    let targets: Vec<Value> = example
        .targets
        .iter()
        .map(|t| {
            let mut map = observation(&t.target, &t.observed);
            map.insert("value".to_owned(), json!(t.value));
            map.insert("adapter_reject".to_owned(), json!(t.adapter_reject));
            map.insert("rejected_parse".to_owned(), json!(t.rejected_parse));
            Value::Object(map)
        })
        .collect();
    map.insert("targets".to_owned(), Value::Array(targets));
    Value::Object(map)
}

fn group_json(key: &GroupKey, group: &Group, full: bool) -> Value {
    let partitions: Vec<Value> = group
        .partitions
        .iter()
        .map(|(partition, (count, example))| {
            json!({
                "count": count,
                "classes": partition_json(partition),
                "example": finding_json(example, full),
            })
        })
        .collect();
    merged(
        kind_fields(&key.kind),
        json!({
            "kind": kind_text(&key.kind),
            "labels": key.labels,
            "count": group.count,
            "partitions": partitions,
        }),
    )
}

fn path_finding_json(example: &PathFinding, full: bool) -> Value {
    let replay = &example.replay;
    let mut map = Map::new();
    map.insert(
        "certfuzz_version".to_owned(),
        json!(replay.certfuzz_version),
    );
    map.insert("profile".to_owned(), json!(replay.profile));
    map.insert("pool_seed".to_owned(), json!(replay.pool_seed));
    choices_json(&mut map, &replay.choices, full);
    map.insert(
        "expected".to_owned(),
        json!(expected_text(&replay.expected)),
    );
    let targets: Vec<Value> = example
        .targets
        .iter()
        .map(|t| {
            let mut map = observation(&t.target, &t.observed);
            map.insert("adapter_reject".to_owned(), json!(t.adapter_reject));
            map.insert("chain_breaks".to_owned(), json!(t.chain_breaks));
            map.insert(
                "explanation".to_owned(),
                json!(t.explanation.as_ref().map(explanation_text)),
            );
            Value::Object(map)
        })
        .collect();
    map.insert("targets".to_owned(), Value::Array(targets));
    Value::Object(map)
}

fn path_group_json(key: &PathGroupKey, group: &PathGroup, full: bool) -> Value {
    let partitions: Vec<Value> = group
        .partitions
        .iter()
        .map(|(partition, (count, example))| {
            json!({
                "count": count,
                "classes": partition_json(partition),
                "example": path_finding_json(example, full),
            })
        })
        .collect();
    merged(
        path_kind_fields(&key.kind),
        json!({
            "kind": path_kind_text(&key.kind),
            "explanation": explanation_text(&key.explanation),
            "labels": key.labels,
            "count": group.count,
            "partitions": partitions,
        }),
    )
}

fn section<'a, K: 'a, G: 'a>(
    groups: Vec<(&'a K, &'a G)>,
    count: impl Fn(&G) -> u64,
    to_json: impl Fn(&K, &G) -> Value,
) -> Value {
    let findings: u64 = groups.iter().map(|(_, g)| count(g)).sum();
    json!({
        "groups": groups.len(),
        "findings": findings,
        "list": groups.iter().map(|(k, g)| to_json(k, g)).collect::<Vec<_>>(),
    })
}

fn parse_verify_json(report: &Report, full: bool) -> (Value, Value) {
    let counts = json!({
        "cases": report.cases,
        "ungenerated": report.ungenerated,
        "targets": report.targets.iter().map(|t| json!({
            "target": t.target,
            "parse": op_stats(&t.parse, true),
            "verify": op_stats(&t.verify, true),
        })).collect::<Vec<_>>(),
    });
    let one = |groups: Vec<(&GroupKey, &Group)>| {
        section(groups, |g: &Group| g.count, |k, g| group_json(k, g, full))
    };
    let sections = json!({
        "divergences": one(report.divergences().collect()),
        "crashes": one(report.crashes().collect()),
        "violations": one(report.violations().collect()),
    });
    (counts, sections)
}

fn path_json(report: &PathReport, full: bool) -> (Value, Value) {
    let counts = json!({
        "cases": report.cases,
        "ungenerated": report.ungenerated,
        "targets": report.targets.iter().map(|t| json!({
            "target": t.target,
            "path": op_stats(&t.path, false),
        })).collect::<Vec<_>>(),
    });
    let one = |groups: Vec<(&PathGroupKey, &PathGroup)>| {
        section(
            groups,
            |g: &PathGroup| g.count,
            |k, g| path_group_json(k, g, full),
        )
    };
    let explained = report
        .divergences()
        .filter(|(k, _)| k.explanation != Explanation::Unexplained && !k.explanation.is_flagged())
        .collect();
    let sections = json!({
        "unexplained": one(report.unexplained().collect()),
        "model_mismatches": one(report.model_mismatches().collect()),
        "flagged": one(report.flagged().collect()),
        "explained": one(explained),
        "crashes": one(report.crashes().collect()),
        "violations": one(report.violations().collect()),
    });
    (counts, sections)
}

fn skipped_json(skipped: &[(impl AsRef<str>, u64)]) -> Value {
    Value::Array(
        skipped
            .iter()
            .map(|(reason, count)| json!({ "reason": reason.as_ref(), "count": count }))
            .collect(),
    )
}

fn limbo_json(counts: &LimboCounts) -> Value {
    json!({
        "selected": counts.selected,
        "run": counts.run,
        "skipped": skipped_json(&counts.skipped),
    })
}

fn corpus_json(run: &CorpusRun) -> Value {
    let report: &CorpusReport = &run.report;
    let tallies: Vec<Value> = report
        .tallies
        .iter()
        .map(|t| {
            json!({
                "target": t.target,
                "accept": t.accepted,
                "reject": t.rejected,
                "excused": t.excused,
                "failed": t.failed,
                "other": t.other,
            })
        })
        .collect();
    let splits: Vec<Value> = report
        .splits
        .iter()
        .map(|(key, examples)| {
            json!({
                "accepting": key.accepting,
                "rejecting": key.rejecting,
                "count": examples.count,
                "examples": examples.names,
            })
        })
        .collect();
    let pairs: Vec<Value> = report
        .pairs()
        .into_iter()
        .map(|((accepting, rejecting), count)| {
            json!({ "accepting": accepting, "rejecting": rejecting, "count": count })
        })
        .collect();
    let failures: Vec<Value> = report
        .failures
        .iter()
        .map(|((target, flag), examples)| {
            json!({
                "target": target,
                "flag": flag.name(),
                "count": examples.count,
                "examples": examples.names,
            })
        })
        .collect();
    json!({
        "dir": run.dir.display().to_string(),
        "run": run.counts.run,
        "skipped": skipped_json(&run.counts.skipped),
        "tallies": tallies,
        "split_inputs": report.split_inputs(),
        "splits": splits,
        "pairs": pairs,
        "failures": failures,
    })
}

fn cause_json(cause: &Cause) -> Value {
    serde_json::to_value(cause).expect("a cause is strings and a flag, which always serialize")
}

fn cause_count_json(count: &CauseCount) -> Value {
    json!({
        "cause": cause_json(&count.cause),
        "cases": count.cases,
        "example": count.example,
    })
}

fn triage_json(triage: &Triage) -> Value {
    let classification = triage.classification.as_ref().map(|c| {
        json!({
            "new": c.new.iter().map(cause_count_json).collect::<Vec<_>>(),
            "gone": c.gone.iter().map(cause_json).collect::<Vec<_>>(),
            "suppressed_causes": c.suppressed_causes,
            "suppressed_cases": c.suppressed_cases,
        })
    });
    json!({
        "causes": triage.causes.list.iter().map(cause_count_json).collect::<Vec<_>>(),
        "split_cells": triage.causes.split_cells,
        "explained_path_findings": triage.causes.explained_path_findings,
        "classification": classification,
    })
}

fn shrunk_json(item: &ShrunkCause) -> Value {
    let (status, reason, found) = match &item.shrink {
        Ok(found) => {
            let ((labels_before, labels_after), (choices_before, choices_after)) =
                (found.labels(), found.choices());
            let (status, reason) = match found.end() {
                ShrinkEnd::NotReproduced => (
                    "not-reproduced",
                    Some("the example did not raise the cause when run again".to_owned()),
                ),
                end @ (ShrinkEnd::Budget | ShrinkEnd::TimeUp) => {
                    ("budget", Some(end.name().to_owned()))
                }
                ShrinkEnd::FixedPoint | ShrinkEnd::Reused => ("shrunk", None),
            };
            let found = json!({
                "labels_before": labels_before,
                "labels_after": labels_after,
                "choices_before": choices_before,
                "choices_after": choices_after,
                "calls": found.calls(),
                "end": found.end().name(),
                "reproduced": found.end() != ShrinkEnd::NotReproduced,
                "drift": found.drift().iter().map(|d| json!({
                    "target": d.target,
                    "before": d.before.name(),
                    "after": d.after.name(),
                })).collect::<Vec<_>>(),
            });
            (status, reason, found)
        }
        Err(message) => (
            if item.not_applicable {
                "not-applicable"
            } else {
                "failed"
            },
            Some(message.clone()),
            Value::Null,
        ),
    };
    let records: Vec<Value> = item
        .records
        .iter()
        .map(|answer| {
            let mut map = observation(&answer.target, &answer.observed);
            map.insert("op".to_owned(), json!(answer.op));
            Value::Object(map)
        })
        .collect();
    json!({
        "cause": cause_json(&item.count.cause),
        "cases": item.count.cases,
        "example": item.count.example,
        "shrink_status": status,
        "reason": reason,
        "shrink": found,
        "error": item.shrink.as_ref().err(),
        "answers": item.answers,
        "answer_records": records,
        "panics": item.panics,
        "files": item.file_names,
    })
}

/// The document as pretty-printed JSON with a trailing newline. Two runs of
/// the same arguments against the same targets give the same bytes.
///
/// # Errors
///
/// The message of a failed serialization.
pub fn render_json(doc: &Document<'_>) -> Result<String, String> {
    let options = doc.options;
    let full = options.show_choices;
    let replay = doc.command == "replay";
    let (counts, sections, limbo, corpus, report_kind) = match &doc.body {
        Body::ParseVerify(report) => {
            let (counts, sections) = parse_verify_json(report, full);
            (counts, sections, Value::Null, Value::Null, "parse-verify")
        }
        Body::Path(report, limbo) => {
            let (counts, sections) = path_json(report, full);
            (
                counts,
                sections,
                limbo.map_or(Value::Null, limbo_json),
                Value::Null,
                "path",
            )
        }
        Body::Corpus(run) => (
            Value::Null,
            Value::Null,
            Value::Null,
            corpus_json(run),
            "corpus",
        ),
    };
    let generated = !replay && report_kind != "corpus";
    let run = json!({
        "profile": doc.meta.profile,
        "kind": crate::run_kind(options, doc.meta),
        "violations": (generated && report_kind == "parse-verify")
            .then(|| options.violations.clone()),
        "seed": doc.meta.seed,
        "cases": match &doc.body {
            Body::ParseVerify(r) => r.cases,
            Body::Path(r, _) => r.cases,
            Body::Corpus(c) => c.counts.run,
        },
        "replay": options.replay.as_ref().map(|p| p.display().to_string()),
        "limbo": options.limbo.as_ref().map(|p| p.display().to_string()),
        "corpus": options.corpus.as_ref().map(|p| p.display().to_string()),
        "der_out": options.der_out.as_ref().map(|p| p.display().to_string()),
        "workers": crate::selected_workers(options)
            .iter()
            .map(|w| json!({ "name": w.name, "path": w.path.display().to_string() }))
            .collect::<Vec<_>>(),
    });
    let targets: Vec<Value> = doc
        .meta
        .handshakes
        .iter()
        .map(|h| {
            json!({
                "name": h.name,
                "version": h.version,
                "build": h.build,
                "contract_version": h.contract_version,
            })
        })
        .collect();
    let unreproduced: Vec<Value> = doc
        .unreproduced
        .borrow()
        .iter()
        .map(|(target, (batches, detail))| {
            json!({ "target": target, "batches": batches, "first": detail })
        })
        .collect();
    let document = json!({
        "format": FORMAT,
        "certfuzz_version": certfuzz::VERSION,
        "command": doc.command,
        "report": report_kind,
        "run": run,
        "targets": targets,
        "counts": counts,
        "sections": sections,
        "limbo": limbo,
        "corpus": corpus,
        "triage": doc.triage.map(triage_json),
        "shrunk": doc.shrunk.iter().map(shrunk_json).collect::<Vec<_>>(),
        "unreproduced": unreproduced,
        "write_errors": doc.write_errors.iter().map(|e| json!({"path": e.path, "error": e.error})).collect::<Vec<_>>(),
        "exit_status": doc.exit_status,
    });
    let mut text = serde_json::to_string_pretty(&document).map_err(|e| e.to_string())?;
    text.push('\n');
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unreproduced_panics_are_listed_by_target() {
        let unreproduced = Unreproduced::default();
        unreproduced
            .borrow_mut()
            .insert("b".to_owned(), (3, "boom".to_owned()));
        unreproduced
            .borrow_mut()
            .insert("a".to_owned(), (1, "bang".to_owned()));
        let options = Options::default();
        let text = render_json(&Document {
            command: "run",
            options: &options,
            meta: &RunMeta {
                handshakes: Vec::new(),
                profile: "rfc5280".to_owned(),
                seed: 0,
            },
            body: Body::ParseVerify(&Report::new(&[])),
            triage: None,
            shrunk: &[],
            unreproduced: &unreproduced,
            exit_status: 0,
            write_errors: &[],
        })
        .expect("renders");
        assert!(text.ends_with("}\n"));
        let doc: Value = serde_json::from_str(&text).expect("JSON");
        assert_eq!(
            doc["unreproduced"],
            json!([
                {"target": "a", "batches": 1, "first": "bang"},
                {"target": "b", "batches": 3, "first": "boom"},
            ])
        );
        assert_eq!(doc["format"], FORMAT);
    }
}
