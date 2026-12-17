// SPDX-License-Identifier: Apache-2.0
//! `certfuzz emit`: writes generated certificates, with a description of
//! each, for a test suite in another language.
//!
//! Owns the numbering of the cases (case `i` is the case `i` of
//! `certfuzz-run run` with the same options), the files of a case and the
//! refusal of an output directory that holds something. It must not contain
//! the generation of a certificate or the text of a case's description,
//! which `describe` owns.

use std::fs;
use std::path::{Path, PathBuf};

use pem_rfc7468::LineEnding;
use serde_json::{Value, json};

use super::describe::case_fields;
use super::{CliError, FORMAT, Format, Output};
use crate::asn1::{EncodeLimits, encode};
use crate::engine::{Budget, TestCase};
use crate::io::replay_text;
use crate::pki::{Case, KeyKind, KeyPool, Signer, profile_from_options};

/// The profiles that name no single certificate: `certfuzz-run` runs them.
const NOT_EMITTED: &[&str] = &["chain", "br-chain", "bettertls", "limbo", "corpus"];

/// What `certfuzz emit` was asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmitOptions {
    /// The profile id with its options after a `;`.
    pub profile: String,
    /// The key kind of the subject and the issuer.
    pub kind: KeyKind,
    /// `never`, `random` or `entry=N`.
    pub violations: String,
    /// The seed of the key pool and of the first case.
    pub seed: u64,
    /// How many seeds to draw cases from.
    pub cases: u64,
    /// The directory to write to.
    pub out: PathBuf,
    /// What goes to stdout.
    pub format: Format,
}

fn io_error(path: &Path, error: &std::io::Error) -> CliError {
    CliError::new(format!("{}: {error}", path.display()))
}

/// Creates `out` if it is missing; refuses one that holds anything, because
/// files left over from a larger run would read as part of this one.
fn prepare(out: &Path) -> Result<(), CliError> {
    // A link is refused, dangling or not: what it points at is not what the
    // user named, and files would be written there.
    if fs::symlink_metadata(out).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(CliError::new(format!(
            "{}: is a symbolic link; name the directory itself",
            out.display()
        )));
    }
    match fs::read_dir(out) {
        Ok(mut entries) => {
            if entries.next().is_some() {
                return Err(CliError::new(format!(
                    "{}: is not empty; remove it or name a new directory",
                    out.display()
                )));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(out).map_err(|e| io_error(out, &e))
        }
        Err(e) => Err(io_error(out, &e)),
    }
}

/// The SubjectPublicKeyInfo a verifier should be given for `case`.
fn issuer_spki(case: &Case, pool: &KeyPool) -> Option<Vec<u8>> {
    if let Some(spki) = &case.issuer_spki {
        return Some(spki.clone());
    }
    let (kind, index) = case.issuer;
    let spki = pool.signer(kind, index).ok()?.subject_public_key_info();
    encode(&spki, &EncodeLimits::default()).ok()
}

fn write(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), CliError> {
    let path = dir.join(name);
    fs::write(&path, bytes).map_err(|e| io_error(&path, &e))
}

/// What one case wrote, for the manifest.
struct Written {
    index: u64,
    files: Value,
    violation: Option<&'static str>,
}

fn write_case(
    dir: &Path,
    index: u64,
    seed: u64,
    case: &Case,
    pool: &KeyPool,
) -> Result<Written, CliError> {
    let stem = format!("{index:06}");
    let name = |extension: &str| format!("{stem}.{extension}");
    let pem = pem_rfc7468::encode_string("CERTIFICATE", LineEnding::LF, &case.der)
        .map_err(|e| CliError::new(format!("{}: {e}", name("pem"))))?;
    let replay = replay_text(
        &case.certfuzz_version,
        &case.profile,
        case.pool_seed,
        &case.choices,
    );
    let spki = issuer_spki(case, pool);
    let files = json!({
        "der": name("der"),
        "pem": name("pem"),
        "issuer_der": spki.as_ref().map(|_| name("issuer.der")),
        "replay": name("replay"),
        "json": name("json"),
    });
    let mut fields = case_fields(case);
    fields.insert("format".to_owned(), json!(FORMAT));
    fields.insert("index".to_owned(), json!(index));
    fields.insert("seed".to_owned(), json!(seed));
    fields.insert("files".to_owned(), files.clone());
    fields.insert("replay".to_owned(), json!(replay));
    let mut description = serde_json::to_string_pretty(&Value::Object(fields))
        .map_err(|e| CliError::new(e.to_string()))?;
    description.push('\n');
    write(dir, &name("der"), &case.der)?;
    write(dir, &name("pem"), pem.as_bytes())?;
    if let Some(spki) = &spki {
        write(dir, &name("issuer.der"), spki)?;
    }
    write(dir, &name("replay"), replay.as_bytes())?;
    write(dir, &name("json"), description.as_bytes())?;
    Ok(Written {
        index,
        files,
        violation: case.violation,
    })
}

/// Writes the cases of `options` and says what was written.
pub(super) fn emit(options: &EmitOptions) -> Result<Output, CliError> {
    let id = options.profile.split(';').next().unwrap_or_default();
    if NOT_EMITTED.contains(&id) {
        return Err(CliError::new(format!(
            "{id} is not a profile of single certificates: run it with `certfuzz-run`"
        )));
    }
    let profile = profile_from_options(&options.profile, options.kind, &options.violations)
        .map_err(|e| CliError::new(e.to_string()))?;
    prepare(&options.out)?;
    let pool = KeyPool::new(options.seed);
    let mut written = Vec::new();
    let mut skipped = Vec::new();
    let mut notes = String::new();
    for index in 0..options.cases {
        let seed = options.seed.wrapping_add(index);
        let mut tc = TestCase::random(seed, Budget::default());
        match profile.generate(&mut tc, &pool) {
            Ok(case) => match write_case(&options.out, index, seed, &case, &pool) {
                Ok(done) => written.push(done),
                Err(mut error) => {
                    error.notes = notes;
                    return Err(error);
                }
            },
            Err(_) => {
                notes.push_str(&format!(
                    "certfuzz: case {index} (seed {seed}): the profile makes no case, skipped\n"
                ));
                skipped.push(index);
            }
        }
    }
    let out = options.out.display().to_string();
    let stdout = match options.format {
        Format::Text => format!(
            "wrote {} cases to {out} ({} skipped)\n",
            written.len(),
            skipped.len()
        ),
        Format::Json => {
            let cases: Vec<Value> = written
                .iter()
                .map(|w| json!({ "index": w.index, "files": w.files, "violation": w.violation }))
                .collect();
            let document = json!({
                "format": FORMAT,
                "out": out,
                "cases": cases,
                "skipped": skipped,
            });
            let mut text = serde_json::to_string_pretty(&document)
                .map_err(|e| CliError::new(e.to_string()))?;
            text.push('\n');
            text
        }
    };
    Ok(Output {
        stdout,
        stderr: notes,
    })
}
