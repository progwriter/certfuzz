// SPDX-License-Identifier: Apache-2.0
//! `check-layers`: enforce the module and crate boundaries of design doc
//! 0001 section 3.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use proc_macro2::{Delimiter, Spacing, TokenStream, TokenTree};
use serde_json::Value;

/// Name used for references to the adapter-contract crate.
const ADAPTER_CRATE: &str = "certfuzz_adapter";

/// The single source of truth for allowed module edges: `(module, may use)`.
const MODULE_RULES: &[(&str, &[&str])] = &[
    ("asn1", &[]),
    ("engine", &[]),
    ("pki", &["asn1", "engine"]),
    ("driver", &[ADAPTER_CRATE]),
    ("io", &["pki", "engine"]),
    ("diff", &["asn1", "engine", "pki", "io", ADAPTER_CRATE]),
    (
        "cli",
        &[
            "asn1",
            "engine",
            "pki",
            "driver",
            "io",
            "diff",
            ADAPTER_CRATE,
        ],
    ),
];

/// Files directly in `crates/certfuzz/src` that are not modules.
const CRATE_ROOT_FILES: &[&str] = &["lib.rs", "main.rs"];

/// Dependencies `certfuzz-adapter` may have outside of dev-dependencies.
const ADAPTER_DEP_ALLOWLIST: &[&str] = &["thiserror", "serde"];

#[derive(Debug, PartialEq, Eq)]
pub struct Violation {
    pub file: String,
    pub line: Option<usize>,
    pub message: String,
}

impl std::fmt::Display for Violation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.line {
            Some(line) => write!(f, "{}:{line}: {}", self.file, self.message),
            None => write!(f, "{}: {}", self.file, self.message),
        }
    }
}

fn is_module(name: &str) -> bool {
    MODULE_RULES.iter().any(|(m, _)| *m == name)
}

fn allowed_edges(module: &str) -> &'static [&'static str] {
    MODULE_RULES
        .iter()
        .find(|(m, _)| *m == module)
        .map_or(&[], |(_, allowed)| allowed)
}

/// `::` at `toks[i]`; both colons are `Punct`s, the first one joint.
fn is_path_sep(toks: &[TokenTree], i: usize) -> bool {
    matches!(
        (toks.get(i), toks.get(i + 1)),
        (Some(TokenTree::Punct(a)), Some(TokenTree::Punct(b)))
            if a.as_char() == ':' && a.spacing() == Spacing::Joint && b.as_char() == ':'
    )
}

fn is_ident(tt: Option<&TokenTree>, name: &str) -> bool {
    matches!(tt, Some(TokenTree::Ident(id)) if id == name)
}

/// Records the first identifier of each item of a path continuation: the
/// token at `toks[i]`, or each comma-separated item of a `{ … }` group
/// (`crate::{pki, asn1::X, a::{b}}`).
fn heads(toks: &[TokenTree], i: usize, refs: &mut Vec<(usize, String)>) {
    match toks.get(i) {
        Some(TokenTree::Ident(id)) => {
            refs.push((id.span().start().line, id.to_string()));
        }
        Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Brace => {
            let inner: Vec<TokenTree> = g.stream().into_iter().collect();
            let mut expect_head = true;
            for (j, tt) in inner.iter().enumerate() {
                match tt {
                    TokenTree::Punct(p) if p.as_char() == ',' => expect_head = true,
                    _ if expect_head => {
                        heads(&inner, j, refs);
                        expect_head = false;
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
}

fn walk(stream: TokenStream, module_depth: usize, refs: &mut Vec<(usize, String)>) {
    let toks: Vec<TokenTree> = stream.into_iter().collect();
    let mut i = 0;
    while i < toks.len() {
        match &toks[i] {
            TokenTree::Group(g) => walk(g.stream(), module_depth, refs),
            TokenTree::Ident(id) if id == ADAPTER_CRATE => {
                refs.push((id.span().start().line, ADAPTER_CRATE.to_owned()));
            }
            // Also matches `$crate::` in `macro_rules!` bodies.
            TokenTree::Ident(id) if id == "crate" && is_path_sep(&toks, i + 1) => {
                heads(&toks, i + 3, refs);
            }
            TokenTree::Ident(id) if id == "super" && is_path_sep(&toks, i + 1) => {
                let mut ups = 0;
                while is_ident(toks.get(i), "super") && is_path_sep(&toks, i + 1) {
                    ups += 1;
                    i += 3;
                }
                if ups >= module_depth {
                    heads(&toks, i, refs);
                }
                continue;
            }
            _ => {}
        }
        i += 1;
    }
}

/// Modules and crates referenced by `src`, as `(line, target)`.
///
/// `module_path` is the path of the file's module below the crate root
/// (`["pki"]` for `pki.rs`, `["pki", "keys"]` for `pki/keys.rs`). A `super::`
/// chain that climbs above the first component names a root-level item; it
/// is recorded only when that item is a known module. `super::` inside an
/// inline `mod` is therefore not a false positive unless it names a module.
///
/// Works on `proc-macro2` tokens rather than `syn` syntax because `syn` does
/// not parse `macro_rules!` bodies, where `$crate::pki` must still be caught.
/// Comments, doc comments and string/char literals never yield references.
pub fn scan_references(
    module_path: &[&str],
    src: &str,
) -> Result<Vec<(usize, String)>, proc_macro2::LexError> {
    let mut refs = Vec::new();
    walk(src.parse()?, module_path.len(), &mut refs);
    refs.retain(|(_, t)| is_module(t) || t == ADAPTER_CRATE);
    refs.sort();
    refs.dedup();
    Ok(refs)
}

fn lex_violation(display_path: &str, e: &proc_macro2::LexError) -> Violation {
    Violation {
        file: display_path.to_owned(),
        line: Some(e.span().start().line),
        message: format!("failed to tokenize: {e}"),
    }
}

/// Resolves a `use` leaf path (as written, with any `{ … }` prefix already
/// joined) to the layered module or adapter crate it names, if it names
/// exactly one: `crate::pki`, `self::pki`, `super::pki`, `pki`.
fn aliased_layer(path: &[String]) -> Option<&str> {
    let mut path = path;
    if path.len() > 1 && path.last().is_some_and(|s| s == "self") {
        path = &path[..path.len() - 1];
    }
    let rest: Vec<&String> = path
        .iter()
        .skip_while(|s| matches!(s.as_str(), "crate" | "self" | "super"))
        .collect();
    match rest[..] {
        [name] if is_module(name) || name == ADAPTER_CRATE => Some(name.as_str()),
        _ => None,
    }
}

/// Walks one use-tree (the tokens between `use` and `;`, or one item of a
/// `{ … }` group) and records every `as` rename of a layered module or the
/// adapter crate. Renaming items (`pki::Case as C`) is fine.
fn use_tree_aliases(toks: &[TokenTree], prefix: &[String], out: &mut Vec<(usize, String)>) {
    let mut path = prefix.to_vec();
    let mut i = 0;
    while i < toks.len() {
        match &toks[i] {
            TokenTree::Ident(id) if id == "as" => {
                if let (Some(target), Some(TokenTree::Ident(alias))) =
                    (aliased_layer(&path), toks.get(i + 1))
                {
                    out.push((
                        alias.span().start().line,
                        format!("`use` renames `{target}` as `{alias}`"),
                    ));
                }
                return;
            }
            TokenTree::Ident(id) => path.push(id.to_string()),
            TokenTree::Group(g) if g.delimiter() == Delimiter::Brace => {
                let inner: Vec<TokenTree> = g.stream().into_iter().collect();
                for item in inner.split(|t| matches!(t, TokenTree::Punct(p) if p.as_char() == ','))
                {
                    use_tree_aliases(item, &path, out);
                }
                return;
            }
            _ => {}
        }
        i += 1;
    }
}

fn forbidden_constructs(stream: TokenStream, out: &mut Vec<(usize, String)>) {
    let toks: Vec<TokenTree> = stream.into_iter().collect();
    for (i, tt) in toks.iter().enumerate() {
        match tt {
            TokenTree::Group(g) => forbidden_constructs(g.stream(), out),
            TokenTree::Ident(id) if id == "use" => {
                let end = toks[i..]
                    .iter()
                    .position(|t| matches!(t, TokenTree::Punct(p) if p.as_char() == ';'))
                    .map_or(toks.len(), |n| i + n);
                use_tree_aliases(&toks[i + 1..end], &[], out);
            }
            TokenTree::Ident(id) if id == "extern" && is_ident(toks.get(i + 1), "crate") => {
                if is_ident(toks.get(i + 3), "as") {
                    out.push((
                        id.span().start().line,
                        "`extern crate … as` rename".to_owned(),
                    ));
                }
            }
            TokenTree::Punct(p) if p.as_char() == '#' => {
                if let Some(TokenTree::Group(g)) = toks.get(i + 1)
                    && g.delimiter() == Delimiter::Bracket
                    && has_path_attr(g.stream())
                {
                    out.push((p.span().start().line, "`#[path]` attribute".to_owned()));
                }
            }
            _ => {}
        }
    }
}

/// `path = …` at the top of an attribute, or inside `cfg_attr(…)`.
fn has_path_attr(attr: TokenStream) -> bool {
    let toks: Vec<TokenTree> = attr.into_iter().collect();
    let is_eq =
        |tt: Option<&TokenTree>| matches!(tt, Some(TokenTree::Punct(p)) if p.as_char() == '=');
    if is_ident(toks.first(), "path") && is_eq(toks.get(1)) {
        return true;
    }
    is_ident(toks.first(), "cfg_attr")
        && matches!(toks.get(1), Some(TokenTree::Group(g)) if {
            let inner: Vec<TokenTree> = g.stream().into_iter().collect();
            inner.iter().enumerate().any(|(j, t)| {
                matches!(t, TokenTree::Ident(id) if id == "path") && is_eq(inner.get(j + 1))
            })
        })
}

/// Constructs that hide a layered module or the adapter crate from the edge
/// scan, in any file of the crate (including `lib.rs`, which may otherwise
/// reference every module): `use`/`pub use` renames of a layered module or
/// the adapter crate, `extern crate … as …`, and `#[path]` modules. These are
/// forbidden outright rather than resolved.
pub fn check_forbidden(display_path: &str, src: &str) -> Vec<Violation> {
    let stream: TokenStream = match src.parse() {
        Ok(s) => s,
        Err(e) => return vec![lex_violation(display_path, &e)],
    };
    let mut found = Vec::new();
    forbidden_constructs(stream, &mut found);
    found.sort();
    found.dedup();
    found
        .into_iter()
        .map(|(line, what)| Violation {
            file: display_path.to_owned(),
            line: Some(line),
            message: format!("{what} is forbidden: it hides layer edges from check-layers"),
        })
        .collect()
}

/// Violations in one file belonging to `module_path[0]`.
pub fn check_source(display_path: &str, module_path: &[&str], src: &str) -> Vec<Violation> {
    let module = module_path[0];
    let allowed = allowed_edges(module);
    let refs = match scan_references(module_path, src) {
        Ok(refs) => refs,
        Err(e) => return vec![lex_violation(display_path, &e)],
    };
    refs.into_iter()
        .filter(|(_, target)| target != module && !allowed.contains(&target.as_str()))
        .map(|(line, target)| Violation {
            file: display_path.to_owned(),
            line: Some(line),
            message: format!(
                "module `{module}` must not use `{target}` (allowed: {})",
                if allowed.is_empty() {
                    "nothing".to_owned()
                } else {
                    allowed.join(", ")
                }
            ),
        })
        .collect()
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<Result<_, _>>()?;
    entries.sort_by_key(fs::DirEntry::path);
    for e in entries {
        let p = e.path();
        if p.is_dir() {
            rust_files(&p, out)?;
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
    Ok(())
}

fn check_modules(root: &Path) -> Result<Vec<Violation>, String> {
    let src_dir = root.join("crates/certfuzz/src");
    let mut files = Vec::new();
    rust_files(&src_dir, &mut files).map_err(|e| format!("{}: {e}", src_dir.display()))?;
    let mut violations = Vec::new();
    let mut reported = BTreeSet::new();
    for file in files {
        let rel = file.strip_prefix(&src_dir).map_err(|e| e.to_string())?;
        let mut comps: Vec<String> = rel
            .iter()
            .map(|c| c.to_string_lossy().into_owned())
            .collect();
        let last = comps.pop().unwrap_or_default();
        let stem = last.trim_end_matches(".rs");
        let display = file
            .strip_prefix(root)
            .unwrap_or(&file)
            .display()
            .to_string();
        let text = fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
        violations.extend(check_forbidden(&display, &text));
        if comps.is_empty() && CRATE_ROOT_FILES.contains(&last.as_str()) {
            continue;
        }
        if comps.first().is_some_and(|c| c == "bin") {
            continue; // separate binary targets, not modules
        }
        if stem != "mod" {
            comps.push(stem.to_owned());
        }
        let path: Vec<&str> = comps.iter().map(String::as_str).collect();
        if !is_module(path[0]) {
            if reported.insert(path[0].to_owned()) {
                violations.push(Violation {
                    file: display,
                    line: None,
                    message: format!(
                        "top-level module `{}` is not in MODULE_RULES; add it to the table in xtask/src/layers.rs with its allowed edges",
                        path[0]
                    ),
                });
            }
            continue;
        }
        violations.extend(check_source(&display, &path, &text));
    }
    Ok(violations)
}

fn str_field<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

/// Crate-level rules over `cargo metadata` output.
pub fn check_metadata(root: &Path, meta: &Value) -> Vec<Violation> {
    let mut out = Vec::new();
    let relative = |p: &str| Path::new(p).strip_prefix(root).ok().map(Path::to_path_buf);
    let packages = meta
        .get("packages")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    for pkg in packages {
        let name = str_field(pkg, "name");
        let manifest_path = relative(str_field(pkg, "manifest_path"));
        let manifest = manifest_path
            .as_deref()
            .unwrap_or_else(|| Path::new(str_field(pkg, "manifest_path")));
        let manifest_violation = |message: String| Violation {
            file: manifest.display().to_string(),
            line: None,
            message,
        };
        let deps = pkg
            .get("dependencies")
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice);
        for dep in deps {
            let dep_name = str_field(dep, "name");
            let optional = dep
                .get("optional")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let is_dev = str_field(dep, "kind") == "dev";
            let path = dep.get("path").and_then(Value::as_str);

            if let Some(rename) = dep.get("rename").and_then(Value::as_str)
                && dep_name == "certfuzz-adapter"
                && rename.replace('-', "_") != ADAPTER_CRATE
            {
                out.push(manifest_violation(format!(
                    "`{name}` renames dependency `certfuzz-adapter` as `{rename}`; renamed adapter dependencies hide layer edges"
                )));
            }

            if name == "certfuzz-adapter" && !is_dev {
                if dep_name.starts_with("certfuzz") {
                    out.push(manifest_violation(format!(
                        "`certfuzz-adapter` must not depend on certfuzz crate `{dep_name}`"
                    )));
                } else if dep_name == "serde" && !optional {
                    out.push(manifest_violation(
                        "`certfuzz-adapter` must declare `serde` as optional = true".to_owned(),
                    ));
                } else if !ADAPTER_DEP_ALLOWLIST.contains(&dep_name) {
                    out.push(manifest_violation(format!(
                        "`certfuzz-adapter` dependency `{dep_name}` is outside the allowlist ({})",
                        ADAPTER_DEP_ALLOWLIST.join(", ")
                    )));
                }
            }

            if path
                .and_then(relative)
                .is_some_and(|p| p.starts_with("adapters"))
            {
                out.push(manifest_violation(format!(
                    "`{name}` has a path dependency `{dep_name}` into adapters/"
                )));
            }
        }
    }
    out
}

fn cargo_metadata(root: &Path) -> Result<Value, String> {
    let output = Command::new("cargo")
        .args(["metadata", "--format-version", "1", "--no-deps"])
        .current_dir(root)
        .output()
        .map_err(|e| format!("failed to run cargo metadata: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    serde_json::from_slice(&output.stdout).map_err(|e| format!("bad cargo metadata output: {e}"))
}

pub fn run(root: &Path) -> Result<(), String> {
    let mut violations = check_modules(root)?;
    violations.extend(check_metadata(root, &cargo_metadata(root)?));
    if violations.is_empty() {
        println!("check-layers: ok");
        return Ok(());
    }
    let mut seen = BTreeSet::new();
    for v in &violations {
        if seen.insert(v.to_string()) {
            eprintln!("error: {v}");
        }
    }
    Err(format!("check-layers: {} violation(s)", seen.len()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn allowed_edge_is_accepted() {
        let src = "use crate::asn1::Tlv;\nuse crate::engine;\n";
        assert!(check_source("pki.rs", &["pki"], src).is_empty());
    }

    #[test]
    fn forbidden_edge_is_reported_with_line() {
        let src = "// header\nuse crate::pki;\n";
        let v = check_source("crates/certfuzz/src/asn1.rs", &["asn1"], src);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].line, Some(2));
        assert!(v[0].message.contains("`asn1` must not use `pki`"));
    }

    #[test]
    fn grouped_use_is_scanned() {
        let src = "use crate::{\n    asn1::X,\n    diff::Y,\n};\n";
        let v = check_source("io.rs", &["io"], src);
        assert_eq!(v.len(), 2);
        assert!(v.iter().any(|v| v.message.contains("`asn1`")));
        assert!(v.iter().any(|v| v.message.contains("`diff`")));
    }

    #[test]
    fn inline_path_reference_is_scanned() {
        let src = "fn f() -> crate::driver::Worker { todo!() }";
        assert_eq!(check_source("io.rs", &["io"], src).len(), 1);
    }

    #[test]
    fn comments_are_ignored() {
        let src = "//! see crate::pki\n/* crate::diff */\n// crate::cli\n";
        assert!(check_source("asn1.rs", &["asn1"], src).is_empty());
    }

    #[test]
    fn own_module_and_unknown_names_are_ignored() {
        let src = "use crate::asn1::a;\nuse crate::helper;\n";
        assert!(check_source("asn1.rs", &["asn1"], src).is_empty());
    }

    #[test]
    fn super_escaping_module_is_reported() {
        let v = check_source("asn1/x.rs", &["asn1", "x"], "use super::super::pki::K;\n");
        assert_eq!(v.len(), 1);
        assert!(v[0].message.contains("`pki`"));
    }

    #[test]
    fn super_within_module_is_allowed() {
        let src = "use super::sibling::K;\n#[cfg(test)]\nmod t { use super::*; }\n";
        assert!(check_source("asn1/x.rs", &["asn1", "x"], src).is_empty());
        assert!(check_source("asn1.rs", &["asn1"], src).is_empty());
    }

    #[test]
    fn adapter_crate_edges() {
        let src = "use certfuzz_adapter::Adapter;\n";
        assert!(check_source("driver.rs", &["driver"], src).is_empty());
        assert_eq!(check_source("asn1.rs", &["asn1"], src).len(), 1);
    }

    #[test]
    fn identifier_suffix_is_not_a_reference() {
        assert!(check_source("asn1.rs", &["asn1"], "let x = my_crate::pki;").is_empty());
    }

    #[test]
    fn every_rule_names_known_modules() {
        for (_, allowed) in MODULE_RULES {
            for a in *allowed {
                assert!(is_module(a) || *a == ADAPTER_CRATE);
            }
        }
    }

    fn pkg(name: &str, manifest: &str, deps: &Value) -> Value {
        json!({"name": name, "manifest_path": manifest, "dependencies": deps})
    }

    #[test]
    fn adapter_dependency_rules() {
        let ok = pkg(
            "certfuzz-adapter",
            "/r/crates/certfuzz-adapter/Cargo.toml",
            &json!([
                {"name": "thiserror", "kind": null},
                {"name": "serde", "kind": null, "optional": true},
                {"name": "proptest", "kind": "dev"},
            ]),
        );
        assert!(check_metadata(Path::new("/r"), &json!({"packages": [ok]})).is_empty());

        let bad = pkg(
            "certfuzz-adapter",
            "/r/crates/certfuzz-adapter/Cargo.toml",
            &json!([{"name": "certfuzz", "kind": null}, {"name": "tokio", "kind": null}]),
        );
        let v = check_metadata(Path::new("/r"), &json!({"packages": [bad]}));
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].file, "crates/certfuzz-adapter/Cargo.toml");
        assert_eq!(v[0].line, None);
        assert!(!v[0].to_string().contains(":1:"));
    }

    #[test]
    fn serde_must_be_optional_in_adapter() {
        let bad = pkg(
            "certfuzz-adapter",
            "/r/crates/certfuzz-adapter/Cargo.toml",
            &json!([{"name": "serde", "kind": null, "optional": false}]),
        );
        let v = check_metadata(Path::new("/r"), &json!({"packages": [bad]}));
        assert_eq!(v.len(), 1);
        assert!(v[0].message.contains("optional"));
    }

    #[test]
    fn adapters_path_dependency_is_rejected() {
        let p = pkg(
            "certfuzz",
            "/r/crates/certfuzz/Cargo.toml",
            &json!([{"name": "runner", "kind": null, "path": "/r/adapters/rust/runner"}]),
        );
        assert_eq!(
            check_metadata(Path::new("/r"), &json!({"packages": [p]})).len(),
            1
        );
    }

    #[test]
    fn adapters_path_dependency_is_rejected_for_every_root_member() {
        let p = pkg(
            "xtask",
            "/r/xtask/Cargo.toml",
            &json!([{"name": "runner", "kind": "dev", "path": "/r/adapters/rust/runner"}]),
        );
        assert_eq!(
            check_metadata(Path::new("/r"), &json!({"packages": [p]})).len(),
            1
        );
    }

    #[test]
    fn repo_root_location_does_not_affect_path_checks() {
        let p = pkg(
            "certfuzz",
            "/home/crates/adapters/certfuzz/crates/certfuzz/Cargo.toml",
            &json!([{"name": "x", "kind": null, "path": "/home/crates/adapters/certfuzz/crates/x"}]),
        );
        let root = Path::new("/home/crates/adapters/certfuzz");
        assert!(check_metadata(root, &json!({"packages": [p]})).is_empty());
    }

    #[test]
    fn bare_adapter_crate_identifier_is_a_reference() {
        for src in [
            "use certfuzz_adapter as t;\n",
            "fn f() -> ::certfuzz_adapter::T { todo!() }\n",
            "extern crate certfuzz_adapter;\n",
        ] {
            assert_eq!(check_source("asn1.rs", &["asn1"], src).len(), 1, "{src}");
        }
        assert!(check_source("asn1.rs", &["asn1"], "let certfuzz_adapter_x = 1;").is_empty());
    }

    #[test]
    fn unknown_top_level_module_is_reported() {
        let dir = std::env::temp_dir().join(format!("certfuzz-layers-{}", std::process::id()));
        let src = dir.join("crates/certfuzz/src");
        fs::create_dir_all(src.join("newmod")).unwrap();
        fs::write(src.join("lib.rs"), "").unwrap();
        fs::write(src.join("asn1.rs"), "").unwrap();
        fs::write(src.join("newmod/mod.rs"), "").unwrap();
        fs::write(src.join("newmod/more.rs"), "").unwrap();
        let v = check_modules(&dir).unwrap();
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(v.len(), 1);
        assert!(v[0].message.contains("`newmod` is not in MODULE_RULES"));
        assert_eq!(v[0].file, "crates/certfuzz/src/newmod/mod.rs");
    }

    #[test]
    fn string_contents_are_ignored() {
        let src = "const S: &str = \"crate::pki::X\";\n";
        assert!(check_source("asn1.rs", &["asn1"], src).is_empty());
        let raw = "const S: &str = r#\"crate::pki::X \" crate::cli\"#;\nconst B: &[u8] = br\"crate::pki\";\n";
        assert!(check_source("asn1.rs", &["asn1"], raw).is_empty());
        let esc = "const S: &str = \"a\\\" crate::pki::X\";\n";
        assert!(check_source("asn1.rs", &["asn1"], esc).is_empty());
    }

    #[test]
    fn untokenizable_file_is_reported_with_path() {
        let v = check_source(
            "crates/certfuzz/src/asn1.rs",
            &["asn1"],
            "const S: &str = \"oops;\n",
        );
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].file, "crates/certfuzz/src/asn1.rs");
        assert!(v[0].message.contains("failed to tokenize"));
    }

    #[test]
    fn doc_comments_are_ignored() {
        let src = "/// see crate::pki::X\n//! and crate::cli\n/** crate::diff */\nfn f() {}\n";
        assert!(check_source("asn1.rs", &["asn1"], src).is_empty());
    }

    #[test]
    fn macro_dollar_crate_and_nested_groups_are_scanned() {
        let src = "macro_rules! m { () => { $crate::pki::X }; }\nuse crate::{engine::{a, b}, self as c, diff};\n";
        let v = check_source("asn1.rs", &["asn1"], src);
        assert_eq!(v.len(), 3, "{v:?}");
        assert_eq!(v[0].line, Some(1));
    }

    #[test]
    fn super_group_escape_is_reported() {
        let v = check_source("asn1/x.rs", &["asn1", "x"], "use super::super::{pki::K};\n");
        assert_eq!(v.len(), 1);
    }

    #[test]
    fn code_after_url_string_is_flagged() {
        let src = "const U: &str = \"http://x\"; use crate::pki::X;\n";
        assert_eq!(check_source("asn1.rs", &["asn1"], src).len(), 1);
    }

    #[test]
    fn comment_markers_in_strings_do_not_hide_code() {
        let src = "const A: &str = \"/*\";\nuse crate::pki::X;\nconst B: &str = \"*/\";\n";
        let v = check_source("asn1.rs", &["asn1"], src);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].line, Some(2));
    }

    #[test]
    fn lifetimes_are_not_char_literals() {
        let src = "fn f<'a>(x: &'a str) {}\nuse crate::pki::X;\n";
        assert_eq!(check_source("asn1.rs", &["asn1"], src).len(), 1);
    }

    #[test]
    fn char_literals_with_quotes_are_skipped() {
        let src = "const Q: char = '\"';\nconst E: char = '\\'';\nconst N: char = '\\n';\nuse crate::pki::X;\n";
        let v = check_source("asn1.rs", &["asn1"], src);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].line, Some(4));
    }

    fn forbidden(src: &str) -> Vec<Violation> {
        check_forbidden("lib.rs", src)
    }

    #[test]
    fn module_and_crate_aliases_are_forbidden() {
        for src in [
            "pub use pki as p;\n",
            "pub use crate::pki as p;\n",
            "use self::pki as p;\n",
            "pub use certfuzz_adapter as t;\n",
            "use ::certfuzz_adapter as t;\n",
            "use super::super::pki as p;\n",
            "use crate::{asn1, pki as p};\n",
            "use crate::pki::{self as p};\n",
            "use crate::{engine::{self as e}};\n",
            "use certfuzz_adapter::{self as t};\n",
            "macro_rules! m { () => { use $crate::pki as p; }; }\n",
        ] {
            let v = forbidden(src);
            assert_eq!(v.len(), 1, "{src}: {v:?}");
            assert!(v[0].message.contains("`use` renames"), "{src}");
        }
        let v = forbidden("\n\npub use pki as p;\n");
        assert_eq!(v[0].line, Some(3));
    }

    #[test]
    fn item_reexports_and_plain_module_uses_are_allowed() {
        let src = "pub use pki::Case;\npub use crate::pki::Case as C;\npub use certfuzz_adapter::Adapter as T;\n\
                   pub use crate::{pki::{Case, Key as K}, asn1};\nuse std::fmt as f;\nuse crate::helper as h;\n\
                   pub use self::pki::{self};\npub mod pki;\n";
        assert!(forbidden(src).is_empty(), "{:?}", forbidden(src));
    }

    #[test]
    fn use_in_strings_and_comments_is_ignored() {
        let src = "// use pki as p;\nconst S: &str = \"use pki as p;\";\n";
        assert!(forbidden(src).is_empty());
    }

    #[test]
    fn lib_rs_is_scanned_for_aliases_only() {
        let dir = std::env::temp_dir().join(format!("certfuzz-lib-{}", std::process::id()));
        let src = dir.join("crates/certfuzz/src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("asn1.rs"), "").unwrap();
        fs::write(
            src.join("lib.rs"),
            "pub mod asn1;\npub mod pki;\npub use pki::Case;\n",
        )
        .unwrap();
        assert!(check_modules(&dir).unwrap().is_empty());
        fs::write(src.join("lib.rs"), "pub mod pki;\npub use pki as p;\n").unwrap();
        let v = check_modules(&dir).unwrap();
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(v.len(), 1, "{v:?}");
        assert_eq!(v[0].file, "crates/certfuzz/src/lib.rs");
        assert_eq!(v[0].line, Some(2));
    }

    #[test]
    fn extern_crate_rename_is_forbidden() {
        for src in [
            "extern crate certfuzz_adapter as t;\n",
            "extern crate serde as s;\n",
            "extern crate self as me;\n",
        ] {
            assert_eq!(forbidden(src).len(), 1, "{src}");
        }
        assert!(forbidden("extern crate serde;\nextern \"C\" { fn f(); }\n").is_empty());
        assert_eq!(
            check_source("asn1.rs", &["asn1"], "extern crate certfuzz_adapter;\n").len(),
            1
        );
    }

    #[test]
    fn path_attribute_on_mod_is_forbidden() {
        for src in [
            "#[path = \"../elsewhere.rs\"]\nmod m;\n",
            "#[path = \"x.rs\"] pub mod m;\n",
            "#[cfg_attr(unix, path = \"x.rs\")]\nmod m;\n",
            "mod outer { #[path = \"x.rs\"] mod m; }\n",
        ] {
            let v = forbidden(src);
            assert_eq!(v.len(), 1, "{src}: {v:?}");
            assert!(v[0].message.contains("#[path]"));
        }
        let src = "#[cfg(test)]\nmod tests {}\n#[doc = \"path = x\"]\nmod d;\n#[derive(Debug)]\nstruct path;\n\
                   #[cfg_attr(unix, derive(Debug))]\nstruct S;\nfn f(path: u8) { let _ = path == 1; }\n";
        assert!(forbidden(src).is_empty(), "{:?}", forbidden(src));
    }

    #[test]
    fn renamed_adapter_dependency_is_rejected() {
        let renamed = pkg(
            "certfuzz",
            "/r/crates/certfuzz/Cargo.toml",
            &json!([{"name": "certfuzz-adapter", "kind": null, "rename": "t"}]),
        );
        let v = check_metadata(Path::new("/r"), &json!({"packages": [renamed]}));
        assert_eq!(v.len(), 1);
        assert!(
            v[0].message
                .contains("renames dependency `certfuzz-adapter`")
        );

        let dev = pkg(
            "certfuzz",
            "/r/crates/certfuzz/Cargo.toml",
            &json!([{"name": "certfuzz-adapter", "kind": "dev", "rename": "t"}]),
        );
        assert_eq!(
            check_metadata(Path::new("/r"), &json!({"packages": [dev]})).len(),
            1
        );

        for rename in [json!(null), json!("certfuzz_adapter")] {
            let ok = pkg(
                "certfuzz",
                "/r/crates/certfuzz/Cargo.toml",
                &json!([
                    {"name": "certfuzz-adapter", "kind": null, "rename": rename},
                    {"name": "serde", "kind": null, "rename": "s"},
                ]),
            );
            assert!(check_metadata(Path::new("/r"), &json!({"packages": [ok]})).is_empty());
        }
    }

    #[test]
    fn tokenize_failure_reports_line_of_error() {
        let src = "fn f() {}\n\nconst S: &str = \"oops;\n";
        let v = check_source("crates/certfuzz/src/asn1.rs", &["asn1"], src);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].line, Some(3), "{v:?}");
        assert!(
            v[0].to_string()
                .starts_with("crates/certfuzz/src/asn1.rs:3:")
        );
        assert_eq!(check_forbidden("lib.rs", src)[0].line, Some(3));
    }
}
