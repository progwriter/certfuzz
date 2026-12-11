// SPDX-License-Identifier: Apache-2.0
//! Label clauses against annotations: every clause a label cites must be
//! cited by a `type=test` annotation in the source, so the rule a label
//! names is quoted, and checked against the specification text, where the
//! label is produced.
//!
//! The labels are read from the source rather than from a catalog that
//! `certfuzz` would export. A catalog (`asn1::LABELS`) has to list every
//! label by hand, so a forgotten label is exactly what the check would not
//! see, and it can only be compared in a unit test of the library, which
//! would have to scan the sources for annotations too. Scanning for
//! `Label { id: "…", clause: &[…], … }` literals finds every label that is
//! written as a literal, which is how labels are defined (the label type
//! has no constructor). A `Label { … }` literal whose `id` or `clause` is
//! not a plain string literal (a raw string, a const, shorthand, `$var`,
//! `..base`) is an error, not skipped, and so is a duplicate `id`. The scan
//! works on proc-macro2 tokens, as `layers` does, so strings and comments
//! never match, and it skips the items that only a test build has, `#[cfg(test)]` or
//! `#[cfg(all(test, …))]` (`mod`, `fn`, `const`,
//! `impl`, `struct` and the like, never a match arm, a field or a
//! statement).
//!
//! The annotation may be anywhere under `crates/`; by convention it sits on
//! the code that produces the label.
//!
//! The violation table has one row per label (`pki::violations`). A row is
//! written as `Violation::new("id", …)` or as a `Violation { id: "…", … }`
//! literal, and the scan reads it the same way: the ids of the rows and of
//! the labels must be the same set, except that the `asn1.reader.*` facts
//! have no row. A row whose id is not a plain string literal is an error, as
//! is a second row for an id, a row for no label and a label without a row.
//! A row repeats the `clause` of its label, as the second argument or the
//! `clause:` field, and it is an error when the two differ or the row's is
//! not a list of plain string literals.
//!
//! This guards against accidental omissions, not deliberate evasion. Known
//! gaps, which review has to catch: a label or a row built by a macro or a
//! `const fn` other than `Violation::new`, or named through a type alias,
//! `use … as` or `Self { … }`; a `Label {` or `Violation {` preceded by
//! `->`, `impl`, `for` or `struct` is taken for a signature, not a literal.

use std::fs;
use std::path::Path;

use proc_macro2::{Delimiter, TokenStream, TokenTree};

use crate::annotations::{self, Annotation};

/// A `Label` literal found in the source.
#[derive(Debug, PartialEq, Eq)]
pub struct LabelDef {
    pub file: String,
    pub line: usize,
    pub id: String,
    pub clause: Vec<String>,
    /// The variant named by `kind: LabelKind::<variant>`.
    pub kind: String,
}

/// A row of the violation table found in the source.
#[derive(Debug, PartialEq, Eq)]
pub struct RowDef {
    pub file: String,
    pub line: usize,
    pub id: String,
    /// The row's `clause`; none when it is not a list of plain string
    /// literals (the problem is reported by the scan).
    pub clause: Option<Vec<String>>,
}

/// The labels that have no row: facts the reader reports about the bytes it
/// was given, which nothing generates.
const NO_ROW_PREFIX: &str = "asn1.reader.";

fn is_ident(tt: Option<&TokenTree>, name: &str) -> bool {
    matches!(tt, Some(TokenTree::Ident(id)) if id == name)
}

fn is_punct(tt: Option<&TokenTree>, c: char) -> bool {
    matches!(tt, Some(TokenTree::Punct(p)) if p.as_char() == c)
}

/// The text of a plain (escape-free, non-raw) string literal.
fn plain_string(tt: &TokenTree) -> Option<String> {
    let TokenTree::Literal(lit) = tt else {
        return None;
    };
    let text = lit.to_string();
    let inner = text.strip_prefix('"')?.strip_suffix('"')?;
    (!inner.contains(['\\', '"'])).then(|| inner.to_owned())
}

/// The tokens of the field `name: <tokens>,` of a struct literal's body.
fn field<'a>(body: &'a [TokenTree], name: &str) -> Option<&'a [TokenTree]> {
    let start = body.iter().enumerate().position(|(i, tt)| {
        matches!(tt, TokenTree::Ident(id) if id == name)
            && is_punct(body.get(i + 1), ':')
            && (i == 0 || is_punct(body.get(i - 1), ','))
    })? + 2;
    let rest = body.get(start..)?;
    let end = rest
        .iter()
        .position(|tt| is_punct(Some(tt), ','))
        .unwrap_or(rest.len());
    rest.get(..end)
}

/// The targets of `&["a", "b"]` or `&[]`.
fn clause_targets(expr: &[TokenTree]) -> Result<Vec<String>, String> {
    let [amp, TokenTree::Group(g)] = expr else {
        return Err("`clause` must be `&[\"…\", …]`".to_owned());
    };
    if !is_punct(Some(amp), '&') || g.delimiter() != Delimiter::Bracket {
        return Err("`clause` must be `&[\"…\", …]`".to_owned());
    }
    let items: Vec<TokenTree> = g.stream().into_iter().collect();
    let mut targets = Vec::new();
    for (i, item) in items.iter().enumerate() {
        if i % 2 == 1 {
            if !is_punct(Some(item), ',') {
                return Err("`clause` must list plain string literals".to_owned());
            }
        } else {
            targets.push(
                plain_string(item)
                    .ok_or_else(|| "`clause` must list plain string literals".to_owned())?,
            );
        }
    }
    Ok(targets)
}

/// Whether `expr`, the tokens of a cfg predicate, is true only in a test
/// build: `test`, or `all(…)` with such a predicate as one of its top-level
/// conjuncts. `not(test)` and `any(test, …)` are compiled into the library.
fn is_test_only(expr: &[TokenTree]) -> bool {
    match expr {
        [TokenTree::Ident(id)] => id == "test",
        [TokenTree::Ident(id), TokenTree::Group(g)]
            if id == "all" && g.delimiter() == Delimiter::Parenthesis =>
        {
            let args: Vec<TokenTree> = g.stream().into_iter().collect();
            args.split(|tt| is_punct(Some(tt), ',')).any(is_test_only)
        }
        _ => false,
    }
}

fn is_cfg_test(attr: &TokenTree) -> bool {
    let TokenTree::Group(g) = attr else {
        return false;
    };
    let inner: Vec<TokenTree> = g.stream().into_iter().collect();
    g.delimiter() == Delimiter::Bracket
        && matches!(
            inner.as_slice(),
            [TokenTree::Ident(cfg), TokenTree::Group(predicate)]
                if cfg == "cfg"
                    && predicate.delimiter() == Delimiter::Parenthesis
                    && is_test_only(&predicate.stream().into_iter().collect::<Vec<_>>())
        )
}

/// The number of tokens of the item that follows `#[cfg(test)]` at `toks[at]`
/// (attributes included), or `None` when what follows is not an item, as with
/// a match arm, a field or a statement: those stay scanned.
fn cfg_test_item_len(toks: &[TokenTree], at: usize) -> Option<usize> {
    let mut j = at + 2;
    while is_punct(toks.get(j), '#') && matches!(toks.get(j + 1), Some(TokenTree::Group(_))) {
        j += 2;
    }
    if matches!(toks.get(j), Some(TokenTree::Ident(id)) if id == "pub") {
        j += 1;
        if matches!(toks.get(j), Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis)
        {
            j += 1;
        }
    }
    let Some(TokenTree::Ident(kw)) = toks.get(j) else {
        return None;
    };
    let kw = kw.to_string();
    let next = match toks.get(j + 1) {
        Some(TokenTree::Ident(id)) => id.to_string(),
        _ => String::new(),
    };
    let ends_at_semicolon = match kw.as_str() {
        "static" | "type" | "use" => true,
        "const" => !matches!(next.as_str(), "fn" | "unsafe" | "async" | "extern"),
        "mod" | "fn" | "impl" | "struct" | "enum" | "union" | "trait" | "unsafe" | "async"
        | "extern" => false,
        _ => return None,
    };
    let end = toks[j..].iter().position(|tt| {
        is_punct(Some(tt), ';')
            || (!ends_at_semicolon
                && matches!(tt, TokenTree::Group(g) if g.delimiter() == Delimiter::Brace))
    })?;
    Some(j + end + 1 - at)
}

/// Whether the brace group at `toks[i]` is a `name { … }` literal and not a
/// signature or definition (`-> Label {`, `impl Label {`, `struct Label {`).
fn is_literal_of(toks: &[TokenTree], i: usize, name: &str) -> bool {
    if i == 0 || !matches!(&toks[i - 1], TokenTree::Ident(id) if id == name) {
        return false;
    }
    match i.checked_sub(2).map(|k| &toks[k]) {
        Some(TokenTree::Ident(kw)) => !matches!(
            kw.to_string().as_str(),
            "struct" | "enum" | "union" | "trait" | "impl" | "for"
        ),
        // Only `->` ends a signature; the `>` of a match arm (`0 => Label {`)
        // is not preceded by a joint `-`.
        Some(TokenTree::Punct(p)) => {
            let arrow = p.as_char() == '>'
                && i.checked_sub(3).is_some_and(|k| {
                    matches!(&toks[k], TokenTree::Punct(d)
                        if d.as_char() == '-' && d.spacing() == proc_macro2::Spacing::Joint)
                });
            !arrow
        }
        _ => true,
    }
}

fn has_base(body: &[TokenTree]) -> bool {
    body.windows(2)
        .any(|w| is_punct(Some(&w[0]), '.') && is_punct(Some(&w[1]), '.'))
}

/// Reads the literal whose body is `body`; the problem is pushed.
fn read_literal(
    file: &str,
    g: &proc_macro2::Group,
    out: &mut Vec<LabelDef>,
    problems: &mut Vec<String>,
) {
    let body: Vec<TokenTree> = g.stream().into_iter().collect();
    let line = g.span().start().line;
    let at = format!("{file}:{line}");
    let id = match field(&body, "id") {
        Some([lit]) => plain_string(lit),
        _ => None,
    };
    let Some(id) = id.filter(|_| !has_base(&body)) else {
        problems.push(format!(
            "{at}: label literal without a plain `id: \"…\"`, or with `..base`; raw strings, consts, \
             shorthand and `$var` are not read, so write the label out"
        ));
        return;
    };
    let clause = match field(&body, "clause") {
        Some(expr) => clause_targets(expr)
            .map_err(|e| problems.push(format!("{at}: label {id}: {e}")))
            .ok(),
        None => {
            problems.push(format!("{at}: label {id} has no `clause`"));
            None
        }
    };
    let kind = match field(&body, "kind") {
        Some([TokenTree::Ident(_), _, _, TokenTree::Ident(k)]) => k.to_string(),
        _ => String::new(),
    };
    if let Some(clause) = clause {
        out.push(LabelDef {
            file: file.to_owned(),
            line,
            id,
            clause,
            kind,
        });
    }
}

/// Whether the parenthesis group at `toks[i]` holds the arguments of
/// `Violation::new`.
fn is_row_call(toks: &[TokenTree], i: usize) -> bool {
    i >= 4
        && is_ident(toks.get(i - 4), "Violation")
        && is_punct(toks.get(i - 3), ':')
        && is_punct(toks.get(i - 2), ':')
        && is_ident(toks.get(i - 1), "new")
}

/// Reads the row of the call `Violation::new(…)` or of the literal
/// `Violation { … }` whose body is `g`; the problem is pushed.
fn read_row(
    file: &str,
    g: &proc_macro2::Group,
    call: bool,
    rows: &mut Vec<RowDef>,
    problems: &mut Vec<String>,
) {
    let body: Vec<TokenTree> = g.stream().into_iter().collect();
    let line = g.span().start().line;
    let id = if call {
        body.first()
            .filter(|_| is_punct(body.get(1), ','))
            .and_then(plain_string)
    } else {
        match field(&body, "id") {
            Some([lit]) if !has_base(&body) => plain_string(lit),
            _ => None,
        }
    };
    let clause = if call {
        body.get(2..)
            .map(|rest| {
                let end = rest
                    .iter()
                    .position(|tt| is_punct(Some(tt), ','))
                    .unwrap_or(rest.len());
                rest[..end].to_vec()
            })
            .filter(|c| !c.is_empty())
    } else {
        field(&body, "clause").map(<[TokenTree]>::to_vec)
    };
    match id {
        Some(id) => {
            let clause = match clause.as_deref().map(clause_targets) {
                Some(Ok(targets)) => Some(targets),
                Some(Err(e)) => {
                    problems.push(format!("{file}:{line}: row {id}: {e}"));
                    None
                }
                None => {
                    problems.push(format!(
                        "{file}:{line}: row {id} has no `clause` (the second argument of \
                         `Violation::new`)"
                    ));
                    None
                }
            };
            rows.push(RowDef {
                file: file.to_owned(),
                line,
                id,
                clause,
            });
        }
        None => problems.push(format!(
            "{file}:{line}: violation row without a plain string id as its first argument or `id:` \
             field, or with `..base`; raw strings, consts, shorthand, macros and `$var` are not read, \
             so write the id out"
        )),
    }
}

/// What a scan of a source text found.
#[derive(Debug, Default)]
pub struct Scan {
    pub labels: Vec<LabelDef>,
    pub rows: Vec<RowDef>,
    pub problems: Vec<String>,
}

/// Whether the attributes that start at `toks[at]` (`#[…]`, one or more) are
/// followed by a violation row, `Violation::new(…)` or `Violation { … }`.
fn is_attributed_row(toks: &[TokenTree], at: usize) -> bool {
    let mut j = at;
    while is_punct(toks.get(j), '#') && matches!(toks.get(j + 1), Some(TokenTree::Group(_))) {
        j += 2;
    }
    j > at
        && is_ident(toks.get(j), "Violation")
        && (matches!(toks.get(j + 1), Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Brace)
            || (is_punct(toks.get(j + 1), ':')
                && is_punct(toks.get(j + 2), ':')
                && is_ident(toks.get(j + 3), "new")))
}

fn walk(file: &str, stream: TokenStream, out: &mut Scan) {
    let toks: Vec<TokenTree> = stream.into_iter().collect();
    let mut i = 0;
    while i < toks.len() {
        if is_punct(toks.get(i), '#')
            && !(i >= 2
                && is_punct(toks.get(i - 2), '#')
                && matches!(toks[i - 1], TokenTree::Group(_)))
            && is_attributed_row(&toks, i)
        {
            out.problems.push(format!(
                "{file}:{}: an attribute on a violation row: the row would be counted without being \
                 compiled in; gate the whole table, not one row",
                toks[i].span().start().line
            ));
        }
        match &toks[i] {
            TokenTree::Punct(p)
                if p.as_char() == '#' && toks.get(i + 1).is_some_and(is_cfg_test) =>
            {
                i += cfg_test_item_len(&toks, i).unwrap_or(2);
                continue;
            }
            TokenTree::Group(g) => {
                let brace = g.delimiter() == Delimiter::Brace;
                if brace && is_literal_of(&toks, i, "Label") {
                    read_literal(file, g, &mut out.labels, &mut out.problems);
                } else if brace && is_literal_of(&toks, i, "Violation") {
                    read_row(file, g, false, &mut out.rows, &mut out.problems);
                } else if g.delimiter() == Delimiter::Parenthesis && is_row_call(&toks, i) {
                    read_row(file, g, true, &mut out.rows, &mut out.problems);
                }
                walk(file, g.stream(), out);
            }
            _ => {}
        }
        i += 1;
    }
}

/// The labels and the violation rows written as literals in `text`, and
/// what could not be read.
pub fn scan(file: &str, text: &str) -> Scan {
    let mut out = Scan::default();
    match text.parse::<TokenStream>() {
        Ok(stream) => walk(file, stream, &mut out),
        Err(e) => out.problems.push(format!(
            "{file}:{}: failed to tokenize: {e}",
            e.span().start().line
        )),
    }
    out
}

/// Problems of `labels` against `annotations`: a duplicate id, a clause no
/// `type=test` annotation cites, or a label without clauses that is not
/// `Unrepresentable`.
pub fn verify(labels: &[LabelDef], annotations: &[Annotation]) -> Vec<String> {
    let mut problems = Vec::new();
    for (i, label) in labels.iter().enumerate() {
        if let Some(first) = labels[..i].iter().find(|l| l.id == label.id) {
            problems.push(format!(
                "{}:{}: label id {} is already defined at {}:{}",
                label.file, label.line, label.id, first.file, first.line
            ));
        }
        if label.clause.is_empty() && label.kind != "Unrepresentable" {
            problems.push(format!(
                "{}:{}: label {} cites no clause but is not `Unrepresentable`",
                label.file, label.line, label.id
            ));
        }
        for target in &label.clause {
            let cited = annotations
                .iter()
                .any(|a| a.kind == "test" && a.target == *target);
            if !cited {
                problems.push(format!(
                    "{}:{}: label {} cites {target}, which no `type=test` annotation in the source cites",
                    label.file, label.line, label.id
                ));
            }
        }
    }
    problems
}

/// Problems of the rows of the violation table against the labels: a row
/// for no label or for a reader fact, a second row for an id, and a label
/// that is not a reader fact and has no row.
pub fn verify_rows(labels: &[LabelDef], rows: &[RowDef]) -> Vec<String> {
    let mut problems = Vec::new();
    for (i, row) in rows.iter().enumerate() {
        if let Some(first) = rows[..i].iter().find(|r| r.id == row.id) {
            problems.push(format!(
                "{}:{}: row id {} is already used at {}:{}",
                row.file, row.line, row.id, first.file, first.line
            ));
        }
        if row.id.starts_with(NO_ROW_PREFIX) {
            problems.push(format!(
                "{}:{}: row {} is for a reader fact, which nothing generates and has no row",
                row.file, row.line, row.id
            ));
        } else if let Some(label) = labels.iter().find(|l| l.id == row.id) {
            if let Some(clause) = row.clause.as_ref().filter(|c| **c != label.clause) {
                problems.push(format!(
                    "{}:{}: row {} has clause {clause:?}, but its label at {}:{} has {:?}",
                    row.file, row.line, row.id, label.file, label.line, label.clause
                ));
            }
        } else {
            problems.push(format!(
                "{}:{}: row {} has no label",
                row.file, row.line, row.id
            ));
        }
    }
    for label in labels {
        if !label.id.starts_with(NO_ROW_PREFIX) && !rows.iter().any(|r| r.id == label.id) {
            problems.push(format!(
                "{}:{}: label {} has no row in the violation table (`pki::violations`)",
                label.file, label.line, label.id
            ));
        }
    }
    problems
}

/// Checks every label under `root/crates` against `annotations`, and the
/// rows of the violation table against the labels.
pub fn check(root: &Path, annotations: &[Annotation]) -> Result<usize, String> {
    let mut files = Vec::new();
    annotations::rust_files(&root.join("crates"), &mut files)?;
    let mut all = Scan::default();
    for path in files {
        let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let scanned = scan(&rel, &text);
        all.labels.extend(scanned.labels);
        all.rows.extend(scanned.rows);
        all.problems.extend(scanned.problems);
    }
    let mut problems = all.problems;
    problems.extend(verify(&all.labels, annotations));
    problems.extend(verify_rows(&all.labels, &all.rows));
    if problems.is_empty() {
        Ok(all.labels.len())
    } else {
        Err(problems.join("\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::annotations::scan_text;
    use crate::specs::tests::scratch;

    const T: &str = ".duvet/specifications/itu/x690.md#8-3-2";
    const U: &str = ".duvet/specifications/itu/x690.md#10-1";

    fn scan_labels(file: &str, text: &str) -> (Vec<LabelDef>, Vec<String>) {
        let scanned = super::scan(file, text);
        (scanned.labels, scanned.problems)
    }

    fn label(id: &str, clause: &str, kind: &str) -> String {
        format!(
            "const L: Label = Label {{\n    id: \"{id}\",\n    clause: {clause},\n    kind: LabelKind::{kind},\n    visibility: Visibility::Bytes,\n}};\n"
        )
    }

    fn scan(text: &str) -> Vec<LabelDef> {
        let (labels, problems) = scan_labels("a.rs", text);
        assert!(problems.is_empty(), "{problems:?}");
        labels
    }

    fn annotated(target: &str, kind: &str) -> Vec<Annotation> {
        scan_text(
            "b.rs",
            &format!("//~ {target}\n//~ type={kind}\n//% quoted\n"),
        )
        .0
    }

    #[test]
    fn reads_the_id_clause_and_kind_of_a_label() {
        let labels = scan(&label(
            "asn1.x",
            &format!("&[\"{T}\", \"{U}\"]"),
            "BerNotDer",
        ));
        assert_eq!(
            labels,
            [LabelDef {
                file: "a.rs".into(),
                line: 1,
                id: "asn1.x".into(),
                clause: vec![T.into(), U.into()],
                kind: "BerNotDer".into(),
            }]
        );
    }

    #[test]
    fn reads_an_empty_clause_and_labels_in_nested_modules() {
        let text = format!(
            "mod inner {{\n{}}}\n{}",
            label("asn1.a", "&[]", "Unrepresentable"),
            label("asn1.b", &format!("&[\"{T}\"]"), "InvalidBer")
        );
        let labels = scan(&text);
        assert_eq!(labels.len(), 2);
        assert!(labels[0].clause.is_empty());
        assert_eq!(labels[0].kind, "Unrepresentable");
    }

    #[test]
    fn ignores_test_code_the_definition_and_functions_returning_label() {
        let text = format!(
            "pub struct Label {{\n    pub id: &'static str,\n    pub clause: &'static [&'static str],\n}}\n\
             impl Label {{\n    fn h(&self) -> bool {{ true }}\n}}\n\
             fn f() -> Label {{\n    make()\n}}\n\
             fn g(&self) -> Label {{\n    match self {{ _ => X }}\n}}\n\
             #[cfg(test)]\nfn t() {{ let _ = Label {{ id, clause: &[], kind: LabelKind::A }}; }}\n\
             #[cfg(test)]\n#[derive(Debug)]\npub(crate) struct S {{ l: u8 }}\n\
             #[cfg(test)]\nimpl X {{ fn k() {{ let _ = Label {{ id: ID, clause: C }}; }} }}\n\
             #[cfg(test)]\nconst fn cf() -> Label {{ Label {{ id: ID, clause: C }} }}\n\
             #[cfg(test)]\nstatic ST: Label = Label {{ id: ID, clause: C }};\n\
             #[cfg(test)]\nmod tests {{\n{}}}\n\
             #[cfg(test)]\nconst Z: Label = Label {{ id: \"asn1.z\", clause: &[\"x\"], kind: LabelKind::A }};\n\
             // Label {{ id: \"asn1.c\", clause: &[], kind: LabelKind::A }}\n\
             const S: &str = \"Label {{ id: \\\"asn1.s\\\" }}\";\n",
            label("asn1.t", &format!("&[\"{T}\"]"), "InvalidBer")
        );
        assert!(scan(&text).is_empty());
    }

    #[test]
    fn reads_a_label_literal_in_a_match_arm_but_not_after_an_arrow() {
        let literal = "Label { id: \"asn1.x\", clause: &[], kind: LabelKind::Unrepresentable, \
                       visibility: Visibility::Bytes }";
        let arm = scan(&format!(
            "fn f(x: u8) {{ let _ = match x {{ 0 => {literal}, _ => {literal} }}; }}"
        ));
        assert_eq!(arm.len(), 2);
        assert!(scan(&format!("fn f() -> {literal}")).is_empty());
    }

    #[test]
    fn a_clause_that_is_not_a_slice_of_literals_is_reported() {
        for clause in [
            "\"X.690 8.3.2\"",
            "&[CLAUSE]",
            "CLAUSES",
            "&[\"a\" \"b\"]",
            "&[r\"a\"]",
        ] {
            let (labels, problems) = scan_labels("a.rs", &label("asn1.x", clause, "InvalidBer"));
            assert!(labels.is_empty(), "{clause}");
            assert_eq!(problems.len(), 1, "{clause}: {problems:?}");
            assert!(problems[0].contains("asn1.x"), "{problems:?}");
        }
    }

    fn problems_of(text: &str) -> Vec<String> {
        scan_labels("a.rs", text).1
    }

    #[test]
    fn a_literal_whose_id_or_clause_is_not_plain_is_an_error_not_skipped() {
        for body in [
            "id: r\"asn1.x\", clause: &[], kind: K::A",
            "id: ID, clause: &[], kind: K::A",
            "id, clause: &[], kind: K::A",
            "id: $id, clause: &[], kind: K::A",
            "id: \"asn1.x\", ..BASE",
            "id: \"asn1.x\", clause: &[], ..BASE",
            "clause: &[], kind: K::A",
            "id: concat!(\"a\", \"b\"), clause: &[], kind: K::A",
        ] {
            let text = format!("fn f() {{ let _ = Label {{ {body} }}; }}\n");
            let (labels, problems) = scan_labels("a.rs", &text);
            assert!(labels.is_empty(), "{body}");
            assert_eq!(problems.len(), 1, "{body}: {problems:?}");
            assert!(
                problems[0].starts_with("a.rs:1: label literal"),
                "{problems:?}"
            );
        }
        for clause in ["clause", "clause: CL", "clause: &[r\"a\"]", "clause: &[$c]"] {
            let p = problems_of(&format!(
                "const L: Label = Label {{ id: \"asn1.x\", {clause}, kind: K::A }};\n"
            ));
            assert_eq!(p.len(), 1, "{clause}: {p:?}");
            assert!(p[0].contains("asn1.x"), "{p:?}");
        }
        let p =
            problems_of("macro_rules! m { ($id:expr) => { Label { id: $id, clause: &[] } } }\n");
        assert_eq!(p.len(), 1, "{p:?}");
    }

    #[test]
    fn cfg_test_skips_an_item_but_never_a_match_arm_a_field_or_a_statement() {
        let bad = "Label { id: ID, clause: &[] }";
        for text in [
            format!("fn f() {{ match x {{ #[cfg(test)] A => {{ {bad} }}, B => {{ }} }} }}"),
            format!("fn f() {{ match x {{ #[cfg(test)] A => 1, B => {{ {bad} }} }} }}"),
            format!("fn f() {{ #[cfg(test)] let a = 1; {bad}; }}"),
            format!("fn f() {{ #[cfg(test)] x.go(); {bad}; }}"),
            format!("struct S {{ #[cfg(test)] a: u8, b: u8 }}\nfn f() {{ {bad}; }}"),
            format!("fn f() {{ S {{ #[cfg(test)] a: 1, b: {bad} }}; }}"),
        ] {
            assert_eq!(problems_of(&text).len(), 1, "{text}");
        }
        let item_then_literal = format!(
            "#[cfg(test)]\nmod m {{ fn f() {{ {bad}; }} }}\n#[cfg(test)]\nfn g() {{ {bad}; }}\n\
             #[cfg(test)]\nconst C: u8 = 1;\nfn h() {{ {bad}; }}\n"
        );
        let p = problems_of(&item_then_literal);
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(p[0].starts_with("a.rs:7:"), "{p:?}");
    }

    #[test]
    fn a_duplicate_id_is_reported_with_both_places() {
        let a = label("asn1.x", &format!("&[\"{T}\"]"), "InvalidBer");
        let labels = scan(&format!("{a}\n{a}"));
        let p = verify(&labels, &annotated(T, "test"));
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(
            p[0].starts_with("a.rs:8: label id asn1.x is already defined at a.rs:1"),
            "{p:?}"
        );
        let other = label("asn1.y", &format!("&[\"{T}\"]"), "InvalidBer");
        let labels = scan(&format!("{a}\n{other}"));
        assert!(verify(&labels, &annotated(T, "test")).is_empty());
    }

    #[test]
    fn a_label_without_a_clause_field_is_reported() {
        let (_, problems) = scan_labels(
            "a.rs",
            "const L: Label = Label { id: \"asn1.x\", kind: LabelKind::A };\n",
        );
        assert!(problems[0].contains("no `clause`"), "{problems:?}");
    }

    #[test]
    fn a_label_without_an_annotation_fails() {
        let labels = scan(&label("asn1.x", &format!("&[\"{T}\"]"), "InvalidBer"));
        let p = verify(&labels, &[]);
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(p[0].starts_with("a.rs:1: label asn1.x cites"), "{p:?}");
        assert!(p[0].contains(T), "{p:?}");
        assert!(verify(&labels, &annotated(T, "test")).is_empty());
    }

    #[test]
    fn an_annotation_for_the_wrong_target_fails() {
        let labels = scan(&label("asn1.x", &format!("&[\"{T}\"]"), "InvalidBer"));
        for wrong in [
            U,
            ".duvet/specifications/itu/x690.md#8-3-3",
            ".duvet/specifications/itu/x690.md#8-3-2-1",
            ".duvet/specifications/itu/x680.md#8-3-2",
            "https://www.rfc-editor.org/rfc/rfc5280#8-3-2",
        ] {
            assert_eq!(
                verify(&labels, &annotated(wrong, "test")).len(),
                1,
                "{wrong}"
            );
        }
    }

    #[test]
    fn an_annotation_that_is_not_a_test_does_not_count() {
        let labels = scan(&label("asn1.x", &format!("&[\"{T}\"]"), "InvalidBer"));
        for kind in ["implementation", "citation", "exception", "todo"] {
            assert_eq!(verify(&labels, &annotated(T, kind)).len(), 1, "{kind}");
        }
    }

    #[test]
    fn every_clause_of_a_label_needs_its_annotation() {
        let labels = scan(&label(
            "asn1.x",
            &format!("&[\"{T}\", \"{U}\"]"),
            "BerNotDer",
        ));
        let p = verify(&labels, &annotated(T, "test"));
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(p[0].contains(U), "{p:?}");
        let mut both = annotated(T, "test");
        both.extend(annotated(U, "test"));
        assert!(verify(&labels, &both).is_empty());
    }

    #[test]
    fn a_label_without_clauses_must_be_unrepresentable() {
        let ok = scan(&label("asn1.x", "&[]", "Unrepresentable"));
        assert!(verify(&ok, &[]).is_empty());
        let bad = scan(&label("asn1.x", "&[]", "InvalidBer"));
        let p = verify(&bad, &[]);
        assert!(p[0].contains("not `Unrepresentable`"), "{p:?}");
    }

    fn row(id: &str) -> String {
        row_with(id, "&[]")
    }

    fn row_with(id: &str, clause: &str) -> String {
        format!(
            "const R: Violation = Violation::new(\n    \"{id}\",\n    {clause},\n    RuleLevel::Encoding,\n    Party::Issuer,\n    Expect::EITHER,\n    &[],\n);\n"
        )
    }

    fn rows(text: &str) -> Vec<(String, usize)> {
        let scanned = super::scan("a.rs", text);
        assert!(scanned.problems.is_empty(), "{:?}", scanned.problems);
        scanned.rows.into_iter().map(|r| (r.id, r.line)).collect()
    }

    #[test]
    fn reads_the_id_of_a_row_written_as_a_call_or_as_a_literal() {
        assert_eq!(rows(&row("asn1.x")), [("asn1.x".to_owned(), 1)]);
        let literal = "const R: Violation = Violation { id: \"pki.y\", clause: &[], level: L, party: P, expect: E, triggers: &[] };";
        assert_eq!(rows(literal), [("pki.y".to_owned(), 1)]);
        let nested = format!(
            "mod m {{\n{}}}\nfn f() {{ let _ = {}; }}",
            row("a"),
            "Violation::new(\"b\", &[], L, P, E, &[])"
        );
        assert_eq!(rows(&nested).len(), 2);
    }

    #[test]
    fn ignores_what_is_not_a_row() {
        let text = "pub struct Violation {\n    pub id: &'static str,\n}\n\
                    pub enum Violation {\n    A,\n}\n\
                    impl Violation {\n    const fn new(id: &'static str) -> Self { Self { id } }\n}\n\
                    fn f() -> Violation {\n    Violation::other(\"asn1.x\")\n}\n\
                    fn g(v: &Violation) -> Outcome { Outcome::Violation(v.clone()) }\n\
                    fn h() { let _ = Violation::WrongVerdictCount { got: 1 }; let _ = Violation::UnsupportedButDeclared; }\n\
                    #[cfg(test)]\nfn t() { let _ = Violation::new(\"asn1.t\", &[], L, P, E, &[]); }\n\
                    #[cfg(test)]\nmod tests { fn u() { let _ = Violation { id: \"asn1.u\" }; } }\n\
                    // Violation::new(\"asn1.c\", &[], L, P, E, &[])\n\
                    const S: &str = \"Violation::new(\\\"asn1.s\\\", L)\";\n";
        assert!(rows(text).is_empty());
    }

    #[test]
    fn only_a_cfg_that_needs_test_hides_an_item_from_the_scan() {
        let item = |cfg: &str| {
            format!(
                "#[cfg({cfg})]\nconst Z: Label = Label {{ id: \"asn1.z\", clause: &[\"x\"], kind: LabelKind::A }};\n"
            )
        };
        for hidden in [
            "test",
            "all(test, feature = \"x\")",
            "all(feature = \"x\", test)",
            "all(feature = \"x\", all(test, unix))",
            "all( test )",
        ] {
            assert!(scan(&item(hidden)).is_empty(), "{hidden}");
        }
        for scanned in [
            "not(test)",
            "any(test, feature = \"x\")",
            "all(any(test, unix), feature = \"x\")",
            "all(not(test), unix)",
            "feature = \"x\"",
            "all(feature = \"test\")",
            "all()",
        ] {
            assert_eq!(scan(&item(scanned)).len(), 1, "{scanned}");
        }
    }

    #[test]
    fn an_attribute_on_a_row_is_an_error() {
        for attributed in [
            "#[cfg(test)] Violation::new(\"asn1.x\", &[], L, P, E, &[]),",
            "#[cfg(test)] #[expect(dead_code)] Violation::new(\"asn1.x\", &[], L, P, E, &[]),",
            "#[cfg(not(test))] Violation { id: \"asn1.x\", clause: &[], level: L },",
            "#[cfg(all(test, feature = \"x\"))]\nViolation::new(\"asn1.x\", &[], L, P, E, &[]),",
        ] {
            let scanned = super::scan(
                "a.rs",
                &format!("const R: &[Violation] = &[\n{attributed}\n];\n"),
            );
            assert_eq!(
                scanned.problems.len(),
                1,
                "{attributed}: {:?}",
                scanned.problems
            );
            assert!(
                scanned.problems[0].starts_with("a.rs:2: an attribute on a violation row"),
                "{:?}",
                scanned.problems
            );
        }
        let fine = "const R: &[Violation] = &[Violation::new(\"asn1.x\", &[], L, P, E, &[])];\n\
                    #[cfg(test)]\nconst T: Violation = Violation::new(\"asn1.t\", &[], L, P, E, &[]);\n\
                    fn f(v: Outcome) { match v { #[cfg(test)] Violation::Other => {} _ => {} } }\n";
        assert!(super::scan("a.rs", fine).problems.is_empty());
    }

    #[test]
    fn a_row_whose_id_is_not_a_plain_literal_is_an_error_not_skipped() {
        for call in [
            "Violation::new(ID, L, P, E, &[])",
            "Violation::new(r\"asn1.x\", L, P, E, &[])",
            "Violation::new(concat!(\"asn1.\", \"x\"), L, P, E, &[])",
            "Violation::new(\"asn1.\" \"x\", L, P, E, &[])",
            "Violation::new(\"asn1.x\")",
            "Violation::new()",
            "Violation { id: ID, clause: &[], level: L }",
            "Violation { id, level: L }",
            "Violation { id: r\"asn1.x\", clause: &[], level: L }",
            "Violation { id: \"asn1.x\", ..BASE }",
            "Violation { level: L }",
        ] {
            let scanned = super::scan("a.rs", &format!("fn f() {{ let _ = {call}; }}\n"));
            assert!(scanned.rows.is_empty(), "{call}");
            assert_eq!(scanned.problems.len(), 1, "{call}: {:?}", scanned.problems);
            assert!(
                scanned.problems[0].starts_with("a.rs:1: violation row"),
                "{:?}",
                scanned.problems
            );
        }
        let in_macro = "macro_rules! r { ($id:expr) => { Violation::new($id, L, P, E, &[]) } }\n";
        assert_eq!(super::scan("a.rs", in_macro).problems.len(), 1);
    }

    #[test]
    fn a_row_made_by_a_macro_call_is_not_seen_so_its_label_has_no_row() {
        let labels = scan(&label("asn1.x", "&[]", "Unrepresentable"));
        let scanned = super::scan("b.rs", "const R: Violation = row!(\"asn1.x\");\n");
        assert!(scanned.rows.is_empty() && scanned.problems.is_empty());
        let p = verify_rows(&labels, &scanned.rows);
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(p[0].contains("label asn1.x has no row"), "{p:?}");
    }

    fn defs(text: &str) -> (Vec<LabelDef>, Vec<RowDef>) {
        let scanned = super::scan("a.rs", text);
        assert!(scanned.problems.is_empty(), "{:?}", scanned.problems);
        (scanned.labels, scanned.rows)
    }

    #[test]
    fn a_row_must_repeat_the_clause_of_its_label() {
        let lab = label("asn1.x", "&[\"a#1\", \"b#2\"]", "InvalidBer");
        let same = |row: String| defs(&format!("{lab}{row}"));
        let (labels, rows) = same(row_with("asn1.x", "&[\"a#1\", \"b#2\"]"));
        assert!(verify_rows(&labels, &rows).is_empty());
        let literal = "const R: Violation = Violation { id: \"asn1.x\", level: L, party: P, \
                       clause: &[\"a#1\", \"b#2\"], expect: E, triggers: &[] };";
        let (labels, rows) = same(literal.to_owned());
        assert!(verify_rows(&labels, &rows).is_empty());
        for wrong in [
            "&[]",
            "&[\"a#1\"]",
            "&[\"b#2\", \"a#1\"]",
            "&[\"a#1\", \"b#2\", \"c#3\"]",
        ] {
            let (labels, rows) = same(row_with("asn1.x", wrong));
            let p = verify_rows(&labels, &rows);
            assert_eq!(p.len(), 1, "{wrong}: {p:?}");
            assert!(p[0].contains("has clause"), "{p:?}");
        }
        let swapped = literal.replace("&[\"a#1\", \"b#2\"]", "&[\"a#1\"]");
        let (labels, rows) = same(swapped);
        assert_eq!(verify_rows(&labels, &rows).len(), 1);
    }

    #[test]
    fn a_row_clause_that_is_not_a_list_of_literals_is_reported() {
        for clause in [
            "CLAUSE",
            "&CLAUSE",
            "&[A]",
            "&[r\"a#1\"]",
            "&[\"a#1\" \"b\"]",
            "&[concat!(\"a\", \"#1\")]",
            "[\"a#1\"]",
            "&[\"a#1\"].as_slice()",
        ] {
            let scanned = super::scan("a.rs", &row_with("asn1.x", clause));
            assert_eq!(
                scanned.problems.len(),
                1,
                "{clause}: {:?}",
                scanned.problems
            );
            assert!(scanned.problems[0].contains("row asn1.x"), "{clause}");
        }
        let literal = "const R: Violation = Violation { id: \"asn1.x\", level: L, expect: E };";
        let scanned = super::scan("a.rs", literal);
        assert!(
            scanned.problems[0].contains("has no `clause`"),
            "{:?}",
            scanned.problems
        );
        let scanned = super::scan("a.rs", "const R: Violation = Violation::new(\"asn1.x\",);");
        assert!(
            scanned.problems[0].contains("has no `clause`"),
            "{:?}",
            scanned.problems
        );
    }

    #[test]
    fn a_label_with_a_row_is_fine() {
        let (labels, rows) = defs(&format!(
            "{}{}",
            label("asn1.x", "&[]", "Unrepresentable"),
            row("asn1.x")
        ));
        assert!(verify_rows(&labels, &rows).is_empty());
    }

    #[test]
    fn a_row_with_no_label_is_reported_with_its_place() {
        let (labels, rows) = defs(&format!(
            "{}{}",
            label("asn1.x", "&[]", "Unrepresentable"),
            row("asn1.y")
        ));
        let p = verify_rows(&labels, &rows);
        assert_eq!(p.len(), 2, "{p:?}");
        assert!(
            p.iter()
                .any(|m| m.starts_with("a.rs:") && m.contains("row asn1.y has no label"))
        );
        assert!(p.iter().any(|m| m.contains("label asn1.x has no row")));
    }

    #[test]
    fn a_label_with_no_row_is_reported_with_its_place() {
        let (labels, rows) = defs(&label("asn1.x", "&[]", "Unrepresentable"));
        let p = verify_rows(&labels, &rows);
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(
            p[0].starts_with("a.rs:1: label asn1.x has no row in the violation table"),
            "{p:?}"
        );
    }

    #[test]
    fn a_second_row_for_an_id_is_reported_with_both_places() {
        let (labels, rows) = defs(&format!(
            "{}{}{}",
            label("asn1.x", "&[]", "Unrepresentable"),
            row("asn1.x"),
            row("asn1.x")
        ));
        let p = verify_rows(&labels, &rows);
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(
            p[0].contains("row id asn1.x is already used at a.rs:"),
            "{p:?}"
        );
    }

    #[test]
    fn a_reader_fact_has_no_row_and_may_not_have_one() {
        let reader = label("asn1.reader.x", "&[]", "Unrepresentable");
        let (labels, rows) = defs(&reader);
        assert!(verify_rows(&labels, &rows).is_empty());
        let (labels, rows) = defs(&format!("{reader}{}", row("asn1.reader.x")));
        let p = verify_rows(&labels, &rows);
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(p[0].contains("is for a reader fact"), "{p:?}");
        // The prefix is `asn1.reader.`, not `asn1.reader`.
        let (labels, rows) = defs(&label("asn1.readers", "&[]", "Unrepresentable"));
        assert_eq!(verify_rows(&labels, &rows).len(), 1);
    }

    #[test]
    fn check_reads_the_tree_and_names_the_file_and_line() {
        let dir = scratch("labels-tree");
        fs::create_dir_all(dir.join("crates/c/src")).unwrap();
        let source = format!(
            "\n{}//~ {T}\n//~ type=test\n//% quoted\nfn f() {{}}\n",
            label("asn1.x", &format!("&[\"{T}\"]"), "InvalidBer")
        );
        fs::write(dir.join("crates/c/src/a.rs"), &source).unwrap();
        fs::write(
            dir.join("crates/c/src/rows.rs"),
            row_with("asn1.x", &format!("&[\"{T}\"]")),
        )
        .unwrap();
        let (found, problems) = annotations::scan_tree(&dir).unwrap();
        assert!(problems.is_empty(), "{problems:?}");
        assert_eq!(check(&dir, &found).unwrap(), 1);

        fs::write(dir.join("crates/c/src/rows.rs"), row("asn1.y")).unwrap();
        let e = check(&dir, &found).unwrap_err();
        assert!(
            e.contains("crates/c/src/a.rs:2: label asn1.x has no row")
                && e.contains("crates/c/src/rows.rs:1: row asn1.y has no label"),
            "{e}"
        );
        fs::write(
            dir.join("crates/c/src/rows.rs"),
            row_with("asn1.x", &format!("&[\"{T}\"]")),
        )
        .unwrap();

        fs::write(
            dir.join("crates/c/src/a.rs"),
            source.replace("type=test", "type=implementation"),
        )
        .unwrap();
        let (found, _) = annotations::scan_tree(&dir).unwrap();
        let e = check(&dir, &found).unwrap_err();
        assert!(
            e.starts_with("crates/c/src/a.rs:2: label asn1.x cites"),
            "{e}"
        );
        let _ = fs::remove_dir_all(dir);
    }
}
