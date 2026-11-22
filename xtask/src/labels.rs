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
//! never match, and it skips `#[cfg(test)]` items (`mod`, `fn`, `const`,
//! `impl`, `struct` and the like, never a match arm, a field or a
//! statement).
//!
//! The annotation may be anywhere under `crates/`; by convention it sits on
//! the code that produces the label.
//!
//! This guards against accidental omissions, not deliberate evasion. Known
//! gaps, which review has to catch: a label built by a macro or a `const fn`,
//! or named through a type alias, `use … as` or `Self { … }`; a `Label {`
//! preceded by `->`, `impl`, `for` or `struct` is taken for a signature, not
//! a literal.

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

fn is_cfg_test(attr: &TokenTree) -> bool {
    let TokenTree::Group(g) = attr else {
        return false;
    };
    let text: String = g.stream().to_string().split_whitespace().collect();
    g.delimiter() == Delimiter::Bracket && text == "cfg(test)"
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

/// Whether the brace group at `toks[i]` is a `Label { … }` literal and not a
/// signature or definition (`-> Label {`, `impl Label {`, `struct Label {`).
fn is_label_literal(toks: &[TokenTree], i: usize) -> bool {
    if i == 0 || !matches!(&toks[i - 1], TokenTree::Ident(id) if id == "Label") {
        return false;
    }
    match i.checked_sub(2).map(|k| &toks[k]) {
        Some(TokenTree::Ident(kw)) => !matches!(kw.to_string().as_str(), "struct" | "impl" | "for"),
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

fn walk(file: &str, stream: TokenStream, out: &mut Vec<LabelDef>, problems: &mut Vec<String>) {
    let toks: Vec<TokenTree> = stream.into_iter().collect();
    let mut i = 0;
    while i < toks.len() {
        match &toks[i] {
            TokenTree::Punct(p)
                if p.as_char() == '#' && toks.get(i + 1).is_some_and(is_cfg_test) =>
            {
                i += cfg_test_item_len(&toks, i).unwrap_or(2);
                continue;
            }
            TokenTree::Group(g) => {
                if g.delimiter() == Delimiter::Brace && is_label_literal(&toks, i) {
                    read_literal(file, g, out, problems);
                }
                walk(file, g.stream(), out, problems);
            }
            _ => {}
        }
        i += 1;
    }
}

/// The labels written as literals in `text`, and what could not be read.
pub fn scan_labels(file: &str, text: &str) -> (Vec<LabelDef>, Vec<String>) {
    let mut out = Vec::new();
    let mut problems = Vec::new();
    match text.parse::<TokenStream>() {
        Ok(stream) => walk(file, stream, &mut out, &mut problems),
        Err(e) => problems.push(format!(
            "{file}:{}: failed to tokenize: {e}",
            e.span().start().line
        )),
    }
    (out, problems)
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

/// Checks every label under `root/crates` against `annotations`.
pub fn check(root: &Path, annotations: &[Annotation]) -> Result<usize, String> {
    let mut files = Vec::new();
    annotations::rust_files(&root.join("crates"), &mut files)?;
    let mut labels = Vec::new();
    let mut problems = Vec::new();
    for path in files {
        let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let (l, p) = scan_labels(&rel, &text);
        labels.extend(l);
        problems.extend(p);
    }
    problems.extend(verify(&labels, annotations));
    if problems.is_empty() {
        Ok(labels.len())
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

    #[test]
    fn check_reads_the_tree_and_names_the_file_and_line() {
        let dir = scratch("labels-tree");
        fs::create_dir_all(dir.join("crates/c/src")).unwrap();
        let source = format!(
            "\n{}//~ {T}\n//~ type=test\n//% quoted\nfn f() {{}}\n",
            label("asn1.x", &format!("&[\"{T}\"]"), "InvalidBer")
        );
        fs::write(dir.join("crates/c/src/a.rs"), &source).unwrap();
        let (found, problems) = annotations::scan_tree(&dir).unwrap();
        assert!(problems.is_empty(), "{problems:?}");
        assert_eq!(check(&dir, &found).unwrap(), 1);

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
