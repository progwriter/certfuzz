// SPDX-License-Identifier: Apache-2.0
//! Duvet annotations in the source: scanning and the rules that keep the
//! ITU-T texts out of the committed snapshot.
//!
//! Duvet reads annotations line by line (a meta line, then quote lines), and
//! so does this scanner; proc-macro2 drops ordinary comments, so it cannot
//! help here. Annotations on the free specifications use `//=` and `//#`
//! and are checked by `config.toml` against the committed snapshot. Those on
//! the ITU-T texts use `//~` and `//%`, which only `itu.toml` reads; that run
//! has no snapshot, so nothing about the texts is committed. The rules:
//!
//! - an annotation takes one style throughout, and every citation is
//!   followed directly by at least one quote line, so a quote that nothing
//!   checks cannot hide behind the wrong comment prefix;
//! - `//=` never cites an ITU-T text (`--update` would write its quote into
//!   the snapshot) and `//~` cites only ITU-T texts (it would escape the
//!   snapshot gate).

use std::fs;
use std::path::Path;

/// Path fragment of every converted ITU-T text (see `fetch`).
const ITU_TEXTS: &str = "specifications/itu/";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Style {
    /// `//=` and `//#`: free specifications, in the snapshot.
    Std,
    /// `//~` and `//%`: ITU-T texts, never in the snapshot.
    Itu,
}

impl Style {
    fn meta(self) -> &'static str {
        match self {
            Style::Std => "//=",
            Style::Itu => "//~",
        }
    }

    fn quote(self) -> &'static str {
        match self {
            Style::Std => "//#",
            Style::Itu => "//%",
        }
    }
}

/// One citation: a target, its type and the number of quote lines.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Annotation {
    pub file: String,
    pub line: usize,
    pub style: Style,
    pub target: String,
    /// The `type=` meta line, `citation` when absent (Duvet's default).
    pub kind: String,
    pub quotes: usize,
}

enum Marker {
    Meta(Style),
    Quote(Style),
}

fn marker(line: &str) -> Option<(Marker, &str)> {
    let t = line.trim_start();
    for style in [Style::Std, Style::Itu] {
        for (prefix, marker) in [
            (style.meta(), Marker::Meta(style)),
            (style.quote(), Marker::Quote(style)),
        ] {
            if let Some(rest) = t.strip_prefix(prefix) {
                return Some((marker, rest.strip_prefix(' ').unwrap_or(rest)));
            }
        }
    }
    None
}

/// Annotations of one file and the rule violations found in it.
pub fn scan_text(file: &str, text: &str) -> (Vec<Annotation>, Vec<String>) {
    let mut found = Vec::new();
    let mut problems = Vec::new();
    let mut cur: Option<Annotation> = None;

    let mut finish = |cur: &mut Option<Annotation>, problems: &mut Vec<String>| {
        if let Some(a) = cur.take() {
            if a.quotes == 0 {
                problems.push(format!(
                    "{}:{}: citation of {} has no quote; follow it directly with `{}` lines",
                    a.file,
                    a.line,
                    a.target,
                    a.style.quote()
                ));
            }
            found.push(a);
        }
    };

    for (i, line) in text.lines().enumerate() {
        let n = i + 1;
        match marker(line) {
            Some((Marker::Meta(style), rest)) => {
                if let Some(c) = &mut cur {
                    if c.quotes == 0 && c.style != style {
                        problems.push(format!(
                            "{file}:{n}: `{}` line inside a `{}` annotation (started at line {}); use one style",
                            style.meta(),
                            c.style.meta(),
                            c.line
                        ));
                        c.quotes = 1;
                    }
                    if c.quotes == 0 {
                        if let Some(kind) = rest.trim().strip_prefix("type=") {
                            c.kind = kind.trim().to_owned();
                        }
                        continue;
                    }
                }
                finish(&mut cur, &mut problems);
                cur = Some(Annotation {
                    file: file.to_owned(),
                    line: n,
                    style,
                    target: rest.trim().to_owned(),
                    kind: "citation".to_owned(),
                    quotes: 0,
                });
            }
            Some((Marker::Quote(style), _)) => match &mut cur {
                None => problems.push(format!(
                    "{file}:{n}: `{}` quote line with no citation directly above it",
                    style.quote()
                )),
                Some(c) => {
                    if c.style != style {
                        problems.push(format!(
                            "{file}:{n}: `{}` quote line in a `{}` annotation (started at line {}); \
                             Duvet would not check it",
                            style.quote(),
                            c.style.meta(),
                            c.line
                        ));
                    }
                    c.quotes += 1;
                }
            },
            None => finish(&mut cur, &mut problems),
        }
    }
    finish(&mut cur, &mut problems);

    for a in &found {
        match a.style {
            Style::Std if a.target.contains(ITU_TEXTS) => problems.push(format!(
                "{}:{}: `//=` cites an ITU-T text ({}); `cargo xtask duvet --update` would write its quote \
                 into the committed snapshot. Use `//~` and `//%`",
                a.file, a.line, a.target
            )),
            Style::Itu if !a.target.contains(ITU_TEXTS) => problems.push(format!(
                "{}:{}: `//~` is for the ITU-T texts under .duvet/{ITU_TEXTS}; its target {} would \
                 escape the snapshot gate. Use `//=` and `//#`",
                a.file, a.line, a.target
            )),
            _ => {}
        }
    }
    (found, problems)
}

fn rust_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) -> Result<(), String> {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    entries.sort_by_key(fs::DirEntry::file_name);
    for entry in entries {
        let path = entry.path();
        if path.is_dir() {
            rust_files(&path, out)?;
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
    Ok(())
}

const SUMS: &str = ".duvet/specifications/SHA256SUMS";
const SPECS_DIR: &str = ".duvet/specifications";
const FREE_URL: &str = "https://www.rfc-editor.org/";

/// The pinned specification files as paths from the repository root; empty
/// where the manifest is absent (`specs::verify_sums` reports that).
pub fn pinned_files(root: &Path) -> Result<Vec<String>, String> {
    let text = match fs::read_to_string(root.join(SUMS)) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("{SUMS}: {e}")),
    };
    let sums = crate::specs::parse_sums(&text).map_err(|e| format!("{SUMS}:{e}"))?;
    Ok(sums
        .into_iter()
        .map(|(_, path)| format!("{SPECS_DIR}/{path}"))
        .collect())
}

/// Resolves `.`, `..` and repeated `/` without touching the file system;
/// `None` when `..` leaves the start.
fn normalise(path: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            _ => parts.push(part),
        }
    }
    Some(parts.join("/"))
}

/// Whether `target` (a `//=` target or a snapshot `SPECIFICATION:` value)
/// names a free specification: an `https://www.rfc-editor.org/` URL or a
/// file in `pinned`, however the path is spelled.
pub fn is_free_target(target: &str, pinned: &[String]) -> bool {
    let path = target.split('#').next().unwrap_or_default();
    if path.starts_with(FREE_URL) {
        return true;
    }
    !path.starts_with('/') && normalise(path).is_some_and(|p| pinned.contains(&p))
}

/// Problems of the `//=` targets in `found`: each must be a free
/// specification (see [`is_free_target`]). A direct citation of
/// `specifications/itu/` is already reported by `scan_text`.
pub fn target_problems(found: &[Annotation], pinned: &[String]) -> Vec<String> {
    found
        .iter()
        .filter(|a| a.style == Style::Std && !a.target.contains(ITU_TEXTS))
        .filter(|a| !is_free_target(&a.target, pinned))
        .map(|a| {
            format!(
                "{}:{}: `//=` target {} is neither an {FREE_URL} URL nor a file pinned in {SUMS}; \
                 if it is an ITU-T text, `cargo xtask duvet --update` would write its quote into the \
                 committed snapshot. Use `//~` and `//%` for ITU-T texts",
                a.file, a.line, a.target
            )
        })
        .collect()
}

/// Annotations of every `.rs` file under `root/crates` (Duvet's source
/// pattern) and the rule violations found.
pub fn scan_tree(root: &Path) -> Result<(Vec<Annotation>, Vec<String>), String> {
    let mut files = Vec::new();
    rust_files(&root.join("crates"), &mut files)?;
    let pinned = pinned_files(root)?;
    let mut found = Vec::new();
    let mut problems = Vec::new();
    for path in files {
        let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let (a, p) = scan_text(&rel, &text);
        problems.extend(target_problems(&a, &pinned));
        found.extend(a);
        problems.extend(p);
    }
    Ok((found, problems))
}

/// Applies the annotation rules to the sources.
pub fn check(root: &Path) -> Result<(), String> {
    let (_, problems) = scan_tree(root)?;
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

    const ITU: &str = ".duvet/specifications/itu/x690.md#8-3-2";
    const STD: &str = "https://www.rfc-editor.org/rfc/rfc5280#section-4.1";

    fn scan(text: &str) -> (Vec<Annotation>, Vec<String>) {
        let (found, mut problems) = scan_text("a.rs", text);
        problems.extend(target_problems(
            &found,
            &[".duvet/specifications/cabforum/BR.md".to_owned()],
        ));
        (found, problems)
    }

    fn problems(text: &str) -> Vec<String> {
        scan(text).1
    }

    #[test]
    fn well_formed_annotations_of_both_styles_pass() {
        let text = format!(
            "fn a() {{}}\n    //= {STD}\n    //= type=implementation\n    //# quoted\n    //# more\n\
             //~ {ITU}\n//~ type=test\n//% quoted\nfn b() {{}}\n"
        );
        let (found, problems) = scan(&text);
        assert!(problems.is_empty(), "{problems:?}");
        assert_eq!(found.len(), 2);
        assert_eq!(
            (found[0].style, found[0].kind.as_str()),
            (Style::Std, "implementation")
        );
        assert_eq!((found[0].quotes, found[0].line), (2, 2));
        assert_eq!(
            (found[1].style, found[1].kind.as_str()),
            (Style::Itu, "test")
        );
    }

    #[test]
    fn back_to_back_annotations_are_separate() {
        let text = format!("//~ {ITU}\n//% one\n//~ {ITU}\n//% two\n//= {STD}\n//# three\n");
        let (found, problems) = scan(&text);
        assert!(problems.is_empty(), "{problems:?}");
        assert_eq!(found.len(), 3);
    }

    #[test]
    fn itu_citation_with_no_quote_is_rejected() {
        let p = problems(&format!("//~ {ITU}\n//~ type=test\nfn f() {{}}\n"));
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(
            p[0].starts_with("a.rs:1:") && p[0].contains("no quote"),
            "{p:?}"
        );
        let p = problems(&format!("//~ {ITU}\n"));
        assert!(p[0].contains("no quote"), "{p:?}");
    }

    #[test]
    fn itu_quote_under_the_snapshot_style_is_rejected() {
        let p = problems(&format!("//~ {ITU}\n//# never checked\n"));
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(
            p[0].starts_with("a.rs:2:") && p[0].contains("`//#`"),
            "{p:?}"
        );
    }

    #[test]
    fn std_quote_under_the_itu_style_is_rejected() {
        let p = problems(&format!("//= {STD}\n//% quoted\n"));
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(p[0].contains("`//%`") && p[0].contains("`//=`"), "{p:?}");
    }

    #[test]
    fn mixed_styles_in_one_annotation_are_rejected() {
        let p = problems(&format!("//= {STD}\n//~ {ITU}\n//# quoted\n"));
        assert!(p.iter().any(|m| m.contains("use one style")), "{p:?}");
        let p = problems(&format!("//~ {ITU}\n//% quoted\n//# stray\n"));
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(p[0].contains("`//#`"), "{p:?}");
    }

    #[test]
    fn quote_separated_from_its_citation_is_rejected() {
        for gap in ["\n", "let x = 1;\n", "// plain comment\n", "/// doc\n"] {
            let p = problems(&format!("//~ {ITU}\n{gap}//% quoted\n"));
            assert_eq!(p.len(), 2, "{gap:?}: {p:?}");
            assert!(p.iter().any(|m| m.contains("no quote")), "{gap:?}: {p:?}");
            assert!(
                p.iter().any(|m| m.contains("no citation directly above")),
                "{gap:?}: {p:?}"
            );
        }
        let p = problems("//% orphan\n");
        assert_eq!(p.len(), 1, "{p:?}");
        let p = problems("//# orphan\n");
        assert_eq!(p.len(), 1, "{p:?}");
    }

    #[test]
    fn std_citation_with_no_quote_is_rejected() {
        let p = problems(&format!("//= {STD}\nfn f() {{}}\n"));
        assert!(p[0].contains("no quote"), "{p:?}");
    }

    #[test]
    fn snapshot_style_may_not_cite_an_itu_text() {
        let p = problems(&format!("//= {ITU}\n//# quoted\n"));
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(p[0].contains("`//~` and `//%`"), "{p:?}");
    }

    #[test]
    fn snapshot_style_may_not_reach_an_itu_text_by_another_spelling() {
        for target in [
            ".duvet/specifications/./itu/x690.md#8-3-2",
            ".duvet/specifications//itu/x690.md#8-3-2",
            ".duvet/specifications/cabforum/../itu/x690.md#8-3-2",
            "./.duvet/specifications/itu/../itu/x690.md",
            "/.duvet/specifications/itu/x690.md",
            "../.duvet/specifications/cabforum/BR.md",
            "https://example.com/rfc5280",
        ] {
            let p = problems(&format!("//= {target}\n//# quoted\n"));
            assert_eq!(p.len(), 1, "{target}: {p:?}");
        }
    }

    #[test]
    fn snapshot_style_may_cite_a_pinned_file_or_the_rfc_editor() {
        for target in [
            ".duvet/specifications/cabforum/BR.md#7-1-3-1",
            ".duvet/specifications/./cabforum//BR.md#7-1-3-1",
            "https://www.rfc-editor.org/rfc/rfc5280#section-4.1",
        ] {
            let p = problems(&format!("//= {target}\n//# quoted\n"));
            assert!(p.is_empty(), "{target}: {p:?}");
        }
    }

    #[test]
    fn pinned_files_are_paths_from_the_root() {
        let dir = scratch("ann-pinned");
        assert!(pinned_files(&dir).unwrap().is_empty());
        fs::create_dir_all(dir.join(".duvet/specifications")).unwrap();
        fs::write(
            dir.join(SUMS),
            format!("{}  cabforum/BR.md\n", "a".repeat(64)),
        )
        .unwrap();
        assert_eq!(
            pinned_files(&dir).unwrap(),
            [".duvet/specifications/cabforum/BR.md"]
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn itu_style_may_not_cite_a_free_specification() {
        let p = problems(&format!("//~ {STD}\n//% quoted\n"));
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(p[0].contains("escape the snapshot gate"), "{p:?}");
    }

    fn tree(name: &str, source: &str) -> std::path::PathBuf {
        let dir = scratch(name);
        fs::create_dir_all(dir.join("crates/c/src")).unwrap();
        fs::write(dir.join("crates/c/src/a.rs"), source).unwrap();
        dir
    }

    #[test]
    fn check_reads_every_rust_file_under_crates() {
        let dir = tree("ann-tree", "fn f() {}\n");
        check(&dir).unwrap();
        fs::create_dir_all(dir.join("crates/d")).unwrap();
        fs::write(
            dir.join("crates/d/b.rs"),
            format!("//~ {ITU}\n//# never checked\n"),
        )
        .unwrap();
        let e = check(&dir).unwrap_err();
        assert!(e.contains("crates/d/b.rs:2:"), "{e}");
        let _ = fs::remove_dir_all(dir);
    }
}
