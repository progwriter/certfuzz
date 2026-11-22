// SPDX-License-Identifier: Apache-2.0
//! `fetch-specs`: download the ITU-T texts that cannot be redistributed and
//! convert them to Duvet markdown.
//!
//! The PDFs and the converted text stay under `.duvet/specifications/itu/`,
//! which is ignored by git. The converted format is certfuzz's own: every
//! numbered clause becomes a `## <number>` heading (so its section id is the
//! clause number with `.` replaced by `-`, e.g. `8-3-2`), followed by the
//! clause text.
//!
//! Quotes in the source are matched against that text, and different PDF
//! extractors (or versions) break lines and spaces differently. Each
//! converted file therefore records, below its title, which extractor and
//! version produced it and the sha256 of the converted text; [`PINS`] holds
//! the hash expected from each extractor, and `fetch-specs` warns when the
//! output differs or the extractor is not pinned.

use std::fs;
use std::path::Path;
use std::process::Command;

use regex::Regex;

use crate::specs;

const ITU_DIR: &str = ".duvet/specifications/itu";

struct ItuSpec {
    id: &'static str,
    title: &'static str,
    url: &'static str,
    sha256: &'static str,
}

const SPECS: &[ItuSpec] = &[
    ItuSpec {
        id: "x680",
        title: "ITU-T X.680 (02/2021)",
        url: "https://www.itu.int/rec/dologin_pub.asp?lang=e&id=T-REC-X.680-202102-I!!PDF-E&type=items",
        sha256: "b69dc4754f0709a7e344c886f277ed9e37a4336029593ba91bc6df6065f9ee14",
    },
    ItuSpec {
        id: "x690",
        title: "ITU-T X.690 (02/2021)",
        url: "https://www.itu.int/rec/dologin_pub.asp?lang=e&id=T-REC-X.690-202102-I!!PDF-E&type=items",
        sha256: "6ac799a2d1ebed36abe39c9eac3586185bfb7db679f801e737189d6fdb1bbd6c",
    },
];

/// Whether the converted text of every ITU spec exists under `root`.
pub fn converted_present(root: &Path) -> bool {
    SPECS
        .iter()
        .all(|s| root.join(ITU_DIR).join(format!("{}.md", s.id)).is_file())
}

/// Clause and page-furniture patterns of the ITU-T text.
struct Patterns {
    toc_leader: Regex,
    page_header: Regex,
    clause: Regex,
    annex: Regex,
}

impl Patterns {
    fn new() -> Self {
        Self {
            toc_leader: Regex::new(r"\.{4,}|(?:\. ){4,}").expect("static pattern"),
            page_header: Regex::new(
                r"^(?:(?:[ivxlc]+|\d+) +)?Rec\. ITU-T X\.\d{3} \(\d\d/\d{4}\)(?: +(?:[ivxlc]+|\d+))?$|^ISO/IEC \d+-\d:\d{4} \(E\)$",
            )
            .expect("static pattern"),
            clause: Regex::new(r"^([A-Z](?:\.\d+)+|\d+(?:\.\d+)*) +(\S.*)$").expect("static pattern"),
            annex: Regex::new(r"^Annex ([A-Z])$").expect("static pattern"),
        }
    }
}

/// Converts the plain text of an ITU-T recommendation to Duvet markdown.
///
/// Table-of-contents lines (dot leaders) and running page headers are
/// dropped. A line starting with a clause number is a heading only after
/// `1 Scope` and only when the number continues the clause sequence (the
/// same or next top-level number for a dotted one, the next number with a
/// capitalised title for an undotted one, or a lettered clause of the
/// current annex), so a wrapped line that starts with a number does not split a
/// clause.
pub fn to_duvet_markdown(title: &str, text: &str) -> String {
    let pat = Patterns::new();
    let mut out = format!("# {title}\n");
    let mut started = false;
    let mut top: u32 = 0;
    let mut annex: Option<String> = None;

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || pat.page_header.is_match(line) || pat.toc_leader.is_match(line) {
            continue;
        }
        if !started {
            started = line == "1 Scope";
        }
        if !started {
            continue;
        }
        if let Some(c) = pat.annex.captures(line) {
            annex = Some(c[1].to_owned());
            out.push_str(&format!("\n## Annex {}\n\n", &c[1]));
            continue;
        }
        if let Some(c) = pat.clause.captures(line) {
            let number = &c[1];
            let accepted = match &annex {
                Some(letter) => number.starts_with(&format!("{letter}.")),
                None => {
                    let first: u32 = number
                        .split('.')
                        .next()
                        .and_then(|n| n.parse().ok())
                        .unwrap_or(0);
                    let title_capital = c[2].starts_with(|ch: char| ch.is_ascii_uppercase());
                    let ok = if number.contains('.') {
                        first == top || first == top + 1
                    } else {
                        first == top + 1 && title_capital
                    };
                    if ok {
                        top = first;
                    }
                    ok && !number.starts_with(|ch: char| ch.is_ascii_uppercase())
                }
            };
            if accepted {
                out.push_str(&format!("\n## {number}\n\n{}\n", &c[2]));
                continue;
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn download(url: &str, to: &Path) -> Result<(), String> {
    let status = Command::new("curl")
        .args([
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--output",
        ])
        .arg(to)
        .arg(url)
        .status()
        .map_err(|e| format!("failed to run curl: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("curl failed for {url} ({status})"))
    }
}

const PYPDF_SCRIPT: &str = "import sys\nfrom pypdf import PdfReader\nprint('\\n'.join((p.extract_text() or '') for p in PdfReader(sys.argv[1]).pages))\n";
const PYPDF_VERSION_SCRIPT: &str = "import pypdf\nprint(pypdf.__version__)\n";

/// Plain text of a PDF and the program that produced it.
struct Extracted {
    name: &'static str,
    version: String,
    text: String,
}

/// Expected sha256 of the converted text (without its header) of a spec
/// from one extractor version. Add a line when another extractor is run and
/// its output has been checked against the annotations.
struct Pin {
    spec: &'static str,
    extractor: &'static str,
    version: &'static str,
    sha256: &'static str,
}

const PINS: &[Pin] = &[
    Pin {
        spec: "x680",
        extractor: "pypdf",
        version: "6.19.0",
        sha256: "858b0949e7d3194ac39f7ecd9ce0c0f8ac83695d3a5ec5ebb7d8461c8643f118",
    },
    Pin {
        spec: "x690",
        extractor: "pypdf",
        version: "6.19.0",
        sha256: "56a1aac7f117f19bebcf13629f1a6b5adc06b2f54f317d32a161c5f606124c26",
    },
];

#[derive(Debug, PartialEq, Eq)]
enum PinStatus {
    Match,
    Differs { pinned: &'static str },
    Unpinned,
}

fn pin_status(spec: &str, extractor: &str, version: &str, sha256: &str) -> PinStatus {
    match PINS
        .iter()
        .find(|p| p.spec == spec && p.extractor == extractor && p.version == version)
    {
        None => PinStatus::Unpinned,
        Some(p) if p.sha256 == sha256 => PinStatus::Match,
        Some(p) => PinStatus::Differs { pinned: p.sha256 },
    }
}

/// The header line recorded below the title of a converted file.
fn header_line(extractor: &str, version: &str, sha256: &str) -> String {
    format!("<!-- certfuzz fetch-specs: extractor={extractor} {version}; sha256={sha256} -->")
}

/// Inserts the header below the title line of `body`.
pub fn with_header(body: &str, extractor: &str, version: &str, sha256: &str) -> String {
    let (title, rest) = body.split_once('\n').unwrap_or((body, ""));
    format!(
        "{title}\n{}\n{rest}",
        header_line(extractor, version, sha256)
    )
}

fn version_of(program: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(program).args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.split_whitespace().next().map(str::to_owned)
}

fn run_pdftotext(pdf: &Path, cwd: &Path) -> Option<Extracted> {
    let out = Command::new("pdftotext")
        .arg(pdf)
        .arg("-")
        .current_dir(cwd)
        .output()
        .ok()?;
    if !out.status.success() || out.stdout.is_empty() {
        return None;
    }
    // `pdftotext -v` prints "pdftotext version X.Y.Z" on stderr.
    let v = Command::new("pdftotext").arg("-v").output().ok()?;
    let banner = String::from_utf8_lossy(&v.stderr).into_owned();
    let version = banner
        .split_whitespace()
        .skip_while(|w| *w != "version")
        .nth(1)
        .unwrap_or("unknown")
        .to_owned();
    Some(Extracted {
        name: "pdftotext",
        version,
        text: String::from_utf8_lossy(&out.stdout).into_owned(),
    })
}

fn run_pypdf(pdf: &Path, cwd: &Path) -> Option<Extracted> {
    let out = Command::new("python3")
        .args(["-c", PYPDF_SCRIPT])
        .arg(pdf)
        .current_dir(cwd)
        .output()
        .ok()?;
    if !out.status.success() || out.stdout.is_empty() {
        return None;
    }
    Some(Extracted {
        name: "pypdf",
        version: version_of("python3", &["-c", PYPDF_VERSION_SCRIPT])
            .unwrap_or_else(|| "unknown".to_owned()),
        text: String::from_utf8_lossy(&out.stdout).into_owned(),
    })
}

type Tool = fn(&Path, &Path) -> Option<Extracted>;

/// Plain text of a PDF from the first of `tools` that works; an error when
/// none does, because nothing can then be converted and quotes cannot be
/// checked.
fn extract(pdf: &Path, cwd: &Path, tools: &[Tool]) -> Result<Extracted, String> {
    tools
        .iter()
        .find_map(|tool| tool(pdf, cwd))
        .ok_or_else(|| {
            format!(
                "{}: no PDF text extractor is available; install pdftotext (poppler-utils) or python3 with pypdf (xtask installs nothing)",
                pdf.display()
            )
        })
}

pub fn run(root: &Path) -> Result<(), String> {
    let dir = root.join(ITU_DIR);
    fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for spec in SPECS {
        let pdf = dir.join(format!("{}.pdf", spec.id));
        let have = pdf.is_file() && specs::sha256_file(&pdf).is_ok_and(|h| h == spec.sha256);
        if !have {
            let part = dir.join(format!("{}.pdf.part", spec.id));
            download(spec.url, &part)?;
            let got = specs::sha256_file(&part)?;
            if got != spec.sha256 {
                let _ = fs::remove_file(&part);
                return Err(format!(
                    "{}: downloaded sha256 is {got}, expected {}",
                    spec.url, spec.sha256
                ));
            }
            fs::rename(&part, &pdf).map_err(|e| format!("{}: {e}", pdf.display()))?;
        }
        let extracted = extract(&pdf, root, &[run_pdftotext, run_pypdf])?;
        let body = to_duvet_markdown(spec.title, &extracted.text);
        let md = dir.join(format!("{}.md", spec.id));
        // Hash the body as a file, as the repository takes no hash dependency.
        let part = dir.join(format!("{}.md.part", spec.id));
        fs::write(&part, &body).map_err(|e| format!("{}: {e}", part.display()))?;
        let sha256 = specs::sha256_file(&part)?;
        let _ = fs::remove_file(&part);
        match pin_status(spec.id, extracted.name, &extracted.version, &sha256) {
            PinStatus::Match => {}
            PinStatus::Differs { pinned } => eprintln!(
                "warning: {}: the output of {} {} hashes to {sha256}, not the pinned {pinned}; quotes in the source may not match this text",
                spec.id, extracted.name, extracted.version
            ),
            PinStatus::Unpinned => eprintln!(
                "warning: {}: {} {} is not pinned (output sha256 {sha256}); check that `cargo xtask duvet` still passes, then add the hash to PINS in xtask/src/fetch.rs",
                spec.id, extracted.name, extracted.version
            ),
        }
        fs::write(
            &md,
            with_header(&body, extracted.name, &extracted.version, &sha256),
        )
        .map_err(|e| format!("{}: {e}", md.display()))?;
        println!(
            "fetch-specs: wrote {} ({} {})",
            md.display(),
            extracted.name,
            extracted.version
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
CONTENTS
1 Scope ........................  1
3.3 Encoding of an integer value ........  7
1.0 ITU-T X.690 1994-07-01 7 11.1002/1000/3046
1 Scope
This Recommendation specifies things.
2 Normative references
3 Basic encoding rules
3.3 Encoding of an integer value
3.3.1 The encoding of an integer value shall be primitive.
3.3.2 If the contents octets consist of more than one octet, then the bits of the first octet and
bit 8 of the second octet:
a) shall not all be ones; and
Rec. ITU-T X.690 (02/2021) 7
ISO/IEC 8825-1:2021 (E)
4 to 1 of each octet in turn.
4 octets follow
4 Structure of CER
4.1 Length forms
8 Rec. ITU-T X.690 (02/2021)
Annex A
Example of encodings
A.1 ASN.1 description
A.1.1 Record
9 not a heading in an annex
";

    fn md() -> String {
        to_duvet_markdown("X", SAMPLE)
    }

    fn headings(md: &str) -> Vec<&str> {
        md.lines().filter_map(|l| l.strip_prefix("## ")).collect()
    }

    #[test]
    fn clause_numbers_become_headings() {
        assert_eq!(
            headings(&md()),
            [
                "1", "2", "3", "3.3", "3.3.1", "3.3.2", "4", "4.1", "Annex A", "A.1", "A.1.1"
            ]
        );
    }

    #[test]
    fn wrapped_lines_starting_with_a_number_stay_in_their_clause() {
        let md = md();
        assert!(md.contains("\n4 to 1 of each octet in turn.\n4 octets follow\n"));
    }

    #[test]
    fn clause_text_follows_its_heading() {
        let md = md();
        assert!(
            md.contains("\n## 3.3.1\n\nThe encoding of an integer value shall be primitive.\n")
        );
        assert!(md.contains("\n## 3.3\n\nEncoding of an integer value\n"));
    }

    #[test]
    fn contents_and_history_before_scope_are_dropped() {
        let md = md();
        assert!(!md.contains("CONTENTS"));
        assert!(!md.contains("1994-07-01"));
        assert!(!md.contains("....."));
    }

    #[test]
    fn page_headers_are_dropped() {
        let md = md();
        assert!(!md.contains("Rec. ITU-T"));
        assert!(!md.contains("ISO/IEC 8825"));
    }

    #[test]
    fn header_goes_below_the_title_and_leaves_the_body_alone() {
        let body = md();
        let with = with_header(&body, "pypdf", "6.19.0", "ab");
        let mut lines = with.lines();
        assert_eq!(lines.next(), Some("# X"));
        assert_eq!(
            lines.next(),
            Some("<!-- certfuzz fetch-specs: extractor=pypdf 6.19.0; sha256=ab -->")
        );
        let without_header: String = with
            .lines()
            .enumerate()
            .filter(|(i, _)| *i != 1)
            .map(|(_, l)| format!("{l}\n"))
            .collect();
        assert_eq!(without_header, body);
    }

    #[test]
    fn a_pinned_extractor_is_matched_by_name_version_and_hash() {
        let pin = &PINS[0];
        assert_eq!(
            pin_status(pin.spec, pin.extractor, pin.version, pin.sha256),
            PinStatus::Match
        );
        assert_eq!(
            pin_status(pin.spec, pin.extractor, pin.version, "00"),
            PinStatus::Differs { pinned: pin.sha256 }
        );
        assert_eq!(
            pin_status(pin.spec, "pdftotext", pin.version, pin.sha256),
            PinStatus::Unpinned
        );
        assert_eq!(
            pin_status(pin.spec, pin.extractor, "0.0.1", pin.sha256),
            PinStatus::Unpinned
        );
    }

    #[test]
    fn every_pin_is_a_sha256_for_a_known_spec() {
        for pin in PINS {
            assert!(SPECS.iter().any(|s| s.id == pin.spec), "{}", pin.spec);
            assert_eq!(pin.sha256.len(), 64, "{}", pin.spec);
            assert!(pin.sha256.bytes().all(|b| b.is_ascii_hexdigit()));
        }
    }

    fn fake(_: &Path, _: &Path) -> Option<Extracted> {
        Some(Extracted {
            name: "fake",
            version: "1".to_owned(),
            text: "t".to_owned(),
        })
    }

    fn broken(_: &Path, _: &Path) -> Option<Extracted> {
        None
    }

    #[test]
    fn extraction_fails_when_no_tool_works() {
        let pdf = Path::new("x.pdf");
        let e = extract(pdf, Path::new("."), &[]).err().expect("no tools");
        assert!(e.contains("no PDF text extractor"), "{e}");
        assert!(extract(pdf, Path::new("."), &[broken, broken]).is_err());
        let got = extract(pdf, Path::new("."), &[broken, fake]).unwrap();
        assert_eq!((got.name, got.version.as_str()), ("fake", "1"));
    }

    #[test]
    fn annex_ignores_decimal_numbers() {
        assert!(md().contains("\n9 not a heading in an annex\n"));
    }
}
