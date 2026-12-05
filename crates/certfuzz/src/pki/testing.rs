// SPDX-License-Identifier: Apache-2.0
//! Helpers shared by the tests of the profiles: what a reader and python
//! `cryptography` make of generated DER.

use std::io::Write;
use std::process::{Command, Stdio};

use super::oid;
use super::tbs_view::{extension_list, find_extension, value_root};
use crate::asn1::{Body, Class, Limits, parse};

/// The number of facts the reader reports on `der`.
pub(super) fn facts(der: &[u8]) -> usize {
    let parsed = parse(der, Limits::default()).expect("parses");
    parsed.nodes().iter().map(|n| n.facts.len()).sum()
}

const PYTHON: &str = "
import sys
from cryptography import x509
n = 0
for line in sys.stdin:
    try:
        c = x509.load_der_x509_certificate(bytes.fromhex(line.strip()))
        c.subject, c.issuer, c.serial_number, c.not_valid_before, c.not_valid_after
        for e in c.extensions:
            e.oid, e.value
    except Exception as e:
        print('FAIL', n, repr(e))
        sys.exit(1)
    n += 1
print('OK', n)
";

/// Whether python `cryptography` can read the conforming certificate
/// `der`: it cannot load the extensions of one whose subjectAltName or
/// issuerAltName has an x400Address or an ediPartyName
/// (`UnsupportedGeneralNameType`), which RFC 5280 4.2.1.6 allows. Only
/// those two extensions are looked at because they are the only ones the
/// generator fills from `general_names`: the other GeneralNames it draws
/// (the cRLIssuer of a distribution point, the authorityCertIssuer) are
/// directoryNames, and the rest are URIs. Python's load tests skip the
/// certificates it cannot read; `python_cannot_read_x400_or_edi_party_names`
/// pins the exclusion.
pub(super) fn python_reads(der: &[u8]) -> bool {
    let Some(tree) = parse(der, Limits::default()).ok().and_then(|p| p.to_node()) else {
        return true;
    };
    let Body::Constructed(certificate) = &tree.body else {
        return true;
    };
    let Some(extensions) = certificate.first().and_then(extension_list) else {
        return true;
    };
    ![oid::SUBJECT_ALT_NAME, oid::ISSUER_ALT_NAME]
        .iter()
        .filter_map(|arcs| find_extension(extensions, arcs))
        .filter_map(|(extension, _)| value_root(extension))
        .any(|names| match &names.body {
            Body::Constructed(names) => names
                .iter()
                .any(|n| n.tag.class == Class::ContextSpecific && matches!(n.tag.number, 3 | 5)),
            _ => false,
        })
}

/// What python `cryptography` makes of `ders`, one per line of its
/// input, or `None` if python or the library is not there.
pub(super) fn python_loads(ders: &[&[u8]]) -> Option<Result<usize, String>> {
    python_runs(PYTHON, &[], ders)
}

/// What the python `script` makes of `ders`, one per line of its input,
/// with `args` as `sys.argv[1..]`, or `None` if python or the library is not
/// there.
pub(super) fn python_runs(
    script: &str,
    args: &[&str],
    ders: &[&[u8]],
) -> Option<Result<usize, String>> {
    let probe = Command::new("python3")
        .args(["-I", "-c", "import cryptography.x509"])
        .output()
        .ok()?;
    if !probe.status.success() {
        return None;
    }
    let mut child = Command::new("python3")
        .args(["-I", "-c", script])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    let mut input = String::new();
    for der in ders {
        for byte in *der {
            input.push_str(&format!("{byte:02x}"));
        }
        input.push('\n');
    }
    // The script stops reading at its first failure, so the write may fail
    // with a broken pipe; the verdict is in what it printed.
    let mut stdin = child.stdin.take()?;
    let writer = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
    let out = child.wait_with_output().ok()?;
    drop(writer.join());
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    Some(match text.strip_prefix("OK ").map(|n| n.trim().parse()) {
        Some(Ok(count)) => Ok(count),
        _ => Err(format!("{text}{}", String::from_utf8_lossy(&out.stderr))),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failure_is_reported_when_python_stops_reading_early() {
        if python_runs("print('OK 0')", &[], &[]).is_none() {
            eprintln!("python3 cryptography is not available: skipped");
            return;
        }
        // More hex than a pipe buffers, so python exits at the first line
        // before the input is written.
        let garbage = [0_u8; 1024];
        let ders: Vec<&[u8]> = vec![&garbage; 256];
        assert!(matches!(python_loads(&ders), Some(Err(_))));
    }

    #[test]
    fn python_cannot_read_x400_or_edi_party_names() {
        use crate::asn1::{EncodeLimits, encode};
        use crate::engine::{Budget, TestCase};
        use crate::pki::alt_name::{EdiPartyName, GeneralName, OrAddress, SubjectAltName};
        use crate::pki::{KeyKind, KeyPool, Profile, Rfc5280, Violations};

        if python_runs("print('OK 0')", &[], &[]).is_none() {
            eprintln!("python3 cryptography is not available: skipped");
            return;
        }
        let pool = KeyPool::new(1);
        let profile = Rfc5280::new(KeyKind::Ed25519).with_violations(Violations::Never);
        let base = (0..=200)
            .map(|seed| {
                profile
                    .generate(&mut TestCase::random(seed, Budget::default()), &pool)
                    .expect("generates")
            })
            .find(|case| python_reads(&case.der) && has_san(&case.der))
            .expect("no case python reads with a subjectAltName in seeds 0 to 200");
        let names = [
            GeneralName::X400(OrAddress {
                country: "US".to_string(),
                administration_domain: " ".to_string(),
                organization: "org".to_string(),
            }),
            GeneralName::EdiParty(EdiPartyName {
                name_assigner: None,
                party_name: "p".to_string(),
            }),
            GeneralName::RegisteredId(vec![1, 3, 6, 1, 4, 1, 32473, 7]),
            GeneralName::dns("*.a.example"),
            GeneralName::dns("xn--bcher-kva.example"),
        ];
        for name in names {
            let mut tree = parse(&base.der, Limits::default())
                .expect("parses")
                .to_node()
                .expect("one root");
            let san = SubjectAltName {
                names: vec![name.clone()],
            };
            let Body::Constructed(certificate) = &mut tree.body else {
                panic!("a certificate");
            };
            let tbs = certificate.first_mut().expect("a TBSCertificate");
            let extensions = super::super::tbs_view::extensions_mut(tbs).expect("extensions");
            let at = extensions
                .iter()
                .position(|e| {
                    find_extension(std::slice::from_ref(e), oid::SUBJECT_ALT_NAME).is_some()
                })
                .expect("a subjectAltName");
            extensions[at] = san.to_extension(false).to_node().expect("encodes");
            let der = encode(&tree, &EncodeLimits::default()).expect("encodes");
            let unsupported = matches!(name, GeneralName::X400(_) | GeneralName::EdiParty(_));
            assert_eq!(python_reads(&der), !unsupported, "{name:?}");
            let result = python_loads(&[&der]).expect("python runs");
            if unsupported {
                let error = result.expect_err("python loads it");
                assert!(error.contains("UnsupportedGeneralNameType"), "{error}");
            } else {
                assert_eq!(result, Ok(1), "{name:?}");
            }
        }
    }

    fn has_san(der: &[u8]) -> bool {
        let tree = parse(der, Limits::default())
            .expect("parses")
            .to_node()
            .expect("one root");
        let Body::Constructed(certificate) = &tree.body else {
            return false;
        };
        certificate
            .first()
            .and_then(extension_list)
            .is_some_and(|e| find_extension(e, oid::SUBJECT_ALT_NAME).is_some())
    }
}
