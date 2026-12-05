// SPDX-License-Identifier: Apache-2.0
//! Helpers shared by the tests of the profiles: what a reader and python
//! `cryptography` make of generated DER.

use std::io::Write;
use std::process::{Command, Stdio};

use crate::asn1::{Limits, parse};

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
}
