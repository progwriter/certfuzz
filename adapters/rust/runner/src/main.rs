// SPDX-License-Identifier: Apache-2.0
//! `certfuzz-rust`: the binary that hosts the Rust stack adapters.
//!
//! It owns the list of registered targets and nothing else. Wiring them into
//! `certfuzz::cli::run` waits for that function to exist; the adapters are
//! added to [`targets`] as they land.

use certfuzz_adapter_x509_parser::X509ParserTarget;
use certfuzz_target::{Handshake, Target};

/// The adapters built into this binary.
fn targets() -> Vec<Box<dyn Target>> {
    vec![Box::new(X509ParserTarget)]
}

/// One line per handshake: name, version, contract version and build.
fn describe(handshakes: &[Handshake]) -> String {
    handshakes
        .iter()
        .map(|h| {
            format!(
                "{} {} (contract {}) {}\n",
                h.name, h.version, h.contract_version, h.build
            )
        })
        .collect()
}

fn main() {
    let handshakes: Vec<Handshake> = targets().iter().map(|t| t.handshake()).collect();
    print!("{}", describe(&handshakes));
}

#[cfg(test)]
mod tests {
    use super::*;
    use certfuzz_target::{CONTRACT_VERSION, Capabilities};

    fn handshake(name: &str) -> Handshake {
        Handshake {
            contract_version: CONTRACT_VERSION,
            name: name.into(),
            version: "1.2.3".into(),
            build: "ring".into(),
            capabilities: Capabilities::default(),
        }
    }

    #[test]
    fn describes_each_handshake_on_its_own_line() {
        let text = describe(&[handshake("a"), handshake("b")]);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("a 1.2.3 (contract "), "{text}");
        assert!(lines[1].ends_with(" ring"), "{text}");
    }

    #[test]
    fn registers_x509_parser_with_a_valid_declaration() {
        let handshakes: Vec<Handshake> = targets().iter().map(|t| t.handshake()).collect();
        assert_eq!(handshakes.len(), 1);
        assert_eq!(handshakes[0].name, "x509-parser");
        assert_eq!(handshakes[0].capabilities.validate(), Ok(()));
    }

    #[test]
    fn describes_no_targets_as_empty() {
        assert_eq!(describe(&[]), "");
    }
}
