// SPDX-License-Identifier: Apache-2.0
//! Adapter for the `x509-cert` crate, verifying with the RustCrypto
//! signature crates.
//!
//! It owns the declaration of what x509-cert and the verifiers can do, the
//! translation of a parsed certificate into a
//! [`FieldView`](certfuzz_adapter::FieldView) and of the stack's errors into
//! [`Reject`]s. It must not contain anything that decides whether a result is
//! right: that is the harness's job.
//!
//! The verify verdict is not x509-cert's: the crate has no signature
//! verification, so the verify dispatch is certfuzz's reference oracle with
//! the policy documented in `verify.rs`.
//!
//! Blind spot: the oracle is built on the crates certfuzz signs with
//! (`rsa`, `p256`, `p384`, `p521`, `ed25519-dalek`, `ml-dsa`, `dsa`). A bug
//! shared by a signer and its verifier is invisible here; the independent
//! verifiers are x509-parser (ring) and webpki (aws-lc).

mod reject;
mod verify;
mod view;

use certfuzz_adapter::{
    Adapter, CONTRACT_VERSION, Capabilities, Capability, Feature, Field, Handshake, Op, Reject,
    Request, Response, Verdict,
};
use x509_cert::Certificate;
use x509_cert::der::Decode;

/// The version of the x509-cert dependency, which the crate does not expose.
/// A test checks it against the exact version in `Cargo.toml`.
pub const X509_CERT_VERSION: &str = "0.3.1";

/// What the handshake says about the build. The parse side is x509-cert; the
/// verify side is certfuzz's own policy over RustCrypto, not the stack's.
const BUILD: &str = "parse: x509-cert; verify: certfuzz reference oracle over RustCrypto \
(RFC 4055/5758/8410 identifiers with BR 7.1.3.2 curve and hash pairs, TBS and outer \
algorithm compared, Ed25519 verify_strict, RSA e < 2^33); blind spot: the verifiers are \
the crates certfuzz signs with";

/// The adapter for x509-cert.
#[derive(Clone, Copy, Debug, Default)]
pub struct X509CertAdapter;

/// The capabilities of the adapter.
///
/// A declared field is `Some` on every accepted parse, so the typed
/// extensions (basicConstraints, keyUsage, extKeyUsage, subjectAltName) are
/// not declared: `Certificate::from_der` leaves extension values as opaque
/// octets, and decoding them can fail on a certificate it accepted, so
/// there is nothing exact to report for it. The diff layer derives the typed
/// forms from the `extensions` view.
///
/// `PolicyExtensions` is declared: x509-cert has a type for each of
/// certificatePolicies, policyMappings, policyConstraints and
/// inhibitAnyPolicy, and `Certificate::from_der` never looks at the
/// `critical` flag of an extension, so it does not refuse a certificate
/// that marks one critical.
fn capabilities() -> Capabilities {
    let mut caps = Capabilities::default();
    caps.ops.extend([Op::Parse, Op::Verify]);
    for (alg, sizes) in verify::algorithms() {
        caps.sig_algs.insert((Op::Verify, alg), sizes);
    }
    caps.fields.extend([
        Field::Serial,
        Field::Issuer,
        Field::Subject,
        Field::Validity,
        Field::Spki,
        Field::Extensions,
    ]);
    caps.features
        .extend([Feature::RejectsTrailingData, Feature::PolicyExtensions]);
    caps
}

/// Parses `der`; x509-cert rejects trailing data itself.
fn parse_certificate(der: &[u8]) -> Result<Certificate, Reject> {
    Certificate::from_der(der).map_err(|e| reject::from_der(&e))
}

fn parse(der: &[u8]) -> Verdict {
    match parse_certificate(der).and_then(|cert| view::field_view(der, &cert)) {
        Ok(fields) => Verdict::Accept(Response::Parsed(Box::new(fields))),
        Err(reject) => Verdict::Reject(reject),
    }
}

fn verify(cert: &[u8], issuer_spki: &[u8]) -> Verdict {
    match parse_certificate(cert).and_then(|parsed| verify::verify(cert, &parsed, issuer_spki)) {
        Ok(()) => Verdict::Accept(Response::Verified),
        Err(reject) => Verdict::Reject(reject),
    }
}

impl Adapter for X509CertAdapter {
    fn handshake(&self) -> Handshake {
        Handshake {
            contract_version: CONTRACT_VERSION,
            name: "x509-cert+certfuzz-verify".to_owned(),
            version: X509_CERT_VERSION.to_owned(),
            build: BUILD.to_owned(),
            capabilities: capabilities(),
        }
    }

    // Never answers `Unsupported` to a declared request: the adapter does not see the signer's
    // algorithm or key size, and a declared request a verifier cannot take is
    // an ordinary reject.
    fn run(&mut self, batch: &[Request<'_>], out: &mut Vec<Verdict>) {
        out.extend(batch.iter().map(|request| match *request {
            Request::Parse { der } => parse(der),
            Request::Verify { cert, issuer_spki } => verify(cert, issuer_spki),
            // Not declared, so the harness does not send it.
            Request::Path { .. } => Verdict::Unsupported(Capability {
                op: Op::Path,
                sig_alg: None,
                key_bits: None,
                feature: None,
            }),
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_constant_matches_the_pinned_dependency() {
        let manifest = include_str!("../Cargo.toml");
        let pin = format!("x509-cert = {{ version = \"={X509_CERT_VERSION}\"");
        assert!(manifest.contains(&pin), "{pin}");
    }

    #[test]
    fn declaration_is_valid_and_names_the_stack() {
        let h = X509CertAdapter.handshake();
        assert_eq!(h.contract_version, CONTRACT_VERSION);
        assert_eq!(h.name, "x509-cert+certfuzz-verify");
        assert!(h.build.contains("blind spot"), "{}", h.build);
        assert!(h.build.contains("verify_strict"), "{}", h.build);
        assert_eq!(h.capabilities.validate(), Ok(()));
    }
}
