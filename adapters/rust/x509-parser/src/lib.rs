// SPDX-License-Identifier: Apache-2.0
//! Adapter for the `x509-parser` crate, verifying with `ring`.
//!
//! It owns the declaration of what x509-parser can do, the translation of a
//! parsed certificate into a [`FieldView`](certfuzz_adapter::FieldView) and of
//! the stack's errors into [`Reject`]s. It must not contain anything that
//! decides whether a result is right: that is the harness's job.

mod reject;
mod view;

use certfuzz_adapter::{
    Adapter, CONTRACT_VERSION, Capabilities, Capability, Feature, Field, Handshake, KeySizes, Op,
    Reject, RejectClass, Request, Response, SigAlg, Verdict,
};
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer;
use x509_parser::x509::SubjectPublicKeyInfo;

/// The version of the x509-parser dependency, which the crate does not
/// expose. A test checks it against the exact version in `Cargo.toml`.
pub const X509_PARSER_VERSION: &str = "0.18.1";

/// The adapter for x509-parser.
#[derive(Clone, Copy, Debug, Default)]
pub struct X509ParserAdapter;

/// What x509-parser and ring support for [`Op::Verify`], from
/// `x509-parser-0.18.1/src/verify.rs` (the dispatch on the signature
/// algorithm OID) and `ring-0.17.14/src/rsa/verification.rs` (the key-size
/// bounds of each `rsa_params!`).
fn verify_algorithms() -> [(SigAlg, Option<KeySizes>); 10] {
    let rsa = |min_bits| {
        Some(KeySizes {
            min_bits,
            max_bits: 8192,
        })
    };
    [
        // RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY.
        (SigAlg::RsaPkcs1Sha1, rsa(1024)),
        // RSA_PKCS1_2048_8192_SHA{256,384,512}.
        (SigAlg::RsaPkcs1Sha256, rsa(2048)),
        (SigAlg::RsaPkcs1Sha384, rsa(2048)),
        (SigAlg::RsaPkcs1Sha512, rsa(2048)),
        // RSA_PSS_2048_8192_SHA{256,384,512}; PSS with SHA-1 is refused by
        // `get_rsa_pss_verification_algo`.
        (SigAlg::RsaPssSha256, rsa(2048)),
        (SigAlg::RsaPssSha384, rsa(2048)),
        (SigAlg::RsaPssSha512, rsa(2048)),
        // The matched ECDSA pairs only (P-256 and P-384 also take the other
        // hash, which SigAlg cannot express); no P-521. A curve has one key
        // size.
        (SigAlg::EcdsaP256Sha256, None),
        (SigAlg::EcdsaP384Sha384, None),
        (SigAlg::Ed25519, None),
    ]
}

/// The capabilities of the adapter.
///
/// A declared field is `Some` on every accepted parse, so the typed
/// extensions (basicConstraints, keyUsage, extKeyUsage, subjectAltName) are
/// not declared: x509-parser accepts a certificate whose known extension
/// fails to decode (`ParsedExtension::ParseError`), and there is nothing
/// exact to report for it. The diff layer derives the typed forms from the
/// `extensions` view.
///
/// `PolicyExtensions` is declared: x509-parser decodes certificatePolicies,
/// policyMappings, policyConstraints and inhibitAnyPolicy into typed
/// `ParsedExtension`s, and `X509Certificate::from_der` never refuses an
/// extension for being critical, so a certificate that marks one critical
/// is not refused.
fn capabilities() -> Capabilities {
    let mut caps = Capabilities::default();
    caps.ops.extend([Op::Parse, Op::Verify]);
    for (alg, sizes) in verify_algorithms() {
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

/// The adapter's reject of octets after `what`, which x509-parser hands
/// back rather than refusing, so the detail starts with `shim:`.
fn trailing(what: &str, rest: &[u8]) -> Reject {
    Reject {
        class: RejectClass::Encoding,
        detail: format!("shim: {} bytes of trailing data after {what}", rest.len()),
    }
}

/// Parses `der`. x509-parser hands the rest back to the caller, and a
/// certificate followed by anything is rejected here.
fn parse_certificate(der: &[u8]) -> Result<X509Certificate<'_>, Reject> {
    match X509Certificate::from_der(der) {
        Err(e) => Err(reject::from_nom(&e)),
        Ok((rest, _)) if !rest.is_empty() => Err(trailing("the certificate", rest)),
        Ok((_, cert)) => Ok(cert),
    }
}

fn parse(der: &[u8]) -> Verdict {
    match parse_certificate(der).and_then(|cert| view::field_view(der, &cert)) {
        Ok(fields) => Verdict::Accept(Response::Parsed(Box::new(fields))),
        Err(reject) => Verdict::Reject(reject),
    }
}

fn verify(cert: &[u8], issuer_spki: &[u8]) -> Verdict {
    let cert = match parse_certificate(cert) {
        Ok(cert) => cert,
        Err(reject) => return Verdict::Reject(reject),
    };
    let spki = match SubjectPublicKeyInfo::from_der(issuer_spki) {
        Ok((rest, _)) if !rest.is_empty() => {
            return Verdict::Reject(trailing("the issuer SPKI", rest));
        }
        Ok((_, spki)) => spki,
        Err(e) => return Verdict::Reject(reject::from_nom(&e)),
    };
    match cert.verify_signature(Some(&spki)) {
        Ok(()) => Verdict::Accept(Response::Verified),
        Err(e) => Verdict::Reject(reject::from_error(&e)),
    }
}

impl Adapter for X509ParserAdapter {
    fn handshake(&self) -> Handshake {
        Handshake {
            contract_version: CONTRACT_VERSION,
            name: "x509-parser".to_owned(),
            version: X509_PARSER_VERSION.to_owned(),
            build: "ring".to_owned(),
            capabilities: capabilities(),
        }
    }

    // Never answers `Unsupported` to a declared request: the adapter does not see the signer's
    // algorithm or key size, and a declared request that ring cannot verify
    // is an ordinary reject.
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
        let pin = format!("x509-parser = {{ version = \"={X509_PARSER_VERSION}\"");
        assert!(manifest.contains(&pin), "{pin}");
    }

    #[test]
    fn declaration_is_valid_and_names_the_stack() {
        let h = X509ParserAdapter.handshake();
        assert_eq!(h.contract_version, CONTRACT_VERSION);
        assert_eq!((h.name.as_str(), h.build.as_str()), ("x509-parser", "ring"));
        assert_eq!(h.capabilities.validate(), Ok(()));
    }
}
