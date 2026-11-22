// SPDX-License-Identifier: Apache-2.0
//! Adapter for the `rustls-webpki` crate, built with its `aws-lc-rs` provider.
//!
//! It owns the declaration of what webpki can do, the translation of a parsed
//! certificate into a [`FieldView`](certfuzz_target::FieldView) and of the
//! crate's errors into [`Reject`]s. It must not contain anything that decides
//! whether a result is right: that is the harness's job. webpki verifies
//! signatures only against a trust anchor or a TLS signature scheme, so the
//! adapter declares no [`Op::Verify`].

mod reject;
mod tlv;
mod view;

use certfuzz_target::{
    CONTRACT_VERSION, Capabilities, Capability, Feature, Field, Handshake, Op, Request, Response,
    Target, Verdict,
};
use rustls_pki_types::CertificateDer;
use webpki::EndEntityCert;

/// The version of the rustls-webpki dependency, which the crate does not
/// expose. A test checks it against the exact version in `Cargo.toml`.
pub const WEBPKI_VERSION: &str = "0.103.17";

/// The adapter for rustls-webpki.
#[derive(Clone, Copy, Debug, Default)]
pub struct WebpkiTarget;

/// The capabilities of the adapter.
///
/// Only what webpki reports completely and exactly is declared. Validity and
/// the extension list are private to the crate. The subject alternative names
/// come only through `valid_dns_names` and `valid_uri_names`, which drop what
/// they cannot validate, and the other typed extensions are private too.
fn capabilities() -> Capabilities {
    let mut caps = Capabilities::default();
    caps.ops.insert(Op::Parse);
    caps.fields
        .extend([Field::Serial, Field::Issuer, Field::Subject, Field::Spki]);
    caps.features.insert(Feature::RejectsTrailingData);
    caps
}

fn parse(der: &[u8]) -> Verdict {
    let certificate = CertificateDer::from(der);
    let result = EndEntityCert::try_from(&certificate)
        .map_err(|e| reject::from_error(&e, der))
        .and_then(|cert| view::field_view(der, &cert));
    match result {
        Ok(fields) => Verdict::Accept(Response::Parsed(Box::new(fields))),
        Err(reject) => Verdict::Reject(reject),
    }
}

impl Target for WebpkiTarget {
    fn handshake(&self) -> Handshake {
        Handshake {
            contract_version: CONTRACT_VERSION,
            name: "rustls-webpki".to_owned(),
            version: WEBPKI_VERSION.to_owned(),
            build: "aws-lc-rs".to_owned(),
            capabilities: capabilities(),
        }
    }

    // `Unsupported` only for Verify and Path, which are not declared; the
    // harness does not send them.
    fn run(&mut self, batch: &[Request<'_>], out: &mut Vec<Verdict>) {
        out.extend(batch.iter().map(|request| match *request {
            Request::Parse { der } => parse(der),
            Request::Verify { .. } => Verdict::Unsupported(Capability {
                op: Op::Verify,
                sig_alg: None,
                key_bits: None,
                feature: None,
            }),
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
        let pin = format!("rustls-webpki = {{ version = \"={WEBPKI_VERSION}\"");
        assert!(manifest.contains(&pin), "{pin}");
    }

    #[test]
    fn declaration_is_valid_and_names_the_stack() {
        let h = WebpkiTarget.handshake();
        assert_eq!(h.contract_version, CONTRACT_VERSION);
        assert_eq!(
            (h.name.as_str(), h.build.as_str()),
            ("rustls-webpki", "aws-lc-rs")
        );
        assert_eq!(h.capabilities.validate(), Ok(()));
    }
}
