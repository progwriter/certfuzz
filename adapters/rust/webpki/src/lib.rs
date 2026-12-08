// SPDX-License-Identifier: Apache-2.0
//! Adapter for the `rustls-webpki` crate, built with its `aws-lc-rs` provider.
//!
//! It owns the declaration of what webpki can do, the translation of a parsed
//! certificate into a [`FieldView`](certfuzz_adapter::FieldView) and of the
//! crate's errors into [`Reject`]s, and the mapping of a path request to
//! `EndEntityCert::verify_for_usage` (module `path`). It must not contain
//! anything that decides whether a result is right: that is the harness's
//! job. webpki verifies signatures only against a trust anchor or a TLS
//! signature scheme, so the adapter declares no [`Op::Verify`]; it declares
//! [`Op::Path`].

mod path;
mod reject;
mod tlv;
mod view;

pub use path::{
    BUILD_BUDGET_DETAIL, DEPTH_CAP_DETAIL, NAME_CONSTRAINT_BUDGET_DETAIL, SIGNATURE_BUDGET_DETAIL,
};

use certfuzz_adapter::{
    Adapter, CONTRACT_VERSION, Capabilities, Capability, Feature, Field, Handshake, KeySizes, Op,
    Request, Response, Verdict,
};
use rustls_pki_types::CertificateDer;
use webpki::EndEntityCert;

/// The version of the rustls-webpki dependency, which the crate does not
/// expose. A test checks it against the exact version in `Cargo.toml`.
pub const WEBPKI_VERSION: &str = "0.103.17";

/// The adapter for rustls-webpki.
#[derive(Clone, Copy, Debug, Default)]
pub struct WebpkiAdapter;

/// The capabilities of the adapter.
///
/// Only what webpki reports completely and exactly is declared. Validity and
/// the extension list are private to the crate. The subject alternative names
/// come only through `valid_dns_names` and `valid_uri_names`, which drop what
/// they cannot validate, and the other typed extensions are private too.
///
/// For a path, the features are those webpki 0.103.17 honours in its source:
/// DNS and IP peer names (`verify_is_valid_for_subject_name`), the standard
/// purposes (`KeyUsage::server_auth`/`client_auth`, and no restriction for
/// Any), dNSName and iPAddress name constraints, trust anchors tried before
/// intermediates at every step (so an anchor offered as an intermediate ends
/// the path, and an anchor is a subject, a key and the anchor certificate's
/// nameConstraints, which webpki enforces, whoever issued it), backtracking
/// over every candidate issuer, and the chain it built. Backtracking holds
/// only within webpki's budgets (100 signature checks, 200 000 build calls,
/// 250 000 name-constraint comparisons per request): running out is fatal,
/// so at the budget the order of the pool can decide the verdict; such a
/// reject has a detail of its own ([`SIGNATURE_BUDGET_DETAIL`] and the
/// others) and is webpki's behaviour, not a missing backtracking. Not
/// declared: email peer names and purposes as OIDs (no API for a run-time
/// OID), a depth limit (webpki's own is six intermediates), policies,
/// `PolicyExtensions` (webpki's `remember_cert_extension` ignores the
/// certificate policies and refuses any critical extension it does not read,
/// and it reads only the SCT list, keyUsage, subjectAltName,
/// basicConstraints, nameConstraints, cRLDistributionPoints and
/// extKeyUsage, so a critical policy extension is refused), keyUsage
/// (webpki ignores it), the anchor checks (an anchor is not a certificate
/// to webpki), and name constraints on email, directory and URI names,
/// which webpki fails closed on or does not read.
fn capabilities() -> Capabilities {
    let mut caps = Capabilities::default();
    caps.ops.extend([Op::Parse, Op::Path]);
    caps.fields
        .extend([Field::Serial, Field::Issuer, Field::Subject, Field::Spki]);
    caps.features.extend([
        Feature::RejectsTrailingData,
        Feature::PeerNameDns,
        Feature::PeerNameIp,
        Feature::PurposeCheck,
        Feature::NameConstraintsDns,
        Feature::NameConstraintsIp,
        Feature::AnchorOfferedAsIntermediate,
        Feature::CaCertAsAnchor,
        Feature::BacktrackingPathBuilder,
        Feature::ReportsChain,
    ]);
    for (alg, sizes) in path::ALGORITHMS {
        let sizes = sizes.map(|(min_bits, max_bits)| KeySizes { min_bits, max_bits });
        caps.sig_algs.insert((Op::Path, alg), sizes);
    }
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

impl Adapter for WebpkiAdapter {
    fn handshake(&self) -> Handshake {
        Handshake {
            contract_version: CONTRACT_VERSION,
            name: "rustls-webpki".to_owned(),
            version: WEBPKI_VERSION.to_owned(),
            build: "aws-lc-rs".to_owned(),
            capabilities: capabilities(),
        }
    }

    // `Unsupported` only for Verify, which is not declared, and for the path
    // context items that are not; the harness sends neither.
    fn run(&mut self, batch: &[Request<'_>], out: &mut Vec<Verdict>) {
        out.extend(batch.iter().map(|request| match *request {
            Request::Parse { der } => parse(der),
            Request::Verify { .. } => Verdict::Unsupported(Capability {
                op: Op::Verify,
                sig_alg: None,
                key_bits: None,
                feature: None,
            }),
            Request::Path {
                certs,
                leaf,
                intermediates,
                anchors,
                context,
            } => path::path(certs, leaf, intermediates, anchors, context),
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
        let h = WebpkiAdapter.handshake();
        assert_eq!(h.contract_version, CONTRACT_VERSION);
        assert_eq!(
            (h.name.as_str(), h.build.as_str()),
            ("rustls-webpki", "aws-lc-rs")
        );
        assert_eq!(h.capabilities.validate(), Ok(()));
    }
}
