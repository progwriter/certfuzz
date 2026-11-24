// SPDX-License-Identifier: Apache-2.0
//! The path operation: a [`Request::Path`](certfuzz_adapter::Request::Path)
//! run through `EndEntityCert::verify_for_usage`, then
//! `verify_is_valid_for_subject_name` when the context names a peer, as
//! rustls does for a server certificate.
//!
//! This module owns the mapping of a request to webpki's inputs, of the path
//! webpki chose back to indices of the pool, and of webpki's path errors to
//! [`Reject`]s. It must not decide whether a path is valid: every check is
//! webpki's, and the only validator written here is the one for a request
//! that asks for no extended key usage restriction.

use std::time::Duration;

use certfuzz_adapter::{
    Capability, Feature, Op, PathContext, PeerName, Purpose, Reject, RejectClass, Response, SigAlg,
    Verdict,
};
use rustls_pki_types::{
    CertificateDer, DnsName, IpAddr, Ipv4Addr, Ipv6Addr, ServerName, TrustAnchor, UnixTime,
};
use webpki::{
    EndEntityCert, Error, ExtendedKeyUsageValidator, KeyPurposeIdIter, KeyUsage,
    anchor_from_trusted_cert,
};

use crate::reject;

/// The signature algorithms the path operation declares, each with the
/// algorithm of webpki's `ALL_VERIFICATION_ALGS` that verifies it, which a
/// test finds in that table, and the key sizes in bits that algorithm takes
/// (`None` where the algorithm fixes the size).
///
/// webpki also verifies ECDSA with another hash than the curve's own, which
/// the harness gates as the curve's pair plus the pair of the hash, so those
/// algorithms are covered by the nine pairs here. RSA keys below 2048 bits,
/// RSA with SHA-1 and DSA are not in the table.
pub(crate) const ALGORITHMS: [(SigAlg, Option<(u32, u32)>); 13] = [
    (SigAlg::RsaPkcs1Sha256, Some((2048, 8192))),
    (SigAlg::RsaPkcs1Sha384, Some((2048, 8192))),
    (SigAlg::RsaPkcs1Sha512, Some((2048, 8192))),
    (SigAlg::RsaPssSha256, Some((2048, 8192))),
    (SigAlg::RsaPssSha384, Some((2048, 8192))),
    (SigAlg::RsaPssSha512, Some((2048, 8192))),
    (SigAlg::EcdsaP256Sha256, None),
    (SigAlg::EcdsaP384Sha384, None),
    (SigAlg::EcdsaP521Sha512, None),
    (SigAlg::Ed25519, None),
    (SigAlg::MlDsa44, None),
    (SigAlg::MlDsa65, None),
    (SigAlg::MlDsa87, None),
];

/// The extended key usage check of a request.
enum Eku {
    /// webpki's own check of a standard purpose: the purpose must be in the
    /// extension if the certificate has one.
    Standard(KeyUsage),
    /// No restriction: a request for [`Purpose::Any`] or with no purpose.
    /// Every key purpose is still decoded, so a malformed extension is
    /// rejected as webpki's own validator would on reaching it (the
    /// iterator skips what is left undecoded when dropped), and webpki
    /// rejects an empty extension before it asks.
    Unrestricted,
}

impl ExtendedKeyUsageValidator for Eku {
    fn validate(&self, iter: KeyPurposeIdIter<'_, '_>) -> Result<(), Error> {
        match self {
            Eku::Standard(usage) => usage.validate(iter),
            Eku::Unrestricted => {
                for id in iter {
                    id?;
                }
                Ok(())
            }
        }
    }
}

fn unsupported(feature: Feature) -> Verdict {
    Verdict::Unsupported(Capability {
        op: Op::Path,
        sig_alg: None,
        key_bits: None,
        feature: Some(feature),
    })
}

fn shim(class: RejectClass, detail: &str) -> Verdict {
    Verdict::Reject(Reject {
        class,
        detail: format!("shim: {detail}"),
    })
}

/// The detail of a path rejected at webpki's fixed limit of intermediates,
/// a known limit of the library and not a rule of RFC 5280, so that the
/// differential can tell it apart.
pub const DEPTH_CAP_DETAIL: &str = "MaximumPathDepthExceeded (webpki cap: 6 intermediates)";

/// The detail of a path rejected when webpki ran out of its budget of 100
/// signature checks for one request. The budget is fatal: webpki stops
/// the search, so which candidates it tried first (the order of the pool)
/// can decide the verdict, and this is webpki's behaviour, not a path rule.
pub const SIGNATURE_BUDGET_DETAIL: &str =
    "MaximumSignatureChecksExceeded (webpki budget: 100 signature checks)";

/// The detail of a path rejected when webpki ran out of its budget of
/// 200 000 path-building calls (fatal, like [`SIGNATURE_BUDGET_DETAIL`]).
pub const BUILD_BUDGET_DETAIL: &str =
    "MaximumPathBuildCallsExceeded (webpki budget: 200000 path-building calls)";

/// The detail of a path rejected when webpki ran out of its budget of
/// 250 000 name-constraint comparisons (fatal, like
/// [`SIGNATURE_BUDGET_DETAIL`]).
pub const NAME_CONSTRAINT_BUDGET_DETAIL: &str = "MaximumNameConstraintComparisonsExceeded \
     (webpki budget: 250000 name-constraint comparisons)";

/// The class of a path error, for grouping only; the detail is webpki's
/// error. Errors of decoding go through [`reject::from_error`] without the
/// input, since webpki does not say which certificate it was decoding.
///
/// webpki reports the most specific error of all the branches it tried, and
/// ranks `MaximumPathDepthExceeded` below every rule of path validation
/// (error.rs:338), so a path that only the cap stops can be reported with
/// the error of a shallower branch instead; the detail names the cap only
/// when webpki does.
fn from_path_error(error: &Error) -> Reject {
    // The budgets are fatal (error.rs:363-369), so webpki returns them as
    // they are and the detail is reliable, unlike the depth cap's.
    let limit = match error {
        Error::MaximumPathDepthExceeded => Some(DEPTH_CAP_DETAIL),
        Error::MaximumSignatureChecksExceeded => Some(SIGNATURE_BUDGET_DETAIL),
        Error::MaximumPathBuildCallsExceeded => Some(BUILD_BUDGET_DETAIL),
        Error::MaximumNameConstraintComparisonsExceeded => Some(NAME_CONSTRAINT_BUDGET_DETAIL),
        _ => None,
    };
    if let Some(detail) = limit {
        return Reject {
            class: RejectClass::Path,
            detail: detail.to_owned(),
        };
    }
    let class = match error {
        Error::UnknownIssuer
        | Error::CaUsedAsEndEntity
        | Error::EndEntityUsedAsCa
        | Error::PathLenConstraintViolated
        | Error::NameConstraintViolation
        | Error::MalformedNameConstraint
        | Error::InvalidNetworkMaskConstraint => RejectClass::Path,
        Error::InvalidSignatureForPublicKey => RejectClass::Signature,
        Error::UnsupportedSignatureAlgorithmContext(_)
        | Error::UnsupportedSignatureAlgorithmForPublicKeyContext(_) => RejectClass::Algorithm,
        Error::CertExpired { .. } | Error::CertNotValidYet { .. } | Error::InvalidCertValidity => {
            RejectClass::Time
        }
        Error::RequiredEkuNotFoundContext(_) | Error::EmptyEkuExtension => RejectClass::Usage,
        Error::CertNotValidForName(_)
        | Error::UnsupportedNameType
        | Error::MalformedDnsIdentifier => RejectClass::Name,
        Error::CertDistrusted => RejectClass::Policy,
        _ => return reject::from_error(error, &[]),
    };
    Reject {
        class,
        detail: format!("{error:?}"),
    }
}

fn server_name(name: &PeerName) -> Result<ServerName<'_>, Verdict> {
    match name {
        PeerName::Dns(name) => DnsName::try_from(name.as_slice())
            .map(ServerName::DnsName)
            .map_err(|e| {
                Verdict::Reject(Reject {
                    class: RejectClass::Name,
                    detail: format!("{e:?} (rustls-pki-types)"),
                })
            }),
        PeerName::Ip(octets) => {
            if let Ok(v4) = <[u8; 4]>::try_from(octets.as_slice()) {
                Ok(ServerName::IpAddress(IpAddr::V4(Ipv4Addr::from(v4))))
            } else if let Ok(v6) = <[u8; 16]>::try_from(octets.as_slice()) {
                // pki-types builds an IPv6 address only from groups, which
                // it stores big-endian, so this gives back the octets.
                let mut groups = [0u16; 8];
                for (group, pair) in groups.iter_mut().zip(v6.as_chunks::<2>().0) {
                    *group = u16::from_be_bytes(*pair);
                }
                Ok(ServerName::IpAddress(IpAddr::V6(Ipv6Addr::from(groups))))
            } else {
                Err(shim(
                    RejectClass::Name,
                    "an IP peer name of neither 4 nor 16 octets",
                ))
            }
        }
        PeerName::Email(_) => Err(unsupported(Feature::PeerNameEmail)),
    }
}

/// The certificate at pool index `at`.
fn cert<'a>(certs: &[&'a [u8]], at: u32) -> Result<&'a [u8], Verdict> {
    usize::try_from(at)
        .ok()
        .and_then(|at| certs.get(at))
        .copied()
        .ok_or_else(|| {
            shim(
                RejectClass::Other,
                &format!("index {at} is outside the pool"),
            )
        })
}

/// The pool index of the certificate whose bytes `der` is, found by
/// address: webpki hands back slices of the input it was given, and no two
/// certificates of the pool are equal, so the address names one index.
fn index_of(certs: &[&[u8]], offered: &[u32], der: &[u8]) -> Option<u32> {
    offered.iter().copied().find(|&at| {
        usize::try_from(at)
            .ok()
            .and_then(|at| certs.get(at))
            .is_some_and(|c| std::ptr::eq(c.as_ptr(), der.as_ptr()) && c.len() == der.len())
    })
}

/// Answers a path request.
///
/// An anchor that webpki cannot read as a trust anchor is left out of the
/// set, as rustls's `RootCertStore::add_parsable_certificates` leaves out
/// what it cannot parse; a path that needs it then has no anchor. An
/// intermediate webpki cannot decode is left out too (spec 5.7).
pub(crate) fn path(
    certs: &[&[u8]],
    leaf: u32,
    intermediates: &[u32],
    anchors: &[u32],
    context: &PathContext,
) -> Verdict {
    match run(certs, leaf, intermediates, anchors, context) {
        Ok(chain) => Verdict::Accept(Response::Path { chain: Some(chain) }),
        Err(verdict) => verdict,
    }
}

fn run(
    certs: &[&[u8]],
    leaf: u32,
    intermediates: &[u32],
    anchors: &[u32],
    context: &PathContext,
) -> Result<Vec<u32>, Verdict> {
    if context.max_depth.is_some() {
        return Err(unsupported(Feature::MaxDepth));
    }
    if context.policy.is_some() {
        return Err(unsupported(Feature::PolicyCheck));
    }
    let eku = match &context.purpose {
        Some(Purpose::ServerAuth) => Eku::Standard(KeyUsage::server_auth()),
        Some(Purpose::ClientAuth) => Eku::Standard(KeyUsage::client_auth()),
        Some(Purpose::Any) | None => Eku::Unrestricted,
        Some(Purpose::Oid(_)) => return Err(unsupported(Feature::PurposeOid)),
    };
    let peer = context.peer_name.as_ref().map(server_name).transpose()?;
    let Ok(seconds) = u64::try_from(context.time) else {
        return Err(shim(
            RejectClass::Time,
            "webpki's UnixTime cannot hold a time before the epoch",
        ));
    };
    let time = UnixTime::since_unix_epoch(Duration::from_secs(seconds));

    let leaf_bytes = cert(certs, leaf)?;
    let leaf_der = CertificateDer::from(leaf_bytes);
    let end_entity = EndEntityCert::try_from(&leaf_der)
        .map_err(|e| Verdict::Reject(reject::from_error(&e, leaf_bytes)))?;
    // webpki skips an intermediate it cannot decode but ranks the decoding
    // error above `UnknownIssuer`, so the reject would not be the one
    // without it (spec 5.7). `EndEntityCert::try_from` is the decoder
    // webpki uses for an intermediate (`Cert::from_der`).
    let offered = intermediates
        .iter()
        .map(|&at| cert(certs, at).map(CertificateDer::from))
        .filter(|der| {
            der.as_ref()
                .map_or(true, |der| EndEntityCert::try_from(der).is_ok())
        })
        .collect::<Result<Vec<_>, _>>()?;
    let anchor_ders = anchors
        .iter()
        .map(|&at| Ok((at, CertificateDer::from(cert(certs, at)?))))
        .collect::<Result<Vec<_>, Verdict>>()?;
    let (trusted, trusted_at): (Vec<TrustAnchor<'_>>, Vec<u32>) = anchor_ders
        .iter()
        .filter_map(|(at, der)| Some((anchor_from_trusted_cert(der).ok()?, *at)))
        .unzip();

    let verified = end_entity
        .verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            &trusted,
            &offered,
            time,
            &eku,
            None,
            None,
        )
        .map_err(|e| Verdict::Reject(from_path_error(&e)))?;
    if let Some(peer) = &peer {
        end_entity
            .verify_is_valid_for_subject_name(peer)
            .map_err(|e| Verdict::Reject(from_path_error(&e)))?;
    }

    let mut chain = vec![leaf];
    for issuer in verified.intermediate_certificates() {
        let der = issuer.der();
        let at = index_of(certs, intermediates, der.as_ref()).ok_or_else(|| {
            shim(
                RejectClass::Other,
                "webpki chose an intermediate that is not one of the request",
            )
        })?;
        chain.push(at);
    }
    let anchor = verified.anchor();
    let at = trusted
        .iter()
        .position(|t| std::ptr::eq(t, anchor))
        .and_then(|i| trusted_at.get(i).copied())
        .ok_or_else(|| {
            shim(
                RejectClass::Other,
                "webpki chose an anchor that is not one of the request",
            )
        })?;
    chain.push(at);
    Ok(chain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls_pki_types::SignatureVerificationAlgorithm;

    /// The algorithm of webpki's aws-lc-rs provider that verifies `alg`.
    fn webpki_algorithm(alg: SigAlg) -> Option<&'static dyn SignatureVerificationAlgorithm> {
        use webpki::aws_lc_rs as a;
        Some(match alg {
            SigAlg::RsaPkcs1Sha256 => a::RSA_PKCS1_2048_8192_SHA256,
            SigAlg::RsaPkcs1Sha384 => a::RSA_PKCS1_2048_8192_SHA384,
            SigAlg::RsaPkcs1Sha512 => a::RSA_PKCS1_2048_8192_SHA512,
            SigAlg::RsaPssSha256 => a::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
            SigAlg::RsaPssSha384 => a::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
            SigAlg::RsaPssSha512 => a::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
            SigAlg::EcdsaP256Sha256 => a::ECDSA_P256_SHA256,
            SigAlg::EcdsaP384Sha384 => a::ECDSA_P384_SHA384,
            SigAlg::EcdsaP521Sha512 => a::ECDSA_P521_SHA512,
            SigAlg::Ed25519 => a::ED25519,
            SigAlg::MlDsa44 => a::ML_DSA_44,
            SigAlg::MlDsa65 => a::ML_DSA_65,
            SigAlg::MlDsa87 => a::ML_DSA_87,
            SigAlg::RsaPkcs1Sha1 | SigAlg::RsaPssSha1 | SigAlg::DsaSha256 => return None,
        })
    }

    #[test]
    fn every_declared_algorithm_is_in_webpkis_table() {
        for (alg, _) in ALGORITHMS {
            let ours = webpki_algorithm(alg).expect("declared, so mapped");
            let found = webpki::ALL_VERIFICATION_ALGS.iter().any(|theirs| {
                theirs.public_key_alg_id() == ours.public_key_alg_id()
                    && theirs.signature_alg_id() == ours.signature_alg_id()
            });
            assert!(found, "{alg:?}");
        }
    }

    #[test]
    fn the_undeclared_algorithms_have_no_webpki_algorithm() {
        let declared: Vec<SigAlg> = ALGORITHMS.iter().map(|(alg, _)| *alg).collect();
        for alg in SigAlg::ALL {
            assert_eq!(
                webpki_algorithm(alg).is_some(),
                declared.contains(&alg),
                "{alg:?}"
            );
        }
    }

    #[test]
    fn a_negative_time_is_a_shim_reject() {
        let context = PathContext {
            time: -1,
            ..PathContext::default()
        };
        let Verdict::Reject(reject) = path(&[b"\x30\x00"], 0, &[], &[], &context) else {
            panic!("not a reject");
        };
        assert_eq!(reject.class, RejectClass::Time);
        assert!(reject.detail.starts_with("shim:"), "{}", reject.detail);
    }

    #[test]
    fn an_ipv6_peer_name_keeps_its_octets() {
        let octets: Vec<u8> = (1..=16).collect();
        let Ok(ServerName::IpAddress(IpAddr::V6(v6))) = server_name(&PeerName::Ip(octets.clone()))
        else {
            panic!("not an IPv6 address");
        };
        assert_eq!(v6.as_ref(), octets.as_slice());
    }

    #[test]
    fn undeclared_context_items_are_unsupported() {
        let base = PathContext::default();
        for (context, feature) in [
            (
                PathContext {
                    max_depth: Some(1),
                    ..base.clone()
                },
                Feature::MaxDepth,
            ),
            (
                PathContext {
                    policy: Some(certfuzz_adapter::PolicyInput::default()),
                    ..base.clone()
                },
                Feature::PolicyCheck,
            ),
            (
                PathContext {
                    purpose: Some(Purpose::Oid(vec![0x2a])),
                    ..base.clone()
                },
                Feature::PurposeOid,
            ),
            (
                PathContext {
                    peer_name: Some(PeerName::Email(b"a@b".to_vec())),
                    ..base.clone()
                },
                Feature::PeerNameEmail,
            ),
        ] {
            assert_eq!(
                path(&[b"\x30\x00"], 0, &[], &[], &context),
                unsupported(feature),
                "{feature:?}"
            );
        }
    }
}
