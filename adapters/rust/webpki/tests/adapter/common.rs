// SPDX-License-Identifier: Apache-2.0
//! Helpers shared by the integration tests.

use certfuzz::asn1::{Body, Class, EncodeLimits, Limits, Node, encode, parse as read};
use certfuzz::engine::{Budget, Choice, TestCase};
use certfuzz::pki::{
    Case, Curve, KeyKind, KeyPool, KeySigner, Level, Profile, Rfc5280, Signer, Violations,
};
use certfuzz_adapter::{Adapter, Capabilities, Request, Verdict};
use certfuzz_adapter_webpki::WebpkiAdapter;

pub const POOL_SEED: u64 = 1;

pub fn run(request: Request<'_>) -> Verdict {
    let mut out = Vec::new();
    WebpkiAdapter.run(&[request], &mut out);
    assert_eq!(out.len(), 1);
    out.remove(0)
}

pub fn parse(der: &[u8]) -> Verdict {
    run(Request::Parse { der })
}

pub fn caps() -> Capabilities {
    WebpkiAdapter.handshake().capabilities
}

pub fn spki_of(signer: &KeySigner) -> Vec<u8> {
    encode(&signer.subject_public_key_info(), &EncodeLimits::default()).expect("encodes")
}

pub fn conforming(pool: &KeyPool, kind: KeyKind, seed: u64) -> (Case, Vec<u8>) {
    let profile = Rfc5280::new(kind).with_violations(Violations::Never);
    let case = profile
        .generate(&mut TestCase::random(seed, Budget::default()), pool)
        .expect("generates");
    // The first choice of the profile is the issuer's key index.
    let Some(Choice::Integer(index)) = case.choices.first() else {
        panic!("no issuer index");
    };
    let issuer = pool
        .signer(kind, u8::try_from(*index).expect("an index"))
        .expect("a key");
    let spki = spki_of(issuer);
    (case, spki)
}

/// The key kinds to parse, one of each family and size the pool holds.
pub fn kinds() -> Vec<KeyKind> {
    vec![
        KeyKind::Ed25519,
        KeyKind::Ecdsa(Curve::P256),
        KeyKind::Ecdsa(Curve::P384),
        KeyKind::Ecdsa(Curve::P521),
        KeyKind::Rsa(1024),
        KeyKind::Rsa(2048),
        KeyKind::Rsa(3072),
        KeyKind::Rsa(4096),
        KeyKind::MlDsa(Level::L44),
        KeyKind::MlDsa(Level::L65),
        KeyKind::MlDsa(Level::L87),
        KeyKind::Dsa,
    ]
}

pub fn seeds(kind: KeyKind) -> u64 {
    match kind {
        KeyKind::Rsa(_) | KeyKind::MlDsa(_) | KeyKind::Dsa => 5,
        _ => 20,
    }
}

/// The policy extensions, which a conforming CA may or must mark critical
/// and webpki does not process, by extnID (OID contents).
const UNPROCESSED: [(&[u8], &str); 4] = [
    (&[0x55, 0x1d, 0x20], "certificatePolicies"),
    (&[0x55, 0x1d, 0x21], "policyMappings"),
    (&[0x55, 0x1d, 0x24], "policyConstraints"),
    (&[0x55, 0x1d, 0x36], "inhibitAnyPolicy"),
];

/// What webpki cannot read in a conforming certificate, in the order of
/// the extensions of `der`: each critical policy extension. RFC 5280 4.2
/// says applications MUST recognize certificate policies, policy
/// constraints and inhibit anyPolicy and SHOULD recognize policy mappings;
/// webpki, built for the web PKI, processes none of them and rejects the
/// certificate when one is critical, a known limit of its design like its
/// rejection of a critical SKI, AKI or AIA, not a defect.
/// `certfuzz_rust::webpki_reads` is the same predicate for the
/// differential's tests; `conforming_forms_webpki_cannot_read_are_rejected`
/// pins each form.
pub fn unreadable(der: &[u8]) -> Vec<&'static str> {
    let Some(tree) = read(der, Limits::default()).ok().and_then(|p| p.to_node()) else {
        return Vec::new();
    };
    let children = |node: &Node| match &node.body {
        Body::Constructed(children) => children.clone(),
        _ => Vec::new(),
    };
    let tbs = children(&tree).first().map(children).unwrap_or_default();
    let Some(wrapper) = tbs
        .iter()
        .find(|n| n.tag.class == Class::ContextSpecific && n.tag.number == 3)
    else {
        return Vec::new();
    };
    let extensions = children(wrapper).first().map(children).unwrap_or_default();
    extensions
        .iter()
        .filter_map(|extension| {
            let parts = children(extension);
            let critical = parts.len() == 3
                && matches!(parts.get(1).map(|p| &p.body), Some(Body::Primitive(flag)) if flag.iter().any(|&b| b != 0));
            let Some(Body::Primitive(id)) = parts.first().map(|p| &p.body) else {
                return None;
            };
            UNPROCESSED
                .iter()
                .find(|(unprocessed, _)| critical && id == unprocessed)
                .map(|(_, name)| *name)
        })
        .collect()
}

/// The conforming case of the first seed from `seed` on (at most 200 on)
/// that webpki can read ([`unreadable`]), and its issuer's SPKI.
pub fn readable(pool: &KeyPool, kind: KeyKind, seed: u64) -> (Case, Vec<u8>) {
    (seed..seed + 200)
        .map(|seed| conforming(pool, kind, seed))
        .find(|(case, _)| unreadable(&case.der).is_empty())
        .unwrap_or_else(|| panic!("{kind:?}: no case webpki can read in 200 seeds from {seed}"))
}
