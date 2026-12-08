// SPDX-License-Identifier: Apache-2.0
//! Helpers shared by the integration tests.

use certfuzz::asn1::{EncodeLimits, encode};
use certfuzz::engine::{Budget, Choice, TestCase};
use certfuzz::pki::{
    Case, Curve, KeyKind, KeyPool, KeySigner, Level, Profile, Rfc5280, Signer, Violations,
    has_critical_policy_extension,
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

/// The conforming case of the first seed from `seed` on (at most 200 on)
/// without a critical policy extension, which webpki refuses as an extension
/// it does not process (RFC 5280 4.2 has a validator refuse what it does
/// not recognise; webpki, built for the web PKI, processes none of the
/// policy extensions, a known limit of its design like its refusal of a
/// critical SKI, AKI or AIA, not a defect), and its issuer's SPKI.
pub fn readable(pool: &KeyPool, kind: KeyKind, seed: u64) -> (Case, Vec<u8>) {
    (seed..seed + 200)
        .map(|seed| conforming(pool, kind, seed))
        .find(|(case, _)| !has_critical_policy_extension(&case.der))
        .unwrap_or_else(|| {
            panic!("{kind:?}: no case without a critical policy extension in 200 seeds from {seed}")
        })
}
