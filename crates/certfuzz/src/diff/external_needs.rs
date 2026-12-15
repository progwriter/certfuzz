// SPDX-License-Identifier: Apache-2.0
//! What an external path case needs from a target, read from its
//! certificates.
//!
//! Owns reading, with the tolerant reader of [`asn1`], the signature
//! algorithm and issuer key size of every certificate of a pool, and the
//! kinds of name its nameConstraints extensions constrain. It must not
//! contain request building or any comparison. A generated case knows these
//! from its graph; an external one has only the bytes, so a certificate
//! that does not read gives nothing and the target is asked.
//!
//! [`asn1`]: crate::asn1

use std::collections::BTreeSet;
use std::sync::LazyLock;

use crate::asn1::{self, Class, EncodeLimits, Limits, Parsed, ParsedNode, encode};
use crate::io::ExternalPathCase;
use crate::pki::oid;
use certfuzz_adapter::{Feature, SigAlg};

/// What a target must declare to be asked an external case: the signatures
/// ([`certfuzz_adapter::PathRequirements::edges`]), and, descriptively, the
/// kinds of name a nameConstraints extension of the pool constrains, whose
/// absence from a target's features explains a verdict against the corpus.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Needs {
    /// The signature algorithm and issuer key size of each certificate that
    /// is not a trust anchor (the leaf always), with the hash algorithm an
    /// ECDSA signature needs besides the curve's own.
    pub(super) edges: Vec<(SigAlg, u32)>,
    /// The `NameConstraints*` features of the kinds of name constrained.
    pub(super) name_constraints: BTreeSet<Feature>,
}

/// The object identifiers this reader tells apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Id {
    Sha1Rsa,
    Sha256Rsa,
    Sha384Rsa,
    Sha512Rsa,
    RsaPss,
    EcdsaSha1,
    EcdsaSha256,
    EcdsaSha384,
    EcdsaSha512,
    Ed25519,
    MlDsa44,
    MlDsa65,
    MlDsa87,
    DsaSha256,
    RsaKey,
    EcKey,
    DsaKey,
    P256,
    P384,
    P521,
    Sha1,
    Sha256,
    Sha384,
    Sha512,
    NameConstraints,
    SubjectAltName,
}

/// The arcs of each [`Id`], from the generator's own table so that the two
/// cannot disagree about an OID.
const ARCS: &[(Id, oid::Arcs)] = &[
    (Id::Sha256Rsa, oid::SHA256_WITH_RSA),
    (Id::Sha384Rsa, oid::SHA384_WITH_RSA),
    (Id::Sha512Rsa, oid::SHA512_WITH_RSA),
    (Id::RsaPss, oid::RSASSA_PSS),
    (Id::EcdsaSha256, oid::ECDSA_WITH_SHA256),
    (Id::EcdsaSha384, oid::ECDSA_WITH_SHA384),
    (Id::EcdsaSha512, oid::ECDSA_WITH_SHA512),
    (Id::Ed25519, oid::ED25519),
    (Id::MlDsa44, oid::ML_DSA_44),
    (Id::MlDsa65, oid::ML_DSA_65),
    (Id::MlDsa87, oid::ML_DSA_87),
    (Id::DsaSha256, oid::DSA_WITH_SHA256),
    (Id::RsaKey, oid::RSA_ENCRYPTION),
    (Id::EcKey, oid::EC_PUBLIC_KEY),
    (Id::DsaKey, oid::DSA),
    (Id::P256, oid::SECP256R1),
    (Id::P384, oid::SECP384R1),
    (Id::P521, oid::SECP521R1),
    (Id::Sha256, oid::SHA256),
    (Id::Sha384, oid::SHA384),
    (Id::Sha512, oid::SHA512),
    (Id::NameConstraints, oid::NAME_CONSTRAINTS),
    (Id::SubjectAltName, oid::SUBJECT_ALT_NAME),
];

/// The SHA-1 identifiers, whose arcs `pki::oid` has only with the `weak-crypto`
/// feature, which this reader must not need; a test compares them with it.
const SHA1_CONTENTS: &[(Id, &[u8])] = &[
    (
        Id::Sha1Rsa,
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05],
    ),
    (Id::EcdsaSha1, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x01]),
    (Id::Sha1, &[0x2b, 0x0e, 0x03, 0x02, 0x1a]),
];

/// The contents octets of an OID with these arcs.
fn contents_of(arcs: oid::Arcs) -> Vec<u8> {
    let der = encode(&asn1::oid(arcs), &EncodeLimits::default()).unwrap_or_default();
    // Every OID of the table is shorter than 128 octets: tag, one length octet.
    der.get(2..).unwrap_or_default().to_vec()
}

/// Which [`Id`] the contents octets of an OID are, if any.
fn identify(contents: &[u8]) -> Option<Id> {
    static ENCODED: LazyLock<Vec<(Id, Vec<u8>)>> = LazyLock::new(|| {
        let sha1 = SHA1_CONTENTS
            .iter()
            .map(|&(id, bytes)| (id, bytes.to_vec()));
        ARCS.iter()
            .map(|&(id, arcs)| (id, contents_of(arcs)))
            .chain(sha1)
            .collect()
    });
    ENCODED
        .iter()
        .find(|(_, bytes)| bytes == contents)
        .map(|&(id, _)| id)
}

/// The most nodes of a certificate that are read.
const MAX_NODES: usize = 20_000;

fn limits() -> Limits {
    Limits {
        max_input: 1 << 20,
        max_nodes: MAX_NODES,
        max_depth: 16,
        ..Limits::default()
    }
}

/// The parts of a certificate that decide what it needs.
struct Cert {
    subject: Vec<u8>,
    issuer: Vec<u8>,
    key_algorithm: Vec<u8>,
    /// The whole TLV of the parameters of the key's algorithm: a curve OID,
    /// DSA's `Dss-Parms`.
    key_parameters: Option<Vec<u8>>,
    key_bits: Vec<u8>,
    signature_algorithm: Vec<u8>,
    /// The whole TLV of the parameters of the signature algorithm.
    signature_parameters: Option<Vec<u8>>,
    /// The kinds of name its nameConstraints subtrees have.
    constrained: BTreeSet<Feature>,
    /// The kinds of name it presents to the constraints above it.
    presented: BTreeSet<Feature>,
}

pub(super) fn needs(case: &ExternalPathCase) -> Needs {
    let certs: Vec<Option<Cert>> = case.certs.iter().map(|der| read(der)).collect();
    let mut edges: Vec<(SigAlg, u32)> = Vec::new();
    let name_constraints = met_name_kinds(case, &certs);
    for (at, cert) in certs.iter().enumerate() {
        let Some(cert) = cert else { continue };
        let at = u32::try_from(at).unwrap_or(u32::MAX);
        if at != case.leaf && case.anchors.contains(&at) {
            continue;
        }
        for issuer in certs
            .iter()
            .flatten()
            .filter(|issuer| issuer.subject == cert.issuer)
        {
            for edge in signature(cert, issuer) {
                if !edges.contains(&edge) {
                    edges.push(edge);
                }
            }
        }
    }
    Needs {
        edges,
        name_constraints,
    }
}

/// The kinds of name that a certificate below a CA presents and that CA
/// constrains. "Below" is read from the issuer names, as far as the pool
/// links them; a kind that no certificate below its constraining CA presents
/// is never met, so a target that cannot match it is not wrong for it.
fn met_name_kinds(case: &ExternalPathCase, certs: &[Option<Cert>]) -> BTreeSet<Feature> {
    let mut met = BTreeSet::new();
    for (holder, cert) in certs.iter().enumerate() {
        let Some(cert) = cert.as_ref().filter(|c| !c.constrained.is_empty()) else {
            continue;
        };
        for (at, below) in certs.iter().enumerate() {
            let Some(below) = below else { continue };
            let is_anchor =
                u32::try_from(at).is_ok_and(|n| n != case.leaf && case.anchors.contains(&n));
            if at == holder || is_anchor || !is_below(certs, at, holder) {
                continue;
            }
            met.extend(cert.constrained.intersection(&below.presented).copied());
        }
    }
    met
}

/// Whether following issuers from `from` reaches `holder`.
fn is_below(certs: &[Option<Cert>], from: usize, holder: usize) -> bool {
    let mut seen = BTreeSet::from([from]);
    let mut queue = vec![from];
    while let Some(at) = queue.pop() {
        let Some(cert) = certs.get(at).and_then(Option::as_ref) else {
            continue;
        };
        for (next, issuer) in certs.iter().enumerate() {
            let Some(issuer) = issuer else { continue };
            if issuer.subject == cert.issuer && seen.insert(next) {
                if next == holder {
                    return true;
                }
                queue.push(next);
            }
        }
    }
    false
}

/// What `cert`'s signature, made by the key of `issuer`, needs.
fn signature(cert: &Cert, issuer: &Cert) -> Vec<(SigAlg, u32)> {
    let algorithm = identify(&cert.signature_algorithm);
    let key = identify(&issuer.key_algorithm);
    let rsa_bits = || (key == Some(Id::RsaKey)).then(|| rsa_bits(&issuer.key_bits));
    let rsa = |alg: SigAlg| rsa_bits().flatten().map(|bits| vec![(alg, bits)]);
    let hash_alg = |hash: Option<Id>| match hash {
        Some(Id::Sha256 | Id::EcdsaSha256) => Some(SigAlg::EcdsaP256Sha256),
        Some(Id::Sha384 | Id::EcdsaSha384) => Some(SigAlg::EcdsaP384Sha384),
        Some(Id::Sha512 | Id::EcdsaSha512) => Some(SigAlg::EcdsaP521Sha512),
        _ => None,
    };
    let found = match algorithm {
        Some(Id::Sha1Rsa) => rsa(SigAlg::RsaPkcs1Sha1),
        Some(Id::Sha256Rsa) => rsa(SigAlg::RsaPkcs1Sha256),
        Some(Id::Sha384Rsa) => rsa(SigAlg::RsaPkcs1Sha384),
        Some(Id::Sha512Rsa) => rsa(SigAlg::RsaPkcs1Sha512),
        Some(Id::RsaPss) => {
            let hash = cert
                .signature_parameters
                .as_deref()
                .and_then(pss_hash)
                .and_then(|hash| identify(&hash))
                .unwrap_or(Id::Sha1);
            match hash {
                Id::Sha1 => rsa(SigAlg::RsaPssSha1),
                Id::Sha256 => rsa(SigAlg::RsaPssSha256),
                Id::Sha384 => rsa(SigAlg::RsaPssSha384),
                Id::Sha512 => rsa(SigAlg::RsaPssSha512),
                _ => None,
            }
        }
        Some(Id::EcdsaSha1 | Id::EcdsaSha256 | Id::EcdsaSha384 | Id::EcdsaSha512) => {
            let own = (key == Some(Id::EcKey))
                .then_some(issuer.key_parameters.as_deref())
                .flatten()
                .and_then(|tlv| tlv.get(2..))
                .and_then(|curve| match identify(curve) {
                    Some(Id::P256) => Some(SigAlg::EcdsaP256Sha256),
                    Some(Id::P384) => Some(SigAlg::EcdsaP384Sha384),
                    Some(Id::P521) => Some(SigAlg::EcdsaP521Sha512),
                    _ => None,
                });
            own.map(|own| {
                let mut needed = vec![(own, 0)];
                if let Some(hash) = hash_alg(algorithm).filter(|hash| *hash != own) {
                    needed.push((hash, 0));
                }
                needed
            })
        }
        Some(Id::Ed25519) => Some(vec![(SigAlg::Ed25519, 0)]),
        Some(Id::MlDsa44) => Some(vec![(SigAlg::MlDsa44, 0)]),
        Some(Id::MlDsa65) => Some(vec![(SigAlg::MlDsa65, 0)]),
        Some(Id::MlDsa87) => Some(vec![(SigAlg::MlDsa87, 0)]),
        Some(Id::DsaSha256) => (key == Some(Id::DsaKey))
            .then(|| dsa_bits(issuer))
            .flatten()
            .map(|bits| vec![(SigAlg::DsaSha256, bits)]),
        _ => None,
    };
    found.unwrap_or_default()
}

/// The bit length of an unsigned INTEGER's contents.
fn bit_length(contents: &[u8]) -> Option<u32> {
    let start = contents.iter().position(|&b| b != 0)?;
    let first = contents.get(start)?;
    let leading = usize::try_from(first.leading_zeros()).ok()?;
    let bits = (contents.len() - start) * 8 - leading;
    u32::try_from(bits).ok()
}

/// The modulus size of an RSAPublicKey, the contents of the subjectPublicKey.
fn rsa_bits(key: &[u8]) -> Option<u32> {
    let parsed = asn1::parse(key, limits()).ok()?;
    let sequence = parsed.node(*parsed.roots().first()?)?;
    let modulus = parsed.node(*parsed.children(sequence).first()?)?;
    bit_length(parsed.bytes(&modulus.contents))
}

/// The size of `p` in the parameters of a DSA key.
fn dsa_bits(issuer: &Cert) -> Option<u32> {
    let parsed = asn1::parse(issuer.key_parameters.as_deref()?, limits()).ok()?;
    let sequence = parsed.node(*parsed.roots().first()?)?;
    let p = parsed.node(*parsed.children(sequence).first()?)?;
    bit_length(parsed.bytes(&p.contents))
}

/// The hash OID of RSASSA-PSS-params, `[0] AlgorithmIdentifier`.
fn pss_hash(parameters: &[u8]) -> Option<Vec<u8>> {
    let parsed = asn1::parse(parameters, limits()).ok()?;
    let sequence = parsed.node(*parsed.roots().first()?)?;
    let tagged = parsed.node(*parsed.children(sequence).first()?)?;
    if tagged.tag.class != Class::ContextSpecific || tagged.tag.number != 0 {
        return None;
    }
    let algorithm = parsed.node(*parsed.children(tagged).first()?)?;
    oid_of(&parsed, algorithm).map(<[u8]>::to_vec)
}

/// The OID contents of an AlgorithmIdentifier.
fn oid_of<'a>(parsed: &Parsed<'a>, algorithm: &ParsedNode) -> Option<&'a [u8]> {
    let oid = parsed.node(*parsed.children(algorithm).first()?)?;
    Some(parsed.bytes(&oid.contents))
}

fn read(der: &[u8]) -> Option<Cert> {
    let parsed = asn1::parse(der, limits()).ok()?;
    let certificate = parsed.node(*parsed.roots().first()?)?;
    let top = parsed.children(certificate);
    let tbs = parsed.node(*top.first()?)?;
    let outer = parsed.node(*top.get(1)?)?;
    let fields = parsed.children(tbs);
    let version = parsed.node(*fields.first()?)?;
    let skip = usize::from(version.tag.class == Class::ContextSpecific && version.tag.number == 0);
    let field = |n: usize| parsed.node(*fields.get(skip + n)?);
    let issuer = field(2)?;
    let subject = field(4)?;
    let spki = field(5)?;
    let spki_parts = parsed.children(spki);
    let key_algorithm = parsed.node(*spki_parts.first()?)?;
    let key = parsed.node(*spki_parts.get(1)?)?;
    let key_parameters = parsed
        .children(key_algorithm)
        .get(1)
        .and_then(|&i| parsed.node(i))
        .map(|n| parsed.tlv_bytes(n).to_vec());
    let signature_parameters = parsed
        .children(outer)
        .get(1)
        .and_then(|&i| parsed.node(i))
        .map(|n| parsed.tlv_bytes(n).to_vec());
    let key_bits = parsed.bytes(&key.contents).get(1..)?.to_vec();
    let extensions = extensions(&parsed, fields.get(skip + 6..).unwrap_or_default());
    Some(Cert {
        subject: parsed.tlv_bytes(subject).to_vec(),
        issuer: parsed.tlv_bytes(issuer).to_vec(),
        key_algorithm: parsed
            .bytes(
                &parsed
                    .node(*parsed.children(key_algorithm).first()?)?
                    .contents,
            )
            .to_vec(),
        key_parameters,
        key_bits,
        signature_algorithm: oid_of(&parsed, outer)?.to_vec(),
        signature_parameters,
        constrained: constrained_names(&extensions),
        presented: presented_names(&parsed, subject, &extensions),
    })
}

/// The extensions among `rest` (the fields after the public key), each as
/// its identifier, when it is one this reader knows, and the contents of its
/// extnValue.
fn extensions<'a>(parsed: &Parsed<'a>, rest: &[usize]) -> Vec<(Option<Id>, &'a [u8])> {
    let mut found = Vec::new();
    let wrapper = rest
        .iter()
        .filter_map(|&i| parsed.node(i))
        .find(|n| n.tag.class == Class::ContextSpecific && n.tag.number == 3);
    let Some(list) = wrapper
        .and_then(|e| parsed.children(e).first())
        .and_then(|&i| parsed.node(i))
    else {
        return found;
    };
    for &i in parsed.children(list) {
        let Some(extension) = parsed.node(i) else {
            continue;
        };
        let parts = parsed.children(extension);
        let oid = parts.first().and_then(|&i| parsed.node(i));
        let value = parts.last().and_then(|&i| parsed.node(i));
        if let (Some(oid), Some(value)) = (oid, value) {
            found.push((
                identify(parsed.bytes(&oid.contents)),
                parsed.bytes(&value.contents),
            ));
        }
    }
    found
}

/// The `NameConstraints*` features of the kinds of name the nameConstraints
/// extension among `extensions` constrains.
fn constrained_names(extensions: &[(Option<Id>, &[u8])]) -> BTreeSet<Feature> {
    extensions
        .iter()
        .filter(|(id, _)| *id == Some(Id::NameConstraints))
        .flat_map(|(_, value)| subtree_kinds(value))
        .collect()
}

/// The kinds of name a certificate presents, as the generated cases count
/// them (`pki::NameScan`): a subject that is not empty, and each entry of the
/// subjectAltName. The commonName is not a name of its own: the shims do not
/// match it.
fn presented_names(
    parsed: &Parsed<'_>,
    subject: &ParsedNode,
    extensions: &[(Option<Id>, &[u8])],
) -> BTreeSet<Feature> {
    let mut kinds = BTreeSet::new();
    if !parsed.children(subject).is_empty() {
        kinds.insert(Feature::NameConstraintsDn);
    }
    for (_, value) in extensions
        .iter()
        .filter(|(id, _)| *id == Some(Id::SubjectAltName))
    {
        let Ok(names) = asn1::parse(value, limits()) else {
            continue;
        };
        let Some(sequence) = names.roots().first().and_then(|&i| names.node(i)) else {
            continue;
        };
        for &entry in names.children(sequence) {
            let Some(entry) = names
                .node(entry)
                .filter(|n| n.tag.class == Class::ContextSpecific)
            else {
                continue;
            };
            if let Some(kind) = general_name_kind(entry.tag.number) {
                kinds.insert(kind);
            }
        }
    }
    kinds
}

/// The `NameConstraints*` feature of a GeneralName tag, for the kinds a
/// constraint can name.
fn general_name_kind(tag: u32) -> Option<Feature> {
    match tag {
        1 => Some(Feature::NameConstraintsEmail),
        2 => Some(Feature::NameConstraintsDns),
        4 => Some(Feature::NameConstraintsDn),
        6 => Some(Feature::NameConstraintsUri),
        7 => Some(Feature::NameConstraintsIp),
        _ => None,
    }
}

fn subtree_kinds(value: &[u8]) -> BTreeSet<Feature> {
    let mut features = BTreeSet::new();
    let Ok(parsed) = asn1::parse(value, limits()) else {
        return features;
    };
    let Some(sequence) = parsed.roots().first().and_then(|&i| parsed.node(i)) else {
        return features;
    };
    for &list in parsed.children(sequence) {
        let Some(list) = parsed.node(list) else {
            continue;
        };
        for &subtree in parsed.children(list) {
            let base = parsed
                .node(subtree)
                .and_then(|s| parsed.children(s).first())
                .and_then(|&i| parsed.node(i));
            let Some(base) = base.filter(|b| b.tag.class == Class::ContextSpecific) else {
                continue;
            };
            if let Some(feature) = general_name_kind(base.tag.number) {
                features.insert(feature);
            }
        }
    }
    features
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::asn1::{
        EncodeLimits, Node, Tag, bit_string, encode, explicit, implicit, integer_u64, null,
        octet_string, oid, sequence, utf8,
    };
    use crate::pki::ChainContext;

    pub(in crate::diff) const RSA_SHA256: &[u64] = oid::SHA256_WITH_RSA;
    const ECDSA_WITH_SHA256: &[u64] = oid::ECDSA_WITH_SHA256;
    pub(in crate::diff) const ED_25519: &[u64] = oid::ED25519;

    fn name(text: &str) -> Node {
        sequence(vec![utf8(text)])
    }

    pub(in crate::diff) fn rsa_key(bits: usize) -> Node {
        let mut modulus = vec![0x80];
        modulus.extend(vec![0xaa; bits / 8 - 1]);
        let mut with_sign = vec![0];
        with_sign.extend(modulus);
        let public = sequence(vec![
            crate::asn1::integer_bytes(&with_sign),
            integer_u64(65537),
        ]);
        let der = encode(&public, &EncodeLimits::default()).expect("encodes");
        sequence(vec![
            sequence(vec![oid(&[1, 2, 840, 113_549, 1, 1, 1]), null()]),
            bit_string(&der, 0),
        ])
    }

    fn ec_key(curve: &[u64]) -> Node {
        sequence(vec![
            sequence(vec![oid(&[1, 2, 840, 10045, 2, 1]), oid(curve)]),
            bit_string(&[4, 1, 2, 3], 0),
        ])
    }

    pub(in crate::diff) fn ed_key() -> Node {
        sequence(vec![sequence(vec![oid(ED_25519)]), bit_string(&[7; 32], 0)])
    }

    /// A certificate as far as the reader looks: names, key, signature
    /// algorithm and a nameConstraints extension of the given subtree tags.
    pub(in crate::diff) fn cert(
        subject: &str,
        issuer: &str,
        key: Node,
        signature: &[u64],
        subtrees: &[u32],
    ) -> Vec<u8> {
        cert_with(subject, issuer, key, signature, subtrees, &[])
    }

    /// A certificate with a subjectAltName of entries with these tags.
    pub(in crate::diff) fn cert_with_names(subject: &str, issuer: &str, san: &[u32]) -> Vec<u8> {
        cert_with(subject, issuer, ed_key(), ED_25519, &[], san)
    }

    pub(in crate::diff) fn cert_with(
        subject: &str,
        issuer: &str,
        key: Node,
        signature: &[u64],
        subtrees: &[u32],
        san: &[u32],
    ) -> Vec<u8> {
        let ctx = |number| Tag {
            class: Class::ContextSpecific,
            constructed: true,
            number,
        };
        let mut fields = vec![
            explicit(ctx(0), integer_u64(2)),
            integer_u64(1),
            sequence(vec![oid(signature)]),
            name(issuer),
            sequence(vec![]),
            name(subject),
            key,
        ];
        let mut extensions = Vec::new();
        if !subtrees.is_empty() {
            let bases = subtrees
                .iter()
                .map(|&number| {
                    let base = implicit(
                        Tag {
                            class: Class::ContextSpecific,
                            constructed: false,
                            number,
                        },
                        octet_string(b"x"),
                    );
                    sequence(vec![base])
                })
                .collect();
            let constraints = sequence(vec![implicit(ctx(1), sequence(bases))]);
            let value = encode(&constraints, &EncodeLimits::default()).expect("encodes");
            extensions.push(sequence(vec![
                oid(oid::NAME_CONSTRAINTS),
                octet_string(&value),
            ]));
        }
        if !san.is_empty() {
            let entries = san
                .iter()
                .map(|&number| {
                    implicit(
                        Tag {
                            class: Class::ContextSpecific,
                            constructed: false,
                            number,
                        },
                        octet_string(b"x"),
                    )
                })
                .collect();
            let value = encode(&sequence(entries), &EncodeLimits::default()).expect("encodes");
            extensions.push(sequence(vec![
                oid(oid::SUBJECT_ALT_NAME),
                octet_string(&value),
            ]));
        }
        if !extensions.is_empty() {
            fields.push(explicit(ctx(3), sequence(extensions)));
        }
        let outer = if signature == ED_25519 {
            sequence(vec![oid(signature)])
        } else {
            sequence(vec![oid(signature), null()])
        };
        let root = sequence(vec![sequence(fields), outer, bit_string(&[0; 4], 0)]);
        encode(&root, &EncodeLimits::default()).expect("encodes")
    }

    fn case(certs: Vec<Vec<u8>>, intermediates: Vec<u32>, anchors: Vec<u32>) -> ExternalPathCase {
        ExternalPathCase {
            source: "limbo",
            id: "x".to_owned(),
            certs,
            leaf: 0,
            intermediates,
            anchors,
            context: ChainContext {
                time: 0,
                purpose: None,
                peer_name: None,
                max_depth: None,
                policy: None,
            },
            expect_reachable: true,
        }
    }

    #[test]
    fn an_rsa_signature_needs_its_algorithm_and_the_size_of_the_issuers_key() {
        let leaf = cert("leaf", "ca", ed_key(), RSA_SHA256, &[]);
        let ca = cert("ca", "root", rsa_key(2048), RSA_SHA256, &[]);
        let root = cert("root", "root", rsa_key(4096), RSA_SHA256, &[]);
        let needs = needs(&case(vec![leaf, ca, root], vec![1], vec![2]));
        // The leaf is signed by the 2048-bit key; the intermediate by the
        // 4096-bit key of the root; the root's self-signature is not needed.
        assert_eq!(
            needs.edges,
            [
                (SigAlg::RsaPkcs1Sha256, 2048),
                (SigAlg::RsaPkcs1Sha256, 4096)
            ]
        );
        assert!(needs.name_constraints.is_empty());
    }

    #[test]
    fn an_ecdsa_signature_needs_the_curve_of_the_issuer_and_a_hash_that_is_not_its_own() {
        let leaf = cert("leaf", "ca", ed_key(), ECDSA_WITH_SHA256, &[]);
        let ca = cert("ca", "ca", ec_key(&[1, 3, 132, 0, 34]), ED_25519, &[]);
        let same = needs(&case(vec![leaf.clone(), ca.clone()], vec![], vec![1]));
        assert_eq!(
            same.edges,
            [(SigAlg::EcdsaP384Sha384, 0), (SigAlg::EcdsaP256Sha256, 0)]
        );
        let p256 = cert(
            "ca",
            "ca",
            ec_key(&[1, 2, 840, 10045, 3, 1, 7]),
            ED_25519,
            &[],
        );
        let own = needs(&case(vec![leaf, p256], vec![], vec![1]));
        assert_eq!(own.edges, [(SigAlg::EcdsaP256Sha256, 0)]);
    }

    #[test]
    fn a_leaf_that_is_an_anchor_still_needs_its_signature() {
        let leaf = cert("leaf", "ca", ed_key(), ED_25519, &[]);
        let ca = cert("ca", "ca", ed_key(), ED_25519, &[]);
        let both = needs(&case(vec![leaf, ca], vec![], vec![0, 1]));
        assert_eq!(both.edges, [(SigAlg::Ed25519, 0)]);
    }

    #[test]
    fn a_certificate_without_its_issuer_in_the_pool_or_that_does_not_read_needs_nothing() {
        let leaf = cert("leaf", "elsewhere", ed_key(), ED_25519, &[]);
        let other = cert("other", "other", ed_key(), ED_25519, &[]);
        assert!(
            needs(&case(vec![leaf, other], vec![], vec![1]))
                .edges
                .is_empty()
        );
        let garbage = needs(&case(
            vec![vec![0x30, 0x80], vec![], vec![1, 2, 3]],
            vec![1],
            vec![2],
        ));
        assert_eq!(garbage, Needs::default());
    }

    #[test]
    fn name_constraints_name_the_kinds_of_name_that_something_below_presents() {
        let ca = cert("ca", "ca", ed_key(), ED_25519, &[1, 2, 4, 6, 7, 8]);
        let leaf = cert_with_names("leaf", "ca", &[1, 2, 4, 6, 7, 8]);
        let needs = needs(&case(vec![leaf, ca], vec![], vec![1]));
        assert_eq!(
            needs.name_constraints,
            BTreeSet::from([
                Feature::NameConstraintsEmail,
                Feature::NameConstraintsDns,
                Feature::NameConstraintsDn,
                Feature::NameConstraintsUri,
                Feature::NameConstraintsIp,
            ])
        );
    }

    #[test]
    fn every_identifier_is_found_by_the_octets_of_its_arcs() {
        for &(id, arcs) in ARCS {
            assert_eq!(identify(&contents_of(arcs)), Some(id), "{id:?}");
        }
        assert_eq!(
            identify(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]),
            Some(Id::Sha256Rsa)
        );
        assert_eq!(identify(&[0x2a, 0x03]), None);
    }

    #[cfg(feature = "weak-crypto")]
    #[test]
    fn the_sha1_octets_equal_the_encoded_arcs_of_pki_oid() {
        let arcs = [
            (Id::Sha1Rsa, oid::SHA1_WITH_RSA),
            (Id::EcdsaSha1, oid::ECDSA_WITH_SHA1),
            (Id::Sha1, oid::SHA1),
        ];
        assert_eq!(arcs.len(), SHA1_CONTENTS.len());
        for (id, arcs) in arcs {
            assert_eq!(identify(&contents_of(arcs)), Some(id), "{id:?}");
        }
    }

    #[test]
    fn a_kind_is_met_only_by_a_name_below_the_constraining_ca() {
        let with = |san: &[u32], subtrees: &[u32]| {
            let leaf = cert_with_names("leaf", "ca", san);
            let ca = cert("ca", "ca", ed_key(), ED_25519, subtrees);
            needs(&case(vec![leaf, ca], vec![], vec![1])).name_constraints
        };
        // The leaf has an email name and the CA constrains email and IP.
        assert_eq!(
            with(&[1], &[1, 7]),
            BTreeSet::from([Feature::NameConstraintsEmail])
        );
        // A subtree of a kind no name below presents is not met.
        assert!(with(&[1], &[7]).is_empty());
        assert!(with(&[], &[1, 2, 6, 7]).is_empty());
    }

    #[test]
    fn a_name_beside_or_above_the_ca_does_not_meet_its_constraints() {
        let elsewhere = cert_with_names("leaf", "other", &[2]);
        let ca = cert("ca", "ca", ed_key(), ED_25519, &[2]);
        assert!(
            needs(&case(vec![elsewhere, ca], vec![], vec![1]))
                .name_constraints
                .is_empty()
        );
    }
}
