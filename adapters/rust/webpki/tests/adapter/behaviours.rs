// SPDX-License-Identifier: Apache-2.0
//! The thirteen behaviours of x509-parser 0.18.1 recorded in
//! `docs/design/findings.md` (X1 to X13), run through webpki with the same
//! hand-built inputs, and the outcome of each pinned.
//!
//! X11 to X13 are about signature verification, which webpki cannot do for a
//! certificate against an issuer SPKI; they are not run.

use crate::common::{POOL_SEED, conforming, parse as run_parse};
use certfuzz::asn1::{
    Body, Class, ConstructedBit, EncodeLimits, LengthForm, Limits, Node, Path, Tag, TagForm,
    encode, node_at_mut, parse,
};
use certfuzz::pki::{
    AccessDescription, AuthorityInfoAccess, AuthorityKeyIdentifier, BasicConstraints, ExtKeyUsage,
    Extension, GeneralName, GeneralSubtree, KeyKind, KeyPool, KeyUsage, NameConstraints,
    SubjectKeyIdentifier, key_identifier, oid,
};
use certfuzz_adapter::Verdict;

fn tag(class: Class, constructed: bool, number: u32) -> Tag {
    Tag {
        class,
        constructed,
        number,
    }
}

/// The extensions of the base certificate, in order: basicConstraints,
/// keyUsage, extKeyUsage, subjectKeyIdentifier, authorityKeyIdentifier,
/// nameConstraints, authorityInfoAccess and the opaque private one, the
/// rows of X4 in [`EXPECTED`].
const BASE_EXTENSIONS: &[&[u8]] = &[
    &[0x55, 0x1d, 0x13],
    &[0x55, 0x1d, 0x0f],
    &[0x55, 0x1d, 0x25],
    &[0x55, 0x1d, 0x0e],
    &[0x55, 0x1d, 0x23],
    &[0x55, 0x1d, 0x1e],
    &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01],
    &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x81, 0xfd, 0x59, 0x01],
];

/// The extensions of [`BASE_EXTENSIONS`], built for a certificate of the
/// key `spki` issued by the key `issuer_spki`.
fn base_extensions(spki: &Node, issuer_spki: &Node) -> Vec<Node> {
    let ski = SubjectKeyIdentifier::from_spki(spki).expect("a key identifier");
    let aki = AuthorityKeyIdentifier::from_key_id(key_identifier(issuer_spki).expect("a key"));
    let constraints = NameConstraints {
        permitted: Some(vec![GeneralSubtree::new(GeneralName::dns("example.com"))]),
        excluded: None,
    };
    let access = AuthorityInfoAccess {
        descriptions: vec![AccessDescription::ocsp("http://o.example/")],
    };
    let opaque = Extension::new(
        &[1, 3, 6, 1, 4, 1, 32473, 1],
        false,
        certfuzz::asn1::octet_string(&[1]),
    );
    [
        BasicConstraints::ca(None).to_extension(),
        (KeyUsage::DIGITAL_SIGNATURE | KeyUsage::KEY_CERT_SIGN).to_extension(),
        ExtKeyUsage::new(&[oid::KP_SERVER_AUTH]).to_extension(),
        ski.to_extension(),
        aki.to_extension(),
        constraints.to_extension(),
        access.to_extension(),
        opaque,
    ]
    .iter()
    .map(|extension| extension.to_node().expect("encodes"))
    .collect()
}

/// The tree of the conforming Ed25519 certificate of the first seed from 1
/// on with extensions, which are replaced with [`base_extensions`] (a CA's,
/// so that nameConstraints belongs), so that the inputs stay the same
/// whatever else a change to generation does to the extensions.
fn base() -> Node {
    let pool = KeyPool::new(POOL_SEED);
    let (mut tree, issuer_spki) = (1..=200)
        .map(|seed| {
            let (case, issuer_spki) = conforming(&pool, KeyKind::Ed25519, seed);
            let tree = parse(&case.der, Limits::default())
                .expect("parses")
                .to_node()
                .expect("one root");
            (tree, issuer_spki)
        })
        .find(|(tree, _)| !extensions_of(&mut tree.clone()).is_empty())
        .expect("no certificate with extensions in seeds 1 to 200");
    let issuer_spki = parse(&issuer_spki, Limits::default())
        .expect("parses")
        .to_node()
        .expect("one root");
    let spki = at(&mut tree, &[0, 6]).clone();
    *children(&mut tree, &[0, 7, 0]) = base_extensions(&spki, &issuer_spki);
    assert_eq!(extensions_of(&mut tree.clone()), BASE_EXTENSIONS);
    tree
}

/// A conforming Ed25519 certificate's tree, edited and re-encoded.
fn edited(edit: impl FnOnce(&mut Node)) -> Vec<u8> {
    let mut tree = base();
    edit(&mut tree);
    encode(&tree, &EncodeLimits::default()).expect("encodes")
}

fn at<'a>(root: &'a mut Node, path: &[usize]) -> &'a mut Node {
    node_at_mut(root, &Path(path.to_vec())).expect("node")
}

fn children<'a>(root: &'a mut Node, path: &[usize]) -> &'a mut Vec<Node> {
    let Body::Constructed(children) = &mut at(root, path).body else {
        panic!("{path:?} is not constructed");
    };
    children
}

fn junk() -> Node {
    Node::new(
        tag(Class::Universal, false, 31),
        Body::Raw(vec![0xde, 0xad]),
    )
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn outcome(der: &[u8]) -> String {
    match run_parse(der) {
        Verdict::Accept(_) => "accept".to_owned(),
        Verdict::Reject(r) => format!("reject {:?} ({})", r.class, r.detail),
        other => panic!("{other:?}"),
    }
}

/// The OID contents of each extension of `tree`, none if it has no
/// extensions.
fn extensions_of(tree: &mut Node) -> Vec<Vec<u8>> {
    let Body::Constructed(tbs) = &at(tree, &[0]).body else {
        return Vec::new();
    };
    if tbs.len() < 8 {
        return Vec::new();
    }
    let mut ids = Vec::new();
    for extension in children(tree, &[0, 7, 0]) {
        let Body::Constructed(parts) = &extension.body else {
            panic!("extension");
        };
        let Body::Primitive(oid) = &parts[0].body else {
            panic!("oid");
        };
        ids.push(oid.clone());
    }
    ids
}

/// The OID contents of each extension of the base certificate.
fn extension_ids() -> Vec<Vec<u8>> {
    extensions_of(&mut base())
}

/// Every (behaviour, variant, input) triple.
fn cases() -> Vec<(&'static str, &'static str, Vec<u8>)> {
    let mut out: Vec<(&str, &str, Vec<u8>)> = Vec::new();
    let mut add = |id, variant, der| out.push((id, variant, der));

    add(
        "X1",
        "bytes after signatureValue inside the Certificate SEQUENCE",
        edited(|c| children(c, &[]).push(junk())),
    );
    for (variant, path) in [
        ("extra element in issuer Name", vec![0, 3]),
        ("extra element in SPKI", vec![0, 6]),
        ("extra element in an Extension", vec![0, 7, 0, 0]),
    ] {
        add("X2", variant, edited(|c| children(c, &path).push(junk())));
    }
    for declared in [1u64, 0x7f] {
        add(
            "X3",
            if declared == 1 {
                "[3] declares 1"
            } else {
                "[3] declares 127"
            },
            edited(|c| at(c, &[0, 7]).encoding.length = LengthForm::Declared(declared)),
        );
    }
    // One variant per extension of the base certificate: webpki keeps
    // some by OID and ignores the rest, so they differ.
    for (index, oid) in extension_ids().into_iter().enumerate() {
        add(
            "X4",
            Box::leak(format!("extension {index} (OID {}) twice", hex(&oid)).into_boxed_str()),
            edited(|c| {
                let list = children(c, &[0, 7, 0]);
                let copy = list[index].clone();
                list.insert(index, copy);
            }),
        );
    }
    add(
        "X5",
        "empty Extensions SEQUENCE",
        edited(|c| children(c, &[0, 7, 0]).clear()),
    );
    let serial = |edit: fn(&mut Node)| edited(move |c| edit(at(c, &[0, 1])));
    add(
        "X6",
        "serial tagged [2]",
        serial(|n| n.tag = tag(Class::ContextSpecific, false, 2)),
    );
    add(
        "X6",
        "serial high-tag form 1f 02",
        serial(|n| n.encoding.tag_form = TagForm::HighForm { padding: 0 }),
    );
    add(
        "X6",
        "serial with the constructed bit",
        serial(|n| n.encoding.constructed_bit = ConstructedBit::Set),
    );
    add(
        "X6",
        "serial indefinite length",
        serial(|n| n.encoding.length = LengthForm::Indefinite { eoc: true }),
    );
    add(
        "X6",
        "empty serial",
        serial(|n| n.body = Body::Primitive(vec![])),
    );
    add(
        "X6",
        "padded serial 00 00 05",
        serial(|n| n.body = Body::Primitive(vec![0, 0, 5])),
    );
    add(
        "X6",
        "negative serial",
        serial(|n| n.body = Body::Primitive(vec![0x80])),
    );
    add(
        "X6",
        "40-octet serial",
        serial(|n| n.body = Body::Primitive(vec![0x7f; 40])),
    );
    add(
        "X7",
        "issuer SEQUENCE with high-tag form 3f 10",
        edited(|c| at(c, &[0, 3]).encoding.tag_form = TagForm::HighForm { padding: 0 }),
    );
    let validity = |first: &'static [u8], number: u32| {
        edited(move |c| {
            let times = children(c, &[0, 4]);
            times[0] = Node::new(
                tag(Class::Universal, false, number),
                Body::Primitive(first.to_vec()),
            );
        })
    };
    add(
        "X8",
        "UTCTime with offset",
        validity(b"250101000000+0100", 23),
    );
    add(
        "X8",
        "UTCTime without seconds",
        validity(b"2501010000Z", 23),
    );
    add(
        "X8",
        "GeneralizedTime with fractions",
        validity(b"20250101000000.5Z", 24),
    );
    // Extension 0 is basicConstraints in an RFC 5280 profile certificate;
    // whatever it is, the BOOLEAN sits at child 1 only if critical.
    add(
        "X9",
        "critical BOOLEAN TRUE as 01",
        edited(|c| {
            let ext = children(c, &[0, 7, 0, 0]);
            let critical = ext.len() == 3;
            let boolean = Node::new(tag(Class::Universal, false, 1), Body::Primitive(vec![1]));
            if critical {
                ext[1] = boolean;
            } else {
                ext.insert(1, boolean);
            }
        }),
    );
    add(
        "X9",
        "explicit critical FALSE (DEFAULT encoded)",
        edited(|c| {
            let ext = children(c, &[0, 7, 0, 0]);
            let boolean = Node::new(tag(Class::Universal, false, 1), Body::Primitive(vec![0]));
            if ext.len() == 3 {
                ext[1] = boolean;
            } else {
                ext.insert(1, boolean);
            }
        }),
    );
    add(
        "X10",
        "TBS signature differs from the outer signatureAlgorithm",
        edited(|c| {
            // 1.3.101.113 (Ed448) in the TBS, Ed25519 outside.
            let alg = children(c, &[0, 2]);
            alg[0].body = Body::Primitive(vec![0x2b, 0x65, 0x71]);
        }),
    );
    out
}

/// `behaviour<TAB>variant<TAB>outcome`, in the order of [`cases`]. This is
/// the table in `docs/design/findings.md`.
const EXPECTED: &str = "\
X1	bytes after signatureValue inside the Certificate SEQUENCE	reject Encoding (TrailingData(SignedData))
X2	extra element in issuer Name	accept
X2	extra element in SPKI	accept
X2	extra element in an Extension	reject Structure (TrailingData(Extension))
X3	[3] declares 1	reject Structure (TrailingData(Extension))
X3	[3] declares 127	reject Structure (TrailingData(Extension))
X4	extension 0 (OID 551d13) twice	reject Policy (ExtensionValueInvalid)
X4	extension 1 (OID 551d0f) twice	reject Policy (ExtensionValueInvalid)
X4	extension 2 (OID 551d25) twice	reject Policy (ExtensionValueInvalid)
X4	extension 3 (OID 551d0e) twice	accept
X4	extension 4 (OID 551d23) twice	accept
X4	extension 5 (OID 551d1e) twice	reject Policy (ExtensionValueInvalid)
X4	extension 6 (OID 2b06010505070101) twice	accept
X4	extension 7 (OID 2b0601040181fd5901) twice	accept
X5	empty Extensions SEQUENCE	accept
X6	serial tagged [2]	reject Encoding (BadDer)
X6	serial high-tag form 1f 02	reject Encoding (BadDer)
X6	serial with the constructed bit	reject Encoding (BadDer)
X6	serial indefinite length	reject Encoding (BadDer)
X6	empty serial	accept
X6	padded serial 00 00 05	accept
X6	negative serial	accept
X6	40-octet serial	accept
X7	issuer SEQUENCE with high-tag form 3f 10	reject Encoding (BadDer)
X8	UTCTime with offset	accept
X8	UTCTime without seconds	accept
X8	GeneralizedTime with fractions	accept
X9	critical BOOLEAN TRUE as 01	reject Encoding (BadDer)
X9	explicit critical FALSE (DEFAULT encoded)	accept
X10	TBS signature differs from the outer signatureAlgorithm	reject Algorithm (SignatureAlgorithmMismatch)
";

#[test]
fn x_behaviours_through_webpki() {
    let got: String = cases()
        .into_iter()
        .map(|(id, variant, der)| format!("{id}\t{variant}\t{}\n", outcome(&der)))
        .collect();
    assert_eq!(got, EXPECTED);
}
