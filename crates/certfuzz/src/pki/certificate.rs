// SPDX-License-Identifier: Apache-2.0
//! The TBSCertificate and its extensions (RFC 5280 4.1, 4.2) and the labeled
//! violations they carry.
//!
//! The fields are plain [`Node`]s, so a deviation is a field replaced by any
//! node. Labels that follow from what the fields hold (a v1 version with
//! extensions, a duplicated extension, a unique identifier) are added by
//! [`Tbs::to_node`]; labels of the other deviations travel on the nodes
//! that carry them.

use super::{SignError, Signer, ViolationError};
use crate::asn1::{Body, Limits, Path, decode_oid, node_at_mut, parse};
use crate::asn1::{
    Class, EncodeError, EncodeLimits, Encoding, Label, LabelKind, Node, Tag, Visibility,
    bit_string, boolean, collect_labels, encode, explicit, implicit, integer_u64, octet_string,
    oid, sequence,
};

pub(super) const NOT_V3_WITH_EXTENSIONS: Label = Label {
    id: "pki.version.not-v3-with-extensions",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.1"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// `ValidDer`: the `Version` of Appendix A names v1 to v3 (0 to 2). 4.1.2.1
/// says a certificate with extensions MUST be v3 and that implementations
/// SHOULD be prepared to accept any version; a certificate of an unknown
/// version that has extensions breaks the first (and carries
/// `pki.version.not-v3-with-extensions` too).
pub(super) const UNKNOWN_VERSION: Label = Label {
    id: "pki.version.unknown",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.1"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(super) const V1_EXPLICIT: Label = Label {
    id: "pki.version.v1-explicit",
    clause: &[".duvet/specifications/itu/x690.md#11-5"],
    kind: LabelKind::BerNotDer,
    visibility: Visibility::Schema,
};
pub(super) const EXTENSION_DUPLICATE: Label = Label {
    id: "pki.extension.duplicate",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(super) const CRITICAL_FALSE_EXPLICIT: Label = Label {
    id: "pki.extension.critical-false-explicit",
    clause: &[".duvet/specifications/itu/x690.md#11-5"],
    kind: LabelKind::BerNotDer,
    visibility: Visibility::Schema,
};
pub(super) const ALGORITHM_MISMATCH: Label = Label {
    id: "pki.algorithm.mismatch",
    clause: &[
        "https://www.rfc-editor.org/rfc/rfc5280#section-4.1.1.2",
        "https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.3",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(super) const ALGORITHM_NOT_SIGNER: Label = Label {
    id: "pki.signature.algorithm-not-signer",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.1.1.2"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(crate) const SIGNATURE_STALE: Label = Label {
    id: "pki.signature.stale",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.1.1.3"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(super) const SPKI_ALGORITHM_KEY_MISMATCH: Label = Label {
    id: "pki.spki.algorithm-key-mismatch",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.7"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(super) const PSS_PARAMS_MISMATCH: Label = Label {
    id: "pki.algorithm.pss-params-mismatch",
    clause: &["https://www.rfc-editor.org/rfc/rfc8017#appendix-A.2.3"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(super) const ECDSA_HASH_MISMATCH: Label = Label {
    id: "pki.signature.ecdsa-hash-mismatch",
    clause: &["https://www.rfc-editor.org/rfc/rfc5480#section-4"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// `ValidDer`: RFC 8017 A.2.4 gives `sha256WithRSAEncryption` and the
/// other RSASSA-PKCS1-v1_5 identifiers a NULL for parameters. RFC 4055
/// (not pinned) asks a verifier to accept the parameters absent as well, so
/// this is the boundary of what a certificate may omit, as a CA's rule.
pub(super) const RSA_NULL_ABSENT: Label = Label {
    id: "pki.algorithm.rsa-null-absent",
    clause: &["https://www.rfc-editor.org/rfc/rfc8017#appendix-A.2.4"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// `ValidDer`: RFC 5758 3.2, the encoding of an `ecdsa-with-SHA*` identifier
/// MUST omit the parameters; a NULL is parameters.
pub(super) const ECDSA_PARAMS_PRESENT: Label = Label {
    id: "pki.algorithm.ecdsa-params-present",
    clause: &["https://www.rfc-editor.org/rfc/rfc5758#section-3.2"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// `ValidDer`: RFC 8410 says the parameters of an Ed25519 identifier MUST
/// be absent, in a key (3) and as a signature algorithm (6).
pub(super) const EDDSA_PARAMS_PRESENT: Label = Label {
    id: "pki.algorithm.eddsa-params-present",
    clause: &[
        "https://www.rfc-editor.org/rfc/rfc8410#section-3",
        "https://www.rfc-editor.org/rfc/rfc8410#section-6",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// `ValidDer`: RFC 9881 2, the parameters of an ML-DSA identifier MUST be
/// absent.
pub(super) const ML_DSA_PARAMS_PRESENT: Label = Label {
    id: "pki.algorithm.ml-dsa-params-present",
    clause: &["https://www.rfc-editor.org/rfc/rfc9881#section-2"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// `BerNotDer`: the trailerField of the RSASSA-PSS parameters written out
/// although it is the DEFAULT (X.690 11.5). The other defaults of
/// RSASSA-PSS-params (SHA-1, MGF-1 with SHA-1, a salt of 20) are the
/// parameters of a SHA-1 signature, which a certificate is not signed with
/// here, so this is the one that a SHA-2 signature can carry. The label is
/// on the trailer field, in the `signature` of the TBS and in the
/// `signatureAlgorithm`.
pub(super) const PSS_DEFAULT_EXPLICIT: Label = Label {
    id: "pki.algorithm.pss-default-explicit",
    clause: &[
        ".duvet/specifications/itu/x690.md#11-5",
        "https://www.rfc-editor.org/rfc/rfc8017#appendix-A.2.3",
    ],
    kind: LabelKind::BerNotDer,
    visibility: Visibility::Schema,
};
pub(super) const UNIQUE_ID_PRESENT: Label = Label {
    id: "pki.unique-id.present",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.8"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(super) const UNIQUE_ID_V1: Label = Label {
    id: "pki.unique-id.v1",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.8"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

fn context(number: u32, constructed: bool) -> Tag {
    Tag {
        class: Class::ContextSpecific,
        constructed,
        number,
    }
}

/// The `version` of a TBSCertificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Version {
    /// v1, the DEFAULT: the field is omitted.
    V1,
    /// v1 encoded although it is the DEFAULT, labeled
    /// `pki.version.v1-explicit`.
    V1Explicit,
    /// v2.
    V2,
    /// v3.
    V3,
    /// Any INTEGER, inside `[0] EXPLICIT`; the INTEGER 0 is labeled
    /// `pki.version.v1-explicit` and a value above 2 `pki.version.unknown`.
    Other(Node),
}

/// A certificate extension.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Extension {
    /// The `extnID` arcs.
    pub oid: Vec<u64>,
    /// The `critical` flag; FALSE is the DEFAULT and is omitted.
    pub critical: bool,
    /// The extension value, whose DER is the contents of `extnValue`. A
    /// [`Body::Raw`] node puts arbitrary octets there.
    pub value: Node,
}

impl Extension {
    /// An extension whose `extnValue` holds the DER of `value`.
    pub fn new(oid: &[u64], critical: bool, value: Node) -> Self {
        Self {
            oid: oid.to_vec(),
            critical,
            value,
        }
    }

    /// An extension whose `extnValue` holds `contents` as they are, valid
    /// DER or not.
    pub fn raw(oid: &[u64], critical: bool, contents: Vec<u8>) -> Self {
        let value = Node::new(context(0, false), Body::Raw(contents));
        Self::new(oid, critical, value)
    }

    /// The `Extension` SEQUENCE. The labels of the value tree are carried
    /// by the `extnValue` OCTET STRING, as the value is encoded into it.
    ///
    /// # Errors
    ///
    /// [`EncodeError`] if the value cannot be encoded.
    pub fn to_node(&self) -> Result<Node, EncodeError> {
        self.build(boolean(false), false)
    }

    /// Like [`Extension::to_node`], but a FALSE `critical` is encoded
    /// although it is the DEFAULT, labeled `pki.extension.critical-false-explicit`.
    /// Has no effect on a critical extension.
    ///
    /// # Errors
    ///
    /// [`EncodeError`] if the value cannot be encoded.
    pub fn to_node_with_explicit_false(&self) -> Result<Node, EncodeError> {
        let mut flag = boolean(false);
        flag.content_labels.push(CRITICAL_FALSE_EXPLICIT);
        self.build(flag, true)
    }

    fn build(&self, false_flag: Node, write_false: bool) -> Result<Node, EncodeError> {
        let value = extn_value(&self.value)?;
        let mut children = vec![oid(&self.oid)];
        if self.critical {
            children.push(boolean(true));
        } else if write_false {
            children.push(false_flag);
        }
        children.push(value);
        Ok(sequence(children))
    }
}

/// The `extnValue` OCTET STRING whose contents are the encoding of
/// `value`, carrying the labels of the value tree.
///
/// # Errors
///
/// [`EncodeError`] if the value cannot be encoded.
pub(super) fn extn_value(value: &Node) -> Result<Node, EncodeError> {
    let mut node = octet_string(&encode(value, &EncodeLimits::default())?);
    // The reader cannot look into an OCTET STRING, so the labels of the
    // value tree are Schema labels on the extnValue whatever they are
    // inside it.
    node.content_labels
        .extend(collect_labels(value).into_iter().map(|(_, mut l)| {
            l.visibility = Visibility::Schema;
            l
        }));
    Ok(node)
}

/// The fields of a TBSCertificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tbs {
    /// `version`.
    pub version: Version,
    /// `serialNumber`.
    pub serial: Node,
    /// `signature`, which must equal the `signatureAlgorithm` of the
    /// certificate.
    pub signature: Node,
    /// `issuer`.
    pub issuer: Node,
    /// `validity`.
    pub validity: Node,
    /// `subject`.
    pub subject: Node,
    /// `subjectPublicKeyInfo`.
    pub spki: Node,
    /// `issuerUniqueID`, `[1] IMPLICIT BIT STRING`, see [`unique_id`].
    pub issuer_unique_id: Option<Node>,
    /// `subjectUniqueID`, `[2] IMPLICIT BIT STRING`, see [`unique_id`].
    pub subject_unique_id: Option<Node>,
    /// The `Extension`s in order, omitted from the encoding when empty.
    pub extensions: Vec<Node>,
}

/// A `[number] IMPLICIT UniqueIdentifier` of `bits` whole octets, for
/// [`Tbs::issuer_unique_id`] (number 1) and [`Tbs::subject_unique_id`] (2).
pub fn unique_id(number: u32, bits: &[u8]) -> Node {
    implicit(context(number, false), bit_string(bits, 0))
}

impl Tbs {
    /// A v3 TBSCertificate without extensions or unique identifiers.
    pub fn new(
        signature: Node,
        serial: Node,
        issuer: Node,
        validity: Node,
        subject: Node,
        spki: Node,
    ) -> Self {
        Self {
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.1
            //= type=implementation
            //# At a minimum, conforming implementations MUST recognize version 3
            //# certificates.
            version: Version::V3,
            serial,
            signature,
            issuer,
            validity,
            subject,
            spki,
            issuer_unique_id: None,
            subject_unique_id: None,
            extensions: Vec::new(),
        }
    }

    /// The index of the `signature` field among the children of the
    /// SEQUENCE that [`Tbs::to_node`] builds.
    pub fn signature_index(&self) -> usize {
        if self.version == Version::V1 { 1 } else { 2 }
    }

    /// Whether the version field says v3: [`Version::V3`], or
    /// [`Version::Other`] holding the INTEGER 2.
    fn is_v3(&self) -> bool {
        match &self.version {
            Version::V3 => true,
            Version::Other(node) => {
                node.tag.class == Class::Universal
                    && !node.tag.constructed
                    && node.tag.number == 2
                    && matches!(&node.body, Body::Primitive(contents) if contents == &[2])
            }
            Version::V1 | Version::V1Explicit | Version::V2 => false,
        }
    }

    /// The TBSCertificate SEQUENCE.
    ///
    /// Labels added here: `pki.version.not-v3-with-extensions` on the
    /// `[3]` node when the version is not v3 and there are extensions
    /// (also for a [`Version::Other`] that is not the INTEGER 2);
    /// `pki.version.v1-explicit` on the version when it is written as the
    /// INTEGER 0, whether by [`Version::V1Explicit`] or [`Version::Other`];
    /// `pki.version.unknown` on a [`Version::Other`] above 2;
    /// `pki.extension.duplicate` on every extension whose OID an earlier
    /// one has; `pki.unique-id.present` on each unique identifier, and
    /// `pki.unique-id.v1` on it too when the version is 1.
    pub fn to_node(&self) -> Node {
        let mut children = Vec::new();
        let version = match &self.version {
            Version::V1 => None,
            Version::V1Explicit => {
                let mut zero = integer_u64(0);
                zero.content_labels.push(V1_EXPLICIT);
                Some(zero)
            }
            Version::V2 => Some(integer_u64(1)),
            Version::V3 => Some(integer_u64(2)),
            Version::Other(node) => {
                let mut node = node.clone();
                if is_integer_zero(&node) && !node.content_labels.contains(&V1_EXPLICIT) {
                    node.content_labels.push(V1_EXPLICIT);
                }
                if is_unknown_version(&node) && !node.content_labels.contains(&UNKNOWN_VERSION) {
                    node.content_labels.push(UNKNOWN_VERSION);
                }
                Some(node)
            }
        };
        let is_v1 = match &self.version {
            Version::V1 | Version::V1Explicit => true,
            Version::Other(node) => is_integer_zero(node),
            Version::V2 | Version::V3 => false,
        };
        if let Some(version) = version {
            children.push(explicit(context(0, true), version));
        }
        children.extend([
            self.serial.clone(),
            self.signature.clone(),
            self.issuer.clone(),
            self.validity.clone(),
            self.subject.clone(),
            self.spki.clone(),
        ]);
        for unique in [&self.issuer_unique_id, &self.subject_unique_id]
            .into_iter()
            .flatten()
        {
            let mut unique = unique.clone();
            unique.content_labels.push(UNIQUE_ID_PRESENT);
            if is_v1 {
                //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.8
                //= type=implementation
                //# These fields MUST only appear if the version is 2 or 3 (Section
                //# 4.1.2.1).  These fields MUST NOT appear if the version is 1.
                unique.content_labels.push(UNIQUE_ID_V1);
            }
            children.push(unique);
        }
        if !self.extensions.is_empty() {
            let mut seen: Vec<Vec<u8>> = Vec::new();
            let mut list = Vec::new();
            for extension in &self.extensions {
                let mut extension = extension.clone();
                if let Some(id) = extension_id(&extension).map(<[u8]>::to_vec) {
                    if seen.contains(&id) {
                        extension.content_labels.push(EXTENSION_DUPLICATE);
                    }
                    seen.push(id);
                }
                list.push(extension);
            }
            let mut wrapped = explicit(context(3, true), sequence(list));
            if !self.is_v3() {
                wrapped.content_labels.push(NOT_V3_WITH_EXTENSIONS);
            }
            children.push(wrapped);
        }
        sequence(children)
    }
}

/// Whether the INTEGER contents octets `contents` are a version that
/// RFC 5280 does not define: not negative and above 2.
pub(super) fn is_unknown_version_value(contents: &[u8]) -> bool {
    contents.first().is_some_and(|first| first & 0x80 == 0) && !matches!(contents, [0..=2])
}

/// Whether `node` is an INTEGER that is a version above v3.
fn is_unknown_version(node: &Node) -> bool {
    node.tag.class == Class::Universal
        && !node.tag.constructed
        && node.tag.number == 2
        && matches!(&node.body, Body::Primitive(contents) if is_unknown_version_value(contents))
}

/// Whether `node` is the INTEGER 0, the DEFAULT version.
fn is_integer_zero(node: &Node) -> bool {
    node.tag.class == Class::Universal
        && !node.tag.constructed
        && node.tag.number == 2
        && matches!(&node.body, Body::Primitive(contents) if contents == &[0])
}

/// The contents octets of the `extnID` of an `Extension` node.
fn extension_id(extension: &Node) -> Option<&[u8]> {
    let Body::Constructed(children) = &extension.body else {
        return None;
    };
    match &children.first()?.body {
        Body::Primitive(contents) => Some(contents),
        _ => None,
    }
}

/// The Certificate SEQUENCE of `tbs`, signed by `signer` last: the TBS is
/// encoded once, those exact bytes are signed, and the result is
/// `SEQUENCE { tbs, signatureAlgorithm, BIT STRING signature }`. The
/// `signatureAlgorithm` is the signer's; see [`assemble_with`] to choose it.
/// `signature_index` is the index of the TBS's `signature` field among its
/// children, [`Tbs::signature_index`].
///
/// The children of the result are, as paths, `[0]` the TBS, `[1]` the
/// algorithm and `[2]` the signature value.
///
/// # Errors
///
/// [`SignError`] if the TBS cannot be encoded or the signer fails.
pub fn assemble(tbs: Node, signature_index: usize, signer: &dyn Signer) -> Result<Node, SignError> {
    assemble_with(tbs, signature_index, signer.signature_algorithm(), signer)
}

/// Like [`assemble`] with `algorithm` as the `signatureAlgorithm`. If it
/// says something else than the TBS's `signature` field (another OID or
/// other parameters, after the reader has read both, with absent
/// parameters the same as NULL), `algorithm` gets the label
/// `pki.algorithm.mismatch`; if it says something else than the algorithm
/// of `signer`, which made the signature,
/// `pki.signature.algorithm-not-signer`. A framing deviation of an
/// identical value keeps only its own label.
///
/// # Errors
///
/// [`SignError`] if the TBS cannot be encoded or the signer fails.
pub fn assemble_with(
    tbs: Node,
    signature_index: usize,
    algorithm: Node,
    signer: &dyn Signer,
) -> Result<Node, SignError> {
    //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1
    //= type=implementation
    //# For signature
    //# calculation, the data that is to be signed is encoded using the ASN.1
    //# distinguished encoding rules (DER) [X.690].
    //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.1.3
    //= type=implementation
    //# The ASN.1 DER encoded
    //# tbsCertificate is used as the input to the signature function.
    let bytes = encode_tbs(&tbs)?;
    let signature = signer.sign(&bytes)?;
    let mut certificate = sequence(vec![tbs, algorithm, bit_string(&signature, 0)]);
    label_algorithm(&mut certificate, signature_index, signer);
    Ok(certificate)
}

fn encode_tbs(node: &Node) -> Result<Vec<u8>, SignError> {
    encode(node, &EncodeLimits::default()).map_err(|e| SignError::Failed(e.to_string()))
}

/// Sets the labels that compare the `signatureAlgorithm` of `certificate`
/// with the `signature` field of its TBS (at `signature_index`) and with
/// the algorithm of `signer`, from the current trees: each label is
/// removed first, then added again if it applies.
fn label_algorithm(certificate: &mut Node, signature_index: usize, signer: &dyn Signer) {
    let Body::Constructed(children) = &mut certificate.body else {
        return;
    };
    let [tbs, algorithm, _] = children.as_mut_slice() else {
        return;
    };
    algorithm
        .content_labels
        .retain(|l| *l != ALGORITHM_MISMATCH && *l != ALGORITHM_NOT_SIGNER);
    let field = match &tbs.body {
        Body::Constructed(fields) => fields.get(signature_index),
        _ => None,
    };
    if field.is_some_and(|field| !same_algorithm(field, algorithm)) {
        algorithm.content_labels.push(ALGORITHM_MISMATCH);
    }
    if !same_algorithm(&signer.signature_algorithm(), algorithm) {
        algorithm.content_labels.push(ALGORITHM_NOT_SIGNER);
    }
}

/// The OID arcs and the encoded parameters of an AlgorithmIdentifier.
type AlgorithmValue = (Vec<Option<u128>>, Option<Vec<u8>>);

/// The value of an AlgorithmIdentifier as the reader
/// finds them in its encoding, with the framing and the labels left out and
/// absent parameters the same as NULL (RFC 4055, 2.1 and 5). `None` if the
/// bytes do not read as a SEQUENCE that starts with an OID.
fn algorithm_value(node: &Node) -> Option<AlgorithmValue> {
    fn plain(node: &mut Node) {
        node.encoding = Encoding::default();
        node.content_labels.clear();
        if let Body::Constructed(children) = &mut node.body {
            children.iter_mut().for_each(plain);
        }
    }
    let bytes = encode_tbs(node).ok()?;
    let read = parse(&bytes, Limits::default()).ok()?.to_node()?;
    let Body::Constructed(children) = &read.body else {
        return None;
    };
    let universal = |n: &Node, number| n.tag.class == Class::Universal && n.tag.number == number;
    let (first, rest) = children.split_first()?;
    let Body::Primitive(oid) = &first.body else {
        return None;
    };
    if !universal(&read, 16) || !universal(first, 6) {
        return None;
    }
    let mut parameters: Vec<Node> = rest.to_vec();
    parameters.iter_mut().for_each(plain);
    let absent = match parameters.as_slice() {
        [] => true,
        [only] => universal(only, 5) && matches!(&only.body, Body::Primitive(c) if c.is_empty()),
        _ => false,
    };
    let encoded = parameters
        .iter()
        .map(encode_tbs)
        .collect::<Result<Vec<_>, _>>()
        .ok()?
        .concat();
    Some((decode_oid(oid).arcs, (!absent).then_some(encoded)))
}

/// Whether two AlgorithmIdentifiers say the same, whatever the framing of
/// their encodings. Identifiers that do not read as one are the same only
/// if their encodings are.
pub(super) fn same_algorithm(a: &Node, b: &Node) -> bool {
    match (algorithm_value(a), algorithm_value(b)) {
        (Some(x), Some(y)) => x == y,
        _ => encode_tbs(a).ok() == encode_tbs(b).ok(),
    }
}

/// Replaces the signature value of the assembled `certificate` with a
/// signature of its current TBS by `signer`, which undoes the label
/// `pki.signature.stale`. The `signatureAlgorithm` is left as it is, and
/// its labels `pki.algorithm.mismatch` and
/// `pki.signature.algorithm-not-signer` are set again for the current TBS
/// and signer.
///
/// # Errors
///
/// [`SignError`] if `certificate` is not a three-child SEQUENCE, the TBS
/// cannot be encoded or the signer fails.
pub fn resign(
    certificate: &mut Node,
    signature_index: usize,
    signer: &dyn Signer,
) -> Result<(), SignError> {
    let Body::Constructed(children) = &mut certificate.body else {
        return Err(SignError::Failed("not a certificate".to_owned()));
    };
    let [tbs, _, value] = children.as_mut_slice() else {
        return Err(SignError::Failed("not a certificate".to_owned()));
    };
    let signature = signer.sign(&encode_tbs(tbs)?)?;
    *value = bit_string(&signature, 0);
    label_algorithm(certificate, signature_index, signer);
    Ok(())
}

/// The data octets of a BIT STRING node, without the unused-bits octets,
/// across the segments of a constructed one; `None` if a part is raw.
pub(super) fn signature_octets(node: &Node) -> Option<Vec<u8>> {
    match &node.body {
        Body::Primitive(contents) => contents.split_first().map(|(_, data)| data.to_vec()),
        Body::Constructed(segments) => {
            let mut out = Vec::new();
            for segment in segments {
                out.extend(signature_octets(segment)?);
            }
            Some(out)
        }
        Body::Raw(_) => None,
    }
}

/// Applies `change` to the node at `path` of an assembled `certificate`
/// without signing again. The tree encodes afresh, so the change shows in
/// the next encoding.
///
/// The signature value gets the label `pki.signature.stale` if the data
/// octets of the BIT STRING at `[2]` (what a reader takes as the
/// signature, whatever the framing, the unused-bits octet or the segments)
/// are not what they were before `change`, or the encoding of the TBS is
/// not what it was before `change`, since the signature no longer covers
/// the bytes; a change to the algorithm `[1]` alone, or a change of the
/// framing of the signature value that keeps its octets, leaves it as it
/// was. The label
/// stays until [`resign`], even if a later change restores the bytes that
/// were signed: the tree does not keep them, so it cannot tell. The labels of
/// the algorithm, `pki.algorithm.mismatch` against the TBS's `signature`
/// field (at `signature_index`) and `pki.signature.algorithm-not-signer`
/// against `signer`, are set again from the changed tree. `signature_index`
/// is the index of the TBS's `signature` field in the tree after `change`,
/// so a change of the version that moves it needs the new index.
///
/// The labels that [`Tbs::to_node`] derives from the fields of a [`Tbs`]
/// (`pki.extension.duplicate`, `pki.version.not-v3-with-extensions`, the
/// unique identifier labels, `pki.version.v1-explicit`) are not derived
/// again: a change that makes an extension repeat, or turns the version
/// into v1, carries no such label unless `change` adds it.
///
/// # Errors
///
/// [`ViolationError::NotApplicable`] if `certificate` is not a three-child
/// SEQUENCE, or `path` is empty, leaves the tree or does not start at one
/// of the three children.
pub fn deviate_signed(
    certificate: &mut Node,
    signature_index: usize,
    signer: &dyn Signer,
    path: &Path,
    change: impl FnOnce(&mut Node),
) -> Result<(), ViolationError> {
    let in_certificate = path.0.first().is_some_and(|&i| i < 3);
    let three = matches!(&certificate.body, Body::Constructed(c) if c.len() == 3);
    if !in_certificate || !three {
        return Err(ViolationError::NotApplicable);
    }
    let tbs_bytes = |certificate: &Node| match &certificate.body {
        Body::Constructed(children) => children.first().and_then(|tbs| encode_tbs(tbs).ok()),
        _ => None,
    };
    let signature_of = |certificate: &Node| match &certificate.body {
        Body::Constructed(children) => children.get(2).map(signature_octets),
        _ => None,
    };
    let before = (tbs_bytes(certificate), signature_of(certificate));
    change(node_at_mut(certificate, path).ok_or(ViolationError::NotApplicable)?);
    let stale = (tbs_bytes(certificate), signature_of(certificate)) != before;
    if let Body::Constructed(children) = &mut certificate.body
        && let Some(value) = children.get_mut(2)
        && stale
        && !value.content_labels.contains(&SIGNATURE_STALE)
    {
        value.content_labels.push(SIGNATURE_STALE);
    }
    label_algorithm(certificate, signature_index, signer);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asn1::{
        LengthForm, Limits, Path, check_default_absent, collect_labels, encode, node_at, null,
        parse,
    };

    const ED25519: &[u64] = &[1, 3, 101, 112];
    const TEST_EXTENSION: &[u64] = &[1, 3, 6, 1, 4, 1, 32473, 1];

    fn der(node: &Node) -> Vec<u8> {
        encode(node, &EncodeLimits::default()).expect("encodes")
    }

    fn tbs() -> Tbs {
        Tbs::new(
            sequence(vec![oid(ED25519)]),
            integer_u64(7),
            sequence(Vec::new()),
            sequence(Vec::new()),
            sequence(Vec::new()),
            sequence(Vec::new()),
        )
    }

    fn extension(oid: &[u64]) -> Node {
        Extension::new(oid, false, octet_string(b"x"))
            .to_node()
            .expect("encodes")
    }

    fn ids(node: &Node) -> Vec<&'static str> {
        collect_labels(node).iter().map(|(_, l)| l.id).collect()
    }

    fn child(node: &Node, index: usize) -> &Node {
        node_at(node, &Path(vec![index])).expect("a child")
    }

    #[test]
    fn a_v3_tbs_has_the_fields_in_order_and_no_labels() {
        let node = tbs().to_node();
        assert!(ids(&node).is_empty());
        let Body::Constructed(children) = &node.body else {
            panic!("a SEQUENCE");
        };
        assert_eq!(children.len(), 7);
        assert_eq!(der(&children[0]), [0xa0, 0x03, 0x02, 0x01, 0x02]);
        assert_eq!(der(&children[1]), [0x02, 0x01, 0x07]);
        assert_eq!(tbs().signature_index(), 2);
    }

    #[test]
    fn v1_omits_the_version_and_v2_writes_one() {
        let mut t = tbs();
        t.version = Version::V1;
        let node = t.to_node();
        assert_eq!(der(child(&node, 0)), [0x02, 0x01, 0x07]);
        assert_eq!(t.signature_index(), 1);
        t.version = Version::V2;
        assert_eq!(der(child(&t.to_node(), 0)), [0xa0, 0x03, 0x02, 0x01, 0x01]);
    }

    #[test]
    fn extensions_are_wrapped_in_context_tag_3_and_omitted_when_empty() {
        let mut t = tbs();
        assert_eq!(collect_len(&t.to_node()), 7);
        t.extensions = vec![extension(TEST_EXTENSION)];
        let node = t.to_node();
        assert_eq!(collect_len(&node), 8);
        let wrapped = der(child(&node, 7));
        assert_eq!(wrapped[0], 0xa3);
        assert_eq!(wrapped[2], 0x30);
        assert!(ids(&node).is_empty());
    }

    fn collect_len(node: &Node) -> usize {
        match &node.body {
            Body::Constructed(c) => c.len(),
            _ => 0,
        }
    }

    #[test]
    fn version_labels_when_v1_explicit() {
        //~ .duvet/specifications/itu/x690.md#11-5
        //~ type=test
        //% The encoding of a set value or sequence value shall not include an encoding for any component value which is equal to its
        //% default value.
        let mut t = tbs();
        t.version = Version::V1Explicit;
        let node = t.to_node();
        assert_eq!(ids(&node), ["pki.version.v1-explicit"]);
        assert_eq!(der(child(&node, 0)), [0xa0, 0x03, 0x02, 0x01, 0x00]);
        // The generic checker finds the same fault in the bytes.
        assert_eq!(
            check_default_absent(child(&node, 0), &[0xa0, 0x03, 0x02, 0x01, 0x00]).len(),
            1
        );
    }

    #[test]
    fn an_other_version_of_integer_zero_is_labeled_like_v1_explicit() {
        //~ .duvet/specifications/itu/x690.md#11-5
        //~ type=test
        //% The encoding of a set value or sequence value shall not include an encoding for any component value which is equal to its
        //% default value.
        let mut t = tbs();
        t.version = Version::Other(integer_u64(0));
        assert_eq!(ids(&t.to_node()), ["pki.version.v1-explicit"]);
        for other in [integer_u64(1), integer_u64(2), null()] {
            t.version = Version::Other(other);
            assert!(ids(&t.to_node()).is_empty());
        }
        for unknown in [3, 255, 256] {
            t.version = Version::Other(integer_u64(unknown));
            assert_eq!(ids(&t.to_node()), ["pki.version.unknown"], "{unknown}");
        }
        let mut already = integer_u64(0);
        already.content_labels.push(V1_EXPLICIT);
        t.version = Version::Other(already);
        assert_eq!(ids(&t.to_node()), ["pki.version.v1-explicit"]);
    }

    #[test]
    fn unique_identifiers_on_a_v1_certificate_are_labeled() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.8
        //= type=test
        //# These fields MUST only appear if the version is 2 or 3 (Section
        //# 4.1.2.1).  These fields MUST NOT appear if the version is 1.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1
        //= type=test
        //# issuerUniqueID  [1]  IMPLICIT UniqueIdentifier OPTIONAL,
        //# -- If present, version MUST be v2 or v3
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1
        //= type=test
        //# subjectUniqueID [2]  IMPLICIT UniqueIdentifier OPTIONAL,
        //# -- If present, version MUST be v2 or v3
        for (version, v1) in [
            (Version::V1, true),
            (Version::V1Explicit, true),
            (Version::Other(integer_u64(0)), true),
            (Version::V2, false),
            (Version::V3, false),
            (Version::Other(integer_u64(2)), false),
        ] {
            let mut t = tbs();
            t.version = version.clone();
            t.subject_unique_id = Some(unique_id(2, &[0x01]));
            let found: Vec<_> = ids(&t.to_node())
                .into_iter()
                .filter(|id| id.starts_with("pki.unique-id"))
                .collect();
            let want: &[&str] = if v1 {
                &["pki.unique-id.present", "pki.unique-id.v1"]
            } else {
                &["pki.unique-id.present"]
            };
            assert_eq!(found, want, "{version:?}");
        }
    }

    #[test]
    fn extension_value_labels_are_schema_labels_on_the_extn_value() {
        // A value whose own framing is non-minimal carries a Bytes label
        // that the reader cannot see through the OCTET STRING around it.
        let mut value = octet_string(b"x");
        value.encoding.length = LengthForm::Long { octets: 1 };
        let labels = collect_labels(&value);
        assert_eq!(labels.len(), 1);
        assert_eq!(labels[0].1.visibility, Visibility::Bytes);
        let node = Extension::new(&[2, 5, 29, 19], false, value)
            .to_node()
            .expect("encodes");
        let copied = collect_labels(&node);
        assert_eq!(copied.len(), 1);
        assert_eq!(copied[0].1.id, labels[0].1.id);
        assert_eq!(copied[0].1.kind, labels[0].1.kind);
        assert_eq!(copied[0].1.clause, labels[0].1.clause);
        assert_eq!(copied[0].1.visibility, Visibility::Schema);
        assert_eq!(copied[0].0, Path(vec![1]));
    }

    #[test]
    fn extensions_with_a_version_below_3_are_labeled_once() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.1
        //= type=test
        //# When
        //# extensions are used, as expected in this profile, version MUST be 3
        //# (value is 2).
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.9
        //= type=test
        //# This field MUST only appear if the version is 3 (Section 4.1.2.1).
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1
        //= type=test
        //# subjectUniqueID [2]  IMPLICIT UniqueIdentifier OPTIONAL,
        //# -- If present, version MUST be v2 or v3
        for version in [Version::V1, Version::V1Explicit, Version::V2] {
            let mut t = tbs();
            t.version = version.clone();
            t.extensions = vec![extension(TEST_EXTENSION)];
            let found = ids(&t.to_node());
            assert_eq!(
                found
                    .iter()
                    .filter(|id| id.ends_with("not-v3-with-extensions"))
                    .count(),
                1,
                "{version:?}"
            );
        }
        let mut t = tbs();
        t.version = Version::V2;
        assert!(ids(&t.to_node()).is_empty(), "no extensions, no label");
        // Any other version value is not v3 either, and INTEGER 2 is.
        for (other, labeled) in [
            (integer_u64(0), true),
            (integer_u64(1), true),
            (integer_u64(2), false),
            (integer_u64(3), true),
            (null(), true),
        ] {
            let mut t = tbs();
            t.version = Version::Other(other.clone());
            t.extensions = vec![extension(TEST_EXTENSION)];
            let count = ids(&t.to_node())
                .iter()
                .filter(|id| id.ends_with("not-v3-with-extensions"))
                .count();
            assert_eq!(count, usize::from(labeled), "{other:?}");
        }
    }

    #[test]
    fn a_repeated_extension_is_labeled_on_the_later_one() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2
        //= type=test
        //# A certificate MUST NOT include more
        //# than one instance of a particular extension.
        let mut t = tbs();
        t.extensions = vec![
            extension(TEST_EXTENSION),
            extension(&[1, 3, 6, 1, 4, 1, 32473, 2]),
            extension(TEST_EXTENSION),
        ];
        let node = t.to_node();
        let labels = collect_labels(&node);
        assert_eq!(labels.len(), 1);
        assert_eq!(labels[0].1.id, "pki.extension.duplicate");
        assert_eq!(labels[0].0, Path(vec![7, 0, 2]));
    }

    #[test]
    fn unique_identifiers_are_context_tagged_bit_strings_with_a_label() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.8
        //= type=test
        //# CAs conforming to this profile MUST NOT generate
        //# certificates with unique identifiers.
        let mut t = tbs();
        t.issuer_unique_id = Some(unique_id(1, &[0xab]));
        t.subject_unique_id = Some(unique_id(2, &[0xcd, 0xef]));
        let node = t.to_node();
        assert_eq!(ids(&node), ["pki.unique-id.present"; 2]);
        assert_eq!(der(child(&node, 7)), [0x81, 0x02, 0x00, 0xab]);
        assert_eq!(der(child(&node, 8)), [0x82, 0x03, 0x00, 0xcd, 0xef]);
    }

    #[test]
    fn an_extension_encodes_its_value_into_an_octet_string() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2
        //= type=implementation
        //# the OID appears as the field
        //# extnID and the corresponding ASN.1 DER encoded structure is the value
        //# of the octet string extnValue.
        let e = Extension::new(&[2, 5, 29, 19], true, sequence(Vec::new()));
        assert_eq!(
            der(&e.to_node().unwrap()),
            [
                0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30, 0x00
            ]
        );
        let e = Extension::new(&[2, 5, 29, 19], false, sequence(Vec::new()));
        let bytes = der(&e.to_node().unwrap());
        assert_eq!(
            bytes,
            [
                0x30, 0x09, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x04, 0x02, 0x30, 0x00
            ]
        );
        parse(&bytes, Limits::default()).expect("parses");
    }

    #[test]
    fn critical_false_can_be_written_out_with_a_label() {
        //~ .duvet/specifications/itu/x690.md#11-5
        //~ type=test
        //% The encoding of a set value or sequence value shall not include an encoding for any component value which is equal to its
        //% default value.
        let e = Extension::new(&[2, 5, 29, 19], false, sequence(Vec::new()));
        let node = e.to_node_with_explicit_false().unwrap();
        assert_eq!(ids(&node), ["pki.extension.critical-false-explicit"]);
        assert_eq!(
            der(&node),
            [
                0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0x00, 0x04, 0x02, 0x30, 0x00
            ]
        );
        let critical = Extension::new(&[2, 5, 29, 19], true, sequence(Vec::new()));
        assert!(ids(&critical.to_node_with_explicit_false().unwrap()).is_empty());
    }

    #[test]
    fn raw_extensions_carry_their_octets_unchecked() {
        let e = Extension::raw(&[1, 3, 6, 1, 4, 1, 32473, 1], false, vec![0xff, 0x00, 0x13]);
        let bytes = der(&e.to_node().unwrap());
        assert_eq!(bytes[bytes.len() - 5..], [0x04, 0x03, 0xff, 0x00, 0x13]);
    }

    #[test]
    fn labels_of_the_value_tree_are_kept_on_the_octet_string() {
        let mut value = sequence(Vec::new());
        value.content_labels.push(UNIQUE_ID_PRESENT);
        let node = Extension::new(&[2, 5, 29, 19], false, value)
            .to_node()
            .unwrap();
        assert_eq!(ids(&node), ["pki.unique-id.present"]);
    }
}

#[cfg(all(test, feature = "ed25519"))]
mod signing_tests {
    use super::super::{Ed25519Signer, Signer};
    use super::*;
    use crate::asn1::{LengthForm, Limits, node_at, parse};
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    fn signer() -> Ed25519Signer {
        Ed25519Signer::from_secret(&[7; 32])
    }

    fn tbs(signer: &Ed25519Signer) -> Tbs {
        Tbs::new(
            signer.signature_algorithm(),
            integer_u64(1),
            sequence(Vec::new()),
            sequence(Vec::new()),
            sequence(Vec::new()),
            signer.subject_public_key_info(),
        )
    }

    fn der(node: &Node) -> Vec<u8> {
        encode(node, &EncodeLimits::default()).expect("encodes")
    }

    fn ids(node: &Node) -> Vec<&'static str> {
        collect_labels(node).iter().map(|(_, l)| l.id).collect()
    }

    /// The TBS bytes, as emitted, and the signature, of an encoded
    /// certificate; the signature verifies if it covers those bytes.
    fn verifies(signer: &Ed25519Signer, certificate: &[u8]) -> bool {
        let parsed = parse(certificate, Limits::default()).expect("parses");
        let root = parsed.node(parsed.roots()[0]).expect("a root");
        let [tbs, _, value] = parsed.children(root) else {
            panic!("three children");
        };
        let tbs = parsed.tlv_bytes(parsed.node(*tbs).unwrap());
        let value = parsed.node(*value).unwrap();
        let bits = parsed.bytes(&value.contents);
        assert_eq!(bits[0], 0, "no unused bits");
        let Ok(signature) = Signature::from_slice(&bits[1..]) else {
            return false;
        };
        let key = VerifyingKey::from_bytes(&signer.public_key()).unwrap();
        key.verify(tbs, &signature).is_ok()
    }

    #[test]
    fn assemble_signs_the_exact_tbs_bytes_and_repeats_the_algorithm() {
        let signer = signer();
        let tbs = tbs(&signer).to_node();
        let certificate = assemble(tbs.clone(), 2, &signer).unwrap();
        assert!(ids(&certificate).is_empty());
        let bytes = der(&certificate);
        assert!(verifies(&signer, &bytes));
        // The same TBS signs to the same certificate: the signature is
        // deterministic and covers nothing but the TBS encoding.
        assert_eq!(der(&assemble(tbs.clone(), 2, &signer).unwrap()), bytes);
        let parsed = parse(&bytes, Limits::default()).unwrap();
        assert!(parsed.nodes().iter().all(|n| n.facts.is_empty()));
        let (inner, outer) = (
            node_at(&certificate, &Path(vec![0, 2])).unwrap(),
            node_at(&certificate, &Path(vec![1])).unwrap(),
        );
        assert_eq!(der(inner), der(outer));
    }

    #[test]
    fn a_different_outer_algorithm_is_labeled_as_a_mismatch() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.1.2
        //= type=test
        //# This field MUST contain the same algorithm identifier as the
        //# signature field in the sequence tbsCertificate
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.3
        //= type=test
        //# This field MUST contain the same algorithm identifier as the
        //# signatureAlgorithm field in the sequence Certificate
        let signer = signer();
        let other = sequence(vec![oid(&[1, 2, 840, 113_549, 1, 1, 11])]);
        let certificate = assemble_with(tbs(&signer).to_node(), 2, other, &signer).unwrap();
        assert_eq!(
            ids(&certificate),
            [
                "pki.algorithm.mismatch",
                "pki.signature.algorithm-not-signer"
            ]
        );
        assert_eq!(collect_labels(&certificate)[0].0, Path(vec![1]));
        // A v1 TBS has the field one place earlier.
        let mut t = tbs(&signer);
        t.version = Version::V1;
        let same = assemble(t.to_node(), t.signature_index(), &signer).unwrap();
        assert!(ids(&same).is_empty());
        t.signature = sequence(Vec::new());
        let differs = assemble(t.to_node(), t.signature_index(), &signer).unwrap();
        assert_eq!(ids(&differs), ["pki.algorithm.mismatch"]);
    }

    #[test]
    fn deviating_after_signing_leaves_a_stale_labeled_signature() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.1.3
        //= type=test
        //# The ASN.1 DER encoded
        //# tbsCertificate is used as the input to the signature function.
        let signer = signer();
        let mut certificate = assemble(tbs(&signer).to_node(), 2, &signer).unwrap();
        deviate_signed(&mut certificate, 2, &signer, &Path(vec![0, 1]), |n| {
            *n = integer_u64(2);
        })
        .unwrap();
        assert_eq!(ids(&certificate), ["pki.signature.stale"]);
        assert_eq!(collect_labels(&certificate)[0].0, Path(vec![2]));
        let stale = der(&certificate);
        assert!(!verifies(&signer, &stale));
        // A second deviation does not repeat the label.
        deviate_signed(&mut certificate, 2, &signer, &Path(vec![0, 1]), |n| {
            *n = integer_u64(3);
        })
        .unwrap();
        assert_eq!(ids(&certificate), ["pki.signature.stale"]);

        resign(&mut certificate, 2, &signer).unwrap();
        assert!(ids(&certificate).is_empty());
        let fresh = der(&certificate);
        assert_ne!(fresh, stale);
        assert!(verifies(&signer, &fresh));
    }

    #[test]
    fn deviating_the_signature_value_or_the_tbs_is_stale() {
        let signer = signer();
        for path in [vec![2], vec![0, 1], vec![0, 2]] {
            let mut certificate = assemble(tbs(&signer).to_node(), 2, &signer).unwrap();
            deviate_signed(&mut certificate, 2, &signer, &Path(path), |n| {
                n.content_labels.clear();
                n.body = Body::Primitive(vec![0, 1]);
            })
            .unwrap();
            assert!(ids(&certificate).contains(&"pki.signature.stale"));
        }
    }

    #[test]
    fn a_framing_change_of_the_signature_value_is_not_stale() {
        let signer = signer();
        let mut certificate = assemble(tbs(&signer).to_node(), 2, &signer).unwrap();
        deviate_signed(&mut certificate, 2, &signer, &Path(vec![2]), |n| {
            n.encoding.length = LengthForm::Long { octets: 3 };
        })
        .unwrap();
        assert!(!ids(&certificate).contains(&"pki.signature.stale"));
        let Body::Constructed(children) = &mut certificate.body else {
            panic!("a SEQUENCE");
        };
        let before = signature_octets(&children[2]).unwrap();
        // Two segments carry the same data octets.
        let Body::Primitive(contents) = children[2].body.clone() else {
            panic!("primitive");
        };
        let (first, second) = contents[1..].split_at(10);
        let segment = |data: &[u8]| bit_string(data, 0);
        deviate_signed(&mut certificate, 2, &signer, &Path(vec![2]), |n| {
            n.body = Body::Constructed(vec![segment(first), segment(second)]);
        })
        .unwrap();
        assert!(!ids(&certificate).contains(&"pki.signature.stale"));
        let Body::Constructed(children) = &certificate.body else {
            panic!("a SEQUENCE");
        };
        assert_eq!(signature_octets(&children[2]).unwrap(), before);
        deviate_signed(&mut certificate, 2, &signer, &Path(vec![2]), |n| {
            if let Body::Constructed(segments) = &mut n.body {
                segments.pop();
            }
        })
        .unwrap();
        assert!(ids(&certificate).contains(&"pki.signature.stale"));
    }

    #[test]
    fn a_change_that_leaves_the_tbs_bytes_alone_is_not_stale() {
        let signer = signer();
        let mut certificate = assemble(tbs(&signer).to_node(), 2, &signer).unwrap();
        for path in [vec![0], vec![0, 1], vec![0, 2]] {
            deviate_signed(&mut certificate, 2, &signer, &Path(path), |_| ()).unwrap();
        }
        assert!(ids(&certificate).is_empty());
        let bytes = der(&certificate);
        assert!(verifies(&signer, &bytes));
    }

    fn other_algorithm() -> Node {
        sequence(vec![oid(&[1, 2, 840, 113_549, 1, 1, 11])])
    }

    #[test]
    fn an_algorithm_is_compared_by_value_not_by_framing() {
        let signer = signer();
        let mut certificate = assemble(tbs(&signer).to_node(), 2, &signer).unwrap();
        deviate_signed(&mut certificate, 2, &signer, &Path(vec![1]), |n| {
            n.encoding.length = LengthForm::Long { octets: 2 };
            n.encoding.tag_form = crate::asn1::TagForm::HighForm { padding: 1 };
            if let Body::Constructed(children) = &mut n.body {
                children[0].encoding.length = LengthForm::Long { octets: 3 };
            }
        })
        .unwrap();
        assert_eq!(
            ids(&certificate),
            [
                "asn1.tag.high-form-low-number",
                "asn1.tag.leading-0x80",
                "asn1.length.long-form-short",
                "asn1.length.long-form-short"
            ]
        );
        // Absent parameters are NULL parameters (RFC 4055), others differ.
        let alg = |parameters: Option<Node>| {
            let mut children = vec![oid(&[1, 2, 840, 113_549, 1, 1, 11])];
            children.extend(parameters);
            sequence(children)
        };
        assert!(same_algorithm(&alg(None), &alg(Some(crate::asn1::null()))));
        assert!(!same_algorithm(&alg(None), &alg(Some(integer_u64(0)))));
        assert!(!same_algorithm(
            &alg(None),
            &sequence(vec![oid(&[1, 3, 101, 112])])
        ));
        // A lie about the length is read as it stands: not the same.
        let mut lie = alg(None);
        lie.encoding.length = LengthForm::Declared(0);
        assert!(!same_algorithm(&lie, &alg(None)));
    }

    #[test]
    fn deviating_the_algorithm_is_a_mismatch_and_not_stale() {
        let signer = signer();
        let mut certificate = assemble(tbs(&signer).to_node(), 2, &signer).unwrap();
        deviate_signed(&mut certificate, 2, &signer, &Path(vec![1]), |n| {
            *n = other_algorithm();
        })
        .unwrap();
        assert_eq!(
            ids(&certificate),
            [
                "pki.algorithm.mismatch",
                "pki.signature.algorithm-not-signer"
            ]
        );
        assert!(verifies(&signer, &der(&certificate)));
        // Changing it back clears both.
        deviate_signed(&mut certificate, 2, &signer, &Path(vec![1]), |n| {
            *n = signer.signature_algorithm();
        })
        .unwrap();
        assert!(ids(&certificate).is_empty());
    }

    #[test]
    fn a_tbs_algorithm_changed_after_signing_is_a_mismatch_that_resigning_keeps() {
        let signer = signer();
        let mut certificate = assemble(tbs(&signer).to_node(), 2, &signer).unwrap();
        deviate_signed(&mut certificate, 2, &signer, &Path(vec![0, 2]), |n| {
            *n = other_algorithm();
        })
        .unwrap();
        assert_eq!(
            ids(&certificate),
            ["pki.algorithm.mismatch", "pki.signature.stale"]
        );
        resign(&mut certificate, 2, &signer).unwrap();
        assert_eq!(ids(&certificate), ["pki.algorithm.mismatch"]);
        assert!(verifies(&signer, &der(&certificate)));
    }

    #[test]
    fn a_deviation_that_makes_the_algorithms_match_again_removes_the_mismatch() {
        let signer = signer();
        let mut certificate =
            assemble_with(tbs(&signer).to_node(), 2, other_algorithm(), &signer).unwrap();
        assert_eq!(
            ids(&certificate),
            [
                "pki.algorithm.mismatch",
                "pki.signature.algorithm-not-signer"
            ]
        );
        deviate_signed(&mut certificate, 2, &signer, &Path(vec![0, 2]), |n| {
            *n = other_algorithm();
        })
        .unwrap();
        assert_eq!(
            ids(&certificate),
            ["pki.signature.algorithm-not-signer", "pki.signature.stale"]
        );
    }

    #[test]
    fn an_algorithm_that_is_not_the_signers_is_labeled() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.1.2
        //= type=test
        //# The signatureAlgorithm field contains the identifier for the
        //# cryptographic algorithm used by the CA to sign this certificate.
        let signer = signer();
        // The TBS agrees with the claim, but the signer used another
        // algorithm.
        let mut t = tbs(&signer);
        t.signature = other_algorithm();
        let certificate = assemble_with(t.to_node(), 2, other_algorithm(), &signer).unwrap();
        assert_eq!(ids(&certificate), ["pki.signature.algorithm-not-signer"]);
        assert_eq!(collect_labels(&certificate)[0].0, Path(vec![1]));
        // The TBS differs from the signer's algorithm but not from the
        // claim made by assemble.
        let certificate = assemble(t.to_node(), 2, &signer).unwrap();
        assert_eq!(ids(&certificate), ["pki.algorithm.mismatch"]);
    }

    /// Invariant of design 0002 5: every `Bytes` label of a built tree is
    /// among the reader's facts at the same node.
    fn assert_bytes_labels_covered(node: &Node) {
        let bytes = der(node);
        let parsed = parse(&bytes, Limits::default()).expect("parses");
        for (path, label) in collect_labels(node) {
            if label.visibility != Visibility::Bytes {
                continue;
            }
            let mut at = parsed.node(parsed.roots()[0]).expect("a root");
            for &index in &path.0 {
                let child = parsed.children(at).get(index).expect("the same shape");
                at = parsed.node(*child).expect("a node");
            }
            assert!(
                at.facts.iter().any(|f| f.id == label.id),
                "{} at {path:?} is not reported",
                label.id
            );
        }
    }

    #[test]
    fn an_assembled_certificate_with_a_labeled_extension_value_is_covered_by_the_reader() {
        let signer = signer();
        let mut value = octet_string(b"x");
        value.encoding.length = LengthForm::Long { octets: 1 };
        let mut t = tbs(&signer);
        t.extensions.push(
            Extension::new(&[1, 3, 6, 1, 4, 1, 32473, 1], false, value)
                .to_node()
                .unwrap(),
        );
        let certificate = assemble(t.to_node(), 2, &signer).unwrap();
        assert_eq!(ids(&certificate), ["asn1.length.long-form-short"]);
        assert_bytes_labels_covered(&certificate);
    }

    #[test]
    fn deviate_signed_rejects_paths_outside_the_certificate() {
        let signer = signer();
        let mut certificate = assemble(tbs(&signer).to_node(), 2, &signer).unwrap();
        for path in [vec![], vec![3], vec![0, 99]] {
            assert_eq!(
                deviate_signed(&mut certificate, 2, &signer, &Path(path), |_| panic!(
                    "not called"
                )),
                Err(ViolationError::NotApplicable)
            );
        }
        assert!(ids(&certificate).is_empty());
        let mut not_a_certificate = sequence(Vec::new());
        assert_eq!(
            deviate_signed(&mut not_a_certificate, 2, &signer, &Path(vec![0]), |_| ()),
            Err(ViolationError::NotApplicable)
        );
        assert!(resign(&mut not_a_certificate, 2, &signer).is_err());
    }
}
