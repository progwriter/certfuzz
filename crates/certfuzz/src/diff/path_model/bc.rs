// SPDX-License-Identifier: Apache-2.0
//! The model of BouncyCastle's PKIX `CertPathBuilder` (design 0009 D9,
//! D12): the targets `bcprov` (bcprov-jdk18on 1.87) and `bc-fips` (bc-fips
//! 2.0.0), which share it; what differs between them, they declare or the
//! flavour says.
//!
//! Owns BC's search ([`search_within`]) and what BC's validator checks on each
//! path the search hands it. It must not contain the classes, the
//! explanation of a verdict, or another library's rules.
//!
//! The citations are to the `-sources.jar` of the pinned versions:
//! bcprov's `org/bouncycastle/jce/provider/` (`PKIXCertPathBuilderSpi_8`,
//! the class the provider registers for Java 8 and later,
//! `CertPathValidatorUtilities`, `PKIXCertPathValidatorSpi_8`,
//! `RFC3280CertPathUtilities`) and bc-fips's
//! `org/bouncycastle/jcajce/provider/` (the same classes). BC's search,
//! from the leaf (`build`, bcprov `PKIXCertPathBuilderSpi_8.java:144-286`,
//! bc-fips `:116-257`):
//!
//! - a certificate already on the path ends the branch (`:161`; bc-fips
//!   `:128`), and so does one past the request's MaxDepth: bcprov counts
//!   the intermediates that are not self-issued, this one included
//!   (`:172-178`, `countIntermediates` `:305-321`; as RFC 5280 6.1.4 (l)
//!   and the case's expectation count), bc-fips the
//!   intermediates already on the path (`tbvPath.size() - 1 > max`,
//!   `:141`), so it allows one more than asked;
//! - if a trust anchor names the certificate's issuer and its key verifies
//!   the certificate (`isIssuerTrustAnchor`, `:198`; `findTrustAnchor`
//!   takes the first such anchor, `CertPathValidatorUtilities.java:175-240`,
//!   bc-fips `:193-278`, in the order of the JDK's copy of the anchors, a
//!   `HashSet` of `TrustAnchor`s, which hash by identity: JDK 21
//!   `PKIXParameters.java:209-210`), the path up to it is validated and the
//!   search returns its result: a failed validation is not retried through
//!   the intermediates of that name (`:216-226`);
//! - otherwise every offered certificate whose subject is the issuer name
//!   is tried in turn (`findIssuerCerts` into a `HashSet`, `:245-272`;
//!   bcprov leaves its AKI selector commented out,
//!   `CertPathValidatorUtilities.java:1271`, bc-fips sets the selector's
//!   subjectKeyIdentifier to the AKI's keyIdentifier, `:1426-1442`, which
//!   a certificate without one does not match), with "No issuer
//!   certificate" when there is none (`:257-261`);
//! - bcprov stops after 262144 calls (`:110`, `:151`); bc-fips has no bound.
//!
//! The candidates are tried in hash order, which decides the chain and the
//! reject detail, not the verdict: a path is valid or not whatever led to
//! it. The validator (`PKIXCertPathValidatorSpi_8.engineValidate`, bcprov
//! `:63-517`) checks the target constraints first (the purpose as the leaf's
//! extended key usage, `:314`), takes the anchor as given (it only decodes
//! it, `:149`; its nameConstraints extension is not read,
//! `RFC3280CertPathUtilities.prepareNameConstraintsFromTrustAnchor`
//! `:1435-1488` reads the `TrustAnchor`'s, which the adapter leaves empty),
//! then from the top: each signature over BC's DER re-encoding of the TBS
//! (`processCertA` `:1245-1276`, `X509CertificateImpl.checkSignature`
//! `c.getTBSCertificate().encodeTo(sigOut, DER)`, bcprov
//! `jcajce/provider/asymmetric/x509/X509CertificateImpl.java:661`,
//! bc-fips `X509CertificateImpl.java:648`), validity, name constraints,
//! policies, and for each CA basicConstraints (`prepareNextCertK`
//! `:1941`), its position against pathLenConstraint (`:1970-2021`) and
//! keyCertSign when it has a keyUsage (`prepareNextCertN` `:2023`).
//! Policies are processed on every path, so a requireExplicitPolicy of a
//! certificate binds without a policy input (`prepareNextCertI1` `:1325`,
//! `wrapupCertB` `:2160-2210`, `:514`).

use super::{
    BAD_SIGNATURE, EKU_MISSING_SERVER_AUTH, EXPIRED, NO_KEY_CERT_SIGN, NOT_YET_VALID, PathClass,
    Prediction, Reason, TargetModel, Undetermined,
};
use crate::asn1::{DerVerdict, LabelKind, Limits, parse};
use crate::pki::{
    self, AkiMode, CertViolation, ChainContext, ChainGraph, EdgeDefect, KeyKind, PathCase,
};
use certfuzz_adapter::RejectClass;
use std::collections::BTreeSet;

/// The handshake name of the bcprov target.
pub(super) const BCPROV: &str = "bcprov";
/// The handshake name of the bc-fips target.
pub(super) const BC_FIPS: &str = "bc-fips";

/// bcprov's default `org.bouncycastle.x509.max_cert_path_build_nodes`
/// (`PKIXCertPathBuilderSpi_8.java:110`), also the most calls the model
/// walks for bc-fips, which has no bound.
pub(super) const NODES: u64 = 262_144;

/// The label of a signature made after an encoding deviation of the
/// certificate (`pki::certificate`): over the DER before it.
const STALE: &str = pki::SIGNATURE_STALE.id;

/// The deviations that BC reads (both flavours accept BER lengths, design
/// 0009 section 2) and that its DER re-encoding undoes exactly: a length in
/// a longer form than needed, or an indefinite length.
const REENCODED_LENGTHS: [&str; 3] = [
    "asn1.length.long-form-short",
    "asn1.length.non-minimal",
    "asn1.length.indefinite",
];

/// The deviations whose re-encoding by BC is not known for either flavour:
/// bcprov verified a certificate with an offset time as received.
const UNKNOWN_REENCODING: [&str; 1] = ["asn1.time.offset-instead-of-z"];

/// The flavour of a BouncyCastle target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Bc {
    /// bcprov-jdk18on 1.87.
    Prov,
    /// bc-fips 2.0.0.
    Fips,
}

impl Bc {
    /// The flavour whose handshake name is `name`.
    pub(super) fn of(name: &str) -> Option<Self> {
        match name {
            BCPROV => Some(Self::Prov),
            BC_FIPS => Some(Self::Fips),
            _ => None,
        }
    }

    /// Whether it has no key factory for `kind`, so that
    /// `X509Certificate.getPublicKey()` is null: bc-fips 2.0.0 has none for
    /// ML-DSA (design 0009 D8; 2.1 adds it).
    fn lacks_key(self, kind: KeyKind) -> bool {
        match kind {
            #[cfg(feature = "ml-dsa")]
            KeyKind::MlDsa(_) => self == Self::Fips,
            #[cfg(feature = "ed25519")]
            KeyKind::Ed25519 => false,
            #[cfg(feature = "ec")]
            KeyKind::Ecdsa(_) => false,
            #[cfg(feature = "rsa")]
            KeyKind::Rsa(_) => false,
            #[cfg(feature = "weak-crypto")]
            KeyKind::RsaExponent3(_) => false,
            #[cfg(feature = "dsa")]
            KeyKind::Dsa => false,
            // Chains hold no subject-only keys.
            #[cfg(feature = "ed25519")]
            KeyKind::X25519 | KeyKind::X448 => false,
        }
    }

    /// How it counts the intermediates against a MaxDepth.
    pub(super) fn depth(self) -> Depth {
        match self {
            Self::Prov => Depth::NotSelfIssued,
            Self::Fips => Depth::OneMore,
        }
    }
}

/// How a builder counts the intermediates against a MaxDepth of k.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Depth {
    /// At most k that are not self-issued (bcprov; RFC 5280 6.1.4 (l) and
    /// the contract).
    NotSelfIssued,
    /// At most k + 1 of all of them (bc-fips).
    OneMore,
}

/// The rules of BC that the generic reachability does not have, each of
/// which can be turned off to find the one that makes a verdict differ
/// from the expectation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Rules {
    /// Signatures are verified over the DER re-encoding of the TBS, as
    /// this flavour re-encodes it.
    pub(super) reencoding: Option<Bc>,
    /// A certificate's requireExplicitPolicy binds without a policy input.
    pub(super) policy_always: bool,
    /// The count against a MaxDepth.
    pub(super) depth: Depth,
    /// An intermediate is taken only if its subjectKeyIdentifier is the
    /// keyIdentifier of the AKI of the certificate below (bc-fips).
    pub(super) akid: bool,
    /// A leaf among the anchors is trusted only as its own issuer, so only
    /// if it signed itself (else the generic rule: a leaf that is an anchor
    /// is trusted as it is).
    pub(super) leaf_anchor_signs: bool,
    /// The flavour whose missing key factories apply, if any: a key it
    /// cannot read is null. An anchor with such a key that names the
    /// issuer is taken without a verification (`findTrustAnchor` verifies
    /// only a key that is not null, bc-fips
    /// `CertPathValidatorUtilities.java:257-268`, and returns the anchor),
    /// and the validator cannot read its key ("Algorithm identifier of
    /// public key of trust anchor could not be read.",
    /// `PKIXCertPathValidatorSpi_8.java:277-286`); a path to a leaf with
    /// such a key that the validator accepts ends in the JDK's
    /// `PKIXCertPathValidatorResult`, which refuses a null key
    /// ("subjectPublicKey must be non-null").
    pub(super) missing_keys: Option<Bc>,
    /// The extKeyUsage of an intermediate is read for the purpose, as the
    /// generator's expectation reads it (an application rule that most
    /// libraries have, not RFC 5280 6.1); BC reads only the leaf's, as the
    /// target selector of its builder.
    pub(super) chain_eku: bool,
    /// A directoryName subtree with an empty base is every name below it
    /// (RFC 5280 4.2.1.10); BC (both flavours) excludes nothing by it.
    pub(super) empty_dn_excludes: bool,
}

/// The classes of the rules of [`Rules`], one each.
const RULE_CLASSES: [PathClass; 8] = [
    PathClass::ReEncodedSignature,
    PathClass::PolicyConstraintsAlways,
    PathClass::DepthRule,
    PathClass::AkidIssuerMatching,
    PathClass::AnchorAsLeaf,
    PathClass::MissingKeyFactory,
    PathClass::IntermediateEkuIgnored,
    PathClass::EmptyDnExcludesNothing,
];

/// `rules` with the rule of `class` as `from` has it.
fn with_rule(rules: Rules, from: Rules, class: PathClass) -> Rules {
    match class {
        PathClass::ReEncodedSignature => Rules {
            reencoding: from.reencoding,
            ..rules
        },
        PathClass::PolicyConstraintsAlways => Rules {
            policy_always: from.policy_always,
            ..rules
        },
        PathClass::DepthRule => Rules {
            depth: from.depth,
            ..rules
        },
        PathClass::AkidIssuerMatching => Rules {
            akid: from.akid,
            ..rules
        },
        PathClass::AnchorAsLeaf => Rules {
            leaf_anchor_signs: from.leaf_anchor_signs,
            ..rules
        },
        PathClass::MissingKeyFactory => Rules {
            missing_keys: from.missing_keys,
            ..rules
        },
        PathClass::IntermediateEkuIgnored => Rules {
            chain_eku: from.chain_eku,
            ..rules
        },
        PathClass::EmptyDnExcludesNothing => Rules {
            empty_dn_excludes: from.empty_dn_excludes,
            ..rules
        },
        _ => rules,
    }
}

/// Whether the chain `chain` (indices into the pool of `case`, leaf first,
/// anchor last) is within the case's MaxDepth as `depth` counts its
/// intermediates.
pub(super) fn within_depth(case: &PathCase, chain: &[u32], depth: Depth) -> bool {
    let Some(max) = case.context.max_depth.map(usize::from) else {
        return true;
    };
    let graph = &case.graph;
    let intermediates: Vec<usize> = chain
        .get(1..chain.len().saturating_sub(1))
        .unwrap_or_default()
        .iter()
        .filter_map(|&at| {
            usize::try_from(at)
                .ok()
                .and_then(|at| graph.pool.get(at).copied())
        })
        .collect();
    match depth {
        Depth::NotSelfIssued => {
            intermediates
                .iter()
                .filter(|&&e| {
                    graph
                        .edges
                        .get(e)
                        .is_none_or(|e| e.parts.tbs.issuer != e.parts.tbs.subject)
                })
                .count()
                <= max
        }
        Depth::OneMore => intermediates.len() <= max + 1,
    }
}

/// How BC's search of a case ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum End {
    /// At a path the validator accepts.
    Found,
    /// Every branch failed.
    Exhausted,
    /// The walk went past [`NODES`] calls: where bcprov's budget runs out,
    /// and whether bc-fips ends, depends on the order of its candidates.
    Bound,
    /// A certificate of the pool has a signature that BC's re-encoding of
    /// its TBS may or may not give back ([`Signed::Undecided`]).
    ReEncoding,
    /// Anchors that verify a certificate and anchors whose key the flavour
    /// cannot read name its issuer: which `findTrustAnchor` meets first,
    /// the identity hashes of the JDK's set decide.
    AnchorOrder,
}

/// What BC's search of a case did.
#[derive(Debug)]
pub(super) struct Search {
    pub(super) end: End,
    /// The reasons of the failures it met: BC reports the last, which the
    /// hash order of its candidates decides, so any of them.
    pub(super) reasons: Vec<Reason>,
    calls: u64,
    /// The most calls it walks.
    limit: u64,
    /// The certificates (edges) the search entered, the leaf first.
    pub(super) entered: BTreeSet<usize>,
}

/// How the signature of a certificate relates to BC's re-encoding of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Signed {
    /// Its TBS is DER as far as the reader sees: BC verifies the octets
    /// that were signed.
    Der,
    /// Its TBS is not DER and was signed as received (certfuzz signs what
    /// it emits): BC's re-encoding is not what was signed.
    Received,
    /// Whether BC's re-encoding gives back what was signed depends on the
    /// deviation: a stale signature over a TBS that is not DER for another
    /// reason than [`REENCODED_LENGTHS`], or, for bc-fips, a signature as
    /// received over such a TBS (bc-fips kept an OID with a leading 0x80
    /// and a UTCTime with a fraction as received and verified them, where
    /// bcprov refused the OID and re-encoded the time).
    Undecided,
}

/// How the certificate of `edge` was signed, by what the reader finds in
/// the TBS of its octets in `case`, as `flavour` re-encodes it. A
/// deviation the reader does not see (inside an OCTET STRING, such as an
/// extnValue, whose contents BC keeps as received) leaves the TBS DER as
/// far as BC re-encodes it. A stale signature over a TBS whose deviations
/// are only [`REENCODED_LENGTHS`] was made over the DER that BC's
/// re-encoding gives back.
fn signed(case: &PathCase, edge: usize, flavour: Bc) -> Signed {
    let Some(at) = case.graph.pool.iter().position(|&e| e == edge) else {
        return Signed::Der;
    };
    let labels = case.labels.get(at).map(Vec::as_slice).unwrap_or_default();
    let Some(der) = case.certs.get(at) else {
        return Signed::Der;
    };
    let tbs = parse(der, Limits::default()).ok().and_then(|parsed| {
        let root = parsed.node(*parsed.roots().first()?)?;
        let tbs = parsed.node(*parsed.children(root).first()?)?;
        Some(parsed.tlv_bytes(tbs))
    });
    let Some(tbs) = tbs.and_then(|tbs| parse(tbs, Limits::default()).ok()) else {
        return Signed::Der;
    };
    if tbs.framing_and_universal_der_verdict() != DerVerdict::NotDer {
        return Signed::Der;
    }
    let stale = labels.iter().any(|l| l.id == STALE);
    let lengths_only = tbs
        .nodes()
        .iter()
        .flat_map(|node| &node.facts)
        .filter(|f| matches!(f.kind, LabelKind::BerNotDer | LabelKind::InvalidBer))
        .all(|f| REENCODED_LENGTHS.contains(&f.id));
    let unknown = tbs
        .nodes()
        .iter()
        .flat_map(|node| &node.facts)
        .any(|f| UNKNOWN_REENCODING.contains(&f.id));
    match (stale, lengths_only) {
        (false, true) => Signed::Received,
        (false, false) if flavour == Bc::Prov && !unknown => Signed::Received,
        (true, true) => Signed::Der,
        (false | true, false) => Signed::Undecided,
    }
}

/// Whether the signature of the certificate of `edge` in `case`, which an
/// encoding deviation made after signing left stale (an
/// [`EdgeDefect::BadSignature`] of the generic rules), verifies for BC: the
/// deviations of the certificate are all [`REENCODED_LENGTHS`], which BC's
/// reader and its DER re-encoding of the TBS undo, so it verifies the DER
/// that was signed.
fn restored(case: &PathCase, edge: usize) -> bool {
    let graph = &case.graph;
    let Some(certificate) = graph.edges.get(edge) else {
        return false;
    };
    if certificate.signature_intact() || !certificate.violations.contains(&CertViolation::Encoding)
    {
        return false;
    }
    let der = graph
        .pool
        .iter()
        .position(|&e| e == edge)
        .and_then(|at| case.certs.get(at));
    let Some(parsed) = der.and_then(|der| parse(der, Limits::default()).ok()) else {
        return false;
    };
    let mut deviations = parsed
        .nodes()
        .iter()
        .flat_map(|node| &node.facts)
        .filter(|f| matches!(f.kind, LabelKind::BerNotDer | LabelKind::InvalidBer))
        .peekable();
    deviations.peek().is_some() && deviations.all(|f| REENCODED_LENGTHS.contains(&f.id))
}

/// Why BC can accept the chain `chain` (indices into the pool of `case`)
/// whose only broken rule is a bad signature: each certificate on it with
/// a bad signature has a stale one over an encoding deviation, which BC's
/// re-encoding undoes ([`PathClass::ReEncodedSignature`]) or may undo
/// ([`Undetermined::ReEncoding`]). `None` if one was signed with another
/// key.
pub(super) fn reencoded_chain(case: &PathCase, chain: &[u32], flavour: Bc) -> Option<PathClass> {
    let graph = &case.graph;
    let mut undetermined = false;
    for &at in chain {
        let edge = usize::try_from(at)
            .ok()
            .and_then(|at| graph.pool.get(at).copied())?;
        let certificate = graph.edges.get(edge)?;
        if !certificate.defects.contains(&EdgeDefect::BadSignature) {
            continue;
        }
        if certificate.signature_intact() {
            return None;
        }
        if signed(case, edge, flavour) == Signed::Undecided {
            undetermined = true;
        } else if !restored(case, edge) {
            return None;
        }
    }
    Some(if undetermined {
        PathClass::ModelUndetermined(Undetermined::ReEncoding)
    } else {
        PathClass::ReEncodedSignature
    })
}

/// The class BC's reject has for a rule a path breaks, as `BcPath.classOf`
/// groups BC's messages: a validity exception is Time, keyUsage ("does not
/// permit key signing") and the target constraints Usage, a signature
/// Signature, the rest (basicConstraints, pathLen, name constraints,
/// policies) Path.
fn reason(id: &'static str) -> Reason {
    Reason::class(match id {
        BAD_SIGNATURE => RejectClass::Signature,
        EXPIRED | NOT_YET_VALID => RejectClass::Time,
        NO_KEY_CERT_SIGN | EKU_MISSING_SERVER_AUTH => RejectClass::Usage,
        _ => RejectClass::Path,
    })
    .of_rule(id)
}

/// The rules of BC that make it accept the path `chain` (edges, anchor
/// last) that the graph says breaks a rule: the extKeyUsage it reads for
/// the leaf only and the empty directoryName subtree that excludes
/// nothing, each alone or both, if the path holds with them; else `None`.
pub(super) fn accepting_rules(case: &PathCase, chain: &[usize]) -> Option<Vec<PathClass>> {
    let view = |chain_eku: bool, empty_dn: bool| {
        let mut graph = case.graph.clone();
        graph.empty_dn_excludes_nothing = empty_dn;
        if !chain_eku {
            let leaf = graph.leaf;
            for (at, edge) in graph.edges.iter_mut().enumerate() {
                if at != leaf {
                    edge.defects
                        .retain(|d| *d != EdgeDefect::EkuMissingServerAuth);
                }
            }
        }
        graph.check_path(chain, &case.context).is_ok()
    };
    // `view(chain_eku, empty_dn_excludes_nothing)`: the rule is BC's where
    // the first is false and the second true.
    match (view(false, false), view(true, true), view(false, true)) {
        (true, _, _) => Some(vec![PathClass::IntermediateEkuIgnored]),
        (_, true, _) => Some(vec![PathClass::EmptyDnExcludesNothing]),
        (_, _, true) => Some(vec![
            PathClass::IntermediateEkuIgnored,
            PathClass::EmptyDnExcludesNothing,
        ]),
        _ => None,
    }
}

/// BC's search of `case` under `rules`, over the anchors and the
/// intermediates of the request, each once, giving up after `limit` calls.
pub(super) fn search_within(case: &PathCase, rules: Rules, limit: u64) -> Search {
    let restored_graph =
        (rules.reencoding.is_some() || !rules.chain_eku || !rules.empty_dn_excludes).then(|| {
            let mut graph = case.graph.clone();
            graph.empty_dn_excludes_nothing = !rules.empty_dn_excludes;
            for edge in 0..graph.edges.len() {
                let leaf = edge == graph.leaf;
                let restore = rules.reencoding.is_some() && restored(case, edge);
                if let Some(e) = graph.edges.get_mut(edge) {
                    e.defects.retain(|d| {
                        !(restore && *d == EdgeDefect::BadSignature)
                            && !(!rules.chain_eku
                                && !leaf
                                && *d == EdgeDefect::EkuMissingServerAuth)
                    });
                }
            }
            graph
        });
    let graph = restored_graph.as_ref().unwrap_or(&case.graph);
    let edges = |list: &[u32]| -> Vec<usize> {
        let mut edges: Vec<usize> = Vec::new();
        for edge in list.iter().filter_map(|&at| {
            usize::try_from(at)
                .ok()
                .and_then(|at| graph.pool.get(at).copied())
        }) {
            if !edges.contains(&edge) {
                edges.push(edge);
            }
        }
        edges
    };
    let signed: Vec<Signed> = (0..graph.edges.len())
        .map(|e| {
            rules
                .reencoding
                .map_or(Signed::Der, |flavour| signed(case, e, flavour))
        })
        .collect();
    let mut search = Search {
        end: End::Exhausted,
        reasons: Vec::new(),
        calls: 0,
        limit,
        entered: BTreeSet::new(),
    };
    if signed.contains(&Signed::Undecided) {
        search.end = End::ReEncoding;
        return search;
    }
    let walk = Walk {
        graph,
        context: ChainContext {
            peer_name: None,
            max_depth: None,
            ..case.context.clone()
        },
        max_depth: case.context.max_depth,
        initial: case
            .context
            .policy
            .as_ref()
            .map(|p| p.initial.clone())
            .unwrap_or_default(),
        anchors: edges(&case.anchors),
        intermediates: edges(&case.intermediates),
        signed,
        keyless: graph
            .edges
            .iter()
            .map(|e| {
                let kind = graph.entities.get(e.subject).map(|s| s.key.0);
                rules
                    .missing_keys
                    .zip(kind)
                    .is_some_and(|(flavour, kind)| flavour.lacks_key(kind))
            })
            .collect(),
        rules,
    };
    search.end = if !rules.leaf_anchor_signs && walk.anchors.contains(&graph.leaf) {
        End::Found
    } else {
        walk.build(&mut Vec::new(), graph.leaf, &mut search)
    };
    if search.reasons.is_empty() {
        // "Unable to find certificate chain.": every branch ended at the
        // depth or at a loop.
        search.reasons.push(Reason::class(RejectClass::Path));
    }
    search.reasons.dedup();
    search
}

struct Walk<'a> {
    graph: &'a ChainGraph,
    /// The case's context without what the builder, not the validator,
    /// applies (the depth) or no PKIX validator has (the peer name).
    context: ChainContext,
    max_depth: Option<u8>,
    /// The user-initial-policy-set; empty is any.
    initial: Vec<Vec<u8>>,
    anchors: Vec<usize>,
    intermediates: Vec<usize>,
    signed: Vec<Signed>,
    /// Per edge: whether the flavour of `rules.missing_keys` cannot read
    /// its key.
    keyless: Vec<bool>,
    rules: Rules,
}

impl Walk<'_> {
    /// One call of BC's `build` for `head` over `path`.
    fn build(&self, path: &mut Vec<usize>, head: usize, search: &mut Search) -> End {
        search.calls += 1;
        if search.calls > search.limit {
            return End::Bound;
        }
        if path.contains(&head) {
            return End::Exhausted;
        }
        if let Some(max) = self.max_depth
            && !path.is_empty()
            && self.too_deep(path, head, usize::from(max))
        {
            return End::Exhausted;
        }
        path.push(head);
        search.entered.insert(head);
        let end = self.from(path, search);
        path.pop();
        end
    }

    fn from(&self, path: &mut Vec<usize>, search: &mut Search) -> End {
        let Some(&head) = path.last() else {
            return End::Exhausted;
        };
        let issued = |parent: usize| {
            matches!((self.graph.edges.get(parent), self.graph.edges.get(head)),
                (Some(p), Some(c)) if p.parts.tbs.subject == c.parts.tbs.issuer)
        };
        // Anchors are matched by name and signature alone, whatever
        // `rules.akid`: bc-fips sets the AKI selector in findIssuerCerts,
        // which searches the stores, not in findTrustAnchor.
        let keyless = |edge: usize| self.keyless.get(edge) == Some(&true);
        let (unread, verifying): (Vec<usize>, Vec<usize>) = self
            .anchors
            .iter()
            .copied()
            .filter(|&a| issued(a) && (keyless(a) || self.verifies(a, head)))
            .partition(|&a| keyless(a));
        if !unread.is_empty() {
            if !verifying.is_empty() {
                return End::AnchorOrder;
            }
            search.reasons.push(Reason::class(RejectClass::Algorithm));
            return End::Exhausted;
        }
        if let Some(&anchor) = verifying.first() {
            let mut chain = path.to_vec();
            chain.push(anchor);
            let mut reasons = self.check(&chain);
            if reasons.is_empty() && path.first().copied().is_some_and(keyless) {
                reasons.push(Reason::texts(
                    RejectClass::Path,
                    &["subjectPublicKey must be non-null"],
                ));
            }
            if reasons.is_empty() {
                return End::Found;
            }
            search.reasons.extend(reasons);
            return End::Exhausted;
        }
        let candidates: Vec<usize> = self
            .intermediates
            .iter()
            .copied()
            .filter(|&c| issued(c) && (!self.rules.akid || self.aki_selects(head, c)))
            .collect();
        if candidates.is_empty() {
            search.reasons.push(Reason::class(RejectClass::Path));
            return End::Exhausted;
        }
        for candidate in candidates {
            match self.build(path, candidate, search) {
                End::Exhausted => {}
                end => return end,
            }
        }
        End::Exhausted
    }

    /// Whether pushing `head` onto `path` goes past a MaxDepth of `max`.
    fn too_deep(&self, path: &[usize], head: usize, max: usize) -> bool {
        let below = path.len().saturating_sub(1);
        match self.rules.depth {
            Depth::NotSelfIssued => {
                let counted = path
                    .iter()
                    .skip(1)
                    .chain([&head])
                    .filter(|&&e| !self.self_issued(e))
                    .count();
                counted > max
            }
            Depth::OneMore => below > max,
        }
    }

    fn self_issued(&self, edge: usize) -> bool {
        self.graph
            .edges
            .get(edge)
            .is_some_and(|e| e.parts.tbs.issuer == e.parts.tbs.subject)
    }

    /// Whether the key of `signer`'s subject verifies the certificate of
    /// `edge` as BC verifies it.
    fn verifies(&self, signer: usize, edge: usize) -> bool {
        let key = |entity: usize| self.graph.entities.get(entity).map(|e| e.key);
        let (Some(signer), Some(certificate)) =
            (self.graph.edges.get(signer), self.graph.edges.get(edge))
        else {
            return false;
        };
        let signed_by = key(certificate.issuer).map(|k| (k.0, certificate.parts.issuer_index));
        signed_by.is_some()
            && signed_by == key(signer.subject)
            && certificate.signature_intact()
            && self.signed.get(edge) != Some(&Signed::Received)
    }

    /// Whether bc-fips's issuer selector takes `candidate` for the
    /// certificate of `child`: no AKI keyIdentifier, or a
    /// subjectKeyIdentifier equal to it.
    fn aki_selects(&self, child: usize, candidate: usize) -> bool {
        let key = |entity: usize| self.graph.entities.get(entity).map(|e| e.key);
        let (Some(child), Some(candidate)) =
            (self.graph.edges.get(child), self.graph.edges.get(candidate))
        else {
            return false;
        };
        let named = match child.aki {
            AkiMode::Absent => return true,
            AkiMode::Match => key(child.issuer),
            AkiMode::Wrong(decoy) => key(decoy),
        };
        candidate.has_subject_key_identifier() && key(candidate.subject) == named
    }

    /// The reasons BC's validator refuses `chain` (edges, anchor last)
    /// for; none if it accepts it.
    fn check(&self, chain: &[usize]) -> Vec<Reason> {
        let mut reasons: Vec<Reason> = match self.graph.check_path(chain, &self.context) {
            Ok(()) => Vec::new(),
            Err(labels) => labels.iter().map(|l| reason(l.id)).collect(),
        };
        let below_anchor = &chain[..chain.len().saturating_sub(1)];
        if below_anchor
            .iter()
            .any(|&e| self.signed.get(e) == Some(&Signed::Received))
        {
            reasons.push(Reason::class(RejectClass::Signature));
        }
        if self.rules.policy_always && self.graph.policy_fails_unasked(chain, &self.initial) {
            // "No valid policy tree found when one expected." or "Path
            // processing failed on policy."
            reasons.push(Reason::texts(RejectClass::Path, &["policy"]));
        }
        reasons
    }
}

impl TargetModel {
    /// The rules of BC's search for `flavour`.
    fn bc_rules(&self, flavour: Bc) -> Rules {
        Rules {
            reencoding: Some(flavour),
            policy_always: self.policy_always,
            depth: flavour.depth(),
            akid: self.akid,
            leaf_anchor_signs: true,
            missing_keys: Some(flavour),
            chain_eku: false,
            empty_dn_excludes: false,
        }
    }

    /// The certificates (edges) BC's search of `case` enters.
    pub(super) fn bc_entered(&self, case: &PathCase, flavour: Bc) -> BTreeSet<usize> {
        search_within(case, self.bc_rules(flavour), NODES).entered
    }

    /// The verdict of BC's search, and, when it is not the expectation, the
    /// rules of BC that make it differ: each one alone that, turned off,
    /// gives the expectation back, else all of them if together they do.
    pub(super) fn bc_predict(&self, case: &PathCase, expected: bool, flavour: Bc) -> Prediction {
        self.bc_predict_within(case, expected, flavour, NODES)
    }

    /// [`Self::bc_predict`], each search giving up after `limit` calls.
    pub(super) fn bc_predict_within(
        &self,
        case: &PathCase,
        expected: bool,
        flavour: Bc,
        limit: u64,
    ) -> Prediction {
        let rules = self.bc_rules(flavour);
        let full = search_within(case, rules, limit);
        let undetermined = |why| Prediction {
            accept: None,
            causes: vec![PathClass::ModelUndetermined(why)],
            reasons: Vec::new(),
        };
        let accept = match full.end {
            End::Found => true,
            End::Exhausted => false,
            End::Bound => return undetermined(Undetermined::SearchBound),
            End::ReEncoding => return undetermined(Undetermined::ReEncoding),
            End::AnchorOrder => return undetermined(Undetermined::SeveralAnchors),
        };
        // A leaf that is an anchor, with a certificate whose key the
        // flavour cannot read among those that issue it, may be built above
        // and fail on that key, or be trusted as it is: which one is
        // reported depends on the order of the JDK's sets.
        let leaf_issuer = case
            .graph
            .edges
            .get(case.graph.leaf)
            .map(|e| &e.parts.tbs.issuer);
        if case.graph.is_anchor(case.graph.leaf)
            && case.graph.edges.iter().any(|e| {
                Some(&e.parts.tbs.subject) == leaf_issuer
                    && case
                        .graph
                        .entities
                        .get(e.subject)
                        .is_some_and(|s| flavour.lacks_key(s.key.0))
            })
        {
            return undetermined(Undetermined::LeafIsAnchor);
        }
        let mut causes = Vec::new();
        if accept != expected {
            let gives_expected = |rules: Rules| match search_within(case, rules, limit).end {
                End::Found => expected,
                End::Exhausted => !expected,
                End::Bound | End::ReEncoding | End::AnchorOrder => false,
            };
            let generic = Rules {
                reencoding: None,
                policy_always: false,
                depth: Depth::NotSelfIssued,
                akid: false,
                leaf_anchor_signs: false,
                missing_keys: None,
                chain_eku: true,
                empty_dn_excludes: true,
            };
            let differing: Vec<PathClass> = RULE_CLASSES
                .iter()
                .copied()
                .filter(|&class| with_rule(rules, generic, class) != rules)
                .collect();
            causes.extend(
                differing
                    .iter()
                    .copied()
                    .filter(|&class| gives_expected(with_rule(rules, generic, class))),
            );
            if causes.is_empty() && gives_expected(generic) {
                // Only several together: from the generic rules, put back
                // each of BC's that leaves the expectation.
                let mut current = generic;
                for &class in &differing {
                    let back = with_rule(current, rules, class);
                    if gives_expected(back) {
                        current = back;
                    } else {
                        causes.push(class);
                    }
                }
            }
        }
        Prediction {
            accept: Some(accept),
            causes,
            reasons: full.reasons,
        }
    }
}

#[cfg(all(test, feature = "ed25519"))]
mod tests {
    use super::*;
    use crate::engine::{Budget, TestCase};
    use crate::pki::{ChainProfile, KeyPool};

    /// Chains with up to two violations on their certificates.
    fn violated_cases() -> Vec<PathCase> {
        let pool = KeyPool::new(41);
        let profile = ChainProfile::new(vec![KeyKind::Ed25519])
            .expect("kinds")
            .with_violations_max(2);
        (0..4000)
            .filter_map(|seed| {
                profile
                    .generate(&mut TestCase::random(seed, Budget::default()), &pool)
                    .ok()
            })
            .collect()
    }

    /// A certificate with an offset time that was signed as it is: bcprov
    /// verified it, so which way BC's re-encoding goes is not known.
    #[test]
    fn an_offset_time_is_not_known_to_be_reencoded() {
        let offset = violated_cases().into_iter().find_map(|case| {
            let at = (0..case.certs.len()).find(|&at| {
                case.labels[at]
                    .iter()
                    .any(|l| l.id == UNKNOWN_REENCODING[0])
                    && !case.labels[at].iter().any(|l| l.id == STALE)
            })?;
            Some((case.graph.pool[at], case))
        });
        let (edge, case) = offset.expect("a certificate with an offset time");
        assert_eq!(signed(&case, edge, Bc::Prov), Signed::Undecided);
        assert_eq!(signed(&case, edge, Bc::Fips), Signed::Undecided);
    }

    /// A certificate the reader finds not signed over DER (as received,
    /// or undecided) carries the generator's label of a signature over a
    /// TBS with a deviation, or a stale signature. The label covers more:
    /// deviations the reader does not see (inside an extnValue), which BC
    /// keeps as received, so those read as DER. A certificate whose stale
    /// signature BC's re-encoding gives back is one an encoding deviation
    /// broke after signing.
    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn what_bc_verifies_agrees_with_the_generators_labels() {
        let (mut labelled, mut unseen, mut restorable) = (0_u32, 0_u32, 0_u32);
        for case in violated_cases() {
            for (at, &edge) in case.graph.pool.iter().enumerate() {
                let has = |id: &str| case.labels[at].iter().any(|l| l.id == id);
                let received = has(pki::TBS_ENCODING_DEVIATION.id);
                let stale = has(STALE);
                for flavour in [Bc::Prov, Bc::Fips] {
                    let read = signed(&case, edge, flavour);
                    if read != Signed::Der {
                        assert!(received || stale, "{:?}", case.labels[at]);
                    }
                    if read == Signed::Received {
                        assert!(received, "{:?}", case.labels[at]);
                    }
                }
                if received {
                    labelled += 1;
                    unseen += u32::from(signed(&case, edge, Bc::Prov) == Signed::Der);
                }
                if restored(&case, edge) {
                    restorable += 1;
                    let certificate = &case.graph.edges[edge];
                    assert!(!received);
                    assert!(!certificate.signature_intact());
                    assert!(certificate.violations.contains(&CertViolation::Encoding));
                    assert_eq!(signed(&case, edge, Bc::Prov), Signed::Der);
                }
            }
        }
        assert!(
            labelled > unseen && unseen > 0 && restorable > 0,
            "{labelled} {unseen} {restorable}"
        );
    }
}
