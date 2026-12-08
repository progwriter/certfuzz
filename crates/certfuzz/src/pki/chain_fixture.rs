// SPDX-License-Identifier: Apache-2.0
//! Fixed chain graphs: the explicit test cases of the path-building suite of
//! BetterTLS (Netflix, Apache-2.0), built as chain cases.
//!
//! Owns [`TrustGraph`], [`BetterTlsCase`], [`InvalidReason`], the
//! functions that build them and the reading of the configuration a built
//! case records ([`bettertls_case_from_config`]). The graphs and cases are implemented from
//! BetterTLS's description (its trust graphs, `EXPLICIT_TEST_CASES` and how
//! `generate_certs.go` invalidates an edge), not from its code. It must not
//! contain generation from a test case's choices (`chain`) or reachability
//! (`chain_reach`).
//!
//! As in BetterTLS, the source node of a case is the only trust anchor, as a
//! self-signed certificate of its name and key; every edge is a
//! certificate of the pool, so another root appears only as the issuer of
//! its edges. An invalid edge's certificate carries a real defect for the
//! reason, and the case's expectation comes from certfuzz's reachability,
//! which agrees with BetterTLS's `ExpectFailure` on every case built (a
//! test checks it).

use super::chain::{
    AkiMode, Anchor, Build, EdgeProfile, Link, PathCase, Role, Topology, build_graph, sign_graph,
};
use super::chain_context::{ChainContext, LeafForm};
use super::chain_defect::EdgeDefect;
use super::keys::{KeyKind, KeyPool};
use super::name::{Attribute, Name, Rdn};
use super::oid;
use super::profile::{ConfigError, signing_times};
use crate::engine::{Budget, Generator, Stop, Tail, TestCase};

/// A trust graph of BetterTLS's path-building suite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustGraph {
    /// `Trust Anchor` issues `ICA`, which issues `EE`.
    Linear,
    /// `Root1` and `Root2` both issue `ICA`, which issues `EE`.
    TwoRoots,
    /// Figure 7 of RFC 4158 section 2.3, as BetterTLS draws it: `Trust
    /// Anchor` issues `A` and `C`, `A` and `C` issue each other and both
    /// issue `B`, which issues `EE`.
    FigureSeven,
}

impl TrustGraph {
    /// Every graph built here. BetterTLS's `BRIDGE_CA_PKI` is not.
    pub const ALL: [Self; 3] = [Self::Linear, Self::TwoRoots, Self::FigureSeven];

    /// Its name in BetterTLS.
    pub fn name(self) -> &'static str {
        match self {
            Self::Linear => "LINEAR_TRUST_GRAPH",
            Self::TwoRoots => "TWO_ROOTS",
            Self::FigureSeven => "FIGURE_SEVEN",
        }
    }

    /// The root nodes and the edges `(issuer, subject)` by node name; the
    /// leaf is `EE`.
    fn shape(
        self,
    ) -> (
        &'static [&'static str],
        &'static [(&'static str, &'static str)],
    ) {
        match self {
            Self::Linear => (&["Trust Anchor"], &[("ICA", "EE"), ("Trust Anchor", "ICA")]),
            Self::TwoRoots => (
                &["Root1", "Root2"],
                &[("ICA", "EE"), ("Root1", "ICA"), ("Root2", "ICA")],
            ),
            Self::FigureSeven => (
                &["Trust Anchor"],
                &[
                    ("B", "EE"),
                    ("C", "B"),
                    ("A", "B"),
                    ("C", "A"),
                    ("A", "C"),
                    ("Trust Anchor", "C"),
                    ("Trust Anchor", "A"),
                ],
            ),
        }
    }
}

/// How BetterTLS makes an edge invalid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvalidReason {
    /// The certificate has expired.
    Expired,
    /// The certificate's nameConstraints rule out the leaf's name.
    NameConstraints,
    /// The certificate's extKeyUsage lacks server authentication.
    BadEku,
    /// The certificate has no basicConstraints.
    MissingBasicConstraints,
    /// The certificate's basicConstraints say it is not a CA.
    NotCa,
    /// The certificate is signed with SHA-1.
    DeprecatedCrypto,
}

impl InvalidReason {
    /// Every reason of BetterTLS, in its order.
    pub const ALL: [Self; 6] = [
        Self::Expired,
        Self::NameConstraints,
        Self::BadEku,
        Self::MissingBasicConstraints,
        Self::NotCa,
        Self::DeprecatedCrypto,
    ];

    /// Its name in BetterTLS.
    pub fn name(self) -> &'static str {
        match self {
            Self::Expired => "EXPIRED",
            Self::NameConstraints => "NAME_CONSTRAINTS",
            Self::BadEku => "BAD_EKU",
            Self::MissingBasicConstraints => "MISSING_BASIC_CONSTRAINTS",
            Self::NotCa => "NOT_A_CA",
            Self::DeprecatedCrypto => "DEPRECATED_CRYPTO",
        }
    }

    /// The edge defect that makes a CA's certificate invalid for this
    /// reason, or `None` for the reasons not built:
    ///
    /// - [`BadEku`](Self::BadEku): BetterTLS puts the extKeyUsage on a CA
    ///   certificate (every invalid edge of its explicit cases is a CA's),
    ///   which is EKU chaining; RFC 5280 does not carry the purpose up the
    ///   path, and certfuzz's reachability does not model it
    ///   ([`EdgeDefect::EkuMissingServerAuth`] is leaf-only), so the case
    ///   would have no expectation of its own.
    /// - [`DeprecatedCrypto`](Self::DeprecatedCrypto): no chain certificate
    ///   is signed with another hash than its issuer key's own.
    ///
    /// The name-constraints defect excludes the leaf's domain where
    /// BetterTLS permits only another one; both rule out the leaf's name.
    pub fn defect(self) -> Option<EdgeDefect> {
        match self {
            Self::Expired => Some(EdgeDefect::Expired),
            Self::NameConstraints => Some(EdgeDefect::NameConstraintsExclude),
            Self::MissingBasicConstraints => Some(EdgeDefect::NoBasicConstraints),
            Self::NotCa => Some(EdgeDefect::NotCa),
            Self::BadEku | Self::DeprecatedCrypto => None,
        }
    }
}

/// An explicit test case of BetterTLS's path-building suite: a trust graph
/// validated from its leaf to `src`, the only trust anchor, with the
/// certificates of the `invalid` edges `(issuer, subject)` invalid for a
/// reason. A case with invalid edges stands for one case per reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BetterTlsCase {
    /// The graph.
    pub graph: TrustGraph,
    /// The node that is the trust anchor.
    pub src: &'static str,
    /// The edges whose certificates are invalid.
    pub invalid: &'static [(&'static str, &'static str)],
    /// Whether BetterTLS expects no valid path.
    pub expect_failure: bool,
}

/// The explicit test cases of BetterTLS on [`TrustGraph::ALL`], in its
/// order (its `BRIDGE_CA_PKI` cases are left out with the graph).
pub const BETTERTLS_CASES: [BetterTlsCase; 12] = {
    const fn case(
        graph: TrustGraph,
        src: &'static str,
        invalid: &'static [(&'static str, &'static str)],
        expect_failure: bool,
    ) -> BetterTlsCase {
        BetterTlsCase {
            graph,
            src,
            invalid,
            expect_failure,
        }
    }
    use TrustGraph::{FigureSeven, Linear, TwoRoots};
    [
        case(Linear, "Trust Anchor", &[], false),
        case(Linear, "Trust Anchor", &[("Trust Anchor", "ICA")], true),
        case(Linear, "ICA", &[("Trust Anchor", "ICA")], false),
        case(TwoRoots, "Root1", &[], false),
        case(TwoRoots, "Root2", &[], false),
        case(TwoRoots, "Root1", &[("Root2", "ICA")], false),
        case(TwoRoots, "Root2", &[("Root1", "ICA")], false),
        case(TwoRoots, "Root1", &[("Root1", "ICA")], true),
        case(TwoRoots, "Root2", &[("Root2", "ICA")], true),
        case(FigureSeven, "Trust Anchor", &[], false),
        case(
            FigureSeven,
            "Trust Anchor",
            &[("Trust Anchor", "C"), ("A", "B")],
            false,
        ),
        case(
            FigureSeven,
            "Trust Anchor",
            &[("Trust Anchor", "A"), ("C", "B")],
            false,
        ),
    ]
};

/// The node name of an entity of a fixture.
pub(super) fn node_name(node: &str) -> Name {
    let text = format!("certfuzz {node}");
    Name(vec![Rdn::single(Attribute::new(oid::COMMON_NAME, &text))])
}

/// The chain case of `case` with every key of `kind`, its invalid edges
/// invalid for `reason`: each node an entity, the source node's
/// self-signed certificate (the trust anchor) first, then one certificate
/// per edge in the order of the graph, every one valid at the validation
/// time but for the invalid ones, and the simplest of everything a chain
/// draws (signing time, an empty context but for the time, the pool in
/// link order), with serials from the link index as in every chain. The
/// same pool gives the same bytes.
///
/// # Errors
///
/// [`Stop`] if the pool has no keys of `kind`, if `reason` is `None` for a
/// case with invalid edges or `Some` for one without, or if the reason is
/// not built ([`InvalidReason::defect`]).
pub fn bettertls_case(
    case: &BetterTlsCase,
    reason: Option<InvalidReason>,
    pool: &KeyPool,
    kind: KeyKind,
) -> Result<PathCase, Stop> {
    let defect = match (case.invalid.is_empty(), reason) {
        (true, None) => None,
        (false, Some(reason)) => Some(reason.defect().ok_or(Stop::Invalid)?),
        _ => return Err(Stop::Invalid),
    };
    let (roots, edges) = case.graph.shape();
    let mut topology = Topology {
        entities: Vec::new(),
        links: Vec::new(),
        leaf: 0,
        anchors: Vec::new(),
        extras: Vec::new(),
    };
    let mut nodes: Vec<&str> = Vec::new();
    for &(issuer, subject) in edges {
        for node in [issuer, subject] {
            if !nodes.contains(&node) {
                nodes.push(node);
                let role = if roots.contains(&node) {
                    Role::Root
                } else if node == "EE" {
                    Role::Leaf
                } else {
                    Role::Ca
                };
                topology
                    .add_entity(node_name(node), kind, role)
                    .ok_or(Stop::Invalid)?;
            }
        }
    }
    let id = |node: &str| nodes.iter().position(|&n| n == node).ok_or(Stop::Invalid);
    let src = id(case.src)?;
    topology.anchors.push(Anchor::SelfSigned(0));
    topology.links.push(link(src, src));
    let mut defects = Vec::new();
    for &(issuer, subject) in edges {
        if subject == "EE" {
            topology.leaf = topology.links.len();
        }
        if let Some(defect) = defect
            && case.invalid.contains(&(issuer, subject))
        {
            defects.push((topology.links.len(), defect));
        }
        topology.links.push(link(id(issuer)?, id(subject)?));
    }
    if defects.len() != case.invalid.len() {
        return Err(Stop::Invalid);
    }
    let mut tc = TestCase::replay(Vec::new(), Tail::Simplest, Budget::default());
    let signing_time = signing_times(2000..=2060).draw(&mut tc)?;
    let signing = signing_time.unix_seconds();
    let context = ChainContext {
        time: signing,
        purpose: None,
        peer_name: None,
        max_depth: None,
        policy: None,
    };
    let order = (0..topology.links.len()).collect();
    let graph_built = build_graph(
        &mut tc,
        pool,
        topology,
        &Build {
            defects: &defects,
            forms: &[],
            violations: &[],
            validity: (signing - 86_400, signing + 365 * 86_400),
            form: LeafForm::plain(false),
            time: signing,
            order,
            profile: EdgeProfile::Minimal,
            signing: signing_time,
        },
    )?;
    let mut built = sign_graph(&mut tc, pool, graph_built, context, EdgeProfile::Minimal)?;
    let invalid: Vec<String> = case
        .invalid
        .iter()
        .map(|(issuer, subject)| format!("{issuer}>{subject}"))
        .collect();
    built.profile = format!(
        "bettertls;graph={};src={};invalid={};reason={};kind={}",
        case.graph.name(),
        case.src,
        invalid.join(","),
        reason.map_or("", InvalidReason::name),
        kind.config_name()
    );
    Ok(built)
}

/// The id of the BetterTLS fixtures, the start of the configuration that
/// [`bettertls_case`] records as [`PathCase::profile`].
pub const BETTERTLS: &str = "bettertls";

/// The case of [`bettertls_case`] whose [`PathCase::profile`] is `config`,
/// `bettertls;graph=G;src=S;invalid=I>S,...;reason=R;kind=K`, built with
/// `pool`: the same pool gives the same bytes, so this replays a fixture
/// from its configuration alone (a fixture draws no choices of its own).
///
/// # Errors
///
/// [`ConfigError::Malformed`] if `config` is not such a configuration or
/// names no case of [`BETTERTLS_CASES`] with a reason it builds,
/// [`ConfigError::KeyKind`] for a key kind this build does not have.
pub fn bettertls_case_from_config(config: &str, pool: &KeyPool) -> Result<PathCase, ConfigError> {
    let malformed = || ConfigError::Malformed(config.to_owned());
    let mut fields = config.split(';');
    if fields.next() != Some(BETTERTLS) {
        return Err(malformed());
    }
    let mut value = |name: &str| {
        fields
            .next()
            .and_then(|field| field.strip_prefix(name))
            .and_then(|field| field.strip_prefix('='))
            .ok_or_else(malformed)
    };
    let (graph, src, invalid, reason, kind) = (
        value("graph")?,
        value("src")?,
        value("invalid")?,
        value("reason")?,
        value("kind")?,
    );
    if fields.next().is_some() {
        return Err(malformed());
    }
    let invalid: Vec<(&str, &str)> = invalid
        .split(',')
        .filter(|edge| !edge.is_empty())
        .map(|edge| edge.split_once('>').ok_or_else(malformed))
        .collect::<Result<_, _>>()?;
    let case = BETTERTLS_CASES
        .iter()
        .find(|case| case.graph.name() == graph && case.src == src && case.invalid == invalid)
        .ok_or_else(malformed)?;
    let reason = match reason {
        "" => None,
        name => Some(
            InvalidReason::ALL
                .into_iter()
                .find(|r| r.name() == name)
                .ok_or_else(malformed)?,
        ),
    };
    let kind =
        KeyKind::from_config_name(kind).ok_or_else(|| ConfigError::KeyKind(kind.to_owned()))?;
    bettertls_case(case, reason, pool, kind).map_err(|_| malformed())
}

/// Every case of [`BETTERTLS_CASES`] that is built, with `kind`: a case
/// without invalid edges once, one with them once per reason that has a
/// defect.
///
/// # Errors
///
/// [`Stop`] if the pool has no keys of `kind`.
pub fn bettertls_cases(
    pool: &KeyPool,
    kind: KeyKind,
) -> Result<Vec<(BetterTlsCase, Option<InvalidReason>, PathCase)>, Stop> {
    let mut out = Vec::new();
    for case in BETTERTLS_CASES {
        let reasons: Vec<Option<InvalidReason>> = if case.invalid.is_empty() {
            vec![None]
        } else {
            InvalidReason::ALL
                .into_iter()
                .filter(|r| r.defect().is_some())
                .map(Some)
                .collect()
        };
        for reason in reasons {
            out.push((case, reason, bettertls_case(&case, reason, pool, kind)?));
        }
    }
    Ok(out)
}

fn link(issuer: usize, subject: usize) -> Link {
    Link {
        issuer,
        subject,
        aki: AkiMode::Match,
        extras: Vec::new(),
    }
}

#[cfg(all(test, feature = "ed25519"))]
mod tests {
    use super::*;
    use crate::pki::Expectation;
    use crate::pki::testing::python_runs;

    fn all() -> Vec<(BetterTlsCase, Option<InvalidReason>, PathCase)> {
        bettertls_cases(&KeyPool::new(31), KeyKind::Ed25519).expect("builds")
    }

    /// Every built case expects what BetterTLS expects, each invalid edge
    /// carries its defect's label, and the source node is the one anchor.
    #[test]
    fn every_explicit_case_expects_what_bettertls_expects() {
        let cases = all();
        // 4 cases without invalid edges, 8 with, 4 reasons built.
        assert_eq!(cases.len(), 4 + 8 * 4);
        for (case, reason, built) in &cases {
            let at = format!("{case:?} {reason:?}");
            assert_eq!(
                matches!(built.expected, Expectation::Unreachable(_)),
                case.expect_failure,
                "{at}: {:?}",
                built.expected
            );
            assert_eq!(built.anchors.len(), 1, "{at}");
            let graph = &built.graph;
            let anchor = &graph.edges[graph.anchors[0].edge()];
            assert_eq!(
                graph.entities[anchor.subject].name,
                node_name(case.src),
                "{at}"
            );
            assert_eq!(anchor.issuer, anchor.subject, "{at}");
            // One self-signed certificate (the anchor), one per edge.
            assert_eq!(built.certs.len(), 1 + case.graph.shape().1.len(), "{at}");
            for edge in &graph.edges {
                let named = |e: usize| graph.entities[e].name.clone();
                let invalid = edge.issuer != edge.subject
                    && case.invalid.iter().any(|(i, s)| {
                        node_name(i) == named(edge.issuer) && node_name(s) == named(edge.subject)
                    });
                let want: Vec<EdgeDefect> = reason
                    .and_then(InvalidReason::defect)
                    .filter(|_| invalid)
                    .into_iter()
                    .collect();
                assert_eq!(edge.defects, want, "{at}");
            }
        }
    }

    #[test]
    fn the_other_root_is_only_an_issuer() {
        let case = &BETTERTLS_CASES[3];
        assert_eq!((case.graph, case.src), (TrustGraph::TwoRoots, "Root1"));
        let built =
            bettertls_case(case, None, &KeyPool::new(31), KeyKind::Ed25519).expect("builds");
        let graph = &built.graph;
        let root2 = graph
            .entities
            .iter()
            .position(|e| e.name == node_name("Root2"))
            .expect("Root2");
        assert!(graph.edges.iter().all(|e| e.subject != root2));
        assert_eq!(graph.edges.iter().filter(|e| e.issuer == root2).count(), 1);
        // The leaf's issuer has two certificates.
        let leaf = built.leaf as usize;
        assert!(
            built.labels[leaf]
                .iter()
                .any(|l| l.id == "pki.chain.ambiguous-issuer")
        );
    }

    #[test]
    fn a_reason_must_match_the_case_and_be_built() {
        let pool = KeyPool::new(31);
        let plain = &BETTERTLS_CASES[0];
        let broken = &BETTERTLS_CASES[1];
        let build = |case, reason| bettertls_case(case, reason, &pool, KeyKind::Ed25519);
        assert!(build(plain, Some(InvalidReason::Expired)).is_err());
        assert!(build(broken, None).is_err());
        assert!(build(broken, Some(InvalidReason::BadEku)).is_err());
        assert!(build(broken, Some(InvalidReason::DeprecatedCrypto)).is_err());
        let built = build(broken, Some(InvalidReason::NotCa)).expect("builds");
        assert_eq!(
            built.profile,
            "bettertls;graph=LINEAR_TRUST_GRAPH;src=Trust Anchor;invalid=Trust Anchor>ICA;\
             reason=NOT_A_CA;kind=ed25519"
        );
    }

    /// Every built case is made again from its configuration, byte for
    /// byte; what is not a fixture's configuration is refused.
    #[test]
    fn every_case_is_built_again_from_its_configuration() {
        let pool = KeyPool::new(31);
        for (case, reason, built) in all() {
            let again = bettertls_case_from_config(&built.profile, &pool)
                .unwrap_or_else(|e| panic!("{case:?} {reason:?}: {e}"));
            assert_eq!(again, built, "{}", built.profile);
        }
        let other = KeyPool::new(32);
        let first = &all()[0].2;
        let again = bettertls_case_from_config(&first.profile, &other).expect("builds");
        assert_ne!(again.certs, first.certs, "another pool, other keys");
        for bad in [
            "",
            "bettertls",
            "chain;depth-max=4;defects-max=2;extras-max=2;kinds=ed25519",
            "bettertls;graph=LINEAR_TRUST_GRAPH;src=Trust Anchor;invalid=;reason=;kind=ed25519;x=1",
            "bettertls;graph=BRIDGE_CA_PKI;src=Trust Anchor;invalid=;reason=;kind=ed25519",
            "bettertls;graph=LINEAR_TRUST_GRAPH;src=ICA;invalid=;reason=;kind=ed25519",
            "bettertls;graph=LINEAR_TRUST_GRAPH;src=Trust Anchor;invalid=Trust Anchor-ICA;reason=EXPIRED;kind=ed25519",
            "bettertls;graph=LINEAR_TRUST_GRAPH;src=Trust Anchor;invalid=Trust Anchor>ICA;reason=;kind=ed25519",
            "bettertls;graph=LINEAR_TRUST_GRAPH;src=Trust Anchor;invalid=Trust Anchor>ICA;reason=BAD_EKU;kind=ed25519",
            "bettertls;graph=LINEAR_TRUST_GRAPH;src=Trust Anchor;invalid=Trust Anchor>ICA;reason=SLOW;kind=ed25519",
            "bettertls;graph=LINEAR_TRUST_GRAPH;src=Trust Anchor;invalid=;reason=EXPIRED;kind=ed25519",
            "bettertls;src=Trust Anchor;graph=LINEAR_TRUST_GRAPH;invalid=;reason=;kind=ed25519",
        ] {
            assert!(
                matches!(
                    bettertls_case_from_config(bad, &pool),
                    Err(ConfigError::Malformed(_))
                ),
                "{bad:?}"
            );
        }
        assert!(matches!(
            bettertls_case_from_config(
                "bettertls;graph=LINEAR_TRUST_GRAPH;src=Trust Anchor;invalid=;reason=;kind=no-such-kind",
                &pool
            ),
            Err(ConfigError::KeyKind(_))
        ));
    }

    const VERIFY_PAIRS: &str = "
import sys
from cryptography import x509
lines = [x509.load_der_x509_certificate(bytes.fromhex(l.strip())) for l in sys.stdin]
for child, parent in zip(lines[0::2], lines[1::2]):
    assert child.issuer == parent.subject, 'issuer name'
    parent.public_key().verify(child.signature, child.tbs_certificate_bytes)
print('OK', len(lines) // 2)
";

    /// Every certificate verifies under a certificate of its issuer, where
    /// the pool has one (another root has none), and the same pool gives
    /// the same bytes.
    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn every_edge_verifies_and_the_same_pool_gives_the_same_bytes() {
        let again = all();
        for ((case, reason, built), (_, _, other)) in all().iter().zip(&again) {
            assert_eq!(built.certs, other.certs, "{case:?} {reason:?}");
            assert_eq!(built.graph.pool, (0..built.certs.len()).collect::<Vec<_>>());
            let mut pairs = Vec::new();
            for (child, edge) in built.graph.edges.iter().enumerate() {
                let Some(parent) = built
                    .graph
                    .edges
                    .iter()
                    .position(|e| e.subject == edge.issuer)
                else {
                    continue;
                };
                pairs.extend([
                    built.certs[child].as_slice(),
                    built.certs[parent].as_slice(),
                ]);
            }
            let want = pairs.len() / 2;
            match python_runs(VERIFY_PAIRS, &[], &pairs) {
                None => return,
                Some(result) => assert_eq!(result, Ok(want), "{case:?} {reason:?}"),
            }
        }
    }
}
