// SPDX-License-Identifier: Apache-2.0
//! Fixed chain graphs: the trust graphs of the path-building suite of
//! BetterTLS (Netflix, Apache-2.0), built as chain cases.
//!
//! Owns [`TrustGraph`] and [`trust_graph_case`]. The graphs are implemented
//! from their description in BetterTLS (nodes and issuer edges), not from
//! its code. It must not contain generation from a test case's choices
//! (`chain`) or reachability (`chain_reach`).

use super::chain::{
    AkiMode, Anchor, Build, Link, PathCase, Role, Topology, build_graph, sign_graph,
};
use super::chain_context::{ChainContext, leaf_names};
use super::keys::{KeyKind, KeyPool};
use super::name::{Attribute, Name, Rdn};
use super::oid;
use super::profile::signing_times;
use crate::engine::{Budget, Generator, Stop, Tail, TestCase};

/// A trust graph of BetterTLS's path-building suite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustGraph {
    /// `Trust Anchor` issues `ICA`, which issues `EE`.
    Linear,
    /// `Root1` and `Root2` both issue `ICA`, which issues `EE`; both roots
    /// are trust anchors.
    TwoRoots,
    /// Figure 7 of RFC 4158 section 2.3, as BetterTLS draws it: `Trust
    /// Anchor` issues `A` and `C`, `A` and `C` issue each other and both
    /// issue `B`, which issues `EE`.
    FigureSeven,
}

impl TrustGraph {
    /// Every graph.
    pub const ALL: [Self; 3] = [Self::Linear, Self::TwoRoots, Self::FigureSeven];

    /// Its name in BetterTLS.
    pub fn name(self) -> &'static str {
        match self {
            Self::Linear => "LINEAR_TRUST_GRAPH",
            Self::TwoRoots => "TWO_ROOTS",
            Self::FigureSeven => "FIGURE_SEVEN",
        }
    }

    /// The trust anchors and the edges `(issuer, subject)` by node name;
    /// the leaf is `EE`.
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

/// The node name of an entity of a fixture.
pub(super) fn node_name(node: &str) -> Name {
    let text = format!("certfuzz {node}");
    Name(vec![Rdn::single(Attribute::new(oid::COMMON_NAME, &text))])
}

/// The case of `graph` with every key of `kind`: each node an entity, each
/// anchor a root that signs itself, then one certificate per edge, in the
/// order of the edges, every one valid at the validation time and with the
/// simplest of everything a chain draws (signing time, an empty context
/// but for the time, the pool in edge order), and serials from the edge
/// index as in every chain. The same pool gives the same bytes.
///
/// # Errors
///
/// [`Stop`] if the pool has no keys of `kind`.
pub fn trust_graph_case(
    graph: TrustGraph,
    pool: &KeyPool,
    kind: KeyKind,
) -> Result<PathCase, Stop> {
    let (anchors, edges) = graph.shape();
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
                let role = if anchors.contains(&node) {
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
    for &anchor in anchors {
        let root = id(anchor)?;
        topology
            .anchors
            .push(Anchor::SelfSigned(topology.links.len()));
        topology.links.push(link(root, root));
    }
    for &(issuer, subject) in edges {
        if subject == "EE" {
            topology.leaf = topology.links.len();
        }
        topology.links.push(link(id(issuer)?, id(subject)?));
    }
    let mut tc = TestCase::replay(Vec::new(), Tail::Simplest, Budget::default());
    let signing = signing_times(2000..=2060).draw(&mut tc)?.unix_seconds();
    let names = leaf_names(false);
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
            defects: &[],
            validity: (signing - 86_400, signing + 365 * 86_400),
            names,
            time: signing,
            order,
        },
    )?;
    let mut case = sign_graph(&mut tc, pool, graph_built, context)?;
    case.profile = format!(
        "bettertls;graph={};kind={}",
        graph.name(),
        kind.config_name()
    );
    Ok(case)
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

    fn case(graph: TrustGraph) -> PathCase {
        trust_graph_case(graph, &KeyPool::new(31), KeyKind::Ed25519).expect("builds")
    }

    /// Whether a path is valid with the certificates of the `invalid` edges
    /// `(issuer, subject)` expired, as BetterTLS invalidates edges.
    fn reachable_without(case: &PathCase, invalid: &[(&str, &str)]) -> bool {
        let mut graph = case.graph.clone();
        let time = case.context.time;
        let mut hit = 0;
        for edge in &mut graph.edges {
            let issuer = &graph.entities[edge.issuer].name;
            let subject = &graph.entities[edge.subject].name;
            if edge.issuer != edge.subject
                && invalid
                    .iter()
                    .any(|(i, s)| node_name(i) == *issuer && node_name(s) == *subject)
            {
                edge.validity = (time - 2, time - 1);
                hit += 1;
            }
        }
        assert_eq!(hit, invalid.len(), "every invalid edge is in the graph");
        graph.reachable(&case.context).is_ok()
    }

    #[test]
    fn linear_needs_every_edge() {
        let case = case(TrustGraph::Linear);
        assert_eq!(case.certs.len(), 3);
        assert!(matches!(case.expected, Expectation::Reachable(ref p) if p.len() == 3));
        assert!(reachable_without(&case, &[]));
        assert!(!reachable_without(&case, &[("ICA", "EE")]));
        assert!(!reachable_without(&case, &[("Trust Anchor", "ICA")]));
    }

    #[test]
    fn two_roots_need_one_root_edge() {
        let case = case(TrustGraph::TwoRoots);
        assert_eq!(case.anchors.len(), 2);
        assert!(reachable_without(&case, &[("Root1", "ICA")]));
        assert!(reachable_without(&case, &[("Root2", "ICA")]));
        assert!(!reachable_without(
            &case,
            &[("Root1", "ICA"), ("Root2", "ICA")]
        ));
        assert!(!reachable_without(&case, &[("ICA", "EE")]));
        // With Root1 the only trust anchor, as a BetterTLS case that
        // validates to it, its edge is needed.
        let mut one = case.clone();
        one.graph.anchors.retain(|a| {
            one.graph.entities[one.graph.edges[a.edge()].subject].name == node_name("Root1")
        });
        assert_eq!(one.graph.anchors.len(), 1);
        assert!(reachable_without(&one, &[("Root2", "ICA")]));
        assert!(!reachable_without(&one, &[("Root1", "ICA")]));
        // The leaf's issuer has two certificates.
        let leaf = case.leaf as usize;
        assert!(
            case.labels[leaf]
                .iter()
                .any(|l| l.id == "pki.chain.ambiguous-issuer")
        );
    }

    #[test]
    fn figure_seven_finds_a_way_round_the_loop() {
        let case = case(TrustGraph::FigureSeven);
        assert_eq!(case.certs.len(), 8);
        assert!(reachable_without(&case, &[]));
        // Through A when C's anchor edge is gone, and the other way round.
        assert!(reachable_without(&case, &[("Trust Anchor", "C")]));
        assert!(reachable_without(&case, &[("Trust Anchor", "A")]));
        // B through C, C through A (the loop edge), A from the anchor.
        assert!(reachable_without(
            &case,
            &[("A", "B"), ("Trust Anchor", "C")]
        ));
        // B through A, A through C, C from the anchor.
        assert!(reachable_without(
            &case,
            &[("C", "B"), ("Trust Anchor", "A")]
        ));
        assert!(!reachable_without(
            &case,
            &[("A", "B"), ("Trust Anchor", "C"), ("Trust Anchor", "A")]
        ));
        assert!(!reachable_without(
            &case,
            &[("Trust Anchor", "A"), ("Trust Anchor", "C")]
        ));
        assert!(!reachable_without(&case, &[("B", "EE")]));
        assert!(!reachable_without(&case, &[("A", "B"), ("C", "B")]));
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

    #[test]
    fn every_edge_verifies_and_the_same_pool_gives_the_same_bytes() {
        for graph in TrustGraph::ALL {
            let case = case(graph);
            assert_eq!(case.certs, self::case(graph).certs, "{graph:?}");
            assert_eq!(case.graph.pool, (0..case.certs.len()).collect::<Vec<_>>());
            let mut pairs = Vec::new();
            for edge in &case.graph.edges {
                let parent = case
                    .graph
                    .edges
                    .iter()
                    .position(|e| e.subject == edge.issuer)
                    .unwrap();
                let child = case.graph.edges.iter().position(|e| e == edge).unwrap();
                pairs.extend([case.certs[child].as_slice(), case.certs[parent].as_slice()]);
            }
            match python_runs(VERIFY_PAIRS, &[], &pairs) {
                None => return,
                Some(result) => assert_eq!(result, Ok(case.certs.len()), "{graph:?}"),
            }
        }
    }
}
