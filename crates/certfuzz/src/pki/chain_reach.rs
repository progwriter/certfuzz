// SPDX-License-Identifier: Apache-2.0
//! Reachability: whether a path from the leaf to an anchor is valid in a
//! context, by RFC 5280 section 6.
//!
//! Owns the search over the edges of a [`ChainGraph`] and the rules that
//! stop an edge or a whole path. It must not contain how a defect is
//! applied to a certificate.
//!
//! The answer is an intent for triage, never a gate: the generator and a
//! validator may disagree for reasons this model does not have, such as
//! greedy issuer choice or a lower limit than the RFC's. A trust anchor is
//! not validated (RFC 5280 6.1.1: its information is an input of path
//! validation), so its certificate stops nothing. Policy is modelled only
//! as far as the generated certificates need: none has a
//! certificatePolicies extension, so initial-explicit-policy cannot be met.

use super::chain::{Anchor, ChainGraph};
use super::chain_context::{ChainContext, EXCLUDED_DNS, PeerName};
use super::chain_defect::{
    BAD_SIGNATURE, EKU_MISSING_SERVER_AUTH, EXPIRED, EXPLICIT_POLICY_UNMET, EdgeDefect,
    LEAF_PEER_NAME_MISMATCH, MAX_DEPTH_EXCEEDED, NAME_CONSTRAINTS_EXCLUDE, NO_BASIC_CONSTRAINTS,
    NO_KEY_CERT_SIGN, NOT_CA, NOT_YET_VALID, PATH_LEN_EXCEEDED, WRONG_ISSUER_NAME,
};
use crate::asn1::Label;

impl ChainGraph {
    /// The edges, by index, of a valid path from the leaf to an anchor, found
    /// by depth-first search over the paths without a repeated edge: the leaf
    /// first, the anchor last. Otherwise the labels of every rule the paths found break,
    /// sorted by id and without repeats.
    ///
    /// # Errors
    ///
    /// The labels of the blocking defects when no path is valid.
    pub fn reachable(&self, context: &ChainContext) -> Result<Vec<usize>, Vec<Label>> {
        let mut search = Search {
            graph: self,
            context,
            visited: vec![false; self.edges.len()],
            path: Vec::new(),
            blocked: Vec::new(),
        };
        if search.walk(self.leaf, false) {
            return Ok(search.path);
        }
        let mut blocked = search.blocked;
        blocked.sort_by_key(|label| label.id);
        blocked.dedup();
        Err(blocked)
    }

    /// What stops a path through `edge`, a certificate that is not an
    /// anchor, whichever path it is on.
    fn edge_blocks(&self, edge: usize, context: &ChainContext) -> Vec<Label> {
        let Some(edge) = self.edges.get(edge) else {
            return Vec::new();
        };
        let (not_before, not_after) = edge.validity;
        let mut blocks = Vec::new();
        if context.time < not_before {
            blocks.push(NOT_YET_VALID);
        }
        if context.time > not_after {
            blocks.push(EXPIRED);
        }
        for defect in &edge.defects {
            match defect {
                EdgeDefect::NotCa => blocks.push(NOT_CA),
                EdgeDefect::NoBasicConstraints => blocks.push(NO_BASIC_CONSTRAINTS),
                EdgeDefect::NoKeyCertSign => blocks.push(NO_KEY_CERT_SIGN),
                EdgeDefect::BadSignature => blocks.push(BAD_SIGNATURE),
                EdgeDefect::WrongIssuerName => blocks.push(WRONG_ISSUER_NAME),
                EdgeDefect::EkuMissingServerAuth if defect.in_effect(context) => {
                    blocks.push(EKU_MISSING_SERVER_AUTH);
                }
                _ => {}
            }
        }
        blocks
    }

    /// What stops `path` (edges, leaf first, anchor last) as a whole.
    fn path_blocks(&self, path: &[usize], context: &ChainContext) -> Vec<Label> {
        let mut blocks = Vec::new();
        // The CAs below the certificate at position `at` are the ones at
        // positions 1..at.
        for (at, &edge) in path
            .iter()
            .enumerate()
            .take(path.len().saturating_sub(1))
            .skip(1)
        {
            let Some(edge) = self.edges.get(edge) else {
                continue;
            };
            if edge
                .path_len
                .is_some_and(|limit| u64::try_from(at - 1).is_ok_and(|n| n > limit))
            {
                blocks.push(PATH_LEN_EXCEEDED);
            }
            if edge.defects.contains(&EdgeDefect::NameConstraintsExclude)
                && self.leaf_names.iter().any(excluded)
            {
                blocks.push(NAME_CONSTRAINTS_EXCLUDE);
            }
        }
        if context
            .peer_name
            .as_ref()
            .is_some_and(|n| !self.leaf_names.contains(n))
        {
            blocks.push(LEAF_PEER_NAME_MISMATCH);
        }
        let intermediates = path.len().saturating_sub(2);
        if context
            .max_depth
            .is_some_and(|limit| intermediates > usize::from(limit))
        {
            blocks.push(MAX_DEPTH_EXCEEDED);
        }
        if context.policy.as_ref().is_some_and(|p| p.explicit) {
            blocks.push(EXPLICIT_POLICY_UNMET);
        }
        blocks
    }
}

/// Whether a name is a dNSName within the excluded domain.
fn excluded(name: &PeerName) -> bool {
    let PeerName::Dns(dns) = name else {
        return false;
    };
    let dns = dns.to_ascii_lowercase();
    let domain = EXCLUDED_DNS.as_bytes();
    dns == domain || dns.ends_with(&[b".", domain].concat())
}

struct Search<'a> {
    graph: &'a ChainGraph,
    context: &'a ChainContext,
    visited: Vec<bool>,
    path: Vec<usize>,
    blocked: Vec<Label>,
}

impl Search<'_> {
    /// Visits `edge` and its issuers. After an edge that stops the path the
    /// search goes on without being able to succeed, so that every rule a
    /// path breaks is reported, not the first.
    ///
    /// An edge is marked only while it is on the current path: an edge that
    /// a dead path went through may still be on a valid one (a cross-signed
    /// CA whose own certificate expired leads to the same root). Nothing is
    /// remembered per edge across paths, since what stops a path depends on
    /// the whole of it ([`ChainGraph::path_blocks`]).
    fn walk(&mut self, edge: usize, dead: bool) -> bool {
        let Some(seen) = self.visited.get_mut(edge) else {
            return false;
        };
        if std::mem::replace(seen, true) {
            return false;
        }
        self.path.push(edge);
        if self.graph.anchors.contains(&Anchor::SelfSigned(edge)) {
            let blocks = self.graph.path_blocks(&self.path, self.context);
            if blocks.is_empty() && !dead {
                return true;
            }
            self.blocked.extend(blocks);
        } else {
            let blocks = self.graph.edge_blocks(edge, self.context);
            let dead = dead || !blocks.is_empty();
            self.blocked.extend(blocks);
            let issuer = self.graph.edges.get(edge).map(|e| e.issuer);
            let next: Vec<usize> = (0..self.graph.edges.len())
                .filter(|&i| self.graph.edges.get(i).map(|e| e.subject) == issuer)
                .collect();
            if next.into_iter().any(|i| self.walk(i, dead)) {
                return true;
            }
        }
        self.path.pop();
        if let Some(seen) = self.visited.get_mut(edge) {
            *seen = false;
        }
        false
    }
}

#[cfg(all(test, feature = "ed25519"))]
mod tests {
    use crate::engine::{Budget, TestCase};
    use crate::pki::{ChainProfile, KeyKind, KeyPool};

    #[test]
    fn a_dead_path_does_not_hide_a_valid_one_through_the_same_issuer() {
        let pool = KeyPool::new(1);
        let profile = ChainProfile::new(vec![KeyKind::Ed25519])
            .expect("kinds")
            .with_defects_max(0);
        let case = profile
            .generate(&mut TestCase::random(72, Budget::default()), &pool)
            .expect("generates");
        // Root A (entity 0), CAs 1 and B (entity 2), leaf: edge 2 is B's
        // certificate issued by entity 1.
        assert_eq!(case.graph.entities.len(), 4);
        let mut graph = case.graph.clone();
        assert!(graph.reachable(&case.context).is_ok());
        // B cross-signed by the root, then B's first certificate expired:
        // the dead path leaf, B (by 1), 1, root goes through the root, which
        // the valid path leaf, B (by the root), root needs as well.
        let mut cross = graph.edges[2].clone();
        cross.issuer = 0;
        graph.edges[2].validity = (case.context.time - 2, case.context.time - 1);
        graph.edges.push(cross);
        assert_eq!(graph.reachable(&case.context), Ok(vec![3, 4, 0]));
        // Whichever of the two the search tries first.
        graph.edges.swap(2, 4);
        assert_eq!(graph.reachable(&case.context), Ok(vec![3, 2, 0]));
    }
}
