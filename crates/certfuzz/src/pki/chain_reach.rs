// SPDX-License-Identifier: Apache-2.0
//! Reachability: whether a path from the leaf to an anchor is valid in a
//! context, by RFC 5280 section 6.
//!
//! Owns the search over the edges of a [`ChainGraph`] and the rules that
//! stop an edge or a whole path. It must not contain how a defect is
//! applied to a certificate.
//!
//! A step from a certificate to its issuer's is tried for every certificate
//! whose subject is the issuer name, as a path builder matches them, and is
//! valid only if that certificate's key made the signature: a wrong name or
//! a wrong key stops the step, not the certificate, so a certificate with
//! two candidate issuers is valid through the right one.
//!
//! The answer is an intent for triage, never a gate: the generator and a
//! validator may disagree for reasons this model does not have, such as
//! greedy issuer choice or a lower limit than the RFC's. A trust anchor is
//! not validated (RFC 5280 6.1.1: its information is an input of path
//! validation), so its certificate stops nothing. Policies are processed as
//! RFC 5280 6.1 says (`chain_policy`), but only when the context carries a
//! policy item: a validator that is not asked for policy processing may
//! ignore the policy extensions of a path, and one that processes them
//! unasked is a class of the path models (`PolicyConstraintsAlways`). A
//! user-initial-policy-set that holds anyPolicy is read as any-policy, an
//! interpretation: it is how OpenSSL reads it, while a literal reading of
//! 6.1.5 (g)(iii) would delete the asserted policies that are not in such a
//! set.

use super::chain::{ChainGraph, Edge};
use super::chain_context::{ChainContext, PolicyInput};
use super::chain_defect::{
    BAD_SIGNATURE, EKU_MISSING_SERVER_AUTH, EXPIRED, EXPLICIT_POLICY_UNMET, EdgeDefect,
    LEAF_PEER_NAME_MISMATCH, MAX_DEPTH_EXCEEDED, NO_BASIC_CONSTRAINTS, NO_KEY_CERT_SIGN, NOT_CA,
    NOT_YET_VALID, PATH_LEN_EXCEEDED, POLICY_MAPPING_ANY_POLICY, WRONG_ISSUER_NAME,
};
use super::chain_names::{self as names, NameScan};
use super::chain_policy::{self as policy, PolicyCert, PolicyFailure, same_name};
use crate::asn1::{Label, LabelKind, Visibility};

impl ChainGraph {
    /// The edges, by index, of a valid path from the leaf to an anchor, found
    /// by depth-first search over the paths without a repeated edge: the leaf
    /// first, the anchor last. Otherwise the labels of every rule the paths
    /// found break, sorted by id and without repeats.
    ///
    /// No edge is used twice on a path, so a loop ends the path that comes
    /// back to it and the search terminates. It is bounded too: after
    /// 2^18 visits it gives up, and the answer is unreachable
    /// with the label `pki.chain.search-limit`. Generated graphs stay far
    /// below it (a test finds 2^12 enough at the largest configuration): a
    /// path has at most one edge per certificate, and only extras add a
    /// second candidate issuer, at most [`EXTRAS_LIMIT`](super::EXTRAS_LIMIT)
    /// of them.
    ///
    /// # Errors
    ///
    /// The labels of the blocking defects when no path is valid.
    pub fn reachable(&self, context: &ChainContext) -> Result<Vec<usize>, Vec<Label>> {
        self.reachable_within(context, SEARCH_STEPS)
    }

    /// Whether `path` (edges, leaf first, anchor last) is valid in
    /// `context` by the rules [`reachable`](Self::reachable) applies:
    /// every certificate issued by the next one's subject (name and key),
    /// every certificate but the last valid on its own, and the path as a
    /// whole within its constraints. The last certificate is taken as the
    /// trust anchor, so it is not validated; that it is one is the
    /// caller's to check, as is that the path starts at the leaf.
    ///
    /// It accepts two paths the search never returns, both valid under
    /// RFC 5280: one that comes back to an entity through another of its
    /// certificates (a loop RFC 4158 5.2 tells a builder to avoid, not a
    /// rule of section 6), and one that passes through a trust anchor's
    /// certificate before its last (validated there as any other).
    ///
    /// # Errors
    ///
    /// The labels of every rule the path breaks, sorted by id and without
    /// repeats; an empty path or an edge outside the graph breaks the
    /// issuer name rule (`pki.chain.wrong-issuer-name`).
    pub fn check_path(&self, path: &[usize], context: &ChainContext) -> Result<(), Vec<Label>> {
        if path.is_empty() || path.iter().any(|&edge| edge >= self.edges.len()) {
            return Err(vec![WRONG_ISSUER_NAME]);
        }
        let mut blocked = Vec::new();
        for pair in path.windows(2) {
            blocked.extend(self.edge_blocks(pair[0], context));
            blocked.extend(self.step_blocks(pair[0], pair[1]));
        }
        blocked.extend(self.path_blocks(path, context));
        blocked.sort_by_key(|label| label.id);
        blocked.dedup();
        if blocked.is_empty() {
            Ok(())
        } else {
            Err(blocked)
        }
    }

    /// The name constraints of `path` (edges, leaf first, anchor last), pair
    /// by pair, the anchor's among them: RFC 5280 takes the subtrees of the
    /// anchor from the input (6.1.1), so [`check_path`](Self::check_path)
    /// does not apply them, and a library may.
    #[must_use]
    pub fn name_scan(&self, path: &[usize]) -> NameScan {
        let edges: Vec<&Edge> = path.iter().filter_map(|&e| self.edges.get(e)).collect();
        if edges.len() == path.len() {
            names::scan(&edges, false)
        } else {
            NameScan::default()
        }
    }

    /// Whether a subject and an issuer name of the graph differ in their
    /// bytes and are the same name under RFC 5280 7.1 (the comparison of
    /// 4.1.2.4 and 6.1.3 (a)(4)), which a library may or may not take for
    /// equal.
    #[must_use]
    pub fn has_canonical_name_variants(&self) -> bool {
        self.edges.iter().any(|child| {
            self.edges.iter().any(|parent| {
                child.parts.tbs.issuer != parent.parts.tbs.subject
                    && names::same_canonical(&child.parts.tbs.issuer, &parent.parts.tbs.subject)
            })
        })
    }

    pub(super) fn reachable_within(
        &self,
        context: &ChainContext,
        limit: usize,
    ) -> Result<Vec<usize>, Vec<Label>> {
        self.search(context, limit, true)
    }

    /// The search of [`reachable_within`](Self::reachable_within), with
    /// `distinct_subjects` false letting a path come back to an entity
    /// through another of its certificates, as before RFC 4158 5.2 loop
    /// detection was applied; kept to compare the two.
    fn search(
        &self,
        context: &ChainContext,
        limit: usize,
        distinct_subjects: bool,
    ) -> Result<Vec<usize>, Vec<Label>> {
        let steps = (0..self.edges.len())
            .map(|edge| {
                self.issuer_candidates(edge)
                    .into_iter()
                    .map(|next| (next, self.step_blocks(edge, next)))
                    .collect()
            })
            .collect();
        let mut search = Search {
            graph: self,
            context,
            steps,
            visited: vec![false; self.edges.len()],
            subjects: vec![
                false;
                if distinct_subjects {
                    self.entities.len()
                } else {
                    0
                }
            ],
            path: Vec::new(),
            blocked: Vec::new(),
            left: limit,
        };
        if search.walk(self.leaf, false) {
            return Ok(search.path);
        }
        let mut blocked = search.blocked;
        if search.left == 0 {
            blocked.push(SEARCH_LIMIT);
        }
        blocked.sort_by_key(|label| label.id);
        blocked.dedup();
        Err(blocked)
    }

    /// What stops a path through `edge`, a certificate that is not an
    /// anchor, whichever path it is on: its validity at the context's time,
    /// its basicConstraints and keyCertSign, and the leaf's purpose. The
    /// search does not apply it to an anchor; a validator that checks its
    /// anchors (`ChecksAnchorValidity`) may.
    pub fn edge_blocks(&self, edge: usize, context: &ChainContext) -> Vec<Label> {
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
                EdgeDefect::EkuMissingServerAuth if defect.in_effect(context) => {
                    blocks.push(EKU_MISSING_SERVER_AUTH);
                }
                _ => {}
            }
        }
        blocks
    }

    /// The certificates a path builder may try as the issuer of `edge`'s:
    /// those whose subject is its issuer name, and the certificates of the
    /// entity that signed it, whatever their name (so that a wrong issuer
    /// name is reported as such). In edge order.
    fn issuer_candidates(&self, edge: usize) -> Vec<usize> {
        let Some(child) = self.edges.get(edge) else {
            return Vec::new();
        };
        (0..self.edges.len())
            .filter(|&at| {
                self.edges.get(at).is_some_and(|parent| {
                    parent.parts.tbs.subject == child.parts.tbs.issuer
                        || parent.subject == child.issuer
                })
            })
            .collect()
    }

    /// What stops the step from the certificate of `child` to the one of
    /// `parent` as its issuer: a name that is not the parent's subject
    /// (6.1.3 (a)(4)), or a signature the parent's key does not verify
    /// (6.1.3 (a)(1)), which is the case of a same-name decoy and of a
    /// certificate whose signature a violation broke.
    fn step_blocks(&self, child: usize, parent: usize) -> Vec<Label> {
        let (Some(child), Some(parent)) = (self.edges.get(child), self.edges.get(parent)) else {
            return Vec::new();
        };
        let mut blocks = Vec::new();
        if parent.parts.tbs.subject != child.parts.tbs.issuer {
            blocks.push(WRONG_ISSUER_NAME);
        }
        let signed_by = self
            .entities
            .get(child.issuer)
            .map(|issuer| (issuer.key.0, child.parts.issuer_index));
        let parent_key = self.entities.get(parent.subject).map(|subject| subject.key);
        if signed_by.is_none() || signed_by != parent_key || !child.signature_intact() {
            blocks.push(BAD_SIGNATURE);
        }
        blocks
    }

    /// How many of `edges` count against a limit: those that are not
    /// self-issued (6.1.4 (l); the same DN in subject and issuer), or all
    /// of them for a graph that counts them (`counts`).
    fn counted(&self, edges: &[usize], with_self_issued: bool) -> usize {
        edges
            .iter()
            .filter_map(|&edge| self.edges.get(edge))
            .filter(|edge| {
                with_self_issued || !same_name(&edge.parts.tbs.subject, &edge.parts.tbs.issuer)
            })
            .count()
    }

    /// What stops `path` (edges, leaf first, anchor last) as a whole.
    fn path_blocks(&self, path: &[usize], context: &ChainContext) -> Vec<Label> {
        let mut blocks = Vec::new();
        // The CAs below the certificate at position `at` are the ones at
        // positions 1..at; a self-issued one is not counted.
        for (at, &edge) in path
            .iter()
            .enumerate()
            .take(path.len().saturating_sub(1))
            .skip(1)
        {
            let Some(edge) = self.edges.get(edge) else {
                continue;
            };
            //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.4
            //= type=implementation
            //# If the certificate was not self-issued, verify that
            //# max_path_length is greater than zero and decrement
            //# max_path_length by 1.
            let below = self.counted(path.get(1..at).unwrap_or_default(), self.counts.path_len);
            if edge
                .path_len
                .is_some_and(|limit| u64::try_from(below).is_ok_and(|n| n > limit))
            {
                blocks.push(PATH_LEN_EXCEEDED);
            }
        }
        let below_anchor: Vec<&Edge> = path
            .iter()
            .take(path.len().saturating_sub(1))
            .filter_map(|&edge| self.edges.get(edge))
            .collect();
        blocks.extend(names::path_blocks(
            &below_anchor,
            self.empty_dn_excludes_nothing,
        ));
        if context
            .peer_name
            .as_ref()
            .is_some_and(|n| !self.leaf_names.contains(n))
        {
            blocks.push(LEAF_PEER_NAME_MISMATCH);
        }
        let intermediates = self.counted(
            path.get(1..path.len().saturating_sub(1))
                .unwrap_or_default(),
            self.counts.depth,
        );
        if context
            .max_depth
            .is_some_and(|limit| intermediates > usize::from(limit))
        {
            blocks.push(MAX_DEPTH_EXCEEDED);
        }
        if let Some(label) = context
            .policy
            .as_ref()
            .and_then(|input| self.policy_blocks(path, input))
        {
            blocks.push(label);
        }
        blocks
    }
}

impl ChainGraph {
    /// What the policy processing of RFC 5280 6.1 says of `path` (edges,
    /// anchor last) with the policy inputs `input`: the certificates below
    /// the anchor, the first one the anchor issued first.
    pub(super) fn policy_blocks(&self, path: &[usize], input: &PolicyInput) -> Option<Label> {
        let certs: Vec<PolicyCert> = path
            .iter()
            .take(path.len().saturating_sub(1))
            .rev()
            .filter_map(|&edge| self.edges.get(edge).map(PolicyCert::of))
            .collect();
        match policy::process(&certs, input) {
            Ok(()) => None,
            Err(PolicyFailure::ExplicitPolicyUnmet) => Some(EXPLICIT_POLICY_UNMET),
            Err(PolicyFailure::MappingToAnyPolicy) => Some(POLICY_MAPPING_ANY_POLICY),
        }
    }

    /// Whether the policy processing of RFC 5280 6.1 fails on `path` (edges,
    /// anchor last) when no explicit policy is asked for and the
    /// user-initial-policy-set is `initial` (empty: any-policy): what a
    /// validator that processes policies whether it is asked to or not
    /// would refuse.
    pub(crate) fn policy_fails_unasked(&self, path: &[usize], initial: &[Vec<u8>]) -> bool {
        let input = PolicyInput {
            initial: initial.to_vec(),
            ..PolicyInput::default()
        };
        self.policy_blocks(path, &input).is_some()
    }
}

/// The most edges [`ChainGraph::reachable`] visits.
const SEARCH_STEPS: usize = 1 << 18;

/// The label of an answer of [`ChainGraph::reachable`] whose search gave
/// up after 2^18 visits, so the answer is not known. No rule is broken:
/// how a path is found is outside RFC 5280 (6.1).
pub const SEARCH_LIMIT: Label = Label {
    id: "pki.chain.search-limit",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-6.1"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

struct Search<'a> {
    graph: &'a ChainGraph,
    context: &'a ChainContext,
    /// For each edge, its issuer candidates with what stops each step.
    steps: Vec<Vec<(usize, Vec<Label>)>>,
    visited: Vec<bool>,
    /// The entities that are the subject of a certificate on the current
    /// path; empty when repeats are allowed.
    subjects: Vec<bool>,
    path: Vec<usize>,
    blocked: Vec<Label>,
    /// The visits left before the search gives up.
    left: usize,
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
        let Some(left) = self.left.checked_sub(1) else {
            return false;
        };
        self.left = left;
        let Some(seen) = self.visited.get_mut(edge) else {
            return false;
        };
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1
        //= type=implementation
        //# A certificate MUST NOT appear more than once in a prospective
        //#    certification path.
        if std::mem::replace(seen, true) {
            return false;
        }
        // RFC 4158 5.2: a path that comes back to an entity (a name and a
        // key) through another of its certificates is a loop. A valid path
        // never needs one: cutting the loop out leaves a valid path, with
        // no more CAs below any certificate and fewer constraints.
        let subject = self.graph.edges.get(edge).map(|e| e.subject);
        if let Some(slot) = subject.and_then(|s| self.subjects.get_mut(s))
            && std::mem::replace(slot, true)
        {
            if let Some(seen) = self.visited.get_mut(edge) {
                *seen = false;
            }
            return false;
        }
        self.path.push(edge);
        if self.graph.is_anchor(edge) {
            let blocks = self.graph.path_blocks(&self.path, self.context);
            if blocks.is_empty() && !dead {
                return true;
            }
            self.blocked.extend(blocks);
        } else {
            let blocks = self.graph.edge_blocks(edge, self.context);
            let dead = dead || !blocks.is_empty();
            self.blocked.extend(blocks);
            let steps = self.steps.get(edge).cloned().unwrap_or_default();
            for (next, step) in steps {
                if self.visited.get(next).is_none_or(|&seen| seen) {
                    continue;
                }
                let dead = dead || !step.is_empty();
                self.blocked.extend(step);
                if self.walk(next, dead) {
                    return true;
                }
            }
        }
        self.path.pop();
        if let Some(seen) = self.visited.get_mut(edge) {
            *seen = false;
        }
        if let Some(slot) = subject.and_then(|s| self.subjects.get_mut(s)) {
            *slot = false;
        }
        false
    }
}

#[cfg(all(test, feature = "ed25519"))]
mod tests {
    use super::EXPLICIT_POLICY_UNMET;
    use crate::engine::{Budget, TestCase};
    use crate::pki::{
        ChainContext, ChainProfile, Expectation, KeyKind, KeyPool, PathCase, PolicyInput,
    };

    fn edges(case: &PathCase, path: &[u32]) -> Vec<usize> {
        path.iter()
            .map(|&at| case.graph.pool[usize::try_from(at).expect("an index")])
            .collect()
    }

    /// The expected path of a reachable case passes `check_path`; on an
    /// unreachable chain without extras the backbone breaks only rules the
    /// expectation names, and the backbone with two links swapped or cut
    /// short breaks the issuer step.
    #[test]
    fn a_path_is_checked_by_the_rules_of_the_search() {
        let pool = KeyPool::new(31);
        let profile = ChainProfile::new(vec![KeyKind::Ed25519])
            .expect("kinds")
            .with_defects_max(2)
            .with_extras_max(0);
        let (mut valid, mut broken) = (0, 0);
        for seed in 0..300 {
            let case = profile
                .generate(&mut TestCase::random(seed, Budget::default()), &pool)
                .expect("generates");
            let graph = &case.graph;
            // Without extras the edges are the backbone, root first.
            let backbone: Vec<usize> = (0..graph.edges.len()).rev().collect();
            assert_eq!(backbone[0], graph.leaf, "seed {seed}");
            match &case.expected {
                Expectation::Reachable(path) => {
                    assert_eq!(graph.check_path(&edges(&case, path), &case.context), Ok(()));
                    valid += 1;
                }
                Expectation::Unreachable(labels) => {
                    let got = graph
                        .check_path(&backbone, &case.context)
                        .expect_err("no valid path");
                    assert!(got.iter().all(|l| labels.contains(l)), "seed {seed}");
                    broken += 1;
                }
            }
            if backbone.len() >= 3 {
                let mut swapped = backbone.clone();
                swapped.swap(0, 1);
                let got = graph
                    .check_path(&swapped, &case.context)
                    .expect_err("swapped");
                assert!(got.contains(&super::BAD_SIGNATURE), "seed {seed}: {got:?}");
                let skipped: Vec<usize> = [backbone[0]]
                    .into_iter()
                    .chain(backbone[2..].iter().copied())
                    .collect();
                let got = graph
                    .check_path(&skipped, &case.context)
                    .expect_err("skipped");
                assert!(
                    got.contains(&super::WRONG_ISSUER_NAME),
                    "seed {seed}: {got:?}"
                );
            }
        }
        assert!(valid > 50 && broken > 50, "{valid} {broken}");
    }

    #[test]
    fn an_empty_path_or_an_edge_outside_the_graph_is_no_path() {
        let pool = KeyPool::new(31);
        let case = ChainProfile::new(vec![KeyKind::Ed25519])
            .expect("kinds")
            .generate(&mut TestCase::random(0, Budget::default()), &pool)
            .expect("generates");
        let graph = &case.graph;
        let wrong = Err(vec![super::WRONG_ISSUER_NAME]);
        assert_eq!(graph.check_path(&[], &case.context), wrong);
        assert_eq!(
            graph.check_path(&[graph.leaf, graph.edges.len()], &case.context),
            wrong
        );
    }

    fn subjects_repeat(case: &PathCase, path: &[u32]) -> bool {
        let mut seen = std::collections::BTreeSet::new();
        path.iter().any(|&at| {
            let edge = case.graph.pool[usize::try_from(at).expect("an index")];
            !seen.insert(case.graph.edges[edge].subject)
        })
    }

    /// Loop detection by entity changes no answer and no reason on a
    /// sample of the largest graphs, and no expected path has an entity
    /// twice.
    #[test]
    fn no_path_comes_back_to_an_entity_and_the_answers_stay() {
        let pool = KeyPool::new(31);
        let profile = ChainProfile::new(vec![KeyKind::Ed25519])
            .expect("kinds")
            .with_depth_max(crate::pki::DEPTH_LIMIT)
            .with_defects_max(3)
            .with_extras_max(crate::pki::EXTRAS_LIMIT);
        let (mut reachable, mut loops) = (0, 0);
        for seed in 0..300 {
            let case = profile
                .generate(&mut TestCase::random(seed, Budget::default()), &pool)
                .expect("generates");
            let with = case.graph.search(&case.context, super::SEARCH_STEPS, true);
            let without = case.graph.search(&case.context, super::SEARCH_STEPS, false);
            assert_eq!(with.is_ok(), without.is_ok(), "seed {seed}");
            // A path that loops can pass a CA that no loop-free path does, and
            // that CA's constraints (a decoy's nameConstraints) add labels.
            if let (Err(a), Err(b)) = (&with, &without) {
                assert!(a.iter().all(|label| b.contains(label)), "seed {seed}");
            }
            if let Ok(path) = &without {
                let path: Vec<u32> = path
                    .iter()
                    .map(|&e| {
                        let at = case
                            .graph
                            .pool
                            .iter()
                            .position(|&p| p == e)
                            .expect("in the pool");
                        u32::try_from(at).expect("an index")
                    })
                    .collect();
                loops += usize::from(subjects_repeat(&case, &path));
            }
            if let Expectation::Reachable(path) = &case.expected {
                reachable += 1;
                assert!(!subjects_repeat(&case, path), "seed {seed}: {path:?}");
            }
        }
        assert!(reachable > 50, "{reachable}");
        eprintln!("paths with a repeated entity without loop detection: {loops}");
    }

    #[test]
    fn a_dead_path_does_not_hide_a_valid_one_through_the_same_issuer() {
        let pool = KeyPool::new(1);
        let profile = ChainProfile::new(vec![KeyKind::Ed25519])
            .expect("kinds")
            .with_defects_max(0)
            .with_extras_max(0);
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
        cross.parts.tbs.issuer = graph.entities[0].name.to_node();
        cross.parts.issuer_index = graph.entities[0].key.1;
        graph.edges[2].validity = (case.context.time - 2, case.context.time - 1);
        graph.edges.push(cross);
        assert_eq!(graph.reachable(&case.context), Ok(vec![3, 4, 0]));
        // Whichever of the two the search tries first.
        graph.edges.swap(2, 4);
        assert_eq!(graph.reachable(&case.context), Ok(vec![3, 2, 0]));
    }

    #[test]
    fn an_explicit_policy_is_met_by_a_policy_every_certificate_but_the_anchor_asserts() {
        let pool = KeyPool::new(1);
        let profile = ChainProfile::new(vec![KeyKind::Ed25519])
            .expect("kinds")
            .with_defects_max(0)
            .with_extras_max(0)
            .with_depth_max(1);
        let case = (0..64)
            .map(|seed| {
                let mut tc = TestCase::random(seed, Budget::default());
                profile.generate(&mut tc, &pool).expect("generates")
            })
            .find(|case| case.graph.edges.len() == 3)
            .expect("a root, a CA and a leaf");
        let mut graph = case.graph.clone();
        let one = vec![0x2b, 0x06, 0x01, 0x04, 0x01, 0x81, 0xfd, 0x59, 0x03];
        let two = vec![0x2b, 0x06, 0x01, 0x04, 0x01, 0x81, 0xfd, 0x59, 0x02];
        let context = |initial: Vec<Vec<u8>>| ChainContext {
            time: case.context.time,
            purpose: None,
            peer_name: None,
            max_depth: None,
            policy: Some(PolicyInput {
                initial,
                explicit: true,
                inhibit_any: false,
                inhibit_map: false,
            }),
        };
        let unmet = Err(vec![EXPLICIT_POLICY_UNMET]);
        // No certificate asserts a policy, as the generator makes them.
        assert_eq!(graph.reachable(&context(vec![])), unmet);
        for edge in &mut graph.edges {
            edge.policies = vec![one.clone()];
        }
        assert!(graph.reachable(&context(vec![])).is_ok());
        assert!(
            graph
                .reachable(&context(vec![super::policy::any_policy(), two.clone()]))
                .is_ok()
        );
        assert!(graph.reachable(&context(vec![one.clone()])).is_ok());
        assert_eq!(graph.reachable(&context(vec![two.clone()])), unmet);
        // The anchor's policies are not looked at.
        graph.edges[0].policies.clear();
        assert!(graph.reachable(&context(vec![])).is_ok());
        // A CA that asserts another policy leaves none for the path.
        graph.edges[1].policies = vec![two.clone()];
        assert_eq!(graph.reachable(&context(vec![])), unmet);
        graph.edges[1].policies = vec![two, one];
        assert!(graph.reachable(&context(vec![])).is_ok());
        // Without initial-explicit-policy nothing is asked.
        graph.edges[2].policies.clear();
        let mut free = context(vec![]);
        free.policy = Some(PolicyInput::default());
        assert!(graph.reachable(&free).is_ok());
    }

    fn push(edge: &mut crate::pki::Edge, extension: &crate::pki::Extension) {
        edge.parts
            .tbs
            .extensions
            .push(extension.to_node().expect("encodes"));
    }

    #[test]
    fn the_policy_extensions_of_a_path_bind_only_when_the_context_asks_for_policy_processing() {
        use crate::pki::{PolicyConstraints, PolicyMapping, PolicyMappings};
        let pool = KeyPool::new(1);
        let profile = ChainProfile::new(vec![KeyKind::Ed25519])
            .expect("kinds")
            .with_defects_max(0)
            .with_extras_max(0)
            .with_depth_max(1);
        let case = (0..64)
            .map(|seed| {
                let mut tc = TestCase::random(seed, Budget::default());
                profile.generate(&mut tc, &pool).expect("generates")
            })
            .find(|case| case.graph.edges.len() == 3)
            .expect("a root, a CA and a leaf");
        let (ca, leaf) = (1, 2);
        let one = vec![0x2b, 0x06, 0x01, 0x04, 0x01, 0x81, 0xfd, 0x59, 0x03];
        let asks = |explicit: bool| ChainContext {
            time: case.context.time,
            purpose: None,
            peer_name: None,
            max_depth: None,
            policy: Some(PolicyInput {
                explicit,
                ..PolicyInput::default()
            }),
        };
        let silent = ChainContext {
            policy: None,
            ..asks(false)
        };
        // requireExplicitPolicy 1 on the CA takes effect at the leaf, where
        // no policy is valid.
        let mut graph = case.graph.clone();
        let require = PolicyConstraints {
            require_explicit_policy: Some(1),
            inhibit_policy_mapping: None,
        };
        push(&mut graph.edges[ca], &require.to_extension());
        assert!(graph.reachable(&silent).is_ok());
        assert_eq!(
            graph.reachable(&asks(false)),
            Err(vec![EXPLICIT_POLICY_UNMET])
        );
        // The policies of both certificates meet it, and requireExplicitPolicy
        // 2 does not reach the leaf.
        let mut met = graph.clone();
        met.edges[ca].policies = vec![one.clone()];
        met.edges[leaf].policies = vec![one.clone()];
        assert!(met.reachable(&asks(false)).is_ok());
        let mut late = graph.clone();
        late.edges[ca].parts.tbs.extensions.pop();
        let require = PolicyConstraints {
            require_explicit_policy: Some(2),
            ..require
        };
        push(&mut late.edges[ca], &require.to_extension());
        assert!(late.reachable(&asks(false)).is_ok());
        // A mapping from anyPolicy fails the path when policies are
        // processed and is not looked at otherwise.
        let mut mapped = case.graph.clone();
        let mapping = PolicyMappings {
            mappings: vec![PolicyMapping {
                issuer_domain_policy: crate::pki::oid::ANY_POLICY.to_vec(),
                subject_domain_policy: vec![1, 3, 6, 1, 4, 1, 32473, 3],
            }],
        };
        push(&mut mapped.edges[ca], &mapping.to_extension());
        assert!(mapped.reachable(&silent).is_ok());
        assert_eq!(
            mapped.reachable(&asks(false)),
            Err(vec![super::POLICY_MAPPING_ANY_POLICY])
        );
        assert!(mapped.policy_fails_unasked(&[leaf, ca, 0], &[]));
        assert!(!case.graph.policy_fails_unasked(&[leaf, ca, 0], &[]));
    }
}
