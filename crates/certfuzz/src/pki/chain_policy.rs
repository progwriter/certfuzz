// SPDX-License-Identifier: Apache-2.0
//! The policy processing of RFC 5280 section 6.1: the valid_policy_tree and
//! the explicit_policy, policy_mapping and inhibit_anyPolicy counters over
//! the certificates of a path.
//!
//! Owns the tree and the rules that change it, and what of a certificate
//! they read ([`PolicyCert`]). It must not contain which certificates make a
//! path, nor whether a validator is asked to process policies at all
//! (`chain_reach` decides both).
//!
//! Qualifiers are not modelled: nothing in the outcome depends on them.

use super::chain::Edge;
use super::chain_context::PolicyInput;
use super::oid;
use super::tbs_view::{find_extension, value_root};
use crate::asn1::{Body, Class, EncodeLimits, Node, encode, oid as oid_node};

/// What the policy processing reads of a certificate of the path.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct PolicyCert {
    /// The policyIdentifiers of its certificatePolicies as OID contents
    /// octets; `None` without the extension.
    pub(super) policies: Option<Vec<Vec<u8>>>,
    /// The pairs `(issuerDomainPolicy, subjectDomainPolicy)` of its
    /// policyMappings, in order; empty without the extension.
    pub(super) mappings: Vec<(Vec<u8>, Vec<u8>)>,
    /// requireExplicitPolicy of its policyConstraints.
    pub(super) require_explicit: Option<u64>,
    /// inhibitPolicyMapping of its policyConstraints.
    pub(super) inhibit_mapping: Option<u64>,
    /// The value of its inhibitAnyPolicy.
    pub(super) inhibit_any: Option<u64>,
    /// Its subject and issuer are the same name.
    pub(super) self_issued: bool,
}

impl PolicyCert {
    /// What the certificate of `edge` says: its policies as the graph holds
    /// them, the rest read from its extensions as a validator reads them
    /// (so after a violation changed them). A value that cannot be read
    /// counts as absent.
    pub(super) fn of(edge: &Edge) -> Self {
        let extensions = &edge.parts.tbs.extensions;
        let value = |arcs| find_extension(extensions, arcs).and_then(|(e, _)| value_root(e));
        let mappings_root = value(oid::POLICY_MAPPINGS);
        let mappings = match mappings_root.as_ref().map(|root| &root.body) {
            Some(Body::Constructed(pairs)) => pairs
                .iter()
                .filter_map(|pair| match &pair.body {
                    Body::Constructed(ids) => match (&ids.first()?.body, &ids.get(1)?.body) {
                        (Body::Primitive(from), Body::Primitive(to)) => {
                            Some((from.clone(), to.clone()))
                        }
                        _ => None,
                    },
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        };
        let constraints_root = value(oid::POLICY_CONSTRAINTS);
        let constraints: &[Node] = match constraints_root.as_ref().map(|root| &root.body) {
            Some(Body::Constructed(fields)) => fields,
            _ => &[],
        };
        let skip = |number: u32| {
            constraints
                .iter()
                .find(|f| {
                    f.tag.class == Class::ContextSpecific
                        && !f.tag.constructed
                        && f.tag.number == number
                })
                .and_then(unsigned)
        };
        Self {
            // An extension without a policy leaves the tree as no extension
            // does: NULL.
            policies: (!edge.policies.is_empty()).then(|| edge.policies.clone()),
            mappings,
            require_explicit: skip(0),
            inhibit_mapping: skip(1),
            inhibit_any: value(oid::INHIBIT_ANY_POLICY).as_ref().and_then(unsigned),
            self_issued: same_name(&edge.parts.tbs.subject, &edge.parts.tbs.issuer),
        }
    }
}

/// Whether `edge` marks one of the policy extensions critical, which a
/// validator that processes none of them (webpki) refuses as an extension
/// it does not support.
pub(super) fn has_critical_policy_extension(edge: &Edge) -> bool {
    [
        oid::CERTIFICATE_POLICIES,
        oid::POLICY_MAPPINGS,
        oid::POLICY_CONSTRAINTS,
        oid::INHIBIT_ANY_POLICY,
    ]
    .into_iter()
    .any(|arcs| {
        find_extension(&edge.parts.tbs.extensions, arcs).is_some_and(|(_, critical)| critical)
    })
}

/// Takes the policyMappings and inhibitAnyPolicy extensions off `edge` when
/// it has no certificatePolicies, as OpenSSL reads it: `policy_cache_new`
/// (crypto/x509/pcy_cache.c) returns at an absent certificatePolicies
/// before it parses either. Returns whether it took any.
pub(super) fn drop_extensions_read_with_policies(edge: &mut Edge) -> bool {
    if !edge.policies.is_empty() {
        return false;
    }
    let extensions = &mut edge.parts.tbs.extensions;
    let before = extensions.len();
    extensions.retain(|e| {
        let one = std::slice::from_ref(e);
        find_extension(one, oid::POLICY_MAPPINGS).is_none()
            && find_extension(one, oid::INHIBIT_ANY_POLICY).is_none()
    });
    extensions.len() != before
}

/// Whether two names encode to the same octets, which is what the
/// self-issued test of RFC 5280 6.1.4 (h) compares (a `Node` also holds
/// the labels of its deviations).
pub(super) fn same_name(a: &Node, b: &Node) -> bool {
    let limits = EncodeLimits::default();
    matches!((encode(a, &limits), encode(b, &limits)), (Ok(a), Ok(b)) if a == b)
}

/// The value of a primitive INTEGER or implicitly tagged INTEGER node that
/// is not negative and fits 64 bits.
fn unsigned(node: &Node) -> Option<u64> {
    let Body::Primitive(octets) = &node.body else {
        return None;
    };
    if octets.is_empty() || octets.len() > 9 || octets[0] & 0x80 != 0 {
        return None;
    }
    octets.iter().try_fold(0u64, |value, &octet| {
        value.checked_mul(256)?.checked_add(u64::from(octet))
    })
}

/// Why the policy processing of a path fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PolicyFailure {
    /// explicit_policy is 0 and the valid_policy_tree is NULL (6.1.3 (f),
    /// 6.1.5).
    ExplicitPolicyUnmet,
    /// A policyMappings extension maps to or from anyPolicy (6.1.4 (a)).
    MappingToAnyPolicy,
}

/// The contents octets of anyPolicy (2.5.29.32.0).
pub(super) fn any_policy() -> Vec<u8> {
    match &oid_node(oid::ANY_POLICY).body {
        Body::Primitive(octets) => octets.clone(),
        _ => Vec::new(),
    }
}

struct TreeNode {
    policy: Vec<u8>,
    parent: Option<usize>,
    depth: usize,
    expected: Vec<Vec<u8>>,
    alive: bool,
}

/// The valid_policy_tree: node 0 is the root, which stays while the tree is
/// not NULL.
struct Tree {
    nodes: Vec<TreeNode>,
    any: Vec<u8>,
}

impl Tree {
    fn new() -> Self {
        let any = any_policy();
        Self {
            nodes: vec![TreeNode {
                policy: any.clone(),
                parent: None,
                depth: 0,
                expected: vec![any.clone()],
                alive: true,
            }],
            any,
        }
    }

    fn is_null(&self) -> bool {
        !self.nodes.first().is_some_and(|root| root.alive)
    }

    fn nullify(&mut self) {
        self.nodes.iter_mut().for_each(|n| n.alive = false);
    }

    fn at_depth(&self, depth: usize) -> Vec<usize> {
        (0..self.nodes.len())
            .filter(|&at| self.nodes[at].alive && self.nodes[at].depth == depth)
            .collect()
    }

    fn children(&self, node: usize) -> Vec<usize> {
        (0..self.nodes.len())
            .filter(|&at| self.nodes[at].alive && self.nodes[at].parent == Some(node))
            .collect()
    }

    fn add(&mut self, parent: usize, policy: Vec<u8>, expected: Vec<Vec<u8>>) {
        let depth = self.nodes[parent].depth + 1;
        self.nodes.push(TreeNode {
            policy,
            parent: Some(parent),
            depth,
            expected,
            alive: true,
        });
    }

    /// Deletes `node` and its descendants.
    fn delete(&mut self, node: usize) {
        self.nodes[node].alive = false;
        for child in self.children(node) {
            self.delete(child);
        }
    }

    /// Deletes the nodes of depth `depth` or less without children, until
    /// there are none.
    fn prune(&mut self, depth: usize) {
        loop {
            let childless = (0..self.nodes.len()).find(|&at| {
                self.nodes[at].alive
                    && self.nodes[at].depth <= depth
                    && self.children(at).is_empty()
            });
            match childless {
                Some(at) => self.nodes[at].alive = false,
                None => return,
            }
        }
    }

    /// 6.1.3 (d), for certificate `i`.
    fn assert_policies(
        &mut self,
        i: usize,
        policies: &[Vec<u8>],
        inhibit_any: u64,
        self_issued_below_last: bool,
    ) {
        let any = self.any.clone();
        for policy in policies.iter().filter(|p| **p != any) {
            let parents: Vec<usize> = self
                .at_depth(i - 1)
                .into_iter()
                .filter(|&at| self.nodes[at].expected.contains(policy))
                .collect();
            if parents.is_empty() {
                let any_node = self
                    .at_depth(i - 1)
                    .into_iter()
                    .find(|&at| self.nodes[at].policy == self.any);
                if let Some(parent) = any_node {
                    self.add(parent, policy.clone(), vec![policy.clone()]);
                }
            }
            for parent in parents {
                self.add(parent, policy.clone(), vec![policy.clone()]);
            }
        }
        if policies.contains(&any) && (inhibit_any > 0 || self_issued_below_last) {
            for parent in self.at_depth(i - 1) {
                let present: Vec<Vec<u8>> = self
                    .children(parent)
                    .iter()
                    .map(|&c| self.nodes[c].policy.clone())
                    .collect();
                for value in self.nodes[parent].expected.clone() {
                    if !present.contains(&value) {
                        self.add(parent, value.clone(), vec![value]);
                    }
                }
            }
        }
        self.prune(i - 1);
    }

    /// 6.1.4 (b), for certificate `i`.
    fn map_policies(&mut self, i: usize, mappings: &[(Vec<u8>, Vec<u8>)], mapping_allowed: bool) {
        let mut issuers: Vec<&Vec<u8>> = Vec::new();
        for (issuer, _) in mappings {
            if !issuers.contains(&issuer) {
                issuers.push(issuer);
            }
        }
        for issuer in issuers {
            let subjects: Vec<Vec<u8>> = mappings
                .iter()
                .filter(|(from, _)| from == issuer)
                .map(|(_, to)| to.clone())
                .collect();
            let nodes: Vec<usize> = self
                .at_depth(i)
                .into_iter()
                .filter(|&at| self.nodes[at].policy == *issuer)
                .collect();
            if mapping_allowed {
                if nodes.is_empty() {
                    let any_node = self
                        .at_depth(i)
                        .into_iter()
                        .find(|&at| self.nodes[at].policy == self.any);
                    if let Some(parent) = any_node.and_then(|at| self.nodes[at].parent) {
                        self.add(parent, issuer.clone(), subjects);
                    }
                } else {
                    for at in nodes {
                        self.nodes[at].expected.clone_from(&subjects);
                    }
                }
            } else {
                for at in nodes {
                    self.delete(at);
                }
                self.prune(i - 1);
            }
        }
    }

    /// 6.1.5 (g), for a path of `n` certificates and a user-initial-policy-set
    /// that is not any-policy.
    fn intersect(&mut self, n: usize, initial: &[Vec<u8>]) {
        let in_set = |tree: &Self| -> Vec<usize> {
            (1..tree.nodes.len())
                .filter(|&at| {
                    tree.nodes[at].alive
                        && tree.nodes[at].parent.is_some_and(|p| {
                            tree.nodes[p].alive && tree.nodes[p].policy == tree.any
                        })
                })
                .collect()
        };
        for at in in_set(self) {
            let policy = &self.nodes[at].policy;
            if self.nodes[at].alive && *policy != self.any && !initial.contains(policy) {
                self.delete(at);
            }
        }
        let any_node = self
            .at_depth(n)
            .into_iter()
            .find(|&at| self.nodes[at].policy == self.any);
        if let Some(any_node) = any_node {
            let kept: Vec<Vec<u8>> = in_set(self)
                .into_iter()
                .map(|at| self.nodes[at].policy.clone())
                .collect();
            if let Some(parent) = self.nodes[any_node].parent {
                for policy in initial.iter().filter(|p| !kept.contains(p)) {
                    self.add(parent, policy.clone(), vec![policy.clone()]);
                }
            }
            self.nodes[any_node].alive = false;
        }
        self.prune(n - 1);
    }
}

/// Processes the policies of `certs`, the certificates of a path below its
/// trust anchor, the one the anchor issued first, with the policy inputs of
/// `input` (6.1.1 (c) to (g)). A user-initial-policy-set that is empty or
/// holds anyPolicy is any-policy: an interpretation, as OpenSSL reads it,
/// for a set that holds anyPolicy among other policies.
///
/// # Errors
///
/// [`PolicyFailure`] for the step that fails.
pub(super) fn process(certs: &[PolicyCert], input: &PolicyInput) -> Result<(), PolicyFailure> {
    let n = certs.len();
    let beyond = u64::try_from(n + 1).unwrap_or(u64::MAX);
    let start = |inhibited: bool| if inhibited { 0 } else { beyond };
    let (mut explicit, mut inhibit_any, mut mapping) = (
        start(input.explicit),
        start(input.inhibit_any),
        start(input.inhibit_map),
    );
    let mut tree = Tree::new();
    for (index, cert) in certs.iter().enumerate() {
        let i = index + 1;
        let last = i == n;
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.3
        //= type=implementation
        //# If the certificate policies extension is not present, set the
        //# valid_policy_tree to NULL.
        match &cert.policies {
            Some(policies) => {
                if !tree.is_null() {
                    tree.assert_policies(i, policies, inhibit_any, !last && cert.self_issued);
                }
            }
            None => tree.nullify(),
        }
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.3
        //= type=implementation
        //# Verify that either explicit_policy is greater than 0 or the
        //# valid_policy_tree is not equal to NULL;
        if explicit == 0 && tree.is_null() {
            return Err(PolicyFailure::ExplicitPolicyUnmet);
        }
        if last {
            explicit = explicit.saturating_sub(1);
            if cert.require_explicit == Some(0) {
                explicit = 0;
            }
            let any = any_policy();
            //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.5
            //= type=implementation
            //# If the valid_policy_tree is not NULL and the user-
            //# initial-policy-set is any-policy, the intersection is
            //# the entire valid_policy_tree.
            // Interpretation: a set that holds anyPolicy among other
            // policies is taken as any-policy, as OpenSSL takes it, not
            // intersected by (g)(iii).
            let any_set = input.initial.is_empty() || input.initial.contains(&any);
            if !tree.is_null() && !any_set {
                tree.intersect(n, &input.initial);
            }
            break;
        }
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.4
        //= type=implementation
        //# If a policy mappings extension is present, verify that the
        //# special value anyPolicy does not appear as an
        //# issuerDomainPolicy or a subjectDomainPolicy.
        let any = any_policy();
        if cert
            .mappings
            .iter()
            .any(|(from, to)| *from == any || *to == any)
        {
            return Err(PolicyFailure::MappingToAnyPolicy);
        }
        tree.map_policies(i, &cert.mappings, mapping > 0);
        if !cert.self_issued {
            explicit = explicit.saturating_sub(1);
            mapping = mapping.saturating_sub(1);
            inhibit_any = inhibit_any.saturating_sub(1);
        }
        if let Some(skip) = cert.require_explicit {
            explicit = explicit.min(skip);
        }
        if let Some(skip) = cert.inhibit_mapping {
            mapping = mapping.min(skip);
        }
        if let Some(skip) = cert.inhibit_any {
            inhibit_any = inhibit_any.min(skip);
        }
    }
    if explicit > 0 || !tree.is_null() {
        Ok(())
    } else {
        Err(PolicyFailure::ExplicitPolicyUnmet)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &[u8] = &[0x2b, 6, 1, 4, 1, 0x81, 0xfd, 0x59, 2];
    const B: &[u8] = &[0x67, 0x81, 0x0c, 1, 2, 1];
    const C: &[u8] = &[0x2b, 6, 1, 4, 1, 0x81, 0xfd, 0x59, 3];

    fn asserting(policies: &[&[u8]]) -> PolicyCert {
        PolicyCert {
            policies: Some(policies.iter().map(|p| p.to_vec()).collect()),
            ..PolicyCert::default()
        }
    }

    fn input(initial: &[&[u8]], explicit: bool) -> PolicyInput {
        PolicyInput {
            initial: initial.iter().map(|p| p.to_vec()).collect(),
            explicit,
            ..PolicyInput::default()
        }
    }

    fn require(mut cert: PolicyCert, skip: u64) -> PolicyCert {
        cert.require_explicit = Some(skip);
        cert
    }

    #[test]
    fn a_path_without_policies_is_valid_unless_a_policy_is_required() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.2
        //= type=test
        //# The initial value of the valid_policy_tree is a single node with
        //# valid_policy anyPolicy, an empty qualifier_set, and an
        //# expected_policy_set with the single value anyPolicy.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.2
        //= type=test
        //# If initial-explicit-policy is set, then the initial value is 0,
        //# otherwise the initial value is n+1.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.3
        //= type=test
        //# If the certificate policies extension is not present, set the
        //# valid_policy_tree to NULL.
        //
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.3
        //= type=test
        //# Verify that either explicit_policy is greater than 0 or the
        //# valid_policy_tree is not equal to NULL;
        let bare = vec![PolicyCert::default(); 3];
        assert_eq!(process(&bare, &PolicyInput::default()), Ok(()));
        assert_eq!(
            process(&bare, &input(&[], true)),
            Err(PolicyFailure::ExplicitPolicyUnmet)
        );
        assert_eq!(process(&[], &input(&[], true)), Ok(()));
    }

    #[test]
    fn a_policy_every_certificate_asserts_meets_a_required_policy_in_the_set() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.3
        //= type=test
        //# If the certificate policies extension is present in the certificate
        //# and the valid_policy_tree is not NULL, process the policy
        //# information by performing the following steps in order:
        let path = vec![asserting(&[A]); 3];
        assert_eq!(process(&path, &input(&[A], true)), Ok(()));
        assert_eq!(process(&path, &input(&[A, B], true)), Ok(()));
        assert_eq!(
            process(&path, &input(&[B], true)),
            Err(PolicyFailure::ExplicitPolicyUnmet)
        );
        // Any-policy: empty, or holding anyPolicy.
        assert_eq!(process(&path, &input(&[], true)), Ok(()));
        assert_eq!(process(&path, &input(&[&any_policy(), B], true)), Ok(()));
        // One certificate that asserts another policy ends the tree.
        let mut broken = path;
        broken[1] = asserting(&[B]);
        assert_eq!(
            process(&broken, &input(&[A], true)),
            Err(PolicyFailure::ExplicitPolicyUnmet)
        );
        assert_eq!(process(&broken, &input(&[A], false)), Ok(()));
    }

    #[test]
    fn require_explicit_policy_takes_effect_when_that_many_certificates_follow() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.4
        //= type=test
        //# If explicit_policy is not 0, decrement explicit_policy by 1.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.5
        //= type=test
        //# If explicit_policy is not 0, decrement explicit_policy by 1.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.5
        //= type=test
        //# If a policy constraints extension is included in the certificate and
        //# requireExplicitPolicy is present and has a value of 0, set the
        //# explicit_policy state variable to 0.
        // Three certificates, none asserting a policy.
        for (at, skip, fails) in [
            (0, 0, true),
            (0, 2, true),
            (0, 3, false),
            (1, 1, true),
            (1, 2, false),
            (2, 0, true),
            (2, 1, false),
        ] {
            let mut path = vec![PolicyCert::default(); 3];
            path[at] = require(PolicyCert::default(), skip);
            let want = if fails {
                Err(PolicyFailure::ExplicitPolicyUnmet)
            } else {
                Ok(())
            };
            assert_eq!(
                process(&path, &PolicyInput::default()),
                want,
                "certificate {at} requires after {skip}"
            );
        }
    }

    #[test]
    fn a_required_policy_the_path_asserts_is_met() {
        let mut path = vec![asserting(&[A]); 3];
        path[0] = require(asserting(&[A]), 0);
        assert_eq!(process(&path, &PolicyInput::default()), Ok(()));
        path[2] = asserting(&[B]);
        assert_eq!(
            process(&path, &PolicyInput::default()),
            Err(PolicyFailure::ExplicitPolicyUnmet)
        );
    }

    fn mapping(from: &[u8], to: &[u8]) -> PolicyCert {
        PolicyCert {
            mappings: vec![(from.to_vec(), to.to_vec())],
            ..asserting(&[from])
        }
    }

    #[test]
    fn a_mapped_policy_is_met_by_the_policy_it_maps_to() {
        let path = vec![mapping(A, B), asserting(&[B])];
        assert_eq!(process(&path, &input(&[A], true)), Ok(()));
        // The leaf asserts the policy the CA does not map.
        let unmapped = vec![mapping(A, B), asserting(&[C])];
        assert_eq!(
            process(&unmapped, &input(&[A], true)),
            Err(PolicyFailure::ExplicitPolicyUnmet)
        );
        // The user's set filters the policies of the first certificate, not
        // the one the leaf ends in (6.1.5 (g)(iii)).
        assert_eq!(
            process(&path, &input(&[B], true)),
            Err(PolicyFailure::ExplicitPolicyUnmet)
        );
    }

    #[test]
    fn inhibited_policy_mapping_removes_what_was_to_be_mapped() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.2
        //= type=test
        //# If initial-policy- mapping-inhibit is set, then the initial value is
        //# 0, otherwise the initial value is n+1.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.4
        //= type=test
        //# If a policy mappings extension is present, then for each
        //# issuerDomainPolicy ID-P in the policy mappings extension:
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.4
        //= type=test
        //# If policy_mapping is not 0, decrement policy_mapping by 1.
        let path = vec![mapping(A, B), asserting(&[B])];
        let inhibited = PolicyInput {
            inhibit_map: true,
            explicit: true,
            ..PolicyInput::default()
        };
        assert_eq!(
            process(&path, &inhibited),
            Err(PolicyFailure::ExplicitPolicyUnmet)
        );
        // Inhibited by an earlier certificate's inhibitPolicyMapping 0.
        let mut by_chain = vec![
            PolicyCert {
                inhibit_mapping: Some(0),
                ..asserting(&[A])
            },
            mapping(A, B),
            asserting(&[B]),
        ];
        assert_eq!(
            process(&by_chain, &input(&[], true)),
            Err(PolicyFailure::ExplicitPolicyUnmet)
        );
        // With inhibitPolicyMapping 1 on the first certificate the second
        // certificate maps.
        by_chain[0].inhibit_mapping = Some(1);
        assert_eq!(process(&by_chain, &input(&[], true)), Ok(()));
    }

    #[test]
    fn a_mapping_to_or_from_any_policy_fails_the_path() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.4
        //= type=test
        //# If a policy mappings extension is present, verify that the
        //# special value anyPolicy does not appear as an
        //# issuerDomainPolicy or a subjectDomainPolicy.
        let any = any_policy();
        for path in [
            vec![mapping(&any, A), asserting(&[A])],
            vec![mapping(A, &any), asserting(&[A])],
        ] {
            assert_eq!(
                process(&path, &PolicyInput::default()),
                Err(PolicyFailure::MappingToAnyPolicy)
            );
        }
        // The leaf's mappings are not processed (6.1.4 is for i < n).
        let leaf = vec![asserting(&[A]), mapping(&any, A)];
        assert_eq!(process(&leaf, &PolicyInput::default()), Ok(()));
    }

    #[test]
    fn any_policy_stands_for_every_policy_until_it_is_inhibited() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.2
        //= type=test
        //# If initial-any-policy- inhibit is set, then the initial value is 0,
        //# otherwise the initial value is n+1.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.4
        //= type=test
        //# If inhibit_anyPolicy is not 0, decrement inhibit_anyPolicy by 1.
        let any = any_policy();
        let path = vec![asserting(&[&any]), asserting(&[A])];
        assert_eq!(process(&path, &input(&[A], true)), Ok(()));
        // With inhibit_anyPolicy 0 the first certificate's anyPolicy
        // expands to nothing, so the tree is NULL from there on.
        let inhibited = PolicyInput {
            inhibit_any: true,
            explicit: true,
            initial: vec![A.to_vec()],
            ..PolicyInput::default()
        };
        assert_eq!(
            process(&path, &inhibited),
            Err(PolicyFailure::ExplicitPolicyUnmet)
        );
        // A leaf that asserts only anyPolicy stands for the policies of the
        // certificate before it.
        let any_leaf = vec![asserting(&[A]), asserting(&[&any])];
        assert_eq!(process(&any_leaf, &input(&[A], true)), Ok(()));
        assert_eq!(
            process(&any_leaf, &inhibited),
            Err(PolicyFailure::ExplicitPolicyUnmet)
        );
        // inhibitAnyPolicy 0 on the first certificate does the same.
        let mut by_chain = any_leaf;
        by_chain[0].inhibit_any = Some(0);
        assert_eq!(
            process(&by_chain, &input(&[A], true)),
            Err(PolicyFailure::ExplicitPolicyUnmet)
        );
        by_chain[0].inhibit_any = Some(1);
        assert_eq!(process(&by_chain, &input(&[A], true)), Ok(()));
    }

    #[test]
    fn a_self_issued_intermediate_expands_any_policy_though_it_is_inhibited() {
        let any = any_policy();
        let inhibited = PolicyInput {
            inhibit_any: true,
            explicit: true,
            ..PolicyInput::default()
        };
        // 6.1.3 (d)(2): anyPolicy of a self-issued certificate that is not
        // the last stands for its parents' policies even with
        // inhibit_anyPolicy 0.
        let mut path = vec![asserting(&[&any]), asserting(&[A])];
        assert_eq!(
            process(&path, &inhibited),
            Err(PolicyFailure::ExplicitPolicyUnmet)
        );
        path[0].self_issued = true;
        assert_eq!(process(&path, &inhibited), Ok(()));
        // The last certificate is not "i < n", self-issued or not.
        let mut last = vec![asserting(&[A]), asserting(&[&any])];
        last[1].self_issued = true;
        assert_eq!(
            process(&last, &inhibited),
            Err(PolicyFailure::ExplicitPolicyUnmet)
        );
    }

    #[test]
    fn a_mapping_of_a_policy_the_certificate_asserts_only_as_any_policy_is_kept() {
        // 6.1.4 (b)(1): no node of the mapped policy at depth i, but an
        // anyPolicy node: a child of its parent takes the mapping, so the
        // user's {A} is met by the leaf's B.
        let any = any_policy();
        let ca = PolicyCert {
            mappings: vec![(A.to_vec(), B.to_vec())],
            ..asserting(&[&any])
        };
        let path = vec![ca, asserting(&[B])];
        assert_eq!(process(&path, &input(&[A], true)), Ok(()));
        // Without the mapping the leaf's B is not in the user's set.
        let unmapped = vec![asserting(&[&any]), asserting(&[B])];
        assert_eq!(
            process(&unmapped, &input(&[A], true)),
            Err(PolicyFailure::ExplicitPolicyUnmet)
        );
    }

    #[test]
    fn the_user_policies_replace_the_any_policy_node_of_the_last_certificate() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.5
        //= type=test
        //# Calculate the intersection of the valid_policy_tree and the
        //# user-initial-policy-set, as follows:
        // 6.1.5 (g)(iii): nodes whose parent is anyPolicy and whose policy
        // is not in the set are deleted; where the last certificate has an
        // anyPolicy node, it is replaced by a child of its parent for each
        // policy of the set no kept node has.
        let mut tree = Tree::new();
        let any = tree.any.clone();
        tree.add(0, any.clone(), vec![any.clone()]);
        tree.add(1, any.clone(), vec![any.clone()]);
        tree.add(1, A.to_vec(), vec![A.to_vec()]);
        tree.add(1, C.to_vec(), vec![C.to_vec()]);
        tree.intersect(2, &[A.to_vec(), B.to_vec()]);
        let alive: Vec<(Vec<u8>, usize, Option<usize>)> = tree
            .nodes
            .iter()
            .filter(|n| n.alive)
            .map(|n| (n.policy.clone(), n.depth, n.parent))
            .collect();
        assert_eq!(
            alive,
            [
                (any.clone(), 0, None),
                (any, 1, Some(0)),
                (A.to_vec(), 2, Some(1)),
                (B.to_vec(), 2, Some(1)),
            ]
        );
        // The original anyPolicy node and the policy outside the set are
        // gone.
        assert!(!tree.nodes[2].alive && !tree.nodes[4].alive);
        // Without an anyPolicy node of depth n, nothing is added.
        let mut tree = Tree::new();
        tree.add(0, A.to_vec(), vec![A.to_vec()]);
        tree.add(1, A.to_vec(), vec![A.to_vec()]);
        tree.intersect(2, &[A.to_vec(), B.to_vec()]);
        assert_eq!(tree.nodes.iter().filter(|n| n.alive).count(), 3);
    }

    #[test]
    fn a_self_issued_certificate_does_not_count_for_the_skip_certs() {
        let mut path = vec![PolicyCert::default(); 3];
        path[0] = require(PolicyCert::default(), 2);
        // Two certificates follow, so it takes effect.
        assert!(process(&path, &PolicyInput::default()).is_err());
        path[1].self_issued = true;
        // The self-issued one does not decrement explicit_policy (6.1.4 (h)),
        // so one more would be needed.
        assert_eq!(process(&path, &PolicyInput::default()), Ok(()));
    }

    #[cfg(feature = "ed25519")]
    #[test]
    fn the_fields_are_read_from_the_extensions_of_a_certificate() {
        use crate::asn1::{implicit, integer_u64, sequence};
        use crate::engine::{Budget, TestCase};
        use crate::pki::{
            ChainProfile, Extension, InhibitAnyPolicy, KeyKind, KeyPool, PolicyConstraints,
            PolicyMapping, PolicyMappings,
        };
        let case = ChainProfile::new(vec![KeyKind::Ed25519])
            .expect("kinds")
            .with_defects_max(0)
            .generate(
                &mut TestCase::random(0, Budget::default()),
                &KeyPool::new(1),
            )
            .expect("generates");
        let mut edge = case.graph.edges[case.graph.leaf].clone();
        assert_eq!(PolicyCert::of(&edge), PolicyCert::default());
        let extensions = [
            PolicyMappings {
                mappings: vec![PolicyMapping {
                    issuer_domain_policy: vec![2, 23, 140, 1, 2, 1],
                    subject_domain_policy: vec![1, 3, 6, 1, 4, 1, 32473, 2],
                }],
            }
            .to_extension(),
            PolicyConstraints {
                require_explicit_policy: Some(3),
                inhibit_policy_mapping: Some(300),
            }
            .to_extension(),
            InhibitAnyPolicy(7).to_extension(),
            Extension::new(
                oid::POLICY_CONSTRAINTS,
                true,
                sequence(vec![implicit(
                    crate::pki::alt_name::context(1, false),
                    integer_u64(0),
                )]),
            ),
        ];
        for extension in &extensions[..3] {
            edge.parts
                .tbs
                .extensions
                .push(extension.to_node().expect("encodes"));
        }
        edge.policies = vec![B.to_vec()];
        let cert = PolicyCert::of(&edge);
        assert_eq!(cert.policies, Some(vec![B.to_vec()]));
        assert_eq!(cert.mappings, [(B.to_vec(), A.to_vec())]);
        assert_eq!(
            (
                cert.require_explicit,
                cert.inhibit_mapping,
                cert.inhibit_any
            ),
            (Some(3), Some(300), Some(7))
        );
        assert!(!cert.self_issued);
    }
}
