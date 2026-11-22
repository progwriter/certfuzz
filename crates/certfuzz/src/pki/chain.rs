// SPDX-License-Identifier: Apache-2.0
//! The chain backbone: an entity graph whose edges are certificates, and the
//! [`PathCase`] built from it (design 0007 section 3).
//!
//! Owns the entities and edges of a chain, the [`PathCase`] with what a
//! validator should answer, and the generator: a straight chain from a root
//! to a leaf as a topology, edited by graph extras (`chain_extra`), then
//! defects placed on it, then the certificates built and signed. It must
//! not contain the context types ([`ChainContext`] and what it holds, which
//! `chain_context` owns), the graph extras, the reachability search
//! (`chain_reach`) or anything that talks to a target.

use super::alt_name::GeneralName;
use super::alt_name::SubjectAltName;
use super::certificate::Extension;
use super::certificate::Tbs;
use super::chain_context::{
    ChainContext, EXCLUDED_DNS, PeerName, draw_context, leaf_names, mismatching,
};
use super::chain_defect::{EdgeDefect, Placement};
use super::chain_extra::{
    AKI_MISMATCH, AKI_NAMES_DECOY, AMBIGUOUS_ISSUER, DEFAULT_EXTRAS_MAX, EXTRAS_LIMIT, Extra,
    draw_extras,
};
use super::extensions::{BasicConstraints, ExtKeyUsage, KeyUsage};
use super::generate::{CertParts, sign_parts};
use super::key_id::{AuthorityKeyIdentifier, SubjectKeyIdentifier, key_identifier};
use super::keys::{KEY_SLOTS, KeyKind, KeyPool};
use super::name::{Attribute, Name, Rdn};
use super::name_constraints::{GeneralSubtree, NameConstraints};
use super::oid;
use super::profile::{ConfigError, signing_times};
use super::serial::Serial;
use super::signer::{SignedWith, Signer};
use super::tbs_view::policy_ids;
use super::time::{Time, Validity};
use crate::asn1::{Label, Node, sequence};
use crate::engine::{Choice, Generator, Stop, TestCase, booleans, integers, vec};

/// The id of the chain profile, the start of its configuration.
pub const CHAIN: &str = "chain";

/// The default most intermediates a generated chain has.
pub const DEFAULT_DEPTH_MAX: u8 = 4;

/// The largest index drawn to pick among candidates, which is taken modulo
/// their number: above the number of links of any chain, so every
/// candidate can be picked (of a defect or of an extra).
pub(super) const INDEX_MAX: u64 = 63;

/// The default most edge defects a generated chain has.
pub const DEFAULT_DEFECTS_MAX: u8 = 2;

/// The key index of each kind that no entity owns, which a bad signature is
/// made with, so that it cannot verify with the key of any entity.
const BAD_SIGNATURE_KEY: u8 = KEY_SLOTS - 1;

/// The most intermediates a chain can have. Every entity has a key of its
/// own: the n-th entity of a kind has key n of that kind, so a chain needs
/// at most as many keys of a kind as it has entities, which stays below
/// the key index kept for bad signatures (a test checks it).
pub const DEPTH_LIMIT: u8 = 8;

/// The index of an entity in [`ChainGraph::entities`].
pub type EntityId = usize;

/// What an entity is in the chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// A trust anchor that signs itself.
    Root,
    /// An intermediate certification authority.
    Ca,
    /// The end-entity certificate.
    Leaf,
}

/// Someone who has a name and a key: it is the issuer of the certificates it
/// signs and the subject of the ones signed for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entity {
    /// The name in the subject of its certificates and the issuer of the
    /// ones it signs.
    pub name: Name,
    /// The kind and pool index of its key.
    pub key: (KeyKind, u8),
    /// What it is.
    pub role: Role,
}

/// What the authorityKeyIdentifier of a certificate says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AkiMode {
    /// The key identifier of the issuer's key.
    Match,
    /// Nothing: the certificate has no authorityKeyIdentifier.
    Absent,
    /// The key identifier of this entity's key, which did not sign it.
    Wrong(EntityId),
}

/// A certificate: signed by the `issuer` entity for the `subject` entity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Edge {
    /// Who signs.
    pub issuer: EntityId,
    /// Whom it is for.
    pub subject: EntityId,
    /// The certificate before it is signed.
    pub parts: CertParts,
    /// What its authorityKeyIdentifier says.
    pub aki: AkiMode,
    /// `notBefore` and `notAfter` in seconds since the Unix epoch.
    pub validity: (i64, i64),
    /// The `pathLenConstraint` of the certificate, if it has one.
    pub path_len: Option<u64>,
    /// The policyIdentifiers of its certificatePolicies, as OID contents
    /// octets; empty without the extension.
    pub policies: Vec<Vec<u8>>,
    /// The defects applied to the certificate, in the order applied.
    pub defects: Vec<EdgeDefect>,
    /// The extras that added or changed the certificate.
    pub extras: Vec<Extra>,
    /// The labels of the signed certificate's tree; empty until signed.
    pub labels: Vec<Label>,
}

/// A trust anchor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Anchor {
    /// The self-signed certificate that is this edge.
    SelfSigned(usize),
    /// The certificate of this edge, a CA's issued by another entity
    /// ([`Extra::CaAsAnchor`]).
    Certificate(usize),
}

/// The entities and certificates of a case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainGraph {
    /// The entities.
    pub entities: Vec<Entity>,
    /// The certificates.
    pub edges: Vec<Edge>,
    /// The edge of the end-entity certificate.
    pub leaf: usize,
    /// The trust anchors.
    pub anchors: Vec<Anchor>,
    /// The extras applied to the straight chain, in the order applied.
    pub extras: Vec<Extra>,
    /// The names in the subjectAltName of the leaf certificate.
    pub leaf_names: Vec<PeerName>,
    /// The order of the certificates in the pool a target sees: the edge at
    /// each position.
    pub pool: Vec<usize>,
}

impl Anchor {
    /// The edge whose certificate is the anchor.
    pub fn edge(self) -> usize {
        match self {
            Self::SelfSigned(edge) | Self::Certificate(edge) => edge,
        }
    }
}

impl ChainGraph {
    /// Whether the certificate of `edge` is a trust anchor.
    pub fn is_anchor(&self, edge: usize) -> bool {
        self.anchors.iter().any(|anchor| anchor.edge() == edge)
    }

    /// How many other certificates have `edge`'s issuer name as their
    /// subject, leaving out those of the decoy its authorityKeyIdentifier
    /// names: more than one makes the issuer step ambiguous by name.
    fn issuer_names(&self, edge: usize) -> usize {
        let Some(child) = self.edges.get(edge) else {
            return 0;
        };
        self.edges
            .iter()
            .enumerate()
            .filter(|(at, parent)| {
                *at != edge
                    && parent.parts.tbs.subject == child.parts.tbs.issuer
                    && child.aki != AkiMode::Wrong(parent.subject)
            })
            .count()
    }

    /// The position in the pool of the certificate of `edge`.
    fn position(&self, edge: usize) -> Option<u32> {
        self.pool
            .iter()
            .position(|&e| e == edge)
            .and_then(|p| u32::try_from(p).ok())
    }
}

/// What a validator should answer, as an intent for triage, never a gate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expectation {
    /// A path exists: the indices into [`PathCase::certs`] of the leaf, the
    /// intermediates on the path and the anchor.
    Reachable(Vec<u32>),
    /// No path exists; the labels of what stops every path, sorted by id and
    /// without repeats. Empty if nothing in the case explains it.
    Unreachable(Vec<Label>),
}

/// A chain case: the certificates of a graph, signed, with what to ask a
/// validator and what it should say.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathCase {
    /// The version of certfuzz that generated it.
    pub certfuzz_version: String,
    /// The configuration of the profile ([`ChainProfile::config`]).
    pub profile: String,
    /// The seed of the [`KeyPool`] the keys came from.
    pub pool_seed: u64,
    /// The choices the generator drew.
    pub choices: Vec<Choice>,
    /// The graph the certificates are the edges of.
    pub graph: ChainGraph,
    /// The DER of every certificate of the pool, in pool order.
    pub certs: Vec<Vec<u8>>,
    /// The index in `certs` of the end-entity certificate.
    pub leaf: u32,
    /// The indices in `certs` offered as intermediates.
    pub intermediates: Vec<u32>,
    /// The indices in `certs` of the trust anchors.
    pub anchors: Vec<u32>,
    /// What a validator is asked besides the certificates. This layer
    /// cannot name the contract's `PathContext`; `diff::path_context` maps
    /// it.
    pub context: ChainContext,
    /// What a validator should answer.
    pub expected: Expectation,
    /// What signed each certificate of `certs`, which gates targets.
    pub requirements: Vec<SignedWith>,
    /// The labels of each certificate of `certs`: of its tree, and of the
    /// defects applied to it whose effect does not depend on the context.
    pub labels: Vec<Vec<Label>>,
    /// The labels of the defects whose effect depends on the context (a
    /// purpose the leaf lacks, a peer name it does not hold), for those the
    /// context of the case makes stop a path; sorted by id, no repeats.
    pub context_labels: Vec<Label>,
}

/// The profile that generates chains from a root to a leaf.
///
/// The backbone is a straight chain; up to `extras_max` [`Extra`]s then add
/// entities and certificates (cross-signs, decoys, more anchors, loops,
/// bridges). Without defects every certificate is valid at the validation
/// time and names its issuer as the subject of a certificate of the
/// issuer's key, so a validator should find a path. Up to `defects_max`
/// [`EdgeDefect`]s then change single certificates (or the context), and
/// [`PathCase::expected`] says whether a path is still valid.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainProfile {
    kinds: Vec<KeyKind>,
    depth_max: u8,
    defects_max: u8,
    extras_max: u8,
}

impl ChainProfile {
    /// A profile whose entities have keys of `kinds`: each entity draws one,
    /// shrinking to the first. One kind gives every entity that kind.
    ///
    /// # Errors
    ///
    /// [`ConfigError::NoKinds`] if `kinds` is empty.
    pub fn new(kinds: Vec<KeyKind>) -> Result<Self, ConfigError> {
        if kinds.is_empty() {
            return Err(ConfigError::NoKinds);
        }
        Ok(Self {
            kinds,
            depth_max: DEFAULT_DEPTH_MAX,
            defects_max: DEFAULT_DEFECTS_MAX,
            extras_max: DEFAULT_EXTRAS_MAX,
        })
    }

    /// The same profile with at most `depth_max` intermediates; above
    /// [`DEPTH_LIMIT`], the limit ([`ChainProfile::from_config`] refuses
    /// such a configuration).
    #[must_use]
    pub fn with_depth_max(self, depth_max: u8) -> Self {
        Self { depth_max, ..self }
    }

    /// The same profile with at most `defects_max` edge defects.
    #[must_use]
    pub fn with_defects_max(self, defects_max: u8) -> Self {
        Self {
            defects_max,
            ..self
        }
    }

    /// The same profile with at most `extras_max` graph extras; above
    /// [`EXTRAS_LIMIT`], the limit ([`ChainProfile::from_config`] refuses
    /// such a configuration).
    #[must_use]
    pub fn with_extras_max(self, extras_max: u8) -> Self {
        Self { extras_max, ..self }
    }

    /// The profile that `config` ([`ChainProfile::config`]) describes.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] if `config` is not one.
    pub fn from_config(config: &str) -> Result<Self, ConfigError> {
        let malformed = || ConfigError::Malformed(config.to_owned());
        let mut fields = config.split(';');
        if fields.next() != Some(CHAIN) {
            return Err(malformed());
        }
        let mut value = |name: &str| {
            fields
                .next()
                .and_then(|field| field.strip_prefix(name))
                .and_then(|field| field.strip_prefix('='))
                .ok_or_else(malformed)
        };
        let (depth_max, defects_max, extras_max, kinds) = (
            value("depth-max")?,
            value("defects-max")?,
            value("extras-max")?,
            value("kinds")?,
        );
        if fields.next().is_some() {
            return Err(malformed());
        }
        let depth_max: u8 = depth_max.parse().map_err(|_| malformed())?;
        if depth_max > DEPTH_LIMIT {
            return Err(ConfigError::DepthMax {
                got: depth_max,
                max: DEPTH_LIMIT,
            });
        }
        let defects_max: u8 = defects_max.parse().map_err(|_| malformed())?;
        let extras_max: u8 = extras_max.parse().map_err(|_| malformed())?;
        if extras_max > EXTRAS_LIMIT {
            return Err(ConfigError::ExtrasMax {
                got: extras_max,
                max: EXTRAS_LIMIT,
            });
        }
        let kinds = kinds
            .split(',')
            .map(|name| {
                KeyKind::from_config_name(name).ok_or_else(|| ConfigError::KeyKind(name.to_owned()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self::new(kinds)?
            .with_depth_max(depth_max)
            .with_defects_max(defects_max)
            .with_extras_max(extras_max))
    }

    /// Everything [`ChainProfile::generate`] depends on besides the case and
    /// the key pool: `chain;depth-max=N;defects-max=M;extras-max=E;kinds=a,b`.
    pub fn config(&self) -> String {
        let kinds: Vec<String> = self.kinds.iter().map(|k| k.config_name()).collect();
        format!(
            "{CHAIN};depth-max={};defects-max={};extras-max={};kinds={}",
            self.depth_max,
            self.defects_max,
            self.extras_max,
            kinds.join(",")
        )
    }

    /// A chain drawn from `tc`: a depth and the key kind of each entity, the
    /// graph extras, the leaf's names, the edge defects, a validation
    /// context, the order of the pool, then every certificate with its
    /// defects applied, signed last.
    ///
    /// # Errors
    ///
    /// [`Stop`] if the case ends or is rejected.
    pub fn generate(&self, tc: &mut TestCase, pool: &KeyPool) -> Result<PathCase, Stop> {
        // The intermediates are a vector so that the shrinker can delete
        // one together with the choices that make its key kind.
        let kind = |tc: &mut TestCase| {
            let last = u64::try_from(self.kinds.len() - 1).map_err(|_| Stop::Invalid)?;
            let pick = usize::try_from(integers(0..=last).draw(tc)?).map_err(|_| Stop::Invalid)?;
            self.kinds.get(pick).copied().ok_or(Stop::Invalid)
        };
        let root_kind = kind(tc)?;
        let ca_kinds = vec(0..=usize::from(self.depth_max.min(DEPTH_LIMIT)), kind).draw(tc)?;
        let leaf_kind = kind(tc)?;
        let kinds: Vec<KeyKind> = [root_kind]
            .into_iter()
            .chain(ca_kinds)
            .chain([leaf_kind])
            .collect();
        let mut topology = Topology::backbone(&kinds).ok_or_else(|| tc.reject())?;
        draw_extras(
            tc,
            usize::from(self.extras_max.min(EXTRAS_LIMIT)),
            &mut topology,
        )?;
        let signing = signing_times(2000..=2060).draw(tc)?;
        let names = leaf_names(booleans().draw(tc)?);
        let validity = Validity {
            not_before: signing.add_seconds(-86_400).map_err(|_| tc.reject())?,
            not_after: signing.add_days(365).map_err(|_| tc.reject())?,
        };
        let validity = (
            validity.not_before.unix_seconds(),
            validity.not_after.unix_seconds(),
        );
        let defects = draw_defects(tc, usize::from(self.defects_max), &topology.placements())?;
        let mut context = draw_context(tc, signing.unix_seconds(), &names)?;
        if defects.contains(&(topology.leaf, EdgeDefect::LeafPeerNameMismatch)) {
            context.peer_name = Some(mismatching(context.peer_name.as_ref()));
        }
        let order = draw_order(tc, topology.links.len())?;
        let graph = build_graph(
            tc,
            pool,
            topology,
            &Build {
                defects: &defects,
                validity,
                names,
                time: context.time,
                order,
            },
        )?;
        self.sign(tc, pool, graph, context)
    }

    fn sign(
        &self,
        tc: &mut TestCase,
        pool: &KeyPool,
        graph: ChainGraph,
        context: ChainContext,
    ) -> Result<PathCase, Stop> {
        let mut case = sign_graph(tc, pool, graph, context)?;
        case.profile = self.config();
        Ok(case)
    }
}

/// A certificate before its parts are made: who signs it for whom.
#[derive(Clone, Debug)]
pub(super) struct Link {
    pub(super) issuer: EntityId,
    pub(super) subject: EntityId,
    pub(super) aki: AkiMode,
    pub(super) extras: Vec<Extra>,
}

/// The entities and who signs for whom, before any certificate is made:
/// what the defects are placed on.
#[derive(Clone, Debug)]
pub(super) struct Topology {
    pub(super) entities: Vec<Entity>,
    pub(super) links: Vec<Link>,
    pub(super) leaf: usize,
    pub(super) anchors: Vec<Anchor>,
    pub(super) extras: Vec<Extra>,
}

impl Topology {
    /// A straight chain of entities with keys of `kinds`: a root that signs
    /// itself (link 0, the trust anchor), each CA signed by the one before
    /// it, and the leaf, the last link.
    pub(super) fn backbone(kinds: &[KeyKind]) -> Option<Self> {
        let count = kinds.len();
        let mut topology = Self {
            entities: Vec::with_capacity(count),
            links: Vec::with_capacity(count),
            leaf: count.checked_sub(1)?,
            anchors: vec![Anchor::SelfSigned(0)],
            extras: Vec::new(),
        };
        for (id, &kind) in kinds.iter().enumerate() {
            let role = match id {
                0 => Role::Root,
                _ if id == count - 1 => Role::Leaf,
                _ => Role::Ca,
            };
            topology.add_entity(entity_name(role, id), kind, role)?;
            topology.links.push(Link {
                issuer: id.saturating_sub(1),
                subject: id,
                aki: AkiMode::Match,
                extras: Vec::new(),
            });
        }
        Some(topology)
    }

    /// Adds an entity with the next unused key of `kind`: the n-th entity
    /// of a kind has key n of it, so no two entities share a key and a
    /// signature by the wrong parent cannot verify.
    pub(super) fn add_entity(&mut self, name: Name, kind: KeyKind, role: Role) -> Option<EntityId> {
        let earlier = self.entities.iter().filter(|e| e.key.0 == kind).count();
        let index = u8::try_from(earlier)
            .ok()
            .filter(|&i| i < BAD_SIGNATURE_KEY)?;
        self.entities.push(Entity {
            name,
            key: (kind, index),
            role,
        });
        Some(self.entities.len() - 1)
    }

    pub(super) fn is_anchor(&self, link: usize) -> bool {
        self.anchors.iter().any(|anchor| anchor.edge() == link)
    }

    /// Where each link sits, for [`EdgeDefect::applies`].
    pub(super) fn placements(&self) -> Vec<Placement> {
        let depths = self.depths();
        self.links
            .iter()
            .enumerate()
            .map(|(at, link)| Placement {
                anchor: self.is_anchor(at),
                leaf: at == self.leaf,
                ca: self
                    .entities
                    .get(link.subject)
                    .is_some_and(|e| e.role != Role::Leaf),
                depth: depths.get(at).copied().flatten(),
            })
            .collect()
    }

    /// The fewest issuer steps from the leaf to each link, matching issuers
    /// by name as a path builder does, and not past a trust anchor; `None`
    /// for a link that no path from the leaf reaches.
    fn depths(&self) -> Vec<Option<usize>> {
        let mut depths = vec![None; self.links.len()];
        let mut queue = std::collections::VecDeque::new();
        if let Some(depth) = depths.get_mut(self.leaf) {
            *depth = Some(0);
            queue.push_back((self.leaf, 0));
        }
        while let Some((at, depth)) = queue.pop_front() {
            if self.is_anchor(at) {
                continue;
            }
            let Some(issuer) = self
                .links
                .get(at)
                .and_then(|link| self.entities.get(link.issuer))
            else {
                continue;
            };
            for (next, link) in self.links.iter().enumerate() {
                let named = self
                    .entities
                    .get(link.subject)
                    .is_some_and(|s| s.name == issuer.name);
                if let Some(slot) = depths.get_mut(next).filter(|d| named && d.is_none()) {
                    *slot = Some(depth + 1);
                    queue.push_back((next, depth + 1));
                }
            }
        }
        depths
    }
}

/// What [`build_graph`] needs besides the topology.
pub(super) struct Build<'a> {
    /// The defects, as `(link, defect)`.
    pub(super) defects: &'a [(usize, EdgeDefect)],
    /// `notBefore` and `notAfter` of every certificate a defect does not
    /// change.
    pub(super) validity: (i64, i64),
    /// The names of the leaf's subjectAltName.
    pub(super) names: Vec<PeerName>,
    /// The validation time, which validity defects are relative to.
    pub(super) time: i64,
    /// The link at each position of the pool.
    pub(super) order: Vec<usize>,
}

/// The certificate of every link of `topology`, with its defects applied,
/// not yet signed.
pub(super) fn build_graph(
    tc: &mut TestCase,
    pool: &KeyPool,
    topology: Topology,
    build: &Build<'_>,
) -> Result<ChainGraph, Stop> {
    let placements = topology.placements();
    let mut edges = Vec::with_capacity(topology.links.len());
    for (at, link) in topology.links.iter().enumerate() {
        let subject = entity_ref(&topology.entities, link.subject, tc)?;
        let issuer = entity_ref(&topology.entities, link.issuer, tc)?;
        let mut parts = edge_parts(tc, pool, at, subject.key, issuer.key)?;
        parts.tbs.issuer = issuer.name.to_node();
        parts.tbs.subject = subject.name.to_node();
        let mut edge_build = EdgeBuild {
            shape: Shape::of(subject.role, &build.names),
            validity: build.validity,
            applied: Vec::new(),
        };
        // The CAs below the certificate on the shortest path from the leaf.
        let cas_below = placements
            .get(at)
            .and_then(|p| p.depth)
            .map_or(0, |depth| depth.saturating_sub(1));
        for &(_, defect) in build.defects.iter().filter(|(edge, _)| *edge == at) {
            edge_build.apply(defect, &mut parts, build.time, cas_below, tc)?;
        }
        let (not_before, not_after) = edge_build.validity;
        parts.tbs.validity = Validity {
            not_before: Time::from_unix_seconds(not_before).map_err(|_| tc.reject())?,
            not_after: Time::from_unix_seconds(not_after).map_err(|_| tc.reject())?,
        }
        .to_node();
        let aki = match link.aki {
            AkiMode::Match => key_identifier(&parts.issuer_spki),
            AkiMode::Absent => None,
            AkiMode::Wrong(other) => {
                let (kind, index) = entity_ref(&topology.entities, other, tc)?.key;
                let key = pool.signer(kind, index).map_err(|_| tc.reject())?;
                key_identifier(&key.subject_public_key_info())
            }
        };
        parts.tbs.extensions = edge_build.shape.extensions(&parts, aki, tc)?;
        let policies = policy_ids(&parts.tbs.extensions);
        edges.push(Edge {
            issuer: link.issuer,
            subject: link.subject,
            parts,
            aki: link.aki,
            validity: edge_build.validity,
            path_len: edge_build.shape.basic.and_then(|b| b.path_len),
            policies,
            defects: edge_build.applied,
            extras: link.extras.clone(),
            labels: Vec::new(),
        });
    }
    Ok(ChainGraph {
        entities: topology.entities,
        edges,
        leaf: topology.leaf,
        anchors: topology.anchors,
        extras: topology.extras,
        leaf_names: build.names.clone(),
        pool: build.order.clone(),
    })
}

/// Signs every certificate of `graph` and makes the case of it, with
/// what a validator should answer in `context`. The profile is left empty
/// for the caller.
pub(super) fn sign_graph(
    tc: &mut TestCase,
    pool: &KeyPool,
    mut graph: ChainGraph,
    context: ChainContext,
) -> Result<PathCase, Stop> {
    let ambiguous: Vec<bool> = (0..graph.edges.len())
        .map(|at| !graph.is_anchor(at) && graph.issuer_names(at) > 1)
        .collect();
    let mut signed = Vec::new();
    for (edge, ambiguous) in graph.edges.iter_mut().zip(ambiguous) {
        let issuer_kind = graph
            .entities
            .get(edge.issuer)
            .ok_or_else(|| tc.reject())?
            .key
            .0;
        let (der, labels) = sign_parts(tc, pool, issuer_kind, &edge.parts)?;
        edge.labels = labels;
        edge.labels.extend(
            edge.defects
                .iter()
                .filter(|defect| !defect.on_case())
                .map(|defect| defect.label()),
        );
        edge.labels
            .extend(edge.extras.iter().map(|extra| extra.label()));
        edge.labels.extend(match edge.aki {
            // The tree already has `pki.aki.missing`.
            AkiMode::Match | AkiMode::Absent => None,
            AkiMode::Wrong(_) => Some(AKI_MISMATCH),
        });
        if matches!(edge.aki, AkiMode::Wrong(_)) {
            edge.labels.push(AKI_NAMES_DECOY);
        }
        edge.labels.extend(ambiguous.then_some(AMBIGUOUS_ISSUER));
        let signer = pool
            .signer(issuer_kind, edge.parts.issuer_index)
            .map_err(|_| tc.reject())?;
        signed.push((der, signer.signed_with()));
    }
    let mut context_labels: Vec<Label> = graph
        .edges
        .iter()
        .flat_map(|edge| &edge.defects)
        .filter(|defect| defect.on_case() && defect.in_effect(&context))
        .map(|defect| defect.label())
        .collect();
    context_labels.sort_by_key(|label| label.id);
    context_labels.dedup();
    let at = |edge: usize| graph.position(edge).ok_or(Stop::Invalid);
    let mut certs = Vec::new();
    let mut requirements = Vec::new();
    let mut labels = Vec::new();
    for edge in &graph.pool {
        let (der, with) = signed.get(*edge).ok_or_else(|| tc.reject())?;
        certs.push(der.clone());
        requirements.push(*with);
        labels.push(
            graph
                .edges
                .get(*edge)
                .ok_or_else(|| tc.reject())?
                .labels
                .clone(),
        );
    }
    let expected = match graph.reachable(&context) {
        Ok(path) => {
            Expectation::Reachable(path.iter().map(|&e| at(e)).collect::<Result<Vec<_>, _>>()?)
        }
        Err(reasons) => Expectation::Unreachable(reasons),
    };
    let leaf = at(graph.leaf)?;
    let mut anchors = graph
        .anchors
        .iter()
        .map(|anchor| at(anchor.edge()))
        .collect::<Result<Vec<_>, _>>()?;
    anchors.sort_unstable();
    // Every certificate but the leaf and the anchors, in pool order.
    let mut intermediates = (0..graph.edges.len())
        .filter(|&i| i != graph.leaf && !graph.is_anchor(i))
        .map(at)
        .collect::<Result<Vec<_>, _>>()?;
    intermediates.sort_unstable();
    Ok(PathCase {
        certfuzz_version: env!("CARGO_PKG_VERSION").to_owned(),
        profile: String::new(),
        pool_seed: pool.seed(),
        choices: tc.choices().to_vec(),
        graph,
        certs,
        leaf,
        intermediates,
        anchors,
        context,
        expected,
        requirements,
        labels,
        context_labels,
    })
}

/// Chains drawn by `profile`.
pub fn chain_cases<'a>(
    pool: &'a KeyPool,
    profile: &'a ChainProfile,
) -> impl Generator<PathCase> + 'a {
    move |tc: &mut TestCase| profile.generate(tc, pool)
}

/// The parts of a certificate for the key `subject` signed by the key
/// `issuer`, the certificate of `link`: the names, the validity and the
/// extensions are the chain's to set, so drawing them would leave dead
/// choices (and a deep chain over the choice budget).
///
/// The serial number is derived from the link, not drawn: no two
/// certificates of a case share one, so an issuer (or a namesake) never
/// repeats a serial (RFC 5280 4.1.2.2), also when a shrunk case would
/// have drawn the same simplest serial for all. It is 01 then the link
/// index in eight octets, nine octets like the simplest drawn serial.
fn edge_parts(
    tc: &mut TestCase,
    pool: &KeyPool,
    link: usize,
    subject: (KeyKind, u8),
    issuer: (KeyKind, u8),
) -> Result<CertParts, Stop> {
    let subject_key = pool.signer(subject.0, subject.1).map_err(|_| tc.reject())?;
    let issuer_key = pool.signer(issuer.0, issuer.1).map_err(|_| tc.reject())?;
    let link = u64::try_from(link).map_err(|_| Stop::Invalid)?;
    let mut magnitude = vec![1];
    magnitude.extend(link.to_be_bytes());
    let serial = Serial::from_magnitude(&magnitude).map_err(|_| Stop::Invalid)?;
    let empty = Name(Vec::new()).to_node();
    let tbs = Tbs::new(
        issuer_key.signature_algorithm(),
        serial.to_node(),
        empty.clone(),
        sequence(Vec::new()),
        empty,
        subject_key.subject_public_key_info(),
    );
    Ok(CertParts {
        tbs,
        subject_index: subject.1,
        issuer_index: issuer.1,
        issuer_spki: issuer_key.subject_public_key_info(),
    })
}

fn entity_ref<'a>(
    entities: &'a [Entity],
    id: EntityId,
    tc: &mut TestCase,
) -> Result<&'a Entity, Stop> {
    entities.get(id).ok_or_else(|| tc.reject())
}

/// A name that no other entity of the chain has.
fn entity_name(role: Role, id: EntityId) -> Name {
    let text = match role {
        Role::Root => "certfuzz root".to_owned(),
        Role::Ca => format!("certfuzz ca {id}"),
        Role::Leaf => "certfuzz leaf".to_owned(),
    };
    Name(vec![Rdn::single(Attribute::new(oid::COMMON_NAME, &text))])
}

/// A name that is not the issuer's, nor any entity's: [`entity_name`] gives
/// none like it.
fn wrong_issuer_name() -> Name {
    Name(vec![Rdn::single(Attribute::new(
        oid::COMMON_NAME,
        "certfuzz wrong issuer",
    ))])
}

/// The extensions of a certificate that defects can change.
#[derive(Clone, Debug)]
struct Shape {
    basic: Option<BasicConstraints>,
    usage: Option<KeyUsage>,
    eku: Option<ExtKeyUsage>,
    san: Option<SubjectAltName>,
    constraints: Option<NameConstraints>,
}

impl Shape {
    /// What a certificate of `role` has: a CA has basicConstraints cA and
    /// keyCertSign, the leaf has the subjectAltName `names` so that a peer
    /// name can match.
    fn of(role: Role, names: &[PeerName]) -> Self {
        let ca = matches!(role, Role::Root | Role::Ca);
        Self {
            basic: ca.then(|| BasicConstraints::ca(None)),
            usage: Some(if ca {
                KeyUsage::from_bits(KeyUsage::KEY_CERT_SIGN.bits() | KeyUsage::CRL_SIGN.bits())
            } else {
                KeyUsage::DIGITAL_SIGNATURE
            }),
            eku: None,
            san: (role == Role::Leaf).then(|| SubjectAltName {
                names: names.iter().map(PeerName::general_name).collect(),
            }),
            constraints: None,
        }
    }

    /// The extensions: the shape, then the subject's key identifier and
    /// `aki`, the key identifier the authorityKeyIdentifier holds, if any.
    fn extensions(
        &self,
        parts: &CertParts,
        aki: Option<Vec<u8>>,
        tc: &mut TestCase,
    ) -> Result<Vec<Node>, Stop> {
        let mut list: Vec<Extension> = Vec::new();
        list.extend(self.basic.map(|b| b.to_extension()));
        list.extend(self.usage.map(|u| u.to_extension()));
        list.extend(self.eku.as_ref().map(ExtKeyUsage::to_extension));
        list.extend(self.san.as_ref().map(|san| san.to_extension(false)));
        list.extend(self.constraints.as_ref().map(NameConstraints::to_extension));
        list.extend(SubjectKeyIdentifier::from_spki(&parts.tbs.spki).map(|v| v.to_extension()));
        list.extend(
            aki.map(AuthorityKeyIdentifier::from_key_id)
                .map(|v| v.to_extension()),
        );
        list.into_iter()
            .map(|e| e.to_node().map_err(|_| tc.reject()))
            .collect()
    }
}

/// A certificate being made: its shape and validity, and the defects that
/// took effect.
struct EdgeBuild {
    shape: Shape,
    validity: (i64, i64),
    applied: Vec<EdgeDefect>,
}

impl EdgeBuild {
    /// Applies `defect` to the certificate, unless one of its family has
    /// been applied (a certificate has one basicConstraints, one validity).
    /// `cas_below` is the number of CAs between the subject and the leaf.
    fn apply(
        &mut self,
        defect: EdgeDefect,
        parts: &mut CertParts,
        time: i64,
        cas_below: usize,
        tc: &mut TestCase,
    ) -> Result<(), Stop> {
        if self.applied.iter().any(|d| d.family() == defect.family()) {
            return Ok(());
        }
        match defect {
            EdgeDefect::Expired => {
                let not_after = time - 86_400;
                self.validity = (not_after - 365 * 86_400, not_after);
            }
            EdgeDefect::NotYetValid => {
                let not_before = time + 86_400;
                self.validity = (not_before, not_before + 365 * 86_400);
            }
            EdgeDefect::NotCa => self.shape.basic = Some(BasicConstraints::end_entity()),
            EdgeDefect::NoBasicConstraints => self.shape.basic = None,
            EdgeDefect::NoKeyCertSign => {
                self.shape.usage = Some(KeyUsage::from_bits(
                    KeyUsage::DIGITAL_SIGNATURE.bits() | KeyUsage::CRL_SIGN.bits(),
                ));
            }
            EdgeDefect::CaNoKeyUsage => self.shape.usage = None,
            EdgeDefect::PathLenExceeded => {
                let limit = cas_below.checked_sub(1).ok_or_else(|| tc.reject())?;
                let limit = u64::try_from(limit).map_err(|_| tc.reject())?;
                self.shape.basic = Some(BasicConstraints::ca(Some(limit)));
            }
            EdgeDefect::BadSignature => parts.issuer_index = BAD_SIGNATURE_KEY,
            EdgeDefect::WrongIssuerName => parts.tbs.issuer = wrong_issuer_name().to_node(),
            EdgeDefect::EkuMissingServerAuth => {
                self.shape.eku = Some(ExtKeyUsage::new(&[oid::KP_CLIENT_AUTH]));
            }
            EdgeDefect::NameConstraintsExclude => {
                self.shape.constraints = Some(NameConstraints {
                    permitted: None,
                    excluded: Some(vec![GeneralSubtree::new(GeneralName::dns(EXCLUDED_DNS))]),
                });
            }
            EdgeDefect::LeafPeerNameMismatch => {}
        }
        self.applied.push(defect);
        Ok(())
    }
}

/// The order of the `n` certificates in the pool a target sees, the link at
/// each position: Lehmer digits, the i-th below `n - i`, each picking among
/// the links not yet placed and shrinking to 0, so the order shrinks to the
/// order of the links. The last digit has one value and is not drawn.
fn draw_order(tc: &mut TestCase, n: usize) -> Result<Vec<usize>, Stop> {
    let mut left: Vec<usize> = (0..n).collect();
    let mut order = Vec::with_capacity(n);
    while left.len() > 1 {
        let max = u64::try_from(left.len() - 1).map_err(|_| Stop::Invalid)?;
        let digit = usize::try_from(integers(0..=max).draw(tc)?).map_err(|_| Stop::Invalid)?;
        if digit >= left.len() {
            return Err(tc.reject());
        }
        order.push(left.remove(digit));
    }
    order.extend(left);
    Ok(order)
}

/// At most `max` defects, each a kind and an index among the links it
/// applies to ([`EdgeDefect::applies`] at their `placements`), as
/// `(link, defect)`. A draw that applies to no link is dropped, so every
/// defect shrinks to nothing, and then to [`EdgeDefect::Expired`] on the
/// first link it applies to.
fn draw_defects(
    tc: &mut TestCase,
    max: usize,
    placements: &[Placement],
) -> Result<Vec<(usize, EdgeDefect)>, Stop> {
    let last = u64::try_from(EdgeDefect::ALL.len() - 1).map_err(|_| Stop::Invalid)?;
    let drawn = vec(0..=max, |tc: &mut TestCase| {
        let kind = usize::try_from(integers(0..=last).draw(tc)?).map_err(|_| Stop::Invalid)?;
        let at = usize::try_from(integers(0..=INDEX_MAX).draw(tc)?).map_err(|_| Stop::Invalid)?;
        Ok((kind, at))
    })
    .draw(tc)?;
    let mut defects = Vec::new();
    for (kind, at) in drawn {
        let defect = *EdgeDefect::ALL.get(kind).ok_or(Stop::Invalid)?;
        let links: Vec<usize> = (0..placements.len())
            .filter(|&link| placements.get(link).is_some_and(|p| defect.applies(p)))
            .collect();
        if let Some(&link) = links.get(at % links.len().max(1)) {
            defects.push((link, defect));
        }
    }
    Ok(defects)
}

#[cfg(all(test, feature = "ed25519"))]
mod tests {
    use super::*;
    use crate::engine::{Budget, Failure, RunConfig, Tail, run};
    use crate::pki::Purpose;
    use crate::pki::testing::python_runs;

    fn kinds() -> Vec<KeyKind> {
        vec![
            KeyKind::Ed25519,
            #[cfg(feature = "ec")]
            KeyKind::Ecdsa(crate::pki::Curve::P256),
        ]
    }

    fn profile(kinds: Vec<KeyKind>) -> ChainProfile {
        ChainProfile::new(kinds).expect("kinds")
    }

    /// A profile of straight chains: no graph extras.
    fn straight(kinds: Vec<KeyKind>) -> ChainProfile {
        profile(kinds).with_extras_max(0)
    }

    fn random(profile: &ChainProfile, pool: &KeyPool, seed: u64) -> PathCase {
        profile
            .generate(&mut TestCase::random(seed, Budget::default()), pool)
            .expect("generates")
    }

    fn simplest(profile: &ChainProfile, pool: &KeyPool) -> PathCase {
        let mut tc = TestCase::replay(Vec::new(), Tail::Simplest, Budget::default());
        profile.generate(&mut tc, pool).expect("generates")
    }

    #[test]
    fn the_simplest_case_is_a_root_and_a_leaf() {
        let pool = KeyPool::new(1);
        let case = simplest(&profile(vec![KeyKind::Ed25519]), &pool);
        assert_eq!(case.certs.len(), 2);
        assert_eq!(case.graph.entities.len(), 2);
        assert!(case.intermediates.is_empty());
        assert_eq!((case.leaf, case.anchors.clone()), (1, vec![0]));
        assert_eq!(case.expected, Expectation::Reachable(vec![1, 0]));
        assert_eq!(case.requirements.len(), 2);
    }

    #[test]
    fn names_and_key_identifiers_follow_the_parent() {
        let pool = KeyPool::new(3);
        let profile = straight(kinds()).with_defects_max(0);
        for seed in 0..60 {
            let case = random(&profile, &pool, seed);
            assert!(case.graph.edges.iter().all(|e| e.defects.is_empty()));
            let graph = &case.graph;
            for edge in &graph.edges {
                let issuer = &graph.entities[edge.issuer];
                let subject = &graph.entities[edge.subject];
                assert_eq!(edge.parts.tbs.issuer, issuer.name.to_node(), "seed {seed}");
                assert_eq!(
                    edge.parts.tbs.subject,
                    subject.name.to_node(),
                    "seed {seed}"
                );
                let issuer_spki = pool
                    .signer(issuer.key.0, issuer.key.1)
                    .unwrap()
                    .subject_public_key_info();
                assert_eq!(edge.parts.issuer_spki, issuer_spki);
                assert_eq!(
                    edge.parts.tbs.spki,
                    pool.signer(subject.key.0, subject.key.1)
                        .unwrap()
                        .subject_public_key_info()
                );
            }
            // The certificates agree with the graph: each parses and the
            // identifiers sit in the DER.
            for (position, &edge) in graph.pool.iter().enumerate() {
                let e = &graph.edges[edge];
                let der = &case.certs[position];
                let issuer_key = pool
                    .signer(
                        graph.entities[e.issuer].key.0,
                        graph.entities[e.issuer].key.1,
                    )
                    .unwrap();
                let id = key_identifier(&issuer_key.subject_public_key_info()).unwrap();
                assert!(
                    der.windows(id.len()).any(|w| w == id.as_slice()),
                    "seed {seed}: the authority key identifier is the parent's key identifier"
                );
            }
            let Expectation::Reachable(path) = &case.expected else {
                assert!(
                    context_blocks(&case) > 0,
                    "seed {seed}: a backbone with no defect is reachable"
                );
                continue;
            };
            assert_eq!(path.len(), case.intermediates.len() + 2);
            assert_eq!(path.first(), Some(&case.leaf));
            assert_eq!(path.last(), case.anchors.first());
        }
    }

    #[test]
    fn no_two_entities_share_a_key_even_when_shrunk() {
        let pool = KeyPool::new(2);
        let profile = profile(kinds())
            .with_depth_max(DEPTH_LIMIT)
            .with_extras_max(EXTRAS_LIMIT);
        let mut deepest = 0;
        for seed in 0..80 {
            let case = random(&profile, &pool, seed);
            let mut keys: Vec<(KeyKind, u8)> = case.graph.entities.iter().map(|e| e.key).collect();
            deepest = deepest.max(keys.len());
            keys.sort_by_key(|&(kind, index)| (kind.config_name(), index));
            keys.dedup();
            assert_eq!(keys.len(), case.graph.entities.len(), "seed {seed}");
        }
        assert!(
            deepest > usize::from(DEPTH_LIMIT) + 2,
            "a full-depth chain with extras"
        );
        let mut tc = TestCase::replay(Vec::new(), Tail::Simplest, Budget::default());
        let one_kind = ChainProfile::new(vec![KeyKind::Ed25519]).expect("kinds");
        let case = one_kind.generate(&mut tc, &pool).expect("generates");
        let keys: Vec<u8> = case.graph.entities.iter().map(|e| e.key.1).collect();
        assert_eq!(keys, [0, 1]);
    }

    #[test]
    fn the_simplest_context_asks_for_nothing_and_peer_names_come_from_the_san() {
        let pool = KeyPool::new(6);
        let profile = profile(kinds()).with_defects_max(0);
        let context = simplest(&profile, &pool).context;
        assert_eq!(
            (
                context.purpose,
                context.peer_name,
                context.max_depth,
                context.policy
            ),
            (None, None, None, None)
        );
        let mut seen = [false; 5];
        for seed in 0..120 {
            let case = random(&profile, &pool, seed);
            assert!(!case.graph.leaf_names.is_empty());
            if let Some(name) = &case.context.peer_name {
                assert!(case.graph.leaf_names.contains(name), "seed {seed}");
            }
            seen[0] |= matches!(case.context.peer_name, Some(PeerName::Dns(_)));
            seen[1] |= matches!(case.context.peer_name, Some(PeerName::Ip(_)));
            seen[2] |= case.context.purpose.is_some();
            seen[3] |= case.context.max_depth.is_some();
            seen[4] |= case.context.policy.is_some();
        }
        assert_eq!(seen, [true; 5]);
    }

    /// Targets may reject a time before the epoch (spec 5.7), so the
    /// generator never draws one: the earliest is the simplest case's.
    #[test]
    fn the_validation_time_is_never_before_the_epoch() {
        const YEAR_2000: i64 = 946_684_800;
        let pool = KeyPool::new(8);
        let profile = profile(kinds());
        assert!(simplest(&profile, &pool).context.time >= YEAR_2000);
        for seed in 0..200 {
            let time = random(&profile, &pool, seed).context.time;
            assert!(time >= YEAR_2000, "seed {seed}: {time}");
        }
    }

    #[test]
    fn the_validation_time_is_inside_every_validity_and_the_san_loads_in_python() {
        let pool = KeyPool::new(8);
        let profile = profile(kinds()).with_defects_max(0);
        for seed in 0..40 {
            let case = random(&profile, &pool, seed);
            let leaf = &case.certs[case.leaf as usize];
            if let Some(result) = python_runs(SAN, &[], &[leaf.as_slice()]) {
                let count = case.graph.leaf_names.len();
                assert_eq!(result, Ok(count), "seed {seed}");
            }
            let at = case.context.time;
            for edge in &case.graph.edges {
                let (not_before, not_after) = edge.validity;
                assert!(not_before <= at && at <= not_after, "seed {seed}");
            }
        }
    }

    /// What `case`'s context alone stops, as label ids, by the rules of
    /// the context and not by the search that computes `expected`.
    fn context_ids(case: &PathCase) -> Vec<&'static str> {
        let context = &case.context;
        let mut ids = Vec::new();
        if context
            .max_depth
            .is_some_and(|d| case.intermediates.len() > usize::from(d))
        {
            ids.push("pki.chain.max-depth-exceeded");
        }
        if context.policy.as_ref().is_some_and(|p| p.explicit) {
            ids.push("pki.chain.explicit-policy-unmet");
        }
        if context
            .peer_name
            .as_ref()
            .is_some_and(|n| !case.graph.leaf_names.contains(n))
        {
            ids.push("pki.chain.leaf-peer-name-mismatch");
        }
        ids
    }

    fn context_blocks(case: &PathCase) -> usize {
        context_ids(case).len()
    }

    /// The label ids that stop a case with the one `defect`, as each rule
    /// says, for the context of the case.
    fn blocking_ids(case: &PathCase, defect: EdgeDefect) -> Vec<&'static str> {
        let mut ids = context_ids(case);
        let stops = match defect {
            EdgeDefect::EkuMissingServerAuth => case.context.purpose == Some(Purpose::ServerAuth),
            EdgeDefect::CaNoKeyUsage => false,
            _ => true,
        };
        if stops {
            ids.push(defect.label().id);
        }
        ids.sort_unstable();
        ids.dedup();
        ids
    }

    fn defects_of(case: &PathCase) -> Vec<(usize, EdgeDefect)> {
        case.graph
            .edges
            .iter()
            .enumerate()
            .flat_map(|(i, e)| e.defects.iter().map(move |&d| (i, d)))
            .collect()
    }

    fn shrunk(
        profile: &ChainProfile,
        pool: &KeyPool,
        wanted: impl Fn(&PathCase) -> bool,
    ) -> PathCase {
        let report = run(
            &RunConfig {
                seed: 3,
                max_cases: 3_000,
                ..RunConfig::default()
            },
            &chain_cases(pool, profile),
            |case: &PathCase| {
                if wanted(case) {
                    Err(Failure {
                        message: "wanted".into(),
                        origin: "wanted".into(),
                    })
                } else {
                    Ok(())
                }
            },
        );
        let failure = report.failure.expect("the case comes up");
        let mut tc = TestCase::replay(failure.case.choices, Tail::Simplest, Budget::default());
        profile.generate(&mut tc, pool).expect("replays")
    }

    /// The (issuer name, serial) pairs of a case's pool, with repeats.
    fn repeated_serials(case: &PathCase) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut seen = std::collections::BTreeSet::new();
        let mut repeats = Vec::new();
        for edge in &case.graph.edges {
            let encode =
                |node: &Node| crate::asn1::encode(node, &crate::asn1::EncodeLimits::default());
            let key = (
                encode(&edge.parts.tbs.issuer).expect("encodes"),
                encode(&edge.parts.tbs.serial).expect("encodes"),
            );
            if !seen.insert(key.clone()) {
                repeats.push(key);
            }
        }
        repeats
    }

    /// RFC 5280 4.1.2.2: an issuer gives each certificate its own serial.
    /// Shrunk cases and fixtures, which draw the simplest of everything,
    /// would otherwise repeat one.
    #[test]
    fn no_issuer_repeats_a_serial_even_shrunk() {
        let pool = KeyPool::new(9);
        let profile = profile(kinds()).with_extras_max(4).with_defects_max(2);
        for seed in 0..100 {
            let case = random(&profile, &pool, seed);
            assert_eq!(repeated_serials(&case), [], "seed {seed}");
        }
        let deep = shrunk(&profile, &pool, |c| c.intermediates.len() >= 3);
        assert_eq!(repeated_serials(&deep), []);
        let decoy = shrunk(&profile, &pool, |c| {
            c.graph
                .extras
                .iter()
                .any(|e| matches!(e, Extra::Decoy { .. }))
        });
        assert_eq!(repeated_serials(&decoy), []);
        assert_eq!(repeated_serials(&simplest(&profile, &pool)), []);
        for (case, reason, built) in
            crate::pki::bettertls_cases(&pool, KeyKind::Ed25519).expect("builds")
        {
            assert_eq!(repeated_serials(&built), [], "{case:?} {reason:?}");
        }
    }

    #[test]
    fn each_defect_produces_its_label_and_the_expected_answer() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.3
        //= type=test
        //# The certificate validity period includes the current time.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.3
        //= type=test
        //# The signature on the certificate can be verified using
        //# working_public_key_algorithm, the working_public_key, and
        //# the working_public_key_parameters.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.3
        //= type=test
        //# The certificate issuer name is the working_issuer_name.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.4
        //= type=test
        //# If certificate i is a version 3 certificate, verify that the
        //# basicConstraints extension is present and that cA is set to
        //# TRUE.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.4
        //= type=test
        //# If the certificate was not self-issued, verify that
        //# max_path_length is greater than zero and decrement
        //# max_path_length by 1.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.4
        //= type=test
        //# If pathLenConstraint is present in the certificate and is
        //# less than max_path_length, set max_path_length to the value
        //# of pathLenConstraint.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.4
        //= type=test
        //# If a key usage extension is present, verify that the
        //# keyCertSign bit is set.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.4
        //= type=test
        //# If a name constraints extension is included in the
        //# certificate, modify the permitted_subtrees and
        //# excluded_subtrees state variables as follows:
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10
        //= type=test
        //# The name constraints extension, which MUST be used only in a CA
        //# certificate, indicates a name space within which all subject names in
        //# subsequent certificates in a certification path MUST be located.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.12
        //= type=test
        //# If the extension is present, then the certificate MUST only be used
        //# for one of the purposes indicated.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
        //= type=test
        //# The subject alternative name extension allows identities to be bound
        //# to the subject of the certificate.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.3
        //= type=test
        //# Otherwise, verify that the subject name is not within any of
        //# the excluded_subtrees for X.500 distinguished names, and
        //# verify that each of the alternative names in the
        //# subjectAltName extension (critical or non-critical) is not
        //# within any of the excluded_subtrees for that name type.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.3
        //= type=test
        //# Verify that either explicit_policy is greater than 0 or the
        //# valid_policy_tree is not equal to NULL;
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.5
        //= type=test
        //# If either (1) the value of explicit_policy variable is greater than
        //# zero or (2) the valid_policy_tree is not NULL, then path processing
        //# has succeeded.
        let pool = KeyPool::new(12);
        let profile = straight(kinds()).with_defects_max(1);
        let mut seen = std::collections::BTreeSet::new();
        let mut reasons = std::collections::BTreeSet::new();
        for seed in 0..1_500 {
            let case = random(&profile, &pool, seed);
            let defects = defects_of(&case);
            let [(edge, defect)] = defects.as_slice() else {
                assert!(defects.is_empty());
                match &case.expected {
                    Expectation::Reachable(_) => assert!(context_ids(&case).is_empty()),
                    Expectation::Unreachable(l) => {
                        let ids: Vec<&str> = l.iter().map(|l| l.id).collect();
                        assert_eq!(ids, sorted(context_ids(&case)), "seed {seed}");
                    }
                }
                continue;
            };
            assert_ne!(*edge, 0, "the anchor takes no defect");
            let at = case.graph.pool.iter().position(|e| e == edge).unwrap();
            let ids = blocking_ids(&case, *defect);
            let labelled = |labels: &[Label]| labels.iter().any(|l| l.id == defect.label().id);
            let on_certs = case.labels.iter().any(|l| labelled(l));
            if defect.on_case() {
                // On the case, and only where the context makes it stop.
                assert!(!on_certs, "seed {seed}: {defect:?}");
                assert_eq!(
                    labelled(&case.context_labels),
                    ids.contains(&defect.label().id),
                    "seed {seed}: {defect:?}"
                );
            } else {
                assert!(labelled(&case.labels[at]), "seed {seed}: {defect:?}");
                assert!(case.context_labels.is_empty(), "seed {seed}");
            }
            match &case.expected {
                Expectation::Reachable(_) => assert!(ids.is_empty(), "seed {seed}: {defect:?}"),
                Expectation::Unreachable(l) => {
                    let got: Vec<&str> = l.iter().map(|l| l.id).collect();
                    assert_eq!(got, ids, "seed {seed}: {defect:?}");
                }
            }
            seen.insert(defect.label().id);
            if matches!(case.expected, Expectation::Unreachable(_)) && ids == [defect.label().id] {
                reasons.insert(defect.label().id);
            }
        }
        assert_eq!(seen.len(), EdgeDefect::ALL.len(), "{seen:?}");
        // Every defect but the keyUsage-free CA, which stops nothing.
        assert_eq!(reasons.len(), EdgeDefect::ALL.len() - 1, "{reasons:?}");
        assert!(!reasons.contains("pki.chain.ca-no-key-usage"));
        let anchor = Placement {
            anchor: true,
            leaf: false,
            ca: true,
            depth: Some(4),
        };
        for defect in EdgeDefect::ALL {
            assert!(!defect.applies(&anchor), "{defect:?}");
        }
    }

    fn sorted(mut ids: Vec<&'static str>) -> Vec<&'static str> {
        ids.sort_unstable();
        ids.dedup();
        ids
    }

    #[test]
    fn python_loads_every_certificate_of_a_chain_with_defects() {
        let pool = KeyPool::new(13);
        let profile = profile(kinds()).with_defects_max(3);
        for seed in 0..60 {
            let case = random(&profile, &pool, seed);
            let ders: Vec<&[u8]> = case.certs.iter().map(Vec::as_slice).collect();
            if let Some(result) = crate::pki::testing::python_loads(&ders) {
                assert_eq!(result, Ok(ders.len()), "seed {seed}");
            }
        }
    }

    const REJECTS: &str = "
import sys
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
child, parent = [x509.load_der_x509_certificate(bytes.fromhex(l.strip())) for l in sys.stdin]
key = parent.public_key()
try:
    if isinstance(key, ed25519.Ed25519PublicKey):
        key.verify(child.signature, child.tbs_certificate_bytes)
    else:
        key.verify(child.signature, child.tbs_certificate_bytes, ec.ECDSA(child.signature_hash_algorithm))
except InvalidSignature:
    print('OK 2')
else:
    print('the signature verifies')
";

    #[test]
    fn a_bad_signature_does_not_verify_with_the_issuer_key() {
        let pool = KeyPool::new(14);
        let profile = profile(kinds()).with_defects_max(1);
        let mut checked = 0;
        for seed in 0..400 {
            let case = random(&profile, &pool, seed);
            let defects = defects_of(&case);
            let [(edge, EdgeDefect::BadSignature)] = defects.as_slice() else {
                continue;
            };
            let issuer = case.graph.edges[*edge].issuer;
            let pos = |e: usize| case.graph.pool.iter().position(|&p| p == e).unwrap();
            let ders = [&case.certs[pos(*edge)][..], &case.certs[pos(issuer)][..]];
            match crate::pki::testing::python_runs(REJECTS, &[], &ders) {
                None => return,
                Some(result) => assert_eq!(result, Ok(2), "seed {seed}"),
            }
            checked += 1;
        }
        assert!(checked > 0);
    }

    #[test]
    fn a_case_with_defects_shrinks_to_one_defect_and_each_kind_to_itself() {
        let pool = KeyPool::new(15);
        let profile = profile(kinds()).with_defects_max(3);
        let case = shrunk(&profile, &pool, |c| !defects_of(c).is_empty());
        assert_eq!(defects_of(&case), [(1, EdgeDefect::Expired)]);
        assert_eq!(
            (
                case.context.purpose,
                case.context.peer_name,
                case.context.max_depth
            ),
            (None, None, None)
        );
        for kind in EdgeDefect::ALL {
            let case = shrunk(&profile, &pool, |c| {
                defects_of(c).iter().any(|&(_, d)| d == kind)
            });
            let defects = defects_of(&case);
            assert_eq!(defects.len(), 1, "{kind:?}");
            assert_eq!(defects[0].1, kind);
        }
    }

    #[test]
    fn a_ca_without_key_usage_is_labelled_and_reachable() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.4
        //= type=test
        //# If a key usage extension is present, verify that the
        //# keyCertSign bit is set.
        let pool = KeyPool::new(17);
        let profile = profile(kinds()).with_defects_max(1);
        let case = shrunk(&profile, &pool, |c| {
            defects_of(c)
                .iter()
                .any(|&(_, d)| d == EdgeDefect::CaNoKeyUsage)
        });
        let [(edge, EdgeDefect::CaNoKeyUsage)] = defects_of(&case)[..] else {
            panic!("{:?}", defects_of(&case));
        };
        let subject = case.graph.edges[edge].subject;
        assert_eq!(case.graph.entities[subject].role, Role::Ca);
        assert!(matches!(case.expected, Expectation::Reachable(_)));
        let at = case.graph.pool.iter().position(|&e| e == edge).unwrap();
        assert!(
            case.labels[at]
                .iter()
                .any(|l| l.id == "pki.chain.ca-no-key-usage")
        );
        // The extension is gone, and the other CAs keep theirs.
        let has_key_usage =
            |der: &[u8]| der.windows(5).any(|w| w == [0x06, 0x03, 0x55, 0x1d, 0x0f]);
        assert!(!has_key_usage(&case.certs[at]));
        assert!(has_key_usage(&case.certs[case.anchors[0] as usize]));
    }

    #[test]
    fn a_context_option_shrinks_to_the_option_alone() {
        let pool = KeyPool::new(16);
        let profile = profile(kinds());
        let case = shrunk(&profile, &pool, |c| c.context.purpose.is_some());
        assert_eq!(case.context.purpose, Some(Purpose::ServerAuth));
        assert_eq!(
            (
                &case.context.peer_name,
                case.context.max_depth,
                &case.context.policy
            ),
            (&None, None, &None)
        );
        assert!(defects_of(&case).is_empty());
        let case = shrunk(&profile, &pool, |c| c.context.max_depth.is_some());
        assert_eq!(case.context.max_depth, Some(0));
        assert_eq!(case.context.purpose, None);
    }

    #[test]
    fn defects_apply_only_where_they_mean_something() {
        let at = |leaf: bool, depth: Option<usize>| Placement {
            anchor: false,
            leaf,
            ca: !leaf,
            depth,
        };
        // A pathLen defect needs a CA below the one it sits on.
        assert!(!EdgeDefect::PathLenExceeded.applies(&at(false, Some(1))));
        assert!(EdgeDefect::PathLenExceeded.applies(&at(false, Some(2))));
        assert!(EdgeDefect::LeafPeerNameMismatch.applies(&at(true, Some(0))));
        assert!(!EdgeDefect::LeafPeerNameMismatch.applies(&at(false, Some(1))));
        assert!(!EdgeDefect::NotCa.applies(&at(true, Some(0))));
        // The purpose is the leaf's (RFC 5280 4.2.1.12), not a CA's.
        assert!(EdgeDefect::EkuMissingServerAuth.applies(&at(true, Some(0))));
        assert!(!EdgeDefect::EkuMissingServerAuth.applies(&at(false, Some(1))));
        // A certificate that no path from the leaf reaches takes none.
        for defect in EdgeDefect::ALL {
            assert!(!defect.applies(&at(false, None)), "{defect:?}");
        }
        // The topology of a straight chain: root, two CAs, leaf.
        let kinds = [KeyKind::Ed25519; 4];
        let placements = Topology::backbone(&kinds).expect("fits").placements();
        let depths: Vec<Option<usize>> = placements.iter().map(|p| p.depth).collect();
        assert_eq!(depths, [Some(3), Some(2), Some(1), Some(0)]);
        assert!(placements[0].anchor && placements[3].leaf);
        assert!(EdgeDefect::PathLenExceeded.applies(&placements[1]));
        assert!(!EdgeDefect::PathLenExceeded.applies(&placements[2]));
    }

    #[test]
    fn the_depth_of_a_link_does_not_follow_its_entity_id() {
        // A CA cross-signed by the root sits one step from the leaf on one
        // path and two on the other, and the shortest path decides.
        let mut topology = Topology::backbone(&[KeyKind::Ed25519; 4]).expect("fits");
        topology.links.push(Link {
            issuer: 0,
            subject: 2,
            aki: AkiMode::Match,
            extras: Vec::new(),
        });
        let depths: Vec<Option<usize>> = topology.placements().iter().map(|p| p.depth).collect();
        assert_eq!(depths, [Some(2), Some(2), Some(1), Some(0), Some(1)]);
        // The cross-signed CA has no CA below it, so no pathLen defect; the
        // first CA has one on every path through it.
        assert!(!EdgeDefect::PathLenExceeded.applies(&topology.placements()[4]));
        assert!(EdgeDefect::PathLenExceeded.applies(&topology.placements()[1]));
    }

    const SAN: &str = "
import sys
from cryptography import x509
for line in sys.stdin:
    c = x509.load_der_x509_certificate(bytes.fromhex(line.strip()))
    san = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    print('OK', len(list(san)))
";

    const VERIFY: &str = "
import sys
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
ders = [x509.load_der_x509_certificate(bytes.fromhex(l.strip())) for l in sys.stdin]
for child, parent in zip(ders, ders[1:] + ders[-1:]):
    assert child.issuer == parent.subject, 'issuer name'
    key = parent.public_key()
    if isinstance(key, ed25519.Ed25519PublicKey):
        key.verify(child.signature, child.tbs_certificate_bytes)
    elif isinstance(key, ec.EllipticCurvePublicKey):
        key.verify(child.signature, child.tbs_certificate_bytes, ec.ECDSA(child.signature_hash_algorithm))
    elif isinstance(key, rsa.RSAPublicKey):
        key.verify(child.signature, child.tbs_certificate_bytes, padding.PKCS1v15(), child.signature_hash_algorithm)
    else:
        raise Exception('unknown key')
    ski = parent.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
    aki = child.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value
    assert aki.key_identifier == ski.digest, 'aki'
print('OK', len(ders))
";

    #[test]
    fn every_signature_verifies_with_the_parent_key_and_python_loads_the_chain() {
        let pool = KeyPool::new(5);
        let profile = straight(kinds()).with_defects_max(0);
        for seed in 0..40 {
            let case = random(&profile, &pool, seed);
            // Leaf first: the edges of a straight chain in reverse, wherever
            // the pool put them.
            let ders: Vec<&[u8]> = (0..case.certs.len())
                .rev()
                .map(|edge| {
                    let at = case.graph.pool.iter().position(|&e| e == edge).unwrap();
                    case.certs[at].as_slice()
                })
                .collect();
            match python_runs(VERIFY, &[], &ders) {
                None => return,
                Some(result) => assert_eq!(result, Ok(ders.len()), "seed {seed}"),
            }
        }
    }

    #[test]
    fn replay_from_config_pool_seed_and_choices_is_byte_identical() {
        let pool = KeyPool::new(9);
        let profile = profile(kinds())
            .with_depth_max(3)
            .with_defects_max(3)
            .with_extras_max(4);
        for seed in 0..60 {
            let case = random(&profile, &pool, seed);
            let again = ChainProfile::from_config(&case.profile).expect("config");
            assert_eq!(again, profile);
            let pool = KeyPool::new(case.pool_seed);
            let mut tc = TestCase::replay(case.choices.clone(), Tail::Simplest, Budget::default());
            let replayed = again.generate(&mut tc, &pool).expect("replays");
            assert_eq!(replayed.certs, case.certs, "seed {seed}");
            assert_eq!(replayed, case, "seed {seed}");
        }
    }

    #[test]
    fn the_configuration_is_read_back_and_bad_ones_are_refused() {
        let profile = profile(kinds())
            .with_depth_max(2)
            .with_defects_max(5)
            .with_extras_max(3);
        assert_eq!(ChainProfile::from_config(&profile.config()), Ok(profile));
        let config = |depth: u8, extras: u8| {
            format!("chain;depth-max={depth};defects-max=2;extras-max={extras};kinds=ed25519")
        };
        for bad in [
            "",
            "chain",
            "chain;depth-max=4;defects-max=2;extras-max=1",
            "chain;depth-max=4;defects-max=2;kinds=ed25519",
            "chain;depth-max=4;extras-max=1;kinds=ed25519",
            "chain;depth-max=x;defects-max=2;extras-max=1;kinds=ed25519",
            "chain;depth-max=4;defects-max=y;extras-max=1;kinds=ed25519",
            "chain;depth-max=4;defects-max=2;extras-max=z;kinds=ed25519",
            "chain;depth-max=4;defects-max=2;extras-max=1;kinds=ed25519;extra=1",
            "rfc5280;depth-max=4;defects-max=2;extras-max=1;kinds=ed25519",
        ] {
            assert!(ChainProfile::from_config(bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            ChainProfile::from_config("chain;depth-max=4;defects-max=2;extras-max=1;kinds=ed448"),
            Err(ConfigError::KeyKind("ed448".to_owned()))
        );
        assert_eq!(ChainProfile::new(Vec::new()), Err(ConfigError::NoKinds));
        assert!(ChainProfile::from_config(&config(DEPTH_LIMIT, EXTRAS_LIMIT)).is_ok());
        assert_eq!(
            ChainProfile::from_config(&config(DEPTH_LIMIT + 1, 0)),
            Err(ConfigError::DepthMax {
                got: DEPTH_LIMIT + 1,
                max: DEPTH_LIMIT
            })
        );
        assert_eq!(
            ChainProfile::from_config(&config(0, EXTRAS_LIMIT + 1)),
            Err(ConfigError::ExtrasMax {
                got: EXTRAS_LIMIT + 1,
                max: EXTRAS_LIMIT
            })
        );
    }

    #[test]
    fn a_bad_signature_key_and_a_wrong_issuer_name_belong_to_no_entity() {
        let pool = KeyPool::new(14);
        let profile = profile(kinds())
            .with_depth_max(DEPTH_LIMIT)
            .with_defects_max(3);
        let (mut keys, mut names) = (0, 0);
        for seed in 0..600 {
            let case = random(&profile, &pool, seed);
            for edge in &case.graph.edges {
                let issuer_kind = case.graph.entities[edge.issuer].key.0;
                if edge.defects.contains(&EdgeDefect::BadSignature) {
                    let bad = (issuer_kind, edge.parts.issuer_index);
                    assert!(
                        case.graph.entities.iter().all(|e| e.key != bad),
                        "seed {seed}"
                    );
                    keys += 1;
                }
                if edge.defects.contains(&EdgeDefect::WrongIssuerName) {
                    assert!(
                        case.graph
                            .entities
                            .iter()
                            .all(|e| e.name.to_node() != edge.parts.tbs.issuer),
                        "seed {seed}"
                    );
                    names += 1;
                }
            }
        }
        assert!(keys > 0 && names > 0, "{keys} {names}");
        // The largest graph has a key of each kind left over: each extra
        // adds at most two entities.
        let entities = usize::from(DEPTH_LIMIT) + 2 + 2 * usize::from(EXTRAS_LIMIT);
        assert!(entities <= usize::from(BAD_SIGNATURE_KEY));
        assert!(pool.signer(KeyKind::Ed25519, BAD_SIGNATURE_KEY).is_ok());
    }

    #[test]
    fn the_pool_order_is_a_permutation_and_every_index_follows_it() {
        let pool = KeyPool::new(18);
        let profile = profile(kinds()).with_extras_max(3).with_defects_max(2);
        let mut moved = 0;
        for seed in 0..80 {
            let case = random(&profile, &pool, seed);
            let graph = &case.graph;
            let mut sorted = graph.pool.clone();
            sorted.sort_unstable();
            assert_eq!(sorted, (0..graph.edges.len()).collect::<Vec<_>>());
            moved += usize::from(graph.pool.iter().enumerate().any(|(at, &e)| at != e));
            // The certificate at each position is the one of the edge there.
            for (at, &edge) in graph.pool.iter().enumerate() {
                let tbs = crate::asn1::encode(
                    &graph.edges[edge].parts.tbs_node(),
                    &crate::asn1::EncodeLimits::default(),
                )
                .unwrap();
                assert!(
                    case.certs[at]
                        .windows(tbs.len())
                        .any(|w| w == tbs.as_slice()),
                    "seed {seed}"
                );
            }
            let edge_at = |at: u32| graph.pool[at as usize];
            assert_eq!(edge_at(case.leaf), graph.leaf);
            for &anchor in &case.anchors {
                assert!(graph.is_anchor(edge_at(anchor)), "seed {seed}");
            }
            assert!(case.anchors.is_sorted() && case.intermediates.is_sorted());
            assert_eq!(
                case.intermediates.len() + case.anchors.len() + 1,
                case.certs.len()
            );
            if let Expectation::Reachable(path) = &case.expected {
                let edges: Vec<usize> = path.iter().map(|&at| edge_at(at)).collect();
                assert_eq!(graph.reachable(&case.context), Ok(edges), "seed {seed}");
            }
        }
        assert!(moved > 60, "{moved}");
    }

    #[test]
    fn a_pool_out_of_order_shrinks_to_one_swap() {
        let pool = KeyPool::new(19);
        let profile = profile(kinds());
        let case = shrunk(&profile, &pool, |c| {
            c.graph.pool.iter().enumerate().any(|(at, &e)| at != e)
        });
        assert_eq!(case.graph.pool, [1, 0]);
        assert_eq!((case.leaf, case.anchors.clone()), (0, vec![1]));
        assert_eq!(case.expected, Expectation::Reachable(vec![0, 1]));
    }

    #[test]
    fn a_property_needing_two_intermediates_shrinks_to_exactly_two() {
        let pool = KeyPool::new(11);
        let profile = profile(kinds());
        let report = run(
            &RunConfig {
                seed: 1,
                max_cases: 2_000,
                ..RunConfig::default()
            },
            &chain_cases(&pool, &profile),
            |case: &PathCase| {
                if case.intermediates.len() >= 2 {
                    Err(Failure {
                        message: "depth >= 2".into(),
                        origin: "depth".into(),
                    })
                } else {
                    Ok(())
                }
            },
        );
        let failure = report.failure.expect("a deep chain comes up");
        let mut tc = TestCase::replay(failure.case.choices, Tail::Simplest, Budget::default());
        let shrunk = profile.generate(&mut tc, &pool).expect("replays");
        assert_eq!(shrunk.intermediates.len(), 2);
    }
}
