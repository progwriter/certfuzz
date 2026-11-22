// SPDX-License-Identifier: Apache-2.0
//! The chain backbone: an entity graph whose edges are certificates, and the
//! [`PathCase`] built from it (design 0007 section 3).
//!
//! Owns the entities and edges of a chain, the reachability that says what a
//! validator should answer, and the generator of a straight chain from a root
//! to a leaf. It must not contain the context types ([`ChainContext`] and what
//! it holds, which `chain_context` owns) or anything that talks to a target.

use super::alt_name::SubjectAltName;
use super::certificate::Extension;
use super::chain_context::{ChainContext, PeerName, draw_context, leaf_names};
use super::extensions::{BasicConstraints, KeyUsage};
use super::generate::{CertParts, sign_parts, tbs_parts_with};
use super::key_id::{AuthorityKeyIdentifier, SubjectKeyIdentifier, key_identifier};
use super::keys::{KEYS_PER_KIND, KeyKind, KeyPool};
use super::name::{Attribute, Name, Rdn};
use super::oid;
use super::profile::{ConfigError, signing_times};
use super::signer::{SignedWith, Signer};
use super::time::Validity;
use crate::asn1::Label;
use crate::engine::{Choice, Generator, Stop, TestCase, booleans, integers, vec};

/// The id of the chain profile, the start of its configuration.
pub const CHAIN: &str = "chain";

/// The default most intermediates a generated chain has.
pub const DEFAULT_DEPTH_MAX: u8 = 4;

/// The most intermediates a chain can have: every entity has a key of its
/// own, which the pool limits to [`KEYS_PER_KIND`] per kind.
const DEPTH_LIMIT: u8 = KEYS_PER_KIND - 2;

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
    /// The labels of the signed certificate's tree; empty until signed.
    pub labels: Vec<Label>,
}

/// A trust anchor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Anchor {
    /// The self-signed certificate that is this edge.
    SelfSigned(usize),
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
    /// The names in the subjectAltName of the leaf certificate.
    pub leaf_names: Vec<PeerName>,
    /// The order of the certificates in the pool a target sees: the edge at
    /// each position.
    pub pool: Vec<usize>,
}

impl ChainGraph {
    /// The edges, by index, of a path from the leaf to an anchor, found by
    /// depth-first search that tries each issuer once: the leaf first, the
    /// anchor last. `None` if no path reaches an anchor.
    pub fn reachable(&self) -> Option<Vec<usize>> {
        let mut visited = vec![false; self.edges.len()];
        let mut path = Vec::new();
        self.walk(self.leaf, &mut visited, &mut path)
            .then_some(path)
    }

    fn walk(&self, edge: usize, visited: &mut [bool], path: &mut Vec<usize>) -> bool {
        let Some(seen) = visited.get_mut(edge) else {
            return false;
        };
        if std::mem::replace(seen, true) {
            return false;
        }
        path.push(edge);
        if self.anchors.contains(&Anchor::SelfSigned(edge)) {
            return true;
        }
        let issuer = self.edges.get(edge).map(|e| e.issuer);
        let next: Vec<usize> = (0..self.edges.len())
            .filter(|&i| self.edges.get(i).map(|e| e.subject) == issuer)
            .collect();
        if next.into_iter().any(|i| self.walk(i, visited, path)) {
            return true;
        }
        path.pop();
        false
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
    /// No path exists.
    Unreachable,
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
    /// The labels of each certificate of `certs`.
    pub labels: Vec<Vec<Label>>,
}

/// The profile that generates straight chains from a root to a leaf.
///
/// Every certificate is valid at the validation time, names its issuer as the
/// subject of its parent and carries the parent's key identifier, so a
/// validator should find the path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainProfile {
    kinds: Vec<KeyKind>,
    depth_max: u8,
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
        })
    }

    /// The same profile with at most `depth_max` intermediates.
    #[must_use]
    pub fn with_depth_max(self, depth_max: u8) -> Self {
        Self { depth_max, ..self }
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
        let (depth_max, kinds) = (value("depth-max")?, value("kinds")?);
        if fields.next().is_some() {
            return Err(malformed());
        }
        let depth_max: u8 = depth_max.parse().map_err(|_| malformed())?;
        let kinds = kinds
            .split(',')
            .map(|name| {
                KeyKind::from_config_name(name).ok_or_else(|| ConfigError::KeyKind(name.to_owned()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self::new(kinds)?.with_depth_max(depth_max))
    }

    /// Everything [`ChainProfile::generate`] depends on besides the case and
    /// the key pool: `chain;depth-max=N;kinds=a,b`.
    pub fn config(&self) -> String {
        let kinds: Vec<String> = self.kinds.iter().map(|k| k.config_name()).collect();
        format!(
            "{CHAIN};depth-max={};kinds={}",
            self.depth_max,
            kinds.join(",")
        )
    }

    /// A chain drawn from `tc`: a depth, the key kind of each entity, the leaf's
    /// names, a validation context, then every certificate, signed last.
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
        let count = kinds.len();
        let signing = signing_times(2000..=2060).draw(tc)?;
        let names = leaf_names(booleans().draw(tc)?);
        let validity = Validity {
            not_before: signing.add_seconds(-86_400).map_err(|_| tc.reject())?,
            not_after: signing.add_days(365).map_err(|_| tc.reject())?,
        };

        let mut entities = Vec::with_capacity(count);
        let mut edges = Vec::with_capacity(count);
        for (id, &kind) in kinds.iter().enumerate() {
            let role = match id {
                0 => Role::Root,
                _ if id == count - 1 => Role::Leaf,
                _ => Role::Ca,
            };
            let name = entity_name(role, id);
            // Entity `id` has key `id` of its kind, so no two entities
            // share a key and a signature by the wrong parent cannot verify.
            let key_index = u8::try_from(id).map_err(|_| tc.reject())?;
            let (issuer_id, issuer_key) = match id {
                0 => (0, (kind, key_index)),
                _ => (id - 1, entity_key(&entities, id - 1, tc)?),
            };
            let mut parts = tbs_parts_with(pool, kind, Some(key_index), issuer_key).draw(tc)?;
            let issuer_name = match id {
                0 => name.to_node(),
                _ => entity_ref(&entities, issuer_id, tc)?.name.to_node(),
            };
            let entity = Entity {
                name,
                key: (kind, parts.subject_index),
                role,
            };
            parts.tbs.issuer = issuer_name;
            parts.tbs.subject = entity.name.to_node();
            parts.tbs.validity = validity.to_node();
            parts.tbs.extensions = extensions(&parts, role, &names, tc)?;
            edges.push(Edge {
                issuer: issuer_id,
                subject: id,
                parts,
                aki: AkiMode::Match,
                validity: (
                    validity.not_before.unix_seconds(),
                    validity.not_after.unix_seconds(),
                ),
                labels: Vec::new(),
            });
            entities.push(entity);
        }
        // The root's certificate is edge 0, the leaf's the last.
        let graph = ChainGraph {
            leaf: edges.len() - 1,
            anchors: vec![Anchor::SelfSigned(0)],
            pool: (0..edges.len()).collect(),
            leaf_names: names,
            entities,
            edges,
        };
        let context = draw_context(tc, signing.unix_seconds(), &graph.leaf_names)?;
        self.sign(tc, pool, graph, context)
    }

    fn sign(
        &self,
        tc: &mut TestCase,
        pool: &KeyPool,
        mut graph: ChainGraph,
        context: ChainContext,
    ) -> Result<PathCase, Stop> {
        let mut signed = Vec::new();
        for edge in &mut graph.edges {
            let issuer_kind = graph
                .entities
                .get(edge.issuer)
                .ok_or_else(|| tc.reject())?
                .key
                .0;
            let (der, labels) = sign_parts(tc, pool, issuer_kind, &edge.parts)?;
            edge.labels = labels;
            let signer = pool
                .signer(issuer_kind, edge.parts.issuer_index)
                .map_err(|_| tc.reject())?;
            signed.push((der, signer.signed_with()));
        }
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
        let expected = match graph.reachable() {
            Some(path) => {
                Expectation::Reachable(path.iter().map(|&e| at(e)).collect::<Result<Vec<_>, _>>()?)
            }
            None => Expectation::Unreachable,
        };
        let leaf = at(graph.leaf)?;
        let anchors = graph
            .anchors
            .iter()
            .map(|&Anchor::SelfSigned(edge)| at(edge))
            .collect::<Result<Vec<_>, _>>()?;
        let intermediates = graph
            .edges
            .iter()
            .enumerate()
            .filter(|(i, e)| {
                *i != graph.leaf
                    && graph
                        .entities
                        .get(e.subject)
                        .is_some_and(|s| s.role == Role::Ca)
            })
            .map(|(i, _)| at(i))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(PathCase {
            certfuzz_version: env!("CARGO_PKG_VERSION").to_owned(),
            profile: self.config(),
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
        })
    }
}

/// Chains drawn by `profile`.
pub fn chain_cases<'a>(
    pool: &'a KeyPool,
    profile: &'a ChainProfile,
) -> impl Generator<PathCase> + 'a {
    move |tc: &mut TestCase| profile.generate(tc, pool)
}

fn entity_ref<'a>(
    entities: &'a [Entity],
    id: EntityId,
    tc: &mut TestCase,
) -> Result<&'a Entity, Stop> {
    entities.get(id).ok_or_else(|| tc.reject())
}

fn entity_key(entities: &[Entity], id: EntityId, tc: &mut TestCase) -> Result<(KeyKind, u8), Stop> {
    Ok(entity_ref(entities, id, tc)?.key)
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

/// The extensions of a certificate of `role`: a CA has basicConstraints cA
/// and keyCertSign, the leaf has the subjectAltName `names` so that a peer
/// name can match, every certificate has the subject's key identifier and
/// the issuer's.
fn extensions(
    parts: &CertParts,
    role: Role,
    names: &[PeerName],
    tc: &mut TestCase,
) -> Result<Vec<crate::asn1::Node>, Stop> {
    let mut list: Vec<Extension> = Vec::new();
    match role {
        Role::Root | Role::Ca => {
            list.push(BasicConstraints::ca(None).to_extension());
            list.push(
                KeyUsage::from_bits(KeyUsage::KEY_CERT_SIGN.bits() | KeyUsage::CRL_SIGN.bits())
                    .to_extension(),
            );
        }
        Role::Leaf => {
            list.push(KeyUsage::DIGITAL_SIGNATURE.to_extension());
            let san = SubjectAltName {
                names: names.iter().map(PeerName::general_name).collect(),
            };
            list.push(san.to_extension(false));
        }
    }
    list.extend(SubjectKeyIdentifier::from_spki(&parts.tbs.spki).map(|v| v.to_extension()));
    list.extend(
        key_identifier(&parts.issuer_spki)
            .map(AuthorityKeyIdentifier::from_key_id)
            .map(|v| v.to_extension()),
    );
    list.into_iter()
        .map(|e| e.to_node().map_err(|_| tc.reject()))
        .collect()
}

#[cfg(all(test, feature = "ed25519"))]
mod tests {
    use super::*;
    use crate::engine::{Budget, Failure, RunConfig, Tail, run};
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
        let profile = profile(kinds());
        for seed in 0..60 {
            let case = random(&profile, &pool, seed);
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
                panic!("seed {seed}: backbone must be reachable");
            };
            assert_eq!(path.len(), case.intermediates.len() + 2);
            assert_eq!(path.first(), Some(&case.leaf));
            assert_eq!(path.last(), case.anchors.first());
        }
    }

    #[test]
    fn no_two_entities_share_a_key_even_when_shrunk() {
        let pool = KeyPool::new(2);
        let profile = profile(kinds()).with_depth_max(DEPTH_LIMIT);
        let mut deepest = 0;
        for seed in 0..80 {
            let case = random(&profile, &pool, seed);
            let mut keys: Vec<(KeyKind, u8)> = case.graph.entities.iter().map(|e| e.key).collect();
            deepest = deepest.max(keys.len());
            keys.sort_by_key(|&(kind, index)| (kind.config_name(), index));
            keys.dedup();
            assert_eq!(keys.len(), case.graph.entities.len(), "seed {seed}");
        }
        assert_eq!(deepest, usize::from(DEPTH_LIMIT) + 2, "a full-depth chain");
        let mut tc = TestCase::replay(Vec::new(), Tail::Simplest, Budget::default());
        let one_kind = ChainProfile::new(vec![KeyKind::Ed25519]).expect("kinds");
        let case = one_kind.generate(&mut tc, &pool).expect("generates");
        let keys: Vec<u8> = case.graph.entities.iter().map(|e| e.key.1).collect();
        assert_eq!(keys, [0, 1]);
    }

    #[test]
    fn the_simplest_context_asks_for_nothing_and_peer_names_come_from_the_san() {
        let pool = KeyPool::new(6);
        let profile = profile(kinds());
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

    #[test]
    fn the_validation_time_is_inside_every_validity_and_the_san_loads_in_python() {
        let pool = KeyPool::new(8);
        let profile = profile(kinds());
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
        let profile = profile(kinds());
        for seed in 0..40 {
            let case = random(&profile, &pool, seed);
            let Expectation::Reachable(path) = &case.expected else {
                panic!("not reachable");
            };
            let ders: Vec<&[u8]> = path
                .iter()
                .map(|&i| case.certs[i as usize].as_slice())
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
        let profile = profile(kinds()).with_depth_max(3);
        for seed in 0..30 {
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
        let profile = profile(kinds()).with_depth_max(2);
        assert_eq!(ChainProfile::from_config(&profile.config()), Ok(profile));
        for bad in [
            "",
            "chain",
            "chain;depth-max=4",
            "chain;depth-max=x;kinds=ed25519",
            "chain;depth-max=4;kinds=ed25519;extra=1",
            "rfc5280;depth-max=4;kinds=ed25519",
        ] {
            assert!(ChainProfile::from_config(bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            ChainProfile::from_config("chain;depth-max=4;kinds=ed448"),
            Err(ConfigError::KeyKind("ed448".to_owned()))
        );
        assert_eq!(ChainProfile::new(Vec::new()), Err(ConfigError::NoKinds));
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
