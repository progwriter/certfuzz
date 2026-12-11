// SPDX-License-Identifier: Apache-2.0
//! The chain backbone: an entity graph whose edges are certificates, and the
//! [`PathCase`] built from it (design 0007 section 3).
//!
//! Owns the entities and edges of a chain, the [`PathCase`] with what a
//! validator should answer, and the generator: a straight chain from a root
//! to a leaf as a topology, edited by graph extras (`chain_extra`), then
//! defects and certificate violations placed on it, then the certificates
//! built (minimal ones here, or from the Baseline Requirements parts of
//! `br`) and signed. It must not contain the context types ([`ChainContext`]
//! and what it holds, which `chain_context` owns), the graph extras, which
//! violations go where (`chain_violation`), the reachability search
//! (`chain_reach`) or anything that talks to a target.

use super::ViolationError;
use super::algorithm::signature_algorithm;
use super::alt_name::GeneralName;
use super::alt_name::SubjectAltName;
use super::br::{
    BrEdge, BrInput, BrParts, LeafNames, check_key_kind, edge_time_days, edge_validity,
    entity_ca_name, generate_parts,
};
use super::br_catalog::br_catalog;
use super::br_rules::{BrRole, DOMAIN_VALIDATED, check_br, max_leaf_validity_days};
use super::catalog::{remove, set};
use super::certificate::Extension;
use super::certificate::{Tbs, Version};
use super::chain_constraints as constraints;
use super::chain_context::{
    ChainContext, LEAF_DNS, LeafForm, LeafKinds, MINIMAL_POLICY_OIDS, POLICY_OIDS, PeerName,
    TIME_DAYS_MAX, draw_context, mismatching,
};
use super::chain_defect::{EdgeDefect, Placement};
use super::chain_extra::{
    AKI_MISMATCH, AKI_NAMES_DECOY, AMBIGUOUS_ISSUER, DEFAULT_EXTRAS_MAX, EXTRAS_LIMIT, Extra,
    draw_extras,
};
use super::chain_violation::{
    CertViolation, Effect, Field, Site, TBS_ENCODING_DEVIATION, apply_br, apply_to_parts,
    defect_fields, draw_violations, sign_with, tbs_has_deviation, validity_seconds,
};
use super::extensions::{BasicConstraints, ExtKeyUsage, KeyUsage};
use super::generate::{CertParts, draw_order, issuer_algorithms, sign_parts_node};
use super::inhibit_any_policy::InhibitAnyPolicy;
use super::key_id::{AuthorityKeyIdentifier, SubjectKeyIdentifier, key_identifier};
use super::keys::{KEY_SLOTS, KeyKind, KeyPool};
use super::name::{Attribute, Name, Rdn};
use super::name_constraints::NameConstraints;
use super::oid;
use super::policies::{CertificatePolicies, PolicyInformation};
use super::policy_constraints::PolicyConstraints;
use super::policy_mappings::{PolicyMapping, PolicyMappings};
use super::profile::{ConfigError, signing_times};
use super::serial::Serial;
use super::signer::{SignedWith, Signer};
use super::tbs_view::{find_extension, path_len_constraint, policy_ids};
use super::time::{Time, Validity};
use crate::asn1::{EncodeLimits, Label, Node, collect_labels, encode, sequence};
use crate::engine::{Choice, Generator, Stop, TestCase, booleans, integers, vec};

/// The id of the chain profile, the start of its configuration.
pub const CHAIN: &str = "chain";

/// The default most intermediates a generated chain has.
pub const DEFAULT_DEPTH_MAX: u8 = 4;

/// The largest index drawn to pick among candidates, which is taken modulo
/// their number: above the number of links of any chain, so every
/// candidate can be picked (of a defect or of an extra). For a defect the
/// quotient by the number of candidates, taken modulo `FORM_MAX + 1`, is its
/// form.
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
    /// The defects applied to the certificate, in the order applied, and
    /// those its violations imply ([`CertViolation`]).
    pub defects: Vec<EdgeDefect>,
    /// The extras that added or changed the certificate.
    pub extras: Vec<Extra>,
    /// The single-certificate violations applied to the certificate, in the
    /// order applied; empty unless the profile draws them
    /// ([`ChainProfile::with_violations_max`]).
    pub violations: Vec<CertViolation>,
    /// The labels a Baseline Requirements violation claims that the tree
    /// does not show.
    pub claims: Vec<Label>,
    /// The id of the encoding deviation that a [`CertViolation::Encoding`]
    /// of the certificate applied; `None` until signed, and without one.
    pub deviation: Option<&'static str>,
    /// The labels of the signed certificate's tree; empty until signed.
    pub labels: Vec<Label>,
}

impl Edge {
    /// Takes the extensions OpenSSL reads only with certificatePolicies
    /// (policyMappings, inhibitAnyPolicy) off a certificate that has none;
    /// whether any was taken.
    pub fn drop_extensions_read_with_policies(&mut self) -> bool {
        super::chain_policy::drop_extensions_read_with_policies(self)
    }

    /// Whether it marks certificatePolicies, policyMappings,
    /// policyConstraints or inhibitAnyPolicy critical, which a validator
    /// that processes none of them (webpki) refuses.
    #[must_use]
    pub fn has_critical_policy_extension(&self) -> bool {
        super::chain_policy::has_critical_policy_extension(self)
    }

    /// Whether a violation of the certificate changes its keyUsage with no
    /// edge defect to say what it does to keyCertSign.
    #[must_use]
    pub fn violation_changes_key_usage(&self) -> bool {
        self.violations.iter().any(|v| v.changes_key_usage_unseen())
    }

    /// Whether the signature verifies with the key of whoever made it:
    /// not when a violation broke it after signing, which counts as an
    /// [`EdgeDefect::BadSignature`] (a bad signature drawn as a defect is
    /// made with a key no entity owns instead).
    pub fn signature_intact(&self) -> bool {
        !self.defects.contains(&EdgeDefect::BadSignature)
            || self.parts.issuer_index == BAD_SIGNATURE_KEY
    }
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

/// Which limits count a self-issued certificate, which RFC 5280 6.1.4 (h)
/// and (l) leave out of both: a what-if of the models of libraries that
/// count it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SelfIssuedCounted {
    /// A context's depth limit counts it.
    pub depth: bool,
    /// A pathLenConstraint counts it.
    pub path_len: bool,
}

/// The entities and certificates of a case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainGraph {
    /// Where the rules of RFC 5280 are read otherwise; never set by the
    /// generator.
    pub counts: SelfIssuedCounted,
    /// A directoryName subtree with an empty base excludes nothing, as BC
    /// reads it, where RFC 5280 4.2.1.10 makes every name a name below an
    /// empty base; never set by the generator.
    pub empty_dn_excludes_nothing: bool,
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
    /// The names in the subjectAltName of the leaf certificate that a
    /// context can ask for.
    pub leaf_names: Vec<PeerName>,
    /// The uniformResourceIdentifier in the subjectAltName of the leaf
    /// certificate, which no context asks for.
    pub leaf_uri: Option<Vec<u8>>,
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

impl PathCase {
    /// What was applied to each certificate of [`PathCase::certs`], by the
    /// id of the [`Violation`](super::Violation) row it belongs to: the
    /// single-certificate violations of the edge (an encoding deviation by
    /// the id of the deviation, a catalog or BR entry by the id of its
    /// label), its defects, then the extras that added or changed it. The
    /// labels on the certificates say what they break, this what the
    /// generator did to them.
    ///
    /// A derived view of [`ChainGraph::edges`], in the order of
    /// [`ChainGraph::pool`].
    pub fn applied(&self) -> Vec<Vec<&'static str>> {
        self.graph
            .pool
            .iter()
            .filter_map(|&at| self.graph.edges.get(at))
            .map(|edge| {
                edge.violations
                    .iter()
                    .filter_map(|v| match v {
                        CertViolation::Encoding => edge.deviation,
                        _ => v.id(),
                    })
                    .chain(edge.defects.iter().map(|d| d.label().id))
                    .chain(edge.extras.iter().map(|e| e.label().id))
                    .collect()
            })
            .collect()
    }
}

/// What the certificates of a chain are made of.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EdgeProfile {
    /// What path validation looks at and no more: a commonName as the
    /// name, basicConstraints and keyUsage, the key identifiers and, on the
    /// leaf, a subjectAltName.
    #[default]
    Minimal,
    /// The Baseline Requirements profile of each certificate's role
    /// ([`generate_parts`] with a [`BrEdge`]): a Root CA certificate for a
    /// self-signed one, a Subscriber certificate for the leaf, a TLS
    /// Subordinate CA certificate for the others, with CA names of
    /// 7.1.2.10.2 and validity periods of 6.3.2, so that a chain without
    /// defects or extras conforms in every certificate.
    Br,
}

/// The profile that generates chains from a root to a leaf, of minimal
/// certificates or of those of the Baseline Requirements
/// ([`EdgeProfile`]).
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
    violations_max: u8,
    edges: EdgeProfile,
}

impl ChainProfile {
    /// A profile whose entities have keys of `kinds`: each entity draws one,
    /// shrinking to the first. One kind gives every entity that kind.
    ///
    /// # Errors
    ///
    /// [`ConfigError::NoKinds`] if `kinds` is empty,
    /// [`ConfigError::NotASigner`] if a kind does not sign.
    pub fn new(kinds: Vec<KeyKind>) -> Result<Self, ConfigError> {
        if kinds.is_empty() {
            return Err(ConfigError::NoKinds);
        }
        if let Some(kind) = kinds.iter().find(|kind| !kind.signs()) {
            return Err(ConfigError::NotASigner(kind.config_name()));
        }
        Ok(Self {
            kinds,
            depth_max: DEFAULT_DEPTH_MAX,
            defects_max: DEFAULT_DEFECTS_MAX,
            extras_max: DEFAULT_EXTRAS_MAX,
            violations_max: 0,
            edges: EdgeProfile::Minimal,
        })
    }

    /// A profile like [`ChainProfile::new`] whose certificates are those of
    /// the Baseline Requirements ([`EdgeProfile::Br`]).
    ///
    /// # Errors
    ///
    /// [`ConfigError::NoKinds`] if `kinds` is empty, [`ConfigError::Br`] if
    /// the Baseline Requirements do not permit one of them.
    pub fn br(kinds: Vec<KeyKind>) -> Result<Self, ConfigError> {
        kinds
            .iter()
            .try_for_each(|&kind| check_key_kind(kind))
            .map_err(ConfigError::Br)?;
        Ok(Self {
            edges: EdgeProfile::Br,
            ..Self::new(kinds)?
        })
    }

    /// What its certificates are made of.
    pub fn edge_profile(&self) -> EdgeProfile {
        self.edges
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

    /// The same profile with at most `violations_max` single-certificate
    /// violations ([`CertViolation`]: entries of the
    /// [`catalog`](super::catalog) and encoding deviations), each on a
    /// certificate below the anchors; 0, the default, draws none and leaves
    /// the cases as they were.
    ///
    /// A violation goes only where the generator knows what it does to path
    /// validation: one that breaks a rule of RFC 5280 section 6 (an
    /// intermediate without keyCertSign, a signature that does not verify)
    /// adds the [`EdgeDefect`] of that rule to the edge, so the expectation
    /// follows; one that changes the names, the validity, the
    /// pathLenConstraint or the authorityKeyIdentifier is read back from the
    /// certificate; any other (a rule of the profile that section 6 does
    /// not check, and every encoding deviation the signature covers) is
    /// labelled and changes no expectation. A certificate whose signature
    /// covers an encoding deviation in its TBSCertificate is labelled
    /// `pki.chain.tbs-encoding-deviation`.
    #[must_use]
    pub fn with_violations_max(self, violations_max: u8) -> Self {
        Self {
            violations_max,
            ..self
        }
    }

    /// The profile that `config` ([`ChainProfile::config`]) describes.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] if `config` is not one.
    pub fn from_config(config: &str) -> Result<Self, ConfigError> {
        let malformed = || ConfigError::Malformed(config.to_owned());
        let mut fields = config.split(';').peekable();
        if fields.next() != Some(CHAIN) {
            return Err(malformed());
        }
        let edges = match fields.next_if(|field| field.starts_with("profile=")) {
            None => EdgeProfile::Minimal,
            Some("profile=br") => EdgeProfile::Br,
            Some(_) => return Err(malformed()),
        };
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
        // Written only when not 0, so that 0 has one spelling.
        let violations_max: u8 = match fields.next() {
            None => 0,
            Some(field) => match field.strip_prefix("violations-max=").map(str::parse) {
                Some(Ok(max)) if max > 0 => max,
                _ => return Err(malformed()),
            },
        };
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
        let profile = match edges {
            EdgeProfile::Minimal => Self::new(kinds)?,
            EdgeProfile::Br => Self::br(kinds)?,
        };
        Ok(profile
            .with_depth_max(depth_max)
            .with_defects_max(defects_max)
            .with_extras_max(extras_max)
            .with_violations_max(violations_max))
    }

    /// Everything [`ChainProfile::generate`] depends on besides the case and
    /// the key pool: `chain;depth-max=N;defects-max=M;extras-max=E;kinds=a,b`,
    /// with `profile=br;` after `chain;` for [`EdgeProfile::Br`] and
    /// `;violations-max=V` at the end when V is not 0.
    pub fn config(&self) -> String {
        let kinds: Vec<String> = self.kinds.iter().map(|k| k.config_name()).collect();
        let profile = match self.edges {
            EdgeProfile::Minimal => "",
            EdgeProfile::Br => "profile=br;",
        };
        let violations = match self.violations_max {
            0 => String::new(),
            max => format!(";violations-max={max}"),
        };
        format!(
            "{CHAIN};{profile}depth-max={};defects-max={};extras-max={};kinds={}{violations}",
            self.depth_max,
            self.defects_max,
            self.extras_max,
            kinds.join(",")
        )
    }

    /// A chain drawn from `tc`: a depth and the key kind of each entity, the
    /// graph extras, the leaf's names, the edge defects, a validation
    /// context, the order of the pool, the certificate violations (if the
    /// profile has them), then every certificate with its defects and
    /// violations applied, signed last.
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
        // The Baseline Requirements profiles sign in the years whose
        // validity rules they know.
        let signing = match self.edges {
            EdgeProfile::Minimal => signing_times(2000..=2060).draw(tc)?,
            EdgeProfile::Br => signing_times(2016..=2035).draw(tc)?,
        };
        // A BR leaf has no iPAddress: an address it may hold (not reserved,
        // 7.1.2.7.12) is someone's, so IP peer names stay with minimal chains.
        let (form, days_max) = match self.edges {
            EdgeProfile::Minimal => {
                let with_ip = booleans().draw(tc)?;
                (LeafForm::draw(tc, with_ip)?, TIME_DAYS_MAX)
            }
            EdgeProfile::Br => (
                LeafForm::plain(false),
                edge_time_days(signing.unix_seconds()),
            ),
        };
        let validity = Validity {
            not_before: signing.add_seconds(-86_400).map_err(|_| tc.reject())?,
            not_after: signing.add_days(365).map_err(|_| tc.reject())?,
        };
        let validity = (
            validity.not_before.unix_seconds(),
            validity.not_after.unix_seconds(),
        );
        let (defects, forms) = draw_defects(
            tc,
            usize::from(self.defects_max),
            &topology.placements(form.kinds()),
        )?;
        let policies = match self.edges {
            EdgeProfile::Minimal => MINIMAL_POLICY_OIDS,
            EdgeProfile::Br => POLICY_OIDS.len(),
        };
        let mut context =
            draw_context(tc, signing.unix_seconds(), days_max, &form.names, policies)?;
        if defects.contains(&(topology.leaf, EdgeDefect::LeafPeerNameMismatch)) {
            context.peer_name = Some(mismatching(context.peer_name.as_ref()));
        }
        // The order of the certificates in the pool a target sees, the link
        // at each position.
        let order = draw_order(tc, topology.links.len())?;
        // No draw at all without violations, so such cases are unchanged.
        let violations = if self.violations_max == 0 {
            Vec::new()
        } else {
            let issuers = topology
                .links
                .iter()
                .map(|link| entity_ref(&topology.entities, link.issuer, tc).map(|e| e.key.0))
                .collect::<Result<Vec<_>, _>>()?;
            let site = Site {
                context: &context,
                leaf_has_ip: form.names.iter().any(|n| matches!(n, PeerName::Ip(_))),
            };
            draw_violations(
                tc,
                usize::from(self.violations_max),
                &topology.placements(form.kinds()),
                &issuers,
                &site,
                self.edges == EdgeProfile::Br,
            )?
        };
        let graph = build_graph(
            tc,
            pool,
            topology,
            &Build {
                defects: &defects,
                forms: &forms,
                violations: &violations,
                validity,
                form,
                time: context.time,
                order,
                profile: self.edges,
                signing,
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
        let mut case = sign_graph(tc, pool, graph, context, self.edges)?;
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
    pub(super) fn placements(&self, names: LeafKinds) -> Vec<Placement> {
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
                self_issued: self.is_self_issued(link),
                names,
            })
            .collect()
    }

    /// The fewest issuer steps from the leaf to each link, matching issuers
    /// by name as a path builder does, and not past a trust anchor; `None`
    /// for a link that no path from the leaf reaches. A step to a
    /// self-issued certificate (a rollover, not a self-signed root) costs
    /// nothing: RFC 5280 6.1.4 (h) and (l) do not count it, so the depth is
    /// the number of certificates path length and policy limits count.
    fn depths(&self) -> Vec<Option<usize>> {
        let mut depths = vec![None; self.links.len()];
        let mut queue = std::collections::VecDeque::new();
        if let Some(depth) = depths.get_mut(self.leaf) {
            *depth = Some(0);
            queue.push_back((self.leaf, 0));
        }
        while let Some((at, depth)) = queue.pop_front() {
            if self.is_anchor(at) || depths.get(at).copied().flatten() != Some(depth) {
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
                let step = usize::from(!self.is_self_issued(link));
                let better = depths
                    .get(next)
                    .is_some_and(|d| d.is_none_or(|d| depth + step < d));
                if named && better {
                    if let Some(slot) = depths.get_mut(next) {
                        *slot = Some(depth + step);
                    }
                    if step == 0 {
                        queue.push_front((next, depth));
                    } else {
                        queue.push_back((next, depth + 1));
                    }
                }
            }
        }
        depths
    }

    /// Whether `link` is a certificate of a name for itself that is not
    /// self-signed: the subject has the issuer's name and another key.
    fn is_self_issued(&self, link: &Link) -> bool {
        link.issuer != link.subject
            && matches!(
                (self.entities.get(link.issuer), self.entities.get(link.subject)),
                (Some(issuer), Some(subject)) if issuer.name == subject.name
            )
    }
}

/// What [`build_graph`] needs besides the topology.
pub(super) struct Build<'a> {
    /// The defects, as `(link, defect)`.
    pub(super) defects: &'a [(usize, EdgeDefect)],
    /// The form each defect takes where it has more than one, parallel to
    /// `defects`; a missing one is 0, the simplest.
    pub(super) forms: &'a [u64],
    /// The certificate violations, as `(link, violation)`.
    pub(super) violations: &'a [(usize, CertViolation)],
    /// `notBefore` and `notAfter` of every minimal certificate a defect does
    /// not change.
    pub(super) validity: (i64, i64),
    /// The names of the leaf.
    pub(super) form: LeafForm,
    /// The validation time, which validity defects are relative to.
    pub(super) time: i64,
    /// The link at each position of the pool.
    pub(super) order: Vec<usize>,
    /// What the certificates are made of.
    pub(super) profile: EdgeProfile,
    /// The signing time, which the validity of a BR certificate follows.
    pub(super) signing: Time,
}

/// The certificate of every link of `topology`, with its defects and the
/// violations applied before signing, not yet signed.
pub(super) fn build_graph(
    tc: &mut TestCase,
    pool: &KeyPool,
    mut topology: Topology,
    build: &Build<'_>,
) -> Result<ChainGraph, Stop> {
    let placements = topology.placements(build.form.kinds());
    let leaf_names = LeafNames {
        names: build
            .form
            .names
            .iter()
            .map(PeerName::general_name)
            .collect(),
        country: None,
        common_name: build.form.names.iter().find_map(|name| match name {
            PeerName::Dns(dns) => Some(String::from_utf8_lossy(dns).into_owned()),
            PeerName::Ip(_) | PeerName::Email(_) => None,
        }),
    };
    if build.profile == EdgeProfile::Br {
        // A one-to-one renaming, so who issues whom by name is unchanged.
        for entity in &mut topology.entities {
            entity.name = match entity.role {
                Role::Leaf => leaf_names.subject(),
                Role::Root | Role::Ca => entity_ca_name(&entity.name),
            };
        }
    }
    if build.form.cn_only {
        let dns = String::from_utf8_lossy(LEAF_DNS);
        for entity in topology
            .entities
            .iter_mut()
            .filter(|e| e.role == Role::Leaf)
        {
            entity.name = Name(vec![Rdn::single(Attribute::new(oid::COMMON_NAME, &dns))]);
        }
    }
    let leaf_subject = topology
        .entities
        .get(topology.leaf)
        .map(|entity| entity.name.clone())
        .ok_or_else(|| tc.reject())?;
    let mut edges = Vec::with_capacity(topology.links.len());
    for (at, link) in topology.links.iter().enumerate() {
        let subject = entity_ref(&topology.entities, link.subject, tc)?;
        let issuer = entity_ref(&topology.entities, link.issuer, tc)?;
        let mut br_parts: Option<BrParts> = None;
        let (mut parts, mut edge_build) = match build.profile {
            EdgeProfile::Minimal => {
                let mut parts = edge_parts(tc, pool, at, subject.key, issuer.key)?;
                parts.tbs.issuer = issuer.name.to_node();
                parts.tbs.subject = subject.name.to_node();
                let edge_build = EdgeBuild {
                    shape: Some(Shape::of(subject.role, &build.form)),
                    validity: build.validity,
                    path_len: None,
                    applied: Vec::new(),
                    wrong_issuer: wrong_issuer_name(),
                    br_leaf: false,
                    leaf: (build.form.clone(), leaf_subject.clone()),
                };
                (parts, edge_build)
            }
            EdgeProfile::Br => {
                let role = br_role(link.issuer, link.subject, subject.role);
                let validity = edge_validity(role, build.signing.unix_seconds());
                let input = BrInput::Edge(BrEdge {
                    signing: build.signing,
                    subject: subject.key,
                    issuer: issuer.key,
                    subject_name: subject.name.clone(),
                    issuer_name: issuer.name.clone(),
                    leaf: (role == BrRole::Leaf).then(|| leaf_names.clone()),
                    validity,
                    link: at,
                });
                let generated = generate_parts(tc, pool, role, &input)?;
                let parts = generated.parts.clone();
                br_parts = Some(generated);
                let edge_build = EdgeBuild {
                    shape: None,
                    validity,
                    path_len: None,
                    applied: Vec::new(),
                    wrong_issuer: entity_ca_name(&wrong_issuer_name()),
                    br_leaf: role == BrRole::Leaf,
                    leaf: (build.form.clone(), leaf_subject.clone()),
                };
                (parts, edge_build)
            }
        };
        // The issuer steps on the shortest path from the leaf.
        let depth = placements.get(at).and_then(|p| p.depth).unwrap_or(0);
        for (index, &(_, defect)) in build
            .defects
            .iter()
            .enumerate()
            .filter(|(_, (edge, _))| *edge == at)
        {
            let form = build.forms.get(index).copied().unwrap_or(0);
            edge_build.apply(defect, form, &mut parts, build.time, depth, tc)?;
        }
        // A CA without basicConstraints may be a version 1 certificate,
        // which has no extensions at all (RFC 5280 4.1.2.1): only where
        // nothing else of the certificate rests on an extension.
        let version_1 = build.profile == EdgeProfile::Minimal
            && !build.violations.iter().any(|(link, _)| *link == at)
            && build
                .defects
                .iter()
                .enumerate()
                .any(|(index, (edge, defect))| {
                    *edge == at
                        && *defect == EdgeDefect::NoBasicConstraints
                        && build.forms.get(index).copied().unwrap_or(0) % 2 == 1
                })
            && build
                .defects
                .iter()
                .filter(|(edge, _)| *edge == at)
                .all(|(_, defect)| {
                    matches!(
                        defect,
                        EdgeDefect::NoBasicConstraints
                            | EdgeDefect::Expired
                            | EdgeDefect::NotYetValid
                            | EdgeDefect::BadSignature
                            | EdgeDefect::WrongIssuerName
                    )
                });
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
        match &edge_build.shape {
            Some(shape) => parts.tbs.extensions = shape.extensions(&parts, aki, tc)?,
            // A BR certificate has its issuer's key identifier already (a
            // root's at times), which only another mode replaces.
            None => match (link.aki, aki) {
                (AkiMode::Match, _) => {}
                (_, None) => remove(&mut parts, oid::AUTHORITY_KEY_IDENTIFIER),
                (_, Some(id)) => set(
                    &mut parts,
                    &AuthorityKeyIdentifier::from_key_id(id).to_extension(),
                )
                .map_err(|_| tc.reject())?,
            },
        }
        let mut aki = link.aki;
        if version_1 {
            parts.tbs.version = Version::V1;
            parts.tbs.extensions.clear();
            aki = AkiMode::Absent;
        }
        let (violations, claims) = match placements.get(at) {
            Some(placement) => apply_violations(
                build.violations,
                (at, placement),
                &mut parts,
                &mut edge_build,
                &mut aki,
                br_parts.as_mut(),
                (tc, pool),
            )?,
            None => (Vec::new(), Vec::new()),
        };
        let policies = policy_ids(&parts.tbs.extensions);
        edges.push(Edge {
            issuer: link.issuer,
            subject: link.subject,
            parts,
            aki,
            validity: edge_build.validity,
            path_len: edge_build.path_len,
            policies,
            defects: edge_build.applied,
            extras: link.extras.clone(),
            violations,
            claims,
            deviation: None,
            labels: Vec::new(),
        });
    }
    Ok(ChainGraph {
        counts: SelfIssuedCounted::default(),
        empty_dn_excludes_nothing: false,
        entities: topology.entities,
        edges,
        leaf: topology.leaf,
        anchors: topology.anchors,
        extras: topology.extras,
        leaf_names: build.form.names.clone(),
        leaf_uri: build.form.uri.clone(),
        pool: build.order.clone(),
    })
}

/// Applies the violations of `link` (placed `at`) in `violations` that go
/// before signing to `parts` and returns those applied, the ones to apply
/// after signing included: a violation that changes a field a defect, the
/// authorityKeyIdentifier mode or an earlier violation changed is left out.
/// The defects they imply join `edge.applied`, and what the model reads
/// from the certificate (validity, pathLenConstraint, whether there is an
/// authorityKeyIdentifier) is read back.
fn apply_violations(
    violations: &[(usize, CertViolation)],
    (link, at): (usize, &Placement),
    parts: &mut CertParts,
    edge: &mut EdgeBuild,
    aki: &mut AkiMode,
    mut br: Option<&mut BrParts>,
    (tc, pool): (&mut TestCase, &KeyPool),
) -> Result<(Vec<CertViolation>, Vec<Label>), Stop> {
    let mut touched: Vec<Field> = edge
        .applied
        .iter()
        .flat_map(|&d| defect_fields(d).iter().copied())
        .collect();
    if *aki != AkiMode::Match {
        touched.push(Field::AuthorityKeyId);
    }
    let before = touched.len();
    let mut applied = Vec::new();
    let mut claims = Vec::new();
    for &(_, violation) in violations.iter().filter(|(l, _)| *l == link) {
        if let CertViolation::Br(index) = violation {
            let Some(br) = br.as_deref_mut() else {
                continue;
            };
            let validity = validity_seconds(&parts.tbs.validity).ok_or_else(|| tc.reject())?;
            if let Some(labels) = apply_br(index, br, parts, validity, &touched, tc, pool)? {
                claims.extend(labels);
                applied.push(violation);
                if validity_seconds(&parts.tbs.validity) != Some(validity) {
                    touched.push(Field::Validity);
                }
                if path_len_constraint(&parts.tbs.extensions) != edge.path_len {
                    touched.push(Field::BasicConstraints);
                }
            }
            continue;
        }
        let Some(effect) = apply_to_parts(violation, at, parts, &mut touched, tc)? else {
            continue;
        };
        if let Effect::Implies(defect) = effect
            && !edge.applied.contains(&defect)
        {
            edge.applied.push(defect);
        }
        applied.push(violation);
    }
    let changed = touched.get(before..).unwrap_or_default();
    if changed.contains(&Field::Validity) {
        edge.validity = validity_seconds(&parts.tbs.validity).ok_or_else(|| tc.reject())?;
    }
    if changed.contains(&Field::BasicConstraints) {
        edge.path_len = path_len_constraint(&parts.tbs.extensions);
    }
    if changed.contains(&Field::AuthorityKeyId)
        && find_extension(&parts.tbs.extensions, oid::AUTHORITY_KEY_IDENTIFIER).is_none()
    {
        *aki = AkiMode::Absent;
    }
    Ok((applied, claims))
}

/// Signs every certificate of `graph` and makes the case of it, with
/// what a validator should answer in `context`. The profile is left empty
/// for the caller.
pub(super) fn sign_graph(
    tc: &mut TestCase,
    pool: &KeyPool,
    mut graph: ChainGraph,
    context: ChainContext,
    profile: EdgeProfile,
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
        let signer = edge
            .parts
            .issuer_signer(pool, issuer_kind)
            .map_err(|_| tc.reject())?;
        let after = edge.violations.iter().copied().find(|v| v.after_parts());
        let (certificate, trailing, extra, signed_with) = match after {
            None => {
                let (certificate, _) = sign_parts_node(tc, pool, issuer_kind, &edge.parts)?;
                (certificate, Vec::new(), Vec::new(), signer.signed_with())
            }
            Some(violation) => {
                let (built, bad) = sign_with(violation, tc, pool, issuer_kind, &edge.parts)?;
                if violation == CertViolation::Encoding {
                    edge.deviation = built.violation;
                }
                if bad && !edge.defects.contains(&EdgeDefect::BadSignature) {
                    edge.defects.push(EdgeDefect::BadSignature);
                }
                let mut extra = built.labels;
                if !bad && tbs_has_deviation(&built.certificate) {
                    extra.push(TBS_ENCODING_DEVIATION);
                }
                (built.certificate, built.trailing, extra, built.signed_with)
            }
        };
        let mut der = encode(&certificate, &EncodeLimits::default()).map_err(|_| tc.reject())?;
        der.extend_from_slice(&trailing);
        edge.labels = collect_labels(&certificate)
            .into_iter()
            .map(|(_, label)| label)
            .chain(extra)
            .collect();
        if profile == EdgeProfile::Br {
            let role = graph.entities.get(edge.subject).map(|e| e.role);
            let role = br_role(edge.issuer, edge.subject, role.ok_or_else(|| tc.reject())?);
            edge.labels.extend(check_br(role, &certificate));
        }
        edge.labels.extend(
            edge.defects
                .iter()
                .filter(|defect| !defect.on_case())
                .map(|defect| defect.label()),
        );
        edge.labels
            .extend(edge.extras.iter().map(|extra| extra.label()));
        edge.labels.extend(edge.claims.iter().copied());
        // An entry whose rule this certificate does not break after all (the
        // rule depends on the rest of the certificate) was not applied.
        let labels = &edge.labels;
        edge.violations.retain(|v| match v {
            CertViolation::Br(index) => br_catalog()
                .get(*index)
                .is_some_and(|e| labels.iter().any(|l| l.id == e.label.id)),
            _ => true,
        });
        edge.labels.extend(match edge.aki {
            // The tree already has `pki.aki.missing`.
            AkiMode::Match | AkiMode::Absent => None,
            AkiMode::Wrong(_) => Some(AKI_MISMATCH),
        });
        if matches!(edge.aki, AkiMode::Wrong(_)) {
            edge.labels.push(AKI_NAMES_DECOY);
        }
        edge.labels.extend(ambiguous.then_some(AMBIGUOUS_ISSUER));
        signed.push((der, signed_with));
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
    let issuer_algorithm = issuer_algorithms(issuer_key).draw(tc)?;
    let tbs = Tbs::new(
        issuer_algorithm.map_or_else(|| issuer_key.signature_algorithm(), signature_algorithm),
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
        issuer_algorithm,
    })
}

fn entity_ref<'a>(
    entities: &'a [Entity],
    id: EntityId,
    tc: &mut TestCase,
) -> Result<&'a Entity, Stop> {
    entities.get(id).ok_or_else(|| tc.reject())
}

/// The Baseline Requirements profile of the certificate `issuer` signs for
/// `subject`, an entity of `role`: a root's for a self-signed one.
fn br_role(issuer: EntityId, subject: EntityId, role: Role) -> BrRole {
    if issuer == subject {
        BrRole::Root
    } else if role == Role::Leaf {
        BrRole::Leaf
    } else {
        BrRole::Intermediate
    }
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
    policies: Option<CertificatePolicies>,
    mappings: Option<PolicyMappings>,
    policy_constraints: Option<PolicyConstraints>,
    inhibit_any: Option<InhibitAnyPolicy>,
}

impl Shape {
    /// What a certificate of `role` has: a CA has basicConstraints cA and
    /// keyCertSign, the leaf has the subjectAltName `names` so that a peer
    /// name can match.
    fn of(role: Role, form: &LeafForm) -> Self {
        let ca = matches!(role, Role::Root | Role::Ca);
        let names: Vec<GeneralName> = form
            .names
            .iter()
            .map(PeerName::general_name)
            .chain(form.uri.iter().map(|uri| GeneralName::Uri(uri.clone())))
            .collect();
        Self {
            basic: ca.then(|| BasicConstraints::ca(None)),
            usage: Some(if ca {
                KeyUsage::from_bits(KeyUsage::KEY_CERT_SIGN.bits() | KeyUsage::CRL_SIGN.bits())
            } else {
                KeyUsage::DIGITAL_SIGNATURE
            }),
            eku: None,
            san: (role == Role::Leaf && !names.is_empty()).then_some(SubjectAltName { names }),
            constraints: None,
            policies: None,
            mappings: None,
            policy_constraints: None,
            inhibit_any: None,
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
        list.extend(
            self.policies
                .as_ref()
                .map(CertificatePolicies::to_extension),
        );
        list.extend(self.mappings.as_ref().map(PolicyMappings::to_extension));
        list.extend(
            self.policy_constraints
                .as_ref()
                .map(PolicyConstraints::to_extension),
        );
        list.extend(self.inhibit_any.map(InhibitAnyPolicy::to_extension));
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

/// The change of one extension that a defect makes.
#[derive(Clone, Debug)]
enum Change {
    /// basicConstraints, or none.
    Basic(Option<BasicConstraints>),
    /// keyUsage, or none.
    Usage(Option<KeyUsage>),
    /// extKeyUsage.
    Eku(ExtKeyUsage),
    /// nameConstraints.
    Constraints(NameConstraints),
    /// certificatePolicies.
    Policies(CertificatePolicies),
    /// policyMappings.
    Mappings(PolicyMappings),
    /// policyConstraints.
    PolicyLimits(PolicyConstraints),
    /// inhibitAnyPolicy.
    InhibitAny(InhibitAnyPolicy),
}

/// The private policy a context may ask for (1.3.6.1.4.1.32473.2, under
/// the documentation arc of RFC 5612).
const PRIVATE_POLICY: &[u64] = &[1, 3, 6, 1, 4, 1, 32473, 2];

fn asserting(policy: &[u64]) -> CertificatePolicies {
    CertificatePolicies {
        policies: vec![PolicyInformation::new(policy)],
    }
}

/// A certificate being made: its shape and validity, the pathLenConstraint
/// it has, and the defects that took effect.
struct EdgeBuild {
    /// The extensions of a minimal certificate, which are made last; `None`
    /// for a BR certificate, whose extensions are changed in its parts.
    shape: Option<Shape>,
    validity: (i64, i64),
    path_len: Option<u64>,
    applied: Vec<EdgeDefect>,
    /// The issuer name of a wrong-issuer-name defect.
    wrong_issuer: Name,
    /// Whether it is a BR Subscriber certificate, whose validity a defect
    /// keeps within 6.3.2.
    br_leaf: bool,
    /// The names of the leaf and its subject, which the nameConstraints of
    /// a defect are written against.
    leaf: (LeafForm, Name),
}

impl EdgeBuild {
    /// Applies `defect` to the certificate, unless one of its family has
    /// been applied (a certificate has one basicConstraints, one validity).
    /// `depth` is the number of issuer steps from the leaf to the subject on
    /// the shortest path (0 for the leaf), so `depth` certificates follow it.
    /// A validity defect keeps the length of the validity, up to a year and,
    /// for a BR leaf, up to what 6.3.2 allows at its new notBefore.
    fn apply(
        &mut self,
        defect: EdgeDefect,
        form: u64,
        parts: &mut CertParts,
        time: i64,
        depth: usize,
        tc: &mut TestCase,
    ) -> Result<(), Stop> {
        // The CAs between the subject and the leaf.
        let cas_below = depth.saturating_sub(1);
        if self.applied.iter().any(|d| d.family() == defect.family()) {
            return Ok(());
        }
        let period = (365 * 86_400).min(self.validity.1 - self.validity.0);
        // A moved notBefore may fall in a shorter band of 6.3.2 than the
        // signing time's (check_br reads the band at notBefore less two days):
        // a BR leaf's period then stays two days under that band's limit.
        let br_leaf = self.br_leaf;
        let limit = move |not_before: i64, period: i64| {
            if br_leaf {
                period.min((max_leaf_validity_days(not_before - 2 * 86_400) - 2) * 86_400)
            } else {
                period
            }
        };
        let change = match defect {
            EdgeDefect::Expired => {
                let not_after = time - 86_400;
                // A shorter period starts later, perhaps in a shorter band
                // again; there are four bands.
                let mut period = period;
                while limit(not_after - period, period) < period {
                    period = limit(not_after - period, period);
                }
                self.validity = (not_after - period, not_after);
                None
            }
            EdgeDefect::NotYetValid => {
                let not_before = time + 86_400;
                self.validity = (not_before, not_before + limit(not_before, period));
                None
            }
            EdgeDefect::NotCa => Some(Change::Basic(Some(BasicConstraints::end_entity()))),
            EdgeDefect::NoBasicConstraints => Some(Change::Basic(None)),
            EdgeDefect::NoKeyCertSign => Some(Change::Usage(Some(KeyUsage::from_bits(
                KeyUsage::DIGITAL_SIGNATURE.bits() | KeyUsage::CRL_SIGN.bits(),
            )))),
            EdgeDefect::CaNoKeyUsage => Some(Change::Usage(None)),
            EdgeDefect::PathLenExceeded => {
                let limit = cas_below.checked_sub(1).ok_or_else(|| tc.reject())?;
                let limit = u64::try_from(limit).map_err(|_| tc.reject())?;
                Some(Change::Basic(Some(BasicConstraints::ca(Some(limit)))))
            }
            EdgeDefect::PathLenTight => {
                let limit = u64::try_from(cas_below).map_err(|_| tc.reject())?;
                Some(Change::Basic(Some(BasicConstraints::ca(Some(limit)))))
            }
            EdgeDefect::BadSignature => {
                parts.issuer_index = BAD_SIGNATURE_KEY;
                None
            }
            EdgeDefect::WrongIssuerName => {
                parts.tbs.issuer = self.wrong_issuer.to_node();
                None
            }
            EdgeDefect::EkuMissingServerAuth => {
                Some(Change::Eku(ExtKeyUsage::new(&[oid::KP_CLIENT_AUTH])))
            }
            d @ (EdgeDefect::NameConstraintsExclude
            | EdgeDefect::NameConstraintsPermitted
            | EdgeDefect::NameConstraintsExcludeIp
            | EdgeDefect::NameConstraintsPermittedIp
            | EdgeDefect::NameConstraintsExcludeEmail
            | EdgeDefect::NameConstraintsPermittedEmail
            | EdgeDefect::NameConstraintsExcludeUri
            | EdgeDefect::NameConstraintsPermittedUri
            | EdgeDefect::NameConstraintsExcludeDn
            | EdgeDefect::NameConstraintsPermittedDn
            | EdgeDefect::NameConstraintsCommonName
            | EdgeDefect::NameConstraintsPermitsLeaf) => {
                constraints::for_defect(d, form, &self.leaf.0, &self.leaf.1)
                    .map(Change::Constraints)
            }
            EdgeDefect::LeafPeerNameMismatch => None,
            EdgeDefect::AssertsPolicy => Some(Change::Policies(asserting(PRIVATE_POLICY))),
            EdgeDefect::AssertsAnyPolicy => Some(Change::Policies(asserting(oid::ANY_POLICY))),
            EdgeDefect::AssertsDomainPolicy | EdgeDefect::MapsPolicy => {
                Some(Change::Policies(asserting(DOMAIN_VALIDATED)))
            }
            EdgeDefect::RequiresExplicitPolicy | EdgeDefect::RequiresExplicitPolicyLate => {
                let after = u64::try_from(depth).map_err(|_| tc.reject())?;
                let late = defect == EdgeDefect::RequiresExplicitPolicyLate;
                Some(Change::PolicyLimits(PolicyConstraints {
                    require_explicit_policy: Some(after + u64::from(late)),
                    inhibit_policy_mapping: None,
                }))
            }
            EdgeDefect::InhibitsPolicyMapping => Some(Change::PolicyLimits(PolicyConstraints {
                require_explicit_policy: None,
                inhibit_policy_mapping: Some(0),
            })),
            EdgeDefect::InhibitsAnyPolicy => Some(Change::InhibitAny(InhibitAnyPolicy(0))),
        };
        if let Some(change) = change {
            self.change(change, parts).map_err(|_| tc.reject())?;
        }
        if defect == EdgeDefect::MapsPolicy {
            let mapping = PolicyMappings {
                mappings: vec![PolicyMapping {
                    issuer_domain_policy: DOMAIN_VALIDATED.to_vec(),
                    subject_domain_policy: PRIVATE_POLICY.to_vec(),
                }],
            };
            self.change(Change::Mappings(mapping), parts)
                .map_err(|_| tc.reject())?;
        }
        self.applied.push(defect);
        Ok(())
    }

    fn change(&mut self, change: Change, parts: &mut CertParts) -> Result<(), ViolationError> {
        if let Change::Basic(basic) = &change {
            self.path_len = basic.and_then(|b| b.path_len);
        }
        if let Some(shape) = self.shape.as_mut() {
            match change {
                Change::Basic(basic) => shape.basic = basic,
                Change::Usage(usage) => shape.usage = usage,
                Change::Eku(eku) => shape.eku = Some(eku),
                Change::Constraints(constraints) => shape.constraints = Some(constraints),
                Change::Policies(policies) => shape.policies = Some(policies),
                Change::Mappings(mappings) => shape.mappings = Some(mappings),
                Change::PolicyLimits(limits) => shape.policy_constraints = Some(limits),
                Change::InhibitAny(inhibit) => shape.inhibit_any = Some(inhibit),
            }
            return Ok(());
        }
        match change {
            Change::Basic(Some(basic)) => set(parts, &basic.to_extension())?,
            Change::Basic(None) => remove(parts, oid::BASIC_CONSTRAINTS),
            Change::Usage(Some(usage)) => set(parts, &usage.to_extension())?,
            Change::Usage(None) => remove(parts, oid::KEY_USAGE),
            Change::Eku(eku) => set(parts, &eku.to_extension())?,
            Change::Constraints(constraints) => set(parts, &constraints.to_extension())?,
            Change::Policies(policies) => set(parts, &policies.to_extension())?,
            Change::Mappings(mappings) => set(parts, &mappings.to_extension())?,
            Change::PolicyLimits(limits) => set(parts, &limits.to_extension())?,
            Change::InhibitAny(inhibit) => set(parts, &inhibit.to_extension())?,
        }
        Ok(())
    }
}

/// The (link, defect) pairs a draw gives, and the form of each.
type DrawnDefects = (Vec<(usize, EdgeDefect)>, Vec<u64>);

/// At most `max` defects, each a kind and an index among the links it
/// applies to ([`EdgeDefect::applies`] at their `placements`), as
/// `(link, defect)`, and the form each takes where it has more than one
/// (the simplest is 0; it comes from the same draw as the index). A draw that applies to no link is dropped, so every
/// defect shrinks to nothing, and then to [`EdgeDefect::Expired`] on the
/// first link it applies to.
fn draw_defects(
    tc: &mut TestCase,
    max: usize,
    placements: &[Placement],
) -> Result<DrawnDefects, Stop> {
    let last = u64::try_from(EdgeDefect::ALL.len() - 1).map_err(|_| Stop::Invalid)?;
    let drawn = vec(0..=max, |tc: &mut TestCase| {
        let kind = usize::try_from(integers(0..=last).draw(tc)?).map_err(|_| Stop::Invalid)?;
        let at = usize::try_from(integers(0..=INDEX_MAX).draw(tc)?).map_err(|_| Stop::Invalid)?;
        Ok((kind, at))
    })
    .draw(tc)?;
    let mut defects = Vec::new();
    let mut forms = Vec::new();
    for (kind, at) in drawn {
        let defect = *EdgeDefect::ALL.get(kind).ok_or(Stop::Invalid)?;
        let mut links: Vec<usize> = (0..placements.len())
            .filter(|&link| placements.get(link).is_some_and(|p| defect.applies(p)))
            .collect();
        // The simplest draw stays on a certificate the path validation
        // checks: anchors come last.
        links.sort_by_key(|&link| placements.get(link).is_some_and(|p| p.anchor));
        let n = links.len().max(1);
        if let Some(&link) = links.get(at % n) {
            defects.push((link, defect));
            // Taken from the same draw so a defect shrinks as one element.
            forms.push(u64::try_from(at / n).map_err(|_| Stop::Invalid)? % (FORM_MAX + 1));
        }
    }
    Ok((defects, forms))
}

/// The largest form of a defect: the forms of a nameConstraints defect
/// pick among at most four subtrees.
const FORM_MAX: u64 = 3;

#[cfg(all(test, feature = "ed25519"))]
mod tests {
    use super::*;
    use crate::asn1::Body;
    use crate::engine::{Budget, Failure, RunConfig, Tail, run};
    use crate::pki::Purpose;
    use crate::pki::tbs_view::{der, find_extension, value_root};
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
    fn a_chain_of_keys_that_do_not_sign_is_refused() {
        for kinds in [vec![KeyKind::X25519], vec![KeyKind::Ed25519, KeyKind::X448]] {
            let name = kinds[kinds.len() - 1].config_name();
            assert_eq!(
                ChainProfile::new(kinds).err(),
                Some(ConfigError::NotASigner(name))
            );
        }
        assert!(
            ChainProfile::from_config("chain;depth-max=1;defects-max=0;extras-max=0;kinds=x25519")
                .is_err()
        );
    }

    #[cfg(feature = "rsa")]
    #[test]
    fn rsa_issuers_sign_chain_certificates_with_every_conforming_rsa_algorithm() {
        use crate::pki::{Hash, SigScheme};
        let pool = KeyPool::new(1);
        let profile = straight(vec![KeyKind::Rsa(2048)])
            .with_defects_max(0)
            .with_depth_max(1);
        let mut seen = std::collections::BTreeSet::new();
        for seed in 0..60 {
            let case = random(&profile, &pool, seed);
            assert!(case.labels.iter().all(Vec::is_empty), "seed {seed}");
            for with in &case.requirements {
                seen.insert(format!("{:?}", with.scheme));
            }
        }
        for scheme in [
            SigScheme::RsaPkcs1(Hash::Sha256),
            SigScheme::RsaPkcs1(Hash::Sha384),
            SigScheme::RsaPss(Hash::Sha512),
        ] {
            assert!(seen.contains(&format!("{scheme:?}")), "{seen:?}");
        }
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
        let mut seen = [false; 7];
        for seed in 0..240 {
            let case = random(&profile, &pool, seed);
            if let Some(name) = &case.context.peer_name {
                assert!(case.graph.leaf_names.contains(name), "seed {seed}");
            }
            seen[0] |= matches!(case.context.peer_name, Some(PeerName::Dns(_)));
            seen[1] |= matches!(&case.context.peer_name, Some(PeerName::Ip(a)) if a.len() == 4);
            seen[2] |= case.context.purpose.is_some();
            seen[3] |= case.context.max_depth.is_some();
            seen[4] |= case.context.policy.is_some();
            seen[5] |= matches!(&case.context.peer_name, Some(PeerName::Ip(a)) if a.len() == 16);
            seen[6] |= matches!(case.context.peer_name, Some(PeerName::Email(_)));
        }
        assert_eq!(seen, [true; 7]);
    }

    /// The names of the leaf's subjectAltName, as GeneralName tags.
    fn san_tags(case: &PathCase) -> Vec<u32> {
        let leaf = &case.graph.edges[case.graph.leaf].parts.tbs.extensions;
        let Some((san, _)) = find_extension(leaf, oid::SUBJECT_ALT_NAME) else {
            return Vec::new();
        };
        let Some(root) = value_root(san) else {
            return Vec::new();
        };
        match &root.body {
            Body::Constructed(names) => names.iter().map(|n| n.tag.number).collect(),
            _ => Vec::new(),
        }
    }

    fn leaf_subject_cn(case: &PathCase) -> Vec<u8> {
        let subject = &case.graph.edges[case.graph.leaf].parts.tbs.subject;
        let der = der(subject).expect("encodes");
        let tail = &der[der.len() - LEAF_DNS.len()..];
        tail.to_vec()
    }

    /// Each form of leaf name is drawn within a fixed number of seeds, and
    /// the simplest draw keeps the DNS name alone in the subjectAltName.
    #[test]
    fn the_leaf_takes_an_ipv6_address_a_mailbox_a_uri_or_its_dns_name_only_in_the_common_name() {
        let pool = KeyPool::new(6);
        let profile = straight(vec![KeyKind::Ed25519]).with_defects_max(0);
        assert_eq!(san_tags(&simplest(&profile, &pool)), [2]);
        // GeneralName tags: 1 rfc822Name, 2 dNSName, 6 URI, 7 iPAddress.
        let mut seen = [0usize; 5];
        for seed in 0..200 {
            let case = random(&profile, &pool, seed);
            let tags = san_tags(&case);
            let ips = case
                .graph
                .leaf_names
                .iter()
                .filter(|n| matches!(n, PeerName::Ip(a) if a.len() == 16))
                .count();
            seen[0] += usize::from(ips == 1);
            seen[1] += usize::from(tags.contains(&1));
            seen[2] += usize::from(tags.contains(&6));
            let cn_only = !tags.contains(&2);
            seen[3] += usize::from(cn_only);
            seen[4] += usize::from(!cn_only);
            if cn_only {
                assert_eq!(leaf_subject_cn(&case), LEAF_DNS, "seed {seed}");
                assert!(
                    !case
                        .graph
                        .leaf_names
                        .iter()
                        .any(|n| matches!(n, PeerName::Dns(_)))
                );
            } else {
                assert_ne!(leaf_subject_cn(&case), LEAF_DNS, "seed {seed}");
            }
            assert_eq!(
                tags.len(),
                case.graph.leaf_names.len() + usize::from(case.graph.leaf_uri.is_some()),
                "seed {seed}"
            );
        }
        assert!(seen.iter().all(|&n| n >= 4), "{seen:?}");
    }

    /// A mismatching peer name is of the kind of the one it replaces, and
    /// is not among the leaf's names.
    #[test]
    fn a_mismatching_peer_name_is_of_the_same_kind_and_not_the_leaf_s() {
        let form =
            LeafForm::draw(&mut TestCase::random(0, Budget::default()), true).expect("draws");
        for like in [
            PeerName::Dns(LEAF_DNS.to_vec()),
            PeerName::Ip(vec![192, 0, 2, 1]),
            PeerName::Ip(vec![0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            PeerName::Email(b"user@leaf.example.com".to_vec()),
        ] {
            let other = mismatching(Some(&like));
            assert_ne!(other, like);
            assert_eq!(
                std::mem::discriminant(&other),
                std::mem::discriminant(&like)
            );
            if let (PeerName::Ip(a), PeerName::Ip(b)) = (&like, &other) {
                assert_eq!(a.len(), b.len());
            }
            assert!(!form.names.contains(&other));
        }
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
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn the_validation_time_is_inside_every_validity_and_the_san_loads_in_python() {
        let pool = KeyPool::new(8);
        let profile = profile(kinds()).with_defects_max(0);
        for seed in 0..40 {
            let case = random(&profile, &pool, seed);
            let leaf = &case.certs[case.leaf as usize];
            let count = case.graph.leaf_names.len() + usize::from(case.graph.leaf_uri.is_some());
            // A leaf whose only name is its commonName has no extension.
            if count > 0
                && let Some(result) = python_runs(SAN, &[], &[leaf.as_slice()])
            {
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
        // The policy processing of the backbone (the links up to the leaf,
        // before any extra); its own rules are tested in `chain_policy`.
        if let Some(input) = &context.policy {
            let backbone: Vec<usize> = (0..=case.graph.leaf).rev().collect();
            ids.extend(case.graph.policy_blocks(&backbone, input).map(|l| l.id));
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

    /// Whether a defect-free BR path meets an explicit policy with the
    /// user-initial-policy-set `initial`: it is any-policy (empty or with
    /// anyPolicy), or it holds the domain-validated policy every
    /// certificate asserts.
    #[cfg(all(feature = "ec", feature = "rsa"))]
    fn br_policy_met(initial: &[Vec<u8>]) -> bool {
        let (any, dv) = (POLICY_OIDS[0], POLICY_OIDS[2]);
        initial.is_empty() || initial.iter().any(|p| p == any || p == dv)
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
            stimulus if stimulus.is_stimulus() => false,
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
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn each_defect_produces_its_label_and_the_expected_answer() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.3
        //= type=implication
        //# The certificate
        //# MUST satisfy each of the following:
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.2
        //= type=test
        //# (b)  permitted_subtrees:  a set of root names for each name type
        //# (e.g., X.500 distinguished names, email addresses, or IP
        //# addresses) defining a set of subtrees within which all
        //# subject names in subsequent certificates in the certification
        //# path MUST fall.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.4
        //= type=test
        //# Certificate users MUST be prepared to process the issuer
        //# distinguished name and subject distinguished name (Section 4.1.2.6)
        //# fields to perform name chaining for certification path validation
        //# (Section 6).
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.3
        //= type=test
        //# If the keyUsage extension is present, then the subject public key
        //# MUST NOT be used to verify signatures on certificates or CRLs unless
        //# the corresponding keyCertSign or cRLSign bit is set.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.9
        //= type=test
        //# If the basic constraints extension is not present in a
        //# version 3 certificate, or the extension is present but the cA boolean
        //# is not asserted, then the certified public key MUST NOT be used to
        //# verify certificate signatures.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10
        //= type=test
        //# Applications conforming to this profile MUST be able to process name
        //# constraints that are imposed on the directoryName name form and
        //# SHOULD be able to process name constraints that are imposed on the
        //# rfc822Name, uniformResourceIdentifier, dNSName, and iPAddress name
        //# forms.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10
        //= type=test
        //# If a name constraints extension that is marked as critical
        //# imposes constraints on a particular name form, and an instance of
        //# that name form appears in the subject field or subjectAltName
        //# extension of a subsequent certificate, then the application MUST
        //# either process the constraint or reject the certificate.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10
        //= type=test
        //# Restrictions of the form directoryName MUST be applied to the subject
        //# field in the certificate (when the certificate includes a non-empty
        //# subject field) and to any names of type directoryName in the
        //# subjectAltName extension.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.11
        //= type=test
        //# Conforming applications MUST be able to process the
        //# requireExplicitPolicy field and SHOULD be able to process the
        //# inhibitPolicyMapping field.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.3
        //= type=test
        //# Otherwise, verify that the subject name is within one of
        //# the permitted_subtrees for X.500 distinguished names, and verify
        //# that each of the alternative names in the subjectAltName
        //# extension (critical or non-critical) is within one of the
        //# permitted_subtrees for that name type.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.4
        //= type=test
        //# If requireExplicitPolicy is present and is less than
        //# explicit_policy, set explicit_policy to the value of
        //# requireExplicitPolicy.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.4
        //= type=test
        //# If inhibitPolicyMapping is present and is less than
        //# policy_mapping, set policy_mapping to the value of
        //# inhibitPolicyMapping.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.4
        //= type=test
        //# If the inhibitAnyPolicy extension is included in the
        //# certificate and is less than inhibit_anyPolicy, set
        //# inhibit_anyPolicy to the value of inhibitAnyPolicy.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.4
        //= type=test
        //# (If certificate i is a version 1 or version 2
        //# certificate, then the application MUST either verify that
        //# certificate i is a CA certificate through out-of-band means
        //# or reject the certificate.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.2
        //= type=implication
        //# working_public_key_algorithm: the digital signature algorithm used
        //# to verify the signature of a certificate. The
        //# working_public_key_algorithm is initialized from the trusted public
        //# key algorithm provided in the trust anchor information.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.2
        //= type=implication
        //# working_public_key: the public key used to verify the signature of a
        //# certificate. The working_public_key is initialized from the trusted
        //# public key provided in the trust anchor information.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.2
        //= type=implication
        //# working_public_key_parameters: parameters associated with the
        //# current public key that may be required to verify a signature
        //# (depending upon the algorithm). The working_public_key_parameters
        //# variable is initialized from the trusted public key parameters
        //# provided in the trust anchor information.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.2
        //= type=implication
        //# working_issuer_name: the issuer distinguished name expected in the
        //# next certificate in the chain. The working_issuer_name is
        //# initialized to the trusted issuer name provided in the trust anchor
        //# information.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.2
        //= type=implication
        //# max_path_length: this integer is initialized to n, is decremented
        //# for each non-self-issued certificate in the path, and may be reduced
        //# to the value in the path length constraint field within the basic
        //# constraints extension of a CA certificate.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.4
        //= type=implication
        //# Assign the certificate subject name to working_issuer_name.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.4
        //= type=implication
        //# Assign the certificate subjectPublicKey to working_public_key.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.4
        //= type=implication
        //# If the subjectPublicKeyInfo field of the certificate contains an
        //# algorithm field with non-null parameters, assign the parameters to
        //# the working_public_key_parameters variable. If the
        //# subjectPublicKeyInfo field of the certificate contains an algorithm
        //# field with null parameters or parameters are omitted, compare the
        //# certificate subjectPublicKey algorithm to the
        //# working_public_key_algorithm. If the certificate subjectPublicKey
        //# algorithm and the working_public_key_algorithm are different, set
        //# the working_public_key_parameters to null.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.4
        //= type=implication
        //# Assign the certificate subjectPublicKey algorithm to the
        //# working_public_key_algorithm variable.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.5
        //= type=implication
        //# Assign the certificate subjectPublicKey to working_public_key.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.5
        //= type=implication
        //# If the subjectPublicKeyInfo field of the certificate contains an
        //# algorithm field with non-null parameters, assign the parameters to
        //# the working_public_key_parameters variable. If the
        //# subjectPublicKeyInfo field of the certificate contains an algorithm
        //# field with null parameters or parameters are omitted, compare the
        //# certificate subjectPublicKey algorithm to the
        //# working_public_key_algorithm. If the certificate subjectPublicKey
        //# algorithm and the working_public_key_algorithm are different, set
        //# the working_public_key_parameters to null.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.5
        //= type=implication
        //# Assign the certificate subjectPublicKey algorithm to the
        //# working_public_key_algorithm variable.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1
        //= type=implication
        //# A
        //# conforming implementation MUST include an X.509 path processing
        //# procedure that is functionally equivalent to the external behavior of
        //# this algorithm.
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
        each_defect_has_its_label_and_answer(
            &straight(kinds()).with_defects_max(1),
            &pool,
            2_500,
            &[],
        );
    }

    /// Every defect comes up in `seeds` cases of `profile`, alone, and
    /// labels its certificate or the case, and the expected answer is what
    /// each rule says.
    fn each_defect_has_its_label_and_answer(
        profile: &ChainProfile,
        pool: &KeyPool,
        seeds: u64,
        never: &[EdgeDefect],
    ) {
        let mut seen = std::collections::BTreeSet::new();
        let mut reasons = std::collections::BTreeSet::new();
        for seed in 0..seeds {
            let case = random(profile, pool, seed);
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
            let at = case.graph.pool.iter().position(|e| e == edge).unwrap();
            // Path validation does not check an anchor (6.1.1): its defect
            // stops nothing, but it is there to be seen.
            let ids = if case.graph.is_anchor(*edge) {
                context_ids(&case)
            } else {
                blocking_ids(&case, *defect)
            };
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
            seen.insert(format!("{defect:?}"));
            if matches!(case.expected, Expectation::Unreachable(_)) && ids == [defect.label().id] {
                reasons.insert(defect.label().id);
            }
        }
        assert_eq!(seen.len(), EdgeDefect::ALL.len() - never.len(), "{seen:?}");
        // Every defect but the stimuli, which stop nothing alone.
        let drawn = || EdgeDefect::ALL.iter().filter(|d| !never.contains(d));
        let stimuli = drawn().filter(|d| d.is_stimulus()).count();
        assert_eq!(
            stimuli,
            12 - never.iter().filter(|d| d.is_stimulus()).count()
        );
        // Defects on the same rule share a label.
        let labels: std::collections::BTreeSet<&str> = drawn()
            .filter(|d| !d.is_stimulus())
            .map(|d| d.label().id)
            .collect();
        assert_eq!(reasons, labels);
        assert!(!reasons.contains("pki.chain.ca-no-key-usage"));
        let anchor = Placement {
            anchor: true,
            leaf: false,
            ca: true,
            depth: Some(4),
            self_issued: false,
            names: LeafKinds {
                dns: true,
                ip: true,
                email: true,
                uri: true,
                cn_dns: true,
            },
        };
        // Only what a validator that checks its anchors, or applies their
        // name constraints, could see: not a step to the anchor's issuer.
        for defect in EdgeDefect::ALL {
            let seen = matches!(
                defect,
                EdgeDefect::Expired
                    | EdgeDefect::NotYetValid
                    | EdgeDefect::NotCa
                    | EdgeDefect::NoBasicConstraints
                    | EdgeDefect::NoKeyCertSign
            ) || defect.is_name_constraint();
            assert_eq!(defect.applies(&anchor), seen, "{defect:?}");
        }
        let leaf_anchor = Placement {
            leaf: true,
            ca: false,
            ..anchor
        };
        for defect in EdgeDefect::ALL {
            assert_eq!(
                defect.applies(&leaf_anchor),
                matches!(defect, EdgeDefect::Expired | EdgeDefect::NotYetValid),
                "{defect:?}"
            );
        }
    }

    fn sorted(mut ids: Vec<&'static str>) -> Vec<&'static str> {
        ids.sort_unstable();
        ids.dedup();
        ids
    }

    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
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
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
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
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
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

    /// The case that shrinks to one `defect` of a straight chain, with the
    /// edge it sits on and what the policy processing reads of it.
    fn policy_case(defect: EdgeDefect) -> (PathCase, usize, crate::pki::chain_policy::PolicyCert) {
        let pool = KeyPool::new(23);
        let profile = straight(kinds()).with_defects_max(1);
        let case = shrunk(&profile, &pool, |c| {
            defects_of(c).iter().any(|&(_, d)| d == defect)
        });
        let [(edge, found)] = defects_of(&case)[..] else {
            panic!("{:?}", defects_of(&case));
        };
        assert_eq!(found, defect);
        let cert = crate::pki::chain_policy::PolicyCert::of(&case.graph.edges[edge]);
        (case, edge, cert)
    }

    #[test]
    fn the_private_and_domain_validated_policies_are_those_the_context_asks_for() {
        for (arcs, octets) in [
            (PRIVATE_POLICY, POLICY_OIDS[1]),
            (DOMAIN_VALIDATED, POLICY_OIDS[2]),
        ] {
            let der = encode(&crate::asn1::oid(arcs), &EncodeLimits::default()).expect("encodes");
            assert_eq!(der.get(2..), Some(octets));
        }
    }

    #[test]
    fn a_policy_stimulus_puts_its_extension_on_its_certificate_and_stops_nothing_alone() {
        let content = |arcs: &[u64]| match &crate::asn1::oid(arcs).body {
            crate::asn1::Body::Primitive(octets) => octets.clone(),
            _ => unreachable!("an OID"),
        };
        let [private, any, dv] = [PRIVATE_POLICY, oid::ANY_POLICY, DOMAIN_VALIDATED].map(content);
        for (defect, policies) in [
            (EdgeDefect::AssertsPolicy, &private),
            (EdgeDefect::AssertsAnyPolicy, &any),
            (EdgeDefect::AssertsDomainPolicy, &dv),
            (EdgeDefect::MapsPolicy, &dv),
        ] {
            let (case, edge, cert) = policy_case(defect);
            assert_eq!(cert.policies, Some(vec![policies.clone()]), "{defect:?}");
            assert_eq!(cert.mappings.is_empty(), defect != EdgeDefect::MapsPolicy);
            assert!(case.graph.edges[edge].policies == [policies.clone()]);
            assert!(cert.require_explicit.is_none() && cert.inhibit_any.is_none());
            let at = case.graph.pool.iter().position(|&e| e == edge).unwrap();
            assert!(case.labels[at].iter().any(|l| l.id == defect.label().id));
        }
        let (_, _, maps) = policy_case(EdgeDefect::MapsPolicy);
        assert_eq!(maps.mappings, [(dv.clone(), private.clone())]);
        let (_, _, inhibits) = policy_case(EdgeDefect::InhibitsPolicyMapping);
        assert_eq!(inhibits.inhibit_mapping, Some(0));
        assert_eq!(inhibits.policies, None);
        let (_, _, inhibits) = policy_case(EdgeDefect::InhibitsAnyPolicy);
        assert_eq!(inhibits.inhibit_any, Some(0));
        // Each of them stops no path alone, with no policy asked for.
        for defect in EdgeDefect::ALL.into_iter().filter(|d| d.is_stimulus()) {
            let (case, _, _) = policy_case(defect);
            if case.context.policy.is_none() {
                assert!(
                    matches!(case.expected, Expectation::Reachable(_))
                        == context_ids(&case).is_empty()
                        || defect == EdgeDefect::CaNoKeyUsage,
                    "{defect:?}"
                );
            }
        }
    }

    #[test]
    fn a_required_explicit_policy_is_the_number_of_certificates_after_it_or_one_more() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.11
        //= type=test
        //# If the requireExplicitPolicy field is present, the value of
        //# requireExplicitPolicy indicates the number of additional
        //# certificates that may appear in the path before an explicit policy
        //# is required for the entire path.
        for (defect, extra) in [
            (EdgeDefect::RequiresExplicitPolicy, 0),
            (EdgeDefect::RequiresExplicitPolicyLate, 1),
        ] {
            let (case, edge, cert) = policy_case(defect);
            // The root is edge 0 and the leaf the last: edge k has
            // `leaf - k` certificates after it.
            assert_eq!(
                cert.require_explicit,
                Some(u64::try_from(case.graph.leaf - edge).unwrap() + extra),
                "{defect:?}"
            );
            assert!(cert.inhibit_mapping.is_none());
        }
    }

    #[test]
    fn a_required_explicit_policy_that_reaches_the_leaf_stops_a_path_that_asks_for_policy_processing()
     {
        let pool = KeyPool::new(24);
        let profile = straight(kinds()).with_defects_max(1);
        let (mut effective, mut late) = (0, 0);
        for seed in 0..600 {
            let mut case = random(&profile, &pool, seed);
            let Some(&(_, defect)) = defects_of(&case).first() else {
                continue;
            };
            if !matches!(
                defect,
                EdgeDefect::RequiresExplicitPolicy | EdgeDefect::RequiresExplicitPolicyLate
            ) {
                continue;
            }
            case.context.policy = Some(crate::pki::chain_context::PolicyInput::default());
            let graph = &case.graph;
            let backbone: Vec<usize> = (0..=graph.leaf).rev().collect();
            let result = graph.check_path(&backbone, &case.context);
            // No certificate of a chain asserts a policy, so the tree is
            // NULL and a requirement that takes effect is unmet.
            let unmet = result
                .as_ref()
                .err()
                .is_some_and(|l| l.iter().any(|l| l.id == "pki.chain.explicit-policy-unmet"));
            assert_eq!(
                unmet,
                defect == EdgeDefect::RequiresExplicitPolicy,
                "seed {seed}"
            );
            if unmet {
                effective += 1;
            } else {
                late += 1;
            }
        }
        assert!(effective > 5 && late > 5, "{effective} {late}");
    }

    #[test]
    fn a_ca_without_key_usage_is_labelled_and_reachable() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.4
        //= type=test
        //# If a key usage extension is present, verify that the
        //# keyCertSign bit is set.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.3
        //= type=test
        //# Conforming CAs MUST include this extension in certificates that
        //# contain public keys that are used to validate digital signatures on
        //# other public key certificates or CRLs.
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
            self_issued: false,
            names: LeafKinds::DNS,
        };
        // A pathLen defect needs a CA below the one it sits on.
        assert!(!EdgeDefect::PathLenExceeded.applies(&at(false, Some(1))));
        assert!(EdgeDefect::PathLenExceeded.applies(&at(false, Some(2))));
        assert!(EdgeDefect::LeafPeerNameMismatch.applies(&at(true, Some(0))));
        assert!(!EdgeDefect::LeafPeerNameMismatch.applies(&at(false, Some(1))));
        assert!(!EdgeDefect::NotCa.applies(&at(true, Some(0))));
        // RFC 5280 4.2.1.12 leaves the purpose to the application, which
        // the libraries ask of an intermediate's extKeyUsage too; an
        // anchor's is not read.
        assert!(EdgeDefect::EkuMissingServerAuth.applies(&at(true, Some(0))));
        assert!(EdgeDefect::EkuMissingServerAuth.applies(&at(false, Some(1))));
        assert!(!EdgeDefect::EkuMissingServerAuth.applies(&Placement {
            anchor: true,
            ..at(false, Some(1))
        }));
        // A certificate that no path from the leaf reaches takes none.
        for defect in EdgeDefect::ALL {
            assert!(!defect.applies(&at(false, None)), "{defect:?}");
        }
        // The topology of a straight chain: root, two CAs, leaf.
        let kinds = [KeyKind::Ed25519; 4];
        let placements = Topology::backbone(&kinds)
            .expect("fits")
            .placements(LeafKinds::DNS);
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
        let depths: Vec<Option<usize>> = topology
            .placements(LeafKinds::DNS)
            .iter()
            .map(|p| p.depth)
            .collect();
        assert_eq!(depths, [Some(2), Some(2), Some(1), Some(0), Some(1)]);
        // The cross-signed CA has no CA below it, so no pathLen defect; the
        // first CA has one on every path through it.
        assert!(!EdgeDefect::PathLenExceeded.applies(&topology.placements(LeafKinds::DNS)[4]));
        assert!(EdgeDefect::PathLenExceeded.applies(&topology.placements(LeafKinds::DNS)[1]));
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
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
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
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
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
                case.intermediates.len()
                    + case.anchors.len()
                    + usize::from(!case.anchors.contains(&case.leaf)),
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

    #[cfg(all(feature = "ec", feature = "rsa"))]
    fn br_kinds() -> Vec<KeyKind> {
        use crate::pki::Curve;
        vec![
            KeyKind::Ecdsa(Curve::P256),
            KeyKind::Ecdsa(Curve::P384),
            KeyKind::Rsa(2048),
            KeyKind::Ecdsa(Curve::P521),
        ]
    }

    #[cfg(all(feature = "ec", feature = "rsa"))]
    fn br_profile(kinds: Vec<KeyKind>) -> ChainProfile {
        ChainProfile::br(kinds).expect("kinds")
    }

    /// The BR role of each certificate of `case`, in pool order.
    #[cfg(all(feature = "ec", feature = "rsa"))]
    fn br_roles(case: &PathCase) -> Vec<BrRole> {
        case.graph
            .pool
            .iter()
            .map(|&at| {
                let edge = &case.graph.edges[at];
                br_role(
                    edge.issuer,
                    edge.subject,
                    case.graph.entities[edge.subject].role,
                )
            })
            .collect()
    }

    #[cfg(all(feature = "ec", feature = "rsa"))]
    fn tree(der: &[u8]) -> Node {
        crate::asn1::parse(der, crate::asn1::Limits::default())
            .expect("parses")
            .to_node()
            .expect("a tree")
    }

    #[cfg(all(feature = "ec", feature = "rsa"))]
    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn every_certificate_of_a_br_chain_without_defects_or_extras_conforms() {
        let pool = KeyPool::new(21);
        let mut roles = std::collections::BTreeSet::new();
        for kinds in [
            br_kinds(),
            vec![KeyKind::Rsa(3072)],
            br_kinds()[..1].to_vec(),
        ] {
            let profile = br_profile(kinds).with_defects_max(0).with_extras_max(0);
            for seed in 0..120 {
                let case = random(&profile, &pool, seed);
                for ((der, role), labels) in
                    case.certs.iter().zip(br_roles(&case)).zip(&case.labels)
                {
                    assert_eq!(check_br(role, &tree(der)), [], "seed {seed}: {role:?}");
                    assert_eq!(labels, &[], "seed {seed}: {role:?}");
                    roles.insert(format!("{role:?}"));
                }
                match &case.expected {
                    Expectation::Reachable(_) => assert!(context_ids(&case).is_empty()),
                    Expectation::Unreachable(l) => {
                        let ids: Vec<&str> = l.iter().map(|l| l.id).collect();
                        assert_eq!(ids, sorted(context_ids(&case)), "seed {seed}");
                    }
                }
            }
        }
        assert_eq!(roles.len(), 3, "{roles:?}");
    }

    #[cfg(all(feature = "ec", feature = "rsa"))]
    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn a_br_leaf_has_no_ip_address_and_a_br_context_no_ip_peer_name() {
        let pool = KeyPool::new(30);
        let ip = |case: &PathCase| {
            let names = case.graph.leaf_names.iter();
            let peer = case.context.peer_name.iter();
            names.chain(peer).any(|n| matches!(n, PeerName::Ip(_)))
        };
        let profile = br_profile(br_kinds()).with_extras_max(0);
        let mut peer_names = 0;
        for seed in 0..300 {
            let case = random(&profile, &pool, seed);
            assert!(!ip(&case), "seed {seed}");
            let at = case
                .graph
                .pool
                .iter()
                .position(|&e| e == case.graph.leaf)
                .unwrap();
            let san = python_runs(SAN_IPS, &[], &[&case.certs[at]]);
            if let Some(result) = san {
                assert_eq!(result, Ok(0), "seed {seed}");
            }
            peer_names += usize::from(case.context.peer_name.is_some());
        }
        assert!(peer_names > 0);
        let minimal = straight(kinds());
        assert!((0..300).any(|seed| ip(&random(&minimal, &pool, seed))));
    }

    #[cfg(all(feature = "ec", feature = "rsa"))]
    const SAN_IPS: &str = "
import sys
from cryptography import x509
cert = x509.load_der_x509_certificate(bytes.fromhex(sys.stdin.readline().strip()))
san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
print('OK', len(san.get_values_for_type(x509.IPAddress)))
";

    #[cfg(all(feature = "ec", feature = "rsa"))]
    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn a_br_chain_meets_an_explicit_policy_that_a_minimal_one_cannot() {
        let pool = KeyPool::new(22);
        let (mut met, mut literal, mut unmet) = (0, 0, 0);
        for profile in [br_profile(br_kinds()), profile(kinds())] {
            let profile = profile.with_defects_max(0).with_extras_max(0);
            for seed in 0..600 {
                let case = random(&profile, &pool, seed);
                let Some(policy) = &case.context.policy else {
                    continue;
                };
                let blocked = matches!(&case.expected, Expectation::Unreachable(l)
                    if l.iter().any(|l| l.id == "pki.chain.explicit-policy-unmet"));
                let br = profile.edge_profile() == EdgeProfile::Br;
                let ok = br_policy_met(&policy.initial);
                assert_eq!(blocked, policy.explicit && !(br && ok), "seed {seed}");
                if !br {
                    // A minimal chain's context never asks for the BR policy.
                    assert!(!policy.initial.iter().any(|p| p == POLICY_OIDS[2]));
                    continue;
                }
                let any =
                    policy.initial.is_empty() || policy.initial.iter().any(|p| p == POLICY_OIDS[0]);
                if policy.explicit {
                    met += usize::from(!blocked);
                    // Met through the intersection, not any-policy.
                    literal += usize::from(!blocked && !any);
                    unmet += usize::from(blocked);
                }
            }
        }
        assert!(
            met > 0 && literal > 0 && unmet > 0,
            "{met} {literal} {unmet}"
        );
    }

    /// A BR chain's serials are drawn (BR 7.1.2: at least 64 bits from a
    /// CSPRNG) with a first octet from the link, so no issuer repeats one
    /// (RFC 5280 4.1.2.2), also shrunk and in the simplest case, where
    /// every drawn serial is the same.
    #[cfg(all(feature = "ec", feature = "rsa"))]
    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn no_issuer_repeats_a_serial_on_a_br_chain_even_shrunk() {
        let pool = KeyPool::new(9);
        let profile = br_profile(br_kinds())
            .with_extras_max(4)
            .with_defects_max(2);
        let mut cases: Vec<PathCase> = (0..100).map(|seed| random(&profile, &pool, seed)).collect();
        cases.push(shrunk(&profile, &pool, |c| c.intermediates.len() >= 3));
        cases.push(shrunk(&profile, &pool, |c| {
            c.graph
                .extras
                .iter()
                .any(|e| matches!(e, Extra::Decoy { .. }))
        }));
        cases.push(simplest(&profile, &pool));
        for case in &cases {
            assert_eq!(repeated_serials(case), [], "{}", case.profile);
            for (der, role) in case.certs.iter().zip(br_roles(case)) {
                let br: Vec<&str> = check_br(role, &tree(der))
                    .iter()
                    .map(|l| l.id)
                    .filter(|id| id.starts_with("br.serial."))
                    .collect();
                assert_eq!(br, Vec::<&str>::new(), "{role:?}");
            }
        }
        for (at, edge) in cases[0].graph.edges.iter().enumerate() {
            let serial = crate::asn1::encode(
                &edge.parts.tbs.serial,
                &crate::asn1::EncodeLimits::default(),
            )
            .expect("encodes");
            // 02, the length, then the first octet.
            assert_eq!(usize::from(serial[2]), at + 1, "{serial:02x?}");
            assert!(serial.len() >= 2 + 9, "{serial:02x?}");
        }
    }

    #[cfg(all(feature = "ec", feature = "rsa"))]
    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn graph_extras_on_a_br_chain_break_only_the_rules_of_their_key_identifiers() {
        let pool = KeyPool::new(23);
        let profile = br_profile(br_kinds())
            .with_defects_max(0)
            .with_extras_max(4);
        let mut absent = 0;
        for seed in 0..200 {
            let case = random(&profile, &pool, seed);
            for ((der, role), labels) in case.certs.iter().zip(br_roles(&case)).zip(&case.labels) {
                let br: Vec<&str> = check_br(role, &tree(der)).iter().map(|l| l.id).collect();
                let ids: Vec<&str> = labels.iter().map(|l| l.id).collect();
                if ids.contains(&"pki.aki.missing") {
                    assert_eq!(br, ["br.aki.missing"], "seed {seed}: {role:?}");
                    absent += 1;
                } else {
                    assert_eq!(br, Vec::<&str>::new(), "seed {seed}: {role:?} {ids:?}");
                }
                assert!(br.iter().all(|id| ids.contains(id)), "seed {seed}");
            }
            if defects_of(&case).is_empty() && context_ids(&case).is_empty() {
                assert!(
                    matches!(case.expected, Expectation::Reachable(_))
                        || case
                            .labels
                            .iter()
                            .flatten()
                            .any(|l| l.id == "pki.chain.loop"),
                    "seed {seed}: {:?}",
                    case.expected
                );
            }
        }
        assert!(absent > 0);
    }

    #[cfg(all(feature = "ec", feature = "rsa"))]
    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn each_defect_on_a_br_chain_produces_its_label_and_the_expected_answer() {
        let pool = KeyPool::new(24);
        let profile = br_profile(br_kinds())
            .with_extras_max(0)
            .with_defects_max(1);
        // A BR leaf names its DNS name alone, so no defect about another
        // kind of name or the CN applies.
        let dns_only = [
            EdgeDefect::NameConstraintsExcludeIp,
            EdgeDefect::NameConstraintsPermittedIp,
            EdgeDefect::NameConstraintsExcludeEmail,
            EdgeDefect::NameConstraintsPermittedEmail,
            EdgeDefect::NameConstraintsExcludeUri,
            EdgeDefect::NameConstraintsPermittedUri,
            EdgeDefect::NameConstraintsCommonName,
        ];
        each_defect_has_its_label_and_answer(&profile, &pool, 3_000, &dns_only);
    }

    #[cfg(all(feature = "ec", feature = "rsa"))]
    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn a_validity_defect_keeps_a_br_leaf_within_its_validity_rule() {
        let pool = KeyPool::new(25);
        let profile = br_profile(br_kinds())
            .with_extras_max(0)
            .with_defects_max(1);
        let mut seen = 0;
        for seed in 0..400 {
            let case = random(&profile, &pool, seed);
            let leaf = case.graph.leaf;
            let edge = &case.graph.edges[leaf];
            if !edge
                .defects
                .iter()
                .any(|d| matches!(d, EdgeDefect::Expired | EdgeDefect::NotYetValid))
            {
                continue;
            }
            let at = case.graph.pool.iter().position(|&e| e == leaf).unwrap();
            let br: Vec<&str> = check_br(BrRole::Leaf, &tree(&case.certs[at]))
                .iter()
                .map(|l| l.id)
                .collect();
            assert_eq!(br, Vec::<&str>::new(), "seed {seed}");
            seen += 1;
        }
        assert!(seen > 0);
        // Deterministically, around each date where 6.3.2 shortens the
        // validity: every signing time a few days before or after it, every
        // validation time the context may draw, both validity defects.
        let mut tc = TestCase::random(0, Budget::default());
        let key = (KeyKind::Ecdsa(crate::pki::Curve::P256), 0);
        let parts = edge_parts(&mut tc, &pool, 0, key, key).expect("parts");
        let day = 86_400;
        for boundary in [(2026, 3, 15), (2027, 3, 15), (2029, 3, 15)] {
            let boundary = Time::new(crate::asn1::CivilTime {
                year: boundary.0,
                month: boundary.1,
                day: boundary.2,
                hour: 0,
                minute: 0,
                second: 0,
                nanos: 0,
            })
            .expect("a date")
            .unix_seconds();
            for offset in -110..=5 {
                let signing = boundary + offset * day + 3_600;
                let days = i64::try_from(edge_time_days(signing)).expect("small");
                for after in 0..=days {
                    for defect in [EdgeDefect::Expired, EdgeDefect::NotYetValid] {
                        let mut build = EdgeBuild {
                            shape: None,
                            validity: edge_validity(BrRole::Leaf, signing),
                            path_len: None,
                            applied: Vec::new(),
                            wrong_issuer: wrong_issuer_name(),
                            br_leaf: true,
                            leaf: (LeafForm::plain(false), wrong_issuer_name()),
                        };
                        let mut parts = parts.clone();
                        let time = signing + after * day;
                        build
                            .apply(defect, 0, &mut parts, time, 0, &mut tc)
                            .expect("applies");
                        let (from, to) = build.validity;
                        // The bound check_br flags at (validity-not-recommended).
                        let longest = max_leaf_validity_days(from - 2 * day) * day;
                        assert!(to - from < longest - day, "{defect:?} {signing} {time}");
                    }
                }
            }
        }
    }

    /// Seeds whose NotYetValid leaf crossed a band of 6.3.2 when the period
    /// kept the length of the signing time's band.
    #[cfg(all(feature = "ec", feature = "rsa"))]
    #[test]
    fn a_not_yet_valid_br_leaf_past_a_band_date_keeps_to_the_later_band() {
        let pool = KeyPool::new(1);
        let profile = br_profile(vec![KeyKind::Ecdsa(crate::pki::Curve::P256)])
            .with_extras_max(0)
            .with_defects_max(1);
        // Each of these seeds has a period that the limit shortens (found by
        // drawing it without the limit), so the leaf's period is the later
        // band's less two days; a seed the limit leaves alone tests nothing.
        for seed in [2474, 11612, 13654, 15692, 15893] {
            let case = random(&profile, &pool, seed);
            let leaf = &case.graph.edges[case.graph.leaf];
            assert!(
                leaf.defects.contains(&EdgeDefect::NotYetValid),
                "seed {seed}"
            );
            let band = max_leaf_validity_days(leaf.validity.0 - 2 * 86_400);
            assert_eq!(
                leaf.validity.1 - leaf.validity.0,
                (band - 2) * 86_400,
                "seed {seed}"
            );
            for ((der, role), labels) in case.certs.iter().zip(br_roles(&case)).zip(&case.labels) {
                let br: Vec<&str> = check_br(role, &tree(der)).iter().map(|l| l.id).collect();
                assert_eq!(br, Vec::<&str>::new(), "seed {seed}: {labels:?}");
            }
        }
    }

    #[cfg(all(feature = "ec", feature = "rsa"))]
    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn a_br_chain_is_replayed_from_its_configuration_and_bad_ones_are_refused() {
        let pool = KeyPool::new(26);
        let profile = br_profile(br_kinds())
            .with_depth_max(3)
            .with_defects_max(3)
            .with_extras_max(4);
        for seed in 0..40 {
            let case = random(&profile, &pool, seed);
            assert!(case.profile.starts_with("chain;profile=br;depth-max=3;"));
            let again = ChainProfile::from_config(&case.profile).expect("config");
            assert_eq!(again, profile);
            let mut tc = TestCase::replay(case.choices.clone(), Tail::Simplest, Budget::default());
            let replayed = again.generate(&mut tc, &pool).expect("replays");
            assert_eq!(replayed, case, "seed {seed}");
        }
        let config = |profile: &str, kinds: &str| {
            format!("chain;{profile}depth-max=4;defects-max=2;extras-max=1;kinds={kinds}")
        };
        assert_eq!(
            ChainProfile::from_config(&config("profile=br;", "ed25519")),
            Err(ConfigError::Br(crate::pki::BrError::KeyKind(
                KeyKind::Ed25519
            )))
        );
        assert_eq!(
            ChainProfile::br(vec![
                KeyKind::Ecdsa(crate::pki::Curve::P256),
                KeyKind::Rsa(1024)
            ]),
            Err(ConfigError::Br(crate::pki::BrError::KeyKind(KeyKind::Rsa(
                1024
            ))))
        );
        for bad in [
            config("profile=;", "ecdsa-p256"),
            config("profile=minimal;", "ecdsa-p256"),
            config("profile=br;profile=br;", "ecdsa-p256"),
            "chain;depth-max=4;profile=br;defects-max=2;extras-max=1;kinds=ecdsa-p256".to_owned(),
        ] {
            assert!(
                matches!(
                    ChainProfile::from_config(&bad),
                    Err(ConfigError::Malformed(_))
                ),
                "{bad:?}"
            );
        }
        assert_eq!(
            ChainProfile::from_config(&config("", "ecdsa-p256")).map(|p| p.edge_profile()),
            Ok(EdgeProfile::Minimal)
        );
    }

    #[cfg(all(feature = "ec", feature = "rsa"))]
    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn a_br_chain_shrinks_to_one_defect_and_to_exactly_two_intermediates() {
        let pool = KeyPool::new(27);
        let profile = br_profile(br_kinds()).with_defects_max(3);
        let case = shrunk(&profile, &pool, |c| !defects_of(c).is_empty());
        assert_eq!(defects_of(&case), [(1, EdgeDefect::Expired)]);
        assert_eq!(case.certs.len(), 2);
        let case = shrunk(&profile, &pool, |c| c.intermediates.len() >= 2);
        assert_eq!(case.intermediates.len(), 2);
        assert!(defects_of(&case).is_empty());
        assert!(case.graph.extras.is_empty());
        // Shrunk, the certificates still conform.
        for (der, role) in case.certs.iter().zip(br_roles(&case)) {
            assert_eq!(check_br(role, &tree(der)), [], "{role:?}");
        }
    }

    #[cfg(all(feature = "ec", feature = "rsa"))]
    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn the_largest_br_chains_stay_within_the_choice_budget() {
        let pool = KeyPool::new(28);
        let profile = br_profile(br_kinds())
            .with_depth_max(DEPTH_LIMIT)
            .with_extras_max(EXTRAS_LIMIT)
            .with_defects_max(4);
        let mut deep = 0;
        for seed in 0..30 {
            let mut tc = TestCase::random(seed, Budget::default());
            let case = profile.generate(&mut tc, &pool).expect("within the budget");
            deep += usize::from(case.certs.len() > 12);
        }
        assert!(deep > 0);
    }

    #[cfg(all(feature = "ec", feature = "rsa"))]
    const VERIFY_BR: &str = "
import sys
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
ders = [x509.load_der_x509_certificate(bytes.fromhex(l.strip())) for l in sys.stdin]
# Older versions of the library do not read RSASSA-PSS identifiers, so the
# PSS hash of each certificate is an argument (or '-').
pss = sys.argv[1:]
for child, parent, hash in zip(ders, ders[1:] + ders[-1:], pss):
    assert child.issuer == parent.subject, 'issuer name'
    key = parent.public_key()
    if isinstance(key, ec.EllipticCurvePublicKey):
        key.verify(child.signature, child.tbs_certificate_bytes, ec.ECDSA(child.signature_hash_algorithm))
    elif isinstance(key, rsa.RSAPublicKey) and hash != '-':
        h = getattr(hashes, hash)()
        key.verify(child.signature, child.tbs_certificate_bytes, padding.PSS(padding.MGF1(h), h.digest_size), h)
    elif isinstance(key, rsa.RSAPublicKey):
        key.verify(child.signature, child.tbs_certificate_bytes, padding.PKCS1v15(), child.signature_hash_algorithm)
    else:
        raise Exception('unknown key')
    if child is not parent:
        ski = parent.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
        aki = child.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value
        assert aki.key_identifier == ski.digest, 'aki'
print('OK', len(ders))
";

    #[cfg(all(feature = "ec", feature = "rsa"))]
    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn python_verifies_every_signature_of_a_br_chain() {
        let pool = KeyPool::new(29);
        let profile = br_profile(br_kinds())
            .with_defects_max(0)
            .with_extras_max(0);
        let mut pss = 0;
        for seed in 0..40 {
            let case = random(&profile, &pool, seed);
            let positions: Vec<usize> = (0..case.certs.len())
                .rev()
                .map(|edge| case.graph.pool.iter().position(|&e| e == edge).unwrap())
                .collect();
            let ders: Vec<&[u8]> = positions
                .iter()
                .map(|&at| case.certs[at].as_slice())
                .collect();
            let hashes: Vec<&str> = positions
                .iter()
                .map(|&at| match case.requirements[at].scheme {
                    crate::pki::SigScheme::RsaPss(crate::pki::Hash::Sha256) => "SHA256",
                    crate::pki::SigScheme::RsaPss(crate::pki::Hash::Sha384) => "SHA384",
                    crate::pki::SigScheme::RsaPss(crate::pki::Hash::Sha512) => "SHA512",
                    _ => "-",
                })
                .collect();
            pss += hashes.iter().filter(|h| **h != "-").count();
            match python_runs(VERIFY_BR, &hashes, &ders) {
                None => return,
                Some(result) => assert_eq!(result, Ok(ders.len()), "seed {seed}"),
            }
        }
        assert!(pss > 0, "no RSASSA-PSS certificate to verify");
    }
}
