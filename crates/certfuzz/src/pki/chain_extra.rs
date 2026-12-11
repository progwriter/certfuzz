// SPDX-License-Identifier: Apache-2.0
//! Graph extras: the edits that turn a straight chain into a graph with
//! more than one candidate path (design 0007 section 3), and their labels.
//!
//! Owns [`Extra`], how each is drawn and added to a chain's topology, and
//! the labels of the extras and of what they make ambiguous. It must not
//! contain how a certificate is built or signed (`chain`) or reachability
//! (`chain_reach`).
//!
//! Most extras break no rule: a cross-signed CA, a second trust anchor or a
//! loop is a structure that path building has to handle, and the label says
//! what the case contains, for triage. A label cites the clause of RFC 5280
//! that describes the structure where one does (cross-certificates in 3.2,
//! the choice of trust anchors in 6 and 6.1.1, key identifiers in 4.2.1.1,
//! paths in 6.1 for loops and ambiguous issuers). An authority key
//! identifier that is absent (the single-certificate label
//! `pki.aki.missing`) or names another key does break 4.2.1.1.

use super::chain::{AkiMode, Anchor, EntityId, INDEX_MAX, Link, Role, Topology};
use super::keys::KeyKind;
use super::name::{Attribute, Name, Rdn};
use super::oid;
use crate::asn1::{Label, LabelKind, Visibility};
use crate::engine::{Generator, Stop, TestCase, integers, vec};

/// The default most extras a generated chain has.
pub const DEFAULT_EXTRAS_MAX: u8 = 2;

/// The most extras a chain can have: each adds at most two entities, and
/// with [`DEPTH_LIMIT`](super::DEPTH_LIMIT) intermediates the entities of a
/// kind still stay below the key kept for bad signatures (a test checks it).
pub const EXTRAS_LIMIT: u8 = 8;

/// A CA with more than one certificate (3.2: a cross-certificate is issued
/// by one CA to another).
pub(super) const CROSS_SIGNED: Label = Label {
    id: "pki.chain.cross-signed",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-3.2"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// A CA with the name of another and a key of its own (4.2.1.1: the
/// authority key identifier is what tells an issuer's keys apart).
pub(super) const DECOY_CA: Label = Label {
    id: "pki.chain.decoy-ca",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.1"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// A trust anchor that issues nothing on the path (6: a relying party may
/// accept paths that begin with any of a set of trust anchors).
pub(super) const EXTRA_ROOT: Label = Label {
    id: "pki.chain.extra-root",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-6"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// A CA certificate that is not self-signed, offered as a trust anchor
/// (6.1.1 (d): trust anchor information may be, not must be, a self-signed
/// certificate; 6: any CA may be chosen as the anchor).
pub(super) const CA_AS_ANCHOR: Label = Label {
    id: "pki.chain.ca-as-anchor",
    clause: &[
        "https://www.rfc-editor.org/rfc/rfc5280#section-6",
        "https://www.rfc-editor.org/rfc/rfc5280#section-6.1.1",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// Two CAs that issue certificates for each other, so a path builder that
/// follows issuers comes back to a certificate, which may appear only once
/// in a path (6.1).
pub(super) const LOOP: Label = Label {
    id: "pki.chain.loop",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-6.1"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// A trust anchor with the name of another and a key of its own (6.1.1
/// (d): an anchor is a name and a key).
pub(super) const ALTERNATE_ROOT: Label = Label {
    id: "pki.chain.alternate-root",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-6.1.1"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// A CA under a trust anchor of its own that cross-certifies an entity of
/// the chain (3.2).
pub(super) const BRIDGE: Label = Label {
    id: "pki.chain.bridge",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-3.2"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// A certificate with more than one certificate in the pool whose subject
/// is its issuer name (6.1 (a): the subject of each certificate of a path is
/// the issuer of the next), not counting those of a decoy its
/// authorityKeyIdentifier names ([`AKI_NAMES_DECOY`]). No rule is broken, and how a path is found is
/// outside RFC 5280, so greedy path builders (the OpenSSL family) and
/// backtracking ones (webpki) may differ here (design 0007 decision F).
pub(crate) const AMBIGUOUS_ISSUER: Label = Label {
    id: "pki.chain.ambiguous-issuer",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-6.1"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// A certificate whose authorityKeyIdentifier names the key of a decoy, a
/// namesake of its issuer that did not sign it (4.2.1.1: the identifier is
/// there to facilitate path construction). A builder that takes only the
/// candidates the identifier names finds no path through the real issuer,
/// one that matches by name may, so this is the case of
/// `AkidIssuerMatching`, not of `ambiguous-issuer`.
pub(crate) const AKI_NAMES_DECOY: Label = Label {
    id: "pki.chain.aki-names-decoy",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.1"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// A certificate whose authorityKeyIdentifier is the key identifier of a
/// key that did not sign it (4.2.1.1: it identifies the signing key).
pub(super) const AKI_MISMATCH: Label = Label {
    id: "pki.chain.aki-mismatch",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.1"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

/// A CA's key rollover: a certificate for its own name and a new key, issued
/// by the old key (3.2: self-issued certificates support changes in policy
/// or operations; 6.1.4 (h), (l) do not count them), whose key signs what
/// the CA signed.
pub(super) const SELF_ISSUED: Label = Label {
    id: "pki.chain.self-issued",
    clause: &[
        "https://www.rfc-editor.org/rfc/rfc5280#section-3.2",
        "https://www.rfc-editor.org/rfc/rfc5280#section-6.1",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

/// The leaf's own certificate as a trust anchor (6.1.1 (d): trust anchor
/// information is a name and a key, which a certificate for an end entity
/// has as well; 6: any certificate may be chosen as the anchor), a path of
/// one certificate.
pub(super) const LEAF_AS_ANCHOR: Label = Label {
    id: "pki.chain.leaf-as-anchor",
    clause: &[
        "https://www.rfc-editor.org/rfc/rfc5280#section-6",
        "https://www.rfc-editor.org/rfc/rfc5280#section-6.1.1",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

/// An edit of a chain's graph, with the entities and edges it names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Extra {
    /// `root` signs itself and nothing else and is another trust anchor.
    ExtraRoot {
        /// The new root.
        root: EntityId,
    },
    /// The certificate of `edge`, a CA's issued by another entity, is a
    /// trust anchor and is no longer offered as an intermediate.
    CaAsAnchor {
        /// The edge whose certificate is the anchor.
        edge: usize,
    },
    /// `by`, which is not below `ca`, issues another certificate for the
    /// CA `ca`, the certificate of `edge`. If no entity can, `by` is a new
    /// root that signs itself and is a trust anchor.
    CrossSign {
        /// The CA with a second certificate.
        ca: EntityId,
        /// Its new issuer.
        by: EntityId,
        /// The new certificate.
        edge: usize,
    },
    /// `decoy` has the name of the CA `of` and a key of its own, and a
    /// certificate from the issuer of `of`; the certificates `of` signed
    /// have an authorityKeyIdentifier as `aki` says.
    Decoy {
        /// The CA whose name the decoy has.
        of: EntityId,
        /// The decoy.
        decoy: EntityId,
        /// What the certificates `of` signed say of their issuer's key.
        aki: AkiMode,
    },
    /// `root` has the name of the root `of` and a key of its own, signs
    /// itself and is a trust anchor.
    AlternateRoot {
        /// The root whose name it has.
        of: EntityId,
        /// The alternate root.
        root: EntityId,
    },
    /// The CA `b`, which `a` issued, issues a certificate for `a`, the
    /// certificate of `edge`.
    Loop {
        /// The issuer of `b`.
        a: EntityId,
        /// The subject `a` issued.
        b: EntityId,
        /// The certificate `b` issues for `a`.
        edge: usize,
    },
    /// `bridge`, issued by `root`, a trust anchor of its own, issues a
    /// certificate for `to`.
    Bridge {
        /// The entity the bridge certifies.
        to: EntityId,
        /// The bridge CA.
        bridge: EntityId,
        /// The bridge's own root.
        root: EntityId,
    },
    /// `new` has the name of the CA or root `of` and a key of its own, a
    /// certificate from `of`, and signs the certificate `of` signed on the
    /// way to the leaf: a key rollover, whose certificate is self-issued.
    SelfIssued {
        /// The CA whose name `new` has.
        of: EntityId,
        /// The CA with the new key.
        new: EntityId,
    },
    /// The leaf's certificate is a trust anchor, and a chain of one
    /// certificate.
    LeafAnchor,
}

/// The kind of an [`Extra`], without the entities and edges it names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtraKind {
    /// [`Extra::ExtraRoot`].
    ExtraRoot,
    /// [`Extra::CaAsAnchor`].
    CaAsAnchor,
    /// [`Extra::CrossSign`].
    CrossSign,
    /// [`Extra::Decoy`].
    Decoy,
    /// [`Extra::AlternateRoot`].
    AlternateRoot,
    /// [`Extra::Loop`].
    Loop,
    /// [`Extra::Bridge`].
    Bridge,
    /// [`Extra::SelfIssued`].
    SelfIssued,
    /// [`Extra::LeafAnchor`].
    LeafAnchor,
}

impl ExtraKind {
    /// Every kind.
    pub const ALL: [ExtraKind; 9] = [
        Self::ExtraRoot,
        Self::CaAsAnchor,
        Self::CrossSign,
        Self::Decoy,
        Self::AlternateRoot,
        Self::Loop,
        Self::Bridge,
        Self::SelfIssued,
        Self::LeafAnchor,
    ];

    /// The label of the certificates an extra of this kind adds or changes.
    pub fn label(self) -> Label {
        match self {
            Self::ExtraRoot => EXTRA_ROOT,
            Self::CaAsAnchor => CA_AS_ANCHOR,
            Self::CrossSign => CROSS_SIGNED,
            Self::Decoy => DECOY_CA,
            Self::AlternateRoot => ALTERNATE_ROOT,
            Self::Loop => LOOP,
            Self::Bridge => BRIDGE,
            Self::SelfIssued => SELF_ISSUED,
            Self::LeafAnchor => LEAF_AS_ANCHOR,
        }
    }
}

impl Extra {
    /// The number of kinds of extra, the range of the kind a draw picks.
    pub(super) const KINDS: u64 = 9;

    /// The kind of the extra.
    pub fn kind(self) -> ExtraKind {
        match self {
            Self::ExtraRoot { .. } => ExtraKind::ExtraRoot,
            Self::CaAsAnchor { .. } => ExtraKind::CaAsAnchor,
            Self::CrossSign { .. } => ExtraKind::CrossSign,
            Self::Decoy { .. } => ExtraKind::Decoy,
            Self::AlternateRoot { .. } => ExtraKind::AlternateRoot,
            Self::Loop { .. } => ExtraKind::Loop,
            Self::Bridge { .. } => ExtraKind::Bridge,
            Self::SelfIssued { .. } => ExtraKind::SelfIssued,
            Self::LeafAnchor => ExtraKind::LeafAnchor,
        }
    }

    /// The label of the certificates the extra adds or changes.
    pub fn label(self) -> Label {
        self.kind().label()
    }
}

/// At most `max` extras added to `topology`, each a kind and two indices
/// that pick its entities among the candidates, modulo their number. An
/// extra with no candidate is dropped, so each shrinks to nothing, and the
/// first kind, [`Extra::ExtraRoot`], needs none.
///
/// # Errors
///
/// [`Stop`] if the case ends, or is rejected because the entities need
/// more keys than the pool has.
pub(super) fn draw_extras(
    tc: &mut TestCase,
    max: usize,
    topology: &mut Topology,
) -> Result<(), Stop> {
    let drawn = vec(0..=max, |tc: &mut TestCase| {
        let kind = integers(0..=Extra::KINDS - 1).draw(tc)?;
        let a = usize::try_from(integers(0..=INDEX_MAX).draw(tc)?).map_err(|_| Stop::Invalid)?;
        let b = usize::try_from(integers(0..=INDEX_MAX).draw(tc)?).map_err(|_| Stop::Invalid)?;
        Ok((kind, a, b))
    })
    .draw(tc)?;
    for (kind, a, b) in drawn {
        if let Some(extra) = add_extra(topology, kind, a, b).ok_or_else(|| tc.reject())? {
            topology.extras.push(extra);
        }
    }
    topology.mark_decoy_akis();
    Ok(())
}

fn pick<T: Copy>(candidates: &[T], at: usize) -> Option<T> {
    candidates.get(at % candidates.len().max(1)).copied()
}

/// A name that no backbone entity and no other extra entity has.
fn extra_name(what: &str, id: EntityId) -> Name {
    let text = format!("certfuzz {what} {id}");
    Name(vec![Rdn::single(Attribute::new(oid::COMMON_NAME, &text))])
}

/// Adds the extra of `kind` picked by `a` and `b`: `Some(None)` if it has
/// no candidate, `None` if the pool has no key left for its entities.
fn add_extra(topology: &mut Topology, kind: u64, a: usize, b: usize) -> Option<Option<Extra>> {
    let entities = topology.entities.len();
    let with_role = |roles: &[Role]| -> Vec<EntityId> {
        (0..entities)
            .filter(|&e| {
                topology
                    .entities
                    .get(e)
                    .is_some_and(|x| roles.contains(&x.role))
            })
            .collect()
    };
    let root_kind = topology.entities.first()?.key.0;
    Some(match kind {
        0 => {
            let root = add_root(topology, extra_name("root", entities), root_kind)?;
            let extra = Extra::ExtraRoot { root };
            topology.tag(root, extra);
            Some(extra)
        }
        1 => {
            let candidates: Vec<usize> = (0..topology.links.len())
                .filter(|&at| {
                    let link = topology.links.get(at);
                    !topology.is_anchor(at)
                        && at != topology.leaf
                        && link.is_some_and(|l| {
                            l.issuer != l.subject
                                && topology
                                    .entities
                                    .get(l.subject)
                                    .is_some_and(|s| s.role == Role::Ca)
                        })
                })
                .collect();
            pick(&candidates, a).and_then(|edge| {
                topology.anchors.push(Anchor::Certificate(edge));
                let extra = Extra::CaAsAnchor { edge };
                topology.links.get_mut(edge)?.extras.push(extra);
                Some(extra)
            })
        }
        2 => {
            let cas = with_role(&[Role::Ca]);
            let Some(ca) = pick(&cas, a) else {
                return Some(None);
            };
            let issuers: Vec<EntityId> = with_role(&[Role::Root, Role::Ca])
                .into_iter()
                .filter(|&by| {
                    by != ca
                        && topology.entities.get(by).map(|e| &e.name)
                            != topology.entities.get(ca).map(|e| &e.name)
                        && !topology
                            .links
                            .iter()
                            .any(|l| l.issuer == by && l.subject == ca)
                        && !topology.below(ca, by)
                })
                .collect();
            // Without another CA or root to cross-sign, a new root does.
            let by = match pick(&issuers, b) {
                Some(by) => by,
                None => add_root(topology, extra_name("cross root", entities), root_kind)?,
            };
            let extra = Extra::CrossSign {
                ca,
                by,
                edge: topology.links.len(),
            };
            if by == entities {
                topology.tag(by, extra);
            }
            topology.links.push(Link::new(by, ca, extra));
            Some(extra)
        }
        3 => {
            // A CA with a decoy already is not picked: the AKI mode is on
            // the certificates the CA signed, so a second decoy would
            // change what the first one's `aki` records.
            let issuing: Vec<EntityId> = with_role(&[Role::Ca])
                .into_iter()
                .filter(|&ca| {
                    topology
                        .links
                        .iter()
                        .any(|l| l.issuer == ca && l.subject != ca)
                        && !topology
                            .extras
                            .iter()
                            .any(|e| matches!(e, Extra::Decoy { of, .. } if *of == ca))
                })
                .collect();
            let Some(of) = pick(&issuing, a) else {
                return Some(None);
            };
            let parent = topology.links.iter().find(|l| l.subject == of)?.issuer;
            let (name, kind) = {
                let entity = topology.entities.get(of)?;
                (entity.name.clone(), entity.key.0)
            };
            let decoy = topology.add_entity(name, kind, Role::Ca)?;
            let aki = match b % 3 {
                0 => AkiMode::Match,
                1 => AkiMode::Absent,
                _ => AkiMode::Wrong(decoy),
            };
            let extra = Extra::Decoy { of, decoy, aki };
            topology.links.push(Link::new(parent, decoy, extra));
            Some(extra)
        }
        4 => {
            let roots: Vec<EntityId> = with_role(&[Role::Root])
                .into_iter()
                .filter(|&root| {
                    topology.links.iter().enumerate().any(|(at, l)| {
                        l.issuer == root && l.subject == root && topology.is_anchor(at)
                    })
                })
                .collect();
            let Some(of) = pick(&roots, a) else {
                return Some(None);
            };
            let (name, kind) = {
                let entity = topology.entities.get(of)?;
                (entity.name.clone(), entity.key.0)
            };
            let root = add_root(topology, name, kind)?;
            let extra = Extra::AlternateRoot { of, root };
            topology.tag(root, extra);
            Some(extra)
        }
        5 => {
            let candidates: Vec<(EntityId, EntityId)> = topology
                .links
                .iter()
                .filter(|l| {
                    let ca =
                        |e: EntityId| topology.entities.get(e).is_some_and(|x| x.role == Role::Ca);
                    l.issuer != l.subject
                        && ca(l.issuer)
                        && ca(l.subject)
                        && !topology
                            .links
                            .iter()
                            .any(|r| r.issuer == l.subject && r.subject == l.issuer)
                })
                .map(|l| (l.issuer, l.subject))
                .collect();
            pick(&candidates, a).map(|(issuer, subject)| {
                let extra = Extra::Loop {
                    a: issuer,
                    b: subject,
                    edge: topology.links.len(),
                };
                topology.links.push(Link::new(subject, issuer, extra));
                extra
            })
        }
        7 => {
            // Only a backbone CA or root whose certificate for the next
            // entity is still its own: the entities of the backbone come
            // first, and link `n + 1` is the one that signs entity `n + 1`.
            let candidates: Vec<EntityId> = (0..topology.leaf)
                .filter(|&of| {
                    topology.links.get(of + 1).is_some_and(|l| l.issuer == of)
                        && !topology
                            .extras
                            .iter()
                            .any(|e| matches!(e, Extra::SelfIssued { of: o, .. } if *o == of))
                })
                .collect();
            let Some(of) = pick(&candidates, a) else {
                return Some(None);
            };
            let (name, kind) = {
                let entity = topology.entities.get(of)?;
                (entity.name.clone(), entity.key.0)
            };
            let new = topology.add_entity(name, kind, Role::Ca)?;
            let extra = Extra::SelfIssued { of, new };
            topology.links.get_mut(of + 1)?.issuer = new;
            topology.links.push(Link::new(of, new, extra));
            Some(extra)
        }
        8 => {
            if topology.is_anchor(topology.leaf) {
                return Some(None);
            }
            topology.anchors.push(Anchor::Certificate(topology.leaf));
            let extra = Extra::LeafAnchor;
            let leaf = topology.leaf;
            topology.links.get_mut(leaf)?.extras.push(extra);
            Some(extra)
        }
        _ => {
            let targets = with_role(&[Role::Root, Role::Ca]);
            let Some(to) = pick(&targets, a) else {
                return Some(None);
            };
            let kind: KeyKind = topology.entities.get(to)?.key.0;
            let root = add_root(topology, extra_name("bridge root", entities), kind)?;
            let bridge = topology.add_entity(extra_name("bridge", entities + 1), kind, Role::Ca)?;
            let extra = Extra::Bridge { to, bridge, root };
            topology.tag(root, extra);
            topology.links.push(Link::new(root, bridge, extra));
            topology.links.push(Link::new(bridge, to, extra));
            Some(extra)
        }
    })
}

/// Adds a root that signs itself and is a trust anchor.
fn add_root(topology: &mut Topology, name: Name, kind: KeyKind) -> Option<EntityId> {
    let root = topology.add_entity(name, kind, Role::Root)?;
    topology
        .anchors
        .push(Anchor::SelfSigned(topology.links.len()));
    topology.links.push(Link {
        issuer: root,
        subject: root,
        aki: AkiMode::Match,
        extras: Vec::new(),
    });
    Some(root)
}

impl Link {
    fn new(issuer: EntityId, subject: EntityId, extra: Extra) -> Self {
        Self {
            issuer,
            subject,
            aki: AkiMode::Match,
            extras: vec![extra],
        }
    }
}

impl Topology {
    /// Gives every certificate signed by the namesake of a decoy the AKI
    /// mode of that decoy. Done once all extras are in, so that the
    /// certificates added after the decoy (the decoy's own, if its parent is
    /// a namesake too, cross-signs, loops) say the same.
    fn mark_decoy_akis(&mut self) {
        for extra in &self.extras {
            let Extra::Decoy { of, aki, .. } = *extra else {
                continue;
            };
            for link in &mut self.links {
                if link.issuer == of && link.subject != of {
                    link.aki = aki;
                }
            }
        }
    }

    /// Records `extra` on the certificates of `subject`.
    fn tag(&mut self, subject: EntityId, extra: Extra) {
        for link in &mut self.links {
            if link.subject == subject {
                link.extras.push(extra);
            }
        }
    }

    /// Whether `entity` is below `ca`: `ca` issued it, or an entity below
    /// `ca` did.
    fn below(&self, ca: EntityId, entity: EntityId) -> bool {
        let mut seen = vec![false; self.entities.len()];
        let mut stack = vec![ca];
        while let Some(at) = stack.pop() {
            for link in self.links.iter().filter(|l| l.issuer == at) {
                if link.subject == entity {
                    return true;
                }
                if let Some(slot) = seen.get_mut(link.subject).filter(|s| !**s) {
                    *slot = true;
                    stack.push(link.subject);
                }
            }
        }
        false
    }
}

#[cfg(all(test, feature = "ed25519"))]
mod tests {
    use super::*;
    use crate::engine::{Budget, Failure, RunConfig, Tail, run};
    use crate::pki::testing::python_runs;
    use crate::pki::{ChainProfile, Expectation, KeyPool, PathCase, chain_cases};

    fn profile() -> ChainProfile {
        ChainProfile::new(vec![
            KeyKind::Ed25519,
            #[cfg(feature = "ec")]
            KeyKind::Ecdsa(crate::pki::Curve::P256),
        ])
        .expect("kinds")
        .with_defects_max(0)
    }

    fn random(profile: &ChainProfile, pool: &KeyPool, seed: u64) -> PathCase {
        profile
            .generate(&mut TestCase::random(seed, Budget::default()), pool)
            .expect("generates")
    }

    fn shrunk(
        profile: &ChainProfile,
        pool: &KeyPool,
        wanted: impl Fn(&PathCase) -> bool,
    ) -> PathCase {
        let report = run(
            &RunConfig {
                seed: 5,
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

    /// The kind of an extra as its index in the draw.
    fn kind(extra: &Extra) -> u64 {
        match extra {
            Extra::ExtraRoot { .. } => 0,
            Extra::CaAsAnchor { .. } => 1,
            Extra::CrossSign { .. } => 2,
            Extra::Decoy { .. } => 3,
            Extra::AlternateRoot { .. } => 4,
            Extra::Loop { .. } => 5,
            Extra::Bridge { .. } => 6,
            Extra::SelfIssued { .. } => 7,
            Extra::LeafAnchor => 8,
        }
    }

    fn has_label(case: &PathCase, id: &str) -> bool {
        case.labels.iter().flatten().any(|l| l.id == id)
    }

    /// Whether the context of `case` alone stops every path.
    fn context_blocks(case: &PathCase) -> bool {
        let context = &case.context;
        context.policy.as_ref().is_some_and(|p| p.explicit)
            || context
                .peer_name
                .as_ref()
                .is_some_and(|n| !case.graph.leaf_names.contains(n))
            || context.max_depth.is_some()
    }

    #[test]
    fn each_extra_appears_alone_and_shrinks_to_itself() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-3.2
        //= type=test
        //# Cross-certificates are
        //#    CA certificates in which the issuer and subject are different
        //#    entities.  Cross-certificates describe a trust relationship between
        //#    the two CAs.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6
        //= type=test
        //# In addition, different applications may rely on different
        //#    trust anchors, or may accept paths that begin with any of a set of
        //#    trust anchors.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.1
        //= type=test
        //# The trust anchor information may be provided to the path
        //#       processing procedure in the form of a self-signed certificate.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.1
        //= type=test
        //# The authority key identifier extension provides a means of
        //#    identifying the public key corresponding to the private key used to
        //#    sign a certificate.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1
        //= type=test
        //# for all x in {1, ..., n-1}, the subject of certificate x is
        //#            the issuer of certificate x+1;
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1
        //= type=test
        //# A certificate MUST NOT appear more than once in a prospective
        //#    certification path.
        let pool = KeyPool::new(21);
        let profile = profile().with_extras_max(3);
        let ambiguous = [false, false, true, true, true, true, true, true, false];
        for wanted in 0..Extra::KINDS {
            let case = shrunk(&profile, &pool, |c| {
                c.graph.extras.iter().any(|e| kind(e) == wanted)
            });
            let [extra] = case.graph.extras[..] else {
                panic!("{wanted}: {:?}", case.graph.extras);
            };
            assert_eq!(kind(&extra), wanted, "{extra:?}");
            assert!(has_label(&case, extra.label().id), "{extra:?}");
            assert_eq!(
                has_label(&case, AMBIGUOUS_ISSUER.id),
                ambiguous[usize::try_from(wanted).unwrap()],
                "{extra:?}"
            );
            // An extra alone stops no path.
            assert!(
                matches!(case.expected, Expectation::Reachable(_)),
                "{extra:?}: {:?}",
                case.expected
            );
            assert!(case.graph.edges.iter().all(|e| e.defects.is_empty()));
        }
    }

    #[test]
    fn a_leaf_that_is_an_anchor_is_a_path_of_one_certificate() {
        let pool = KeyPool::new(24);
        let profile = profile().with_extras_max(1);
        let case = shrunk(&profile, &pool, |c| {
            matches!(c.graph.extras[..], [Extra::LeafAnchor])
        });
        assert!(case.graph.is_anchor(case.graph.leaf));
        assert!(has_label(&case, LEAF_AS_ANCHOR.id));
        assert_eq!(case.expected, Expectation::Reachable(vec![case.leaf]));
        assert!(case.anchors.contains(&case.leaf));
    }

    #[test]
    fn a_graph_without_defects_is_reachable_through_any_extras() {
        let pool = KeyPool::new(22);
        let profile = profile().with_extras_max(EXTRAS_LIMIT);
        let mut kinds = std::collections::BTreeSet::new();
        for seed in 0..300 {
            let case = random(&profile, &pool, seed);
            kinds.extend(case.graph.extras.iter().map(kind));
            if context_blocks(&case) {
                continue;
            }
            let Expectation::Reachable(path) = &case.expected else {
                panic!("seed {seed}: {:?} {:?}", case.graph.extras, case.expected);
            };
            assert_eq!(path.first(), Some(&case.leaf));
            assert!(case.anchors.contains(path.last().expect("a path")));
            for middle in path.iter().skip(1).take(path.len().saturating_sub(2)) {
                assert!(case.intermediates.contains(middle), "seed {seed}");
            }
        }
        assert_eq!(kinds.len(), 9, "{kinds:?}");
    }

    #[test]
    fn a_decoy_with_another_key_is_no_issuer() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.1
        //= type=test
        //# The keyIdentifier field of the authorityKeyIdentifier extension MUST
        //#    be included in all certificates generated by conforming CAs to
        //#    facilitate certification path construction.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.2
        //= type=test
        //# In conforming CA certificates, the value of the
        //# subject key identifier MUST be the value placed in the key identifier
        //# field of the authority key identifier extension (Section 4.2.1.1) of
        //# certificates issued by the subject of this certificate.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.6
        //= type=test
        //# The DN MUST be unique for each subject
        //# entity certified by the one CA as defined by the issuer field.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
        //= type=test
        //# The DN MUST be unique for each subject
        //# entity certified by the one CA as defined by the issuer field.
        let pool = KeyPool::new(23);
        let profile = profile().with_extras_max(1);
        for mode in 0..3 {
            let case = shrunk(&profile, &pool, |c| {
                matches!(c.graph.extras[..], [Extra::Decoy { aki, .. }]
                    if mode == match aki { AkiMode::Match => 0, AkiMode::Absent => 1, AkiMode::Wrong(_) => 2 })
            });
            let [Extra::Decoy { of, decoy, aki }] = case.graph.extras[..] else {
                panic!("{:?}", case.graph.extras);
            };
            let graph = &case.graph;
            assert_eq!(graph.entities[of].name, graph.entities[decoy].name);
            assert_ne!(graph.entities[of].key, graph.entities[decoy].key);
            // The certificates `of` signed say what `aki` says.
            let victims: Vec<usize> = (0..graph.edges.len())
                .filter(|&e| graph.edges[e].issuer == of)
                .collect();
            assert!(!victims.is_empty());
            for &victim in &victims {
                assert_eq!(graph.edges[victim].aki, aki);
                let at = graph.pool.iter().position(|&p| p == victim).unwrap();
                let der = &case.certs[at];
                let aki_oid = [0x06, 0x03, 0x55, 0x1d, 0x23];
                let has_aki = der.windows(5).any(|w| w == aki_oid);
                assert_eq!(has_aki, aki != AkiMode::Absent, "{aki:?}");
                let label = match aki {
                    AkiMode::Match => None,
                    AkiMode::Absent => Some("pki.aki.missing"),
                    AkiMode::Wrong(_) => Some(AKI_MISMATCH.id),
                };
                assert_eq!(
                    case.labels[at]
                        .iter()
                        .find(|l| l.id.starts_with("pki.chain.aki-") || l.id.starts_with("pki.aki."))
                        .map(|l| l.id),
                    label
                );
                // A Wrong AKI names the decoy, so only a builder that
                // matches by name sees two issuers; the label of the AKI says
                // what an AKID-matching builder does.
                let labelled = |id: &str| case.labels[at].iter().any(|l| l.id == id);
                let wrong = matches!(aki, AkiMode::Wrong(_));
                assert_eq!(labelled(AMBIGUOUS_ISSUER.id), !wrong, "{aki:?}");
                assert_eq!(labelled(AKI_NAMES_DECOY.id), wrong, "{aki:?}");
                // An absent AKI has the label of a single certificate
                // without one, once, and no chain label of its own.
                assert!(
                    case.labels[at]
                        .iter()
                        .all(|l| l.id != "pki.chain.aki-absent"),
                    "{:?}",
                    case.labels[at]
                );
                let missing = case.labels[at].iter().filter(|l| l.id == "pki.aki.missing");
                assert_eq!(
                    missing.count(),
                    usize::from(aki == AkiMode::Absent),
                    "{aki:?}"
                );
            }
            // With the real CA's certificate expired, the decoy has the
            // name the path needs but not the key, so no path is valid.
            let mut graph = case.graph.clone();
            for edge in &mut graph.edges {
                if edge.subject == of {
                    edge.validity = (case.context.time - 2, case.context.time - 1);
                }
            }
            let ids: Vec<&str> = graph
                .reachable(&case.context)
                .expect_err("no valid path")
                .iter()
                .map(|l| l.id)
                .collect();
            assert_eq!(ids, ["pki.chain.bad-signature", "pki.chain.expired"]);
        }
    }

    /// Every decoy's `aki` is what the certificates its namesake signed
    /// say. Seed 303 drew two decoys of one CA, the second rewriting the
    /// first one's mode (found in the review of increment 4).
    #[test]
    fn each_decoy_records_the_aki_of_its_namesakes_certificates() {
        let pool = KeyPool::new(41);
        let profile = profile().with_defects_max(3).with_extras_max(8);
        let mut decoys = 0;
        for seed in (0..400).chain([303]) {
            let case = random(&profile, &pool, seed);
            for extra in &case.graph.extras {
                let Extra::Decoy { of, aki, .. } = *extra else {
                    continue;
                };
                decoys += 1;
                for edge in case
                    .graph
                    .edges
                    .iter()
                    .filter(|e| e.issuer == of && e.subject != of)
                {
                    assert_eq!(edge.aki, aki, "seed {seed}: {:?}", case.graph.extras);
                }
            }
        }
        assert!(decoys > 50, "{decoys}");
    }

    #[test]
    fn a_rollover_is_self_issued_and_does_not_count_against_a_path_length_or_a_depth() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-3.2
        //= type=test
        //# Self-issued certificates are CA certificates in which
        //#    the issuer and subject are the same entity.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1.4
        //= type=test
        //# If the certificate was not self-issued, verify that
        //# max_path_length is greater than zero and decrement
        //# max_path_length by 1.
        let pool = KeyPool::new(28);
        let profile = profile().with_extras_max(1);
        let case = shrunk(
            &profile,
            &pool,
            |c| matches!(c.graph.extras[..], [Extra::SelfIssued { of, .. }] if of != 0),
        );
        let [Extra::SelfIssued { of, new }] = case.graph.extras[..] else {
            panic!("{:?}", case.graph.extras);
        };
        let graph = &case.graph;
        assert_eq!(graph.entities[of].name, graph.entities[new].name);
        assert_ne!(graph.entities[of].key, graph.entities[new].key);
        let own = |entity: usize| {
            (0..graph.edges.len())
                .find(|&e| graph.edges[e].subject == entity)
                .expect("a certificate")
        };
        let (old, rolled) = (own(of), own(new));
        assert_eq!(graph.edges[rolled].issuer, of);
        assert_eq!(graph.edges[graph.leaf].issuer, new);
        let at = |edge: usize| graph.pool.iter().position(|&p| p == edge).unwrap();
        assert!(has_label(&case, SELF_ISSUED.id));
        assert!(case.labels[at(rolled)].iter().any(|l| l == &SELF_ISSUED));
        // Root, the CA `of`, its rollover, the leaf: one counted CA.
        assert_eq!(graph.reachable(&case.context).map(|p| p.len()), Ok(4));
        let mut tight = graph.clone();
        tight.edges[old].path_len = Some(0);
        assert!(
            tight.reachable(&case.context).is_ok(),
            "the rollover is free"
        );
        let mut context = case.context.clone();
        context.max_depth = Some(1);
        assert!(graph.reachable(&context).is_ok());
        context.max_depth = Some(0);
        assert!(graph.reachable(&context).is_err(), "the CA itself counts");
    }

    #[test]
    fn a_loop_ends_the_search_and_a_ca_anchor_ends_the_path() {
        let pool = KeyPool::new(24);
        let profile = profile().with_extras_max(1);
        let case = shrunk(&profile, &pool, |c| {
            matches!(c.graph.extras[..], [Extra::Loop { .. }])
        });
        let [Extra::Loop { a, b, edge }] = case.graph.extras[..] else {
            panic!("{:?}", case.graph.extras);
        };
        assert_eq!(
            (
                case.graph.edges[edge].issuer,
                case.graph.edges[edge].subject
            ),
            (b, a)
        );
        // Every certificate of the root expired: the search goes round the
        // loop and stops.
        let mut graph = case.graph.clone();
        for edge in &mut graph.edges {
            if graph.entities[edge.issuer].role == Role::Root {
                edge.validity = (case.context.time - 2, case.context.time - 1);
            }
        }
        assert!(graph.reachable(&case.context).is_err());
        let case = shrunk(&profile, &pool, |c| {
            matches!(c.graph.extras[..], [Extra::CaAsAnchor { .. }])
        });
        let [Extra::CaAsAnchor { edge }] = case.graph.extras[..] else {
            panic!("{:?}", case.graph.extras);
        };
        let at = u32::try_from(case.graph.pool.iter().position(|&p| p == edge).unwrap()).unwrap();
        assert!(case.anchors.contains(&at) && !case.intermediates.contains(&at));
        assert_eq!(
            case.expected,
            Expectation::Reachable(vec![case.leaf, at]),
            "the path stops at the CA's certificate"
        );
    }

    #[test]
    fn the_search_gives_up_at_its_limit() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-6.1
        //= type=test
        //# The procedure performed to obtain this
        //#    sequence of certificates is outside the scope of this specification.
        let pool = KeyPool::new(25);
        let case = profile()
            .with_extras_max(0)
            .generate(
                &mut TestCase::replay(Vec::new(), Tail::Simplest, Budget::default()),
                &pool,
            )
            .expect("generates");
        assert_eq!(
            case.graph.reachable_within(&case.context, 2),
            Ok(vec![1, 0])
        );
        assert_eq!(
            case.graph.reachable_within(&case.context, 1),
            Err(vec![super::super::chain_reach::SEARCH_LIMIT])
        );
    }

    #[test]
    fn generated_graphs_stay_far_below_the_search_limit() {
        let pool = KeyPool::new(27);
        let profile = profile()
            .with_depth_max(crate::pki::DEPTH_LIMIT)
            .with_defects_max(4)
            .with_extras_max(EXTRAS_LIMIT);
        for seed in 0..300 {
            let case = random(&profile, &pool, seed);
            let full = case.graph.reachable(&case.context);
            let small = case.graph.reachable_within(&case.context, 1 << 12);
            assert_eq!(small, full, "seed {seed}");
        }
    }

    const VERIFY_PAIRS: &str = "
import sys
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
lines = [x509.load_der_x509_certificate(bytes.fromhex(l.strip())) for l in sys.stdin]
for child, parent in zip(lines[0::2], lines[1::2]):
    assert child.issuer == parent.subject, 'issuer name'
    key = parent.public_key()
    if isinstance(key, ed25519.Ed25519PublicKey):
        key.verify(child.signature, child.tbs_certificate_bytes)
    else:
        key.verify(child.signature, child.tbs_certificate_bytes, ec.ECDSA(child.signature_hash_algorithm))
print('OK', len(lines) // 2)
";

    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn python_verifies_every_edge_of_a_graph_with_extras() {
        let pool = KeyPool::new(26);
        let profile = profile().with_extras_max(4);
        for seed in 0..40 {
            let case = random(&profile, &pool, seed);
            let graph = &case.graph;
            let der = |edge: usize| {
                let at = graph.pool.iter().position(|&p| p == edge).unwrap();
                case.certs[at].as_slice()
            };
            let mut pairs = Vec::new();
            for (at, edge) in graph.edges.iter().enumerate() {
                let parent = (0..graph.edges.len())
                    .find(|&p| graph.edges[p].subject == edge.issuer)
                    .unwrap();
                pairs.extend([der(at), der(parent)]);
            }
            match python_runs(VERIFY_PAIRS, &[], &pairs) {
                None => return,
                Some(result) => assert_eq!(result, Ok(graph.edges.len()), "seed {seed}"),
            }
        }
    }
}
