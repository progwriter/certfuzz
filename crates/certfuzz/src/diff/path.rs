// SPDX-License-Identifier: Apache-2.0
//! The validation context a target is sent, and what a chain case needs
//! from a target.
//!
//! Owns the mapping from the generator's [`ChainContext`] to the contract's
//! [`PathContext`], and from a [`PathCase`] to its [`PathRequirements`] and
//! to the descriptive features it exercises. It must not contain request
//! building or any comparison.

use std::collections::BTreeSet;

use super::signing::{extra_hash, signing};
use crate::pki::{
    self, Anchor, ChainContext, EdgeDefect, PathCase, PeerName, PolicyInput, Purpose,
};
use certfuzz_adapter::{Feature, PathRequirements};

/// The [`certfuzz_adapter::PathContext`] that asks what `context` describes.
#[must_use]
pub fn path_context(context: &ChainContext) -> certfuzz_adapter::PathContext {
    certfuzz_adapter::PathContext {
        time: context.time,
        purpose: context.purpose.map(|purpose| match purpose {
            Purpose::ServerAuth => certfuzz_adapter::Purpose::ServerAuth,
            Purpose::ClientAuth => certfuzz_adapter::Purpose::ClientAuth,
            Purpose::Any => certfuzz_adapter::Purpose::Any,
        }),
        peer_name: context.peer_name.as_ref().map(|name| match name {
            PeerName::Dns(name) => certfuzz_adapter::PeerName::Dns(name.clone()),
            PeerName::Ip(address) => certfuzz_adapter::PeerName::Ip(address.clone()),
            PeerName::Email(mailbox) => certfuzz_adapter::PeerName::Email(mailbox.clone()),
        }),
        max_depth: context.max_depth,
        policy: context.policy.as_ref().map(
            |PolicyInput {
                 initial,
                 explicit,
                 inhibit_any,
                 inhibit_map,
             }| certfuzz_adapter::PolicyInput {
                initial: initial.clone(),
                explicit: *explicit,
                inhibit_any: *inhibit_any,
                inhibit_map: *inhibit_map,
            },
        ),
    }
}

/// What a path request for `case` needs from a target: the features of its
/// context and the signature of every certificate of the pool except the
/// trust anchors, whose self-signatures a target does not check (see
/// [`PathRequirements::edges`]). A leaf that is a trust anchor is not
/// self-signed, and a library that builds above it (AWS-LC, OpenSSL,
/// webpki) checks its signature, so its signature is needed. An ECDSA
/// signature with a hash that is not the curve's own needs the algorithm
/// of that hash too, as for a verification.
#[must_use]
pub fn path_requirements(case: &PathCase) -> PathRequirements {
    let edges = case
        .requirements
        .iter()
        .enumerate()
        .filter(|(at, _)| {
            u32::try_from(*at).map_or(true, |at| at == case.leaf || !case.anchors.contains(&at))
        })
        .flat_map(|(_, with)| {
            let (alg, bits) = signing(with);
            std::iter::once((alg, bits)).chain(extra_hash(with).map(|extra| (extra, 0)))
        });
    PathRequirements::new(&path_context(&case.context), edges)
}

/// The descriptive features (they gate nothing) whose behaviour decides how
/// a target should answer `case`, for the differential to classify a
/// divergence: a target that does not declare one of them may answer either
/// way. A nameConstraints exclusion of a dNSName needs
/// [`Feature::NameConstraintsDns`], a CA certificate whose keyUsage lacks
/// keyCertSign [`Feature::KeyUsageCheck`] (webpki, for one, ignores
/// keyUsage), a CA certificate offered as a trust
/// anchor [`Feature::CaCertAsAnchor`], and a certificate with more than one
/// candidate issuer (label `pki.chain.ambiguous-issuer`)
/// [`Feature::BacktrackingPathBuilder`], since a builder that takes the
/// first candidate may miss the valid path, and one whose
/// authorityKeyIdentifier names a decoy (`pki.chain.aki-names-decoy`)
/// [`Feature::AkidIssuerMatching`].
#[must_use]
pub fn exercised_features(case: &PathCase) -> BTreeSet<Feature> {
    let defects =
        case.graph
            .edges
            .iter()
            .flat_map(|edge| &edge.defects)
            .filter_map(|defect| match defect {
                EdgeDefect::NameConstraintsExclude
                | EdgeDefect::NameConstraintsPermitted
                | EdgeDefect::NameConstraintsCommonName
                | EdgeDefect::NameConstraintsPermitsLeaf => Some(Feature::NameConstraintsDns),
                EdgeDefect::NameConstraintsExcludeIp | EdgeDefect::NameConstraintsPermittedIp => {
                    Some(Feature::NameConstraintsIp)
                }
                EdgeDefect::NameConstraintsExcludeEmail
                | EdgeDefect::NameConstraintsPermittedEmail => Some(Feature::NameConstraintsEmail),
                EdgeDefect::NameConstraintsExcludeUri | EdgeDefect::NameConstraintsPermittedUri => {
                    Some(Feature::NameConstraintsUri)
                }
                EdgeDefect::NameConstraintsExcludeDn | EdgeDefect::NameConstraintsPermittedDn => {
                    Some(Feature::NameConstraintsDn)
                }
                EdgeDefect::NoKeyCertSign => Some(Feature::KeyUsageCheck),
                _ => None,
            });
    let anchors = case
        .graph
        .anchors
        .iter()
        .filter(|anchor| matches!(anchor, Anchor::Certificate(e) if *e != case.graph.leaf))
        .map(|_| Feature::CaCertAsAnchor);
    let labelled = |id: &str| case.labels.iter().flatten().any(|label| label.id == id);
    let ambiguous = labelled(AMBIGUOUS_ISSUER).then_some(Feature::BacktrackingPathBuilder);
    let akid = labelled(AKI_NAMES_DECOY).then_some(Feature::AkidIssuerMatching);
    defects
        .chain(anchors)
        .chain(ambiguous)
        .chain(akid)
        .collect()
}

/// The id of the label of a certificate with more than one candidate
/// issuer.
const AMBIGUOUS_ISSUER: &str = pki::AMBIGUOUS_ISSUER.id;
/// The id of the label of a certificate whose authorityKeyIdentifier names
/// a decoy of its issuer.
const AKI_NAMES_DECOY: &str = pki::AKI_NAMES_DECOY.id;

#[cfg(all(test, feature = "ed25519"))]
mod tests {
    use super::*;
    use crate::engine::{Budget, TestCase};
    use crate::pki::{ChainProfile, KeyKind, KeyPool};

    #[test]
    fn a_context_with_every_field_set_converts_field_by_field() {
        let context = ChainContext {
            time: 1_700_000_000,
            purpose: Some(Purpose::ClientAuth),
            peer_name: Some(PeerName::Ip(vec![192, 0, 2, 1])),
            max_depth: Some(3),
            policy: Some(PolicyInput {
                initial: vec![vec![0x55, 0x1d, 0x20, 0x00]],
                explicit: true,
                inhibit_any: false,
                inhibit_map: true,
            }),
        };
        assert_eq!(
            path_context(&context),
            certfuzz_adapter::PathContext {
                time: 1_700_000_000,
                purpose: Some(certfuzz_adapter::Purpose::ClientAuth),
                peer_name: Some(certfuzz_adapter::PeerName::Ip(vec![192, 0, 2, 1])),
                max_depth: Some(3),
                policy: Some(certfuzz_adapter::PolicyInput {
                    initial: vec![vec![0x55, 0x1d, 0x20, 0x00]],
                    explicit: true,
                    inhibit_any: false,
                    inhibit_map: true,
                }),
            }
        );
    }

    #[test]
    fn an_unset_context_converts_to_the_time_alone() {
        let context = ChainContext {
            time: -5,
            purpose: None,
            peer_name: None,
            max_depth: None,
            policy: None,
        };
        assert_eq!(
            path_context(&context),
            certfuzz_adapter::PathContext {
                time: -5,
                ..certfuzz_adapter::PathContext::default()
            }
        );
        for (from, to) in [
            (Purpose::ServerAuth, certfuzz_adapter::Purpose::ServerAuth),
            (Purpose::Any, certfuzz_adapter::Purpose::Any),
        ] {
            let context = ChainContext {
                purpose: Some(from),
                ..context.clone()
            };
            assert_eq!(path_context(&context).purpose, Some(to));
        }
    }

    #[test]
    fn the_context_of_a_generated_case_keeps_its_time_and_names() {
        let pool = KeyPool::new(4);
        let profile = ChainProfile::new(vec![KeyKind::Ed25519]).expect("kinds");
        for seed in 0..40 {
            let case = profile
                .generate(&mut TestCase::random(seed, Budget::default()), &pool)
                .expect("generates");
            let sent = path_context(&case.context);
            assert_eq!(sent.time, case.context.time);
            assert_eq!(sent.peer_name.is_some(), case.context.peer_name.is_some());
        }
    }

    #[test]
    fn the_requirements_of_a_case_leave_out_the_anchor_signatures() {
        let pool = KeyPool::new(4);
        let profile = ChainProfile::new(vec![KeyKind::Ed25519]).expect("kinds");
        for seed in 0..40 {
            let case = profile
                .generate(&mut TestCase::random(seed, Budget::default()), &pool)
                .expect("generates");
            let needs = path_requirements(&case);
            assert_eq!(
                needs.edges.len(),
                case.certs.len() - case.anchors.len()
                    + usize::from(case.anchors.contains(&case.leaf)),
                "seed {seed}"
            );
            assert!(
                needs
                    .edges
                    .iter()
                    .all(|&(alg, _)| alg == certfuzz_adapter::SigAlg::Ed25519)
            );
            assert_eq!(
                needs.features,
                PathRequirements::new(&path_context(&case.context), []).features
            );
        }
    }

    /// The signature of a leaf that is also a trust anchor is needed, so a
    /// target that does not declare its algorithm does not get the case:
    /// the leaf here is the only certificate that needs it.
    #[cfg(feature = "ec")]
    #[test]
    fn the_signature_of_a_leaf_that_is_an_anchor_is_needed() {
        let pool = KeyPool::new(4);
        let profile = ChainProfile::new(vec![
            KeyKind::Ed25519,
            KeyKind::Ecdsa(crate::pki::Curve::P256),
        ])
        .expect("kinds");
        let leaf_signing = |case: &PathCase| {
            let at = usize::try_from(case.leaf).expect("an index");
            signing(&case.requirements[at])
        };
        let case = (0..20_000)
            .filter_map(|seed| {
                profile
                    .generate(&mut TestCase::random(seed, Budget::default()), &pool)
                    .ok()
            })
            .find(|case| {
                let leaf = leaf_signing(case);
                case.anchors.contains(&case.leaf)
                    && case.requirements.iter().enumerate().all(|(at, with)| {
                        u32::try_from(at)
                            .map_or(true, |at| at == case.leaf || case.anchors.contains(&at))
                            || signing(with) != leaf
                    })
            })
            .expect("a leaf that is an anchor, alone of its algorithm");
        let needs = path_requirements(&case);
        assert!(needs.edges.contains(&leaf_signing(&case)));
        assert_eq!(needs.edges.len(), case.certs.len() - case.anchors.len() + 1);
    }

    #[test]
    fn name_constraints_and_key_usage_defects_exercise_their_features() {
        let pool = KeyPool::new(4);
        let profile = ChainProfile::new(vec![KeyKind::Ed25519])
            .expect("kinds")
            .with_defects_max(2)
            .with_extras_max(0);
        let table = [
            (
                EdgeDefect::NameConstraintsExclude,
                Feature::NameConstraintsDns,
            ),
            (
                EdgeDefect::NameConstraintsPermitted,
                Feature::NameConstraintsDns,
            ),
            (
                EdgeDefect::NameConstraintsCommonName,
                Feature::NameConstraintsDns,
            ),
            (
                EdgeDefect::NameConstraintsPermitsLeaf,
                Feature::NameConstraintsDns,
            ),
            (
                EdgeDefect::NameConstraintsExcludeIp,
                Feature::NameConstraintsIp,
            ),
            (
                EdgeDefect::NameConstraintsPermittedIp,
                Feature::NameConstraintsIp,
            ),
            (
                EdgeDefect::NameConstraintsExcludeEmail,
                Feature::NameConstraintsEmail,
            ),
            (
                EdgeDefect::NameConstraintsPermittedEmail,
                Feature::NameConstraintsEmail,
            ),
            (
                EdgeDefect::NameConstraintsExcludeUri,
                Feature::NameConstraintsUri,
            ),
            (
                EdgeDefect::NameConstraintsPermittedUri,
                Feature::NameConstraintsUri,
            ),
            (
                EdgeDefect::NameConstraintsExcludeDn,
                Feature::NameConstraintsDn,
            ),
            (
                EdgeDefect::NameConstraintsPermittedDn,
                Feature::NameConstraintsDn,
            ),
            (EdgeDefect::NoKeyCertSign, Feature::KeyUsageCheck),
        ];
        let mut seen = Vec::new();
        for seed in 0..3000 {
            let case = profile
                .generate(&mut TestCase::random(seed, Budget::default()), &pool)
                .expect("generates");
            let mut expected = BTreeSet::new();
            for edge in &case.graph.edges {
                for defect in &edge.defects {
                    if let Some((_, feature)) = table.iter().find(|(d, _)| d == defect) {
                        expected.insert(*feature);
                        if !seen.contains(defect) {
                            seen.push(*defect);
                        }
                    }
                }
            }
            assert_eq!(exercised_features(&case), expected, "seed {seed}");
            // Descriptive: the requirements that gate the case do not change.
            let gating = path_requirements(&case).features;
            for (_, feature) in &table {
                assert!(!gating.contains(feature));
            }
        }
        assert_eq!(seen.len(), table.len());
    }

    #[test]
    fn a_ca_anchor_an_ambiguous_issuer_and_an_aki_naming_a_decoy_exercise_their_features() {
        let pool = KeyPool::new(4);
        let profile = ChainProfile::new(vec![KeyKind::Ed25519])
            .expect("kinds")
            .with_defects_max(0)
            .with_extras_max(2);
        let mut seen = [false; 4];
        for seed in 0..300 {
            let case = profile
                .generate(&mut TestCase::random(seed, Budget::default()), &pool)
                .expect("generates");
            let ca_anchor = case
                .graph
                .extras
                .iter()
                .any(|e| matches!(e, crate::pki::Extra::CaAsAnchor { .. }));
            let ambiguous = case
                .labels
                .iter()
                .flatten()
                .any(|l| l.id == AMBIGUOUS_ISSUER);
            let mut expected = BTreeSet::new();
            if ca_anchor {
                expected.insert(Feature::CaCertAsAnchor);
            }
            if ambiguous {
                expected.insert(Feature::BacktrackingPathBuilder);
            }
            let names_decoy = case.graph.extras.iter().any(|e| {
                matches!(
                    e,
                    crate::pki::Extra::Decoy {
                        aki: crate::pki::AkiMode::Wrong(_),
                        ..
                    }
                )
            });
            if names_decoy {
                expected.insert(Feature::AkidIssuerMatching);
            }
            assert_eq!(exercised_features(&case), expected, "seed {seed}");
            seen[0] |= ca_anchor;
            seen[1] |= ambiguous;
            seen[2] |= expected.is_empty();
            seen[3] |= names_decoy;
        }
        assert_eq!(seen, [true; 4]);
    }
}
