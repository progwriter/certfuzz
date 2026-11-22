// SPDX-License-Identifier: Apache-2.0
//! The validation context a target is sent.
//!
//! Owns the mapping from the generator's [`ChainContext`] to the contract's
//! [`PathContext`]. It must not contain request building or any comparison.

use crate::pki::{ChainContext, PeerName, PolicyInput, Purpose};

/// The [`certfuzz_target::PathContext`] that asks what `context` describes.
#[must_use]
pub fn path_context(context: &ChainContext) -> certfuzz_target::PathContext {
    certfuzz_target::PathContext {
        time: context.time,
        purpose: context.purpose.map(|purpose| match purpose {
            Purpose::ServerAuth => certfuzz_target::Purpose::ServerAuth,
            Purpose::ClientAuth => certfuzz_target::Purpose::ClientAuth,
            Purpose::Any => certfuzz_target::Purpose::Any,
        }),
        peer_name: context.peer_name.as_ref().map(|name| match name {
            PeerName::Dns(name) => certfuzz_target::PeerName::Dns(name.clone()),
            PeerName::Ip(address) => certfuzz_target::PeerName::Ip(address.clone()),
        }),
        max_depth: context.max_depth,
        policy: context.policy.as_ref().map(
            |PolicyInput {
                 initial,
                 explicit,
                 inhibit_any,
                 inhibit_map,
             }| certfuzz_target::PolicyInput {
                initial: initial.clone(),
                explicit: *explicit,
                inhibit_any: *inhibit_any,
                inhibit_map: *inhibit_map,
            },
        ),
    }
}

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
            certfuzz_target::PathContext {
                time: 1_700_000_000,
                purpose: Some(certfuzz_target::Purpose::ClientAuth),
                peer_name: Some(certfuzz_target::PeerName::Ip(vec![192, 0, 2, 1])),
                max_depth: Some(3),
                policy: Some(certfuzz_target::PolicyInput {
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
            certfuzz_target::PathContext {
                time: -5,
                ..certfuzz_target::PathContext::default()
            }
        );
        for (from, to) in [
            (Purpose::ServerAuth, certfuzz_target::Purpose::ServerAuth),
            (Purpose::Any, certfuzz_target::Purpose::Any),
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
}
