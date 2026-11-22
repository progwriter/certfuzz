// SPDX-License-Identifier: Apache-2.0
//! Generates a few certificates from fixed seeds and compares their digests
//! with `parity.golden`.
//!
//! Shared by this crate's `parity` test and the adapters workspace's, where
//! cargo unifies the features of the dependencies differently: a digest that
//! differs there means generation depends on how the crate is built.

use certfuzz::engine::{Budget, TestCase};
use certfuzz::pki::{ConfigError, KeyPool, profile_from_config};
use sha2::{Digest, Sha256};

const GOLDEN: &str = include_str!("../parity.golden");

const POOL_SEED: u64 = 1;
const SEEDS: std::ops::Range<u64> = 0..16;
const CONFIGS: &[&str] = &[
    "rfc5280;subject=ed25519;issuer=ed25519;violations=never",
    "rfc5280;subject=ed25519;issuer=ed25519;violations=random",
    "rfc5280;subject=ecdsa-p256;issuer=ecdsa-p256;violations=random",
    "rfc5280;subject=rsa-2048;issuer=rsa-2048;violations=random",
    "rfc5280;subject=ed25519;issuer=ecdsa-p256;violations=random",
    "br-leaf;subject=ecdsa-p256;issuer=ecdsa-p256;violations=random",
    "br-leaf;subject=rsa-2048;issuer=rsa-2048;violations=random",
];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The lines (`config`, tab, `seed=N`, tab, digest of the certificate) this
/// build can make: a configuration naming a key kind that the build lacks is
/// left out.
pub fn lines() -> Vec<String> {
    let pool = KeyPool::new(POOL_SEED);
    let mut lines = Vec::new();
    for config in CONFIGS {
        let profile = match profile_from_config(config) {
            Ok(profile) => profile,
            Err(ConfigError::KeyKind(_)) => continue,
            Err(error) => panic!("{config}: {error}"),
        };
        for seed in SEEDS {
            let mut tc = TestCase::random(seed, Budget::default());
            let digest = match profile.generate(&mut tc, &pool) {
                Ok(case) => hex(&Sha256::digest(&case.der)),
                Err(_) => "not-generated".to_owned(),
            };
            lines.push(format!("{config}\tseed={seed}\t{digest}"));
        }
    }
    lines
}

/// The golden file as it should be written.
pub fn golden_text() -> String {
    lines().join("\n") + "\n"
}

/// How many of the lines of this build are in the golden file, and how many
/// the golden file has. Panics on a line that differs from its golden one.
pub fn compare() -> (usize, usize) {
    let golden: Vec<&str> = GOLDEN.lines().collect();
    let mine = lines();
    for line in &mine {
        let key = line.rsplit_once('\t').map_or(line.as_str(), |(key, _)| key);
        let expected = golden
            .iter()
            .find(|g| g.rsplit_once('\t').map(|(k, _)| k) == Some(key));
        assert_eq!(expected, Some(&line.as_str()), "{key}");
    }
    (mine.len(), golden.len())
}
