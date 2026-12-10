// SPDX-License-Identifier: Apache-2.0
//! The key pool: a case picks a key by index, and the pool derives and keeps
//! the key.

#[cfg(feature = "ed25519")]
use super::agreement::{AgreementCurve, AgreementKey};
#[cfg(feature = "ec")]
use super::algorithm::Curve;
#[cfg(feature = "ml-dsa")]
use super::algorithm::Level;
#[cfg(feature = "dsa")]
use super::dsa::DsaSigner;
#[cfg(feature = "ec")]
use super::ecdsa::EcdsaSigner;
#[cfg(feature = "ed25519")]
use super::ed25519::Ed25519Signer;
#[cfg(feature = "ml-dsa")]
use super::ml_dsa::MlDsaSigner;
use super::rng::SeedRng;
#[cfg(feature = "rsa")]
use super::rsa::RsaSigner;
use super::signer::{KeySigner, Signer};
use crate::asn1::Node;
use crate::engine::Rng;
use crate::engine::{Generator, SpanLabel, Stop, TestCase, integers, labeled};
use rand_core::SeedableRng;
use std::cell::OnceCell;
use std::collections::BTreeMap;

/// The number of keys per kind that a case can pick from.
///
/// A handful is enough to reuse keys across certificates, which chains and
/// cross-signing need, while keeping the cache small.
pub const KEYS_PER_KIND: u8 = 8;

/// The number of keys per kind the pool can derive: [`key_indices`] draws
/// below [`KEYS_PER_KIND`], and the indices above it are for callers that
/// name keys themselves, such as a chain that gives each of its entities a
/// key of its own. Keys are derived on first use, so the unused slots cost
/// nothing.
pub const KEY_SLOTS: u8 = 32;

const KEY: SpanLabel = SpanLabel::from_name("pki.key");

/// A family of keys with its parameters, the part of a key's identity that
/// is not its index.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum KeyKind {
    /// Ed25519.
    #[cfg(feature = "ed25519")]
    Ed25519,
    /// ECDSA on a NIST curve.
    #[cfg(feature = "ec")]
    Ecdsa(Curve),
    /// RSA with a modulus of this many bits and the public exponent 65537.
    /// The pool holds 2048, 3072 and 4096, and with `weak-crypto` also 512
    /// and 1024; any other size is [`PoolError::UnknownKind`].
    #[cfg(feature = "rsa")]
    Rsa(u16),
    /// RSA with the public exponent 3, which the Baseline Requirements
    /// forbid, and a modulus of 1024 or 2048 bits.
    #[cfg(feature = "weak-crypto")]
    RsaExponent3(u16),
    /// ML-DSA of a parameter set.
    #[cfg(feature = "ml-dsa")]
    MlDsa(Level),
    /// DSA on the 2048/256 domain parameters of RFC 6979 appendix A.2.2,
    /// with SHA-256.
    #[cfg(feature = "dsa")]
    Dsa,
    /// X25519 (RFC 8410), a key-agreement key that does not sign
    /// ([`AgreementKey`]): a subject key only.
    #[cfg(feature = "ed25519")]
    X25519,
    /// X448 (RFC 8410), a key-agreement key that does not sign
    /// ([`AgreementKey`]): a subject key only. Its public key is octets of
    /// the seed, not computed from a private key.
    #[cfg(feature = "ed25519")]
    X448,
}

impl KeyKind {
    /// Every kind, which the pool keeps a slot per index for.
    pub(super) const ALL: &[Self] = &[
        #[cfg(feature = "ed25519")]
        Self::Ed25519,
        #[cfg(feature = "ec")]
        Self::Ecdsa(Curve::P256),
        #[cfg(feature = "ec")]
        Self::Ecdsa(Curve::P384),
        #[cfg(feature = "ec")]
        Self::Ecdsa(Curve::P521),
        #[cfg(feature = "rsa")]
        Self::Rsa(2048),
        #[cfg(feature = "rsa")]
        Self::Rsa(3072),
        #[cfg(feature = "rsa")]
        Self::Rsa(4096),
        #[cfg(feature = "weak-crypto")]
        Self::Rsa(512),
        #[cfg(feature = "weak-crypto")]
        Self::Rsa(1024),
        #[cfg(feature = "weak-crypto")]
        Self::RsaExponent3(1024),
        #[cfg(feature = "weak-crypto")]
        Self::RsaExponent3(2048),
        #[cfg(feature = "ml-dsa")]
        Self::MlDsa(Level::L44),
        #[cfg(feature = "ml-dsa")]
        Self::MlDsa(Level::L65),
        #[cfg(feature = "ml-dsa")]
        Self::MlDsa(Level::L87),
        #[cfg(feature = "dsa")]
        Self::Dsa,
    ];

    /// The kinds whose keys do not sign: a certificate can hold one, and is
    /// signed by a key of another kind. [`KeyPool::signer`] has none of
    /// them; [`KeyPool::public_key_info`] has them all.
    pub const SUBJECT_ONLY: &[Self] = &[
        #[cfg(feature = "ed25519")]
        Self::X25519,
        #[cfg(feature = "ed25519")]
        Self::X448,
    ];

    /// Whether keys of the kind sign, which those of
    /// [`KeyKind::SUBJECT_ONLY`] do not.
    pub fn signs(self) -> bool {
        !Self::SUBJECT_ONLY.contains(&self)
    }

    /// The name of the kind in a [`Case`](super::Case)'s profile
    /// configuration: [`KeyKind::from_config_name`] reads it back, for
    /// every kind including sizes that have no key in the pool.
    #[cfg_attr(
        all(
            feature = "rsa",
            not(any(
                feature = "ed25519",
                feature = "ec",
                feature = "weak-crypto",
                feature = "ml-dsa",
                feature = "dsa"
            ))
        ),
        expect(irrefutable_let_patterns, reason = "RSA is the only family")
    )]
    pub fn config_name(self) -> String {
        #[cfg(feature = "rsa")]
        if let Self::Rsa(bits) = self {
            return format!("rsa-{bits}");
        }
        #[cfg(feature = "weak-crypto")]
        if let Self::RsaExponent3(bits) = self {
            return format!("rsa-e3-{bits}");
        }
        self.name().to_owned()
    }

    /// The kind that [`KeyKind::config_name`] gave `name`, if the build has
    /// it.
    pub fn from_config_name(name: &str) -> Option<Self> {
        #[cfg(feature = "weak-crypto")]
        if let Some(bits) = name.strip_prefix("rsa-e3-") {
            return bits.parse().ok().map(Self::RsaExponent3);
        }
        #[cfg(feature = "rsa")]
        if let Some(bits) = name.strip_prefix("rsa-") {
            return bits.parse().ok().map(Self::Rsa);
        }
        Self::ALL
            .iter()
            .chain(Self::SUBJECT_ONLY)
            .copied()
            .find(|kind| kind.name() == name)
    }

    /// A stable name, which keys are derived from: it changes only with the
    /// format version.
    pub(super) fn name(self) -> &'static str {
        match self {
            #[cfg(feature = "ed25519")]
            Self::Ed25519 => "ed25519",
            #[cfg(feature = "ec")]
            Self::Ecdsa(Curve::P256) => "ecdsa-p256",
            #[cfg(feature = "ec")]
            Self::Ecdsa(Curve::P384) => "ecdsa-p384",
            #[cfg(feature = "ec")]
            Self::Ecdsa(Curve::P521) => "ecdsa-p521",
            #[cfg(feature = "rsa")]
            Self::Rsa(2048) => "rsa-2048",
            #[cfg(feature = "rsa")]
            Self::Rsa(3072) => "rsa-3072",
            #[cfg(feature = "rsa")]
            Self::Rsa(4096) => "rsa-4096",
            #[cfg(feature = "weak-crypto")]
            Self::Rsa(512) => "rsa-512",
            #[cfg(feature = "weak-crypto")]
            Self::Rsa(1024) => "rsa-1024",
            #[cfg(feature = "rsa")]
            Self::Rsa(_) => "rsa-other",
            #[cfg(feature = "weak-crypto")]
            Self::RsaExponent3(1024) => "rsa-e3-1024",
            #[cfg(feature = "weak-crypto")]
            Self::RsaExponent3(2048) => "rsa-e3-2048",
            #[cfg(feature = "weak-crypto")]
            Self::RsaExponent3(_) => "rsa-e3-other",
            #[cfg(feature = "ml-dsa")]
            Self::MlDsa(Level::L44) => "ml-dsa-44",
            #[cfg(feature = "ml-dsa")]
            Self::MlDsa(Level::L65) => "ml-dsa-65",
            #[cfg(feature = "ml-dsa")]
            Self::MlDsa(Level::L87) => "ml-dsa-87",
            #[cfg(feature = "dsa")]
            Self::Dsa => "dsa-2048-256",
            #[cfg(feature = "ed25519")]
            Self::X25519 => "x25519",
            #[cfg(feature = "ed25519")]
            Self::X448 => "x448",
        }
    }
}

/// Why the pool gave no key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PoolError {
    /// The index is not below [`KEY_SLOTS`].
    #[error("key index {0} is not below {KEY_SLOTS}")]
    Index(u8),
    /// The pool holds no keys of this kind.
    #[error("the pool holds no keys of kind {0:?}")]
    UnknownKind(KeyKind),
    /// Keys of this kind do not sign ([`KeyKind::SUBJECT_ONLY`]).
    #[error("keys of kind {0:?} do not sign")]
    SubjectOnly(KeyKind),
}

/// Generates key indices, shrinking to 0.
pub fn key_indices() -> impl Generator<u8> {
    labeled(KEY, |tc: &mut TestCase| {
        let index = integers(0..=u64::from(KEYS_PER_KIND - 1)).draw(tc)?;
        u8::try_from(index).map_err(|_| Stop::Invalid)
    })
}

/// The 32-byte seed of key `(kind, index)`: the engine PRNG chained over the
/// pool seed, the kind's name and the index.
fn key_seed(pool_seed: u64, kind: KeyKind, index: u8) -> [u8; 32] {
    let acc = kind
        .name()
        .bytes()
        .chain([index])
        .fold(Rng::new(pool_seed).next_u64(), |acc, byte| {
            Rng::new(acc ^ u64::from(byte)).next_u64()
        });
    let mut rng = Rng::new(acc);
    let mut seed = [0; 32];
    for word in seed.chunks_mut(8) {
        word.copy_from_slice(&rng.next_u64().to_le_bytes());
    }
    seed
}

// Keep the `any` list in step with the family features (also in
// `KeySigner::key`).
#[cfg_attr(
    not(any(
        feature = "ed25519",
        feature = "ec",
        feature = "rsa",
        feature = "ml-dsa",
        feature = "dsa"
    )),
    expect(
        unused_variables,
        unreachable_code,
        reason = "without a family there is no key to make"
    )
)]
fn derive(kind: KeyKind, rng: &mut SeedRng) -> Option<KeySigner> {
    Some(match kind {
        #[cfg(feature = "ed25519")]
        KeyKind::Ed25519 => KeySigner::Ed25519(Box::new(Ed25519Signer::generate(rng))),
        #[cfg(feature = "ec")]
        KeyKind::Ecdsa(curve) => KeySigner::Ecdsa(Box::new(EcdsaSigner::generate(curve, rng))),
        #[cfg(feature = "rsa")]
        KeyKind::Rsa(bits) => KeySigner::Rsa(Box::new(rsa_key(bits, 65_537, rng))),
        #[cfg(feature = "weak-crypto")]
        KeyKind::RsaExponent3(bits) => KeySigner::Rsa(Box::new(rsa_key(bits, 3, rng))),
        #[cfg(feature = "ml-dsa")]
        KeyKind::MlDsa(level) => KeySigner::MlDsa(MlDsaSigner::generate(level, rng)),
        #[cfg(feature = "dsa")]
        KeyKind::Dsa => KeySigner::Dsa(Box::new(
            DsaSigner::generate(rng)
                .expect("the standard parameters are valid and SeedRng does not fail"),
        )),
        #[cfg(feature = "ed25519")]
        KeyKind::X25519 | KeyKind::X448 => return None,
    })
}

#[cfg(feature = "ed25519")]
fn derive_agreement(kind: KeyKind, rng: &mut SeedRng) -> Option<AgreementKey> {
    let curve = match kind {
        KeyKind::X25519 => AgreementCurve::X25519,
        KeyKind::X448 => AgreementCurve::X448,
        _ => return None,
    };
    Some(AgreementKey::generate(curve, rng))
}

/// An RSA key of a size in [`KeyKind::ALL`]. With `weak-crypto` every key
/// goes through the unchecked generator, which makes the same key as the
/// checked one for the sizes and the exponent the latter accepts, so
/// enabling the feature does not change the keys of a pool seed.
#[cfg(feature = "rsa")]
fn rsa_key(bits: u16, exponent: u32, rng: &mut SeedRng) -> RsaSigner {
    #[cfg(feature = "weak-crypto")]
    let key = RsaSigner::generate_weak(usize::from(bits), exponent, rng);
    #[cfg(not(feature = "weak-crypto"))]
    let key = {
        debug_assert_eq!(exponent, 65_537, "only weak-crypto has other exponents");
        RsaSigner::generate(usize::from(bits), rng)
    };
    key.expect("the sizes in KeyKind::ALL are valid and SeedRng does not fail")
}

/// The keys of a run. Nothing is global: the pool is passed to whoever
/// needs a key.
///
/// Key `(kind, index)` is a function of the pool seed, the kind and the
/// index, so the same pool gives the same key whenever it is asked, and a
/// case needs only the index to name it. A key is derived on first use and
/// kept, because deriving some families costs milliseconds (RSA, later).
/// Each key has its own slot, so the pool is shared (`&self`) and several
/// keys can be held at once, as a chain needs; derivation order does not
/// matter because a key depends only on its name. The pool seed is part of
/// the run configuration.
///
/// The key bytes depend on the version of the crypto crates, so a case
/// replays under the same certfuzz version only (stored DER does not
/// depend on it).
///
/// The pool is `Send` but not `Sync`: the slots are [`OnceCell`]s, which
/// is what lets `&self` derive a key. A runner with several threads gives
/// each thread its own pool (keys depend only on the seed, so the pools
/// agree) or puts one behind a lock.
#[derive(Clone, Debug)]
pub struct KeyPool {
    seed: u64,
    slots: BTreeMap<KeyKind, Box<[OnceCell<KeySigner>]>>,
    #[cfg(feature = "ed25519")]
    agreement: BTreeMap<KeyKind, Box<[OnceCell<AgreementKey>]>>,
}

fn empty_slots<T>(kinds: &[KeyKind]) -> BTreeMap<KeyKind, Box<[OnceCell<T>]>> {
    kinds
        .iter()
        .map(|&kind| {
            let slots = (0..KEY_SLOTS).map(|_| OnceCell::new()).collect();
            (kind, slots)
        })
        .collect()
}

impl KeyPool {
    /// An empty pool for the pool seed `seed`.
    pub fn new(seed: u64) -> Self {
        Self {
            seed,
            slots: empty_slots(KeyKind::ALL),
            #[cfg(feature = "ed25519")]
            agreement: empty_slots(KeyKind::SUBJECT_ONLY),
        }
    }

    /// The pool seed the keys are derived from.
    pub fn seed(&self) -> u64 {
        self.seed
    }

    /// The key `(kind, index)`, derived on first use.
    ///
    /// # Errors
    ///
    /// [`PoolError::Index`] if `index` is not below [`KEY_SLOTS`];
    /// [`PoolError::SubjectOnly`] if keys of `kind` do not sign;
    /// [`PoolError::UnknownKind`] if the pool has no keys of `kind`.
    pub fn signer(&self, kind: KeyKind, index: u8) -> Result<&KeySigner, PoolError> {
        if !kind.signs() {
            return Err(PoolError::SubjectOnly(kind));
        }
        let slot = self
            .slots
            .get(&kind)
            .ok_or(PoolError::UnknownKind(kind))?
            .get(usize::from(index))
            .ok_or(PoolError::Index(index))?;
        let key = slot.get_or_init(|| {
            let mut rng = SeedRng::from_seed(key_seed(self.seed, kind, index));
            derive(kind, &mut rng).expect("the slots are of signing kinds")
        });
        Ok(key)
    }

    /// The SubjectPublicKeyInfo of key `(kind, index)`, of any kind,
    /// including [`KeyKind::SUBJECT_ONLY`], derived on first use.
    ///
    /// # Errors
    ///
    /// [`PoolError::Index`] if `index` is not below [`KEY_SLOTS`];
    /// [`PoolError::UnknownKind`] if the pool has no keys of `kind`.
    pub fn public_key_info(&self, kind: KeyKind, index: u8) -> Result<Node, PoolError> {
        if kind.signs() {
            return Ok(self.signer(kind, index)?.subject_public_key_info());
        }
        #[cfg(feature = "ed25519")]
        {
            let slot = self
                .agreement
                .get(&kind)
                .ok_or(PoolError::UnknownKind(kind))?
                .get(usize::from(index))
                .ok_or(PoolError::Index(index))?;
            if let Some(key) = slot.get() {
                return Ok(key.subject_public_key_info());
            }
            let mut rng = SeedRng::from_seed(key_seed(self.seed, kind, index));
            let key = derive_agreement(kind, &mut rng).ok_or(PoolError::UnknownKind(kind))?;
            Ok(slot.get_or_init(|| key).subject_public_key_info())
        }
        #[cfg(not(feature = "ed25519"))]
        Err(PoolError::UnknownKind(kind))
    }

    /// The key of `kind` that `tc` picks, with its index: it draws only the
    /// index, which shrinks to 0.
    ///
    /// # Errors
    ///
    /// [`Stop`] if the case ends.
    pub fn draw(&self, tc: &mut TestCase, kind: KeyKind) -> Result<(u8, &KeySigner), Stop> {
        let index = key_indices().draw(tc)?;
        let key = self.signer(kind, index).map_err(|_| Stop::Invalid)?;
        Ok((index, key))
    }
}

#[cfg(all(test, feature = "ed25519"))]
mod tests {
    use super::*;
    use crate::asn1::{EncodeLimits, encode};
    use crate::engine::{Budget, Tail};
    use crate::pki::Signer;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn spki(pool: &KeyPool, index: u8) -> Vec<u8> {
        let key = pool.signer(KeyKind::Ed25519, index).expect("in range");
        encode(&key.subject_public_key_info(), &EncodeLimits::default()).expect("encodes")
    }

    #[test]
    fn a_kind_is_read_back_from_its_config_name() {
        for kind in KeyKind::ALL.iter().chain(KeyKind::SUBJECT_ONLY) {
            assert_eq!(KeyKind::from_config_name(&kind.config_name()), Some(*kind));
        }
        #[cfg(feature = "rsa")]
        assert_eq!(
            KeyKind::from_config_name("rsa-1536"),
            Some(KeyKind::Rsa(1536))
        );
        assert_eq!(KeyKind::from_config_name("rsa-"), None);
        assert_eq!(KeyKind::from_config_name("ed448"), None);
    }

    #[test]
    fn the_same_pool_seed_and_index_give_the_same_key_in_any_pool() {
        let a = KeyPool::new(1);
        let b = KeyPool::new(1);
        assert_eq!(spki(&a, 3), spki(&b, 3));
        // Asking in another order, or again, changes nothing.
        let first = spki(&b, 5);
        assert_eq!(spki(&a, 5), first);
        assert_eq!(spki(&b, 5), first);
    }

    #[test]
    fn another_index_or_pool_seed_gives_another_key() {
        let pool = KeyPool::new(1);
        let keys: std::collections::BTreeSet<_> = (0..KEY_SLOTS).map(|i| spki(&pool, i)).collect();
        assert_eq!(keys.len(), usize::from(KEY_SLOTS));
        assert_ne!(spki(&KeyPool::new(1), 0), spki(&KeyPool::new(2), 0));
    }

    #[test]
    fn keys_are_memoised_and_signing_with_one_is_deterministic() {
        let pool = KeyPool::new(9);
        let sign = |pool: &KeyPool| {
            pool.signer(KeyKind::Ed25519, 2)
                .unwrap()
                .sign(b"tbs")
                .unwrap()
        };
        assert_eq!(sign(&pool), sign(&pool));
        let derived = |pool: &KeyPool| {
            pool.slots
                .values()
                .flat_map(|s| s.iter())
                .filter(|c| c.get().is_some())
                .count()
        };
        assert_eq!(derived(&pool), 1);
        assert_eq!(sign(&KeyPool::new(9)), sign(&pool));
    }

    #[test]
    fn an_index_beyond_the_range_is_an_error() {
        let pool = KeyPool::new(0);
        assert!(pool.signer(KeyKind::Ed25519, KEY_SLOTS - 1).is_ok());
        assert_eq!(
            pool.signer(KeyKind::Ed25519, KEY_SLOTS).err(),
            Some(PoolError::Index(KEY_SLOTS))
        );
    }

    #[test]
    fn ed25519_key_zero_of_pool_zero_is_pinned() {
        // A change of this value is a change of every stored key: it means a
        // Cargo.lock bump, or a code change, altered key derivation.
        let pool = KeyPool::new(0);
        assert_eq!(
            hex(&spki(&pool, 0)),
            concat!(
                "302a300506032b657003210011b95a4d7faee25147c4145e48f1843c49c068ea",
                "a694847988ce87da00a129da"
            )
        );
    }

    #[test]
    fn subject_only_kinds_have_public_keys_and_no_signers() {
        let pool = KeyPool::new(0);
        for kind in KeyKind::SUBJECT_ONLY {
            assert!(!kind.signs());
            assert_eq!(
                pool.signer(*kind, 0).err(),
                Some(PoolError::SubjectOnly(*kind))
            );
            let spki = |pool: &KeyPool, index| {
                let node = pool.public_key_info(*kind, index).expect("in range");
                encode(&node, &EncodeLimits::default()).expect("encodes")
            };
            assert_eq!(spki(&pool, 3), spki(&KeyPool::new(0), 3), "{kind:?}");
            assert_eq!(spki(&pool, 3), spki(&pool, 3));
            assert_ne!(spki(&pool, 3), spki(&pool, 4));
            assert_ne!(spki(&pool, 3), spki(&KeyPool::new(1), 3));
            assert_eq!(
                pool.public_key_info(*kind, KEY_SLOTS).err(),
                Some(PoolError::Index(KEY_SLOTS))
            );
        }
        assert!(KeyKind::ALL.iter().all(|kind| kind.signs()));
        // A signing kind's public key is its signer's.
        assert_eq!(
            pool.public_key_info(KeyKind::Ed25519, 2).expect("in range"),
            pool.signer(KeyKind::Ed25519, 2)
                .expect("in range")
                .subject_public_key_info()
        );
    }

    #[test]
    fn x25519_key_zero_of_pool_zero_is_pinned() {
        // As `ed25519_key_zero_of_pool_zero_is_pinned`.
        let pool = KeyPool::new(0);
        let node = pool.public_key_info(KeyKind::X25519, 0).expect("in range");
        assert_eq!(
            hex(&encode(&node, &EncodeLimits::default()).expect("encodes")),
            concat!(
                "302a300506032b656e03210098ea858051ef049a9ea16d52b84c14285c3c2e93",
                "da782a5ecc233dde88522d02"
            )
        );
    }

    #[test]
    fn a_kind_without_slots_is_not_an_index_error() {
        let mut pool = KeyPool::new(0);
        pool.slots.remove(&KeyKind::Ed25519);
        assert_eq!(
            pool.signer(KeyKind::Ed25519, 0).err(),
            Some(PoolError::UnknownKind(KeyKind::Ed25519))
        );
        assert_eq!(
            pool.signer(KeyKind::Ed25519, KEY_SLOTS).err(),
            Some(PoolError::UnknownKind(KeyKind::Ed25519))
        );
    }

    #[test]
    fn the_pool_can_move_to_another_thread() {
        fn assert_send<T: Send>() {}
        assert_send::<KeyPool>();
    }

    #[test]
    fn a_case_draws_only_the_index_and_it_shrinks_to_zero() {
        let pool = KeyPool::new(4);
        let mut seen = std::collections::BTreeSet::new();
        for seed in 0..200 {
            let mut tc = TestCase::random(seed, Budget::default());
            let index = key_indices().draw(&mut tc).expect("draws");
            assert!(index < KEYS_PER_KIND);
            seen.insert(index);
            assert_eq!(tc.choices().len(), 1, "one choice per key");
        }
        assert_eq!(seen.len(), usize::from(KEYS_PER_KIND));
        let mut simplest = TestCase::replay(Vec::new(), Tail::Simplest, Budget::default());
        let (index, drawn) = pool.draw(&mut simplest, KeyKind::Ed25519).expect("draws");
        assert_eq!(index, 0);
        let first = pool.signer(KeyKind::Ed25519, 0).expect("in range");
        assert_eq!(
            drawn.subject_public_key_info(),
            first.subject_public_key_info()
        );
    }

    #[test]
    fn several_keys_can_be_held_at_once() {
        let pool = KeyPool::new(5);
        let issuer = pool.signer(KeyKind::Ed25519, 0).expect("in range");
        let subject = pool.signer(KeyKind::Ed25519, 1).expect("in range");
        let again = pool.signer(KeyKind::Ed25519, 0).expect("in range");
        assert!(std::ptr::eq(issuer, again), "a key is derived once");
        assert_ne!(
            issuer.subject_public_key_info(),
            subject.subject_public_key_info()
        );
    }
}
