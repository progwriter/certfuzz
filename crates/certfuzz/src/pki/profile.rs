// SPDX-License-Identifier: Apache-2.0
//! Profiles: what a generator makes and which rules it is judged by.
//!
//! A [`Profile`] generates a [`Case`] (a certificate as DER and the labels
//! of what is wrong with it) and checks a certificate tree against its own
//! rules. [`Rfc5280`] is the generic one: conforming certificates, with at
//! most one violation of the [`catalog`](super::catalog) that one engine
//! choice picks. The traits are the public API for a user's own profiles.
//!
//! Owns [`Case`], [`Profile`] and the profiles of this crate. Must not
//! contain I/O, nor the stacks under test.

use super::br::{BR_INTERMEDIATE, BR_LEAF, BR_ROOT, BrError, BrIntermediate, BrLeaf, BrRoot};
use super::br_catalog::br_catalog;
use super::catalog::{Built, catalog};
use super::encoding::{build as build_encoded, deviations};
use super::generate::{
    PolicyCriticality, first_generalized_time, last_utc_time, leap_days, no_expiration,
    sign_parts_node, tbs_parts_with, times_of_years, validities,
};
use super::keys::{KeyKind, KeyPool, key_indices};
use super::rules::check_certificate;
use super::signer::SignedWith;
use super::time::{Time, Validity};
use crate::asn1::{EncodeLimits, Label, Node, Path, collect_labels, encode};
use crate::engine::{Choice, Generator, Stop, TestCase, integers, just, map, weighted};

/// The profile id of [`Rfc5280`].
pub const RFC5280: &str = "rfc5280";

/// The subject's key and the issuer's key of a certificate, each as its kind
/// and index in the [`KeyPool`].
pub type KeyPair = ((KeyKind, u8), (KeyKind, u8));

/// A generated certificate, with what is needed to make it again and to
/// judge what a stack does with it.
///
/// It holds the choices rather than a seed: the choices alone replay a
/// case for the same generator, whether it was generated or shrunk, and
/// the pool seed makes the same keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Case {
    /// The version of certfuzz that generated it (`CARGO_PKG_VERSION`).
    pub certfuzz_version: String,
    /// The configuration of the profile ([`Profile::config`]), which
    /// [`profile_from_config`] turns into the profile again.
    pub profile: String,
    /// The seed of the [`KeyPool`] the keys came from.
    pub pool_seed: u64,
    /// The kind and pool index of the subject's key, whose public key is in
    /// the certificate.
    pub subject: (KeyKind, u8),
    /// The kind and pool index of the key that signed the certificate,
    /// which is what a verifier needs to check it. After a violation that
    /// swaps keys this is the key after the swap.
    pub issuer: (KeyKind, u8),
    /// What the signature was made with and the size of the issuer's key.
    /// The `signatureAlgorithm` of the certificate may say otherwise; a
    /// verifier is gated by this.
    pub signed_with: SignedWith,
    /// The DER of the issuer's SubjectPublicKeyInfo as a verifier should be
    /// given it, if it is not the one of the issuer's key in the pool: a
    /// violation changed what the key says it is.
    pub issuer_spki: Option<Vec<u8>>,
    /// The choices the generator drew.
    pub choices: Vec<Choice>,
    /// The certificate.
    pub der: Vec<u8>,
    /// Every label of the certificate's tree, with where it sits.
    /// Empty for a conforming certificate.
    pub labels: Vec<(Path, Label)>,
    /// What the profile applied: the id of a catalog entry (the id of its
    /// [`Violation`](super::Violation) row) or of an encoding deviation (the
    /// id of a [`Trigger::Deviation`](super::Trigger::Deviation)); `None`
    /// for a conforming certificate. The labels say what the certificate
    /// breaks, this what was done to it: one entry can leave several labels,
    /// and one label can come from several entries or deviations.
    pub violation: Option<&'static str>,
}

/// A rule set that generates certificates and checks them.
pub trait Profile {
    /// A stable id of the kind of profile.
    fn id(&self) -> &'static str;

    /// Everything that [`Profile::generate`] depends on besides the case
    /// and the key pool, which [`profile_from_config`] reads back:
    /// recorded in every [`Case`], so that the case can be replayed from
    /// itself. It starts with the id.
    fn config(&self) -> String;

    /// A certificate drawn from `tc`, signed with keys of `pool`.
    ///
    /// # Errors
    ///
    /// [`Stop`] if the case ends or is rejected.
    fn generate(&self, tc: &mut TestCase, pool: &KeyPool) -> Result<Case, Stop>;

    /// The labels of the rules of this profile that the Certificate
    /// SEQUENCE `cert` breaks, decided from the tree alone. It may find
    /// fewer than [`Profile::generate`] claims (the rules that need the
    /// signer or the value of an extension), never labels that are not
    /// broken.
    fn check(&self, cert: &Node) -> Vec<Label>;
}

/// The [`Case`] of the certificate `built`, which the profile `profile`
/// generated from `tc` and `pool`.
///
/// # Errors
///
/// [`Stop`] if the certificate cannot be encoded.
pub(super) fn make_case(
    profile: &str,
    pool: &KeyPool,
    tc: &mut TestCase,
    built: Built,
    (subject, issuer): KeyPair,
) -> Result<Case, Stop> {
    let mut der = encode(&built.certificate, &EncodeLimits::default()).map_err(|_| tc.reject())?;
    der.extend_from_slice(&built.trailing);
    let mut labels = collect_labels(&built.certificate);
    labels.extend(built.labels.iter().map(|label| (Path::default(), *label)));
    Ok(Case {
        certfuzz_version: env!("CARGO_PKG_VERSION").to_owned(),
        profile: profile.to_owned(),
        pool_seed: pool.seed(),
        subject,
        issuer,
        signed_with: built.signed_with,
        issuer_spki: built.issuer_spki,
        choices: tc.choices().to_vec(),
        der,
        labels,
        violation: built.violation,
    })
}

/// Which violation a profile applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Violations {
    /// None: every certificate conforms.
    Never,
    /// One engine choice picks one of three, equally likely: no violation,
    /// an entry of the profile's own catalog (of the entries that fit the
    /// issuer's and subject's keys), or an encoding deviation at a node of the
    /// certificate ([`deviations`](super::deviations)); shrinking moves to
    /// none, then to the catalog, then to earlier entries.
    Random,
    /// The entry at this index of the profile's catalog, always. An index
    /// past the end of the catalog is the deviation of that number, less
    /// the length of the catalog, in [`deviations`](super::deviations) at a
    /// node that the case picks.
    Entry(usize),
}

/// What a profile applies to a case, as [`pick_violation`] decides.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Picked {
    Nothing,
    /// An entry of the catalog of the profile.
    Entry(usize),
    /// An encoding deviation, the one of this index or one that fits.
    Encoding(Option<usize>),
}

/// The violation of a case: for [`Violations::Random`] one of none, one of
/// the `applicable` entries of a catalog of `entries`, or an encoding
/// deviation, with the same weight each.
pub(super) fn pick_violation(
    tc: &mut TestCase,
    violations: Violations,
    applicable: &[usize],
    entries: usize,
) -> Result<Picked, Stop> {
    Ok(match violations {
        Violations::Never => Picked::Nothing,
        Violations::Entry(index) if index < entries => Picked::Entry(index),
        Violations::Entry(index) => Picked::Encoding(Some(index - entries)),
        Violations::Random => {
            let last =
                u64::try_from(applicable.len().saturating_sub(1)).map_err(|_| Stop::Invalid)?;
            let none = just(Picked::Nothing);
            let own = map(integers(0..=last), |at| {
                usize::try_from(at)
                    .ok()
                    .and_then(|at| applicable.get(at).copied())
                    .map_or(Picked::Nothing, Picked::Entry)
            });
            let encoding = just(Picked::Encoding(None));
            weighted(&[(1, &none), (1, &own), (1, &encoding)]).draw(tc)?
        }
    })
}

impl Violations {
    fn config(self) -> String {
        match self {
            Self::Never => "never".to_owned(),
            Self::Random => "random".to_owned(),
            Self::Entry(index) => format!("entry={index}"),
        }
    }

    fn from_config(text: &str) -> Option<Self> {
        match text {
            "never" => Some(Self::Never),
            "random" => Some(Self::Random),
            _ => text
                .strip_prefix("entry=")
                .and_then(|index| index.parse().ok())
                .map(Self::Entry),
        }
    }
}

/// The configuration string of the profile `id` with these keys and
/// violations, as [`Profile::config`] gives it.
pub(super) fn config_string(
    id: &str,
    subject: KeyKind,
    issuer: KeyKind,
    violations: Violations,
) -> String {
    format!(
        "{id};subject={};issuer={};violations={}",
        subject.config_name(),
        issuer.config_name(),
        violations.config()
    )
}

/// Why a profile configuration could not be read.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    /// The configuration is not `id;subject=…;issuer=…;violations=…`
    /// (with `;policy-critical=off` after it for `rfc5280`), or names no
    /// profile of this crate.
    #[error("{0:?} is not a profile configuration")]
    Malformed(String),
    /// The profile named by the user (not a configuration) is not one of
    /// this crate; only [`profile_from_options`] returns it.
    #[error("{0:?} is not a profile")]
    NotAProfile(String),
    /// A key kind that this build does not have.
    #[error("{0:?} is not a key kind of this build")]
    KeyKind(String),
    /// A key kind that does not sign ([`KeyKind::SUBJECT_ONLY`]) where a
    /// key must sign: an issuer, or an entity of a chain.
    #[error("{0:?} keys do not sign")]
    NotASigner(String),
    /// A root is signed by its own key.
    #[error("the issuer of a root is its subject")]
    RootIssuer,
    /// `violations=entry=N` with an N past the catalog and the encoding
    /// deviations of the profile, which would generate no case.
    #[error("violations entry={index} is out of range: this profile has {count} entries, 0 to {}", .count - 1)]
    EntryOutOfRange {
        /// The index asked for.
        index: usize,
        /// The entries of the catalog plus the encoding deviations.
        count: usize,
    },
    /// A chain profile with no key kind to draw from.
    #[error("a chain profile needs at least one key kind")]
    NoKinds,
    /// A chain profile with more graph extras than its entities have keys
    /// for.
    #[error("extras-max={got} is above the limit {max}")]
    ExtrasMax {
        /// The number of extras asked for.
        got: u8,
        /// The most extras a chain can have.
        max: u8,
    },
    /// A chain profile deeper than its entities have keys for.
    #[error("depth-max={got} is above the limit {max}")]
    DepthMax {
        /// The depth asked for.
        got: u8,
        /// The most intermediates a chain can have.
        max: u8,
    },
    /// The key kinds are not allowed by the profile.
    #[error("{0}")]
    Br(#[from] BrError),
}

/// The profile that `config` ([`Profile::config`], as recorded in a
/// [`Case`]) describes, which makes the same case from the same choices
/// and key pool seed.
///
/// # Errors
///
/// [`ConfigError`] if `config` is not one, or asks for an entry that the
/// profile does not have.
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
        unreachable_code,
        unused_variables,
        reason = "without a family there is no key kind"
    )
)]
pub fn profile_from_config(config: &str) -> Result<Box<dyn Profile>, ConfigError> {
    let malformed = || ConfigError::Malformed(config.to_owned());
    let mut fields = config.split(';');
    let id = fields.next().ok_or_else(malformed)?;
    let mut value = |name: &str| {
        fields
            .next()
            .and_then(|field| field.strip_prefix(name))
            .and_then(|field| field.strip_prefix('='))
            .ok_or_else(malformed)
    };
    let (subject, issuer, violations) = (value("subject")?, value("issuer")?, value("violations")?);
    // The option of `rfc5280` only, written when it is not the default.
    let option = fields.next();
    if fields.next().is_some() || (option.is_some() && id != RFC5280) {
        return Err(malformed());
    }
    let kind = |name: &str| {
        KeyKind::from_config_name(name).ok_or_else(|| ConfigError::KeyKind(name.to_owned()))
    };
    let (subject, issuer) = (kind(subject)?, kind(issuer)?);
    if !issuer.signs() {
        return Err(ConfigError::NotASigner(issuer.config_name()));
    }
    let violations = Violations::from_config(violations).ok_or_else(malformed)?;
    if let Violations::Entry(index) = violations {
        let catalog_len = match id {
            RFC5280 => catalog().len(),
            BR_ROOT | BR_INTERMEDIATE | BR_LEAF => br_catalog().len(),
            _ => return Err(malformed()),
        };
        let count = catalog_len + deviations().len();
        if index >= count {
            return Err(ConfigError::EntryOutOfRange { index, count });
        }
    }
    Ok(match id {
        RFC5280 => {
            let policies = match option {
                None => PolicyCriticality::Drawn,
                Some("policy-critical=off") => PolicyCriticality::Never,
                Some(_) => return Err(malformed()),
            };
            Box::new(
                Rfc5280::new(subject)
                    .with_issuer(issuer)
                    .with_violations(violations)
                    .with_policy_criticality(policies),
            )
        }
        BR_ROOT if subject != issuer => return Err(ConfigError::RootIssuer),
        BR_ROOT => Box::new(BrRoot::new(subject)?.with_violations(violations)),
        BR_INTERMEDIATE => Box::new(
            BrIntermediate::new(subject)?
                .with_issuer(issuer)?
                .with_violations(violations),
        ),
        BR_LEAF => Box::new(
            BrLeaf::new(subject)?
                .with_issuer(issuer)?
                .with_violations(violations),
        ),
        _ => return Err(malformed()),
    })
}

/// The profile that the options of a command line name: a profile id with
/// its options after a `;` (`rfc5280;policy-critical=off`), one key kind
/// for the subject and the issuer, and `violations` as
/// `never`, `random` or `entry=N` (see [`Violations`]).
///
/// A kind that does not sign ([`KeyKind::SUBJECT_ONLY`]) is the subject's
/// kind only; its issuer is an Ed25519 key. This is the one place that
/// builds the configuration from options, so the commands of certfuzz agree
/// on what the same options mean.
///
/// # Errors
///
/// [`ConfigError::NotAProfile`] when `profile` alone is refused, otherwise
/// the error of [`profile_from_config`], such as a key kind the profile does
/// not allow or an `entry=N` past the catalog.
pub fn profile_from_options(
    profile: &str,
    kind: KeyKind,
    violations: &str,
) -> Result<Box<dyn Profile>, ConfigError> {
    let subject = kind.config_name();
    // The kinds that do not sign exist only with Ed25519 (X25519, X448), so
    // the lookup finds it whenever it is needed, and the variant is never
    // named, which a build without the family could not.
    let issuer = if kind.signs() {
        subject.clone()
    } else {
        KeyKind::from_config_name("ed25519").map_or_else(|| subject.clone(), KeyKind::config_name)
    };
    // The options after the id go after the fixed fields, where the
    // configuration of the profile has them. An empty one (`rfc5280;`) is
    // kept so that it is refused.
    let (id, options) = match profile.split_once(';') {
        Some((id, options)) => (id, format!(";{options}")),
        None => (profile, String::new()),
    };
    let config = |violations: &str| {
        format!("{id};subject={subject};issuer={issuer};violations={violations}{options}")
    };
    profile_from_config(&config(violations)).map_err(|e| match e {
        // The configuration is built here, so a message that quotes it would
        // show text the user did not type. When the profile alone is refused
        // (not the violations), quote what was typed.
        ConfigError::Malformed(_) if profile_from_config(&config("never")).is_err() => {
            ConfigError::NotAProfile(profile.to_owned())
        }
        e => e,
    })
}

/// The generic profile of RFC 5280: a v3 certificate whose validity is
/// drawn from the case, never the clock (mostly a period from a signing
/// time, sometimes a boundary of RFC 5280 4.1.2.5), with a random
/// set of extensions that fit together, and at most one violation, of the
/// [`catalog`](super::catalog) or an encoding deviation
/// ([`deviations`](super::deviations)).
///
/// [`Profile::check`] is [`check_certificate`]: it decides from the tree
/// the labels of [`CHECKED`](super::CHECKED), which are the version and
/// unique identifier labels, duplicate extensions and explicit DEFAULT
/// criticality, the algorithm mismatch, the missing or key-identifier-less
/// authorityKeyIdentifier, the subjectAltName rules of an empty subject,
/// name constraints in an end-entity certificate, and the
/// basicConstraints, keyUsage and subjectKeyIdentifier rules about a CA.
/// It is the oracle of the profile for a differential run, not a
/// validator: the labels of one value, the serial number and time labels
/// and the signature labels are claimed by `generate` only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rfc5280 {
    subject: KeyKind,
    issuer: KeyKind,
    violations: Violations,
    policies: PolicyCriticality,
}

impl Rfc5280 {
    /// The profile for keys of `kind`, subject and issuer, with a random
    /// violation. A kind that does not sign ([`KeyKind::SUBJECT_ONLY`]) is
    /// the subject's only, and Ed25519 the issuer's.
    pub fn new(kind: KeyKind) -> Self {
        #[cfg(feature = "ed25519")]
        let issuer = if kind.signs() { kind } else { KeyKind::Ed25519 };
        #[cfg(not(feature = "ed25519"))]
        let issuer = kind;
        Self {
            subject: kind,
            issuer,
            violations: Violations::Random,
            policies: PolicyCriticality::Drawn,
        }
    }

    /// The same profile with an issuer key of another kind, which must
    /// sign: with a [`KeyKind::SUBJECT_ONLY`] one every case is rejected.
    #[must_use]
    pub fn with_issuer(self, issuer: KeyKind) -> Self {
        Self { issuer, ..self }
    }

    /// The same profile with another choice of violation.
    #[must_use]
    pub fn with_violations(self, violations: Violations) -> Self {
        Self { violations, ..self }
    }

    /// The same profile with another rule for the criticality of the
    /// policy extensions of its conforming draws. [`PolicyCriticality::Never`]
    /// lets a target that processes none of them (webpki) judge every
    /// other rule a certificate breaks; the configuration says
    /// `;policy-critical=off` then, and says nothing for the default.
    #[must_use]
    pub fn with_policy_criticality(self, policies: PolicyCriticality) -> Self {
        Self { policies, ..self }
    }
}

/// Signing times of the years `years`, on any day of their month, whole
/// seconds, shrinking to the first second of the first year. Years from
/// 2050 make a GeneralizedTime notAfter.
pub(super) fn signing_times(years: std::ops::RangeInclusive<u64>) -> impl Generator<Time> {
    times_of_years(years)
}

/// The validity of an [`Rfc5280`] certificate. Fifteen times in twenty it
/// is 1 to 825 days from a signing time of 2000 to 2060; one time in
/// twenty each, a period from a signing time of 1950 to 1999 (UTCTime
/// `YY` of 50 or more), a notAfter of 99991231235959Z, the one second from
/// the last UTCTime to the first GeneralizedTime, a period from 29
/// February of a leap year, and two [`validities`] times of 1950 to 9999.
fn rfc5280_validity(tc: &mut TestCase) -> Result<Validity, Stop> {
    let period = |tc: &mut TestCase, signing: Time| {
        let days = u32::try_from(integers(1..=825).draw(tc)?).map_err(|_| Stop::Invalid)?;
        Ok(Validity {
            not_before: signing,
            not_after: signing.add_days(days).map_err(|_| tc.reject())?,
        })
    };
    match integers(0..=19).draw(tc)? {
        0..=14 => {
            let signing = signing_times(2000..=2060).draw(tc)?;
            period(tc, signing)
        }
        15 => {
            let signing = signing_times(1950..=1999).draw(tc)?;
            period(tc, signing)
        }
        16 => Ok(Validity {
            not_before: signing_times(2000..=2060).draw(tc)?,
            not_after: no_expiration()?,
        }),
        17 => Ok(Validity {
            not_before: last_utc_time()?,
            not_after: first_generalized_time()?,
        }),
        18 => {
            let signing = leap_days().draw(tc)?;
            period(tc, signing)
        }
        _ => validities().draw(tc),
    }
}

impl Profile for Rfc5280 {
    fn id(&self) -> &'static str {
        RFC5280
    }

    fn config(&self) -> String {
        let mut config = config_string(RFC5280, self.subject, self.issuer, self.violations);
        if self.policies == PolicyCriticality::Never {
            config.push_str(";policy-critical=off");
        }
        config
    }

    fn generate(&self, tc: &mut TestCase, pool: &KeyPool) -> Result<Case, Stop> {
        let issuer_index = key_indices().draw(tc)?;
        let mut parts = tbs_parts_with(
            pool,
            self.subject,
            (self.issuer, issuer_index),
            self.policies,
        )
        .draw(tc)?;
        // The validity is mostly relative to a signing time of the case,
        // not the one tbs_parts drew, whose two times are unrelated.
        parts.tbs.validity = rfc5280_validity(tc)?.to_node();
        // No violation of the catalog changes which keys the parts name.
        let keys = (
            (self.subject, parts.subject_index),
            (self.issuer, parts.issuer_index),
        );
        let entries = catalog();
        let applicable: Vec<usize> = entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.fits(self.issuer, self.subject))
            .map(|(i, _)| i)
            .collect();
        let built = match pick_violation(tc, self.violations, &applicable, entries.len())? {
            Picked::Nothing => {
                let signer = parts
                    .issuer_signer(pool, self.issuer)
                    .map_err(|_| tc.reject())?;
                let certificate = sign_parts_node(tc, pool, self.issuer, &parts)?.0;
                Built::plain(certificate, &signer)
            }
            Picked::Entry(index) => {
                let entry = entries.get(index).ok_or_else(|| tc.reject())?;
                if !entry.fits(self.issuer, self.subject) {
                    return Err(tc.reject());
                }
                entry.build_case(tc, pool, self.issuer, parts)?
            }
            Picked::Encoding(only) => build_encoded(tc, pool, self.issuer, &parts, only)?,
        };
        make_case(&self.config(), pool, tc, built, keys)
    }

    fn check(&self, cert: &Node) -> Vec<Label> {
        check_certificate(cert)
    }
}

// Ed25519 is the one family every test can count on; without it there is no
// key to sign with.
#[cfg(all(test, feature = "ed25519"))]
mod tests {
    use super::*;
    use crate::asn1::{Limits, parse};
    use crate::engine::{Budget, Failure, RunConfig, StopReason, Tail, run};
    use crate::pki::encoding::has_encoding_deviation;
    use crate::pki::generate::tbs_parts;
    use crate::pki::testing::{facts, python_loads, python_reads};
    use crate::pki::{CHECKED, Signer};
    use std::collections::BTreeSet;

    #[test]
    fn options_name_the_profile_and_refuse_what_is_not_one() {
        let profile = profile_from_options("rfc5280", KeyKind::Ed25519, "never").unwrap();
        assert_eq!(
            profile.config(),
            "rfc5280;subject=ed25519;issuer=ed25519;violations=never"
        );
        let option =
            profile_from_options("rfc5280;policy-critical=off", KeyKind::Ed25519, "random");
        assert!(option.unwrap().config().ends_with(";policy-critical=off"));
        // The configuration is built from the options, so the message names
        // what was typed.
        for bad in ["nonsense", "rfc5280;"] {
            let error = profile_from_options(bad, KeyKind::Ed25519, "never").err();
            assert_eq!(
                error,
                Some(ConfigError::NotAProfile(bad.to_owned())),
                "{bad}"
            );
        }
        let error = profile_from_options("rfc5280", KeyKind::Ed25519, "sometimes").err();
        assert!(
            matches!(error, Some(ConfigError::Malformed(_))),
            "{error:?}"
        );
        let error = profile_from_options("rfc5280", KeyKind::Ed25519, "entry=100000").err();
        assert!(
            matches!(error, Some(ConfigError::EntryOutOfRange { .. })),
            "{error:?}"
        );
    }

    const SEEDS: u64 = 300;

    /// The seeds to run for `kind`: signing with ML-DSA and DSA takes tens of
    /// milliseconds in a debug build, so those get a third of them.
    fn seeds_for(kind: KeyKind) -> u64 {
        let slow = format!("{kind:?}");
        if slow.starts_with("MlDsa") || slow.starts_with("Dsa") {
            SEEDS / 3
        } else {
            SEEDS
        }
    }

    /// A key kind of each family the build has, which keeps the tests to
    /// kinds whose keys are cheap to make.
    fn kinds() -> Vec<KeyKind> {
        vec![
            KeyKind::Ed25519,
            #[cfg(feature = "ec")]
            KeyKind::Ecdsa(crate::pki::Curve::P256),
            #[cfg(feature = "ec")]
            KeyKind::Ecdsa(crate::pki::Curve::P384),
            #[cfg(feature = "ec")]
            KeyKind::Ecdsa(crate::pki::Curve::P521),
            #[cfg(feature = "rsa")]
            KeyKind::Rsa(2048),
            #[cfg(feature = "ml-dsa")]
            KeyKind::MlDsa(crate::pki::Level::L44),
            #[cfg(feature = "ml-dsa")]
            KeyKind::MlDsa(crate::pki::Level::L87),
            #[cfg(feature = "dsa")]
            KeyKind::Dsa,
        ]
    }

    fn case_of(profile: &Rfc5280, pool: &KeyPool, seed: u64) -> Result<Case, Stop> {
        profile.generate(&mut TestCase::random(seed, Budget::default()), pool)
    }

    fn tree(case: &Case) -> Node {
        parse(&case.der, Limits::default())
            .expect("parses")
            .to_node()
            .expect("one root")
    }

    fn ids(labels: &[Label]) -> BTreeSet<&'static str> {
        labels.iter().map(|l| l.id).collect()
    }

    fn claimed(case: &Case) -> BTreeSet<&'static str> {
        case.labels.iter().map(|(_, l)| l.id).collect()
    }

    #[test]
    fn rfc5280_validities_reach_every_form_and_stay_ordered() {
        let fields = |t: &Time| {
            let c = t.civil();
            (c.year, c.month, c.day, c.hour, c.minute, c.second)
        };
        let (mut nineteen, mut forever, mut boundary, mut leap, mut wide) =
            (false, false, false, false, false);
        for seed in 0..SEEDS {
            let v =
                rfc5280_validity(&mut TestCase::random(seed, Budget::default())).expect("draws");
            let (before, after) = (fields(&v.not_before), fields(&v.not_after));
            assert!(before <= after, "seed {seed}");
            nineteen |= before.0 < 2000;
            forever |= after == (9999, 12, 31, 23, 59, 59);
            boundary |= before == (2049, 12, 31, 23, 59, 59) && after == (2050, 1, 1, 0, 0, 0);
            leap |= (before.1, before.2) == (2, 29);
            wide |= after.0 > 2063 && after.0 < 9999;
        }
        assert!(nineteen && forever && boundary && leap && wide);
        let simplest = rfc5280_validity(&mut TestCase::replay(
            Vec::new(),
            Tail::Simplest,
            Budget::default(),
        ))
        .expect("draws");
        assert_eq!(fields(&simplest.not_before), (2000, 1, 1, 0, 0, 0));
        assert_eq!(fields(&simplest.not_after), (2000, 1, 2, 0, 0, 0));
    }

    /// A time violation of the catalog breaks its one rule and keeps
    /// notBefore no later than notAfter, except `utc-after-2049`, whose
    /// UTCTime reads a century early.
    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn a_time_violation_does_not_also_reverse_the_validity() {
        use crate::pki::catalog::{Apply, instant, validity_bound};

        let pool = KeyPool::new(1);
        let kind = KeyKind::Ed25519;
        for entry in catalog().iter().filter(|e| {
            e.label.id.starts_with("pki.time.") && e.label.id != "pki.time.utc-after-2049"
        }) {
            let Apply::Parts(apply) = entry.apply else {
                panic!("{} changes the parts", entry.label.id);
            };
            let mut applied = 0;
            for seed in 0..1000 {
                let mut tc = TestCase::random(seed, Budget::default());
                let issuer = key_indices().draw(&mut tc).expect("draws");
                let mut parts = tbs_parts(&pool, kind, (kind, issuer))
                    .draw(&mut tc)
                    .expect("draws");
                parts.tbs.validity = rfc5280_validity(&mut tc).expect("draws").to_node();
                if apply(&mut parts, &mut tc).is_err() {
                    continue;
                }
                applied += 1;
                let before = validity_bound(&parts, 0).expect("notBefore reads");
                let after = validity_bound(&parts, 1).expect("notAfter reads");
                assert!(
                    instant(&before) <= instant(&after),
                    "{} seed {seed}",
                    entry.label.id
                );
            }
            assert!(
                applied > 900,
                "{} applied {applied} of 1000",
                entry.label.id
            );
        }
    }

    fn conforming(kind: KeyKind) {
        let pool = KeyPool::new(1);
        let mut ders = Vec::new();
        let profile = Rfc5280::new(kind).with_violations(Violations::Never);
        for seed in 0..seeds_for(kind) {
            let case = case_of(&profile, &pool, seed).expect("generates");
            let at = format!("{kind:?} seed {seed}");
            assert!(case.labels.is_empty(), "{at}");
            assert_eq!(facts(&case.der), 0, "{at}");
            assert!(profile.check(&tree(&case)).is_empty(), "{at}");
            assert_eq!(case.profile, profile.config());
            assert_eq!(case.pool_seed, 1);
            ders.push(case.der);
        }
        let refs: Vec<&[u8]> = ders
            .iter()
            .map(Vec::as_slice)
            .filter(|der| python_reads(der))
            .collect();
        let skipped = ders.len() - refs.len();
        assert!(
            skipped * 5 <= ders.len(),
            "{kind:?}: python skips {skipped}"
        );
        match python_loads(&refs) {
            Some(result) => assert_eq!(result, Ok(refs.len()), "{kind:?}"),
            None => eprintln!("python3 cryptography is not available: skipped"),
        }
    }

    /// Regenerates `case` from itself: the profile of its configuration,
    /// its choices and the seed of its key pool.
    fn replayed(case: &Case) -> Case {
        let profile = profile_from_config(&case.profile).expect("a configuration");
        assert_eq!(profile.config(), case.profile);
        let pool = KeyPool::new(case.pool_seed);
        let mut tc = TestCase::replay(case.choices.clone(), Tail::Simplest, Budget::default());
        profile.generate(&mut tc, &pool).expect("replays")
    }

    #[test]
    fn a_case_names_the_keys_of_its_subject_and_its_issuer() {
        let pool = KeyPool::new(3);
        let profile = Rfc5280::new(KeyKind::Ed25519).with_violations(Violations::Never);
        for seed in 0..20 {
            let case = case_of(&profile, &pool, seed).expect("generates");
            let (kind, index) = case.subject;
            assert_eq!(kind, KeyKind::Ed25519);
            assert_eq!(case.issuer.0, KeyKind::Ed25519);
            let spki = pool
                .signer(kind, index)
                .expect("a key")
                .subject_public_key_info();
            let spki = encode(&spki, &EncodeLimits::default()).expect("encodes");
            assert!(
                case.der.windows(spki.len()).any(|w| w == spki),
                "seed {seed}: the subject's key is not in the certificate"
            );
        }
    }

    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn a_case_is_replayed_from_its_profile_configuration_alone() {
        let pool = KeyPool::new(5);
        let all = kinds();
        for (subject, issuer) in all.iter().zip(all.iter().rev()).take(4) {
            for violations in [
                Violations::Never,
                Violations::Random,
                Violations::Entry(3),
                Violations::Entry(catalog().len() - 1),
            ] {
                let profile = Rfc5280::new(*subject)
                    .with_issuer(*issuer)
                    .with_violations(violations);
                for seed in 0..4 {
                    let Ok(case) = case_of(&profile, &pool, seed) else {
                        continue;
                    };
                    assert!(
                        case.profile.starts_with("rfc5280;subject="),
                        "{}",
                        case.profile
                    );
                    assert_eq!(replayed(&case), case, "{} seed {seed}", case.profile);
                }
            }
        }
    }

    #[test]
    fn the_default_policy_criticality_is_not_in_the_configuration() {
        let profile = Rfc5280::new(KeyKind::Ed25519).with_violations(Violations::Never);
        let config = "rfc5280;subject=ed25519;issuer=ed25519;violations=never";
        assert_eq!(profile.config(), config);
        assert_eq!(
            profile
                .with_policy_criticality(PolicyCriticality::Never)
                .config(),
            format!("{config};policy-critical=off")
        );
        for text in [config, &format!("{config};policy-critical=off")] {
            let profile = profile_from_config(text).expect("valid");
            assert_eq!(profile.config(), text);
        }
    }

    /// Without the option a conforming certificate has a critical policy
    /// extension now and then; with `policy-critical=off` never, and it
    /// replays from its configuration.
    #[test]
    fn policy_critical_off_leaves_no_critical_policy_extension() {
        use crate::pki::has_critical_policy_extension;

        let pool = KeyPool::new(2);
        let kind = KeyKind::Ed25519;
        let drawn = Rfc5280::new(kind).with_violations(Violations::Never);
        let never = drawn.with_policy_criticality(PolicyCriticality::Never);
        let (mut critical_drawn, mut cases) = (0, 0);
        for seed in 0..SEEDS {
            let Ok(case) = case_of(&drawn, &pool, seed) else {
                continue;
            };
            cases += 1;
            critical_drawn += usize::from(has_critical_policy_extension(&case.der));
            let case = case_of(&never, &pool, seed).expect("generates");
            assert!(case.labels.is_empty(), "seed {seed}");
            assert!(!has_critical_policy_extension(&case.der), "seed {seed}");
            assert!(case.profile.ends_with(";policy-critical=off"));
            if seed % 20 == 0 {
                assert_eq!(replayed(&case), case, "seed {seed}");
            }
        }
        // That the default has something for the option to remove, not how
        // much.
        assert!(
            critical_drawn * 50 >= cases,
            "{critical_drawn} of {cases} cases"
        );
    }

    #[test]
    fn a_configuration_that_is_not_one_is_refused() {
        for config in [
            "rfc5280;subject=ed25519;issuer=ed25519;violations=never;policy-critical=on",
            "rfc5280;subject=ed25519;issuer=ed25519;violations=never;policy-critical=",
            "rfc5280;subject=ed25519;issuer=ed25519;violations=never;policy-critical=off;x=1",
            "rfc5280;subject=ed25519;policy-critical=off;issuer=ed25519;violations=never",
            "br-leaf;subject=ecdsa-p256;issuer=ecdsa-p256;violations=never;policy-critical=off",
            "",
            "rfc5280",
            "rfc5280;subject=ed25519;issuer=ed25519",
            "rfc5280;subject=ed25519;issuer=ed25519;violations=sometimes",
            "rfc5280;subject=ed25519;issuer=ed25519;violations=never;extra=1",
            "rfc5280;issuer=ed25519;subject=ed25519;violations=never",
            "x509;subject=ed25519;issuer=ed25519;violations=never",
            "rfc5280;subject=ed448;issuer=ed25519;violations=never",
            "rfc5280;subject=x25519;issuer=x25519;violations=never",
            "rfc5280;subject=ed25519;issuer=x448;violations=never",
            "rfc5280;subject=ed25519;issuer=ed25519;violations=entry=x",
        ] {
            assert!(profile_from_config(config).is_err(), "{config}");
        }
        let ranges = [
            ("rfc5280", "ed25519", catalog().len() + deviations().len()),
            #[cfg(feature = "ec")]
            (
                "br-leaf",
                "ecdsa-p256",
                br_catalog().len() + deviations().len(),
            ),
        ];
        for (id, kind, last) in ranges {
            let config =
                |n: usize| format!("{id};subject={kind};issuer={kind};violations=entry={n}");
            assert!(profile_from_config(&config(last - 1)).is_ok(), "{id}");
            assert_eq!(
                profile_from_config(&config(last)).err(),
                Some(ConfigError::EntryOutOfRange {
                    index: last,
                    count: last
                }),
                "{id}"
            );
        }
        assert_eq!(
            profile_from_config("rfc5280;subject=x25519;issuer=x25519;violations=never").err(),
            Some(ConfigError::NotASigner("x25519".to_owned()))
        );
        // A key that does not sign is the subject's only.
        let profile = Rfc5280::new(KeyKind::X448);
        assert_eq!(
            profile.config(),
            "rfc5280;subject=x448;issuer=ed25519;violations=random"
        );
        assert!(profile_from_config(&profile.config()).is_ok());
        let config = "rfc5280;subject=ed25519;issuer=ed25519;violations=entry=7";
        let profile = profile_from_config(config).expect("valid");
        assert_eq!(profile.config(), config);
        assert_eq!(profile.id(), RFC5280);
    }

    #[test]
    fn the_python_check_rejects_what_is_not_a_certificate() {
        // A check that never failed has not been tested.
        let good = {
            let pool = KeyPool::new(1);
            let profile = Rfc5280::new(kinds()[0]).with_violations(Violations::Never);
            case_of(&profile, &pool, 1).expect("generates").der
        };
        let mut truncated = good.clone();
        truncated.truncate(good.len() - 3);
        match python_loads(&[&good, &truncated]) {
            Some(result) => assert!(result.is_err(), "{result:?}"),
            None => eprintln!("python3 cryptography is not available: skipped"),
        }
    }

    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn the_issuer_key_may_be_of_another_kind_than_the_subjects() {
        let pool = KeyPool::new(1);
        let all = kinds();
        for (subject, issuer) in all.iter().zip(all.iter().rev()).take(4) {
            let profile = Rfc5280::new(*subject)
                .with_issuer(*issuer)
                .with_violations(Violations::Never);
            for seed in 0..20 {
                let case = case_of(&profile, &pool, seed).expect("generates");
                assert!(
                    case.labels.is_empty(),
                    "{subject:?} by {issuer:?} seed {seed}"
                );
                assert!(profile.check(&tree(&case)).is_empty());
            }
        }
    }

    #[test]
    fn validity_follows_a_signing_time_of_the_case_and_never_the_clock() {
        let pool = KeyPool::new(1);
        let profile = Rfc5280::new(kinds()[0]).with_violations(Violations::Never);
        let (mut utc, mut generalized) = (false, false);
        for seed in 0..SEEDS {
            let case = case_of(&profile, &pool, seed).expect("generates");
            let again = case_of(&profile, &pool, seed).expect("generates");
            assert_eq!(case, again, "seed {seed}: a case is a function of its seed");
            let cert = tree(&case);
            let crate::asn1::Body::Constructed(parts) = &cert.body else {
                panic!("a SEQUENCE");
            };
            let crate::asn1::Body::Constructed(tbs) = &parts[0].body else {
                panic!("a SEQUENCE");
            };
            let crate::asn1::Body::Constructed(times) = &tbs[4].body else {
                panic!("a SEQUENCE");
            };
            utc |= times[0].tag.number == 23 && times[1].tag.number == 23;
            generalized |= times[1].tag.number == 24;
            assert!(times[0].tag.number == 23 || times[0].tag.number == 24);
        }
        assert!(utc && generalized, "both time types come up");
    }

    /// Every entry, forced, on `seeds` seeds of keys of `kind`.
    /// The entries that would make the key of a subject that does not sign
    /// a CA's, or leave keyAgreement out of its keyUsage (RFC 8410 5).
    const NOT_FOR_SUBJECT_ONLY: &[&str] = &[
        "pki.basic-constraints.ca-not-critical",
        "pki.basic-constraints.pathlen-negative",
        "pki.basic-constraints.pathlen-without-key-cert-sign",
        "pki.key-usage.cert-sign-without-ca",
        "pki.name-constraints.empty",
        "pki.name-constraints.empty-subtrees",
        "pki.name-constraints.ip-bad-length",
        "pki.name-constraints.ip-host-bits-set",
        "pki.name-constraints.ip-mask-non-contiguous",
        "pki.name-constraints.maximum-present",
        "pki.name-constraints.minimum-non-zero",
        "pki.name-constraints.minimum-zero-explicit",
        "pki.name-constraints.not-critical",
        "pki.name.empty-subject-ca",
        "pki.ski.missing-in-ca",
    ];

    #[test]
    fn random_cases_of_keys_that_do_not_sign_keep_key_agreement_and_are_no_cas() {
        use crate::pki::KeyUsage;
        use crate::pki::tbs_view::{Decoded, ca_asserted, extension_list, key_usage};
        let pool = KeyPool::new(1);
        for &kind in KeyKind::SUBJECT_ONLY {
            let profile = Rfc5280::new(kind).with_violations(Violations::Random);
            let (mut cases, mut usages) = (0, 0);
            for seed in 0..400 {
                let Ok(case) = case_of(&profile, &pool, seed) else {
                    continue;
                };
                let at = format!("{kind:?} seed {seed}: {:?}", claimed(&case));
                // Trailing octets (an encoding deviation) leave no single root.
                let Some(certificate) = parse(&case.der, Limits::default())
                    .ok()
                    .and_then(|parsed| parsed.to_node())
                else {
                    continue;
                };
                let crate::asn1::Body::Constructed(children) = &certificate.body else {
                    continue;
                };
                let Some(extensions) = children.first().and_then(extension_list) else {
                    continue;
                };
                cases += 1;
                assert_ne!(ca_asserted(extensions), Some(true), "{at}");
                if let Decoded::Value(bits) = key_usage(extensions) {
                    usages += 1;
                    if !claimed(&case).contains("pki.key-usage.empty") {
                        assert_ne!(bits & KeyUsage::KEY_AGREEMENT.bits(), 0, "{at}");
                    }
                }
            }
            assert!(cases > 300 && usages > 50, "{kind:?}: {cases} {usages}");
        }
    }

    fn forced(kind: KeyKind, seeds: u64) {
        let pool = KeyPool::new(1);
        let mut refused = BTreeSet::new();
        'entries: for (index, entry) in catalog().iter().enumerate() {
            if !entry.fits(kind, kind) {
                continue;
            }
            let profile = Rfc5280::new(kind).with_violations(Violations::Entry(index));
            for seed in 0..seeds {
                let at = format!("{kind:?} {} seed {seed}", entry.label.id);
                let case = match case_of(&profile, &pool, seed) {
                    Ok(case) => case,
                    Err(_) if !kind.signs() => {
                        refused.insert(entry.label.id);
                        continue 'entries;
                    }
                    Err(e) => panic!("{at}: {e:?}"),
                };
                assert!(claimed(&case).contains(entry.label.id), "{at}");
                // The profile's own checker finds the certificate-level
                // labels, and only those the tree claims.
                let found = ids(&profile.check(&tree(&case)));
                let wanted: BTreeSet<&str> = claimed(&case)
                    .into_iter()
                    .filter(|id| CHECKED.contains(id))
                    .collect();
                assert_eq!(found, wanted, "{at}");
            }
        }
        let expected: BTreeSet<&str> = if kind.signs() {
            BTreeSet::new()
        } else {
            NOT_FOR_SUBJECT_ONLY.iter().copied().collect()
        };
        assert_eq!(refused, expected, "{kind:?}");
    }

    /// The engine runs 30 cases of keys of `kind`.
    fn engine(kind: KeyKind) {
        let pool = KeyPool::new(7);
        let profile = Rfc5280::new(kind).with_violations(Violations::Never);
        let cfg = RunConfig {
            seed: 11,
            max_cases: 30,
            ..RunConfig::default()
        };
        let report = run(
            &cfg,
            &|tc: &mut TestCase| profile.generate(tc, &pool),
            |case: &Case| {
                let fail = |what: &str| Failure {
                    message: format!("{what}: {case:?}"),
                    origin: what.to_owned(),
                };
                if facts(&case.der) != 0 {
                    return Err(fail("the reader found a fact"));
                }
                if !profile.check(&tree(case)).is_empty() {
                    return Err(fail("check found a label"));
                }
                if !case.labels.is_empty() {
                    return Err(fail("the tree has a label"));
                }
                Ok(())
            },
        );
        assert_eq!(report.stop_reason, StopReason::Completed, "{kind:?}");
        assert_eq!(report.cases_run, 30);
        assert_eq!(report.invalid + report.overrun, 0, "{kind:?}");
    }

    /// One module of tests per key family, each behind the feature of the
    /// family, so that the slow ones run in parallel and a failure names
    /// its family. The entries have only the kind of the key to depend on,
    /// so the first family gets many seeds and the others enough to show
    /// that none depends on it.
    macro_rules! per_family {
        ($($family:ident: $kind:expr, $seeds:expr $(, #[$cfg:meta])?;)+) => {$(
            $(#[$cfg])?
            mod $family {
                use super::*;

                #[test]
                #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
                fn conforming_certificates_load_in_python_and_have_no_label_fact_or_check() {
                    conforming($kind);
                }

                #[test]
                #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
                fn a_forced_violation_is_labeled_and_check_agrees_on_the_certificate_level() {
                    forced($kind, $seeds);
                }

                #[test]
                fn the_engine_runs_the_profile_and_a_conforming_case_passes_every_oracle() {
                    engine($kind);
                }
            }
        )+};
    }

    per_family! {
        ed25519: KeyKind::Ed25519, 6;
        p256: KeyKind::Ecdsa(crate::pki::Curve::P256), 2, #[cfg(feature = "ec")];
        p384: KeyKind::Ecdsa(crate::pki::Curve::P384), 2, #[cfg(feature = "ec")];
        p521: KeyKind::Ecdsa(crate::pki::Curve::P521), 2, #[cfg(feature = "ec")];
        rsa_2048: KeyKind::Rsa(2048), 2, #[cfg(feature = "rsa")];
        ml_dsa_44: KeyKind::MlDsa(crate::pki::Level::L44), 2, #[cfg(feature = "ml-dsa")];
        ml_dsa_87: KeyKind::MlDsa(crate::pki::Level::L87), 2, #[cfg(feature = "ml-dsa")];
        dsa: KeyKind::Dsa, 2, #[cfg(feature = "dsa")];
        x25519: KeyKind::X25519, 6;
        x448: KeyKind::X448, 6;
    }

    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn random_violations_come_up_and_every_claimed_rule_of_the_tree_is_checked() {
        let pool = KeyPool::new(7);
        let profile = Rfc5280::new(kinds()[0]);
        let seen = std::cell::RefCell::new(BTreeSet::new());
        let report = run(
            &RunConfig {
                max_cases: 2000,
                ..RunConfig::default()
            },
            &|tc: &mut TestCase| profile.generate(tc, &pool),
            |case: &Case| {
                seen.borrow_mut().extend(claimed(case));
                if has_encoding_deviation(&case.labels) {
                    return Ok(());
                }
                let wanted: BTreeSet<&str> = claimed(case)
                    .into_iter()
                    .filter(|id| CHECKED.contains(id))
                    .collect();
                let found = ids(&profile.check(&tree(case)));
                if found == wanted {
                    Ok(())
                } else {
                    Err(Failure {
                        message: format!("{found:?} != {wanted:?}"),
                        origin: "check disagrees".to_owned(),
                    })
                }
            },
        );
        assert_eq!(report.stop_reason, StopReason::Completed, "{report:?}");
        let seen = seen.into_inner();
        let labels: BTreeSet<&str> = catalog()
            .iter()
            .filter(|e| e.fits(kinds()[0], kinds()[0]))
            .map(|e| e.label.id)
            .collect();
        let missing: Vec<_> = labels.difference(&seen).collect();
        assert!(
            missing.len() < 5,
            "2000 cases never made {missing:?} of {}",
            labels.len()
        );
    }

    /// Runs the profile under the engine until a case has `label`, shrinks
    /// it, and returns the labels of the shrunk case.
    fn shrunk_labels(
        profile: &Rfc5280,
        pool: &KeyPool,
        label: &'static str,
    ) -> BTreeSet<&'static str> {
        let report = run(
            &RunConfig {
                seed: 3,
                max_cases: 20_000,
                ..RunConfig::default()
            },
            &|tc: &mut TestCase| profile.generate(tc, pool),
            |case: &Case| {
                // Another route to the label, an encoding deviation that
                // leaves nothing to read, is a different case.
                let claims = claimed(case);
                let refined = refinements(label).iter().any(|r| claims.contains(r));
                if claims.contains(label) && !refined && !has_encoding_deviation(&case.labels) {
                    Err(Failure {
                        message: format!("has {label}"),
                        origin: label.to_owned(),
                    })
                } else {
                    Ok(())
                }
            },
        );
        let failure = report
            .failure
            .unwrap_or_else(|| panic!("{label} never came up"));
        let mut tc = TestCase::replay(failure.case.choices, Tail::Simplest, Budget::default());
        claimed(&profile.generate(&mut tc, pool).expect("replays"))
    }

    /// The labels of other entries that carry `label` and say more: a case
    /// with one of them is a different violation.
    fn refinements(label: &str) -> &'static [&'static str] {
        match label {
            "pki.serial.too-long" => &["pki.serial.sign-octet-at-limit"],
            _ => &[],
        }
    }

    /// The labels besides its own that an entry's simplest certificate
    /// carries, because the rule it breaks implies them.
    fn implied(label: &str) -> &'static [&'static str] {
        match label {
            "pki.serial.zero" => &["pki.serial.non-positive"],
            "pki.serial.sign-octet-at-limit" => &["pki.serial.too-long"],
            "pki.unique-id.v1" => &["pki.unique-id.present"],
            "pki.signature.algorithm-not-signer" => &["pki.algorithm.mismatch"],
            "pki.algorithm.pss-params-mismatch" => &["pki.signature.algorithm-not-signer"],
            "pki.crl-dp.relative-name-with-multiple-issuers" => &["pki.crl-dp.relative-name"],
            "pki.name.printable-outside-alphabet" => &["asn1.string.outside-alphabet"],
            _ => &[],
        }
    }

    #[test]
    fn every_entry_on_the_simplest_certificate_carries_only_its_own_labels() {
        let pool = KeyPool::new(1);
        for (index, entry) in catalog().iter().enumerate() {
            if !entry.fits(KeyKind::Ed25519, KeyKind::Ed25519) {
                continue;
            }
            let profile = Rfc5280::new(KeyKind::Ed25519).with_violations(Violations::Entry(index));
            let mut tc = TestCase::replay(Vec::new(), Tail::Simplest, Budget::default());
            let case = profile.generate(&mut tc, &pool).expect("generates");
            let mut want: BTreeSet<&str> = BTreeSet::from([entry.label.id]);
            want.extend(implied(entry.label.id));
            assert_eq!(claimed(&case), want, "{}", entry.label.id);
        }
    }

    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn a_failing_violation_shrinks_to_a_certificate_with_only_that_violation() {
        let pool = KeyPool::new(7);
        let profile = Rfc5280::new(KeyKind::Ed25519);
        for label in [
            "pki.aia.empty",
            "pki.key-usage.cert-sign-without-ca",
            "pki.serial.too-long",
            "pki.aki.missing",
        ] {
            let labels = shrunk_labels(&profile, &pool, label);
            let mut want = BTreeSet::from([label]);
            want.extend(implied(label));
            assert_eq!(labels, want, "{label}");
        }
    }
}
