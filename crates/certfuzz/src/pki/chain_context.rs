// SPDX-License-Identifier: Apache-2.0
//! The validation context of a chain case (design 0007 section 3).
//!
//! Owns what a validator is asked besides the certificates: the time, the
//! purpose, the peer name, a depth limit and the policy inputs, and the
//! generator that draws them. `pki` cannot name the contract's
//! `PathContext`, so these types mirror it and `diff::path_context` maps
//! them. It must not contain the edge defects or reachability.

use super::alt_name::GeneralName;
use crate::engine::{Generator, Stop, TestCase, booleans, integers, vec};

/// What the chain must be valid for (RFC 5280 4.2.1.12).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    /// TLS server authentication.
    ServerAuth,
    /// TLS client authentication.
    ClientAuth,
    /// Any purpose: no extended key usage restriction.
    Any,
}

/// A name the leaf certificate is checked against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeerName {
    /// A DNS name as ASCII octets.
    Dns(Vec<u8>),
    /// An IP address: 4 or 16 octets.
    Ip(Vec<u8>),
    /// An rfc822Name as ASCII octets.
    Email(Vec<u8>),
}

impl PeerName {
    /// The subjectAltName entry that names the same thing.
    pub(super) fn general_name(&self) -> GeneralName {
        match self {
            Self::Dns(name) => GeneralName::Dns(name.clone()),
            Self::Ip(address) => GeneralName::Ip(address.clone()),
            Self::Email(mailbox) => GeneralName::Rfc822(mailbox.clone()),
        }
    }
}

/// The certificate policy inputs of RFC 5280 6.1.1 (c) to (g).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PolicyInput {
    /// user-initial-policy-set as OID content octets; empty is anyPolicy.
    pub initial: Vec<Vec<u8>>,
    /// initial-explicit-policy.
    pub explicit: bool,
    /// initial-any-policy-inhibit.
    pub inhibit_any: bool,
    /// initial-policy-mapping-inhibit.
    pub inhibit_map: bool,
}

/// What a validator is asked besides the certificates. Every field but the
/// time is optional and shrinks to `None`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainContext {
    /// The validation time in seconds since the Unix epoch.
    pub time: i64,
    /// The purpose the chain must be valid for.
    pub purpose: Option<Purpose>,
    /// The name the leaf must match.
    pub peer_name: Option<PeerName>,
    /// The most intermediates the chain may have, not counting a
    /// self-issued one (RFC 5280 6.1.4 (l)).
    pub max_depth: Option<u8>,
    /// The policy inputs.
    pub policy: Option<PolicyInput>,
}

/// The names of the leaf's subjectAltName: one DNS name, and an IP address
/// if `with_ip`.
pub(super) fn leaf_names(with_ip: bool) -> Vec<PeerName> {
    let mut names = vec![PeerName::Dns(LEAF_DNS.to_vec())];
    if with_ip {
        names.push(PeerName::Ip(LEAF_IP.to_vec()));
    }
    names
}

/// The names of a leaf certificate: what its subjectAltName holds, and
/// where the DNS name is if not there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct LeafForm {
    /// The names a context can ask for, in the order of the
    /// subjectAltName: DNS, IPv4, IPv6, email.
    pub(super) names: Vec<PeerName>,
    /// A uniformResourceIdentifier, the last name of the subjectAltName: no
    /// context asks for one.
    pub(super) uri: Option<Vec<u8>>,
    /// The DNS name is the commonName of the subject only, not in a
    /// subjectAltName (which then has the other names, or is absent): the
    /// form that a validator that falls back to the commonName reads.
    pub(super) cn_only: bool,
}

/// Which kinds of name a leaf's subjectAltName holds, which decides the
/// defects that need one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct LeafKinds {
    pub(super) dns: bool,
    pub(super) ip: bool,
    pub(super) email: bool,
    pub(super) uri: bool,
    /// The DNS name is only the commonName of the subject.
    pub(super) cn_dns: bool,
}

impl LeafKinds {
    /// A leaf with a dNSName only.
    #[cfg(all(test, feature = "ed25519"))]
    pub(super) const DNS: Self = Self {
        dns: true,
        ip: false,
        email: false,
        uri: false,
        cn_dns: false,
    };
}

impl LeafForm {
    /// The kinds of name the leaf's subjectAltName holds.
    pub(super) fn kinds(&self) -> LeafKinds {
        let has = |kind: fn(&PeerName) -> bool| self.names.iter().any(kind);
        LeafKinds {
            dns: has(|n| matches!(n, PeerName::Dns(_))),
            ip: has(|n| matches!(n, PeerName::Ip(_))),
            email: has(|n| matches!(n, PeerName::Email(_))),
            uri: self.uri.is_some(),
            cn_dns: self.cn_only,
        }
    }

    /// A leaf of the DNS name, and the IPv4 address if `with_ip`.
    pub(super) fn plain(with_ip: bool) -> Self {
        Self {
            names: leaf_names(with_ip),
            uri: None,
            cn_only: false,
        }
    }

    /// The names of a leaf drawn from `tc` whose IPv4 address is `with_ip`.
    /// Every other name is a draw whose smallest value leaves it out.
    ///
    /// # Errors
    ///
    /// [`Stop`] if the case ends.
    pub(super) fn draw(tc: &mut TestCase, with_ip: bool) -> Result<Self, Stop> {
        let mut form = Self::plain(with_ip);
        if present(tc, EXTRA_NAME_ONE_IN)? {
            form.names.push(PeerName::Ip(LEAF_IPV6.to_vec()));
        }
        if present(tc, EXTRA_NAME_ONE_IN)? {
            form.names.push(PeerName::Email(LEAF_EMAIL.to_vec()));
        }
        if present(tc, EXTRA_NAME_ONE_IN)? {
            form.uri = Some(LEAF_URI.to_vec());
        }
        if present(tc, CN_ONLY_ONE_IN)? {
            form.names.retain(|n| !matches!(n, PeerName::Dns(_)));
            form.cn_only = true;
        }
        Ok(form)
    }
}

/// The DNS name of the leaf.
pub(super) const LEAF_DNS: &[u8] = b"leaf.example.com";
/// The domain that a name-constraints defect excludes.
pub(super) const EXCLUDED_DNS: &str = "example.com";
/// A name that is not in the SAN of the leaf.
const OTHER_DNS: &[u8] = b"other.example.net";
const OTHER_IP: [u8; 4] = [192, 0, 2, 99];
/// The IP address of the leaf.
const LEAF_IP: [u8; 4] = [192, 0, 2, 1];
/// The IPv6 address of the leaf, in the documentation prefix of RFC 3849.
const LEAF_IPV6: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const OTHER_IPV6: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 99];
/// The mailbox of the leaf: a host in the leaf's domain.
const LEAF_EMAIL: &[u8] = b"user@leaf.example.com";
const OTHER_EMAIL: &[u8] = b"other@example.net";
/// The URI of the leaf: its host is the leaf's DNS name.
const LEAF_URI: &[u8] = b"https://leaf.example.com/";

/// A peer name that the leaf's SAN does not hold, of the kind of `like`.
pub(super) fn mismatching(like: Option<&PeerName>) -> PeerName {
    match like {
        Some(PeerName::Ip(address)) if address.len() == 16 => PeerName::Ip(OTHER_IPV6.to_vec()),
        Some(PeerName::Ip(_)) => PeerName::Ip(OTHER_IP.to_vec()),
        Some(PeerName::Email(_)) => PeerName::Email(OTHER_EMAIL.to_vec()),
        _ => PeerName::Dns(OTHER_DNS.to_vec()),
    }
}

/// Policy OIDs a context can ask for: anyPolicy and 1.3.6.1.4.1.32473.2,
/// under the documentation arc of RFC 5612 that the generated certificates
/// use (`generate::OPAQUE_EXTENSION` is .1 of it), which no one can be
/// assigned, and, for a chain whose certificates assert it, the
/// domain-validated policy 2.23.140.1.2.1, so that a set without anyPolicy
/// can be met.
pub(super) const POLICY_OIDS: [&[u8]; 3] = [
    &[0x55, 0x1d, 0x20, 0x00],
    &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x81, 0xfd, 0x59, 0x02],
    &[0x67, 0x81, 0x0c, 0x01, 0x02, 0x01],
];

/// How many of [`POLICY_OIDS`] a chain of minimal certificates draws from:
/// they assert no policy.
pub(super) const MINIMAL_POLICY_OIDS: usize = 2;

/// The most days after the signing time that a validation time is drawn
/// for a chain of minimal certificates: inside the validity of every one.
pub(super) const TIME_DAYS_MAX: u64 = 364;

/// The deepest `max_depth` drawn.
const MAX_DEPTH_DRAWN: u64 = 6;

/// How rarely each optional item of a context is drawn: one case in this
/// many. Every item gates a target that does not declare its feature, so a
/// target with few path features would otherwise see few cases; with these
/// weights more than half of the contexts ask for none of them.
const PURPOSE_ONE_IN: u64 = 7;
const PEER_NAME_ONE_IN: u64 = 7;
const MAX_DEPTH_ONE_IN: u64 = 10;
const POLICY_ONE_IN: u64 = 10;
/// How rarely each of the leaf's extra names (an IPv6 address, a mailbox, a
/// URI) is drawn, and its DNS name only in the commonName.
const EXTRA_NAME_ONE_IN: u64 = 4;
const CN_ONLY_ONE_IN: u64 = 6;

/// Whether an optional item is drawn: true for one value of `one_in`, the
/// largest, so the simplest draw leaves it out.
fn present(tc: &mut TestCase, one_in: u64) -> Result<bool, Stop> {
    let last = one_in.saturating_sub(1);
    Ok(integers(0..=last).draw(tc)? == last)
}

/// A context drawn from `tc` for a chain signed at `signing` whose leaf has
/// the SAN names `names`. Every option is a draw whose smallest value is
/// "not set", and the time is the signing time at its smallest and
/// `days_max` days after it at most, which is inside the validity of every
/// certificate. The user-initial-policy-set is drawn from the first
/// `policies` of [`POLICY_OIDS`].
///
/// # Errors
///
/// [`Stop`] if the case ends.
pub(super) fn draw_context(
    tc: &mut TestCase,
    signing: i64,
    days_max: u64,
    names: &[PeerName],
    policies: usize,
) -> Result<ChainContext, Stop> {
    let last =
        u64::try_from(policies.clamp(1, POLICY_OIDS.len()) - 1).map_err(|_| Stop::Invalid)?;
    let days = integers(0..=days_max).draw(tc)?;
    let days = i64::try_from(days).map_err(|_| Stop::Invalid)?;
    let purpose = if present(tc, PURPOSE_ONE_IN)? {
        Some(match integers(0..=2).draw(tc)? {
            0 => Purpose::ServerAuth,
            1 => Purpose::ClientAuth,
            _ => Purpose::Any,
        })
    } else {
        None
    };
    let peer_name = match names.len().checked_sub(1) {
        Some(last) if present(tc, PEER_NAME_ONE_IN)? => {
            let last = u64::try_from(last).map_err(|_| Stop::Invalid)?;
            let at = usize::try_from(integers(0..=last).draw(tc)?).map_err(|_| Stop::Invalid)?;
            names.get(at).cloned()
        }
        _ => None,
    };
    let max_depth = if present(tc, MAX_DEPTH_ONE_IN)? {
        Some(u8::try_from(integers(0..=MAX_DEPTH_DRAWN).draw(tc)?).map_err(|_| Stop::Invalid)?)
    } else {
        None
    };
    let policy = if present(tc, POLICY_ONE_IN)? {
        let initial = vec(0..=2, |tc: &mut TestCase| {
            let pick = usize::try_from(integers(0..=last).draw(tc)?).map_err(|_| Stop::Invalid)?;
            POLICY_OIDS
                .get(pick)
                .map(|oid| oid.to_vec())
                .ok_or(Stop::Invalid)
        })
        .draw(tc)?;
        Some(PolicyInput {
            initial,
            explicit: booleans().draw(tc)?,
            inhibit_any: booleans().draw(tc)?,
            inhibit_map: booleans().draw(tc)?,
        })
    } else {
        None
    };
    Ok(ChainContext {
        time: signing + days * 86_400,
        purpose,
        peer_name,
        max_depth,
        policy,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asn1::{EncodeLimits, encode, oid};
    use crate::engine::Budget;

    /// More than half of the drawn contexts set no optional item, and each
    /// item is still drawn.
    #[test]
    fn most_contexts_ask_for_no_optional_item() {
        let names = leaf_names(true);
        let (mut bare, mut seen) = (0, [0usize; 4]);
        let runs = 4000;
        for seed in 0..runs {
            let mut tc = TestCase::random(seed, Budget::default());
            let c = draw_context(&mut tc, 0, TIME_DAYS_MAX, &names, MINIMAL_POLICY_OIDS)
                .expect("draws");
            let set = [
                c.purpose.is_some(),
                c.peer_name.is_some(),
                c.max_depth.is_some(),
                c.policy.is_some(),
            ];
            bare += usize::from(set.iter().all(|s| !s));
            for (count, s) in seen.iter_mut().zip(set) {
                *count += usize::from(s);
            }
        }
        eprintln!("no item: {bare} of {runs}; purpose, peer name, depth, policy: {seen:?}");
        assert!(
            bare * 2 > usize::try_from(runs).expect("fits"),
            "{bare} of {runs}"
        );
        assert!(seen.iter().all(|&n| n > 200), "{seen:?}");
    }

    #[test]
    fn the_private_policy_is_under_the_documentation_arc() {
        let der = encode(
            &oid(&[1, 3, 6, 1, 4, 1, 32473, 2]),
            &EncodeLimits::default(),
        )
        .expect("encodes");
        assert_eq!(der.get(2..), Some(POLICY_OIDS[1]));
    }

    #[test]
    fn the_third_policy_is_the_domain_validated_one_the_br_certificates_assert() {
        let der = encode(
            &oid(crate::pki::br_rules::DOMAIN_VALIDATED),
            &EncodeLimits::default(),
        )
        .expect("encodes");
        assert_eq!(der.get(2..), Some(POLICY_OIDS[2]));
    }
}
