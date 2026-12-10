// SPDX-License-Identifier: Apache-2.0
//! The name constraints as each library applies them (design 0010
//! increment 8): RFC 5280 4.2.1.10 and 6.1.3 (b), (c) over the facts of
//! [`NameScan`], with the deviations of the libraries as named
//! [`PathClass`]es.
//!
//! Owns what a library does with a pair of a CA's subtrees and the names of
//! a certificate below it, and the reject texts of its own refusals. It
//! must not contain how the names are matched against a subtree (`pki`
//! does), the search of a library, or the classes' explanation of a
//! verdict.
//!
//! The citations are to the sources pinned in `adapters/` and to rustls-webpki
//! 0.103.17:
//!
//! - BoringSSL 0.20261105.0, `crypto/x509/v3_ncons.cc` `nc_match_single`
//!   knows directoryName, dNSName, rfc822Name and URI and answers
//!   `X509_V_ERR_UNSUPPORTED_CONSTRAINT_TYPE` ("unsupported name constraint
//!   type") for an iPAddress subtree that an iPAddress name meets, a
//!   permitted or an excluded one: [`PathClass::NameConstraintsFailClosed`].
//!   `x509_vfy.cc` `check_name_constraints` leaves a self-issued certificate
//!   out (not the leaf), applies the constraints of the trust anchor, and,
//!   with any constraints met and a leaf with no subjectAltName,
//!   answers `X509_V_ERR_NAME_CONSTRAINTS_WITHOUT_SANS` for a leaf whose
//!   commonName looks like a host name ([`PathClass::NameConstraintsWithoutSan`]).
//!   AWS-LC FIPS 3.6.0 (`x509_vfy.c` `reject_dns_name_in_common_name`)
//!   still has that refusal; AWS-LC 5.12.0 and 5.15.0 do not.
//! - OpenSSL 3.5.9 and AWS-LC 5.15.0, `crypto/x509/v3_ncons.c` and
//!   `x509_vfy.c`: every kind is matched, a self-issued certificate is left
//!   out but the leaf, the anchor's constraints apply, and the commonName
//!   is matched only without `X509_CHECK_FLAG_NEVER_CHECK_SUBJECT`, which
//!   the shim sets.
//! - rustls-webpki 0.103.17, `verify_cert.rs`
//!   `check_signed_chain_name_constraints` and `subject_name/mod.rs`
//!   `check_name_constraints`: for each CA from the anchor down (the anchor's
//!   constraints included), every certificate below it, a self-issued one
//!   too ([`PathClass::NameConstraintsSelfIssued`]); only the subjectAltName
//!   is read, and a directoryName is presented for every certificate,
//!   whatever its subject. A directoryName subtree (permitted or excluded)
//!   is refused outright, as is a URI subtree for a URI name and an
//!   rfc822Name subtree for an rfc822Name name ([`PathClass::NameConstraintsFailClosed`]).
//!   Every refusal is `NameConstraintViolation`.

use super::{Family, PathClass, Reason, label_reasons};
use crate::pki::{NameKinds, NameScan};
use certfuzz_adapter::{Feature, RejectClass};

/// What a target does with the name constraints of a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct NameRules {
    /// The kinds of name the target does not enforce (the feature
    /// undeclared): a subtree of one that a name of the kind meets is
    /// refused.
    fail_closed: NameKinds,
    /// The target presents a directoryName for every certificate, so that
    /// a directoryName subtree is met even by a certificate without a
    /// subject.
    dn_always_presented: bool,
    /// A self-issued certificate that is not the leaf is left out of the
    /// check, as RFC 5280 6.1.3 (b) says.
    self_issued_exempt: bool,
    /// The constraints of the trust anchor's certificate apply, which RFC
    /// 5280 6.1.1 takes from its input.
    anchor_constraints: bool,
    /// The leaf with no subjectAltName and a host name for a commonName is
    /// refused when any constraints were met.
    cn_needs_san: bool,
    family: Family,
}

/// What a target says of the name constraints of one path.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct NameVerdict {
    /// The target refuses the path for its names.
    pub(super) refused: bool,
    /// The ids of the rules of 4.2.1.10 it refuses a name for.
    pub(super) rules: Vec<&'static str>,
    /// The texts of its refusals of its own, which no rule gives.
    pub(super) texts: Vec<&'static [&'static str]>,
    /// Why its verdict differs from RFC 5280's, if it does.
    pub(super) causes: Vec<PathClass>,
}

impl NameVerdict {
    /// The rejects the target may give for it.
    pub(super) fn reasons(&self) -> Vec<Reason> {
        let mut reasons: Vec<Reason> = self.rules.iter().flat_map(|id| label_reasons(id)).collect();
        reasons.extend(
            self.texts
                .iter()
                .map(|texts| Reason::texts(RejectClass::Path, texts)),
        );
        reasons
    }
}

const BORING_CLOSED: &[&str] = &["unsupported name constraint type"];
const BORING_WITHOUT_SAN: &[&str] = &["Issuer has name constraints but leaf has no SANs"];
const WEBPKI_CLOSED: &[&str] = &["NameConstraintViolation"];

impl NameRules {
    /// The rules of the target `name` (its handshake name: AWS-LC FIPS 3.6
    /// differs from the other aws-lc versions) that declares `caps`; RFC
    /// 5280's where nothing is known.
    pub(super) fn of(name: &str, family: Family, caps: &certfuzz_adapter::Capabilities) -> Self {
        let webpki = family == Family::Webpki;
        Self {
            fail_closed: NameKinds {
                dns: !caps.has(Feature::NameConstraintsDns),
                email: !caps.has(Feature::NameConstraintsEmail),
                uri: !caps.has(Feature::NameConstraintsUri),
                ip: !caps.has(Feature::NameConstraintsIp),
                dn: !caps.has(Feature::NameConstraintsDn),
            },
            dn_always_presented: webpki,
            self_issued_exempt: !webpki,
            anchor_constraints: family != Family::Bc,
            cn_needs_san: matches!(name, "boringssl" | "aws-lc-fips-3.6"),
            family,
        }
    }

    /// webpki's rules, which declares dNSName and iPAddress constraints.
    pub(super) fn webpki() -> Self {
        Self {
            fail_closed: NameKinds {
                dns: false,
                email: true,
                uri: true,
                ip: false,
                dn: true,
            },
            dn_always_presented: true,
            self_issued_exempt: false,
            anchor_constraints: true,
            cn_needs_san: false,
            family: Family::Webpki,
        }
    }

    /// The text of a fail-closed refusal.
    fn closed_text(&self) -> &'static [&'static str] {
        match self.family {
            Family::Webpki => WEBPKI_CLOSED,
            _ => BORING_CLOSED,
        }
    }

    /// Whether a CA's subtrees and a certificate's names, as `pair`, meet in
    /// a kind the target does not enforce.
    fn closed(&self, holder: NameKinds, below: NameKinds) -> bool {
        let met = |fail: bool, holder: bool, below: bool| fail && holder && below;
        met(self.fail_closed.dns, holder.dns, below.dns)
            || met(self.fail_closed.email, holder.email, below.email)
            || met(self.fail_closed.uri, holder.uri, below.uri)
            || met(self.fail_closed.ip, holder.ip, below.ip)
            || met(
                self.fail_closed.dn,
                holder.dn,
                below.dn || self.dn_always_presented,
            )
    }

    /// Whether a CA's subtrees and a certificate's names meet in a kind the
    /// target matches.
    fn open_met(&self, holder: NameKinds, below: NameKinds) -> bool {
        let met = |fail: bool, holder: bool, below: bool| !fail && holder && below;
        met(self.fail_closed.dns, holder.dns, below.dns)
            || met(self.fail_closed.email, holder.email, below.email)
            || met(self.fail_closed.uri, holder.uri, below.uri)
            || met(self.fail_closed.ip, holder.ip, below.ip)
            || met(
                self.fail_closed.dn,
                holder.dn,
                below.dn || self.dn_always_presented,
            )
    }

    /// What the target says of the path whose facts are `scan` (its
    /// trust anchor is at `anchor`).
    pub(super) fn judge(&self, scan: &NameScan, anchor: usize) -> NameVerdict {
        let mut verdict = NameVerdict::default();
        let mut met = false;
        let mut rfc_refused = false;
        for pair in &scan.pairs {
            let at_anchor = pair.holder == anchor;
            let rfc = !at_anchor && !pair.exempt && !pair.blocks.is_empty();
            rfc_refused |= rfc;
            if at_anchor && !self.anchor_constraints {
                continue;
            }
            met |= pair.below == 0;
            if pair.exempt && self.self_issued_exempt {
                continue;
            }
            let closed = self.closed(pair.holder_kinds, pair.below_kinds);
            if !closed && pair.blocks.is_empty() {
                continue;
            }
            verdict.refused = true;
            // BoringSSL checks the subject DN and then the subjectAltName
            // and gives the text of the first refusal, so a CA with both an
            // unmatched kind and a blocking subtree (the subtrees of every
            // kind that a nameConstraints violation writes) is refused with
            // either; the reasons of a CA, and of the CAs, are a union.
            if closed {
                verdict.texts.push(self.closed_text());
            }
            // A subtree of a kind the target does not match is never
            // evaluated, so a blocking rule is a reason only where the CA
            // and the names below it meet in a kind the target matches.
            if !closed || self.open_met(pair.holder_kinds, pair.below_kinds) {
                verdict.rules.extend(pair.blocks.iter().map(|l| l.id));
            }
            if !rfc {
                if closed {
                    verdict.causes.push(PathClass::NameConstraintsFailClosed);
                }
                if pair.exempt {
                    verdict.causes.push(PathClass::NameConstraintsSelfIssued);
                }
                if at_anchor {
                    verdict.causes.push(PathClass::NameConstraintsAnchor);
                }
            }
        }
        if self.cn_needs_san && met && scan.leaf_cn_without_san {
            verdict.refused = true;
            verdict.texts.push(BORING_WITHOUT_SAN);
            if !rfc_refused {
                verdict.causes.push(PathClass::NameConstraintsWithoutSan);
            }
        }
        verdict.rules.sort_unstable();
        verdict.rules.dedup();
        verdict.texts.sort_unstable();
        verdict.texts.dedup();
        verdict.causes.sort_unstable();
        verdict.causes.dedup();
        verdict
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pki::{NAME_CONSTRAINTS_EXCLUDE, NamePair};
    use certfuzz_adapter::Capabilities;

    fn caps(features: &[Feature]) -> Capabilities {
        let mut caps = Capabilities::default();
        caps.features.extend(features.iter().copied());
        caps
    }

    const ALL: [Feature; 5] = [
        Feature::NameConstraintsDns,
        Feature::NameConstraintsIp,
        Feature::NameConstraintsEmail,
        Feature::NameConstraintsDn,
        Feature::NameConstraintsUri,
    ];

    fn boringssl() -> NameRules {
        NameRules::of(
            "boringssl",
            Family::Ossl,
            &caps(&[
                Feature::NameConstraintsDns,
                Feature::NameConstraintsEmail,
                Feature::NameConstraintsDn,
                Feature::NameConstraintsUri,
            ]),
        )
    }

    fn openssl() -> NameRules {
        NameRules::of("openssl", Family::Ossl, &caps(&ALL))
    }

    fn only(dns: bool, email: bool, uri: bool, ip: bool, dn: bool) -> NameKinds {
        NameKinds {
            dns,
            email,
            uri,
            ip,
            dn,
        }
    }

    /// The CA at 1 over the leaf at 0 in a path whose anchor is 2.
    fn pair(holder: NameKinds, below: NameKinds, blocks: bool) -> NamePair {
        NamePair {
            holder: 1,
            below: 0,
            exempt: false,
            holder_kinds: holder,
            below_kinds: below,
            blocks: if blocks {
                vec![crate::pki::NAME_CONSTRAINTS_EXCLUDE]
            } else {
                Vec::new()
            },
        }
    }

    fn scan(pairs: Vec<NamePair>) -> NameScan {
        NameScan {
            pairs,
            leaf_cn_without_san: false,
        }
    }

    #[test]
    fn a_kind_the_target_declares_is_matched_and_one_it_does_not_is_refused_when_met() {
        let ip = only(false, false, false, true, false);
        let dns = only(true, false, false, false, false);
        // BoringSSL has no iPAddress matching: any subtree meeting a name
        // of the kind is refused, and by its own text.
        let met = boringssl().judge(&scan(vec![pair(ip, ip, false)]), 2);
        assert!(met.refused);
        assert_eq!(met.texts, [BORING_CLOSED]);
        assert_eq!(met.causes, [PathClass::NameConstraintsFailClosed]);
        // A subtree of the kind and no name of it, or a name and subtrees
        // of another kind, are not met.
        assert!(
            !boringssl()
                .judge(&scan(vec![pair(ip, dns, false)]), 2)
                .refused
        );
        assert!(
            !boringssl()
                .judge(&scan(vec![pair(dns, ip, false)]), 2)
                .refused
        );
        // OpenSSL declares the kind, so the rule decides.
        assert!(!openssl().judge(&scan(vec![pair(ip, ip, false)]), 2).refused);
        let broken = openssl().judge(&scan(vec![pair(ip, ip, true)]), 2);
        assert_eq!(
            (broken.refused, broken.rules, broken.causes),
            (true, vec![NAME_CONSTRAINTS_EXCLUDE.id], Vec::new())
        );
        // A refusal RFC 5280 gives too has no cause. With subtrees of the
        // unmatched kind only, the rule is never evaluated: the text is the
        // target's.
        let closed_only = boringssl().judge(&scan(vec![pair(ip, ip, true)]), 2);
        assert_eq!(
            (closed_only.refused, closed_only.causes, closed_only.rules),
            (true, Vec::new(), Vec::new())
        );
        // BoringSSL checks the subject DN before the subjectAltName, so a
        // CA with subtrees of a kind it matches and of one it does not (a
        // nameConstraints that a violation writes) is refused with either
        // reason.
        let dns_ip = only(true, false, false, true, false);
        let both = boringssl().judge(&scan(vec![pair(dns_ip, dns_ip, true)]), 2);
        assert_eq!(
            (both.refused, both.causes, both.rules, both.texts),
            (
                true,
                Vec::new(),
                vec![NAME_CONSTRAINTS_EXCLUDE.id],
                vec![BORING_CLOSED]
            )
        );
    }

    #[test]
    fn webpki_presents_a_directory_name_for_every_certificate() {
        let rules = NameRules::webpki();
        let dn = only(false, false, false, false, true);
        // No subject name of the certificate, and still met.
        let verdict = rules.judge(&scan(vec![pair(dn, NameKinds::default(), false)]), 2);
        assert!(verdict.refused);
        assert_eq!(verdict.texts, [WEBPKI_CLOSED]);
        assert!(
            !openssl()
                .judge(&scan(vec![pair(dn, NameKinds::default(), false)]), 2)
                .refused
        );
        // Email and URI names are met by a subtree of their kind; a DNS
        // and an IP subtree are matched.
        let email = only(false, true, false, false, false);
        assert!(
            rules
                .judge(&scan(vec![pair(email, email, false)]), 2)
                .refused
        );
        let dns = only(true, false, false, false, false);
        assert!(!rules.judge(&scan(vec![pair(dns, dns, false)]), 2).refused);
        let ip = only(false, false, false, true, false);
        assert!(!rules.judge(&scan(vec![pair(ip, ip, false)]), 2).refused);
    }

    #[test]
    fn webpki_applies_the_constraints_to_a_self_issued_certificate() {
        let dns = only(true, false, false, false, false);
        let mut exempt = pair(dns, dns, true);
        exempt.below = 1;
        exempt.holder = 2;
        exempt.exempt = true;
        let scan = scan(vec![exempt]);
        let webpki = NameRules::webpki().judge(&scan, 3);
        assert!(webpki.refused);
        assert_eq!(webpki.causes, [PathClass::NameConstraintsSelfIssued]);
        assert!(!openssl().judge(&scan, 3).refused);
    }

    #[test]
    fn the_constraints_of_the_anchor_apply_to_a_library_and_not_to_rfc_5280() {
        let dns = only(true, false, false, false, false);
        let mut at_anchor = pair(dns, dns, true);
        at_anchor.holder = 2;
        let verdict = openssl().judge(&scan(vec![at_anchor]), 2);
        assert!(verdict.refused);
        assert_eq!(verdict.causes, [PathClass::NameConstraintsAnchor]);
    }

    #[test]
    fn boringssl_refuses_a_leaf_without_a_san_whose_cn_is_a_host_name() {
        let dns = only(true, false, false, false, false);
        let mut with_cn = scan(vec![pair(dns, NameKinds::default(), false)]);
        with_cn.leaf_cn_without_san = true;
        let verdict = boringssl().judge(&with_cn, 2);
        assert!(verdict.refused);
        assert_eq!(verdict.texts, [BORING_WITHOUT_SAN]);
        assert_eq!(verdict.causes, [PathClass::NameConstraintsWithoutSan]);
        // Without constraints met, or with another library, nothing.
        let none = NameScan {
            pairs: Vec::new(),
            leaf_cn_without_san: true,
        };
        assert!(!boringssl().judge(&none, 2).refused);
        assert!(!openssl().judge(&with_cn, 2).refused);
        // AWS-LC FIPS 3.6 kept the refusal, which later AWS-LC dropped.
        let aws_lc = |name: &str| NameRules::of(name, Family::Ossl, &caps(&ALL));
        assert!(aws_lc("aws-lc-fips-3.6").judge(&with_cn, 2).refused);
        assert!(!aws_lc("aws-lc-5.12").judge(&with_cn, 2).refused);
        assert!(!aws_lc("aws-lc").judge(&with_cn, 2).refused);
    }

    #[test]
    fn bouncy_castle_leaves_the_constraints_of_the_anchor_out() {
        let dns = only(true, false, false, false, false);
        let mut at_anchor = pair(dns, dns, true);
        at_anchor.holder = 2;
        let bc = NameRules::of("bc", Family::Bc, &caps(&ALL));
        assert!(!bc.judge(&scan(vec![at_anchor]), 2).refused);
    }

    #[test]
    fn the_without_san_refusal_needs_the_leaf_to_meet_constraints_and_is_no_deviation_when_rfc_refuses()
     {
        let dns = only(true, false, false, false, false);
        // Constraints met by a certificate that is not the leaf only.
        let mut above = pair(dns, NameKinds::default(), false);
        above.below = 1;
        let mut with_cn = scan(vec![above]);
        with_cn.leaf_cn_without_san = true;
        assert!(!boringssl().judge(&with_cn, 2).refused);
        // RFC 5280 refuses the path too: the text is the library's, the
        // verdict is no deviation.
        let mut blocked = scan(vec![pair(dns, NameKinds::default(), true)]);
        blocked.leaf_cn_without_san = true;
        let verdict = boringssl().judge(&blocked, 2);
        assert!(verdict.refused && verdict.texts == [BORING_WITHOUT_SAN]);
        assert!(verdict.causes.is_empty());
    }
}
