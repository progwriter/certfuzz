// SPDX-License-Identifier: Apache-2.0
//! The nameConstraints that the name-constraint defects of a chain write
//! (design 0010 increment 8), chosen against the names of the leaf so that
//! each either breaks RFC 5280 4.2.1.10 for them or, for the two
//! stimuli, keeps it.
//!
//! Owns the subtrees of each defect and the forms they come in. It
//! must not contain which edges take a defect (`chain_defect`), how the
//! extension is put on a certificate (`chain`) or how a path is checked
//! against it (`chain_names`).

use super::alt_name::GeneralName;
use super::chain_context::{EXCLUDED_DNS, LeafForm, PeerName};
use super::chain_defect::EdgeDefect;
use super::name::{Attribute, Name, Rdn};
use super::name_constraints::{GeneralSubtree, NameConstraints, ip_range};
use super::oid;

/// A domain that is not the leaf's (nor the one a defect excludes).
const OTHER_DOMAIN: &str = "example.net";
/// Ranges the leaf's addresses are outside of, in the documentation
/// prefixes of RFC 5737 and RFC 3849.
const OUTSIDE_V4: [u8; 4] = [198, 51, 100, 0];
const OUTSIDE_V6: [u8; 16] = [
    0x20, 0x01, 0x0d, 0xb8, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

fn subtrees(bases: Vec<GeneralName>) -> Option<Vec<GeneralSubtree>> {
    (!bases.is_empty()).then(|| bases.into_iter().map(GeneralSubtree::new).collect())
}

fn excluding(bases: Vec<GeneralName>) -> NameConstraints {
    NameConstraints {
        permitted: None,
        excluded: subtrees(bases),
    }
}

fn permitting(bases: Vec<GeneralName>) -> NameConstraints {
    NameConstraints {
        permitted: subtrees(bases),
        excluded: None,
    }
}

/// One of `forms`, by `form`; the first is the simplest.
fn pick<'a>(form: u64, forms: &[&'a str]) -> &'a str {
    let count = u64::try_from(forms.len().max(1)).unwrap_or(1);
    usize::try_from(form % count)
        .ok()
        .and_then(|at| forms.get(at))
        .copied()
        .unwrap_or_default()
}

/// The addresses of the leaf, as 4 or 16 octets.
fn addresses(form: &LeafForm) -> impl Iterator<Item = &Vec<u8>> {
    form.names.iter().filter_map(|n| match n {
        PeerName::Ip(address) => Some(address),
        _ => None,
    })
}

/// The ranges of the leaf's addresses: of `v4` and `v6` bits of prefix.
fn covering(form: &LeafForm, v4: u32, v6: u32) -> Vec<GeneralName> {
    addresses(form)
        .filter_map(|a| ip_range(a, if a.len() == 4 { v4 } else { v6 }))
        .collect()
}

/// The nameConstraints of `defect` in its form `choice` (a number the
/// draw picks; 0 is the simplest) for a leaf of `form` whose subject is
/// `subject`. A defect that is not a name constraint writes none.
pub(super) fn for_defect(
    defect: EdgeDefect,
    choice: u64,
    form: &LeafForm,
    subject: &Name,
) -> Option<NameConstraints> {
    use EdgeDefect as D;
    let flag = choice % 2 == 1;
    Some(match defect {
        D::NameConstraintsExclude => excluding(vec![GeneralName::dns(EXCLUDED_DNS)]),
        D::NameConstraintsPermitted => permitting(vec![GeneralName::dns(OTHER_DOMAIN)]),
        D::NameConstraintsExcludeIp => excluding(if flag {
            covering(form, 32, 128)
        } else {
            covering(form, 24, 64)
        }),
        D::NameConstraintsPermittedIp => {
            // Another family than the leaf's only, or ranges of every
            // family, none of which holds its addresses.
            let cross = flag;
            let (v4, v6) = (
                addresses(form).any(|a| a.len() == 4),
                addresses(form).any(|a| a.len() == 16),
            );
            let mut bases = Vec::new();
            if v4 != cross || v4 && v6 {
                bases.extend(ip_range(&OUTSIDE_V4, 24));
            }
            if v6 != cross || v4 && v6 {
                bases.extend(ip_range(&OUTSIDE_V6, 48));
            }
            permitting(bases)
        }
        D::NameConstraintsExcludeEmail => excluding(vec![GeneralName::rfc822(pick(
            choice,
            &[".example.com", "leaf.example.com", "user@leaf.example.com"],
        ))]),
        D::NameConstraintsPermittedEmail => permitting(vec![GeneralName::rfc822(pick(
            choice,
            &["example.net", ".example.net", "other@leaf.example.com"],
        ))]),
        D::NameConstraintsExcludeUri => excluding(vec![GeneralName::uri(pick(
            choice,
            &[".example.com", "leaf.example.com"],
        ))]),
        D::NameConstraintsPermittedUri => permitting(vec![GeneralName::uri(pick(
            choice,
            &["example.net", ".example.net"],
        ))]),
        D::NameConstraintsExcludeDn => {
            // Every certificate below the CA has a name this base is a
            // prefix of when it is empty.
            excluding(vec![GeneralName::Directory(if flag {
                Name(Vec::new())
            } else {
                subject.clone()
            })])
        }
        D::NameConstraintsPermittedDn => {
            permitting(vec![GeneralName::Directory(Name(vec![Rdn::single(
                Attribute::new(oid::COMMON_NAME, "certfuzz nothing"),
            )]))])
        }
        D::NameConstraintsCommonName => {
            if flag {
                permitting(vec![GeneralName::dns(OTHER_DOMAIN)])
            } else {
                excluding(vec![GeneralName::dns(EXCLUDED_DNS)])
            }
        }
        D::NameConstraintsPermitsLeaf => {
            let mut bases = vec![GeneralName::dns(EXCLUDED_DNS)];
            bases.extend(covering(form, 24, 64));
            if form.names.iter().any(|n| matches!(n, PeerName::Email(_))) {
                bases.push(GeneralName::rfc822(".example.com"));
            }
            if form.uri.is_some() {
                bases.push(GeneralName::uri(".example.com"));
            }
            permitting(bases)
        }
        _ => return None,
    })
}
