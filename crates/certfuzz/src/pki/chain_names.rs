// SPDX-License-Identifier: Apache-2.0
//! The name constraints of RFC 5280 section 6.1 over the certificates of a
//! path: the subtrees a CA's nameConstraints record (6.1.4 (g)) and the
//! check of the names of the certificates below it (6.1.3 (b), (c)), with
//! the matching rules of 4.2.1.10.
//!
//! Owns what the check reads of a certificate ([`NameCert`]), read from its
//! bytes as a validator reads them, so that a violation that changed the
//! names or the constraints is followed, and the rules. It must not contain
//! which certificates make a path (`chain_reach` decides), how a defect
//! writes a constraint (`chain` does) or a library's deviations: it gives the
//! facts of each pair of a CA and a certificate below it, and the models of
//! `diff` apply the library's rules to them.
//!
//! The `minimum` and `maximum` of a subtree are not read: RFC 5280 4.2.1.10
//! says the minimum is zero and the maximum absent in this profile, and
//! says nothing of a reader that finds others.

use super::chain::Edge;
use super::chain_defect::{NAME_CONSTRAINTS_EXCLUDE, NAME_CONSTRAINTS_PERMITTED};
use super::chain_policy::same_name;
use super::oid;
use super::tbs_view::{der, find_extension, value_root};
use crate::asn1::{Body, Class, Label, Limits, Node, parse};

/// A name of a certificate, or the base of a subtree, of the types a
/// constraint can name; `None` for the others (otherName, x400Address,
/// ediPartyName, registeredID), which a constraint of these types does not
/// reach.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum NameValue {
    Dns(Vec<u8>),
    Email(Vec<u8>),
    Uri(Vec<u8>),
    /// An address (4 or 16 octets) in a name, an address and a mask (8 or
    /// 32) in a subtree base.
    Ip(Vec<u8>),
    Dn(DnKey),
}

/// A distinguished name as RFC 5280 7.1 compares it: per RDN, its
/// attributes (type, value) sorted, the values case-folded with their
/// white space compressed.
pub(super) type DnKey = Vec<Vec<(Vec<u8>, Vec<u8>)>>;

/// What the check reads of a certificate of a path.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct NameCert {
    /// The permittedSubtrees' bases; `None` without the field.
    pub(super) permitted: Option<Vec<NameValue>>,
    /// The excludedSubtrees' bases; `None` without the field.
    pub(super) excluded: Option<Vec<NameValue>>,
    /// The names it holds: its subject when that is not empty, then the
    /// names of its subjectAltName.
    pub(super) names: Vec<NameValue>,
    /// Its subject and issuer are the same name.
    pub(super) self_issued: bool,
}

impl NameCert {
    /// The constraints of `edge`'s certificate (not its names), `None` if it
    /// has no nameConstraints extension that can be read.
    fn constraints(edge: &Edge) -> Option<Self> {
        let (extension, _) = find_extension(&edge.parts.tbs.extensions, oid::NAME_CONSTRAINTS)?;
        let root = value_root(extension)?;
        let Body::Constructed(fields) = &root.body else {
            return None;
        };
        let subtrees = |number: u32| {
            fields
                .iter()
                .find(|f| {
                    f.tag.class == Class::ContextSpecific
                        && f.tag.constructed
                        && f.tag.number == number
                })
                .map(|field| match &field.body {
                    Body::Constructed(subtrees) => subtrees
                        .iter()
                        .filter_map(|subtree| match &subtree.body {
                            Body::Constructed(parts) => parts.first().and_then(general_name),
                            _ => None,
                        })
                        .collect(),
                    _ => Vec::new(),
                })
        };
        Some(Self {
            permitted: subtrees(0),
            excluded: subtrees(1),
            ..Self::default()
        })
    }

    /// The names of `edge`'s certificate and whether it is self-issued.
    fn names_of(edge: &Edge) -> Self {
        let tbs = &edge.parts.tbs;
        let mut names = Vec::new();
        if let Some(key) = reparsed(&tbs.subject)
            .as_ref()
            .and_then(dn_key)
            .filter(|key| !key.is_empty())
        {
            names.push(NameValue::Dn(key));
        }
        if let Some((extension, _)) = find_extension(&tbs.extensions, oid::SUBJECT_ALT_NAME)
            && let Some(root) = value_root(extension)
            && let Body::Constructed(general) = &root.body
        {
            names.extend(general.iter().filter_map(general_name));
        }
        Self {
            names,
            self_issued: same_name(&tbs.subject, &tbs.issuer),
            ..Self::default()
        }
    }
}

/// `node` as it reads back from its encoding, which has no raw bodies.
fn reparsed(node: &Node) -> Option<Node> {
    parse(&der(node)?, Limits::default()).ok()?.to_node()
}

/// The [`NameValue`] of a parsed GeneralName, `None` for a type no
/// constraint names or a value that cannot be read.
fn general_name(node: &Node) -> Option<NameValue> {
    if node.tag.class != Class::ContextSpecific {
        return None;
    }
    match (&node.body, node.tag.number) {
        (Body::Primitive(octets), 1) => Some(NameValue::Email(octets.clone())),
        (Body::Primitive(octets), 2) => Some(NameValue::Dns(octets.clone())),
        (Body::Primitive(octets), 6) => Some(NameValue::Uri(octets.clone())),
        (Body::Primitive(octets), 7) => Some(NameValue::Ip(octets.clone())),
        (Body::Constructed(children), 4) => children.first().and_then(dn_key).map(NameValue::Dn),
        _ => None,
    }
}

/// The comparison key of a parsed Name.
/// Whether two names are the same under RFC 5280 7.1.
pub(super) fn same_canonical(a: &Node, b: &Node) -> bool {
    matches!((dn_key(a), dn_key(b)), (Some(a), Some(b)) if a == b)
}

fn dn_key(name: &Node) -> Option<DnKey> {
    let Body::Constructed(rdns) = &name.body else {
        return None;
    };
    rdns.iter()
        .map(|rdn| {
            let Body::Constructed(attributes) = &rdn.body else {
                return None;
            };
            let mut key = attributes
                .iter()
                .map(|attribute| match &attribute.body {
                    Body::Constructed(parts) => match (&parts.first()?.body, &parts.get(1)?.body) {
                        (Body::Primitive(kind), Body::Primitive(value)) => {
                            Some((kind.clone(), fold(value)))
                        }
                        _ => None,
                    },
                    _ => None,
                })
                .collect::<Option<Vec<_>>>()?;
            key.sort();
            Some(key)
        })
        .collect()
}

/// RFC 5280 7.1: ASCII letters folded, leading and trailing white space
/// removed and inner runs compressed to one space.
fn fold(value: &[u8]) -> Vec<u8> {
    let lower = value.to_ascii_lowercase();
    let words: Vec<&[u8]> = lower
        .split(|b| b.is_ascii_whitespace())
        .filter(|word| !word.is_empty())
        .collect();
    words.join(&b' ')
}

/// The host of an email address: what follows its last `@`.
fn mailbox_host(mailbox: &[u8]) -> Option<&[u8]> {
    let at = mailbox.iter().rposition(|&b| b == b'@')?;
    mailbox.get(at + 1..)
}

/// The host of a URI with an authority (`scheme://[userinfo@]host[:port]/`),
/// not an IP literal.
fn uri_host(uri: &[u8]) -> Option<&[u8]> {
    let start = uri.windows(3).position(|w| w == b"://")? + 3;
    let rest = uri.get(start..)?;
    let end = rest
        .iter()
        .position(|b| matches!(b, b'/' | b'?' | b'#'))
        .unwrap_or(rest.len());
    let authority = rest.get(..end)?;
    let host = authority
        .iter()
        .rposition(|&b| b == b'@')
        .map_or(authority, |at| authority.get(at + 1..).unwrap_or_default());
    let host = host
        .iter()
        .position(|&b| b == b':')
        .map_or(host, |colon| host.get(..colon).unwrap_or_default());
    (!host.is_empty() && !host.starts_with(b"[")).then_some(host)
}

/// RFC 5280 4.2.1.10: a host name is within a domain when it is the domain
/// or adds labels to its left. The RFC does not say what a base with a
/// leading dot names for a dNSName; OpenSSL (`nc_dns`), BoringSSL and
/// webpki all match it as a suffix that the name must be longer than, so
/// this does too.
fn dns_within(base: &[u8], name: &[u8]) -> bool {
    let (base, name) = (base.to_ascii_lowercase(), name.to_ascii_lowercase());
    if base.starts_with(b".") {
        return name.len() > base.len() && name.ends_with(&base);
    }
    base.is_empty()
        || name == base
        || name
            .strip_suffix(base.as_slice())
            .is_some_and(|rest| rest.ends_with(b"."))
}

/// A host against a constraint of an rfc822Name or URI: a base with a
/// leading dot names the subdomains of the domain (not the domain), any
/// other base names that host (RFC 5280 4.2.1.10).
fn host_within(base: &[u8], host: &[u8]) -> bool {
    let (base, host) = (base.to_ascii_lowercase(), host.to_ascii_lowercase());
    if base.starts_with(b".") {
        host.len() > base.len() && host.ends_with(&base)
    } else {
        host == base
    }
}

fn email_within(base: &[u8], name: &[u8]) -> bool {
    if base.contains(&b'@') {
        let (Some(base_host), Some(name_host)) = (mailbox_host(base), mailbox_host(name)) else {
            return false;
        };
        let local = |m: &[u8]| m.len() - mailbox_host(m).map_or(0, <[u8]>::len);
        base.get(..local(base)) == name.get(..local(name))
            && base_host.eq_ignore_ascii_case(name_host)
    } else {
        // A name that is only a host (no `@`) is not a mailbox.
        mailbox_host(name).is_some_and(|host| host_within(base, host))
    }
}

fn ip_within(base: &[u8], name: &[u8]) -> bool {
    let half = base.len() / 2;
    if !base.len().is_multiple_of(2) || name.len() != half {
        return false;
    }
    let (address, mask) = base.split_at(half);
    name.iter()
        .zip(address.iter().zip(mask))
        .all(|(n, (a, m))| n & m == a & m)
}

/// Whether `name` is within the subtree of `base`: the same type and the
/// matching rule of that type; a name of another type is not.
pub(super) fn within(base: &NameValue, name: &NameValue) -> bool {
    match (base, name) {
        (NameValue::Dns(b), NameValue::Dns(n)) => dns_within(b, n),
        (NameValue::Email(b), NameValue::Email(n)) => email_within(b, n),
        (NameValue::Uri(b), NameValue::Uri(n)) => {
            uri_host(n).is_some_and(|host| host_within(b, host))
        }
        (NameValue::Ip(b), NameValue::Ip(n)) => ip_within(b, n),
        (NameValue::Dn(b), NameValue::Dn(n)) => n.starts_with(b),
        _ => false,
    }
}

fn same_type(a: &NameValue, b: &NameValue) -> bool {
    std::mem::discriminant(a) == std::mem::discriminant(b)
}

/// The kinds of name a set of subtrees or names has.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NameKinds {
    /// dNSName.
    pub dns: bool,
    /// rfc822Name.
    pub email: bool,
    /// uniformResourceIdentifier.
    pub uri: bool,
    /// iPAddress.
    pub ip: bool,
    /// directoryName.
    pub dn: bool,
}

impl NameKinds {
    fn of<'a>(names: impl IntoIterator<Item = &'a NameValue>) -> Self {
        let mut kinds = Self::default();
        for name in names {
            match name {
                NameValue::Dns(_) => kinds.dns = true,
                NameValue::Email(_) => kinds.email = true,
                NameValue::Uri(_) => kinds.uri = true,
                NameValue::Ip(_) => kinds.ip = true,
                NameValue::Dn(_) => kinds.dn = true,
            }
        }
        kinds
    }
}

/// The names of one certificate of a path against the constraints of one CA
/// above it: what RFC 5280 says of the pair, and the facts that a library's
/// own rules turn on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamePair {
    /// The position in the path of the CA whose constraints these are.
    pub holder: usize,
    /// The position of the certificate whose names are checked.
    pub below: usize,
    /// The certificate is self-issued and not the leaf, so that 6.1.3 (b)
    /// and (c) leave its names out.
    pub exempt: bool,
    /// The kinds of name the holder's subtrees (permitted or excluded) have.
    pub holder_kinds: NameKinds,
    /// The kinds of name the certificate has: its subject when that is not
    /// empty, and the names of its subjectAltName.
    pub below_kinds: NameKinds,
    /// The rules of 4.2.1.10 the names break, whether or not `exempt`.
    pub blocks: Vec<Label>,
}

/// The name constraints of a path, pair by pair.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NameScan {
    /// Every CA with a nameConstraints extension that can be read, with each
    /// certificate below it.
    pub pairs: Vec<NamePair>,
    /// The leaf has no subjectAltName and a commonName that looks like a
    /// host name (the identity a library may fall back to).
    pub leaf_cn_without_san: bool,
}

/// Whether `text` could be a host name as BoringSSL's heuristic reads a
/// commonName: dot-separated labels of letters, digits, `-` (not first), `_`
/// and `:`, with a leading `*.` and a trailing dot allowed.
fn looks_like_dns(text: &[u8]) -> bool {
    let text = text.strip_suffix(b".").unwrap_or(text);
    let text = text.strip_prefix(b"*.").unwrap_or(text);
    !text.is_empty()
        && text.split(|&b| b == b'.').all(|label| {
            !label.is_empty()
                && label.iter().enumerate().all(|(at, &b)| {
                    b.is_ascii_alphanumeric() || b == b'_' || b == b':' || (b == b'-' && at > 0)
                })
        })
}

/// Whether the leaf has a commonName that looks like a host name and no
/// subjectAltName.
fn cn_without_san(leaf: &Edge) -> bool {
    let tbs = &leaf.parts.tbs;
    if find_extension(&tbs.extensions, oid::SUBJECT_ALT_NAME).is_some() {
        return false;
    }
    let Some(subject) = reparsed(&tbs.subject) else {
        return false;
    };
    let Body::Constructed(rdns) = &subject.body else {
        return false;
    };
    rdns.iter().any(|rdn| {
        let Body::Constructed(attributes) = &rdn.body else {
            return false;
        };
        attributes.iter().any(|attribute| {
            let Body::Constructed(parts) = &attribute.body else {
                return false;
            };
            matches!(
                (parts.first().map(|p| &p.body), parts.get(1).map(|p| &p.body)),
                (Some(Body::Primitive(kind)), Some(Body::Primitive(value)))
                    if kind.as_slice() == [0x55, 0x04, 0x03] && looks_like_dns(value)
            )
        })
    })
}

/// The constraints of every CA of `path` (the leaf first, the trust anchor
/// last) against the names of each certificate below it.
pub(super) fn scan(path: &[&Edge], empty_dn_excludes_nothing: bool) -> NameScan {
    let mut scan = NameScan {
        leaf_cn_without_san: path.first().is_some_and(|leaf| cn_without_san(leaf)),
        ..NameScan::default()
    };
    let mut names: Vec<Option<NameCert>> = vec![None; path.len()];
    for (holder, edge) in path.iter().enumerate().skip(1) {
        let Some(constraints) = NameCert::constraints(edge) else {
            continue;
        };
        let holder_kinds = NameKinds::of(
            constraints
                .permitted
                .iter()
                .chain(&constraints.excluded)
                .flatten(),
        );
        for below in 0..holder {
            let Some(cert) = path.get(below) else {
                continue;
            };
            let Some(slot) = names.get_mut(below) else {
                continue;
            };
            let cert = slot.get_or_insert_with(|| NameCert::names_of(cert));
            let mut blocks = Vec::new();
            for name in &cert.names {
                let against = |list: &Option<Vec<NameValue>>| {
                    list.iter()
                        .flatten()
                        .filter(|base| same_type(base, name))
                        .map(|base| within(base, name))
                        .collect::<Vec<_>>()
                };
                let excluded = constraints.excluded.iter().flatten().filter(|base| {
                    !(empty_dn_excludes_nothing
                        && matches!(base, NameValue::Dn(key) if key.is_empty()))
                });
                if excluded
                    .filter(|base| same_type(base, name))
                    .any(|base| within(base, name))
                {
                    blocks.push(NAME_CONSTRAINTS_EXCLUDE);
                }
                let permitted = against(&constraints.permitted);
                if !permitted.is_empty() && !permitted.contains(&true) {
                    blocks.push(NAME_CONSTRAINTS_PERMITTED);
                }
            }
            scan.pairs.push(NamePair {
                holder,
                below,
                exempt: cert.self_issued && below != 0,
                holder_kinds,
                below_kinds: NameKinds::of(&cert.names),
                blocks,
            });
        }
    }
    scan
}

/// What stops a path whose certificates are `path`, the leaf first and the
/// trust anchor left out: for each CA with nameConstraints, the names of
/// every certificate below it, except a self-issued one that is not the
/// leaf (6.1.3 (b), (c)). A name of a type with permitted subtrees must be
/// within one of them; a name must be within none of the excluded ones.
pub(super) fn path_blocks(path: &[&Edge], empty_dn_excludes_nothing: bool) -> Vec<Label> {
    scan(path, empty_dn_excludes_nothing)
        .pairs
        .into_iter()
        .filter(|pair| !pair.exempt)
        .flat_map(|pair| pair.blocks)
        .collect()
}

#[cfg(all(test, feature = "ed25519"))]
mod tests {
    use super::*;
    use crate::engine::{Budget, TestCase};
    use crate::pki::{
        Attribute, ChainProfile, GeneralName, GeneralSubtree, KeyKind, KeyPool, Name,
        NameConstraints, Rdn, SubjectAltName, ip_range, oid,
    };

    fn dns(text: &str) -> NameValue {
        NameValue::Dns(text.as_bytes().to_vec())
    }

    fn email(text: &str) -> NameValue {
        NameValue::Email(text.as_bytes().to_vec())
    }

    fn uri(text: &str) -> NameValue {
        NameValue::Uri(text.as_bytes().to_vec())
    }

    fn common_name(text: &str) -> Name {
        Name(vec![Rdn::single(Attribute::new(oid::COMMON_NAME, text))])
    }

    fn ip(address: &[u8], prefix: u32) -> NameValue {
        let Some(GeneralName::Ip(octets)) = ip_range(address, prefix) else {
            panic!("a range");
        };
        NameValue::Ip(octets)
    }

    #[test]
    fn a_dns_name_is_within_a_domain_at_a_label_boundary() {
        let base = dns("example.com");
        for (name, expected) in [
            ("example.com", true),
            ("EXAMPLE.com", true),
            ("a.b.example.com", true),
            ("badexample.com", false),
            ("example.com.evil", false),
            ("com", false),
        ] {
            assert_eq!(within(&base, &dns(name)), expected, "{name}");
        }
        assert!(
            within(&dns(""), &dns("anything")),
            "an empty base is every name"
        );
    }

    #[test]
    fn a_dns_base_with_a_leading_dot_is_a_suffix_the_name_must_be_longer_than() {
        let base = dns(".example.com");
        for (name, expected) in [
            ("leaf.example.com", true),
            ("A.B.example.com", true),
            ("example.com", false),
            (".example.com", false),
            ("badexample.com", false),
        ] {
            assert_eq!(within(&base, &dns(name)), expected, "{name}");
        }
    }

    #[test]
    fn an_email_base_names_a_mailbox_a_host_or_the_subdomains_of_a_domain() {
        let cases = [
            ("a@example.com", "a@example.com", true),
            ("a@example.com", "A@example.com", false),
            ("a@example.com", "a@EXAMPLE.com", true),
            ("a@example.com", "b@example.com", false),
            ("example.com", "x@example.com", true),
            ("example.com", "x@sub.example.com", false),
            (".example.com", "x@sub.example.com", true),
            (".example.com", "x@example.com", false),
            ("example.com", "example.com", false),
        ];
        for (base, name, expected) in cases {
            assert_eq!(
                within(&email(base), &email(name)),
                expected,
                "{base} {name}"
            );
        }
    }

    #[test]
    fn a_uri_base_is_matched_against_the_host_of_the_authority() {
        let cases = [
            ("example.com", "https://example.com/x", true),
            ("example.com", "https://user@example.com:8443/x?q#f", true),
            ("example.com", "https://a.example.com/", false),
            (".example.com", "https://a.example.com/", true),
            (".example.com", "https://example.com/", false),
            ("example.com", "mailto:a@example.com", false),
            ("example.com", "https://[2001:db8::1]/", false),
            ("example.com", "https:///path", false),
        ];
        for (base, name, expected) in cases {
            assert_eq!(within(&uri(base), &uri(name)), expected, "{base} {name}");
        }
    }

    #[test]
    fn an_ip_range_holds_the_addresses_of_its_length_under_the_mask() {
        let v4 = ip(&[192, 0, 2, 0], 24);
        assert!(within(&v4, &NameValue::Ip(vec![192, 0, 2, 77])));
        assert!(!within(&v4, &NameValue::Ip(vec![192, 0, 3, 1])));
        assert!(!within(&v4, &NameValue::Ip(vec![0; 16])), "another family");
        let mut v6 = vec![0x20, 0x01, 0x0d, 0xb8];
        v6.resize(16, 0);
        let range = ip(&v6, 32);
        v6[15] = 1;
        assert!(within(&range, &NameValue::Ip(v6.clone())));
        assert!(!within(&range, &NameValue::Ip(vec![192, 0, 2, 1])));
        v6[3] = 0xb9;
        assert!(!within(&range, &NameValue::Ip(v6)));
    }

    #[test]
    fn a_directory_name_is_within_a_base_that_is_a_prefix_of_its_rdns() {
        let two = |a: &str, b: &str| {
            NameValue::Dn(
                dn_key(
                    &Name(vec![
                        Rdn::single(Attribute::new(oid::ORGANIZATION_NAME, a)),
                        Rdn::single(Attribute::new(oid::COMMON_NAME, b)),
                    ])
                    .to_node(),
                )
                .expect("a name"),
            )
        };
        let org = |a: &str| {
            NameValue::Dn(
                dn_key(
                    &Name(vec![Rdn::single(Attribute::new(oid::ORGANIZATION_NAME, a))]).to_node(),
                )
                .expect("a name"),
            )
        };
        assert!(within(&org("Acme"), &two("ACME", "  leaf   one ")));
        assert!(within(&two("acme", "leaf one"), &two("Acme", "Leaf One")));
        assert!(!within(&org("other"), &two("acme", "x")));
        assert!(
            !within(&two("acme", "x"), &org("acme")),
            "longer than the name"
        );
        assert!(!within(&dns("acme"), &org("acme")), "another type");
    }

    /// The edges of the backbone of a straight chain with `cas` CAs, leaf
    /// first, the root left out.
    fn path(cas: usize) -> Vec<Edge> {
        let pool = KeyPool::new(1);
        let profile = ChainProfile::new(vec![KeyKind::Ed25519])
            .expect("kinds")
            .with_extras_max(0)
            .with_defects_max(0)
            .with_depth_max(4);
        for seed in 0.. {
            let case = profile
                .generate(&mut TestCase::random(seed, Budget::default()), &pool)
                .expect("generates");
            if case.graph.edges.len() == cas + 2 {
                return case.graph.edges[1..].iter().rev().cloned().collect();
            }
        }
        unreachable!("a chain of this depth")
    }

    fn set_extension(edge: &mut Edge, extension: &crate::pki::Extension) {
        let node = extension.to_node().expect("encodes");
        let list = &mut edge.parts.tbs.extensions;
        list.retain(|e| find_extension(std::slice::from_ref(e), &extension.oid).is_none());
        list.push(node);
    }

    fn constrain(edge: &mut Edge, permitted: Vec<GeneralName>, excluded: Vec<GeneralName>) {
        let subtrees = |names: Vec<GeneralName>| {
            (!names.is_empty()).then(|| names.into_iter().map(GeneralSubtree::new).collect())
        };
        let value = NameConstraints {
            permitted: subtrees(permitted),
            excluded: subtrees(excluded),
        };
        set_extension(edge, &value.to_extension());
    }

    fn name(edge: &mut Edge, names: Vec<GeneralName>) {
        set_extension(edge, &SubjectAltName { names }.to_extension(false));
    }

    fn blocks(edges: &[Edge]) -> Vec<&'static str> {
        let path: Vec<&Edge> = edges.iter().collect();
        let mut ids: Vec<_> = path_blocks(&path, false).iter().map(|l| l.id).collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    }

    const EXCLUDE: &str = NAME_CONSTRAINTS_EXCLUDE.id;
    const PERMITTED: &str = NAME_CONSTRAINTS_PERMITTED.id;

    #[test]
    fn an_excluded_subtree_stops_a_name_inside_it_and_a_permitted_one_a_name_outside() {
        let mut edges = path(1);
        name(&mut edges[0], vec![GeneralName::dns("leaf.example.com")]);
        assert!(blocks(&edges).is_empty());
        constrain(&mut edges[1], vec![], vec![GeneralName::dns("example.com")]);
        assert_eq!(blocks(&edges), [EXCLUDE]);
        constrain(&mut edges[1], vec![], vec![GeneralName::dns("example.net")]);
        assert!(blocks(&edges).is_empty());
        constrain(&mut edges[1], vec![GeneralName::dns("example.com")], vec![]);
        assert!(blocks(&edges).is_empty());
        constrain(&mut edges[1], vec![GeneralName::dns("example.net")], vec![]);
        assert_eq!(blocks(&edges), [PERMITTED]);
        constrain(
            &mut edges[1],
            vec![GeneralName::dns("example.com")],
            vec![GeneralName::dns("leaf.example.com")],
        );
        assert_eq!(blocks(&edges), [EXCLUDE]);
    }

    #[test]
    fn a_constraint_leaves_the_names_of_other_types_alone() {
        let mut edges = path(1);
        name(
            &mut edges[0],
            vec![
                GeneralName::dns("leaf.example.com"),
                GeneralName::Ip(vec![192, 0, 2, 1]),
            ],
        );
        constrain(&mut edges[1], vec![GeneralName::dns("example.com")], vec![]);
        assert!(blocks(&edges).is_empty(), "the address is unconstrained");
        let outside = ip_range(&[198, 51, 100, 0], 24).expect("range");
        constrain(&mut edges[1], vec![outside], vec![]);
        assert_eq!(
            blocks(&edges),
            [PERMITTED],
            "the name is outside the only range"
        );
        let inside = ip_range(&[192, 0, 2, 0], 24).expect("range");
        constrain(&mut edges[1], vec![inside.clone()], vec![]);
        assert!(blocks(&edges).is_empty());
        constrain(&mut edges[1], vec![], vec![inside]);
        assert_eq!(blocks(&edges), [EXCLUDE]);
    }

    #[test]
    fn a_directory_name_constraint_reaches_every_certificate_below_the_ca() {
        let mut edges = path(2);
        let leaf_subject = common_name("certfuzz leaf");
        edges[0].parts.tbs.subject = leaf_subject.to_node();
        let ca_below = edges[1].parts.tbs.subject.clone();
        constrain(
            &mut edges[2],
            vec![],
            vec![GeneralName::Directory(common_name("certfuzz leaf"))],
        );
        assert_eq!(blocks(&edges), [EXCLUDE], "the leaf's subject");
        // The CA below the holder is checked too; the holder's own subject
        // and those above it are not.
        let mut below = edges.clone();
        below[1].parts.tbs.subject = common_name("certfuzz leaf").to_node();
        below[0].parts.tbs.subject = common_name("other").to_node();
        assert_eq!(blocks(&below), [EXCLUDE]);
        constrain(
            &mut edges[2],
            vec![GeneralName::Directory(common_name("nothing"))],
            vec![],
        );
        assert_eq!(blocks(&edges), [PERMITTED]);
        edges[1].parts.tbs.subject = ca_below;
        let mut only_holder = path(2);
        only_holder[0].parts.tbs.subject = common_name("other").to_node();
        only_holder[2].parts.tbs.subject = common_name("certfuzz leaf").to_node();
        constrain(
            &mut only_holder[2],
            vec![],
            vec![GeneralName::Directory(common_name("certfuzz leaf"))],
        );
        assert!(
            blocks(&only_holder).is_empty(),
            "a CA's constraint is not for its own name"
        );
    }

    #[test]
    fn a_self_issued_intermediate_is_exempt_and_a_self_issued_leaf_is_not() {
        let mut edges = path(2);
        let excluded = vec![GeneralName::Directory(common_name("rolled over"))];
        constrain(&mut edges[2], vec![], excluded);
        let same = common_name("rolled over").to_node();
        edges[1].parts.tbs.subject = same.clone();
        edges[1].parts.tbs.issuer = same.clone();
        assert!(blocks(&edges).is_empty(), "self-issued CA below the holder");
        edges[0].parts.tbs.subject = same.clone();
        edges[0].parts.tbs.issuer = same;
        assert_eq!(blocks(&edges), [EXCLUDE], "self-issued leaf");
    }

    #[test]
    fn nameconstraints_of_the_leaf_and_of_a_certificate_above_a_name_do_not_apply() {
        let mut edges = path(2);
        name(&mut edges[1], vec![GeneralName::dns("ca.example.com")]);
        name(&mut edges[0], vec![GeneralName::dns("leaf.example.com")]);
        let all = vec![GeneralName::dns("example.com")];
        constrain(&mut edges[0], vec![], all.clone());
        assert!(blocks(&edges).is_empty(), "the leaf's own constraint");
        constrain(&mut edges[1], vec![], all);
        assert_eq!(blocks(&edges), [EXCLUDE], "only the leaf is below it");
        constrain(&mut edges[1], vec![], vec![]);
        constrain(
            &mut edges[2],
            vec![],
            vec![GeneralName::dns("ca.example.com")],
        );
        assert_eq!(
            blocks(&edges),
            [EXCLUDE],
            "the CA's SAN is below the upper CA"
        );
    }

    #[test]
    fn the_subtrees_of_every_ca_apply() {
        let mut edges = path(2);
        name(&mut edges[0], vec![GeneralName::dns("leaf.example.com")]);
        constrain(&mut edges[1], vec![GeneralName::dns("example.com")], vec![]);
        constrain(&mut edges[2], vec![GeneralName::dns("example.net")], vec![]);
        assert_eq!(blocks(&edges), [PERMITTED], "outside the upper CA's");
    }

    #[test]
    fn matching_edge_cases_follow_rfc_5280_4_2_1_10() {
        // A leading-dot base names the subdomains, not the domain itself.
        assert!(!within(&email(".example.com"), &email("a@example.com")));
        assert!(within(&email(".example.com"), &email("a@x.example.com")));
        assert!(!within(&uri(".example.com"), &uri("https://example.com/")));
        assert!(within(&uri(".example.com"), &uri("https://x.example.com/")));
        // The host part of a mailbox is compared, not its suffix.
        assert!(!within(&email("a@example.com"), &email("a@example.org")));
        assert!(within(&email("a@example.com"), &email("a@EXAMPLE.com")));
        assert!(!within(&uri(".example.com"), &uri("https://.example.com/")));
        assert!(within(&email("example.com"), &email("a@b@example.com")));
        // An address of another length is not within a range.
        let range = ip(&[10, 0, 0, 0], 8);
        assert!(within(&range, &NameValue::Ip(vec![10, 1, 2, 3])));
        assert!(!within(&range, &NameValue::Ip(vec![10, 1, 2, 3, 4])));
        assert!(!within(&range, &NameValue::Ip(vec![10, 1])));
        // An IP literal host and the last `@` of the authority.
        assert!(uri_host(b"https://[::1]/").is_none());
        assert_eq!(
            uri_host(b"https://a@b@host.test:80/"),
            Some(&b"host.test"[..])
        );
    }

    #[test]
    fn an_empty_subject_is_no_directory_name_and_a_multi_valued_rdn_is_unordered() {
        // OpenSSL and BoringSSL skip an empty subject, so a permitted
        // directoryName subtree has nothing to stop.
        let mut edges = path(1);
        edges[0].parts.tbs.subject = Name(vec![]).to_node();
        let base = Name(vec![Rdn::single(Attribute::new(
            oid::ORGANIZATION_NAME,
            "acme",
        ))]);
        let subtree = GeneralName::Directory(base);
        constrain(&mut edges[1], vec![subtree], vec![]);
        assert!(blocks(&edges).is_empty());
        // The attributes of one RDN compare as a set.
        fn multi(a: (&'static [u64], &str), b: (&'static [u64], &str)) -> DnKey {
            let rdn = Rdn::new(vec![Attribute::new(a.0, a.1), Attribute::new(b.0, b.1)])
                .expect("attributes");
            dn_key(&Name(vec![rdn]).to_node()).expect("a name")
        }
        assert_eq!(
            multi((oid::ORGANIZATION_NAME, "a"), (oid::COMMON_NAME, "b")),
            multi((oid::COMMON_NAME, "b"), (oid::ORGANIZATION_NAME, "a")),
        );
    }
}
