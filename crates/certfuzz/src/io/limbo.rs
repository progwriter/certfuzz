// SPDX-License-Identifier: Apache-2.0
//! The reader of x509-limbo (C2SP, Apache-2.0), as external path cases.
//!
//! Owns the JSON schema of `limbo.json`, the mapping of a testcase to an
//! [`ExternalPathCase`] and the reasons a testcase is skipped. It must not
//! contain a download (`cargo xtask fetch-limbo`) or a target call.
//!
//! The mapping:
//!
//! - the pool is the peer certificate, the untrusted intermediates and the
//!   trusted certificates, a certificate that is listed twice (limbo lists
//!   a root among the intermediates sometimes) kept once;
//! - `validation_time` is the time of the context (one with a fraction of a
//!   second is skipped, the context having whole seconds), and a null one
//!   is one second after the notBefore of the leaf, the convention of the
//!   BetterTLS cases;
//! - a `SERVER` validation has the purpose serverAuth, as the validators
//!   of limbo's own harnesses ask for it, or the one extended key usage the
//!   testcase names; the peer name is `expected_peer_name`, as DNS, IP or
//!   RFC 822;
//! - `max_chain_depth` is the depth of the context, which does not count a
//!   self-issued intermediate, as limbo does not;
//! - `SUCCESS` expects a valid path and `FAILURE` none.
//!
//! A testcase certfuzz cannot express is skipped and counted by reason
//! ([`Skip`]) and never run as if it were a plain one: a validator that
//! checks a CRL, the client validation, a key usage or a signature
//! algorithm list the testcase restricts would be judged on a question it
//! was not asked. So is one that limbo tags with a feature certfuzz does
//! not know how to judge (limbo says a consumer that does not understand a
//! feature skips those testcases; [`RUNNABLE_FEATURES`] are the ones that
//! need nothing), and one that conflicts with another, since certfuzz
//! follows RFC 5280: of a pair the `rfc5280::` testcase runs and the other
//! is skipped, and a pair with no such side is skipped whole. A testcase
//! that cannot be read is skipped as `unreadable` and does not stop the
//! rest.

use super::ExternalPathCase;
use crate::asn1::{self, Class, Limits, Parsed, TimeKind, Zone};
use crate::pki::{ChainContext, PeerName, Purpose, Time};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::net::IpAddr;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// The profile that names the corpus.
pub const LIMBO_PROFILE: &str = "limbo";

/// The largest `limbo.json` read: the pinned file is 40 MB.
const MAX_INPUT: usize = 256 * 1024 * 1024;
/// The most certificates a testcase may list.
const MAX_CERTS: usize = 1024;
/// The longest PEM text of one certificate.
const MAX_PEM: usize = 1024 * 1024;
/// The longest RFC 3339 time read.
const MAX_TIME: usize = 64;
/// The version of the schema that is read.
const SCHEMA_VERSION: u64 = 1;

/// The features of a testcase that certfuzz runs as they are; a testcase
/// with another feature is skipped. `has-cert-policies` and
/// `no-cert-policies` are not among them: whether the policies matter
/// depends on the target, which limbo leaves to the harness.
pub const RUNNABLE_FEATURES: [&str; 5] = [
    "name-constraint-dn",
    "max-chain-depth",
    "denial-of-service",
    "has-mldsa",
    "rfc5280-incompatible-with-webpki",
];
/// The id prefix of the testcases that follow RFC 5280.
const RFC5280_PREFIX: &str = "rfc5280::";

/// Why a testcase is not run.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Skip {
    /// It lists CRLs, which no request carries.
    Crl,
    /// It validates a client certificate; the path request has the server
    /// side only.
    ClientValidation,
    /// It restricts the key usage of the leaf, which no request carries.
    KeyUsage,
    /// It restricts the signature algorithms, which no request carries.
    SignatureAlgorithms,
    /// Its extended key usage is not one purpose (several, or one that is
    /// not serverAuth, clientAuth or anyExtendedKeyUsage).
    ExtendedKeyUsage,
    /// It conflicts with another testcase and is not the one that follows
    /// RFC 5280.
    ConflictsWith,
    /// It has this feature, which is not one of [`RUNNABLE_FEATURES`]; the
    /// first such feature of the testcase.
    Feature(String),
    /// Its validation time has a fraction of a second, which a context in
    /// whole seconds cannot carry: dropping it would turn a time after
    /// notAfter into notAfter itself.
    FractionalTime,
    /// It could not be read; see [`Limbo::unreadable`].
    Unreadable,
}

impl Skip {
    /// The name in a report.
    #[must_use]
    pub fn name(&self) -> String {
        match self {
            Self::Crl => "crl".to_owned(),
            Self::ClientValidation => "client-validation".to_owned(),
            Self::KeyUsage => "key-usage".to_owned(),
            Self::SignatureAlgorithms => "signature-algorithms".to_owned(),
            Self::ExtendedKeyUsage => "extended-key-usage".to_owned(),
            Self::ConflictsWith => "conflicts-with".to_owned(),
            Self::Feature(name) => format!("feature {name}"),
            Self::FractionalTime => "fractional-time".to_owned(),
            Self::Unreadable => "unreadable".to_owned(),
        }
    }
}

/// What a read of `limbo.json` made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limbo {
    /// The testcases the file has that the id prefix selects.
    pub selected: u64,
    /// The cases that can run, in file order.
    pub cases: Vec<ExternalPathCase>,
    /// The testcases that cannot, per reason.
    pub skipped: BTreeMap<Skip, u64>,
    /// The id and the reason of each testcase that could not be read, in
    /// file order.
    pub unreadable: Vec<(String, String)>,
}

/// Why `limbo.json` could not be read.
#[derive(Debug, thiserror::Error)]
pub enum LimboError {
    /// The input is larger than the reader takes.
    #[error("limbo.json is {len} bytes, more than the {MAX_INPUT} the reader takes")]
    TooLarge {
        /// The size of the input.
        len: usize,
    },
    /// The input is not JSON of the schema.
    #[error("limbo.json: {0}")]
    Json(#[from] serde_json::Error),
    /// The schema version is not the one read.
    #[error("limbo.json has schema version {0}, the reader takes {SCHEMA_VERSION}")]
    Version(u64),
}

#[derive(Deserialize)]
struct File {
    version: u64,
    testcases: Vec<Testcase>,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
enum Kind {
    Server,
    Client,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
enum Verdict {
    Success,
    Failure,
}

#[derive(Deserialize)]
enum PeerKind {
    #[serde(rename = "DNS")]
    Dns,
    #[serde(rename = "IP")]
    Ip,
    #[serde(rename = "RFC822")]
    Rfc822,
}

#[derive(Deserialize)]
struct Peer {
    kind: PeerKind,
    value: String,
}

/// The fields of a testcase that the reader uses; the schema has more.
#[derive(Deserialize)]
struct Testcase {
    id: String,
    #[serde(default)]
    features: Vec<String>,
    validation_kind: Kind,
    trusted_certs: Vec<String>,
    untrusted_intermediates: Vec<String>,
    peer_certificate: String,
    validation_time: Option<String>,
    #[serde(default)]
    signature_algorithms: Vec<String>,
    #[serde(default)]
    key_usage: Vec<String>,
    #[serde(default)]
    extended_key_usage: Vec<String>,
    expected_result: Verdict,
    expected_peer_name: Option<Peer>,
    max_chain_depth: Option<u64>,
    #[serde(default)]
    crls: Vec<String>,
    #[serde(default)]
    conflicts_with: Vec<String>,
}

/// Reads `json`, the text of `limbo.json`, and maps the testcases whose id
/// starts with `id_prefix` (all of them if it is empty).
///
/// # Errors
///
/// A [`LimboError`] if the input is too large, is not JSON of the schema or
/// has another schema version. A testcase that cannot be expressed, or whose
/// certificate, time, name or depth is malformed, is skipped.
pub fn read_limbo(json: &[u8], id_prefix: &str) -> Result<Limbo, LimboError> {
    if json.len() > MAX_INPUT {
        return Err(LimboError::TooLarge { len: json.len() });
    }
    let file: File = serde_json::from_slice(json)?;
    if file.version != SCHEMA_VERSION {
        return Err(LimboError::Version(file.version));
    }
    let mut limbo = Limbo {
        selected: 0,
        cases: Vec::new(),
        skipped: BTreeMap::new(),
        unreadable: Vec::new(),
    };
    for testcase in file
        .testcases
        .iter()
        .filter(|t| t.id.starts_with(id_prefix))
    {
        limbo.selected += 1;
        let skip = match case_of(testcase) {
            Ok(Ok(case)) => {
                limbo.cases.push(case);
                continue;
            }
            Ok(Err(skip)) => skip,
            Err(reason) => {
                limbo.unreadable.push((testcase.id.clone(), reason));
                Skip::Unreadable
            }
        };
        *limbo.skipped.entry(skip).or_default() += 1;
    }
    Ok(limbo)
}

/// The case of `t`, or why it is skipped; an error if it is malformed.
fn case_of(t: &Testcase) -> Result<Result<ExternalPathCase, Skip>, String> {
    if !t.crls.is_empty() || t.features.iter().any(|f| f == "has-crl") {
        return Ok(Err(Skip::Crl));
    }
    if t.validation_kind == Kind::Client {
        return Ok(Err(Skip::ClientValidation));
    }
    if !t.key_usage.is_empty() {
        return Ok(Err(Skip::KeyUsage));
    }
    if !t.signature_algorithms.is_empty() {
        return Ok(Err(Skip::SignatureAlgorithms));
    }
    let purpose = match t.extended_key_usage.as_slice() {
        [] => Some(Purpose::ServerAuth),
        [one] => match one.as_str() {
            "serverAuth" => Some(Purpose::ServerAuth),
            "clientAuth" => Some(Purpose::ClientAuth),
            "anyExtendedKeyUsage" => Some(Purpose::Any),
            _ => return Ok(Err(Skip::ExtendedKeyUsage)),
        },
        _ => return Ok(Err(Skip::ExtendedKeyUsage)),
    };
    if !t.conflicts_with.is_empty() && !t.id.starts_with(RFC5280_PREFIX) {
        return Ok(Err(Skip::ConflictsWith));
    }
    if let Some(feature) = t
        .features
        .iter()
        .find(|f| !RUNNABLE_FEATURES.contains(&f.as_str()))
    {
        return Ok(Err(Skip::Feature(feature.clone())));
    }
    if t.trusted_certs.len() + t.untrusted_intermediates.len() >= MAX_CERTS {
        return Err(format!("more than {MAX_CERTS} certificates"));
    }
    let mut certs: Vec<Vec<u8>> = Vec::new();
    let leaf = pool_index(&mut certs, decode_pem(&t.peer_certificate)?)?;
    let intermediates = pool_indices(&mut certs, &t.untrusted_intermediates)?;
    let anchors = pool_indices(&mut certs, &t.trusted_certs)?;
    let time = match &t.validation_time {
        Some(text) => {
            let (seconds, fractional) = parse_time(text)?;
            if fractional {
                return Ok(Err(Skip::FractionalTime));
            }
            seconds
        }
        None => not_before(
            certs
                .get(usize::try_from(leaf).map_err(|_| "no leaf")?)
                .ok_or("no leaf")?,
        )?
        .checked_add(1)
        .ok_or("the notBefore of the leaf is the last time")?,
    };
    let peer_name = t.expected_peer_name.as_ref().map(peer_name).transpose()?;
    let max_depth = t
        .max_chain_depth
        .map(|depth| {
            u8::try_from(depth).map_err(|_| format!("max_chain_depth {depth} is over 255"))
        })
        .transpose()?;
    Ok(Ok(ExternalPathCase {
        source: LIMBO_PROFILE,
        id: t.id.clone(),
        certs,
        leaf,
        intermediates,
        anchors,
        context: ChainContext {
            time,
            purpose,
            peer_name,
            max_depth,
            policy: None,
        },
        expect_reachable: t.expected_result == Verdict::Success,
    }))
}

/// The index of `der` in `certs`, which it is added to if it is not there.
fn pool_index(certs: &mut Vec<Vec<u8>>, der: Vec<u8>) -> Result<u32, String> {
    let at = match certs.iter().position(|c| *c == der) {
        Some(at) => at,
        None => {
            certs.push(der);
            certs.len() - 1
        }
    };
    u32::try_from(at).map_err(|_| "too many certificates".to_owned())
}

/// The indices of the certificates `pems` hold, in order, without repeats.
fn pool_indices(certs: &mut Vec<Vec<u8>>, pems: &[String]) -> Result<Vec<u32>, String> {
    let mut indices = Vec::new();
    for pem in pems {
        let at = pool_index(certs, decode_pem(pem)?)?;
        if !indices.contains(&at) {
            indices.push(at);
        }
    }
    Ok(indices)
}

fn decode_pem(pem: &str) -> Result<Vec<u8>, String> {
    if pem.len() > MAX_PEM {
        return Err(format!("a certificate of {} bytes of PEM", pem.len()));
    }
    let (label, der) =
        pem_rfc7468::decode_vec(pem.as_bytes()).map_err(|e| format!("bad PEM: {e}"))?;
    if label != "CERTIFICATE" {
        return Err(format!("PEM of a {label}, not a CERTIFICATE"));
    }
    Ok(der)
}

fn peer_name(peer: &Peer) -> Result<PeerName, String> {
    match peer.kind {
        PeerKind::Dns | PeerKind::Rfc822 if !peer.value.is_ascii() => {
            Err("a peer name that is not ASCII".to_owned())
        }
        PeerKind::Dns => Ok(PeerName::Dns(peer.value.as_bytes().to_vec())),
        PeerKind::Rfc822 => Ok(PeerName::Email(peer.value.as_bytes().to_vec())),
        PeerKind::Ip => match peer.value.parse::<IpAddr>() {
            Ok(IpAddr::V4(address)) => Ok(PeerName::Ip(address.octets().to_vec())),
            Ok(IpAddr::V6(address)) => Ok(PeerName::Ip(address.octets().to_vec())),
            Err(_) => Err(format!("{:?} is not an IP address", peer.value)),
        },
    }
}

/// Seconds since the epoch of an RFC 3339 time with a zone of `Z` or an
/// offset, and whether it has a fraction of a second (not in the seconds);
/// `T`, `t` and a space separate the date and the time.
fn parse_time(text: &str) -> Result<(i64, bool), String> {
    let bad = |e: &dyn std::fmt::Display| format!("{text:?} is not an RFC 3339 time: {e}");
    if text.len() > MAX_TIME {
        return Err(bad(&"too long"));
    }
    OffsetDateTime::parse(text, &Rfc3339)
        .map(|time| (time.unix_timestamp(), time.nanosecond() != 0))
        .map_err(|e| bad(&e))
}

/// The notBefore of the certificate `der`, in seconds since the epoch.
fn not_before(der: &[u8]) -> Result<i64, String> {
    let limits = Limits {
        max_input: MAX_PEM,
        max_nodes: 10_000,
        max_depth: 16,
        ..Limits::default()
    };
    let parsed = asn1::parse(der, limits).map_err(|e| format!("the leaf does not parse: {e}"))?;
    let unreadable = || "the leaf has no readable notBefore".to_owned();
    let time = validity_start(&parsed).ok_or_else(unreadable)?;
    let (kind, node) = time;
    let value = asn1::decode_time(parsed.bytes(&node.contents), kind);
    let fields = value
        .fields
        .filter(|_| value.valid)
        .ok_or_else(unreadable)?;
    if fields.zone != Zone::Utc {
        return Err(unreadable());
    }
    let mut civil = fields.time;
    if kind == TimeKind::Utc {
        civil.year += if civil.year < 50 { 2000 } else { 1900 };
    }
    let time = Time::new(civil).map_err(|e| format!("the notBefore of the leaf: {e}"))?;
    Ok(time.unix_seconds())
}

/// The notBefore node of a certificate and its type: the first child of
/// the validity, which follows the optional `[0]` version, the serial
/// number, the signature algorithm and the issuer (RFC 5280 4.1).
fn validity_start<'a>(parsed: &'a Parsed<'_>) -> Option<(TimeKind, &'a asn1::ParsedNode)> {
    let certificate = parsed.node(*parsed.roots().first()?)?;
    let tbs = parsed.node(*parsed.children(certificate).first()?)?;
    let fields = parsed.children(tbs);
    let version = parsed.node(*fields.first()?)?;
    let skip = usize::from(version.tag.class == Class::ContextSpecific && version.tag.number == 0);
    let validity = parsed.node(*fields.get(skip + 3)?)?;
    let not_before = parsed.node(*parsed.children(validity).first()?)?;
    let kind = match (not_before.tag.class, not_before.tag.number) {
        (Class::Universal, 23) => TimeKind::Utc,
        (Class::Universal, 24) => TimeKind::Generalized,
        _ => return None,
    };
    Some((kind, not_before))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asn1::{
        CivilTime, EncodeLimits, Tag, encode, explicit, generalized_time, integer_u64, sequence,
        utc_time,
    };
    use serde_json::{Value, json};

    const EPOCH_2020: i64 = 1_577_836_800;

    fn civil(year: u16) -> CivilTime {
        CivilTime {
            year,
            month: 1,
            day: 1,
            ..CivilTime::default()
        }
    }

    /// A certificate as far as the reader looks: the fields up to the
    /// validity are there and the rest is not, and `serial` tells two apart.
    fn cert(serial: u64, not_before: CivilTime) -> Vec<u8> {
        let version = Tag {
            class: Class::ContextSpecific,
            constructed: true,
            number: 0,
        };
        let time = if not_before.year > 2049 {
            generalized_time(&not_before)
        } else {
            utc_time(&not_before)
        };
        let tbs = sequence(vec![
            explicit(version, integer_u64(2)),
            integer_u64(serial),
            sequence(vec![]),
            sequence(vec![]),
            sequence(vec![time, utc_time(&civil(2049))]),
            sequence(vec![]),
        ]);
        let root = sequence(vec![tbs, sequence(vec![])]);
        encode(&root, &EncodeLimits::default()).expect("a small tree encodes")
    }

    fn pem(der: &[u8]) -> String {
        pem_rfc7468::encode_string("CERTIFICATE", pem_rfc7468::LineEnding::LF, der).expect("pem")
    }

    /// A testcase of the schema that maps to a case; `edit` changes it.
    fn testcase(id: &str, edit: impl FnOnce(&mut Value)) -> Value {
        let mut t = json!({
            "id": id,
            "features": [],
            "validation_kind": "SERVER",
            "trusted_certs": [pem(&cert(1, civil(2020)))],
            "untrusted_intermediates": [pem(&cert(2, civil(2020)))],
            "peer_certificate": pem(&cert(3, civil(2020))),
            "validation_time": "2020-06-01T00:00:00+00:00",
            "signature_algorithms": [],
            "key_usage": [],
            "extended_key_usage": [],
            "expected_result": "SUCCESS",
            "expected_peer_name": {"kind": "DNS", "value": "example.com"},
            "expected_peer_names": [],
            "max_chain_depth": null,
            "crls": [],
        });
        edit(&mut t);
        t
    }

    fn file(testcases: Vec<Value>) -> Vec<u8> {
        serde_json::to_vec(&json!({"version": 1, "testcases": testcases})).expect("json")
    }

    fn one(edit: impl FnOnce(&mut Value)) -> Result<Limbo, LimboError> {
        read_limbo(&file(vec![testcase("a::b", edit)]), "")
    }

    fn the_case(edit: impl FnOnce(&mut Value)) -> ExternalPathCase {
        one(edit).expect("reads").cases.pop().expect("a case")
    }

    fn skipped(edit: impl FnOnce(&mut Value)) -> Skip {
        let limbo = one(edit).expect("reads");
        assert!(limbo.cases.is_empty());
        let [(skip, &1)] = limbo.skipped.iter().collect::<Vec<_>>()[..] else {
            panic!("one skip: {:?}", limbo.skipped);
        };
        skip.clone()
    }

    #[test]
    fn maps_a_testcase_to_a_case() {
        let case = the_case(|_| {});
        assert_eq!(case.profile(), "limbo;id=a::b");
        assert_eq!(case.certs.len(), 3);
        assert_eq!(
            (case.leaf, case.intermediates.clone(), case.anchors.clone()),
            (0, vec![1], vec![2])
        );
        assert_eq!(case.certs[0], cert(3, civil(2020)));
        assert_eq!(case.certs[1], cert(2, civil(2020)));
        assert_eq!(case.certs[2], cert(1, civil(2020)));
        assert_eq!(case.context.time, EPOCH_2020 + 152 * 86_400);
        assert_eq!(case.context.purpose, Some(Purpose::ServerAuth));
        assert_eq!(
            case.context.peer_name,
            Some(PeerName::Dns(b"example.com".to_vec()))
        );
        assert_eq!(case.context.max_depth, None);
        assert_eq!(case.context.policy, None);
        assert!(case.expect_reachable);
        let failure = the_case(|t| t["expected_result"] = json!("FAILURE"));
        assert!(!failure.expect_reachable);
    }

    #[test]
    fn a_null_validation_time_is_a_second_after_the_notbefore_of_the_leaf() {
        let utc = the_case(|t| {
            t["validation_time"] = Value::Null;
            t["peer_certificate"] = json!(pem(&cert(3, civil(2020))));
        });
        assert_eq!(utc.context.time, EPOCH_2020 + 1);
        let generalized = the_case(|t| {
            t["validation_time"] = Value::Null;
            t["peer_certificate"] = json!(pem(&cert(3, civil(2050))));
        });
        assert_eq!(generalized.context.time, 2_524_608_000 + 1);
        let before_1950 = the_case(|t| {
            t["validation_time"] = Value::Null;
            t["peer_certificate"] = json!(pem(&cert(3, civil(1999))));
        });
        assert_eq!(before_1950.context.time, 915_148_800 + 1);
    }

    #[test]
    fn reads_the_forms_of_a_time() {
        let at = |text: &str| {
            the_case(|t| t["validation_time"] = json!(text))
                .context
                .time
        };
        assert_eq!(at("2020-01-01T00:00:00Z"), EPOCH_2020);
        assert_eq!(at("2020-01-01T00:00:00+00:00"), EPOCH_2020);
        assert_eq!(at("2020-01-01T00:00:00.000+00:00"), EPOCH_2020);
        assert_eq!(at("2020-01-01T02:00:00+02:00"), EPOCH_2020);
        assert_eq!(at("2019-12-31T22:30:00-01:30"), EPOCH_2020);
        assert_eq!(at("2020-01-01T00:00:00z"), EPOCH_2020);
    }

    #[test]
    fn a_validation_time_with_a_fraction_of_a_second_is_skipped_and_counted() {
        for text in ["2020-01-01T00:00:00.005Z", "2020-01-01T00:00:00.999+00:00"] {
            let skip = skipped(|t| t["validation_time"] = json!(text));
            assert_eq!(skip.name(), "fractional-time", "{text}");
        }
    }

    #[test]
    fn a_certificate_that_is_listed_twice_is_in_the_pool_once() {
        let root = pem(&cert(1, civil(2020)));
        let case = the_case(|t| {
            t["trusted_certs"] = json!([root, root]);
            t["untrusted_intermediates"] = json!([pem(&cert(2, civil(2020))), root, root]);
        });
        assert_eq!(case.certs.len(), 3);
        assert_eq!(case.intermediates, vec![1, 2]);
        assert_eq!(case.anchors, vec![2]);
        assert_eq!(case.certs[2], cert(1, civil(2020)));
    }

    #[test]
    fn a_leaf_that_is_trusted_is_one_certificate() {
        let leaf = pem(&cert(3, civil(2020)));
        let case = the_case(|t| t["trusted_certs"] = json!([leaf]));
        assert_eq!((case.leaf, case.anchors), (0, vec![0]));
    }

    #[test]
    fn maps_the_peer_name() {
        let name = |kind: &str, value: &str| {
            the_case(|t| t["expected_peer_name"] = json!({"kind": kind, "value": value}))
                .context
                .peer_name
        };
        assert_eq!(
            name("DNS", "a.example"),
            Some(PeerName::Dns(b"a.example".to_vec()))
        );
        assert_eq!(
            name("RFC822", "a@example.com"),
            Some(PeerName::Email(b"a@example.com".to_vec()))
        );
        assert_eq!(
            name("IP", "192.0.2.1"),
            Some(PeerName::Ip(vec![192, 0, 2, 1]))
        );
        let v6 = name("IP", "2001:db8::1");
        assert_eq!(
            v6,
            Some(PeerName::Ip(vec![
                0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
            ]))
        );
        assert_eq!(
            the_case(|t| t["expected_peer_name"] = Value::Null)
                .context
                .peer_name,
            None
        );
    }

    #[test]
    fn maps_the_purpose_and_the_depth() {
        let purpose = |eku: Value| the_case(|t| t["extended_key_usage"] = eku).context.purpose;
        assert_eq!(purpose(json!(["serverAuth"])), Some(Purpose::ServerAuth));
        assert_eq!(purpose(json!(["clientAuth"])), Some(Purpose::ClientAuth));
        assert_eq!(purpose(json!(["anyExtendedKeyUsage"])), Some(Purpose::Any));
        let depth = |d: Value| the_case(|t| t["max_chain_depth"] = d).context.max_depth;
        assert_eq!((depth(json!(0)), depth(json!(255))), (Some(0), Some(255)));
    }

    #[test]
    fn skips_what_a_request_cannot_express_and_counts_each_reason() {
        assert_eq!(
            skipped(|t| t["crls"] = json!(["-----BEGIN X509 CRL-----"])),
            Skip::Crl
        );
        assert_eq!(skipped(|t| t["features"] = json!(["has-crl"])), Skip::Crl);
        assert_eq!(
            skipped(|t| t["validation_kind"] = json!("CLIENT")),
            Skip::ClientValidation
        );
        assert_eq!(
            skipped(|t| t["key_usage"] = json!(["digitalSignature"])),
            Skip::KeyUsage
        );
        assert_eq!(
            skipped(|t| t["signature_algorithms"] = json!(["ECDSA_SECP256R1_SHA256"])),
            Skip::SignatureAlgorithms
        );
        assert_eq!(
            skipped(|t| t["extended_key_usage"] = json!(["serverAuth", "clientAuth"])),
            Skip::ExtendedKeyUsage
        );
        assert_eq!(
            skipped(|t| t["extended_key_usage"] = json!(["codeSigning"])),
            Skip::ExtendedKeyUsage
        );
        let names: Vec<String> = [
            Skip::Crl,
            Skip::ClientValidation,
            Skip::KeyUsage,
            Skip::SignatureAlgorithms,
            Skip::ExtendedKeyUsage,
            Skip::ConflictsWith,
            Skip::Feature("pedantic-x".to_owned()),
            Skip::Unreadable,
        ]
        .iter()
        .map(Skip::name)
        .collect();
        assert_eq!(
            names,
            [
                "crl",
                "client-validation",
                "key-usage",
                "signature-algorithms",
                "extended-key-usage",
                "conflicts-with",
                "feature pedantic-x",
                "unreadable"
            ]
        );
        let all = file(vec![
            testcase("x::1", |t| t["validation_kind"] = json!("CLIENT")),
            testcase("x::2", |t| t["validation_kind"] = json!("CLIENT")),
            testcase("x::3", |_| {}),
            testcase("y::4", |t| t["crls"] = json!(["c"])),
        ]);
        let limbo = read_limbo(&all, "").expect("reads");
        assert_eq!((limbo.selected, limbo.cases.len()), (4, 1));
        assert_eq!(
            limbo.skipped,
            BTreeMap::from([(Skip::Crl, 1), (Skip::ClientValidation, 2)])
        );
    }

    #[test]
    fn selects_testcases_by_the_prefix_of_their_id() {
        let all = file(vec![
            testcase("webpki::a", |_| {}),
            testcase("webpki::b", |t| t["validation_kind"] = json!("CLIENT")),
            testcase("rfc5280::c", |_| {}),
        ]);
        let limbo = read_limbo(&all, "webpki::").expect("reads");
        assert_eq!(limbo.selected, 2);
        let ids: Vec<&str> = limbo.cases.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(ids, ["webpki::a"]);
        assert_eq!(limbo.skipped.len(), 1);
        assert_eq!(read_limbo(&all, "none").expect("reads").selected, 0);
    }

    /// Why the testcase is unreadable.
    fn reason(edit: impl FnOnce(&mut Value)) -> String {
        let limbo = one(edit).expect("the file reads");
        assert!(limbo.cases.is_empty());
        assert_eq!(limbo.skipped, BTreeMap::from([(Skip::Unreadable, 1)]));
        let [(id, reason)] = &limbo.unreadable[..] else {
            panic!("one unreadable testcase: {:?}", limbo.unreadable);
        };
        assert_eq!(id, "a::b");
        reason.clone()
    }

    #[test]
    fn a_malformed_testcase_is_unreadable_and_named() {
        assert!(reason(|t| t["peer_certificate"] = json!("not pem")).starts_with("bad PEM"));
        let key = pem_rfc7468::encode_string("PRIVATE KEY", pem_rfc7468::LineEnding::LF, b"x")
            .expect("pem");
        assert!(reason(|t| t["trusted_certs"] = json!([key])).contains("PRIVATE KEY"));
        let huge = "A".repeat(MAX_PEM + 1);
        assert!(reason(|t| t["trusted_certs"] = json!([huge])).contains("bytes of PEM"));
        let many = vec![pem(&cert(9, civil(2020))); MAX_CERTS];
        assert!(reason(|t| t["untrusted_intermediates"] = json!(many)).contains("more than"));
        for time in [
            "yesterday",
            "2020-01-01",
            "2020-01-01T00:00:00",
            "2020-01-01T00:00:00.Z",
            "2020-13-01T00:00:00Z",
            "2020-01-01T00:00:60Z",
            "2020-01-01T00:00:00+2:00",
            "2020-01-01T00:00:00+24:00",
            "２０２０-01-01T00:00:00Z",
        ] {
            reason(|t| t["validation_time"] = json!(time));
        }
        reason(|t| t["validation_time"] = json!("2020-01-01T00:00:00Z".repeat(10)));
        reason(|t| t["max_chain_depth"] = json!(256));
        reason(|t| t["expected_peer_name"] = json!({"kind": "IP", "value": "300.0.0.1"}));
        reason(|t| t["expected_peer_name"] = json!({"kind": "DNS", "value": "ex\u{e4}mple.com"}));
        reason(|t| {
            t["validation_time"] = Value::Null;
            t["peer_certificate"] = json!(pem(b"not a certificate"));
        });
        reason(|t| {
            t["validation_time"] = Value::Null;
            t["peer_certificate"] = json!(pem(&encode(
                &sequence(vec![sequence(vec![])]),
                &EncodeLimits::default()
            )
            .expect("encodes")));
        });
    }

    #[test]
    fn a_malformed_testcase_does_not_stop_the_others() {
        let all = file(vec![
            testcase("x::1", |_| {}),
            testcase("x::2", |t| t["peer_certificate"] = json!("not pem")),
            testcase("x::3", |t| t["validation_time"] = json!("yesterday")),
            testcase("x::4", |_| {}),
        ]);
        let limbo = read_limbo(&all, "").expect("reads");
        assert_eq!((limbo.selected, limbo.cases.len()), (4, 2));
        assert_eq!(limbo.skipped, BTreeMap::from([(Skip::Unreadable, 2)]));
        let ids: Vec<&str> = limbo.unreadable.iter().map(|(id, _)| id.as_str()).collect();
        assert_eq!(ids, ["x::2", "x::3"]);
    }

    #[test]
    fn runs_the_features_that_need_nothing_and_skips_any_other() {
        for feature in RUNNABLE_FEATURES {
            let case = the_case(|t| t["features"] = json!([feature]));
            assert_eq!(case.id, "a::b");
        }
        let both = skipped(|t| t["features"] = json!(["max-chain-depth", "pedantic-x", "other"]));
        assert_eq!(both, Skip::Feature("pedantic-x".to_owned()));
        let unknown = skipped(|t| t["features"] = json!(["a-new-feature"]));
        assert_eq!(unknown.name(), "feature a-new-feature");
    }

    #[test]
    fn the_policy_features_are_target_relative_and_so_are_skipped() {
        for feature in ["has-cert-policies", "no-cert-policies"] {
            let skip = skipped(|t| t["features"] = json!([feature]));
            assert_eq!(skip.name(), format!("feature {feature}"));
        }
    }

    #[test]
    fn of_a_conflicting_pair_the_rfc5280_testcase_runs() {
        let pair = |a: &str, b: &str| {
            let ids = [a, b];
            let testcases = ids
                .iter()
                .zip(ids.iter().rev())
                .map(|(id, other)| testcase(id, |t| t["conflicts_with"] = json!([other])))
                .collect();
            let limbo = read_limbo(&file(testcases), "").expect("reads");
            let run: Vec<String> = limbo.cases.iter().map(|c| c.id.clone()).collect();
            (run, limbo.skipped)
        };
        let (run, skipped) = pair("rfc5280::a", "webpki::a");
        assert_eq!(run, ["rfc5280::a"]);
        assert_eq!(skipped, BTreeMap::from([(Skip::ConflictsWith, 1)]));
        let (run, skipped) = pair("webpki::a", "boringssl::a");
        assert!(run.is_empty());
        assert_eq!(skipped, BTreeMap::from([(Skip::ConflictsWith, 2)]));
        let alone = the_case(|t| t["conflicts_with"] = json!([]));
        assert_eq!(alone.id, "a::b");
        let selected = read_limbo(
            &file(vec![
                testcase("rfc5280::a", |t| t["conflicts_with"] = json!(["webpki::a"])),
                testcase("webpki::a", |t| t["conflicts_with"] = json!(["rfc5280::a"])),
            ]),
            "webpki::",
        )
        .expect("reads");
        assert_eq!(selected.skipped, BTreeMap::from([(Skip::ConflictsWith, 1)]));
    }

    #[test]
    fn a_lowercase_t_and_a_time_before_1950_are_read() {
        let at = |text: &str| {
            the_case(|t| t["validation_time"] = json!(text))
                .context
                .time
        };
        assert_eq!(at("2020-01-01t00:00:00Z"), EPOCH_2020);
        assert_eq!(at("1900-01-01T00:00:00Z"), -2_208_988_800);
    }

    #[test]
    fn refuses_input_that_is_not_limbo_json() {
        let json_error = |bytes: &[u8]| matches!(read_limbo(bytes, ""), Err(LimboError::Json(_)));
        assert!(json_error(b""));
        assert!(json_error(b"{"));
        assert!(json_error(b"[]"));
        assert!(json_error(br#"{"version": 1}"#));
        assert!(json_error(&[0xff, 0xfe]));
        assert!(json_error(&b"[".repeat(100_000)));
        let kind = |kind: &str| file(vec![testcase("k", |t| t["validation_kind"] = json!(kind))]);
        assert!(json_error(&kind("PEER")));
        let peer = file(vec![testcase("k", |t| {
            t["expected_peer_name"] = json!({"kind": "URI", "value": "x"});
        })]);
        assert!(json_error(&peer));
        assert!(matches!(
            read_limbo(br#"{"version": 2, "testcases": []}"#, ""),
            Err(LimboError::Version(2))
        ));
        let empty = read_limbo(br#"{"version": 1, "testcases": []}"#, "").expect("reads");
        assert_eq!(
            (empty.selected, empty.cases.len(), empty.skipped.len()),
            (0, 0, 0)
        );
    }

    /// The pinned file, if `cargo xtask fetch-limbo` has fetched it.
    #[test]
    fn reads_the_pinned_file_when_it_is_there() {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/limbo/limbo.json");
        let Ok(json) = std::fs::read(path) else {
            return;
        };
        let limbo = read_limbo(&json, "").expect("the pinned file reads");
        assert_eq!(limbo.selected, 9807);
        let skipped: u64 = limbo.skipped.values().sum();
        assert_eq!(limbo.cases.len() as u64 + skipped, 9807);
        assert_eq!(limbo.skipped.get(&Skip::Crl), Some(&22));
        assert_eq!(limbo.skipped.get(&Skip::ClientValidation), Some(&10));
        let case = limbo
            .cases
            .iter()
            .find(|c| c.id.starts_with("pathlen::max-chain-depth-1-self-issued"));
        assert_eq!(case.map(|c| c.context.max_depth), Some(Some(1)));
        assert_eq!(case.map(|c| c.expect_reachable), Some(true));
        let time = |id: &str| {
            limbo
                .cases
                .iter()
                .find(|c| c.id == id)
                .map(|c| c.context.time)
        };
        // Null time, and a leaf valid from 1970-01-01T00:00:01Z.
        assert_eq!(time("pathlen::max-chain-depth-0"), Some(2));
    }
}
