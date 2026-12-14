// SPDX-License-Identifier: Apache-2.0
//! Engine generators for the certificate building blocks and for minimal
//! certificates: conforming values only; violations are applied to them
//! afterwards.

use super::aia::{AccessDescription, AuthorityInfoAccess, SubjectInfoAccess};
use super::algorithm::{SignatureAlgorithm, signature_algorithm};
use super::alt_name::{EdiPartyName, GeneralName, IssuerAltName, OrAddress, SubjectAltName};
use super::certificate::{Extension, Tbs, assemble};
use super::crl_dp::{CrlDistributionPoints, DistributionPoint, DistributionPointName};
use super::directory_attributes::{DirectoryAttribute, SubjectDirectoryAttributes};
use super::extensions::{BasicConstraints, ExtKeyUsage, KeyUsage};
use super::inhibit_any_policy::InhibitAnyPolicy;
use super::key_id::{
    AuthorityKeyIdentifier, SubjectKeyIdentifier, key_identifier, same_public_key,
};
use super::keys::{KeyKind, KeyPool, PoolError, key_indices};
use super::name::{Attribute, Name, Rdn, StringType, preferred_string_type};
use super::name_constraints::{GeneralSubtree, NameConstraints, ip_range};
use super::oid::{self, Arcs};
use super::policies::{
    CertificatePolicies, DisplayText, PolicyInformation, PolicyQualifier, UserNotice,
};
use super::policy_constraints::PolicyConstraints;
use super::policy_mappings::{PolicyMapping, PolicyMappings};
use super::rules::label_certificate_rules_with_keys;
use super::serial::Serial;
use super::signer::{KeySigner, Signer};
use super::time::{Time, Validity, days_in_month};
use crate::asn1::{CivilTime, EncodeLimits, Label, Node, collect_labels, encode, octet_string};
use crate::engine::{
    Generator, SpanLabel, Stop, TestCase, booleans, bytes, integers, labeled, vec,
};
use std::borrow::Cow;

const NAME: SpanLabel = SpanLabel::from_name("pki.name");
const RDN: SpanLabel = SpanLabel::from_name("pki.rdn");
const ATTRIBUTE: SpanLabel = SpanLabel::from_name("pki.attribute");
const TIME: SpanLabel = SpanLabel::from_name("pki.time");
const VALIDITY: SpanLabel = SpanLabel::from_name("pki.validity");
const SERIAL: SpanLabel = SpanLabel::from_name("pki.serial");
const BASIC_CONSTRAINTS: SpanLabel = SpanLabel::from_name("pki.basic-constraints");
const KEY_USAGE: SpanLabel = SpanLabel::from_name("pki.key-usage");
const EXT_KEY_USAGE: SpanLabel = SpanLabel::from_name("pki.ext-key-usage");
const GENERAL_NAME: SpanLabel = SpanLabel::from_name("pki.general-name");
const SUBJECT_ALT_NAME: SpanLabel = SpanLabel::from_name("pki.subject-alt-name");
const AUTHORITY_KEY_IDENTIFIER: SpanLabel = SpanLabel::from_name("pki.authority-key-identifier");
const SUBJECT_KEY_IDENTIFIER: SpanLabel = SpanLabel::from_name("pki.subject-key-identifier");
const CERTIFICATE_POLICIES: SpanLabel = SpanLabel::from_name("pki.certificate-policies");
const NAME_CONSTRAINTS: SpanLabel = SpanLabel::from_name("pki.name-constraints");
const CRL_DISTRIBUTION_POINTS: SpanLabel = SpanLabel::from_name("pki.crl-dp");
const AUTHORITY_INFO_ACCESS: SpanLabel = SpanLabel::from_name("pki.authority-info-access");
const ISSUER_ALT_NAME: SpanLabel = SpanLabel::from_name("pki.issuer-alt-name");
const POLICY_MAPPINGS: SpanLabel = SpanLabel::from_name("pki.policy-mappings");
const POLICY_CONSTRAINTS: SpanLabel = SpanLabel::from_name("pki.policy-constraints");
const INHIBIT_ANY_POLICY: SpanLabel = SpanLabel::from_name("pki.inhibit-any-policy");
const SUBJECT_DIRECTORY_ATTRIBUTES: SpanLabel =
    SpanLabel::from_name("pki.subject-directory-attributes");
const SUBJECT_INFO_ACCESS: SpanLabel = SpanLabel::from_name("pki.subject-info-access");
const TBS: SpanLabel = SpanLabel::from_name("pki.tbs");
const CERTIFICATE: SpanLabel = SpanLabel::from_name("pki.certificate");

/// The OID of the extension that generated certificates may carry: under
/// the private enterprise number 32473, which RFC 5612 reserves for
/// documentation, so that no profile or vendor gives it a meaning.
pub(super) const OPAQUE_EXTENSION: Arcs = &[1, 3, 6, 1, 4, 1, 32473, 1];

/// The attribute types names are drawn from, each with the most characters
/// its value may have: the upper bound of RFC 5280 appendix A.1 where it
/// gives one, 63 for domainComponent (a DNS label), the bound of
/// X520LocalityName and X520StateOrProvinceName for the jurisdiction
/// attributes, which the EV Guidelines give their syntax, and 32 for the
/// X.520 attributes that RFC 5280 does not define, which is below their
/// X.520 bounds.
const ATTRIBUTES: &[(Arcs, usize)] = &[
    //= https://www.rfc-editor.org/rfc/rfc5280#appendix-A.1
    //= type=implementation
    //# ub-common-name INTEGER ::= 64
    //# ub-locality-name INTEGER ::= 128
    //# ub-state-name INTEGER ::= 128
    //# ub-organization-name INTEGER ::= 64
    //# ub-organizational-unit-name INTEGER ::= 64
    (oid::COMMON_NAME, 64),
    (oid::COUNTRY_NAME, 2),
    (oid::ORGANIZATION_NAME, 64),
    (oid::ORGANIZATIONAL_UNIT_NAME, 64),
    (oid::LOCALITY_NAME, 128),
    (oid::STATE_OR_PROVINCE_NAME, 128),
    //= https://www.rfc-editor.org/rfc/rfc5280#appendix-A.1
    //= type=implementation
    //# ub-serial-number INTEGER ::= 64
    (oid::SERIAL_NUMBER, 64),
    //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.4
    //= type=implementation
    //# In addition, implementations of this specification MUST be prepared
    //# to receive the domainComponent attribute, as defined in [RFC4519].
    (oid::DOMAIN_COMPONENT, 63),
    //= https://www.rfc-editor.org/rfc/rfc5280#appendix-A.1
    //= type=implementation
    //# ub-emailaddress-length INTEGER ::= 255
    (oid::EMAIL_ADDRESS, 255),
    (oid::JURISDICTION_COUNTRY, 2),
    (oid::STREET_ADDRESS, 32),
    (oid::BUSINESS_CATEGORY, 32),
    (oid::POSTAL_CODE, 32),
    (oid::ORGANIZATION_IDENTIFIER, 32),
    (oid::JURISDICTION_LOCALITY, 128),
    (oid::JURISDICTION_STATE_OR_PROVINCE, 128),
];

/// Characters that every string type of an attribute can hold.
pub(super) const ALPHABET: &[u8] =
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

/// Characters outside ASCII but inside the Basic Multilingual Plane, from
/// Latin-1, Greek, Cyrillic, CJK and Hangul; `ß` and `Ω` fold differently
/// under case-insensitive comparison.
const BMP_CHARACTERS: &[char] = &[
    '\u{e9}', '\u{df}', '\u{3a9}', '\u{416}', '\u{4e2d}', '\u{65e5}', '\u{ac00}',
];

/// Characters outside the Basic Multilingual Plane, which a BMPString
/// cannot hold: an emoji, a Gothic letter and a CJK extension B ideograph.
const ASTRAL_CHARACTERS: &[char] = &['\u{1f600}', '\u{10348}', '\u{20000}'];

pub(super) fn text(
    len: std::ops::RangeInclusive<usize>,
    alphabet: &'static [u8],
) -> impl Generator<String> {
    let last = u64::try_from(alphabet.len() - 1).expect("alphabets are short");
    crate::engine::map(vec(len, integers(0..=last)), move |indices| {
        indices
            .into_iter()
            .filter_map(|i| usize::try_from(i).ok().and_then(|i| alphabet.get(i)))
            .map(|&b| char::from(b))
            .collect()
    })
}

/// Text of `len` characters of [`ALPHABET`] and `extra`, drawn as one byte
/// string, so that a long value costs one choice instead of two per
/// character.
fn wide_text(
    tc: &mut TestCase,
    len: std::ops::RangeInclusive<usize>,
    extra: &[&'static [char]],
) -> Result<String, Stop> {
    let alphabet: Vec<char> = ALPHABET
        .iter()
        .map(|&b| char::from(b))
        .chain(extra.iter().flat_map(|chars| chars.iter().copied()))
        .collect();
    Ok(bytes(len)
        .draw(tc)?
        .into_iter()
        .filter_map(|b| alphabet.get(usize::from(b) % alphabet.len()))
        .collect())
}

/// The string types of the DirectoryString values of a name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Strings {
    /// UTF8String or PrintableString, drawn per value, as RFC 5280 asks.
    Modern,
    /// One of the types RFC 5280 leaves to CAs that used them before, for
    /// every value of the name.
    Legacy(StringType),
}

/// The [`Strings`] of an issuer's name: one time in fifty each, all of its
/// DirectoryString values are TeletexString, BMPString or
/// UniversalString. Shrinks to [`Strings::Modern`].
fn issuer_strings(tc: &mut TestCase) -> Result<Strings, Stop> {
    //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.4
    //= type=implementation
    //# CAs
    //# conforming to this profile MUST use either the PrintableString or
    //# UTF8String encoding of DirectoryString, with two exceptions.  When
    //# CAs have previously issued certificates with issuer fields with
    //# attributes encoded using TeletexString, BMPString, or
    //# UniversalString, then the CA MAY continue to use these encodings of
    //# the DirectoryString to preserve backward compatibility.
    Ok(match integers(0..=49).draw(tc)? {
        47 => Strings::Legacy(StringType::Teletex),
        48 => Strings::Legacy(StringType::Bmp),
        49 => Strings::Legacy(StringType::Universal),
        _ => Strings::Modern,
    })
}

/// A value of at most `upper` characters for `string_type`: seven times in
/// ten 1 to 12 letters and digits, else a longer value, a value of exactly
/// `upper` characters, or, for the types that hold all of Unicode (BMPString
/// only its first plane), a value with characters outside ASCII. A
/// TeletexString stays ASCII, since what its other octets mean is up to the
/// reader (RFC 5280 8). Shrinks to `a`.
fn attribute_value(
    tc: &mut TestCase,
    string_type: StringType,
    upper: usize,
) -> Result<String, Stop> {
    let short = 12.min(upper);
    let unicode: &[&'static [char]] = match string_type {
        StringType::Utf8 | StringType::Universal => &[BMP_CHARACTERS, ASTRAL_CHARACTERS],
        StringType::Bmp => &[BMP_CHARACTERS],
        _ => &[],
    };
    match integers(0..=9).draw(tc)? {
        7 if upper > short + 1 => wide_text(tc, short + 1..=upper - 1, &[]),
        8 => wide_text(tc, upper..=upper, &[]),
        9 if !unicode.is_empty() => wide_text(tc, 1..=upper, unicode),
        _ => text(1..=short, ALPHABET).draw(tc),
    }
}

fn attribute(strings: Strings) -> impl Generator<Attribute> {
    labeled(ATTRIBUTE, move |tc: &mut TestCase| {
        let last = u64::try_from(ATTRIBUTES.len() - 1).expect("a short list");
        let index = integers(0..=last).draw(tc)?;
        let (oid, upper) = usize::try_from(index)
            .ok()
            .and_then(|i| ATTRIBUTES.get(i))
            .copied()
            .ok_or_else(|| tc.reject())?;
        let preferred = preferred_string_type(oid);
        // Only DirectoryString attributes may be of several types; the
        // others (X520countryName, X520SerialNumber, jurisdictionCountry,
        // the IA5String ones) have just one, and a different type would
        // break the schema without a label.
        let string_type = match strings {
            _ if preferred != StringType::Utf8 => preferred,
            Strings::Legacy(legacy) => legacy,
            Strings::Modern if booleans().draw(tc)? => StringType::Printable,
            Strings::Modern => StringType::Utf8,
        };
        let country = oid == self::oid::COUNTRY_NAME || oid == self::oid::JURISDICTION_COUNTRY;
        let value = if country {
            text(2..=2, b"ABCDEFGHIJKLMNOPQRSTUVWXYZ").draw(tc)?
        } else {
            attribute_value(tc, string_type, upper)?
        };
        Ok(Attribute::with_type(oid, string_type, &value))
    })
}

/// `name` with each value of a legacy DirectoryString type
/// (TeletexString, BMPString, UniversalString) as a UTF8String of the same
/// text.
fn without_legacy_strings(name: &Name) -> Name {
    let rdns = name.0.iter().map(|rdn| {
        let attributes = rdn.attributes().iter().map(|a| {
            let legacy = matches!(
                a.string_type,
                StringType::Teletex | StringType::Bmp | StringType::Universal
            );
            let string_type = if legacy {
                StringType::Utf8
            } else {
                a.string_type
            };
            Attribute {
                string_type,
                ..a.clone()
            }
        });
        Rdn::new(attributes.collect()).expect("an RDN of an RDN's attributes is not empty")
    });
    Name(rdns.collect())
}

/// Names of one to four RDNs of one to three attributes of distinct types
/// each, whose DirectoryString values are UTF8String or PrintableString,
/// so that the simplest name is `CN=a`: the names of [`names`] without the
/// types only an issuer may use.
pub fn plain_names() -> impl Generator<Name> {
    crate::engine::map(names(), |name| without_legacy_strings(&name))
}

/// Names as an issuer may have them: one to four RDNs of one to three
/// attributes of distinct types each, whose DirectoryString values are
/// UTF8String or PrintableString, or, one time in fifty each, all
/// TeletexString, BMPString or UniversalString, so that the simplest name
/// is `CN=a`. An attribute whose type is already in
/// its RDN is dropped, since an RDN holds one value of each type (X.501).
/// Only the issuer and a CA's subject take them (RFC 5280 4.1.2.4); other
/// names come from [`plain_names`].
pub fn names() -> impl Generator<Name> {
    labeled(NAME, |tc: &mut TestCase| {
        let strings = issuer_strings(tc)?;
        let rdn = labeled(RDN, vec(1..=3, attribute(strings)));
        let rdns = vec(1..=4, rdn).draw(tc)?;
        let rdns = rdns
            .into_iter()
            .map(|attributes| {
                let mut distinct: Vec<Attribute> = Vec::new();
                for attribute in attributes {
                    if !distinct.iter().any(|a| a.oid == attribute.oid) {
                        distinct.push(attribute);
                    }
                }
                Rdn::new(distinct).map_err(|_| Stop::Invalid)
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Name(rdns))
    })
}

/// Times of the years `years`, on any day of their month, whole seconds,
/// shrinking to the first second of the first year.
pub(super) fn times_of_years(years: std::ops::RangeInclusive<u64>) -> impl Generator<Time> {
    move |tc: &mut TestCase| {
        let mut field = |lo: u64, hi: u64| integers(lo..=hi).draw(tc);
        let narrow = |value: u64| u8::try_from(value).map_err(|_| Stop::Invalid);
        let year =
            u16::try_from(field(*years.start(), *years.end())?).map_err(|_| Stop::Invalid)?;
        let month = narrow(field(1, 12)?)?;
        let civil = CivilTime {
            year,
            month,
            day: narrow(field(1, u64::from(days_in_month(year, month)))?)?,
            hour: narrow(field(0, 23)?)?,
            minute: narrow(field(0, 59)?)?,
            second: narrow(field(0, 59)?)?,
            nanos: 0,
        };
        Time::new(civil).map_err(|_| Stop::Invalid)
    }
}

/// The time `year-month-day hour:minute:second`, UTC.
///
/// # Errors
///
/// [`Stop::Invalid`] if there is no such time.
pub(super) fn time_at(
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
) -> Result<Time, Stop> {
    Time::new(CivilTime {
        year,
        month,
        day,
        hour,
        minute,
        second,
        nanos: 0,
    })
    .map_err(|_| Stop::Invalid)
}

/// The last time RFC 5280 encodes as UTCTime, 2049-12-31T23:59:59Z.
pub(super) fn last_utc_time() -> Result<Time, Stop> {
    time_at(2049, 12, 31, 23, 59, 59)
}

/// The first time RFC 5280 encodes as GeneralizedTime,
/// 2050-01-01T00:00:00Z.
pub(super) fn first_generalized_time() -> Result<Time, Stop> {
    time_at(2050, 1, 1, 0, 0, 0)
}

/// The notAfter of a certificate with no well-defined expiration date,
/// 99991231235959Z.
pub(super) fn no_expiration() -> Result<Time, Stop> {
    //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.5
    //= type=implementation
    //# To indicate that a certificate has no well-defined expiration date,
    //# the notAfter SHOULD be assigned the GeneralizedTime value of
    //# 99991231235959Z.
    time_at(9999, 12, 31, 23, 59, 59)
}

/// A time on 29 February of a leap year from 1952 to 2096.
pub(super) fn leap_days() -> impl Generator<Time> {
    |tc: &mut TestCase| {
        let mut field = |lo: u64, hi: u64| integers(lo..=hi).draw(tc);
        let narrow = |value: u64| u8::try_from(value).map_err(|_| Stop::Invalid);
        let year = u16::try_from(1952 + 4 * field(0, 36)?).map_err(|_| Stop::Invalid)?;
        time_at(
            year,
            2,
            29,
            narrow(field(0, 23)?)?,
            narrow(field(0, 59)?)?,
            narrow(field(0, 59)?)?,
        )
    }
}

/// Times from 1950 to 9999 without fractional seconds: mostly from 1990 to
/// 2100, which cover the change from UTCTime to GeneralizedTime in 2050,
/// and one time in 26 each a year from 1950 to 1989 (UTCTime `YY` of 50 or
/// more), a year from 2101 to 9999, 29 February of a leap year, the last
/// UTCTime, the first GeneralizedTime and 99991231235959Z. Any day of a
/// month comes up. Shrinks to 1990-01-01T00:00:00Z.
pub fn times() -> impl Generator<Time> {
    labeled(TIME, |tc: &mut TestCase| {
        match integers(0..=25).draw(tc)? {
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.5.1
            //= type=implementation
            //# Where YY is less than 50, the year SHALL be interpreted as 20YY.
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.5.1
            //= type=implementation
            //# Conforming
            //# systems MUST interpret the year field (YY) as follows:
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.5
            //= type=implementation
            //# Conforming applications MUST be able to process validity dates that
            //# are encoded in either UTCTime or GeneralizedTime.
            0..=19 => times_of_years(1990..=2100).draw(tc),
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.5.1
            //= type=implementation
            //# Where YY is greater than or equal to 50, the year SHALL be
            //# interpreted as 19YY; and
            20 => times_of_years(1950..=1989).draw(tc),
            21 => times_of_years(2101..=9999).draw(tc),
            22 => leap_days().draw(tc),
            23 => last_utc_time(),
            24 => first_generalized_time(),
            _ => no_expiration(),
        }
    })
}

fn key(time: &Time) -> [u16; 6] {
    let c = time.civil();
    [
        c.year,
        u16::from(c.month),
        u16::from(c.day),
        u16::from(c.hour),
        u16::from(c.minute),
        u16::from(c.second),
    ]
}

/// Validities whose `notBefore` is not after `notAfter`.
pub fn validities() -> impl Generator<Validity> {
    labeled(VALIDITY, |tc: &mut TestCase| {
        let a = times().draw(tc)?;
        let b = times().draw(tc)?;
        let (not_before, not_after) = if key(&a) <= key(&b) { (a, b) } else { (b, a) };
        Ok(Validity {
            not_before,
            not_after,
        })
    })
}

/// Serial numbers as the Baseline Requirements ask: greater than zero,
/// below 2^159, and at least 64 bits drawn from the case. The leading octet
/// is 1 to 0x7f, followed by 8 to 19 octets of any value, so shrinking
/// ends at the serial number 1 followed by eight zero octets.
pub fn serials() -> impl Generator<Serial> {
    labeled(SERIAL, |tc: &mut TestCase| {
        let first = integers(1..=0x7f).draw(tc)?;
        let mut magnitude = vec![u8::try_from(first).map_err(|_| Stop::Invalid)?];
        magnitude.extend(bytes(8..=19).draw(tc)?);
        Serial::from_magnitude(&magnitude).map_err(|_| tc.reject())
    })
}

/// Serial numbers for the generic profile, which unlike the Baseline
/// Requirements asks for no entropy: eight times in ten [`serials`], else
/// a short INTEGER of 1 to 8 octets, or the longest one, of 20 octets, whose
/// leading zero octet keeps a magnitude with its top bit set positive.
/// Shrinks as [`serials`] does.
pub fn rfc5280_serials() -> impl Generator<Serial> {
    labeled(SERIAL, |tc: &mut TestCase| {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.2
        //= type=implementation
        //# The serial number MUST be a positive integer assigned by the CA to
        //# each certificate.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.2
        //= type=implementation
        //# Conforming CAs MUST NOT
        //# use serialNumber values longer than 20 octets.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.2
        //= type=implementation
        //# Certificate users MUST be able to
        //# handle serialNumber values up to 20 octets.
        let (first, rest) = match integers(0..=9).draw(tc)? {
            8 => (integers(1..=0x7f).draw(tc)?, bytes(0..=7).draw(tc)?),
            9 => (integers(0x80..=0xff).draw(tc)?, bytes(18..=18).draw(tc)?),
            _ => return serials().draw(tc),
        };
        let mut magnitude = vec![u8::try_from(first).map_err(|_| Stop::Invalid)?];
        magnitude.extend(rest);
        Serial::from_magnitude(&magnitude).map_err(|_| tc.reject())
    })
}

/// The type of an `otherName`, under the documentation arc of RFC 5612.
const OTHER_NAME_TYPE: Arcs = &[1, 3, 6, 1, 4, 1, 32473, 2];

/// The `registeredID` of a GeneralName, under the documentation arc of
/// RFC 5612.
const REGISTERED_ID: Arcs = &[1, 3, 6, 1, 4, 1, 32473, 7];

/// IDNA A-labels (RFC 3490 ToASCII) of `bücher`, `münchen` and `中国`.
const A_LABELS: &[&str] = &["xn--bcher-kva", "xn--mnchen-3ya", "xn--fiqs8s"];

/// The key purposes extKeyUsage values are drawn from.
const PURPOSES: &[Arcs] = &[
    oid::KP_SERVER_AUTH,
    oid::KP_CLIENT_AUTH,
    oid::KP_CODE_SIGNING,
    oid::KP_EMAIL_PROTECTION,
    oid::KP_TIME_STAMPING,
    oid::KP_OCSP_SIGNING,
    oid::ANY_EXTENDED_KEY_USAGE,
];

/// basicConstraints values: `cA` and, for a CA, sometimes a
/// `pathLenConstraint` of 0 to 10. Shrinks to the empty end-entity value.
pub fn basic_constraints() -> impl Generator<BasicConstraints> {
    labeled(BASIC_CONSTRAINTS, |tc: &mut TestCase| {
        let ca = booleans().draw(tc)?;
        let with_length = booleans().draw(tc)?;
        let length = integers(0..=10).draw(tc)?;
        Ok(BasicConstraints {
            ca,
            path_len: (ca && with_length).then_some(length),
        })
    })
}

/// The keyUsage bits a key of `kind` may assert: no keyEncipherment or
/// dataEncipherment for an algorithm that cannot encrypt (RFC 5480 3, RFC
/// 8410 5, RFC 9881 5); keyAgreement, encipherOnly and decipherOnly for
/// EC keys, and only those for X25519 and X448 keys, which do not sign.
fn allowed_usage(kind: KeyKind) -> u16 {
    let signing = (KeyUsage::DIGITAL_SIGNATURE
        | KeyUsage::NON_REPUDIATION
        | KeyUsage::KEY_CERT_SIGN
        | KeyUsage::CRL_SIGN)
        .bits();
    let encryption = (KeyUsage::KEY_ENCIPHERMENT | KeyUsage::DATA_ENCIPHERMENT).bits();
    let agreement =
        (KeyUsage::KEY_AGREEMENT | KeyUsage::ENCIPHER_ONLY | KeyUsage::DECIPHER_ONLY).bits();
    let name = kind.name();
    if name.starts_with("rsa") {
        signing | encryption
    } else if name.starts_with("ecdsa") {
        signing | agreement
    } else if !kind.signs() {
        agreement
    } else {
        signing
    }
}

/// keyUsage values for a certificate of a key of `kind`, with at least one
/// bit set, shrinking to digitalSignature (keyAgreement for X25519 and
/// X448). Only bits the algorithm allows
/// are drawn, encipherOnly and decipherOnly come only with keyAgreement
/// (their meaning is undefined without it, RFC 5280 4.2.1.3, and some
/// readers reject it) and never both (RFC 5480 3), and an Ed25519 value
/// has digitalSignature or nonRepudiation unless it has keyCertSign (RFC
/// 8410 5, which asks it of end-entity certificates).
///
/// An EC value follows RFC 5480 3: keyCertSign is what makes a certificate
/// a CA here (`tbs_parts` gives it cA), a CA has no keyAgreement,
/// encipherOnly or decipherOnly (a SHOULD NOT), and an end-entity
/// certificate has none of keyCertSign and cRLSign. An X25519 or X448
/// value has keyAgreement, and at times one of encipherOnly and
/// decipherOnly (RFC 8410 5).
pub fn key_usages(kind: KeyKind) -> impl Generator<KeyUsage> {
    labeled(KEY_USAGE, move |tc: &mut TestCase| {
        let drawn = u16::try_from(integers(1..=0x1ff).draw(tc)?).map_err(|_| Stop::Invalid)?;
        let mut bits = drawn & allowed_usage(kind);
        //= https://www.rfc-editor.org/rfc/rfc8410#section-5
        //= type=implementation
        //# If the keyUsage extension is present in a certificate that indicates
        //# id-X25519 or id-X448 in SubjectPublicKeyInfo, then the following MUST
        //# be present:
        //#
        //#         keyAgreement;
        if !kind.signs() {
            bits |= KeyUsage::KEY_AGREEMENT.bits();
        }
        if kind.name().starts_with("ecdsa") {
            if bits & KeyUsage::KEY_CERT_SIGN.bits() != 0 {
                bits &=
                    !(KeyUsage::KEY_AGREEMENT | KeyUsage::ENCIPHER_ONLY | KeyUsage::DECIPHER_ONLY)
                        .bits();
            } else {
                bits &= !KeyUsage::CRL_SIGN.bits();
            }
        }
        if bits & KeyUsage::KEY_AGREEMENT.bits() == 0 {
            bits &= !(KeyUsage::ENCIPHER_ONLY | KeyUsage::DECIPHER_ONLY).bits();
        } else if bits & (KeyUsage::ENCIPHER_ONLY | KeyUsage::DECIPHER_ONLY).bits()
            == (KeyUsage::ENCIPHER_ONLY | KeyUsage::DECIPHER_ONLY).bits()
        {
            bits &= !KeyUsage::DECIPHER_ONLY.bits();
        }
        let signs =
            (KeyUsage::DIGITAL_SIGNATURE | KeyUsage::NON_REPUDIATION | KeyUsage::KEY_CERT_SIGN)
                .bits();
        if bits == 0 || (kind.name() == "ed25519" && bits & signs == 0) {
            bits |= KeyUsage::DIGITAL_SIGNATURE.bits();
        }
        Ok(KeyUsage::from_bits(bits))
    })
}

/// The signature algorithms an RSA key of the pool signs with besides its
/// own sha256WithRSAEncryption, all of them conforming: RFC 8017 A.2.4 and
/// BR 7.1.3.2.1 list them.
#[cfg(feature = "rsa")]
const RSA_ALGORITHMS: [SignatureAlgorithm; 5] = {
    use super::algorithm::Hash;
    [
        SignatureAlgorithm::RsaPkcs1(Hash::Sha384),
        SignatureAlgorithm::RsaPkcs1(Hash::Sha512),
        SignatureAlgorithm::RsaPss(Hash::Sha256),
        SignatureAlgorithm::RsaPss(Hash::Sha384),
        SignatureAlgorithm::RsaPss(Hash::Sha512),
    ]
};

/// The signature algorithm `issuer` signs a certificate with when it is
/// not its own, shrinking to `None`, the key's own. Only an RSA key draws
/// (one choice; other keys draw nothing): half of the draws keep the key's
/// sha256WithRSAEncryption, the other half are one each of
/// sha384/sha512WithRSAEncryption and RSASSA-PSS with SHA-256, SHA-384 and
/// SHA-512 (MGF-1 on the same hash, a salt as long as the digest), each 1
/// in 10. A drawn algorithm the key is too small for is the key's own.
#[cfg_attr(
    not(feature = "rsa"),
    expect(unused_variables, reason = "only RSA keys have another algorithm")
)]
pub fn issuer_algorithms(issuer: &KeySigner) -> impl Generator<Option<SignatureAlgorithm>> + '_ {
    move |tc: &mut TestCase| {
        #[cfg(feature = "rsa")]
        if let Some(rsa) = issuer.rsa() {
            let own = u64::try_from(RSA_ALGORITHMS.len()).map_err(|_| Stop::Invalid)?;
            let at = integers(0..=2 * own - 1).draw(tc)?;
            let drawn = at
                .checked_sub(own)
                .and_then(|at| usize::try_from(at).ok())
                .and_then(|at| RSA_ALGORITHMS.get(at))
                .copied();
            return Ok(drawn.filter(|algorithm| rsa.fits(*algorithm)));
        }
        Ok(None)
    }
}

/// The SubjectPublicKeyInfo of `subject` in a certificate that `issuer`, a
/// key other than `subject`, signs, shrinking to the key's own. Only the
/// keys that have another conforming form draw (one choice; other keys
/// draw nothing), each other form 1 in 4:
///
/// - an ECDSA key: the compressed point (RFC 5480 section 2.2 permits it);
/// - a DSA key signed by a DSA key: no domain parameters, which the
///   issuer's then supply (RFC 3279 section 2.3.2); every DSA key of the
///   pool has the same ones.
///
/// The issuer's own SubjectPublicKeyInfo, which a verifier is given, keeps
/// its form, so only the subject's key differs; a key signing its own
/// certificate keeps its form too, for its SubjectPublicKeyInfo is also
/// the issuer's.
#[cfg_attr(
    not(any(feature = "ec", feature = "dsa")),
    expect(unused_variables, reason = "only ECDSA and DSA keys have another form")
)]
#[cfg_attr(
    all(feature = "ec", not(feature = "dsa")),
    expect(unused_variables, reason = "only a DSA subject looks at its issuer")
)]
pub fn subject_key_forms<'a>(
    subject: &'a KeySigner,
    issuer: &'a KeySigner,
) -> impl Generator<Node> + 'a {
    move |tc: &mut TestCase| {
        #[cfg(any(feature = "ec", feature = "dsa"))]
        let mut other = || Ok::<bool, Stop>(integers(0..=3).draw(tc)? == 3);
        #[cfg(feature = "ec")]
        if let Some(ecdsa) = subject.ecdsa()
            && other()?
        {
            return Ok(ecdsa.compressed_public_key_info());
        }
        //= https://www.rfc-editor.org/rfc/rfc3279#section-2.3.2
        //= type=implementation
        //# If the DSA
        //# algorithm parameters are omitted from the subjectPublicKeyInfo
        //# AlgorithmIdentifier and the CA signed the subject certificate using
        //# DSA, then the certificate issuer's DSA parameters apply to the
        //# subject's DSA key.
        #[cfg(feature = "dsa")]
        if let (Some(dsa), Some(_)) = (subject.dsa(), issuer.dsa())
            && other()?
        {
            return Ok(dsa.inherited_public_key_info());
        }
        Ok(subject.subject_public_key_info())
    }
}

/// extKeyUsage values of one to three distinct purposes, shrinking to
/// serverAuth.
pub fn ext_key_usages() -> impl Generator<ExtKeyUsage> {
    labeled(EXT_KEY_USAGE, |tc: &mut TestCase| {
        let last = u64::try_from(PURPOSES.len() - 1).expect("a short list");
        let mut purposes: Vec<Arcs> = Vec::new();
        for index in vec(1..=3, integers(0..=last)).draw(tc)? {
            let purpose = usize::try_from(index)
                .ok()
                .and_then(|i| PURPOSES.get(i))
                .copied()
                .ok_or_else(|| tc.reject())?;
            if !purposes.contains(&purpose) {
                purposes.push(purpose);
            }
        }
        Ok(ExtKeyUsage::new(&purposes))
    })
}

fn host_name() -> impl Generator<String> {
    crate::engine::map(
        vec(1..=3, text(1..=8, b"abcdefghijklmnopqrstuvwxyz0123456789")),
        |labels| labels.join("."),
    )
}

/// dNSNames: a host name, the same under a wildcard label, or under an
/// IDNA A-label; shrinks to the host name.
fn dns_names() -> impl Generator<String> {
    |tc: &mut TestCase| {
        let form = integers(0..=2).draw(tc)?;
        let host = host_name().draw(tc)?;
        let last = u64::try_from(A_LABELS.len() - 1).map_err(|_| Stop::Invalid)?;
        let label = usize::try_from(integers(0..=last).draw(tc)?)
            .ok()
            .and_then(|i| A_LABELS.get(i))
            .ok_or_else(|| tc.reject())?;
        Ok(match form {
            0 => host,
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
            //= type=implementation
            //# Finally, the semantics of subject alternative names that include
            //# wildcard characters (e.g., as a placeholder for a set of names) are
            //# not addressed by this specification.  Applications with specific
            //# requirements MAY use such names, but they must define the semantics.
            1 => format!("*.{host}"),
            //= https://www.rfc-editor.org/rfc/rfc5280#section-7.2
            //= type=implementation
            //# To accommodate
            //# internationalized domain names in the current structure, conforming
            //# implementations MUST convert internationalized domain names to the
            //# ASCII Compatible Encoding (ACE) format as specified in Section 4 of
            //# RFC 3490 before storage in the dNSName field.
            _ => format!("{label}.{host}"),
        })
    }
}

/// GeneralNames of the nine kinds: dNSName (a host name, under a wildcard
/// or an A-label two times in three), rfc822Name, uniformResourceIdentifier,
/// iPAddress of four or sixteen octets, directoryName, an otherName with a
/// UTF8String value and a registeredID one time in seven each, but one time
/// in twelve an x400Address of a country, an administration domain and
/// an organization, an ediPartyName with a nameAssigner or one without, a
/// third of the time each, as few readers support either; shrinks to the
/// dNSName `a`.
pub fn general_names() -> impl Generator<GeneralName> {
    labeled(GENERAL_NAME, |tc: &mut TestCase| {
        let kind = integers(0..=6).draw(tc)?;
        let rare = one_in(tc, 12, integers(0..=2))?;
        let dns = dns_names().draw(tc)?;
        let host = host_name().draw(tc)?;
        let local = text(1..=8, ALPHABET).draw(tc)?;
        let octets = bytes(16..=16).draw(tc)?;
        let name = plain_names().draw(tc)?;
        let ipv6 = booleans().draw(tc)?;
        let country = text(2..=2, b"ABCDEFGHIJKLMNOPQRSTUVWXYZ").draw(tc)?;
        Ok(match (rare, kind) {
            // A single space is the administration domain X.400 addresses
            // use to mean any domain.
            (Some(0), _) => GeneralName::X400(OrAddress {
                country,
                administration_domain: " ".to_string(),
                organization: local,
            }),
            (Some(rare), _) => GeneralName::EdiParty(EdiPartyName {
                name_assigner: (rare == 1).then(|| host.clone()),
                party_name: local,
            }),
            (None, 0) => GeneralName::dns(&dns),
            (None, 1) => GeneralName::rfc822(&format!("{local}@{host}")),
            (None, 2) => GeneralName::uri(&format!("https://{host}/{local}")),
            (None, 3) => GeneralName::Ip(
                octets
                    .get(..if ipv6 { 16 } else { 4 })
                    .unwrap_or_default()
                    .to_vec(),
            ),
            (None, 4) => GeneralName::Directory(name),
            (None, 5) => GeneralName::Other {
                type_id: OTHER_NAME_TYPE.to_vec(),
                value: crate::asn1::utf8(&local),
            },
            (None, _) => GeneralName::RegisteredId(REGISTERED_ID.to_vec()),
        })
    })
}

/// subjectAltName values of one to three GeneralNames.
pub fn subject_alt_names() -> impl Generator<SubjectAltName> {
    labeled(SUBJECT_ALT_NAME, |tc: &mut TestCase| {
        Ok(SubjectAltName {
            names: vec(1..=3, general_names()).draw(tc)?,
        })
    })
}

/// authorityKeyIdentifier values: a 20-octet `keyIdentifier` and, sometimes,
/// the issuer name and serial number together.
pub fn authority_key_identifiers() -> impl Generator<AuthorityKeyIdentifier> {
    labeled(AUTHORITY_KEY_IDENTIFIER, |tc: &mut TestCase| {
        let key_id = bytes(20..=20).draw(tc)?;
        let with_issuer = booleans().draw(tc)?;
        let issuer = plain_names().draw(tc)?;
        let serial = serials().draw(tc)?;
        Ok(AuthorityKeyIdentifier {
            key_id: Some(key_id),
            issuer: with_issuer.then(|| vec![GeneralName::Directory(issuer)]),
            serial: with_issuer.then_some(serial),
        })
    })
}

/// subjectKeyIdentifier values of 20 arbitrary octets.
pub fn subject_key_identifiers() -> impl Generator<SubjectKeyIdentifier> {
    labeled(SUBJECT_KEY_IDENTIFIER, |tc: &mut TestCase| {
        Ok(SubjectKeyIdentifier(bytes(20..=20).draw(tc)?))
    })
}

/// The policies certificatePolicies values are drawn from: anyPolicy, the
/// CA/Browser Forum domain and organization validated policies, and a
/// private one.
const POLICIES: &[Arcs] = &[
    oid::ANY_POLICY,
    &[2, 23, 140, 1, 2, 1],
    &[2, 23, 140, 1, 2, 2],
    &[1, 3, 6, 1, 4, 1, 32473, 3],
];

fn policy_qualifiers() -> impl Generator<PolicyQualifier> {
    |tc: &mut TestCase| {
        let kind = integers(0..=2).draw(tc)?;
        let host = host_name().draw(tc)?;
        let local = text(1..=8, ALPHABET).draw(tc)?;
        let notice = text(1..=60, ALPHABET).draw(tc)?;
        Ok(match kind {
            0 => PolicyQualifier::cps(&format!("https://{host}/{local}")),
            1 => PolicyQualifier::UserNotice(UserNotice::text(&notice)),
            _ => PolicyQualifier::UserNotice(UserNotice {
                notice_ref: None,
                explicit_text: Some(DisplayText::Visible(notice.into_bytes())),
            }),
        })
    }
}

/// certificatePolicies values of one to three distinct policies, each with
/// up to two CPS or user notice qualifiers. A user notice has an
/// `explicitText` of 1 to 60 characters as a UTF8String or VisibleString
/// (never IA5String, which RFC 6818 forbids) and no `noticeRef`, which RFC
/// 5280 asks CAs not to use. Shrinks to anyPolicy.
pub fn certificate_policies() -> impl Generator<CertificatePolicies> {
    labeled(CERTIFICATE_POLICIES, |tc: &mut TestCase| {
        let last = u64::try_from(POLICIES.len() - 1).expect("a short list");
        let mut policies: Vec<PolicyInformation> = Vec::new();
        for index in vec(1..=3, integers(0..=last)).draw(tc)? {
            let policy = usize::try_from(index)
                .ok()
                .and_then(|i| POLICIES.get(i))
                .copied()
                .ok_or_else(|| tc.reject())?;
            let qualifiers = vec(0..=2, policy_qualifiers()).draw(tc)?;
            if !policies.iter().any(|p| p.policy == policy) {
                policies.push(PolicyInformation {
                    policy: policy.to_vec(),
                    qualifiers,
                });
            }
        }
        Ok(CertificatePolicies { policies })
    })
}

fn subtrees() -> impl Generator<GeneralSubtree> {
    |tc: &mut TestCase| {
        let kind = integers(0..=4).draw(tc)?;
        let host = host_name().draw(tc)?;
        let name = plain_names().draw(tc)?;
        let octets = bytes(16..=16).draw(tc)?;
        let ipv6 = booleans().draw(tc)?;
        let prefix = integers(0..=128).draw(tc)?;
        let dotted = booleans().draw(tc)?;
        let domain = if dotted { format!(".{host}") } else { host };
        let length = if ipv6 { 16 } else { 4 };
        let base = match kind {
            0 => GeneralName::dns(&domain),
            1 => GeneralName::rfc822(&domain),
            2 => GeneralName::uri(&domain),
            3 => {
                let prefix = u32::try_from(prefix)
                    .map_err(|_| Stop::Invalid)?
                    .min(8 * length);
                octets
                    .get(..usize::try_from(length).map_err(|_| Stop::Invalid)?)
                    .and_then(|address| ip_range(address, prefix))
                    .ok_or_else(|| tc.reject())?
            }
            _ => GeneralName::Directory(name),
        };
        Ok(GeneralSubtree::new(base))
    }
}

/// nameConstraints values with at least one of the permitted and excluded
/// lists, of one or two subtrees each; a base is a dNSName, rfc822Name or
/// URI host or domain, an iPAddress with its mask, or a directoryName.
/// `minimum` and `maximum` are absent. Shrinks to a permitted dNSName `a`.
pub fn name_constraints() -> impl Generator<NameConstraints> {
    labeled(NAME_CONSTRAINTS, |tc: &mut TestCase| {
        let with_permitted = booleans().draw(tc)?;
        let permitted = vec(1..=2, subtrees()).draw(tc)?;
        let with_excluded = booleans().draw(tc)?;
        let excluded = vec(1..=2, subtrees()).draw(tc)?;
        let with_permitted = with_permitted || !with_excluded;
        Ok(NameConstraints {
            permitted: with_permitted.then_some(permitted),
            excluded: with_excluded.then_some(excluded),
        })
    })
}

pub(super) fn http_uri() -> impl Generator<GeneralName> {
    |tc: &mut TestCase| {
        let host = host_name().draw(tc)?;
        let local = text(1..=8, ALPHABET).draw(tc)?;
        Ok(GeneralName::uri(&format!("http://{host}/{local}")))
    }
}

/// A `DistributionPoint` whose name is a `fullName` of one or two HTTP
/// URIs, half the time with a `cRLIssuer` of one directoryName, and never
/// with `reasons`. Shrinks to a `fullName` alone.
///
/// RFC 5280 4.2.1.13 recommends against segmenting CRLs by reason code and
/// says conforming CAs SHOULD NOT use `nameRelativeToCRLIssuer`, so neither
/// is a conforming draw.
fn distribution_points() -> impl Generator<DistributionPoint> {
    |tc: &mut TestCase| {
        let names = vec(1..=2, http_uri()).draw(tc)?;
        let with_issuer = booleans().draw(tc)?;
        let issuer = plain_names().draw(tc)?;
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.13
        //= type=implementation
        //# If the cRLIssuer field is included and the DN in that field does not
        //# correspond to an X.500 or LDAP directory entry where CRL is located,
        //# then conforming CAs MUST include the distributionPoint field.
        Ok(DistributionPoint {
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.13
            //= type=implementation
            //# When the distributionPoint field is present, it contains either a
            //# SEQUENCE of general names or a single value, nameRelativeToCRLIssuer.
            name: Some(DistributionPointName::Full(names)),
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.13
            //= type=implementation
            //# When a conforming
            //# CA includes a cRLDistributionPoints extension in a certificate, it
            //# MUST include at least one DistributionPoint that points to a CRL that
            //# covers the certificate for all reasons.
            reasons: None,
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.13
            //= type=implementation
            //# If present, the cRLIssuer MUST only contain the distinguished name
            //# (DN) from the issuer field of the CRL to which the DistributionPoint
            //# is pointing.
            crl_issuer: with_issuer.then(|| vec![GeneralName::Directory(issuer)]),
        })
    }
}

/// cRLDistributionPoints values of one or two distribution points, each a
/// `fullName` of one or two HTTP URIs, half the time with a `cRLIssuer` of
/// one directoryName, and none with `reasons`. Shrinks to one point with a
/// `fullName` of one HTTP URI and no `cRLIssuer`.
///
/// A `cRLIssuer` is a name the generator draws, so it may happen to be the
/// certificate's issuer name; [`tbs_parts`] then drops it.
pub fn crl_distribution_points() -> impl Generator<CrlDistributionPoints> {
    labeled(CRL_DISTRIBUTION_POINTS, |tc: &mut TestCase| {
        let points = vec(1..=2, distribution_points()).draw(tc)?;
        Ok(CrlDistributionPoints { points })
    })
}

/// `points` without a `cRLIssuer` that names `issuer`, the certificate's
/// issuer, which is then the CRL issuer as well.
fn without_issuer_as_crl_issuer(
    mut points: CrlDistributionPoints,
    issuer: &Name,
) -> CrlDistributionPoints {
    //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.13
    //= type=implementation
    //# If the certificate issuer is also the CRL issuer,
    //# then conforming CAs MUST omit the cRLIssuer field and MUST include
    //# the distributionPoint field.
    for point in &mut points.points {
        let names_issuer = point
            .crl_issuer
            .iter()
            .flatten()
            .any(|name| matches!(name, GeneralName::Directory(n) if n == issuer));
        if names_issuer {
            point.crl_issuer = None;
        }
    }
    points
}

/// authorityInfoAccess values of one to three descriptions, each an
/// id-ad-ocsp or id-ad-caIssuers method with an HTTP URI.
pub fn authority_info_access() -> impl Generator<AuthorityInfoAccess> {
    labeled(AUTHORITY_INFO_ACCESS, |tc: &mut TestCase| {
        let mut descriptions = Vec::new();
        for (ocsp, location) in vec(1..=3, |tc: &mut TestCase| {
            Ok((booleans().draw(tc)?, http_uri().draw(tc)?))
        })
        .draw(tc)?
        {
            descriptions.push(AccessDescription {
                method: if ocsp {
                    oid::AD_OCSP
                } else {
                    oid::AD_CA_ISSUERS
                }
                .to_vec(),
                location,
            });
        }
        Ok(AuthorityInfoAccess { descriptions })
    })
}

/// issuerAltName values of one to three [`general_names`].
pub fn issuer_alt_names() -> impl Generator<IssuerAltName> {
    labeled(ISSUER_ALT_NAME, |tc: &mut TestCase| {
        Ok(IssuerAltName {
            names: vec(1..=3, general_names()).draw(tc)?,
        })
    })
}

/// The policies a mapping maps from and to: the [`POLICIES`] other than
/// anyPolicy, and a second private one.
const MAPPED_POLICIES: &[Arcs] = &[
    &[2, 23, 140, 1, 2, 1],
    &[2, 23, 140, 1, 2, 2],
    &[1, 3, 6, 1, 4, 1, 32473, 3],
    &[1, 3, 6, 1, 4, 1, 32473, 5],
];

fn mapped_policy() -> impl Generator<Vec<u64>> {
    |tc: &mut TestCase| {
        let last = u64::try_from(MAPPED_POLICIES.len() - 1).map_err(|_| Stop::Invalid)?;
        let index = usize::try_from(integers(0..=last).draw(tc)?).map_err(|_| Stop::Invalid)?;
        MAPPED_POLICIES
            .get(index)
            .map(|arcs| arcs.to_vec())
            .ok_or(Stop::Invalid)
    }
}

/// policyMappings values of one or two mappings between four policies,
/// two of the CA/Browser Forum and two private ones, never anyPolicy; a
/// policy may map to itself.
pub fn policy_mappings() -> impl Generator<PolicyMappings> {
    labeled(POLICY_MAPPINGS, |tc: &mut TestCase| {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.5
        //= type=implementation
        //# Policies MUST NOT be mapped either to or from the
        //# special value anyPolicy (Section 4.2.1.4).
        let mappings = vec(1..=2, |tc: &mut TestCase| {
            Ok(PolicyMapping {
                issuer_domain_policy: mapped_policy().draw(tc)?,
                subject_domain_policy: mapped_policy().draw(tc)?,
            })
        })
        .draw(tc)?;
        Ok(PolicyMappings { mappings })
    })
}

/// policyConstraints values with requireExplicitPolicy, inhibitPolicyMapping
/// or both, each a SkipCerts of 0 to 10. Shrinks to requireExplicitPolicy
/// 0 alone.
pub fn policy_constraints() -> impl Generator<PolicyConstraints> {
    labeled(POLICY_CONSTRAINTS, |tc: &mut TestCase| {
        let fields = integers(0..=2).draw(tc)?;
        let require = integers(0..=10).draw(tc)?;
        let inhibit = integers(0..=10).draw(tc)?;
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.11
        //= type=implementation
        //# That is, either the inhibitPolicyMapping field
        //# or the requireExplicitPolicy field MUST be present.
        Ok(PolicyConstraints {
            require_explicit_policy: (fields != 1).then_some(require),
            inhibit_policy_mapping: (fields != 0).then_some(inhibit),
        })
    })
}

/// inhibitAnyPolicy values of 0 to 10.
pub fn inhibit_any_policies() -> impl Generator<InhibitAnyPolicy> {
    labeled(INHIBIT_ANY_POLICY, |tc: &mut TestCase| {
        Ok(InhibitAnyPolicy(integers(0..=10).draw(tc)?))
    })
}

/// The type of a subjectDirectoryAttributes attribute with a UTF8String
/// value, under the documentation arc of RFC 5612.
const DIRECTORY_ATTRIBUTE: Arcs = &[1, 3, 6, 1, 4, 1, 32473, 6];

/// subjectDirectoryAttributes values of one or two attributes of distinct
/// types: title and pseudonym (X520Title, X520Pseudonym of RFC 5280
/// appendix A.1, so a UTF8String or a PrintableString of their upper bound
/// or less) and a private type with a UTF8String; each with one or two
/// values.
pub fn subject_directory_attributes() -> impl Generator<SubjectDirectoryAttributes> {
    labeled(SUBJECT_DIRECTORY_ATTRIBUTES, |tc: &mut TestCase| {
        let types: [(Arcs, usize); 3] = [
            (oid::TITLE, 64),
            (oid::PSEUDONYM, 128),
            (DIRECTORY_ATTRIBUTE, 64),
        ];
        let mut attributes: Vec<DirectoryAttribute> = Vec::new();
        for _ in 0..integers(1..=2).draw(tc)? {
            let index = usize::try_from(integers(0..=2).draw(tc)?).map_err(|_| Stop::Invalid)?;
            let &(arcs, longest) = types.get(index).ok_or(Stop::Invalid)?;
            let mut values = Vec::new();
            for _ in 0..integers(1..=2).draw(tc)? {
                let value = text(1..=longest, ALPHABET).draw(tc)?;
                let printable = booleans().draw(tc)?;
                values.push(if printable && arcs != DIRECTORY_ATTRIBUTE {
                    crate::asn1::printable(value.as_bytes())
                } else {
                    crate::asn1::utf8(&value)
                });
            }
            if !attributes.iter().any(|a| a.attribute_type == arcs) {
                attributes.push(DirectoryAttribute {
                    attribute_type: arcs.to_vec(),
                    values,
                });
            }
        }
        Ok(SubjectDirectoryAttributes { attributes })
    })
}

/// subjectInfoAccess values of one or two descriptions with an HTTP URI:
/// id-ad-caRepository for a CA's subject, id-ad-timeStamping for an end
/// entity.
pub fn subject_info_access(ca: bool) -> impl Generator<SubjectInfoAccess> {
    labeled(SUBJECT_INFO_ACCESS, move |tc: &mut TestCase| {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.2.2
        //= type=implementation
        //# This profile defines one access method to be used when the subject is
        //# a CA and one access method to be used when the subject is an end
        //# entity.
        let method = if ca {
            oid::AD_CA_REPOSITORY
        } else {
            oid::AD_TIME_STAMPING
        };
        let descriptions = vec(1..=2, http_uri())
            .draw(tc)?
            .into_iter()
            .map(|location| AccessDescription {
                method: method.to_vec(),
                location,
            })
            .collect();
        Ok(SubjectInfoAccess { descriptions })
    })
}

/// A permutation of `0..n`, the item at each position: Lehmer digits, the
/// i-th below `n - i`, each picking among the items not yet placed and
/// shrinking to 0, so the permutation shrinks to the identity. The last
/// digit has one value and is not drawn.
///
/// # Errors
///
/// [`Stop`] if the case is rejected or `n` does not fit a choice.
pub(super) fn draw_order(tc: &mut TestCase, n: usize) -> Result<Vec<usize>, Stop> {
    let mut left: Vec<usize> = (0..n).collect();
    let mut order = Vec::with_capacity(n);
    while left.len() > 1 {
        let max = u64::try_from(left.len() - 1).map_err(|_| Stop::Invalid)?;
        let digit = usize::try_from(integers(0..=max).draw(tc)?).map_err(|_| Stop::Invalid)?;
        if digit >= left.len() {
            return Err(tc.reject());
        }
        order.push(left.remove(digit));
    }
    order.extend(left);
    Ok(order)
}

/// A value of `generator` one time in `n`, else `None`, which is the
/// simplest draw; [`Stop::Invalid`] if `n` is 0.
fn one_in<T>(tc: &mut TestCase, n: u64, generator: impl Generator<T>) -> Result<Option<T>, Stop> {
    let present = one_time_in(tc, n)?;
    let value = generator.draw(tc)?;
    Ok(present.then_some(value))
}

/// True one time in `n`, else false, which is the simplest draw;
/// [`Stop::Invalid`] if `n` is 0.
fn one_time_in(tc: &mut TestCase, n: u64) -> Result<bool, Stop> {
    let last = n.checked_sub(1).ok_or(Stop::Invalid)?;
    Ok(integers(0..=last).draw(tc)? == last)
}

fn optional<T>(tc: &mut TestCase, generator: impl Generator<T>) -> Result<Option<T>, Stop> {
    let present = booleans().draw(tc)?;
    let value = generator.draw(tc)?;
    Ok(present.then_some(value))
}

/// A certificate before it is signed: the TBSCertificate and which keys of
/// the pool it was made for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertParts {
    /// The TBSCertificate, whose `signature` field is the algorithm the
    /// issuer's key signs with.
    pub tbs: Tbs,
    /// The pool index of the subject's key, whose public key is in the TBS.
    pub subject_index: u8,
    /// The pool index of the issuer's key, which [`sign_parts`] signs with.
    pub issuer_index: u8,
    /// The issuer's SubjectPublicKeyInfo, for what depends on the issuer's
    /// key: the authority key identifier a caller adds when it changes the
    /// names.
    pub issuer_spki: Node,
    /// The signature algorithm the issuer's key signs with when it is not
    /// the key's own ([`issuer_algorithms`]); `None` for the key's own. A
    /// caller that replaces the issuer's key replaces this too.
    pub issuer_algorithm: Option<SignatureAlgorithm>,
}

impl CertParts {
    /// The issuer's key of `issuer_kind` at `issuer_index`, signing with
    /// [`Self::issuer_algorithm`] if it is set and the key can sign with it.
    ///
    /// # Errors
    ///
    /// [`PoolError`] if the pool has no such key.
    pub fn issuer_signer<'p>(
        &self,
        pool: &'p KeyPool,
        issuer_kind: KeyKind,
    ) -> Result<Cow<'p, KeySigner>, PoolError> {
        let key = pool.signer(issuer_kind, self.issuer_index)?;
        Ok(self
            .issuer_algorithm
            .and_then(|algorithm| key.signing_as(algorithm))
            .map_or(Cow::Borrowed(key), Cow::Owned))
    }

    /// The TBSCertificate SEQUENCE, labeled with every certificate-level
    /// rule that is broken in it ([`label_certificate_rules_with_keys`]).
    pub fn tbs_node(&self) -> Node {
        let mut node = self.tbs.to_node();
        label_certificate_rules_with_keys(
            &mut node,
            same_public_key(&self.tbs.spki, &self.issuer_spki),
        );
        node
    }
}

/// `san` with an rfc822Name for each emailAddress of `subject`, unless it
/// has one: the attribute is deprecated but permitted next to an
/// rfc822Name, and a certificate that describes a mailbox with the
/// attribute alone is `pki.name.email-without-rfc822-name`.
fn with_email_names(san: Option<SubjectAltName>, subject: &Name) -> Option<SubjectAltName> {
    let emails: Vec<&str> = subject
        .0
        .iter()
        .flat_map(|rdn| rdn.attributes())
        .filter(|a| a.oid == oid::EMAIL_ADDRESS)
        .map(|a| a.value.as_str())
        .collect();
    if emails.is_empty() {
        return san;
    }
    let mut san = san.unwrap_or(SubjectAltName { names: Vec::new() });
    if !san
        .names
        .iter()
        .any(|n| matches!(n, GeneralName::Rfc822(_)))
    {
        san.names.extend(
            emails
                .into_iter()
                .map(|e| GeneralName::Rfc822(e.as_bytes().to_vec())),
        );
    }
    Some(san)
}

/// Whether the conforming draws of [`tbs_parts_with`] mark one of
/// certificatePolicies, policyMappings, policyConstraints and
/// inhibitAnyPolicy critical, which a target that processes none of them
/// refuses (RFC 5280 4.2; webpki, for one), and so
/// hides every other rule the certificate breaks from that target.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PolicyCriticality {
    /// As [`tbs_parts`] draws them: certificatePolicies critical one time
    /// in sixteen, and the policy controls of a CA, which a conforming CA
    /// marks critical (policyConstraints and inhibitAnyPolicy MUST be,
    /// policyMappings SHOULD be), one time in six.
    #[default]
    Drawn,
    /// No critical policy extension: certificatePolicies is never critical,
    /// and a CA has no policyMappings, policyConstraints or inhibitAnyPolicy
    /// (one of them not critical would break a rule, and a conforming draw
    /// breaks none).
    Never,
}

/// The parts of a conforming v3 certificate: a serial number
/// ([`rfc5280_serials`]), issuer, validity and subject, the subject's key
/// of `subject_kind` from the pool, the signature algorithm of the `issuer`
/// key, whose kind may differ from the subject's, and a random set of
/// extensions, each at most once: basicConstraints ([`basic_constraints`]),
/// keyUsage ([`key_usages`]), extKeyUsage ([`ext_key_usages`]),
/// subjectAltName ([`subject_alt_names`]), subjectKeyIdentifier and
/// authorityKeyIdentifier, certificatePolicies ([`certificate_policies`]),
/// nameConstraints ([`name_constraints`]), cRLDistributionPoints
/// ([`crl_distribution_points`]), authorityInfoAccess
/// ([`authority_info_access`]), issuerAltName ([`issuer_alt_names`]),
/// policyMappings ([`policy_mappings`]), policyConstraints
/// ([`policy_constraints`]), inhibitAnyPolicy ([`inhibit_any_policies`]),
/// subjectDirectoryAttributes ([`subject_directory_attributes`]),
/// subjectInfoAccess ([`subject_info_access`]) and freshestCRL
/// ([`crl_distribution_points`]), and a non-critical extension under a
/// private OID with an OCTET STRING value.
///
/// They are drawn so that they fit together: keyCertSign comes with cA, a
/// pathLenConstraint with cA and keyCertSign, so never without a keyUsage
/// extension; a CA has a subject key identifier; nameConstraints,
/// policyMappings, policyConstraints and inhibitAnyPolicy are for a CA
/// only, and every issuerDomainPolicy of a mapping is among the
/// certificatePolicies; a certificate that is not self-signed has an
/// authority key identifier of its issuer's key, half the time with the
/// issuer name and a serial number of the issuer's certificate, which is
/// this one if it is self-signed; a cRLIssuer is never the issuer name.
/// Each extension has the criticality RFC 5280 asks of a conforming CA;
/// where it leaves the choice to the CA, sometimes the other one:
/// extKeyUsage without anyExtendedKeyUsage and basicConstraints in an end
/// entity are critical half the time, certificatePolicies one time in
/// sixteen.
///
/// The extensions that are new to the generator come less often than the
/// others: issuerAltName, subjectDirectoryAttributes, subjectInfoAccess
/// and freshestCRL one time in four each, and a CA has the policy controls
/// (policyMappings, policyConstraints, inhibitAnyPolicy) one time in six,
/// then each half the time. Half the time the extensions are in a
/// random order instead of this fixed one: basicConstraints, keyUsage,
/// extKeyUsage, subjectAltName, the key identifiers, certificatePolicies,
/// nameConstraints, cRLDistributionPoints, authorityInfoAccess, the new
/// ones in the order above, freshestCRL and the opaque private one.
///
/// The subject's key is an index shrinking to key 0. The issuer's key is
/// given, not drawn, and the issuer name is drawn but may be replaced by
/// the caller, for example with the subject of a parent.
///
/// A certificate is self-signed, and may omit the authority key identifier,
/// only when its issuer's key and name are its subject's (RFC 5280 6.1: a
/// self-signed certificate is self-issued, with the same name). A caller
/// that replaces the issuer name must decide again whether the extension
/// belongs: add it unless the name equals the subject's and the keys match.
pub fn tbs_parts(
    pool: &KeyPool,
    subject_kind: KeyKind,
    issuer: (KeyKind, u8),
) -> impl Generator<CertParts> + '_ {
    tbs_parts_with(pool, subject_kind, issuer, PolicyCriticality::Drawn)
}

/// [`tbs_parts`] with `criticality` deciding whether a policy extension may be
/// critical. Draws are made per extension, so dropping one that `Drawn` would
/// have made shifts every later draw of that seed: the two differ in more
/// than the removed extensions. A seed with no critical policy extension under
/// `Drawn` makes the same certificate either way. A record replays under the
/// criticality it was drawn with, which the profile's configuration carries.
pub fn tbs_parts_with(
    pool: &KeyPool,
    subject_kind: KeyKind,
    issuer: (KeyKind, u8),
    criticality: PolicyCriticality,
) -> impl Generator<CertParts> + '_ {
    labeled(TBS, move |tc: &mut TestCase| {
        let (subject_index, subject_key) = if subject_kind.signs() {
            let (index, key) = pool.draw(tc, subject_kind)?;
            (index, Some(key))
        } else {
            (key_indices().draw(tc)?, None)
        };
        let issuer_key = pool.signer(issuer.0, issuer.1).map_err(|_| tc.reject())?;
        let serial = rfc5280_serials().draw(tc)?;
        let mut issuer_name = names().draw(tc)?;
        let validity = validities().draw(tc)?;
        let subject = names().draw(tc)?;
        let same_name = booleans().draw(tc)?;
        let subject_spki = pool
            .public_key_info(subject_kind, subject_index)
            .map_err(|_| tc.reject())?;
        let issuer_spki = issuer_key.subject_public_key_info();
        // A key that signs itself usually names itself too, which makes the
        // certificate self-signed (RFC 5280 6.1).
        let own_key = same_public_key(&issuer_spki, &subject_spki);
        if same_name && own_key {
            issuer_name = subject.clone();
        }
        let subject_spki = match subject_key {
            Some(key) if !own_key => subject_key_forms(key, issuer_key).draw(tc)?,
            _ => subject_spki,
        };
        let mut tbs = Tbs::new(
            issuer_key.signature_algorithm(),
            serial.to_node(),
            issuer_name.to_node(),
            validity.to_node(),
            subject.to_node(),
            subject_spki.clone(),
        );
        let mut basic = optional(tc, basic_constraints())?;
        let usage = optional(tc, key_usages(subject_kind))?;
        let purposes = optional(tc, ext_key_usages())?;
        let san = optional(tc, subject_alt_names())?;
        let policies = optional(tc, certificate_policies())?;
        let constraints = optional(tc, name_constraints())?;
        let crl_points = optional(tc, crl_distribution_points())?;
        let access = optional(tc, authority_info_access())?;
        let with_ski = booleans().draw(tc)?;
        let with_aki = booleans().draw(tc)?;
        let opaque = booleans().draw(tc)?;
        let opaque_value = octet_string(&bytes(0..=8).draw(tc)?);
        let aki_issuer = booleans().draw(tc)?;
        let issuer_serial = rfc5280_serials().draw(tc)?;
        let issuer_alt = one_in(tc, 4, issuer_alt_names())?;
        // A CA has the policy controls one time in six, each of them half
        // of those times; every stack that does not process them rejects
        // the certificate, as they are critical.
        let policy_controls = one_time_in(tc, 6)? && criticality == PolicyCriticality::Drawn;
        let mappings = optional(tc, policy_mappings())?.filter(|_| policy_controls);
        let policy_limits = optional(tc, policy_constraints())?.filter(|_| policy_controls);
        let inhibit_any = optional(tc, inhibit_any_policies())?.filter(|_| policy_controls);
        let directory = one_in(tc, 4, subject_directory_attributes())?;
        let freshest = one_in(tc, 4, crl_distribution_points())?;
        let basic_critical = booleans().draw(tc)?;
        let purposes_critical = booleans().draw(tc)?;
        let policies_critical = one_time_in(tc, 16)? && criticality == PolicyCriticality::Drawn;
        // A key that does not sign is not a CA's.
        if !subject_kind.signs() {
            basic = basic.map(|_| BasicConstraints::end_entity());
        }
        // keyCertSign needs cA, and a pathLenConstraint needs keyCertSign
        // when keyUsage is present (RFC 5280 4.2.1.3, 4.2.1.9).
        match usage {
            Some(usage) if usage.contains(KeyUsage::KEY_CERT_SIGN) => {
                let path_len = basic.and_then(|b| b.path_len);
                basic = Some(BasicConstraints::ca(path_len));
            }
            _ => {
                if let Some(b) = basic.as_mut() {
                    b.path_len = None;
                }
            }
        }
        // Only a CA's subject, the issuer of what it signs, keeps a legacy
        // DirectoryString type (RFC 5280 4.1.2.4); a self-issued
        // certificate's issuer name follows its subject.
        let mut subject = subject;
        if !basic.is_some_and(|b| b.ca) {
            let plain = without_legacy_strings(&subject);
            if issuer_name == subject {
                issuer_name = plain.clone();
                tbs.issuer = issuer_name.to_node();
            }
            subject = plain;
            tbs.subject = subject.to_node();
        }
        // A CA certificate has a subjectKeyIdentifier, and every certificate
        // that is not self-signed has an authorityKeyIdentifier with the
        // key identifier of its issuer's key (4.2.1.1, 4.2.1.2); self-signed
        // means the same key and the same name (6.1).
        let ski = (with_ski || basic.is_some_and(|b| b.ca))
            .then(|| SubjectKeyIdentifier::from_spki(&subject_spki))
            .flatten();
        let self_signed = same_public_key(&issuer_spki, &subject_spki) && issuer_name == subject;
        // The issuer's certificate is taken to be self-signed, so it is
        // named and issued by the issuer name; a self-signed certificate is
        // its own issuer's certificate, with its own serial number.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.1
        //= type=implementation
        //# The identification MAY be based on either the
        //# key identifier (the subject key identifier in the issuer's
        //# certificate) or the issuer name and serial number.
        let issuer_serial = if self_signed { serial } else { issuer_serial };
        let aki = (with_aki || !self_signed)
            .then(|| {
                key_identifier(&issuer_spki).map(|id| AuthorityKeyIdentifier {
                    key_id: Some(id),
                    issuer: aki_issuer.then(|| vec![GeneralName::Directory(issuer_name.clone())]),
                    serial: aki_issuer.then_some(issuer_serial),
                })
            })
            .flatten();
        let ca = basic.is_some_and(|b| b.ca);
        let subject_access = one_in(tc, 4, subject_info_access(ca))?;
        // nameConstraints (4.2.1.10), policyMappings (4.2.1.5),
        // policyConstraints (4.2.1.11) and inhibitAnyPolicy (4.2.1.14) are
        // for CA certificates.
        let (constraints, mappings, policy_limits, inhibit_any) = if ca {
            (constraints, mappings, policy_limits, inhibit_any)
        } else {
            (None, None, None, None)
        };
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.5
        //= type=implementation
        //# Each issuerDomainPolicy named in the policy mappings extension SHOULD
        //# also be asserted in a certificate policies extension in the same
        //# certificate.
        let mut policies = policies;
        for mapping in mappings.iter().flat_map(|m| &m.mappings) {
            let asserted = policies.get_or_insert_with(|| CertificatePolicies {
                policies: Vec::new(),
            });
            if !asserted
                .policies
                .iter()
                .any(|p| p.policy == mapping.issuer_domain_policy)
            {
                asserted
                    .policies
                    .push(PolicyInformation::new(&mapping.issuer_domain_policy));
            }
        }
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2
        //= type=implementation
        //# At a minimum, applications conforming to this profile MUST recognize
        //# the following extensions: key usage (Section 4.2.1.3), certificate
        //# policies (Section 4.2.1.4), subject alternative name (Section
        //# 4.2.1.6), basic constraints (Section 4.2.1.9), name constraints
        //# (Section 4.2.1.10), policy constraints (Section 4.2.1.11), extended
        //# key usage (Section 4.2.1.12), and inhibit anyPolicy (Section
        //# 4.2.1.14).
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2
        //= type=implementation
        //# A non-critical
        //# extension MAY be ignored if it is not recognized, but MUST be
        //# processed if it is recognized.
        let mut extensions = Vec::new();
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.9
        //= type=implementation
        //# This extension MAY appear as a critical or
        //# non-critical extension in end entity certificates.
        extensions.extend(basic.map(|v| {
            let mut extension = v.to_extension();
            extension.critical |= basic_critical;
            extension
        }));
        extensions.extend(usage.map(KeyUsage::to_extension));
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.12
        //= type=implementation
        //# This extension MAY, at the option of the certificate issuer, be
        //# either critical or non-critical.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.12
        //= type=implementation
        //# Conforming CAs
        //# SHOULD NOT mark this extension as critical if the anyExtendedKeyUsage
        //# KeyPurposeId is present.
        extensions.extend(purposes.map(|v| {
            let mut extension = v.to_extension();
            let any = v
                .purposes
                .iter()
                .any(|p| p.as_slice() == oid::ANY_EXTENDED_KEY_USAGE);
            extension.critical = purposes_critical && !any;
            extension
        }));
        let san = with_email_names(san, &subject);
        extensions.extend(san.map(|v| v.to_extension(subject.0.is_empty())));
        extensions.extend(ski.map(|v| v.to_extension()));
        extensions.extend(aki.map(|v| v.to_extension()));
        // RFC 5280 4.2.1.4 lets a CA mark certificatePolicies critical; a
        // reader that does not process it then rejects the certificate.
        extensions.extend(policies.map(|v| {
            let mut extension = v.to_extension();
            extension.critical = policies_critical;
            extension
        }));
        extensions.extend(constraints.map(|v| v.to_extension()));
        extensions.extend(
            crl_points.map(|v| without_issuer_as_crl_issuer(v, &issuer_name).to_extension()),
        );
        extensions.extend(access.map(|v| v.to_extension()));
        extensions.extend(issuer_alt.map(|v| v.to_extension()));
        extensions.extend(mappings.map(|v| v.to_extension()));
        extensions.extend(policy_limits.map(|v| v.to_extension()));
        extensions.extend(inhibit_any.map(InhibitAnyPolicy::to_extension));
        extensions.extend(directory.map(|v| v.to_extension()));
        extensions.extend(subject_access.map(|v| v.to_extension()));
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.15
        //= type=implementation
        //# The same syntax is used for this extension and the
        //# cRLDistributionPoints extension, and is described in Section
        //# 4.2.1.13.  The same conventions apply to both extensions.
        extensions
            .extend(freshest.map(|v| {
                without_issuer_as_crl_issuer(v, &issuer_name).to_freshest_crl_extension()
            }));
        if opaque {
            extensions.push(Extension::new(OPAQUE_EXTENSION, false, opaque_value));
        }
        // RFC 5280 fixes no order of the extensions; half the time they
        // are shuffled, which shrinks to the order above.
        let order = if booleans().draw(tc)? {
            draw_order(tc, extensions.len())?
        } else {
            (0..extensions.len()).collect()
        };
        for at in order {
            let extension = extensions.get(at).ok_or_else(|| tc.reject())?;
            tbs.extensions
                .push(extension.to_node().map_err(|_| tc.reject())?);
        }
        let issuer_algorithm = issuer_algorithms(issuer_key).draw(tc)?;
        if let Some(algorithm) = issuer_algorithm {
            tbs.signature = signature_algorithm(algorithm);
        }
        Ok(CertParts {
            tbs,
            subject_index,
            issuer_index: issuer.1,
            issuer_spki,
            issuer_algorithm,
        })
    })
}

/// The Certificate SEQUENCE of `parts`, signed last with the key of
/// `issuer_kind` at `parts.issuer_index`, and the index of the TBS's
/// `signature` field.
///
/// # Errors
///
/// [`Stop`] if the case is rejected because the key does not exist or
/// cannot sign, or the certificate cannot be built.
pub fn sign_parts_node(
    tc: &mut TestCase,
    pool: &KeyPool,
    issuer_kind: KeyKind,
    parts: &CertParts,
) -> Result<(Node, usize), Stop> {
    let issuer_key = parts
        .issuer_signer(pool, issuer_kind)
        .map_err(|_| tc.reject())?;
    let tbs = parts.tbs_node();
    let index = parts.tbs.signature_index();
    let certificate = assemble(tbs, index, issuer_key.as_ref()).map_err(|_| tc.reject())?;
    Ok((certificate, index))
}

/// Signs `parts` last with the key of `issuer_kind` at `parts.issuer_index`
/// and returns the certificate as DER and the labels of its tree.
///
/// # Errors
///
/// [`Stop`] if the case ends, or is rejected because the key does not exist
/// or cannot sign, or the certificate cannot be encoded.
pub fn sign_parts(
    tc: &mut TestCase,
    pool: &KeyPool,
    issuer_kind: KeyKind,
    parts: &CertParts,
) -> Result<(Vec<u8>, Vec<Label>), Stop> {
    let (certificate, _) = sign_parts_node(tc, pool, issuer_kind, parts)?;
    let der = encode(&certificate, &EncodeLimits::default()).map_err(|_| tc.reject())?;
    let labels = collect_labels(&certificate)
        .into_iter()
        .map(|(_, label)| label)
        .collect();
    Ok((der, labels))
}

/// Minimal conforming v3 certificates, as DER and the labels of the tree
/// (none, while only conforming parts are generated): [`tbs_parts`] of one
/// key kind, signed by [`sign_parts`]. The subject's key and the issuer's
/// key are an index each, drawn independently from the same pool, so they
/// may be the same key, as in a self-signed certificate; both shrink to key
/// 0.
pub fn certificates(pool: &KeyPool, kind: KeyKind) -> impl Generator<(Vec<u8>, Vec<Label>)> + '_ {
    labeled(CERTIFICATE, move |tc: &mut TestCase| {
        let issuer_index = key_indices().draw(tc)?;
        let parts = tbs_parts(pool, kind, (kind, issuer_index)).draw(tc)?;
        sign_parts(tc, pool, kind, &parts)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asn1::{
        Body, EncodeLimits, Limits, Node, TimeKind, collect_labels, decode_time, encode, parse,
    };
    use crate::engine::Budget;
    #[cfg(feature = "ec")]
    use crate::pki::Curve;
    use crate::pki::DistributionPointName;

    const SEEDS: u64 = 300;

    fn case(seed: u64) -> TestCase {
        TestCase::random(seed, Budget::default())
    }

    fn simplest() -> TestCase {
        TestCase::replay(Vec::new(), crate::engine::Tail::Simplest, Budget::default())
    }

    /// Encodes `node`, parses it back and checks that the reader finds no
    /// fact, the tree has no label and the bytes re-encode unchanged.
    fn assert_round_trips_as_der(node: &Node) {
        assert!(collect_labels(node).is_empty());
        let bytes = encode(node, &EncodeLimits::default()).expect("encodes");
        let parsed = parse(&bytes, Limits::default()).expect("parses");
        assert!(parsed.nodes().iter().all(|n| n.facts.is_empty()));
        let again = parsed.to_node().expect("one root");
        assert_eq!(encode(&again, &EncodeLimits::default()).unwrap(), bytes);
    }

    #[test]
    fn generated_names_encode_to_der_and_parse_back_with_no_facts() {
        let mut multi_valued = false;
        for seed in 0..SEEDS {
            let name = names().draw(&mut case(seed)).expect("draws");
            multi_valued |= name.0.iter().any(|rdn| rdn.attributes().len() > 1);
            assert_round_trips_as_der(&name.to_node());
        }
        assert!(multi_valued, "the generator never made a multi-valued RDN");
    }

    /// The tag numbers of the DirectoryString values of `name`.
    fn directory_tags(name: &Name) -> Vec<u32> {
        name.0
            .iter()
            .flat_map(Rdn::attributes)
            .filter(|a| preferred_string_type(&a.oid) == StringType::Utf8)
            .map(|a| {
                let node = a.to_node();
                let Body::Constructed(parts) = &node.body else {
                    panic!("a SEQUENCE");
                };
                parts[1].tag.number
            })
            .collect()
    }

    #[test]
    fn attributes_use_the_string_type_their_schema_allows() {
        let mut directory = std::collections::BTreeSet::new();
        for seed in 0..SEEDS * 10 {
            let name = names().draw(&mut case(seed)).expect("draws");
            for attribute in name.0.iter().flat_map(Rdn::attributes) {
                let node = attribute.to_node();
                let Body::Constructed(parts) = &node.body else {
                    panic!("a SEQUENCE");
                };
                let tag = parts[1].tag.number;
                let oid = attribute.oid.as_slice();
                if [
                    oid::COUNTRY_NAME,
                    oid::SERIAL_NUMBER,
                    oid::JURISDICTION_COUNTRY,
                ]
                .contains(&oid)
                {
                    assert_eq!(tag, 19, "seed {seed}: {oid:?}");
                } else if [oid::DOMAIN_COMPONENT, oid::EMAIL_ADDRESS].contains(&oid) {
                    assert_eq!(tag, 22, "seed {seed}: {oid:?}");
                } else {
                    // UTF8String, PrintableString, TeletexString,
                    // UniversalString, BMPString.
                    assert!([12, 19, 20, 28, 30].contains(&tag), "seed {seed}: {oid:?}");
                    directory.insert(tag);
                }
            }
        }
        assert_eq!(
            directory.into_iter().collect::<Vec<_>>(),
            [12, 19, 20, 28, 30],
            "a DirectoryString type never came up"
        );
    }

    #[test]
    fn a_name_has_one_legacy_string_type_or_none_and_plain_names_have_none() {
        let mut legacy = std::collections::BTreeSet::new();
        for seed in 0..SEEDS * 10 {
            let tags = directory_tags(&names().draw(&mut case(seed)).expect("draws"));
            let old: std::collections::BTreeSet<u32> = tags
                .iter()
                .copied()
                .filter(|t| ![12, 19].contains(t))
                .collect();
            assert!(old.len() <= 1, "seed {seed}: {tags:?}");
            if !old.is_empty() {
                assert!(
                    tags.iter().all(|t| old.contains(t)),
                    "seed {seed}: {tags:?}"
                );
            }
            legacy.extend(old);
            let plain = plain_names().draw(&mut case(seed)).expect("draws");
            assert!(
                directory_tags(&plain).iter().all(|t| [12, 19].contains(t)),
                "seed {seed}: {plain:?}"
            );
        }
        assert_eq!(legacy.into_iter().collect::<Vec<_>>(), [20, 28, 30]);
    }

    #[test]
    fn attribute_values_reach_their_upper_bound_and_never_pass_it() {
        let mut at_bound = std::collections::BTreeSet::new();
        let mut between = std::collections::BTreeSet::new();
        for seed in 0..SEEDS * 10 {
            let attribute = attribute(Strings::Modern)
                .draw(&mut case(seed))
                .expect("draws");
            let &(_, upper) = ATTRIBUTES
                .iter()
                .find(|(oid, _)| *oid == attribute.oid.as_slice())
                .expect("a known type");
            let length = attribute.value.chars().count();
            assert!((1..=upper).contains(&length), "seed {seed}: {attribute:?}");
            if length == upper {
                at_bound.insert(attribute.oid.clone());
            } else if length > 12 {
                between.insert(attribute.oid.clone());
            }
        }
        assert_eq!(at_bound.len(), ATTRIBUTES.len(), "{at_bound:?}");
        assert_eq!(between.len(), ATTRIBUTES.len() - 2, "{between:?}");
    }

    #[test]
    fn country_values_stay_two_letter_printable_strings() {
        for seed in 0..SEEDS * 10 {
            let attribute = attribute(Strings::Modern)
                .draw(&mut case(seed))
                .expect("draws");
            let oid = attribute.oid.as_slice();
            if oid == oid::COUNTRY_NAME || oid == oid::JURISDICTION_COUNTRY {
                assert_eq!(attribute.string_type, StringType::Printable);
                assert_eq!(attribute.value.len(), 2, "seed {seed}");
                assert!(attribute.value.bytes().all(|b| b.is_ascii_uppercase()));
            }
        }
    }

    #[test]
    fn values_outside_ascii_come_only_in_the_unicode_string_types() {
        let mut seen = std::collections::BTreeSet::new();
        let all = [
            Strings::Modern,
            Strings::Legacy(StringType::Teletex),
            Strings::Legacy(StringType::Bmp),
            Strings::Legacy(StringType::Universal),
        ];
        for (seed, strings) in (0..SEEDS * 10).flat_map(|seed| all.map(|s| (seed, s))) {
            let attribute = attribute(strings).draw(&mut case(seed)).expect("draws");
            if attribute.value.is_ascii() {
                continue;
            }
            let astral = attribute.value.chars().any(|c| u32::from(c) > 0xffff);
            match attribute.string_type {
                StringType::Utf8 | StringType::Universal => {}
                StringType::Bmp => assert!(!astral, "seed {seed}: {attribute:?}"),
                other => panic!("seed {seed}: {other:?} outside ASCII"),
            }
            seen.insert((format!("{:?}", attribute.string_type), astral));
            assert_round_trips_as_der(&attribute.to_node());
        }
        let want = [("Bmp", false), ("Universal", false), ("Universal", true)];
        for (string_type, astral) in want.into_iter().chain([("Utf8", false), ("Utf8", true)]) {
            assert!(
                seen.contains(&(string_type.to_owned(), astral)),
                "{string_type} astral={astral} never came up: {seen:?}"
            );
        }
    }

    #[test]
    fn rdns_reach_three_attributes_of_distinct_types() {
        let mut three = false;
        for seed in 0..SEEDS {
            let name = names().draw(&mut case(seed)).expect("draws");
            for rdn in &name.0 {
                let types: std::collections::BTreeSet<_> =
                    rdn.attributes().iter().map(|a| &a.oid).collect();
                assert_eq!(types.len(), rdn.attributes().len(), "seed {seed}");
                three |= rdn.attributes().len() == 3;
            }
        }
        assert!(three, "an RDN of three attributes never came up");
    }

    #[test]
    fn every_attribute_type_is_generated() {
        let mut seen = std::collections::BTreeSet::new();
        for seed in 0..SEEDS {
            let name = names().draw(&mut case(seed)).expect("draws");
            seen.extend(
                name.0
                    .iter()
                    .flat_map(Rdn::attributes)
                    .map(|a| a.oid.clone()),
            );
        }
        assert_eq!(seen.len(), ATTRIBUTES.len());
    }

    #[test]
    fn names_shrink_to_a_single_common_name_a() {
        let mut tc = simplest();
        let name = names().draw(&mut tc).expect("draws");
        assert_eq!(
            name,
            Name(vec![Rdn::single(Attribute::new(oid::COMMON_NAME, "a"))])
        );
    }

    #[test]
    fn times_shrink_to_the_first_second_of_1990() {
        let time = times().draw(&mut simplest()).expect("draws");
        assert_eq!(
            *time.civil(),
            CivilTime {
                year: 1990,
                month: 1,
                day: 1,
                hour: 0,
                minute: 0,
                second: 0,
                nanos: 0
            }
        );
    }

    #[test]
    fn validities_shrink_to_a_zero_length_period() {
        let v = validities().draw(&mut simplest()).expect("draws");
        assert_eq!(v.not_before, v.not_after);
        assert_eq!(v.not_before.civil().year, 1990);
    }

    #[test]
    fn times_reach_every_year_range_day_and_boundary() {
        let fields = |t: &Time| {
            let c = t.civil();
            (c.year, c.month, c.day, c.hour, c.minute, c.second)
        };
        let (mut early, mut late, mut leap, mut day_31) = (false, false, false, false);
        let (mut last_utc, mut first_generalized, mut forever) = (false, false, false);
        for seed in 0..SEEDS {
            let time = times().draw(&mut case(seed)).expect("draws");
            let (year, month, day, ..) = fields(&time);
            early |= year < 1990;
            late |= year > 2100 && year < 9999;
            leap |= month == 2 && day == 29;
            day_31 |= day == 31;
            last_utc |= fields(&time) == (2049, 12, 31, 23, 59, 59);
            first_generalized |= fields(&time) == (2050, 1, 1, 0, 0, 0);
            forever |= fields(&time) == (9999, 12, 31, 23, 59, 59);
        }
        assert!(early && late && leap && day_31);
        assert!(last_utc && first_generalized && forever);
    }

    #[test]
    fn the_boundary_times_encode_as_rfc_5280_asks() {
        let der = |t: Result<Time, Stop>| {
            encode(&t.expect("a time").to_node(), &EncodeLimits::default()).expect("encodes")
        };
        assert_eq!(der(last_utc_time()), b"\x17\x0d491231235959Z");
        assert_eq!(der(first_generalized_time()), b"\x18\x0f20500101000000Z");
        assert_eq!(der(no_expiration()), b"\x18\x0f99991231235959Z");
        assert_eq!(der(time_at(1950, 1, 1, 0, 0, 0)), b"\x17\x0d500101000000Z");
        assert_eq!(time_at(2100, 2, 29, 0, 0, 0), Err(Stop::Invalid));
    }

    #[test]
    fn generated_times_use_the_type_of_their_year() {
        let (mut utc, mut generalized) = (false, false);
        for seed in 0..SEEDS {
            let time = times().draw(&mut case(seed)).expect("draws");
            let node = time.to_node();
            assert_round_trips_as_der(&node);
            let kind = if time.civil().year < 2050 {
                utc = true;
                TimeKind::Utc
            } else {
                generalized = true;
                TimeKind::Generalized
            };
            let crate::asn1::Body::Primitive(contents) = &node.body else {
                panic!("a time is primitive");
            };
            let decoded = decode_time(contents, kind);
            assert!(decoded.valid, "seed {seed}");
            assert_eq!(decoded.fields.expect("fields").fraction, b"");
        }
        assert!(utc && generalized);
    }

    #[test]
    fn generated_validities_are_ordered_and_round_trip() {
        for seed in 0..SEEDS {
            let v = validities().draw(&mut case(seed)).expect("draws");
            assert!(key(&v.not_before) <= key(&v.not_after), "seed {seed}");
            assert_round_trips_as_der(&v.to_node());
        }
    }

    #[test]
    fn generated_serials_follow_the_baseline_requirements() {
        for seed in 0..SEEDS {
            let serial = serials().draw(&mut case(seed)).expect("draws");
            let contents = serial.contents();
            assert!(contents.len() <= 20, "seed {seed}");
            assert!(contents.first().is_some_and(|b| (1..0x80).contains(b)));
            // At least 64 random bits: the 8 octets after the leading one.
            assert!(contents.len() >= 9, "seed {seed}");
            assert_round_trips_as_der(&serial.to_node());
        }
    }

    #[test]
    fn rfc5280_serials_reach_short_and_twenty_octet_values() {
        let mut lengths = std::collections::BTreeSet::new();
        let mut padded = false;
        for seed in 0..SEEDS {
            let serial = rfc5280_serials().draw(&mut case(seed)).expect("draws");
            let contents = serial.contents();
            assert!((1..=20).contains(&contents.len()), "seed {seed}");
            assert!(contents[0] & 0x80 == 0, "seed {seed}: not positive");
            assert!(contents[0] != 0 || contents[1] & 0x80 != 0, "seed {seed}");
            lengths.insert(contents.len());
            padded |= contents.len() == 20 && contents[0] == 0;
            assert_round_trips_as_der(&serial.to_node());
        }
        assert!((1..=8).all(|n| lengths.contains(&n)), "{lengths:?}");
        assert!(lengths.contains(&20) && padded, "{lengths:?}");
        assert_eq!(
            rfc5280_serials().draw(&mut simplest()).expect("draws"),
            serials().draw(&mut simplest()).expect("draws")
        );
    }

    #[test]
    fn serials_shrink_to_one_with_zero_octets() {
        let serial = serials().draw(&mut simplest()).expect("draws");
        let mut want = vec![1];
        want.extend([0; 8]);
        assert_eq!(serial.contents(), want);
    }

    #[test]
    fn generated_basic_constraints_conform_and_round_trip() {
        let (mut ca, mut length, mut end_entity) = (false, false, false);
        for seed in 0..SEEDS {
            let value = basic_constraints().draw(&mut case(seed)).expect("draws");
            assert!(value.ca || value.path_len.is_none(), "seed {seed}");
            ca |= value.ca;
            length |= value.path_len.is_some();
            end_entity |= !value.ca;
            assert_round_trips_as_der(&value.value());
        }
        assert!(ca && length && end_entity);
        assert_eq!(
            basic_constraints().draw(&mut simplest()).expect("draws"),
            BasicConstraints::end_entity()
        );
    }

    #[test]
    fn generated_key_usages_suit_the_key_algorithm_and_round_trip() {
        let both = KeyUsage::ENCIPHER_ONLY.bits() | KeyUsage::DECIPHER_ONLY.bits();
        let encryption = (KeyUsage::KEY_ENCIPHERMENT | KeyUsage::DATA_ENCIPHERMENT).bits();
        let (mut bits, mut allowed) = (0, 0);
        for &kind in KeyKind::ALL {
            allowed |= allowed_usage(kind);
            for seed in 0..SEEDS {
                let value = key_usages(kind).draw(&mut case(seed)).expect("draws");
                let used = value.bits();
                let at = format!("{kind:?} seed {seed}");
                assert_ne!(value, KeyUsage::NONE, "{at}");
                assert_eq!(used & !allowed_usage(kind), 0, "{at}");
                assert!(
                    value.contains(KeyUsage::KEY_AGREEMENT) || used & both == 0,
                    "{at}"
                );
                assert_ne!(used & both, both, "{at}: encipherOnly and decipherOnly");
                let name = format!("{kind:?}");
                if !name.starts_with("Rsa") {
                    assert_eq!(used & encryption, 0, "{at}");
                }
                if !name.starts_with("Ecdsa") {
                    assert_eq!(used & (both | KeyUsage::KEY_AGREEMENT.bits()), 0, "{at}");
                } else if value.contains(KeyUsage::KEY_CERT_SIGN) {
                    // RFC 5480 3: a CA should not have these.
                    let agreement = both | KeyUsage::KEY_AGREEMENT.bits();
                    assert_eq!(used & agreement, 0, "{at}");
                } else {
                    // RFC 5480 3: an end-entity certificate may have only
                    // digitalSignature, nonRepudiation and keyAgreement.
                    assert!(!value.contains(KeyUsage::CRL_SIGN), "{at}");
                }
                if name == "Ed25519" {
                    let signs = (KeyUsage::DIGITAL_SIGNATURE
                        | KeyUsage::NON_REPUDIATION
                        | KeyUsage::KEY_CERT_SIGN)
                        .bits();
                    assert_ne!(used & signs, 0, "{at}");
                }
                bits |= used;
                assert_round_trips_as_der(&value.value());
            }
            assert_eq!(
                key_usages(kind).draw(&mut simplest()).expect("draws"),
                KeyUsage::DIGITAL_SIGNATURE
            );
        }
        assert_eq!(bits, allowed, "a bit was never set");
    }

    #[test]
    fn generated_ext_key_usages_are_distinct_and_round_trip() {
        let mut seen = std::collections::BTreeSet::new();
        for seed in 0..SEEDS {
            let value = ext_key_usages().draw(&mut case(seed)).expect("draws");
            assert!((1..=3).contains(&value.purposes.len()), "seed {seed}");
            let unique: std::collections::BTreeSet<_> = value.purposes.iter().collect();
            assert_eq!(unique.len(), value.purposes.len(), "seed {seed}");
            seen.extend(value.purposes.iter().cloned());
            assert_round_trips_as_der(&value.value());
        }
        assert_eq!(seen.len(), PURPOSES.len());
        assert_eq!(
            ext_key_usages().draw(&mut simplest()).expect("draws"),
            ExtKeyUsage::new(&[oid::KP_SERVER_AUTH])
        );
    }

    /// The extnID and the contents of the extnValue of each extension of a
    /// certificate, in order.
    fn extensions(der: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
        let parsed = parse(der, Limits::default()).expect("parses");
        let root = parsed.node(parsed.roots()[0]).expect("a root");
        let tbs = parsed.node(parsed.children(root)[0]).expect("the TBS");
        let Some(&wrapper) = parsed.children(tbs).get(7) else {
            return Vec::new();
        };
        let wrapper = parsed.node(wrapper).expect("the [3] node");
        let list = parsed.node(parsed.children(wrapper)[0]).expect("the list");
        parsed
            .children(list)
            .iter()
            .map(|&e| {
                let extension = parsed.node(e).expect("an extension");
                let parts = parsed.children(extension);
                let id = parsed.node(parts[0]).expect("extnID");
                let value = parsed.node(parts[parts.len() - 1]).expect("extnValue");
                (
                    parsed.bytes(&id.contents).to_vec(),
                    parsed.bytes(&value.contents).to_vec(),
                )
            })
            .collect()
    }

    fn id_of(arcs: &[u64]) -> Vec<u8> {
        let node = crate::asn1::oid(arcs);
        let Body::Primitive(contents) = &node.body else {
            panic!("an OID is primitive");
        };
        contents.clone()
    }

    /// The SubjectPublicKeyInfo of a certificate.
    fn spki_of(der: &[u8]) -> Node {
        let parsed = parse(der, Limits::default()).expect("parses");
        let Body::Constructed(parts) = parsed.to_node().expect("one root").body.clone() else {
            panic!("a SEQUENCE");
        };
        let Body::Constructed(mut tbs) = parts[0].body.clone() else {
            panic!("a SEQUENCE");
        };
        tbs.swap_remove(6)
    }

    /// The encoding of the field of the TBS at `index` (3 issuer, 5 subject).
    fn name_of(der: &[u8], index: usize) -> Vec<u8> {
        let parsed = parse(der, Limits::default()).expect("parses");
        let Body::Constructed(parts) = parsed.to_node().expect("one root").body.clone() else {
            panic!("a SEQUENCE");
        };
        let Body::Constructed(tbs) = &parts[0].body else {
            panic!("a SEQUENCE");
        };
        encode(&tbs[index], &EncodeLimits::default()).expect("encodes")
    }

    #[test]
    fn generated_general_names_cover_every_kind_and_round_trip() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6
        //= type=test
        //# Finally, the semantics of subject alternative names that include
        //# wildcard characters (e.g., as a placeholder for a set of names) are
        //# not addressed by this specification.  Applications with specific
        //# requirements MAY use such names, but they must define the semantics.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-7.2
        //= type=test
        //# To accommodate
        //# internationalized domain names in the current structure, conforming
        //# implementations MUST convert internationalized domain names to the
        //# ASCII Compatible Encoding (ACE) format as specified in Section 4 of
        //# RFC 3490 before storage in the dNSName field.
        let mut tags = std::collections::BTreeSet::new();
        let mut lengths = std::collections::BTreeSet::new();
        // Wildcard and A-label dNSNames, ediPartyNames with and without a
        // nameAssigner; the rare kinds need more seeds.
        let mut forms = [0_u64; 4];
        let mut kinds = std::collections::BTreeMap::new();
        let names = 10 * SEEDS;
        for seed in 0..names {
            let name = general_names().draw(&mut case(seed)).expect("draws");
            let node = name.to_node();
            tags.insert(node.tag.number);
            *kinds.entry(node.tag.number).or_insert(0_u64) += 1;
            match &name {
                GeneralName::Ip(octets) => {
                    lengths.insert(octets.len());
                }
                GeneralName::Dns(host) => {
                    assert!(host.is_ascii(), "seed {seed}");
                    forms[0] += u64::from(host.starts_with(b"*."));
                    forms[1] += u64::from(host.starts_with(b"xn--"));
                }
                GeneralName::EdiParty(party) => {
                    forms[2 + usize::from(party.name_assigner.is_none())] += 1;
                }
                _ => {}
            }
            assert_round_trips_as_der(&node);
        }
        assert!(kinds.values().all(|&n| n * 50 >= names), "{kinds:?}");
        let [wildcard, a_label, assigner, no_assigner] = forms;
        assert!(wildcard * 50 >= names && a_label * 50 >= names, "{forms:?}");
        assert!(
            assigner * 50 >= names && no_assigner * 50 >= names,
            "{forms:?}"
        );
        assert_eq!(tags, (0..=8).collect(), "a GeneralName kind never came up");
        assert_eq!(lengths, [4, 16].into());
        assert_eq!(
            general_names().draw(&mut simplest()).expect("draws"),
            GeneralName::dns("a")
        );
    }

    #[test]
    fn generated_subject_alt_names_are_not_empty_and_round_trip() {
        for seed in 0..SEEDS {
            let value = subject_alt_names().draw(&mut case(seed)).expect("draws");
            assert!((1..=3).contains(&value.names.len()), "seed {seed}");
            assert_round_trips_as_der(&value.value());
            assert_round_trips_as_der(&value.to_extension(false).to_node().expect("encodes"));
        }
    }

    #[test]
    fn generated_certificate_policies_are_distinct_and_round_trip() {
        let (mut any, mut cps, mut notice, mut visible) = (false, false, false, false);
        for seed in 0..SEEDS {
            let value = certificate_policies().draw(&mut case(seed)).expect("draws");
            assert!((1..=3).contains(&value.policies.len()), "seed {seed}");
            let unique: std::collections::BTreeSet<_> =
                value.policies.iter().map(|p| &p.policy).collect();
            assert_eq!(unique.len(), value.policies.len(), "seed {seed}");
            for policy in &value.policies {
                any |= policy.policy == oid::ANY_POLICY;
                for qualifier in &policy.qualifiers {
                    match qualifier {
                        PolicyQualifier::Cps(_) => cps = true,
                        PolicyQualifier::UserNotice(n) => {
                            notice = true;
                            assert!(n.notice_ref.is_none());
                            assert!(!matches!(n.explicit_text, Some(DisplayText::Ia5(_))));
                            visible |= matches!(n.explicit_text, Some(DisplayText::Visible(_)));
                        }
                    }
                }
            }
            assert_round_trips_as_der(&value.value());
            assert_round_trips_as_der(&value.to_extension().to_node().expect("encodes"));
        }
        assert!(any && cps && notice && visible);
        assert_eq!(
            certificate_policies().draw(&mut simplest()).expect("draws"),
            CertificatePolicies {
                policies: vec![PolicyInformation::new(oid::ANY_POLICY)]
            }
        );
    }

    #[test]
    fn generated_name_constraints_have_a_subtree_and_round_trip() {
        let (mut permitted, mut excluded, mut ip, mut directory) = (false, false, false, false);
        for seed in 0..SEEDS {
            let value = name_constraints().draw(&mut case(seed)).expect("draws");
            assert!(
                value.permitted.is_some() || value.excluded.is_some(),
                "seed {seed}"
            );
            permitted |= value.permitted.is_some();
            excluded |= value.excluded.is_some();
            for subtree in value.permitted.iter().chain(&value.excluded).flatten() {
                assert!(subtree.minimum.is_none() && subtree.maximum.is_none());
                match &subtree.base {
                    GeneralName::Ip(octets) => {
                        ip = true;
                        assert!(matches!(octets.len(), 8 | 32), "seed {seed}");
                    }
                    GeneralName::Directory(_) => directory = true,
                    _ => {}
                }
            }
            assert_round_trips_as_der(&value.value());
            assert_round_trips_as_der(&value.to_extension().to_node().expect("encodes"));
            assert!(value.to_extension().critical);
        }
        assert!(permitted && excluded && ip && directory);
    }

    #[test]
    fn generated_crl_distribution_points_are_full_names_and_round_trip() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.13
        //= type=test
        //# When the distributionPoint field is present, it contains either a
        //# SEQUENCE of general names or a single value, nameRelativeToCRLIssuer.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.13
        //= type=test
        //# If present, the cRLIssuer MUST only contain the distinguished name
        //# (DN) from the issuer field of the CRL to which the DistributionPoint
        //# is pointing.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.13
        //= type=test
        //# If the cRLIssuer field is included and the DN in that field does not
        //# correspond to an X.500 or LDAP directory entry where CRL is located,
        //# then conforming CAs MUST include the distributionPoint field.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.13
        //= type=test
        //# When a conforming
        //# CA includes a cRLDistributionPoints extension in a certificate, it
        //# MUST include at least one DistributionPoint that points to a CRL that
        //# covers the certificate for all reasons.
        let mut issuer = 0;
        let mut points_seen = 0;
        for seed in 0..SEEDS {
            let value = crl_distribution_points()
                .draw(&mut case(seed))
                .expect("draws");
            assert!((1..=2).contains(&value.points.len()), "seed {seed}");
            for point in &value.points {
                points_seen += 1;
                let Some(DistributionPointName::Full(names)) = &point.name else {
                    panic!("seed {seed}: no full name");
                };
                assert!((1..=2).contains(&names.len()));
                assert!(
                    names
                        .iter()
                        .all(|n| matches!(n, GeneralName::Uri(u) if u.starts_with(b"http://")))
                );
                assert!(point.reasons.is_none(), "seed {seed}: reasons");
                if let Some(names) = &point.crl_issuer {
                    issuer += 1;
                    assert!(matches!(names.as_slice(), [GeneralName::Directory(_)]));
                }
            }
            assert_round_trips_as_der(&value.value());
            assert_round_trips_as_der(&value.to_extension().to_node().expect("encodes"));
        }
        assert!(
            issuer * 50 >= points_seen,
            "cRLIssuer: {issuer} of {points_seen}"
        );
        let simplest = crl_distribution_points()
            .draw(&mut simplest())
            .expect("draws");
        assert_eq!(
            simplest.points,
            [DistributionPoint::full_name(vec![GeneralName::uri(
                "http://a/a"
            )])]
        );
    }

    #[test]
    fn a_crl_issuer_that_is_the_certificate_issuer_is_dropped() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.13
        //= type=test
        //# If the certificate issuer is also the CRL issuer,
        //# then conforming CAs MUST omit the cRLIssuer field and MUST include
        //# the distributionPoint field.
        let name = |value: &str| Name(vec![Rdn::single(Attribute::new(oid::COMMON_NAME, value))]);
        let point = |issuer: &str| DistributionPoint {
            name: Some(DistributionPointName::Full(vec![GeneralName::uri(
                "http://a/a",
            )])),
            reasons: None,
            crl_issuer: Some(vec![GeneralName::Directory(name(issuer))]),
        };
        let points = CrlDistributionPoints {
            points: vec![point("issuer"), point("other")],
        };
        let kept = without_issuer_as_crl_issuer(points, &name("issuer"));
        assert_eq!(kept.points[0].crl_issuer, None);
        assert!(kept.points[0].name.is_some());
        assert_eq!(kept.points[1], point("other"));
    }

    #[test]
    fn generated_authority_info_access_uses_the_two_methods_and_round_trips() {
        let (mut ocsp, mut issuers) = (false, false);
        for seed in 0..SEEDS {
            let value = authority_info_access()
                .draw(&mut case(seed))
                .expect("draws");
            assert!((1..=3).contains(&value.descriptions.len()), "seed {seed}");
            for description in &value.descriptions {
                ocsp |= description.method == oid::AD_OCSP;
                issuers |= description.method == oid::AD_CA_ISSUERS;
                assert!(matches!(description.location, GeneralName::Uri(_)));
            }
            assert_round_trips_as_der(&value.value());
            assert_round_trips_as_der(&value.to_extension().to_node().expect("encodes"));
        }
        assert!(ocsp && issuers);
    }

    #[test]
    fn generated_issuer_alt_names_are_not_empty_and_round_trip() {
        for seed in 0..SEEDS {
            let value = issuer_alt_names().draw(&mut case(seed)).expect("draws");
            assert!((1..=3).contains(&value.names.len()), "seed {seed}");
            assert_round_trips_as_der(&value.to_extension().to_node().expect("encodes"));
        }
    }

    #[test]
    fn generated_policy_mappings_never_map_any_policy_and_round_trip() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.5
        //= type=test
        //# Policies MUST NOT be mapped either to or from the
        //# special value anyPolicy (Section 4.2.1.4).
        let mut pairs = std::collections::BTreeSet::new();
        for seed in 0..SEEDS {
            let value = policy_mappings().draw(&mut case(seed)).expect("draws");
            assert!((1..=2).contains(&value.mappings.len()), "seed {seed}");
            for mapping in &value.mappings {
                assert_ne!(mapping.issuer_domain_policy, oid::ANY_POLICY);
                assert_ne!(mapping.subject_domain_policy, oid::ANY_POLICY);
                pairs.insert((
                    mapping.issuer_domain_policy.clone(),
                    mapping.subject_domain_policy.clone(),
                ));
            }
            assert_round_trips_as_der(&value.to_extension().to_node().expect("encodes"));
        }
        assert_eq!(pairs.len(), MAPPED_POLICIES.len() * MAPPED_POLICIES.len());
    }

    #[test]
    fn generated_policy_constraints_have_a_field_and_round_trip() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.11
        //= type=test
        //# That is, either the inhibitPolicyMapping field
        //# or the requireExplicitPolicy field MUST be present.
        let mut forms = std::collections::BTreeSet::new();
        for seed in 0..SEEDS {
            let value = policy_constraints().draw(&mut case(seed)).expect("draws");
            let form = (
                value.require_explicit_policy.is_some(),
                value.inhibit_policy_mapping.is_some(),
            );
            assert_ne!(form, (false, false), "seed {seed}");
            forms.insert(form);
            assert_round_trips_as_der(&value.to_extension().to_node().expect("encodes"));
        }
        assert_eq!(forms.len(), 3);
        assert_eq!(
            policy_constraints().draw(&mut simplest()).expect("draws"),
            PolicyConstraints {
                require_explicit_policy: Some(0),
                inhibit_policy_mapping: None,
            }
        );
    }

    #[test]
    fn generated_inhibit_any_policies_round_trip() {
        let mut values = std::collections::BTreeSet::new();
        for seed in 0..SEEDS {
            let value = inhibit_any_policies().draw(&mut case(seed)).expect("draws");
            values.insert(value.0);
            assert_round_trips_as_der(&value.to_extension().to_node().expect("encodes"));
        }
        assert_eq!(values, (0..=10).collect());
    }

    #[test]
    fn generated_subject_directory_attributes_round_trip() {
        let mut types = std::collections::BTreeSet::new();
        let mut value_counts = std::collections::BTreeSet::new();
        for seed in 0..SEEDS {
            let value = subject_directory_attributes()
                .draw(&mut case(seed))
                .expect("draws");
            assert!((1..=2).contains(&value.attributes.len()), "seed {seed}");
            let distinct: std::collections::BTreeSet<_> =
                value.attributes.iter().map(|a| &a.attribute_type).collect();
            assert_eq!(distinct.len(), value.attributes.len(), "seed {seed}");
            for attribute in &value.attributes {
                types.insert(attribute.attribute_type.clone());
                value_counts.insert(attribute.values.len());
            }
            assert_round_trips_as_der(&value.to_extension().to_node().expect("encodes"));
        }
        assert_eq!(types.len(), 3);
        assert_eq!(value_counts, [1, 2].into());
    }

    #[test]
    fn generated_subject_info_access_uses_the_method_of_the_subject() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.2.2
        //= type=test
        //# This profile defines one access method to be used when the subject is
        //# a CA and one access method to be used when the subject is an end
        //# entity.
        for seed in 0..SEEDS {
            for (ca, method) in [
                (true, oid::AD_CA_REPOSITORY),
                (false, oid::AD_TIME_STAMPING),
            ] {
                let value = subject_info_access(ca)
                    .draw(&mut case(seed))
                    .expect("draws");
                assert!((1..=2).contains(&value.descriptions.len()), "seed {seed}");
                for description in &value.descriptions {
                    assert_eq!(description.method, method);
                    assert!(
                        matches!(&description.location, GeneralName::Uri(u) if u.starts_with(b"http://"))
                    );
                }
                assert_round_trips_as_der(&value.to_extension().to_node().expect("encodes"));
            }
        }
    }

    #[test]
    fn generated_key_identifiers_round_trip() {
        let mut issuer = false;
        for seed in 0..SEEDS {
            let aki = authority_key_identifiers()
                .draw(&mut case(seed))
                .expect("draws");
            assert_eq!(aki.issuer.is_some(), aki.serial.is_some(), "seed {seed}");
            issuer |= aki.issuer.is_some();
            assert_round_trips_as_der(&aki.value());
            let ski = subject_key_identifiers()
                .draw(&mut case(seed))
                .expect("draws");
            assert_eq!(ski.0.len(), 20);
            assert_round_trips_as_der(&ski.to_extension().to_node().expect("encodes"));
        }
        assert!(issuer);
    }

    /// Whether `node` has a TeletexString, BMPString or UniversalString.
    fn has_legacy_string(node: &Node) -> bool {
        let legacy = node.tag.class == crate::asn1::Class::Universal
            && [20, 28, 30].contains(&node.tag.number);
        legacy
            || match &node.body {
                Body::Constructed(children) => children.iter().any(has_legacy_string),
                _ => false,
            }
    }

    #[test]
    fn legacy_string_types_are_only_in_issuers_and_ca_subjects() {
        let pool = KeyPool::new(1);
        let Some(&kind) = kinds().first() else {
            return;
        };
        let (mut issuer, mut ca_subject) = (0, 0);
        let cases = SEEDS * 4;
        for seed in 0..cases {
            let mut tc = case(seed);
            let issuer_index = key_indices().draw(&mut tc).expect("draws");
            let parts = tbs_parts(&pool, kind, (kind, issuer_index))
                .draw(&mut tc)
                .expect("draws");
            let ca = parts
                .tbs
                .extensions
                .iter()
                .filter_map(crate::pki::tbs_view::basic_constraints)
                .any(|(ca, _)| ca);
            let in_subject = has_legacy_string(&parts.tbs.subject);
            assert!(ca || !in_subject, "seed {seed}: an end entity's subject");
            for extension in &parts.tbs.extensions {
                assert!(!has_legacy_string(extension), "seed {seed}: an extension");
            }
            issuer += usize::from(has_legacy_string(&parts.tbs.issuer));
            ca_subject += usize::from(in_subject);
        }
        // Each legacy type is in one issuer name in fifty.
        assert!(
            issuer * 50 >= cases_usize(cases) * 2,
            "{issuer} legacy issuers"
        );
        assert!(
            issuer * 50 <= cases_usize(cases) * 6,
            "{issuer} legacy issuers"
        );
        assert!(ca_subject > 0, "no CA subject with a legacy type");
    }

    fn cases_usize(cases: u64) -> usize {
        usize::try_from(cases).expect("a few cases")
    }

    #[test]
    fn certificates_draw_each_extension_at_most_once_and_they_fit_together() {
        let pool = KeyPool::new(1);
        let Some(&kind) = kinds().first() else {
            return;
        };
        let mut seen = std::collections::BTreeSet::new();
        let (mut ca_with_usage, mut ca, mut without_aki, mut with_constraints) =
            (false, false, false, false);
        let mut self_signed_without_aki = false;
        let [basic, usage, ski, aki, constraints] = [
            oid::BASIC_CONSTRAINTS,
            oid::KEY_USAGE,
            oid::SUBJECT_KEY_IDENTIFIER,
            oid::AUTHORITY_KEY_IDENTIFIER,
            oid::NAME_CONSTRAINTS,
        ]
        .map(id_of);
        for seed in 0..SEEDS {
            let mut tc = case(seed);
            let issuer_index = key_indices().draw(&mut tc).expect("draws");
            let parts = tbs_parts(&pool, kind, (kind, issuer_index))
                .draw(&mut tc)
                .expect("draws");
            let (der, labels) = sign_parts(&mut tc, &pool, kind, &parts).expect("signs");
            let issuer_spki = pool
                .signer(kind, issuer_index)
                .expect("a key")
                .subject_public_key_info();
            assert!(labels.is_empty(), "seed {seed}");
            let found = extensions(&der);
            let ids: Vec<&Vec<u8>> = found.iter().map(|(id, _)| id).collect();
            let unique: std::collections::BTreeSet<_> = ids.iter().collect();
            assert_eq!(unique.len(), ids.len(), "seed {seed}: {ids:x?}");
            seen.extend(ids.iter().map(|id| (*id).clone()));
            ca_with_usage |= ids.contains(&&basic) && ids.contains(&&usage);
            let is_ca = found
                .iter()
                .any(|(id, value)| *id == basic && value.get(2..5) == Some(&[1, 1, 0xff][..]));
            ca |= is_ca;
            if is_ca {
                assert!(ids.contains(&&ski), "seed {seed}: a CA without a key id");
            }
            // keyCertSign implies cA, and a pathLenConstraint implies both.
            let cert_sign = found
                .iter()
                .find(|(id, _)| *id == usage)
                .is_some_and(|(_, value)| value.get(3).is_some_and(|octet| octet & 0x04 != 0));
            assert!(!cert_sign || is_ca, "seed {seed}: keyCertSign without cA");
            let path_len = found
                .iter()
                .any(|(id, value)| *id == basic && value.len() > 5);
            assert!(
                !path_len || (is_ca && cert_sign),
                "seed {seed}: pathLenConstraint without keyCertSign"
            );
            // Self-signed means the same key and the same name.
            let issuer_name = name_of(&der, 3);
            let der_of = |node: &Node| encode(node, &EncodeLimits::default()).expect("encodes");
            let self_signed =
                der_of(&issuer_spki) == der_of(&spki_of(&der)) && issuer_name == name_of(&der, 5);
            if !self_signed {
                assert!(ids.contains(&&aki), "seed {seed}: no AKI, not self-signed");
            }
            self_signed_without_aki |= self_signed && !ids.contains(&&aki);
            without_aki |= !ids.contains(&&aki);
            if ids.contains(&&constraints) {
                assert!(is_ca, "seed {seed}: name constraints without a CA");
                with_constraints = true;
            }
            if let Some((_, value)) = found.iter().find(|(id, _)| *id == ski) {
                let want = key_identifier(&spki_of(&der)).expect("an identifier");
                assert_eq!(&value[2..], want, "seed {seed}");
            }
            if let Some((_, value)) = found.iter().find(|(id, _)| *id == aki) {
                let parsed = parse(value, Limits::default()).expect("parses");
                let root = parsed.node(parsed.roots()[0]).expect("a root");
                let first = parsed.node(parsed.children(root)[0]).expect("a field");
                assert_eq!(first.tag.number, 0, "seed {seed}: no keyIdentifier first");
                let want = key_identifier(&issuer_spki).expect("an identifier");
                assert_eq!(parsed.bytes(&first.contents), want, "seed {seed}");
            }
        }
        // The seventeen typed extensions and the opaque one.
        assert_eq!(seen.len(), 18, "{seen:x?}");
        assert!(ca_with_usage, "no CA with a key usage");
        assert!(ca, "no CA");
        assert!(without_aki, "every certificate had an AKI");
        assert!(
            self_signed_without_aki,
            "no self-signed certificate lacked an AKI"
        );
        assert!(with_constraints, "no CA had name constraints");
    }

    /// The DER of the names in the authorityCertIssuer and the contents of
    /// the authorityCertSerialNumber of the authorityKeyIdentifier among
    /// `extensions`, if it has them.
    fn aki_issuer_and_serial(extensions: &[Node]) -> Option<(Vec<Vec<u8>>, Vec<u8>)> {
        use crate::pki::tbs_view::{find_extension, value_root};
        let (extension, _) = find_extension(extensions, oid::AUTHORITY_KEY_IDENTIFIER)?;
        let root = value_root(extension)?;
        let Body::Constructed(fields) = &root.body else {
            panic!("an AKI is a SEQUENCE");
        };
        let issuer = fields.iter().find(|f| f.tag.number == 1)?;
        let serial = fields.iter().find(|f| f.tag.number == 2)?;
        let (Body::Constructed(names), Body::Primitive(serial)) = (&issuer.body, &serial.body)
        else {
            panic!("authorityCertIssuer and authorityCertSerialNumber have their forms");
        };
        let names = names
            .iter()
            .map(|n| encode(n, &EncodeLimits::default()).expect("encodes"))
            .collect();
        Some((names, serial.clone()))
    }

    #[test]
    fn the_authority_key_identifier_names_the_issuer_and_a_serial_at_times() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.1
        //= type=test
        //# The identification MAY be based on either the
        //# key identifier (the subject key identifier in the issuer's
        //# certificate) or the issuer name and serial number.
        let pool = KeyPool::new(1);
        let Some(&kind) = kinds().first() else {
            return;
        };
        let der = |node: &Node| encode(node, &EncodeLimits::default()).expect("encodes");
        let (mut with, mut with_self_signed, mut with_aki) = (0, 0, 0);
        for seed in 0..SEEDS {
            let mut tc = case(seed);
            let issuer_index = key_indices().draw(&mut tc).expect("draws");
            let parts = tbs_parts(&pool, kind, (kind, issuer_index))
                .draw(&mut tc)
                .expect("draws");
            let extensions = &parts.tbs.extensions;
            with_aki += usize::from(
                crate::pki::tbs_view::find_extension(extensions, oid::AUTHORITY_KEY_IDENTIFIER)
                    .is_some(),
            );
            let Some((names, serial)) = aki_issuer_and_serial(extensions) else {
                continue;
            };
            with += 1;
            // The issuer's certificate is named by the issuer name, inside a
            // directoryName.
            let want = der(&crate::asn1::explicit(
                crate::pki::alt_name::context(4, true),
                parts.tbs.issuer.clone(),
            ));
            assert_eq!(names, [want], "seed {seed}");
            let self_signed = der(&parts.tbs.issuer) == der(&parts.tbs.subject)
                && same_public_key(&parts.tbs.spki, &parts.issuer_spki);
            if self_signed {
                with_self_signed += 1;
                let Body::Primitive(own) = &parts.tbs.serial.body else {
                    panic!("a serial is primitive");
                };
                assert_eq!(&serial, own, "seed {seed}: not its own serial");
            }
            let mut tbs = parts.tbs_node();
            label_certificate_rules_with_keys(&mut tbs, false);
            assert!(collect_labels(&tbs).is_empty(), "seed {seed}");
        }
        assert!(with * 50 >= with_aki, "{with} of {with_aki}");
        assert!(
            with_self_signed > 0,
            "no self-signed certificate named itself"
        );
    }

    #[test]
    fn an_order_is_a_permutation_shrinking_to_the_identity() {
        for n in 0..=5 {
            let order = draw_order(&mut simplest(), n).expect("draws");
            assert_eq!(order, (0..n).collect::<Vec<_>>());
        }
        let mut seen = std::collections::BTreeSet::new();
        for seed in 0..SEEDS {
            let order = draw_order(&mut case(seed), 3).expect("draws");
            let mut sorted = order.clone();
            sorted.sort_unstable();
            assert_eq!(sorted, [0, 1, 2], "seed {seed}");
            seen.insert(order);
        }
        assert_eq!(seen.len(), 6, "{seen:?}");
    }

    #[test]
    fn extensions_come_in_the_fixed_order_or_shuffled() {
        let fixed = [
            oid::BASIC_CONSTRAINTS,
            oid::KEY_USAGE,
            oid::EXT_KEY_USAGE,
            oid::SUBJECT_ALT_NAME,
            oid::SUBJECT_KEY_IDENTIFIER,
            oid::AUTHORITY_KEY_IDENTIFIER,
            oid::CERTIFICATE_POLICIES,
            oid::NAME_CONSTRAINTS,
            oid::CRL_DISTRIBUTION_POINTS,
            oid::AUTHORITY_INFO_ACCESS,
            oid::ISSUER_ALT_NAME,
            oid::POLICY_MAPPINGS,
            oid::POLICY_CONSTRAINTS,
            oid::INHIBIT_ANY_POLICY,
            oid::SUBJECT_DIRECTORY_ATTRIBUTES,
            oid::SUBJECT_INFO_ACCESS,
            oid::FRESHEST_CRL,
            OPAQUE_EXTENSION,
        ]
        .map(id_of);
        let pool = KeyPool::new(1);
        let Some(&kind) = kinds().first() else {
            return;
        };
        let draw = |tc: &mut TestCase| {
            let issuer_index = key_indices().draw(tc).expect("draws");
            let parts = tbs_parts(&pool, kind, (kind, issuer_index))
                .draw(tc)
                .expect("draws");
            let (der, labels) = sign_parts(tc, &pool, kind, &parts).expect("signs");
            assert!(labels.is_empty());
            let ranks: Vec<usize> = extensions(&der)
                .iter()
                .map(|(id, _)| fixed.iter().position(|f| f == id).expect("a known id"))
                .collect();
            ranks
        };
        let simplest_ranks = draw(&mut simplest());
        assert!(simplest_ranks.is_sorted(), "{simplest_ranks:?}");
        let (mut many, mut shuffled, mut opaque_first) = (0, 0, false);
        for seed in 0..SEEDS {
            let ranks = draw(&mut case(seed));
            if ranks.len() < 3 {
                continue;
            }
            many += 1;
            shuffled += usize::from(!ranks.is_sorted());
            opaque_first |= ranks.first() == Some(&(fixed.len() - 1));
        }
        // Of three or more extensions, a shuffle keeps the fixed order one
        // time in six at most.
        assert!(shuffled * 3 >= many, "{shuffled} of {many} shuffled");
        assert!(shuffled * 3 <= many * 2, "{shuffled} of {many} shuffled");
        assert!(opaque_first);
    }

    /// `PolicyCriticality::Never` takes the critical policy extensions out of
    /// the draw and changes nothing else: a draw with none is the same
    /// either way, and the other has none left.
    #[test]
    fn policy_criticality_never_removes_the_critical_policy_extensions_only() {
        use crate::pki::tbs_view::find_extension;
        let pool = KeyPool::new(1);
        let Some(&kind) = kinds().first() else {
            return;
        };
        let policy_oids = [
            oid::CERTIFICATE_POLICIES,
            oid::POLICY_MAPPINGS,
            oid::POLICY_CONSTRAINTS,
            oid::INHIBIT_ANY_POLICY,
        ];
        let critical = |parts: &CertParts, arcs: Arcs| {
            find_extension(&parts.tbs.extensions, arcs).is_some_and(|(_, critical)| critical)
        };
        let (mut seen, mut unchanged) = ([0; 4], 0);
        for seed in 0..4 * SEEDS {
            let parts_of = |criticality| {
                let mut tc = case(seed);
                let issuer_index = key_indices().draw(&mut tc).expect("draws");
                tbs_parts_with(&pool, kind, (kind, issuer_index), criticality)
                    .draw(&mut tc)
                    .expect("draws")
            };
            let drawn = parts_of(PolicyCriticality::Drawn);
            let never = parts_of(PolicyCriticality::Never);
            for (at, arcs) in policy_oids.into_iter().enumerate() {
                assert!(!critical(&never, arcs), "seed {seed}: {arcs:?}");
                seen[at] += usize::from(critical(&drawn, arcs));
            }
            if !policy_oids.into_iter().any(|arcs| critical(&drawn, arcs)) {
                assert_eq!(drawn, never, "seed {seed}");
                unchanged += 1;
            }
        }
        assert!(seen.iter().all(|&n| n > 0), "{seen:?}");
        assert!(unchanged > 0);
    }

    #[test]
    fn extensions_have_their_criticality_and_the_ca_ones_are_in_cas() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.9
        //= type=test
        //# This extension MAY appear as a critical or
        //# non-critical extension in end entity certificates.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.12
        //= type=test
        //# This extension MAY, at the option of the certificate issuer, be
        //# either critical or non-critical.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.12
        //= type=test
        //# Conforming CAs
        //# SHOULD NOT mark this extension as critical if the anyExtendedKeyUsage
        //# KeyPurposeId is present.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.5
        //= type=test
        //# Each issuerDomainPolicy named in the policy mappings extension SHOULD
        //# also be asserted in a certificate policies extension in the same
        //# certificate.
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.15
        //= type=test
        //# The same syntax is used for this extension and the
        //# cRLDistributionPoints extension, and is described in Section
        //# 4.2.1.13.  The same conventions apply to both extensions.
        use crate::pki::tbs_view::{ca_asserted, find_extension, policy_ids, value_root};
        let pool = KeyPool::new(1);
        let Some(&kind) = kinds().first() else {
            return;
        };
        // The OIDs whose criticality is fixed, and how.
        let fixed: [(Arcs, bool); 12] = [
            (oid::KEY_USAGE, true),
            (oid::SUBJECT_KEY_IDENTIFIER, false),
            (oid::AUTHORITY_KEY_IDENTIFIER, false),
            (oid::NAME_CONSTRAINTS, true),
            (oid::CRL_DISTRIBUTION_POINTS, false),
            (oid::AUTHORITY_INFO_ACCESS, false),
            (oid::ISSUER_ALT_NAME, false),
            (oid::POLICY_MAPPINGS, true),
            (oid::POLICY_CONSTRAINTS, true),
            (oid::INHIBIT_ANY_POLICY, true),
            (oid::SUBJECT_DIRECTORY_ATTRIBUTES, false),
            (oid::SUBJECT_INFO_ACCESS, false),
        ];
        let ca_only = [
            oid::NAME_CONSTRAINTS,
            oid::POLICY_MAPPINGS,
            oid::POLICY_CONSTRAINTS,
            oid::INHIBIT_ANY_POLICY,
        ];
        let mut critical_seen = std::collections::BTreeSet::new();
        let (mut cases, mut freshest_seen) = (0, 0);
        let mut ca_only_seen = [0; 4];
        // The policy controls are rarer than 1 in 50 of 300 seeds can show.
        for seed in 0..4 * SEEDS {
            let mut tc = case(seed);
            let issuer_index = key_indices().draw(&mut tc).expect("draws");
            let parts = tbs_parts(&pool, kind, (kind, issuer_index))
                .draw(&mut tc)
                .expect("draws");
            cases += 1;
            let extensions = &parts.tbs.extensions;
            let ca = ca_asserted(extensions).expect("readable");
            for (arcs, critical) in fixed {
                if let Some((_, flag)) = find_extension(extensions, arcs) {
                    assert_eq!(flag, critical, "seed {seed}: {arcs:?}");
                }
            }
            for (count, arcs) in ca_only_seen.iter_mut().zip(ca_only) {
                if find_extension(extensions, arcs).is_some() {
                    assert!(ca, "seed {seed}: {arcs:?} in an end entity");
                    *count += 1;
                }
            }
            if let Some((_, flag)) = find_extension(extensions, oid::BASIC_CONSTRAINTS) {
                assert!(
                    !ca || flag,
                    "seed {seed}: a CA's basicConstraints not critical"
                );
                if !ca && flag {
                    critical_seen.insert("basicConstraints");
                }
            }
            if let Some((extension, flag)) = find_extension(extensions, oid::EXT_KEY_USAGE) {
                let any = encode(
                    &crate::asn1::oid(oid::ANY_EXTENDED_KEY_USAGE),
                    &EncodeLimits::default(),
                )
                .expect("encodes");
                let value = der_of_value(extension);
                let has_any = value.windows(any.len()).any(|w| w == any);
                assert!(
                    !(flag && has_any),
                    "seed {seed}: critical with anyExtendedKeyUsage"
                );
                if flag {
                    critical_seen.insert("extKeyUsage");
                }
            }
            if let Some((_, true)) = find_extension(extensions, oid::CERTIFICATE_POLICIES) {
                critical_seen.insert("certificatePolicies");
            }
            if let Some((mappings, _)) = find_extension(extensions, oid::POLICY_MAPPINGS) {
                let asserted = policy_ids(extensions);
                let Body::Constructed(pairs) = value_root(mappings).expect("reads").body.clone()
                else {
                    panic!("a SEQUENCE");
                };
                for pair in pairs {
                    let Body::Constructed(ids) = &pair.body else {
                        panic!("a SEQUENCE");
                    };
                    let Body::Primitive(issuer_policy) = &ids[0].body else {
                        panic!("an OID");
                    };
                    assert!(asserted.contains(issuer_policy), "seed {seed}");
                }
            }
            if let Some((freshest, flag)) = find_extension(extensions, oid::FRESHEST_CRL) {
                assert!(!flag, "seed {seed}: a critical freshestCRL");
                freshest_seen += 1;
                let issuer = encode(&parts.tbs.issuer, &EncodeLimits::default()).expect("encodes");
                let value = der_of_value(freshest);
                assert!(
                    !value.windows(issuer.len()).any(|w| w == issuer),
                    "seed {seed}: the issuer as the CRL issuer"
                );
            }
        }
        assert_eq!(
            critical_seen,
            ["basicConstraints", "certificatePolicies", "extKeyUsage"].into()
        );
        for (count, arcs) in ca_only_seen.into_iter().zip(ca_only) {
            assert!(count * 50 >= cases, "{arcs:?}: {count} of {cases}");
        }
        assert!(freshest_seen * 50 >= cases);
    }

    /// The contents of the extnValue of `extension`.
    fn der_of_value(extension: &Node) -> Vec<u8> {
        let root = crate::pki::tbs_view::value_root(extension).expect("reads");
        encode(&root, &EncodeLimits::default()).expect("encodes")
    }

    fn kinds() -> Vec<KeyKind> {
        vec![
            #[cfg(feature = "ed25519")]
            KeyKind::Ed25519,
            #[cfg(feature = "ec")]
            KeyKind::Ecdsa(crate::pki::Curve::P256),
            #[cfg(feature = "rsa")]
            KeyKind::Rsa(2048),
            #[cfg(feature = "ml-dsa")]
            KeyKind::MlDsa(crate::pki::Level::L44),
            #[cfg(feature = "dsa")]
            KeyKind::Dsa,
        ]
    }

    /// The SubjectPublicKeyInfos of `key` that [`subject_key_forms`] makes.
    fn key_forms(key: &KeySigner) -> Vec<Node> {
        #[cfg_attr(
            not(any(feature = "ec", feature = "dsa")),
            expect(unused_mut, reason = "only ECDSA and DSA keys have another form")
        )]
        let mut forms = vec![key.subject_public_key_info()];
        #[cfg(feature = "ec")]
        forms.extend(key.ecdsa().map(|k| k.compressed_public_key_info()));
        #[cfg(feature = "dsa")]
        forms.extend(key.dsa().map(|k| k.inherited_public_key_info()));
        forms
    }

    /// For seeds `0..seeds`, the conforming certificate that
    /// [`certificates`]-like drawing gives for `kind`, its parts and the
    /// SubjectPublicKeyInfos the subject's key and the issuer's key have,
    /// checking that it is DER without labels and the same for the seed
    /// each time.
    #[cfg(any(feature = "ec", feature = "dsa"))]
    fn drawn_parts(pool: &KeyPool, kind: KeyKind, seeds: u64) -> Vec<(CertParts, Node, Node)> {
        let draw = |seed| {
            let mut tc = case(seed);
            let issuer_index = key_indices().draw(&mut tc).expect("draws");
            let parts = tbs_parts(pool, kind, (kind, issuer_index))
                .draw(&mut tc)
                .expect("draws");
            let (der, labels) = sign_parts(&mut tc, pool, kind, &parts).expect("signs");
            (parts, der, labels)
        };
        (0..seeds)
            .map(|seed| {
                let (parts, der, labels) = draw(seed);
                assert!(labels.is_empty(), "seed {seed}: {labels:?}");
                let parsed = parse(&der, Limits::default()).expect("parses");
                assert!(
                    parsed.nodes().iter().all(|n| n.facts.is_empty()),
                    "seed {seed}"
                );
                assert_eq!(draw(seed).1, der, "seed {seed}");
                let subject = pool.signer(kind, parts.subject_index).expect("a key");
                let issuer = pool.signer(kind, parts.issuer_index).expect("a key");
                let own = subject.subject_public_key_info();
                (parts, own, issuer.subject_public_key_info())
            })
            .collect()
    }

    #[cfg(feature = "ec")]
    #[test]
    fn ecdsa_subjects_signed_by_another_key_have_compressed_points_at_times() {
        let pool = KeyPool::new(1);
        for curve in [Curve::P256, Curve::P384, Curve::P521] {
            let kind = KeyKind::Ecdsa(curve);
            let mut compressed = 0;
            for (parts, own, issuer) in drawn_parts(&pool, kind, 40) {
                let subject = pool.signer(kind, parts.subject_index).expect("a key");
                let ecdsa = subject.ecdsa().expect("an ECDSA key");
                if parts.tbs.spki == ecdsa.compressed_public_key_info() {
                    compressed += 1;
                    assert_ne!(own, issuer, "a key signing itself keeps its form");
                } else {
                    assert_eq!(parts.tbs.spki, own);
                }
                // The issuer's form, which a verifier is given, is its own.
                assert_eq!(parts.issuer_spki, issuer);
            }
            assert!(compressed > 0, "{curve:?}");
        }
    }

    #[cfg(feature = "dsa")]
    #[test]
    fn dsa_subjects_signed_by_another_dsa_key_inherit_its_parameters_at_times() {
        //= https://www.rfc-editor.org/rfc/rfc3279#section-2.3.2
        //= type=test
        //# If the DSA
        //# algorithm parameters are omitted from the subjectPublicKeyInfo
        //# AlgorithmIdentifier and the CA signed the subject certificate using
        //# DSA, then the certificate issuer's DSA parameters apply to the
        //# subject's DSA key.
        let pool = KeyPool::new(1);
        let mut inherited = 0;
        for (parts, own, issuer) in drawn_parts(&pool, KeyKind::Dsa, 40) {
            let subject = pool
                .signer(KeyKind::Dsa, parts.subject_index)
                .expect("a key");
            let dsa = subject.dsa().expect("a DSA key");
            if parts.tbs.spki == dsa.inherited_public_key_info() {
                inherited += 1;
                assert_ne!(own, issuer, "a key signing itself keeps its parameters");
            } else {
                assert_eq!(parts.tbs.spki, own);
            }
            assert_eq!(parts.issuer_spki, issuer);
        }
        assert!(inherited > 0);
    }

    #[cfg(all(feature = "dsa", feature = "ed25519"))]
    #[test]
    fn a_dsa_subject_of_another_kind_of_issuer_keeps_its_parameters() {
        let pool = KeyPool::new(1);
        for seed in 0..40 {
            let mut tc = case(seed);
            let parts = tbs_parts(&pool, KeyKind::Dsa, (KeyKind::Ed25519, 0))
                .draw(&mut tc)
                .expect("draws");
            let subject = pool
                .signer(KeyKind::Dsa, parts.subject_index)
                .expect("a key");
            assert_eq!(
                parts.tbs.spki,
                subject.subject_public_key_info(),
                "seed {seed}"
            );
        }
    }

    #[cfg(feature = "ed25519")]
    #[test]
    fn subject_only_keys_are_end_entities_with_key_agreement_signed_by_another_kind() {
        //= https://www.rfc-editor.org/rfc/rfc8410#section-5
        //= type=test
        //# If the keyUsage extension is present in a certificate that indicates
        //# id-X25519 or id-X448 in SubjectPublicKeyInfo, then the following MUST
        //# be present:
        //#
        //#         keyAgreement;
        use crate::pki::tbs_view::{Decoded, ca_asserted, key_usage};
        let pool = KeyPool::new(1);
        let issuer = KeyKind::Ed25519;
        for &kind in KeyKind::SUBJECT_ONLY {
            let (mut usages, mut only) = (0, std::collections::BTreeSet::new());
            for seed in 0..60 {
                let draw = || {
                    let mut tc = case(seed);
                    let issuer_index = key_indices().draw(&mut tc).expect("draws");
                    let parts = tbs_parts(&pool, kind, (issuer, issuer_index))
                        .draw(&mut tc)
                        .expect("draws");
                    let signed = sign_parts(&mut tc, &pool, issuer, &parts).expect("signs");
                    (parts, signed)
                };
                let (parts, (der, labels)) = draw();
                assert!(labels.is_empty(), "{kind:?} seed {seed}: {labels:?}");
                let parsed = parse(&der, Limits::default()).expect("parses");
                assert!(parsed.nodes().iter().all(|n| n.facts.is_empty()));
                assert_eq!(draw().1.0, der, "{kind:?} seed {seed}");
                let spki = pool
                    .public_key_info(kind, parts.subject_index)
                    .expect("a key");
                assert_eq!(parts.tbs.spki, spki);
                assert_eq!(ca_asserted(&parts.tbs.extensions), Some(false));
                if let Decoded::Value(bits) = key_usage(&parts.tbs.extensions) {
                    usages += 1;
                    assert_ne!(bits & KeyUsage::KEY_AGREEMENT.bits(), 0, "seed {seed}");
                    let others = !(KeyUsage::KEY_AGREEMENT
                        | KeyUsage::ENCIPHER_ONLY
                        | KeyUsage::DECIPHER_ONLY)
                        .bits();
                    assert_eq!(bits & others, 0, "seed {seed}");
                    only.insert(bits);
                }
            }
            assert!(usages > 0, "{kind:?}");
            // keyAgreement alone, with encipherOnly, with decipherOnly.
            assert_eq!(only.len(), 3, "{kind:?}: {only:?}");
        }
    }

    #[test]
    fn generated_certificates_parse_back_with_no_facts_and_no_labels() {
        let pool = KeyPool::new(1);
        let mut extensions = [0, 0];
        for kind in kinds() {
            for seed in 0..12 {
                let (der, labels) = certificates(&pool, kind)
                    .draw(&mut case(seed))
                    .expect("draws");
                assert!(labels.is_empty(), "{kind:?} seed {seed}");
                let parsed = parse(&der, Limits::default()).expect("parses");
                assert!(parsed.nodes().iter().all(|n| n.facts.is_empty()));
                let again = parsed.to_node().expect("one root");
                assert_eq!(encode(&again, &EncodeLimits::default()).unwrap(), der);
                let root = parsed.node(parsed.roots()[0]).expect("a root");
                let tbs = parsed.node(parsed.children(root)[0]).expect("the TBS");
                let tbs_children = parsed.children(tbs).len();
                assert!([7, 8].contains(&tbs_children), "{tbs_children}");
                extensions[tbs_children - 7] += 1;
            }
        }
        // Every certificate that is not self-signed has an extension. With
        // no key family compiled in there is no certificate to count.
        if !kinds().is_empty() {
            assert!(extensions[1] > 0, "{extensions:?}");
        }
    }

    #[test]
    fn the_parts_and_their_signature_make_the_same_certificate_as_certificates() {
        let pool = KeyPool::new(1);
        for kind in kinds() {
            for seed in 0..8 {
                let whole = certificates(&pool, kind)
                    .draw(&mut case(seed))
                    .expect("draws");
                let mut tc = case(seed);
                let issuer_index = key_indices().draw(&mut tc).expect("draws");
                let parts = tbs_parts(&pool, kind, (kind, issuer_index))
                    .draw(&mut tc)
                    .expect("draws");
                assert_eq!(parts.issuer_index, issuer_index);
                let signer = parts.issuer_signer(&pool, kind).expect("a key");
                assert_eq!(parts.tbs.signature, signer.signature_algorithm());
                let subject = pool.signer(kind, parts.subject_index).expect("a key");
                assert!(
                    key_forms(subject).contains(&parts.tbs.spki),
                    "{kind:?} seed {seed}"
                );
                assert_eq!(sign_parts(&mut tc, &pool, kind, &parts), Ok(whole));
            }
        }
    }

    #[cfg(all(feature = "ed25519", feature = "ec"))]
    #[test]
    fn the_issuer_may_be_of_another_kind_than_the_subject() {
        use crate::pki::{Curve, SignatureAlgorithm, signature_algorithm};
        let pool = KeyPool::new(1);
        let subject_kind = KeyKind::Ed25519;
        let issuer_kind = KeyKind::Ecdsa(Curve::P256);
        let mut tc = case(3);
        let parts = tbs_parts(&pool, subject_kind, (issuer_kind, 2))
            .draw(&mut tc)
            .expect("draws");
        assert_eq!(parts.issuer_index, 2);
        assert_eq!(
            parts.tbs.signature,
            signature_algorithm(SignatureAlgorithm::Ecdsa(Curve::P256))
        );
        let subject = pool
            .signer(subject_kind, parts.subject_index)
            .expect("a key");
        assert_eq!(parts.tbs.spki, subject.subject_public_key_info());
        let (der, labels) = sign_parts(&mut tc, &pool, issuer_kind, &parts).expect("signs");
        assert!(labels.is_empty());
        let parsed = parse(&der, Limits::default()).expect("parses");
        assert!(parsed.nodes().iter().all(|n| n.facts.is_empty()));
    }

    #[test]
    fn a_missing_issuer_key_rejects_the_case() {
        let pool = KeyPool::new(1);
        let Some(&kind) = kinds().first() else {
            return;
        };
        let mut tc = case(1);
        let parts = tbs_parts(&pool, kind, (kind, crate::pki::KEY_SLOTS));
        assert_eq!(parts.draw(&mut tc).map(|_| ()), Err(Stop::Invalid));
        let mut tc = case(1);
        let good = tbs_parts(&pool, kind, (kind, 0))
            .draw(&mut tc)
            .expect("draws");
        let bad = CertParts {
            issuer_index: crate::pki::KEY_SLOTS,
            ..good
        };
        assert_eq!(sign_parts(&mut tc, &pool, kind, &bad), Err(Stop::Invalid));
    }

    #[test]
    fn certificates_shrink_to_the_simplest_serial_and_no_extension() {
        let pool = KeyPool::new(1);
        let Some(&kind) = kinds().first() else {
            return;
        };
        let (der, _) = certificates(&pool, kind)
            .draw(&mut simplest())
            .expect("draws");
        let parsed = parse(&der, Limits::default()).expect("parses");
        let root = parsed.node(parsed.roots()[0]).unwrap();
        let tbs = parsed.node(parsed.children(root)[0]).unwrap();
        assert_eq!(parsed.children(tbs).len(), 7);
        let serial = parsed.node(parsed.children(tbs)[1]).unwrap();
        assert_eq!(parsed.bytes(&serial.contents), [1, 0, 0, 0, 0, 0, 0, 0, 0]);
    }
}
