// SPDX-License-Identifier: Apache-2.0
//! Engine generators for the certificate building blocks and for minimal
//! certificates: conforming values only; violations are applied to them
//! afterwards.

use super::aia::{AccessDescription, AuthorityInfoAccess};
use super::alt_name::{GeneralName, SubjectAltName};
use super::certificate::{Extension, Tbs, assemble};
use super::crl_dp::{CrlDistributionPoints, DistributionPoint};
use super::extensions::{BasicConstraints, ExtKeyUsage, KeyUsage};
use super::key_id::{
    AuthorityKeyIdentifier, SubjectKeyIdentifier, key_identifier, same_public_key,
};
use super::keys::{KeyKind, KeyPool, key_indices};
use super::name::{Attribute, Name, Rdn, StringType, preferred_string_type};
use super::name_constraints::{GeneralSubtree, NameConstraints, ip_range};
use super::oid::{self, Arcs};
use super::policies::{
    CertificatePolicies, DisplayText, PolicyInformation, PolicyQualifier, UserNotice,
};
use super::rules::label_certificate_rules_with_keys;
use super::serial::Serial;
use super::signer::Signer;
use super::time::{Time, Validity};
use crate::asn1::{CivilTime, EncodeLimits, Label, Node, collect_labels, encode, octet_string};
use crate::engine::{
    Generator, SpanLabel, Stop, TestCase, booleans, bytes, integers, labeled, vec,
};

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
const TBS: SpanLabel = SpanLabel::from_name("pki.tbs");
const CERTIFICATE: SpanLabel = SpanLabel::from_name("pki.certificate");

/// The OID of the extension that generated certificates may carry: under
/// the private enterprise number 32473, which RFC 5612 reserves for
/// documentation, so that no profile or vendor gives it a meaning.
pub(super) const OPAQUE_EXTENSION: Arcs = &[1, 3, 6, 1, 4, 1, 32473, 1];

/// The attribute types names are drawn from.
const ATTRIBUTES: &[Arcs] = &[
    oid::COMMON_NAME,
    oid::COUNTRY_NAME,
    oid::ORGANIZATION_NAME,
    oid::ORGANIZATIONAL_UNIT_NAME,
    oid::LOCALITY_NAME,
    oid::STATE_OR_PROVINCE_NAME,
    oid::SERIAL_NUMBER,
    oid::DOMAIN_COMPONENT,
    oid::EMAIL_ADDRESS,
    oid::JURISDICTION_COUNTRY,
];

/// Characters that every string type of an attribute can hold.
pub(super) const ALPHABET: &[u8] =
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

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

fn attribute() -> impl Generator<Attribute> {
    labeled(ATTRIBUTE, |tc: &mut TestCase| {
        let last = u64::try_from(ATTRIBUTES.len() - 1).expect("a short list");
        let index = integers(0..=last).draw(tc)?;
        let oid = usize::try_from(index)
            .ok()
            .and_then(|i| ATTRIBUTES.get(i))
            .copied()
            .ok_or_else(|| tc.reject())?;
        let country = oid == self::oid::COUNTRY_NAME || oid == self::oid::JURISDICTION_COUNTRY;
        let value = if country {
            text(2..=2, b"ABCDEFGHIJKLMNOPQRSTUVWXYZ").draw(tc)?
        } else {
            text(1..=12, ALPHABET).draw(tc)?
        };
        let preferred = preferred_string_type(oid);
        // Only DirectoryString attributes may be either type; the others
        // (X520countryName, X520SerialNumber, jurisdictionCountry, the
        // IA5String ones) have just one, and a different type would break
        // the schema without a label.
        let string_type = if preferred == StringType::Utf8 && booleans().draw(tc)? {
            StringType::Printable
        } else {
            preferred
        };
        Ok(Attribute::with_type(oid, string_type, &value))
    })
}

/// Names of one to four RDNs of one or two attributes each, so that the
/// simplest name is `CN=a`.
pub fn names() -> impl Generator<Name> {
    labeled(NAME, |tc: &mut TestCase| {
        let rdn = labeled(RDN, vec(1..=2, attribute()));
        let rdns = vec(1..=4, rdn).draw(tc)?;
        let rdns = rdns
            .into_iter()
            .map(|attributes| Rdn::new(attributes).map_err(|_| Stop::Invalid))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Name(rdns))
    })
}

/// Times from 1990 to 2100, which cover the change from UTCTime to
/// GeneralizedTime in 2050, without fractional seconds.
pub fn times() -> impl Generator<Time> {
    labeled(TIME, |tc: &mut TestCase| {
        let mut field = |lo: u64, hi: u64| integers(lo..=hi).draw(tc);
        let civil = CivilTime {
            year: u16::try_from(field(1990, 2100)?).map_err(|_| Stop::Invalid)?,
            month: u8::try_from(field(1, 12)?).map_err(|_| Stop::Invalid)?,
            day: u8::try_from(field(1, 28)?).map_err(|_| Stop::Invalid)?,
            hour: u8::try_from(field(0, 23)?).map_err(|_| Stop::Invalid)?,
            minute: u8::try_from(field(0, 59)?).map_err(|_| Stop::Invalid)?,
            second: u8::try_from(field(0, 59)?).map_err(|_| Stop::Invalid)?,
            nanos: 0,
        };
        Time::new(civil).map_err(|_| tc.reject())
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

/// The type of an `otherName`, under the documentation arc of RFC 5612.
const OTHER_NAME_TYPE: Arcs = &[1, 3, 6, 1, 4, 1, 32473, 2];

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
/// 8410 5, RFC 9881 5), and keyAgreement, encipherOnly and decipherOnly
/// only for EC keys.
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
    } else {
        signing
    }
}

/// keyUsage values for a certificate of a key of `kind`, with at least one
/// bit set, shrinking to digitalSignature. Only bits the algorithm allows
/// are drawn, encipherOnly and decipherOnly come only with keyAgreement
/// (their meaning is undefined without it, RFC 5280 4.2.1.3, and some
/// readers reject it) and never both (RFC 5480 3), and an Ed25519 value
/// has digitalSignature or nonRepudiation unless it has keyCertSign (RFC
/// 8410 5, which asks it of end-entity certificates).
///
/// An EC value follows RFC 5480 3: keyCertSign is what makes a certificate
/// a CA here (`tbs_parts` gives it cA), a CA has no keyAgreement,
/// encipherOnly or decipherOnly (a SHOULD NOT), and an end-entity
/// certificate has none of keyCertSign and cRLSign.
pub fn key_usages(kind: KeyKind) -> impl Generator<KeyUsage> {
    labeled(KEY_USAGE, move |tc: &mut TestCase| {
        let drawn = u16::try_from(integers(1..=0x1ff).draw(tc)?).map_err(|_| Stop::Invalid)?;
        let mut bits = drawn & allowed_usage(kind);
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

/// GeneralNames of the six kinds the profile uses: dNSName, rfc822Name,
/// uniformResourceIdentifier, iPAddress of four or sixteen octets,
/// directoryName and an otherName with a UTF8String value; shrinks to the
/// dNSName `a`.
pub fn general_names() -> impl Generator<GeneralName> {
    labeled(GENERAL_NAME, |tc: &mut TestCase| {
        let kind = integers(0..=5).draw(tc)?;
        let host = host_name().draw(tc)?;
        let local = text(1..=8, ALPHABET).draw(tc)?;
        let octets = bytes(16..=16).draw(tc)?;
        let name = names().draw(tc)?;
        let ipv6 = booleans().draw(tc)?;
        Ok(match kind {
            0 => GeneralName::dns(&host),
            1 => GeneralName::rfc822(&format!("{local}@{host}")),
            2 => GeneralName::uri(&format!("https://{host}/{local}")),
            3 => GeneralName::Ip(
                octets
                    .get(..if ipv6 { 16 } else { 4 })
                    .unwrap_or_default()
                    .to_vec(),
            ),
            4 => GeneralName::Directory(name),
            _ => GeneralName::Other {
                type_id: OTHER_NAME_TYPE.to_vec(),
                value: crate::asn1::utf8(&local),
            },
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
        let issuer = names().draw(tc)?;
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
        let name = names().draw(tc)?;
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

/// cRLDistributionPoints values of one or two points, each with a
/// `fullName` of one or two HTTP URIs and neither `reasons` nor
/// `cRLIssuer`.
pub fn crl_distribution_points() -> impl Generator<CrlDistributionPoints> {
    labeled(CRL_DISTRIBUTION_POINTS, |tc: &mut TestCase| {
        let mut points = Vec::new();
        for names in vec(1..=2, vec(1..=2, http_uri())).draw(tc)? {
            points.push(DistributionPoint::full_name(names));
        }
        Ok(CrlDistributionPoints { points })
    })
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

fn optional<T>(tc: &mut TestCase, generator: impl Generator<T>) -> Result<Option<T>, Stop> {
    let present = booleans().draw(tc)?;
    let value = generator.draw(tc)?;
    Ok(present.then_some(value))
}

/// A certificate before it is signed: the TBSCertificate and which keys of
/// the pool it was made for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertParts {
    /// The TBSCertificate, whose `signature` field is the algorithm of the
    /// issuer's key.
    pub tbs: Tbs,
    /// The pool index of the subject's key, whose public key is in the TBS.
    pub subject_index: u8,
    /// The pool index of the issuer's key, which [`sign_parts`] signs with.
    pub issuer_index: u8,
    /// The issuer's SubjectPublicKeyInfo, for what depends on the issuer's
    /// key: the authority key identifier a caller adds when it changes the
    /// names.
    pub issuer_spki: Node,
}

impl CertParts {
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

/// The parts of a conforming v3 certificate: a random serial number,
/// issuer, validity and subject, the subject's key of `subject_kind` from
/// the pool, the signature algorithm of the `issuer` key, whose kind may
/// differ from the subject's, and a random set of extensions, each at most
/// once: basicConstraints ([`basic_constraints`]), keyUsage
/// ([`key_usages`]), extKeyUsage ([`ext_key_usages`]), subjectAltName
/// ([`subject_alt_names`]), subjectKeyIdentifier and
/// authorityKeyIdentifier, certificatePolicies ([`certificate_policies`])
/// nameConstraints ([`name_constraints`], for a CA only),
/// cRLDistributionPoints ([`crl_distribution_points`]) and
/// authorityInfoAccess ([`authority_info_access`]), drawn so that they fit
/// together (keyCertSign comes with cA, a pathLenConstraint with cA and
/// keyCertSign, so never without a keyUsage extension, a CA has a subject
/// key identifier, a certificate that is not self-signed has an authority
/// key identifier of its issuer's key), and a non-critical extension under
/// a private OID with an OCTET STRING value. The subject's key is an index
/// shrinking to key 0. The issuer's key is given, not drawn, and the
/// issuer name is drawn but may be replaced by the caller, for example with
/// the subject of a parent.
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
    tbs_parts_with(pool, subject_kind, None, issuer)
}

/// [`tbs_parts`] with the subject's key fixed to `subject_index` when it is
/// given, so that nothing is drawn for it.
pub fn tbs_parts_with(
    pool: &KeyPool,
    subject_kind: KeyKind,
    subject_index: Option<u8>,
    issuer: (KeyKind, u8),
) -> impl Generator<CertParts> + '_ {
    labeled(TBS, move |tc: &mut TestCase| {
        let (subject_index, subject_key) = match subject_index {
            Some(index) => (
                index,
                pool.signer(subject_kind, index).map_err(|_| tc.reject())?,
            ),
            None => pool.draw(tc, subject_kind)?,
        };
        let issuer_key = pool.signer(issuer.0, issuer.1).map_err(|_| tc.reject())?;
        let serial = serials().draw(tc)?;
        let mut issuer_name = names().draw(tc)?;
        let validity = validities().draw(tc)?;
        let subject = names().draw(tc)?;
        let same_name = booleans().draw(tc)?;
        let subject_spki = subject_key.subject_public_key_info();
        let issuer_spki = issuer_key.subject_public_key_info();
        // A key that signs itself usually names itself too, which makes the
        // certificate self-signed (RFC 5280 6.1).
        if same_name && same_public_key(&issuer_spki, &subject_spki) {
            issuer_name = subject.clone();
        }
        let mut tbs = Tbs::new(
            issuer_key.signature_algorithm(),
            serial.to_node(),
            issuer_name.to_node(),
            validity.to_node(),
            subject.to_node(),
            subject_key.subject_public_key_info(),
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
        // A CA certificate has a subjectKeyIdentifier, and every certificate
        // that is not self-signed has an authorityKeyIdentifier with the
        // key identifier of its issuer's key (4.2.1.1, 4.2.1.2); self-signed
        // means the same key and the same name (6.1).
        let ski = (with_ski || basic.is_some_and(|b| b.ca))
            .then(|| SubjectKeyIdentifier::from_spki(&subject_spki))
            .flatten();
        let self_signed = same_public_key(&issuer_spki, &subject_spki) && issuer_name == subject;
        let aki = (with_aki || !self_signed)
            .then(|| key_identifier(&issuer_spki).map(AuthorityKeyIdentifier::from_key_id))
            .flatten();
        let mut extensions = Vec::new();
        extensions.extend(basic.map(|v| v.to_extension()));
        extensions.extend(usage.map(KeyUsage::to_extension));
        extensions.extend(purposes.map(|v| v.to_extension()));
        extensions.extend(san.map(|v| v.to_extension(subject.0.is_empty())));
        extensions.extend(ski.map(|v| v.to_extension()));
        extensions.extend(aki.map(|v| v.to_extension()));
        extensions.extend(policies.map(|v| v.to_extension()));
        // nameConstraints is for CA certificates only (4.2.1.10).
        extensions.extend(
            constraints
                .filter(|_| basic.is_some_and(|b| b.ca))
                .map(|v| v.to_extension()),
        );
        extensions.extend(crl_points.map(|v| v.to_extension()));
        extensions.extend(access.map(|v| v.to_extension()));
        if opaque {
            extensions.push(Extension::new(OPAQUE_EXTENSION, false, opaque_value));
        }
        for extension in extensions {
            tbs.extensions
                .push(extension.to_node().map_err(|_| tc.reject())?);
        }
        Ok(CertParts {
            tbs,
            subject_index,
            issuer_index: issuer.1,
            issuer_spki,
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
    let issuer_key = pool
        .signer(issuer_kind, parts.issuer_index)
        .map_err(|_| tc.reject())?;
    let tbs = parts.tbs_node();
    let index = parts.tbs.signature_index();
    let certificate = assemble(tbs, index, issuer_key).map_err(|_| tc.reject())?;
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

    #[test]
    fn attributes_use_the_string_type_their_schema_allows() {
        let (mut utf8, mut printable_cn) = (false, false);
        for seed in 0..SEEDS {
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
                    assert!([12, 19].contains(&tag), "seed {seed}: {oid:?}");
                    utf8 |= tag == 12;
                    printable_cn |= tag == 19;
                }
            }
        }
        assert!(utf8 && printable_cn, "a DirectoryString type never came up");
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
        let mut tags = std::collections::BTreeSet::new();
        let mut lengths = std::collections::BTreeSet::new();
        for seed in 0..SEEDS {
            let name = general_names().draw(&mut case(seed)).expect("draws");
            let node = name.to_node();
            tags.insert(node.tag.number);
            if let GeneralName::Ip(octets) = &name {
                lengths.insert(octets.len());
            }
            assert_round_trips_as_der(&node);
        }
        assert_eq!(
            tags,
            [0, 1, 2, 4, 6, 7].into(),
            "a GeneralName kind never came up"
        );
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
    fn generated_crl_distribution_points_are_http_names_and_round_trip() {
        for seed in 0..SEEDS {
            let value = crl_distribution_points()
                .draw(&mut case(seed))
                .expect("draws");
            assert!((1..=2).contains(&value.points.len()), "seed {seed}");
            for point in &value.points {
                let Some(DistributionPointName::Full(names)) = &point.name else {
                    panic!("seed {seed}: no full name");
                };
                assert!((1..=2).contains(&names.len()));
                assert!(
                    names
                        .iter()
                        .all(|n| matches!(n, GeneralName::Uri(u) if u.starts_with(b"http://")))
                );
                assert!(point.reasons.is_none() && point.crl_issuer.is_none());
            }
            assert_round_trips_as_der(&value.value());
            assert_round_trips_as_der(&value.to_extension().to_node().expect("encodes"));
        }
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
                assert_eq!(value.len(), 24, "seed {seed}: {value:x?}");
                let want = key_identifier(&issuer_spki).expect("an identifier");
                assert_eq!(&value[4..], want, "seed {seed}");
            }
        }
        // The ten typed extensions and the opaque one.
        assert_eq!(seen.len(), 11, "{seen:x?}");
        assert!(ca_with_usage, "no CA with a key usage");
        assert!(ca, "no CA");
        assert!(without_aki, "every certificate had an AKI");
        assert!(
            self_signed_without_aki,
            "no self-signed certificate lacked an AKI"
        );
        assert!(with_constraints, "no CA had name constraints");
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
        // Every certificate that is not self-signed has an extension.
        assert!(extensions[1] > 0, "{extensions:?}");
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
                let signer = pool.signer(kind, issuer_index).expect("a key");
                assert_eq!(parts.tbs.signature, signer.signature_algorithm());
                let subject = pool.signer(kind, parts.subject_index).expect("a key");
                assert_eq!(parts.tbs.spki, subject.subject_public_key_info());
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
