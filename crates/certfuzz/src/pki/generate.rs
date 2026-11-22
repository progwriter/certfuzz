// SPDX-License-Identifier: Apache-2.0
//! Engine generators for the certificate building blocks and for minimal
//! certificates: conforming values only; violations are applied to them
//! afterwards.

use super::certificate::{Extension, Tbs, assemble};
use super::extensions::{BasicConstraints, ExtKeyUsage, KeyUsage};
use super::keys::{KeyKind, KeyPool};
use super::name::{Attribute, Name, Rdn, StringType, preferred_string_type};
use super::oid::{self, Arcs};
use super::serial::Serial;
use super::signer::Signer;
use super::time::{Time, Validity};
use crate::asn1::{CivilTime, EncodeLimits, Label, collect_labels, encode, octet_string};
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
const CERTIFICATE: SpanLabel = SpanLabel::from_name("pki.certificate");

/// The OID of the extension that generated certificates may carry: under
/// an arbitrary private arc, so that no profile gives it a meaning.
const OPAQUE_EXTENSION: Arcs = &[1, 3, 6, 1, 4, 1, 99999, 1];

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
const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

fn text(len: std::ops::RangeInclusive<usize>, alphabet: &'static [u8]) -> impl Generator<String> {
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

/// keyUsage values with at least one bit set, shrinking to digitalSignature.
/// encipherOnly and decipherOnly come only with keyAgreement, whose absence
/// leaves their meaning undefined (RFC 5280 4.2.1.3) and which some readers
/// reject.
pub fn key_usages() -> impl Generator<KeyUsage> {
    labeled(KEY_USAGE, |tc: &mut TestCase| {
        let bits = u16::try_from(integers(1..=0x1ff).draw(tc)?).map_err(|_| Stop::Invalid)?;
        let usage = KeyUsage::from_bits(bits);
        if usage.contains(KeyUsage::KEY_AGREEMENT) {
            return Ok(usage);
        }
        let kept = bits & !(KeyUsage::ENCIPHER_ONLY | KeyUsage::DECIPHER_ONLY).bits();
        Ok(if kept == 0 {
            KeyUsage::DIGITAL_SIGNATURE
        } else {
            KeyUsage::from_bits(kept)
        })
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

fn optional<T>(tc: &mut TestCase, generator: impl Generator<T>) -> Result<Option<T>, Stop> {
    let present = booleans().draw(tc)?;
    let value = generator.draw(tc)?;
    Ok(present.then_some(value))
}

/// Minimal conforming v3 certificates, as DER and the labels of the tree
/// (none, while only conforming parts are generated): a random serial
/// number, issuer, validity and subject, the subject's key from the pool and
/// the signature of another key of the same kind, and a random set of
/// extensions, each at most once: basicConstraints ([`basic_constraints`]),
/// keyUsage ([`key_usages`]) and extKeyUsage ([`ext_key_usages`]), drawn so
/// that they fit together (keyCertSign comes with cA, a pathLenConstraint
/// with keyCertSign), and a non-critical extension under a private OID with
/// an OCTET STRING value. Which keys it uses is an index each, shrinking to
/// key 0.
pub fn certificates(pool: &KeyPool, kind: KeyKind) -> impl Generator<(Vec<u8>, Vec<Label>)> + '_ {
    labeled(CERTIFICATE, move |tc: &mut TestCase| {
        let (_, issuer_key) = pool.draw(tc, kind)?;
        let (_, subject_key) = pool.draw(tc, kind)?;
        let serial = serials().draw(tc)?;
        let issuer = names().draw(tc)?;
        let validity = validities().draw(tc)?;
        let subject = names().draw(tc)?;
        let mut tbs = Tbs::new(
            issuer_key.signature_algorithm(),
            serial.to_node(),
            issuer.to_node(),
            validity.to_node(),
            subject.to_node(),
            subject_key.subject_public_key_info(),
        );
        let mut basic = optional(tc, basic_constraints())?;
        let usage = optional(tc, key_usages())?;
        let purposes = optional(tc, ext_key_usages())?;
        let opaque = booleans().draw(tc)?;
        let opaque_value = octet_string(&bytes(0..=8).draw(tc)?);
        // keyCertSign needs cA, and a pathLenConstraint needs keyCertSign
        // when keyUsage is present (RFC 5280 4.2.1.3, 4.2.1.9).
        if let Some(usage) = usage {
            if usage.contains(KeyUsage::KEY_CERT_SIGN) {
                let path_len = basic.and_then(|b| b.path_len);
                basic = Some(BasicConstraints::ca(path_len));
            } else if let Some(b) = basic.as_mut() {
                b.path_len = None;
            }
        }
        let mut extensions = Vec::new();
        extensions.extend(basic.map(|v| v.to_extension()));
        extensions.extend(usage.map(KeyUsage::to_extension));
        extensions.extend(purposes.map(|v| v.to_extension()));
        if opaque {
            extensions.push(Extension::new(OPAQUE_EXTENSION, false, opaque_value));
        }
        for extension in extensions {
            tbs.extensions
                .push(extension.to_node().map_err(|_| Stop::Invalid)?);
        }
        let signature_index = tbs.signature_index();
        let certificate =
            assemble(tbs.to_node(), signature_index, issuer_key).map_err(|_| tc.reject())?;
        let der = encode(&certificate, &EncodeLimits::default()).map_err(|_| Stop::Invalid)?;
        let labels = collect_labels(&certificate)
            .into_iter()
            .map(|(_, label)| label)
            .collect();
        Ok((der, labels))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asn1::{
        Body, EncodeLimits, Limits, Node, TimeKind, collect_labels, decode_time, encode, parse,
    };
    use crate::engine::Budget;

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
    fn generated_key_usages_have_a_bit_and_round_trip() {
        let mut bits = 0;
        for seed in 0..SEEDS {
            let value = key_usages().draw(&mut case(seed)).expect("draws");
            assert_ne!(value, KeyUsage::NONE, "seed {seed}");
            let only = KeyUsage::ENCIPHER_ONLY.bits() | KeyUsage::DECIPHER_ONLY.bits();
            assert!(
                value.contains(KeyUsage::KEY_AGREEMENT) || value.bits() & only == 0,
                "seed {seed}"
            );
            bits |= value.bits();
            assert_round_trips_as_der(&value.value());
        }
        assert_eq!(bits, 0x1ff, "a bit was never set");
        assert_eq!(
            key_usages().draw(&mut simplest()).expect("draws"),
            KeyUsage::DIGITAL_SIGNATURE
        );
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

    /// The extnIDs of the extensions of a certificate, in order.
    fn extension_ids(der: &[u8]) -> Vec<Vec<u8>> {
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
                let id = parsed.node(parsed.children(extension)[0]).expect("extnID");
                parsed.bytes(&id.contents).to_vec()
            })
            .collect()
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
        assert!(extensions.iter().all(|&n| n > 0), "{extensions:?}");
    }

    #[test]
    fn certificates_draw_each_extension_at_most_once_and_they_fit_together() {
        let pool = KeyPool::new(1);
        let Some(&kind) = kinds().first() else {
            return;
        };
        let (mut seen, mut ca_with_usage) = (std::collections::BTreeSet::new(), false);
        for seed in 0..SEEDS {
            let (der, labels) = certificates(&pool, kind)
                .draw(&mut case(seed))
                .expect("draws");
            assert!(labels.is_empty(), "seed {seed}");
            let ids = extension_ids(&der);
            let unique: std::collections::BTreeSet<_> = ids.iter().collect();
            assert_eq!(unique.len(), ids.len(), "seed {seed}: {ids:x?}");
            seen.extend(ids.iter().cloned());
            let has = |arcs: &[u64]| {
                let node = crate::asn1::oid(arcs);
                let Body::Primitive(contents) = &node.body else {
                    panic!("an OID is primitive");
                };
                ids.contains(contents)
            };
            ca_with_usage |= has(oid::BASIC_CONSTRAINTS) && has(oid::KEY_USAGE);
        }
        // The three typed extensions and the opaque one.
        assert_eq!(seen.len(), 4, "{seen:x?}");
        assert!(ca_with_usage);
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
