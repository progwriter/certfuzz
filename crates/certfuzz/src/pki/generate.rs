// SPDX-License-Identifier: Apache-2.0
//! Engine generators for the certificate building blocks and for minimal
//! certificates: conforming values only; violations are applied to them
//! afterwards.

use super::certificate::{Extension, Tbs, assemble};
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

/// Minimal conforming v3 certificates, as DER and the labels of the tree
/// (none, while only conforming parts are generated): a random serial
/// number, issuer, validity and subject, the subject's key from the pool and
/// the signature of another key of the same kind, and either no extension
/// or one non-critical extension under a private OID with an OCTET STRING
/// value. Which keys it uses is an index each, shrinking to key 0.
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
        if booleans().draw(tc)? {
            let value = octet_string(&bytes(0..=8).draw(tc)?);
            let extension = Extension::new(OPAQUE_EXTENSION, false, value);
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
