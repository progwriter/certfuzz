// SPDX-License-Identifier: Apache-2.0
//! Violations in the value of a certificate's signature: the encoding of
//! the `ECDSA-Sig-Value` inside the BIT STRING (RFC 3279 2.2.3) and the
//! length of an RSA signature (RFC 8017 8.2.2).
//!
//! Each is an edit of the signature value after the certificate was signed
//! over its TBSCertificate, so the TBS and the signature algorithm are
//! untouched and the label sits on the BIT STRING. Whether the edited value
//! still verifies is a property of the form, not of a label (it says so in
//! the documentation of each label and of the draws of its form): a
//! verifier that reads the integers as an unsigned number and ignores
//! what follows the SEQUENCE accepts some of them, a strict one none.
//! Unlike `pki.signature.stale` no label says the signature does not verify,
//! because several of these still do.
//!
//! The reader does not look inside a BIT STRING, so the labels are
//! [`Visibility::Schema`]; the certificate itself is valid DER, so their kind
//! is [`LabelKind::ValidDer`] even where the signature is BER or not even
//! that.
//!
//! Owns the labels, their draws and how each edits the value. Must not
//! contain the catalog entries (they are in `catalog`) or signing.

use super::ViolationError;
use super::catalog::Signing;
use super::certificate::signature_octets;
use crate::asn1::{
    Body, EncodeLimits, Label, LabelKind, LengthForm, Limits, Node, Visibility, bit_string, encode,
    integer_bytes, parse, sequence,
};
use crate::engine::{Generator, TestCase, booleans, bytes, integers};

/// An r or s of the ECDSA-Sig-Value with a redundant leading octet, which is
/// not BER either (X.690 8.3.2): a MUST of the encoding, and no encoding of
/// the structure RFC 3279 2.2.3 requires. The integers keep the values of
/// the signature, so a decoder that accepts the INTEGER verifies it.
pub(super) const ECDSA_NON_MINIMAL: Label = Label {
    id: "pki.signature.ecdsa-non-minimal",
    clause: &[
        "https://www.rfc-editor.org/rfc/rfc3279#section-2.2.3",
        ".duvet/specifications/itu/x690.md#8-3-2",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// An r or s that is a negative INTEGER. That r and s are positive is a rule
/// of ECDSA (X9.62, FIPS 186), which no pinned text states: RFC 3279 2.2.3 is
/// the nearest, which makes the integers the values ECDSA generates. A value
/// is the negation of the signature's, which never verifies, or the
/// signature's own contents without the zero octet that makes the INTEGER
/// positive, which verifies where the contents are read as unsigned.
pub(super) const ECDSA_NEGATIVE: Label = Label {
    id: "pki.signature.ecdsa-negative",
    clause: &["https://www.rfc-editor.org/rfc/rfc3279#section-2.2.3"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// An r or s that is 0, which ECDSA never generates (X9.62, FIPS 186: the
/// values are in 1 to n - 1, not pinned; RFC 3279 2.2.3 is the nearest
/// clause). It does not verify.
pub(super) const ECDSA_ZERO: Label = Label {
    id: "pki.signature.ecdsa-zero",
    clause: &["https://www.rfc-editor.org/rfc/rfc3279#section-2.2.3"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// An r or s that is not below the order n of the group, which ECDSA never
/// generates (X9.62, FIPS 186, not pinned; RFC 3279 2.2.3 is the nearest
/// clause): n itself, or the signature's value plus n, which verifies where
/// the integers are reduced modulo n before use and nowhere else.
pub(super) const ECDSA_OUT_OF_RANGE: Label = Label {
    id: "pki.signature.ecdsa-out-of-range",
    clause: &["https://www.rfc-editor.org/rfc/rfc3279#section-2.2.3"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// An ECDSA-Sig-Value in BER that is not DER (a long or an indefinite
/// length), with the values of the signature. RFC 3279 2.2.3 says the values
/// MUST be "ASN.1 encoded", which BER is: that the encoding is DER is X9.62's
/// rule, not pinned, so a decoder that accepts BER does not break the text
/// above and one that insists on DER is stricter than it.
pub(super) const ECDSA_BER: Label = Label {
    id: "pki.signature.ecdsa-ber",
    clause: &[
        "https://www.rfc-editor.org/rfc/rfc3279#section-2.2.3",
        ".duvet/specifications/itu/x690.md#10-1",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// Octets after the ECDSA-Sig-Value in the BIT STRING: the structure RFC
/// 3279 2.2.3 requires is not all of the value. The signature verifies where
/// a decoder stops after the SEQUENCE.
pub(super) const ECDSA_TRAILING: Label = Label {
    id: "pki.signature.ecdsa-trailing",
    clause: &["https://www.rfc-editor.org/rfc/rfc3279#section-2.2.3"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// An RSA signature of another length than the modulus' k octets, which RFC
/// 8017 8.2.2 (and 8.1.2 for PSS) step 1 rejects before anything else. Forms
/// that keep the integer (a zero octet in front, or a first octet that was
/// zero dropped) verify where the length is not checked; the others do not.
pub(super) const RSA_LENGTH: Label = Label {
    id: "pki.signature.rsa-length",
    clause: &[
        "https://www.rfc-editor.org/rfc/rfc8017#section-8.2.2",
        "https://www.rfc-editor.org/rfc/rfc8017#section-8.1.2",
    ],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

/// Whether `signing.signer` is an ECDSA key, whose signature value an
/// ECDSA form edits: any other signature is not an ECDSA-Sig-Value.
fn require_ecdsa(signing: &Signing<'_>) -> Result<(), ViolationError> {
    #[cfg(feature = "ec")]
    if signing.signer.ecdsa().is_some() {
        return Ok(());
    }
    let _ = signing;
    Err(ViolationError::NotApplicable)
}

/// Replaces the signature value of the signed `certificate` with the BIT
/// STRING of what `edit` makes of its octets, which carries `label`. The
/// signature is not made again, so it covers the TBS but not these octets.
fn edit_signature(
    certificate: &mut Node,
    label: Label,
    edit: impl FnOnce(&[u8]) -> Result<Vec<u8>, ViolationError>,
) -> Result<(), ViolationError> {
    let Body::Constructed(children) = &mut certificate.body else {
        return Err(ViolationError::NotApplicable);
    };
    let value = children.get_mut(2).ok_or(ViolationError::NotApplicable)?;
    let octets = signature_octets(value).ok_or(ViolationError::NotApplicable)?;
    let mut edited = bit_string(&edit(&octets)?, 0);
    edited.content_labels.push(label);
    *value = edited;
    Ok(())
}

/// `magnitude` of a primitive INTEGER's octets, without leading zeros.
fn magnitude_of(integer: &Node) -> Result<Vec<u8>, ViolationError> {
    let Body::Primitive(contents) = &integer.body else {
        return Err(ViolationError::NotApplicable);
    };
    let zeros = contents.iter().take_while(|&&b| b == 0).count();
    Ok(contents.get(zeros..).unwrap_or_default().to_vec())
}

/// The magnitudes of r and s of the DER `ECDSA-Sig-Value` `octets`.
fn components(octets: &[u8]) -> Result<[Vec<u8>; 2], ViolationError> {
    let root = parse(octets, Limits::default())
        .ok()
        .and_then(|parsed| parsed.to_node())
        .ok_or(ViolationError::NotApplicable)?;
    let Body::Constructed(children) = &root.body else {
        return Err(ViolationError::NotApplicable);
    };
    let [r, s] = children.as_slice() else {
        return Err(ViolationError::NotApplicable);
    };
    Ok([magnitude_of(r)?, magnitude_of(s)?])
}

/// A positive INTEGER of `magnitude` in minimal DER.
fn positive(magnitude: &[u8]) -> Node {
    let mut twos_complement = vec![0];
    twos_complement.extend_from_slice(magnitude);
    integer_bytes(&twos_complement)
}

/// An INTEGER whose contents are exactly `contents`, whatever they say.
fn integer_with(contents: Vec<u8>) -> Node {
    let mut node = integer_bytes(&[0]);
    node.body = Body::Primitive(contents);
    node
}

/// The INTEGER of the value `-magnitude`, in minimal DER.
fn negated(magnitude: &[u8]) -> Node {
    let mut twos_complement = vec![0];
    twos_complement.extend_from_slice(magnitude);
    for octet in &mut twos_complement {
        *octet = !*octet;
    }
    for octet in twos_complement.iter_mut().rev() {
        let (sum, carry) = octet.overflowing_add(1);
        *octet = sum;
        if !carry {
            break;
        }
    }
    integer_bytes(&twos_complement)
}

/// `a + b` as big-endian octets, without leading zeros if neither has any.
#[cfg(feature = "ec")]
fn sum(a: &[u8], b: &[u8]) -> Vec<u8> {
    let (mut a, mut b) = (a.iter().rev().copied(), b.iter().rev().copied());
    let mut out = Vec::new();
    let mut carry = 0u16;
    loop {
        let (x, y) = (a.next(), b.next());
        if x.is_none() && y.is_none() && carry == 0 {
            break;
        }
        let total = u16::from(x.unwrap_or(0)) + u16::from(y.unwrap_or(0)) + carry;
        out.push(u8::try_from(total & 0xff).unwrap_or(0));
        carry = total >> 8;
    }
    out.reverse();
    out
}

/// Which of the two integers of the signature an edit changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Which {
    R,
    S,
    Both,
}

impl Which {
    fn draw(tc: &mut TestCase) -> Result<Self, ViolationError> {
        Ok(match integers(0..=2).draw(tc)? {
            0 => Self::R,
            1 => Self::S,
            _ => Self::Both,
        })
    }

    /// The DER of the SEQUENCE of r and s, each of the selected ones as
    /// `change` makes it.
    fn encode(
        self,
        [r, s]: [Vec<u8>; 2],
        change: impl Fn(&[u8]) -> Node,
    ) -> Result<Vec<u8>, ViolationError> {
        let pick = |selected: bool, magnitude: &[u8]| {
            if selected {
                change(magnitude)
            } else {
                positive(magnitude)
            }
        };
        let node = sequence(vec![pick(self != Self::S, &r), pick(self != Self::R, &s)]);
        Ok(encode(&node, &EncodeLimits::default())?)
    }
}

/// An r, s or both with one or two redundant leading zero octets, which
/// X.690 8.3.2 forbids in BER as well. The integers have the values of the
/// signature, so a verifier that reads them leniently still verifies it.
pub(super) fn ecdsa_non_minimal(
    certificate: &mut Node,
    signing: &mut Signing<'_>,
    tc: &mut TestCase,
) -> Result<(), ViolationError> {
    require_ecdsa(signing)?;
    let which = Which::draw(tc)?;
    let extra = usize::try_from(integers(1..=2).draw(tc)?).unwrap_or(1);
    edit_signature(certificate, ECDSA_NON_MINIMAL, |octets| {
        which.encode(components(octets)?, |m| {
            let mut contents = vec![0; extra];
            if let Body::Primitive(minimal) = &positive(m).body {
                contents.extend_from_slice(minimal);
            }
            integer_with(contents)
        })
    })
}

/// An r, s or both that is negative. Either the value `-m` (it does not
/// verify), or, when the top bit of m is set, the contents of m without the
/// zero octet that makes the INTEGER positive: a verifier that reads the
/// contents as an unsigned number verifies the signature.
pub(super) fn ecdsa_negative(
    certificate: &mut Node,
    signing: &mut Signing<'_>,
    tc: &mut TestCase,
) -> Result<(), ViolationError> {
    require_ecdsa(signing)?;
    let which = Which::draw(tc)?;
    let drop_pad = booleans().draw(tc)?;
    edit_signature(certificate, ECDSA_NEGATIVE, |octets| {
        which.encode(components(octets)?, |m| match m {
            // [0xff, 0x8x..] would be a redundant leading octet of a
            // negative INTEGER, which is another label.
            [first, rest @ ..]
                if drop_pad
                    && first & 0x80 != 0
                    && !(*first == 0xff && rest.first().is_some_and(|b| b & 0x80 != 0)) =>
            {
                integer_with(m.to_vec())
            }
            _ => negated(m),
        })
    })
}

/// An r, s or both that is 0, which no signature has (the value is in 1 to
/// n - 1) and which does not verify.
pub(super) fn ecdsa_zero(
    certificate: &mut Node,
    signing: &mut Signing<'_>,
    tc: &mut TestCase,
) -> Result<(), ViolationError> {
    require_ecdsa(signing)?;
    let which = Which::draw(tc)?;
    edit_signature(certificate, ECDSA_ZERO, |octets| {
        which.encode(components(octets)?, |_| integer_with(vec![0]))
    })
}

/// An r, s or both that is the order n of the group, or the signature's own
/// value plus n, which a verifier that reduces the integers modulo n takes
/// for the original (and verifies). Minimal DER, positive.
pub(super) fn ecdsa_out_of_range(
    certificate: &mut Node,
    signing: &mut Signing<'_>,
    tc: &mut TestCase,
) -> Result<(), ViolationError> {
    require_ecdsa(signing)?;
    #[cfg(feature = "ec")]
    {
        let curve = signing
            .signer
            .ecdsa()
            .ok_or(ViolationError::NotApplicable)?
            .curve();
        let order = super::ecdsa::group_order(curve);
        let which = Which::draw(tc)?;
        let plus_signature = booleans().draw(tc)?;
        edit_signature(certificate, ECDSA_OUT_OF_RANGE, |octets| {
            which.encode(components(octets)?, |m| {
                if plus_signature {
                    positive(&sum(m, &order))
                } else {
                    positive(&order)
                }
            })
        })
    }
    #[cfg(not(feature = "ec"))]
    {
        let _ = (certificate, signing, tc);
        Err(ViolationError::NotApplicable)
    }
}

/// The ECDSA-Sig-Value of the signature with the SEQUENCE in BER: a long
/// length of two octets, an indefinite length, or the INTEGER r with a long
/// length. The integers have the values of the signature, so a verifier that
/// reads BER verifies it.
pub(super) fn ecdsa_ber(
    certificate: &mut Node,
    signing: &mut Signing<'_>,
    tc: &mut TestCase,
) -> Result<(), ViolationError> {
    require_ecdsa(signing)?;
    let form = integers(0..=2).draw(tc)?;
    edit_signature(certificate, ECDSA_BER, |octets| {
        let [r, s] = components(octets)?;
        let (mut r, s) = (positive(&r), positive(&s));
        let length = match form {
            0 => LengthForm::Long { octets: 2 },
            1 => LengthForm::Indefinite { eoc: true },
            _ => LengthForm::Minimal,
        };
        if form == 2 {
            r.encoding.length = LengthForm::Long { octets: 2 };
        }
        let mut node = sequence(vec![r, s]);
        node.encoding.length = length;
        Ok(encode(&node, &EncodeLimits::default())?)
    })
}

/// One to four octets after the ECDSA-Sig-Value, the first of which is zero
/// or not, so that the BIT STRING is longer than the structure it holds. A
/// verifier that stops after the SEQUENCE verifies the signature.
pub(super) fn ecdsa_trailing(
    certificate: &mut Node,
    signing: &mut Signing<'_>,
    tc: &mut TestCase,
) -> Result<(), ViolationError> {
    require_ecdsa(signing)?;
    let extra = bytes(1..=4).draw(tc)?;
    edit_signature(certificate, ECDSA_TRAILING, |octets| {
        let mut out = octets.to_vec();
        out.extend_from_slice(&extra);
        Ok(out)
    })
}

/// An RSA signature S of another length than the modulus' k octets, which
/// RFC 8017 8.2.2 step 1 and 8.1.2 step 1 reject before anything else: S
/// with a zero octet in front (k + 1 octets, the same integer), without its
/// first octet (k - 1; the same integer only if that octet was zero), without
/// its last, or with a zero octet after it (neither is the same integer).
pub(super) fn rsa_length(
    certificate: &mut Node,
    signing: &mut Signing<'_>,
    tc: &mut TestCase,
) -> Result<(), ViolationError> {
    #[cfg(feature = "rsa")]
    {
        if signing.signer.rsa().is_none() {
            return Err(ViolationError::NotApplicable);
        }
        let form = integers(0..=3).draw(tc)?;
        edit_signature(certificate, RSA_LENGTH, |octets| {
            let mut out = octets.to_vec();
            match form {
                0 => out.insert(0, 0),
                1 => {
                    if out.is_empty() {
                        return Err(ViolationError::NotApplicable);
                    }
                    out.remove(0);
                }
                2 => {
                    out.pop();
                }
                _ => out.push(0),
            }
            Ok(out)
        })
    }
    #[cfg(not(feature = "rsa"))]
    {
        let _ = (certificate, signing, tc);
        Err(ViolationError::NotApplicable)
    }
}

#[cfg(all(test, feature = "ec"))]
mod tests {
    use std::collections::BTreeSet;

    use p256::ecdsa::signature::Verifier as _;

    use super::*;
    use crate::asn1::{DerVerdict, collect_labels};
    use crate::engine::Budget;
    use crate::pki::keys::{KeyKind, KeyPool};
    use crate::pki::profile::{Case, Profile, Rfc5280, Violations};
    use crate::pki::{Curve, catalog};

    const P256: KeyKind = KeyKind::Ecdsa(Curve::P256);

    fn index_of(label: Label) -> usize {
        catalog()
            .iter()
            .position(|e| e.label == label)
            .expect("in the catalog")
    }

    fn forced(kind: KeyKind, label: Label, seed: u64) -> Case {
        let pool = KeyPool::new(1);
        Rfc5280::new(kind)
            .with_violations(Violations::Entry(index_of(label)))
            .generate(&mut TestCase::random(seed, Budget::default()), &pool)
            .expect("generates")
    }

    /// The octets of the TBSCertificate's TLV and of the signature BIT
    /// STRING of `der`, which is a certificate.
    fn tbs_and_signature(der: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let parsed = parse(der, Limits::default()).expect("parses");
        let root = parsed.node(parsed.roots()[0]).expect("a root");
        let children = parsed.children(root);
        let tbs = parsed.node(children[0]).expect("the TBS");
        let value = parsed.node(children[2]).expect("the signature");
        (
            parsed.tlv_bytes(tbs).to_vec(),
            parsed.bytes(&value.contents)[1..].to_vec(),
        )
    }

    /// What the reader finds in the signature value read as an
    /// ECDSA-Sig-Value: the verdict on its encoding, the labels of its
    /// facts, and whether a SEQUENCE of two INTEGERs fills it.
    fn inner(octets: &[u8]) -> (DerVerdict, BTreeSet<&'static str>, bool) {
        let parsed = parse(octets, Limits::default()).expect("parses");
        let facts = parsed
            .nodes()
            .iter()
            .flat_map(|n| n.facts.iter().map(|l| l.id))
            .collect();
        let fills = match parsed.roots() {
            [root] => parsed.node(*root).is_some_and(|root| {
                parsed.children(root).len() == 2 && parsed.tlv_bytes(root).len() == octets.len()
            }),
            _ => false,
        };
        (parsed.framing_and_universal_der_verdict(), facts, fills)
    }

    /// The unsigned magnitudes of the two integers at the start of the
    /// value, as a verifier that ignores what follows the SEQUENCE and reads
    /// the contents of the INTEGERs as unsigned numbers sees them.
    fn lenient(octets: &[u8]) -> [Vec<u8>; 2] {
        let parsed = parse(octets, Limits::default()).expect("parses");
        let root = parsed.node(parsed.roots()[0]).expect("a root");
        let ints: Vec<Vec<u8>> = parsed
            .children(root)
            .iter()
            .map(|&i| {
                let contents = parsed.bytes(&parsed.node(i).expect("a node").contents);
                let zeros = contents.iter().take_while(|&&b| b == 0).count();
                contents[zeros..].to_vec()
            })
            .collect();
        [ints[0].clone(), ints[1].clone()]
    }

    fn at_least(a: &[u8], b: &[u8]) -> bool {
        a.len() > b.len() || (a.len() == b.len() && a >= b)
    }

    /// `a - b` for `a >= b`, without leading zeros.
    fn difference(a: &[u8], b: &[u8]) -> Vec<u8> {
        let mut out = a.to_vec();
        let mut borrow = 0i16;
        for i in 0..out.len() {
            let x = i16::from(out[out.len() - 1 - i]);
            let y = b.len().checked_sub(i + 1).map_or(0, |at| i16::from(b[at]));
            let d = x - y - borrow;
            borrow = i16::from(d < 0);
            let at = out.len() - 1 - i;
            out[at] = u8::try_from(d.rem_euclid(256)).expect("a byte");
        }
        let zeros = out.iter().take_while(|&&b| b == 0).count();
        out.split_off(zeros)
    }

    /// Whether P-256 verifies `tbs` against the integers r and s of a
    /// signature, which must be in 1 to n - 1 unless `reduce` takes them
    /// modulo n first (once, which is enough for r + n).
    fn verifies(case: &Case, tbs: &[u8], [r, s]: [Vec<u8>; 2], reduce: bool) -> bool {
        let pool = KeyPool::new(1);
        let key = pool.signer(case.issuer.0, case.issuer.1).expect("a key");
        let point = key.ecdsa().expect("ecdsa").public_point();
        let verifying = p256::ecdsa::VerifyingKey::from_sec1_bytes(&point).expect("a key");
        let order = super::super::ecdsa::group_order(Curve::P256);
        let fit = |x: Vec<u8>| {
            let x = if reduce && at_least(&x, &order) {
                difference(&x, &order)
            } else {
                x
            };
            let mut field = [0u8; 32];
            let at = 32usize.checked_sub(x.len())?;
            field[at..].copy_from_slice(&x);
            Some(field)
        };
        let (Some(r), Some(s)) = (fit(r), fit(s)) else {
            return false;
        };
        p256::ecdsa::Signature::from_scalars(r, s)
            .is_ok_and(|signature| verifying.verify(tbs, &signature).is_ok())
    }

    const FORMS: [Label; 6] = [
        ECDSA_NON_MINIMAL,
        ECDSA_NEGATIVE,
        ECDSA_ZERO,
        ECDSA_OUT_OF_RANGE,
        ECDSA_BER,
        ECDSA_TRAILING,
    ];

    fn ids(case: &Case) -> BTreeSet<&'static str> {
        case.labels.iter().map(|(_, l)| l.id).collect()
    }

    #[test]
    fn each_form_carries_exactly_its_label_on_the_signature_value() {
        //= https://www.rfc-editor.org/rfc/rfc3279#section-2.2.3
        //= type=test
        //# When signing, the ECDSA algorithm generates two values.  These values
        //# are commonly referred to as r and s.  To easily transfer these two
        //# values as one signature, they MUST be ASN.1 encoded using the
        //# following ASN.1 structure:
        for label in FORMS {
            for seed in 0..20 {
                let case = forced(P256, label, seed);
                assert_eq!(ids(&case), BTreeSet::from([label.id]), "{}", label.id);
                let parsed = parse(&case.der, Limits::default()).expect("parses");
                let tree = parsed.to_node().expect("one root");
                let found = collect_labels(&tree);
                assert!(found.is_empty(), "the reader does not look inside");
                assert_eq!(case.labels[0].0.0, vec![2], "on the BIT STRING");
            }
        }
    }

    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn random_draws_reach_every_form() {
        let pool = KeyPool::new(1);
        let profile = Rfc5280::new(P256).with_violations(Violations::Random);
        let mut counts = std::collections::BTreeMap::new();
        for seed in 0..3000 {
            let Ok(case) = profile.generate(&mut TestCase::random(seed, Budget::default()), &pool)
            else {
                continue;
            };
            for id in ids(&case) {
                *counts.entry(id).or_insert(0usize) += 1;
            }
        }
        for label in FORMS {
            assert!(
                counts.get(label.id).is_some_and(|n| *n >= 5),
                "{}",
                label.id
            );
        }
    }

    #[test]
    fn non_minimal_integers_are_invalid_ber_with_the_values_of_the_signature() {
        let mut changed = BTreeSet::new();
        for seed in 0..40 {
            let case = forced(P256, ECDSA_NON_MINIMAL, seed);
            let (tbs, signature) = tbs_and_signature(&case.der);
            let (verdict, facts, fills) = inner(&signature);
            assert_eq!(verdict, DerVerdict::NotDer, "seed {seed}");
            assert!(facts.contains("asn1.integer.redundant-leading-octet"));
            assert!(fills);
            let integers = lenient(&signature);
            assert!(verifies(&case, &tbs, integers, false), "seed {seed}");
            changed.insert(signature.len());
        }
        assert!(changed.len() >= 3, "{changed:?}");
    }

    #[test]
    fn negative_integers_do_not_verify_unless_only_the_pad_was_dropped() {
        let (mut dropped, mut negated) = (0, 0);
        for seed in 0..60 {
            let case = forced(P256, ECDSA_NEGATIVE, seed);
            let (tbs, signature) = tbs_and_signature(&case.der);
            let parsed = parse(&signature, Limits::default()).expect("parses");
            let root = parsed.node(parsed.roots()[0]).expect("a root");
            let negative = parsed
                .children(root)
                .iter()
                .filter(|&&i| {
                    parsed.bytes(&parsed.node(i).expect("a node").contents)[0] & 0x80 != 0
                })
                .count();
            assert!(negative >= 1, "seed {seed}");
            let (verdict, facts, _) = inner(&signature);
            assert_eq!(verdict, DerVerdict::Der, "negative values are valid DER");
            assert!(facts.is_empty());
            // Read as unsigned, a dropped pad is the original value.
            if verifies(&case, &tbs, lenient(&signature), false) {
                dropped += 1;
            } else {
                negated += 1;
            }
        }
        assert!(dropped > 0 && negated > 0, "{dropped} {negated}");
    }

    #[test]
    fn a_zero_integer_never_verifies() {
        for seed in 0..20 {
            let case = forced(P256, ECDSA_ZERO, seed);
            let (tbs, signature) = tbs_and_signature(&case.der);
            let integers = lenient(&signature);
            assert!(integers.iter().any(Vec::is_empty), "seed {seed}");
            assert!(!verifies(&case, &tbs, integers, true), "seed {seed}");
            assert_eq!(inner(&signature).0, DerVerdict::Der);
        }
    }

    #[test]
    fn out_of_range_integers_verify_only_where_the_modulus_is_reduced() {
        let order = super::super::ecdsa::group_order(Curve::P256);
        let (mut reduced, mut exact) = (0, 0);
        for seed in 0..40 {
            let case = forced(P256, ECDSA_OUT_OF_RANGE, seed);
            let (tbs, signature) = tbs_and_signature(&case.der);
            let integers = lenient(&signature);
            assert!(integers.iter().any(|x| at_least(x, &order)), "seed {seed}");
            assert!(
                !verifies(&case, &tbs, integers.clone(), false),
                "seed {seed}"
            );
            assert_eq!(inner(&signature).0, DerVerdict::Der);
            if verifies(&case, &tbs, integers, true) {
                reduced += 1;
            } else {
                exact += 1;
            }
        }
        assert!(reduced > 0 && exact > 0, "{reduced} {exact}");
    }

    #[test]
    fn ber_signatures_are_ber_with_the_values_of_the_signature() {
        let mut starts = BTreeSet::new();
        for seed in 0..40 {
            let case = forced(P256, ECDSA_BER, seed);
            let (tbs, signature) = tbs_and_signature(&case.der);
            let (verdict, facts, fills) = inner(&signature);
            assert_eq!(verdict, DerVerdict::NotDer, "seed {seed}");
            assert!(
                ["asn1.length.long-form-short", "asn1.length.indefinite"]
                    .iter()
                    .any(|id| facts.contains(id)),
                "{facts:?}"
            );
            assert!(fills);
            assert!(
                verifies(&case, &tbs, lenient(&signature), false),
                "seed {seed}"
            );
            starts.insert(signature[..2].to_vec());
        }
        assert!(starts.len() >= 3, "{starts:?}");
    }

    #[test]
    fn trailing_octets_follow_a_signature_that_verifies() {
        for seed in 0..20 {
            let case = forced(P256, ECDSA_TRAILING, seed);
            let (tbs, signature) = tbs_and_signature(&case.der);
            let (_, facts, fills) = inner(&signature);
            assert!(!fills, "seed {seed}");
            assert!(facts.iter().any(|f| f.contains("trailing")), "{facts:?}");
            assert!(verifies(&case, &tbs, lenient(&signature), false));
        }
    }

    #[test]
    fn the_unedited_signature_verifies_and_is_der() {
        let pool = KeyPool::new(1);
        let profile = Rfc5280::new(P256).with_violations(Violations::Never);
        let case = profile
            .generate(&mut TestCase::random(1, Budget::default()), &pool)
            .expect("generates");
        let (tbs, signature) = tbs_and_signature(&case.der);
        assert!(inner(&signature).1.is_empty());
        assert!(verifies(&case, &tbs, lenient(&signature), false));
    }

    #[test]
    fn the_order_is_the_one_of_the_curve() {
        let order = super::super::ecdsa::group_order(Curve::P256);
        assert_eq!(
            order,
            [
                0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2,
                0xfc, 0x63, 0x25, 0x51
            ]
        );
        for curve in [Curve::P384, Curve::P521] {
            let order = super::super::ecdsa::group_order(curve);
            assert_ne!(order[0], 0);
            assert!(order.len() >= 48);
        }
        assert_eq!(sum(&[0xff, 0xff], &[0x01]), [0x01, 0x00, 0x00]);
        assert_eq!(difference(&[0x01, 0x00], &[0x01]), [0xff]);
    }
}
