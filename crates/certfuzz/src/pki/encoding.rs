// SPDX-License-Identifier: Apache-2.0
//! Encoding deviations at chosen nodes of a certificate: the framing and
//! content deviations of the `asn1` layer (BER lengths, high tags, wrong
//! constructed bits, a lying length, BOOLEAN other than `ff`, padded
//! INTEGERs, strings outside their alphabet, malformed times) applied to one
//! node of the TBSCertificate before it is signed, so that the signature
//! covers the deviant bytes, or to one node of the signed certificate, which
//! leaves the signature stale (`pki.signature.stale`, as far as the change
//! touches what is signed), and the structural ones that need to know what
//! the node is: an element after the last component of a SEQUENCE, octets
//! after the Certificate, an empty Extensions SEQUENCE.
//!
//! A case picks the stage, then one deviation among those that apply to some
//! node, then a node where it applies (the top levels more often than the
//! rest); the framing and content
//! labels follow from the tree ([`collect_labels`]), the three structural
//! ones are defined here. Choices shrink to the TBS, the first deviation of
//! [`deviations`] and its first node.
//!
//! Owns the list of deviations and how a case picks one. Must not contain
//! the profile that decides how often an encoding deviation is drawn.
//!
//! [`collect_labels`]: crate::asn1::collect_labels

use super::ViolationError;
use super::catalog::{Built, issuer_spki_override};
use super::certificate::{assemble, deviate_signed};
use super::generate::{CertParts, sign_parts_node};
use super::keys::{KeyKind, KeyPool};
use super::signer::Signer;
use crate::asn1::{
    BitStringDeviation, Body, BooleanDeviation, Class, ConstructedBit, DeviationError,
    IntegerDeviation, Label, LabelKind, LengthForm, Node, OidDeviation, Path, StringDeviation,
    TagForm, TimeDeviation, Visibility, collect_labels, deviate_bit_string, deviate_boolean,
    deviate_integer, deviate_oid, deviate_string, deviate_time, node_at, node_at_mut, null,
    octet_string,
};
use crate::engine::{Generator, Stop, TestCase, booleans, bytes, integers};

pub(super) const TRAILING_ELEMENT: Label = Label {
    id: "pki.sequence.trailing-element",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.1"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(super) const EXTENSIONS_EMPTY: Label = Label {
    id: "pki.extensions.empty",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.1"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(super) const TRAILING_DATA: Label = Label {
    id: "pki.certificate.trailing-data",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.1"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

/// The labels defined here, which no entry of a catalog carries.
pub(super) const LABELS: &[Label] = &[TRAILING_ELEMENT, EXTENSIONS_EMPTY, TRAILING_DATA];

/// Whether `label` is one of an encoding deviation: of the `asn1` layer or
/// defined here.
pub(super) fn is_deviation(label: &Label) -> bool {
    label.id.starts_with("asn1.") || LABELS.contains(label)
}

/// Whether a case has an encoding deviation ([`is_deviation`]). `check`
/// decides rules from the tree that the reader finds in the bytes, and a
/// deviation can change what the reader finds.
#[cfg(all(test, feature = "ed25519"))]
pub(super) fn has_encoding_deviation(labels: &[(Path, Label)]) -> bool {
    labels.iter().any(|(_, l)| is_deviation(l))
}

/// Where a deviation would be applied.
#[derive(Clone, Copy, Debug)]
struct Site {
    /// The tree is the signed certificate, not the TBS.
    after_signing: bool,
    /// The node is the root of the tree.
    root: bool,
}

type NodeFn = fn(&mut Node, &mut TestCase) -> Result<(), ViolationError>;

#[derive(Clone, Copy)]
enum Action {
    /// Changes the node.
    Node(NodeFn),
    /// Octets after the Certificate.
    Trailing,
}

/// One kind of encoding deviation and where it applies.
#[derive(Clone, Copy)]
pub struct Deviation {
    /// A stable name, for reports and tests.
    pub id: &'static str,
    applies: fn(&Node, Site) -> bool,
    action: Action,
}

const fn node(id: &'static str, applies: fn(&Node, Site) -> bool, apply: NodeFn) -> Deviation {
    Deviation {
        id,
        applies,
        action: Action::Node(apply),
    }
}

fn framed(node: &Node, _: Site) -> bool {
    !matches!(node.body, Body::Raw(_))
}

fn constructed(node: &Node, _: Site) -> bool {
    matches!(node.body, Body::Constructed(_))
}

fn primitive(node: &Node, _: Site) -> bool {
    matches!(node.body, Body::Primitive(_))
}

fn universal_sequence(node: &Node, _: Site) -> bool {
    node.tag.class == Class::Universal
        && node.tag.number == 16
        && matches!(node.body, Body::Constructed(_))
}

/// The `[3]` that wraps the Extensions SEQUENCE.
fn extensions_wrapper(node: &Node, _: Site) -> bool {
    node.tag.class == Class::ContextSpecific
        && node.tag.number == 3
        && matches!(&node.body, Body::Constructed(children)
            if matches!(children.as_slice(), [only]
                if only.tag.class == Class::Universal && only.tag.number == 16
                    && matches!(&only.body, Body::Constructed(c) if !c.is_empty())))
}

fn certificate_root(_: &Node, site: Site) -> bool {
    site.after_signing && site.root
}

/// Whether `change` applies to a copy of `node`.
fn tries(node: &Node, change: impl FnOnce(&mut Node) -> Result<(), DeviationError>) -> bool {
    primitive(
        node,
        Site {
            after_signing: false,
            root: false,
        },
    ) && change(&mut node.clone()).is_ok()
}

const TIMES: [TimeDeviation; 6] = [
    TimeDeviation::MissingSeconds,
    TimeDeviation::OffsetInsteadOfZ,
    TimeDeviation::LowercaseZ,
    TimeDeviation::NoZone,
    TimeDeviation::UtcFraction,
    TimeDeviation::TrailingFractionZero,
];

const STRINGS: [StringDeviation; 2] = [
    StringDeviation::Constructed { max_segment: 2 },
    StringDeviation::OutsideAlphabet,
];

const BIT_STRINGS: [BitStringDeviation; 3] = [
    BitStringDeviation::UnusedOverSeven(8),
    BitStringDeviation::NonZeroPadding,
    BitStringDeviation::Constructed { max_segment: 2 },
];

/// The members of `options` that apply to `node`, by trying each on a copy.
fn applicable<T: Copy>(
    node: &Node,
    options: &[T],
    apply: impl Fn(&mut Node, T) -> Result<(), DeviationError>,
) -> Vec<T> {
    options
        .iter()
        .copied()
        .filter(|option| tries(node, |n| apply(n, *option)))
        .collect()
}

/// One of the options that apply, which the case picks (the first
/// shrinks).
fn choose<T: Copy>(
    tc: &mut TestCase,
    node: &mut Node,
    options: &[T],
    apply: impl Fn(&mut Node, T) -> Result<(), DeviationError>,
) -> Result<(), ViolationError> {
    let fitting = applicable(node, options, &apply);
    let last = u64::try_from(fitting.len().saturating_sub(1)).unwrap_or(0);
    let at = usize::try_from(integers(0..=last).draw(tc)?).unwrap_or(0);
    let option = *fitting.get(at).ok_or(ViolationError::NotApplicable)?;
    apply(node, option).map_err(|_| ViolationError::NotApplicable)
}

static DEVIATIONS: &[Deviation] = &[
    // Framing, at any node.
    node("length.long-form", framed, |n, tc| {
        let octets = u8::try_from(integers(1..=3).draw(tc)?).unwrap_or(1);
        n.encoding.length = LengthForm::Long { octets };
        Ok(())
    }),
    node("length.indefinite", constructed, |n, _| {
        n.encoding.length = LengthForm::Indefinite { eoc: true };
        Ok(())
    }),
    node("length.indefinite-primitive", primitive, |n, _| {
        n.encoding.length = LengthForm::Indefinite { eoc: true };
        Ok(())
    }),
    node("tag.high-form", framed, |n, tc| {
        let padding = u8::try_from(integers(0..=1).draw(tc)?).unwrap_or(0);
        n.encoding.tag_form = TagForm::HighForm { padding };
        Ok(())
    }),
    node("constructed-bit.flip", framed, |n, _| {
        n.encoding.constructed_bit = if matches!(n.body, Body::Constructed(_)) {
            ConstructedBit::Clear
        } else {
            ConstructedBit::Set
        };
        Ok(())
    }),
    node("length.declared", framed, |n, tc| {
        n.encoding.length = LengthForm::Declared(integers(0..=255).draw(tc)?);
        Ok(())
    }),
    // Structure.
    node("sequence.trailing-element", universal_sequence, |n, tc| {
        let element = if booleans().draw(tc)? {
            null()
        } else {
            octet_string(&bytes(1..=4).draw(tc)?)
        };
        if let Body::Constructed(children) = &mut n.body {
            children.push(element);
        }
        n.content_labels.push(TRAILING_ELEMENT);
        Ok(())
    }),
    Deviation {
        id: "certificate.trailing-data",
        applies: certificate_root,
        action: Action::Trailing,
    },
    node("extensions.empty", extensions_wrapper, |n, _| {
        if let Body::Constructed(children) = &mut n.body
            && let [extensions] = children.as_mut_slice()
        {
            extensions.body = Body::Constructed(Vec::new());
            extensions.content_labels.push(EXTENSIONS_EMPTY);
        }
        Ok(())
    }),
    // Content, by the type of the node.
    node(
        "boolean.non-ff",
        |n, _| {
            tries(n, |n| deviate_boolean(n, BooleanDeviation::NonFfTrue(1)))
                && matches!(&n.body, Body::Primitive(c) if c == &[0xff])
        },
        |n, tc| {
            let octet = u8::try_from(integers(1..=254).draw(tc)?).unwrap_or(1);
            deviate_boolean(n, BooleanDeviation::NonFfTrue(octet))
                .map_err(|_| ViolationError::NotApplicable)
        },
    ),
    node(
        "integer.redundant-leading-octet",
        |n, _| {
            tries(n, |n| {
                deviate_integer(n, IntegerDeviation::RedundantLeadingOctet)
            })
        },
        |n, _| {
            deviate_integer(n, IntegerDeviation::RedundantLeadingOctet)
                .map_err(|_| ViolationError::NotApplicable)
        },
    ),
    node(
        "integer.empty",
        |n, _| tries(n, |n| deviate_integer(n, IntegerDeviation::Empty)),
        |n, _| {
            deviate_integer(n, IntegerDeviation::Empty).map_err(|_| ViolationError::NotApplicable)
        },
    ),
    node(
        "string",
        |n, _| !applicable(n, &STRINGS, deviate_string).is_empty(),
        |n, tc| choose(tc, n, &STRINGS, deviate_string),
    ),
    node(
        "time",
        |n, _| !applicable(n, &TIMES, deviate_time).is_empty(),
        |n, tc| choose(tc, n, &TIMES, deviate_time),
    ),
    node(
        "bit-string",
        |n, _| !applicable(n, &BIT_STRINGS, deviate_bit_string).is_empty(),
        |n, tc| choose(tc, n, &BIT_STRINGS, deviate_bit_string),
    ),
    node(
        "oid.leading-0x80",
        |n, _| {
            tries(n, |n| {
                deviate_oid(n, OidDeviation::LeadingPadding { subidentifier: 0 })
            })
        },
        |n, _| {
            deviate_oid(n, OidDeviation::LeadingPadding { subidentifier: 0 })
                .map_err(|_| ViolationError::NotApplicable)
        },
    ),
];

/// Every kind of deviation, in the order a case prefers them: the first is
/// what a shrunk case has.
#[must_use]
pub fn deviations() -> &'static [Deviation] {
    DEVIATIONS
}

/// Every node of `root` with its depth, in pre-order.
fn nodes(root: &Node) -> Vec<(Path, usize)> {
    let mut out = Vec::new();
    let mut stack = vec![Path::default()];
    while let Some(path) = stack.pop() {
        let Some(node) = node_at(root, &path) else {
            continue;
        };
        out.push((path.clone(), path.0.len()));
        if let Body::Constructed(children) = &node.body {
            for index in (0..children.len()).rev() {
                let mut child = path.clone();
                child.0.push(index);
                stack.push(child);
            }
        }
    }
    out
}

/// The node and the deviation a case picks in `root`: first the deviation,
/// among those that apply to some node (`only` restricts them to one, and
/// those whose id is in `except` are left out), so
/// that the kinds that apply to few nodes, like a BOOLEAN, are drawn as
/// often as the framing ones that apply to all; then whether to look at the
/// top two levels (the TBS fields, the three parts of the Certificate) or at
/// every node; then the node.
fn pick(
    tc: &mut TestCase,
    root: &Node,
    after_signing: bool,
    only: Option<usize>,
    except: &[&str],
) -> Result<(Path, usize), Stop> {
    let all = nodes(root);
    let applies = |kind: usize, path: &Path| {
        node_at(root, path).is_some_and(|node| {
            let site = Site {
                after_signing,
                root: path.0.is_empty(),
            };
            (DEVIATIONS[kind].applies)(node, site)
        })
    };
    let kinds: Vec<usize> = (0..DEVIATIONS.len())
        .filter(|kind| only.is_none_or(|o| o == *kind))
        .filter(|kind| !except.contains(&DEVIATIONS[*kind].id))
        .filter(|kind| all.iter().any(|(path, _)| applies(*kind, path)))
        .collect();
    let last = u64::try_from(kinds.len().saturating_sub(1)).map_err(|_| Stop::Invalid)?;
    let at = usize::try_from(integers(0..=last).draw(tc)?).map_err(|_| Stop::Invalid)?;
    let kind = *kinds.get(at).ok_or_else(|| tc.reject())?;
    let fitting: Vec<&(Path, usize)> = all.iter().filter(|(p, _)| applies(kind, p)).collect();
    let shallow: Vec<&(Path, usize)> = fitting
        .iter()
        .copied()
        .filter(|(_, depth)| *depth <= 1)
        .collect();
    let anywhere = booleans().draw(tc)?;
    let candidates = if anywhere || shallow.is_empty() {
        fitting
    } else {
        shallow
    };
    let last = u64::try_from(candidates.len().saturating_sub(1)).map_err(|_| Stop::Invalid)?;
    let at = usize::try_from(integers(0..=last).draw(tc)?).map_err(|_| Stop::Invalid)?;
    let (path, _) = candidates.get(at).ok_or_else(|| tc.reject())?;
    Ok((path.clone(), kind))
}

/// Applies `deviation` to `target` and returns the octets to put after the
/// Certificate, if it is that kind. The change must add a label to the
/// subtree, or it is not a deviation.
fn apply(
    deviation: &Deviation,
    target: &mut Node,
    tc: &mut TestCase,
) -> Result<Vec<u8>, ViolationError> {
    match deviation.action {
        Action::Trailing => Ok(bytes(1..=8).draw(tc)?),
        Action::Node(change) => {
            let before = collect_labels(target).len();
            change(target, tc)?;
            if collect_labels(target).len() <= before {
                return Err(ViolationError::NotApplicable);
            }
            Ok(Vec::new())
        }
    }
}

/// The certificate of `parts`, which should be conforming, with an encoding
/// deviation. One choice says whether the deviation is applied to the TBS
/// before it is signed or to the signed certificate (false, shrinking to
/// the first), the next picks a node and a deviation. `only` is the index of
/// the one deviation of [`deviations`] to use.
///
/// # Errors
///
/// [`Stop`] if the case ends, or is rejected because no deviation applies or
/// the certificate cannot be built.
pub fn build(
    tc: &mut TestCase,
    pool: &KeyPool,
    issuer_kind: KeyKind,
    parts: &CertParts,
    only: Option<usize>,
) -> Result<Built, Stop> {
    build_with(tc, pool, issuer_kind, parts, only, &[])
}

/// Like [`build`] with any deviation but those whose id is in `except`.
///
/// # Errors
///
/// As [`build`].
pub(super) fn build_except(
    tc: &mut TestCase,
    pool: &KeyPool,
    issuer_kind: KeyKind,
    parts: &CertParts,
    except: &[&str],
) -> Result<Built, Stop> {
    build_with(tc, pool, issuer_kind, parts, None, except)
}

fn build_with(
    tc: &mut TestCase,
    pool: &KeyPool,
    issuer_kind: KeyKind,
    parts: &CertParts,
    only: Option<usize>,
    except: &[&str],
) -> Result<Built, Stop> {
    let stop = |tc: &mut TestCase, error: ViolationError| match error {
        ViolationError::Draw(stop) => stop,
        _ => tc.reject(),
    };
    let signer = parts
        .issuer_signer(pool, issuer_kind)
        .map_err(|_| tc.reject())?;
    let signer = signer.as_ref();
    let after_signing = booleans().draw(tc)?;
    let mut trailing = Vec::new();
    let certificate = if after_signing {
        let (mut certificate, signature_index) = sign_parts_node(tc, pool, issuer_kind, parts)?;
        let (path, which) = pick(tc, &certificate, true, only, except)?;
        let deviation = DEVIATIONS.get(which).ok_or_else(|| tc.reject())?;
        if path.0.is_empty() {
            trailing = apply(deviation, &mut certificate, tc).map_err(|e| stop(tc, e))?;
        } else {
            let mut outcome = Ok(Vec::new());
            deviate_signed(&mut certificate, signature_index, signer, &path, |target| {
                outcome = apply(deviation, target, tc);
            })
            .map_err(|_| tc.reject())?;
            trailing = outcome.map_err(|e| stop(tc, e))?;
        }
        certificate
    } else {
        let mut tbs = parts.tbs_node();
        let (path, which) = pick(tc, &tbs, false, only, except)?;
        let deviation = DEVIATIONS.get(which).ok_or_else(|| tc.reject())?;
        let target = node_at_mut(&mut tbs, &path).ok_or_else(|| tc.reject())?;
        apply(deviation, target, tc).map_err(|e| stop(tc, e))?;
        assemble(tbs, parts.tbs.signature_index(), signer).map_err(|_| tc.reject())?
    };
    let labels = if trailing.is_empty() {
        Vec::new()
    } else {
        vec![TRAILING_DATA]
    };
    Ok(Built {
        certificate,
        signed_with: signer.signed_with(),
        trailing,
        issuer_spki: issuer_spki_override(signer, parts),
        labels,
    })
}

#[cfg(all(test, feature = "ed25519"))]
mod tests {
    use super::*;
    use crate::asn1::{EncodeLimits, encode};
    use crate::engine::Budget;
    use crate::pki::certificate::{SIGNATURE_STALE, signature_octets};
    use crate::pki::generate::tbs_parts;
    use crate::pki::keys::key_indices;
    use crate::pki::{Profile, Rfc5280, Violations, catalog};

    const KIND: KeyKind = KeyKind::Ed25519;

    fn parts(tc: &mut TestCase, pool: &KeyPool) -> CertParts {
        let issuer = key_indices().draw(tc).expect("draws");
        tbs_parts(pool, KIND, (KIND, issuer))
            .draw(tc)
            .expect("draws")
    }

    /// The first `seeds` seeds that build with the deviation `only`.
    fn built(only: usize, seeds: u64) -> Vec<(u64, Built, CertParts)> {
        let pool = KeyPool::new(1);
        let mut out = Vec::new();
        for seed in 0..seeds {
            let mut tc = TestCase::random(seed, Budget::default());
            let parts = parts(&mut tc, &pool);
            if let Ok(built) = build(&mut tc, &pool, KIND, &parts, Some(only)) {
                out.push((seed, built, parts));
            }
        }
        out
    }

    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn every_deviation_is_built_and_leaves_a_label_on_the_tree() {
        for (index, deviation) in deviations().iter().enumerate() {
            let results = built(index, 120);
            assert!(
                results.len() >= 10,
                "{} was built {} times of 120",
                deviation.id,
                results.len()
            );
            for (seed, built, _) in &results {
                let labels = collect_labels(&built.certificate);
                let outside = !built.labels.is_empty();
                assert!(
                    !labels.is_empty() || outside,
                    "{} seed {seed}: no label",
                    deviation.id
                );
                assert_eq!(outside, !built.trailing.is_empty(), "{}", deviation.id);
            }
        }
    }

    #[test]
    fn the_structural_deviations_carry_their_label() {
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1
        //= type=test
        //# Certificate  ::=  SEQUENCE  {
        //#      tbsCertificate       TBSCertificate,
        //#      signatureAlgorithm   AlgorithmIdentifier,
        //#      signatureValue       BIT STRING  }
        //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1
        //= type=test
        //# Extensions  ::=  SEQUENCE SIZE (1..MAX) OF Extension
        let carries = |id: &str, label: &Label| {
            let (_, built, _) = &built(
                deviations().iter().position(|d| d.id == id).expect("known"),
                60,
            )[0];
            collect_labels(&built.certificate)
                .iter()
                .any(|(_, l)| l == label)
        };
        assert!(carries("sequence.trailing-element", &TRAILING_ELEMENT));
        assert!(carries("extensions.empty", &EXTENSIONS_EMPTY));
        let index = deviations()
            .iter()
            .position(|d| d.id == "certificate.trailing-data")
            .expect("known");
        let (_, built, _) = &built(index, 60)[0];
        assert_eq!(built.labels, [TRAILING_DATA]);
        assert!(!built.trailing.is_empty());
    }

    #[test]
    fn the_trailing_element_is_a_well_formed_der_element() {
        let index = deviations()
            .iter()
            .position(|d| d.id == "sequence.trailing-element")
            .expect("known");
        let mut kinds = std::collections::BTreeSet::new();
        for (_, built, _) in built(index, 80) {
            let ours = collect_labels(&built.certificate)
                .into_iter()
                .filter(|(_, l)| *l == TRAILING_ELEMENT);
            for (path, _) in ours {
                let parent = node_at(&built.certificate, &path).expect("a node");
                let Body::Constructed(children) = &parent.body else {
                    panic!("a SEQUENCE");
                };
                let last = children.last().expect("an element");
                assert!(last.tag.class == Class::Universal && !last.tag.constructed);
                assert!(last.content_labels.is_empty() && last.encoding == Default::default());
                kinds.insert(last.tag.number);
            }
            let der = encode(&built.certificate, &EncodeLimits::default()).expect("encodes");
            assert!(crate::asn1::parse(&der, crate::asn1::Limits::default()).is_ok());
        }
        assert_eq!(kinds.into_iter().collect::<Vec<_>>(), [4, 5]);
    }

    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn a_signature_is_stale_exactly_when_it_does_not_verify_over_the_tbs() {
        let pool = KeyPool::new(1);
        let (mut covered, mut stale, mut framing_at_signature) = (0, 0, 0);
        for index in 0..deviations().len() {
            for (seed, built, parts) in built(index, 80) {
                let Body::Constructed(children) = &built.certificate.body else {
                    panic!("a SEQUENCE");
                };
                let [tbs, _, value] = children.as_slice() else {
                    // A trailing element is a fourth child.
                    continue;
                };
                let Some(octets) = signature_octets(value) else {
                    continue;
                };
                let tbs = encode(tbs, &EncodeLimits::default()).expect("encodes");
                let signer = pool.signer(KIND, parts.issuer_index).expect("a key");
                // Ed25519 signs deterministically, so the fresh signature
                // verifies and any other octets do not.
                let verifies = octets == signer.sign(&tbs).expect("signs");
                let says_stale = value.content_labels.contains(&SIGNATURE_STALE);
                assert_eq!(
                    says_stale,
                    !verifies,
                    "{} seed {seed}",
                    deviations()[index].id
                );
                let at_signature = collect_labels(&built.certificate)
                    .iter()
                    .any(|(path, l)| path.0.first() == Some(&2) && l.id.starts_with("asn1."));
                if verifies && at_signature {
                    framing_at_signature += 1;
                }
                if says_stale {
                    stale += 1;
                } else {
                    covered += 1;
                }
            }
        }
        assert!(
            covered > 100 && stale > 100 && framing_at_signature > 0,
            "{covered} covered, {stale} stale, {framing_at_signature} framing at the signature"
        );
    }

    #[test]
    fn a_forced_deviation_is_a_case_of_the_profile() {
        let pool = KeyPool::new(1);
        let first = catalog().len();
        for index in 0..deviations().len() {
            let profile = Rfc5280::new(KIND).with_violations(Violations::Entry(first + index));
            let mut made = 0;
            for seed in 0..40 {
                let mut tc = TestCase::random(seed, Budget::default());
                let Ok(case) = profile.generate(&mut tc, &pool) else {
                    continue;
                };
                made += 1;
                assert!(!case.labels.is_empty(), "{}", deviations()[index].id);
                assert_eq!(case.signed_with.scheme, crate::pki::SigScheme::Ed25519);
            }
            assert!(made >= 5, "{} made {made} of 40", deviations()[index].id);
        }
    }

    #[test]
    fn a_deviation_that_does_not_apply_to_the_node_is_not_drawn() {
        let pool = KeyPool::new(1);
        let mut tc = TestCase::random(1, Budget::default());
        let parts = parts(&mut tc, &pool);
        let tbs = parts.tbs_node();
        for (index, deviation) in deviations().iter().enumerate() {
            let site = Site {
                after_signing: false,
                root: true,
            };
            let at_root = (deviation.applies)(&tbs, site);
            let mut tc = TestCase::random(2, Budget::default());
            if let Ok((path, _)) = pick(&mut tc, &tbs, false, Some(index), &[]) {
                let target = node_at(&tbs, &path).expect("a node");
                let site = Site {
                    after_signing: false,
                    root: path.0.is_empty(),
                };
                assert!((deviation.applies)(target, site), "{}", deviation.id);
            } else {
                assert!(!at_root || deviation.id == "certificate.trailing-data");
            }
        }
    }
}
