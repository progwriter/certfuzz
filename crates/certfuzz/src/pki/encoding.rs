// SPDX-License-Identifier: Apache-2.0
//! Encoding deviations at chosen nodes of a certificate: the framing and
//! content deviations of the `asn1` layer (BER lengths, a missing
//! end-of-contents, high tags, wrong constructed bits, a lying length, a
//! BOOLEAN other than `ff` or of another length, padded or empty INTEGERs,
//! a non-empty NULL, malformed OIDs, malformed BIT STRINGs, strings outside
//! their alphabet or encoding, malformed times, a SET OF out of order)
//! applied to one node of the TBSCertificate before it is signed, so that
//! the signature covers the deviant bytes, or to one node of the signed
//! certificate, which leaves the signature stale (`pki.signature.stale`, as
//! far as the change touches what is signed), and the structural ones that
//! need to know what the node is: an element after the last component of a
//! SEQUENCE, octets after the Certificate, an empty Extensions SEQUENCE.
//! One more, `extn-value`, applies any of the others (but the ones that
//! need the Certificate, the trailing element and the empty Extensions, see
//! [`NOT_INSIDE`]) to a node of the value of an extension and encodes the
//! value into its `extnValue` again, whose labels say what it holds.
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
use super::certificate::{assemble, deviate_signed, extn_value};
use super::generate::{CertParts, sign_parts_node};
use super::keys::{KeyKind, KeyPool};
use super::signer::Signer;
use crate::asn1::{
    BitStringDeviation, Body, BooleanDeviation, Class, ConstructedBit, DeviationError,
    EncodeLimits, IntegerDeviation, Label, LabelKind, LengthForm, Limits, Node, NullDeviation,
    OidDeviation, Order, Path, SetKind, StringDeviation, TagForm, TimeDeviation, Visibility,
    check_set_of, collect_labels, deviate_bit_string, deviate_boolean, deviate_integer,
    deviate_null, deviate_oid, deviate_string, deviate_time, encode, form_fact, node_at,
    node_at_mut, null, octet_string, parse,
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
    /// Another deviation at a node of the value of the Extension.
    Inside,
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

/// The id of the deviation inside an `extnValue`, which is not drawn again
/// inside the value.
const EXTN_VALUE: &str = "extn-value";

/// The deviations not drawn inside an `extnValue`: itself, and those whose
/// label cites the Certificate syntax of RFC 5280 4.1, which does not cover
/// the syntax of an extension's value: an element after the last component
/// of a SEQUENCE, and an empty Extensions SEQUENCE (which the `[3]` of a
/// GeneralName looks like).
const NOT_INSIDE: [&str; 3] = [EXTN_VALUE, "sequence.trailing-element", "extensions.empty"];

/// An Extension SEQUENCE (`extnID`, an optional `critical`, `extnValue`)
/// whose value is DER that [`value_tree`] reads.
fn extension(node: &Node, _: Site) -> bool {
    let Body::Constructed(children) = &node.body else {
        return false;
    };
    let universal = |node: &Node, number: u32| {
        node.tag.class == Class::Universal
            && node.tag.number == number
            && matches!(node.body, Body::Primitive(_))
    };
    let flag_fits = match children.as_slice() {
        [_, _] => true,
        [_, flag, _] => universal(flag, 1),
        _ => false,
    };
    node.tag.class == Class::Universal
        && node.tag.number == 16
        && flag_fits
        && children.first().is_some_and(|id| universal(id, 6))
        && children.last().and_then(value_tree).is_some()
}

/// The tree of the value in the `extnValue` OCTET STRING `value`, if that
/// is a DER-framed OCTET STRING without labels whose contents the reader
/// reads as one DER element.
fn value_tree(value: &Node) -> Option<Node> {
    let Body::Primitive(contents) = &value.body else {
        return None;
    };
    if value.tag.class != Class::Universal
        || value.tag.number != 4
        || value.encoding != Default::default()
        || !value.content_labels.is_empty()
    {
        return None;
    }
    let tree = parse(contents, Limits::default()).ok()?.to_node()?;
    collect_labels(&tree).is_empty().then_some(tree)
}

/// A SET OF with elements whose order can be made to differ from DER.
fn sortable_set_of(node: &Node, _: Site) -> bool {
    let mut copy = node.clone();
    node.set_kind == SetKind::SetOf
        && node.encoding.order == Order::Der
        && descending_set_of(&mut copy)
        && !check_set_of(&copy).is_empty()
}

/// Emits the elements of a SET OF in descending order of their encodings,
/// the reverse of DER order whatever order they were given in; false if
/// `node` has no children or an element cannot be encoded.
fn descending_set_of(node: &mut Node) -> bool {
    let Body::Constructed(children) = &mut node.body else {
        return false;
    };
    let Ok(encodings) = children
        .iter()
        .map(|child| encode(child, &EncodeLimits::default()))
        .collect::<Result<Vec<_>, _>>()
    else {
        return false;
    };
    // X.690 11.6 compares the encodings with the shorter padded with
    // trailing zero octets.
    let width = encodings.iter().map(Vec::len).max().unwrap_or(0);
    let mut keyed: Vec<(Vec<u8>, Node)> = encodings
        .into_iter()
        .map(|mut encoding| {
            encoding.resize(width, 0);
            encoding
        })
        .zip(std::mem::take(children))
        .collect();
    keyed.sort_by(|(a, _), (b, _)| b.cmp(a));
    *children = keyed.into_iter().map(|(_, child)| child).collect();
    node.encoding.order = Order::AsGiven;
    !children.is_empty()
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

/// The time deviations, each a sequence of steps: the generator writes
/// whole seconds, so a comma before the fraction needs a fraction first.
const TIMES: [&[TimeDeviation]; 10] = [
    &[TimeDeviation::MissingSeconds],
    &[TimeDeviation::OffsetInsteadOfZ],
    &[TimeDeviation::LowercaseZ],
    &[TimeDeviation::NoZone],
    &[TimeDeviation::UtcFraction],
    &[TimeDeviation::TrailingFractionZero],
    &[
        TimeDeviation::TrailingFractionZero,
        TimeDeviation::CommaSeparator,
    ],
    &[TimeDeviation::Hour24],
    &[TimeDeviation::Second60],
    &[TimeDeviation::Malformed],
];

fn deviate_time_steps(node: &mut Node, steps: &[TimeDeviation]) -> Result<(), DeviationError> {
    steps.iter().try_for_each(|step| deviate_time(node, *step))
}

const STRINGS: [StringDeviation; 9] = [
    StringDeviation::Constructed { max_segment: 2 },
    StringDeviation::OutsideAlphabet,
    StringDeviation::Utf8Overlong,
    StringDeviation::Utf8Surrogate,
    StringDeviation::Utf8Invalid,
    StringDeviation::BmpOddLength,
    StringDeviation::UniversalBadLength,
    StringDeviation::EmbeddedNul,
    StringDeviation::WrongSegmentType { max_segment: 2 },
];

const BIT_STRINGS: [BitStringDeviation; 5] = [
    BitStringDeviation::UnusedOverSeven(8),
    BitStringDeviation::NonZeroPadding,
    BitStringDeviation::Constructed { max_segment: 2 },
    BitStringDeviation::MissingInitialOctet,
    BitStringDeviation::UnusedInNonFinalSegment {
        max_segment: 1,
        unused: 1,
    },
];

const BOOLEAN_LENGTHS: [BooleanDeviation; 2] =
    [BooleanDeviation::Empty, BooleanDeviation::TwoOctets];

const OIDS: [OidDeviation; 2] = [OidDeviation::UnterminatedLast, OidDeviation::Empty];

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
        let constructed = !matches!(n.body, Body::Constructed(_));
        n.encoding.constructed_bit = if constructed {
            ConstructedBit::Set
        } else {
            ConstructedBit::Clear
        };
        n.content_labels.extend(form_fact(&n.tag, constructed));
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
        |n, _| !applicable(n, &TIMES, deviate_time_steps).is_empty(),
        |n, tc| choose(tc, n, &TIMES, deviate_time_steps),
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
    // Added after the ones above, whose indices `Violations::Entry` names.
    node(
        "boolean.wrong-length",
        |n, _| !applicable(n, &BOOLEAN_LENGTHS, deviate_boolean).is_empty(),
        |n, tc| choose(tc, n, &BOOLEAN_LENGTHS, deviate_boolean),
    ),
    node(
        "null.non-empty",
        |n, _| tries(n, |n| deviate_null(n, NullDeviation::NonEmpty(0))),
        |n, tc| {
            let octet = u8::try_from(integers(0..=255).draw(tc)?).unwrap_or(0);
            deviate_null(n, NullDeviation::NonEmpty(octet))
                .map_err(|_| ViolationError::NotApplicable)
        },
    ),
    node(
        "oid",
        |n, _| !applicable(n, &OIDS, deviate_oid).is_empty(),
        |n, tc| choose(tc, n, &OIDS, deviate_oid),
    ),
    node("length.missing-eoc", constructed, |n, _| {
        n.encoding.length = LengthForm::Indefinite { eoc: false };
        Ok(())
    }),
    node("length.reserved-0xff", framed, |n, _| {
        n.encoding.length = LengthForm::Long { octets: 127 };
        Ok(())
    }),
    node("order.set-of-unsorted", sortable_set_of, |n, _| {
        descending_set_of(n);
        let unsorted = check_set_of(n);
        n.content_labels.extend(unsorted);
        Ok(())
    }),
    Deviation {
        id: EXTN_VALUE,
        applies: extension,
        action: Action::Inside,
    },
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
/// subtree, or it is not a deviation. A deviation inside an `extnValue`
/// draws one of those not in `except`.
fn apply(
    deviation: &Deviation,
    target: &mut Node,
    tc: &mut TestCase,
    except: &[&str],
) -> Result<Vec<u8>, ViolationError> {
    let before = collect_labels(target).len();
    match deviation.action {
        Action::Trailing => return Ok(bytes(1..=8).draw(tc)?),
        Action::Node(change) => change(target, tc)?,
        Action::Inside => inside_value(target, tc, except)?,
    }
    if collect_labels(target).len() <= before {
        return Err(ViolationError::NotApplicable);
    }
    Ok(Vec::new())
}

/// Applies a deviation, picked as [`pick`] picks one in a certificate but
/// none of [`NOT_INSIDE`], to a node of the value of the Extension `extension`, then encodes the value
/// into its `extnValue` again. The labels of the value go on the
/// `extnValue` as [`Visibility::Schema`] labels, as for any value tree
/// (see [`Extension`](super::Extension)): the label ids are those of the
/// same deviation outside a value, and the path of a label, the
/// `extnValue`, says that it is inside one.
fn inside_value(
    extension: &mut Node,
    tc: &mut TestCase,
    except: &[&str],
) -> Result<(), ViolationError> {
    let Body::Constructed(children) = &mut extension.body else {
        return Err(ViolationError::NotApplicable);
    };
    let value = children.last_mut().ok_or(ViolationError::NotApplicable)?;
    let mut tree = value_tree(value).ok_or(ViolationError::NotApplicable)?;
    let mut except = except.to_vec();
    except.extend(NOT_INSIDE);
    let (path, which) = pick(tc, &tree, false, None, &except)?;
    let deviation = DEVIATIONS.get(which).ok_or(ViolationError::NotApplicable)?;
    let target = node_at_mut(&mut tree, &path).ok_or(ViolationError::NotApplicable)?;
    apply(deviation, target, tc, &except)?;
    *value = extn_value(&tree)?;
    Ok(())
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
    let violation;
    let certificate = if after_signing {
        let (mut certificate, signature_index) = sign_parts_node(tc, pool, issuer_kind, parts)?;
        let (path, which) = pick(tc, &certificate, true, only, except)?;
        let deviation = DEVIATIONS.get(which).ok_or_else(|| tc.reject())?;
        violation = deviation.id;
        if path.0.is_empty() {
            trailing = apply(deviation, &mut certificate, tc, except).map_err(|e| stop(tc, e))?;
        } else {
            let mut outcome = Ok(Vec::new());
            deviate_signed(&mut certificate, signature_index, signer, &path, |target| {
                outcome = apply(deviation, target, tc, except);
            })
            .map_err(|_| tc.reject())?;
            trailing = outcome.map_err(|e| stop(tc, e))?;
        }
        certificate
    } else {
        let mut tbs = parts.tbs_node();
        let (path, which) = pick(tc, &tbs, false, only, except)?;
        let deviation = DEVIATIONS.get(which).ok_or_else(|| tc.reject())?;
        violation = deviation.id;
        let target = node_at_mut(&mut tbs, &path).ok_or_else(|| tc.reject())?;
        apply(deviation, target, tc, except).map_err(|e| stop(tc, e))?;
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
        violation: Some(violation),
    })
}

#[cfg(all(test, feature = "ed25519"))]
mod tests {
    use super::*;
    use crate::engine::Budget;
    use crate::pki::certificate::{SIGNATURE_STALE, signature_octets};
    use crate::pki::generate::tbs_parts;
    use crate::pki::keys::key_indices;
    use crate::pki::{Profile, Rfc5280, SigScheme, Violations, catalog};

    const KIND: KeyKind = KeyKind::Ed25519;

    /// The key kind whose certificates have a node that the deviation
    /// `index` applies to: a NULL only comes with RSA. `None` without it.
    fn kind_for(index: usize) -> Option<KeyKind> {
        if deviations()[index].id == "null.non-empty" {
            #[cfg(feature = "rsa")]
            return Some(KeyKind::Rsa(2048));
            #[cfg(not(feature = "rsa"))]
            return None;
        }
        Some(KIND)
    }

    fn parts_of(tc: &mut TestCase, pool: &KeyPool, kind: KeyKind) -> CertParts {
        let issuer = key_indices().draw(tc).expect("draws");
        tbs_parts(pool, kind, (kind, issuer))
            .draw(tc)
            .expect("draws")
    }

    fn parts(tc: &mut TestCase, pool: &KeyPool) -> CertParts {
        parts_of(tc, pool, KIND)
    }

    /// The seeds below `seeds` that build with the deviation `only`, with
    /// the key kind of [`kind_for`].
    fn built(only: usize, seeds: u64) -> Vec<(u64, Built, CertParts)> {
        let Some(kind) = kind_for(only) else {
            return Vec::new();
        };
        let pool = KeyPool::new(1);
        let mut out = Vec::new();
        for seed in 0..seeds {
            let mut tc = TestCase::random(seed, Budget::default());
            let parts = parts_of(&mut tc, &pool, kind);
            if let Ok(built) = build(&mut tc, &pool, kind, &parts, Some(only)) {
                out.push((seed, built, parts));
            }
        }
        out
    }

    fn index_of(id: &str) -> usize {
        deviations()
            .iter()
            .position(|d| d.id == id)
            .unwrap_or_else(|| panic!("{id} is not a deviation"))
    }

    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn every_deviation_is_built_and_leaves_a_label_on_the_tree() {
        for (index, deviation) in deviations().iter().enumerate() {
            if kind_for(index).is_none() {
                continue;
            }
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
                let kind = kind_for(index).expect("built");
                let signer = parts.issuer_signer(&pool, kind).expect("a key");
                // Ed25519, RSA PKCS #1 v1.5 and certfuzz's RSA-PSS (its salt
                // is derived from the key and the message) sign
                // deterministically, so the fresh signature verifies and any
                // other octets do not.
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
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn a_forced_deviation_is_a_case_of_the_profile() {
        let pool = KeyPool::new(1);
        let first = catalog().len();
        for index in 0..deviations().len() {
            let Some(kind) = kind_for(index) else {
                continue;
            };
            let profile = Rfc5280::new(kind).with_violations(Violations::Entry(first + index));
            let mut made = 0;
            for seed in 0..40 {
                let mut tc = TestCase::random(seed, Budget::default());
                let Ok(case) = profile.generate(&mut tc, &pool) else {
                    continue;
                };
                made += 1;
                assert!(!case.labels.is_empty(), "{}", deviations()[index].id);
                // An RSA issuer draws its hash and padding, so only the
                // family and the size of the key are the issuer's own.
                let own = pool
                    .signer(kind, case.issuer.1)
                    .expect("a key")
                    .signed_with();
                let made = case.signed_with;
                assert_eq!(made.bits, own.bits);
                match (made.scheme, own.scheme) {
                    (SigScheme::RsaPkcs1(_) | SigScheme::RsaPss(_), SigScheme::RsaPkcs1(_)) => {}
                    (made, own) => assert_eq!(made, own),
                }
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

    /// The labels that each deviation newly reaches, each within the seeds
    /// that `each_new_label_is_reached_within_a_fixed_number_of_seeds`
    /// builds.
    const REACHED: &[(&str, &[&str])] = &[
        ("boolean.wrong-length", &["asn1.boolean.wrong-length"]),
        ("null.non-empty", &["asn1.null.non-empty"]),
        ("oid", &["asn1.oid.empty", "asn1.oid.unterminated-last"]),
        ("length.missing-eoc", &["asn1.length.missing-eoc"]),
        ("length.reserved-0xff", &["asn1.length.reserved-0xff"]),
        (
            "order.set-of-unsorted",
            &["asn1.order.set-of-unsorted", "asn1.order.as-given"],
        ),
        ("constructed-bit.flip", &["asn1.form.wrong-for-type"]),
        (
            "string",
            &[
                "asn1.string.utf8-overlong",
                "asn1.string.utf8-surrogate",
                "asn1.string.utf8-invalid",
                "asn1.string.embedded-nul",
                "asn1.string.wrong-segment-type",
            ],
        ),
        (
            "time",
            &[
                "asn1.time.comma-separator",
                "asn1.time.hour-24",
                "asn1.time.second-60",
                "asn1.time.malformed",
                "asn1.time.no-zone",
            ],
        ),
        (
            "bit-string",
            &[
                "asn1.bit-string.missing-initial-octet",
                "asn1.bit-string.unused-in-non-final-segment",
            ],
        ),
        (
            EXTN_VALUE,
            &[
                "asn1.bit-string.non-zero-padding",
                "asn1.boolean.non-ff-true",
                "asn1.boolean.wrong-length",
                "asn1.string.outside-alphabet",
            ],
        ),
    ];

    /// The ids of the labels of `built` with the paths where they sit.
    fn ids_of(built: &Built) -> Vec<(Path, &'static str)> {
        collect_labels(&built.certificate)
            .into_iter()
            .map(|(path, label)| (path, label.id))
            .collect()
    }

    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn each_new_label_is_reached_within_a_fixed_number_of_seeds() {
        for (id, labels) in REACHED {
            let index = index_of(id);
            if kind_for(index).is_none() {
                continue;
            }
            // A deviation inside an extnValue lands on a BOOLEAN or a BIT
            // STRING about once in 200 cases, so the search runs until it
            // has seen every label, up to a bound.
            let kind = kind_for(index).expect("checked above");
            let pool = KeyPool::new(1);
            let mut missing: std::collections::BTreeSet<&str> = labels.iter().copied().collect();
            for seed in 0..3000 {
                if missing.is_empty() {
                    break;
                }
                let mut tc = TestCase::random(seed, Budget::default());
                let parts = parts_of(&mut tc, &pool, kind);
                if let Ok(built) = build(&mut tc, &pool, kind, &parts, Some(index)) {
                    for (_, label) in ids_of(&built) {
                        missing.remove(label);
                    }
                }
            }
            assert!(missing.is_empty(), "{id} never made {missing:?}");
        }
    }

    /// The facts the reader reports in `der` at the node of `root` at
    /// `path`, if the reader frames a node there. The children of a SET OF
    /// are emitted in the order of their encodings, so the reader finds a
    /// child at its place in that order.
    fn read_at(root: &Node, der: &[u8], path: &Path) -> Option<Vec<&'static str>> {
        let parsed = crate::asn1::parse(der, crate::asn1::Limits::default()).ok()?;
        let mut at = parsed.node(*parsed.roots().first()?)?;
        let mut built = root;
        for &index in &path.0 {
            let Body::Constructed(children) = &built.body else {
                return None;
            };
            let emitted = if built.set_kind == SetKind::SetOf && built.encoding.order == Order::Der
            {
                let encodings: Vec<Vec<u8>> = children
                    .iter()
                    .map(|c| encode(c, &EncodeLimits::default()).expect("encodes"))
                    .collect();
                let padded = |e: &[u8]| {
                    let mut e = e.to_vec();
                    e.resize(encodings.iter().map(Vec::len).max().unwrap_or(0), 0);
                    e
                };
                let mut order: Vec<usize> = (0..children.len()).collect();
                order.sort_by_key(|i| padded(&encodings[*i]));
                order.iter().position(|i| *i == index)?
            } else {
                index
            };
            built = children.get(index)?;
            at = parsed.node(*parsed.children(at).get(emitted)?)?;
        }
        Some(at.facts.iter().map(|f| f.id).collect())
    }

    /// The content labels the reader must report where the tree has them:
    /// every content deviation drawn here is `Bytes` and leaves the
    /// framing DER.
    fn is_content(id: &str) -> bool {
        [
            "asn1.boolean.",
            "asn1.null.",
            "asn1.oid.",
            "asn1.bit-string.",
            "asn1.string.",
            "asn1.time.",
            "asn1.integer.",
        ]
        .iter()
        .any(|prefix| id.starts_with(prefix))
    }

    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn the_reader_reports_the_new_content_labels_where_the_tree_has_them() {
        let mut checked = std::collections::BTreeSet::new();
        for id in [
            "boolean.wrong-length",
            "null.non-empty",
            "oid",
            "string",
            "time",
            "bit-string",
            "constructed-bit.flip",
        ] {
            let index = index_of(id);
            if kind_for(index).is_none() {
                continue;
            }
            for (seed, built, _) in built(index, 200) {
                let der = encode(&built.certificate, &EncodeLimits::default()).expect("encodes");
                for (path, label) in collect_labels(&built.certificate) {
                    let fixed_form = label.id == "asn1.form.wrong-for-type";
                    if label.visibility != Visibility::Bytes
                        || !(is_content(label.id) || fixed_form)
                    {
                        continue;
                    }
                    let read = read_at(&built.certificate, &der, &path);
                    // A primitive type with the constructed bit set has
                    // contents that need not frame, which the reader keeps
                    // as a Raw node without content facts.
                    if fixed_form && read.as_ref().is_none_or(|facts| facts.is_empty()) {
                        continue;
                    }
                    let read = read.unwrap_or_else(|| panic!("{id} seed {seed}: no node"));
                    assert!(
                        read.contains(&label.id),
                        "{id} seed {seed}: {} at {path:?} not read, {read:?}",
                        label.id
                    );
                    checked.insert(label.id);
                }
            }
        }
        for (_, labels) in REACHED.iter().filter(|(id, _)| {
            !matches!(
                *id,
                "length.missing-eoc"
                    | "length.reserved-0xff"
                    | "order.set-of-unsorted"
                    | EXTN_VALUE
            )
        }) {
            for label in labels.iter().filter(|l| {
                kind_for(index_of("null.non-empty")).is_some() || !l.starts_with("asn1.null")
            }) {
                assert!(checked.contains(label), "{label} never checked");
            }
        }
    }

    #[test]
    fn a_deviation_inside_an_extension_value_is_found_inside_the_value() {
        let mut inside = 0;
        for (seed, built, _) in built(index_of(EXTN_VALUE), 200) {
            let labelled: Vec<(Path, Label)> = collect_labels(&built.certificate)
                .into_iter()
                .filter(|(_, l)| is_deviation(l))
                .collect();
            let (path, _) = labelled.first().expect("a label");
            let value = node_at(&built.certificate, path).expect("a node");
            // The extnValue OCTET STRING of an Extension, itself DER, holds
            // every label, as Schema labels.
            assert_eq!((value.tag.class, value.tag.number), (Class::Universal, 4));
            assert_eq!(value.encoding, Default::default(), "seed {seed}");
            assert!(labelled.iter().all(|(p, l)| p == path
                && l.visibility == Visibility::Schema
                && value.content_labels.contains(l)));
            let Body::Primitive(contents) = &value.body else {
                panic!("seed {seed}: a primitive extnValue");
            };
            let Ok(parsed) = crate::asn1::parse(contents, crate::asn1::Limits::default()) else {
                continue;
            };
            let facts: Vec<&str> = parsed
                .nodes()
                .iter()
                .flat_map(|node| node.facts.iter().map(|f| f.id))
                .collect();
            for (_, label) in labelled.iter().filter(|(_, l)| is_content(l.id)) {
                assert!(
                    facts.contains(&label.id),
                    "seed {seed}: {} not inside the value, {facts:?}",
                    label.id
                );
                inside += 1;
            }
        }
        assert!(inside > 15, "{inside}");
    }

    #[test]
    fn no_trailing_element_is_put_inside_an_extension_value() {
        let made = built(index_of(EXTN_VALUE), 300);
        assert!(made.len() > 100, "{}", made.len());
        for (seed, built, _) in made {
            assert!(
                collect_labels(&built.certificate)
                    .iter()
                    .all(|(_, l)| *l != TRAILING_ELEMENT),
                "seed {seed}"
            );
        }
    }

    /// A SAN whose only name is an x400Address, `[3] { SEQUENCE { INTEGER } }`,
    /// which has the shape of the Extensions wrapper.
    fn san_with_an_x400_address() -> Node {
        use crate::asn1::{oid, sequence};
        let value = [0x30, 0x07, 0xa3, 0x05, 0x30, 0x03, 0x02, 0x01, 0x00];
        sequence(vec![oid(&[2, 5, 29, 17]), octet_string(&value)])
    }

    #[test]
    fn an_x400_address_looks_like_the_extensions_wrapper_but_is_not_given_the_deviation() {
        let extension = san_with_an_x400_address();
        let Body::Constructed(children) = &extension.body else {
            panic!("a SEQUENCE");
        };
        let tree = value_tree(children.last().expect("the value")).expect("a value tree");
        let site = Site {
            after_signing: false,
            root: false,
        };
        assert!(
            nodes(&tree)
                .iter()
                .any(|(path, _)| node_at(&tree, path).is_some_and(|n| extensions_wrapper(n, site))),
            "the precondition: an x400Address matches extensions_wrapper"
        );
        let only = Some(index_of("extensions.empty"));
        let offered = |except: &[&str]| {
            pick(
                &mut TestCase::random(0, Budget::default()),
                &tree,
                false,
                only,
                except,
            )
            .is_ok()
        };
        assert!(offered(&[]));
        assert!(!offered(&NOT_INSIDE));
        for seed in 0..100 {
            let mut extension = san_with_an_x400_address();
            let mut tc = TestCase::random(seed, Budget::default());
            if inside_value(&mut extension, &mut tc, &[]).is_ok() {
                assert!(
                    collect_labels(&extension)
                        .iter()
                        .all(|(_, l)| *l != EXTENSIONS_EMPTY),
                    "seed {seed}"
                );
            }
        }
    }

    #[test]
    fn a_deviation_inside_an_extension_value_is_signed_over() {
        let pool = KeyPool::new(1);
        let mut signed = 0;
        for (seed, built, parts) in built(index_of(EXTN_VALUE), 120) {
            let Body::Constructed(children) = &built.certificate.body else {
                panic!("a SEQUENCE");
            };
            let [tbs, _, value] = children.as_slice() else {
                panic!("seed {seed}: three parts");
            };
            if value.content_labels.contains(&SIGNATURE_STALE) {
                continue;
            }
            let octets = signature_octets(value).expect("a signature");
            let tbs = encode(tbs, &EncodeLimits::default()).expect("encodes");
            let signer = pool.signer(KIND, parts.issuer_index).expect("a key");
            assert_eq!(octets, signer.sign(&tbs).expect("signs"), "seed {seed}");
            signed += 1;
        }
        assert!(signed > 20, "{signed}");
    }

    #[test]
    fn the_string_deviations_for_types_names_lack_apply_to_those_types() {
        use crate::asn1::{bmp, universal};
        let fits = |node: &Node| applicable(node, &STRINGS, deviate_string);
        assert!(fits(&bmp(&[0x61])).contains(&StringDeviation::BmpOddLength));
        assert!(fits(&universal(&[0x61])).contains(&StringDeviation::UniversalBadLength));
    }

    #[test]
    fn a_reordered_set_of_is_not_drawn_where_the_order_cannot_change() {
        use crate::asn1::{set_of, utf8};
        let site = Site {
            after_signing: false,
            root: false,
        };
        assert!(sortable_set_of(&set_of(vec![utf8("a"), utf8("b")]), site));
        // Given in the reverse of DER order, the elements are still put
        // out of order.
        let mut given_descending = set_of(vec![utf8("b"), utf8("a")]);
        assert!(sortable_set_of(&given_descending, site));
        assert!(descending_set_of(&mut given_descending));
        assert_eq!(
            check_set_of(&given_descending),
            [crate::asn1::ORDER_SET_OF_UNSORTED]
        );
        let mut three = set_of(vec![utf8("b"), utf8("c"), utf8("a")]);
        descending_set_of(&mut three);
        let Body::Constructed(children) = &three.body else {
            panic!("constructed");
        };
        assert_eq!(children, &[utf8("c"), utf8("b"), utf8("a")]);
        assert!(!sortable_set_of(&set_of(vec![utf8("a"), utf8("a")]), site));
        assert!(!sortable_set_of(&set_of(vec![utf8("a")]), site));
        assert!(!sortable_set_of(
            &crate::asn1::set(vec![utf8("a"), utf8("b")]),
            site
        ));
    }
}
