// SPDX-License-Identifier: Apache-2.0
//! The tolerant TLV reader: [`parse`] frames input into an arena of
//! [`ParsedNode`]s that records how every node was encoded.
//!
//! Anything that can be framed becomes a fact (a [`Label`] on the node);
//! only input that cannot be framed, or that exceeds a [`Limits`] bound,
//! is a [`ParseError`]. Clause numbers refer to ITU-T X.690 (02/2021) and
//! were checked against its text.
//!
//! Facts about framing come from [`Encoding::labels`]; facts about the
//! contents of universal-class nodes come from the checks in `content.rs`,
//! which use the labels of the typed constructors, so every deviation a
//! constructor can apply to a universal node is reported when its bytes are
//! parsed. Implicitly tagged and other non-universal nodes have no content
//! facts: the reader does not know their type.
//!
//! What the reader owes a built tree is split by [`Visibility`]: every
//! `Bytes` label of a built node is among the facts at the node the reader
//! frames at the same place, with these exemptions:
//!
//! - Content labels are owed only by universal-class nodes whose tag shows
//!   the type the labels are about (not an implicit retag to another
//!   universal number), whose constructed bit agrees with the body (else
//!   the reader reinterprets the contents) unless the type's form is fixed,
//!   and which are not [`ParsedKind::Raw`]. Identifier and length labels
//!   are owed at nodes of every class.
//! - A node whose extent the reader cannot reproduce (a declared length
//!   other than the true one, an indefinite length without end-of-contents
//!   or on a primitive body, an empty universal tag 0 inside an indefinite
//!   node, which ends it) owes no content labels, and neither it nor
//!   anything after it among its siblings owes anything beyond its own
//!   identifier and length labels; the same goes for the siblings after an
//!   indefinite node that contains one. The input may then fail to frame.
//! - A [`ParsedKind::Raw`] node was not framed as a node: it owes the
//!   identifier and length labels of the header the reader read before
//!   deciding that (universal tag 0, a tag number beyond `u32`), and none
//!   if it read no header (`00 00` where a TLV was expected, trailing
//!   garbage).
//!
//! `Schema` labels (`asn1.constructed-bit.mismatch`, the order labels,
//! `asn1.default-value-present` and the labels of lying extents) are not
//! decided by the bytes: the reader reports a constructed-bit mismatch where
//! it can see one, but a tree that carries one and reads back without it is
//! not a reader failure. Checkers confirm `Schema` labels where the schema
//! is known. The test helper `uncovered_bytes_labels` enforces all of this.
//!
//! Parsing is iterative: nesting depth costs heap, never call stack.

use std::ops::Range;

use super::content::{
    Form, STRING_WRONG_SEGMENT_TYPE, bit_string_segment, constructed_fact, form_fact,
    is_octet_segmented, needs_joined, primitive_facts, universal_form,
};
use super::encoding::{ConstructedBit, Encoding, Order};
use super::label::{FrameContext, Label, LabelKind, Visibility};
use super::length::LengthForm;
use super::node::{Body, Node, SetKind};
use super::tag::{Class, Tag, TagForm};

const TRAILING_GARBAGE: Label = Label {
    id: "asn1.reader.trailing-garbage",
    clause: &[".duvet/specifications/itu/x690.md#8-1-1-1"],
    kind: LabelKind::InvalidBer,
    visibility: Visibility::Bytes,
};
const UNFRAMED_CONSTRUCTED: Label = Label {
    id: "asn1.reader.unframed-constructed",
    clause: &[
        ".duvet/specifications/itu/x690.md#8-1-2-5",
        ".duvet/specifications/itu/x690.md#8-6-3",
        ".duvet/specifications/itu/x690.md#8-7-3",
    ],
    kind: LabelKind::InvalidBer,
    visibility: Visibility::Bytes,
};
const UNEXPECTED_EOC: Label = Label {
    id: "asn1.reader.unexpected-eoc",
    clause: &[
        ".duvet/specifications/itu/x690.md#8-1-1-2",
        ".duvet/specifications/itu/x690.md#8-1-5",
    ],
    kind: LabelKind::InvalidBer,
    visibility: Visibility::Bytes,
};
// X.690 puts no bound on the tag number; the bound is the model's (`u32`),
// so no rule is broken and there is no clause.
const TAG_NUMBER_OVERFLOW: Label = Label {
    id: "asn1.reader.tag-number-overflow",
    clause: &[],
    kind: LabelKind::Unrepresentable,
    visibility: Visibility::Bytes,
};
/// Universal tag number 0 is reserved (X.680 Table 1; the table sits under
/// 8.6 only in the pypdf conversion that `fetch-specs` makes).
const UNIVERSAL_ZERO_TAG: Label = Label {
    id: "asn1.reader.universal-zero-tag",
    clause: &[".duvet/specifications/itu/x680.md#8-6"],
    kind: LabelKind::InvalidBer,
    visibility: Visibility::Bytes,
};
const TAG_PADDING_OVERFLOW: Label = Label {
    id: "asn1.reader.tag-padding-overflow",
    clause: &[".duvet/specifications/itu/x690.md#8-1-2-4-2"],
    kind: LabelKind::InvalidBer,
    visibility: Visibility::Bytes,
};

/// Resource bounds for [`parse`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Largest input, in octets.
    pub max_input: usize,
    /// Largest number of nodes the arena may hold.
    pub max_nodes: usize,
    /// Deepest nesting: a root is at depth 1.
    pub max_depth: usize,
    /// Most octets a long-form length may use (at most 127 exist).
    pub max_length_octets: usize,
}

impl Default for Limits {
    /// 64 MiB of input, a million nodes, depth 64, and every length
    /// octet count X.690 permits, so that whatever the encoder can emit
    /// parses back.
    fn default() -> Self {
        Limits {
            max_input: 64 * 1024 * 1024,
            max_nodes: 1_000_000,
            max_depth: 64,
            max_length_octets: 127,
        }
    }
}

/// Why [`parse`] failed. `offset` is the position in the input of the
/// identifier octet of the TLV that could not be framed (for
/// [`MissingEndOfContents`](Self::MissingEndOfContents), of the node that
/// lacks its end-of-contents octets).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    /// The input is larger than [`Limits::max_input`].
    #[error("offset 0: input of {len} octets exceeds the limit of {limit}")]
    InputTooLarge {
        /// Input length.
        len: usize,
        /// The limit.
        limit: usize,
    },
    /// The identifier octets end before the tag does (or the input is
    /// empty).
    #[error("offset {offset}: truncated identifier octets")]
    TruncatedIdentifier {
        /// Position of the TLV.
        offset: usize,
    },
    /// The length octets end before the length does.
    #[error("offset {offset}: truncated length octets")]
    TruncatedLength {
        /// Position of the TLV.
        offset: usize,
    },
    /// The declared length exceeds the octets that remain.
    #[error("offset {offset}: declared length {length} exceeds the {available} octets available")]
    LengthPastEnd {
        /// Position of the TLV.
        offset: usize,
        /// Declared length.
        length: u64,
        /// Octets after the length octets.
        available: usize,
    },
    /// The length does not fit in 64 bits, so it exceeds any input.
    #[error("offset {offset}: length does not fit in 64 bits")]
    LengthOverflow {
        /// Position of the TLV.
        offset: usize,
    },
    /// The long-form length uses more octets than
    /// [`Limits::max_length_octets`].
    #[error("offset {offset}: {octets} length octets exceed the limit of {limit}")]
    LengthOctetsLimit {
        /// Position of the TLV.
        offset: usize,
        /// Length octets announced.
        octets: usize,
        /// The limit.
        limit: usize,
    },
    /// An indefinite-length node has no end-of-contents octets before the
    /// end of the enclosing region.
    #[error("offset {offset}: indefinite length without end-of-contents octets")]
    MissingEndOfContents {
        /// Position of the node.
        offset: usize,
    },
    /// Nesting is deeper than [`Limits::max_depth`].
    #[error("offset {offset}: nesting exceeds the depth limit of {limit}")]
    DepthLimit {
        /// Position of the TLV.
        offset: usize,
        /// The limit.
        limit: usize,
    },
    /// More nodes than [`Limits::max_nodes`].
    #[error("offset {offset}: more than {limit} nodes")]
    NodeLimit {
        /// Position of the TLV.
        offset: usize,
        /// The limit.
        limit: usize,
    },
}

impl ParseError {
    /// Position in the input the error refers to.
    pub fn offset(&self) -> usize {
        match self {
            ParseError::InputTooLarge { .. } => 0,
            ParseError::TruncatedIdentifier { offset }
            | ParseError::TruncatedLength { offset }
            | ParseError::LengthPastEnd { offset, .. }
            | ParseError::LengthOverflow { offset }
            | ParseError::LengthOctetsLimit { offset, .. }
            | ParseError::MissingEndOfContents { offset }
            | ParseError::DepthLimit { offset, .. }
            | ParseError::NodeLimit { offset, .. } => *offset,
        }
    }
}

/// What a [`ParsedNode`] holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParsedKind {
    /// Contents octets, taken verbatim ([`ParsedNode::contents`]); also a
    /// constructed node whose contents are not a sequence of TLVs.
    Primitive,
    /// Child nodes ([`Parsed::children`]).
    Constructed,
    /// A span the model cannot hold as a node, kept verbatim: no header,
    /// [`ParsedNode::contents`] is the whole span.
    Raw,
}

/// One node of the arena.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedNode {
    /// Identifier. `constructed` is the bit read. For [`ParsedKind::Raw`]
    /// the tag number is saturated to `u32::MAX` if it did not fit; the
    /// trailing-garbage and unexpected-end-of-contents nodes, which have
    /// no identifier, carry universal class, number 0.
    pub tag: Tag,
    /// What the node holds.
    pub kind: ParsedKind,
    /// Identifier and length octets (empty for [`ParsedKind::Raw`]).
    pub header: Range<usize>,
    /// Contents octets, without end-of-contents octets; the whole span for
    /// [`ParsedKind::Raw`].
    pub contents: Range<usize>,
    /// How the node was framed; `Encoding::default()` is DER.
    pub encoding: Encoding,
    /// Everything notable about the node: its framing labels (those of
    /// [`Encoding::labels`]) first, then content and `asn1.reader.*` facts.
    /// A [`ParsedKind::Raw`] node is the exception: its `asn1.reader.*`
    /// reason comes first, then the framing labels of the header it read,
    /// and all of them count as content facts, because a `Raw` `Node` has
    /// no framing labels of its own and `collect_labels` must list them.
    pub facts: Vec<Label>,
    /// Range in [`Parsed`]'s child table, see [`Parsed::children`].
    pub children: Range<usize>,
    framing_facts: usize,
}

impl ParsedNode {
    /// The facts that are not framing labels (all of them for a
    /// [`ParsedKind::Raw`] node); `to_node` stores them as content labels.
    pub fn content_facts(&self) -> &[Label] {
        self.facts.get(self.framing_facts..).unwrap_or_default()
    }
}

/// What [`Parsed::framing_and_universal_der_verdict`] could say about the
/// input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DerVerdict {
    /// No fact breaks DER and every node was examined.
    Der,
    /// Some fact is valid BER that DER forbids, or is not valid BER.
    NotDer,
    /// No fact breaks DER, but some node is `Raw` because the model cannot
    /// represent it (a tag number beyond `u32`): the octets inside it were
    /// not judged.
    Unjudged,
}

/// The result of [`parse`]: borrowed input plus an arena of nodes in
/// pre-order.
///
/// Children are not contiguous in pre-order, so every list of nodes (the
/// roots and each node's children) is a range of one shared table of node
/// indices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parsed<'a> {
    input: &'a [u8],
    nodes: Vec<ParsedNode>,
    links: Vec<usize>,
    roots: Range<usize>,
}

impl<'a> Parsed<'a> {
    /// The input.
    pub fn input(&self) -> &'a [u8] {
        self.input
    }

    /// All nodes, in pre-order.
    pub fn nodes(&self) -> &[ParsedNode] {
        &self.nodes
    }

    /// The node at arena index `index`.
    pub fn node(&self, index: usize) -> Option<&ParsedNode> {
        self.nodes.get(index)
    }

    /// Arena indices of the top-level nodes, in input order. Several
    /// top-level TLVs are allowed: trailing data is another root.
    pub fn roots(&self) -> &[usize] {
        self.links.get(self.roots.clone()).unwrap_or_default()
    }

    /// Arena indices of the children of `node`, in input order.
    pub fn children(&self, node: &ParsedNode) -> &[usize] {
        self.links.get(node.children.clone()).unwrap_or_default()
    }

    /// The octets of `range` (empty if it is out of bounds, which cannot
    /// happen for a range taken from this value).
    pub fn bytes(&self, range: &Range<usize>) -> &'a [u8] {
        self.input.get(range.clone()).unwrap_or_default()
    }

    /// The input octets of the whole TLV of `node`.
    pub fn tlv_bytes(&self, node: &ParsedNode) -> &'a [u8] {
        self.bytes(&(node.header.start..self.tlv_end(node)))
    }

    /// Offset just past `node`, including end-of-contents octets.
    fn tlv_end(&self, node: &ParsedNode) -> usize {
        match node.kind {
            ParsedKind::Raw => node.contents.end,
            _ if matches!(node.encoding.length, LengthForm::Indefinite { eoc: true }) => {
                node.contents.end + 2
            }
            _ => node.contents.end,
        }
    }

    /// Whether the framing and the universal types the reader recognises
    /// are DER, as a [`DerVerdict`]: [`DerVerdict::NotDer`] if some node
    /// has a fact of kind [`LabelKind::BerNotDer`] or
    /// [`LabelKind::InvalidBer`]; otherwise [`DerVerdict::Unjudged`] if some
    /// node is [`ParsedKind::Raw`] because the model cannot represent it
    /// (a fact of kind [`LabelKind::Unrepresentable`]), since the octets
    /// inside it were not examined; otherwise [`DerVerdict::Der`].
    ///
    /// This does not claim the input is DER, even for `Der`. The reader does
    /// not know the schema, so it cannot see SET and SET OF ordering
    /// ([`check_set`](super::check_set), [`check_set_of`](super::check_set_of)),
    /// DEFAULT values that are present
    /// ([`check_default_absent`](super::check_default_absent)), or the
    /// content of implicitly tagged nodes
    /// ([`check_universal`](super::check_universal)); whoever knows the
    /// schema must run those checkers too.
    pub fn framing_and_universal_der_verdict(&self) -> DerVerdict {
        let mut unjudged = false;
        for node in &self.nodes {
            for fact in &node.facts {
                match fact.kind {
                    LabelKind::BerNotDer | LabelKind::InvalidBer => return DerVerdict::NotDer,
                    LabelKind::Unrepresentable => {
                        unjudged |= node.kind == ParsedKind::Raw;
                    }
                    LabelKind::ValidDer => {}
                }
            }
        }
        if unjudged {
            DerVerdict::Unjudged
        } else {
            DerVerdict::Der
        }
    }

    /// The single top-level node as an owned tree, or `None` if there is
    /// not exactly one root (see [`Self::to_nodes`]).
    pub fn to_node(&self) -> Option<Node> {
        let mut nodes = self.to_nodes();
        if nodes.len() == 1 { nodes.pop() } else { None }
    }

    /// The top-level nodes as owned trees. Encoding them in order and
    /// concatenating reproduces the input byte for byte. Each node's
    /// non-framing facts become its `content_labels`, so
    /// `collect_labels` of each tree lists exactly the facts.
    pub fn to_nodes(&self) -> Vec<Node> {
        // Children follow their parent in pre-order, so building from the
        // back finds every child ready.
        let mut built: Vec<Option<Node>> = Vec::new();
        built.resize_with(self.nodes.len(), || None);
        for (index, parsed) in self.nodes.iter().enumerate().rev() {
            let body = match parsed.kind {
                ParsedKind::Primitive => Body::Primitive(self.bytes(&parsed.contents).to_vec()),
                ParsedKind::Raw => Body::Raw(self.bytes(&parsed.contents).to_vec()),
                ParsedKind::Constructed => Body::Constructed(
                    self.children(parsed)
                        .iter()
                        .filter_map(|child| built.get_mut(*child).and_then(Option::take))
                        .collect(),
                ),
            };
            let node = Node {
                tag: parsed.tag,
                body,
                encoding: parsed.encoding,
                set_kind: SetKind::Plain,
                content_labels: parsed.content_facts().to_vec(),
            };
            if let Some(slot) = built.get_mut(index) {
                *slot = Some(node);
            }
        }
        self.roots()
            .iter()
            .filter_map(|root| built.get_mut(*root).and_then(Option::take))
            .collect()
    }
}

/// Frames `input` into nodes.
///
/// Each top-level TLV is a root. Bytes after the last TLV that cannot be
/// framed become one [`ParsedKind::Raw`] root with the fact
/// `asn1.reader.trailing-garbage`; if not even the first TLV can be framed
/// the input is an error. Inside a definite-length constructed node whose
/// contents are not a sequence of TLVs, the contents are kept as a
/// [`ParsedKind::Primitive`] with the fact `asn1.reader.unframed-constructed`.
///
/// Fixed-form universal types are framed by their type: BOOLEAN, INTEGER,
/// ENUMERATED, NULL, OBJECT IDENTIFIER and RELATIVE-OID are kept verbatim
/// even with the constructed bit set, SEQUENCE and SET are parsed into
/// children even with it clear; the bit read stays in
/// [`Encoding::constructed_bit`], so the mismatch is a fact. Universal tag
/// number 0 becomes a [`ParsedKind::Raw`] node, as does a tag number beyond
/// `u32`; such a node keeps the identifier and length facts of its own
/// header after the fact that explains it, and none for what is inside.
///
/// A primitive node with an indefinite length keeps its contents verbatim;
/// they are scanned as TLVs only to find the end-of-contents octets. If
/// they are not TLVs the end cannot be found and parsing fails, so a built
/// `Body::Primitive` under an indefinite length parses back only if its
/// contents happen to frame.
/// See `docs/design/0002-asn1.md` 4.1 for the full model.
pub fn parse(input: &[u8], limits: Limits) -> Result<Parsed<'_>, ParseError> {
    if input.len() > limits.max_input {
        return Err(ParseError::InputTooLarge {
            len: input.len(),
            limit: limits.max_input,
        });
    }
    if input.is_empty() {
        return Err(ParseError::TruncatedIdentifier { offset: 0 });
    }
    let mut parser = Parser {
        input,
        limits,
        nodes: Vec::new(),
        links: Vec::new(),
        pending: Vec::new(),
        stack: Vec::new(),
        mark: Mark::default(),
    };
    parser.run()?;
    parser.add_content_facts();
    let start = parser.links.len();
    parser.links.append(&mut parser.pending);
    Ok(Parsed {
        input,
        nodes: parser.nodes,
        roots: start..parser.links.len(),
        links: parser.links,
    })
}

/// A failure while framing: either recoverable by treating the enclosing
/// definite-length node's contents as opaque, or final.
enum Fail {
    Framing(ParseError),
    Fatal(ParseError),
}

/// A node being filled with children.
#[derive(Clone, Copy)]
struct Frame {
    node: usize,
    /// End of the contents (definite) or of the enclosing region
    /// (indefinite).
    end: usize,
    definite: bool,
    /// Where this frame's children start in `Parser::pending`.
    pending_start: usize,
    links_len: usize,
    /// Set when the node must become `Raw` once its extent is known.
    raw_fact: Option<Label>,
}

/// Arena state at the start of a root, to roll back to.
#[derive(Clone, Copy, Default)]
struct Mark {
    pos: usize,
    nodes: usize,
    links: usize,
    pending: usize,
}

/// What a walk over the segments of a constructed string found.
#[derive(Default)]
struct Segments {
    /// Contents of the primitive segments, joined, if asked for.
    joined: Vec<u8>,
    /// Primitive segments in order.
    primitives: Vec<usize>,
    /// Constructed segments inside the walked node.
    nested: Vec<usize>,
    /// Some component is not a segment of the right type.
    wrong_type: bool,
}

enum Outcome {
    Normal,
    Unframed,
    Raw(Label),
}

struct Ident {
    tag: Tag,
    form: TagForm,
    end: usize,
    overflow: Option<Label>,
}

struct Len {
    /// `None` for the indefinite form.
    value: Option<u64>,
    form: LengthForm,
    end: usize,
}

/// The form X.690 requires of the universal type of `tag`, if it is fixed;
/// see [`universal_form`].
fn fixed_form(tag: &Tag) -> Option<Form> {
    if tag.class == Class::Universal {
        universal_form(tag.number)
    } else {
        None
    }
}

/// Universal tag number 0 is reserved for the encoding rules, so the model
/// has no node for it; end-of-contents octets are recognised before this
/// is asked.
fn zero_tag_fact(tag: &Tag) -> Option<Label> {
    //~ .duvet/specifications/itu/x680.md#8-6
    //~ type=test
    //% UNIVERSAL 0 Reserved for use by the encoding rules
    (tag.class == Class::Universal && tag.number == 0).then_some(UNIVERSAL_ZERO_TAG)
}

struct Parser<'a> {
    input: &'a [u8],
    limits: Limits,
    nodes: Vec<ParsedNode>,
    links: Vec<usize>,
    /// Completed nodes whose parent (or the root list) is still open.
    pending: Vec<usize>,
    stack: Vec<Frame>,
    mark: Mark,
}

impl Parser<'_> {
    fn byte(&self, pos: usize, limit: usize) -> Option<u8> {
        if pos < limit {
            self.input.get(pos).copied()
        } else {
            None
        }
    }

    fn run(&mut self) -> Result<(), ParseError> {
        let mut pos = 0;
        loop {
            match self.step(&mut pos) {
                Ok(true) => return Ok(()),
                Ok(false) => {}
                Err(Fail::Fatal(error)) => return Err(error),
                Err(Fail::Framing(error)) => self.recover(error, &mut pos)?,
            }
        }
    }

    /// One unit of progress; `true` when the input is consumed.
    fn step(&mut self, pos: &mut usize) -> Result<bool, Fail> {
        let Some(frame) = self.stack.last().copied() else {
            if *pos >= self.input.len() {
                return Ok(true);
            }
            self.mark = Mark {
                pos: *pos,
                nodes: self.nodes.len(),
                links: self.links.len(),
                pending: self.pending.len(),
            };
            self.parse_tlv(pos, self.input.len())?;
            return Ok(false);
        };
        if frame.definite {
            if *pos == frame.end {
                self.stack.pop();
                self.close(frame, *pos, *pos);
            } else {
                self.parse_tlv(pos, frame.end)?;
            }
        } else if self
            .input
            .get(*pos..frame.end)
            .is_some_and(|rest| rest.starts_with(&[0, 0]))
        {
            self.stack.pop();
            self.close(frame, *pos, *pos + 2);
            *pos += 2;
        } else if *pos >= frame.end {
            let offset = self.nodes.get(frame.node).map_or(0, |n| n.header.start);
            return Err(Fail::Framing(ParseError::MissingEndOfContents { offset }));
        } else {
            self.parse_tlv(pos, frame.end)?;
        }
        Ok(false)
    }

    /// Handles a framing failure: the nearest definite-length constructed
    /// ancestor keeps its contents opaque; with none, the rest of the input
    /// is trailing garbage, or an error if there was no earlier root.
    fn recover(&mut self, error: ParseError, pos: &mut usize) -> Result<(), ParseError> {
        if let Some(depth) = self.stack.iter().rposition(|frame| frame.definite) {
            self.stack.truncate(depth + 1);
            let Some(frame) = self.stack.pop() else {
                return Err(error);
            };
            self.nodes.truncate(frame.node + 1);
            self.links.truncate(frame.links_len);
            self.pending.truncate(frame.pending_start);
            let outcome = frame.raw_fact.map_or(Outcome::Unframed, Outcome::Raw);
            self.seal(frame.node, &outcome, frame.end, frame.end);
            self.pending.push(frame.node);
            *pos = frame.end;
            return Ok(());
        }
        let mark = self.mark;
        if mark.pending == 0 {
            return Err(error);
        }
        self.stack.clear();
        self.nodes.truncate(mark.nodes);
        self.links.truncate(mark.links);
        self.pending.truncate(mark.pending);
        let end = self.input.len();
        let index = self
            //~ .duvet/specifications/itu/x690.md#8-1-1-1
            //~ type=test
            //% The encoding of a data value shall consist of four components which shall appear in the following order:
            .alloc_raw(mark.pos, end, TRAILING_GARBAGE)
            .map_err(|fail| match fail {
                Fail::Framing(e) | Fail::Fatal(e) => e,
            })?;
        self.pending.push(index);
        *pos = end;
        Ok(())
    }

    fn check_budget(&self, offset: usize) -> Result<(), Fail> {
        if self.stack.len() >= self.limits.max_depth {
            return Err(Fail::Fatal(ParseError::DepthLimit {
                offset,
                limit: self.limits.max_depth,
            }));
        }
        if self.nodes.len() >= self.limits.max_nodes {
            return Err(Fail::Fatal(ParseError::NodeLimit {
                offset,
                limit: self.limits.max_nodes,
            }));
        }
        Ok(())
    }

    /// Adds a `Raw` node for `start..end` carrying `fact`.
    fn alloc_raw(&mut self, start: usize, end: usize, fact: Label) -> Result<usize, Fail> {
        self.check_budget(start)?;
        self.nodes.push(ParsedNode {
            tag: Tag {
                class: Class::Universal,
                constructed: false,
                number: 0,
            },
            kind: ParsedKind::Raw,
            header: start..start,
            contents: start..end,
            encoding: Encoding::default(),
            facts: vec![fact],
            children: 0..0,
            framing_facts: 0,
        });
        Ok(self.nodes.len() - 1)
    }

    fn parse_tlv(&mut self, pos: &mut usize, limit: usize) -> Result<(), Fail> {
        let start = *pos;
        if self
            .input
            .get(start..limit)
            .is_some_and(|rest| rest.starts_with(&[0, 0]))
        {
            //~ .duvet/specifications/itu/x690.md#8-1-1-2
            //~ type=test
            //% The end-of-contents octets shall not be present unless the value of the length octets requires them to be present
            //~ .duvet/specifications/itu/x690.md#8-1-5
            //~ type=test
            //% The end-of-contents octets shall be present if the length is encoded as specified in 8.1.3.6, otherwise they shall not be present.
            let index = self.alloc_raw(start, start + 2, UNEXPECTED_EOC)?;
            self.pending.push(index);
            *pos = start + 2;
            return Ok(());
        }
        let ident = self.read_ident(start, limit)?;
        let len = self.read_length(start, ident.end, limit)?;
        // Fixed-form universal types are framed by their type, whatever the
        // identifier's constructed bit says; the bit is kept in `Encoding`.
        let framed = match fixed_form(&ident.tag) {
            Some(form) => form == Form::Constructed,
            None => ident.tag.constructed,
        };
        let encoding = Encoding {
            tag_form: ident.form,
            length: len.form,
            constructed_bit: match (ident.tag.constructed, framed) {
                (true, false) => ConstructedBit::Set,
                (false, true) => ConstructedBit::Clear,
                _ => ConstructedBit::FromTag,
            },
            order: if framed { Order::AsGiven } else { Order::Der },
        };
        let raw_fact = ident.overflow.or(zero_tag_fact(&ident.tag));
        self.check_budget(start)?;
        let eoc = match len.value {
            None if !framed => Some(self.find_eoc(len.end, limit, start)?),
            _ => None,
        };
        let index = self.nodes.len();
        self.nodes.push(ParsedNode {
            tag: ident.tag,
            kind: if framed {
                ParsedKind::Constructed
            } else {
                ParsedKind::Primitive
            },
            header: start..len.end,
            contents: len.end..len.end,
            encoding,
            facts: Vec::new(),
            children: 0..0,
            framing_facts: 0,
        });
        match (len.value, eoc) {
            (Some(value), _) => {
                let end = len.end + usize::try_from(value).unwrap_or(0);
                if framed {
                    self.push_frame(index, end, true, raw_fact);
                    *pos = len.end;
                } else {
                    self.seal_primitive(index, raw_fact, end, end);
                    *pos = end;
                }
            }
            (None, Some(eoc)) => {
                self.seal_primitive(index, raw_fact, eoc, eoc + 2);
                *pos = eoc + 2;
            }
            (None, None) => {
                self.push_frame(index, limit, false, raw_fact);
                *pos = len.end;
            }
        }
        Ok(())
    }

    /// Completes a node whose contents run to `contents_end` and are kept
    /// verbatim.
    fn seal_primitive(
        &mut self,
        index: usize,
        raw_fact: Option<Label>,
        contents_end: usize,
        tlv_end: usize,
    ) {
        if let Some(node) = self.nodes.get_mut(index) {
            node.contents.end = contents_end;
        }
        let outcome = raw_fact.map_or(Outcome::Normal, Outcome::Raw);
        self.seal(index, &outcome, contents_end, tlv_end);
        self.pending.push(index);
    }

    /// Position of the end-of-contents octets of an indefinite-length node
    /// whose contents start at `start`, found by skipping the TLVs inside
    /// without storing them: the contents must be TLVs for the end to be
    /// findable, and an indefinite-length TLV inside owns the first
    /// end-of-contents octets after it. Only the length of each inner TLV
    /// is read, so what is inside a definite-length one is not examined.
    fn find_eoc(&self, start: usize, limit: usize, node_offset: usize) -> Result<usize, Fail> {
        let mut pos = start;
        let mut open = 0usize;
        loop {
            if pos >= limit {
                return Err(Fail::Framing(ParseError::MissingEndOfContents {
                    offset: node_offset,
                }));
            }
            if self
                .input
                .get(pos..limit)
                .is_some_and(|rest| rest.starts_with(&[0, 0]))
            {
                if open == 0 {
                    return Ok(pos);
                }
                open -= 1;
                pos += 2;
                continue;
            }
            let ident = self.read_ident(pos, limit)?;
            let len = self.read_length(pos, ident.end, limit)?;
            pos = len.end;
            match len.value {
                None => open += 1,
                Some(value) => pos += usize::try_from(value).unwrap_or(0),
            }
        }
    }

    fn push_frame(&mut self, node: usize, end: usize, definite: bool, raw_fact: Option<Label>) {
        self.stack.push(Frame {
            node,
            end,
            definite,
            pending_start: self.pending.len(),
            links_len: self.links.len(),
            raw_fact,
        });
    }

    fn read_ident(&self, start: usize, limit: usize) -> Result<Ident, Fail> {
        let truncated = || Fail::Framing(ParseError::TruncatedIdentifier { offset: start });
        let first = self.byte(start, limit).ok_or_else(truncated)?;
        let class = match first >> 6 {
            0 => Class::Universal,
            1 => Class::Application,
            2 => Class::ContextSpecific,
            _ => Class::Private,
        };
        let constructed = first & 0x20 != 0;
        let low = u32::from(first & 0x1F);
        let mut tag = Tag {
            class,
            constructed,
            number: low,
        };
        if low != 0x1F {
            return Ok(Ident {
                tag,
                form: TagForm::Minimal,
                end: start + 1,
                overflow: None,
            });
        }
        let mut pos = start + 1;
        let mut padding = 0usize;
        while self.byte(pos, limit) == Some(0x80) {
            padding += 1;
            pos += 1;
        }
        let mut number = 0u32;
        let mut too_big = false;
        loop {
            let octet = self.byte(pos, limit).ok_or_else(truncated)?;
            pos += 1;
            if number > u32::MAX >> 7 {
                too_big = true;
            } else {
                number = (number << 7) | u32::from(octet & 0x7F);
            }
            if octet & 0x80 == 0 {
                break;
            }
        }
        let padding_byte = u8::try_from(padding).ok();
        let overflow = if padding_byte.is_none() {
            //~ .duvet/specifications/itu/x690.md#8-1-2-4-2
            //~ type=test
            //% bits 7 to 1 of the first subsequent octet shall not all be zero.
            Some(TAG_PADDING_OVERFLOW)
        } else if too_big {
            Some(TAG_NUMBER_OVERFLOW)
        } else {
            None
        };
        tag.number = if too_big { u32::MAX } else { number };
        let form = match padding_byte {
            Some(0) if number >= 31 => TagForm::Minimal,
            Some(padding) => TagForm::HighForm { padding },
            None => TagForm::Minimal,
        };
        Ok(Ident {
            tag,
            form,
            end: pos,
            overflow,
        })
    }

    fn read_length(&self, start: usize, pos: usize, limit: usize) -> Result<Len, Fail> {
        let truncated = || Fail::Framing(ParseError::TruncatedLength { offset: start });
        let first = self.byte(pos, limit).ok_or_else(truncated)?;
        let (value, form, end) = if first < 0x80 {
            (u64::from(first), LengthForm::Minimal, pos + 1)
        } else if first == 0x80 {
            return Ok(Len {
                value: None,
                form: LengthForm::Indefinite { eoc: true },
                end: pos + 1,
            });
        } else {
            let count = usize::from(first & 0x7F);
            if count > self.limits.max_length_octets {
                return Err(Fail::Fatal(ParseError::LengthOctetsLimit {
                    offset: start,
                    octets: count,
                    limit: self.limits.max_length_octets,
                }));
            }
            let end = pos + 1 + count;
            if end > limit {
                return Err(truncated());
            }
            let mut value = 0u64;
            for octet in self.input.get(pos + 1..end).unwrap_or_default() {
                if value >> 56 != 0 {
                    return Err(Fail::Framing(ParseError::LengthOverflow { offset: start }));
                }
                value = (value << 8) | u64::from(*octet);
            }
            let needed = usize::try_from(8 - value.leading_zeros() / 8)
                .unwrap_or(8)
                .max(1);
            let form = if value >= 128 && count == needed {
                LengthForm::Minimal
            } else {
                LengthForm::Long {
                    octets: u8::try_from(count).unwrap_or(127),
                }
            };
            (value, form, end)
        };
        let available = limit - end;
        if !usize::try_from(value).is_ok_and(|v| v <= available) {
            return Err(Fail::Framing(ParseError::LengthPastEnd {
                offset: start,
                length: value,
                available,
            }));
        }
        Ok(Len {
            value: Some(value),
            form,
            end,
        })
    }

    /// Completes a frame whose contents ended at `contents_end` and whose
    /// TLV ends at `tlv_end`.
    fn close(&mut self, frame: Frame, contents_end: usize, tlv_end: usize) {
        if let Some(fact) = frame.raw_fact {
            self.nodes.truncate(frame.node + 1);
            self.links.truncate(frame.links_len);
            self.pending.truncate(frame.pending_start);
            self.seal(frame.node, &Outcome::Raw(fact), contents_end, tlv_end);
        } else {
            let first = self.links.len();
            self.links.extend(self.pending.drain(frame.pending_start..));
            let children = first..self.links.len();
            if let Some(node) = self.nodes.get_mut(frame.node) {
                node.children = children;
            }
            self.seal(frame.node, &Outcome::Normal, contents_end, tlv_end);
        }
        self.pending.push(frame.node);
    }

    /// Appends content facts to universal-class nodes once the arena is
    /// final.
    ///
    /// A constructed string's contents are not contiguous, so the rules
    /// that need the whole string run on its segments joined. Its
    /// segments are then marked: they are not strings of their own, and
    /// joining again for nested constructed strings would cost depth times
    /// size. Components that are not segments of the right type are not
    /// marked, so they keep their own facts.
    fn add_content_facts(&mut self) {
        // Reported whatever the body is, so it comes before the cases that
        // skip a node's content.
        for node in &mut self.nodes {
            if node.kind != ParsedKind::Raw
                && let Some(fact) = form_fact(&node.tag, node.tag.constructed)
            {
                node.facts.push(fact);
            }
        }
        let mut inside = vec![false; self.nodes.len()];
        for index in 0..self.nodes.len() {
            let Some(node) = self.nodes.get(index) else {
                continue;
            };
            if node.tag.class != Class::Universal || inside.get(index) != Some(&false) {
                continue;
            }
            let number = node.tag.number;
            let mut segment_facts = Vec::new();
            let extra = match node.kind {
                ParsedKind::Raw => continue,
                // The contents of an indefinite-length primitive are TLVs
                // that only serve to find its end, not a value.
                ParsedKind::Primitive
                    if matches!(node.encoding.length, LengthForm::Indefinite { .. }) =>
                {
                    continue;
                }
                // Constructed contents that are not TLVs: not a value of
                // the type either.
                ParsedKind::Primitive
                    if node.tag.constructed && fixed_form(&node.tag) != Some(Form::Primitive) =>
                {
                    continue;
                }
                ParsedKind::Primitive => primitive_facts(
                    number,
                    self.input.get(node.contents.clone()).unwrap_or_default(),
                ),
                ParsedKind::Constructed => {
                    self.constructed_facts(index, &mut inside, &mut segment_facts)
                }
            };
            if let Some(node) = self.nodes.get_mut(index) {
                node.facts.extend(extra);
            }
            for (segment, label) in segment_facts {
                if let Some(node) = self.nodes.get_mut(segment) {
                    node.facts.push(label);
                }
            }
        }
    }

    /// Facts of a constructed universal node, and facts for its segments
    /// (pushed to `segment_facts` with the segment's arena index).
    fn constructed_facts(
        &self,
        index: usize,
        inside: &mut [bool],
        segment_facts: &mut Vec<(usize, Label)>,
    ) -> Vec<Label> {
        let Some(number) = self.nodes.get(index).map(|node| node.tag.number) else {
            return Vec::new();
        };
        use super::deviation::number as tag_number;
        let bit_string = number == tag_number::BIT_STRING;
        if !bit_string && !is_octet_segmented(number) {
            return Vec::new();
        }
        let segment_number = if bit_string {
            tag_number::BIT_STRING
        } else {
            tag_number::OCTET_STRING
        };
        let join = needs_joined(number);
        let segments = self.segments(index, segment_number, join, inside);
        let mut facts: Vec<Label> = constructed_fact(number).into_iter().collect();
        //~ .duvet/specifications/itu/x690.md#8-6-4-1
        //~ type=test
        //% In this recursive application, each segment is treated as if it were a bitstring value.
        //~ .duvet/specifications/itu/x690.md#8-7-3-2
        //~ type=test
        //% In this recursive application, each segment is treated as if it were an octetstring value.
        //~ .duvet/specifications/itu/x690.md#8-23-3
        //~ type=test
        //% Each character string type shall be encoded as if it had been declared:
        if segments.wrong_type {
            facts.push(STRING_WRONG_SEGMENT_TYPE);
        }
        if join {
            facts.extend(primitive_facts(number, &segments.joined));
        }
        if let Some(label) = constructed_fact(number) {
            segment_facts.extend(segments.nested.iter().map(|nested| (*nested, label)));
        }
        if bit_string {
            for (position, segment) in segments.primitives.iter().enumerate() {
                let contents = self
                    .nodes
                    .get(*segment)
                    .and_then(|node| self.input.get(node.contents.clone()))
                    .unwrap_or_default();
                let last = position + 1 == segments.primitives.len();
                segment_facts.extend(
                    bit_string_segment(contents, last)
                        .into_iter()
                        .map(|label| (*segment, label)),
                );
            }
        }
        facts
    }

    /// Walks the segments of the constructed node `index`, in order. Only
    /// components of universal class and number `segment_number` are
    /// segments; they are marked in `inside`. Anything else is reported
    /// and left alone.
    fn segments(
        &self,
        index: usize,
        segment_number: u32,
        join: bool,
        inside: &mut [bool],
    ) -> Segments {
        let mut segments = Segments::default();
        let mut stack: Vec<usize> = self.children_of(index).iter().rev().copied().collect();
        while let Some(current) = stack.pop() {
            let Some(node) = self.nodes.get(current) else {
                continue;
            };
            let is_segment = node.kind != ParsedKind::Raw
                && node.tag.class == Class::Universal
                && node.tag.number == segment_number;
            if !is_segment {
                segments.wrong_type = true;
                continue;
            }
            if let Some(mark) = inside.get_mut(current) {
                *mark = true;
            }
            match node.kind {
                ParsedKind::Constructed => {
                    segments.nested.push(current);
                    stack.extend(self.children_of(current).iter().rev().copied());
                }
                ParsedKind::Primitive
                    if !node.tag.constructed
                        && !matches!(node.encoding.length, LengthForm::Indefinite { .. }) =>
                {
                    segments.primitives.push(current);
                    if join {
                        let contents = self.input.get(node.contents.clone());
                        segments
                            .joined
                            .extend_from_slice(contents.unwrap_or_default());
                    }
                }
                _ => {}
            }
        }
        segments
    }

    fn children_of(&self, index: usize) -> &[usize] {
        self.nodes
            .get(index)
            .and_then(|node| self.links.get(node.children.clone()))
            .unwrap_or_default()
    }

    /// Fixes the contents extent of a node and computes its facts.
    fn seal(&mut self, index: usize, outcome: &Outcome, contents_end: usize, tlv_end: usize) {
        let Some(node) = self.nodes.get_mut(index) else {
            return;
        };
        match outcome {
            Outcome::Raw(reason) => {
                // The identifier and length octets were read, so the
                // framing faults they show are facts even though the
                // node is kept verbatim. They stay content facts, after
                // the reason: a Raw Node lists no framing labels itself.
                let ctx = FrameContext {
                    tag: node.tag,
                    body_constructed: node.kind == ParsedKind::Constructed,
                    contents_len: u64::try_from(contents_end.saturating_sub(node.header.end))
                        .unwrap_or(u64::MAX),
                };
                let visible = node
                    .encoding
                    .labels(&ctx)
                    .into_iter()
                    .filter(|label| label.visibility == Visibility::Bytes);
                let facts = std::iter::once(*reason).chain(visible).collect();
                let start = node.header.start;
                node.kind = ParsedKind::Raw;
                node.header = start..start;
                node.contents = start..tlv_end;
                node.encoding = Encoding::default();
                node.children = 0..0;
                node.facts = facts;
                node.framing_facts = 0;
                return;
            }
            Outcome::Unframed => {
                node.kind = ParsedKind::Primitive;
                node.encoding.constructed_bit = if node.tag.constructed {
                    ConstructedBit::Set
                } else {
                    ConstructedBit::FromTag
                };
                node.encoding.order = Order::Der;
                node.children = 0..0;
            }
            Outcome::Normal => {}
        }
        node.contents.end = contents_end;
        let ctx = FrameContext {
            tag: node.tag,
            body_constructed: node.kind == ParsedKind::Constructed,
            contents_len: u64::try_from(node.contents.len()).unwrap_or(u64::MAX),
        };
        let mut facts = node.encoding.labels(&ctx);
        node.framing_facts = facts.len();
        //~ .duvet/specifications/itu/x690.md#8-1-2-5
        //~ type=test
        //% Bit 6 shall be set to zero if the encoding is primitive, and shall be set to one if the encoding is constructed.
        //~ .duvet/specifications/itu/x690.md#8-6-3
        //~ type=test
        //% The contents octets for the constructed encoding shall consist of zero, one, or more nested encodings.
        //~ .duvet/specifications/itu/x690.md#8-7-3
        //~ type=test
        //% The contents octets for the constructed encoding shall consist of zero, one, or more encodings.
        if matches!(outcome, Outcome::Unframed) {
            facts.push(UNFRAMED_CONSTRUCTED);
        }
        node.facts = facts;
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::super::encode::layout;
    use super::super::label::CONSTRUCTED_BIT_MISMATCH;
    use super::super::path::{Path, collect_labels, node_at};
    use super::super::{
        BitStringDeviation, BooleanDeviation, CivilTime, EncodeLimits, IntegerDeviation,
        NullDeviation, OidDeviation, StringDeviation, TimeDeviation, bit_string, bit_string_with,
        boolean, boolean_with, deviate_bit_string, deviate_integer, deviate_string, deviate_time,
        encode, explicit, generalized_time, generalized_time_with, ia5, implicit, integer_bytes,
        integer_u64, integer_with, null, null_with, octet_string, oid, oid_with, printable,
        sequence, set, set_of, string_with, utc_time, utc_time_with, utf8,
    };
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        text.split_whitespace()
            .map(|pair| u8::from_str_radix(pair, 16).expect("hex octet"))
            .collect()
    }

    fn enc(node: &Node) -> Vec<u8> {
        encode(node, &EncodeLimits::default()).expect("encodable")
    }

    fn reencode(parsed: &Parsed<'_>) -> Vec<u8> {
        parsed.to_nodes().iter().flat_map(enc).collect()
    }

    fn ids(labels: &[Label]) -> Vec<&'static str> {
        labels.iter().map(|label| label.id).collect()
    }

    fn parse_ok(input: &[u8]) -> Parsed<'_> {
        let parsed = parse(input, Limits::default()).expect("parses");
        check_invariants(&parsed);
        parsed
    }

    /// Pre-order walk listing (path, fact) the way `collect_labels` lists
    /// labels of one root.
    fn expected_labels(parsed: &Parsed<'_>, root: usize) -> Vec<(Vec<usize>, Label)> {
        let mut out = Vec::new();
        let mut stack = vec![(root, Vec::new())];
        while let Some((index, path)) = stack.pop() {
            let node = parsed.node(index).expect("index in arena");
            out.extend(node.facts.iter().map(|fact| (path.clone(), *fact)));
            for (position, child) in parsed.children(node).iter().enumerate().rev() {
                let mut child_path = path.clone();
                child_path.push(position);
                stack.push((*child, child_path));
            }
        }
        out
    }

    /// Properties that hold for every successful parse.
    fn check_invariants(parsed: &Parsed<'_>) {
        let input = parsed.input();
        assert_eq!(reencode(parsed), input, "round trip of {input:02x?}");
        let trees = parsed.to_nodes();
        assert_eq!(trees.len(), parsed.roots().len());
        for ((tree, root), position) in trees.iter().zip(parsed.roots()).zip(0..) {
            let listed: Vec<(Vec<usize>, Label)> = collect_labels(tree)
                .into_iter()
                .map(|(path, label)| (path.0, label))
                .collect();
            assert_eq!(
                listed,
                expected_labels(parsed, *root),
                "labels of root {position} of {input:02x?}"
            );
        }
        let mut covered = 0;
        for &root in parsed.roots() {
            let node = parsed.node(root).expect("root in arena");
            assert_eq!(node.header.start, covered, "roots are contiguous");
            covered = parsed.tlv_bytes(node).len() + node.header.start;
            if node.kind == ParsedKind::Raw {
                covered = node.contents.end;
            }
        }
        assert_eq!(covered, input.len(), "roots cover the input");
        for node in parsed.nodes() {
            assert!(node.header.start <= node.header.end);
            assert!(node.header.end <= node.contents.start || node.kind == ParsedKind::Raw);
            assert!(node.contents.start <= node.contents.end);
            assert!(node.contents.end <= input.len());
            for child in parsed.children(node) {
                let child = parsed.node(*child).expect("child in arena");
                assert!(child.header.start >= node.contents.start);
                assert!(child.contents.end <= node.contents.end);
            }
        }
    }

    /// Facts that come from the framing alone.
    fn framing(node: &ParsedNode) -> Vec<&'static str> {
        ids(node.facts.get(..node.framing_facts).unwrap_or_default())
    }

    fn facts_of(parsed: &Parsed<'_>, root: usize) -> Vec<&'static str> {
        let index = *parsed.roots().get(root).expect("root");
        ids(&parsed.node(index).expect("node").facts)
    }

    fn nested(depth: usize) -> Vec<u8> {
        let mut node = sequence(Vec::new());
        for _ in 1..depth {
            node = sequence(vec![node]);
        }
        enc(&node)
    }

    fn time() -> CivilTime {
        CivilTime {
            year: 2026,
            month: 11,
            day: 21,
            hour: 12,
            minute: 30,
            second: 45,
            nanos: 120_000_000,
        }
    }

    /// Hand-computed and X.690 inputs.
    fn hex_vectors() -> Vec<Vec<u8>> {
        [
            "02 01 05",
            "30 00",
            "30 06 02 01 05 02 01 06",
            "30 80 02 01 05 00 00",
            "30 80 00 00",
            "30 81 03 02 01 05",
            "30 82 00 03 02 01 05",
            "1f 05 01 00",
            "1f 80 80 05 00",
            "1f 1f 00",
            "1f 80 00 00",
            "1f 81 00 00",
            "bf 1f 03 02 01 05",
            "5f 81 00 00",
            "04 80 04 01 aa 00 00",
            "24 80 04 01 aa 04 01 bb 00 00",
            "24 08 04 02 aa bb 04 02 cc dd",
            "22 03 02 01 05",
            "30 02 02 05",
            "30 02 05",
            "30 05 02 01 05 00 00",
            "30 05 30 80 02 01 05",
            "02 01 05 ff ff",
            "02 01 05 02 01 06",
            "02 01 05 00 00 00",
            "1f 90 80 80 80 00 01 aa",
            "3f 90 80 80 80 00 03 02 01 05",
            "3f 90 80 80 80 00 80 02 01 05 00 00",
            "02 ff 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 \
             00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 \
             00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 \
             00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 \
             00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 \
             00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 01 aa",
            "30 1b 02 01 05 06 03 2a 03 04 13 02 68 69 17 0d 32 36 31 31 32 31 31 32 33 30 34 \
             35 5a",
        ]
        .iter()
        .map(|text| hex(text))
        .collect()
    }

    fn der_nodes() -> Vec<Node> {
        let t = time();
        vec![
            boolean(true),
            boolean(false),
            integer_u64(0),
            integer_u64(300),
            integer_bytes(&[0xFF, 0x80]),
            null(),
            oid(&[1, 2, 840, 113_549]),
            bit_string(&[0xAA, 0xF0], 4),
            bit_string(&[], 0),
            octet_string(b"abc"),
            utf8("h\u{e9}llo"),
            printable(b"Example"),
            ia5(b"a@b"),
            utc_time(&t),
            generalized_time(&t),
            sequence(vec![
                integer_u64(1),
                sequence(vec![null()]),
                octet_string(b"x"),
            ]),
            set(vec![integer_u64(2), boolean(true)]),
            set_of(vec![integer_u64(9), integer_u64(1)]),
            explicit(
                super::super::tag::Tag {
                    class: Class::ContextSpecific,
                    constructed: true,
                    number: 3,
                },
                integer_u64(5),
            ),
            implicit(
                super::super::tag::Tag {
                    class: Class::ContextSpecific,
                    constructed: false,
                    number: 2,
                },
                ia5(b"x.example"),
            ),
        ]
    }

    fn deviated_nodes() -> Vec<Node> {
        let t = time();
        let mut nodes = Vec::new();
        let booleans = [
            BooleanDeviation::NonFfTrue(1),
            BooleanDeviation::Empty,
            BooleanDeviation::TwoOctets,
        ];
        nodes.extend(booleans.map(|d| boolean_with(true, d).expect("applies")));
        nodes.extend(
            [
                IntegerDeviation::RedundantLeadingOctet,
                IntegerDeviation::Empty,
            ]
            .map(|d| integer_with(&[0x05], d).expect("applies")),
        );
        nodes.push(integer_with(&[0xFF], IntegerDeviation::RedundantLeadingOctet).expect("ok"));
        nodes.push(null_with(NullDeviation::NonEmpty(7)).expect("applies"));
        nodes.extend(
            [
                OidDeviation::LeadingPadding { subidentifier: 0 },
                OidDeviation::LeadingPadding { subidentifier: 2 },
                OidDeviation::UnterminatedLast,
                OidDeviation::Empty,
            ]
            .map(|d| oid_with(&[1, 2, 840, 113_549], d).expect("applies")),
        );
        nodes.extend([
            bit_string_with(&[0xAA], 3, BitStringDeviation::UnusedOverSeven(9)).expect("ok"),
            bit_string_with(&[0xAA], 3, BitStringDeviation::NonZeroPadding).expect("ok"),
            bit_string_with(&[], 0, BitStringDeviation::UnusedOnEmpty(3)).expect("ok"),
            bit_string_with(
                &[1, 2, 3, 4, 5],
                2,
                BitStringDeviation::Constructed { max_segment: 2 },
            )
            .expect("ok"),
            bit_string_with(&[0xAA], 3, BitStringDeviation::MissingInitialOctet).expect("ok"),
            bit_string_with(
                &[0xFF, 2, 3, 4, 5],
                2,
                BitStringDeviation::UnusedInNonFinalSegment {
                    max_segment: 2,
                    unused: 3,
                },
            )
            .expect("ok"),
        ]);
        let strings = [
            (utf8("abc"), StringDeviation::Constructed { max_segment: 2 }),
            (
                octet_string(b"abcde"),
                StringDeviation::Constructed { max_segment: 2 },
            ),
            (utf8("abc"), StringDeviation::Utf8Overlong),
            (utf8("abc"), StringDeviation::Utf8Surrogate),
            (utf8("abc"), StringDeviation::Utf8Invalid),
            (super::super::bmp(&[0x61]), StringDeviation::BmpOddLength),
            (
                super::super::universal(&[0x61]),
                StringDeviation::UniversalBadLength,
            ),
            (printable(b"abc"), StringDeviation::OutsideAlphabet),
            (ia5(b"abc"), StringDeviation::OutsideAlphabet),
            (
                super::super::numeric(b"123"),
                StringDeviation::OutsideAlphabet,
            ),
            (
                super::super::visible(b"abc"),
                StringDeviation::OutsideAlphabet,
            ),
            (printable(b"abc"), StringDeviation::EmbeddedNul),
            (
                printable(b"abc"),
                StringDeviation::WrongSegmentType { max_segment: 2 },
            ),
            (
                utf8("abc"),
                StringDeviation::WrongSegmentType { max_segment: 1 },
            ),
        ];
        nodes.extend(
            strings
                .into_iter()
                .map(|(node, d)| string_with(node, d).expect("applies")),
        );
        let utc = [
            TimeDeviation::MissingSeconds,
            TimeDeviation::OffsetInsteadOfZ,
            TimeDeviation::NoZone,
            TimeDeviation::LowercaseZ,
            TimeDeviation::UtcFraction,
            TimeDeviation::Hour24,
            TimeDeviation::Second60,
            TimeDeviation::Malformed,
        ];
        nodes.extend(utc.map(|d| utc_time_with(&t, d).expect("applies")));
        let generalized = [
            TimeDeviation::MissingSeconds,
            TimeDeviation::OffsetInsteadOfZ,
            TimeDeviation::NoZone,
            TimeDeviation::LowercaseZ,
            TimeDeviation::TrailingFractionZero,
            TimeDeviation::CommaSeparator,
            TimeDeviation::Hour24,
            TimeDeviation::Malformed,
        ];
        nodes.extend(generalized.map(|d| generalized_time_with(&t, d).expect("applies")));
        nodes
    }

    fn built_nodes() -> Vec<Node> {
        let mut nodes = der_nodes();
        nodes.extend(deviated_nodes());
        nodes
    }

    /// Every framing value applied to a primitive and to a constructed
    /// node.
    fn framed_nodes() -> Vec<Node> {
        let mut out = Vec::new();
        let tag_forms = [
            TagForm::Minimal,
            TagForm::HighForm { padding: 0 },
            TagForm::HighForm { padding: 1 },
            TagForm::HighForm { padding: 3 },
        ];
        let lengths = [
            LengthForm::Minimal,
            LengthForm::Long { octets: 1 },
            LengthForm::Long { octets: 2 },
            LengthForm::Long { octets: 9 },
            LengthForm::Long { octets: 127 },
            LengthForm::Indefinite { eoc: true },
            LengthForm::Indefinite { eoc: false },
            LengthForm::Declared(0),
            LengthForm::Declared(200),
        ];
        let bits = [
            ConstructedBit::FromTag,
            ConstructedBit::Set,
            ConstructedBit::Clear,
        ];
        for tag_form in tag_forms {
            for length in lengths {
                for constructed_bit in bits {
                    let encoding = Encoding {
                        tag_form,
                        length,
                        constructed_bit,
                        order: Order::AsGiven,
                    };
                    for base in [
                        integer_u64(300),
                        sequence(vec![integer_u64(1), octet_string(&[7; 130])]),
                    ] {
                        let mut node = base;
                        node.encoding = encoding;
                        out.push(node);
                    }
                }
            }
        }
        out
    }

    fn corpus() -> Vec<Vec<u8>> {
        let mut out = hex_vectors();
        out.extend(built_nodes().iter().map(enc));
        out.extend(framed_nodes().iter().map(enc));
        let all = sequence(built_nodes());
        out.push(enc(&all));
        out.push(nested(10));
        out
    }

    #[test]
    fn der_verdict_separates_der_from_not_der_and_unjudged() {
        let verdict = |text: &str| parse_ok(&hex(text)).framing_and_universal_der_verdict();
        assert_eq!(verdict("30 06 02 01 05 01 01 ff"), DerVerdict::Der);
        // BerNotDer: BOOLEAN true as 01, long-form length.
        assert_eq!(verdict("01 01 01"), DerVerdict::NotDer);
        assert_eq!(verdict("30 81 03 02 01 05"), DerVerdict::NotDer);
        // InvalidBer: empty INTEGER, trailing garbage.
        assert_eq!(verdict("02 00"), DerVerdict::NotDer);
        assert_eq!(verdict("02 01 05 ff"), DerVerdict::NotDer);
        // A fact deep in the tree counts.
        assert_eq!(verdict("30 05 30 03 01 01 01"), DerVerdict::NotDer);
        // Ordering is out of the reader's sight.
        assert_eq!(verdict("31 06 02 01 02 02 01 01"), DerVerdict::Der);
    }

    #[test]
    fn der_verdict_is_unjudged_for_a_huge_tag_number_that_is_valid_der() {
        let verdict = |text: &str| parse_ok(&hex(text)).framing_and_universal_der_verdict();
        assert_eq!(verdict("df 90 80 80 80 00 00"), DerVerdict::Unjudged);
        assert_eq!(
            verdict("30 08 df 90 80 80 80 00 01 aa"),
            DerVerdict::Unjudged
        );
        // A fact elsewhere still decides.
        assert_eq!(
            verdict("30 0b df 90 80 80 80 00 01 aa 01 01 01"),
            DerVerdict::NotDer
        );
    }

    #[test]
    fn der_verdict_does_not_trust_invalid_ber_hidden_in_an_overflow_node() {
        let verdict = |text: &str| parse_ok(&hex(text)).framing_and_universal_der_verdict();
        // Visible padding (8.1.2.4.2 c) in the overflowing tag itself.
        let input = hex("df 80 90 80 80 80 00 00");
        let parsed = parse_ok(&input);
        assert_eq!(
            ids(&parsed.node(0).expect("raw").facts),
            ["asn1.reader.tag-number-overflow", "asn1.tag.leading-0x80"]
        );
        assert_eq!(
            parsed.framing_and_universal_der_verdict(),
            DerVerdict::NotDer
        );
        // The node's own length octets were read: non-minimal, so not DER.
        assert_eq!(verdict("df 90 80 80 80 00 81 01 00"), DerVerdict::NotDer);
        // Not examined: what is inside the Raw span.
        assert_eq!(
            verdict("df 90 80 80 80 00 03 81 01 00"),
            DerVerdict::Unjudged
        );
        assert_eq!(
            verdict("ff 90 80 80 80 00 03 01 01 01"),
            DerVerdict::Unjudged
        );
    }

    #[test]
    fn parses_a_sequence_into_a_pre_order_arena() {
        let input = hex("30 06 02 01 05 04 01 aa");
        let parsed = parse_ok(&input);
        assert_eq!(parsed.roots(), [0]);
        let root = parsed.node(0).expect("root");
        assert_eq!(root.kind, ParsedKind::Constructed);
        assert_eq!(root.header, 0..2);
        assert_eq!(root.contents, 2..8);
        assert_eq!(parsed.children(root), [1, 2]);
        let integer = parsed.node(1).expect("integer");
        assert_eq!(integer.tag.number, 2);
        assert_eq!(integer.header, 2..4);
        assert_eq!(parsed.bytes(&integer.contents), [5]);
        assert!(parsed.nodes().iter().all(|n| n.facts.is_empty()));
        assert_eq!(parsed.to_node().map(|n| enc(&n)), Some(input));
    }

    #[test]
    fn der_built_trees_parse_without_facts() {
        for node in der_nodes().iter() {
            assert_bytes_labels_covered(node);
            let input = enc(node);
            let parsed = parse_ok(&input);
            assert!(
                parsed.nodes().iter().all(|n| n.facts.is_empty()),
                "{input:02x?}"
            );
            assert!(collect_labels(&parsed.to_node().expect("one root")).is_empty());
        }
    }

    #[test]
    fn short_long_forms_are_read_as_encodings() {
        let cases: [(&str, LengthForm, &[&str]); 5] = [
            ("02 01 05", LengthForm::Minimal, &[]),
            (
                "02 81 01 05",
                LengthForm::Long { octets: 1 },
                &["asn1.length.long-form-short"],
            ),
            (
                "02 82 00 01 05",
                LengthForm::Long { octets: 2 },
                &["asn1.length.long-form-short"],
            ),
            ("04 81 80", LengthForm::Minimal, &[]),
            (
                "04 82 00 80",
                LengthForm::Long { octets: 2 },
                &["asn1.length.non-minimal"],
            ),
        ];
        for (text, form, expected) in cases {
            let mut input = hex(text);
            if text.starts_with("04") {
                input.extend([0xAB; 128]);
            }
            let parsed = parse_ok(&input);
            let node = parsed.node(0).expect("node");
            assert_eq!(node.encoding.length, form, "{text}");
            assert_eq!(framing(node), expected, "{text}");
        }
    }

    #[test]
    fn reserved_length_octet_is_a_fact() {
        let mut input = vec![0x02, 0xFF];
        input.extend([0; 126]);
        input.extend([0x01, 0xAA]);
        let parsed = parse_ok(&input);
        let node = parsed.node(0).expect("node");
        assert_eq!(node.encoding.length, LengthForm::Long { octets: 127 });
        assert_eq!(
            framing(node),
            ["asn1.length.long-form-short", "asn1.length.reserved-0xff"]
        );
    }

    #[test]
    fn high_tag_forms_are_read_as_encodings() {
        let cases: [(&str, u32, TagForm, &[&str]); 6] = [
            (
                "1f 05 01 00",
                5,
                TagForm::HighForm { padding: 0 },
                &["asn1.tag.high-form-low-number"],
            ),
            (
                "1f 80 80 05 00",
                5,
                TagForm::HighForm { padding: 2 },
                &["asn1.tag.high-form-low-number", "asn1.tag.leading-0x80"],
            ),
            ("1f 1f 00", 31, TagForm::Minimal, &[]),
            (
                "1f 80 1f 00",
                31,
                TagForm::HighForm { padding: 1 },
                &["asn1.tag.leading-0x80"],
            ),
            ("1f 81 00 00", 128, TagForm::Minimal, &[]),
            (
                "5f 00 00",
                0,
                TagForm::HighForm { padding: 0 },
                &["asn1.tag.high-form-low-number", "asn1.tag.leading-0x80"],
            ),
        ];
        for (text, number, form, expected) in cases {
            let input = hex(text);
            let parsed = parse_ok(&input);
            let node = parsed.node(0).expect("node");
            assert_eq!(node.tag.number, number, "{text}");
            assert_eq!(node.encoding.tag_form, form, "{text}");
            assert_eq!(framing(node), expected, "{text}");
        }
    }

    #[test]
    fn tag_classes_and_constructed_bit_are_read() {
        let input = hex("bf 1f 03 02 01 05");
        let parsed = parse_ok(&input);
        let node = parsed.node(0).expect("node");
        assert_eq!(node.tag.class, Class::ContextSpecific);
        assert!(node.tag.constructed);
        assert_eq!(node.tag.number, 31);
        for (byte, class) in [
            (0x41, Class::Application),
            (0x81, Class::ContextSpecific),
            (0xC1, Class::Private),
            (0x01, Class::Universal),
        ] {
            let input = [byte, 0x00];
            let parsed = parse_ok(&input);
            assert_eq!(parsed.node(0).expect("node").tag.class, class);
        }
    }

    #[test]
    fn indefinite_constructed_node_keeps_its_end_of_contents() {
        let input = hex("30 80 02 01 05 00 00");
        let parsed = parse_ok(&input);
        let node = parsed.node(0).expect("node");
        assert_eq!(node.encoding.length, LengthForm::Indefinite { eoc: true });
        assert_eq!(node.contents, 2..5);
        assert_eq!(framing(node), ["asn1.length.indefinite"]);
        assert_eq!(parsed.tlv_bytes(node), input);
    }

    #[test]
    fn indefinite_primitive_keeps_its_contents_verbatim() {
        let input = hex("04 80 04 01 aa 00 00");
        let parsed = parse_ok(&input);
        let node = parsed.node(0).expect("node");
        assert_eq!(node.kind, ParsedKind::Primitive);
        assert!(!node.tag.constructed);
        assert_eq!(node.encoding.constructed_bit, ConstructedBit::FromTag);
        assert_eq!(node.encoding.length, LengthForm::Indefinite { eoc: true });
        assert_eq!(ids(&node.facts), ["asn1.length.indefinite-primitive"]);
        assert_eq!(parsed.bytes(&node.contents), hex("04 01 aa"));
        assert_eq!(parsed.nodes().len(), 1);
        assert_eq!(parsed.tlv_bytes(node), input);
    }

    #[test]
    fn indefinite_primitive_end_skips_nested_end_of_contents() {
        let input = hex("04 80 24 80 00 00 02 01 05 00 00 aa");
        let parsed = parse_ok(&input);
        let node = parsed.node(0).expect("node");
        assert_eq!(parsed.bytes(&node.contents), hex("24 80 00 00 02 01 05"));
        assert_eq!(parsed.roots().len(), 2);
        assert_eq!(facts_of(&parsed, 1), ["asn1.reader.trailing-garbage"]);
        // A definite-length TLV inside is skipped by length, not examined.
        let input = hex("04 80 04 02 00 00 00 00");
        let parsed = parse_ok(&input);
        let node = parsed.node(0).expect("node");
        assert_eq!(parsed.bytes(&node.contents), hex("04 02 00 00"));
    }

    #[test]
    fn indefinite_primitive_contents_must_frame_as_tlvs() {
        // A built `Body::Primitive` under an indefinite length whose
        // contents are not TLVs has no findable end: the reader reports
        // what it cannot frame (here, the lone octet after `41 00`).
        let input = hex("04 80 41 00 00");
        assert_eq!(
            parse(&input, Limits::default()),
            Err(ParseError::TruncatedLength { offset: 4 })
        );
        let mut node = octet_string(&[0x41]);
        node.encoding.length = LengthForm::Indefinite { eoc: true };
        assert_eq!(enc(&node), input);
        let input = hex("04 80 04 01 aa");
        assert_eq!(
            parse(&input, Limits::default()),
            Err(ParseError::MissingEndOfContents { offset: 0 })
        );
    }

    #[test]
    fn indefinite_primitive_with_constructed_bit_set_keeps_its_contents() {
        let input = hex("22 80 02 01 05 00 00");
        let parsed = parse_ok(&input);
        let node = parsed.node(0).expect("node");
        assert_eq!(node.kind, ParsedKind::Primitive);
        assert_eq!(node.encoding.constructed_bit, ConstructedBit::Set);
        assert_eq!(parsed.bytes(&node.contents), hex("02 01 05"));
        assert_eq!(
            ids(&node.facts),
            [
                "asn1.constructed-bit.mismatch",
                "asn1.length.indefinite",
                "asn1.form.wrong-for-type"
            ]
        );
    }

    #[test]
    fn indefinite_primitive_sequence_is_framed_as_children() {
        let input = hex("10 80 02 01 05 00 00");
        let parsed = parse_ok(&input);
        let node = parsed.node(0).expect("node");
        assert_eq!(node.kind, ParsedKind::Constructed);
        assert_eq!(node.encoding.constructed_bit, ConstructedBit::Clear);
        assert_eq!(
            framing(node),
            [
                "asn1.constructed-bit.mismatch",
                "asn1.length.indefinite-primitive"
            ]
        );
        assert_eq!(parsed.children(node).len(), 1);
    }

    #[test]
    fn fixed_form_primitive_types_with_the_constructed_bit_stay_opaque() {
        let form = "asn1.form.wrong-for-type";
        let cases: [(&str, &str, &[&str]); 6] = [
            (
                "21 03 01 01 ff",
                "01 01 ff",
                &[form, "asn1.boolean.wrong-length"],
            ),
            ("22 02 05 00", "05 00", &[form]),
            ("25 00", "", &[form]),
            ("26 00", "", &[form, "asn1.oid.empty"]),
            ("2a 03 02 01 05", "02 01 05", &[form]),
            ("2d 03 02 01 05", "02 01 05", &[form]),
        ];
        for (text, contents, content_facts) in cases {
            let input = hex(text);
            let parsed = parse_ok(&input);
            assert_eq!(parsed.nodes().len(), 1, "{text}");
            let node = parsed.node(0).expect("node");
            assert_eq!(node.kind, ParsedKind::Primitive, "{text}");
            assert_eq!(node.encoding.constructed_bit, ConstructedBit::Set, "{text}");
            assert_eq!(parsed.bytes(&node.contents), hex(contents), "{text}");
            assert_eq!(framing(node), ["asn1.constructed-bit.mismatch"], "{text}");
            assert_eq!(ids(node.content_facts()), content_facts, "{text}");
        }
    }

    #[test]
    fn real_the_iri_types_and_the_time_types_are_fixed_primitive() {
        let form = "asn1.form.wrong-for-type";
        for number in [9_u8, 14, 31, 32, 33, 34, 35, 36] {
            let (primitive, constructed) = if number < 31 {
                (
                    format!("{number:02x} 00"),
                    format!("{:02x} 00", 0x20 | number),
                )
            } else {
                (format!("1f {number:02x} 00"), format!("3f {number:02x} 00"))
            };
            let input = hex(&primitive);
            assert!(
                !facts_of(&parse_ok(&input), 0).contains(&form),
                "{primitive}"
            );
            let input = hex(&constructed);
            assert!(
                facts_of(&parse_ok(&input), 0).contains(&form),
                "{constructed}"
            );
        }
    }

    #[test]
    fn sequence_of_and_set_of_share_the_constructed_rule() {
        let form = "asn1.form.wrong-for-type";
        for (text, wrong) in [
            ("30 00", false),
            ("31 00", false),
            ("10 00", true),
            ("11 00", true),
        ] {
            let input = hex(text);
            assert_eq!(
                facts_of(&parse_ok(&input), 0).contains(&form),
                wrong,
                "{text}"
            );
        }
    }

    #[test]
    fn fixed_form_types_in_their_form_have_no_wrong_form_fact() {
        for text in [
            "01 01 ff", "02 01 05", "0a 01 00", "05 00", "06 01 2a", "30 00", "31 00",
        ] {
            let input = hex(text);
            let parsed = parse_ok(&input);
            assert!(
                !facts_of(&parsed, 0).contains(&"asn1.form.wrong-for-type"),
                "{text}"
            );
        }
    }

    #[test]
    fn primitive_sequence_and_set_are_framed_as_children_when_they_can_be() {
        for (text, children) in [("10 00", 0), ("11 00", 0), ("10 03 02 01 05", 1)] {
            let input = hex(text);
            let parsed = parse_ok(&input);
            let node = parsed.node(0).expect("node");
            assert_eq!(node.kind, ParsedKind::Constructed, "{text}");
            assert!(!node.tag.constructed, "{text}");
            assert_eq!(node.encoding.constructed_bit, ConstructedBit::Clear);
            assert_eq!(framing(node), ["asn1.constructed-bit.mismatch"], "{text}");
            assert_eq!(
                ids(node.content_facts()),
                ["asn1.form.wrong-for-type"],
                "{text}"
            );
            assert_eq!(parsed.children(node).len(), children, "{text}");
        }
        let input = hex("10 02 02 05");
        let parsed = parse_ok(&input);
        let node = parsed.node(0).expect("node");
        assert_eq!(node.kind, ParsedKind::Primitive);
        assert_eq!(node.encoding.constructed_bit, ConstructedBit::FromTag);
        assert_eq!(
            ids(&node.facts),
            [
                "asn1.reader.unframed-constructed",
                "asn1.form.wrong-for-type"
            ]
        );
        assert_eq!(parsed.bytes(&node.contents), [0x02, 0x05]);
    }

    #[test]
    fn fixed_form_types_with_the_wrong_bit_round_trip_with_their_labels() {
        let mut empty_sequence = sequence(Vec::new());
        empty_sequence.encoding.constructed_bit = ConstructedBit::Clear;
        let mut integer = integer_u64(1280);
        integer.encoding.constructed_bit = ConstructedBit::Set;
        let mut nothing = null();
        nothing.encoding.constructed_bit = ConstructedBit::Set;
        for (node, expected) in [
            (empty_sequence, "10 00"),
            (integer, "22 02 05 00"),
            (nothing, "25 00"),
        ] {
            let input = enc(&node);
            assert_eq!(input, hex(expected));
            assert_bytes_labels_covered(&node);
            let parsed = parse_ok(&input);
            let found = expected_labels(&parsed, 0);
            let built = collect_labels(&node);
            assert_eq!(built.len(), 1);
            assert_eq!(built[0].1.id, "asn1.constructed-bit.mismatch");
            assert!(found.contains(&(built[0].0.0.clone(), built[0].1)));
        }
        for text in ["21 03 01 01 ff", "26 00", "10 03 02 01 05"] {
            let input = hex(text);
            let parsed = parse_ok(&input);
            assert!(facts_of(&parsed, 0).contains(&"asn1.constructed-bit.mismatch"));
        }
    }

    #[test]
    fn universal_tag_zero_is_raw() {
        const ZERO: &str = "asn1.reader.universal-zero-tag";
        let cases: [(&str, &[&str]); 9] = [
            ("00 01 aa", &[ZERO]),
            ("20 00", &[ZERO]),
            ("00 81 00", &[ZERO, "asn1.length.long-form-short"]),
            (
                "1f 00 01 aa",
                &[
                    ZERO,
                    "asn1.tag.high-form-low-number",
                    "asn1.tag.leading-0x80",
                ],
            ),
            (
                "1f 80 00 81 00",
                &[
                    ZERO,
                    "asn1.tag.high-form-low-number",
                    "asn1.tag.leading-0x80",
                    "asn1.length.long-form-short",
                ],
            ),
            ("20 02 02 05", &[ZERO]),
            ("20 80 02 01 05 00 00", &[ZERO, "asn1.length.indefinite"]),
            (
                "00 80 02 01 05 00 00",
                &[ZERO, "asn1.length.indefinite-primitive"],
            ),
            ("00 80 00 00", &[ZERO, "asn1.length.indefinite-primitive"]),
        ];
        for (text, expected) in cases {
            let input = hex(text);
            let parsed = parse_ok(&input);
            assert_eq!(parsed.nodes().len(), 1, "{text}");
            let node = parsed.node(0).expect("node");
            assert_eq!(node.kind, ParsedKind::Raw, "{text}");
            assert_eq!(ids(&node.facts), expected, "{text}");
            assert_eq!(parsed.bytes(&node.contents), input, "{text}");
        }
        let input = hex("30 05 00 01 aa 05 00");
        let parsed = parse_ok(&input);
        assert_eq!(parsed.node(1).expect("raw").kind, ParsedKind::Raw);
        assert_eq!(parsed.node(2).expect("null").kind, ParsedKind::Primitive);
        let input = hex("00 00");
        assert_eq!(
            facts_of(&parse_ok(&input), 0),
            ["asn1.reader.unexpected-eoc"]
        );
    }

    #[test]
    fn tag_number_overflow_is_unrepresentable_not_invalid() {
        assert_eq!(TAG_NUMBER_OVERFLOW.kind, LabelKind::Unrepresentable);
        assert!(TAG_NUMBER_OVERFLOW.clause.is_empty());
        assert_eq!(TAG_PADDING_OVERFLOW.kind, LabelKind::InvalidBer);
    }

    #[test]
    fn constructed_contents_that_do_not_frame_stay_opaque() {
        let input = hex("30 02 02 05");
        let parsed = parse_ok(&input);
        let node = parsed.node(0).expect("node");
        assert_eq!(node.kind, ParsedKind::Primitive);
        assert_eq!(node.encoding.constructed_bit, ConstructedBit::Set);
        assert_eq!(
            ids(&node.facts),
            [
                "asn1.constructed-bit.mismatch",
                "asn1.reader.unframed-constructed"
            ]
        );
        assert_eq!(parsed.bytes(&node.contents), [0x02, 0x05]);
        assert_eq!(parsed.nodes().len(), 1);
    }

    #[test]
    fn unframed_inner_node_does_not_affect_its_parent() {
        let input = hex("30 06 30 02 02 05 05 00");
        let parsed = parse_ok(&input);
        assert_eq!(parsed.nodes().len(), 3);
        assert!(parsed.node(0).expect("root").facts.is_empty());
        assert!(
            parsed
                .node(1)
                .expect("inner")
                .facts
                .iter()
                .any(|f| f.id == "asn1.reader.unframed-constructed")
        );
    }

    #[test]
    fn missing_end_of_contents_in_a_definite_parent_makes_the_parent_opaque() {
        let input = hex("30 05 30 80 02 01 05");
        let parsed = parse_ok(&input);
        assert_eq!(parsed.nodes().len(), 1);
        assert!(facts_of(&parsed, 0).contains(&"asn1.reader.unframed-constructed"));
    }

    #[test]
    fn several_roots_and_trailing_garbage() {
        let input = hex("02 01 05 02 01 06");
        let parsed = parse_ok(&input);
        assert_eq!(parsed.roots(), [0, 1]);
        assert!(parsed.to_node().is_none());
        assert_eq!(parsed.to_nodes().len(), 2);

        let input = hex("02 01 05 ff ff");
        let parsed = parse_ok(&input);
        assert_eq!(parsed.roots().len(), 2);
        let garbage = parsed.node(1).expect("garbage");
        assert_eq!(garbage.kind, ParsedKind::Raw);
        assert_eq!(parsed.bytes(&garbage.contents), [0xFF, 0xFF]);
        assert_eq!(facts_of(&parsed, 1), ["asn1.reader.trailing-garbage"]);

        let input = hex("02 01 05 02 05 aa");
        let parsed = parse_ok(&input);
        assert_eq!(facts_of(&parsed, 1), ["asn1.reader.trailing-garbage"]);
        assert_eq!(parsed.bytes(&parsed.node(1).expect("n").contents).len(), 3);
    }

    #[test]
    fn end_of_contents_in_a_definite_context_is_raw() {
        let input = hex("30 05 02 01 05 00 00");
        let parsed = parse_ok(&input);
        let raw = parsed.node(2).expect("raw");
        assert_eq!(raw.kind, ParsedKind::Raw);
        assert_eq!(ids(&raw.facts), ["asn1.reader.unexpected-eoc"]);
        let input = hex("00 00");
        let parsed = parse_ok(&input);
        assert_eq!(facts_of(&parsed, 0), ["asn1.reader.unexpected-eoc"]);
    }

    #[test]
    fn tag_number_beyond_u32_is_raw() {
        let cases: [(&str, &[&str]); 5] = [
            ("1f 90 80 80 80 00 01 aa", &[]),
            ("3f 90 80 80 80 00 03 02 01 05", &[]),
            (
                "3f 90 80 80 80 00 80 02 01 05 00 00",
                &["asn1.length.indefinite"],
            ),
            ("1f 80 90 80 80 80 00 01 aa", &["asn1.tag.leading-0x80"]),
            (
                "1f 90 80 80 80 00 81 01 aa",
                &["asn1.length.long-form-short"],
            ),
        ];
        for (text, framing) in cases {
            let input = hex(text);
            let parsed = parse_ok(&input);
            assert_eq!(parsed.nodes().len(), 1, "{text}");
            let node = parsed.node(0).expect("node");
            assert_eq!(node.kind, ParsedKind::Raw);
            let mut expected = vec!["asn1.reader.tag-number-overflow"];
            expected.extend(framing);
            assert_eq!(ids(&node.facts), expected, "{text}");
            assert_eq!(parsed.bytes(&node.contents), input);
        }
        let input = hex("1f 8f ff ff ff 7f 01 aa");
        let parsed = parse_ok(&input);
        assert_eq!(parsed.node(0).expect("node").tag.number, u32::MAX);
        assert!(parsed.node(0).expect("node").facts.is_empty());
    }

    #[test]
    fn tag_padding_beyond_255_is_raw() {
        let mut input = vec![0x1F];
        input.extend([0x80; 256]);
        input.extend([0x05, 0x01, 0xAA]);
        let parsed = parse_ok(&input);
        assert_eq!(facts_of(&parsed, 0), ["asn1.reader.tag-padding-overflow"]);
        let mut input = vec![0x1F];
        input.extend([0x80; 255]);
        input.extend([0x05, 0x01, 0xAA]);
        let parsed = parse_ok(&input);
        let node = parsed.node(0).expect("node");
        assert_eq!(node.encoding.tag_form, TagForm::HighForm { padding: 255 });
    }

    #[test]
    fn nested_raw_inside_constructed_keeps_siblings() {
        let input = hex("30 0b 1f 90 80 80 80 00 01 aa 02 01 05");
        let parsed = parse_ok(&input);
        assert_eq!(parsed.nodes().len(), 3);
        assert_eq!(parsed.node(1).expect("raw").kind, ParsedKind::Raw);
    }

    #[test]
    fn errors_carry_offsets() {
        let cases: [(&str, ParseError); 8] = [
            ("", ParseError::TruncatedIdentifier { offset: 0 }),
            ("1f 81", ParseError::TruncatedIdentifier { offset: 0 }),
            ("02", ParseError::TruncatedLength { offset: 0 }),
            ("02 82 01", ParseError::TruncatedLength { offset: 0 }),
            (
                "02 05 aa",
                ParseError::LengthPastEnd {
                    offset: 0,
                    length: 5,
                    available: 1,
                },
            ),
            (
                "02 88 ff ff ff ff ff ff ff ff aa",
                ParseError::LengthPastEnd {
                    offset: 0,
                    length: u64::MAX,
                    available: 1,
                },
            ),
            (
                "02 89 01 00 00 00 00 00 00 00 00 aa",
                ParseError::LengthOverflow { offset: 0 },
            ),
            (
                "30 80 02 01 05",
                ParseError::MissingEndOfContents { offset: 0 },
            ),
        ];
        for (text, expected) in cases {
            let input = hex(text);
            let error = parse(&input, Limits::default()).expect_err(text);
            assert_eq!(error, expected, "{text}");
        }
        let input = hex("02 01 05 30 80 02 01 05");
        assert!(
            parse(&input, Limits::default()).is_ok(),
            "a failing later root is trailing garbage"
        );
        let input = hex("30 80 30 80 00 00");
        assert_eq!(
            parse(&input, Limits::default()),
            Err(ParseError::MissingEndOfContents { offset: 0 })
        );
    }

    #[test]
    fn length_octet_limit_is_enforced() {
        let limits = Limits {
            max_length_octets: 2,
            ..Limits::default()
        };
        let input = hex("02 83 00 00 01 aa");
        assert_eq!(
            parse(&input, limits),
            Err(ParseError::LengthOctetsLimit {
                offset: 0,
                octets: 3,
                limit: 2
            })
        );
        assert!(parse(&hex("02 82 00 01 aa"), limits).is_ok());
        let mut huge = vec![0x02, 0xFF];
        huge.extend([0xFF; 127]);
        assert!(matches!(
            parse(&huge, Limits::default()),
            Err(ParseError::LengthOverflow { .. })
        ));
    }

    #[test]
    fn depth_limit_applies_at_and_beyond_the_limit() {
        for depth in [1, 63, 64] {
            let input = nested(depth);
            assert!(parse(&input, Limits::default()).is_ok(), "depth {depth}");
        }
        for depth in [65, 66, 1000] {
            let input = nested(depth);
            let error = parse(&input, Limits::default()).expect_err("too deep");
            assert!(
                matches!(error, ParseError::DepthLimit { limit: 64, .. }),
                "depth {depth}"
            );
        }
        let leaf_below_limit = {
            let mut node = integer_u64(1);
            for _ in 0..64 {
                node = sequence(vec![node]);
            }
            enc(&node)
        };
        assert!(matches!(
            parse(&leaf_below_limit, Limits::default()),
            Err(ParseError::DepthLimit { .. })
        ));
    }

    #[test]
    fn very_deep_input_does_not_overflow_the_stack() {
        let depth = 200_000;
        let input = nested(depth);
        let limits = Limits {
            max_depth: depth,
            ..Limits::default()
        };
        let parsed = parse(&input, limits).expect("parses");
        assert_eq!(parsed.nodes().len(), depth);
        let tree = parsed.to_node().expect("one root");
        assert_eq!(enc(&tree), input);
        assert!(collect_labels(&tree).is_empty());
        assert!(matches!(
            parse(&input, Limits::default()),
            Err(ParseError::DepthLimit { .. })
        ));
    }

    #[test]
    fn node_limit_counts_every_node() {
        let input = hex("30 09 02 01 01 02 01 02 02 01 03");
        let at = Limits {
            max_nodes: 4,
            ..Limits::default()
        };
        assert!(parse(&input, at).is_ok());
        let below = Limits {
            max_nodes: 3,
            ..Limits::default()
        };
        assert!(matches!(
            parse(&input, below),
            Err(ParseError::NodeLimit { limit: 3, .. })
        ));
        let garbage = hex("02 01 05 ff");
        assert!(matches!(
            parse(
                &garbage,
                Limits {
                    max_nodes: 1,
                    ..Limits::default()
                }
            ),
            Err(ParseError::NodeLimit { .. })
        ));
    }

    #[test]
    fn node_limit_is_not_hidden_by_opaque_contents() {
        let input = hex("30 0b 02 01 01 02 01 02 02 01 03 02 05");
        let limits = Limits {
            max_nodes: 2,
            ..Limits::default()
        };
        assert!(matches!(
            parse(&input, limits),
            Err(ParseError::NodeLimit { .. })
        ));
    }

    #[test]
    fn input_size_limit_is_enforced() {
        let limits = Limits {
            max_input: 2,
            ..Limits::default()
        };
        assert_eq!(
            parse(&hex("02 01 05"), limits),
            Err(ParseError::InputTooLarge { len: 3, limit: 2 })
        );
        assert!(parse(&hex("05 00"), limits).is_ok());
    }

    #[test]
    fn errors_have_offsets_and_messages() {
        for text in ["02 05 aa", "02 82 01", "30 80", "1f 81"] {
            let input = hex(text);
            let error = parse(&input, Limits::default()).expect_err("fails");
            assert!(error.offset() < input.len(), "{text}");
            let message = error.to_string();
            assert!(message.starts_with(&format!("offset {}:", error.offset())));
            assert!(!message.ends_with('.'));
        }
    }

    #[test]
    fn every_golden_input_round_trips() {
        let corpus = corpus();
        assert!(corpus.len() > 200, "{}", corpus.len());
        let mut parsed_ok = 0;
        for input in &corpus {
            if let Ok(parsed) = parse(input, Limits::default()) {
                check_invariants(&parsed);
                parsed_ok += 1;
            }
        }
        assert!(parsed_ok > 150, "{parsed_ok}");
    }

    #[test]
    fn framing_values_parse_back_with_their_labels() {
        let mut checked = 0;
        for node in framed_nodes() {
            checked += 1;
            assert_bytes_labels_covered(&node);
        }
        assert!(checked > 80, "{checked}");
    }

    #[test]
    fn truncation_at_every_offset_never_breaks_the_invariants() {
        for input in corpus() {
            for cut in 0..input.len() {
                let prefix = input.get(..cut).expect("in range");
                if let Ok(parsed) = parse(prefix, Limits::default()) {
                    check_invariants(&parsed);
                }
            }
        }
    }

    #[test]
    fn truncated_definite_input_is_an_error_or_a_fact() {
        let input = hex("30 06 02 01 05 02 01 06");
        for cut in 0..input.len() {
            let prefix = input.get(..cut).expect("in range");
            match parse(prefix, Limits::default()) {
                Err(error) => assert!(error.offset() <= cut),
                Ok(parsed) => panic!("{cut}: parsed {:?}", parsed.nodes().len()),
            }
        }
    }

    #[test]
    fn single_octet_mutations_never_break_the_invariants() {
        let values = [0x00, 0x01, 0x1F, 0x30, 0x7F, 0x80, 0x81, 0xFF];
        for input in hex_vectors()
            .into_iter()
            .chain(built_nodes().iter().take(30).map(enc))
        {
            for position in 0..input.len() {
                for value in values {
                    let mut mutated = input.clone();
                    if let Some(slot) = mutated.get_mut(position) {
                        *slot = value;
                    }
                    if let Ok(parsed) = parse(&mutated, Limits::default()) {
                        check_invariants(&parsed);
                    }
                }
            }
        }
    }

    #[test]
    fn pseudo_random_inputs_never_break_the_invariants() {
        let mut state = 0x9E37_79B9_7F4A_7C15_u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..20_000 {
            let len = usize::try_from(next() % 40).expect("small");
            let input: Vec<u8> = (0..len)
                .map(|_| {
                    let r = next();
                    match r % 4 {
                        0 => 0x00,
                        1 => 0x30,
                        2 => 0x80,
                        _ => r.to_be_bytes()[3],
                    }
                })
                .collect();
            if let Ok(parsed) = parse(&input, Limits::default()) {
                check_invariants(&parsed);
            }
        }
    }

    /// Violations of the invariant that the helper reports itself, as
    /// labels of a pseudo-namespace so that they travel with the library's
    /// labels in the result of `uncovered_bytes_labels`.
    const fn violation(id: &'static str) -> Label {
        Label {
            id,
            clause: &[],
            kind: LabelKind::InvalidBer,
            visibility: Visibility::Bytes,
        }
    }

    /// The reader returned `Raw` where a node was built, and no fact says why.
    const RAW_WITHOUT_REASON: Label = violation("test.raw-without-reason");
    /// The reader frames a node as something other than a constructed node
    /// with the built children, with nothing to explain it.
    const SHAPE_CHANGED: Label = violation("test.shape-changed");
    /// The input does not parse, and no extent-breaking node precedes the
    /// failure.
    const PARSE_ERROR_BEFORE_BREAK: Label = violation("test.parse-error-before-break");

    /// Why the reader may keep a span as `Raw`. Anything else is a node
    /// the reader should have framed.
    const RAW_REASONS: [&str; 5] = [
        "asn1.reader.universal-zero-tag",
        "asn1.reader.tag-number-overflow",
        "asn1.reader.tag-padding-overflow",
        "asn1.reader.unexpected-eoc",
        "asn1.reader.trailing-garbage",
    ];
    /// The reasons whose span has no identifier and length octets of its
    /// own to read: `00 00` where a TLV was expected, and bytes that could
    /// not be framed.
    const RAW_WITHOUT_HEADER: [&str; 2] =
        ["asn1.reader.unexpected-eoc", "asn1.reader.trailing-garbage"];

    /// Whether a read-side `Raw` with reason `id` can stand for a built
    /// node. Only the zero tag and end-of-contents readings fit a node
    /// whose tag is universal 0; the others (an overflowing tag number,
    /// padding, unframeable trailing bytes) cannot come from a built node
    /// that the probe visits.
    fn raw_reason_applies(id: &str, zero_tag: bool) -> bool {
        zero_tag
            && [
                "asn1.reader.universal-zero-tag",
                "asn1.reader.unexpected-eoc",
            ]
            .contains(&id)
    }

    /// Where the extent of the built tree is not what the reader frames
    /// from its bytes.
    struct Survey {
        /// Nodes that break the extent, with the offset of their TLV in the
        /// emitted bytes. A node breaks it if its declared length is not
        /// the true one, if it is indefinite without end-of-contents or
        /// primitive with contents that do not scan as TLVs ending exactly
        /// at its end (the reader finds the end of an indefinite node by
        /// scanning TLVs), or if it is a child of an indefinite node and emits `00 00`, which
        /// the reader takes for the end of its parent.
        breakers: BTreeMap<Vec<usize>, usize>,
        /// Nodes whose damage reaches what follows them: a breaker, and
        /// every indefinite ancestor of one (it ends where the reader
        /// finds an end-of-contents, not where it was built).
        damaged: BTreeSet<Vec<usize>>,
        /// Nodes with a breaker in their subtree, themselves included. The
        /// reader may fail to frame them, or frame them as opaque bytes.
        /// Also primitive indefinite nodes whose contents do frame: the
        /// reader keeps the extent but does not read their contents as a
        /// value.
        below: BTreeSet<Vec<usize>>,
        /// Offsets of the indefinite ancestors of breakers: an
        /// end-of-contents missing for one of them is reported at its
        /// offset, before the breaker.
        open: BTreeSet<usize>,
    }

    /// Whether `contents` scan as whole TLVs, so that an end-of-contents
    /// octet pair after them is where the reader's scan for the end of an
    /// indefinite node stops (`Parser::find_eoc`).
    fn frames_to_end(contents: &[u8]) -> bool {
        let mut at = 0usize;
        let mut open = 0usize;
        loop {
            if at == contents.len() {
                return open == 0;
            }
            let Some(&ident) = contents.get(at) else {
                return false;
            };
            if contents
                .get(at..)
                .is_some_and(|rest| rest.starts_with(&[0, 0]))
            {
                if open == 0 {
                    return false;
                }
                open -= 1;
                at += 2;
                continue;
            }
            at += 1;
            if ident & 0x1F == 0x1F {
                loop {
                    let Some(&octet) = contents.get(at) else {
                        return false;
                    };
                    at += 1;
                    if octet & 0x80 == 0 {
                        break;
                    }
                }
            }
            let Some(&first) = contents.get(at) else {
                return false;
            };
            at += 1;
            let value = match first {
                0x80 => {
                    open += 1;
                    continue;
                }
                0x00..=0x7F => usize::from(first),
                _ => {
                    let mut value = 0usize;
                    for _ in 0..first & 0x7F {
                        let Some(&octet) = contents.get(at) else {
                            return false;
                        };
                        at += 1;
                        value = value.saturating_mul(256).saturating_add(usize::from(octet));
                    }
                    value
                }
            };
            at = at.saturating_add(value);
            if at > contents.len() {
                return false;
            }
        }
    }

    fn survey(root: &Node) -> Survey {
        let mut breakers = BTreeMap::new();
        let mut values_unread = Vec::new();
        let mut offsets = BTreeMap::new();
        let mut stack = vec![(root, Vec::new(), 0usize, false)];
        while let Some((node, path, offset, parent_indefinite)) = stack.pop() {
            offsets.insert(path.clone(), offset);
            let layout = layout(node).expect("sizes");
            let raw = matches!(node.body, Body::Raw(_));
            let indefinite = !raw && matches!(node.encoding.length, LengthForm::Indefinite { .. });
            let lies = !raw
                && match node.encoding.length {
                    LengthForm::Declared(n) => n != layout.contents_len(0),
                    LengthForm::Indefinite { eoc } => !eoc,
                    _ => false,
                };
            let primitive_indefinite =
                indefinite && matches!(&node.body, Body::Primitive(bytes) if !frames_to_end(bytes));
            if indefinite && matches!(node.body, Body::Primitive(_)) {
                values_unread.push(path.clone());
            }
            let ends_parent =
                parent_indefinite && layout.write_subtree(node, 0).starts_with(&[0, 0]);
            if lies || primitive_indefinite || ends_parent {
                breakers.insert(path.clone(), offset);
            }
            let Body::Constructed(children) = &node.body else {
                continue;
            };
            let contents = layout.contents_len(0);
            let mut at = offset
                + node.encoding.identifier_len(&node.tag)
                + node.encoding.length_len(contents);
            for (child, index) in layout.emitted_children(node) {
                let given = children
                    .iter()
                    .position(|c| std::ptr::eq(c, child))
                    .expect("an emitted child is a child");
                stack.push((child, [path.as_slice(), &[given]].concat(), at, indefinite));
                at += layout.write_subtree(child, index).len();
            }
        }
        let mut survey = Survey {
            breakers,
            damaged: BTreeSet::new(),
            below: BTreeSet::new(),
            open: BTreeSet::new(),
        };
        survey.below.extend(values_unread);
        for path in survey.breakers.keys() {
            survey.damaged.insert(path.clone());
            survey.below.insert(path.clone());
            let mut spreads = true;
            for len in (0..path.len()).rev() {
                let ancestor = path.get(..len).expect("a prefix").to_vec();
                let indefinite = node_at(root, &Path(ancestor.clone()))
                    .is_some_and(|n| matches!(n.encoding.length, LengthForm::Indefinite { .. }));
                spreads &= indefinite;
                if spreads {
                    survey.damaged.insert(ancestor.clone());
                    if let Some(offset) = offsets.get(&ancestor) {
                        survey.open.insert(*offset);
                    }
                }
                survey.below.insert(ancestor);
            }
        }
        survey
    }

    /// Whether `id` is a content label that a node with universal tag
    /// `number` can carry. An implicit retag to a universal number keeps
    /// the labels of the inner type but shows another type in the bytes,
    /// so a node whose number does not fit its labels is not demanded to
    /// show them. A retag within a family (PrintableString as IA5String)
    /// is not told apart; the constructors build none.
    fn content_label_fits(number: u32, id: &str) -> bool {
        use super::super::deviation::number as n;
        let strings = [
            n::OCTET_STRING,
            n::UTF8_STRING,
            n::NUMERIC_STRING,
            n::PRINTABLE_STRING,
            n::TELETEX_STRING,
            n::IA5_STRING,
            n::VISIBLE_STRING,
            n::UNIVERSAL_STRING,
            n::BMP_STRING,
        ];
        let times = [n::UTC_TIME, n::GENERALIZED_TIME];
        match id.split('.').nth(1) {
            Some("boolean") => number == n::BOOLEAN,
            Some("integer") => [n::INTEGER, n::ENUMERATED].contains(&number),
            Some("null") => number == n::NULL,
            Some("oid") => [n::OBJECT_IDENTIFIER, n::RELATIVE_OID].contains(&number),
            Some("bit-string") => number == n::BIT_STRING,
            Some("time") => times.contains(&number),
            // A constructed time is a string of segments as well.
            Some("string") => strings.contains(&number) || times.contains(&number),
            _ => true,
        }
    }

    /// The `Visibility::Bytes` labels of `node` that the reader does not
    /// report at the same node when it parses `input`, the emitted bytes
    /// of `node`, together with the violations of the invariant that are
    /// not labels (`test.*`).
    fn uncovered_bytes_labels(node: &Node, input: &[u8]) -> Vec<(Vec<usize>, Label)> {
        let survey = survey(node);
        match parse(input, Limits::default()) {
            Ok(parsed) => {
                check_invariants(&parsed);
                uncovered_in(node, &survey, &parsed)
            }
            Err(error) => {
                let first = survey.breakers.values().min();
                let ends_a_node = matches!(error, ParseError::MissingEndOfContents { .. })
                    && survey.open.contains(&error.offset());
                if first.is_some_and(|first| error.offset() >= *first) || ends_a_node {
                    Vec::new()
                } else {
                    vec![(Vec::new(), PARSE_ERROR_BEFORE_BREAK)]
                }
            }
        }
    }

    /// What the reader owes `node`, whose emitted bytes it parsed into
    /// `parsed`. Every `Bytes` label of a node is demanded at the node that
    /// the reader frames at the same place, with these exemptions:
    ///
    /// - A node the reader returns as `Raw` owes its identifier and length
    ///   labels only if it read an identifier and length (the reasons in
    ///   `RAW_WITHOUT_HEADER` have none), and no content labels. A `Raw`
    ///   without one of the `RAW_REASONS` that fits the built node
    ///   (`raw_reason_applies`) is a violation.
    /// - Content labels are owed only by nodes of universal class whose
    ///   tag fits the label (`content_label_fits`), whose constructed bit
    ///   agrees with the body (or whose type has a fixed form that the
    ///   reader frames the same way), and with no extent-breaking node in
    ///   their subtree (see `Survey`): otherwise the reader reinterprets the
    ///   contents, or cannot frame them.
    /// - Below an extent-breaking node nothing is demanded. Among the
    ///   children of a node, the children before the first damaged one (see
    ///   `Survey::damaged`) are checked, and that one for its own identifier
    ///   and length; the rest are not.
    /// - A node whose constructed bit disagrees with its body and whose type
    ///   has no fixed form that the reader applies, or whose
    ///   subtree breaks an extent and was kept as opaque contents
    ///   (`asn1.reader.unframed-constructed`), may read back with another
    ///   shape; any other change of shape is a violation.
    fn uncovered_in(node: &Node, survey: &Survey, parsed: &Parsed<'_>) -> Vec<(Vec<usize>, Label)> {
        let root = *parsed.roots().first().expect("a parse has a root");
        let found = expected_labels(parsed, root);
        let mut missing = Vec::new();
        let mut stack = vec![(node, Vec::new(), Vec::new(), root)];
        while let Some((built, path, read_path, index)) = stack.pop() {
            let read = parsed.node(index).expect("index in arena");
            if matches!(built.body, Body::Raw(_)) {
                continue;
            }
            let layout = layout(built).expect("sizes");
            let constructed = matches!(built.body, Body::Constructed(_));
            let framing = built.encoding.labels(&FrameContext {
                tag: built.tag,
                body_constructed: constructed,
                contents_len: layout.contents_len(0),
            });
            let mismatch = framing.iter().any(|l| l.id == CONSTRUCTED_BIT_MISMATCH.id);
            // The reader frames fixed-form types by their type, so a clear
            // bit on a SEQUENCE changes neither shape nor content.
            let form_agrees = !mismatch
                || fixed_form(&built.tag)
                    == Some(if constructed {
                        Form::Constructed
                    } else {
                        Form::Primitive
                    });
            let zero_tag = built.tag.class == Class::Universal && built.tag.number == 0;
            let mut owed: Vec<Label> = framing.into_iter().collect();
            if read.kind == ParsedKind::Raw {
                match read.facts.iter().find(|f| RAW_REASONS.contains(&f.id)) {
                    Some(reason) if raw_reason_applies(reason.id, zero_tag) => {
                        if RAW_WITHOUT_HEADER.contains(&reason.id) {
                            owed.clear();
                        }
                    }
                    _ => missing.push((path.clone(), RAW_WITHOUT_REASON)),
                }
            } else if built.tag.class == Class::Universal
                && !survey.below.contains(&path)
                && form_agrees
            {
                owed.extend(
                    built
                        .content_labels
                        .iter()
                        .filter(|label| content_label_fits(built.tag.number, label.id)),
                );
            }
            for label in owed {
                if label.visibility == Visibility::Bytes
                    && !found.contains(&(read_path.clone(), label))
                {
                    missing.push((path.clone(), label));
                }
            }
            let Body::Constructed(children) = &built.body else {
                continue;
            };
            if read.kind == ParsedKind::Raw || survey.breakers.contains_key(&path) {
                continue;
            }
            let emitted = layout.emitted_children(built);
            let given = |child: &Node| {
                children
                    .iter()
                    .position(|c| std::ptr::eq(c, child))
                    .expect("an emitted child is a child")
            };
            let child_path = |child: &Node| [path.as_slice(), &[given(child)]].concat();
            let stop = emitted
                .iter()
                .position(|(child, _)| survey.damaged.contains(&child_path(child)));
            let read_children = parsed.children(read);
            let owed_children = stop.map_or(emitted.len(), |stop| stop + 1);
            let shaped = read.kind == ParsedKind::Constructed
                && match stop {
                    None => read_children.len() == emitted.len(),
                    Some(stop) => read_children.len() >= stop,
                };
            if !shaped {
                let opaque = survey.below.contains(&path)
                    && read.kind == ParsedKind::Primitive
                    && read.facts.iter().any(|f| f.id == UNFRAMED_CONSTRUCTED.id);
                if form_agrees && !opaque {
                    missing.push((path.clone(), SHAPE_CHANGED));
                }
                continue;
            }
            for (position, (child, _)) in emitted.iter().take(owed_children).enumerate() {
                let Some(read_child) = read_children.get(position) else {
                    continue;
                };
                let mut read_child_path = read_path.clone();
                read_child_path.push(position);
                stack.push((*child, child_path(child), read_child_path, *read_child));
            }
        }
        missing
    }

    /// Invariant of design 0002 5: every `Visibility::Bytes` label of a
    /// built tree at a node whose universal type is visible in the
    /// emitted bytes is among the reader's facts at the same node.
    /// `Schema` labels are not demanded, so trees that are DER on their
    /// face but carry them pass. See `uncovered_in` for the exemptions.
    fn assert_bytes_labels_covered(node: &Node) {
        let input = enc(node);
        let missing = uncovered_bytes_labels(node, &input);
        assert!(
            missing.is_empty(),
            "{:?} missing for {input:02x?}",
            missing.iter().map(|(_, l)| l.id).collect::<Vec<_>>()
        );
    }

    /// An INTEGER whose own framing carries a tag and a length label, as a
    /// sibling that the reader must still be checked on.
    fn labelled_integer() -> Node {
        let mut node = integer_u64(1);
        node.encoding.tag_form = TagForm::HighForm { padding: 1 };
        node.encoding.length = LengthForm::Long { octets: 1 };
        node
    }

    /// The node at the root, inside a SEQUENCE, an indefinite-length
    /// SEQUENCE, a SET, a SET OF, an EXPLICIT tag, and two SEQUENCEs deep,
    /// each time with siblings before and after where the parent allows,
    /// and with labelled siblings on both sides.
    fn in_every_position(subject: &Node) -> Vec<Node> {
        let context = Tag {
            class: Class::ContextSpecific,
            constructed: true,
            number: 3,
        };
        let mut indefinite = sequence(vec![integer_u64(1), subject.clone(), null()]);
        indefinite.encoding.length = LengthForm::Indefinite { eoc: true };
        let mut labelled_indefinite = sequence(vec![
            labelled_integer(),
            subject.clone(),
            labelled_integer(),
        ]);
        labelled_indefinite.encoding.length = LengthForm::Indefinite { eoc: true };
        vec![
            subject.clone(),
            sequence(vec![integer_u64(1), subject.clone(), null()]),
            indefinite,
            set(vec![integer_u64(1), subject.clone()]),
            set_of(vec![integer_u64(1), subject.clone()]),
            explicit(context, subject.clone()),
            sequence(vec![
                integer_u64(1),
                sequence(vec![null(), subject.clone(), integer_u64(2)]),
                boolean(true),
            ]),
            sequence(vec![
                labelled_integer(),
                subject.clone(),
                labelled_integer(),
            ]),
            labelled_indefinite,
        ]
    }

    /// Trees for the probe: every content deviation, an OCTET STRING long
    /// enough for non-minimal length forms, and a universal tag-0 node that
    /// emits `00 00`, as the subject of `in_every_position`.
    fn probe_subjects() -> Vec<Node> {
        let mut subjects = deviated_nodes();
        subjects.push(octet_string(&[7; 130]));
        subjects.push(Node::new(
            Tag {
                class: Class::Universal,
                constructed: false,
                number: 0,
            },
            Body::Primitive(Vec::new()),
        ));
        // Segments that carry facts of their own, which the reader reports
        // at the segment.
        let mut segmented = bit_string(&[1, 2], 0);
        segmented.tag.constructed = true;
        segmented.body = Body::Constructed(vec![
            bit_string(&[1], 0),
            bit_string_with(&[0xAA], 3, BitStringDeviation::UnusedOverSeven(9)).expect("ok"),
        ]);
        subjects.push(segmented);
        subjects
    }

    #[test]
    #[ignore = "slow (1 s or more); `cargo xtask ci --full` runs it"]
    fn every_content_deviation_in_every_framing_and_position_is_reported() {
        let tag_forms = [
            TagForm::Minimal,
            TagForm::HighForm { padding: 0 },
            TagForm::HighForm { padding: 1 },
            TagForm::HighForm { padding: 3 },
        ];
        let bits = [
            ConstructedBit::FromTag,
            ConstructedBit::Set,
            ConstructedBit::Clear,
        ];
        let mut checked = 0;
        let mut failures = Vec::new();
        for subject in probe_subjects() {
            let true_len = layout(&subject).expect("sizes").contents_len(0);
            let lengths = [
                LengthForm::Minimal,
                LengthForm::Long { octets: 1 },
                LengthForm::Long { octets: 2 },
                LengthForm::Long { octets: 9 },
                LengthForm::Long { octets: 127 },
                LengthForm::Indefinite { eoc: true },
                LengthForm::Indefinite { eoc: false },
                LengthForm::Declared(0),
                LengthForm::Declared(200),
                LengthForm::Declared(true_len),
            ];
            for tag_form in tag_forms {
                for length in lengths {
                    for constructed_bit in bits {
                        let mut framed = subject.clone();
                        framed.encoding = Encoding {
                            tag_form,
                            length,
                            constructed_bit,
                            order: Order::Der,
                        };
                        for tree in in_every_position(&framed) {
                            checked += 1;
                            let input = enc(&tree);
                            let missing = uncovered_bytes_labels(&tree, &input);
                            if !missing.is_empty() && failures.len() < 10 {
                                let ids: Vec<_> = missing.iter().map(|(_, l)| l.id).collect();
                                failures.push(format!("{ids:?} for {input:02x?}"));
                            }
                        }
                    }
                }
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
        assert!(checked > 45_000, "{checked}");
    }

    /// Content facts of one TLV with the given identifier octet.
    fn content(tag: u8, contents: &[u8]) -> Vec<&'static str> {
        let mut input = vec![tag, u8::try_from(contents.len()).expect("short")];
        input.extend_from_slice(contents);
        let parsed = parse_ok(&input);
        ids(parsed.node(0).expect("node").content_facts())
    }

    #[test]
    fn every_deviation_variant_is_reported_with_its_label() {
        let nodes = deviated_nodes();
        let mut all = std::collections::BTreeSet::new();
        for node in &nodes {
            let labels = collect_labels(node);
            assert!(!labels.is_empty());
            all.extend(labels.iter().map(|(_, label)| label.id));
            assert_bytes_labels_covered(node);
        }
        assert_eq!(all.len(), 34, "{all:?}");
    }

    #[test]
    fn deviations_inside_a_tree_are_reported_at_their_path() {
        let tree = sequence(vec![
            integer_u64(1),
            sequence(vec![
                boolean_with(true, BooleanDeviation::NonFfTrue(1)).expect("ok"),
            ]),
            utc_time_with(&time(), TimeDeviation::LowercaseZ).expect("ok"),
        ]);
        assert_bytes_labels_covered(&tree);
        let input = enc(&tree);
        let parsed = parse_ok(&input);
        let found = expected_labels(&parsed, 0);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].0, [1, 0]);
        assert_eq!(found[1].0, [2]);
    }

    #[test]
    fn stacked_deviations_are_all_reported() {
        let mut node = utf8("abc");
        for deviation in [
            StringDeviation::Utf8Overlong,
            StringDeviation::Utf8Surrogate,
            StringDeviation::Utf8Invalid,
        ] {
            deviate_string(&mut node, deviation).expect("applies");
        }
        assert_eq!(node.content_labels.len(), 3);
        assert_bytes_labels_covered(&node);
        deviate_string(&mut node, StringDeviation::Constructed { max_segment: 2 }).expect("ok");
        assert_eq!(node.content_labels.len(), 4);
        assert_bytes_labels_covered(&node);

        let mut node = integer_u64(5);
        for _ in 0..2 {
            deviate_integer(&mut node, IntegerDeviation::RedundantLeadingOctet).expect("ok");
        }
        assert_bytes_labels_covered(&node);

        let mut node = utc_time(&time());
        for deviation in [TimeDeviation::UtcFraction, TimeDeviation::Second60] {
            deviate_time(&mut node, deviation).expect("applies");
        }
        assert_bytes_labels_covered(&node);
        let mut node = generalized_time(&time());
        for deviation in [
            TimeDeviation::TrailingFractionZero,
            TimeDeviation::CommaSeparator,
            TimeDeviation::OffsetInsteadOfZ,
        ] {
            deviate_time(&mut node, deviation).expect("applies");
        }
        assert_bytes_labels_covered(&node);
        for deviation in [
            TimeDeviation::OffsetInsteadOfZ,
            TimeDeviation::MissingSeconds,
        ] {
            let mut node = utc_time(&time());
            deviate_time(&mut node, deviation).expect("applies");
            assert_bytes_labels_covered(&node);
        }

        let mut node = bit_string(&[0xAA, 0xF0], 4);
        deviate_bit_string(&mut node, BitStringDeviation::NonZeroPadding).expect("applies");
        deviate_bit_string(
            &mut node,
            BitStringDeviation::Constructed { max_segment: 1 },
        )
        .expect("applies");
        assert_bytes_labels_covered(&node);
        let input = enc(&node);
        let parsed = parse_ok(&input);
        let last = parsed.nodes().last().expect("segments");
        assert_eq!(
            ids(last.content_facts()),
            ["asn1.bit-string.non-zero-padding"]
        );
        assert!(
            ids(parsed.node(0).expect("outer").content_facts())
                .contains(&"asn1.bit-string.constructed")
        );
    }

    #[test]
    fn content_facts_of_fixed_size_types() {
        assert_eq!(content(0x01, &[0x00]), Vec::<&str>::new());
        assert_eq!(content(0x01, &[0xFF]), Vec::<&str>::new());
        assert_eq!(content(0x01, &[0x01]), ["asn1.boolean.non-ff-true"]);
        assert_eq!(content(0x01, &[]), ["asn1.boolean.wrong-length"]);
        assert_eq!(content(0x01, &[0xFF, 0xFF]), ["asn1.boolean.wrong-length"]);

        assert_eq!(content(0x02, &[]), ["asn1.integer.empty"]);
        let redundant = ["asn1.integer.redundant-leading-octet"];
        assert_eq!(content(0x02, &[0x00, 0x7F]), redundant);
        assert_eq!(content(0xA2 & 0x1F, &[0x00, 0x00]), redundant);
        assert_eq!(content(0x02, &[0xFF, 0x80]), redundant);
        for ok in [
            &[0x00][..],
            &[0x00, 0x80],
            &[0xFF, 0x7F],
            &[0x80],
            &[0xFF],
            &[0x7F],
        ] {
            assert!(content(0x02, ok).is_empty(), "{ok:02x?}");
        }

        // ENUMERATED has the rules of INTEGER (8.4).
        assert_eq!(content(0x0A, &[]), ["asn1.integer.empty"]);
        assert_eq!(content(0x0A, &[0x00, 0x7F]), redundant);
        assert!(content(0x0A, &[0x00, 0x80]).is_empty());

        assert!(content(0x05, &[]).is_empty());
        assert_eq!(content(0x05, &[0x00]), ["asn1.null.non-empty"]);
    }

    #[test]
    fn content_facts_of_oid_and_bit_string() {
        assert_eq!(content(0x06, &[]), ["asn1.oid.empty"]);
        assert!(content(0x06, &[0x2A, 0x03, 0x81, 0x00]).is_empty());
        assert_eq!(content(0x06, &[0x80, 0x2A]), ["asn1.oid.leading-0x80"]);
        assert_eq!(
            content(0x06, &[0x2A, 0x80, 0x03]),
            ["asn1.oid.leading-0x80"]
        );
        assert_eq!(content(0x06, &[0x2A, 0x83]), ["asn1.oid.unterminated-last"]);
        assert_eq!(
            content(0x06, &[0x80, 0x80]),
            ["asn1.oid.leading-0x80", "asn1.oid.unterminated-last"]
        );

        assert!(content(0x03, &[0x00]).is_empty());
        assert!(content(0x03, &[0x00, 0xFF]).is_empty());
        assert!(content(0x03, &[0x03, 0x08]).is_empty());
        assert_eq!(
            content(0x03, &[0x03, 0x0B]),
            ["asn1.bit-string.non-zero-padding"]
        );
        assert_eq!(
            content(0x03, &[0x08, 0xFF]),
            ["asn1.bit-string.unused-over-7"]
        );
        assert_eq!(content(0x03, &[0xFF]), ["asn1.bit-string.unused-over-7"]);
        assert_eq!(content(0x03, &[0x07]), ["asn1.bit-string.unused-on-empty"]);
        assert_eq!(
            content(0x03, &[]),
            ["asn1.bit-string.missing-initial-octet"]
        );
    }

    #[test]
    fn content_facts_of_utf8() {
        for ok in [
            &b"abc"[..],
            &[0xC3, 0xA9],
            &[0xF0, 0x9F, 0x98, 0x80],
            &[0xEF, 0xBF, 0xBD],
        ] {
            assert!(content(0x0C, ok).is_empty(), "{ok:02x?}");
        }
        let overlong = ["asn1.string.utf8-overlong"];
        assert_eq!(content(0x0C, &[0xC0, 0x80]), overlong);
        assert_eq!(content(0x0C, &[0xC1, 0xBF]), overlong);
        assert_eq!(content(0x0C, &[0xE0, 0x80, 0x80]), overlong);
        assert_eq!(content(0x0C, &[0xF0, 0x80, 0x80, 0x80]), overlong);
        assert_eq!(
            content(0x0C, &[0xED, 0xA0, 0x80]),
            ["asn1.string.utf8-surrogate"]
        );
        assert_eq!(
            content(0x0C, &[0xED, 0xBF, 0xBF]),
            ["asn1.string.utf8-surrogate"]
        );
        let invalid = ["asn1.string.utf8-invalid"];
        for bad in [
            &[0xFF][..],
            &[0x80],
            &[0xC3],
            &[0xC3, 0x28],
            &[0xE2, 0x82],
            &[0xF4, 0x90, 0x80, 0x80],
            &[0xF8, 0x88, 0x80, 0x80, 0x80],
        ] {
            assert_eq!(content(0x0C, bad), invalid, "{bad:02x?}");
        }
        assert_eq!(
            content(0x0C, &[0xC0, 0x80, 0xED, 0xA0, 0x80, 0xFF]),
            [
                "asn1.string.utf8-overlong",
                "asn1.string.utf8-surrogate",
                "asn1.string.utf8-invalid"
            ]
        );
    }

    #[test]
    fn content_facts_of_restricted_alphabets() {
        let outside = ["asn1.string.outside-alphabet"];
        let nul = ["asn1.string.embedded-nul"];
        assert!(content(0x12, b"0123456789 ").is_empty());
        assert_eq!(content(0x12, b"12A"), outside);
        assert_eq!(content(0x12, b"1\x002"), nul);
        assert_eq!(
            content(0x12, b"1\x00A"),
            ["asn1.string.embedded-nul", "asn1.string.outside-alphabet"]
        );

        assert!(content(0x13, b"AZaz09 '()+,-./:=?").is_empty());
        for bad in [b"*", b"@", b"&", b"_", b"!", b"\x7F", b"\x80"] {
            assert_eq!(content(0x13, bad), outside, "{bad:02x?}");
        }
        assert_eq!(content(0x13, b"a\x00b"), nul);

        assert!(content(0x1A, b" ~az09").is_empty());
        assert_eq!(content(0x1A, &[0x7F]), outside);
        assert_eq!(content(0x1A, &[0x1F]), outside);
        assert_eq!(content(0x1A, b"a\x00"), nul);

        assert!(content(0x16, &[0x00, 0x1F, 0x7F, b'a']).is_empty());
        assert_eq!(content(0x16, &[0x80]), outside);

        for tag in [0x04, 0x14] {
            assert!(content(tag, &[0x00, 0xFF, 0x80]).is_empty());
        }
        assert_eq!(content(0x1E, &[0x00]), ["asn1.string.bmp-odd-length"]);
        assert!(content(0x1E, &[0x00, 0x41]).is_empty());
        assert!(content(0x1E, &[]).is_empty());
        for len in [1, 2, 3, 5] {
            assert_eq!(
                content(0x1C, &vec![0; len]),
                ["asn1.string.universal-bad-length"]
            );
        }
        assert!(content(0x1C, &[0; 4]).is_empty());
    }

    #[test]
    fn content_facts_of_times() {
        let utc: [(&str, &[&str]); 11] = [
            ("920622123421Z", &[]),
            ("9206221234Z", &["asn1.time.missing-seconds"]),
            ("920622123421", &["asn1.time.utc-no-zone"]),
            ("920622123421z", &["asn1.time.lowercase-z"]),
            ("920622123421+0100", &["asn1.time.offset-instead-of-z"]),
            (
                "9206221234-0100",
                &["asn1.time.missing-seconds", "asn1.time.offset-instead-of-z"],
            ),
            ("920622123460Z", &["asn1.time.second-60"]),
            ("920622123421.5Z", &["asn1.time.utc-fraction"]),
            ("920622240000Z", &["asn1.time.hour-24"]),
            ("abc", &["asn1.time.malformed"]),
            ("92062212342", &["asn1.time.malformed"]),
        ];
        for (text, expected) in utc {
            assert_eq!(content(0x17, text.as_bytes()), expected, "{text}");
        }
        let generalized: [(&str, &[&str]); 11] = [
            ("19920622123421Z", &[]),
            ("19920622123421.3Z", &[]),
            ("19920622123421.30Z", &["asn1.time.fraction-trailing-zero"]),
            ("19920622123421.0Z", &["asn1.time.fraction-trailing-zero"]),
            ("19920622123421,3Z", &["asn1.time.comma-separator"]),
            ("19920622123460Z", &[]),
            ("19920622123421", &["asn1.time.no-zone"]),
            ("19920622123421.5", &["asn1.time.no-zone"]),
            ("199206221234Z", &["asn1.time.missing-seconds"]),
            ("19920622240000Z", &["asn1.time.hour-24"]),
            ("19920622123421+0100", &["asn1.time.offset-instead-of-z"]),
        ];
        for (text, expected) in generalized {
            assert_eq!(content(0x18, text.as_bytes()), expected, "{text}");
        }
    }

    #[test]
    fn malformed_times_are_reported() {
        let malformed = ["asn1.time.malformed"];
        for text in [
            "",
            "9206",
            "921322123421Z",
            "920022123421Z",
            "920632123421Z",
            "920600123421Z",
            "920622253421Z",
            "920622126021Z",
            "920622123461Z",
            "9206221234211Z",
            "920622123421Zx",
            "920622123421ZZ",
            "920622123421.Z",
            "920622123421+01",
            "920622123421+0160",
            "920622123421+01000",
            "920622123421+ab",
            "920622123421 Z",
            "92062212 3421Z",
            "92O622123421Z",
        ] {
            let facts = content(0x17, text.as_bytes());
            assert!(
                facts.contains(&"asn1.time.malformed"),
                "{text:?}: {facts:?}"
            );
        }
        assert_eq!(content(0x17, b""), malformed);
        assert_eq!(content(0x17, b"920622123421Zx"), malformed);
        assert_eq!(content(0x17, b"921322123421Z"), malformed);
        for text in [
            "",
            "1992",
            "19921322123421Z",
            "19920600123421Z",
            "19920622123421.Z",
            "19920622123421,Z",
            "19920622123421.",
            "19920622123421Zx",
            "19920622123461Z",
            "19920622123421+0100x",
            "19920622123421+1",
            "199206221234211Z",
        ] {
            let facts = content(0x18, text.as_bytes());
            assert!(
                facts.contains(&"asn1.time.malformed"),
                "{text:?}: {facts:?}"
            );
        }
        assert_eq!(content(0x18, b"19920622123421.Z"), ["asn1.time.malformed"]);
        assert_eq!(content(0x18, b"19920622123421Zx"), malformed);
        assert_eq!(
            content(0x18, b"19920622123421."),
            ["asn1.time.no-zone", "asn1.time.malformed"]
        );
        for (text, expected) in [
            ("1985110621Z", &["asn1.time.missing-seconds"][..]),
            ("1985110621.14159Z", &["asn1.time.missing-seconds"]),
            ("198511062106.456Z", &["asn1.time.missing-seconds"]),
            ("19851106210627.3-05", &["asn1.time.offset-instead-of-z"]),
            ("19851106210627.3-0500", &["asn1.time.offset-instead-of-z"]),
        ] {
            assert_eq!(content(0x18, text.as_bytes()), expected, "{text}");
        }
    }

    #[test]
    fn constructed_forms_are_reported_on_the_outer_node() {
        let input = hex("24 80 04 01 aa 04 01 bb 00 00");
        let parsed = parse_ok(&input);
        assert_eq!(
            ids(parsed.node(0).expect("outer").content_facts()),
            ["asn1.string.constructed"]
        );
        assert!(parsed.node(1).expect("segment").facts.is_empty());
        let input = hex("23 06 03 02 00 aa 03 00");
        let parsed = parse_ok(&input);
        assert_eq!(
            ids(parsed.node(0).expect("outer").content_facts()),
            ["asn1.bit-string.constructed"]
        );
        let input = hex("23 08 03 02 00 aa 03 02 09 ff");
        let parsed = parse_ok(&input);
        assert_eq!(
            ids(parsed.node(2).expect("segment").content_facts()),
            ["asn1.bit-string.unused-over-7"]
        );
    }

    #[test]
    fn constructed_strings_are_checked_across_their_segments() {
        // The two octets of U+00E9 are split over two segments.
        let input = hex("2c 80 04 01 c3 04 01 a9 00 00");
        let parsed = parse_ok(&input);
        assert_eq!(
            ids(parsed.node(0).expect("outer").content_facts()),
            ["asn1.string.constructed"]
        );
        let input = hex("2c 80 04 01 c3 04 01 28 00 00");
        let parsed = parse_ok(&input);
        assert_eq!(
            ids(parsed.node(0).expect("outer").content_facts()),
            ["asn1.string.constructed", "asn1.string.utf8-invalid"]
        );
        assert!(parsed.node(1).expect("segment").facts.is_empty());
    }

    #[test]
    fn nested_constructed_strings_are_joined_once() {
        let depth = 100_000;
        let mut input = Vec::new();
        for _ in 0..depth {
            input.extend([0x2C, 0x80]);
        }
        input.extend([0x04, 0x01, 0xFF]);
        input.extend(std::iter::repeat_n(0, 2 * depth));
        let limits = Limits {
            max_depth: depth + 1,
            ..Limits::default()
        };
        let parsed = parse(&input, limits).expect("parses");
        assert_eq!(parsed.nodes().len(), depth + 1);
        let invalid = parsed
            .nodes()
            .iter()
            .filter(|n| n.facts.iter().any(|f| f.id == "asn1.string.utf8-invalid"))
            .count();
        assert_eq!(invalid, 1);
    }

    #[test]
    fn empty_bit_string_segments_lack_their_initial_octet() {
        let input = hex("23 06 03 02 00 aa 03 00");
        let parsed = parse_ok(&input);
        assert_eq!(
            ids(parsed.node(2).expect("segment").content_facts()),
            ["asn1.bit-string.missing-initial-octet"]
        );
        assert!(parsed.node(1).expect("segment").facts.is_empty());
    }

    #[test]
    fn unused_bits_are_only_allowed_in_the_final_bit_string_segment() {
        let input = hex("23 0c 03 02 04 f0 03 02 00 aa 03 02 03 e0");
        let parsed = parse_ok(&input);
        assert_eq!(
            ids(parsed.node(1).expect("first").content_facts()),
            ["asn1.bit-string.unused-in-non-final-segment"]
        );
        assert!(parsed.node(2).expect("second").facts.is_empty());
        assert!(parsed.node(3).expect("final").facts.is_empty());
        let input = hex("23 80 23 80 03 02 04 f0 00 00 03 02 00 aa 00 00");
        let parsed = parse_ok(&input);
        assert_eq!(
            ids(parsed.node(2).expect("nested").content_facts()),
            ["asn1.bit-string.unused-in-non-final-segment"]
        );
        assert_eq!(
            ids(parsed.node(1).expect("nested").content_facts()),
            ["asn1.bit-string.constructed"]
        );
        // Not applicable: the bits are padding of an empty segment, or too
        // many to be unused bits.
        let input = hex("23 07 03 01 03 03 02 00 aa");
        let parsed = parse_ok(&input);
        assert_eq!(
            ids(parsed.node(1).expect("segment").content_facts()),
            ["asn1.bit-string.unused-on-empty"]
        );
    }

    #[test]
    fn wrong_segment_types_are_reported_on_the_constructed_string() {
        let wrong = ["asn1.string.constructed", "asn1.string.wrong-segment-type"];
        for text in [
            "24 03 02 01 05",
            "2c 03 02 01 41",
            "24 03 84 01 aa",
            "24 02 30 00",
            "36 03 02 01 05",
            "27 03 02 01 05",
            "35 03 02 01 05",
            "39 03 02 01 05",
            "3b 03 02 01 05",
        ] {
            let input = hex(text);
            let parsed = parse_ok(&input);
            assert_eq!(
                ids(parsed.node(0).expect("outer").content_facts()),
                wrong,
                "{text}"
            );
        }
        // A BIT STRING needs BIT STRING segments, an OCTET STRING does not
        // accept them.
        let input = hex("23 03 04 01 aa");
        let parsed = parse_ok(&input);
        assert_eq!(
            ids(parsed.node(0).expect("outer").content_facts()),
            [
                "asn1.bit-string.constructed",
                "asn1.string.wrong-segment-type"
            ]
        );
        let input = hex("24 06 03 02 00 aa 04 00");
        let parsed = parse_ok(&input);
        assert_eq!(ids(parsed.node(0).expect("outer").content_facts()), wrong);
    }

    #[test]
    fn components_that_are_not_segments_keep_their_own_facts() {
        // The INTEGER is not joined into the UTF8String and has its own
        // fact; the valid segment still counts.
        let input = hex("2c 06 02 00 04 02 c3 a9");
        let parsed = parse_ok(&input);
        assert_eq!(
            ids(parsed.node(0).expect("outer").content_facts()),
            ["asn1.string.constructed", "asn1.string.wrong-segment-type"]
        );
        assert_eq!(
            ids(parsed.node(1).expect("integer").content_facts()),
            ["asn1.integer.empty"]
        );
        assert!(parsed.node(2).expect("segment").facts.is_empty());
        // A constructed component of another type is processed as itself.
        let input = hex("24 06 23 04 03 02 00 aa");
        let parsed = parse_ok(&input);
        assert_eq!(
            ids(parsed.node(1).expect("bit string").content_facts()),
            ["asn1.bit-string.constructed"]
        );
    }

    #[test]
    fn nested_constructed_segments_report_their_own_constructed_form() {
        let input = hex("24 80 24 80 04 01 aa 00 00 04 01 bb 00 00");
        let parsed = parse_ok(&input);
        assert_eq!(
            ids(parsed.node(0).expect("outer").content_facts()),
            ["asn1.string.constructed"]
        );
        assert_eq!(
            ids(parsed.node(1).expect("nested").content_facts()),
            ["asn1.string.constructed"]
        );
        assert!(parsed.node(2).expect("segment").facts.is_empty());
    }

    #[test]
    fn constructed_times_and_other_strings_are_constructed_strings() {
        for tag in [0x37, 0x38, 0x27, 0x35, 0x39, 0x3b, 0x34] {
            let input = [&[tag, 0x03][..], &hex("04 01 aa")].concat();
            let parsed = parse_ok(&input);
            let expected: &[&str] = match tag {
                0x37 | 0x38 => &["asn1.string.constructed", "asn1.time.malformed"],
                _ => &["asn1.string.constructed"],
            };
            assert_eq!(
                ids(parsed.node(0).expect("outer").content_facts()),
                expected,
                "{tag:02x}"
            );
        }
        // Times are checked on the joined segments.
        let input = hex("37 11 04 05 39 32 30 36 32 04 08 32 31 32 33 34 32 31 7a");
        let parsed = parse_ok(&input);
        assert_eq!(
            ids(parsed.node(0).expect("outer").content_facts()),
            ["asn1.string.constructed", "asn1.time.lowercase-z"]
        );
        let node = Node::new(
            Tag {
                class: Class::Universal,
                constructed: true,
                number: 23,
            },
            Body::Constructed(vec![octet_string(b"92062212"), octet_string(b"3421Z")]),
        );
        let input = enc(&node);
        let parsed = parse_ok(&input);
        assert_eq!(
            ids(parsed.node(0).expect("outer").content_facts()),
            ["asn1.string.constructed"]
        );
    }

    #[test]
    fn fixed_form_nodes_with_the_wrong_bit_keep_their_content_facts() {
        let mut boolean = boolean_with(true, BooleanDeviation::TwoOctets).expect("applies");
        boolean.encoding.constructed_bit = ConstructedBit::Set;
        let mut oid = oid_with(&[1, 2, 840], OidDeviation::Empty).expect("applies");
        oid.encoding.constructed_bit = ConstructedBit::Set;
        let cases = [
            (boolean, "asn1.boolean.wrong-length"),
            (oid, "asn1.oid.empty"),
        ];
        for (node, content_fact) in cases {
            assert_bytes_labels_covered(&node);
            let input = enc(&node);
            let parsed = parse_ok(&input);
            assert_eq!(
                ids(&parsed.node(0).expect("node").facts),
                [
                    "asn1.constructed-bit.mismatch",
                    "asn1.form.wrong-for-type",
                    content_fact
                ],
            );
        }
    }

    #[test]
    fn implicitly_tagged_and_non_universal_nodes_have_no_content_facts() {
        let node = implicit(
            super::super::tag::Tag {
                class: Class::ContextSpecific,
                constructed: false,
                number: 2,
            },
            boolean_with(true, BooleanDeviation::NonFfTrue(1)).expect("ok"),
        );
        assert_bytes_labels_covered(&node);
        let input = enc(&node);
        let parsed = parse_ok(&input);
        assert!(parsed.node(0).expect("node").facts.is_empty());
        assert_eq!(collect_labels(&node).len(), 1);
    }

    #[test]
    fn schema_labels_are_not_demanded_of_the_reader() {
        // `01 02 05 00`: a BOOLEAN whose body is a NULL, bit clear.
        let mut boolean_of_null = Node::new(
            Tag {
                class: Class::Universal,
                constructed: false,
                number: 1,
            },
            Body::Constructed(vec![null()]),
        );
        boolean_of_null.encoding.constructed_bit = ConstructedBit::Clear;
        // `30 02 05 00`: a SEQUENCE with a primitive body, bit set.
        let mut sequence_of_null = Node::new(
            Tag {
                class: Class::Universal,
                constructed: true,
                number: 16,
            },
            Body::Primitive(vec![0x05, 0x00]),
        );
        sequence_of_null.encoding.constructed_bit = ConstructedBit::Set;
        for (node, bytes) in [
            (boolean_of_null, "01 02 05 00"),
            (sequence_of_null, "30 02 05 00"),
        ] {
            assert_eq!(enc(&node), hex(bytes));
            let labels = collect_labels(&node);
            assert_eq!(ids(&[labels[0].1]), ["asn1.constructed-bit.mismatch"]);
            assert!(
                labels
                    .iter()
                    .all(|(_, l)| l.visibility == Visibility::Schema)
            );
            assert_bytes_labels_covered(&node);
        }
    }

    fn violations(missing: &[(Vec<usize>, Label)]) -> Vec<&'static str> {
        missing.iter().map(|(_, label)| label.id).collect()
    }

    fn tag_zero() -> Tag {
        Tag {
            class: Class::Universal,
            constructed: false,
            number: 0,
        }
    }

    #[test]
    fn helper_reports_a_changed_shape_unless_the_constructed_bit_explains_it() {
        let tree = sequence(vec![integer_u64(1), integer_u64(2)]);
        assert!(uncovered_bytes_labels(&tree, &enc(&tree)).is_empty());
        let three = enc(&sequence(vec![
            integer_u64(1),
            integer_u64(2),
            integer_u64(3),
        ]));
        assert_eq!(
            violations(&uncovered_bytes_labels(&tree, &three)),
            ["test.shape-changed"]
        );

        let segmented = |bit| {
            let mut node = string_with(
                octet_string(b"abcde"),
                StringDeviation::Constructed { max_segment: 2 },
            )
            .expect("applies");
            node.encoding.constructed_bit = bit;
            node
        };
        // A primitive identifier on a body of segments: the reader sees a
        // primitive OCTET STRING, which the bit label explains.
        let cleared = segmented(ConstructedBit::Clear);
        let input = enc(&cleared);
        assert_eq!(input.first(), Some(&0x04));
        assert!(uncovered_bytes_labels(&cleared, &input).is_empty());
        let honest = segmented(ConstructedBit::FromTag);
        let missing = violations(&uncovered_bytes_labels(&honest, &input));
        assert!(missing.contains(&"test.shape-changed"), "{missing:?}");
    }

    #[test]
    fn helper_excuses_a_parse_error_only_at_or_after_an_extent_breaker() {
        let mut liar = integer_u64(5);
        liar.encoding.length = LengthForm::Declared(9);
        let mut tree = sequence(vec![integer_u64(1), liar]);
        tree.encoding.length = LengthForm::Indefinite { eoc: true };
        let input = enc(&tree);
        assert_eq!(
            parse(&input, Limits::default()).map(|_| ()),
            Err(ParseError::LengthPastEnd {
                offset: 5,
                length: 9,
                available: 3
            })
        );
        assert!(uncovered_bytes_labels(&tree, &input).is_empty());
        // The same failure earlier than the liar, or with no liar, is not
        // the liar's doing.
        let early = hex("30 03 02");
        assert_eq!(
            violations(&uncovered_bytes_labels(&tree, &early)),
            ["test.parse-error-before-break"]
        );
        let honest = sequence(vec![integer_u64(1)]);
        assert_eq!(
            violations(&uncovered_bytes_labels(&honest, &early)),
            ["test.parse-error-before-break"]
        );

        // An end-of-contents swallowed by a lying child is reported at the
        // indefinite parent, which precedes the liar.
        let mut swallowing = integer_u64(1);
        swallowing.encoding.length = LengthForm::Declared(3);
        let mut parent = sequence(vec![swallowing]);
        parent.encoding.length = LengthForm::Indefinite { eoc: true };
        let input = enc(&parent);
        assert_eq!(
            parse(&input, Limits::default()).map(|_| ()),
            Err(ParseError::MissingEndOfContents { offset: 0 })
        );
        assert!(uncovered_bytes_labels(&parent, &input).is_empty());
        let mut honest_parent = sequence(vec![integer_u64(1)]);
        honest_parent.encoding.length = LengthForm::Indefinite { eoc: true };
        assert_eq!(
            violations(&uncovered_bytes_labels(&honest_parent, &input)),
            ["test.parse-error-before-break"]
        );
    }

    #[test]
    fn helper_reports_raw_without_a_reason_and_demands_the_header_facts_of_raw_with_one() {
        let tree = integer_u64(5);
        let input = enc(&tree);
        let mut parsed = parse(&input, Limits::default()).expect("parses");
        let survey = survey(&tree);
        assert!(uncovered_in(&tree, &survey, &parsed).is_empty());
        parsed.nodes[0].kind = ParsedKind::Raw;
        assert_eq!(
            violations(&uncovered_in(&tree, &survey, &parsed)),
            ["test.raw-without-reason"]
        );
        parsed.nodes[0].facts = vec![UNIVERSAL_ZERO_TAG];
        assert_eq!(
            violations(&uncovered_in(&tree, &survey, &parsed)),
            ["test.raw-without-reason"]
        );

        let mut zero = Node::new(tag_zero(), Body::Primitive(vec![0xAA]));
        zero.encoding.tag_form = TagForm::HighForm { padding: 0 };
        assert_eq!(enc(&zero), hex("1f 00 01 aa"));
        assert!(uncovered_bytes_labels(&zero, &enc(&zero)).is_empty());
        // `00 01 aa` is Raw for the same reason but has no high form.
        assert_eq!(
            violations(&uncovered_bytes_labels(&zero, &hex("00 01 aa"))),
            ["asn1.tag.high-form-low-number", "asn1.tag.leading-0x80"]
        );

        // `00 00` has no header to read, so it owes no framing facts.
        let eoc = Node::new(tag_zero(), Body::Primitive(Vec::new()));
        let tree = sequence(vec![integer_u64(1), eoc]);
        assert_eq!(enc(&tree), hex("30 05 02 01 01 00 00"));
        assert!(uncovered_bytes_labels(&tree, &enc(&tree)).is_empty());
    }

    #[test]
    fn helper_rejects_a_raw_reason_that_does_not_fit_the_built_node() {
        let tree = utf8("abc");
        let input = enc(&tree);
        let mut parsed = parse(&input, Limits::default()).expect("parses");
        let survey = survey(&tree);
        assert!(uncovered_in(&tree, &survey, &parsed).is_empty());
        for reason in [UNIVERSAL_ZERO_TAG, UNEXPECTED_EOC] {
            parsed.nodes[0].kind = ParsedKind::Raw;
            parsed.nodes[0].facts = vec![reason];
            assert_eq!(
                violations(&uncovered_in(&tree, &survey, &parsed)),
                ["test.raw-without-reason"],
                "{}",
                reason.id
            );
        }
    }

    #[test]
    fn helper_does_not_excuse_a_changed_shape_of_a_fixed_form_type_with_a_clear_bit() {
        let mut integer = integer_u64(1);
        integer.encoding.length = LengthForm::Long { octets: 1 };
        let mut tree = sequence(vec![integer]);
        tree.encoding.constructed_bit = ConstructedBit::Clear;
        let input = enc(&tree);
        assert_eq!(input, hex("10 04 02 81 01 01"));
        assert!(uncovered_bytes_labels(&tree, &input).is_empty());
        // The child loses its label.
        assert_eq!(
            violations(&uncovered_bytes_labels(&tree, &hex("10 03 02 01 01"))),
            ["asn1.length.long-form-short"]
        );
        // A reader that took the clear bit for a primitive would change the
        // shape, which the bit does not excuse for a SEQUENCE.
        let mut parsed = parse(&input, Limits::default()).expect("parses");
        parsed.nodes[0].kind = ParsedKind::Primitive;
        assert_eq!(
            violations(&uncovered_in(&tree, &survey(&tree), &parsed)),
            ["test.shape-changed"]
        );
    }

    #[test]
    fn helper_counts_a_primitive_indefinite_node_as_a_breaker_only_if_its_contents_do_not_frame() {
        let mut framed = null();
        framed.body = Body::Primitive(vec![0x05, 0x00]);
        framed.encoding.length = LengthForm::Indefinite { eoc: true };
        assert_eq!(enc(&framed), hex("05 80 05 00 00 00"));
        assert!(survey(&framed).breakers.is_empty());
        assert!(uncovered_bytes_labels(&framed, &enc(&framed)).is_empty());
        let mut opaque = framed.clone();
        opaque.body = Body::Primitive(vec![0x05, 0x09]);
        assert_eq!(survey(&opaque).breakers.len(), 1);
    }

    #[test]
    fn helper_checks_a_declared_length_that_is_true_and_excuses_one_that_is_not() {
        let mut node =
            integer_with(&[0x05], IntegerDeviation::RedundantLeadingOctet).expect("applies");
        node.encoding.length = LengthForm::Declared(2);
        assert_eq!(enc(&node), hex("02 02 00 05"));
        assert!(uncovered_bytes_labels(&node, &enc(&node)).is_empty());
        assert!(survey(&node).breakers.is_empty());
        assert_eq!(
            violations(&uncovered_bytes_labels(&node, &hex("02 01 05"))),
            ["asn1.integer.redundant-leading-octet"]
        );

        node.encoding.length = LengthForm::Declared(1);
        assert_eq!(enc(&node), hex("02 01 00 05"));
        assert!(uncovered_bytes_labels(&node, &enc(&node)).is_empty());
        assert!(uncovered_bytes_labels(&node, &hex("02 01 05")).is_empty());
    }

    #[test]
    fn helper_checks_siblings_before_a_breaker_but_not_the_breaker_or_what_follows() {
        let mut liar = octet_string(&[0x05, 0x00]);
        liar.encoding.length = LengthForm::Declared(0);
        let marked = integer_with(&[0x05], IntegerDeviation::RedundantLeadingOctet).expect("ok");
        let tree = sequence(vec![marked, liar, integer_u64(7)]);
        let input = enc(&tree);
        assert_eq!(input, hex("30 0b 02 02 00 05 04 00 05 00 02 01 07"));
        assert!(uncovered_bytes_labels(&tree, &input).is_empty());
        let plain = hex("30 0a 02 01 05 04 00 05 00 02 01 07");
        assert_eq!(
            uncovered_bytes_labels(&tree, &plain),
            [(
                vec![0],
                integer_with(&[0x05], IntegerDeviation::RedundantLeadingOctet)
                    .expect("ok")
                    .content_labels[0]
            )]
        );
    }

    #[test]
    fn helper_ignores_content_labels_of_a_retagged_universal_node_but_not_framing() {
        let inner = boolean_with(true, BooleanDeviation::NonFfTrue(1)).expect("ok");
        let as_octets = implicit(
            Tag {
                class: Class::Universal,
                constructed: false,
                number: 4,
            },
            inner.clone(),
        );
        assert_eq!(enc(&as_octets), hex("04 01 01"));
        assert!(uncovered_bytes_labels(&as_octets, &enc(&as_octets)).is_empty());
        assert_eq!(
            violations(&uncovered_bytes_labels(&inner, &hex("01 01 ff"))),
            ["asn1.boolean.non-ff-true"]
        );

        let mut context = implicit(
            Tag {
                class: Class::ContextSpecific,
                constructed: false,
                number: 2,
            },
            boolean(true),
        );
        context.encoding.length = LengthForm::Long { octets: 1 };
        assert_eq!(enc(&context), hex("82 81 01 ff"));
        assert!(uncovered_bytes_labels(&context, &enc(&context)).is_empty());
        assert_eq!(
            violations(&uncovered_bytes_labels(&context, &hex("82 01 ff"))),
            ["asn1.length.long-form-short"]
        );
    }

    #[test]
    fn helper_counts_an_empty_tag_zero_child_of_an_indefinite_parent_as_a_breaker() {
        let eoc = || Node::new(tag_zero(), Body::Primitive(Vec::new()));
        let mut parent = sequence(vec![integer_u64(1), eoc()]);
        parent.encoding.length = LengthForm::Indefinite { eoc: true };
        let input = enc(&parent);
        assert_eq!(input, hex("30 80 02 01 01 00 00 00 00"));
        assert_eq!(survey(&parent).breakers.keys().collect::<Vec<_>>(), [&[1]]);
        assert!(uncovered_bytes_labels(&parent, &input).is_empty());
        // Without the breaker the reader's one child would be a changed
        // shape, as in a parent whose end the child does not touch.
        let definite = sequence(vec![integer_u64(1), eoc()]);
        assert!(survey(&definite).breakers.is_empty());
        assert!(uncovered_bytes_labels(&definite, &enc(&definite)).is_empty());
        assert_eq!(
            violations(&uncovered_bytes_labels(&definite, &input)),
            ["test.shape-changed"]
        );
    }

    #[test]
    fn a_missing_bytes_label_is_reported() {
        let node = integer_with(&[0x05], IntegerDeviation::RedundantLeadingOctet).expect("applies");
        assert_eq!(enc(&node), hex("02 02 00 05"));
        assert!(uncovered_bytes_labels(&node, &enc(&node)).is_empty());
        // The same tree against bytes that lack the deviation.
        let missing = uncovered_bytes_labels(&node, &hex("02 01 05"));
        assert_eq!(
            missing
                .iter()
                .map(|(path, l)| (path.clone(), l.id))
                .collect::<Vec<_>>(),
            [(Vec::new(), "asn1.integer.redundant-leading-octet")]
        );
    }
}
