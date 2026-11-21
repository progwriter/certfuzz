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
//! Parsing is iterative: nesting depth costs heap, never call stack.

use std::ops::Range;

use super::content::{
    FORM_WRONG_FOR_TYPE, Form, STRING_WRONG_SEGMENT_TYPE, bit_string_segment, constructed_fact,
    is_octet_segmented, needs_joined, primitive_facts, universal_form,
};
use super::encoding::{ConstructedBit, Encoding, Order};
use super::label::{FrameContext, LEADING_0X80, Label, LabelKind};
use super::length::LengthForm;
use super::node::{Body, Node, SetKind};
use super::tag::{Class, Tag, TagForm};

const TRAILING_GARBAGE: Label = Label {
    id: "asn1.reader.trailing-garbage",
    clause: "X.690 8.1.1.1",
    kind: LabelKind::InvalidBer,
};
const UNFRAMED_CONSTRUCTED: Label = Label {
    id: "asn1.reader.unframed-constructed",
    clause: "X.690 8.1.2.5, 8.6.3, 8.7.3",
    kind: LabelKind::InvalidBer,
};
const UNEXPECTED_EOC: Label = Label {
    id: "asn1.reader.unexpected-eoc",
    clause: "X.690 8.1.1.2, 8.1.5",
    kind: LabelKind::InvalidBer,
};
// X.690 puts no bound on the tag number; the bound is the model's (`u32`),
// so no rule is broken and there is no clause.
const TAG_NUMBER_OVERFLOW: Label = Label {
    id: "asn1.reader.tag-number-overflow",
    clause: "",
    kind: LabelKind::Unrepresentable,
};
const UNIVERSAL_ZERO_TAG: Label = Label {
    id: "asn1.reader.universal-zero-tag",
    clause: "X.680 Table 1",
    kind: LabelKind::InvalidBer,
};
const TAG_PADDING_OVERFLOW: Label = Label {
    id: "asn1.reader.tag-padding-overflow",
    clause: "X.690 8.1.2.4.2 c)",
    kind: LabelKind::InvalidBer,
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
    pub facts: Vec<Label>,
    /// Range in [`Parsed`]'s child table, see [`Parsed::children`].
    pub children: Range<usize>,
    framing_facts: usize,
}

impl ParsedNode {
    /// The facts that are not framing labels; `to_node` stores them as
    /// content labels.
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
/// number 0 becomes a [`ParsedKind::Raw`] node.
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
    raw_fact: Option<RawFacts>,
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
    Raw(RawFacts),
}

/// The facts of a node kept as `Raw`: why it is raw, plus a framing fault
/// that is visible in the octets that were read.
#[derive(Clone, Copy)]
struct RawFacts {
    reason: Label,
    visible: Option<Label>,
}

impl RawFacts {
    fn new(reason: Label) -> Self {
        RawFacts {
            reason,
            visible: None,
        }
    }

    fn to_vec(self) -> Vec<Label> {
        std::iter::once(self.reason).chain(self.visible).collect()
    }
}

struct Ident {
    tag: Tag,
    form: TagForm,
    end: usize,
    overflow: Option<RawFacts>,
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
fn zero_tag_fact(tag: &Tag) -> Option<RawFacts> {
    (tag.class == Class::Universal && tag.number == 0).then_some(RawFacts::new(UNIVERSAL_ZERO_TAG))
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
        raw_fact: Option<RawFacts>,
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

    fn push_frame(&mut self, node: usize, end: usize, definite: bool, raw_fact: Option<RawFacts>) {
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
        // The octets that are not read into a number still show leading
        // 0x80 padding (8.1.2.4.2 c), so a node that becomes Raw for its
        // size is not DER when it has some.
        let overflow = if padding_byte.is_none() {
            Some(RawFacts::new(TAG_PADDING_OVERFLOW))
        } else if too_big {
            Some(RawFacts {
                reason: TAG_NUMBER_OVERFLOW,
                visible: (padding > 0).then_some(LEADING_0X80),
            })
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
            let wrong_form = node.tag.class == Class::Universal
                && universal_form(node.tag.number)
                    .is_some_and(|form| (form == Form::Constructed) != node.tag.constructed);
            if wrong_form && node.kind != ParsedKind::Raw {
                node.facts.push(FORM_WRONG_FOR_TYPE);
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
            Outcome::Raw(facts) => {
                let start = node.header.start;
                node.kind = ParsedKind::Raw;
                node.header = start..start;
                node.contents = start..tlv_end;
                node.encoding = Encoding::default();
                node.children = 0..0;
                node.facts = facts.to_vec();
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
        if matches!(outcome, Outcome::Unframed) {
            facts.push(UNFRAMED_CONSTRUCTED);
        }
        node.facts = facts;
    }
}

#[cfg(test)]
mod tests {
    use super::super::path::collect_labels;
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
        // Not examined: a non-minimal length and an indefinite-length
        // constructed node inside the Raw span.
        assert_eq!(verdict("df 90 80 80 80 00 81 01 00"), DerVerdict::Unjudged);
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
        for text in [
            "00 01 aa",
            "20 00",
            "00 81 00",
            "1f 00 01 aa",
            "20 02 02 05",
            "20 80 02 01 05 00 00",
            "00 80 02 01 05 00 00",
            "00 80 00 00",
        ] {
            let input = hex(text);
            let parsed = parse_ok(&input);
            assert_eq!(parsed.nodes().len(), 1, "{text}");
            let node = parsed.node(0).expect("node");
            assert_eq!(node.kind, ParsedKind::Raw, "{text}");
            assert_eq!(ids(&node.facts), ["asn1.reader.universal-zero-tag"]);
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
        assert_eq!(TAG_NUMBER_OVERFLOW.clause, "");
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
        for text in [
            "1f 90 80 80 80 00 01 aa",
            "3f 90 80 80 80 00 03 02 01 05",
            "3f 90 80 80 80 00 80 02 01 05 00 00",
        ] {
            let input = hex(text);
            let parsed = parse_ok(&input);
            assert_eq!(parsed.nodes().len(), 1, "{text}");
            let node = parsed.node(0).expect("node");
            assert_eq!(node.kind, ParsedKind::Raw);
            assert_eq!(ids(&node.facts), ["asn1.reader.tag-number-overflow"]);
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
            // A primitive body under an indefinite length does not frame
            // as TLVs (see `indefinite_primitive_contents_must_frame_as_tlvs`);
            // lying lengths change the contents the reader sees.
            let well_formed = !matches!(
                node.encoding.length,
                LengthForm::Declared(_) | LengthForm::Indefinite { eoc: false }
            ) && !(matches!(node.encoding.length, LengthForm::Indefinite { .. })
                && matches!(node.body, Body::Primitive(_)));
            if !well_formed {
                continue;
            }
            checked += 1;
            let input = enc(&node);
            let parsed = parse_ok(&input);
            let listed = collect_labels(&node);
            let facts: Vec<Label> = parsed.node(0).expect("root").facts.clone();
            let built: Vec<Label> = listed
                .iter()
                .filter(|(path, _)| path.0.is_empty())
                .map(|(_, label)| *label)
                .collect();
            for label in &built {
                assert!(facts.contains(label), "{} of {input:02x?}", label.id);
            }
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

    fn assert_covers(node: &Node) {
        let input = enc(node);
        let parsed = parse_ok(&input);
        let found = expected_labels(&parsed, 0);
        for (path, label) in collect_labels(node) {
            assert!(
                found.contains(&(path.0.clone(), label)),
                "{} missing for {input:02x?}",
                label.id
            );
        }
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
            assert_covers(node);
        }
        assert_eq!(all.len(), 30, "{all:?}");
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
        assert_covers(&tree);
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
        assert_covers(&node);
        deviate_string(&mut node, StringDeviation::Constructed { max_segment: 2 }).expect("ok");
        assert_eq!(node.content_labels.len(), 4);
        assert_covers(&node);

        let mut node = integer_u64(5);
        for _ in 0..2 {
            deviate_integer(&mut node, IntegerDeviation::RedundantLeadingOctet).expect("ok");
        }
        assert_covers(&node);

        let mut node = utc_time(&time());
        for deviation in [TimeDeviation::UtcFraction, TimeDeviation::Second60] {
            deviate_time(&mut node, deviation).expect("applies");
        }
        assert_covers(&node);
        let mut node = generalized_time(&time());
        for deviation in [
            TimeDeviation::TrailingFractionZero,
            TimeDeviation::CommaSeparator,
            TimeDeviation::OffsetInsteadOfZ,
        ] {
            deviate_time(&mut node, deviation).expect("applies");
        }
        assert_covers(&node);
        for deviation in [
            TimeDeviation::OffsetInsteadOfZ,
            TimeDeviation::MissingSeconds,
        ] {
            let mut node = utc_time(&time());
            deviate_time(&mut node, deviation).expect("applies");
            assert_covers(&node);
        }

        let mut node = bit_string(&[0xAA, 0xF0], 4);
        deviate_bit_string(&mut node, BitStringDeviation::NonZeroPadding).expect("applies");
        deviate_bit_string(
            &mut node,
            BitStringDeviation::Constructed { max_segment: 1 },
        )
        .expect("applies");
        // The built tree keeps the padding label on the outer node; the
        // reader sees the padding in the last segment.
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
            assert_covers(&node);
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
        let input = enc(&node);
        let parsed = parse_ok(&input);
        assert!(parsed.node(0).expect("node").facts.is_empty());
        assert_eq!(collect_labels(&node).len(), 1);
    }
}
