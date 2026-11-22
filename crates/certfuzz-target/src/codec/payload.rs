// SPDX-License-Identifier: Apache-2.0
//! The payload encodings of the messages.
//!
//! This module owns the byte layout of every payload and the bounds checks of
//! the decoder. It must not contain framing, the stream preamble or I/O.

use std::collections::{BTreeMap, BTreeSet};

use super::batch::{Batch, Entry, PathParts};
use super::error::{DecodeError, EncodeError};
use super::ids::{ContextItem, MsgType, PeerKind, PurposeKind, VerdictKind, WireId};
use super::{Hello, Limits, Message};
use crate::{
    BasicConstraints, Bytes, Capabilities, Capability, Extension, Feature, FieldView, GeneralName,
    Handshake, KeySizes, Op, PathContext, PeerName, PolicyInput, Purpose, Reject, Request,
    Response, SigAlg, Time, Validity, Verdict,
};

/// The smallest encoding of a parse request: the op and one empty byte
/// string. Every other request takes more.
const MIN_REQUEST: usize = 1 + 4;
/// The smallest encoding of an extension: two empty byte strings and the flag.
const MIN_EXTENSION: usize = 4 + 1 + 4;
/// The smallest encoding of an OID or another byte string.
const MIN_BYTES: usize = 4;
/// The smallest encoding of a GeneralName: the tag and an empty byte string.
const MIN_GENERAL_NAME: usize = 1 + 4;

/// The largest tag number of a general name in the low-tag form (RFC 5280
/// 4.2.1.6 uses 0 to 8).
const MAX_GENERAL_NAME_TAG: u8 = 30;

const UNSUPPORTED_SIG_ALG: u8 = 0x01;
const UNSUPPORTED_KEY_BITS: u8 = 0x02;
const UNSUPPORTED_FEATURE: u8 = 0x04;

// Encoding

fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn len32(n: usize, what: &'static str) -> Result<u32, EncodeError> {
    u32::try_from(n).map_err(|_| EncodeError::TooLong(what))
}

fn len16(n: usize, what: &'static str) -> Result<u16, EncodeError> {
    u16::try_from(n).map_err(|_| EncodeError::TooLong(what))
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), EncodeError> {
    put_u32(out, len32(bytes.len(), "byte string")?);
    out.extend_from_slice(bytes);
    Ok(())
}

fn put_str(out: &mut Vec<u8>, s: &str) -> Result<(), EncodeError> {
    put_bytes(out, s.as_bytes())
}

fn put_bool(out: &mut Vec<u8>, v: bool) {
    out.push(u8::from(v));
}

/// Writes `id`, a length and what `body` appends.
fn put_item(
    out: &mut Vec<u8>,
    id: u8,
    body: impl FnOnce(&mut Vec<u8>) -> Result<(), EncodeError>,
) -> Result<(), EncodeError> {
    out.push(id);
    let at = out.len();
    out.extend_from_slice(&[0; 4]);
    body(out)?;
    let len = len32(out.len() - at - 4, "field item")?;
    out[at..at + 4].copy_from_slice(&len.to_le_bytes());
    Ok(())
}

fn sorted_ids<T: WireId>(items: impl Iterator<Item = T>) -> Vec<u8> {
    let mut ids: Vec<u8> = items.map(WireId::id).collect();
    ids.sort_unstable();
    ids
}

pub(super) fn encode_payload(
    msg: &Message<'_>,
    limits: Limits,
    out: &mut Vec<u8>,
) -> Result<(), EncodeError> {
    match msg {
        Message::Hello(hello) => {
            hello.limits.validate()?;
            put_u16(out, hello.protocol_version);
            put_u32(out, hello.limits.max_frame);
            put_u32(out, hello.limits.max_batch);
        }
        Message::Handshake(handshake) => put_handshake(out, handshake)?,
        Message::Batch(batch) => {
            if batch.len() > usize::try_from(limits.max_batch).unwrap_or(usize::MAX) {
                return Err(EncodeError::BatchTooLarge {
                    count: batch.len(),
                    max: limits.max_batch,
                });
            }
            put_u32(out, len32(batch.len(), "batch")?);
            for request in batch.requests() {
                put_request(out, &request)?;
            }
        }
        Message::Verdict { index, verdict } => {
            put_u32(out, *index);
            put_verdict(out, verdict)?;
        }
        Message::BatchEnd | Message::Bye => {}
        Message::Error(text) => out.extend_from_slice(text.as_bytes()),
    }
    Ok(())
}

fn put_request(out: &mut Vec<u8>, request: &Request<'_>) -> Result<(), EncodeError> {
    match request {
        Request::Parse { der } => {
            out.push(Op::Parse.id());
            put_bytes(out, der)?;
        }
        Request::Verify { cert, issuer_spki } => {
            out.push(Op::Verify.id());
            put_bytes(out, cert)?;
            put_bytes(out, issuer_spki)?;
        }
        Request::Path {
            certs,
            leaf,
            intermediates,
            anchors,
            context,
        } => {
            out.push(Op::Path.id());
            put_u32(out, len32(certs.len(), "certs")?);
            for cert in *certs {
                put_bytes(out, cert)?;
            }
            let pool = len32(certs.len(), "certs")?;
            for index in std::iter::once(leaf)
                .chain(intermediates.iter())
                .chain(anchors.iter())
            {
                if *index >= pool {
                    return Err(EncodeError::BadIndex(*index));
                }
            }
            put_u32(out, *leaf);
            put_u32(out, len32(intermediates.len(), "intermediates")?);
            for &index in *intermediates {
                put_u32(out, index);
            }
            put_u32(out, len32(anchors.len(), "anchors")?);
            for &index in *anchors {
                put_u32(out, index);
            }
            put_context(out, context)?;
        }
    }
    Ok(())
}

/// The time, then the optional items in a length-prefixed region, each item
/// as in a field view.
fn put_context(out: &mut Vec<u8>, context: &PathContext) -> Result<(), EncodeError> {
    out.extend_from_slice(&context.time.to_le_bytes());
    let at = out.len();
    out.extend_from_slice(&[0; 4]);
    if let Some(purpose) = &context.purpose {
        put_item(out, ContextItem::Purpose.id(), |o| {
            match purpose {
                Purpose::ServerAuth => o.push(PurposeKind::ServerAuth.id()),
                Purpose::ClientAuth => o.push(PurposeKind::ClientAuth.id()),
                Purpose::Any => o.push(PurposeKind::Any.id()),
                Purpose::Oid(oid) => {
                    o.push(PurposeKind::Oid.id());
                    o.extend_from_slice(oid);
                }
            }
            Ok(())
        })?;
    }
    if let Some(name) = &context.peer_name {
        name.validate()?;
        put_item(out, ContextItem::PeerName.id(), |o| {
            let (kind, bytes) = match name {
                PeerName::Dns(b) => (PeerKind::Dns, b),
                PeerName::Ip(b) => (PeerKind::Ip, b),
                PeerName::Email(b) => (PeerKind::Email, b),
            };
            o.push(kind.id());
            o.extend_from_slice(bytes);
            Ok(())
        })?;
    }
    if let Some(depth) = context.max_depth {
        put_item(out, ContextItem::MaxDepth.id(), |o| {
            o.push(depth);
            Ok(())
        })?;
    }
    if let Some(policy) = &context.policy {
        put_item(out, ContextItem::Policy.id(), |o| {
            put_bool(o, policy.explicit);
            put_bool(o, policy.inhibit_any);
            put_bool(o, policy.inhibit_map);
            put_u32(o, len32(policy.initial.len(), "policy set")?);
            for oid in &policy.initial {
                put_bytes(o, oid)?;
            }
            Ok(())
        })?;
    }
    let len = len32(out.len() - at - 4, "context")?;
    out[at..at + 4].copy_from_slice(&len.to_le_bytes());
    Ok(())
}

fn put_handshake(out: &mut Vec<u8>, h: &Handshake) -> Result<(), EncodeError> {
    put_u32(out, h.contract_version);
    put_str(out, &h.name)?;
    put_str(out, &h.version)?;
    put_str(out, &h.build)?;
    let caps = &h.capabilities;

    let ops = sorted_ids(caps.ops.iter().copied());
    put_u16(out, len16(ops.len(), "ops")?);
    out.extend_from_slice(&ops);

    let mut algs: Vec<(u8, u8, Option<KeySizes>)> = caps
        .sig_algs
        .iter()
        .map(|(&(op, alg), &sizes)| (op.id(), alg.id(), sizes))
        .collect();
    algs.sort_unstable_by_key(|&(op, alg, _)| (op, alg));
    put_u16(out, len16(algs.len(), "sig_algs")?);
    for (op, alg, sizes) in algs {
        out.push(op);
        out.push(alg);
        match sizes {
            None => out.push(0),
            Some(s) => {
                out.push(1);
                put_u32(out, s.min_bits);
                put_u32(out, s.max_bits);
            }
        }
    }

    let fields = sorted_ids(caps.fields.iter().copied());
    put_u16(out, len16(fields.len(), "fields")?);
    out.extend_from_slice(&fields);

    let features = sorted_ids(caps.features.iter().copied());
    put_u16(out, len16(features.len(), "features")?);
    out.extend_from_slice(&features);
    Ok(())
}

fn put_verdict(out: &mut Vec<u8>, verdict: &Verdict) -> Result<(), EncodeError> {
    match verdict {
        Verdict::Accept(Response::Parsed(view)) => {
            out.push(VerdictKind::Parsed.id());
            put_view(out, view)?;
        }
        Verdict::Accept(Response::Verified) => out.push(VerdictKind::Verified.id()),
        Verdict::Accept(Response::Path { chain }) => {
            out.push(VerdictKind::PathOk.id());
            put_bool(out, chain.is_some());
            if let Some(chain) = chain {
                put_u32(out, len32(chain.len(), "chain")?);
                for &index in chain {
                    put_u32(out, index);
                }
            }
        }
        Verdict::Reject(reject) => {
            out.push(VerdictKind::Reject.id());
            out.push(reject.class.id());
            put_str(out, &reject.detail)?;
        }
        Verdict::Unsupported(cap) => {
            out.push(VerdictKind::Unsupported.id());
            out.push(cap.op.id());
            let mut flags = 0;
            if cap.sig_alg.is_some() {
                flags |= UNSUPPORTED_SIG_ALG;
            }
            if cap.key_bits.is_some() {
                flags |= UNSUPPORTED_KEY_BITS;
            }
            if cap.feature.is_some() {
                flags |= UNSUPPORTED_FEATURE;
            }
            out.push(flags);
            if let Some(alg) = cap.sig_alg {
                out.push(alg.id());
            }
            if let Some(bits) = cap.key_bits {
                put_u32(out, bits);
            }
            if let Some(feature) = cap.feature {
                out.push(feature.id());
            }
        }
    }
    Ok(())
}

fn put_time(out: &mut Vec<u8>, time: &Time) -> Result<(), EncodeError> {
    put_bool(out, time.tlv.is_some());
    out.extend_from_slice(&time.unix.to_le_bytes());
    if let Some(tlv) = &time.tlv {
        put_bytes(out, tlv)?;
    }
    Ok(())
}

fn put_name(out: &mut Vec<u8>, name: &Bytes) {
    out.push(name.provenance.id());
    out.extend_from_slice(&name.der);
}

/// Writes the presence octet of an optional extension and its body.
fn put_extension_view<T>(
    out: &mut Vec<u8>,
    value: &Option<T>,
    body: impl FnOnce(&mut Vec<u8>, &T) -> Result<(), EncodeError>,
) -> Result<(), EncodeError> {
    match value {
        None => out.push(0),
        Some(v) => {
            out.push(1);
            body(out, v)?;
        }
    }
    Ok(())
}

fn put_view(out: &mut Vec<u8>, view: &FieldView) -> Result<(), EncodeError> {
    use crate::Field;

    if let Some(serial) = &view.serial {
        put_item(out, Field::Serial.id(), |o| {
            o.extend_from_slice(serial);
            Ok(())
        })?;
    }
    if let Some(issuer) = &view.issuer {
        put_item(out, Field::Issuer.id(), |o| {
            put_name(o, issuer);
            Ok(())
        })?;
    }
    if let Some(subject) = &view.subject {
        put_item(out, Field::Subject.id(), |o| {
            put_name(o, subject);
            Ok(())
        })?;
    }
    if let Some(validity) = &view.validity {
        put_item(out, Field::Validity.id(), |o| {
            put_time(o, &validity.not_before)?;
            put_time(o, &validity.not_after)
        })?;
    }
    if let Some(spki) = &view.spki {
        put_item(out, Field::Spki.id(), |o| {
            o.extend_from_slice(spki);
            Ok(())
        })?;
    }
    if let Some(extensions) = &view.extensions {
        put_item(out, Field::Extensions.id(), |o| {
            put_u32(o, len32(extensions.len(), "extension list")?);
            for ext in extensions {
                put_bytes(o, &ext.oid)?;
                put_bool(o, ext.critical);
                put_bytes(o, &ext.value)?;
            }
            Ok(())
        })?;
    }
    if let Some(bc) = &view.basic_constraints {
        put_item(out, Field::BasicConstraints.id(), |o| {
            put_extension_view(o, bc, |o, bc| {
                put_bool(o, bc.ca);
                put_bool(o, bc.path_len.is_some());
                if let Some(len) = &bc.path_len {
                    put_bytes(o, len)?;
                }
                Ok(())
            })
        })?;
    }
    if let Some(ku) = &view.key_usage {
        put_item(out, Field::KeyUsage.id(), |o| {
            put_extension_view(o, ku, |o, bits| {
                o.extend_from_slice(bits);
                Ok(())
            })
        })?;
    }
    if let Some(eku) = &view.ext_key_usage {
        put_item(out, Field::ExtKeyUsage.id(), |o| {
            put_extension_view(o, eku, |o, oids| {
                put_u32(o, len32(oids.len(), "extKeyUsage")?);
                for oid in oids {
                    put_bytes(o, oid)?;
                }
                Ok(())
            })
        })?;
    }
    if let Some(san) = &view.subject_alt_name {
        put_item(out, Field::SubjectAltName.id(), |o| {
            put_extension_view(o, san, |o, names| {
                put_u32(o, len32(names.len(), "subjectAltName")?);
                for name in names {
                    if name.tag > MAX_GENERAL_NAME_TAG {
                        return Err(EncodeError::GeneralNameTag(name.tag));
                    }
                    o.push(name.tag);
                    put_bytes(o, &name.value)?;
                }
                Ok(())
            })
        })?;
    }
    Ok(())
}

// Decoding

struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Reader { buf }
    }

    fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        if n > self.buf.len() {
            return Err(DecodeError::Truncated);
        }
        let (head, tail) = self.buf.split_at(n);
        self.buf = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        self.take(N)?.try_into().map_err(|_| DecodeError::Truncated)
    }

    fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.array::<1>()?[0])
    }

    fn u16(&mut self) -> Result<u16, DecodeError> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32, DecodeError> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn i64(&mut self) -> Result<i64, DecodeError> {
        Ok(i64::from_le_bytes(self.array()?))
    }

    fn bool(&mut self) -> Result<bool, DecodeError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(DecodeError::BadBool(other)),
        }
    }

    /// Takes a length-prefixed byte string; the length is checked against the
    /// bytes that remain before anything is allocated.
    fn bytes(&mut self) -> Result<&'a [u8], DecodeError> {
        let len = self.u32()?;
        self.take(usize::try_from(len).map_err(|_| DecodeError::Truncated)?)
    }

    fn string(&mut self) -> Result<String, DecodeError> {
        std::str::from_utf8(self.bytes()?)
            .map(str::to_owned)
            .map_err(|_| DecodeError::Utf8)
    }

    fn id<T: WireId>(&mut self) -> Result<T, DecodeError> {
        let id = self.u8()?;
        T::from_id(id).ok_or(DecodeError::UnknownId { kind: T::NAME, id })
    }

    fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.buf)
    }

    /// Checks that `count` items of at least `min_item` octets can fit in the
    /// bytes that remain, and returns it as a `usize`.
    fn check_count(
        &self,
        what: &'static str,
        count: u32,
        min_item: usize,
    ) -> Result<usize, DecodeError> {
        let too_large = DecodeError::CountTooLarge { what, count };
        let n = usize::try_from(count).map_err(|_| too_large.clone())?;
        match n.checked_mul(min_item) {
            Some(need) if need <= self.buf.len() => Ok(n),
            _ => Err(too_large),
        }
    }

    fn finish(self) -> Result<(), DecodeError> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(DecodeError::Trailing(self.buf.len()))
        }
    }
}

/// Reads a list of one-octet ids that must be strictly ascending.
fn read_id_list<T: WireId + Ord>(r: &mut Reader<'_>) -> Result<BTreeSet<T>, DecodeError> {
    let count = u32::from(r.u16()?);
    let n = r.check_count(T::NAME, count, 1)?;
    let mut set = BTreeSet::new();
    let mut prev = 0;
    for _ in 0..n {
        let id = r.u8()?;
        if id <= prev {
            return Err(DecodeError::NotAscending(T::NAME));
        }
        prev = id;
        set.insert(T::from_id(id).ok_or(DecodeError::UnknownId { kind: T::NAME, id })?);
    }
    Ok(set)
}

pub(super) fn decode_payload<'a>(
    ty: MsgType,
    payload: &'a [u8],
    limits: Limits,
) -> Result<Message<'a>, DecodeError> {
    let mut r = Reader::new(payload);
    let msg = match ty {
        MsgType::Hello => {
            let protocol_version = r.u16()?;
            let limits = Limits {
                max_frame: r.u32()?,
                max_batch: r.u32()?,
            };
            limits.validate()?;
            Message::Hello(Hello {
                protocol_version,
                limits,
            })
        }
        MsgType::Handshake => Message::Handshake(get_handshake(&mut r)?),
        MsgType::Batch => {
            let count = r.u32()?;
            if count > limits.max_batch {
                return Err(DecodeError::CountTooLarge {
                    what: "batch",
                    count,
                });
            }
            let n = r.check_count("batch", count, MIN_REQUEST)?;
            let mut entries = Vec::with_capacity(n);
            for _ in 0..n {
                entries.push(match r.id::<Op>()? {
                    Op::Parse => Entry::Plain(Request::Parse { der: r.bytes()? }),
                    Op::Verify => Entry::Plain(Request::Verify {
                        cert: r.bytes()?,
                        issuer_spki: r.bytes()?,
                    }),
                    Op::Path => Entry::Path(get_path(&mut r)?),
                });
            }
            Message::Batch(Batch::from_entries(entries))
        }
        MsgType::Verdict => {
            let index = r.u32()?;
            Message::Verdict {
                index,
                verdict: get_verdict(&mut r)?,
            }
        }
        MsgType::BatchEnd => Message::BatchEnd,
        MsgType::Bye => Message::Bye,
        MsgType::Error => {
            Message::Error(String::from_utf8(r.rest().to_vec()).map_err(|_| DecodeError::Utf8)?)
        }
    };
    r.finish()?;
    Ok(msg)
}

fn get_indices(r: &mut Reader<'_>, what: &'static str, pool: u32) -> Result<Vec<u32>, DecodeError> {
    let count = r.u32()?;
    let n = r.check_count(what, count, 4)?;
    let mut indices = Vec::with_capacity(n);
    for _ in 0..n {
        indices.push(get_index(r, pool)?);
    }
    Ok(indices)
}

fn get_index(r: &mut Reader<'_>, pool: u32) -> Result<u32, DecodeError> {
    let index = r.u32()?;
    if index >= pool {
        return Err(DecodeError::BadIndex(index));
    }
    Ok(index)
}

fn get_path<'a>(r: &mut Reader<'a>) -> Result<PathParts<'a>, DecodeError> {
    let count = r.u32()?;
    let n = r.check_count("certs", count, MIN_BYTES)?;
    let mut certs = Vec::with_capacity(n);
    for _ in 0..n {
        certs.push(r.bytes()?);
    }
    let leaf = get_index(r, count)?;
    let intermediates = get_indices(r, "intermediates", count)?;
    let anchors = get_indices(r, "anchors", count)?;
    let time = r.i64()?;
    let mut context = PathContext {
        time,
        ..PathContext::default()
    };
    let mut items = Reader::new(r.bytes()?);
    let mut prev = 0;
    while !items.is_empty() {
        let id = items.u8()?;
        let kind = ContextItem::from_id(id).ok_or(DecodeError::UnknownId {
            kind: ContextItem::NAME,
            id,
        })?;
        if id <= prev {
            return Err(DecodeError::NotAscending(ContextItem::NAME));
        }
        prev = id;
        let mut item = Reader::new(items.bytes()?);
        match kind {
            ContextItem::Purpose => {
                context.purpose = Some(match item.id::<PurposeKind>()? {
                    PurposeKind::ServerAuth => Purpose::ServerAuth,
                    PurposeKind::ClientAuth => Purpose::ClientAuth,
                    PurposeKind::Any => Purpose::Any,
                    PurposeKind::Oid => Purpose::Oid(item.rest().to_vec()),
                });
            }
            ContextItem::PeerName => {
                let kind = item.id::<PeerKind>()?;
                let name = item.rest().to_vec();
                let name = match kind {
                    PeerKind::Dns => PeerName::Dns(name),
                    PeerKind::Ip => PeerName::Ip(name),
                    PeerKind::Email => PeerName::Email(name),
                };
                name.validate()?;
                context.peer_name = Some(name);
            }
            ContextItem::MaxDepth => context.max_depth = Some(item.u8()?),
            ContextItem::Policy => {
                let explicit = item.bool()?;
                let inhibit_any = item.bool()?;
                let inhibit_map = item.bool()?;
                let count = item.u32()?;
                let n = item.check_count("policy set", count, MIN_BYTES)?;
                let mut initial = Vec::with_capacity(n);
                for _ in 0..n {
                    initial.push(item.bytes()?.to_vec());
                }
                context.policy = Some(PolicyInput {
                    initial,
                    explicit,
                    inhibit_any,
                    inhibit_map,
                });
            }
        }
        item.finish()?;
    }
    Ok(PathParts {
        certs,
        leaf,
        intermediates,
        anchors,
        context,
    })
}

fn get_handshake(r: &mut Reader<'_>) -> Result<Handshake, DecodeError> {
    let contract_version = r.u32()?;
    let name = r.string()?;
    let version = r.string()?;
    let build = r.string()?;
    let ops = read_id_list::<Op>(r)?;

    let count = u32::from(r.u16()?);
    let n = r.check_count("sig_algs", count, 3)?;
    let mut sig_algs = BTreeMap::new();
    let mut prev = (0, 0);
    for _ in 0..n {
        let op_id = r.u8()?;
        let alg_id = r.u8()?;
        if (op_id, alg_id) <= prev {
            return Err(DecodeError::NotAscending("sig_algs"));
        }
        prev = (op_id, alg_id);
        let op = Op::from_id(op_id).ok_or(DecodeError::UnknownId {
            kind: Op::NAME,
            id: op_id,
        })?;
        let alg = SigAlg::from_id(alg_id).ok_or(DecodeError::UnknownId {
            kind: SigAlg::NAME,
            id: alg_id,
        })?;
        let sizes = if r.bool()? {
            Some(KeySizes {
                min_bits: r.u32()?,
                max_bits: r.u32()?,
            })
        } else {
            None
        };
        sig_algs.insert((op, alg), sizes);
    }

    let fields = read_id_list(r)?;
    let features = read_id_list::<Feature>(r)?;
    Ok(Handshake {
        contract_version,
        name,
        version,
        build,
        capabilities: Capabilities {
            ops,
            sig_algs,
            fields,
            features,
        },
    })
}

fn get_verdict(r: &mut Reader<'_>) -> Result<Verdict, DecodeError> {
    Ok(match r.id::<VerdictKind>()? {
        VerdictKind::Parsed => {
            let view = get_view(r.rest())?;
            Verdict::Accept(Response::Parsed(Box::new(view)))
        }
        VerdictKind::Verified => Verdict::Accept(Response::Verified),
        VerdictKind::PathOk => {
            let chain = if r.bool()? {
                let count = r.u32()?;
                let n = r.check_count("chain", count, 4)?;
                let mut chain = Vec::with_capacity(n);
                for _ in 0..n {
                    chain.push(r.u32()?);
                }
                Some(chain)
            } else {
                None
            };
            Verdict::Accept(Response::Path { chain })
        }
        VerdictKind::Reject => Verdict::Reject(Reject {
            class: r.id()?,
            detail: r.string()?,
        }),
        VerdictKind::Unsupported => {
            let op = r.id()?;
            let flags = r.u8()?;
            if flags & !(UNSUPPORTED_SIG_ALG | UNSUPPORTED_KEY_BITS | UNSUPPORTED_FEATURE) != 0 {
                return Err(DecodeError::BadFlags(flags));
            }
            let sig_alg = if flags & UNSUPPORTED_SIG_ALG != 0 {
                Some(r.id()?)
            } else {
                None
            };
            let key_bits = if flags & UNSUPPORTED_KEY_BITS != 0 {
                Some(r.u32()?)
            } else {
                None
            };
            let feature = if flags & UNSUPPORTED_FEATURE != 0 {
                Some(r.id()?)
            } else {
                None
            };
            Verdict::Unsupported(Capability {
                op,
                sig_alg,
                key_bits,
                feature,
            })
        }
    })
}

fn get_time(r: &mut Reader<'_>) -> Result<Time, DecodeError> {
    let has_tlv = r.bool()?;
    let unix = r.i64()?;
    let tlv = if has_tlv {
        Some(r.bytes()?.to_vec())
    } else {
        None
    };
    Ok(Time { tlv, unix })
}

fn get_name(r: &mut Reader<'_>) -> Result<Bytes, DecodeError> {
    Ok(Bytes {
        provenance: r.id()?,
        der: r.rest().to_vec(),
    })
}

/// Reads the presence octet of an optional extension and, when it is set, the
/// body.
fn get_extension_view<T>(
    r: &mut Reader<'_>,
    body: impl FnOnce(&mut Reader<'_>) -> Result<T, DecodeError>,
) -> Result<Option<T>, DecodeError> {
    if r.bool()? {
        body(r).map(Some)
    } else {
        Ok(None)
    }
}

fn get_view(items: &[u8]) -> Result<FieldView, DecodeError> {
    use crate::Field;

    let mut r = Reader::new(items);
    let mut view = FieldView::default();
    let mut prev = 0;
    while !r.is_empty() {
        let id = r.u8()?;
        let field = Field::from_id(id).ok_or(DecodeError::UnknownId {
            kind: Field::NAME,
            id,
        })?;
        if id <= prev {
            return Err(DecodeError::NotAscending(Field::NAME));
        }
        prev = id;
        let mut item = Reader::new(r.bytes()?);
        match field {
            Field::Serial => view.serial = Some(item.rest().to_vec()),
            Field::Issuer => view.issuer = Some(get_name(&mut item)?),
            Field::Subject => view.subject = Some(get_name(&mut item)?),
            Field::Validity => {
                view.validity = Some(Validity {
                    not_before: get_time(&mut item)?,
                    not_after: get_time(&mut item)?,
                });
            }
            Field::Spki => view.spki = Some(item.rest().to_vec()),
            Field::Extensions => {
                let count = item.u32()?;
                let n = item.check_count("extensions", count, MIN_EXTENSION)?;
                let mut list = Vec::with_capacity(n);
                for _ in 0..n {
                    list.push(Extension {
                        oid: item.bytes()?.to_vec(),
                        critical: item.bool()?,
                        value: item.bytes()?.to_vec(),
                    });
                }
                view.extensions = Some(list);
            }
            Field::BasicConstraints => {
                view.basic_constraints = Some(get_extension_view(&mut item, |r| {
                    let ca = r.bool()?;
                    let path_len = if r.bool()? {
                        Some(r.bytes()?.to_vec())
                    } else {
                        None
                    };
                    Ok(BasicConstraints { ca, path_len })
                })?);
            }
            Field::KeyUsage => {
                view.key_usage = Some(get_extension_view(&mut item, |r| Ok(r.rest().to_vec()))?);
            }
            Field::ExtKeyUsage => {
                view.ext_key_usage = Some(get_extension_view(&mut item, |r| {
                    let count = r.u32()?;
                    let n = r.check_count("extKeyUsage", count, MIN_BYTES)?;
                    let mut oids = Vec::with_capacity(n);
                    for _ in 0..n {
                        oids.push(r.bytes()?.to_vec());
                    }
                    Ok(oids)
                })?);
            }
            Field::SubjectAltName => {
                view.subject_alt_name = Some(get_extension_view(&mut item, |r| {
                    let count = r.u32()?;
                    let n = r.check_count("subjectAltName", count, MIN_GENERAL_NAME)?;
                    let mut names = Vec::with_capacity(n);
                    for _ in 0..n {
                        let tag = r.u8()?;
                        if tag > MAX_GENERAL_NAME_TAG {
                            return Err(DecodeError::GeneralNameTag(tag));
                        }
                        names.push(GeneralName {
                            tag,
                            value: r.bytes()?.to_vec(),
                        });
                    }
                    Ok(names)
                })?);
            }
        }
        item.finish()?;
    }
    Ok(view)
}
