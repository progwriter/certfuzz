// SPDX-License-Identifier: Apache-2.0
//! The wire codec of the process transport.
//!
//! The format is specified in `spec/adapter-protocol.md`, which is normative;
//! this module is the Rust implementation, and workers in other languages
//! are written from the text. A stream starts with a
//! preamble in each direction, then carries frames: a `u32` little-endian
//! payload length, a type octet and the payload.
//!
//! The format is certfuzz's own protocol, written by hand like the project's
//! ASN.1 code: a C, Go or Java worker must implement it from the spec, which
//! rules out a Rust-only serialization crate (`postcard`) or an unmaintained
//! one (`bincode`). The decoder is bounded: it checks every
//! length and count against the frame limit and the bytes that remain before
//! allocating, never panics on any input, and rejects unknown ids, trailing
//! bytes and any encoding the encoder would not produce, so decoding and then
//! encoding a message reproduces its bytes.
//!
//! This module owns the byte layout. It must not contain processes, timing,
//! the conversation order of a session (which message may follow which) or
//! any use of the messages beyond encoding them.

mod batch;
mod error;
mod ids;
mod payload;

use std::io::Read;

pub use batch::Batch;
pub use error::{DecodeError, EncodeError, InvalidLimits, ReadError};
pub use ids::{MsgType, WireId};

use crate::{Handshake, Verdict};

/// The first four octets of each direction of a stream.
pub const MAGIC: [u8; 4] = *b"CFZ1";

/// The newest protocol version this codec implements, and the one the driver
/// announces in its preamble. Any change to the format increases it. Version
/// 2 adds the path operation: [`Op::Path`](crate::Op::Path), its request, the
/// verdict kind of its answer, and the ids that go with them. Version 3 adds
/// the feature [`PolicyExtensions`](crate::Feature::PolicyExtensions) (id 22)
/// and nothing else.
pub const PROTOCOL_VERSION: u16 = 3;

/// The oldest protocol version the driver still speaks. A driver speaks the
/// version in the preamble of the worker if it is from here to
/// [`PROTOCOL_VERSION`]. The codec does not know which version a session
/// speaks: a driver that speaks version 1 must not send a path request or
/// accept a handshake that declares what version 2 added, and one that speaks
/// version 2 must not accept a handshake that declares what version 3 added
/// (spec section 7).
pub const MIN_PROTOCOL_VERSION: u16 = 1;

/// Whether a driver implements the protocol version `version`.
#[must_use]
pub fn is_supported_version(version: u16) -> bool {
    (MIN_PROTOCOL_VERSION..=PROTOCOL_VERSION).contains(&version)
}

/// What a worker of version 2 writes to its standard error before each
/// frame it sends (spec section 9), so that the driver can tell which request
/// wrote what there: everything on standard error before the marker of a
/// frame was written before that frame. The driver removes the markers from
/// what it reports.
pub const STDERR_MARKER: [u8; 10] = *b"\0certfuzz\0";

/// The length of the stream preamble: the magic and the version.
pub const PREAMBLE_LEN: usize = 6;

/// The length of a frame header: the payload length and the type.
pub const HEADER_LEN: usize = 5;

/// The most that one frame and one batch may carry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The largest payload of a frame, in octets.
    pub max_frame: u32,
    /// The most requests in a BATCH.
    pub max_batch: u32,
}

impl Limits {
    /// The smallest `max_frame` a HELLO may set: 64 KiB, which holds the
    /// largest request or verdict of the algorithms known today with room to
    /// spare (a self-signed ML-DSA-87 certificate is 7.6 KB, and a
    /// verification request with its issuer key about 10 KB). The driver
    /// chooses a `max_frame` at least as large as its largest request and
    /// the largest verdict it expects.
    pub const MIN_FRAME: u32 = 1 << 16;
    /// The largest `max_frame` a HELLO may set: 64 MiB. Decoding allocates
    /// several times the frame size (the read buffer, which grows by
    /// doubling, and the owned message, whose small items cost more than
    /// their encoding: about 6 to 8 times in the worst case), so the bound
    /// is what one frame may cost a peer.
    pub const HARD_MAX_FRAME: u32 = 1 << 26;
    /// The largest `max_batch` a HELLO may set.
    pub const HARD_MAX_BATCH: u32 = 1 << 20;

    /// The limits in force before a HELLO sets others, and the driver's
    /// default.
    pub const DEFAULT: Limits = Limits {
        max_frame: 1 << 24,
        max_batch: 4096,
    };

    /// Checks that the limits are inside the range a HELLO may set.
    ///
    /// # Errors
    ///
    /// Names the limit that is out of range.
    pub fn validate(self) -> Result<(), InvalidLimits> {
        if !(Self::MIN_FRAME..=Self::HARD_MAX_FRAME).contains(&self.max_frame) {
            return Err(InvalidLimits::MaxFrame(self.max_frame));
        }
        if !(1..=Self::HARD_MAX_BATCH).contains(&self.max_batch) {
            return Err(InvalidLimits::MaxBatch(self.max_batch));
        }
        Ok(())
    }
}

/// The payload of a HELLO.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hello {
    /// The protocol version of the driver.
    pub protocol_version: u16,
    /// The limits that apply to every frame after the HELLO, both ways.
    pub limits: Limits,
}

/// One message of the protocol.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message<'a> {
    /// Driver to worker.
    Hello(Hello),
    /// Worker to driver.
    Handshake(Handshake),
    /// Driver to worker: requests, borrowed from the decoded payload.
    Batch(Batch<'a>),
    /// Worker to driver: the answer to the request at `index` of the batch.
    Verdict {
        /// The position of the request in the batch.
        index: u32,
        /// The answer.
        verdict: Verdict,
    },
    /// Worker to driver.
    BatchEnd,
    /// Either direction: a fatal error.
    Error(String),
    /// Driver to worker.
    Bye,
}

impl Message<'_> {
    /// The frame type of the message.
    #[must_use]
    pub fn msg_type(&self) -> MsgType {
        match self {
            Message::Hello(_) => MsgType::Hello,
            Message::Handshake(_) => MsgType::Handshake,
            Message::Batch(_) => MsgType::Batch,
            Message::Verdict { .. } => MsgType::Verdict,
            Message::BatchEnd => MsgType::BatchEnd,
            Message::Error(_) => MsgType::Error,
            Message::Bye => MsgType::Bye,
        }
    }
}

/// The preamble each side writes first.
#[must_use]
pub fn encode_preamble() -> [u8; PREAMBLE_LEN] {
    let mut out = [0; PREAMBLE_LEN];
    out[..4].copy_from_slice(&MAGIC);
    out[4..].copy_from_slice(&PROTOCOL_VERSION.to_le_bytes());
    out
}

/// Checks the magic of a preamble and returns the version the peer speaks.
///
/// # Errors
///
/// [`DecodeError::BadMagic`] if the first four octets are not [`MAGIC`].
pub fn decode_preamble(bytes: [u8; PREAMBLE_LEN]) -> Result<u16, DecodeError> {
    if bytes[..4] != MAGIC {
        return Err(DecodeError::BadMagic);
    }
    Ok(u16::from_le_bytes([bytes[4], bytes[5]]))
}

/// Appends the frame of `msg` to `out`. On an error `out` is left as it was.
///
/// # Errors
///
/// If the payload exceeds `limits.max_frame`, a batch exceeds
/// `limits.max_batch`, a HELLO carries invalid limits or a length does not
/// fit its field.
pub fn encode_message(
    msg: &Message<'_>,
    limits: Limits,
    out: &mut Vec<u8>,
) -> Result<(), EncodeError> {
    let start = out.len();
    out.extend_from_slice(&[0; 4]);
    out.push(msg.msg_type().id());
    let result = payload::encode_payload(msg, limits, out).and_then(|()| {
        let len = out.len() - start - HEADER_LEN;
        match u32::try_from(len) {
            Ok(n) if n <= limits.max_frame => {
                out[start..start + 4].copy_from_slice(&n.to_le_bytes());
                Ok(())
            }
            _ => Err(EncodeError::FrameTooLarge {
                len,
                max: limits.max_frame,
            }),
        }
    });
    if result.is_err() {
        out.truncate(start);
    }
    result
}

/// Checks a frame header against the limits and returns the type and the
/// payload length. Nothing is allocated for the payload before this succeeds.
///
/// # Errors
///
/// An unknown type id, or a length above `limits.max_frame`.
pub fn decode_header(
    header: [u8; HEADER_LEN],
    limits: Limits,
) -> Result<(MsgType, usize), DecodeError> {
    let len = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
    if len > limits.max_frame {
        return Err(DecodeError::FrameTooLarge {
            len,
            max: limits.max_frame,
        });
    }
    let ty = MsgType::from_id(header[4]).ok_or(DecodeError::UnknownId {
        kind: MsgType::NAME,
        id: header[4],
    })?;
    let len = usize::try_from(len).map_err(|_| DecodeError::FrameTooLarge {
        len,
        max: limits.max_frame,
    })?;
    Ok((ty, len))
}

/// Decodes the payload of a frame whose header [`decode_header`] accepted.
///
/// # Errors
///
/// If the payload is not exactly one valid message of type `ty`.
pub fn decode_message(
    ty: MsgType,
    payload: &[u8],
    limits: Limits,
) -> Result<Message<'_>, DecodeError> {
    payload::decode_payload(ty, payload, limits)
}

/// Decodes the frame at the start of `bytes` and returns it with the number
/// of octets it occupies.
///
/// # Errors
///
/// If the header or the payload is invalid or `bytes` ends inside the frame.
pub fn decode_frame(bytes: &[u8], limits: Limits) -> Result<(Message<'_>, usize), DecodeError> {
    let header: [u8; HEADER_LEN] = bytes
        .get(..HEADER_LEN)
        .and_then(|h| h.try_into().ok())
        .ok_or(DecodeError::Truncated)?;
    let (ty, len) = decode_header(header, limits)?;
    let end = HEADER_LEN.checked_add(len).ok_or(DecodeError::Truncated)?;
    let payload = bytes.get(HEADER_LEN..end).ok_or(DecodeError::Truncated)?;
    Ok((decode_message(ty, payload, limits)?, end))
}

/// Reads one frame from `reader` into `buf` and decodes it. `buf` is
/// replaced; the message borrows from it. `None` is a clean end of the
/// stream: no octet of a header was left, which is where end of input means
/// BYE (spec 5.0).
///
/// The buffer grows with the octets that arrive, not with the length the
/// header claims, so a lying length costs nothing before the stream ends.
///
/// # Errors
///
/// [`ReadError::Io`] if the stream fails or ends inside the header (an
/// `UnexpectedEof`), and [`ReadError::Decode`] if the header or payload is
/// invalid or the stream ends inside the payload.
pub fn read_message<'b, R: Read>(
    reader: &mut R,
    limits: Limits,
    buf: &'b mut Vec<u8>,
) -> Result<Option<Message<'b>>, ReadError> {
    let mut header = [0; HEADER_LEN];
    loop {
        match reader.read(&mut header[..1]) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    reader.read_exact(&mut header[1..])?;
    let (ty, len) = decode_header(header, limits)?;
    buf.clear();
    let want = u64::try_from(len).map_err(|_| DecodeError::Truncated)?;
    reader.take(want).read_to_end(buf)?;
    if buf.len() != len {
        return Err(DecodeError::Truncated.into());
    }
    Ok(Some(decode_message(ty, buf, limits)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        BasicConstraints, Bytes, Capabilities, Capability, Extension, Feature, Field, FieldView,
        GeneralName, InvalidPeerName, KeySizes, Op, PathContext, PeerName, PolicyInput, Provenance,
        Purpose, Reject, RejectClass, Request, Response, SigAlg, Time, Validity,
    };
    use std::io::Cursor;

    const LIMITS: Limits = Limits {
        max_frame: 1 << 16,
        max_batch: 64,
    };

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn encode(msg: &Message<'_>) -> Vec<u8> {
        let mut out = Vec::new();
        encode_message(msg, LIMITS, &mut out).expect("encodes");
        out
    }

    fn sample_view() -> FieldView {
        FieldView {
            serial: Some(vec![0x01, 0x02]),
            issuer: Some(Bytes {
                der: vec![0x30, 0x00],
                provenance: Provenance::Original,
            }),
            subject: Some(Bytes {
                der: vec![0x30, 0x01, 0x05],
                provenance: Provenance::Reencoded,
            }),
            validity: Some(Validity {
                not_before: Time {
                    tlv: Some(vec![0x17, 0x01, 0x30]),
                    unix: 1_000,
                },
                not_after: Time {
                    tlv: None,
                    unix: -5,
                },
            }),
            spki: Some(vec![0x30, 0x03, 0x01, 0x02, 0x03]),
            extensions: Some(vec![Extension {
                oid: vec![0x55, 0x1d, 0x13],
                critical: true,
                value: vec![0x30, 0x00],
            }]),
            basic_constraints: Some(Some(BasicConstraints {
                ca: true,
                path_len: Some(vec![0x00]),
            })),
            key_usage: Some(Some(vec![0x05, 0xa0])),
            ext_key_usage: Some(Some(vec![vec![0x2b, 0x06]])),
            subject_alt_name: Some(Some(vec![GeneralName {
                tag: 2,
                value: b"a.b".to_vec(),
            }])),
        }
    }

    fn sample_handshake() -> Handshake {
        let mut caps = Capabilities::default();
        caps.ops.insert(Op::Parse);
        caps.ops.insert(Op::Verify);
        caps.sig_algs.insert((Op::Verify, SigAlg::Ed25519), None);
        caps.sig_algs.insert(
            (Op::Verify, SigAlg::RsaPkcs1Sha256),
            Some(KeySizes {
                min_bits: 2048,
                max_bits: 4096,
            }),
        );
        caps.fields.insert(Field::Serial);
        caps.fields.insert(Field::SubjectAltName);
        caps.features.insert(Feature::RejectsTrailingData);
        Handshake {
            contract_version: crate::CONTRACT_VERSION,
            name: "demo".to_owned(),
            version: "1.0".to_owned(),
            build: "x".to_owned(),
            capabilities: caps,
        }
    }

    fn sample_path_handshake() -> Handshake {
        let mut caps = Capabilities::default();
        caps.ops.insert(Op::Path);
        caps.sig_algs.insert((Op::Path, SigAlg::Ed25519), None);
        caps.features.insert(Feature::PeerNameDns);
        caps.features.insert(Feature::ReportsChain);
        Handshake {
            contract_version: crate::CONTRACT_VERSION,
            name: "p".to_owned(),
            version: "2".to_owned(),
            build: String::new(),
            capabilities: caps,
        }
    }

    fn sample_context() -> PathContext {
        PathContext {
            time: 1_000,
            purpose: Some(Purpose::Oid(vec![0x2b, 0x06])),
            peer_name: Some(PeerName::Dns(b"a.b".to_vec())),
            max_depth: Some(3),
            policy: Some(PolicyInput {
                initial: vec![vec![0x55, 0x1d]],
                explicit: true,
                inhibit_any: false,
                inhibit_map: true,
            }),
        }
    }

    const SAMPLE_CERTS: [&[u8]; 3] = [&[0x30, 0x00], &[0x30], &[]];

    fn goldens() -> Vec<(&'static str, Message<'static>, &'static str)> {
        static CONTEXT: std::sync::LazyLock<PathContext> = std::sync::LazyLock::new(sample_context);
        static MINIMAL: std::sync::LazyLock<PathContext> =
            std::sync::LazyLock::new(|| PathContext {
                time: -1,
                ..PathContext::default()
            });
        vec![
            (
                "hello",
                Message::Hello(Hello {
                    protocol_version: PROTOCOL_VERSION,
                    limits: LIMITS,
                }),
                HELLO,
            ),
            (
                "handshake",
                Message::Handshake(sample_handshake()),
                HANDSHAKE,
            ),
            (
                "handshake-path",
                Message::Handshake(sample_path_handshake()),
                HANDSHAKE_PATH,
            ),
            (
                "batch",
                Message::Batch(Batch::new(&[
                    Request::Parse { der: &[0x30, 0x00] },
                    Request::Verify {
                        cert: &[0x30],
                        issuer_spki: &[0x30, 0x00],
                    },
                ])),
                BATCH,
            ),
            (
                "batch-path",
                Message::Batch(Batch::new(&[Request::Path {
                    certs: &SAMPLE_CERTS,
                    leaf: 1,
                    intermediates: &[2, 0],
                    anchors: &[0],
                    context: &CONTEXT,
                }])),
                BATCH_PATH,
            ),
            (
                "batch-path-minimal",
                Message::Batch(Batch::new(&[Request::Path {
                    certs: &[&[0x30]],
                    leaf: 0,
                    intermediates: &[],
                    anchors: &[],
                    context: &MINIMAL,
                }])),
                BATCH_PATH_MINIMAL,
            ),
            (
                "verdict-parsed",
                Message::Verdict {
                    index: 1,
                    verdict: Verdict::Accept(Response::Parsed(Box::new(sample_view()))),
                },
                VERDICT_PARSED,
            ),
            (
                "verdict-verified",
                Message::Verdict {
                    index: 0,
                    verdict: Verdict::Accept(Response::Verified),
                },
                VERDICT_VERIFIED,
            ),
            (
                "verdict-path-ok",
                Message::Verdict {
                    index: 1,
                    verdict: Verdict::Accept(Response::Path {
                        chain: Some(vec![1, 2, 0]),
                    }),
                },
                VERDICT_PATH_OK,
            ),
            (
                "verdict-path-ok-no-chain",
                Message::Verdict {
                    index: 0,
                    verdict: Verdict::Accept(Response::Path { chain: None }),
                },
                VERDICT_PATH_OK_NO_CHAIN,
            ),
            (
                "verdict-reject",
                Message::Verdict {
                    index: 2,
                    verdict: Verdict::Reject(Reject {
                        class: RejectClass::Encoding,
                        detail: "bad".to_owned(),
                    }),
                },
                VERDICT_REJECT,
            ),
            (
                "verdict-unsupported",
                Message::Verdict {
                    index: 3,
                    verdict: Verdict::Unsupported(Capability {
                        op: Op::Verify,
                        sig_alg: Some(SigAlg::RsaPkcs1Sha256),
                        key_bits: Some(1024),
                        feature: Some(Feature::RejectsTrailingData),
                    }),
                },
                VERDICT_UNSUPPORTED,
            ),
            ("batch-end", Message::BatchEnd, BATCH_END),
            ("error", Message::Error("oops".to_owned()), ERROR),
            ("bye", Message::Bye, BYE),
        ]
    }

    const HELLO: &str = "0a0000000103000000010040000000";
    const HANDSHAKE: &str = "3300000002010000000400000064656d6f03000000312e3001000000780200010202000202010008000000100000020c000200010a010001";
    const HANDSHAKE_PATH: &str =
        "20000000020100000001000000700100000032000000000100030100030c00000002000214";
    const BATCH_PATH: &str = "6500000003010000000303000000020000003000010000003000000000010000000200000002000000000000000100000000000000e803000000000000290000000103000000042b06020400000001612e62030100000003040d0000000100010100000002000000551d";
    const BATCH_PATH_MINIMAL: &str =
        "26000000030100000003010000000100000030000000000000000000000000ffffffffffffffff00000000";
    const VERDICT_PATH_OK: &str = "160000000401000000050103000000010000000200000000000000";
    const VERDICT_PATH_OK_NO_CHAIN: &str = "0600000004000000000500";
    const BATCH: &str = "17000000030200000001020000003000020100000030020000003000";
    const VERDICT_PARSED: &str = "93000000040100000001010200000001020203000000013000030400000002300105041900000001e8030000000000000300000017013000fbffffffffffffff0505000000300301020306120000000100000003000000551d13010200000030000708000000010101010000000008030000000105a0090b0000000101000000020000002b060a0d00000001010000000203000000612e62";
    const VERDICT_VERIFIED: &str = "05000000040000000002";
    const VERDICT_REJECT: &str = "0d0000000402000000030103000000626164";
    const VERDICT_UNSUPPORTED: &str = "0d0000000403000000040207020004000001";
    const BATCH_END: &str = "0000000005";
    const ERROR: &str = "04000000066f6f7073";
    const BYE: &str = "0000000007";

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, n: usize) -> usize {
            usize::try_from(self.next() % u64::try_from(n).unwrap()).unwrap()
        }

        fn flag(&mut self) -> bool {
            self.next() & 1 == 1
        }

        fn bytes(&mut self, max: usize) -> Vec<u8> {
            let n = self.below(max + 1);
            (0..n).map(|_| self.next().to_le_bytes()[0]).collect()
        }

        fn string(&mut self) -> String {
            let n = self.below(12);
            (0..n)
                .map(|_| ['a', 'Z', '0', ' ', 'é', '€', '\u{1F600}'][self.below(7)])
                .collect()
        }

        fn pick<T: Copy>(&mut self, all: &[T]) -> T {
            all[self.below(all.len())]
        }

        fn subset<T: Copy + Ord>(&mut self, all: &[T]) -> std::collections::BTreeSet<T> {
            all.iter().copied().filter(|_| self.flag()).collect()
        }

        fn opt<T>(&mut self, f: impl FnOnce(&mut Self) -> T) -> Option<T> {
            if self.flag() { Some(f(self)) } else { None }
        }

        fn list<T>(&mut self, mut f: impl FnMut(&mut Self) -> T) -> Vec<T> {
            let n = self.below(4);
            (0..n).map(|_| f(self)).collect()
        }
    }

    fn random_time(r: &mut Rng) -> Time {
        Time {
            tlv: r.opt(|r| r.bytes(20)),
            unix: i64::from_le_bytes(r.next().to_le_bytes()),
        }
    }

    fn random_name(r: &mut Rng) -> Bytes {
        Bytes {
            der: r.bytes(30),
            provenance: r.pick(&[Provenance::Original, Provenance::Reencoded]),
        }
    }

    fn random_view(r: &mut Rng) -> FieldView {
        FieldView {
            serial: r.opt(|r| r.bytes(20)),
            issuer: r.opt(random_name),
            subject: r.opt(random_name),
            validity: r.opt(|r| Validity {
                not_before: random_time(r),
                not_after: random_time(r),
            }),
            spki: r.opt(|r| r.bytes(60)),
            extensions: r.opt(|r| {
                r.list(|r| Extension {
                    oid: r.bytes(9),
                    critical: r.flag(),
                    value: r.bytes(30),
                })
            }),
            basic_constraints: r.opt(|r| {
                r.opt(|r| BasicConstraints {
                    ca: r.flag(),
                    path_len: r.opt(|r| r.bytes(3)),
                })
            }),
            key_usage: r.opt(|r| r.opt(|r| r.bytes(4))),
            ext_key_usage: r.opt(|r| r.opt(|r| r.list(|r| r.bytes(9)))),
            subject_alt_name: r.opt(|r| {
                r.opt(|r| {
                    r.list(|r| GeneralName {
                        tag: u8::try_from(r.below(31)).unwrap(),
                        value: r.bytes(20),
                    })
                })
            }),
        }
    }

    struct RandomPath {
        certs: Vec<Vec<u8>>,
        leaf: u32,
        intermediates: Vec<u32>,
        anchors: Vec<u32>,
        context: PathContext,
    }

    fn random_index(r: &mut Rng, pool: usize) -> u32 {
        u32::try_from(r.below(pool)).unwrap()
    }

    fn random_context(r: &mut Rng) -> PathContext {
        PathContext {
            time: i64::from_le_bytes(r.next().to_le_bytes()),
            purpose: r.opt(|r| match r.below(4) {
                0 => Purpose::ServerAuth,
                1 => Purpose::ClientAuth,
                2 => Purpose::Any,
                _ => Purpose::Oid(r.bytes(9)),
            }),
            peer_name: r.opt(|r| {
                let ascii = |r: &mut Rng| r.bytes(20).into_iter().map(|b| b & 0x7f).collect();
                match r.below(3) {
                    0 => PeerName::Dns(ascii(r)),
                    1 => {
                        let len = r.pick(&[4, 16]);
                        PeerName::Ip((0..len).map(|_| r.next().to_le_bytes()[0]).collect())
                    }
                    _ => PeerName::Email(ascii(r)),
                }
            }),
            max_depth: r.opt(|r| u8::try_from(r.below(256)).unwrap()),
            policy: r.opt(|r| PolicyInput {
                initial: r.list(|r| r.bytes(9)),
                explicit: r.flag(),
                inhibit_any: r.flag(),
                inhibit_map: r.flag(),
            }),
        }
    }

    fn random_path(r: &mut Rng) -> RandomPath {
        let pool = 1 + r.below(4);
        RandomPath {
            certs: (0..pool).map(|_| r.bytes(30)).collect(),
            leaf: random_index(r, pool),
            intermediates: r.list(|r| random_index(r, pool)),
            anchors: r.list(|r| random_index(r, pool)),
            context: random_context(r),
        }
    }

    fn path_requests<'a>(paths: &'a [RandomPath], slices: &'a [Vec<&'a [u8]>]) -> Vec<Request<'a>> {
        paths
            .iter()
            .zip(slices)
            .map(|(p, certs)| Request::Path {
                certs,
                leaf: p.leaf,
                intermediates: &p.intermediates,
                anchors: &p.anchors,
                context: &p.context,
            })
            .collect()
    }

    fn random_handshake(r: &mut Rng) -> Handshake {
        let mut caps = Capabilities {
            ops: r.subset(&Op::TABLE.iter().map(|t| t.0).collect::<Vec<_>>()),
            fields: r.subset(&Field::ALL),
            features: r.subset(&Feature::TABLE.iter().map(|t| t.0).collect::<Vec<_>>()),
            ..Capabilities::default()
        };
        for alg in SigAlg::ALL {
            for op in [Op::Parse, Op::Verify, Op::Path] {
                if r.flag() {
                    let sizes = r.opt(|r| KeySizes {
                        min_bits: u32::try_from(r.next() & 0xffff).unwrap(),
                        max_bits: u32::try_from(r.next() & 0xffff).unwrap(),
                    });
                    caps.sig_algs.insert((op, alg), sizes);
                }
            }
        }
        Handshake {
            contract_version: u32::try_from(r.next() & 0xffff_ffff).unwrap(),
            name: r.string(),
            version: r.string(),
            build: r.string(),
            capabilities: caps,
        }
    }

    fn random_verdict(r: &mut Rng) -> Verdict {
        match r.below(5) {
            0 => Verdict::Accept(Response::Parsed(Box::new(random_view(r)))),
            1 => Verdict::Accept(Response::Verified),
            2 => Verdict::Accept(Response::Path {
                chain: r.opt(|r| r.list(|r| u32::try_from(r.next() & 0xffff_ffff).unwrap())),
            }),
            3 => Verdict::Reject(Reject {
                class: r.pick(&RejectClass::TABLE.iter().map(|t| t.0).collect::<Vec<_>>()),
                detail: r.string(),
            }),
            _ => Verdict::Unsupported(Capability {
                op: r.pick(&[Op::Parse, Op::Verify, Op::Path]),
                sig_alg: r.opt(|r| r.pick(&SigAlg::ALL)),
                key_bits: r.opt(|r| u32::try_from(r.next() & 0xffff_ffff).unwrap()),
                feature: r.opt(|r| r.pick(&Feature::TABLE.iter().map(|t| t.0).collect::<Vec<_>>())),
            }),
        }
    }

    fn check_round_trip(msg: &Message<'_>) {
        let bytes = encode(msg);
        let (back, used) = decode_frame(&bytes, LIMITS).expect("decodes");
        assert_eq!(&back, msg);
        assert_eq!(used, bytes.len());
    }

    #[test]
    fn random_messages_round_trip() {
        let mut r = Rng(0x9e37_79b9_7f4a_7c15);
        for _ in 0..300 {
            check_round_trip(&Message::Hello(Hello {
                protocol_version: u16::try_from(r.next() & 0xffff).unwrap(),
                limits: Limits {
                    max_frame: Limits::MIN_FRAME
                        + u32::try_from(
                            r.next() % u64::from(Limits::HARD_MAX_FRAME - Limits::MIN_FRAME + 1),
                        )
                        .unwrap(),
                    max_batch: 1 + u32::try_from(r.next() & 0xfffff).unwrap()
                        % Limits::HARD_MAX_BATCH,
                },
            }));
            check_round_trip(&Message::Handshake(random_handshake(&mut r)));
            let storage: Vec<Vec<u8>> = (0..r.below(9) * 3).map(|_| r.bytes(40)).collect();
            let paths: Vec<RandomPath> = (0..r.below(4)).map(|_| random_path(&mut r)).collect();
            let mut requests: Vec<Request<'_>> = storage
                .as_chunks::<3>()
                .0
                .iter()
                .map(|c| {
                    if r.flag() {
                        Request::Parse { der: &c[0] }
                    } else {
                        Request::Verify {
                            cert: &c[1],
                            issuer_spki: &c[2],
                        }
                    }
                })
                .collect();
            let slices: Vec<Vec<&[u8]>> = paths
                .iter()
                .map(|p| p.certs.iter().map(Vec::as_slice).collect())
                .collect();
            requests.extend(path_requests(&paths, &slices));
            check_round_trip(&Message::Batch(Batch::new(&requests)));
            check_round_trip(&Message::Verdict {
                index: u32::try_from(r.next() & 0xffff_ffff).unwrap(),
                verdict: random_verdict(&mut r),
            });
            check_round_trip(&Message::BatchEnd);
            check_round_trip(&Message::Error(r.string()));
            check_round_trip(&Message::Bye);
        }
    }

    #[test]
    fn goldens_encode_and_decode() {
        for (name, msg, golden) in goldens() {
            assert_eq!(hex(&encode(&msg)), golden, "{name}");
            let bytes: Vec<u8> = (0..golden.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&golden[i..i + 2], 16).unwrap())
                .collect();
            assert_eq!(
                decode_frame(&bytes, LIMITS),
                Ok((msg, bytes.len())),
                "{name}"
            );
        }
    }

    #[test]
    fn the_supported_versions_are_a_range_that_ends_at_the_current_one() {
        const _: () =
            assert!(MIN_PROTOCOL_VERSION >= 1 && MIN_PROTOCOL_VERSION <= PROTOCOL_VERSION);
        assert!(is_supported_version(MIN_PROTOCOL_VERSION));
        // Version 2 is still spoken: the driver serves a worker that has not
        // moved to version 3, and refuses what only version 3 has.
        assert!(is_supported_version(2));
        assert!(is_supported_version(PROTOCOL_VERSION));
        assert!(!is_supported_version(0));
        assert!(!is_supported_version(PROTOCOL_VERSION + 1));
    }

    #[test]
    fn preamble_is_pinned() {
        assert_eq!(encode_preamble(), *b"CFZ1\x03\x00");
        assert_eq!(decode_preamble(*b"CFZ1\x07\x00"), Ok(7));
        assert_eq!(
            decode_preamble(*b"CFZ2\x01\x00"),
            Err(DecodeError::BadMagic)
        );
    }

    #[test]
    fn every_truncation_is_an_error() {
        for (name, msg, _) in goldens() {
            let bytes = encode(&msg);
            for n in 0..bytes.len() {
                assert_eq!(
                    decode_frame(&bytes[..n], LIMITS),
                    Err(DecodeError::Truncated),
                    "{name} cut to {n}"
                );
            }
        }
    }

    #[test]
    fn every_single_byte_mutation_decodes_canonically_or_errors() {
        for (name, msg, _) in goldens() {
            let bytes = encode(&msg);
            for at in 0..bytes.len() {
                for value in 0..=u8::MAX {
                    if value == bytes[at] {
                        continue;
                    }
                    let mut mutated = bytes.clone();
                    mutated[at] = value;
                    if let Ok((decoded, used)) = decode_frame(&mutated, LIMITS) {
                        let mut again = Vec::new();
                        encode_message(&decoded, LIMITS, &mut again)
                            .unwrap_or_else(|e| panic!("{name}[{at}]={value}: {e}"));
                        assert_eq!(again, &mutated[..used], "{name}[{at}]={value}");
                    }
                }
            }
        }
    }

    fn frame(ty: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = u32::try_from(payload.len()).unwrap().to_le_bytes().to_vec();
        out.push(ty);
        out.extend_from_slice(payload);
        out
    }

    fn decode_err(ty: u8, payload: &[u8]) -> DecodeError {
        decode_frame(&frame(ty, payload), LIMITS).expect_err("must not decode")
    }

    #[test]
    fn rejects_trailing_bytes_in_a_frame() {
        assert_eq!(decode_err(7, &[0]), DecodeError::Trailing(1));
        assert_eq!(decode_err(5, &[0, 0]), DecodeError::Trailing(2));
        let mut hello = encode(&goldens()[0].1);
        hello[0] += 1;
        hello.push(0);
        assert_eq!(decode_frame(&hello, LIMITS), Err(DecodeError::Trailing(1)));
        // The same octets after a frame are the next frame, not trailing.
        let two = [encode(&Message::Bye), encode(&Message::BatchEnd)].concat();
        let (first, used) = decode_frame(&two, LIMITS).unwrap();
        assert_eq!(first, Message::Bye);
        assert_eq!(used, 5);
    }

    #[test]
    fn rejects_unknown_and_reserved_ids() {
        let unknown = |kind, id| DecodeError::UnknownId { kind, id };
        assert_eq!(decode_err(0, &[]), unknown("message type", 0));
        assert_eq!(decode_err(8, &[]), unknown("message type", 8));
        assert_eq!(
            decode_err(3, &[1, 0, 0, 0, 0, 0, 0, 0, 0]),
            unknown("op", 0)
        );
        assert_eq!(
            decode_err(3, &[1, 0, 0, 0, 4, 0, 0, 0, 0]),
            unknown("op", 4)
        );
        assert_eq!(decode_err(4, &[0, 0, 0, 0, 9]), unknown("verdict kind", 9));
        assert_eq!(
            decode_err(4, &[0, 0, 0, 0, 3, 11, 0, 0, 0, 0]),
            unknown("reject class", 11)
        );
        assert_eq!(
            decode_err(4, &[0, 0, 0, 0, 1, 11, 0, 0, 0, 0]),
            unknown("field", 11)
        );
        assert_eq!(
            decode_err(4, &[0, 0, 0, 0, 4, 1, 0x01, 17]),
            unknown("signature algorithm", 17)
        );
        assert_eq!(
            decode_err(4, &[0, 0, 0, 0, 4, 1, 0x04, 23]),
            unknown("feature", 23)
        );
        assert_eq!(
            decode_err(4, &[0, 0, 0, 0, 1, 2, 1, 0, 0, 0, 3]),
            unknown("provenance", 3)
        );
    }

    #[test]
    fn rejects_malformed_flags_booleans_and_order() {
        assert_eq!(
            decode_err(4, &[0, 0, 0, 0, 4, 1, 0x08]),
            DecodeError::BadFlags(0x08)
        );
        // one extension with an empty OID and critical = 2
        let body = [1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0];
        let mut payload = vec![0, 0, 0, 0, 1, 6, 13, 0, 0, 0];
        payload.extend_from_slice(&body);
        assert_eq!(decode_err(4, &payload), DecodeError::BadBool(2));
        // serial twice, then fields out of order
        let mut twice = vec![0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        assert_eq!(decode_err(4, &twice), DecodeError::NotAscending("field"));
        twice.truncate(5);
        twice.extend_from_slice(&[5, 0, 0, 0, 0, 1, 0, 0, 0, 0]);
        assert_eq!(decode_err(4, &twice), DecodeError::NotAscending("field"));
        // presence octet 2 on a basicConstraints
        assert_eq!(
            decode_err(4, &[0, 0, 0, 0, 1, 7, 1, 0, 0, 0, 2]),
            DecodeError::BadBool(2)
        );
        // an item longer than what it holds
        assert_eq!(
            decode_err(4, &[0, 0, 0, 0, 1, 7, 2, 0, 0, 0, 0, 0]),
            DecodeError::Trailing(1)
        );
    }

    #[test]
    fn rejects_invalid_utf8_and_limits() {
        assert_eq!(decode_err(6, &[0xff]), DecodeError::Utf8);
        assert_eq!(
            decode_err(4, &[0, 0, 0, 0, 3, 1, 1, 0, 0, 0, 0xff]),
            DecodeError::Utf8
        );
        let hello = |frame_max: u32, batch: u32| {
            let mut p = 1u16.to_le_bytes().to_vec();
            p.extend_from_slice(&frame_max.to_le_bytes());
            p.extend_from_slice(&batch.to_le_bytes());
            decode_err(1, &p)
        };
        assert_eq!(
            hello(Limits::MIN_FRAME - 1, 1),
            InvalidLimits::MaxFrame(Limits::MIN_FRAME - 1).into()
        );
        assert_eq!(
            hello(Limits::HARD_MAX_FRAME + 1, 1),
            InvalidLimits::MaxFrame(Limits::HARD_MAX_FRAME + 1).into()
        );
        assert_eq!(
            hello(Limits::MIN_FRAME, 0),
            InvalidLimits::MaxBatch(0).into()
        );
        assert_eq!(
            hello(Limits::MIN_FRAME, Limits::HARD_MAX_BATCH + 1),
            InvalidLimits::MaxBatch(Limits::HARD_MAX_BATCH + 1).into()
        );
    }

    #[test]
    fn rejects_general_name_tags_above_30() {
        let verdict = |tag| Message::Verdict {
            index: 0,
            verdict: Verdict::Accept(Response::Parsed(Box::new(FieldView {
                subject_alt_name: Some(Some(vec![GeneralName {
                    tag,
                    value: b"a".to_vec(),
                }])),
                ..FieldView::default()
            }))),
        };
        let mut out = Vec::new();
        assert_eq!(
            encode_message(&verdict(31), LIMITS, &mut out),
            Err(EncodeError::GeneralNameTag(31))
        );
        assert!(out.is_empty());
        let good = encode(&verdict(30));
        // The name is the last item: tag, u32 length 1, one octet.
        let at = good.len() - 6;
        assert_eq!(good[at], 30);
        let mut bad = good.clone();
        bad[at] = 31;
        assert_eq!(
            decode_frame(&bad, LIMITS),
            Err(DecodeError::GeneralNameTag(31))
        );
        assert!(decode_frame(&good, LIMITS).is_ok());
    }

    #[test]
    fn rejects_unsorted_or_repeated_handshake_lists() {
        let handshake = |ops: &[u8], algs: &[u8]| {
            let mut p = vec![1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            p.extend_from_slice(&u16::try_from(ops.len()).unwrap().to_le_bytes());
            p.extend_from_slice(ops);
            p.extend_from_slice(&u16::try_from(algs.len() / 3).unwrap().to_le_bytes());
            p.extend_from_slice(algs);
            p.extend_from_slice(&[0; 4]);
            decode_err(2, &p)
        };
        assert_eq!(handshake(&[2, 1], &[]), DecodeError::NotAscending("op"));
        assert_eq!(handshake(&[1, 1], &[]), DecodeError::NotAscending("op"));
        assert_eq!(
            handshake(&[2], &[2, 5, 0, 2, 4, 0]),
            DecodeError::NotAscending("sig_algs")
        );
        assert_eq!(
            handshake(&[2], &[2, 4, 0, 2, 4, 0]),
            DecodeError::NotAscending("sig_algs")
        );
        assert_eq!(
            handshake(&[4], &[]),
            DecodeError::UnknownId { kind: "op", id: 4 }
        );
    }

    #[test]
    fn bounds_counts_and_lengths_before_allocating() {
        let big = u32::MAX.to_le_bytes();
        let count = |what, count| DecodeError::CountTooLarge { what, count };
        assert_eq!(decode_err(3, &big), count("batch", u32::MAX));
        assert_eq!(decode_err(3, &[64, 0, 0, 0]), count("batch", 64));
        assert_eq!(decode_err(3, &[65, 0, 0, 0]), count("batch", 65));
        assert_eq!(
            decode_err(3, &[1, 0, 0, 0, 1, 0xff, 0xff, 0xff, 0xff]),
            DecodeError::Truncated
        );
        let mut ext = vec![0, 0, 0, 0, 1, 6, 4, 0, 0, 0];
        ext.extend_from_slice(&big);
        assert_eq!(decode_err(4, &ext), count("extensions", u32::MAX));
        let mut san = vec![0, 0, 0, 0, 1, 10, 5, 0, 0, 0, 1];
        san.extend_from_slice(&big);
        assert_eq!(decode_err(4, &san), count("subjectAltName", u32::MAX));
        let mut name = vec![1, 0, 0, 0];
        name.extend_from_slice(&big);
        assert_eq!(decode_err(2, &name), DecodeError::Truncated);
        let mut lists = vec![1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];
        lists.push(1);
        assert_eq!(decode_err(2, &lists), count("op", 0xffff));
    }

    /// The payload of a BATCH with one path request.
    fn path_payload(certs: &[&[u8]], indices: [&[u32]; 3], time: i64, items: &[u8]) -> Vec<u8> {
        let mut p = vec![1, 0, 0, 0, 3];
        p.extend_from_slice(&u32::try_from(certs.len()).unwrap().to_le_bytes());
        for c in certs {
            p.extend_from_slice(&u32::try_from(c.len()).unwrap().to_le_bytes());
            p.extend_from_slice(c);
        }
        // leaf, intermediates, anchors
        p.extend_from_slice(&indices[0][0].to_le_bytes());
        for list in &indices[1..] {
            p.extend_from_slice(&u32::try_from(list.len()).unwrap().to_le_bytes());
            for i in *list {
                p.extend_from_slice(&i.to_le_bytes());
            }
        }
        p.extend_from_slice(&time.to_le_bytes());
        p.extend_from_slice(&u32::try_from(items.len()).unwrap().to_le_bytes());
        p.extend_from_slice(items);
        p
    }

    fn path_err(items: &[u8]) -> DecodeError {
        decode_err(3, &path_payload(&[&[1]], [&[0], &[], &[]], 0, items))
    }

    #[test]
    fn rejects_path_indices_outside_the_pool() {
        let bad = |leaf, inter: &[u32], anchors: &[u32]| {
            decode_err(
                3,
                &path_payload(&[&[1], &[2]], [&[leaf], inter, anchors], 0, &[]),
            )
        };
        assert_eq!(bad(2, &[], &[]), DecodeError::BadIndex(2));
        assert_eq!(bad(0, &[1, 5], &[]), DecodeError::BadIndex(5));
        assert_eq!(bad(0, &[], &[u32::MAX]), DecodeError::BadIndex(u32::MAX));
        assert!(
            decode_frame(
                &frame(
                    3,
                    &path_payload(&[&[1], &[2]], [&[1], &[0, 1], &[1]], 0, &[])
                ),
                LIMITS
            )
            .is_ok()
        );
        let mut out = Vec::new();
        let context = PathContext::default();
        let request = |leaf, intermediates: &'static [u32]| Request::Path {
            certs: &[&[1]],
            leaf,
            intermediates,
            anchors: &[],
            context: &context,
        };
        for bad in [request(1, &[]), request(0, &[1])] {
            assert!(matches!(
                encode_message(&Message::Batch(Batch::new(&[bad])), LIMITS, &mut out),
                Err(EncodeError::BadIndex(1))
            ));
        }
        assert!(out.is_empty());
    }

    #[test]
    fn rejects_peer_names_of_the_wrong_form_both_ways() {
        let item = |kind: u8, name: &[u8]| {
            let mut item = vec![2];
            item.extend_from_slice(&u32::try_from(name.len() + 1).unwrap().to_le_bytes());
            item.push(kind);
            item.extend_from_slice(name);
            item
        };
        let bad = |kind, name: &[u8]| path_err(&item(kind, name));
        assert_eq!(bad(1, b"a\x80"), InvalidPeerName::NotAscii.into());
        assert_eq!(bad(3, &[0xff, b'@']), InvalidPeerName::NotAscii.into());
        for len in [0, 1, 3, 5, 15, 17] {
            assert_eq!(bad(2, &vec![1; len]), InvalidPeerName::IpLength(len).into());
        }
        for (kind, name) in [
            (1, &b"a.b"[..]),
            (1, b""),
            (3, b"a@b\x7f"),
            (2, &[1; 4]),
            (2, &[1; 16]),
        ] {
            let payload = path_payload(&[&[1]], [&[0], &[], &[]], 0, &item(kind, name));
            assert!(
                decode_frame(&frame(3, &payload), LIMITS).is_ok(),
                "{name:?}"
            );
        }
        for (name, why) in [
            (
                PeerName::Dns(b"\xc3\xa9".to_vec()),
                InvalidPeerName::NotAscii,
            ),
            (PeerName::Email(vec![0x80]), InvalidPeerName::NotAscii),
            (PeerName::Ip(vec![1; 5]), InvalidPeerName::IpLength(5)),
        ] {
            let context = PathContext {
                peer_name: Some(name),
                ..PathContext::default()
            };
            let request = Request::Path {
                certs: &[&[1]],
                leaf: 0,
                intermediates: &[],
                anchors: &[],
                context: &context,
            };
            let mut out = Vec::new();
            assert_eq!(
                encode_message(&Message::Batch(Batch::new(&[request])), LIMITS, &mut out),
                Err(EncodeError::PeerName(why))
            );
        }
    }

    #[test]
    fn rejects_malformed_path_context_items() {
        let unknown = |kind, id| DecodeError::UnknownId { kind, id };
        assert_eq!(path_err(&[0, 0, 0, 0, 0]), unknown("context item", 0));
        assert_eq!(path_err(&[5, 0, 0, 0, 0]), unknown("context item", 5));
        // MaxDepth twice, then out of order.
        assert_eq!(
            path_err(&[3, 1, 0, 0, 0, 7, 3, 1, 0, 0, 0, 7]),
            DecodeError::NotAscending("context item")
        );
        assert_eq!(
            path_err(&[3, 1, 0, 0, 0, 7, 2, 2, 0, 0, 0, 1, b'a']),
            DecodeError::NotAscending("context item")
        );
        assert_eq!(path_err(&[1, 1, 0, 0, 0, 5]), unknown("purpose", 5));
        assert_eq!(path_err(&[1, 1, 0, 0, 0, 0]), unknown("purpose", 0));
        assert_eq!(path_err(&[2, 1, 0, 0, 0, 4]), unknown("peer name kind", 4));
        // An item is consumed exactly: a purpose with a payload that is not
        // an OID, a max depth with a second octet, a policy with a stray one.
        assert_eq!(path_err(&[1, 2, 0, 0, 0, 1, 9]), DecodeError::Trailing(1));
        assert_eq!(path_err(&[3, 2, 0, 0, 0, 1, 9]), DecodeError::Trailing(1));
        assert_eq!(path_err(&[3, 0, 0, 0, 0]), DecodeError::Truncated);
        let policy = |flags: [u8; 3], count: u32, rest: &[u8]| {
            let mut item = flags.to_vec();
            item.extend_from_slice(&count.to_le_bytes());
            item.extend_from_slice(rest);
            let mut items = vec![4];
            items.extend_from_slice(&u32::try_from(item.len()).unwrap().to_le_bytes());
            items.extend_from_slice(&item);
            path_err(&items)
        };
        assert_eq!(policy([0, 2, 0], 0, &[]), DecodeError::BadBool(2));
        assert_eq!(policy([0, 0, 0], 0, &[9]), DecodeError::Trailing(1));
        assert_eq!(
            policy([0, 0, 0], u32::MAX, &[]),
            DecodeError::CountTooLarge {
                what: "policy set",
                count: u32::MAX
            }
        );
        // A length that runs past the region of the items.
        assert_eq!(path_err(&[3, 9, 0, 0, 0, 1]), DecodeError::Truncated);
    }

    #[test]
    fn bounds_the_counts_of_a_path_before_allocating() {
        let big = u32::MAX.to_le_bytes();
        let count = |what| DecodeError::CountTooLarge {
            what,
            count: u32::MAX,
        };
        let mut p = vec![1, 0, 0, 0, 3];
        p.extend_from_slice(&big);
        assert_eq!(decode_err(3, &p), count("certs"));
        // One certificate, then intermediates and anchors that cannot fit.
        let mut p = vec![1, 0, 0, 0, 3, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        p.extend_from_slice(&big);
        assert_eq!(decode_err(3, &p), count("intermediates"));
        let mut p = vec![
            1, 0, 0, 0, 3, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        p.extend_from_slice(&big);
        assert_eq!(decode_err(3, &p), count("anchors"));
        let mut chain = vec![0, 0, 0, 0, 5, 1];
        chain.extend_from_slice(&big);
        assert_eq!(decode_err(4, &chain), count("chain"));
        // A chain without its flag octet is truncated, and a flag that is not
        // a bool is not one.
        assert_eq!(decode_err(4, &[0, 0, 0, 0, 5]), DecodeError::Truncated);
        assert_eq!(decode_err(4, &[0, 0, 0, 0, 5, 2]), DecodeError::BadBool(2));
        assert_eq!(
            decode_err(4, &[0, 0, 0, 0, 5, 0, 0]),
            DecodeError::Trailing(1)
        );
    }

    #[test]
    fn rejects_oversized_frames_before_allocating() {
        let limits = Limits {
            max_frame: Limits::MIN_FRAME,
            max_batch: 4,
        };
        let mut header = (Limits::MIN_FRAME + 1).to_le_bytes().to_vec();
        header.push(3);
        let mut buf = Vec::new();
        let err = read_message(&mut Cursor::new(&header), limits, &mut buf).unwrap_err();
        assert!(matches!(
            err,
            ReadError::Decode(DecodeError::FrameTooLarge { .. })
        ));
        assert_eq!(buf.capacity(), 0);

        let mut header = u32::MAX.to_le_bytes().to_vec();
        header.push(3);
        let err = read_message(&mut Cursor::new(&header), Limits::DEFAULT, &mut buf).unwrap_err();
        assert!(matches!(
            err,
            ReadError::Decode(DecodeError::FrameTooLarge { .. })
        ));
        assert_eq!(buf.capacity(), 0);
    }

    #[test]
    fn a_lying_length_costs_only_the_bytes_that_arrive() {
        let mut stream = Limits::DEFAULT.max_frame.to_le_bytes().to_vec();
        stream.push(3);
        stream.extend_from_slice(&[0; 10]);
        let mut buf = Vec::new();
        let err = read_message(&mut Cursor::new(&stream), Limits::DEFAULT, &mut buf).unwrap_err();
        assert!(matches!(err, ReadError::Decode(DecodeError::Truncated)));
        assert!(buf.capacity() < 4096);
        let err =
            read_message(&mut Cursor::new(&stream[..3]), Limits::DEFAULT, &mut buf).unwrap_err();
        assert!(matches!(err, ReadError::Io(_)));
    }

    #[test]
    fn reads_consecutive_frames_from_a_stream() {
        let mut stream = Vec::new();
        for (_, msg, _) in goldens() {
            stream.extend_from_slice(&encode(&msg));
        }
        let mut reader = Cursor::new(stream);
        let mut buf = Vec::new();
        for (name, msg, _) in goldens() {
            assert_eq!(
                read_message(&mut reader, LIMITS, &mut buf).unwrap(),
                Some(msg),
                "{name}"
            );
        }
        assert!(matches!(
            read_message(&mut reader, LIMITS, &mut buf),
            Ok(None)
        ));
    }

    #[test]
    fn a_cut_header_is_an_error_and_only_no_octet_is_a_clean_end() {
        let bytes = encode(&Message::Bye);
        let mut buf = Vec::new();
        for n in 1..HEADER_LEN {
            let err = read_message(&mut Cursor::new(&bytes[..n]), LIMITS, &mut buf).unwrap_err();
            assert!(
                matches!(&err, ReadError::Io(e) if e.kind() == std::io::ErrorKind::UnexpectedEof),
                "cut to {n}: {err:?}"
            );
        }
        assert!(matches!(
            read_message(&mut Cursor::new(&bytes[..0]), LIMITS, &mut buf),
            Ok(None)
        ));
    }

    #[test]
    fn a_verify_request_with_an_ml_dsa_87_certificate_fits_the_smallest_frame() {
        // A self-signed ML-DSA-87 certificate of the pool is 7645 octets and
        // its SPKI 2592 plus the header.
        let cert = vec![0x30; 7645];
        let spki = vec![0x30; 2600];
        let request = Request::Verify {
            cert: &cert,
            issuer_spki: &spki,
        };
        let mut out = Vec::new();
        let limits = Limits {
            max_frame: Limits::MIN_FRAME,
            max_batch: 1,
        };
        assert!(encode_message(&Message::Batch(Batch::new(&[request])), limits, &mut out).is_ok());
        assert!(out.len() < usize::try_from(Limits::MIN_FRAME).unwrap() / 4);
    }

    #[test]
    fn encoder_enforces_the_limits_and_leaves_the_output_alone() {
        let small = Limits {
            max_frame: Limits::MIN_FRAME,
            max_batch: 2,
        };
        let mut out = vec![9, 9];
        let min = usize::try_from(Limits::MIN_FRAME).unwrap();
        let big = vec![0; min + 904];
        let err = encode_message(
            &Message::Batch(Batch::new(&[Request::Parse { der: &big }])),
            small,
            &mut out,
        );
        assert!(matches!(
            err,
            Err(EncodeError::FrameTooLarge {
                max: Limits::MIN_FRAME,
                ..
            })
        ));
        let req = Request::Parse { der: &[] };
        let err = encode_message(&Message::Batch(Batch::new(&[req; 3])), small, &mut out);
        assert_eq!(err, Err(EncodeError::BatchTooLarge { count: 3, max: 2 }));
        let hello = Message::Hello(Hello {
            protocol_version: 1,
            limits: Limits {
                max_frame: 1,
                max_batch: 1,
            },
        });
        assert_eq!(
            encode_message(&hello, small, &mut out),
            Err(InvalidLimits::MaxFrame(1).into())
        );
        assert_eq!(out, [9, 9]);
        let exact = Message::Error("x".repeat(min));
        assert!(encode_message(&exact, small, &mut out).is_ok());
        let over = Message::Error("x".repeat(min + 1));
        assert!(encode_message(&over, small, &mut out).is_err());
        assert_eq!(out.len(), 2 + HEADER_LEN + min);
    }

    #[test]
    fn decoding_enforces_the_frame_limit_exactly() {
        let small = Limits {
            max_frame: Limits::MIN_FRAME,
            max_batch: 2,
        };
        let min = usize::try_from(Limits::MIN_FRAME).unwrap();
        let at = frame(6, &vec![b'x'; min]);
        assert!(decode_frame(&at, small).is_ok());
        let over = frame(6, &vec![b'x'; min + 1]);
        assert_eq!(
            decode_frame(&over, small),
            Err(DecodeError::FrameTooLarge {
                len: Limits::MIN_FRAME + 1,
                max: Limits::MIN_FRAME
            })
        );
    }
}
