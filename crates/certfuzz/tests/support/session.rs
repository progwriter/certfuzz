// SPDX-License-Identifier: Apache-2.0
//! What the tests of the worker processes share (`c_worker.rs` over the C
//! worker, `java_worker.rs` over the JVM worker): the views and texts the
//! dummy adapters compute from a request, and raw sessions against a model
//! built from the Rust codec.

use std::io::{Cursor, Write};
use std::process::{Command, Stdio};

use certfuzz_adapter::codec::{self, Batch, Hello, Limits, Message};
use certfuzz_adapter::{
    BasicConstraints, Bytes, Extension, FieldView, GeneralName, Outcome, PathContext, PeerName,
    PolicyInput, Provenance, Purpose, Reject, RejectClass, Request, Time, Validity, Verdict,
};

/// The view that the dummy adapters (`report_view` of `adapters/c/dummy/shim.c`,
/// `view` of `adapters/java/dummy`) report for `d`.
pub fn expected_view(d: &[u8]) -> FieldView {
    let n = d.len();
    FieldView {
        serial: Some(d.to_vec()),
        issuer: Some(Bytes {
            der: d.to_vec(),
            provenance: Provenance::Original,
        }),
        subject: Some(Bytes {
            der: d.to_vec(),
            provenance: Provenance::Reencoded,
        }),
        validity: Some(Validity {
            not_before: Time {
                tlv: Some(d[..n.min(3)].to_vec()),
                unix: i64::try_from(n).unwrap(),
            },
            not_after: Time {
                tlv: None,
                unix: -i64::try_from(n).unwrap(),
            },
        }),
        spki: Some(d.to_vec()),
        extensions: Some(
            (0..n.min(3))
                .map(|i| Extension {
                    oid: d[..i].to_vec(),
                    critical: i % 2 == 1,
                    value: d[i..].to_vec(),
                })
                .collect(),
        ),
        basic_constraints: Some((n > 0).then(|| BasicConstraints {
            ca: d[0] & 1 == 1,
            path_len: (d[0] & 2 != 0).then(|| d[..1].to_vec()),
        })),
        key_usage: Some((n > 1).then(|| d.to_vec())),
        ext_key_usage: Some((n > 1).then(|| (0..n.min(8)).map(|i| vec![d[i]]).collect())),
        subject_alt_name: Some((n > 0).then(|| {
            (0..n.min(4))
                .map(|i| GeneralName {
                    tag: d[i] % 31,
                    value: d[i..].to_vec(),
                })
                .collect()
        })),
    }
}

/// The text that `describe_path` of `adapters/c/dummy/shim.c` makes of a path
/// request.
pub fn describe(
    certs: &[&[u8]],
    leaf: u32,
    intermediates: &[u32],
    anchors: &[u32],
    context: &PathContext,
) -> String {
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let list = |l: &[u32]| {
        let items: Vec<String> = l.iter().map(u32::to_string).collect();
        format!("[{}]", items.join(","))
    };
    let pool: Vec<String> = certs
        .iter()
        .map(|c| format!("{}:{}", c.len(), hex(&c[..c.len().min(4)])))
        .collect();
    let purpose = match &context.purpose {
        None => "none".to_owned(),
        Some(Purpose::Oid(oid)) => format!("oid:{}", hex(oid)),
        Some(Purpose::ServerAuth) => "kind1".to_owned(),
        Some(Purpose::ClientAuth) => "kind2".to_owned(),
        Some(Purpose::Any) => "kind3".to_owned(),
    };
    let peer = match &context.peer_name {
        None => "none".to_owned(),
        Some(PeerName::Dns(n)) => format!("kind1:{}", hex(n)),
        Some(PeerName::Ip(n)) => format!("kind2:{}", hex(n)),
        Some(PeerName::Email(n)) => format!("kind3:{}", hex(n)),
    };
    let depth = context
        .max_depth
        .map_or("none".to_owned(), |d| d.to_string());
    let policy = context.policy.as_ref().map_or("none".to_owned(), |p| {
        let set: Vec<String> = p.initial.iter().map(|o| hex(o)).collect();
        format!(
            "{}{}{}:{}",
            u8::from(p.explicit),
            u8::from(p.inhibit_any),
            u8::from(p.inhibit_map),
            set.join(",")
        )
    });
    format!(
        "certs={} leaf={leaf} intermediates={} anchors={} time={} purpose={purpose} peer={peer} \
         depth={depth} policy={policy}",
        pool.join(","),
        list(intermediates),
        list(anchors),
        context.time
    )
}

pub fn path_reject(detail: String) -> Outcome {
    Outcome::Returned(Verdict::Reject(Reject {
        class: RejectClass::Path,
        detail,
    }))
}

/// How a session ends.
#[derive(Debug, PartialEq)]
pub enum End {
    /// BYE or the end of the input between frames: exit status 0.
    Clean,
    /// The worker stops with an ERROR frame.
    Error,
    /// The driver's ERROR: the worker stops without answering.
    Silent,
}

/// What the spec obliges a worker to do with a stream from the driver.
#[derive(Debug, PartialEq)]
pub struct Model {
    pub end: End,
    /// The requests and batches it answers before that.
    pub requests: usize,
    pub batches: usize,
}

/// Predicts the worker's behaviour with the Rust decoder: it answers frames
/// until the first one that the codec or the order of the session rejects.
pub fn model(input: &[u8]) -> Model {
    let mut m = Model {
        end: End::Error,
        requests: 0,
        batches: 0,
    };
    let Some(preamble) = input.first_chunk::<{ codec::PREAMBLE_LEN }>() else {
        return m;
    };
    if !codec::decode_preamble(*preamble).is_ok_and(|v| v >= codec::PROTOCOL_VERSION) {
        return m;
    }
    let mut stream = Cursor::new(&input[codec::PREAMBLE_LEN..]);
    let mut limits = Limits::DEFAULT;
    let mut buf = Vec::new();
    let mut first = true;
    loop {
        let ended = match codec::read_message(&mut stream, limits, &mut buf) {
            Ok(None) => Some(End::Clean),
            Ok(Some(Message::Bye)) if !first => Some(End::Clean),
            Ok(Some(Message::Error(_))) if !first => Some(End::Silent),
            Ok(Some(Message::Hello(h)))
                if first && h.protocol_version == codec::PROTOCOL_VERSION =>
            {
                limits = h.limits;
                None
            }
            Ok(Some(Message::Batch(requests))) if !first => {
                m.requests += requests.len();
                m.batches += 1;
                None
            }
            _ => Some(End::Error),
        };
        if let Some(end) = ended {
            m.end = end;
            return m;
        }
        first = false;
    }
}

/// What a worker did with one stream.
pub struct Run {
    pub code: i32,
    /// What the worker wrote to standard output, preamble included.
    pub stdout: Vec<u8>,
    pub frames: Vec<Message<'static>>,
    pub stderr: String,
}

/// Feeds `input` to the worker that `cmd` starts and decodes everything it
/// wrote.
pub fn run_raw(mut cmd: Command, input: &[u8]) -> Run {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawns");
    let mut stdin = child.stdin.take().expect("piped");
    // The worker may stop reading before the end of the input.
    let _ = stdin.write_all(input);
    drop(stdin);
    let out = child.wait_with_output().expect("waits");
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let code = out.status.code().unwrap_or(-1);
    let stdout = out.stdout;
    assert!(stdout.len() >= codec::PREAMBLE_LEN, "no preamble: {stderr}");
    let preamble: [u8; codec::PREAMBLE_LEN] = stdout[..codec::PREAMBLE_LEN].try_into().unwrap();
    assert_eq!(
        codec::decode_preamble(preamble),
        Ok(codec::PROTOCOL_VERSION),
        "{cmd:?}: {stdout:02x?}"
    );
    let mut frames = Vec::new();
    let mut at = codec::PREAMBLE_LEN;
    while at < stdout.len() {
        let (message, used) = codec::decode_frame(&stdout[at..], Limits::DEFAULT)
            .unwrap_or_else(|e| panic!("the worker wrote an invalid frame at {at}: {e}"));
        frames.push(own(message));
        at += used;
    }
    Run {
        code,
        stdout,
        frames,
        stderr,
    }
}

/// Detaches a message from the buffer it was decoded from.
pub fn own(message: Message<'_>) -> Message<'static> {
    match message {
        Message::Hello(h) => Message::Hello(h),
        Message::Handshake(h) => Message::Handshake(h),
        Message::Batch(_) => panic!("a worker never sends BATCH"),
        Message::Verdict { index, verdict } => Message::Verdict { index, verdict },
        Message::BatchEnd => Message::BatchEnd,
        Message::Error(text) => Message::Error(text),
        Message::Bye => Message::Bye,
    }
}

/// Checks what the worker did with `input` against the model.
pub fn expect_model(run: &Run, input: &[u8], what: &str) {
    let expected = model(input);
    let sent_error = matches!(run.frames.last(), Some(Message::Error(_)));
    assert_eq!(
        sent_error,
        expected.end == End::Error,
        "{what}: {input:02x?}\n{:?}\n{}",
        run.frames,
        run.stderr
    );
    assert_eq!(
        run.code,
        i32::from(expected.end != End::Clean),
        "{what}: {input:02x?}\n{}",
        run.stderr
    );
    let count = |f: fn(&Message<'_>) -> bool| run.frames.iter().filter(|m| f(m)).count();
    // A BATCH is validated whole, so the requests and batch ends of the
    // model are exactly those that were answered.
    let verdicts = count(|m| matches!(m, Message::Verdict { .. }));
    let ends = count(|m| matches!(m, Message::BatchEnd));
    assert_eq!(
        (verdicts, ends),
        (expected.requests, expected.batches),
        "{what}: {input:02x?}"
    );
}

pub fn stream(messages: &[Message<'_>], limits: Limits) -> Vec<u8> {
    let mut out = codec::encode_preamble().to_vec();
    for message in messages {
        codec::encode_message(message, limits, &mut out).expect("encodes");
    }
    out
}

pub const STREAM_LIMITS: Limits = Limits {
    max_frame: 1 << 16,
    max_batch: 64,
};

pub fn hello() -> Message<'static> {
    Message::Hello(Hello {
        protocol_version: codec::PROTOCOL_VERSION,
        limits: STREAM_LIMITS,
    })
}

pub fn golden_context() -> &'static PathContext {
    static CONTEXT: std::sync::LazyLock<PathContext> = std::sync::LazyLock::new(|| PathContext {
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
    });
    &CONTEXT
}

pub fn bare_context() -> &'static PathContext {
    static CONTEXT: std::sync::LazyLock<PathContext> = std::sync::LazyLock::new(|| PathContext {
        time: -1,
        ..PathContext::default()
    });
    &CONTEXT
}

pub fn golden_batches() -> Vec<Message<'static>> {
    vec![
        Message::Batch(Batch::new(&[
            Request::Parse {
                der: &[0x30, 0x03, 0x02, 0x01, 0x05],
            },
            Request::Verify {
                cert: &[0x30, 0x00],
                issuer_spki: &[0x30, 0x02, 0x05, 0x00],
            },
            Request::Parse { der: &[] },
        ])),
        Message::Batch(Batch::new(&[])),
        Message::Batch(Batch::new(&[Request::Parse {
            der: &[0x02, 0x01, 0x07, 0x00],
        }])),
        Message::Batch(Batch::new(&[
            Request::Path {
                certs: &[&[0x30, 0x00], &[0x30], &[]],
                leaf: 1,
                intermediates: &[2, 0],
                anchors: &[0],
                context: golden_context(),
            },
            Request::Path {
                certs: &[&[0x30]],
                leaf: 0,
                intermediates: &[],
                anchors: &[],
                context: bare_context(),
            },
        ])),
    ]
}

pub fn golden_stream() -> Vec<u8> {
    let mut messages = vec![hello()];
    messages.extend(golden_batches());
    messages.push(Message::Bye);
    stream(&messages, STREAM_LIMITS)
}

/// Streams that break the protocol or the session in every way the C worker
/// was written against, and some at the edge of what is allowed; the model
/// says what a worker must do with each.
pub fn crafted_cases() -> Vec<(&'static str, Vec<u8>)> {
    let limits = STREAM_LIMITS;
    let frame = |ty: u8, payload: &[u8]| {
        let mut f = u32::try_from(payload.len()).unwrap().to_le_bytes().to_vec();
        f.push(ty);
        f.extend_from_slice(payload);
        f
    };
    let hello_bytes = stream(&[hello()], limits)[codec::PREAMBLE_LEN..].to_vec();
    let with_hello = |tail: &[u8]| {
        let mut s = codec::encode_preamble().to_vec();
        s.extend_from_slice(&hello_bytes);
        s.extend_from_slice(tail);
        s
    };
    let batch = |count: u32, body: &[u8]| {
        let mut p = count.to_le_bytes().to_vec();
        p.extend_from_slice(body);
        frame(3, &p)
    };
    const V: u16 = codec::PROTOCOL_VERSION;
    let path_case = |certs: &[&[u8]], leaf: u32, inter: &[u32], anchors: &[u32], items: &[u8]| {
        let mut body = vec![3];
        body.extend_from_slice(&u32::try_from(certs.len()).unwrap().to_le_bytes());
        for c in certs {
            body.extend_from_slice(&u32::try_from(c.len()).unwrap().to_le_bytes());
            body.extend_from_slice(c);
        }
        body.extend_from_slice(&leaf.to_le_bytes());
        for list in [inter, anchors] {
            body.extend_from_slice(&u32::try_from(list.len()).unwrap().to_le_bytes());
            for i in list {
                body.extend_from_slice(&i.to_le_bytes());
            }
        }
        body.extend_from_slice(&(-5_i64).to_le_bytes());
        body.extend_from_slice(&u32::try_from(items.len()).unwrap().to_le_bytes());
        body.extend_from_slice(items);
        batch(1, &body)
    };
    let hello_with = |version: u16, max_frame: u32, max_batch: u32| {
        let mut p = version.to_le_bytes().to_vec();
        p.extend_from_slice(&max_frame.to_le_bytes());
        p.extend_from_slice(&max_batch.to_le_bytes());
        let mut s = codec::encode_preamble().to_vec();
        s.extend_from_slice(&frame(1, &p));
        s
    };
    let mut cases: Vec<(&'static str, Vec<u8>)> = vec![
        ("empty input", vec![]),
        ("preamble only", codec::encode_preamble().to_vec()),
        ("bad magic", b"CFZ2\x01\x00".to_vec()),
        (
            "driver version 0",
            [&b"CFZ1\x00\x00"[..], &hello_bytes].concat(),
        ),
        (
            "driver version 9",
            [&b"CFZ1\x09\x00"[..], &hello_bytes].concat(),
        ),
        (
            "BATCH before HELLO",
            [&codec::encode_preamble()[..], &batch(0, &[])].concat(),
        ),
        (
            "BYE first",
            [&codec::encode_preamble()[..], &frame(7, &[])].concat(),
        ),
        ("a second HELLO", with_hello(&hello_bytes)),
        ("BATCH_END from the driver", with_hello(&frame(5, &[]))),
        ("VERDICT from the driver", with_hello(&frame(4, &[0; 5]))),
        ("BYE with a payload", with_hello(&frame(7, &[0]))),
        ("ERROR from the driver", with_hello(&frame(6, b"nope"))),
        ("ERROR that is not UTF-8", with_hello(&frame(6, &[0xff]))),
        ("unknown message type", with_hello(&frame(8, &[]))),
        ("type 0", with_hello(&frame(0, &[]))),
        ("unassigned op", with_hello(&batch(1, &[4, 0, 0, 0, 0]))),
        ("trailing octets in BATCH", with_hello(&batch(0, &[0]))),
        ("count above max_batch", with_hello(&batch(65, &[0; 400]))),
        (
            "count above the payload",
            with_hello(&batch(2, &[1, 0, 0, 0, 0])),
        ),
        (
            "a length above the payload",
            with_hello(&batch(1, &[1, 9, 0, 0, 0, 1])),
        ),
        (
            "a length of 2^32-1",
            with_hello(&batch(1, &[1, 255, 255, 255, 255])),
        ),
        (
            "a verify with one string",
            with_hello(&batch(1, &[2, 0, 0, 0, 0])),
        ),
        ("a frame above max_frame", with_hello(&[0, 0, 2, 0, 3])),
        ("a header of 2^32-1", with_hello(&[255, 255, 255, 255, 3])),
        (
            "a lying length inside max_frame",
            with_hello(&[0, 0, 1, 0, 3, 1, 2, 3]),
        ),
        ("a cut header", with_hello(&[1, 0, 0])),
        (
            "HELLO too long",
            [&codec::encode_preamble()[..], &frame(1, &[1; 11])].concat(),
        ),
        (
            "HELLO too short",
            [&codec::encode_preamble()[..], &frame(1, &[1; 9])].concat(),
        ),
        (
            "a path request with nothing after the op",
            with_hello(&batch(1, &[3])),
        ),
        (
            "a path whose leaf is outside the pool",
            with_hello(&path_case(&[b"a"], 1, &[], &[], &[])),
        ),
        (
            "a path without certificates",
            with_hello(&path_case(&[], 0, &[], &[], &[])),
        ),
        (
            "an intermediate outside the pool",
            with_hello(&path_case(&[b"a", b"b"], 0, &[1, 2], &[], &[])),
        ),
        (
            "an anchor of 2^32-1",
            with_hello(&path_case(&[b"a"], 0, &[], &[u32::MAX], &[])),
        ),
        (
            "indices that are the last of the pool",
            with_hello(&path_case(&[b"a", b"b"], 1, &[0, 1], &[1], &[])),
        ),
        (
            "an unassigned context item",
            with_hello(&path_case(&[b"a"], 0, &[], &[], &[0, 0, 0, 0, 0])),
        ),
        (
            "context item 5",
            with_hello(&path_case(&[b"a"], 0, &[], &[], &[5, 0, 0, 0, 0])),
        ),
        (
            "context items out of order",
            with_hello(&path_case(
                &[b"a"],
                0,
                &[],
                &[],
                &[3, 1, 0, 0, 0, 1, 1, 1, 0, 0, 0, 3],
            )),
        ),
        (
            "a context item twice",
            with_hello(&path_case(
                &[b"a"],
                0,
                &[],
                &[],
                &[3, 1, 0, 0, 0, 1, 3, 1, 0, 0, 0, 1],
            )),
        ),
        (
            "purpose 0",
            with_hello(&path_case(&[b"a"], 0, &[], &[], &[1, 1, 0, 0, 0, 0])),
        ),
        (
            "purpose 5",
            with_hello(&path_case(&[b"a"], 0, &[], &[], &[1, 1, 0, 0, 0, 5])),
        ),
        (
            "an empty purpose OID",
            with_hello(&path_case(&[b"a"], 0, &[], &[], &[1, 1, 0, 0, 0, 4])),
        ),
        (
            "a purpose Any with an octet more",
            with_hello(&path_case(&[b"a"], 0, &[], &[], &[1, 2, 0, 0, 0, 3, 9])),
        ),
        (
            "peer kind 4",
            with_hello(&path_case(&[b"a"], 0, &[], &[], &[2, 2, 0, 0, 0, 4, 1])),
        ),
        (
            "an empty peer item",
            with_hello(&path_case(&[b"a"], 0, &[], &[], &[2, 0, 0, 0, 0])),
        ),
        (
            "a DNS peer name with an octet above 0x7f",
            with_hello(&path_case(
                &[b"a"],
                0,
                &[],
                &[],
                &[2, 3, 0, 0, 0, 1, b'a', 0x80],
            )),
        ),
        (
            "a DNS peer name of 0x7f",
            with_hello(&path_case(&[b"a"], 0, &[], &[], &[2, 2, 0, 0, 0, 1, 0x7f])),
        ),
        (
            "an empty DNS peer name",
            with_hello(&path_case(&[b"a"], 0, &[], &[], &[2, 1, 0, 0, 0, 1])),
        ),
        (
            "an email peer name that is not ASCII",
            with_hello(&path_case(
                &[b"a"],
                0,
                &[],
                &[],
                &[2, 3, 0, 0, 0, 3, 0xc3, 0xa9],
            )),
        ),
        (
            "an IP peer name of 3 octets",
            with_hello(&path_case(
                &[b"a"],
                0,
                &[],
                &[],
                &[2, 4, 0, 0, 0, 2, 1, 2, 3],
            )),
        ),
        (
            "an IP peer name of 5 octets",
            with_hello(&path_case(
                &[b"a"],
                0,
                &[],
                &[],
                &[2, 6, 0, 0, 0, 2, 1, 2, 3, 4, 5],
            )),
        ),
        (
            "an empty IP peer name",
            with_hello(&path_case(&[b"a"], 0, &[], &[], &[2, 1, 0, 0, 0, 2])),
        ),
        (
            "an IP peer name of 4 octets",
            with_hello(&path_case(
                &[b"a"],
                0,
                &[],
                &[],
                &[2, 5, 0, 0, 0, 2, 1, 2, 3, 4],
            )),
        ),
        (
            "an IP peer name of 16 octets",
            with_hello(&path_case(
                &[b"a"],
                0,
                &[],
                &[],
                &[[2, 17, 0, 0, 0, 2].as_slice(), &[9; 16]].concat(),
            )),
        ),
        (
            "an IP peer name of 17 octets",
            with_hello(&path_case(
                &[b"a"],
                0,
                &[],
                &[],
                &[[2, 18, 0, 0, 0, 2].as_slice(), &[9; 17]].concat(),
            )),
        ),
        (
            "max_depth with two octets",
            with_hello(&path_case(&[b"a"], 0, &[], &[], &[3, 2, 0, 0, 0, 1, 2])),
        ),
        (
            "a policy with a bool of 2",
            with_hello(&path_case(
                &[b"a"],
                0,
                &[],
                &[],
                &[4, 7, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0],
            )),
        ),
        (
            "a policy with an octet after its set",
            with_hello(&path_case(
                &[b"a"],
                0,
                &[],
                &[],
                &[4, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9],
            )),
        ),
        (
            "a policy count above its item",
            with_hello(&path_case(
                &[b"a"],
                0,
                &[],
                &[],
                &[4, 7, 0, 0, 0, 1, 0, 1, 255, 255, 255, 255],
            )),
        ),
        (
            "a context item longer than the region",
            with_hello(&path_case(&[b"a"], 0, &[], &[], &[3, 9, 0, 0, 0, 1])),
        ),
        (
            "a certificate count of 2^32-1",
            with_hello(&batch(1, &[3, 255, 255, 255, 255])),
        ),
        (
            "a certificate longer than the payload",
            with_hello(&batch(1, &[3, 1, 0, 0, 0, 200, 0, 0, 0, 1])),
        ),
        (
            "a path with octets after its context",
            with_hello(&[path_case(&[b"a"], 0, &[], &[], &[]), vec![0]].concat()),
        ),
        ("HELLO version 1", hello_with(1, 1 << 16, 64)),
        ("HELLO version 3", hello_with(3, 1 << 16, 64)),
        ("max_frame below the minimum", hello_with(V, 65535, 64)),
        ("max_frame at the minimum", hello_with(V, 1 << 16, 64)),
        (
            "max_frame above the maximum",
            hello_with(V, (1 << 26) + 1, 64),
        ),
        ("max_frame at the maximum", hello_with(V, 1 << 26, 64)),
        ("max_batch 0", hello_with(V, 1 << 16, 0)),
        ("max_batch 2^20", hello_with(V, 1 << 16, 1 << 20)),
        (
            "max_batch above 2^20",
            hello_with(V, 1 << 16, (1 << 20) + 1),
        ),
    ];
    // A header that claims 64 MiB less 1 and a stream that ends at once: the
    // worker must not pay for the claim.
    let mut claim = hello_with(V, 1 << 26, 64);
    claim.extend_from_slice(&[255, 255, 255, 3, 3]);
    cases.push(("a claimed 64 MiB frame", claim));
    cases
}
