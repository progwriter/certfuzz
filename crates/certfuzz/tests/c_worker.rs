// SPDX-License-Identifier: Apache-2.0
//! The generic C worker (`adapters/c/worker`) with the dummy shim, through
//! `driver::subprocess` and over raw streams, against the Rust codec.
//!
//! The worker is built by `cargo xtask build-c-adapters` (a step of
//! `cargo xtask ci`) in a plain and in an AddressSanitizer + UBSan variant.
//! A test whose binary is missing prints a note and passes, so `cargo test`
//! works without cmake. The functional tests run on both variants; the
//! streams of the codec checks run on the sanitized one when it exists, and
//! any sanitizer report fails them.
#![cfg(target_os = "linux")]

use std::io::{Cursor, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

use certfuzz::driver::{Subprocess, SubprocessLimits};
use certfuzz_adapter::codec::{self, Batch, Hello, Limits, Message};
use certfuzz_adapter::{
    BasicConstraints, Bytes, Capabilities, Extension, Feature, Field, FieldView, GeneralName,
    KeySizes, Op, Outcome, PathContext, PeerName, PolicyInput, Provenance, Purpose, Reject,
    RejectClass, Request, Response, SigAlg, Time, Validity, Verdict, Violation,
};

const VARIANTS: [&str; 2] = ["plain", "asan"];
/// The deadline of the test that waits for a hang to time out.
const TIMEOUT: Duration = Duration::from_millis(500);
/// The deadline of every other test. A crash is seen when the worker's
/// output closes, which for an abort or a fault can wait for the kernel's
/// core handler (systemd-coredump takes 100 ms or more per dump, and seconds
/// under load), so a short deadline would turn a crash into a timeout.
const GENEROUS: Duration = Duration::from_secs(20);
/// What the sanitizers exit with, so that it cannot be taken for an ERROR (1).
const SANITIZER_EXIT: i32 = 86;

fn binary(variant: &str) -> Option<PathBuf> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/c/dummy")
        .join(variant)
        .join("certfuzz-worker");
    if path.exists() {
        Some(path)
    } else {
        eprintln!(
            "skipped: {} is not built (cargo xtask build-c-adapters)",
            path.display()
        );
        None
    }
}

fn command(path: &PathBuf) -> Command {
    let mut cmd = Command::new(path);
    cmd.env(
        "ASAN_OPTIONS",
        format!("exitcode={SANITIZER_EXIT}:detect_leaks=1"),
    )
    .env(
        "UBSAN_OPTIONS",
        format!("exitcode={SANITIZER_EXIT}:halt_on_error=1:print_stacktrace=1"),
    );
    cmd
}

fn limits() -> SubprocessLimits {
    SubprocessLimits {
        request_timeout: GENEROUS,
        ..SubprocessLimits::default()
    }
}

fn driver(path: &PathBuf) -> Subprocess {
    Subprocess::spawn(command(path), limits()).expect("the worker starts")
}

/// Runs `test` once for each built variant.
fn each_variant(test: impl Fn(&PathBuf)) {
    for variant in VARIANTS {
        if let Some(path) = binary(variant) {
            test(&path);
        }
    }
}

fn parse(der: &[u8]) -> Request<'_> {
    Request::Parse { der }
}

fn accepted(view: FieldView) -> Outcome {
    Outcome::Returned(Verdict::Accept(Response::Parsed(Box::new(view))))
}

/// The view that `report_view` of `adapters/c/dummy/shim.c` reports for `d`.
fn expected_view(d: &[u8]) -> FieldView {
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

fn crash_detail(outcome: &Outcome) -> &str {
    match outcome {
        Outcome::Crash { detail } => detail,
        other => panic!("expected a crash, got {other:?}"),
    }
}

#[test]
fn the_handshake_is_the_static_declaration_of_the_shim() {
    each_variant(|path| {
        let driver = driver(path);
        let h = driver.handshake();
        assert_eq!((h.name.as_str(), h.version.as_str()), ("dummy", "0"));
        assert_eq!(h.build, "certfuzz C worker test shim");
        let caps: &Capabilities = &h.capabilities;
        assert_eq!(
            caps.ops.iter().copied().collect::<Vec<_>>(),
            [Op::Parse, Op::Verify, Op::Path]
        );
        assert_eq!(caps.fields.len(), Field::ALL.len());
        assert!(caps.has(Feature::RejectsTrailingData));
        assert_eq!(
            caps.features.iter().copied().collect::<Vec<_>>(),
            [
                Feature::RejectsTrailingData,
                Feature::PeerNameDns,
                Feature::PeerNameIp,
                Feature::PeerNameEmail,
                Feature::PurposeCheck,
                Feature::PurposeOid,
                Feature::MaxDepth,
                Feature::PolicyCheck,
                Feature::ReportsChain,
            ]
        );
        assert_eq!(
            caps.sig_algs[&(Op::Verify, SigAlg::RsaPkcs1Sha256)],
            Some(KeySizes {
                min_bits: 2048,
                max_bits: 4096
            })
        );
        assert_eq!(caps.sig_algs[&(Op::Verify, SigAlg::Ed25519)], None);
        assert_eq!(caps.sig_algs[&(Op::Path, SigAlg::Ed25519)], None);
        assert_eq!(
            caps.sig_algs[&(Op::Path, SigAlg::RsaPkcs1Sha256)],
            Some(KeySizes {
                min_bits: 1024,
                max_bits: 3072
            })
        );
        assert_eq!(caps.sig_algs.len(), 4);
    });
}

#[test]
fn views_round_trip_through_the_c_encoder_and_the_rust_decoder() {
    each_variant(|path| {
        let long: Vec<u8> = (0..5000_u32)
            .map(|i| u8::try_from(i * 7 % 251).unwrap())
            .collect();
        let inputs: Vec<&[u8]> = vec![
            b"",
            b"\x00",
            b"\x01",
            b"\x02",
            b"\x03ab",
            b"\x30\x82\x01\x00",
            b"hello world",
            &long,
        ];
        let batch: Vec<Request<'_>> = inputs.iter().map(|d| parse(d)).collect();
        let mut driver = driver(path);
        let outcomes = driver.run(&batch);
        let expected: Vec<Outcome> = inputs.iter().map(|d| accepted(expected_view(d))).collect();
        assert_eq!(outcomes, expected);
        assert_eq!(driver.restarts(), 0);
    });
}

#[test]
fn rejects_unsupported_and_verifies_are_decoded() {
    each_variant(|path| {
        let mut driver = driver(path);
        let verify = |cert| Request::Verify {
            cert,
            issuer_spki: b"\x30\x00",
        };
        let outcomes = driver.run(&[
            parse(b"reject"),
            parse(b"reject-binary"),
            verify(b"fine"),
            verify(b"reject"),
            parse(b"unsupported"),
            Request::Verify {
                cert: b"",
                issuer_spki: b"",
            },
        ]);
        let reject = |class, detail: &str| {
            Outcome::Returned(Verdict::Reject(Reject {
                class,
                detail: detail.to_owned(),
            }))
        };
        assert_eq!(outcomes[0], reject(RejectClass::Policy, "rejected"));
        // Every octet that is not part of a valid sequence becomes U+FFFD,
        // among them a truncated sequence and an encoded surrogate.
        assert_eq!(
            outcomes[1],
            reject(
                RejectClass::Other,
                "a\u{fffd}b\u{fffd}\u{fffd}c\u{fffd}\u{fffd}\u{fffd}\u{e9}"
            )
        );
        assert_eq!(
            outcomes[2],
            Outcome::Returned(Verdict::Accept(Response::Verified))
        );
        assert_eq!(outcomes[3], reject(RejectClass::Signature, "rejected"));
        assert_eq!(
            outcomes[4],
            Outcome::Violation(Violation::UnsupportedButDeclared)
        );
        assert_eq!(
            outcomes[5],
            Outcome::Returned(Verdict::Accept(Response::Verified))
        );
        assert_eq!(driver.restarts(), 0);
    });
}

#[test]
fn a_field_the_shim_leaves_out_is_the_drivers_violation() {
    each_variant(|path| {
        let mut driver = driver(path);
        let outcomes = driver.run(&[parse(b"missing-serial"), parse(b"x")]);
        assert_eq!(
            outcomes[0],
            Outcome::Violation(Violation::FieldViewMismatch(Field::Serial))
        );
        assert_eq!(outcomes[1], accepted(expected_view(b"x")));
    });
}

#[test]
fn text_printed_by_the_shim_does_not_reach_the_stream() {
    each_variant(|path| {
        let mut driver = driver(path);
        let outcomes = driver.run(&[parse(b"stdout-noise"), parse(b"x")]);
        assert_eq!(outcomes[0], accepted(expected_view(b"stdout-noise")));
        assert_eq!(outcomes[1], accepted(expected_view(b"x")));
        assert_eq!(driver.restarts(), 0);
    });
}

#[test]
fn a_large_batch_is_answered_in_order() {
    each_variant(|path| {
        let inputs: Vec<Vec<u8>> = (0..9000_u32)
            .map(|i| i.to_le_bytes()[..=(i % 3) as usize].to_vec())
            .collect();
        let batch: Vec<Request<'_>> = inputs.iter().map(|d| parse(d)).collect();
        let mut driver = driver(path);
        let outcomes = driver.run(&batch);
        assert_eq!(outcomes.len(), batch.len());
        for (d, outcome) in inputs.iter().zip(&outcomes) {
            assert_eq!(outcome, &accepted(expected_view(d)));
        }
        assert_eq!(driver.restarts(), 0);
    });
}

#[test]
fn a_verdict_that_does_not_fit_max_frame_is_an_error_not_a_truncation() {
    each_variant(|path| {
        let big = vec![7_u8; 20_000];
        let limits = SubprocessLimits {
            max_frame: 1 << 16,
            ..limits()
        };
        let mut driver = Subprocess::spawn(command(path), limits).expect("starts");
        let outcomes = driver.run(&[parse(b"x"), parse(&big), parse(b"y")]);
        assert_eq!(outcomes[0], accepted(expected_view(b"x")));
        assert!(
            crash_detail(&outcomes[1]).contains("does not fit max_frame"),
            "{:?}",
            outcomes[1]
        );
        assert_eq!(outcomes[2], accepted(expected_view(b"y")));
    });
}

#[test]
fn a_crash_is_replayed_alone_and_stands_when_it_repeats() {
    each_variant(|path| {
        let mut driver = driver(path);
        let outcomes = driver.run(&[parse(b"x"), parse(b"abort"), parse(b"y")]);
        assert_eq!(outcomes[0], accepted(expected_view(b"x")));
        assert_eq!(outcomes[2], accepted(expected_view(b"y")));
        let detail = crash_detail(&outcomes[1]);
        assert!(detail.contains("SIGABRT"), "{detail}");
        assert!(detail.contains("stderr: boom"), "{detail}");
        assert_eq!(driver.restarts(), 2);
        assert!(driver.unreproduced().is_none());
    });
}

#[test]
fn a_segfault_and_a_silent_exit_are_crashes() {
    // The sanitizers handle SIGSEGV themselves, so only the plain build.
    if let Some(path) = binary("plain") {
        let mut driver = driver(&path);
        let outcomes = driver.run(&[parse(b"segv"), parse(b"exit"), parse(b"x")]);
        assert!(
            crash_detail(&outcomes[0]).contains("SIGSEGV"),
            "{:?}",
            outcomes[0]
        );
        assert!(
            crash_detail(&outcomes[1]).contains("exit status: 0"),
            "{:?}",
            outcomes[1]
        );
        assert_eq!(outcomes[2], accepted(expected_view(b"x")));
    }
}

#[test]
fn the_worker_makes_itself_not_dumpable_unless_core_dumps_are_on() {
    each_variant(|path| {
        let dumpable = |core_dumps: bool| {
            let limits = SubprocessLimits {
                core_dumps,
                ..limits()
            };
            let mut driver = Subprocess::spawn(command(path), limits).expect("the worker starts");
            match driver.run(&[parse(b"dumpable")]).remove(0) {
                Outcome::Returned(Verdict::Reject(Reject { detail, .. })) => detail,
                other => panic!("{other:?}"),
            }
        };
        assert_eq!(dumpable(false), "dumpable=0");
        assert_eq!(dumpable(true), "dumpable=1");
    });
}

#[test]
fn a_hang_is_a_timeout_and_the_rest_runs_on_a_new_worker() {
    each_variant(|path| {
        let limits = SubprocessLimits {
            request_timeout: TIMEOUT,
            ..SubprocessLimits::default()
        };
        let mut driver = Subprocess::spawn(command(path), limits).expect("the worker starts");
        let outcomes = driver.run(&[parse(b"x"), parse(b"hang"), parse(b"y")]);
        assert_eq!(outcomes[0], accepted(expected_view(b"x")));
        assert!(
            matches!(outcomes[1], Outcome::Timeout { .. }),
            "{:?}",
            outcomes[1]
        );
        assert_eq!(outcomes[2], accepted(expected_view(b"y")));
        assert_eq!(driver.restarts(), 1);
    });
}

#[test]
fn a_shim_that_breaks_the_sink_rules_gets_an_error_frame() {
    each_variant(|path| {
        let mut driver = driver(path);
        let outcomes = driver.run(&[
            parse(b"no-verdict"),
            parse(b"twice"),
            parse(b"bad-tag"),
            parse(b"overflow"),
            parse(b"x"),
        ]);
        let messages = [
            "the shim returned without a verdict",
            "the shim called the sink after its verdict",
            "a general name tag above 30",
            "the verdict does not fit max_frame",
        ];
        for (outcome, message) in outcomes.iter().zip(messages) {
            assert!(
                crash_detail(outcome).contains(&format!("shim bug: {message}")),
                "{outcome:?}"
            );
        }
        assert_eq!(outcomes[4], accepted(expected_view(b"x")));
    });
}

#[test]
fn close_says_bye_and_the_worker_leaves_cleanly() {
    each_variant(|path| {
        let mut driver = driver(path);
        driver.run(&[parse(b"x")]);
        let status = driver.close().expect("a worker was running");
        assert!(status.success(), "{status}");
    });
}

/// The text that `describe_path` of `adapters/c/dummy/shim.c` makes of a path
/// request.
fn describe(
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

fn path_reject(detail: String) -> Outcome {
    Outcome::Returned(Verdict::Reject(Reject {
        class: RejectClass::Path,
        detail,
    }))
}

#[test]
fn path_requests_round_trip_through_the_c_decoder_and_the_shim() {
    struct Xorshift(u64);
    impl Xorshift {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: usize) -> usize {
            usize::try_from(self.next() % u64::try_from(n).unwrap()).unwrap()
        }
        fn bytes(&mut self, max: usize) -> Vec<u8> {
            (0..self.below(max + 1))
                .map(|_| self.next().to_le_bytes()[0])
                .collect()
        }
        fn index(&mut self, pool: usize) -> u32 {
            u32::try_from(self.below(pool)).unwrap()
        }
    }
    each_variant(|path| {
        let mut r = Xorshift(0x2545_f491_4f6c_dd1d);
        let mut driver = driver(path);
        for round in 0..200 {
            let pool = 1 + r.below(5);
            let leaf = r.index(pool);
            // The driver does not send a pool with two equal certificates, so
            // each starts with its index.
            let mut certs: Vec<Vec<u8>> = (0..pool)
                .map(|i| [vec![u8::try_from(i).unwrap()], r.bytes(12)].concat())
                .collect();
            certs[usize::try_from(leaf).unwrap()] = b"describe".to_vec();
            let slices: Vec<&[u8]> = certs.iter().map(Vec::as_slice).collect();
            let intermediates: Vec<u32> = (0..r.below(4)).map(|_| r.index(pool)).collect();
            let anchors: Vec<u32> = (0..r.below(4)).map(|_| r.index(pool)).collect();
            let context = PathContext {
                time: i64::from_le_bytes(r.next().to_le_bytes()),
                purpose: [
                    None,
                    Some(Purpose::ServerAuth),
                    Some(Purpose::ClientAuth),
                    Some(Purpose::Any),
                    Some(Purpose::Oid(r.bytes(9))),
                ][r.below(5)]
                .clone(),
                // The codecs refuse a name that is not ASCII, and an
                // address that is not 4 or 16 octets.
                peer_name: match r.below(4) {
                    0 => None,
                    1 => Some(PeerName::Dns(
                        r.bytes(20).iter().map(|b| b & 0x7f).collect(),
                    )),
                    2 => {
                        let len = [4, 16][r.below(2)];
                        Some(PeerName::Ip(
                            (0..len).map(|_| r.next().to_le_bytes()[0]).collect(),
                        ))
                    }
                    _ => Some(PeerName::Email(
                        r.bytes(20).iter().map(|b| b & 0x7f).collect(),
                    )),
                },
                max_depth: (r.below(2) == 0).then(|| u8::try_from(r.below(256)).unwrap()),
                policy: (r.below(2) == 0).then(|| PolicyInput {
                    initial: (0..r.below(4)).map(|_| r.bytes(9)).collect(),
                    explicit: r.below(2) == 0,
                    inhibit_any: r.below(2) == 0,
                    inhibit_map: r.below(2) == 0,
                }),
            };
            let request = Request::Path {
                certs: &slices,
                leaf,
                intermediates: &intermediates,
                anchors: &anchors,
                context: &context,
            };
            let expected = describe(&slices, leaf, &intermediates, &anchors, &context);
            assert_eq!(
                driver.run(&[request]),
                [path_reject(expected)],
                "round {round}"
            );
        }
        assert_eq!(driver.restarts(), 0);
    });
}

#[test]
fn a_path_is_answered_with_a_chain_or_the_ways_a_shim_can_fail() {
    each_variant(|path| {
        let mut driver = driver(path);
        let context = bare_context();
        // A macro, so that the pool lives as long as the statement.
        macro_rules! path_of {
            ($leaf_cert:expr, $anchors:expr) => {
                Request::Path {
                    certs: &[b"root", $leaf_cert],
                    leaf: 1,
                    intermediates: &[],
                    anchors: $anchors,
                    context,
                }
            };
        }
        let chain =
            |c: Option<Vec<u32>>| Outcome::Returned(Verdict::Accept(Response::Path { chain: c }));
        let outcomes = driver.run(&[
            path_of!(b"fine", &[0]),
            path_of!(b"fine", &[]),
            path_of!(b"reject", &[0]),
            path_of!(b"no-chain", &[0]),
            path_of!(b"bad-chain", &[0]),
            path_of!(b"unsupported", &[0]),
            path_of!(b"fine", &[0]),
        ]);
        assert_eq!(outcomes[0], chain(Some(vec![1, 0])));
        // Without an anchor the shim reports the leaf alone, which is not a
        // chain the contract allows.
        assert_eq!(
            outcomes[1],
            Outcome::Violation(Violation::BadChain("does not end at an anchor"))
        );
        assert_eq!(
            outcomes[2],
            Outcome::Returned(Verdict::Reject(Reject {
                class: RejectClass::Path,
                detail: "rejected".to_owned()
            }))
        );
        // The shim declares ReportsChain, so what the driver checks is the
        // chain, whose breaches the driver reports.
        assert_eq!(
            outcomes[3],
            Outcome::Violation(Violation::BadChain(
                "missing although ReportsChain is declared"
            ))
        );
        assert_eq!(
            outcomes[4],
            Outcome::Violation(Violation::BadChain("has an index outside the pool"))
        );
        // The Unsupported of the shim names a feature that it declares.
        assert_eq!(
            outcomes[5],
            Outcome::Violation(Violation::UnsupportedButDeclared)
        );
        assert_eq!(outcomes[6], chain(Some(vec![1, 0])));
        assert_eq!(driver.restarts(), 0);
    });
}

#[test]
fn a_shim_that_breaks_the_rules_of_a_path_gets_an_error_frame() {
    each_variant(|path| {
        let mut driver = driver(path);
        let context = bare_context();
        macro_rules! path_of {
            ($leaf_cert:expr) => {
                Request::Path {
                    certs: &[$leaf_cert],
                    leaf: 0,
                    intermediates: &[],
                    anchors: &[0],
                    context,
                }
            };
        }
        let outcomes = driver.run(&[
            path_of!(b"no-verdict"),
            path_of!(b"twice"),
            path_of!(b"fine"),
        ]);
        for (outcome, message) in outcomes.iter().zip([
            "the shim returned without a verdict",
            "the shim called the sink after its verdict",
        ]) {
            assert!(
                crash_detail(outcome).contains(&format!("shim bug: {message}")),
                "{outcome:?}"
            );
        }
        assert_eq!(
            outcomes[2],
            Outcome::Returned(Verdict::Accept(Response::Path {
                chain: Some(vec![0])
            }))
        );
        // cf_accept is not how a path is answered, and cf_path_ok is not how
        // anything else is.
        let outcomes = driver.run(&[parse(b"fine"), path_of!(b"fine")]);
        assert!(matches!(outcomes[0], Outcome::Returned(_)));
    });
}

#[test]
fn a_shim_of_the_first_header_may_not_declare_path() {
    let Some(path) = sanitized_or_plain() else {
        return;
    };
    let old = |mode: &str, input: &[u8]| {
        let mut cmd = command(&path);
        cmd.env("CF_DUMMY_OLD_ABI", mode)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("spawns");
        let mut stdin = child.stdin.take().expect("piped");
        let _ = stdin.write_all(input);
        drop(stdin);
        let out = child.wait_with_output().expect("waits");
        (
            out.status.code().unwrap_or(-1),
            out.stdout,
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    // It declares Path but its table ends before the slot: the worker stops
    // before the handshake, with an ERROR.
    let (code, stdout, stderr) = old("declare", &stream(&[hello()], STREAM_LIMITS));
    assert_eq!(code, 1, "{stderr}");
    assert!(
        stderr.contains("declares Path but the table has no path function"),
        "{stderr}"
    );
    let (message, _) =
        codec::decode_frame(&stdout[codec::PREAMBLE_LEN..], Limits::DEFAULT).expect("a frame");
    assert!(matches!(message, Message::Error(_)));
    // It does not declare Path: it works, and a path request that comes
    // anyway is answered Unsupported, as for any operation not declared.
    let request = Request::Path {
        certs: &[b"fine"],
        leaf: 0,
        intermediates: &[],
        anchors: &[],
        context: bare_context(),
    };
    let batch = Message::Batch(Batch::new(&[parse(b"x"), request]));
    let input = stream(&[hello(), batch, Message::Bye], STREAM_LIMITS);
    let (code, stdout, stderr) = old("quiet", &input);
    assert_eq!(code, 0, "{stderr}");
    let mut at = codec::PREAMBLE_LEN;
    let mut frames = Vec::new();
    while at < stdout.len() {
        let (message, used) = codec::decode_frame(&stdout[at..], Limits::DEFAULT).unwrap();
        frames.push(own(message));
        at += used;
    }
    let Message::Handshake(h) = &frames[0] else {
        panic!("{frames:?}");
    };
    assert!(!h.capabilities.ops.contains(&Op::Path));
    assert_eq!(
        frames[2],
        Message::Verdict {
            index: 1,
            verdict: Verdict::Unsupported(certfuzz_adapter::Capability {
                op: Op::Path,
                sig_alg: None,
                key_bits: None,
                feature: None,
            })
        }
    );
}

// ---- Raw streams against a model built from the Rust codec ----

/// How a session ends.
#[derive(Debug, PartialEq)]
enum End {
    /// BYE or the end of the input between frames: exit status 0.
    Clean,
    /// The worker stops with an ERROR frame.
    Error,
    /// The driver's ERROR: the worker stops without answering.
    Silent,
}

/// What the spec obliges a worker to do with a stream from the driver.
#[derive(Debug, PartialEq)]
struct Model {
    end: End,
    /// The requests and batches it answers before that.
    requests: usize,
    batches: usize,
}

/// Predicts the worker's behaviour with the Rust decoder: it answers frames
/// until the first one that the codec or the order of the session rejects.
fn model(input: &[u8]) -> Model {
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

struct Run {
    code: i32,
    frames: Vec<Message<'static>>,
    stderr: String,
}

/// Feeds `input` to the worker and decodes everything it wrote.
fn run_raw(path: &PathBuf, input: &[u8]) -> Run {
    let mut child = command(path)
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
        Ok(codec::PROTOCOL_VERSION)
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
        frames,
        stderr,
    }
}

/// Detaches a message from the buffer it was decoded from.
fn own(message: Message<'_>) -> Message<'static> {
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

/// Checks the worker against the model on one input.
fn check(path: &PathBuf, input: &[u8], what: &str) {
    let expected = model(input);
    let run = run_raw(path, input);
    assert_ne!(
        run.code, SANITIZER_EXIT,
        "{what}: sanitizer report:\n{}",
        run.stderr
    );
    assert!(
        !run.stderr.contains("Sanitizer") && !run.stderr.contains("runtime error"),
        "{what}: {}",
        run.stderr
    );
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

fn stream(messages: &[Message<'_>], limits: Limits) -> Vec<u8> {
    let mut out = codec::encode_preamble().to_vec();
    for message in messages {
        codec::encode_message(message, limits, &mut out).expect("encodes");
    }
    out
}

const STREAM_LIMITS: Limits = Limits {
    max_frame: 1 << 16,
    max_batch: 64,
};

fn hello() -> Message<'static> {
    Message::Hello(Hello {
        protocol_version: codec::PROTOCOL_VERSION,
        limits: STREAM_LIMITS,
    })
}

fn golden_context() -> &'static PathContext {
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

fn bare_context() -> &'static PathContext {
    static CONTEXT: std::sync::LazyLock<PathContext> = std::sync::LazyLock::new(|| PathContext {
        time: -1,
        ..PathContext::default()
    });
    &CONTEXT
}

fn golden_batches() -> Vec<Message<'static>> {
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

fn golden_stream() -> Vec<u8> {
    let mut messages = vec![hello()];
    messages.extend(golden_batches());
    messages.push(Message::Bye);
    stream(&messages, STREAM_LIMITS)
}

fn sanitized_or_plain() -> Option<PathBuf> {
    binary("asan").or_else(|| binary("plain"))
}

#[test]
fn the_golden_session_is_answered_exactly() {
    each_variant(|path| {
        let run = run_raw(path, &golden_stream());
        assert_eq!(run.code, 0, "{}", run.stderr);
        let Some(Message::Handshake(h)) = run.frames.first() else {
            panic!("{:?}", run.frames);
        };
        assert_eq!(h.name, "dummy");
        let verdict = |i: usize| match &run.frames[i] {
            Message::Verdict { index, verdict } => (*index, verdict.clone()),
            other => panic!("{other:?}"),
        };
        assert_eq!(
            verdict(1),
            (
                0,
                Verdict::Accept(Response::Parsed(Box::new(expected_view(&[
                    0x30, 0x03, 0x02, 0x01, 0x05
                ]))))
            )
        );
        assert_eq!(verdict(2), (1, Verdict::Accept(Response::Verified)));
        assert_eq!(
            verdict(3),
            (
                2,
                Verdict::Accept(Response::Parsed(Box::new(expected_view(&[]))))
            )
        );
        assert_eq!(run.frames[4], Message::BatchEnd);
        assert_eq!(run.frames[5], Message::BatchEnd);
        assert_eq!(verdict(6).0, 0);
        assert_eq!(run.frames[7], Message::BatchEnd);
        assert_eq!(
            verdict(8),
            (
                0,
                Verdict::Accept(Response::Path {
                    chain: Some(vec![1, 0])
                })
            )
        );
        assert_eq!(
            verdict(9),
            (
                1,
                Verdict::Accept(Response::Path {
                    chain: Some(vec![0])
                })
            )
        );
        assert_eq!(run.frames[10], Message::BatchEnd);
        assert_eq!(run.frames.len(), 11);
    });
}

#[test]
fn every_truncation_of_the_golden_session_behaves_as_the_codec_says() {
    let Some(path) = sanitized_or_plain() else {
        return;
    };
    let input = golden_stream();
    for end in 0..=input.len() {
        check(&path, &input[..end], &format!("truncated at {end}"));
    }
}

#[test]
fn every_mutated_octet_of_the_golden_session_behaves_as_the_codec_says() {
    let Some(path) = sanitized_or_plain() else {
        return;
    };
    let input = golden_stream();
    for at in 0..input.len() {
        let mut seen = vec![input[at]];
        for change in [
            input[at] ^ 0x01,
            input[at] ^ 0x80,
            0x00,
            0xff,
            input[at].wrapping_add(1),
        ] {
            if seen.contains(&change) {
                continue;
            }
            seen.push(change);
            let mut mutated = input.clone();
            mutated[at] = change;
            check(&path, &mutated, &format!("octet {at} set to {change:#04x}"));
        }
    }
}

#[test]
fn crafted_violations_of_the_session_are_errors() {
    let Some(path) = sanitized_or_plain() else {
        return;
    };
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
    let cases: Vec<(&str, Vec<u8>)> = vec![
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
    for (what, input) in &cases {
        check(&path, input, what);
    }
    // A header that claims 64 MiB less 1 and a stream that ends at once: the
    // worker must not pay for the claim.
    let mut claim = hello_with(V, 1 << 26, 64);
    claim.extend_from_slice(&[255, 255, 255, 3, 3]);
    check(&path, &claim, "a claimed 64 MiB frame");
}

#[test]
fn a_batch_at_the_limits_is_answered() {
    let Some(path) = sanitized_or_plain() else {
        return;
    };
    let inputs: Vec<Vec<u8>> = (0..64_u8).map(|i| vec![i; usize::from(i)]).collect();
    let requests: Vec<Request<'_>> = inputs.iter().map(|d| Request::Parse { der: d }).collect();
    let batch = Message::Batch(Batch::new(&requests));
    let input = stream(&[hello(), batch, Message::Bye], STREAM_LIMITS);
    check(&path, &input, "64 requests");
    let run = run_raw(&path, &input);
    assert_eq!(run.frames.len(), 1 + 64 + 1);
}
