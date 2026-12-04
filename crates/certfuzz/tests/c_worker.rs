// SPDX-License-Identifier: Apache-2.0
//! The generic C worker (`adapters/c/worker`) with the dummy shim, through
//! `driver::subprocess` and over raw streams, against the Rust codec.
//!
//! The worker is built by `cargo xtask build-c-adapters` (a step of
//! `cargo xtask ci --full`) in a plain and in an AddressSanitizer + UBSan variant.
//! A test whose binary is missing prints a note and passes, so `cargo test`
//! works without cmake. The functional tests run on both variants; the
//! streams of the codec checks run on the sanitized one when it exists, and
//! any sanitizer report fails them.
#![cfg(target_os = "linux")]

mod support {
    pub mod session;
}

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

use certfuzz::driver::{Subprocess, SubprocessLimits};
use certfuzz_adapter::codec::{self, Batch, Limits, Message};
use certfuzz_adapter::{
    Capabilities, Feature, Field, FieldView, KeySizes, Op, Outcome, PathContext, PeerName,
    PolicyInput, Purpose, Reject, RejectClass, Request, Response, SigAlg, Verdict, Violation,
};
use support::session::{
    Run, STREAM_LIMITS, bare_context, crafted_cases, describe, expect_model, expected_view,
    golden_stream, hello, own, path_reject, stream,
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

fn run_raw(path: &PathBuf, input: &[u8]) -> Run {
    support::session::run_raw(command(path), input)
}

/// Checks the worker against the model on one input.
fn check(path: &PathBuf, input: &[u8], what: &str) {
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
    expect_model(&run, input, what);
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
        // Octet for octet what the Rust encoder makes of the same messages.
        let mut encoded = codec::encode_preamble().to_vec();
        for message in &run.frames {
            codec::encode_message(message, STREAM_LIMITS, &mut encoded).expect("encodes");
        }
        assert_eq!(run.stdout, encoded);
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
    for (what, input) in &crafted_cases() {
        check(&path, input, what);
    }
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
