// SPDX-License-Identifier: Apache-2.0
//! The JVM worker (`adapters/java/worker`) with the dummy adapter
//! (`adapters/java/dummy`), through `driver::subprocess` and over raw
//! streams, against the Rust codec and against the C worker with its dummy
//! shim, which answers every request the same way.
//!
//! Both are built by `cargo xtask build-java-adapters` and
//! `cargo xtask build-c-adapters` (steps of `cargo xtask ci --full`). A test whose
//! worker is missing prints a note and passes, so `cargo test` works without
//! a JDK. The worker is started as the runner will start it: `java`, the
//! per-run flags (`-Xmx`, `-XX:-CreateCoredumpOnCrash` unless core dumps
//! are on), then the argfile with the fixed flags, in an environment without
//! the variables that inject JVM options.
#![cfg(target_os = "linux")]

mod support {
    pub mod session;
}

use std::fmt::Debug;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use certfuzz::driver::{MemoryLimit, SpawnError, Subprocess, SubprocessLimits};
use certfuzz_adapter::codec::{self, Batch, Limits, Message, MsgType, STDERR_MARKER, WireId};
use certfuzz_adapter::{
    CONTRACT_VERSION, Capabilities, Feature, Field, FieldView, KeySizes, Op, Outcome, PathContext,
    PeerName, PolicyInput, Provenance, Purpose, Reject, RejectClass, Request, Response, SigAlg,
    Verdict, Violation,
};
use support::session::{
    Run, STREAM_LIMITS, bare_context, crafted_cases, describe, expect_model, expected_view,
    golden_stream, hello, path_reject, run_raw, stream,
};

/// The deadline of the verdicts in the test that waits for a hang to time
/// out.
const TIMEOUT: Duration = Duration::from_secs(3);
/// The deadline of every other verdict, and of every start: a JVM starts in
/// a tenth of a second alone and in seconds under a parallel `cargo test`.
const GENEROUS: Duration = Duration::from_secs(30);
/// The heap of the worker, small so that the test that exhausts it is quick.
const HEAP: &str = "-Xmx64m";
/// The variables that would add options to every JVM; the runner removes
/// them too.
const JVM_ENVIRONMENT: [&str; 4] = [
    "JAVA_TOOL_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "_JAVA_OPTIONS",
    "CLASSPATH",
];

fn java_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/java")
}

/// The argfile of the dummy, if it is built.
fn args_file() -> Option<PathBuf> {
    let path = java_dir().join("dummy/worker.args");
    if path.exists() {
        Some(path)
    } else {
        eprintln!(
            "skipped: {} is not built (cargo xtask build-java-adapters)",
            path.display()
        );
        None
    }
}

/// `java <flags> @<args> <arguments>` in a clean environment.
fn java(flags: &[&str], args: &Path, arguments: &[&str]) -> Command {
    let mut cmd = Command::new("java");
    for var in JVM_ENVIRONMENT {
        cmd.env_remove(var);
    }
    cmd.args(flags)
        .arg(format!("@{}", args.display()))
        .args(arguments);
    cmd
}

/// The dummy as the driver starts it with core dumps off.
fn command(args: &Path) -> Command {
    java(&[HEAP, "-XX:-CreateCoredumpOnCrash"], args, &[])
}

fn limits() -> SubprocessLimits {
    SubprocessLimits {
        start_timeout: GENEROUS,
        request_timeout: GENEROUS,
        ..SubprocessLimits::default()
    }
}

fn driver(args: &Path) -> Subprocess {
    Subprocess::spawn(command(args), limits()).expect("the worker starts")
}

/// The dummy, unless it is not built.
fn dummy() -> Option<PathBuf> {
    args_file()
}

/// A raw session with the dummy as the driver would start it, with
/// `--no-core-dumps`.
fn raw(args: &Path, input: &[u8]) -> Run {
    let mut cmd = command(args);
    cmd.arg("--no-core-dumps");
    run_raw(cmd, input)
}

fn parse(der: &[u8]) -> Request<'_> {
    Request::Parse { der }
}

fn accepted(view: FieldView) -> Outcome {
    Outcome::Returned(Verdict::Accept(Response::Parsed(Box::new(view))))
}

fn reject(class: RejectClass, detail: &str) -> Outcome {
    Outcome::Returned(Verdict::Reject(Reject {
        class,
        detail: detail.to_owned(),
    }))
}

fn crash_detail(outcome: &Outcome) -> &str {
    match outcome {
        Outcome::Crash { detail } => detail,
        other => panic!("expected a crash, got {other:?}"),
    }
}

/// Runs `check` on every input on up to 8 threads: each input is a JVM
/// start, and the tests of this file run side by side.
fn in_parallel(inputs: &[(String, Vec<u8>)], check: impl Fn(&str, &[u8]) + Sync) {
    let next = AtomicUsize::new(0);
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get().min(8));
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some((what, input)) = inputs.get(i) else {
                        return;
                    };
                    check(what, input);
                }
            });
        }
    });
}

// ---- The tables ----

/// The lines `<table> <Name> <id>` that `certfuzz.worker.Ids` prints for
/// `table`.
fn java_table(lines: &str, table: &str) -> Vec<(String, u8)> {
    lines
        .lines()
        .filter_map(|l| {
            let mut words = l.split(' ');
            (words.next() == Some(table)).then(|| {
                let name = words.next().expect("a name").to_owned();
                let id = words.next().expect("an id").parse().expect("a u8");
                (name, id)
            })
        })
        .collect()
}

fn rust_table<T: WireId + Debug>() -> Vec<(String, u8)> {
    T::TABLE
        .iter()
        .map(|&(variant, id)| (format!("{variant:?}"), id))
        .collect()
}

fn named(pairs: &[(&str, u8)]) -> Vec<(String, u8)> {
    pairs.iter().map(|&(n, id)| (n.to_owned(), id)).collect()
}

#[test]
fn the_ids_of_the_java_worker_are_the_wire_tables() {
    if args_file().is_none() {
        return;
    }
    let out = Command::new("java")
        .arg("-cp")
        .arg(java_dir().join("worker"))
        .arg("certfuzz.worker.Ids")
        .output()
        .expect("java runs");
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8(out.stdout).expect("ASCII");
    assert_eq!(java_table(&text, "op"), rust_table::<Op>());
    assert_eq!(java_table(&text, "sig_alg"), rust_table::<SigAlg>());
    assert_eq!(java_table(&text, "field"), rust_table::<Field>());
    assert_eq!(java_table(&text, "feature"), rust_table::<Feature>());
    assert_eq!(
        java_table(&text, "reject_class"),
        rust_table::<RejectClass>()
    );
    assert_eq!(java_table(&text, "provenance"), rust_table::<Provenance>());
    assert_eq!(java_table(&text, "msg_type"), rust_table::<MsgType>());
    // The kinds, purposes, peer kinds and items have no public table; these
    // are the ids of spec tables 6.7 and 6.9 to 6.11, which the codec's
    // tests pin.
    assert_eq!(
        java_table(&text, "verdict_kind"),
        named(&[
            ("Parsed", 1),
            ("Verified", 2),
            ("Reject", 3),
            ("Unsupported", 4),
            ("PathOk", 5),
        ])
    );
    assert_eq!(
        java_table(&text, "purpose"),
        named(&[("ServerAuth", 1), ("ClientAuth", 2), ("Any", 3), ("Oid", 4)])
    );
    assert_eq!(
        java_table(&text, "peer_kind"),
        named(&[("Dns", 1), ("Ip", 2), ("Email", 3)])
    );
    assert_eq!(
        java_table(&text, "context_item"),
        named(&[
            ("Purpose", 1),
            ("PeerName", 2),
            ("MaxDepth", 3),
            ("Policy", 4)
        ])
    );
    let value = |key: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(key)?.strip_prefix(' '))
            .unwrap_or_else(|| panic!("{key}"))
            .to_owned()
    };
    assert_eq!(
        value("protocol_version"),
        codec::PROTOCOL_VERSION.to_string()
    );
    assert_eq!(value("contract_version"), CONTRACT_VERSION.to_string());
    let marker: Vec<u8> = value("stderr_marker")
        .split(' ')
        .map(|b| b.parse().expect("an octet"))
        .collect();
    assert_eq!(marker, STDERR_MARKER);
}

// ---- Through the driver ----

#[test]
fn the_handshake_is_the_declaration_of_the_dummy() {
    let Some(args) = dummy() else { return };
    let driver = driver(&args);
    let h = driver.handshake();
    assert_eq!((h.name.as_str(), h.version.as_str()), ("dummy", "0"));
    assert_eq!(h.build, "certfuzz Java worker test adapter");
    let caps: &Capabilities = &h.capabilities;
    assert_eq!(
        caps.ops.iter().copied().collect::<Vec<_>>(),
        [Op::Parse, Op::Verify, Op::Path]
    );
    assert_eq!(caps.fields.len(), Field::ALL.len());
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
}

#[test]
fn views_round_trip_through_the_java_encoder_and_the_rust_decoder() {
    let Some(args) = dummy() else { return };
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
        b"\xff\xfe\x80",
        b"hello world",
        &long,
    ];
    let batch: Vec<Request<'_>> = inputs.iter().map(|d| parse(d)).collect();
    let mut driver = driver(&args);
    let outcomes = driver.run(&batch);
    let expected: Vec<Outcome> = inputs.iter().map(|d| accepted(expected_view(d))).collect();
    assert_eq!(outcomes, expected);
    assert_eq!(driver.restarts(), 0);
}

#[test]
fn rejects_unsupported_exceptions_and_verifies_are_decoded() {
    let Some(args) = dummy() else { return };
    let mut driver = driver(&args);
    let verify = |cert| Request::Verify {
        cert,
        issuer_spki: b"\x30\x00",
    };
    let outcomes = driver.run(&[
        parse(b"reject"),
        parse(b"reject-surrogate"),
        verify(b"fine"),
        verify(b"reject"),
        parse(b"unsupported"),
        Request::Verify {
            cert: b"",
            issuer_spki: b"",
        },
        parse(b"throw"),
        verify(b"throw"),
    ]);
    assert_eq!(outcomes[0], reject(RejectClass::Policy, "rejected"));
    // Each unpaired surrogate becomes U+FFFD; a pair is one character.
    assert_eq!(
        outcomes[1],
        reject(RejectClass::Other, "a\u{fffd}b\u{fffd}c\u{1f600}\u{e9}")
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
    // An exception is a Reject that names its class and its causes.
    let thrown = "java.lang.IllegalStateException: boom; caused by \
                  java.lang.IllegalArgumentException: inner";
    assert_eq!(outcomes[6], reject(RejectClass::Other, thrown));
    assert_eq!(outcomes[7], reject(RejectClass::Other, thrown));
    assert_eq!(driver.restarts(), 0);
}

#[test]
fn a_field_the_adapter_leaves_out_is_the_drivers_violation() {
    let Some(args) = dummy() else { return };
    let mut driver = driver(&args);
    let outcomes = driver.run(&[parse(b"missing-serial"), parse(b"x")]);
    assert_eq!(
        outcomes[0],
        Outcome::Violation(Violation::FieldViewMismatch(Field::Serial))
    );
    assert_eq!(outcomes[1], accepted(expected_view(b"x")));
}

#[test]
fn text_printed_by_the_adapter_does_not_reach_the_stream() {
    let Some(args) = dummy() else { return };
    let mut driver = driver(&args);
    let outcomes = driver.run(&[parse(b"stdout-noise"), parse(b"x")]);
    assert_eq!(outcomes[0], accepted(expected_view(b"stdout-noise")));
    assert_eq!(outcomes[1], accepted(expected_view(b"x")));
    assert_eq!(driver.restarts(), 0);
}

#[test]
fn a_large_batch_is_answered_in_order() {
    let Some(args) = dummy() else { return };
    let inputs: Vec<Vec<u8>> = (0..9000_u32)
        .map(|i| i.to_le_bytes()[..=(i % 3) as usize].to_vec())
        .collect();
    let batch: Vec<Request<'_>> = inputs.iter().map(|d| parse(d)).collect();
    let mut driver = driver(&args);
    let outcomes = driver.run(&batch);
    assert_eq!(outcomes.len(), batch.len());
    for (d, outcome) in inputs.iter().zip(&outcomes) {
        assert_eq!(outcome, &accepted(expected_view(d)));
    }
    assert_eq!(driver.restarts(), 0);
}

#[test]
fn a_verdict_that_does_not_fit_max_frame_is_an_error_not_a_truncation() {
    let Some(args) = dummy() else { return };
    let big = vec![7_u8; 20_000];
    let limits = SubprocessLimits {
        max_frame: 1 << 16,
        ..limits()
    };
    let mut driver = Subprocess::spawn(command(&args), limits).expect("starts");
    let outcomes = driver.run(&[parse(b"x"), parse(&big), parse(b"y")]);
    assert_eq!(outcomes[0], accepted(expected_view(b"x")));
    assert!(
        crash_detail(&outcomes[1]).contains("adapter bug: the verdict does not fit max_frame"),
        "{:?}",
        outcomes[1]
    );
    assert_eq!(outcomes[2], accepted(expected_view(b"y")));
}

#[test]
fn an_error_is_a_crash_that_is_replayed_alone_and_stands_when_it_repeats() {
    let Some(args) = dummy() else { return };
    let mut driver = driver(&args);
    let outcomes = driver.run(&[parse(b"x"), parse(b"error"), parse(b"y")]);
    assert_eq!(outcomes[0], accepted(expected_view(b"x")));
    assert_eq!(outcomes[2], accepted(expected_view(b"y")));
    let detail = crash_detail(&outcomes[1]);
    assert!(
        detail.contains("the adapter threw java.lang.InternalError: boom"),
        "{detail}"
    );
    assert!(detail.contains("exit status: 70"), "{detail}");
    assert!(detail.contains("stderr: boom"), "{detail}");
    assert_eq!(driver.restarts(), 2);
    assert!(driver.unreproduced().is_none());
}

#[test]
fn a_stack_overflow_and_a_silent_exit_are_crashes() {
    let Some(args) = dummy() else { return };
    let mut driver = driver(&args);
    let outcomes = driver.run(&[parse(b"recurse"), verify_of(b"exit"), parse(b"x")]);
    let detail = crash_detail(&outcomes[0]);
    assert!(
        detail.contains("the adapter threw java.lang.StackOverflowError"),
        "{detail}"
    );
    assert!(detail.contains("exit status: 70"), "{detail}");
    assert!(
        crash_detail(&outcomes[1]).contains("exit status: 0"),
        "{:?}",
        outcomes[1]
    );
    assert_eq!(outcomes[2], accepted(expected_view(b"x")));
}

fn verify_of(cert: &[u8]) -> Request<'_> {
    Request::Verify {
        cert,
        issuer_spki: b"\x30\x00",
    }
}

/// A fatal error of the JVM writes its report's header to descriptor 1
/// itself, so the driver sees a stream that is not frames (spec section 9):
/// a protocol violation, not a crash, and no core file is dumped.
#[test]
fn a_fatal_error_of_the_jvm_breaks_the_stream_and_dumps_no_core() {
    let Some(args) = dummy() else { return };
    let mut driver = driver(&args);
    let outcomes = driver.run(&[parse(b"x"), parse(b"segv"), parse(b"y")]);
    assert_eq!(outcomes[0], accepted(expected_view(b"x")));
    assert!(
        matches!(&outcomes[1], Outcome::Violation(Violation::Protocol(_))),
        "{:?}",
        outcomes[1]
    );
    assert_eq!(outcomes[2], accepted(expected_view(b"y")));

    let input = stream(
        &[hello(), Message::Batch(Batch::new(&[parse(b"segv")]))],
        STREAM_LIMITS,
    );
    let mut cmd = command(&args);
    cmd.arg("--no-core-dumps")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawns");
    child
        .stdin
        .take()
        .expect("piped")
        .write_all(&input)
        .expect("writes");
    let out = child.wait_with_output().expect("waits");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    let (_, used) = codec::decode_frame(&out.stdout[codec::PREAMBLE_LEN..], Limits::DEFAULT)
        .expect("HANDSHAKE");
    let report = &stdout[codec::PREAMBLE_LEN + used..];
    assert!(
        report.starts_with("#\n# A fatal error has been detected"),
        "{report}"
    );
    assert!(
        report.contains("CreateCoredumpOnCrash turned off, no core file dumped"),
        "{report}"
    );
}

#[test]
fn the_worker_refuses_no_core_dumps_unless_the_jvm_is_started_not_to_dump() {
    let Some(args) = dummy() else { return };
    let detail = |flags: &[&str], core_dumps: bool| {
        let limits = SubprocessLimits {
            core_dumps,
            ..limits()
        };
        let mut driver =
            Subprocess::spawn(java(flags, &args, &[]), limits).expect("the worker starts");
        match driver.run(&[parse(b"core-dumps")]).remove(0) {
            Outcome::Returned(Verdict::Reject(Reject { detail, .. })) => detail,
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(
        detail(&["-XX:-CreateCoredumpOnCrash"], false),
        "CreateCoredumpOnCrash=false"
    );
    assert_eq!(detail(&[], true), "CreateCoredumpOnCrash=true");
    let refused = Subprocess::spawn(java(&[], &args, &[]), limits());
    let Err(SpawnError::Failed(text)) = refused else {
        panic!("{:?}", refused.map(|d| d.handshake().clone()));
    };
    assert!(
        text.contains("--no-core-dumps needs a JVM started with -XX:-CreateCoredumpOnCrash"),
        "{text}"
    );
}

#[test]
fn a_hang_is_a_timeout_and_the_rest_runs_on_a_new_worker() {
    let Some(args) = dummy() else { return };
    let limits = SubprocessLimits {
        request_timeout: TIMEOUT,
        ..limits()
    };
    let mut driver = Subprocess::spawn(command(&args), limits).expect("the worker starts");
    let outcomes = driver.run(&[parse(b"x"), parse(b"hang"), parse(b"y")]);
    assert_eq!(outcomes[0], accepted(expected_view(b"x")));
    assert!(
        matches!(outcomes[1], Outcome::Timeout { .. }),
        "{:?}",
        outcomes[1]
    );
    assert_eq!(outcomes[2], accepted(expected_view(b"y")));
    assert_eq!(driver.restarts(), 1);
}

/// `-XX:+ExitOnOutOfMemoryError` ends the JVM at once and
/// `-XX:+DisplayVMOutputToStderr` puts its message on stderr, which the
/// driver reads as an allocation failure under `MemoryLimit::Worker`: the
/// JVM bounds its own heap and the driver sets no limit.
#[test]
fn an_exhausted_heap_is_a_resource_kill_when_the_worker_bounds_its_memory_and_a_crash_without() {
    let Some(args) = dummy() else { return };
    let with_limit = SubprocessLimits {
        memory: MemoryLimit::Worker,
        ..limits()
    };
    let mut limited = Subprocess::spawn(command(&args), with_limit).expect("starts");
    let outcomes = limited.run(&[parse(b"x"), parse(b"alloc")]);
    assert_eq!(outcomes[0], accepted(expected_view(b"x")));
    let Outcome::Resource { detail } = &outcomes[1] else {
        panic!("{:?}", outcomes[1]);
    };
    assert!(detail.contains("java.lang.OutOfMemoryError"), "{detail}");
    assert!(detail.contains("exit status: 3"), "{detail}");

    let mut driver = driver(&args);
    let outcomes = driver.run(&[parse(b"alloc")]);
    assert!(
        crash_detail(&outcomes[0]).contains("java.lang.OutOfMemoryError"),
        "{:?}",
        outcomes[0]
    );
}

/// Spec section 9: the worker writes its markers, so the message that
/// `alloc-message` prints before its verdict counts to that request and
/// cannot make the crash of the next one a resource kill.
#[test]
fn an_allocation_message_of_an_earlier_request_does_not_make_a_later_crash_a_resource_kill() {
    let Some(args) = dummy() else { return };
    let with_limit = SubprocessLimits {
        memory: MemoryLimit::Worker,
        ..limits()
    };
    let mut driver = Subprocess::spawn(command(&args), with_limit).expect("starts");
    let outcomes = driver.run(&[parse(b"alloc-message"), parse(b"error")]);
    assert_eq!(outcomes[0], accepted(expected_view(b"alloc-message")));
    assert!(
        crash_detail(&outcomes[1]).contains("InternalError"),
        "{:?}",
        outcomes[1]
    );
}

#[test]
fn a_marker_precedes_every_frame_and_follows_what_was_printed_before_it() {
    let Some(args) = dummy() else { return };
    let input = stream(
        &[
            hello(),
            Message::Batch(Batch::new(&[parse(b"x"), parse(b"stdout-noise")])),
            Message::Batch(Batch::new(&[parse(b"reject")])),
            Message::Bye,
        ],
        STREAM_LIMITS,
    );
    let run = raw(&args, &input);
    assert_eq!(run.code, 0, "{}", run.stderr);
    let marker = String::from_utf8(STDERR_MARKER.to_vec()).unwrap();
    // HANDSHAKE, two VERDICTs, BATCH_END, a VERDICT, BATCH_END.
    assert_eq!(run.frames.len(), 6);
    let pieces: Vec<&str> = run.stderr.split(marker.as_str()).collect();
    assert_eq!(pieces.len(), 7, "{:?}", run.stderr);
    // The noise of the second request is printed before its verdict.
    assert_eq!(pieces[2], "noise on standard output\n");
    assert!(
        pieces
            .iter()
            .enumerate()
            .all(|(i, p)| i == 2 || p.is_empty())
    );
}

/// The JVM's own log warnings go to stdout unless the argfile sends them
/// elsewhere; one about a locked hsperfdata file of a reused pid once broke
/// the preamble of a test. Large pages that the host does not have make the
/// JVM warn at start.
#[test]
fn the_jvms_log_warnings_go_to_standard_error() {
    let Some(args) = dummy() else { return };
    let flags = [
        HEAP,
        "-XX:-CreateCoredumpOnCrash",
        "-XX:+UseLargePages",
        "-XX:LargePageSizeInBytes=1g",
    ];
    let cmd = java(&flags, &args, &["--no-core-dumps"]);
    let run = run_raw(cmd, &stream(&[hello(), Message::Bye], STREAM_LIMITS));
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_eq!(run.frames.len(), 1, "{:?}", run.frames);
    if !run.stderr.contains("[warning]") {
        eprintln!("note: this host has large pages, so the JVM did not warn");
    }
}

#[test]
fn an_adapter_that_breaks_the_rules_of_a_verdict_gets_an_error_frame() {
    let Some(args) = dummy() else { return };
    let mut driver = driver(&args);
    let outcomes = driver.run(&[
        parse(b"no-verdict"),
        parse(b"wrong-kind"),
        parse(b"bad-tag"),
        parse(b"overflow"),
        verify_of(b"no-verdict"),
        parse(b"sink-throws"),
        parse(b"x"),
    ]);
    let messages = [
        "the adapter returned without a verdict",
        "a Verified verdict for a request that is not a verify",
        "a general name tag above 30",
        "the verdict does not fit max_frame",
        "the adapter returned without a verdict",
        "the verdict cannot be encoded: java.lang.IllegalStateException: a list that throws",
    ];
    for (outcome, message) in outcomes.iter().zip(messages) {
        assert!(
            crash_detail(outcome).contains(&format!("adapter bug: {message}")),
            "{outcome:?}"
        );
    }
    assert_eq!(outcomes[6], accepted(expected_view(b"x")));
}

#[test]
fn close_says_bye_and_the_worker_leaves_cleanly() {
    let Some(args) = dummy() else { return };
    let mut driver = driver(&args);
    driver.run(&[parse(b"x")]);
    let status = driver.close().expect("a worker was running");
    assert!(status.success(), "{status}");
}

#[test]
fn a_handshake_the_worker_cannot_encode_is_refused_before_it_is_sent() {
    let Some(args) = dummy() else { return };
    for (mode, message) in [
        ("unsorted", "sig_alg entries are not strictly ascending"),
        ("surrogate", "a handshake string is null or not UTF-8"),
    ] {
        let mut cmd = command(&args);
        cmd.arg(format!("--handshake={mode}"));
        let run = run_raw(cmd, &stream(&[hello()], STREAM_LIMITS));
        assert_eq!(run.code, 1, "{}", run.stderr);
        assert_eq!(
            run.frames,
            [Message::Error(format!("adapter bug: {message}"))],
            "{mode}"
        );
    }
}

// ---- Path requests ----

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
    fn context(&mut self) -> PathContext {
        PathContext {
            time: i64::from_le_bytes(self.next().to_le_bytes()),
            purpose: [
                None,
                Some(Purpose::ServerAuth),
                Some(Purpose::ClientAuth),
                Some(Purpose::Any),
                Some(Purpose::Oid(self.bytes(9))),
            ][self.below(5)]
            .clone(),
            // The codecs refuse a name that is not ASCII, and an address that
            // is not 4 or 16 octets.
            peer_name: match self.below(4) {
                0 => None,
                1 => Some(PeerName::Dns(
                    self.bytes(20).iter().map(|b| b & 0x7f).collect(),
                )),
                2 => {
                    let len = [4, 16][self.below(2)];
                    Some(PeerName::Ip(
                        (0..len).map(|_| self.next().to_le_bytes()[0]).collect(),
                    ))
                }
                _ => Some(PeerName::Email(
                    self.bytes(20).iter().map(|b| b & 0x7f).collect(),
                )),
            },
            max_depth: (self.below(2) == 0).then(|| u8::try_from(self.below(256)).unwrap()),
            policy: (self.below(2) == 0).then(|| PolicyInput {
                initial: (0..self.below(4)).map(|_| self.bytes(9)).collect(),
                explicit: self.below(2) == 0,
                inhibit_any: self.below(2) == 0,
                inhibit_map: self.below(2) == 0,
            }),
        }
    }
}

#[test]
fn path_requests_round_trip_through_the_java_decoder_and_the_adapter() {
    let Some(args) = dummy() else { return };
    let mut r = Xorshift(0x2545_f491_4f6c_dd1d);
    let mut driver = driver(&args);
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
        let context = r.context();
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
}

#[test]
fn a_path_is_answered_with_a_chain_or_the_ways_an_adapter_can_fail() {
    let Some(args) = dummy() else { return };
    let mut driver = driver(&args);
    let context = bare_context();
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
        path_of!(b"throw", &[0]),
        path_of!(b"fine", &[0]),
    ]);
    assert_eq!(outcomes[0], chain(Some(vec![1, 0])));
    assert_eq!(
        outcomes[1],
        Outcome::Violation(Violation::BadChain("does not end at an anchor"))
    );
    assert_eq!(outcomes[2], path_reject("rejected".to_owned()));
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
    assert_eq!(
        outcomes[5],
        Outcome::Violation(Violation::UnsupportedButDeclared)
    );
    assert!(
        matches!(&outcomes[6], Outcome::Returned(Verdict::Reject(r))
            if r.class == RejectClass::Other && r.detail.starts_with("java.lang.IllegalStateException")),
        "{:?}",
        outcomes[6]
    );
    assert_eq!(outcomes[7], chain(Some(vec![1, 0])));
    assert_eq!(driver.restarts(), 0);
}

#[test]
fn an_adapter_that_breaks_the_rules_of_a_path_gets_an_error_frame() {
    let Some(args) = dummy() else { return };
    let mut driver = driver(&args);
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
        path_of!(b"wrong-kind"),
        path_of!(b"fine"),
    ]);
    for (outcome, message) in outcomes.iter().zip([
        "the adapter returned without a verdict",
        "a Verified verdict for a request that is not a verify",
    ]) {
        assert!(
            crash_detail(outcome).contains(&format!("adapter bug: {message}")),
            "{outcome:?}"
        );
    }
    assert_eq!(
        outcomes[2],
        Outcome::Returned(Verdict::Accept(Response::Path {
            chain: Some(vec![0])
        }))
    );
}

// ---- Raw streams against a model built from the Rust codec ----

/// Checks the worker against the model on one input.
fn check(args: &Path, input: &[u8], what: &str) {
    expect_model(&raw(args, input), input, what);
}

#[test]
fn the_golden_session_is_answered_exactly_as_the_rust_codec_encodes_it() {
    let Some(args) = dummy() else { return };
    let run = raw(&args, &golden_stream());
    assert_eq!(run.code, 0, "{}", run.stderr);
    let Some(Message::Handshake(h)) = run.frames.first() else {
        panic!("{:?}", run.frames);
    };
    let verdict = |index: u32, verdict: Verdict| Message::Verdict { index, verdict };
    let parsed = |d: &[u8]| Verdict::Accept(Response::Parsed(Box::new(expected_view(d))));
    let path_ok = |chain: Vec<u32>| Verdict::Accept(Response::Path { chain: Some(chain) });
    let expected = vec![
        Message::Handshake(h.clone()),
        verdict(0, parsed(&[0x30, 0x03, 0x02, 0x01, 0x05])),
        verdict(1, Verdict::Accept(Response::Verified)),
        verdict(2, parsed(&[])),
        Message::BatchEnd,
        Message::BatchEnd,
        verdict(0, parsed(&[0x02, 0x01, 0x07, 0x00])),
        Message::BatchEnd,
        verdict(0, path_ok(vec![1, 0])),
        verdict(1, path_ok(vec![0])),
        Message::BatchEnd,
    ];
    assert_eq!(run.frames, expected);
    // Octet for octet what the Rust encoder makes of the same messages.
    let mut encoded = codec::encode_preamble().to_vec();
    for message in &expected {
        codec::encode_message(message, STREAM_LIMITS, &mut encoded).expect("encodes");
    }
    assert_eq!(run.stdout, encoded);
}

/// The frames of spec section 8, octet for octet as the spec prints them: the
/// worker accepts the HELLO and the three BATCHes and answers each request.
#[test]
fn the_requests_of_the_spec_examples_are_decoded() {
    let Some(args) = dummy() else { return };
    let hex = |s: &str| -> Vec<u8> {
        let digits: String = s.split_whitespace().collect();
        (0..digits.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).unwrap())
            .collect()
    };
    let input = [
        hex("43465a31 0300"),
        hex("0a000000 01  0300 00000100 40000000"),
        hex("17000000 03  02000000 01 02000000 3000 02 01000000 30  02000000 3000"),
        hex("65000000 03  01000000
             03
             03000000  02000000 3000  01000000 30  00000000
             01000000
             02000000  02000000 00000000
             01000000  00000000
             e803000000000000
             29000000
               01 03000000 04 2b06
               02 04000000 01 612e62
               03 01000000 03
               04 0d000000 01 00 01 01000000 02000000 551d"),
        hex("26000000 03  01000000  03  01000000 01000000 30  00000000  00000000 00000000  ffffffffffffffff  00000000"),
        hex("00000000 07"),
    ]
    .concat();
    let run = raw(&args, &input);
    assert_eq!(run.code, 0, "{}", run.stderr);
    let verdicts: Vec<(u32, Verdict)> = run
        .frames
        .iter()
        .filter_map(|m| match m {
            Message::Verdict { index, verdict } => Some((*index, verdict.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(
        verdicts,
        [
            (
                0,
                Verdict::Accept(Response::Parsed(Box::new(expected_view(&[0x30, 0x00]))))
            ),
            (1, Verdict::Accept(Response::Verified)),
            (
                0,
                Verdict::Accept(Response::Path {
                    chain: Some(vec![1, 0])
                })
            ),
            (
                0,
                Verdict::Accept(Response::Path {
                    chain: Some(vec![0])
                })
            ),
        ]
    );
    expect_model(&run, &input, "the spec examples");
}

#[test]
fn every_truncation_of_the_golden_session_behaves_as_the_codec_says() {
    let Some(args) = dummy() else { return };
    let input = golden_stream();
    let cases: Vec<(String, Vec<u8>)> = (0..=input.len())
        .map(|end| (format!("truncated at {end}"), input[..end].to_vec()))
        .collect();
    in_parallel(&cases, |what, input| check(&args, input, what));
}

#[test]
fn every_mutated_octet_of_the_golden_session_behaves_as_the_codec_says() {
    let Some(args) = dummy() else { return };
    let input = golden_stream();
    let mut cases = Vec::new();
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
            cases.push((format!("octet {at} set to {change:#04x}"), mutated));
        }
    }
    in_parallel(&cases, |what, input| check(&args, input, what));
}

#[test]
fn crafted_violations_of_the_session_are_errors() {
    let Some(args) = dummy() else { return };
    let cases: Vec<(String, Vec<u8>)> = crafted_cases()
        .into_iter()
        .map(|(what, input)| (what.to_owned(), input))
        .collect();
    in_parallel(&cases, |what, input| check(&args, input, what));
}

#[test]
fn a_batch_at_the_limits_is_answered() {
    let Some(args) = dummy() else { return };
    let inputs: Vec<Vec<u8>> = (0..64_u8).map(|i| vec![i; usize::from(i)]).collect();
    let requests: Vec<Request<'_>> = inputs.iter().map(|d| Request::Parse { der: d }).collect();
    let batch = Message::Batch(Batch::new(&requests));
    let input = stream(&[hello(), batch, Message::Bye], STREAM_LIMITS);
    check(&args, &input, "64 requests");
    let run = raw(&args, &input);
    assert_eq!(run.frames.len(), 1 + 64 + 1);
}

// ---- Against the C worker ----

/// The plain C worker with the dummy shim, if it is built.
fn c_worker() -> Option<PathBuf> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/c/dummy/plain/certfuzz-worker");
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

/// A random session of valid requests whose answers do not depend on the
/// worker's language: random views, the words both dummies treat alike, path
/// descriptions and chains.
fn random_session(r: &mut Xorshift) -> Vec<u8> {
    const WORDS: [&[u8]; 6] = [
        b"reject",
        b"unsupported",
        b"missing-serial",
        b"describe",
        b"no-chain",
        b"bad-chain",
    ];
    let pick = |r: &mut Xorshift| -> Vec<u8> {
        if r.below(4) == 0 {
            WORDS[r.below(WORDS.len())].to_vec()
        } else {
            r.bytes(40)
        }
    };
    let mut out = stream(&[hello()], STREAM_LIMITS);
    for _ in 0..1 + r.below(4) {
        // Each certificate of the pool starts with its index, so no two are
        // equal and only the leaf may be a word.
        let mut pool: Vec<Vec<u8>> = (0..1 + r.below(4))
            .map(|i| [vec![u8::try_from(i).unwrap()], pick(r)].concat())
            .collect();
        let n = pool.len();
        let leaf = r.index(n);
        if r.below(2) == 0 {
            pool[usize::try_from(leaf).unwrap()] = WORDS[r.below(WORDS.len())].to_vec();
        }
        let certs: Vec<&[u8]> = pool.iter().map(Vec::as_slice).collect();
        let intermediates: Vec<u32> = (0..r.below(3)).map(|_| r.index(n)).collect();
        let anchors: Vec<u32> = (0..r.below(3)).map(|_| r.index(n)).collect();
        let context = r.context();
        let (a, b) = (pick(r), pick(r));
        let mut batch = vec![Request::Path {
            certs: &certs,
            leaf,
            intermediates: &intermediates,
            anchors: &anchors,
            context: &context,
        }];
        match r.below(3) {
            0 => batch.push(Request::Parse { der: &a }),
            1 => batch.push(Request::Verify {
                cert: &a,
                issuer_spki: &b,
            }),
            _ => {}
        }
        batch.push(Request::Parse { der: &b });
        let message = Message::Batch(Batch::new(&batch));
        codec::encode_message(&message, STREAM_LIMITS, &mut out).expect("encodes");
    }
    codec::encode_message(&Message::Bye, STREAM_LIMITS, &mut out).expect("encodes");
    out
}

/// The output of a run without its HANDSHAKE frame, which carries the build
/// string, the one thing the two dummies declare differently.
fn after_handshake(run: &Run) -> &[u8] {
    let (_, used) =
        codec::decode_frame(&run.stdout[codec::PREAMBLE_LEN..], Limits::DEFAULT).expect("a frame");
    &run.stdout[codec::PREAMBLE_LEN + used..]
}

#[test]
fn random_sessions_are_answered_octet_for_octet_as_the_c_worker_answers_them() {
    let Some(args) = dummy() else { return };
    let Some(c) = c_worker() else { return };
    let mut r = Xorshift(0x9e37_79b9_7f4a_7c15);
    let cases: Vec<(String, Vec<u8>)> = (0..64)
        .map(|i| (format!("session {i}"), random_session(&mut r)))
        .collect();
    in_parallel(&cases, |what, input| {
        let java = raw(&args, input);
        let c = run_raw(Command::new(&c), input);
        assert_eq!((java.code, c.code), (0, 0), "{what}: {}", java.stderr);
        let (Some(Message::Handshake(jh)), Some(Message::Handshake(ch))) =
            (java.frames.first(), c.frames.first())
        else {
            panic!("{what}");
        };
        assert_eq!(jh.build, "certfuzz Java worker test adapter");
        assert_eq!(ch.build, "certfuzz C worker test shim");
        let mut same = jh.clone();
        same.build.clone_from(&ch.build);
        assert_eq!(&same, ch, "{what}");
        assert_eq!(after_handshake(&java), after_handshake(&c), "{what}");
        expect_model(&java, input, what);
    });
}

#[test]
fn the_crafted_and_mutated_sessions_end_as_they_do_on_the_c_worker() {
    let Some(args) = dummy() else { return };
    let Some(c) = c_worker() else { return };
    let mut cases: Vec<(String, Vec<u8>)> = crafted_cases()
        .into_iter()
        .map(|(what, input)| (what.to_owned(), input))
        .collect();
    let input = golden_stream();
    for at in (0..input.len()).step_by(3) {
        let mut mutated = input.clone();
        mutated[at] ^= 0x80;
        cases.push((format!("octet {at} flipped"), mutated));
    }
    in_parallel(&cases, |what, input| {
        let java = raw(&args, input);
        let c = run_raw(Command::new(&c), input);
        assert_eq!(java.code, c.code, "{what}: {}", java.stderr);
        // ERROR texts are the workers' own; every other frame is the same.
        let strip = |run: &Run| -> Vec<Message<'static>> {
            run.frames
                .iter()
                .skip(1)
                .map(|m| match m {
                    Message::Error(_) => Message::Error(String::new()),
                    other => other.clone(),
                })
                .collect()
        };
        assert_eq!(strip(&java), strip(&c), "{what}");
    });
}
