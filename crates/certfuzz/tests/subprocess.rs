// SPDX-License-Identifier: Apache-2.0
//! The subprocess transport against `tests/bin/worker.rs`, which crashes,
//! hangs, allocates and breaks the protocol on request. Linux only: the
//! memory limit and the signals are.
#![cfg(target_os = "linux")]

use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

use certfuzz::driver::{MemoryLimit, STDERR_TAIL, SpawnError, Subprocess, SubprocessLimits};
use certfuzz_adapter::{
    Feature, Outcome, PathContext, Reject, RejectClass, Request, Response, Verdict, Violation,
};

/// The deadline of the tests that wait for a hang to time out.
const TIMEOUT: Duration = Duration::from_millis(400);

/// The deadline of every other test. A crash is seen when the worker's
/// output closes, which can be late under load: these tests are about what
/// the driver does with an answer or a crash, not about its timing.
const GENEROUS: Duration = Duration::from_secs(20);

fn worker(args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cf-test-worker"));
    cmd.args(args);
    cmd
}

fn limits() -> SubprocessLimits {
    SubprocessLimits {
        request_timeout: GENEROUS,
        ..SubprocessLimits::default()
    }
}

/// The limits of a test that waits for a hang: the deadline is short, so
/// that the test is quick, and long enough that a crash before the hang is
/// seen in time (the worker is started with `--no-core-dumps`).
fn hang_limits() -> SubprocessLimits {
    SubprocessLimits {
        request_timeout: TIMEOUT,
        ..SubprocessLimits::default()
    }
}

fn driver(args: &[&str]) -> Subprocess {
    Subprocess::spawn(worker(args), limits()).expect("the worker starts")
}

fn parse(der: &'static [u8]) -> Request<'static> {
    Request::Parse { der }
}

fn returned(outcome: &Outcome) -> bool {
    matches!(outcome, Outcome::Returned(_))
}

fn crash_detail(outcome: &Outcome) -> &str {
    match outcome {
        Outcome::Crash { detail } => detail,
        other => panic!("expected a crash, got {other:?}"),
    }
}

/// A state file of the worker that is removed with it.
struct State(PathBuf);

impl State {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!("cf-process-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("once"));
        let _ = std::fs::remove_file(path.with_extension("flood"));
        State(path)
    }

    fn arg(&self) -> &str {
        self.0.to_str().expect("utf-8 path")
    }
}

impl Drop for State {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
        let _ = std::fs::remove_file(self.0.with_extension("once"));
        let _ = std::fs::remove_file(self.0.with_extension("flood"));
    }
}

#[test]
fn answers_are_returned_in_order() {
    let mut driver = driver(&[]);
    assert_eq!(driver.handshake().name, "worker");
    let outcomes = driver.run(&[parse(b"accept"), parse(b"reject"), parse(b"accept")]);
    assert!(matches!(
        outcomes[..],
        [
            Outcome::Returned(Verdict::Accept(_)),
            Outcome::Returned(Verdict::Reject(_)),
            Outcome::Returned(Verdict::Accept(_))
        ]
    ));
    assert_eq!(driver.restarts(), 0);
    assert!(driver.run(&[]).is_empty());
}

#[test]
fn a_batch_larger_than_max_batch_is_split() {
    let limits = SubprocessLimits {
        max_batch: 2,
        ..limits()
    };
    let mut driver = Subprocess::spawn(worker(&[]), limits).expect("starts");
    let batch = [
        parse(b"accept"),
        parse(b"reject"),
        parse(b"accept"),
        parse(b"abort"),
        parse(b"accept"),
    ];
    let outcomes = driver.run(&batch);
    assert_eq!(outcomes.len(), 5);
    assert!(returned(&outcomes[2]) && returned(&outcomes[4]));
    assert!(crash_detail(&outcomes[3]).contains("boom"));
}

#[test]
fn spawn_refuses_what_it_cannot_use() {
    let missing = Subprocess::spawn(Command::new("/nonexistent/worker"), limits());
    assert!(matches!(missing, Err(SpawnError::Io(_))));
    let version = Subprocess::spawn(worker(&["--contract-version", "99"]), limits());
    assert!(matches!(
        version,
        Err(SpawnError::Violation(Violation::HandshakeVersion {
            got: 99,
            ..
        }))
    ));
    let small = SubprocessLimits {
        max_frame: 10,
        ..limits()
    };
    assert!(matches!(
        Subprocess::spawn(worker(&[]), small),
        Err(SpawnError::Limits(_))
    ));
}

#[test]
fn a_worker_of_a_version_the_driver_does_not_implement_is_refused() {
    for version in ["0", "4"] {
        let refused = Subprocess::spawn(worker(&["--preamble-version", version]), limits());
        assert!(
            matches!(
                &refused,
                Err(SpawnError::Violation(Violation::Protocol(m))) if m.contains("supported 1 to 3")
            ),
            "{version}: {:?}",
            refused.map(|_| ())
        );
    }
}

#[test]
fn a_hang_is_a_timeout_and_the_rest_runs_on_a_new_worker() {
    let mut driver = Subprocess::spawn(worker(&[]), hang_limits()).expect("starts");
    let start = Instant::now();
    let outcomes = driver.run(&[
        parse(b"accept"),
        parse(b"hang"),
        parse(b"accept"),
        parse(b"reject"),
    ]);
    assert!(returned(&outcomes[0]));
    assert_eq!(outcomes[1], Outcome::Timeout { deadline: TIMEOUT });
    assert!(start.elapsed() >= TIMEOUT);
    assert!(returned(&outcomes[2]) && returned(&outcomes[3]));
    assert_eq!(driver.restarts(), 1);
    assert!(driver.unreproduced().is_none());
    assert!(start.elapsed() < TIMEOUT * 6);
}

#[test]
fn a_crash_is_replayed_alone_and_stands_when_it_repeats() {
    let mut driver = driver(&[]);
    let outcomes = driver.run(&[parse(b"accept"), parse(b"abort"), parse(b"accept")]);
    assert!(returned(&outcomes[0]) && returned(&outcomes[2]));
    let detail = crash_detail(&outcomes[1]);
    assert!(detail.contains("SIGABRT"), "{detail}");
    assert!(detail.contains("stderr: boom"), "{detail}");
    // One worker after the crash, one for the replay's crash.
    assert_eq!(driver.restarts(), 2);
    assert!(driver.unreproduced().is_none());
}

#[test]
fn a_crash_that_the_replay_does_not_reproduce_is_unreproduced() {
    let state = State::new("once");
    let mut driver = driver(&["--state", state.arg()]);
    let outcomes = driver.run(&[parse(b"accept"), parse(b"abort-once"), parse(b"accept")]);
    assert!(outcomes.iter().all(returned), "{outcomes:?}");
    let note = driver.unreproduced().expect("kept");
    assert!(note.contains("boom once"), "{note}");
    driver.run(&[parse(b"accept")]);
    assert!(driver.unreproduced().is_none());
}

#[test]
fn an_exit_and_an_error_message_are_crashes() {
    let mut driver = driver(&[]);
    let outcomes = driver.run(&[parse(b"exit"), parse(b"error"), parse(b"accept")]);
    assert!(crash_detail(&outcomes[0]).contains("exit status: 0"));
    assert!(crash_detail(&outcomes[1]).contains("worker gave up"));
    assert!(returned(&outcomes[2]));
}

#[test]
fn stderr_is_kept_bounded() {
    let mut driver = driver(&[]);
    let outcomes = driver.run(&[parse(b"big-stderr")]);
    let detail = crash_detail(&outcomes[0]);
    assert!(detail.ends_with("END"), "{detail}");
    assert!(detail.len() < STDERR_TAIL + 200, "{}", detail.len());
}

#[test]
fn unbounded_allocation_under_a_memory_limit_is_a_resource_kill() {
    let limits = SubprocessLimits {
        memory: MemoryLimit::AddressSpace(256 << 20),
        request_timeout: Duration::from_secs(10),
        ..limits()
    };
    let mut driver = Subprocess::spawn(worker(&[]), limits).expect("starts");
    let outcomes = driver.run(&[parse(b"alloc"), parse(b"accept")]);
    let Outcome::Resource { detail } = &outcomes[0] else {
        panic!("{:?}", outcomes[0]);
    };
    assert!(detail.contains("memory allocation"), "{detail}");
    assert!(returned(&outcomes[1]));
}

#[test]
fn an_abort_without_an_allocation_message_is_a_crash_under_a_limit() {
    let limits = SubprocessLimits {
        memory: MemoryLimit::AddressSpace(64 << 20),
        ..limits()
    };
    let mut driver = Subprocess::spawn(worker(&[]), limits).expect("starts");
    let outcomes = driver.run(&[parse(b"abort")]);
    assert!(crash_detail(&outcomes[0]).contains("boom"));
}

/// The address-space line of the worker's `/proc/self/limits` under `memory`.
fn address_space_limit(memory: MemoryLimit) -> String {
    let limits = SubprocessLimits { memory, ..limits() };
    let mut driver = Subprocess::spawn(worker(&[]), limits).expect("starts");
    match driver.run(&[parse(b"as-limit-report")]).remove(0) {
        Outcome::Returned(Verdict::Reject(Reject { detail, .. })) => detail,
        other => panic!("{other:?}"),
    }
}

/// A JVM cannot start under an address-space limit of its heap's size, so
/// `Worker` must leave the limit alone: the worker inherits this process's.
#[test]
fn only_an_address_space_memory_limit_sets_rlimit_as() {
    let own = std::fs::read_to_string("/proc/self/limits").expect("reads limits");
    let own = own
        .lines()
        .find(|l| l.starts_with("Max address space"))
        .expect("an address-space line");
    assert_eq!(address_space_limit(MemoryLimit::None), own);
    assert_eq!(address_space_limit(MemoryLimit::Worker), own);
    let limited = address_space_limit(MemoryLimit::AddressSpace(256 << 20));
    assert!(limited.contains(" 268435456 "), "{limited}");
}

/// The worker prints an allocation failure and aborts without allocating:
/// whether that is a resource kill depends only on whether something bounds
/// its memory.
#[test]
fn an_allocation_failure_is_a_resource_kill_only_when_the_memory_is_bounded() {
    let outcome = |memory: MemoryLimit| {
        let limits = SubprocessLimits { memory, ..limits() };
        let mut driver = Subprocess::spawn(worker(&[]), limits).expect("starts");
        driver.run(&[parse(b"alloc-abort")]).remove(0)
    };
    for memory in [MemoryLimit::Worker, MemoryLimit::AddressSpace(256 << 20)] {
        let got = outcome(memory);
        let Outcome::Resource { detail } = &got else {
            panic!("{memory:?}: {got:?}");
        };
        assert!(detail.contains("memory allocation of"), "{detail}");
    }
    let got = outcome(MemoryLimit::None);
    assert!(
        crash_detail(&got).contains("memory allocation of"),
        "{got:?}"
    );
}

/// A worker that warms up before its handshake (a JVM) needs a start
/// deadline longer than the deadline of a request.
#[test]
fn a_slow_start_is_bounded_by_start_timeout_not_request_timeout() {
    let limits = SubprocessLimits {
        start_timeout: GENEROUS,
        request_timeout: TIMEOUT,
        ..SubprocessLimits::default()
    };
    let mut driver =
        Subprocess::spawn(worker(&["--start-delay-ms", "1500"]), limits).expect("starts");
    let outcomes = driver.run(&[parse(b"accept")]);
    assert!(returned(&outcomes[0]), "{outcomes:?}");

    let limits = SubprocessLimits {
        start_timeout: TIMEOUT,
        request_timeout: GENEROUS,
        ..SubprocessLimits::default()
    };
    let started = Instant::now();
    let slow = Subprocess::spawn(worker(&["--start-delay-ms", "60000"]), limits);
    let Err(SpawnError::Failed(why)) = slow else {
        panic!("{:?}", slow.map(|_| ()));
    };
    assert!(why.contains(&format!("within {TIMEOUT:?}")), "{why}");
    assert!(started.elapsed() < GENEROUS, "{:?}", started.elapsed());
}

#[test]
fn a_sigkill_that_the_driver_did_not_send_is_a_resource_kill() {
    let mut driver = driver(&[]);
    let outcomes = driver.run(&[parse(b"sigkill"), parse(b"accept")]);
    assert!(
        matches!(outcomes[0], Outcome::Resource { .. }),
        "{outcomes:?}"
    );
    assert!(returned(&outcomes[1]));
}

#[test]
fn a_frame_that_does_not_decode_is_a_violation() {
    let mut driver = driver(&[]);
    let outcomes = driver.run(&[parse(b"accept"), parse(b"garbage"), parse(b"accept")]);
    assert!(returned(&outcomes[0]) && returned(&outcomes[2]));
    assert!(
        matches!(&outcomes[1], Outcome::Violation(Violation::Protocol(m)) if m.contains("unknown")),
        "{:?}",
        outcomes[1]
    );
    assert_eq!(driver.restarts(), 1);
}

#[test]
fn a_wrong_verdict_index_is_a_violation() {
    let mut driver = driver(&[]);
    let outcomes = driver.run(&[parse(b"accept"), parse(b"wrong-index"), parse(b"accept")]);
    assert!(returned(&outcomes[0]) && returned(&outcomes[2]));
    assert!(
        matches!(&outcomes[1], Outcome::Violation(Violation::Protocol(m)) if m.contains("index 2, expected 1")),
        "{:?}",
        outcomes[1]
    );
}

#[test]
fn a_wrong_number_of_verdicts_is_a_violation_of_the_batch() {
    let mut driver = driver(&[]);
    let short = driver.run(&[parse(b"accept"), parse(b"short"), parse(b"accept")]);
    let expected = Outcome::Violation(Violation::WrongVerdictCount {
        expected: 3,
        got: 1,
    });
    assert_eq!(short, [expected.clone(), expected.clone(), expected]);
    // A worker that ends the batch early is not trusted with the next one.
    assert_eq!(driver.restarts(), 0);
    let extra = driver.run(&[parse(b"accept"), parse(b"extra")]);
    let expected = Outcome::Violation(Violation::WrongVerdictCount {
        expected: 2,
        got: 3,
    });
    assert_eq!(extra, [expected.clone(), expected]);
    assert!(returned(&driver.run(&[parse(b"accept")])[0]));
    assert_eq!(driver.restarts(), 2);
}

#[test]
fn the_contract_checks_of_the_in_process_driver_apply() {
    let mut driver = driver(&[]);
    let verify = Request::Verify {
        cert: b"accept",
        issuer_spki: b"",
    };
    let outcomes = driver.run(&[verify]);
    assert_eq!(outcomes, [Outcome::Violation(Violation::WrongResponseKind)]);
}

fn path<'a>(certs: &'a [&'a [u8]], context: &'a PathContext) -> Request<'a> {
    Request::Path {
        certs,
        leaf: 1,
        intermediates: &[0],
        anchors: &[0],
        context,
    }
}

fn path_chain(chain: Option<Vec<u32>>) -> Outcome {
    Outcome::Returned(Verdict::Accept(Response::Path { chain }))
}

#[test]
fn a_path_request_goes_through_the_protocol_and_its_answer_is_checked() {
    let mut driver = driver(&["--path"]);
    let context = PathContext {
        time: 7,
        ..PathContext::default()
    };
    let pool: [&[u8]; 2] = [b"root", b"accept"];
    let bad: [&[u8]; 2] = [b"root", b"bad-chain"];
    let none: [&[u8]; 2] = [b"root", b"no-chain"];
    let outcomes = driver.run(&[
        parse(b"accept"),
        path(&pool, &context),
        path(&bad, &context),
        path(&none, &context),
        parse(b"accept"),
    ]);
    assert!(returned(&outcomes[0]) && returned(&outcomes[4]));
    assert_eq!(outcomes[1], path_chain(Some(vec![1, 0])));
    assert_eq!(
        outcomes[2],
        Outcome::Violation(Violation::BadChain("has an index outside the pool"))
    );
    assert_eq!(
        outcomes[3],
        Outcome::Violation(Violation::BadChain(
            "missing although ReportsChain is declared"
        ))
    );
    assert_eq!(driver.restarts(), 0);
}

#[test]
fn a_worker_of_version_1_is_spoken_to_in_version_1_and_never_sent_a_path() {
    let mut driver = driver(&["--preamble-version", "1"]);
    let context = PathContext::default();
    let pool: [&[u8]; 2] = [b"root", b"accept"];
    let outcomes = driver.run(&[
        parse(b"accept"),
        path(&pool, &context),
        path(&pool, &context),
        parse(b"accept"),
    ]);
    assert!(returned(&outcomes[0]) && returned(&outcomes[3]));
    for outcome in &outcomes[1..3] {
        assert!(
            matches!(outcome, Outcome::NotRun { reason } if reason.contains("no path operation")),
            "{outcome:?}"
        );
    }
    // The worker is not at fault and is not replaced.
    assert_eq!(driver.restarts(), 0);
    assert!(returned(&driver.run(&[parse(b"accept")])[0]));
    // A path alone as the whole batch is not sent either.
    let alone = driver.run(&[path(&pool, &context)]);
    assert!(matches!(alone[0], Outcome::NotRun { .. }));
}

#[test]
fn a_worker_of_version_1_that_answers_with_what_version_2_added_breaks_the_protocol() {
    for (bytes, what) in [
        (&b"reject-path"[..], "the reject class Path"),
        (b"unsupported-path", "an Unsupported of the path operation"),
        (
            b"unsupported-feature",
            "an Unsupported of the feature MaxDepth",
        ),
        (b"path-ok", "a PathOk verdict"),
    ] {
        let mut driver = driver(&["--preamble-version", "1"]);
        let outcomes = driver.run(&[
            parse(b"accept"),
            Request::Parse { der: bytes },
            parse(b"accept"),
        ]);
        assert!(
            returned(&outcomes[0]) && returned(&outcomes[2]),
            "{outcomes:?}"
        );
        assert!(
            matches!(
                &outcomes[1],
                Outcome::Violation(Violation::Protocol(m))
                    if m.contains("version 1 sent") && m.contains(what)
            ),
            "{bytes:?}: {:?}",
            outcomes[1]
        );
    }
    // In version 2 the same answers are verdicts, which the contract checks.
    let mut driver = driver(&[]);
    let outcomes = driver.run(&[parse(b"reject-path"), parse(b"path-ok")]);
    assert_eq!(
        outcomes,
        [
            Outcome::Returned(Verdict::Reject(Reject {
                class: RejectClass::Path,
                detail: "no path".into(),
            })),
            Outcome::Violation(Violation::WrongResponseKind),
        ]
    );
    assert_eq!(driver.restarts(), 0);
}

#[test]
fn a_path_request_the_contract_does_not_allow_is_not_run_and_says_why() {
    let mut driver = driver(&["--path"]);
    let context = PathContext::default();
    let pool: [&[u8]; 2] = [b"root", b"accept"];
    let twice: [&[u8]; 3] = [b"root", b"accept", b"root"];
    let outside = Request::Path {
        certs: &pool,
        leaf: 5,
        intermediates: &[],
        anchors: &[0],
        context: &context,
    };
    let outcomes = driver.run(&[
        parse(b"accept"),
        outside,
        path(&twice, &context),
        path(&pool, &context),
    ]);
    assert!(returned(&outcomes[0]), "{:?}", outcomes[0]);
    // The cause, not the frame limit, which the request fits.
    assert_eq!(
        outcomes[1],
        Outcome::NotRun {
            reason: "path index 5 is outside the pool".to_owned()
        }
    );
    assert_eq!(
        outcomes[2],
        Outcome::NotRun {
            reason: "certificates 0 and 2 of the pool are the same".to_owned()
        }
    );
    assert_eq!(outcomes[3], path_chain(Some(vec![1, 0])));
    // The driver is at fault, not the worker, which is not replaced.
    assert_eq!(driver.restarts(), 0);
    let alone = driver.run(&[outside]);
    assert!(
        matches!(&alone[0], Outcome::NotRun { reason } if !reason.contains("max_frame")),
        "{alone:?}"
    );
    let short_ip = PathContext {
        peer_name: Some(certfuzz_adapter::PeerName::Ip(vec![10, 0, 0])),
        ..PathContext::default()
    };
    assert_eq!(
        driver.run(&[path(&pool, &short_ip)]),
        [Outcome::NotRun {
            reason: "invalid peer name: an IP peer name of 3 octets, not 4 or 16".to_owned()
        }]
    );
}

#[test]
fn a_worker_of_version_1_that_declares_path_is_refused() {
    let refused = Subprocess::spawn(worker(&["--preamble-version", "1", "--path"]), limits());
    assert!(
        matches!(
            &refused,
            Err(SpawnError::Violation(Violation::Protocol(m)))
                if m.contains("version 1 declares the path operation")
        ),
        "{:?}",
        refused.map(|_| ())
    );
    // The same declaration is fine in version 2.
    assert!(Subprocess::spawn(worker(&["--path"]), limits()).is_ok());
}

#[test]
fn a_worker_of_version_2_that_declares_what_version_3_added_is_refused() {
    let refused = Subprocess::spawn(worker(&["--preamble-version", "2", "--policy"]), limits());
    assert!(
        matches!(
            &refused,
            Err(SpawnError::Violation(Violation::Protocol(m)))
                if m.contains("version 2 declares the feature PolicyExtensions")
        ),
        "{:?}",
        refused.map(|_| ())
    );
    // A worker of version 2 that declares neither it nor anything newer is
    // served, with the path operation, as before.
    let mut driver = driver(&["--preamble-version", "2", "--path"]);
    assert_eq!(driver.handshake().capabilities.features.len(), 1);
    assert!(returned(&driver.run(&[parse(b"accept")])[0]));
    // The same declaration is fine in version 3, and the session speaks 3.
    let driver = Subprocess::spawn(worker(&["--policy"]), limits()).expect("spawns");
    assert!(
        driver
            .handshake()
            .capabilities
            .features
            .contains(&Feature::PolicyExtensions)
    );
    // Version 1 had no feature but one, so the rule of version 1 comes first.
    let refused = Subprocess::spawn(worker(&["--preamble-version", "1", "--policy"]), limits());
    assert!(
        matches!(
            &refused,
            Err(SpawnError::Violation(Violation::Protocol(m))) if m.contains("version 1 declares")
        ),
        "{:?}",
        refused.map(|_| ())
    );
}

#[test]
fn a_restarted_worker_that_declares_another_handshake_is_a_violation() {
    let state = State::new("vary");
    let mut driver = driver(&["--state", state.arg(), "--vary"]);
    assert_eq!(driver.handshake().name, "worker-1");
    let outcomes = driver.run(&[parse(b"abort"), parse(b"accept")]);
    assert!(crash_detail(&outcomes[0]).contains("boom"));
    assert_eq!(outcomes[1], Outcome::Violation(Violation::HandshakeChanged));
}

#[test]
fn close_says_bye_and_the_worker_leaves_cleanly() {
    let driver = driver(&[]);
    let start = Instant::now();
    let status = driver.close().expect("a worker was running");
    assert!(status.success(), "{status}");
    assert!(start.elapsed() < Duration::from_millis(300));
}

#[test]
fn a_worker_that_ignores_bye_is_killed() {
    let mut driver = driver(&["--ignore-bye"]);
    assert!(returned(&driver.run(&[parse(b"accept")])[0]));
    let start = Instant::now();
    let status = driver.close().expect("a worker was running");
    assert!(!status.success());
    assert!(start.elapsed() < Duration::from_secs(3));
}

#[test]
fn dropping_the_driver_does_not_hang() {
    let mut driver = driver(&[]);
    driver.run(&[parse(b"accept")]);
    let start = Instant::now();
    drop(driver);
    assert!(start.elapsed() < Duration::from_millis(300));
}

#[test]
fn a_worker_that_floods_the_driver_costs_it_a_bounded_number_of_frames() {
    let state = State::new("flood");
    let mut driver = driver(&["--state", state.arg()]);
    assert!(returned(&driver.run(&[parse(b"flood")])[0]));
    std::thread::sleep(Duration::from_millis(500));
    // Each frame is 100 KB. A reader that queues what it decodes lets the
    // worker send dozens before the pipe fills; the driver must stop reading
    // at the first frame nobody asked for.
    let sent = std::fs::metadata(state.0.with_extension("flood")).map_or(0, |m| m.len());
    assert!(sent <= 4, "the worker got {sent} frames through");
    let outcomes = driver.run(&[parse(b"accept"), parse(b"accept")]);
    assert!(
        matches!(&outcomes[0], Outcome::Violation(Violation::Protocol(m)) if m.contains("none was expected")),
        "{:?}",
        outcomes[0]
    );
    assert!(returned(&outcomes[1]));
}

#[test]
fn requests_that_cannot_run_because_the_restart_fails_are_not_run() {
    let state = State::new("restart");
    let mut driver = driver(&["--state", state.arg(), "--fail-from-launch", "2"]);
    let outcomes = driver.run(&[
        parse(b"accept"),
        parse(b"abort"),
        parse(b"accept"),
        parse(b"accept"),
    ]);
    assert!(returned(&outcomes[0]));
    assert!(crash_detail(&outcomes[1]).contains("SIGABRT"));
    for outcome in &outcomes[2..] {
        assert!(
            matches!(outcome, Outcome::NotRun { reason } if reason.contains("could not be restarted") && reason.contains("cannot start")),
            "{outcome:?}"
        );
    }
}

#[test]
fn a_request_that_does_not_fit_max_frame_is_a_configuration_problem() {
    let limits = SubprocessLimits {
        max_frame: 1 << 16,
        ..limits()
    };
    let mut driver = Subprocess::spawn(worker(&[]), limits).expect("starts");
    let big = vec![0_u8; 70_000];
    let outcomes = driver.run(&[
        parse(b"accept"),
        Request::Parse { der: &big },
        parse(b"accept"),
    ]);
    assert!(returned(&outcomes[0]) && returned(&outcomes[2]));
    assert!(
        matches!(&outcomes[1], Outcome::NotRun { reason } if reason.contains("max_frame")),
        "{:?}",
        outcomes[1]
    );
}

/// The soft and hard core limits in the `Max core file size` line.
fn core_limits(line: &str) -> Vec<&str> {
    line.split_whitespace().skip(4).take(2).collect()
}

#[test]
fn a_worker_cannot_dump_core_unless_asked() {
    let mut driver = driver(&[]);
    let outcomes = driver.run(&[parse(b"core-limit")]);
    let detail = crash_detail(&outcomes[0]);
    let line = detail.split("stderr: ").nth(1).expect("the limit line");
    assert_eq!(core_limits(line), ["0", "0"], "{line}");

    let limits = SubprocessLimits {
        core_dumps: true,
        ..limits()
    };
    // Asked without aborting: this worker is dumpable, and an abort would
    // hand a real core to the system's core handler (systemd-coredump).
    let mut driver = Subprocess::spawn(worker(&[]), limits).expect("starts");
    let line = match driver.run(&[parse(b"core-limit-report")]).remove(0) {
        Outcome::Returned(Verdict::Reject(Reject { detail, .. })) => detail,
        other => panic!("{other:?}"),
    };
    let own = std::fs::read_to_string("/proc/self/limits").expect("reads limits");
    let own = own
        .lines()
        .find(|l| l.starts_with("Max core file size"))
        .expect("a core line");
    assert_eq!(
        core_limits(&line),
        core_limits(own),
        "inherited from the test"
    );
}

#[test]
fn a_worker_is_told_to_make_itself_not_dumpable_unless_core_dumps_are_on() {
    let dumpable = |core_dumps: bool| {
        let limits = SubprocessLimits {
            core_dumps,
            ..limits()
        };
        let mut driver = Subprocess::spawn(worker(&[]), limits).expect("starts");
        match driver.run(&[parse(b"dumpable")]).remove(0) {
            Outcome::Returned(Verdict::Reject(Reject { detail, .. })) => detail,
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(dumpable(false), "dumpable 0");
    assert_eq!(dumpable(true), "dumpable 1");
}

#[test]
fn a_replay_that_hangs_leaves_the_crash_standing() {
    let state = State::new("hang-replay");
    let mut driver =
        Subprocess::spawn(worker(&["--state", state.arg()]), hang_limits()).expect("starts");
    let outcomes = driver.run(&[parse(b"abort-then-hang"), parse(b"accept")]);
    assert!(
        crash_detail(&outcomes[0]).contains("boom first"),
        "{:?}",
        outcomes[0]
    );
    assert!(returned(&outcomes[1]));
    assert!(driver.unreproduced().is_none());
}

#[test]
fn a_crash_after_the_last_verdict_keeps_the_verdicts_and_is_kept_as_a_note() {
    let mut driver = driver(&[]);
    let outcomes = driver.run(&[parse(b"accept"), parse(b"end-crash")]);
    assert!(outcomes.iter().all(returned), "{outcomes:?}");
    let note = driver.unreproduced().expect("the crash is kept");
    assert!(
        note.contains("after its last verdict") && note.contains("boom after"),
        "{note}"
    );
    assert!(returned(&driver.run(&[parse(b"accept")])[0]));
    assert!(driver.unreproduced().is_none());
}

#[test]
fn a_worker_that_dies_on_every_request_is_restarted_a_bounded_number_of_times() {
    let limits = SubprocessLimits {
        max_restarts: 4,
        ..limits()
    };
    let mut driver = Subprocess::spawn(worker(&[]), limits).expect("starts");
    let batch = vec![parse(b"abort"); 10];
    let outcomes = driver.run(&batch);
    assert_eq!(outcomes.len(), 10);
    assert_eq!(driver.restarts(), 4);
    let crashes = outcomes
        .iter()
        .filter(|o| matches!(o, Outcome::Crash { .. }))
        .count();
    assert!((1..10).contains(&crashes), "{outcomes:?}");
    let Some(Outcome::NotRun { reason }) = outcomes.last() else {
        panic!("{outcomes:?}");
    };
    assert!(reason.contains("restarted 4 times"), "{reason}");
    // The budget is per run: the next one starts afresh.
    assert!(returned(&driver.run(&[parse(b"accept")])[0]));
}

/// A worker of version 2 that writes no stderr markers is served with the
/// old guess: the driver gives up waiting for markers after the HANDSHAKE
/// instead of waiting for one at every frame, and its stderr tail is whole.
#[test]
fn a_worker_without_stderr_markers_is_not_waited_for_at_every_frame() {
    let mut driver = Subprocess::spawn(worker(&["--no-stderr-markers"]), limits()).expect("starts");
    let start = Instant::now();
    let outcomes = driver.run(&vec![parse(b"accept"); 40]);
    assert!(outcomes.iter().all(returned), "{outcomes:?}");
    // 41 frames, so at least 20 s if each waited for its marker.
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "{:?}",
        start.elapsed()
    );
    let outcomes = driver.run(&[parse(b"big-stderr")]);
    assert!(
        crash_detail(&outcomes[0]).ends_with("END"),
        "{:?}",
        outcomes[0]
    );
}

/// Spec section 9: the stderr markers make the attribution exact. The
/// worker prints the message of `alloc-message` and answers at once, and
/// aborts on `abort` right after its verdict, so the order in which the
/// driver reads the two pipes decides nothing (before the markers, this test
/// failed under load: the message of the next request was read before the
/// driver marked the end of the previous one).
#[test]
fn an_allocation_message_of_an_earlier_request_does_not_make_a_later_abort_a_resource_kill() {
    let limits = SubprocessLimits {
        memory: MemoryLimit::AddressSpace(256 << 20),
        ..limits()
    };
    let mut driver = Subprocess::spawn(worker(&[]), limits).expect("starts");
    let outcomes = driver.run(&[parse(b"alloc-message"), parse(b"abort")]);
    assert!(returned(&outcomes[0]));
    // The message is still in the tail the crash detail shows.
    assert!(
        crash_detail(&outcomes[1]).contains("memory allocation of"),
        "{:?}",
        outcomes[1]
    );
    // And a message of the request that crashes still is a resource kill.
    let outcomes = driver.run(&[parse(b"accept"), parse(b"alloc")]);
    assert!(
        matches!(outcomes[1], Outcome::Resource { .. }),
        "{:?}",
        outcomes[1]
    );
}

/// A helper that keeps the worker's stdout open must not turn the death of
/// the worker into a timeout: the crash is seen and replayed alone.
#[test]
fn a_worker_that_dies_while_a_helper_holds_its_output_is_a_crash_not_a_timeout() {
    let mut cmd = Command::new("sh");
    cmd.args(["-c", "sleep 600 & exec \"$@\"", "sh"])
        .arg(env!("CARGO_BIN_EXE_cf-test-worker"));
    let limits = SubprocessLimits {
        // Far longer than the test, so that only the crash can end the wait.
        request_timeout: Duration::from_secs(30),
        ..SubprocessLimits::default()
    };
    let mut driver = Subprocess::spawn(cmd, limits).expect("the worker starts");
    let started = Instant::now();
    let outcomes = driver.run(&[parse(b"abort")]);
    assert!(started.elapsed() < Duration::from_secs(10), "{outcomes:?}");
    assert!(crash_detail(&outcomes[0]).contains("SIGABRT"));
    assert_eq!(driver.restarts(), 1, "the replay ran on a second worker");
    assert!(driver.unreproduced().is_none());
}
