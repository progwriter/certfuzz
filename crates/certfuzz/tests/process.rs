// SPDX-License-Identifier: Apache-2.0
//! The subprocess transport against `tests/bin/worker.rs`, which crashes,
//! hangs, allocates and breaks the protocol on request. Linux only: the
//! memory limit and the signals are.
#![cfg(target_os = "linux")]

use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

use certfuzz::host::process::{Process, ProcessLimits, STDERR_TAIL, SpawnError};
use certfuzz_target::{Outcome, Request, Verdict, Violation};

const TIMEOUT: Duration = Duration::from_millis(400);

fn worker(args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cf-test-worker"));
    cmd.args(args);
    cmd
}

fn limits() -> ProcessLimits {
    ProcessLimits {
        request_timeout: TIMEOUT,
        ..ProcessLimits::default()
    }
}

fn host(args: &[&str]) -> Process {
    Process::spawn(worker(args), limits()).expect("the worker starts")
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
    let mut host = host(&[]);
    assert_eq!(host.handshake().name, "worker");
    let outcomes = host.run(&[parse(b"accept"), parse(b"reject"), parse(b"accept")]);
    assert!(matches!(
        outcomes[..],
        [
            Outcome::Returned(Verdict::Accept(_)),
            Outcome::Returned(Verdict::Reject(_)),
            Outcome::Returned(Verdict::Accept(_))
        ]
    ));
    assert_eq!(host.restarts(), 0);
    assert!(host.run(&[]).is_empty());
}

#[test]
fn a_batch_larger_than_max_batch_is_split() {
    let limits = ProcessLimits {
        max_batch: 2,
        ..limits()
    };
    let mut host = Process::spawn(worker(&[]), limits).expect("starts");
    let batch = [
        parse(b"accept"),
        parse(b"reject"),
        parse(b"accept"),
        parse(b"abort"),
        parse(b"accept"),
    ];
    let outcomes = host.run(&batch);
    assert_eq!(outcomes.len(), 5);
    assert!(returned(&outcomes[2]) && returned(&outcomes[4]));
    assert!(crash_detail(&outcomes[3]).contains("boom"));
}

#[test]
fn spawn_refuses_what_it_cannot_use() {
    let missing = Process::spawn(Command::new("/nonexistent/worker"), limits());
    assert!(matches!(missing, Err(SpawnError::Io(_))));
    let version = Process::spawn(worker(&["--contract-version", "99"]), limits());
    assert!(matches!(
        version,
        Err(SpawnError::Violation(Violation::HandshakeVersion {
            got: 99,
            ..
        }))
    ));
    let small = ProcessLimits {
        max_frame: 10,
        ..limits()
    };
    assert!(matches!(
        Process::spawn(worker(&[]), small),
        Err(SpawnError::Limits(_))
    ));
}

#[test]
fn a_worker_of_a_version_the_host_does_not_implement_is_refused() {
    for version in ["0", "2"] {
        let refused = Process::spawn(worker(&["--preamble-version", version]), limits());
        assert!(
            matches!(
                &refused,
                Err(SpawnError::Violation(Violation::Protocol(m))) if m.contains("supported 1 to 1")
            ),
            "{version}: {:?}",
            refused.map(|_| ())
        );
    }
}

#[test]
fn a_hang_is_a_timeout_and_the_rest_runs_on_a_new_worker() {
    let mut host = host(&[]);
    let start = Instant::now();
    let outcomes = host.run(&[
        parse(b"accept"),
        parse(b"hang"),
        parse(b"accept"),
        parse(b"reject"),
    ]);
    assert!(returned(&outcomes[0]));
    assert_eq!(outcomes[1], Outcome::Timeout { deadline: TIMEOUT });
    assert!(start.elapsed() >= TIMEOUT);
    assert!(returned(&outcomes[2]) && returned(&outcomes[3]));
    assert_eq!(host.restarts(), 1);
    assert!(host.unreproduced().is_none());
    assert!(start.elapsed() < TIMEOUT * 6);
}

#[test]
fn a_crash_is_replayed_alone_and_stands_when_it_repeats() {
    let mut host = host(&[]);
    let outcomes = host.run(&[parse(b"accept"), parse(b"abort"), parse(b"accept")]);
    assert!(returned(&outcomes[0]) && returned(&outcomes[2]));
    let detail = crash_detail(&outcomes[1]);
    assert!(detail.contains("SIGABRT"), "{detail}");
    assert!(detail.contains("stderr: boom"), "{detail}");
    // One worker after the crash, one for the replay's crash.
    assert_eq!(host.restarts(), 2);
    assert!(host.unreproduced().is_none());
}

#[test]
fn a_crash_that_the_replay_does_not_reproduce_is_unreproduced() {
    let state = State::new("once");
    let mut host = host(&["--state", state.arg()]);
    let outcomes = host.run(&[parse(b"accept"), parse(b"abort-once"), parse(b"accept")]);
    assert!(outcomes.iter().all(returned), "{outcomes:?}");
    let note = host.unreproduced().expect("kept");
    assert!(note.contains("boom once"), "{note}");
    host.run(&[parse(b"accept")]);
    assert!(host.unreproduced().is_none());
}

#[test]
fn an_exit_and_an_error_message_are_crashes() {
    let mut host = host(&[]);
    let outcomes = host.run(&[parse(b"exit"), parse(b"error"), parse(b"accept")]);
    assert!(crash_detail(&outcomes[0]).contains("exit status: 0"));
    assert!(crash_detail(&outcomes[1]).contains("worker gave up"));
    assert!(returned(&outcomes[2]));
}

#[test]
fn stderr_is_kept_bounded() {
    let mut host = host(&[]);
    let outcomes = host.run(&[parse(b"big-stderr")]);
    let detail = crash_detail(&outcomes[0]);
    assert!(detail.ends_with("END"), "{detail}");
    assert!(detail.len() < STDERR_TAIL + 200, "{}", detail.len());
}

#[test]
fn unbounded_allocation_under_a_memory_limit_is_a_resource_kill() {
    let limits = ProcessLimits {
        memory_bytes: Some(256 << 20),
        request_timeout: Duration::from_secs(10),
        ..limits()
    };
    let mut host = Process::spawn(worker(&[]), limits).expect("starts");
    let outcomes = host.run(&[parse(b"alloc"), parse(b"accept")]);
    let Outcome::Resource { detail } = &outcomes[0] else {
        panic!("{:?}", outcomes[0]);
    };
    assert!(detail.contains("memory allocation"), "{detail}");
    assert!(returned(&outcomes[1]));
}

#[test]
fn an_abort_without_an_allocation_message_is_a_crash_under_a_limit() {
    let limits = ProcessLimits {
        memory_bytes: Some(64 << 20),
        ..limits()
    };
    let mut host = Process::spawn(worker(&[]), limits).expect("starts");
    let outcomes = host.run(&[parse(b"abort")]);
    assert!(crash_detail(&outcomes[0]).contains("boom"));
}

#[test]
fn a_sigkill_that_the_host_did_not_send_is_a_resource_kill() {
    let mut host = host(&[]);
    let outcomes = host.run(&[parse(b"sigkill"), parse(b"accept")]);
    assert!(
        matches!(outcomes[0], Outcome::Resource { .. }),
        "{outcomes:?}"
    );
    assert!(returned(&outcomes[1]));
}

#[test]
fn a_frame_that_does_not_decode_is_a_violation() {
    let mut host = host(&[]);
    let outcomes = host.run(&[parse(b"accept"), parse(b"garbage"), parse(b"accept")]);
    assert!(returned(&outcomes[0]) && returned(&outcomes[2]));
    assert!(
        matches!(&outcomes[1], Outcome::Violation(Violation::Protocol(m)) if m.contains("unknown")),
        "{:?}",
        outcomes[1]
    );
    assert_eq!(host.restarts(), 1);
}

#[test]
fn a_wrong_verdict_index_is_a_violation() {
    let mut host = host(&[]);
    let outcomes = host.run(&[parse(b"accept"), parse(b"wrong-index"), parse(b"accept")]);
    assert!(returned(&outcomes[0]) && returned(&outcomes[2]));
    assert!(
        matches!(&outcomes[1], Outcome::Violation(Violation::Protocol(m)) if m.contains("index 2, expected 1")),
        "{:?}",
        outcomes[1]
    );
}

#[test]
fn a_wrong_number_of_verdicts_is_a_violation_of_the_batch() {
    let mut host = host(&[]);
    let short = host.run(&[parse(b"accept"), parse(b"short"), parse(b"accept")]);
    let expected = Outcome::Violation(Violation::WrongVerdictCount {
        expected: 3,
        got: 1,
    });
    assert_eq!(short, [expected.clone(), expected.clone(), expected]);
    // A worker that ends the batch early is not trusted with the next one.
    assert_eq!(host.restarts(), 0);
    let extra = host.run(&[parse(b"accept"), parse(b"extra")]);
    let expected = Outcome::Violation(Violation::WrongVerdictCount {
        expected: 2,
        got: 3,
    });
    assert_eq!(extra, [expected.clone(), expected]);
    assert!(returned(&host.run(&[parse(b"accept")])[0]));
    assert_eq!(host.restarts(), 2);
}

#[test]
fn the_contract_checks_of_the_in_process_host_apply() {
    let mut host = host(&[]);
    let verify = Request::Verify {
        cert: b"accept",
        issuer_spki: b"",
    };
    let outcomes = host.run(&[verify]);
    assert_eq!(outcomes, [Outcome::Violation(Violation::WrongResponseKind)]);
}

#[test]
fn a_restarted_worker_that_declares_another_handshake_is_a_violation() {
    let state = State::new("vary");
    let mut host = host(&["--state", state.arg(), "--vary"]);
    assert_eq!(host.handshake().name, "worker-1");
    let outcomes = host.run(&[parse(b"abort"), parse(b"accept")]);
    assert!(crash_detail(&outcomes[0]).contains("boom"));
    assert_eq!(outcomes[1], Outcome::Violation(Violation::HandshakeChanged));
}

#[test]
fn close_says_bye_and_the_worker_leaves_cleanly() {
    let host = host(&[]);
    let start = Instant::now();
    let status = host.close().expect("a worker was running");
    assert!(status.success(), "{status}");
    assert!(start.elapsed() < Duration::from_millis(300));
}

#[test]
fn a_worker_that_ignores_bye_is_killed() {
    let mut host = host(&["--ignore-bye"]);
    assert!(returned(&host.run(&[parse(b"accept")])[0]));
    let start = Instant::now();
    let status = host.close().expect("a worker was running");
    assert!(!status.success());
    assert!(start.elapsed() < Duration::from_secs(3));
}

#[test]
fn dropping_the_host_does_not_hang() {
    let mut host = host(&[]);
    host.run(&[parse(b"accept")]);
    let start = Instant::now();
    drop(host);
    assert!(start.elapsed() < Duration::from_millis(300));
}

#[test]
fn a_worker_that_floods_the_host_costs_it_a_bounded_number_of_frames() {
    let state = State::new("flood");
    let mut host = host(&["--state", state.arg()]);
    assert!(returned(&host.run(&[parse(b"flood")])[0]));
    std::thread::sleep(Duration::from_millis(500));
    // Each frame is 100 KB. A reader that queues what it decodes lets the
    // worker send dozens before the pipe fills; the host must stop reading
    // at the first frame nobody asked for.
    let sent = std::fs::metadata(state.0.with_extension("flood")).map_or(0, |m| m.len());
    assert!(sent <= 4, "the worker got {sent} frames through");
    let outcomes = host.run(&[parse(b"accept"), parse(b"accept")]);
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
    let mut host = host(&["--state", state.arg(), "--fail-from-launch", "2"]);
    let outcomes = host.run(&[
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
    let limits = ProcessLimits {
        max_frame: 1 << 16,
        ..limits()
    };
    let mut host = Process::spawn(worker(&[]), limits).expect("starts");
    let big = vec![0_u8; 70_000];
    let outcomes = host.run(&[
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
    let mut host = host(&[]);
    let outcomes = host.run(&[parse(b"core-limit")]);
    let detail = crash_detail(&outcomes[0]);
    let line = detail.split("stderr: ").nth(1).expect("the limit line");
    assert_eq!(core_limits(line), ["0", "0"], "{line}");

    let limits = ProcessLimits {
        core_dumps: true,
        ..limits()
    };
    let mut host = Process::spawn(worker(&[]), limits).expect("starts");
    let outcomes = host.run(&[parse(b"core-limit")]);
    let detail = crash_detail(&outcomes[0]);
    let line = detail.split("stderr: ").nth(1).expect("the limit line");
    let own = std::fs::read_to_string("/proc/self/limits").expect("reads limits");
    let own = own
        .lines()
        .find(|l| l.starts_with("Max core file size"))
        .expect("a core line");
    assert_eq!(
        core_limits(line),
        core_limits(own),
        "inherited from the test"
    );
}

#[test]
fn a_replay_that_hangs_leaves_the_crash_standing() {
    let state = State::new("hang-replay");
    let mut host = host(&["--state", state.arg()]);
    let outcomes = host.run(&[parse(b"abort-then-hang"), parse(b"accept")]);
    assert!(
        crash_detail(&outcomes[0]).contains("boom first"),
        "{:?}",
        outcomes[0]
    );
    assert!(returned(&outcomes[1]));
    assert!(host.unreproduced().is_none());
}

#[test]
fn a_crash_after_the_last_verdict_keeps_the_verdicts_and_is_kept_as_a_note() {
    let mut host = host(&[]);
    let outcomes = host.run(&[parse(b"accept"), parse(b"end-crash")]);
    assert!(outcomes.iter().all(returned), "{outcomes:?}");
    let note = host.unreproduced().expect("the crash is kept");
    assert!(
        note.contains("after its last verdict") && note.contains("boom after"),
        "{note}"
    );
    assert!(returned(&host.run(&[parse(b"accept")])[0]));
    assert!(host.unreproduced().is_none());
}

#[test]
fn a_worker_that_dies_on_every_request_is_restarted_a_bounded_number_of_times() {
    let limits = ProcessLimits {
        max_restarts: 4,
        ..limits()
    };
    let mut host = Process::spawn(worker(&[]), limits).expect("starts");
    let batch = vec![parse(b"abort"); 10];
    let outcomes = host.run(&batch);
    assert_eq!(outcomes.len(), 10);
    assert_eq!(host.restarts(), 4);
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
    assert!(returned(&host.run(&[parse(b"accept")])[0]));
}

#[test]
fn an_allocation_message_of_an_earlier_request_does_not_make_a_later_abort_a_resource_kill() {
    let limits = ProcessLimits {
        memory_bytes: Some(256 << 20),
        ..limits()
    };
    let mut host = Process::spawn(worker(&[]), limits).expect("starts");
    let outcomes = host.run(&[parse(b"alloc-message"), parse(b"abort")]);
    assert!(returned(&outcomes[0]));
    // The message is still in the tail the crash detail shows.
    assert!(
        crash_detail(&outcomes[1]).contains("memory allocation of"),
        "{:?}",
        outcomes[1]
    );
    // And a message of the request that crashes still is a resource kill.
    let outcomes = host.run(&[parse(b"accept"), parse(b"alloc")]);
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
    let limits = ProcessLimits {
        // Far longer than the test, so that only the crash can end the wait.
        request_timeout: Duration::from_secs(30),
        ..ProcessLimits::default()
    };
    let mut host = Process::spawn(cmd, limits).expect("the worker starts");
    let started = Instant::now();
    let outcomes = host.run(&[parse(b"abort")]);
    assert!(started.elapsed() < Duration::from_secs(10), "{outcomes:?}");
    assert!(crash_detail(&outcomes[0]).contains("SIGABRT"));
    assert_eq!(host.restarts(), 1, "the replay ran on a second worker");
    assert!(host.unreproduced().is_none());
}
