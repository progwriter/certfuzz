// SPDX-License-Identifier: Apache-2.0
//! What the transport leaves behind when a worker that started a helper is
//! killed. One test in its own binary, so that the count of the threads of
//! the process is not disturbed by other tests. Linux only.
#![cfg(target_os = "linux")]

use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use certfuzz::driver::{Subprocess, SubprocessLimits};
use certfuzz_adapter::{Outcome, Request};

fn threads() -> usize {
    std::fs::read_dir("/proc/self/task")
        .expect("lists the threads")
        .count()
}

/// Whether the process is gone, or a zombie that only waits to be reaped.
fn gone(pid: u32) -> bool {
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Err(_) => true,
        Ok(stat) => stat
            .rsplit(") ")
            .next()
            .is_some_and(|rest| rest.starts_with('Z')),
    }
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(3);
    while !done() {
        assert!(Instant::now() < end, "still there after 3 s: {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// A worker behind `sh`, which starts a `sleep` that holds the worker's
/// pipes, writes its pid to `pidfile` and becomes the worker.
fn wrapped(pidfile: &Path) -> Command {
    let mut cmd = Command::new("sh");
    cmd.args([
        "-c",
        "sleep 600 & echo $! > \"$1\"; shift; exec \"$@\"",
        "sh",
    ])
    .arg(pidfile)
    .arg(env!("CARGO_BIN_EXE_cf-test-worker"));
    cmd
}

fn helper_pid(pidfile: &Path) -> u32 {
    let mut pid = None;
    wait_until("the pid file", || {
        pid = std::fs::read_to_string(pidfile)
            .ok()
            .and_then(|t| t.trim().parse().ok());
        pid.is_some()
    });
    pid.expect("a pid")
}

#[test]
fn killing_or_closing_a_worker_kills_the_helpers_it_started_and_ends_every_thread() {
    let dir = std::env::temp_dir().join(format!("cf-group-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("creates a directory");
    let base = threads();
    let limits = SubprocessLimits {
        request_timeout: Duration::from_millis(300),
        ..SubprocessLimits::default()
    };

    // A hang: the worker is killed after the deadline.
    let pidfile = dir.join("timeout.pid");
    let mut driver = Subprocess::spawn(wrapped(&pidfile), limits).expect("starts");
    let outcomes = driver.run(&[Request::Parse { der: b"hang" }]);
    assert!(
        matches!(outcomes[0], Outcome::Timeout { .. }),
        "{outcomes:?}"
    );
    let helper = helper_pid(&pidfile);
    wait_until("the helper after a timeout", || gone(helper));
    drop(driver);
    wait_until("the threads after a timeout", || threads() == base);

    // A clean end: the worker leaves after BYE, its helper must not stay.
    let pidfile = dir.join("close.pid");
    let mut driver = Subprocess::spawn(wrapped(&pidfile), limits).expect("starts");
    driver.run(&[Request::Parse { der: b"accept" }]);
    let helper = helper_pid(&pidfile);
    assert!(!gone(helper), "the helper runs while the worker does");
    assert!(driver.close().expect("a worker was running").success());
    wait_until("the helper after close", || gone(helper));
    wait_until("the threads after close", || threads() == base);

    let _ = std::fs::remove_dir_all(&dir);
}
