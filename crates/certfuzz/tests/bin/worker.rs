// SPDX-License-Identifier: Apache-2.0
//! The worker that the tests of `driver::subprocess` talk to.
//!
//! It speaks the protocol with `certfuzz_adapter::codec` and does what the
//! bytes of each request say: `accept`, `reject`, `abort`, `abort-once`,
//! `hang`, `alloc`, `garbage`, `wrong-index`, `short`, `extra`, `exit`,
//! `error`, `big-stderr`, `sigkill` and `alloc-message` (accepts after printing an allocation failure), `core-limit` (prints its core size limit and aborts), `core-limit-report` and `as-limit-report` (reject with the line of their core size or address-space limit as the detail, without aborting), `alloc-abort` (prints an allocation failure and aborts, without allocating), `abort-then-hang` (aborts the first time, hangs the replay), `end-crash` (answers, then aborts instead of ending the batch), `flood` (answers, ends the batch and
//! then sends unsolicited verdicts of 100 KB for ever, counting them in the
//! file `--state` with the extension `flood`), `reject-path`,
//! `unsupported-path`, `unsupported-feature` and `path-ok` (verdicts with
//! what protocol version 2 added: the reject class Path, an Unsupported of
//! the path operation or of the feature MaxDepth, a PathOk), and for a path
//! request `bad-chain` (a chain with an index outside the pool) and
//! `no-chain` (accepts without the chain it declares); any other bytes are
//! accepted, a path with the chain of its leaf and its first anchor (the
//! leaf alone if it is an anchor). The bytes of a path request are those of
//! its leaf.
//!
//! Arguments: `--state FILE` (a file that counts the launches),
//! `--vary` (the name in the handshake carries the launch number),
//! `--fail-from-launch N` (from that launch on it exits before the preamble),
//! `--ignore-bye`, `--contract-version N` and `--preamble-version N` (the
//! version it announces), `--path` (it declares the path operation with
//! Ed25519 and `ReportsChain`), `--no-core-dumps` (it makes itself not
//! dumpable, as the driver asks), `--no-stderr-markers` (it writes no stderr
//! marker before its frames, as a worker that ignores spec section 9),
//! `--start-delay-ms N` (it waits that long after its preamble, before it
//! reads the driver's, as a JVM that warms up). The request `dumpable` is rejected with the
//! detail `dumpable N`, N its `PR_GET_DUMPABLE` state.

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::exit;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::sleep;
use std::time::Duration;

use certfuzz_adapter::codec::{self, Limits, Message};
use certfuzz_adapter::{
    CONTRACT_VERSION, Capabilities, Capability, Feature, Handshake, Op, Reject, RejectClass,
    Request, Response, SigAlg, Verdict,
};

/// Whether frames are preceded by the stderr marker (`--no-stderr-markers`).
static MARKERS: AtomicBool = AtomicBool::new(true);

struct Args {
    state: Option<PathBuf>,
    vary: bool,
    ignore_bye: bool,
    fail_from_launch: Option<usize>,
    contract_version: u32,
    preamble_version: u16,
    path: bool,
    policy: bool,
    no_core_dumps: bool,
    start_delay: Duration,
}

fn parse_args() -> Args {
    let mut args = Args {
        state: None,
        vary: false,
        ignore_bye: false,
        fail_from_launch: None,
        contract_version: CONTRACT_VERSION,
        preamble_version: codec::PROTOCOL_VERSION,
        path: false,
        policy: false,
        no_core_dumps: false,
        start_delay: Duration::ZERO,
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--state" => args.state = it.next().map(PathBuf::from),
            "--vary" => args.vary = true,
            "--ignore-bye" => args.ignore_bye = true,
            "--path" => args.path = true,
            "--policy" => args.policy = true,
            "--no-core-dumps" => args.no_core_dumps = true,
            "--no-stderr-markers" => MARKERS.store(false, Ordering::SeqCst),
            "--fail-from-launch" => {
                args.fail_from_launch = it.next().and_then(|v| v.parse().ok());
            }
            "--contract-version" => {
                args.contract_version = it.next().and_then(|v| v.parse().ok()).expect("a number");
            }
            "--start-delay-ms" => {
                let ms = it.next().and_then(|v| v.parse().ok()).expect("a number");
                args.start_delay = Duration::from_millis(ms);
            }
            "--preamble-version" => {
                args.preamble_version = it.next().and_then(|v| v.parse().ok()).expect("a number");
            }
            other => panic!("unknown argument {other}"),
        }
    }
    args
}

/// Appends a byte to the state file and returns how many launches it counts.
fn launches(state: &Path) -> usize {
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(state)
        .expect("opens the state file");
    file.write_all(b"x").expect("writes");
    usize::try_from(file.metadata().expect("metadata").len()).expect("small")
}

fn send(out: &mut impl Write, message: &Message<'_>) {
    let mut frame = Vec::new();
    codec::encode_message(message, Limits::DEFAULT, &mut frame).expect("encodes");
    // Spec section 9: the marker on stderr before each frame.
    if MARKERS.load(Ordering::SeqCst) {
        io::stderr()
            .write_all(&codec::STDERR_MARKER)
            .expect("writes the stderr marker");
    }
    out.write_all(&frame).expect("writes");
    out.flush().expect("flushes");
}

fn verdict(out: &mut impl Write, index: usize, verdict: Verdict) {
    let index = u32::try_from(index).expect("small");
    send(out, &Message::Verdict { index, verdict });
}

fn accept() -> Verdict {
    Verdict::Accept(Response::Parsed(Box::default()))
}

/// The accepting answer to `request`: a path is answered with the chain of
/// its leaf.
fn accept_for(request: &Request<'_>) -> Verdict {
    match request {
        Request::Path { leaf, anchors, .. } => {
            let mut chain = vec![*leaf];
            if !anchors.contains(leaf) {
                chain.extend(anchors.first());
            }
            Verdict::Accept(Response::Path { chain: Some(chain) })
        }
        _ => accept(),
    }
}

fn hang() -> ! {
    loop {
        sleep(Duration::from_secs(3600));
    }
}

/// Sends verdicts nobody asked for until the pipe breaks, and appends an octet
/// to the counter file after each one that went through.
fn flood(state: &Path, out: &mut impl Write) -> ! {
    let mut counter = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(state.with_extension("flood"))
        .expect("opens the counter");
    let view = certfuzz_adapter::FieldView {
        serial: Some(vec![0; 100_000]),
        ..certfuzz_adapter::FieldView::default()
    };
    loop {
        let verdict = Verdict::Accept(Response::Parsed(Box::new(view.clone())));
        let mut frame = Vec::new();
        codec::encode_message(
            &Message::Verdict { index: 0, verdict },
            Limits::DEFAULT,
            &mut frame,
        )
        .expect("encodes");
        if out.write_all(&frame).and_then(|()| out.flush()).is_err() {
            exit(0);
        }
        counter.write_all(b"x").expect("counts");
    }
}

fn main() {
    let args = parse_args();
    // As the spec asks of a worker started with --no-core-dumps. The tests
    // abort this worker on purpose, many at once; where core_pattern is a
    // pipe, each dump would hold the crash back by 100 ms or more.
    #[cfg(target_os = "linux")]
    if args.no_core_dumps {
        rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
            .expect("sets the worker not dumpable");
    }
    let launch = args.state.as_deref().map_or(1, launches);
    if args.fail_from_launch.is_some_and(|n| launch >= n) {
        eprintln!("worker: cannot start");
        exit(3);
    }
    let name = if args.vary {
        format!("worker-{launch}")
    } else {
        "worker".to_owned()
    };
    let mut caps = Capabilities::default();
    caps.ops.insert(Op::Parse);
    if args.path {
        caps.ops.insert(Op::Path);
        caps.sig_algs.insert((Op::Path, SigAlg::Ed25519), None);
        caps.features.insert(Feature::ReportsChain);
    }
    if args.policy {
        caps.features.insert(Feature::PolicyExtensions);
    }
    let handshake = Handshake {
        contract_version: args.contract_version,
        name,
        version: "0".into(),
        build: String::new(),
        capabilities: caps,
    };

    let mut input = io::stdin().lock();
    let mut out = io::stdout().lock();
    let mut preamble = codec::MAGIC.to_vec();
    preamble.extend_from_slice(&args.preamble_version.to_le_bytes());
    out.write_all(&preamble).expect("writes");
    out.flush().expect("flushes");
    sleep(args.start_delay);
    let mut driver_preamble = [0; codec::PREAMBLE_LEN];
    input
        .read_exact(&mut driver_preamble)
        .expect("reads the preamble");
    assert!(codec::decode_preamble(driver_preamble).expect("magic") >= args.preamble_version);
    let mut buf = Vec::new();
    let limits = match codec::read_message(&mut input, Limits::DEFAULT, &mut buf) {
        Ok(Some(Message::Hello(hello))) => hello.limits,
        other => panic!("expected HELLO, got {other:?}"),
    };
    send(&mut out, &Message::Handshake(handshake));

    loop {
        let message = match codec::read_message(&mut input, limits, &mut buf) {
            Ok(Some(message)) => message,
            Ok(None) => exit(0),
            Err(e) => {
                eprintln!("worker: {e}");
                exit(1);
            }
        };
        match message {
            Message::Batch(requests) => {
                if !batch(&requests.requests(), args.state.as_deref(), &mut out) {
                    continue;
                }
                send(&mut out, &Message::BatchEnd);
            }
            Message::Bye => {
                if args.ignore_bye {
                    hang();
                }
                exit(0);
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}

/// Answers a batch; false when it already sent BATCH_END.
fn batch(requests: &[Request<'_>], state: Option<&Path>, out: &mut impl Write) -> bool {
    for (i, request) in requests.iter().enumerate() {
        let bytes = match request {
            Request::Parse { der: bytes } | Request::Verify { cert: bytes, .. } => *bytes,
            Request::Path { certs, leaf, .. } => certs[usize::try_from(*leaf).expect("small")],
        };
        match bytes {
            b"bad-chain" => {
                let leaf = if let Request::Path { leaf, .. } = request {
                    *leaf
                } else {
                    0
                };
                verdict(
                    out,
                    i,
                    Verdict::Accept(Response::Path {
                        chain: Some(vec![leaf, 99]),
                    }),
                );
            }
            b"no-chain" => verdict(out, i, Verdict::Accept(Response::Path { chain: None })),
            b"reject-path" => verdict(
                out,
                i,
                Verdict::Reject(Reject {
                    class: RejectClass::Path,
                    detail: "no path".into(),
                }),
            ),
            b"unsupported-path" | b"unsupported-feature" => {
                let path = bytes == b"unsupported-path";
                verdict(
                    out,
                    i,
                    Verdict::Unsupported(Capability {
                        op: if path { Op::Path } else { request.op() },
                        sig_alg: None,
                        key_bits: None,
                        feature: (!path).then_some(Feature::MaxDepth),
                    }),
                );
            }
            b"path-ok" => verdict(out, i, Verdict::Accept(Response::Path { chain: None })),
            b"reject" => verdict(
                out,
                i,
                Verdict::Reject(Reject {
                    class: RejectClass::Policy,
                    detail: "rejected".into(),
                }),
            ),
            b"abort" => {
                eprintln!("boom");
                std::process::abort();
            }
            b"abort-once" => {
                let marker = state.expect("--state").with_extension("once");
                let first = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(marker)
                    .is_ok();
                if first {
                    eprintln!("boom once");
                    std::process::abort();
                }
                verdict(out, i, accept_for(request));
            }
            b"hang" => hang(),
            b"alloc" => {
                let mut held = Vec::new();
                loop {
                    held.push(std::hint::black_box(vec![0_u8; 1 << 20]));
                }
            }
            b"garbage" => {
                out.write_all(&[0, 0, 0, 0, 0xff]).expect("writes");
                out.flush().expect("flushes");
                hang();
            }
            b"wrong-index" => verdict(out, i + 1, accept_for(request)),
            b"short" => {
                send(out, &Message::BatchEnd);
                return false;
            }
            b"extra" => {
                verdict(out, i, accept_for(request));
                verdict(out, i + 1, accept_for(request));
            }
            b"exit" => exit(0),
            b"error" => {
                send(out, &Message::Error("worker gave up".into()));
                exit(0);
            }
            b"big-stderr" => {
                let mut err = io::stderr().lock();
                err.write_all(&vec![b'x'; 100_000]).expect("writes");
                err.write_all(b"END").expect("writes");
                drop(err);
                std::process::abort();
            }
            b"alloc-message" => {
                eprintln!("memory allocation of 8 bytes failed");
                verdict(out, i, accept_for(request));
            }
            b"dumpable" => {
                #[cfg(target_os = "linux")]
                let state = match rustix::process::dumpable_behavior().expect("reads it") {
                    rustix::process::DumpableBehavior::NotDumpable => 0,
                    _ => 1,
                };
                #[cfg(not(target_os = "linux"))]
                let state = 1;
                verdict(
                    out,
                    i,
                    Verdict::Reject(Reject {
                        class: RejectClass::Other,
                        detail: format!("dumpable {state}"),
                    }),
                );
            }
            b"core-limit-report" | b"as-limit-report" => {
                let which = if bytes == b"core-limit-report" {
                    "Max core file size"
                } else {
                    "Max address space"
                };
                verdict(
                    out,
                    i,
                    Verdict::Reject(Reject {
                        class: RejectClass::Other,
                        detail: limit_line(which),
                    }),
                );
            }
            b"core-limit" => {
                eprintln!("{}", limit_line("Max core file size"));
                std::process::abort();
            }
            b"alloc-abort" => {
                eprintln!("memory allocation of 1073741824 bytes failed");
                std::process::abort();
            }
            b"abort-then-hang" => {
                let marker = state.expect("--state").with_extension("once");
                let first = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(marker)
                    .is_ok();
                if first {
                    eprintln!("boom first");
                    std::process::abort();
                }
                hang();
            }
            b"end-crash" => {
                verdict(out, i, accept_for(request));
                eprintln!("boom after the last verdict");
                std::process::abort();
            }
            b"flood" => {
                verdict(out, i, accept_for(request));
                send(out, &Message::BatchEnd);
                flood(state.expect("--state"), out);
            }
            b"sigkill" => {
                use rustix::process::{Signal, getpid, kill_process};
                kill_process(getpid(), Signal::KILL).expect("kills itself");
                hang();
            }
            _ => verdict(out, i, accept_for(request)),
        }
    }
    true
}

/// The line of `/proc/self/limits` that starts with `which`.
fn limit_line(which: &str) -> String {
    let limits = std::fs::read_to_string("/proc/self/limits").expect("reads limits");
    let line = limits.lines().find(|l| l.starts_with(which));
    line.expect("a limit line").to_owned()
}
