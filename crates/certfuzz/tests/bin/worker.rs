// SPDX-License-Identifier: Apache-2.0
//! The worker that the tests of `host::process` talk to.
//!
//! It speaks the protocol with `certfuzz_target::codec` and does what the
//! bytes of each request say: `accept`, `reject`, `abort`, `abort-once`,
//! `hang`, `alloc`, `garbage`, `wrong-index`, `short`, `extra`, `exit`,
//! `error`, `big-stderr`, `sigkill` and `alloc-message` (accepts after printing an allocation failure), `core-limit` (prints its core size limit and aborts), `abort-then-hang` (aborts the first time, hangs the replay), `end-crash` (answers, then aborts instead of ending the batch), `flood` (answers, ends the batch and
//! then sends unsolicited verdicts of 100 KB for ever, counting them in the
//! file `--state` with the extension `flood`); any other bytes are accepted.
//!
//! Arguments: `--state FILE` (a file that counts the launches),
//! `--vary` (the name in the handshake carries the launch number),
//! `--fail-from-launch N` (from that launch on it exits before the preamble),
//! `--ignore-bye`, `--contract-version N` and `--preamble-version N` (the
//! version it announces).

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::exit;
use std::thread::sleep;
use std::time::Duration;

use certfuzz_target::codec::{self, Limits, Message};
use certfuzz_target::{
    CONTRACT_VERSION, Capabilities, Handshake, Op, Reject, RejectClass, Request, Response, Verdict,
};

struct Args {
    state: Option<PathBuf>,
    vary: bool,
    ignore_bye: bool,
    fail_from_launch: Option<usize>,
    contract_version: u32,
    preamble_version: u16,
}

fn parse_args() -> Args {
    let mut args = Args {
        state: None,
        vary: false,
        ignore_bye: false,
        fail_from_launch: None,
        contract_version: CONTRACT_VERSION,
        preamble_version: codec::PROTOCOL_VERSION,
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--state" => args.state = it.next().map(PathBuf::from),
            "--vary" => args.vary = true,
            "--ignore-bye" => args.ignore_bye = true,
            "--fail-from-launch" => {
                args.fail_from_launch = it.next().and_then(|v| v.parse().ok());
            }
            "--contract-version" => {
                args.contract_version = it.next().and_then(|v| v.parse().ok()).expect("a number");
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
    let view = certfuzz_target::FieldView {
        serial: Some(vec![0; 100_000]),
        ..certfuzz_target::FieldView::default()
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
    let mut host_preamble = [0; codec::PREAMBLE_LEN];
    input
        .read_exact(&mut host_preamble)
        .expect("reads the preamble");
    assert!(codec::decode_preamble(host_preamble).expect("magic") >= args.preamble_version);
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
                if !batch(&requests, args.state.as_deref(), &mut out) {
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
        let (Request::Parse { der: bytes } | Request::Verify { cert: bytes, .. }) = request;
        match *bytes {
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
                verdict(out, i, accept());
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
            b"wrong-index" => verdict(out, i + 1, accept()),
            b"short" => {
                send(out, &Message::BatchEnd);
                return false;
            }
            b"extra" => {
                verdict(out, i, accept());
                verdict(out, i + 1, accept());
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
                // Let the host read the line before it marks the next request.
                sleep(Duration::from_millis(200));
                verdict(out, i, accept());
            }
            b"core-limit" => {
                let limits = std::fs::read_to_string("/proc/self/limits").expect("reads limits");
                let line = limits.lines().find(|l| l.starts_with("Max core file size"));
                eprintln!("{}", line.expect("a core line"));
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
                verdict(out, i, accept());
                eprintln!("boom after the last verdict");
                std::process::abort();
            }
            b"flood" => {
                verdict(out, i, accept());
                send(out, &Message::BatchEnd);
                flood(state.expect("--state"), out);
            }
            b"sigkill" => {
                use rustix::process::{Signal, getpid, kill_process};
                kill_process(getpid(), Signal::KILL).expect("kills itself");
                hang();
            }
            _ => verdict(out, i, accept()),
        }
    }
    true
}
