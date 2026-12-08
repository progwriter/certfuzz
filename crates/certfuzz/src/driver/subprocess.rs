// SPDX-License-Identifier: Apache-2.0
//! The subprocess transport.
//!
//! [`Subprocess`] starts a worker, speaks the protocol of
//! `spec/adapter-protocol.md` to it over its stdin and stdout, and turns what
//! happens to the worker into [`Outcome`]s, with the contract checks of
//! [`InProcess`](super::InProcess).
//!
//! # Threads
//!
//! Each worker has three helper threads, so that the driver never blocks on a
//! worker that does not read or write: a writer (frames go through a
//! channel), a reader that decodes frames and hands them over through a
//! rendezvous channel, and a reader of stderr that keeps the last
//! [`STDERR_TAIL`] octets. The driver waits for each verdict with
//! `recv_timeout`. The threads end when the worker's pipes close, which
//! killing the worker does.
//!
//! The reader decodes one frame at a time and holds it until the driver takes
//! it, so a worker that floods the driver is held back by its pipe, and at most
//! one frame is in memory besides the read buffer. The driver also tells the
//! reader when it expects frames (after a HELLO or a BATCH, until the
//! HANDSHAKE or BATCH_END arrives); a frame at any other time is a protocol
//! violation, reported when the driver next waits for the worker, and the
//! reader stops.
//!
//! # Versions
//!
//! The driver announces [`PROTOCOL_VERSION`] and speaks the version of the
//! worker's preamble if it is from [`MIN_PROTOCOL_VERSION`] to that; the HELLO
//! is sent after the worker's preamble is read and names that version. Another
//! version is a [`Violation::Protocol`] at spawn.
//!
//! Version 1 has no path operation (version 2 added it, with its request, its
//! verdict and the features that go with it). On a session of version 1 the
//! driver sends no [`Request::Path`]: the request is [`Outcome::NotRun`], the
//! requests before it still run, and a handshake that declares the path
//! operation or a feature version 1 does not have is a
//! [`Violation::Protocol`] at spawn. So is, for the request it answers, a
//! verdict of such a worker that uses what version 2 added: the kind PathOk,
//! the reject class Path, or an Unsupported that names the path operation or
//! a feature of version 2.
//!
//! Version 2 lacks the feature [`Feature::PolicyExtensions`], which version
//! 3 added and nothing else: a handshake of a version 2 worker that declares
//! it is a [`Violation::Protocol`] at spawn, and a version 2 worker that does
//! not declare it is served as before.
//!
//! # Deadlines
//!
//! [`SubprocessLimits::start_timeout`] bounds the wait for the worker's
//! preamble and HANDSHAKE, counted from its start; a worker that misses it
//! cannot be started. [`SubprocessLimits::request_timeout`] bounds, in a
//! batch, the wait for each VERDICT counted from the end of the previous one
//! (or the sending of the BATCH). The two are separate because a runtime
//! such as a JVM takes far longer to start than to answer a request, and a
//! deadline that fits the start would hide a hang for as long. When the
//! request deadline passes, the worker is killed and the request being
//! processed is [`Outcome::Timeout`], which carries the configured deadline
//! and not the time measured; the requests after it run on a new worker.
//!
//! # Crashes
//!
//! A worker that ends (end of its output, a non-zero or signalled exit) or
//! sends ERROR while verdicts are outstanding is a crash of the request being
//! processed: the number of verdicts received is its index. The worker is
//! started again, its handshake must equal the first ([`Violation::HandshakeChanged`]
//! otherwise) and the request is replayed alone. If it crashes again the
//! crash stands; if it does not, the replay's outcome is reported and the
//! crash is kept in [`Subprocess::unreproduced`], as [`InProcess`](super::InProcess)
//! does. The remaining requests then run on the new worker.
//!
//! # Process groups
//!
//! A worker is started as the leader of its own process group, and killing or
//! reaping it kills the group, so a wrapper script or a worker that starts
//! helpers leaves nothing behind that holds the pipes open (which would also
//! keep the helper threads alive). While it waits for a verdict the driver also
//! looks at the worker, so a helper that keeps the pipe open does not turn
//! the worker's death into a timeout: once the worker has exited the group
//! is killed, which closes the pipe. A helper that leaves the group
//! (`setsid()`, a double fork that calls it) escapes the kill and keeps the
//! pipe, the threads and a hung request until the deadline. Linux only;
//! elsewhere only the worker itself is killed.
//!
//! # Memory
//!
//! [`SubprocessLimits::memory`] says who bounds the worker's memory. With
//! [`MemoryLimit::AddressSpace`], the address-space limit (`RLIMIT_AS`) of the
//! worker is set with `prlimit` right after it starts, before the HELLO is
//! sent. With [`MemoryLimit::Worker`] the worker bounds its own memory (a JVM
//! given `-Xmx`, which cannot start under an address-space limit of the size
//! of its heap: it reserves far more than it uses) and the driver sets no
//! limit. With [`MemoryLimit::None`] nothing bounds it. Unless
//! [`SubprocessLimits::core_dumps`] is set, so is `RLIMIT_CORE`, to 0, and the
//! worker is told with [`NO_CORE_DUMPS`] to make itself not dumpable, which
//! a pipe `core_pattern` needs (it ignores `RLIMIT_CORE`). A
//! crash is reported as [`Outcome::Resource`] instead of `Crash` when
//!
//! - the worker was killed by SIGKILL without the driver sending it (the
//!   kernel's out-of-memory killer, a cgroup limit), whatever the
//!   [`MemoryLimit`]; or
//! - the memory is bounded ([`MemoryLimit::AddressSpace`] or
//!   [`MemoryLimit::Worker`]) and the worker's stderr mentions an allocation
//!   failure (see `ALLOCATION_FAILURES`), which is what Rust, C++ and the JVM
//!   print before they abort on a failed allocation.
//!
//! Only what the worker wrote to stderr for the request counts, so a message
//! printed for an earlier request cannot turn a later plain abort into a
//! resource kill, nor one printed for the request be missed. Stdout and
//! stderr are two pipes read by two threads, so the order in which the driver
//! sees a verdict and stderr octets says nothing of the order the worker
//! wrote them in; a worker of version 2 writes [`STDERR_MARKER`] to stderr
//! before each frame (spec section 9), and the stderr reader records where
//! each marker fell. A request's stderr is then what follows the marker of
//! the worker's last frame before it (its HANDSHAKE, the previous VERDICT or
//! BATCH_END). The markers are removed from the tail. For a worker of version
//! 1, or one of version 2 that writes no markers (none arrives within
//! `STDERR_WAIT` of its HANDSHAKE), the driver falls back to marking the octets
//! read when it takes the previous verdict or sends the BATCH: output still in
//! the pipe then counts to the next request, and output of the next request
//! read before then to the previous one.
//!
//! This is a heuristic: a worker that aborts without a message under the
//! limit is a `Crash`, and one that prints such a message for another reason
//! is a `Resource`. The address-space limit is Linux-only; on other systems
//! `spawn` refuses [`MemoryLimit::AddressSpace`].
//!
//! # Requests that do not run
//!
//! When a replacement worker cannot be started (the command fails, the worker
//! dies or stays silent before its handshake) the requests that were waiting
//! are [`Outcome::NotRun`]. So is a request that does not fit `max_frame` even
//! alone, a path request on a session of protocol version 1, and a path
//! request the contract does not allow (an index outside its pool, two equal
//! certificates in it; the in-process driver refuses the same). Those are
//! problems of the driver, its configuration or its caller, which reports count
//! and never group. A replacement that breaks the protocol or declares another
//! handshake is still a [`Violation`]: the target is at fault.
//!
//! # Protocol errors
//!
//! A frame that does not decode, an unexpected message, a verdict out of
//! order or a wrong count are [`Violation`]s of the request being processed
//! (the whole batch for a wrong count). The worker is killed and a new one
//! started for the rest. ERROR from the worker ends its session by the spec
//! and is reported as a crash.
//!
//! Must not contain oracle logic and uses `certfuzz_adapter` only. No
//! `unsafe`: pipes, threads and `Child` are std, and `prlimit` is rustix's
//! safe wrapper.

use std::io::{self, Read, Write};
use std::process::{Child, ChildStderr, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, SyncSender};
use std::thread;
use std::time::{Duration, Instant};

use certfuzz_adapter::codec::{
    self, Batch, DecodeError, EncodeError, Hello, InvalidLimits, Limits, MIN_PROTOCOL_VERSION,
    Message, MsgType, PROTOCOL_VERSION, ReadError, STDERR_MARKER,
};
use certfuzz_adapter::{
    Capability, Feature, Handshake, Op, Outcome, Reject, RejectClass, Request, Response, Verdict,
    Violation,
};

use super::{Requirement, check, refusal, validate_handshake};

/// How much of the end of the worker's stderr is kept for crash details.
pub const STDERR_TAIL: usize = 1024;

/// How long a worker gets to leave after BYE (or after it closed its output)
/// before it is killed.
const GRACE: Duration = Duration::from_millis(500);

/// How often the driver looks at the worker itself while it waits for a frame.
const POLL: Duration = Duration::from_millis(10);

/// How long to wait for the end of stderr after the worker is gone.
const STDERR_WAIT: Duration = Duration::from_millis(500);

/// What a worker prints, in lower case, when an allocation fails.
const ALLOCATION_FAILURES: [&str; 6] = [
    "memory allocation of",
    "out of memory",
    "outofmemoryerror",
    "cannot allocate memory",
    "bad_alloc",
    "allocation failed",
];

/// Who bounds the memory of a worker.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MemoryLimit {
    /// Nothing does: an allocation failure the worker reports is a crash.
    #[default]
    None,
    /// The driver limits the worker's address space to this many bytes.
    /// Linux only.
    AddressSpace(u64),
    /// The worker bounds its own memory (a JVM started with `-Xmx`); the
    /// driver sets no limit and reads an allocation failure the worker
    /// reports as [`Outcome::Resource`], as under
    /// [`MemoryLimit::AddressSpace`].
    Worker,
}

impl MemoryLimit {
    /// Whether an allocation failure on stderr is a resource kill.
    fn bounded(self) -> bool {
        !matches!(self, MemoryLimit::None)
    }
}

/// The limits of a [`Subprocess`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubprocessLimits {
    /// The longest wait for the worker's preamble and handshake, from its
    /// start.
    pub start_timeout: Duration,
    /// The longest wait for each verdict.
    pub request_timeout: Duration,
    /// Who bounds the worker's memory.
    pub memory: MemoryLimit,
    /// Whether a crash of the worker may write a core file. Off by default,
    /// because the dump of a worker that exhausted its memory takes seconds
    /// and fills the disk: the worker is started with the last argument
    /// [`NO_CORE_DUMPS`] and `RLIMIT_CORE` is set to 0 right after it
    /// starts. The limit alone is not enough: where `core_pattern` is a pipe
    /// (systemd-coredump), the kernel hands the helper the core whatever
    /// `RLIMIT_CORE` says, and the crash is seen only once the helper has
    /// read it, so the worker opts out itself (spec section 9). The limit is
    /// Linux only; elsewhere only the argument is passed.
    pub core_dumps: bool,
    /// The most workers one `run` starts after the first. A worker that dies
    /// on every request (a binary that does not start, an environment that
    /// is gone) would otherwise be started twice per request; the requests
    /// after the limit are [`Outcome::NotRun`].
    pub max_restarts: usize,
    /// The `max_frame` of the HELLO.
    pub max_frame: u32,
    /// The `max_batch` of the HELLO; larger batches are split.
    pub max_batch: u32,
}

impl Default for SubprocessLimits {
    fn default() -> Self {
        SubprocessLimits {
            start_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(10),
            memory: MemoryLimit::None,
            core_dumps: false,
            max_restarts: 64,
            max_frame: Limits::DEFAULT.max_frame,
            max_batch: Limits::DEFAULT.max_batch,
        }
    }
}

impl SubprocessLimits {
    fn wire(&self) -> Limits {
        Limits {
            max_frame: self.max_frame,
            max_batch: self.max_batch,
        }
    }
}

/// Why a worker could not be started.
#[derive(Debug, thiserror::Error)]
pub enum SpawnError {
    /// The command could not be run, or a thread or pipe failed.
    #[error("cannot start the worker: {0}")]
    Io(#[from] io::Error),
    /// The frame or batch limit is outside what a HELLO may carry.
    #[error("{0}")]
    Limits(#[from] InvalidLimits),
    /// [`MemoryLimit::AddressSpace`] on a system without `prlimit`.
    #[error("a memory limit needs Linux")]
    MemoryLimitUnsupported,
    /// The worker died, reported an error or stayed silent before its
    /// handshake.
    #[error("the worker failed during the handshake: {0}")]
    Failed(String),
    /// The handshake or the stream broke the contract or the protocol.
    #[error("{0}")]
    Violation(#[from] Violation),
}

/// What the reader thread of a worker tells the driver.
enum Event {
    /// The worker's preamble, with a version the driver implements.
    Preamble(u16),
    Message(Incoming),
    /// The output ended or failed: the worker is gone or going.
    Closed(String),
    /// The bytes are not the protocol.
    Protocol(String),
}

/// A message of a worker, owned.
enum Incoming {
    Handshake(Handshake),
    Verdict {
        index: u32,
        verdict: Verdict,
    },
    BatchEnd,
    Error(String),
    /// A message only the driver may send.
    Other(MsgType),
}

/// A worker and the threads around it.
struct Session {
    child: Child,
    /// Frames for the writer thread; `None` after BYE.
    frames: Option<Sender<Vec<u8>>>,
    events: Receiver<Event>,
    /// Whether the driver waits for frames; the reader checks it.
    expecting: Arc<AtomicBool>,
    /// The end of the worker's stderr and how many octets it wrote in all,
    /// sent when the stream ends.
    stderr: Receiver<(Vec<u8>, u64)>,
    /// How many octets of stderr have been read so far, markers left out.
    stderr_total: Arc<AtomicU64>,
    /// For each [`STDERR_MARKER`] the stderr reader finds, its number and
    /// the octets of stderr before it.
    marks: Receiver<(u64, u64)>,
    /// How many frames the worker has sent: the number of the marker of
    /// the next one.
    frames_seen: u64,
    /// Whether the worker writes markers, as far as the driver knows.
    markers: Markers,
    /// Where the stderr of the next request starts: after the marker of
    /// the worker's last frame.
    request_start: u64,
    reaped: bool,
    /// The worker has been seen to exit and its group was killed.
    leader_gone: bool,
    /// The protocol version of the session: the one of the worker's preamble,
    /// known once it is read.
    version: u16,
}

/// What the driver knows of a worker's stderr markers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Markers {
    /// None has been asked for yet.
    Unknown,
    /// The worker writes them.
    Written,
    /// The worker speaks version 1, or its HANDSHAKE came without one.
    Absent,
}

/// How a worker ended.
struct Exit {
    status: Option<ExitStatus>,
    /// The driver had to kill it.
    killed: bool,
    /// The end of stderr.
    stderr: String,
    /// The end of stderr that the worker wrote since the mark given to
    /// [`Session::reap_since`]; what the allocation heuristic reads.
    recent: String,
}

/// The way a wait for the worker ended without a message.
enum Lost {
    Deadline,
    Closed(String),
    Protocol(String),
}

impl Session {
    /// Sends a frame that the worker answers: from now on its frames are
    /// expected.
    fn send_request(&self, frame: Vec<u8>) {
        self.expecting.store(true, Ordering::SeqCst);
        self.send(frame);
    }

    fn send(&self, frame: Vec<u8>) {
        if let Some(frames) = &self.frames {
            // A closed channel means the writer saw the pipe break, which the
            // reader reports as the end of the output.
            let _ = frames.send(frame);
        }
    }

    /// Waits for the reader's next event until `deadline`, and looks at the
    /// worker between slices of [`POLL`]: a helper that holds the worker's
    /// stdout open would otherwise turn the worker's death into a timeout.
    /// Once the worker has exited its group is killed, which closes the pipe
    /// and so ends the wait with the end of the output.
    fn event(&mut self, deadline: Instant) -> Result<Event, Lost> {
        loop {
            let wait = deadline.saturating_duration_since(Instant::now()).min(POLL);
            match self.events.recv_timeout(wait) {
                Ok(Event::Closed(why)) => return Err(Lost::Closed(why)),
                Ok(Event::Protocol(why)) => return Err(Lost::Protocol(why)),
                Ok(event) => return Ok(event),
                Err(RecvTimeoutError::Timeout) => {
                    if !self.leader_gone
                        && !self.reaped
                        && self.child.try_wait().is_ok_and(|s| s.is_some())
                    {
                        self.leader_gone = true;
                        kill_group(&self.child);
                    }
                    if Instant::now() >= deadline {
                        return Err(Lost::Deadline);
                    }
                }
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(Lost::Closed("the reader thread ended".to_owned()));
                }
            }
        }
    }

    /// Waits for the preamble of the worker until `deadline`.
    fn preamble(&mut self, deadline: Instant) -> Result<u16, Lost> {
        match self.event(deadline)? {
            Event::Preamble(version) => Ok(version),
            _ => Err(Lost::Protocol("no preamble first".to_owned())),
        }
    }

    /// Waits for the next message until `deadline`.
    fn next(&mut self, deadline: Instant) -> Result<Incoming, Lost> {
        match self.event(deadline)? {
            Event::Message(message) => Ok(message),
            _ => Err(Lost::Protocol("a second preamble".to_owned())),
        }
    }

    fn kill(&mut self) {
        if !self.reaped {
            // The worker may already be gone, which is the aim. The group
            // goes first: once the leader is waited for, its pid is free.
            kill_group(&self.child);
            let _ = self.child.kill();
            let _ = self.child.wait();
            self.reaped = true;
        }
    }

    /// Waits up to [`GRACE`] for the worker to end by itself, then kills it.
    fn reap(&mut self) -> Exit {
        self.reap_since(0)
    }

    /// How much stderr the worker has written, as far as the driver has read
    /// it.
    fn stderr_read(&self) -> u64 {
        self.stderr_total.load(Ordering::SeqCst)
    }

    /// Records that the worker sent a frame: the stderr of the next request
    /// starts after the frame's marker. The marker was written before the
    /// frame, so it is in the pipe already and the wait is for the stderr
    /// reader alone. Without markers, the octets read so far.
    fn frame_received(&mut self) {
        let number = self.frames_seen;
        self.frames_seen += 1;
        if self.markers == Markers::Absent {
            self.request_start = self.stderr_read();
            return;
        }
        let end = Instant::now() + STDERR_WAIT;
        loop {
            match self
                .marks
                .recv_timeout(end.saturating_duration_since(Instant::now()))
            {
                // A marker of an earlier frame that arrived after its wait.
                Ok((seen, _)) if seen < number => {}
                Ok((_, offset)) => {
                    self.markers = Markers::Written;
                    self.request_start = offset;
                    return;
                }
                Err(_) => {
                    // A worker that wrote none by its first frame writes
                    // none; one that did is only slow to be read.
                    if self.markers == Markers::Unknown {
                        self.markers = Markers::Absent;
                    }
                    self.request_start = self.stderr_read();
                    return;
                }
            }
        }
    }

    /// Where the stderr of the first request of a batch about to be sent
    /// starts.
    fn batch_start(&mut self) -> u64 {
        if self.markers != Markers::Written {
            self.request_start = self.stderr_read();
        }
        self.request_start
    }

    /// [`reap`](Self::reap), telling the stderr written after `mark`.
    fn reap_since(&mut self, mark: u64) -> Exit {
        let mut status = None;
        let mut killed = false;
        if !self.reaped {
            let end = Instant::now() + GRACE;
            loop {
                match self.child.try_wait() {
                    Ok(Some(s)) => {
                        status = Some(s);
                        break;
                    }
                    Ok(None) if Instant::now() < end => thread::sleep(Duration::from_millis(2)),
                    _ => {
                        killed = true;
                        kill_group(&self.child);
                        let _ = self.child.kill();
                        status = self.child.wait().ok();
                        break;
                    }
                }
            }
            // Whatever the worker started and left running.
            kill_group(&self.child);
            self.reaped = true;
        }
        let (tail, total) = self.stderr.recv_timeout(STDERR_WAIT).unwrap_or_default();
        let new = usize::try_from(total.saturating_sub(mark)).unwrap_or(usize::MAX);
        let recent = &tail[tail.len() - tail.len().min(new)..];
        Exit {
            status,
            killed,
            stderr: String::from_utf8_lossy(&tail).trim().to_owned(),
            recent: String::from_utf8_lossy(recent).into_owned(),
        }
    }

    /// Sends BYE and gives the worker [`GRACE`] to leave.
    fn shutdown(&mut self) -> Option<ExitStatus> {
        let mut bye = Vec::new();
        if codec::encode_message(&Message::Bye, Limits::DEFAULT, &mut bye).is_ok() {
            self.send(bye);
        }
        // Closing the writer's channel closes stdin once BYE is written; a
        // worker that ignores BYE still sees the end of its input.
        self.frames = None;
        self.reap().status
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.kill();
    }
}

/// What came of the requests sent in one BATCH.
struct Exchange {
    /// One outcome per request, in order, up to and including the one that
    /// failed; all of them when nothing did.
    outcomes: Vec<Outcome>,
    /// The worker is gone or cannot be trusted.
    lost: bool,
    /// For a crash or resource kill of the last request: the detail to keep
    /// if its replay does not reproduce it.
    replayable: Option<String>,
    /// How the worker ended after its last verdict without ending the batch:
    /// no request carries it, so it is kept in [`Subprocess::unreproduced`].
    note: Option<String>,
}

/// A worker process that speaks the protocol, as a driver of a target.
///
/// A crash or a hang of the worker is an [`Outcome`], not an error: the worker
/// is replaced and the run goes on. The handshake taken at
/// [`spawn`](Subprocess::spawn) is the one every later worker must declare.
pub struct Subprocess {
    cmd: Command,
    limits: SubprocessLimits,
    handshake: Handshake,
    session: Option<Session>,
    restarts: usize,
    /// `restarts` when the current `run` began.
    run_base: usize,
    unreproduced: Option<String>,
}

impl Subprocess {
    /// Starts the worker and takes its handshake.
    ///
    /// `cmd` is started again, as it is, for every replacement; its stdio is
    /// set here, and without [`SubprocessLimits::core_dumps`] it gets the last
    /// argument [`NO_CORE_DUMPS`].
    ///
    /// # Errors
    ///
    /// [`SpawnError`]: the command cannot run, the limits are invalid, the
    /// worker dies or stays silent before its handshake, or the handshake
    /// names another contract version, declares inconsistent capabilities or
    /// breaks the protocol.
    pub fn spawn(mut cmd: Command, limits: SubprocessLimits) -> Result<Self, SpawnError> {
        limits.wire().validate()?;
        if !limits.core_dumps {
            cmd.arg(NO_CORE_DUMPS);
        }
        let (session, handshake) = start(&mut cmd, &limits)?;
        Ok(Subprocess {
            cmd,
            limits,
            handshake,
            session: Some(session),
            restarts: 0,
            run_base: 0,
            unreproduced: None,
        })
    }

    /// The handshake of the first worker.
    #[must_use]
    pub fn handshake(&self) -> &Handshake {
        &self.handshake
    }

    /// How many workers were started after the first.
    #[must_use]
    pub fn restarts(&self) -> usize {
        self.restarts
    }

    /// The crash of the last batch that its replay, alone on a new worker,
    /// did not reproduce: a crash that needs the state the earlier requests
    /// left or that is not deterministic. The request is then reported as the
    /// replay returned, so this is the only trace of the crash. `None` when
    /// the last batch had no such crash. It also holds how a worker ended
    /// after the last verdict of a batch without a BATCH_END (it crashed,
    /// hung or sent something else), which no request carries; the verdicts
    /// are then real.
    #[must_use]
    pub fn unreproduced(&self) -> Option<&str> {
        self.unreproduced.as_deref()
    }

    /// Runs a batch and returns one outcome per request, in order.
    pub fn run(&mut self, batch: &[Request<'_>]) -> Vec<Outcome> {
        self.run_with(batch, &[])
    }

    /// Like [`run`](Self::run), with the requirement of each verification or
    /// path request, as [`InProcess::run_gated`](super::InProcess::run_gated).
    ///
    /// # Panics
    ///
    /// When `requirements` and `batch` differ in length.
    pub fn run_gated(
        &mut self,
        batch: &[Request<'_>],
        requirements: &[Option<Requirement>],
    ) -> Vec<Outcome> {
        assert_eq!(
            batch.len(),
            requirements.len(),
            "one requirement per request"
        );
        self.run_with(batch, requirements)
    }

    /// Sends BYE and waits briefly for the worker to leave, killing it if it
    /// does not. Returns its exit status, or `None` when there was no worker
    /// or it could not be waited for. Dropping the driver does the same.
    pub fn close(mut self) -> Option<ExitStatus> {
        self.session.take()?.shutdown()
    }

    fn run_with(
        &mut self,
        batch: &[Request<'_>],
        requirements: &[Option<Requirement>],
    ) -> Vec<Outcome> {
        self.unreproduced = None;
        self.run_base = self.restarts;
        let requirement = |i: usize| requirements.get(i).cloned().flatten();
        let mut outcomes: Vec<Outcome> = Vec::with_capacity(batch.len());
        while outcomes.len() < batch.len() {
            let done = outcomes.len();
            if let Err(outcome) = self.ensure_session() {
                outcomes.resize(batch.len(), outcome);
                break;
            }
            let Some(mut session) = self.session.take() else {
                break;
            };
            let end = batch.len().min(done + max_batch(&self.limits));
            let reqs: Vec<Option<Requirement>> = (done..end).map(requirement).collect();
            let exchange = exchange(
                &mut session,
                &self.handshake,
                &self.limits,
                &batch[done..end],
                &reqs,
            );
            if !exchange.lost {
                self.session = Some(session);
            }
            outcomes.extend(exchange.outcomes);
            if let Some(note) = exchange.note {
                self.unreproduced.get_or_insert(note);
            }
            if let Some(detail) = exchange.replayable {
                let at = outcomes.len() - 1;
                self.replay(&batch[at..=at], &mut outcomes, detail, requirement(at));
            }
        }
        outcomes
    }

    /// Runs the request that crashed alone on a new worker. The crash stands
    /// when it crashes again; otherwise what the replay produced replaces it
    /// and the crash is kept in `unreproduced`.
    fn replay(
        &mut self,
        request: &[Request<'_>],
        outcomes: &mut [Outcome],
        detail: String,
        requirement: Option<Requirement>,
    ) {
        if self.ensure_session().is_err() {
            return;
        }
        let Some(mut session) = self.session.take() else {
            return;
        };
        let exchange = exchange(
            &mut session,
            &self.handshake,
            &self.limits,
            request,
            &[requirement],
        );
        if !exchange.lost {
            self.session = Some(session);
        }
        let Some(outcome) = exchange.outcomes.into_iter().next() else {
            return;
        };
        // A replay that hangs or dies again leaves the crash standing.
        if !matches!(
            outcome,
            Outcome::Crash { .. } | Outcome::Resource { .. } | Outcome::Timeout { .. }
        ) && let Some(last) = outcomes.last_mut()
        {
            *last = outcome;
            self.unreproduced = Some(detail);
        }
    }

    /// Starts a worker if there is none. The outcome to report for the
    /// requests that cannot run when it fails.
    fn ensure_session(&mut self) -> Result<(), Outcome> {
        if self.session.is_some() {
            return Ok(());
        }
        if self.restarts - self.run_base >= self.limits.max_restarts {
            return Err(Outcome::NotRun {
                reason: format!(
                    "the worker was restarted {} times in one run",
                    self.limits.max_restarts
                ),
            });
        }
        self.restarts += 1;
        match start(&mut self.cmd, &self.limits) {
            Ok((session, handshake)) if handshake == self.handshake => {
                self.session = Some(session);
                Ok(())
            }
            Ok(_) => Err(Outcome::Violation(Violation::HandshakeChanged)),
            Err(SpawnError::Violation(violation)) => Err(Outcome::Violation(violation)),
            Err(e) => Err(Outcome::NotRun {
                reason: format!("the worker could not be restarted: {e}"),
            }),
        }
    }
}

impl Drop for Subprocess {
    fn drop(&mut self) {
        if let Some(mut session) = self.session.take() {
            session.shutdown();
        }
    }
}

fn max_batch(limits: &SubprocessLimits) -> usize {
    usize::try_from(limits.max_batch).unwrap_or(usize::MAX)
}

/// The argument a worker is started with, last, when it must not dump core
/// ([`SubprocessLimits::core_dumps`] off): it makes itself not dumpable
/// (`prctl(PR_SET_DUMPABLE, 0)` on Linux) before anything else (spec
/// section 9).
pub const NO_CORE_DUMPS: &str = "--no-core-dumps";

/// Starts a worker, sets its limits and reads its handshake.
fn start(cmd: &mut Command, limits: &SubprocessLimits) -> Result<(Session, Handshake), SpawnError> {
    if matches!(limits.memory, MemoryLimit::AddressSpace(_)) && !cfg!(target_os = "linux") {
        return Err(SpawnError::MemoryLimitUnsupported);
    }
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = cmd.spawn()?;
    let pipes = (child.stdin.take(), child.stdout.take(), child.stderr.take());
    let (Some(stdin), Some(stdout), Some(stderr)) = pipes else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::other("a pipe of the worker is missing").into());
    };
    let (frames_tx, frames_rx) = mpsc::channel::<Vec<u8>>();
    let (events_tx, events_rx) = mpsc::sync_channel::<Event>(0);
    let expecting = Arc::new(AtomicBool::new(true));
    let (stderr_tx, stderr_rx) = mpsc::channel::<(Vec<u8>, u64)>();
    let (marks_tx, marks_rx) = mpsc::channel::<(u64, u64)>();
    let stderr_total = Arc::new(AtomicU64::new(0));
    // From here on, dropping the session kills the worker.
    let session = Session {
        child,
        frames: Some(frames_tx),
        events: events_rx,
        expecting: Arc::clone(&expecting),
        stderr: stderr_rx,
        stderr_total: Arc::clone(&stderr_total),
        marks: marks_rx,
        frames_seen: 0,
        markers: Markers::Unknown,
        request_start: 0,
        reaped: false,
        leader_gone: false,
        version: 0,
    };
    if let MemoryLimit::AddressSpace(bytes) = limits.memory {
        limit_memory(&session.child, bytes)?;
    }
    if !limits.core_dumps {
        no_core_dumps(&session.child)?;
    }
    thread::Builder::new()
        .name("certfuzz-worker-writer".into())
        .spawn(move || write_frames(stdin, &frames_rx))?;
    let wire = limits.wire();
    thread::Builder::new()
        .name("certfuzz-worker-reader".into())
        .spawn(move || read_events(stdout, wire, &events_tx, &expecting))?;
    thread::Builder::new()
        .name("certfuzz-worker-stderr".into())
        .spawn(move || keep_tail(stderr, &stderr_tx, &marks_tx, &stderr_total))?;

    let mut session = session;
    let deadline = Instant::now() + limits.start_timeout;
    session.send(codec::encode_preamble().to_vec());
    // The driver speaks the version of the worker's preamble, which the reader
    // has checked to be one it implements; the HELLO names it.
    let version = match session.preamble(deadline) {
        Ok(version) => version,
        Err(lost) => {
            return Err(lost_at_start(
                lost,
                "preamble",
                limits.start_timeout,
                &mut session,
            ));
        }
    };
    session.version = version;
    if version < PATH_VERSION {
        session.markers = Markers::Absent;
    }
    let mut hello = Vec::new();
    codec::encode_message(
        &Message::Hello(Hello {
            protocol_version: version,
            limits: wire,
        }),
        wire,
        &mut hello,
    )
    .map_err(|e| io::Error::other(e.to_string()))?;
    session.send(hello);
    let handshake = match session.next(deadline) {
        Ok(Incoming::Handshake(handshake)) => {
            session.frame_received();
            handshake
        }
        Ok(Incoming::Error(text)) => {
            return Err(SpawnError::Failed(format!(
                "it reported an error: {text}{}",
                exit_note(&session.reap())
            )));
        }
        Ok(Incoming::Verdict { .. } | Incoming::BatchEnd) => {
            return Err(Violation::Protocol("a message before the HANDSHAKE".to_owned()).into());
        }
        Ok(Incoming::Other(ty)) => {
            return Err(Violation::Protocol(format!("{ty:?} from the worker")).into());
        }
        Err(lost) => {
            return Err(lost_at_start(
                lost,
                "handshake",
                limits.start_timeout,
                &mut session,
            ));
        }
    };
    validate_handshake(&handshake)?;
    if session.version < PATH_VERSION
        && let Some(what) = added_by_path(&handshake)
    {
        return Err(Violation::Protocol(format!(
            "a worker of protocol version {} declares {what}, which version {PATH_VERSION} added",
            session.version
        ))
        .into());
    }
    if session.version < POLICY_VERSION
        && handshake
            .capabilities
            .features
            .contains(&Feature::PolicyExtensions)
    {
        return Err(Violation::Protocol(format!(
            "a worker of protocol version {} declares the feature PolicyExtensions, which version {POLICY_VERSION} added",
            session.version
        ))
        .into());
    }
    Ok((session, handshake))
}

/// Why the worker could not be started when the wait of `timeout` for its
/// `what` (the preamble or the handshake) ended with `lost`.
fn lost_at_start(lost: Lost, what: &str, timeout: Duration, session: &mut Session) -> SpawnError {
    match lost {
        Lost::Deadline => SpawnError::Failed(format!("no {what} within {timeout:?}")),
        Lost::Closed(why) => SpawnError::Failed(format!("{why}{}", exit_note(&session.reap()))),
        Lost::Protocol(why) => Violation::Protocol(why).into(),
    }
}

/// The first protocol version with the path operation and what goes with it
/// (spec section 7).
const PATH_VERSION: u16 = 2;

/// The first protocol version with [`Feature::PolicyExtensions`], which is
/// all it added (spec section 7).
const POLICY_VERSION: u16 = 3;

/// The one feature that protocol version 1 has.
const V1_FEATURE: Feature = Feature::RejectsTrailingData;

/// What a declaration uses that protocol version 2 added, if anything: the
/// path operation or a feature other than the one version 1 has.
fn added_by_path(handshake: &Handshake) -> Option<String> {
    let caps = &handshake.capabilities;
    if caps.ops.contains(&Op::Path) {
        return Some("the path operation".to_owned());
    }
    caps.features
        .iter()
        .find(|&&f| f != V1_FEATURE)
        .map(|f| format!("the feature {f:?}"))
}

/// What a verdict uses that protocol version 2 added, if anything: the
/// verdict kind PathOk, the reject class Path, or an Unsupported that names
/// the path operation or a feature other than the one version 1 has. A
/// worker of version 1 cannot mean them (spec section 7).
fn added_by_path_in_verdict(verdict: &Verdict) -> Option<String> {
    match verdict {
        Verdict::Accept(Response::Path { .. }) => Some("a PathOk verdict".to_owned()),
        Verdict::Reject(Reject {
            class: RejectClass::Path,
            ..
        }) => Some("the reject class Path".to_owned()),
        Verdict::Unsupported(capability) if capability.op == Op::Path => {
            Some("an Unsupported of the path operation".to_owned())
        }
        Verdict::Unsupported(Capability {
            feature: Some(feature),
            ..
        }) if *feature != V1_FEATURE => Some(format!("an Unsupported of the feature {feature:?}")),
        Verdict::Accept(_) | Verdict::Reject(_) | Verdict::Unsupported(_) => None,
    }
}

/// Kills the process group that the worker leads; with the worker's own
/// kill after it, so that a failure here is not fatal.
#[cfg(target_os = "linux")]
fn kill_group(child: &Child) {
    use rustix::process::{Pid, Signal, kill_process_group};
    // An error is the group being gone already.
    let _ = kill_process_group(Pid::from_child(child), Signal::KILL);
}

#[cfg(not(target_os = "linux"))]
fn kill_group(_child: &Child) {}

/// Sets both the soft and the hard limit of `resource` of `child`.
#[cfg(target_os = "linux")]
fn set_rlimit(
    child: &Child,
    resource: rustix::process::Resource,
    value: u64,
) -> Result<(), SpawnError> {
    use rustix::process::{Pid, Rlimit, prlimit};
    let limit = Rlimit {
        current: Some(value),
        maximum: Some(value),
    };
    prlimit(Some(Pid::from_child(child)), resource, limit)
        .map(|_| ())
        .map_err(|e| SpawnError::Io(e.into()))
}

#[cfg(target_os = "linux")]
fn limit_memory(child: &Child, bytes: u64) -> Result<(), SpawnError> {
    set_rlimit(child, rustix::process::Resource::As, bytes)
}

#[cfg(target_os = "linux")]
fn no_core_dumps(child: &Child) -> Result<(), SpawnError> {
    set_rlimit(child, rustix::process::Resource::Core, 0)
}

#[cfg(not(target_os = "linux"))]
fn no_core_dumps(_child: &Child) -> Result<(), SpawnError> {
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn limit_memory(_child: &Child, _bytes: u64) -> Result<(), SpawnError> {
    Err(SpawnError::MemoryLimitUnsupported)
}

fn write_frames(mut stdin: impl Write, frames: &Receiver<Vec<u8>>) {
    for frame in frames {
        if stdin
            .write_all(&frame)
            .and_then(|()| stdin.flush())
            .is_err()
        {
            return;
        }
    }
}

fn read_events(
    mut out: impl Read,
    limits: Limits,
    events: &SyncSender<Event>,
    expecting: &AtomicBool,
) {
    let mut preamble = [0; codec::PREAMBLE_LEN];
    if let Err(e) = out.read_exact(&mut preamble) {
        let _ = events.send(Event::Closed(format!("no preamble: {e}")));
        return;
    }
    match codec::decode_preamble(preamble) {
        Ok(version) if codec::is_supported_version(version) => {
            if events.send(Event::Preamble(version)).is_err() {
                return;
            }
        }
        Ok(other) => {
            let _ = events.send(Event::Protocol(format!(
                "protocol version {other}, supported {MIN_PROTOCOL_VERSION} to {PROTOCOL_VERSION}"
            )));
            return;
        }
        Err(e) => {
            let _ = events.send(Event::Protocol(format!("bad preamble: {e}")));
            return;
        }
    }
    let mut buf = Vec::new();
    loop {
        let event = match codec::read_message(&mut out, limits, &mut buf) {
            Ok(Some(message)) if !expecting.load(Ordering::SeqCst) => Event::Protocol(format!(
                "{:?} from the worker when none was expected",
                message.msg_type()
            )),
            Ok(Some(message)) => {
                // The frames that end an exchange: the HANDSHAKE, BATCH_END
                // and ERROR. The flag drops before the driver can see them, so
                // that its next request cannot be cleared by this store.
                if matches!(
                    message,
                    Message::Handshake(_) | Message::BatchEnd | Message::Error(_)
                ) {
                    expecting.store(false, Ordering::SeqCst);
                }
                Event::Message(Incoming::from(message))
            }
            Ok(None) => Event::Closed("the output ended".to_owned()),
            Err(ReadError::Io(e)) => Event::Closed(format!("the output ended: {e}")),
            Err(ReadError::Decode(DecodeError::Truncated)) => {
                Event::Closed("the output ended inside a frame".to_owned())
            }
            Err(ReadError::Decode(e)) => Event::Protocol(e.to_string()),
        };
        let last = !matches!(event, Event::Message(_));
        if events.send(event).is_err() || last {
            return;
        }
    }
}

impl From<Message<'_>> for Incoming {
    fn from(message: Message<'_>) -> Self {
        match message {
            Message::Handshake(h) => Incoming::Handshake(h),
            Message::Verdict { index, verdict } => Incoming::Verdict { index, verdict },
            Message::BatchEnd => Incoming::BatchEnd,
            Message::Error(text) => Incoming::Error(text),
            other => Incoming::Other(other.msg_type()),
        }
    }
}

/// Reads stderr to its end, takes the [`STDERR_MARKER`]s out and sends the
/// number and offset of each to `marks` as it finds it, then the last
/// [`STDERR_TAIL`] octets and the number of octets read in all (markers
/// left out); `total` follows the count while it reads.
fn keep_tail(
    mut stderr: ChildStderr,
    tail: &Sender<(Vec<u8>, u64)>,
    marks: &Sender<(u64, u64)>,
    total: &AtomicU64,
) {
    let mut scan = MarkerScan::default();
    let mut kept: Vec<u8> = Vec::new();
    let mut chunk = [0; 4096];
    let mut data = Vec::with_capacity(chunk.len());
    let keep = |data: &[u8], kept: &mut Vec<u8>| {
        total.fetch_add(
            u64::try_from(data.len()).unwrap_or(u64::MAX),
            Ordering::SeqCst,
        );
        kept.extend_from_slice(data);
        if kept.len() > STDERR_TAIL {
            kept.drain(..kept.len() - STDERR_TAIL);
        }
    };
    loop {
        match stderr.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                for &byte in chunk.get(..n).unwrap_or_default() {
                    if scan.push(byte, &mut data) {
                        keep(&data, &mut kept);
                        data.clear();
                        let _ = marks.send((scan.found, total.load(Ordering::SeqCst)));
                        scan.found += 1;
                    }
                }
                keep(&data, &mut kept);
                data.clear();
            }
        }
    }
    data.extend_from_slice(STDERR_MARKER.get(..scan.matched).unwrap_or_default());
    keep(&data, &mut kept);
    let _ = tail.send((kept, total.load(Ordering::SeqCst)));
}

/// Finds [`STDERR_MARKER`] in a stream of octets.
#[derive(Default)]
struct MarkerScan {
    /// How many octets of the marker the last octets match.
    matched: usize,
    /// How many markers were found.
    found: u64,
}

impl MarkerScan {
    /// Takes the next octet; appends to `data` what is not part of a marker
    /// and returns whether a marker ends here. The marker's only border is
    /// its first octet (NUL, also its last), so after a mismatch the octet
    /// may start a new match and nothing longer needs to be kept.
    fn push(&mut self, byte: u8, data: &mut Vec<u8>) -> bool {
        if STDERR_MARKER.get(self.matched) != Some(&byte) {
            data.extend_from_slice(STDERR_MARKER.get(..self.matched).unwrap_or_default());
            self.matched = 0;
            if STDERR_MARKER.first() != Some(&byte) {
                data.push(byte);
                return false;
            }
        }
        self.matched += 1;
        if self.matched == STDERR_MARKER.len() {
            self.matched = 0;
            return true;
        }
        false
    }
}

/// How an exit status reads, without the "(core dumped)" that `ExitStatus`
/// appends when the kernel set `WCOREDUMP`. The driver sets `RLIMIT_CORE` to 0,
/// and a `core_pattern` that pipes to a collector (systemd-coredump) still
/// sets the flag then, so the suffix does not tell that a core was written
/// and would make the same crash read differently on different hosts.
fn status_text(status: ExitStatus) -> String {
    let text = status.to_string();
    match text.strip_suffix(" (core dumped)") {
        Some(rest) => rest.to_owned(),
        None => text,
    }
}

/// `; it ended with <status>; stderr: <tail>` for a crash detail (`; it had
/// to be killed` for a worker that was killed).
fn exit_note(exit: &Exit) -> String {
    let mut note = match (exit.killed, exit.status) {
        (true, _) => "; it had to be killed".to_owned(),
        (false, Some(status)) => format!("; it ended with {}", status_text(status)),
        (false, None) => String::new(),
    };
    if !exit.stderr.is_empty() {
        note.push_str("; stderr: ");
        note.push_str(&exit.stderr);
    }
    note
}

/// The outcome of a worker that ended on its own, `Resource` when the
/// heuristic of the module documentation says it ran out of memory.
fn ended(why: &str, exit: &Exit, memory_bounded: bool) -> Outcome {
    let detail = format!("{why}{}", exit_note(exit));
    let sigkill = !exit.killed && exit.status.is_some_and(is_sigkill);
    let alloc = memory_bounded && {
        let lower = exit.recent.to_lowercase();
        ALLOCATION_FAILURES.iter().any(|m| lower.contains(m))
    };
    if sigkill || alloc {
        Outcome::Resource { detail }
    } else {
        Outcome::Crash { detail }
    }
}

#[cfg(unix)]
fn is_sigkill(status: ExitStatus) -> bool {
    use std::os::unix::process::ExitStatusExt;
    status.signal() == Some(9)
}

#[cfg(not(unix))]
fn is_sigkill(_status: ExitStatus) -> bool {
    false
}

/// The text of a crash or resource outcome.
fn detail_of(outcome: &Outcome) -> String {
    match outcome {
        Outcome::Crash { detail } | Outcome::Resource { detail } => detail.clone(),
        other => format!("{other:?}"),
    }
}

/// Sends one BATCH of at most `max_batch` requests (fewer when it does not fit
/// a frame) and reads its answers.
fn exchange(
    session: &mut Session,
    handshake: &Handshake,
    limits: &SubprocessLimits,
    batch: &[Request<'_>],
    requirements: &[Option<Requirement>],
) -> Exchange {
    let wire = limits.wire();
    let mut count = batch.len();
    // A request that is not sent: a path to a worker of version 1, which has
    // no path operation, or one the contract does not allow. The requests
    // before it run, and it is not run.
    let not_sent = |request: &Request<'_>| {
        if session.version < PATH_VERSION && request.op() == Op::Path {
            Some(format!(
                "the worker speaks protocol version {}, which has no path operation",
                session.version
            ))
        } else {
            refusal(request)
        }
    };
    if let Some((at, reason)) = batch
        .iter()
        .enumerate()
        .find_map(|(i, r)| not_sent(r).map(|reason| (i, reason)))
    {
        if at == 0 {
            return Exchange {
                outcomes: vec![Outcome::NotRun { reason }],
                lost: false,
                replayable: None,
                note: None,
            };
        }
        count = at;
    }
    let frame = loop {
        let mut frame = Vec::new();
        let message = Message::Batch(Batch::new(&batch[..count]));
        match codec::encode_message(&message, wire, &mut frame) {
            Ok(()) => break frame,
            Err(_) if count > 1 => count = count.div_ceil(2),
            Err(e) => {
                // The configuration or the caller, not the worker, is at
                // fault.
                let reason = match e {
                    EncodeError::FrameTooLarge { .. } => {
                        format!("a request does not fit in max_frame: {e}")
                    }
                    _ => format!("a request cannot be encoded: {e}"),
                };
                return Exchange {
                    outcomes: vec![Outcome::NotRun { reason }],
                    lost: false,
                    replayable: None,
                    note: None,
                };
            }
        }
    };
    // Marked before the batch goes out: without markers, a worker that
    // fails at once could otherwise print before the mark and its message
    // would not count.
    let mut mark = session.batch_start();
    session.send_request(frame);

    let caps = &handshake.capabilities;
    let timeout = limits.request_timeout;
    let memory_bounded = limits.memory.bounded();
    let mut outcomes = Vec::with_capacity(count);
    let mut started = Instant::now();
    let fail = |outcomes: Vec<Outcome>, last: Outcome, replayable: bool| {
        let detail = match &last {
            Outcome::Crash { detail } | Outcome::Resource { detail } if replayable => {
                Some(detail.clone())
            }
            _ => None,
        };
        let mut outcomes = outcomes;
        outcomes.push(last);
        Exchange {
            outcomes,
            lost: true,
            replayable: detail,
            note: None,
        }
    };
    while outcomes.len() < count {
        let at = outcomes.len();
        let lost = match session.next(started + timeout) {
            Ok(Incoming::Verdict { index, verdict }) => {
                if session.version < PATH_VERSION
                    && let Some(what) = added_by_path_in_verdict(&verdict)
                {
                    Lost::Protocol(format!(
                        "a worker of protocol version {} sent {what}, which version {PATH_VERSION} added",
                        session.version
                    ))
                } else if usize::try_from(index).is_ok_and(|i| i == at) {
                    outcomes.push(check(caps, &batch[at], verdict, requirements[at].as_ref()));
                    session.frame_received();
                    started = Instant::now();
                    mark = session.request_start;
                    continue;
                } else {
                    Lost::Protocol(format!("verdict with index {index}, expected {at}"))
                }
            }
            Ok(Incoming::BatchEnd) => {
                let violation = Violation::WrongVerdictCount {
                    expected: count,
                    got: at,
                };
                // As for an extra verdict: a worker that cannot count is not
                // trusted with the next batch.
                session.kill();
                return Exchange {
                    outcomes: vec![Outcome::Violation(violation); count],
                    lost: true,
                    replayable: None,
                    note: None,
                };
            }
            Ok(Incoming::Error(text)) => {
                let exit = session.reap_since(mark);
                let why = format!("the worker reported an error: {text}");
                return fail(outcomes, ended(&why, &exit, memory_bounded), true);
            }
            Ok(Incoming::Handshake(_)) => Lost::Protocol("a second HANDSHAKE".to_owned()),
            Ok(Incoming::Other(ty)) => Lost::Protocol(format!("{ty:?} from the worker")),
            Err(lost) => lost,
        };
        return match lost {
            Lost::Deadline => {
                session.kill();
                fail(outcomes, Outcome::Timeout { deadline: timeout }, false)
            }
            Lost::Closed(why) => {
                let exit = session.reap_since(mark);
                fail(outcomes, ended(&why, &exit, memory_bounded), true)
            }
            Lost::Protocol(why) => {
                session.kill();
                fail(
                    outcomes,
                    Outcome::Violation(Violation::Protocol(why)),
                    false,
                )
            }
        };
    }

    match session.next(started + timeout) {
        Ok(Incoming::BatchEnd) => {
            session.frame_received();
            Exchange {
                outcomes,
                lost: false,
                replayable: None,
                note: None,
            }
        }
        Ok(Incoming::Verdict { .. }) => {
            session.kill();
            let violation = Violation::WrongVerdictCount {
                expected: count,
                got: count + 1,
            };
            Exchange {
                outcomes: vec![Outcome::Violation(violation); count],
                lost: true,
                replayable: None,
                note: None,
            }
        }
        other => {
            // Every verdict is real; it is the end of the batch that is
            // wrong, which no request carries.
            let note = match other {
                Ok(Incoming::Error(text)) => {
                    let exit = session.reap_since(mark);
                    let why =
                        format!("the worker reported an error after its last verdict: {text}");
                    detail_of(&ended(&why, &exit, memory_bounded))
                }
                Ok(_) => "no BATCH_END after the last verdict".to_owned(),
                Err(Lost::Deadline) => "no BATCH_END after the last verdict in time".to_owned(),
                Err(Lost::Closed(why)) => {
                    let exit = session.reap_since(mark);
                    let why = format!("after its last verdict: {why}");
                    detail_of(&ended(&why, &exit, memory_bounded))
                }
                Err(Lost::Protocol(why)) => format!("after its last verdict: {why}"),
            };
            session.kill();
            Exchange {
                outcomes,
                lost: true,
                replayable: None,
                note: Some(note),
            }
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::process::ExitStatusExt;

    use super::*;

    /// Feeds `chunks` through a scan as the stderr reader does: the data
    /// left and the offset (in data octets) of each marker.
    fn scanned(chunks: &[&[u8]]) -> (Vec<u8>, Vec<usize>) {
        let mut scan = MarkerScan::default();
        let (mut data, mut marks) = (Vec::new(), Vec::new());
        for chunk in chunks {
            for &byte in *chunk {
                if scan.push(byte, &mut data) {
                    marks.push(data.len());
                }
            }
        }
        data.extend_from_slice(&STDERR_MARKER[..scan.matched]);
        (data, marks)
    }

    #[test]
    fn markers_are_found_across_chunks_and_taken_out() {
        let m = STDERR_MARKER;
        let whole = [b"a".as_slice(), &m, b"bc", &m, &m, b"d"].concat();
        let want = (b"abcd".to_vec(), vec![1, 3, 3]);
        assert_eq!(scanned(&[&whole]), want);
        // Split at every octet.
        let bytes: Vec<&[u8]> = whole.chunks(1).collect();
        assert_eq!(scanned(&bytes), want);
        // NULs and prefixes of the marker that are not one stay data.
        let near = [b"\0\0cert".as_slice(), b"\0", &m[..9], b"x", &m].concat();
        let data = [b"\0\0cert".as_slice(), b"\0", &m[..9], b"x"].concat();
        assert_eq!(scanned(&[&near]), (data.clone(), vec![data.len()]));
        // A marker cut off by the end of the stream is data.
        assert_eq!(
            scanned(&[b"z", &m[..4]]),
            ([b"z".as_slice(), &m[..4]].concat(), vec![])
        );
    }

    #[test]
    fn a_core_dump_flag_is_not_part_of_the_reading_of_a_status() {
        // SIGABRT, with and without the core dump bit of the wait status.
        let plain = status_text(ExitStatus::from_raw(6));
        let flagged = status_text(ExitStatus::from_raw(6 | 0x80));
        assert_eq!(plain, flagged);
        assert!(!flagged.contains("core dumped"), "{flagged}");
        assert!(flagged.contains("SIGABRT"), "{flagged}");
    }

    #[test]
    fn what_version_2_added_is_found_in_a_declaration() {
        let handshake = |ops: &[Op], features: &[Feature]| {
            let mut caps = certfuzz_adapter::Capabilities::default();
            caps.ops.extend(ops.iter().copied());
            caps.features.extend(features.iter().copied());
            Handshake {
                contract_version: certfuzz_adapter::CONTRACT_VERSION,
                name: String::new(),
                version: String::new(),
                build: String::new(),
                capabilities: caps,
            }
        };
        assert_eq!(
            added_by_path(&handshake(
                &[Op::Parse, Op::Verify],
                &[Feature::RejectsTrailingData]
            )),
            None
        );
        assert_eq!(
            added_by_path(&handshake(&[Op::Path], &[])).as_deref(),
            Some("the path operation")
        );
        assert_eq!(
            added_by_path(&handshake(&[Op::Parse], &[Feature::MaxDepth])).as_deref(),
            Some("the feature MaxDepth")
        );
    }
}
