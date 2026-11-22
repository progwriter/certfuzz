// SPDX-License-Identifier: Apache-2.0
//! Target transports.
//!
//! Owns implementations of `certfuzz_target::Target` hosts: the in-process
//! host ([`InProcess`]), the subprocess host (`process::Process`, feature
//! `host-subprocess`), which talks the protocol of `spec/target-protocol.md`
//! to a worker over pipes and isolates crashes, hangs and memory use, and,
//! later, the shared-memory coverage map. Any `unsafe` lives in small
//! `ffi`/`shm` submodules.
//!
//! The in-process host needs no cargo feature: it has no dependency beyond
//! `certfuzz_target` and no `unsafe`. The subprocess host has none either,
//! apart from `rustix` for the memory limit on Linux.
//!
//! Must not contain oracle logic: the checks here are the contract's own
//! (a verdict the contract forbids), never a comparison between targets. May
//! use `certfuzz_target` only; `diff` and the shrinker never depend on this
//! module.
//!
//! `catch_unwind` sees only unwinding panics. A target built with
//! `panic = "abort"` kills the whole process, which the in-process host
//! cannot detect or contain; `cargo xtask adapters` rejects that setting and
//! the M5 worker is the isolation for everything else (aborts, hangs,
//! memory faults). The same goes for a panic that starts while another one
//! unwinds (a destructor that panics during the unwind): Rust aborts the
//! process there, with or without `panic = "abort"`, and no host in the
//! process can see it. The destructor of the instance that panicked and the
//! payload of the panic are dropped inside the containment, so a panic of
//! theirs after the unwind is contained.

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Once;
use std::time::{Duration, Instant};

#[cfg(feature = "host-subprocess")]
pub mod process;

use certfuzz_target::{
    CONTRACT_VERSION, Capabilities, Capability, Field, FieldView, Handshake, Op, Outcome, Request,
    Response, SigAlg, Target, Verdict, Violation,
};

/// What a verification request needs from the target: the signature
/// algorithm and the issuer key size in bits, as
/// [`Capabilities::supports`] takes them.
pub type Requirement = (SigAlg, u32);

/// Wall-clock time spent by the last [`InProcess::run`].
///
/// Measured with `Instant`, which is I/O about the run and not case content:
/// it never influences case generation, a verdict or an outcome.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Elapsed {
    /// The whole call, including a replay and the rebuilds.
    pub batch: Duration,
    /// One entry per request when the batch panicked and was replayed one
    /// request at a time; empty otherwise.
    pub replay: Vec<Duration>,
}

/// A target run in the calling thread, with panics contained.
///
/// A panic in the target is reported as [`Outcome::Crash`]. The instance that
/// panicked is dropped and rebuilt from the factory, because its state is
/// unknown after an unwind. A factory that panics while rebuilding is
/// contained too: the requests that needed the instance are crashes, and the
/// next batch tries the factory again.
pub struct InProcess<F: FnMut() -> Box<dyn Target>> {
    factory: F,
    /// `None` when the factory panicked while rebuilding, until the next
    /// batch tries again.
    target: Option<Box<dyn Target>>,
    handshake: Handshake,
    elapsed: Elapsed,
    rebuilds: usize,
    unreproduced: Option<String>,
}

impl<F: FnMut() -> Box<dyn Target>> InProcess<F> {
    /// Builds the target and checks its handshake.
    ///
    /// # Errors
    ///
    /// [`Violation::HandshakeVersion`] when the contract version is not
    /// [`CONTRACT_VERSION`], and [`Violation::InvalidCapabilities`] when
    /// [`Capabilities::validate`] fails.
    ///
    /// # Panics
    ///
    /// When the factory panics on this first call, which is not contained
    /// (there is no instance to report a crash of); later rebuilds are.
    pub fn new(mut factory: F) -> Result<Self, Violation> {
        let target = factory();
        let handshake = target.handshake();
        validate_handshake(&handshake)?;
        Ok(InProcess {
            factory,
            target: Some(target),
            handshake,
            elapsed: Elapsed::default(),
            rebuilds: 0,
            unreproduced: None,
        })
    }

    /// The handshake taken at construction. A rebuilt instance is not asked
    /// again: the factory must build the same target.
    #[must_use]
    pub fn handshake(&self) -> &Handshake {
        &self.handshake
    }

    /// The time of the last [`run`](Self::run) or
    /// [`run_gated`](Self::run_gated).
    #[must_use]
    pub fn elapsed(&self) -> &Elapsed {
        &self.elapsed
    }

    /// How many times the target was rebuilt after a panic.
    #[must_use]
    pub fn rebuilds(&self) -> usize {
        self.rebuilds
    }

    /// The panic of the last batch that its replay, one request at a time on
    /// a fresh instance, did not reproduce: a panic that needs the state the
    /// earlier requests left, or that is not deterministic. Every request of
    /// that batch is then reported as returned, so this is the only trace of
    /// the panic. It is also kept, with the panic of the factory, when the
    /// factory panicked while the replay rebuilt the instance, since the
    /// requests after it are then crashes of the factory and not of the
    /// target. `None` when the last batch did not panic or the replay
    /// found the panicking request.
    #[must_use]
    pub fn unreproduced(&self) -> Option<&str> {
        self.unreproduced.as_deref()
    }

    /// Runs a batch and returns one outcome per request, in order.
    ///
    /// `Unsupported` is checked only where the request alone decides it (see
    /// [`run_gated`](Self::run_gated) for the rest).
    pub fn run(&mut self, batch: &[Request<'_>]) -> Vec<Outcome> {
        self.run_with(batch, &[])
    }

    /// Like [`run`](Self::run), with the requirement of each verification
    /// request (`None` for a parse, or when unknown), so that an `Unsupported`
    /// answer to a request the target declared is a
    /// [`Violation::UnsupportedButDeclared`].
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

    fn run_with(
        &mut self,
        batch: &[Request<'_>],
        requirements: &[Option<Requirement>],
    ) -> Vec<Outcome> {
        let start = Instant::now();
        self.unreproduced = None;
        let requirement = |i: usize| requirements.get(i).copied().flatten();
        if self.target.is_none()
            && let Err(detail) = self.rebuild()
        {
            self.elapsed = Elapsed {
                batch: start.elapsed(),
                replay: Vec::new(),
            };
            return crashed(batch, &detail);
        }
        let caps = &self.handshake.capabilities;
        let mut verdicts = Vec::with_capacity(batch.len());
        let Some(target) = self.target.as_mut() else {
            return crashed(batch, "the target could not be rebuilt");
        };
        let first = contained(|| target.run(batch, &mut verdicts));
        let (outcomes, replay) = match first {
            Ok(()) if verdicts.len() == batch.len() => {
                let outcomes = batch
                    .iter()
                    .zip(verdicts)
                    .enumerate()
                    .map(|(i, (request, verdict))| check(caps, request, verdict, requirement(i)))
                    .collect();
                (outcomes, Vec::new())
            }
            Ok(()) => {
                let violation = Violation::WrongVerdictCount {
                    expected: batch.len(),
                    got: verdicts.len(),
                };
                let outcomes = batch
                    .iter()
                    .map(|_| Outcome::Violation(violation.clone()))
                    .collect();
                (outcomes, Vec::new())
            }
            Err(detail) => {
                let (outcomes, times, factory) = self.replay(batch, requirements);
                let reproduced = outcomes.iter().any(|o| matches!(o, Outcome::Crash { .. }));
                self.unreproduced = match (reproduced, factory) {
                    (false, _) => Some(detail),
                    (true, Some(factory)) => {
                        Some(format!("{detail}; during the replay, {factory}"))
                    }
                    (true, None) => None,
                };
                (outcomes, times)
            }
        };
        self.elapsed = Elapsed {
            batch: start.elapsed(),
            replay,
        };
        outcomes
    }

    /// Replays a batch that panicked, one request at a time on a fresh
    /// instance, to find the request or requests that panic. A panic that
    /// needs the earlier requests of the batch (state in the target) is not
    /// reproduced here: every request then comes back as returned, and the
    /// panic is kept in [`unreproduced`](Self::unreproduced). The third
    /// value is the first panic of the factory during the replay, which
    /// hides the requests after it behind a crash that is the factory's.
    fn replay(
        &mut self,
        batch: &[Request<'_>],
        requirements: &[Option<Requirement>],
    ) -> (Vec<Outcome>, Vec<Duration>, Option<String>) {
        let mut broken = self.rebuild().err();
        let mut factory = broken.clone();
        let mut outcomes = Vec::with_capacity(batch.len());
        let mut times = Vec::with_capacity(batch.len());
        for (i, request) in batch.iter().enumerate() {
            let start = Instant::now();
            let mut verdicts = Vec::with_capacity(1);
            let one = std::slice::from_ref(request);
            let result = match self.target.as_mut() {
                Some(target) => contained(|| target.run(one, &mut verdicts)),
                None => Err(broken
                    .clone()
                    .unwrap_or_else(|| "the target could not be rebuilt".to_owned())),
            };
            let outcome = match result {
                Ok(()) if verdicts.len() == 1 => {
                    let verdict = verdicts.remove(0);
                    let requirement = requirements.get(i).copied().flatten();
                    check(&self.handshake.capabilities, request, verdict, requirement)
                }
                Ok(()) => Outcome::Violation(Violation::WrongVerdictCount {
                    expected: 1,
                    got: verdicts.len(),
                }),
                Err(detail) => {
                    broken = self.rebuild().err();
                    factory = factory.or_else(|| broken.clone());
                    Outcome::Crash { detail }
                }
            };
            times.push(start.elapsed());
            outcomes.push(outcome);
        }
        (outcomes, times, factory)
    }

    /// Drops the current instance, if any, and builds another. Both are
    /// contained; if the factory panics there is no instance until the next
    /// call succeeds, and the error says why.
    fn rebuild(&mut self) -> Result<(), String> {
        if let Some(old) = self.target.take() {
            // A panicking destructor must not escape; the instance is gone either way.
            let _ = contained(move || drop(old));
        }
        self.rebuilds += 1;
        let factory = &mut self.factory;
        match contained(factory) {
            Ok(target) => {
                self.target = Some(target);
                Ok(())
            }
            Err(detail) => Err(format!("the factory panicked: {detail}")),
        }
    }
}

/// An outcome of a crash for every request of the batch, with this detail.
fn crashed(batch: &[Request<'_>], detail: &str) -> Vec<Outcome> {
    batch
        .iter()
        .map(|_| Outcome::Crash {
            detail: detail.to_owned(),
        })
        .collect()
}

thread_local! {
    /// Whether a panic of this thread is being contained, and so is not
    /// printed.
    static SILENT: Cell<bool> = const { Cell::new(false) };
    /// Where the last contained panic of this thread started.
    static LOCATION: RefCell<Option<String>> = const { RefCell::new(None) };
}

static HOOK: Once = Once::new();

/// Installs, once per process, a panic hook that stays quiet and notes the
/// location of a panic of a thread that is inside [`contained`], and passes
/// every other panic to the hook that was set before it. The hook is global,
/// but what it changes is a flag of the panicking thread, so hosts of
/// different threads do not wait for each other and a panic of an unrelated
/// thread is printed as usual. A hook that something else sets afterwards
/// replaces this one: panics are then printed again, but still contained.
fn install_hook() {
    HOOK.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            // A panic while this thread's locals are destroyed finds them
            // gone; a panic in the hook would abort the process, so it falls
            // back to the previous hook.
            let recorded = SILENT.try_with(Cell::get).unwrap_or(false) && {
                let at = info
                    .location()
                    .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()));
                LOCATION
                    .try_with(|c| c.try_borrow_mut().map(|mut c| *c = at).is_ok())
                    .unwrap_or(false)
            };
            if !recorded {
                previous(info);
            }
        }));
    });
}

/// Runs `f`, returning the message of a panic and where it started as the
/// error.
///
/// The payload of the panic is dropped here, inside the containment, so that
/// a destructor of the payload that panics does not escape.
fn contained<T>(f: impl FnOnce() -> T) -> Result<T, String> {
    install_hook();
    let outer = SILENT.with(|s| s.replace(true));
    LOCATION.with(|c| *c.borrow_mut() = None);
    let result = match catch_unwind(AssertUnwindSafe(f)) {
        Ok(value) => Ok(value),
        Err(payload) => {
            let message = panic_message(payload.as_ref());
            let at = LOCATION.with(|c| c.borrow_mut().take());
            let _ = catch_unwind(AssertUnwindSafe(move || drop(payload)));
            Err(match at {
                Some(at) => format!("{message} at {at}"),
                None => message,
            })
        }
    };
    SILENT.with(|s| s.set(outer));
    result
}

fn panic_message(payload: &(dyn Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&'static str>() {
        (*s).to_owned()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "panic with a non-string payload".to_owned()
    }
}

/// Checks the contract version and the consistency of the declaration.
fn validate_handshake(handshake: &Handshake) -> Result<(), Violation> {
    if handshake.contract_version != CONTRACT_VERSION {
        return Err(Violation::HandshakeVersion {
            expected: CONTRACT_VERSION,
            got: handshake.contract_version,
        });
    }
    handshake.capabilities.validate()?;
    Ok(())
}

fn reports(view: &FieldView, field: Field) -> bool {
    match field {
        Field::Serial => view.serial.is_some(),
        Field::Issuer => view.issuer.is_some(),
        Field::Subject => view.subject.is_some(),
        Field::Validity => view.validity.is_some(),
        Field::Spki => view.spki.is_some(),
        Field::Extensions => view.extensions.is_some(),
        Field::BasicConstraints => view.basic_constraints.is_some(),
        Field::KeyUsage => view.key_usage.is_some(),
        Field::ExtKeyUsage => view.ext_key_usage.is_some(),
        Field::SubjectAltName => view.subject_alt_name.is_some(),
    }
}

/// Checks one verdict against the request and the declaration.
fn check(
    caps: &Capabilities,
    request: &Request<'_>,
    verdict: Verdict,
    requirement: Option<Requirement>,
) -> Outcome {
    let violation = match &verdict {
        Verdict::Accept(response) => match (request, response) {
            (Request::Parse { .. }, Response::Parsed(view)) => Field::ALL
                .into_iter()
                .find(|&f| caps.reports(f) != reports(view, f))
                .map(Violation::FieldViewMismatch),
            (Request::Verify { .. }, Response::Verified) => None,
            _ => Some(Violation::WrongResponseKind),
        },
        Verdict::Reject(_) => None,
        Verdict::Unsupported(capability) => {
            unsupported_but_declared(caps, request, capability, requirement)
        }
    };
    match violation {
        Some(v) => Outcome::Violation(v),
        None => Outcome::Returned(verdict),
    }
}

fn unsupported_but_declared(
    caps: &Capabilities,
    request: &Request<'_>,
    capability: &Capability,
    requirement: Option<Requirement>,
) -> Option<Violation> {
    let declared = match request.op() {
        // Parse is gated by the operation alone.
        Op::Parse => caps.supports(Op::Parse, SigAlg::Ed25519, 0),
        Op::Verify => match requirement {
            Some((alg, bits)) => caps.supports(Op::Verify, alg, bits),
            None => false,
        },
    };
    let feature_declared = capability.feature.is_some_and(|f| caps.has(f));
    (declared || feature_declared).then_some(Violation::UnsupportedButDeclared)
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::rc::Rc;

    use certfuzz_target::{
        Bytes, Feature, InvalidCapabilities, KeySizes, Provenance, Reject, RejectClass,
    };

    use super::*;

    const PANIC: &[u8] = b"panic";

    /// Panics on a parse of `PANIC`; accepts everything else with the fields
    /// it declares.
    #[derive(Clone)]
    struct Dummy {
        caps: Capabilities,
        version: u32,
        /// Verdicts to append per `run` call instead of one per request.
        wrong_count: Option<usize>,
        view: FieldView,
        verdict: Option<Verdict>,
    }

    fn caps(fields: &[Field]) -> Capabilities {
        let mut c = Capabilities::default();
        c.ops.insert(Op::Parse);
        c.ops.insert(Op::Verify);
        c.sig_algs.insert(
            (Op::Verify, SigAlg::RsaPkcs1Sha256),
            Some(KeySizes {
                min_bits: 2048,
                max_bits: 4096,
            }),
        );
        c.fields.extend(fields.iter().copied());
        c
    }

    fn dummy(fields: &[Field]) -> Dummy {
        let mut view = FieldView::default();
        for f in fields {
            match f {
                Field::Serial => view.serial = Some(vec![1]),
                Field::Issuer => {
                    view.issuer = Some(Bytes {
                        der: vec![0x30, 0],
                        provenance: Provenance::Original,
                    });
                }
                _ => unreachable!("not needed by the tests"),
            }
        }
        Dummy {
            caps: caps(fields),
            version: CONTRACT_VERSION,
            wrong_count: None,
            view,
            verdict: None,
        }
    }

    impl Target for Dummy {
        fn handshake(&self) -> Handshake {
            Handshake {
                contract_version: self.version,
                name: "dummy".into(),
                version: "0".into(),
                build: String::new(),
                capabilities: self.caps.clone(),
            }
        }

        fn run(&mut self, batch: &[Request<'_>], out: &mut Vec<Verdict>) {
            if let Some(n) = self.wrong_count {
                out.extend((0..n).map(|_| Verdict::Accept(Response::Verified)));
                return;
            }
            for request in batch {
                if matches!(request, Request::Parse { der } if *der == PANIC) {
                    panic!("boom");
                }
                out.push(match (&self.verdict, request) {
                    (Some(v), _) => v.clone(),
                    (None, Request::Parse { .. }) => {
                        Verdict::Accept(Response::Parsed(Box::new(self.view.clone())))
                    }
                    (None, Request::Verify { .. }) => Verdict::Accept(Response::Verified),
                });
            }
        }
    }

    type TestHost = InProcess<Box<dyn FnMut() -> Box<dyn Target>>>;

    fn make_host(make: impl Fn() -> Dummy + 'static) -> (TestHost, Rc<Cell<usize>>) {
        let built = Rc::new(Cell::new(0));
        let counter = Rc::clone(&built);
        let host = InProcess::new(Box::new(move || {
            counter.set(counter.get() + 1);
            Box::new(make()) as Box<dyn Target>
        }) as Box<dyn FnMut() -> Box<dyn Target>>)
        .expect("valid target");
        (host, built)
    }

    fn parse(der: &[u8]) -> Request<'_> {
        Request::Parse { der }
    }

    fn verify() -> Request<'static> {
        Request::Verify {
            cert: &[],
            issuer_spki: &[],
        }
    }

    #[test]
    fn a_panicking_request_is_a_crash_and_the_rest_return() {
        let (mut host, built) = make_host(|| dummy(&[Field::Serial]));
        assert_eq!(built.get(), 1);
        let batch = [parse(b"a"), parse(PANIC), parse(b"b"), parse(PANIC)];
        let outcomes = host.run(&batch);
        assert_eq!(outcomes.len(), 4);
        assert!(matches!(outcomes[0], Outcome::Returned(Verdict::Accept(_))));
        let Outcome::Crash { detail } = &outcomes[1] else {
            panic!("{:?}", outcomes[1]);
        };
        assert!(detail.starts_with("boom at "), "{detail}");
        assert!(
            detail.contains("host.rs:"),
            "the location is kept: {detail}"
        );
        assert!(matches!(outcomes[2], Outcome::Returned(Verdict::Accept(_))));
        assert!(matches!(outcomes[3], Outcome::Crash { .. }));
        // One rebuild to start the replay and one per crashed request.
        assert_eq!(host.rebuilds(), 3);
        assert_eq!(built.get(), 4);
        assert_eq!(host.elapsed().replay.len(), 4);
        // The instance is usable afterwards, and a clean batch is not replayed.
        let outcomes = host.run(&[parse(b"a")]);
        assert!(matches!(outcomes[0], Outcome::Returned(_)));
        assert!(host.elapsed().replay.is_empty());
        assert_eq!(built.get(), 4);
    }

    #[test]
    fn a_string_panic_payload_is_reported() {
        struct Formatted;
        impl Target for Formatted {
            fn handshake(&self) -> Handshake {
                dummy(&[]).handshake()
            }
            fn run(&mut self, _: &[Request<'_>], _: &mut Vec<Verdict>) {
                panic!("bad {}", 7);
            }
        }
        let mut host = InProcess::new(|| Box::new(Formatted) as Box<dyn Target>).expect("valid");
        let outcomes = host.run(&[parse(b"x")]);
        let [Outcome::Crash { detail }] = outcomes.as_slice() else {
            panic!("{outcomes:?}");
        };
        assert!(detail.starts_with("bad 7 at "), "{detail}");
    }

    /// A target that panics as `how` says on every request.
    struct Panics {
        how: fn(),
    }

    impl Target for Panics {
        fn handshake(&self) -> Handshake {
            dummy(&[]).handshake()
        }
        fn run(&mut self, _: &[Request<'_>], _: &mut Vec<Verdict>) {
            (self.how)();
        }
    }

    fn panicking(how: fn()) -> TestHost {
        InProcess::new(
            Box::new(move || Box::new(Panics { how }) as Box<dyn Target>)
                as Box<dyn FnMut() -> Box<dyn Target>>,
        )
        .expect("valid")
    }

    #[test]
    fn a_non_string_panic_payload_is_reported_as_such() {
        let mut host = panicking(|| std::panic::panic_any(42_u32));
        let outcomes = host.run(&[parse(b"x")]);
        let [Outcome::Crash { detail }] = outcomes.as_slice() else {
            panic!("{outcomes:?}");
        };
        assert!(
            detail.starts_with("panic with a non-string payload at "),
            "{detail}"
        );
    }

    #[test]
    fn a_payload_whose_destructor_panics_is_contained() {
        struct Bomb;
        impl Drop for Bomb {
            fn drop(&mut self) {
                if !std::thread::panicking() {
                    panic!("second");
                }
            }
        }
        let mut host = panicking(|| std::panic::panic_any(Bomb));
        let outcomes = host.run(&[parse(b"x")]);
        assert!(matches!(outcomes.as_slice(), [Outcome::Crash { .. }]));
        // The host still works for the next batch.
        assert!(matches!(host.run(&[parse(b"y")])[0], Outcome::Crash { .. }));
    }

    #[test]
    fn a_target_whose_destructor_panics_is_contained_when_it_is_replaced() {
        struct Bomb;
        impl Target for Bomb {
            fn handshake(&self) -> Handshake {
                dummy(&[]).handshake()
            }
            fn run(&mut self, _: &[Request<'_>], _: &mut Vec<Verdict>) {
                panic!("run");
            }
        }
        impl Drop for Bomb {
            fn drop(&mut self) {
                panic!("drop");
            }
        }
        let mut host = InProcess::new(|| Box::new(Bomb) as Box<dyn Target>).expect("valid");
        let outcomes = host.run(&[parse(b"x"), parse(b"y")]);
        assert!(
            outcomes
                .iter()
                .all(|o| matches!(o, Outcome::Crash { detail } if detail.starts_with("run at ")))
        );
        assert!(host.rebuilds() >= 3);
        // The instance that is current now would panic when the test drops
        // it, outside the containment.
        std::mem::forget(host);
    }

    #[test]
    fn a_factory_that_panics_when_rebuilding_is_a_crash_and_is_tried_again() {
        let calls = Rc::new(Cell::new(0));
        let counter = Rc::clone(&calls);
        let mut host = InProcess::new(Box::new(move || {
            counter.set(counter.get() + 1);
            // The first call builds the host; the next four, which rebuild
            // after the crash (three times in the replay), fail.
            if (2..=5).contains(&counter.get()) {
                panic!("no target today");
            }
            Box::new(dummy(&[Field::Serial])) as Box<dyn Target>
        }) as Box<dyn FnMut() -> Box<dyn Target>>)
        .expect("valid");
        let outcomes = host.run(&[parse(b"a"), parse(PANIC)]);
        assert_eq!(outcomes.len(), 2);
        let kept = host.unreproduced().expect("the factory panic is reported");
        assert!(kept.contains("during the replay, the factory panicked: no target today"));
        let Outcome::Crash { detail } = &outcomes[0] else {
            panic!("{:?}", outcomes[0]);
        };
        assert!(
            detail.starts_with("the factory panicked: no target today"),
            "{detail}"
        );
        // The next batch tries the factory again, which fails once more.
        assert!(matches!(host.run(&[parse(b"a")])[0], Outcome::Crash { .. }));
        // And then it works.
        assert!(matches!(host.run(&[parse(b"a")])[0], Outcome::Returned(_)));
    }

    #[test]
    fn a_panic_the_replay_does_not_reproduce_is_kept() {
        /// Panics on the second request of a batch, whatever it is.
        struct Stateful;
        impl Target for Stateful {
            fn handshake(&self) -> Handshake {
                dummy(&[]).handshake()
            }
            fn run(&mut self, batch: &[Request<'_>], out: &mut Vec<Verdict>) {
                assert!(batch.len() < 2, "needs the earlier requests");
                out.extend(batch.iter().map(|_| Verdict::Accept(Response::Verified)));
            }
        }
        let mut host = InProcess::new(|| Box::new(Stateful) as Box<dyn Target>).expect("valid");
        assert_eq!(host.unreproduced(), None);
        let outcomes = host.run(&[verify(), verify()]);
        assert!(
            outcomes
                .iter()
                .all(|o| matches!(o, Outcome::Returned(Verdict::Accept(_))))
        );
        let kept = host.unreproduced().expect("the panic is kept");
        assert!(kept.starts_with("needs the earlier requests at "), "{kept}");
        // A clean batch clears it.
        let _ = host.run(&[verify()]);
        assert_eq!(host.unreproduced(), None);
    }

    #[test]
    #[should_panic(expected = "one requirement per request")]
    fn run_gated_needs_a_requirement_for_every_request() {
        let (mut host, _) = make_host(|| dummy(&[]));
        let _ = host.run_gated(&[parse(b"a"), parse(b"b")], &[None]);
    }

    #[test]
    fn the_silence_and_the_location_belong_to_the_call_and_nest() {
        assert!(!SILENT.with(Cell::get));
        let outer = contained(|| {
            let inner = contained(|| panic!("a"));
            assert!(inner.expect_err("a panic").starts_with("a at "));
            assert!(SILENT.with(Cell::get), "still inside the outer call");
            panic!("b");
        });
        assert!(outer.expect_err("a panic").starts_with("b at "));
        assert!(!SILENT.with(Cell::get), "the flag is restored");
        // A call that does not panic leaves nothing behind.
        assert_eq!(contained(|| 5), Ok(5));
        assert!(LOCATION.with(|c| c.borrow().is_none()));
        // Another thread's panic is not silenced by this thread's call.
        let other = std::thread::spawn(|| SILENT.with(Cell::get));
        let _ = contained(|| assert!(!other.join().expect("joins")));
    }

    #[test]
    fn too_few_verdicts_is_a_violation_for_every_request() {
        let (mut host, built) = make_host(|| Dummy {
            wrong_count: Some(1),
            ..dummy(&[])
        });
        let outcomes = host.run(&[parse(b"a"), parse(b"b"), parse(b"c")]);
        let want = Outcome::Violation(Violation::WrongVerdictCount {
            expected: 3,
            got: 1,
        });
        assert_eq!(outcomes, [want.clone(), want.clone(), want]);
        assert_eq!(built.get(), 1);
    }

    #[test]
    fn invalid_capabilities_are_refused_at_construction() {
        let mut bad = dummy(&[]);
        bad.caps.sig_algs.insert((Op::Parse, SigAlg::Ed25519), None);
        let err = InProcess::new(move || Box::new(bad.clone()) as Box<dyn Target>)
            .err()
            .expect("refused");
        assert_eq!(
            err,
            Violation::InvalidCapabilities(InvalidCapabilities::ParseAlgorithm(SigAlg::Ed25519))
        );
    }

    #[test]
    fn a_wrong_contract_version_is_refused_at_construction() {
        let err = InProcess::new(|| {
            Box::new(Dummy {
                version: 99,
                ..dummy(&[])
            }) as Box<dyn Target>
        })
        .err()
        .expect("refused");
        assert_eq!(
            err,
            Violation::HandshakeVersion {
                expected: CONTRACT_VERSION,
                got: 99
            }
        );
    }

    #[test]
    fn the_response_kind_must_match_the_request() {
        let (mut host, _) = make_host(|| Dummy {
            verdict: Some(Verdict::Accept(Response::Verified)),
            ..dummy(&[])
        });
        assert_eq!(
            host.run(&[parse(b"a")]),
            [Outcome::Violation(Violation::WrongResponseKind)]
        );
        let (mut host, _) = make_host(|| Dummy {
            verdict: Some(Verdict::Accept(Response::Parsed(Box::default()))),
            ..dummy(&[])
        });
        assert_eq!(
            host.run(&[verify()]),
            [Outcome::Violation(Violation::WrongResponseKind)]
        );
    }

    #[test]
    fn a_declared_field_reported_as_none_is_a_violation() {
        let (mut host, _) = make_host(|| Dummy {
            view: FieldView::default(),
            ..dummy(&[Field::Serial])
        });
        assert_eq!(
            host.run(&[parse(b"a")]),
            [Outcome::Violation(Violation::FieldViewMismatch(
                Field::Serial
            ))]
        );
    }

    #[test]
    fn an_undeclared_field_reported_as_some_is_a_violation() {
        let (mut host, _) = make_host(|| Dummy {
            view: dummy(&[Field::Serial, Field::Issuer]).view,
            ..dummy(&[Field::Serial])
        });
        assert_eq!(
            host.run(&[parse(b"a")]),
            [Outcome::Violation(Violation::FieldViewMismatch(
                Field::Issuer
            ))]
        );
    }

    #[test]
    fn a_view_matching_the_declaration_and_rejects_return() {
        let (mut host, _) = make_host(|| dummy(&[Field::Serial, Field::Issuer]));
        assert!(matches!(
            host.run(&[parse(b"a")])[0],
            Outcome::Returned(Verdict::Accept(Response::Parsed(_)))
        ));
        let reject = Verdict::Reject(Reject {
            class: RejectClass::Encoding,
            detail: "no".into(),
        });
        let (mut host, _) = make_host({
            let reject = reject.clone();
            move || Dummy {
                verdict: Some(reject.clone()),
                ..dummy(&[Field::Serial])
            }
        });
        assert_eq!(host.run(&[parse(b"a")]), [Outcome::Returned(reject)]);
    }

    fn unsupported(op: Op, alg: Option<SigAlg>, feature: Option<Feature>) -> Verdict {
        Verdict::Unsupported(Capability {
            op,
            sig_alg: alg,
            key_bits: None,
            feature,
        })
    }

    #[test]
    fn unsupported_for_a_declared_parse_is_a_violation() {
        let (mut host, _) = make_host(|| Dummy {
            verdict: Some(unsupported(Op::Parse, None, None)),
            ..dummy(&[])
        });
        assert_eq!(
            host.run(&[parse(b"a")]),
            [Outcome::Violation(Violation::UnsupportedButDeclared)]
        );
    }

    #[test]
    fn unsupported_for_a_declared_verify_needs_the_requirement() {
        let make = || Dummy {
            verdict: Some(unsupported(Op::Verify, Some(SigAlg::RsaPkcs1Sha256), None)),
            ..dummy(&[])
        };
        let (mut host, _) = make_host(make);
        // Without a requirement the host cannot tell.
        assert!(matches!(
            host.run(&[verify()])[0],
            Outcome::Returned(Verdict::Unsupported(_))
        ));
        let declared = Some((SigAlg::RsaPkcs1Sha256, 2048));
        assert_eq!(
            host.run_gated(&[verify()], &[declared]),
            [Outcome::Violation(Violation::UnsupportedButDeclared)]
        );
        // Out of the declared key size range, or an undeclared algorithm.
        for undeclared in [
            Some((SigAlg::RsaPkcs1Sha256, 1024)),
            Some((SigAlg::Ed25519, 256)),
        ] {
            assert!(matches!(
                host.run_gated(&[verify()], &[undeclared])[0],
                Outcome::Returned(Verdict::Unsupported(_))
            ));
        }
    }

    #[test]
    fn unsupported_for_a_declared_feature_is_a_violation() {
        let mut declares = dummy(&[]);
        declares.caps.features.insert(Feature::RejectsTrailingData);
        let verdict = unsupported(Op::Parse, None, Some(Feature::RejectsTrailingData));
        let (mut host, _) = make_host(move || Dummy {
            verdict: Some(verdict.clone()),
            caps: declares.caps.clone(),
            ..dummy(&[])
        });
        assert!(matches!(host.run(&[parse(b"a")])[0], Outcome::Violation(_)));
    }

    #[test]
    fn unsupported_for_an_undeclared_op_returns() {
        let (mut host, _) = make_host(|| {
            let mut d = dummy(&[]);
            d.caps.ops.remove(&Op::Parse);
            d.verdict = Some(unsupported(Op::Parse, None, None));
            d
        });
        assert!(matches!(
            host.run(&[parse(b"a")])[0],
            Outcome::Returned(Verdict::Unsupported(_))
        ));
    }

    #[test]
    fn elapsed_covers_the_batch() {
        let (mut host, _) = make_host(|| dummy(&[]));
        assert_eq!(host.elapsed(), &Elapsed::default());
        let _ = host.run(&[parse(b"a")]);
        assert!(host.elapsed().replay.is_empty());
    }
}
