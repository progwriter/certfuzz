# Adapter protocol and subprocess driver

`spec/adapter-protocol.md` is the normative specification of the wire protocol between the driver and a worker process
(framing, messages, id tables, limits, versioning); `certfuzz_adapter::codec` implements it, and workers in other
languages are to be written from the text. Its tests pin every id and golden byte vector, so a change to the format
shows up as a failing test and needs a new protocol version. Version 2 adds the path operation (`Request::Path`: a
pool of certificates, the leaf, intermediates and anchors as indices, and a validation context of a time and optional
purpose, peer name, depth and policy inputs); the driver speaks 1 and 2, never sends a path to a worker of version 1
(`NotRun`) and refuses a version 1 handshake that declares one. `PathRequirements::new` computes what a path request
needs: the features its context asks for, and the algorithms of the edges, which the caller passes.

`certfuzz::driver::Subprocess` (feature `driver-subprocess`) is the driver side. It starts a worker over pipes in its
own process group (killing a worker kills what it started, also when the worker has died and a helper holds its output;
a helper that calls `setsid()` or double-forks leaves the group and escapes the kill) and applies a deadline to each
verdict (`request_timeout`; `Outcome::Timeout`, which carries the configured deadline; the worker is killed and
replaced) and a separate one to its start (`start_timeout`, the wait for its preamble and handshake, so that a slow
runtime such as a JVM does not force a long per-request deadline). It reports a crash with the exit status and the end
of stderr (`Outcome::Crash`, replayed alone on a new worker and kept in `unreproduced()` if the replay does not crash)
and bounds the worker's memory as `memory: MemoryLimit` says: `AddressSpace(bytes)` limits its address space on Linux
with `prlimit`, `Worker` leaves the limit to the worker (a JVM with `-Xmx`, which cannot start under `RLIMIT_AS`),
`None` sets none. Under `AddressSpace` or `Worker` an abort whose own stderr mentions an allocation failure is
`Outcome::Resource`, and so is a SIGKILL the driver did not send under any of them (a request's own stderr is what
follows the stderr marker a worker writes before each frame, spec section 9). It also limits core dumps (off unless
`core_dumps`: `RLIMIT_CORE` 0 and the last argument `--no-core-dumps`, on which the worker makes itself not dumpable,
since a `core_pattern` that pipes to systemd-coredump ignores `RLIMIT_CORE`). It treats a broken frame, a frame nobody
asked for, a wrong verdict index, a changed handshake or, on a version 1 session, a verdict that uses what version 2
added as a `Violation`. A worker that cannot be restarted, more than `max_restarts` restarts in one run, a request that
does not fit `max_frame`, a path request on a version 1 session and a path request the contract does not allow (an index
outside its pool, two equal certificates in it, an invalid peer name; the in-process driver refuses the same) give
`Outcome::NotRun`, a problem of the driver or its caller that reports count and never group. The feature also builds
`cf-test-worker` (`crates/certfuzz/tests/bin/worker.rs`), the misbehaving worker of `tests/subprocess.rs`.
