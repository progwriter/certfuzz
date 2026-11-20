// SPDX-License-Identifier: Apache-2.0
//! Target transports.
//!
//! Owns implementations of `certfuzz_target::Target`: the forked C-ABI
//! worker with crash and hang isolation and shared-memory coverage map, and
//! the subprocess driver. Any `unsafe` lives in small `ffi`/`shm`
//! submodules.
//!
//! Must not contain oracle logic. May use `certfuzz_target` only; `diff`
//! and the shrinker never depend on this module.
