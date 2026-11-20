// SPDX-License-Identifier: Apache-2.0
//! Command-line front end (feature `cli`).
//!
//! Owns `run(TargetRegistry)`, argument parsing, configuration, wiring and
//! reports, including the Duvet results report (extraction lives in xtask).
//!
//! Must not contain logic that needs tests of its own; push that into the
//! module that owns it. May use every other module.
