// SPDX-License-Identifier: Apache-2.0
//! Feature unification in this workspace turns on every key family of
//! `certfuzz` together with the stacks' own dependencies. Generation must not
//! notice: the certificates are the ones the core workspace's `parity` test
//! pins in the same golden file.

#[expect(
    dead_code,
    reason = "the core test uses `golden_text` to bless the file"
)]
#[path = "../../../../crates/certfuzz/tests/support/parity.rs"]
mod parity;

#[test]
fn generation_here_reproduces_the_core_workspaces_golden_digests() {
    let (checked, golden) = parity::compare();
    assert_eq!(checked, golden, "this build has every key family");
}
