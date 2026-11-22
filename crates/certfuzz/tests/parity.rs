// SPDX-License-Identifier: Apache-2.0
//! Generation is a function of the seeds alone, whatever features the crate
//! is built with: the digests are the ones of `parity.golden`, which the
//! adapters workspace checks too (`certfuzz-rust`'s `parity` test).

#![cfg(feature = "ed25519")]

#[path = "support/parity.rs"]
mod parity;

#[test]
fn generated_certificates_match_the_golden_digests() {
    let (checked, golden) = parity::compare();
    assert!(
        checked > 0,
        "no configuration of this build is in the golden file"
    );
    assert!(checked <= golden);
}

/// Rewrites `parity.golden`, after an intended change to generation:
/// `cargo test -p certfuzz --all-features --test parity -- --ignored bless`.
#[test]
#[ignore = "writes tests/parity.golden"]
fn bless() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/parity.golden");
    std::fs::write(path, parity::golden_text()).expect("writes the golden file");
}
