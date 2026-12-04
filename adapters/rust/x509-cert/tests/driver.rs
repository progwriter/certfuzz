// SPDX-License-Identifier: Apache-2.0
//! Smoke test: the x509-cert adapter parses a generated certificate through the
//! in-process driver.

mod common;

use certfuzz::driver::InProcess;
use certfuzz::engine::{Budget, TestCase};
use certfuzz::pki::{KeyKind, KeyPool, Profile, Rfc5280, Violations};
use certfuzz_adapter::{Adapter, Outcome, Request, Response, Verdict};
use certfuzz_adapter_x509_cert::X509CertAdapter;

#[test]
fn parses_a_generated_certificate_through_the_in_process_driver() {
    let pool = KeyPool::new(1);
    let profile = Rfc5280::new(KeyKind::Ed25519).with_violations(Violations::Never);
    // The first case without the conforming forms x509-cert cannot read
    // (`common::unreadable`).
    let case = (0..200)
        .map(|seed| {
            profile
                .generate(&mut TestCase::random(seed, Budget::default()), &pool)
                .expect("generates")
        })
        .find(|case| common::unreadable(&case.der).is_none())
        .expect("a readable case in seeds 0 to 199");
    let mut driver = InProcess::new(|| Box::new(X509CertAdapter) as Box<dyn Adapter>)
        .expect("the handshake is valid");
    assert_eq!(driver.handshake().name, X509CertAdapter.handshake().name);

    let outcomes = driver.run(&[Request::Parse { der: &case.der }]);
    let [Outcome::Returned(Verdict::Accept(Response::Parsed(_)))] = outcomes.as_slice() else {
        panic!("not an accepted parse: {outcomes:?}");
    };
    assert_eq!(driver.rebuilds(), 0);
}
