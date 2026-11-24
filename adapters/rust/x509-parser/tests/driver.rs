// SPDX-License-Identifier: Apache-2.0
//! Smoke test: the x509-parser adapter parses a generated certificate through the
//! in-process driver.

use certfuzz::driver::InProcess;
use certfuzz::engine::{Budget, TestCase};
use certfuzz::pki::{KeyKind, KeyPool, Profile, Rfc5280, Violations};
use certfuzz_adapter::{Adapter, Outcome, Request, Response, Verdict};
use certfuzz_adapter_x509_parser::X509ParserAdapter;

#[test]
fn parses_a_generated_certificate_through_the_in_process_driver() {
    let pool = KeyPool::new(1);
    let profile = Rfc5280::new(KeyKind::Ed25519).with_violations(Violations::Never);
    let case = profile
        .generate(&mut TestCase::random(0, Budget::default()), &pool)
        .expect("generates");
    let mut driver = InProcess::new(|| Box::new(X509ParserAdapter) as Box<dyn Adapter>)
        .expect("the handshake is valid");
    assert_eq!(driver.handshake().name, X509ParserAdapter.handshake().name);

    let outcomes = driver.run(&[Request::Parse { der: &case.der }]);
    let [Outcome::Returned(Verdict::Accept(Response::Parsed(_)))] = outcomes.as_slice() else {
        panic!("not an accepted parse: {outcomes:?}");
    };
    assert_eq!(driver.rebuilds(), 0);
}
