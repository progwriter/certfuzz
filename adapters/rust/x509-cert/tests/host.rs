// SPDX-License-Identifier: Apache-2.0
//! Smoke test: the x509-cert adapter parses a generated certificate through the
//! in-process host.

use certfuzz::engine::{Budget, TestCase};
use certfuzz::host::InProcess;
use certfuzz::pki::{KeyKind, KeyPool, Profile, Rfc5280, Violations};
use certfuzz_adapter_x509_cert::X509CertTarget;
use certfuzz_target::{Outcome, Request, Response, Target, Verdict};

#[test]
fn parses_a_generated_certificate_through_the_in_process_host() {
    let pool = KeyPool::new(1);
    let profile = Rfc5280::new(KeyKind::Ed25519).with_violations(Violations::Never);
    let case = profile
        .generate(&mut TestCase::random(0, Budget::default()), &pool)
        .expect("generates");
    let mut host = InProcess::new(|| Box::new(X509CertTarget) as Box<dyn Target>)
        .expect("the handshake is valid");
    assert_eq!(host.handshake().name, X509CertTarget.handshake().name);

    let outcomes = host.run(&[Request::Parse { der: &case.der }]);
    let [Outcome::Returned(Verdict::Accept(Response::Parsed(_)))] = outcomes.as_slice() else {
        panic!("not an accepted parse: {outcomes:?}");
    };
    assert_eq!(host.rebuilds(), 0);
}
