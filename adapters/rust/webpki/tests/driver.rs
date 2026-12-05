// SPDX-License-Identifier: Apache-2.0
//! Smoke test: the webpki adapter parses a generated certificate through the
//! in-process driver.

use certfuzz::driver::InProcess;
use certfuzz::engine::{Budget, TestCase};
use certfuzz::pki::{KeyKind, KeyPool, Profile, Rfc5280, Violations};
use certfuzz_adapter::{Adapter, Outcome, Request, Response, Verdict};
use certfuzz_adapter_webpki::WebpkiAdapter;

#[test]
fn parses_a_generated_certificate_through_the_in_process_driver() {
    let pool = KeyPool::new(1);
    let profile = Rfc5280::new(KeyKind::Ed25519).with_violations(Violations::Never);
    // The first case the adapter accepts when it is run directly (webpki
    // rejects the conforming cases with a critical policy extension), so
    // that what is tested is the driver.
    let case = (0..200)
        .map(|seed| {
            profile
                .generate(&mut TestCase::random(seed, Budget::default()), &pool)
                .expect("generates")
        })
        .find(|case| {
            let mut out = Vec::new();
            WebpkiAdapter.run(&[Request::Parse { der: &case.der }], &mut out);
            matches!(out.as_slice(), [Verdict::Accept(_)])
        })
        .expect("no case webpki accepts in 200 seeds");
    let mut driver = InProcess::new(|| Box::new(WebpkiAdapter) as Box<dyn Adapter>)
        .expect("the handshake is valid");
    assert_eq!(driver.handshake().name, WebpkiAdapter.handshake().name);

    let outcomes = driver.run(&[Request::Parse { der: &case.der }]);
    let [Outcome::Returned(Verdict::Accept(Response::Parsed(_)))] = outcomes.as_slice() else {
        panic!("not an accepted parse: {outcomes:?}");
    };
    assert_eq!(driver.rebuilds(), 0);
}
