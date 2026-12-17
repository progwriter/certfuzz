// SPDX-License-Identifier: Apache-2.0
//! The code of `docs/tutorial.md` (steps 1 to 5) and of `docs/test-your-library.md` (step 6), step by step. Run it with
//! `cargo run -p certfuzz --example tutorial`; `cargo test` runs it too.

use certfuzz::asn1::{DerVerdict, LabelKind, Limits, parse};
use certfuzz::diff::{Differential, Driver, Requirement};
use certfuzz::driver::InProcess;
use certfuzz::engine::{Budget, Failure, RunConfig, Tail, TestCase, run};
use certfuzz::pki::{ChainProfile, KeyKind, KeyPool, Profile, Rfc5280, Violations};
use certfuzz_adapter::{
    Adapter, CONTRACT_VERSION, Capabilities, Capability, Handshake, Op, Outcome, Reject,
    RejectClass, Request, Response, Verdict,
};

// Step 1: generate certificates and look at their labels. Under
// `Violations::Random` a third conform, a third break one rule of the
// profile and a third carry one encoding deviation.
fn step1_generate(profile: &Rfc5280, pool: &KeyPool) {
    for seed in 0..4 {
        let mut tc = TestCase::random(seed, Budget::default());
        let Ok(case) = profile.generate(&mut tc, pool) else {
            continue;
        };
        println!("step 1: seed {seed}: {} bytes of DER", case.der.len());
        if case.labels.is_empty() {
            println!("  conforming: no labels");
        }
        for (_, label) in &case.labels {
            println!(
                "  {} ({:?}) breaks {:?}",
                label.id, label.kind, label.clause
            );
        }
    }
}

// Step 2: the choices alone make the same certificate again.
fn step2_replay(profile: &Rfc5280, pool: &KeyPool) {
    let first = profile
        .generate(&mut TestCase::random(7, Budget::default()), pool)
        .expect("seed 7 generates a case");
    let mut tc = TestCase::replay(first.choices.clone(), Tail::Simplest, Budget::default());
    let again = profile
        .generate(&mut tc, pool)
        .expect("a replay generates the case");
    assert_eq!(first.der, again.der);
    println!(
        "step 2: replayed {} choices to the same DER",
        first.choices.len()
    );
}

// Step 3: read the bytes back with the tolerant reader, which reports
// encoding deviations as facts instead of failing.
fn step3_read_back(profile: &Rfc5280, pool: &KeyPool) {
    for seed in 0..200 {
        let Ok(case) = profile.generate(&mut TestCase::random(seed, Budget::default()), pool)
        else {
            continue;
        };
        let encoding = case
            .labels
            .iter()
            .any(|(_, l)| matches!(l.kind, LabelKind::BerNotDer | LabelKind::InvalidBer));
        if !encoding {
            continue;
        }
        let parsed = parse(&case.der, Limits::default()).expect("the reader frames it");
        let facts: Vec<_> = parsed
            .nodes()
            .iter()
            .flat_map(|n| &n.facts)
            .map(|l| l.id)
            .collect();
        println!(
            "step 3: seed {seed}: generated {:?}, reader saw {facts:?}, verdict {:?}",
            case.labels.iter().map(|(_, l)| l.id).collect::<Vec<_>>(),
            parsed.framing_and_universal_der_verdict()
        );
        return;
    }
}

// Step 4: a property test. The property is false on purpose ("no
// certificate is invalid BER"), so the run finds a counterexample and
// shrinks it to a simpler one that fails the same way.
fn step4_property(profile: &Rfc5280, pool: &KeyPool) {
    let cfg = RunConfig {
        seed: 1,
        max_cases: 500,
        ..RunConfig::default()
    };
    let report = run(
        &cfg,
        &|tc: &mut TestCase| profile.generate(tc, pool),
        |case| match case
            .labels
            .iter()
            .find(|(_, l)| l.kind == LabelKind::InvalidBer)
        {
            Some((_, l)) => Err(Failure {
                message: format!("invalid BER: {}", l.id),
                origin: "invalid-ber".to_owned(),
            }),
            None => Ok(()),
        },
    );
    let failed = report.failure.expect("the property is false");
    println!(
        "step 4: failed after {} cases; shrunk from {} to {} choices: {}",
        report.cases_run,
        failed.original.len(),
        failed.case.choices.len(),
        failed.message
    );
}

// Step 5: a chain with its validation context and expected result.
fn step5_chain(pool: &KeyPool) {
    let profile = ChainProfile::new(vec![KeyKind::Ed25519]).expect("ed25519 chains are allowed");
    let mut tc = TestCase::random(3, Budget::default());
    let case = profile
        .generate(&mut tc, pool)
        .expect("seed 3 generates a chain");
    println!(
        "step 5: {} certificates, leaf {}, anchors {:?}, time {:?}, expected {:?}",
        case.certs.len(),
        case.leaf,
        case.anchors,
        case.context.time,
        case.expected
    );
}

// Step 6: an adapter for your own parser. This one accepts what
// certfuzz's own reader judges DER; `lenient` accepts any SEQUENCE.
struct ToyParser {
    name: &'static str,
    lenient: bool,
}

impl Adapter for ToyParser {
    fn handshake(&self) -> Handshake {
        let mut capabilities = Capabilities::default();
        capabilities.ops.insert(Op::Parse);
        Handshake {
            contract_version: CONTRACT_VERSION,
            name: self.name.to_owned(),
            version: "0".to_owned(),
            build: String::new(),
            capabilities,
        }
    }

    fn run(&mut self, batch: &[Request<'_>], out: &mut Vec<Verdict>) {
        out.extend(batch.iter().map(|request| match request {
            Request::Parse { der } => {
                let ok = if self.lenient {
                    der.first() == Some(&0x30)
                } else {
                    parse(der, Limits::default())
                        .is_ok_and(|p| p.framing_and_universal_der_verdict() == DerVerdict::Der)
                };
                if ok {
                    Verdict::Accept(Response::Parsed(Box::default()))
                } else {
                    Verdict::Reject(Reject {
                        class: RejectClass::Encoding,
                        detail: "not DER".to_owned(),
                    })
                }
            }
            other => Verdict::Unsupported(Capability {
                op: other.op(),
                sig_alg: None,
                key_bits: None,
                feature: None,
            }),
        }));
    }
}

// The differential drives targets through `diff::Driver`; wrap the
// in-process driver, which contains panics, in one.
struct Target(InProcess<Box<dyn FnMut() -> Box<dyn Adapter>>>);

impl Driver for Target {
    fn handshake(&self) -> &Handshake {
        self.0.handshake()
    }

    fn run_gated(&mut self, batch: &[Request<'_>], req: &[Option<Requirement>]) -> Vec<Outcome> {
        self.0.run_gated(batch, req)
    }
}

fn target(name: &'static str, lenient: bool) -> Target {
    let factory: Box<dyn FnMut() -> Box<dyn Adapter>> =
        Box::new(move || Box::new(ToyParser { name, lenient }));
    Target(InProcess::new(factory).expect("the handshake is valid"))
}

fn step6_differential(profile: &Rfc5280, pool: &KeyPool) {
    let mut diff = Differential::new(vec![target("strict", false), target("lenient", true)]);
    let report = diff.run_profile(profile, pool, 0, 300);
    println!(
        "step 6: {} groups of divergences",
        report.divergences().count()
    );
    for (key, group) in report.divergences().take(3) {
        println!("  {key:?}: {} findings", group.count);
    }
}

fn main() {
    let pool = KeyPool::new(1);
    let profile = Rfc5280::new(KeyKind::Ed25519).with_violations(Violations::Random);
    step1_generate(&profile, &pool);
    step2_replay(&profile, &pool);
    step3_read_back(&profile, &pool);
    step4_property(&profile, &pool);
    step5_chain(&pool);
    step6_differential(&profile, &pool);
}

#[cfg(test)]
mod tests {
    #[test]
    fn tutorial_runs() {
        super::main();
    }
}
