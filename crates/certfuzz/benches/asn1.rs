// SPDX-License-Identifier: Apache-2.0
//! Benchmarks of the ASN.1 layer: building, encoding and parsing a tree
//! shaped like a certificate (about 1 KiB and 100 nodes) and a deep chain.
//! Throughput is reported in nodes, so the per-node time is the inverse of
//! the elements-per-second figure. Nothing gates on these numbers.

use std::hint::black_box;

use certfuzz::asn1::{
    Body, CivilTime, Class, EncodeLimits, Limits, Node, Tag, bit_string, collect_label_indices,
    encode, explicit, integer_bytes, integer_u64, null, octet_string, oid, parse, printable,
    sequence, set_of, utc_time, utf8,
};
use criterion::{Criterion, Throughput, criterion_group, criterion_main};

const DEEP: usize = 10_000;

fn name(country: &[u8], organization: &str, common_name: &str) -> Node {
    let attribute = |arcs: &[u64], value: Node| set_of(vec![sequence(vec![oid(arcs), value])]);
    sequence(vec![
        attribute(&[2, 5, 4, 6], printable(country)),
        attribute(&[2, 5, 4, 8], utf8("Example State")),
        attribute(&[2, 5, 4, 7], utf8("Example City")),
        attribute(&[2, 5, 4, 10], utf8(organization)),
        attribute(&[2, 5, 4, 11], utf8("Certificate Authority")),
        attribute(&[2, 5, 4, 3], utf8(common_name)),
    ])
}

fn algorithm(arcs: &[u64]) -> Node {
    sequence(vec![oid(arcs), null()])
}

fn encoded(node: &Node) -> Vec<u8> {
    encode(node, &EncodeLimits::default()).expect("within limits")
}

fn extension(arcs: &[u64], critical: bool, value: &Node) -> Node {
    let mut parts = vec![oid(arcs)];
    if critical {
        parts.push(certfuzz::asn1::boolean(true));
    }
    parts.push(octet_string(&encoded(value)));
    sequence(parts)
}

fn context(number: u32) -> Tag {
    Tag {
        class: Class::ContextSpecific,
        constructed: true,
        number,
    }
}

fn certificate() -> Node {
    let time = |year| CivilTime {
        year,
        month: 6,
        day: 1,
        hour: 12,
        minute: 30,
        second: 0,
        nanos: 0,
    };
    let rsa_key = encoded(&sequence(vec![
        integer_bytes(&[[0x00, 0xC5].as_slice(), &[0x5A; 255]].concat()),
        integer_u64(65_537),
    ]));
    let distribution_point = sequence(vec![explicit(
        context(0),
        explicit(
            context(0),
            Node::new(
                Tag {
                    class: Class::ContextSpecific,
                    constructed: false,
                    number: 6,
                },
                Body::Primitive(b"http://crl.example.test/ca.crl".to_vec()),
            ),
        ),
    )]);
    let access_description = |method: &[u64], url: &[u8]| {
        sequence(vec![
            oid(method),
            Node::new(
                Tag {
                    class: Class::ContextSpecific,
                    constructed: false,
                    number: 6,
                },
                Body::Primitive(url.to_vec()),
            ),
        ])
    };
    let general_names = sequence(vec![
        Node::new(
            Tag {
                class: Class::ContextSpecific,
                constructed: false,
                number: 2,
            },
            Body::Primitive(b"example.test".to_vec()),
        ),
        Node::new(
            Tag {
                class: Class::ContextSpecific,
                constructed: false,
                number: 2,
            },
            Body::Primitive(b"www.example.test".to_vec()),
        ),
    ]);
    let extensions = sequence(vec![
        extension(
            &[2, 5, 29, 19],
            true,
            &sequence(vec![certfuzz::asn1::boolean(true)]),
        ),
        extension(&[2, 5, 29, 15], true, &bit_string(&[0x86], 1)),
        extension(
            &[2, 5, 29, 37],
            false,
            &sequence(vec![
                oid(&[1, 3, 6, 1, 5, 5, 7, 3, 1]),
                oid(&[1, 3, 6, 1, 5, 5, 7, 3, 2]),
            ]),
        ),
        extension(&[2, 5, 29, 17], false, &general_names),
        extension(&[2, 5, 29, 14], false, &octet_string(&[0xA5; 20])),
        extension(&[2, 5, 29, 31], false, &sequence(vec![distribution_point])),
        extension(
            &[1, 3, 6, 1, 5, 5, 7, 1, 1],
            false,
            &sequence(vec![
                access_description(&[1, 3, 6, 1, 5, 5, 7, 48, 1], b"http://ocsp.example.test"),
                access_description(
                    &[1, 3, 6, 1, 5, 5, 7, 48, 2],
                    b"http://ca.example.test/ca.der",
                ),
            ]),
        ),
        extension(
            &[2, 5, 29, 32],
            false,
            &sequence(vec![sequence(vec![oid(&[2, 23, 140, 1, 2, 1])])]),
        ),
        extension(
            &[2, 5, 29, 35],
            false,
            &sequence(vec![Node::new(
                Tag {
                    class: Class::ContextSpecific,
                    constructed: false,
                    number: 0,
                },
                Body::Primitive(vec![0x5A; 20]),
            )]),
        ),
    ]);
    let tbs = sequence(vec![
        explicit(context(0), integer_u64(2)),
        integer_bytes(&[0x3B; 20]),
        algorithm(&[1, 2, 840, 113_549, 1, 1, 11]),
        name(b"US", "Example Issuer Organization", "Example Issuing CA"),
        sequence(vec![utc_time(&time(2025)), utc_time(&time(2035))]),
        name(b"US", "Example Subject Organization", "www.example.test"),
        sequence(vec![
            algorithm(&[1, 2, 840, 113_549, 1, 1, 1]),
            bit_string(&rsa_key, 0),
        ]),
        explicit(context(3), extensions),
    ]);
    sequence(vec![
        tbs,
        algorithm(&[1, 2, 840, 113_549, 1, 1, 11]),
        bit_string(&[0x30; 256], 0),
    ])
}

fn deep(depth: usize) -> Node {
    let mut node = integer_u64(1);
    for _ in 0..depth {
        node = sequence(vec![node]);
    }
    node
}

fn node_count(bytes: &[u8], limits: Limits) -> u64 {
    let parsed = parse(bytes, limits).expect("parses");
    u64::try_from(parsed.nodes().len()).expect("fits")
}

fn deep_limits() -> Limits {
    Limits {
        max_depth: DEEP + 2,
        ..Limits::default()
    }
}

fn bench_certificate(c: &mut Criterion) {
    let tree = certificate();
    let bytes = encoded(&tree);
    let nodes = node_count(&bytes, Limits::default());
    eprintln!("certificate: {} octets, {nodes} nodes", bytes.len());
    let mut group = c.benchmark_group("certificate");
    group.throughput(Throughput::Elements(nodes));
    group.bench_function("build_and_encode", |b| {
        b.iter(|| encoded(&black_box(certificate())));
    });
    group.bench_function("encode", |b| b.iter(|| encoded(black_box(&tree))));
    group.bench_function("parse", |b| {
        b.iter(|| parse(black_box(&bytes), Limits::default()).expect("parses"));
    });
    group.bench_function("parse_and_to_node", |b| {
        b.iter(|| {
            parse(black_box(&bytes), Limits::default())
                .expect("parses")
                .to_node()
        });
    });
    group.bench_function("collect_label_indices", |b| {
        b.iter(|| collect_label_indices(black_box(&tree)));
    });
    group.finish();
}

fn bench_deep(c: &mut Criterion) {
    let tree = deep(DEEP);
    let bytes = encoded(&tree);
    let nodes = node_count(&bytes, deep_limits());
    let mut group = c.benchmark_group("deep");
    group.throughput(Throughput::Elements(nodes));
    group.bench_function("build_and_encode", |b| {
        b.iter(|| encoded(&black_box(deep(DEEP))));
    });
    group.bench_function("encode", |b| b.iter(|| encoded(black_box(&tree))));
    group.bench_function("parse", |b| {
        b.iter(|| parse(black_box(&bytes), deep_limits()).expect("parses"));
    });
    group.finish();
}

criterion_group!(benches, bench_certificate, bench_deep);
criterion_main!(benches);
