//! XUDP datagram framing: the per-datagram encode every server downlink path
//! (direct, NXR and Handoff native UDP) and the client uplink run, plus the
//! matching decode.
//!
//! Output storage is reused across iterations, as the production callers
//! reuse theirs, so the measurement isolates the codec's own cost.

use std::{hint::black_box, net::Ipv4Addr};

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use rust_reality::protocol::vless::{
    Address, Destination, XUDP_MAX_PAYLOAD_LEN, decode_xudp_packet, encode_xudp_packet,
};

fn cases() -> Vec<(&'static str, Destination, usize)> {
    let ipv4 = Destination::new(Address::Ipv4(Ipv4Addr::new(192, 0, 2, 1)), 443);
    let domain = Destination::new(Address::Domain("dns.example.com".to_owned()), 53);
    vec![
        ("ipv4", ipv4.clone(), 64),
        ("ipv4", ipv4.clone(), 1_200),
        ("ipv4", ipv4, XUDP_MAX_PAYLOAD_LEN),
        ("domain", domain, 1_200),
    ]
}

fn xudp_codec_benchmarks(criterion: &mut Criterion) {
    let mut output = Vec::with_capacity(XUDP_MAX_PAYLOAD_LEN + 1_024);

    let mut group = criterion.benchmark_group("xudp/encode_keep_rewrite");
    for (name, destination, length) in cases() {
        let payload = vec![0x5a; length];
        group.throughput(Throughput::Bytes(length as u64));
        group.bench_function(BenchmarkId::new(name, length), |bencher| {
            bencher.iter(|| {
                output.clear();
                encode_xudp_packet(
                    black_box(&destination),
                    black_box(&payload),
                    false,
                    None,
                    true,
                    &mut output,
                )
                .expect("benchmark datagram must encode");
                black_box(output.as_slice());
            });
        });
    }
    group.finish();

    let mut group = criterion.benchmark_group("xudp/decode_keep_rewrite");
    for (name, destination, length) in cases() {
        let payload = vec![0x5a; length];
        let mut wire = Vec::new();
        encode_xudp_packet(&destination, &payload, false, None, true, &mut wire)
            .expect("benchmark datagram must encode");
        group.throughput(Throughput::Bytes(length as u64));
        group.bench_function(BenchmarkId::new(name, length), |bencher| {
            bencher.iter(|| {
                let decoded =
                    decode_xudp_packet(black_box(&wire)).expect("benchmark datagram must decode");
                black_box(decoded);
            });
        });
    }
    group.finish();
}

criterion_group!(benches, xudp_codec_benchmarks);
criterion_main!(benches);
