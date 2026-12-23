use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::{Duration, Instant},
};

use super::super::{HandoffLandingKeys, HandoffPsk, HandoffReplayCache};
use super::*;
use crate::crypto::StaticX25519Key;

const PSK: [u8; 32] = [0x21; 32];
const SECRET: [u8; 32] = [0x42; 32];
const USER: [u8; 16] = [0x07; 16];
const NOW: u64 = 1_800_000_000;

fn keys() -> HandoffLandingKeys {
    HandoffLandingKeys::single(HandoffPsk::new(PSK), StaticX25519Key::new(&SECRET))
}

fn replay() -> HandoffReplayCache {
    HandoffReplayCache::new(64, Duration::from_secs(61)).expect("cache")
}

fn pair() -> (UdpChannel, UdpChannel, Vec<u8>) {
    let public = StaticX25519Key::new(&SECRET).public_key();
    let mut open = Vec::new();
    let line = seal_open(&HandoffPsk::new(PSK), &public, USER, NOW, &mut open).expect("seal");
    let (opened, landing) = accept_open(&open, &keys(), &replay(), NOW, 30).expect("accept");
    assert_eq!(opened.user_id, USER);
    assert_eq!(opened.session_id, line.session_id());
    (line, landing, open)
}

#[test]
fn open_round_trip_derives_matching_direction_keys() {
    let (mut line, mut landing, open) = pair();
    assert_eq!(open.len(), OPEN_LEN);
    let mut wire = Vec::new();
    let mut plain = Vec::new();
    line.seal(PacketType::Data, b"uplink", &mut wire)
        .expect("seal");
    assert_eq!(landing.open(&wire, &mut plain), Ok(PacketType::Data));
    assert_eq!(plain, b"uplink");
    landing
        .seal(PacketType::Data, b"downlink", &mut wire)
        .expect("seal");
    assert_eq!(line.open(&wire, &mut plain), Ok(PacketType::Data));
    assert_eq!(plain, b"downlink");
    // A direction key never opens its own direction (reflection fails).
    line.seal(PacketType::Data, b"x", &mut wire).expect("seal");
    assert_eq!(
        line.open(&wire, &mut plain),
        Err(UdpPacketError::Authentication)
    );
}

#[test]
fn open_rejects_wrong_psk_wrong_key_replay_time_and_tamper() {
    let public = StaticX25519Key::new(&SECRET).public_key();
    let mut open = Vec::new();
    seal_open(&HandoffPsk::new([0x99; 32]), &public, USER, NOW, &mut open).expect("seal");
    assert_eq!(
        accept_open(&open, &keys(), &replay(), NOW, 30).unwrap_err(),
        UdpPacketError::Authentication
    );
    let other = StaticX25519Key::new(&[0x55; 32]).public_key();
    seal_open(&HandoffPsk::new(PSK), &other, USER, NOW, &mut open).expect("seal");
    assert_eq!(
        accept_open(&open, &keys(), &replay(), NOW, 30).unwrap_err(),
        UdpPacketError::Authentication
    );
    seal_open(&HandoffPsk::new(PSK), &public, USER, NOW, &mut open).expect("seal");
    let cache = replay();
    accept_open(&open, &keys(), &cache, NOW, 30).expect("first");
    assert_eq!(
        accept_open(&open, &keys(), &cache, NOW, 30).unwrap_err(),
        UdpPacketError::Replay
    );
    assert_eq!(
        accept_open(&open, &keys(), &replay(), NOW + 31, 30).unwrap_err(),
        UdpPacketError::TimeWindow
    );
    for index in 0..open.len() {
        let mut tampered = open.clone();
        tampered[index] ^= 0x01;
        assert!(
            accept_open(&tampered, &keys(), &replay(), NOW, 30).is_err(),
            "tampering byte {index} must fail"
        );
    }
    assert_eq!(
        accept_open(&open[..OPEN_LEN - 1], &keys(), &replay(), NOW, 30).unwrap_err(),
        UdpPacketError::Length
    );
}

#[test]
fn forged_open_without_psk_never_burns_replay_capacity() {
    // A one-slot cache: if a forged OPEN reserved its nonce, the genuine
    // OPEN below would be refused as capacity-exhausted.
    let cache = HandoffReplayCache::new(1, Duration::from_secs(61)).expect("cache");
    let public = StaticX25519Key::new(&SECRET).public_key();
    let mut forged = Vec::new();
    for attempt in 0..32_u8 {
        seal_open(
            &HandoffPsk::new([attempt; 32]),
            &public,
            USER,
            NOW,
            &mut forged,
        )
        .expect("seal");
        assert_eq!(
            accept_open(&forged, &keys(), &cache, NOW, 30).unwrap_err(),
            UdpPacketError::Authentication
        );
    }
    // Random bytes with a valid header shape are rejected the same way.
    let mut noise = forged.clone();
    for (index, byte) in noise.iter_mut().enumerate().skip(HEADER_LEN + 8) {
        *byte = u8::try_from(index % 251).expect("small");
    }
    assert_eq!(
        accept_open(&noise, &keys(), &cache, NOW, 30).unwrap_err(),
        UdpPacketError::Authentication
    );
    let mut genuine = Vec::new();
    seal_open(&HandoffPsk::new(PSK), &public, USER, NOW, &mut genuine).expect("seal");
    accept_open(&genuine, &keys(), &cache, NOW, 30).expect("genuine OPEN keeps its slot");
}

#[test]
fn open_accepts_rotation_candidates() {
    let rotated = HandoffLandingKeys::with_previous(
        HandoffPsk::new([0x77; 32]),
        vec![HandoffPsk::new(PSK)],
        StaticX25519Key::new(&[0x78; 32]),
        vec![StaticX25519Key::new(&SECRET)],
    )
    .expect("bounded");
    let public = StaticX25519Key::new(&SECRET).public_key();
    let mut open = Vec::new();
    seal_open(&HandoffPsk::new(PSK), &public, USER, NOW, &mut open).expect("seal");
    accept_open(&open, &rotated, &replay(), NOW, 30).expect("retired pair accepted");
}

#[test]
fn data_replay_reorder_tamper_and_foreign_session() {
    let (mut line, mut landing, _) = pair();
    let mut wires = Vec::new();
    for index in 0..8_u8 {
        let mut wire = Vec::new();
        line.seal(PacketType::Data, &[index], &mut wire)
            .expect("seal");
        wires.push(wire);
    }
    let mut plain = Vec::new();
    // Reordered delivery inside the window is accepted exactly once.
    for index in [3, 1, 7, 0, 2, 6, 5, 4] {
        assert_eq!(
            landing.open(&wires[index], &mut plain),
            Ok(PacketType::Data)
        );
        assert_eq!(plain, [u8::try_from(index).expect("small")]);
        assert_eq!(
            landing.open(&wires[index], &mut plain),
            Err(UdpPacketError::Replay)
        );
    }
    let mut tampered = wires[0].clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(landing.open(&tampered, &mut plain).is_err());
    // A forgery with a fresh counter must not advance the window.
    let mut forged = wires[7].clone();
    forged[HEADER_LEN - 1] = 0xff;
    assert_eq!(
        landing.open(&forged, &mut plain),
        Err(UdpPacketError::Authentication)
    );
    let mut next = Vec::new();
    line.seal(PacketType::Data, b"n", &mut next).expect("seal");
    assert_eq!(landing.open(&next, &mut plain), Ok(PacketType::Data));
    let (mut other_line, _, _) = pair();
    other_line
        .seal(PacketType::Data, b"z", &mut next)
        .expect("seal");
    assert_eq!(
        landing.open(&next, &mut plain),
        Err(UdpPacketError::Session)
    );
}

#[test]
fn replay_window_rejects_too_old_and_zero() {
    let mut window = ReplayWindow::new();
    assert!(!window.check(0));
    assert!(window.commit(1));
    assert!(window.commit(REPLAY_WINDOW_BITS + 10));
    assert!(!window.check(1), "older than the window");
    assert!(window.check(11));
    assert!(window.commit(11));
    assert!(!window.commit(11));
    assert!(window.commit(u64::MAX - 1));
    assert!(!window.check(REPLAY_WINDOW_BITS + 10));
}

#[test]
fn probe_padding_produces_exact_sizes() {
    let (mut line, mut landing, _) = pair();
    let mut wire = Vec::new();
    let mut plain = Vec::new();
    for size in [64, BASE_PLPMTU, 1472, 8000] {
        line.seal_padded(PacketType::Probe, &7_u32.to_be_bytes(), size, &mut wire)
            .expect("seal");
        assert_eq!(wire.len(), size);
        assert_eq!(landing.open(&wire, &mut plain), Ok(PacketType::Probe));
        assert_eq!(&plain[..4], &7_u32.to_be_bytes());
    }
}

#[test]
fn data_plaintext_round_trips_ipv4_ipv6_and_rejects_bad_addresses() {
    let mut out = Vec::new();
    for address in [
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 53),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 443),
    ] {
        encode_data_plaintext(address, b"payload", &mut out).expect("encode");
        let (decoded, payload) = decode_data(&out).expect("decode");
        assert_eq!(decoded, DataAddress::Ip(address));
        assert_eq!(payload, b"payload");
    }
    assert_eq!(
        encode_data_plaintext(
            "1.2.3.4:0".parse::<SocketAddr>().expect("addr"),
            b"",
            &mut out
        ),
        Err(UdpPacketError::Address)
    );
    assert_eq!(
        encode_data_plaintext(
            "0.0.0.0:53".parse::<SocketAddr>().expect("addr"),
            b"",
            &mut out
        ),
        Err(UdpPacketError::Address)
    );
    let big = vec![0_u8; MAX_UDP_PAYLOAD_LEN + 1];
    assert_eq!(
        encode_data_plaintext(
            "1.2.3.4:53".parse::<SocketAddr>().expect("addr"),
            &big,
            &mut out
        ),
        Err(UdpPacketError::Length)
    );
    assert_eq!(decode_data(&[9, 1, 2]), Err(UdpPacketError::Address));
    assert_eq!(decode_data(&[4, 1, 2]), Err(UdpPacketError::Length));
}

#[test]
fn data_addresses_keep_numeric_wire_bytes_and_borrow_names() {
    use crate::protocol::vless::{Address, Destination};

    let mut plain = Vec::with_capacity(MAX_DATA_PLAINTEXT_LEN);
    for literal in ["192.0.2.1", "2001:db8::1"] {
        let ip: IpAddr = literal.parse().unwrap();
        let destination = Destination::new(Address::Domain(literal.to_owned()), 443);
        let mut expected = match ip {
            IpAddr::V4(ip) => [b"\x04".as_slice(), &ip.octets()].concat(),
            IpAddr::V6(ip) => [b"\x06".as_slice(), &ip.octets()].concat(),
        };
        expected.extend_from_slice(b"\x01\xbbtest");
        let counts = allocation_counter::measure(|| {
            encode_data_plaintext(&destination, b"test", &mut plain).unwrap();
            assert_eq!(plain, expected);
            assert_eq!(
                decode_data(&plain).unwrap(),
                (
                    DataAddress::Ip(SocketAddr::new(ip, 443)),
                    b"test".as_slice()
                )
            );
        });
        assert_eq!(counts.count_total, 0);
    }

    let domain = DataAddress::Domain("dns.test", 53);
    encode_data_plaintext(domain, b"query", &mut plain).unwrap();
    assert_eq!(plain, b"\x02\x08dns.test\x00\x35query");
    let (decoded, payload) = decode_data(&plain).unwrap();
    assert_eq!(decoded, domain);
    assert_eq!(payload, b"query");
    let DataAddress::Domain(name, _) = decoded else {
        unreachable!()
    };
    assert_eq!(name.as_ptr(), plain[2..].as_ptr());
}

#[test]
fn domain_data_rejects_invalid_host_port_length_and_payload_in_both_directions() {
    let mut plain = Vec::new();
    for (name, port) in [
        ("", 53),
        (".", 53),
        (".test", 53),
        ("a..b", 53),
        ("a\0b", 53),
        ("a/b", 53),
        ("-bad", 53),
        ("bad-", 53),
        ("dns.test", 0),
        ("0.0.0.0", 53),
        ("::1", 53),
        (&"x".repeat(64), 53),
        (&format!("{}{}", "a.".repeat(126), "ab"), 53),
    ] {
        assert_eq!(
            encode_data_plaintext(DataAddress::Domain(name, port), b"x", &mut plain),
            Err(UdpPacketError::Address)
        );
        let mut raw = vec![2, u8::try_from(name.len()).unwrap()];
        raw.extend_from_slice(name.as_bytes());
        raw.extend_from_slice(&port.to_be_bytes());
        assert_eq!(decode_data(&raw), Err(UdpPacketError::Address));
    }
    assert_eq!(
        decode_data(&[2, 1, 0xff, 0, 53]),
        Err(UdpPacketError::Address)
    );
    for truncated in [&[2][..], &[2, 2, b'x'], &[2, 1, b'x', 0]] {
        assert_eq!(decode_data(truncated), Err(UdpPacketError::Length));
    }
    let domain = DataAddress::Domain("dns.test.", 53);
    let large = vec![0; MAX_UDP_PAYLOAD_LEN + 1];
    assert_eq!(
        encode_data_plaintext(domain, &large, &mut plain),
        Err(UdpPacketError::Length)
    );
    encode_data_plaintext(domain, &[], &mut plain).unwrap();
    plain.extend_from_slice(&large);
    assert_eq!(decode_data(&plain), Err(UdpPacketError::Length));
}

#[test]
fn maximum_domain_and_payload_survive_authenticated_fragments_at_the_mtu_floor() {
    let name = format!("{}a", "a.".repeat(126));
    let address = DataAddress::Domain(&name, 443);
    let payload = vec![0x5a; MAX_UDP_PAYLOAD_LEN];
    let mut plain = Vec::new();
    encode_data_plaintext(address, &payload, &mut plain).unwrap();
    assert_eq!(plain.len(), MAX_DATA_PLAINTEXT_LEN);
    let chunk = MIN_PLPMTU - HEADER_LEN - TAG_LEN - FRAG_HEADER_LEN;
    let fragments = split_fragments(7, &plain, chunk).unwrap();
    assert_eq!(MIN_PLPMTU, 512);
    assert_eq!(fragments.len(), 17);
    assert_eq!(fragments.len(), MAX_FRAGMENTS);
    let (mut line, mut landing, _) = pair();
    let mut reassembler = Reassembler::new(ReassemblyLimits::default());
    let now = Instant::now();
    let mut whole = None;
    let mut wire = Vec::new();
    for fragment in fragments.iter().rev() {
        line.seal(PacketType::Frag, fragment, &mut wire).unwrap();
        assert!(wire.len() <= MIN_PLPMTU);
        assert_eq!(landing.open(&wire, &mut plain), Ok(PacketType::Frag));
        assert!(whole.is_none());
        whole = reassembler.insert(&plain, now).unwrap();
    }
    assert_eq!(
        decode_data(&whole.unwrap()).unwrap(),
        (address, payload.as_slice())
    );
    assert_eq!(reassembler.buffered_bytes(), 0);
}

#[test]
fn decode_data_rejects_port_zero_and_unspecified_destinations() {
    // A decoded DATA destination steers LANDING egress, so the decoder must
    // fail closed on its own rather than rely on the peer's encoder.
    let mut v4_port_zero = vec![4_u8, 1, 2, 3, 4];
    v4_port_zero.extend_from_slice(&0_u16.to_be_bytes());
    let mut v4_unspecified = vec![4_u8, 0, 0, 0, 0];
    v4_unspecified.extend_from_slice(&53_u16.to_be_bytes());
    let mut v6_unspecified = vec![6_u8];
    v6_unspecified.extend_from_slice(&Ipv6Addr::UNSPECIFIED.octets());
    v6_unspecified.extend_from_slice(&53_u16.to_be_bytes());
    for plaintext in [v4_port_zero, v4_unspecified, v6_unspecified] {
        assert_eq!(decode_data(&plaintext), Err(UdpPacketError::Address));
    }
}

#[test]
fn open_time_window_is_symmetric_and_inclusive() {
    let public = StaticX25519Key::new(&SECRET).public_key();
    let mut open = Vec::new();
    seal_open(&HandoffPsk::new(PSK), &public, USER, NOW, &mut open).expect("seal");
    for now in [NOW - 30, NOW + 30] {
        accept_open(&open, &keys(), &replay(), now, 30).expect("open at the window bound");
    }
    for now in [NOW - 31, NOW + 31] {
        assert_eq!(
            accept_open(&open, &keys(), &replay(), now, 30).unwrap_err(),
            UdpPacketError::TimeWindow,
            "an open dated {} s from now must be rejected",
            NOW.abs_diff(now)
        );
    }
}

#[test]
fn fragments_reassemble_out_of_order_and_respect_bounds() {
    let plaintext: Vec<u8> = (0..MAX_DATA_PLAINTEXT_LEN)
        .map(|index| u8::try_from(index % 251).expect("byte"))
        .collect();
    let fragments = split_fragments(9, &plaintext, 1000).expect("split");
    assert_eq!(fragments.len(), MAX_DATA_PLAINTEXT_LEN.div_ceil(1000));
    let now = Instant::now();
    let mut reassembler = Reassembler::new(ReassemblyLimits::default());
    let mut order: Vec<usize> = (0..fragments.len()).rev().collect();
    order.swap(0, 3);
    let mut result = None;
    for index in order {
        if let Some(whole) = reassembler.insert(&fragments[index], now).expect("insert") {
            result = Some(whole);
        }
    }
    assert_eq!(result.expect("complete"), plaintext);
    assert_eq!(reassembler.buffered_bytes(), 0);
    assert!(
        split_fragments(1, &plaintext, 100).is_err(),
        "too many fragments"
    );
    assert!(split_fragments(1, &[], 100).is_err());
}

#[test]
fn reassembly_times_out_evicts_and_caps_memory() {
    let limits = ReassemblyLimits {
        max_groups: 2,
        max_bytes: 3000,
        timeout: Duration::from_millis(100),
    };
    let now = Instant::now();
    let mut reassembler = Reassembler::new(limits);
    let a = split_fragments(1, &[1; 2000], 1000).expect("split");
    let b = split_fragments(2, &[2; 2000], 1000).expect("split");
    let c = split_fragments(3, &[3; 2000], 1000).expect("split");
    assert_eq!(reassembler.insert(&a[0], now).expect("a0"), None);
    assert_eq!(reassembler.insert(&b[0], now).expect("b0"), None);
    // A third group evicts the oldest; byte cap evicts too.
    assert_eq!(reassembler.insert(&c[0], now).expect("c0"), None);
    assert!(reassembler.pending_groups() <= 2);
    assert!(reassembler.buffered_bytes() <= 3000);
    assert!(reassembler.dropped_groups() >= 1);
    // Timeout: the late fragment of an expired group never completes it.
    let later = now + Duration::from_millis(150);
    assert_eq!(reassembler.insert(&c[1], later).expect("c1"), None);
    assert_eq!(reassembler.pending_groups(), 1);
    // Inconsistent count discards the group.
    let mut lying = c[0].clone();
    lying[5] = 3;
    assert_eq!(reassembler.insert(&lying, later).expect("lie"), None);
    assert!(reassembler.insert(&[0, 0, 0, 1, 5, 2, 0], later).is_err());
    assert!(reassembler.insert(&[0, 0, 0, 1, 0, 1, 0], later).is_err());
}

/// Simulated path: probes at or below `path` are acknowledged.
fn run_search(prober: &mut PmtuProber, path: usize, start: Instant, steps: u32) -> Instant {
    let mut now = start;
    for _ in 0..steps {
        if let Some(probe) = prober.poll(now)
            && probe.size <= path
        {
            prober.on_probe_ack(probe.id, probe.size, now);
        }
        now += Duration::from_millis(250);
    }
    now
}

#[test]
fn blocked_probe_keeps_deadline_without_counting_path_loss() {
    let mut now = Instant::now();
    let timers = PmtuTimers::default();
    let mut prober = PmtuProber::discover(1472, timers, now);
    let first = prober.poll(now).unwrap();
    for _ in 0..=timers.max_probes {
        prober.on_probe_blocked(first.id);
        prober.on_probe_ack(first.id, first.size, now);
        assert!(prober.poll(now).is_none());
        now += timers.probe_timeout;
        assert_eq!(prober.poll(now), Some(first));
    }
    assert_eq!(prober.black_holes(), 0);
    // This attempt went out, but its retry was blocked. A late ACK for
    // the successful attempt must still let the search continue.
    now += timers.probe_timeout;
    assert_eq!(prober.poll(now), Some(first));
    prober.on_probe_blocked(first.id);
    prober.on_probe_ack(first.id, first.size, now);
    assert!(prober.poll(now).unwrap().size > first.size);
}

#[test]
fn pmtu_search_converges_to_path_limit() {
    let start = Instant::now();
    let mut prober = PmtuProber::discover(1472, PmtuTimers::default(), start);
    assert_eq!(prober.plpmtu(), BASE_PLPMTU);
    run_search(&mut prober, 1400, start, 200);
    assert!(prober.search_complete());
    assert!(prober.plpmtu() <= 1400);
    assert!(prober.plpmtu() > 1400 - 16, "plpmtu {}", prober.plpmtu());
}

#[test]
fn pmtu_detects_black_hole_and_researches() {
    let start = Instant::now();
    let timers = PmtuTimers {
        confirm_interval: Duration::from_secs(2),
        ..PmtuTimers::default()
    };
    let mut prober = PmtuProber::discover(1472, timers, start);
    let now = run_search(&mut prober, 1472, start, 200);
    assert!(prober.plpmtu() > 1450);
    // The path shrinks silently (no ICMP): confirmation probes are lost.
    let now = run_search(&mut prober, 1300, now, 400);
    assert_eq!(prober.black_holes(), 1);
    assert!(prober.plpmtu() <= 1300 && prober.plpmtu() >= BASE_PLPMTU);
    // A base black hole drops to the floor, then searches up to the path.
    run_search(&mut prober, 600, now, 400);
    assert!(prober.black_holes() >= 2);
    assert!((MIN_PLPMTU..=600).contains(&prober.plpmtu()));
}

#[test]
fn pmtu_validates_base_first_and_finds_a_path_below_it_quickly() {
    let start = Instant::now();
    let mut prober = PmtuProber::discover(1472, PmtuTimers::default(), start);
    // The very first probe confirms the starting size.
    assert_eq!(
        prober.poll(start).map(|probe| probe.size),
        Some(BASE_PLPMTU)
    );
    // Path silently drops everything above 1000 bytes from the start:
    // three lost base probes (3 s) fall back to the floor.
    let now = run_search(&mut prober, 1000, start, 14);
    assert_eq!(prober.black_holes(), 1);
    assert!(prober.plpmtu() < 1000);
    // The search then climbs to just under the silent limit.
    run_search(&mut prober, 1000, now, 120);
    assert!(prober.search_complete());
    assert!(
        (1000 - 16..=1000).contains(&prober.plpmtu()),
        "plpmtu {}",
        prober.plpmtu()
    );
}

#[test]
fn pmtu_kernel_feedback_lowers_and_raise_recovers() {
    let start = Instant::now();
    let timers = PmtuTimers {
        raise_interval: Duration::from_secs(5),
        ..PmtuTimers::default()
    };
    let mut prober = PmtuProber::discover(1472, timers, start);
    let now = run_search(&mut prober, 1472, start, 200);
    prober.on_send_too_big(prober.plpmtu(), Some(1252));
    assert_eq!(prober.plpmtu(), 1252);
    assert_eq!(prober.ceiling(), 1252);
    // The path grows back mid-session: the raise timer finds it.
    run_search(&mut prober, 1472, now, 400);
    assert!(prober.plpmtu() > 1450, "plpmtu {}", prober.plpmtu());
    // Interface below the base.
    let mut small = PmtuProber::discover(plpmtu_from_ip_mtu(1000, false), timers, start);
    assert_eq!(small.plpmtu(), 972);
    run_search(&mut small, 972, start, 50);
    assert_eq!(small.plpmtu(), 972);
}

#[test]
fn pmtu_fixed_never_probes() {
    let now = Instant::now();
    let mut prober = PmtuProber::fixed(1400, now);
    assert_eq!(prober.poll(now + Duration::from_secs(3600)), None);
    assert_eq!(prober.plpmtu(), 1400);
    assert_eq!(plpmtu_from_ip_mtu(1280, true), 1232);
    assert_eq!(plpmtu_from_ip_mtu(100, true), MIN_PLPMTU);
}

/// Builds one FRAG plaintext: `id`, `index`, `count`, then `chunk`.
fn frag(id: u32, index: u8, count: u8, chunk: &[u8]) -> Vec<u8> {
    let mut fragment = id.to_be_bytes().to_vec();
    fragment.extend_from_slice(&[index, count]);
    fragment.extend_from_slice(chunk);
    fragment
}

#[test]
fn reassembly_rejects_out_of_range_index_and_empty_chunks() {
    let now = Instant::now();
    let mut reassembler = Reassembler::new(ReassemblyLimits::default());
    // index == count would address past the group's chunk slots.
    assert!(reassembler.insert(&frag(1, 2, 2, &[0xaa]), now).is_err());
    // More fragments than MAX_FRAGMENTS is a malformed header.
    let too_many = u8::try_from(MAX_FRAGMENTS + 1).expect("fits");
    assert!(
        reassembler
            .insert(&frag(1, 0, too_many, &[0xaa]), now)
            .is_err()
    );
    // A header with no chunk carries nothing to reassemble.
    assert!(reassembler.insert(&frag(1, 0, 2, &[]), now).is_err());
    assert_eq!(reassembler.pending_groups(), 0);
    assert_eq!(reassembler.buffered_bytes(), 0);
}

#[test]
fn reassembly_never_yields_more_than_one_data_plaintext() {
    let now = Instant::now();
    let mut reassembler = Reassembler::new(ReassemblyLimits::default());
    let first = MAX_DATA_PLAINTEXT_LEN / 2;
    let second = MAX_DATA_PLAINTEXT_LEN - first + 1;
    assert_eq!(
        reassembler
            .insert(&frag(7, 0, 2, &vec![1; first]), now)
            .expect("first half"),
        None
    );
    assert_eq!(
        reassembler
            .insert(&frag(7, 1, 2, &vec![2; second]), now)
            .expect("oversized group is dropped, not reported"),
        None,
        "a group one byte over MAX_DATA_PLAINTEXT_LEN must never complete"
    );
    assert_eq!(reassembler.pending_groups(), 0);
    assert_eq!(reassembler.buffered_bytes(), 0);
    assert_eq!(reassembler.dropped_groups(), 1);
}

#[test]
fn reassembly_byte_cap_is_exact_and_evicts_only_other_groups() {
    let limits = ReassemblyLimits {
        max_groups: 4,
        max_bytes: 2500,
        timeout: Duration::from_secs(10),
    };
    let start = Instant::now();
    let mut reassembler = Reassembler::new(limits);
    // A single chunk larger than the whole budget is rejected outright.
    assert!(
        reassembler
            .insert(&frag(9, 0, 2, &[9; 2501]), start)
            .is_err()
    );

    // Exactly at the cap fits without eviction.
    assert_eq!(
        reassembler
            .insert(&frag(1, 0, 2, &[1; 1000]), start)
            .expect("a0"),
        None
    );
    let later = start + Duration::from_millis(1);
    assert_eq!(
        reassembler
            .insert(&frag(2, 0, 2, &[2; 1500]), later)
            .expect("b0"),
        None
    );
    assert_eq!(reassembler.buffered_bytes(), 2500);
    assert_eq!(reassembler.dropped_groups(), 0);

    // Completing group 1 needs room; the oldest *other* group (2) is evicted,
    // never the group being completed.
    let whole = reassembler
        .insert(&frag(1, 1, 2, &[1; 1000]), later)
        .expect("a1")
        .expect("group 1 completes after evicting group 2");
    assert_eq!(whole, vec![1; 2000]);
    assert_eq!(reassembler.dropped_groups(), 1);
    assert_eq!(reassembler.pending_groups(), 0);
    assert_eq!(reassembler.buffered_bytes(), 0);

    // One byte over the cap evicts exactly one older group.
    assert_eq!(
        reassembler
            .insert(&frag(3, 0, 2, &[3; 1000]), later)
            .expect("c0"),
        None
    );
    assert_eq!(
        reassembler
            .insert(&frag(4, 0, 2, &[4; 1501]), later)
            .expect("d0"),
        None
    );
    assert_eq!(reassembler.pending_groups(), 1);
    assert_eq!(reassembler.buffered_bytes(), 1501);
    assert_eq!(reassembler.dropped_groups(), 2);
}

#[test]
fn reassembly_group_limit_evicts_the_oldest_group() {
    let limits = ReassemblyLimits {
        max_groups: 2,
        max_bytes: 100_000,
        timeout: Duration::from_secs(10),
    };
    let start = Instant::now();
    let mut reassembler = Reassembler::new(limits);
    assert_eq!(
        reassembler
            .insert(&frag(1, 0, 2, &[1; 10]), start)
            .expect("a0"),
        None
    );
    let t1 = start + Duration::from_millis(1);
    assert_eq!(
        reassembler
            .insert(&frag(2, 0, 2, &[2; 10]), t1)
            .expect("b0"),
        None
    );
    let t2 = start + Duration::from_millis(2);
    assert_eq!(
        reassembler
            .insert(&frag(3, 0, 2, &[3; 10]), t2)
            .expect("c0"),
        None
    );
    assert_eq!(reassembler.dropped_groups(), 1);
    // Group 2 (newer than group 1) survived the eviction and still completes.
    let whole = reassembler
        .insert(&frag(2, 1, 2, &[2; 10]), t2)
        .expect("b1")
        .expect("group 2 must survive; the oldest group 1 is the one evicted");
    assert_eq!(whole, vec![2; 20]);
}

#[test]
fn header_and_open_framing_fail_closed_with_their_own_errors() {
    let (mut line, mut landing, open) = pair();
    let mut wire = Vec::new();
    line.seal(PacketType::Data, b"d", &mut wire).expect("seal");

    // Shorter than a header plus a tag never reaches the AEAD.
    assert_eq!(
        parse_header(&wire[..HEADER_LEN + TAG_LEN - 1]),
        Err(UdpPacketError::Length)
    );
    assert!(parse_header(&wire[..HEADER_LEN + TAG_LEN]).is_ok());
    let mut plain = vec![0xaa];
    assert_eq!(
        landing.open(&wire[..HEADER_LEN + TAG_LEN - 1], &mut plain),
        Err(UdpPacketError::Length)
    );

    let mut wrong_version = wire.clone();
    wrong_version[0] ^= 0xff;
    assert_eq!(parse_header(&wrong_version), Err(UdpPacketError::Version));

    // A channel packet relabelled OPEN is refused by type, not by the AEAD.
    let mut relabelled = wire.clone();
    relabelled[1] = PacketType::Open as u8;
    assert_eq!(
        landing.open(&relabelled, &mut plain),
        Err(UdpPacketError::Type)
    );
    assert_eq!(
        line.seal(PacketType::Open, b"", &mut wire),
        Err(UdpPacketError::Type),
        "a channel never seals an OPEN"
    );

    // An OPEN is exactly OPEN_LEN bytes, typed OPEN, with counter zero.
    let mut longer = open.clone();
    longer.push(0);
    assert_eq!(
        accept_open(&longer, &keys(), &replay(), NOW, 30).unwrap_err(),
        UdpPacketError::Length
    );
    let mut not_open = open.clone();
    not_open[1] = PacketType::Data as u8;
    assert_eq!(
        accept_open(&not_open, &keys(), &replay(), NOW, 30).unwrap_err(),
        UdpPacketError::Type
    );
    let mut nonzero_counter = open;
    nonzero_counter[HEADER_LEN - 1] = 1;
    assert_eq!(
        accept_open(&nonzero_counter, &keys(), &replay(), NOW, 30).unwrap_err(),
        UdpPacketError::Type
    );
}

#[test]
fn a_forged_packet_leaves_no_plaintext_behind() {
    let (mut line, mut landing, _) = pair();
    let mut wire = Vec::new();
    line.seal(PacketType::Data, b"secret", &mut wire)
        .expect("seal");
    let last = wire.len() - 1;
    wire[last] ^= 1;
    let mut plain = b"stale".to_vec();
    assert_eq!(
        landing.open(&wire, &mut plain),
        Err(UdpPacketError::Authentication)
    );
    assert!(plain.is_empty(), "a rejected packet must not leave bytes");
}

#[test]
fn decode_data_payload_bound_is_exact() {
    let mut exact = vec![4_u8, 1, 2, 3, 4];
    exact.extend_from_slice(&53_u16.to_be_bytes());
    exact.resize(exact.len() + MAX_UDP_PAYLOAD_LEN, 0);
    assert_eq!(
        decode_data(&exact).map(|(_, payload)| payload.len()),
        Ok(MAX_UDP_PAYLOAD_LEN)
    );
    exact.push(0);
    assert_eq!(decode_data(&exact), Err(UdpPacketError::Length));
}
