//! Loopback integration tests: a real LINE association against a real
//! LANDING channel task over UDP sockets.

use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
use tokio::{net::UdpSocket, sync::watch, task::JoinHandle, time::timeout};

use super::{
    LandingUdpPolicy, LandingUdpStats, XudpHandoffUdpAssociation, bind_landing_udp, run_landing_udp,
};
use crate::{
    config::{SecretString, node::outbound::HandoffOutboundConfig},
    crypto::StaticX25519Key,
    protocol::{
        handoff::{
            HandoffLandingKeys, HandoffPsk,
            udp::{MAX_UDP_PAYLOAD_LEN, PacketType, UdpChannel, encode_data_plaintext, seal_open},
        },
        vless::{Destination, XudpOption, XudpPacket, XudpSessionStatus, decode_xudp_packet},
    },
    server::{
        handoff::HandoffLine,
        xudp::{XudpGlobalMap, XudpSessionError, destination_to_socket_addr},
    },
    transport::FdBudget,
};

const PSK: [u8; 32] = [0x31; 32];
const SECRET: [u8; 32] = [0x52; 32];
const USER: [u8; 16] = [0x0a; 16];

fn policy(fixed_mtu: Option<u16>, direct_egress: bool) -> LandingUdpPolicy {
    LandingUdpPolicy {
        keys: HandoffLandingKeys::single(HandoffPsk::new(PSK), StaticX25519Key::new(&SECRET)),
        maximum_time_difference: 30,
        fixed_mtu,
        direct_egress,
        connector: crate::server::connector::DestinationConnector::new(Duration::from_secs(2)),
    }
}

struct Landing {
    address: SocketAddr,
    stats: Arc<LandingUdpStats>,
    shutdown: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl Drop for Landing {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn start_landing_on(address: SocketAddr, policy: LandingUdpPolicy) -> Landing {
    let socket = bind_landing_udp(address).expect("bind landing channel");
    let address = socket.local_addr().expect("landing address");
    let stats = Arc::new(LandingUdpStats::default());
    let (shutdown, receiver) = watch::channel(false);
    let task = tokio::spawn(run_landing_udp(
        socket,
        move || Some(policy.clone()),
        FdBudget::new(1024),
        Arc::clone(&stats),
        crate::logging::Logger::new(&crate::config::node::log::LogConfig {
            level: Some(crate::config::node::log::LogLevel::Debug),
            ..Default::default()
        })
        .expect("logger"),
        receiver,
    ));
    Landing {
        address,
        stats,
        shutdown,
        task,
    }
}

fn start_landing(policy: LandingUdpPolicy) -> Landing {
    start_landing_on(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), policy)
}

#[tokio::test]
async fn closing_the_shutdown_channel_releases_the_landing_socket() {
    let socket = bind_landing_udp(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let address = socket.local_addr().unwrap();
    let (shutdown, receiver) = watch::channel(false);
    drop(shutdown);
    let listener = run_landing_udp(
        socket,
        || None,
        FdBudget::new(8),
        Arc::default(),
        crate::logging::Logger::new(&Default::default()).unwrap(),
        receiver,
    );
    timeout(Duration::from_secs(1), listener)
        .await
        .expect("a closed channel must stop the listener");
    bind_landing_udp(address).expect("shutdown releases the listener socket");
}

fn line(landing: SocketAddr, udp_mtu: Option<u16>, connect_timeout_ms: u64) -> HandoffLine {
    let landing_public = StaticX25519Key::new(&SECRET).public_key();
    HandoffLine::from_settings(&HandoffOutboundConfig {
        udp_port: Some(landing.port()),
        quic_port: None,
        udp_mtu,
        address: landing.ip().to_string(),
        // The TCP port is never dialed by the UDP channel.
        port: 9,
        psk: SecretString::new(BASE64_URL_SAFE_NO_PAD.encode(PSK)),
        landing_public_key: BASE64_URL_SAFE_NO_PAD.encode(landing_public),
        connect_timeout_ms: Some(connect_timeout_ms),
        first_byte_timeout_ms: Some(1_000),
        warm_tcp: Some(false),
    })
    .expect("handoff line settings")
}

/// UDP echo that counts every datagram it receives.
async fn echo(address: SocketAddr) -> (SocketAddr, Arc<AtomicU64>, JoinHandle<()>) {
    let socket = UdpSocket::bind(address).await.expect("bind echo");
    let local = socket.local_addr().expect("echo address");
    let received = Arc::new(AtomicU64::new(0));
    let counter = Arc::clone(&received);
    let task = tokio::spawn(async move {
        let mut buffer = vec![0_u8; 65_536];
        while let Ok((length, source)) = socket.recv_from(&mut buffer).await {
            counter.fetch_add(1, Ordering::Relaxed);
            let _ = socket.send_to(&buffer[..length], source).await;
        }
    });
    (local, received, task)
}

fn keep(destination: SocketAddr, payload: Vec<u8>) -> XudpPacket {
    XudpPacket {
        session_id: 0,
        status: XudpSessionStatus::Keep,
        option: XudpOption::DATA,
        destination: Some(Destination::from(destination)),
        global_id: None,
        payload,
    }
}

async fn round_trip(
    association: &mut XudpHandoffUdpAssociation<'_>,
    destination: SocketAddr,
    payload: Vec<u8>,
) -> (SocketAddr, Vec<u8>) {
    let target = Destination::from(destination);
    association
        .handle_uplink_packet(&keep(destination, payload), Some(&target), Instant::now())
        .await
        .expect("uplink");
    let mut frame = Vec::new();
    timeout(
        Duration::from_secs(5),
        association.recv_downlink_frame(&mut frame),
    )
    .await
    .expect("downlink within deadline")
    .expect("downlink frame");
    let (packet, _) = decode_xudp_packet(&frame).expect("decode downlink XUDP frame");
    let source =
        destination_to_socket_addr(&packet.destination.expect("downlink names its source"))
            .expect("downlink source is an address");
    (source, packet.payload)
}

fn payload(tag: u8, length: usize) -> Vec<u8> {
    (0..length)
        .map(|index| tag ^ u8::try_from(index % 251).expect("small"))
        .collect()
}

#[tokio::test]
async fn line_udp_socket_holds_its_descriptor_until_close_or_drop() {
    let landing = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    let address = landing.local_addr().expect("landing address");
    let handoff = line(address, None, 1_000);
    let destination = Destination::from(address);
    let globals = XudpGlobalMap::new();
    let budget = FdBudget::new(1);
    let open = || {
        XudpHandoffUdpAssociation::open(
            &handoff,
            &budget,
            &destination,
            USER,
            None,
            &globals,
            Instant::now(),
        )
    };

    let first = open().await.expect("one socket fits");
    assert_eq!(budget.in_use(), 1);
    assert!(matches!(
        open().await,
        Err(XudpSessionError::FdBudgetExhausted)
    ));
    assert_eq!(
        budget.in_use(),
        1,
        "failed open must not return another socket's unit"
    );
    first.close(Instant::now()).await;
    assert_eq!(budget.in_use(), 0);

    let second = open().await.expect("closed socket freed capacity");
    drop(second);
    assert_eq!(budget.in_use(), 0, "abrupt teardown releases the socket");
    assert_eq!(budget.underflows(), 0);
}

#[tokio::test]
async fn multi_destination_and_large_datagrams_round_trip_natively() {
    let landing = start_landing(policy(None, true));
    let handoff = line(landing.address, None, 2_000);
    let globals = XudpGlobalMap::new();
    let (echo_a, seen_a, _a) = echo(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await;
    let (echo_b, seen_b, _b) = echo(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await;
    let mut association = XudpHandoffUdpAssociation::open(
        &handoff,
        &FdBudget::new(1),
        &Destination::from(echo_a),
        USER,
        None,
        &globals,
        Instant::now(),
    )
    .await
    .expect("open");
    // Alternating destinations in one association (the reported failure
    // shape). The first datagram is sent before LANDING acknowledged the
    // OPEN, so it is packetized at the conservative base and must fragment.
    let sizes = [4_000_usize, 1, 64, 1_200, 1_350, 1_472, MAX_UDP_PAYLOAD_LEN];
    for (round, size) in sizes.iter().copied().enumerate() {
        for (destination, tag) in [(echo_a, 0xa0_u8), (echo_b, 0xb0_u8)] {
            let sent = payload(tag ^ u8::try_from(round).expect("small"), size);
            let (source, echoed) = round_trip(&mut association, destination, sent.clone()).await;
            assert_eq!(source, destination, "reply names the real source");
            assert_eq!(echoed, sent, "{size}-byte datagram survives intact");
        }
    }
    assert!(association.confirmed());
    assert!(association.channel_stats().fragmented_datagrams > 0);
    let rounds = u64::try_from(sizes.len()).expect("small");
    assert_eq!(seen_a.load(Ordering::Relaxed), rounds);
    assert_eq!(seen_b.load(Ordering::Relaxed), rounds);
    assert_eq!(landing.stats.sessions_opened.load(Ordering::Relaxed), 1);
    assert_eq!(
        landing.stats.uplink_datagrams.load(Ordering::Relaxed),
        2 * rounds
    );
    // Both directions discover the loopback path: after the searches the
    // largest datagram travels whole each way (no fragmentation).
    idle(&mut association, Duration::from_secs(3)).await;
    assert!(
        association.plpmtu() > 8_000,
        "LINE plpmtu {}",
        association.plpmtu()
    );
    let before = association.channel_stats();
    let sent = payload(0xcc, MAX_UDP_PAYLOAD_LEN);
    let (_, echoed) = round_trip(&mut association, echo_a, sent.clone()).await;
    assert_eq!(echoed, sent);
    let after = association.channel_stats();
    assert_eq!(
        after.fragmented_datagrams, before.fragmented_datagrams,
        "uplink whole"
    );
    assert_eq!(
        after.reassembled_datagrams, before.reassembled_datagrams,
        "downlink whole"
    );
    association.close(Instant::now()).await;
    wait_for(|| landing.stats.sessions_closed.load(Ordering::Relaxed) == 1).await;
}

#[tokio::test]
async fn wildcard_landing_binds_both_families_on_one_port() {
    let wildcard6 = SocketAddr::from(([0_u16; 8], 0));
    // A v6-only ephemeral port might already belong to another IPv4 test.
    // Retry only port selection, never the socket-option assertion.
    for _ in 0..16 {
        let v6 = bind_landing_udp(wildcard6).expect("bind IPv6 wildcard");
        assert!(rr_linux::socket::ipv6_only(&v6).expect("IPV6_V6ONLY"));
        let port = v6.local_addr().expect("IPv6 address").port();
        match bind_landing_udp(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port))) {
            Ok(v4) => {
                assert_eq!(v4.local_addr().expect("IPv4 address").port(), port);
                return;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(error) => panic!("IPv4 wildcard bind failed: {error}"),
        }
    }
    panic!("could not reserve a wildcard pair within 16 attempts");
}

#[tokio::test]
async fn wildcard_landing_keeps_the_reply_address_per_session() {
    let landing = start_landing_on(
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        policy(Some(576), true),
    );
    let globals = XudpGlobalMap::new();
    let (target, _, _echo) = echo(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await;
    let mut sessions = Vec::new();
    // Linux normally selects 127.0.0.1 when replying to LINE. Each connected
    // LINE socket will only accept the specific peer it opened the channel to.
    for suffix in [2, 3] {
        let peer = SocketAddr::from(([127, 0, 0, suffix], landing.address.port()));
        let session = XudpHandoffUdpAssociation::open(
            &line(peer, Some(576), 1_000),
            &FdBudget::new(1),
            &Destination::from(target),
            USER,
            None,
            &globals,
            Instant::now(),
        )
        .await
        .expect("open");
        sessions.push((suffix, session));
    }
    wait_for(|| landing.stats.sessions_opened.load(Ordering::Relaxed) == 2).await;
    for size in [32, 4_000] {
        for (tag, session) in &mut sessions {
            let sent = payload(*tag, size);
            let echoed = round_trip(session, target, sent.clone()).await;
            assert_eq!(echoed, (target, sent));
        }
    }
    for (_, session) in sessions {
        assert_eq!(session.channel_stats().reassembled_datagrams, 1);
        session.close(Instant::now()).await;
    }
    wait_for(|| landing.stats.sessions_closed.load(Ordering::Relaxed) == 2).await;
}

#[tokio::test]
async fn wildcard_landing_replies_from_the_open_address_for_control_packets() {
    let landing = start_landing_on(
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        policy(None, true),
    );
    let peer = SocketAddr::from(([127, 0, 0, 2], landing.address.port()));
    let line = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    line.connect(peer).await.expect("connect LINE");
    let public = StaticX25519Key::new(&SECRET).public_key();
    let mut wire = Vec::new();
    let mut channel =
        seal_open(&HandoffPsk::new(PSK), &public, USER, unix(), &mut wire).expect("seal");
    line.send(&wire).await.expect("send OPEN");
    recv_kind(&line, &mut channel, PacketType::OpenAck, "first ACK").await;
    recv_kind(&line, &mut channel, PacketType::Probe, "LANDING probe").await;
    line.send(&wire).await.expect("repeat OPEN");
    recv_kind(&line, &mut channel, PacketType::OpenAck, "second ACK").await;
    assert_eq!(landing.stats.sessions_opened.load(Ordering::Relaxed), 1);
    // A fresh authenticated packet after NAT rebinding changes the peer
    // port, but replies must still come from the original local address.
    let rebound = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind second LINE port");
    rebound.connect(peer).await.expect("connect rebound LINE");
    channel
        .seal_padded(PacketType::Probe, &7_u32.to_be_bytes(), 1_200, &mut wire)
        .expect("seal probe");
    rebound.send(&wire).await.expect("send probe");
    let ack = recv_kind(&rebound, &mut channel, PacketType::ProbeAck, "probe ACK").await;
    assert_eq!(ack[..4], 7_u32.to_be_bytes());
    assert_eq!(ack[4..], 1_200_u16.to_be_bytes());
    landing.shutdown.send(true).expect("request shutdown");
    recv_kind(&rebound, &mut channel, PacketType::Close, "shutdown CLOSE").await;
}

#[tokio::test]
async fn ipv6_channel_and_ipv6_destination_round_trip() {
    let loopback6 = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 0));
    if std::net::UdpSocket::bind(loopback6).is_err() {
        eprintln!("SKIP: no IPv6 loopback on this host");
        return;
    }
    let landing = start_landing_on(loopback6, policy(None, true));
    let handoff = line(landing.address, None, 2_000);
    let globals = XudpGlobalMap::new();
    let (echo6, _, _e6) = echo(loopback6).await;
    let mut association = XudpHandoffUdpAssociation::open(
        &handoff,
        &FdBudget::new(1),
        &Destination::from(echo6),
        USER,
        None,
        &globals,
        Instant::now(),
    )
    .await
    .expect("open over IPv6");
    for size in [32_usize, 1_300, 3_000] {
        let sent = payload(0x66, size);
        let (source, echoed) = round_trip(&mut association, echo6, sent.clone()).await;
        assert_eq!(source, echo6);
        assert_eq!(echoed, sent);
    }
}

#[tokio::test]
async fn fixed_minimum_mtu_fragments_every_large_datagram_within_limits() {
    let landing = start_landing(policy(Some(576), true));
    let handoff = line(landing.address, Some(576), 2_000);
    let globals = XudpGlobalMap::new();
    let (echo_a, _, _a) = echo(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await;
    let mut association = XudpHandoffUdpAssociation::open(
        &handoff,
        &FdBudget::new(1),
        &Destination::from(echo_a),
        USER,
        None,
        &globals,
        Instant::now(),
    )
    .await
    .expect("open");
    let limit = association.plpmtu();
    assert!(limit < 576, "fixed MTU bounds every packet, got {limit}");
    for size in [1_200_usize, 2_500, MAX_UDP_PAYLOAD_LEN] {
        let sent = payload(0x5a, size);
        let (_, echoed) = round_trip(&mut association, echo_a, sent.clone()).await;
        assert_eq!(echoed, sent, "{size}-byte datagram through a 576-byte path");
    }
    assert_eq!(association.plpmtu(), limit, "fixed mode never probes");
    assert!(association.channel_stats().fragments_sent >= 15);
}

#[tokio::test]
async fn confirmed_channel_recovers_after_landing_loses_all_sessions() {
    // Fixed MTU intentionally disables PMTU discovery. Recovery must work
    // without it and without a graceful CLOSE or a new Xray connection.
    let mut old = start_landing(policy(Some(1280), true));
    let address = old.address;
    let (target, seen, _echo) = echo(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await;
    let line = line(address, Some(1280), 2_000);
    let globals = XudpGlobalMap::new();
    let budget = FdBudget::new(1);
    let mut association = XudpHandoffUdpAssociation::open(
        &line,
        &budget,
        &Destination::from(target),
        USER,
        Some([4; 8]),
        &globals,
        Instant::now(),
    )
    .await
    .expect("open");
    assert_eq!(
        round_trip(&mut association, target, b"before".to_vec())
            .await
            .1,
        b"before"
    );
    old.task.abort();
    let _ = (&mut old.task).await;
    tokio::task::yield_now().await;
    let replacement = start_landing_on(address, policy(Some(1280), true));
    deliver_eventually(&mut association, target, b"after", Duration::from_secs(8)).await;
    assert_eq!(replacement.stats.sessions_opened.load(Ordering::Relaxed), 1);
    assert_eq!(
        seen.load(Ordering::Relaxed),
        2,
        "never replay old data onto a new channel"
    );
    assert!(association.confirmed());
    association.close(Instant::now()).await;
    wait_for(|| replacement.stats.sessions_closed.load(Ordering::Relaxed) == 1).await;
}

#[tokio::test]
async fn lost_open_is_retransmitted_until_landing_answers() {
    // Reserve a port, drop everything sent to it for a while, then start
    // LANDING on the same port: the first OPEN (and its datagram) is lost.
    let placeholder = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    let address = placeholder.local_addr().expect("address");
    let handoff = line(address, None, 5_000);
    let globals = XudpGlobalMap::new();
    let (echo_a, _, _a) = echo(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await;
    let mut association = XudpHandoffUdpAssociation::open(
        &handoff,
        &FdBudget::new(1),
        &Destination::from(echo_a),
        USER,
        None,
        &globals,
        Instant::now(),
    )
    .await
    .expect("open");
    let target = Destination::from(echo_a);
    association
        .handle_uplink_packet(
            &keep(echo_a, b"lost".to_vec()),
            Some(&target),
            Instant::now(),
        )
        .await
        .expect("uplink before landing exists");
    drop(placeholder);
    let landing = start_landing_on(address, policy(None, true));
    // One-shot request. No application-level retry can rescue this packet.
    let mut frame = Vec::new();
    timeout(
        Duration::from_secs(3),
        association.recv_downlink_frame(&mut frame),
    )
    .await
    .expect("first datagram survives lost OPEN")
    .expect("first echo");
    assert_eq!(decode_xudp_packet(&frame).unwrap().0.payload, b"lost");
    assert!(association.confirmed(), "retransmitted OPEN acknowledged");
    assert_eq!(landing.stats.sessions_opened.load(Ordering::Relaxed), 1);
    let (_, echoed) = round_trip(&mut association, echo_a, b"after".to_vec()).await;
    assert_eq!(echoed, b"after");
}

#[tokio::test]
async fn silent_or_refusing_landing_fails_closed_with_open_timeout() {
    for direct_egress in [false, true] {
        let landing = if direct_egress {
            None
        } else {
            Some(start_landing(policy(None, false)))
        };
        // Keep this socket bound without leaking it beyond the test.
        let silent;
        let address = if let Some(landing) = &landing {
            landing.address
        } else {
            silent = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
            silent.local_addr().expect("address")
        };
        let handoff = line(address, None, 800);
        let globals = XudpGlobalMap::new();
        let destination = SocketAddr::from((Ipv4Addr::LOCALHOST, 9));
        let started = Instant::now();
        let mut association = XudpHandoffUdpAssociation::open(
            &handoff,
            &FdBudget::new(1),
            &Destination::from(destination),
            USER,
            None,
            &globals,
            started,
        )
        .await
        .expect("open is local");
        let mut frame = Vec::new();
        let error = timeout(
            Duration::from_secs(5),
            association.recv_downlink_frame(&mut frame),
        )
        .await
        .expect("bounded")
        .expect_err("no acknowledgement must fail the association");
        assert!(
            matches!(error, XudpSessionError::HandoffUdpOpenTimeout),
            "{error:?}"
        );
        assert!(started.elapsed() >= Duration::from_millis(700));
        let result = association
            .handle_uplink_packet(
                &keep(destination, vec![1]),
                Some(&Destination::from(destination)),
                Instant::now(),
            )
            .await;
        assert!(matches!(
            result,
            Err(XudpSessionError::HandoffUdpOpenTimeout)
        ));
        assert_eq!(association.uplink_datagrams(), 0);
        if let Some(landing) = landing {
            assert!(landing.stats.refused_opens.load(Ordering::Relaxed) >= 1);
            assert_eq!(landing.stats.sessions_opened.load(Ordering::Relaxed), 0);
        }
    }
}

#[tokio::test]
async fn data_before_open_is_authenticated_once_on_the_same_path() {
    let landing = start_landing_on((Ipv4Addr::UNSPECIFIED, 0).into(), policy(Some(1500), true));
    let address = SocketAddr::from(([127, 0, 0, 2], landing.address.port()));
    let (sink, seen, _task) = echo((Ipv4Addr::LOCALHOST, 0).into()).await;
    let line = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    line.connect(address).await.unwrap();
    let public = StaticX25519Key::new(&SECRET).public_key();
    let mut open = Vec::new();
    let mut channel = seal_open(&HandoffPsk::new(PSK), &public, USER, unix(), &mut open).unwrap();
    let mut plain = Vec::new();
    encode_data_plaintext(sink, b"one request", &mut plain).unwrap();
    let mut data = Vec::new();
    channel.seal(PacketType::Data, &plain, &mut data).unwrap();

    // The first request overtakes OPEN. No application retransmission.
    line.send(&data).await.unwrap();
    line.send(&open).await.unwrap();
    recv_kind(&line, &mut channel, PacketType::OpenAck, "ack").await;
    let reply = recv_kind(&line, &mut channel, PacketType::Data, "first reply").await;
    assert_eq!(reply, plain);
    // A byte-identical retry must pass through the same replay window.
    line.send(&open).await.unwrap();
    line.send(&data).await.unwrap();
    recv_kind(&line, &mut channel, PacketType::OpenAck, "repeat ack").await;
    wait_for(|| landing.stats.rejected_packets.load(Ordering::Relaxed) > 0).await;
    assert_eq!(seen.load(Ordering::Relaxed), 1);
    assert_eq!(landing.stats.uplink_datagrams.load(Ordering::Relaxed), 1);
}

fn opening_channel() -> (UdpChannel, Vec<u8>) {
    let public = StaticX25519Key::new(&SECRET).public_key();
    let mut open = Vec::new();
    let channel = seal_open(&HandoffPsk::new(PSK), &public, USER, unix(), &mut open).unwrap();
    (channel, open)
}

#[tokio::test]
async fn names_follow_authorized_keep_rewrites_and_cannot_identify_replies() {
    use crate::protocol::{
        handoff::{
            HandoffReplayCache,
            udp::{DataAddress, OPEN_LEN, accept_open, decode_data},
        },
        vless::Address,
    };

    // A manual peer observes the authorized address without consulting DNS.
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = socket.local_addr().unwrap();
    let globals = XudpGlobalMap::new();
    let first = Destination::new(Address::Domain("first.test".into()), 53);
    let second = Destination::new(Address::Domain("second.test".into()), 443);
    let mut assoc = XudpHandoffUdpAssociation::open(
        &line(addr, Some(1500), 3000),
        &FdBudget::new(1),
        &first,
        USER,
        None,
        &globals,
        Instant::now(),
    )
    .await
    .unwrap();
    let mut open = [0; OPEN_LEN];
    let (_, peer) = socket.recv_from(&mut open).await.unwrap();
    let replay = HandoffReplayCache::new(1, Duration::from_secs(61)).unwrap();
    let (_, mut channel) =
        accept_open(&open, &policy(None, true).keys, &replay, unix(), 30).unwrap();

    let mut packet = keep(addr, vec![7]);
    packet.destination = Some(second.clone());
    assert!(matches!(
        assoc
            .handle_uplink_packet(&packet, None, Instant::now())
            .await,
        Err(XudpSessionError::UnauthorizedRewrite)
    ));
    for (rewrite, expected) in [(None, &first), (Some(&second), &second), (None, &second)] {
        packet.destination = rewrite.cloned();
        assoc
            .handle_uplink_packet(&packet, rewrite, Instant::now())
            .await
            .unwrap();
        let plain = recv_kind(&socket, &mut channel, PacketType::Data, "uplink").await;
        assert_eq!(
            decode_data(&plain).unwrap(),
            (expected.into(), packet.payload.as_slice())
        );
    }

    // Even a properly sealed name from LANDING must be rejected. The next
    // legitimate datagram still supplies its actual IP source to the client.
    let mut plain = Vec::new();
    let mut wire = Vec::new();
    for address in [DataAddress::from(&first), DataAddress::Ip(addr)] {
        encode_data_plaintext(address, b"reply", &mut plain).unwrap();
        channel.seal(PacketType::Data, &plain, &mut wire).unwrap();
        socket.send_to(&wire, peer).await.unwrap();
    }
    let mut frame = Vec::new();
    timeout(
        Duration::from_secs(2),
        assoc.recv_downlink_frame(&mut frame),
    )
    .await
    .unwrap()
    .unwrap();
    let (reply, _) = decode_xudp_packet(&frame).unwrap();
    assert_eq!(reply.destination, Some(Destination::from(addr)));
    assert_eq!(assoc.channel_stats().rejected_packets, 1);
}

#[tokio::test]
async fn fragments_straddling_open_share_reassembly_and_replay_state() {
    use crate::protocol::handoff::udp::{
        FRAG_HEADER_LEN, HEADER_LEN, MIN_PLPMTU, TAG_LEN, split_fragments,
    };

    let landing = start_landing(policy(Some(1500), true));
    let sink = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let line = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    line.connect(landing.address).await.unwrap();
    let (mut channel, open) = opening_channel();
    let request = payload(0x51, MAX_UDP_PAYLOAD_LEN);
    let mut plain = Vec::new();
    encode_data_plaintext(sink.local_addr().unwrap(), &request, &mut plain).unwrap();
    let chunk = MIN_PLPMTU - HEADER_LEN - TAG_LEN - FRAG_HEADER_LEN;
    let mut packets = Vec::new();
    for fragment in split_fragments(1, &plain, chunk).unwrap() {
        let mut packet = Vec::new();
        channel
            .seal(PacketType::Frag, &fragment, &mut packet)
            .unwrap();
        packets.push(packet);
    }
    assert_eq!(packets.len(), 16, "maximum IPv4 datagram at the MTU floor");

    // Only fragment zero arrives after OPEN, with the lowest counter.
    for packet in packets[1..].iter().rev() {
        line.send(packet).await.unwrap();
    }
    line.send(&open).await.unwrap();
    recv_kind(&line, &mut channel, PacketType::OpenAck, "ack").await;
    assert_eq!(landing.stats.uplink_datagrams.load(Ordering::Relaxed), 0);
    line.send(&packets[0]).await.unwrap();
    let mut received = vec![0; MAX_UDP_PAYLOAD_LEN + 1];
    let (length, _) = timeout(Duration::from_secs(2), sink.recv_from(&mut received))
        .await
        .expect("complete first request")
        .unwrap();
    assert_eq!(received[..length], request);

    let before = landing.stats.rejected_packets.load(Ordering::Relaxed);
    for packet in &packets {
        line.send(packet).await.unwrap();
    }
    line.send(&open).await.unwrap();
    recv_kind(&line, &mut channel, PacketType::OpenAck, "repeat ack").await;
    assert_eq!(
        landing.stats.rejected_packets.load(Ordering::Relaxed) - before,
        u64::try_from(packets.len()).unwrap()
    );
    assert_eq!(landing.stats.uplink_datagrams.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn invalid_data_before_open_does_not_consume_the_valid_counter() {
    let landing = start_landing(policy(Some(1500), true));
    let (sink, seen, _task) = echo((Ipv4Addr::LOCALHOST, 0).into()).await;
    let line = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    line.connect(landing.address).await.unwrap();
    let (mut channel, open) = opening_channel();
    let mut plain = Vec::new();
    encode_data_plaintext(sink, b"valid request", &mut plain).unwrap();
    let mut data = Vec::new();
    channel.seal(PacketType::Data, &plain, &mut data).unwrap();
    let mut invalid = data.clone();
    *invalid.last_mut().unwrap() ^= 1;

    line.send(&invalid).await.unwrap();
    line.send(&data).await.unwrap();
    line.send(&open).await.unwrap();
    recv_kind(&line, &mut channel, PacketType::OpenAck, "ack").await;
    let reply = recv_kind(&line, &mut channel, PacketType::Data, "valid reply").await;
    assert_eq!(reply, plain);
    assert_eq!(seen.load(Ordering::Relaxed), 1);
    assert_eq!(landing.stats.uplink_datagrams.load(Ordering::Relaxed), 1);
    assert!(landing.stats.rejected_packets.load(Ordering::Relaxed) > 0);
}

#[tokio::test]
async fn data_before_open_on_another_path_cannot_forward_or_rebind() {
    let landing = start_landing_on((Ipv4Addr::UNSPECIFIED, 0).into(), policy(Some(1500), true));
    let address = SocketAddr::from(([127, 0, 0, 2], landing.address.port()));
    let other_ip = SocketAddr::from(([127, 0, 0, 3], landing.address.port()));
    let (sink, seen, _task) = echo((Ipv4Addr::LOCALHOST, 0).into()).await;
    let line = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let other_peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let (mut channel, open) = opening_channel();
    let mut plain = Vec::new();
    encode_data_plaintext(sink, b"path check", &mut plain).unwrap();
    let mut wrong_peer = Vec::new();
    let mut wrong_local = Vec::new();
    channel
        .seal(PacketType::Data, &plain, &mut wrong_peer)
        .unwrap();
    channel
        .seal(PacketType::Data, &plain, &mut wrong_local)
        .unwrap();
    other_peer.send_to(&wrong_peer, address).await.unwrap();
    line.send_to(&wrong_local, other_ip).await.unwrap();
    line.connect(address).await.unwrap();
    line.send(&open).await.unwrap();
    recv_kind(&line, &mut channel, PacketType::OpenAck, "ack").await;

    // Repeated OPEN is acknowledged only to the currently bound peer.
    line.send(&open).await.unwrap();
    recv_kind(&line, &mut channel, PacketType::OpenAck, "bound peer").await;
    assert_eq!(landing.stats.uplink_datagrams.load(Ordering::Relaxed), 0);
    assert_eq!(seen.load(Ordering::Relaxed), 0);
    // Neither out-of-path packet could have consumed its counter.
    for packet in [&wrong_peer, &wrong_local] {
        line.send(packet).await.unwrap();
        let reply = recv_kind(&line, &mut channel, PacketType::Data, "bound reply").await;
        assert_eq!(reply, plain);
    }
    assert_eq!(seen.load(Ordering::Relaxed), 2);
    assert_eq!(landing.stats.sessions_opened.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn landing_forwards_nothing_unauthenticated_and_follows_nat_rebinding() {
    let landing = start_landing(policy(None, true));
    let (echo_a, seen, _a) = echo(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await;
    let attacker = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    let public = StaticX25519Key::new(&SECRET).public_key();

    // Garbage, truncated headers, and an OPEN sealed with the wrong PSK.
    let mut forged_open = Vec::new();
    let mut forged = seal_open(
        &HandoffPsk::new([0x99; 32]),
        &public,
        USER,
        unix(),
        &mut forged_open,
    )
    .expect("seal");
    attacker
        .send_to(&[0xff; 3], landing.address)
        .await
        .expect("send");
    attacker
        .send_to(&[1; 200], landing.address)
        .await
        .expect("send");
    attacker
        .send_to(&forged_open, landing.address)
        .await
        .expect("send");
    let mut plain = Vec::new();
    encode_data_plaintext(echo_a, b"forged", &mut plain).expect("plaintext");
    let mut wire = Vec::new();
    forged
        .seal(PacketType::Data, &plain, &mut wire)
        .expect("seal");
    attacker
        .send_to(&wire, landing.address)
        .await
        .expect("send");

    // A genuine session driven by hand.
    let line_a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    let mut open = Vec::new();
    let mut channel =
        seal_open(&HandoffPsk::new(PSK), &public, USER, unix(), &mut open).expect("seal");
    line_a.send_to(&open, landing.address).await.expect("send");
    let mut buffer = vec![0_u8; 65_536];
    recv_kind(&line_a, &mut channel, PacketType::OpenAck, "ack").await;
    // A replayed OPEN from another address is never acknowledged there.
    attacker
        .send_to(&open, landing.address)
        .await
        .expect("send");
    assert!(
        timeout(Duration::from_millis(300), attacker.recv_from(&mut buffer))
            .await
            .is_err(),
        "LANDING never answers an unauthenticated or replayed sender"
    );
    recv_kind(
        &line_a,
        &mut channel,
        PacketType::OpenAck,
        "re-ack to the bound peer",
    )
    .await;

    encode_data_plaintext(echo_a, b"genuine", &mut plain).expect("plaintext");
    channel
        .seal(PacketType::Data, &plain, &mut wire)
        .expect("seal");
    line_a.send_to(&wire, landing.address).await.expect("send");
    recv_kind(&line_a, &mut channel, PacketType::Data, "reply").await;
    // The captured DATA replayed (from anywhere) is never forwarded again.
    line_a.send_to(&wire, landing.address).await.expect("send");
    attacker
        .send_to(&wire, landing.address)
        .await
        .expect("send");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        seen.load(Ordering::Relaxed),
        1,
        "only the genuine datagram reached the destination"
    );

    // LINE's NAT rebinds: a fresh authenticated packet from a new address
    // moves the session there.
    let line_b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    encode_data_plaintext(echo_a, b"rebound", &mut plain).expect("plaintext");
    channel
        .seal(PacketType::Data, &plain, &mut wire)
        .expect("seal");
    line_b.send_to(&wire, landing.address).await.expect("send");
    recv_kind(
        &line_b,
        &mut channel,
        PacketType::Data,
        "reply follows the rebinding",
    )
    .await;
    assert_eq!(seen.load(Ordering::Relaxed), 2);
    assert_eq!(landing.stats.sessions_opened.load(Ordering::Relaxed), 1);
    assert!(landing.stats.rejected_packets.load(Ordering::Relaxed) >= 6);
}

/// Receives until one packet of kind `want`, skipping LANDING's PMTU probes.
async fn recv_kind(
    socket: &UdpSocket,
    channel: &mut UdpChannel,
    want: PacketType,
    context: &str,
) -> Vec<u8> {
    let mut buffer = vec![0_u8; 65_536];
    let mut plain = Vec::new();
    loop {
        let (length, _) = timeout(Duration::from_secs(2), socket.recv_from(&mut buffer))
            .await
            .expect(context)
            .expect("recv");
        match channel.open(&buffer[..length], &mut plain) {
            Ok(kind) if kind == want => return plain,
            Ok(PacketType::Probe | PacketType::ProbeAck) => {}
            other => panic!("{context}: unexpected {other:?}"),
        }
    }
}

fn unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

async fn wait_for(condition: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while !condition() {
        assert!(Instant::now() < deadline, "condition not reached in time");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A middlebox between LINE and LANDING that silently drops every datagram
/// whose UDP payload exceeds `limit` in either direction: a PMTU black hole
/// (no ICMP), adjustable mid-session.
struct BlackHoleRelay {
    address: SocketAddr,
    limit: Arc<std::sync::atomic::AtomicUsize>,
    dropped: Arc<AtomicU64>,
    task: JoinHandle<()>,
}

impl Drop for BlackHoleRelay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn black_hole_relay(landing: SocketAddr, limit: usize) -> BlackHoleRelay {
    let front = Arc::new(
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind"),
    );
    let back = Arc::new(
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind"),
    );
    back.connect(landing).await.expect("connect");
    let address = front.local_addr().expect("address");
    let limit = Arc::new(std::sync::atomic::AtomicUsize::new(limit));
    let dropped = Arc::new(AtomicU64::new(0));
    let (task_limit, task_dropped) = (Arc::clone(&limit), Arc::clone(&dropped));
    let task = tokio::spawn(async move {
        let mut up = vec![0_u8; 65_536];
        let mut down = vec![0_u8; 65_536];
        let mut line: Option<SocketAddr> = None;
        loop {
            tokio::select! {
                received = front.recv_from(&mut up) => {
                    let Ok((length, source)) = received else { continue };
                    line = Some(source);
                    if length > task_limit.load(Ordering::Relaxed) {
                        task_dropped.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let _ = back.send(&up[..length]).await;
                }
                received = back.recv(&mut down) => {
                    let Ok(length) = received else { continue };
                    if length > task_limit.load(Ordering::Relaxed) {
                        task_dropped.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    if let Some(line) = line {
                        let _ = front.send_to(&down[..length], line).await;
                    }
                }
            }
        }
    });
    BlackHoleRelay {
        address,
        limit,
        dropped,
        task,
    }
}

fn fast_timers() {
    super::endpoint::TEST_TIMERS.with(|timers| {
        timers.set(Some(crate::protocol::handoff::udp::PmtuTimers {
            probe_timeout: Duration::from_millis(200),
            max_probes: 3,
            confirm_interval: Duration::from_secs(1),
            raise_interval: Duration::from_secs(4),
            granularity: 16,
        }));
    });
}

/// Sends `payload` until one echo returns (UDP: a lost datagram is the
/// application's to retransmit), returning the attempts it took.
async fn deliver_eventually(
    association: &mut XudpHandoffUdpAssociation<'_>,
    destination: SocketAddr,
    payload: &[u8],
    budget: Duration,
) -> u32 {
    let target = Destination::from(destination);
    let deadline = Instant::now() + budget;
    let mut attempts = 0;
    loop {
        assert!(Instant::now() < deadline, "no delivery within {budget:?}");
        attempts += 1;
        association
            .handle_uplink_packet(
                &keep(destination, payload.to_vec()),
                Some(&target),
                Instant::now(),
            )
            .await
            .expect("uplink");
        let mut frame = Vec::new();
        if let Ok(Ok(_)) = timeout(
            Duration::from_millis(300),
            association.recv_downlink_frame(&mut frame),
        )
        .await
        {
            let (packet, _) = decode_xudp_packet(&frame).expect("decode");
            if packet.payload == payload {
                return attempts;
            }
        }
    }
}

/// Lets timers run (probes, confirmations) while idle.
async fn idle(association: &mut XudpHandoffUdpAssociation<'_>, period: Duration) {
    let mut frame = Vec::new();
    let _ = timeout(period, association.recv_downlink_frame(&mut frame)).await;
}

#[tokio::test]
async fn black_hole_below_base_is_discovered_and_large_datagrams_still_arrive() {
    fast_timers();
    let landing = start_landing(policy(None, true));
    let relay = black_hole_relay(landing.address, 1_000).await;
    let handoff = line(relay.address, None, 3_000);
    let globals = XudpGlobalMap::new();
    let (echo_a, _, _a) = echo(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await;
    let mut association = XudpHandoffUdpAssociation::open(
        &handoff,
        &FdBudget::new(1),
        &Destination::from(echo_a),
        USER,
        None,
        &globals,
        Instant::now(),
    )
    .await
    .expect("open");
    // QUIC Initial-sized datagrams must get through even though the base
    // packet size (1200) is black-holed in both directions.
    let initial = payload(0x11, 1_252);
    deliver_eventually(&mut association, echo_a, &initial, Duration::from_secs(20)).await;
    assert!(
        association.plpmtu() <= 1_000,
        "plpmtu {}",
        association.plpmtu()
    );
    assert!(
        relay.dropped.load(Ordering::Relaxed) > 0,
        "the black hole was exercised"
    );
    // Converged: every datagram size now arrives first time.
    idle(&mut association, Duration::from_secs(3)).await;
    for size in [1_200_usize, 1_252, 1_400, 4_000, MAX_UDP_PAYLOAD_LEN] {
        let sent = payload(0x22, size);
        let (_, echoed) = round_trip(&mut association, echo_a, sent.clone()).await;
        assert_eq!(echoed, sent, "{size}-byte datagram across the black hole");
    }
    assert!(association.plpmtu() <= 1_000);
    assert!(
        association.plpmtu() >= 1_000 - 32,
        "plpmtu {}",
        association.plpmtu()
    );
}

#[tokio::test]
async fn path_shrinking_mid_session_recovers_and_growing_is_reused() {
    fast_timers();
    let landing = start_landing(policy(None, true));
    let relay = black_hole_relay(landing.address, usize::MAX).await;
    let handoff = line(relay.address, None, 3_000);
    let globals = XudpGlobalMap::new();
    let (echo_a, _, _a) = echo(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await;
    let mut association = XudpHandoffUdpAssociation::open(
        &handoff,
        &FdBudget::new(1),
        &Destination::from(echo_a),
        USER,
        None,
        &globals,
        Instant::now(),
    )
    .await
    .expect("open");
    let big = payload(0x33, 6_000);
    let (_, echoed) = round_trip(&mut association, echo_a, big.clone()).await;
    assert_eq!(echoed, big);
    idle(&mut association, Duration::from_secs(2)).await;
    let wide = association.plpmtu();
    assert!(wide > 6_000, "loopback search climbs (plpmtu {wide})");
    // The path silently shrinks to 1100 bytes mid-session.
    relay.limit.store(1_100, Ordering::Relaxed);
    deliver_eventually(&mut association, echo_a, &big, Duration::from_secs(20)).await;
    assert!(
        association.plpmtu() <= 1_100,
        "plpmtu {}",
        association.plpmtu()
    );
    idle(&mut association, Duration::from_secs(2)).await;
    for size in [1_252_usize, 3_000, MAX_UDP_PAYLOAD_LEN] {
        let sent = payload(0x44, size);
        let (_, echoed) = round_trip(&mut association, echo_a, sent.clone()).await;
        assert_eq!(echoed, sent);
    }
    // The path grows back: the raise timer re-searches upward.
    relay.limit.store(usize::MAX, Ordering::Relaxed);
    let deadline = Instant::now() + Duration::from_secs(15);
    while association.plpmtu() <= 1_100 {
        assert!(Instant::now() < deadline, "raise never re-searched");
        idle(&mut association, Duration::from_millis(500)).await;
    }
    let (_, echoed) = round_trip(&mut association, echo_a, big.clone()).await;
    assert_eq!(echoed, big);
}

fn set_loopback_mtu(mtu: u32) {
    let status = std::process::Command::new("ip")
        .args(["link", "set", "lo", "up", "mtu", &mtu.to_string()])
        .status()
        .expect("run ip");
    assert!(
        status.success(),
        "ip link set lo mtu {mtu} (needs root in a private netns)"
    );
}

/// Pending neighbour resolution fills one egress socket's send buffer.
/// Its write readiness must not suspend the listener shared by other users.
#[tokio::test]
#[ignore = "requires RR_NETNS_MTU_TESTS=1 in a fresh private network namespace"]
async fn netns_blocked_egress_preserves_other_sessions() {
    assert_eq!(std::env::var("RR_NETNS_MTU_TESTS").as_deref(), Ok("1"));
    set_loopback_mtu(1_500);
    for args in [
        "link add rr-wait type veth peer name rr-empty",
        "addr add 198.51.100.1/24 dev rr-wait",
        "link set rr-wait up",
        "link set rr-empty up",
    ] {
        assert!(
            std::process::Command::new("ip")
                .args(args.split_ascii_whitespace())
                .status()
                .unwrap()
                .success()
        );
    }
    let landing = start_landing_on((Ipv4Addr::UNSPECIFIED, 0).into(), policy(Some(1500), true));
    let addr = (Ipv4Addr::LOCALHOST, landing.address.port()).into();
    let handoff = line(addr, Some(1500), 2_000);
    let (sink, _, _task) = echo((Ipv4Addr::LOCALHOST, 0).into()).await;
    let target = Destination::from(sink);
    let globals = XudpGlobalMap::new();
    let budget = FdBudget::new(3);
    let open = |user| {
        XudpHandoffUdpAssociation::open(
            &handoff,
            &budget,
            &target,
            user,
            None,
            &globals,
            Instant::now(),
        )
    };
    let mut busy = open(USER).await.unwrap();
    let mut other = open([2; 16]).await.unwrap();
    for assoc in [&mut busy, &mut other] {
        assert_eq!(round_trip(assoc, sink, vec![1]).await, (sink, vec![1]));
    }
    // Socket and neighbour queue limits vary by kernel. Stop as soon as
    // the kernel reports pressure, well before neighbour resolution expires.
    timeout(Duration::from_secs(1), async {
        for _ in 0..128 {
            for host in 2..18 {
                let missing = (Ipv4Addr::new(198, 51, 100, host), 14505).into();
                let packet = keep(missing, vec![host; 1120]);
                busy.handle_uplink_packet(&packet, packet.destination.as_ref(), Instant::now())
                    .await
                    .unwrap();
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
            if landing.stats.blocked_datagrams.load(Ordering::Relaxed) > 0 {
                return;
            }
        }
        panic!("failed to fill the egress send buffer");
    })
    .await
    .expect("generate local backpressure before neighbour timeout");
    timeout(Duration::from_millis(750), async {
        assert_eq!(round_trip(&mut other, sink, vec![2]).await, (sink, vec![2]));
        let mut fresh = open([3; 16]).await.unwrap();
        assert_eq!(round_trip(&mut fresh, sink, vec![3]).await, (sink, vec![3]));
    })
    .await
    .expect("established and new users progress before neighbour timeout");
    // Release the unresolved neighbours' buffers, then use the very same
    // association. Temporary pressure must not turn into a sticky penalty.
    assert!(
        std::process::Command::new("ip")
            .args(["link", "set", "rr-wait", "down"])
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(round_trip(&mut busy, sink, vec![4]).await, (sink, vec![4]));
    assert_eq!(landing.stats.sessions_opened.load(Ordering::Relaxed), 3);
}

/// The first DATA may already have been delivered. After a path change
/// discard its unsendable retry, keeping the OPEN and later traffic viable.
#[tokio::test]
#[ignore = "requires RR_NETNS_MTU_TESTS=1 in a private network namespace"]
async fn netns_interface_mtu_drop_during_unconfirmed_retry() {
    assert_eq!(std::env::var("RR_NETNS_MTU_TESTS").as_deref(), Ok("1"));
    set_loopback_mtu(1_500);
    let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let peer = silent.local_addr().unwrap();
    let globals = XudpGlobalMap::new();
    let dest = Destination::from(peer);
    let mut assoc = XudpHandoffUdpAssociation::open(
        &line(peer, Some(1_500), 3_000),
        &FdBudget::new(1),
        &dest,
        USER,
        None,
        &globals,
        Instant::now(),
    )
    .await
    .unwrap();
    let packet = keep(peer, payload(1, 1_400));
    assoc
        .handle_uplink_packet(&packet, Some(&dest), Instant::now())
        .await
        .unwrap();
    assert_eq!(assoc.channel_stats().fragmented_datagrams, 0);
    set_loopback_mtu(1_280);
    let mut frame = Vec::new();
    assert!(
        timeout(
            Duration::from_millis(950),
            assoc.recv_downlink_frame(&mut frame)
        )
        .await
        .is_err(),
        "MTU feedback during a retry must not terminate the channel"
    );
    assert_eq!(assoc.channel_stats().too_big_feedback, 1);
    assert!(assoc.plpmtu() <= 1_252);
    let second = keep(peer, payload(2, 1_400));
    assoc
        .handle_uplink_packet(&second, Some(&dest), Instant::now())
        .await
        .unwrap();
    assert_eq!(assoc.channel_stats().fragmented_datagrams, 1);
    // The discarded opening datagram must not free its slot for a
    // different application datagram on the next OPEN retry.
    idle(&mut assoc, Duration::from_millis(1_100)).await;
    let mut wire = [0; 1_500];
    let mut fragments = 0;
    let mut retried = false;
    silent.readable().await.unwrap();
    while let Ok(n) = silent.try_recv(&mut wire) {
        match crate::protocol::handoff::udp::parse_header(&wire[..n])
            .unwrap()
            .0
        {
            PacketType::Open if fragments != 0 => retried = true,
            PacketType::Frag => fragments += 1,
            _ => {}
        }
    }
    assert!(retried);
    assert_eq!(fragments, assoc.channel_stats().fragments_sent);
    set_loopback_mtu(65_536);
}

/// Kernel feedback path: the interface MTU drops mid-session, so sends with
/// DF fail with `EMSGSIZE`; both ends re-packetize without losing a datagram
/// and nothing is IP-fragmented.
///
/// Run in a throwaway network namespace as root:
/// `sudo unshare -n <test-binary> --ignored --exact <name>` with
/// `RR_NETNS_MTU_TESTS=1`.
#[tokio::test]
#[ignore = "requires root in a private network namespace (sudo unshare -n) and RR_NETNS_MTU_TESTS=1"]
async fn netns_interface_mtu_drop_mid_session_repacketizes_without_loss() {
    assert_eq!(
        std::env::var("RR_NETNS_MTU_TESTS").as_deref(),
        Ok("1"),
        "refusing to change the MTU of a shared loopback"
    );
    set_loopback_mtu(65_536);
    fast_timers();
    let landing = start_landing(policy(None, true));
    let handoff = line(landing.address, None, 3_000);
    let globals = XudpGlobalMap::new();
    let (echo_a, _, _a) = echo(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await;
    let mut association = XudpHandoffUdpAssociation::open(
        &handoff,
        &FdBudget::new(1),
        &Destination::from(echo_a),
        USER,
        None,
        &globals,
        Instant::now(),
    )
    .await
    .expect("open");
    let big = payload(0x55, MAX_UDP_PAYLOAD_LEN);
    let (_, echoed) = round_trip(&mut association, echo_a, big.clone()).await;
    assert_eq!(echoed, big);
    idle(&mut association, Duration::from_secs(2)).await;
    assert!(
        association.plpmtu() > 7_000,
        "plpmtu {}",
        association.plpmtu()
    );
    set_loopback_mtu(1_280);
    // Every datagram arrives on the first attempt: EMSGSIZE is fed back and
    // the datagram re-packetized, never dropped.
    for size in [MAX_UDP_PAYLOAD_LEN, 1_252, 1_400, 3_000, 64] {
        let sent = payload(0x66, size);
        let (_, echoed) = round_trip(&mut association, echo_a, sent.clone()).await;
        assert_eq!(echoed, sent, "{size}-byte datagram after the MTU drop");
    }
    assert!(
        association.plpmtu() <= 1_280 - 28,
        "plpmtu {}",
        association.plpmtu()
    );
    assert!(association.channel_stats().too_big_feedback > 0);
    // A low-MTU path from the start (a 1280-byte IPv6-minimum link):
    // QUIC Initial-sized datagrams are fragmented by the channel.
    let mut fresh = XudpHandoffUdpAssociation::open(
        &handoff,
        &FdBudget::new(1),
        &Destination::from(echo_a),
        USER,
        None,
        &globals,
        Instant::now(),
    )
    .await
    .expect("open on a 1280-byte path");
    assert!(fresh.plpmtu() <= 1_252);
    for size in [1_200_usize, 1_252, MAX_UDP_PAYLOAD_LEN] {
        let sent = payload(0x77, size);
        let (_, echoed) = round_trip(&mut fresh, echo_a, sent.clone()).await;
        assert_eq!(echoed, sent);
    }
    assert!(fresh.channel_stats().fragmented_datagrams > 0);
    set_loopback_mtu(65_536);
}

#[derive(Default)]
struct ChannelTraffic {
    fragments_by_open: Vec<Vec<Vec<u8>>>,
    lost: Vec<PacketType>,
    data: usize,
    probes: usize,
    probe_acks: usize,
}

/// Forward all uplinks. Only the initial LANDING-to-LINE path can lose
/// packets. Both peers use a fixed MTU so a probe can only be a liveness check.
async fn observe_channel(
    landing: &Landing,
    destination: SocketAddr,
    downlink_loss: Duration,
    exercise: impl AsyncFnOnce(&mut XudpHandoffUdpAssociation<'_>),
) -> ChannelTraffic {
    let relay = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("relay");
    let handoff = line(relay.local_addr().expect("address"), Some(1_280), 5_000);
    let globals = XudpGlobalMap::new();
    let mut association = XudpHandoffUdpAssociation::open(
        &handoff,
        &FdBudget::new(1),
        &Destination::from(destination),
        USER,
        None,
        &globals,
        Instant::now(),
    )
    .await
    .expect("open");
    let mut run = std::pin::pin!(exercise(&mut association));
    let mut traffic = ChannelTraffic::default();
    let mut peer = None;
    let mut session = None;
    let mut buffer = vec![0; 65_536];
    let start = Instant::now();
    loop {
        let (length, from) = tokio::select! {
            () = &mut run => return traffic,
            received = relay.recv_from(&mut buffer) => received.expect("relay receive"),
        };
        let wire = &buffer[..length];
        let (kind, id, _) = crate::protocol::handoff::udp::parse_header(wire).expect("header");
        assert_eq!(*session.get_or_insert(id), id, "channel changed");
        let to = if from == landing.address {
            if start.elapsed() < downlink_loss {
                traffic.lost.push(kind);
                continue;
            }
            traffic.probe_acks += usize::from(kind == PacketType::ProbeAck);
            peer.expect("LINE sent OPEN first")
        } else {
            assert_eq!(*peer.get_or_insert(from), from, "LINE socket changed");
            match kind {
                PacketType::Open => traffic.fragments_by_open.push(Vec::new()),
                PacketType::Frag => traffic
                    .fragments_by_open
                    .last_mut()
                    .expect("OPEN")
                    .push(wire.to_vec()),
                PacketType::Data => traffic.data += 1,
                PacketType::Probe => traffic.probes += 1,
                _ => {}
            }
            landing.address
        };
        relay.send_to(wire, to).await.expect("relay send");
    }
}

#[tokio::test]
async fn lost_ack_and_reply_do_not_duplicate_the_opening_fragmented_datagram() {
    let landing = start_landing(policy(Some(1_280), true));
    let (target, seen, _echo) = echo(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await;
    let traffic = observe_channel(
        &landing,
        target,
        Duration::from_millis(600),
        async |association| {
            association
                .handle_uplink_packet(
                    &keep(target, payload(0x72, MAX_UDP_PAYLOAD_LEN)),
                    Some(&Destination::from(target)),
                    Instant::now(),
                )
                .await
                .expect("opening datagram");
            let mut frame = Vec::new();
            assert!(
                timeout(
                    Duration::from_secs(2),
                    association.recv_downlink_frame(&mut frame)
                )
                .await
                .is_err(),
                "the first echo was lost and must not be regenerated"
            );
            assert!(association.confirmed());
            assert_eq!(seen.load(Ordering::Relaxed), 1);
            let (source, echoed) = round_trip(association, target, b"after".to_vec()).await;
            assert_eq!(source, target);
            assert_eq!(echoed, b"after");
        },
    )
    .await;
    assert!(traffic.lost.contains(&PacketType::OpenAck));
    assert!(traffic.lost.contains(&PacketType::Frag));
    let (initial, retries) = traffic
        .fragments_by_open
        .split_first()
        .expect("opening attempt");
    assert!(initial.len() > 1);
    assert!(
        retries.contains(initial),
        "a retry must reuse the exact sealed fragments"
    );
    assert_eq!(seen.load(Ordering::Relaxed), 2);
    assert_eq!(landing.stats.uplink_datagrams.load(Ordering::Relaxed), 2);
    assert_eq!(landing.stats.sessions_opened.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn fixed_mtu_probes_keep_a_one_way_udp_flow_on_the_same_session() {
    let landing = start_landing(policy(Some(1_280), true));
    let sink = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("sink");
    let target = sink.local_addr().expect("destination");
    let traffic = observe_channel(&landing, target, Duration::ZERO, async |association| {
        let mut source = None;
        let mut received = [0; 16];
        let mut frame = Vec::new();
        for sequence in 0..7_u8 {
            association
                .handle_uplink_packet(
                    &keep(target, vec![sequence]),
                    Some(&Destination::from(target)),
                    Instant::now(),
                )
                .await
                .expect("one-way uplink");
            let (length, from) = timeout(Duration::from_secs(3), sink.recv_from(&mut received))
                .await
                .expect("uplink within deadline")
                .expect("sink receive");
            assert_eq!(&received[..length], &[sequence]);
            assert_eq!(*source.get_or_insert(from), from, "egress socket changed");
            assert!(
                timeout(
                    Duration::from_secs(1),
                    association.recv_downlink_frame(&mut frame)
                )
                .await
                .is_err(),
                "control packets must stay inside the channel"
            );
        }
        assert!(association.confirmed());
        sink.send_to(b"late reply", source.expect("egress"))
            .await
            .expect("reply");
        timeout(
            Duration::from_secs(3),
            association.recv_downlink_frame(&mut frame),
        )
        .await
        .expect("late reply within deadline")
        .expect("downlink");
        assert_eq!(
            decode_xudp_packet(&frame).expect("frame").0.payload,
            b"late reply"
        );
    })
    .await;
    assert!(traffic.probes > 0 && traffic.probe_acks > 0);
    assert_eq!(traffic.fragments_by_open.len(), 1, "no extra OPEN");
    assert_eq!(traffic.data, 7, "no extra DATA on a healthy path");
    assert_eq!(landing.stats.sessions_opened.load(Ordering::Relaxed), 1);
    assert_eq!(landing.stats.uplink_datagrams.load(Ordering::Relaxed), 7);
    assert_eq!(landing.stats.downlink_datagrams.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn ready_downlink_preserves_frame_limits_controls_and_overflow_across_uplink() {
    timeout(Duration::from_secs(3), exercise_downlink_batch())
        .await
        .expect("downlink stalled");
}

pub(super) async fn manual_landing(
    globals: &XudpGlobalMap,
) -> (
    XudpHandoffUdpAssociation<'_>,
    UdpSocket,
    SocketAddr,
    UdpChannel,
) {
    use crate::protocol::handoff::{
        HandoffReplayCache,
        udp::{OPEN_LEN, accept_open},
    };

    // A manual LANDING lets us queue an exact burst before LINE starts reading.
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = socket.local_addr().unwrap();
    let assoc = XudpHandoffUdpAssociation::open(
        &line(addr, Some(1_500), 3_000),
        &FdBudget::new(1),
        &Destination::from(addr),
        USER,
        None,
        globals,
        Instant::now(),
    )
    .await
    .unwrap();
    let mut open = [0; OPEN_LEN];
    let (_, peer) = socket.recv_from(&mut open).await.unwrap();
    let replay = HandoffReplayCache::new(1, Duration::from_secs(61)).unwrap();
    let (_, channel) = accept_open(&open, &policy(None, true).keys, &replay, unix(), 30).unwrap();

    (assoc, socket, peer, channel)
}

async fn exercise_downlink_batch() {
    use crate::protocol::handoff::udp::split_fragments;

    let globals = XudpGlobalMap::new();
    let (mut assoc, socket, peer, mut channel) = manual_landing(&globals).await;
    let addr = socket.local_addr().unwrap();
    let v6 = "[::1]:8443".parse::<SocketAddr>().unwrap();
    let mut wire = Vec::new();
    let mut send = async |kind, body: &[u8]| {
        channel.seal(kind, body, &mut wire).unwrap();
        socket.send_to(&wire, peer).await.unwrap();
    };
    let mut plain = Vec::new();
    for id in 0..5 {
        let source = if id % 2 == 0 { addr } else { v6 };
        encode_data_plaintext(source, &[id], &mut plain).unwrap();
        send(PacketType::Data, &plain).await;
    }
    send(PacketType::Probe, &0u32.to_be_bytes()).await;
    for (source, size) in [(v6, 1_452), (addr, MAX_UDP_PAYLOAD_LEN)] {
        encode_data_plaintext(source, &payload(9, size), &mut plain).unwrap();
        for frag in
            split_fragments(u32::try_from(size).unwrap(), &plain, 2_000.min(size - 1)).unwrap()
        {
            send(PacketType::Frag, &frag).await;
        }
    }
    send(PacketType::Close, &[]).await;

    let mut out = Vec::new();
    for ids in [0..4, 4..5] {
        let n = assoc.recv_downlink_batch(&mut out).await.unwrap();
        assert_eq!(n, out.len());
        let mut rest = out.as_slice();
        for id in ids {
            let (packet, used) = decode_xudp_packet(rest).unwrap();
            assert_eq!(packet.payload, [id]);
            let source = if id % 2 == 0 { addr } else { v6 };
            assert_eq!(packet.destination, Some(Destination::from(source)));
            rest = &rest[used..];
        }
        assert!(rest.is_empty());
    }

    // Probe belongs to the next turn. The following fragments complete two
    // frames that cannot share a Vision record. Keep the second one intact.
    for (source, size) in [(v6, 1_452), (addr, MAX_UDP_PAYLOAD_LEN)] {
        let n = assoc.recv_downlink_batch(&mut out).await.unwrap();
        let (packet, used) = decode_xudp_packet(&out).unwrap();
        assert_eq!(n, used);
        assert_eq!(packet.destination, Some(Destination::from(source)));
        assert_eq!(packet.payload, payload(9, size));
        assoc
            .handle_uplink_packet(
                &keep(addr, vec![8]),
                Some(&Destination::from(addr)),
                Instant::now(),
            )
            .await
            .unwrap();
    }
    let mut ack = [0; 128];
    let n = timeout(Duration::from_secs(1), socket.recv(&mut ack))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        channel.open(&ack[..n], &mut plain),
        Ok(PacketType::ProbeAck)
    );
    assert_eq!(assoc.downlink_datagrams(), 7);
    assert!(matches!(
        assoc.recv_downlink_batch(&mut out).await,
        Err(XudpSessionError::HandoffUdpClosed)
    ));
}
