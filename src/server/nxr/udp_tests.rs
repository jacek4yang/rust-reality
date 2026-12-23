use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time,
};

use super::{NxrAuthenticator, NxrLandingError, NxrLandingHandler, NxrReplayCache};
use crate::{
    config::node::network::{DialPolicy, NetworkConfig},
    network::NetworkEnvironment,
    protocol::{
        nxr::NxrKey,
        nxr_udp::{
            DIR_LANDING_TO_LINE, DIR_LINE_TO_LANDING, FRAME_TYPE_DATAGRAM, NxrUdpSeq,
            NxrUdpSessionKey, encode_frame, encode_udp_open, next_frame, open_authenticated_prefix,
        },
        vless::{Address, Destination},
    },
    server::connector::{DestinationConnectError, DestinationConnector},
    transport::{TcpRelay, TcpRelayConfig, relay::RelayStats},
};

fn landing_handler(key: [u8; 32]) -> NxrLandingHandler {
    let relay = TcpRelay::new(
        TcpRelayConfig::for_test(),
        crate::transport::FdBudget::new(4_096),
    )
    .expect("relay");
    let cache = NxrReplayCache::new(8, Duration::from_secs(60)).expect("cache policy must compile");
    NxrLandingHandler::new(
        NxrAuthenticator::new(NxrKey::new(key), cache, 30),
        Duration::from_secs(2),
        Duration::from_secs(2),
        relay,
        Duration::from_secs(5),
    )
}

const UDP_KEY: [u8; 32] = [0x42; 32];
const LANDING_IP: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
const WAIT: Duration = Duration::from_secs(2);

async fn open_udp(
    handler: NxrLandingHandler,
    dest: &Destination,
) -> (
    TcpStream,
    NxrUdpSessionKey,
    tokio::task::JoinHandle<Result<RelayStats, NxrLandingError>>,
) {
    let key = NxrKey::new(UDP_KEY);
    let listener = TcpListener::bind((LANDING_IP, 0)).await.unwrap();
    let land_addr = listener.local_addr().unwrap();
    let land_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        handler.handle(stream).await
    });

    let mut client = TcpStream::connect(land_addr).await.unwrap();
    let mut open = Vec::new();
    encode_udp_open(
        dest,
        [0x11; 16],
        super::request::unix_seconds().unwrap(),
        [0x99; 16],
        &key,
        &mut open,
    )
    .unwrap();
    client.write_all(&open).await.unwrap();
    let session = NxrUdpSessionKey::derive(&key, open_authenticated_prefix(&open).unwrap());
    (client, session, land_task)
}

fn datagram(
    session: &NxrUdpSessionKey,
    seq: u32,
    destination: Option<&Destination>,
    payload: &[u8],
) -> Vec<u8> {
    let mut frame = Vec::new();
    encode_frame(
        session,
        DIR_LINE_TO_LANDING,
        FRAME_TYPE_DATAGRAM,
        seq,
        destination,
        payload,
        &mut frame,
    )
    .unwrap();
    frame
}

async fn receive(echo: &UdpSocket, payload: &[u8]) -> SocketAddr {
    let mut buf = [0_u8; 64];
    let (n, from) = time::timeout(WAIT, echo.recv_from(&mut buf))
        .await
        .expect("echo recv")
        .unwrap();
    assert_eq!(&buf[..n], payload);
    from
}

#[tokio::test]
async fn nxr_udp_landing_echo_round_trip() {
    let echo = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let dest = Destination::from(echo.local_addr().unwrap());
    let (mut client, session, land_task) = open_udp(landing_handler(UDP_KEY), &dest).await;
    let frame = datagram(&session, 0, Some(&dest), b"hello-nxr-udp");
    client.write_all(&frame).await.unwrap();

    let from = receive(&echo, b"hello-nxr-udp").await;
    assert_eq!(from.ip(), LANDING_IP);
    echo.send_to(b"echo-ok", from).await.unwrap();

    let mut reply_buf = vec![0_u8; 0];
    // Read until one complete frame arrives.
    let mut scratch = [0_u8; 4096];
    let deadline = time::Instant::now() + Duration::from_secs(2);
    let mut seq_in = NxrUdpSeq::new();
    let reply = loop {
        let n = time::timeout_at(deadline, client.read(&mut scratch))
            .await
            .expect("reply read timeout")
            .unwrap();
        assert!(n > 0);
        reply_buf.extend_from_slice(&scratch[..n]);
        if let Some((frame, _)) = next_frame(&reply_buf, &session, DIR_LANDING_TO_LINE).unwrap() {
            seq_in.accept_in(frame.seq).unwrap();
            break (frame.payload.to_vec(), frame.destination);
        }
    };
    assert_eq!(reply.0, b"echo-ok");
    assert_eq!(reply.1, Some(dest));

    // An oversized UDP reply must not become a valid truncated datagram.
    echo.send_to(
        &vec![0x5a; crate::protocol::nxr_udp::NXR_UDP_MAX_PAYLOAD + 1],
        from,
    )
    .await
    .unwrap();
    assert_eq!(
        time::timeout(Duration::from_secs(2), client.read(&mut scratch))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    assert!(matches!(
        time::timeout(Duration::from_secs(2), land_task)
            .await
            .unwrap()
            .unwrap(),
        Err(super::NxrLandingError::UdpProtocol(
            crate::protocol::nxr_udp::NxrUdpError::Payload
        ))
    ));
}

#[tokio::test]
async fn nxr_udp_resolves_authenticated_open_and_keep_on_landing() {
    let first = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let second = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let name = |socket: &UdpSocket| {
        Destination::new(
            Address::Domain("localhost".to_owned()),
            socket.local_addr().unwrap().port(),
        )
    };
    let mut handler = landing_handler(UDP_KEY);
    handler.connector = DestinationConnector::with_environment(
        WAIT,
        NetworkConfig {
            ip: Some(DialPolicy::Ipv4Only),
        },
        NetworkEnvironment::detect(),
    );
    let budget = handler.relay.fd_budget().clone();
    let (mut client, session, landing) = open_udp(handler, &name(&first)).await;
    // LINE omits the destination in the first frame and on unchanged Keep.
    client
        .write_all(&datagram(&session, 0, None, b"open"))
        .await
        .unwrap();
    let from = receive(&first, b"open").await;
    assert_eq!(from.ip(), LANDING_IP);
    let mut batch = datagram(&session, 1, Some(&name(&second)), b"rewrite");
    batch.extend(datagram(&session, 2, None, b"keep"));
    client.write_all(&batch).await.unwrap();
    assert_eq!(receive(&second, b"rewrite").await, from);
    assert_eq!(receive(&second, b"keep").await, from);
    assert_eq!(budget.in_use(), 1);
    drop(client);
    time::timeout(WAIT, landing)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(budget.in_use(), 0);
}

#[tokio::test]
async fn nxr_udp_dns_timeout_on_keep_cannot_send_to_previous_target() {
    let echo = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let dest = Destination::from(echo.local_addr().unwrap());
    let mut handler = landing_handler(UDP_KEY);
    // An exhausted DNS deadline must leave literal destinations unaffected.
    handler.connector = handler.connector.with_timeout(Duration::ZERO);
    let budget = handler.relay.fd_budget().clone();
    let (mut client, session, landing) = open_udp(handler, &dest).await;
    client
        .write_all(&datagram(&session, 0, None, b"literal"))
        .await
        .unwrap();
    receive(&echo, b"literal").await;
    let name = Destination::new(Address::Domain("localhost".to_owned()), dest.port());
    let mut batch = datagram(&session, 1, Some(&name), b"rewrite");
    batch.extend(datagram(&session, 2, None, b"no stale target"));
    client.write_all(&batch).await.unwrap();
    assert!(matches!(
        time::timeout(WAIT, landing).await.unwrap().unwrap(),
        Err(NxrLandingError::Destination(
            DestinationConnectError::TimedOut { .. }
        ))
    ));
    assert_eq!(budget.in_use(), 0);
    assert_eq!(
        echo.into_std()
            .unwrap()
            .recv_from(&mut [0; 64])
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn nxr_udp_cross_family_keeps_delayed_replies_and_releases_both_permits_on_cancel() {
    let Ok(echo6) = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).await else {
        eprintln!("skipping: no IPv6 loopback on this host");
        return;
    };
    let echo4 = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let dest4 = Destination::from(echo4.local_addr().unwrap());
    let dest6 = Destination::from(echo6.local_addr().unwrap());
    let handler = landing_handler(UDP_KEY);
    let budget = handler.relay.fd_budget().clone();
    let (mut client, session, landing) = open_udp(handler, &dest4).await;
    client
        .write_all(&datagram(&session, 0, None, b"v4"))
        .await
        .unwrap();
    let from4 = receive(&echo4, b"v4").await;
    assert_eq!(from4.ip(), LANDING_IP);
    assert_eq!(budget.in_use(), 1);
    client
        .write_all(&datagram(&session, 1, Some(&dest6), b"v6"))
        .await
        .unwrap();
    let from6 = receive(&echo6, b"v6").await;
    assert_eq!(from6.ip(), Ipv6Addr::LOCALHOST);
    assert_eq!(budget.in_use(), 2);
    for (seq, socket, from, source) in [(0, &echo4, from4, dest4), (1, &echo6, from6, dest6)] {
        socket.send_to(b"reply", from).await.unwrap();
        let mut expected = Vec::new();
        encode_frame(
            &session,
            DIR_LANDING_TO_LINE,
            FRAME_TYPE_DATAGRAM,
            seq,
            Some(&source),
            b"reply",
            &mut expected,
        )
        .unwrap();
        let mut reply = vec![0; expected.len()];
        time::timeout(WAIT, client.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, expected);
    }
    landing.abort();
    assert!(landing.await.unwrap_err().is_cancelled());
    assert_eq!(budget.in_use(), 0);
    assert_eq!(budget.underflows(), 0);
}

#[tokio::test]
async fn tcp_open_still_relays_bytes() {
    // Non-regression: TCP NXR path unchanged.
    let key_bytes = [0x33_u8; 32];
    let key = NxrKey::new(key_bytes);
    let dest_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let dest_addr = dest_listener.local_addr().unwrap();
    let dest = Destination::new(Address::Ipv4(Ipv4Addr::new(127, 0, 0, 1)), dest_addr.port());
    let dest_task = tokio::spawn(async move {
        let (mut stream, _) = dest_listener.accept().await.unwrap();
        let mut buf = [0_u8; 16];
        let n = stream.read(&mut buf).await.unwrap();
        stream.write_all(&buf[..n]).await.unwrap();
    });

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let land_addr = listener.local_addr().unwrap();
    let handler = landing_handler(key_bytes);
    let land_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        handler.handle(stream).await
    });

    let mut client = TcpStream::connect(land_addr).await.unwrap();
    let mut open = Vec::new();
    crate::protocol::nxr::encode_request(
        &dest,
        super::request::unix_seconds().unwrap(),
        [0x22; 16],
        &key,
        &mut open,
    )
    .unwrap();
    client.write_all(&open).await.unwrap();
    client.write_all(b"tcp-payload").await.unwrap();
    let mut buf = [0_u8; 16];
    let n = time::timeout(Duration::from_secs(2), client.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"tcp-payload");
    dest_task.await.unwrap();
    land_task.abort();
}
