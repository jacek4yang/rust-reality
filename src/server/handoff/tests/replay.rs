//! TCP and QUIC carry the same single-use HND1 authority.

use super::*;
use crate::{
    runtime::AdmissionKind,
    server::handoff::quic::test_pair,
    transport::{QuicStream, RelayStats},
};
use tokio::io::{AsyncRead, AsyncWrite};

#[tokio::test]
async fn tcp_then_quic_replay_cannot_dial_twice() {
    timeout(TEST_TIMEOUT, across_carriers(false))
        .await
        .expect("QUIC replay must close without disturbing TCP");
}

#[tokio::test]
async fn quic_then_tcp_replay_cannot_dial_twice() {
    timeout(TEST_TIMEOUT, across_carriers(true))
        .await
        .expect("TCP replay must close without disturbing QUIC");
}

async fn across_carriers(quic_first: bool) {
    let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("origin");
    let (message, upload) = transfer_fixture(&origin);
    let (client, server) = test_pair().await;
    let (mut tcp_line, tcp_socket) = tcp_pair().await;
    let (mut send, recv) = client.open_bi().await.expect("QUIC stream");
    // Queue identical bytes. Only the selected original is polled until
    // its first sealed response, so the winner is independent of scheduling.
    tcp_line.write_all(&message).await.expect("TCP transfer");
    send.write_all(&message).await.expect("QUIC transfer");
    let (response, request) = server.accept_bi().await.expect("QUIC accept");
    let (read, write) = tcp_line.into_split();
    let handler = test_landing_handler();
    let fd = handler.relay.fd_budget().clone();
    // Unlike a normal connection task, this test holds both complete
    // handlers in one future. Pin them separately to keep debug builds
    // within the standard test stack without changing poll order.
    let tcp = Box::pin(handler.handle(tcp_socket));
    let quic = Box::pin(handler.handle_quic(QuicStream::new(response, request)));
    if quic_first {
        verify(&handler, origin, quic, (recv, send), tcp, read, upload).await;
    } else {
        verify(&handler, origin, tcp, (read, write), quic, recv, upload).await;
    }
    assert!(
        client.close_reason().is_none(),
        "one stream cannot close the carrier"
    );
    drop(handler); // Retire any idle pipes retained by the TCP splice pool.
    assert_eq!(fd.in_use(), 0);
    assert_eq!(fd.underflows(), 0);
}

async fn verify(
    handler: &HandoffLandingHandler,
    origin: TcpListener,
    original: impl Future<Output = Result<RelayStats, HandoffLandingError>>,
    (mut replies, mut sender): (impl AsyncRead + Unpin, impl AsyncWrite + Unpin),
    replay: impl Future<Output = Result<RelayStats, HandoffLandingError>>,
    mut rejected: impl AsyncRead + Unpin,
    upload: Vec<u8>,
) {
    let traffic = async {
        assert_eq!(replies.read_u8().await.expect("first response"), 0x17);
        let (mut target, _) = origin.accept().await.expect("original dial");
        assert_eq!(handler.replay.entry_count(), 1);
        assert_eq!(handler.relay.fd_budget().in_use(), 1);
        assert!(matches!(
            replay.await,
            Err(HandoffLandingError::Protocol(HandoffError::Replay))
        ));
        let closed = rejected.read(&mut [0]).await;
        assert!(
            matches!(closed, Ok(0))
                || matches!(closed, Err(ref error) if error.kind() == io::ErrorKind::ConnectionReset)
        );
        assert_eq!(handler.replay.entry_count(), 1);
        assert_eq!(handler.relay.fd_budget().in_use(), 1);
        for kind in [AdmissionKind::PreAuthIdle, AdmissionKind::Handshake] {
            assert_eq!(handler.governor.in_flight(kind), 0);
        }

        // A rejected duplicate must leave the first stream alive. Finish the
        // entire downlink before sending Direct and its pipelined raw suffix.
        target.shutdown().await.expect("target half-close");
        replies
            .read_to_end(&mut Vec::new())
            .await
            .expect("downlink FIN");
        sender.write_all(&upload).await.expect("late Direct");
        sender.shutdown().await.expect("uplink FIN");
        let mut received = Vec::new();
        target
            .read_to_end(&mut received)
            .await
            .expect("destination FIN");
        assert_eq!(received, b"direct-raw");
    };
    let (result, ()) = tokio::join!(original, traffic);
    assert_eq!(
        result
            .expect("original session")
            .inbound_to_outbound_bytes(),
        10
    );
    // Both handlers have returned; any second connect is already observable.
    let listener = origin.into_std().expect("nonblocking origin");
    assert!(matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock));
}

/// The transfer and the peer's first post-transfer application record share
/// the same sequence. The Direct frame is followed by raw bytes in one write.
fn transfer_fixture(origin: &TcpListener) -> (Vec<u8>, Vec<u8>) {
    let state = test_state(Destination::new(
        Address::Ipv4(Ipv4Addr::LOCALHOST),
        origin.local_addr().expect("origin address").port(),
    ));
    let mut message = Vec::new();
    seal_transfer(
        &state,
        &HandoffPsk::new(PSK),
        &StaticX25519Key::new(&LANDING_SECRET).public_key(),
        [0x44; 32],
        unix_seconds().expect("clock"),
        &mut message,
    )
    .expect("single transfer");

    let (exported, ..) = state.into_parts().expect("peer state");
    let mut tls = resume_tls(exported).expect("peer records");
    let mut frame = Vec::new();
    VisionEncoder::with_padding_seed(USER, &[0x5a; 44])
        .encode(b"direct", VisionCommand::Direct, false, &mut frame)
        .expect("Direct frame");
    let mut upload = Vec::new();
    tls.client_records_mut()
        .seal_into(ContentType::ApplicationData, &frame, 0, &mut upload)
        .expect("seal at transferred sequence");
    upload.extend_from_slice(b"-raw");
    (message, upload)
}

#[tokio::test]
async fn quic_reset_during_direct_releases_destination_and_preserves_replay_entry() {
    timeout(TEST_TIMEOUT, async {
        let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("origin");
        let (message, upload) = transfer_fixture(&origin);
        let (client, server) = test_pair().await;
        let (mut send, mut recv) = client.open_bi().await.expect("QUIC stream");
        send.write_all(&message).await.expect("transfer");
        let (response, request) = server.accept_bi().await.expect("QUIC accept");
        let handler = test_landing_handler();
        let session = handler.handle_quic(QuicStream::new(response, request));
        let traffic = async {
            assert_eq!(recv.read_u8().await.expect("first response"), 0x17);
            let (mut target, _) = origin.accept().await.expect("destination");
            send.write_all(&upload).await.expect("Direct");
            let mut bytes = [0; 10];
            target.read_exact(&mut bytes).await.expect("raw uplink");
            assert_eq!(&bytes, b"direct-raw");
            send.reset(quinn::VarInt::from_u32(1)).expect("reset");
            let error = target
                .read(&mut [0])
                .await
                .expect_err("reset must abort destination");
            assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        };
        let (result, ()) = tokio::join!(session, traffic);
        assert!(matches!(
            result,
            Err(HandoffLandingError::Session(VisionSessionError::Relay(_)))
        ));
        assert_eq!(handler.replay.entry_count(), 1);
        assert_eq!(handler.relay.fd_budget().in_use(), 0);
        assert!(client.close_reason().is_none());
    })
    .await
    .expect("Direct reset must release the idle sibling");
}
