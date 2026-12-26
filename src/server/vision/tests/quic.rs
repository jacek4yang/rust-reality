//! Exercise both post-transfer roles on actual multiplexed QUIC streams.

use super::{
    Arc, AsyncReadExt, AsyncWriteExt, Duration, ResourceGovernorPolicy, TEST_TIMEOUT, USER,
    VERSION, VisionCommand, VisionDecoder, VisionEncoder, VisionMode, direct_handler, io,
    length_u64, read_tls_record, record, server_hello, tcp_pair, timeout, tls_states,
};
use crate::{
    protocol::reality::tls13::resume_application_halves,
    server::{
        handoff::{HandoffLineError, quic::test_pair},
        vision::run_quic_resumed_session,
    },
    transport::{QuicStream, RelayBackend, RelayDirection},
};
use tokio::sync::Semaphore;

/// Model the point immediately after the Handoff transfer has been consumed.
/// Opening alone does not make a stream visible on the remote endpoint.
async fn streams(
    line: &quinn::Connection,
    landing: &quinn::Connection,
) -> (QuicStream, QuicStream) {
    let (mut send, recv) = line.open_bi().await.expect("open");
    send.write_all(&[1]).await.expect("announce stream");
    let (response, mut request) = landing.accept_bi().await.expect("accept");
    request.read_exact(&mut [0]).await.expect("consume marker");
    (
        QuicStream::new(send, recv),
        QuicStream::new(response, request),
    )
}

#[tokio::test]
async fn direct_preserves_prefetch_pending_half_close_and_first_chunk_counts() {
    timeout(TEST_TIMEOUT, async {
        let (line, landing) = test_pair().await;
        let (outbound, mut inbound) = streams(&line, &landing).await;
        let (mut client, socket) = tcp_pair().await;
        let (destination, mut target) = tcp_pair().await;
        let handler = direct_handler(&ResourceGovernorPolicy::default());
        let (tls, _, mut client_read) = tls_states();
        let mut initial = Vec::new();
        VisionEncoder::with_padding_seed(USER, &[0x5a; 44])
            .encode(b"request", VisionCommand::Direct, false, &mut initial)
            .expect("prefetched direct");
        let hello = record(22, &server_hello(0x1301, true));
        let application = record(23, b"application");
        let framed = [hello, application].concat();
        let delivered = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
        let outbound = outbound.with_permit(permit, Arc::clone(&delivered));
        let forward = handler.relay_handoff_quic(socket, outbound, TEST_TIMEOUT);
        let resume = async {
            let (recv, send) = inbound.halves();
            let (reader, writer) =
                resume_application_halves(recv, b"pending".to_vec(), send, tls, false);
            let stats = run_quic_resumed_session(
                reader,
                writer,
                destination,
                USER,
                initial,
                &handler.relay,
                TEST_TIMEOUT,
            )
            .await
            .expect("resume");
            inbound
                .complete(RelayDirection::Downlink, TEST_TIMEOUT)
                .await
                .expect("downlink acknowledged");
            stats
        };
        let exchange = async {
            client.write_all(b"raw").await.expect("uplink");
            client.shutdown().await.expect("half close");
            let mut up = Vec::new();
            target
                .read_to_end(&mut up)
                .await
                .expect("target receives FIN");
            assert_eq!(up, b"requestpendingraw");
            let down = [framed.as_slice(), b"downstream"].concat();
            target.write_all(&down).await.expect("downlink after FIN");
            target.shutdown().await.expect("target half close");
            let mut decoder = VisionDecoder::new(USER);
            let mut response = Vec::new();
            let mut wire_len = 0;
            while decoder.mode() != VisionMode::Direct {
                let mut wire = read_tls_record(&mut client, TEST_TIMEOUT)
                    .await
                    .expect("TLS record")
                    .into_wire();
                let record = client_read.open_in_place(&mut wire).expect("TLS order");
                let payload = if wire_len == 0 {
                    assert_eq!(&record.plaintext()[..2], &[VERSION, 0]);
                    &record.plaintext()[2..]
                } else {
                    record.plaintext()
                };
                let mut decoded = Vec::new();
                decoder.decode(payload, &mut decoded).expect("vision");
                response.extend_from_slice(&decoded);
                wire_len += wire.len();
            }
            assert_eq!(response, framed);
            let mut raw = Vec::new();
            client.read_to_end(&mut raw).await.expect("client FIN");
            assert_eq!(raw, b"downstream");
            (wire_len + raw.len(), up.len(), down.len())
        };
        let (forwarded, resumed, (wire_len, up, down)) = tokio::join!(forward, resume, exchange);
        let forwarded = forwarded.expect("forward");
        assert_eq!(forwarded.inbound_to_outbound(), 3);
        assert_eq!(forwarded.outbound_to_inbound(), length_u64(wire_len));
        assert_eq!(resumed.uplink_bytes(), length_u64(up));
        assert_eq!(
            delivered.load(std::sync::atomic::Ordering::Relaxed),
            forwarded.outbound_to_inbound()
        );
        assert_eq!(resumed.downlink_bytes(), length_u64(down));
        assert_eq!(resumed.uplink_backend(), Some(RelayBackend::Buffered));
        assert_eq!(resumed.downlink_backend(), Some(RelayBackend::Buffered));
        assert_eq!(resumed.relay_backend(), None);
    })
    .await
    .expect("Direct must complete");
}

#[tokio::test]
async fn rejected_or_cancelled_probe_resets_only_its_stream_and_client() {
    timeout(TEST_TIMEOUT, async {
        let (line, landing) = test_pair().await;
        let handler = direct_handler(&ResourceGovernorPolicy::default());
        let slots = Arc::new(Semaphore::new(1));
        for case in ["non-tls", "timeout", "cancel"] {
            let (stream, mut remote) = streams(&line, &landing).await;
            let permit = Arc::clone(&slots).try_acquire_owned().expect("stream slot");
            let (mut client, socket) = tcp_pair().await;
            let deadline = if case == "timeout" {
                Duration::from_millis(20)
            } else {
                TEST_TIMEOUT
            };
            let probe = handler.relay_handoff_quic(
                socket,
                stream.with_permit(permit, Arc::default()),
                deadline,
            );
            if case == "cancel" {
                assert!(timeout(Duration::from_millis(20), probe).await.is_err());
            } else {
                if case == "non-tls" {
                    remote
                        .sender()
                        .write_all(&[22])
                        .await
                        .expect("invalid response");
                }
                assert!(matches!(
                    probe.await,
                    Err(HandoffLineError::LandingRejected)
                ));
            }
            assert_eq!(slots.available_permits(), 1);
            assert_eq!(
                client.read(&mut [0]).await.expect_err("TCP reset").kind(),
                io::ErrorKind::ConnectionReset
            );
            assert!(matches!(
                remote.halves().0.read(&mut [0]).await,
                Err(quinn::ReadError::Reset(_))
            ));
            assert!(line.close_reason().is_none());
        }
    })
    .await
    .expect("rejection must release the stream");
}

#[tokio::test]
async fn stream_reset_after_downlink_progress_never_becomes_clean_tcp_eof() {
    timeout(TEST_TIMEOUT, async {
        let (line, landing) = test_pair().await;
        let (stream, mut remote) = streams(&line, &landing).await;
        let handler = direct_handler(&ResourceGovernorPolicy::default());
        let (mut client, socket) = tcp_pair().await;
        let forward = handler.relay_handoff_quic(socket, stream, TEST_TIMEOUT);
        let exchange = async {
            remote
                .sender()
                .write_all(&[23, 3, 3])
                .await
                .expect("partial record");
            let mut prefix = [0; 3];
            client
                .read_exact(&mut prefix)
                .await
                .expect("delivered prefix");
            assert_eq!(prefix, [23, 3, 3]);
            drop(remote);
            assert_eq!(
                client.read(&mut [0]).await.expect_err("TCP reset").kind(),
                io::ErrorKind::ConnectionReset
            );
        };
        let (result, ()) = tokio::join!(forward, exchange);
        assert!(matches!(result, Err(HandoffLineError::Relay(_))));
        assert!(line.close_reason().is_none());
    })
    .await
    .expect("stream reset must interrupt the idle sibling");
}

#[tokio::test]
async fn final_line_handle_waits_for_ack_before_retirement_with_unread_uplink() {
    timeout(TEST_TIMEOUT, async {
        let (line, landing) = test_pair().await;
        let (mut stream, mut peer) = streams(&line, &landing).await;
        peer.sender().finish().expect("downlink FIN");
        assert_eq!(stream.halves().0.read(&mut [0]).await.expect("FIN"), None);
        // Keep the tail inside the peer's flow-control window, but larger
        // than the initial congestion window. The receiver is not polled.
        let payload = vec![0x37; 128 * 1024];
        stream.sender().write_all(&payload).await.expect("tail");
        stream.sender().finish().expect("upload FIN");
        drop(line);
        stream
            .complete(RelayDirection::Uplink, TEST_TIMEOUT)
            .await
            .expect("tail acknowledged");
        assert!(matches!(
            landing.closed().await,
            quinn::ConnectionError::ApplicationClosed(close) if close.error_code == 0u32.into()
        ));
        // Exercise Tokio's ordered AsyncRead path, as used by the relay.
        let mut received = Vec::new();
        AsyncReadExt::read_to_end(peer.halves().0, &mut received)
            .await
            .expect("buffer survives peer retirement");
        assert_eq!(received, payload);
    })
    .await
    .expect("final stream must drain");
}

#[tokio::test]
async fn tcp_fin_precedes_uplink_completion_and_only_clean_reader_stop_is_accepted() {
    timeout(TEST_TIMEOUT, async {
        let (line, landing) = test_pair().await;
        let handler = direct_handler(&ResourceGovernorPolicy::default());
        for code in [0, 1] {
            let (stream, mut peer) = streams(&line, &landing).await;
            let (mut client, socket) = tcp_pair().await;
            let forward = handler.relay_handoff_quic(socket, stream, TEST_TIMEOUT);
            let traffic = async {
                peer.sender()
                    .write_all(&[23, 3, 3])
                    .await
                    .expect("response");
                peer.sender().finish().expect("downlink FIN");
                let mut response = Vec::new();
                client
                    .read_to_end(&mut response)
                    .await
                    .expect("TCP FIN before upload ends");
                assert_eq!(response, [23, 3, 3]);
                // Simulate the successful LANDING TLS reader's implicit
                // STOP_SENDING(0), and separately an explicit abort.
                let before = line.stats().frame_rx.stop_sending;
                peer.halves()
                    .0
                    .stop(quinn::VarInt::from_u32(code))
                    .expect("stop reading");
                while line.stats().frame_rx.stop_sending == before {
                    tokio::task::yield_now().await;
                }
                client.shutdown().await.expect("late TCP half-close");
            };
            let (result, ()) = tokio::join!(forward, traffic);
            if code == 0 {
                assert_eq!(result.expect("clean close").outbound_to_inbound(), 3);
            } else {
                assert!(matches!(
                    result,
                    Err(HandoffLineError::Relay(error))
                        if error.kind() == io::ErrorKind::ConnectionReset
                ));
            }
        }
    })
    .await
    .expect("half-close must not wait on the peer direction");
}

#[tokio::test]
async fn pending_completion_is_bounded_and_releases_the_stream_slot() {
    timeout(TEST_TIMEOUT, async {
        let (line, landing) = test_pair().await;
        let (stream, mut peer) = streams(&line, &landing).await;
        let slots = Arc::new(Semaphore::new(1));
        let permit = slots.clone().try_acquire_owned().expect("slot");
        // Leave the send side open to keep Quinn's stopped() pending without
        // depending on a packet drop or racing localhost acknowledgements.
        let error = stream
            .with_permit(permit, Arc::default())
            .complete(RelayDirection::Uplink, Duration::from_millis(20))
            .await
            .expect_err("missing acknowledgement must time out");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(slots.available_permits(), 1);
        assert!(matches!(
            peer.halves().0.read(&mut [0]).await,
            Err(quinn::ReadError::Reset(_))
        ));
        assert!(line.close_reason().is_none());
    })
    .await
    .expect("deadline must release the stream");
}
