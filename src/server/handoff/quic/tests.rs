use super::*;

#[tokio::test]
async fn mutually_authenticated_stream_is_bidirectional() {
    let (client, server) = test_pair().await;
    assert!(client.max_datagram_size().is_none());
    let (mut tx, mut rx) = client.open_bi().await.unwrap();
    tx.write_all(b"hello").await.unwrap();
    tx.finish().unwrap();
    let (mut send, mut recv) = server.accept_bi().await.unwrap();
    assert_eq!(recv.read_to_end(5).await.unwrap(), b"hello");
    send.write_all(b"world").await.unwrap();
    send.finish().unwrap();
    assert_eq!(rx.read_to_end(5).await.unwrap(), b"world");
}

#[tokio::test]
async fn other_psk_cannot_establish_a_carrier_or_send_early_data() {
    let budget = crate::transport::FdBudget::new(8);
    let addr = SocketAddr::from(([127, 0, 0, 1], 0));
    let server = server_endpoint(addr, &[1; 32], budget.try_acquire(1).unwrap()).unwrap();
    let client = socket::endpoint(addr, None, budget.try_acquire(1).unwrap()).unwrap();
    let dial = client
        .connect_with(
            client_config(&[2; 32]).unwrap(),
            server.local_addr().unwrap(),
            tls::LANDING,
        )
        .unwrap()
        .into_0rtt()
        .err()
        .expect("no early HND1");
    let (dial, accepted) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(dial, async { server.accept().await.unwrap().await })
    })
    .await
    .unwrap();
    assert!(dial.is_err());
    assert!(accepted.is_err());
}

#[tokio::test]
async fn a_stalled_download_leaves_credit_for_an_independent_response() {
    use futures_util::FutureExt as _;

    let (client, server) = test_pair().await;
    tokio::time::timeout(Duration::from_secs(10), async {
        let (mut first, mut stalled) = client.open_bi().await.unwrap();
        first.finish().unwrap();
        let (mut large, _) = server.accept_bi().await.unwrap();
        let payload = vec![0x73; 3 * 1024 * 1024];
        large.write_all(&payload).await.unwrap();
        assert!(large.write(b"x").now_or_never().is_none());

        let (mut second, mut reply) = client.open_bi().await.unwrap();
        second.finish().unwrap();
        let (mut small, _) = server.accept_bi().await.unwrap();
        small.write_all(b"ok").await.unwrap();
        small.finish().unwrap();
        assert_eq!(reply.read_to_end(2).await.unwrap(), b"ok");

        large.finish().unwrap();
        assert_eq!(stalled.read_to_end(payload.len()).await.unwrap(), payload);
    })
    .await
    .expect("an unread stream must not block other downloads");
}
