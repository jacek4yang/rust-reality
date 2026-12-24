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
