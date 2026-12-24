use super::*;

#[test]
fn a_stale_ack_high_delay_and_loss_each_prefer_tcp_and_can_recover() {
    let start = Instant::now();
    let mut stats = ConnectionStats::default();
    let mut health = Health::new(&stats, start);
    let rtt = Duration::from_millis(95);
    let usable = |health: &Health, now| health.usable(rtt, now, Some(rtt));
    assert!(usable(&health, start));
    assert!(!health.usable(Duration::from_millis(300), start, Some(rtt)));
    assert!(!health.usable(Duration::from_millis(1100), start, None));
    stats.frame_rx.acks += 1;
    health.observe(&stats, start + SAMPLE);
    let silence = start + Duration::from_secs(4);
    health.observe(&stats, silence);
    assert!(!usable(&health, silence));
    stats.frame_rx.acks += 1;
    health.observe(&stats, silence);
    assert!(usable(&health, silence));
    stats.path.sent_packets += 40;
    stats.path.lost_packets += 4;
    health.observe(&stats, silence);
    assert!(!usable(&health, silence));
    stats.frame_rx.acks += 1;
    stats.path.sent_packets += 100;
    stats.path.lost_packets += 1;
    health.observe(&stats, silence + BACKOFF);
    assert!(usable(&health, silence + BACKOFF));
}

#[tokio::test(start_paused = true)]
async fn retry_is_bounded_and_continues_rotating_addresses() {
    let mut state = State::default();
    for delay in [5, 10, 20, 40, 80, 80, 80] {
        state.back_off();
        assert_eq!(
            state.retry.unwrap(),
            Instant::now() + Duration::from_secs(delay)
        );
    }
    assert_eq!(state.failures, 7);
}

#[tokio::test]
async fn checkout_is_nonblocking_limited_and_retirement_preserves_active_streams() {
    let budget = FdBudget::new(16);
    let addr = SocketAddr::from(([127, 0, 0, 1], 0));
    let server =
        super::super::server_endpoint(addr, &[5; 32], budget.try_acquire(1).unwrap()).unwrap();
    let pool = Arc::new(Pool::new(server.local_addr().unwrap().port(), &[5; 32]).unwrap());
    let host = Arc::from("127.0.0.1");
    let timeout = Duration::from_secs(3);
    let connector = DestinationConnector::new(timeout);
    let checkout = || pool.checkout(&host, &connector, &budget, timeout, None);
    time::timeout(timeout, async {
        let pressure = budget.try_acquire(15).unwrap();
        assert!(checkout().is_none());
        assert!(pool.lock().task.is_none());
        pool.warm_after_bulk(&host, &connector, &budget, timeout);
        assert!(pool.lock().task.is_none());
        drop(pressure);
        assert!(checkout().is_none());
        assert!(pool.lock().task.is_none());
        assert!(checkout().is_none());
        let peer = server.accept().await.unwrap().await.unwrap();
        while pool.lock().session.is_none() {
            tokio::task::yield_now().await;
        }
        assert_eq!(budget.in_use(), 2);
        pool.warm_after_bulk(&host, &connector, &budget, timeout);
        let mut streams: Vec<_> = (0..STREAMS).map(|_| checkout().unwrap()).collect();
        assert!(checkout().is_none());
        assert_eq!(budget.in_use(), 2);
        pool.retire();
        pool.warm_after_bulk(&host, &connector, &budget, timeout);
        assert!(pool.lock().task.is_none());
        assert!(checkout().is_none());
        streams[0].sender().write_all(b"active").await.unwrap();
        streams[0].sender().finish().unwrap();
        let (_, mut recv) = peer.accept_bi().await.unwrap();
        assert_eq!(recv.read_to_end(6).await.unwrap(), b"active");
    })
    .await
    .expect("the background dial must yield and retain only one connection");
}

#[tokio::test]
async fn unavailable_udp_never_blocks_checkout_or_spawns_parallel_dials() {
    let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = sink.local_addr().unwrap().port();
    let pool = Arc::new(Pool::new(port, &[6; 32]).unwrap());
    let host = Arc::from("127.0.0.1");
    let timeout = Duration::from_millis(100);
    let connector = DestinationConnector::new(timeout);
    let budget = FdBudget::new(8);
    let checkout = || pool.checkout(&host, &connector, &budget, timeout, None);
    for _ in 0..100 {
        assert!(checkout().is_none());
    }
    time::timeout(Duration::from_secs(3), async {
        sink.recv(&mut [0; 1500]).await.unwrap();
        assert_eq!(budget.in_use(), 1);
        while pool.lock().task.is_some() {
            time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert!(checkout().is_none());
    pool.warm_after_bulk(&host, &connector, &budget, timeout);
    let state = pool.lock();
    assert_eq!(state.failures, 1);
    assert!(state.task.is_none());
}

#[test]
fn downlink_overhead_uses_deltas_and_exempts_small_control_bursts() {
    let now = Instant::now();
    let mut stats = ConnectionStats::default();
    stats.udp_rx.bytes = 3_000;
    let mut health = Health::new(&stats, now);
    let rtt = Duration::from_millis(100);
    health.drained(7_000, 0, now);
    assert!(health.usable(rtt, now, None));
    health.drained(1_257_000, 1_000_000, now);
    assert!(health.usable(rtt, now, None));
    health.drained(2_507_001, 1_000_000, now);
    assert!(!health.usable(rtt, now, None));
    stats.frame_rx.acks += 1;
    health.observe(&stats, now + BACKOFF);
    assert!(health.usable(rtt, now + BACKOFF, None));
}

#[test]
fn cold_requests_and_bulk_completions_have_separate_deadlines() {
    let start = Instant::now();
    let mut demand = Demand::default();
    assert!(!demand.repeated(start));
    let later = start + BURST + Duration::from_nanos(1);
    assert!(!demand.repeated(later));
    assert!(demand.repeated(later + BURST));

    assert!(!demand.expired(start, start + QUIET - SAMPLE));
    assert!(demand.expired(start, start + QUIET));
    demand.last_bulk = Some(start);
    assert!(!demand.expired(start, start + QUIET));
    assert!(!demand.expired(start, start + BULK_QUIET - SAMPLE));
    let renewed = start + Duration::from_secs(9);
    demand.last_bulk = Some(renewed);
    assert!(!demand.expired(start, start + BULK_QUIET));
    assert!(demand.expired(start, renewed + BULK_QUIET));
    let new_use = renewed + BULK_QUIET - SAMPLE;
    assert!(!demand.expired(new_use, renewed + BULK_QUIET));
    assert!(demand.expired(new_use, new_use + QUIET));
}

#[test]
fn repeated_streams_cannot_keep_an_unacknowledged_path_eligible() {
    let start = Instant::now();
    let mut health = Health::new(&ConnectionStats::default(), start);
    let latency = Duration::from_millis(100);
    let tcp = Some(latency);
    let later = |ms| start + Duration::from_millis(ms);
    assert!(!health.stalled(later(500), 0, tcp));
    health.opened(start, 7);
    health.opened(later(150), 7);
    assert!(!health.stalled(later(199), 7, tcp));
    assert!(health.stalled(later(200), 7, tcp));
    assert!(!health.stalled(later(200), 8, tcp));
    health.opened(later(200), 8);
    let fast = Some(Duration::from_millis(3));
    assert!(!health.stalled(later(379), 8, fast));
    assert!(health.stalled(later(380), 8, fast));
    assert!(!health.stalled(later(1199), 8, None));
    assert!(health.stalled(later(1200), 8, None));
    // Reading counters on demand must not move the driver's freshness clock.
    assert!(!health.usable(latency, later(1200), tcp));
}

#[test]
fn repeated_waste_backs_off_and_a_clean_batch_resets_the_penalty() {
    let mut now = Instant::now();
    let mut health = Health::new(&ConnectionStats::default(), now);
    let mut bytes = 0;
    for seconds in [5, 10, 20, 20] {
        bytes += 256 * 1024;
        health.drained(bytes, 128 * 1024, now);
        let end = now + Duration::from_secs(seconds);
        assert_eq!(health.hold_until, Some(end));
        health.hold(now + BACKOFF);
        bytes += 100;
        health.drained(bytes, 0, now + SAMPLE);
        assert_eq!(health.hold_until, Some(end));
        now = end;
    }
    bytes += 256 * 1024;
    health.drained(bytes, 240 * 1024, now);
    health.drained(bytes + 256 * 1024, 128 * 1024, now);
    assert_eq!(health.hold_until, Some(now + BACKOFF));
}

#[test]
fn recovery_requires_two_ack_samples_and_never_overrides_loss() {
    let start = Instant::now();
    let mut stats = ConnectionStats::default();
    let tcp = Some(Duration::from_millis(100));
    stats.path.rtt = Duration::from_millis(350);
    let mut health = Health::new(&stats, start);
    let mut at = start;
    for (rtt, ack, usable) in [
        (250, true, false),
        (245, false, false),
        (240, true, true),
        (245, true, false),
        (230, true, false),
        (220, true, true),
    ] {
        stats.path.rtt = Duration::from_millis(rtt);
        stats.frame_rx.acks += u64::from(ack);
        at += SAMPLE;
        health.observe(&stats, at);
        assert_eq!(health.usable(stats.path.rtt, at, tcp), usable);
    }
    assert!(!health.usable(Duration::from_millis(230), at, tcp));
    assert!(!health.usable(Duration::from_millis(301), at, tcp));
    health.hold(at + BACKOFF);
    assert!(!health.usable(stats.path.rtt, at, tcp));
}
