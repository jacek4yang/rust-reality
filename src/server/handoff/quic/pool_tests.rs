use super::*;

const DOWNLOAD: Transfer = Transfer {
    quic: false,
    uplink: 100,
    downlink: 1024 * 1024,
    elapsed: Duration::from_millis(750),
};
const SMALL: Transfer = Transfer {
    downlink: 256,
    ..DOWNLOAD
};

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
async fn bounded_checkout_never_queues_for_credit_and_retirement_preserves_active_streams() {
    let budget = FdBudget::new(16);
    let addr = SocketAddr::from(([127, 0, 0, 1], 0));
    let server =
        super::super::server_endpoint(addr, &[5; 32], budget.try_acquire(1).unwrap()).unwrap();
    let pool = Arc::new(Pool::new(server.local_addr().unwrap().port(), &[5; 32]).unwrap());
    let host = Arc::from("127.0.0.1");
    let timeout = Duration::from_secs(3);
    let connector = DestinationConnector::new(timeout);
    let checkout = || pool.checkout(&host, &connector, &budget, timeout, (None, false), 0);
    time::timeout(timeout, async {
        let pressure = budget.try_acquire(15).unwrap();
        assert!(checkout().await.is_none());
        assert!(pool.lock().task.is_none());
        pool.relay_completed(&host, &connector, &budget, timeout, 0, DOWNLOAD);
        {
            let mut state = pool.lock();
            assert!(state.task.is_none());
            assert!(!state.demand.recent_bulk(Instant::now()));
            assert!(state.demand.slot(0).is_some());
        }
        drop(pressure);
        assert!(checkout().await.is_none());
        assert!(pool.lock().task.is_none());
        assert!(checkout().await.is_none());
        let peer = server.accept().await.unwrap().await.unwrap();
        while pool.lock().session.is_none() {
            tokio::task::yield_now().await;
        }
        assert_eq!(budget.in_use(), 2);
        pool.relay_completed(&host, &connector, &budget, timeout, 0, DOWNLOAD);
        let mut streams: Vec<_> = futures_util::future::join_all((0..STREAMS).map(|_| checkout()))
            .await
            .into_iter()
            .map(Option::unwrap)
            .collect();
        assert!(checkout().await.is_none());
        assert_eq!(budget.in_use(), 2);
        pool.retire();
        pool.relay_completed(&host, &connector, &budget, timeout, 0, DOWNLOAD);
        assert!(pool.lock().task.is_none());
        assert!(checkout().await.is_none());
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
    let checkout = || pool.checkout(&host, &connector, &budget, timeout, (None, false), 0);
    for _ in 0..100 {
        assert!(checkout().await.is_none());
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
    assert!(checkout().await.is_none());
    pool.relay_completed(&host, &connector, &budget, timeout, 0, DOWNLOAD);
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

#[test]
fn jitter_requires_a_wide_recent_spread_and_a_tcp_comparison() {
    let start = Instant::now();
    let tcp = Some(Duration::from_millis(100));
    let mut stats = ConnectionStats::default();
    stats.path.rtt = Duration::from_millis(100);
    stats.path.min_rtt = Duration::from_millis(40);
    let mut health = Health::new(&stats, start);
    stats.frame_rx.acks += 1;
    health.observe(&stats, start);
    assert!(health.jittery(start, tcp));
    assert!(!health.jittery(start, None));
    assert!(!health.jittery(start, Some(Duration::from_millis(50))));
    let later = start + BACKOFF * 2;
    stats.frame_rx.acks += 1;
    health.observe(&stats, later);
    assert!(!health.jittery(later, tcp));
    stats.path.rtt += Duration::from_millis(11);
    stats.frame_rx.acks += 1;
    health.observe(&stats, later);
    assert!(health.jittery(later, tcp));

    // A UDP-only latency step must not keep the connection on TCP for
    // ten seconds after the actual path has recovered.
    stats.path.min_rtt = Duration::from_millis(100);
    stats.path.rtt = Duration::from_millis(500);
    let mut step = Health::new(&stats, start);
    stats.frame_rx.acks += 1;
    step.observe(&stats, start);
    assert!(!step.jittery(start, tcp));
}

#[tokio::test]
async fn available_tcp_skips_small_dials_and_unconfirmed_probes_never_open_transfers() {
    let budget = FdBudget::new(16);
    let server = super::super::server_endpoint(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &[5; 32],
        budget.try_acquire(1).unwrap(),
    )
    .unwrap();
    let pool = Arc::new(Pool::new(server.local_addr().unwrap().port(), &[5; 32]).unwrap());
    let host = Arc::from("127.0.0.1");
    let timeout = Duration::from_secs(3);
    let connector = DestinationConnector::new(timeout);
    let checkout = || {
        pool.checkout(
            &host,
            &connector,
            &budget,
            timeout,
            (Some(Duration::from_millis(100)), true),
            0,
        )
    };
    for _ in 0..3 {
        assert!(checkout().await.is_none());
    }
    assert!(pool.lock().task.is_none());
    pool.relay_completed(&host, &connector, &budget, timeout, 0, DOWNLOAD);
    let peer = time::timeout(timeout, async {
        let peer = server.accept().await.unwrap().await.unwrap();
        while pool.lock().session.is_none() {
            tokio::task::yield_now().await;
        }
        peer
    })
    .await
    .unwrap();
    let (slots, _keep_open) = {
        let state = pool.lock();
        let session = state.session.as_ref().unwrap();
        (session.slots.clone(), session.connection.clone())
    };
    // The first bulk completion only warmed the path.
    assert!(matches!(checkout().now_or_never(), Some(None)));
    assert!(peer.accept_uni().now_or_never().is_none());
    // The first poll queues just a FIN, before the peer task can run.
    pool.relay_completed(&host, &connector, &budget, timeout, 0, DOWNLOAD);
    let mut pending = Box::pin(checkout());
    assert!(pending.as_mut().now_or_never().is_none());
    assert_eq!(slots.available_permits(), STREAMS as usize - 1);
    drop(pending);
    assert_eq!(slots.available_permits(), STREAMS as usize);
    let mut empty = time::timeout(timeout, peer.accept_uni())
        .await
        .unwrap()
        .unwrap();
    assert!(empty.read_to_end(0).await.unwrap().is_empty());

    pool.relay_completed(&host, &connector, &budget, timeout, 0, DOWNLOAD);
    let mut pending = Box::pin(checkout());
    assert!(pending.as_mut().now_or_never().is_none());
    let pressure = budget.try_acquire(13).unwrap();
    assert!(pending.await.is_none());
    drop(pressure);
    assert_eq!(slots.available_permits(), STREAMS as usize);
    pool.relay_completed(&host, &connector, &budget, timeout, 0, DOWNLOAD);
    let mut pending = Box::pin(checkout());
    assert!(pending.as_mut().now_or_never().is_none());
    pool.retire();
    assert!(pending.await.is_none());
    assert_eq!(slots.available_permits(), STREAMS as usize);
    for _ in 0..2 {
        let mut empty = time::timeout(timeout, peer.accept_uni())
            .await
            .unwrap()
            .unwrap();
        assert!(empty.read_to_end(0).await.unwrap().is_empty());
    }
    assert!(peer.accept_bi().now_or_never().is_none());
}

#[tokio::test]
async fn a_late_fin_cannot_grant_a_stream_or_make_the_next_request_wait() {
    let budget = FdBudget::new(16);
    let (client, peer) = super::super::test_pair().await;
    let host = Arc::from("127.0.0.1");
    let timeout = Duration::from_secs(4);
    let connector = DestinationConnector::new(timeout);
    let pool = Arc::new(Pool::new(1, &[33; 32]).unwrap());
    let driver = Pool::drive(Arc::downgrade(&pool), Some(client), &budget);
    tokio::pin!(driver);
    assert!(driver.as_mut().now_or_never().is_none());
    let checkout = || pool.checkout(&host, &connector, &budget, timeout, (None, false), 0);
    time::pause();
    let mut pending = Box::pin(checkout());
    assert!(pending.as_mut().now_or_never().is_none());
    time::advance(PROBE_LIMIT + Duration::from_millis(1)).await;
    assert!(pending.await.is_none());
    assert!(matches!(checkout().now_or_never(), Some(None)));
    assert!(peer.accept_bi().now_or_never().is_none());
    let state = pool.lock();
    let session = state.session.as_ref().unwrap();
    assert_eq!(session.slots.available_permits(), STREAMS as usize);
}

#[test]
fn a_short_loss_sample_can_recover_sooner_but_never_cancels_a_longer_hold() {
    let now = Instant::now();
    let mut stats = ConnectionStats::default();
    let mut health = Health::new(&stats, now);
    stats.path.sent_packets = 31;
    stats.path.lost_packets = 4;
    health.observe(&stats, now);
    assert_eq!(health.hold_until, Some(now + Duration::from_secs(1)));
    stats.path.sent_packets += 32;
    stats.path.lost_packets += 4;
    health.observe(&stats, now);
    assert_eq!(health.hold_until, Some(now + BACKOFF));
    stats.path.sent_packets += 4;
    stats.path.lost_packets += 4;
    health.observe(&stats, now + SAMPLE);
    assert_eq!(health.hold_until, Some(now + BACKOFF));
}

#[test]
fn repeated_bulk_allows_one_overlap_only_for_the_same_target() {
    let now = Instant::now();
    let mut demand = Demand::default();
    let a = 1;
    let b = 2;
    let collision = a + u64::from(STREAMS);
    demand.completed(a, DOWNLOAD, now);
    assert!(!demand.take_preference(a, now));
    demand.completed(a, DOWNLOAD, now);
    assert!(!demand.take_preference(b, now));
    assert!(!demand.take_preference(collision, now));
    demand.completed(collision, SMALL, now);
    assert!(demand.take_preference(a, now));
    assert!(demand.take_preference(a, now));
    assert!(!demand.take_preference(a, now));
    demand.completed(a, DOWNLOAD, now);
    demand.completed(b, DOWNLOAD, now);
    demand.completed(b, DOWNLOAD, now);
    demand.completed(a, SMALL, now);
    assert!(!demand.take_preference(a, now));
    assert!(demand.take_preference(b, now));

    demand.completed(a, DOWNLOAD, now);
    demand.completed(a, DOWNLOAD, now);
    demand.completed(collision, DOWNLOAD, now);
    assert!(!demand.take_preference(a, now));
    assert!(!demand.take_preference(collision, now));
    demand.completed(collision, DOWNLOAD, now);
    assert!(!demand.take_preference(collision, now + BULK_QUIET));
    demand.completed(collision, DOWNLOAD, now + BULK_QUIET);
    assert!(!demand.take_preference(collision, now + BULK_QUIET));
}

#[test]
fn reception_during_a_transfer_overrides_the_last_quiet_sample() {
    let mut stats = ConnectionStats::default();
    let now = Instant::now();
    let mut health = Health::new(&stats, now);
    let rtt = Some(Duration::from_millis(100));
    assert!(!health.quiet_in_flight(now + Duration::from_millis(49), 0, rtt));
    assert!(health.quiet_in_flight(now + Duration::from_millis(50), 0, rtt));
    assert!(!health.quiet_in_flight(now + SAMPLE, 0, None));
    assert!(health.quiet_in_flight(now + SAMPLE, 0, rtt));
    stats.udp_rx.bytes = 80_000;
    assert!(!health.quiet_in_flight(now + SAMPLE, stats.udp_rx.bytes, rtt));
    health.observe(&stats, now + SAMPLE);
    assert!(!health.quiet_in_flight(now + SAMPLE, stats.udp_rx.bytes, rtt));
    assert!(health.quiet_in_flight(now + SAMPLE * 2, stats.udp_rx.bytes, rtt));
}

#[test]
fn bulk_history_is_scoped_to_inbound_user_and_destination() {
    use crate::protocol::vless::{Address, Destination};
    let pool = Pool::new(443, &[5; 32]).unwrap();
    let target = |name: &str, port| Destination::new(Address::Domain(name.into()), port);
    let first = target("a.example", 443);
    let key = pool.workload("in", &[1; 16], &first);
    let now = Instant::now();
    let mut demand = Demand::default();
    demand.completed(key, DOWNLOAD, now);
    demand.completed(key, DOWNLOAD, now);
    for other in [
        pool.workload("other", &[1; 16], &first),
        pool.workload("in", &[2; 16], &first),
        pool.workload("in", &[1; 16], &target("b.example", 443)),
        pool.workload("in", &[1; 16], &target("a.example", 80)),
    ] {
        assert!(!demand.take_preference(other, now));
        demand.completed(other, SMALL, now);
    }
    assert!(demand.take_preference(pool.workload("in", &[1; 16], &first), now));
}

#[test]
fn a_silent_stream_needs_a_full_second_and_ack_progress_to_probe_again() {
    let start = Instant::now();
    let mut stats = ConnectionStats::default();
    let mut health = Health::new(&stats, start);
    let second = Duration::from_secs(1);
    assert!(!health.can_probe_silent_stream(start + second - Duration::from_millis(1), 9));
    assert!(health.can_probe_silent_stream(start + second, 9));
    health.opened(start + second, 9);
    assert!(!health.can_probe_silent_stream(start + second * 3, 9));
    stats.frame_rx.acks = 10;
    stats.udp_rx.bytes += 1;
    health.observe(&stats, start + second * 3);
    assert!(!health.can_probe_silent_stream(start + second * 3, 10));
    assert!(health.can_probe_silent_stream(start + second * 4, 10));
}

#[tokio::test]
async fn recovery_fin_is_empty_immediate_and_never_shared_with_a_transfer() {
    let budget = FdBudget::new(16);
    let (client, peer) = super::super::test_pair().await;
    let timeout = Duration::from_secs(3);
    let connector = DestinationConnector::new(timeout);
    let host = Arc::from("127.0.0.1");
    let pool = Arc::new(Pool::new(1, &[33; 32]).unwrap());
    let driver = Pool::drive(Arc::downgrade(&pool), Some(client), &budget);
    tokio::pin!(driver);
    assert!(driver.as_mut().now_or_never().is_none());
    let checkout = || {
        pool.checkout(
            &host,
            &connector,
            &budget,
            timeout,
            (Some(Duration::from_millis(100)), true),
            0,
        )
    };
    let slots = {
        let mut state = pool.lock();
        let now = Instant::now();
        state.demand.completed(7, DOWNLOAD, now);
        state.demand.completed(7, DOWNLOAD, now);
        let session = state.session.as_mut().unwrap();
        session.health.last_rx.1 = now - Duration::from_secs(1);
        session.slots.clone()
    };
    let active = slots.clone().try_acquire_owned().unwrap();
    // No matching demand means no probe even after a long silence.
    assert!(matches!(checkout().now_or_never(), Some(None)));
    {
        let mut state = pool.lock();
        assert!(state.session.as_ref().unwrap().health.pending.is_none());
        let now = Instant::now();
        state.demand.completed(0, DOWNLOAD, now);
        state.demand.completed(0, DOWNLOAD, now);
    }
    // Neither checkout yields to the peer. Only one FIN can be in flight.
    for _ in 0..2 {
        assert!(matches!(checkout().now_or_never(), Some(None)));
        assert_eq!(slots.available_permits(), STREAMS as usize - 1);
    }
    let mut fin = time::timeout(timeout, peer.accept_uni())
        .await
        .unwrap()
        .unwrap();
    assert!(fin.read_to_end(0).await.unwrap().is_empty());
    drop(active);
    pool.lock().demand.completed(0, DOWNLOAD, Instant::now());
    // Even after delivery the next checkout has to wait for its own FIN.
    let mut next = Box::pin(checkout());
    assert!(next.as_mut().now_or_never().is_none());
    let _stream = time::timeout(timeout, next).await.unwrap().unwrap();
    let mut second = time::timeout(timeout, peer.accept_uni())
        .await
        .unwrap()
        .unwrap();
    assert!(second.read_to_end(0).await.unwrap().is_empty());
    assert!(peer.accept_uni().now_or_never().is_none());
    assert!(peer.accept_bi().now_or_never().is_none());
}

#[test]
fn bounded_fin_wait_uses_the_faster_path_only_with_a_healthy_tcp_pool() {
    let now = Instant::now();
    let health = Health::new(&ConnectionStats::default(), now);
    let ms = Duration::from_millis;
    assert_eq!(health.probe_limit(ms(100), Some(ms(100)), true), ms(150));
    assert_eq!(health.probe_limit(ms(100), Some(ms(100)), false), ms(200));
    assert_eq!(health.probe_limit(ms(100), None, true), ms(200));
    assert_eq!(health.probe_limit(ms(5), Some(ms(100)), true), ms(55));
    assert_eq!(health.probe_limit(ms(300), Some(ms(25)), true), ms(75));
    assert_eq!(
        health.probe_limit(ms(300), Some(ms(300)), true),
        PROBE_LIMIT
    );
}

#[test]
fn a_slow_matched_download_yields_to_tcp_without_extending_the_hold_on_tcp() {
    let start = Instant::now();
    let slow = Transfer {
        quic: true,
        elapsed: Duration::from_secs(2),
        ..DOWNLOAD
    };
    let mut demand = Demand::default();
    demand.completed(1, DOWNLOAD, start - slow.elapsed);
    demand.completed(1, slow, start);
    demand.completed(2, DOWNLOAD, start);
    demand.completed(2, DOWNLOAD, start);
    assert!(demand.take_preference(2, start));
    assert!(!demand.take_preference(1, start));
    demand.completed(1, DOWNLOAD, start + BACKOFF - SAMPLE);
    assert!(!demand.take_preference(1, start + BACKOFF - SAMPLE));
    assert!(demand.take_preference(1, start + BACKOFF));
    assert!(demand.take_preference(1, start + BACKOFF));
    assert!(!demand.take_preference(1, start + BACKOFF));
}

#[tokio::test(start_paused = true)]
async fn pressure_blocks_dialing_without_losing_a_slow_quic_completion() {
    use crate::runtime::{PressureGauge, ResourcePressure, policy::WarmConnectionPolicy};

    let pressure = PressureGauge::new();
    let policy = WarmConnectionPolicy::default();
    let mut pool = Pool::new(443, &[5; 32]).unwrap();
    pool.set_authority(WarmPoolAuthority::new(&policy, 1, pressure.clone()));
    let pool = Arc::new(pool);
    let budget = FdBudget::new(16);
    let host = Arc::from("127.0.0.1");
    let timeout = Duration::from_secs(3);
    let connector = DestinationConnector::new(timeout);
    let start = Instant::now();
    {
        // Two completed TCP downloads qualify the next session for QUIC.
        let mut state = pool.lock();
        state
            .demand
            .completed(1, DOWNLOAD, start - DOWNLOAD.elapsed);
        state.demand.completed(1, DOWNLOAD, start);
        assert!(state.demand.take_preference(1, start));
    }
    let slow = Transfer {
        quic: true,
        elapsed: Duration::from_secs(2),
        ..DOWNLOAD
    };
    time::advance(slow.elapsed).await;
    pressure.set(ResourcePressure::Pressure);
    pool.relay_completed(&host, &connector, &budget, timeout, 1, slow);
    {
        let state = pool.lock();
        assert!(state.task.is_none());
        assert!(!state.demand.recent_bulk(Instant::now()));
    }
    pressure.set(ResourcePressure::Normal);

    let end = Instant::now() + BACKOFF;
    let mut state = pool.lock();
    assert!(!state.demand.take_preference(1, end - SAMPLE));
    assert!(state.demand.take_preference(1, end));
}

#[test]
fn compare_only_the_same_direction_and_similar_size_with_a_fresh_tcp_result() {
    let start = Instant::now();
    let slow = Transfer {
        quic: true,
        elapsed: Duration::from_secs(2),
        ..DOWNLOAD
    };
    let upload = Transfer {
        uplink: DOWNLOAD.downlink,
        downlink: DOWNLOAD.uplink,
        ..slow
    };
    for other in [
        upload,
        Transfer {
            downlink: DOWNLOAD.downlink * 2,
            ..slow
        },
        Transfer {
            elapsed: Duration::from_millis(1125),
            ..slow
        },
        Transfer {
            quic: false,
            ..slow
        },
    ] {
        let mut demand = Demand::default();
        demand.completed(1, DOWNLOAD, start);
        demand.completed(1, other, start + slow.elapsed);
        assert!(demand.take_preference(1, start + slow.elapsed));
    }
    let mut demand = Demand::default();
    demand.completed(1, DOWNLOAD, start);
    demand.completed(
        1,
        Transfer {
            quic: true,
            elapsed: Duration::from_millis(1100),
            ..DOWNLOAD
        },
        start + SAMPLE,
    );
    demand.completed(1, slow, start + BULK_QUIET);
    assert!(demand.take_preference(1, start + BULK_QUIET));
    demand.completed(
        1,
        Transfer {
            quic: false,
            ..upload
        },
        start + BULK_QUIET,
    );
    demand.completed(
        1,
        Transfer {
            elapsed: Duration::from_secs(4),
            ..upload
        },
        start + BULK_QUIET + Duration::from_secs(4),
    );
    assert!(!demand.take_preference(1, start + BULK_QUIET + Duration::from_secs(4)));
}

#[test]
fn a_collision_cannot_transfer_a_rate_penalty() {
    let now = Instant::now();
    let mut demand = Demand::default();
    let slow = Transfer {
        quic: true,
        elapsed: Duration::from_secs(2),
        ..DOWNLOAD
    };
    let other = 1 + u64::from(STREAMS);
    demand.completed(1, DOWNLOAD, now - slow.elapsed);
    demand.completed(1, slow, now);
    demand.completed(other, SMALL, now);
    assert!(!demand.take_preference(1, now));
    demand.completed(other, DOWNLOAD, now);
    assert!(!demand.take_preference(other, now));
    demand.completed(other, DOWNLOAD, now);
    assert!(demand.take_preference(other, now));
    assert!(!demand.take_preference(1, now));
}

#[test]
fn small_responses_break_the_bulk_streak_without_resetting_or_renewing_a_hold() {
    let now = Instant::now();
    let end = now + BACKOFF;
    let slow = Transfer {
        quic: true,
        elapsed: Duration::from_secs(2),
        ..DOWNLOAD
    };
    for quic in [false, true] {
        let mut demand = Demand::default();
        demand.completed(1, DOWNLOAD, now - slow.elapsed);
        demand.completed(1, slow, now);
        demand.completed(1, Transfer { quic, ..SMALL }, now + SAMPLE);
        demand.completed(1, SMALL, now + 2 * SAMPLE);
        demand.completed(1, DOWNLOAD, now + 3 * SAMPLE);
        demand.completed(1, DOWNLOAD, now + 4 * SAMPLE);
        assert!(!demand.take_preference(1, end - SAMPLE));
        assert!(demand.take_preference(1, end));
        assert!(demand.take_preference(1, end));
        assert!(!demand.take_preference(1, end));
    }
}

#[test]
fn a_small_response_during_a_hold_still_requires_two_new_large_completions() {
    let now = Instant::now();
    let end = now + BACKOFF;
    let mut demand = Demand::default();
    let slow = Transfer {
        quic: true,
        elapsed: Duration::from_secs(2),
        ..DOWNLOAD
    };
    demand.completed(1, DOWNLOAD, now - slow.elapsed);
    demand.completed(1, slow, now);
    demand.completed(1, SMALL, now + SAMPLE);
    assert!(!demand.take_preference(1, end));
    demand.completed(1, DOWNLOAD, end);
    assert!(!demand.take_preference(1, end));
    demand.completed(1, DOWNLOAD, end);
    assert!(demand.take_preference(1, end));
}

#[test]
fn a_fast_overlapping_transfer_can_end_only_its_own_slowdown() {
    let now = Instant::now();
    let mut demand = Demand::default();
    let slow = Transfer {
        quic: true,
        elapsed: Duration::from_secs(2),
        ..DOWNLOAD
    };
    for key in [5, 6] {
        demand.completed(key, DOWNLOAD, now - slow.elapsed);
        demand.completed(key, slow, now);
    }
    demand.completed(
        5,
        Transfer {
            quic: true,
            downlink: DOWNLOAD.downlink * 8,
            ..DOWNLOAD
        },
        now,
    );
    assert!(!demand.take_preference(5, now));
    demand.completed(
        5,
        Transfer {
            quic: true,
            ..DOWNLOAD
        },
        now + SAMPLE,
    );
    assert!(demand.take_preference(5, now + SAMPLE));
    assert!(!demand.take_preference(6, now + SAMPLE));
}

#[test]
fn recovery_is_bounded_by_stream_activity_rtt_spacing_and_ack_progress() {
    let start = Instant::now();
    let mut stats = ConnectionStats::default();
    let mut recovery = Recovery::default();
    let silence = Duration::from_secs(1);
    stats.frame_rx.stream = 127;
    stats.udp_rx.bytes = 1_000_000;
    assert!(!recovery.due(&stats, silence, start));
    stats.frame_rx.stream += 1;
    stats.path.rtt = Duration::from_millis(250);
    assert!(!recovery.due(&stats, Duration::from_millis(749), start));
    assert!(recovery.due(&stats, Duration::from_millis(750), start));
    recovery.sent(start, 0);
    assert!(!recovery.due(
        &stats,
        silence,
        start + RECOVERY_INTERVAL - Duration::from_nanos(1)
    ));
    assert!(recovery.due(&stats, silence, start + RECOVERY_INTERVAL));
    stats.frame_rx.acks += 1;
    assert!(!recovery.due(&stats, silence, start + RECOVERY_INTERVAL));
    stats.frame_rx.ping += 1;
    stats.udp_rx.bytes += 1_000_000;
    assert!(!recovery.due(&stats, silence, start + silence));
    stats.frame_rx.stream += 128;
    let mut now = start + silence;
    for _ in 0..10 {
        assert!(recovery.due(&stats, silence, now));
        recovery.sent(now, stats.frame_rx.acks);
        now += RECOVERY_INTERVAL;
    }
    assert!(!recovery.due(&stats, silence, now));
    stats.frame_rx.stream += 128;
    assert!(recovery.due(&stats, silence, now));
    recovery.reset(stats.frame_rx.stream);
    assert!(!recovery.due(&stats, silence, now + silence));
}

#[test]
fn a_slowdown_after_a_long_quic_run_earns_a_tcp_trial_without_periodic_sampling() {
    let start = Instant::now();
    let quic = Transfer {
        quic: true,
        elapsed: Duration::from_millis(200),
        ..DOWNLOAD
    };
    let mut demand = Demand::default();
    demand.completed(1, DOWNLOAD, start);
    for i in 1..=5 {
        let at = start + Duration::from_secs(i * 10);
        demand.completed(1, quic, at);
        assert!(demand.take_preference(1, at));
    }
    let now = start + Duration::from_secs(51);
    demand.completed(
        1,
        Transfer {
            elapsed: Duration::from_millis(451),
            ..quic
        },
        now,
    );
    assert!(!demand.take_preference(1, now));
    demand.completed(1, DOWNLOAD, now + SAMPLE);
    assert!(demand.take_preference(1, now + SAMPLE));
    demand.completed(
        1,
        Transfer {
            elapsed: Duration::from_secs(2),
            ..quic
        },
        now + SAMPLE + Duration::from_secs(2),
    );
    assert!(!demand.take_preference(1, now + SAMPLE + Duration::from_secs(2)));
}

#[tokio::test]
async fn recovery_requires_activity_and_spare_credit_and_only_sends_an_empty_fin() {
    let (connection, peer) = super::super::test_pair().await;
    let mut stats = connection.stats();
    let start = Instant::now();
    let slots = Arc::new(Semaphore::new(STREAMS as usize));
    let mut session = Session {
        health: Health::new(&stats, start),
        recovery: Recovery::default(),
        connection,
        slots: slots.clone(),
        delivered: Arc::default(),
        last_use: start,
    };
    session.health.opened(start, stats.frame_rx.acks);
    stats.frame_rx.stream += RECOVERY_FRAMES;
    let now = start + RECOVERY_INTERVAL.max(stats.path.rtt * 3);
    session.probe_recovery(&stats, now);
    assert!(session.recovery.last.is_none());
    let active = slots.try_acquire().unwrap();
    let rest = slots.try_acquire_many(STREAMS - 1).unwrap();
    session.probe_recovery(&stats, now);
    assert!(session.recovery.last.is_none());
    drop(rest);
    session.probe_recovery(&stats, now);
    assert_eq!(session.recovery.probes, RECOVERY_PROBES - 1);
    assert_eq!(session.health.pending, Some((start, stats.frame_rx.acks)));
    assert_eq!(slots.available_permits(), STREAMS as usize - 1);
    time::timeout(Duration::from_secs(3), async {
        let mut stream = peer.accept_uni().await.unwrap();
        assert_eq!(stream.read(&mut [0]).await.unwrap(), None);
    })
    .await
    .unwrap();
    assert!(peer.accept_bi().now_or_never().is_none());
    assert!(peer.accept_uni().now_or_never().is_none());
    drop(active);
}

#[test]
fn a_concurrent_tcp_completion_is_not_an_independent_speed_sample() {
    let now = Instant::now();
    let busy = Transfer {
        quic: true,
        elapsed: Duration::from_millis(1142),
        ..DOWNLOAD
    };
    for (gap_ms, expected) in [(0, true), (380, true), (570, true), (571, false)] {
        let mut demand = Demand::default();
        demand.completed(1, DOWNLOAD, now - Duration::from_millis(gap_ms));
        demand.completed(1, busy, now);
        assert_eq!(demand.take_preference(1, now), expected);
    }
}

#[test]
fn a_slow_transfer_that_crosses_tcp_expiry_still_has_a_recent_quic_reference() {
    let now = Instant::now();
    let mut demand = Demand::default();
    demand.completed(1, DOWNLOAD, now);
    let fast = Transfer {
        quic: true,
        elapsed: Duration::from_millis(200),
        ..DOWNLOAD
    };
    demand.completed(1, fast, now + Duration::from_secs(29));
    let at = now + Duration::from_secs(31);
    demand.completed(
        1,
        Transfer {
            elapsed: Duration::from_secs(2),
            ..fast
        },
        at,
    );
    assert!(!demand.take_preference(1, at));
    demand.completed(1, DOWNLOAD, at + DOWNLOAD.elapsed);
    assert!(demand.take_preference(1, at + DOWNLOAD.elapsed));
}

#[test]
fn a_delayed_sampler_cannot_backdate_reception_or_refresh_an_old_ack() {
    let mut stats = ConnectionStats::default();
    let start = Instant::now();
    let mut health = Health::new(&stats, start);
    let mut recovery = Recovery::default();
    let now = start + Duration::from_secs(2);
    stats.udp_rx.bytes += 200_000;
    stats.frame_rx.stream += RECOVERY_FRAMES;
    stats.frame_rx.acks += 1;
    health.observe_sample(&stats, start + SAMPLE, now);
    assert_eq!(health.observed, start + SAMPLE);
    assert!(!recovery.due(&stats, now.duration_since(health.last_rx.1), now));
    assert_eq!(health.last_rx.1, now);
}
