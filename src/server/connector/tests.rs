use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant as WallClock},
};

use tokio::{
    net::TcpListener,
    time::{self, Instant},
};

use super::{
    DestinationConnectError, DestinationConnector, connect_target, literal_socket_addr, race_with,
};
use crate::{
    config::node::network::{DialPolicy, NetworkConfig},
    network::DialTuning,
    network::{AddressFamily, ConnectionPlanner, NetworkEnvironment},
    protocol::vless::{Address, Destination},
    transport::FdBudget,
};

#[tokio::test(flavor = "current_thread")]
async fn warm_checkout_sees_queued_fin_and_data_before_reactor_notification() {
    use std::{io::Write, net::Shutdown};

    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let budget = FdBudget::new(1);
    for payload in [&b""[..], b"x"] {
        let socket = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        peer.write_all(payload).unwrap();
        peer.shutdown(Shutdown::Write).unwrap();
        // Prove the kernel has the FIN or data before registering with Tokio.
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        assert_eq!(socket.peek(&mut [0]).unwrap(), payload.len());
        socket.set_nonblocking(true).unwrap();
        let stream = super::AccountedTcpStream::from_parts(
            tokio::net::TcpStream::from_std(socket).unwrap(),
            budget.try_acquire(1).unwrap(),
        );
        // No yield to the reactor between registration and checkout.
        assert!(
            !stream.idle_healthy(),
            "queued payload length {}",
            payload.len()
        );
    }
}

#[test]
fn classifies_numeric_literals_without_resolver() {
    assert_eq!(
        literal_socket_addr("127.0.0.1", 443),
        Some(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443))
    );
    assert_eq!(
        literal_socket_addr("::1", 8443),
        Some(SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 8443))
    );
    // Real hostnames (and near-miss strings) must keep resolver behavior.
    assert_eq!(literal_socket_addr("localhost", 443), None);
    assert_eq!(literal_socket_addr("example.com", 443), None);
    assert_eq!(literal_socket_addr("127.0.0.1.", 443), None);
    assert_eq!(literal_socket_addr("256.0.0.1", 443), None);
}

#[tokio::test(flavor = "current_thread")]
async fn connects_to_domain_holding_ipv4_literal_without_resolver() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("loopback listener should bind");

    let listener_addr = listener
        .local_addr()
        .expect("listener should have a local address");

    // A numeric string carried as a VLESS domain must connect directly.
    let destination = Destination::new(
        Address::Domain("127.0.0.1".to_owned()),
        listener_addr.port(),
    );

    let connector = DestinationConnector::new(Duration::from_secs(1));

    let stream = connector
        .connect(&destination)
        .await
        .expect("numeric literal domain should connect without resolution");

    let (_server_stream, peer_addr) = listener
        .accept()
        .await
        .expect("listener should accept connection");

    assert_eq!(
        stream
            .local_addr()
            .expect("client stream should have a local address"),
        peer_addr
    );
}

#[tokio::test(flavor = "current_thread")]
async fn connects_combined_numeric_target_without_resolver() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("loopback listener should bind");

    let listener_addr = listener
        .local_addr()
        .expect("listener should have a local address");

    let stream = connect_target(&listener_addr.to_string())
        .await
        .expect("numeric host:port target should connect without resolution");

    let (_server_stream, peer_addr) = listener
        .accept()
        .await
        .expect("listener should accept connection");

    assert_eq!(
        stream
            .local_addr()
            .expect("client stream should have a local address"),
        peer_addr
    );
}

#[tokio::test(flavor = "current_thread")]
async fn connects_to_ipv4_destination() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("loopback listener should bind");

    let listener_addr = listener
        .local_addr()
        .expect("listener should have a local address");

    let destination = Destination::new(Address::Ipv4(Ipv4Addr::LOCALHOST), listener_addr.port());

    let connector = DestinationConnector::new(Duration::from_secs(1));

    let stream = connector
        .connect(&destination)
        .await
        .expect("IPv4 destination should connect");

    let (_server_stream, peer_addr) = listener
        .accept()
        .await
        .expect("listener should accept connection");

    assert_eq!(
        stream
            .peer_addr()
            .expect("client stream should have a peer"),
        listener_addr
    );

    assert_eq!(
        stream
            .local_addr()
            .expect("client stream should have a local address"),
        peer_addr
    );

    assert!(
        stream.nodelay().expect("read TCP_NODELAY"),
        "outbound proxy streams must disable Nagle"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn connects_to_numeric_ipv6_destination_without_dns() {
    let listener = TcpListener::bind((Ipv6Addr::LOCALHOST, 0))
        .await
        .expect("IPv6 loopback listener should bind");
    let address = listener.local_addr().expect("read IPv6 listener address");
    let destination = Destination::new(Address::Ipv6(Ipv6Addr::LOCALHOST), address.port());
    let connector = DestinationConnector::with_environment(
        Duration::from_secs(1),
        NetworkConfig {
            ip: Some(DialPolicy::Ipv6Only),
        },
        NetworkEnvironment::with_routes_and_primary(
            DialPolicy::Ipv6Only,
            false,
            true,
            AddressFamily::Ipv6,
        ),
    );
    let stream = connector
        .connect(&destination)
        .await
        .expect("numeric IPv6 destination should connect");
    let (_accepted, peer) = listener.accept().await.expect("accept IPv6 client");
    assert_eq!(stream.local_addr().expect("read local address"), peer);
}

fn test_planner(mode: DialPolicy, delay_ms: u64) -> ConnectionPlanner {
    let primary = if mode.prefers_ipv4() == Some(true) {
        AddressFamily::Ipv4
    } else {
        AddressFamily::Ipv6
    };
    ConnectionPlanner::new(
        DialTuning {
            fallback_delay_ms: delay_ms,
            ..DialTuning::for_policy(mode)
        },
        NetworkEnvironment::with_routes_and_primary(mode, true, true, primary),
    )
}

#[tokio::test(flavor = "current_thread")]
async fn preferred_family_failure_falls_back_and_updates_health() {
    let planner = test_planner(DialPolicy::PreferIpv6, 5);
    let addresses = vec![
        SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 443),
        SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443),
    ];
    for _ in 0..2 {
        let (winner, permit) = race_with(
            planner.clone(),
            addresses.clone(),
            Instant::now() + Duration::from_secs(1),
            Duration::from_secs(1),
            None,
            |address| async move {
                if address.is_ipv6() {
                    Err(io::Error::from_raw_os_error(101))
                } else {
                    Ok(address)
                }
            },
        )
        .await
        .expect("alternate family should win");
        assert!(winner.is_ipv4());
        assert!(permit.is_none());
    }
    assert!(planner.plan(&addresses)[0].is_ipv4());
}

fn percentile(samples: &mut [Duration], percentile: usize) -> Duration {
    samples.sort_unstable();
    samples[(samples.len() - 1) * percentile / 100]
}

#[tokio::test(flavor = "current_thread")]
async fn missing_route_fallback_bypasses_the_normal_delay() {
    let addresses = vec![
        SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 443),
        SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443),
    ];
    let mut samples = Vec::with_capacity(101);
    for _ in 0..101 {
        let started = WallClock::now();
        let (winner, _) = race_with(
            test_planner(DialPolicy::PreferIpv6, 250),
            addresses.clone(),
            Instant::now() + Duration::from_secs(1),
            Duration::from_secs(1),
            None,
            |address| async move {
                if address.is_ipv6() {
                    Err(io::Error::from_raw_os_error(101))
                } else {
                    Ok(address)
                }
            },
        )
        .await
        .expect("an immediate missing-route error should launch IPv4 at once");
        assert!(winner.is_ipv4());
        samples.push(started.elapsed());
    }
    let p50 = percentile(&mut samples, 50);
    let p95 = percentile(&mut samples, 95);
    let p99 = percentile(&mut samples, 99);
    eprintln!("missing-route fallback p50={p50:?} p95={p95:?} p99={p99:?}");
    assert!(p99 < Duration::from_millis(50));
}

#[tokio::test(flavor = "current_thread")]
async fn slow_preferred_family_falls_back_after_the_configured_delay() {
    let addresses = vec![
        SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 443),
        SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443),
    ];
    let fallback_delay = Duration::from_millis(5);
    let mut samples = Vec::with_capacity(101);
    for _ in 0..101 {
        let started = WallClock::now();
        let (winner, _) = race_with(
            test_planner(DialPolicy::PreferIpv6, 5),
            addresses.clone(),
            Instant::now() + Duration::from_secs(1),
            Duration::from_secs(1),
            None,
            |address| async move {
                if address.is_ipv6() {
                    time::sleep(Duration::from_secs(1)).await;
                }
                Ok(address)
            },
        )
        .await
        .expect("the alternate family should win after the fallback delay");
        assert!(winner.is_ipv4());
        samples.push(started.elapsed());
    }
    let p50 = percentile(&mut samples, 50);
    let p95 = percentile(&mut samples, 95);
    let p99 = percentile(&mut samples, 99);
    eprintln!("slow-family fallback p50={p50:?} p95={p95:?} p99={p99:?}");
    assert!(p50 >= fallback_delay);
    assert!(p99 < Duration::from_millis(100));
}

#[tokio::test(flavor = "current_thread")]
async fn one_overall_deadline_bounds_every_attempt() {
    let timeout = Duration::from_millis(30);
    let started = Instant::now();
    let result = race_with(
        test_planner(DialPolicy::PreferIpv6, 5),
        vec![
            SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 443),
            SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443),
        ],
        started + timeout,
        timeout,
        None,
        |address| async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            Ok(address)
        },
    )
    .await;
    assert!(matches!(
        result,
        Err(DestinationConnectError::TimedOut { timeout: observed }) if observed == timeout
    ));
    assert!(started.elapsed() < Duration::from_millis(150));
}

#[tokio::test(flavor = "current_thread")]
async fn single_family_candidates_never_spawn_a_race() {
    let active = Arc::new(AtomicUsize::new(0));
    let maximum = Arc::new(AtomicUsize::new(0));
    let calls = Arc::new(AtomicUsize::new(0));
    let observed_active = Arc::clone(&active);
    let observed_maximum = Arc::clone(&maximum);
    let observed_calls = Arc::clone(&calls);
    let addresses = vec![
        SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443),
        SocketAddr::new(Ipv4Addr::new(127, 0, 0, 2).into(), 443),
    ];
    let (winner, _) = race_with(
        test_planner(DialPolicy::Ipv4Only, 1),
        addresses.clone(),
        Instant::now() + Duration::from_secs(1),
        Duration::from_secs(1),
        None,
        move |address| {
            let active = Arc::clone(&active);
            let maximum = Arc::clone(&maximum);
            let calls = Arc::clone(&calls);
            async move {
                calls.fetch_add(1, Ordering::AcqRel);
                let current = active.fetch_add(1, Ordering::AcqRel) + 1;
                maximum.fetch_max(current, Ordering::AcqRel);
                let _guard = ActiveAttempt(active);
                tokio::time::sleep(Duration::from_millis(20)).await;
                Ok(address)
            }
        },
    )
    .await
    .expect("first same-family candidate should win without a race");
    assert_eq!(winner, addresses[0]);
    assert_eq!(observed_calls.load(Ordering::Acquire), 1);
    assert_eq!(observed_maximum.load(Ordering::Acquire), 1);
    assert_eq!(observed_active.load(Ordering::Acquire), 0);
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn cancelling_a_pending_dial_returns_its_descriptor_reservation() {
    let budget = FdBudget::new(1);
    let entered = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&entered);
    let mut dial = Box::pin(race_with(
        test_planner(DialPolicy::Ipv4Only, 1),
        vec![SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443)],
        Instant::now() + Duration::from_secs(60),
        Duration::from_secs(60),
        Some(budget.clone()),
        move |_| {
            entered.fetch_add(1, Ordering::AcqRel);
            std::future::pending::<io::Result<SocketAddr>>()
        },
    ));
    // Poll the real dial path once, without advancing any timeout.
    std::future::poll_fn(|cx| {
        assert!(std::future::Future::poll(dial.as_mut(), cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    assert_eq!(observed.load(Ordering::Acquire), 1);
    assert_eq!(budget.in_use(), 1);
    drop(dial);
    assert_eq!(budget.in_use(), 0);
    assert_eq!(budget.underflows(), 0);
    assert!(
        budget.try_acquire(1).is_some(),
        "cancellation must not starve later dials"
    );
}

#[tokio::test(start_paused = true)]
async fn a_single_address_honors_the_deadline_before_and_after_connect() {
    use futures_util::FutureExt;

    let timeout = Duration::from_millis(20);
    let address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443);
    for expired in [false, true] {
        let deadline = Instant::now() + timeout;
        let budget = FdBudget::new(1);
        let mut dial = Box::pin(race_with(
            test_planner(DialPolicy::Ipv4Only, 250),
            vec![address],
            deadline,
            timeout,
            Some(budget.clone()),
            move |address| async move {
                if !expired {
                    time::sleep_until(deadline).await;
                }
                Ok(address)
            },
        ));
        if !expired {
            assert!(dial.as_mut().now_or_never().is_none());
            assert_eq!(budget.in_use(), 1);
        }
        time::sleep(timeout * 2).await;
        assert!(matches!(
            dial.await,
            Err(DestinationConnectError::TimedOut { .. })
        ));
        assert_eq!(budget.in_use(), 0);
        assert_eq!(budget.peak_in_use(), u64::from(!expired));
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn failed_and_timed_out_dials_return_acquired_descriptor_permits() {
    let budget = FdBudget::new(1);
    // More attempts than capacity proves failures recycle the one permit.
    let addresses = vec![
        SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443),
        SocketAddr::new(Ipv4Addr::new(127, 0, 0, 2).into(), 443),
    ];
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&calls);
    let dial_budget = budget.clone();
    let failed = race_with(
        test_planner(DialPolicy::Ipv4Only, 1),
        addresses,
        Instant::now() + Duration::from_secs(60),
        Duration::from_secs(60),
        Some(budget.clone()),
        move |_| {
            calls.fetch_add(1, Ordering::AcqRel);
            assert_eq!(dial_budget.in_use(), 1, "acquire before attempting connect");
            std::future::ready(Err::<SocketAddr, _>(io::Error::from(
                io::ErrorKind::ConnectionRefused,
            )))
        },
    )
    .await;
    assert!(matches!(failed, Err(DestinationConnectError::Io(_))));
    assert_eq!(observed.load(Ordering::Acquire), 2);
    assert_eq!(budget.in_use(), 0);
    let dial_budget = budget.clone();
    let timed_out = race_with(
        test_planner(DialPolicy::Ipv4Only, 1),
        vec![SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443)],
        Instant::now() + Duration::from_secs(1),
        Duration::from_secs(1),
        Some(budget.clone()),
        move |_| {
            assert_eq!(dial_budget.in_use(), 1);
            std::future::pending::<io::Result<SocketAddr>>()
        },
    )
    .await;
    assert!(matches!(
        timed_out,
        Err(DestinationConnectError::TimedOut { .. })
    ));
    assert_eq!(budget.in_use(), 0);
    assert_eq!(budget.underflows(), 0);
    assert_eq!(budget.peak_in_use(), 1);
}

struct ActiveAttempt(Arc<AtomicUsize>);

impl Drop for ActiveAttempt {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn racing_cancels_tasks_and_releases_losing_fd_permits() {
    let active = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&active);
    let budget = FdBudget::new(2);
    let (winner, permit) = race_with(
        test_planner(DialPolicy::PreferIpv6, 5),
        vec![
            SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 443),
            SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443),
        ],
        Instant::now() + Duration::from_secs(1),
        Duration::from_secs(1),
        Some(budget.clone()),
        move |address| {
            let active = Arc::clone(&active);
            async move {
                active.fetch_add(1, Ordering::AcqRel);
                let _guard = ActiveAttempt(active);
                if address.is_ipv6() {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                } else {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Ok(address)
            }
        },
    )
    .await
    .expect("IPv4 attempt should win the bounded race");
    assert!(winner.is_ipv4());
    assert_eq!(observed.load(Ordering::Acquire), 0, "loser task leaked");
    assert_eq!(budget.peak_in_use(), 2);
    assert_eq!(budget.in_use(), 1, "only winning permit should remain");
    drop(permit);
    assert_eq!(budget.in_use(), 0);
    assert_eq!(budget.underflows(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn resolves_and_connects_to_domain_destination() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("loopback listener should bind");

    let listener_addr = listener
        .local_addr()
        .expect("listener should have a local address");

    let destination = Destination::new(
        Address::Domain("localhost".to_owned()),
        listener_addr.port(),
    );

    let connector = DestinationConnector::new(Duration::from_secs(5));

    let stream = connector
        .connect(&destination)
        .await
        .expect("localhost destination should resolve and connect");

    let (_server_stream, peer_addr) = listener
        .accept()
        .await
        .expect("listener should accept connection");

    assert_eq!(
        stream
            .local_addr()
            .expect("client stream should have a local address"),
        peer_addr
    );

    assert!(
        stream.nodelay().expect("read TCP_NODELAY"),
        "outbound proxy streams must disable Nagle"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn reuses_pre_resolved_address_without_second_dns_lookup() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("loopback listener should bind");
    let listener_addr = listener
        .local_addr()
        .expect("listener should have a local address");
    let destination = Destination::new(
        Address::Domain("must-not-resolve.invalid".to_owned()),
        listener_addr.port(),
    );
    let connector = DestinationConnector::new(Duration::from_secs(1));

    let stream = connector
        .connect_resolved(&destination, &[Ipv4Addr::LOCALHOST.into()])
        .await
        .expect("pre-resolved loopback must connect");
    let (_server_stream, peer_addr) = listener
        .accept()
        .await
        .expect("listener should accept connection");

    assert_eq!(
        stream
            .local_addr()
            .expect("client stream should have a local address"),
        peer_addr
    );
}

/// An unresponsive first candidate gets only its share of the budget, so a
/// healthy later address of the same family still connects in time.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn an_unresponsive_candidate_does_not_starve_the_next_one() {
    let addresses = vec![
        SocketAddr::new(Ipv4Addr::new(192, 0, 2, 1).into(), 443),
        SocketAddr::new(Ipv4Addr::new(192, 0, 2, 2).into(), 443),
        SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443),
    ];
    let dead = addresses[0];
    let started = Instant::now();
    let (winner, _) = race_with(
        test_planner(DialPolicy::Ipv4Only, 1),
        addresses.clone(),
        started + Duration::from_secs(12),
        Duration::from_secs(12),
        None,
        move |address| async move {
            if address == dead {
                std::future::pending::<()>().await;
            }
            Ok(address)
        },
    )
    .await
    .expect("the second candidate must get its turn");
    assert_eq!(winner, addresses[1]);
    // 12 s over three candidates: the first share is 4 s.
    assert_eq!(started.elapsed(), Duration::from_secs(4));
}

/// The share never drops below two seconds while that much budget remains,
/// and the last candidate always runs to the overall deadline.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn candidate_shares_have_a_floor_and_end_at_the_overall_deadline() {
    let attempts = Arc::new(std::sync::Mutex::new(Vec::new()));
    let observed = Arc::clone(&attempts);
    let started = Instant::now();
    let addresses: Vec<_> = (1..=8)
        .map(|host| SocketAddr::new(Ipv4Addr::new(192, 0, 2, host).into(), 443))
        .collect();
    let result = race_with(
        test_planner(DialPolicy::Ipv4Only, 1),
        addresses,
        started + Duration::from_secs(5),
        Duration::from_secs(5),
        None,
        move |address: SocketAddr| {
            let attempts = Arc::clone(&attempts);
            async move {
                attempts.lock().unwrap().push(Instant::now());
                std::future::pending::<()>().await;
                Ok(address)
            }
        },
    )
    .await;
    assert!(matches!(
        result,
        Err(DestinationConnectError::TimedOut { timeout }) if timeout == Duration::from_secs(5)
    ));
    let offsets: Vec<_> = observed
        .lock()
        .unwrap()
        .iter()
        .map(|at| *at - started)
        .collect();
    assert_eq!(
        offsets,
        [
            Duration::ZERO,
            Duration::from_secs(2),
            Duration::from_secs(4)
        ]
    );
    assert_eq!(started.elapsed(), Duration::from_secs(5));
}

/// Mixed families: two unresponsive candidates must not hold both race
/// slots until the overall deadline.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn unresponsive_candidates_release_their_race_slots() {
    let dead_v6 = SocketAddr::new(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).into(), 443);
    let dead_v4 = SocketAddr::new(Ipv4Addr::new(192, 0, 2, 1).into(), 443);
    let live_v6 = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 443);
    let live_v4 = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 443);
    let started = Instant::now();
    let (winner, _) = race_with(
        test_planner(DialPolicy::PreferIpv6, 250),
        vec![dead_v6, dead_v4, live_v6, live_v4],
        started + Duration::from_secs(20),
        Duration::from_secs(20),
        None,
        move |address| async move {
            if address == dead_v6 || address == dead_v4 {
                std::future::pending::<()>().await;
            }
            Ok(address)
        },
    )
    .await
    .expect("a live candidate must win before the overall deadline");
    assert!(winner == live_v6 || winner == live_v4);
    assert!(started.elapsed() < Duration::from_secs(20));
}

/// Each untried candidate gets an equal share of what is left, so the
/// shares stay even as candidates time out and the last one runs to the
/// overall deadline, which still reports the overall timeout.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn candidate_shares_are_recomputed_over_the_untried_candidates() {
    let attempts = Arc::new(std::sync::Mutex::new(Vec::new()));
    let observed = Arc::clone(&attempts);
    let started = Instant::now();
    let addresses: Vec<_> = (1..=3)
        .map(|host| SocketAddr::new(Ipv4Addr::new(192, 0, 2, host).into(), 443))
        .collect();
    let result = race_with(
        test_planner(DialPolicy::Ipv4Only, 1),
        addresses,
        started + Duration::from_secs(12),
        Duration::from_secs(12),
        None,
        move |address: SocketAddr| {
            let attempts = Arc::clone(&attempts);
            async move {
                attempts.lock().unwrap().push(Instant::now());
                std::future::pending::<()>().await;
                Ok(address)
            }
        },
    )
    .await;
    assert!(matches!(
        result,
        Err(DestinationConnectError::TimedOut { timeout }) if timeout == Duration::from_secs(12)
    ));
    let offsets: Vec<_> = observed
        .lock()
        .unwrap()
        .iter()
        .map(|at| *at - started)
        .collect();
    assert_eq!(
        offsets,
        [
            Duration::ZERO,
            Duration::from_secs(4),
            Duration::from_secs(8)
        ]
    );
    assert_eq!(started.elapsed(), Duration::from_secs(12));
}

/// Mixed families with every candidate unresponsive: the race reports the
/// overall timeout at the deadline, and every candidate is attempted.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn an_all_unresponsive_race_reports_the_overall_timeout() {
    let attempts = Arc::new(std::sync::Mutex::new(Vec::new()));
    let observed = Arc::clone(&attempts);
    let started = Instant::now();
    let addresses = vec![
        SocketAddr::new(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).into(), 443),
        SocketAddr::new(Ipv4Addr::new(192, 0, 2, 1).into(), 443),
        SocketAddr::new(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2).into(), 443),
        SocketAddr::new(Ipv4Addr::new(192, 0, 2, 2).into(), 443),
    ];
    let result = race_with(
        test_planner(DialPolicy::PreferIpv6, 250),
        addresses,
        started + Duration::from_secs(20),
        Duration::from_secs(20),
        None,
        move |address: SocketAddr| {
            let attempts = Arc::clone(&attempts);
            async move {
                attempts.lock().unwrap().push(Instant::now() - started);
                std::future::pending::<()>().await;
                Ok(address)
            }
        },
    )
    .await;
    assert!(matches!(
        result,
        Err(DestinationConnectError::TimedOut { timeout }) if timeout == Duration::from_secs(20)
    ));
    assert_eq!(started.elapsed(), Duration::from_secs(20));
    // 20 s over four candidates: v6 gets 5 s; v4 starts after the 250 ms
    // fallback delay with a third of the remaining 19.75 s; each later
    // candidate starts when a slot frees and splits what is left.
    assert_eq!(
        *observed.lock().unwrap(),
        [
            Duration::ZERO,
            Duration::from_millis(250),
            Duration::from_secs(5),
            Duration::from_millis(6834),
        ]
    );
}

#[test]
fn landward_xudp_egress_prefers_ipv4_while_direct_keeps_routable_resolver_order() {
    use super::udp_egress_ip;
    use std::net::{IpAddr, Ipv6Addr};

    let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let answer = [v6, v4];
    let dual_stack = |_: IpAddr| true;
    let ipv4_only = |ip: IpAddr| ip.is_ipv4();
    // Dual-stack LINE: Direct keeps the resolver order.
    assert_eq!(udp_egress_ip(&answer, None, dual_stack), Some(v6));
    // Field bug (v2.4.0): an AAAA-first answer on a LINE without an IPv6
    // route must not select the unroutable family.
    assert_eq!(udp_egress_ip(&answer, None, ipv4_only), Some(v4));
    // Single-family answers are used as-is (the send drops if unroutable).
    assert_eq!(udp_egress_ip(&[v6], None, ipv4_only), Some(v6));
    // Nothing routable: keep resolver order rather than invent an address.
    assert_eq!(udp_egress_ip(&answer, None, |_| false), Some(v6));
    assert_eq!(udp_egress_ip(&answer, Some(true), dual_stack), Some(v4));
    assert_eq!(udp_egress_ip(&[v6], Some(true), dual_stack), Some(v6));
    assert_eq!(udp_egress_ip(&[], Some(true), dual_stack), None);
    assert_eq!(udp_egress_ip(&answer, Some(false), dual_stack), Some(v6));
    assert_eq!(
        udp_egress_ip(&answer, Some(true), |ip| ip.is_ipv6()),
        Some(v6)
    );
}

fn same_family_candidates() -> Vec<SocketAddr> {
    (1..=3)
        .map(|host| SocketAddr::from(([192, 0, 2, host], 443)))
        .collect()
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn accounted_same_family_keeps_fast_path_and_recycles_a_refusal_immediately() {
    for refuse in [false, true] {
        let budget = FdBudget::new(2);
        let started = Instant::now();
        let addresses = same_family_candidates();
        let expected = addresses.clone();
        let (winner, permit) = race_with(
            test_planner(DialPolicy::Ipv4Only, 250),
            addresses.clone(),
            started + Duration::from_secs(10),
            Duration::from_secs(10),
            Some(budget.clone()),
            move |address| {
                let first = address == expected[0];
                async move {
                    if first && refuse {
                        return Err(io::ErrorKind::ConnectionRefused.into());
                    }
                    time::sleep(Duration::from_millis(20)).await;
                    Ok(address)
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(winner, addresses[usize::from(refuse)]);
        assert_eq!(started.elapsed(), Duration::from_millis(20));
        assert_eq!(budget.peak_in_use(), 1);
        drop(permit);
        assert_eq!(budget.in_use(), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn a_refused_last_candidate_frees_its_permit_while_the_first_is_pending() {
    use futures_util::FutureExt;

    let mut addresses = same_family_candidates();
    addresses.truncate(2);
    let first = addresses[0];
    let budget = FdBudget::new(2);
    let timeout = Duration::from_secs(10);
    let mut dial = Box::pin(race_with(
        test_planner(DialPolicy::Ipv4Only, 250),
        addresses,
        Instant::now() + timeout,
        timeout,
        Some(budget.clone()),
        move |address| async move {
            if address == first {
                std::future::pending::<()>().await;
            }
            Err::<(), _>(io::ErrorKind::ConnectionRefused.into())
        },
    ));
    assert!(dial.as_mut().now_or_never().is_none());
    time::sleep(Duration::from_millis(300)).await;
    assert!(dial.as_mut().now_or_never().is_none());
    assert_eq!(budget.peak_in_use(), 2);
    assert_eq!(budget.in_use(), 1);
    drop(dial);
    assert_eq!(budget.in_use(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_ready_alternate_wins_before_replacing_a_refused_candidate() {
    let addresses = same_family_candidates();
    let (first, second) = (addresses[0], addresses[1]);
    let started = Instant::now();
    let ready = started + Duration::from_millis(500);
    let budget = FdBudget::new(2);
    let attempts = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&attempts);
    let (winner, permit) = race_with(
        test_planner(DialPolicy::Ipv4Only, 250),
        addresses,
        started + Duration::from_secs(10),
        Duration::from_secs(10),
        Some(budget.clone()),
        move |address| {
            observed.fetch_add(1, Ordering::Relaxed);
            async move {
                if address != first && address != second {
                    std::future::pending::<()>().await;
                }
                time::sleep_until(ready).await;
                if address == first {
                    return Err(io::ErrorKind::ConnectionRefused.into());
                }
                Ok(address)
            }
        },
    )
    .await
    .unwrap();
    assert_eq!(winner, second);
    assert_eq!(attempts.load(Ordering::Relaxed), 2);
    assert_eq!(budget.peak_in_use(), 2);
    drop(permit);
    assert_eq!(budget.in_use(), 0);
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn silent_address_overlaps_only_when_a_second_permit_is_available() {
    for capacity in [1, 2, 3] {
        let budget = FdBudget::new(capacity);
        let held = (capacity == 3).then(|| budget.try_acquire(2).unwrap());
        let started = Instant::now();
        let mut addresses = same_family_candidates();
        addresses.truncate(2);
        let silent = addresses[0];
        let (winner, permit) = race_with(
            test_planner(DialPolicy::Ipv4Only, 250),
            addresses.clone(),
            started + Duration::from_secs(10),
            Duration::from_secs(10),
            Some(budget.clone()),
            move |address| async move {
                if address == silent {
                    std::future::pending::<()>().await;
                }
                Ok(address)
            },
        )
        .await
        .unwrap();
        assert_eq!(winner, addresses[1]);
        let expected = if capacity == 2 {
            Duration::from_millis(250)
        } else {
            Duration::from_secs(5)
        };
        assert_eq!(started.elapsed(), expected);
        assert_eq!(budget.peak_in_use(), capacity);
        drop(held);
        assert_eq!(budget.in_use(), 1);
        drop(permit);
        assert_eq!(budget.in_use(), 0);
        assert_eq!(budget.underflows(), 0);
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn two_silent_same_family_candidates_leave_time_for_the_last_address() {
    let started = Instant::now();
    let budget = FdBudget::new(8);
    let addresses = same_family_candidates();
    let live = addresses[2];
    let (winner, permit) = race_with(
        test_planner(DialPolicy::Ipv4Only, 250),
        addresses,
        started + Duration::from_secs(12),
        Duration::from_secs(12),
        Some(budget.clone()),
        move |address| async move {
            if address != live {
                std::future::pending::<()>().await;
            }
            time::sleep(Duration::from_millis(100)).await;
            Ok(address)
        },
    )
    .await
    .unwrap();
    assert_eq!(winner, live);
    assert_eq!(started.elapsed(), Duration::from_millis(4100));
    assert_eq!(budget.peak_in_use(), 2);
    assert_eq!(budget.in_use(), 1);
    drop(permit);
    assert_eq!(budget.in_use(), 0);
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn cancelled_or_expired_same_family_race_drops_both_attempts_synchronously() {
    for cancel in [true, false] {
        let started = Instant::now();
        let budget = FdBudget::new(8);
        let active = Arc::new(AtomicUsize::new(0));
        let observed = active.clone();
        let mut dial = Box::pin(race_with(
            test_planner(DialPolicy::Ipv4Only, 250),
            same_family_candidates(),
            started + Duration::from_secs(1),
            Duration::from_secs(1),
            Some(budget.clone()),
            move |_| {
                let active = observed.clone();
                async move {
                    active.fetch_add(1, Ordering::AcqRel);
                    let _guard = ActiveAttempt(active);
                    std::future::pending::<io::Result<SocketAddr>>().await
                }
            },
        ));
        tokio::select! {
            _ = &mut dial => panic!("dial ended before cancellation"),
            () = time::sleep(Duration::from_millis(300)) => {}
        }
        assert_eq!(active.load(Ordering::Acquire), 2);
        if cancel {
            drop(dial);
        } else {
            assert!(matches!(
                dial.await,
                Err(DestinationConnectError::TimedOut { .. })
            ));
            assert_eq!(started.elapsed(), Duration::from_secs(1));
        }
        assert_eq!(active.load(Ordering::Acquire), 0);
        assert_eq!(budget.peak_in_use(), 2);
        assert_eq!(budget.in_use(), 0);
        assert_eq!(budget.underflows(), 0);
    }
}
