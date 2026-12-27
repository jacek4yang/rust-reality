use crate::config::node::network::NetworkConfig;
use crate::runtime::policy::WarmConnectionPolicy;
use std::{
    future::Future,
    net::Ipv4Addr,
    sync::{Arc, Mutex},
    task::{Context, Waker},
    time::Duration,
};

use tokio::{io::AsyncWriteExt, net::TcpListener, task::JoinHandle, time};

use super::{AdaptiveTcpPool, WarmPoolAuthority};
use crate::{
    network::NetworkEnvironment,
    runtime::{PressureGauge, ResourcePressure},
    server::connector::DestinationConnector,
    transport::{FdBudget, FdPressure},
};

struct CoverFixture {
    target: Arc<str>,
    accepted: Arc<Mutex<Vec<tokio::net::TcpStream>>>,
    task: JoinHandle<()>,
}

impl CoverFixture {
    async fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("cover fixture must bind");
        let target: Arc<str> = Arc::from(
            listener
                .local_addr()
                .expect("cover address must exist")
                .to_string(),
        );
        let accepted = Arc::new(Mutex::new(Vec::new()));
        let accepted_for_task = Arc::clone(&accepted);
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                accepted_for_task
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .push(stream);
            }
        });
        Self {
            target,
            accepted,
            task,
        }
    }

    fn accepted_count(&self) -> usize {
        self.accepted
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }
}

impl Drop for CoverFixture {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn policy() -> WarmConnectionPolicy {
    WarmConnectionPolicy {
        min_ready: 2,
        max_ready: 8,
        max_connecting: 4,
        refill_batch: 4,
        idle_timeout_ms: 500,
        max_lifetime_ms: 1_000,
        shrink_delay_ms: 200,
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn controller_retirement_before_notification_registration_is_immediate() {
    let policy = policy();
    let pressure = PressureGauge::new();
    pressure.set(ResourcePressure::Critical);
    let authority = WarmPoolAuthority::new(&policy, 1, pressure);
    let controller = AdaptiveTcpPool::new(
        Arc::from("127.0.0.1:1"),
        91,
        DestinationConnector::with_environment(
            Duration::from_millis(500),
            NetworkConfig::default(),
            NetworkEnvironment::detect(),
        ),
        FdBudget::new(64),
        authority,
        &policy,
    );
    controller.inner.lifecycle.store(
        super::LIFECYCLE_ACTIVE,
        std::sync::atomic::Ordering::Release,
    );
    let retired = Arc::downgrade(&controller.inner);
    let retiring_controller = controller.clone();
    *super::lock(&controller.inner.before_wait) = Some(Box::new(move || {
        assert!(retiring_controller.deactivate());
    }));
    let mut task = Box::pin(super::run_controller(Arc::clone(&controller.inner)));
    drop(controller);

    assert!(
        task.as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_ready(),
        "retirement must not wait for the 30-second maintenance timer"
    );
    assert!(retired.upgrade().is_none());
}

fn pool(
    fixture: &CoverFixture,
    generation: u64,
    policy: &WarmConnectionPolicy,
    authority: WarmPoolAuthority,
    fd_budget: FdBudget,
) -> AdaptiveTcpPool {
    AdaptiveTcpPool::new(
        Arc::clone(&fixture.target),
        generation,
        DestinationConnector::with_environment(
            Duration::from_millis(500),
            NetworkConfig::default(),
            NetworkEnvironment::detect(),
        ),
        fd_budget,
        authority,
        policy,
    )
}

async fn wait_for(mut predicate: impl FnMut() -> bool) {
    time::timeout(Duration::from_secs(2), async {
        while !predicate() {
            time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("bounded condition must become true");
}

#[test]
fn process_authority_is_strict_and_raii() {
    let mut policy = policy();
    policy.max_ready = 2;
    policy.max_connecting = 1;
    let authority = WarmPoolAuthority::new(&policy, 1, PressureGauge::new());
    let ready_a = authority.try_ready().expect("first ready permit");
    let ready_b = authority.try_ready().expect("second ready permit");
    assert!(authority.try_ready().is_none());
    let connecting = authority.try_connecting().expect("connecting permit");
    assert!(authority.try_connecting().is_none());
    assert_eq!(authority.counts(), (2, 1));
    drop((ready_a, ready_b, connecting));
    assert_eq!(authority.counts(), (0, 0));
}

#[tokio::test(flavor = "current_thread")]
async fn warms_checks_out_and_proactively_refills_without_protocol_bytes() {
    let fixture = CoverFixture::start().await;
    let policy = policy();
    let fd_budget = FdBudget::new(64);
    let authority = WarmPoolAuthority::new(&policy, 1, PressureGauge::new());
    let pool = pool(&fixture, 7, &policy, authority.clone(), fd_budget.clone());
    assert!(pool.activate());
    assert!(!pool.activate());
    wait_for(|| pool.snapshot().ready == policy.min_ready).await;
    wait_for(|| fixture.accepted_count() == policy.min_ready as usize).await;

    {
        let accepted = fixture
            .accepted
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for stream in accepted.iter() {
            let mut byte = [0_u8; 1];
            let error = stream
                .try_read(&mut byte)
                .expect_err("warming must not send TLS or protocol bytes");
            assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
        }
    }

    let checkout = pool.checkout().expect("warm checkout must hit");
    assert_eq!(pool.snapshot().in_use, 1);
    drop(checkout);
    wait_for(|| pool.snapshot().ready == policy.min_ready).await;
    let snapshot = pool.snapshot();
    assert_eq!(snapshot.generation, 7);
    assert_eq!(snapshot.checkout_hit, 1);
    assert_eq!(snapshot.checkout_miss, 0);
    assert_eq!(snapshot.in_use, 0);
    assert!(snapshot.refill >= u64::from(policy.min_ready + 1));

    pool.deactivate();
    wait_for(|| {
        pool.snapshot().ready == 0 && pool.snapshot().connecting == 0 && fd_budget.in_use() == 0
    })
    .await;
    assert_eq!(authority.counts(), (0, 0));
    assert_eq!(fd_budget.underflows(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn burst_growth_and_idle_shrink_are_bounded() {
    let fixture = CoverFixture::start().await;
    let mut policy = policy();
    policy.min_ready = 1;
    policy.shrink_delay_ms = 100;
    let authority = WarmPoolAuthority::new(&policy, 1, PressureGauge::new());
    let pool = pool(&fixture, 11, &policy, authority, FdBudget::new(64));
    assert!(pool.activate());
    wait_for(|| pool.snapshot().ready == 1).await;

    for _ in 0..8 {
        drop(pool.checkout());
    }
    wait_for(|| pool.snapshot().target_ready > policy.min_ready).await;
    let grown = pool.snapshot();
    assert!(grown.target_ready <= policy.max_ready);
    assert!(grown.connecting <= policy.max_connecting);
    assert!(grown.checkout_miss > 0);
    wait_for(|| pool.snapshot().ready == pool.snapshot().target_ready).await;
    wait_for(|| pool.snapshot().target_ready == policy.min_ready).await;
    assert!(pool.snapshot().shrink > 0);

    pool.deactivate();
}

fn timeout_refill(pool: &AdaptiveTcpPool) {
    let timeout = Duration::from_secs(5);
    super::lock(&pool.inner.state).connecting = 1;
    super::handle_dial_completion(
        &pool.inner,
        super::DialOutcome {
            startup: false,
            result: Err(super::DestinationConnectError::TimedOut { timeout }),
            elapsed: timeout,
        },
    );
}

#[tokio::test(start_paused = true)]
async fn failed_refill_preserves_successful_connect_latency() {
    let fixture = CoverFixture::start().await;
    let policy = policy();
    let authority = WarmPoolAuthority::new(&policy, 1, PressureGauge::new());
    let pool = pool(&fixture, 11, &policy, authority, FdBudget::new(64));
    super::lock(&pool.inner.state).connect_latency_ewma_ms = 40.0;
    timeout_refill(&pool);
    let failed = pool.snapshot();
    assert_eq!(failed.connect_timeout, 1);
    assert!(failed.backoff_remaining_ms > 0);
    assert!(
        (failed.connect_latency_ms - 40.0).abs() < f64::EPSILON,
        "timeout changed latency to {} ms",
        failed.connect_latency_ms
    );
}

#[tokio::test(start_paused = true)]
async fn failed_refill_misses_do_not_inflate_the_recovery_target() {
    use std::sync::atomic::Ordering;

    use futures_util::StreamExt;

    let fixture = CoverFixture::start().await;
    let policy = policy();
    let authority = WarmPoolAuthority::new(&policy, 1, PressureGauge::new());
    let pool = pool(&fixture, 12, &policy, authority, FdBudget::new(64));
    // Drive completions and adaptation ticks directly, with no background
    // controller racing the outage, recovery or first healthy burst.
    pool.inner
        .lifecycle
        .store(super::LIFECYCLE_ACTIVE, Ordering::Release);
    timeout_refill(&pool);
    for _ in 0..32 {
        assert!(pool.checkout().is_none());
    }
    time::advance(super::ADAPT_INTERVAL).await;
    super::adjust_if_due(&pool.inner, time::Instant::now());
    let failed = pool.snapshot();
    assert_eq!(failed.checkout_miss, 32);
    assert_eq!(failed.target_ready, policy.min_ready);
    assert_eq!(failed.growth, 0);

    // Misses in the partial window before a retry succeeds must not be
    // charged to the healthy interval that follows.
    time::advance(super::BASE_BACKOFF).await;
    let mut dials = super::FuturesUnordered::new();
    super::reconcile(&pool.inner, &mut dials);
    assert_eq!(dials.len(), policy.min_ready as usize);
    for _ in 0..32 {
        assert!(pool.checkout().is_none());
    }
    // Poll real loopback I/O without automatically advancing its timeout.
    time::resume();
    let recovered = dials.next().await.expect("recovery dial");
    time::pause();
    assert!(recovered.result.is_ok());
    super::handle_dial_completion(&pool.inner, recovered);
    super::adjust_if_due(&pool.inner, time::Instant::now());
    let recovered = pool.snapshot();
    assert_eq!(recovered.failure_streak, 0);
    assert_eq!(recovered.checkout_miss, 64);
    assert_eq!(recovered.target_ready, policy.min_ready);
    assert_eq!(recovered.growth, 0);

    for _ in 0..8 {
        drop(pool.checkout());
    }
    time::advance(super::ADAPT_INTERVAL).await;
    super::adjust_if_due(&pool.inner, time::Instant::now());
    assert!(pool.snapshot().target_ready > policy.min_ready);
    super::cancel_speculative_dials(&pool.inner, &mut dials);
    pool.deactivate();
}

#[tokio::test(flavor = "current_thread")]
async fn low_watermark_coalesces_refill_without_waiting_for_exhaustion() {
    let fixture = CoverFixture::start().await;
    let mut policy = policy();
    policy.min_ready = 8;
    policy.max_ready = 8;
    policy.max_connecting = 8;
    policy.refill_batch = 8;
    let authority = WarmPoolAuthority::new(&policy, 1, PressureGauge::new());
    let pool = pool(&fixture, 12, &policy, authority, FdBudget::new(64));
    assert!(pool.activate());
    wait_for(|| pool.snapshot().ready == 8).await;
    let initial_refills = pool.snapshot().refill;

    drop(pool.checkout());
    time::sleep(Duration::from_millis(20)).await;
    assert_eq!(pool.snapshot().ready, 7);
    assert_eq!(pool.snapshot().refill, initial_refills);

    drop(pool.checkout());
    wait_for(|| pool.snapshot().ready == 8).await;
    assert_eq!(pool.snapshot().refill, initial_refills + 2);
    pool.deactivate();
}

#[tokio::test(flavor = "current_thread")]
async fn hundreds_of_concurrent_checkouts_remain_bounded_and_single_owned() {
    let fixture = CoverFixture::start().await;
    let mut policy = policy();
    policy.min_ready = 32;
    policy.max_ready = 64;
    policy.max_connecting = 8;
    policy.refill_batch = 8;
    let fd_budget = FdBudget::new(256);
    let authority = WarmPoolAuthority::new(&policy, 1, PressureGauge::new());
    let pool = pool(&fixture, 15, &policy, authority.clone(), fd_budget.clone());
    assert!(pool.activate());
    wait_for(|| pool.snapshot().ready == policy.min_ready).await;

    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..512 {
        let pool = pool.clone();
        tasks.spawn(async move { pool.checkout() });
    }
    let mut owned = Vec::new();
    while let Some(result) = tasks.join_next().await {
        if let Some(checkout) = result.expect("checkout task must join") {
            owned.push(checkout);
        }
    }
    let snapshot = pool.snapshot();
    assert_eq!(snapshot.checkout_total, 512);
    assert_eq!(snapshot.checkout_hit + snapshot.checkout_miss, 512);
    assert_eq!(snapshot.in_use, owned.len() as u64);
    assert!(snapshot.ready <= policy.max_ready);
    assert!(snapshot.connecting <= policy.max_connecting);
    assert!(owned.len() <= policy.max_ready as usize);

    drop(owned);
    assert_eq!(pool.snapshot().in_use, 0);
    pool.deactivate();
    wait_for(|| fd_budget.in_use() == 0).await;
    assert_eq!(authority.counts(), (0, 0));
    assert_eq!(fd_budget.underflows(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn checkout_discards_a_peer_closed_idle_socket_and_recovers() {
    let fixture = CoverFixture::start().await;
    let mut policy = policy();
    policy.min_ready = 1;
    policy.max_ready = 1;
    policy.max_connecting = 1;
    policy.refill_batch = 1;
    let authority = WarmPoolAuthority::new(&policy, 1, PressureGauge::new());
    let pool = pool(&fixture, 13, &policy, authority, FdBudget::new(64));
    assert!(pool.activate());
    wait_for(|| pool.snapshot().ready == 1 && fixture.accepted_count() == 1).await;

    let mut peer = fixture
        .accepted
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .pop()
        .expect("fixture must own the peer half");
    peer.shutdown().await.expect("peer FIN must succeed");
    drop(peer);
    time::sleep(Duration::from_millis(10)).await;

    assert!(pool.checkout().is_none());
    assert_eq!(pool.snapshot().stale_discard, 1);
    wait_for(|| pool.snapshot().ready == 1 && fixture.accepted_count() == 1).await;
    pool.deactivate();
}

#[tokio::test(flavor = "current_thread")]
async fn pressure_reclaims_ready_state_before_checked_out_sessions() {
    let fixture = CoverFixture::start().await;
    let policy = policy();
    let pressure = PressureGauge::new();
    let authority = WarmPoolAuthority::new(&policy, 1, pressure.clone());
    let fd_budget = FdBudget::new(64);
    let pool = pool(&fixture, 16, &policy, authority.clone(), fd_budget.clone());
    assert!(pool.activate());
    wait_for(|| pool.snapshot().ready == policy.min_ready).await;
    let active = pool.checkout().expect("one established session");
    assert_eq!(pool.snapshot().in_use, 1);

    pressure.set(ResourcePressure::Pressure);
    wait_for(|| pool.snapshot().ready == 0 && pool.snapshot().connecting == 0).await;
    assert_eq!(
        pool.snapshot().in_use,
        1,
        "checked out session must survive"
    );
    assert_eq!(authority.counts(), (0, 0));
    assert_eq!(fd_budget.in_use(), 1);

    drop(active);
    assert_eq!(pool.snapshot().in_use, 0);
    assert_eq!(fd_budget.in_use(), 0);
    pressure.set(ResourcePressure::Normal);
    pool.deactivate();
    assert_eq!(fd_budget.underflows(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn fd_pressure_reclaims_ready_permits_and_recovers() {
    let fixture = CoverFixture::start().await;
    let policy = policy();
    let authority = WarmPoolAuthority::new(&policy, 1, PressureGauge::new());
    let fd_budget = FdBudget::new(64);
    let pool = pool(&fixture, 61, &policy, authority.clone(), fd_budget.clone());
    {
        let now = time::Instant::now();
        let later = now + Duration::from_secs(3);
        let mut state = super::lock(&pool.inner.state);
        state.backoff_until = Some(later);
        super::defer_pressure_refill(&mut state, now);
        assert_eq!(state.backoff_until, Some(later));
        assert_eq!(state.pressure_resume_at, Some(now + super::BASE_BACKOFF));
        // Success resets only network-failure backoff, not pressure.
        state.backoff_until = None;
        assert!(state.pressure_resume_at.is_some());
        state.pressure_resume_at = None;
    }
    assert!(pool.activate());
    wait_for(|| pool.snapshot().ready == policy.min_ready).await;

    // External holders keep pressure above the low watermark even after
    // the pool sheds its own ready sockets. No async interleaving here.
    let mut held = Vec::new();
    while fd_budget.pressure() == FdPressure::Normal {
        held.push(fd_budget.try_acquire(1).expect("budget below capacity"));
    }
    assert_eq!(fd_budget.pressure(), FdPressure::High);
    wait_for(|| pool.snapshot().ready == 0 && pool.snapshot().connecting == 0).await;
    wait_for(|| authority.counts() == (0, 0)).await;
    assert_eq!(fd_budget.in_use(), held.len() as u64);

    drop(held);
    wait_for(|| fd_budget.pressure() == FdPressure::Normal).await;
    wait_for(|| pool.snapshot().ready == policy.min_ready).await;
    pool.deactivate();
    wait_for(|| authority.counts() == (0, 0) && fd_budget.in_use() == 0).await;
    assert_eq!(fd_budget.underflows(), 0);
}

/// A listener whose accept queue is already full and is never drained, so
/// further connects stay in SYN retransmission: every pool dial to it remains
/// in flight until it is cancelled or the connector timeout expires.
struct StalledTarget {
    target: Arc<str>,
    _listener: tokio::net::TcpListener,
    _backlog: Vec<std::net::TcpStream>,
}

impl StalledTarget {
    fn start() -> Self {
        let socket = tokio::net::TcpSocket::new_v4().expect("stalled socket");
        socket
            .bind((Ipv4Addr::LOCALHOST, 0).into())
            .expect("stalled target must bind");
        let listener = socket.listen(1).expect("stalled target must listen");
        let address = listener.local_addr().expect("stalled address must exist");
        let mut backlog = Vec::new();
        for _ in 0..8 {
            match std::net::TcpStream::connect_timeout(&address, Duration::from_millis(100)) {
                Ok(stream) => backlog.push(stream),
                Err(_) => break,
            }
        }
        Self {
            target: Arc::from(address.to_string()),
            _listener: listener,
            _backlog: backlog,
        }
    }

    fn pool(
        &self,
        generation: u64,
        policy: &WarmConnectionPolicy,
        authority: WarmPoolAuthority,
        fd_budget: FdBudget,
    ) -> AdaptiveTcpPool {
        AdaptiveTcpPool::new(
            Arc::clone(&self.target),
            generation,
            DestinationConnector::with_environment(
                Duration::from_secs(30),
                NetworkConfig::default(),
                NetworkEnvironment::detect(),
            ),
            fd_budget,
            authority,
            policy,
        )
    }
}

#[tokio::test(flavor = "current_thread")]
async fn resource_pressure_cancels_in_flight_speculative_dials() {
    let target = StalledTarget::start();
    let policy = policy();
    let pressure = PressureGauge::new();
    let authority = WarmPoolAuthority::new(&policy, 1, pressure.clone());
    let fd_budget = FdBudget::new(64);
    let pool = target.pool(63, &policy, authority.clone(), fd_budget.clone());
    assert!(pool.activate());
    wait_for(|| pool.snapshot().connecting > 0).await;
    assert_eq!(
        pool.snapshot().ready,
        0,
        "the stalled target never completes a dial"
    );

    pressure.set(ResourcePressure::Pressure);
    // Without cancellation the dials would hold their connecting permits and
    // descriptor units until the 30s connector timeout.
    wait_for(|| {
        pool.snapshot().connecting == 0 && authority.counts() == (0, 0) && fd_budget.in_use() == 0
    })
    .await;

    pressure.set(ResourcePressure::Normal);
    pool.deactivate();
    assert_eq!(fd_budget.underflows(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn fd_pressure_cancels_in_flight_speculative_dials() {
    let target = StalledTarget::start();
    let policy = policy();
    let authority = WarmPoolAuthority::new(&policy, 1, PressureGauge::new());
    let fd_budget = FdBudget::new(64);
    let pool = target.pool(64, &policy, authority.clone(), fd_budget.clone());
    assert!(pool.activate());
    wait_for(|| pool.snapshot().connecting > 0).await;

    let mut held = Vec::new();
    while fd_budget.pressure() == FdPressure::Normal {
        held.push(fd_budget.try_acquire(1).expect("budget below capacity"));
    }
    wait_for(|| pool.snapshot().connecting == 0 && authority.counts() == (0, 0)).await;
    assert_eq!(
        fd_budget.in_use(),
        held.len() as u64,
        "cancelled dials must return their descriptor units"
    );

    drop(held);
    pool.deactivate();
    assert_eq!(fd_budget.underflows(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn fd_pressure_backoff_bounds_refill_churn() {
    let fixture = CoverFixture::start().await;
    let policy = policy();
    let authority = WarmPoolAuthority::new(&policy, 1, PressureGauge::new());
    let budget = FdBudget::new(16);
    let pool = pool(&fixture, 62, &policy, authority.clone(), budget.clone());
    assert!(pool.activate());
    wait_for(|| pool.snapshot().ready == policy.min_ready).await;
    let initial = pool.snapshot().refill;
    let held = budget.try_acquire(13).expect("external pressure units");
    let began = time::Instant::now();
    time::sleep(Duration::from_millis(200)).await;
    let elapsed = began.elapsed();
    let refills = pool.snapshot().refill - initial;
    let limit = (elapsed.as_millis() / super::BASE_BACKOFF.as_millis() + 2)
        * u128::from(policy.refill_batch);
    eprintln!("pressure churn: {refills} refills in {elapsed:?}, limit {limit}");
    drop(held);
    pool.deactivate();
    wait_for(|| authority.counts() == (0, 0) && budget.in_use() == 0).await;
    assert_eq!(budget.underflows(), 0);
    assert!(
        u128::from(refills) <= limit,
        "pressure must not cause a refill storm"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn expiry_and_generation_shutdown_release_speculative_resources() {
    let fixture = CoverFixture::start().await;
    let mut policy = policy();
    policy.min_ready = 1;
    policy.idle_timeout_ms = 100;
    policy.max_lifetime_ms = 150;
    let authority = WarmPoolAuthority::new(&policy, 2, PressureGauge::new());
    let fd_budget = FdBudget::new(64);
    let old = pool(&fixture, 21, &policy, authority.clone(), fd_budget.clone());
    let new = pool(&fixture, 22, &policy, authority.clone(), fd_budget.clone());
    assert!(old.activate());
    assert!(new.activate());
    wait_for(|| old.snapshot().ready == 1 && new.snapshot().ready == 1).await;
    // Force a late controller wake, past both the early renewal and the
    // hard lifetime. A healthy proactive replacement is not a stale discard.
    time::pause();
    time::advance(Duration::from_millis(policy.idle_timeout_ms + 1)).await;
    time::resume();
    wait_for(|| old.snapshot().stale_discard > 0).await;

    old.deactivate();
    wait_for(|| old.snapshot().ready == 0 && old.snapshot().connecting == 0).await;
    wait_for(|| new.snapshot().ready == 1 && new.snapshot().connecting == 0).await;
    assert_eq!(old.snapshot().generation, 21);
    assert_eq!(new.snapshot().generation, 22);
    assert_eq!(new.snapshot().ready, 1);
    assert_eq!(authority.counts().0, 1);

    new.deactivate();
    wait_for(|| fd_budget.in_use() == 0).await;
    assert_eq!(authority.counts(), (0, 0));
    assert_eq!(fd_budget.underflows(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn failed_refill_backs_off_and_recovers_when_cover_returns() {
    // Own the endpoint while it refuses connections. Releasing a port
    // probe lets another test (or an ephemeral connect) reuse the address.
    let probe = tokio::net::TcpSocket::new_v4().expect("cover socket must exist");
    probe
        .bind((Ipv4Addr::LOCALHOST, 0).into())
        .expect("cover endpoint must bind without listening");
    let address = probe.local_addr().expect("probe address must exist");
    assert!(TcpListener::bind(address).await.is_err());
    let mut policy = policy();
    policy.min_ready = 1;
    policy.max_connecting = 1;
    policy.refill_batch = 1;
    let authority = WarmPoolAuthority::new(&policy, 1, PressureGauge::new());
    let pool = AdaptiveTcpPool::new(
        Arc::from(address.to_string()),
        41,
        DestinationConnector::new(Duration::from_millis(100)),
        FdBudget::new(64),
        authority,
        &policy,
    );
    assert!(pool.activate());
    time::sleep(Duration::from_millis(350)).await;
    let failed = pool.snapshot();
    assert!(failed.connect_failure >= 1);
    assert_eq!(failed.connect_io, failed.connect_failure);
    assert_eq!(
        failed.connect_timeout + failed.connect_resource + failed.connect_policy,
        0
    );
    assert!(failed.failure_streak > 0);
    assert!(
        failed.refill <= 3,
        "exponential backoff must prevent a tight speculative dial loop"
    );

    let listener = probe
        .listen(128)
        .expect("owned cover endpoint must become a listener");
    let accept = tokio::spawn(async move { listener.accept().await });
    wait_for(|| pool.snapshot().ready == 1).await;
    let accepted = accept
        .await
        .expect("cover accept task must not panic")
        .expect("recovered cover must accept");
    let recovered = pool.snapshot();
    assert_eq!(recovered.ready, 1);
    assert_eq!(recovered.failure_streak, 0);
    assert_eq!(recovered.backoff_remaining_ms, 0);
    assert!(recovered.connect_io >= failed.connect_io);
    pool.deactivate();
    drop(accepted);
}

/// M1 — Listener unavailable while established sessions survive.
///
/// Closing only the listening socket (process still "alive", accepted FD
/// retained) refuses NEW dials with ECONNREFUSED while an already-accepted
/// session can still exchange bytes. This is the OS-level shape behind
/// hypothesis H1 / #253 "new fail, old may work", and discriminates from
/// full peer teardown (see sibling test).
#[tokio::test]
async fn listen_unavailable_established_survives_new_dials_refuse() {
    use tokio::io::AsyncReadExt;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("listener must bind");
    let addr = listener.local_addr().expect("listener address");
    let mut established = tokio::net::TcpStream::connect(addr)
        .await
        .expect("established dial");
    let (mut peer, _) = listener.accept().await.expect("accept established");
    // Drop listen only — analogue of bind flap / stop-listen without exit.
    drop(listener);

    established
        .write_all(b"ping")
        .await
        .expect("established write must succeed while peer FD lives");
    let mut buf = [0u8; 4];
    peer.read_exact(&mut buf)
        .await
        .expect("peer must still receive");
    assert_eq!(&buf, b"ping");

    let err = tokio::net::TcpStream::connect(addr)
        .await
        .expect_err("new dial must be refused while listener is down");
    assert_eq!(err.kind(), std::io::ErrorKind::ConnectionRefused);
    assert_eq!(
        err.raw_os_error(),
        Some(111),
        "Linux ECONNREFUSED errno must be 111"
    );
}

/// M2 — Full peer teardown (process-restart analogue) kills established.
///
/// Dropping the accepted peer FD (as process exit closes all FDs) makes
/// the established side observe FIN/RST; new dials also refuse while the
/// endpoint is down. Operators: if established sessions ALSO die when new
/// dials refuse, prefer M2 (restart/crash) over M1 (listen-only flap).
#[tokio::test]
async fn peer_teardown_terminates_established_and_new_dials_refuse() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("listener must bind");
    let addr = listener.local_addr().expect("listener address");
    let established = tokio::net::TcpStream::connect(addr)
        .await
        .expect("established dial");
    let (peer, _) = listener.accept().await.expect("accept established");
    drop(listener);
    drop(peer); // process-exit analogue for this accepted socket

    // Wait for FIN/RST without a fixed sleep race: poll try_read until
    // closed/reset, or fall back to a write that must fail.
    let mut established = established;
    let deadline = time::Instant::now() + Duration::from_secs(2);
    loop {
        let mut buf = [0u8; 8];
        match established.try_read(&mut buf) {
            Ok(0) => break,
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => break,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                if time::Instant::now() >= deadline {
                    let write = established.write_all(b"x").await;
                    assert!(
                        write.is_err(),
                        "established write must fail after peer teardown, got {write:?}"
                    );
                    break;
                }
                time::sleep(Duration::from_millis(10)).await;
            }
            other => panic!("expected FIN/RST after peer teardown, got {other:?}"),
        }
    }

    let err = tokio::net::TcpStream::connect(addr)
        .await
        .expect_err("new dial must be refused while endpoint is down");
    assert_eq!(err.kind(), std::io::ErrorKind::ConnectionRefused);
}

#[test]
fn dial_failure_counts_are_bounded_typed_and_saturating() {
    use super::{DestinationConnectError, DialFailureCounts};
    use std::io;

    let mut counts = DialFailureCounts::default();
    for error in [
        DestinationConnectError::TimedOut {
            timeout: Duration::from_secs(1),
        },
        DestinationConnectError::Io(io::Error::from(io::ErrorKind::TimedOut)),
        DestinationConnectError::DescriptorBudget,
        DestinationConnectError::Allocation,
        DestinationConnectError::Io(io::Error::from(io::ErrorKind::OutOfMemory)),
        DestinationConnectError::NoAddressesForPolicy,
        DestinationConnectError::TooManyResolvedAddresses,
        DestinationConnectError::Io(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "secret endpoint must not be retained",
        )),
    ] {
        counts.record(&error);
    }
    assert_eq!(
        (counts.timeout, counts.resource, counts.policy, counts.io),
        (2, 3, 2, 1)
    );
    counts.io = u64::MAX;
    counts.record(&DestinationConnectError::Io(io::Error::other("private")));
    assert_eq!(counts.io, u64::MAX);
}

#[test]
fn cancelled_unpolled_dials_release_permits_and_clear_gauges() {
    use futures_util::stream::FuturesUnordered;
    use std::sync::atomic::Ordering;

    let policy = policy();
    let authority = WarmPoolAuthority::new(&policy, 1, PressureGauge::new());
    let pool = AdaptiveTcpPool::new(
        Arc::from("127.0.0.1:1"),
        97,
        DestinationConnector::new(Duration::from_millis(100)),
        FdBudget::new(64),
        authority.clone(),
        &policy,
    );
    // Own the permit before constructing a future that is never polled.
    let permit = authority
        .try_connecting()
        .expect("permit must be available");
    let mut dials: FuturesUnordered<super::DialFuture> = FuturesUnordered::new();
    dials.push(Box::pin(async move {
        let _permit = permit;
        std::future::pending::<super::DialOutcome>().await
    }));
    super::lock(&pool.inner.state).connecting = 1;
    pool.inner.metrics.connecting.store(1, Ordering::Release);
    assert_eq!(authority.counts(), (0, 1));
    for _ in 0..2 {
        super::cancel_speculative_dials(&pool.inner, &mut dials);
        assert!(dials.is_empty());
        assert_eq!(super::lock(&pool.inner.state).connecting, 0);
        assert_eq!(pool.inner.metrics.connecting.load(Ordering::Acquire), 0);
        assert_eq!(authority.counts(), (0, 0));
        assert_eq!(pool.snapshot().connect_failure, 0);
    }
}

#[test]
fn global_ready_saturation_defers_speculative_dials_until_capacity_returns() {
    use futures_util::stream::FuturesUnordered;
    use std::sync::atomic::Ordering;

    let mut policy = policy();
    policy.min_ready = 1;
    policy.max_ready = 1;
    policy.max_connecting = 1;
    policy.refill_batch = 1;
    // Startup authority can be shared by more warm outbounds after reload.
    let authority = WarmPoolAuthority::new(&policy, 1, PressureGauge::new());
    let occupied = authority
        .try_ready()
        .expect("existing pool owns ready capacity");
    let pool = AdaptiveTcpPool::new(
        Arc::from("127.0.0.1:1"),
        98,
        DestinationConnector::new(Duration::from_millis(100)),
        FdBudget::new(64),
        authority.clone(),
        &policy,
    );
    // Exercise scheduling without spawning a controller or polling network I/O.
    pool.inner
        .lifecycle
        .store(super::LIFECYCLE_ACTIVE, Ordering::Release);
    let mut dials: FuturesUnordered<super::DialFuture> = FuturesUnordered::new();
    for _ in 0..20 {
        super::reconcile(&pool.inner, &mut dials);
        assert!(
            dials.is_empty(),
            "full ready capacity must not cause pointless dials"
        );
    }
    assert_eq!(pool.snapshot().refill, 0);
    assert_eq!(authority.counts(), (1, 0));
    drop(occupied);
    super::reconcile(&pool.inner, &mut dials);
    assert_eq!(
        dials.len(),
        1,
        "normal reconciliation resumes after capacity returns"
    );
    assert_eq!(authority.counts(), (0, 1));
    super::cancel_speculative_dials(&pool.inner, &mut dials);
    pool.deactivate();
    assert_eq!(authority.counts(), (0, 0));
}

/// Drive the real dial and admission code with a controlled clock between
/// completions. No controller task can race assertions about the ready set.
async fn primed_pool(policy: &WarmConnectionPolicy) -> (CoverFixture, AdaptiveTcpPool) {
    use futures_util::StreamExt;
    use std::sync::atomic::Ordering;
    let fixture = CoverFixture::start().await;
    let authority = WarmPoolAuthority::new(policy, 1, PressureGauge::new());
    let pool = pool(&fixture, 101, policy, authority, FdBudget::new(64));
    pool.inner
        .lifecycle
        .store(super::LIFECYCLE_ACTIVE, Ordering::Release);
    let mut dials = super::FuturesUnordered::new();
    super::reconcile(&pool.inner, &mut dials);
    let mut completed = Vec::new();
    while let Some(mut outcome) = dials.next().await {
        assert!(outcome.result.is_ok());
        outcome.elapsed = Duration::from_millis(200);
        completed.push(outcome);
    }
    time::pause();
    for outcome in completed {
        super::handle_dial_completion(&pool.inner, outcome);
    }
    assert_eq!(pool.snapshot().ready, policy.min_ready);
    (fixture, pool)
}

#[tokio::test]
async fn renewal_covers_a_simultaneous_expiry_without_consuming_ready_slots() {
    use futures_util::StreamExt;
    // The pool owns every READY permit. Renewal must transfer these
    // permits without requiring a spare slot or raising the ceiling.
    let policy = WarmConnectionPolicy {
        min_ready: 4,
        max_ready: 4,
        max_connecting: 4,
        refill_batch: 4,
        ..WarmConnectionPolicy::default()
    };
    let (_fixture, pool) = primed_pool(&policy).await;
    let inner = &pool.inner;
    let start = time::Instant::now();
    let expiry = start + Duration::from_millis(policy.idle_timeout_ms);
    let wake = super::next_maintenance_deadline(inner, start);
    assert!(wake > start + Duration::from_secs(29));
    assert!(wake + Duration::from_millis(200) < expiry);
    time::advance(wake - start).await;
    super::prune_and_adjust(inner, wake);
    let mut dials = super::FuturesUnordered::new();
    super::reconcile(inner, &mut dials);
    super::reconcile(inner, &mut dials);
    let floor = policy.min_ready;
    assert_eq!(
        inner.authority.counts(),
        (u64::from(floor), u64::from(floor))
    );
    assert_eq!(pool.snapshot().connecting, floor);
    assert!(super::next_maintenance_deadline(inner, wake) > wake);
    // An arrival during renewal uses an old socket. The first completion
    // must fill this vacancy before replacing any remaining idle socket.
    let checked_out = pool.checkout().expect("still within the original lifetime");
    assert_eq!(pool.snapshot().ready, floor - 1);
    time::resume();
    while let Some(outcome) = dials.next().await {
        assert!(outcome.result.is_ok());
        super::handle_dial_completion(inner, outcome);
        assert_eq!(pool.snapshot().ready, floor);
    }
    time::pause();
    time::advance(expiry + Duration::from_millis(2) - wake).await;
    super::prune_and_adjust(inner, time::Instant::now());
    assert_eq!(pool.snapshot().ready, floor);
    assert_eq!(inner.authority.counts(), (u64::from(floor), 0));
    for _ in 0..floor {
        drop(
            pool.checkout()
                .expect("replacement ready past the original expiry"),
        );
    }
    drop(checked_out);
    pool.deactivate();
    assert_eq!(inner.fd_budget.in_use(), 0);
    assert_eq!(inner.fd_budget.underflows(), 0);
}

#[tokio::test]
async fn failed_renewal_keeps_live_sockets_but_never_extends_the_shorter_lifetime() {
    let policy = WarmConnectionPolicy {
        max_lifetime_ms: 5_000,
        ..WarmConnectionPolicy::default()
    };
    let (_fixture, pool) = primed_pool(&policy).await;
    let inner = &pool.inner;
    let start = time::Instant::now();
    let wake = super::next_maintenance_deadline(inner, start);
    assert!(wake < start + Duration::from_secs(5));
    time::advance(wake - start).await;
    timeout_refill(&pool);
    let mut dials = super::FuturesUnordered::new();
    super::reconcile(inner, &mut dials);
    assert!(dials.is_empty());
    assert!(super::next_maintenance_deadline(inner, wake) > wake);
    drop(
        pool.checkout()
            .expect("failed replacements leave the old socket usable"),
    );
    time::advance(start + Duration::from_millis(5_001) - wake).await;
    assert!(pool.checkout().is_none());
    assert_eq!(pool.snapshot().ready, 0);
    assert_eq!(pool.snapshot().stale_discard, 3);
    pool.deactivate();
    assert_eq!(inner.authority.counts(), (0, 0));
}

#[tokio::test]
async fn renewal_yields_before_it_would_trigger_descriptor_pressure() {
    let policy = WarmConnectionPolicy::default();
    let (_fixture, pool) = primed_pool(&policy).await;
    let inner = &pool.inner;
    let active = inner.fd_budget.try_acquire(55).expect("other users");
    assert_eq!(inner.fd_budget.in_use(), 59);
    assert_eq!(inner.fd_budget.pressure(), FdPressure::Normal);
    let start = time::Instant::now();
    let wake = super::next_maintenance_deadline(inner, start);
    time::advance(wake - start).await;
    let mut dials = super::FuturesUnordered::new();
    super::reconcile(inner, &mut dials);
    assert!(
        dials.is_empty(),
        "do not cross the high watermark to overlap dials"
    );
    assert!(super::next_maintenance_deadline(inner, wake) > wake);
    assert_eq!(pool.snapshot().ready, 4);
    assert_eq!(inner.fd_budget.pressure_transitions(), 0);
    drop(active);
    super::reconcile(inner, &mut dials);
    assert_eq!(dials.len(), 4);
    super::cancel_speculative_dials(inner, &mut dials);
    pool.deactivate();
    assert_eq!(inner.fd_budget.in_use(), 0);
    assert_eq!(inner.authority.counts(), (0, 0));
}

#[tokio::test]
async fn renewal_overlaps_only_the_floor_and_shrink_keeps_the_newest() {
    let policy = WarmConnectionPolicy {
        min_ready: 8,
        ..WarmConnectionPolicy::default()
    };
    let (_fixture, mut pool) = primed_pool(&policy).await;
    // Simulate a pool that grew to eight before an idle period. The
    // ordinary controller would otherwise shrink while we advance time.
    let inner = Arc::get_mut(&mut pool.inner).expect("no controller task");
    inner.policy.min_ready = 2;
    inner.policy.shrink_delay = Duration::from_secs(30);
    let start = time::Instant::now();
    let wake = super::next_maintenance_deadline(inner, start);
    time::advance(wake - start).await;
    let mut dials = super::FuturesUnordered::new();
    super::reconcile(&pool.inner, &mut dials);
    assert_eq!(dials.len(), 2);
    super::cancel_speculative_dials(&pool.inner, &mut dials);
    let inner = Arc::get_mut(&mut pool.inner).unwrap();
    inner.policy.shrink_delay = Duration::from_secs(1);
    let newest = {
        let mut state = super::lock(&inner.state);
        let newest = state.ready.back_mut().unwrap();
        newest.expires_at = wake + Duration::from_secs(30);
        newest.renew_at = newest.expires_at - Duration::from_millis(250);
        newest.expires_at
    };
    super::prune_and_adjust(&pool.inner, wake);
    assert_eq!(pool.snapshot().ready, 2);
    assert_eq!(
        super::lock(&pool.inner.state)
            .ready
            .back()
            .unwrap()
            .expires_at,
        newest
    );
    pool.deactivate();
}

async fn handoff_startup_pool(policy: &WarmConnectionPolicy) -> (CoverFixture, AdaptiveTcpPool) {
    use futures_util::StreamExt;
    let (fixture, pool) = primed_pool(policy).await;
    let mut dials = super::FuturesUnordered::new();
    super::reconcile(&pool.inner, &mut dials);
    assert!(dials.is_empty(), "other peers keep only the reserve");
    let pool = pool.with_handoff_startup();
    super::reconcile(&pool.inner, &mut dials);
    super::reconcile(&pool.inner, &mut dials);
    assert_eq!(pool.snapshot().connecting, policy.refill_batch);
    // As in primed_pool, give the entire batch identical admission and
    // renewal times. Real loopback completions differ by microseconds.
    time::resume();
    let mut completed = Vec::new();
    while let Some(mut outcome) = dials.next().await {
        assert!(outcome.result.is_ok());
        outcome.elapsed = Duration::from_millis(200);
        completed.push(outcome);
    }
    time::pause();
    for outcome in completed {
        super::handle_dial_completion(&pool.inner, outcome);
        super::reconcile(&pool.inner, &mut dials);
        assert!(dials.is_empty());
    }
    assert_eq!(
        pool.snapshot().ready,
        policy.min_ready + policy.refill_batch
    );
    assert_eq!(pool.snapshot().target_ready, policy.min_ready);
    assert_eq!(
        pool.snapshot().refill,
        u64::from(policy.min_ready + policy.refill_batch)
    );
    (fixture, pool)
}

#[tokio::test]
async fn handoff_learns_the_first_burst_without_refilling_unused_startup_capacity() {
    let policy = WarmConnectionPolicy {
        min_ready: 2,
        max_ready: 8,
        max_connecting: 6,
        refill_batch: 5,
        ..WarmConnectionPolicy::default()
    };
    let (_fixture, pool) = handoff_startup_pool(&policy).await;
    let inner = &pool.inner;
    time::advance(Duration::from_secs(2)).await;
    let start = time::Instant::now();
    let mut dials = super::FuturesUnordered::new();
    for _ in 0..4 {
        drop(
            pool.checkout()
                .expect("one-shot reserve must survive the burst"),
        );
        super::adjust_if_due(inner, time::Instant::now());
    }
    assert_eq!(pool.snapshot().ready, 3);
    assert_eq!(
        super::next_maintenance_deadline(inner, start),
        start + super::ADAPT_INTERVAL
    );
    time::advance(super::ADAPT_INTERVAL).await;
    super::prune_and_adjust(inner, time::Instant::now());
    super::reconcile(inner, &mut dials);
    assert_eq!(pool.snapshot().target_ready, 4);
    assert_eq!(dials.len(), 1);
    assert_eq!(pool.snapshot().checkout_miss, 0);
    super::cancel_speculative_dials(inner, &mut dials);
    pool.deactivate();
    assert_eq!(inner.authority.counts(), (0, 0));
    assert_eq!(inner.fd_budget.in_use(), 0);
}

#[tokio::test]
async fn idle_handoff_releases_the_startup_surplus_and_only_renews_the_floor() {
    let policy = WarmConnectionPolicy::default();
    let (_fixture, pool) = handoff_startup_pool(&policy).await;
    let inner = &pool.inner;
    let now = time::Instant::now();
    let trim = super::next_maintenance_deadline(inner, now);
    assert!(trim > now && trim <= now + inner.policy.lifetime / 2);
    time::advance(trim - now).await;
    super::prune_and_adjust(inner, trim);
    let mut dials = super::FuturesUnordered::new();
    super::reconcile(inner, &mut dials);
    assert!(dials.is_empty());
    assert_eq!(pool.snapshot().ready, policy.min_ready);
    assert_eq!(inner.fd_budget.in_use(), u64::from(policy.min_ready));
    let renewal = super::next_maintenance_deadline(inner, trim);
    assert!(renewal > trim);
    time::advance(renewal - trim).await;
    super::reconcile(inner, &mut dials);
    assert_eq!(pool.snapshot().connecting, policy.min_ready);
    super::cancel_speculative_dials(inner, &mut dials);
    pool.deactivate();
    assert_eq!(inner.authority.counts(), (0, 0));
    assert_eq!(inner.fd_budget.in_use(), 0);
}

#[tokio::test]
async fn handoff_startup_yields_to_other_pools_even_below_fd_pressure() {
    let policy = WarmConnectionPolicy::default();
    let (_fixture, pool) = primed_pool(&policy).await;
    let pool = pool.with_handoff_startup();
    let inner = &pool.inner;
    let active = inner.fd_budget.try_acquire(30).expect("other users");
    assert_eq!(inner.fd_budget.pressure(), FdPressure::Normal);
    let mut dials = super::FuturesUnordered::new();
    super::reconcile(inner, &mut dials);
    assert!(dials.is_empty());
    drop(active);
    super::reconcile(inner, &mut dials);
    assert!(dials.is_empty(), "a skipped startup is never retried");
    pool.deactivate();
    assert_eq!(inner.fd_budget.in_use(), 0);
}

#[tokio::test]
async fn handoff_startup_skips_fast_peers_and_an_explicit_zero_floor() {
    let policy = WarmConnectionPolicy::default();
    let (_fixture, pool) = primed_pool(&policy).await;
    let pool = pool.with_handoff_startup();
    super::lock(&pool.inner.state).connect_latency_ewma_ms = 1.0;
    let mut dials = super::FuturesUnordered::new();
    super::reconcile(&pool.inner, &mut dials);
    assert!(dials.is_empty());
    pool.deactivate();
    time::resume();

    let policy = WarmConnectionPolicy {
        min_ready: 0,
        ..policy
    };
    let (_fixture, pool) = primed_pool(&policy).await;
    let pool = pool.with_handoff_startup();
    super::lock(&pool.inner.state).connect_latency_ewma_ms = 200.0;
    super::reconcile(&pool.inner, &mut dials);
    assert!(dials.is_empty());
    pool.deactivate();
}

#[tokio::test]
async fn handoff_shortage_is_visible_until_growth_or_refills_are_blocked() {
    let policy = WarmConnectionPolicy::default();
    let (_fixture, pool) = primed_pool(&policy).await;
    let inner = &pool.inner;
    assert!(pool.handoff_hint().1);
    for _ in 0..policy.min_ready {
        drop(pool.checkout().unwrap());
    }
    assert_eq!(pool.snapshot().ready, 0);
    assert!(pool.handoff_hint().1);
    assert!(pool.checkout().is_none());
    time::advance(super::ADAPT_INTERVAL).await;
    super::adjust_if_due(inner, time::Instant::now());
    assert!(pool.snapshot().target_ready > policy.min_ready);
    super::lock(&inner.state).failure_streak = 1;
    assert!(!pool.handoff_hint().1);
    {
        let mut state = super::lock(&inner.state);
        state.failure_streak = 0;
        state.target_ready = policy.max_ready;
    }
    assert!(!pool.handoff_hint().1);
    pool.deactivate();
}

#[tokio::test]
async fn extra_dial_failures_keep_the_trim_deadline_and_do_not_block_normal_refill() {
    use futures_util::StreamExt;
    for successes in [0, 2] {
        let policy = WarmConnectionPolicy {
            min_ready: 2,
            max_ready: 10,
            max_connecting: 8,
            refill_batch: 8,
            shrink_delay_ms: 500,
            ..WarmConnectionPolicy::default()
        };
        let (_fixture, pool) = primed_pool(&policy).await;
        let pool = pool.with_handoff_startup();
        let inner = &pool.inner;
        let mut dials = super::FuturesUnordered::new();
        super::reconcile(inner, &mut dials);
        let deadline = super::next_maintenance_deadline(inner, time::Instant::now());
        assert_eq!(deadline, time::Instant::now() + Duration::from_millis(500));
        time::resume();
        let mut completed = Vec::new();
        while let Some(outcome) = dials.next().await {
            assert!(outcome.startup && outcome.result.is_ok());
            completed.push(outcome);
        }
        time::pause();
        assert_eq!(completed.len(), 8);
        for (index, mut outcome) in completed.into_iter().enumerate() {
            if index % 3 != 1 || index / 3 >= successes {
                outcome.result = Err(super::DestinationConnectError::DescriptorBudget);
            }
            super::handle_dial_completion(inner, outcome);
            super::reconcile(inner, &mut dials);
            assert!(dials.is_empty());
        }
        let snapshot = pool.snapshot();
        assert_eq!(snapshot.ready, policy.min_ready + successes as u32);
        assert_eq!(snapshot.connect_failure, (8 - successes) as u64);
        assert_eq!(snapshot.connect_resource, snapshot.connect_failure);
        assert_eq!(snapshot.failure_streak, 0);
        assert_eq!(snapshot.backoff_remaining_ms, 0);
        assert_eq!(
            super::next_maintenance_deadline(inner, time::Instant::now()),
            deadline
        );
        super::prune_and_adjust(inner, deadline);
        assert_eq!(pool.snapshot().ready, policy.min_ready);
        drop(pool.checkout().unwrap());
        super::reconcile(inner, &mut dials);
        assert_eq!(dials.len(), 1);
        super::cancel_speculative_dials(inner, &mut dials);
        pool.deactivate();
        assert_eq!(inner.authority.counts(), (0, 0));
        time::resume();
    }
}

#[tokio::test]
async fn handoff_retains_unused_startup_sockets_for_a_follow_up_without_refilling_them() {
    let policy = WarmConnectionPolicy::default();
    let (_fixture, pool) = handoff_startup_pool(&policy).await;
    let inner = &pool.inner;
    time::advance(Duration::from_secs(1)).await;
    let first = time::Instant::now();
    drop(pool.checkout().unwrap());
    time::advance(super::ADAPT_INTERVAL).await;
    let now = time::Instant::now();
    super::prune_and_adjust(inner, now);
    let mut dials = super::FuturesUnordered::new();
    super::reconcile(inner, &mut dials);
    let limit = policy.min_ready + policy.refill_batch;
    assert_eq!(pool.snapshot().ready, limit - 1);
    assert_eq!(pool.snapshot().target_ready, policy.min_ready);
    assert!(dials.is_empty());
    assert_eq!(
        super::next_maintenance_deadline(inner, now),
        first + super::STARTUP_FOLLOW_UP
    );

    time::advance(Duration::from_millis(150)).await;
    let burst = time::Instant::now();
    for _ in 1..limit {
        drop(pool.checkout().expect("already connected follow-up socket"));
    }
    // The controller can run between the last warm hit and the first miss.
    super::adjust_if_due(inner, burst);
    super::reconcile(inner, &mut dials);
    assert_eq!(pool.snapshot().connecting, policy.refill_batch);
    assert_eq!(pool.snapshot().target_ready, policy.min_ready);
    assert!(pool.checkout().is_none());
    super::adjust_if_due(inner, burst);
    assert_eq!(pool.snapshot().checkout_miss, 1);
    assert_eq!(pool.snapshot().target_ready, limit);
    super::cancel_speculative_dials(inner, &mut dials);
    pool.deactivate();
    assert_eq!(inner.authority.counts(), (0, 0));
    assert_eq!(inner.fd_budget.in_use(), 0);
}

#[tokio::test]
async fn separate_small_requests_cannot_extend_startup_or_accumulate_a_refill_target() {
    let policy = WarmConnectionPolicy::default();
    let (_fixture, pool) = handoff_startup_pool(&policy).await;
    let inner = &pool.inner;
    time::advance(Duration::from_secs(1)).await;
    let deadline = time::Instant::now() + super::STARTUP_FOLLOW_UP;
    for _ in 0..5 {
        drop(pool.checkout().unwrap());
        time::advance(super::ADAPT_INTERVAL).await;
        let now = time::Instant::now();
        super::prune_and_adjust(inner, now);
        assert_eq!(pool.snapshot().target_ready, policy.min_ready);
        assert_eq!(super::next_maintenance_deadline(inner, now), deadline);
        time::advance(super::ADAPT_INTERVAL).await;
    }
    assert_eq!(time::Instant::now(), deadline);
    super::prune_and_adjust(inner, deadline);
    assert_eq!(pool.snapshot().ready, policy.min_ready);
    assert_eq!(inner.fd_budget.in_use(), u64::from(policy.min_ready));
    assert_eq!(
        pool.snapshot().refill,
        u64::from(policy.min_ready + policy.refill_batch)
    );
    pool.deactivate();
}

#[tokio::test]
async fn follow_up_never_outlives_the_original_deadline_or_resource_pressure() {
    for pressure in [false, true] {
        let policy = WarmConnectionPolicy::default();
        let (_fixture, pool) = handoff_startup_pool(&policy).await;
        let inner = &pool.inner;
        let now = time::Instant::now();
        let limit = super::next_maintenance_deadline(inner, now);
        time::advance(limit - now - Duration::from_millis(200)).await;
        drop(pool.checkout().unwrap());
        time::advance(super::ADAPT_INTERVAL).await;
        super::prune_and_adjust(inner, time::Instant::now());
        assert_eq!(
            super::next_maintenance_deadline(inner, time::Instant::now()),
            limit
        );
        if pressure {
            inner.authority.pressure.set(ResourcePressure::Pressure);
            super::prune_and_adjust(inner, time::Instant::now());
            assert_eq!(pool.snapshot().ready, 0);
            assert_eq!(inner.authority.counts(), (0, 0));
        } else {
            time::advance(limit - time::Instant::now()).await;
            super::prune_and_adjust(inner, limit);
            assert_eq!(pool.snapshot().ready, policy.min_ready);
        }
        pool.deactivate();
        assert_eq!(inner.fd_budget.in_use(), 0);
        time::resume();
    }
}

#[tokio::test]
async fn follow_up_refills_an_observed_shortfall_before_the_last_hit() {
    use futures_util::FutureExt;

    let policy = WarmConnectionPolicy {
        refill_batch: 8,
        ..WarmConnectionPolicy::default()
    };
    let (_fixture, pool) = handoff_startup_pool(&policy).await;
    let inner = &pool.inner;
    drop(pool.checkout().unwrap());
    time::advance(super::ADAPT_INTERVAL).await;
    super::prune_and_adjust(inner, time::Instant::now());
    for _ in 0..5 {
        drop(pool.checkout().unwrap());
    }
    assert!(inner.notify.notified().now_or_never().is_some());
    let mut dials = super::FuturesUnordered::new();
    super::reconcile(inner, &mut dials);
    assert!(dials.is_empty());
    // Six requests leave five sockets. The ordinary watermark of three
    // would sleep through a second burst of the same size.
    for (ready, deficit) in [(5, 1), (4, 3), (3, 5)] {
        drop(pool.checkout().unwrap());
        assert_eq!(pool.snapshot().ready, ready);
        assert!(inner.notify.notified().now_or_never().is_some());
        super::reconcile(inner, &mut dials);
        assert_eq!(dials.len(), deficit);
        assert_eq!(pool.snapshot().target_ready, policy.min_ready);
    }
    super::cancel_speculative_dials(inner, &mut dials);
    pool.deactivate();
    assert_eq!(inner.authority.counts(), (0, 0));
    assert_eq!(inner.fd_budget.in_use(), 0);
}

#[tokio::test]
async fn truncated_startup_sample_cannot_turn_a_single_arrival_into_sustained_load() {
    let policy = WarmConnectionPolicy::default();
    let (_fixture, pool) = handoff_startup_pool(&policy).await;
    time::advance(Duration::from_secs(1)).await;
    let start = time::Instant::now();
    // The last observation spans just 2 ms because the startup deadline
    // lands immediately after a regular sample.
    for (arrival, sample) in [(0, 100), (898, 998), (999, 1000)] {
        time::advance(Duration::from_millis(arrival) - start.elapsed()).await;
        drop(pool.checkout().unwrap());
        time::advance(Duration::from_millis(sample) - start.elapsed()).await;
        super::prune_and_adjust(&pool.inner, time::Instant::now());
        assert_eq!(pool.snapshot().target_ready, policy.min_ready);
    }
    assert_eq!(pool.snapshot().ready, policy.min_ready);
    pool.deactivate();
}

#[tokio::test]
async fn concurrent_failures_back_off_once_and_limit_recovery_to_the_reserve() {
    for limit in [16, 32] {
        check_failed_batches(limit).await;
    }
}

async fn check_failed_batches(limit: u32) {
    use futures_util::StreamExt;

    let policy = WarmConnectionPolicy {
        max_connecting: limit,
        refill_batch: 8,
        ..WarmConnectionPolicy::default()
    };
    let (_fixture, mut pool) = primed_pool(&policy).await;
    for _ in 0..policy.min_ready {
        drop(pool.checkout().unwrap());
    }
    assert_eq!(pool.inner.fd_budget.in_use(), 0);
    if limit == 32 {
        // Leave room for both address candidates of all 32 pending dials.
        Arc::get_mut(&mut pool.inner).unwrap().fd_budget = FdBudget::new(128);
    }
    let inner = &pool.inner;
    super::lock(&inner.state).target_ready = policy.max_connecting;
    let mut dials = super::FuturesUnordered::new();
    for _ in 0..limit / policy.refill_batch {
        super::reconcile(inner, &mut dials);
    }
    assert_eq!(dials.len(), limit as usize);
    let initial = u64::from(limit);
    for (expected, failures, delay) in [(1, initial, 100), (2, initial + 4, 200)] {
        time::resume();
        let mut completed = Vec::new();
        while let Some(mut outcome) = dials.next().await {
            assert!(outcome.result.is_ok());
            outcome.result = Err(super::DestinationConnectError::DescriptorBudget);
            completed.push(outcome);
        }
        time::pause();
        for outcome in completed {
            super::handle_dial_completion(inner, outcome);
            super::reconcile(inner, &mut dials);
            assert!(dials.is_empty());
        }
        let failure = pool.snapshot();
        assert_eq!(failure.connect_failure, failures);
        assert_eq!(failure.connect_resource, failures);
        assert_eq!(failure.failure_streak, expected);
        assert!((delay..=delay + delay / 4).contains(&failure.backoff_remaining_ms));
        assert!(pool.checkout().is_none());
        time::advance(Duration::from_millis(failure.backoff_remaining_ms)).await;
        for _ in 0..4 {
            super::reconcile(inner, &mut dials);
        }
        assert_eq!(dials.len(), policy.min_ready as usize);
    }
    time::resume();
    let first = dials.next().await.unwrap();
    assert!(first.result.is_ok());
    super::handle_dial_completion(inner, first);
    assert_eq!(pool.snapshot().failure_streak, 0);
    super::reconcile(inner, &mut dials);
    assert_eq!(dials.len(), 3 + policy.refill_batch as usize);
    super::cancel_speculative_dials(inner, &mut dials);
    pool.deactivate();
    assert_eq!(inner.authority.counts(), (0, 0));
    assert_eq!(inner.fd_budget.in_use(), 0);
}

#[tokio::test]
async fn refill_overlap_requires_headroom_even_before_the_first_dial_is_polled() {
    let policy = WarmConnectionPolicy {
        max_connecting: 32,
        max_ready: 32,
        refill_batch: 8,
        ..WarmConnectionPolicy::default()
    };
    let fixture = CoverFixture::start().await;
    let authority = WarmPoolAuthority::new(&policy, 1, PressureGauge::new());
    let budget = FdBudget::new(128);
    let current = pool(&fixture, 101, &policy, authority.clone(), budget.clone());
    let replacement = pool(&fixture, 102, &policy, authority.clone(), budget.clone());
    for p in [&current, &replacement] {
        p.inner.lifecycle.store(
            super::LIFECYCLE_ACTIVE,
            std::sync::atomic::Ordering::Release,
        );
        super::lock(&p.inner.state).target_ready = policy.max_ready;
    }

    // The high watermark is 120. Pending futures may consume two
    // descriptors each even though none have run yet.
    let held = budget.try_acquire(88).unwrap();
    let mut dials = super::FuturesUnordered::new();
    for _ in 0..4 {
        super::reconcile(&current.inner, &mut dials);
        assert_eq!(dials.len(), 8);
        assert_eq!(budget.in_use(), 88);
        assert_eq!(budget.pressure(), FdPressure::Normal);
    }
    drop(held);
    for expected in [16, 24, 32, 32] {
        super::reconcile(&current.inner, &mut dials);
        assert_eq!(dials.len(), expected);
    }
    let mut other = super::FuturesUnordered::new();
    super::reconcile(&replacement.inner, &mut other);
    assert!(other.is_empty());
    assert_eq!(authority.counts(), (0, 32));
    current.deactivate();
    super::cancel_speculative_dials(&current.inner, &mut dials);
    super::reconcile(&replacement.inner, &mut other);
    assert_eq!(other.len(), 8);
    super::cancel_speculative_dials(&replacement.inner, &mut other);
    replacement.deactivate();
    assert_eq!(authority.counts(), (0, 0));
    assert_eq!(budget.in_use(), 0);
    assert_eq!(budget.underflows(), 0);
}

#[tokio::test]
async fn a_handoff_hit_above_the_watermark_arms_revisit_without_an_immediate_refill() {
    check_coalesced_revisit(8, 1).await;
}

#[tokio::test]
async fn a_later_hit_above_the_watermark_moves_the_revisit_without_extra_dials() {
    check_coalesced_revisit(12, 2).await;
}

async fn check_coalesced_revisit(ready: u32, hits: u32) {
    use futures_util::FutureExt;

    let policy = WarmConnectionPolicy {
        min_ready: ready,
        max_ready: ready,
        ..WarmConnectionPolicy::default()
    };
    let (_fixture, pool) = primed_pool(&policy).await;
    let pool = pool.with_handoff_startup();
    let mut controller = Box::pin(super::run_controller(Arc::clone(&pool.inner)));
    assert!(controller.as_mut().now_or_never().is_none());
    let initial = pool.snapshot().refill;
    for i in 0..hits {
        if i > 0 {
            time::advance(Duration::from_millis(90)).await;
        }
        drop(pool.checkout().unwrap());
        assert!(controller.as_mut().now_or_never().is_none());
    }
    assert_eq!(pool.snapshot().ready, ready - hits);
    assert!(ready - hits > super::low_watermark(ready));
    // With two hits this is past the first timer, before the second.
    time::sleep(super::REVISIT - Duration::from_millis(80)).await;
    assert!(controller.as_mut().now_or_never().is_none());
    assert_eq!(pool.snapshot().refill, initial);
    time::sleep(super::ADAPT_INTERVAL).await;
    assert!(controller.as_mut().now_or_never().is_none());
    assert_eq!(pool.snapshot().refill, initial + u64::from(hits));
    pool.deactivate();
    assert!(controller.now_or_never().is_some());
    assert_eq!(pool.inner.fd_budget.in_use(), 0);
}

#[tokio::test]
async fn a_handoff_revisit_covers_one_burst_even_across_an_adaptation_tick() {
    use futures_util::StreamExt;
    let policy = WarmConnectionPolicy {
        min_ready: 6,
        refill_batch: 6,
        ..WarmConnectionPolicy::default()
    };
    let (_fixture, pool) = handoff_startup_pool(&policy).await;
    let inner = &pool.inner;
    // First checkout and the next five straddle an adaptation sample.
    time::advance(super::ADAPT_INTERVAL).await;
    drop(pool.checkout().unwrap());
    super::prune_and_adjust(inner, time::Instant::now());
    time::advance(Duration::from_millis(5)).await;
    for _ in 0..5 {
        drop(pool.checkout().unwrap());
    }
    let revisit = time::Instant::now() + super::REVISIT;
    time::advance(Duration::from_secs(2)).await;
    super::prune_and_adjust(inner, time::Instant::now());
    assert_eq!(pool.snapshot().ready, 6);
    assert_eq!(
        super::next_maintenance_deadline(inner, time::Instant::now()),
        revisit
    );
    let mut dials = super::FuturesUnordered::new();
    super::reconcile(inner, &mut dials);
    assert!(dials.is_empty());
    time::advance(revisit - time::Instant::now()).await;
    super::reconcile(inner, &mut dials);
    super::reconcile(inner, &mut dials);
    assert_eq!(dials.len(), 6);
    assert_eq!(inner.authority.counts(), (6, 6));
    time::resume();
    while let Some(mut outcome) = dials.next().await {
        assert!(outcome.result.is_ok());
        outcome.elapsed = Duration::from_millis(100);
        super::handle_dial_completion(inner, outcome);
        assert_eq!(pool.snapshot().ready, 6);
    }
    time::pause();
    time::advance(super::REVISIT + super::REVISIT).await;
    super::prune_and_adjust(inner, time::Instant::now());
    super::reconcile(inner, &mut dials);
    assert!(
        dials.is_empty(),
        "idle replacements cannot refresh themselves"
    );
    assert_eq!(inner.authority.counts(), (6, 0));
    pool.deactivate();
    assert_eq!(inner.fd_budget.in_use(), 0);
}

#[tokio::test]
async fn revisit_budget_resets_after_a_gap_and_cannot_exceed_a_batch() {
    let policy = WarmConnectionPolicy {
        min_ready: 3,
        refill_batch: 3,
        ..WarmConnectionPolicy::default()
    };
    let (_fixture, pool) = handoff_startup_pool(&policy).await;
    let inner = &pool.inner;
    for _ in 0..4 {
        drop(pool.checkout().unwrap());
    }
    assert_eq!(super::lock(&inner.state).revisit, Some(policy.refill_batch));
    let first = time::Instant::now() + super::REVISIT;
    {
        let state = super::lock(&inner.state);
        assert_eq!(state.due_for_renewal(inner.policy, first, 0), 2);
        assert_eq!(state.due_for_renewal(inner.policy, first, 1), 2);
        assert_eq!(state.due_for_renewal(inner.policy, first, 2), 1);
    }
    time::advance(super::ADAPT_INTERVAL).await;
    drop(pool.checkout().unwrap());
    let second = time::Instant::now() + super::REVISIT;
    {
        let mut state = super::lock(&inner.state);
        assert_eq!(state.due_for_renewal(inner.policy, first, 0), 0);
        assert_eq!(state.due_for_renewal(inner.policy, second, 0), 1);
        state.connect_latency_ewma_ms = 1.0;
        assert_eq!(state.due_for_renewal(inner.policy, second, 0), 0);
    }
    pool.deactivate();
    time::resume();
    let (_fixture, pool) = primed_pool(&policy).await;
    drop(pool.checkout().unwrap());
    let state = super::lock(&pool.inner.state);
    assert_eq!(
        state.due_for_renewal(pool.inner.policy, time::Instant::now() + super::REVISIT, 0),
        0
    );
    drop(state);
    pool.deactivate();
}
