//! Bounded adaptive pools of TCP-established, protocol-unprivileged sockets.
//!
//! The pool owns only the TCP setup phase. It never authenticates a protocol,
//! sends preparation bytes, or returns a checked-out socket. Handoff, NXR,
//! SOCKS5, and REALITY cover code retain explicit protocol transitions after
//! checkout.

use std::{
    collections::{VecDeque, hash_map::DefaultHasher},
    future::Future,
    hash::{Hash, Hasher},
    pin::Pin,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering},
    },
    time::Duration,
};

use futures_util::{StreamExt, stream::FuturesUnordered};
use tokio::{
    sync::Notify,
    time::{self, Instant},
};

use crate::{
    runtime::{PressureGauge, ResourcePressure},
    transport::{FdBudget, FdPressure},
};

use super::connector::{AccountedTcpStream, DestinationConnectError, DestinationConnector};
use crate::runtime::policy::WarmConnectionPolicy;

const LIFECYCLE_CREATED: u8 = 0;
const LIFECYCLE_ACTIVE: u8 = 1;
const LIFECYCLE_STOPPED: u8 = 2;
const ADAPT_INTERVAL: Duration = Duration::from_millis(100);
// A small initial request can precede a fan-out by several round trips.
// This ceiling only limits how long already-paid-for surplus may linger.
const STARTUP_FOLLOW_UP: Duration = Duration::from_secs(1);
// Leave room for a replacement dial before a ten-second idle probe.
const REVISIT: Duration = Duration::from_secs(8);
const QUIET_RECHECK: Duration = Duration::from_secs(30);
const BASE_BACKOFF: Duration = Duration::from_millis(100);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
const ARRIVAL_EWMA_WEIGHT: f64 = 0.25;
const CONNECT_EWMA_WEIGHT: f64 = 0.25;
const CONNECT_SAFETY_FACTOR: f64 = 1.0;
const BURST_HEADROOM_FACTOR: f64 = 0.25;
const MAX_STALE_CHECKS_PER_CHECKOUT: usize = 4;

/// Process-lifetime bounds shared by every pool and immutable generation.
#[derive(Clone)]
pub(crate) struct WarmPoolAuthority {
    connecting: StrictCounter,
    ready: StrictCounter,
    pressure: PressureGauge,
    startup_headroom: u64,
}

impl WarmPoolAuthority {
    pub(crate) fn new(
        policy: &WarmConnectionPolicy,
        maximum_pool_count: usize,
        pressure: PressureGauge,
    ) -> Self {
        let pools = u64::try_from(maximum_pool_count).unwrap_or(u64::MAX);
        Self {
            connecting: StrictCounter::new(u64::from(policy.max_connecting).saturating_mul(pools)),
            ready: StrictCounter::new(u64::from(policy.max_ready).saturating_mul(pools)),
            pressure,
            // Allow both address candidates for a whole batch on every pool.
            startup_headroom: pools.saturating_mul(2 * u64::from(policy.refill_batch)),
        }
    }

    fn try_connecting(&self) -> Option<CounterPermit> {
        self.speculative_allowed()
            .then(|| self.connecting.try_acquire())
            .flatten()
    }

    fn try_ready(&self) -> Option<CounterPermit> {
        self.speculative_allowed()
            .then(|| self.ready.try_acquire())
            .flatten()
    }

    fn ready_capacity_available(&self) -> bool {
        self.ready.in_use() < self.ready.inner.capacity
    }

    pub(crate) fn speculative_allowed(&self) -> bool {
        self.pressure.state() == ResourcePressure::Normal
    }

    pub(crate) fn capacity(&self) -> u64 {
        self.ready
            .inner
            .capacity
            .saturating_add(self.connecting.inner.capacity)
    }

    pub(crate) fn counts(&self) -> (u64, u64) {
        (self.ready.in_use(), self.connecting.in_use())
    }
}

#[derive(Clone)]
struct StrictCounter {
    inner: Arc<StrictCounterInner>,
}

struct StrictCounterInner {
    used: AtomicU64,
    capacity: u64,
    underflows: AtomicU64,
}

impl StrictCounter {
    fn new(capacity: u64) -> Self {
        Self {
            inner: Arc::new(StrictCounterInner {
                used: AtomicU64::new(0),
                capacity,
                underflows: AtomicU64::new(0),
            }),
        }
    }

    fn try_acquire(&self) -> Option<CounterPermit> {
        let mut current = self.inner.used.load(Ordering::Relaxed);
        loop {
            let next = current.checked_add(1)?;
            if next > self.inner.capacity {
                return None;
            }
            match self.inner.used.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    return Some(CounterPermit {
                        counter: self.clone(),
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }

    fn in_use(&self) -> u64 {
        self.inner.used.load(Ordering::Acquire)
    }

    fn release(&self) {
        if self
            .inner
            .used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_sub(1)
            })
            .is_err()
        {
            self.inner.underflows.fetch_add(1, Ordering::Relaxed);
            debug_assert!(false, "warm-pool authority permit released twice");
        }
    }
}

struct CounterPermit {
    counter: StrictCounter,
}

impl Drop for CounterPermit {
    fn drop(&mut self) {
        self.counter.release();
    }
}

/// One endpoint- and generation-bound adaptive TCP pool.
#[derive(Clone)]
pub(crate) struct AdaptiveTcpPool {
    inner: Arc<PoolInner>,
}

struct PoolInner {
    target: Arc<str>,
    target_hash: u64,
    generation: u64,
    connector: DestinationConnector,
    fd_budget: FdBudget,
    authority: WarmPoolAuthority,
    policy: PoolPolicy,
    lifecycle: AtomicU8,
    state: Mutex<PoolState>,
    notify: Notify,
    rearm_revisit: Notify,
    metrics: PoolMetrics,
    #[cfg(test)]
    before_wait: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

#[derive(Clone, Copy)]
struct PoolPolicy {
    min_ready: u32,
    max_ready: u32,
    max_connecting: u32,
    refill_batch: u32,
    lifetime: Duration,
    shrink_delay: Duration,
}

impl From<&WarmConnectionPolicy> for PoolPolicy {
    fn from(policy: &WarmConnectionPolicy) -> Self {
        Self {
            min_ready: policy.min_ready,
            max_ready: policy.max_ready,
            max_connecting: policy.max_connecting,
            refill_batch: policy.refill_batch,
            // A READY socket is single-use. Both clocks start at admission
            // and neither can be refreshed by returning it to the pool.
            lifetime: Duration::from_millis(policy.idle_timeout_ms.min(policy.max_lifetime_ms)),
            shrink_delay: Duration::from_millis(policy.shrink_delay_ms),
        }
    }
}

/// An extra Handoff batch is offered only once. It is never a refill target.
#[derive(Clone, Copy)]
enum Startup {
    Off,
    AwaitingReserve,
    Reserved {
        until: Instant,
        sample_at: Instant,
        limit: u32,
    },
}

struct PoolState {
    // A real Handoff burst can request one refresh. Other pools opt out.
    revisit: Option<u32>,
    startup: Startup,
    ready: VecDeque<ReadySocket>,
    connecting: u32,
    target_ready: u32,
    arrivals_window: u64,
    misses_window: u64,
    arrival_rate_ewma: f64,
    connect_latency_ewma_ms: f64,
    recent_burst: f64,
    last_tick: Instant,
    last_demand: Instant,
    failure_streak: u32,
    failures: DialFailureCounts,
    backoff_until: Option<Instant>,
    pressure_resume_at: Option<Instant>,
}

struct ReadySocket {
    connection: AccountedTcpStream,
    ready_permit: CounterPermit,
    expires_at: Instant,
    renew_at: Instant,
}

impl PoolState {
    fn startup_slots(&mut self, inner: &PoolInner, ready: u32, now: Instant) -> u32 {
        let policy = inner.policy;
        if !matches!(self.startup, Startup::AwaitingReserve)
            || ready < policy.min_ready
            || self.connecting != 0
        {
            return 0;
        }
        self.startup = Startup::Off;
        let extra = policy
            .refill_batch
            .min(policy.max_connecting)
            .min(policy.max_ready.saturating_sub(ready));
        // A cold connection costing less than half an adaptation window
        // can be replaced quickly. Pay the extra startup cost only on a
        // slow, healthy path with no demand and room for the other pools.
        if policy.min_ready == 0
            || extra == 0
            || !inner.authority.ready_capacity_available()
            || self.connect_latency_ewma_ms < (ADAPT_INTERVAL / 2).as_secs_f64() * 1_000.0
            || inner.metrics.checkout_total.load(Ordering::Relaxed) != 0
            || !inner
                .fd_budget
                .below_pressure_with(inner.authority.startup_headroom)
        {
            return 0;
        }
        let until = now + policy.shrink_delay.min(policy.lifetime / 2);
        if until <= now || self.ready.front().is_none_or(|s| s.renew_at <= until) {
            return 0;
        }
        self.startup = Startup::Reserved {
            until,
            sample_at: until,
            limit: ready + extra,
        };
        extra
    }

    // Refill to observed demand while the burst is still being counted.
    // The temporary capacity itself never becomes a refill target.
    fn refill_target(&self, now: Instant) -> u32 {
        if let Startup::Reserved { until, limit, .. } = self.startup
            && now < until
            && self.failure_streak == 0
        {
            self.target_ready.max(self.burst_size(limit))
        } else {
            self.target_ready
        }
    }

    fn burst_size(&self, limit: u32) -> u32 {
        u32::try_from(self.arrivals_window)
            .unwrap_or(limit)
            .min(limit)
    }

    fn revisit_size(&self, policy: PoolPolicy) -> u32 {
        // A slow private hop may spend two extra flights sending the first
        // response on an aged socket. Refresh at most one observed burst.
        if policy.min_ready > 0
            && policy.lifetime > REVISIT
            && self.connect_latency_ewma_ms >= (ADAPT_INTERVAL / 2).as_secs_f64() * 1_000.0
        {
            self.revisit.unwrap_or_default().min(self.target_ready)
        } else {
            0
        }
    }

    fn renewal_deadlines(&self, policy: PoolPolicy, filling: u32) -> impl Iterator<Item = Instant> {
        // Filling a missing reserve slot puts a fresh socket at the front
        // of the next burst. Count only the older slots it will still use.
        let revisit = self.revisit_size(policy).saturating_sub(filling);
        let at = self.last_demand + REVISIT;
        let admission_cutoff = at + policy.lifetime;
        self.ready
            .iter()
            .rev()
            .take(policy.min_ready.max(revisit) as usize)
            .enumerate()
            .filter_map(move |(i, s)| {
                // Admission sets expiry from a fixed lifetime. Replacements
                // admitted after this deadline cannot renew themselves.
                let normal = (i < policy.min_ready as usize).then_some(s.renew_at);
                if i < revisit as usize && s.expires_at < admission_cutoff {
                    Some(normal.map_or(at, |due| due.min(at)))
                } else {
                    normal
                }
            })
    }

    fn due_for_renewal(&self, policy: PoolPolicy, now: Instant, filling: u32) -> u32 {
        saturating_u32(
            self.renewal_deadlines(policy, filling)
                .filter(|&due| due <= now)
                .count(),
        )
    }
}

/// Fixed-cardinality dial outcomes, updated under the existing pool lock.
/// No peer identity, error text, allocation, or additional lock is retained.
#[derive(Clone, Copy, Default)]
struct DialFailureCounts {
    timeout: u64,
    resource: u64,
    policy: u64,
    io: u64,
}

impl DialFailureCounts {
    fn record(&mut self, error: &DestinationConnectError) {
        let count = match error {
            DestinationConnectError::TimedOut { .. } => &mut self.timeout,
            DestinationConnectError::DescriptorBudget | DestinationConnectError::Allocation => {
                &mut self.resource
            }
            DestinationConnectError::NoAddressesForPolicy
            | DestinationConnectError::TooManyResolvedAddresses => &mut self.policy,
            DestinationConnectError::Io(error) => match error.kind() {
                std::io::ErrorKind::TimedOut => &mut self.timeout,
                std::io::ErrorKind::OutOfMemory => &mut self.resource,
                _ => &mut self.io,
            },
        };
        *count = count.saturating_add(1);
    }
}

#[derive(Default)]
struct PoolMetrics {
    ready: AtomicU32,
    connecting: AtomicU32,
    in_use: AtomicU64,
    checkout_total: AtomicU64,
    checkout_hit: AtomicU64,
    checkout_miss: AtomicU64,
    cold_fallback: AtomicU64,
    connect_failure: AtomicU64,
    stale_discard: AtomicU64,
    refill: AtomicU64,
    target_ready: AtomicU32,
    growth: AtomicU64,
    shrink: AtomicU64,
}

/// Secret-free, fixed-cardinality observation of one pool.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct WarmPoolSnapshot {
    pub(crate) generation: u64,
    pub(crate) ready: u32,
    pub(crate) connecting: u32,
    pub(crate) in_use: u64,
    pub(crate) checkout_total: u64,
    pub(crate) checkout_hit: u64,
    pub(crate) checkout_miss: u64,
    pub(crate) cold_fallback: u64,
    pub(crate) connect_failure: u64,
    pub(crate) connect_timeout: u64,
    pub(crate) connect_resource: u64,
    pub(crate) connect_policy: u64,
    pub(crate) connect_io: u64,
    pub(crate) failure_streak: u32,
    pub(crate) backoff_remaining_ms: u64,
    pub(crate) stale_discard: u64,
    pub(crate) refill: u64,
    pub(crate) target_ready: u32,
    pub(crate) growth: u64,
    pub(crate) shrink: u64,
    pub(crate) arrival_rate_per_second: f64,
    pub(crate) connect_latency_ms: f64,
    pub(crate) recent_burst: f64,
}

/// A single-use checked-out socket plus its pool-use observation permit.
pub(crate) struct WarmCheckout {
    connection: AccountedTcpStream,
    use_permit: WarmUsePermit,
}

impl WarmCheckout {
    pub(crate) fn stream_mut(&mut self) -> &mut tokio::net::TcpStream {
        self.connection.stream_mut()
    }

    pub(crate) fn into_parts(self) -> (AccountedTcpStream, WarmUsePermit) {
        (self.connection, self.use_permit)
    }
}

/// Decrements the checked-out gauge when the cover transaction finishes.
pub(crate) struct WarmUsePermit {
    inner: Arc<PoolInner>,
}

impl Drop for WarmUsePermit {
    fn drop(&mut self) {
        let outcome =
            self.inner
                .metrics
                .in_use
                .try_update(Ordering::AcqRel, Ordering::Acquire, |in_use| {
                    in_use.checked_sub(1)
                });
        debug_assert!(outcome.is_ok(), "warm checkout gauge underflowed");
    }
}

impl AdaptiveTcpPool {
    pub(crate) fn new(
        target: Arc<str>,
        generation: u64,
        connector: DestinationConnector,
        fd_budget: FdBudget,
        authority: WarmPoolAuthority,
        policy: &WarmConnectionPolicy,
    ) -> Self {
        let mut hasher = DefaultHasher::new();
        target.hash(&mut hasher);
        generation.hash(&mut hasher);
        let target_hash = hasher.finish();
        let policy = PoolPolicy::from(policy);
        let now = Instant::now();
        Self {
            inner: Arc::new(PoolInner {
                target,
                target_hash,
                generation,
                connector,
                fd_budget,
                authority,
                policy,
                lifecycle: AtomicU8::new(LIFECYCLE_CREATED),
                state: Mutex::new(PoolState {
                    revisit: None,
                    startup: Startup::Off,
                    ready: VecDeque::new(),
                    connecting: 0,
                    target_ready: policy.min_ready,
                    arrivals_window: 0,
                    misses_window: 0,
                    arrival_rate_ewma: 0.0,
                    connect_latency_ewma_ms: 0.0,
                    recent_burst: 0.0,
                    last_tick: now,
                    last_demand: now,
                    failure_streak: 0,
                    failures: DialFailureCounts::default(),
                    backoff_until: None,
                    pressure_resume_at: None,
                }),
                notify: Notify::new(),
                rearm_revisit: Notify::new(),
                metrics: PoolMetrics {
                    target_ready: AtomicU32::new(policy.min_ready),
                    ..PoolMetrics::default()
                },
                #[cfg(test)]
                before_wait: Mutex::new(None),
            }),
        }
    }

    /// Opt in only for Handoff peers, before activating the generation.
    pub(crate) fn with_handoff_startup(self) -> Self {
        let mut state = lock(&self.inner.state);
        state.startup = Startup::AwaitingReserve;
        state.revisit = Some(0);
        drop(state);
        self
    }

    /// Starts one controller task. Calling this more than once is a no-op.
    pub(crate) fn activate(&self) -> bool {
        if self
            .inner
            .lifecycle
            .compare_exchange(
                LIFECYCLE_CREATED,
                LIFECYCLE_ACTIVE,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return false;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            self.inner
                .lifecycle
                .store(LIFECYCLE_CREATED, Ordering::Release);
            return false;
        };
        runtime.spawn(run_controller(Arc::clone(&self.inner)));
        self.inner.notify.notify_one();
        true
    }

    /// Stops refill and synchronously drops every unused socket.
    pub(crate) fn deactivate(&self) -> bool {
        if self
            .inner
            .lifecycle
            .swap(LIFECYCLE_STOPPED, Ordering::AcqRel)
            == LIFECYCLE_STOPPED
        {
            return false;
        }
        let mut state = lock(&self.inner.state);
        state.ready.clear();
        self.inner.metrics.ready.store(0, Ordering::Release);
        drop(state);
        self.inner.notify.notify_waiters();
        true
    }

    /// Transfers one healthy socket without waiting or performing network I/O.
    pub(crate) fn checkout(&self) -> Option<WarmCheckout> {
        self.inner
            .metrics
            .checkout_total
            .fetch_add(1, Ordering::Relaxed);
        let now = Instant::now();
        if self.inner.lifecycle.load(Ordering::Acquire) != LIFECYCLE_ACTIVE {
            let mut state = lock(&self.inner.state);
            state.arrivals_window = state.arrivals_window.saturating_add(1);
            state.last_demand = now;
            drop(state);
            self.record_miss();
            return None;
        }

        let mut rearm_revisit = false;
        for attempt in 0..MAX_STALE_CHECKS_PER_CHECKOUT {
            let (candidate, ready_after, target_ready) = {
                let mut state = lock(&self.inner.state);
                if attempt == 0 {
                    if state.arrivals_window == 0
                        && let Startup::Reserved {
                            until, sample_at, ..
                        } = &mut state.startup
                    {
                        // Learn each burst separately. A later checkout can
                        // shorten but never extend the surplus lifetime.
                        *until = (*until).min(now + STARTUP_FOLLOW_UP);
                        *sample_at = (*until).min(now + ADAPT_INTERVAL);
                        self.inner.notify.notify_one();
                    }
                    state.arrivals_window = state.arrivals_window.saturating_add(1);
                    // A burst may straddle two adaptation windows. Count
                    // consecutive arrivals once, including a cold miss.
                    let gap = now.saturating_duration_since(state.last_demand);
                    if let Some(burst) = &mut state.revisit {
                        // An unexpired revisit already wakes us in time.
                        let first = *burst == 0 || gap >= REVISIT;
                        let previous = if gap < ADAPT_INTERVAL { *burst } else { 0 };
                        *burst = previous
                            .saturating_add(1)
                            .min(self.inner.policy.refill_batch);
                        rearm_revisit = first
                            && !matches!(state.startup, Startup::Reserved { .. })
                            && state.revisit_size(self.inner.policy) > 0;
                    }
                    state.last_demand = now;
                }
                let candidate = state.ready.pop_back();
                let ready_after = saturating_u32(state.ready.len());
                self.inner
                    .metrics
                    .ready
                    .store(ready_after, Ordering::Release);
                (candidate, ready_after, state.refill_target(now))
            };
            let Some(candidate) = candidate else {
                break;
            };
            if now > candidate.expires_at || !candidate.connection.idle_healthy() {
                self.inner
                    .metrics
                    .stale_discard
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }
            self.inner
                .metrics
                .checkout_hit
                .fetch_add(1, Ordering::Relaxed);
            self.inner.metrics.in_use.fetch_add(1, Ordering::AcqRel);
            // Publish capacity before waking a controller on another worker.
            drop(candidate.ready_permit);
            if ready_after <= low_watermark(target_ready) {
                self.inner.notify.notify_one();
            } else if rearm_revisit {
                self.inner.rearm_revisit.notify_one();
            }
            return Some(WarmCheckout {
                connection: candidate.connection,
                use_permit: WarmUsePermit::new(Arc::clone(&self.inner)),
            });
        }
        self.record_miss();
        None
    }

    pub(crate) fn record_cold_fallback(&self) {
        self.inner
            .metrics
            .cold_fallback
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Records a socket that passed the passive idle check but failed on first use.
    pub(crate) fn record_stale_checkout(&self) {
        self.inner
            .metrics
            .stale_discard
            .fetch_add(1, Ordering::Relaxed);
        self.inner.notify.notify_one();
    }

    /// A hint only. The subsequent checkout still verifies socket health,
    /// expiry and ownership under the normal pool rules.
    pub(crate) fn handoff_hint(&self) -> (Option<Duration>, bool) {
        let state = lock(&self.inner.state);
        let ms = state.connect_latency_ewma_ms;
        // Let temporary shortages reach checkout. Diverting every miss to
        // QUIC conceals the burst from the TCP pool's demand estimator.
        let growing =
            ms > 0.0 && state.target_ready > 0 && state.target_ready < self.inner.policy.max_ready;
        (
            (ms > 0.0).then(|| Duration::from_secs_f64(ms / 1000.0)),
            state.failure_streak == 0 && (!state.ready.is_empty() || growing),
        )
    }

    pub(crate) fn snapshot(&self) -> WarmPoolSnapshot {
        let state = lock(&self.inner.state);
        WarmPoolSnapshot {
            generation: self.inner.generation,
            ready: self.inner.metrics.ready.load(Ordering::Acquire),
            connecting: self.inner.metrics.connecting.load(Ordering::Acquire),
            in_use: self.inner.metrics.in_use.load(Ordering::Acquire),
            checkout_total: self.inner.metrics.checkout_total.load(Ordering::Relaxed),
            checkout_hit: self.inner.metrics.checkout_hit.load(Ordering::Relaxed),
            checkout_miss: self.inner.metrics.checkout_miss.load(Ordering::Relaxed),
            cold_fallback: self.inner.metrics.cold_fallback.load(Ordering::Relaxed),
            connect_failure: self.inner.metrics.connect_failure.load(Ordering::Relaxed),
            connect_timeout: state.failures.timeout,
            connect_resource: state.failures.resource,
            connect_policy: state.failures.policy,
            connect_io: state.failures.io,
            failure_streak: state.failure_streak,
            backoff_remaining_ms: state.backoff_until.map_or(0, |deadline| {
                u64::try_from(
                    deadline
                        .saturating_duration_since(Instant::now())
                        .as_millis(),
                )
                .unwrap_or(u64::MAX)
            }),
            stale_discard: self.inner.metrics.stale_discard.load(Ordering::Relaxed),
            refill: self.inner.metrics.refill.load(Ordering::Relaxed),
            target_ready: self.inner.metrics.target_ready.load(Ordering::Acquire),
            growth: self.inner.metrics.growth.load(Ordering::Relaxed),
            shrink: self.inner.metrics.shrink.load(Ordering::Relaxed),
            arrival_rate_per_second: state.arrival_rate_ewma,
            connect_latency_ms: state.connect_latency_ewma_ms,
            recent_burst: state.recent_burst,
        }
    }

    fn record_miss(&self) {
        self.inner
            .metrics
            .checkout_miss
            .fetch_add(1, Ordering::Relaxed);
        let mut state = lock(&self.inner.state);
        state.misses_window = state.misses_window.saturating_add(1);
        drop(state);
        self.inner.notify.notify_one();
    }
}

impl WarmUsePermit {
    fn new(inner: Arc<PoolInner>) -> Self {
        Self { inner }
    }
}

struct DialOutcome {
    startup: bool,
    result: Result<AccountedTcpStream, DestinationConnectError>,
    elapsed: Duration,
}

type DialFuture = Pin<Box<dyn Future<Output = DialOutcome> + Send>>;

async fn run_controller(inner: Arc<PoolInner>) {
    let mut dials = FuturesUnordered::<DialFuture>::new();
    let mut scheduled = next_maintenance_deadline(&inner, Instant::now());
    let maintenance = time::sleep_until(scheduled);
    tokio::pin!(maintenance);
    let mut resource_pressure = inner.authority.pressure.state();
    let mut fd_pressure = inner.fd_budget.pressure();
    prune_and_adjust(&inner, Instant::now());
    reconcile(&inner, &mut dials);
    while inner.lifecycle.load(Ordering::Acquire) == LIFECYCLE_ACTIVE {
        #[cfg(test)]
        if let Some(before_wait) = lock(&inner.before_wait).take() {
            before_wait();
        }
        let notified = inner.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        // A retirement broadcast stores no permit. Recheck after registering
        // so shutdown never depends on a later dial or maintenance deadline.
        if inner.lifecycle.load(Ordering::Acquire) != LIFECYCLE_ACTIVE {
            break;
        }
        let now = tokio::select! {
            biased;
            _ = &mut notified => {
                let now = Instant::now();
                adjust_if_due(&inner, now);
                now
            }
            Some(outcome) = dials.next(), if !dials.is_empty() => {
                handle_dial_completion(&inner, outcome);
                let now = Instant::now();
                adjust_if_due(&inner, now);
                now
            }
            changed = inner.authority.pressure.wait_for_change(resource_pressure) => {
                resource_pressure = changed;
                if resource_pressure != ResourcePressure::Normal {
                    cancel_speculative_dials(&inner, &mut dials);
                }
                let now = Instant::now();
                prune_and_adjust(&inner, now);
                now
            }
            changed = inner.fd_budget.wait_for_pressure_change(fd_pressure) => {
                fd_pressure = changed;
                if fd_pressure != FdPressure::Normal {
                    cancel_speculative_dials(&inner, &mut dials);
                }
                let now = Instant::now();
                prune_and_adjust(&inner, now);
                now
            }
            () = &mut maintenance => {
                let now = Instant::now();
                if now < scheduled {
                    // Only the first hit woke the controller. Later hits can
                    // move the burst deadline, but never defer other work.
                    let at = lock(&inner.state).last_demand + REVISIT;
                    if now < at {
                        maintenance.as_mut().reset(at.min(scheduled));
                        continue;
                    }
                }
                prune_and_adjust(&inner, now);
                now
            }
            () = inner.rearm_revisit.notified() => {
                let at = lock(&inner.state).last_demand + REVISIT;
                if at < maintenance.deadline() {
                    maintenance.as_mut().reset(at);
                }
                continue;
            }
        };
        scheduled = next_maintenance_deadline(&inner, now);
        maintenance.as_mut().reset(scheduled);
        reconcile(&inner, &mut dials);
    }
    drop(dials);
    let mut state = lock(&inner.state);
    state.connecting = 0;
    state.ready.clear();
    inner.metrics.connecting.store(0, Ordering::Release);
    inner.metrics.ready.store(0, Ordering::Release);
}

fn cancel_speculative_dials(inner: &PoolInner, dials: &mut FuturesUnordered<DialFuture>) {
    dials.clear();
    let mut state = lock(&inner.state);
    state.connecting = 0;
    defer_pressure_refill(&mut state, Instant::now());
    inner.metrics.connecting.store(0, Ordering::Release);
}

// Shedding speculative resources can itself clear FD hysteresis. Do not let
// that self-induced transition immediately start the same speculative work.
// This runs only on the pool controller, under its existing state lock.
fn defer_pressure_refill(state: &mut PoolState, now: Instant) {
    state.startup = Startup::Off;
    let until = now + BASE_BACKOFF;
    // A successful concurrent dial may clear failure backoff, but must not
    // erase a pressure cooldown caused by another dial's released permit.
    state.pressure_resume_at = Some(
        state
            .pressure_resume_at
            .map_or(until, |current| current.max(until)),
    );
}

/// Schedules only work that can change state. A stable minimum pool wakes for
/// renewal or expiry, without a periodic polling tick. Once renewal is due,
/// reconciliation owns it. Never rearm a past renewal while a dial is pending,
/// blocked by capacity, or backing off.
fn next_maintenance_deadline(inner: &PoolInner, now: Instant) -> Instant {
    let state = lock(&inner.state);
    let mut next = now + QUIET_RECHECK;
    if let Startup::Reserved { sample_at, .. } = state.startup {
        next = next.min(sample_at);
    } else if state.arrivals_window != 0 || state.misses_window != 0 {
        next = next.min(state.last_tick + ADAPT_INTERVAL);
    }
    if state.target_ready > inner.policy.min_ready {
        let shrink_at = state.last_demand + inner.policy.shrink_delay;
        next = next.min(if shrink_at <= now {
            now + ADAPT_INTERVAL
        } else {
            shrink_at
        });
    }
    if let Some(until) = state
        .backoff_until
        .max(state.pressure_resume_at)
        .filter(|&t| t > now)
    {
        next = next.min(until);
    }
    if let Some(oldest) = state.ready.front() {
        next = next.min(oldest.expires_at + Duration::from_millis(1));
    }
    for due in state.renewal_deadlines(inner.policy, 0) {
        if due > now {
            next = next.min(due);
        }
    }
    next.max(now)
}

fn adjust_if_due(inner: &Arc<PoolInner>, now: Instant) {
    let due = now.duration_since(lock(&inner.state).last_tick) >= ADAPT_INTERVAL;
    if due {
        prune_and_adjust(inner, now);
    }
}

fn prune_and_adjust(inner: &Arc<PoolInner>, now: Instant) {
    let mut state = lock(&inner.state);
    let pressure =
        inner.fd_budget.pressure() != FdPressure::Normal || !inner.authority.speculative_allowed();
    if pressure {
        defer_pressure_refill(&mut state, now);
        state.ready.clear();
    } else {
        // Admission order is expiry order. FIN, RST and unsolicited data
        // still get their single health check immediately before checkout.
        let before = state.ready.len();
        while state.ready.front().is_some_and(|s| now > s.expires_at) {
            state.ready.pop_front();
        }
        if state.ready.len() != before {
            inner.metrics.stale_discard.fetch_add(
                u64::try_from(before - state.ready.len()).unwrap_or(u64::MAX),
                Ordering::Relaxed,
            );
        }
    }

    let mut elapsed = now.duration_since(state.last_tick);
    let startup_demand = if let Startup::Reserved {
        sample_at, limit, ..
    } = state.startup
    {
        // A partly consumed batch can empty one request before a miss.
        // Keep counting this burst without delaying its first refill.
        if now < sample_at
            && (!state.ready.is_empty()
                || (state.misses_window == 0 && state.arrivals_window < u64::from(limit)))
        {
            return;
        }
        // The hard deadline can truncate the last sample to a few
        // milliseconds. Do not extrapolate a single request at that rate.
        elapsed = elapsed.max(ADAPT_INTERVAL);
        // Learn only what was requested. The temporary reserve itself
        // must never inflate the ordinary target or its renewal budget.
        state.burst_size(limit)
    } else {
        0
    };
    let elapsed = elapsed.as_secs_f64().max(0.001);
    // A failed refill can empty the pool regardless of demand. Keep aging
    // earlier estimates, but do not grow on misses during backoff or while
    // the recovery dial is still in flight.
    let refill_healthy = state.failure_streak == 0;
    let (arrivals, misses) = if refill_healthy {
        (state.arrivals_window, state.misses_window)
    } else {
        (0, 0)
    };
    state.arrivals_window = 0;
    state.misses_window = 0;
    state.last_tick = now;
    let observed_rate = arrivals as f64 / elapsed;
    state.arrival_rate_ewma = ewma(state.arrival_rate_ewma, observed_rate, ARRIVAL_EWMA_WEIGHT);
    state.recent_burst = (state.recent_burst * 0.75).max(arrivals as f64);
    let latency_seconds = (state.connect_latency_ewma_ms / 1_000.0).max(0.001);
    let estimated = (state.arrival_rate_ewma * latency_seconds * CONNECT_SAFETY_FACTOR
        + state.recent_burst * BURST_HEADROOM_FACTOR)
        .ceil();
    let estimated = if estimated.is_finite() && estimated > 0.0 {
        estimated.min(f64::from(u32::MAX)) as u32
    } else {
        0
    };
    let mut desired = estimated.max(inner.policy.min_ready).max(startup_demand);
    if misses > 0 {
        // A miss is an acceleration signal, not evidence that a complete
        // refill batch must remain idle forever. Growing by refill_batch made
        // four cold-start misses retain twenty cover sockets under the
        // default policy. Scale the step to observed misses (with a small
        // multiplicative floor) and let the rate/latency estimator account
        // for sustained load on the following ticks.
        let miss_step = u32::try_from(misses)
            .unwrap_or(u32::MAX)
            .min(inner.policy.refill_batch)
            .max((state.target_ready / 2).max(1));
        let accelerated = state.target_ready.saturating_add(miss_step);
        desired = desired.max(accelerated);
    }
    desired = desired.min(inner.policy.max_ready);
    if refill_healthy && desired > state.target_ready {
        state.target_ready = desired;
        inner.metrics.growth.fetch_add(1, Ordering::Relaxed);
    } else if desired < state.target_ready
        && now.duration_since(state.last_demand) >= inner.policy.shrink_delay
    {
        state.target_ready = state
            .target_ready
            .saturating_sub(inner.policy.refill_batch)
            .max(desired)
            .max(inner.policy.min_ready);
        inner.metrics.shrink.fetch_add(1, Ordering::Relaxed);
    }
    let surplus = state
        .ready
        .len()
        .saturating_sub(state.target_ready as usize);
    if let Startup::Reserved {
        until, sample_at, ..
    } = &mut state.startup
        && now < *until
        && surplus > 0
    {
        // Only existing sockets survive. A quiet pool wakes just once
        // at the hard limit.
        *sample_at = *until;
    } else {
        if matches!(state.startup, Startup::Reserved { .. }) {
            state.startup = Startup::Off;
        }
        if surplus != 0 {
            state.ready.drain(..surplus);
        }
    }
    inner
        .metrics
        .ready
        .store(saturating_u32(state.ready.len()), Ordering::Release);
    inner
        .metrics
        .target_ready
        .store(state.target_ready, Ordering::Release);
}

fn reconcile(inner: &Arc<PoolInner>, dials: &mut FuturesUnordered<DialFuture>) {
    if inner.lifecycle.load(Ordering::Acquire) != LIFECYCLE_ACTIVE
        || inner.fd_budget.pressure() != FdPressure::Normal
        || !inner.authority.speculative_allowed()
    {
        return;
    }
    let now = Instant::now();
    let mut state = lock(&inner.state);
    if state
        .backoff_until
        .max(state.pressure_resume_at)
        .is_some_and(|deadline| deadline > now)
    {
        return;
    }
    state.backoff_until = None;
    state.pressure_resume_at = None;
    // Existing dials can cover either a vacancy or a renewal. When other
    // pools hold all spare READY permits we may only replace our own slots.
    let ready = saturating_u32(state.ready.len());
    let (vacancies, missing_reserve) = if inner.authority.ready_capacity_available() {
        (
            state.refill_target(now).saturating_sub(ready),
            inner.policy.min_ready.saturating_sub(ready),
        )
    } else {
        (0, 0)
    };
    let reserve =
        missing_reserve.saturating_add(state.due_for_renewal(inner.policy, now, missing_reserve));
    // Keep ordinary refills unchanged. Only overlap old and new connections
    // when there is room for both candidate addresses of each speculative dial.
    let wanted =
        if reserve > vacancies && inner.fd_budget.below_pressure_with(u64::from(reserve) * 2) {
            reserve
        } else {
            vacancies
        };
    let deficit = wanted.saturating_sub(state.connecting);
    let startup = state.startup_slots(inner, ready, now);
    // While recovering, probe with at most the minimum reserve, even
    // if repeated wakeups find a large deficit from before the outage.
    let connecting_limit = if state.failure_streak == 0 {
        inner.policy.max_connecting
    } else {
        inner
            .policy
            .max_connecting
            .min(inner.policy.min_ready.max(1))
    };
    let local_slots = connecting_limit.saturating_sub(state.connecting);
    let mut to_spawn = deficit
        .max(startup)
        .min(local_slots)
        .min(inner.policy.refill_batch);
    // A second batch can overlap dials that have not acquired their
    // descriptors yet. Near pressure, keep one batch making progress
    // instead of risking a pool-wide cancellation. The actual per-socket
    // FD permit is always required, even if the estimate allows overlap.
    let pending = state.connecting.saturating_add(to_spawn);
    if to_spawn != 0
        && pending > inner.policy.refill_batch
        && !inner.fd_budget.below_pressure_with(2 * u64::from(pending))
    {
        to_spawn = inner.policy.refill_batch.saturating_sub(state.connecting);
    }
    for index in 0..to_spawn {
        let extra = index >= deficit;
        let Some(global_permit) = inner.authority.try_connecting() else {
            if startup != 0 && state.connecting == 0 {
                state.startup = Startup::Off;
            }
            break;
        };
        state.connecting = state.connecting.saturating_add(1);
        inner
            .metrics
            .connecting
            .store(state.connecting, Ordering::Release);
        inner.metrics.refill.fetch_add(1, Ordering::Relaxed);
        let connector = inner.connector.clone();
        let target = Arc::clone(&inner.target);
        let fd_budget = inner.fd_budget.clone();
        dials.push(Box::pin(async move {
            let _global_permit = global_permit;
            let started = Instant::now();
            let result = connector
                .connect_target_accounted(target.as_ref(), &fd_budget)
                .await;
            DialOutcome {
                startup: extra,
                result,
                elapsed: started.elapsed(),
            }
        }));
    }
}

fn handle_dial_completion(inner: &Arc<PoolInner>, outcome: DialOutcome) {
    let now = Instant::now();
    let mut state = lock(&inner.state);
    state.connecting = state.connecting.saturating_sub(1);
    inner
        .metrics
        .connecting
        .store(state.connecting, Ordering::Release);
    // The estimator needs time to establish a socket. A timeout measures
    // the dial deadline and would inflate the first refill after recovery.
    if outcome.result.is_ok() {
        let elapsed_ms = outcome.elapsed.as_secs_f64() * 1_000.0;
        state.connect_latency_ewma_ms = ewma(
            state.connect_latency_ewma_ms,
            elapsed_ms,
            CONNECT_EWMA_WEIGHT,
        );
    }
    match outcome.result {
        Ok(connection)
            if inner.lifecycle.load(Ordering::Acquire) == LIFECYCLE_ACTIVE
                && inner.fd_budget.pressure() == FdPressure::Normal
                && inner.authority.speculative_allowed() =>
        {
            // Checkout, shrink or another completion may have changed the
            // deficit during the dial. Fill real vacancies first. Replace a
            // still-usable socket only after the new TCP connection succeeds.
            let admission_limit = match state.startup {
                Startup::Reserved { until, limit, .. } if now < until => limit,
                _ => state.target_ready,
            };
            let vacant = saturating_u32(state.ready.len()) < admission_limit;
            let permit = vacant.then(|| inner.authority.try_ready()).flatten();
            let ready_permit = if let Some(permit) = permit {
                permit
            } else if state.due_for_renewal(inner.policy, now, 0) > 0 {
                let Some(retired) = state.ready.pop_front() else {
                    return;
                };
                retired.ready_permit
            } else {
                return;
            };
            if state.failure_streak != 0 {
                // Recovery may precede the next adaptation tick. Discard
                // the partial outage window before counting healthy demand.
                state.arrivals_window = 0;
                state.misses_window = 0;
                state.failure_streak = 0;
            }
            state.backoff_until = None;
            // Allow the observed setup time plus a quarter for jitter
            // (at least 5 ms for the controller). Bound the overlap even
            // after a slow dial or with a short configured lifetime.
            let lead = outcome
                .elapsed
                .saturating_add((outcome.elapsed / 4).max(Duration::from_millis(5)))
                .min(inner.policy.lifetime / 10)
                .min(Duration::from_secs(1));
            let expires_at = now + inner.policy.lifetime;
            state.ready.push_back(ReadySocket {
                connection,
                ready_permit,
                expires_at,
                renew_at: expires_at - lead,
            });
            inner
                .metrics
                .ready
                .store(saturating_u32(state.ready.len()), Ordering::Release);
        }
        Ok(connection) => {
            // Observe pressure before dropping the connection releases its FD
            // permit; otherwise this controller can erase its own signal.
            if inner.fd_budget.pressure() != FdPressure::Normal {
                defer_pressure_refill(&mut state, now);
            }
            drop(connection);
        }
        Err(error) => {
            state.failures.record(&error);
            inner
                .metrics
                .connect_failure
                .fetch_add(1, Ordering::Relaxed);
            // An optional batch is never retried. Its failures must not
            // back off ordinary refills or remove the surplus deadline.
            if !outcome.startup {
                record_dial_failure(inner, &mut state, now);
            }
        }
    }
}

fn record_dial_failure(inner: &PoolInner, state: &mut PoolState, now: Instant) {
    state.startup = Startup::Off;
    // Every failed socket is counted above. Several dials can see the
    // same outage, so advance the exponent only once per backoff window.
    if state.backoff_until.is_some_and(|deadline| now < deadline) {
        return;
    }
    state.failure_streak = state.failure_streak.saturating_add(1);
    let exponent = state.failure_streak.saturating_sub(1).min(8);
    let multiplier = 1_u32.checked_shl(exponent).unwrap_or(u32::MAX);
    let base = BASE_BACKOFF.saturating_mul(multiplier).min(MAX_BACKOFF);
    let quarter_ms = u64::try_from(base.as_millis() / 4).unwrap_or(u64::MAX);
    let mixed = inner
        .target_hash
        .wrapping_add(u64::from(state.failure_streak).wrapping_mul(0x9e37_79b9_7f4a_7c15));
    let jitter_ms = if quarter_ms == 0 {
        0
    } else {
        mixed % quarter_ms.saturating_add(1)
    };
    state.backoff_until = now.checked_add(base.saturating_add(Duration::from_millis(jitter_ms)));
}

fn ewma(previous: f64, observed: f64, weight: f64) -> f64 {
    if previous == 0.0 {
        observed
    } else {
        previous * (1.0 - weight) + observed * weight
    }
}

fn saturating_u32(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

fn low_watermark(target_ready: u32) -> u32 {
    target_ready.saturating_sub((target_ready / 4).max(1))
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl std::fmt::Debug for AdaptiveTcpPool {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AdaptiveTcpPool")
            .field("generation", &self.inner.generation)
            .field("snapshot", &self.snapshot())
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for WarmPoolAuthority {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WarmPoolAuthority")
            .field("ready_in_use", &self.ready.in_use())
            .field("connecting_in_use", &self.connecting.in_use())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
