//! One demand-driven QUIC connection per Handoff peer and generation.
//! Never make this session wait for a dial or for another stream's credit.

use std::{
    hash::{BuildHasher, RandomState},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Mutex, MutexGuard, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use futures_util::FutureExt;
use quinn::{Connection, ConnectionStats};
use tokio::{
    sync::Semaphore,
    task::AbortHandle,
    time::{self, Instant},
};

use crate::{
    server::{connector::DestinationConnector, warm_pool::WarmPoolAuthority},
    transport::{FdBudget, FdPressure, QuicStream, UNITS_OUTBOUND_SOCKET},
};

use super::{STREAMS, Transfer, socket, tls};

// Sample the authenticated ACK counter in the existing connection driver.
// A later checkout must never date an old ACK to the instant it was requested.
const SAMPLE: Duration = Duration::from_millis(125);
const IDLE_SAMPLE: Duration = Duration::from_millis(500);
const RECOVERY_INTERVAL: Duration = Duration::from_millis(500);
const RECOVERY_FRAMES: u64 = 128;
const RECOVERY_PROBES: u8 = 10;
const PROBE_LIMIT: Duration = Duration::from_millis(350);
const BURST: Duration = Duration::from_secs(8);
const BULK_QUIET: Duration = Duration::from_secs(30);
const QUIET: Duration = Duration::from_secs(10);
const BACKOFF: Duration = Duration::from_secs(5);

pub(in crate::server::handoff) struct Pool {
    config: quinn::ClientConfig,
    workload_hash: RandomState,
    authority: Option<WarmPoolAuthority>,
    port: u16,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    task: Option<AbortHandle>,
    session: Option<Session>,
    retry: Option<Instant>,
    failures: u32,
    retired: bool,
    demand: Demand,
}

/// Only cold requests count toward opening a carrier. An established
/// carrier has its own last-use clock, independent of individual flows.
#[derive(Default)]
struct Demand {
    last_cold: Option<Instant>,
    last_bulk: Option<Instant>,
    // Only keep a keyed fingerprint, never the credential or destination.
    // Direct mapping bounds memory and makes eviction a TCP preference.
    transfers: [Option<Bulk>; STREAMS as usize],
}

#[derive(Clone, Copy)]
struct Bulk {
    key: u64,
    completed: Instant,
    remaining: u8,
    // A small response breaks the bulk streak without proving that QUIC recovered.
    latest: Option<Transfer>,
    tcp: Option<(Instant, Transfer)>,
    prefer_tcp_until: Option<Instant>,
}

impl Demand {
    fn repeated(&mut self, now: Instant) -> bool {
        self.last_cold
            .replace(now)
            .is_some_and(|last| now.duration_since(last) <= BURST)
    }

    fn slot(&mut self, key: u64) -> &mut Option<Bulk> {
        &mut self.transfers[key as usize % STREAMS as usize]
    }

    /// Record real traffic even when a new carrier cannot be admitted.
    /// Return whether this completion qualifies for bulk warming.
    fn completed(&mut self, key: u64, sample: Transfer, now: Instant) -> bool {
        let bulk = sample.bulk();
        let slot = self.slot(key);
        if bulk {
            let history = slot
                .filter(|last| last.key == key && now.duration_since(last.completed) < BULK_QUIET);
            let tcp = history
                .and_then(|last| last.tcp)
                .filter(|(at, _)| now.duration_since(*at) < BULK_QUIET);
            let latest = history.and_then(|last| Some((last.completed, last.latest?)));
            let reference = tcp.or(latest);
            // Fast ACKs say little about downstream capacity. A fresh TCP
            // transfer is a better control than a previous QUIC transfer.
            let mut prefer_tcp_until = history.and_then(|last| last.prefer_tcp_until);
            let mut remaining = if latest.is_some() { 2 } else { 0 };
            if sample.quic
                && let Some((at, prior)) = reference
                // Exclude completions in the latter half of this transfer.
                // Parallel downloads can contend for the same bandwidth.
                && now.duration_since(at) >= sample.elapsed / 2
                && sample.comparable_to(prior)
            {
                let extra = sample.elapsed.saturating_sub(prior.elapsed);
                if prior.quic {
                    // After a long QUIC run there is no TCP measurement.
                    // A sharp slowdown earns a TCP trial, not a cooldown.
                    if extra > prior.elapsed.max(Duration::from_millis(250)) {
                        remaining = 0;
                    }
                } else {
                    // A fast overlapping completion can lift the penalty.
                    let slower = extra > (prior.elapsed / 2).max(Duration::from_millis(50));
                    prefer_tcp_until = slower.then_some(now + BACKOFF);
                }
            }
            *slot = Some(Bulk {
                key,
                completed: now,
                remaining,
                latest: Some(sample),
                tcp: if sample.quic {
                    tcp
                } else {
                    Some((now, sample))
                },
                prefer_tcp_until,
            });
        } else if let Some(last) = slot
            && last.key == key
        {
            // Do not extend the hold or the lifetime of either measurement.
            if last.prefer_tcp_until.is_some_and(|until| now < until) {
                last.remaining = 0;
                last.latest = None;
            } else {
                *slot = None;
            }
        }
        bulk
    }

    // A client can open the next connection before the previous QUIC
    // relay has drained its FIN. Allow that one overlap, but never let
    // one pair of downloads steer an entire burst away from ready TCP.
    fn take_preference(&mut self, key: u64, now: Instant) -> bool {
        let Some(last) = self.slot(key) else {
            return false;
        };
        if last.key != key
            || now.duration_since(last.completed) >= BULK_QUIET
            || last.prefer_tcp_until.is_some_and(|until| now < until)
            || last.remaining == 0
        {
            return false;
        }
        last.remaining -= 1;
        true
    }

    fn recent_bulk(&self, now: Instant) -> bool {
        self.last_bulk
            .is_some_and(|last| now.duration_since(last) < BULK_QUIET)
    }

    fn expired(&self, last_use: Instant, now: Instant) -> bool {
        now.duration_since(last_use) >= QUIET && !self.recent_bulk(now)
    }
}

struct Session {
    connection: Connection,
    slots: Arc<Semaphore>,
    delivered: Arc<AtomicU64>,
    last_use: Instant,
    health: Health,
    recovery: Recovery,
}

impl Session {
    fn probe_recovery(&mut self, stats: &ConnectionStats, now: Instant) {
        if self.recovery.due(stats, now.duration_since(self.health.last_rx.1), now)
            && let Ok(_permit) = self.slots.try_acquire()
            // The last application stream may have drained since the idle check.
            && self.slots.available_permits() < STREAMS as usize - 1
            && let Some(Ok(mut probe)) = self.connection.open_uni().now_or_never()
            && probe.finish().is_ok()
        {
            self.recovery.sent(now, stats.frame_rx.acks);
            self.health.opened(now, stats.frame_rx.acks);
        }
    }
}

// Recovery FINs only solicit packets from the existing authenticated
// connection. They neither grant a checkout nor move any application data.
#[derive(Default)]
struct Recovery {
    stream_mark: u64,
    probes: u8,
    last: Option<(Instant, u64)>,
}

impl Recovery {
    fn reset(&mut self, streams: u64) {
        *self = Self {
            stream_mark: streams,
            ..Self::default()
        };
    }

    fn due(&mut self, stats: &ConnectionStats, silence: Duration, now: Instant) -> bool {
        // Count authenticated STREAM frames, not arbitrary UDP bytes.
        // Control frames and probes cannot replenish this allowance.
        if stats.frame_rx.stream.saturating_sub(self.stream_mark) >= RECOVERY_FRAMES {
            self.stream_mark = stats.frame_rx.stream;
            self.probes = RECOVERY_PROBES;
            self.last = None;
        }
        if let Some((when, acks)) = self.last {
            if stats.frame_rx.acks > acks {
                self.probes = 0;
            }
            if now.duration_since(when) < RECOVERY_INTERVAL {
                return false;
            }
        }
        self.probes > 0 && silence >= RECOVERY_INTERVAL.max(stats.path.rtt * 3)
    }

    fn sent(&mut self, now: Instant, acks: u64) {
        self.probes -= 1;
        self.last = Some((now, acks));
    }
}

/// Cumulative counter deltas avoid penalizing a recovered path forever.
struct Health {
    observed: Instant,
    acknowledgements: u64,
    sampled_rtt: Duration,
    falling: u8,
    min_rtt: Duration,
    jitter_until: Option<Instant>,
    received: u64,
    last_rx: (u64, Instant),
    sent: u64,
    lost: u64,
    hold_until: Option<Instant>,
    // The oldest probe or opening since the last ACK progress. New requests cannot
    // continually reset the deadline during an outage.
    pending: Option<(Instant, u64)>,
    expensive_batches: u8,
}

impl Health {
    fn new(stats: &ConnectionStats, now: Instant) -> Self {
        Self {
            observed: now,
            acknowledgements: stats.frame_rx.acks,
            sampled_rtt: stats.path.rtt,
            falling: 0,
            min_rtt: Duration::MAX,
            jitter_until: None,
            received: stats.udp_rx.bytes,
            last_rx: (stats.udp_rx.bytes, now),
            sent: stats.path.sent_packets,
            lost: stats.path.lost_packets,
            hold_until: None,
            pending: None,
            expensive_batches: 0,
        }
    }

    fn observe(&mut self, stats: &ConnectionStats, now: Instant) {
        self.observe_sample(stats, now, now);
    }

    fn observe_sample(&mut self, stats: &ConnectionStats, now: Instant, received_at: Instant) {
        // A late sample must neither refresh an old ACK nor count a
        // just-observed packet as time spent waiting for recovery.
        if self.last_rx.0 != stats.udp_rx.bytes {
            self.last_rx = (stats.udp_rx.bytes, received_at);
        }
        let path = &stats.path;
        if stats.frame_rx.acks > self.acknowledgements {
            self.falling = if path.rtt < self.sampled_rtt {
                self.falling.saturating_add(1)
            } else {
                0
            };
            // A slow but continuously progressing download can have few
            // losses. Require a new low or a fresh rise, so a historical
            // minimum alone cannot indefinitely suppress a settled path.
            let rising = path.rtt.saturating_sub(self.sampled_rtt) > Duration::from_millis(10);
            if !path.min_rtt.is_zero()
                && (path.min_rtt < self.min_rtt || rising)
                && path.rtt.saturating_sub(path.min_rtt)
                    > path.min_rtt.max(Duration::from_millis(40))
            {
                self.jitter_until = Some(now + BACKOFF * 2);
            }
            self.min_rtt = path.min_rtt;
            self.sampled_rtt = path.rtt;
            self.acknowledgements = stats.frame_rx.acks;
            self.observed = self.observed.max(now);
        }
        let sent = path.sent_packets.saturating_sub(self.sent);
        let lost = path.lost_packets.saturating_sub(self.lost);
        if sent >= 32 || lost >= 4 {
            self.sent = path.sent_packets;
            self.lost = path.lost_packets;
            if lost >= 4 && lost.saturating_mul(10) >= sent {
                // Four lost control packets can end a sample before a
                // full window. Recheck sooner after a short interruption.
                // The next attempt still needs its own FIN acknowledged.
                let cooldown = if sent < 32 {
                    Duration::from_secs(1)
                } else {
                    BACKOFF
                };
                self.hold(now + cooldown);
            }
        }
    }

    // LINE cannot see the sender's loss counters on the reverse path.
    // Compare whole batches between idle points so concurrent streams and
    // buffered data never masquerade as retransmits. Exclude small bursts,
    // where control packets and keepalives dominate the ratio.
    fn drained(&mut self, received: u64, delivered: u64, now: Instant) {
        let wire = received.saturating_sub(self.received);
        self.received = received;
        if wire < 128 * 1024 {
            return;
        }
        if wire > delivered.saturating_add(delivered / 4) {
            // A short run of control traffic cannot prove the reverse path
            // recovered. Only a substantial, efficient batch resets this.
            self.hold(now + BACKOFF * (1 << self.expensive_batches));
            self.expensive_batches = (self.expensive_batches + 1).min(2);
        } else {
            self.expensive_batches = 0;
        }
    }

    // A latency step affecting only UDP should be able to recover on
    // the next timely FIN. Back off for jitter only with a TCP comparison.
    fn jittery(&self, now: Instant, tcp: Option<Duration>) -> bool {
        self.jitter_until.is_some_and(|until| now < until)
            && tcp.is_some_and(|rtt| self.min_rtt < rtt * 3 / 4)
    }

    fn hold(&mut self, until: Instant) {
        self.hold_until = Some(self.hold_until.map_or(until, |old| old.max(until)));
    }

    fn delay_limit(tcp: Option<Duration>) -> Duration {
        tcp.map_or(Duration::from_secs(1), |rtt| {
            (rtt * 2).max(Duration::from_millis(180))
        })
    }

    // If an existing stream has stopped receiving, spare the next
    // session a probe timeout. The observation already lags by up to a
    // sampling interval. Prefer TCP after half a TCP RTT of silence,
    // capped at half a sample. Fresh counters override an old sample.
    fn quiet_in_flight(&self, now: Instant, bytes: u64, tcp: Option<Duration>) -> bool {
        bytes == self.last_rx.0
            && tcp.is_some_and(|rtt| now.duration_since(self.last_rx.1) >= rtt.min(SAMPLE) / 2)
    }

    // A stalled stream may wait several seconds for QUIC's next retransmit.
    // Let renewed demand send one empty FIN after a second of silence.
    // The current ACK counter must advance before we can do this again.
    fn can_probe_silent_stream(&self, now: Instant, acks: u64) -> bool {
        now.duration_since(self.last_rx.1) >= Duration::from_secs(1)
            && self.pending.is_none_or(|(_, previous)| acks > previous)
    }

    fn stalled(&self, now: Instant, acks: u64, tcp: Option<Duration>) -> bool {
        self.pending.is_some_and(|(opened, previous)| {
            acks <= previous && now.duration_since(opened) >= Self::delay_limit(tcp)
        })
    }

    fn opened(&mut self, now: Instant, acks: u64) {
        if self.pending.is_none_or(|(_, previous)| acks > previous) {
            self.pending = Some((now, acks));
        }
    }

    fn latency_limit(&self, path_rtt: Duration, tcp: Option<Duration>) -> Duration {
        // Quinn smooths RTT. Allow the wider bound only after two
        // consecutive ACK samples show improvement, never on a rise.
        match tcp {
            Some(rtt) if self.falling >= 2 && path_rtt <= self.sampled_rtt => {
                (rtt * 3).max(Duration::from_millis(250))
            }
            _ => Self::delay_limit(tcp),
        }
    }

    fn probe_limit(&self, path: Duration, tcp: Option<Duration>, prefer_tcp: bool) -> Duration {
        let limit = self
            .latency_limit(path, Some(tcp.unwrap_or(path)))
            .min(PROBE_LIMIT);
        if prefer_tcp && let Some(rtt) = tcp {
            // Keep a scheduling and delayed ACK allowance for short paths.
            let baseline = path.min(rtt);
            limit.min(baseline + (baseline / 2).max(Duration::from_millis(50)))
        } else {
            limit
        }
    }

    fn usable(&self, path_rtt: Duration, now: Instant, tcp: Option<Duration>) -> bool {
        // Opening a stream is local. A still-open connection by itself says
        // nothing about recent delivery, especially after UDP goes silent.
        let silent = (path_rtt * 4).clamp(Duration::from_millis(500), Duration::from_secs(3));
        self.hold_until.is_none_or(|until| now >= until)
            && path_rtt <= self.latency_limit(path_rtt, tcp)
            && now.duration_since(self.observed) <= silent
    }
}

impl State {
    fn back_off(&mut self) {
        self.failures = self.failures.saturating_add(1);
        self.retry = Some(Instant::now() + BACKOFF * (1 << (self.failures - 1).min(4)));
    }
}

impl Pool {
    pub(in crate::server::handoff) fn new(port: u16, psk: &[u8; 32]) -> std::io::Result<Self> {
        Ok(Self {
            config: super::client_config(psk)?,
            workload_hash: RandomState::new(),
            authority: None,
            port,
            state: Mutex::default(),
        })
    }

    pub(in crate::server::handoff) fn set_authority(&mut self, authority: WarmPoolAuthority) {
        self.authority = Some(authority);
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn allowed(&self, budget: &FdBudget) -> bool {
        budget.pressure() == FdPressure::Normal
            && self
                .authority
                .as_ref()
                .is_none_or(WarmPoolAuthority::speculative_allowed)
    }

    pub(in crate::server::handoff) fn retire(&self) {
        let mut state = self.lock();
        state.retired = true;
        if let Some(task) = state.task.take() {
            task.abort();
        }
        // In-progress streams still own Quinn handles and their FD charge.
        state.session = None;
    }

    pub(in crate::server::handoff) fn workload(
        &self,
        inbound: &str,
        user: &[u8; 16],
        destination: &crate::protocol::vless::Destination,
    ) -> u64 {
        self.workload_hash.hash_one((inbound, user, destination))
    }

    pub(in crate::server::handoff) async fn checkout(
        self: &Arc<Self>,
        address: &Arc<str>,
        connector: &DestinationConnector,
        budget: &FdBudget,
        timeout: Duration,
        (tcp, prefer_tcp): (Option<Duration>, bool),
        key: u64,
    ) -> Option<QuicStream> {
        let (probe, permit, started, wait) = {
            let mut state = self.lock();
            let now = Instant::now();
            if state.retired || !self.allowed(budget) {
                return None;
            }
            if prefer_tcp && !state.demand.take_preference(key, now) {
                return None;
            }
            let Some(session) = &mut state.session else {
                if state.demand.repeated(now) {
                    self.dial(&mut state, address, connector, budget, timeout, now);
                }
                return None;
            };
            let conn = &session.connection;
            let stats = conn.stats();
            let health = &mut session.health;
            if conn.close_reason().is_some()
                || health.hold_until.is_some_and(|until| now < until)
                || health.jittery(now, tcp)
                || health.stalled(now, stats.frame_rx.acks, tcp)
            {
                return None;
            }
            let quiet = prefer_tcp
                && session.slots.available_permits() < STREAMS as usize
                && health.quiet_in_flight(now, stats.udp_rx.bytes, tcp);
            if quiet && !health.can_probe_silent_stream(now, stats.frame_rx.acks) {
                return None;
            }
            if session.slots.available_permits() == STREAMS as usize {
                session.recovery.reset(stats.frame_rx.stream);
            }
            let permit = session.slots.clone().try_acquire_owned().ok()?;
            let mut probe = conn.open_uni().now_or_never()?.ok()?;
            probe.finish().ok()?;
            health.opened(now, stats.frame_rx.acks);
            // Recovery probes never grant a stream. This request takes TCP
            // immediately, and a future transfer still requires its own FIN.
            if quiet {
                return None;
            }
            let wait = health
                .probe_limit(stats.path.rtt, tcp, prefer_tcp)
                .min(timeout / 4);
            (probe, permit, now, wait)
        };

        // A local write can succeed into a black hole. Only this FIN's
        // acknowledgement counts. No HND1 or client data has been sent.
        let ack = time::timeout_at(started + wait, probe.stopped()).await;
        let mut state = self.lock();
        let now = Instant::now();
        let session = state.session.as_mut()?;
        // Each connection owns a distinct semaphore, including redials
        // within a generation. Never transfer a proof to its replacement.
        if !Arc::ptr_eq(permit.semaphore(), &session.slots) || !self.allowed(budget) {
            return None;
        }
        if !matches!(ack, Ok(Ok(None))) || now.duration_since(started) > wait {
            session.health.hold(now + Duration::from_millis(500));
            return None;
        }
        let conn = &session.connection;
        let stats = conn.stats();
        session.health.observe(&stats, now);
        if session.health.jittery(now, tcp)
            || !session.health.usable(now.duration_since(started), now, tcp)
        {
            return None;
        }
        let (send, recv) = conn.open_bi().now_or_never()?.ok()?;
        session.last_use = now;
        session.health.opened(now, stats.frame_rx.acks);
        let delivered = Arc::clone(&session.delivered);
        state.failures = 0;
        Some(QuicStream::new(send, recv).with_permit(permit, delivered))
    }

    /// Warming a carrier and opting into its RTT cost are separate decisions.
    pub(in crate::server::handoff) fn relay_completed(
        self: &Arc<Self>,
        address: &Arc<str>,
        connector: &DestinationConnector,
        budget: &FdBudget,
        timeout: Duration,
        key: u64,
        sample: Transfer,
    ) {
        let mut state = self.lock();
        if state.retired {
            return;
        }
        let now = Instant::now();
        if state.demand.completed(key, sample, now) && self.allowed(budget) {
            state.demand.last_bulk = Some(now);
            self.dial(&mut state, address, connector, budget, timeout, now);
        }
    }

    fn dial(
        self: &Arc<Self>,
        state: &mut State,
        address: &Arc<str>,
        connector: &DestinationConnector,
        budget: &FdBudget,
        timeout: Duration,
        now: Instant,
    ) {
        // The same task owns the dial and the lifetime of the ready session.
        if state.task.is_some()
            || state.retry.is_some_and(|t| now < t)
            || !budget.below_pressure_with(2)
        {
            return;
        }

        let weak = Arc::downgrade(self);
        let host = address.clone();
        let port = self.port;
        let connector = connector.clone();
        let budget = budget.clone();
        let config = self.config.clone();
        let deadline = now + timeout.min(Duration::from_secs(3));
        let attempt = state.failures;
        state.task = Some(
            tokio::spawn(async move {
                let dial = async {
                    let peers = connector
                        .ordered_peer_addresses(&host, port, deadline)
                        .await
                        .ok()?;
                    let peer = *peers.get(attempt as usize % peers.len().max(1))?;
                    let local = if peer.is_ipv4() {
                        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                    } else {
                        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
                    };
                    if !budget.below_pressure_with(2) || !weak.upgrade()?.allowed(&budget) {
                        return None;
                    }
                    let permit = budget.try_acquire(UNITS_OUTBOUND_SOCKET)?;
                    let endpoint =
                        socket::endpoint(SocketAddr::new(local, 0), None, permit).ok()?;
                    endpoint
                        .connect_with(config, peer, tls::LANDING)
                        .ok()?
                        .await
                        .ok()
                };
                let connection = time::timeout_at(deadline, dial).await.ok().flatten();
                Self::drive(weak, connection, &budget).await;
            })
            .abort_handle(),
        );
    }

    async fn drive(weak: Weak<Self>, connection: Option<Connection>, budget: &FdBudget) {
        let now = Instant::now();
        let Some(connection) = connection else {
            if let Some(pool) = weak.upgrade() {
                let mut state = pool.lock();
                state.task = None;
                state.back_off();
            }
            return;
        };
        {
            let Some(pool) = weak.upgrade() else {
                return;
            };
            let mut state = pool.lock();
            if state.retired || !pool.allowed(budget) || connection.close_reason().is_some() {
                state.task = None;
                state.back_off();
                return;
            }
            state.session = Some(Session {
                health: Health::new(&connection.stats(), now),
                recovery: Recovery::default(),
                connection: connection.clone(),
                slots: Arc::new(Semaphore::new(STREAMS as usize)),
                delivered: Arc::default(),
                last_use: now,
            });
        }
        let mut check = now + SAMPLE;
        loop {
            let pressure = budget.pressure();
            let closed = tokio::select! {
                _ = connection.closed() => true,
                _ = time::sleep_until(check) => false,
                _ = budget.wait_for_pressure_change(pressure) => false,
            };
            let Some(pool) = weak.upgrade() else {
                return;
            };
            let mut state = pool.lock();
            let State {
                session, demand, ..
            } = &mut *state;
            let Some(session) = session else {
                return;
            };
            let now = Instant::now();
            let idle = session.slots.available_permits() == STREAMS as usize;
            if !idle {
                session.last_use = now;
            }
            if closed || (idle && (!pool.allowed(budget) || demand.expired(session.last_use, now)))
            {
                state.session = None;
                state.task = None;
                if closed {
                    state.back_off();
                }
                return;
            }
            let stats = connection.stats();
            session.health.observe_sample(&stats, now.min(check), now);
            if idle {
                session.recovery.reset(stats.frame_rx.stream);
                let delivered = session.delivered.swap(0, Ordering::Relaxed);
                session.health.drained(stats.udp_rx.bytes, delivered, now);
            }
            if !idle && pool.allowed(budget) {
                session.probe_recovery(&stats, now);
            }
            check = now + if idle { IDLE_SAMPLE } else { SAMPLE };
        }
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        self.retire();
    }
}

#[cfg(test)]
#[path = "pool_tests.rs"]
mod tests;
