//! One demand-driven QUIC connection per Handoff peer and generation.
//! Never make this session wait for a dial or for another stream's credit.

use std::{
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

use super::{STREAMS, socket, tls};

// Sample the authenticated ACK counter in the existing connection driver.
// A later checkout must never date an old ACK to the instant it was requested.
const SAMPLE: Duration = Duration::from_millis(125);
const QUIET: Duration = Duration::from_secs(10);
const BACKOFF: Duration = Duration::from_secs(5);

pub(in crate::server::handoff) struct Pool {
    config: quinn::ClientConfig,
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
}

struct Session {
    connection: Connection,
    slots: Arc<Semaphore>,
    delivered: Arc<AtomicU64>,
    last_use: Instant,
    health: Health,
}

/// Cumulative counter deltas avoid penalizing a recovered path forever.
struct Health {
    observed: Instant,
    acknowledgements: u64,
    received: u64,
    sent: u64,
    lost: u64,
    hold_until: Option<Instant>,
}

impl Health {
    fn new(stats: &ConnectionStats, now: Instant) -> Self {
        Self {
            observed: now,
            acknowledgements: stats.frame_rx.acks,
            received: stats.udp_rx.bytes,
            sent: stats.path.sent_packets,
            lost: stats.path.lost_packets,
            hold_until: None,
        }
    }

    fn observe(&mut self, stats: &ConnectionStats, now: Instant) {
        let path = &stats.path;
        if stats.frame_rx.acks > self.acknowledgements {
            self.acknowledgements = stats.frame_rx.acks;
            self.observed = now;
        }
        let sent = path.sent_packets.saturating_sub(self.sent);
        let lost = path.lost_packets.saturating_sub(self.lost);
        if sent >= 32 || lost >= 4 {
            self.sent = path.sent_packets;
            self.lost = path.lost_packets;
            if lost >= 4 && lost.saturating_mul(10) >= sent {
                self.hold_until = Some(now + BACKOFF);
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
        if wire >= 128 * 1024 && wire > delivered.saturating_add(delivered / 4) {
            self.hold_until = Some(now + BACKOFF);
        }
    }

    fn usable(&self, path_rtt: Duration, now: Instant, tcp: Option<Duration>) -> bool {
        // Opening a stream is local. A still-open connection by itself says
        // nothing about recent delivery, especially after UDP goes silent.
        let silent = (path_rtt * 4).clamp(Duration::from_millis(500), Duration::from_secs(3));
        let limit = tcp.map_or(Duration::from_secs(1), |rtt| {
            (rtt * 3).max(Duration::from_millis(250))
        });
        self.hold_until.is_none_or(|until| now >= until)
            && path_rtt <= limit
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

    pub(in crate::server::handoff) fn checkout(
        self: &Arc<Self>,
        address: &Arc<str>,
        connector: &DestinationConnector,
        budget: &FdBudget,
        timeout: Duration,
        tcp: Option<Duration>,
    ) -> Option<QuicStream> {
        let mut state = self.lock();
        let now = Instant::now();
        if state.retired || !self.allowed(budget) {
            return None;
        }
        if let Some(session) = &mut state.session {
            let conn = &session.connection;
            if conn.close_reason().is_some() || !session.health.usable(conn.rtt(), now, tcp) {
                return None;
            }
            let permit = session.slots.clone().try_acquire_owned().ok()?;
            let (send, recv) = conn.open_bi().now_or_never()?.ok()?;
            session.last_use = now;
            let delivered = Arc::clone(&session.delivered);
            state.failures = 0;
            return Some(QuicStream::new(send, recv).with_permit(permit, delivered));
        }
        if state.task.is_some()
            || state.retry.is_some_and(|t| now < t)
            || !budget.below_pressure_with(2)
        {
            return None;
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
        None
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
            let Some(session) = &mut state.session else {
                return;
            };
            let now = Instant::now();
            let idle = session.slots.available_permits() == STREAMS as usize;
            if !idle {
                session.last_use = now;
            }
            if closed
                || (idle
                    && (!pool.allowed(budget) || now.duration_since(session.last_use) >= QUIET))
            {
                state.session = None;
                state.task = None;
                if closed {
                    state.back_off();
                }
                return;
            }
            let stats = connection.stats();
            session.health.observe(&stats, now.min(check));
            if idle {
                let delivered = session.delivered.swap(0, Ordering::Relaxed);
                session.health.drained(stats.udp_rx.bytes, delivered, now);
            }
            check = now + SAMPLE;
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
