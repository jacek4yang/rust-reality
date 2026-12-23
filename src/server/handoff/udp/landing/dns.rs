//! The listener owns the pending datagrams. One lookup per session and
//! target resolves a whole burst, while the receive loop remains available
//! to other sessions, numeric traffic, probes and the expiry timer.

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Weak},
};

use futures_util::{future::BoxFuture, stream::FuturesUnordered};
use tokio::time::Instant;

use super::{MAX_UDP_PAYLOAD_LEN, SESSION_ID_LEN, Session};
use crate::{
    protocol::vless::{Address, Destination},
    server::xudp::XUDP_ASSOCIATION_IDLE,
    transport::FdBudget,
};

// Preserve the previous worst-case payload storage and resolver concurrency.
// A run of ordinary-sized datagrams needs fewer bytes than the same number
// of maximum-size XUDP datagrams. Bound the metadata independently.
pub(super) const MAX_LOOKUPS: usize = 128;
const SESSION_LOOKUPS: usize = 16;
const MAX_BYTES: usize = MAX_LOOKUPS * MAX_UDP_PAYLOAD_LEN;
const SESSION_BYTES: usize = SESSION_LOOKUPS * MAX_UDP_PAYLOAD_LEN;
const MAX_PACKETS: usize = MAX_LOOKUPS * 4;
pub(super) const SESSION_PACKETS: usize = SESSION_LOOKUPS * 4;

type Id = [u8; SESSION_ID_LEN];

#[derive(Default)]
pub(super) struct PendingDns {
    pub(super) jobs: FuturesUnordered<BoxFuture<'static, DnsReply>>,
    sessions: HashMap<Id, SessionDns>,
    packets: usize,
    bytes: usize,
}

#[derive(Default)]
struct SessionDns {
    pending: Vec<Batch>,
    current: Option<Arc<Destination>>,
    selected: Option<(SocketAddr, Instant)>,
}

struct Batch {
    target: Arc<Destination>,
    packets: Vec<Box<[u8]>>,
    bytes: usize,
}

#[cfg_attr(test, derive(Clone))]
pub(super) struct DnsReply {
    pub(super) id: Id,
    pub(super) owner: Weak<Session>,
    target: Arc<Destination>,
    pub(super) address: Option<(SocketAddr, Option<Instant>)>,
}

fn matches_target(target: &Destination, name: &str, port: u16) -> bool {
    target.port() == port
        && matches!(target.address(), Address::Domain(host) if host.eq_ignore_ascii_case(name))
}

impl PendingDns {
    #[cfg(test)]
    pub(super) fn queued(&self) -> usize {
        self.packets
    }

    #[cfg(test)]
    pub(super) fn reply_for(
        &self,
        session: &Arc<Session>,
        index: usize,
        address: Option<(SocketAddr, Option<Instant>)>,
    ) -> DnsReply {
        DnsReply {
            id: session.id,
            owner: Arc::downgrade(session),
            target: Arc::clone(&self.sessions[&session.id].pending[index].target),
            address,
        }
    }

    pub(super) fn forget(&mut self, id: Id) {
        if let Some(state) = self.sessions.remove(&id) {
            for batch in state.pending {
                self.packets -= batch.packets.len();
                self.bytes -= batch.bytes;
            }
        }
    }

    pub(super) fn numeric(&mut self, id: Id) {
        if let Some(state) = self.sessions.get_mut(&id) {
            state.current = None;
            state.selected = None;
        }
    }

    /// A hit can be sent immediately without allocating or probing routes
    /// again. A miss either joins a bounded batch or starts a new lookup.
    pub(super) fn submit(
        &mut self,
        session: &Arc<Session>,
        name: &str,
        port: u16,
        payload: &[u8],
        budget: &FdBudget,
    ) -> Result<Option<SocketAddr>, ()> {
        let id = session.id;
        let state = self.sessions.entry(id).or_default();
        if let Some((address, expires)) = state.selected
            && expires > Instant::now()
            && state
                .current
                .as_ref()
                .is_some_and(|target| matches_target(target, name, port))
        {
            return Ok(Some(address));
        }
        state.selected = None;
        state.current = None;
        if self.packets >= MAX_PACKETS || self.bytes + payload.len() > MAX_BYTES {
            return Err(());
        }

        let mut packets = 0;
        let mut bytes = 0;
        let mut hit = None;
        for (index, batch) in state.pending.iter().enumerate() {
            packets += batch.packets.len();
            bytes += batch.bytes;
            if matches_target(&batch.target, name, port) {
                hit = Some(index);
            }
        }
        if packets >= SESSION_PACKETS || bytes + payload.len() > SESSION_BYTES {
            return Err(());
        }
        let batch = if let Some(index) = hit {
            &mut state.pending[index]
        } else {
            if state.pending.len() >= SESSION_LOOKUPS || self.jobs.len() >= MAX_LOOKUPS {
                return Err(());
            }
            let target = Arc::new(Destination::new(Address::Domain(name.to_owned()), port));
            state.pending.push(Batch {
                target: Arc::clone(&target),
                packets: Vec::new(),
                bytes: 0,
            });
            let owner = Arc::downgrade(session);
            let connector = session.connector.clone();
            let budget = budget.clone();
            self.jobs.push(Box::pin(async move {
                let address = connector
                    .resolve_udp_destination(&target, &budget)
                    .await
                    .ok();
                DnsReply {
                    id,
                    owner,
                    target,
                    address,
                }
            }));
            state.pending.last_mut().expect("just inserted")
        };
        state.current = Some(Arc::clone(&batch.target));
        batch.packets.push(payload.into());
        batch.bytes += payload.len();
        self.packets += 1;
        self.bytes += payload.len();
        Ok(None)
    }

    /// A reply belongs to one specific batch, even after a session ID is
    /// reused. An older destination can drain its own datagrams, but cannot
    /// replace the address selected for a more recent target.
    pub(super) fn complete(&mut self, reply: &DnsReply) -> Option<Vec<Box<[u8]>>> {
        let state = self.sessions.get_mut(&reply.id)?;
        let index = state
            .pending
            .iter()
            .position(|b| Arc::ptr_eq(&b.target, &reply.target))?;
        let batch = state.pending.swap_remove(index);
        self.packets -= batch.packets.len();
        self.bytes -= batch.bytes;
        if state
            .current
            .as_ref()
            .is_some_and(|target| Arc::ptr_eq(target, &reply.target))
        {
            // TTL-backed answers retain the resolver's original deadline.
            // A system answer without a TTL binds only this continuous flow,
            // for at most one association idle interval, never across targets.
            state.selected = reply.address.map(|(address, expires)| {
                (
                    address,
                    expires.unwrap_or_else(|| Instant::now() + XUDP_ASSOCIATION_IDLE),
                )
            });
        }
        Some(batch.packets)
    }
}

#[cfg(test)]
mod tests {
    use std::{net::Ipv4Addr, time::Duration};

    use super::super::{LandingUdpStats, tests::loopback_session};
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn selected_address_expires_without_sliding_or_allocating_on_hits() {
        let (_, session, _) = loopback_session(&LandingUdpStats::default()).await;
        let budget = FdBudget::new(1);
        let mut dns = PendingDns::default();
        let submit =
            |dns: &mut PendingDns, name: &str| dns.submit(&session, name, 80, b"data", &budget);
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 80));
        for ttl in [Some(Duration::from_millis(80)), None, Some(Duration::ZERO)] {
            assert_eq!(submit(&mut dns, "first.test"), Ok(None));
            let reply = dns.reply_for(
                &session,
                0,
                Some((address, ttl.map(|t| Instant::now() + t))),
            );
            dns.complete(&reply).unwrap();
            let interval = ttl.unwrap_or(XUDP_ASSOCIATION_IDLE);
            if !interval.is_zero() {
                tokio::time::advance(interval / 2).await;
                let measured = allocation_counter::measure(|| {
                    assert_eq!(submit(&mut dns, "FIRST.test"), Ok(Some(address)));
                });
                assert_eq!(measured.count_total, 0);
                tokio::time::advance(interval / 2).await;
            }
            assert_eq!(submit(&mut dns, "first.test"), Ok(None));
            dns.forget(session.id);
        }
    }

    #[tokio::test]
    async fn only_the_current_target_can_update_a_binding() {
        let (_, session, _) = loopback_session(&LandingUdpStats::default()).await;
        let budget = FdBudget::new(1);
        let mut dns = PendingDns::default();
        let submit = |dns: &mut PendingDns, name: &str, port, packet| {
            dns.submit(&session, name, port, &[packet], &budget)
        };
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 80));
        assert_eq!(submit(&mut dns, "a.test", 80, 1), Ok(None));
        assert_eq!(submit(&mut dns, "b.test", 80, 2), Ok(None));
        assert_eq!(submit(&mut dns, "B.test", 80, 3), Ok(None));
        let first = dns.reply_for(&session, 0, Some((address, None)));
        let second = dns.reply_for(&session, 1, Some((address, None)));
        assert_eq!(
            dns.complete(&second).unwrap(),
            [Box::from([2]), Box::from([3])]
        );
        assert_eq!(dns.complete(&first).unwrap(), [Box::from([1])]);
        assert_eq!(submit(&mut dns, "b.test", 80, 4), Ok(Some(address)));
        assert_eq!(submit(&mut dns, "b.test", 81, 5), Ok(None));
        dns.numeric(session.id);
        let other = SocketAddr::from((Ipv4Addr::LOCALHOST, 81));
        let late = dns.reply_for(&session, 0, Some((other, None)));
        dns.complete(&late).unwrap();
        assert_eq!(submit(&mut dns, "b.test", 81, 6), Ok(None));
        assert_eq!(submit(&mut dns, "b.test", 81, 7), Ok(None));
        let failure = dns.reply_for(&session, 0, None);
        assert_eq!(dns.complete(&failure).unwrap().len(), 2);
        assert_eq!(submit(&mut dns, "b.test", 81, 8), Ok(None));
        assert!(dns.complete(&late).is_none());
        assert_eq!(dns.queued(), 1);
    }

    #[tokio::test]
    async fn bytes_and_distinct_lookups_are_bounded_independently() {
        let mut dns = PendingDns::default();
        let budget = FdBudget::new(1);
        let stats = LandingUdpStats::default();
        let (_, session, _) = loopback_session(&stats).await;
        for port in 1..=SESSION_LOOKUPS as u16 {
            dns.submit(&session, "many.test", port, b"x", &budget)
                .unwrap();
        }
        assert!(
            dns.submit(&session, "other.test", 1, b"x", &budget)
                .is_err()
        );
        dns.forget(session.id);
        assert_eq!((dns.bytes, dns.packets), (0, 0));
        let mut ids = Vec::new();
        for _ in 0..MAX_BYTES / SESSION_BYTES {
            let (_, session, _) = loopback_session(&stats).await;
            ids.push(session.id);
            for _ in 0..SESSION_BYTES / MAX_UDP_PAYLOAD_LEN {
                dns.submit(&session, "big.test", 80, &[0; MAX_UDP_PAYLOAD_LEN], &budget)
                    .unwrap();
            }
            assert!(dns.submit(&session, "big.test", 80, b"x", &budget).is_err());
        }
        assert_eq!(dns.bytes, MAX_BYTES);
        assert!(dns.submit(&session, "big.test", 80, b"x", &budget).is_err());
        for id in ids {
            dns.forget(id);
        }
        assert_eq!((dns.bytes, dns.packets), (0, 0));
    }
}
