//! LANDING end of the native Handoff UDP channel.
//!
//! One task per bound landing address owns the channel socket. It
//! authenticates OPENs against the current generation's Handoff key material,
//! then forwards each authenticated datagram to the destination LINE
//! authorized and returns every reply through the same session. LANDING
//! evaluates no routing rules: authorization is LINE's, and only packets
//! sealed with a live session's keys are ever forwarded.
//!
//! Bounds: at most [`MAX_LANDING_UDP_SESSIONS`] sessions; each holds at most
//! one egress socket per address family, charged to the process descriptor
//! budget; sessions expire after [`LANDING_UDP_SESSION_IDLE`] without
//! authenticated traffic in either direction; reassembly is bounded per
//! session. Before OPEN only a bounded queue of DATA/FRAG ciphertext
//! can be retained. Unauthenticated packets are never answered.

use std::{
    collections::{HashMap, VecDeque},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use futures_util::{StreamExt, future::BoxFuture, stream::FuturesUnordered};
use rr_linux::udp::ReplySource;
use tokio::{
    net::UdpSocket,
    sync::{Mutex, watch},
    task::JoinHandle,
    time,
};

use super::endpoint::{ChannelEndpoint, Received, Target, prober_for, production_timers, send};
use crate::logging::{HandoffUdpEndReason, LogEvent, Logger};
use crate::protocol::handoff::{
    HandoffLandingKeys, HandoffReplayCache,
    udp::{MAX_UDP_PAYLOAD_LEN, OPEN_LEN, PacketType, SESSION_ID_LEN, accept_open, parse_header},
};
use crate::protocol::vless::{Address, Destination};
use crate::server::connector::DestinationConnector;
use crate::transport::{FdBudget, FdPermit, UNITS_OUTBOUND_SOCKET};

/// Most concurrent native UDP sessions one landing address serves.
pub const MAX_LANDING_UDP_SESSIONS: usize = 4096;

/// Idle bound of one session; exceeds LINE's XUDP association idle bound so
/// LINE always closes first.
pub const LANDING_UDP_SESSION_IDLE: Duration = Duration::from_secs(120);

/// OPEN nonce replay capacity per landing address.
const OPEN_REPLAY_CAPACITY: usize = 65_536;

/// OPEN nonce retention. An OPEN is accepted only while its timestamp is
/// within [`MAX_OPEN_TIME_DIFFERENCE`] of now, so a nonce retained for twice
/// that window plus one second can never be replayed while still fresh,
/// whatever `maxTimeDifferenceSeconds` a reload publishes.
const OPEN_REPLAY_RETENTION: Duration = Duration::from_secs(2 * MAX_OPEN_TIME_DIFFERENCE + 1);

/// Upper bound on the OPEN timestamp window; the configured
/// `maxTimeDifferenceSeconds` applies when smaller.
const MAX_OPEN_TIME_DIFFERENCE: u64 = 60;

const SWEEP_INTERVAL: Duration = Duration::from_millis(250);

/// The current generation's policy for this address, read per OPEN so key
/// rotation and reload apply to new sessions only (in-flight sessions keep
/// the keys they were opened with).
#[derive(Clone)]
pub struct LandingUdpPolicy {
    pub keys: HandoffLandingKeys,
    pub maximum_time_difference: u64,
    pub fixed_mtu: Option<u16>,
    /// LANDING forwards UDP only through direct egress; a configured egress
    /// outbound (SOCKS5/NXR) cannot carry it, so OPENs are refused.
    pub direct_egress: bool,
    /// Use the same local network policy and deadline as LANDING TCP.
    pub connector: DestinationConnector,
}

// Both egress families already serialize sealing through this mutex. Keep
// one lazy encoding buffer here, even when both socket families are active.
struct LandingChannel {
    endpoint: ChannelEndpoint,
    downlink: Vec<u8>,
}

struct Session {
    id: [u8; SESSION_ID_LEN],
    connector: DestinationConnector,
    pending_dns: AtomicU64,
    channel: Mutex<LandingChannel>,
    peer: StdMutex<SocketAddr>,
    open_packet: Vec<u8>,
    egress_v4: Mutex<Option<Egress>>,
    egress_v6: Mutex<Option<Egress>>,
    // Public egress uses the configured bind policy. Replies on the channel
    // use the local destination of the authenticated OPEN, even after LINE
    // changes its remote address through NAT rebinding.
    bind_ip: IpAddr,
    reply_source: Option<ReplySource>,
    last_activity: AtomicU64,
    epoch: Instant,
    uplink: AtomicU64,
    downlink: AtomicU64,
}

struct Egress {
    socket: Arc<EgressSocket>,
    pump: JoinHandle<()>,
}

// Aborting a pump only schedules its cancellation. Keep the charge with
// every reference to the socket, closing the descriptor before releasing it.
struct EgressSocket {
    socket: UdpSocket,
    _permit: FdPermit,
}

impl Drop for Egress {
    fn drop(&mut self) {
        self.pump.abort();
    }
}

impl Session {
    fn touch(&self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.epoch).as_millis();
        self.last_activity.store(
            u64::try_from(elapsed).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }

    fn idle_for(&self, now: Instant) -> Duration {
        let last = Duration::from_millis(self.last_activity.load(Ordering::Relaxed));
        now.saturating_duration_since(self.epoch)
            .saturating_sub(last)
    }

    fn target(&self, peer: SocketAddr) -> Target<'_> {
        Target::To(peer, self.reply_source.as_ref())
    }

    fn peer(&self) -> SocketAddr {
        *self
            .peer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

// Only the listener owns the table. Egress pumps hold weak references to
// individual sessions and never look up, insert, or remove an entry.
type Sessions = HashMap<[u8; SESSION_ID_LEN], Arc<Session>>;

const EARLY_LIMIT: usize = 32;
const EARLY_BYTES: usize = 32 * 1024;
const EARLY_TTL: Duration = Duration::from_millis(250);

struct EarlyPacket {
    session_id: [u8; SESSION_ID_LEN],
    source: SocketAddr,
    reply_ip: Option<IpAddr>,
    received: Instant,
    wire: Box<[u8]>,
}

#[derive(Default)]
struct EarlyQueue(VecDeque<EarlyPacket>);

impl EarlyQueue {
    fn expire(&mut self, now: Instant, stats: &LandingUdpStats) {
        while self
            .0
            .front()
            .is_some_and(|p| now.duration_since(p.received) >= EARLY_TTL)
        {
            self.0.pop_front();
            stats.rejected_packets.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn hold(
        &mut self,
        session_id: [u8; SESSION_ID_LEN],
        source: SocketAddr,
        reply_ip: Option<IpAddr>,
        wire: &[u8],
        now: Instant,
        stats: &LandingUdpStats,
    ) {
        self.expire(now, stats);
        if self.0.len() >= EARLY_LIMIT
            || self.0.iter().map(|p| p.wire.len()).sum::<usize>() + wire.len() > EARLY_BYTES
        {
            stats.rejected_packets.fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.0.push_back(EarlyPacket {
            session_id,
            source,
            reply_ip,
            received: now,
            wire: wire.into(),
        });
    }
}

/// Counters for tests and telemetry.
#[derive(Default)]
pub struct LandingUdpStats {
    pub sessions_opened: AtomicU64,
    /// Sessions ended by CLOSE or the idle bound.
    pub sessions_closed: AtomicU64,
    pub uplink_datagrams: AtomicU64,
    pub downlink_datagrams: AtomicU64,
    /// Data datagrams skipped because a local send buffer was full.
    pub blocked_datagrams: AtomicU64,
    /// Authenticated datagrams lost to DNS failure or queue pressure.
    pub dns_drops: AtomicU64,
    pub rejected_packets: AtomicU64,
    pub refused_opens: AtomicU64,
}

impl LandingUdpStats {
    fn forwarded(&self, result: io::Result<()>) -> bool {
        if let Err(error) = result {
            if super::endpoint::locally_blocked(&error) {
                self.blocked_datagrams.fetch_add(1, Ordering::Relaxed);
            }
            return false;
        }
        true
    }
}

/// Binds the channel socket for one landing address.
///
/// # Errors
///
/// Returns the bind or socket-option error.
pub fn bind_landing_udp(address: SocketAddr) -> io::Result<UdpSocket> {
    let fd = rr_linux::udp::bind_listener(address)?;
    rr_linux::socket::set_udp_dont_fragment(&fd, address.is_ipv6())?;
    UdpSocket::from_std(fd.into())
}

async fn receive_channel(
    socket: &UdpSocket,
    buffer: &mut [u8],
    receiver: Option<&rr_linux::udp::Receiver<'_>>,
) -> io::Result<(usize, SocketAddr, Option<IpAddr>)> {
    if let Some(receiver) = receiver {
        let (length, peer, local) = socket
            .async_io(tokio::io::Interest::READABLE, || {
                receiver.recv(buffer).map_err(io::Error::from)
            })
            .await?;
        Ok((length, peer, Some(local)))
    } else {
        let (length, peer) = socket.recv_from(buffer).await?;
        Ok((length, peer, None))
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// Emits the debug-only end-of-session evidence.
async fn session_ended(logger: &Logger, session: &Session, reason: HandoffUdpEndReason) {
    if !logger.debug_enabled() {
        return;
    }
    let (plpmtu, fragmented_datagrams) = {
        let endpoint = &session.channel.lock().await.endpoint;
        (endpoint.plpmtu(), endpoint.stats().fragmented_datagrams)
    };
    let _ignored = logger.emit(&LogEvent::HandoffUdpSessionEnded {
        peer: session.peer(),
        reason,
        uplink_datagrams: session.uplink.load(Ordering::Relaxed),
        downlink_datagrams: session.downlink.load(Ordering::Relaxed),
        plpmtu,
        fragmented_datagrams,
    });
}

/// Serves one landing channel socket until `shutdown` flips.
pub async fn run_landing_udp<P>(
    socket: UdpSocket,
    policy: P,
    fd_budget: FdBudget,
    stats: Arc<LandingUdpStats>,
    logger: Logger,
    mut shutdown: watch::Receiver<bool>,
) where
    P: Fn() -> Option<LandingUdpPolicy> + Send + Sync,
{
    let socket = Arc::new(socket);
    let Ok(address) = socket.local_addr() else {
        return;
    };
    let bind_ip = address.ip();
    let receiver = if bind_ip.is_unspecified() {
        let Ok(receiver) = rr_linux::udp::Receiver::new(socket.as_ref()) else {
            return;
        };
        Some(receiver)
    } else {
        None
    };
    let Ok(replay) = HandoffReplayCache::new(OPEN_REPLAY_CAPACITY, OPEN_REPLAY_RETENTION) else {
        return;
    };
    let mut sessions = Sessions::new();
    let mut queries = PendingDns::new();
    let mut early = EarlyQueue::default();
    let mut buffer = vec![0_u8; 65_536];
    // One receive task processes all sessions serially on this listener.
    let mut plain = Vec::new();
    let mut sweep = time::interval(SWEEP_INTERVAL);
    sweep.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            // A cooperative yield restarts this biased select at the top.
            // A continuously readable socket must not starve expiry or probes.
            deadline = sweep.tick() => {
                early.expire(Instant::now(), &stats);
                sweep_sessions(&socket, &mut sessions, &stats, &logger).await;
                // Give reads a turn even if a sweep took an entire period.
                if deadline.elapsed() >= SWEEP_INTERVAL {
                    sweep.reset();
                }
            }
            Some(reply) = queries.next(), if !queries.is_empty() => {
                reply.deliver(&sessions, &socket, &fd_budget, &stats).await;
            }
            received = receive_channel(&socket, &mut buffer, receiver.as_ref()) => {
                let Ok((length, source, reply_ip)) = received else {
                    // ICMP errors from a previous send surface here; the
                    // socket stays usable.
                    continue;
                };
                let packet = &buffer[..length];
                handle_packet(
                    packet, &mut plain, source, &socket, bind_ip, reply_ip, &policy, &replay, &mut sessions, &mut early,
                    &mut queries, &fd_budget, &stats, &logger,
                ).await;
            }
        }
    }
    for session in sessions.into_values() {
        session_ended(&logger, &session, HandoffUdpEndReason::Shutdown).await;
        let peer = session.peer();
        let _ = session
            .channel
            .lock()
            .await
            .endpoint
            .send_control(&socket, session.target(peer), PacketType::Close)
            .await;
    }
}

async fn sweep_sessions(
    socket: &Arc<UdpSocket>,
    sessions: &mut Sessions,
    stats: &LandingUdpStats,
    logger: &Logger,
) {
    let now = Instant::now();
    for (_, session) in
        sessions.extract_if(|_, session| session.idle_for(now) >= LANDING_UDP_SESSION_IDLE)
    {
        stats.sessions_closed.fetch_add(1, Ordering::Relaxed);
        session_ended(logger, &session, HandoffUdpEndReason::Idle).await;
    }
    for session in sessions.values() {
        let endpoint = &mut session.channel.lock().await.endpoint;
        endpoint.expire(now);
        if endpoint
            .next_deadline(now)
            .is_some_and(|deadline| deadline <= now)
        {
            let peer = session.peer();
            let _ = endpoint.poll_probe(socket, session.target(peer), now).await;
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "one parameter per landing authority"
)]
async fn handle_packet<P>(
    packet: &[u8],
    plain: &mut Vec<u8>,
    source: SocketAddr,
    socket: &Arc<UdpSocket>,
    bind_ip: IpAddr,
    reply_ip: Option<IpAddr>,
    policy: &P,
    replay: &HandoffReplayCache,
    sessions: &mut Sessions,
    early: &mut EarlyQueue,
    queries: &mut PendingDns,
    fd_budget: &FdBudget,
    stats: &Arc<LandingUdpStats>,
    logger: &Logger,
) where
    P: Fn() -> Option<LandingUdpPolicy>,
{
    let Ok((packet_type, session_id, _)) = parse_header(packet) else {
        stats.rejected_packets.fetch_add(1, Ordering::Relaxed);
        return;
    };
    let existing = sessions.get(&session_id);
    if existing
        .is_some_and(|session| session.reply_source.as_ref().map(ReplySource::ip) != reply_ip)
    {
        stats.rejected_packets.fetch_add(1, Ordering::Relaxed);
        return;
    }
    if packet_type == PacketType::Open {
        if let Some(session) = existing {
            // A retransmitted OPEN is byte-identical; re-acknowledge it to the
            // bound peer only (never to the packet's claimed source).
            if session.open_packet == packet {
                let peer = session.peer();
                let _ = session
                    .channel
                    .lock()
                    .await
                    .endpoint
                    .send_control(socket, session.target(peer), PacketType::OpenAck)
                    .await;
            } else {
                stats.rejected_packets.fetch_add(1, Ordering::Relaxed);
            }
            return;
        }
        open_session(
            packet, source, socket, bind_ip, reply_ip, policy, replay, sessions, stats,
        )
        .await;
        if let Some(session) = sessions.get(&session_id) {
            // Only a newly admitted OPEN can drain this listener's queue.
            // Rotate unrelated entries once, preserving their expiry order.
            early.expire(Instant::now(), stats);
            for _ in 0..early.0.len() {
                let Some(p) = early.0.pop_front() else { break };
                if p.session_id != session_id {
                    early.0.push_back(p);
                } else if p.source == source
                    && p.reply_ip == reply_ip
                    && p.received.elapsed() < EARLY_TTL
                {
                    // Only DATA and FRAG enter the queue. Neither can close a session.
                    let _ = receive_session(
                        &p.wire, plain, source, socket, session, fd_budget, stats, queries,
                    )
                    .await;
                } else {
                    stats.rejected_packets.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        return;
    }
    let Some(session) = existing else {
        if matches!(packet_type, PacketType::Data | PacketType::Frag) {
            early.hold(session_id, source, reply_ip, packet, Instant::now(), stats);
        } else {
            stats.rejected_packets.fetch_add(1, Ordering::Relaxed);
        }
        return;
    };
    if let SessionAction::Close = receive_session(
        packet, plain, source, socket, session, fd_budget, stats, queries,
    )
    .await
        && let Some(session) = sessions.remove(&session_id)
    {
        stats.sessions_closed.fetch_add(1, Ordering::Relaxed);
        session_ended(logger, &session, HandoffUdpEndReason::Close).await;
    }
}

// Bound retained payloads separately from the resolver's upstream permits.
// Multiple datagrams can wait for one coalesced lookup.
const MAX_PENDING_DNS: usize = 128;
const MAX_SESSION_DNS: u64 = 16;
type PendingDns = FuturesUnordered<BoxFuture<'static, DnsReply>>;

struct DnsReply {
    id: [u8; SESSION_ID_LEN],
    owner: std::sync::Weak<Session>,
    address: Option<SocketAddr>,
    payload: Box<[u8]>,
}

impl DnsReply {
    async fn deliver(
        self,
        sessions: &Sessions,
        socket: &Arc<UdpSocket>,
        budget: &FdBudget,
        stats: &Arc<LandingUdpStats>,
    ) {
        // A lingering pump or a reused session ID must never authorize a
        // late answer after CLOSE, expiry or replacement.
        let Some(session) = sessions.get(&self.id) else {
            return;
        };
        if !self.owner.ptr_eq(&Arc::downgrade(session)) {
            return;
        }
        session.pending_dns.fetch_sub(1, Ordering::Relaxed);
        let Some(destination) = self.address else {
            stats.dns_drops.fetch_add(1, Ordering::Relaxed);
            return;
        };
        forward(session, destination, &self.payload, socket, budget, stats).await;
    }
}

async fn forward(
    session: &Arc<Session>,
    destination: SocketAddr,
    payload: &[u8],
    socket: &Arc<UdpSocket>,
    fd_budget: &FdBudget,
    stats: &Arc<LandingUdpStats>,
) {
    let Some(egress) = egress_for(session, destination, socket, fd_budget, stats).await else {
        return;
    };
    // A full destination socket costs one datagram. Other sessions
    // on this listener and later sends on this socket can progress.
    let sent = send(&egress.socket, Target::To(destination, None), payload).await;
    if stats.forwarded(sent) {
        stats.uplink_datagrams.fetch_add(1, Ordering::Relaxed);
        session.uplink.fetch_add(1, Ordering::Relaxed);
    }
}

enum SessionAction {
    Keep,
    Close,
}

#[allow(
    clippy::too_many_arguments,
    reason = "the listener owns DNS work alongside its socket and session table"
)]
async fn receive_session(
    packet: &[u8],
    plain: &mut Vec<u8>,
    source: SocketAddr,
    socket: &Arc<UdpSocket>,
    session: &Arc<Session>,
    fd_budget: &FdBudget,
    stats: &Arc<LandingUdpStats>,
    queries: &mut PendingDns,
) -> SessionAction {
    let now = Instant::now();
    let peer = session.peer();
    let received = {
        let endpoint = &mut session.channel.lock().await.endpoint;
        let received = endpoint.receive(packet, now, plain);
        if received.is_err() {
            endpoint.note_rejected();
        }
        received
    };
    let Ok(received) = received else {
        stats.rejected_packets.fetch_add(1, Ordering::Relaxed);
        return SessionAction::Keep;
    };
    // An authenticated packet with a fresh counter from a new address is LINE
    // behind a rebinding NAT: follow it.
    if source != peer {
        *session
            .peer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = source;
    }
    session.touch(now);
    match received {
        Received::Data(destination, payload) => {
            forward(session, destination, payload, socket, fd_budget, stats).await;
        }
        Received::Domain(name, port, payload) => {
            if queries.len() >= MAX_PENDING_DNS
                || session.pending_dns.load(Ordering::Relaxed) >= MAX_SESSION_DNS
            {
                stats.dns_drops.fetch_add(1, Ordering::Relaxed);
                return SessionAction::Keep;
            }
            // A slow lookup must not block other channels, expiry or probes.
            session.pending_dns.fetch_add(1, Ordering::Relaxed);
            let id = session.id;
            let owner = Arc::downgrade(session);
            let connector = session.connector.clone();
            let budget = fd_budget.clone();
            let destination = Destination::new(Address::Domain(name.to_owned()), port);
            let payload = Box::from(payload);
            queries.push(Box::pin(async move {
                let address = connector
                    .resolve_udp_destination(&destination, &budget)
                    .await
                    .ok();
                DnsReply {
                    id,
                    owner,
                    address,
                    payload,
                }
            }));
        }
        Received::ProbeReply(reply) => {
            // The sender was authenticated above, including a possible NAT rebind.
            let _ = send(socket, session.target(source), reply).await;
        }
        Received::Close => return SessionAction::Close,
        Received::OpenAck | Received::Handled => {}
    }
    SessionAction::Keep
}

#[allow(
    clippy::too_many_arguments,
    reason = "one parameter per landing authority"
)]
async fn open_session<P>(
    packet: &[u8],
    source: SocketAddr,
    socket: &Arc<UdpSocket>,
    bind_ip: IpAddr,
    reply_ip: Option<IpAddr>,
    policy: &P,
    replay: &HandoffReplayCache,
    sessions: &mut Sessions,
    stats: &LandingUdpStats,
) where
    P: Fn() -> Option<LandingUdpPolicy>,
{
    if packet.len() != OPEN_LEN {
        stats.rejected_packets.fetch_add(1, Ordering::Relaxed);
        return;
    }
    let Some(policy) = policy() else {
        stats.refused_opens.fetch_add(1, Ordering::Relaxed);
        return;
    };
    if !policy.direct_egress || sessions.len() >= MAX_LANDING_UDP_SESSIONS {
        stats.refused_opens.fetch_add(1, Ordering::Relaxed);
        return;
    }
    let Ok((open, channel)) = accept_open(
        packet,
        &policy.keys,
        replay,
        unix_now(),
        policy.maximum_time_difference.min(MAX_OPEN_TIME_DIFFERENCE),
    ) else {
        stats.rejected_packets.fetch_add(1, Ordering::Relaxed);
        return;
    };
    let now = Instant::now();
    let prober = prober_for(
        policy.fixed_mtu,
        None,
        source.is_ipv6(),
        production_timers(),
        now,
    );
    let session = Arc::new(Session {
        id: open.session_id,
        connector: policy.connector,
        pending_dns: AtomicU64::new(0),
        channel: Mutex::new(LandingChannel {
            endpoint: ChannelEndpoint::new(channel, prober, source.is_ipv6()),
            downlink: Vec::new(),
        }),
        peer: StdMutex::new(source),
        open_packet: packet.to_vec(),
        egress_v4: Mutex::new(None),
        egress_v6: Mutex::new(None),
        bind_ip,
        reply_source: reply_ip.map(ReplySource::new),
        last_activity: AtomicU64::new(0),
        epoch: now,
        uplink: AtomicU64::new(0),
        downlink: AtomicU64::new(0),
    });
    // handle_packet already ruled out a retransmission under this same
    // exclusive borrow of the table.
    sessions.insert(open.session_id, Arc::clone(&session));
    stats.sessions_opened.fetch_add(1, Ordering::Relaxed);
    let _ = session
        .channel
        .lock()
        .await
        .endpoint
        .send_control(socket, session.target(source), PacketType::OpenAck)
        .await;
}

async fn egress_for(
    session: &Arc<Session>,
    destination: SocketAddr,
    channel: &Arc<UdpSocket>,
    fd_budget: &FdBudget,
    stats: &Arc<LandingUdpStats>,
) -> Option<Arc<EgressSocket>> {
    let slot = if destination.is_ipv6() {
        &session.egress_v6
    } else {
        &session.egress_v4
    };
    let mut slot = slot.lock().await;
    if let Some(egress) = slot.as_ref() {
        return Some(Arc::clone(&egress.socket));
    }
    let permit = fd_budget.try_acquire(UNITS_OUTBOUND_SOCKET)?;
    let bind = match (session.bind_ip, destination) {
        (IpAddr::V4(ip), SocketAddr::V4(_)) if !ip.is_unspecified() => {
            SocketAddr::new(ip.into(), 0)
        }
        (IpAddr::V6(ip), SocketAddr::V6(_)) if !ip.is_unspecified() => {
            SocketAddr::new(ip.into(), 0)
        }
        (_, SocketAddr::V4(_)) => SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0),
        (_, SocketAddr::V6(_)) => SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0),
    };
    let socket = Arc::new(EgressSocket {
        socket: UdpSocket::bind(bind).await.ok()?,
        _permit: permit,
    });
    let pump = tokio::spawn(pump_downlink(
        Arc::clone(&socket),
        Arc::downgrade(session),
        Arc::clone(channel),
        Arc::clone(stats),
    ));
    *slot = Some(Egress {
        socket: Arc::clone(&socket),
        pump,
    });
    Some(socket)
}

/// Returns every datagram an egress socket receives to LINE, naming its
/// real source (full-cone, exactly like Direct XUDP egress on LINE).
async fn pump_downlink(
    egress: Arc<EgressSocket>,
    session: std::sync::Weak<Session>,
    channel: Arc<UdpSocket>,
    stats: Arc<LandingUdpStats>,
) {
    // recv_from truncates to the supplied buffer. Keep one extra byte so
    // oversized datagrams cannot be mistaken for a full-length XUDP payload.
    let mut buffer = vec![0_u8; MAX_UDP_PAYLOAD_LEN + 1];
    loop {
        let Ok((length, source)) = egress.socket.recv_from(&mut buffer).await else {
            continue;
        };
        let Some(session) = session.upgrade() else {
            return;
        };
        if length > MAX_UDP_PAYLOAD_LEN {
            // XUDP cannot carry it to the client; Direct egress has the same cap.
            continue;
        }
        let now = Instant::now();
        let peer = session.peer();
        let sent = {
            let LandingChannel { endpoint, downlink } = &mut *session.channel.lock().await;
            endpoint
                .send_datagram(
                    &channel,
                    session.target(peer),
                    source,
                    &buffer[..length],
                    downlink,
                    None,
                )
                .await
        };
        if stats.forwarded(sent) {
            session.touch(now);
            session.downlink.fetch_add(1, Ordering::Relaxed);
            stats.downlink_datagrams.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        crypto::StaticX25519Key,
        protocol::handoff::{
            HandoffPsk,
            udp::{UdpChannel, decode_data, seal_open},
        },
    };

    #[test]
    fn early_packets_have_listener_wide_count_byte_and_age_limits() {
        let mut queue = EarlyQueue::default();
        let stats = LandingUdpStats::default();
        let now = Instant::now();
        let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 42));
        let id = [1; SESSION_ID_LEN];
        for _ in 0..=EARLY_LIMIT {
            queue.hold(id, peer, None, &[0; 64], now, &stats);
        }
        assert_eq!(queue.0.len(), EARLY_LIMIT);
        queue.expire(now + EARLY_TTL - Duration::from_nanos(1), &stats);
        assert_eq!(queue.0.len(), EARLY_LIMIT);
        let later = now + EARLY_TTL;
        queue.hold(id, peer, None, &vec![0; EARLY_BYTES], later, &stats);
        queue.hold(id, peer, None, &[1; 64], later, &stats);
        assert_eq!(queue.0.len(), 1);
        assert_eq!(queue.0[0].wire.len(), EARLY_BYTES);
        queue.expire(later + EARLY_TTL, &stats);
        assert!(queue.0.is_empty());
        assert_eq!(
            stats.rejected_packets.load(Ordering::Relaxed),
            u64::try_from(EARLY_LIMIT + 3).unwrap()
        );
    }

    async fn loopback_session(
        stats: &LandingUdpStats,
    ) -> (Arc<UdpSocket>, Arc<Session>, UdpChannel) {
        let channel = Arc::new(
            UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind"),
        );
        let address = channel.local_addr().expect("local address");
        let secret = StaticX25519Key::new(&[0x52; 32]);
        let psk = HandoffPsk::new([0x31; 32]);
        let mut packet = Vec::new();
        let line = seal_open(
            &psk,
            &secret.public_key(),
            [0x0a; 16],
            unix_now(),
            &mut packet,
        )
        .expect("seal OPEN");
        let keys = HandoffLandingKeys::single(psk, secret);
        let mut sessions = Sessions::new();
        let replay = HandoffReplayCache::new(1, OPEN_REPLAY_RETENTION).expect("replay cache");
        open_session(
            &packet,
            address,
            &channel,
            address.ip(),
            None,
            &|| {
                Some(LandingUdpPolicy {
                    keys: keys.clone(),
                    maximum_time_difference: 30,
                    fixed_mtu: Some(9_000),
                    direct_egress: true,
                    connector: DestinationConnector::new(Duration::from_secs(2)),
                })
            },
            &replay,
            &mut sessions,
            stats,
        )
        .await;
        let session = sessions.remove(&line.session_id()).expect("accepted OPEN");
        (channel, session, line)
    }

    #[tokio::test]
    async fn pending_dns_is_bounded_and_does_not_block_ip_traffic() {
        use crate::protocol::handoff::udp::{DataAddress, encode_data_plaintext};

        let stats = Arc::new(LandingUdpStats::default());
        let (channel, session, mut line) = loopback_session(&stats).await;
        let budget = FdBudget::new(1);
        let sink = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let target = sink.local_addr().unwrap();
        let mut queries = PendingDns::new();
        let mut wire = Vec::new();
        let mut plain = Vec::new();
        let mut scratch = Vec::new();
        let domain = DataAddress::Domain("pending.test", target.port());
        // Hold DNS futures unpolled, so this test never uses external DNS.
        for _ in 0..MAX_PENDING_DNS {
            queries.push(Box::pin(std::future::pending()));
        }
        encode_data_plaintext(domain, b"waiting", &mut plain).unwrap();
        for i in 0..=MAX_SESSION_DNS + 1 {
            line.seal(PacketType::Data, &plain, &mut wire).unwrap();
            receive_session(
                &wire,
                &mut scratch,
                session.peer(),
                &channel,
                &session,
                &budget,
                &stats,
                &mut queries,
            )
            .await;
            if i == 0 {
                assert_eq!(queries.len(), MAX_PENDING_DNS);
                assert_eq!(session.pending_dns.load(Ordering::Relaxed), 0);
                queries.clear();
            }
        }
        assert_eq!(queries.len() as u64, MAX_SESSION_DNS);
        assert_eq!(stats.dns_drops.load(Ordering::Relaxed), 2);
        assert!(budget.try_acquire(1).is_some());
        assert!(session.channel.try_lock().is_ok());

        encode_data_plaintext(target, b"ready", &mut plain).unwrap();
        line.seal(PacketType::Data, &plain, &mut wire).unwrap();
        receive_session(
            &wire,
            &mut scratch,
            session.peer(),
            &channel,
            &session,
            &budget,
            &stats,
            &mut queries,
        )
        .await;
        let mut response = [0; 16];
        let size = time::timeout(Duration::from_secs(2), sink.recv(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&response[..size], b"ready");
    }

    #[tokio::test]
    async fn late_dns_cannot_send_after_close_or_session_replacement() {
        let stats = Arc::new(LandingUdpStats::default());
        let (channel, original, _) = loopback_session(&stats).await;
        let (_, replacement, _) = loopback_session(&stats).await;
        let budget = FdBudget::new(1);
        let late = || DnsReply {
            id: original.id,
            owner: Arc::downgrade(&original),
            address: Some(channel.local_addr().unwrap()),
            payload: Box::from(&b"late"[..]),
        };
        let mut sessions = Sessions::new();
        late().deliver(&sessions, &channel, &budget, &stats).await;
        sessions.insert(original.id, replacement);
        late().deliver(&sessions, &channel, &budget, &stats).await;
        assert_eq!(stats.uplink_datagrams.load(Ordering::Relaxed), 0);
        assert!(budget.try_acquire(1).is_some());
    }

    #[test]
    fn warmed_uplink_delivers_each_datagram_without_allocating() {
        use crate::protocol::handoff::udp::encode_data_plaintext;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let stats = Arc::new(LandingUdpStats::default());
        let (socket, session, mut line) = runtime.block_on(loopback_session(&stats));
        let sink = runtime
            .block_on(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)))
            .unwrap();
        let target = sink.local_addr().unwrap();
        let mut early = EarlyQueue::default();
        let mut queries = PendingDns::new();
        let mut sessions = Sessions::from([(line.session_id(), Arc::clone(&session))]);
        let replay = HandoffReplayCache::new(1, OPEN_REPLAY_RETENTION).unwrap();
        let budget = FdBudget::new(1);
        let logger = Logger::new(&Default::default()).unwrap();
        let source = socket.local_addr().unwrap();
        let mut wire = Vec::new();
        let mut plain = Vec::new();
        let mut received = [0; MAX_UDP_PAYLOAD_LEN + 1];
        let mut scratch = Vec::new();
        for (i, size) in [MAX_UDP_PAYLOAD_LEN, 96, 1_252, MAX_UDP_PAYLOAD_LEN]
            .into_iter()
            .enumerate()
        {
            let payload = vec![u8::try_from(i).unwrap(); size];
            encode_data_plaintext(target, &payload, &mut plain).unwrap();
            line.seal(PacketType::Data, &plain, &mut wire).unwrap();
            let mut future = std::pin::pin!(handle_packet(
                &wire,
                &mut scratch,
                source,
                &socket,
                source.ip(),
                None,
                &|| None,
                &replay,
                &mut sessions,
                &mut early,
                &mut queries,
                &budget,
                &stats,
                &logger,
            ));
            if i == 0 {
                // Stall the cold bind. The authenticated bytes must outlive
                // the endpoint lock while the listener is waiting for egress.
                runtime.block_on(async {
                    use futures_util::FutureExt;
                    let guard = session.egress_v4.lock().await;
                    assert!(future.as_mut().now_or_never().is_none());
                    assert!(session.channel.try_lock().is_ok());
                    drop(guard);
                    future.as_mut().await;
                });
            } else {
                let measured = allocation_counter::measure(|| runtime.block_on(future.as_mut()));
                assert_eq!(measured.count_total, 0, "{size} bytes");
            }
            let n = runtime.block_on(async {
                time::timeout(Duration::from_secs(2), sink.recv(&mut received))
                    .await
                    .unwrap()
                    .unwrap()
            });
            assert_eq!(&received[..n], payload);
        }
        assert_eq!(stats.uplink_datagrams.load(Ordering::Relaxed), 4);
        assert_eq!(stats.rejected_packets.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn sweep_reaps_only_idle_sessions_without_allocating_a_snapshot() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let stats = LandingUdpStats::default();
        let logger = Logger::new(&Default::default()).expect("logger");
        let (channel, active, line) = runtime.block_on(loopback_session(&stats));
        let (_, mut idle, other) = runtime.block_on(loopback_session(&stats));
        Arc::get_mut(&mut idle).expect("sole owner").epoch -= LANDING_UDP_SESSION_IDLE;
        let mut sessions =
            Sessions::from([(line.session_id(), active), (other.session_id(), idle)]);
        runtime.block_on(sweep_sessions(&channel, &mut sessions, &stats, &logger));
        assert_eq!(sessions.len(), 1);
        assert!(sessions.contains_key(&line.session_id()));
        let measured = allocation_counter::measure(|| {
            runtime.block_on(sweep_sessions(&channel, &mut sessions, &stats, &logger));
        });
        assert_eq!(measured.count_total, 0);
        assert_eq!(stats.sessions_closed.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn oversized_egress_datagrams_are_dropped_without_truncating_a_full_payload() {
        let stats = Arc::new(LandingUdpStats::default());
        let (channel, session, mut line) = loopback_session(&stats).await;
        let origin = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("origin");
        let source = origin.local_addr().expect("origin address");
        let egress = egress_for(&session, source, &channel, &FdBudget::new(1), &stats)
            .await
            .expect("egress");
        let address = egress.socket.local_addr().expect("egress address");
        for length in [MAX_UDP_PAYLOAD_LEN + 1, 32_768] {
            origin
                .send_to(&vec![0xaa; length], address)
                .await
                .expect("oversized");
        }
        let full = vec![0xbb; MAX_UDP_PAYLOAD_LEN];
        origin.send_to(&full, address).await.expect("at limit");

        // The fixed loopback MTU fits the complete datagram in one DATA packet.
        // Any truncated oversized reply would arrive before the valid marker.
        let mut wire = vec![0; 9_000];
        let mut plain = Vec::new();
        for expected in [PacketType::OpenAck, PacketType::Data] {
            let (length, _) = time::timeout(Duration::from_secs(2), channel.recv_from(&mut wire))
                .await
                .expect("downlink within deadline")
                .expect("downlink");
            assert_eq!(
                line.open(&wire[..length], &mut plain).expect("open"),
                expected
            );
        }
        assert_eq!(
            decode_data(&plain).expect("DATA"),
            (source.into(), full.as_slice())
        );
        assert_eq!(stats.downlink_datagrams.load(Ordering::Relaxed), 1);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn egress_permit_outlives_abort_until_pump_drops_socket() {
        let stats = Arc::new(LandingUdpStats::default());
        let (channel, session, _) = loopback_session(&stats).await;
        let address = channel.local_addr().expect("local address");
        let budget = FdBudget::new(1);
        let socket = egress_for(&session, address, &channel, &budget, &stats)
            .await
            .expect("egress");
        let live = Arc::downgrade(&socket);
        drop(socket);
        drop(session);
        // On a single thread abort cannot drop the pump's socket until we yield.
        assert!(live.upgrade().is_some());
        assert!(
            budget.try_acquire(1).is_none(),
            "still charged during abort"
        );
        let _permit = time::timeout(Duration::from_secs(2), budget.acquire(1))
            .await
            .expect("pump cancellation releases the descriptor");
        assert!(live.upgrade().is_none());
    }
}
