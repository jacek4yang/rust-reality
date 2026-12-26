//! LINE end of the native Handoff UDP channel: one XUDP association.
//!
//! LINE keeps the client's REALITY/Vision/XUDP session, authorizes every
//! New/Keep destination with its own routing (DNS, GeoIP/GeoSite, policy),
//! and sends only authorized destinations to LANDING for egress. A Block
//! decision or a capability change fails the association before anything
//! is sent; nothing ever falls back to Direct.

use std::{
    io,
    net::SocketAddr,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use tokio::{net::UdpSocket, time};

use super::endpoint::{
    ChannelEndpoint, MAX_TIMER_SLEEP, Received, Target, bind_dont_fragment, prober_for,
    production_timers, send, transient,
};
use crate::protocol::handoff::HandoffPsk;
use crate::protocol::handoff::udp::{
    DataAddress, PacketType, UdpPacketError, parse_header, seal_open,
};
use crate::protocol::vless::{
    Destination, XUDP_MAX_PAYLOAD_LEN, XudpGlobalId, XudpPacket, XudpSessionStatus,
    encode_xudp_packet,
};
use crate::server::handoff::HandoffLine;
use crate::server::xudp::{XudpGlobalLease, XudpGlobalMap, XudpSessionError};
use crate::transport::{FdBudget, FdPermit, UNITS_OUTBOUND_SOCKET};

/// First OPEN retransmission delay; doubles up to [`MAX_OPEN_BACKOFF`].
const OPEN_RETRANSMIT: Duration = Duration::from_millis(250);
const MAX_OPEN_BACKOFF: Duration = Duration::from_secs(2);

// Only unanswered uplink traffic arms a check. A quiet destination is
// legitimate, so require several missed authenticated channel probes.
const CHECK_AFTER: Duration = Duration::from_secs(1);
const CHECK_RETRIES: [Duration; 3] = [
    Duration::from_millis(500),
    Duration::from_secs(1),
    Duration::from_secs(2),
];

enum State {
    Opening {
        open: Vec<u8>,
        // None until the first application datagram. An empty cache
        // after MTU feedback must never admit a later datagram.
        first: Option<Vec<Vec<u8>>>,
        deadline: Instant,
        retry: Instant,
        backoff: Duration,
    },
    Active {
        check: Option<Instant>,
        probes: usize,
    },
}

impl State {
    fn check_open_deadline(&self, now: Instant) -> Result<(), XudpSessionError> {
        if matches!(self, Self::Opening { deadline, .. } if now >= *deadline) {
            return Err(XudpSessionError::HandoffUdpOpenTimeout);
        }
        Ok(())
    }

    fn authenticated(&mut self) {
        if !matches!(self, Self::Active { check: None, .. }) {
            *self = Self::Active {
                check: None,
                probes: 0,
            };
        }
    }

    fn deadline(&self) -> Option<Instant> {
        match self {
            Self::Opening {
                deadline, retry, ..
            } => Some((*deadline).min(*retry)),
            Self::Active { check, .. } => *check,
        }
    }
}

// Keep the original credentials and authorized endpoint across a reopen.
// No new descriptor, DNS lookup, route choice or GlobalID lease.
struct ChannelConfig {
    psk: HandoffPsk,
    public: [u8; 32],
    user: [u8; 16],
    mtu: Option<u16>,
    ipv6: bool,
    timeout: Duration,
}

impl ChannelConfig {
    fn start(
        &self,
        socket: &UdpSocket,
        now: Instant,
    ) -> Result<(ChannelEndpoint, State), XudpSessionError> {
        let mut open = Vec::new();
        let unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| XudpSessionError::HandoffUdp(UdpPacketError::TimeWindow))?
            .as_secs();
        let channel = seal_open(&self.psk, &self.public, self.user, unix, &mut open)
            .map_err(XudpSessionError::HandoffUdp)?;
        let kernel_mtu = rr_linux::socket::udp_path_mtu(socket, self.ipv6).ok();
        let prober = prober_for(self.mtu, kernel_mtu, self.ipv6, production_timers(), now);
        Ok((
            ChannelEndpoint::new(channel, prober, self.ipv6),
            State::Opening {
                open,
                first: None,
                deadline: now + self.timeout,
                retry: now,
                backoff: OPEN_RETRANSMIT,
            },
        ))
    }
}

fn sent<T>(result: io::Result<T>) -> Result<(), XudpSessionError> {
    match result {
        Ok(_) => Ok(()),
        Err(error) if transient(&error) => Ok(()),
        Err(error) => Err(XudpSessionError::Io(error)),
    }
}

// Lookahead uses recv_buf, which uplink sends never touch. A control
// packet is still sealed. A complete overflow frame is already authenticated.
enum Pending {
    Packet(io::Result<usize>),
    Frame(usize),
}

/// One XUDP association whose UDP egress lives on a Handoff LANDING.
pub struct XudpHandoffUdpAssociation<'a> {
    socket: UdpSocket,
    // Field drop order closes the channel before returning its descriptor unit.
    _socket_permit: FdPermit,
    endpoint: ChannelEndpoint,
    config: ChannelConfig,
    state: State,
    destination: Destination,
    global_lease: Option<XudpGlobalLease<'a>>,
    last_activity: Instant,
    uplink_datagrams: u64,
    downlink_datagrams: u64,
    recv_buf: Vec<u8>,
    pending: Option<Pending>,
    plain: Vec<u8>,
}

/// Try only local bind/connect failures. Once any packet could have reached
/// a peer, an association stays on that same address for its entire lifetime.
async fn connect_landing(
    candidates: impl Iterator<Item = SocketAddr>,
) -> Result<(UdpSocket, SocketAddr), XudpSessionError> {
    let mut failure = XudpSessionError::ResolveFailed;
    for landing in candidates {
        let bind = if landing.is_ipv6() {
            SocketAddr::from(([0_u16; 8], 0))
        } else {
            SocketAddr::from(([0, 0, 0, 0], 0))
        };
        match bind_dont_fragment(bind) {
            Ok(socket) => match socket.connect(landing).await {
                Ok(()) => return Ok((socket, landing)),
                Err(error) => failure = XudpSessionError::Io(error),
            },
            Err(error) => failure = XudpSessionError::Io(error),
        }
    }
    Err(failure)
}

impl<'a> XudpHandoffUdpAssociation<'a> {
    /// Opens a native UDP session toward LANDING for the authorized first
    /// destination and registers GlobalID affinity.
    pub async fn open(
        line: &HandoffLine,
        fd_budget: &FdBudget,
        destination: &Destination,
        user_id: [u8; 16],
        global_id: Option<XudpGlobalId>,
        globals: &'a XudpGlobalMap,
        now: Instant,
    ) -> Result<Self, XudpSessionError> {
        DataAddress::from(destination)
            .validate()
            .map_err(XudpSessionError::HandoffUdp)?;
        let global_lease = global_id
            .map(|id| globals.acquire(id, user_id, now))
            .transpose()?;
        let deadline = (now + line.connect_timeout()).into();
        let candidates = line
            .udp_candidates(deadline)
            .await
            .map_err(|error| match error {
                crate::server::connector::DestinationConnectError::TimedOut { .. } => {
                    XudpSessionError::HandoffUdpOpenTimeout
                }
                other => XudpSessionError::Io(other.into_io()),
            })?;
        let socket_permit = fd_budget
            .try_acquire(UNITS_OUTBOUND_SOCKET)
            .ok_or(XudpSessionError::FdBudgetExhausted)?;
        let (socket, landing) = time::timeout_at(deadline, connect_landing(candidates))
            .await
            .map_err(|_| XudpSessionError::HandoffUdpOpenTimeout)??;
        let (psk, public) = line.udp_keys();
        let config = ChannelConfig {
            psk: psk.clone(),
            public: *public,
            user: user_id,
            mtu: line.udp_mtu(),
            ipv6: landing.is_ipv6(),
            timeout: line.connect_timeout(),
        };
        let (endpoint, state) = config.start(&socket, now)?;
        let mut association = Self {
            socket,
            _socket_permit: socket_permit,
            endpoint,
            config,
            state,
            destination: destination.clone(),
            global_lease,
            last_activity: now,
            uplink_datagrams: 0,
            downlink_datagrams: 0,
            recv_buf: vec![0_u8; 65_536],
            pending: None,
            plain: Vec::new(),
        };
        association.drive_channel(Instant::now()).await?;
        Ok(association)
    }

    pub fn last_activity(&self) -> Instant {
        self.last_activity
    }

    pub fn uplink_datagrams(&self) -> u64 {
        self.uplink_datagrams
    }

    pub fn downlink_datagrams(&self) -> u64 {
        self.downlink_datagrams
    }

    /// Current packetization limit toward LANDING (tests and telemetry).
    pub fn plpmtu(&self) -> usize {
        self.endpoint.plpmtu()
    }

    /// Fragmentation, reassembly, and kernel-feedback counters.
    #[cfg(test)]
    pub(crate) fn channel_stats(&self) -> super::endpoint::EndpointStats {
        self.endpoint.stats()
    }

    /// Whether LANDING acknowledged the open.
    pub fn confirmed(&self) -> bool {
        matches!(self.state, State::Active { .. })
    }

    async fn drive_channel(&mut self, now: Instant) -> Result<(), XudpSessionError> {
        if let State::Active { check, probes } = &mut self.state {
            if check.is_none_or(|due| now < due) {
                return Ok(());
            }
            if let Some(wait) = CHECK_RETRIES.get(*probes) {
                *check = Some(now + *wait);
                *probes += 1;
                return sent(self.endpoint.check_peer(&self.socket).await);
            }
            // Retire this channel before opening a fresh one. Never transfer
            // its datagrams, keys, counters or fragments to the replacement.
            let _ = self
                .endpoint
                .send_control(&self.socket, Target::Connected, PacketType::Close)
                .await;
            (self.endpoint, self.state) = self.config.start(&self.socket, now)?;
        }
        self.state.check_open_deadline(now)?;
        if let State::Opening {
            open,
            first,
            retry,
            backoff,
            ..
        } = &mut self.state
            && now >= *retry
        {
            *retry = now + *backoff;
            *backoff = (*backoff * 2).min(MAX_OPEN_BACKOFF);
            sent(self.socket.send(open).await)?;
            if let Some(first) = first {
                self.endpoint
                    .retry_first(&self.socket, first)
                    .await
                    .map_err(XudpSessionError::Io)?;
            }
        }
        Ok(())
    }

    /// Applies one uplink XUDP packet: every destination field must carry an
    /// authorized destination from LINE routing. Addressless Keep packets
    /// retain the last authorized name or IP.
    pub async fn handle_uplink_packet(
        &mut self,
        packet: &XudpPacket,
        authorized_destination: Option<&Destination>,
        now: Instant,
    ) -> Result<(), XudpSessionError> {
        // The batch timestamp can precede asynchronous route authorization.
        // A busy uplink must respect the same bound as the receive timer.
        if !self.confirmed() {
            self.state.check_open_deadline(now.max(Instant::now()))?;
        }
        match packet.status {
            XudpSessionStatus::End | XudpSessionStatus::KeepAlive => {
                self.last_activity = now;
                return Ok(());
            }
            XudpSessionStatus::New | XudpSessionStatus::Keep => {}
        }
        if packet.destination.is_some() {
            let destination =
                authorized_destination.ok_or(XudpSessionError::UnauthorizedRewrite)?;
            if destination != &self.destination {
                DataAddress::from(destination)
                    .validate()
                    .map_err(XudpSessionError::HandoffUdp)?;
                self.destination.clone_from(destination);
            }
        } else if packet.status == XudpSessionStatus::New {
            return Err(XudpSessionError::MissingNewDestination);
        }
        if !packet.payload.is_empty() {
            let capture = match &mut self.state {
                State::Opening { first, .. } if first.is_none() => Some(first.insert(Vec::new())),
                State::Opening { .. } => None,
                State::Active { check, .. } => {
                    check.get_or_insert_with(|| now + CHECK_AFTER);
                    None
                }
            };
            sent(
                self.endpoint
                    .send_datagram(
                        &self.socket,
                        Target::Connected,
                        &self.destination,
                        &packet.payload,
                        &mut self.plain,
                        capture,
                    )
                    .await,
            )?;
            self.uplink_datagrams = self.uplink_datagrams.saturating_add(1);
        }
        self.last_activity = now;
        Ok(())
    }

    fn next_timer(&self, now: Instant) -> Instant {
        let mut deadline = self.state.deadline().unwrap_or(now + MAX_TIMER_SLEEP);
        if self.confirmed()
            && let Some(probe) = self.endpoint.next_deadline(now)
        {
            deadline = deadline.min(probe);
        }
        deadline
    }

    /// Receives LANDING packets until one whole downlink datagram is ready,
    /// then encodes it as an XUDP Keep frame naming its real source. Drives
    /// OPEN retransmission and PMTU probing while waiting.
    pub async fn recv_downlink_frame(
        &mut self,
        output: &mut Vec<u8>,
    ) -> Result<usize, XudpSessionError> {
        self.receive_frames(output, 1).await
    }

    /// The first frame can wait. Further reads are nonblocking and bounded
    /// even when none of the additional packets completes a datagram.
    pub(crate) async fn recv_downlink_batch(
        &mut self,
        output: &mut Vec<u8>,
    ) -> Result<usize, XudpSessionError> {
        self.receive_frames(output, 4).await
    }

    fn try_data(&mut self) -> Option<usize> {
        let packet = self.socket.try_recv(&mut self.recv_buf);
        if let Ok(n) = packet
            && let Ok((PacketType::Data | PacketType::Frag, ..)) = parse_header(&self.recv_buf[..n])
        {
            return Some(n);
        }
        // Leave control packets sealed for the normal receive path.
        // No await can cancel a ready batch or interrupt a probe reply.
        if !matches!(&packet, Err(e) if e.kind() == io::ErrorKind::WouldBlock) {
            self.pending = Some(Pending::Packet(packet));
        }
        None
    }

    async fn receive_frames(
        &mut self,
        output: &mut Vec<u8>,
        limit: usize,
    ) -> Result<usize, XudpSessionError> {
        let mut frames = 0;
        // Allow two wire packets per extra frame. A larger fragmented
        // datagram can finish on the next turn without holding up this one.
        let mut extra_reads = 2 * (limit - 1);
        output.clear();
        loop {
            let received = if frames == 0 {
                match self.pending.take() {
                    Some(Pending::Frame(n)) => {
                        output.extend_from_slice(&self.recv_buf[..n]);
                        return Ok(n);
                    }
                    Some(Pending::Packet(packet)) => Some(packet),
                    None => {
                        let deadline = self.next_timer(Instant::now());
                        tokio::select! {
                            received = self.socket.recv(&mut self.recv_buf) => Some(received),
                            () = time::sleep_until(deadline.into()) => None,
                        }
                    }
                }
            } else {
                if frames == limit || extra_reads == 0 || output.len() >= XUDP_MAX_PAYLOAD_LEN {
                    return Ok(output.len());
                }
                extra_reads -= 1;
                let Some(n) = self.try_data() else {
                    return Ok(output.len());
                };
                Some(Ok(n))
            };
            let now = Instant::now();
            let Some(received) = received else {
                self.drive_channel(now).await?;
                if self.confirmed() {
                    sent(
                        self.endpoint
                            .poll_probe(&self.socket, Target::Connected, now)
                            .await,
                    )?;
                }
                self.endpoint.expire(now);
                continue;
            };
            let length = match received {
                Ok(length) => length,
                Err(error) if transient(&error) => continue,
                Err(error) => return Err(XudpSessionError::Io(error)),
            };
            // A ready datagram can win the select even when the OPEN timer
            // is due. Never let a late reply confirm the channel.
            self.state.check_open_deadline(now)?;
            match self
                .endpoint
                .receive(&self.recv_buf[..length], now, &mut self.plain)
            {
                Ok(Received::ProbeReply(reply)) => {
                    self.state.authenticated();
                    let _ = send(&self.socket, Target::Connected, reply).await;
                }
                Ok(Received::Data(source, payload)) => {
                    // Any authenticated packet proves the open landed.
                    self.state.authenticated();
                    let start = output.len();
                    encode_xudp_packet(
                        &Destination::from(source),
                        payload,
                        false,
                        None,
                        true,
                        output,
                    )?;
                    self.downlink_datagrams = self.downlink_datagrams.saturating_add(1);
                    self.last_activity = now;
                    // The batch budget includes frame headers. A single legal
                    // maximum payload plus its address always travels intact.
                    if start != 0 && output.len() > XUDP_MAX_PAYLOAD_LEN {
                        let len = output.len() - start;
                        self.recv_buf[..len].copy_from_slice(&output[start..]);
                        output.truncate(start);
                        self.pending = Some(Pending::Frame(len));
                        return Ok(start);
                    }
                    frames += 1;
                }
                Ok(Received::OpenAck | Received::Handled) => {
                    self.state.authenticated();
                }
                Ok(Received::Close) => return Err(XudpSessionError::HandoffUdpClosed),
                // A reply must identify its actual IP source. Never turn a
                // LANDING-supplied name into an XUDP reply or a LINE lookup.
                Ok(Received::Domain(..)) | Err(_) => self.endpoint.note_rejected(),
            }
        }
    }

    /// Best-effort CLOSE so LANDING frees the session before its idle bound.
    pub async fn close(mut self, now: Instant) {
        let _ = self
            .endpoint
            .send_control(&self.socket, Target::Connected, PacketType::Close)
            .await;
        if let Some(lease) = self.global_lease.take() {
            lease.release(now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ready_data_cannot_confirm_an_expired_open() {
        use crate::protocol::handoff::udp::encode_data_plaintext;

        let globals = XudpGlobalMap::new();
        let (mut assoc, socket, peer, mut channel) =
            super::super::tests::manual_landing(&globals).await;

        let mut plain = Vec::new();
        let mut wire = Vec::new();
        encode_data_plaintext(socket.local_addr().unwrap(), b"late", &mut plain).unwrap();
        channel.seal(PacketType::Data, &plain, &mut wire).unwrap();

        // Queue a genuine reply and hold the Tokio timer back so the
        // receive branch wins even though the OPEN deadline has passed.
        socket.send_to(&wire, peer).await.unwrap();
        assoc.socket.readable().await.unwrap();
        time::pause();
        let State::Opening {
            deadline, retry, ..
        } = &mut assoc.state
        else {
            panic!("no response yet");
        };
        *deadline = Instant::now();
        *retry = *deadline;
        let mut out = Vec::new();
        assert!(matches!(
            assoc.recv_downlink_batch(&mut out).await,
            Err(XudpSessionError::HandoffUdpOpenTimeout)
        ));
        assert!(!assoc.confirmed());
        assert!(out.is_empty());
    }

    #[tokio::test]
    async fn local_connect_failure_can_try_the_next_resolved_peer_before_open() {
        // An IPv6 link-local address cannot be connected without a zone.
        let unusable = "[fe80::1]:12345".parse::<SocketAddr>().unwrap();
        let usable = SocketAddr::from(([127, 0, 0, 1], 12345));
        let (socket, peer) = connect_landing([unusable, usable].into_iter())
            .await
            .unwrap();
        assert_eq!(peer, usable);
        assert_eq!(socket.peer_addr().unwrap(), usable);
    }
}
