//! LANDING side of an authenticated NXR UDP association: framed datagrams
//! on the NXR TCP stream, one UDP socket per active address family.

use std::{io, net::SocketAddr, time::Duration};

use tokio::{
    io::{AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
};

use crate::{
    protocol::{
        nxr_udp::{
            DIR_LANDING_TO_LINE, DIR_LINE_TO_LANDING, FRAME_TYPE_CLOSE, FRAME_TYPE_DATAGRAM,
            NXR_UDP_MAX_PAYLOAD, NxrUdpError, NxrUdpSeq, NxrUdpSessionKey, encode_frame,
            next_frame,
        },
        vless::{Address, Destination},
    },
    server::xudp::{UdpEgressSocket, egress_bind_address, recv_either},
    transport::relay::RelayStats,
};

use super::{NxrLandingError, NxrLandingHandler};

/// A TCP write or an atomic UDP send. Poll I/O first and construct the
/// stack-pinned timer only when the socket actually blocks.
async fn nxr_udp_write_step(
    operation: impl Future<Output = io::Result<usize>>,
    stall: Duration,
) -> io::Result<usize> {
    tokio::select! {
        biased;
        result = operation => result,
        () = async { tokio::time::sleep(stall).await } => Err(io::ErrorKind::TimedOut.into()),
    }
}

/// Each successful partial write renews the stall bound (ADR 0030).
/// An error or cancellation invalidates the carrier, even mid-frame.
pub(crate) async fn write_nxr_udp_frame(
    stream: &mut (impl AsyncWrite + Unpin),
    mut frame: &[u8],
    stall: Duration,
) -> io::Result<()> {
    while !frame.is_empty() {
        let written = nxr_udp_write_step(stream.write(frame), stall).await?;
        if written == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        frame = &frame[written..];
    }
    Ok(())
}

impl NxrLandingHandler {
    /// Resolve only authenticated OPEN and rewrite fields. An omitted field
    /// reuses the address selected on this LANDING for the last such field.
    async fn udp_destination(
        &self,
        destination: Destination,
    ) -> Result<SocketAddr, NxrLandingError> {
        match destination.address() {
            Address::Ipv4(addr) => Ok(SocketAddr::from((*addr, destination.port()))),
            Address::Ipv6(addr) => Ok(SocketAddr::from((*addr, destination.port()))),
            Address::Domain(_) => self
                .connector
                .resolve_udp_destination(&destination, self.relay.fd_budget())
                .await
                .map(|(address, _)| address)
                .map_err(NxrLandingError::from),
        }
    }

    /// Authenticated NXR UDP association: framed datagrams on `inbound`, UDP
    /// sockets owned here. Destination changes are accepted only when covered
    /// by the session MAC (LINE is routing authority).
    pub(super) async fn handle_udp_association(
        &self,
        mut inbound: TcpStream,
        initial_destination: Destination,
        session: NxrUdpSessionKey,
    ) -> Result<RelayStats, NxrLandingError> {
        let mut current = self.udp_destination(initial_destination).await?;
        // Keep the accepted local address for its own family. A DNS answer
        // or rewrite may require the other family, independently of TCP.
        let local = inbound
            .local_addr()
            .map_err(NxrLandingError::UdpIo)?
            .ip()
            .to_canonical();
        let mut v4: Option<UdpEgressSocket> = None;
        let mut v6: Option<UdpEgressSocket> = None;

        let mut inbound_buf = Vec::new();
        let mut udp_buf = vec![0_u8; 64 * 1024];
        let mut frame_out = Vec::new();
        let mut seq_in = NxrUdpSeq::new();
        let mut seq_out = NxrUdpSeq::new();
        let mut uplink = 0_u64;
        let mut downlink = 0_u64;
        let idle = Duration::from_secs(60);

        loop {
            tokio::select! {
                biased;
                read = inbound.read_buf(&mut inbound_buf) => {
                    let n = read.map_err(NxrLandingError::Read)?;
                    if n == 0 {
                        break;
                    }
                    if inbound_buf.len() > MAX_FRAME_BUFFER {
                        return Err(NxrLandingError::UdpProtocol(NxrUdpError::Length));
                    }
                    // Frames borrow `inbound_buf`; consumed bytes are
                    // compacted once per read, not once per frame.
                    let mut consumed = 0;
                    while let Some((frame, len)) = next_frame(
                        &inbound_buf[consumed..],
                        &session,
                        DIR_LINE_TO_LANDING,
                    )
                    .map_err(NxrLandingError::UdpProtocol)?
                    {
                        consumed += len;
                        seq_in.accept_in(frame.seq).map_err(NxrLandingError::UdpProtocol)?;
                        if frame.frame_type == FRAME_TYPE_CLOSE {
                            return Ok(RelayStats::new(uplink, downlink));
                        }
                        if frame.frame_type != FRAME_TYPE_DATAGRAM {
                            return Err(NxrLandingError::UdpProtocol(NxrUdpError::FrameType));
                        }
                        if frame.payload.len() > NXR_UDP_MAX_PAYLOAD {
                            return Err(NxrLandingError::UdpProtocol(NxrUdpError::Payload));
                        }
                        if let Some(dest) = frame.destination {
                            // A failed rewrite closes this carrier. Subsequent
                            // frames must never use the previous destination.
                            current = self.udp_destination(dest).await?;
                        }
                        if !frame.payload.is_empty() {
                            let slot = if current.is_ipv6() { &mut v6 } else { &mut v4 };
                            let udp = match slot {
                                Some(bound) => bound,
                                None => {
                                    let bind = egress_bind_address(Some(local), current.is_ipv6());
                                    let bound = UdpEgressSocket::try_bind(bind, self.relay.fd_budget())
                                        .await
                                        .map_err(NxrLandingError::UdpIo)?
                                        .ok_or(NxrLandingError::DescriptorBudget)?;
                                    slot.insert(bound)
                                }
                            };
                            nxr_udp_write_step(udp.socket.send_to(frame.payload, current), self.write_stall)
                                .await
                                .map_err(NxrLandingError::UdpIo)?;
                            uplink = uplink.saturating_add(frame.payload.len() as u64);
                        }
                    }
                    inbound_buf.drain(..consumed);
                }
                recv = recv_either(
                    v4.as_ref().map(|bound| &bound.socket),
                    v6.as_ref().map(|bound| &bound.socket),
                    &mut udp_buf,
                ) => {
                    let (n, from) = recv.map_err(NxrLandingError::UdpIo)?;
                    let source = Destination::from(from);
                    if n > NXR_UDP_MAX_PAYLOAD {
                        return Err(NxrLandingError::UdpProtocol(NxrUdpError::Payload));
                    }
                    let payload = &udp_buf[..n];
                    let seq = seq_out.next_out().map_err(NxrLandingError::UdpProtocol)?;
                    encode_frame(
                        &session,
                        DIR_LANDING_TO_LINE,
                        FRAME_TYPE_DATAGRAM,
                        seq,
                        Some(&source),
                        payload,
                        &mut frame_out,
                    )
                    .map_err(NxrLandingError::UdpProtocol)?;
                    write_nxr_udp_frame(&mut inbound, &frame_out, self.write_stall)
                        .await
                        .map_err(NxrLandingError::UdpIo)?;
                    downlink = downlink.saturating_add(payload.len() as u64);
                }
                () = tokio::time::sleep(idle) => {
                    break;
                }
            }
        }
        Ok(RelayStats::new(uplink, downlink))
    }
}

/// Bound on unreassembled TCP buffer bytes for NXR UDP framing.
const MAX_FRAME_BUFFER: usize = 256 * 1024;

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{io::duplex, time};

    #[test]
    fn nxr_udp_ready_write_requires_no_timer_or_allocation() {
        use futures_util::FutureExt;

        // No Tokio runtime is installed here. Constructing a timer would panic.
        let mut sink = tokio::io::sink();
        let measured = allocation_counter::measure(|| {
            write_nxr_udp_frame(&mut sink, b"ready", Duration::from_secs(5))
                .now_or_never()
                .expect("ready write")
                .unwrap();
        });
        assert_eq!(measured.count_total, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn nxr_udp_partial_progress_renews_the_stall_deadline_without_replay() {
        let stall = Duration::from_secs(5);
        let (mut sender, mut receiver) = duplex(1);
        let started = time::Instant::now();
        tokio::try_join!(write_nxr_udp_frame(&mut sender, b"abcd", stall), async {
            for &byte in b"abcd" {
                time::sleep(Duration::from_secs(4)).await;
                assert_eq!(receiver.read_u8().await?, byte);
            }
            Ok(())
        })
        .unwrap();
        assert!(started.elapsed() > stall);
    }

    #[tokio::test(start_paused = true)]
    async fn nxr_udp_stalled_partial_frame_and_atomic_send_are_bounded() {
        let stall = Duration::from_secs(5);
        let (mut sender, mut receiver) = duplex(1);
        let started = time::Instant::now();
        let error = time::timeout(stall * 2, write_nxr_udp_frame(&mut sender, b"ab", stall))
            .await
            .expect("stalled TCP write")
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert!(started.elapsed() >= stall);
        drop(sender);
        let mut received = Vec::new();
        receiver.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"a");

        let error = time::timeout(stall * 2, nxr_udp_write_step(std::future::pending(), stall))
            .await
            .expect("stalled UDP send")
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert!(started.elapsed() >= stall * 2);
    }
}
