//! LINE authorizes each XUDP destination and owns the Vision-framed association.

use std::{net::IpAddr, ops::Range, sync::Arc, time::Instant};

use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

use crate::io_activity::SessionActivity;
use crate::protocol::reality::tls13::{
    TlsApplicationIoError, TlsApplicationReader, TlsApplicationWriter,
};
use crate::protocol::vless::{
    Address, Destination, UserId, VERSION, VisionCommand, VisionDecoder, VisionEncoder, VisionMode,
    XudpPacket,
};
use crate::server::handoff::udp::XudpHandoffUdpAssociation;
use crate::server::outbound::SessionOutboundOutcome;
use crate::server::xudp::{
    XUDP_ASSOCIATION_IDLE, XudpDirectAssociation, XudpEgressCapability, XudpNxrAssociation,
    XudpSessionError, authorize_xudp_egress, drain_xudp_frames, process_xudp_global_map,
    require_xudp_packet_capability,
};

use super::VisionHandler;
use super::error::VisionSessionError;
use super::stats::VisionRelayStats;

/// Picks the address XUDP egress uses for a resolved domain.
///
/// Direct egress keeps the resolver order of the LINE host but skips
/// addresses this host has no route to: `getaddrinfo` lists AAAA first on a
/// host with any global IPv6 address even when IPv6 egress is unusable, so
/// the first answer alone can name a family the host cannot send. NXR and
/// Handoff egress happens on LANDING, whose address families LINE cannot
/// observe, so an IPv4 address is preferred when one exists (an IPv6-first
/// answer would otherwise strand IPv4-only LANDING hosts).
pub(super) fn preferred_udp_egress_ip(
    capability: XudpEgressCapability,
    ips: &[IpAddr],
    routable: impl Fn(IpAddr) -> bool,
) -> Option<IpAddr> {
    match capability {
        XudpEgressCapability::Direct => {
            let mixed = ips.iter().any(IpAddr::is_ipv4) && ips.iter().any(IpAddr::is_ipv6);
            if mixed {
                ips.iter()
                    .copied()
                    .find(|ip| routable(*ip))
                    .or_else(|| ips.first().copied())
            } else {
                ips.first().copied()
            }
        }
        XudpEgressCapability::Nxr | XudpEgressCapability::Handoff => ips
            .iter()
            .copied()
            .find(IpAddr::is_ipv4)
            .or_else(|| ips.first().copied()),
    }
}

impl VisionHandler {
    /// Authorize an XUDP New/Keep destination: canonical routing, DNS, egress class.
    ///
    /// Keep rewrites MUST call this again; a prior decision must not be inherited
    /// when the new destination routes to Block or another outbound. Returns a
    /// distinct [`XudpEgressCapability`] (Direct / NXR / Handoff), the resolved
    /// destination, and the outbound tag — never remaps NXR/Handoff to Direct
    /// (ADR 0060).
    pub(crate) async fn authorize_xudp_destination(
        &self,
        user_id: UserId,
        inbound_tag: &str,
        dest: &Destination,
    ) -> Result<(XudpEgressCapability, Destination, String), VisionSessionError> {
        let route = self
            .routing
            .select_with_dns(
                user_id,
                inbound_tag,
                dest,
                self.dns_strategy,
                self.dns_timeout,
            )
            .await
            .map_err(VisionSessionError::Route)?;
        let outbound_tag = route.decision().outbound().to_owned();
        let capability = authorize_xudp_egress(self.outbounds.xudp_route_class(&outbound_tag))
            .map_err(|error| VisionSessionError::Xudp(XudpSessionError::Outbound(error)))?;
        let late_resolved;
        let resolved_ips =
            if route.resolved_ips().is_empty() && matches!(dest.address(), Address::Domain(_)) {
                late_resolved = self
                    .routing
                    .resolve_udp_egress(dest, self.dns_timeout)
                    .await
                    .map_err(VisionSessionError::Route)?;
                late_resolved.as_slice()
            } else {
                route.resolved_ips()
            };
        let resolved = if let Some(ip) = preferred_udp_egress_ip(capability, resolved_ips, |ip| {
            crate::server::xudp::udp_route_available(ip, self.relay.fd_budget())
        }) {
            Destination::from(std::net::SocketAddr::new(ip, dest.port()))
        } else {
            dest.clone()
        };
        Ok((capability, resolved, outbound_tag))
    }

    /// Serves one REALITY-authenticated Vision **XUDP** (Mux) session.
    ///
    /// XUDP frames ride inside Vision padding. Routing may authorize Direct,
    /// NXR (ADR 0060 framed TCP carrier), or Handoff, whose datagrams travel
    /// over the native LINE→LANDING UDP channel (ADR 0069). LINE keeps TLS,
    /// Vision, and XUDP ownership for every XUDP session and authorizes each
    /// destination itself; TCP Handoff transfer is unaffected.
    /// Keep rewrites re-authorize; capability changes and Block fail closed
    /// with zero landward packets (no silent Direct fallback).
    #[allow(
        clippy::too_many_arguments,
        reason = "explicit XUDP session boundary fields"
    )]
    pub(super) async fn handle_xudp(
        &self,
        mut client_reader: TlsApplicationReader<OwnedReadHalf>,
        mut client_writer: TlsApplicationWriter<OwnedWriteHalf>,
        inbound_tag: &str,
        user_id: UserId,
        request_buffer: Vec<u8>,
        prefetched: Range<usize>,
    ) -> Result<VisionRelayStats, VisionSessionError> {
        let activity = Arc::new(SessionActivity::default());
        client_writer.set_activity(Arc::clone(&activity));

        let mut decoder = VisionDecoder::new(user_id);
        let mut encoder = VisionEncoder::new(user_id).map_err(VisionSessionError::VisionEncode)?;

        let mut vision_plaintext = Vec::new();
        if let Some(initial) = request_buffer.get(prefetched)
            && !initial.is_empty()
        {
            let mode = decoder
                .decode_append(initial, &mut vision_plaintext)
                .map_err(VisionSessionError::VisionDecode)?;
            if mode == VisionMode::Direct {
                return Err(VisionSessionError::Xudp(
                    XudpSessionError::UnexpectedVisionDirect,
                ));
            }
        }
        drop(request_buffer);

        let mut packets = loop {
            let batch =
                drain_xudp_frames(&mut vision_plaintext).map_err(VisionSessionError::Xudp)?;
            if !batch.is_empty() {
                break batch;
            }
            let record = client_reader
                .read_application(self.request_timeout)
                .await
                .map_err(VisionSessionError::Tls)?;
            if record.is_empty() {
                continue;
            }
            let mode = decoder
                .decode_append(record.plaintext(), &mut vision_plaintext)
                .map_err(VisionSessionError::VisionDecode)?;
            if mode == VisionMode::Direct {
                return Err(VisionSessionError::Xudp(
                    XudpSessionError::UnexpectedVisionDirect,
                ));
            }
        };
        let packet = &packets[0];
        let dest = packet.destination.as_ref().ok_or(VisionSessionError::Xudp(
            XudpSessionError::MissingNewDestination,
        ))?;
        let (capability, bind_dest, outbound_tag) = self
            .authorize_xudp_destination(user_id, inbound_tag, dest)
            .await?;

        // The Vision preamble follows authorization and precedes the landward open.
        let response_header = [VERSION, 0];
        let preamble = encoder
            .plan(0, VisionCommand::Continue, true)
            .map_err(VisionSessionError::VisionEncode)?;
        let preamble_len = response_header
            .len()
            .checked_add(preamble.wire_len())
            .ok_or(VisionSessionError::AllocationFailed)?;
        client_writer
            .write_assembled(
                preamble_len,
                |destination| {
                    let Some((header, frame)) =
                        destination.split_at_mut_checked(response_header.len())
                    else {
                        return;
                    };
                    header.copy_from_slice(&response_header);
                    encoder.assemble(&preamble, &[], frame);
                },
                self.io_timeout,
            )
            .await
            .map_err(VisionSessionError::Tls)?;
        encoder.commit(&preamble);
        let globals = process_xudp_global_map();
        let now = Instant::now();
        let mut assoc = match capability {
            XudpEgressCapability::Direct => XudpLandwardAssociation::Direct(
                XudpDirectAssociation::open(
                    &bind_dest,
                    packet.global_id,
                    *user_id.as_bytes(),
                    globals,
                    self.relay.fd_budget(),
                    now,
                    None,
                )
                .await
                .map_err(VisionSessionError::Xudp)?,
                vec![0_u8; 64 * 1024],
            ),
            XudpEgressCapability::Nxr => XudpLandwardAssociation::Nxr(
                XudpNxrAssociation::open(
                    &self.outbounds,
                    &outbound_tag,
                    &bind_dest,
                    *user_id.as_bytes(),
                    packet.global_id,
                    globals,
                    now,
                )
                .await
                .map_err(VisionSessionError::Xudp)?,
            ),
            XudpEgressCapability::Handoff => {
                let outcome = self
                    .outbounds
                    .connect_session_resolved(&outbound_tag, &bind_dest, &[])
                    .await
                    .map_err(VisionSessionError::Outbound)?;
                let SessionOutboundOutcome::Handoff(line) = outcome else {
                    return Err(VisionSessionError::Xudp(XudpSessionError::Outbound(
                        crate::server::xudp::XudpOutboundUnsupported::Handoff,
                    )));
                };
                XudpLandwardAssociation::Handoff(Box::new(
                    XudpHandoffUdpAssociation::open(
                        &line,
                        self.relay.fd_budget(),
                        &bind_dest,
                        *user_id.as_bytes(),
                        packet.global_id,
                        globals,
                        now,
                    )
                    .await
                    .map_err(VisionSessionError::Xudp)?,
                ))
            }
        };

        // Only the opening packet has already been authorized. Every later
        // destination, even in that same batch, must match the bound outbound.
        let mut first_destination = Some(bind_dest);
        let mut uplink_bytes = 0_u64;
        let mut downlink_bytes = 0_u64;
        let mut downlink_frame = Vec::new();
        let idle = XUDP_ASSOCIATION_IDLE;

        // Keep one close path for both opening-batch and later errors.
        let outcome: Result<(), VisionSessionError> = async {
            loop {
                if !packets.is_empty() {
                    let now = Instant::now();
                    for packet in std::mem::take(&mut packets) {
                        let resolved = if let Some(first) = first_destination.take() {
                            Some(first)
                        } else if let Some(dest) = packet.destination.as_ref() {
                            let (capability, resolved, tag) = self
                                .authorize_xudp_destination(user_id, inbound_tag, dest)
                                .await?;
                            require_xudp_packet_capability(
                                (capability, &tag),
                                (assoc.capability(), &outbound_tag),
                            )
                            .map_err(VisionSessionError::Xudp)?;
                            Some(resolved)
                        } else {
                            None
                        };
                        assoc
                            .handle_uplink_packet(&packet, resolved.as_ref(), now)
                            .await
                            .map_err(VisionSessionError::Xudp)?;
                        uplink_bytes = uplink_bytes.saturating_add(packet.payload.len() as u64);
                    }
                }
                // Handoff receives OPEN_ACK and drives timers on downlink.
                // A continuously readable uplink must give that branch a turn.
                tokio::select! {
                    record = client_reader.read_application(self.io_timeout) => {
                        match record {
                            Ok(record) => {
                                if record.is_empty() {
                                    continue;
                                }
                                let mode = decoder
                                    .decode_append(record.plaintext(), &mut vision_plaintext)
                                    .map_err(VisionSessionError::VisionDecode)?;
                                if mode == VisionMode::Direct {
                                    break;
                                }
                                packets = drain_xudp_frames(&mut vision_plaintext)
                                    .map_err(VisionSessionError::Xudp)?;
                                activity.progress();
                            }
                            Err(TlsApplicationIoError::PeerAlert { description: 0, .. }) => break,
                            Err(error) => return Err(VisionSessionError::Tls(error)),
                        }
                    }
                    recv = assoc.recv_downlink_frame(&mut downlink_frame, Instant::now()) => {
                        recv.map_err(VisionSessionError::Xudp)?;
                        let plan = encoder
                            .plan(downlink_frame.len(), VisionCommand::Continue, false)
                            .map_err(VisionSessionError::VisionEncode)?;
                        client_writer
                            .write_assembled(
                                plan.wire_len(),
                                |out| encoder.assemble(&plan, &downlink_frame, out),
                                self.io_timeout,
                            )
                            .await
                            .map_err(VisionSessionError::Tls)?;
                        encoder.commit(&plan);
                        downlink_bytes =
                            downlink_bytes.saturating_add(downlink_frame.len() as u64);
                        activity.progress();
                    }
                    () = activity.expired(idle) => {
                        break;
                    }
                }
            }
            Ok(())
        }
        .await;

        assoc.close(Instant::now()).await;
        outcome?;
        let _ = client_writer.shutdown(self.io_timeout).await;
        Ok(VisionRelayStats {
            uplink_bytes,
            downlink_bytes,
            ..VisionRelayStats::default()
        })
    }
}

/// Landward owner for one XUDP association: Direct local UDP, the NXR
/// framed TCP carrier, or the native Handoff UDP channel.
enum XudpLandwardAssociation<'a> {
    Direct(XudpDirectAssociation<'a>, Vec<u8>),
    Nxr(XudpNxrAssociation<'a>),
    /// Boxed: the channel endpoint (keys, prober, reassembly) is large.
    Handoff(Box<XudpHandoffUdpAssociation<'a>>),
}

impl XudpLandwardAssociation<'_> {
    const fn capability(&self) -> XudpEgressCapability {
        match self {
            Self::Direct(..) => XudpEgressCapability::Direct,
            Self::Nxr(_) => XudpEgressCapability::Nxr,
            Self::Handoff(_) => XudpEgressCapability::Handoff,
        }
    }

    async fn handle_uplink_packet(
        &mut self,
        packet: &XudpPacket,
        authorized_destination: Option<&Destination>,
        now: Instant,
    ) -> Result<(), XudpSessionError> {
        match self {
            Self::Direct(assoc, _) => {
                assoc
                    .handle_uplink_packet(packet, authorized_destination, now)
                    .await
            }
            Self::Nxr(assoc) => {
                assoc
                    .handle_uplink_packet(packet, authorized_destination, now)
                    .await
            }
            Self::Handoff(assoc) => {
                assoc
                    .handle_uplink_packet(packet, authorized_destination, now)
                    .await
            }
        }
    }

    async fn recv_downlink_frame(
        &mut self,
        output: &mut Vec<u8>,
        now: Instant,
    ) -> Result<usize, XudpSessionError> {
        match self {
            Self::Direct(assoc, buf) => assoc.recv_downlink_frame(buf, output, now).await,
            Self::Nxr(assoc) => assoc.recv_downlink_frame(output, now).await,
            Self::Handoff(assoc) => assoc.recv_downlink_batch(output).await,
        }
    }

    async fn close(self, now: Instant) {
        match self {
            Self::Direct(assoc, _) => assoc.close(now),
            Self::Nxr(assoc) => assoc.close(now).await,
            Self::Handoff(assoc) => (*assoc).close(now).await,
        }
    }
}
