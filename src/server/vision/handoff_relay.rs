//! Vision Handoff LINE→LANDING transfer relay helpers.
//!
//! LINE hands off a TCP session over a dedicated socket or a bidirectional
//! QUIC stream. Both carry the same continuation followed by raw client bytes.
//! XUDP keeps its independent native datagram channel.

use std::time::Duration;

use tokio::net::{
    TcpStream,
    tcp::{OwnedReadHalf, OwnedWriteHalf},
};

use crate::protocol::handoff::{
    ContinuationState, HandoffError, HandoffPolicySnapshot, SessionKind,
};
use crate::protocol::reality::tls13::{TlsApplicationReader, TlsApplicationWriter};
use crate::server::handoff::{HandoffCarrier, HandoffLineError, TLS_APPLICATION_DATA};
use crate::server::xudp::XudpSessionError;
use crate::transport::{QuicStream, RelayContext, RelayDirection, RelayOutcome};

use super::VisionHandler;
use super::abort::{PendingHandoffWriter, QuicTcpPeer, SocketAbortGuard};
use super::error::VisionSessionError;
use super::handoff_resume::reunite_handoff_client;
use super::request::AcceptedVisionRequest;
use super::stats::{HandoffCompletion, VisionRelayStats};

impl VisionHandler {
    /// Transfers one session at the Vision boundary and relays both raw
    /// directions between the client and the selected Handoff carrier.
    ///
    /// The continuation carries both current traffic secrets and record
    /// sequences, any owed KeyUpdate response, the reader's read-ahead
    /// ciphertext, and the prefetched VLESS payload; afterwards this node
    /// never decrypts or frames the session again. Any failure — dial, seal,
    /// or write — leaves the abort guard armed, so the client socket is reset
    /// rather than half-closed and the session is never served locally with
    /// consumed state. A successful transfer always produces immediate
    /// downlink (an owed KeyUpdate response, otherwise the response header and
    /// opening Vision frame), while every rejection closes the connection
    /// silently; the first landing byte is therefore awaited with a bounded
    /// deadline before the relay starts, and its absence — close, stall, or
    /// non-TLS bytes — is classified as rejection while every descriptor is
    /// still open, so the armed guard resets the client socket instead of
    /// FIN-ing it and the sockets, permits, and pipes release immediately.
    /// The client halves are reunited before the probe so the abortive close
    /// is not preceded by `OwnedWriteHalf`'s shutdown-on-drop FIN.
    pub(super) async fn relay_via_handoff(
        &self,
        line: &crate::server::handoff::HandoffLine,
        client_reader: TlsApplicationReader<OwnedReadHalf>,
        client_writer: TlsApplicationWriter<OwnedWriteHalf>,
        request: AcceptedVisionRequest,
        client_random: [u8; 32],
        inbound_tag: &str,
    ) -> Result<VisionRelayStats, VisionSessionError> {
        let AcceptedVisionRequest::Tcp {
            user_id,
            destination,
            buffer,
            prefetched,
        } = request
        else {
            return Err(VisionSessionError::Xudp(XudpSessionError::Outbound(
                crate::server::xudp::XudpOutboundUnsupported::Handoff,
            )));
        };
        let (pending, client_read_half, client_records) = client_reader.into_handoff_parts();
        let (client_write_half, server_records, key_update_response_pending) =
            client_writer.into_handoff_parts();
        let client_writer = PendingHandoffWriter::new(client_write_half);
        let ((transferred, workload), server_sequence) = {
            let (suite, client_traffic_secret, client_sequence) = client_records
                .into_exported_state()
                .map_err(|_| HandoffLineError::Transfer(HandoffError::State))
                .map_err(VisionSessionError::HandoffLine)?
                .into_parts();
            let (_suite, server_traffic_secret, server_sequence) = server_records
                .into_exported_state()
                .map_err(|_| HandoffLineError::Transfer(HandoffError::State))
                .map_err(VisionSessionError::HandoffLine)?
                .into_parts();
            let prefetched = buffer.get(prefetched).unwrap_or_default().to_vec();
            let policy = HandoffPolicySnapshot::tcp_placeholder(destination.clone());
            let state = ContinuationState::new(
                suite,
                client_traffic_secret,
                client_sequence,
                server_traffic_secret,
                server_sequence,
                key_update_response_pending,
                SessionKind::Tcp,
                *user_id.as_bytes(),
                inbound_tag,
                destination,
                pending,
                prefetched,
                policy,
            )
            .map_err(HandoffLineError::Transfer)
            .map_err(VisionSessionError::HandoffLine)?;
            let transferred = line
                .transfer_carrier(self.relay.fd_budget(), &state, client_random)
                .await
                .map_err(VisionSessionError::HandoffLine)?;
            // The sealed continuation is on the wire; its generation secrets
            // must not live across the first-byte probe and session relay.
            drop(state);
            (transferred, server_sequence)
        };
        let client_write_half = client_writer.release();
        let (outcome, handoff) = match transferred {
            HandoffCarrier::Tcp(stream, permit) => {
                // The socket closes before its descriptor permit is released.
                let _permit = permit;
                let outcome = self
                    .relay_handoff_tcp(
                        client_read_half,
                        client_write_half,
                        stream,
                        line.first_byte_timeout(),
                    )
                    .await?;
                (outcome, HandoffCompletion::Tcp(server_sequence))
            }
            HandoffCarrier::Quic(stream) => {
                let client = client_read_half
                    .reunite(client_write_half)
                    .map_err(|_| VisionSessionError::HandoffLine(HandoffLineError::Reunite))?;
                let outcome = self
                    .relay_handoff_quic(client, stream, line.first_byte_timeout())
                    .await
                    .map_err(VisionSessionError::HandoffLine)?;
                (outcome, HandoffCompletion::Quic(server_sequence))
            }
        };
        // Backstop for the first-byte probe above: a completed relay that
        // moved zero downlink bytes still reads as a rejection.
        if outcome.outbound_to_inbound() == 0 {
            return Err(VisionSessionError::HandoffLine(
                HandoffLineError::LandingRejected,
            ));
        }
        line.relay_completed(
            self.relay.fd_budget(),
            workload,
            matches!(handoff, HandoffCompletion::Quic(_)),
            outcome.inbound_to_outbound(),
            outcome.outbound_to_inbound(),
        );
        // The counts are raw ciphertext bytes moved by the relay, matching how
        // the Direct transition counts its raw phase.
        Ok(VisionRelayStats {
            uplink_bytes: outcome.inbound_to_outbound(),
            downlink_bytes: outcome.outbound_to_inbound(),
            relay_backend: Some(outcome.backend()),
            handoff: Some(handoff),
            pipe_capacity_downgraded: outcome.pipe_downgrade().is_some(),
            ..VisionRelayStats::default()
        })
    }

    async fn relay_handoff_tcp(
        &self,
        client_read_half: OwnedReadHalf,
        client_write_half: OwnedWriteHalf,
        handoff_stream: TcpStream,
        first_byte_timeout: Duration,
    ) -> Result<RelayOutcome, VisionSessionError> {
        // Reuniting consumes both client halves, so the landing descriptor —
        // which now exists and would otherwise leak a FIN — carries its own
        // guard across the only fallible step between the two phases.
        let client_stream =
            reunite_handoff_client(client_read_half, client_write_half, &handoff_stream)?;
        // Classify the silent protocol's only failure signal before any socket
        // moves into the relay: no TLS downlink byte within the configured
        // first-byte deadline means rejection. Both guards borrow their
        // sockets, so a rejection — or a cancellation inside the probe — resets
        // descriptors that are provably still open (SO_LINGER {on,0}); they
        // close as whole streams right after, delivering RST — never FIN — and
        // the session's descriptors, permits, and pipes are not held until the
        // idle timeout.
        let landed = {
            let mut landing_abort = SocketAbortGuard::new(&handoff_stream);
            let mut client_abort = SocketAbortGuard::new(&client_stream);
            let landed =
                crate::server::handoff::first_downlink_landed(&handoff_stream, first_byte_timeout)
                    .await;
            if landed {
                // Ownership passes to the relay below, which owns abort
                // semantics for both sockets from here on.
                client_abort.disarm();
                landing_abort.disarm();
            }
            landed
        };
        if !landed {
            return Err(VisionSessionError::HandoffLine(
                HandoffLineError::LandingRejected,
            ));
        }
        // The relay consumes both sockets: it aborts them itself on a
        // mid-transfer error, and on every return their descriptors are
        // already closed. No guard is armed here, so nothing can fire on what
        // another connection may have recycled those descriptor numbers into.
        let result = self
            .relay
            .relay_owned(
                client_stream,
                handoff_stream,
                // Both sockets carry the session's TLS records, whose own
                // close semantics LANDING and the client enforce; a teardown
                // reset from either side ends its direction like an EOF.
                RelayContext::owned()
                    .with_write_stall(self.io_timeout)
                    .with_source_reset_as_eof(),
            )
            .await;
        result
            .map_err(HandoffLineError::Relay)
            .map_err(VisionSessionError::HandoffLine)
    }

    pub(super) async fn relay_handoff_quic(
        &self,
        client: TcpStream,
        mut stream: QuicStream,
        first_byte_timeout: Duration,
    ) -> Result<RelayOutcome, HandoffLineError> {
        let mut client = QuicTcpPeer::new(client);
        // Quinn has no peek. Take one ordered, bounded chunk and include all
        // of it in the downlink and its ledger, including the type octet.
        let (recv, _) = stream.halves();
        let first = match tokio::time::timeout(
            first_byte_timeout,
            recv.read_chunk(crate::protocol::reality::tls13::MAX_PLAINTEXT_LEN, true),
        )
        .await
        {
            Ok(Ok(Some(chunk))) if chunk.bytes.first() == Some(&TLS_APPLICATION_DATA) => chunk,
            _ => return Err(HandoffLineError::LandingRejected),
        };
        let outcome = self
            .relay
            .relay_quic(&mut client.socket, &mut stream, first, self.io_timeout)
            .await
            .map_err(HandoffLineError::Relay)?;
        stream.record_downlink(outcome.outbound_to_inbound());
        stream
            .complete(RelayDirection::Uplink, self.io_timeout)
            .await
            .map_err(HandoffLineError::Relay)?;
        client.complete();
        Ok(outcome)
    }
}
