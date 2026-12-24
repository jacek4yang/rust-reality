//! LANDING Vision over one QUIC bidirectional stream.
//!
//! The standard framed loops operate on borrowed halves. The QUIC owner and
//! the TCP destination remain whole until both directions finish, so every
//! cancellation or failure can still reset both transports.

use std::{sync::Arc, time::Duration};

use rr_session::{Direction, DirectionState, RawDecision, RawRelayTransition};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    time::Instant,
};

use crate::{
    io_activity::SessionActivity,
    protocol::{
        reality::tls13::{IdleDeadline, TlsApplicationReader, TlsApplicationWriter},
        vless::UserId,
    },
    server::direct::DirectHandoff,
    transport::{RelayBackend, RelayDirection, TcpRelay},
};

use super::{
    NestedRecordReader, VisionRelayStats, VisionSessionError,
    abort::QuicTcpPeer,
    framing::length_u64,
    idle_failure,
    relay::{SessionContext, join_directions, settle},
    relay_downlink::{DownlinkStep, relay_downlink_framed},
    relay_uplink::{UplinkStep, relay_uplink_framed},
    stats::{DirectionStats, session_stats},
};

pub(crate) async fn run_quic_resumed_session(
    mut client_reader: TlsApplicationReader<&mut quinn::RecvStream>,
    mut client_writer: TlsApplicationWriter<&mut quinn::SendStream>,
    destination: TcpStream,
    user_id: UserId,
    prefetched: Vec<u8>,
    relay: &TcpRelay,
    timeout: Duration,
) -> Result<VisionRelayStats, VisionSessionError> {
    let mut peer = QuicTcpPeer::new(destination);
    let (reader, mut writer) = peer.socket.split();
    let handoff = DirectHandoff::new();
    let activity = Arc::new(SessionActivity::default());
    let context = SessionContext {
        activity: &activity,
        timeout,
        handoff: &handoff,
        relay,
    };
    client_reader.set_activity(Arc::clone(&activity));
    client_writer.set_activity(Arc::clone(&activity));
    let uplink = async {
        let range = 0..prefetched.len();
        match relay_uplink_framed(
            &mut client_reader,
            &mut writer,
            user_id,
            prefetched,
            range,
            &context,
        )
        .await?
        {
            UplinkStep::Framed(stats) => Ok(stats),
            UplinkStep::Direct { bytes } => {
                let (pending, raw) = client_reader.into_inner_with_pending();
                direct(&context, Direction::Uplink, raw, writer, pending, bytes).await
            }
        }
    };
    let downlink = async {
        let mut nested = NestedRecordReader::new(reader);
        nested.idle.set_activity(Arc::clone(&activity));
        let response = [crate::protocol::vless::VERSION, 0];
        match relay_downlink_framed(
            &mut nested,
            &mut client_writer,
            user_id,
            &response,
            &context,
        )
        .await?
        {
            DownlinkStep::Framed(stats) => Ok(stats),
            DownlinkStep::Direct { bytes } => {
                let (pending, raw) = nested.into_inner_with_pending();
                direct(
                    &context,
                    Direction::Downlink,
                    raw,
                    client_writer.into_inner(),
                    pending,
                    bytes,
                )
                .await
            }
        }
    };
    let (up, down) = join_directions(uplink, downlink, &activity).await?;
    peer.complete();
    Ok(session_stats(up, down))
}

/// A QUIC stream cannot contribute a socket to a splice pair. Commit the
/// independent raw grant only after draining all read-ahead in wire order.
async fn direct(
    context: &SessionContext<'_>,
    direction: Direction,
    source: impl AsyncRead + Unpin,
    mut destination: impl AsyncWrite + Unpin,
    pending: Vec<u8>,
    bytes: u64,
) -> Result<DirectionStats, VisionSessionError> {
    let started = Instant::now();
    let handoff = context.handoff;
    handoff
        .advance(direction, DirectionState::DirectPending)
        .map_err(VisionSessionError::DirectTransition)?;
    if !pending.is_empty() {
        let mut idle = IdleDeadline::new();
        idle.set_activity(Arc::clone(context.activity));
        idle.reset(context.timeout).map_err(idle_failure)?;
        idle.write_all(&mut destination, &pending)
            .await
            .map_err(idle_failure)?;
    }
    let total = bytes.saturating_add(length_u64(pending.len()));
    drop(pending);
    handoff
        .advance(direction, DirectionState::RawReady)
        .map_err(VisionSessionError::DirectTransition)?;
    let transition = RawRelayTransition::plan_directional(direction, handoff.state(direction))
        .map_err(VisionSessionError::DirectTransition)?;
    handoff
        .advance(direction, transition.next_state())
        .map_err(VisionSessionError::DirectTransition)?;
    let grant = transition.into_grant();
    let relay_direction = match (grant.direction(), grant.into_decision()) {
        (Direction::Uplink, RawDecision::Directional) => RelayDirection::Uplink,
        (Direction::Downlink, RawDecision::Directional) => RelayDirection::Downlink,
        (_, RawDecision::Pair) => unreachable!("directional grant cannot pair"),
    };
    let delay = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    let result = context
        .relay
        .relay_buffered_direction(
            source,
            destination,
            relay_direction,
            Arc::clone(context.activity),
            context.timeout,
        )
        .await;
    match result {
        Ok(raw) => {
            settle(handoff, direction, DirectionState::Closed);
            Ok(DirectionStats::direct(
                total.saturating_add(raw),
                None,
                Some(RelayBackend::Buffered),
                bytes,
                delay,
                false,
            ))
        }
        Err(error) => {
            settle(handoff, direction, DirectionState::Failed);
            Err(VisionSessionError::Relay(error))
        }
    }
}
