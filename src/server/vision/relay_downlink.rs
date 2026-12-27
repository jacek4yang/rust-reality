//! Vision downlink framed + Direct-transition helpers.
//!
//! Internal to [`crate::server::vision`]: owns the downlink Vision-framed loop,
//! nested TLS observation, and raw Direct handoff entry. Behavior-preserving
//! modularization only — no wire, crypto, or trust changes.

use std::sync::Arc;

use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    net::tcp::{OwnedReadHalf, OwnedWriteHalf},
};

use crate::protocol::{
    reality::tls13::TlsApplicationWriter,
    vless::{UserId, VisionCommand, VisionEncoder},
};
use crate::server::direct::{Direction, DirectionState};

use super::error::VisionSessionError;
use super::framing::{length_u64, relay_outer_downlink, write_vision_content};
use super::relay::{SessionContext, finish_direct, settle};
use super::stats::DirectionStats;
use super::{NestedRead, NestedRecordReader, NestedTlsDetector, PaddingDecision};
use crate::transport::tcp_relay::pending::PendingSocket;

/// Take ownership before the first poll. The other direction can fail
/// synchronously and short-circuit the join before it ever polls this one.
pub(super) fn relay_downlink(
    destination: OwnedReadHalf,
    mut client: TlsApplicationWriter<OwnedWriteHalf>,
    user_id: UserId,
    response_header: &[u8],
    context: &SessionContext<'_>,
) -> impl Future<Output = Result<DirectionStats, VisionSessionError>> {
    client.set_activity(Arc::clone(context.activity));
    let mut nested = NestedRecordReader::new(destination);
    nested.idle.set_activity(Arc::clone(context.activity));
    let mut source = PendingSocket::new(nested);
    let mut target = PendingSocket::new(client);
    async move {
        let step = relay_downlink_framed(
            source.get_mut(),
            target.get_mut(),
            user_id,
            response_header,
            context,
        )
        .await?;
        let nested = source.release();
        let client = target.release();
        match step {
            DownlinkStep::Framed(stats) => Ok(stats),
            DownlinkStep::Direct { bytes } => {
                let (pending, reader) = nested.into_inner_with_pending();
                finish_direct(
                    context,
                    Direction::Downlink,
                    reader,
                    client.into_inner(),
                    pending,
                    bytes,
                )
                .await
            }
        }
    }
}

/// What the framed downlink phase decided.
pub(super) enum DownlinkStep {
    /// The direction finished inside the framed protocol.
    Framed(DirectionStats),
    /// An authenticated Direct boundary was reached after `bytes` framed bytes;
    /// the caller owns the sockets and performs the raw transfer.
    Direct { bytes: u64 },
}

pub(super) async fn relay_downlink_framed(
    destination: &mut NestedRecordReader<impl AsyncRead + AsRef<TcpStream> + Unpin + Send>,
    client: &mut TlsApplicationWriter<impl AsyncWrite + Unpin>,
    user_id: UserId,
    response_header: &[u8],
    context: &SessionContext<'_>,
) -> Result<DownlinkStep, VisionSessionError> {
    let SessionContext {
        timeout, handoff, ..
    } = *context;
    let mut encoder = VisionEncoder::new(user_id).map_err(VisionSessionError::VisionEncode)?;
    // The VLESS response header and the opening Vision frame are assembled once,
    // directly inside the final AEAD plaintext region.
    let preamble = encoder
        .plan(0, VisionCommand::Continue, true)
        .map_err(VisionSessionError::VisionEncode)?;
    let preamble_len = response_header
        .len()
        .checked_add(preamble.wire_len())
        .ok_or(VisionSessionError::AllocationFailed)?;
    client
        .write_assembled(
            preamble_len,
            |destination| {
                let Some((header, frame)) = destination.split_at_mut_checked(response_header.len())
                else {
                    return;
                };
                header.copy_from_slice(response_header);
                encoder.assemble(&preamble, &[], frame);
            },
            timeout,
        )
        .await
        .map_err(VisionSessionError::Tls)?;
    encoder.commit(&preamble);

    let mut detector = NestedTlsDetector::new();
    let mut bytes = 0_u64;
    loop {
        match destination.next(timeout).await? {
            NestedRead::Eof => {
                client
                    .shutdown(timeout)
                    .await
                    .map_err(VisionSessionError::Tls)?;
                settle(handoff, Direction::Downlink, DirectionState::Closed);
                return Ok(DownlinkStep::Framed(DirectionStats::framed(bytes)));
            }
            NestedRead::Unframed(content) => {
                bytes = bytes.saturating_add(length_u64(content.len()));
                write_vision_content(
                    client,
                    &mut encoder,
                    content,
                    VisionCommand::End,
                    false,
                    timeout,
                )
                .await?;
                settle(handoff, Direction::Downlink, DirectionState::Outer);
                bytes =
                    bytes.saturating_add(relay_outer_downlink(destination, client, timeout).await?);
                settle(handoff, Direction::Downlink, DirectionState::Closed);
                return Ok(DownlinkStep::Framed(DirectionStats::framed(bytes)));
            }
            NestedRead::Record(record) => {
                bytes = bytes.saturating_add(length_u64(record.len()));
                let decision = detector.observe(record);
                let command = match decision {
                    PaddingDecision::Continue => VisionCommand::Continue,
                    PaddingDecision::End => VisionCommand::End,
                    PaddingDecision::Direct => VisionCommand::Direct,
                };
                write_vision_content(client, &mut encoder, record, command, true, timeout).await?;

                match decision {
                    PaddingDecision::Continue => {}
                    PaddingDecision::End => {
                        settle(handoff, Direction::Downlink, DirectionState::Outer);
                        bytes = bytes.saturating_add(
                            relay_outer_downlink(destination, client, timeout).await?,
                        );
                        settle(handoff, Direction::Downlink, DirectionState::Closed);
                        return Ok(DownlinkStep::Framed(DirectionStats::framed(bytes)));
                    }
                    PaddingDecision::Direct => {
                        // The caller owns the sockets and performs the
                        // transfer; the guard it holds is disarmed on this
                        // `Ok`, so abort authority passes to the raw relay
                        // with no window in which nobody owns it.
                        return Ok(DownlinkStep::Direct { bytes });
                    }
                }
            }
        }
    }
}
