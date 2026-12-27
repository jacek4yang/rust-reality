//! Vision uplink framed + Direct-transition helpers.
//!
//! Internal to [`crate::server::vision`]: owns the uplink Vision-framed loop,
//! staging flush, and raw Direct handoff entry. Behavior-preserving
//! modularization only — no wire, crypto, or trust changes.

use std::{ops::Range, sync::Arc, time::Duration};

use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::tcp::{OwnedReadHalf, OwnedWriteHalf},
};

use crate::protocol::{
    reality::tls13::{
        IdleDeadline, MAX_PLAINTEXT_LEN, TlsApplicationIoError, TlsApplicationReader,
    },
    vless::{UserId, VisionDecoder, VisionMode, VisionPayload},
};
use crate::server::direct::{Direction, DirectionState};

use super::error::{VisionSessionError, idle_failure};
use super::framing::length_u64;
use super::relay::{SessionContext, finish_direct, settle};
use super::stats::DirectionStats;
use crate::transport::tcp_relay::pending::PendingSocket;

/// Take ownership before the first poll. The other direction can fail
/// synchronously and short-circuit the join before it ever polls this one.
pub(super) fn relay_uplink(
    mut client: TlsApplicationReader<OwnedReadHalf>,
    destination: OwnedWriteHalf,
    user_id: UserId,
    request_buffer: Vec<u8>,
    prefetched: Range<usize>,
    context: &SessionContext<'_>,
) -> impl Future<Output = Result<DirectionStats, VisionSessionError>> {
    client.set_activity(Arc::clone(context.activity));
    let mut source = PendingSocket::new(client);
    let mut target = PendingSocket::new(destination);
    async move {
        let step = relay_uplink_framed(
            source.get_mut(),
            target.get_mut(),
            user_id,
            request_buffer,
            prefetched,
            context,
        )
        .await?;
        let client = source.release();
        let destination = target.release();
        match step {
            UplinkStep::Framed(stats) => Ok(stats),
            UplinkStep::Direct { bytes } => {
                let (pending, reader) = client.into_inner_with_pending();
                finish_direct(
                    context,
                    Direction::Uplink,
                    reader,
                    destination,
                    pending,
                    bytes,
                )
                .await
            }
        }
    }
}

/// What the framed uplink phase decided.
pub(super) enum UplinkStep {
    /// The direction finished inside the framed protocol.
    Framed(DirectionStats),
    /// An authenticated Direct boundary was reached after `bytes` framed bytes;
    /// the caller owns the sockets and performs the raw transfer.
    Direct { bytes: u64 },
}

pub(super) async fn relay_uplink_framed(
    client: &mut TlsApplicationReader<impl AsyncRead + Unpin>,
    destination: &mut (impl AsyncWrite + Unpin),
    user_id: UserId,
    request_buffer: Vec<u8>,
    prefetched: Range<usize>,
    context: &SessionContext<'_>,
) -> Result<UplinkStep, VisionSessionError> {
    let SessionContext {
        timeout, handoff, ..
    } = *context;
    let mut decoder = VisionDecoder::new(user_id);
    // Decoded uplink payloads are staged across records and leave in one
    // destination write per batch: Xray's Vision client emits one 8 KiB
    // frame per record, so an unbatched framed uplink costs one 8 KiB write
    // syscall per record while the batched downlink writes four records per
    // syscall. The staging buffer starts at one record payload and only a
    // completely-full staging buffer — evidence of a bulk flow — grows the
    // connection to the batched layout once, following the lazy-growth
    // discipline of the downlink's batched record storage; idle or
    // small-flow connections never pay the extra capacity.
    let mut stage = Vec::new();
    stage
        .try_reserve_exact(MAX_PLAINTEXT_LEN)
        .map_err(|_| VisionSessionError::AllocationFailed)?;
    let mut idle = IdleDeadline::new();
    idle.set_activity(Arc::clone(context.activity));
    let mut bytes = 0_u64;

    // The prefetched payload is a borrowed range inside the retained request
    // buffer. It is decoded before the record loop starts so that the loop below
    // never has to reconcile two different input lifetimes, and so that no copy
    // of the payload is ever made.
    if let Some(initial) = request_buffer.get(prefetched.clone())
        && !initial.is_empty()
    {
        let mode = decoder
            .decode_append(initial, &mut stage)
            .map_err(VisionSessionError::VisionDecode)?;
        flush_uplink(&mut stage, destination, &mut idle, timeout, &mut bytes).await?;
        if mode == VisionMode::Direct {
            // The caller owns the sockets and performs the transfer; the guard
            // it holds is disarmed on this `Ok`, so abort authority passes to
            // the raw relay with no window in which nobody owns it.
            return Ok(UplinkStep::Direct { bytes });
        }
    }
    drop(request_buffer);

    loop {
        // Flush before any read that could block: while a complete record is
        // still buffered the loop keeps batching, and a sparse flow never
        // waits behind staged bytes.
        if !client.has_buffered_record() {
            flush_uplink(&mut stage, destination, &mut idle, timeout, &mut bytes).await?;
        }
        let record = match client.read_application(timeout).await {
            Ok(record) => record,
            Err(TlsApplicationIoError::PeerAlert {
                level: _,
                description: 0,
            }) => {
                flush_uplink(&mut stage, destination, &mut idle, timeout, &mut bytes).await?;
                idle.reset(timeout).map_err(idle_failure)?;
                idle.shutdown(destination).await.map_err(idle_failure)?;
                settle(handoff, Direction::Uplink, DirectionState::Closed);
                return Ok(UplinkStep::Framed(DirectionStats::framed(bytes)));
            }
            Err(error) => {
                settle(handoff, Direction::Uplink, DirectionState::Failed);
                return Err(VisionSessionError::Tls(error));
            }
        };
        if record.is_empty() {
            continue;
        }
        if stage.len() + record.len() > stage.capacity() {
            flush_uplink(&mut stage, destination, &mut idle, timeout, &mut bytes).await?;
            // A completely-full staging buffer is bulk-flow evidence: grow to
            // the batched layout exactly once and never shrink back.
            grow_uplink_stage(&mut stage)?;
        }
        let (mode, payload) = decoder
            .decode_borrowed_append(record.plaintext(), &mut stage)
            .map_err(VisionSessionError::VisionDecode)?;
        if let VisionPayload::Borrowed(content) = payload {
            // Raw-mode records join the batch as well: one bounded copy per
            // record replaces one destination write syscall per record. The
            // borrow of the record storage ends before the next read or the
            // socket handoff.
            stage.extend_from_slice(content);
        }
        if mode == VisionMode::Direct {
            // The decoded bytes precede every raw byte finish_direct
            // drains, so the staging buffer is flushed first; see the
            // prefetched branch above for the ownership handoff.
            flush_uplink(&mut stage, destination, &mut idle, timeout, &mut bytes).await?;
            return Ok(UplinkStep::Direct { bytes });
        }
    }
}

/// Capacity of the uplink staging buffer after a bulk flow grows it.
///
/// Four maximum-sized record payloads per destination write, mirroring the
/// downlink's four-slot batching (experiment D11).
const UPLINK_STAGE_CAPACITY: usize = 4 * MAX_PLAINTEXT_LEN;

fn grow_uplink_stage(stage: &mut Vec<u8>) -> Result<(), VisionSessionError> {
    // reserve_exact counts additional bytes from the length. The flush
    // cleared the stage, so all four records must fit from offset zero.
    debug_assert!(stage.is_empty());
    stage
        .try_reserve_exact(UPLINK_STAGE_CAPACITY)
        .map_err(|_| VisionSessionError::AllocationFailed)
}

/// Writes the staged uplink payloads to the destination in one operation.
///
/// Staged bytes are counted exactly once, when they are on the wire; the
/// staging buffer keeps its capacity across flushes. An empty staging buffer
/// costs no timer registration and no syscall.
async fn flush_uplink(
    stage: &mut Vec<u8>,
    destination: &mut (impl AsyncWrite + Unpin),
    idle: &mut IdleDeadline,
    timeout: Duration,
    bytes: &mut u64,
) -> Result<(), VisionSessionError> {
    if stage.is_empty() {
        return Ok(());
    }
    idle.reset(timeout).map_err(idle_failure)?;
    idle.write_all(destination, stage.as_slice())
        .await
        .map_err(idle_failure)?;
    *bytes = bytes.saturating_add(length_u64(stage.len()));
    stage.clear();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_flushed_single_record_stage_grows_to_four_records_once() {
        let record = [0; MAX_PLAINTEXT_LEN];
        let mut stage = record.to_vec();
        stage.clear();
        grow_uplink_stage(&mut stage).unwrap();
        assert!(stage.capacity() >= 4 * MAX_PLAINTEXT_LEN);
        let measured = allocation_counter::measure(|| {
            for _ in 0..4 {
                stage.extend_from_slice(&record);
            }
            stage.clear();
            grow_uplink_stage(&mut stage).unwrap();
        });
        assert_eq!(measured.count_total, 0);
    }
}
