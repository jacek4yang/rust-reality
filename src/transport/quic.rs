//! One bidirectional stream carries exactly one Handoff session.

use std::{io, time::Duration};

use quinn::{RecvStream, SendStream, VarInt};
use tokio::sync::OwnedSemaphorePermit;

use super::RelayDirection;

/// Keep the reset authority while both directions borrow the stream. Quinn's
/// normal send-side drop finishes the stream, which would turn a cancelled
/// transfer or truncated response into a successful EOF.
pub(crate) struct QuicStream {
    send: SendStream,
    recv: RecvStream,
    completed: bool,
    // The LINE admission slot outlives both stream handles.
    _permit: Option<OwnedSemaphorePermit>,
}

impl QuicStream {
    pub(crate) fn new(send: SendStream, recv: RecvStream) -> Self {
        Self {
            send,
            recv,
            completed: false,
            _permit: None,
        }
    }

    #[must_use]
    pub(crate) fn with_permit(mut self, permit: OwnedSemaphorePermit) -> Self {
        self._permit = Some(permit);
        self
    }

    pub(crate) fn sender(&mut self) -> &mut SendStream {
        &mut self.send
    }

    pub(crate) fn halves(&mut self) -> (&mut RecvStream, &mut SendStream) {
        (&mut self.recv, &mut self.send)
    }

    /// Call only after both directions have independently sent FIN. Quinn's
    /// shutdown queues a FIN locally. Keep the stream and its admission slot
    /// alive until the peer transport acknowledges the tail, even if the pool
    /// retires. This does not imply the peer application has consumed it.
    pub(crate) async fn complete(
        mut self,
        sent: RelayDirection,
        timeout: Duration,
    ) -> io::Result<()> {
        let stopped = tokio::time::timeout(timeout, self.send.stopped())
            .await
            .map_err(|_| io::ErrorKind::TimedOut)??;
        // A successful LANDING can consume TLS close_notify before the raw
        // TCP FIN reaches LINE. Quinn drops that finished reader with
        // STOP_SENDING(0). The reverse direction must always run to EOF.
        // Every explicit abort uses a nonzero code.
        if let Some(code) = stopped
            && (sent != RelayDirection::Uplink || code != VarInt::from_u32(0))
        {
            return Err(io::ErrorKind::ConnectionReset.into());
        }
        self.completed = true;
        Ok(())
    }
}

impl Drop for QuicStream {
    fn drop(&mut self) {
        if !self.completed {
            // Fail just this stream. Never close the shared connection.
            let code = VarInt::from_u32(1);
            let _ = self.send.reset(code);
            let _ = self.recv.stop(code);
        }
    }
}
