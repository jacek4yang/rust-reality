//! Vision socket adapters and a guard for borrowed Handoff sockets.

use super::nested::NestedRecordReader;
use crate::protocol::reality::tls13::{TlsApplicationReader, TlsApplicationWriter};
use crate::transport::tcp_relay::pending::AbortableSocket;
use std::os::fd::BorrowedFd;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

impl AbortableSocket for TlsApplicationReader<OwnedReadHalf> {
    fn abort_fd(&self) -> BorrowedFd<'_> {
        self.fd()
    }
}

impl AbortableSocket for TlsApplicationWriter<OwnedWriteHalf> {
    fn abort_fd(&self) -> BorrowedFd<'_> {
        self.fd()
    }

    fn release_aborted(self) {
        let (half, _records, _key_update_response_pending) = self.into_handoff_parts();
        half.forget();
    }
}

impl AbortableSocket for NestedRecordReader {
    fn abort_fd(&self) -> BorrowedFd<'_> {
        self.fd()
    }
}

/// Resets one socket with `SO_LINGER {on,0}` unless it is disarmed.
///
/// Used where abort authority covers a single socket, or two sockets whose
/// lifetimes differ — one guard each, both dropping before either closes.
pub(super) struct SocketAbortGuard<'socket, S: AbortableSocket> {
    socket: &'socket S,
    disarmed: bool,
}

impl<'socket, S: AbortableSocket> SocketAbortGuard<'socket, S> {
    pub(super) const fn new(socket: &'socket S) -> Self {
        Self {
            socket,
            disarmed: false,
        }
    }

    pub(super) const fn disarm(&mut self) {
        self.disarmed = true;
    }
}

impl<S: AbortableSocket> Drop for SocketAbortGuard<'_, S> {
    fn drop(&mut self) {
        if !self.disarmed {
            self.socket.arm_abort();
        }
    }
}
