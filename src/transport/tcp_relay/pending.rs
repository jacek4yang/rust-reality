//! Cancellation-safe ownership of a stream or one of its split halves.

use std::os::fd::{AsFd as _, BorrowedFd};
use tokio::net::{
    TcpStream,
    tcp::{OwnedReadHalf, OwnedWriteHalf},
};

/// A session socket an abort guard can reset while it still borrows it.
pub(crate) trait AbortableSocket: Sized {
    /// Borrows the descriptor for the duration of the borrow of `self`.
    fn abort_fd(&self) -> BorrowedFd<'_>;

    /// Releases the socket without the graceful shutdown a normal drop performs.
    ///
    /// Tokio's `OwnedWriteHalf` shuts its direction down when dropped, which
    /// puts a FIN on the wire *ahead* of the abortive close. The peer reads
    /// that FIN as a clean end of stream and never observes the reset behind
    /// it, so arming `SO_LINGER {on,0}` alone does not deliver the contract.
    /// Every abort path therefore releases through this instead of dropping.
    ///
    /// Read halves and whole streams have nothing to suppress, so for them
    /// this is an ordinary drop.
    fn release_aborted(self) {}

    fn arm_abort(&self) {
        let _ignored = rr_linux::socket::abort_linger(self.abort_fd());
    }
}

impl AbortableSocket for OwnedReadHalf {
    fn abort_fd(&self) -> BorrowedFd<'_> {
        self.as_ref().as_fd()
    }
}

impl AbortableSocket for OwnedWriteHalf {
    fn abort_fd(&self) -> BorrowedFd<'_> {
        self.as_ref().as_fd()
    }

    fn release_aborted(self) {
        self.forget();
    }
}

impl AbortableSocket for TcpStream {
    fn abort_fd(&self) -> BorrowedFd<'_> {
        self.as_fd()
    }
}

/// Own the socket before constructing the future. Even an unpolled future
/// (a short-circuited join) must suppress shutdown-on-drop. Both arming and
/// release operate on the live owner, never a saved descriptor number.
pub(crate) struct PendingSocket<S: AbortableSocket>(Option<S>);

impl<S: AbortableSocket> PendingSocket<S> {
    pub(crate) const fn new(socket: S) -> Self {
        Self(Some(socket))
    }

    pub(crate) fn get_mut(&mut self) -> &mut S {
        self.0.as_mut().expect("only release consumes the socket")
    }

    /// Transfer to the next owner or permit a normal, graceful close.
    pub(crate) fn release(mut self) -> S {
        self.0.take().expect("only release consumes the socket")
    }
}

impl<S: AbortableSocket> Drop for PendingSocket<S> {
    fn drop(&mut self) {
        if let Some(socket) = self.0.take() {
            socket.arm_abort();
            socket.release_aborted();
        }
    }
}
