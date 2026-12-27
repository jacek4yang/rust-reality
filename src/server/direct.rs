//! Vision Direct direction states and recoverable full-socket handoff.
//!
//! A Vision session runs two independent directions. Each one may reach an
//! authenticated raw boundary at a different time. At that boundary a direction
//! decides exactly once, reading the peer state atomically:
//!
//! * when the peer is at its own raw boundary (`RawReady`) or has already
//!   committed to the pair (`PairPending`), this direction advances to
//!   `PairPending` and deposits its halves; the last depositor reunites both
//!   complete sockets and runs the bilateral raw relay;
//! * otherwise this direction advances to `Relaying` and relays its own two
//!   halves independently, without ever waiting for the peer.
//!
//! States only move forward, so the two directions can never disagree about
//! which form the raw relay takes: a peer that observed `RawReady` or
//! `PairPending` can no longer choose a directional relay, and a peer that
//! observed `Relaying` can no longer join the pair.
//!
//! The coordinator below stores nothing but state and the recovered socket
//! halves. It contains no channel, no per-record message, and no payload copy.

use std::{
    fmt, io,
    sync::{
        Mutex, MutexGuard,
        atomic::{AtomicU8, Ordering},
    },
};

use crate::transport::tcp_relay::pending::PendingSocket;
pub use rr_session::{
    Direction, DirectionState, InvalidTransition, RawDecision, RawRelayGrant, RawRelayTransition,
};
use tokio::net::{
    TcpStream,
    tcp::{OwnedReadHalf, OwnedWriteHalf},
};

/// Both complete sockets, recovered without descriptor aliasing.
pub struct RecoveredSockets {
    /// The complete client socket.
    pub client: TcpStream,
    /// The complete destination socket.
    pub destination: TcpStream,
}

/// The first direction retains abort authority until the other one arrives.
struct Deposit {
    direction: Direction,
    reader: PendingSocket<OwnedReadHalf>,
    writer: PendingSocket<OwnedWriteHalf>,
}

/// Shared, allocation-stable coordination state for one Vision session.
/// At most one direction is parked. No queue or payload crosses the mutex.
pub struct DirectHandoff {
    uplink: AtomicU8,
    downlink: AtomicU8,
    pending: Mutex<Option<Deposit>>,
}

impl Default for DirectHandoff {
    fn default() -> Self {
        Self::new()
    }
}

impl DirectHandoff {
    /// Creates the coordinator with both directions in `Framed`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            uplink: AtomicU8::new(DirectionState::Framed as u8),
            downlink: AtomicU8::new(DirectionState::Framed as u8),
            pending: Mutex::new(None),
        }
    }

    const fn cell(&self, direction: Direction) -> &AtomicU8 {
        match direction {
            Direction::Uplink => &self.uplink,
            Direction::Downlink => &self.downlink,
        }
    }

    /// Returns the current state of one direction.
    #[must_use]
    pub fn state(&self, direction: Direction) -> DirectionState {
        DirectionState::from_repr(self.cell(direction).load(Ordering::Acquire))
    }

    /// Applies one permitted transition.
    ///
    /// `Acquire`/`Release` ordering is used so that a peer observing `RawReady`
    /// also observes every write the transitioning direction performed before
    /// it, which is what makes "all pending bytes flushed" transitive across
    /// directions.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidTransition`] without changing state when the lifecycle
    /// forbids the requested transition.
    pub fn advance(
        &self,
        direction: Direction,
        next: DirectionState,
    ) -> Result<(), InvalidTransition> {
        let cell = self.cell(direction);
        let mut current = cell.load(Ordering::Acquire);
        loop {
            let from = DirectionState::from_repr(current);
            if !from.permits(next) {
                return Err(InvalidTransition {
                    direction,
                    from,
                    to: next,
                });
            }
            match cell.compare_exchange_weak(
                current,
                next as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(observed) => current = observed,
            }
        }
        Ok(())
    }

    /// Returns the peer direction of `direction`.
    #[must_use]
    const fn peer(direction: Direction) -> Direction {
        match direction {
            Direction::Uplink => Direction::Downlink,
            Direction::Downlink => Direction::Uplink,
        }
    }

    /// Returns whether the peer direction can still join the bilateral pair.
    ///
    /// A peer at its raw boundary will read this direction's state before
    /// deciding, and a peer already in `PairPending` is committed to depositing
    /// its halves. Because states only move forward, a `true` answer here
    /// guarantees the peer will deposit: it can no longer choose a directional
    /// relay, so the first depositor never waits for a peer that changed its
    /// mind.
    #[must_use]
    pub fn peer_can_pair(&self, direction: Direction) -> bool {
        matches!(
            self.state(Self::peer(direction)),
            DirectionState::RawReady | DirectionState::PairPending
        )
    }

    /// Atomically commits this direction's raw-relay form.
    ///
    /// The peer-state read and the own-state transition happen under the deposit
    /// mutex, so decisions are totally ordered: the second decider always
    /// observes the first decider's committed state. Without this, a
    /// check-then-act pair of separate atomics could split — one direction
    /// deposits its halves for a pair the peer never joins (observed as a
    /// rare theoretical race, closed here by construction). The mutex is held
    /// for two atomic operations only, once per direction per session, never
    /// in a read or write loop.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidTransition`] when this direction's state cannot move
    /// to the chosen form, which means the direction already terminated.
    pub fn decide(&self, direction: Direction) -> Result<RawRelayGrant, InvalidTransition> {
        let _guard = lock_recover(&self.pending);
        let transition = RawRelayTransition::plan(
            direction,
            self.state(direction),
            self.state(Self::peer(direction)),
        )?;
        self.advance(direction, transition.next_state())?;
        Ok(transition.into_grant())
    }

    /// Deposits the uplink's halves once the uplink is at the raw boundary.
    ///
    /// Returns the reunited sockets to whichever direction deposits last.
    ///
    /// # Errors
    ///
    /// Returns an error for a duplicate direction or mismatched halves.
    pub fn deposit_uplink(
        &self,
        client_reader: OwnedReadHalf,
        destination_writer: OwnedWriteHalf,
    ) -> io::Result<Option<RecoveredSockets>> {
        self.deposit(
            Direction::Uplink,
            PendingSocket::new(client_reader),
            PendingSocket::new(destination_writer),
        )
    }

    /// Deposits the downlink's halves once the downlink is at the raw boundary.
    ///
    /// Returns the reunited sockets to whichever direction deposits last.
    ///
    /// # Errors
    ///
    /// Returns an error for a duplicate direction or mismatched halves.
    pub fn deposit_downlink(
        &self,
        destination_reader: OwnedReadHalf,
        client_writer: OwnedWriteHalf,
    ) -> io::Result<Option<RecoveredSockets>> {
        self.deposit(
            Direction::Downlink,
            PendingSocket::new(destination_reader),
            PendingSocket::new(client_writer),
        )
    }

    pub(super) fn deposit(
        &self,
        direction: Direction,
        reader: PendingSocket<OwnedReadHalf>,
        writer: PendingSocket<OwnedWriteHalf>,
    ) -> io::Result<Option<RecoveredSockets>> {
        let current = Deposit {
            direction,
            reader,
            writer,
        };
        let mut pending = lock_recover(&self.pending);
        let Some(first) = pending.take() else {
            *pending = Some(current);
            return Ok(None);
        };
        if first.direction == direction {
            *pending = Some(first);
            return Err(io::Error::other("duplicate Direct deposit"));
        }
        drop(pending);

        let (up, down) = match direction {
            Direction::Downlink => (first, current),
            Direction::Uplink => (current, first),
        };
        // If the second reunion fails, the first socket must still reset.
        let client = reunite(up.reader, down.writer, "client")?;
        let destination = reunite(down.reader, up.writer, "destination")?;
        Ok(Some(RecoveredSockets {
            client: client.release(),
            destination: destination.release(),
        }))
    }
}

fn reunite(
    reader: PendingSocket<OwnedReadHalf>,
    writer: PendingSocket<OwnedWriteHalf>,
    side: &str,
) -> io::Result<PendingSocket<TcpStream>> {
    match reader.release().reunite(writer.release()) {
        Ok(socket) => Ok(PendingSocket::new(socket)),
        Err(mismatch) => {
            drop((
                PendingSocket::new(mismatch.0),
                PendingSocket::new(mismatch.1),
            ));
            Err(io::Error::other(format!(
                "{side} socket halves do not belong together"
            )))
        }
    }
}

impl fmt::Debug for DirectHandoff {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DirectHandoff")
            .field("uplink", &self.state(Direction::Uplink))
            .field("downlink", &self.state(Direction::Downlink))
            .finish_non_exhaustive()
    }
}

fn lock_recover<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

#[cfg(test)]
mod tests;
