//! Bidirectional TCP relay between an inbound and an outbound socket.
//!
//! `TcpRelay` picks a backend (splice where supported, otherwise pooled
//! userspace buffers) per `TcpRelayConfig`, copies each direction with idle and
//! write-stall timeouts, records bytes in the transfer ledger, and classifies
//! aborts (peer reset/gone vs. stall). Pipe and buffer pools are reused across
//! sessions.

use std::{
    error::Error,
    fmt, io,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{
        TcpStream,
        tcp::{OwnedReadHalf, OwnedWriteHalf},
    },
    sync::{OwnedSemaphorePermit, Semaphore},
};

#[cfg(target_os = "linux")]
use super::{FdPermit, UNITS_SPLICE_DIRECTION, UNITS_SPLICE_RELAY};

use super::{
    FdBudget, QuicStream,
    backend::{
        BackendCapability, BackendDeclineReason, BackendReport, BackendRequest, BackendRun,
        DirectionalRelayContext, DirectionalRelayOutcome, RelayBackend, RelayContext,
        RelayDirection, RelayOutcome, TransferLedger,
    },
    idle::{RelayIdleDeadline as IdleDeadline, RelayIdleError as IdleError},
};

/// Concrete pool and backend settings consumed by [`TcpRelay`].
///
/// This is deliberately separate from the serialized operator policy: the
/// server/runtime composition layer validates and translates configuration,
/// while Transport owns only the mechanism values it actually consumes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TcpRelayConfig {
    /// Bytes per pooled userspace buffer.
    pub buffer_bytes: usize,
    /// Maximum pooled buffers.
    pub max_pooled_buffers: usize,
    /// Maximum concurrent Linux splice relays.
    pub max_splice_relays: u32,
    /// Whether nonblocking splice is enabled on plaintext TCP boundaries.
    pub splice: bool,
    /// Whether drained splice pipes are retained process-wide.
    pub pipe_pool: bool,
    /// Maximum retained pipe pairs.
    pub max_pooled_pipes: u32,
}

#[cfg(test)]
impl TcpRelayConfig {
    /// Supplies ordinary bounded settings to crate-local behavior tests.
    pub(crate) const fn for_test() -> Self {
        Self {
            buffer_bytes: 32 * 1024,
            max_pooled_buffers: 4_096,
            max_splice_relays: 256,
            splice: true,
            pipe_pool: true,
            max_pooled_pipes: 256,
        }
    }
}

/// Process-wide bounded relay state for plaintext TCP-to-TCP boundaries.
///
/// The type cannot accept encrypted application streams, which keeps Linux
/// zero-copy outside the REALITY/TLS record boundary. Linux splice capacity is
/// admitted without waiting; exhausted or unavailable splice resources fall
/// back to the bounded userspace buffer pool.
#[derive(Clone)]
pub struct TcpRelay {
    buffers: BufferPool,
    #[cfg(target_os = "linux")]
    splice: Option<SplicePool>,
    report: BackendReport,
    fd_budget: FdBudget,
}

/// Effective I/O policy for a relay attempt. Only the private Handoff
/// downlink opts into receive batching, independently of EOF handling.
#[derive(Clone, Copy)]
struct RelayIo {
    write_stall: Option<Duration>,
    source_reset_is_eof: bool,
    #[cfg(target_os = "linux")]
    batch_downlink: bool,
}

pub(crate) mod pending;
use pending::PendingSocket;

#[cfg(target_os = "linux")]
mod startup;

impl TcpRelay {
    /// Compiles immutable relay settings and pre-reserves all pool metadata.
    ///
    /// # Errors
    ///
    /// Returns an allocation error before any listener is bound.
    pub fn new(config: TcpRelayConfig, fd_budget: FdBudget) -> Result<Self, TcpRelayConfigError> {
        let buffers = BufferPool::new(config.buffer_bytes, config.max_pooled_buffers)?;
        #[cfg(target_os = "linux")]
        let splice = config.splice.then(|| {
            SplicePool::new(
                config.max_splice_relays,
                fd_budget.clone(),
                Some((config.pipe_pool, config.max_pooled_pipes)),
            )
        });
        let report = BackendReport {
            buffered: BackendCapability::available(),
            splice: splice_capability(config),
        };
        Ok(Self {
            buffers,
            #[cfg(target_os = "linux")]
            splice,
            report,
            fd_budget,
        })
    }

    /// Opt in only on the public Vision handler's private relay clone.
    /// A relay already managing landing queues keeps that policy.
    #[cfg(target_os = "linux")]
    pub(crate) fn with_ingress_pacing(mut self) -> Self {
        if let Some(pool) = &mut self.splice {
            pool.downloads.get_or_insert(DownloadPolicy::Ingress);
        }
        self
    }

    /// Allows a bounded number of busy TCP downloads to outgrow the
    /// kernel's small automatic send limit on a Handoff landing.
    #[cfg(target_os = "linux")]
    pub(crate) fn with_landing_downloads(
        mut self,
        slots: usize,
        limit_unsent: bool,
        available: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Self {
        if let Some(pool) = &mut self.splice {
            pool.downloads = Some(DownloadPolicy::Landing(DownloadBudget {
                slots: Arc::new(Semaphore::new(slots)),
                limit_unsent,
                available: Arc::new(available),
            }));
        }
        self
    }

    /// Returns the process descriptor budget this relay admits against.
    #[must_use]
    pub fn fd_budget(&self) -> &FdBudget {
        &self.fd_budget
    }

    /// Returns pipe-pool counters when the process pool is enabled.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn pipe_pool_stats(&self) -> Option<PipePoolSnapshot> {
        self.splice
            .as_ref()
            .and_then(|splice| splice.pipes.as_ref())
            .map(PipePool::snapshot)
    }

    /// Returns the one stable capability line per backend for startup reporting.
    #[must_use]
    pub const fn report(&self) -> &BackendReport {
        &self.report
    }

    /// Relays one plaintext TCP pair that this relay owns completely.
    ///
    /// Complete ownership is the precondition for any backend that has to
    /// duplicate or register a descriptor, and it makes "this backend
    /// transferred zero bytes" a provable state rather than an assumption.
    ///
    /// # Errors
    ///
    /// Returns allocation, socket, pipe, or shutdown errors. A backend error
    /// after transfer starts terminates the relay and is never replayed through
    /// another backend.
    pub fn relay_owned(
        &self,
        inbound: TcpStream,
        outbound: TcpStream,
        context: RelayContext,
    ) -> impl Future<Output = io::Result<RelayOutcome>> + '_ {
        self.relay_sockets(inbound, outbound, context, false)
    }

    /// Both sockets carry the session's TLS records. The endpoints enforce
    /// their own close semantics, so a teardown reset ends its direction.
    pub(crate) fn relay_handoff_line(
        &self,
        inbound: TcpStream,
        outbound: TcpStream,
        write_stall: Duration,
    ) -> impl Future<Output = io::Result<RelayOutcome>> + '_ {
        let context = RelayContext::owned()
            .with_write_stall(write_stall)
            .with_source_reset_as_eof();
        self.relay_sockets(inbound, outbound, context, true)
    }

    fn relay_sockets(
        &self,
        inbound: TcpStream,
        outbound: TcpStream,
        context: RelayContext,
        handoff_line: bool,
    ) -> impl Future<Output = io::Result<RelayOutcome>> + '_ {
        let mut inbound = PendingSocket::new(inbound);
        let mut outbound = PendingSocket::new(outbound);
        async move {
            let outcome = self
                .run(inbound.get_mut(), outbound.get_mut(), context, handoff_line)
                .await;
            // The backend owns normal EOF and returned-error semantics.
            drop((inbound.release(), outbound.release()));
            outcome
        }
    }

    /// LINE has consumed a bounded first chunk to verify LANDING's response.
    /// Forward the whole chunk before reading again and release it immediately.
    /// QUIC RESET_STREAM is an abort, even though a TCP client reset at
    /// teardown is a normal end of the uplink. Both stream owners stay armed
    /// for cancellation while these borrowed halves run.
    pub(crate) async fn relay_quic(
        &self,
        client: &mut TcpStream,
        stream: &mut QuicStream,
        first: quinn::Chunk,
        timeout: Duration,
    ) -> io::Result<RelayOutcome> {
        let started = Instant::now();
        let ledger = TransferLedger::new();
        let mut pair = self.buffers.acquire_pair(Some(timeout)).await?;
        let (up, down) = pair.buffers_mut()?;
        let (client_read, client_write) = client.split();
        let (recv, send) = stream.halves();
        let uplink =
            BufferedSink::new(send, &ledger, true, Some(timeout)).copy_from(client_read, up, true);
        let downlink = async {
            let mut sink = BufferedSink::new(client_write, &ledger, false, Some(timeout));
            sink.write_payload(&first.bytes).await?;
            drop(first);
            sink.copy_from(recv, down, false).await
        };
        tokio::try_join!(uplink, downlink).map_err(classify_abort)?;
        Ok(RelayOutcome::new(
            RelayBackend::Buffered,
            ledger.inbound_to_outbound(),
            ledger.outbound_to_inbound(),
            started.elapsed(),
            None,
        ))
    }

    /// LANDING raw Direct cannot use splice when one side is a QUIC stream.
    /// Bound buffer admission even if the opposite direction is busy.
    pub(crate) async fn relay_buffered_direction(
        &self,
        source: impl AsyncRead + Unpin,
        destination: impl AsyncWrite + Unpin,
        direction: RelayDirection,
        activity: Arc<crate::io_activity::SessionActivity>,
        timeout: Duration,
    ) -> io::Result<u64> {
        let mut lease = self.buffers.acquire_single(Some(timeout)).await?;
        let ledger = TransferLedger::with_activity(Some(activity));
        BufferedSink::new(
            destination,
            &ledger,
            direction.is_inbound_to_outbound(),
            Some(timeout),
        )
        .copy_from(source, lease.buffer_mut()?, false)
        .await
        .map_err(classify_abort)?;
        Ok(match direction {
            RelayDirection::Uplink => ledger.inbound_to_outbound(),
            RelayDirection::Downlink => ledger.outbound_to_inbound(),
        })
    }

    /// Relays a single direction between two owned socket halves.
    ///
    /// A Vision direction at its raw boundary holds exactly the two halves this
    /// entry point needs, so the raw phase never waits for the peer direction.
    /// Source EOF gracefully shuts down the destination write side and leaves
    /// the peer direction untouched. Linux splice capacity is admitted without
    /// waiting; an exhausted pool or descriptor budget declines *before* the
    /// first byte and falls through to one pooled userspace buffer.
    ///
    /// The policy argument is [`DirectionalRelayContext`] rather than
    /// [`RelayContext`] because this capability does not implement
    /// reset-as-EOF. That option is therefore unrepresentable here instead of
    /// accepted and ignored.
    ///
    /// # Errors
    ///
    /// Returns allocation, socket, pipe, or shutdown errors. A backend error
    /// after transfer starts terminates the relay and is never replayed through
    /// another backend. With `write_stall` set, a timeout waiting for a buffer
    /// or writing pending bytes aborts the relay. Quiet reads have no deadline.
    pub fn relay_direction(
        &self,
        source: OwnedReadHalf,
        destination: OwnedWriteHalf,
        direction: RelayDirection,
        context: DirectionalRelayContext,
    ) -> impl Future<Output = io::Result<DirectionalRelayOutcome>> + '_ {
        self.relay_pending(
            PendingSocket::new(source),
            PendingSocket::new(destination),
            direction,
            context,
        )
    }

    async fn relay_pending(
        &self,
        mut source: PendingSocket<OwnedReadHalf>,
        mut destination: PendingSocket<OwnedWriteHalf>,
        direction: RelayDirection,
        context: DirectionalRelayContext,
    ) -> io::Result<DirectionalRelayOutcome> {
        let DirectionalRelayContext {
            request,
            write_stall,
            activity,
        } = context;
        let order = selection_order(request);
        let mut last_decline = BackendDeclineReason::Disabled;
        for backend in order {
            let ledger = TransferLedger::with_activity(activity.clone());
            let attempt = DirectionalAttempt {
                direction,
                write_stall,
                ledger: &ledger,
                started: Instant::now(),
            };
            let result = self
                .run_direction_backend(*backend, source.get_mut(), destination.get_mut(), &attempt)
                .await;
            match result {
                Err(error) if must_abort(&ledger, &error) => {
                    // Drop suppresses FIN here. The other direction can be
                    // waiting for a response that requires EOF, so it must
                    // be cancelled even when the source simply reset.
                    return Err(if is_peer_gone(&error) {
                        io::Error::new(io::ErrorKind::ConnectionAborted, error)
                    } else {
                        classify_abort(error)
                    });
                }
                Err(error) => {
                    drop((source.release(), destination.release()));
                    return Err(error);
                }
                Ok(BackendRun::Completed(outcome)) => {
                    drop((source.release(), destination.release()));
                    let bytes = if direction.is_inbound_to_outbound() {
                        outcome.inbound_to_outbound()
                    } else {
                        outcome.outbound_to_inbound()
                    };
                    return Ok(DirectionalRelayOutcome::new(
                        bytes,
                        outcome.backend(),
                        outcome.duration(),
                        outcome.pipe_downgrade(),
                    ));
                }
                Ok(BackendRun::Declined(decline)) => last_decline = decline.reason(),
            }
        }
        Err(io::Error::other(format!(
            "no relay backend accepted the {direction} direction: {last_decline}"
        )))
    }

    async fn run_direction_backend(
        &self,
        backend: RelayBackend,
        source: &mut OwnedReadHalf,
        destination: &mut OwnedWriteHalf,
        attempt: &DirectionalAttempt<'_>,
    ) -> io::Result<BackendRun> {
        let DirectionalAttempt {
            direction,
            write_stall,
            ledger,
            started,
        } = *attempt;
        match backend {
            RelayBackend::Buffered => {
                self.buffers
                    .relay_direction(source, destination, direction, ledger, write_stall)
                    .await?;
                Ok(ledger.complete(RelayBackend::Buffered, started.elapsed()))
            }
            RelayBackend::Splice => {
                self.run_splice_direction(source, destination, attempt)
                    .await
            }
        }
    }

    #[cfg(target_os = "linux")]
    async fn run_splice_direction(
        &self,
        source: &mut OwnedReadHalf,
        destination: &mut OwnedWriteHalf,
        attempt: &DirectionalAttempt<'_>,
    ) -> io::Result<BackendRun> {
        let DirectionalAttempt {
            direction,
            write_stall,
            ledger,
            started,
        } = *attempt;
        let Some(splice) = &self.splice else {
            return ledger.decline(BackendDeclineReason::Disabled);
        };
        match splice
            .try_relay_direction(source, destination, direction, ledger, write_stall)
            .await?
        {
            Some(()) => Ok(ledger.complete(RelayBackend::Splice, started.elapsed())),
            None => ledger.decline(BackendDeclineReason::ResourceLimit),
        }
    }

    #[cfg(not(target_os = "linux"))]
    async fn run_splice_direction(
        &self,
        _source: &mut OwnedReadHalf,
        _destination: &mut OwnedWriteHalf,
        attempt: &DirectionalAttempt<'_>,
    ) -> io::Result<BackendRun> {
        attempt
            .ledger
            .decline(BackendDeclineReason::UnsupportedOperatingSystem)
    }

    async fn run(
        &self,
        inbound: &mut TcpStream,
        outbound: &mut TcpStream,
        context: RelayContext,
        _handoff_line: bool,
    ) -> io::Result<RelayOutcome> {
        let io = RelayIo {
            write_stall: context.write_stall,
            source_reset_is_eof: context.source_reset_is_eof,
            #[cfg(target_os = "linux")]
            batch_downlink: _handoff_line,
        };
        let order = selection_order(context.request);
        let mut last_decline = BackendDeclineReason::Disabled;
        for backend in order {
            let ledger = TransferLedger::with_activity(context.activity.clone());
            let started = Instant::now();
            let run = self
                .run_backend(*backend, inbound, outbound, io, &ledger, started)
                .await;
            let run = match run {
                Err(error) if must_abort(&ledger, &error) => {
                    // True abort: the peer must observe a reset, not a clean
                    // short EOF. Pre-first-byte declines never reach here.
                    let _ignored = rr_linux::socket::abort_linger(&*inbound);
                    let _ignored = rr_linux::socket::abort_linger(&*outbound);
                    return Err(classify_abort(error));
                }
                run => run?,
            };
            match run {
                BackendRun::Completed(outcome) => return Ok(outcome),
                BackendRun::Declined(decline) => last_decline = decline.reason(),
            }
        }
        Err(io::Error::other(format!(
            "no relay backend accepted the connection: {last_decline}"
        )))
    }

    async fn run_backend(
        &self,
        backend: RelayBackend,
        inbound: &mut TcpStream,
        outbound: &mut TcpStream,
        io: RelayIo,
        ledger: &TransferLedger,
        started: Instant,
    ) -> io::Result<BackendRun> {
        match backend {
            RelayBackend::Buffered => {
                self.buffers
                    .relay(
                        inbound,
                        outbound,
                        ledger,
                        io.write_stall,
                        io.source_reset_is_eof,
                    )
                    .await?;
                Ok(ledger.complete(RelayBackend::Buffered, started.elapsed()))
            }
            RelayBackend::Splice => {
                self.run_splice(inbound, outbound, ledger, started, io)
                    .await
            }
        }
    }

    #[cfg(target_os = "linux")]
    async fn run_splice(
        &self,
        inbound: &mut TcpStream,
        outbound: &mut TcpStream,
        ledger: &TransferLedger,
        started: Instant,
        io: RelayIo,
    ) -> io::Result<BackendRun> {
        let Some(splice) = &self.splice else {
            return ledger.decline(BackendDeclineReason::Disabled);
        };
        match splice.try_relay(inbound, outbound, ledger, io).await? {
            Some(()) => Ok(ledger.complete(RelayBackend::Splice, started.elapsed())),
            None => ledger.decline(BackendDeclineReason::ResourceLimit),
        }
    }

    #[cfg(not(target_os = "linux"))]
    async fn run_splice(
        &self,
        _inbound: &mut TcpStream,
        _outbound: &mut TcpStream,
        ledger: &TransferLedger,
        _started: Instant,
        _io: RelayIo,
    ) -> io::Result<BackendRun> {
        ledger.decline(BackendDeclineReason::UnsupportedOperatingSystem)
    }
}

/// One directional backend attempt: the direction, its idle write_stall bound,
/// the shared transfer ledger, and the attempt's start instant.
///
/// Bundling these keeps the directional runners inside the repository's
/// argument-count lint without hiding anything.
#[derive(Clone, Copy)]
struct DirectionalAttempt<'a> {
    direction: RelayDirection,
    write_stall: Option<Duration>,
    ledger: &'a TransferLedger,
    started: Instant,
}

/// Returns the backend order for one request.
fn selection_order(request: BackendRequest) -> &'static [RelayBackend] {
    match request {
        BackendRequest::Automatic => RelayBackend::automatic_preference(),
        BackendRequest::Explicit(RelayBackend::Buffered) => &[RelayBackend::Buffered],
        BackendRequest::Explicit(RelayBackend::Splice) => {
            &[RelayBackend::Splice, RelayBackend::Buffered]
        }
    }
}

// The first payload may already be in a pipe or user buffer while the
// destination has accepted zero bytes. An admission timeout is also fatal.
fn must_abort(ledger: &TransferLedger, error: &io::Error) -> bool {
    !ledger.is_untouched() || is_write_stall_timeout_abort(error)
}

/// Keep the timeout as the cause while distinguishing an interrupted
/// transfer from a benign teardown at the session boundary.
fn classify_abort(error: io::Error) -> io::Error {
    if error.kind() == io::ErrorKind::TimedOut {
        io::Error::new(io::ErrorKind::ConnectionAborted, error)
    } else {
        error
    }
}

/// Returns whether a buffer admission or pending write timeout is the abort that
/// `classify_abort` produces: `ConnectionAborted` carrying the original
/// `TimedOut` as its payload.
///
/// The rewrap exists so the session layer never mistakes a truncated transfer
/// for a clean idle close, but the underlying cause is still the write_stall
/// policy, not a protocol violation — the session's rejection classification
/// uses this to file the event as a timeout.
#[must_use]
pub fn is_write_stall_timeout_abort(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::ConnectionAborted
        && error
            .get_ref()
            .and_then(|payload| payload.downcast_ref::<io::Error>())
            .is_some_and(|payload| payload.kind() == io::ErrorKind::TimedOut)
}

fn splice_capability(config: TcpRelayConfig) -> BackendCapability {
    if !cfg!(target_os = "linux") {
        return BackendCapability::declined(
            config.splice,
            BackendDeclineReason::UnsupportedOperatingSystem,
        );
    }
    if config.splice {
        BackendCapability::available()
    } else {
        BackendCapability::declined(false, BackendDeclineReason::Disabled)
    }
}

impl fmt::Debug for TcpRelay {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TcpRelay")
            .field("buffer_bytes", &self.buffers.inner.buffer_bytes)
            .field("max_buffers", &self.buffers.inner.max_buffers)
            .field("splice_enabled", &{
                #[cfg(target_os = "linux")]
                {
                    self.splice.is_some()
                }
                #[cfg(not(target_os = "linux"))]
                {
                    false
                }
            })
            .finish_non_exhaustive()
    }
}

/// Relay pool construction failed before serving traffic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TcpRelayConfigError {
    /// Pool metadata could not be allocated within the validated limit.
    Allocation,
}

impl fmt::Display for TcpRelayConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("failed to allocate bounded TCP relay state")
    }
}

impl Error for TcpRelayConfigError {}

#[derive(Clone)]
struct BufferPool {
    inner: Arc<BufferPoolInner>,
}

struct BufferPoolInner {
    available: Mutex<Vec<Vec<u8>>>,
    permits: Arc<Semaphore>,
    buffer_bytes: usize,
    max_buffers: usize,
}

impl BufferPool {
    fn new(buffer_bytes: usize, max_buffers: usize) -> Result<Self, TcpRelayConfigError> {
        let mut available = Vec::new();
        available
            .try_reserve_exact(max_buffers)
            .map_err(|_| TcpRelayConfigError::Allocation)?;
        Ok(Self {
            inner: Arc::new(BufferPoolInner {
                available: Mutex::new(available),
                permits: Arc::new(Semaphore::new(max_buffers)),
                buffer_bytes,
                max_buffers,
            }),
        })
    }

    async fn relay(
        &self,
        inbound: &mut TcpStream,
        outbound: &mut TcpStream,
        ledger: &TransferLedger,
        write_stall: Option<Duration>,
        source_reset_is_eof: bool,
    ) -> io::Result<()> {
        let mut pair = self.acquire_pair(write_stall).await?;
        let (inbound_reader, inbound_writer) = tokio::io::split(inbound);
        let (outbound_reader, outbound_writer) = tokio::io::split(outbound);
        let (inbound_buffer, outbound_buffer) = pair.buffers_mut()?;
        let uplink = BufferedSink::new(outbound_writer, ledger, true, write_stall).copy_from(
            inbound_reader,
            inbound_buffer,
            source_reset_is_eof,
        );
        let downlink = BufferedSink::new(inbound_writer, ledger, false, write_stall).copy_from(
            outbound_reader,
            outbound_buffer,
            source_reset_is_eof,
        );
        tokio::try_join!(uplink, downlink)?;
        Ok(())
    }

    /// Relays one direction through a single pooled buffer.
    async fn relay_direction(
        &self,
        source: &mut OwnedReadHalf,
        destination: &mut OwnedWriteHalf,
        direction: RelayDirection,
        ledger: &TransferLedger,
        write_stall: Option<Duration>,
    ) -> io::Result<()> {
        let mut lease = self.acquire_single(write_stall).await?;
        let buffer = lease.buffer_mut()?;
        BufferedSink::new(
            destination,
            ledger,
            direction.is_inbound_to_outbound(),
            write_stall,
        )
        .copy_from(source, buffer, false)
        .await
    }

    // Once Direct begins the shared inactivity timer is disarmed. Waiting
    // for local buffer space needs its own bound, even before the first read.
    // Reserve a pair atomically so a timeout cannot strand half a relay.
    async fn reserve(
        &self,
        count: u32,
        limit: Option<Duration>,
    ) -> io::Result<OwnedSemaphorePermit> {
        let permits = &self.inner.permits;
        if let Ok(permit) = Arc::clone(permits).try_acquire_many_owned(count) {
            return Ok(permit);
        }
        let waiting = Arc::clone(permits).acquire_many_owned(count);
        match limit {
            Some(window) => tokio::time::timeout(window, waiting).await.map_err(|_| {
                classify_abort(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "relay buffer admission timed out",
                ))
            })?,
            None => waiting.await,
        }
        .map_err(|_| io::Error::other("TCP relay buffer pool is unavailable"))
    }

    async fn acquire_pair(&self, limit: Option<Duration>) -> io::Result<BufferPair> {
        let permit = self.reserve(2, limit).await?;
        let first = self.take_buffer()?;
        let second = match self.take_buffer() {
            Ok(buffer) => buffer,
            Err(error) => {
                self.return_buffer(first);
                return Err(error);
            }
        };
        Ok(BufferPair {
            pool: self.clone(),
            first: Some(first),
            second: Some(second),
            _permit: permit,
        })
    }

    async fn acquire_single(&self, limit: Option<Duration>) -> io::Result<PooledBuffer> {
        let permit = self.reserve(1, limit).await?;
        let buffer = self.take_buffer()?;
        Ok(PooledBuffer {
            pool: self.clone(),
            buffer: Some(buffer),
            _permit: permit,
        })
    }

    fn take_buffer(&self) -> io::Result<Vec<u8>> {
        if let Some(buffer) = lock_recover(&self.inner.available).pop() {
            return Ok(buffer);
        }
        let mut buffer = Vec::new();
        buffer
            .try_reserve_exact(self.inner.buffer_bytes)
            .map_err(|_| io::Error::other("TCP relay buffer allocation failed"))?;
        buffer.resize(self.inner.buffer_bytes, 0);
        Ok(buffer)
    }

    fn return_buffer(&self, buffer: Vec<u8>) {
        let mut available = lock_recover(&self.inner.available);
        if available.len() < self.inner.max_buffers {
            available.push(buffer);
        }
    }
}

struct BufferPair {
    pool: BufferPool,
    first: Option<Vec<u8>>,
    second: Option<Vec<u8>>,
    _permit: OwnedSemaphorePermit,
}

impl BufferPair {
    fn buffers_mut(&mut self) -> io::Result<(&mut [u8], &mut [u8])> {
        match (self.first.as_deref_mut(), self.second.as_deref_mut()) {
            (Some(first), Some(second)) => Ok((first, second)),
            _ => Err(io::Error::other("TCP relay buffer lease is unavailable")),
        }
    }
}

impl Drop for BufferPair {
    fn drop(&mut self) {
        if let Some(first) = self.first.take() {
            self.pool.return_buffer(first);
        }
        if let Some(second) = self.second.take() {
            self.pool.return_buffer(second);
        }
    }
}

/// One pooled buffer and its permit, returned to the pool on every exit path.
struct PooledBuffer {
    pool: BufferPool,
    buffer: Option<Vec<u8>>,
    _permit: OwnedSemaphorePermit,
}

impl PooledBuffer {
    fn buffer_mut(&mut self) -> io::Result<&mut [u8]> {
        self.buffer
            .as_deref_mut()
            .ok_or_else(|| io::Error::other("TCP relay buffer lease is unavailable"))
    }
}

impl Drop for PooledBuffer {
    fn drop(&mut self) {
        if let Some(buffer) = self.buffer.take() {
            self.pool.return_buffer(buffer);
        }
    }
}

/// Buffered writes, including LINE's first QUIC chunk, share one reusable
/// deadline. Renew on each partial write and account only accepted bytes.
/// Quiet reads are unbounded. A caller without a stall policy allocates no timer.
struct BufferedSink<'a, W> {
    writer: W,
    ledger: &'a TransferLedger,
    inbound_to_outbound: bool,
    write_stall: Option<Duration>,
    idle: IdleDeadline,
}

impl<'a, W: AsyncWrite + Unpin> BufferedSink<'a, W> {
    fn new(
        writer: W,
        ledger: &'a TransferLedger,
        inbound_to_outbound: bool,
        write_stall: Option<Duration>,
    ) -> Self {
        Self {
            writer,
            ledger,
            inbound_to_outbound,
            write_stall,
            idle: IdleDeadline::new(),
        }
    }

    async fn write_payload(&mut self, mut payload: &[u8]) -> io::Result<()> {
        while !payload.is_empty() {
            let written = if let Some(window) = self.write_stall {
                self.idle.reset(window).map_err(pending_write_error)?;
                self.idle
                    .guard(self.writer.write(payload))
                    .await
                    .map_err(pending_write_error)?
            } else {
                self.writer.write(payload).await?
            };
            if written == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            record(self.ledger, self.inbound_to_outbound, written)?;
            payload = &payload[written..];
        }
        Ok(())
    }

    async fn copy_from(
        mut self,
        mut reader: impl AsyncRead + Unpin,
        buffer: &mut [u8],
        source_reset_is_eof: bool,
    ) -> io::Result<()> {
        loop {
            let read = match reader.read(buffer).await {
                Ok(read) => read,
                Err(error) if source_reset_is_eof && is_peer_reset(&error) => 0,
                Err(error) => return Err(error),
            };
            if read == 0 {
                break;
            }
            self.ledger.progress(read);
            let payload = buffer
                .get(..read)
                .ok_or_else(|| io::Error::other("TCP relay read exceeded its buffer"))?;
            self.write_payload(payload).await?;
        }
        let shutdown = if let Some(window) = self.write_stall {
            self.idle.reset(window).map_err(idle_io_error)?;
            self.idle
                .shutdown(&mut self.writer)
                .await
                .map_err(idle_io_error)
        } else {
            self.writer.shutdown().await
        };
        match shutdown {
            Err(error) if source_reset_is_eof && is_peer_gone(&error) => Ok(()),
            result => result,
        }
    }
}

/// Whether the error reports the source peer reset the connection.
fn is_peer_reset(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::ConnectionReset
}

/// Whether the error only reports the destination peer is already gone, which
/// carries no information once the direction is ending anyway.
fn is_peer_gone(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe | io::ErrorKind::NotConnected
    )
}

// Source bytes have been consumed even if the first write never advanced
// the ledger. An expired pending write must not become a clean teardown.
fn pending_write_error(error: IdleError) -> io::Error {
    classify_abort(idle_io_error(error))
}

/// Maps an idle-guard failure back to the relay's `io::Error` surface.
fn idle_io_error(error: IdleError) -> io::Error {
    match error {
        IdleError::Timeout => io::Error::new(io::ErrorKind::TimedOut, "raw relay idle timeout"),
        IdleError::Io(error) => error,
    }
}

fn record(ledger: &TransferLedger, inbound_to_outbound: bool, bytes: usize) -> io::Result<()> {
    ledger.progress(bytes);
    let bytes = u64::try_from(bytes).map_err(|_| io::Error::other("relay byte count overflow"))?;
    if inbound_to_outbound {
        ledger.add_inbound_to_outbound(bytes)
    } else {
        ledger.add_outbound_to_inbound(bytes)
    }
}

fn lock_recover<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// Process-lifetime splice pipe pool, after the Go/Xray model: pipes are
/// sized once at creation and reused without a single pipe syscall on a hit.
///
/// A pipe is returned only when it is fully drained; a pipe that still holds
/// unread bytes at relay end is discarded, never recycled across sessions.
/// Descriptor units travel with the pipe itself (`PooledPipe` drops the pipe
/// before releasing its units), so pool retention, in-flight use, and idle
/// shrink are all exactly accounted.
#[cfg(target_os = "linux")]
#[derive(Clone)]
struct PipePool {
    free: Arc<Mutex<Vec<PooledPipe>>>,
    keep: usize,
    fd_budget: FdBudget,
    stats: Arc<PipePoolStats>,
}

#[cfg(target_os = "linux")]
#[derive(Default)]
struct PipePoolStats {
    hits: AtomicU64,
    misses: AtomicU64,
    discards: AtomicU64,
    downgrades: AtomicU64,
    shrinks: AtomicU64,
}

/// Snapshot of pool counters for tests and future metrics surfaces.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PipePoolSnapshot {
    /// Immutable maximum number of idle pairs retained by this pool.
    pub retained_capacity: u64,
    /// Empty pipe pairs currently owned by the idle pool.
    pub retained_pairs: u64,
    /// Sum of queued bytes in retained pipes; `None` means inspection failed.
    pub pending_bytes: Option<u64>,
    /// Retrievals answered without any pipe syscall.
    pub hits: u64,
    /// Retrievals that created a pipe.
    pub misses: u64,
    /// Pipes discarded for holding unread bytes.
    pub discards: u64,
    /// Pipes created below the requested capacity (pipe-page cliff).
    pub downgrades: u64,
    /// Pipes closed because the pool was full on return.
    pub shrinks: u64,
}

#[cfg(target_os = "linux")]
struct PooledPipe {
    pair: PipePair,
    // Declared after the pipe: struct fields drop in declaration order, so
    // the pipe closes before its units are released.
    _units: FdPermit,
}

#[cfg(target_os = "linux")]
impl PipePool {
    fn new(keep: u32, fd_budget: FdBudget) -> Self {
        Self {
            free: Arc::new(Mutex::new(Vec::new())),
            keep: usize::try_from(keep).unwrap_or(usize::MAX),
            fd_budget,
            stats: Arc::new(PipePoolStats::default()),
        }
    }

    /// Returns a pipe with no syscall on a pool hit; creates one on a miss.
    ///
    /// A miss reserves two descriptor units before `pipe2`; a denied budget or
    /// a failed creation declines before any byte moves.
    fn take(&self) -> Option<PooledPipe> {
        if let Some(pipe) = lock_recover(&self.free).pop() {
            self.stats.hits.fetch_add(1, Ordering::Relaxed);
            return Some(pipe);
        }
        self.stats.misses.fetch_add(1, Ordering::Relaxed);
        let units = self.fd_budget.try_acquire(UNITS_SPLICE_DIRECTION)?;
        let pair = match PipePair::new() {
            Ok(pair) => pair,
            Err(_) => return None,
        };
        Some(PooledPipe {
            pair,
            _units: units,
        })
    }

    /// Returns a drained pipe to the pool, or discards it.
    ///
    /// A pipe that still holds unread bytes is never recycled: Go applies the
    /// same rule in `putPipe`. A returned pipe beyond the keep count is closed
    /// (its units release with it), which bounds idle retention.
    fn give_back(&self, pipe: PooledPipe) {
        let dirty = rr_linux::socket::pending_input(pipe.pair.read_fd())
            .map(|queued| queued > 0)
            .unwrap_or(true);
        if dirty {
            self.stats.discards.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let mut free = lock_recover(&self.free);
        if free.len() < self.keep {
            free.push(pipe);
        } else {
            self.stats.shrinks.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn snapshot(&self) -> PipePoolSnapshot {
        let free = lock_recover(&self.free);
        let pending_bytes = free.iter().try_fold(0_u64, |total, pipe| {
            total.checked_add(rr_linux::socket::pending_input(pipe.pair.read_fd()).ok()? as u64)
        });
        PipePoolSnapshot {
            retained_capacity: self.keep as u64,
            retained_pairs: free.len() as u64,
            pending_bytes,
            hits: self.stats.hits.load(Ordering::Relaxed),
            misses: self.stats.misses.load(Ordering::Relaxed),
            discards: self.stats.discards.load(Ordering::Relaxed),
            downgrades: self.stats.downgrades.load(Ordering::Relaxed),
            shrinks: self.stats.shrinks.load(Ordering::Relaxed),
        }
    }
}

/// Request 4 MiB only after Linux has automatically reached this same
/// effective size. An explicit request locks sizing and counts double.
#[cfg(target_os = "linux")]
pub(crate) const LANDING_SEND_REQUEST: u32 = 4 * 1024 * 1024;

#[cfg(target_os = "linux")]
#[derive(Clone)]
enum DownloadPolicy {
    Ingress,
    Landing(DownloadBudget),
}

#[cfg(target_os = "linux")]
#[derive(Clone)]
struct DownloadBudget {
    limit_unsent: bool,
    slots: Arc<Semaphore>,
    available: Arc<dyn Fn() -> bool + Send + Sync>,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DownloadWindow {
    Automatic { started: Instant },
    Expanded,
    Reduced { baseline_bytes: u64 },
}

#[cfg(target_os = "linux")]
struct DownloadProbe<'a> {
    budget: &'a DownloadBudget,
    next: u64,
    window: DownloadWindow,
}

#[cfg(target_os = "linux")]
impl<'a> DownloadProbe<'a> {
    const FIRST: u64 = LANDING_SEND_REQUEST as u64;
    const SAMPLE_STEP: u64 = 1024 * 1024;
    const STARTUP_END: u64 = 24 * Self::SAMPLE_STEP;

    fn new(budget: &'a DownloadBudget) -> Self {
        Self {
            budget,
            next: Self::FIRST,
            window: DownloadWindow::Automatic {
                started: Instant::now(),
            },
        }
    }

    // Only called after an actual pipe-to-socket EAGAIN. Fast paths and
    // short transfers need no socket option or per-chunk clock reads.
    fn blocked(&mut self, ledger: &TransferLedger, stream: &TcpStream) -> bool {
        if self.next == 0 {
            return false;
        }
        let written = ledger.outbound_to_inbound();
        if written < self.next {
            return false;
        }
        let first = self.next == Self::FIRST;
        self.next = 0;
        let DownloadWindow::Automatic { started } = self.window else {
            if self.window == DownloadWindow::Expanded && written > Self::STARTUP_END {
                return false;
            }
            let Ok(sample) = rr_linux::socket::tcp_delivery(stream) else {
                return false;
            };
            return self.review(written, sample, |request| {
                rr_linux::socket::request_send_buffer(stream, request).is_ok()
            });
        };
        if started.elapsed() < Duration::from_millis(100) || !(self.budget.available)() {
            return false;
        }
        let Some(activity) = ledger.activity() else {
            return false;
        };
        let Ok(permit) = self.budget.slots.clone().try_acquire_owned() else {
            return false;
        };
        let Ok(current) = rr_linux::socket::send_buffer_bytes(stream) else {
            return false;
        };
        let request = LANDING_SEND_REQUEST as usize;
        if current != request {
            // The automatic limit can still be growing at the first stall.
            // Allow one later observation before abandoning growth.
            if first && current < request {
                self.next = written.checked_add(Self::FIRST).unwrap_or(0);
            }
            return false;
        }
        if rr_linux::socket::request_send_buffer(stream, request).is_err() {
            return false;
        }
        // Allow space for unacknowledged data without filling the rest
        // of the enlarged queue with bytes waiting for their first send.
        if self.budget.limit_unsent
            && rr_linux::socket::limit_unsent(stream, LANDING_SEND_REQUEST / 2).is_ok()
        {
            self.window = DownloadWindow::Expanded;
            self.next = written.checked_add(Self::SAMPLE_STEP).unwrap_or(0);
        }
        activity.retain_send_capacity(permit);
        true
    }

    // A successful expansion keeps its entire permit even when we later
    // reduce the queue. A decrease cannot make this splice writable.
    fn review(
        &mut self,
        written: u64,
        sample: rr_linux::socket::TcpDelivery,
        resize: impl FnOnce(usize) -> bool,
    ) -> bool {
        let floor = u64::from(sample.min_rtt_us);
        let delay = u64::from(sample.rtt_us);
        let Some(product) = sample.bytes_per_second.checked_mul(floor) else {
            return false;
        };
        let bdp = product / 1_000_000;
        if floor == 0 || delay == 0 || bdp == 0 {
            return false;
        }

        // If five thirds of BDP fits in the original 4 MiB, waiting
        // for a large RTT increase can already cost a competing socket
        // a retransmission. Keep more headroom for larger paths.
        let queued = |bytes: u64| {
            let scale = if bytes <= Self::FIRST * 3 / 5 { 48 } else { 12 };
            delay * scale >= floor * (scale + 1)
        };
        match self.window {
            DownloadWindow::Automatic { .. } => return false,
            DownloadWindow::Expanded => {
                // Only intervene during fast startup with visible queueing
                // and a measured pipe that fits within the original budget.
                if queued(bdp)
                    && sample.pacing_bytes_per_second != u64::MAX
                    && sample.pacing_bytes_per_second > sample.bytes_per_second.saturating_mul(2)
                    && (Self::FIRST * 3 / 8..Self::FIRST).contains(&bdp)
                {
                    // Linux doubles the request. On smaller paths two
                    // measured BDPs leave room for accounting and ACKs
                    // without forcing the queue back up to 4 MiB.
                    let request = (bdp * 5 / 6).max(bdp.min(Self::FIRST / 2));
                    if !resize(request as usize) {
                        return false;
                    }
                    self.window = DownloadWindow::Reduced {
                        baseline_bytes: bdp,
                    };
                } else if written >= Self::STARTUP_END {
                    return false;
                }
            }
            DownloadWindow::Reduced { baseline_bytes } => {
                // Reopen once when delivery rises and the delay drains.
                if !queued(baseline_bytes) && bdp > baseline_bytes + baseline_bytes / 16 {
                    return (self.budget.available)() && resize(LANDING_SEND_REQUEST as usize);
                }
            }
        }
        self.next = written.checked_add(Self::SAMPLE_STEP).unwrap_or(0);
        false
    }
}

#[cfg(target_os = "linux")]
#[derive(Clone)]
struct SplicePool {
    downloads: Option<DownloadPolicy>,
    permits: Arc<Semaphore>,
    fd_budget: FdBudget,
    pipes: Option<PipePool>,
}

#[cfg(target_os = "linux")]
impl SplicePool {
    fn new(max_relays: u32, fd_budget: FdBudget, pipe_pool: Option<(bool, u32)>) -> Self {
        Self {
            downloads: None,
            permits: Arc::new(Semaphore::new(
                usize::try_from(max_relays).unwrap_or(usize::MAX),
            )),
            pipes: pipe_pool.and_then(|(enabled, keep)| {
                enabled.then(|| PipePool::new(keep, fd_budget.clone()))
            }),
            fd_budget,
        }
    }

    /// Attempts one splice relay, reserving descriptors before creating them.
    ///
    /// The production trace reached `pipe2(...) = -1 EMFILE` because two pipe
    /// pairs — four descriptors — were created with no reservation at all. The
    /// four units are acquired *before* `pipe2`, and the permit is owned by the
    /// same object as the pipes, so every completion, error and cancellation
    /// path releases it.
    ///
    /// Declining is safe here because it happens before any byte is
    /// transferred: the caller falls through to the buffered backend without
    /// replaying anything.
    fn reserve_descriptors(&self) -> Option<FdPermit> {
        self.fd_budget.try_acquire(UNITS_SPLICE_RELAY)
    }

    async fn try_relay(
        &self,
        inbound: &TcpStream,
        outbound: &TcpStream,
        ledger: &TransferLedger,
        io: RelayIo,
    ) -> io::Result<Option<()>> {
        let Ok(permit) = Arc::clone(&self.permits).try_acquire_owned() else {
            return Ok(None);
        };
        if let Some(pool) = &self.pipes {
            let result = self
                .try_relay_pooled(pool, inbound, outbound, ledger, io)
                .await;
            drop(permit);
            return result;
        }
        let Some(fd_permit) = self.reserve_descriptors() else {
            return Ok(None);
        };
        let pipes = match SplicePipes::new(fd_permit) {
            Ok(pipes) => pipes,
            Err(_) => return Ok(None),
        };
        for pipe in [&pipes.uplink, &pipes.downlink] {
            if pipe.capacity() < SPLICE_PIPE_CAPACITY {
                ledger.note_pipe_downgrade(SPLICE_PIPE_CAPACITY, pipe.capacity());
            }
        }
        let _permit = permit;
        let uplink = splice_direction(inbound, outbound, &pipes.uplink, None, ledger, true, io);
        let downlink = splice_direction(
            outbound,
            inbound,
            &pipes.downlink,
            self.downloads.as_ref(),
            ledger,
            false,
            io,
        );
        tokio::try_join!(uplink, downlink)?;
        Ok(Some(()))
    }

    /// Runs one bilateral relay on pooled pipes and returns both afterwards.
    #[cfg(target_os = "linux")]
    async fn try_relay_pooled(
        &self,
        pool: &PipePool,
        inbound: &TcpStream,
        outbound: &TcpStream,
        ledger: &TransferLedger,
        io: RelayIo,
    ) -> io::Result<Option<()>> {
        let Some(uplink_pipe) = pool.take() else {
            return Ok(None);
        };
        let Some(downlink_pipe) = pool.take() else {
            pool.give_back(uplink_pipe);
            return Ok(None);
        };
        for pipe in [&uplink_pipe.pair, &downlink_pipe.pair] {
            if pipe.capacity() < SPLICE_PIPE_CAPACITY {
                ledger.note_pipe_downgrade(SPLICE_PIPE_CAPACITY, pipe.capacity());
                pool.stats.downgrades.fetch_add(1, Ordering::Relaxed);
            }
        }
        let result = {
            let uplink =
                splice_direction(inbound, outbound, &uplink_pipe.pair, None, ledger, true, io);
            let downlink = splice_direction(
                outbound,
                inbound,
                &downlink_pipe.pair,
                self.downloads.as_ref(),
                ledger,
                false,
                io,
            );
            tokio::try_join!(uplink, downlink)
        };
        pool.give_back(uplink_pipe);
        pool.give_back(downlink_pipe);
        result?;
        Ok(Some(()))
    }

    /// Attempts one single-direction splice relay: one permit, two descriptor
    /// units, one pipe pair.
    ///
    /// Every decline happens before any byte moves — pool exhausted, descriptor
    /// budget denied, or `pipe2` failed — so the caller falls through to the
    /// buffered backend without replaying anything.
    async fn try_relay_direction(
        &self,
        source: &mut OwnedReadHalf,
        destination: &mut OwnedWriteHalf,
        direction: RelayDirection,
        ledger: &TransferLedger,
        write_stall: Option<Duration>,
    ) -> io::Result<Option<()>> {
        let Ok(_permit) = Arc::clone(&self.permits).try_acquire_owned() else {
            return Ok(None);
        };
        if let Some(pool) = &self.pipes {
            let Some(pooled) = pool.take() else {
                return Ok(None);
            };
            let pipe = &pooled.pair;
            if pipe.capacity() < SPLICE_PIPE_CAPACITY {
                ledger.note_pipe_downgrade(SPLICE_PIPE_CAPACITY, pipe.capacity());
                pool.stats.downgrades.fetch_add(1, Ordering::Relaxed);
            }
            let result = splice_owned_direction(
                source,
                destination,
                pipe,
                self.downloads.as_ref(),
                ledger,
                direction.is_inbound_to_outbound(),
                write_stall,
            )
            .await;
            pool.give_back(pooled);
            result?;
            return Ok(Some(()));
        }
        let Some(fd_permit) = self.fd_budget.try_acquire(UNITS_SPLICE_DIRECTION) else {
            return Ok(None);
        };
        // The permit binds before the pipe exists: locals drop in reverse
        // declaration order, so the pipe closes first and its two units are
        // released only afterwards — the budget never shows capacity for a
        // descriptor that is still open. A pipe2 failure drops the permit
        // with nothing created.
        let _fd_permit = fd_permit;
        let pipe = match PipePair::new() {
            Ok(pipe) => pipe,
            Err(_) => return Ok(None),
        };
        if pipe.capacity() < SPLICE_PIPE_CAPACITY {
            ledger.note_pipe_downgrade(SPLICE_PIPE_CAPACITY, pipe.capacity());
        }
        splice_owned_direction(
            source,
            destination,
            &pipe,
            self.downloads.as_ref(),
            ledger,
            direction.is_inbound_to_outbound(),
            write_stall,
        )
        .await?;
        Ok(Some(()))
    }
}

/// Two pipe pairs and the four descriptor units that account for them.
///
/// The permit lives in the same object as the descriptors, so it cannot outlive
/// them and cannot be forgotten on an error path.
#[cfg(target_os = "linux")]
struct SplicePipes {
    uplink: PipePair,
    downlink: PipePair,
    _fd_permit: FdPermit,
}

#[cfg(target_os = "linux")]
impl SplicePipes {
    fn new(fd_permit: FdPermit) -> io::Result<Self> {
        // If the second pair fails, the first is dropped by `?` — closing its
        // two descriptors — and `fd_permit` is dropped with it, releasing all
        // four units. Releasing two units that were never spent is the
        // conservative direction: the reservation outlived nothing.
        Ok(Self {
            uplink: PipePair::new()?,
            downlink: PipePair::new()?,
            _fd_permit: fd_permit,
        })
    }
}

#[cfg(target_os = "linux")]
struct PipePair {
    inner: rr_linux::pipe::NonblockingPipe,
}

/// Target pipe capacity for splice relays.
///
/// A splice call is availability-limited, not chunk-limited, so a larger pipe
/// only helps when the kernel has more than the default 64 KiB ready — exactly
/// the sustained-stream case where splice call rate dominates. Measured on the
/// loopback reference workload, sustained senders keep 250–500 KiB queued:
/// 512 KiB halves the splice syscall rate and server CPU per GiB against
/// 256 KiB, while 1 MiB showed no further gain. 512 KiB stays at or below the
/// default 1 MiB unprivileged `pipe-max-size`.
#[cfg(target_os = "linux")]
const SPLICE_PIPE_CAPACITY: usize = 512 * 1024;

#[cfg(target_os = "linux")]
impl PipePair {
    fn new() -> io::Result<Self> {
        rr_linux::pipe::NonblockingPipe::open(SPLICE_PIPE_CAPACITY)
            .map(|inner| Self { inner })
            .map_err(io::Error::from)
    }

    fn read_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.inner.read_fd()
    }
    fn write_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.inner.write_fd()
    }
    fn capacity(&self) -> usize {
        // A splice length is only an upper bound. Never use this estimate
        // as evidence that short reads reflect the link rather than the pipe.
        self.inner.capacity().unwrap_or(SPLICE_PIPE_CAPACITY / 4)
    }
}

#[cfg(target_os = "linux")]
async fn splice_direction(
    source: &TcpStream,
    destination: &TcpStream,
    pipe: &PipePair,
    downloads: Option<&DownloadPolicy>,
    ledger: &TransferLedger,
    inbound_to_outbound: bool,
    io: RelayIo,
) -> io::Result<()> {
    splice_pump(
        source,
        destination,
        pipe,
        downloads,
        ledger,
        inbound_to_outbound,
        io,
    )
    .await?;
    rr_linux::socket::shutdown_write(destination)
        .map_err(io::Error::from)
        .or_else(|error| {
            if io.source_reset_is_eof && is_peer_gone(&error) {
                Ok(())
            } else {
                Err(error)
            }
        })
}

/// Splices one direction between owned socket halves until source EOF.
///
/// The halves share their sockets' existing reactor registrations, so
/// readiness comes from the streams behind them (`AsRef<TcpStream>`) rather
/// than from new `AsyncFd` registrations, which would fail with a duplicate
/// epoll entry. Source EOF gracefully shuts down the destination write side
/// through the owned half; the peer direction is unaffected.
#[cfg(target_os = "linux")]
async fn splice_owned_direction(
    source: &mut OwnedReadHalf,
    destination: &mut OwnedWriteHalf,
    pipe: &PipePair,
    downloads: Option<&DownloadPolicy>,
    ledger: &TransferLedger,
    inbound_to_outbound: bool,
    write_stall: Option<Duration>,
) -> io::Result<()> {
    splice_pump(
        source.as_ref(),
        destination.as_ref(),
        pipe,
        downloads,
        ledger,
        inbound_to_outbound,
        RelayIo {
            write_stall,
            source_reset_is_eof: false,
            batch_downlink: false,
        },
    )
    .await?;
    destination.shutdown().await
}

/// Give a burst of short reads a chance to accumulate in the kernel.
/// Applied only after the pipe has drained and accounting is complete.
/// A long read or a small control message immediately breaks the streak.
#[cfg(target_os = "linux")]
#[derive(Default)]
struct DownloadBatch {
    checkpoint: Option<(u64, Instant)>,
    limited: bool,
    previous_small: Option<Instant>,
}

#[cfg(target_os = "linux")]
impl DownloadBatch {
    const WINDOW: u64 = 2 * 1024 * 1024;
    const DELAY: Duration = Duration::from_millis(1);

    fn for_pipe(io: RelayIo, uplink: bool, capacity: Option<usize>) -> Option<Self> {
        // A downgraded pipe can force short reads even on a busy link.
        (io.batch_downlink && !uplink && capacity? >= 64 * 1024).then(Self::default)
    }

    fn after_write(&mut self, bytes: usize, total: u64, clock: impl Fn() -> Instant) -> bool {
        if total < Self::WINDOW {
            return false;
        }
        // Skip the first window to avoid timing connection setup. A full sample must
        // take at least 128 ms before we consider batching small reads.
        if let Some((last, at)) = self.checkpoint {
            if total - last >= Self::WINDOW {
                let now = clock();
                self.limited = now.duration_since(at) >= Duration::from_millis(128);
                self.checkpoint = Some((total, now));
            }
        } else {
            self.checkpoint = Some((total, clock()));
        }
        if !self.limited || !(1024..32 * 1024).contains(&bytes) {
            self.previous_small = None;
            return false;
        }
        let now = clock();
        self.previous_small
            .replace(now)
            .is_some_and(|previous| now.duration_since(previous) <= Duration::from_millis(4))
    }
}

/// Moves bytes source -> pipe -> destination until source EOF.
///
/// Every transferred byte is recorded in the shared ledger only after the
/// destination accepted it, so a byte is never claimed before it moved.
///
/// With `write_stall` set, one idle window is armed per chunk and shared by that
/// chunk's splice-in and splice-out steps: steady progress never times out,
/// while a stalled peer ends the direction with [`io::ErrorKind::TimedOut`]
/// instead of parking on its pipes and permits forever. `None` keeps the
/// unbounded behavior without arming a write deadline.
///
/// With `source_reset_is_eof`, a source reset ends the direction like an EOF;
/// see [`RelayContext::source_reset_is_eof`].
#[cfg(target_os = "linux")]
async fn splice_pump(
    source: &TcpStream,
    destination: &TcpStream,
    pipe: &PipePair,
    downloads: Option<&DownloadPolicy>,
    ledger: &TransferLedger,
    inbound_to_outbound: bool,
    io: RelayIo,
) -> io::Result<()> {
    let policy = downloads.filter(|_| !inbound_to_outbound && ledger.activity().is_some());
    let budget = match policy {
        Some(DownloadPolicy::Landing(budget)) => Some(budget),
        _ => None,
    };
    // Store the transfer once. Passing it by value through the observer
    // would enlarge the future even on directions that never opt in.
    let transfer = std::pin::pin!(splice_transfer(
        source,
        destination,
        pipe,
        budget,
        ledger,
        inbound_to_outbound,
        io,
    ));
    if matches!(policy, Some(DownloadPolicy::Ingress)) {
        startup::watch(destination, ledger, transfer).await
    } else {
        transfer.await
    }
}

#[cfg(target_os = "linux")]
async fn splice_transfer(
    source: &TcpStream,
    destination: &TcpStream,
    pipe: &PipePair,
    downloads: Option<&DownloadBudget>,
    ledger: &TransferLedger,
    inbound_to_outbound: bool,
    io: RelayIo,
) -> io::Result<()> {
    use tokio::io::Interest;

    let chunk_bytes = pipe.capacity();
    let mut batch = DownloadBatch::for_pipe(io, inbound_to_outbound, pipe.inner.capacity());
    let RelayIo {
        write_stall,
        source_reset_is_eof,
        ..
    } = io;
    let mut probe = downloads.map(DownloadProbe::new);
    let mut idle = write_stall.map(|_| IdleDeadline::new());
    loop {
        let read = source
            .async_io(Interest::READABLE, || {
                rr_linux::pipe::splice_nonblocking(source, pipe.write_fd(), chunk_bytes)
                    .map_err(io::Error::from)
            })
            .await;
        let read = match read {
            Ok(read) => read,
            Err(error) if source_reset_is_eof && is_peer_reset(&error) => return Ok(()),
            Err(error) => return Err(error),
        };
        if read == 0 {
            return Ok(());
        }

        ledger.progress(read);
        let mut pending = read;
        while pending != 0 {
            if let (Some(idle), Some(window)) = (&mut idle, write_stall) {
                idle.reset(window).map_err(pending_write_error)?;
            }
            let write = destination.async_io(Interest::WRITABLE, || {
                let attempt =
                    || rr_linux::pipe::splice_nonblocking(pipe.read_fd(), destination, pending);
                let result = attempt();
                if matches!(result, Err(rr_linux::Errno::AGAIN))
                    && let Some(probe) = &mut probe
                    && probe.blocked(ledger, destination)
                {
                    // Retest before clearing reactor readiness. The extra
                    // capacity can make this very splice writable.
                    return attempt().map_err(io::Error::from);
                }
                result.map_err(io::Error::from)
            });
            let written = match &mut idle {
                Some(idle) => idle.guard(write).await.map_err(pending_write_error)?,
                None => write.await?,
            };
            if written == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "splice destination accepted zero bytes",
                ));
            }
            pending = pending.saturating_sub(written);
            record(ledger, inbound_to_outbound, written)?;
        }
        if let Some(batch) = &mut batch
            && batch.after_write(read, ledger.outbound_to_inbound(), Instant::now)
        {
            // The pipe is empty. No write deadline or payload is pending.
            // This is a scheduling hint, subject to timer granularity.
            tokio::time::sleep(DownloadBatch::DELAY).await;
        }
    }
}

#[cfg(test)]
mod tests;
