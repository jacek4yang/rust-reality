//! Structured log events and their sinks.
//!
//! `LogEvent` enumerates the events servers and clients emit. `Logger` filters by
//! level, encodes JSON or a text summary, and writes to stderr, a
//! `RotatingFile` (bounded by `MAX_MANAGED_ROTATIONS`), or nowhere.

use std::{
    error::Error,
    ffi::OsString,
    fmt,
    fs::{self, File, OpenOptions},
    io::{self, IsTerminal, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU8, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use serde::Serialize;

use super::FailureDetail;
use crate::config::node::{
    Role,
    log::{FileLogConfig, LogConfig, LogFormat, LogLevel, LogOutput},
};

const MAX_MANAGED_ROTATIONS: u16 = 64;

/// A bounded admission resource whose exhaustion is safe to report.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AdmissionResource {
    /// Total accepted connections.
    Connections,
    /// Concurrent unauthenticated handshakes.
    Handshakes,
    /// Concurrent DNS resolution permits.
    DnsLookups,
    /// Accepted Handoff/NXR sockets that have sent no protocol bytes.
    PreAuthIdleConnections,
    /// Concurrent cover fallbacks.
    Fallbacks,
    /// Concurrent expensive cryptographic operations.
    CryptoOperations,
    /// Pending and committed replay entries.
    ReplayEntries,
    /// Direct outbound connection attempts.
    DirectConnections,
    /// Process file descriptors admitted against the derived budget.
    FileDescriptors,
}

/// A fixed rejection category that cannot carry credentials or packet contents.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectionReason {
    /// Admission limit reached.
    ResourceLimit,
    /// Absolute deadline elapsed.
    Timeout,
    /// Authentication failed and fallback was unavailable.
    Authentication,
    /// Protocol input was malformed.
    Protocol,
    /// Selected route could not be completed.
    Outbound,
    /// The accepted socket could not be configured for proxy use.
    ///
    /// This is deliberately distinct from every listener-level category: a
    /// `TCP_NODELAY` failure affects one connection and must never be reported,
    /// or handled, as a listener failure.
    SocketConfiguration,
}

/// One backend's startup capability, with a fixed decline category.
///
/// Neither field can carry a target, an SNI value, or a payload: both are fixed
/// identifiers chosen from closed vocabularies.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackendStatus {
    /// The backend identifier.
    pub backend: &'static str,
    /// Whether the backend is usable.
    pub available: bool,
    /// The fixed decline category when the backend is unusable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decline_reason: Option<&'static str>,
}

/// Client failure categories exclude request contents and arbitrary error strings.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientFailure {
    LocalProtocol,
    LocalIo,
    LineConfiguration,
    LineSelection,
    LineDial,
    LineHandshake,
    LineSession,
    Relay,
}

/// Structured operational events whose fields deliberately exclude secrets.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum LogEvent {
    /// A loopback proxy listener is ready.
    ClientListening {
        protocol: &'static str,
        address: SocketAddr,
        line_group: String,
    },
    /// No destination name, request bytes or credential can enter this record.
    ClientFailure {
        protocol: &'static str,
        address: SocketAddr,
        cause: ClientFailure,
        #[serde(skip_serializing_if = "Option::is_none")]
        errno: Option<i32>,
    },
    /// Debug proof that an immutable generation has released its final owner.
    GenerationRetired {
        /// Retired immutable generation.
        generation: u64,
    },
    /// Debug snapshot of listener-owned tasks, including completed unreaped tasks.
    ConnectionTaskOwnership {
        /// Bound listener, already present in startup diagnostics.
        address: SocketAddr,
        /// Tasks still owned by this listener's join set.
        tracked_tasks: usize,
    },
    /// Off-path debug snapshot of current process resource ownership.
    ResourceOwnership {
        /// In-flight authentication handshakes.
        handshakes: u64,
        /// In-flight cover fallback operations.
        fallbacks: u64,
        /// In-flight cryptographic operations.
        crypto_operations: u64,
        /// DNS permits held until the underlying lookup finishes.
        dns_lookups: u64,
        /// Accepted zero-byte sockets still owning pre-auth-idle permits.
        pre_auth_idle_connections: u64,
        /// Immutable capacity for these unauthenticated idle sockets.
        pre_auth_idle_capacity: u64,
        /// Immutable descriptor admission capacity.
        fd_capacity: u64,
        /// Immutable idle pipe retention bound, when supported.
        pipe_pair_capacity: Option<u64>,
        /// Process-wide ready plus connecting warm-socket capacity.
        warm_socket_capacity: u64,
        /// Total immutable replay capacity across the process's caches.
        replay_capacity: u64,
        /// Longest configured replay retention interval.
        replay_expiry_ms: u64,
        /// Longest existing connection recovery deadline.
        retirement_deadline_ms: u64,
        /// Current immutable generation.
        generation: u64,
        /// All live admitted connections, including bounded pre-auth idle sockets.
        admitted_connections: u64,
        /// Occupied REALITY, Handoff and NXR replay entries after expiry maintenance.
        replay_entries: u64,
        /// Held process descriptor permits, including pre-creation reservations.
        fd_units_in_use: u64,
        /// Idle retained pipe pairs, when supported by this platform.
        retained_pipe_pairs: Option<u64>,
        /// Queued bytes in idle pipes; absent when inspection failed.
        retained_pipe_bytes: Option<u64>,
        /// Warm sockets held by the process-lifetime authority.
        warm_ready: u64,
        /// Speculative connections held by that authority.
        warm_connecting: u64,
    },
    /// Bind phase complete. Counts reflect sockets that actually bound.
    ServerReady {
        role: Role,
        version: &'static str,
        generation: u64,
        protocol: &'static str,
        tcp_listeners: usize,
        udp_listeners: usize,
    },
    /// Process gauges sampled by the resource monitor, never on the packet path.
    RuntimeStatus {
        role: Role,
        generation: u64,
        admitted_connections: u64,
        connection_ceiling: u64,
        handshakes: u64,
        fd_units_in_use: u64,
        fd_capacity: u64,
        fd_pressure_state: &'static str,
        warm_ready: u64,
        warm_connecting: u64,
        pressure_state: &'static str,
        memory_bytes_in_use: Option<u64>,
        memory_source: Option<&'static str>,
    },
    /// Cumulative totals since this Handoff UDP listener bound, across reloads.
    HandoffUdpStatus {
        address: SocketAddr,
        sessions_opened: u64,
        sessions_closed: u64,
        uplink_datagrams: u64,
        downlink_datagrams: u64,
        blocked_datagrams: u64,
        rejected_packets: u64,
        refused_opens: u64,
    },
    /// Process startup began.
    ServerStarting,
    /// A complete validated configuration was published.
    ConfigurationPublished {
        /// Snapshot generation.
        generation: u64,
    },
    /// A listener became ready.
    ListenerStarted {
        /// Validated inbound tag.
        tag: String,
        /// Bound address.
        address: SocketAddr,
    },
    /// One family of an `auto` listener was unavailable at startup.
    ListenerFamilyUnavailable {
        /// Validated inbound tag.
        tag: String,
        /// Stable family name.
        family: &'static str,
        /// Address whose bind failed.
        address: SocketAddr,
        /// Raw operating-system error number, when present.
        errno: Option<i32>,
    },
    /// Final active/unavailable family set for one logical listener.
    ListenerTopologyActive {
        /// Validated inbound tag.
        tag: String,
        /// Families with active sockets.
        active_families: Vec<&'static str>,
        /// Degradable families that were unavailable.
        unavailable_families: Vec<&'static str>,
    },
    /// Immutable process-wide outbound startup decision.
    OutboundNetworkInitialized {
        /// Configured dialing mode.
        mode: &'static str,
        /// Initial process-wide primary family.
        primary_family: &'static str,
        /// Kernel route/source evidence for IPv4.
        ipv4_available: bool,
        /// Kernel route/source evidence for IPv6.
        ipv6_available: bool,
    },
    /// A connection was accepted. Emitted only at debug level.
    ConnectionAccepted {
        /// Remote address.
        peer: SocketAddr,
    },
    /// The non-secret cover-derived TLS record plan selected for an authenticated session.
    CoverFlightSelected {
        /// Whether the generated flight includes compatibility ChangeCipherSpec.
        emit_ccs: bool,
        /// Fixed layout category: `coalesced` or `positional`.
        layout: &'static str,
        /// Generated encrypted-record wire lengths in order.
        wire_lens: Vec<usize>,
        /// Optional fifth fake-ticket ApplicationData wire length.
        #[serde(skip_serializing_if = "Option::is_none")]
        nst_wire_len: Option<usize>,
        /// Bytes retained while classifying the cover flight.
        retained_prefix_bytes: usize,
        /// SHA-256 of those retained bytes; never payload bytes themselves.
        retained_prefix_sha256: String,
    },
    /// One bounded cover-pool summary emitted when its generation retires.
    CoverPoolSummary {
        /// Immutable runtime generation that owned the pool.
        generation: u64,
        /// TCP-established sockets still ready at retirement.
        pool_ready: u32,
        /// Speculative dials still pending at retirement.
        pool_connecting: u32,
        /// Checked-out cover transactions still active at retirement.
        pool_in_use: u64,
        /// Total non-waiting checkout attempts.
        pool_checkout_total: u64,
        /// Attempts that acquired an established socket.
        pool_checkout_hit: u64,
        /// Attempts that found no usable established socket.
        pool_checkout_miss: u64,
        /// Misses that used the ordinary cold connection path.
        pool_cold_fallback: u64,
        /// Speculative cover connection failures.
        pool_connect_failure: u64,
        /// Dial failures classified without endpoint or error-message labels.
        pool_connect_timeout: u64,
        pool_connect_resource: u64,
        pool_connect_policy: u64,
        pool_connect_io: u64,
        /// Current speculative-dial failure streak and remaining backoff.
        pool_failure_streak: u32,
        pool_backoff_remaining_ms: u64,
        /// Idle sockets discarded as closed or expired.
        pool_stale_discard: u64,
        /// Speculative dials submitted by the controller.
        pool_refill: u64,
        /// Final adaptive ready target.
        pool_target_ready: u32,
        /// Adaptive upward target transitions.
        pool_growth: u64,
        /// Adaptive downward target transitions.
        pool_shrink: u64,
        /// Demand-rate EWMA observed by the adaptive controller.
        arrival_rate_ewma: String,
        /// TCP establishment-latency EWMA in milliseconds.
        connect_latency_ewma_ms: String,
        /// Recent bounded burst demand retained by the controller.
        recent_burst: String,
    },
    /// One endpoint-secret-free downstream warm-pool summary at generation retirement.
    TransportPoolSummary {
        /// Closed transport class: `handoff`, `nxr`, or `socks5`.
        transport: &'static str,
        generation: u64,
        pool_ready: u32,
        pool_connecting: u32,
        pool_in_use: u64,
        pool_checkout_total: u64,
        pool_checkout_hit: u64,
        pool_checkout_miss: u64,
        pool_cold_fallback: u64,
        pool_connect_failure: u64,
        /// Dial failures classified without endpoint or error-message labels.
        pool_connect_timeout: u64,
        pool_connect_resource: u64,
        pool_connect_policy: u64,
        pool_connect_io: u64,
        /// Current speculative-dial failure streak and remaining backoff.
        pool_failure_streak: u32,
        pool_backoff_remaining_ms: u64,
        pool_stale_discard: u64,
        pool_refill: u64,
        pool_target_ready: u32,
        pool_growth: u64,
        pool_shrink: u64,
        arrival_rate_ewma: String,
        connect_latency_ewma_ms: String,
        recent_burst: String,
    },
    /// One bounded cover-profile summary emitted when its generation retires.
    CoverProfileSummary {
        /// Immutable runtime generation that owned the cache and collector.
        generation: u64,
        /// Closed aggregate lifecycle state at generation retirement.
        cover_profile_state: &'static str,
        /// Successfully generated authenticated profile flights.
        cover_profile_hit: u64,
        /// Exact-class lookup misses, including startup and stale profiles.
        cover_profile_miss: u64,
        /// Expired profiles rejected before use.
        cover_profile_stale: u64,
        /// Classes whose controlled observations did not reach consensus.
        cover_profile_unstable: u64,
        /// Immutable validated profile publications.
        cover_profile_refresh: u64,
        /// Bounded controlled collection failures.
        cover_profile_refresh_failure: u64,
        /// Controlled observations that disagreed semantically.
        cover_profile_disagreement: u64,
        /// Lookups attempted outside the active generation lifecycle.
        cover_profile_disabled: u64,
        /// Collection operations active at retirement.
        cover_profile_collecting: u32,
        /// Validated profile classes at retirement.
        cover_profile_validated: u32,
    },
    /// A connection completed. Emitted only at debug level.
    ConnectionClosed {
        /// Remote address.
        peer: SocketAddr,
    },
    /// A connection was rejected without logging raw input or credentials.
    ConnectionRejected {
        /// Remote address.
        peer: SocketAddr,
        /// Fixed safe category.
        reason: RejectionReason,
        /// Optional closed-vocabulary stage and cause; never raw error text.
        #[serde(skip_serializing_if = "Option::is_none")]
        failure: Option<FailureDetail>,
    },
    /// A bounded resource rejected additional work.
    AdmissionLimited {
        /// Resource category.
        resource: AdmissionResource,
    },
    /// A proposed configuration was rejected. The field is a validator-owned JSON path.
    ConfigurationRejected {
        /// Stable JSON path; never a value from the configuration.
        field: String,
    },
    /// A native Handoff UDP channel session ended on LANDING (ADR 0069).
    ///
    /// Debug evidence only: counts and the discovered packet size, never
    /// destinations, payload, or key material.
    HandoffUdpSessionEnded {
        /// Bound LINE peer of the session.
        peer: SocketAddr,
        /// Why the session ended.
        reason: HandoffUdpEndReason,
        /// Datagrams LANDING forwarded to destinations.
        uplink_datagrams: u64,
        /// Datagrams LANDING returned to LINE.
        downlink_datagrams: u64,
        /// LANDING→LINE packetization limit at the end.
        plpmtu: usize,
        /// Downlink datagrams sent as fragments.
        fragmented_datagrams: u64,
    },
    /// A Handoff landing listener was published with a key-rotation window
    /// still open: retired keys remain accepted.
    ///
    /// Emitted once per listener per published generation (startup and every
    /// reload), never per connection. A lingering retired key silently voids
    /// the forward-secrecy bound promised by the threat model, so the open
    /// window must stay visible until the retired keys are dropped. Counts
    /// only — never key material.
    HandoffRotationWindowOpen {
        /// Validated inbound tag.
        tag: String,
        /// Retired pre-shared keys still accepted.
        previous_pre_shared_keys: usize,
        /// Retired static private keys still accepted.
        previous_private_keys: usize,
    },
    /// One stable capability line per relay backend, emitted once at startup.
    ///
    /// Static capability declines are reported here and never repeated per
    /// connection, so an unavailable backend is loud once rather than silent.
    RelayBackendReport {
        /// Every backend with its fixed availability and decline category.
        backends: Vec<BackendStatus>,
    },
    /// The derived descriptor budget, emitted exactly once at startup.
    ///
    /// Every field is a process-wide integer. None can carry a target, a peer,
    /// or any configuration value.
    DescriptorBudgetReport {
        /// Measured soft `RLIMIT_NOFILE`.
        fd_soft_limit: u64,
        /// Measured hard `RLIMIT_NOFILE`.
        fd_hard_limit: u64,
        /// Descriptors reserved for the process lifetime.
        fd_fixed_reserve: u64,
        /// Descriptors held back as safety headroom.
        fd_safety_headroom: u64,
        /// Units admissible for dynamic work.
        fd_effective_budget: u64,
        /// Whether the configured peak exceeds the derived budget.
        fd_clamped: bool,
        /// The soft limit that would avoid clamping.
        fd_recommended_soft_limit: u64,
    },
    /// The bootstrap runtime plan, emitted exactly once at startup.
    ///
    /// Records the resolved resource mode, the tuning mode and objective, the
    /// effective Tokio pool sizes (explicitly sized in the dedicated posture,
    /// the tokio defaults otherwise), and whether the numeric policy was
    /// derived from the detected machine. Every field is a fixed identifier
    /// or a process-wide integer.
    RuntimePlanReport {
        /// The resolved resource mode.
        resource_mode: &'static str,
        /// The effective tuning mode.
        tuning_mode: &'static str,
        /// The configured tuning objective.
        objective: &'static str,
        /// The effective worker-thread count.
        worker_threads: usize,
        /// The effective blocking-pool size.
        max_blocking_threads: usize,
        /// Whether the numeric policy was machine-derived at startup.
        policy_derived: bool,
    },
    /// A descriptor-pressure state transition.
    ///
    /// Emitted only when the state changes, never per accept, so a sustained
    /// pressure condition costs two log lines rather than one per connection.
    DescriptorPressureChanged {
        /// Fixed state identifier.
        fd_pressure_state: &'static str,
        /// Units reserved at the transition.
        fd_units_in_use: u64,
        /// Total admissible units.
        fd_effective_budget: u64,
    },
    /// The detected machine view and resource-mode decisions, emitted exactly
    /// once at startup when `runtime.resourceMode` is `dedicated`.
    ///
    /// Every field is a machine- or process-wide quantity from a closed
    /// shape. None can carry a target, a peer or a configuration value.
    MachineReport {
        /// The configured resource mode.
        resource_mode: &'static str,
        /// Measured soft `RLIMIT_NOFILE` before any raise.
        fd_soft_limit: u64,
        /// Measured hard `RLIMIT_NOFILE`.
        fd_hard_limit: u64,
        /// The effective soft limit after a dedicated-mode raise attempt.
        fd_effective_soft_limit: u64,
        /// Whether a soft-limit raise was attempted.
        fd_soft_raise_attempted: bool,
        /// Whether the raise took effect.
        fd_soft_limit_raised: bool,
        /// Measured soft `RLIMIT_MEMLOCK`.
        memlock_soft_limit: u64,
        /// Measured hard `RLIMIT_MEMLOCK`.
        memlock_hard_limit: u64,
        /// Logical CPUs visible to the process.
        available_cpus: usize,
        /// Cgroup v2 `cpu.max` quota in microseconds, when set.
        #[serde(skip_serializing_if = "Option::is_none")]
        cpu_quota_us: Option<u64>,
        /// Cgroup v2 `cpu.max` period in microseconds, when detected.
        #[serde(skip_serializing_if = "Option::is_none")]
        cpu_period_us: Option<u64>,
        /// Cgroup v2 `cpuset.cpus.effective`, when detected.
        #[serde(skip_serializing_if = "Option::is_none")]
        cpuset_effective: Option<String>,
        /// Memory quantity source: `cgroup_v2`, `proc_meminfo` or `unavailable`.
        memory_source: &'static str,
        /// Cgroup v2 `memory.current` at detection, when readable.
        #[serde(skip_serializing_if = "Option::is_none")]
        memory_current: Option<u64>,
        /// Cgroup v2 `memory.high`, when set to a finite value.
        #[serde(skip_serializing_if = "Option::is_none")]
        memory_high: Option<u64>,
        /// Cgroup v2 `memory.max`, when set to a finite value.
        #[serde(skip_serializing_if = "Option::is_none")]
        memory_max: Option<u64>,
        /// The effective memory total used for budget derivation.
        memory_total: u64,
    },
    /// A combined resource-pressure state transition.
    ///
    /// Emitted only when the effective state changes, never per sample, so a
    /// sustained condition costs two log lines rather than one per second.
    /// The memory sampler switched measurement sources (e.g. cgroup file
    /// became unreadable and the monitor fell back to RSS).
    MemorySamplerChanged {
        /// The previous measurement source.
        from: &'static str,
        /// The source now in use.
        to: &'static str,
    },
    /// The effective resource-pressure state changed.
    ResourcePressureChanged {
        /// The effective state: the worst of the descriptor and memory
        /// dimensions.
        pressure_state: &'static str,
        /// The descriptor dimension at the transition.
        fd_pressure_state: &'static str,
        /// Sampled memory usage at the transition, when readable.
        #[serde(skip_serializing_if = "Option::is_none")]
        memory_bytes_in_use: Option<u64>,
        /// The memory pressure-enter watermark in effect.
        memory_pressure_enter: u64,
        /// The memory critical-enter watermark in effect.
        memory_critical_enter: u64,
    },
    /// One adaptive-controller soft-ceiling transition.
    ///
    /// Emitted once per knob change, never per tick: a steady state costs
    /// nothing and a flap is bounded by the controller's dwell.
    AdaptiveCeilingChanged {
        /// Stable knob identifier, e.g. `resourceGovernor.maxConnections`.
        knob: &'static str,
        /// Why the ceiling moved: `critical-pressure`, `high-utilization`,
        /// or `low-utilization`.
        reason: &'static str,
        /// Previous soft ceiling.
        from: u64,
        /// New soft ceiling.
        to: u64,
        /// The knob's documented minimum.
        floor: u64,
        /// The knob's startup-derived hard bound.
        ceiling: u64,
    },
    /// The adaptive controller could not rewrite its status file.
    ///
    /// Emitted once per failed publish attempt; attempts happen only at
    /// startup and on transitions, so a broken path cannot spam the log.
    AdaptiveStatusWriteFailed {
        /// The configured status-file path.
        path: String,
        /// The I/O failure.
        error: String,
    },
    /// A recoverable listener accept error.
    ///
    /// The raw errno is included because diagnosing the incident this event
    /// exists for required exactly that number, and a errno carries no
    /// connection-specific information.
    AcceptErrorRecovered {
        /// Bound listener address.
        address: SocketAddr,
        /// Fixed error class.
        accept_error_class: &'static str,
        /// Raw operating-system error number, when the error carried one.
        #[serde(skip_serializing_if = "Option::is_none")]
        errno: Option<i32>,
        /// Backoff applied before the next accept attempt.
        accept_backoff_ms: u64,
    },
    /// Bounded per-connection completion counters. Emitted only at debug level.
    ConnectionCompleted {
        /// The same peer already reported at accept and close.
        peer: SocketAddr,
        /// Session wall-clock duration.
        duration_ms: u64,
        /// Client bytes delivered to the destination.
        uplink_bytes: u64,
        /// Destination bytes delivered to the client.
        downlink_bytes: u64,
        /// Whether the uplink reached an authenticated Direct boundary.
        uplink_direct: bool,
        /// Whether the downlink reached an authenticated Direct boundary.
        downlink_direct: bool,
        /// The backend that ran the raw relay, when one did.
        #[serde(skip_serializing_if = "Option::is_none")]
        relay_backend: Option<&'static str>,
        /// Uplink bytes delivered before the uplink Direct boundary.
        uplink_direct_at_bytes: u64,
        /// Downlink bytes delivered before the downlink Direct boundary.
        downlink_direct_at_bytes: u64,
        /// The backend that moved the uplink's raw bytes, when direct.
        #[serde(skip_serializing_if = "Option::is_none")]
        uplink_backend: Option<&'static str>,
        /// The backend that moved the downlink's raw bytes, when direct.
        #[serde(skip_serializing_if = "Option::is_none")]
        downlink_backend: Option<&'static str>,
        /// Microseconds from the uplink boundary to its raw relay start.
        uplink_handoff_delay_us: u64,
        /// Microseconds from the downlink boundary to its raw relay start.
        downlink_handoff_delay_us: u64,
        /// Server application-record sequence exported to LANDING.
        ///
        /// Present only for a distributed Handoff session. This non-secret
        /// counter lets operators prove whether a cover-shaped fake ticket
        /// consumed sequence zero without exposing keys or packet contents.
        #[serde(skip_serializing_if = "Option::is_none")]
        handoff_server_sequence: Option<u64>,
        /// The raw-relay pipe capacity was downgraded by kernel pipe-page
        /// limits (skipped when false, so normal connections stay quiet).
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        pipe_capacity_downgraded: bool,
    },
}

impl LogEvent {
    fn level(&self) -> LogLevel {
        match self {
            Self::ClientListening { .. }
            | Self::HandoffUdpStatus { .. }
            | Self::RuntimeStatus { .. }
            | Self::ServerReady { .. }
            | Self::ServerStarting
            | Self::ConfigurationPublished { .. }
            | Self::ListenerStarted { .. }
            | Self::ListenerTopologyActive { .. }
            | Self::OutboundNetworkInitialized { .. }
            | Self::RelayBackendReport { .. }
            | Self::DescriptorBudgetReport { .. }
            | Self::RuntimePlanReport { .. }
            | Self::MachineReport { .. }
            | Self::CoverPoolSummary { .. }
            | Self::TransportPoolSummary { .. }
            | Self::CoverProfileSummary { .. } => LogLevel::Info,
            Self::ClientFailure {
                cause: ClientFailure::LocalIo | ClientFailure::LocalProtocol | ClientFailure::Relay,
                ..
            }
            | Self::ResourceOwnership { .. }
            | Self::GenerationRetired { .. }
            | Self::ConnectionTaskOwnership { .. }
            | Self::ConnectionAccepted { .. }
            | Self::ConnectionClosed { .. }
            | Self::HandoffUdpSessionEnded { .. }
            | Self::CoverFlightSelected { .. }
            | Self::ConnectionCompleted { .. } => LogLevel::Debug,
            Self::ClientFailure { .. }
            | Self::ConnectionRejected { .. }
            | Self::AdmissionLimited { .. }
            | Self::ConfigurationRejected { .. }
            | Self::ListenerFamilyUnavailable { .. }
            | Self::HandoffRotationWindowOpen { .. }
            | Self::DescriptorPressureChanged { .. }
            | Self::ResourcePressureChanged { .. }
            | Self::MemorySamplerChanged { .. }
            | Self::AdaptiveStatusWriteFailed { .. }
            | Self::AcceptErrorRecovered { .. } => LogLevel::Warn,
            Self::AdaptiveCeilingChanged { .. } => LogLevel::Info,
        }
    }
}

/// Why a native Handoff UDP session ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HandoffUdpEndReason {
    /// LINE sent an authenticated CLOSE.
    Close,
    /// No authenticated traffic for the idle bound.
    Idle,
    /// The landing listener shut down.
    Shutdown,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LogRecord<'event> {
    timestamp_unix_ms: u128,
    level: LogLevel,
    #[serde(flatten)]
    event: &'event LogEvent,
}

/// Failure to initialize or write a configured log sink.
#[derive(Debug)]
pub enum LogWriteError {
    /// File or standard-error I/O failed.
    Io(io::Error),
    /// JSON event encoding failed.
    Encode(serde_json::Error),
    /// A previous writer panicked while holding the sink lock.
    Unavailable,
    /// A single encoded event exceeds the configured per-file limit.
    EventTooLarge,
}

impl fmt::Display for LogWriteError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "log sink I/O failed ({})", error.kind()),
            Self::Encode(_) => formatter.write_str("log event encoding failed"),
            Self::Unavailable => formatter.write_str("log sink is unavailable"),
            Self::EventTooLarge => formatter.write_str("encoded log event exceeds maxBytes"),
        }
    }
}

impl Error for LogWriteError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(source) => Some(source),
            Self::Encode(source) => Some(source),
            Self::Unavailable | Self::EventTooLarge => None,
        }
    }
}

impl From<io::Error> for LogWriteError {
    fn from(source: io::Error) -> Self {
        Self::Io(source)
    }
}

impl From<serde_json::Error> for LogWriteError {
    fn from(source: serde_json::Error) -> Self {
        Self::Encode(source)
    }
}

enum Sink {
    None,
    Stderr,
    File(RotatingFile),
}

struct Writer {
    format: LogFormat,
    sink: Sink,
}

impl Writer {
    fn open(config: &LogConfig) -> Result<Self, LogWriteError> {
        let sink = match (config.output(), config.file.as_ref()) {
            (LogOutput::None, _) => Sink::None,
            (LogOutput::Stderr | LogOutput::Journald, _) => Sink::Stderr,
            (LogOutput::File, Some(file)) => Sink::File(RotatingFile::open(file)?),
            (LogOutput::File, None) => {
                return Err(LogWriteError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "file log settings are missing",
                )));
            }
        };
        Ok(Self {
            format: config
                .format
                .unwrap_or_else(|| default_format(config.output(), || io::stderr().is_terminal())),
            sink,
        })
    }
}

fn default_format(output: LogOutput, terminal: impl FnOnce() -> bool) -> LogFormat {
    if output == LogOutput::Stderr && terminal() {
        LogFormat::Text
    } else {
        LogFormat::Json
    }
}

struct Output {
    // Zero silences the sink. Disabled debug observations never take the writer lock.
    level: AtomicU8,
    writer: Mutex<Writer>,
}

/// All live generations use one writer, including retiring sessions and UDP listeners.
#[derive(Clone)]
pub struct Logger {
    role: Option<Role>,
    output: Arc<Output>,
}

impl Logger {
    /// Opens the configured sink and enforces existing file retention immediately.
    ///
    /// `journald` writes to standard error so systemd owns framing and metadata.
    /// `none` opens nothing and filters events before encoding.
    ///
    /// # Errors
    ///
    /// Returns an error if the configured file set could not be opened or bounded.
    pub fn new(config: &LogConfig) -> Result<Self, LogWriteError> {
        Ok(Self {
            role: None,
            output: Arc::new(Output {
                level: AtomicU8::new(filter_rank(config)),
                writer: Mutex::new(Writer::open(config)?),
            }),
        })
    }

    pub(crate) fn with_role(mut self, role: Role) -> Self {
        self.role = Some(role);
        self
    }

    /// Serialize changes with full records, including rotation of a shared path.
    /// A failed open leaves all handles on their last working output.
    pub(crate) fn reconfigure(&self, config: &LogConfig) -> Result<(), LogWriteError> {
        let mut writer = self
            .output
            .writer
            .lock()
            .map_err(|_| LogWriteError::Unavailable)?;
        *writer = Writer::open(config)?;
        self.output
            .level
            .store(filter_rank(config), Ordering::Release);
        Ok(())
    }

    fn enabled(&self, level: LogLevel) -> bool {
        level_rank(level) <= self.output.level.load(Ordering::Acquire)
    }

    /// Emits one event if its level passes the configured filter.
    ///
    /// # Errors
    ///
    /// Returns an error if serialization or sink I/O fails. Callers should avoid
    /// turning a log failure into a data-path panic.
    pub fn emit(&self, event: &LogEvent) -> Result<(), LogWriteError> {
        let level = event.level();
        if !self.enabled(level) {
            return Ok(());
        }
        let mut writer = self
            .output
            .writer
            .lock()
            .map_err(|_| LogWriteError::Unavailable)?;
        // A reload may have raised the severity floor while we waited.
        if !self.enabled(level) {
            return Ok(());
        }
        let timestamp_unix_ms = unix_time_ms();
        let mut encoded = match writer.format {
            LogFormat::Json => serde_json::to_vec(&LogRecord {
                timestamp_unix_ms,
                level,
                event,
            })?,
            LogFormat::Text => super::text::render(timestamp_unix_ms, level, self.role, event),
        };
        encoded.push(b'\n');
        match &mut writer.sink {
            Sink::None => Ok(()),
            Sink::Stderr => io::stderr().lock().write_all(&encoded).map_err(Into::into),
            Sink::File(file) => file.write(&encoded),
        }
    }

    /// Returns whether debug-only evidence will reach the configured sink.
    #[must_use]
    pub fn debug_enabled(&self) -> bool {
        self.enabled(LogLevel::Debug)
    }

    pub(crate) fn info_enabled(&self) -> bool {
        self.enabled(LogLevel::Info)
    }
}

fn filter_rank(config: &LogConfig) -> u8 {
    if config.output() == LogOutput::None {
        0
    } else {
        level_rank(config.level())
    }
}

const fn level_rank(level: LogLevel) -> u8 {
    match level {
        LogLevel::Error => 1,
        LogLevel::Warn => 2,
        LogLevel::Info => 3,
        LogLevel::Debug => 4,
    }
}

fn unix_time_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_millis())
}

struct RotatingFile {
    path: PathBuf,
    file: Option<File>,
    bytes: u64,
    max_bytes: u64,
    max_files: u16,
    max_total_bytes: u64,
}

impl RotatingFile {
    fn open(config: &FileLogConfig) -> Result<Self, LogWriteError> {
        if let Some(parent) = config.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let file = open_append(&config.path)?;
        let bytes = file.metadata()?.len();
        let mut state = Self {
            path: config.path.clone(),
            file: Some(file),
            bytes,
            max_bytes: config.max_bytes(),
            max_files: config.max_files(),
            max_total_bytes: config.max_total_bytes(),
        };
        state.remove_out_of_range_rotations()?;
        if state.bytes >= state.max_bytes {
            state.rotate()?;
        }
        state.prune_total()?;
        Ok(state)
    }

    fn write(&mut self, encoded: &[u8]) -> Result<(), LogWriteError> {
        let encoded_len = u64::try_from(encoded.len()).map_err(|_| LogWriteError::EventTooLarge)?;
        if encoded_len > self.max_bytes {
            return Err(LogWriteError::EventTooLarge);
        }
        if self.bytes > 0 && self.bytes.saturating_add(encoded_len) > self.max_bytes {
            self.rotate()?;
        }
        self.file
            .as_mut()
            .ok_or(LogWriteError::Unavailable)?
            .write_all(encoded)?;
        self.bytes = self.bytes.saturating_add(encoded_len);
        self.prune_total()
    }

    fn rotate(&mut self) -> Result<(), LogWriteError> {
        if let Some(mut file) = self.file.take() {
            file.flush()?;
        }
        let rotation_count = self.max_files.saturating_sub(1);
        if rotation_count > 0 {
            let oldest = rotated_path(&self.path, rotation_count);
            remove_file_if_present(&oldest)?;
            for index in (1..rotation_count).rev() {
                let source = rotated_path(&self.path, index);
                let destination = rotated_path(&self.path, index + 1);
                rename_if_present(&source, &destination)?;
            }
            rename_if_present(&self.path, &rotated_path(&self.path, 1))?;
        } else {
            remove_file_if_present(&self.path)?;
        }
        self.file = Some(open_append(&self.path)?);
        self.bytes = 0;
        self.prune_total()
    }

    fn remove_out_of_range_rotations(&self) -> Result<(), LogWriteError> {
        for index in self.max_files..=MAX_MANAGED_ROTATIONS {
            remove_file_if_present(&rotated_path(&self.path, index))?;
        }
        Ok(())
    }

    fn prune_total(&self) -> Result<(), LogWriteError> {
        let mut rotations = Vec::new();
        let mut total = self.bytes;
        for index in 1..self.max_files {
            let path = rotated_path(&self.path, index);
            match fs::metadata(&path) {
                Ok(metadata) => {
                    total = total.saturating_add(metadata.len());
                    rotations.push((path, metadata.len()));
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        for (path, bytes) in rotations.into_iter().rev() {
            if total <= self.max_total_bytes {
                break;
            }
            remove_file_if_present(&path)?;
            total = total.saturating_sub(bytes);
        }
        Ok(())
    }
}

fn open_append(path: &Path) -> io::Result<File> {
    OpenOptions::new().create(true).append(true).open(path)
}

fn rotated_path(path: &Path, index: u16) -> PathBuf {
    let mut name = OsString::from(path.as_os_str());
    name.push(format!(".{index}"));
    PathBuf::from(name)
}

fn remove_file_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn rename_if_present(source: &Path, destination: &Path) -> io::Result<()> {
    match fs::rename(source, destination) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        net::{Ipv4Addr, SocketAddr},
        path::{Path, PathBuf},
        sync::atomic::{AtomicU64, Ordering},
    };

    use super::{AdmissionResource, LogEvent, Logger};
    use crate::config::node::log::{FileLogConfig, LogConfig, LogLevel, LogOutput};

    #[test]
    fn only_interactive_stderr_defaults_to_text() {
        use super::{LogFormat, default_format};
        for output in [
            LogOutput::Stderr,
            LogOutput::Journald,
            LogOutput::File,
            LogOutput::None,
        ] {
            assert_eq!(default_format(output, || false), LogFormat::Json);
            assert_eq!(
                default_format(output, || true) == LogFormat::Text,
                output == LogOutput::Stderr
            );
        }
        for format in ["json", "text"] {
            let config: LogConfig =
                serde_json::from_value(serde_json::json!({"format": format})).unwrap();
            let writer = super::Writer::open(&config).unwrap();
            assert_eq!(serde_json::to_value(writer.format).unwrap(), format);
        }
        assert!(serde_json::from_str::<LogConfig>(r#"{"format":"pretty"}"#).is_err());
    }

    #[test]
    fn text_respects_filtering_and_file_rotation() {
        let directory = test_directory();
        let path = directory.join("text.log");
        let config: LogConfig = serde_json::from_value(serde_json::json!({
            "format":"text","output":"file","level":"warn",
            "file":{"path":path,"maxBytes":256,"maxFiles":2,"maxTotalBytes":512}
        }))
        .unwrap();
        let logger = Logger::new(&config).unwrap().with_role(super::Role::Entry);
        for _ in 0..10 {
            logger.emit(&LogEvent::ServerStarting).unwrap();
            logger
                .emit(&LogEvent::AdmissionLimited {
                    resource: AdmissionResource::DnsLookups,
                })
                .unwrap();
        }
        let files: Vec<_> = fs::read_dir(&directory)
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(files.len(), 2);
        for file in files {
            let text = fs::read_to_string(file.path()).unwrap();
            assert!(text.len() <= 256 && text.ends_with('\n'));
            assert!(
                text.lines()
                    .all(|line| line.contains("warn  [entry] Admission limited | DNS lookups"))
            );
        }
        cleanup(&directory);
    }

    static TEST_DIRECTORY: AtomicU64 = AtomicU64::new(0);

    /// rr-dev qualification (Native benches, Frozen stability) matches these
    /// `event` tags in product logs; a rename would only surface there.
    /// Field values are placeholders: only the tag is asserted.
    #[test]
    fn tooling_consumed_events_keep_their_wire_tags() {
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 443));
        let cases = [
            (
                LogEvent::GenerationRetired { generation: 1 },
                "generation_retired",
            ),
            (
                LogEvent::ConnectionTaskOwnership {
                    address,
                    tracked_tasks: 0,
                },
                "connection_task_ownership",
            ),
            (
                LogEvent::ResourceOwnership {
                    handshakes: 0,
                    fallbacks: 0,
                    crypto_operations: 0,
                    dns_lookups: 0,
                    pre_auth_idle_connections: 0,
                    pre_auth_idle_capacity: 0,
                    fd_capacity: 0,
                    pipe_pair_capacity: None,
                    warm_socket_capacity: 0,
                    replay_capacity: 0,
                    replay_expiry_ms: 0,
                    retirement_deadline_ms: 0,
                    generation: 0,
                    admitted_connections: 0,
                    replay_entries: 0,
                    fd_units_in_use: 0,
                    retained_pipe_pairs: None,
                    retained_pipe_bytes: None,
                    warm_ready: 0,
                    warm_connecting: 0,
                },
                "resource_ownership",
            ),
            (
                LogEvent::ListenerStarted {
                    tag: "in".to_owned(),
                    address,
                },
                "listener_started",
            ),
            (
                LogEvent::ConnectionClosed { peer: address },
                "connection_closed",
            ),
            (
                LogEvent::ConfigurationRejected {
                    field: "inbounds".to_owned(),
                },
                "configuration_rejected",
            ),
            (
                LogEvent::AcceptErrorRecovered {
                    address,
                    accept_error_class: "descriptorPressure",
                    errno: None,
                    accept_backoff_ms: 0,
                },
                "accept_error_recovered",
            ),
            (
                LogEvent::ConnectionCompleted {
                    peer: address,
                    duration_ms: 0,
                    uplink_bytes: 0,
                    downlink_bytes: 0,
                    uplink_direct: false,
                    downlink_direct: false,
                    relay_backend: None,
                    uplink_direct_at_bytes: 0,
                    downlink_direct_at_bytes: 0,
                    uplink_backend: None,
                    downlink_backend: None,
                    uplink_handoff_delay_us: 0,
                    downlink_handoff_delay_us: 0,
                    handoff_server_sequence: None,
                    pipe_capacity_downgraded: false,
                },
                "connection_completed",
            ),
            (
                LogEvent::ConfigurationPublished { generation: 0 },
                "configuration_published",
            ),
            (
                LogEvent::ConnectionAccepted { peer: address },
                "connection_accepted",
            ),
            (
                LogEvent::CoverPoolSummary {
                    generation: 0,
                    pool_ready: 0,
                    pool_connecting: 0,
                    pool_in_use: 0,
                    pool_checkout_total: 0,
                    pool_checkout_hit: 0,
                    pool_checkout_miss: 0,
                    pool_cold_fallback: 0,
                    pool_connect_failure: 0,
                    pool_connect_timeout: 0,
                    pool_connect_resource: 0,
                    pool_connect_policy: 0,
                    pool_connect_io: 0,
                    pool_failure_streak: 0,
                    pool_backoff_remaining_ms: 0,
                    pool_stale_discard: 0,
                    pool_refill: 0,
                    pool_target_ready: 0,
                    pool_growth: 0,
                    pool_shrink: 0,
                    arrival_rate_ewma: String::new(),
                    connect_latency_ewma_ms: String::new(),
                    recent_burst: String::new(),
                },
                "cover_pool_summary",
            ),
            (
                LogEvent::TransportPoolSummary {
                    transport: "x",
                    generation: 0,
                    pool_ready: 0,
                    pool_connecting: 0,
                    pool_in_use: 0,
                    pool_checkout_total: 0,
                    pool_checkout_hit: 0,
                    pool_checkout_miss: 0,
                    pool_cold_fallback: 0,
                    pool_connect_failure: 0,
                    pool_connect_timeout: 0,
                    pool_connect_resource: 0,
                    pool_connect_policy: 0,
                    pool_connect_io: 0,
                    pool_failure_streak: 0,
                    pool_backoff_remaining_ms: 0,
                    pool_stale_discard: 0,
                    pool_refill: 0,
                    pool_target_ready: 0,
                    pool_growth: 0,
                    pool_shrink: 0,
                    arrival_rate_ewma: String::new(),
                    connect_latency_ewma_ms: String::new(),
                    recent_burst: String::new(),
                },
                "transport_pool_summary",
            ),
            (
                LogEvent::CoverProfileSummary {
                    generation: 0,
                    cover_profile_state: "x",
                    cover_profile_hit: 0,
                    cover_profile_miss: 0,
                    cover_profile_stale: 0,
                    cover_profile_unstable: 0,
                    cover_profile_refresh: 0,
                    cover_profile_refresh_failure: 0,
                    cover_profile_disagreement: 0,
                    cover_profile_disabled: 0,
                    cover_profile_collecting: 0,
                    cover_profile_validated: 0,
                },
                "cover_profile_summary",
            ),
            (
                LogEvent::RelayBackendReport {
                    backends: Vec::new(),
                },
                "relay_backend_report",
            ),
            (
                LogEvent::DescriptorBudgetReport {
                    fd_soft_limit: 0,
                    fd_hard_limit: 0,
                    fd_fixed_reserve: 0,
                    fd_safety_headroom: 0,
                    fd_effective_budget: 0,
                    fd_clamped: false,
                    fd_recommended_soft_limit: 0,
                },
                "descriptor_budget_report",
            ),
            (
                LogEvent::DescriptorPressureChanged {
                    fd_pressure_state: "x",
                    fd_units_in_use: 0,
                    fd_effective_budget: 0,
                },
                "descriptor_pressure_changed",
            ),
            (
                LogEvent::MachineReport {
                    resource_mode: "x",
                    fd_soft_limit: 0,
                    fd_hard_limit: 0,
                    fd_effective_soft_limit: 0,
                    fd_soft_raise_attempted: false,
                    fd_soft_limit_raised: false,
                    memlock_soft_limit: 0,
                    memlock_hard_limit: 0,
                    available_cpus: 0,
                    cpu_quota_us: None,
                    cpu_period_us: None,
                    cpuset_effective: None,
                    memory_source: "x",
                    memory_current: None,
                    memory_high: None,
                    memory_max: None,
                    memory_total: 0,
                },
                "machine_report",
            ),
            (
                LogEvent::ResourcePressureChanged {
                    pressure_state: "x",
                    fd_pressure_state: "x",
                    memory_bytes_in_use: None,
                    memory_pressure_enter: 0,
                    memory_critical_enter: 0,
                },
                "resource_pressure_changed",
            ),
        ];
        for (event, tag) in cases {
            let value = serde_json::to_value(&event).expect("event must serialize");
            assert_eq!(value["event"], tag, "{event:?}");
        }
    }

    #[test]
    fn none_output_drops_every_event_without_touching_storage() {
        let directory = test_directory();
        let path = directory.join("events.log");
        // Validation forbids file settings with `none`; passing them anyway
        // proves the sink itself never opens the path.
        let logger = Logger::new(&LogConfig {
            level: Some(LogLevel::Debug),
            format: None,
            output: Some(LogOutput::None),
            file: Some(FileLogConfig {
                path: path.clone(),
                max_bytes: Some(64 * 1024),
                max_files: Some(2),
                max_total_bytes: Some(128 * 1024),
            }),
        })
        .expect("none logger must initialize without opening a sink");

        assert!(!logger.debug_enabled());
        logger
            .emit(&LogEvent::ServerStarting)
            .expect("dropped event must succeed");
        logger
            .emit(&LogEvent::ConnectionAccepted {
                peer: SocketAddr::from((Ipv4Addr::LOCALHOST, 12_345)),
            })
            .expect("dropped event must succeed");
        assert!(!path.exists());
        cleanup(&directory);
    }

    #[test]
    fn debug_enabled_reflects_level_for_real_sinks() {
        let stderr_info = Logger::new(&LogConfig {
            level: Some(LogLevel::Info),
            format: None,
            output: Some(LogOutput::Stderr),
            file: None,
        })
        .expect("stderr logger must initialize");
        assert!(!stderr_info.debug_enabled());

        let stderr_debug = Logger::new(&LogConfig {
            level: Some(LogLevel::Debug),
            format: None,
            output: Some(LogOutput::Stderr),
            file: None,
        })
        .expect("stderr logger must initialize");
        assert!(stderr_debug.debug_enabled());
    }

    #[test]
    fn filters_debug_events_at_info_level() {
        let directory = test_directory();
        let path = directory.join("events.log");
        let logger = file_logger(&path, LogLevel::Info, 64 * 1024, 2, 128 * 1024);

        logger
            .emit(&LogEvent::ConnectionAccepted {
                peer: SocketAddr::from((Ipv4Addr::LOCALHOST, 12_345)),
            })
            .expect("filtered event must succeed");
        logger
            .emit(&LogEvent::ServerStarting)
            .expect("info event must be written");

        let contents = fs::read_to_string(&path).expect("active log must be readable");
        assert!(contents.contains("server_starting"));
        assert!(!contents.contains("connection_accepted"));
        cleanup(&directory);
    }

    #[test]
    fn cover_flight_evidence_is_debug_only_and_secret_free() {
        let directory = test_directory();
        let path = directory.join("events.log");
        let logger = file_logger(&path, LogLevel::Debug, 64 * 1024, 2, 128 * 1024);
        assert!(logger.debug_enabled());
        logger
            .emit(&LogEvent::CoverFlightSelected {
                emit_ccs: true,
                layout: "positional",
                wire_lens: vec![37, 53, 69, 85],
                nst_wire_len: Some(29),
                retained_prefix_bytes: 382,
                retained_prefix_sha256: "00".repeat(32),
            })
            .expect("cover evidence must serialize");

        let contents = fs::read_to_string(&path).expect("active log must be readable");
        let record: serde_json::Value =
            serde_json::from_str(contents.trim()).expect("event must be JSON");
        assert_eq!(record["event"], "cover_flight_selected");
        assert_eq!(record["emit_ccs"], true);
        assert_eq!(record["wire_lens"], serde_json::json!([37, 53, 69, 85]));
        assert_eq!(record["nst_wire_len"], 29);
        assert_eq!(record["retained_prefix_bytes"], 382);
        assert_eq!(record["retained_prefix_sha256"], "00".repeat(32));
        cleanup(&directory);
    }

    #[test]
    fn enforces_file_count_and_total_byte_limits() {
        let directory = test_directory();
        let path = directory.join("events.log");
        let logger = file_logger(&path, LogLevel::Debug, 256, 3, 512);

        for port in 10_000..10_020 {
            logger
                .emit(&LogEvent::ConnectionAccepted {
                    peer: SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
                })
                .expect("event must be written");
        }

        let files: Vec<_> = fs::read_dir(&directory)
            .expect("log directory must be readable")
            .collect::<Result<_, _>>()
            .expect("directory entries must be readable");
        let total: u64 = files
            .iter()
            .map(|entry| entry.metadata().expect("metadata must be readable").len())
            .sum();
        assert!(files.len() <= 3);
        assert!(total <= 512);
        assert!(path.exists());
        cleanup(&directory);
    }

    fn file_logger(
        path: &Path,
        level: LogLevel,
        max_bytes: u64,
        max_files: u16,
        max_total_bytes: u64,
    ) -> Logger {
        Logger::new(&LogConfig {
            level: Some(level),
            format: None,
            output: Some(LogOutput::File),
            file: Some(FileLogConfig {
                path: path.to_path_buf(),
                max_bytes: Some(max_bytes),
                max_files: Some(max_files),
                max_total_bytes: Some(max_total_bytes),
            }),
        })
        .expect("file logger must initialize")
    }

    fn test_directory() -> PathBuf {
        let sequence = TEST_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rust-reality-log-test-{}-{sequence}",
            std::process::id()
        ));
        fs::create_dir(&path).expect("unique test directory must be created");
        path
    }

    fn cleanup(directory: &Path) {
        fs::remove_dir_all(directory).expect("test directory must be removed");
    }

    #[test]
    fn admission_resources_serialize_to_their_documented_snake_case_names() {
        let cases = [
            (AdmissionResource::Connections, "connections"),
            (AdmissionResource::Handshakes, "handshakes"),
            (AdmissionResource::DnsLookups, "dns_lookups"),
            (
                AdmissionResource::PreAuthIdleConnections,
                "pre_auth_idle_connections",
            ),
            (AdmissionResource::Fallbacks, "fallbacks"),
            (AdmissionResource::CryptoOperations, "crypto_operations"),
            (AdmissionResource::ReplayEntries, "replay_entries"),
            (AdmissionResource::DirectConnections, "direct_connections"),
            (AdmissionResource::FileDescriptors, "file_descriptors"),
        ];
        for (resource, name) in cases {
            assert_eq!(
                serde_json::to_value(resource).expect("resource must serialize"),
                serde_json::Value::String(name.to_owned()),
            );
        }
    }
}
