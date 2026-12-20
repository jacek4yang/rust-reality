//! Periodic resource maintenance, adaptation, and network refresh.
//!
//! None of them sits in a data path. The resource monitor samples once a
//! second, the adaptive controller ticks once every five, and the route
//! refresh runs on the dial policy's own interval — so a sustained condition
//! costs a couple of log lines rather than one per event. All three share the
//! same cancellable sleep-or-shutdown shape, which is what keeps shutdown
//! prompt without any of them holding a lock across an await.

use std::{
    net::SocketAddr,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use tokio::{sync::watch, time};

use crate::{
    config::{NodeConfig, node::runtime::TuningMode},
    logging::LogEvent,
    network::NetworkEnvironment,
    runtime::{
        AdmissionKind, PressureGauge, ResourcePressure, adaptive, machine::MemorySample,
        policy::EffectivePolicy,
    },
    server::handoff::udp::LandingUdpStats,
};

use super::{
    event::emit,
    resources::MemoryWatch,
    store::{ProcessAuthorities, RuntimeStore},
};

/// How often the memory pressure monitor samples its bounded signal.
///
/// One sample per second is cheap (one small file read), fast enough to
/// refuse new work well before a cgroup OOM kill, and slow enough that it
/// can never show up in a profile of the data path.
const MEMORY_SAMPLE_INTERVAL: Duration = Duration::from_secs(1);
const STATUS_INTERVAL: Duration = Duration::from_secs(60);

/// Reclaims expired replay occupancy in every resource mode. When a memory
/// watch exists, also samples pressure and publishes transitions. Debug ownership
/// observations share this fixed cadence, outside all data paths.
pub(super) async fn run_resource_monitor(
    runtime: Arc<RuntimeStore>,
    watch: Option<MemoryWatch>,
    udp_stats: Vec<(SocketAddr, Arc<LandingUdpStats>)>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut memory_state = ResourcePressure::Normal;
    let mut last_usage: Option<u64> = None;
    let mut last_source = watch
        .as_ref()
        .map(|watch| watch.sampler.configured_source());
    let mut burst = BurstEnd::default();
    let mut last_status = time::Instant::now();
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            () = time::sleep(MEMORY_SAMPLE_INTERVAL) => {}
        }
        if *shutdown.borrow() {
            break;
        }
        // Logical expiry was already enforced on admission. Reclaim idle
        // occupancy on the maintenance cadence as well, without shortening any
        // authentication/replay deadline or rebuilding a cache on reload.
        purge_expired_replays(&runtime);
        emit_ownership(&runtime);
        let connections = runtime
            .authorities
            .governor
            .in_flight(crate::runtime::AdmissionKind::Connection);
        if burst.observe(connections) {
            release_free_heap();
        }
        let reading = watch.as_ref().and_then(|watch| {
            sample_and_publish_pressure(
                &runtime,
                watch,
                &mut memory_state,
                &mut last_usage,
                &mut last_source,
            )
        });
        if last_status.elapsed() >= STATUS_INTERVAL {
            last_status = time::Instant::now();
            emit_status(&runtime, connections, reading, &udp_stats);
        }
    }
}

/// Reuse the pressure sample if present, otherwise read process RSS once per
/// status interval. No per-session instrumentation or catch-up bursts.
fn emit_status(
    runtime: &RuntimeStore,
    connections: u64,
    reading: Option<MemorySample>,
    udp_stats: &[(SocketAddr, Arc<LandingUdpStats>)],
) {
    let snapshot = runtime.load();
    if !snapshot.logger.info_enabled() {
        return;
    }
    let reading = reading.or_else(|| crate::runtime::machine::MemorySampler::ResidentSet.sample());
    let admission = &runtime.authorities.governor;
    let (warm_ready, warm_connecting) = runtime.authorities.warm_pools.counts();
    emit(
        &snapshot.logger,
        &LogEvent::RuntimeStatus {
            role: snapshot.node.role(),
            generation: snapshot.generation,
            admitted_connections: connections,
            connection_ceiling: admission.ceiling(AdmissionKind::Connection),
            handshakes: admission.in_flight(AdmissionKind::Handshake),
            fd_units_in_use: runtime.fd_budget.in_use(),
            fd_capacity: runtime.fd_budget.capacity(),
            fd_pressure_state: runtime.fd_budget.pressure().as_str(),
            warm_ready,
            warm_connecting,
            pressure_state: runtime.pressure.state().as_str(),
            memory_bytes_in_use: reading.map(|r| r.bytes),
            memory_source: reading.map(|r| r.source.as_str()),
        },
    );
    for (address, stats) in udp_stats {
        emit(
            &snapshot.logger,
            &LogEvent::HandoffUdpStatus {
                address: *address,
                sessions_opened: stats.sessions_opened.load(Ordering::Relaxed),
                sessions_closed: stats.sessions_closed.load(Ordering::Relaxed),
                uplink_datagrams: stats.uplink_datagrams.load(Ordering::Relaxed),
                downlink_datagrams: stats.downlink_datagrams.load(Ordering::Relaxed),
                blocked_datagrams: stats.blocked_datagrams.load(Ordering::Relaxed),
                rejected_packets: stats.rejected_packets.load(Ordering::Relaxed),
                refused_opens: stats.refused_opens.load(Ordering::Relaxed),
            },
        );
    }
}

/// Connections a burst must shed before freed relay memory is handed back.
///
/// Small fluctuations never trigger a trim; only the end of a real burst does.
const BURST_END_MINIMUM_DROP: u64 = 16;

/// Detects the end of a connection burst on the maintenance cadence.
///
/// A burst has ended when the admitted connection count has fallen to at most
/// half of the highest count seen since the last trim, and by at least
/// [`BURST_END_MINIMUM_DROP`]. The peak then restarts from the current count,
/// so a slow drain trims at most once per halving, never once per tick.
#[derive(Debug, Default)]
struct BurstEnd {
    peak: u64,
}

impl BurstEnd {
    fn observe(&mut self, connections: u64) -> bool {
        self.peak = self.peak.max(connections);
        let ended = connections.saturating_mul(2) <= self.peak
            && self.peak - connections >= BURST_END_MINIMUM_DROP;
        if ended {
            self.peak = connections;
        }
        ended
    }
}

/// Returns allocator memory freed by a finished burst to the kernel.
///
/// Relay buffers of a burst are freed when it ends, but glibc keeps the pages
/// resident inside the worker's arena; without this, resident memory after a
/// burst depends on where the few surviving allocations happened to land.
fn release_free_heap() {
    #[cfg(target_os = "linux")]
    let _released = rr_linux::heap::release_free_heap();
}

/// Purges expired entries from the process replay cache and every listener cache.
fn purge_expired_replays(runtime: &RuntimeStore) {
    runtime.replay.purge_expired();
    for replay in runtime.listener_replays.handoff.values() {
        replay.purge_expired();
    }
    for replay in runtime.listener_replays.nxr.values() {
        replay.purge_expired();
    }
}

/// Samples memory pressure and publishes FD/memory pressure transitions.
///
/// An unreadable sample keeps the previous state: a monitoring gap must never
/// itself raise or clear an alarm. A sampler that falls back to a different
/// source reports the source actually used, so a fallback can never masquerade
/// as the configured source.
fn sample_and_publish_pressure(
    runtime: &RuntimeStore,
    watch: &MemoryWatch,
    memory_state: &mut ResourcePressure,
    last_usage: &mut Option<u64>,
    last_source: &mut Option<crate::runtime::machine::MemorySampleSource>,
) -> Option<MemorySample> {
    let fd_state = ResourcePressure::from(runtime.fd_budget.pressure());
    let sample = watch.sampler.sample();
    if let Some(reading) = sample {
        if Some(reading.source) != *last_source {
            let snapshot = runtime.load();
            emit(
                &snapshot.logger,
                &LogEvent::MemorySamplerChanged {
                    from: last_source.unwrap_or(reading.source).as_str(),
                    to: reading.source.as_str(),
                },
            );
            *last_source = Some(reading.source);
        }
        *last_usage = Some(reading.bytes);
        *memory_state = watch.plan.classify(*memory_state, reading.bytes);
    }
    let effective = fd_state.max(*memory_state);
    if runtime.pressure.set(effective) {
        let snapshot = runtime.load();
        emit(
            &snapshot.logger,
            &LogEvent::ResourcePressureChanged {
                pressure_state: effective.as_str(),
                fd_pressure_state: runtime.fd_budget.pressure().as_str(),
                memory_bytes_in_use: *last_usage,
                memory_pressure_enter: watch.plan.pressure_enter(),
                memory_critical_enter: watch.plan.critical_enter(),
            },
        );
    }
    sample
}

// Debug-only observations on the existing maintenance cadence, never on a
// connection, record, or relay path. No endpoint, credential or packet data.
fn emit_ownership(runtime: &RuntimeStore) {
    let snapshot = runtime.load();
    if !snapshot.logger.debug_enabled() {
        return;
    }
    let (warm_ready, warm_connecting) = runtime.authorities.warm_pools.counts();
    #[cfg(target_os = "linux")]
    let pipes = runtime.tcp_relay.pipe_pool_stats();
    #[cfg(target_os = "linux")]
    let (retained_pipe_pairs, retained_pipe_bytes, pipe_pair_capacity) =
        pipes.map_or((Some(0), Some(0), Some(0)), |pipes| {
            (
                Some(pipes.retained_pairs),
                pipes.pending_bytes,
                Some(pipes.retained_capacity),
            )
        });
    #[cfg(not(target_os = "linux"))]
    let (retained_pipe_pairs, retained_pipe_bytes, pipe_pair_capacity) = (None, None, None);
    let governor = &runtime.policy.governor;
    let admission = &runtime.authorities.governor;
    let replay = replay_ownership_totals(runtime, governor);
    emit(
        &snapshot.logger,
        &LogEvent::ResourceOwnership {
            handshakes: admission.in_flight(crate::runtime::AdmissionKind::Handshake),
            fallbacks: admission.in_flight(crate::runtime::AdmissionKind::Fallback),
            crypto_operations: admission.in_flight(crate::runtime::AdmissionKind::CryptoOperation),
            dns_lookups: admission.in_flight(crate::runtime::AdmissionKind::DnsLookup),
            pre_auth_idle_connections: admission
                .in_flight(crate::runtime::AdmissionKind::PreAuthIdle),
            pre_auth_idle_capacity: u64::from(governor.max_pre_auth_idle_connections),
            fd_capacity: runtime.fd_budget.capacity(),
            pipe_pair_capacity,
            warm_socket_capacity: runtime.authorities.warm_pools.capacity(),
            replay_capacity: replay.capacity,
            replay_expiry_ms: replay.expiry_ms,
            retirement_deadline_ms: governor
                .fallback_timeout_ms
                .max(governor.handshake_timeout_ms)
                .max(governor.connect_timeout_ms)
                .max(governor.client_hello_timeout_ms)
                .max(
                    u64::try_from(crate::io_activity::WRITE_STALL_TIMEOUT.as_millis())
                        .unwrap_or(u64::MAX),
                ),
            generation: snapshot.generation,
            admitted_connections: admission.in_flight(crate::runtime::AdmissionKind::Connection),
            replay_entries: admission.in_flight(crate::runtime::AdmissionKind::ReplayEntry)
                + replay.entries,
            fd_units_in_use: runtime.fd_budget.in_use(),
            retained_pipe_pairs,
            retained_pipe_bytes,
            warm_ready,
            warm_connecting,
        },
    );
}

/// Aggregated replay capacity, expiry, and live entry counts for ownership logs.
struct ReplayOwnershipTotals {
    capacity: u64,
    expiry_ms: u64,
    entries: u64,
}

/// Sums process and per-listener replay capacity, expiry, and live entries.
fn replay_ownership_totals(
    runtime: &RuntimeStore,
    governor: &crate::runtime::policy::ResourceGovernorPolicy,
) -> ReplayOwnershipTotals {
    let mut capacity = u64::from(governor.max_replay_entries);
    let mut expiry_ms = governor
        .replay_retention_ms
        .max(governor.handshake_timeout_ms);
    for (cache_capacity, retention) in runtime
        .listener_replays
        .handoff
        .values()
        .map(|cache| cache.retention_policy())
        .chain(
            runtime
                .listener_replays
                .nxr
                .values()
                .map(|cache| cache.retention_policy()),
        )
    {
        capacity = capacity.saturating_add(cache_capacity as u64);
        expiry_ms = expiry_ms.max(u64::try_from(retention.as_millis()).unwrap_or(u64::MAX));
    }
    let entries = runtime
        .listener_replays
        .handoff
        .values()
        .map(|cache| cache.entry_count() as u64)
        .sum::<u64>()
        + runtime
            .listener_replays
            .nxr
            .values()
            .map(|cache| cache.entry_count() as u64)
            .sum::<u64>();
    ReplayOwnershipTotals {
        capacity,
        expiry_ms,
        entries,
    }
}

/// Builds the adaptive soft-ceiling controller when the tuning mode selects one.
///
/// The controller exists only under `adaptive`: under `startup` no controller
/// is built and nothing ever adjusts a ceiling or the dial rate. Its bounds
/// come from the effective startup policy, so every hard bound is exactly the
/// value the pools were constructed with.
pub(super) fn adaptive_controller(
    node: &NodeConfig,
    policy: &EffectivePolicy,
    authorities: &ProcessAuthorities,
    pressure: &PressureGauge,
) -> Option<adaptive::AdaptiveController> {
    let runtime = node.runtime();
    (runtime.tuning() == TuningMode::Adaptive).then(|| {
        adaptive::AdaptiveController::new(
            authorities.governor.clone(),
            authorities.direct_barrier.clone(),
            pressure.clone(),
            policy,
            runtime.status_file.clone(),
        )
    })
}

/// Runs the adaptive controller until shutdown.
///
/// One tick every five seconds, driven by the same cancellable
/// sleep-or-shutdown pattern as the resource monitor; the loop holds no
/// lock across an await, so shutdown is never delayed. Observability is
/// transition-based: exactly one structured event per knob change, and the
/// status file (when `runtime.statusFile` is set) is rewritten at startup
/// and whenever a ceiling or the pressure state changed — never per tick.
pub(super) async fn run_adaptive_controller(
    runtime: Arc<RuntimeStore>,
    mut controller: adaptive::AdaptiveController,
    mut shutdown: watch::Receiver<bool>,
) {
    // Publish the initial snapshot so the status file describes a running
    // controller before its first transition, not an empty file.
    write_adaptive_status(&runtime, &controller);
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            () = time::sleep(adaptive::TICK_INTERVAL) => {}
        }
        if *shutdown.borrow() {
            break;
        }
        let now = adaptive::unix_millis();
        let outcome = controller.tick(now);
        if outcome.changes.is_empty() && !outcome.pressure_changed {
            continue;
        }
        let snapshot = runtime.load();
        for change in &outcome.changes {
            emit(
                &snapshot.logger,
                &LogEvent::AdaptiveCeilingChanged {
                    knob: change.knob.name(),
                    reason: change.reason.as_str(),
                    from: change.from,
                    to: change.to,
                    floor: change.floor,
                    ceiling: change.ceiling,
                },
            );
        }
        drop(snapshot);
        write_adaptive_status(&runtime, &controller);
    }
}

/// Rewrites the status file, logging a bounded warning on failure.
fn write_adaptive_status(runtime: &Arc<RuntimeStore>, controller: &adaptive::AdaptiveController) {
    if let Err(error) = controller.write_status(adaptive::unix_millis()) {
        let snapshot = runtime.load();
        emit(
            &snapshot.logger,
            &LogEvent::AdaptiveStatusWriteFailed {
                path: controller
                    .status_file()
                    .map(|path| path.display().to_string())
                    .unwrap_or_default(),
                error: error.to_string(),
            },
        );
    }
}

pub(super) async fn run_network_refresh(
    environment: NetworkEnvironment,
    interval: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            () = time::sleep(interval) => environment.refresh_routes(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{io, time::Duration};

    use tokio::{sync::oneshot, time};

    use super::adaptive_controller;
    use crate::{
        config::node::fixture,
        server::production::{ProductionServer, fixture::unused_loopback_port},
    };
    #[tokio::test(start_paused = true)]
    async fn minute_status_reports_gauges_and_listener_counters_without_catch_up() {
        use super::{AdmissionKind, Arc, LandingUdpStats, Ordering, run_resource_monitor, watch};
        let directory =
            std::env::temp_dir().join(format!("rr-minute-status-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("events.log");
        let log = serde_json::json!({"output":"file","file":{"path":path}});
        let node = fixture::validated(&fixture::entry_without_routing(&format!(
            r#""listeners":[{{"port":8443,"ip":"ipv4Only","ipv4":"127.0.0.1"}}],"routing":{{"default":"direct"}},"log":{log}"#
        )));
        let server = ProductionServer::from_config(node).unwrap();
        let runtime = server.runtime.clone();
        let stats = Arc::new(LandingUdpStats::default());
        stats.blocked_datagrams.store(7, Ordering::Relaxed);
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(run_resource_monitor(
            runtime.clone(),
            None,
            vec![("127.0.0.1:443".parse().unwrap(), stats)],
            shutdown,
        ));
        let _permit = runtime
            .authorities
            .governor
            .try_acquire(AdmissionKind::Connection)
            .unwrap();
        let _fds = runtime
            .fd_budget
            .try_acquire(runtime.fd_budget.capacity().try_into().unwrap())
            .unwrap();
        tokio::task::yield_now().await;
        time::advance(Duration::from_secs(59)).await;
        tokio::task::yield_now().await;
        assert!(
            !std::fs::read_to_string(&path)
                .unwrap()
                .contains("runtime_status")
        );
        for delay in [1, 180] {
            time::advance(Duration::from_secs(delay)).await;
            tokio::task::yield_now().await;
        }
        stop.send(true).unwrap();
        task.await.unwrap();
        let records: Vec<serde_json::Value> = std::fs::read_to_string(&path)
            .unwrap()
            .lines()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect();
        let status: Vec<_> = records
            .iter()
            .filter(|v| v["event"] == "runtime_status")
            .collect();
        assert_eq!(status.len(), 2);
        assert_eq!(status[0]["admitted_connections"], 1);
        assert_eq!(status[0]["fd_capacity"], runtime.fd_budget.capacity());
        assert_eq!(status[0]["fd_pressure_state"], "high");
        assert_eq!(
            status[0]["memory_bytes_in_use"].is_null(),
            status[0]["memory_source"].is_null()
        );
        let udp: Vec<_> = records
            .iter()
            .filter(|v| v["event"] == "handoff_udp_status")
            .collect();
        assert_eq!(udp.len(), 2);
        assert!(udp.iter().all(|v| v["blocked_datagrams"] == 7));
        drop(runtime);
        drop(server);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn a_burst_ends_when_connections_fall_to_half_of_the_peak() {
        let mut burst = super::BurstEnd::default();
        assert!(!burst.observe(8), "idle warm connections are not a burst");
        assert!(!burst.observe(72), "a rising burst never trims");
        assert!(!burst.observe(40), "not yet down to half of the peak");
        assert!(burst.observe(30), "down to half of the peak");
        assert!(
            !burst.observe(20),
            "a third more drained is not another halving"
        );
        assert!(
            burst.observe(8),
            "halved again, by more than the minimum drop"
        );
        assert!(
            !burst.observe(2),
            "halved again, but by fewer than the minimum drop"
        );
    }

    #[test]
    fn a_burst_that_falls_to_exactly_half_of_the_peak_has_ended() {
        let mut burst = super::BurstEnd::default();
        assert!(!burst.observe(40));
        assert!(!burst.observe(21), "one above half of the peak");
        assert!(burst.observe(20), "exactly half of the peak, a drop of 20");
    }

    #[test]
    fn fluctuations_smaller_than_the_minimum_drop_never_trim() {
        let mut burst = super::BurstEnd::default();
        for connections in [4, 20, 9, 20, 5, 18, 5] {
            assert!(!burst.observe(connections), "{connections}");
        }
        assert!(burst.observe(4), "a 20-connection peak fell by 16");
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn idle_landing_replay_entries_are_reclaimed_without_another_admission() {
        use crate::{protocol::handoff::HandoffReplayCache, server::nxr::NxrReplayCache};
        use std::sync::Arc;
        use tokio::sync::watch;
        for memory_enabled in [false, true] {
            let reserved = unused_loopback_port();
            let config = crate::server::production::fixture::entry_config(reserved.port());
            let mut server = ProductionServer::from_config(config).unwrap();
            let handoff = HandoffReplayCache::new(8, Duration::from_nanos(1)).unwrap();
            let nxr = NxrReplayCache::new(8, Duration::from_nanos(1)).unwrap();
            handoff.reserve([1; 16]).unwrap();
            nxr.reserve([2; 16]).unwrap();
            assert_eq!(handoff.entry_count(), 1);
            assert_eq!(nxr.entry_count(), 1);
            let runtime = Arc::get_mut(&mut server.runtime).unwrap();
            let address = "127.0.0.1:1".parse().unwrap();
            runtime
                .listener_replays
                .handoff
                .insert(address, handoff.clone());
            runtime.listener_replays.nxr.insert(address, nxr.clone());
            let memory = super::MemoryWatch {
                sampler: crate::runtime::machine::MachineReport::conservative().memory_sampler(),
                plan: crate::runtime::machine::MemoryPlan::derive(1_073_741_824).unwrap(),
            };
            let (stop, shutdown) = watch::channel(false);
            let task = tokio::spawn(super::run_resource_monitor(
                server.runtime.clone(),
                memory_enabled.then_some(memory),
                Vec::new(),
                shutdown,
            ));
            tokio::task::yield_now().await;
            time::advance(Duration::from_secs(2)).await;
            tokio::task::yield_now().await;
            stop.send(true).unwrap();
            task.await.unwrap();
            assert_eq!(
                handoff.entry_count(),
                0,
                "idle Handoff expiry must release occupancy"
            );
            assert_eq!(
                nxr.entry_count(),
                0,
                "idle NXR expiry must release occupancy"
            );
        }
    }

    #[test]
    fn the_adaptive_controller_is_built_only_in_adaptive_mode() {
        for (mode, expect_controller) in [("startup", false), ("adaptive", true)] {
            // A status file is meaningful only under `adaptive`, and
            // validation says so, so the fixture states one only there.
            let status = if mode == "adaptive" {
                r#", "statusFile": "/run/rust-reality/status.json""#
            } else {
                ""
            };
            let config = fixture::validated(&fixture::entry_without_routing(&format!(
                r#""listeners": [{{ "port": 8443, "ip": "ipv4Only", "ipv4": "127.0.0.1" }}],
  "routing": {{ "default": "direct" }},
  "runtime": {{ "tuning": "{mode}"{status} }}"#
            )));
            let server = ProductionServer::from_config(config).expect("server must compile");
            let snapshot = server.runtime.load();
            let controller = adaptive_controller(
                &snapshot.node,
                &server.runtime.policy,
                &server.runtime.authorities,
                &server.runtime.pressure,
            );
            assert_eq!(
                controller.is_some(),
                expect_controller,
                "mode {mode} must select the controller only when adaptive"
            );
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn adaptive_mode_publishes_a_status_file_and_shuts_down_cleanly() {
        let reserved = unused_loopback_port();
        let port = reserved.port();
        let directory = std::env::temp_dir().join(format!(
            "rust-reality-adaptive-server-{}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("test clock must be valid")
                .as_nanos()
        ));
        std::fs::create_dir_all(&directory).expect("temporary directory must be created");
        let status_path = directory.join("status.json");
        let config = fixture::validated(&fixture::entry_without_routing(&format!(
            r#""listeners": [{{ "port": {port}, "ip": "ipv4Only", "ipv4": "127.0.0.1" }}],
  "routing": {{ "default": "direct" }},
  "runtime": {{ "tuning": "adaptive", "statusFile": "{}" }}"#,
            status_path.display()
        )));
        let server = ProductionServer::from_config(config).expect("server must compile");
        let _ = reserved.release();
        let (shutdown_sender, shutdown_receiver) = oneshot::channel();
        let server_task = tokio::spawn(server.run_until(async move {
            shutdown_receiver
                .await
                .map_err(|_| io::Error::other("test shutdown sender dropped"))
        }));

        time::timeout(Duration::from_secs(5), async {
            while !status_path.exists() {
                time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the controller must publish its initial status snapshot");
        let status =
            crate::runtime::adaptive::read_status(&status_path).expect("the snapshot must parse");
        assert_eq!(status.schema_version, 1);
        assert_eq!(status.pressure, "normal");
        assert_eq!(status.knobs.len(), 8);
        assert!(
            status
                .knobs
                .iter()
                .all(|knob| knob.value == knob.ceiling && knob.last_change.is_none()),
            "before any tick every knob sits at its startup-derived ceiling"
        );

        shutdown_sender.send(()).expect("shutdown must send");
        time::timeout(Duration::from_secs(5), server_task)
            .await
            .expect("the controller task must not hang shutdown")
            .expect("server task must not panic")
            .expect("server must stop cleanly");
        std::fs::remove_dir_all(&directory).expect("temporary directory must be removed");
    }
}
