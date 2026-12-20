//! Human summaries of the same filtered events used for JSON evidence.
use std::fmt::{self, Write};
use time::OffsetDateTime;

use super::{
    AdmissionResource, ClientFailure, FailureCause, FailureStage, LogEvent, RejectionReason,
};
use crate::config::node::{Role, log::LogLevel};

pub(super) fn render(ms: u128, level: LogLevel, role: Option<Role>, event: &LogEvent) -> Vec<u8> {
    let mut line = String::with_capacity(160);
    if let Ok(seconds) = i64::try_from(ms / 1000)
        && let Ok(t) = OffsetDateTime::from_unix_timestamp(seconds)
    {
        let _ = write!(
            line,
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z ",
            t.year(),
            u8::from(t.month()),
            t.day(),
            t.hour(),
            t.minute(),
            t.second(),
            ms % 1000
        );
    } else {
        let _ = write!(line, "unix_ms={ms} ");
    }
    let _ = write!(line, "{:5} ", level.as_str());
    if let Some(role) = role {
        let _ = write!(line, "[{}] ", role.as_str());
    }
    let _ = summary(&mut line, event);
    line.into_bytes()
}

fn errno(out: &mut String, number: Option<i32>) -> fmt::Result {
    if let Some(n) = number {
        write!(out, " (errno {n})")?;
    }
    Ok(())
}

fn summary(out: &mut String, event: &LogEvent) -> fmt::Result {
    use LogEvent as E;
    match event {
        E::ServerReady {
            protocol,
            generation,
            tcp_listeners,
            udp_listeners,
            ..
        } => write!(
            out,
            "Ready | {protocol} | {tcp_listeners} TCP, {udp_listeners} UDP listeners | generation {generation}"
        ),
        E::RuntimeStatus {
            generation,
            admitted_connections,
            connection_ceiling,
            handshakes,
            fd_units_in_use,
            fd_capacity,
            fd_pressure_state,
            warm_ready,
            warm_connecting,
            pressure_state,
            memory_bytes_in_use,
            memory_source,
            ..
        } => {
            write!(
                out,
                "Generation {generation} | connections {admitted_connections}/{connection_ceiling}, handshakes {handshakes} | FD {fd_units_in_use}/{fd_capacity} ({fd_pressure_state}) | warm {warm_ready} ready, {warm_connecting} connecting | admission pressure {pressure_state}"
            )?;
            if let (Some(bytes), Some(source)) = (memory_bytes_in_use, memory_source) {
                write!(out, " | memory {} KiB ({source})", bytes / 1024)?;
            } else {
                out.write_str(" | memory unavailable")?;
            }
            Ok(())
        }
        E::HandoffUdpStatus {
            address,
            sessions_opened,
            sessions_closed,
            uplink_datagrams,
            downlink_datagrams,
            blocked_datagrams,
            rejected_packets,
            refused_opens,
        } => write!(
            out,
            "Handoff UDP {address} totals | opened {sessions_opened} closed {sessions_closed} | up {uplink_datagrams} down {downlink_datagrams} datagrams | blocked sends {blocked_datagrams}, rejected packets {rejected_packets}, refused opens {refused_opens}"
        ),
        E::ServerStarting => write!(out, "Starting rust-reality {}", env!("CARGO_PKG_VERSION")),
        E::ClientListening {
            protocol,
            address,
            line_group,
        } => write!(
            out,
            "Listening on {address} for {protocol} | LINE group {line_group:?}"
        ),
        E::ClientFailure {
            protocol,
            address,
            cause,
            errno: code,
        } => {
            let (message, hint) = match cause {
                ClientFailure::LocalProtocol => ("Invalid local proxy request", None),
                ClientFailure::LocalIo => ("Local proxy socket I/O failed", None),
                ClientFailure::LineConfiguration => ("Invalid LINE configuration", None),
                ClientFailure::LineSelection => (
                    "LINE selection failed",
                    Some("Check candidate reachability and selection timeout"),
                ),
                ClientFailure::LineDial => (
                    "LINE connection failed",
                    Some("Check LINE listener and network path"),
                ),
                ClientFailure::LineHandshake => (
                    "LINE handshake failed",
                    Some("Check REALITY settings and clock synchronization"),
                ),
                ClientFailure::LineSession => (
                    "LINE session setup failed",
                    Some("Compare entry logs at this time"),
                ),
                ClientFailure::Relay => ("Tunnel relay ended with an error", None),
            };
            write!(out, "{protocol} on {address} | {message}")?;
            if let Some(n) = code {
                let kind = std::io::Error::from_raw_os_error(*n).kind();
                write!(out, " | {kind} (errno {n})")?;
            }
            if let Some(hint) = hint {
                write!(out, " | {hint}")?;
            }
            Ok(())
        }
        E::ConfigurationPublished { generation } => {
            write!(out, "Configuration active | generation {generation}")
        }
        E::ConfigurationRejected { field } => write!(
            out,
            "Reload rejected at {field:?} | Previous configuration retained | Run rust-reality check"
        ),
        E::GenerationRetired { generation } => {
            write!(out, "Released configuration generation {generation}")
        }
        E::ListenerStarted { tag, address } => {
            write!(out, "Listening on {address} | listener {tag:?}")
        }
        E::ListenerFamilyUnavailable {
            tag,
            family,
            address,
            errno: code,
        } => {
            write!(out, "Listener {tag:?} unavailable on {family} {address}")?;
            errno(out, *code)?;
            out.write_str(" | Check interface addresses and port ownership")
        }
        E::ListenerTopologyActive {
            tag,
            active_families,
            unavailable_families,
        } => {
            write!(
                out,
                "Listener {tag:?} active on {}",
                active_families.join(", ")
            )?;
            if !unavailable_families.is_empty() {
                write!(out, " | unavailable {}", unavailable_families.join(", "))?;
            }
            Ok(())
        }
        E::OutboundNetworkInitialized {
            mode,
            primary_family,
            ipv4_available,
            ipv6_available,
        } => write!(
            out,
            "Outbound network {mode} | primary {primary_family} | IPv4 available={ipv4_available} IPv6 available={ipv6_available}"
        ),
        E::ConnectionAccepted { peer } => write!(out, "Accepted connection from {peer}"),
        E::ConnectionClosed { peer } => write!(out, "Closed connection from {peer}"),
        E::ConnectionCompleted {
            peer,
            duration_ms,
            uplink_bytes,
            downlink_bytes,
            relay_backend,
            handoff_server_sequence,
            pipe_capacity_downgraded,
            ..
        } => {
            write!(
                out,
                "Relay from {peer} completed in {duration_ms} ms | up {uplink_bytes} B down {downlink_bytes} B"
            )?;
            if let Some(backend) = relay_backend {
                write!(out, " | backend {backend}")?;
            }
            if let Some(sequence) = handoff_server_sequence {
                write!(out, " | Handoff server sequence {sequence}")?;
            }
            if *pipe_capacity_downgraded {
                out.write_str(" | reduced pipe capacity")?;
            }
            Ok(())
        }
        E::ConnectionRejected {
            peer,
            reason,
            failure,
        } => {
            let reason = match reason {
                RejectionReason::ResourceLimit => "resource limit",
                RejectionReason::Timeout => "timeout",
                RejectionReason::Authentication => "authentication failed",
                RejectionReason::Protocol => "protocol error",
                RejectionReason::Outbound => "outbound failure",
                RejectionReason::SocketConfiguration => "socket setup failed",
            };
            write!(out, "Connection from {peer} | {reason}")?;
            if let Some(failure) = failure {
                let stage = match failure.stage {
                    FailureStage::OutboundConnect => "outbound connect",
                    FailureStage::HandoffTransfer => "Handoff transfer to LANDING",
                    FailureStage::HandoffFirstDownlink => "first Handoff downlink",
                    FailureStage::HandoffRelay => "Handoff relay",
                    FailureStage::LandingPreAuth => "LANDING pre-auth",
                    FailureStage::LandingAuthenticate => "LANDING authentication",
                    FailureStage::LandingDestination => "LANDING destination connect",
                    FailureStage::LandingEgress => "LANDING egress",
                    FailureStage::SessionRelay => "session relay",
                    FailureStage::XudpRelay => "XUDP relay",
                };
                write!(out, " | {stage} | {}", cause_label(failure.cause))?;
                errno(out, failure.errno)?;
                if let Some(hint) = hint(failure.stage, failure.cause) {
                    write!(out, " | {hint}")?;
                }
            }
            Ok(())
        }
        E::AdmissionLimited { resource } => {
            let name = match resource {
                AdmissionResource::Connections => "connections",
                AdmissionResource::Handshakes => "handshakes",
                AdmissionResource::DnsLookups => "DNS lookups",
                AdmissionResource::PreAuthIdleConnections => "idle pre-auth sockets",
                AdmissionResource::Fallbacks => "cover fallbacks",
                AdmissionResource::CryptoOperations => "crypto operations",
                AdmissionResource::ReplayEntries => "replay entries",
                AdmissionResource::DirectConnections => "direct connections",
                AdmissionResource::FileDescriptors => "file descriptors",
            };
            write!(
                out,
                "Admission limited | {name} | Check active usage and pressure events"
            )
        }
        E::DescriptorBudgetReport {
            fd_soft_limit,
            fd_effective_budget,
            fd_clamped,
            fd_recommended_soft_limit,
            ..
        } => {
            write!(
                out,
                "FD budget {fd_effective_budget} | soft limit {fd_soft_limit}"
            )?;
            if *fd_clamped {
                write!(
                    out,
                    " | clamped, recommended soft limit {fd_recommended_soft_limit}"
                )?;
            }
            Ok(())
        }
        E::DescriptorPressureChanged {
            fd_pressure_state,
            fd_units_in_use,
            fd_effective_budget,
        } => write!(
            out,
            "FD pressure {fd_pressure_state} | {fd_units_in_use}/{fd_effective_budget} units in use"
        ),
        E::ResourcePressureChanged {
            pressure_state,
            fd_pressure_state,
            memory_bytes_in_use,
            memory_pressure_enter,
            memory_critical_enter,
        } => {
            write!(
                out,
                "Resource pressure {pressure_state} | FD {fd_pressure_state} | memory "
            )?;
            match memory_bytes_in_use {
                Some(n) => write!(out, "{} KiB", n / 1024)?,
                None => out.write_str("unavailable")?,
            }
            write!(
                out,
                " | pressure {} KiB, critical {} KiB",
                memory_pressure_enter / 1024,
                memory_critical_enter / 1024
            )
        }
        E::MachineReport {
            available_cpus,
            memory_source,
            memory_total,
            fd_effective_soft_limit,
            ..
        } => write!(
            out,
            "Detected {available_cpus} CPUs | memory {} MiB ({memory_source}) | FD soft limit {fd_effective_soft_limit}",
            memory_total / 1_048_576
        ),
        E::RuntimePlanReport {
            resource_mode,
            tuning_mode,
            objective,
            worker_threads,
            max_blocking_threads,
            ..
        } => write!(
            out,
            "Runtime {resource_mode} | {worker_threads} workers, up to {max_blocking_threads} blocking threads | {tuning_mode} tuning for {objective}"
        ),
        E::RelayBackendReport { backends } => {
            out.write_str("Relay backends")?;
            for b in backends {
                write!(
                    out,
                    " | {} {}",
                    b.backend,
                    if b.available { "ready" } else { "unavailable" }
                )?;
                if let Some(reason) = b.decline_reason {
                    write!(out, " ({reason})")?;
                }
            }
            Ok(())
        }
        E::HandoffRotationWindowOpen {
            tag,
            previous_pre_shared_keys,
            previous_private_keys,
        } => write!(
            out,
            "Handoff listener {tag:?} still accepts {previous_pre_shared_keys} previous PSKs and {previous_private_keys} previous private keys | Remove retired keys after rotation"
        ),
        E::HandoffUdpSessionEnded {
            peer,
            reason,
            uplink_datagrams,
            downlink_datagrams,
            plpmtu,
            fragmented_datagrams,
        } => write!(
            out,
            "Handoff UDP from {peer} ended ({reason:?}) | up {uplink_datagrams} down {downlink_datagrams} datagrams | PLPMTU {plpmtu} B, fragmented {fragmented_datagrams}"
        ),
        E::AcceptErrorRecovered {
            address,
            accept_error_class,
            errno: code,
            accept_backoff_ms,
        } => {
            write!(out, "Accept error on {address} | {accept_error_class}")?;
            errno(out, *code)?;
            write!(out, " | retry delay {accept_backoff_ms} ms")
        }
        E::MemorySamplerChanged { from, to } => {
            write!(out, "Memory measurement changed from {from} to {to}")
        }
        E::AdaptiveCeilingChanged {
            knob,
            from,
            to,
            reason,
            ..
        } => write!(out, "Adjusted {knob} from {from} to {to} | {reason}"),
        E::AdaptiveStatusWriteFailed { path, .. } => write!(
            out,
            "Cannot write adaptive status to {path:?} | Check permissions and free space"
        ),
        E::CoverFlightSelected {
            layout,
            retained_prefix_bytes,
            ..
        } => write!(
            out,
            "Cover flight {layout} | retained {retained_prefix_bytes} B"
        ),
        E::CoverProfileSummary {
            generation,
            cover_profile_state,
            cover_profile_hit,
            cover_profile_miss,
            cover_profile_refresh_failure,
            ..
        } => write!(
            out,
            "Cover profile {cover_profile_state} | generation {generation} | hits {cover_profile_hit} misses {cover_profile_miss} refresh failures {cover_profile_refresh_failure}"
        ),
        E::CoverPoolSummary {
            generation,
            pool_ready,
            pool_checkout_hit,
            pool_checkout_total,
            pool_connect_failure,
            ..
        }
        | E::TransportPoolSummary {
            generation,
            pool_ready,
            pool_checkout_hit,
            pool_checkout_total,
            pool_connect_failure,
            ..
        } => {
            let pool = if let E::TransportPoolSummary { transport, .. } = event {
                *transport
            } else {
                "cover"
            };
            write!(
                out,
                "{pool} pool | generation {generation} | ready {pool_ready}, hits {pool_checkout_hit}/{pool_checkout_total}, connect failures {pool_connect_failure}"
            )
        }
        E::ResourceOwnership {
            generation,
            admitted_connections,
            handshakes,
            fd_units_in_use,
            fd_capacity,
            replay_entries,
            replay_capacity,
            ..
        } => write!(
            out,
            "Generation {generation} | active {admitted_connections}, handshakes {handshakes} | FD {fd_units_in_use}/{fd_capacity}, replay {replay_entries}/{replay_capacity}"
        ),
        E::ConnectionTaskOwnership {
            address,
            tracked_tasks,
        } => write!(
            out,
            "Listener {address} owns {tracked_tasks} connection tasks"
        ),
    }
}

fn cause_label(cause: FailureCause) -> &'static str {
    use FailureCause as C;
    match cause {
        C::Timeout => "deadline expired",
        C::ConnectionRefused => "connection refused",
        C::ConnectionReset => "connection reset",
        C::ConnectionAborted => "connection aborted",
        C::Unreachable => "network or host unreachable",
        C::PermissionDenied => "permission denied",
        C::AddressUnavailable => "address unavailable",
        C::UnexpectedEof => "unexpected EOF",
        C::Io => "I/O error",
        C::Admission => "admission denied",
        C::DescriptorBudget => "FD budget exhausted",
        C::Allocation => "allocation failed",
        C::Policy => "policy denied",
        C::Protocol => "protocol error",
        C::Clock => "clock error",
        C::Entropy => "randomness unavailable",
        C::LandingRejected => "no valid resumed TLS byte",
        C::Internal => "internal error",
    }
}

fn hint(stage: FailureStage, cause: FailureCause) -> Option<&'static str> {
    use FailureCause as C;
    use FailureStage as S;
    match (stage, cause) {
        (S::HandoffTransfer, C::ConnectionRefused) => Some("Check the LANDING listener and port"),
        (S::LandingDestination, C::ConnectionRefused) => {
            Some("Check destination availability from LANDING")
        }
        (S::HandoffFirstDownlink, C::LandingRejected) => Some("Compare LANDING logs at this time"),
        (_, C::DescriptorBudget) => Some("Compare FD usage with the startup budget"),
        (_, C::Unreachable) => Some("Check routing and address-family reachability"),
        (_, C::Clock) => Some("Check system time"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logging::FailureDetail;

    fn line(event: &LogEvent) -> String {
        String::from_utf8(render(
            1_709_251_199_007,
            LogLevel::Warn,
            Some(Role::Entry),
            event,
        ))
        .unwrap()
    }

    #[test]
    fn refusal_identifies_the_failing_hop_and_keeps_the_os_code() {
        let failure = |stage| LogEvent::ConnectionRejected {
            peer: "192.0.2.10:45123".parse().unwrap(),
            reason: RejectionReason::Outbound,
            failure: Some(FailureDetail {
                stage,
                cause: FailureCause::ConnectionRefused,
                errno: Some(111),
            }),
        };
        assert_eq!(
            line(&failure(FailureStage::HandoffTransfer)),
            "2024-02-29T23:59:59.007Z warn  [entry] Connection from 192.0.2.10:45123 | outbound failure | Handoff transfer to LANDING | connection refused (errno 111) | Check the LANDING listener and port"
        );
        let landing = line(&failure(FailureStage::LandingDestination));
        assert!(landing.contains("Check destination availability from LANDING"));
        assert!(!landing.contains("listener"));
    }

    #[test]
    fn text_cannot_inject_another_line_or_copy_an_untrusted_error() {
        let name = "a\n\r\t\x1b[31m".to_owned();
        let events = [
            LogEvent::ClientListening {
                protocol: "http",
                address: "127.0.0.1:443".parse().unwrap(),
                line_group: name.clone(),
            },
            LogEvent::AdaptiveStatusWriteFailed {
                path: name,
                error: "PRIVATE".into(),
            },
        ];
        for event in events {
            let text = line(&event);
            assert!(!text.chars().any(char::is_control));
            assert!(!text.contains("PRIVATE"));
        }
    }
}
