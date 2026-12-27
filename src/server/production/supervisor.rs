//! Binding, task supervision, and the shutdown sequence.
//!
//! The bind loop runs before any connection is served, so a host missing an
//! address family fails at startup rather than half-serving. Once bound, this
//! is a single `select!` over the four things that can happen to a running
//! server: a signal, a listener dying, a reload request, and a scheduled
//! asset refresh. Exactly one update runs at a time — a second SIGHUP while
//! one is in flight is dropped, not queued, because the newest configuration
//! is the one the operator meant either way.

use std::{collections::HashSet, future::Future, io, net::SocketAddr, sync::Arc, time::Duration};

use tokio::{
    sync::{mpsc, watch},
    task::JoinSet,
    time::{self, Instant, Sleep},
};

use crate::{
    config::node::listener::ListenFamily,
    logging::{LogEvent, Logger},
    network::{AddressFamily, DialTuning},
    server::handoff::udp::{LandingUdpStats, bind_landing_udp, run_landing_udp},
    transport::tcp::TcpAcceptor,
};

use super::bootstrap::ListenerPlan;
use super::{
    ProductionServer,
    error::ProductionServerError,
    event::{emit, emit_rejected},
    listener::{is_degradable_listener_bind_error, run_listener},
    monitor::{
        adaptive_controller, run_adaptive_controller, run_network_refresh, run_resource_monitor,
    },
    snapshot::ConnectionHandler,
    store::RuntimeStore,
};

/// Pool controllers own their own tasks. Retire the current generation
/// even when the caller drops the supervision future after a reload.
struct ActivePools<'a>(&'a RuntimeStore);

impl Drop for ActivePools<'_> {
    fn drop(&mut self) {
        self.0.load().deactivate_warm_pools();
    }
}

/// Binds every listener, spawns every task, and supervises them until the
/// shutdown future completes.
///
/// # Errors
///
/// Returns a bind, accept, signal, or task-supervision error.
pub(super) async fn supervise<F>(
    server: ProductionServer,
    shutdown: F,
    mut reload_receiver: mpsc::Receiver<()>,
    managed_updates: bool,
) -> Result<(), ProductionServerError>
where
    F: Future<Output = Result<(), io::Error>> + Send,
{
    let initial = server.runtime.load();
    let bound = bind_listeners(&server.listeners, &initial.logger).await?;

    let quic = super::quic::bind(
        &initial,
        &server.runtime,
        bound.iter().map(|(_, address)| *address),
    )?;
    let (shutdown_sender, shutdown_receiver) = watch::channel(false);
    let mut xudp_addresses = HashSet::new();
    let mut xudp = Vec::new();
    for (acceptor, address) in &bound {
        let local_address = acceptor
            .local_addr()
            .map_err(ProductionServerError::ListenerAddress)?;
        let state = initial
            .connections
            .get(address)
            .ok_or(ProductionServerError::ListenerStopped)?;
        emit(
            &initial.logger,
            &LogEvent::ListenerStarted {
                tag: state.tag.to_string(),
                address: local_address,
            },
        );
        if let ConnectionHandler::Handoff(handler) = &state.handler {
            // ADR 0069: the native UDP channel for XUDP binds beside every
            // Handoff landing address, on the same port number by default.
            let udp_address =
                SocketAddr::new(local_address.ip(), handler.udp_port(local_address.port()));
            // An explicit udpPort can map several TCP listeners to the
            // same XUDP socket. They share the same landing policy.
            if !xudp_addresses.insert(udp_address) {
                continue;
            }
            xudp.push(landing_udp_task(
                &server.runtime,
                &initial.logger,
                format!("{}/udp", state.tag),
                *address,
                udp_address,
                &shutdown_receiver,
            )?);
        }
    }
    // No accept loop or speculative dial may run until all binds succeed.
    let pools = ActivePools(&server.runtime);
    initial.activate_warm_pools();
    let mut listener_tasks = JoinSet::new();
    for (acceptor, address) in bound {
        listener_tasks.spawn(run_listener(
            acceptor,
            address,
            Arc::clone(&server.runtime),
            shutdown_receiver.clone(),
        ));
    }
    for listener in xudp {
        listener_tasks.spawn(listener);
    }
    for listener in quic {
        listener_tasks.spawn(listener.run(Arc::clone(&server.runtime), shutdown_receiver.clone()));
    }
    let monitor_task = tokio::spawn(run_resource_monitor(
        Arc::clone(&server.runtime),
        server.runtime.memory.clone(),
        shutdown_receiver.clone(),
    ));
    // The adaptive controller exists only under the `adaptive` tuning
    // mode; under `fixed` and `startup` nothing adjusts the ceilings and
    // behavior is byte-identical to v1.5.
    let adaptive_task = adaptive_controller(
        &initial.node,
        &server.runtime.policy,
        &server.runtime.authorities,
        &server.runtime.pressure,
    )
    .map(|controller| {
        tokio::spawn(run_adaptive_controller(
            Arc::clone(&server.runtime),
            controller,
            shutdown_receiver.clone(),
        ))
    });
    let network_refresh_task = tokio::spawn(run_network_refresh(
        server.runtime.authorities.network_environment.clone(),
        Duration::from_secs(
            DialTuning::for_policy(initial.node.network().ip()).route_refresh_seconds,
        ),
        shutdown_receiver.clone(),
    ));
    drop(initial);

    tokio::pin!(shutdown);
    let refresh_deadline = Instant::now() + server.runtime.reload_interval();
    let mut refresh = Box::pin(time::sleep_until(refresh_deadline));
    let mut update_tasks = JoinSet::new();
    let result = loop {
        tokio::select! {
            signal = &mut shutdown => {
                break signal.map_err(ProductionServerError::Signal);
            }
            completed = listener_tasks.join_next() => {
                break match completed {
                    Some(Ok(Ok(()))) => Err(ProductionServerError::ListenerStopped),
                    Some(Ok(Err(source))) => Err(ProductionServerError::Accept(source)),
                    Some(Err(source)) => Err(ProductionServerError::Task(source)),
                    None => Err(ProductionServerError::ListenerStopped),
                };
            }
            requested = reload_receiver.recv(), if managed_updates && !reload_receiver.is_closed() => {
                if requested.is_some() && update_tasks.is_empty() {
                    if let Some(path) = server.config_path.clone() {
                        let runtime = Arc::clone(&server.runtime);
                        update_tasks.spawn_blocking(move || {
                            ("configuration", runtime.reload_path(&path))
                        });
                    } else {
                        emit_rejected(&server.runtime, "configuration", None);
                    }
                }
                reset_refresh(&mut refresh, server.runtime.reload_interval());
            }
            () = &mut refresh, if managed_updates => {
                if update_tasks.is_empty() {
                    let runtime = Arc::clone(&server.runtime);
                    update_tasks.spawn_blocking(move || ("assets", runtime.refresh()));
                }
                reset_refresh(&mut refresh, server.runtime.reload_interval());
            }
            completed = update_tasks.join_next(), if !update_tasks.is_empty() => {
                match completed {
                    Some(Ok((_, Ok(_)))) => {
                        server.runtime.load().activate_warm_pools();
                    }
                    Some(Ok((field, Err(error)))) => {
                        emit_rejected(&server.runtime, field, Some(&error));
                    }
                    Some(Err(_)) | None => emit_rejected(&server.runtime, "configuration", None),
                }
                reset_refresh(&mut refresh, server.runtime.reload_interval());
            }
        }
    };

    drop(pools);
    update_tasks.abort_all();
    monitor_task.abort();
    if let Some(task) = adaptive_task {
        task.abort();
    }
    network_refresh_task.abort();
    let _ignored = shutdown_sender.send(true);
    drain_listener_tasks(&mut listener_tasks, result).await
}

/// Binds every planned listener address before anything is served.
///
/// An `auto` listener tolerates a missing address family as long as at least
/// one family binds; any other bind failure aborts startup.
async fn bind_listeners(
    listeners: &[ListenerPlan],
    logger: &Logger,
) -> Result<Vec<(TcpAcceptor, SocketAddr)>, ProductionServerError> {
    let listener_capacity = listeners
        .iter()
        .map(|listener| listener.addresses.len())
        .sum();
    let mut bound = Vec::with_capacity(listener_capacity);
    for listener in listeners {
        let mut active_families = Vec::with_capacity(listener.addresses.len());
        let mut unavailable_families = Vec::with_capacity(listener.addresses.len());
        let mut last_degradable = None;
        for address in &listener.addresses {
            match TcpAcceptor::bind(*address).await {
                Ok(acceptor) => {
                    active_families.push(AddressFamily::of(address.ip()).as_str());
                    bound.push((acceptor, *address));
                }
                Err(source)
                    if listener.mode == ListenFamily::Auto
                        && is_degradable_listener_bind_error(*address, &source) =>
                {
                    let family = AddressFamily::of(address.ip()).as_str();
                    unavailable_families.push(family);
                    emit(
                        logger,
                        &LogEvent::ListenerFamilyUnavailable {
                            tag: listener.tag.clone(),
                            family,
                            address: *address,
                            errno: source.raw_os_error(),
                        },
                    );
                    last_degradable = Some((*address, source));
                }
                Err(source) => {
                    return Err(ProductionServerError::Bind {
                        address: *address,
                        source,
                    });
                }
            }
        }
        if active_families.is_empty() {
            let (address, source) =
                last_degradable.expect("an empty auto listener must have a degradable bind error");
            return Err(ProductionServerError::Bind { address, source });
        }
        emit(
            logger,
            &LogEvent::ListenerTopologyActive {
                tag: listener.tag.clone(),
                active_families,
                unavailable_families,
            },
        );
    }
    Ok(bound)
}

/// Bind the ADR 0069 channel now and defer its task until startup succeeds.
fn landing_udp_task(
    runtime: &Arc<RuntimeStore>,
    logger: &Logger,
    udp_tag: String,
    address: SocketAddr,
    udp_address: SocketAddr,
    shutdown: &watch::Receiver<bool>,
) -> Result<impl Future<Output = io::Result<()>> + use<>, ProductionServerError> {
    let socket = bind_landing_udp(udp_address).map_err(|source| ProductionServerError::Bind {
        address: udp_address,
        source,
    })?;
    let udp_local = socket.local_addr().unwrap_or(udp_address);
    emit(
        logger,
        &LogEvent::ListenerStarted {
            tag: udp_tag,
            address: udp_local,
        },
    );
    let policy_source = Arc::clone(runtime);
    let policy = move || {
        let snapshot = policy_source.load();
        match &snapshot.connections.get(&address)?.handler {
            ConnectionHandler::Handoff(handler) => Some(handler.udp_policy()),
            _ => None,
        }
    };
    let fd_budget = runtime.fd_budget.clone();
    let stats = Arc::new(LandingUdpStats::default());
    let shutdown = shutdown.clone();
    let logger = logger.clone();
    Ok(async move {
        run_landing_udp(socket, policy, fd_budget, stats, logger, shutdown).await;
        Ok(())
    })
}

/// Waits for every listener task after shutdown was signalled. A listener
/// failure is reported only when the supervision loop itself ended cleanly.
async fn drain_listener_tasks(
    listener_tasks: &mut JoinSet<Result<(), io::Error>>,
    result: Result<(), ProductionServerError>,
) -> Result<(), ProductionServerError> {
    while let Some(completed) = listener_tasks.join_next().await {
        match completed {
            Ok(Ok(())) => {}
            Ok(Err(source)) if result.is_ok() => {
                return Err(ProductionServerError::Accept(source));
            }
            Err(source) if result.is_ok() => {
                return Err(ProductionServerError::Task(source));
            }
            Ok(Err(_)) | Err(_) => {}
        }
    }
    result
}

#[cfg(unix)]
pub(super) async fn forward_reload_signals(
    mut signal: tokio::signal::unix::Signal,
    sender: mpsc::Sender<()>,
) {
    while signal.recv().await.is_some() {
        match sender.try_send(()) {
            Ok(()) | Err(mpsc::error::TrySendError::Full(())) => {}
            Err(mpsc::error::TrySendError::Closed(())) => break,
        }
    }
}

pub(super) async fn shutdown_signal() -> Result<(), io::Error> {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result,
            _ = terminate.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await
    }
}

fn reset_refresh(refresh: &mut std::pin::Pin<Box<Sleep>>, interval: Duration) {
    refresh.as_mut().reset(Instant::now() + interval);
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, net::Ipv4Addr, time::Duration};

    use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
    use tokio::{
        io::{AsyncReadExt as _, AsyncWriteExt as _},
        net::TcpListener,
        sync::oneshot,
    };

    use crate::{
        config::{
            SecretString,
            node::fixture,
            node::outbound::{NxrOutboundConfig, OutboundConfig},
        },
        protocol::vless::{Address, Destination},
        runtime::policy::DirectBarrierPolicy,
        server::{
            outbound::{OutboundConnectOutcome, OutboundRegistry},
            production::{
                ProductionServer,
                fixture::{entry_config, unused_loopback_port},
            },
        },
        transport::FdBudget,
    };

    #[tokio::test(flavor = "current_thread")]
    async fn binds_all_listeners_and_stops_on_injected_shutdown() {
        let reserved = unused_loopback_port();
        let config = entry_config(reserved.port());
        let server = ProductionServer::from_config(config.clone()).expect("server must compile");
        let _ = reserved.release();

        server
            .run_until(async { Ok(()) })
            .await
            .expect("injected shutdown must stop every listener");
    }

    async fn landing_with_warm_egress(udp_port: u16) -> (ProductionServer, TcpListener) {
        let reserved = unused_loopback_port();
        let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = reserved.port();
        let target = upstream.local_addr().unwrap().port();
        let config = fixture::validated(&format!(
            r#"{{
              "role":"landing",
              "listeners":[{{"ip":"ipv4Only","ipv4":"127.0.0.1","port":{port}}}],
              "landing":{{"protocol":"handoff","psk":"{}","privateKey":"{}","udpPort":{udp_port}}},
              "outbounds":{{"up":{{"type":"socks5","address":"127.0.0.1","port":{target}}}}},
              "egress":"up"
            }}"#,
            fixture::key(2),
            fixture::key(3)
        ));
        let server = ProductionServer::from_config(config).unwrap();
        reserved.release();
        (server, upstream)
    }

    #[tokio::test]
    async fn xudp_bind_failure_starts_no_speculative_dials() {
        let occupied = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = occupied.local_addr().unwrap();
        let (server, upstream) = landing_with_warm_egress(address.port()).await;
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            server.run_until(std::future::pending()),
        )
        .await
        .unwrap();
        assert!(
            matches!(result, Err(super::ProductionServerError::Bind { address: failed, .. }) if failed == address)
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(100), upstream.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn cancelling_supervision_reclaims_ready_and_connecting_sockets() {
        let udp = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let (server, _upstream) = landing_with_warm_egress(udp.local_addr().unwrap().port()).await;
        let budget = server.runtime.fd_budget.clone();
        let pools = server.runtime.authorities.warm_pools.clone();
        drop(udp);
        let server = tokio::spawn(server.run_until(std::future::pending()));
        tokio::time::timeout(Duration::from_secs(2), async {
            while pools.counts().0 == 0 {
                tokio::task::yield_now().await;
            }
            server.abort();
            assert!(server.await.unwrap_err().is_cancelled());
            while budget.in_use() != 0 || pools.counts() != (0, 0) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("cancelled supervision must retire its pools");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_landing_node_serves_an_authenticated_nxr_session() {
        // Entry and landing are separate nodes now, so this drives a landing
        // the way a line node would: one authenticated NXR connection from an
        // outbound registry to a landing server.
        let reserved = unused_loopback_port();
        let landing_port = reserved.port();
        let key_bytes = [0x5a; 32];
        let encoded_key = BASE64_URL_SAFE_NO_PAD.encode(key_bytes);
        let config = fixture::validated(&format!(
            r#"{{
  "role": "landing",
  "listeners": [{{ "port": {landing_port}, "ip": "ipv4Only", "ipv4": "127.0.0.1" }}],
  "landing": {{ "protocol": "nxr", "psk": "{encoded_key}",
                "authenticationTimeoutMs": 1000, "connectTimeoutMs": 1000 }}
}}"#
        ));
        let server = ProductionServer::from_config(config).expect("landing must compile");
        let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("target must bind");
        let _ = reserved.release();
        let destination = Destination::new(
            Address::Ipv4(Ipv4Addr::LOCALHOST),
            target
                .local_addr()
                .expect("target address must exist")
                .port(),
        );
        let registry = OutboundRegistry::new(
            &BTreeMap::from([(
                "landing".to_owned(),
                OutboundConfig::Nxr(NxrOutboundConfig {
                    address: Ipv4Addr::LOCALHOST.to_string(),
                    port: landing_port,
                    psk: SecretString::new(encoded_key),
                    warm_tcp: Some(false),
                }),
            )]),
            &DirectBarrierPolicy::default(),
            Duration::from_secs(1),
            FdBudget::new(4_096),
        );
        let (shutdown_sender, shutdown_receiver) = oneshot::channel();
        let server_task = tokio::spawn(server.run_until(async move {
            let _ = shutdown_receiver.await;
            Ok(())
        }));

        // Bounded, so a real failure surfaces as an error instead of a hang.
        let mut last_error = None;
        let mut connected = None;
        for _ in 0..200 {
            match registry.connect("landing", &destination).await {
                Ok(OutboundConnectOutcome::Connected(connection)) => {
                    connected = Some(connection);
                    break;
                }
                Ok(other) => panic!("the NXR outbound must connect, got {other:?}"),
                Err(error) => {
                    last_error = Some(error);
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        }
        let connected =
            connected.unwrap_or_else(|| panic!("the landing never accepted: {last_error:?}"));
        let (mut accepted, _) = target.accept().await.expect("landing must dial the target");

        let (mut stream, _permit) = connected.into_parts();
        stream
            .write_all(b"ping")
            .await
            .expect("uplink must reach the target");
        let mut received = [0_u8; 4];
        accepted
            .read_exact(&mut received)
            .await
            .expect("the target must observe the uplink");
        assert_eq!(&received, b"ping");

        // Close the session before asking the server to stop: graceful
        // shutdown waits for live relays, and an open one would hold it for
        // the full thirty-second window.
        drop(stream);
        drop(accepted);
        let _ = shutdown_sender.send(());
        let _ = server_task.await;
    }

    /// Distinguishing experiment for packages 42340268763 attempt 1, which
    /// failed `assert_eq!(&received, b"ping")` with left `[78, 88, 82, 1]`
    /// (`NXR\x01`) and right `ping`.
    ///
    /// If the port reserved for the landing listener is dropped and then
    /// bound by a raw TCP target, the NXR client sends its handshake to that
    /// target. No landing server is started, so handshake bytes on the raw
    /// socket cannot be a product forward of an authenticated session. A
    /// later fixture fix must keep this signature detectable and must not
    /// appear on a target whose port was bound while the landing reservation
    /// was still held.
    #[tokio::test(flavor = "current_thread")]
    async fn a_stolen_landing_port_delivers_nxr_magic_to_the_raw_target() {
        let reserved = std::net::TcpListener::bind("127.0.0.1:0").expect("reserve a loopback port");
        let landing_port = reserved
            .local_addr()
            .expect("reserved address must exist")
            .port();
        drop(reserved);
        let target = TcpListener::bind((Ipv4Addr::LOCALHOST, landing_port))
            .await
            .expect("the just-freed landing port must be stealable");

        let key_bytes = [0x5a; 32];
        let encoded_key = BASE64_URL_SAFE_NO_PAD.encode(key_bytes);
        let destination = Destination::new(Address::Ipv4(Ipv4Addr::LOCALHOST), 9);
        let registry = OutboundRegistry::new(
            &BTreeMap::from([(
                "landing".to_owned(),
                OutboundConfig::Nxr(NxrOutboundConfig {
                    address: Ipv4Addr::LOCALHOST.to_string(),
                    port: landing_port,
                    psk: SecretString::new(encoded_key),
                    warm_tcp: Some(false),
                }),
            )]),
            &DirectBarrierPolicy::default(),
            Duration::from_secs(1),
            FdBudget::new(4_096),
        );

        let connect = tokio::spawn(async move { registry.connect("landing", &destination).await });
        let (mut accepted, _) = tokio::time::timeout(Duration::from_secs(5), target.accept())
            .await
            .expect("the NXR client must dial the stolen port")
            .expect("the stolen port must accept");
        let mut received = [0_u8; 4];
        accepted
            .read_exact(&mut received)
            .await
            .expect("the raw target must observe the NXR handshake prefix");
        assert_eq!(
            &received, b"NXR\x01",
            "stolen landing port must reproduce the #464 signature"
        );
        drop(accepted);
        let _ = connect.await;
    }
}
