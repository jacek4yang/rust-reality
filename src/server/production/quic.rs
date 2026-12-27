//! Optional Handoff QUIC listeners. The endpoint and connection budget span
//! reloads. A stream acquires its own session permit and current HND1 handler.

use std::{collections::HashSet, io, net::SocketAddr, sync::Arc, time::Duration};

use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, watch},
    task::JoinSet,
    time,
};
use zeroize::Zeroizing;

use crate::{
    config::node::landing::{LandingProtocol, LandingTiming},
    logging::LogEvent,
    runtime::{AdmissionKind, AdmissionPermit, ResourcePressure},
    server::handoff::{
        HandoffLandingConfigError,
        quic::{STREAMS, WINDOW_BYTES, server_endpoint},
    },
    transport::{FdBudget, FdPressure, QuicStream, UNITS_INBOUND_SOCKET},
};

use super::{
    connection::emit_connection_failure,
    error::{ProductionServerError, RuntimeUpdateError},
    event::{emit, emit_admission},
    listener::GRACEFUL_SHUTDOWN_TIMEOUT,
    snapshot::{ConnectionHandler, RuntimeSnapshot},
    store::RuntimeStore,
};

/// Leave time to deliver a stream reset and reuse a healthy transport
/// after a brief admission spike. Further refusals cannot extend this.
const REFUSAL_GRACE: Duration = Duration::from_secs(1);

/// At most one quarter of the relay memory target in full send + receive
/// windows, with a one-carrier floor and a process-wide hard ceiling.
fn carrier_limit(relay_memory: u64) -> usize {
    usize::try_from((relay_memory / (4 * 2 * WINDOW_BYTES)).clamp(1, 64)).unwrap_or(64)
}

pub(super) struct QuicListener {
    endpoint: quinn::Endpoint,
    /// Key of the associated TCP listener in each immutable snapshot.
    address: SocketAddr,
    carriers: Arc<Semaphore>,
}

/// Only bind address families whose TCP listener actually came up. Several
/// TCP ports on one IP share the same QUIC port and landing handler.
pub(super) fn bind(
    initial: &RuntimeSnapshot,
    runtime: &RuntimeStore,
    addresses: impl Iterator<Item = SocketAddr>,
) -> Result<Vec<QuicListener>, ProductionServerError> {
    let Some(LandingProtocol::Handoff(settings)) =
        initial.node.as_landing().map(|node| &node.landing)
    else {
        return Ok(Vec::new());
    };
    let Some(port) = settings.quic_port else {
        return Ok(Vec::new());
    };
    let mut psk = Zeroizing::new([0_u8; 32]);
    if BASE64_URL_SAFE_NO_PAD.decode_slice(settings.psk.expose(), psk.as_mut_slice()) != Ok(32) {
        return Err(RuntimeUpdateError::Handoff(HandoffLandingConfigError::Key).into());
    }
    let carriers = Arc::new(Semaphore::new(carrier_limit(
        runtime.policy.relay.max_relay_memory_bytes,
    )));
    let mut seen = HashSet::new();
    let mut listeners = Vec::new();
    for address in addresses.filter(|address| seen.insert(address.ip())) {
        let local = SocketAddr::new(address.ip(), port);
        let endpoint = bind_endpoint(local, &psk, &runtime.fd_budget).map_err(|source| {
            ProductionServerError::Bind {
                address: local,
                source,
            }
        })?;
        emit(
            &initial.logger,
            &LogEvent::ListenerStarted {
                tag: format!("{}/quic", initial.node.role().as_str()),
                address: local,
            },
        );
        listeners.push(QuicListener {
            endpoint,
            address,
            carriers: Arc::clone(&carriers),
        });
    }
    Ok(listeners)
}

fn bind_endpoint(
    address: SocketAddr,
    psk: &[u8; 32],
    budget: &FdBudget,
) -> io::Result<quinn::Endpoint> {
    let permit = budget
        .try_acquire(UNITS_INBOUND_SOCKET)
        .ok_or_else(|| io::Error::other("no descriptor available for Handoff QUIC listener"))?;
    // The Quinn socket owns this permit, including while its driver drains.
    server_endpoint(address, psk, permit)
}

fn under_pressure(runtime: &RuntimeStore) -> bool {
    runtime.fd_budget.pressure() != FdPressure::Normal
        || runtime.pressure.state() != ResourcePressure::Normal
}

async fn pressure(runtime: &RuntimeStore) {
    tokio::select! {
        () = runtime.pressure.wait_until_pressure() => {}
        _ = runtime.fd_budget.wait_for_pressure_change(FdPressure::Normal) => {}
    }
}

struct CarrierAdmission {
    _slot: OwnedSemaphorePermit,
    _connection: AdmissionPermit,
    handshake: AdmissionPermit,
    crypto: AdmissionPermit,
}

impl QuicListener {
    fn admit(&self, runtime: &RuntimeStore) -> Option<CarrierAdmission> {
        // Quinn retains draining connections after their task exits. Allow
        // one replacement per live slot while bounding that extra state.
        if under_pressure(runtime)
            || self.endpoint.open_connections()
                >= 2 * carrier_limit(runtime.policy.relay.max_relay_memory_bytes)
        {
            return None;
        }
        let governor = &runtime.authorities.governor;
        Some(CarrierAdmission {
            _slot: Arc::clone(&self.carriers).try_acquire_owned().ok()?,
            _connection: governor.try_acquire_carrier().ok()?,
            handshake: governor.try_acquire(AdmissionKind::Handshake).ok()?,
            crypto: governor.try_acquire(AdmissionKind::CryptoOperation).ok()?,
        })
    }

    pub(super) async fn run(
        self,
        runtime: Arc<RuntimeStore>,
        mut shutdown: watch::Receiver<bool>,
    ) -> io::Result<()> {
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                _ = shutdown.changed() => break,
                _ = connections.join_next(), if !connections.is_empty() => {}
                incoming = self.endpoint.accept() => {
                    let Some(incoming) = incoming else {
                        return Err(io::Error::other("Handoff QUIC listener stopped"));
                    };
                    let Some(admission) = self.admit(&runtime) else {
                        incoming.ignore();
                        continue;
                    };
                    let Some(timing) = runtime.load().node.as_landing().map(|node| node.landing.timing()) else {
                        return Err(io::Error::other("Handoff QUIC listener lost its landing"));
                    };
                    // Register with Quinn here so the next admission observes
                    // this connection even if its task has yet to be polled.
                    let Ok(connecting) = incoming.accept() else { continue };
                    connections.spawn(serve_connection(
                        connecting, self.address, admission, timing, Arc::clone(&runtime), shutdown.clone(),
                    ));
                }
            }
        }

        // Stop new TLS handshakes. All connections share one grace period
        // while already accepted HND1 sessions finish.
        self.endpoint.set_server_config(None);
        let deadline = time::Instant::now() + GRACEFUL_SHUTDOWN_TIMEOUT;
        let _ = time::timeout_at(deadline, async {
            while connections.join_next().await.is_some() {}
        })
        .await;
        self.endpoint.close(0u32.into(), b"shutdown");
        connections.shutdown().await;
        let _ = time::timeout_at(deadline, self.endpoint.wait_idle()).await;
        Ok(())
    }
}

/// A probe has no application payload. Quinn acknowledges the FIN.
/// Drain and discard unidirectional streams inside the existing idle
/// deadline, without admitting a relay or waiting for peer bytes.
async fn accept_transfer(
    connection: &quinn::Connection,
) -> Result<(quinn::SendStream, quinn::RecvStream), quinn::ConnectionError> {
    loop {
        tokio::select! {
            biased;
            pair = connection.accept_bi() => return pair,
            probe = connection.accept_uni() => drop(probe?),
        }
        tokio::task::consume_budget().await;
    }
}

async fn serve_connection(
    connecting: quinn::Connecting,
    address: SocketAddr,
    admission: CarrierAdmission,
    timing: LandingTiming,
    runtime: Arc<RuntimeStore>,
    mut shutdown: watch::Receiver<bool>,
) {
    let deadline = Duration::from_millis(timing.authentication_timeout_ms);
    let connection = tokio::select! {
        biased;
        _ = shutdown.changed() => return,
        () = pressure(&runtime) => return,
        result = time::timeout(deadline, connecting) => match result {
            Ok(Ok(connection)) => connection,
            _ => return,
        }
    };
    drop((admission.handshake, admission.crypto));
    let mut streams = JoinSet::new();
    let idle_limit = Duration::from_millis(timing.pre_auth_idle_timeout_ms);
    let mut idle_until = time::Instant::now() + idle_limit;
    loop {
        // A transport that sends only keepalives must not hold a slot forever.
        // Idle transports yield under pressure, active relays keep running.
        let idle = streams.is_empty();
        let idle_permit = if idle {
            let Ok(permit) = runtime
                .authorities
                .governor
                .try_acquire(AdmissionKind::PreAuthIdle)
            else {
                return;
            };
            Some(permit)
        } else {
            None
        };
        let (send, recv) = tokio::select! {
            biased;
            _ = shutdown.changed() => break,
            _ = streams.join_next(), if !idle => {
                if streams.is_empty() {
                    idle_until = time::Instant::now() + idle_limit;
                }
                continue;
            }
            () = pressure(&runtime), if idle => return,
            () = time::sleep_until(idle_until), if idle => return,
            result = accept_transfer(&connection) => match result {
                Ok(pair) => pair,
                // LINE can retire its last handle after the final stream
                // bytes are ACKed, before LANDING copies them to the target.
                Err(quinn::ConnectionError::ApplicationClosed(close))
                    if close.error_code == quinn::VarInt::from_u32(0) => break,
                Err(_) => return,
            }
        };
        drop(idle_permit);
        let stream = QuicStream::new(send, recv);
        // Peer resets can return wire credit before a pending destination
        // dial finishes. Bound application tasks independently of that credit.
        if streams.len() >= STREAMS as usize || under_pressure(&runtime) {
            continue;
        }
        let snapshot = runtime.load();
        let Some(state) = snapshot.connections.get(&address).cloned() else {
            return;
        };
        let permit = match state.governor.try_acquire(AdmissionKind::Connection) {
            Ok(permit) => permit,
            Err(denied) => {
                emit_admission(&snapshot.logger, denied);
                // Dropping the carrier here can lose the reset and break
                // other requests that can use it when capacity returns.
                if idle {
                    idle_until = idle_until.min(time::Instant::now() + REFUSAL_GRACE);
                }
                continue;
            }
        };
        let logger = snapshot.logger.clone();
        let peer = connection.remote_address();
        streams.spawn(async move {
            let _permit = permit;
            if let ConnectionHandler::Handoff(handler) = &state.handler
                && let Err(error) = handler.handle_quic(stream).await
            {
                emit_connection_failure(&logger, peer, &error.into());
            }
        });
    }
    let _ = time::timeout(GRACEFUL_SHUTDOWN_TIMEOUT, async {
        while streams.join_next().await.is_some() {}
    })
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::node::fixture,
        server::{handoff::quic::test_dial, production::ProductionServer},
    };

    #[tokio::test]
    async fn probes_replenish_credit_without_admitting_a_transfer() {
        let (client, server) = crate::server::handoff::quic::test_pair().await;
        time::timeout(Duration::from_secs(5), async {
            let mut transfer = Box::pin(accept_transfer(&server));
            let probes = async {
                for _ in 0..=STREAMS {
                    let mut probe = client.open_uni().await.unwrap();
                    probe.finish().unwrap();
                    assert_eq!(probe.stopped().await.unwrap(), None);
                }
            };
            tokio::select! {
                biased;
                _ = &mut transfer => panic!("a probe yielded a business stream"),
                () = probes => {}
            }
            let (mut send, _recv) = client.open_bi().await.unwrap();
            send.write_all(b"test").await.unwrap();
            send.finish().unwrap();
            let (_, mut recv) = transfer.await.unwrap();
            assert_eq!(recv.read_to_end(4).await.unwrap(), b"test");
        })
        .await
        .expect("probe credit must be replenished");
    }

    #[tokio::test]
    async fn endpoint_reserves_a_real_descriptor_until_the_socket_is_released() {
        let local = SocketAddr::from(([127, 0, 0, 1], 0));
        let budget = FdBudget::new(1);
        let endpoint = bind_endpoint(local, &[2; 32], &budget).unwrap();
        assert_eq!(budget.in_use(), 1);
        assert!(bind_endpoint(local, &[2; 32], &budget).is_err());
        assert_eq!(budget.denials(), 1);
        drop(endpoint);
        time::timeout(
            Duration::from_secs(2),
            budget.wait_for_pressure_change(FdPressure::High),
        )
        .await
        .expect("Quinn must release the UDP socket");
        assert_eq!(budget.in_use(), 0);
    }

    fn fixture_listener(slots: usize) -> (Arc<RuntimeStore>, QuicListener) {
        let server =
            ProductionServer::from_config(fixture::validated(&fixture::landing_json())).unwrap();
        let runtime = server.runtime;
        let local = SocketAddr::from(([127, 0, 0, 1], 0));
        let endpoint = bind_endpoint(local, &[2; 32], &runtime.fd_budget).unwrap();
        let listener = QuicListener {
            endpoint,
            address: super::super::snapshot::canonical_listener_address(&runtime.load().node),
            carriers: Arc::new(Semaphore::new(slots)),
        };
        (runtime, listener)
    }

    #[tokio::test]
    async fn carriers_leave_room_for_a_session_even_when_racing() {
        let (runtime, listener) = fixture_listener(2);
        let governor = &runtime.authorities.governor;
        governor.set_ceiling(AdmissionKind::Connection, 1);
        assert!(listener.admit(&runtime).is_none());
        assert_eq!(listener.carriers.available_permits(), 2);
        assert!(governor.try_acquire(AdmissionKind::Connection).is_ok());

        governor.set_ceiling(AdmissionKind::Connection, 2);
        let start = std::sync::Barrier::new(2);
        let carriers = std::thread::scope(|scope| {
            let admit = || {
                start.wait();
                listener.admit(&runtime)
            };
            let other = scope.spawn(admit);
            [admit(), other.join().unwrap()]
        });
        assert_eq!(carriers.iter().flatten().count(), 1);
        let session = governor.try_acquire(AdmissionKind::Connection).unwrap();
        assert!(governor.try_acquire(AdmissionKind::Connection).is_err());
        drop((session, carriers));
        assert_eq!(governor.in_flight(AdmissionKind::Connection), 0);
        assert_eq!(listener.carriers.available_permits(), 2);
    }

    #[tokio::test]
    async fn a_denied_stream_retires_only_an_idle_carrier() {
        let (runtime, listener) = fixture_listener(1);
        let peer = listener.endpoint.local_addr().unwrap();
        let governor = &runtime.authorities.governor;
        governor.set_ceiling(AdmissionKind::Connection, 2);
        let (stop, shutdown) = watch::channel(false);
        let worker = tokio::spawn(listener.run(Arc::clone(&runtime), shutdown));
        time::timeout(Duration::from_secs(5), async {
            let client = test_dial(peer, &[2; 32]).await;
            // Keep a real stream in HND1 authentication while a second is refused.
            let (mut active, _reply) = client.open_bi().await.unwrap();
            active.write_all(b"H").await.unwrap();
            while governor.in_flight(AdmissionKind::Connection) != 2 {
                tokio::task::yield_now().await;
            }
            let (mut excess, mut rejected) = client.open_bi().await.unwrap();
            excess.write_all(b"H").await.unwrap();
            assert!(matches!(
                rejected.read(&mut [0]).await,
                Err(quinn::ReadError::Reset(_))
            ));
            assert_eq!(governor.in_flight(AdmissionKind::Connection), 2);
            active.reset(1u32.into()).unwrap();
            while governor.in_flight(AdmissionKind::PreAuthIdle) == 0 {
                tokio::task::yield_now().await;
            }

            // A TCP session wins the free slot. A refusal must not start a
            // fresh idle interval on a carrier that cannot serve the request.
            let tcp = governor.try_acquire(AdmissionKind::Connection).unwrap();
            let (mut incoming, mut reply) = client.open_bi().await.unwrap();
            incoming.write_all(b"H").await.unwrap();
            assert!(matches!(
                reply.read(&mut [0]).await,
                Err(quinn::ReadError::Reset(_))
            ));
            // Keep attempting streams. A sliding deadline would never expire.
            let attempts = async {
                loop {
                    time::sleep(REFUSAL_GRACE / 4).await;
                    let Ok((mut request, _response)) = client.open_bi().await else {
                        break;
                    };
                    if request.write_all(b"H").await.is_err() {
                        break;
                    }
                }
            };
            tokio::select! {
                () = attempts => {}
                _ = client.closed() => {}
            }
            client.closed().await;
            assert_eq!(governor.in_flight(AdmissionKind::Connection), 1);
            assert_eq!(governor.in_flight(AdmissionKind::PreAuthIdle), 0);
            drop(tcp);
            stop.send(true).unwrap();
            worker.await.unwrap().unwrap();
        })
        .await
        .expect("a denied idle carrier must yield before the idle timeout");
    }

    #[tokio::test]
    async fn carrier_admission_is_bounded_and_pressure_reclaims_idle_connections() {
        let (runtime, listener) = fixture_listener(1);
        let peer = listener.endpoint.local_addr().unwrap();
        let governor = &runtime.authorities.governor;
        let admitted = listener.admit(&runtime).unwrap();
        assert!(listener.admit(&runtime).is_none());
        drop(admitted);
        for kind in [
            AdmissionKind::Connection,
            AdmissionKind::Handshake,
            AdmissionKind::CryptoOperation,
        ] {
            let ceiling = governor.ceiling(kind);
            governor.set_ceiling(kind, 0);
            assert!(listener.admit(&runtime).is_none());
            governor.set_ceiling(kind, ceiling);
            assert_eq!(listener.carriers.available_permits(), 1);
            assert_eq!(governor.in_flight(AdmissionKind::Connection), 0);
            assert_eq!(governor.in_flight(AdmissionKind::Handshake), 0);
        }
        let (stop, shutdown) = watch::channel(false);
        let worker = tokio::spawn(listener.run(Arc::clone(&runtime), shutdown));
        time::timeout(Duration::from_secs(5), async {
            let client = test_dial(peer, &[2; 32]).await;
            while governor.in_flight(AdmissionKind::PreAuthIdle) == 0 {
                tokio::task::yield_now().await;
            }
            assert_eq!(governor.in_flight(AdmissionKind::Handshake), 0);
            assert_eq!(governor.in_flight(AdmissionKind::CryptoOperation), 0);
            assert_eq!(governor.in_flight(AdmissionKind::Connection), 1);
            runtime.pressure.set(ResourcePressure::Pressure);
            client.closed().await;
            stop.send(true).unwrap();
            worker.await.unwrap().unwrap();
            assert_eq!(governor.in_flight(AdmissionKind::PreAuthIdle), 0);
            assert_eq!(governor.in_flight(AdmissionKind::Connection), 0);
        })
        .await
        .expect("idle connections must yield promptly under pressure");
    }
}
