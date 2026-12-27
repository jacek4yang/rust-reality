use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
};

use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;

use crate::{
    config::{NodeConfig, ValidatedConfig, node::fixture},
    protocol::vless::{Address, Destination},
    server::production::{
        ProductionServer, RuntimeUpdateError,
        fixture::{cold_variant, entry_config, unused_loopback_port},
        snapshot::ConnectionHandler,
    },
};

#[test]
fn rejected_hot_update_keeps_last_good_runtime() {
    let config = entry_config(8443);
    let server = ProductionServer::from_config(config.clone()).expect("server must compile");
    let previous = server.runtime.load();
    let replacement = entry_config(9443).into_node();

    assert!(matches!(
        server.runtime.publish(replacement),
        Err(RuntimeUpdateError::ListenerTopologyChanged)
    ));
    assert!(Arc::ptr_eq(&previous, &server.runtime.load()));
}

#[test]
fn replay_retention_changes_keep_the_previous_generation_and_require_restart() {
    let reserved = unused_loopback_port();
    let base = rotation_config(reserved.port(), ROTATION_PSK_A, ROTATION_SECRET_A, &[], &[]);
    let server = ProductionServer::from_config(base.clone()).expect("landing must compile");
    let previous = server.runtime.load();
    server
        .runtime
        .publish(base.clone().into_node())
        .expect("unchanged config must reload");
    let mut replacement = base.into_node();
    let NodeConfig::Landing(landing) = &mut replacement else {
        panic!("landing fixture");
    };
    let crate::config::node::landing::LandingProtocol::Handoff(settings) = &mut landing.landing
    else {
        panic!("handoff fixture");
    };
    settings.nonce_retention_seconds = Some(120);
    let last_good = server.runtime.load();
    assert!(matches!(
        server.runtime.publish(replacement),
        Err(RuntimeUpdateError::ReplayPolicyChanged)
    ));
    assert!(Arc::ptr_eq(&last_good, &server.runtime.load()));
    assert!(
        !Arc::ptr_eq(&previous, &last_good),
        "the unchanged reload published normally"
    );
}

#[test]
fn changing_the_effective_handoff_udp_port_requires_restart() {
    let base = rotation_config(7443, ROTATION_PSK_A, ROTATION_SECRET_A, &[], &[]);
    let server = ProductionServer::from_config(base.clone()).expect("landing must compile");
    let with_port = |port| {
        let mut node = base.clone().into_node();
        let NodeConfig::Landing(landing) = &mut node else {
            panic!("landing fixture")
        };
        let crate::config::node::landing::LandingProtocol::Handoff(settings) = &mut landing.landing
        else {
            panic!("handoff fixture")
        };
        settings.udp_port = Some(port);
        node
    };
    server
        .runtime
        .publish(with_port(7443))
        .expect("explicit default leaves the bound socket unchanged");
    let previous = server.runtime.load();
    assert!(matches!(
        server.runtime.publish(with_port(7444)),
        Err(RuntimeUpdateError::ListenerTopologyChanged)
    ));
    assert!(Arc::ptr_eq(&previous, &server.runtime.load()));
}

#[test]
fn quic_endpoint_and_identity_are_cold_but_stream_keys_remain_hot() {
    let initial = quic_config(Some(8443), ROTATION_PSK_A, &[]);
    let server = ProductionServer::from_config(initial).expect("landing must compile");
    server
        .runtime
        .publish(quic_config(Some(8443), ROTATION_PSK_A, &[ROTATION_PSK_B]).into_node())
        .expect("previous PSKs only affect stream authentication");
    let last_good = server.runtime.load();
    for candidate in [
        quic_config(None, ROTATION_PSK_A, &[]),
        quic_config(Some(9443), ROTATION_PSK_A, &[]),
        quic_config(Some(8443), ROTATION_PSK_B, &[ROTATION_PSK_A]),
    ] {
        assert!(matches!(
            server.runtime.publish(candidate.into_node()),
            Err(RuntimeUpdateError::QuicListenerChanged)
        ));
        assert!(Arc::ptr_eq(&last_good, &server.runtime.load()));
    }
}

#[test]
fn listener_topology_and_dial_policy_changes_require_restart() {
    let config = entry_config(8443);
    let server = ProductionServer::from_config(config.clone()).expect("server must compile");

    // A family change expands to different sockets, so the topology moves.
    let listener_change = fixture::validated(&fixture::entry_without_routing(
        r#""listeners": [{ "port": 8443 }],
  "routing": { "default": "direct" }"#,
    ))
    .into_node();
    assert!(matches!(
        server.runtime.publish(listener_change),
        Err(RuntimeUpdateError::ListenerTopologyChanged)
    ));

    assert!(matches!(
        server.runtime.publish(cold_variant(8443)),
        Err(RuntimeUpdateError::NetworkDialPolicyChanged)
    ));

    let dns_change = fixture::validated(&fixture::entry_without_routing(
        r#""listeners": [{ "port": 8443, "ip": "ipv4Only", "ipv4": "127.0.0.1" }],
  "routing": { "default": "direct" },
  "dns": { "timeoutMs": 6000 }"#,
    ))
    .into_node();
    assert!(matches!(
        server.runtime.publish(dns_change),
        Err(RuntimeUpdateError::DnsPolicyChanged)
    ));
}

const ROTATION_PSK_A: [u8; 32] = [0x5a; 32];
const ROTATION_PSK_B: [u8; 32] = [0x5b; 32];
const ROTATION_SECRET_A: [u8; 32] = [0x77; 32];
const ROTATION_SECRET_B: [u8; 32] = [0x78; 32];

/// A Handoff landing node with an explicit rotation window.
///
/// This is a landing node on its own: entry and landing are separate
/// roles, so a rotation test configures the node that holds the keys.
fn rotation_config(
    port: u16,
    active_psk: [u8; 32],
    active_secret: [u8; 32],
    previous_psks: &[[u8; 32]],
    previous_secrets: &[[u8; 32]],
) -> ValidatedConfig {
    let encode = |bytes: &[u8; 32]| BASE64_URL_SAFE_NO_PAD.encode(bytes);
    let list = |keys: &[[u8; 32]]| {
        if keys.is_empty() {
            String::new()
        } else {
            let values: Vec<String> = keys
                .iter()
                .map(|key| format!("\"{}\"", encode(key)))
                .collect();
            format!("[{}]", values.join(","))
        }
    };
    let previous_psk_field = if previous_psks.is_empty() {
        String::new()
    } else {
        format!(r#","previousPsks":{}"#, list(previous_psks))
    };
    let previous_secret_field = if previous_secrets.is_empty() {
        String::new()
    } else {
        format!(r#","previousPrivateKeys":{}"#, list(previous_secrets))
    };
    fixture::validated(&format!(
        r#"{{
  "role": "landing",
  "listeners": [{{ "port": {port}, "ip": "ipv4Only", "ipv4": "127.0.0.1" }}],
  "landing": {{ "protocol": "handoff",
                "psk": "{}",
                "privateKey": "{}",
                "authenticationTimeoutMs": 1000,
                "connectTimeoutMs": 1000{previous_psk_field}{previous_secret_field} }}
}}"#,
        encode(&active_psk),
        encode(&active_secret)
    ))
}

fn quic_config(quic_port: Option<u16>, psk: [u8; 32], previous: &[[u8; 32]]) -> ValidatedConfig {
    let mut node = rotation_config(7443, psk, ROTATION_SECRET_A, previous, &[]).into_node();
    let NodeConfig::Landing(landing) = &mut node else {
        panic!("landing fixture")
    };
    let crate::config::node::landing::LandingProtocol::Handoff(settings) = &mut landing.landing
    else {
        panic!("handoff fixture")
    };
    settings.quic_port = quic_port;
    crate::config::semantics::validate(node).expect("valid QUIC fixture")
}

/// Rotates only the landing's key material, keeping the listener topology
/// — and therefore hot reload compatibility — intact.
fn rotated_config(
    base: &ValidatedConfig,
    active_psk: [u8; 32],
    active_secret: [u8; 32],
    previous_psks: &[[u8; 32]],
    previous_secrets: &[[u8; 32]],
) -> NodeConfig {
    rotation_config(
        base.node().listeners()[0].port,
        active_psk,
        active_secret,
        previous_psks,
        previous_secrets,
    )
    .into_node()
}

fn handoff_handler(
    server: &ProductionServer,
    address: &SocketAddr,
) -> crate::server::handoff::HandoffLandingHandler {
    let snapshot = server.runtime.load();
    let ConnectionHandler::Handoff(handler) = &snapshot
        .connections
        .get(address)
        .expect("the handoff listener must exist")
        .handler
    else {
        panic!("the listener must be a handoff landing");
    };
    handler.clone()
}

/// Seals a fresh transfer (fresh nonce) toward the discard port: when the
/// landing authenticates it, the dial fails — proving every
/// authentication step passed without standing up a destination.
fn rotation_message(psk: [u8; 32], landing_secret: [u8; 32]) -> Vec<u8> {
    rotation_message_to(psk, landing_secret, 9)
}

fn rotation_message_to(psk: [u8; 32], landing_secret: [u8; 32], port: u16) -> Vec<u8> {
    use crate::protocol::{
        handoff::{
            ContinuationState, HandoffPolicySnapshot, HandoffPsk, SessionKind, seal_transfer,
        },
        reality::tls13::{CipherSuite, TrafficSecret},
    };
    let landing_public = crate::crypto::StaticX25519Key::new(&landing_secret).public_key();
    let suite = CipherSuite::ChaCha20Poly1305Sha256;
    let destination = Destination::new(Address::Ipv4(Ipv4Addr::LOCALHOST), port);
    let state = ContinuationState::new(
        suite,
        TrafficSecret::from_bytes(suite.hash(), &[0x11; 32]).expect("client secret"),
        1,
        TrafficSecret::from_bytes(suite.hash(), &[0x12; 32]).expect("server secret"),
        0,
        false,
        SessionKind::Tcp,
        [0x33; 16],
        "public-reality",
        destination.clone(),
        Vec::new(),
        Vec::new(),
        HandoffPolicySnapshot::tcp_placeholder(destination),
    )
    .expect("test state must be valid");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("test clock must be valid")
        .as_secs();
    let mut message = Vec::new();
    seal_transfer(
        &state,
        &HandoffPsk::new(psk),
        &landing_public,
        [0x44; 32],
        now,
        &mut message,
    )
    .expect("test state must seal");
    message
}

#[tokio::test]
async fn a_reused_quic_connection_admits_each_stream_against_the_current_landing() {
    use crate::{
        protocol::handoff::HandoffError,
        runtime::AdmissionKind,
        server::{
            handoff::{HandoffLandingError, quic::test_dial},
            production::{ProductionServerError, quic},
        },
    };
    use tokio::time::{Duration, timeout};

    let udp = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let xudp = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let local = udp.local_addr().unwrap();
    let tcp_a = unused_loopback_port();
    let tcp_b = unused_loopback_port();
    let a = tcp_a.port();
    let b = tcp_b.port();
    let config = |first, second, secret: [u8; 32]| {
        fixture::validated(&format!(
            r#"{{
              "role":"landing",
              "listeners":[
                {{"port":{first},"ip":"ipv4Only","ipv4":"127.0.0.1"}},
                {{"port":{second},"ip":"ipv4Only","ipv4":"127.0.0.1"}}
              ],
              "landing":{{"protocol":"handoff","psk":"{}","privateKey":"{}","quicPort":{},"udpPort":{}}}
            }}"#,
            BASE64_URL_SAFE_NO_PAD.encode(ROTATION_PSK_A),
            BASE64_URL_SAFE_NO_PAD.encode(secret),
            local.port(),
            xudp.local_addr().unwrap().port()
        ))
    };
    let base = config(a, b, ROTATION_SECRET_A);
    let rotated = config(b, a, ROTATION_SECRET_B);
    let addresses = [a, b].map(|port| SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
    let server = ProductionServer::from_config(base).unwrap();
    let runtime = Arc::clone(&server.runtime);
    assert!(matches!(
        quic::bind(&runtime.load(), &runtime, addresses.iter().copied()),
        Err(ProductionServerError::Bind { address, .. }) if address == local
    ));
    assert_eq!(
        runtime.fd_budget.in_use(),
        0,
        "failed bind must refund the FD"
    );
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = target.local_addr().unwrap().port();
    let governor = &runtime.authorities.governor;

    drop((udp, xudp, tcp_a, tcp_b));
    timeout(
        Duration::from_secs(5),
        server.run_until(async {
            let client = test_dial(local, &ROTATION_PSK_A).await;
            // The carrier uses one connection permit. Exhaustion resets just the
            // new stream, leaving the established carrier usable.
            governor.set_ceiling(AdmissionKind::Connection, 1);
            let (mut tx, mut rx) = client.open_bi().await.unwrap();
            tx.write_all(b"x").await.unwrap();
            assert!(matches!(
                rx.read(&mut [0]).await,
                Err(quinn::ReadError::Reset(_))
            ));
            governor.set_ceiling(AdmissionKind::Connection, 3);

            let message = rotation_message_to(ROTATION_PSK_A, ROTATION_SECRET_A, port);
            let (mut first, _response) = client.open_bi().await.unwrap();
            first.write_all(&message).await.unwrap();
            let _old = target.accept().await.unwrap();
            assert_eq!(governor.in_flight(AdmissionKind::Connection), 2);

            // The QUIC socket is associated with the first TCP listener. A
            // transfer replayed on the second TCP listener must still be spent.
            let handler = {
                let snapshot = runtime.load();
                let ConnectionHandler::Handoff(handler) =
                    &snapshot.connections[&addresses[1]].handler
                else {
                    panic!("Handoff listener")
                };
                handler.clone()
            };
            assert!(matches!(
                deliver(&handler, &message).await,
                HandoffLandingError::Protocol(HandoffError::Replay)
            ));

            // Reordering the TCP listeners does not change the shared endpoints
            // or replay cache. Only the new stream should use the new private key.
            runtime.publish(rotated.into_node()).unwrap();
            let (mut second, _response) = client.open_bi().await.unwrap();
            let message = rotation_message_to(ROTATION_PSK_A, ROTATION_SECRET_B, port);
            second.write_all(&message).await.unwrap();
            let _new = target.accept().await.unwrap();
            assert_eq!(governor.in_flight(AdmissionKind::Connection), 3);
            client.close(0u32.into(), b"test finished");
            Ok(())
        }),
    )
    .await
    .expect("QUIC listener, stream rotation and shutdown must be bounded")
    .unwrap();
    assert_eq!(governor.in_flight(AdmissionKind::Connection), 0);
}

async fn deliver(
    handler: &crate::server::handoff::HandoffLandingHandler,
    message: &[u8],
) -> crate::server::handoff::HandoffLandingError {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("peer listener must bind");
    let address = listener.local_addr().expect("peer address must exist");
    let mut peer = tokio::net::TcpStream::connect(address)
        .await
        .expect("peer must connect");
    let (stream, _) = listener.accept().await.expect("listener must accept");
    peer.write_all(message).await.expect("message must write");
    let result = handler.handle(stream).await;
    drop(peer);
    result.expect_err("a rejected transfer must never relay")
}

#[tokio::test(flavor = "current_thread")]
async fn handoff_reload_rotates_keys_without_dropping_in_window_transfers() {
    use crate::protocol::handoff::HandoffError;
    use crate::server::handoff::HandoffLandingError;

    let reserved = unused_loopback_port();
    let port = reserved.port();
    let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let base = rotation_config(port, ROTATION_PSK_A, ROTATION_SECRET_A, &[], &[]);
    let server = ProductionServer::from_config(base.clone()).expect("generation 0 must compile");

    // Generation 0: only the original pair is accepted.
    let handler = handoff_handler(&server, &address);
    assert!(
        matches!(
            deliver(
                &handler,
                &rotation_message(ROTATION_PSK_A, ROTATION_SECRET_A)
            )
            .await,
            HandoffLandingError::Destination(_)
        ),
        "the active pair must authenticate before rotation"
    );
    assert!(
        matches!(
            deliver(
                &handler,
                &rotation_message(ROTATION_PSK_B, ROTATION_SECRET_B)
            )
            .await,
            HandoffLandingError::Protocol(HandoffError::Authentication)
        ),
        "the next pair must fail before the window opens"
    );

    // Reload: the new pair becomes active, the retired pair stays
    // accepted inside the bounded window. The listener address and the
    // replay cache carry over untouched.
    server
        .runtime
        .publish(rotated_config(
            &base,
            ROTATION_PSK_B,
            ROTATION_SECRET_B,
            &[ROTATION_PSK_A],
            &[ROTATION_SECRET_A],
        ))
        .expect("a key rotation must be hot-compatible");
    let handler = handoff_handler(&server, &address);
    assert!(
        matches!(
            deliver(
                &handler,
                &rotation_message(ROTATION_PSK_B, ROTATION_SECRET_B)
            )
            .await,
            HandoffLandingError::Destination(_)
        ),
        "senders already on the new pair must land"
    );
    let old_pair_message = rotation_message(ROTATION_PSK_A, ROTATION_SECRET_A);
    assert!(
        matches!(
            deliver(&handler, &old_pair_message).await,
            HandoffLandingError::Destination(_)
        ),
        "senders still on the retired pair must land during the window"
    );
    assert!(
        matches!(
            deliver(&handler, &old_pair_message).await,
            HandoffLandingError::Protocol(HandoffError::Replay)
        ),
        "the retained replay cache must reject a redelivery across the reload"
    );

    // Reload again: the retired keys are dropped and the window closes.
    server
        .runtime
        .publish(rotated_config(
            &base,
            ROTATION_PSK_B,
            ROTATION_SECRET_B,
            &[],
            &[],
        ))
        .expect("dropping retired keys must be hot-compatible");
    let handler = handoff_handler(&server, &address);
    assert!(
        matches!(
            deliver(
                &handler,
                &rotation_message(ROTATION_PSK_A, ROTATION_SECRET_A)
            )
            .await,
            HandoffLandingError::Protocol(HandoffError::Authentication)
        ),
        "the retired pair must fail closed once dropped"
    );
    assert!(
        matches!(
            deliver(
                &handler,
                &rotation_message(ROTATION_PSK_B, ROTATION_SECRET_B)
            )
            .await,
            HandoffLandingError::Destination(_)
        ),
        "the active pair must keep landing after the window closes"
    );
}

#[test]
fn a_pinned_limit_change_requires_restart() {
    // Admission ceilings, the direct-dial barrier, and the warm pools are
    // sized once, before the first listener binds. Everything they derive
    // from is therefore cold — and since one channel now carries every
    // pin, one comparison covers all of them.
    let pinned = |port: u16, connections: u32| {
        fixture::validated(&fixture::entry_without_routing(&format!(
            r#""listeners": [{{ "port": {port}, "ip": "ipv4Only", "ipv4": "127.0.0.1" }}],
  "routing": {{ "default": "direct" }},
  "runtime": {{ "limits": {{ "maxConnections": {connections} }} }}"#
        )))
    };
    let server = ProductionServer::from_config(pinned(8443, 4_096)).expect("server must compile");
    let previous = server.runtime.load();

    assert!(matches!(
        server.runtime.publish(pinned(8443, 8_192).into_node()),
        Err(RuntimeUpdateError::ResourceModeChanged)
    ));
    assert!(Arc::ptr_eq(&previous, &server.runtime.load()));
}

#[test]
fn profile_change_requires_restart() {
    let posture = |port: u16, profile: &str| {
        fixture::validated(&fixture::entry_without_routing(&format!(
            r#""listeners": [{{ "port": {port}, "ip": "ipv4Only", "ipv4": "127.0.0.1" }}],
  "routing": {{ "default": "direct" }},
  "runtime": {{ "profile": "{profile}" }}"#
        )))
    };
    let server =
        ProductionServer::from_config(posture(8443, "shared")).expect("server must compile");
    let previous = server.runtime.load();

    assert!(matches!(
        server
            .runtime
            .publish(posture(8443, "dedicated").into_node()),
        Err(RuntimeUpdateError::ResourceModeChanged)
    ));
    assert!(Arc::ptr_eq(&previous, &server.runtime.load()));
}

#[test]
fn tuning_mode_drift_requires_restart() {
    let tuned = |port: u16, tuning: Option<&str>| {
        let section = tuning.map_or(String::new(), |mode| {
            format!(r#","runtime": {{ "tuning": "{mode}", "statusFile": "/run/rr.json" }}"#)
        });
        fixture::validated(&fixture::entry_without_routing(&format!(
            r#""listeners": [{{ "port": {port}, "ip": "ipv4Only", "ipv4": "127.0.0.1" }}],
  "routing": {{ "default": "direct" }}{section}"#
        )))
    };
    let server =
        ProductionServer::from_config(tuned(8443, Some("adaptive"))).expect("server must compile");
    let previous = server.runtime.load();

    // An omitted tuning mode resolves to `startup`, which builds no
    // controller: the two produce different runtimes, so a reload rejects.
    assert!(matches!(
        server.runtime.publish(tuned(8443, None).into_node()),
        Err(RuntimeUpdateError::ResourceModeChanged)
    ));
    assert!(Arc::ptr_eq(&previous, &server.runtime.load()));
}

#[test]
fn status_file_drift_requires_restart() {
    let with_status = |path: &str| {
        fixture::validated(&fixture::entry_without_routing(&format!(
            r#""listeners": [{{ "port": 8443, "ip": "ipv4Only", "ipv4": "127.0.0.1" }}],
  "routing": {{ "default": "direct" }},
  "runtime": {{ "tuning": "adaptive", "statusFile": "{path}" }}"#
        )))
    };
    let server = ProductionServer::from_config(with_status("/tmp/rust-reality-a.json"))
        .expect("server must compile");
    let previous = server.runtime.load();
    let replacement = with_status("/tmp/rust-reality-b.json").into_node();

    assert!(matches!(
        server.runtime.publish(replacement),
        Err(RuntimeUpdateError::ResourceModeChanged)
    ));
    assert!(Arc::ptr_eq(&previous, &server.runtime.load()));
}

#[test]
fn an_unchanged_startup_tuned_config_reloads_cleanly() {
    let config = entry_config(8443);
    let server = ProductionServer::from_config(config.clone()).expect("server must compile");
    assert!(server.runtime.policy.governor.max_connections > 0);
    server
        .runtime
        .publish(entry_config(8443).into_node())
        .expect("the same startup-tuned configuration must reload");
}
