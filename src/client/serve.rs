//! Client accept loops for loopback SOCKS5 and HTTP CONNECT.

use std::{io, sync::Arc, time::Duration};

use tokio::net::TcpListener;

use crate::{
    config::node::{ClientConfig, InboundProtocol, ListenerConfig, Role, log::LogConfig},
    logging::{ClientFailure, LogEvent, LogWriteError, Logger},
    protocol::reality::{ClientHandshakeError, tls13::TlsApplicationIoError},
};

use super::{
    http_inbound::{self, HttpError},
    line::LineError,
    selection::{LineGroup, LinePool, SelectionPolicy},
    socks5_inbound::{self, Socks5Error},
    vision_io::VisionTunnelError,
};

/// Client runtime failure.
#[derive(Debug)]
pub enum ClientRuntimeError {
    /// The configured sink could not be opened.
    Logging(LogWriteError),
    /// Configuration could not compile a LINE.
    Line(LineError),
    /// Listener bind failed.
    Bind {
        /// Address the listener tried to bind.
        address: std::net::SocketAddr,
        /// Operating-system failure.
        source: io::Error,
    },
    /// Accept failed.
    Accept(io::Error),
}

impl std::fmt::Display for ClientRuntimeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Logging(source) => write!(f, "failed to initialize client logging: {source}"),
            Self::Line(source) => source.fmt(f),
            Self::Bind { address, source } => {
                write!(f, "failed to bind client listener {address}: {source}")
            }
            Self::Accept(source) => write!(f, "client listener accept failed: {source}"),
        }
    }
}

impl std::error::Error for ClientRuntimeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Logging(e) => Some(e),
            Self::Line(e) => Some(e),
            Self::Bind { source, .. } => Some(source),
            Self::Accept(e) => Some(e),
        }
    }
}

/// Runs the client until the process is cancelled.
pub async fn run_client(config: &ClientConfig) -> Result<(), ClientRuntimeError> {
    let policy = selection_policy(config);
    let pool = if let Some(groups) = &config.line_groups {
        LinePool::from_groups(&config.lines, groups, policy)
    } else {
        LinePool::from_lines(&config.lines, policy)
    }
    .map_err(ClientRuntimeError::Line)?;
    let pool = Arc::new(pool);

    if config.listeners.is_empty() {
        return Err(ClientRuntimeError::Line(LineError::Config("listeners")));
    }

    let logger = Logger::new(config.log.as_ref().unwrap_or(&LogConfig::default()))
        .map_err(ClientRuntimeError::Logging)?
        .with_role(Role::Client);
    let mut joins = tokio::task::JoinSet::new();
    for listener_cfg in &config.listeners {
        let group = pool
            .group(listener_cfg.line_group.as_deref())
            .map_err(ClientRuntimeError::Line)?;
        let (listener, bound) = open_listener(listener_cfg).await?;
        let protocol = listener_cfg.protocol.unwrap_or(InboundProtocol::Socks5);
        let context = Arc::new(ListenerContext {
            bound,
            protocol,
            group,
            logger: logger.clone(),
        });
        joins.spawn(accept_loop(listener, context));
    }

    match joins.join_next().await.expect("at least one listener") {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(error),
        Err(join) => Err(ClientRuntimeError::Accept(io::Error::other(
            join.to_string(),
        ))),
    }
}

fn selection_policy(config: &ClientConfig) -> SelectionPolicy {
    let mut policy = SelectionPolicy::default();
    if let Some(selection) = &config.selection {
        if let Some(ms) = selection.hedge_ms {
            policy.hedge = Duration::from_millis(ms);
        }
        if let Some(ms) = selection.timeout_ms {
            policy.timeout = Duration::from_millis(ms);
        }
    }
    policy
}

async fn open_listener(
    listener_cfg: &ListenerConfig,
) -> Result<(TcpListener, std::net::SocketAddr), ClientRuntimeError> {
    let bind = std::net::SocketAddr::new(
        std::net::IpAddr::V4(listener_cfg.ipv4_address()),
        listener_cfg.port,
    );
    let bind = if bind.ip().is_unspecified() {
        std::net::SocketAddr::from(([127, 0, 0, 1], listener_cfg.port))
    } else {
        bind
    };
    let bind_error = |source| ClientRuntimeError::Bind {
        address: bind,
        source,
    };
    let listener = TcpListener::bind(bind).await.map_err(bind_error)?;
    let bound = listener.local_addr().map_err(bind_error)?;
    Ok((listener, bound))
}

// Share one listener context with its tasks so logging needs no additional
// per-connection allocation or reference count on the success path.
struct ListenerContext {
    bound: std::net::SocketAddr,
    protocol: InboundProtocol,
    group: Arc<LineGroup>,
    logger: Logger,
}

impl ListenerContext {
    fn failure(&self, cause: ClientFailure, errno: Option<i32>) {
        let _ = self.logger.emit(&LogEvent::ClientFailure {
            protocol: self.protocol.as_str(),
            address: self.bound,
            cause,
            errno,
        });
    }

    fn line_failure(&self, error: &LineError) {
        match error {
            LineError::Config(_) => self.failure(ClientFailure::LineConfiguration, None),
            LineError::Selection(_) => self.failure(ClientFailure::LineSelection, None),
            LineError::Dial(e) => self.failure(ClientFailure::LineDial, e.raw_os_error()),
            LineError::Handshake(ClientHandshakeError::Io(e)) => {
                self.failure(ClientFailure::LineHandshake, e.raw_os_error());
            }
            LineError::Handshake(_) => self.failure(ClientFailure::LineHandshake, None),
            LineError::Session(e) => self.failure(ClientFailure::LineSession, tunnel_errno(e)),
        }
    }

    fn relay_failure(&self, error: &VisionTunnelError) {
        if !matches!(
            error,
            VisionTunnelError::Closed
                | VisionTunnelError::Tls(TlsApplicationIoError::PeerAlert { description: 0, .. })
        ) {
            self.failure(ClientFailure::Relay, tunnel_errno(error));
        }
    }

    fn local_failure(&self, error: &io::Error) {
        // Readiness probes may open and immediately close the local listener.
        if error.kind() != io::ErrorKind::UnexpectedEof {
            self.failure(ClientFailure::LocalIo, error.raw_os_error());
        }
    }
}

fn tunnel_errno(error: &VisionTunnelError) -> Option<i32> {
    match error {
        VisionTunnelError::Io(e) | VisionTunnelError::Tls(TlsApplicationIoError::Io(e)) => {
            e.raw_os_error()
        }
        _ => None,
    }
}

async fn accept_loop(
    listener: TcpListener,
    context: Arc<ListenerContext>,
) -> Result<(), ClientRuntimeError> {
    let _ = context.logger.emit(&LogEvent::ClientListening {
        protocol: context.protocol.as_str(),
        address: context.bound,
        line_group: context.group.name().to_owned(),
    });
    let mut connections = crate::runtime::connection::ConnectionTasks::new();
    loop {
        let accepted = tokio::select! {
            biased;
            _ = connections.join_next(), if !connections.is_empty() => continue,
            accepted = listener.accept() => accepted,
        };
        let (stream, peer) = accepted.map_err(ClientRuntimeError::Accept)?;
        if let Err(error) = crate::transport::TcpAcceptor::configure_accepted(&stream) {
            context.local_failure(&error);
            continue;
        }
        let context = Arc::clone(&context);
        connections.spawn(async move {
            match context.protocol {
                InboundProtocol::Socks5 => {
                    match socks5_inbound::handle_connection(stream, context.bound, &context.group)
                        .await
                    {
                        Ok(()) => {}
                        Err(Socks5Error::Line(e)) => context.line_failure(&e),
                        Err(Socks5Error::Io(e)) => context.local_failure(&e),
                        Err(Socks5Error::Relay(e)) => context.relay_failure(&e),
                        Err(Socks5Error::Protocol(_) | Socks5Error::Encode(_)) => {
                            context.failure(ClientFailure::LocalProtocol, None);
                        }
                    }
                }
                InboundProtocol::Http => {
                    match http_inbound::handle_connection(stream, &context.group).await {
                        Ok(()) => {}
                        Err(HttpError::Line(e)) => context.line_failure(&e),
                        Err(HttpError::Io(e)) => context.local_failure(&e),
                        Err(HttpError::Relay(e)) => context.relay_failure(&e),
                        Err(HttpError::Protocol { .. }) => {
                            context.failure(ClientFailure::LocalProtocol, None)
                        }
                    }
                }
            }
            crate::runtime::connection::ConnectionTaskResult::new(peer, Ok(()))
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn test_line(port: u16) -> crate::config::node::LineConfig {
        serde_json::from_value(serde_json::json!({
            "address": "127.0.0.1", "port": port,
            "id": "11111111-1111-4111-8111-111111111111",
            "publicKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "shortId": "0102030405060708", "serverName": "www.example.com"
        }))
        .unwrap()
    }

    async fn pending_socks_request() -> (
        tokio::task::JoinHandle<Result<(), ClientRuntimeError>>,
        tokio::net::TcpStream,
    ) {
        let group = LinePool::from_lines(&[test_line(1)], SelectionPolicy::default())
            .unwrap()
            .group(None)
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bound = listener.local_addr().unwrap();
        let task = tokio::spawn(accept_loop(
            listener,
            Arc::new(ListenerContext {
                bound,
                protocol: InboundProtocol::Socks5,
                group,
                logger: Logger::new(&LogConfig::default()).unwrap(),
            }),
        ));
        let mut peer = tokio::net::TcpStream::connect(bound).await.unwrap();
        peer.write_all(&[5, 1, 0]).await.unwrap();
        let mut reply = [0; 2];
        tokio::time::timeout(Duration::from_secs(3), peer.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, [5, 0]);
        (task, peer)
    }

    #[tokio::test]
    async fn client_logs_listener_and_line_failure_without_request_or_credentials() {
        // Reserve a non-listening port so the dial deterministically fails.
        let reserved = tokio::net::TcpSocket::new_v4().unwrap();
        reserved.bind(([127, 0, 0, 1], 0).into()).unwrap();
        let line = test_line(reserved.local_addr().unwrap().port());
        let directory = std::env::temp_dir().join(format!("rr-client-log-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("events.log");
        let config: ClientConfig = serde_json::from_value(serde_json::json!({
            "role": "client",
            "listeners": [{"port":0,"protocol":"http"},{"port":0,"protocol":"socks5"}],
            "lines": [line],
            "log": {"output":"file","file":{"path":path}}
        }))
        .unwrap();
        let task = tokio::spawn(async move { run_client(&config).await });
        tokio::time::timeout(Duration::from_secs(5), async {
            let listeners = loop {
                let contents = std::fs::read_to_string(&path).unwrap_or_default();
                if contents.lines().count() == 2 {
                    break contents;
                }
                assert!(!task.is_finished());
                tokio::task::yield_now().await;
            };
            for record in listeners.lines() {
                let event: serde_json::Value = serde_json::from_str(record).unwrap();
                assert_eq!(event["event"], "client_listening");
                assert_eq!(event["line_group"], "default");
                let address = event["address"].as_str().unwrap();
                // An empty readiness probe should not appear as a failed LINE.
                drop(tokio::net::TcpStream::connect(address).await.unwrap());
                let mut peer = tokio::net::TcpStream::connect(address).await.unwrap();
                let http = event["protocol"] == "http";
                if http {
                    peer.write_all(
                        b"CONNECT private.test:443 HTTP/1.1\r\nX-Test: private-header\r\n\r\n",
                    )
                    .await
                    .unwrap();
                } else {
                    assert_eq!(event["protocol"], "socks5");
                    peer.write_all(&[5, 1, 0, 5, 1, 0, 1, 192, 0, 2, 11, 1, 187])
                        .await
                        .unwrap();
                }
                let mut reply = Vec::new();
                peer.read_to_end(&mut reply).await.unwrap();
                if http {
                    assert!(reply.starts_with(b"HTTP/1.1 502"));
                } else {
                    assert!(reply.starts_with(&[5, 0, 5, 5]));
                }
            }
        })
        .await
        .unwrap();
        task.abort();
        let _ = task.await;
        let contents = std::fs::read_to_string(&path).unwrap();
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(directory).unwrap();
        for private in [
            line.id.as_str(),
            &line.public_key,
            &line.short_id,
            &line.server_name,
            "private.test",
            "private-header",
            "192.0.2.11",
        ] {
            assert!(!contents.contains(private));
        }
        let records: Vec<serde_json::Value> = contents
            .lines()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect();
        assert_eq!(records.len(), 4);
        for (listener, failure) in records[..2].iter().zip(&records[2..]) {
            assert_eq!(failure["event"], "client_failure");
            assert_eq!(failure["protocol"], listener["protocol"]);
            assert_eq!(failure["address"], listener["address"]);
            assert_eq!(failure["level"], "warn");
            assert_eq!(failure["cause"], "line_dial");
            assert!(failure["errno"].is_number());
        }
    }

    async fn assert_closed(peer: &mut tokio::net::TcpStream) {
        let mut byte = [0];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(3), peer.read(&mut byte))
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn cancelling_listener_closes_its_pending_connections() {
        let (task, mut peer) = pending_socks_request().await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_closed(&mut peer).await;
    }

    #[tokio::test]
    async fn socks_command_stall_is_bounded_after_method_negotiation() {
        let (task, mut peer) = pending_socks_request().await;
        tokio::time::pause();
        tokio::time::advance(super::super::REQUEST_BUDGET).await;
        tokio::time::resume();
        assert_closed(&mut peer).await;
        assert!(
            !task.is_finished(),
            "one stalled peer must not stop the listener"
        );
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }

    #[tokio::test]
    async fn listener_bind_failure_names_the_address_and_cause() {
        let held = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = held.local_addr().unwrap();
        let listener_cfg: ListenerConfig = serde_json::from_value(serde_json::json!({
            "port": address.port(), "ipv4": "127.0.0.1"
        }))
        .unwrap();
        let error = open_listener(&listener_cfg).await.unwrap_err();
        assert!(
            matches!(&error, ClientRuntimeError::Bind { address: bound, source }
                if *bound == address && source.kind() == io::ErrorKind::AddrInUse),
            "{error:?}"
        );
        let rendered = crate::cli::CliError::Client(error).to_string();
        assert!(
            rendered.starts_with(&format!("failed to bind client listener {address}: ")),
            "{rendered}"
        );
    }
}
