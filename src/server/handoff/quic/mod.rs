//! Optional, mutually authenticated QUIC transport for Handoff TCP only.
//! A bidirectional stream carries one ordinary HND1 and then the original
//! client byte stream. No transfer bytes are used for transport selection.

mod pool;
mod socket;
mod tls;
pub(super) use pool::Pool;

use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use crate::transport::FdPermit;
use quinn::{Endpoint, TransportConfig, VarInt};

#[derive(Clone, Copy)]
pub(super) struct Transfer {
    pub(super) quic: bool,
    pub(super) elapsed: Duration,
    pub(super) uplink: u64,
    pub(super) downlink: u64,
}

impl Transfer {
    fn bulk(self) -> bool {
        self.uplink.max(self.downlink) >= 128 * 1024
    }

    fn comparable_to(self, prior: Self) -> bool {
        let bytes = self.uplink.max(self.downlink);
        let reference = prior.uplink.max(prior.downlink);
        (self.downlink > self.uplink) == (prior.downlink > prior.uplink)
            && bytes.abs_diff(reference) <= reference / 4
    }
}

pub(crate) const WINDOW_BYTES: u64 = 4 * 1024 * 1024;
pub(crate) const STREAMS: u32 = 32;

fn transport(server: bool) -> Arc<TransportConfig> {
    let mut config = TransportConfig::default();
    let mut ack = quinn::AckFrequencyConfig::default();
    ack.reordering_threshold(VarInt::from_u32(32));
    let stream_window = if server {
        WINDOW_BYTES / 2
    } else {
        WINDOW_BYTES * 3 / 4
    };
    let incoming = VarInt::from_u32(if server { STREAMS } else { 0 });
    config
        // A burst can arrive hundreds of packets out of order. Give those
        // packets time to arrive before retransmitting most of a window.
        .packet_threshold(512)
        .time_threshold(1.75)
        .ack_frequency_config(Some(ack))
        // Only LINE opens streams. An empty unidirectional FIN checks
        // delivery before a bidirectional stream can carry a transfer.
        .max_concurrent_uni_streams(incoming)
        .max_concurrent_bidi_streams(incoming)
        .datagram_receive_buffer_size(None)
        .datagram_send_buffer_size(0)
        // LINE can lend one download three quarters of the shared credit.
        // Leave room for other streams even if that reader stops consuming.
        .stream_receive_window(VarInt::from_u32(stream_window as u32))
        .receive_window(VarInt::from_u32(WINDOW_BYTES as u32))
        .send_window(WINDOW_BYTES)
        .congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()))
        .max_idle_timeout(Some(VarInt::from_u32(30_000).into()));
    if !server {
        config.keep_alive_interval(Some(Duration::from_secs(2)));
    }
    Arc::new(config)
}

pub(crate) fn server_endpoint(
    addr: SocketAddr,
    psk: &[u8; 32],
    permit: FdPermit,
) -> io::Result<Endpoint> {
    let mut server = tls::server(psk)?;
    server
        .transport_config(transport(true))
        .migration(false)
        .max_incoming(32)
        .incoming_buffer_size(16 * 1024)
        .incoming_buffer_size_total(256 * 1024);
    socket::endpoint(addr, Some(server), permit)
}

fn client_config(psk: &[u8; 32]) -> io::Result<quinn::ClientConfig> {
    let mut config = tls::client(psk)?;
    config.transport_config(transport(false));
    Ok(config)
}

#[cfg(test)]
pub(crate) async fn test_pair() -> (quinn::Connection, quinn::Connection) {
    let fd = crate::transport::FdBudget::new(8);
    let addr = SocketAddr::from(([127, 0, 0, 1], 0));
    let server = server_endpoint(addr, &[33; 32], fd.try_acquire(1).unwrap()).unwrap();
    let dial = test_dial(server.local_addr().unwrap(), &[33; 32]);
    let (a, b) = tokio::join!(dial, async { server.accept().await.unwrap().await });
    (a, b.unwrap())
}

#[cfg(test)]
pub(crate) async fn test_dial(addr: SocketAddr, psk: &[u8; 32]) -> quinn::Connection {
    let fd = crate::transport::FdBudget::new(8);
    let client = socket::endpoint(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        None,
        fd.try_acquire(1).unwrap(),
    )
    .unwrap();
    client
        .connect_with(client_config(psk).unwrap(), addr, tls::LANDING)
        .unwrap()
        .await
        .unwrap()
}

#[cfg(test)]
mod tests;
