//! The async UDP socket and its pollers outlive the public Quinn endpoint
//! while connection drivers drain. Keep the descriptor charged until then.

use std::{
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use quinn::{
    AsyncUdpSocket, Endpoint, Runtime, TokioRuntime, UdpPoller,
    udp::{RecvMeta, Transmit},
};

use crate::transport::FdPermit;

#[derive(Debug)]
struct AccountedSocket {
    socket: Arc<dyn AsyncUdpSocket>,
    _permit: FdPermit,
}

#[derive(Debug)]
struct AccountedPoller {
    poller: Pin<Box<dyn UdpPoller>>,
    _owner: Arc<AccountedSocket>,
}

impl UdpPoller for AccountedPoller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poller.as_mut().poll_writable(cx)
    }
}

impl AsyncUdpSocket for AccountedSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(AccountedPoller {
            poller: self.socket.clone().create_io_poller(),
            _owner: self,
        })
    }
    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.socket.try_send(transmit)
    }
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.socket.poll_recv(cx, bufs, meta)
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
    fn max_transmit_segments(&self) -> usize {
        self.socket.max_transmit_segments()
    }
    fn max_receive_segments(&self) -> usize {
        self.socket.max_receive_segments()
    }
    fn may_fragment(&self) -> bool {
        self.socket.may_fragment()
    }
}

pub(super) fn endpoint(
    addr: SocketAddr,
    server: Option<quinn::ServerConfig>,
    permit: FdPermit,
) -> io::Result<Endpoint> {
    let fd = rr_linux::udp::bind_listener(addr)?;
    if server.is_none() {
        // LINE receives bursts from a shared download window. A small
        // kernel queue can drop them before Quinn gets a chance to poll.
        // Tuning is optional, including on hosts that deny setsockopt.
        let _ = rr_linux::udp::request_receive_queue(&fd, super::WINDOW_BYTES as usize);
    }
    let socket = TokioRuntime.wrap_udp_socket(fd.into())?;
    let socket = Arc::new(AccountedSocket {
        socket,
        _permit: permit,
    });
    Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        server,
        socket,
        Arc::new(TokioRuntime),
    )
}
