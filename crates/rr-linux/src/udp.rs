//! Linux packet information for wildcard UDP listeners (ADR 0074).

use core::{
    mem::{MaybeUninit, size_of, zeroed},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ptr,
};
use rustix::{
    fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
    io::Errno,
    net::{
        AddressFamily, SocketAddrAny, SocketFlags, SocketType, addr::SocketAddrStorage, ipproto,
        sockopt,
    },
};

/// Request a larger UDP receive queue if the current one is smaller.
/// Linux doubles the requested size for bookkeeping and limits it by
/// the host's unprivileged socket policy. No memory is preallocated.
///
/// # Errors
/// Returns the kernel error if either socket option is unavailable.
pub fn request_receive_queue(fd: impl AsFd, bytes: usize) -> Result<(), Errno> {
    if sockopt::socket_recv_buffer_size(&fd)? < bytes {
        sockopt::set_socket_recv_buffer_size(&fd, bytes / 2)?;
    }
    Ok(())
}

/// Bind an independent nonblocking socket per family, with packet info for wildcards.
///
/// # Errors
/// A failed setup returns the kernel error and closes the socket.
pub fn bind_listener(address: SocketAddr) -> Result<OwnedFd, Errno> {
    let family = if address.is_ipv6() {
        AddressFamily::INET6
    } else {
        AddressFamily::INET
    };
    let fd = rustix::net::socket_with(
        family,
        SocketType::DGRAM,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        Some(ipproto::UDP),
    )?;
    if address.is_ipv6() {
        sockopt::set_ipv6_v6only(&fd, true)?;
    }
    if address.ip().is_unspecified() {
        let (level, option) = if address.is_ipv6() {
            (libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO)
        } else {
            (libc::IPPROTO_IP, libc::IP_PKTINFO)
        };
        let one: libc::c_int = 1;
        // SAFETY: fd is live and both options copy one int synchronously.
        if unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                level,
                option,
                ptr::from_ref(&one).cast(),
                size_of::<libc::c_int>() as _,
            )
        } < 0
        {
            return Err(last_error());
        }
    }
    rustix::net::bind(&fd, &address)?;
    Ok(fd)
}

fn last_error() -> Errno {
    // SAFETY: Linux libc returns a valid pointer to this thread's errno.
    Errno::from_raw_os_error(unsafe { *libc::__errno_location() })
}

#[repr(C)]
union Info {
    v4: libc::in_pktinfo,
    v6: libc::in6_pktinfo,
}

// One packet-info message per socket family. Include trailing space on
// 64-bit musl where the header's natural alignment is only four.
#[repr(C, align(8))]
struct Control {
    header: libc::cmsghdr,
    info: Info,
}

const V4_LEN: usize = size_of::<libc::cmsghdr>() + size_of::<libc::in_pktinfo>();
const V6_LEN: usize = size_of::<libc::cmsghdr>() + size_of::<libc::in6_pktinfo>();
const _: () = {
    // SAFETY: these C macros calculate sizes for fixed ABI types only.
    unsafe {
        assert!(core::mem::offset_of!(Control, info) == libc::CMSG_LEN(0) as usize);
        assert!(V4_LEN == libc::CMSG_LEN(size_of::<libc::in_pktinfo>() as _) as usize);
        assert!(V6_LEN == libc::CMSG_LEN(size_of::<libc::in6_pktinfo>() as _) as usize);
        assert!(
            size_of::<Control>() >= libc::CMSG_SPACE(size_of::<libc::in6_pktinfo>() as _) as usize
        );
    }
};

impl Control {
    fn destination(&self, len: usize) -> Result<IpAddr, Errno> {
        #[allow(
            clippy::unnecessary_cast,
            reason = "cmsg_len is u32 on musl and usize on glibc"
        )]
        let used = self.header.cmsg_len as usize;
        if used > len {
            return Err(Errno::INVAL);
        }
        match (self.header.cmsg_level, self.header.cmsg_type, used) {
            (libc::IPPROTO_IP, libc::IP_PKTINFO, V4_LEN) => {
                // SAFETY: kernel identified and supplied a complete in_pktinfo.
                let addr = unsafe { self.info.v4.ipi_spec_dst.s_addr };
                Ok(Ipv4Addr::from(addr.to_ne_bytes()).into())
            }
            (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, V6_LEN) => {
                // SAFETY: kernel identified and supplied a complete in6_pktinfo.
                let addr = unsafe { self.info.v6.ipi6_addr.s6_addr };
                Ok(Ipv6Addr::from(addr).into())
            }
            _ => Err(Errno::INVAL),
        }
    }

    fn source(ip: IpAddr) -> Self {
        // SAFETY: zero is valid for the header and both integer-only variants.
        let mut control: Self = unsafe { zeroed() };
        match ip {
            IpAddr::V4(ip) => {
                control.header.cmsg_level = libc::IPPROTO_IP;
                control.header.cmsg_type = libc::IP_PKTINFO;
                control.header.cmsg_len = V4_LEN as _;
                control.info.v4 = libc::in_pktinfo {
                    ipi_ifindex: 0,
                    ipi_spec_dst: libc::in_addr {
                        s_addr: u32::from_ne_bytes(ip.octets()),
                    },
                    ipi_addr: libc::in_addr { s_addr: 0 },
                };
            }
            IpAddr::V6(ip) => {
                control.header.cmsg_level = libc::IPPROTO_IPV6;
                control.header.cmsg_type = libc::IPV6_PKTINFO;
                control.header.cmsg_len = V6_LEN as _;
                control.info.v6 = libc::in6_pktinfo {
                    ipi6_ifindex: 0,
                    ipi6_addr: libc::in6_addr {
                        s6_addr: ip.octets(),
                    },
                };
            }
        }
        control
    }
}

/// A borrowed Internet socket. Unix sockets can also deliver file descriptors.
pub struct Receiver<'a>(BorrowedFd<'a>);
impl<'a> Receiver<'a> {
    /// # Errors
    /// Rejects descriptors other than Internet UDP sockets.
    pub fn new(socket: &'a impl AsFd) -> Result<Self, Errno> {
        let fd = socket.as_fd();
        match sockopt::socket_domain(fd)? {
            AddressFamily::INET | AddressFamily::INET6
                if sockopt::socket_protocol(fd)? == Some(ipproto::UDP) =>
            {
                Ok(Self(fd))
            }
            _ => Err(Errno::AFNOSUPPORT),
        }
    }
    /// Receive a datagram and its local unicast reply address on a wildcard socket.
    ///
    /// # Errors
    /// Fails closed on missing packet information or a truncated datagram.
    pub fn recv(&self, buffer: &mut [u8]) -> Result<(usize, SocketAddr, IpAddr), Errno> {
        let mut peer = MaybeUninit::<SocketAddrStorage>::zeroed();
        let mut iov = libc::iovec {
            iov_base: buffer.as_mut_ptr().cast(),
            iov_len: buffer.len(),
        };
        // SAFETY: all fields are integers or raw pointers valid at zero.
        let (mut control, mut msg): (Control, libc::msghdr) = unsafe { zeroed() };
        msg.msg_name = peer.as_mut_ptr().cast();
        msg.msg_namelen = size_of::<SocketAddrStorage>() as _;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = ptr::from_mut(&mut control).cast();
        msg.msg_controllen = size_of::<Control>() as _;
        // SAFETY: all writable fields reference live, disjoint stack storage or
        // the exclusively borrowed buffer, with lengths set to their capacities.
        let n = unsafe { libc::recvmsg(self.0.as_raw_fd(), &mut msg, libc::MSG_DONTWAIT) };
        if n < 0 {
            return Err(last_error());
        }
        if msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
            return Err(Errno::MSGSIZE);
        }
        if !(size_of::<libc::sa_family_t>()..=size_of::<SocketAddrStorage>())
            .contains(&(msg.msg_namelen as usize))
        {
            return Err(Errno::INVAL);
        }
        #[allow(
            clippy::unnecessary_cast,
            reason = "msg_controllen is u32 on musl and usize on glibc"
        )]
        let local = control.destination(msg.msg_controllen as usize)?;
        // SAFETY: recvmsg returned a kernel sockaddr with a checked, nonzero
        // length within the zero-initialized rustix storage.
        let peer = unsafe { SocketAddrAny::new(peer, msg.msg_namelen) };
        let peer = SocketAddr::try_from(peer)?;
        if local.is_unspecified() || local.is_multicast() || local.is_ipv4() != peer.is_ipv4() {
            return Err(Errno::INVAL);
        }
        Ok((n as usize, peer, local))
    }
}

/// Immutable packet information for replies from one local address.
/// Each send supplies the current peer and borrows this storage synchronously.
pub struct ReplySource {
    ip: IpAddr,
    control: Control,
}

impl ReplySource {
    /// Prepare the local source selected by an authenticated OPEN.
    #[must_use]
    pub fn new(ip: IpAddr) -> Self {
        Self {
            ip,
            control: Control::source(ip),
        }
    }

    /// Local destination required on subsequent incoming packets.
    #[must_use]
    pub const fn ip(&self) -> IpAddr {
        self.ip
    }
}

/// Attempt a datagram without waiting for write readiness. Wildcard
/// listeners supply the source selected by the authenticated OPEN.
///
/// # Errors
/// Returns the kernel error, including EMSGSIZE for path MTU feedback.
pub fn send(
    fd: impl AsFd,
    peer: SocketAddr,
    local: Option<&ReplySource>,
    bytes: &[u8],
) -> Result<usize, Errno> {
    let Some(local) = local else {
        use rustix::net::{SendFlags, sendto};
        return sendto(fd, bytes, SendFlags::DONTWAIT | SendFlags::NOSIGNAL, &peer);
    };
    let address = SocketAddrAny::from(peer);
    let mut iov = libc::iovec {
        iov_base: bytes.as_ptr().cast_mut().cast(),
        iov_len: bytes.len(),
    };
    // SAFETY: zero is valid for the integer and pointer fields of msghdr.
    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_name = address.as_ptr().cast_mut().cast();
    msg.msg_namelen = address.addr_len();
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    // sendmsg reads the control message despite the mutable C field type.
    msg.msg_control = ptr::from_ref(&local.control).cast_mut().cast();
    msg.msg_controllen = local.control.header.cmsg_len as _;
    // SAFETY: sendmsg only reads these buffers for the duration of the call.
    // All pointers reference live storage with their actual initialized lengths.
    let n = unsafe {
        libc::sendmsg(
            fd.as_fd().as_raw_fd(),
            &msg,
            libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
        )
    };
    if n < 0 {
        Err(last_error())
    } else {
        Ok(n as usize)
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;
    use std::{net::UdpSocket, os::unix::net::UnixDatagram};

    #[test]
    fn receive_queue_request_keeps_a_larger_existing_buffer() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let initial = sockopt::socket_recv_buffer_size(&socket).unwrap();
        request_receive_queue(&socket, initial / 2).unwrap();
        assert_eq!(sockopt::socket_recv_buffer_size(&socket).unwrap(), initial);
        // Let the kernel select its own ceiling, including on constrained hosts.
        sockopt::set_socket_recv_buffer_size(&socket, 4096).unwrap();
        let small = sockopt::socket_recv_buffer_size(&socket).unwrap();
        request_receive_queue(&socket, 64 * 1024).unwrap();
        assert!(sockopt::socket_recv_buffer_size(&socket).unwrap() >= small);
    }

    #[test]
    fn rejects_unix_sockets_and_missing_packet_info() {
        let unix = UnixDatagram::unbound().unwrap();
        assert!(matches!(Receiver::new(&unix), Err(Errno::AFNOSUPPORT)));
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        socket.send_to(b"x", socket.local_addr().unwrap()).unwrap();
        assert_eq!(
            Receiver::new(&socket).unwrap().recv(&mut [0; 8]),
            Err(Errno::INVAL)
        );
    }

    #[test]
    fn ipv4_wildcard_preserves_secondary_source_across_peer_changes() {
        check_reply_source(
            Ipv4Addr::UNSPECIFIED.into(),
            Ipv4Addr::new(127, 0, 0, 2).into(),
        );
    }

    #[test]
    fn ipv6_wildcard_reports_destination_and_preserves_source() {
        check_reply_source(Ipv6Addr::UNSPECIFIED.into(), Ipv6Addr::LOCALHOST.into());
    }

    fn check_reply_source(bind: IpAddr, destination: IpAddr) {
        let listener = UdpSocket::from(bind_listener(SocketAddr::new(bind, 0)).unwrap());
        let connect = || {
            let peer = UdpSocket::bind((bind, 0)).unwrap();
            peer.set_read_timeout(Some(core::time::Duration::from_secs(2)))
                .unwrap();
            peer.connect((destination, listener.local_addr().unwrap().port()))
                .unwrap();
            peer
        };
        let peer = connect();
        let receiver = Receiver::new(&listener).unwrap();
        peer.send(b"too-long").unwrap();
        assert_eq!(receiver.recv(&mut [0; 1]), Err(Errno::MSGSIZE));
        peer.send(b"ping").unwrap();
        let mut buf = [0; 4];
        let (size, addr, local) = receiver.recv(&mut buf).unwrap();
        assert_eq!(size, 4);
        assert_eq!(&buf, b"ping");
        assert_eq!(addr, peer.local_addr().unwrap());
        assert_eq!(local, destination);
        let source = ReplySource::new(local);
        assert_eq!(source.ip(), destination);
        let rebound = connect();
        // Connected sockets accept only replies from the selected IP and port.
        for client in [&peer, &rebound, &peer] {
            let remote = client.local_addr().unwrap();
            assert_eq!(send(&listener, remote, Some(&source), b"pong"), Ok(4));
            assert_eq!(client.recv(&mut buf).unwrap(), 4);
            assert_eq!(&buf, b"pong");
        }
    }
}
