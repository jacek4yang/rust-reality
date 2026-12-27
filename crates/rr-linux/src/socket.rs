//! Safe wrappers for the socket operations the relay path uses.
//!
//! * `SO_KEEPALIVE` is the kernel backstop against a peer that dies without
//!   a FIN.
//! * `SO_LINGER { on, 0 }` marks an aborted transfer so the peer observes a
//!   reset rather than a clean short EOF.
//! * `FIONREAD` reports userspace-visible queued input; the pipe pool uses it
//!   to refuse recycling a pipe that still holds unread bytes.
//!
//! Every entry point takes a borrowed descriptor or returns an owned one:
//! nothing here accepts or hands out a bare descriptor number.

use core::{net::SocketAddrV6, time::Duration};

use linux_raw_sys::net::tcp_info;
use rustix::{
    fd::{AsFd, OwnedFd},
    io::Errno,
    net::{AddressFamily, Shutdown, SocketFlags, SocketType, ipproto, sockopt},
};

/// The `listen(2)` backlog the public listener requests.
///
/// This is the C library's `SOMAXCONN` policy, which is deliberately
/// target-specific: 4096 on glibc, 128 on musl. It is a userspace policy
/// constant, not a kernel ABI number — the kernel clamps the request to
/// `net.core.somaxconn` regardless — so neither rustix nor `linux-raw-sys`
/// exposes it. Sourcing it from the reviewed `libc` bindings keeps the GNU and
/// musl builds behaving exactly as they did; inventing one universal number
/// here would silently change the backlog on one of the two release targets.
/// This constant is resolved at compile time.
const LISTEN_BACKLOG: i32 = libc::SOMAXCONN;

/// A snapshot of the kernel's RTT and rate estimates for a TCP socket.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TcpDelivery {
    /// Minimum round-trip time in microseconds.
    pub min_rtt_us: u32,
    /// Smoothed round-trip time in microseconds.
    pub rtt_us: u32,
    /// Estimated delivery rate in bytes per second.
    pub bytes_per_second: u64,
    /// Current pacing rate in bytes per second.
    pub pacing_bytes_per_second: u64,
    /// Cumulative bytes acknowledged on this connection, including prior protocol data.
    pub bytes_acked: u64,
    /// Configured pacing ceiling in bytes per second, distinct from the current rate.
    pub max_pacing_rate: u64,
    /// Cumulative retransmissions on this connection.
    pub total_retrans: u32,
    /// The application limited the delivery rate sample.
    pub app_limited: bool,
    /// Queued bytes that have not yet been sent.
    pub not_sent: u32,
}

impl TcpDelivery {
    fn from_info(info: &tcp_info, len: usize) -> Result<Self, Errno> {
        // The delivery rate is the last field we need. Older kernels can
        // supply it without returning the entire current UAPI structure.
        if len < core::mem::offset_of!(tcp_info, tcpi_delivery_rate) + size_of::<u64>() {
            return Err(Errno::OPNOTSUPP);
        }
        Ok(Self {
            min_rtt_us: info.tcpi_min_rtt,
            rtt_us: info.tcpi_rtt,
            bytes_per_second: info.tcpi_delivery_rate,
            pacing_bytes_per_second: info.tcpi_pacing_rate,
            bytes_acked: info.tcpi_bytes_acked,
            max_pacing_rate: info.tcpi_max_pacing_rate,
            total_retrans: info.tcpi_total_retrans,
            app_limited: info.tcpi_delivery_rate_app_limited() != 0,
            not_sent: info.tcpi_notsent_bytes,
        })
    }
}

/// Reads `TCP_INFO` without changing the socket. Values are returned as
/// reported by Linux, including zero when a sample is unavailable.
///
/// # Errors
///
/// Returns the socket error or `OPNOTSUPP` if the kernel response ends
/// before the complete `tcpi_delivery_rate` field.
pub fn tcp_delivery(fd: impl AsFd) -> Result<TcpDelivery, Errno> {
    use rustix::fd::AsRawFd;

    // SAFETY: tcp_info contains only integers and byte arrays. Initialize
    // even the suffix that an older kernel can leave untouched.
    let mut info = unsafe { core::mem::zeroed::<tcp_info>() };
    let mut len = libc::socklen_t::try_from(size_of::<tcp_info>()).map_err(|_| Errno::OVERFLOW)?;
    // SAFETY: fd is held open and the writable buffer matches the supplied length.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_fd().as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            core::ptr::from_mut(&mut info).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(crate::errno::last_error());
    }
    TcpDelivery::from_info(&info, len as usize)
}

/// Checks the congestion controller selected on this particular TCP socket.
///
/// # Errors
///
/// Returns the socket error or `OPNOTSUPP` for a malformed algorithm name.
pub fn tcp_uses_bbr(fd: impl AsFd) -> Result<bool, Errno> {
    use rustix::fd::AsRawFd;

    // rustix's TCP_CONGESTION getter requires alloc and returns a String.
    let mut name = [0_u8; 16];
    let mut len = libc::socklen_t::try_from(name.len()).map_err(|_| Errno::OVERFLOW)?;
    // SAFETY: the borrowed socket and the entire output buffer remain live for the call.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_fd().as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_CONGESTION,
            name.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(crate::errno::last_error());
    }
    let bytes = name.get(..len as usize).ok_or(Errno::OPNOTSUPP)?;
    let algorithm = core::ffi::CStr::from_bytes_until_nul(bytes).map_err(|_| Errno::OPNOTSUPP)?;
    Ok(algorithm.to_bytes() == b"bbr")
}

/// Sets the socket's pacing ceiling in bytes per second.
///
/// The caller owns policy. Check [`tcp_delivery`] before taking over an
/// unlimited socket and restore its original ceiling only while the installed
/// value still belongs to this transfer.
///
/// # Errors
///
/// Returns the socket error or `OPNOTSUPP` on a target without a 64-bit
/// Linux unsigned long. Never truncate a rate or the unlimited sentinel.
pub fn set_max_pacing_rate(fd: impl AsFd, bytes_per_second: u64) -> Result<(), Errno> {
    use rustix::fd::AsRawFd;

    if size_of::<libc::c_ulong>() != size_of::<u64>() {
        return Err(Errno::OPNOTSUPP);
    }
    let len = libc::socklen_t::try_from(size_of::<u64>()).map_err(|_| Errno::OVERFLOW)?;
    // SAFETY: the socket is borrowed and the kernel copies the u64 during the call.
    let rc = unsafe {
        libc::setsockopt(
            fd.as_fd().as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MAX_PACING_RATE,
            core::ptr::from_ref(&bytes_per_second).cast(),
            len,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(crate::errno::last_error())
    }
}

/// Returns the current kernel send buffer size in bytes.
///
/// # Errors
///
/// Returns the kernel error from `getsockopt(SO_SNDBUF)`.
pub fn send_buffer_bytes(fd: impl AsFd) -> Result<usize, Errno> {
    sockopt::socket_send_buffer_size(fd)
}

/// Requests a send buffer without overriding the system limit.
/// Linux doubles the request for bookkeeping and locks automatic sizing.
///
/// # Errors
///
/// Returns the kernel error from `setsockopt(SO_SNDBUF)`.
pub fn request_send_buffer(fd: impl AsFd, bytes: usize) -> Result<(), Errno> {
    sockopt::set_socket_send_buffer_size(fd, bytes)
}

/// Request a threshold for unsent TCP bytes on a connected socket.
///
/// # Errors
///
/// Returns the kernel error from `setsockopt(TCP_NOTSENT_LOWAT)`.
pub fn limit_unsent(fd: impl AsFd, bytes: u32) -> Result<(), Errno> {
    use rustix::fd::AsRawFd;

    let len =
        libc::socklen_t::try_from(core::mem::size_of::<u32>()).map_err(|_| Errno::OVERFLOW)?;
    // SAFETY: fd is borrowed across the call. The kernel copies the supplied
    // Linux unsigned int before this function returns.
    let rc = unsafe {
        libc::setsockopt(
            fd.as_fd().as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_NOTSENT_LOWAT,
            core::ptr::from_ref(&bytes).cast(),
            len,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(crate::errno::last_error())
    }
}

/// Shuts down only the write side of a socket.
///
/// # Errors
///
/// Returns the kernel error from `shutdown(2)`.
#[inline]
pub fn shutdown_write(fd: impl AsFd) -> Result<(), Errno> {
    rustix::net::shutdown(fd.as_fd(), Shutdown::Write)
}

/// Checks for an idle TCP peer without waiting or consuming queued input.
///
/// Only an empty receive queue on a still-open connection is reusable.
/// EOF, unsolicited data and socket errors all retire the transport.
#[must_use]
#[inline]
pub fn tcp_idle_healthy(fd: impl AsFd) -> bool {
    use rustix::net::RecvFlags;

    let mut byte = [0_u8; 1];
    matches!(
        rustix::net::recv(fd, &mut byte[..], RecvFlags::DONTWAIT | RecvFlags::PEEK),
        Err(Errno::AGAIN)
    )
}

/// Creates, configures, binds, and listens on a nonblocking IPv6 TCP socket
/// with `IPV6_V6ONLY=1` set before `bind(2)`, returning the owned descriptor.
///
/// Setting the option before bind is essential: it makes a separate IPv4 and
/// IPv6 wildcard socket deterministic regardless of the host's
/// `net.ipv6.bindv6only` value.
///
/// The descriptor is returned rather than an `std::net::TcpListener` so this
/// crate owns the kernel object and nothing else. With the `std` feature the
/// returned [`OwnedFd`] *is* `std::os::fd::OwnedFd`, so the Transport converts
/// it into a std or Tokio listener by value, transferring ownership exactly
/// once and without `unsafe`.
///
/// # Errors
///
/// Returns the kernel error from `socket`, `setsockopt`, `bind`, or `listen`.
/// A failure closes the descriptor; no partially configured socket escapes.
pub fn bind_tcp_listener_v6only(address: SocketAddrV6) -> Result<OwnedFd, Errno> {
    let socket = rustix::net::socket_with(
        AddressFamily::INET6,
        SocketType::STREAM,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        Some(ipproto::TCP),
    )?;
    sockopt::set_socket_reuseaddr(&socket, true)?;
    sockopt::set_ipv6_v6only(&socket, true)?;
    rustix::net::bind(&socket, &address)?;
    rustix::net::listen(&socket, LISTEN_BACKLOG)?;
    Ok(socket)
}

/// Reports `IPV6_V6ONLY` for a socket (test and diagnostic use).
///
/// # Errors
///
/// Returns the kernel error from `getsockopt(IPV6_V6ONLY)`.
#[inline]
pub fn ipv6_only(fd: impl AsFd) -> Result<bool, Errno> {
    sockopt::ipv6_v6only(fd.as_fd())
}

/// Returns whether `SO_KEEPALIVE` is enabled on `fd` (test/diagnostic use).
///
/// # Errors
///
/// Returns the kernel error from `getsockopt(SO_KEEPALIVE)`.
#[inline]
pub fn keepalive_enabled(fd: impl AsFd) -> Result<bool, Errno> {
    sockopt::socket_keepalive(fd.as_fd())
}

/// Enables the kernel keepalive backstop on `fd`.
///
/// The kernel probes a silent peer after `idle`, repeats every `interval`,
/// and declares it dead after `count` unanswered probes. The proxy's
/// application idle liveness bounds no-progress transfers; keepalive bounds
/// the failure the application cannot see — a peer that dies without a FIN
/// (lost NAT state, dead middlebox, lost link). Healthy connections pay three
/// probe packets per detection window and are otherwise unaffected; healthy
/// active transfers have no maximum duration from this mechanism.
///
/// # Errors
///
/// Returns the kernel error from any of the four `setsockopt` calls.
pub fn set_keepalive(
    fd: impl AsFd,
    idle: Duration,
    interval: Duration,
    count: u32,
) -> Result<(), Errno> {
    let fd = fd.as_fd();
    sockopt::set_socket_keepalive(fd, true)?;
    sockopt::set_tcp_keepidle(fd, whole_seconds(idle))?;
    sockopt::set_tcp_keepintvl(fd, whole_seconds(interval))?;
    sockopt::set_tcp_keepcnt(fd, count)?;
    Ok(())
}

/// Normalises a keepalive timer to the value the socket option actually takes.
///
/// The options are whole seconds in a C `int`. A sub-second window becomes one
/// second rather than zero, which the kernel rejects, and an absurd window is
/// clamped rather than turned into `EINVAL`.
fn whole_seconds(duration: Duration) -> Duration {
    /// The largest value the C `int` socket option can carry.
    // The option is a C `int`; the constant is positive so the cast is exact.
    const MAX: u64 = i32::MAX as u64;
    Duration::from_secs(duration.as_secs().clamp(1, MAX))
}

/// Arms `SO_LINGER { on, 0 }` so closing `fd` sends a reset instead of a FIN.
///
/// An aborted transfer must be distinguishable from graceful completion: the
/// abort path marks the socket before close, and the peer observes
/// `ECONNRESET` rather than a clean short EOF. A descriptor that is already
/// closed or reset simply reports the kernel error, which callers are expected
/// to ignore.
///
/// # Errors
///
/// Returns the kernel error from `setsockopt(SO_LINGER)`.
#[inline]
pub fn abort_linger(fd: impl AsFd) -> Result<(), Errno> {
    sockopt::set_socket_linger(fd.as_fd(), Some(Duration::ZERO))
}

/// Returns the number of userspace-visible queued input bytes on `fd`.
///
/// # Errors
///
/// Returns the kernel error from `ioctl(FIONREAD)`, including `EBADF` for an
/// invalid descriptor and `ENOTCONN`-family errors for a reset connection.
#[inline]
pub fn pending_input(fd: impl AsFd) -> Result<u64, Errno> {
    rustix::io::ioctl_fionread(fd.as_fd())
}

#[cfg(all(test, feature = "std"))]
pub(crate) mod tests {
    use core::{net::SocketAddrV6, time::Duration};

    use rustix::fd::{AsFd as _, AsRawFd as _, BorrowedFd, OwnedFd, RawFd};
    use std::{
        net::{Ipv6Addr, SocketAddr, TcpListener, TcpStream},
        path::PathBuf,
    };

    use super::{
        LISTEN_BACKLOG, abort_linger, bind_tcp_listener_v6only, ipv6_only, keepalive_enabled,
        pending_input, set_keepalive, shutdown_write, whole_seconds,
    };

    #[test]
    fn tcp_delivery_reads_a_connected_socket_and_preserves_kernel_errors() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (_stream, _) = listener.accept().unwrap();
        super::tcp_delivery(&peer).unwrap();

        let (read, _write) = rustix::pipe::pipe().unwrap();
        assert_eq!(super::tcp_delivery(&read), Err(rustix::io::Errno::NOTSOCK));
    }

    #[test]
    fn tcp_delivery_requires_only_the_prefix_through_the_delivery_rate() {
        use super::{TcpDelivery, tcp_info};

        // SAFETY: all integer and byte-array fields of tcp_info admit zero.
        let mut info = unsafe { core::mem::zeroed::<tcp_info>() };
        info.tcpi_min_rtt = 100;
        info.tcpi_rtt = 125;
        info.tcpi_delivery_rate = 1 << 33;
        info.tcpi_pacing_rate = 1 << 34;
        info.tcpi_bytes_acked = 1 << 35;
        info.tcpi_max_pacing_rate = 1 << 36;
        info.tcpi_total_retrans = 23;
        info.set_tcpi_delivery_rate_app_limited(1);
        info.tcpi_notsent_bytes = 456;
        let end = core::mem::offset_of!(tcp_info, tcpi_delivery_rate) + size_of::<u64>();
        assert_eq!(
            TcpDelivery::from_info(&info, end - 1),
            Err(rustix::io::Errno::OPNOTSUPP)
        );
        assert_eq!(
            TcpDelivery::from_info(&info, end),
            Ok(TcpDelivery {
                min_rtt_us: 100,
                rtt_us: 125,
                bytes_per_second: 1 << 33,
                pacing_bytes_per_second: 1 << 34,
                bytes_acked: 1 << 35,
                max_pacing_rate: 1 << 36,
                total_retrans: 23,
                app_limited: true,
                not_sent: 456,
            })
        );
    }

    #[test]
    fn pacing_operations_preserve_descriptor_errors() {
        use rustix::io::Errno;

        let (read, _write) = rustix::pipe::pipe().unwrap();
        assert_eq!(super::tcp_delivery(&read), Err(Errno::NOTSOCK));
        assert_eq!(super::tcp_uses_bbr(&read), Err(Errno::NOTSOCK));
        let error = if cfg!(target_pointer_width = "64") {
            Errno::NOTSOCK
        } else {
            Errno::OPNOTSUPP
        };
        assert_eq!(super::set_max_pacing_rate(&read, 1), Err(error));
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn pacing_ceiling_is_socket_local_and_restorable() {
        use rustix::io::Errno;

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (other, _) = listener.accept().unwrap();
        let original = match super::tcp_delivery(&peer) {
            Err(Errno::OPNOTSUPP | Errno::NOPROTOOPT) => return,
            sample => sample.unwrap().max_pacing_rate,
        };
        if original != u64::MAX {
            return;
        }
        let bbr = match super::tcp_uses_bbr(&peer) {
            Err(Errno::OPNOTSUPP | Errno::NOPROTOOPT) => return,
            result => result.unwrap(),
        };
        let other_rate = super::tcp_delivery(&other).unwrap().max_pacing_rate;
        let cap = (1_u64 << 33) + 1_000_000;
        match super::set_max_pacing_rate(&peer, cap) {
            Err(Errno::OPNOTSUPP | Errno::NOPROTOOPT) => return,
            result => result.unwrap(),
        }
        let observed = super::tcp_delivery(&peer);
        let unchanged = super::tcp_delivery(&other);
        super::set_max_pacing_rate(&peer, original).unwrap();
        assert_eq!(observed.unwrap().max_pacing_rate, cap);
        assert_eq!(unchanged.unwrap().max_pacing_rate, other_rate);
        assert_eq!(
            super::tcp_delivery(&peer).unwrap().max_pacing_rate,
            original
        );
        assert_eq!(super::tcp_uses_bbr(&peer).unwrap(), bbr);
    }

    #[test]
    fn the_unsent_threshold_is_socket_local_and_reports_kernel_errors() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (_stream, _) = listener.accept().unwrap();
        let before = super::send_buffer_bytes(&peer).unwrap();
        super::limit_unsent(&peer, 2 * 1024 * 1024).unwrap();
        assert_eq!(super::send_buffer_bytes(&peer).unwrap(), before);
        let (read, _write) = rustix::pipe::pipe().unwrap();
        assert_eq!(
            super::limit_unsent(&read, 1).unwrap_err(),
            rustix::io::Errno::NOTSOCK
        );
    }

    /// Pins the listen backlog to the C library policy of each release target.
    ///
    /// The two supported tiers deliberately disagree. Asserting the numbers
    /// here means a dependency bump that changes either one fails the build
    /// instead of silently reshaping the accept queue of one release.
    #[test]
    fn the_listen_backlog_is_the_target_c_library_policy() {
        let expected = if cfg!(target_env = "gnu") {
            4_096
        } else if cfg!(target_env = "musl") {
            128
        } else {
            panic!("unsupported target_env: record its SOMAXCONN policy here")
        };
        assert_eq!(
            LISTEN_BACKLOG, expected,
            "the listen backlog must stay the C library policy of this target"
        );
    }

    fn loopback_listener() -> OwnedFd {
        bind_tcp_listener_v6only(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0))
            .expect("bind an ephemeral IPv6 loopback listener")
    }

    /// Returns which kernel object `number` currently refers to, if any.
    ///
    /// `/proc/self/fd/<n>` links to the object (`socket:[123456]`), not to the
    /// descriptor slot. Comparing the link across a drop proves the descriptor
    /// was closed even when a parallel test immediately reuses the number,
    /// which a bare `EBADF` probe cannot do.
    pub(crate) fn descriptor_identity(number: RawFd) -> Option<PathBuf> {
        std::fs::read_link(std::format!("/proc/self/fd/{number}")).ok()
    }

    /// A descriptor number this process can never have open.
    ///
    /// `RLIMIT_NOFILE` bounds descriptor numbers to `0..soft`, so the soft
    /// limit itself is closed no matter what the rest of the test binary does.
    fn always_invalid_number() -> RawFd {
        RawFd::try_from(crate::rlimit::descriptor_limit().soft).unwrap_or(RawFd::MAX)
    }

    /// Borrows a descriptor number that is guaranteed not to be open.
    pub(crate) fn always_invalid_fd() -> BorrowedFd<'static> {
        // SAFETY: `borrow_raw` requires a number other than `-1`;
        // `always_invalid_number` returns a positive number at or above the
        // process descriptor limit. The borrow is used only for calls that
        // report `EBADF` for a number that is not open, which is the point.
        unsafe { BorrowedFd::borrow_raw(always_invalid_number()) }
    }

    #[test]
    fn the_chosen_invalid_number_really_is_closed() {
        assert_eq!(
            rustix::io::fcntl_getfd(always_invalid_fd()).err(),
            Some(rustix::io::Errno::BADF),
            "the error-propagation tests depend on this number staying closed"
        );
    }

    #[test]
    fn a_bound_listener_is_v6only_nonblocking_and_close_on_exec() {
        let listener = loopback_listener();
        assert!(
            ipv6_only(&listener).expect("read IPV6_V6ONLY"),
            "IPV6_V6ONLY must be set before bind so dual-stack policy is deterministic"
        );
        assert!(
            rustix::io::fcntl_getfd(&listener)
                .expect("read descriptor flags")
                .contains(rustix::io::FdFlags::CLOEXEC),
            "the listener must not leak across exec"
        );
        assert!(
            rustix::fs::fcntl_getfl(&listener)
                .expect("read file status flags")
                .contains(rustix::fs::OFlags::NONBLOCK),
            "the listener must be nonblocking for the async runtime"
        );
        assert!(
            rustix::net::sockopt::socket_reuseaddr(&listener).expect("read SO_REUSEADDR"),
            "SO_REUSEADDR must be set so a restart can rebind"
        );
    }

    #[test]
    fn the_owned_descriptor_transfers_into_std_without_changing_identity() {
        let listener = loopback_listener();
        let raw = listener.as_fd().as_raw_fd();

        // The production Transport performs exactly this move.
        let std_listener = TcpListener::from(listener);
        assert_eq!(
            std_listener.as_fd().as_raw_fd(),
            raw,
            "the transfer must move the same kernel object, not reopen one"
        );
        assert!(
            ipv6_only(&std_listener).expect("read IPV6_V6ONLY after transfer"),
            "socket configuration must survive the ownership transfer"
        );

        let bound = std_listener.local_addr().expect("read the bound address");
        assert!(bound.is_ipv6() && bound.port() != 0, "the socket is bound");

        // The listener is still listening: a connect completes and accepts.
        let peer = TcpStream::connect(bound).expect("connect to the transferred listener");
        std_listener
            .set_nonblocking(false)
            .expect("block for the accept");
        let (accepted, _) = std_listener.accept().expect("accept over the transfer");
        drop(accepted);
        drop(peer);

        let identity = descriptor_identity(raw).expect("a live listener has a /proc entry");
        drop(std_listener);
        assert_ne!(
            descriptor_identity(raw),
            Some(identity),
            "the sole owner must close the descriptor on drop, leaking nothing"
        );
    }

    #[test]
    fn keepalive_is_armed_and_readable() {
        let listener = loopback_listener();
        let bound = TcpListener::from(listener);
        let address = bound.local_addr().expect("read the bound address");
        let client = TcpStream::connect(address).expect("connect for a data socket");

        assert!(
            !keepalive_enabled(&client).expect("read SO_KEEPALIVE"),
            "a fresh socket starts without the backstop"
        );
        set_keepalive(&client, Duration::from_secs(30), Duration::from_secs(10), 3)
            .expect("arm keepalive");
        assert!(
            keepalive_enabled(&client).expect("read SO_KEEPALIVE"),
            "keepalive must be enabled"
        );
        assert_eq!(
            rustix::net::sockopt::tcp_keepidle(&client).expect("read TCP_KEEPIDLE"),
            Duration::from_secs(30)
        );
        assert_eq!(
            rustix::net::sockopt::tcp_keepintvl(&client).expect("read TCP_KEEPINTVL"),
            Duration::from_secs(10)
        );
        assert_eq!(
            rustix::net::sockopt::tcp_keepcnt(&client).expect("read TCP_KEEPCNT"),
            3
        );
    }

    #[test]
    fn a_keepalive_window_is_whole_seconds_and_never_zero() {
        assert_eq!(whole_seconds(Duration::ZERO), Duration::from_secs(1));
        assert_eq!(
            whole_seconds(Duration::from_millis(1)),
            Duration::from_secs(1)
        );
        assert_eq!(
            whole_seconds(Duration::from_millis(1_500)),
            Duration::from_secs(1),
            "a partial second is truncated, never rounded up"
        );
        assert_eq!(
            whole_seconds(Duration::from_secs(30)),
            Duration::from_secs(30)
        );
        assert_eq!(
            whole_seconds(Duration::from_secs(u64::MAX)),
            Duration::from_secs(u64::from(i32::MAX.unsigned_abs())),
            "an absurd window clamps instead of failing"
        );
    }

    #[test]
    fn abort_linger_arms_a_reset_and_reports_a_closed_descriptor() {
        let listener = loopback_listener();
        let bound = TcpListener::from(listener);
        let address = bound.local_addr().expect("read the bound address");
        let client = TcpStream::connect(address).expect("connect for a data socket");

        abort_linger(&client).expect("arm SO_LINGER {on, 0}");
        assert_eq!(
            rustix::net::sockopt::socket_linger(&client).expect("read SO_LINGER"),
            Some(Duration::ZERO),
            "the abort marker must be a zero linger, not a timed one"
        );

        // Arming is idempotent: an abort path may run it more than once.
        abort_linger(&client).expect("re-arm SO_LINGER {on, 0}");
        assert_eq!(
            rustix::net::sockopt::socket_linger(&client).expect("read SO_LINGER"),
            Some(Duration::ZERO)
        );

        // A descriptor that is not open reports the kernel error; callers ignore it.
        assert_eq!(
            abort_linger(always_invalid_fd()).err(),
            Some(rustix::io::Errno::BADF),
            "an abort on a closed descriptor must surface as EBADF, never succeed"
        );
    }

    #[test]
    fn pending_input_counts_queued_bytes_and_rejects_a_closed_descriptor() {
        let listener = loopback_listener();
        let bound = TcpListener::from(listener);
        let address = bound.local_addr().expect("read the bound address");
        let mut client = TcpStream::connect(address).expect("connect for a data socket");
        let (accepted, _) = bound.accept().expect("accept the client");

        assert_eq!(
            pending_input(&accepted).expect("query an empty queue"),
            0,
            "an idle socket has nothing queued"
        );

        use std::io::Write as _;
        client.write_all(b"queued").expect("send six bytes");
        client.flush().expect("flush");
        let queued = loop {
            let queued = pending_input(&accepted).expect("query the queue");
            if queued != 0 {
                break queued;
            }
            std::thread::yield_now();
        };
        assert_eq!(queued, 6, "FIONREAD reports userspace-visible bytes");

        shutdown_write(&client).expect("half-close the write side");
        assert_eq!(
            pending_input(always_invalid_fd()).err(),
            Some(rustix::io::Errno::BADF),
            "an invalid descriptor must propagate the kernel error"
        );
        assert_eq!(
            ipv6_only(always_invalid_fd()).err(),
            Some(rustix::io::Errno::BADF),
            "every query must propagate the kernel error rather than a default"
        );
        assert_eq!(
            keepalive_enabled(always_invalid_fd()).err(),
            Some(rustix::io::Errno::BADF)
        );
        assert_eq!(
            shutdown_write(always_invalid_fd()).err(),
            Some(rustix::io::Errno::BADF)
        );
        assert_eq!(
            set_keepalive(
                always_invalid_fd(),
                Duration::from_secs(30),
                Duration::from_secs(10),
                3
            )
            .err(),
            Some(rustix::io::Errno::BADF)
        );
    }

    #[test]
    fn a_half_shutdown_is_observed_as_end_of_stream_by_the_peer() {
        let listener = loopback_listener();
        let bound = TcpListener::from(listener);
        let address = bound.local_addr().expect("read the bound address");
        let mut client = TcpStream::connect(address).expect("connect for a data socket");
        let (accepted, _) = bound.accept().expect("accept the client");

        shutdown_write(&accepted).expect("shut down the write side only");

        use std::io::{Read as _, Write as _};
        let mut sink = [0_u8; 1];
        assert_eq!(
            client
                .read(&mut sink)
                .expect("read after the peer half-closed"),
            0,
            "the peer must observe a clean end of stream"
        );
        client
            .write_all(b"still open")
            .expect("the other direction must remain writable");
    }

    #[test]
    fn an_ipv6_only_listener_does_not_accept_a_mapped_ipv4_connection() {
        let listener = loopback_listener();
        let bound = TcpListener::from(listener);
        let port = bound.local_addr().expect("read the bound address").port();

        // A separate IPv4 listener on the same port must be possible precisely
        // because IPV6_V6ONLY was set before bind.
        let v4 = TcpListener::bind(SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port)))
            .expect("an IPv4 listener must coexist on the same port");
        assert_eq!(
            v4.local_addr().expect("read the IPv4 address").port(),
            port,
            "the two wildcard families must be independent"
        );
    }
}

/// Sets the Don't Fragment policy on a UDP socket: `IP_PMTUDISC_DO` (IPv4)
/// or `IPV6_PMTUDISC_DO` (IPv6).
///
/// The kernel then never fragments locally and sets DF on every IPv4
/// datagram; a send larger than the kernel's route MTU (learned from ICMP
/// Packet Too Big / Fragmentation Needed or the interface) fails with
/// `EMSGSIZE`, which the native Handoff UDP channel feeds into its
/// packetization-layer path MTU discovery.
///
/// # Errors
///
/// Returns the kernel error from `setsockopt`.
pub fn set_udp_dont_fragment(fd: impl AsFd, ipv6: bool) -> Result<(), Errno> {
    let fd = fd.as_fd();
    if ipv6 {
        sockopt::set_ipv6_mtu_discover(fd, sockopt::Ipv6PathMtuDiscovery::DO)
    } else {
        sockopt::set_ip_mtu_discover(fd, sockopt::Ipv4PathMtuDiscovery::DO)
    }
}

/// Returns the kernel's current path MTU (`IP_MTU` / `IPV6_MTU`) of a
/// connected socket, in IP-layer bytes.
///
/// # Errors
///
/// Returns the kernel error from `getsockopt`, including `ENOTCONN` for an
/// unconnected socket.
pub fn udp_path_mtu(fd: impl AsFd, ipv6: bool) -> Result<u32, Errno> {
    let fd = fd.as_fd();
    if ipv6 {
        sockopt::ipv6_mtu(fd)
    } else {
        sockopt::ip_mtu(fd)
    }
}
