# Architecture

English | [简体中文](../zh-CN/architecture.md)

This document describes how the production data plane is structured: the
connection lifecycle, the raw-relay kernel backends, the descriptor admission
architecture, and what is reported at runtime. Measured evidence for the design
lives in [performance.md](performance.md); the benchmark methodology and
canonical samples live in [benchmarks.md](benchmarks.md).

Authenticated asymmetric streams such as SSE and WebSocket are not terminated
merely because one direction is idle. This lifecycle correction needs no
configuration or client changes; existing LANDING.json, LINE.json and
STANDALONE.json remain valid. `fallbackTimeoutMs` controls fallback lifetime,
not authenticated inactivity. See [ADR 0030](../adr/0030-shared-authenticated-session-activity.md)
for the observation and resource tradeoffs.

## Connection lifecycle

1. **Accept.** The listener acquires an FD-budget permit *before* `accept(2)`
   and classifies accept errors; on descriptor pressure an emergency reserve
   descriptor is used to free capacity. One task per connection. Every data
   socket (accepted and outbound) carries a kernel liveness backstop:
   `SO_KEEPALIVE` with 30 s idle / 10 s interval / 3 probes, bounding silent
   peer death without capping healthy transfers.
2. **REALITY.** The ClientHello is read under a bounded deadline and either
   authenticates or falls back. Fallback is byte-exact: the consumed client
   prefix is replayed to the cover target, any inspected target prefix is
   replayed to the client, and the remaining raw pair is handed to the unified
   relay (`TcpRelay::relay_owned`) — splice-capable and FD-accounted, never a
   borrowed userspace copy. The authenticated short ID resolves through a
   cardinality-adaptive immutable index and carries its unique owner UUID into
   the established session.

   Each immutable listener generation may also own a bounded adaptive pool of
   raw TCP connections to its cover. These sockets are TCP-established only:
   no ClientHello or other TLS byte is sent while idle, and checkout is
   single-use. The pool is consulted only after REALITY authentication and
   replay reservation succeed. A miss immediately uses the original cold
   connect; malformed, rejected, and replayed ClientHellos never consult the
   pool and therefore retain the exact real-cover observation. Reload stops
   the old generation's refills and closes its idle sockets without affecting
   checked-out transactions.

   After a valid ClientFinished commits replay state, that exact conservative
   ClientHello class may nominate bounded background collection. Four fresh,
   controlled probes vary random, session ID, key shares, ECH/GREASE material,
   and extension order; only identical target negotiation, ALPN, ServerHello
   skeleton, CCS choice, and record plan publish an immutable profile. A hit
   reconstructs only those stable semantics, while the existing flight builder
   generates fresh per-session cryptography. The cache has at most 16 classes,
   a jittered ten-minute lifetime, closed lifecycle states, no persistence, and
   no user-observation training. Collection uses one controller with four
   bounded concurrent observations and fail-fast resource admission.

   Profile lookup occurs only after authentication and replay reservation.
   Unknown, stale, unstable, generation-mismatched, or unrepresentable classes
   fall through to warm live cover and then ordinary cold live cover. An
   authentication failure cannot observe, consume, nominate, or train either
   authenticated optimization.

   In v1.5, the cover response is consumed through a bounded incremental
   reader. Its plan can contain optional CCS, four positional encrypted
   handshake records, and an optional fifth post-Finished record. At most
   66,642 cover bytes are retained; fifth-record discovery first uses buffered
   data and otherwise performs one nonblocking probe. A fifth record causes an
   empty encrypted ApplicationData fake NST to consume server application
   sequence 0. The established server record layer therefore begins at 0 or 1
   according to the authenticated plan; fallback receives every inspected byte.
3. **VLESS + Vision.** The request is decoded from the outer TLS stream;
   the adaptive UUID index finds the header user and requires it to equal the
   short-ID owner before any routing; routing then selects an outbound and the
   session splits into two independent direction tasks (uplink, downlink).
4. **Framed phase.** Both directions run outer-TLS record I/O with Vision
   padding. Hot-path properties (measured, regression-gated):
   - zero steady-state heap allocations per record (instrumented-allocator
     gates in `tls13/allocation_gate.rs`);
   - socket reads refill a connection-owned grow-only buffer once per ≤64
     KiB and complete records are parsed and decrypted in place out of it
     (one syscall per refill, not two per record); every byte buffered past a
     raw boundary is drained to the peer in order before any raw relay
     starts;
   - one shared activity flag for successful reads/writes in either direction,
     sampled by one connection coordinator every five minutes; completely idle
     framed sessions expire within two sampling windows, never because just
     one direction is quiet;
   - a 120-second bound on waiting for raw relay buffers and a separate
     120-second write deadline renewed by partial writes. A timeout before
     the first payload write also aborts the session. Quiet authenticated
     reads never reset or poll a timer.
   - the outer downlink reads destination bytes directly into the AEAD
     plaintext region and seals in place (one copy: the socket read);
   - raw-mode Vision records pass through as borrowed slices (no per-record
     16 KiB memcpy);
   - multiple Vision frames are packed per outer TLS record (fewer AEAD seals
     and writes; wire-compatible with Xray's stream decoder).
5. **Direct transition.** When a direction reaches its authenticated Direct
   boundary (uplink: the client's Direct command fully decoded and every
   preceding plaintext byte written; downlink: the first TLS 1.3 application
   record after ServerHello detected and the Direct-carrying Vision frame
   fully sealed and written), the direction decides **exactly once**:
   - peer at its own raw boundary (`RawReady`) or already committed
     (`PairPending`) → this direction deposits its halves; the last depositor
     reunites both complete sockets and runs the **bilateral** raw relay;
   - otherwise → this direction claims its halves (`Relaying`) and starts a
     **directional** raw relay immediately.

   There is no sleep, timer, or watch-channel wait for the peer. The only
   concession to pairing is a bounded window of two scheduler yield points so
   a peer whose boundary flight is already queued can commit first
   (microseconds; reported as `*_handoff_delay_us`). Direction states are
   monotonic (`Framed → DirectPending → RawReady → {PairPending, Relaying} →
   {Closed, Failed}`), which makes split-brain impossible: a peer that
   observed `RawReady`/`PairPending` can no longer go directional, and a peer
   that observed `Relaying` can no longer join the pair.

   Invariants at the boundary (pinned by tests):
   - no unauthenticated or still-framed byte reaches a kernel backend;
   - both directions drain post-boundary read-ahead in wire order before
     publishing raw readiness.
   - a pending direction owns its sockets even before its first poll and
     while parked for reunion. Cancellation suppresses implicit FIN and
     resets on close. Normal EOF preserves independent half-close.
     See [ADR 0098](../adr/0098-own-pending-relay-sockets.md).
   - the downlink raw relay starts only after the final framed write
     completed;
   - once a direction moved any raw byte through a backend it can never be
     replayed through another backend (`TransferLedger`).
6. **Raw phase backends.** Selection is honest and evidence-based:

   | situation | order |
   |---|---|
   | bilateral pair, complete sockets, zero bytes moved | splice → buffered |
   | single raw direction | directional splice → directional buffered |

   - **splice**: one pipe pair per direction (bilateral = two pairs), exactly
     2 FD units per direction, reserved before `pipe2`. Pipes request a 512
     KiB capacity (best effort, at or below the unprivileged 1 MiB cap) and
     the relay chunk is the pipe's actual capacity; kernel pipe memory is
     accounted worst-case as `maxPooledPipes × 2 × 512 KiB` when the pipe
     pool is enabled (the default; the pool subsumes per-session creation)
     or `maxSpliceRelays × 4 × 512 KiB` without it. Pipes are
     pooled (`PipePool`), so steady-state sessions pay no
     pipe2/fcntl/close churn, and pooled pipes are never reused with unread
     data. Source EOF → graceful write-side shutdown of the destination
     (half-close preserved per direction). Decline (pool/FD budget/pipe2
     failure) only before the first byte.
   - **buffered**: bounded pool, one buffer per direction, zero-fill at
     allocation only.

   Every backend declines only before transferring its first byte and falls
   through the order above. A backend error after transfer starts terminates
   the relay; it is never replayed.
   A Direct/raw transfer disables framed inactivity enforcement for the whole
   connection, including a still-framed peer. Buffered and splice relays have
   no read-idle deadline; the existing TCP keepalive detects dead peers and
   admission/FD budgets bound occupancy. Healthy quiet raw connections have no
   user-space lifetime cap. Pending writes remain stall-bounded.
7. **Teardown.** Source EOF shuts down the destination write side in the same
   direction; the peer direction is unaffected. A raw-stage `BrokenPipe` or
   `ConnectionReset` (benign peer-teardown race) closes the direction cleanly
   with its accumulated stats instead of failing the session as a protocol
   rejection.

## Autonomous dual-stack setup path

```text
StartupNetworkSnapshot (local route/source capability + stable ordering)
        ↓
RuntimeFamilyHealth (2 fixed atomic family records + hysteresis/recovery)
        ↓
ConnectionPlanner (filter, de-duplicate, interleave; at most 2 live)
        ↓
DestinationConnector (one deadline + FD permit/candidate; drain losers)
```

The same process-lifetime environment is shared by Direct, REALITY target and
fallback, SOCKS5/NXR/Handoff server dials, landing direct egress, and the
checks `doctor` and `check-cover` perform. Direct reuses the routing DNS
snapshot when available. For NXR and Handoff, LINE forwards the authorized
name even if it needed an address to select the route. LANDING uses its own
resolver for direct egress. Numeric literals enter the planner directly.

[Accounted TCP dials](../adr/0092-stagger-accounted-tcp-candidates.md)
can stagger a second candidate even within one address family. They follow
planner order and share a deadline. The next attempt starts after the
fallback delay (250 ms by default) or an earlier failure, subject to socket
budget. Only the winning connection receives application data.

Startup route/source selection is cached once. Runtime work is
connection-setup-only: fixed atomic loads in ordinary plans, periodic
kernel-only refresh, and classified passive updates after connect completion.
Strong family failures require hysteresis; refusals, resets, destination-only
timeouts, and cancelled race losers do not create hard penalties. It never
runs in relay reads, writes, framing, crypto, or splice. Per-inbound listener
topology is independent and fixed at startup; dual-family modes bind one IPv4
socket and one pre-bind `IPV6_V6ONLY` IPv6 socket.

## Shared DNS resolution

Each node shares one process-lifetime resolver (`src/server/dns.rs`) across
`routing.strategy`, direct TCP and UDP egress, REALITY cover targets and
SOCKS5/NXR/Handoff server names. Routing queries it only when an IP condition
can affect the decision. See [ADR 0081](../adr/0081-resolve-destinations-at-egress.md).

- **system** (default, `dns.servers: ["system"]`): the operating-system
  resolver (getaddrinfo) on the bounded blocking pool. Because getaddrinfo
  exposes no TTLs, reuse of completed dynamic answers is limited to the
  `systemReuseMs` window.
- **upstream list**: the built-in DNS protocol resolver (hickory, plain UDP
  with TCP fallback) against the configured servers, bootstrapping hostname
  entries once through the system resolver at startup. Cached positive and
  negative answers carry real upstream TTLs clamped to `dns.cache`
  (`minTtlSeconds`/`maxTtlSeconds`; negatives are cached only when an SOA TTL
  backs them, ceiling `negativeTtlSeconds`). Mixing `system` with upstream
  servers is rejected at validation.

Configured static peers — the REALITY cover target and fixed
SOCKS5/NXR/Handoff endpoints — are cached for `staticTtlSeconds` in **every**
mode, including system; the operator owns that staleness trade-off, and static
negative results are never cached. Positive, negative and in-flight entries
share the `maxEntries` budget. If every slot is in flight, additional
lookups can still coalesce under the governor's DNS limit. While the table
exceeds `maxEntries`, completed lookups serve their waiters and release
their slots without caching the answer.

Identical concurrent lookups coalesce into one upstream flight whose waiters
share the result, and every flight holds a `DnsLookup` admission permit from
the resource governor, so connector-side resolution is bounded like every
other resource. Metrics are plain atomic counters. The resolver is installed
once at startup (first-wins); a reload generation keeps the installed
resolver, so any `dns` change requires a restart. Measured effect on the
validation host: 128 concurrent identical lookups produced 2 upstream queries
instead of 315, and the warm p50 fell from 12.9 ms to sub-microsecond; see
[performance.md](performance.md).

## Routing decision structures

Routing keeps exact ordered first-match semantics at every scale. For a rule
list (global or per user group) of 64 or more rules — the measured crossover
from `benches/routing.rs` — the compiled policy builds an adaptive candidate
index at roughly 53 bytes per rule: exact and suffix domain matchers map
normalized values to their rule positions, and one Aho-Corasick pass over the
destination domain covers every keyword matcher. Rules whose domain group is
not fully indexable (no domain conditions, or a regex/asset/empty-keyword
matcher) stay on an always-evaluated list, and index hits are still checked in
rule order, so the decision is byte-identical to the linear scan that smaller
lists continue to use. The measured latency effect is recorded in
[performance.md](performance.md).

## Hot-path topology

Per-connection steady cost: 2 tasks, no per-record allocation, one timer
registration per progress step, no hot-path logging.

| stage | owner | allocations | atomics/locks | syscalls | copies |
|---|---|---|---|---|---|
| accept | 1 task/listener | none steady | FD permit CAS + governor CAS | accept4, setsockopt×5 | 0 |
| REALITY auth | conn task | ClientHello + target buffers; one contiguous server-flight wire buffer | handshake/crypto CAS permits, replay cache shard locks | 1–3 reads, flight write | hello/ALPN parse borrowed; transcript tail sealed directly |
| fallback | conn task | prefix vecs (bounded) | fallback CAS, FD CAS ×2, connect | connect, prefix write, then relay | prefix writes only |
| VLESS request | conn task | 533 B initial buffer; grows only for coalesced payload; accepted domain owned once | 0 | TLS records | Addons/domain/prefetch parsed borrowed |
| routing | conn task | 0 no-DNS hit path | one UUID lookup; group policy shared by Arc | optional bounded lookup through the shared resolver | 0 |
| outbound connect | conn task | one bounded plan, no child dial tasks, IP literals skip DNS | one tag lookup; warm checkout or 1 FD CAS/candidate; lock-free rate + concurrency CAS | checkout or connect | 0 |
| Vision framed uplink | direction task | socket buffer once (grow-only) | 0 in loop | 1 read/refill (≤64 KiB), 1 write/record | AEAD open in place; borrowed Vision decode (0) |
| Vision framed downlink | direction task | socket buffer once | 0 in loop | 1 read/refill, 1 write per packed record set | AEAD seal in place; Vision frames packed |
| Direct transition | both tasks | 0 | 2 atomics + 1 mutex (once) | 0 | pending-drain write |
| raw relay (splice) | direction task(s) | 0 | pool Mutex per take/give_back (2/session) | splice×2/chunk; pipe syscalls ~0 (pool) | 0 (kernel) |
| raw relay (buffered) | direction task(s) | pooled 32 KiB buffer | pool Mutex + semaphore per session | read+write/chunk | 1 userspace copy/chunk |
| teardown | direction tasks | 0 | state CAS | shutdown/close; abort→SO_LINGER+close | 0 |

## LINE-to-LANDING warm transport

Fixed Handoff, NXR, and SOCKS5 peers reuse the adaptive TCP pool described in
[ADR 0007](../adr/0007-adaptive-line-to-landing-warm-connections.md). It
pre-pays only TCP establishment. READY sockets have no user, destination,
protocol credentials, replay state, or session state:

```text
CONNECTING -> READY -> CHECKED_OUT -> SESSION_OWNED -> CLOSED
                  \-> STALE/STOPPED -> CLOSED
```

Checkout transfers the socket and its descriptor/authority permits exactly
once; relay never touches pool synchronization and the socket never returns to
READY. A miss cold-connects immediately and wakes bounded refill. The target
accounts for demand rate, measured connect latency, recent burst, and existing
ready/connecting work; pressure and immutable-generation replacement drain
unused speculative state first.

The controller starts replacing the minimum reserve shortly before it
expires. Each original socket stays available until checkout, replacement
or its hard expiry. [ADR 0083](../adr/0083-renew-the-warm-tcp-reserve-before-expiry.md)
describes the schedule and the limits on overlapping dials.

Handoff and NXR LANDING listeners deliberately accept those quiet sockets in
a separate bounded phase:

```text
ACCEPTED -> PRE_AUTH_IDLE --first byte--> AUTHENTICATING -> AUTHENTICATED
```

`PRE_AUTH_IDLE` owns one byte of read state and a distinct admission permit.
It performs no crypto, replay reservation, DNS, or destination connect. The
first byte anchors the existing short authentication deadline, preventing a
one-byte slowloris from borrowing the longer idle lifetime. Pressure or reload
can reclaim unused idle sockets without disturbing authenticated sessions.
Handoff/NXR write progress is counted: at most one pre-complete retry creates
entirely fresh authentication bytes, and complete write is the irreversible
cutoff because LANDING may already have external side effects.

## Handoff session transfer

When routing resolves an accepted session to a handoff outbound, the session
changes owner instead of being served locally. The boundary is exact: routing
has resolved, no Vision response was written toward the client, the
server-direction record sequence is either zero or one (depending on the
optional fake NST), and no Vision state exists yet. The ownership rule is
**one session, one protocol owner at any instant**:

```text
LINE_OWNED -> HANDOFF_IN_PROGRESS -> LANDING_OWNED | ABORTED
```

- **LINE_OWNED** — the line node holds the full session: both TLS 1.3 record
  layers, the VLESS request, the client socket.
- **HANDOFF_IN_PROGRESS** — LINE exports the continuation state and seals it
  into one single-flight transfer (a fresh ephemeral X25519 exchange against
  the landing node's static key, mixed with the pair PSK, ChaCha20-Poly1305
  over the full transcript). What crosses the channel, by class: both
  directions' current application traffic secrets, record sequences, cipher
  suite, and any pending KeyUpdate response obligation; the routing decision
  (VLESS user id and destination); and the in-flight buffers (client random,
  read-ahead ciphertext the reader already consumed, and prefetched request
  payload). After the transfer write completes, LINE drops its copy of the
  continuation state and holds no TLS or Vision state for the session again.
- **LANDING_OWNED** — LANDING verifies the transfer (header, timestamp,
  replay cache, key agreement, AEAD, consistency checks — in that order),
  reconstructs the record layers, feeds the transferred pending bytes first,
  dials the destination directly, and runs the standard Vision relay. Its
  first sealed record (the VLESS response header and opening Vision frame)
  doubles as the transfer's success signal.
- **ABORTED** — every LANDING-side failure is a silent close with zero
  response bytes. LINE awaits the first downlink byte with a bounded deadline
  (`firstByteTimeoutMs`); its absence — close, stall, or non-TLS bytes — is
  the rejection signal, and LINE resets the client socket with
  `SO_LINGER{on,0}` (RST, never FIN) instead of serving the session locally
  with consumed state.

With [QUIC enabled](../adr/0084-handoff-over-quic-streams.md), a ready
connection can carry several independent TCP sessions. Each stream follows
the same ownership transition. LINE uses bounded copies of the client's
ciphertext and LANDING processes Vision on borrowed stream halves. A Direct
transition takes a raw grant for each direction. The shared UDP socket
remains with Quinn. Only new sessions can change transport.

On a dedicated TCP connection LINE becomes a thin raw relay. It splices client
ciphertext against the handoff socket in both directions without touching a
single TLS record — the session's per-byte cryptographic ownership has moved
to LANDING. A client that resets at teardown (a close with the final
close_notify unread) ends the affected splice direction like an EOF, because
both sockets carry TLS records whose close semantics the endpoints enforce;
every other raw relay keeps the abort-on-reset semantics.

## Descriptor budget

Derived at startup, before any listener is bound:

```text
effective_dynamic_fd_budget = soft_rlimit - fixed_fd_reserve - safety_headroom
```

The fixed reserve is deliberately pessimistic:

| Component | Reserved |
|---|---|
| Listening sockets | one per configured inbound |
| Standard streams and logger sink | 4 |
| Runtime epoll, eventfd and wakers | 16 |
| Uncancellable resolver descriptors | 32 |
| Emergency reserve | 1 |

Resolver descriptors are reserved rather than admitted because a cancelled
`TcpStream::connect` cannot cancel the blocking `getaddrinfo` underneath it;
those descriptors outlive the connection that asked for them. The safety
headroom is `max(soft_limit / 16, 64)` in standard mode; the dedicated
resource mode derives its own larger headroom (see the
[configuration reference](configuration/runtime-and-resources.md#profile)).

Policy:

- **Refuse to start** when the soft limit cannot cover the fixed reserve plus
  a minimum viable dynamic budget of 64 units; the error names the measured
  limit and the required value.
- **Clamp downward and warn once** when the configured peak exceeds what the
  limit permits. The startup `descriptor_budget_report` names both numbers
  and the soft limit that would avoid clamping.

Under no policy does the process start with a configuration it cannot honour
and then discover the problem in `accept4`. `maxConnections` remains a
protocol limit; the descriptor budget simply binds first when it is the
tighter constraint.

The server/runtime adapter derives and owns the one process budget, while
Transport defines its concrete counter and RAII permit mechanism. A permit is
transferred with each admitted socket or pipe and released by that resource's
owner. This keeps the dependency direction Runtime Adapter → Transport:
Transport never imports Runtime merely to account for the descriptors it
owns.

The same direction applies at relay construction. Configuration owns the
serialized `RelayPolicy` and its validation-only aggregate memory ceiling. The
server/runtime composition layer translates that policy once at startup into
`TcpRelayConfig`, the six concrete pool/backend values Transport consumes.
Transport therefore does not import Configuration, and no policy translation
runs per connection or inside a relay loop.

The Linux mechanism boundary is equally concrete: Transport owns backend choice,
Tokio readiness, relay state, pooling, permits, accounting, and retry policy;
`crates/rr-linux` owns only the owned nonblocking pipe descriptors and the
syscall-shaped pipe capacity, `splice`, write-shutdown, and errno operations.
The root crate has no direct `libc` or `rustix` dependency, keeping the hot loop
monomorphic while making the unsafe OS boundary auditable in one place.

That boundary is `#![no_std]` (ADR 0015). Mechanisms normally reach the kernel through
`rustix`'s `linux_raw` backend, report
`rustix::io::Errno` rather than `std::io::Error`, and hand descriptors upward as
`OwnedFd` — the listener leaves `rr-linux` already created, configured, bound and
listening, and Transport moves that descriptor into std and then Tokio by value.
A narrow `std` feature makes those descriptor types identical to `std::os::fd`'s,
which is what keeps the transfer free of `unsafe` above the boundary; disabling
it still compiles every mechanism. The daemon itself remains a std/Tokio
application and still links glibc on the GNU target: this is a boundary
property, not a libc-free binary. Wildcard Handoff UDP sockets use the narrow
packet-info exception in [ADR 0074](../adr/0074-handoff-udp-local-reply-address.md).
On eligible Handoff downloads rr-linux also sets the unsent threshold
described in [ADR 0091](../adr/0091-limit-unsent-handoff-download-data.md).

Raw relay liveness uses a Transport-local reusable idle deadline. TLS record and
application I/O retain their protocol-owned deadline, so Transport does not
import a protocol module merely to time its own readiness operations.

`FdBudget` is a strict upper-bound permit counter: one relaxed load and one
`compare_exchange_weak` on the fast path, no mutex; permits release in `Drop`
through one path; release uses checked subtraction so a double-release bug is
recorded rather than silently absorbed; waiting under pressure is a bounded
`Notify` wakeup, never a poll loop. Conservative unit costs: 1 per inbound
socket, 1 per live outbound candidate (the winner retains that same unit as
the established outbound), and 4 per bidirectional splice relay. Thus the
setup peak is 3 FDs per session and the established TCP peak is 2.

Pressure is entered at 15/16 of capacity and left at 13/16; the hysteresis
gap keeps a burst of releases from re-entering pressure on the next accept.
Pressure logging is transition-based. The process never polls
`/proc/self/fd` for admission.

## Listener recovery

Acceptance is three phases with distinct failure semantics:
`accept → configure → admit`. A per-connection socket-option failure closes
that stream, releases its permit, emits one
`connection_rejected{reason:socketConfiguration}`, and continues accepting.

Accept errors are classified from raw `errno`:

| Class | Errnos | Response |
|---|---|---|
| `wouldBlock` | `EAGAIN` | retry, no log |
| `transient` | `EINTR`, `ECONNABORTED`, `EPROTO`, `ECONNRESET`, `ENETDOWN`, `ENETUNREACH`, `EHOSTDOWN`, `EHOSTUNREACH`, `ENONET`, `ETIMEDOUT`, `EPERM` | retry immediately, bounded log |
| `descriptorPressure` | `EMFILE`, `ENFILE` | emergency-FD recovery, backoff, never terminate |
| `memoryPressure` | `ENOBUFS`, `ENOMEM` | bounded exponential backoff |
| `fatal` | `EBADF`, `ENOTSOCK`, `EOPNOTSUPP`, `EINVAL`, `EFAULT` | terminate this listener only, with errno attached |
| `unknown` | anything else | backoff and retry |

Backoff starts at 5 ms, doubles, and is capped at 500 ms; it resets on the
first successful accept.

One descriptor is held open on `/dev/null` for the process lifetime as an
emergency reserve. Admission bounds only what this process accounts for; a
library, resolver thread, or another process can still consume a descriptor
against the shared `ENFILE` limit. On an unexpected `EMFILE` the reserve is
released, one accept is attempted with a 1 ms bound, the accepted socket is
closed immediately, and the reserve is reacquired. The peer observes a close
rather than a hang. This is a last-resort path, not a substitute for correct
admission.

## Splice descriptors

A bidirectional splice relay creates two pipe pairs; four FD units are
acquired *before* `pipe2`, and the permit is owned by the same object as the
pipes. When units are unavailable the backend declines — safe because it
happens before any byte is transferred, so the caller falls through to the
buffered backend without replaying the connection. If the second pipe pair
fails, the first is closed and all four units are released.

## Removed kernel relay backends

- **sockhash**: removed. It never armed in any production benchmark matrix,
  a privileged A/B showed parity with splice, and the unprivileged production
  deployment model could never arm it. Stale `sockhash`,
  `maxSockhashRelays`, or `maxPinnedMemoryBytes` configuration keys fail
  strict decoding as unknown fields.
- **io_uring**: removed, not implemented. Rationale:
  [decisions/0002-io-uring-removed.md](../adr/0002-io-uring-removed.md).
  Stale `ioUring` or `maxIoUringRelays` configuration keys fail strict
  decoding as unknown fields.

The automatic backend order is splice → buffered; the portable buffered
relay and Linux `splice` require no additional privilege.

## Resource governance

Static per-kind admission semaphores (connection, handshake, crypto,
fallback) plus the lock-free FD budget with pressure hysteresis exist in
every mode. `runtime.profile: "dedicated"` adds machine-aware budgeting
and a two-dimensional (FD + memory) pressure model; see the
[configuration reference](configuration/runtime-and-resources.md#profile).

## Observability

| Event | When |
|---|---|
| `relay_backend_report` | once at startup: one line per backend (configured / supported / runtime-ready / decline reason) |
| `descriptor_budget_report` | once at startup; prints the recommended soft limit |
| `machine_report` | once at startup, dedicated resource mode only |
| `descriptor_pressure_changed` | on a descriptor-pressure transition, never per accept |
| `resource_pressure_changed` | on a combined-state transition, never per sample |
| `accept_error_recovered` | on a recoverable accept error, with raw errno |
| `connection_rejected` | per refused connection, with a closed-vocabulary reason |
| `admission_limited` | per category refused by a limit or by the pressure state |
| `connection_completed` (debug) | per connection: byte counts, per-direction Direct flags, selected backends, handoff delays |

An unused Handoff/NXR warm socket that closes before sending byte one, or whose
old pre-auth generation is retired by reload, is normal lifecycle work rather
than an authentication rejection. It is silent unless debug logging is
enabled; pressure reclamation remains a resource-limit signal. Once byte one
arrives, failures retain the ordinary closed-vocabulary rejection behavior and
short authentication deadline.

No event carries a target, an SNI value, a UUID, a key, or any payload.

## Shared client wire boundary

The VLESS module exposes client-side `encode_vision_tcp_request` and
`decode_response` over the same `UserId`, `Destination`, and Addons model as
the server. These are allocation-free wire operations: the caller owns buffers,
connection establishment, deadlines, and cancellation. Request validation is
atomic with respect to the output buffer; response parsing borrows the header
and preserves all trailing application bytes.

A VLESS response contains a version and a length-prefixed Addons protobuf.
Its second byte is not an error status. A valid header alone must not be used
as proof that an arbitrary peer reached the destination. Route selection and
application-byte commit policy remain above the wire codec.

`role: "client"` wires these codecs to a REALITY client handshake, Vision
framing (including Continue), and loopback SOCKS5 / HTTP CONNECT inbounds.
Multi-LINE groups use sticky primary + hedge selection. Client candidate
ownership is defined by `rr-session::ClientRace` and driven by
`runtime::client::select_client_transport` / the client `LineGroup` path: at
most two authentication attempts, one overall deadline, one selected transport,
and no detached loser. Both candidates stop before destination requests. There
is no mid-session migration and no request replay. See
[ADR 0032](../adr/0032-client-candidates-stop-before-destination-open.md) and
[client configuration](configuration/client.md).

UDP destinations from the client SOCKS5 **UDP ASSOCIATE** path use **XUDP**
(VLESS Mux `0x03` inside Vision) on the same committed LINE. Server egress is
**Direct**, **NXR**, or **Handoff**. LINE owns routing and authorizes every
destination change. [NXR](../adr/0060-xudp-over-nxr-and-handoff.md) resolves
names within the LANDING association. [Handoff](../adr/0069-native-udp-channel-for-handoff-xudp.md)
keeps pending DNS work bounded per listener and session so the shared UDP
listener continues serving other sessions. Neither path falls back to Direct.
See [XUDP and Vision UDP/443](development/xudp.md).

An XUDP association owns its GlobalID lease from pending open through teardown.
Failure and cancellation release the lease automatically; concurrent
associations of the same authenticated user keep independent leases. The
existing grace period starts after the final owner releases the ID. This
ownership bookkeeping is outside datagram forwarding; see
[ADR 0067](../adr/0067-xudp-global-id-leases-follow-association-lifetime.md).
