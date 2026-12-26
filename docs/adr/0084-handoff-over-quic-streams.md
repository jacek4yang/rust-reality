# ADR 0084: Carry Handoff TCP sessions on independent QUIC streams

Status: Accepted

## Context

LINE can transfer a TCP session before its Vision response. The private
hop only needs ordered bytes in each direction. Even a preconnected TCP
socket starts each new download with its own congestion window. On high
RTT paths a group of short downloads can benefit from reusing a path's
congestion state. UDP may also be impaired independently of TCP.

## Decision

Both operators explicitly configure a dedicated UDP port. As with the
[Hysteria 2 stream mapping](https://v2.hysteria.network/docs/developers/Protocol/),
each TCP session uses one reliable bidirectional [QUIC stream](https://www.rfc-editor.org/rfc/rfc9000.html).
Quinn provides transport framing, congestion control and loss recovery.
The application payload is the existing HND1 transfer followed by the same
client byte stream. Keep public ingress, NXR, native XUDP and destination
selection independent. Neither the Hysteria wire format nor HTTP/3 is used.

### Identity and ownership

Use TLS 1.3 with mandatory mutual certificate validation and ALPN
`rr-handoff/1`. Each endpoint derives two distinct Ed25519 identities from
the active, random 32-byte Handoff PSK with HKDF-SHA256. The salt is
`rust-reality/handoff/quic/identity/v1`. The role name
(`line.handoff.invalid` or `landing.handoff.invalid`) supplies HKDF info
and the certificate name. Each rustls trust store contains only the opposite
role's self-signed certificate. These names never trigger a DNS lookup.
Disable tickets, resumption, early data, migration and QUIC datagrams.

Both holders of the PSK can derive both identities. The certificates bind
the connection to that pair. They give no independent authorization to
open a destination. Each bidirectional stream requires a fresh HND1, including
the static LANDING key agreement, timestamp and common replay cache.
Every transfer takes the current immutable LANDING generation at admission.
Changing the active QUIC identity requires a LANDING restart. Retired keys
retain their existing scope for HND1 and native XUDP OPEN.

This extends [ADR 0028](0028-finalize-the-v2-crypto-provider-set.md) with
Quinn's external rustls/ring transport stack. The Handoff identity module
alone uses rcgen for certificate construction, RustCrypto HKDF and Ed25519
PKCS#8 encoding. Keep the existing providers for REALITY and HND1.
Quinn owns UDP I/O through an accounted socket until its last poller drops.

### Selection and failure

LINE shares one demand-driven carrier per configured outbound and generation.
Use a ready TCP reserve with healthy refills for workloads without recent
bulk transfers. Otherwise dial in the background on the second cold request
in eight seconds. Both cold requests use TCP. A successful relay that moves
at least 128 KiB of ciphertext in either direction also triggers a dial. A completion can warm the pool but cannot
open a stream. One unused handshake can cost more bytes than many small
requests. A permanently warm carrier incurs keepalives and repeated handshakes
at LANDING's idle limit. Retain a quiet connection for ten seconds and
extend that deadline to thirty seconds after bulk use. Suppress repeated
failed dials with capped exponential backoff. Retire idle connections under
pressure or on generation retirement.

### Confirming delivery before submission

Opening a stream and writing a complete request can both succeed locally
during an outage. Even a large response that just arrived cannot prove
delivery of the next request. Before sealing HND1 for QUIC, reserve one
of LINE's stream slots and send only a FIN on a fresh unidirectional stream.
Wait for Quinn to confirm delivery of that FIN. A stop, timeout, lost
connection or generation change cannot authorize a transfer. Discard the
probe and any unsent transfer on cancellation. TCP remains available on
failure, including the normal pool checkout. No proof survives its check.

LANDING discards unidirectional streams within the existing connection
admission and idle deadline. They have no application messages or response
and never acquire a session, open a destination or refresh that deadline.
Only the transport ACK matters. Neither peer acquires another socket.

A successful check costs about one RTT. Bound the wait by the path delay
limit, 350 ms and a quarter of the configured connect timeout. Track the
oldest opening or probe without further ACK progress. New attempts cannot
extend its grace period. Two decreasing ACK samples can widen the delay
limit during recovery. Use the measured FIN delay to avoid waiting for a
smoothed RTT estimate to converge after a sudden recovery. A failure after
the ACK is still possible. Reusing a prior download's recent bytes would
save this RTT but reintroduces stalls at the start of an outage.

A path may make steady progress with few reported losses yet spend seconds
delivering a response. When a new minimum or a rise over 10 ms leaves the
smoothed RTT above twice the minimum and more than 40 ms above it, prefer
TCP for ten seconds if the QUIC minimum is below three quarters of measured
TCP connect latency. Requiring a change prevents an old minimum from
keeping the path in permanent backoff. A simple UDP delay step with an
unchanged minimum near the TCP latency need not wait for that timer.

A loss sample closes after 32 sends or four losses. When at least four
packets and at least a tenth of the sample were lost, pause for five
seconds on a full sample. A shorter sample can arise from a few failed
control packets during a brief outage. Pause for one second in that case.
Neither timer can shorten an existing hold or bypass the next FIN check.

At idle samples compare received QUIC datagram payload bytes with the
client ciphertext forwarded since the preceding idle point. This avoids
counting queued concurrent responses as waste. Repeated expensive batches
increase the cooldown on that carrier up to twenty seconds. A sufficiently
large efficient batch clears the escalation. Small control exchanges cannot
establish that a download path recovered. Aborted responses may contribute
to the difference. The measurement cannot include datagrams lost before
arrival or provide a hard traffic limit.

Keep [ADR 0007](0007-adaptive-line-to-landing-warm-connections.md)'s
irreversible complete-write boundary. A partial QUIC write permits exactly
one fresh cold TCP attempt. After successful submission there is no second
transfer, even if the peer never answers. A QUIC stream reset affects that
session. A connection failure can interrupt all its streams. Silently
replaying them elsewhere could duplicate an application write.

### Bounds and trade-offs

Limit each connection to 32 application streams, 32 one-way probe streams,
2 MiB of receive credit per stream and 4 MiB each of aggregate receive and
send windows. A larger share of the window can help a single bulk transfer
at the cost of larger bursts. Keepalives use a two-second interval. Idle
sampling runs every 500 ms and active sampling every 125 ms. LANDING also
limits carriers from its relay memory policy, charges handshake, idle and
connection admission, and caps application tasks separately from wire
credit. LINE retains TCP as a separate option when stream slots fill.

A carrier with no room for its first stream can starve both transports.
Claim its connection slot against the effective ceiling minus one in the
same atomic acquisition. The remaining slot is available to all sessions.
Closing the carrier on a single refusal can discard the reset and prevent
a later stream from using recovered capacity. Reset only the denied stream.
An idle carrier retains at most one second of its existing idle allowance
after a refusal. Further refusals cannot extend that deadline. After an
admitted session completes, the usual idle interval starts when the last
active stream exits. An active carrier continues serving admitted streams.

Use BBR with bounded reordering tolerance. Short loss detection thresholds
can retransmit much of an already delivered window on reordered paths.
Extra tolerance can delay repair of real loss. There is no continuous
payload duplication or fixed parity overhead. Encryption, acknowledgements,
keepalives and retransmissions still cost CPU and traffic. A traffic cap per
application byte would conflict with reliable delivery during persistent loss.
TCP keeps its splice path. QUIC uses bounded userspace copying and a
single raw transition per direction. There is no promise of faster operation
on every path or seamless migration after an outage.
