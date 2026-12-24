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
open a destination. Each stream still requires a fresh HND1, including
the static LANDING key agreement, timestamp and common replay cache.
Every stream takes the current immutable LANDING generation at admission.
Changing the active QUIC identity requires a LANDING restart. Retired keys
retain their existing scope for HND1 and native XUDP OPEN.

This extends [ADR 0028](0028-finalize-the-v2-crypto-provider-set.md) with
Quinn's external rustls/ring transport stack. The Handoff identity module
alone uses rcgen for certificate construction, RustCrypto HKDF and Ed25519
PKCS#8 encoding. Keep the existing providers for REALITY and HND1.
Quinn owns UDP I/O through an accounted socket until its last poller drops.

### Selection and failure

LINE establishes a single connection on demand per configured outbound and
generation. A cold request immediately takes TCP. A ready path must have
recent acknowledgement progress, acceptable RTT relative to TCP where
available, no recent excessive loss and available stream credit. Sample ACKs
independently of checkouts. An old ACK discovered after a long silence must
never make the first new request look healthy. Suppress repeated failed
dials with capped exponential backoff. Release idle transports and stop
speculation under pressure or on generation retirement.

Observe the reverse path too. At an idle sample compare all received QUIC
datagram payload bytes since the preceding idle sample with the client
ciphertext forwarded for that batch. This avoids counting queued concurrent
responses as waste. Expensive batches trigger a cooldown for new streams.
Aborted responses may contribute to the difference. The measurement cannot
include datagrams lost before they arrive or provide a hard traffic limit.

Keep [ADR 0007](0007-adaptive-line-to-landing-warm-connections.md)'s
irreversible complete-write boundary. A partial QUIC write permits exactly
one fresh cold TCP attempt. After successful submission there is no second
transfer, even if the peer never answers. A QUIC stream reset affects that
session. A connection failure can interrupt all its streams. Silently
replaying them elsewhere could duplicate an application write.

### Bounds and trade-offs

Limit each connection to 32 application streams, 1 MiB of receive credit per
stream and 4 MiB each of aggregate receive and send windows. LANDING also
limits carriers from its relay memory policy, charges handshake, idle and
connection admission, and caps application tasks separately from wire
credit. LINE retains TCP as a separate option when stream slots fill.

Use BBR with bounded reordering tolerance. Short loss detection thresholds
can retransmit much of an already delivered window on reordered paths.
Extra tolerance can delay repair of real loss. There is no continuous
payload duplication or fixed parity overhead. Encryption, acknowledgements,
keepalives and retransmissions still cost CPU and traffic. A traffic cap per
application byte would conflict with reliable delivery during persistent loss.
TCP keeps its splice path. QUIC uses bounded userspace copying and a
single raw transition per direction. There is no promise of faster operation
on every path or seamless migration after an outage.
