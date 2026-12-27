# Handoff

English | [简体中文](../../zh-CN/configuration/handoff.md)

The same two-machine topology as [line and landing](line-landing.md), with a
different ownership of the live TLS session after the transfer.

## What it changes

With NXR, the line node terminates the client's session, then relays the
authenticated flow as plaintext to the landing. The landing sees everything
and dials the destination. Session keys never leave the line node.

With Handoff, the line node terminates the client's *handshake*, finishes
VLESS decode and routing, then transfers the whole live TLS session to the
landing in one sealed message: current traffic secrets, record sequences, cipher
suite, an owed KeyUpdate response, routing decision, and pending buffers. After a
successful transfer:

- the **landing** reconstructs the TLS 1.3 record layers, holds the session
  keys, dials the destination, and runs the standard Vision relay;
- the **line node** forwards the client's TLS ciphertext in both directions.
  It can splice TCP sockets or copy bytes through a reliable QUIC stream.
  LANDING owns the client TLS and Vision state in both cases.

| | NXR | Handoff |
| --- | --- | --- |
| landing can read the stream | yes | **yes** (holds transferred session keys) |
| line node after transfer | relays plaintext for the connection's life | forwards client ciphertext |
| LINE↔LANDING hop content | plaintext of the authenticated flow | client TLS ciphertext |
| where session keys live after setup | line node only | **landing** (its memory is part of the secrecy boundary) |
| landing must be trusted with content | yes | yes |

**Per-byte client TLS and Vision work moves to the landing.** QUIC adds
its own packet encryption and congestion control on the private hop. The
TCP splice measurements apply to the TCP path. See
[performance.md](../performance.md#handoff-line-node-offload-measured-single-host).

**The private hop carries ciphertext.** Observers can still see traffic
sizes and timing. The landing holds the live session keys and can read the
stream. See
[architecture.md](../architecture.md#handoff-session-transfer),
[protocol.md](../protocol.md#handoff-the-internal-session-transfer-hop), and
[threat-model.md](../threat-model.md#handoff-boundary).

## What it costs

LINE seals each transfer attempt and LANDING verifies it before dialing.
Both nodes must implement the same continuation-state contract. A shared
release family or unchanged configuration is not proof of wire compatibility.

## The keys

Handoff needs two independent secrets, and they play different roles:

| value | on the line node | on the landing |
| --- | --- | --- |
| `psk` | `outbounds.<name>.psk` | `landing.psk` — the same value |
| the landing's key pair | `landingPublicKey` — public half | `privateKey` — private half |

Generate them separately:

```shell
rust-reality generate psk       # the shared pre-shared key
rust-reality generate x25519    # the landing's own pair
```

The `psk` authenticates the line node to the landing. The key pair is what
seals the transfer, and only the landing's private half opens it.

Do not reuse the REALITY key pair for the landing. They protect different
things, and the validator refuses the reuse whenever it can see both values in
one file.

## The landing node

```json
{
  "role": "landing",
  "listeners": [
    {
      "port": 7443,
      "ip": "ipv4Only",
      "ipv4": "10.0.0.2"
    }
  ],
  "landing": {
    "protocol": "handoff",
    "psk": "IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI",
    "privateKey": "REREREREREREREREREREREREREREREREREREREREREQ"
  }
}
```

`privateKey` here is the private half. The line node gets the public half, and
if the value in this file also appears in the line node's file, they are
swapped.

## The line node

```json
{
  "role": "entry",
  "listeners": [
    {
      "port": 443
    }
  ],
  "reality": {
    "cover": "www.microsoft.com:443",
    "privateKey": "ERERERERERERERERERERERERERERERERERERERERERE"
  },
  "users": [
    {
      "id": "11111111-1111-4111-8111-111111111111",
      "shortIds": [
        "0123456789abcdef"
      ],
      "label": "alice"
    }
  ],
  "outbounds": {
    "landing-1": {
      "type": "handoff",
      "address": "10.0.0.2",
      "port": 7443,
      "psk": "IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI",
      "landingPublicKey": "MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM"
    }
  },
  "routing": {
    "default": "landing-1"
  }
}
```

Two optional deadlines are available when the path between the nodes is slow
or unreliable:

| field | default | meaning |
| --- | --- | --- |
| `connectTimeoutMs` | 10000 | dialling the landing |
| `firstByteTimeoutMs` | 15000 | waiting for the landing's first byte |

Leave them alone unless a measured problem says otherwise.

With the default `warmTcp` setting, LINE can prepare one extra batch of
TCP sockets after filling the minimum reserve. This applies only at startup
of a Handoff pool with no requests yet, measured connect time at least
50 ms, healthy refills and sufficient descriptor headroom. The usual
limits still apply. A small first request can leave spare sockets available
for a follow-up burst for up to one second. Later requests cannot extend
that window. The original deadline, the shorter of the shrink delay and
half the socket lifetime, still applies. Only observed demand drives
replenishment. A reload creates a new pool and can incur this cost again.

With one to three effective CPUs the shared warm TCP policy allows up to
32 simultaneous dials per pool. One CPU submits at most eight per pass,
two or three CPUs at most 16. A high request rate on a slow path can keep
several batches in flight. The minimum reserve stays at four.

Before overlapping batches, the pool checks for enough descriptor headroom
for two address candidates per pending dial. With little headroom it limits
new work to one batch at a time. Actual descriptor or memory pressure can
still suspend refills and clear idle sockets.

On a Handoff hop with measured TCP setup time of at least 50 ms, LINE
can replace some idle connections once, eight seconds after a burst.
Checkouts less than 100 ms apart count together. The limit is the smallest
of the group size, the steady pool target and one refill batch. A hit
above the refill watermark can advance this deadline without triggering
an immediate dial. A fresh connection that fills a missing reserve slot
also counts toward the refresh. An old connection can still serve a request
while its replacement connects.
These extra TCP handshakes and closes cost traffic even if the user
does not return. Without another checkout the pool keeps its usual
renewal schedule. This can reduce delays after a short pause. It does
not guarantee a fresh connection after a longer idle period.

## TCP download batching on LINE

On Linux, LINE can briefly defer its next read during a sustained
Handoff TCP download using splice. After the first 2 MiB, LINE checks
how long each subsequent 2 MiB window takes. If it takes at least
128 ms, closely spaced short chunks can trigger a one-millisecond wait
after LINE has forwarded the available chunk. A faster window turns
batching off. Actual scheduling delay can exceed one millisecond.
This saves CPU on some limited links. Data immediately following a
burst on the same connection can take slightly longer to arrive.
See [ADR 0095](../../adr/0095-batch-small-handoff-download-reads.md).

## TCP download send buffers

On Linux a Handoff LANDING can increase the send buffer toward LINE for a
large Vision Direct download using splice. The startup checks require
`net.ipv4.tcp_wmem` to end at 4 MiB and `net.core.wmem_max` to allow a
4 MiB request. Linux normally doubles that request to 8 MiB and turns off
automatic sizing for this socket. No sysctl is changed. Restart after
changing either limit to refresh the startup decision.

Only a blocked write after at least 4 MiB of raw download is eligible.
A transfer reaching that check in under 100 ms keeps automatic sizing.
The socket must already have grown to 4 MiB. If it is still growing,
one more check is possible after another 4 MiB. Resource pressure or a
full budget skips the change. The budget covers up to 16 live sessions,
each charged 8 MiB, within 1/64 of detected memory capped by cgroup
`memory.high` when available. These are nominal socket limits. Actual kernel
memory can differ and queued data can outlive a closing connection.

A full link can also trigger the increase. To reduce the backlog on
these links, LANDING requests a 2 MiB `TCP_NOTSENT_LOWAT` on that socket
after increasing the buffer. This controls when the socket accepts more
data waiting for its first transmission. Bytes already sent and awaiting
acknowledgement still use the larger buffer. The threshold can be exceeded
and does not cap the total queue or the transfer rate.

LANDING checks `net.ipv4.tcp_notsent_lowat` at startup. Only the Linux
default of `4294967295` enables this additional request. A custom or
unreadable value leaves the namespace policy in force. If the request
fails, the transfer continues with the larger send buffer. Restart
LANDING after changing this setting.

When both requests succeed, LANDING can check local TCP delivery and
delay on blocked writes after another 1 MiB of confirmed progress.
When the estimated path needs at most the original capacity, LANDING
responds to smaller increases in delay. It can reduce the buffer once
during startup to limit queueing for other connections.
The target stays at or above 4 MiB unless the measured bandwidth-delay
product is below 2 MiB. In that range the target is twice the estimate,
with a minimum of 3 MiB. If delivery improves
and the queue drains, LANDING can restore the larger buffer once,
subject to resource pressure. The session keeps its full budget charge.
Missing kernel measurements stop the adjustment. No probes cross the
network. Some startup delay can still affect concurrent requests.
See [ADR 0096](../../adr/0096-adjust-handoff-download-queues.md).

Short requests, framed downloads, buffered copy, uploads and QUIC keep
the system defaults. Disabling splice also disables this increase.

## Optional QUIC streams for TCP

QUIC is **off by default**. To enable it for the examples above, add
`"quicPort": 7444` inside LANDING's `landing` object and LINE's
`outbounds.landing-1` object. Keep TCP 7443 reachable. Client settings and
the native XUDP channel on UDP 7443 stay unchanged.

Each LANDING QUIC connection uses one connection slot. Each application
stream uses another. The listener admits a new QUIC connection only when
at least one slot will remain for traffic. A connection ceiling of one
therefore leaves only TCP available for new sessions. If other traffic
takes that slot, LANDING resets the refused stream. An idle connection
can be reused if capacity returns within one second and before the
original idle deadline. More refusals cannot extend this interval.
Existing active streams keep their slots.

1. Choose a dedicated UDP port from 1 to 65535. It must differ from the
   effective XUDP port on both ends. If `udpPort` is omitted, XUDP uses
   `port` on LINE and each listener's port on LANDING.
2. Run `rust-reality check --config config.json` on each node. Allow UDP
   7444 on LANDING only from the LINE addresses. Drain and restart LANDING,
   then reload LINE. To disable QUIC, remove the field and reload LINE
   first, then drain and restart LANDING with its field removed.
3. From one user on the same inbound, finish two consecutive downloads of
   at least 128 KiB each to the same host and port. Allow time for the
   background handshake. Within 30 seconds start another connection and
   check `handoff_transport` in LINE's debug log.

One successful transfer of at least 128 KiB of ciphertext in either
direction can warm QUIC. With a healthy TCP reserve, two consecutive
large completions within 30 seconds for the same inbound, user and
destination let LINE try QUIC for up to two more sessions while the
previous stream drains. Each further large completion renews that preference.
A smaller completion clears the preference and breaks the streak. If a
five-second TCP preference is already in effect, a small response neither
ends nor extends it. Two more consecutive large completions are needed
to prefer QUIC again. The bounded history
can evict a preference early. Other users keep their own routing history.

For repeated transfers, LINE compares completion times in the same
direction when sizes differ by at most 25% of the reference. It skips a
comparison if the reference finished in the second half of the current
transfer. If QUIC takes longer than a recent TCP transfer by more than
both 50 ms and half the TCP time, LINE favors healthy TCP for five seconds.
A faster comparable QUIC completion can end the wait early. After 30
seconds without a new TCP sample, LINE uses the latest QUIC completion
as a reference. If the next comparable transfer takes more than twice
as long and adds over 250 ms, LINE gives TCP another chance. These
measurements use real sessions and send no extra test payload. Completions
under resource pressure still inform path choice. They cannot start a
background dial or extend the bulk retention interval.

When a healthy TCP pool temporarily runs out and can grow, new short
requests still count towards TCP demand. Without a usable reserve or
room to grow, the second cold request in eight seconds starts a background
QUIC dial. Both cold requests take TCP. Each outbound shares one QUIC
connection. Each direction has 4 MiB of shared receive credit. One stream
can use up to 3 MiB on LINE for downloads or 2 MiB on LANDING for uploads.
On LINE, the kernel may grant up to 4 MiB of receive queue
space for that socket, subject to local socket limits. The application
does not change system settings.

LINE sends keepalives at two-second intervals during silence. It normally
releases the connection after ten seconds without streams, extended to
30 seconds after bulk use. Pressure, reload or peer closure can end it earlier.

Before sending a session on QUIC, LINE waits for LANDING's transport to
acknowledge a fresh empty unidirectional stream. This costs about one RTT
when healthy. The wait is capped at 350 ms and one quarter of
`connectTimeoutMs`. With a healthy TCP pool, LINE also takes the shorter
of the measured TCP connect time and QUIC RTT, then allows that time plus
the larger of 50 ms and half that time. The shortest limit wins. If the
check fails, LINE can still use a warm TCP socket.
The check contains no client data and cannot open a destination. An outage
after confirmation can still interrupt the session.

When an active stream stops receiving, LINE can prefer a healthy TCP
pool for new requests before waiting on another QUIC check. After one
second of silence, new demand can also trigger one empty QUIC probe
without delaying TCP. Another such probe requires ACK progress.
A later transfer must still pass its own delivery check.

A stalled download can also trigger recovery without a new request.
After at least 128 more QUIC STREAM frames, LINE may send up to ten
empty unidirectional streams on the same connection. This requires
silence for at least 500 ms and three RTTs, spare stream capacity and
no resource pressure. Attempts are at least 500 ms apart and stop on
ACK progress or when the connection goes idle. This can help QUIC
resume after a short interruption. It cannot move a live stream to TCP
or extend its deadline.

During setup, stream exhaustion, missing ACK progress or a loss cooldown,
new sessions take TCP immediately. When a new low or rising RTT reveals
severe jitter relative to TCP, LINE can favor TCP for ten seconds.
Once QUIC has no active streams, LINE compares the datagram payload bytes
received in that batch with ciphertext delivered to clients. If at least
128 KiB arrived and the extra bytes exceed 25% of the delivered volume,
LINE stops assigning streams to that connection for five seconds. Repeated
expensive batches extend this to ten and then twenty seconds. An efficient
batch of at least 128 KiB resets the penalty. This check cannot count
packets lost before arrival or cap an ongoing download.

Each bidirectional QUIC stream carries one Handoff session. LANDING applies its current
HND1 credentials to each new stream and shares the replay cache with all
TCP listeners. If a QUIC write provably stopped short of a complete HND1
message, LINE can make one fresh, separately sealed attempt on a new TCP
connection. Once the complete message has been written, LINE never replays
it on another transport. An established session cannot migrate to TCP.
A failed session needs a new client connection. See
[ADR 0084](../../adr/0084-handoff-over-quic-streams.md)
and [ADR 0085](../../adr/0085-scope-handoff-transport-preferences.md).

## UDP (XUDP) over the native channel

An XUDP association stays on LINE. LINE handles REALITY/Vision/XUDP and
authorizes each new or changed destination using its routing rules, including
GeoIP, GeoSite and Block. The [native UDP channel](../../adr/0069-native-udp-channel-for-handoff-xudp.md)
carries only authorized datagrams. LANDING needs no routing assets.

For a domain destination, LANDING resolves the original name using its own
[`dns.servers`](dns-and-network.md#routing-and-dns). Datagrams for the same
name and port in one session share a pending lookup. Each session can hold
up to 64 datagrams and 120,416 payload bytes across 16 lookups. Each listener
allows up to 512 datagrams and 963,328 payload bytes across 128 lookups.
LANDING drops excess datagrams and discards the waiting group on lookup
failure. Other traffic can continue. See [ADR 0082](../../adr/0082-bound-handoff-dns-by-target-and-bytes.md).
Replies carry the actual source IP
and port. Blocked destinations never reach LANDING and LINE never falls back
to Direct.

The channel uses the same `psk` and landing key pair as TCP, with its own
key schedule. Each association opens one session with a fresh ephemeral key.
Datagrams are sealed with ChaCha20-Poly1305 and protected against replay. The
path MTU between the nodes is discovered automatically (padded probes from a
conservative 1200 bytes, backing off on loss or ICMP, re-probing
periodically). Datagrams larger than the path allows are fragmented and
reassembled inside the channel, never IP-fragmented. Clients need no
configuration.

LINE can send up to four complete replies from one association in a single
Vision write. It only reads packets that are ready and never waits to fill
a batch. Each reply retains its own source address and datagram boundary.
See [ADR 0076](../../adr/0076-batch-ready-handoff-replies.md).

**Local congestion.** If a LANDING UDP send would block, LANDING skips
that datagram and keeps the session open. Other sessions can continue
using the listener. A locally blocked MTU probe does not count as path
loss. See [ADR 0078](../../adr/0078-isolate-blocked-handoff-udp-egress.md).

**Opening a channel.** LINE sends the first datagram immediately. If DATA
or FRAG packets arrive before OPEN, LANDING can briefly hold their ciphertext
for less than 250 ms (up to 32 packets and 32 KiB per listener).
Only an authenticated OPEN on the same listener with
the same session ID, source IP and port, and local destination IP can release
those packets for the usual authentication, replay checks and reassembly.
Early packets can still be lost if the buffer fills or they expire.

OPEN_ACK confirms the channel only. Until LINE receives confirmation, it
retries OPEN with the original sealed packets of the first nonempty datagram.
If a path MTU reduction prevents that retry, LINE discards the cached
packets. Later datagrams never replace them.

**Channel recovery.** After confirmation, unanswered uplink traffic triggers
small authenticated checks. After three unanswered checks, LINE tries a
fresh channel to the same address using the existing client connection.
This normally starts about 4.5 seconds after the first unanswered uplink.
The new OPEN must succeed within `connectTimeoutMs`. A peer CLOSE ends the
association. The public UDP source port may change. Applications must
tolerate loss, delay and duplication, especially across a process restart.
See [ADR 0075](../../adr/0075-handoff-udp-channel-recovery.md).

The following fields are optional.

| where | field | default | meaning |
| --- | --- | --- | --- |
| line node, Handoff outbound | `udpPort` | `port` | landing UDP port of the channel |
| line node, Handoff outbound | `udpMtu` | automatic | fix the IP MTU toward the landing (576–9000) and disable MTU discovery |
| landing, `landing` block | `udpPort` | each listener's port | UDP port the landing binds |
| landing, `landing` block | `udpMtu` | automatic | fix the IP MTU toward the line node |

**Firewall.** With the defaults the landing listens on UDP at the same address
and port number as TCP (`10.0.0.2:7443/udp` in the example above) and logs it as
listener `landing/udp`. Allow that UDP port from the line nodes' addresses only.
Allow the landing's outbound UDP to the Internet, and the line node's outbound
UDP to the landing. Handoff XUDP needs direct egress on the landing. A landing
whose egress is a SOCKS5 or NXR outbound refuses the channel, and UDP through it
fails closed.

**Multiple local addresses.** With a wildcard listener, LANDING replies to
each LINE from the local IP that received its authenticated OPEN. This works
when several LINE nodes reach different addresses on one VPS. The route to
the UDP destination still selects the public egress address. An explicitly
bound listener keeps its configured same-family egress address.

**Multiple LANDINGs.** Each LINE can route independent XUDP associations to
different LANDINGs. One association can reach multiple destinations through
the same outbound tag. If a new destination selects a different tag, LINE
closes the association before forwarding that datagram. Open a new association
for the other route.

**Upgrading.** Upgrade LANDING first, then LINE. A receiver that supports
only numeric UDP destinations can acknowledge OPEN and still drop datagrams
addressed by name. Verify both an IP and a domain through the channel.
TCP Handoff and client configuration are unchanged.

## What must agree

| line node | landing node | must |
| --- | --- | --- |
| `outbounds.landing-1.psk` | `landing.psk` | be equal |
| `outbounds.landing-1.landingPublicKey` | public half of `landing.privateKey` | be a pair |
| `outbounds.landing-1.port` | `listeners[].port` | be equal |
| `outbounds.landing-1.udpPort` (default `port`) | `landing.udpPort` (default listener port) | be equal |
| `outbounds.landing-1.quicPort` | `landing.quicPort` | match to enable QUIC |

`check` reads one file and cannot verify a key *pair* across two machines. A
mismatched pair produces a transfer the landing cannot open, which is a
connection that fails after authentication rather than a validation error.

## Deploying and rolling back the current contract

The current transfer uses `HND1` framing, protocol version **1**, and
continuation-state version **3**. The framing version does not imply acceptance
of older state versions. Version 3 transfers each direction's current traffic
secret and next record sequence, plus any pending KeyUpdate response, and adds
an explicit session kind, an inbound tag, and a policy snapshot section.
LANDING can then answer KeyUpdate requests and derive later traffic
generations. Only the TCP Vision session kind is accepted. XUDP no longer uses
the transfer (see the UDP section above), and a landing rejects an XUDP
continuation.

Older sealed blobs are rejected by this build, not converted:

- Version 1 contained only derived keys and IVs and cannot retain KeyUpdate
  state.
- Version 2 transferred KeyUpdate-capable TCP secrets without session kind or
  policy snapshot; this build does not silently reinterpret it as XUDP.

There is one current parser, with no negotiation, downgrade, or conversion.
A LINE and LANDING with mismatched continuation-state versions reject the
transfer. The receiving side rejects a mismatched header before reading the
body or connecting the destination. It closes without response bytes, so the
affected client connection fails. Retired PSKs or private keys permit
credential rotation only, not mixed state versions.

For a contract-changing upgrade:

1. Validate both configurations with `rust-reality check --config config.json`.
   This checks each file, not the remote binary contract.
2. Stop admitting new sessions to the affected LINE/LANDING pairs. Drain their
   active sessions and retire their unused warm TCP connections before replacing
   either process. A forced shutdown terminates remaining sessions.
3. Deploy both ends with the same current contract before reopening admission.
   In a multi-node topology, every selectable LINE→LANDING pair must agree.
   Separate cohorts are safe only when routing cannot cross their contracts.
4. Qualify the exact binaries together, including requested and later KeyUpdate,
   before returning the cohort to service.

Rollback crosses the same drain boundary. Stop new version-3 sessions and drain
or terminate them, then restore a matching earlier binary pair before reopening
admission. An earlier binary cannot import version-3 state or take over a live
LANDING-owned session. Existing sessions continue only while their original
owners remain running. Do not roll back one reachable endpoint independently.

## Rotating Handoff keys

HND1 accepts the current keys and a bounded list of retired keys during
rotation. The example below changes both keys.

```json
{
  "landing": {
    "protocol": "handoff",
    "psk": "VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVU",
    "privateKey": "REREREREREREREREREREREREREREREREREREREREREQ",
    "previousPsks": ["IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI"],
    "previousPrivateKeys": ["ERERERERERERERERERERERERERERERERERERERERERE"]
  }
}
```

1. On LANDING, activate the new keys and list the old ones as previous.
   If QUIC is enabled and the active `landing.psk` changes, drain the
   landing and **restart** it. Otherwise reload it.
2. On every LINE, update the outbound `psk` and `landingPublicKey`, then
   reload. Verify new sessions before closing the rotation window.
3. On LANDING, remove the retired entries and reload.

Only the active PSK determines the two QUIC TLS identities.
`previousPsks` covers HND1 transfers and native XUDP OPEN messages.
While the active PSKs differ, LINE can use TCP if LANDING still accepts
its HND1 credentials. To keep service available, route new sessions to
another landing before draining the one being restarted.

Step 3 is not optional. A retired key still opens a sealed transfer while it
is listed, so the forward-secrecy property this rotation exists to restore is
not restored until it is gone. The landing logs
`handoff_rotation_window_open` once per generation while the list is
non-empty, so an unfinished rotation stays visible.

Changing only `landing.privateKey`, `previousPrivateKeys`, or `previousPsks`
takes effect on reload. Existing sessions keep their original keys.

## Choosing between NXR and Handoff

Use **NXR** when any of these is true:

- the landing is a machine you control as fully as the line node, and you
  would rather have the simpler hop;
- session keys must never leave the line node (NXR transfers no key material;
  the private hop then carries plaintext after its one-time authentication).

Use **Handoff** when any of these is true:

- the public line node is CPU-constrained and a stronger private landing can
  absorb per-byte TLS/Vision work;
- you want the LINE↔LANDING hop to carry client TLS ciphertext rather than
  NXR plaintext.

Do **not** choose Handoff because you distrust the landing's ability to read
content. After a successful transfer the landing holds the live session keys
and can read the stream; a seized landing is inside the secrecy boundary.
Both topologies still require a firewall-restricted landing listener and a
landing you trust with the destinations it dials.

Both topologies are otherwise identical to operate, and the entry node's
configuration differs by one outbound `type` and one extra key.
