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
- the **line node** becomes a thin raw relay: it splices client TLS ciphertext
  against the handoff socket in both directions and never touches TLS or Vision
  state for that session again.

| | NXR | Handoff |
| --- | --- | --- |
| landing can read the stream | yes | **yes** (holds transferred session keys) |
| line node after transfer | relays plaintext for the connection's life | thin raw ciphertext splice (no TLS/Vision) |
| LINE↔LANDING hop content | plaintext of the authenticated flow | client TLS ciphertext |
| where session keys live after setup | line node only | **landing** (its memory is part of the secrecy boundary) |
| landing must be trusted with content | yes | yes |

Two consequences follow, and both are worth having:

**Per-byte TLS/Vision work moves to the landing.** After the one-time transfer
the line node's steady state is a splice pump, not AEAD or Vision. That is
edge-compute migration: the public line node sheds crypto CPU when a stronger
private landing is available. Measured evidence lives in
[performance.md](../performance.md#handoff-line-node-offload-measured-single-host).

**The private hop carries ciphertext, not NXR plaintext.** Observers of the
LINE↔LANDING link see TLS record sizes and timing, not payload. That does
*not* mean the landing cannot read the stream — it holds the live session
keys and is inside the session's secrecy boundary. See
[architecture.md](../architecture.md#handoff-session-transfer),
[protocol.md](../protocol.md#handoff-the-internal-session-transfer-hop), and
[threat-model.md](../threat-model.md#handoff-boundary).

## What it costs

The transfer is a cryptographic operation per connection rather than per byte,
so the cost is at setup, not throughput. LINE and LANDING must implement the
same continuation-state contract. A shared release family or unchanged
configuration is not proof of wire compatibility.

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

## Rotating without dropping traffic

Because both machines are yours, Handoff credentials can be rotated with an
overlap window. The landing accepts its current pair plus a bounded list of
retired ones:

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

1. **Landing**: new pair active, old pair listed as previous. Reload. It now
   accepts both.
2. **Line node**: switch to the new `psk` and `landingPublicKey`. Reload. It
   now sends only the new one.
3. **Landing**: delete the retired entries. Reload. The window closes.

Step 3 is not optional. A retired key still opens a sealed transfer while it
is listed, so the forward-secrecy property this rotation exists to restore is
not restored until it is gone. The landing logs
`handoff_rotation_window_open` once per generation while the list is
non-empty, so an unfinished rotation stays visible.

Landing keys are hot, so each of those three reloads is a SIGHUP, and no
connection is dropped by any of them.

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
