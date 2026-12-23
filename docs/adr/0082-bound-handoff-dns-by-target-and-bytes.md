# ADR 0082: Bound Handoff DNS by target and bytes

Status: Accepted

## Context

Every Handoff uplink carries its destination. Charging one pending lookup
per datagram exhausts a session's 16 slots halfway through a 32-packet burst
to a single new name, even when the resolver coalesces upstream requests.
After resolution, repeatedly consulting a system resolver for an unchanged
target can fill the queue again.

## Decision

This supersedes only the Handoff pending-datagram limit in
[ADR 0081](0081-resolve-destinations-at-egress.md) and specifies how long
LANDING retains the selected UDP destination. LINE authorization, DNS
ownership, wire formats and the datagram size limit stay unchanged.

After authentication and reassembly, group waiting datagrams by session,
ASCII case-insensitive name and port. Resolve and select an address once per
group. Apply independent limits before retaining a datagram.

| Resource | Per session | Per listener |
| --- | ---: | ---: |
| Outstanding lookups | 16 | 128 |
| Waiting datagrams | 64 | 512 |
| Waiting payload bytes | 120,416 | 963,328 |

The byte budgets still fit exactly 16 and 128 maximum-size datagrams.
The separate packet limits bound metadata for small datagrams. Drop excess
datagrams without blocking the listener. Drain a successful group in arrival
order under the existing egress send policy. A lookup failure discards the
group. Closing or expiring a session releases its queued payloads immediately.
An outstanding lookup can occupy its listener slot until completion or
timeout. Both session identity and group identity must match on delivery.

Only the most recent target can retain a selected address. A change of
name or port, including a switch to a numeric target, clears that selection.
An earlier group's answer can only deliver its own pending traffic. Reuse
ends at the resolver's absolute expiry, including any configured system
reuse interval. With no TTL and no shared reuse interval, bind only this
continuous flow for at most one XUDP idle interval (60 seconds). A zero
effective TTL expires immediately. Traffic never extends these deadlines.

## Consequences

The default system resolver still shares no completed answer across
sessions. An active UDP flow can retain its selected address for up to
60 seconds after a system mapping changes. Metadata for small datagrams
can grow within the new packet limits. Numeric traffic and other sessions
can progress while a lookup is pending. The gated DNS burst test in
`tests/support/egress_dns.rs` exercises both properties with a numeric
round trip before releasing the pending DNS response.
