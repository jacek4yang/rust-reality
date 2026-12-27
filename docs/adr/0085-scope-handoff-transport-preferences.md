# ADR 0085: Scope Handoff transport preferences to repeated transfers

Status: Accepted

## Context

[ADR 0084](0084-handoff-over-quic-streams.md) lets LINE share QUIC congestion
state across transfers. Each submission needs a fresh delivery check. Using
a single large completion as an outbound-wide signal made unrelated short
requests pay for that check. A burst that drained a small TCP reserve could
also divert enough traffic to hide demand from its controller.

## Decision

This supersedes the scheduling preference in ADR 0084. Keep the authenticated
carrier, per-transfer FIN confirmation, replay boundary and generation
ownership unchanged. The first large completion still warms the connection.
Keep the retention clock separate from the decision to use that connection.

Track a keyed fingerprint of inbound, authenticated user and destination
including port. Store at most 32 recent large-transfer hints per outbound
in a direct-mapped table. Only a matching fingerprint can use a hint.
Eviction loses an optimization. These values never select a route or grant
authority. Keep neither a copy of the credential nor an address in the table.

Prefer healthy TCP until two consecutive large completions for this key
within the bulk retention interval. A small completion for the same key
clears its entry. Each subsequent large completion refreshes the preference
for at most two attempts during that interval. The second attempt allows
the next client connection to overlap the preceding stream's FIN. With
only one attempt a serial download workload can alternate carriers. No
attempt consumes another request's delivery proof.

A healthy pool that has established connections and can grow continues
to observe checkout misses. Failed refills and exhausted capacity leave
the existing cold-demand path available. While a stream is in flight,
unchanged receive counters can favor TCP before a new probe. The current
counter overrides the sampler. This observation can only decline QUIC.

A stream waiting for its final acknowledgement can otherwise leave
recovery entirely to the transport retransmission timer. After one
second of silence, demand may send one empty unidirectional FIN using
the existing stream and pressure limits. Return to TCP immediately.
The existing pending counter prevents repetition without ACK progress.
This adds no timer or task and grants no delivery proof to a transfer.

## Capacity and consequences

Extend [ADR 0083](0083-renew-the-warm-tcp-reserve-before-expiry.md) for
Handoff only. After the first successful fill, a slow peer can receive one
additional batch within the same READY, connecting, pressure and descriptor
limits. Demand, an unsuccessful dial or pressure cancels eligibility.
The surplus has its own bounded deadline. Only measured demand may grow
the steady target. Only the minimum reserve receives early renewal.
A generation restart can repeat the startup cost at both ends.

A shared QUIC stream window can deliver bursts faster than LINE can drain
a default UDP receive queue. Ask for kernel queue space up to the aggregate
receive window on the LINE endpoint. Use the normal unprivileged socket
option and leave a larger default alone. The kernel may cap or deny the
request. The queue is additional potential kernel memory per active
outbound. Socket ownership, LANDING listeners, native XUDP and host policy
are unchanged.
