# ADR 0078: Isolate blocked Handoff UDP egress

Status: Accepted

## Context

One LANDING receive task serves all sessions on a UDP listener. Waiting
for one destination's send buffer to drain suspends every other receive,
including new OPENs, expiry and shutdown. A downlink task waiting to
write while holding a channel lock can stall the same listener indirectly.
Neither RTT nor an absolute transfer rate identifies this condition.

## Decision

Give each addressed send one nonblocking attempt. Call the kernel directly
through rr-linux so that a freshly bound socket can send before Tokio has
observed it writable. Preserve the wildcard source selected under
[ADR 0074](0074-handoff-udp-local-reply-address.md). The connected LINE
socket belongs to one association and retains its asynchronous send.

On local EAGAIN or ENOBUFS, abandon the affected datagram, count the
event and keep the session. Fragments already sent can expire normally.
There is no pending writer, per-user penalty, additional queue or descriptor.
For an unsent MTU probe keep its retry deadline and undo only its path
attempt. Preserve packet counters, late ACKs for earlier transmissions
and the separate EMSGSIZE handling.

## Evidence and limits

[Six alternating pairs and separate syscall traces](../../benchmarks/evidence/handoff-udp/blocked-egress.json)
used two warmed associations. With neighbour resolution pending on one,
the median time for one echo on the other fell from 2878.74 to 1.33 ms.
The traced run skipped 47 blocked sends out of 140. Healthy window-16
throughput changed by +1.13% and p99 latency by +0.76% (paired medians).
These short runs establish isolation under local backpressure. They cannot
establish bandwidth fairness, WAN performance or guaranteed delivery.

The network namespace regression requires actual send pressure before
testing another established association, a new OPEN and recovery on the
original association. Revisit if drops increase under ordinary mixed load
or if sustained readable traffic delays other work.
