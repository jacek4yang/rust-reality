# ADR 0076: Batch ready Handoff replies after reassembly

Status: Accepted

## Context

[ADR 0069](0069-native-udp-channel-for-handoff-xudp.md) carries datagrams
between LINE and LANDING. An encrypted packet may contain just one fragment.
On an MTU 1500 path, even a channel limit of 1472 bytes can require two
packets for a 1452-byte application datagram. A drain restricted to DATA
packets missed nearly all of this workload. Advancing MTU probes on every
fragmented send also left most of the work in place.

## Decision

Use the backlog of one authenticated Handoff association as a local signal.
After the first complete reply, LINE tries at most six additional nonblocking
receives. Each goes through the same authentication, replay and reassembly
path. Two packets per additional reply cover the common two-fragment case
while bounding work on incomplete groups and rejected packets.

Send up to four complete XUDP Keep frames in one Vision write, then return
to the selection between the client, the channel and idle expiry. Each frame
names its source. The byte budget for a group is the XUDP payload limit,
including frame headers in the group size. A single legal frame may exceed
that budget by its own headers. If a completed frame does not fit, keep it
in the existing receive buffer for the next turn. The same buffer can hold
one unprocessed control packet instead. Uplink encoding uses separate
storage. No queue, timer, application inspection or client change is needed.

Assemble the Vision block directly into the TLS writer's reusable storage.
Commit the Vision encoder after the write succeeds. Direct and NXR keep
their single-reply scheduling.

Keep the opening rule in [ADR 0075](0075-handoff-udp-channel-recovery.md).
After local MTU feedback discards the sealed first datagram, its slot stays
spent until a fresh channel starts. Later traffic never enters that slot.
Removing the opening retry hurt time to useful delivery when OPEN was lost.

## Evidence and limits

The [paired measurements](../../benchmarks/evidence/handoff-udp/ready-replies.json)
include HTTP/3 alone, independent small UDP requests, concurrent TLS downloads,
and loss during channel opening. The benefit sought is lower CPU cost per
verified byte. Neither a throughput gain on every path nor a bound on
application latency follows from the per-turn limits. In particular,
backpressure on the client TCP connection still affects its entire association.

A separate heuristic skipped a speculative read after one intervening
request. It did not consistently improve serial round trips. Both versions
showed slower serial tails when alternating with bursts, while isolated
serial echo stayed close to baseline. Retain the simpler readiness test.

Revisit the limits if sustained mixed loads show higher small-request tails
or lower bulk goodput, or if packet sizes and the distribution of fragments
change. Measure the effect on the competing traffic as well as the Handoff
session. Do not add an intentional wait to form a batch.
