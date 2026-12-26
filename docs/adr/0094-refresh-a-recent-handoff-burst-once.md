# ADR 0094: Refresh a recent Handoff burst once

Status: Accepted

## Context

Existing Handoff TCP connections can still be healthy after a pause
but have a small congestion window when application data starts. On a
100 ms Linux test path, packet timestamps and LANDING socket diagnostics
showed BBR gains of one, a window of four packets and about 200 ms of
extra delay before delivering the first 16 KiB body. The slow transfers
had no retransmissions. The effect varied with connection age and was
absent in the short-idle control. LINE cannot assume the peer's congestion
controller or change the peer's host policy.

## Decision

Extend [ADR 0083](0083-renew-the-warm-tcp-reserve-before-expiry.md)
for Handoff pools measuring at least 50 ms to establish TCP. A group of
checkouts less than 100 ms apart can schedule one early renewal, eight
seconds after the latest checkout. Count demand once per checkout even if
it discards stale sockets. Bound renewal by the last group size, the
current steady target and one refill batch. Keep the original rules for
a disabled reserve, lifetimes at or below eight seconds, and other peers.

Use the existing controller and pressure checks. Examine the newest
sockets first, in checkout order. A socket admitted at or after the early
deadline cannot trigger another early renewal for that burst. The normal
reserve deadline can still win. A successful replacement fills a real
vacancy first. Retain the older socket until the dial succeeds or its
original hard lifetime ends. No extra task, application traffic or
change to TCP congestion control is required.

## Consequences

A short request can now cost one more TCP setup and close after the
client goes quiet. A burst costs at most one additional batch of successful
replacements. A new burst can request another refresh. Quiet pools never
start a periodic eight-second cycle. Controller scheduling, pressure, dial
failures and shared capacity can defer or prevent this work.

The [local measurements](../../benchmarks/evidence/handoff-revisit.json)
include the original controller, a prototype that undercounted a burst
split between adaptation intervals, and the checkout-based count. Across three pairs
with a 12-second pause, the final strategy reduced long body waits from
14 of 18 to zero of 18, at the cost of 1,968 to 2,280 IP bytes per burst.
In the 21-second control, two of six requests were still slow on each
version. Avoid continuous rotation or forcing a congestion controller
without evidence that the benefit outweighs idle traffic and peer costs.
