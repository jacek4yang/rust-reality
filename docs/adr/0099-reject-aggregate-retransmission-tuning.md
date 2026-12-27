# ADR 0099: Reject splice tuning based on aggregate retransmissions

Status: Rejected

## Context

A namespace-wide retransmission counter covers both ends of every
loopback connection as well as the shaped interface. Using it to select
a larger splice pipe, a shorter output queue or more frequent immediate
ACKs can change the wrong leg of a relay.

The [socket and splice measurements](../../benchmarks/evidence/tcp-origin-retransmissions.json)
use a stock Xray client, TLS downloads and a concurrent WSS connection.
In three 40 ms, 100 Mbit/s runs per implementation, the origin sent all
238 retransmitted segments with rust-reality and all 54 with Xray.
The closing socket counters, per-phase deltas and duplicate ACK reports
agree. The sender spent nearly the entire transfer constrained by the
receive window. Loss probes and DSACKs are consistent with delayed
acknowledgements during backpressure. No retransmission crossed the
shaped interface in those runs. This finding depends on the local
origin and does not classify packet loss on other paths.

## Decision

Keep the current splice capacity and leave the kernel's ACK policy
intact. Reject a global 64 KiB unsent limit. It reduced local repeat
traffic but increased server CPU time. A smaller splice request also
reduced repeat traffic while the busy WSS p95 increased. Immediate ACKs
helped on loopback, with little room for improvement at 10 ms origin
RTT. The 2 ms comparison had unequal pipe capacities.

The 512 KiB and 1 MiB traces had different syscall counts but the same
number of blocked output writes, 29 for 32 MiB and 52 for 64 MiB. Both
accepted a median 1,433,520 bytes between output stalls. A splice
request bounds one call. The kernel can accept several writes before
the next readiness wait. Larger pipes also consume more of the
per-user pipe page allowance.

## Consequences

Measure the sending socket and its direction separately from the queue
shared with interactive traffic. In four private-hop runs, the WSS
return leg slowed as the downlink backlog reached about 3.1 MB. There
were no private-hop retransmissions. Tuning the origin ACKs would
address a different mechanism.

Revisit pipe sizing or ACK hints with matched effective pipe capacities,
representative origin RTTs and repeatable improvements in useful
throughput, CPU cost or interactive latency. Include a simultaneous
download, short requests, and an active WSS connection. Check for
regression when the available bandwidth changes.
