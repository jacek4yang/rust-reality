# ADR 0096: Adjust Handoff download queues under TCP send pressure

Status: Accepted

## Context

[ADR 0090](0090-bound-tcp-send-capacity-on-handoff-downloads.md) gives
eligible Handoff downloads more space for unacknowledged data.
[ADR 0091](0091-limit-unsent-handoff-download-data.md) limits bytes
waiting for their first send. A busy LANDING can still have enough
data in flight to delay unrelated connections sharing the bottleneck.
In the 100 ms local experiments, disabling the increase harmed WSS
latency at 100 Mbit/s and throughput at 300 Mbit/s. Keeping the full
increase harmed WSS latency at 200 Mbit/s.

## Decision

Keep both admission rules and the original 8 MiB charge until the
session ends. Only after both socket options succeed, inspect TCP_INFO
on an actual destination EAGAIN after another 1 MiB of confirmed writes.
Space subsequent samples by at least 1 MiB. End the search for a
growing queue at 24 MiB total. There is no timer or network probe.

Use delivery rate times minimum RTT to estimate the bandwidth-delay
product (BDP). Require a paced sender running above twice the measured
delivery rate, visible queueing and BDP from 1.5 MiB up to but excluding
4 MiB. When five thirds of the estimate fits in the original 4 MiB, act
at a smoothed RTT of at least 49/48 of minimum RTT. Larger estimates
need a clearer signal, at least 13/12 of minimum RTT. These empirical bounds separate the
observed startup queues from smaller paths that drain on their own and
larger paths that need more capacity. They do not identify a congestion
control algorithm. The effective target is five thirds of estimated BDP,
with a floor of the smaller of 4 MiB and twice the estimate. Linux
doubles the request. Keep the same unsent threshold, congestion control
and system limits.

At 150 Mbit/s the fixed 4 MiB floor left excess queueing. Below 2 MiB
of measured BDP the new floor ranges from 3 to 4 MiB. It leaves two
measured windows for accounting and acknowledgements. At and above
2 MiB the target is unchanged. The refinement trials below also cover
a more aggressive multiplier that increased stalls at 200 Mbit/s.
The smaller floor improved interactive latency at 150 Mbit/s with a
small aggregate download cost in that trial. A recovery outlier also
reduced throughput in one step test.

In the 200 ms RTT comparison a delay of four more MiB let several MiB
accumulate before a competing WebSocket reply. The observer saw that
socket retransmit during bulk startup. Deferring expansion to 12 MiB
moved the stall. Acting at 1/96 inflation reduced sustained throughput
at 200 Mbit/s. Applying 1/48 uniformly lost throughput at 300 Mbit/s.
The [feedback comparisons](../../benchmarks/evidence/handoff-download-queues.json)
retain these trials, including CPU costs, short stalls and slow runs.

Only a reduced socket continues sampling past startup. Keep the threshold
chosen at reduction even when the estimate crosses the size boundary.
When delay drops below it and the BDP estimate exceeds its reduction baseline
by more than 1/16, allow one restoration if resource gauges permit it.
Retry the blocked splice immediately only on a successful increase.
A failed option or unavailable measurement ends the attempt. No second
reservation, retry loop or new deadline is introduced.

This extends [ADR 0015](0015-rr-linux-is-a-no-std-linux-abi-boundary.md).
Pinned rustix lacks this TCP_INFO getter. Only rr-linux uses the borrowed
descriptor with the no_std libc binding and the linux-raw-sys UAPI layout.
A response ending before the complete delivery rate is unavailable.
Use a safe rustix getter when one supplies the required fields.

## Consequences

The [paired trials](../../benchmarks/evidence/handoff-download-queues.json)
include a permanent reduction and a slower restoration check. A permanent
reduction lost throughput when a capped link became faster. Checking
every 8 MiB delayed recovery. Sampling only after confirmed progress
bounds the cost of the shorter interval even under repeated wakeups.

This heuristic can miss a queue, respond to unrelated delay, or leave a
smaller buffer in place when delivery estimates stay stale. Already
queued data still drains normally. Startup spikes, CPU costs and shifts
in median latency are workload dependent. A flat download rate alone
does not imply a responsive interactive connection.
