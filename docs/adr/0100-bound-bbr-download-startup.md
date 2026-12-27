# ADR 0100: Bound the first BBR burst on a backlogged Vision download

Status: Accepted

## Context

[Per-socket observations](0099-reject-aggregate-retransmission-tuning.md)
located the busy WSS tail on the downlink. In the 100 ms private-hop
fixture, a growing BBR sender filled about 3.1 MB of the shared queue.
Several WSS replies spent about 246 ms on the return leg. Splice could
hand over more than a megabyte between output stalls. Sampling only at
those stalls would miss much of the queue growth.

[ADR 0096](0096-adjust-handoff-download-queues.md) controls the memory
reserved by a Handoff landing after queue expansion. Its measurements
start later and the queue can grow even below its BDP range. Keep its
memory accounting and its conditions for resizing unchanged.

## Decision

Allow one short interval of socket-local pacing on a Linux Vision splice
downlink with session accounting on a public ingress relay. The
Vision handler opts in on its own relay clone. The private Handoff
transport, NXR and fallback keep their existing behavior. A relay
already managing a landing download budget keeps that policy even
when the process also serves public traffic. Preserve congestion control,
host settings, the configured unsent threshold and any existing pacing
limit. The transfer owns the socket and runs first on each poll. Its
existing cancellation, byte ledger, stall deadline and EOF rules apply.
There is no separate task and no additional traffic.

At the first pending transfer after 512 KiB of accepted writes, check
for unsent data, no retransmissions, an unlimited sender, a measured
minimum RTT of 32 to 300 ms and the exact BBR controller. An empty queue at this
first check ends the attempt, even if data arrives later. Short paths give too little
time for reliable samples with millisecond timers. At 300 ms the hard
limit still accommodates four minimum RTTs.

Only eligible downloads allocate an observer. It takes at most 18
samples, half a minimum RTT apart up to 50 ms, and stops looking after
14 MiB. Require an earlier near-baseline RTT, a growing smoothed RTT
at least one sixteenth above the minimum and a sender pacing at 2.5
to 3.3 times the delivery estimate. Check for a full acknowledged
bandwidth-delay product. Exclude application-limited samples, stale
intervals, inconsistent rates and failed arithmetic.

Use 110% of the higher of the delivery and ACK rates, both in bytes per
second. The ceiling leaves room to grow while limiting the startup
burst. Recheck every half RTT, ending after nine minimum RTTs or 1.2 s,
whichever comes first. Stop sooner on loss, an empty queue, a drain,
a return near baseline, absent ACK progress or ACKs overtaking the limit
by more than a quarter. The timer also runs while awaiting the source.
On completion, error or cancellation, a guard checks for the value it
installed before restoring the unlimited setting. A failed restore gets
one retry. A persistent kernel failure may leave that socket capped
until close.

This extends the Linux ABI exceptions in
[ADR 0015](0015-rr-linux-is-a-no-std-linux-abi-boundary.md).
The additional TCP_INFO fields precede the existing length check.
The pinned rustix TCP_CONGESTION getter requires allocation, and the
pacing setter needs a 64-bit unsigned long to preserve the unlimited
sentinel. Only rr-linux handles borrowed descriptors and the Linux
bindings. A missing capability leaves kernel policy in place.

## Consequences

The [paired observations](../../benchmarks/evidence/vision-download-startup.json)
measure the first burst and later traffic separately. The mechanism
does not implement fairness between all users. It has no information
about another connection's destination, queue or priority. A sudden
capacity decrease can still delay bytes already in the network.

In the two-hop experiments enabling this on LANDING lowered the
fixed-rate WSS p95. Changing capacity from 100 to 230 Mbit/s for
900 ms and back to 100 Mbit/s made the concurrent page slower in four
of five pairs. The median rose from 486 to 597 ms. Increasing the
allowance to 125% largely lost the fixed-rate WSS benefit. A one-time
decrease after slower ACKs made little difference during a severe
capacity drop. Keep private-hop pacing out of the decision. Revisit
when the startup queue and the response to a capacity change improve
together, including concurrent page and WSS latency.

At the public ingress the 20 ms control is below the activation
threshold. Its page results still varied appreciably across runs.
On the 40 ms path a 95% ceiling could improve replies during startup
while worsening later ones. Use the higher allowance and evaluate
the full mixed transfer, including both downloads' shares when they
start together.
