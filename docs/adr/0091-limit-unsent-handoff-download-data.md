# ADR 0091: Limit unsent Handoff download data

Status: Accepted

## Context

[ADR 0090](0090-bound-tcp-send-capacity-on-handoff-downloads.md) reserves a
larger send buffer for busy Handoff downloads. This provides space for
unacknowledged bytes over a high-delay link. It can also let the sender
queue several MiB of data that has never left LANDING, even on a saturated
link. Reducing the whole buffer loses space needed for data in flight.

## Decision

Keep the admission rules, capacity charge, socket lifetime and immediate
splice retry of ADR 0090. On a successful increase only, request a 2 MiB
TCP_NOTSENT_LOWAT on the same socket. The threshold controls acceptance
of additional unsent bytes. It leaves the buffer available for packets
awaiting acknowledgement. Existing queued data may exceed the threshold.

Only issue this request if the network namespace reported the default
unsigned maximum at startup. Preserve custom settings and skip unknown
ones. A failed request leaves the larger buffer and its reservation
intact. There is no subsequent retry, timer, extra per-chunk clock or
network probe. No new option is applied to LINE, the origin socket,
idle connections, buffered copy, QUIC, or the public protocol.

This narrowly extends the exception list in
[ADR 0015](0015-rr-linux-is-a-no-std-linux-abi-boundary.md).
The pinned rustix lacks a TCP_NOTSENT_LOWAT setter. Only rr-linux uses
the existing no_std libc binding with a borrowed descriptor and a
four-byte unsigned integer. Return the kernel error to Transport. Replace
this call if rustix supplies an equivalent safe interface.

## Evidence and tradeoffs

The [local measurements](../../benchmarks/evidence/handoff-xray-downloads.json)
separate the stock-client topology comparison from paired queue sampling.
The initial 4 MiB stall preceded useful delivery estimates. Deferring growth
to 6 MiB and comparing smoothed RTT to minimum RTT missed some saturated
downloads even with a 1/16 margin. Both that check and the 1/4 variant
slowed the first 16 MiB on high-delay paths. Keep the original trigger.
Reconsider delivery-based admission if a reliable signal is available at
the first stall without delaying useful writes.

We compared 1, 2 and 4 MiB thresholds. At 2 MiB, the median sampled
peak across proxy socket queues on the 100 Mbit/s link fell from 12.44
to 7.15 MiB. The 1 MiB setting also reduced queues, but had smaller
sustained gains. At 4 MiB the same capped comparison fell only from
12.11 to 11.29 MiB. Each comparison used its own interleaved control.

The 2 MiB choice favors sustained downloads and queue memory. Median
paired throughput changes for 64 MiB downloads at 100 and 200 ms were
+4.2% and +4.9%. Separate 16 MiB downloads at those delays cost 1.7% and
2.1%. On capped paths, LANDING CPU time per MiB increased. The nominal
8 MiB reservation remains necessary, and sampling cannot establish a
hard memory bound. Revisit this threshold if mid-sized transfers or
CPU on a constrained link dominate the workload.

Shared loopback shaping also produced stalls on other TCP legs. With
the same versions on separate namespaces and only the veth hop shaped,
none of eight runs timed out. Keep both controls when investigating
tails. The evidence does not justify changing production retry or
timeout behavior.
