# ADR 0095: Batch small Handoff download reads on limited links

Status: Accepted

## Context

A paced sender can wake LINE for many small reads. One 64 MiB transfer
on a 100 ms, 100 Mbit/s private TCP hop required 17,714 splice calls
on LINE. The separate LANDING relay issued 410. The send capacity and
unsent threshold in [ADR 0090](0090-bound-tcp-send-capacity-on-handoff-downloads.md)
and [ADR 0091](0091-limit-unsent-handoff-download-data.md) govern a
different queue. Changing either can affect the bandwidth available
when a link speeds up.

## Decision

Give only LINE's Linux Handoff TCP splice downlink an opportunity to
accumulate more input in the existing kernel socket queue. The adapter
selects this behavior explicitly. A teardown reset policy alone cannot
enable it. Both the pooled and the unpooled paths use the same pump.

Ignore the first 2 MiB accepted by the client socket. At the end of each
subsequent window of at least 2 MiB, enable batching if that window
took at least 128 ms. A faster window disables it. At roughly 16 KiB per
millisecond, a brief wait can combine several short reads on a paced
link. This is an observation of local delivery progress, not a bandwidth
measurement. A slow reader or a quiet period can also lengthen a window.

Require at least 64 KiB of reported pipe capacity and consecutive chunks
of 1 KiB to less than 32 KiB, drained within 4 ms of each other. If the
kernel reports no capacity, keep the existing splice request limit and
disable batching. A full small pipe can mimic a paced link. Request
one millisecond of sleep after draining and accounting for the current
chunk. The previous write has finished. The write-stall timer for the
next chunk begins only when it has bytes to send. An opposite-direction
write can still progress. The scheduler can resume the task later than
the requested interval. There is no timer waiting for the first byte,
additional application buffer, new task, extra protocol probe or change
to the socket's readiness threshold.

## Consequences

A following chunk or FIN may wait for the timer. Even after the rate
increases, batching can remain eligible until the next full window.
A large read or a small control message immediately breaks the sequence.
This does not prevent congestion-control probes on a long download.

The [local comparison](../../benchmarks/evidence/handoff-download-batching.json)
covers isolated loopback and veth trials, stock Xray ingress, content
verification, short requests during downloads and separate syscall
counts. In four 64 MiB trials per version on a 100 Mbit/s veth link,
combined server CPU time per MiB fell from 3.883 to 2.889 ms/MiB at
similar throughput. CPU time varied even with affinity. Earlier
variants triggered on chunk size alone and had severe throughput
outliers, including a 64 MiB transfer taking over 15 seconds. A short
read alone is insufficient evidence of a limited link. Revisit the
policy if paced transfers lose throughput, if interactive traffic on
the same stream stalls, or if a cheaper mechanism reduces wakeups
without waiting for a threshold at the tail.
