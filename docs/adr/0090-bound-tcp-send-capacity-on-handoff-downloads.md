# ADR 0090: Bound TCP send capacity on Handoff downloads

Status: Accepted

## Context

On a 100 ms Handoff hop, Linux reported substantial time limited by
the send buffer on LANDING's TCP connection to LINE. Raising the automatic
limit in an isolated network namespace improved sustained throughput but
affected every socket in the experiment. The application buffer in
[ADR 0012](0012-relay-buffer-hypothesis-rejected.md) does not govern this
queue. A direct socket setting has a different risk. Linux doubles the
ordinary SO_SNDBUF request for accounting, caps the request at wmem_max
and locks send buffer autotuning for that socket. A small cap can leave a
previously fast flow with a much smaller buffer.

## Decision

Enable one conditional increase on the Linux Handoff landing downlink
after Vision Direct, for both bilateral and independent splice. Use the
existing landing listener topology and process-lifetime relay. Inspect
kernel limits at startup only. Require an automatic TCP maximum of
4 MiB and an ordinary explicit request limit of at least 4 MiB. Skip
unknown limits and machines with less than 512 MiB of observed memory.
Keep other kernel tuning choices and all sysctls untouched.

At the first destination EAGAIN after 4 MiB of confirmed raw writes,
require at least 100 ms in the downlink pump, normal resource gauges
and a spare permit. A fast transfer at that point keeps autotuning.
If the buffer is still below the expected maximum, allow one later check
after another 4 MiB. Require the current size to equal that maximum.
Request 4 MiB once, targeting an effective 8 MiB. Retry the failed splice
immediately after a successful option change so readiness still reflects
the socket's current state. The failed call moved zero bytes. The same
stall deadline and transfer ledger cover both attempts.

Charge the full nominal 8 MiB against one shared allowance of at most
one sixty-fourth of observed memory, respecting memory.high, with at most
16 permits. The shared session activity owns each successful reservation
through half-close and cancellation. Admission never waits. Missing
capacity or a failed option leaves the ordinary relay running.

## Consequences

The [local measurements](../../benchmarks/evidence/handoff-download-send-buffer.json)
include both implementations, stock Xray, low-latency controls, per-socket
traces, CPU and queue costs. The initial single observation sometimes
arrived just before the kernel reached its maximum. A second bounded check
covered that case. There is no periodic timer or receiver-side tuning.
The elapsed-time test is a transfer-speed heuristic, not an RTT measurement.

This bounds reservations on live sessions. Socket accounting, transient
kernel overshoot and unacknowledged bytes after close are outside an RSS
guarantee. Changing sysctls during a run or intercepting socket options can
invalidate the startup observation. Operators should restart after changing
these limits. Transfer gains depend on RTT, bandwidth and contention.
Framed traffic, userspace copy, uploads and QUIC keep their current paths.

## Bandwidth limits and the timing of the check

The [controlled comparisons](../../benchmarks/evidence/handoff-download-limits.json)
include a 100 Mbit/s, 100 ms path. All four eligible streams increased
their send limit. There was no consistent throughput gain, and median
peak queued memory across the two proxies grew from 5.69 to 12.19 MiB.
A blocked write is an opportunity to grow the queue, not proof that the
queue limits throughput.

We also tested delaying the decision until 12 MiB and requiring at least
20 ms of cumulative send-buffer-limited time from TCP_INFO. On the capped
path this avoided all four increases. In that separate comparison the
median peak fell from 14.26 to 6.70 MiB. On an uncapped 100 ms path the
delayed check was slower in all four 64 MiB pairs. Median throughput
fell from 29.04 to 27.28 MiB/s. Four concurrent downloads and single
16 MiB downloads had mixed results. Keep the earlier bounded check.
Revisit admission if an earlier signal distinguishes link saturation
without delaying growth on the uncapped path, or if measured deployment
pressure justifies the throughput cost.
