# ADR 0087: Use transfer times and bound QUIC recovery

Status: Accepted

## Context

A UDP link can deliver small acknowledgements promptly while taking
seconds to transfer a MiB. Conversely, after a blackout, a QUIC sender
can be waiting for its next retransmission even though the path is usable
again. Waiting for a new client request leaves a lone download exposed to
that delay.

## Decision

Extend [ADR 0085](0085-scope-handoff-transport-preferences.md) within
its existing history and admission limits. Keep the individual delivery
checks in [ADR 0086](0086-bound-handoff-probe-wait-and-download-credit.md).

- When QUIC is configured, measure the chosen carrier through relay
  completion. Include a successful QUIC check in QUIC time. Exclude
  time spent on a failed QUIC attempt from the following TCP sample.
  Compare successful bulk transfers for the same inbound, user and
  destination, with the same dominant direction and within a quarter
  of the reference size. Ignore a reference that completed in
  the second half of the current session. This limits how much concurrent
  use of a shared link can bias the result while allowing for a trailing
  FIN from a sequential download.
- Keep the latest completion and latest TCP measurement in each of the
  32 slots. Prefer a TCP sample less than 30 seconds old. When QUIC takes
  over 50% longer and costs over 50 ms extra, favor healthy TCP for
  five seconds. TCP completions do not renew this delay.
  A comparable QUIC completion within the threshold can clear it.
  Without fresh TCP data, use the previous QUIC completion. A slowdown
  exceeding both a doubling and 250 ms extra yields the next opportunity
  to healthy TCP without imposing a five-second delay. This uses real
  traffic, with no periodic download or timer per destination.
- In the existing driver, allow up to ten recovery FINs after each 128
  additional received STREAM frames on an active connection. Count
  authenticated frames, which may include retransmissions. Do not bank
  unused attempts. Require at least 500 ms of silence and three RTTs.
  Space attempts at least 500 ms apart. Require spare credit, the same
  resource checks as a new stream and a nonblocking open. Stop on ACK
  progress and reset on idle. The demand-driven probe remains subject
  to its existing oldest outstanding ACK deadline. The new bounded
  series can run without new demand or intervening ACKs.
- Recovery FINs carry no Handoff or application data. Acknowledging one
  cannot authorize a checkout, transfer an established stream to TCP,
  replay a request or change a deadline.

## Consequences

Time includes origin, client and queueing delays. Misclassification is
possible. A slow request must complete before it can guide another one.
A cooldown can outlast a short impairment. After a long outage a stream
can still time out. An upload with no substantial inbound data may never
qualify for recovery. There is no background recovery on idle connections.

The [local measurements](../../benchmarks/evidence/handoff-transfer-times.json)
include the rate limits, interruption durations, wire cost and controls.
More aggressive probes on new requests gave inconsistent results across
arrival times. Reconsider that choice if a repeatable reduction in user
wait is demonstrated without more idle traffic. Retain the existing TCP
record sizes and QUIC copy path pending repeatable latency or CPU gains.
