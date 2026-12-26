# ADR 0088: Refill warm TCP pools from observed demand

Status: Accepted

## Context

A checked-out socket never returns to the pool. With one effective CPU and
100 ms between SYN and SYN-ACK, eight concurrent dials can replace about
80 sockets per second even if the ready target has already grown to 32.
A separate problem affects a small request followed by a burst. Sampling
demand and discarding all spare startup sockets at the same 100 ms deadline
can discard useful connections one round trip before the burst.

## Decision

Extend [ADR 0007](0007-adaptive-line-to-landing-warm-connections.md) and
preserve the renewal rules in
[ADR 0083](0083-renew-the-warm-tcp-reserve-before-expiry.md).

- Derive at least 16 connecting slots per warm pool where the ready bound
  permits. Only the one-CPU plan changes. Keep the per-pass limit at eight
  there and keep the existing idle targets. Aggregate permits and descriptor
  planning use the same derived value. A dual-address dial can occupy two
  descriptors, increasing the planned maximum by up to 16 per pool.
- Separate sampling from retention in a Handoff pool that already qualified
  for one extra startup batch. Keep existing surplus for up to one second
  from first use, subject to the earlier startup deadline. New demand can
  shorten this window. Quiet pools need no extra periodic tick.
- During that window use the observed burst size, capped at the startup
  limit, as a floor for low-watermark notifications and replacement dials.
  Subtract ready and connecting sockets. Waiting for exhaustion delays the
  next burst by one RTT even when a few sockets remain. Keep counting the
  current burst through its first miss or the sampling deadline. Use at
  least one adaptation interval for the rate estimate when the hard deadline
  truncates the sample. Never renew idle startup surplus.
- Count each failed speculative dial, but advance exponential backoff once
  per backoff window. Until the next successful admission, limit concurrent
  retries to the minimum reserve, with room for one retry if it is zero.
  A failed optional startup dial still cannot trigger ordinary backoff.
  A foreground miss can still cold-connect immediately.

## Consequences

A brief outage can trigger an earlier, smaller retry. Sustained outages can
therefore cost more attempts than counting every parallel failure as another
round. Existing pressure handling, admission, socket ownership and protocol
deadlines remain in force. Neither a larger startup batch nor an application
heartbeat is required. A saturated pool can still miss. This decision makes
no promise about sustained bulk throughput or established TCP loss recovery.

The [measurements](../../benchmarks/evidence/handoff-tcp-refill.json)
include the unmodified baseline, intermediate controls, stock Xray traffic
and negative results. Moving socket options to the listening socket reduced
system calls but showed mixed latency and CPU results across workloads.
Revisit that change if accepted-socket setup dominates representative loads.
