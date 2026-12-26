# ADR 0089: Overlap refills with descriptor headroom

Status: Accepted

## Context

At 250 new TCP sessions per second and a 100 ms round trip, about 25
replacement dials must be in flight to sustain demand. With 16 slots a
pool can replace at most about 160 sockets per second on that path.
A larger initial reserve would only postpone exhaustion. In the
[measurements](../../benchmarks/evidence/tcp-handoff-refill-latency.json),
raising the ceiling moved work from cold connects to refills. Both
diagnostic runs issued 2,038 LINE connect calls for 1,000 requests.

## Decision

Extend [ADR 0088](0088-refill-warm-tcp-pools-from-observed-demand.md).
Allow up to 32 concurrent dials on one to three effective CPUs, bounded
by the ready limit. Keep the existing ceiling on larger hosts. Preserve
each batch size, the startup allowance, the idle target and the failure
backoff. All warm TCP pools use the same sizing rule.

Before overlapping batches, estimate the descriptor demand of all pending
dials in that pool, including the proposed work. Count two possible address
candidates per dial. A future can be queued before acquiring a descriptor.
When the estimate reaches the pressure watermark, allow only enough new
work to fill one batch. Keep existing dials subject to the usual pressure
and cancellation rules. Per-socket permits and shared generation limits
remain authoritative.

## Consequences

The maximum descriptor estimate per pool grows by 32 on one or two CPUs
and by 16 on three. The headroom check can count an already acquired
descriptor twice. This can slow refills near pressure even on larger hosts.
It is a local estimate and cannot reserve capacity against other pools.
The first second of a burst can still incur cold connects. Demand above
the replacement rate can still consume the entire reserve. This change
does not accelerate data transfer on an established connection.
