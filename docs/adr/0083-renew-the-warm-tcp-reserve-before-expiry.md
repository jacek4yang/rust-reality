# ADR 0083: Renew the warm TCP reserve before expiry

Status: Accepted

## Context

The adaptive TCP pool establishes multiple connections together. When these
connections share an expiry, closing them before dialing replacements can
leave no usable socket for one connect round trip. A request arriving at
that moment must cold-connect even after a long quiet period. Extending the
idle lifetime would move the gap and could outlive the peer's idle policy.

## Decision

Extend the event-driven maintenance schedule in
[ADR 0006](0006-prebuilt-reality-cover-profiles.md) and
[ADR 0007](0007-adaptive-line-to-landing-warm-connections.md) with an early
renewal deadline for the minimum reserve. Idle and absolute lifetimes start
together because a checked-out connection never returns. The earlier hard
deadline still controls checkout.

For each new socket, allow its successful dial time plus a quarter for
variation, with at least 5 ms of margin. Cap the lead at the smaller of
one second and one tenth of the lifetime. Consider only the newest minimum
reserve for renewal. Burst capacity can age out. Count dials already in
flight toward the larger of the ordinary and reserve deficits.

An old socket remains available while its replacement connects. Admit
successful connections into real vacancies first. If renewal is still due,
the oldest remaining socket can transfer its READY permit to its replacement.
Shrink also discards the oldest first. Failed dials retain the original
expiry and use normal backoff. Renewal never sends a probe or protocol byte.

## Consequences

Old and new connections can briefly overlap on the peer. The existing
connecting, READY and descriptor limits still apply. Avoid scheduling
additional overlap that would predictably trip the descriptor high watermark.
Pressure and generation retirement still cancel speculative work. There is
no additional task or periodic timer per socket.

A slower dial, an early peer close, insufficient idle admission capacity or
local pressure can still cause a cold miss. The ordinary checkout health
check and transport retry boundaries remain authoritative. A cover profile
hit bypasses the live cover, and arbitrary Direct destinations are never
preconnected. A latency gain is expected only when a request would otherwise
encounter a gap.
