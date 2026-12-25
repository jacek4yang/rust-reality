# ADR 0086: Bound Handoff probe wait and download credit

Status: Accepted

## Context

Two independent waits affect an already established Handoff connection.
A reader cannot release a TLS record until its tail arrives. A sender
that exhausts QUIC stream credit must wait for the reader's credit
update even if aggregate credit remains. At 100 ms RTT, long downloads
with the previous 2 MiB limit repeatedly paused after roughly 1.9 MiB.
When UDP fails between downloads, waiting for a fresh FIN can also
delay a usable TCP path.

## Decision

This supersedes the per-stream receive limit on LINE and tightens
the probe deadline in [ADR 0084](0084-handoff-over-quic-streams.md).
Keep the selection rules of [ADR 0085](0085-scope-handoff-transport-preferences.md).

- Give a download up to three quarters of the 4 MiB QUIC connection
  receive window. LANDING still allows 2 MiB per upload. A single
  stalled download cannot consume all receive credit. Multiple stalled
  readers can still exhaust shared credit. The send window, socket
  limits, stream admission and FD accounting stay unchanged.
- When the TCP pool is healthy and has a connect latency estimate,
  take the smaller of that estimate and the QUIC RTT. Allow that delay
  plus half as much again or 50 ms of slack, whichever slack is greater.
  All prior ceilings still apply. The slack covers scheduling and
  delayed ACKs. A timeout can favor TCP sooner even when UDP would
  eventually answer. Each QUIC submission still requires its own
  acknowledged FIN. No check authorizes a different session.
- During the first KiB of the Vision outer downlink after End, limit
  each plaintext read to 8 KiB. This leaves space for framing and a
  short preceding prefix in a typical initial TCP flight. A read can
  return immediately with fewer bytes. Resume normal vectored reads
  and batching after crossing that threshold. Keep the same record
  protection, cancellation, idle deadline and Direct transition.

## Trade-offs

A single large stream can use more memory at both ends. The first
downlink may take an additional read and write. The initial flight
depends on the peer and network. The limits do not guarantee first
flight delivery, a reduction in CPU time or uninterrupted transfers
across outages.

The [local measurements](../../benchmarks/evidence/handoff-download-credit.json)
include the builds, workloads and latency samples supporting these choices.
