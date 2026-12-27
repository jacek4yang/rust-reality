# ADR 0098: Own pending relay sockets across cancellation

Status: Accepted

## Context

[ADR 0097](0097-bound-raw-buffer-admission.md) specifies that cancelling
a pending raw direction must suppress the implicit FIN of an owned Tokio
write half. The same risk exists before raw transfer. A framed write can
be pending, one direction can be waiting for its peer at the Direct
boundary, or a join can fail before polling its second future. Code after
an await cannot handle cancellation. A borrowed linger guard alone leaves
the write half free to send FIN when it drops.

## Decision

Transport owns the pending socket and its abort behavior. Construct that
owner when accepting a socket, before returning a relay future. Vision
supplies the adapters for its TLS and nested record types. On cancellation
the owner arms abortive close on a live descriptor and suppresses the
implicit write shutdown. A graceful result or synchronous transfer to the
next owner releases it. Explicit backend error classification still
belongs to the backend.

This replaces the descriptor capture exception described in
[ADR 0015](0015-rr-linux-is-a-no-std-linux-abi-boundary.md). Borrow a
descriptor only from the socket being closed. Keep the rest of the Linux
ABI boundary unchanged.

Both directions drain any read-ahead in wire order before announcing raw
readiness. The first TCP depositor parks one guarded direction. Reject
duplicate deposits and retain abort authority until both socket reunions
succeed. A QUIC stream uses the same drain and keeps its TCP peer whole.

## Consequences

Cancellation can be distinguished from a successful half-close even if
the reader is still alive. No extra descriptor, task, timer, allocation
or per-record synchronization is required. Loopback tests hold the reader
open to detect a premature FIN and then release it to check for reset.
