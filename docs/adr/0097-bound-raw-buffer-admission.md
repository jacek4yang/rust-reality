# ADR 0097: Bound raw buffer admission and preserve transport ownership

Status: Accepted

## Context

[ADR 0030](0030-shared-authenticated-session-activity.md) retires the
session inactivity coordinator at Direct handoff. A quiet raw reader can
legitimately occupy a buffer indefinitely. Under pressure, a second
session waiting for that buffer had no deadline. No write had started.
An untouched transfer ledger also failed to distinguish a quiet reader
from a first write blocked with bytes already taken from the source.

Connection setup has a related ownership boundary. Separating a socket
from its descriptor permit before an asynchronous handshake can return
the permit first when the future is cancelled. A waiter can immediately
use that permit while the old socket still exists.

## Decision

Use the caller's write-stall interval to bound a contended reservation
for one or two pooled buffers. A pair is admitted together. TCP and QUIC
share the reservation path. Available capacity needs no timer. A caller
with its own lifetime bound can still omit the stall interval. Once
admitted, the transfer retains its ordinary quiet-read and half-close
semantics. Write deadlines renew only on actual progress.

A buffer timeout or an expired pending write is an abort even with zero
committed bytes. Preserve the timeout as the cause. A cancelled raw
direction arms abortive close and suppresses the owned write half's
implicit FIN. After a reset interrupts a committed direction, abort the
session so its reverse reader cannot wait for a response that requires
EOF. Successful EOF still shuts down only the matching writer.
Use the same progress deadline and ledger for the initial QUIC chunk
and subsequent buffered writes.
Keep an accounted socket intact during setup and borrow it for handshake
I/O. A failed or cancelled setup closes the socket before returning its
permit. A successful setup can transfer both to the next owner.

Only a supplied session activity object records progress or retains
LANDING's send capacity. A standalone relay without an observer needs
no private activity object.

## Consequences

Sustained buffer exhaustion can end a new transfer. It cannot indefinitely
extend admission by keeping the opposite direction active. No additional
reader timeout, retry after commitment, timer task, or operator setting is
introduced. The tests exercise a partially reserved pair, cancellation
while waiting, first-write starvation and descriptor release observed at
the instant a waiter wakes.
