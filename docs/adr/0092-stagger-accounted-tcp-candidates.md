# ADR 0092: Stagger accounted TCP candidates

Status: Accepted

## Context

A name can have several usable addresses in one IP family. A silent
first address used to delay the next TCP attempt for its entire share of
the connect deadline. With two IPv4 addresses and ten seconds available,
the second address waited five seconds even with spare descriptor capacity.
The existing mixed-family dialer already limits concurrent attempts to two.

## Decision

Use the same staggered connect schedule for multiple addresses of one
family when each socket can hold its own descriptor reservation. Keep the
planner's address order. Start the next attempt after the existing fallback
delay or as soon as an attempt fails. A candidate's timeout remains a
share of the remaining time, capped by the original deadline.

Allow at most two attempts at once. With one available reservation, reuse it
sequentially. Keep single-family calls without a descriptor budget serial.
The dialing future owns pending attempts and releases them on cancellation.
Only the winning socket and its reservation reach the caller. No protocol
or application bytes are sent during the race.

## Consequences

An otherwise healthy address slower than the fallback delay can cause
one additional concurrent TCP handshake. A single address still takes the
existing direct path. DNS ownership, policy filtering, exit selection and
cross-family health accounting are unchanged.

The per-candidate minimum remains two seconds when that much time is
available. A short overall deadline can still expire before a long address
list has been exhausted.

## Evidence

In the [isolated loopback measurements](../../benchmarks/evidence/same-family-dialing.json)
with two IPv4 candidates, the first
dropping every TCP packet and the second accepting immediately, the median
of three traced dials fell from 5,001 ms to 252 ms with a ten-second
deadline. The winning socket alone carried the test payload. With one
descriptor and a six-second deadline the same scenario still took about
three seconds. These figures measure the connector alone.

A queued-future prototype increased allocations on a successful first
choice from four to eight. Keeping the first attempt inline restored the
original four allocations and 416 allocated bytes on the tested x86-64
build. The connector future grew from 1,056 to 1,256 bytes. Only an actual
overlap allocates storage for the second attempt.
