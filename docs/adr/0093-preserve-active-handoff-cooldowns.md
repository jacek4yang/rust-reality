# ADR 0093: Preserve active Handoff cooldowns across small responses

Status: Accepted

## Context

A user can alternate downloads and small responses at one destination.
Clearing the entire history on a small completion removed evidence that
QUIC had recently been slow. Two more TCP downloads could then steer a
third one back onto the slow connection during the original five seconds.

## Decision

Amend the small-response rule in
[ADR 0085](0085-scope-handoff-transport-preferences.md) for the timed
preference in [ADR 0087](0087-use-transfer-times-and-bound-quic-recovery.md).
Clear the consecutive large transfer count and unused QUIC attempts.
During an active TCP preference keep the original deadline and the
timestamped TCP reference in the same slot. A small completion on either
transport cannot move the deadline or refresh the measurement. A collision
still cannot transfer history to a different key. A comparable fast QUIC
completion may clear the wait early under the existing rules.

## Consequences

The [local comparison](../../benchmarks/evidence/handoff-mixed-cooldown.json)
used a stock Xray client and eight serial requests over a 100 ms private
hop. At a sustained 4 Mbit/s UDP downlink, all four pairs avoided repeating
a slow QUIC download. Median summed client time fell from 9.77 to 8.03 s.
When UDP recovered immediately after the small response, both pairs
delayed reuse and median summed time rose from 7.82 to 8.00 s. The
uncapped, TCP-only and uninterrupted large-transfer controls retained
the same carrier selections. Sample counts are small.

Accept the bounded cost of a missed early recovery to avoid the much
larger repeated slowdown. Revisit if recovery frequently precedes the
deadline. No additional probes, memory slots, timers, session migration
or retries of application data are required.
