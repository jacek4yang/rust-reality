# ADR 0073: Bind Handoff restart disconnect to the local ACK

Status: Accepted (owner approval, 2026-12-10)

## Context

[ADR 0068](0068-bind-nxr-restart-disconnect-to-local-ack.md) bound the
expected NXR `session_relay` restart disconnect to LINE-A's ACK-exchange
completion and kept the Handoff attribution unchanged. For Handoff
(`handoff_relay`), the attribution window opened at LANDING's ACK completion
plus the cross-guest clock guard (`clock_max_offset_ms` 250 +
2 × `clock_max_drift_ms` 50 = 350 ms).

Exact-main Frozen run `48511406156` at `360f7b96` failed `handoff/ordinary`.
Its single unexpected rejection is the injected landing-restart disconnect.
The original record and its analysis are in #325 comment `7583800042`.
Artifact `16399155523` has SHA-256
`72f51bdbe5ef6624ee78321103ebb23926afab961b975fe18367b11f9e16d726`.

| Receipt | unix_ms |
|---|---|
| LINE-A `ss` census completed (LINE-A clock) | 1796897533836 |
| LANDING ACK receive completed, kill follows (LANDING clock) | 1796897533841 |
| LINE-A ACK exchange completed (LINE-A clock) | 1796897533844 |
| LINE-A product event: `outbound`, `handoff_relay` / `io` / errno 32, witnessed peer (LINE-A clock) | 1796897533844 |
| Handoff window opened: LANDING ACK + 350 ms | 1796897534191 |

The census peer matches the event peer. The intact prefix began before the
injection, and its one failure lies inside the fault interval. The tree was
identical to PR head `116a869`, whose Frozen run `48487925687` passed with the
same event about 2 s after the ACK. The rejection depends on how quickly
LINE-A observes the kill. No product behavior changed. This is the same
fast-local-event case that ADR 0068 resolved for NXR.

## Decision

Apply ADR 0068's lower bound to Handoff as well. For both `handoff_relay` and
`session_relay`, the restart-disconnect window starts at LINE-A's
ACK-exchange completion, measured on the same guest clock as the product
event. Every other condition is unchanged:

- The LINE-A census, its guest identity and its ACK peer must match the
  verified LANDING kill. The cross-guest census/ACK ordering check (ADR 0058)
  is preserved.
- The prefix must begin before the injection, carry exact verified bytes, and
  have a single failure inside the declared fault interval.
- The event must name the same peer, be `connection_rejected` with reason
  `outbound`, and report the topology's stage with `io` / errno 32.
- The upper bound stays the prefix failure plus the clock guard.
- The proof is consumed once across all process logs. Any other event, stage,
  peer, error, authentication rejection, or missing evidence remains a
  failure.

No product logging, protocol behavior, authentication, resource ceiling,
timeout, transfer count or performance threshold changes.

## Validation and limits

`tools/fixtures/stability/handoff-restart/` retains the original census/ACK
actions and the exact prefix bytes from artifact `16399155523`. It is reduced
in the same documented way as ADR 0068's fixture. Its LINE log holds only the
single original rejection; the full log's SHA-256 is recorded in `case.json`.

The regression test covers:

- the captured event;
- both inclusive window bounds, including that an event 1 ms before LINE-A's
  ACK completion still fails;
- the wrong topology, missing actions, missing disconnect, corrupt prefix and
  identity drift.

Run `48511406156` stays FAIL. The unit fixture is not a qualification verdict:
requalify on fresh exact-source evidence.
