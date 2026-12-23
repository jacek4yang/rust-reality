# ADR 0081: Resolve destinations at egress

Status: Accepted

## Context

LINE and LANDING can have different DNS views, CDN locations and usable
address families. TCP already carries the original destination to LANDING.
Resolving every XUDP domain on LINE could make UDP fail for a name that
works over TCP, or send it to an address appropriate only for LINE.

## Decision

This supersedes the DNS ownership, DATA address and fragment count decisions
in [ADR 0069](0069-native-udp-channel-for-handoff-xudp.md) §§1, 2, 5 and 6.
LINE still authorizes the initial destination and each explicit rewrite.
IP and GeoIP rules can require a routing lookup on LINE. Skip that lookup
when the other conditions or an earlier match settle the route under the
configured strategy. Each node uses its own configured resolver and bounds.

For Direct, LINE can reuse its routing answer. For NXR and Handoff, LINE
forwards the authorized name and port even when it looked up that name.
LANDING resolves the name for direct egress and chooses an address it can
use. IP literals pass through unchanged. On DNS failure, never retry at
another exit or substitute LINE's routing answer.

- NXR uses its existing authenticated destination fields. An explicit
  domain on a Keep frame permits a fresh answer. An omitted destination
  reuses the address selected on LANDING. A failed lookup ends the carrier
  so subsequent datagrams cannot go to a stale address.
- Handoff uplink DATA adds address type 2, a one-byte length and 1–253
  bytes of ASCII domain, followed by the existing port and payload. At
  the 512-byte floor the maximum DATA plaintext now needs up to 17
  fragments. The 7526-byte payload limit and numeric encodings stay fixed.
  Replies on both transports carry the actual source IP and port.
- Handoff schedules resolution only after authentication and reassembly.
  The listener holds at most 128 pending datagrams, 16 per session, so slow
  DNS leaves the receive loop available. Drop excess datagrams, failures
  and late results for removed or replaced sessions.

## Consequences

LINE's IP rules act on its own DNS view. When the two answers differ,
any restriction on the final address also requires enforcement at the exit.
Upgrade LANDING before LINE for XUDP domain support. Public client protocols
and configuration are unchanged.
