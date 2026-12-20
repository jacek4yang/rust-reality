# ADR 0075: Recover Handoff UDP inside the authorized XUDP association

Status: Accepted

## Context

[ADR 0069](0069-native-udp-channel-for-handoff-xudp.md) allows OPEN
retries. The first datagram can arrive before LANDING accepts an OPEN.
After confirmation, a LANDING can disappear without sending CLOSE.
Uplink traffic then keeps the XUDP association active while the new
listener drops the unknown channel. The UDP destination may legitimately
remain silent even when both nodes are healthy.

## Decision

An association may own successive channels to the same peer. LINE keeps
the connected socket, descriptor charge, user, outbound, authorized
destination and GlobalID lease. Each new destination must still pass
authorization. Give both directions opportunities to make progress.

* Until confirmation, retain the sealed packets of the first nonempty
  datagram only. A retry sends the identical OPEN followed by those exact
  packets. Reusing their original counters lets the live receiver reject
  duplicates after ACK loss. Repacketization after local MTU feedback
  replaces an unsent attempt. If a cached retry no longer fits the path,
  discard it and lower the ceiling for new traffic. Release the cache on authenticated
  feedback. The limit is one XUDP payload in at most 16 fragments.
* The first unanswered uplink in an established channel arms a check
  after one second. Subsequent traffic in that direction cannot postpone
  it. Send small authenticated probes with id zero, outside the MTU
  discovery sequence. Wait 0.5, 1 and 2 seconds respectively. Authenticated
  feedback disarms the check. Fixed MTU disables size discovery only.
* After three missed checks, send a best-effort CLOSE and create a fresh
  OPEN with new keys, counters and reassembly state. Only subsequent
  traffic can enter that channel. Bound confirmation by the configured
  connect timeout. An explicit peer CLOSE still ends the association.
  Never change tags, fall back to Direct or replay a TCP transfer.

Recovery may change the public UDP source port. Packets can be lost or
delayed. If a peer loses its in-memory replay state while confirmation
is outstanding, exactly-once delivery cannot be guaranteed.

The LANDING listener owns the table exclusively. Egress tasks hold weak
session references. Expiry needs no table clone. Each egress buffer admits
one extra byte to distinguish an oversized truncated datagram from a
valid maximum payload.

The listener also owns one reusable plaintext buffer across all its sessions.
Authenticated DATA and sealed probe replies borrow this buffer until the
listener finishes forwarding them. The endpoint lock protects authentication,
reassembly and sealing and is released before either send. A rejected packet
returns no borrow. LINE reuses one buffer for both directions. Both LANDING
egress families share one encoding buffer per session, allocated lazily.

## Verification

The Handoff UDP tests cover a dropped first flight, return loss after
delivery, abrupt LANDING restart, silent one-way traffic at fixed MTU,
open timeout, descriptor ownership, packet size limits and idle cleanup.
