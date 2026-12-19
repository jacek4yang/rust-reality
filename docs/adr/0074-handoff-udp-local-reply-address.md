# ADR 0074: Preserve the Handoff UDP local reply address

Status: Accepted

## Context

A LINE UDP socket is connected to a specific LANDING address and port.
A wildcard LANDING can receive its OPEN on a secondary address while the
route to LINE selects the primary address. A reply from that address never
reaches the connected socket. A VPS with one public egress can still have
multiple local addresses. TCP already retains the accepted local address.

## Decision

For the native channel in [ADR 0069](0069-native-udp-channel-for-handoff-xudp.md),
a wildcard listener captures the local unicast address of the authenticated
OPEN. It uses that address for every channel reply, including control traffic,
fragments and shutdown. Packets for an existing session arriving at another
local address are discarded. An authenticated NAT rebinding can still change
the remote endpoint. The kernel retains route and interface selection. The
configured egress bind policy toward destinations is independent of this
channel address. Explicit listeners keep their existing send and receive path.
Set IPV6_V6ONLY before binding a separate IPv6 listener so the IPv4 and IPv6
wildcards can coexist regardless of host defaults.

This narrows the kernel access rule of [ADR 0015](0015-rr-linux-is-a-no-std-linux-abi-boundary.md)
for this mechanism. rustix 1.1.6 lacks Linux IP_PKTINFO and IPV6_PKTINFO
ancillary messages. Only rr-linux may use the existing no_std libc bindings
for packet-info setsockopt, recvmsg, sendmsg and thread-local errno. rustix
continues to own descriptor creation, address conversion and error types.
Check socket family and protocol once. Reject missing, truncated or mismatched
metadata. Receive into a fixed-size control buffer on the stack. For replies,
prepare one immutable control message per authenticated wildcard session.
Each synchronous sendmsg borrows the message and supplies the current peer
separately. No pointer survives the call. Preserve EMSGSIZE for the existing
path MTU controller. This needs no per-peer listener, per-packet allocation,
new wire field, authentication change or operator setting. Revisit the
exception when rustix exposes both directions.

## Verification

The wildcard regression tests in the Handoff UDP module use distinct local
addresses on one port and check connected LINE delivery, OPEN retransmission,
fragmentation, probes, NAT rebinding and shutdown. The rr-linux UDP tests
reuse one reply source across changing IPv4 and IPv6 peers in their respective
families and exercise truncated input and unsupported descriptors.
The [packet path measurements](../../benchmarks/evidence/handoff-udp/receive-and-reply.json)
record the per-session storage cost alongside the send and receive results.
