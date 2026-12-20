# ADR 0079: Bound Handoff UDP ciphertext before OPEN

Status: Accepted

## Context

LINE sends the first request without waiting for OPEN_ACK. If DATA or a
fragment overtakes OPEN, dropping it and then acknowledging OPEN stops
the opening retry in [ADR 0075](0075-handoff-udp-channel-recovery.md).
A one-shot request can time out even when every packet arrived.

## Decision

Each LANDING listener may hold at most 32 unknown-session DATA or FRAG
packets and 32 KiB of ciphertext in total. These limits accommodate two
maximum-fragment-count requests without reserving memory per claimed ID.
Drop excess arrivals. Reject entries aged 250 ms or more at use and
reclaim them on the periodic sweep or the next insertion. This allows
brief reordering without waiting for a missing packet.

Only a newly authenticated OPEN may release matching ciphertext on the
same listener, session ID, remote socket address and local destination IP.
Discard other paths for that ID. Use the established receive path for
authentication, replay protection and reassembly. No pre-OPEN packet
opens a socket, replies, or changes peer state on its own.

## Consequences

A flood can exhaust the allowance for early arrivals. Established traffic
and OPEN admission remain independent of queue capacity. Waiting for
OPEN_ACK would add a round trip to every new association. Retrying DATA
after every ACK would add duplicate traffic. Neither is necessary for
best-effort UDP. The wire format and application delivery semantics stay
unchanged.
