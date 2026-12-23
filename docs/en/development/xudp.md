# XUDP and Vision UDP/443

Authority: stock Xray-core v26.7.28 (`5ca6f4b7d4dc20a881d4330e498892697627ec0c`).

## Two different names

| Name | What it is |
| --- | --- |
| `xtls-rprx-vision-udp443` | Client **config policy** that permits UDP/443. Wire Addons still carry `xtls-rprx-vision`. |
| **XUDP** | VLESS Mux command `0x03` to synthetic `v1.mux.cool:666`, plus Mux-shaped datagram framing (`common/xudp`). |

See Issue [#254](https://github.com/jacek4yang/rust-reality/issues/254) for pin line citations.

## Supported routes (server)

| Outbound | UDP via XUDP |
| --- | --- |
| Direct | Supported (local Direct UDP sockets) |
| NXR | LINE sends an authenticated `FLAG_UDP` OPEN and length-prefixed frames with a session MAC over TCP. LANDING owns the UDP sockets ([ADR 0060](../../adr/0060-xudp-over-nxr-and-handoff.md)). |
| Handoff | LINE keeps TLS/Vision/XUDP and sends authorized datagrams over the native encrypted UDP channel with replay protection, path MTU discovery and fragmentation ([ADR 0069](../../adr/0069-native-udp-channel-for-handoff-xudp.md)). |
| Block | Rejected by routing / authorization as usual |
| Other (e.g. SOCKS5) | Fail closed (`Unsupported`) |

See Issue [#314](https://github.com/jacek4yang/rust-reality/issues/314).


## Keep destination rewrites

A Keep frame may embed a new UDP destination (multi-address association). Each
rewrite is re-evaluated through the same canonical routing table, DNS strategy,
and capability-aware egress authorization (`authorize_xudp_egress`) as the
opening New frame. A destination that previously routed to Direct does **not**
authorize a later Block or unknown outbound — the session fails closed. NXR and
Handoff authorize as themselves and must never be silently remapped to Direct.
The opening frame binds the association to its outbound tag. Both the opening
batch and subsequent frames must match that tag even when two routes use the
same protocol. A mismatch closes the association before forwarding.

## Destination resolution

LINE looks up a destination name only for [routing](../configuration/routing.md#strategy)
or Direct egress. NXR and Handoff carry the authorized name to LANDING,
which resolves it locally under [ADR 0081](../../adr/0081-resolve-destinations-at-egress.md).
Replies always identify the actual source IP and port.

- NXR resolves the authenticated OPEN destination and each explicit
  destination change. An omitted address reuses the last selection. A failed
  lookup closes the carrier so a later datagram cannot use a stale target.
- Handoff names the destination in each DATA plaintext, including after an
  addressless Keep. A 253-byte name with the maximum 7526-byte payload needs
  17 fragments at the 512-byte packetization floor. LANDING bounds pending
  datagrams per listener and per session. Lookup failure or queue pressure
  drops the affected datagram. LANDING discards answers for closed or replaced sessions.

## Carrier

XUDP datagrams ride inside the existing REALITY + Vision stream. This is not a second public wire protocol and not native QUIC transport.

NXR frames use each 32-bit sequence value at most once per association and
direction. Exhausting the sequence space closes the association; it never wraps
to zero under the same session key. Even a previously valid MAC cannot authorize
a repeated sequence. A new association requires a fresh authenticated open.

## Client SOCKS5 UDP ASSOCIATE

The unified client accepts loopback SOCKS5 UDP ASSOCIATE and carries datagrams
as XUDP over one committed REALITY + Vision LINE (Mux command `0x03`).

- Multi-address sessions: each SOCKS5 UDP datagram may name a different
  destination; the first opens XUDP (`New`), later packets use `Keep` (with
  destination rewrite when the target changes).
- LINE ownership: selection commits before the ASSOCIATE success reply; the
  association never migrates mid-session.
- UDP/443: permitted only when the LINE sets `allowUdp443: true` (stock
  `xtls-rprx-vision-udp443` policy). Wire flow remains `xtls-rprx-vision`.

## Qualification (unified-client UDP series)

PR4 adds process-level evidence on top of the unit framing/auth/server Direct
tests from earlier PRs:

| Evidence | What it proves |
| --- | --- |
| SOCKS5 UDP ASSOCIATE E2E | Loopback client → REALITY entry → Direct UDP echo with byte-exact payload |
| UDP/443 policy | Without `allowUdp443`, UDP/443 fails closed; with it, XUDP may carry 443 |
| Framing fuzz | `fuzz_decode_xudp_packet` remains in the wire-parser fuzz shard |
| Route fail-closed | Block/unknown reject at authorize; NXR/Handoff are distinct capabilities and must not silently become Direct |
| NXR UDP E2E (PR3) | rust↔rust and stock Xray Client → LINE → NXR LANDING → UDP echo; LANDING source `127.0.0.2` proof; multi-dest Keep; Block → zero packets; genuine Quinn+h3 UDP/443 via NXR; `allowUdp443` policy |
| Handoff native UDP channel (ADR 0069) | Packet codec, OPEN admission/replay/rotation, AEAD tamper and reflection, replay window, fragmentation limits and PMTU state machine (unit); loopback LINE↔LANDING with forged/replayed traffic, NAT rebinding, OPEN loss, open timeout, refused egress, black-hole and shrinking/growing paths (integration); interface MTU drop mid-session in a root network namespace; fuzz target `handoff_udp_packets` |
| Handoff UDP E2E | rust↔rust and stock Xray → LINE → Handoff LANDING → UDP echo; LANDING source `127.0.0.2` proof; multi-dest Keep + Block zero packets; stock Xray with `geoip:private`/GeoSite rules, DNS, STUN and large datagrams (`stock_xray_handoff_native_udp_user_routing_shape`); genuine Quinn+h3 UDP/443; Native gates |
| Dual-stack domain UDP | stock Xray, owner's SOCKS5 script order (IP literals, then domains on one association) for a `direct` and a `via-landing` user where the domain resolves AAAA-first (`stock_xray_dual_stack_domain_udp_after_ip_literals_direct_and_handoff`); Direct XUDP keeps one socket per address family and drops unroutable datagrams without closing the session |

This is **not** native QUIC transport. QUIC/443 traffic, when permitted, is still
UDP datagrams inside Vision/XUDP over the existing REALITY LINE.

Cancellation and association teardown: closing the SOCKS5 TCP control connection
ends the XUDP association; idle associations expire per `XUDP_ASSOCIATION_IDLE`.

## Cross-implementation notes

Directional contract (AGENTS.md §6, ADR 0059):

| Direction | Gate status |
| --- | --- |
| rust-reality Client ↔ rust-reality Server | **Required** (TCP Vision + UDP/XUDP, including `allowUdp443`) |
| Unmodified stock Xray Client → rust-reality Server | **Required** ingress; Exact-head Native exercises it |
| rust-reality Client → stock Xray Server | **Not required**; no guarantee; not a CI/Native/Frozen/release gate |

- **TCP Vision / REALITY** with unmodified Xray-core **clients** continues under
  Exact-head Native qualification.
- **UDP via XUDP — mandatory proven:** unmodified stock Xray SOCKS client
  (`udp: true`, flow `xtls-rprx-vision-udp443`) → rust-reality entry Direct UDP
  echo. Native and QEMU qualification share the current pin in
  `tools/fixtures/stock-xray.json` (Xray v26.10.31). They verify both archive and
  executable SHA-256. Exact-head Native exports `XRAY_BIN` and runs
  `stock_xray_client_udp_echo_via_rust_reality_entry` with `--ignored --exact`
  (`tests/xudp_stock_xray_interop.rs`). The test panics if `XRAY_BIN` is missing;
  the workflow also fails on skip markers, zero matched cases, or any result
  other than exactly one pass. Local loopback single-datagram RTT samples
  (including fresh association setup) are diagnostic only, not a throughput claim.
- **UDP via XUDP — historical / ignored (not a release blocker):** rust-reality
  unified client → stock Xray VLESS+REALITY server. Past failure evidence
  (Go ClientHello parse, inbound `SetFlushNext` response ordering, freedom
  private-IP default block) is retained for archaeology; the test stays
  `#[ignore]` and MUST NOT block merge or release.
  Exploratory commit messages that mention enabling RR→Xray (e.g. tree history
  around ClientHello fixes) are **not** mandatory acceptance criteria.
- **QUIC/HTTP3 UDP/443 (rust↔rust):** not native QUIC transport on the REALITY
  LINE. XUDP carries UDP datagrams; `allowUdp443` gates destination port 443
  (stock vision-udp443 policy). Exact-head Native grants `CAP_NET_BIND_SERVICE`
  to `tests/quic_h3_udp443_e2e.rs`, sets `RR_REQUIRE_UDP443=1`, and runs:
  (1) positive UDP/443 echo via SOCKS5 UDP ASSOCIATE, (2) negative policy
  without `allowUdp443`, (3) genuine Quinn+h3 client → SOCKS5 UDP ASSOCIATE →
  rust-reality Client → REALITY+Vision+XUDP → rust-reality Server → Direct
  UDP/443 → independent h3 origin (ALPN `h3`, multi request/response, short
  idle, TCP watchdog on `:443` must see zero accepts). Unprivileged bind is
  **FAIL**, never a green skip. Quinn/h3 are **dev-dependencies only**.
- GlobalID affinity is **process-wide** (`process_xudp_global_map`). Payload
  capped at stock `buf.Size - 666` (7526); encode is failure-atomic.
  Association limits: `XUDP_MAX_ASSOCIATIONS`, idle expire, FD budgets;
  control EOF ends SOCKS5 UDP ASSOCIATE.

## Adversarial lifecycle and routing (Q3)

Exact-head Native runs `tests/xudp_adversarial_lifecycle.rs` as a mandatory
gate (`xudp-adversarial` evidence). It proves:

| Gate | Evidence |
| --- | --- |
| Destination rewrite security | Direct→Block/NXR/Handoff rejects; zero datagrams to a forbidden destination when authorization is withheld |
| GlobalID ownership | Active id cannot be claimed by a different VLESS user (`AssociationConflict`); capacity is process-wide (`XUDP_MAX_ASSOCIATIONS`) |
| Incomplete-frame progress | Truncated buffers retain bytes and require another read (no busy-spin) |
| Payload boundaries | Exact `XUDP_MAX_PAYLOAD_LEN` (7526) encodes; oversize fails closed and is failure-atomic |
| Cancel / recovery | `close` → expire → purge frees the GlobalID; same owner may reopen |
| Malformed + pressure | Codec rejects malformed prefixes; association limit under pressure then recovers |
| Fail-detection demos | UnauthorizedRewrite and egress route-class gates must remain present |

Rust Client → stock Xray Server remains **not required** (ADR 0059).

## Quantitative UDP performance (Q4)

`tests/xudp_udp_performance.rs` records loopback single-datagram RTT through
rust↔rust SOCKS5 UDP ASSOCIATE → XUDP, plus an A/A median ratio as noise
characterisation. Each timed call opens a new SOCKS/REALITY/XUDP association;
the initial untimed exchange primes shared caches but does not remove setup
from subsequent samples. This is not persistent-association datagram latency.
Exact-head Native may retain the receipt. These numbers are
**not** Internet throughput, **not** a capacity claim, and **not** a universal
speedup claim. Optional stock Xray Client→RR samples (when `XRAY_BIN` is set in
other suites) remain diagnostic; rust-reality Client→Xray Server is never required.

## PR7 six-cell Native matrix

Exact-head Native aggregates six client×topology UDP cells and fails closed on
a missing receipt or SKIP token:

| Client | Topology | Receipt gate |
| --- | --- | --- |
| rust-reality | Direct | `rust-direct-xudp` |
| rust-reality | NXR | `nxr-xudp-e2e` |
| rust-reality | Handoff | `handoff-xudp-e2e` |
| stock Xray | Direct | `stock-xray-xudp` |
| stock Xray | NXR | `stock-xray-nxr-xudp` |
| stock Xray | Handoff | `stock-xray-handoff-xudp` |

Adversarial lifecycle covers Keep rewrite security, GlobalID capacity,
association cancel/recover, repeated fault-cycle resource recovery, NXR frame
replay/bad-MAC rejection, cross-outbound Keep fences, reload-style retirement
without mid-life authority widening, and the no-silent-Direct fallback fence
for NXR/Handoff. TCP Vision client paths are re-exercised after the XUDP gates
(`tcp-non-regression`).

### QEMU / Frozen UDP acceptance

| Layer | Role |
| --- | --- |
| Exact-head Native | Six client×topology UDP cells, adversarial lifecycle, genuine QUIC/H3, and `ulimit -n 256` NXR+Handoff. Runs on the runner. Not a guest kernel. |
| QEMU guest | Four KVM cells, `nxr`/`handoff` × `ordinary`/`constrained`. Distinct guest kernels. LINE is `line-a` `192.0.2.1`. LANDING is `landing` `192.0.2.2`. The UDP origin lives only in the LANDING netns `198.51.100.2`. Successful datagrams are emitted from the LANDING listener address `192.0.2.2`. LINE cannot bypass LANDING. |
| Frozen aggregate | Fail-closed on the TCP four-cell VM campaign, the guest UDP four-cell receipts, and Exact-head Native six-cell, adversarial, and constrained receipts for the same SHA. |

Host-only tests are not guest qualification. TCP-only QEMU success is not UDP completion.

