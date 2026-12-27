# rust-reality

[![CI](https://github.com/jacek4yang/rust-reality/actions/workflows/ci.yml/badge.svg)](https://github.com/jacek4yang/rust-reality/actions/workflows/ci.yml)
[![Security](https://github.com/jacek4yang/rust-reality/actions/workflows/security.yml/badge.svg)](https://github.com/jacek4yang/rust-reality/actions/workflows/security.yml)
[![Release](https://img.shields.io/github/v/release/jacek4yang/rust-reality?display_name=tag&sort=semver)](https://github.com/jacek4yang/rust-reality/releases)

English | [简体中文](README.zh-CN.md)

`rust-reality` is a Linux-focused, single-binary proxy server. Its only public
client entry is **VLESS + REALITY + `xtls-rprx-vision`**. An optional, separate
NXR protocol carries authenticated per-flow traffic from a public line node to
a firewall-restricted landing node. NXR keeps client session keys on the line.
With TCP Handoff, the line node completes the client handshake and
authentication, then transfers sealed TLS session state and keys to the
landing. The line node relays client TLS ciphertext.
The landing can decrypt it and must be trusted. With Handoff XUDP, the line
node retains the client session and sends authorized datagrams over a
separate encrypted UDP channel to the landing.

New contributors should start with [CONTRIBUTING.md](CONTRIBUTING.md) and the
[documentation index](docs/en/index.md); together they route development work
to the architecture, repository ownership map, workflow, and test guidance.

```text
Xray-compatible client
  -> VLESS + REALITY + Vision
  -> rust-reality line or standalone node
  -> direct | block | SOCKS5 | NXR | Handoff
  -> optional NXR or Handoff landing node
  -> destination
```

## Highlights

- v2 uses a single owned X25519 boundary for its protocols and retains mature
  delegated hashes, AEAD, signatures and ML-KEM. See the
  [provider mapping](docs/en/development/crypto-providers.md) and
  [bounded landing compatibility](docs/adr/0027-preserve-the-existing-v18-handoff-landing.md).
- Public VLESS + REALITY + Vision ingress is gated end to end with an
  unmodified stock Xray client. Current qualification pins live in
  [the reference fixture](tools/fixtures/stock-xray.json).
- A wildcard LANDING replies to each LINE from the IP address
  that received its Handoff UDP OPEN. This keeps replies reachable when
  different LINE nodes contact different addresses on one LANDING. LANDING
  can also handle a first request that arrives just before its OPEN.
  If LANDING loses its session state, LINE can reopen the encrypted UDP
  channel to the same address while Xray stays connected. The public UDP
  source port can change. Use one XUDP association per outbound tag.
  See [Handoff configuration](docs/en/configuration/handoff.md)
  and the decisions on the [native channel](docs/adr/0069-native-udp-channel-for-handoff-xudp.md)
  and [channel recovery](docs/adr/0075-handoff-udp-channel-recovery.md).
- LINE [shares unchanged GeoIP and GeoSite indexes](docs/adr/0077-share-unchanged-geo-labels.md)
  across routing snapshots while existing connections keep their original
  rules. After a connection burst subsides, glibc builds also
  [ask the allocator to return free heap pages](docs/adr/0072-glibc-malloc-trim-after-connection-burst.md)
  to the kernel.
- Per-LINE Chrome 156.0.8078.74 and Firefox 159.0 ClientHello profiles in the
  unified client are verified against native Windows browser captures. See
  [client configuration](docs/en/configuration/client.md).
- The unified client carries SOCKS5 UDP ASSOCIATE as XUDP over Direct, NXR, and Handoff.
  This is not native QUIC, and it is not a measured speedup.
- [Destination DNS](docs/en/configuration/dns-and-network.md#routing-and-dns)
  follows the exit for TCP and XUDP. LINE resolves for Direct, and LANDING
  resolves for NXR and Handoff. IP routing rules can still require a LINE lookup.
  **When upgrading from before v2.5.0, upgrade LANDING before LINE.**
  Test XUDP with both an IP address and a domain name. Older receivers
  can drop domain datagrams.
- Handoff uses TCP by default. To also carry TCP sessions on authenticated
  QUIC streams, configure [a dedicated UDP port](docs/en/configuration/handoff.md#optional-quic-streams-for-tcp)
  on both nodes. LINE selects a transport for each new session. A session
  already submitted to LANDING cannot move to a different transport.
- The [warm TCP pool](docs/adr/0083-renew-the-warm-tcp-reserve-before-expiry.md)
  starts replacing its minimum reserve before idle expiry. This can save
  a TCP round trip when a request arrives as several connections expire.
- Authenticated REALITY setup uses a validated prebuilt cover profile when an
  exact conservative ClientHello class is ready, otherwise a warm live-cover
  TCP socket and then the ordinary cold live-cover path. Unauthenticated,
  malformed, unsupported, and replayed traffic always sees the real cover.
- Directional Vision Direct: each direction switches to a raw kernel relay
  (`splice` preferred) the moment it is authenticated, with split-brain made
  structurally impossible.
- Optional Handoff topology: a line node can transfer an accepted session's
  TLS ownership to a firewall-restricted landing node over one authenticated,
  sealed channel, shedding its per-byte TLS CPU to the landing node
  (measured loopback: −82% line download CPU/GiB).
- Adaptive single-use warm TCP pools pre-pay fixed-peer establishment for
  Handoff, NXR, and SOCKS5. On a valid hit the LINE-to-LANDING/upstream TCP
  handshake leaves the per-flow critical path; every protocol still performs
  its normal per-session authentication and a miss cold-connects immediately.
- Framed record batching, zero steady-state per-record allocations, and zero
  avoidable userspace copies on every data path.
- ring (BoringSSL-derived) AES-128-GCM record AEAD by default; a pure-Rust
  RustCrypto fallback build is one flag away and continuously tested.
- The authenticated server flight preserves the cover-derived ServerHello and
  follows optional CCS, the measured four-position/coalesced handshake shape,
  and an optional fifth post-Finished shape. The latter is represented by an
  empty ApplicationData fake NST with no resumption state. Inspection is
  bounded to 66,642 retained bytes and remains byte-exact on fallback.
- Bounded everything: connections, handshakes, fallbacks, crypto work, replay
  state, buffers, DNS results, descriptors, and splice resources — with
  pressure hysteresis instead of collapse.
- Exact and one-label wildcard REALITY server names, named routing policies a
  user opts into, UUID-owned multi-short-ID authentication, Xray-compatible
  GeoIP/GeoSite assets with atomic last-known-good updates.
- Every admission ceiling, buffer size, and pool bound derived from the
  machine at startup — no benchmark, no network, deterministic — with
  `explain` reporting each value's provenance. Plus cardinality-adaptive
  UUID/routing/outbound indexes and deadline-driven replay expiry instead of
  unconditional live-table scans.
- Strict JSON configuration with compiler-style diagnostics, atomic SIGHUP
  reload, secret-free bounded logging, and seven operator commands: `run`,
  `check`, `doctor`, `explain`, `format`, `check-cover`, `generate`.
- Stable Rust: the main protocol crate denies `unsafe` (Linux ABI unsafe is
  isolated in `crates/rr-linux` under explicit SAFETY invariants), no
  panic/unwrap in the production data path, reproducible tagged release
  archives.

## Performance vs Xray-core

See the [v2.6.0 download and page latency results](docs/en/performance.md#v260-release-evidence)
for the new Handoff measurements.

v2.6.0 keeps the original measurements and hardware attribution in these
historical tables. For current provider decisions and the limits of the
evidence, see
[ADR 0028](docs/adr/0028-finalize-the-v2-crypto-provider-set.md).

Comparator: Xray-core 26.7.28 (commit `5ca6f4b`, go1.26.0, binary SHA-256
`23d228d7…04c5268`) was the historical interoperability reference. Current
client measurements and their limits are in [performance](docs/en/performance.md). Every
v1.9.0 protected Xray-comparison number below retains the v1.6.1 measurement
foundation from the release host (Intel i3-8100 4C/4T, Linux 6.12). Both
servers used warn-level logging (rust-reality performs
no per-connection log work at warn), the same unmodified Xray SOCKS5
client in front of both servers, the same TLS 1.3 REALITY cover, loopback
origins, byte-verified transfers, and balanced ABBA interleaving. These
are controlled same-host results, not Internet speed guarantees. The full
methodology and per-run artifact pointers are in
[docs/benchmarks.md](docs/en/benchmarks.md); earlier per-release headline
tables are kept there as historical evidence.

Connection setup (accept → first Vision transition; 144-sample ABBA):

| concurrency | rust-reality conn/s | Xray conn/s | ratio | p99 rust | p99 Xray |
|---:|---:|---:|---:|---:|---:|
| 1 | 268.5 | 251.4 | 1.07× | 4.5 ms | 17.7 ms |
| 8 | 767.5 | 716.9 | 1.07× | 18.8 ms | 30.8 ms |
| 32 | 853.2 | 784.5 | 1.09× | 59.3 ms | 73.3 ms |

Bulk throughput, v1.9.0 vs Xray p50 ratio (32 MiB × concurrency 32, two
rounds):

| path | ratio |
|---|---:|
| bidirectional | 1.28× |
| Direct download | 1.61× |
| framed download | 1.13× |
| Direct upload | 1.06× |
| framed upload | 1.10× |
| fallback (camouflage relay) | 0.98× |

Server-side DNS (loopback resolver; 8 rounds × 32 connections per phase):
cold p50 29.2 ms vs 30.4 ms, warm p50 23.1 ms vs 25.0 ms with zero upstream
queries on both sides, and a burst of 64 concurrent identical names
finished in 80.2 ms vs 100.2 ms wall time.

Routing decision cost by rule count (balanced ABBA per scale point):

| rules | rust-reality conn/s | Xray conn/s | ratio | p50 rust | p50 Xray |
|---:|---:|---:|---:|---:|---:|
| 10 | 795 | 787 | 1.01× | 29.3 ms | 32.3 ms |
| 100 | 803 | 753 | 1.07× | 28.1 ms | 32.1 ms |
| 1,000 | 813 | 685 | 1.19× | 29.9 ms | 34.9 ms |
| 10,000 | 794 | 324 | 2.45× | 29.8 ms | 81.1 ms |

Memory: after a 10-minute mixed-workload soak the standalone server's
resident set was 8.3 MiB versus Xray's 39.5 MiB under the equivalent load
shape.

Versus v1.5.1: the fallback relay now runs with 512 KiB splice pipes —
server CPU per GiB ratio 0.953 (bootstrap95 [0.925, 0.974], all six ABBA
blocks below 1.0) with splice syscalls halved — and the Vision framed
uplink batches decoded records into one destination write (+5.5%
throughput at concurrency 32, 3.5× fewer origin write syscalls; sparse
flows pay no added latency). The formal release evaluator passed all 40
protected metrics with no regressions against the v1.5.1 release binary.

Versus Xray: server CPU per setup connection was 571 µs vs 925 µs in the
same perf-attributed setup benchmark — rust-reality completes a VLESS +
REALITY + Vision setup with about 0.62× the server CPU.

### Where rust-reality is faster

- Bulk Direct download (1.61×) and bidirectional load (1.28×) at
  concurrency 32 — the Vision Direct splice fast path.
- Setup tail latency: p99 is up to 3.9× lower at c1 (4.5 ms vs 17.7 ms)
  and stays lower through c32.
- Routing at scale: the decision cost is flat from 10 to 10,000 rules
  while Xray's degrades (2.45× connection-rate advantage at 10,000 rules).
- Same-name DNS bursts (1.25× wall time) and resident memory (about 4.8×
  lower RSS under the 10-minute soak).
- Setup CPU cost: 0.62× the server CPU per connection (571 µs vs 925 µs
  task-clock, perf-attributed).

### Where performance is equivalent

- The fallback (camouflage) relay: 0.98× bulk (1.00× on the formal
  byte-exact ABBA gate) — with server CPU per GiB down to 0.953× of the
  v1.5.1 implementation.
- Framed upload (1.10×) and single-stream or small-payload cells
  (≈1.0×, latency-dominated on loopback).
- Setup throughput at c1 (1.07×) and cold/warm DNS resolution latency
  (within ~2 ms p50).

### Operational differences

- Starting Xray with 10,000 explicit domain rules takes ~50 seconds on
  this host (matcher construction); rust-reality starts in ~1 second
  because its routing indices are compiled at config load.
- In the cold-DNS measurement rust-reality issued A and AAAA upstream
  queries (512 upstream queries for 256 names) while the Xray
  configuration issued A-only (256) — a configuration difference, not an
  efficiency claim; the warm phases needed zero upstream queries on both
  sides.

### Limitations of the measurements

- One host (4-core i3-8100), one kernel (Linux 6.12), loopback only;
  concurrency-32 cells on four cores measure scheduler contention as much
  as proxy cost. Numbers describe implementation cost, not Internet
  throughput.
- The concurrency-32 matrix rounds used exploratory sample sizes; only the
  concurrency-1 matrix is a formal release gate.
- Small-payload c1 cells are latency-dominated, and some are bimodal on
  this host.
- In the 32 MiB × c1 Direct upload cell Xray is faster (223 MiB/s vs
  197 MiB/s in the formal matrix; the same ordering appeared in both
  exploratory rounds).
- The DNS phases used a loopback upstream (~0 ms RTT), so cold/warm
  numbers isolate resolver and cache plumbing, not network latency.

## Architecture

One Tokio multi-thread runtime; one task per connection, splitting into two
independent direction tasks after authentication. The framed phase runs
outer-TLS record I/O with Vision padding; at an authenticated Direct boundary
each direction independently transitions to a raw relay — bilateral
socket-reuniting `splice` when both directions arrive, directional `splice`
otherwise, bounded buffered userspace as the decline fallback. Fallback
(camouflage) traffic to the cover target uses the same unified,
FD-accounted relay. See [docs/architecture.md](docs/en/architecture.md) for the
lifecycle, the hot-path topology, the descriptor-budget model, and the
observability events, and [docs/protocol.md](docs/en/protocol.md) for the
protocol stack itself.

## Supported scope

Supported release targets: Linux x86_64 and Linux aarch64 with a modern
kernel. Releases ship four archives: `linux-x86_64-generic` (baseline
x86-64 GNU/glibc, recommended for conventional distributions),
`linux-x86_64-musl` (baseline x86-64, fully static, recommended for Alpine,
other musl systems, and minimal containers), `linux-x86_64-v3` (opt-in;
requires the x86-64-v3 microarchitecture level, no runtime fallback, and no
measured advantage on the validation host — the record AEAD dispatches to AES
hardware at runtime in every tier), and `linux-aarch64-generic` (ARMv8.0 with
neon, built and smoke-tested natively on ARM runners). Use a baseline archive
when CPU support is unknown and select GNU versus musl for the deployment
userspace.

The public inbound does not support plain VLESS, TLS-only VLESS, WebSocket,
native QUIC/MASQUE, or non-Vision flow. UDP is carried only as **XUDP** inside
REALITY + Vision (SOCKS5 UDP ASSOCIATE / Mux `0x03`); it is not a raw UDP
proxy inbound. NXR is not a public protocol and does not
encrypt payload after its one-time authenticated request. The public protocol
carries an end-to-end interoperability gate using an unmodified Xray-core
26.10.31 client. Operators must still review the threat model, firewall
policy, cover target, and resource limits for their own VPS.

## Quick start

Install, generate the material you cannot invent, write about twenty lines of
JSON, and connect a client.

```shell
sha256sum --check SHA256SUMS
tar -xzf rust-reality-v<version>-linux-x86_64-generic.tar.gz
sudo install -m 0755 rust-reality /usr/local/bin/rust-reality
```

Pick a cover target and test it **from the server**, because the answer
depends on the network path:

```shell
rust-reality check-cover --cover www.microsoft.com:443
```

Generate the three values that must not be typed by hand:

```shell
rust-reality generate x25519     # private half -> server, public half -> client
rust-reality generate uuid
rust-reality generate short-id
```

Write `/etc/rust-reality/config.json`:

```json
{
  "role": "entry",
  "listeners": [
    {
      "port": 443
    }
  ],
  "reality": {
    "cover": "www.microsoft.com:443",
    "privateKey": "ERERERERERERERERERERERERERERERERERERERERERE"
  },
  "users": [
    {
      "id": "11111111-1111-4111-8111-111111111111",
      "shortIds": [
        "0123456789abcdef"
      ],
      "label": "alice"
    }
  ],
  "routing": {
    "default": "direct"
  }
}
```

Six fields, each one a decision. Everything else — thread counts, connection
ceilings, buffer sizes, timeouts, DNS caching, relay strategy — is derived
from the machine at startup, and `explain` will show you what it decided.

```shell
rust-reality check   -c /etc/rust-reality/config.json   # offline; never touches anything
rust-reality doctor  -c /etc/rust-reality/config.json   # dials the cover, resolves DNS
rust-reality explain -c /etc/rust-reality/config.json   # what the omitted fields became
rust-reality run     -c /etc/rust-reality/config.json
```

Point an Xray-compatible client at it with the UUID, the short ID, the
**public** key from `generate x25519`, the cover hostname as SNI, and flow
`xtls-rprx-vision`.

There is no command that writes a configuration for you. The file is short,
every field in it is a decision, and an operator who wrote it can debug it.
The full walkthrough, including the line/landing topologies, is in
[getting started](docs/en/getting-started.md).

## Configuration

One strict JSON file. The first field decides the shape of the rest:

- **`role: "entry"`** — a public node: VLESS over REALITY with Vision, users,
  routing.
- **`role: "landing"`** — a hidden node behind a firewall, reachable only from
  an entry node, whose IP is what destinations see.
- **`role: "client"`** — a local loopback node: SOCKS5 (CONNECT + UDP ASSOCIATE
  via XUDP) and/or HTTP CONNECT inbound, REALITY LINEs to an entry, optional
  multi-LINE sticky+hedge selection (ADR 0032). Not a public listener.

Unknown fields, unknown enum values, duplicate keys, dangling references, and
reused key material are all rejected before a listener is bound, with the
offending line quoted and secrets redacted.

`outbounds` and `routing.policies` are objects keyed by name, so the key *is*
the identity and there is no `tag` field. `routing.rules` and `listeners` are
arrays, because first-match order and endpoint multiplicity are real.
`direct` and `block` always exist and are never declared.

Every field with a machine-dependent default is optional, and **omitting it
means "derive it"** rather than "use a constant". Writing a value pins it,
even when it equals what would have been derived — which is why `explain`
can report each value as `operator-pinned`, `startup-derived`, or `default`.

Configuration written for a release before v1.9 is not accepted, and there is
no migration path or compatibility mode.

Start with [how configuration works](docs/en/configuration/index.md); the
[reference](docs/en/configuration/reference.md) states every object, field,
default, and reload rule.

## Deployment

`rust-reality run -c <config>` stays in the foreground for systemd.
SIGINT/SIGTERM drain live relays and stop; SIGHUP validates and atomically
publishes a new generation while established connections keep the one that
admitted them. A reload that changes a cold setting — `role`, `listeners`,
`network`, `dns`, or any `runtime` field — is refused by name and the running
configuration keeps serving.

Install and review
[`deploy/rust-reality.service`](deploy/rust-reality.service) for a hardened
systemd baseline, and follow
[deployment](docs/en/operations/deployment.md) for release verification,
service accounts, firewall boundaries, upgrades, and rollback. When something
is wrong, [troubleshooting](docs/en/operations/troubleshooting.md) is
organised by symptom.

## Security

Read the [threat model](docs/en/threat-model.md) before exposing a listener, and
the [security policy](SECURITY.md) for supported versions, private
vulnerability reporting, and the cryptographic boundary — including the ring
AEAD provider's documented zeroization tradeoff and the
`--no-default-features` RustCrypto fallback build. The program cannot stop
upstream volumetric DDoS from saturating a VPS link. NXR must be
firewall-restricted, and its post-authentication bytes are plaintext. Never
publish real private keys, UUIDs, NXR PSKs, credentials, packet captures,
access tokens, or deployment configuration in an issue or log.

## Documentation

| Guide | English | 简体中文 |
| --- | --- | --- |
| Documentation index | [English](docs/en/index.md) | [简体中文](docs/zh-CN/index.md) |
| Getting started | [English](docs/en/getting-started.md) | [简体中文](docs/zh-CN/getting-started.md) |
| How configuration works | [English](docs/en/configuration/index.md) | [简体中文](docs/zh-CN/configuration/index.md) |
| Standalone node | [English](docs/en/configuration/standalone.md) | [简体中文](docs/zh-CN/configuration/standalone.md) |
| Users and credentials | [English](docs/en/configuration/users-and-credentials.md) | [简体中文](docs/zh-CN/configuration/users-and-credentials.md) |
| Routing | [English](docs/en/configuration/routing.md) | [简体中文](docs/zh-CN/configuration/routing.md) |
| Line and landing nodes | [English](docs/en/configuration/line-landing.md) | [简体中文](docs/zh-CN/configuration/line-landing.md) |
| Handoff | [English](docs/en/configuration/handoff.md) | [简体中文](docs/zh-CN/configuration/handoff.md) |
| Configuration reference | [English](docs/en/configuration/reference.md) | [简体中文](docs/zh-CN/configuration/reference.md) |
| CLI reference | [English](docs/en/cli.md) | [简体中文](docs/zh-CN/cli.md) |
| Deployment | [English](docs/en/operations/deployment.md) | [简体中文](docs/zh-CN/operations/deployment.md) |
| Troubleshooting | [English](docs/en/operations/troubleshooting.md) | [简体中文](docs/zh-CN/operations/troubleshooting.md) |
| Protocol overview | [English](docs/en/protocol.md) | [简体中文](docs/zh-CN/protocol.md) |
| Architecture | [English](docs/en/architecture.md) | [简体中文](docs/zh-CN/architecture.md) |
| Performance | [English](docs/en/performance.md) | [简体中文](docs/zh-CN/performance.md) |
| Benchmarks | [English](docs/en/benchmarks.md) | [简体中文](docs/zh-CN/benchmarks.md) |
| Threat model | [English](docs/en/threat-model.md) | [简体中文](docs/zh-CN/threat-model.md) |
| Security policy | [English](SECURITY.md) | [简体中文](docs/zh-CN/security.md) |

## Build and development

The pinned toolchain is declared in `rust-toolchain.toml`:

```shell
cargo install cargo-nextest --version 0.9.140 --locked
cargo install cargo-deny --version 0.19.4 --locked
cargo install cargo-audit --version 0.22.2 --locked
cargo dev check --all
cargo dev release build linux-x86_64-generic
```

The quality gate includes formatting, strict Clippy, dependency policy,
RustSec audit, documentation, nextest, release-mode tests, doc tests, and
benchmark harness execution. Security CI additionally runs every target from
`fuzz/Cargo.toml` in bounded shards, with a deeper scheduled fuzz budget, plus
ASan/LSan and TSan jobs. The default build uses ring for the
TLS 1.3 AES-128-GCM record AEAD; `cargo build --release
--no-default-features` selects the pure-Rust RustCrypto provider with no
other behavioral change.

## Acknowledgements

`rust-reality` is an independent, from-scratch Rust implementation, but it
stands on the work of a wider open-source community. In particular, thank you
to:

- [Xray-core](https://github.com/XTLS/Xray-core) for the VLESS, REALITY, and
  Vision ecosystem, reference behavior, and the unmodified client used by the
  interoperability and comparison gates.
- [Rust](https://www.rust-lang.org/) and [Tokio](https://tokio.rs/) for the
  language, tooling, and asynchronous networking runtime.
- [ring](https://github.com/briansmith/ring) and the
  [RustCrypto](https://github.com/RustCrypto) projects for the cryptographic
  implementations used by the protocol stack.
- [Hickory DNS](https://github.com/hickory-dns/hickory-dns) for the asynchronous
  DNS resolver used by configured upstream resolution.

Thanks also to every maintainer and contributor behind the dependencies
recorded in `Cargo.lock`. Each third-party project remains subject to its own
license.

## Friends

- [LINUX DO](https://linux.do/) — a friendly developer and technology
  community.

## License

Licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option. Third-party dependencies retain their own licenses;
`deny.toml` constrains them to a permissive allow-list.
