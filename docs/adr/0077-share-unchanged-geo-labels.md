# ADR 0077: Share unchanged Geo indexes across routing snapshots

Status: Accepted

## Context

An established LINE session keeps the routing snapshot it started with.
Refreshing unchanged files used to compile a new domain or IP index for
each requested label. A connection spanning a refresh could therefore
keep a second copy of the same index alive. Heap trimming under
[ADR 0072](0072-glibc-malloc-trim-after-connection-burst.md) can release
freed allocations only.

## Decision

During a refresh, borrow the last published snapshot. Compare each
required label within its matcher kind, logical source (including the
external filename where applicable) and normalized label name. Compute
SHA-256 over the complete serialized label message, including the GeoIP
reverse flag. Reuse the immutable index through an `Arc` when the digests
agree. A changed encoding conservatively triggers compilation even when
the effective rules are equivalent.

The loader still bounds and reads the input, scans the file and checks
for duplicate and missing labels. Existing download and cache fallback
rules select the input. The digest identifies content and provides no
source authentication. Publish a complete candidate atomically. Each
snapshot owns only its required indexes and has no link to its predecessor.
An existing connection continues to see its original rules.

## Evidence and limits

The [LINE memory experiment](../../benchmarks/evidence/line-memory.json)
uses one CPU and a 1 GiB cgroup per process. It exercises unchanged
`geoip:private`, `geoip:cn` and `geosite:cn` with an accelerated one-second
refresh interval. Each of 24 rounds holds one more TCP connection or XUDP
association open. Two runs in opposite build order gave these LINE
cgroup measurements in MiB, sampled at the end of round 24.

| Sessions | Before sharing | With sharing |
| --- | ---: | ---: |
| TCP | 222.55 / 223.77 | 51.57 / 51.21 |
| XUDP | 212.46 / 220.67 | 52.26 / 52.50 |

The separate runs without held sessions show the cost of refresh itself.
Memory-management traces and optimized disassembly cover the loader and
both match methods. Digest computation stays on the loading path.

Each index adds a digest, reference counts and an indirection at lookup.
Changed labels can still coexist for the lifetime of sessions using them.
File buffers and temporary parse allocations remain. Slow readers can
separately cause substantial kernel socket charges on LINE. The stall
controls show why a high service peak alone cannot identify retained
indexes. This change leaves TCP flow control and socket sizes untouched.
