# Performance

English | [简体中文](../zh-CN/performance.md)

This document records the measured performance properties of the v1.0.0 data
plane and the evidence behind each design decision. Unless stated otherwise,
numbers were measured on the validation host: Intel Core i3-8100 (4C/4T @
3.60 GHz), 16 GiB RAM, Debian 13, **Linux 6.12.94+deb13-amd64**, rustc
1.96.0, loopback against a compiled Go origin with an unmodified Xray 26.7.28
client. Loopback shares the host CPUs between server, client, and origin;
these numbers describe implementation cost, never Internet throughput. The
frozen v1.0.0 release comparison matrix is published in
[benchmarks.md](benchmarks.md). v1.6.0, v1.5.1, and v1.5.0 evidence is in the
sections immediately below and keeps the v1.0.0 tables unchanged as
historical release measurements.

## Upload storage ownership experiment

The paired-upload experiment `b436d294` reduced observed upload CPU but retained
separate enlarged local and TLS buffers. Its [matched diagnostic](../../benchmarks/evidence/releases/v2.3.0/client-paired-upload-b436d29/archive-manifest.json)
has 14,040 successful requests; three blocks are not confidence bounds.
The [post-upload residency comparison](../../benchmarks/evidence/releases/v2.3.0/client-paired-upload-memory-b436d29/assessment.json)
shows 15,648-15,724 KiB anonymous memory at 128 connections, versus
10,328-10,480 KiB for `1c1930f`. All nine runs recover descriptors, but this
does not excuse the extra retained storage. [ADR 0066](../adr/0066-reject-duplicated-upload-storage.md)
rejects that layout. Current TCP upload reuses one connection-owned buffer for
local input, in-place Vision framing and canonical TLS sealing. Byte-equivalence
and cancellation tests verify ownership; performance and residency must still
be measured on the final source. No release qualification follows from this
rejected experiment.

## Native browser client: qualified development measurements

The following comparisons bind candidate `2fb3076` (binary SHA-256
`801c4d8d3a9de87277e6f9c2d1055733ea70c092c09ee99c6473ccaf29d0e862`)
and collector `38abe32`. They use Rust 1.99.1, the i5-1240P's logical CPUs
0,2,4,6, unchanged governor and limits, and a private loopback namespace.
These are development-binary measurements, not final release qualification or
WAN throughput. Ratios are candidate/baseline; intervals are the collector's
95% block bootstrap. Failed and cancelled earlier experiments remain retained.

### Complete fixed-frequency comparison for the reserved upload buffer

Candidate `0c5b1dc` versus working Chrome baseline `d72abc2` completes 20 ABBA
blocks (80 slots), five samples per cell, concurrency 1/8/32/64 and all five
16-MiB traffic shapes. The immutable collector is `38abe32`, the shared server
is `c02e488`, and both arms use the same 2.4-GHz policy on CPUs 0/2/4/6.
All 8,000 data batches (252,000 verified requests) and 1,600 setup batches
complete without failure. Periodic host observations detect no compiler;
all modified frequency policies are restored exactly after collection.

All 40 data CPU/rate intervals and all 16 setup CPU/rate/p50/p99 intervals
pass their unchanged limits: CPU and p50 at most 1.01, rate at least 0.99,
and setup p99 at most 1.02. Ratios below compare candidate with baseline;
parentheses contain the qualified collector's 95% block-bootstrap interval.

| Shape and concurrency | CPU/GiB ratio | Throughput ratio |
| --- | --- | --- |
| direct-upload, c1 | 0.9872 (0.9748, 0.9935) | 6.2562 (6.2300, 6.2763) |
| direct-download, c1 | 0.9162 (0.9094, 0.9230) | 4.9782 (4.9750, 4.9820) |
| framed-upload, c1 | 0.8057 (0.7941, 0.8097) | 6.9135 (6.9069, 6.9365) |
| framed-download, c1 | 0.9848 (0.9765, 0.9925) | 4.9376 (4.9309, 4.9431) |
| bidi, c1 | 0.7498 (0.7418, 0.7541) | 4.2705 (3.9762, 4.6528) |
| direct-upload, c64 | 0.7293 (0.7263, 0.7327) | 1.0860 (1.0824, 1.0888) |
| direct-download, c64 | 0.8287 (0.8243, 0.8337) | 1.0712 (1.0653, 1.0750) |
| framed-upload, c64 | 0.8204 (0.8103, 0.8249) | 1.0885 (1.0831, 1.0948) |
| framed-download, c64 | 0.9756 (0.9656, 0.9843) | 1.0702 (1.0664, 1.0788) |
| bidi, c64 | 0.7732 (0.7718, 0.7756) | 1.0780 (1.0752, 1.0806) |

[All cells, original samples, per-member hashes and binary identities](../../benchmarks/evidence/releases/v2.3.0/client-data-fixed-frequency-0c5b1dc/archive-manifest.json)
are retained, including the intermediate concurrency cells. The data workloads
include connection setup: large low-concurrency rate differences include the
baseline's socket/handshake delays, not just bulk record processing. These
results establish the measured source's local fixed-clock comparison, not WAN
speed, arbitrary hardware behavior, data-transfer p99, or qualification of
later XUDP source changes. Earlier failures remain separate evidence; no
samples were pooled or thresholds relaxed. Final-main Native/Frozen and
package qualification remain required.

### Data transfers with the same Chrome profile

Baseline `d72abc2` and candidate `2fb3076` use Chrome 156.0.8078.74 against
fixed server `c02e488`. Twelve balanced ABBA blocks contain 48 slots and 960
successful workload batches (30,240 requests, 16 MiB each) across concurrency
1,8,32,64 and Direct upload, Direct download, framed upload, framed download
and bidirectional traffic.
All 40 CPU/GiB and throughput intervals pass the predeclared 1% non-regression
limits. At concurrency 64:

| Case | CPU/GiB ratio (95% interval) | Throughput ratio (95% interval) |
| --- | --- | --- |
| Direct upload | 0.8473 (0.8364, 0.8588) | 1.0496 (1.0439, 1.0643) |
| Direct download | 0.9934 (0.9863, 0.9978) | 1.0554 (1.0334, 1.0614) |
| Framed upload | 0.9775 (0.9128, 1.0087) | 1.0605 (1.0280, 1.0735) |
| Framed download | 0.9762 (0.9728, 0.9797) | 1.0781 (1.0739, 1.0848) |
| Bidirectional | 0.9471 (0.9298, 0.9562) | 1.0181 (1.0093, 1.0265) |

Framed upload passes non-regression but its interval does not establish a CPU
improvement. These measurements include connection setup; they do not isolate
AEAD cost or establish data p99 acceptance. The corrected benchmark origin
acknowledges HTTP 100 Continue in both arms. Earlier upload throughput included
curl's expectation wait and is not directly comparable.
[All cells, raw samples and verified archive members](../../benchmarks/evidence/releases/v2.3.0/client-data-ab-d72-2fb3076/archive-manifest.json)
retain the successful comparison. The original `eb91df6` client fails the
Direct HTTPS data preflight with unexpected EOF; its
[failure remains recorded](../../benchmarks/evidence/releases/v2.3.0/client-data-ab-d72-acbe/original-baseline-preflight/failure.json).
`d72abc2` supplies the working canonical TLS I/O and half-close baseline.

### Original client and server baselines

The original fixed-profile client `eb91df6` versus current Chrome completes
73,728 connections without failure in 12 ABBA blocks. All four concurrency
cells pass 1% CPU/rate/p50 and 2% p99 non-regression. Rate ratios range from
4.069 at concurrency 64 to 94.955 at concurrency one; CPU ratios range from
0.1497 to 0.8888. The large low-concurrency change exposes the old socket
policy, not faster cryptographic primitives. At 128 held connections, median
additional anonymous residency is 30.52 versus 38.27 KiB per connection.
Absolute held residency is 10,012 versus 9,790 KiB. The original implementation
starts this phase with more allocator residency, so the incremental ratio alone
does not establish a total-memory regression.
The current canonical TLS reader retains cancellation-safe storage rather than
allocating and copying each record as the original reader did. All 48 slots
recover their original FD count at the two-second checkpoint. Residency is not
an allocation count or proof of long-term retention.
[Original-client evidence](../../benchmarks/evidence/releases/v2.3.0/client-original-setup-2fb3076/archive-manifest.json)
keeps this comparison separate from the same-profile intermediate baseline.

The subsequent `119b37d` experiment reduces initial delivery storage to 8 KiB.
Its [setup/resource comparison](../../benchmarks/evidence/releases/v2.3.0/client-original-setup-119b37d/archive-manifest.json)
passes the setup limits, with absolute held anonymous residency of 10,164 versus
8,744 KiB and recovered residency of 9,764 versus 8,692 KiB. The post-churn
increment is 31.06 versus 32.91 KiB per held connection; these measurements are
not allocator-byte or allocation-count observations. Its
[data comparison fails](../../benchmarks/evidence/releases/v2.3.0/client-data-ab-d72-119b37d/archive-manifest.json):
seven assessments fail and two are unresolved. Direct retains the smaller
socket-read capacity after the transition, increasing high-concurrency download
CPU by about 25-30%. Framed download does not show that regression.

The `6455589` follow-up promotes capacity once at Direct. Its
[16-block, three-sample comparison](../../benchmarks/evidence/releases/v2.3.0/client-data-ab-d72-6455589/archive-manifest.json)
completes 3,840 batches and 120,960 requests without errors. Direct download CPU
passes, but concurrency-64 bidirectional throughput fails: ratio 0.9754 with
95% interval [0.9592, 0.9885], below the 0.99 limit. The other 39 assessments
pass. Both capacity-reduction variants are rejected; the client retains full
16-KiB initial delivery capacity under [ADR 0064](../adr/0064-retain-full-client-delivery-capacity.md).

The [full-capacity repeat at `7e4d89d`](../../benchmarks/evidence/releases/v2.3.0/client-data-ab-d72-7e4d89d/archive-manifest.json)
also completes 3,840 batches and 120,960 requests without functional errors,
but fails concurrency-64 bidirectional throughput: 0.9732 [0.9659, 0.9872].
Thirty-seven assessments pass; concurrency-32 bidirectional throughput and
concurrency-64 framed-upload CPU remain unresolved. Its full executable text
matches `2fb3076`; that earlier successful comparison does not override this
failure. Restoring capacity alone does not establish data-path non-regression.

A [separate three-block PMU diagnostic](../../benchmarks/evidence/releases/v2.3.0/client-bidi-hotspot-7e4d89d/archive-manifest.json)
observes the existing client and server threads during concurrency-64
bidirectional warm-up and three 64-MiB samples. Client send calls fall to 0.502
of baseline, instructions to 0.973, and cycles to 0.938; context switches rise
to 1.129. These median block ratios motivate examining the scheduling work
removed by batched writes, but do not prove causality. Instrumented timing is
not acceptance. Raw counters, frame-pointer samples and the rejected first
controller invocation are retained; no payload or raw user stack is captured.

The [cooperative-budget experiment at `234c38d`](../../benchmarks/evidence/releases/v2.3.0/client-budget-diagnostic-234c38d/archive-manifest.json)
adds a scheduling budget unit for the second batched frame. Its three-block
concurrency-64 diagnostic completes 180 batches and 13,824 requests, but the
bidirectional throughput ratios are 0.9975, 0.9087 and 0.9702 against `7e4d89d`.
There are too few blocks for acceptance-grade intervals. No repeatable target
benefit is observed, so the additional budget accounting is removed; these
diagnostic point estimates are not a statistically resolved regression claim.

The [32-KiB Direct-window diagnostic at `04a1dc5`](../../benchmarks/evidence/releases/v2.3.0/client-direct-window-diagnostic-04a1dc5/archive-manifest.json)
keeps 16-KiB initial delivery storage and reserves the two-record delivery window
once at authenticated Direct. Against `7e4d89d`, its three bidirectional
throughput block ratios are 1.0203, 1.0719 and 1.0198; median CPU/GiB is 0.8658.
Direct-download median throughput and CPU ratios are 1.0370 and 0.8625.
These are promising diagnostic observations, not full qualification against
`d72abc2` or acceptance-grade intervals.

The [predeclared high-concurrency follow-up](../../benchmarks/evidence/releases/v2.3.0/client-data-precision-c64-1c1930f/archive-manifest.json)
uses 20 ABBA blocks and nine samples per cell, retaining all five workloads at
concurrency 64. All 276,480 data requests succeed. Nine of ten metric cells
pass, but bidirectional throughput remains unresolved: ratio 1.0850, 95% interval
0.9764-1.1642. Framed-upload CPU now passes at 0.9180 (0.8182-1.0061).
The follow-up does not pool samples with the earlier concurrency schedule and
does not establish release acceptance. Its initially requested 32-block run was
rejected by the collector before measurement; the retained invocation failure
preceded the corrected, predeclared 20-block campaign. No collector limit or
acceptance threshold was changed.

The [monitored idle-host repeat](../../benchmarks/evidence/releases/v2.3.0/client-data-idle-c64-1c1930f/archive-manifest.json)
retains another complete 20-block, nine-sample c64 campaign without pooling
prior samples. All 276,480 data requests succeed, and periodic monitoring finds
no compiler processes. Nine metrics pass. Bidirectional throughput now passes
at 1.0554 (1.0200-1.0785), but framed-upload CPU remains unresolved at 1.0140
(0.9978-1.0500). The earlier passing framed-upload interval does not replace
this unresolved result. No release acceptance follows. Host observations are
retained; periodic compiler detection is not proof of exclusive physical CPUs
or of the cause of historical variance.

The [framed-upload diagnostic](../../benchmarks/evidence/releases/v2.3.0/client-framed-upload-hotspot-1c1930f/archive-manifest.json)
profiles three balanced ABBA blocks at c64 with 64-MiB payloads. Client median
cycle, instruction and send-call ratios are 0.9683, 0.9165 and 0.3413;
server cycle and instruction ratios are 0.9580 and 0.8957. Client task-clock
block ratios are 1.0553, 0.9495 and 0.9631. Effective client cycles/task-clock
varies from 2.53 to 3.42 GHz across slots. This supports controlling frequency
in the next matched measurement, but does not prove the cause of earlier
variance or establish acceptance. Instrumented timings remain diagnostic.
Raw counters and profiles are retained; selected normal reports decode with
zero lost samples, while one header-only command warns about event metadata.
No application-symbol hotspot claim is inferred from stripped executables.

The [fixed-frequency full comparison](../../benchmarks/evidence/releases/v2.3.0/client-data-fixed-frequency-1c1930f/archive-manifest.json)
uses 20 ABBA blocks, five samples per cell, all five 16-MiB workloads and
concurrency 1/8/32/64. Both binaries use the same 2.4-GHz P-core policy; original
CPU policy fields are restored exactly afterward. All 252,000 data requests
succeed. The result is 38 PASS, one FAIL and one UNRESOLVED, not acceptance.
Direct-upload c1 CPU is 1.0197 (1.0116-1.0371), exceeding the 1% limit;
framed-upload c1 CPU is unresolved at 1.0104 (1.0046-1.0162). All ten c64
metrics pass, including framed-upload CPU 0.9630 (0.9537-0.9728) and
bidirectional throughput 1.0444 (1.0421-1.0486). Earlier passing c1 results do
not override this failure. Failed preflights and all raw samples remain retained.

A [mapped leaf profile](../../benchmarks/evidence/releases/v2.3.0/client-framed-upload-hotspot-1c1930f/candidate-symbol-leaves.json)
uses the exact recorded mmap and a symbol twin with byte-identical executable
text and matching section addresses. In that one c64 diagnostic client slot,
74.25% of sampled cycles are in the kernel and 13.46% in AES-GCM assembly.
This supports investigating local-read syscall amortization; it is not a
low-concurrency root-cause proof or a performance acceptance result.

The [full comparison at `1c1930f`](../../benchmarks/evidence/releases/v2.3.0/client-data-ab-d72-1c1930f/archive-manifest.json)
uses the same 32-KiB Direct-window implementation against `d72abc2`: 16 ABBA
blocks, three samples, 3,840 batches and 120,960 requests, without workload
errors. Thirty-eight assessments pass; two remain unresolved. At concurrency
64, bidirectional throughput is 0.9865 [0.9535, 1.0009], which does not establish
the 0.99 lower bound. Framed-upload CPU/GiB is 0.9918 [0.9736, 1.0271], which
does not establish the 1.01 upper bound. Bidirectional CPU passes at 0.9062
[0.9022, 0.9513]; Direct-download CPU is 0.8628 [0.8598, 0.8659] and throughput
is 1.0665 [1.0598, 1.0715]. CPU savings do not waive throughput uncertainty.
Here bidirectional means simultaneous separate upload and download connections,
not two directions on one socket. These unresolved cells prevent performance
acceptance and require increased precision under the existing contract.
[Local checks and code inspection](../../benchmarks/evidence/releases/v2.3.0/client-qualification-1c1930f/scope.json)
retain the full 19-stage pass, the preceding transient execution failure, and
three supplemental stock Xray 26.10.29 UDP ingress passes with exact identities.

A [separate retained-memory diagnostic](../../benchmarks/evidence/releases/v2.3.0/client-direct-memory-04a1dc5/summary.json)
uses three rotated repeats per binary, 128 persistent verified TLS 1.3 HTTPS
connections, and two exact 1-MiB responses per connection. All 2,304 responses
match and all nine processes recover their initial FD count. Median held
anonymous residency is 11,248 KiB for `d72abc2`, 6,060 KiB for `7e4d89d`, and
8,236 KiB for `04a1dc5`; after close it is 9,164, 5,836 and 7,328 KiB.
The larger Direct window has a real capacity cost versus `7e4d89d`, while this
workload remains below the working `d72abc2` baseline. Initial framed storage
is unchanged. These observations are residency, not allocator counts or a
long-term leak verdict, and do not establish timing acceptance.

[Heaptrack diagnostics](../../benchmarks/evidence/releases/v2.3.0/client-allocations-6455589/archive-manifest.json)
on `6455589` use three repeats of zero- and 128-connection controls. All 1,152
authenticated workload connections succeed. Startup-subtracted allocation calls
per connection are 91.16-91.33 for the original client, 88 for Chrome, and
87-87.01 for Firefox. The ten-second launch-to-stop interval includes profiler
startup; actual instrumented runtimes remain in the reports. Instrumented timing,
RSS and at-exit live allocations are not performance or leak verdicts. These
counts do not qualify the rejected candidate or the restored capacity policy.

With unchanged stock Xray 26.10.29, the original and current servers complete
860,160 connections without failure in 20 ABBA blocks. Per-concurrency rate
intervals and aggregate server CPU per connection pass 1% non-regression;
the CPU ratio is 0.9994 (0.9987, 1.0027). The collector retains raw server
latency samples but does not aggregate their p99 intervals, so this result
does not establish server-tail acceptance.
[Server evidence](../../benchmarks/evidence/releases/v2.3.0/server-original-setup-2fb3076/archive-manifest.json)
does not replace Native or Frozen qualification.

### Firefox profile cost

Chrome and Firefox on the same `2fb3076` executable complete 73,728 connections
without failure in 12 ABBA blocks. Firefox/Chrome CPU ratios are 1.437, 1.450,
1.448 and 1.441 at concurrency 1,8,32,64; rate ratios are 0.792, 0.858, 0.874
and 0.876. This is measured profile cost on this implementation, not an
implementation regression or a claim that the entire difference is unavoidable.
Firefox's additional valid P-256 share is required and is not omitted to improve
the result. [Profile comparison evidence](../../benchmarks/evidence/releases/v2.3.0/client-profile-cost-2fb3076/archive-manifest.json)
retains all intervals and binary identities.

## Native browser client: intermediate setup changes

A same-profile implementation comparison uses Chrome 156.0.8078.74 in both
arms: baseline `d72abc2` and candidate `acbe49c`, with fixed server `c02e488`.
This measures the socket, buffer and connection-lifetime changes; it is not a
comparison against the original release or a final release qualification.
The frozen collector is `7163414`, built with Rust 1.99.1. On an Intel i5-1240P,
processes share four physical P cores (logical CPUs 0,2,4,6). The CPU governor
and limits are unchanged. A private loopback network namespace isolates churn
from the host conntrack table; collector and product processes run as UID 1000.

Twenty balanced ABBA blocks contain 80 slots and 960 samples, each with 128
connections, with zero failed connections. The table reports candidate/baseline
medians and 95% block-bootstrap intervals; each concurrency is assessed
separately. CPU is attributed client scheduler time per connection.

| Concurrency | Setup rate ratio (95% interval) | CPU ratio (95% interval) | p99 ratio (95% interval) |
| --- | --- | --- | --- |
| 1 | 95.597 (94.975, 95.947) | 0.1341 (0.1325, 0.1345) | 0.0121 (0.0119, 0.0125) |
| 8 | 27.280 (27.170, 27.366) | 0.2940 (0.2910, 0.2960) | 0.0548 (0.0542, 0.0555) |
| 32 | 7.722 (7.606, 7.868) | 0.5119 (0.5031, 0.5158) | 0.1842 (0.1815, 0.1898) |
| 64 | 4.094 (4.002, 4.115) | 0.7910 (0.7825, 0.7942) | 0.3216 (0.3104, 0.3372) |

At concurrency one, median setup latency falls from about 45.4 ms to 0.466 ms.
This workload exposes the earlier client's socket policy; the ratio is not a
claim of faster cryptographic primitives or Internet throughput. At 128 held
connections, the median anonymous residency increment per connection falls from
92.59 KiB to 38.13 KiB. All slots recover their initial descriptor count within
the observed two-second checkpoint. Residency is not an allocation count or
proof of long-term retention.

[Raw samples, binary identities, commands and checksums](../../benchmarks/evidence/releases/v2.3.0/client-setup-ab-d72-acbe-isolated/archive-manifest.json)
retain every slot. The preceding isolated A/A control covers 860,160 connections
without failures; its CPU and rate intervals fit 1%, but two p99 intervals do
not resolve 2% equivalence. That control remains explicitly unresolved in its
[retained assessment](../../benchmarks/evidence/releases/v2.3.0/client-setup-isolated-acbe49c/archive-manifest.json).
These results establish an intermediate setup comparison only. They do not
establish Firefox cost, data throughput, WAN behavior or final source acceptance.

## v1.7 development: authenticated cover TCP warming

The first cover-latency phase keeps the real TLS cover authoritative but moves
its TCP three-way handshake into a bounded background pool. A controlled
one-leg veth/netem run applied a measured 50 ms cover RTT while leaving the
client/server loopback path unchanged. Three balanced ABBA blocks compared the
immutable pre-feature main binary (`6cff6b7`, SHA-256 `e92ac308…ffd94`) with
candidate `aaf6a25` (SHA-256 `be02eb84…096e46`), retaining 24 raw samples and
zero failures. Median candidate/baseline setup-rate ratios were 1.9297 at c1
(95% block-bootstrap 1.9288–1.9299) and 1.8402 at c8
(1.7676–1.8943). Thus a warm hit removes one cover TCP RTT while the current
cover ClientHello-to-flight RTT remains.

Server task-clock per measured connection was 0.9929× baseline (95% interval
0.9926–1.0027); median instructions were about 0.44% lower. Context switches
remained about 5.4% higher because speculative replacement connects overlap
the active cover transaction, down from about 18.5% with the rejected 10 Hz
controller. A focused `strace` ABBA traced only `read`/`recvfrom`/`recvmsg` and
found no candidate syscall-count expansion (roughly 2,775–2,790 calls per
slot), rejecting the passive stale-socket check as the CPU cause.

The aggregate pool counters include the intentionally nonblocking startup
warmup and the c1-to-c8 burst transition: 834/864 checkouts hit (96.53%), with
4–7 cold fallbacks per candidate slot and no stale discards or failed samples.
This is not a 99.9% steady-state claim. The pool recovered without queuing user
flows, but a mathematically instantaneous workload step can exceed its current
ready stock. Raw evidence, including losing controller experiments, is retained
under `artifacts/release-train/v1.7.0/cover-warm-pool/` outside the repository.
Prebuilt cover profiles are not enabled by this phase; authenticated cache
misses still obtain the real cover TLS flight.

## v1.7 development: authenticated prebuilt cover profiles

The second phase keeps the first phase as its exact fallback, but lets a
successfully authenticated and replay-reserved connection use an immutable
profile produced by four agreeing controlled probes. The profile contains no
server random, ephemeral private key, traffic secret, certificate, Finished
message, or record sequence. Unknown, expired, unstable, or unrepresentable
ClientHello classes use the live cover; unauthenticated and replayed traffic
never consults the cache.

A controlled local Go/OpenSSL cover was placed behind one-leg veth/netem while
the client/server path remained unimpaired. Each cell retained three balanced
ABBA blocks, exact payload checks, raw samples, binary identities, host lock,
and server `perf stat` counters. The table compares cold live cover against a
validated prebuilt profile at concurrency one:

| cover RTT | cold p50 | prebuilt p50 | cold/prebuilt setup rate | prebuilt/cold CPU per connection |
|---:|---:|---:|---:|---:|
| 1 ms | 5.765 ms | 1.740 ms | 3.2352 (95% bootstrap 3.2342–3.2594) | 0.8629 (0.8584–0.8769) |
| 10 ms | 24.015 ms | 1.752 ms | 13.0246 (12.9824–13.0270) | 0.8432 (0.8373–0.8688) |
| 50 ms | 104.081 ms | 1.754 ms | 56.3245 (56.2386–57.1053) | 0.8845 (0.8605–0.8930) |
| 100 ms | 204.114 ms | 1.766 ms | 107.3951 (107.3693–108.0402) | 0.8130 (0.7954–0.8166) |
| 200 ms | 404.171 ms | 1.767 ms | 212.5548 (211.3442–213.1219) | 0.8021 (0.8010–0.8127) |

The flat 1.74–1.77 ms prebuilt p50, while cold p50 grows by roughly two cover
RTTs, is the central RTT-removal evidence. At 50 ms and c8, setup rate was
18.5491× cold (95% interval 17.7258–19.2288). A separate warm-live versus
prebuilt run isolates the second RTT: prebuilt was 28.9731× at c1 and 9.9656×
at c8, with CPU per connection 0.8551× warm-live. No sample failed payload
integrity.

The aggregate counters deliberately include nonblocking startup and profile
preconditioning, so observed profile-hit ratios ranged from 81.67% to 97.92%.
They are not presented as a 99.9% steady-state claim. Every candidate slot
published exactly four conservative Chrome-class profiles, with no profile
disagreement or collection failure. A sequential collector and a controller
that requeued an already-collecting class were rejected: the first exposed
network latency serially, while the second caused redundant refreshes. The
retained collector performs four bounded probes concurrently in one controller
task and coalesces demand for an in-flight class.

The immutable Phase-A baseline was commit `2e09e6e`, binary SHA-256
`f541b02684d7a2fa4a9c97423a30b9651af458dcec3fbd30e53c6e76fbf45787`.
The measured runtime candidate was commit `8464371`, SHA-256
`c893fbc7a94de996346aa5e22691f14385ea3064312f7cadad2d4cd6b0a23c13`;
the 50/200 ms reruns used source `5540152`, SHA-256
`84d6c317c16bfb00cc186c2b649aa9b6df776120a9ec34ff1b5911e9075d934c`,
whose only additional change was the RTT-derived readiness timeout in the
benchmark harness. The post-review resource-priority fix was remeasured at
50 ms as source `a1c5aec`, binary SHA-256
`dcef737d0445f0a8c5190bc67a02d2e62a5cf0fcd1771a308a298b40b4516134`;
it retained the c1/c8 and CPU improvements above with 24/24 valid samples.
Raw and rejected-experiment evidence is retained outside
the repository under `artifacts/release-train/v1.7.0/cover-profiles/`.
These focused three-block runs establish a large non-ambiguous mechanism win;
the repository's longer formal release evaluator remains a release gate and
is not relabeled as having passed here.

The evidence covers a stable single-modal local cover and Xray's Chrome 133
ClientHello family. Multi-modal covers, PSK/resumption, and rare uncollected
ClientHello classes intentionally stay on the warm-live path. This is a
conservative validated-class optimization, not a claim of universal TLS
indistinguishability. The original rule also excluded any cover whose
EncryptedExtensions carried more than ALPN; the next section is why that was
wrong and what it cost.

## v2.0 development: cover profiles against real covers

The section above measured tier 3 against a **controlled local Go/OpenSSL
cover**, whose EncryptedExtensions carried ALPN and nothing else. That is the
only reason it validated. Against real covers the collector rejected every
observation, so tier 3 never activated anywhere, in the lab or in production,
and every authenticated handshake paid a live cover interaction.
[ADR 0025](../adr/0025-cover-profiles-observe-but-do-not-reproduce-encrypted-extensions.md)
records the rule and the fix; this is the measurement.

Class: LOCAL_SYNTHETIC. One network namespace joined by a veth pair,
`netem delay 25ms` per direction on the client-to-LINE leg only, measured RTT
50.1 ms; cover and origin legs unshaped so the cover cost stays visible rather
than being shaped into the result. Client: unmodified Xray-core 26.7.28
(`5ca6f4b`, `go1.26.5`), VLESS + REALITY + Vision through its SOCKS inbound.
40 sequential authenticated sessions per cell, each a full connection setup.

| Cover | Arm | Profile state | Hits | p50 | p90 | p95 | p99 |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| production-class | before | `unavailable` | 0/40 | 343.0 ms | 1026.3 ms | 1106.6 ms | 1194.9 ms |
| production-class | after | `validated` | 34/40 | 157.0 ms | 332.4 ms | 600.3 ms | 900.2 ms |
| production-class, warm | after | `validated` | 34/34 | 156.9 ms | 157.3 ms | 157.5 ms | 271.1 ms |
| Google-class | before | `unavailable` | 0/40 | 209.7 ms | 213.1 ms | 214.7 ms | 216.8 ms |
| Google-class | after | `unstable` | 0/40 | 209.6 ms | 212.9 ms | 215.4 ms | 230.6 ms |

The mechanism claim is the warm steady state, not the aggregate: 156.9 ms
against a 50.1 ms RTT is three round trips — TCP, TLS, and request/response —
plus about 7 ms of endpoint scheduling. That is the floor for this topology, so
the cover interaction is absent from the authenticated path rather than merely
cheaper. The six misses in the `after` production-class cell are the
connections before collection published, which is the documented tier-3 cold
start.

The Google-class cover is unchanged within noise, and deliberately so. Its
observations now decrypt and parse, but its coalesced flight length varies by a
byte or two between them, so the four-way consensus refuses to publish and the
class reports `unstable` with four disagreements instead of the previous
`refresh_failure`. A cover whose shape is not stable still gets no profile;
that is the consensus rule working, and relaxing it is a separate decision.

The before/after binaries were built from the same tree with only
`src/protocol/reality/tls13/cover_profile.rs` differing.

## TCP download startup

On Linux, the public Vision handler can [briefly pace a backlogged BBR download](../adr/0100-bound-bbr-download-startup.md).
The sender uses its own acknowledgement and delivery rates. An existing
pacing limit, a different congestion controller or a relay already
managing a Handoff landing queue prevents activation. The private hop
retains its existing queue policy.

In [three local rounds](../../benchmarks/evidence/vision-download-startup.json)
per server with stock Xray 26.12.22 ingress, a 40 ms RTT and 100 Mbit/s,
the median busy WSS p95 fell from 117 to 76 ms. The median time to the
first response body byte for eight short requests during a 64 MiB download
fell from 243 to 212 ms. Download throughput was about 10.73 MiB/s in
both builds. Short-request results varied between rounds.

The same pacing experiment on LANDING improved WSS latency at a fixed
rate but slowed concurrent pages in four of five trials where bandwidth
rose briefly and fell again. A sudden capacity drop can still leave
substantial delay in the shared queue.

## v2.6.0 release evidence

In the [local comparison](benchmarks.md#v260-release-comparison-evidence),
each arrow goes from v2.5.1 to the v2.6.0 feature build. A stock Xray client
connected to LINE. LINE used warm TCP Handoff to reach LANDING over a
100 ms private hop. The last column counts how many of the 140 WebSocket
replies during downloads took more than 200 ms.

| Mbit/s | MiB/s | Page body median, ms | WSS median, ms | WSS p95, ms | Over 200 ms |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 25 | 2.50 → 2.46 | 552.64 → 321.19 | 136.61 → 142.21 | 298.69 → 298.38 | 25 → 25 |
| 50 | 4.94 → 5.05 | 512.15 → 293.99 | 120.95 → 125.56 | 300.57 → 300.19 | 20 → 20 |
| 100 | 9.94 → 10.06 | 865.44 → 272.39 | 259.52 → 113.90 | 299.01 → 300.33 | 123 → 25 |
| 150 | 14.88 → 14.97 | 630.84 → 357.07 | 176.55 → 140.94 | 203.78 → 171.86 | 20 → 4 |
| 200 | 19.71 → 19.84 | 565.26 → 320.56 | 135.68 → 127.60 | 152.92 → 149.22 | 0 → 0 |
| 300 | 23.53 → 29.49 | 455.71 → 301.00 | 109.64 → 124.50 | 123.95 → 141.53 | 0 → 0 |

Separate 64 MiB downloads used v2.4.2, v2.5.1 and the feature build in
that order below. Each entry aggregates six runs across balanced orders.

| Link | MiB/s | Combined proxy CPU, ms/MiB |
| --- | ---: | ---: |
| 100 Mbit/s | 10.07 → 10.08 → 10.08 | 5.37 → 5.26 → 4.35 |
| Uncapped | 20.15 → 20.33 → 31.82 | 2.74 → 3.20 → 2.15 |

A separate comparison with 12 runs per version at 25 Mbit/s gave 2.50 → 2.54 MiB/s.
The small difference at that rate changed direction between samples.
At 100 Mbit/s the median echo was faster but the p95 stayed near 300 ms.
At 150 Mbit/s the slowest echo took longer (207.0 ms → 222.5 ms).
At 300 Mbit/s throughput grew by 25.3% and WSS p95 rose by 17.6 ms.

[Sender adjustments](../adr/0096-adjust-handoff-download-queues.md)
can trade higher interactive latency or CPU time for throughput.
Download startup can still delay concurrent traffic. Local results
do not predict a WAN, an uninterrupted failover or a month of uptime.

## v2.5.1 release evidence

In the [local Handoff comparison](benchmarks.md#v251-release-comparison-evidence),
the v2.5.1 warm pool served all 48 requests timed to coincide with idle expiry,
up from zero on v2.5.0. Median time to the first body byte fell from
205 to 105 ms at 100 ms RTT and from 405 to 205 ms at 200 ms RTT.
Before and after expiry and with preconnection disabled, median changes
were under 1 ms. [Early renewal](../adr/0083-renew-the-warm-tcp-reserve-before-expiry.md)
briefly needs capacity for both old and new connections. A validated
cover profile bypasses the live cover connection.

When a compatibility ChangeCipherSpec precedes ClientFinished, the
server reuses its record buffer and timer. The read and verification
step allocated twice instead of four times. Without ChangeCipherSpec
it still allocated twice.

## v2.5.0 release evidence

In v2.5.0, Handoff groups datagrams awaiting the same DNS answer within
[per-session and listener limits](../adr/0082-bound-handoff-dns-by-target-and-bytes.md).
The client reuses handshake storage and can deliver up to four ready
TCP records together after Vision End. The server's bulk upload buffer
can now hold four full records. [PR #551](https://github.com/jacek4yang/rust-reality/pull/551)
records loopback results, including higher LINE CPU cost on Handoff downloads
and higher setup tail latency under load. These measurements compare
development builds on one host. The Xray tables below remain historical.

## v2.4.2 release evidence

v2.4.2 reuses NXR UDP frame storage. Each Handoff UDP egress receiver
reserves one byte beyond the XUDP payload limit to detect oversized replies.
LANDING checks idle sessions without copying the session table.
On glibc builds, the resource monitor asks the allocator to
release unused heap pages after a connection burst subsides
([ADR 0072](../adr/0072-glibc-malloc-trim-after-connection-burst.md)).
The historical measurements below apply to the builds and hosts identified
in each section. This patch makes no new throughput, latency or CPU claim.

## v2.4.1 release evidence

v2.4.1 fixes Direct XUDP losing every datagram after the first domain
destination on a dual-stack LINE. This release retains no new performance
campaign and makes no throughput, latency or CPU claim. The functional evidence
is the exact-source Native qualification, including the stock-Xray
`stock_xray_dual_stack_domain_udp_after_ip_literals_direct_and_handoff` case,
and the Frozen package/VM verdict recorded in the release notes. Loopback and
isolated VM results do not establish production-WAN behavior.

## v2.4.0 release evidence

v2.4.0 replaces the Handoff XUDP TLS transfer with a native, encrypted
LINE→LANDING UDP channel and automatic path MTU discovery
([ADR 0069](../adr/0069-native-udp-channel-for-handoff-xudp.md)). This release
retains no new performance campaign and makes no throughput, latency or CPU
claim for the channel. The functional evidence is the exact-source Native
qualification (including real HTTP/3 through stock Xray and Handoff, and a
1280-byte link-MTU namespace case) and the Frozen package/VM verdict recorded
in the release notes. The v2.3.0 measurements below remain bound to their own
sources and executables. Loopback and isolated VM results do not establish
production-WAN behavior.

## v2.3.0 release evidence

The retained comparisons keep their exact source, executable, workload and
statistical scope. The [official-package comparison at `76dd5448`](../../benchmarks/evidence/releases/v2.3.0/client-data-combined-official-76dd544/performance-assessment.json)
passes all 56 protected client metrics against the pinned official `d72abc25`
baseline: 20 ABBA blocks, concurrency 1/8/32/64 and five 16-MiB traffic shapes.
This candidate predates the NXR frame-writer optimization; its result does not
substitute for a later source or final release executable. The large throughput
improvement over `d72abc25` already existed before vectored upload and is not
attributed solely to that change.

The [combined official package at `37391f86`](../../benchmarks/evidence/releases/v2.3.0/client-data-official-37391f8/README.md)
also passes all 56 protected metrics in a separate 20-block ABBA campaign with
the same baseline and guards. This includes the NXR frame-writer change.
All 80 slots completed; no intervals were pooled with the older campaign.
This remains candidate-specific evidence, not final-main qualification.

[Allocation and resource diagnostics at `76dd5448`](../../benchmarks/evidence/releases/v2.3.0/client-allocation-combined-76dd544/README.md)
retain a measured tradeoff: lifecycle allocation-call counts increase about
1.08%, while tracked peak heap falls from 17.88 MB to 9.29 MB. Instrumented
memory and timing are not production acceptance metrics. Separate uninstrumented
observations recover descriptors in all 80 slots and show median per-slot
incremental anonymous residency of 39 KiB per held connection versus 82.44 KiB
for the baseline after the declared traffic. These are workload observations,
not cold object sizes or a long-term leak proof.

The [NXR frame-writer diagnostic at `37391f86`](../../benchmarks/evidence/releases/v2.3.0/nxr-frame-single-buffer/after-37391f8/README.md)
removes one temporary allocation per frame without an address and two with an
address. All 15 address/payload cases have zero incremental encoder allocations
when caller storage is already reserved. The separate 20-block ABBA CPU
comparison measures 1.9%-10.4% lower encoder CPU. This is not a claim of zero
allocations throughout a UDP association or the same gain in network throughput.
Frame bytes and MAC semantics remain unchanged; NXR UDP still uses TCP carriage.

Native browser profile cost remains distinct from implementation regression.
Current stock-Xray compatibility uses the official pinned reference in
`tools/fixtures/stock-xray.json`; older Xray tables remain historical comparisons.
Final publication requires exact-main qualification and execution of the actual
packages. Loopback and isolated VM results do not establish production-WAN
behavior or complete browser traffic indistinguishability.

## v2.2.0 release evidence

v2.2.0 retains the [production crypto providers](development/crypto-providers.md)
and preserves the historical measurements below as historical evidence. The
release makes no new full-matrix Xray comparison claim. Intel LOCAL_KVM data
supports the bounded deployment-envelope decisions in ADR 0029; it is not Zen
production performance evidence. The release process binds correctness,
resource recovery and canary results to the exact deployed bytes.

## v1.9.0 release evidence

Comparator: Xray-core 26.7.28 (commit `5ca6f4b`, go1.26.0, binary SHA-256
`23d228d7…04c5268`). v1.9.0 is a configuration and documentation release. Its
performance claim is **neutrality**, and it is claimed on the basis of what
changed rather than on a new measurement campaign.

No data path was modified. The decomposition in this release moved cold control
plane — startup, snapshot publication, reload, listener supervision, and the
policy derivation — between modules within one crate; no function crossed a
crate boundary, no dispatch became dynamic, and no signature a connection
traverses changed.

Two changes touch a per-connection path, and both remove work:

- The `network` and `inboundTag` routing conditions were always true for every
  configuration this server accepts. They and their evaluation guards are gone,
  so a route decision evaluates strictly fewer predicates.
- The effective policy is no longer written back into the configuration object,
  so a reload no longer re-derives and re-compares it. That is control plane,
  not data path, but it is the reason the reload comparison is now structural.

Removed benchmark inputs are separately value-preserving: `StartupPlan::derive`
lost its `Probes` parameter, which every caller passed as `Probes::default()`,
and the arithmetic it fed was identity at that value — `.max(0)` on the
handshake pool and the direct-dial rate, and the 32 KiB constant for the relay
buffer. The golden vectors in `runtime/plan/tests.rs` pin the result.

Where a claim would require measurement, none is made. This release did not run
the four-gate `cargo dev perf evaluate` campaign that v1.8.0 ran, because there
was no staged data-path change for it to judge.

## v1.8.0 release evidence

v1.8.0 is an architecture release. It changes no wire byte, no configuration
shape, and no deployment identity, and its performance claim is **neutrality**
rather than improvement.

Four independent formal gates compared release-tier candidates against the
immutable published v1.7.0 `linux-x86_64-generic` asset (SHA-256
`7765a65f…c2e23c03`, verified against the release `SHA256SUMS` before
extraction). Every gate was judged solely by
`cargo dev perf evaluate`: exact one-sided paired sign-flip
permutation on the mean oriented block log ratio, with separate global Holm
corrections for the regression and improvement families at family-wise
alpha 0.05, and a minimum of twelve complete ABBA blocks per metric.

| staged change | protected metrics | verdict |
|---|---:|---|
| Session Engine extraction (`rr-session`) | 32 at concurrency 1, plus 24 covering concurrency 1, 8 and 32 | PASS, 0 regressions |
| Irreversible write boundary by type | 32 | PASS, 0 regressions |
| Explicit Tokio runtime adapter | 32 | PASS, 0 regressions |
| Transport capability boundary | 32 | PASS, 0 regressions |

Server CPU per connection, the metric these changes could most plausibly have
moved, stayed inside noise in every gate: 1.0051 [0.9952, 1.0122], 0.9992
[0.9936, 1.0061], 1.0018 [0.9962, 1.0042], and 1.0029 [0.9924, 1.0094]
respectively.

Code size is the mechanical cross-check. Release-tier builds with identical
flags produced `.text` 6 089 575 bytes for the first staged change and 6 089 319
bytes for the remaining three, i.e. the write-boundary change removed 256 bytes
by deleting four panic sites and nothing after it added any machine code at all.

Two limits of this evidence are stated rather than implied. These legs exercise
REALITY setup, fallback, Vision framed, Vision Direct, and bidirectional
transfer; they do **not** exercise Handoff or NXR, which require separate
[multi-node release qualification](release-process.md#evidence-tiers-and-invalidation).
The earlier headline Xray-comparison tables were measured on the v1.7.0 and
v1.6.1 binaries; they are carried forward because neutrality was formally
established, not because they were re-measured here.

[docs/en/operations/memory-audit-v1.8.md](operations/memory-audit-v1.8.md) records the ownership map, copy ledger, allocation
ledger, and async future sizes, including one measured duplication that remains
present in v1.8 because the fix for it failed its protected-path gate.

## v1.7.0 release evidence

v1.7.0 combines authenticated cover TCP warming, validated prebuilt REALITY
cover profiles, and adaptive single-use fixed-peer TCP warming.

Handoff, NXR, and SOCKS5 now use single-use TCP-established sockets from the
same bounded adaptive pool. A valid hit removes the fixed-peer TCP handshake
from the user flow; it does not remove protocol authentication, a protocol
response dependency, destination setup, or physical propagation. Handoff and
NXR generate fresh authentication state for every attempt, and LANDING keeps
zero-byte warm sockets in a distinct bounded pre-auth idle phase whose first
byte starts the original short authentication deadline.

The protected Xray-core 26.7.28 comparison retains the v1.6.1 measurement
foundation (`5ca6f4b`, go1.26.0, binary SHA-256
`23d228d7…04c5268`). The controlled warm-transport mechanism evidence below
is additive: unit and loopback integration tests establish ownership and
security mechanics, while only optimized production binaries supply latency
claims.

The feature-head production build at `90539d3` (binary SHA-256
`3e096423…e0800c`, Build ID `12b42d63…153b`) passed the focused fail-closed
mechanism evaluator. It used three balanced ABBA blocks per cell, six samples
per leg, 32 connections per sample at concurrency one, zero loss, measured
veth/netem RTT, and byte-verified local origins. The binary still reported the
pre-release package version 1.6.1, so it is exact PR evidence rather than the
tagged v1.7.0 binary. Values are medians of block p50s:

| transport | measured RTT | warm p50 | cold p50 | cold − warm | delta / RTT |
|---|---:|---:|---:|---:|---:|
| Handoff | 50.203 ms | 52.458 ms | 102.640 ms | 50.182 ms | 0.9996 |
| NXR | 50.203 ms | 52.328 ms | 102.574 ms | 50.248 ms | 1.0009 |
| SOCKS5 | 50.203 ms | 153.148 ms | 203.287 ms | 50.139 ms | 0.9987 |
| Handoff | 100.200 ms | 102.458 ms | 202.647 ms | 100.190 ms | 0.9999 |
| NXR | 100.200 ms | 102.309 ms | 202.677 ms | 100.368 ms | 1.0017 |
| SOCKS5 | 100.200 ms | 303.155 ms | 403.320 ms | 100.155 ms | 0.9995 |
| Handoff | 200.219 ms | 202.513 ms | 402.644 ms | 200.149 ms | 0.9996 |
| NXR | 200.219 ms | 202.356 ms | 402.640 ms | 200.286 ms | 1.0003 |
| SOCKS5 | 200.219 ms | 603.172 ms | 803.288 ms | 200.111 ms | 0.9995 |

All nine mechanism cells, all 108 expected raw records, the run contract, and
the data-quality gate passed; every measured flow completed. The result is
narrow: it proves that one fixed-peer TCP handshake RTT leaves the critical
path on a valid warm hit. Handoff/NXR authentication, SOCKS5 negotiation and
CONNECT, destination setup, and physical propagation remain. Evidence root:
`artifacts/v1.7.0/mechanism-90539d3/` outside the repository.

The same exact binary also completed supplemental 1 and 10 ms zero-loss cells
with 2/2 profiles, 72/72 raw records, and no flow failures. At the measured
1.175 ms RTT, cold-minus-warm medians were 0.9633--1.0570 RTT; at 10.196 ms
they were 0.9939--1.0036 RTT. These cells are retained as data-quality evidence
rather than included in the formal performance verdict because fixed local
processing and timer noise are material at 1 ms. Evidence root:
`artifacts/v1.7.0/low-rtt-diagnostic-90539d3-r1/` outside the repository.

## v1.6.1 release evidence

The v1.6.1 headline comparison retains the v1.6.0 measurements against the
published v1.5.1 binary because the v1.6.1 hardening train does not change the
production data path. The exact v1.6.1 candidate is additionally gated against
the published v1.6.0 binary. The original comparison used the
formal evaluator passing all 40 protected metrics and zero regressions. The
retained changes were 512 KiB splice pipes (fallback CPU/GiB ratio 0.953,
bootstrap95 [0.925, 0.974]) and framed-uplink batching (+5.5% at c32 with
3.5× fewer origin writes). The public comparator remains Xray-core 26.7.28
(`5ca6f4b`, go1.26.0, binary SHA-256 `23d228d7…04c5268`). Full setup,
throughput, DNS, routing, RSS, limitations, identities, and evidence paths are
in [benchmarks.md](benchmarks.md#v161-release-comparison-evidence).

## v1.5.1 release evidence

v1.5.1 contains no data-plane redesign; it is a targeted cost-removal and
correctness release measured against the published v1.5.0 release binary
(`eda773b`) on the same host, with every run serialized under the
host-exclusive lock. The formal evaluator passed all 40 protected metrics
with zero regressions (`artifacts/v1.5.1/gates/evaluator-report.json`).

- **Incremental handshake-transcript hashing.** The REALITY server flight
  now hashes the TLS 1.3 handshake transcript incrementally instead of
  re-hashing the whole growing transcript four times; transcript values
  and wire output are unchanged. Measured on the release gate host:
  SHA-256 compress self-time fell from 22.0% to 13.8% of setup CPU, and
  server CPU per setup connection fell 6.7% (setup ABBA median ratio
  0.933, bootstrap95 [0.930, 0.934]; 602 µs vs 646 µs aggregate
  task-clock; classified as a statistically significant improvement by the
  release evaluator).
- **Lazy per-connection debug events and `log.output: "none"`.**
  Per-connection debug events (`connection_accepted`,
  `connection_completed`, `connection_closed`) are constructed only when
  debug output can actually reach the configured sink; at `info` or
  higher, or with `log.output: "none"`, the per-connection log path does
  no work at all. Warn-level rejection and admission events stay eager as
  operator signal. This is why the v1.5.1 Xray comparison runs both
  servers at warn level with no logging asymmetry.
- **DNS cache identity includes the query class.** A static configured
  peer and a dynamic per-session destination with the same name previously
  shared one cache slot, so a static lookup could be served by a dynamic
  entry (or vice versa) and the static TTL could extend a dynamic answer.
  Static and dynamic entries for one name now have independent lifetimes,
  both counting against `dns.cache.maxEntries`; static negative results
  remain uncached.
- **DNS cache sharding rejected on evidence.** The single bounded cache
  mutex was re-measured with 1–1024 concurrent same-name and distinct-name
  lookups: same-name ≈ distinct-name wall time, and CPU scales with cores
  rather than with spinning. The lock is not the bottleneck, so it is
  deliberately kept unsharded.
- **Xray comparison.** The v1.5.1 vs Xray 26.7.28 setup-rate, throughput,
  DNS, routing-scale, and RSS measurements are collected in
  [benchmarks.md](benchmarks.md#v151-release-comparison-evidence).

## v1.5 cover-flight and release evidence

The v1.5 candidate was compared with the immutable v1.4 release binary on the
same four-core validation host. The setup harness used symmetric warn logging,
three warmed balanced ABBA blocks, exact binary hashes, and independent cells
at c1/c8/c32. Candidate/baseline setup-rate medians and 95% block-bootstrap
intervals were:

| concurrency | median change | 95% interval |
|---:|---:|---:|
| 1 | -0.38% | -0.465% to +0.170% |
| 8 | +0.26% | -3.368% to +2.497% |
| 32 | +0.53% | -1.257% to +1.557% |

All three intervals cross no difference. Normalized counters changed by
-0.768% task-clock, -0.190% instructions, and +1.042% context switches; the
last is approximately +0.058 context switches per setup connection. A
separate current `strace` round found 4.0013 fewer `recvfrom` calls per
candidate connection. The trace is mechanism evidence only: its timings are
not compared with the uninstrumented ABBA.

Two full balanced matrix rounds covered bidirectional, Direct download/upload,
fallback, and framed download/upload. Each retained 219 samples with zero
invalid samples; payload hashes passed, and every workload's candidate/baseline
throughput and latency 95% block-bootstrap interval crossed no difference.
Direct upload's median ratio reversed from 0.9511 in the first round to 1.1390
in the second, confirming order/host noise. Thus the evidence detects neither
a statistically significant protected-path regression nor a throughput win.
The same source is released as portable and x86-64-v3 artifacts, but CPU-tier
identity alone is not treated as performance evidence.

The formal x86-64-v3-versus-portable run
`20260812T130000Z-matrix-v3-04285e63-r01` used the same source commit and
features, immutable tier-specific binaries, six balanced ABBA blocks, and warn
logging. It retained 219 samples with zero invalid samples; portable, v3, and
the Xray guard each passed a separate exact 64 MiB SHA-256 transfer. Ratios
below are **v3 / portable** (higher throughput is better; lower worst-request
latency is better):

| path | throughput median (95% bootstrap) | worst latency median (95% bootstrap) |
|---|---:|---:|
| bidirectional | 1.0306 (0.9240–1.1118) | 0.9935 (0.8477–1.0862) |
| Direct download | 1.0145 (0.9820–1.0498) | 0.9906 (0.9417–1.0372) |
| Direct upload | 0.9682 (0.8462–1.1066) | 0.9970 (0.8829–1.1871) |
| fallback | 0.9981 (0.9280–1.0613) | 0.9795 (0.8752–1.0169) |
| framed download | 1.0091 (0.9826–1.0278) | 1.0150 (0.9996–1.0162) |
| framed upload | 1.0058 (0.9865–1.0229) | 0.9751 (0.9556–1.0074) |

Every throughput and worst-request-latency interval contains 1. The run
therefore establishes no statistically reliable v3 advantage on this host.
The opt-in tier remains a separately identified build for capable CPUs; it is
not a reason to relax any portable regression gate, and a future v3 result can
never mask a portable regression.

Interoperability gates passed against Xray 26.7.28 with Microsoft, Google, and
Fastly public covers and against a local OpenSSL 3.5.6 cover without CCS. Each
case verified an exact 1 MiB SHA-256 transfer and ML-DSA-65 key compatibility.
These gates establish wire correctness, not throughput.

## v1.5.0 DNS, routing, and IPv6 evidence

Same validation host and methodology caveats as above (Intel i3-8100, Linux
6.12, loopback/same-host; implementation cost, never Internet throughput).

- **Shared DNS resolver.** With an upstream server list, 128 concurrent
  identical lookups coalesced into 2 upstream queries instead of 315, and the
  warm-path p50 fell from 12.9 ms to sub-microsecond; the cold path cost
  +2.1%. System mode (`dns.servers: ["system"]`) applies the same
  singleflight coalescing and `DnsLookup` admission governance but caches no
  dynamic answers, because getaddrinfo exposes no TTLs.
- **Routing candidate indices.** Rule lists of 64 or more entries compile an
  adaptive index (measured footprint ≈53 bytes per rule) with exact
  first-match semantics. Measured P95 decision latency fell 31–57% at 1,000
  rules and 31–55% at 10,000 rules; small rule sets are unchanged on the
  linear path.
- **Real IPv6 validation.** The native `cargo dev bench run --suite ipv6` gate ran end to end
  over real global IPv6 with real IPv6 Internet egress: 29 pass, 0 fail,
  1 skip. The skip is the external-ingress case — no outside IPv6 source was
  available on the validation host, so inbound IPv6 from the public Internet
  is asserted only by the listener-bind and same-host evidence, not by an
  external client. Coverage includes all listener modes, Xray client
  sessions over every address-family combination (mixed A/AAAA,
  DNS-selected family, IPv6 literals, bracketed covers), byte-exact 64 MiB
  upload, download, and full-duplex transfers, 100 ms/1% netem impairment,
  route loss and recovery, and fast family-refusal fallback (0.086 s).
- **v3 versus generic.** The formal tier A/B above (all twelve intervals
  contain 1) is the complete v3 evidence: the opt-in tier has no measured
  advantage, because ring performs its own AES runtime dispatch in every
  tier. It exists so operators who already require x86-64-v3 get an
  explicitly identified build, not a faster one.

## v1.3 control-plane and setup-path structures

The v1.3 audit separated hashes by purpose instead of globally replacing
`HashMap`:

- attacker-influenced mutable replay state and large Geo asset sets retain the
  randomized standard hasher for collision resistance;
- validation/reload maps are startup-only and do not justify a custom hasher;
- immutable UUID and outbound-tag indexes select a contiguous sorted layout
  only below measured cardinality boundaries, then use the standard hash map.

Criterion on the release host selected 64 as the UUID boundary: with 64
entries, sorted hit/miss were 19.95/16.32 ns versus 20.26/20.76 ns for a
same-value SipHash map; at 128, sorted hit had risen to 23.59 ns and switching
to the hashed representation measured 22.01 ns. Outbound tags select sorted
storage through four entries (11.58 ns hit versus 20.40 ns hash at four) and
hash above it (at sixteen: 27.02 ns sorted versus 25.85 ns hash).

The strengthened short-ID/UUID pairing is also the lookup structure: one
decoded short ID resolves directly to its owner UUID, so the later VLESS check
is one equality rather than a second short-ID search. The owner index stays
sorted through 256 IDs (17.41/16.87 ns hit/miss versus 19.60/18.17 ns hash) and
switches to SipHash above that measured boundary; at 512, hash wins
19.59/18.18 ns versus 20.23/19.84 ns. A normal two-ID sorted hit is 3.50 ns,
10.0× below the replaced owner-selecting constant-time scan's 35.04 ns. This
does not weaken the externally visible failure policy: every pre-Finished
authentication failure still follows the same bounded byte-exact fallback.

REALITY no longer constructs a second per-listener UUID registry after the
short-ID owner index has already authenticated the same identities. The owner
UUID is carried into the established session and the VLESS UUID check is one
equality. Routing likewise performs one UUID lookup per decision and shares
one `Arc<CompiledUserPolicy>` among every UUID in a group; the empty-DNS
result has an allocation-counter gate proving zero heap allocation. The
outbound tag is resolved once for both Handoff and ordinary connects rather
than once in each layer.

VLESS parsing now has two explicit specializations. The public API constructs
its owned header directly, while the production Vision path borrows Addons,
domain and prefetched payload from the bounded request buffer and owns the
accepted domain exactly once. An allocation-counter test measured zero
allocations across 1,024 borrowed domain parses. A repeated full Criterion run
measured the owned API at 27.23 ns IPv4, 53.67 ns domain, 27.46 ns IPv6 and
425.01 ns for the maximum header; every case remained inside Criterion's noise
threshold against its immediate baseline. The request buffer now starts at
the protocol maximum header size (533 B) and grows only when a TLS record also
contains prefetched payload, instead of reserving a full record up front.

Replay caches combine a hash table for exact duplicate detection with a
deadline min-heap for expiry. REALITY purges the selected shard; NXR/Handoff
also do so on the normal reserve path and scan all sixteen shards only after
real global capacity pressure. The off-path resource maintenance task also
reclaims expired entries once per second while idle; it does not change the
reserve-path algorithm or authentication deadlines. With 4,096 live nonces, reserving a batch of 64
fell from 593.18 µs for the legacy full-retain path to 17.43 µs (**34.0×**);
purging a no-expiry live set is cardinality-independent at about 282 ns rather
than 10.54 µs. REALITY keys are already server-computed SHA-256 digests, so its
table uses an independent 64-bit digest word directly instead of running
SipHash over all 32 bytes: at 4,096 entries, hit/miss fell from 25.25/24.99 ns
to 2.18/1.11 ns (**11.6×/22.4×**). Handoff and NXR keep randomized hashing
because their nonce keys remain peer-controlled.

The direct-dial rate gate is now an atomic GCRA with a conservative integral
nanosecond interval and the same one-second burst allowance as the former
`Mutex<f64 token bucket>`. It never queues and cannot exceed the configured
rate. Including the unchanged Tokio concurrency semaphore, Criterion measured
68.34 vs 84.90 ns single-threaded and 145.60 vs 181.75 ns with four contending
threads (about **19.5%/19.9% less time**).

The common X25519 handshake keeps its fixed 32-byte server share on the stack.
The server flight is built once as one contiguous wire buffer and sealed from
the existing transcript tail; the former outer record vector, duplicate
flight-plaintext vector, and send-time assembly allocation/copy are gone.

Dependency features were tightened to the used surfaces, direct `base64`
versions were unified, and Criterion's plotting/parallel default graph was
removed. The lockfile lost ten packages. After all source changes the stripped
release binary is 6,309,616 bytes, 22,920 bytes (0.36%) below the pre-audit
6,332,536-byte build. Canonical values are retained in
`benchmarks/evidence/releases/v1.3-hot-structures/summary.json`.

The complete setup path (accept through first Vision payload) was then run
against Xray 26.7.28 with three 96-connection samples per cell and zero
failures. rust-reality medians were 190/793/892 conn/s at c1/c8/c32 versus
177/721/833 for Xray. Server perf cost normalized over the 864 measured
connections was 0.757 ms and 4.00 M instructions per connection versus
1.239 ms and 5.69 M for Xray. This same-host result validates the composed
path; it is not a WAN capacity claim. Raw and summarized evidence lives in
`benchmarks/evidence/releases/v1.3-setup-refactor/`.

For VLESS Encryption, the exact nested REALITY + Vision A/B and the decision
not to ship it in this profile are documented in
[ADR 0003](../adr/0003-do-not-stack-vless-encryption-on-reality.md): p50
throughput was 0.696×, server CPU/GiB 5.50×, and Vision splice was disabled.

## Robustness gates

Every bounded parser has a libFuzzer target. The v1.3 gate runs 20,000 ASan
instrumented cases each for `wire_parsers` (including the production borrowed
VLESS decoder), Vision framing, Handoff headers, Handoff blobs, and complete
Handoff opening. The restricted validation shell cannot initialize
LeakSanitizer under ptrace, so those local fuzz smoke runs set
`ASAN_OPTIONS=detect_leaks=0`; the scheduled CI workflow runs the full ASan +
LSan suite on a normal runner.

The parser property gate compares owned and borrowed VLESS decoding for every
prefix of a 533-byte maximum header and for zero/one/255 replacements at every
byte. Replay, admission, FD, and relay tests cover cancellation, poison
recovery, capacity reclamation, and contention. Scheduled CI additionally runs
the complete test suite under AddressSanitizer/LeakSanitizer. Concurrent
REALITY replay tests remain in the ordinary suite; ThreadSanitizer remains the
ruleset-required Security job (ADR 0057 supersedes ADR 0035 for job presence).
Monotonic deadlines and counters
use checked arithmetic; exhausted domains return an explicit unavailable error
instead of saturating into an unsafe success state.

## Framed-path cost decomposition

A steady-state framed profile (established connections only; setup excluded)
of the pre-ring build decomposes server CPU as:

| category | download share | upload share |
|---|---:|---:|
| AEAD (AES-128-GCM seal/open, RustCrypto baseline) | ≈51% | ≈39% |
| kernel boundary (read/write/copy_user, page clearing, TCP stack) | ≈47% | ≈57% |
| tokio scheduler/timers, Vision framing, record parsing, libc memcpy | <2% combined | <2% combined |

The kernel-boundary figures — including the `clear_page` first-touch
zeroing share (≈3.9% of download CPU) — are specific to the validated host
and kernel above (Linux 6.12 with `init_on_alloc` enabled, so freed-page
zeroing appears inline). They describe that kernel's behavior for this
workload and must not be generalized to other kernels, hosts, or
`init_on_alloc` configurations.

Two consequences, both pinned by measurement:

- **Copy elimination is not a framed opportunity.** The copy-topology audit
  (source + profile) shows zero avoidable userspace copies per payload byte
  in every steady-state path; only the two irreducible syscall-boundary
  copies remain on the framed paths, and the splice paths touch no userspace
  bytes at all. libc memcpy measures ≈0.15% of framed CPU.
- **AEAD is the only large userspace lever.** Amdahl ceilings on the
  measured fractions: a 2.5× faster AEAD caps end-to-end framed gain at
  ≈1.44× download / ≈1.31× upload (server-CPU-bound model); infinite AEAD
  speed caps at 2.04×/1.63×. The kernel boundary is the floor that caps any
  AEAD win.

## Record AEAD provider: ring for every suite

TLS 1.3 record protection is provided by **ring** (BoringSSL-derived
C/assembly, statically linked) in the default build, for **all three** suites:
`TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384` and
`TLS_CHACHA20_POLY1305_SHA256`.
Building with `--no-default-features` selects the pure-Rust RustCrypto
aes-gcm provider with no other behavioral change; byte-exact cross-provider
equivalence and the RFC 8448 vectors are enforced by tests under both
configurations. The security tradeoff (expanded-key-schedule zeroization) is
documented in [SECURITY.md](../../SECURITY.md).

Measured evidence (validation host above):

- Isolated AES-128-GCM at production 16 KiB records: ring seals at 5.16
  GiB/s vs RustCrypto 2.03 GiB/s — **≈2.5×**, winning at every record size
  from 64 B to 32 KiB.
- End-to-end framed loopback (219 valid samples, 0 invalid, integrity
  matched): ring ≥ RustCrypto in all 16 cells; **1.05–1.16×** on the
  512 MiB cells. Below the Amdahl ceiling because loopback throughput is
  host-CPU-shared; the per-GiB server cost below is the transferable
  measurement.
- Server cost per GiB of framed download: task-clock **−33%** (631 vs 940
  ms/GiB), instructions −30%, context switches −39%; RSS +3% (noise).
- Against Xray 26.7.28 on the same matrix, ring moves framed 512 MiB cells
  to 1.04–1.12× (RustCrypto was mixed at 0.95–1.12×): Xray's record AEAD is
  Go's stitched AES-NI+PCLMULQDQ assembly at ≈4.8 GiB/s @16 KiB, so the
  provider swap closes an implementation-quality gap, not a
  feature-detection miss.
- Supply chain: zero new dependency crates (ring already ships in the
  release graph via ureq/rustls), fully static link, slightly smaller
  binary.

### The alternate suites

AES-256-GCM and ChaCha20-Poly1305 used RustCrypto until the ring backend was
extended to them. Same record shape, same method:

| record | AES-256-GCM: ring vs RustCrypto | ChaCha20-Poly1305: ring vs RustCrypto |
| ---: | ---: | ---: |
| 64 B | 1.55x | **8.58x** |
| 1 KiB | 1.82x | 3.34x |
| 4 KiB | 1.95x | 2.21x |
| 16 KiB | 2.00x | 1.86x |

RustCrypto's ChaCha20-Poly1305 costs 1436 ns for a 64-byte record (0.04 GiB/s):
per-call overhead, not throughput. Small records are handshake and control
frames, which is where these suites still do work after Vision Direct takes
steady-state payload off the record path.

`aws-lc-rs` was measured in the same eight cells and was slower than ring in
every one, so it is not a candidate for the record layer — and unlike ring it
requires `std`, which `tls13/record.rs` cannot have: it is inside the `no_std`
protocol core ADR 0016 defines.

**End-to-end this is performance-neutral, and that is the honest result.** The
framed A/B measured server CPU/GiB at 0.994 (bootstrap95 [0.993, 1.005]) and
setup at 0.9925 (bootstrap95 [0.991, 0.999]) — the latter overlapping the
demonstrated A/A floor. Vision Direct removes record crypto from steady-state
payload, so a REALITY session only ever seals a handful of records, and a 2x
primitive on a small term stays small. The change is accepted as provider
consolidation that is measurably faster per record, byte-identical on the wire,
free of any new dependency, and not a regression anywhere.

## Small KVM guests and runtime workers

The completed local KVM comparison in
[issue #219](https://github.com/jacek4yang/rust-reality/issues/219) found that
automatic two-worker setup spends more CPU per connection but improves
throughput at concurrency eight. v2 retains automatic selection: a separate
worker setting needs an isolated daemon comparison and a demonstrated benefit
for the actual traffic mix. [ADR 0029](../adr/0029-retain-automatic-runtime-worker-selection.md)
records the measured tradeoff and the limits of the Intel guest evidence.

## Historical per-session X25519 comparison: aws-lc-rs

This comparison established the earlier move of two session agreements to
**aws-lc-rs**. v2 subsequently consolidated rust-reality's X25519 operations in
`rr-crypto`; `aws-lc-rs` and `x25519-dalek` are now dev-only oracles. The
current provider decision is [ADR 0028](../adr/0028-finalize-the-v2-crypto-provider-set.md).
The historical measurements below remain valid for their named artifacts;
their binary-size cost does not describe the final v2 binary.

Measured evidence (validation host above; Coffee Lake i3-8100, AES-NI + AVX2 +
BMI2 + ADX, **no SHA-NI**):

- Isolated primitives, exact production operation shapes: variable-base
  agreement 56.6 → 23.5 µs (**2.41×**); complete TLS ECDHE, generate → public
  share → agree, 73.9 → 38.2 µs (**1.93×**). ring, measured in the same
  ECDHE shape, sits between the two at 66.2 µs; it has no API for importing a
  fixed static private key, so it cannot serve the REALITY authentication shape
  at all.
- Setup-rate A/B between frozen identity-bound artifacts, both arms unprofiled:
  server CPU **571 → 503 µs per connection, −11.7%**, bootstrap95
  [0.874, 0.883]. Reproduced with the ABBA order reversed (0.8833 vs 0.8832)
  against an A/A floor whose widest excursion is 0.94%. Setup rate itself
  improves 1–3%, less than the CPU reduction, because the loopback workload
  shares four cores with its client, origin and cover.
- The mechanism is confirmed rather than inferred: the primitive measurements
  predicted a 68.8 µs/session saving before the candidate existed, and the A/B
  measured 68 µs. That agreement also fixes the attribution — X25519 was
  **≈22.9%** of server session CPU and Ed25519 a further **≈3.4%**, so the
  earlier ~29.5% "curve25519" bucket was ~87% X25519 and ~13% Ed25519.
- Correctness: 5528 cross-provider checks, 0 failures, on GNU and musl —
  including identical accept/reject behaviour on every low-order point and
  non-canonical field encoding, where the two libraries reject by different
  mechanisms. Xray 26.7.28 interoperability passes once per key-exchange group
  (X25519 and X25519MLKEM768), with the negotiated group verified rather than
  assumed.
- Cost: stripped ELF +35.6% (7.30 → 9.90 MB), `.text` +38.7%, no new dynamic
  dependency, musl static tier preserved (static-pie, 0 `NEEDED`), warm process
  start +66 µs once per process. `aws-lc-sys` builds with the `cc` builder and
  prebuilt bindings, so the only new build requirement is a C compiler.

## Raw relay and fallback

- On the raw relay surface (directions × payload × concurrency), splice
  beats the buffered backend on throughput **and** CPU/GiB at every measured
  concurrency; 64 KiB buffered buffers gained 2–12% over 32 KiB but stayed
  below splice everywhere. splice is therefore preferred everywhere;
  buffered remains the decline fallback.
- A mechanism audit of Xray 26.7.28/Go explains the comparison shape:
  Xray's REALITY **fallback** path uses readv/writev 64 KiB userspace
  copies — no splice at all — while its Vision downlink splices through the
  Go runtime's `sync.Pool` of 1 MiB pipes (≈0 pipe syscalls per session
  once warm). rust-reality's `PipePool` removes the equivalent per-session
  pipe2/fcntl/close churn for its 512 KiB pipes.
- Final v1.0.0 clean same-origin fallback A/B (warn-level logging both
  sides; `benchmarks/evidence/releases/v1-fallback-ab/`): splice fallback 1.00–1.03×
  Xray at c1–c32 with equal-or-lower task-clock. An earlier apparent
  fallback deficit was traced to the matrix harness's debug-level
  per-connection logging, not to the relay path (see the methodology
  section of [benchmarks.md](benchmarks.md)). Historical D8-era mechanism
  runs measured 1.04–1.05× on the same host; they are superseded as
  headline values by the final release comparison.

## Connection setup

Final v1.0.0 figures (accept → REALITY handshake → VLESS parse → routing →
outbound connect → first Vision transition; steady state excluded;
validation host above, local TLS origin, raw-socket client; evidence:
`benchmarks/evidence/releases/v1-setup-rate/`):

| cell | rust-reality | Xray | ratio |
|---|---:|---:|---:|
| c1 conn/s | 270 | 123 | 2.20× |
| c8 conn/s | 806 | 688 | 1.17× |
| c32 conn/s | 895 | 812 | 1.10× |
| c32 p99 setup latency | 59.3 ms | 59.3 ms | parity |

Per-connection server cost across the measured window (864 connections):
CPU 0.65 vs 1.53 ms (**−58%**), instructions −29%, context switches −77%.
Throughput converges at c32 because the 4-CPU host bounds both servers; the
per-connection cost columns are the cleaner signal. Whether the CPU
advantage converts into a rate advantage on a larger host is unverified.

## Decision register (D1–D11)

One-line verdicts for the performance decisions that shaped v1.0.0:

- **D1 — kept.** Reload/asset-refresh multiplied process ceilings; shared
  authorities hoisted to process-lifetime ownership.
- **D2 — kept.** Aborted transfers made distinguishable from graceful
  completion: the abort path arms `SO_LINGER{on,0}` so the peer observes a
  reset (RST/`ECONNRESET`), never a clean short EOF, while graceful
  teardown keeps FIN semantics (`PendingSocket`).
- **D3 — kept.** DNS work bounded: lookup pool, permit held for the blocking
  operation, fail-fast, no queue.
- **D4 — kept.** Kernel liveness backstop: `SO_KEEPALIVE` 30/10/3 on all
  data sockets; `TCP_USER_TIMEOUT` evaluated and rejected with reason.
- **D5 — kept.** Memory-sample source made explicit; pipe-capacity downgrade
  surfaced in relay outcome and connection logs.
- **D6 — falsified as cause, kept with tradeoff.** PipePool eliminated
  per-session pipe syscall/FD churn (mechanism confirmed by strace A/B) but
  did not move end-to-end fallback throughput — splice call cost was not
  the gap. Kept as a zero-cost mechanism with no throughput claim.
- **D7 — resolved by deletion.** The sockhash backend never armed in
  production matrices, showed privileged parity with splice, and required
  privilege the deployment model never has; removed (~5,400 lines).
- **D8 — falsified.** The apparent fallback c32 gap was harness debug
  logging, not splice call cost; clean A/B at the time measured fallback splice at
  1.04–1.05× Xray with materially lower CPU; the final v1.0.0 comparison
  (1.00–1.03×) supersedes it as the headline.
- **D9 — proven, shipped as default.** The framed path is AEAD-bound and
  ring is ≈2.5× RustCrypto at production record sizes; shipped as the
  default record AEAD provider with the RustCrypto fallback retained and
  continuously tested.
- **D10 — classified, no action.** The framed steady-state `clear_page`
  share is kernel TCP send-path page zeroing (`init_on_alloc` on the
  validated kernel), scaling per byte transferred — not per-connection
  userspace buffer cost (churn measured 28 minor faults/connection ≈ 2%
  of churn CPU). No buffer pool or lazy-growth was built.
- **D11 — proven, shipped.** Framed downlink record batching (one
  `readv` into four record slots + one write per ≤64 KiB) cut send
  syscalls 4×, server CPU/GiB −18.5%, and lifted framed download +7.6%
  at 512 MiB c32 in the gated A/B.

## Final release matrix (v1.0.0)

Frozen from the exact release-candidate production binary (built from git
`d2fbb0c`; the sample files' `commit` field records the harness checkout
SHA, and the post-matrix documentation commits changed no executable byte —
the rebuilt binary differs only in the embedded commit string and build-id,
both SHA-256s preserved in the release evidence archive),
binary SHA-256 `a77fe34a…`, ring default), comparator Xray-core 26.7.28
(`5ca6f4b`, go1.26.0, binary SHA-256 `23d228d7…`). 543 valid samples, 0
invalid, SHA-256 integrity matched for every implementation. Matrix cells
run rust-reality at debug log level (tunnel-bypass guard) against Xray at
warning — a handicap for rust-reality; fallback and setup rows use
symmetric warn-level harnesses. Full table: the README performance
section carries the representative rows; raw samples are in the release
evidence archive. Notes: `direct-upload:32MiB:c1` was bimodal for both
implementations (78–237 MiB/s spread) and is excluded as
non-discriminating; matrix fallback cells under-report rust-reality due
to the log-level asymmetry — the clean fallback A/B (1.00–1.03×) is the
honest figure.

## Deployment characterization (v1.0.0)

- **Routing correctness: PASS** — 26/26 (uuid, destination) cases across
  2 user policies, direct/block/SOCKS5 outbounds, and
  domain/GeoSite/IP/GeoIP/port/late-match/default rules; every UUID
  reached only its intended outbound, byte-verified.
- **Routing decision tax: none measurable** — simple (1 user),
  medium (100 UUIDs/16 rules), and complex (1000 UUIDs/72 rules)
  configurations all measured 896 conn/s at 0.60 ms CPU/connection;
  DNS-in-path variants cost +0.12 ms/connection through the local
  resolver.
- **NXR two-hop tax vs direct:** ≈3–5% throughput, +0.15 ms CPU/conn.
- **NXR vs SOCKS5 (same endpoints):** +18% setup rate (880 vs 748
  conn/s), +11–13% throughput at 32/512 MiB c32; at 100 ms netem RTT,
  36 vs 19 conn/s (p50 218 ms vs 413 ms) — one fewer round trip per
  connection.
- **rust+NXR vs Xray+SOCKS5** (system-level, not protocol-isolated):
  880 vs 696 conn/s, 0.77 vs 1.02 ms CPU/connection.
- **Integrity:** every cell byte-verified; no transfer errors.

## Handoff line-node offload (measured, single host)

The Handoff topology moves a session's per-byte TLS/Vision work from the line
node to the landing node: after the one-time transfer, the line node is a raw
ciphertext splice relay. The measured A/B below compares that topology against
the NXR two-hop chain, same workload (512 MiB transfers through an unmodified
Xray client), same host.

**Evidence label:** single-host loopback on the validation host (Intel Core
i3-8100, 4C/4T), no cgroup isolation; loopback shares the host CPUs between
client, both server nodes, and origin. Figures are milliseconds of task-clock
CPU per GiB over 1.5 GiB stat windows — implementation cost, never Internet
throughput, and not cross-host transferable.

| metric (ms CPU/GiB) | NXR chain | Handoff chain | Δ |
|---|---:|---:|---:|
| LINE download | 549 | **98.1** | **−82.1%** (5.6×) |
| LINE upload | 1 043 | **415.0** | **−60.2%** (2.5×) |
| LANDING download | 103 | 517.3 | 5.0× (absorbed the TLS work, as designed) |
| **System download total** | 652 | **615.4** | **−5.6%** |

Profiles confirm the mechanism: the line node's steady state contains no AEAD,
record-layer, or Vision symbols at any percent limit (userspace is the splice
pump and scheduler glue; the transfer path — one X25519 exchange and one
bounded seal per session — measures ≈0.25% cumulative), while the landing
node's profile is the transplanted TLS workload. Upload stays dearer than
download on the line node because client records arrive in ≤16 KiB chunks,
so the residual is syscall-rate-bound, not cryptographic.

Reading this as an operator: Handoff is edge-compute migration, not a free
lunch — the line node sheds per-byte TLS, the landing node absorbs it, and
total system CPU is roughly flat (slightly better here). Choose **Handoff**
when the public line node is CPU-constrained and a stronger private landing
node is available; choose **NXR** when session keys must never leave the
public node — NXR transfers no key material at all, at the price of the
payload crossing the private hop in plaintext after its one-time
authentication.

## Hot-path forensic audit (v1.0.0)

Profiles of six workloads on an attribution build (same source, DWARF,
frame pointers) with IDA/disassembly spot checks: every material
userspace region is a third-party crypto primitive (ring's stitched
AES-GCM in steady state; sha2/X25519/ML-KEM in handshakes) or none
exists — the raw-relay userspace path peaks at 1.5% (`splice_pump`),
and no routing symbol reaches 1% under the complex-churn profile. No
finding crossed the keep gate (≥2% userspace with ≥5% realistic
end-to-end headroom); no production change was made. Known kernel costs
(copy_user, page zeroing) are classified per D10.

## Rejected directions (evidence-based)

- io_uring: removed after a lifecycle audit — not zero-copy as designed, no
  cancellation, no session layer; completing it would have been a rewrite
  for dubious gain over splice. See
  [decisions/0002-io-uring-removed.md](../adr/0002-io-uring-removed.md).
- Scheduler/runtime redesign: the Tokio multi-thread runtime measures ≈1%
  of framed CPU; no contention evidence.
- Vision framing / record parsing work: <1% combined.
- Short-flow adaptive classifiers: forbidden without new evidence; none was
  found.
