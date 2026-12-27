# Architecture decision records (ADRs)

An ADR records one durable engineering decision: an architecture boundary, a
security invariant, an ownership change, an important rejected strategy, or an
external-reference boundary — together with the reasoning and evidence that made
the decision correct at the time it was accepted. ADRs are the second source of
normative force for this repository after [AGENTS.md](../../AGENTS.md): where
[AGENTS.md](../../AGENTS.md) states the law, an ADR records why a specific part
of the law is what it is.

## What belongs in an ADR

- a durable architecture boundary (layering, crate extraction, runtime independence);
- a security invariant with reasoning (authentication stacking, handshake shape);
- an ownership or responsibility change between subsystems;
- an important rejected strategy with measured evidence and a revisit condition;
- a durable performance-strategy acceptance or rejection;
- an external reference or mechanism boundary (what is deliberately NOT implemented here).

## What does not belong in an ADR

- temporary PR progress or current-task narrative (belongs in the PR/issue);
- today's CI failure or a debugging diary (belongs in the PR/issue, then Git history);
- migration checklists (belongs in the release notes of the breaking release);
- anything whose truth depends on the current date rather than the current tree.

## Conventions

- Files are numbered `NNNN-kebab-case-title.md`; the next number is
  (highest existing number) + 1. Numbers are never reused, and accepted ADRs are
  never edited to change their decision — superseding decisions cite their
  predecessor and state the delta.
- Each ADR carries a `Status` line: `Accepted`, `Superseded by ADR NNNN`, or
  `Rejected`. The canonical language is English; ADRs are not translated.
- Evidence referenced by an ADR lives in `benchmarks/evidence/` when it is a
  compact durable object; larger historical runs live in Git history or release
  artifacts, cited by identity (SHA-256, tag, or commit), never by local path.
- The [documentation index](../en/index.md) and this README must stay consistent
  about the ADR set. `cargo dev docs check` validates links across the tree.

## Index

| ADR | Decision | Status |
| --- | --- | --- |
| [0001](0001-start-with-a-single-cargo-package.md) | Start with a single Cargo package | Accepted; partially superseded (Linux ABI extracted into `crates/rr-linux`) |
| [0002](0002-io-uring-removed.md) | io_uring relay backend removed | Accepted |
| [0003](0003-do-not-stack-vless-encryption-on-reality.md) | Do not stack VLESS Encryption on REALITY | Accepted |
| [0004](0004-cover-derived-tls-handshake-shape.md) | Derive the TLS handshake shape from the cover | Accepted |
| [0005](0005-handoff-server-record-sequences.md) | Restore Handoff at server record sequence 0 or 1 | Accepted; continuation-version decision superseded by ADR 0031 |
| [0006](0006-prebuilt-reality-cover-profiles.md) | Prebuilt REALITY cover profiles | Accepted |
| [0007](0007-adaptive-line-to-landing-warm-connections.md) | Adaptive LINE-to-LANDING warm connections | Accepted |
| [0008](0008-session-engine-runtime-and-transport-boundaries.md) | Session Engine, Runtime Adapter, and Transport boundaries | Accepted for incremental implementation |
| [0009](0009-durable-evidence-identity.md) | Durable evidence identity for replayable benchmark runs | Accepted |
| [0010](0010-rejected-connection-future-factory.md) | Rejected connection-future factory (per-connection task memory) | Rejected on measurement |
| [0011](0011-framed-loop-copy-allocation-complete.md) | The framed record loop is copy- and allocation-complete | Accepted (negative result) |
| [0012](0012-relay-buffer-hypothesis-rejected.md) | The relay-buffer throughput hypothesis is rejected on mechanism | Rejected on mechanism |
| [0013](0013-no-compiled-runtime-plan.md) | No compiled-runtime-plan construct | Accepted (negative result) |
| [0014](0014-benchmark-owned-whole-session-profiling.md) | Whole-session profiling is owned by the benchmark transaction | Accepted |
| [0015](0015-rr-linux-is-a-no-std-linux-abi-boundary.md) | `rr-linux` is a `no_std` Linux ABI boundary | Accepted |
| [0016](0016-protocol-core-is-no-std-ready-but-stays-in-place.md) | The protocol core is `no_std`-ready and stays in the main crate | Accepted (deferred action) |
| [0017](0017-relay-atomic-and-contention-hypotheses-rejected.md) | Relay atomic bookkeeping, pipe-cleanliness typestate, and pool contention | Rejected on measurement |
| [0018](0018-session-establishment-allocation-has-no-avoidable-headroom.md) | Session-establishment allocation has no avoidable headroom | Accepted (negative result) |
| [0019](0019-one-current-configuration-schema.md) | One current configuration schema | Accepted |
| [0020](0020-aws-lc-rs-computes-per-session-x25519.md) | `aws-lc-rs` computes the per-session X25519 agreements | Superseded by ADR 0028 |
| [0021](0021-sha-hkdf-hmac-and-ed25519-stay-on-rustcrypto.md) | SHA, HKDF, HMAC and Ed25519 stay on RustCrypto | Rejected on measurement |
| [0022](0022-paired-block-resolution.md) | A paired benchmark interval must not outrun its block count | Accepted |
| [0023](0023-rr-crypto-is-the-unsafe-crypto-boundary.md) | `rr-crypto` is the crate where cryptographic `unsafe` lives | Accepted |
| [0024](0024-early-prepare-has-no-rtt-to-remove.md) | Early Prepare has no RTT to remove | Rejected on measurement |
| [0025](0025-cover-profiles-observe-but-do-not-reproduce-encrypted-extensions.md) | Cover profiles observe, but do not reproduce, EncryptedExtensions | Accepted |
| [0026](0026-profile-classes-hash-capability-sets.md) | Profile classes hash capability sets, not GREASE variance | Accepted |
| [0027](0027-preserve-the-existing-v18-handoff-landing.md) | Preserve the existing v1.8 Handoff landing | Accepted for v2.0.0 |
| [0028](0028-finalize-the-v2-crypto-provider-set.md) | Finalize the v2 cryptographic provider set | Accepted |
| [0029](0029-retain-automatic-runtime-worker-selection.md) | Retain automatic runtime worker selection | Accepted |
| [0030](0030-shared-authenticated-session-activity.md) | Shared authenticated session activity | Accepted |
| [0031](0031-handoff-transfers-keyupdate-capable-state.md) | Handoff transfers KeyUpdate-capable TLS state | Accepted |
| [0032](0032-client-candidates-stop-before-destination-open.md) | Client candidates stop before destination open | Accepted for incremental client integration |
| [0033](0033-stress-and-virtual-machines-qualify-releases.md) | Stress and isolated QEMU system VMs qualify releases; WAN rollout evidence stays separate | Superseded by ADR 0034 |
| [0034](0034-qualify-resource-ownership-and-lifetime.md) | Qualify resource ownership and lifetime | Accepted |
| [0035](0035-remove-thread-sanitizer-gate.md) | Remove the ThreadSanitizer gate | Superseded by ADR 0057 for job presence |
| [0036](0036-separate-native-and-qemu-qualification.md) | Separate native and QEMU qualification | Accepted |
| [0037](0037-bound-descriptor-census-acquisition.md) | Bound descriptor census acquisition | Accepted |
| [0038](0038-hosted-actions-are-primary-quality-gates.md) | Hosted Actions are the primary quality gates | Accepted |
| [0039](0039-separate-active-census-from-recovery-ownership.md) | Separate active census from recovery ownership | Accepted |
| [0040](0040-coherent-rtt-fault-workload.md) | Coherent RTT/loss fault workload | Accepted |
| [0041](0041-ack-driven-landing-restart-census.md) | ACK-driven LANDING restart census | Accepted |
| [0042](0042-four-cell-qemu-matrix-parallelism.md) | Four-cell QEMU parallelism via Actions matrix | Accepted |
| [0043](0043-landing-restart-baseline-before-recovery.md) | LANDING restart baseline census before recovery admissions | Accepted |
| [0044](0044-signal-safe-gha-pipefail-shell.md) | Signal-safe GitHub Actions pipefail shell | Accepted |
| [0045](0045-collector-inherited-pipes-are-fixed-inventory.md) | Collector-inherited pipes are fixed inventory | Accepted |
| [0046](0046-short-fault-baseline-before-recovery.md) | Short-fault baseline census before recovery admissions | Accepted |
| [0047](0047-restart-ordering-uses-census-command-time.md) | Restart ordering uses census command time | Accepted |
| [0048](0048-unix-socket-inode-census-ignores-unaddressable-rows.md) | Unix socket inode census ignores unaddressable rows | Accepted |
| [0049](0049-guest-clock-end-offset-and-kvm-witness.md) | Guest clock end offset and kvm-clock witness | Accepted; `date --set` ban superseded by ADR 0050 |
| [0050](0050-guest-clock-oneshot-realtime-bind.md) | One-shot guest REALTIME bind before kvm-clock witness | Accepted |
| [0051](0051-scale-vm-rss-envelope-by-role-gib.md) | Scale VM RSS envelopes by role GiB | Accepted |
| [0052](0052-libtest-lifecycle-stdout-is-pure-receipt.md) | Libtest lifecycle stdout is a pure receipt | Accepted |
| [0053](0053-native-identity-environment-omits-host-kernel.md) | Native identity environment omits host_kernel | Accepted |
| [0054](0054-frozen-exec-sibling-artifact.md) | Frozen executable sibling artifact | Accepted |
| [0055](0055-relocated-openssl-uses-colocated-conf.md) | Relocated OpenSSL uses colocated OPENSSL_CONF | Accepted |
| [0056](0056-cargo-dev-alias-uses-locked.md) | `cargo dev` alias uses `--locked` | Accepted |
| [0057](0057-tsan-keeps-current-thread-vision-proofs.md) | ThreadSanitizer stays; Vision accumulation uses current_thread | Accepted |
| [0058](0058-restart-ack-census-uses-clock-guard.md) | Restart ACK/census ordering uses clock_guard across guests | Accepted |
| [0059](0059-asymmetric-stock-xray-interop.md) | Asymmetric stock Xray interop (Xray client → RR required; RR client → Xray not required) | Accepted |
| [0060](0060-xudp-over-nxr-and-handoff.md) | XUDP over NXR and Handoff (TCP framed NXR carrier; Handoff policy snapshot) | Accepted; Handoff part superseded by 0069 |
| [0061](0061-independent-browser-fingerprint-evidence.md) | Independent native-browser fingerprint evidence boundary | Accepted |
| [0062](0062-p256-for-browser-tls-key-shares.md) | P-256 for browser TLS key shares | Accepted |
| [0063](0063-stock-xray-benchmark-identity.md) | Stock Xray benchmark identity | Accepted |
| [0064](0064-retain-full-client-delivery-capacity.md) | Retain full client delivery capacity | Accepted |
| [0065](0065-reject-full-read-upload-window-growth.md) | Reject full-read upload window growth | Rejected |
| [0066](0066-reject-duplicated-upload-storage.md) | Reject duplicated upload storage | Rejected |
| [0067](0067-xudp-global-id-leases-follow-association-lifetime.md) | XUDP GlobalID leases follow association lifetime | Accepted |
| [0068](0068-bind-nxr-restart-disconnect-to-local-ack.md) | Bind NXR restart disconnect to the local ACK | Accepted |
| [0069](0069-native-udp-channel-for-handoff-xudp.md) | Native UDP channel for Handoff XUDP (supersedes ADR 0060 §3) | Accepted, partially superseded by 0081 |
| [0070](0070-short-fault-admission-drain.md) | Short-fault admission drain before restore | Accepted |
| [0071](0071-stock-xray-vision-client-write-half-close.md) | Stock Xray Vision client write half-close is not signaled on the REALITY tunnel | Accepted |
| [0072](0072-glibc-malloc-trim-after-connection-burst.md) | Return freed glibc heap to the kernel after a connection burst | Accepted |
| [0073](0073-bind-handoff-restart-disconnect-to-local-ack.md) | Bind Handoff restart disconnect to the local ACK | Accepted |
| [0074](0074-handoff-udp-local-reply-address.md) | Preserve the Handoff UDP local reply address | Accepted |
| [0075](0075-handoff-udp-channel-recovery.md) | Recover Handoff UDP inside the authorized XUDP association | Accepted |
| [0076](0076-batch-ready-handoff-replies.md) | Batch ready Handoff replies after reassembly | Accepted |
| [0077](0077-share-unchanged-geo-labels.md) | Share unchanged Geo indexes across routing snapshots | Accepted |
| [0078](0078-isolate-blocked-handoff-udp-egress.md) | Isolate blocked Handoff UDP egress | Accepted |
| [0079](0079-handoff-udp-before-open.md) | Bound Handoff UDP ciphertext before OPEN | Accepted |
| [0081](0081-resolve-destinations-at-egress.md) | Resolve destinations at egress | Accepted |
| [0082](0082-bound-handoff-dns-by-target-and-bytes.md) | Bound Handoff DNS by target and bytes | Accepted |
| [0083](0083-renew-the-warm-tcp-reserve-before-expiry.md) | Renew the warm TCP reserve before expiry | Accepted |
| [0084](0084-handoff-over-quic-streams.md) | Carry Handoff TCP sessions on independent QUIC streams | Accepted |
| [0085](0085-scope-handoff-transport-preferences.md) | Scope Handoff transport preferences to repeated transfers | Accepted |
| [0086](0086-bound-handoff-probe-wait-and-download-credit.md) | Bound Handoff probe wait and download credit | Accepted |
| [0087](0087-use-transfer-times-and-bound-quic-recovery.md) | Use transfer times and bound QUIC recovery | Accepted |
| [0088](0088-refill-warm-tcp-pools-from-observed-demand.md) | Refill warm TCP pools from observed demand | Accepted |
| [0089](0089-overlap-refills-with-descriptor-headroom.md) | Overlap refills with descriptor headroom | Accepted |
| [0090](0090-bound-tcp-send-capacity-on-handoff-downloads.md) | Bound TCP send capacity on Handoff downloads | Accepted |
| [0091](0091-limit-unsent-handoff-download-data.md) | Limit unsent Handoff download data | Accepted |
| [0092](0092-stagger-accounted-tcp-candidates.md) | Stagger accounted TCP candidates | Accepted |
| [0093](0093-preserve-active-handoff-cooldowns.md) | Preserve active Handoff cooldowns across small responses | Accepted |
| [0094](0094-refresh-a-recent-handoff-burst-once.md) | Refresh a recent Handoff burst once | Accepted |
| [0095](0095-batch-small-handoff-download-reads.md) | Batch small Handoff download reads on limited links | Accepted |
| [0096](0096-adjust-handoff-download-queues.md) | Adjust Handoff download queues under TCP send pressure | Accepted |
| [0097](0097-bound-raw-buffer-admission.md) | Bound raw buffer admission and preserve transport ownership | Accepted |
| [0098](0098-own-pending-relay-sockets.md) | Own pending relay sockets across cancellation | Accepted |
| [0099](0099-reject-aggregate-retransmission-tuning.md) | Reject splice tuning based on aggregate retransmissions | Rejected |
| [0100](0100-bound-bbr-download-startup.md) | Bound the first BBR burst on a backlogged Vision download | Accepted |
