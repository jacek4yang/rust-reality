# Development workflow

[简体中文](../../zh-CN/development/development-workflow.md) | English

How to build, validate, and land a change. For repository layout and change
routing see [repository-layout.md](repository-layout.md); for normative rules
that also bind agents see [AGENTS.md](../../../AGENTS.md).

## Toolchain

Use the toolchain pinned by [`rust-toolchain.toml`](../../../rust-toolchain.toml).
That file selects the **exact supported stable compiler** for every local build,
CI job, and release package. The workspace `rust-version` fields (root,
`crates/rr-*`, and `tools/`) are kept aligned with the pin's major.minor; they
are not a deliberately lower MSRV floor. This repository supports the pinned
stable toolchain only — do not treat an older compiler as supported merely
because Cargo would accept a lower `rust-version`.

The canonical developer interface is `cargo dev` (the `rr-dev` binary in the
independent `tools/` workspace, exposed through a root cargo alias that runs
`cargo run --locked` against `tools/Cargo.toml`; see
[ADR 0056](../../adr/0056-cargo-dev-alias-uses-locked.md)):

```shell
cargo dev --help        # discover the command groups
cargo dev doctor        # diagnose the development/measurement environment
```

Command groups: `doctor`, `check`, `docs`, `repo`, `perf`, `release`, `fuzz`,
`config`, `bench`, `deploy`. Run `cargo dev <group> --help` for details.

## Build

```shell
cargo build --locked                    # production workspace (root + crates/)
cargo build -p rr-dev --manifest-path tools/rr-dev/Cargo.toml --locked   # tooling
cargo build --release --locked          # release profile (thin LTO, codegen-units=1)
```

## Validation escalation

Match validation depth to the change. Do not run the full gate after every edit;
never merge on focused tests alone.

GitHub Actions is the primary merge-quality gate at the exact candidate SHA.
Local tests provide fast development feedback. If a demonstrated sandbox
capability restriction prevents local execution, retain that failure and its
reproducer, and require the unmodified full suite in GitHub Actions. Do not
skip tests or treat unexplained/supported-environment failures as exemptions.
The policy and evidence requirements are [ADR 0038](../../adr/0038-hosted-actions-are-primary-quality-gates.md).

1. **While editing:** focused unit/module tests
   (`cargo test -p rust-reality <module>` or the rr-dev equivalent).
2. **After a coherent slice:** the affected package suite and strict clippy
   (`cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`).
3. **Before PR-ready:** `cargo dev docs check` when documentation changed,
   `cargo dev repo check` when layout changed, relevant integration tests.
4. **Before merge — the full authoritative gate:**

```shell
cargo dev check --all
git diff --check
```

`cargo dev check --all` runs the repository gate: repository-layout and
documentation policy checks, `cargo fmt --all --check`, strict clippy,
`cargo deny`, `cargo doc` with warnings denied, the nextest suite, the
RustCrypto `--no-default-features` configuration, doc/release test profiles,
bench compilation, the tooling test suite, and `cargo audit`. Every cargo stage
names `--workspace`, so `crates/rr-linux` and `crates/rr-session` are linted,
documented and tested by the gate rather than silently skipped.

The gate covers **both workspaces**. `--workspace` selects workspace *members*,
not workspaces, so the `tools/` tooling workspace needs its own stages and gets
them: formatting and strict clippy in every scope, and the rr-dev test suite in
the full scope. That separation is a dependency boundary, not a quality
boundary — repository tooling owns `cargo dev`, and therefore the repository's
benchmark and interoperability authority. `cargo deny`, `cargo audit` and
`cargo doc` stay production-only by decision: supply-chain and published-API
policy exist for the shipped binary, whose dependency graph the tooling
workspace is deliberately kept out of.

CI runs the same gate, the musl release build, and the AArch64 cross build.
A separate native AArch64 job checks out the exact proposed commit, runs the
release-tier tests/build, and packages and executes that tier's smoke test.
Its Actions artifact is candidate evidence: the current Cargo version is only
the package-format label, and no tag or GitHub Release is created. Official
publication still follows the [release process](../release-process.md).
The Security workflow adds fuzz shards and sanitizers.

### Check result protocol

The check gate separates complete local diagnostics from its compact terminal
result:

```shell
cargo dev check --all --output human            # concise readable progress (default)
cargo dev check --all --output agent            # stable CHECK_* line records
cargo dev check --all --output json             # one rr-dev-result/v1 JSON object
cargo dev check --all --log-dir target/my-check # optional fresh directory
```

Every attempted stage retains raw stdout and stderr in separate files below a
fresh directory. The default is an ignored run directory under
`target/rr-dev/check/`; a relative `--log-dir` is resolved from the repository
root, and an existing directory is refused rather than overwritten. Each stream
has a 64 MiB cap, and oversized or unreadable output fails the stage closed. The
fresh and cached `cargo audit` attempts share that same per-stage bound.

All modes preserve the same step order, stop-at-first-failure behavior, process
timeouts, exit decision, and complete diagnostic logs. Human mode prints one
short verdict per completed stage. Agent mode emits token-efficient
`CHECK_START`, `CHECK_STAGE`, and `CHECK_RESULT` records with JSON-quoted values.
JSON mode emits one compact result containing the overall decision, counts,
durations, slowest stage, log directory, and attempted-stage log names.

## GitHub governance

The default branch is protected by an active repository ruleset. Every change
to it must arrive through a pull request; administrators have no standing
bypass. A pull request can merge only when the exact current CI and Security
checks succeed against the latest base state and every review conversation is
resolved. The required approval count is zero while the repository has one
maintainer, so the rule protects the merge without creating a self-review
deadlock. Force pushes and deletion of the default branch are prohibited.

Required-check names come from the jobs in `.github/workflows/`. Renaming,
adding, or removing a mandatory job therefore requires a coordinated ruleset
update through the GitHub API: verify the new check on a pull-request head,
update the ruleset, and read the effective rules back before merging. Never
change product or workflow semantics to accommodate a misspelled or stale
administrative context.

New release tags matching `v*` may be created by the documented release
process. Once created, those tags cannot be updated, force-updated, or deleted.
The release workflow remains responsible for verifying that the tag is
annotated, belongs to the current history, and matches the release identity.

Repository Actions policy permits GitHub-owned actions and the explicitly
approved third-party action families used by current workflows. Every `uses:`
reference must be pinned to a full commit SHA. The default `GITHUB_TOKEN` is
read-only and cannot approve pull requests; a job declares a narrower write
permission only when its owned operation requires it. In particular, only the
release publish job needs `contents: write`. Adding an action or a write
permission requires auditing the complete workflow and updating repository
policy deliberately.

## Pull requests

- Open a Draft PR early for substantial work and keep it pushed; the PR/issue is
  the continuation ledger. Hours of work must never exist only on one machine.
- Keep PRs narrowly scoped; explain semantic impact; identify the tests and
  evidence run.
- CI must pass on the exact head SHA you intend to merge — an older green run
  does not validate a newer commit.
- After merging, `git fetch origin` and start the next branch from the updated
  `origin/main`.

### Branch lifecycle

Every non-`main` branch is temporary and exists only for one active change.

- Start each new task on a fresh branch created from the latest `origin/main`
  (`git fetch origin` first).
- Right after a PR merges, confirm that its remote branch was deleted. The
  repository setting deletes head branches on merge automatically; if the
  branch still exists, delete it with `git push origin --delete <branch>`.
- When a PR is closed or abandoned, handle its branch promptly: delete it, or
  first record anything of independent value (code, tests, evidence) on the
  PR, its issue, or the convergence ledger, then delete it.
- Do not keep superseded iteration branches (`-v1`, `-v2`, `-v3`, and so on).
  Once a later iteration lands or replaces them, delete the earlier ones.
- At the end of each development round, list the remote branches
  (`git ls-remote --heads origin`) and clean up any leftovers. Locally, run
  `git fetch --prune`, delete local branches whose remote is gone, and remove
  finished worktrees, without discarding uncommitted or unpushed work.
- When no development is active, only `main` remains.
- Branch cleanup never relaxes any gate. Delete a branch only after a
  squash-aware check of its content against `main` (squash merges change
  commit SHAs, so ancestry alone does not prove a merge). Never force-push
  to clean up, and never delete `main`, tags, or releases.

## Tooling formatting discipline

Format only files you intentionally touched. Never run `cargo fmt --all` over
the `tools/` workspace casually: the production and tooling workspaces format
separately, and formatter churn on untouched tooling files pollutes review.
