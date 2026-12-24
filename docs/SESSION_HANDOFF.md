# HELIOS-NET — Persistent Engineering Handoff

> **Purpose:** This file is the durable source of truth for resuming HELIOS-NET work in any new ChatGPT session. Read it before making repository changes, then verify live GitHub state because PRs, commits, and CI results can change.

**Repository:** https://github.com/Ismail-Benali/HELIOS-NET  
**Last checkpoint:** 2026-12-24  
**Default branch:** `master`

## 1. Mandatory collaboration rules

1. Continue from the actual repository state; do not restart the project or assume old descriptions still match the tree.
2. **Do not modify algorithms autonomously.** In particular, do not change RiskScorer, TemporalAssetGraph, anomaly algorithms, ranking/scoring logic, or correlation algorithms unless Ismail explicitly asks or approves a concrete proposal first.
3. Preserve existing performance baselines and benchmark artifacts. Any proposed optimization must use the same reference workload and report before/after measurements.
4. Prefer completing and integrating existing components over adding parallel implementations or unnecessary dependencies.
5. Never claim tests passed unless a workflow or test execution provides evidence. Distinguish implemented, tested, CI-pending, and unverified.
6. Do not merge PRs, close PRs, change their base, or alter release status without explicit approval.
7. Keep scope enforcement, authorization boundaries, evidence provenance, immutable staged candidates, lease validation, and fencing intact.
8. All network collection and verification must remain explicitly authorized and scope-bound. A timeout or partial result must never be interpreted as proof that an asset disappeared.
9. At the end of each work session, update this file with completed commits, test evidence, open risks, and the exact next action.

## 2. Project direction and language responsibilities

HELIOS-NET is a research-grade, pre-release Attack Surface Management and scanning framework. It is not a stable production release.

Keep the current polyglot division unless measured evidence justifies a reviewed proposal:
- **Python:** control plane, orchestration, scope enforcement, persistence integration, analysis and reporting.
- **Go:** concurrent TCP discovery and worker transport.
- **C:** bounded low-level matching, hashing and batch primitives where native efficiency is justified.
- **Rust:** memory-safe graph and matching primitives exposed through stable interfaces.

Do not move work into C/Rust/Go merely for language variety. Measure CPU, peak RSS, throughput, queue latency, context switching and cancellation latency first.

## 3. Current repository state (verified 2026-12-17)

The PR chain recorded below in older session logs is historical, not pending work.
PRs #147, #148, #149, #153, #154, #155, #156, and #157 are merged. The latest verified master checkpoint for this follow-up includes the
merge of PR #161; verify the live default-branch SHA before additional changes.

- PR #158 (documentation synchronization) is merged.
- PR #159 (parent/child verification lifecycle fencing) is merged. Child claims
now require an active parent run under its current lease; terminal-parent
queued/running tasks are retired, and child completion/lease assertions
reject inactive parents.
- PR #160 (WAL environment-key length validation) is merged. Environment
supplied keys now meet the same 16-byte minimum as explicit keys. This is a
narrow input-validation fix, not a completed cryptographic review or AEAD
migration.
- PR #161 (typed DNS integration for the standard `asset_runner`) is merged.
It routes discovery through `EliteDNSResolver.resolve_typed()`, preserves
A/AAAA outcomes and stale metadata, marks partial-family results incomplete,
and permits an explicitly injected internal resolver.
- PR #163 (one-shot independent verification executor) is merged as
`f87e8c07831206fa8502f75414723b869b99779b`. It digest-checks the exact
uncommitted staged parent candidate, validates scope, rechecks child/parent
leases at collection boundaries, persists append-only provenance-bearing
observations, and keeps all results `UNRESOLVED` for parent-owned
aggregation. Its final Build Pipeline, Coverage, Lint, Security, and Docker
workflows all passed on head `0953bf76c27d1b9efe774c1864fd494f630cb70d`.
- The lower-level `resolve_host()` helper remains an OS
`getaddrinfo(AF_UNSPEC)` compatibility API without a portable hard timeout;
the standard campaign asset runner no longer uses it as its default resolver.
- The one-shot monitoring collector/worker and durable parent run lifecycle
remain implemented. Recurring scheduling and autonomous continuous
collection remain disabled.
- The external scanner workflow's HTTP 402/no-credit result is an unavailable
external service result, not evidence of a repository security failure.
- Remaining engineering gates: broader end-to-end/report scenarios, CPU/RSS and request-rate budgets, credential lifecycle, source-reference lineage validation, and independent WAL cryptographic review. Global queue/worker backpressure and bounded operator-invoked observation retention are implemented in PR #169.

## 4. Engineering findings and required follow-through

### DNS / dual stack
- Extend the existing `EliteDNSResolver`; do not introduce a parallel resolver stack or redundant DNS dependency.
- Preserve independent A and AAAA outcomes, normalized current addresses, TTL, response code/error class, elapsed time, resolver provenance and retry metadata.
- Keep stale historical answers separate from current addresses; never use stale answers as current discovery evidence.
- A failure or timeout in one family must not erase a successful result in the other.
- Verify that the typed resolver is the path actually used by discovery and monitoring, not merely an optional side API.
- Define safe behavior for invocation from an already-running asyncio event loop. Avoid synchronous wrappers that unexpectedly call `asyncio.run()` in a running loop.
- Test deadline propagation across seeds, DNS retries, pacing, probes and graph ingestion. Cancellation must stop or bound underlying socket I/O, not just cancel an awaiting coroutine.
- Review resolver privacy: configurable trusted/internal resolvers must be usable, and internal hostnames should not be sent to public resolvers by surprise.
- The general seed helper was changed to use `AF_UNSPEC` and normalize/deduplicate IPv4/IPv6. Keep its limitation explicit: portable `getaddrinfo()` has no hard per-call cancellation guarantee.

### Monitoring worker / persistence
- Preserve durable queue semantics, idempotency, immutable staged candidates, crash recovery, and transaction-time lease/fencing validation.
- Exercise two workers claiming/attempting the same logical task with different observations. A stale worker must not overwrite a newer fenced result.
- Review lease renewal/expiry behavior, resource budgets, bounded concurrency, credentials lifecycle and retention policies before recurring scheduling is introduced.
- Partial/incomplete collection must not commit actionable disappearance/removal events.

### Conditional verification / evidence
- Contracts alone are not a complete execution engine. Implement a bounded, scope-aware verification path only after reviewing its contract and test plan.
- Distinguish independent sources from repeated observations by the same source.
- Preserve all original evidence references and timestamps. Conflicting observations must remain visible; do not resolve conflicts by simple majority.
- Consider GeoDNS, resolver differences, vantage points, address-family differences and time changes before interpreting disagreement.
- Verification must be bounded, authorized and auditable.

### CI / integration
- The master workflow `.github/workflows/build.yml` now accepts pull requests targeting all branches (`branches: [ '**' ]`) while keeping push triggers scoped to `master`. The earlier stacked-PR base-filter defect is resolved on master.
- GitHub evaluates pull-request workflows from the base branch, so verify that the relevant base branch contains the current workflow before relying on checks for any stacked PR.
- Required checks include Python tests, strict mypy, Bandit, Go vet/tests/race/format, Rust Clippy, native C/Rust/Go build and health checks, sanitizers, wheel verification, smoke tests, and Linux/Windows coverage as defined by the workflow.
- The workflow uses `cancel-in-progress: false` to avoid discarding an in-flight cross-platform validation matrix. A queued or benchmark-only run is not a full CI pass.

## 5. Agreed work sequence

1. **P0 — documentation truth:** keep this handoff, monitoring contracts, and
   roadmap synchronized with merged code and exact validation evidence.
2. **P1 — broader end-to-end/report scenarios:** extend the now-integrated
   authorized-scope → discovery → evidence collection → existing analysis →
   conditional verification → parent-owned summary path to cover recovery,
   partial/conflicting observations, report rendering, and reference datasets.
3. **P2 — resource governance:** define global concurrency/request budgets,
   backpressure, CPU/RSS limits, cancellation, retention, and credential
   lifecycle before expanding worker counts or enabling recurring collection.
4. **P2 — WAL cryptographic review:** independently assess the custom
   construction and migration/recovery requirements; do not silently change
   the on-disk format.
5. **P2 — measured performance and cleanup:** run reproducible load/recovery
   tests and remove or clearly quarantine stale/unsupported code only after
   reference and compatibility checks.
6. **Algorithm approval gate:** present measurement-backed proposals and wait
   for explicit approval before changing RiskScorer, TemporalAssetGraph,
   anomaly, ranking/scoring, or correlation algorithms.

## 6. Performance and quality evidence to preserve

PR #147 currently records reconciliation reductions for its tested growing workloads:
- 50 cycles: 21.3%
- 250 cycles: 64.2%
- 500 cycles: 79.7%

These are PR-reported measurements, not a universal performance claim. Preserve the exact benchmark workload and compare like-for-like. Keep the stable-workload overhead visible rather than hiding it.

For the integrated system, collect at least:
- precision, recall and false-positive rate on a reference dataset;
- DNS family success/error/timeout distributions;
- end-to-end and per-stage latency (median and p95);
- throughput and queue wait time;
- CPU utilization, peak RSS and cancellation latency;
- partial-run, crash-recovery and stale-worker rejection rates.

## 7. Session completion log

### 2026-12-10 — checkpoint established
- Audited the live repository, README, build workflow and PR dependency chain #147 → #148 → #149.
- Recorded collaboration constraints, especially no autonomous algorithm changes.
- Identified that `.github/workflows/build.yml` limits pull_request events to base branch `master`, so stacked PRs need workflow coverage on their actual base branches.
- Completed persistent handoff: commit `a57fe673ec6bdd381f804aa0708ccffc2e8442fc`.
- Added README entry point: commit `ba3963d630a6a98e7aade659c46edc84e778a4`.
- Expanded pull_request trigger to all base branches on #147's base branch (`perf/temporal-active-subject-index`): commit `968566b734ffc2b9bc3aba2b2402e2fd1669d9`.
- Expanded pull_request trigger to all base branches on #148's base branch (`feat/monitoring-collector-runner`): commit `222f2840fd171e0414d708c1c6049be71a744d8`.
- Added a documentation-only synchronization commit to #149 so GitHub reevaluates its PR checks: `c4a73663292242e9e0080b1edcbe516864a2212f`.
- Verification immediately after the workflow changes: #147 had 7 runs queued/in progress; #148 had 2 runs queued; #149 still showed only its older benchmark and SQLite runs, so a new full run on #149 remains to be confirmed.
- No PR was merged, no algorithm was changed, and no new algorithm proposal was implemented.
- Next action: poll CI for #147/#148/#149, inspect failures, and fix only integration/CI defects without changing scoring, graph, anomaly, or correlation algorithms.

### Update template for future sessions
Append a dated section recording:
- commits and files changed;
- exact tests/workflows and their status (pass/fail/pending/not run);
- remaining risks or blockers;
- next single action;
- whether Ismail approval is required before any algorithm change.


### 2026-12-10 — first implementation pass (continued)
- The PR trigger change is active: after pushes, #147 and #148 each show the full HELIOS-NET CI/CD Build Pipeline queued/in progress; #149 also shows the full pipeline queued after a documentation-only head synchronization commit.
- Current observed PR state: #147 open, #148 open, #149 open draft. Do not infer merge readiness from mergeable flags while GitHub recalculates.
- A Lint run associated with the queried #147 head reported Ruff Formatting failure at `tests/test_discovery_resolve_host.py:25`. The path is not in the changed-file lists for #147, #148 or #149, and a direct fetch on the known PR branches did not resolve it. Treat this as an unresolved checkout/ref association; inspect the exact run's checked-out SHA/PR merge ref before editing. Do not create a guessed replacement file.
- The PR #147 full pipeline, #148 full pipeline, and #149 full pipeline are not yet confirmed green. Latest observed statuses include jobs queued/in progress and the above Lint failure.
- No algorithm was changed. No PR was merged.
- Next action: identify the exact commit/ref checked out by the failing Ruff job, resolve the formatting issue only if it belongs to the active PR diff, then wait for all three full CI pipelines and review their results.


### 2026-12-10 — CI failure diagnosis and fixes
- Polled full PR CI after enabling stacked-branch pull_request triggers.
- **PR #148:** full HELIOS-NET CI/CD Build Pipeline completed successfully; Linux and Windows build/test jobs and native wheel jobs passed.
- **PR #147:** full pipeline failed in Python tests on Linux and Windows (2 failures, 1344 passed): the dual-stack resolver regression expected AF_UNSPEC but the checked-out base implementation still used AF_INET; blank hostnames were not rejected. Ruff format also failed for the test assertion formatting. Coverage failed as a consequence of test failures. Security, SQLite persistence baseline, Docker and temporal reconciliation profile passed.
- Root cause: regression tests were already on master while `modules/discovery/assets.py` still had the old IPv4-only implementation. Fixed the shared master implementation in commit `18288edcd67132865dd3cdb311c80937a7cd8` 19c: imported `ipaddress`, removed the redundant resolver assignment that shadowed the intended default, and made optional resolver selection explicit. This addresses both AF_UNSPEC and whitespace-only hostnames using the existing validation in the helper.
- **PR #149 Mypy failures diagnosed:** missing `ipaddress` import; truthy-function warning from optional resolver selection; TTL `object` narrowing; and an inferred callback type too narrow for the legacy list-or-typed DNS result.
- Applied fixes on PR #149 branch:
  - `1c1e634bb54189c483f165313faaad3deb004df8c` — import ipaddress and remove shadowed resolver default.
  - `89839f8f68da18fab778891774d985e5ede8176a` — narrow TTL values before use.
  - `06291aeed1dd0a75a641a6e7c7c41307cebe16f` — explicitly type the resolver adapter union.
  - `24ab6480c28cdfc6979fb0172b2ad9261a195aa` — explicit None check for optional resolver.
- The earlier Ruff formatting correction was committed on PR #149 before the latest run.
- **PR #149 latest full pipeline** at head `24ab6480c28cdfc6979fb0172b2ad9261a195aa` was still in progress at last poll; SQLite persistence baseline was also in progress; SQLite A-B benchmark passed. Do not report full CI green until completion.
- PR #147's earlier run remains failed because it predates the master fix. Re-poll for a new run or push a no-op/documentation synchronization to its head only if GitHub does not reevaluate after base update.
- No PR merged. No RiskScorer, TemporalAssetGraph, anomaly or correlation algorithm changed.
- Next action: wait for PR #149 CI and SQLite baseline; then trigger/confirm fresh PR #147 full CI against updated master, inspect any remaining errors, and only then proceed to integration review of #147 → #148 → #149.


### 2026-12-10 — follow-up validation checkpoint
- Synchronized PR #147 head with a documentation-only commit `ea3efd4487f7bb3d8b0c3917ebbc50c3917ebbc50c3917ebbc50c3917ebbc50c3917e2a2db3` so GitHub can re-evaluate the PR against the corrected master discovery resolver. At the immediate poll no run had appeared yet; check again next session/poll.
- PR #149 head remains `24ab6480c28cdfc6979fb0172b2ad9261a195aa`; its full CI pipeline was still in progress, while SQLite Persistence Baseline and SQLite Alert Index A-B Benchmark had completed successfully.
- PR #148's full pipeline remains green at its recorded head `222f2840fd171e0414d708c1c6049be71a744d8`.
- Current blocker: do not advance to merge until fresh #147 full CI and #149 full CI are complete and green. If Mypy or tests still fail, fix only typing/integration defects and update this handoff.


### 2026-12-10 — latest continuation: CI trigger root cause and resolver repair
- Diagnosed why PR #147 had no new Actions runs after head synchronization: GitHub evaluates `pull_request` workflow filters from the PR base branch, and **master still had `branches: [ master ]`**. Earlier edits on feature branches were insufficient for PR #147.
- Corrected the authoritative workflow on master: `.github/workflows/build.yml` now uses `pull_request.branches: [ '**' ]`, while push remains scoped to master. Commit: `ce85ef59650cc0372850611d7635a7f3c6fe55d`.
- Corrected the shared resolver on master in `modules/discovery/assets.py`, commit `cd6dc7822d4563dcab55ffec161e7f5630fdd483`: reject blank hostnames, use AF_UNSPEC, normalize/deduplicate IPv4/IPv6 with ipaddress, and use a non-optional local resolver adapter throughout discovery and redirect handling. This also resolves the Ruff unused-import issue and the Mypy optional-resolver errors seen in the previous PR #147 run.
- Synchronized PR #147 head with documentation-only commits `c270b41fd99526f2ef0d893f8987eddd7bbc8df52` and `a2503c958da0adcab1a030711d23dfbc2570b50`; PR #149 with `b9882d61cab2d4712960a818866f48dbfdb180`. No algorithm changes.
- **Fresh CI is now running**:
  - PR #147 head `a2503c958da0adcab1a030711d23dfbc2570b50`: full pipeline queued/in progress; Temporal profile and SQLite baseline running; lint/coverage/security/docker queued.
  - PR #149 head `b9882d61cab2d4712960a818866f48dbfdb180`: full pipeline and both SQLite checks running.
  - PR #148 head `222f2840fd171e0414d708c1c6049be71a744d8`: previous full pipeline green.
- Previous PR #147 run at head `ea3efd4487f7bb3d8b0c3917ebbc50c3917ebbc50c3917ebbc50c3917ebbc50c3917e2a2db3` had Ruff F401 for the then-unused ipaddress import, strict Mypy errors from calling/passing optional `resolve`, and four end-to-end coverage failures (1342 passed). Those results are superseded by the new run but remain a regression signal; inspect any repeat failures from the fresh logs.
- PR #149's earlier full run was cancelled, not passed. Its current head has been updated to retrigger the full matrix.
- No PR merged. RiskScorer, TemporalAssetGraph, anomaly and correlation algorithms remain untouched.
- Next action: poll fresh PR #147 and #149 runs to completion; inspect and repair any remaining test failures, especially the end-to-end campaign CLI case; update this handoff with exact results before integration/merge decisions.


### 2026-12-10 — latest CI continuation
- PR #147 at head `a2503c958da0adcab1a030711d23dfbc2570b50`: main CI/CD Build Pipeline passed; SQLite baseline, Security, Coverage, Docker and Temporal profile passed. Separate Lint workflow failed only at Ruff format check for `tests/test_discovery_resolve_host.py:25`. Ruff lint itself passed; other language lint jobs (Rust, Go, C) passed.
- Exact Ruff output requires collapsing the three-line `assert calls == [...]` into the single-line form:
  `assert calls == [("dual.example.test", None, socket.AF_UNSPEC, socket.SOCK_STREAM)]`.
- Corrected that test formatting on master in commit `8d1690eed6fa9b19f9888c7338d5f54daaf8aa9f`. This file was absent from PR #147's branch and is supplied by its base, which is why the correction belongs on master.
- Synchronized PR #147 with documentation-only commit `92a4f967823f0f68c1a50a6ac9aff3cf228cee0fc` to request fresh validation against the corrected base. At last poll no workflow run had yet appeared for this new head; recheck before treating as validated.
- PR #149 at head `b9882d61cab2d4712960a818866f48dbfdb180`: SQLite Persistence Baseline and SQLite Alert Index A-B Benchmark passed. Full CI/CD pipeline `48449933772` remained in progress; both Linux and Windows build-and-test jobs were still running, while both native wheel jobs passed. Do not mark #149 green until those jobs complete.
- PR #148 remains open with its recorded full CI pipeline successful at head `222f2840fd171e0414d708c1c6049be71a744d8`.
- No PR merged. No algorithm changes.
- Next action: poll PR #147 fresh head `92a4f967823f0f68c1a50a6ac9aff3cf228cee0fc` for a new Lint run and confirm Ruff passes; poll PR #149 run `48449933772` to completion and inspect any failures. Only after all checks are green, review the stacked PR diffs and dependency order before merge.


### 2026-12-10 — continuation checkpoint (14:23 UTC)
- Re-polled PRs #147–#149.
- PR #148 remains open and non-draft; its recorded full CI pipeline and SQLite persistence baseline both succeeded at head `222f2840fd171e0414d708c1c6049be71a744d8`.
- PR #147 remains open and non-draft. Its latest head is now `2bdfface68f9bf2a7d43ba1a288fdc828d7cfb8e` after a documentation-only synchronization commit intended to trigger fresh CI following the Ruff correction on master. The commit has **no workflow run associated with it yet**. Do not infer success. The master workflow currently has `pull_request.branches: [ '**' ]`.
- PR #149 remains open draft. Its full pipeline run `48449933772` is still in progress: Ubuntu build-and-test is running; Windows build-and-test is cancelled; both native wheel jobs succeeded. SQLite persistence baseline and alert-index A/B benchmark succeeded.
- Attempted to re-run the cancelled Windows job `148823251804` from the earlier run; GitHub returned 403 saying the containing workflow run is already running. Do not retry until that run completes or GitHub reports it finished.
- The PR #147 Ruff correction was made on master in commit `8d1690eed6fa9b19f9888c7338d5f54daaf8aa9f`; PR #147 was synchronized with `2bdfface68f9bf2a7d43ba1a288fdc828d7cfb8e`.
- No PR merged. No algorithm changes.
- Next action: inspect why no PR event run was created for #147 after the new head (verify Actions enabled, workflow file recognized, and PR base/head refs); wait for PR #149 Ubuntu job to finish, then retry the cancelled Windows job only after the containing run is complete. Do not proceed to merge until full matrices are green.


### 2026-12-10 — continuation at 16:45 UTC
- Rechecked PR #147–#149 and their head commits.
- PR #148: still open, non-draft, mergeable; full CI pipeline run `48440604679` succeeded across Ubuntu and Windows build/test plus native wheel jobs. SQLite Persistence Baseline `48440604736` also succeeded.
- PR #147: still open, non-draft, base `master`, head `2bdffface68f9bf2a7d43ba1a288fdc828d7cfb8e`. The workflow query returns **zero runs** for this exact SHA for both `pull_request` and `push`; therefore there is no fresh CI evidence after the Ruff correction. Do not assume the check is green. Workflow on master currently declares `pull_request.branches: ['**']`. Further investigation/retrigger is required; avoid closing/reopening or retargeting the PR without a deliberate decision.
- PR #149: still open and draft, head `b9882d61cab2d4712960a818866f48dbfdb180`. SQLite Persistence Baseline `48449933724` and SQLite Alert Index A-B Benchmark `48449933685` passed. Full pipeline `48449933772` was retriggered; latest attempt is now in progress. Current jobs: Ubuntu build-and-test running; Windows build-and-test cancelled; both native wheel jobs passed. Attempt to rerun Windows while the containing run is in progress returns HTTP 403; wait until run completes, then retry only the cancelled Windows job.
- No PR merged. No changes to RiskScorer, TemporalAssetGraph, anomaly, or correlation algorithms.
- Next: poll #149 run `48449933772`; when completed, rerun the cancelled Windows job if needed. Investigate #147's absent workflow event (check workflow enablement/event delivery and PR state) without changing PR base/state casually. Then review PR dependency order and full diffs before any merge.


### 2026-12-10 — PR dependency and architecture review
- Reviewed complete PR patches for #147, #148, and #149.
- #147 contains the Temporal active-subject index, its offline profiler/report, and a CI workflow trigger change. The same workflow trigger adjustment is already present on master; confirm the PR diff is harmless/redundant before merge.
- #148 adds the explicit one-shot monitoring worker and offline tests. Its recorded CI pipeline is fully green on Ubuntu and Windows, including native wheel jobs; SQLite baseline is green.
- #149 is stacked on the monitoring-worker branch (#148) and adds typed DNS outcomes, bounded async DNS transport, collection/lease deadline enforcement, and immutable conditional-verification contracts. Its design explicitly does **not** implement child scheduling, evidence adjudication, or parent aggregation yet.
- Architecture review confirms the important safety boundary: incomplete DNS remains partial and cannot make removals actionable; only current validated addresses enter scope-enforced discovery; stale answers remain provenance metadata and are never probed. Public DNS defaults must not be used for private/internal names; inject the organization's authorized internal resolver.
- Conditional verification remains a contract-only stage. The requested two workers reporting different observations plus an independent third verifier is not yet an implemented execution flow. The next implementation must preserve immutable original observations, distinct child execution IDs/leases/fencing generations, exact parent scope, source/vantage independence, and an explicit UNRESOLVED outcome. No majority-vote shortcut.
- #149 full pipeline `48449933772` latest attempt remains in progress at last poll: Ubuntu build-and-test running, Windows build-and-test cancelled, both native wheel jobs successful. Retry the cancelled Windows job only after the parent run reaches completed; previous API attempt returned 403 while parent run was active.
- #147 head `2bdfface68f9bf2a7d43ba1a288fdc828d7cfb8e` still has no Actions runs and no commit status entries. This is a real validation gap, not a pass. Investigate event delivery/workflow eligibility; do not merge based on stale earlier runs.
- No PR merged and no analysis algorithms changed.


### 2026-12-10 — PR #149 CI cancellation mitigation
- Inspected full PR #149 run `48449933772` and job logs. The Ubuntu and Windows jobs passed their earlier setup/static/native stages and were cancelled at the pytest stage; this is a cancelled run, not a pytest failure result. Native wheel jobs passed.
- A rerun attempt produced another immediate cancellation during tool setup/cache restore. Job logs ended with GitHub Actions `The operation was canceled`; no test assertion or Python traceback was emitted.
- Found the base workflow on `feat/monitoring-collector-runner` used `concurrency.cancel-in-progress: true`. Changed it to `false` in commit `9d758cfaeb84c8f2bdb096208416ebacce4021c4` to prevent an in-flight full matrix being discarded by a newer run.
- Added a follow-up documentation commit to PR #149 head: `b3e642fb5fd389574318dcb639fbbfe2112114d49`.
- Re-requested the failed/cancelled jobs on workflow run `48614948560`; GitHub accepted the rerun and the full pipeline is now queued/pending. The SQLite persistence and alert-index benchmark workflows succeeded. Await the full matrix; do not mark #149 green until Ubuntu and Windows pytest complete successfully.
- Posted a status comment on PR #149 (comment ID `7596063098`) explaining the mitigation and outstanding validation/features.
- Still open by design: migrate legacy `EliteDNSResolver.resolve()` from `asyncio.to_thread(_query_sync)` to bounded/cancellable transport while preserving its list API; implement conditional child scheduling/evidence comparison/parent aggregation; define resource budgets. No analysis algorithms changed and no PR merged.
- Next: poll run `48614948560` to completion, inspect pytest failures if any, then implement/test the legacy resolver migration separately. Keep PR #149 draft until the full matrix is green and remaining PR scope is reviewed.


### 2026-12-10 — PR #149 legacy DNS resolver implementation
- Implemented the missing compatibility migration in `modules/discovery/disdns_resolver.py` placeholders replaced: legacy async `EliteDNSResolver.resolve(domain, qtype)` now delegates to `_resolve_family_bounded()` instead of `asyncio.to_thread(_query_sync, ...)`. The existing list-returning API is preserved; only A/AAAA types are accepted; hostname normalization is applied; only positive validated answers are cached, with TTL capped at 300 seconds.
- Added offline regression coverage in `tests/test_dns_resolver.py` for bounded-transport delegation, list API compatibility, negative NXDOMAIN behavior (not cached), and unsupported query types.
- Updated `docs/monitoring-execution-contracts.md` to document the migration and compatibility boundary.
- Implementation commit: `ce3e7036573aa417e67a1a497ea2c8de740e310`; tests commit: `b870b41afbca07c5c47858c4dec35b09db71379`; docs commit: `9b7c50d2e37c14b7bba3f1e1128919cba3a74c2`.
- Latest PR head at handoff: `9b7c50d2e37c14b7bba3f1e1128919cba3a74c2`. Fresh CI is now being scheduled: full CI/CD Build Pipeline `48617960329` pending; SQLite baseline `48617960287` and alert-index A-B `48617960686` in progress. No job failures reported at last poll. Await full Linux/Windows pytest results before declaring the PR fixed/green.
- The base workflow concurrency safeguard `cancel-in-progress: false` is present on `feat/monitoring-collector-runner` at `9d758cfaeb84c8f2bdb096208416ebacce4021c4`.
- PR #149 remains draft and unmerged. Conditional verification is still contract-only; a real child-task scheduler/independent verifier and parent adjudication are not yet implemented. No RiskScorer or TemporalAssetGraph algorithm changes.


### 2026-12-10 — PR #149 CI rerun checkpoint (PENDING; not a final validation)
- Rechecked PR #149 head `8e55907816777fee2aa5d33124618a7a133912a` and workflow run #694 (`48646700502`).
- Attempt 1 completed with conclusion `cancelled`, not `failure`. Both Ubuntu and Windows `build-and-test` jobs reached `Pytest Test Suite` and were cancelled there; no pytest pass/fail result was produced. Subsequent benchmark and smoke steps were skipped. Both native-wheel jobs succeeded (Windows job `149537120711`, Ubuntu job `149537121065`). Before pytest, Bandit, strict Mypy, Go checks, Rust Clippy, polyglot/core tests, C core contract and FFI checks passed where applicable; Linux ASan/UBSan passed.
- A retry was initiated. Attempt 2 is currently `in_progress`; Ubuntu build-and-test job `149586057484` is running. Windows build-and-test job `149586059427` is still `cancelled`. Both native-wheel jobs in attempt 2 succeeded (Windows `149586060559`, Ubuntu `149586123679`).
- Attempting to rerun the Windows job while the containing workflow is active returned GitHub HTTP 403 (`The workflow run containing this job is already running`). Do not retry until attempt 2 reaches `completed`; then rerun the cancelled Windows job if GitHub permits.
- Run metadata confirms attempt 2 is attached to the same head SHA and PR #149. The cancellation cause is not established by the available job summaries; do not label it a test failure or claim that the workflow is green.
- Current PR states: #147 open, non-draft, `mergeable=false`; #148 open, non-draft, `mergeable=true` but stacked on #147; #149 open, draft, `mergeable=true`, stacked on #148. No PR merged.
- No changes to RiskScorer, TemporalAssetGraph, Anomaly Engine, or Evidence Correlation algorithms.
- Next action: poll run #694 attempt 2. When the run completes, inspect all jobs and step conclusions; rerun Windows build-and-test if it remains cancelled. Only after both platform test suites and required benchmark/smoke stages finish successfully should this checkpoint be replaced/extended with final CI results and the PR dependency review.


### 2026-12-10 — PR #149 DNS pytest stall diagnosis and fix (validation pending)
- User reported that the Linux pytest output stopped immediately after `tests/test_dns_resolver.py::test_typed_resolution_fails_over_after_servfail PASSED [ 37%]`.
- Inspected the test ordering and resolver implementation. The named SERVFAIL failover test itself is marked **PASSED**. The next test, `test_typed_resolution_enforces_one_absolute_deadline`, deliberately injects an exchange coroutine that waits forever. The production socket transport has an internal timeout, but `_resolve_family_bounded()` previously trusted every injected/alternate `_exchange_bounded` implementation to enforce the passed timeout. That left the resolver unbounded at its orchestration boundary and explains why pytest could appear to stall after the preceding test.
- Fixed the boundary in `modules/discovery/dns_resolver.py`: each `_exchange_bounded(...)` await is now wrapped in `asyncio.wait_for(..., timeout=attempt_budget)`. The resolver therefore enforces the attempt deadline even when a transport adapter ignores its timeout argument. Existing `TimeoutError` classification and the shared absolute deadline path remain in use.
- Fix commit on PR #149 branch `feat/dual-stack-verification-contracts`: `5df9eb595286549b2cd24d13cea7df0057b41936` (`fix(dns): enforce resolver attempt deadlines`).
- This is a targeted transport/deadline correctness fix; it does not alter RiskScorer, TemporalAssetGraph, anomaly scoring, or evidence-correlation algorithms.
- Validation status at this checkpoint: the previous workflow run #694 attempt 2 is still in progress on the **older** head `8e55907816777fee2aa5d33124618a7a133912a`; it does not validate the new fix. No workflow run for the new fix commit was visible at the time of this update. Keep PR #149 unmerged and do not mark the fix validated until a fresh CI run on `5df9eb595286549b2cd24d13cea7df0057b41936` passes, especially the deadline test and the complete Linux/Windows pytest suites.
- Next action: allow the older run to finish; then poll for a new run on the fix commit. If no run is created, explicitly retrigger CI after the prior run is complete. Confirm both platform pytest suites and the remaining benchmark/smoke stages before changing this checkpoint to a final validation record.


### 2026-12-10 — PR #149 bounded DNS attempt deadline CI checkpoint (PENDING)
- Confirmed PR #149 remains open, draft, unmerged, and currently reports mergeable. Its head is `5df9eb595286549b2cd24d13cea7df0057b41936`; base remains `feat/monitoring-collector-runner`.
- The new full CI/CD workflow run for the fix commit is run #696 (`48670156703`), currently `pending`. Its jobs have not started yet.
- The preceding run #694 (`48646700502`) remains `in_progress` on the older commit `8e55907816777fee2aa5d33124618a7a133912a`. In attempt 2, Ubuntu is still in the pytest step; Windows build-and-test was cancelled. This older run does not validate the deadline fix. The old Ubuntu job log endpoint returned BlobNotFound, so no further log conclusion is available.
- The base workflow concurrency policy is confirmed as `cancel-in-progress: false`; therefore the queued run #696 may be waiting for the prior run in the same workflow/ref concurrency group. Do not claim the new CI has started until jobs appear.
- SQLite Persistence Baseline run `48670156711` and SQLite Alert Index A-B Benchmark run `48670156675` for the new head both completed successfully. These do not substitute for the full Linux/Windows test matrix.
- No merge, rebase, or algorithm change was performed. RiskScorer, TemporalAssetGraph, Anomaly Engine, and Evidence Correlation remain untouched.
- Next: poll run #694 until it completes, then inspect run #696 jobs and steps. Require successful Linux and Windows pytest, benchmark/report preservation, smoke test, CMD launcher, and native-wheel verification on the new head before calling PR #149 validated. Keep it draft and unmerged until then.


### 2026-12-10 — PR #149 CI queue follow-up (still pending)
- Re-polled old run #694 (`48646700502`) and new run #696 (`48670156703`). Old run #694 remains `in_progress` on the pre-fix SHA `8e55907816777fee2aa5d33124618a7a133912a`; its Ubuntu `Pytest Test Suite` step is still in progress and Windows build-and-test remains cancelled. New run #696 is still `pending` with no jobs created, on the exact DNS-fix SHA `5df9eb595286549b2cd24d13cea7df0057b41936`.
- The old Ubuntu job started at `2026-12-10T22:59:32Z`. Workflow job timeout is 40 minutes; if it remains stuck, the expected timeout window is approximately `23:39Z`. Do not assume timeout or cancellation until GitHub reports a completed state.
- The workflow definition active on the PR base uses concurrency group `${{ github.workflow }}-${{ github.ref }}` and `cancel-in-progress: false`, explaining why the fresh PR run is queued behind the older run on the same PR ref. The PR-head workflow file has a different concurrency setting, but PR validation uses the base workflow definition; do not assume editing the head copy will release this queue.
- Fetching the old Ubuntu job logs again returned GitHub `BlobNotFound`; step metadata still confirms pytest is the only active step, with all earlier checks successful. No pytest pass/fail conclusion can be drawn from that run.
- PR states rechecked: #147 open/non-draft/mergeable=false; #148 open/non-draft/mergeable=true; #149 open/draft/mergeable=true. No PR merged.
- Next: poll #694 after its 40-minute job timeout window; then verify it reaches completed and #696 starts. If #696 remains pending after #694 completes, retry only a cancelled job if applicable or use an available supported GitHub Actions control; do not claim validation without fresh Linux and Windows results.


### 2026-12-10 — PR #149 full-matrix failure analysis and corrective commits
- Run #694 (`48646700502`) is now confirmed **completed/cancelled** on the old pre-deadline-fix SHA `8e559078...`. Its Ubuntu pytest and Windows build-and-test jobs were cancelled; both native wheel jobs succeeded. This run is not validation of the deadline fix.
- Full run #696 (`48670156703`) completed on the exact deadline-fix SHA `5df9eb595286549b2cd24d13cea7df0057b41936` with conclusion **failure**:
  - Ubuntu: 1,391 passed, 13 failed.
  - Windows: 1,392 passed, 12 failed.
  - Both native-wheel jobs succeeded.
  - The failure output showed test-suite drift after the resolver's migration to bounded async transport: dev dependencies omitted pytest-asyncio; legacy tests still patched `asyncio.to_thread` rather than `_exchange_bounded`; one test called the later `_question_type(resolver, query)` helper with one argument; an empty-label test asserted obsolete permissive behavior although invalid IDNA labels are rejected.
  - An independent monitoring test showed a rejected pre-commit call advanced the lease watermark before lifecycle readiness was checked.
- Applied corrective commits on PR #149 branch `feat/dual-stack-verification-contracts`:
  - `229b6d67b94f5b6342a89069555df4f7b80bfe06` — updated DNS offline fixtures to exercise the bounded async transport; corrected the helper invocation; changed the empty-label test to assert rejection.
  - `bb7381b1aa58c81cbea725bd4dba5a9e0883e8a7` — pinned `pytest-asyncio==1.3.0` in `requirements-dev.txt`, required for the async-marked tests.
  - `0414d77d0a98e9b69e99b214dbd2167e07e396f419` — reordered `commit_staged_candidate()` validation so lifecycle preconditions are checked before `load_candidate()` advances the lease watermark. This prevents a rejected operation from mutating lease time.
- Added PR #149 comment ID `7604103175` documenting the failure analysis, fixes, and validation status.
- Fresh validation:
  - Full run #700 (`48673263354`) is **in progress** on `bb7381b1...`; all four matrix jobs have started. It includes the DNS test-fixture and dependency corrections, but predates the monitoring watermark fix.
  - Full run #701 (`48673276021`) is **pending** on latest head `0414d77...`; it should validate all three corrective commits once scheduled.
  - SQLite Alert Index A-B run #75 (`48673276032`) succeeded on `0414d77...`.
  - SQLite Persistence Baseline run #187 (`48673276046`) is still in progress on `0414d77...`.
- PR #149 remains draft and unmerged. Do not infer success from the wheel jobs or SQLite checks. Require the full Linux/Windows pytest suites, benchmark/report, smoke, CMD launcher, and native-wheel checks to pass on the latest head.
- No RiskScorer, TemporalAssetGraph, Anomaly Engine, or Evidence Correlation algorithm changes. No PR merged.
- Next action: poll full run #700 and inspect pytest results; then poll #701 on latest head `0414d77...` to confirm the monitoring lifecycle fix and complete full validation. Keep #149 draft until the latest full matrix is green.


### 2026-12-10 — PR #149 validation poll after corrective commits
- Full run #700 (`48673263354`) is still `in_progress` on `bb7381b1aa58c81cbea725bd4dba5a9e0883e8a7`. Ubuntu has passed dependency installation, Bandit, strict Mypy, Go vet/tests/race/format and Rust Clippy; it is in the polyglot build/core-test stage. Windows has passed dependency installation, Bandit, strict Mypy, Go vet/tests/format; Rust Clippy is in progress. Both native-wheel jobs succeeded. Pytest has not started at this poll.
- Full run #701 (`48673276021`) remains `pending` on latest head `0414d77d0a98e9b69e99b214dbd2167e07e396f419`, queued behind run #700 on the same PR concurrency group.
- SQLite Persistence Baseline #187 (`48673276046`) has now completed successfully on latest head `0414d77...`; SQLite Alert Index A-B #75 (`48673276032`) also succeeded.
- Added PR #149 validation-poll comment (latest comment ID `7604125353`) with these statuses.
- No full-matrix success is claimed. Next: inspect pytest and remaining stages in #700, then require the complete matrix on #701 (latest head) before marking PR #149 validated.


## 2026-12-14 — Integration closeout and current repository state

This section supersedes earlier status notes in this file that said the PR stack was still open, CI was pending, or no PRs had been merged.

### Merged pull requests

The integration sequence is complete. All merges below preserve the feature-branch ancestry with merge commits where the PRs were stacked:

| PR | Scope | Merge commit |
|---|---|---|
| #119 | `jsonschema 4.26.0` | `dcceb02a813e2fe707a8c45da829abc4bc1b8177` |
| #151 | `ruff 0.17.7` | `2ff381f598705a3597d8a4fdd9d99a77b1cbed92` |
| #152 | GitHub Actions updates | `ef4fb4a38f6622e75e01905ab0e0ceb68c8f6687` |
| #147 | Temporal active-subject index and reconciliation profiling | `6a4b0cfe0ee061eacff31ede7795a70ee5424382` |
| #148 | One-shot monitoring collector worker | `41f8cc5884c2705138b2b0d10aee2d795ef0ee1c` |
| #149 | Bounded dual-stack DNS and verification contracts | `d918d8a751ffb2661467ebd53aff8678facef012` |

- #146 was closed as superseded by #147; its profiling workflow, tests, benchmark tool, and evidence are included in the merged #147.
- Temporary integration PR #154 was closed as a duplicate snapshot. PR #153 was marked merged because its head was the same commit as the #147 integration branch; it introduced no separate implementation beyond #147.
- There are currently **no open pull requests** in this repository.

### Final CI evidence

All required checks passed on the synchronized heads before their merges:

**PR #147 — head `57456a348da0c28a87bccccc8d1d3def0e4eca6b`**
- Build pipeline run #49334238445: all four jobs passed (Linux/Windows build-and-test and both native-wheel jobs).
- Temporal profile #49334238511, SQLite baseline #49334238664, Lint #49334238483, Security #49334238434, Coverage #49334238546, and Docker #49334238544: passed.

**PR #148 — head `f7fbb1c52bae0e840ade08c77e2ee8ed319fd75f`**
- Build pipeline run #49334923734: all four jobs passed.
- Temporal profile #49334923703, SQLite baseline #49334923969, Lint #49334924396, Security #49334923717, Coverage #49334923904, and Docker #49334923686: passed.

**PR #149 — final head `30c0f5d2fd148300d9233f9eee147e946d4f63e4`**
- Build pipeline run #49336546100: all four jobs passed (Ubuntu and Windows build-and-test, plus both native-wheel jobs).
- Lint #49336546080: Ruff check/format, C static analysis, Go lint, and Rust Clippy/format passed.
- Security #49336546075, Coverage #49336546070, Docker #49336546173, SQLite baseline #49336546099, and SQLite alert-index A/B benchmark #49336546065: passed.
- The old pre-fix CI run #694 (`48646700502`) is cancelled. It is not counted as validation.

### Changes and decisions preserved

- PR #147 adds the active-subject index to temporal reconciliation. Historical records remain retained; partial snapshots do not imply disappearance; reappearing subjects are restored to the active set. The offline benchmark recorded growing-population reconciliation reductions of 21.3%, 64.2%, and 79.7% at 50, 250, and 500 cycles. The stable workload has a small absolute reconciliation overhead (about 0.300 ms cumulative at 500 cycles), which remains documented.
- PR #148 adds the one-shot monitoring worker and durable lifecycle/recovery behavior. It does not activate a recurring scheduler or an unbounded worker pool.
- PR #149 adds typed A/AAAA outcomes, bounded async UDP transport, per-host and collection-wide deadlines, failover/retries, stale DNS history, monitoring lease/fencing corrections, and immutable verification contracts. The legacy list-returning `resolve()` API uses the same bounded transport; monitoring should prefer `resolve_typed()` for outcome distinctions.
- `docs/monitoring-execution-contracts.md` now consistently describes the legacy resolver migration, current merge/CI status, and the remaining DNS transport limitation.
- The build workflow uses `cancel-in-progress: false` so a newer queued validation does not cancel an in-flight cross-platform matrix.
- No new RiskScorer, Anomaly Engine, Evidence Correlation, or TemporalAssetGraph algorithm redesign was performed in this integration pass. The active-subject optimization in #147 is the previously reviewed/approved change, not a new autonomous redesign.

### Explicit remaining work — do not claim as implemented

1. **Conditional verification execution:** contracts exist, but conditional child scheduling, independent evidence comparison, and parent-owned verification aggregation are not implemented.
2. **Resource governance:** unified request/concurrency budgets, backpressure, credential-expiry behavior, and archive/retention policy remain open. Benchmark the existing C boundary before moving responsibilities into C.
3. **DNS truncation:** the resolver currently uses bounded UDP and rejects responses with the DNS TC (truncated) flag. DNS-over-TCP fallback is not implemented. Any future fallback must share the absolute deadlines, cancellation, and socket-cleanup guarantees.
4. **General discovery timeout:** `modules/discovery/assets.py::resolve_host()` uses OS `getaddrinfo(AF_UNSPEC)` and still has no portable per-call hard timeout/cancellation. Do not describe it as a bounded resolver.
5. **DNS privacy:** default nameservers are public resolvers. Internal/private zones must use an injected resolver configured with authorized internal nameservers.

### Continuation rules

- No further algorithm changes without explicit review and measurement.
- Keep terminal/CMD-first workflow; no dashboard work is in scope.
- Keep C, Rust, and Go roles intact; do not move work into C without profiling evidence.
- Do not enable recurring network collection or widen ScopeEnforcer authorization.
- Preserve the invariant that incomplete DNS/collection results cannot make removals actionable.
- Start the next session from this closeout section and the current `master` tree, not from the old PR heads or historical pending-CI notes.


## 2026-12-14 — DNS truncation fallback implementation (PR pending)

- Created branch `fix/dns-tcp-fallback` from master commit `799e444042192e359bb9d8c7825392f704d35400`.
- Implemented DNS-over-TCP fallback after a DNS UDP response sets the TC bit. The TCP exchange uses the DNS two-byte length prefix, exact-length reads, response-size validation, and explicit socket cleanup.
- The UDP and TCP stages share one per-attempt timeout budget. The existing outer resolver deadline, cancellation handling, nameserver failover, and strict response identity checks remain authoritative.
- Added offline tests for truncated-response fallback, no fallback for complete UDP responses, shared timeout budget, and UDP timeout preventing TCP fallback.
- Updated `docs/monitoring-execution-contracts.md` to describe the new transport behavior.
- **Validation status:** implementation and tests are committed to the feature branch; no local test execution is claimed. Initial CI run #658 found Ruff formatting-only failures in two files; Ruff lint, C analysis, Go lint, and Rust checks passed. The formatting output has been applied; rerun the full CI on the latest PR head before merge. Do not merge while any check is pending or failed.
- PR: #156. Next: verify the rerun of lint and the full Linux/Windows matrix, then address any failures. The legacy `getaddrinfo()` hard-timeout limitation and remaining Verification/Resource Governance work are unchanged.


## 2026-12-14 — DNS TCP fallback merged and next engineering gate

This entry supersedes the earlier "PR pending" DNS fallback note and the earlier UDP-only limitation.

### Verified merge
- PR #156 (`fix(dns): add bounded TCP fallback for truncated UDP responses`) merged into `master`.
- Merge commit: `84a1a7680d21a686d680b9b8ae5256618cb6d624`.
- Final PR head validated: `cd0c4e02e1ce1cbe22129f46b82417e8fb5c2ed2`.
- CI runs on that exact head all completed successfully:
  - Build Pipeline #49417913508: Linux and Windows build-and-test plus both native wheel jobs passed.
  - Lint #49417913606: Python Ruff/format, Go formatting/lint, Rust Clippy/format, C static analysis passed.
  - Security #49417913460: Trivy, CodeQL Python/Go, Dependency Review passed; OSSF Scorecards was skipped by workflow conditions.
  - Coverage #49417913618 passed.
  - Docker #49417913746 build/smoke passed; publish was skipped by workflow conditions.
- No review submissions or unresolved review threads were present at merge time.

### DNS behavior now in master
- Bounded UDP DNS exchange detects the DNS TC bit and retries the same query against the same nameserver over DNS-over-TCP.
- TCP uses the two-byte DNS length prefix, exact-length reads, rejects invalid lengths and still-truncated replies, and closes the socket on completion/cancellation.
- UDP and TCP share one per-attempt timeout budget; existing resolver-level deadlines and failover remain in force.
- Offline regression tests cover fallback selection, complete-UDP no-fallback, TCP framing/fragmented reads, shared deadline, and UDP timeout behavior.
- `docs/monitoring-execution-contracts.md` records this behavior.

### Remaining P1 boundaries (do not claim complete)
1. General discovery `resolve_host()` still uses OS `getaddrinfo(AF_UNSPEC)`; its `timeout` argument is compatibility-only and cannot guarantee portable per-call cancellation. Do not wrap it in unbounded threads or claim a hard timeout. A safe integration requires an explicit async discovery boundary or a bounded resolver injection with lifecycle semantics.
2. `collect_authorized_assets()` uses the typed resolver by default through a synchronous adapter. Calling that adapter from an already-running event loop currently returns a typed resolver error instead of nesting `asyncio.run()`. Any async API change must preserve scope checks before DNS/probes and must be covered on Windows and Linux.
3. Conditional Verification remains contracts-only: no child scheduling, independent evidence comparison, or parent-owned aggregation is implemented.
4. Resource Governance remains open: global concurrency/request budgets, backpressure, CPU/RSS limits, cancellation propagation across stages, and retention/credential lifecycle need design and measurement.
5. Public DNS nameservers are the default. Internal/private zones must use an explicitly injected authorized resolver.

### Next action
Audit the monitoring persistence/queue APIs and define the smallest parent-owned Verification execution boundary before implementing child scheduling. Do not change RiskScorer, Anomaly Engine, TemporalAssetGraph, or Evidence Correlation algorithms. Keep recurring scheduling disabled.

### Documentation consistency follow-up — 2026-12-14
- Corrected the stale "PR #156 pending" sentence in `docs/monitoring-execution-contracts.md`; the TCP fallback is merged and the historical pending note no longer contradicts the current state.
- Latest documentation commit: `724aadcf445f9150c3122ec5ee0125161c10b386`.
- Live repository check after merge: PR #156 is merged; open PR search returned zero open PRs.
- Current master tip at this checkpoint: `724aadcf445f9150c3122ec5ee0125161c10b386`.


### 2026-12-14 — independent verification queue first slice

- Verified live `master` HEAD before work: `317bf88425e3d274a7a57812e8ac9e57c4473e4f`. No open PRs were present at the start of this task.
- Started the recommended third design: a bounded verification child queue sharing the monitoring SQLite database while retaining independent child leases/fencing. The existing parent `MonitoringRunQueue` claim/lease semantics were not changed.
- Added `engine/verification_queue.py`:
  - enqueue requires the parent run to be actively running under the supplied current parent lease;
  - validates the exact persisted scope fingerprint;
  - parent-scoped idempotency and bounded pending/running capacity;
  - 64 KiB request/result limits and 1–5 bounded attempts;
  - independent child lease token, expiry, owner, and monotonically increasing fencing generation;
  - expired task reclaim with a new fencing generation;
  - stale/wrong/expired child completion rejected;
  - child completion only persists its result and cannot commit snapshots, advance checkpoints, or finalize the parent.
- Added offline test coverage in `tests/test_verification_queue.py` for idempotency/capacity, parent lease and scope enforcement, independent task leases, stale-worker fencing after expiry, parent/child commit isolation, and lease-duration bounds.
- Updated `docs/monitoring-execution-contracts.md` to describe the implementation boundary and remaining gates.
- Branch: `feat/independent-verification-queue`. Initial implementation commits: `d68190ab9909bfac5face9804ed5381ff6ef57a3`, `d3d52c262a53c25671302f6c7281ec9df14153d2`, `96a5c5d3425995e40d6a3dba57481a88153ce4d8`.
- **Validation status:** tests have been authored but have not been executed in this environment. Full CI is required; do not report the implementation as tested until the PR workflows complete.
- **Not implemented yet:** network executor, immutable child evidence persistence, parent aggregation/conflict interpretation, lease renewal/cancellation policy, and resource governance. No scheduler or network execution was enabled.
- No scoring, anomaly, graph, or correlation algorithm changed.
- Next action: open a draft PR, inspect CI, and fix implementation/test defects only. Keep the executor and evidence-adjudication gates separate; ask for approval before choosing any conflict-resolution semantics.


### 2026-12-14 — first CI feedback for PR #157

- PR #157 opened as draft: https://github.com/Ismail-Benali/HELIOS-NET/pull/157
- Initial full CI was triggered on head `931cb0b04a4214a001e46ae91acc15612673bd0d`.
- Python Ruff identified only import hygiene in `engine/verification_queue.py`: unsorted import block and two unused datetime imports. Corrected on the PR branch in commit `ca34785bd1f2d5b56c7c2f78f978e573574b219e`.
- The initial lint run is failed by that finding; its formatter step was skipped as a consequence. This is not a passing validation. A fresh full CI run on the updated head is required.
- At the time of this note, Linux/Windows build-and-test, coverage, native wheels, security and remaining lint jobs were still in progress or queued on the previous head. No test result is claimed.
- Next action: inspect the new-head full CI, address only concrete failures, and keep PR #157 draft until all required checks are green.


### 2026-12-15 — PR #157 validation completed

- Latest PR head checked: `14562b472f59c137475b2b1239128159cc38390c`.
- All five GitHub Actions workflow runs on this head completed successfully:
  - Coverage
  - Lint
  - Docker
  - Security
  - HELIOS-NET CI/CD Build Pipeline
- Pipeline jobs all passed: Linux native wheel, Windows native wheel, Linux build-and-test, and Windows build-and-test.
- The PR has no inline review threads and no submitted review records at the time of final validation.
- PR #157 is mergeable with a clean merge state. The next action is merge after this handoff update is committed and its resulting checks are green.
- Validation applies to the exact head SHA above. Any subsequent code or documentation commit requires checking the new head's required CI before merge.


### 2026-12-16 — repository-wide audit and documentation synchronization

- Audited the live repository tree, architecture, DNS/monitoring implementation,
  verification queue, native engine boundaries, roadmap, issues, PR state, and
  GitHub Actions.
- Confirmed the master checkpoint before documentation work:
  `d28fb29a4c903f9af97bca032b94354490da0fa2`.
- Confirmed the historical PR chain #147 → #148 → #149 and the later PRs
  through #157 are merged; the old section 3 PR list was no longer a valid
  current-state description.
- Updated this handoff, `docs/monitoring-execution-contracts.md`, and
  `ROADMAP.md` to distinguish the implemented one-shot collector and durable
  child queue from the still-missing independent verification executor,
  evidence adjudication, parent aggregation, recurring scheduler, and resource
  governance.
- No application code, network behavior, scoring, graph, anomaly, ranking, or
  correlation algorithm was changed in this documentation pass.
- Validation: documentation consistency review against the fetched master
  files and live repository state. No local test execution is claimed.
- This documentation branch requires CI; no PR has been merged by this pass.
- Next action after CI: review and test the child queue's parent lifecycle
  coupling, especially orphan child claims after parent expiry/termination.



### 2026-12-16 — verification lifecycle, WAL key validation, and DNS integration

- Merged PR #158 (documentation state synchronization), merge commit
  `8ea66832e8168c58c1bfc0712f12269aca948878`.
- Merged PR #159 (parent/child lifecycle fencing), merge commit
  `ba5f7e85c22ef45791d146542666258a929466a4`. Child claim checks parent state
  and current lease; terminal parents retire outstanding child tasks; completion
  and the new `assert_active()` boundary reject work after parent lease loss.
- Merged PR #160 (WAL environment-key minimum length), merge commit
  `e292e45f56d0f428239e6f12f6f1217a765b0b`. This aligns environment key
  validation with the explicit-key minimum of 16 bytes; no record format or
  cryptographic construction was changed.
- Opened PR #161 for typed dual-stack DNS in the standard `asset_runner`.
  It reuses the existing cancellable `EliteDNSResolver`, records per-family
  provenance/outcomes, excludes stale answers from probes, and marks partial
  A/AAAA results incomplete. A configured internal resolver can be injected
  through `ctx['dns_resolver']`; the built-in resolver retains the existing
  public nameserver defaults, so private zones must use an internal resolver.
- PR #161 CI was queued/in progress at this checkpoint. No local test execution
  is claimed. Do not merge until the latest head's Linux/Windows pipeline,
  coverage, lint, security, and Docker checks are all green.
- No RiskScorer, TemporalAssetGraph, anomaly, ranking/scoring, or evidence
  correlation algorithm changed. No recurring scheduler was enabled.
- Next action: complete PR #163 CI, then connect the executor to an
  explicit parent-owned orchestration/aggregation boundary.


### 2026-12-16 — typed DNS merged; independent executor in review

- PR #161 merged into `master` as
  `9abf1f1e90be6216d320e3bc499c8c99d5002721`. Its final head
  `0f9e551bd0af5c09e998dbf121b7f3d327d1dc` passed all five CI workflows:
  Build Pipeline (Linux/Windows and native wheels), Coverage, Lint, Security,
  and Docker.
- The standard `asset_runner` now uses the typed cancellable A/AAAA resolver.
  It preserves family outcomes, TTL/provenance and stale metadata, never probes
  stale answers, marks partial DNS incomplete, and supports an injected
  internal resolver through `ctx['dns_resolver']`. The lower-level
  `resolve_host()` remains a legacy OS resolver API without a portable hard
  timeout; it is no longer the standard asset-runner default.
- Merged PR #163 as `f87e8c07831206fa8502f75414723b869b99779b` after all
  five CI workflows passed on its exact head. It loads the immutable parent
  candidate under the child lease, rejects committed or scope-mismatched
  candidates, revalidates both lifecycles at collector boundaries, and stores
  append-only provenance-bearing observations with digest checks.
- Complete and partial child observations both remain `UNRESOLVED`; the
  executor does not decide conflicts, infer source independence from labels,
  enqueue tasks automatically, renew leases, or enable recurring execution.
- The next action is to implement explicit parent-owned task orchestration and
  aggregation, then prove the full authorized-scope-to-report scenario.
- No RiskScorer, TemporalAssetGraph, anomaly, ranking/scoring, or evidence
  correlation algorithms changed.



### 2026-12-16 — parent-owned verification orchestration merged

- PR #165 merged as `432d480b2dc8ba6a95876c1791982101bb6f5439` from exact head
  `69458ed0491e8fd6055ff452be177d0ab931d04a`. All six CI workflows passed:
  Build Pipeline (Linux/Windows and native wheels), Coverage, Lint, Security,
  Docker, and SQLite Persistence Baseline.
- Parent monitoring payloads may now declare up to five explicit
  `verification_requests`. Each child request is bound to the exact staged
  parent candidate digest and scope fingerprint, enqueued idempotently under
  the active parent lease, and executed only for that parent run.
- Parent commit is blocked while any child task remains queued or running;
  the staged candidate remains recoverable. Child tasks default to one attempt
  and are limited to two attempts in this parent-owned path.
- The parent-owned summary preserves task state, observation digests, source
  references, worker/vantage/method/family provenance, and collection
  completeness. It does not adjudicate conflicts or infer source independence
  from caller-supplied labels. Complete and partial observations remain
  `UNRESOLVED`.
- Added an offline end-to-end test covering baseline authorization, parent
  collection, staged candidate, explicit child task, immutable observation,
  parent summary, and final parent commit. Coverage, Linux/Windows test suites,
  strict Mypy, Lint, Security, Docker, SQLite baseline, and Linux reliability
  benchmark all passed.
- No RiskScorer, TemporalAssetGraph, anomaly, ranking/scoring, or
  evidence-correlation algorithms changed. Recurring scheduling remains
  disabled.
- Next action: implement global resource governance, then complete broader
  end-to-end/report and WAL cryptographic reviews.

### 2026-12-16 — global verification resource governance (PR #168 superseded by rebased branch)

- Verified the live master checkpoint before this increment: 6adeda8bc48a6a13bab43d46eacc0ca12ebfbc9b (PR #166 documentation synchronization). PRs #147–#165 are historical/merged; PR #166 is merged.
- PR #168 (feat/verification-resource-governance) adds a global pending verification-task ceiling (default 500), a maximum of four live child leases across the shared SQLite database, and one live child lease per worker identity.
- Review found that stale child tasks belonging to another monitoring could otherwise remain counted against global capacity after their parent ended. Added _retire_inactive_parent_tasks() and call it before enqueue capacity accounting and before claim/worker accounting. It checks the current parent state, monitoring lease ownership/expiry, and staged-candidate commit state, then cancels inactive queued/running child tasks across all monitorings.
- Added offline regression tests for both cross-monitor global capacity and same-monitor per-monitoring capacity: terminated-parent tasks are retired before either capacity limit is counted.
- Added explicit terminal-observation retention: dry-run by default; operator-invoked bounded deletion (default 1,000, max 10,000) only after both parent and child are terminal. No automatic retention scheduler is enabled.
- Resource boundaries remain explicit: global pending cap 500; four active child leases; one active lease per worker; parent orchestration max five explicit child requests; child limits remain 20 hosts, 100 requests, 16 ports, 5-second probe timeout, and 30-second deadline clamped to lease expiry. CPU/RSS and request-rate controls remain deployment/operator responsibilities.
- Code commits on PR branch: 575dfcbd966133b32258016244c984d61478435f (global orphan retirement) and 03abaece5231cc1d9de393c240ee5747a9d10c2f (cross-monitor regression test). The PR description and contract/roadmap docs are being synchronized.
- Initial CI on intermediate head 03abaece5231cc1d9de393c240ee5747a9d10c2f passed Coverage, Security, and Docker but failed Ruff formatting only in the newly added regression test. Applied the exact Ruff formatting correction in commit 3c1dffef09a6b9e83fbedfe2b6b7cb55ebb078f7. The replacement PR #168 was opened from the corrected code plus synchronized documentation. Follow-up review also moved inactive-parent cleanup ahead of per-monitoring capacity checks and added a same-monitor regression test. The final PR branch tip includes the handoff synchronization commit; fetch the live branch SHA before any further work. No workflow runs have yet been observed for the replacement PR head. Earlier head cc7ce761cf3046331e11347ffbfecd8509b88c5a passed all five workflows, but those results do not validate the final changes. Do not merge until all five workflows pass on the exact latest head and the PR is reviewed.
- Replacement record: PR #168's original branch (feat/verification-resource-governance-final, final head 5880e30861d672f73a9be35b6b2ef1f229b485b) conflicted with master in the three documentation files after the PR #166 synchronization, no workflow had ever run on that final head, and the sandbox has no git push credentials to merge master into the branch (a plain content-synchronize commit does not clear a three-way merge conflict). PR #168 was closed and superseded by branch feat/verification-resource-governance-rebased built directly on master 6adeda8bc48a6a13bab43d46eacc0ca12ebfbc9b. The three code/test files are byte-identical to 5880e30 (verified via blob SHAs 004b076c48287de394ea462e2d18d0b7cd2ee268, 57d4118fb95ce4fecea9967crrd0f7caac62ffc535426c40a, and f552f1c8c5652c1085bf5432468efa7507a33b); the documentation sections were re-applied in chronological order after the master sections. Local validation before push: 22 verification-queue/worker tests and 43 monitoring tests passed; ruff format/check passed on the three changed files; strict mypy passed on engine/verification_queue.py.
- No local test execution is claimed for CI substitution: exact-head CI remains the merge gate. No RiskScorer, TemporalAssetGraph, anomaly, ranking/scoring, or evidence-correlation algorithm changed. Recurring scheduling remains disabled.
- Next action: exact-head CI must pass on the replacement PR (Linux/Windows build, native builds, strict Mypy, Ruff, Security, Coverage, Docker) before merge. After merge, update this handoff with the actual merge SHA and final workflow run IDs.


### 2026-12-17 — global verification resource governance merged

- PR #168 was closed unmerged and superseded because its final head had no exact-head CI and its documentation diff conflicted with the synchronized master state.
- PR #169 replaced it on branch `feat/verification-resource-governance-rebased`, based directly on master `6adeda8bc48a6a13bab43d46eacc0ca12ebfbc9b`. The code/test files were byte-identical to PR #168's final code/test blobs; documentation was reapplied after the current master sections.
- Merged PR #169 by squash into master. Merge commit: `5918c7fd8f6bbd793c6a591fed8717c41f275382`. PR: https://github.com/Ismail-Benali/HELIOS-NET/pull/169.
- Exact PR head validated: `f337cdc97f05cc6184e3081bb37de67bd1c418fe`. All five workflows passed: Build Pipeline run 829 (run ID `49944925072`), Docker run 577 (`49944925096`), Lint run 749 (`49944925115`), Coverage run 485 (`49944925080`), Security run 497 (`49944925066`). Linux/Windows build-and-test and native-wheel jobs passed. Optional signing, release-image publishing, benchmark, and some platform-specific steps were skipped by workflow conditions; do not describe those skipped steps as executed.
- PR review query returned no submitted reviews and no inline review threads. The PR was mergeable and all five reported workflows completed successfully on the exact head before merge.
- Integrated behavior: global queued/running task cap defaults to 500; at most four unexpired child leases across the shared SQLite database; one active lease per worker identity; inactive-parent queued/running tasks are retired across monitorings before enqueue capacity accounting and before claim/worker accounting; observation retention is operator-invoked, dry-run by default, bounded to 1,000 rows by default and 10,000 maximum per call, and only applies when parent and child are terminal.
- Regression coverage added for global capacity across queue instances/monitorings, stale-task retirement before local/global capacity checks, active worker limits, and dry-run/bounded retention.
- Remaining gaps: deployment-level CPU/RSS controls, request-rate budgets, credential lifecycle, broader end-to-end/report and reference-dataset scenarios, and independent WAL cryptographic review. Source-reference lineage validation is now merged in PR #170. Recurring scheduling remains disabled.
- No RiskScorer, TemporalAssetGraph, anomaly, ranking/scoring, or evidence-correlation algorithms changed. Scope enforcement, lease/fencing, immutable evidence, and timeout semantics remain required.
- Next action: broaden P1 end-to-end/report and reference-dataset scenarios, then complete the independent WAL cryptographic review; do not activate recurring scheduling or change protected algorithms without explicit approval.


### 2026-12-17 — source evidence lineage merged (PR #170)

- PR #170 merged into `master` as `7ccb1bbbd4770c6e40e9ec4a03c5305fc413a562`. Final PR head: `c3d26660aa7b091f068530a17f226fd9c321a44c`; branch: `fix/verification-source-evidence-lineage`.
- Exact-head CI passed all six workflows: Build Pipeline run 847 (`50135577964`), Coverage run 503 (`50135577894`), Lint run 767 (`50135577775`), Security run 515 (`50135577898`), Docker run 595 (`50135577841`), and SQLite Persistence Baseline run 224 (`50135577940`). Coverage reported 1,450 passed tests. Linux and Windows full test suites, strict Mypy, native-wheel builds, Polyglot build/core checks, smoke tests, Linux reliability benchmark, Ruff, CodeQL, Trivy, Docker, and SQLite persistence baseline passed. Optional release publishing/signing and platform-conditional steps were skipped, not executed.
- No submitted PR reviews or inline review threads were present at merge time.
- Added `engine/verification_lineage.py`: requested source IDs are resolved across the parent baseline and staged candidate snapshots. Each evidence ID is recomputed from its source, observation timestamp, reference, and attributes using the existing `Evidence.evidence_id` contract. Malformed, forged, duplicate, or missing IDs fail closed.
- Parent orchestration validates source references before child-task enqueue. The one-shot child executor repeats validation after loading the parent baseline and staged candidate and before network collection. Parent summary generation revalidates the stored source references against the same snapshot pair.
- Child observations persist compact source-evidence lineage: evidence ID, source, timestamp, reference, and the exact graph occurrences (monitoring ID, sequence, asset IDs, relationship IDs). The observation digest binds these references.
- This is provenance validation only. It does not infer source independence from labels, compare observations, adjudicate conflicts, or promote child outcomes; child results remain `UNRESOLVED`.
- No RiskScorer, TemporalAssetGraph, anomaly, ranking/scoring, or evidence-correlation algorithm changed. Scope enforcement, lease/fencing, immutable evidence, and DNS timeout semantics remain unchanged. Recurring scheduling remains disabled.
- Next action: broaden reference-dataset scenarios, then complete the independent WAL cryptographic review. PR #171 added one monitoring-to-campaign-report integration scenario. Deployment CPU/RSS controls, per-host request-rate budgets, and credential lifecycle remain open.


### 2026-12-17 — monitoring-to-campaign risk-report integration (PR #171) merged

- PR #171 merged into `master` as `7903ebee83e737dfff83b42caf302b1ace453598`. Exact PR head: `f2aa6a255170a90773fa9ba45d92062cd8b573b0`; branch: `test/monitoring-to-campaign-report-e2e`.
- All five exact-head workflows passed: Build Pipeline run 852 (`50137422121`), Coverage run 508 (`50137422240`), Lint run 772 (`50137422511`), Security run 520 (`50137422135`), and Docker run 600 (`50137422352`). Coverage reported 1,450 passed tests. Linux/Windows full suites, strict Mypy, native wheels, Polyglot core tests, Linux performance/reliability benchmark, smoke tests, Ruff, CodeQL, Trivy, and Docker passed. Optional release publishing and platform-conditional steps were skipped.
- Extended the offline parent-owned monitoring integration test through `build_campaign_risk_report()`: baseline, parent, and child observations are assembled into a campaign report; the test checks service-state flapping, evidence-correlation retention, anomaly-linked risk rationale, and JSON serialization.
- The monitoring verification summary remains `UNRESOLVED`; report assembly does not adjudicate child observations or promote their status.
- This is test-only coverage. No production code, RiskScorer, TemporalAssetGraph, anomaly, ranking/scoring, or evidence-correlation algorithm changed. No recurring scheduler or live network execution was enabled.
- Next: expand reference-dataset and failure/recovery scenarios, then complete the independent WAL cryptographic review. Deployment CPU/RSS limits, per-host request-rate budgets, and credential lifecycle remain open.


### 2026-12-17 — WAL cryptographic/recovery static review completed

- Added `docs/WAL-CRYPTOGRAPHIC-REVIEW.md` on branch `audit/wal-cryptographic-review`.
- Static review covered `core/wal.py` and `tests/test_wal.py`; no WAL code or on-disk format was changed.
- High-severity findings: replay silently skips authentication failures and can treat a wrong key as an empty log; truncated/corrupt tails are not repaired or quarantined before append; transaction batches have no durable commit marker; key-file creation is not securely/durably provisioned across POSIX and Windows; and there is no cross-process writer lock.
- Medium findings: write path does not enforce the replay size limit; custom HMAC-counter/XOR encryption should be migrated to a standard AEAD; KDF parameters and key rotation metadata are not self-describing.
- Test gaps include a wrong-key test that opens a different path, a tautological assertion, no partial-header/torn-tail/transaction-crash/concurrent-writer tests, and no Windows DACL validation.
- The report contains line-level code references, severity, impact, test gaps, and a staged remediation/migration plan. This is static inspection only; no cryptanalysis, Windows ACL experiment, crash injection, or concurrency stress test was run.
- Production gate: do not enable recurring monitoring or treat the WAL as production-ready until fail-closed integrity handling, torn-tail/transaction recovery, key durability/ACLs, and cross-process serialization are addressed. A versioned standard-AEAD format and offline v1/v2/v3 migration tool are required before changing the existing on-disk format.
- Next: implement immediate fail-closed hardening and recovery tests in a separate code PR; keep format migration separate and versioned. No RiskScorer, TemporalAssetGraph, anomaly, ranking/scoring, or evidence-correlation algorithm changed.



### 2026-12-17 — WAL fail-closed integrity hardening (PR #173 merged)

- PR #173 merged into `master` as
  `4bf5cff9e34a60b7d4e9ff949a02cdb7c1a8af5b`; exact tested head:
  `3e312d666d20aa31c14b5c62f12dc6108095987d`.
- The merged change introduces `WALIntegrityError` and fails closed for
  authentication failures, malformed/partial v3 headers, truncated frame
  headers/payloads, invalid frame lengths, and authenticated invalid payloads.
- Append and commit validate the existing WAL before extending it; writes
  enforce the 64 MiB replay frame ceiling. Regression tests cover wrong-key
  validation on the same file, tampered records, truncated tails, partial v3
  headers, and oversized writes. The tautological `or True` assertion was
  removed.
- No existing v1/v2/v3 layout was changed; damaged tails are preserved and
  rejected, not automatically truncated or repaired. No protected analysis
  algorithms changed; recurring monitoring remains disabled.
- Remaining production gates: durable transaction commit/recovery semantics,
  cross-process writer serialization and LSN allocation, robust key-file
  creation and Windows DACL verification, and versioned standard-AEAD
  migration. Do not claim production readiness until these are addressed.
- Next implementation step: design and test transaction framing/recovery
  semantics before modifying the WAL write path. A committed transaction must
  be replayed in full or not exposed; an incomplete transaction must never
  leak partial operations. Add crash-injection tests at every frame boundary.
  Then add a cross-platform process lock around the complete
  validate/allocate/write critical section, with concurrent-process tests.
  Keep the AEAD format migration separate and versioned.


### 2026-12-17 — WAL fail-closed hardening merged; transaction atomicity in review

- PR #173 merged into `master` as
  `4bf5cff9e34a60b7d4e9ff949a02cdb7c1a8af5b`. Exact head:
  `3e312d666d20aa31c14b5c62f12dc6108095987d`.
- All five exact-head workflows passed: Build Pipeline run 862
  (`50143169409`), Coverage run 518 (`50143169426`), Security run 530
  (`50143169413`), Lint run 782 (`50143169394`), and Docker run 610
  (`50143169592`). No PR reviews or inline review threads were present.
- PR #173 added fail-closed WAL replay and append behavior for authentication
  failures, malformed/partial v3 headers, truncated frames, invalid payloads,
  and oversized writes. Damaged tails are preserved, not truncated. Wrong-key
  and tautological tests were corrected. No v1/v2/v3 frame layout or
  cryptographic construction changed.
- PR #176 (branch `fix/wal-transaction-commit-markers`) adds transaction
  begin/record/commit envelopes inside the existing encrypted frame payload.
  Commit writes and fsyncs begin+data first, then writes and fsyncs a separate
  commit marker. Replay exposes transaction records only after a matching
  commit marker; a complete but unterminated transaction is hidden and marks
  the log incomplete. New begin/append/commit calls refuse to extend such a
  log, preserving the incomplete bytes for operator recovery.
- Existing unframed v1/v2/v3 records remain readable as already-committed
  records. The binary frame/header layout is unchanged and no automatic
  migration or rewrite occurs. A downgrade to older application code is not
  guaranteed to hide the new transaction envelopes; do not roll back the
  application version after writing new-format transaction payloads without
  an explicit compatibility plan.
- PR #176 tests simulate failure between data fsync and commit-marker fsync,
  verify uncommitted operations are not returned, verify append is blocked
  afterward, and verify marker records are hidden from the public replay API.
  The daemon now catches `begin()` failures inside its cycle guard, so a
  fail-closed WAL error is logged as a failed cycle rather than escaping and
  terminating the daemon loop; a regression test covers this boundary.
- PR #176 merged into `master` as `33e017f2743aea9dc66492505879d0c7aedaeb29`.
  Its exact tested head passed Build Pipeline, Coverage, Lint, Security, and
  Docker; Windows and Ubuntu build/test jobs completed successfully.
- Cross-process writer locking and LSN allocation are intentionally not yet
  addressed in PR #176; separate instances/processes can still race. Key-file
  durability/Windows DACL validation, torn-tail recovery, and versioned AEAD
  migration remain open production gates. No protected analysis algorithm or
  recurring monitoring behavior changed.

### 2026-12-17 — WAL transaction atomicity merged (PR #176)

- PR #176 merged into `master` as `33e017f2743aea9dc66492505879d0c7aedaeb29` from exact head `bd2ae5a44e5911b3530897d3da8550003fd27c8c`.
- All five required exact-head workflows passed: Build Pipeline run 873 (`50171808784`), Coverage run 529 (`50171808470`), Security run 541 (`50171809130`), Lint run 793 (`50171809312`), and Docker run 621 (`50171808440`). Windows and Ubuntu build/test jobs both completed successfully; CodeQL and Trivy reported no new alerts.
- Transaction framing uses authenticated begin/record/commit envelopes within existing encrypted frames. Data frames are fsynced before a separate commit-marker fsync; replay exposes only committed transaction records and refuses writes after an incomplete transaction tail. Legacy unframed v1/v2/v3 records remain readable; no on-disk header migration was performed.
- `AutonomousDaemon.run_mission_cycle()` now catches WAL begin failures inside the guarded cycle; a regression test covers the fail-closed boundary.
- PR #174 was superseded and closed; PR #176 is the merged replacement based on the post-PR-175 master.
- Next: implement cross-process WAL writer locking and LSN serialization around the complete validate/replay/allocate/write sequence, with multi-process contention/crash tests. Keep secure key provisioning/Windows DACL, operator recovery for incomplete tails, and versioned standard-AEAD migration as separate production gates.
- No RiskScorer, TemporalAssetGraph, anomaly, ranking/scoring, or evidence-correlation algorithms changed. Recurring monitoring remains disabled.


### 2026-12-18 — WAL cross-process serialization (PR #177)

- PR #177 branch `fix/wal-cross-process-serialization` adds an advisory lock file adjacent to each WAL. POSIX uses `fcntl.flock`; Windows uses `msvcrt.locking`.
- A transaction holds the lock from `begin()` through `commit()` or `rollback()`, covering replay/validation, LSN allocation, data fsync, and commit-marker fsync. Standalone appends and startup LSN replay also take the same lock. The lock is released by the OS if a process exits unexpectedly.
- Added a spawn-based four-process contention test (32 transactions) asserting all records survive and LSNs are exactly unique and contiguous.
- This remains under CI/review; do not claim cross-platform runtime validation until Windows and POSIX jobs pass on the exact PR head. Advisory locks coordinate cooperating HELIOS processes only; they do not protect against external tools that ignore the lock file.
- Remaining production gates: key-file durability and Windows DACL verification, operator recovery of incomplete transaction tails, and a separately versioned standard-AEAD migration. No analysis/scoring algorithms or recurring monitoring behavior changed.



### 2026-12-18 — PR #177 CI diagnosis and typing/format repair

- PR #177 exact initial head `596bed598adbb8765181778c7f6e37db9ca269fe` completed its first CI pass with Coverage, Docker, Security, CodeQL, Trivy, dependency review, native wheels, and Go/Rust/C checks successful.
- The blocking failures were limited to:
  - strict mypy on both Ubuntu and Windows: optional file-handle inference plus platform-specific `fcntl`/`msvcrt` symbols were not recognized by the cross-platform type checker;
  - Ruff format: import spacing in `core/wal.py` and a long assertion message in `tests/test_wal.py`.
- Corrected the lock handle typing and used dynamically retrieved platform lock functions/constants so strict typing does not assume either OS module exists on the other platform. Applied the two formatting corrections.
- Fix commits: `87cf0549649b8a368e4a45726b25e6c035936897` (`core/wal.py`) and `8a0f2fb5757d5b6b2d2a941e7f8b7c660eb5925a` (`tests/test_wal.py`).
- The PR head is now `8a0f2fb5757d5b6b2d2a941e7f8b7c660eb5925a`. New CI for this exact head has not yet been observed at this checkpoint; do not treat the earlier run as validation of these fixes.
- PR #177 remains draft/open and unmerged. Do not merge until fresh Ubuntu and Windows build-and-test, strict mypy, Ruff format, Coverage, Security, and Docker checks pass on the exact final head.
- The change remains limited to WAL writer serialization, typing, formatting, and regression tests. No scoring, graph, anomaly, ranking, or evidence-correlation algorithms changed; recurring monitoring remains disabled.
- Next action: poll GitHub Actions for the exact head above. If the workflow does not trigger, inspect the workflow trigger/base configuration before taking a minimal documented action to re-run validation. After green CI, review the final diff and record any remaining WAL production gates; key-file provisioning/Windows DACL, operator recovery of torn tails, and versioned AEAD migration remain unresolved.


- Follow-up review found that v3 header inspection occurred just before the startup replay lock. PR #177 now also serializes `_load_v3_header()` with the same per-WAL lock (commit `f8b439e81ee82809c7f075adc1a647d96370656a`), preventing a cooperating writer from exposing a partially written new header to a concurrent constructor.
- This is a separate new head from the earlier CI run; all checks must be observed again on the final head. Key-file creation/provisioning and Windows ACL hardening remain explicit follow-up gates.


### 2026-12-18 — final lint follow-up

- The first full CI attempt on the documentation-synchronized head confirmed the strict-mypy repair but Ruff then flagged the dynamic platform-symbol lookup as Bandit/Ruff B009 because the attribute names were literal constants.
- Reworked the lookup to use named variables for the platform function and lock-mode attributes (commit `b8cd17cdceae138fd5d4700d91517f33414e3396`). This retains cross-platform mypy compatibility without disabling the lint rule.
- Current expected validation head is the code commit above; a final handoff-only commit follows and will require fresh checks on that final PR head. PR #177 remains draft and unmerged pending all required checks.


- CI runs for intermediate heads were cancelled by subsequent pushes before completion. The next commit is intentionally a minimal code-comment-only synchronization commit so the complete validation matrix can run on the final PR head; do not push further commits while that matrix is running. The code under test is the WAL startup-header and cross-platform lock implementation described above.


### 2026-12-18 — PR #177 exact-head validation completed

- Final implementation head `5fd7956c179f883b125793bfdb317298fb871602` passed the complete CI matrix: Build Pipeline, Coverage, Lint, Security, and Docker.
- Build Pipeline passed on both `ubuntu-24.04` and `windows-latest`, including native-wheel builds. Lint passed Python Ruff/format, C cppcheck/clang-tidy, Go formatting/lint, and Rust Clippy/format. Coverage passed; Security passed Trivy, CodeQL for Python and Go, and Dependency Review; Docker build and smoke-test passed.
- The Windows lock-byte initialization issue was fixed by avoiding reads/writes of the locked byte before acquiring the OS byte-range lock. The final Ruff formatting issue was corrected. These fixes are included in the validated head above.
- The multi-process regression test uses Windows-compatible spawn, four writers, and 32 transactions, asserting all records survive and LSNs are contiguous and unique. The exact-head Windows and Linux CI jobs passed.
- PR #177 is now eligible for merge from a CI perspective. Advisory locking only coordinates cooperating HELIOS processes. This does not close the separate production gates for secure key-file provisioning and Windows DACL verification, operator recovery of torn/incomplete tails, or versioned standard-AEAD migration.
- WAL on-disk framing/encryption format was not migrated. No RiskScorer, TemporalAssetGraph, anomaly, ranking/scoring, or evidence-correlation algorithms changed. Recurring monitoring remains disabled.


### 2026-12-18 — PR #177 merged and post-merge CI verified

- PR #177 (cross-process WAL writer serialization) merged to `master` as merge commit `0d691524a4f73ed9389a86cd8e81b97d318c34e4`.
- The exact PR head `9be8a0883fc3df8948171a18fdbbd4fb5d2794ac` passed all five required PR workflows before merge.
- Post-merge CI on the merge commit also completed successfully: Build Pipeline run 892 (`50386067814`), Coverage run 548 (`50386067615`), Security run 560 (`50386067634`), Lint run 812 (`50386067630`), and Docker run 640 (`50386067781`). The Linux build included Go race detection and C ASan/UBSan; the Windows build and both native-wheel jobs passed. Optional signing, Linux benchmark-independent skipped jobs, and platform-specific optional steps remain skipped where configured; do not describe skipped steps as passed.
- PR #177 adds an adjacent advisory lock file, using POSIX `flock` and Windows `msvcrt.locking`, held across transaction validation/LSN allocation/write/commit and used by standalone append and startup replay. The spawn-based contention test covers four processes and 32 transactions with unique contiguous LSNs.
- Advisory locks coordinate cooperating HELIOS processes only. This merge does not complete key-file durability or Windows DACL verification, operator recovery of incomplete transaction tails, or versioned standard-AEAD migration. The custom v3 construction remains non-standard and requires a separately reviewed, versioned migration; no on-disk format change was made here.
- No RiskScorer, TemporalAssetGraph, anomaly, ranking/scoring, or evidence-correlation algorithm changed. Recurring monitoring remains disabled.
- Next: address key provisioning as a separately scoped security change. First define and test atomic key creation, file and parent-directory durability, POSIX permission verification, and an explicit Windows DACL enforcement/verification strategy. Do not silently weaken behavior when ACL verification fails. Keep torn-tail operator recovery and versioned AEAD migration separate.


### 2026-12-18 — performance investigations closed; next WAL gate tracked

- Closed Issue #138 as completed after the SQLite work delivered by merged PRs #139, #140, #142, #143, and #144. The measured read/write/index-size trade-off is preserved; no further SQLite index or durability tuning is justified without a new representative workload.
- Closed Issue #145 as completed after merged PR #147. Its exact head `57456a348da0c28a87bccccc8d1d3def0e4eca6b` passed seven workflows: Build Pipeline, Coverage, Lint, Security, Docker, SQLite Persistence Baseline, and the dedicated temporal reconciliation profile. The growing-workload reconciliation reduction at 500 cycles was 79.7%; stable-workload overhead remains explicitly documented.
- Created Issue #178 to track atomic/durable WAL key provisioning and verified platform ACLs. Scope is deliberately limited to key-file creation, durability, concurrency, and POSIX/Windows permission verification; no WAL frame/crypto format change, AEAD migration, torn-tail recovery, or protected algorithm change is included.
- Current open issues to preserve: #178 (WAL key provisioning), #111 (scope-bound monitoring design; recurring scheduler remains disabled), #65 (external Codex Security scan repeatedly failed with HTTP 402 / insufficient credits, so findings are unavailable), and #58 (pending contributor relicensing confirmation). Do not close #58 or claim #65 is a successful security scan without new evidence.
- The documentation synchronization commits `0807c14910f46e8da7e6df8113b1d7235370dd0` and `c88c5795661541d99a8a5df4ae779dfe23162d99` record PR #177 merge and the completed performance work. Their push-triggered CI is a separate validation cycle and must be checked before claiming documentation-head CI is green.
- Next implementation task: Issue #178. Begin with a design/test pass for race-safe key provisioning and platform ACL verification. Keep Windows DACL enforcement fail-closed; do not substitute `os.chmod` for DACL verification. No recurring monitoring or algorithm work is authorized by this checkpoint.


### 2026-12-18 — WAL key provisioning implementation opened for CI (#179)

- Issue #178 is being implemented in PR #179: https://github.com/Ismail-Benali/HELIOS-NET/pull/179.
- Current branch: `security/wal-atomic-key-provisioning`. The implementation acquires the existing process lock before key resolution; creates the adjacent key exclusively; applies POSIX mode 0600 or a protected Windows owner+SYSTEM DACL before writing bytes; handles short writes; fsyncs the key and POSIX parent directory where supported; verifies existing key ownership/permissions; rejects links/reparse points; atomically replaces a malformed key only when the WAL is empty; refuses replacement when the WAL contains bytes; and removes only the created file identity on failed initialization.
- Added `docs/WAL-KEY-SECURITY.md` for key source precedence, threat model, backup/restore, key-loss handling, and explicit platform guarantees. Added tests for short writes, write/fsync failure cleanup, POSIX permission repair, symlink rejection, empty/non-empty WAL key recovery, concurrent process initialization, and Windows DACL verification. Windows-only branches are conditionally exercised on Windows CI without skip markers that would break the Linux coverage gate.
- PR #179 was merged to `master` as `f8f0e9b86c305f58d2d41a5474ba38f3f89d4986`; Issue #178 was closed as completed. Exact PR-head validation on `454b2afb3493566c1475c976cfdbbe5cb193e671` passed all five required workflows: Build Pipeline, Coverage, Security, Lint, and Docker. The post-merge runs on the merge commit also all passed: Build Pipeline run `50393448864`, Security `50393448808`, Coverage `50393448894`, Docker `50393448896`, and Lint `50393448936`. Windows and Linux build/test jobs completed successfully; Windows exercised the native DACL integration and CMD launcher smoke tests.
- The WAL v1/v2/v3 bytes, custom encryption construction, replay semantics, and transaction envelope remain unchanged. No AEAD migration or torn-tail recovery was attempted. No protected analysis algorithms changed. Recurring monitoring remains disabled.
- Remaining independent WAL gates: external cryptographic review and a separately versioned standard-AEAD migration; operator recovery for incomplete/torn transaction tails. Neither is covered by PR #179 or by CI success.


### 2026-12-18 — PR #180 merged; shared monitoring host-rate gate in PR #181

- PR #180 reconciled stale monitoring execution documentation with merged PRs #165, #170, and #171. It merged as `2f38085bdc495c9748b468baaafe91e65f303ba9` after every exact-head check passed, including Linux/Windows build and test, native wheels, Python/C/Go/Rust lint, Coverage, Security, and Docker.
- PR #181 (`feat/monitoring-global-host-rate-limit`) adds SQLite schema v5 tables `host_request_slots` and `host_request_clock`. A transactional reservation API allocates unique 100 ms slots per normalized hostname and destination IP, shared by all monitoring workers using the same database. DNS resolution and HTTP probes (including redirects) pass through the gate; each reservation is bounded by the active collection deadline and rechecks parent/child lease ownership around waiting.
- Host keys are normalized (IDNA hostnames and canonical IPs); malformed host keys, invalid intervals, and a fixed 100,000-host slot-table ceiling fail closed. Rate spacing uses the OS monotonic clock, not wall time; an OS reboot resets the monotonic epoch and atomically clears stale slots because no pre-reboot request can remain in flight. Existing schema v0–v4 databases migrate by creating the two new tables; existing monitoring records are retained.
- Added offline tests for concurrent store instances, hostname/IP normalization, monotonic-epoch reset, invalid input, schema migration, collector DNS/probe boundaries, and worker integration. Documentation now states the limiter only coordinates workers sharing one SQLite ledger; standalone collector calls and separate databases do not share the limit.
- PR #181 merged to `master` as `0fbcbd8dd7b9db67b85ee2484c1b67b437f18201` from exact head `90494ece0f40706232837628d8f81a5c6f295ef0`. Every exact-head check passed: Linux/Windows build and pytest (1,475 passed on each platform), native wheels on both platforms, strict Mypy, Ruff, C/Go/Rust checks, Coverage, CodeQL, Trivy, dependency review, Docker, and SQLite benchmarks. Post-merge validation passed on master commit `b3d0e8dd207a0159678b5bfa1f0f07d0b2a3413e`: Build Pipeline, Lint, Coverage, Security, and Docker all succeeded.
- Still open: deployment CPU/RSS governance, credential lifecycle/expiry policy (credentialed monitoring is not supported), cross-database/fleet-wide rate governance, partial-failure/clock-skew operational policy, production retention/archival procedures, and independent WAL cryptographic review plus operator recovery of incomplete tails. Recurring scheduling remains disabled. No protected algorithms or WAL format/crypto changed.


### 2026-12-18 — bounded monitoring retry scheduling (PR #190)
- PR #190 merged to `master` as `9bcdae1f808baf9984ae7398195bd9b21d0aeee3`; exact PR head was `f16b9f009cb46943606e9956a9b9ca5a6a1f618a`.
- Exact-head required workflows all completed successfully: Lint (`50410156470`), SQLite Persistence Baseline (`50410156491`), Docker (`50410156433`), Security (`50410156503`), Coverage (`50410156518`), and HELIOS-NET CI/CD Build Pipeline (`50410156442`).
- Added explicit `TransientMonitoringError`, capped exponential backoff with injectable jitter, durable `available_at` scheduling with additive SQLite migration, lease/fencing-protected retry deferral, and attempt/elapsed-time exhaustion handling.
- Retry is intentionally restricted to pre-discovery failures (`completed_steps` empty or preflight-only) and only when no immutable candidate is staged. Other failures remain terminal; partial collection remains non-actionable. The worker remains one-shot; no scheduler was enabled.
- PR #183 inline-credential rejection is already merged; update the monitoring stability contract delivery order accordingly.
- Issue #187 remains open: wall-clock watermark/skew policy, monotonic elapsed-time semantics across process/reboot, broader partial-failure classification, and crash/lease-reclaim fault tests are not completed by PR #190.
- Issue #186 (hard CPU/RSS limits), #185 (distributed fleet rate governance), and #188 (archive/restore and non-destructive WAL recovery) remain open.
- WAL on-disk format and cryptographic construction were not changed. Protected scoring, graph, anomaly, ranking, and evidence-correlation algorithms were not changed. Recurring monitoring remains disabled.
- Post-merge push workflows were not returned by the commit-workflow query at this checkpoint; do not claim post-merge CI passed. Exact PR-head required workflows are green.
- Next action: continue Issue #187's clock, partial-failure, and crash/reclaim contracts in a separate focused PR; then proceed to #186, #185, and #188 with exact-head CI gates.


## 2026-12-22 — Issue #187 completed: boot-epoch lease fencing merged; dependencies bumped

- PR #191 (`feat(monitoring): add OS boot-epoch clock foundation`) merged as squash commit `b234830029320ebd84bd70535e8de34304843994` from exact head `f18cd713bf674bd69531654af42b4f0c49833767` (branch `fix/monitoring-boot-clock-foundation`). It adds the OS boot-epoch identifier (Linux `/proc/sys/kernel/random/boot_id`, Windows `NtQuerySystemInformation`, fail-closed elsewhere) and the validated monotonic clock accessor; its initially stuck CI was repaired and all required workflows passed on the exact head before merge.
- PR #196 (`feat(monitoring): fence SQLite leases by OS boot epoch`) merged as squash commit `4fc7ee64617a1735339ac17bdda23de78b0b26e8` from exact head `f5f48a28812cb0024425a98bda2d882639ed4890` (branch `feat/monitoring-boot-epoch-leases`). It closes Issue #187 (closed as completed, referenced by the merge). Exact-head CI: all 20 checks green, including `build-and-test` on `ubuntu-24.04` and `windows-latest`, both native-wheel jobs, Python Ruff/format, Coverage, CodeQL (Python/Go), Trivy, Docker smoke, and the SQLite persistence baseline (Build Pipeline run `50955617029`).
- Integrated schema v6: `monitoring_boot_epoch` singleton table; `boot_id` columns on `monitoring_leases` and `monitoring_runs`; populated v5 ledgers migrate on first `register_boot_epoch()`. Fenced acquire/renew/release/`commit_cycle()` verify owner, token, and boot epoch together. Backward wall-clock jumps beyond `wall_clock_backward_tolerance` (0-60 s, default strict zero) fail closed; tolerated jumps clamp to the watermark without extending lease lifetime; forward jumps are accepted as-is. Changed-epoch registration performs transactional reboot recovery: earlier-boot leases deleted (audit `scheduler_lease_boot_reset`), interrupted runs requeued with staged candidates preserved (audit `monitoring_run_boot_recovered`), stale global host request slots cleared; re-registration of the same epoch is an idempotent no-op.
- New tests: `tests/test_monitoring_boot_epoch.py` (9 tests: idempotent registration, epoch-change reset, staged-candidate survival across a simulated reboot with idempotent commit replay, foreign-boot fail-closed boundaries, clock-skew tolerance semantics, populated v5-to-v6 migration, host-slot clearing, worker registration order) plus schema-v6 assertions in `tests/test_monitoring_store_migrations.py`. Local suite before push: 1394 passed, 125 native-core skips; `ruff check .` and `ruff format --check .` clean.
- Dependency bumps merged by squash after green exact-PR-head checks: #192 mypy 2.4.1→2.5.0 (`777f3611149a92fbace6683f59a19f2d70b7f5b9`), #193 ruff 0.17.7→0.17.8 (`4418307193952dc62109804a5a68dfa5e8d4ffd5`), #195 pytest-asyncio 1.3.0→1.5.0 (`8753c43d477cb215407a6c27ad7b2e9b95ba70fe`), #194 pyyaml 6.0.4→6.0.5 (`2c40ae44c5190793687365e59fff947f290f465e`). #194 initially reported a merge conflict in `requirements-dev.txt` after the interleaved merges; dependabot rebased the branch and resolved it autonomously before the merge was retried successfully.
- After these merges there were zero open pull requests; the master tip at this checkpoint is `2c40ae44c5190793687365e59fff947f290f465e`. Post-merge master workflow runs for the 2026-12-22 merges were not separately verified at this checkpoint; do not claim them green without checking.
- This documentation-synchronization pass (P0 documentation truth) corrects the two staleness findings from the engineering review: `docs/CONTINUOUS-MONITORING.md` no longer describes the `discovery` lifecycle step as "reserved for a future runner integration" (the operator-invoked one-shot worker executes `engine.monitoring_collector.collect_authorized_assets()` under that step) and now records the boot-epoch fencing, clock-skew tolerance, and reboot-recovery semantics; this handoff's checkpoint date is corrected to the actual merge date and this dated section records the 2026-12-22 merges with exact evidence.
- No protected RiskScorer, TemporalAssetGraph, anomaly, ranking/scoring, or evidence-correlation algorithm changed. No recurring scheduler or network execution was enabled. WAL on-disk format and cryptographic construction remain unchanged.
- Open gates preserved: Issue #186 (deployment CPU/RSS limits), Issue #185 (fleet-wide rate governance), Issue #188 (archive/restore and non-destructive WAL recovery), the external WAL cryptographic review, and the scheduler trigger policy. Issues #58 and #65 remain open per the 2026-12-18 entry.
- Next action: run this documentation PR through exact-head CI and merge when all required workflows are green; then continue with Issue #186, #185, and #188 in that order with exact-head CI gates.


## 2026-12-24 — Issue #186 closed by PR #199; Issue #188 delivered by PR #200 (merge pending)

- PR #199 (`feat/worker-runtime-budgets`) was merged into `master` as squash commit `9a8243ce55fe3a802a887f017dfd3625b939295c` on 2026-12-23 and closed Issue #186. It adds `engine/worker_budgets.py` (strict `WorkerBudgets` configuration, cgroup v1/v2 and Windows Job Object capability detection, fail-closed startup validation with an explicit non-production override, hard-limited process spawning, a bounded worker admission gate with queue backpressure, cancellation tokens, and in-process telemetry reported as measurements) and wires cancellation into both one-shot workers so no DNS/probe callback runs after cancellation while claimed runs, staged candidates, and claimed child tasks stay lease-fenced and recoverable. This entry records that merge because the previous handoff update had not yet recorded it.
- PR #200 (`feat/monitoring-archive-recovery`) delivers Issue #188 from master `9a8243ce`:
  - `engine/monitoring_archive.py`: `check_quiesce()`/`wait_for_quiesce()` (active lease and queued/running run blockers, bounded injectable-clock wait, expired leases count as drained, non-ledger databases fail closed); `create_consistent_backup()` (SQLite online backup API only — never an ad-hoc file copy; existing destinations refused; failed copies removed); `verify_archive()` (integrity_check, foreign_key_check, schema version, per-table row counts, checkpoint continuity, optional reference comparison so row loss or checkpoint regression cannot pass); `archive_ledger()` (quiesce + backup + reference verification in one operator procedure); `restore_archive()` (restore-to-new-directory, verified against the backup before it is reported). The module contains no deletion path at all; retention is an operator decision.
  - `core/wal_recovery.py`: `diagnose_wal()` (read-only frame walk classifying torn frame headers, invalid frame lengths, torn payloads, authentication failures, invalid payloads, envelope violations, and incomplete transaction tails; reports the durable committed prefix offset and a source digest; never modifies the source, key file, or lock file; never mints keys; structural-only diagnosis without a key); `recover_wal_copy()` (separate operator-approved action with `operator_approval=True` required; writes a recovered copy of the durable committed prefix; copies an existing key file verbatim; verifies the copy replays exactly the diagnosed committed records; records the discarded byte range and reason in a sidecar report; the source is never truncated, rewritten, or re-keyed; failed copies are cleaned up).
  - `docs/OPERATIONS-ARCHIVE-RECOVERY.md`: the runbook with commands, expected outputs, stop conditions, retention policy, fault playbooks (disk-full / process kill / power loss), the WAL damage-class table, and explicit data-loss warnings.
  - `tests/test_monitoring_archive.py` and `tests/test_wal_recovery.py`: no skips, platform-neutral. Coverage includes process kill mid-transaction and mid-write (spawn children, `os._exit`), interrupted commit markers, power-loss truncation, torn payloads, tampered ciphertext, disk-full cleanup, backup during uncommitted writes, hot-journal rollback after a killed writer, reference row-loss and checkpoint-regression detection, restore verification, and overwrite refusal at every destination.
- Documentation synchronized in the same PR: `ROADMAP.md` P2 WAL row and a dated Issue #188 checkpoint section; `docs/MONITORING_STABILITY_CONTRACTS.md` section 4 status and delivery order; this handoff entry.
- Validation status at this checkpoint: PR #200 exact-head CI is pending on head `33f7c56caefa7607ee5c01e7ec1db13736bc4309` (code and tests complete, documentation just pushed). Do not merge until all required workflows pass on the exact final head. No local test execution is claimed; exact-head CI is the merge gate.
- The WAL on-disk format and cryptographic construction are unchanged; the versioned standard-AEAD migration and the independent cryptographic review remain separate gates. `core/wal.py` replay remains the authoritative reader.
- No protected algorithm changed; no scheduler or recurring monitoring is enabled.
- Next action: poll PR #200 exact-head CI to green, squash-merge with expectedHeadSha verification, then proceed to Issue #185 (distributed fleet-wide request governance without weakening delegation boundaries or silently falling back to a local limiter), per the adopted 2026-12-22 risk-closure order.

## 2026-12-24 — PR #200 pre-merge review hardening (artifact ownership, content verification, test/CI repair)

- An operator review of PR #200 identified three real defects in `core/wal_recovery.py` before merge: (1) `_remove_recovery_artifacts()` unconditionally unlinked the destination and its `.key` / `.lock` / `.recovery.json` siblings, so a failed run could delete files that pre-dated it (only the destination itself was pre-checked); (2) the sidecar report was written with `open("x")` *outside* the error-handling block, so a pre-existing sidecar aborted the run after the recovered WAL and key copy were already written, leaving partial artifacts; (3) final verification compared only the replayed record *count* and never re-verified the source digest after the copy.
- Repairs applied on `feat/monitoring-archive-recovery`:
  - `recover_wal_copy()` now refuses to start unless the destination **and all of its sibling artifacts** are absent (`refusing to overwrite existing artifact`), tracks every path it creates (recovered copy, key copy, lock file created by the replay attempt, sidecar), and failure cleanup removes only those files. The sidecar write moved inside the guarded block.
  - Verification is now content-level: the frame walk was refactored into a shared `_scan_wal()` that collects the committed records themselves, and the recovered copy must replay them with matching per-record canonical digests — not just the count. The source digest is re-verified after the copy (`source WAL changed during recovery` fails closed on concurrent writers).
  - `check_quiesce()` no longer breaks on ledgers that never enqueued a run: `monitoring_runs` is created lazily by `MonitoringRunQueue`, so a missing table counts as zero run blockers; databases without `monitoring_leases` still fail closed as non-ledgers.
- The branch's own tests also had defects that would fail CI: the `_commit` fixture helper wrapped every record in a transaction (3 frames) while the tests assumed single-frame standalone records (6 failures), the torn-tail test compared the source against a snapshot taken *before* the damage was appended, the power-loss test asserted `discarded.length == 1` instead of the discarded frame range, and the original code failed strict mypy (three Optional-narrowing errors) and ruff (UP035 import, formatting). All were repaired; `_decrypt_v3` now mirrors `core/wal.py`'s Optional-key pattern.
- New fault tests (no skips): pre-existing `.key`/`.lock`/sidecar artifacts are refused and preserved byte-for-byte; a failed sidecar write removes every artifact the run created (including the lock file); a same-count/different-content replay is rejected; a source modified during the copy fails closed. WAL-recovery and monitoring-archive suites pass locally (35 tests); ruff check/format and strict mypy pass on the changed files. The remaining local-suite failures are pre-existing sandbox-native (C/Go/Rust) build tests, not covered by this change.
- **Handoff reading note:** earlier dated sections in this file are a chronological history log; they describe repository states that were current when written. The live state is: master tip is the PR #199 squash merge `9a8243ce55fe3a802a887f017dfd3625b939295c` (Issue #186 closed), PR #200 is the only open PR (Issue #188), and `ROADMAP.md` carries the current checkpoint rows. Always verify live GitHub state before acting.
- Adopted operator phase order (recorded 2026-12-24, supersedes the earlier #185-next note): P0 fix and merge PR #200 (this entry); P1 independent WAL encryption review with a security report and a versioned AEAD plan in a separate PR; P2 Issue #185 distributed fleet-wide request governance (two-process tests, two SQLite databases, one shared distributed budget, no silent fallback to a local limiter); P3 end-to-end reliability scenarios; P4 real Linux/Windows deployment tests with resource measurement and recovery. Recurring monitoring stays disabled until these gates pass.
- No protected algorithm changed; no scheduler or recurring monitoring is enabled; WAL on-disk format and cryptographic construction are unchanged.
- Next action: poll PR #200 exact-head CI to green on the new head, squash-merge with expectedHeadSha verification, then start P1 (independent WAL cryptographic review + AEAD migration plan).


## Live engineering checkpoint — 2026-12-24 (distributed governance and Windows CI follow-up)

- master remains at 031496a47a52d08f0bdc1a22c7f6d546a2cd18d3; no PR was merged during this work session.
- PR #201 (fix/monitoring-wall-clock-float-precision) remains open. Its exact-head Linux build/test passed, but the Windows job failed in the unrelated existing tests/test_wal.py::test_multiple_processes_serialize_transactions_and_lsn test: msvcrt.LK_LOCK raised OSError [Errno 36] Resource deadlock avoided during legitimate spawned-process contention. The original sub-ULP clock regression is not the failure in this run.
- PR #203 (handoff synchronization) completed all required workflows successfully and remains unmerged.
- PR #204 (feat/distributed-request-governance) is a draft against master. It contains the backend-neutral provider contract, engine/request_governance.py, SQLite schema v7 idempotency records, optional Redis Lua global+host pacing, Redis process-identity fencing, monitoring/verification worker injection, a Redis service CI workflow, and the two-process/two-distinct-SQLite-ledger integration test. The Redis integration workflow passed on head dd77a158c9687a77b2728bfde7abfe38a68a31a4 (14 passed). The first full build exposed Bandit assertions and then a missing-import Mypy complaint for the optional Redis dependency; both were corrected. Current branch head at this checkpoint: 5149374a69e4d88cd7b3c4cc9b7d251b24702a67; exact-head workflows are rerunning. The migration tests now expect schema v7.
- PR #205 (fix/windows-wal-lock-contention) is a separate draft for the Windows WAL lock regression. It replaces the CRT's fixed-retry LK_LOCK with bounded LK_NBLCK polling using a 40-second monotonic deadline. This preserves the lock file and WAL format. Exact-head CI is pending.
- Redis adapter operating constraints: SQLite remains default and cannot enforce a non-zero global interval; Redis bootstrap is explicit; the namespace marker pins operator epoch plus Redis run_id; restart/promotion and backward coordinator time fail closed. reconcile_namespace(operator_approval=True) updates only the marker after an operator verifies persistence continuity. No strict global cap is claimed across asynchronous Redis failover.
- No recurring scheduler, autonomous collection, scope changes, protected scoring/graph/anomaly/ranking/correlation algorithm changes, WAL format changes, or cryptographic changes were introduced.
- Next action: poll PR #204 exact-head Linux/Windows/Mypy/Ruff/Coverage/Security/Docker/Redis workflows; poll PR #205 Windows multi-process WAL regression; fix only evidence-backed failures. Do not merge PRs or close Issue #185 without explicit approval and successful exact-head validation.


## Live engineering checkpoint — 2026-12-24 (13:46 UTC)

- master is still 031496a47a52d08f0bdc1a22c7f6d546a2cd18d3. No pull request has been merged during this session.
- PR #205 is now ready for review, not merged. Exact head 8fd038bad6894ac9d5795a23325b412c505599cb passed Linux and Windows build/test, native wheels on both platforms, Ruff, Mypy, Security, Coverage, and Docker. The Windows regression test tests/test_wal.py::test_multiple_processes_serialize_transactions_and_lsn passed. The fix replaces the CRT fixed-retry lock with bounded nonblocking polling; WAL bytes and transaction semantics are unchanged.
- PR #201 remains open. Its Windows job previously failed in the unrelated WAL contention test, not in the new sub-ULP clock test. PR #205 is the isolated fix. After PR #205 is merged, rerun PR #201 against the updated master before considering it validated.
- PR #203 completed its exact-head checks and remains unmerged. PR #202 remains a draft design baseline.
- PR #204 remains a draft. Latest head 6220b6dfee866eabe48232b8c59c1560c1f2b369. It implements Issue #185 with a backend protocol, deterministic idempotency, SQLite schema v8, immutable local-ledger policy, optional Redis Lua global+host reservations, atomic Redis namespace+policy bootstrap, operator epoch + Redis run_id fencing, AOF appendfsync=always checks, worker injection, and fail-closed rejection of custom collector bypasses.
- Redis CI uses a real AOF-backed Redis process and tests two workers with separate SQLite files against one shared coordinator. The previous focused run passed the provider contracts except a floating-point assertion in the conservative millisecond-rounding test; that assertion now compares rounded integer milliseconds. The latest exact-head focused Redis and coverage runs are pending.
- SQLite schema v8 migration tests cover v6→v8 and v7→v8. The ledger policy is pinned per SQLite database; a changed host interval/retention fails closed. Redis policy is pinned per namespace; all workers must use the same global interval, host interval, and retention.
- Redis is a single-authoritative-primary option only. It verifies AOF enabled/healthy, appendfsync=always, primary role, process identity, and coordinator time. Async replication/failover is not claimed to preserve a strict global cap. A process restart or promotion fails closed; reconciliation requires explicit operator approval after checking durable state continuity.
- SQLite remains the default local backend and rejects non-zero global budgets. Distributed mode has no silent SQLite fallback. No recurring scheduler, autonomous collection, scope change, or protected scoring/graph/anomaly/ranking/correlation algorithm change was introduced.
- Issue #185 remains open until PR #204 passes exact-head Linux/Windows, Mypy/Ruff, coverage, security, Docker, and focused Redis integration checks. Do not merge PRs or close the issue without explicit approval.


## Final checkpoint update — 2026-12-24

- PR #204 implementation code head before this handoff-only update: f0fae99807660180dea0441ea63806bdda681cbb. The focused Redis workflow passed 18 tests. The full coverage suite passed 1607 tests, including Redis integration with the durable Redis process. Ruff, Security, SQLite persistence baseline, alert-index benchmark, Docker, and the dedicated distributed-governance workflow are green. The main cross-platform Build Pipeline is still pending; do not call PR #204 fully validated until that exact-head workflow finishes.
- Redis runtime validation now also requires maxmemory-policy=noeviction, in addition to AOF enabled/healthy, appendfsync=always, primary role, stable process run_id, and immutable namespace policy. This prevents Redis memory eviction from silently removing active global/host budget keys.
- The namespace policy is atomic and immutable: global interval, per-host interval, and idempotency retention must match across all workers. Redis initialization takes the RequestBudget explicitly. SQLite pins its host-pacing/retention policy per database and fails closed on drift.
- PR #205 is ready for review and all exact-head checks passed on Linux and Windows, including the prior WAL multi-process contention regression. It remains unmerged.
- PR #201 remains open and should be rerun after PR #205 is merged. PR #204 remains a draft and Issue #185 remains open. No pull request was merged during this session.


## Final checkpoint — 2026-12-24 (post-validation)

- PR #204 is ready for review, not merged. Exact implementation head 6e5cbe82ba20eebeaa6adbc4c0bdd9440681c554 passed the complete required workflow set: Linux and Windows build/test, native wheels on both platforms, full coverage (1608 passed), focused Redis/SQLite governance integration, Ruff, Mypy, C/Rust/Go lint, CodeQL, Trivy, dependency review, SQLite persistence baseline, alert-index benchmark, and Docker build/smoke.
- The Build Pipeline passed on both Linux and Windows after the test harness was updated to allow only explicitly marked Redis integration tests to skip when HELIOS_REDIS_URL is absent. The dedicated Redis workflow and coverage workflow set the URL and execute the Redis tests against a real AOF-backed coordinator. Native-core skips remain strict.
- PR #204's Redis runtime gate includes AOF enabled/healthy, appendfsync=always, maxmemory-policy=noeviction, primary role, process run_id, immutable namespace budget policy, and coordinator clock monotonicity. SQLite schema v8 persists idempotency records and a per-ledger immutable pacing policy.
- PR #205 is ready for review and all exact-head Linux/Windows, native-wheel, Ruff, Mypy, Security, Coverage, and Docker checks passed. The Windows multi-process WAL serialization regression test passed with the bounded nonblocking-lock implementation.
- PR #201 remains open. Its earlier Windows run failed in the unrelated WAL contention test; PR #205 isolates and fixes that issue. Rerun PR #201 against master after PR #205 is merged.
- PR #202 remains the design-only draft baseline. PR #203 remains unmerged. Issue #185 remains open until PR #204 is merged.
- No pull request was merged during this session. Do not merge PRs or close Issue #185 without explicit user approval.


## Final correction — 2026-12-24 (after exact-head CI)

- PR #204 current exact head 8f927e86a3402800979889eaaf7fb09b541f0330 passed every workflow: Linux and Windows Build Pipeline, native wheels on both platforms, full coverage (1608 passed), focused Redis governance integration, Ruff/Mypy, C/Rust/Go lint, CodeQL, Trivy, dependency review, SQLite persistence baseline, alert-index benchmark, and Docker. PR #204 is ready for review and remains unmerged.
- PR #201 has since been updated to include both the sub-ULP clock correction and the Windows WAL contention fix. Exact head 8bf7c3cf9407336a348f62e220cd5b48437d15f2 passed all required Linux/Windows, native-wheel, lint, security, coverage, and Docker checks. Its Windows WAL serialization regression test passed.
- PR #205 remains a separate WAL-only PR with all checks green. Its change overlaps the WAL portion now included in PR #201. Avoid merging both versions independently: either merge #205 first and then revalidate #201 against the updated base, or merge #201 and close #205 as superseded. No merge has occurred.
- Issue #185 remains open until PR #204 is merged. No PR was merged during this session; explicit user approval is still required.
