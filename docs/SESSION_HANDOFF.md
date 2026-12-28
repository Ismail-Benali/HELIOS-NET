# HELIOS-NET — Persistent Engineering Handoff

> **Purpose:** This file is the durable source of truth for resuming HELIOS-NET work in any new ChatGPT session. Read it before making repository changes, then verify live GitHub state because PRs, commits, and CI results can change.

**Repository:** https://github.com/Ismail-Benali/HELIOS-NET  
**Last checkpoint:** 2026-12-25  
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

## 3. Current repository state (verified 2026-12-25)

- Master tip: `a609d7782791a50d40315dcf1454e98d9eebb567` — PR #215 documentation handoff update.
- Repository state was rechecked against GitHub on 2026-12-25 before this handoff-refresh PR was opened. The only pre-existing open pull request at that checkpoint was #207, a Draft WAL v4 design/prototype PR. Its head is `10e1cd4ad7ab464176e7564a029424ccb1eb4f0e`; it is not mergeable and is based on stale base `d2f9232b9f691068b007715a2bd6d7888c43b18a`. It must not be merged until synchronized using a real Git merge/rebase, conflict-reviewed, and fully revalidated on its exact new head.
- The five master push workflows on `a609d778` are complete and successful: Build Pipeline (including Ubuntu/Windows tests), Lint, Security, Docker, and Coverage. This validates that master commit only; it does not waive any operational or cryptographic release gate.
- Recently merged:
  - PR #214, recorded by documentation PR #215; master handoff now reflects the post-merge checkpoint.
  - PR #212 and #213: documentation/roadmap reconciliation.
  - PR #211 (`424ba495a9b35125afb98a2368346946d0bd8f0a`): benchmark-harness nonce sequencing correction only.
  - PR #209 (`ef7983dd8d5478255f049974e622e3bff6a63c9b`): isolated WAL v4 compatibility and benchmark workflow groundwork.
  - PR #204 (`bad68e82df8ae14cbc13952db37816d90b5653fb`): optional Redis single-authoritative-primary request governance and two-process/two-ledger integration; asynchronous failover does not guarantee a strict global cap.
  - PR #200: monitoring archive/restore and non-destructive WAL recovery.
  - PR #199: OS-level CPU/RSS hard limits, bounded admission and cancellation wiring.
- Implemented and merged: monitoring boot-epoch fencing and recovery; bounded retry scheduling; archive/restore; verification child queue and lifecycle fencing; request governance; WAL integrity/commit markers/cross-process serialization/key provisioning/recovery; OS-level worker resource limits; typed dual-stack DNS path with bounded transport and TCP fallback.
- Open release dependencies/issues include:
  - #207: WAL v4 design/isolated AEAD adapter — Draft; not approved for production.
  - #208: repeatable representative WAL benchmarks on Linux/Windows, reproducibility report, and independent cryptographic review remain outstanding.
  - #206: WAL v4 specification, compatibility and migration work remains a design/review gate.
  - #111: scope-bound continuous monitoring remains deferred; no recurring scheduler or autonomous collection is enabled.
  - #58: contributor relicensing confirmation is pending.
  - #65: external Codex Security scan was unavailable due to HTTP 402; it is neither a vulnerability finding nor a successful clean scan.
  - Conditional-verification evidence adjudication remains unresolved; conflicting child observations must remain `UNRESOLVED` until a reviewed adjudication design and tests exist.
- WAL v4 remains isolated and non-production. No production writer, nonce allocator, KDF/key lifecycle, final framing/AAD, migration, or activation is approved. Do not modify `core/wal.py` or v1/v2/v3 behavior. AES-GCM-SIV measurements to date are single hosted-runner samples and materially slower than AES-GCM for the measured 1 MiB case; repeatable realistic workload measurements and independent cryptographic review are still required.
- No RiskScorer, Anomaly Engine, TemporalAssetGraph, evidence-correlation, ranking/scoring, or production WAL algorithm changes are authorized by this checkpoint.
- HELIOS-NET remains a research-grade pre-release framework, not production-ready. Green CI on master is necessary but insufficient for a stable release.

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
- The master workflow `.github/workflows/build.yml` accepts pull requests targeting all branches (`branches: [ '**' ]`) while keeping push triggers scoped to `master`. The earlier stacked-PR base-filter defect is resolved on master.
- GitHub evaluates pull-request workflows from the base branch, so verify that the relevant base branch contains the current workflow before relying on checks for any stacked PR.
- Required checks include Python tests, strict mypy, Bandit, Go vet/tests/race/format, Rust Clippy, native C/Rust/Go build and health checks, sanitizers, wheel verification, smoke tests, and Linux/Windows coverage as defined by the workflow.
- The workflow uses `cancel-in-progress: false` to avoid discarding an in-flight cross-platform validation matrix. A queued or benchmark-only run is not a full CI pass.
- OSSF Scorecards and release-image publishing are skipped by workflow conditions on ordinary PR heads; do not describe those skipped steps as executed or failed.

## 5. Agreed work sequence

1. **P0 — documentation truth:** keep this handoff, monitoring contracts, and roadmap synchronized with merged code and exact validation evidence.
2. **P1 — broader end-to-end/report scenarios:** extend the now-integrated authorized-scope → discovery → evidence collection → existing analysis → conditional verification → parent-owned summary path to cover recovery, partial/conflicting observations, report rendering, and reference datasets.
3. **P2 — resource governance:** define global concurrency/request budgets, backpressure, CPU/RSS limits, cancellation, retention, and credential lifecycle before expanding worker counts or enabling recurring collection.
4. **P2 — WAL cryptographic review:** independently assess the custom construction and migration/recovery requirements; do not silently change the on-disk format.
5. **P2 — measured performance and cleanup:** run reproducible load/recovery tests and remove or clearly quarantine stale/unsupported code only after reference and compatibility checks.
6. **Algorithm approval gate:** present measurement-backed proposals and wait for explicit approval before changing RiskScorer, TemporalAssetGraph, anomaly, ranking/scoring, or correlation algorithms.

The operator phase order adopted 2026-12-24 (see the session log) supersedes the ordering above where they differ; both require exact-head CI green before any merge.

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

> **Condensation note (2026-12-24):** the per-session chronological log accumulated since 2026-12-10 — mostly CI-polling checkpoints for the long-merged PR stack #147–#157 — was condensed into the merged-PR record below. The removed text is preserved verbatim in this file's git history. Everything below records only durable facts: merge SHAs, preserved decisions, open gates, and the current phase order.

### Update template for future sessions
Append a dated section recording:
- commits and files changed;
- exact tests/workflows and their status (pass/fail/pending/not run);
- remaining risks or blockers;
- next single action;
- whether Ismail approval is required before any algorithm change.

### Condensed merged-PR record

| PR | Scope (merge commit) |
|---|---|
| #119 | `jsonschema 4.26.0` (`dcceb02a813e2fe707a8c45da829abc4bc1b8177`) |
| #147 | Temporal active-subject index + reconciliation profiling (`6a4b0cfe0ee061eacff31ede7795a70ee5424382`) |
| #148 | One-shot monitoring collector worker (`41f8cc5884c2705138b2b0d10aee2d795ef0ee1c`) |
| #149 | Bounded dual-stack DNS + verification contracts (`d918d8a751ffb2661467ebd53aff8678facef012`) |
| #151 | `ruff 0.17.7` (`2ff381f598705a3597d8a4fdd9d99a77b1cbed92`) |
| #152 | GitHub Actions updates (`ef4fb4a38f6622e75e01905ab0e0ceb68c8f6687`) |
| #156 | Bounded DNS-over-TCP fallback for truncated UDP responses (`84a1a7680d21a686d680b9b8ae5256618cb6d624`) |
| #157 | Independent bounded verification child queue (see git history for the merge SHA) |
| #158 | Documentation state synchronization (`8ea66832e8168c58c1bfc0712f12269aca948878`) |
| #159 | Parent/child verification lifecycle fencing (`ba5f7e85c22ef45791d146542666258a929466a4`) |
| #160 | WAL environment-key minimum length (`e292e45f56d0f428239e6f12f6f1217a765b0b`) |
| #161 | Typed dual-stack DNS in the standard asset runner (`9abf1f1e90be6216d320e3bc499c8c99d5002721`) |
| #163 | One-shot independent verification executor (`f87e8c07831206fa8502f75414723b869b99779b`) |
| #165 | Parent-owned verification orchestration (`432d480b2dc8ba6a95876c1791982101bb6f5439`) |
| #169 | Global verification resource governance + bounded retention (rebased replacement for closed #168) (`5918c7fd8f6bbd793c6a591fed8717c41f275382`) |
| #170 | Source evidence lineage (`7ccb1bbbd4770c6e40e9ec4a03c5305fc413a562`) |
| #171 | Monitoring-to-campaign report integration test (`7903ebee83e737dfff83b42caf302b1ace453598`) |
| #173 | WAL fail-closed integrity hardening (`4bf5cff9e34a60b7d4e9ff949a02cdb7c1a8af5b`) |
| #176 | WAL transaction commit markers (`33e017f2743aea9dc66492505879d0c7aedaeb29`) |
| #177 | WAL cross-process writer serialization (`0d691524a4f73ed9389a86cd8e81b97d318c34e4`) |
| #179 | Atomic/durable WAL key provisioning + platform ACL verification, Issue #178 closed (`f8f0e9b86c305f58d2d41a5474ba38f3f89d4986`) |
| #180 | Monitoring execution documentation reconciliation (`2f38085bdc495c9748b468baaafe91e65f303ba9`) |
| #181 | Global host-rate request gate, schema v5 (`0fbcbd8dd7b9db67b85ee2484c1b67b437f18201`) |
| #190 | Bounded monitoring retry scheduling (`9bcdae1f808baf9984ae7398195bd9b21d0aeee3`) |
| #191 | OS boot-epoch clock foundation (`b234830029320ebd84bd70535e8de34304843994`) |
| #192–#195 | Dependency bumps: mypy 2.5.0 (`777f3611149a92fbace6683f59a19f2d70b7f5b9`), ruff 0.17.8 (`4418307193952dc62109804a5a68dfa5e8d4ffd5`), pytest-asyncio 1.5.0 (`8753c43d477cb215407a6c27ad7b2e9b95ba70fe`), pyyaml 6.0.5 (`2c40ae44c5190793687365e59fff947f290f465e`) |
| #196 | Boot-epoch SQLite lease fencing, Issue #187 closed (`4fc7ee64617a1735339ac17bdda23de78b0b26e8`) |
| #197 | Handoff/monitoring contract documentation sync (`2b9ddf77fa68c18abee5e6a85592163009a535c`) |
| #198 | Roadmap documentation sync (`22f464734cef3c7f5675718f2b886677c9ae6ad8`) |
| #199 | Worker CPU/RSS budgets, Issue #186 closed (`9a8243ce55fe3a802a887f017dfd3625b939295c`) |
| #200 | Monitoring archive/restore + non-destructive WAL recovery, Issue #188 closed (`031496a47a52d08f0bdc1a22c7f6d546a2cd18d3`) |

Closed-unmerged records preserved: #146 (superseded by #147), #154 (duplicate snapshot), #168 (no exact-head CI, superseded by #169), #174 (superseded by #176). PR #153 was marked merged because its head was the same commit as the #147 integration branch.

### Preserved durable facts from the removed history

- WAL static review findings (2026-12-17, `docs/WAL-CRYPTOGRAPHIC-REVIEW.md`): custom HMAC-counter/XOR construction is non-standard and should migrate to a standard AEAD via a separately versioned migration; key-file durability/ACL (done in #179), torn-tail recovery (done in #200 as diagnosis + operator-approved copy recovery, source never rewritten), and cross-process serialization (done in #177) were tracked as production gates. The AEAD migration and independent external review remain open.
- PR #147 measurements: growing-workload reconciliation reductions 21.3% / 64.2% / 79.7% at 50 / 250 / 500 cycles; stable-workload small absolute overhead (~0.300 ms cumulative at 500 cycles) documented, not hidden.
- Verification governance limits: global queued/running task cap 500; at most four unexpired child leases across the shared database; one active lease per worker identity; parent orchestration max five explicit child requests; child limits 20 hosts / 100 requests / 16 ports / 5-second probe timeout / 30-second deadline clamped to lease expiry; retention operator-invoked, dry-run default, 1,000 rows default / 10,000 maximum, parent and child both terminal only.
- Advisory WAL/verification locks coordinate cooperating HELIOS processes only; they do not protect against external tools.
- The monitoring host-rate gate coordinates only workers sharing one SQLite ledger; standalone collector calls and separate databases do not share the limit.
- DNS privacy: default nameservers are public resolvers; internal/private zones must use an injected authorized internal resolver. The general `resolve_host()` remains a legacy OS `getaddrinfo(AF_UNSPEC)` API with no portable hard timeout.
- Issues #58 and #65 must not be closed without new evidence (relicensing confirmation; a successful external security scan).

## 2026-12-22 — Issue #187 completed: boot-epoch lease fencing merged; dependencies bumped

- PR #191 (`feat(monitoring): add OS boot-epoch clock foundation`) merged as squash commit `b234830029320ebd84bd70535e8de34304843994` from exact head `f18cd713bf674bd69531654af42b4f0c49833767` (branch `fix/monitoring-boot-clock-foundation`). It adds the OS boot-epoch identifier (Linux `/proc/sys/kernel/random/boot_id`, Windows `NtQuerySystemInformation`, fail-closed elsewhere) and the validated monotonic clock accessor; its initially stuck CI was repaired and all required workflows passed on the exact head before merge.
- PR #196 (`feat(monitoring): fence SQLite leases by OS boot epoch`) merged as squash commit `4fc7ee64617a1735339ac17bdda23de78b0b26e8` from exact head `f5f48a28812cb0024425a98bda2d882639ed4890` (branch `feat/monitoring-boot-epoch-leases`). It closes Issue #187. Exact-head CI: all 20 checks green, including `build-and-test` on `ubuntu-24.04` and `windows-latest`, both native-wheel jobs, Python Ruff/format, Coverage, CodeQL (Python/Go), Trivy, Docker smoke, and the SQLite persistence baseline.
- Integrated schema v6: `monitoring_boot_epoch` singleton table; `boot_id` columns on `monitoring_leases` and `monitoring_runs`; populated v5 ledgers migrate on first `register_boot_epoch()`. Fenced acquire/renew/release/`commit_cycle()` verify owner, token, and boot epoch together. Backward wall-clock jumps beyond `wall_clock_backward_tolerance` (0-60 s, default strict zero) fail closed; tolerated jumps clamp to the watermark without extending lease lifetime; forward jumps are accepted as-is. Changed-epoch registration performs transactional reboot recovery: earlier-boot leases deleted (audit `scheduler_lease_boot_reset`), interrupted runs requeued with staged candidates preserved (audit `monitoring_run_boot_recovered`), stale global host request slots cleared; re-registration of the same epoch is an idempotent no-op.
- New tests: `tests/test_monitoring_boot_epoch.py` (9 tests) plus schema-v6 assertions in `tests/test_monitoring_store_migrations.py`. Local suite before push: 1394 passed, 125 native-core skips; `ruff check .` and `ruff format --check .` clean.
- Dependency bumps merged by squash after green exact-PR-head checks: #192 mypy 2.4.1→2.5.0, #193 ruff 0.17.7→0.17.8, #195 pytest-asyncio 1.3.0→1.5.0, #194 pyyaml 6.0.4→6.0.5. #194 initially reported a merge conflict in `requirements-dev.txt`; dependabot rebased the branch autonomously before the merge was retried successfully.
- No protected algorithm changed; no scheduler or recurring monitoring is enabled; WAL on-disk format and cryptographic construction remain unchanged.

## 2026-12-24 — PR #200 pre-merge review hardening (artifact ownership, content verification, test/CI repair)

- An operator review of PR #200 identified three real defects in `core/wal_recovery.py` before merge: (1) `_remove_recovery_artifacts()` unconditionally unlinked the destination and its `.key` / `.lock` / `.recovery.json` siblings, so a failed run could delete files that pre-dated it (only the destination itself was pre-checked); (2) the sidecar report was written with `open("x")` *outside* the error-handling block, so a pre-existing sidecar aborted the run after the recovered WAL and key copy were already written, leaving partial artifacts; (3) final verification compared only the replayed record *count* and never re-verified the source digest after the copy.
- Repairs applied on `feat/monitoring-archive-recovery`:
  - `recover_wal_copy()` now refuses to start unless the destination **and all of its sibling artifacts** are absent (`refusing to overwrite existing artifact`), tracks every path it creates (recovered copy, key copy, lock file created by the replay attempt, sidecar), and failure cleanup removes only those files. The sidecar write moved inside the guarded block.
  - Verification is now content-level: the frame walk was refactored into a shared `_scan_wal()` that collects the committed records themselves, and the recovered copy must replay them with matching per-record canonical digests — not just the count. The source digest is re-verified after the copy (`source WAL changed during recovery` fails closed on concurrent writers).
  - `check_quiesce()` no longer breaks on ledgers that never enqueued a run: `monitoring_runs` is created lazily by `MonitoringRunQueue`, so a missing table counts as zero run blockers; databases without `monitoring_leases` still fail closed as non-ledgers.
- The branch's own test defects (transaction-wrapping `_commit` fixture, stale-tail snapshot comparison, wrong discarded-length assertion, strict-mypy Optional-narrowing errors, ruff UP035/format) were repaired. New fault tests: pre-existing artifact preservation, sidecar-failure cleanup of every created file, same-count/different-content replay rejection, source-modification detection.
- Adopted operator phase order (recorded 2026-12-24): P0 fix and merge PR #200; P1 independent WAL encryption review with a security report and a versioned AEAD plan in a separate PR; P2 Issue #185 distributed fleet-wide request governance (two-process tests, two SQLite databases, one shared distributed budget, no silent fallback to a local limiter); P3 end-to-end reliability scenarios; P4 real Linux/Windows deployment tests with resource measurement and recovery. Recurring monitoring stays disabled until these gates pass.

## 2026-12-24 — PR #200 merged; Issue #188 closed; this handoff condensation

- PR #200 (`feat(storage): monitoring archive/restore and non-destructive WAL recovery`) merged into `master` by squash as `031496a47a52d08f0bdc1a22c7f6d546a2cd18d3` from exact head `ab3b4176b0f625bfbb05de5396f3adba350be73b` (11 commits, 8 files, +2537/−105). Issue #188 closed as completed by the merge.
- Exact-head validation on `ab3b417`: all 19 check runs completed — 17 success (build-and-test ubuntu-24.04 and windows-latest, both native-wheel jobs, Python Ruff/format, C cppcheck/clang-tidy, Go gofmt/golangci-lint, Rust Clippy, Coverage, CodeQL Python+Go, Trivy filesystem, Dependency Review, Docker build/smoke, sqlite-persistence-baseline, CodeQL) plus OSSF Scorecards and Publish release image skipped by workflow conditions. No pending or failing review threads at merge time.
- The merge includes the three pre-merge review hardenings recorded in the previous entry (artifact ownership end-to-end, per-record digest verification with source re-verification, never-run-ledger quiesce fix) and the four new fault tests.
- This documentation pass: the 2026-12-10→2026-12-22 session log was condensed (removed text is in this file's git history); section 3 was rewritten to the verified 2026-12-24 state; open gates and preserved decisions were moved into durable-fact bullets.
- No protected algorithm changed; no scheduler or recurring monitoring is enabled; WAL on-disk format and cryptographic construction remain unchanged. `core/wal.py` replay remains the authoritative reader.
- Next action: P1 — independent WAL encryption review producing a security report and a versioned AEAD migration plan in a separate PR (do not change the on-disk format in that PR); then P2 Issue #185 with two-process/two-database distributed-budget tests. Exact-head CI is the merge gate for every PR.

## 2026-12-24 — PR #201 merged; PR #204 synchronized with current master

- PR #201 merged into `master` by squash as `a021b149060bd4a4b90a869407af17b13fe7c394` from exact head `8bf7c3cf9407336a348f62e220cd5b48437d15f2`. The merge includes the sub-ULP wall-clock rounding correction and bounded Windows WAL lock contention handling. Its exact-head Linux/Windows, native-wheel, lint, security, coverage, and Docker checks passed.
- The PR #204 branch was based on `031496a47a52d08f0bdc1a22c7f6d546a2cd18d3`; master subsequently advanced through the temporary WAL commit, its content restoration, and PR #201. This synchronization carries the final master versions of `core/wal.py`, the sub-ULP clock guard in `engine/monitoring_store.py`, and its regression test into the PR #204 integration tree.
- PR #204 implements Issue #185: backend-neutral request-budget protocol; SQLite schema v8 with idempotency records and immutable per-ledger pacing policy; optional Redis Lua global and per-host reservations; injected monitoring/verification workers; and a two-process/two-SQLite-ledger integration workflow against one Redis coordinator.
- Redis mode is single-authoritative-primary only. It requires healthy AOF, `appendfsync=always`, `maxmemory-policy=noeviction`, stable process `run_id`, immutable namespace policy, and coordinator clock monotonicity. Restart/promotion fails closed pending operator verification and explicit reconciliation. No strict global cap is claimed across asynchronous replication/failover. SQLite remains the default local backend; distributed mode has no silent SQLite fallback.
- The pre-synchronization PR #204 head `901373c3b39b50fd901d01f1af5629b396df15a7` had all eight workflow runs green, including Linux/Windows Build Pipeline, Coverage, Lint, Security, Docker, SQLite Persistence Baseline, alert-index benchmark, and dedicated Redis governance integration. Those results predate this synchronization; all required workflows must be green again on the new exact head before merge.
- PR #204 subsequently merged as `bad68e82df8ae14cbc13952db37816d90b5653fb`, closing Issue #185. The Redis single-primary/failover consistency limitation remains part of the operating contract. PR #205's WAL-only change is superseded by the WAL fix already merged through #201. PR #203's handoff condensation is incorporated here; if #204 merges, #203 should be closed as superseded. PR #202 remains a design-only draft.
- No recurring scheduler or autonomous collection is enabled. No scope expansion, credential bypass, RiskScorer, TemporalAssetGraph, anomaly, ranking/scoring, or evidence-correlation algorithm changes were made. Exact-head CI remains the merge gate.


## 2026-12-24 — PR #211 merged; WAL design remains gated

- PR #211 (`fix(wal): keep benchmark nonces unique across payload sizes`) merged by squash as `424ba495a9b35125afb98a2368346946d0bd8f0a` from exact head `9a8ddf4de28bbe581823e9627ae75060f5c5413f`. The benchmark now uses one monotonic nonce sequence across warmup and measured payload sizes; regression coverage verifies nonce uniqueness across all benchmark invocations.
- Exact-head CI on #211 completed successfully: Build Pipeline, Coverage, Security, Docker, Lint, and WAL v4 AEAD Compatibility and Benchmark. The merge was performed only after all six workflows succeeded on that exact head.
- Issue #208 was updated with the merge SHA, test evidence, and the explicit limitation that this is a benchmark-harness correction, not production nonce allocation or a cryptographic security proof.
- PR #207 remains Draft. Its exact recorded head `10e1cd4ad7ab464176e7564a029424ccb1eb4f0e` had all six workflows pass, but it is now two commits behind/diverged from master (#209 and #211). Synchronize/rebase it and rerun the full CI matrix before final review. Do not merge or activate WAL v4 until independent cryptographic review and key lifecycle, nonce allocation, AAD, versioned framing, migration, recovery, and cross-platform backend requirements are resolved.
- No production WAL reader/writer, on-disk format, RiskScorer, TemporalAssetGraph, anomaly, ranking/scoring, or evidence-correlation algorithm was changed by #211.
- Master push validation triggered by #211 merge was still running at this checkpoint; do not infer its completion from the successful PR checks.
- Next action: synchronize #207 with current master, reconcile its handoff/documentation without changing production behavior, then require exact-head CI and independent cryptographic review. Keep HELIOS-NET pre-release.


## 2026-12-24 — PR #204 and PR #212 merged

- PR #204 merged for fleet-wide request governance after all eight exact-head workflows passed on `b9c7598d32b19a12cd09e5e30efab5c5a8c862b4`; merge commit `bad68e82df8ae14cbc13952db37816d90b5653fb`. Issue #185 is closed.
- PR #212 merged by squash as `6e77d7704e1b0bb7a4d39519d946d0be79faefc9`. Its five PR checks (Build Pipeline, Coverage, Security, Docker, Lint) passed on exact head `eea765c111155e6f36194f0f0613bc29d7e974fd`.
- Master push workflows triggered by PR #212 were still in progress at this checkpoint. Run IDs: Build Pipeline `51685408418`, Lint `51685408373`, Security `51685408500`, Docker `51685408471`, Coverage `51685408374`. Confirm their final conclusions before claiming master validation.
- PR #207 remains Draft and must not be merged. It is three commits behind/diverged from master after PR #204, #211, and #212. Synchronize it with a real Git merge/rebase, resolve the handoff conflict against current master, and rerun exact-head CI. Keep the adapter isolated; production WAL v4 still requires a reviewed nonce/key lifecycle, format/migration/recovery specification, cross-platform backend validation, and independent cryptographic review.
- No production WAL format, legacy reader, RiskScorer, TemporalAssetGraph, anomaly, ranking/scoring, or evidence-correlation algorithm was changed by these merges.


## 2026-12-24 — CI verification and handoff reconciliation follow-up

- Re-checked the exact Master tip `6e77d7704e1b0bb7a4d39519d946d0be79faefc9`: all applicable push checks completed successfully, including Ubuntu/Windows builds, native wheels, C/Rust/Python/Go validation, Docker smoke test, CodeQL, Trivy, OSSF Scorecards and Python coverage. Release-image publishing and PR-only Dependency Review were skipped by their workflow conditions.
- PR #213 (`ecb156ded53d4c1c3429e3e83df3797e46bb3e49`) was documentation-only and was subsequently squash-merged as `3dbafacf55bff1378860daeccd4ad93c4b3d5b3d` after all exact-head checks passed.
- PR #207 remains Draft, not mergeable, and based on an older base SHA `d2f9232...`; current head is `10e1cd4...`. Do not merge. First synchronize against current Master using a real Git merge/rebase, resolve stale handoff state, rerun full exact-head CI, and retain the independent cryptographic review and production-format gates.
- No RiskScorer, Anomaly Engine, TemporalAssetGraph, evidence-correlation, ranking/scoring, production WAL codec, or legacy WAL reader behavior was changed in this documentation-only work.


## 2026-12-24 — PR #213 merged

- PR #213 was squash-merged as `3dbafacf55bff1378860daeccd4ad93c4b3d5b3d` after all exact-head checks passed on `151db7d0194a37a45a74b98812040d09eeebf342` (Build Pipeline, Lint, Docker, Security, Coverage, CodeQL, Trivy, Windows/Ubuntu builds, native wheels, and C/Rust/Python/Go checks).
- The merge updates this handoff only; it changes no runtime code, WAL format, or analysis algorithms.
- Master push validation for `3dbafacf` was queued/in progress when this addendum was written. Verify the exact commit's complete applicable checks before declaring post-merge validation complete.
- PR #207 remains a Draft isolated WAL v4 AEAD proposal. Its head `10e1cd4ad7ab464176e7564a029424ccb1eb4f0e` is based on stale master `d2f9232b9f691068b007715a2bd6d7888c43b18a`; do not merge it. Synchronization, exact-head CI, finalized key/nonce/framing/migration/recovery requirements, and independent cryptographic review remain release gates.
- Issue #208 remains open: the initial Linux/Windows benchmark and compatibility run passed, but its results are single-run hosted-runner measurements. Repeatability and representative WAL workload characterization remain outstanding. The nonce-sequence correction merged in #211 applies only to the benchmark harness.
- Open non-code dependencies remain: Issue #58 awaits the contributor's relicensing confirmation; Issue #65 records an unavailable external scanner (HTTP 402), not a repository security finding; Issue #111 remains the deferred scope-bound continuous-monitoring milestone.
- No RiskScorer, Anomaly Engine, TemporalAssetGraph, evidence-correlation, ranking/scoring, production WAL codec, or legacy WAL reader behavior was changed.


## 2026-12-25 — PR #214 merged; post-merge validation in progress

- PR #214 (documentation-only handoff reconciliation) was squash-merged after all five exact-head workflows passed on head `f4dd5ae98b7ecf34be6d60265b7068903f354675`: Build Pipeline, Lint, Docker, Security, and Coverage.
- Merge commit and current master tip at this checkpoint: `5237e2984d57919c0e7e9600f602ca68642d8c24`. GitHub verified the commit signature. The merge changes documentation only; no runtime code, WAL format, or analysis algorithms changed.
- Post-merge push validation on this exact master commit has 16 check runs: 12 applicable checks were queued/in progress at the first inspection; Dependency Review and Publish release image were skipped by workflow conditions. Do not claim master validation complete until every applicable check reaches success.
- PR #207 remains Draft and unmerged. Its head `10e1cd4ad7ab464176e7564a029424ccb1eb4f0e` diverges from current master by 24 commits ahead and 5 behind. Do not merge or force-update it. A real Git merge/rebase and conflict review are required, followed by exact-head CI. The independent cryptographic review and unresolved nonce/key lifecycle, framing, migration, recovery, and production-activation gates remain mandatory.
- Issue #208 remains open: existing compatibility and benchmark evidence is a single hosted-runner sample, not repeatable representative WAL workload evidence or a security proof. PR #211's nonce sequence correction is benchmark-harness-only.
- Issue #111 remains deferred; conditional-verification evidence adjudication remains unresolved; Issue #58 awaits contributor relicensing confirmation; Issue #65 is an unavailable external scanner result (HTTP 402), not a clean scan or a repository vulnerability finding.
- No RiskScorer, Anomaly Engine, TemporalAssetGraph, evidence-correlation, ranking/scoring, production WAL codec, or legacy WAL reader behavior was changed in this work.
- HELIOS-NET remains pre-release. Exact-head CI, independent cryptographic review, operational stability, and release acceptance gates are not waived by documentation merges.



## 18. WAL v4 second cross-platform benchmark run — 2026-12-25

- Dedicated workflow: `51673001211`; both Ubuntu 24.04 and Windows Server 2025 jobs passed AESGCMSIV availability and benchmark execution.
- Both runners reported `cryptography==46.0.4` and linked OpenSSL `3.5.5`.
- 1 MiB median latency (15 measured iterations):
  - Ubuntu: GCM-SIV encrypt/decrypt 2.01425 / 1.747501 ms; GCM comparator 0.402574 / 0.143931 ms.
  - Windows: GCM-SIV encrypt/decrypt 3.8241 / 3.8327 ms; GCM comparator 0.4841 / 0.5700 ms.
- 64 KiB median latency (15 measured iterations):
  - Ubuntu: GCM-SIV encrypt/decrypt 0.111156 / 0.106361 ms; GCM comparator 0.005405 / 0.005126 ms.
  - Windows: GCM-SIV encrypt/decrypt 0.2375 / 0.2064 ms; GCM comparator 0.0487 / 0.0082 ms.
- The second run confirms a material performance gap on both hosted OS runners. It is one workflow run per OS, not a statistically independent repeated-run campaign; CPU model/load and deployment workload were not controlled. Synthetic payload-size tests do not represent WAL transaction/fsync behavior or end-to-end throughput.
- Results were recorded in Issue #208 comment `8050951677`. Artifacts: Linux `17804255941`, Windows `17803423813`.
- These measurements do not select a production primitive. Keep the adapter isolated; no fallback to AES-GCM, production nonce allocator, WAL writer, legacy format, or algorithm change is authorized. Still required: independent runs, realistic WAL workload distribution/throughput, richer reproducibility metadata, and independent cryptographic review.



## 2026-12-25 — post-PR #216 master validation and WAL v4 branch status

- PR #216 was squash-merged as `24cbf66bf6d28dbf5d4cb680c7d8f982f7080223`. Its documentation records the second cross-platform WAL v4 benchmark evidence; no production WAL behavior or analysis algorithm was changed.
- The five push workflows on this exact master commit completed successfully: HELIOS-NET CI/CD Build Pipeline, Lint, Security, Docker, and Coverage. This is a green master CI checkpoint, not a production-release approval.
- The only open PR at this checkpoint is #207, still Draft. Its head remains `10e1cd4ad7ab464176e7564a029424ccb1eb4f0e`; its base is `d2f9232b9f691068b007715a2bd6d7888c43b18a`.
- GitHub's commit comparison from current master `24cbf66bf6d28dbf5d4cb680c7d8f982f7080223` to PR #207 head reports `diverged`: PR head is 24 commits ahead and 7 commits behind, with merge base `d2f9232b9f691068b007715a2bd6d7888c43b18a`. Do not merge, force-push, or retarget the draft as a substitute for a real Git merge/rebase. Preserve its current head until a full local Git reconciliation, conflict review, and exact-head CI can be performed.
- PR #207 changes are limited to the isolated AEAD adapter, its tests, the WAL v4 design document, development dependency metadata, and handoff documentation. The branch's earlier exact-head workflows (Build Pipeline, Lint, Security, Docker, Coverage, and the dedicated WAL v4 benchmark) passed on that older head; those results do not validate a future reconciled head.
- Issue #208 remains open. The two-runner benchmark evidence is not a repeated independent campaign and does not represent end-to-end WAL transaction/fsync throughput. Continue with independently repeated measurements, representative record-size and transaction workloads, reproducibility metadata, and independent cryptographic review.
- Production activation remains blocked on nonce/key lifecycle, authenticated framing/AAD, compatibility/migration, crash recovery, and independent review. Do not change the production WAL writer, legacy readers, or choose a primitive based only on the current microbenchmarks.
- Issues #58 (contributor relicensing confirmation), #65 (external scanner unavailable; HTTP 402), and #111 (deferred scope-bound continuous monitoring) remain open. Issue #65 must not be represented as either a clean scan or a vulnerability finding.
- No RiskScorer, Anomaly Engine, TemporalAssetGraph, evidence-correlation, ranking/scoring, production WAL codec, or legacy WAL behavior was changed in this checkpoint.
- HELIOS-NET remains pre-release. Green master CI is necessary but does not replace release acceptance, security review, and operational recovery validation.



## 2026-12-25 01:48 UTC — authoritative HELIOS-NET continuation checkpoint

This section supersedes older status statements in this handoff where they conflict with the current repository state below.

### Repository and CI state

- Current `master` at this handoff checkpoint: `25eb3e8a735905efb455070b1cf6742657c11a59`.
- The five master push workflows completed successfully on this exact commit: Build Pipeline, Coverage, Lint, Security, and Docker. The subsequent Fuzz (Nightly) run also completed successfully on the same commit.
- The only open pull request is #207, `docs(security): define WAL v4 AEAD design and crypto change control`. It is open, Draft, and GitHub reports it mergeable. Head: `e3cdebe74db8eba5c9e8b75fe017f5bb5d9bacef`; base: `master`. The PR was retargeted to the current master branch; its head still requires synchronization with the latest master commit before it can become mergeable. Do not merge or mark ready until Issue #206 gates are satisfied.
- Issue #208 (isolated WAL v4 AEAD prototype/benchmark spike) is closed. Its two-platform hosted-runner evidence is a microbenchmark only, not representative end-to-end WAL transaction/fsync performance and not a cryptographic assurance.
- Fennec is explicitly out of scope for this work. Do not introduce it into HELIOS-NET.

### Stability work already present in current master (verify before reopening)

- Bounded exponential retry with jitter exists in `engine/monitoring_retry.py`; worker integration is in `engine/monitoring_worker.py`. It is intentionally limited to caller-classified transient errors safe to retry before staging. Partial collection is recorded without committing a snapshot or making removals actionable.
- Boot-epoch identity and monotonic deadline support exist in `engine/monitoring_clock.py`; Linux and Windows implementations fail closed if the OS boot identity cannot be read. SQLite leases are explicitly single-host coordination, not a cross-host clock contract.
- Worker admission, cancellation, telemetry, and hard CPU/RSS enforcement support exist in `engine/worker_budgets.py`: Linux cgroup limits and Windows Job Objects are the hard enforcement mechanisms. Runtime deployment configuration and proof on the actual target environment remain acceptance requirements.
- Shared request pacing exists in `engine/request_governance.py`. SQLite coordinates processes sharing one monitoring ledger; it is not a distributed fleet coordinator. An optional Redis adapter uses atomic reservations and requires explicit coordinator-epoch initialization and consistent policy. Do not claim fleet-wide rate limiting is deployed merely because the adapter exists; production Redis availability, persistence/failover/time behavior, namespace policy, and multi-host tests must be verified in the deployment environment.
- Monitoring archive/restore and WAL diagnosis/recovery-copy procedures exist in `engine/monitoring_archive.py`, `core/wal_recovery.py`, and `docs/OPERATIONS-ARCHIVE-RECOVERY.md`. They are explicit operator actions, preserve the source, refuse overwrites, and fail closed. Runbook drills and actual crash/power-loss/filesystem durability validation remain required.
- Current source tests cover retry policy, clock identity, worker budgets, host request reservation, archive/restore, and WAL recovery. Passing unit/CI tests do not replace multi-host or real deployment acceptance tests.

### Remaining release blockers

1. **WAL v4 / Issue #206:** independent cryptographic review; frozen byte-exact framing and canonical AAD; key provisioning, derivation, rotation, loss/backup/restore; durable nonce allocation across concurrency, crash, snapshot and restore; explicit compatibility/migration and rollback; crash-recovery acceptance; representative repeated WAL transaction/fsync benchmarks. Keep PR #207 Draft and do not activate the prototype in production.
2. **Distributed request governance:** validate the optional Redis coordinator in a real multi-host deployment, including coordinator epoch initialization, Redis restart/failover, clock/time assumptions, idempotency retention, capacity, and fail-closed behavior. SQLite-only deployments remain single-ledger scope.
3. **Runtime budgets:** prove configured cgroup/Job Object CPU and memory limits in the intended production container/host, including worker termination and cleanup behavior.
4. **Recovery operations:** rehearse monitoring archive/restore and WAL recovery from disposable fixtures, then run controlled crash/torn-write tests on supported filesystems. Never test recovery on the only copy of real data.
5. **Legal/release hygiene:** Issue #58 still awaits written contributor relicensing confirmation. Resolve by obtaining the confirmation or replacing/removing the affected contribution before a release. Issue #65 is an unavailable external scanner result (HTTP 402 / insufficient credits), not a clean scan and not a confirmed vulnerability; obtain an alternate successful security review.
6. **Continuous monitoring / Issue #111:** remains deferred P3. Do not start scheduler or recurring monitoring activation until the scope/evidence/recovery contracts and the current stability gates are accepted.

### Scope protection

Do not change RiskScorer, Anomaly Engine, TemporalAssetGraph, evidence correlation, ranking/scoring, or legacy WAL v1/v2/v3 behavior while closing operational stability gaps unless a separately reviewed, explicitly authorized change requires it. Preserve terminal-first operation; no dashboard work is authorized by this checkpoint.

### Release decision

HELIOS-NET remains beta / pre-release. Green master CI and completed prototype spikes are necessary evidence, not a stable-production declaration. Do not publish a Stable release until every applicable blocker above has an owner, evidence, and explicit acceptance.



## 2026-12-25 17:55 UTC — current stability and release-acceptance checkpoint

This checkpoint supersedes earlier repository/CI/PR status statements above where they conflict.

### Exact master validation

- Current `master` tip: `260184009f04895f8e6bc4e5ed4f7862a535c73e`.
- The five push workflows completed successfully on this exact SHA: Build Pipeline, Coverage, Lint, Security, and Docker.
- The associated check-run set contains 14 successful checks and 2 expected skips (release-image publishing is not run for this non-release push; dependency review is PR-only). Build/test and native wheel jobs passed on Ubuntu 24.04 and Windows; Python, Go, C, and Rust lint/static-analysis checks passed; CodeQL, Trivy, and OSSF Scorecards passed.
- These are source/CI checks. They do not prove multi-host coordination, target-host cgroup/Job Object enforcement, power-loss durability, or production cryptographic assurance.

### Stability implementation versus deployment proof

The following implementations are present in master and must not be duplicated without a demonstrated gap:

- Retry: bounded exponential backoff with jitter in `engine/monitoring_retry.py`, integrated in `engine/monitoring_worker.py`. Retries are for caller-classified transient failures before staging; partial collection cannot commit a snapshot or make removals actionable.
- Clock/restart: `engine/monitoring_clock.py` provides OS boot-epoch identity and monotonic time. SQLite leases are single-host only; cross-host use of a shared SQLite file is not supported by this contract.
- Worker limits: `engine/worker_budgets.py` provides Linux cgroup and Windows Job Object hard-limit mechanisms, admission/backpressure, and cancellation. Deployment must configure and verify actual limits on the intended host/container; telemetry alone is not enforcement.
- Request governance: `engine/request_governance.py` provides SQLite single-ledger coordination and an optional Redis atomic reservation adapter. Fleet-wide guarantees are not accepted until a real multi-host Redis deployment passes concurrent reservation, restart/failover, epoch, timeout, capacity, idempotency, and fail-closed tests.
- Recovery: `engine/monitoring_archive.py`, `core/wal_recovery.py`, and `docs/OPERATIONS-ARCHIVE-RECOVERY.md` provide non-destructive archive/restore and WAL recovery-copy procedures. They require operator quiescence and preserve the source. Controlled crash/torn-write and supported-filesystem durability drills remain outstanding.

### Outstanding acceptance gates — do not mark closed without evidence

1. **Distributed request pacing:** run at least two independent hosts against one production-like Redis primary; verify global/per-host caps under concurrency, reservation replay/conflict, coordinator epoch initialization, Redis restart/failover, clock uncertainty, bounded timeout/capacity, and fail-closed behavior. Record topology, configuration, test command, raw results, and limitations. Until then, describe Redis as an available adapter, not a proven fleet deployment.
2. **CPU/RSS enforcement:** on each supported deployment class, prove configured cgroup/Job Object limits by observing actual worker termination/CPU throttling and cleanup; verify startup refuses unavailable or mismatched hard limits. Record host/kernel/container/runtime details and measured ceilings.
3. **Retry/partial failure/clock:** execute fault-injection tests covering transient versus permanent errors, retry cap/jitter, interruption before/after staging, partial DNS/collector outcomes, reboot/boot-ID change, wall-clock jumps, lease expiry/fencing, and idempotent recovery. Existing unit coverage does not replace process/host interruption tests.
4. **Archive/WAL recovery:** rehearse backup/restore from disposable monitoring ledgers; inject process termination and torn tails on supported filesystems; verify source byte preservation, recovered committed-prefix equivalence, key preservation, fsync/atomicity assumptions, and rollback. Never use the only copy of real data.
5. **WAL v4:** PR #207 remains Draft and unmerged. Its head `e3cdebe74db8eba5c9e8b75fe017f5bb5d9bacef` is 28 commits ahead and 2 behind current master (diverged from merge base `c3d31fbf5ff5e799a016a97b1528194d25fca1a8`). Do not merge, force-push, or treat its older green CI as validation of current master. Independent cryptographic review, final framing/AAD, key lifecycle, durable nonce allocation, migration/rollback, crash recovery, and representative repeated transaction/fsync benchmarks remain mandatory. The prototype must stay isolated from `TransactionalWAL`; preserve v1/v2/v3.
6. **Release hygiene:** Issue #58 still awaits contributor relicensing confirmation. Issue #65 records an unavailable external scanner (HTTP 402), not a clean scan and not a confirmed vulnerability; obtain an alternate successful security assessment. Issue #111 continuous monitoring remains deferred P3.

### Scope and release decision

- Do not change RiskScorer, Anomaly Engine, TemporalAssetGraph, evidence correlation, ranking/scoring, or legacy WAL v1/v2/v3 behavior as part of this acceptance work without a separately reviewed and explicitly approved change.
- Do not enable recurring monitoring or publish a Stable/production release based only on green CI.
- HELIOS-NET remains beta/pre-release until each applicable gate above has a named owner, reproducible evidence, and explicit acceptance.

## 2026-12-26 — WAL v4 cryptographic review checkpoint

- Internal assessment PR #222 was merged as `cd89cb49a0e7f38a4e1daf479d4d9ac91f3763ca`; report: `docs/WAL-V4-INTERNAL-CRYPTOGRAPHIC-ASSESSMENT.md`. This is an internal review, not an independent external audit.
- Assessment CI passed on the exact report commit for Build Pipeline, Coverage, Lint, Security, and Docker. The report documents a Critical rollback/freshness blocker and High nonce/key lifecycle, framing/AAD, and truncation/recovery blockers.
- The old PR #207 history is not mergeable against the latest master. A fresh branch from this master contains only the isolated AEAD adapter, its tests, the proposal, the single development-only dependency pin, and this handoff update.
- Keep the prototype disconnected from `TransactionalWAL`; do not change v1/v2/v3, select a nonce allocator, implement production KDF/key lifecycle, or enable v4 writes. Keep the replacement PR Draft until exact-head CI and independent review are complete.
- Independent external cryptographic review remains outstanding and requires an attributable applied-cryptography reviewer. Internal analysis, RFC vectors, and green CI do not satisfy it.

## 2026-12-27 — WAL v4 prototype conformance completion

- The RFC 8452 primitive conformance suite now covers 24/24 AES-256 Appendix C.2 vectors and 2/2 Appendix C.3 counter-wrap vectors; the vector rows were parsed programmatically from the RFC text, not hand-copied. A regression canary now rejects the empty-ciphertext/all-zero-tag forgery class (CVE-2026-45446) that vulnerable older backends accept.
- The development-only pin is raised to `cryptography==46.0.7` to clear CVE-2026-39892 (buffer overflows with non-contiguous buffers, fixed in 46.0.7). Verify the OpenSSL build linked by each installed wheel on all supported platforms; do not rely on the Python package version alone. On 44.x, empty-plaintext encryption raises `ValueError`, so the documented minimum for this suite is `cryptography>=46.0.7`.
- These changes close the F-06 primitive-vector coverage gap and harden the floor; they do not alter the protocol gates. The Critical anti-rollback/freshness finding and the High framing/AAD, nonce/key lifecycle, and truncation/recovery findings remain blocking. Keep the PR Draft, the adapter isolated from `TransactionalWAL`, and v1/v2/v3 unchanged.


## 2026-12-28 — WAL v4 compatibility workflow hardening (in progress)

- Updated the isolated PR #223 branch; PR remains Draft and unmerged. No changes to `core/wal.py`, `TransactionalWAL`, legacy v1/v2/v3, analysis/scoring algorithms, or production integration.
- Compatibility workflow now installs from `requirements-dev.txt` instead of the stale hard-coded `cryptography==46.0.4`; it invokes the backend verifier, runs the adapter/environment tests on Linux and Windows, then benchmarks.
- Backend verifier now requires exactly one exact cryptography pin and fails closed on missing/duplicate pins, version mismatch, or missing AES-GCM-SIV. It prints Python, platform, cryptography and linked OpenSSL versions.
- Adapter rejects ciphertext shorter than the 16-byte tag before backend invocation; a 16-byte tag-only ciphertext remains valid for empty plaintext. Added input-type contract tests and parser tests for the environment verifier.
- Updated WAL v4 design disposition and internal assessment addendum: prototype vector/conformance work is complete, while protocol blockers remain open. No claim of upstream OpenSSL patching is made solely from the Python pin or adapter guard.
- Validation status: changes committed to the PR branch; exact-head CI is pending. Do not describe these additions as passing until the new Linux/Windows jobs complete.
- Remaining blockers: anti-rollback/freshness, canonical framing/AAD, nonce and key lifecycle, frame/parser bounds, truncation/recovery, migration, and independent applied-cryptography review.


## 2026-12-28 — exact-head validation result for WAL v4 prototype update

- Validated PR #223 branch head `ef02e42b66a75c9755e1f2b42d71227321d08573` before the benchmark-sampling refinement below. PR remains Open + Draft; no merge or production activation.
- All six PR workflows completed successfully on that revision: Build Pipeline, Lint, Security, Docker, WAL v4 Compatibility/Benchmark, and Coverage.
- WAL v4 Compatibility/Benchmark: Linux and Windows each reported **79 passed**; both installed exactly `cryptography==46.0.7`, reported `OpenSSL 3.5.6`, confirmed AES-GCM-SIV availability, ran the benchmark and uploaded artifacts (Linux artifact 18073971671; Windows artifact 18073422709).
- Full Build Pipeline: Linux and Windows each reported **1688 passed, 6 skipped**; native wheel builds passed on both platforms. Expected platform-conditional skips included Windows-only signing/launcher steps and unavailable sanitizer/race checks on Windows; do not report skipped steps as executed.
- Coverage: **1694 passed**, 87% total line coverage. The workflow job succeeded and uploaded its coverage artifact, but the Codecov upload was rejected because no upload token was available (HTTP 400); the Codecov dashboard was therefore not updated by this run.
- Lint, Security and Docker workflows succeeded. OSSF Scorecards and release-image publishing were skipped under PR conditions; they were not run as successful release checks.
- Hosted primitive benchmark artifacts show GCM-SIV slower than GCM for the measured 1 MiB operations. The 15-sample large-payload count is too small for strong performance conclusions; the harness is now being updated to use at least 50 samples, separate per-algorithm keys, and machine/processor metadata. These changes require a new exact-head CI run.
- Both tested wheels reported OpenSSL 3.5.6. The adapter's exact 12-byte nonce validation and zero-tag canary passed on the tested Python API path, but this does not mean the bundled OpenSSL itself is patched for all upstream advisories.
- The subsequent benchmark/test refinement in this commit supersedes the exact-head validation above; re-run all PR checks on the new head before calling the branch fully validated.
- WAL protocol blockers remain unchanged: anti-rollback/freshness, canonical framing/AAD, nonce/key lifecycle, frame/parser bounds, truncation/recovery, migration and independent applied-cryptography review.


## 2026-12-28 — WAL v4 benchmark hardening and cross-platform validation

- Updated PR #223 only; it remains Open + Draft and unmerged. The branch is still isolated from `TransactionalWAL`; no changes were made to `core/wal.py`, v1/v2/v3, production WAL integration, RiskScorer, Anomaly Engine, TemporalAssetGraph, or scoring/correlation algorithms.
- The compatibility workflow installs the exact development dependency set from `requirements-dev.txt`, invokes the strict backend verifier, and runs adapter, environment-verifier, and benchmark-methodology tests before benchmarking. Its path filters now include the benchmark test file and all relevant prototype inputs.
- Benchmark keys are now fresh, independent 256-bit CSPRNG values per algorithm and per process; no fixed key is reused across hosted jobs. Warm-up covers both encryption and decryption. The per-key nonce counter remains unique across warm-up and measured samples and across payload sizes.
- The workflow now runs three separate Ubuntu 24.04 jobs and three separate Windows jobs. Each job reports `cryptography==46.0.7` and linked `OpenSSL 3.5.6`; each ran 86 WAL v4 adapter/environment/benchmark tests successfully. Each job collected 50 measured samples per algorithm for 64 KiB and 1 MiB payloads.
- Exact validation head for the code/test/workflow changes: `95705b137dc9038572100a847e486e53fccee5a6`. WAL v4 Compatibility/Benchmark (six jobs), Lint, Security, Docker, and Coverage completed successfully. The Build Pipeline run `52357594610` was still pending at the time of this checkpoint; do not claim a full six-workflow pass until its exact-head conclusion is checked.
- Benchmark artifacts are uploaded separately for each OS/repetition. The three-run median-of-medians for 1 MiB on Ubuntu was GCM-SIV 3.116 ms encrypt / 2.697 ms decrypt versus GCM 0.721 / 0.283 ms; on Windows it was GCM-SIV 3.345 / 3.401 ms versus GCM 0.392 / 0.329 ms. These are primitive-only hosted-runner observations, not end-to-end WAL throughput or a production algorithm decision. GCM remains comparator-only.
- Both platforms still report OpenSSL 3.5.6. The adapter's zero-tag canary and exact 12-byte nonce guard passed through the tested Python API path; do not describe the bundled OpenSSL itself as patched for the upstream advisories.
- The older review comments about missing C.2 vectors, short-ciphertext rejection, the stale PR #207 reference, and the minimum cryptography version have been addressed in code/tests/docs. Review threads remain open; no thread state was changed.
- Protocol blockers remain: anti-rollback/freshness, canonical byte-exact framing/AAD, durable nonce allocation and per-key limits, key lifecycle, frame/parser bounds, truncation/recovery semantics, migration, and attributable independent applied-cryptography review. Do not implement a production writer/reader or choose these protocol designs autonomously.
- Next action: verify the Build Pipeline conclusion on the final exact head, then refresh this handoff if a later documentation-only commit changes the head. Keep PR #223 Draft and unmerged.


## 2026-12-28 — final exact-head validation and PR #223 review closure

- Final validated code/workflow head before this documentation-only handoff refresh: `4cbbfeee3b54351c9851c869c1bb7d7427a4a4d8`. PR #223 is Open + Draft, mergeable according to GitHub, and remains unmerged by design.
- Rechecked all six workflows on that exact head: WAL v4 Compatibility/Benchmark, Build Pipeline, Lint, Security, Docker, and Coverage all completed successfully. Build Pipeline passed both Ubuntu and Windows build/test jobs; Lint passed Python/Ruff, Go, C, and Rust; Security passed CodeQL (Python and Go), Trivy, and Dependency Review. OSSF Scorecards and release-image publishing were skipped under PR conditions and are not counted as passes.
- WAL v4 compatibility matrix: six independent jobs (three Ubuntu 24.04 / Python 3.12.16 and three Windows / Python 3.12.10). Every job reported `cryptography==46.0.7`, linked `OpenSSL 3.5.6`, AES-GCM-SIV available, and **86 passed** adapter/environment/benchmark-methodology tests. Each job uploaded its own benchmark artifact.
- The RFC conformance tests now include all 24/24 AES-256 vectors in RFC 8452 Appendix C.2 and both 2/2 Appendix C.3 counter-wrap vectors. The additional C.2 cases cover five AAD=01 payload sizes, three non-aligned-AAD cases, and eight randomized key/nonce cases. Every vector is checked for both encrypt output equality and decrypt round-trip.
- Defensive adapter behavior is present and tested: non-12-byte nonces are rejected before backend invocation; ciphertext shorter than the 16-byte tag is rejected before backend invocation; the zero-tag empty-ciphertext forgery canary rejects the 16-byte all-zero input. Exactly 16 bytes can still be a valid ciphertext for empty plaintext when it carries a valid authentication tag.
- All four outstanding inline review threads on PR #223 were resolved after verifying the corresponding fixes: complete C.2 vector coverage, short-ciphertext precheck, stale PR #207 self-reference, and the unsafe `cryptography>=42` floor note. No reviewer concern was dismissed without corresponding code or documentation evidence.
- The documentation now records that the 42.0.0 API-availability statement is not a safe compatibility floor for the behaviors required here; the enforced development pin is `cryptography==46.0.7`. Both hosted runners report OpenSSL 3.5.6. Passing Python API regression tests and validating the 12-byte input boundary do not establish that the linked OpenSSL source is patched for all upstream advisories.
- Benchmark numbers remain primitive-only hosted-runner measurements; they are not WAL end-to-end throughput, and GCM is comparator-only. Do not select a production primitive based on these measurements.
- Protocol blockers remain open: anti-rollback/freshness anchoring, canonical byte-exact framing/AAD, durable nonce allocation and per-key limits, key provisioning/derivation/storage/rotation/backup/restore, bounded frame parsing, truncation and crash-recovery semantics, migration/rollback, and attributable independent applied-cryptography review.
- No production writer/reader, nonce allocator, KDF, migration, or v4 activation was implemented. `core/wal.py`, `TransactionalWAL`, v1/v2/v3, RiskScorer, Anomaly Engine, TemporalAssetGraph, and analysis/scoring algorithms remain untouched.
- Next action: continue with the protocol threat-model/specification gates and obtain an independent applied-cryptography review. Keep PR #223 Draft and unmerged until all protocol gates are explicitly reviewed and approved.
