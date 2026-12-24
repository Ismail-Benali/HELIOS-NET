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

## 3. Current repository state (verified 2026-12-24)

- Master tip: `ef7983dd8d5478255f049974e622e3bff6a63c9b` — PR #209, adding the cross-platform WAL AEAD benchmark after PR #210.
- Open pull requests: #207 (draft WAL v4 design and isolated AEAD adapter). PR #209 is merged.
- Closed/superseded PRs: #202 (its governance contract was carried into #204); #205 (its Windows WAL lock fix was included in #201); #203 (its handoff synchronization was superseded by #204). All were closed without merging duplicate branches.
- Open issues: #206 (WAL v4 specification, compatibility and migration); #208 (AES-256-GCM-SIV compatibility and benchmarks); #111 (scope-bound continuous monitoring design); #65 (external security scan report unavailable); #58 (contributor relicensing confirmation). Issue #185 is closed by PR #204.
- PR #204 implements backend-neutral request governance, SQLite schema v8, optional Redis Lua reservations, idempotency and policy pinning, worker injection, and independent-process / independent-SQLite-ledger integration tests. Redis mode is explicitly single-authoritative-primary; no strict global cap is claimed across asynchronous failover. SQLite remains the default local mode, and distributed mode has no silent SQLite fallback.
- PR #204 exact-head validation passed all eight workflows before merge. PR #210 subsequently synchronized the roadmap and stability-contract documentation; its exact-head Build Pipeline, Lint, Coverage, Security, and Docker checks all passed before merge.
- PR #207 adds the WAL v4 threat model and a thin, isolated AES-256-GCM-SIV adapter plus RFC 8452 tests. The adapter is not imported by `TransactionalWAL`; no production writer, nonce allocator, KDF, file framing, migration, or activation exists. The v1/v2/v3 readers and bytes remain unchanged.
- PR #209 merged by squash as `ef7983dd8d5478255f049974e622e3bff6a63c9b`. It adds a reproducible benchmark utility and dedicated Linux/Windows workflow. Exact-head CI passed all six workflows (Build Pipeline, Coverage, Security, Docker, Lint, and the dedicated benchmark) on `8601e9d0262d22b2566acb337c7b3e251d6f5e84`; both OS jobs passed AESGCMSIV backend availability, RFC 8452 vectors, and benchmark artifact upload on `cryptography==46.0.4`. Initial hosted-runner results show a material performance cost versus AES-GCM; repeated measurements and representative WAL workloads remain necessary.
- The preferred prototype primitive is AES-256-GCM-SIV via `cryptography`; RFC 8452 is IRTF Informational, not Internet Standards Track. Nonce policy, key lifecycle, exact format, compatibility, cross-platform backend support, performance evaluation, and independent cryptographic review remain release gates.
- Not implemented (do not claim): recurring scheduler or autonomous continuous collection (Issue #111 open); conditional-verification evidence adjudication (child observations remain `UNRESOLVED`); credentialed monitoring; production WAL v4 or migration; independent cryptographic approval. The Codex Security scan in Issue #65 failed before analysis because its external service returned HTTP 402 for insufficient credits; this is not evidence of a repository vulnerability or a successful clean scan.
- HELIOS-NET remains a research-grade, pre-release Attack Surface Management and scanning framework, not a stable production release.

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
- PR #204 remains the candidate integration for Issue #185. Issue #185 must remain open until the PR is merged. PR #205's WAL-only change is superseded by the WAL fix already merged through #201. PR #203's handoff condensation is incorporated here; if #204 merges, #203 should be closed as superseded. PR #202 remains a design-only draft.
- No recurring scheduler or autonomous collection is enabled. No scope expansion, credential bypass, RiskScorer, TemporalAssetGraph, anomaly, ranking/scoring, or evidence-correlation algorithm changes were made. Exact-head CI remains the merge gate.


## 12. WAL v4 cryptographic work — checkpoint 2026-12-24

- Verified live `master` tip: `bad68e82df8ae14cbc13952db37816d90b5653fb` (the earlier section 3 snapshot claiming a different master SHA and Issue #185 open is stale; refresh it during the next handoff cleanup).
- Created Issue #206: WAL v4 standard AEAD design, compatibility, migration, and independent review.
- Proposal branch: `security/wal-v4-aead-design`; design commit: `cb8470bae4781cd2b8dc1d22d292548db6a93ddb`.
- Added `docs/WAL-V4-AEAD-DESIGN.md`: threat model, proposed library/AEAD selection criteria, key lifecycle, unresolved nonce gate, required verification, migration, release gates, and cryptographic change-control policy.
- No source code, WAL bytes, v1/v2/v3 readers, or existing cipher implementation was changed.
- Candidate direction is a maintained `cryptography` AEAD API (AES-256-GCM initial candidate); this is not yet approved. Nonce construction and crash/restart uniqueness remain explicit design gates.
- Do not implement the v4 codec or alter v1/v2/v3 cryptographic code until the algorithm/KDF/nonce/key-lifecycle ADR is reviewed and approved. Do not claim cryptographic assurance from CI alone.
- Important: section 3 above is stale regarding the current master SHA and Issue #185. Reconcile the whole status section against live GitHub before relying on it.


## WAL v4 research-track update — 2026-12-24

- Updated `docs/WAL-V4-AEAD-DESIGN.md` in PR #207 (latest design commit `e5f676aa09ffdcd54be0b2034219d3e5454d4825`).
- Added a mathematics/formal-methods track: formal security goals, nonce risk bounds, crash/recovery state-machine invariants, and possible EasyCrypt modeling.
- Clarified that physics does not replace cryptographic mathematics or justify a custom cipher. Post-quantum cryptography is a separate standards-led research topic only if the threat model requires it.
- Nonce choice remains unresolved: compare durable deterministic allocation, bounded random 96-bit nonces, and standardized misuse-resistant AEAD options. No arbitrary cap or counter scheme is approved yet.
- Still documentation-only. Do not change `core/wal.py` or v1/v2/v3 behavior until a cryptographic ADR is independently reviewed.


## WAL v4 nonce-risk checkpoint — 2026-12-24

- Added an illustrative birthday-bound calculation for random 96-bit nonces to `docs/WAL-V4-AEAD-DESIGN.md`: P(collision) ≈ q(q−1)/2^97, with example magnitudes at 2^20, 2^24, and 2^32 encryptions per key.
- These are collision illustrations only, not approved invocation limits; final limits must also account for GCM data-volume/security bounds and the applicable standard.
- Explicitly require fail-closed behavior if nonce uniqueness cannot be established, including after backup restore/snapshot rollback.
- Latest design commit: `d0b89c88537665ef6eb770fc6836a892b823016c`.
- PR #207 remains draft intentionally. Its previously observed PR checks all passed, but no independent cryptographic reviewer has approved the design. Do not enable v4 or modify the legacy codec.


## WAL v4 prototype direction — 2026-12-24

- Preferred isolated prototype candidate is now AES-256-GCM-SIV (RFC 8452) through the maintained `cryptography` AEAD API, rather than ordinary AES-GCM as the first choice. Rationale: WAL has crash/restore/concurrency failure modes; GCM-SIV is nonce-misuse resistant, though nonce reuse still degrades security and remains prohibited operationally.
- RFC 8452 is IRTF Informational, not Internet Standards Track. Do not describe it as an Internet Standard.
- The `cryptography` API documents AESGCMSIV from version 42.0.0; actual availability depends on the linked OpenSSL backend. No silent fallback is allowed.
- Added Issue #208 for an isolated compatibility, RFC-vector, tamper-test, Windows/Linux benchmark spike.
- Updated `docs/WAL-V4-AEAD-DESIGN.md` in commit `da77ae96fca3b5c7adee2854950d18a279df6e35`.
- No production source, `core/wal.py`, legacy codecs, or WAL data changed. This is a preferred prototype candidate, not a frozen format or production approval.


## WAL v4 isolated AEAD prototype implementation — 2026-12-24

- Added `core/crypto/wal_v4_aead.py`: thin AES-256-GCM-SIV adapter only. It requires a caller-supplied 32-byte key, 12-byte nonce, plaintext, and AAD. It does not generate nonces, derive keys, define frames, or integrate with TransactionalWAL.
- Added `tests/test_wal_v4_aead.py` with RFC 8452 Appendix C.2 AES-256 test vectors 1 and 2, AAD round-trip, tamper rejection, wrong-key rejection, input-length validation, and a 1 MiB round-trip.
- Pinned `cryptography==46.0.4` in development/CI dependencies only. It is not a runtime dependency for normal HELIOS-NET use.
- Locally verified both RFC 8452 expected ciphertext outputs using cryptography 46.0.4 in this environment. Full repository CI is pending on PR #207.
- The adapter raises a dedicated fail-closed error when the linked backend does not support AES-GCM-SIV; no fallback exists.
- `core/wal.py` remains unchanged. No WAL V4 writer, nonce allocator, key derivation, file format, or migration exists yet.
- Current head after this implementation: `bb2188811fccbdcda2d75247d87ff830797b897f`.


## 2026-12-24 — PR #209 merged; benchmark CI repaired

- PR #209 merged into `master` by squash as `ef7983dd8d5478255f049974e622e3bff6a63c9b` from exact head `8601e9d0262d22b2566acb337c7b3e251d6f5e84`.
- Before merge, repaired two benchmark-runner defects: optional `cryptography` imports are now deferred until the benchmark is executed, and the RFC 8452 vector verifier imports `AESGCMSIV` in its own scope.
- Exact-head checks all passed: Build Pipeline, Coverage, Security, Docker, Lint, and WAL v4 AEAD Compatibility and Benchmark. Both Ubuntu and Windows benchmark jobs passed, including RFC vectors and artifact upload.
- Benchmark remains measurement-only: AES-GCM is a comparator, not a fallback. The script does not measure WAL framing, KDF, nonce allocation, or production I/O.
- PR #207 remains draft and unmerged. Its exact head at this checkpoint is `cd4771834fa1095ceb01fe3347d03be3895dd661`; its observed Docker, Lint, Security, Coverage, and Build Pipeline runs passed. Independent cryptographic review remains mandatory before merge or production use.
- Current master tip: `ef7983dd8d5478255f049974e622e3bff6a63c9b`. The next action is to refresh PR #207 against this master state and rerun exact-head checks, without changing production WAL code.
