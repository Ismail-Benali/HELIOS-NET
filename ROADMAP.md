# HELIOS-NET :: Engineering Roadmap

This roadmap prioritizes correctness, authorization, and interoperability
before operator-facing features. Work is ordered by dependency, not by
visibility.

## P0 — Engineering foundation

| Priority | Work | State | Completion evidence |
|---|---|---|---|
| P0 | Unify architecture and documentation | **Done** | README, Architecture, API, and contributor guidance aligned with the current Python / Go / C / Rust boundaries; obsolete process descriptions and empty-result fallback guidance corrected (PR #68) |
| P0 | Review scope enforcement | **Done — enforced runners** | Asset discovery enforces requested ports internally; redirects validate scheme, authority, host, address, and destination port before follow-up; denied/malformed cases have regression tests (PR #68). This does not certify arbitrary plugins or direct socket code outside enforced runners. |
| P0 | Stabilize IPC and NDJSON contracts | **Done for validated contracts** | Go persistent-worker responses require valid summaries and request correlation; missing/invalid replies fail closed. Existing UTF-8 framing, SEE, timeout, and fallback contracts remain documented and CI-tested (PR #68) |

**Exit gate: PASSED — PR #68 merged to `master`.** Python tests, native
contract/build tests, lint, Docker, and supported-platform CI completed
successfully on Ubuntu and Windows. Authorization guarantees remain scoped to
the enforced runners; arbitrary plugins and direct socket code are not
certified by this milestone.

## P1 — Intelligence and engine consistency

| Priority | Work | State | Completion evidence |
|---|---|---|---|
| P1 | Unify C/Rust/Go engine interfaces | Done | `core/native_contract.py` is authoritative; one closed outcome-state set; capability entrypoints are tested; degraded and failed dispatches carry a reason. Closed by PR #55 and covered by `tests/test_capability_contract.py`. |
| P1 | Develop Asset Graph | Done | Stable asset identities, typed relationships, provenance, deduplication, isolated nodes, and reproducible graph exports (PRs #34, #35, #45). |
| P1 | Develop Risk Scoring | Done | Explainable factors, evidence references, confidence, severity, and deterministic scoring with regression fixtures (PR #33). |
| P1 | Directed and weighted graph analytics | Done | Rust CSR paths for weighted routing, PageRank, articulation points and bridges (ABI v3) with a Python reference and parity tests; capability contract and benchmarks cover both backends. |
| P1 | Behavioral anomaly analysis | Done | Deterministic, offline analysis of service-state flapping and same-time contradictions; versioned inputs/outputs, evidence references, diagnostics, CLI, and regression fixtures (PR #99). |
| P1 | Anomaly-aware risk scoring | Done | Endpoint-matched anomalies become explainable risk factors; duplicate suppression and legacy finding-only payload compatibility are tested (PR #101). |
| P1 | Evidence correlation | Done | Correlates evidence only across the same typed graph subject; preserves provenance, exact reuse occurrences, corroboration, and conflicts without mutating source evidence (PR #106). |
| P1 | Campaign-to-risk reporting | Done | Campaign findings flow through typed graph ingestion, behavioral analysis, risk scoring, and persisted JSON reports; out-of-scope evidence fails closed (PR #107). |
| P1 | Anomaly quality benchmark | Done — synthetic | Versioned labeled corpus and deterministic precision/recall/F1 evaluator; synthetic false-positive challenges are explicit and are not field-accuracy claims (PR #108). |
| P1 | Versioned serialized contracts | Done — v1 | JSON Schema Draft 2020-12 contracts, producer/consumer fixtures, compatibility rules, and breaking-change migration policy for observations, anomalies, graph, correlation, risk, and campaign reports (PR #109). |

**Exit gate:** equivalent inputs produce consistent normalized findings;
engine selection and fallback are visible in reports; every risk score can be
explained from evidence.

## P2 — Operator experience

| Priority | Work | State | Completion evidence |
|---|---|---|---|
| P2 | Dashboard | Deferred | Campaign list/detail, live state, backend health, errors, and scope visibility. Deliberately postponed until the analytics and monitoring contracts settle. |
| P2 | Interactive reports | Done | `helios report` builds a single-file offline report from a typed graph with asset/relationship filters, degree and evidence counts, escaped embedded JSON, and no network requests. Hosted filtering of live campaigns remains part of the dashboard item. |

**Exit gate:** the UI consumes versioned internal APIs and does not duplicate
business logic or bypass scope enforcement.

## P2 — Security and operational hardening

| Priority | Work | State | Completion evidence |
|---|---|---|---|
| P2 | WAL durability and cryptographic review | **Transaction atomicity, cross-process serialization, and key provisioning merged; archive/recovery runbooks delivered (PRs #176, #177, #179, #200)** | PR #172 fail-closed review, PR #173 integrity hardening, and PR #176 durable transaction markers are merged. PR #177 added a cross-platform advisory lock held from begin through commit/rollback, locks standalone append and startup replay, refreshes LSN under the lock, and adds spawn-based multi-process contention tests. PR #179 delivered atomic/durable key provisioning with verified Windows DACLs. PR #200 (Issue #188) delivers the monitoring archive/restore procedures and non-destructive torn-tail operator recovery with fault-injection tests. The versioned standard-AEAD migration and the independent cryptographic review remain open production gates. |
| P2 | Resource governance | **Partially implemented — PRs #169 and #181 merged** | Shared SQLite global pending cap (500), four active child leases, one lease per worker, cross-monitor orphan retirement, and bounded dry-run-first terminal-observation retention are implemented. PR #181 merged transactional per-host request-slot reservations for DNS and HTTP probes, keyed by normalized hostname and destination IP, across workers sharing one SQLite ledger; exact-head CI passed on both Linux and Windows. PR #183 inline-credential rejection and PR #190 bounded pre-discovery transient retry scheduling are merged. PR #199 implements deployment CPU/RSS hard limits (cgroup/Job-Object capability detection, fail-closed validation, bounded admission, cancellation, and telemetry). Provider-backed credential references and expiry/rotation, cross-database/fleet-wide rate governance, and broader resource measurements remain open. Issue #185 has a backend-neutral design baseline in `docs/DISTRIBUTED-REQUEST-GOVERNANCE.md`; implementation and two-process/two-database acceptance tests remain open. Monitoring requests are credential-free. Recurring monitoring remains disabled. |

## P3 — Continuous asset monitoring

| Priority | Work | State | Completion evidence |
|---|---|---|---|
| P3 | One-shot authorized monitoring | **Implemented — recurring mode disabled** | Durable parent run lifecycle, scope-fingerprinted snapshots, SQLite ledger, leases, idempotent queue, progress/recovery, bounded one-shot collector execution, typed DNS outcomes, immutable staged candidates, and lease/fencing-protected commit are implemented (including PR #148 and subsequent merged increments). This does not enable recurring scheduling. |
| P3 | Standard asset-runner typed DNS | **Implemented — PR #161 merged** | The campaign asset runner now uses the cancellable typed A/AAAA resolver instead of the OS `getaddrinfo()` default. It preserves per-family outcomes and stale metadata, never probes stale answers, marks partial DNS incomplete, and permits explicit internal-resolver injection. |
| P3 | Conditional verification | **Parent-owned execution, lineage validation, and unresolved summary implemented** | PR #157 adds the durable bounded child queue, PR #159 fences child work by parent lifecycle, PR #163 adds the one-shot scope-aware executor and immutable provenance-bearing observations, PR #165 wires explicit parent requests and non-adjudicating summaries, and PR #170 validates source-evidence lineage. Evidence conflict adjudication remains open. |
| P3 | End-to-end monitoring scenario | **Monitoring-to-report path covered; broader recovery/reference scenarios open** | PR #165 adds the offline parent/child execution path; PR #170 validates source-reference lineage; PR #171 adds monitoring-to-campaign report integration and anomaly-linked risk rationale assertions. Remaining work is conflicting-evidence adjudication, crash/recovery across process boundaries, and reference-dataset evaluation. |

**Exit gate:** the one-shot collector must remain scope-bound and lease-fenced.
Parent/child lifecycle checks, explicit parent-owned request orchestration,
source-reference lineage validation, and monitoring-to-report integration are
implemented. PR #181 merged shared per-host request-slot reservations for DNS and
HTTP probes across workers using the same SQLite ledger; exact-head CI passed on
Linux and Windows. Post-merge validation also passed on master commit
`b3d0e8d`: Build Pipeline, Lint, Coverage, Security, and Docker all succeeded. Recurring network collection remains disabled until deployment
CPU/RSS governance, provider-backed credential expiry/rotation (inline secrets are rejected and credentialed collection is disabled), complete clock-skew/partial-failure
policy, broader failure/cancellation measurements, and operator policy review
are implemented and tested. Global queue/worker caps and bounded operator-invoked retention are
implemented by PR #169.

Offline snapshot and drift contracts live in `engine/monitoring.py`; durable
SQLite persistence and checkpoints live in `engine/monitoring_store.py`. The
one-shot collector/worker lives in `engine/monitoring_collector.py` and
`engine/monitoring_worker.py`. The verification child queue lives in
`engine/verification_queue.py`. These components do not enable recurring
scheduling or unrestricted discovery.

## Current implementation notes

- Initial P0 scope and contract hardening was merged in PR #31. The follow-up P0 audit and remediation is now merged in PR #68; the current P0 exit gate passed Ubuntu and Windows CI.
- Graph analytics are available on both the Rust core and Python: the same
  directed/weighted inputs produce the same route, ranking and cut points, and
  only the reported engine changes. The native core is an accelerator, never
  a prerequisite.
- The Go scanner is a process/NDJSON component. The C core supports both a
  line-oriented JSON process interface and an in-process shared-library FFI
  path. Rust is exposed through a C ABI. These components do not share one
  transport protocol.
- Empty port allowlists currently retain backward-compatible any-port
  semantics for an otherwise authorized target. Explicit port lists are
  recommended for least-privilege engagements.
- Evasion, endpoint bypass, and stealth expansion are not roadmap priorities.
  The project should first demonstrate reliable, auditable, authorized
  discovery and analysis.
- Release status is pre-release (`v2.0.0-beta.1`). The earlier `v2.0.0` tag was
  withdrawn so no one reads a stable version number into a tree whose interfaces
  are still moving; no release is frozen and none is supported for production.

- The explainable risk-scoring increment is merged into `master` (PR #33).
- The typed Asset Graph model (PR #34) and scope-bound HTTP discovery ingestion
  (PR #35) are merged. The discovery summary emits the typed graph alongside
  legacy findings.
- The CLI can export the graph with `assets --graph-output` and analyze it with
  `graph analyze`. The versioned Rust topology projection maps native indices
  back to typed asset IDs while retaining the directed relationship ledger and
  evidence in Python.
- The Rust ABI and its legacy undirected analytics contract remain unchanged.
  This increment does not claim directed graph analytics or full polyglot
  graph parity.
- Dedicated DNS record and service-discovery graph adapters are merged (PR #45).
  They expand names only through Certificate Transparency and scoped
  resolution, drop every answer outside the authorized scope before a socket
  is opened, and record typed evidence (TTL, records, service endpoints).
  This closes the dedicated DNS/service adapter gap for the P1 asset graph.
- TLS observations now include a SHA-256 certificate fingerprint. The typed
  graph records certificate identity and a directed certificate_for edge to
  the observed host, with bounded certificate metadata and evidence provenance.
- Repository hygiene was tightened (PR #49): private security reporting, a
  documented threat model, issue templates, a 60-second local quickstart, and a
  ruff pre-commit hook aligned with the CI version.
- The capability contract is authoritative: `core/accel.py` derives each
  backend's advertised capabilities from `core/native_contract.py`, every
  capability names a tested entrypoint, `helios doctor` prints the matrix, and
  normalized outcomes use one closed state set. This closes the P1 engine
  interface item.
- Behavioral analysis is deterministic and offline. The current rule set
  identifies repeated service-state flapping and same-time endpoint
  contradictions; confidence is a rule-engine value, not a calibrated
  probability. See `docs/BEHAVIORAL-ANOMALIES.md` and the `helios anomalies`
  command.
- Evidence correlation operates on typed graph identity, preserves evidence,
  and reports corroboration, conflicts, and exact evidence-ID reuse. It does
  not infer that different source labels are statistically independent.
- Campaign analysis now persists an evidence-backed risk report in campaign
  metadata and the normal JSON export. Analysis is offline after collection;
  target, host, IP, and port scope is checked before supplied evidence is
  ingested. See `docs/CAMPAIGN-RISK-PIPELINE.md`.
- The synthetic anomaly benchmark is a controlled regression corpus, not a
  field-accuracy estimate. Its maintenance, clock-skew, and fingerprint
  ambiguity cases intentionally expose false-positive behavior.
- Serialized v1 contracts are defined by JSON Schema Draft 2020-12 under
  `schemas/`. Additive optional fields are compatible; changes to required
  fields, types, nullability, units, normalization, or semantics require a
  new schema version and a documented migration window.


## Current state correction — 2026-12-16

The implementation status above supersedes older historical descriptions in
this document that refer to the child queue as proposed or awaiting PR review.
PR #157 is merged. The queue is durable infrastructure, not an end-to-end
verification system.

PR #159 subsequently closed the parent/child lifecycle race at child claim,
active-operation assertion, and completion; PR #163 extends this fence to the
parent candidate's committed state and adds the one-shot child executor. The
remaining gate is explicit parent-owned request orchestration and aggregation.
The parent remains the only authority that may interpret child observations
and commit monitoring state.

The roadmap and persistent handoff are the companion status documents. No
algorithm changes are authorized by this documentation update.


## Current implementation checkpoint — 2026-12-16

- PR #158 synchronized the persistent handoff, monitoring contracts and roadmap.
- PR #159 closed the parent/child lifecycle race at child claim, operation
  assertion and completion. This does not create a verification executor or
  renew either lease.
- PR #160 enforces the existing 16-byte minimum for WAL environment keys. The
  independent WAL cryptographic review and any AEAD migration remain open.
- PR #161 is merged; the standard `asset_runner` now uses the typed cancellable
  A/AAAA resolver, preserves partial-family status, and supports internal DNS
  resolver injection.
- PR #163 is merged as `f87e8c07831206fa8502f75414723b869b99779b`.
  Its one-shot executor loads the immutable staged parent candidate and both
  leases, stores immutable provenance-bearing observations, and leaves all
  outcomes UNRESOLVED.
- No RiskScorer, TemporalAssetGraph, anomaly, ranking, or evidence-correlation
  algorithm changes are part of these increments. Recurring scheduling remains
  disabled.



## Current implementation checkpoint — 2026-12-16 (follow-up)

- PR #161 merged as `9abf1f1e90be6216d320e3bc499c8c99d5002721`; the
  standard `asset_runner` now uses the typed dual-stack resolver.
- PR #163 merged as `f87e8c07831206fa8502f75414723b869b99779b`. Its one-shot
  executor loads the immutable staged parent candidate under the child
  lease, enforces both lease boundaries and the parent candidate's uncommitted
  state, persists append-only provenance-bearing observations with digest
  checks, and never marks an observation confirmed or contradicted.
- Parent-owned explicit execution and unresolved summary are implemented.
  Source-reference lineage validation, broader end-to-end/report scenarios,
  global resource governance, and WAL cryptographic review remain open.
- No scoring, graph, anomaly, ranking, or evidence-correlation algorithm
  changed. Recurring scheduling remains disabled.



## Current implementation checkpoint — 2026-12-16 (parent verification)

- PR #165 merged as `432d480b2dc8ba6a95876c1791982101bb6f5439`. It adds
  explicit parent-run verification requests (maximum five), idempotent
  parent-scoped child execution, commit blocking while child tasks are pending,
  and a compact parent-owned summary.
- The end-to-end test covers authorized baseline → parent collection → staged
  candidate → explicit child task → immutable observation → unresolved parent
  summary → parent commit.
- The summary preserves conflicts and provenance but does not adjudicate.
  Source-observation references are checked for task/request identity but still
  need lineage validation against originating evidence.
- Global resource governance, broader report/reference-dataset scenarios, and
  independent WAL cryptographic review remain open. Recurring scheduling stays
  disabled; no scoring, graph, anomaly, ranking, or correlation algorithms
  changed.

## Resource governance checkpoint — 2026-12-16

- PR #165 integrated explicit parent-owned verification requests and summaries. Parent commits remain blocked while child tasks are queued/running; complete and partial observations remain UNRESOLVED pending a future approved adjudication policy.
- PR #166 synchronized the handoff and roadmap with that integration.
- PR #168 adds a global pending-task ceiling (500), a shared four-worker active-lease ceiling, one active child lease per worker identity, and cross-monitor retirement of tasks whose parent is no longer active.
- PR #168 also adds operator-invoked terminal-observation retention: dry-run by default, bounded batches, and no automatic scheduler. CPU/RSS controls, request-rate budgets, credential lifecycle, end-to-end report validation, and independent WAL cryptographic review remain open.
- The increment is delivered via the replacement branch feat/verification-resource-governance-rebased: PR #168's original branch conflicted with the master documentation synchronization, had no CI on its final head, and was closed as superseded. Do not treat this checkpoint as merged or production-ready until the exact-head workflows pass on the replacement PR and it is merged.
- No RiskScorer, TemporalAssetGraph, anomaly, ranking/scoring, or evidence-correlation algorithms changed. Recurring scheduling remains disabled.


## Resource governance checkpoint — merged 2026-12-17

PR #169 is merged to `master` as
`5918c7fd8f6bbd793c6a591fed8717c41f275382`. It implements a global pending
verification-task cap (default 500), a shared four-active-child-lease cap,
one active child lease per worker identity, cross-monitor retirement of
inactive-parent tasks before capacity accounting, and operator-invoked
terminal-observation retention (dry-run by default; bounded batches of 1,000
by default and 10,000 maximum).

The exact PR head `f337cdc97f05cc6184e3081bb37de67bd1c418fe` passed Build
Pipeline (Linux/Windows and native wheels), Coverage, Lint, Security, and Docker.
Optional signing, release-image publishing, benchmark, and conditional
platform-specific steps were skipped, not passed.

Still open: deployment CPU/RSS limits, per-host request-rate budgets,
credential lifecycle, broader
end-to-end/report/reference-dataset scenarios, and independent WAL
cryptographic review. Recurring monitoring remains disabled. No protected
scoring, graph, anomaly, ranking, or evidence-correlation algorithms changed.


## Source evidence lineage — merged (PR #170)

<badge color="success">Done</badge>

Merged to `master` as
`7ccb1bbbd4770c6e40e9ec4a03c5305fc413a562`. PR #170 exact head
`c3d26660aa7b091f068530a17f226fd9c321a44c` passed Build Pipeline
(Linux/Windows), Coverage (1,450 tests), Lint, Security, Docker, and SQLite
Persistence Baseline.

Source observation IDs are validated against evidence in the parent baseline
and candidate graphs before enqueue, before child collection, and during
parent summary generation. Evidence IDs are recomputed from their canonical
content, and child observations retain source metadata and graph occurrences.
This does not infer source independence or adjudicate conflicts; child results
remain `UNRESOLVED`.

Remaining work: broader reference-dataset scenarios,
deployment CPU/RSS limits, per-host request-rate budgets, credential lifecycle,
and independent WAL cryptographic review. Recurring monitoring remains
disabled; protected analysis algorithms remain unchanged.


## Monitoring-to-campaign report integration — merged (PR #171)

<badge color="success">Done</badge>

Merged as `7903ebee83e737dfff83b42caf302b1ace453598`. Exact PR head
`f2aa6a255170a90773fa9ba45d92062cd8b573b0` passed Build Pipeline
(Linux/Windows), Coverage, Security, and Docker.

The monitoring integration test now exercises baseline → parent collection
→ child verification → unresolved parent summary → offline campaign risk
report. It asserts service-state flapping, evidence correlation, anomaly-linked
risk rationale, and serialization while preserving the child's `UNRESOLVED`
state. Test-only change; no production algorithms changed.

Remaining: broader reference-dataset/failure-recovery scenarios, deployment
CPU/RSS and request-rate budgets, credential lifecycle, and independent WAL
cryptographic review. Recurring monitoring remains disabled.


## WAL cross-process serialization — merged 2026-12-18 (PR #177)

PR #177 merged to `master` as `0d691524a4f73ed9389a86cd8e81b97d318c34e4`.
All five required exact-head workflows passed before merge, and all five
post-merge workflows passed on the merge commit: Build Pipeline, Coverage,
Security, Lint, and Docker. Linux Go race detection, C ASan/UBSan, Windows
build/test, and both native-wheel jobs passed. Optional/skipped jobs are not
counted as passing.

The WAL now serializes cooperating processes through an adjacent advisory
lock file (POSIX `flock`; Windows `msvcrt.locking`). Transaction lock lifetime
overs validation through durable commit; standalone append and startup replay
use the same lock. The four-process/32-transaction test verifies record
preservation and unique contiguous LSNs. This does not protect against external
writers that ignore the lock file.

Remaining WAL production gates: atomic/durable key provisioning and verified
Windows DACLs; operator recovery for incomplete/torn transaction tails; and a
separately versioned standard-AEAD format plus offline migration. No existing
WAL on-disk framing/encryption format changed in PR #177. Recurring monitoring
remains disabled, and protected analysis algorithms remain unchanged.


## Performance workstream closure and next WAL gate — 2026-12-18

Issues #138 (SQLite persistence profiling) and #145 (complete-snapshot
reconciliation profiling) are closed as completed. SQLite work was delivered
through merged PRs #139, #140, #142, #143, and #144. Temporal reconciliation
optimization was delivered through PR #147; its exact head passed the
full seven-workflow validation, including the dedicated profile. The 500-cycle
growing-workload reconciliation time fell 79.7%; the stable-workload overhead
remains documented. Do not pursue further persistence or graph optimization
without a new representative workload and measured justification.

The next WAL task is tracked in Issue #178: atomic/durable key provisioning and
verified POSIX permissions / Windows DACLs. This is separate from versioned
AEAD migration and operator recovery of incomplete tails. No existing WAL
format changes, protected algorithm changes, or recurring monitoring are
authorized by this checkpoint.


## WAL key provisioning — PR #179 (2026-12-18)

Issue #178 and PR #179 are complete. PR #179 was merged to
`master` as `f8f0e9b86c305f58d2d41a5474ba38f3f89d4986`. Exact-head CI and
all five post-merge workflows passed, including Linux and Windows build/test
jobs and the native Windows DACL integration test. The implementation
serializes key resolution under the WAL process lock, creates keys exclusively,
verifies POSIX mode/ownership or a protected Windows owner+SYSTEM DACL,
handles short writes, fsyncs the key and POSIX parent directory where
supported, and fails closed on permission or durability errors. Malformed keys
are atomically replaced only when the WAL is empty; non-empty WALs fail closed.
`docs/WAL-KEY-SECURITY.md` documents the threat model and recovery policy.

The WAL on-disk format and encryption bytes are unchanged. Remaining WAL gates
are independent cryptographic review/versioned AEAD migration and operator
recovery for torn transaction tails. Protected algorithms remain unchanged,
and recurring monitoring remains disabled.


## Operational stability checkpoint — 2026-12-18

- PR #189 merged the operational design contracts for Issues #185–#188. The document is a design baseline, not proof of implementation.
- PR #190 merged as `9bcdae1f808baf9984ae7398195bd9b21d0aeee3`. Exact PR head `f16b9f009cb46943606e9956a9b9ca5a6a1f618a` passed all six required workflows: Build Pipeline, Coverage, Lint, Security, Docker, and SQLite Persistence Baseline.
- PR #190 implements explicit transient-error classification, capped exponential backoff with jitter, durable not-before scheduling, and bounded attempt/elapsed budgets. Automatic retry is restricted to pre-discovery failures with no staged candidate. Partial outcomes remain non-actionable; no background scheduler is enabled.
- Issue #187 was subsequently closed on 2026-12-22 by PR #196 (see the boot-epoch checkpoint below); the wall/monotonic clock semantics, clock-jump handling, and crash/lease-reclaim fault tests it called for are delivered.
- Delivery order adopted on 2026-12-22: implement #186 hard CPU/RSS enforcement next, then #188 SQLite archive/restore plus non-destructive WAL recovery, then #185 distributed fleet-wide request reservations without weakening delegation boundaries, and finally the end-to-end reliability scenarios (conflicting-evidence adjudication, cross-process crash/recovery, reference-dataset evaluation). Exact-head CI and platform integration evidence are required for each.
- Independent WAL cryptographic review and a separately versioned AEAD migration remain separate production gates. Do not alter the existing WAL format or crypto in these operational increments.
- Recurring monitoring remains disabled; Dashboard remains deferred; protected analysis algorithms remain unchanged.


## Boot-epoch lease fencing and clock semantics — merged 2026-12-22 (Issue #187 closed)

Issue #187 is closed as completed. Two production increments, four dependency
bumps, and one documentation synchronization landed on `master` on 2026-12-22:

- PR #191 merged as `b234830029320ebd84bd70535e8de34304843994` (exact head `f18cd71`, CI-validated including Windows): the foundation slice — boot-epoch identity and a validated monotonic clock accessor.
- PR #196 merged as `4fc7ee64617a1735339ac17bdda23de78b0b26e8` and closed Issue #187: schema v6 boot-epoch lease fencing. `register_boot_epoch()` maintains the singleton epoch table; `monitoring_leases`/`monitoring_runs` carry `boot_id`; acquire/renew/release/claim/`commit_cycle()` validate owner, token, and boot id together; reboot recovery is transactional (stale leases deleted under audit `scheduler_lease_boot_reset`, interrupted runs requeued preserving staged candidates under audit `monitoring_run_boot_recovered`, stale host slots cleared). Backward clock tolerance is configurable 0–60 s, strict zero by default: within tolerance the observed wall clock is clamped to the watermark without extending any lease; forward jumps are accepted as-is. CI: all 20 checks green on the exact head `f5f48a28`, including Windows; Build Pipeline run 50955617029. Local: 1394 passed / 125 skipped; covered by `tests/test_monitoring_boot_epoch.py` (9 tests) and `tests/test_monitoring_store_migrations.py`.
- Dependency bumps merged the same day: mypy 2.5.0 (#192, `777f3611`), ruff 0.17.8 (#193, `44183071`), pytest-asyncio 1.5.0 (#195, `8753c43d`), PyYAML 6.0.5 (#194, `2c40ae44`; dependabot rebased its own branch to resolve the requirements-dev conflict).
- PR #197 merged as `2b9ddf77fa68c18abee5e6a85592163009a535c`: `docs/SESSION_HANDOFF.md` and `docs/CONTINUOUS-MONITORING.md` now describe the discovery step as it is implemented — an operator-invoked one-shot worker calling `engine.monitoring_collector.collect_authorized_assets()` under the current lease — and document the v6 fencing and clock semantics. This roadmap update completes that documentation truth pass.


## Adopted risk-closure order — 2026-12-22

The operator-approved order for the next phase (closing engineering risks):

1. P0 — Unify engineering truth (roadmap, handoff, and monitoring contracts describing the code as implemented): completed 2026-12-22 via PR #197 and this roadmap synchronization.
2. P1 — Resource Governance: close #186 with OS-level CPU/RSS limits and cancellation.
3. P2 — Storage Recovery: close #188 with SQLite archive/restore and non-destructive WAL recovery, including interruption tests.
4. P3 — Distributed Governance: study and close #185 without weakening delegation boundaries and without silent fallback to a local limiter.
5. P4 — End-to-end Reliability: complete the monitoring, recovery, and conflicting-evidence scenarios and evaluate them on a reference dataset.

Recurring monitoring remains disabled throughout; protected analysis algorithms
remain unchanged; the independent WAL cryptographic review and the versioned
AEAD migration remain separate production gates.


## Runtime worker CPU/RSS governance — 2026-12-23 (Issue #186 closed by PR #199)

Issue #186 is delivered by PR #199 (`feat/worker-runtime-budgets`), which adds
`engine/worker_budgets.py` and wires cancellation into both one-shot workers:

- `WorkerBudgets` validates portable deployment configuration strictly: max
  worker processes, CPU budget in cores, RSS ceiling in bytes, queue
  backpressure, and cancellation grace period. Unknown keys and bools posing
  as integers are rejected.
- `detect_hard_limit_capability()` reports the platform boundary: Linux
  cgroup v2 (`cpu.max`/`memory.max`) or v1 (`cpu.cfs_quota_us`/
  `cpu.cfs_period_us`, `memory.limit_in_bytes`), Windows Job Objects, or
  explicit unsupported.
- `validate_startup_budgets()` fails closed (`HardLimitsUnavailableError`)
  when a requested hard limit cannot be enforced: an unlimited cgroup, or a
  cgroup cap looser than the request, cannot enforce the requested ceiling.
  Only an explicit `non_production_override` permits unenforced operation,
  reported as `unenforced_non_production_override`; sampled RSS is never
  accepted as a hard cap.
- `create_hard_limited_process()` spawns worker processes under the platform
  boundary: Linux validates the deployment cgroup before spawning; Windows
  assigns the child to a Job Object with `JOB_OBJECT_LIMIT_PROCESS_MEMORY`
  and a CPU-rate hard cap; wrong-platform mechanisms fail closed.
- `WorkerAdmissionGate` bounds concurrent worker admissions; waiting
  requests are rejected once `queue_backpressure` is reached or the bounded
  wait (default: the cancellation grace period) expires.
- `WorkerCancellationToken` is checked before every pacing and host-request
  network boundary in `run_next_monitoring_cycle()` and
  `run_next_verification_task()`. After cancellation no DNS/probe callback
  runs; the claimed run, its staged candidate, and the claimed child task
  stay recoverable under their lease fences instead of being recorded as
  failed.
- `WorkerResourceTelemetry` reports peak RSS, CPU time, queue wait, and
  cancellation latency as measurements with `hard_limit: False`.

`tests/test_worker_budgets.py` covers configuration validation, cgroup
parsers, real platform capability detection, fail-closed validation,
platform-boundary spawning (the Linux job validates cgroup-bounded spawning;
the Windows job proves Job Object memory enforcement with a
bounded-allocation kill test), off-platform fail-closed dispatch, bounded
hard-kill termination, cancellation idempotency, no post-cancel network
callbacks with preserved lease-fenced recoverable state, admission
backpressure and bounded timeout, and telemetry reporting. No test is
skipped; each CI platform executes the path it supports. The Linux branch
of the platform-boundary test uses a synthetic cgroup capability at least
as tight as the request; a looser platform cap cannot enforce the
requested ceiling and fails closed. Exact-head CI on the PR head is the
merge gate. The new test module's import grouping follows the repository's
isort first-party layout.

No scheduler or recurring monitoring is enabled. No RiskScorer,
TemporalAssetGraph, anomaly, ranking/scoring, or evidence-correlation
algorithm changed. Provider-backed credentials, cross-database/fleet-wide
rate-governance implementation (#185) remain open. Issue #188 is delivered by merged PR #200 (`031496a47a52d08f0bdc1a22c7f6d546a2cd18d3`); independent WAL cryptographic review and versioned AEAD migration remain separate production gates.


## Monitoring archive and WAL recovery — 2026-12-24 (Issue #188, PR #200)

Issue #188 is delivered by PR #200 (`feat/monitoring-archive-recovery`),
which adds `engine/monitoring_archive.py`, `core/wal_recovery.py`, the
runbook `docs/OPERATIONS-ARCHIVE-RECOVERY.md`, and the fault-injection
suites `tests/test_monitoring_archive.py` and `tests/test_wal_recovery.py`:

- Ledger archival is quiesce-gated and uses SQLite's online backup API
  exclusively; the main database file is never copied ad hoc.
  `check_quiesce()`/`wait_for_quiesce()` report active lease and queued/
  running run blockers with a bounded, injectable-clock wait that fails
  closed on timeout; expired leases count as drained.
- `archive_ledger()` composes the quiesce gate, backup-API snapshot, and
  verification (integrity_check, foreign_key_check, schema version, per-table
  row counts, checkpoint continuity against the source) into one operator
  procedure. A failed copy is removed; existing destinations are refused.
- `restore_archive()` restores into a new isolated directory and is verified
  against the backup (row counts and checkpoints must match exactly) before
  the restore is reported; existing targets are refused.
- No deletion, pruning, or rewriting of ledger history exists in the module;
  retention stays an operator decision documented in the runbook.
- `diagnose_wal()` walks a damaged encrypted WAL read-only and classifies torn
  frame headers, invalid frame lengths, torn payloads, authentication
  failures, invalid payloads, transaction-envelope violations, and incomplete
  transaction tails; it reports the durable committed prefix offset and a
  source digest, and never modifies the source log, its key file, or its lock
  file, and never mints keys.
- `recover_wal_copy()` is the separate operator-approved action
  (`operator_approval=True` required): it writes a recovered copy containing
  only the durable committed prefix, copies an existing key file verbatim
  (never regenerating key material), verifies the copy replays exactly the
  diagnosed committed records, and records the discarded byte range and
  reason in a sidecar report. The source is never truncated, rewritten, or
  re-keyed; failed copies are cleaned up.
- Fault-injection coverage (no skips, platform-neutral): process kill
  mid-transaction and mid-write (spawn children, `os._exit`), interrupted
  commit markers, power-loss truncation, torn payloads, tampered ciphertext,
  disk-full cleanup, backup during uncommitted writes, hot-journal rollback
  after a killed writer, reference row-loss and checkpoint-regression
  detection, and overwrite refusal at every destination.

The WAL on-disk format and cryptographic construction are unchanged; the
versioned standard-AEAD migration and independent cryptographic review remain
separate gates. PR #200 merged to `master` as
`031496a47a52d08f0bdc1a22c7f6d546a2cd18d3` after exact-head Linux/Windows
build/test, native wheels, Ruff, strict Mypy, coverage, CodeQL, Trivy, Docker,
and SQLite persistence checks passed. Post-merge master validation exposed a
Windows-only floating-point clock regression tracked in PR #201. No scheduler
or recurring monitoring is enabled, and no protected analysis algorithm
changed.
