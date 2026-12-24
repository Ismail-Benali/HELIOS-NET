# Distributed Request Governance — Design Contract (Issue #185)

**Status:** implemented behind explicit dependency injection; Redis is optional and single-primary only. Recurring monitoring remains disabled.  
**Scope:** operator-invoked, explicitly authorized monitoring and verification workers.  
**Non-goals:** enabling recurring scheduling, changing discovery algorithms, bypassing ScopeEnforcer, or changing existing SQLite ledger semantics.

## 1. Problem statement

The current `MonitoringStore.reserve_host_request_slot()` serializes request pacing across workers that share one SQLite database. It does not coordinate processes that use different SQLite files, separate hosts, or separate deployments. A fleet can therefore exceed a budget even though every local ledger is behaving correctly.

Issue #185 requires a backend-neutral atomic reservation contract and an optional shared coordinator. Local SQLite remains the default single-host implementation. Distributed mode must fail closed: it must never silently fall back to a process-local or per-database limiter.

## 2. Invariants

1. **Authorization precedes reservation.** ScopeEnforcer and the worker's current parent/child lease and fencing checks must pass before any reservation call. A denied target must cause zero coordinator and network activity.
2. **One logical request, one reservation identity.** Every request boundary supplies a stable, opaque `reservation_id`. A retry of the same logical request reuses that ID. A duplicate returns the original reservation; it must not consume a second slot. Reusing an ID with a different namespace, host, or budget is a conflict and fails closed.
3. **Atomic global + host admission.** A distributed reservation atomically reserves both the namespace-wide budget and the normalized destination budget. Neither half may be committed independently.
4. **Coordinator time is authoritative.** Distributed slot ordering is computed by the coordinator, never by client wall clocks. Client monotonic time is used only to bound local waiting against the collection deadline.
5. **No silent downgrade.** If distributed mode is required and the coordinator is unavailable, times out, reports clock/state uncertainty, or rejects a reservation, no DNS or probe callback may run. SQLite is not a fallback.
6. **Conservative uncertainty.** If a request may have been reserved but the client loses the response, retry with the same reservation ID. An uncertain reservation is not cancelled or replaced with a fresh ID.
7. **Existing behavior remains compatible.** SQLite remains the default for single-host deployments and preserves the current 100 ms per-host pacing semantics unless an operator explicitly configures different budgets.
8. **No autonomous scheduling.** This work does not enable recurring monitoring or autonomous network collection.

## 3. Backend-neutral contract

Introduce a small protocol in the monitoring infrastructure (proposed module: `engine/request_governance.py`):

- `RequestBudget`: validated `namespace`, `global_min_interval_seconds`, `host_min_interval_seconds`, and bounded reservation/idempotency retention.
- `RequestReservation`: `reservation_id`, normalized `host_key`, `scheduled_at` (coordinator-relative result), and `wait_seconds`.
- `RequestGovernanceBackend.reserve(...)`: atomic, idempotent reservation for one logical request.
- `RequestGovernanceError`: typed fail-closed errors for unavailable, timeout, clock/state uncertainty, idempotency conflict, and capacity exhaustion.

The contract accepts a caller-provided reservation ID and returns a delay. It does not sleep. Workers retain responsibility for cancellation checks, lease revalidation, deadline enforcement, and waiting. The gate must revalidate the relevant lease after waiting and immediately before entering the resolver/probe callback.

The SQLite adapter delegates to the existing transactional reservation implementation and remains explicitly single-ledger. It must not claim cross-database or fleet-wide coordination. A compatibility wrapper may preserve existing call signatures while the worker call sites migrate to the protocol.

## 4. Distributed adapter decision

The first optional adapter may use Redis with a server-side Lua script, provided the deployment contract is explicit:

- The script obtains time from Redis `TIME`; client timestamps are not accepted as scheduling authority.
- Global and per-host next-available timestamps, idempotency records, and the coordinator state marker are updated atomically.
- All keys use a common Redis Cluster hash tag derived from the validated namespace, so one script invocation is single-slot.
- Idempotency records store a fingerprint of namespace, normalized host, and both budget values. Exact duplicates return the original scheduled time; mismatched reuse fails.
- TTLs must outlive the scheduled wait plus the configured idempotency-retention window. Expiring a key while a reservation is queued must not reopen capacity early.
- A coordinator identity/state marker is checked before admission. A Redis restart, promotion, or state-identity change that cannot prove reservation continuity places the namespace in a fail-closed state pending operator reconciliation.
- Redis connection, command, and script timeouts are bounded. Credentials are supplied through the deployment's secret mechanism, never inline in monitoring request payloads or logs.

**Consistency limitation:** Lua gives atomicity on one Redis primary, but ordinary Redis asynchronous replication/failover can lose acknowledged writes. Therefore a generic Redis deployment must not be described as a linearizable fleet-wide limiter across failover. The initial Redis adapter is acceptable only with a documented single-authoritative-primary operating model and fail-closed coordinator-identity changes. If the deployment requires a strict global cap across automatic failover, use a coordinator with a linearizable/consensus-backed write contract (or a transactional database implementation) rather than claiming Redis replication alone provides that guarantee.

The adapter remains optional. No Redis dependency is imported by the default SQLite path; any client library belongs in an explicit optional extra.

## 5. Budget and key semantics

- `namespace` identifies the shared policy domain (for example, one authorized deployment or engagement boundary), not an individual worker or SQLite file. Workers that must share a global cap must use the exact same namespace.
- `host_key` uses the same normalization contract as the SQLite limiter: trim whitespace and terminal dot, IDNA-normalize DNS names, canonicalize IPv4/IPv6, and reject malformed names, zone ambiguity, or overlong values.
- `global_min_interval_seconds` and `host_min_interval_seconds` are explicit operator policy. The first limits all reservations in a namespace; the second limits reservations for one normalized host. Values are finite, bounded, and versioned with the policy.
- A reservation is admitted at the later of the next global slot and next host slot. Both next-slot watermarks advance atomically from that scheduled time.
- Namespaces must be separated between unrelated authorization domains; sharing a namespace is an explicit decision to share capacity, not permission to share scope.

## 6. DNS and HTTP accounting

The current worker gate is invoked at the resolver/host-request boundary. One invocation of `resolve_typed()` may issue A and AAAA wire queries and internal retries. The current integration therefore accounts for **one resolver invocation**, not each underlying DNS packet. This distinction must be explicit in configuration and telemetry; it must not be marketed as a wire-query limiter.

If a future requirement needs per-wire-query accounting, the resolver must expose a query-level reservation callback (including family and retry attempt) and that API change must be separately tested. Do not infer the number of wire queries from the number of returned address records.

HTTP redirects must reserve against the normalized destination host/IP at every actual follow-up request, not merely the original URL. The authorization and destination checks remain before reservation.

## 7. Failure and cancellation semantics

| Condition | Required behavior |
|---|---|
| Coordinator unavailable / connection refused | Fail closed; no network callback |
| Coordinator call exceeds configured timeout | Fail closed; preserve reservation ID for safe retry |
| Response lost after possible reservation | Retry only with same ID; return original reservation |
| Same ID, different host or budget | Idempotency conflict; fail closed |
| Backward coordinator-time movement | Mark namespace uncertain; fail closed until operator recovery |
| Coordinator identity changes / failover cannot prove continuity | Fail closed; no implicit state reset |
| Deadline cannot accommodate returned wait | Stop before DNS/probe; do not issue request |
| Cancellation before reservation | Do not reserve |
| Cancellation after reservation | Do not issue request; reservation remains consumed conservatively |
| Lease expires while waiting | Revalidation fails; do not issue request |

A reservation is not a lease and does not authorize a target. Scope and lease fencing remain independent, mandatory gates.

## 8. Observability

Emit bounded structured outcomes: backend type, namespace identifier (or configured non-secret alias), reservation result, wait duration, timeout/error class, and coordinator identity epoch. Avoid logging raw credentials or full target inventories. Host-level telemetry should be opt-in or privacy-reviewed because it can reveal the authorized asset set.

Counters should distinguish successful reservations, idempotent replays, fail-closed denials, timeouts, coordinator-state changes, and deadline exhaustion. Metrics are measurements, not proof of a hard limit.

## 9. Test and rollout gates

### Contract/unit tests
- Same ID + same request returns the same slot without consuming another.
- Same ID + changed host, namespace, or budget fails.
- Namespace isolation is deterministic.
- Host normalization matches SQLite behavior for IDNA, IPv4, and IPv6.
- Global and per-host constraints are both enforced atomically.
- Invalid budgets, malformed host keys, and capacity exhaustion fail closed.
- Backend timeout/outage/cancellation never calls DNS or probe.
- Lease expiry during wait prevents the callback.
- Existing SQLite behavior and schema migrations remain compatible.

### Multi-process integration tests
Run at least two independent processes with distinct SQLite database files and one shared coordinator. Use a barrier to create contention. Assert that observed reservation schedule and actual callback starts satisfy both the global and per-host minimum intervals within a documented scheduler tolerance. Repeat for duplicate IDs, distinct namespaces, coordinator outage, timeout, and coordinator restart/identity change.

CI should run the integration suite against a pinned Redis service for the supported single-primary mode. It must not silently skip the integration job when the service is expected. Failover semantics require a separate deployment test and remain a production gate.

### Rollout
1. Land this contract and decision record.
2. Implement the backend protocol and preserve SQLite as the default.
3. Add the optional Redis adapter and explicit configuration validation.
4. Wire monitoring and verification workers through the same injected backend; no direct bypasses.
5. Add two-process/two-database integration tests and exact-head Linux/Windows CI.
6. Document deployment, secret injection, coordinator health, failure recovery, and the Redis consistency limitation.
7. Keep recurring scheduling disabled until all gates and operator policy review pass.

## 10. Explicitly out of scope

- Changing RiskScorer, TemporalAssetGraph, anomaly, ranking, or evidence-correlation algorithms.
- Enabling recurring monitoring.
- Treating a distributed limiter as an authorization system.
- Claiming strict HA/failover guarantees from asynchronous Redis replication.
- Changing the SQLite ledger's WAL format or cryptographic construction.


## 11. Implemented provider contract (PR implementation branch)

The implementation is in `engine/request_governance.py`:

- `RequestBudget` validates the namespace, global and per-host fixed-spacing intervals, and bounded idempotency retention.
- `RequestGovernanceBackend` is the worker-facing protocol. `RequestReservation` carries the opaque ID, normalized host, scheduled time, wait, backend name, and replay indicator.
- `SQLiteRequestGovernance` delegates to the existing ledger. Schema v8 adds bounded, expiring idempotency records plus an immutable per-ledger pacing-policy row; a policy change fails closed. This adapter rejects a non-zero global interval because a single SQLite ledger cannot enforce a fleet-wide namespace cap.
- `RedisRequestGovernance` is an optional adapter using one Lua script. Redis `TIME`, global-next, host-next, idempotency state, and the last accepted coordinator time are checked/updated atomically. All Redis keys use one shared hash tag; the supported deployment is a single authoritative primary.
- The Redis namespace identity and immutable pacing policy are atomically initialized with `initialize_namespace(budget)` by an operator. All workers in that namespace must use the same global interval, per-host interval, and idempotency retention policy; mismatches fail closed. The adapter verifies a primary role, healthy AOF state, and `appendfsync=always` before initialization, reconciliation, and every reservation. The persisted marker combines the operator-managed epoch with Redis `INFO server` `run_id`, so process restart/promotion fails closed even when old keys are restored. `reserve()` never bootstraps missing state. A missing/changed epoch, changed policy, or backward coordinator time fails closed. After verifying AOF/persistence continuity, an operator may call `reconcile_namespace(operator_approval=True)` to update only the process-identity marker; it refuses missing or clock-uncertain state.
- `redis` is installed only through `pip install -e ".[distributed]"`; the core package and default SQLite path do not import or require it.
- `run_next_monitoring_cycle()` and `run_next_verification_task()` accept an injected backend and matching `RequestBudget`. Their default remains SQLite. Both create deterministic opaque reservation IDs and retain lease/cancellation/deadline checks before and after waiting. Explicit distributed mode rejects custom collector callables that cannot be proven to pass through the standard scope-bound host-request gate; the parent verification path receives the already-guarded callback.
- The Redis CI workflow starts a pinned Redis service and runs a two-process test with separate SQLite files and one shared coordinator. The test measures both global and per-host atomic admission-slot spacing.

Example operator wiring (do not put the URL or credentials in monitoring payloads):

```python
from engine.request_governance import RedisRequestGovernance, RequestBudget

governance = RedisRequestGovernance.from_url(
    redis_url_from_secret_store,
    namespace="authorized-engagement-2026-01",
    coordinator_epoch=operator_managed_epoch,
)
budget = RequestBudget(
    namespace="authorized-engagement-2026-01",
    global_min_interval_seconds=0.05,
    host_min_interval_seconds=0.10,
)
governance.initialize_namespace(budget)  # explicit first-time operator action only
run_next_monitoring_cycle(
    ...,
    request_governance=governance,
    request_budget=budget,
)
```

Do not call `initialize_namespace()` automatically at process startup. Redis process identity is pinned in the namespace marker. If Redis restarts, promotion occurs, or identity changes, reservations fail closed; after verifying durable state continuity (the required AOF `appendfsync=always`, `maxmemory-policy=noeviction`, and recovered reservation keys), the operator may explicitly call `reconcile_namespace(operator_approval=True)`. Missing state or clock-uncertain state is not automatically reset. The adapter does not provide a strict cap across asynchronous Redis failover; deployments needing that property must select a linearizable coordinator. Provider errors and timeouts do not authorize network callbacks.
