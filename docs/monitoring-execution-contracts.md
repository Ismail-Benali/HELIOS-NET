# Monitoring Execution Contracts: DNS, Dual Stack, and Conditional Verification

**Status (verified 2026-12-18):** DNS/dual-stack transport, the one-shot authorized collector, parent-owned verification execution and unresolved summaries, source-evidence lineage validation, monitoring-to-campaign report integration, shared-database backpressure, and bounded operator-invoked retention are merged (PRs #148–#171, #169, and #170). Child execution remains explicitly requested, bounded, lease-fenced, and one-shot. Recurring scheduling remains disabled. Deployment CPU/RSS governance, provider-backed credential references and expiry/rotation policy (inline secrets are rejected and credentialed collection is disabled), broader operational failure/clock-skew policy, production retention/archival procedures, and independent WAL cryptographic review remain open gates. PR #181 merged shared per-host request slots for one-shot workers using the same SQLite ledger; exact-head CI and post-merge validation on master commit `b3d0e8d` passed.  
**Parent work:** Issue #111  

This document defines the first implementation boundary for the agreed monitoring architecture. It does not authorize recurring collection or change RiskScorer, TemporalAssetGraph, or other analysis algorithms.

## Current code audit

The monitoring collector now uses the typed `EliteDNSResolver.resolve_typed()`
path by default. It queries A and AAAA independently, preserves each family's
outcome and TTL, and records resolver provenance and elapsed time. Successful
addresses are still passed through the existing ScopeEnforcer-aware discovery
path; a transient or malformed family result marks the collection partial.

The remaining DNS boundaries are:

1. The collection-wide deadline is now enforced across DNS, retry/failover,
   pacing, and HTTP probes; the worker reserves five seconds of lease time for
   commit/finalization.
2. The legacy string-returning `EliteDNSResolver.resolve()` API now delegates
   to the bounded cancellable transport while preserving its list-returning
   compatibility contract. Typed callers should use `resolve_typed()`.
3. The default resolver uses public nameservers. Internal/private zones require
   an injected resolver callback configured with authorized internal DNS.
4. `modules/discovery/assets.py::resolve_host()` now asks the operating system
   resolver for `AF_UNSPEC`, so it can return IPv4 and IPv6, but the platform
   `getaddrinfo()` call still has no portable hard timeout/cancellation.
5. The discovery engine consumes address lists for compatibility. The
   monitoring adapter separately retains typed per-family outcomes so an empty
   list cannot collapse timeout, SERVFAIL, NXDOMAIN, and NODATA into one state.
6. Injected custom resolver/probe callbacks must honor the deadline and timeout
   they receive; the built-in DNS and HTTP paths enforce them.

These boundaries keep the current monitoring path safe against treating
transient DNS failures as evidence that an asset disappeared. Conditional
verification scheduling and evidence adjudication remain incomplete.

## Contract A — DNS resolution

Introduce a typed resolution result at the discovery boundary. The result must preserve, at minimum:

- queried hostname and observation timestamp;
- A and AAAA outcomes independently;
- normalized addresses grouped by family;
- outcome classification: `RESOLVED`, `NXDOMAIN`, `NODATA`, `SERVFAIL`, `REFUSED`, `TIMEOUT`, `CANCELLED`, `DEADLINE_EXCEEDED`, or `RESOLVER_ERROR`;
- resolver identity/source and TTL when available;
- retry count and elapsed duration.

Do not infer NXDOMAIN from an empty answer or a generic `OSError`. A timeout is not evidence of asset disappearance. Historical successful answers are retained only as explicitly stale context
with their original observation timestamp and TTL; they are never represented
as current answers or passed to discovery/probing. The in-memory history is
bounded to 10,000 hostname/family entries and a 24-hour retention window.

The monitoring resolver must have enforceable timeout/cancellation semantics. The implemented bounded async transport uses non-blocking UDP sockets and absolute deadlines; it does not wrap blocking `getaddrinfo()` in an unbounded thread. The separate general-discovery helper still uses the platform `getaddrinfo()` API and therefore has no portable per-call hard cancellation guarantee.

## Contract B — dual-stack inventory

- Query A and AAAA independently or use a resolver API that exposes both outcomes independently.
- Preserve IPv4-only, IPv6-only, and dual-stack results.
- Keep each address as an observation linked to the same logical host.
- Failure of one family must not erase a successful result from the other.
- Normalize and deduplicate addresses without merging distinct address families incorrectly.
- Preserve source, timestamp, TTL, and scope context.
- Only probe addresses explicitly authorized by ScopeEnforcer.
- Handle scoped IPv6 addresses only when the interface/scope identifier is valid; do not treat link-local addresses as globally routable.
- Incomplete DNS must make the collection partial when it prevents a complete inventory. It must never make removals actionable.

## Contract C — conditional multi-agent verification

Default execution uses one collector. A verification child execution is created only when a material evidence conflict, insufficient confidence, or explicit high-risk policy requires it.

Each child execution has a distinct attempt ID, worker identity, lease, and fencing generation. All children remain under the same parent run and exact authorization scope.

Verification workers:
- create new, independently attributable observations;
- never mutate or overwrite the original evidence;
- compare timestamp, vantage point, resolver/source, address family, method, and scope;
- distinguish real conflicts from GeoDNS, multiple valid answers, dual-stack differences, and time-varying service state;
- do not use majority vote without source-independence analysis;
- may return `UNRESOLVED`.

The parent coordinator owns aggregation and finalization. Lease fencing and atomic commit protect durable state; stale workers cannot advance the checkpoint or overwrite a newer result.

## Contract D — resource governance and C

C may be evaluated for bounded worker scheduling and resource governance: concurrency caps, queue pressure, CPU/memory budgets, backpressure, and cancellation signaling.

C must not become a second authorization authority or a competing scheduler. Scope enforcement, evidence interpretation, correlation, and final decision semantics remain in their authoritative layers. Do not rewrite existing components in C without benchmark evidence that the boundary benefits from it.

## Lease freshness and durable worker boundaries

The one-shot worker now treats its supplied `now_epoch` as the invocation's
wall-clock anchor and advances it with an injected monotonic clock. It does not
reuse the invocation-start timestamp for later queue mutations.

The worker checks the current lease before and after each collector pacing
boundary. The default collector calls that boundary before DNS and HTTP
operations, so an expired or replaced lease stops subsequent collection work.
Before collection, the worker clamps the requested deadline to the current
lease remainder minus a five-second commit/finalization reserve.
Every progress, candidate load/stage, terminal update, and commit call receives
a freshly derived timestamp; the queue revalidates owner, token, expiry, and
the monotonic lease watermark inside its SQLite transaction.

`commit_staged_candidate()` independently derives fresh timestamps for
candidate loading, cycle commit, progress advancement, and terminal completion.
The SQLite store also rechecks lease owner, token, expiry, run ownership, and
the monotonic watermark immediately before committing the transaction. If the
lease expires during the transaction, the transaction rolls back. If it expires
after the cycle commit but before progress/finalization, the worker cannot mark
the run successful; the immutable candidate and committed cycle remain
available for recovery under a newly acquired lease.

The clock is injectable for deterministic tests. Lease checks do not renew the
lease; renewal policy remains an explicit scheduler responsibility. Custom
collectors must invoke the supplied `pace` callback before each network
operation to receive the same mid-collection stop guarantee.

## Implementation sequence

1. **Done:** add typed DNS outcome and address-family contracts while preserving compatibility with list-based resolver callbacks.
2. **Done for offline coverage:** test A-only, AAAA-only, dual-stack, partial-family failure, NXDOMAIN, SERVFAIL, REFUSED, timeout, cancellation, malformed answers, and per-host deadline exhaustion.
3. **Done for the monitoring path:** extend the existing resolver with a cancellable async transport, per-host deadline, and one collection-wide deadline spanning all seeds, DNS/retries, pacing, and HTTP probes. The worker clamps the budget to the remaining lease minus a five-second commit reserve. The legacy list-returning `resolve()` API also delegates to this bounded transport; use `resolve_typed()` when outcome distinctions and provenance are required.
4. **Done for explicit one-shot execution:** parent-owned verification requests are enqueued idempotently, bounded child tasks execute under parent and child lease/fencing checks, source evidence lineage is validated against immutable baseline/candidate snapshots, and the parent produces an auditable `UNRESOLVED` summary. No evidence adjudication or automatic scheduling is implemented.
5. **Done for the one-shot worker:** derive fresh lease time from an injected monotonic clock, check it at collector pacing boundaries, and revalidate at every durable queue/commit boundary. No automatic lease renewal is enabled.
6. **Partially done (PR #169):** shared SQLite global pending/active-worker caps, cross-monitor orphan retirement, and bounded dry-run-first terminal-observation retention are implemented. PR #181 merged shared per-host request slots across workers using the same SQLite ledger. Deployment CPU/RSS limits, credential lifecycle, cross-database/fleet-wide rate governance, and measurement of the existing C engine boundary remain open.
7. **Done for PR #169 integration:** the exact final head passed Build Pipeline (Linux/Windows and native wheels), Coverage, Lint, Security, and Docker. Continue reproducible resource/performance measurements against the same baseline before expanding worker counts.

## Required safety invariants

- Scope authorization occurs before DNS or socket activity.
- Transient DNS failure is not proof of asset absence. Complete NXDOMAIN/NODATA
  outcomes are distinct terminal no-address observations.
- A partial observation cannot advance a complete baseline or make removals actionable.
- Each worker has a unique child execution identity and fencing generation.
- A stale worker cannot commit.
- Verification does not widen the parent's authorized scope.
- Original observations remain immutable and auditable.
- No scheduler or recurring network collection is enabled by this work.

## Explicitly out of scope

No RiskScorer or TemporalAssetGraph algorithm changes; no autonomous scheduler activation; no unbounded worker pool; no majority-only conflict resolution; no unbounded DNS threads; no live network tests in CI.


## Implemented contract modules

The current branch contains two explicit contract modules:

- `engine/dns_resolution.py` and `tests/test_dns_resolution.py`: typed A/AAAA outcomes and offline validation tests. The typed contract is now consumed by the monitoring collector through the bounded path in `EliteDNSResolver.resolve_typed()`.
- `engine/verification_contracts.py` and `tests/test_verification_contracts.py`: immutable observation provenance, distinct child verification execution identity, parent-task linkage, lease/fencing metadata, scope fingerprint, trigger classification, and result linkage.

The typed DNS transport and collection-wide deadline are integrated for monitoring. Explicit parent-owned child execution, immutable observation persistence, source-evidence lineage validation, and unresolved parent summaries are implemented. Child work is not autonomously scheduled; requests are explicitly supplied by the parent and bounded by shared queue/lease limits. Child results remain `UNRESOLVED`: no evidence conflict is adjudicated and no child outcome is promoted to confirmed or contradicted.

## Resolver backend decision

No additional DNS dependency was introduced. The existing `EliteDNSResolver` now
exposes a typed `resolve_typed()` path for monitoring. It reuses the existing
wire-format query builder and parser, but sends queries through connected,
non-blocking UDP sockets using the active asyncio event loop. Each query is
bounded with `asyncio.wait_for`; the socket is closed on timeout or
cancellation, so the typed path does not leave a blocking resolver thread
running in the background.

A and AAAA are queried concurrently under one absolute **per-host** monotonic
deadline, clamped by the caller's absolute **collection** deadline. Nameserver
failover, retry count, and exponential backoff are bounded.
The response transaction ID, question name, record type, and class are checked
before trusting the response code. NXDOMAIN, NODATA, SERVFAIL, REFUSED, timeout,
cancellation, deadline exhaustion, and malformed responses remain distinct.
Successful answers preserve normalized addresses and TTL. The resolver retains
a bounded in-memory last-success record per hostname/family; when a later query
is inconclusive or fails, that record is attached only to the stale fields with
its original timestamp and TTL. Current `addresses` never includes stale
history.

The legacy list-returning `EliteDNSResolver.resolve()` API remains for
backwards compatibility and has been migrated to the same bounded, cancellable
transport. The monitoring collector uses `resolve_typed()` so it retains
per-family outcomes, TTL, provenance, and stale-history distinctions.

**Resolver privacy constraint:** the existing default nameserver list is
`8.8.8.8`, `1.1.1.1`, and `8.8.4.4`. Monitoring therefore sends DNS queries
to public resolvers unless the caller injects a resolver callback configured
with its authorized DNS infrastructure. Internal/private zones should use an
explicit internal resolver; do not send their names to public DNS.

The monitoring collector now enforces one absolute deadline across all seeds,
DNS lookups/retries, pacing delays, and HTTP probes. The default is 45 seconds.
The worker clamps a requested deadline to the remaining lease time minus a
5-second commit/finalization reserve. The per-host resolver deadline is always
bounded by that same collection deadline.


## Collector compatibility integration

`engine/monitoring_collector.py` accepts either the legacy `list[str]` resolver
callback or a typed `DNSResolution` result. Its default callback now invokes
`EliteDNSResolver.resolve_typed()`; it no longer uses the monitoring adapter's
blocking `socket.getaddrinfo(AF_UNSPEC)` path.

For typed results the collector:

- validates that the returned hostname matches the queried seed;
- preserves independent A and AAAA outcomes, current and stale addresses,
  original stale timestamps/TTLs, error codes, elapsed times, resolver identity,
  observation timestamp, and retry count in `dns_observations`;
- passes only validated, normalized **current** successful addresses into the
  existing scope-enforcing discovery path; stale addresses remain historical
  metadata and are never probed or added to the current asset graph;
- marks the collection partial when either address-family result is
  transient/incomplete, even if the other family returned usable addresses;
- treats a complete A/AAAA NXDOMAIN/NODATA pair as a terminal no-address
  observation, not as a transient unresolved failure;
- keeps stale historical answers out of the current asset graph and probe list;
- consequently keeps `removals_actionable` false for incomplete typed DNS.

Legacy list-returning callbacks remain supported for compatibility. The
collector starts one absolute deadline before preflight and applies it across
all seeds, DNS/retry/failover, pacing, and HTTP probes. Per-probe timeouts are
clamped to the remaining budget. The worker further clamps the requested
collection budget to the current lease remainder minus a five-second reserve.
A custom callback can supply an `EliteDNSResolver` configured with the
organization's internal nameservers; custom resolver/probe callbacks must
honor the deadline and timeout they receive.


## Existing DNS engine audit and qtype correction

The existing asynchronous wire-format resolver at
`modules/discovery/dns_resolver.py` (`EliteDNSResolver`) already provides
EDNS0, nameserver failover, A/AAAA parsing, TTL extraction, and response
identity validation. The qtype defect in its legacy transport was corrected:
qtype 1 selects A records and qtype 28 selects AAAA records.

The new typed monitoring path extends that same engine rather than introducing
a second DNS implementation. It:

- issues A and AAAA concurrently under one per-host absolute deadline;
- uses non-blocking connected UDP sockets and closes them when a query times
  out or is cancelled;
- bounds nameserver failover and retry/backoff;
- validates the response transaction ID and question before interpreting RCODE;
- preserves TTL, resolver identity, per-family outcome, and elapsed time;
- treats malformed answer records as resolver errors, never as NODATA.

The list-returning `resolve()` compatibility API has also been migrated to the
same bounded cancellable transport. It preserves positive-result list behavior
and maps negative/incomplete outcomes to an empty list; use `resolve_typed()`
when callers need per-family outcome, TTL, provenance, or stale-history data.
The monitoring collector uses the typed path. The default nameservers are
public resolvers; private DNS must be configured through an injected resolver callback.

The general discovery helper `resolve_host()` still uses the operating
system's `getaddrinfo(AF_UNSPEC)` interface. It retrieves both address
families, but has no portable per-call hard timeout or cancellation. The
monitoring collector no longer relies on that helper for its default DNS
resolution.

## General discovery dual-stack correction

The general `modules/discovery/assets.py::resolve_host()` helper previously
requested only `AF_INET`, silently excluding IPv6-only seed hosts. It now
requests `AF_UNSPEC`, normalizes both address families with `ipaddress`,
and deduplicates the resulting addresses. Offline regression tests cover
dual-stack output, duplicate IPv6 answers, system resolver failure, and empty
hostnames.

The helper retains its historical `timeout` parameter for API compatibility,
but documents that `socket.getaddrinfo()` has no portable per-call hard
timeout/cancellation. It must not be presented as a bounded resolver. This
helper fixes family coverage only and remains unbounded. The monitoring
collector uses the separate typed `EliteDNSResolver.resolve_typed()` path,
which enforces per-host and collection-wide deadlines.


## CI coverage for stacked pull requests

The repository build workflow listens for pull requests targeting feature
branches as well as `master`, so each layer of the stacked PR sequence receives
its own validation. PR #147, #148, and #149 were merged into `master` on
2026-12-14 in dependency order. The final PR #149 head
`30c0f5d2fd148300d9233f9eee147e946d4f63e4` passed the complete Linux/Windows
build-and-test and native-wheel matrix in workflow run
[49336546100](https://github.com/Ismail-Benali/HELIOS-NET/actions/runs/49336546100),
along with lint, security, coverage, Docker, and SQLite checks.


CI revalidation: rerun the complete Python, native build, Linux and Windows checks after the resolver and strict-typing corrections. Do not treat the earlier cancelled pipeline as a pass.


## CI cancellation follow-up — 2026-12-10

The full CI run `48449933772` completed with conclusion `cancelled`, not `success`.
Both Ubuntu and Windows jobs passed toolchain setup, Bandit, strict Mypy, Go vet/tests/format, Rust Clippy, polyglot core build, C contract checks, and FFI checks; each was cancelled at the `Pytest Test Suite` step. Both native wheel jobs completed successfully. This does not establish that the PR's Python tests pass.

A job-level retry was attempted after the run appeared completed, but GitHub returned HTTP 403 claiming the containing workflow run was still running. A new PR synchronize event is therefore required to obtain a clean full validation run. Do not downgrade or skip pytest to make the check green.

The compatibility resolver migration described above is complete: `resolve()` now delegates to the same bounded/cancellable family transport and retains its legacy list API. Regression tests cover positive results, negative outcomes, and unsupported qtypes. Do not make the monitoring collector depend on the legacy method; it uses `resolve_typed()` to retain outcome semantics.


## CI concurrency safeguard — 2026-12-10

The base workflow used `cancel-in-progress: true` for the shared workflow/ref concurrency group. Because this PR is stacked on a feature branch, the full Linux/Windows matrix has repeatedly ended as `cancelled` before pytest completed, without a test failure. The base workflow now sets `cancel-in-progress: false` (commit `9d758cfaeb84c8f2bdb096208416ebacce4021c4`) so an in-flight validation matrix is not discarded by a newer run. A fresh full matrix is still required; this change is a CI reliability safeguard, not proof that tests pass.


## Legacy resolver migration implementation

The legacy `EliteDNSResolver.resolve(domain, qtype)` list-returning API now delegates to the same bounded asynchronous nameserver transport used by `resolve_typed()`. It no longer offloads blocking `_query_sync()` calls with `asyncio.to_thread`. It preserves positive-result list compatibility, validates A/AAAA query types, applies the configured absolute per-query deadline, and caches only validated positive answers using the DNS TTL (capped at five minutes). Negative/timeout/error outcomes continue to map to an empty list for legacy callers; callers that need outcome distinctions must use `resolve_typed()`.

Regression tests cover the bounded transport delegation, list API compatibility, negative outcome behavior, and unsupported query types. The migration passed the full Linux/Windows and native-wheel matrix on the final merged head in workflow run [49336546100](https://github.com/Ismail-Benali/HELIOS-NET/actions/runs/49336546100).


## DNS truncation fallback — merged 2026-12-14

The bounded resolver now retries a UDP response with the DNS TC (truncated) flag over TCP against the same nameserver. The fallback uses DNS two-byte length framing, exact-length reads, strict response validation, explicit socket cleanup, and the remaining portion of the same per-attempt deadline. Offline tests cover fallback selection, fragmented TCP reads, no-fallback behavior, timeout budgeting, and timeout handling. This implementation is merged in PR #156 (merge commit `84a1a7680d21a686d680f9b8ae5256618cb6d624`).


## DNS transport behavior

The bounded resolver first sends the query over connected UDP. If the response has the DNS TC (truncated) bit set, it retries the identical query against the same nameserver over TCP using the DNS two-byte message-length prefix. UDP and TCP share one per-attempt timeout budget; cancellation and timeout close the active socket. TCP responses that remain truncated or have an invalid message length are rejected. A failed TCP fallback remains an incomplete resolver outcome and is eligible for the existing nameserver failover policy.



## DNS truncation fallback — merged 2026-12-14

The bounded resolver now retries UDP responses with the DNS TC (truncated) flag over TCP against the same nameserver. TCP uses DNS two-byte length framing, exact-length reads, response-size validation, and explicit socket cleanup. UDP and TCP share one per-attempt timeout budget. Offline tests cover fallback selection, fragmented TCP reads, complete-UDP no-fallback, shared deadline, and timeout behavior. This implementation is merged in PR #156 (merge commit `84a1a7680d21a686d680f9b8ae5256618cb6d624`).


## Independent verification queue — first implementation slice

The first execution slice is implemented in `engine/verification_queue.py`.
It adds a bounded SQLite-backed child queue in the existing monitoring
database, without extending the parent `MonitoringRunQueue` claim semantics.

The boundary is intentionally narrow:

- Enqueue requires a currently owned, running parent run and validates the
  supplied scope fingerprint against the parent's persisted monitoring scope.
- Idempotency is scoped to the parent run. Reusing a key with different
  request content or scope is rejected.
- Pending/running child work is bounded per monitoring identity; request and
  result payloads have explicit 64 KiB limits and attempts are capped at five.
- Each child task has its own random lease token, expiry, owner, and monotonically
  increasing fencing generation. It does not borrow the parent's lease.
- An expired child lease can be reclaimed with a new generation. Completion
  rejects stale tokens, stale generations, wrong owners, and expired leases.
- Child completion stores a result only. It cannot advance the monitoring
  checkpoint, commit a snapshot, or mark the parent run complete.
- The queue performs no DNS, HTTP, socket, or other network operation. It is
  not an executor, scheduler, conflict resolver, or parent aggregator.

The queue currently requires the parent run to be in
`running` state at enqueue time. A future coordinator must persist a staged
parent candidate before creating child requests, and the parent must remain
the sole authority that interprets child results and crosses the existing
commit boundary.

**Parent lifecycle fencing — implemented in PR #159:** child claims now
revalidate that the parent run is still `running` under its current monitoring
lease. Claiming retires queued/running child tasks whose parent is terminal.
The child `assert_active()` and `complete()` paths also reject an expired,
replaced, cancelled, or otherwise inactive parent lease. The child assertion
returns the earlier of the child and parent lease expiries so an executor can
bound each operation by both leases. This closes the previously documented
orphan-claim/completion gap; it does not provide lease renewal or an executor.

### Remaining implementation gates

1. Add a scope-aware verification executor that consumes only the parent's
   immutable staged candidate and rechecks authorization before every network
   operation.
2. Persist immutable child observations and provenance, not just a result
   summary; retain original source references and timestamps.
3. Add parent-side aggregation that preserves conflicts and returns
   `UNRESOLVED` when source independence or context is insufficient. No
   majority-only resolution.
4. Add cancellation, lease renewal policy, queue shutdown behavior, and
   resource governance before enabling multiple live workers.
5. Exercise crash recovery, concurrent claims, lease expiry, scope mismatch,
   stale fencing, and full CI on Linux and Windows.

No recurring scheduler or live network execution is enabled by this change.


## Repository state synchronization — 2026-12-16

- PR #157 is merged. The durable SQLite child queue described above is
  implemented, with independent child leases and fencing; it is not a
  verification executor or adjudication engine.
- The one-shot monitoring collector and worker are implemented. No recurring
  scheduler or continuous network collection is enabled.
- PR #159 closes the parent/child lifecycle boundary: child claims and
  completion revalidate the active parent run/lease; terminal-parent queued and
  running tasks are retired; `assert_active()` exposes a parent-bounded
  operation expiry. This does not renew leases or execute verification work.
- PR #161 is merged. The standard `asset_runner` now uses the typed
  cancellable A/AAAA resolver. It preserves family outcomes, TTL, provenance
  and stale metadata, never probes stale answers, and marks incomplete family
  results partial. It supports an injected internal resolver through
  `ctx['dns_resolver']`; the built-in default still uses public DNS.
- The lower-level `resolve_host()` helper remains a compatibility function
  over OS `getaddrinfo(AF_UNSPEC)` without a portable hard timeout. It is no
  longer the standard campaign asset-runner default.
- PR #163 is merged as `f87e8c07831206fa8502f75414723b869b99779b`. The
  one-shot child executor loads the parent baseline and staged candidate snapshots under the
  child lease, validates its digest and scope, rechecks both leases at
  collection boundaries, persists immutable child observations with provenance,
  and returns `UNRESOLVED`. It does not automatically enqueue tasks or
  resolve conflicts.
- PR #165 is merged as `432d480b2dc8ba6a95876c1791982101bb6f5439`. A parent
  run may declare up to five explicit verification requests, bound to its
  staged candidate digest and scope. It enqueues idempotently, executes child
  work for that parent before commit, blocks commit while tasks remain pending,
  and stores a compact parent-owned unresolved summary. Complete and partial
  child observations are never promoted to confirmed/contradicted.
- Remaining gates: validate source-observation references against their
  originating evidence, broaden end-to-end/report scenarios, implement global
  resource governance, and complete the independent WAL cryptographic review.
  Recurring scheduling remains disabled.
- No recurring scheduler or continuous network collection is enabled. Existing
  scoring, graph, anomaly, and correlation algorithms remain unchanged.
- Documentation synchronization was checked against merged PRs #158–#163.
  No local tests were run for this documentation edit.



## Asset runner DNS integration — PR #161

The standard campaign `asset_runner` now uses the existing cancellable
`EliteDNSResolver.resolve_typed()` backend instead of the legacy
`discover_assets()` default (`socket.getaddrinfo(AF_UNSPEC)`).

The integration preserves the existing discovery engine and its scope checks,
CT expansion, redirect validation, deep-document probes, and request/host
budgets. It adds typed A/AAAA observations and one absolute collection deadline
to the asset-runner call path. Current successful answers alone are eligible
for scope filtering and probes; stale addresses remain metadata only. If either
family is transient or incomplete, the resulting asset snapshot is partial even
when the other family has addresses. A consistent terminal NXDOMAIN/NODATA
pair remains a complete no-address observation.

The synchronous runner does not nest an event loop. If called from an active
loop without an async orchestration boundary, it records a typed resolver error
rather than falling back to blocking system DNS. An organization can inject a
trusted resolver implementing async `resolve_typed()` through
`ctx['dns_resolver']`. The built-in default nameservers remain public; private
zones must explicitly inject internal resolvers to avoid leaking internal names.

PR #161 is merged after its final Linux/Windows, lint, security,
coverage, and Docker workflows passed. No local test execution is claimed.



## Independent verification executor — PR #163

The child executor is a separate one-shot API,
`run_next_verification_task()`. It claims at most one existing child task and
does not create requests or run a scheduler.

Before collection it loads the exact staged parent candidate through the child
lease, verifies the candidate digest, validates the snapshot against the
supplied `ScopeEnforcer`, and checks that target and scope match the child
request. Child and parent leases are revalidated before collection, at each
collector pacing/network boundary, and before observation persistence and
completion. The parent candidate's committed flag also fences child activity
during the interval before the parent run reaches a terminal state.

The executor caps child collection at 20 hosts, 100 requests, 16 explicit TCP
ports, a five-second probe timeout, and a 30-second requested deadline. The
actual collection budget is clamped to the earlier child/parent lease expiry.
Injected resolver/probe callbacks must themselves honor bounded-operation
contracts; the default monitoring collector uses its typed resolver and
deadline.

Each attempt stores an append-only observation document containing the exact
parent candidate digest, scope fingerprint, source observation references,
worker/source/vantage/method/family provenance, typed DNS metadata, collection
completeness, graph, and nested SHA-256 content digest. The queue validates
the observation identity/provenance against the task and lease, enforces
attempt idempotency, and the completion result must reference the observation
persisted for that task and attempt.

Complete and partial observations both remain `UNRESOLVED`. Source/vantage
labels are caller-supplied provenance, not proof of independent origins.
Parent-owned orchestration must validate those references and preserve
conflicting observations; no majority-only adjudication is implemented.

PR #163 merged after its final Build Pipeline (Linux/Windows and native
wheels), Coverage, Lint, Security, and Docker workflows all passed on the exact
head `0953bf76c27d1b9efe774c1864fd494f630cb70d`. No recurring scheduler or
live verification mode is enabled by this executor.



## Parent-owned verification orchestration — PR #165

Parent run payloads may contain a `verification_requests` list of at most five
entries. Each entry has a stable `idempotency_key`, a `request` object, and an
optional `max_attempts` value limited to one or two in this parent-owned path.
The parent worker adds the exact staged candidate digest and target, and
enqueues each task under the active parent lease and scope fingerprint.

The parent worker executes only child tasks belonging to its own run. Each
child task is bounded by the one-shot executor's host/request/port/deadline
limits and the earlier child/parent lease expiry. If any task remains queued
or running, parent commit is refused and the staged candidate remains
recoverable. When all tasks are terminal, the parent writes a compact summary
containing task states, observation IDs/digests, source references,
worker/vantage/method/family provenance, and completeness.

The summary is intentionally non-adjudicating. It records
`adjudication=parent_policy_required` and
`source_independence=not_inferred_from_labels`; it never picks a winning
observation or turns a complete collection into a confirmed finding. Source
observation IDs are currently preserved and checked for task/request identity,
but their existence and lineage in the original parent evidence still require
an explicit evidence-reference validation step.

PR #165 merged after SQLite Persistence Baseline, Docker, Coverage, Lint,
Security, and the full Linux/Windows Build Pipeline all passed on head
`69458ed0491e8fd6055ff452be177d0ab931d04a`. The Linux reliability benchmark
and both platform pytest suites passed. No local tests were run in this
environment.
## Resource governance implementation — PR #168

The parent-owned orchestration and one-shot independent executor described above are now integrated (PRs #163 and #165). PR #168 adds shared-database resource governance:

- At most 500 queued/running verification tasks globally, in addition to the existing per-monitoring ceiling.
- At most four unexpired child leases across the shared SQLite database, and at most one active child lease per worker identity.
- Before global capacity is counted or a child is claimed, queued/running tasks whose parent is terminal, whose current monitoring lease is missing/expired/replaced, or whose staged candidate is committed are retired across all monitorings. This prevents orphan tasks from another monitoring from consuming global capacity.
- Terminal observation retention is an explicit operator call. It is read-only by default (dry_run=True) and deletes no more than the requested batch (default 1,000; maximum 10,000) from observations whose parent and child tasks are terminal. No scheduled or automatic pruning is enabled.

The global task/worker limits do not impose deployment CPU/RSS limits or credential lifecycle controls. PR #181 separately adds per-host request-slot reservations for DNS and HTTP work; these coordinate only workers sharing one SQLite ledger and do not provide fleet-wide or cross-database rate governance. Observation retention is a deliberate data-lifecycle operation; operators must review the dry-run count and preserve any evidence required by their retention policy before applying deletion.

This governance increment was delivered via replacement PR #169 after the original PR #168 branch conflicted with the master documentation synchronization and had no CI on its final head. PR #169 is merged to master as 5918c7fd8f6bbd793c6a591fed8717c41f275382 after all five exact-head workflows passed. Remaining resource work is deployment CPU/RSS enforcement, credential lifecycle, cross-database/fleet-wide rate governance, and broader resource measurements. No scoring, graph, anomaly, ranking, or evidence-correlation algorithm is changed.


## Resource governance — merged 2026-12-17 (PR #169)

The shared-database resource-governance increment is merged to `master` as
`5918c7fd8f6bbd793c6a591fed8717c41f275382`. PR #169's exact head
`f337cdc97f05cc6184e3081bb37de67bd1c418fe` passed all five CI workflows:
Build Pipeline (Linux/Windows and native wheels), Coverage, Lint, Security,
and Docker. Optional code-signing, release-image publishing, benchmark, and
some platform-specific steps were skipped by workflow conditions.

Implemented boundaries:
- 500 queued/running verification tasks globally by default, in addition to
  the per-monitoring limit.
- Four unexpired child leases across the shared SQLite database.
- One active child lease per worker identity.
- Cross-monitor retirement of queued/running tasks whose parent is terminal,
  no longer owns a valid monitoring lease, or has a committed staged candidate,
  before enqueue capacity accounting and before child claim accounting.
- Operator-invoked terminal-observation retention, read-only by default,
  bounded to 1,000 rows per call by default and 10,000 maximum, and limited to
  observations whose parent and child are terminal.

Not implemented by this increment: deployment CPU/RSS enforcement,
credential lifecycle, automatic scheduling,
and evidence adjudication. Source-reference lineage validation was completed
separately in PR #170. No recurring scheduler or live continuous collection is
enabled. No RiskScorer, TemporalAssetGraph, anomaly, ranking/scoring, or
evidence-correlation algorithm changed.


## Source evidence lineage — merged 2026-12-17 (PR #170)

PR #170 is merged into `master` as
`7ccb1bbbd4770c6e40e9ec4a03c5305fc413a562`. Its exact head
`c3d26660aa7b091f068530a17f226fd9c321a44c` passed all six CI workflows:
Build Pipeline (Linux/Windows), Coverage (1,450 tests passed), Lint,
Security, Docker, and SQLite Persistence Baseline.

Verification requests identify source observations present in the immutable
parent baseline or staged candidate snapshot, rather than arbitrary
caller-supplied strings. The implementation:
- walks evidence records attached to graph assets and relationships in both
  snapshots;
- recomputes each evidence ID from canonical source, observation time,
  reference, and attributes using the existing `Evidence.evidence_id`
  contract, rejecting malformed or forged records;
- rejects missing, duplicate, malformed, or unlinked source IDs before parent
  task enqueue and repeats the check in the child executor before collection;
- persists the matched original evidence ID, source, timestamp, reference, and
  graph subject occurrences with the immutable child observation;
- rechecks stored lineage during parent-owned summary generation against the
  same baseline/candidate snapshot pair.

This is provenance validation only. It does not infer source independence
from labels, compare evidence, resolve conflicts, or promote child outcomes:
all child outcomes remain `UNRESOLVED`. No scoring, graph, anomaly, ranking,
or evidence-correlation algorithm changed. Recurring scheduling remains
disabled.

PR #171 subsequently added the offline monitoring-to-campaign report integration
scenario (baseline → parent collection → child verification → unresolved summary
→ report assembly), including evidence correlation and anomaly-linked risk
rationale assertions. Broader crash/recovery and reference-dataset evaluation
remain open. Deployment CPU/RSS enforcement, credential lifecycle/expiry policy,
cross-database/fleet-wide request-rate governance, and operator-reviewed partial-failure and
clock-skew procedures remain open. Independent WAL cryptographic review is a
separate production gate documented in `docs/WAL-CRYPTOGRAPHIC-REVIEW.md`.


## Monitoring-to-campaign report integration — merged 2026-12-17 (PR #171)

PR #171 is merged as `7903ebee83e737dfff83b42caf302b1ace453598`.
Its exact head `f2aa6a255170a90773fa9ba45d92062cd8b573b0` passed Build Pipeline
(Linux/Windows), Coverage (1,450 tests), Lint, Security, and Docker.

The offline integration test in `tests/test_monitoring_worker.py` now carries
a complete fixture through:
1. a persisted monitoring baseline;
2. a parent collection and staged candidate;
3. an explicitly requested one-shot child verification;
4. the parent-owned unresolved verification summary;
5. offline `build_campaign_risk_report()` assembly using baseline, parent,
   and child observations.

Assertions cover service-state flapping, retained evidence correlation,
anomaly-linked risk rationale, and JSON serialization. The verification
summary remains `UNRESOLVED`; this report integration does not adjudicate
conflicts or promote child status. This is an integration-test extension,
not a new automatic production coupling between monitoring and campaigns.

No production algorithm or recurring network execution changed.
