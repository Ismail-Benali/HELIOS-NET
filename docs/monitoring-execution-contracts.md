# Monitoring Execution Contracts: DNS, Dual Stack, and Conditional Verification

**Status:** implementation design in progress  
**Parent work:** Issue #111  
**Branch:** `feat/dual-stack-verification-contracts`  
**Base:** `feat/monitoring-collector-runner`

This document defines the first implementation boundary for the agreed monitoring architecture. It does not authorize recurring collection or change RiskScorer, TemporalAssetGraph, or other analysis algorithms.

## Current code audit

The monitoring adapter already asks the system resolver for `AF_UNSPEC`, so it can receive both IPv4 and IPv6 records. It normalizes addresses and the current offline tests cover one IPv4 and one IPv6 address.

However, the current path has important gaps:

1. `engine/monitoring_collector.py::_resolve_dual_stack` catches every `OSError` and returns an empty list. This collapses timeout, temporary resolver failure, and other errors into an indistinguishable unresolved result.
2. The call to `socket.getaddrinfo()` is blocking and has no enforceable per-query deadline in this adapter.
3. `modules/discovery/assets.py::discover_assets` treats an empty address list as `unresolved`; the monitoring adapter therefore cannot tell NXDOMAIN from timeout or SERVFAIL.
4. `modules/discovery/assets.py::resolve_host` is IPv4-only (`AF_INET`). The monitoring adapter injects its dual-stack resolver, but other discovery entry points still need an explicit compatibility decision.
5. The collector currently receives a list of IP strings. It loses DNS record type, TTL, resolver provenance, and per-family outcome.

These observations mean dual-stack address retrieval exists in one path, but the DNS outcome contract is not yet complete.

## Contract A — DNS resolution

Introduce a typed resolution result at the discovery boundary. The result must preserve, at minimum:

- queried hostname and observation timestamp;
- A and AAAA outcomes independently;
- normalized addresses grouped by family;
- outcome classification: `RESOLVED`, `NXDOMAIN`, `NODATA`, `SERVFAIL`, `REFUSED`, `TIMEOUT`, `CANCELLED`, `DEADLINE_EXCEEDED`, or `RESOLVER_ERROR`;
- resolver identity/source and TTL when available;
- retry count and elapsed duration.

Do not infer NXDOMAIN from an empty answer or a generic `OSError`. A timeout is not evidence of asset disappearance. Historical successful answers may be retained only as stale context with their original timestamp and TTL; they must not be represented as current answers.

The resolver must have enforceable timeout/cancellation semantics. Do not wrap an indefinitely blocking `getaddrinfo` call in an unbounded thread and claim cancellation. The implementation choice must be evaluated against supported platforms and dependencies before adoption.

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

## Implementation sequence

1. Add typed DNS outcome and address-family contracts while preserving a compatibility adapter for existing list-based resolver callers.
2. Add deterministic offline tests for A-only, AAAA-only, dual-stack, partial-family failure, NXDOMAIN, SERVFAIL, timeout, cancellation, and deadline exhaustion.
3. Add a bounded resolver implementation with explicit platform/dependency decision and prove that the timeout is enforceable.
4. Add conditional verification parent/child execution contracts and immutable evidence linkage.
5. Add concurrency/resource limits and benchmark the existing C engine boundary before moving any responsibility into C.
6. Run the full CI matrix and compare resource/performance measurements against the same baseline.

## Required safety invariants

- Scope authorization occurs before DNS or socket activity.
- DNS failure is not proof of asset absence.
- A partial observation cannot advance a complete baseline or make removals actionable.
- Each worker has a unique child execution identity and fencing generation.
- A stale worker cannot commit.
- Verification does not widen the parent's authorized scope.
- Original observations remain immutable and auditable.
- No scheduler or recurring network collection is enabled by this work.

## Explicitly out of scope

No RiskScorer or TemporalAssetGraph algorithm changes; no autonomous scheduler activation; no unbounded worker pool; no majority-only conflict resolution; no unbounded DNS threads; no live network tests in CI.


## Implemented contract modules

The current branch now contains two transport-/decision-agnostic contract modules:

- `engine/dns_resolution.py` and `tests/test_dns_resolution.py`: typed A/AAAA outcomes and offline validation tests.
- `engine/verification_contracts.py` and `tests/test_verification_contracts.py`: immutable observation provenance, distinct child verification execution identity, parent-task linkage, lease/fencing metadata, scope fingerprint, trigger classification, and result linkage.

These modules define data contracts only. They do not yet integrate a bounded resolver into discovery, schedule verification workers, compare evidence, choose a winning observation, or commit monitoring state. In particular, an `UNRESOLVED` verification may still retain a newly observed evidence reference; it simply makes no confirmation claim.

## Resolver backend decision

The project currently declares no runtime dependencies. The stdlib `socket.getaddrinfo()` path is blocking and does not expose a portable per-call cancellation primitive. A thread timeout would not terminate the underlying resolver call and could leak blocked threads under repeated stalls. Therefore the implementation must not claim hard cancellation by merely timing out a future. Select a resolver backend only after documenting its platform behavior and testability; preserve the stdlib-only core unless the dependency tradeoff is explicitly justified.


## Collector compatibility integration

`engine/monitoring_collector.py` now accepts either the legacy `list[str]` resolver callback or a typed `DNSResolution` result. For typed results it:

- validates that the returned hostname matches the queried seed;
- preserves independent A and AAAA outcomes, TTLs, error codes, elapsed times, resolver identity, timestamp, and retry count in `dns_observations`;
- passes only validated, normalized successful addresses into the existing scope-enforcing discovery path;
- marks the collection partial when either address-family result is transient/incomplete, even if the other family returned usable addresses;
- consequently keeps `removals_actionable` false for incomplete typed DNS.

Legacy list-returning callbacks remain supported for compatibility. The default system resolver still uses blocking `socket.getaddrinfo(AF_UNSPEC)` and therefore does not provide typed per-family error states, TTLs, or hard cancellation. This integration is an incremental bridge, not completion of the resolver backend.


## Existing DNS engine audit and qtype correction

A repository audit found an existing asynchronous wire-format resolver at
`modules/discovery/dns_resolver.py` (`EliteDNSResolver`), with EDNS0,
nameserver failover, a bounded socket timeout, query-type-aware cache keys,
and a parser that already recognizes A and AAAA records with TTL metadata.

The transport path had a concrete dual-stack defect: `_query_sync()` always
filtered parsed answers for record type `A`, even when the caller requested
qtype 28 (AAAA). It now selects `A` for qtype 1 and `AAAA` for qtype 28,
rejecting unsupported qtypes. An offline regression test exercises an actual
AAAA response through the transport/parser boundary.

This does not yet make the existing resolver a typed DNS backend:
- the public `resolve()` still returns only address strings and discards TTL
  and response-code distinctions;
- empty results still conflate NXDOMAIN, NODATA, timeout, and resolver failure;
- the nameserver socket timeout bounds an individual transport attempt, but
  cancelling the coroutine awaiting `asyncio.to_thread` does not terminate an
  already-running socket operation;
- the general discovery helper `resolve_host()` remains IPv4-only;
- the monitoring collector's default resolver remains its existing
  `getaddrinfo(AF_UNSPEC)` adapter until typed integration is completed.

No new DNS library dependency was added. The next implementation should extend
this existing resolver's transport result to preserve response code, timeout,
TTL, and family metadata, then expose an explicit typed adapter to discovery
and monitoring. Avoid creating a parallel resolver implementation.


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
change fixes family coverage only; typed per-family outcomes and enforceable
deadlines remain separate follow-up work.
