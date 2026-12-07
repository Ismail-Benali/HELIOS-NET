# Temporal Asset Graph (v1.1)

## Purpose and boundary

`engine.temporal_graph.TemporalAssetGraph` projects authorized typed graph
snapshots into a bounded temporal inventory. Stable typed asset and
relationship IDs remain the identity keys; changes in IP assignments,
metadata, or evidence do not silently create replacement identities.

The projection is offline. It does not collect, resolve, probe, schedule,
widen authorization, or perform network I/O. The caller supplies a validated
snapshot and an explicit completeness boolean from the collector.

## Presence semantics

- First observation records first/last-seen timestamps and sequence markers.
- Later observations update last-seen and append bounded history.
- Absence in a complete collection changes a subject to `disappeared`;
  the record is retained and never deleted.
- Absence in a partial collection does not change a subject's presence.
- A later observation changes a disappeared subject back to `present`.
- Evidence references are accumulated as a set, not counted repeatedly.

## Authorization and comparability

Every snapshot is validated against the active `ScopeEnforcer`. A projection
is bound to one monitoring ID, target, and exact scope fingerprint. A changed
identity, target, or scope requires a new projection and baseline.

Sequence and observation time must advance. Exact latest replay is idempotent;
conflicting replay, backward sequence/time, and scope changes are rejected.

## Durable completeness ledger

The SQLite store persists a `temporal_graph_cycles` marker for each sequence
whose temporal projection is explicitly saved. The marker records the
projection digest, the collector-supplied completeness flag, and commit time.
The latest materialized projection is stored separately in
`temporal_graph_state`.

Recovery requires a marker for every durable snapshot, contiguous sequence
numbers, monotonic observation times, the same active authorization scope, and
an integrity-valid latest projection. Existing histories that lack one or more
markers are rejected as incomplete; the recovery code does not guess whether
those collections were complete.

## Explicit recovery

Use `engine.temporal_graph_recovery.recover_temporal_graph(store, monitoring_id,
scope=scope)` to reconstruct a projection from the durable snapshots and their
completeness markers. It performs no collection and starts no worker or
scheduler. It returns the rebuilt graph, projection, latest sequence,
completeness state, and number of replayed records.

The rebuilt projection must exactly equal the integrity-checked persisted
projection. A missing marker, sequence gap, changed scope, tampered snapshot,
or projection mismatch fails closed.

Recovery is an explicit operator action. No automatic recovery loop,
scheduler, or recurring collection is enabled by this increment.

## Boundedness and durability

Defaults retain at most 256 history entries per subject and 10,000 transition
events. The limits are persisted in the projection and reused during recovery.
Older history/events are truncated from the materialized projection; the
underlying monitoring snapshots remain the replay source.

## Validation

```bash
python -m pytest tests/test_temporal_graph.py tests/test_temporal_graph_recovery.py \
  tests/test_monitoring.py tests/test_typed_asset_graph.py
python -m pytest
```
