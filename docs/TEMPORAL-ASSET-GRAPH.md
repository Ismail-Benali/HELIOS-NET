# Temporal Asset Graph (v1.0)

## Purpose and boundary

\`engine.temporal_graph.TemporalAssetGraph\` projects authorized typed graph
snapshots into a bounded temporal inventory. Stable typed asset and
relationship IDs remain the identity keys; changes in IP assignments,
metadata, or evidence do not silently create replacement identities.

The projection remains offline and does not collect, resolve, probe, schedule,
or widen authorization. The caller must provide an already validated snapshot
and an explicit collection completeness boolean from the collector. The
SQLite monitoring ledger can persist an exported projection explicitly after
the matching snapshot has been committed.

## Presence semantics

- First observation records \`first_seen\`, \`last_seen\`, and sequence markers.
- Later observations update \`last_seen\` and append bounded history.
- Absence in a **complete** collection changes a subject to \`disappeared\`;
  the record is retained and never deleted.
- Absence in a **partial** collection does not change a subject's presence.
  Subjects actually observed in a partial collection can still be refreshed.
- A later observation changes a disappeared subject back to \`present\` and
  emits \`subject_reappeared\`.
- Distinct evidence IDs are stored as a set; repeated evidence references do
  not inflate the distinct evidence inventory.

## Authorization and comparability

Every snapshot is passed through \`validate_snapshot(snapshot, scope=...)\`,
which verifies its digest and rechecks the target and graph endpoints against
the explicit active \`ScopeEnforcer\`. One projection is bound to one monitoring
ID, target, and exact scope fingerprint. A changed identity, target, or scope
requires a new projection and baseline.

Sequence and observation time must advance. An exact replay of the latest
sequence and completeness flag is idempotent. A conflicting replay or
backward sequence/time is rejected.

## Boundedness and durability

Defaults retain at most 256 history entries per subject and 10,000 transition
events. Both limits are configurable positive integers. Older history/events
are truncated from this in-memory projection; first/last-seen markers and
distinct evidence IDs remain.

Export the current projection with \`to_dict()\`. This first increment is not a
durable source of record. Durable temporal history, retention/archival, and
integration with the SQLite monitoring ledger require a separate migration
and crash-recovery review.

## Validation

\`\`\`bash
python -m pytest tests/test_temporal_graph.py tests/test_monitoring.py tests/test_typed_asset_graph.py
\`\`\`
