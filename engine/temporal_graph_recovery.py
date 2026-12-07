"""Explicit, fail-closed recovery for durable temporal asset projections."""

from __future__ import annotations

from typing import Any

from core.scope import ScopeEnforcer
from engine.monitoring_store import MonitoringStore
from engine.temporal_graph import TemporalAssetGraph


def recover_temporal_graph(
    store: MonitoringStore,
    monitoring_id: str,
    *,
    scope: ScopeEnforcer,
) -> dict[str, Any]:
    """Rebuild a temporal graph from verified durable snapshots without collection.

    Every snapshot must have a persisted completeness marker. Replay is ordered,
    deterministic, and accepted only when its complete exported projection
    exactly matches the integrity-checked latest materialized projection.
    """
    ledger = store.load_temporal_recovery_records(monitoring_id, scope=scope)
    persisted = ledger["latest_projection"]
    limits = persisted.get("limits")
    if not isinstance(limits, dict):
        raise ValueError("persisted temporal projection limits are invalid")
    history_limit = limits.get("max_history_per_subject")
    event_limit = limits.get("max_events")
    if (
        isinstance(history_limit, bool)
        or not isinstance(history_limit, int)
        or history_limit < 1
        or isinstance(event_limit, bool)
        or not isinstance(event_limit, int)
        or event_limit < 1
    ):
        raise ValueError("persisted temporal projection limits are invalid")
    timeline = TemporalAssetGraph(
        max_history_per_subject=history_limit,
        max_events=event_limit,
    )
    last_result: dict[str, Any] | None = None
    for record in ledger["records"]:
        last_result = timeline.ingest(
            record["snapshot"],
            complete=record["complete"],
            scope=scope,
        )

    rebuilt = timeline.to_dict()
    if rebuilt != persisted:
        raise ValueError(
            "temporal recovery replay does not match the persisted projection"
        )
    if last_result is None:
        raise ValueError("temporal recovery produced no replay result")
    return {
        "graph": timeline,
        "projection": rebuilt,
        "sequence": ledger["latest_sequence"],
        "complete": ledger["latest_complete"],
        "records_replayed": len(ledger["records"]),
        "result": last_result,
    }
