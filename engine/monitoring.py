"""Deterministic, offline snapshots and drift comparison for authorized assets.

This module never performs DNS resolution, opens sockets, schedules jobs, or
widens scope. Callers must provide an explicit ScopeEnforcer and an already
collected TypedAssetGraph.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from core.scope import ScopeEnforcer
from engine.graph.model import TypedAssetGraph

SNAPSHOT_SCHEMA_VERSION = "1.0"
DIFF_SCHEMA_VERSION = "1.0"


def _canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _timestamp(value: str, field: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a timezone-aware ISO-8601 timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(
            f"{field} must be a timezone-aware ISO-8601 timestamp"
        ) from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"{field} must include an explicit timezone")
    return parsed.astimezone(UTC)


def _scope_document(scope: ScopeEnforcer) -> dict[str, Any]:
    if not isinstance(scope, ScopeEnforcer):
        raise TypeError("scope must be an explicit ScopeEnforcer")
    return {
        "domains": sorted(set(scope.domains)),
        "cidrs": sorted(str(network) for network in scope.networks),
        "ports": sorted(set(scope.ports)),
    }


def _scope_fingerprint(document: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical_json(document).encode("utf-8")).hexdigest()


def _validate_graph_scope(graph: TypedAssetGraph, scope: ScopeEnforcer) -> None:
    """Reject every out-of-scope host/IP/service endpoint before snapshotting."""
    for asset in graph.assets.values():
        if asset.type.value in {"domain", "host", "ip"}:
            scope.check(asset.canonical_value)
        elif asset.type.value == "url":
            parts = urlsplit(asset.canonical_value)
            if not parts.hostname:
                raise ValueError(f"URL asset {asset.id} has no hostname")
            scope.check(parts.hostname)
            if parts.port is not None:
                scope.check_ports([parts.port])
        elif asset.type.value == "service":
            # Discovery service identities use protocol/port/name, e.g. tcp/443/https.
            pieces = asset.canonical_value.split("/", 2)
            if len(pieces) >= 2 and pieces[1].isdigit():
                scope.check_ports([int(pieces[1])])


def build_snapshot(
    *,
    monitoring_id: str,
    sequence: int,
    observed_at: str,
    target: str,
    graph: TypedAssetGraph,
    scope: ScopeEnforcer,
) -> dict[str, Any]:
    """Build a versioned snapshot from an existing graph, failing closed."""
    if not isinstance(monitoring_id, str) or not monitoring_id.strip():
        raise ValueError("monitoring_id must be a non-empty string")
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 0:
        raise ValueError("sequence must be a non-negative integer")
    _timestamp(observed_at, "observed_at")
    if not isinstance(target, str) or not target.strip():
        raise ValueError("target must be a non-empty string")
    if not isinstance(graph, TypedAssetGraph):
        raise TypeError("graph must be a TypedAssetGraph")
    if not isinstance(scope, ScopeEnforcer):
        raise TypeError("scope must be an explicit ScopeEnforcer")

    # Authorization is performed before any snapshot is emitted. This function
    # intentionally has no network-capable code path.
    scope.check(target)
    _validate_graph_scope(graph, scope)
    scope_doc = _scope_document(scope)
    graph_doc = graph.to_dict()
    graph_digest = hashlib.sha256(
        _canonical_json(graph_doc).encode("utf-8")
    ).hexdigest()
    return {
        "schema_version": SNAPSHOT_SCHEMA_VERSION,
        "monitoring_id": monitoring_id.strip(),
        "sequence": sequence,
        "observed_at": observed_at,
        "target": target.strip(),
        "scope": scope_doc,
        "scope_fingerprint": _scope_fingerprint(scope_doc),
        "graph": graph_doc,
        "graph_digest": graph_digest,
    }


def _verify_snapshot(
    snapshot: dict[str, Any], field: str
) -> tuple[datetime, dict[str, Any]]:
    if not isinstance(snapshot, dict):
        raise TypeError(f"{field} must be an object")
    required = {
        "schema_version",
        "monitoring_id",
        "sequence",
        "observed_at",
        "target",
        "scope",
        "scope_fingerprint",
        "graph",
        "graph_digest",
    }
    missing = sorted(required - snapshot.keys())
    if missing:
        raise ValueError(f"{field} is missing required fields: {missing}")
    if snapshot["schema_version"] != SNAPSHOT_SCHEMA_VERSION:
        raise ValueError(f"{field} has unsupported schema_version")
    if not isinstance(snapshot["monitoring_id"], str) or not snapshot["monitoring_id"]:
        raise ValueError(f"{field}.monitoring_id must be non-empty")
    sequence = snapshot["sequence"]
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 0:
        raise ValueError(f"{field}.sequence must be a non-negative integer")
    if not isinstance(snapshot["target"], str) or not snapshot["target"]:
        raise ValueError(f"{field}.target must be non-empty")
    scope_doc = snapshot["scope"]
    if not isinstance(scope_doc, dict) or set(scope_doc) != {
        "domains",
        "cidrs",
        "ports",
    }:
        raise ValueError(f"{field}.scope has an invalid shape")
    if _scope_fingerprint(scope_doc) != snapshot["scope_fingerprint"]:
        raise ValueError(f"{field}.scope fingerprint does not match its policy")
    graph = snapshot["graph"]
    if not isinstance(graph, dict) or graph.get("schema_version") != "1.0":
        raise ValueError(f"{field}.graph must use typed asset graph schema 1.0")
    digest = hashlib.sha256(_canonical_json(graph).encode("utf-8")).hexdigest()
    if digest != snapshot["graph_digest"]:
        raise ValueError(f"{field}.graph digest mismatch")
    if not isinstance(graph.get("assets"), list) or not isinstance(
        graph.get("relationships"), list
    ):
        raise ValueError(f"{field}.graph requires assets and relationships arrays")
    return _timestamp(snapshot["observed_at"], f"{field}.observed_at"), graph


def _validate_graph_document_scope(
    graph: dict[str, Any], scope: ScopeEnforcer, field: str
) -> None:
    assets = graph.get("assets")
    relationships = graph.get("relationships")
    if not isinstance(assets, list) or not isinstance(relationships, list):
        raise ValueError(f"{field} requires assets and relationships arrays")

    asset_ids: set[str] = set()
    for index, asset in enumerate(assets):
        if not isinstance(asset, dict):
            raise ValueError(f"{field}.assets[{index}] must be an object")
        asset_id = asset.get("id")
        kind = asset.get("type")
        value = asset.get("value")
        if (
            not isinstance(asset_id, str)
            or not asset_id
            or asset_id in asset_ids
            or not isinstance(value, str)
        ):
            raise ValueError(f"{field}.assets[{index}] has an invalid identity")
        if kind not in {
            "domain",
            "host",
            "ip",
            "service",
            "url",
            "certificate",
        }:
            raise ValueError(f"{field}.assets[{index}] has an unsupported type")
        evidence = asset.get("evidence", [])
        if not isinstance(evidence, list) or any(
            not isinstance(item, dict) or not isinstance(item.get("id"), str)
            for item in evidence
        ):
            raise ValueError(f"{field}.assets[{index}] has invalid evidence")
        asset_ids.add(asset_id)
        if kind in {"domain", "host", "ip"}:
            scope.check(value)
        elif kind == "url":
            parts = urlsplit(value)
            if not parts.hostname:
                raise ValueError(f"{field}.assets[{index}] has an invalid URL")
            scope.check(parts.hostname)
            if parts.port is not None:
                scope.check_ports([parts.port])
        elif kind == "service":
            pieces = value.split("/", 2)
            if len(pieces) >= 2 and pieces[1].isdigit():
                scope.check_ports([int(pieces[1])])

    relationship_ids: set[str] = set()
    for index, relationship in enumerate(relationships):
        if not isinstance(relationship, dict):
            raise ValueError(f"{field}.relationships[{index}] must be an object")
        relationship_id = relationship.get("id")
        if (
            not isinstance(relationship_id, str)
            or not relationship_id
            or relationship_id in relationship_ids
            or relationship.get("source") not in asset_ids
            or relationship.get("target") not in asset_ids
            or relationship.get("type")
            not in {
                "subdomain_of",
                "resolves_to",
                "cname_to",
                "discovers_service",
                "hosts_service",
                "hosted_on",
                "certificate_for",
                "redirects_to",
            }
        ):
            raise ValueError(
                f"{field}.relationships[{index}] has invalid identity or endpoints"
            )
        evidence = relationship.get("evidence", [])
        if not isinstance(evidence, list) or any(
            not isinstance(item, dict) or not isinstance(item.get("id"), str)
            for item in evidence
        ):
            raise ValueError(f"{field}.relationships[{index}] has invalid evidence")
        relationship_ids.add(relationship_id)


def validate_snapshot(
    snapshot: dict[str, Any], *, scope: ScopeEnforcer
) -> dict[str, Any]:
    """Validate snapshot integrity and reauthorize every serialized endpoint."""
    if not isinstance(scope, ScopeEnforcer):
        raise TypeError("scope must be an explicit ScopeEnforcer")
    _, graph = _verify_snapshot(snapshot, "snapshot")
    expected_fingerprint = _scope_fingerprint(_scope_document(scope))
    if snapshot["scope_fingerprint"] != expected_fingerprint:
        raise ValueError(
            "snapshot scope does not match the active authorization policy"
        )
    scope.check(snapshot["target"])
    _validate_graph_document_scope(graph, scope, "snapshot.graph")
    return snapshot


def _latest_service_state(asset: dict[str, Any]) -> str | None:

    evidence = asset.get("evidence", [])
    candidates: list[tuple[datetime, str, str]] = []
    for item in evidence:
        attributes = item.get("attributes", {})
        if not isinstance(attributes, dict):
            continue
        raw = attributes.get("state")
        if raw is None and isinstance(attributes.get("open"), bool):
            raw = "open" if attributes["open"] else "closed"
        if raw is None:
            continue
        try:
            stamp = _timestamp(item.get("observed_at"), "evidence.observed_at")
        except (TypeError, ValueError):
            continue
        candidates.append((stamp, str(item.get("id", "")), str(raw).strip().lower()))
    return max(candidates)[2] if candidates else None


def _event(
    kind: str,
    subject_id: str,
    before: Any,
    after: Any,
    evidence_refs: list[str],
) -> dict[str, Any]:
    identity = {
        "kind": kind,
        "subject_id": subject_id,
        "before": before,
        "after": after,
        "evidence_refs": sorted(set(evidence_refs)),
    }
    alert_id = hashlib.sha256(_canonical_json(identity).encode("utf-8")).hexdigest()[
        :24
    ]
    return {"alert_id": f"alert:{alert_id}", **identity}


def compare_snapshots(
    previous: dict[str, Any],
    current: dict[str, Any],
    *,
    scope: ScopeEnforcer,
) -> dict[str, Any]:
    """Compare two verified snapshots; reject scope changes and clock rollback."""
    previous_time, old_graph = _verify_snapshot(previous, "previous")
    current_time, new_graph = _verify_snapshot(current, "current")
    if not isinstance(scope, ScopeEnforcer):
        raise TypeError("scope must be an explicit ScopeEnforcer")
    if previous["monitoring_id"] != current["monitoring_id"]:
        raise ValueError("snapshots belong to different monitoring identities")
    if previous["scope_fingerprint"] != current["scope_fingerprint"]:
        raise ValueError("monitoring scope changed; create a new monitoring identity")
    expected_fingerprint = _scope_fingerprint(_scope_document(scope))
    if current["scope_fingerprint"] != expected_fingerprint:
        raise ValueError(
            "snapshot scope does not match the active authorization policy"
        )
    scope.check(previous["target"])
    scope.check(current["target"])
    _validate_graph_document_scope(old_graph, scope, "previous.graph")
    _validate_graph_document_scope(new_graph, scope, "current.graph")
    if previous["target"] != current["target"]:
        raise ValueError("monitoring target changed; create a new monitoring identity")
    if current["sequence"] <= previous["sequence"]:
        raise ValueError("current sequence must be greater than previous sequence")
    if current_time <= previous_time:
        raise ValueError(
            "snapshot timestamp did not advance; clock skew or replay detected"
        )

    old_assets = {item["id"]: item for item in old_graph["assets"]}
    new_assets = {item["id"]: item for item in new_graph["assets"]}
    old_edges = {item["id"]: item for item in old_graph["relationships"]}
    new_edges = {item["id"]: item for item in new_graph["relationships"]}
    events: list[dict[str, Any]] = []

    for asset_id in sorted(new_assets.keys() - old_assets.keys()):
        item = new_assets[asset_id]
        events.append(
            _event(
                "asset_added",
                asset_id,
                None,
                {"type": item["type"], "value": item["value"]},
                [e["id"] for e in item.get("evidence", [])],
            )
        )
    for asset_id in sorted(old_assets.keys() - new_assets.keys()):
        item = old_assets[asset_id]
        events.append(
            _event(
                "asset_removed",
                asset_id,
                {"type": item["type"], "value": item["value"]},
                None,
                [e["id"] for e in item.get("evidence", [])],
            )
        )
    for edge_id in sorted(new_edges.keys() - old_edges.keys()):
        edge = new_edges[edge_id]
        events.append(
            _event(
                "relationship_added",
                edge_id,
                None,
                {
                    "type": edge["type"],
                    "source": edge["source"],
                    "target": edge["target"],
                },
                [e["id"] for e in edge.get("evidence", [])],
            )
        )
    for edge_id in sorted(old_edges.keys() - new_edges.keys()):
        edge = old_edges[edge_id]
        events.append(
            _event(
                "relationship_removed",
                edge_id,
                {
                    "type": edge["type"],
                    "source": edge["source"],
                    "target": edge["target"],
                },
                None,
                [e["id"] for e in edge.get("evidence", [])],
            )
        )

    for asset_id in sorted(old_assets.keys() & new_assets.keys()):
        old_asset, new_asset = old_assets[asset_id], new_assets[asset_id]
        if old_asset.get("type") == "service":
            before = _latest_service_state(old_asset)
            after = _latest_service_state(new_asset)
            if before is not None and after is not None and before != after:
                refs = [e["id"] for e in new_asset.get("evidence", [])]
                events.append(
                    _event("service_state_changed", asset_id, before, after, refs)
                )

    events.sort(key=lambda item: (item["kind"], item["subject_id"], item["alert_id"]))
    return {
        "schema_version": DIFF_SCHEMA_VERSION,
        "monitoring_id": current["monitoring_id"],
        "from_sequence": previous["sequence"],
        "to_sequence": current["sequence"],
        "from_observed_at": previous["observed_at"],
        "to_observed_at": current["observed_at"],
        "scope_fingerprint": current["scope_fingerprint"],
        "events": events,
        "summary": {
            "total": len(events),
            "by_kind": {
                kind: sum(1 for item in events if item["kind"] == kind)
                for kind in sorted({item["kind"] for item in events})
            },
        },
    }


def deduplicate_alerts(*event_batches: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Stable alert-ID deduplication for a caller-managed audit ledger."""
    unique: dict[str, dict[str, Any]] = {}
    for batch in event_batches:
        if not isinstance(batch, list):
            raise TypeError("each event batch must be a list")
        for event in batch:
            if not isinstance(event, dict) or not isinstance(
                event.get("alert_id"), str
            ):
                raise ValueError("each event must have a string alert_id")
            unique.setdefault(event["alert_id"], event)
    return list(unique.values())
