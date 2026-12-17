"""Validate verification references against immutable parent graph evidence.

This module performs provenance checks only. It does not compare observations,
infer source independence, or adjudicate evidence.
"""

from __future__ import annotations

from typing import Any

from engine.graph.model import Evidence


def validate_source_observation_ids(
    snapshots: dict[str, Any] | list[dict[str, Any]],
    source_observation_ids: Any,
) -> list[dict[str, Any]]:
    """Resolve source IDs across the baseline and candidate parent snapshots.

    Evidence IDs are recomputed from their canonical source, timestamp,
    reference, and attributes. Occurrences retain the monitoring sequence and
    graph subjects that carry each source record.
    """
    if (
        not isinstance(source_observation_ids, (list, tuple))
        or not source_observation_ids
        or len(source_observation_ids) > 10
        or any(
            not isinstance(value, str)
            or not value.strip()
            or len(value.strip()) > 128
            for value in source_observation_ids
        )
    ):
        raise ValueError("source_observation_ids must contain 1 to 10 non-empty IDs")
    requested = tuple(value.strip() for value in source_observation_ids)
    if len(set(requested)) != len(requested):
        raise ValueError("source_observation_ids must be unique")

    parent_snapshots = [snapshots] if isinstance(snapshots, dict) else snapshots
    if not isinstance(parent_snapshots, list) or not parent_snapshots:
        raise ValueError("at least one parent snapshot is required")

    indexed: dict[str, dict[str, Any]] = {}
    for snapshot in parent_snapshots:
        if not isinstance(snapshot, dict):
            raise TypeError("parent snapshot must be an object")
        graph = snapshot.get("graph")
        if not isinstance(graph, dict):
            raise ValueError("parent snapshot has no graph evidence")
        assets = graph.get("assets")
        relationships = graph.get("relationships")
        if not isinstance(assets, list) or not isinstance(relationships, list):
            raise ValueError("parent graph requires assets and relationships arrays")
        monitoring_id = snapshot.get("monitoring_id")
        sequence = snapshot.get("sequence")
        if not isinstance(monitoring_id, str) or not monitoring_id.strip():
            raise ValueError("parent snapshot monitoring_id must be non-empty")
        if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 0:
            raise ValueError("parent snapshot sequence must be a non-negative integer")

        for collection_name, records, occurrence_key in (
            ("assets", assets, "asset_ids"),
            ("relationships", relationships, "relationship_ids"),
        ):
            for record in records:
                if not isinstance(record, dict) or not isinstance(
                    record.get("id"), str
                ):
                    raise ValueError(
                        f"parent graph contains an invalid {collection_name} record"
                    )
                evidence_items = record.get("evidence", [])
                if not isinstance(evidence_items, list):
                    raise ValueError("parent graph evidence must be an array")
                for item in evidence_items:
                    if not isinstance(item, dict):
                        raise ValueError(
                            "parent graph contains an invalid evidence record"
                        )
                    evidence_id = item.get("id")
                    source = item.get("source")
                    observed_at = item.get("observed_at")
                    reference = item.get("reference", "")
                    attributes = item.get("attributes", {})
                    if (
                        not isinstance(evidence_id, str)
                        or not evidence_id.strip()
                        or not isinstance(source, str)
                        or not isinstance(observed_at, str)
                        or not isinstance(reference, str)
                        or not isinstance(attributes, dict)
                    ):
                        raise ValueError(
                            "parent graph evidence record has invalid fields"
                        )
                    evidence = Evidence(
                        source=source,
                        observed_at=observed_at,
                        reference=reference,
                        attributes=attributes,
                    )
                    if evidence.evidence_id != evidence_id:
                        raise ValueError(
                            "parent graph evidence ID does not match its content"
                        )
                    entry = indexed.setdefault(
                        evidence_id,
                        {
                            "id": evidence_id,
                            "source": evidence.source.strip(),
                            "observed_at": evidence.observed_at,
                            "reference": evidence.reference,
                            "occurrences": [],
                        },
                    )
                    if (
                        entry["source"] != evidence.source.strip()
                        or entry["observed_at"] != evidence.observed_at
                        or entry["reference"] != evidence.reference
                    ):
                        raise ValueError(
                            "one evidence ID maps to conflicting provenance"
                        )
                    occurrence = next(
                        (
                            item
                            for item in entry["occurrences"]
                            if item["monitoring_id"] == monitoring_id
                            and item["sequence"] == sequence
                        ),
                        None,
                    )
                    if occurrence is None:
                        occurrence = {
                            "monitoring_id": monitoring_id,
                            "sequence": sequence,
                            "asset_ids": [],
                            "relationship_ids": [],
                        }
                        entry["occurrences"].append(occurrence)
                    if record["id"] not in occurrence[occurrence_key]:
                        occurrence[occurrence_key].append(record["id"])

    missing = [value for value in requested if value not in indexed]
    if missing:
        raise ValueError(
            "source observation IDs are not present in parent baseline/candidate: "
            + ", ".join(missing)
        )
    return [
        {
            **indexed[value],
            "occurrences": sorted(
                indexed[value]["occurrences"],
                key=lambda item: (item["monitoring_id"], item["sequence"]),
            ),
        }
        for value in requested
    ]
