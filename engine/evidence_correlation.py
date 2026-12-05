"""Deterministic, conservative correlation of evidence already in a typed graph.

This module is offline: it never resolves identifiers, opens sockets, or merges
source records. Correlation is expressed as versioned links with provenance.
"""

from __future__ import annotations

from datetime import UTC, datetime
from itertools import combinations
from typing import Any

CORRELATION_SCHEMA_VERSION = "1.0"
CORRELATION_VERSION = "1.0"
DEFAULT_WINDOW_SECONDS = 300
MAX_WINDOW_SECONDS = 2_592_000


def _timestamp(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("evidence observed_at must include a timezone")
    return parsed.astimezone(UTC)


def _subject_records(graph: Any) -> list[dict[str, Any]]:
    if not hasattr(graph, "assets") or not hasattr(graph, "relationships"):
        raise TypeError("graph must be a TypedAssetGraph-compatible object")

    subjects: list[dict[str, Any]] = []
    for asset in graph.assets.values():
        subjects.append(
            {
                "kind": "asset",
                "id": asset.id,
                "type": asset.type.value,
                "value": asset.canonical_value,
                "evidence": asset.evidence,
            }
        )
    for relationship in graph.relationships.values():
        subjects.append(
            {
                "kind": "relationship",
                "id": relationship.id,
                "type": relationship.type.value,
                "source": relationship.source,
                "target": relationship.target,
                "evidence": relationship.evidence,
            }
        )
    subjects.sort(key=lambda item: (item["kind"], item["id"]))
    return subjects


def _shared_attributes(
    left: dict[str, Any], right: dict[str, Any]
) -> tuple[list[str], list[str]]:
    left_attrs = left["attributes"]
    right_attrs = right["attributes"]
    shared = sorted(set(left_attrs).intersection(right_attrs))
    matching = [key for key in shared if left_attrs[key] == right_attrs[key]]
    conflicting = [key for key in shared if left_attrs[key] != right_attrs[key]]
    return matching, conflicting


class EvidenceCorrelationEngine:
    """Correlate provenance on the same typed graph subject, conservatively.

    Evidence is only compared after the typed graph has established subject
    identity. Hostnames, timestamps, source names, and banner-like attributes
    are never used alone to join different assets.
    """

    def correlate(
        self,
        graph: Any,
        *,
        window_seconds: int = DEFAULT_WINDOW_SECONDS,
    ) -> dict[str, Any]:
        if (
            isinstance(window_seconds, bool)
            or not isinstance(window_seconds, int)
            or not 0 <= window_seconds <= MAX_WINDOW_SECONDS
        ):
            raise ValueError(
                f"window_seconds must be an integer in [0, {MAX_WINDOW_SECONDS}]"
            )

        subjects = _subject_records(graph)
        correlations: list[dict[str, Any]] = []
        occurrences: dict[str, list[dict[str, str]]] = {}

        for subject in subjects:
            records = []
            for evidence_id, evidence in subject["evidence"].items():
                record = evidence.to_dict()
                observed = _timestamp(record["observed_at"])
                record["observed_at_utc"] = (
                    observed.isoformat(timespec="microseconds").replace("+00:00", "Z")
                )
                records.append(record)
                occurrences.setdefault(evidence_id, []).append(
                    {"subject_kind": subject["kind"], "subject_id": subject["id"]}
                )

            records.sort(
                key=lambda item: (
                    item["observed_at_utc"],
                    item["source"],
                    item["id"],
                )
            )
            links: list[dict[str, Any]] = []
            for left, right in combinations(records, 2):
                left_time = _timestamp(left["observed_at_utc"])
                right_time = _timestamp(right["observed_at_utc"])
                delta = abs((right_time - left_time).total_seconds())
                matching, conflicting = _shared_attributes(left, right)

                if left["observed_at_utc"] == right["observed_at_utc"] and conflicting:
                    links.append(
                        {
                            "kind": "conflicting_observations",
                            "evidence_refs": [left["id"], right["id"]],
                            "attribute_keys": conflicting,
                            "reason": "Shared attributes disagree at the same UTC observation time.",
                        }
                    )
                elif (
                    left["source"] != right["source"]
                    and delta <= window_seconds
                    and matching
                    and not conflicting
                ):
                    links.append(
                        {
                            "kind": "cross_source_corroboration",
                            "evidence_refs": [left["id"], right["id"]],
                            "attribute_keys": matching,
                            "reason": "Distinct source labels agree on shared attributes within the configured time window.",
                        }
                    )

            if records:
                correlations.append(
                    {
                        "subject": {
                            key: value
                            for key, value in subject.items()
                            if key not in {"evidence"}
                        },
                        "evidence": records,
                        "links": sorted(
                            links,
                            key=lambda item: (
                                item["kind"],
                                item["evidence_refs"],
                                item["attribute_keys"],
                            ),
                        ),
                    }
                )

        duplicates = [
            {
                "evidence_ref": evidence_id,
                "occurrences": sorted(
                    refs,
                    key=lambda item: (item["subject_kind"], item["subject_id"]),
                ),
            }
            for evidence_id, refs in sorted(occurrences.items())
            if len(refs) > 1
        ]

        return {
            "schema_version": CORRELATION_SCHEMA_VERSION,
            "correlation_version": CORRELATION_VERSION,
            "window_seconds": window_seconds,
            "subjects_analyzed": len(correlations),
            "evidence_records": sum(len(item["evidence"]) for item in correlations),
            "correlations": correlations,
            "exact_duplicates": duplicates,
        }
