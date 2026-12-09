"""Bounded, offline temporal projection for authorized asset snapshots."""

from __future__ import annotations

import copy
import hashlib
import json
from datetime import datetime
from typing import Any

from core.scope import ScopeEnforcer
from engine.monitoring import validate_snapshot


def _canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _event(
    kind: str,
    key: str,
    sequence: int,
    stamp: str,
    before: str | None,
    after: str,
    evidence: list[str],
) -> dict[str, Any]:
    body = {
        "kind": kind,
        "subject_key": key,
        "sequence": sequence,
        "observed_at": stamp,
        "before": before,
        "after": after,
        "evidence_refs": sorted(set(evidence)),
    }
    digest = hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest()[:24]
    return {"event_id": f"temporal:{digest}", **body}


class TemporalAssetGraph:
    """Track stable typed subjects; partial collections never imply absence."""

    schema_version = "1.0"

    def __init__(
        self, *, max_history_per_subject: int = 256, max_events: int = 10_000
    ) -> None:
        for name, value in (
            ("max_history_per_subject", max_history_per_subject),
            ("max_events", max_events),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"{name} must be a positive integer")
        self.max_history_per_subject = max_history_per_subject
        self.max_events = max_events
        self.monitoring_id: str | None = None
        self.target: str | None = None
        self.scope_fingerprint: str | None = None
        self.last_sequence: int | None = None
        self.last_observed_at: str | None = None
        self._last_input_digest: str | None = None
        self._last_result: dict[str, Any] | None = None
        self.subjects: dict[str, dict[str, Any]] = {}
        # Track only currently present subjects; historical records remain auditable.
        self._present_subject_keys: set[str] = set()
        self.events: list[dict[str, Any]] = []

    def ingest(
        self, snapshot: dict[str, Any], *, complete: bool, scope: ScopeEnforcer
    ) -> dict[str, Any]:
        """Apply a validated snapshot. Exact latest replay is idempotent."""
        if not isinstance(complete, bool):
            raise TypeError("complete must be an explicit boolean")
        validate_snapshot(snapshot, scope=scope)
        sequence = snapshot["sequence"]
        stamp = snapshot["observed_at"]
        current_time = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
        input_digest = hashlib.sha256(
            _canonical({"snapshot": snapshot, "complete": complete}).encode("utf-8")
        ).hexdigest()

        if self.monitoring_id is not None:
            if snapshot["monitoring_id"] != self.monitoring_id:
                raise ValueError(
                    "monitoring identity changed; create a new temporal graph"
                )
            if snapshot["target"] != self.target:
                raise ValueError(
                    "monitoring target changed; create a new temporal graph"
                )
            if snapshot["scope_fingerprint"] != self.scope_fingerprint:
                raise ValueError(
                    "monitoring scope changed; create a new temporal graph"
                )
            if sequence == self.last_sequence:
                if (
                    input_digest == self._last_input_digest
                    and self._last_result is not None
                ):
                    return copy.deepcopy(self._last_result)
                raise ValueError("conflicting replay for the latest sequence")
            if sequence < self.last_sequence:
                raise ValueError("snapshot sequence moved backwards")
            if self.last_observed_at is None:
                raise ValueError(
                    "temporal checkpoint is missing its observation timestamp"
                )
            previous_time = datetime.fromisoformat(
                self.last_observed_at.replace("Z", "+00:00")
            )
            if current_time <= previous_time:
                raise ValueError("snapshot timestamp did not advance")

        graph = snapshot["graph"]
        current: dict[str, dict[str, Any]] = {}
        for asset in graph["assets"]:
            current[f"asset:{asset['id']}"] = {
                "subject_type": "asset",
                "identity": asset["id"],
                "descriptor": {
                    "type": asset["type"],
                    "value": asset["value"],
                    "metadata": asset.get("metadata", {}),
                },
                "evidence_refs": sorted(
                    {item["id"] for item in asset.get("evidence", [])}
                ),
            }
        for edge in graph["relationships"]:
            current[f"relationship:{edge['id']}"] = {
                "subject_type": "relationship",
                "identity": edge["id"],
                "descriptor": {
                    "type": edge["type"],
                    "source": edge["source"],
                    "target": edge["target"],
                    "metadata": edge.get("metadata", {}),
                },
                "evidence_refs": sorted(
                    {item["id"] for item in edge.get("evidence", [])}
                ),
            }

        if self.monitoring_id is None:
            self.monitoring_id = snapshot["monitoring_id"]
            self.target = snapshot["target"]
            self.scope_fingerprint = snapshot["scope_fingerprint"]

        cycle_events: list[dict[str, Any]] = []
        for key in sorted(current):
            observed = current[key]
            record = self.subjects.get(key)
            if record is None:
                record = {
                    "subject_key": key,
                    "subject_type": observed["subject_type"],
                    "identity": observed["identity"],
                    "descriptor": copy.deepcopy(observed["descriptor"]),
                    "first_seen": stamp,
                    "last_seen": stamp,
                    "first_seen_sequence": sequence,
                    "last_seen_sequence": sequence,
                    "status": "present",
                    "disappeared_at": None,
                    "disappeared_sequence": None,
                    "evidence_ids": [],
                    "history": [],
                }
                self.subjects[key] = record
                self._present_subject_keys.add(key)
                cycle_events.append(
                    _event(
                        "subject_first_seen",
                        key,
                        sequence,
                        stamp,
                        None,
                        "present",
                        observed["evidence_refs"],
                    )
                )
            elif record["status"] == "disappeared":
                record["status"] = "present"
                self._present_subject_keys.add(key)
                record["disappeared_at"] = None
                record["disappeared_sequence"] = None
                cycle_events.append(
                    _event(
                        "subject_reappeared",
                        key,
                        sequence,
                        stamp,
                        "disappeared",
                        "present",
                        observed["evidence_refs"],
                    )
                )

            record["descriptor"] = copy.deepcopy(observed["descriptor"])
            record["last_seen"] = stamp
            record["last_seen_sequence"] = sequence
            record["evidence_ids"] = sorted(
                set(record["evidence_ids"]) | set(observed["evidence_refs"])
            )
            history_item = {
                "sequence": sequence,
                "observed_at": stamp,
                "evidence_refs": observed["evidence_refs"],
                "descriptor_digest": hashlib.sha256(
                    _canonical(observed["descriptor"]).encode("utf-8")
                ).hexdigest(),
            }
            record["history"].append(history_item)
            record["history"] = record["history"][-self.max_history_per_subject :]

        if complete:
            cycle_events.extend(
                self._reconcile_disappearances(
                    current, sequence=sequence, stamp=stamp
                )
            )

        cycle_events.sort(
            key=lambda item: (item["kind"], item["subject_key"], item["event_id"])
        )
        self.events.extend(cycle_events)
        self.events = self.events[-self.max_events :]
        self.last_sequence = sequence
        self.last_observed_at = stamp
        self._last_input_digest = input_digest
        result = {
            "schema_version": self.schema_version,
            "monitoring_id": self.monitoring_id,
            "sequence": sequence,
            "complete": complete,
            "subjects_observed": len(current),
            "events": copy.deepcopy(cycle_events),
            "summary": {
                "present": sum(
                    x["status"] == "present" for x in self.subjects.values()
                ),
                "disappeared": sum(
                    x["status"] == "disappeared" for x in self.subjects.values()
                ),
                "events": len(cycle_events),
            },
        }
        self._last_result = copy.deepcopy(result)
        return result

    def _reconcile_disappearances(
        self,
        current: dict[str, dict[str, Any]],
        *,
        sequence: int,
        stamp: str,
    ) -> list[dict[str, Any]]:
        """Mark absent active subjects without scanning historical subjects."""
        cycle_events: list[dict[str, Any]] = []
        for key in sorted(self._present_subject_keys - current.keys()):
            record = self.subjects[key]
            record["status"] = "disappeared"
            record["disappeared_at"] = stamp
            record["disappeared_sequence"] = sequence
            self._present_subject_keys.remove(key)
            cycle_events.append(
                _event(
                    "subject_disappeared",
                    key,
                    sequence,
                    stamp,
                    "present",
                    "disappeared",
                    record["evidence_ids"],
                )
            )
        return cycle_events

    def to_dict(self) -> dict[str, Any]:
        """Export a deterministic view of the current temporal projection."""
        return {
            "schema_version": self.schema_version,
            "monitoring_id": self.monitoring_id,
            "target": self.target,
            "scope_fingerprint": self.scope_fingerprint,
            "last_sequence": self.last_sequence,
            "last_observed_at": self.last_observed_at,
            "subjects": [
                copy.deepcopy(self.subjects[key]) for key in sorted(self.subjects)
            ],
            "events": copy.deepcopy(self.events),
            "limits": {
                "max_history_per_subject": self.max_history_per_subject,
                "max_events": self.max_events,
            },
        }
