"""HELIOS-NET :: modules/exfil/collector.py
Collecting and correlating data (findings) from campaign sources.

Responsibilities:
  - Merges the scattered module results into a single organized repository.
  - Embeds timestamps and campaign identifiers for tracking.
  - Produces a final (JSON/JSONL) output ready for reporting or storage.
"""

from __future__ import annotations

import json
import time
import uuid
from typing import Any


class Collector:
    """Collects and aggregates finding sheets."""

    def __init__(self, campaign_id: str | None = None):
        self.campaign_id = campaign_id or uuid.uuid4().hex
        self._findings: list[dict[str, Any]] = []
        self._dedupe: set[tuple[Any, ...]] = set()

    def add(self, finding: dict[str, Any]) -> bool:
        """Adds a finding (with simple deduplication by a natural id)."""
        natural_id = (
            finding.get("module"),
            finding.get("host"),
            finding.get("ip"),
            finding.get("port"),
            finding.get("service"),
        )
        if natural_id in self._dedupe:
            return False
        self._dedupe.add(natural_id)
        rec = dict(finding)
        rec.setdefault("ts", time.time())
        rec.setdefault("campaign_id", self.campaign_id)
        self._findings.append(rec)
        return True

    def extend(self, findings: list[dict[str, Any]]) -> int:
        n = 0
        for f in findings:
            n += int(self.add(f))
        return n

    def all(self) -> list[dict[str, Any]]:
        return list(self._findings)

    def to_json(self, indent: int | None = 2) -> str:
        return json.dumps(self._findings, ensure_ascii=False, indent=indent)

    def write(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(self.to_json())
