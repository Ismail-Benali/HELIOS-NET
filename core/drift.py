"""
HELIOS-NET :: core/drift.py
Attack Surface Drift & Diff Detection Engine.
Compares historical campaign states / WAL snapshots to detect new or removed ASM assets.
"""

from __future__ import annotations

import ipaddress
from typing import Any


def _endpoint_identity(
    finding: dict[str, Any],
) -> tuple[str, str | None, int | str | None, str]:
    """Return the stable network-endpoint identity for one finding.

    Service fingerprints are observations and may change without a new endpoint.
    The transport protocol is part of the identity; absent protocol metadata
    defaults to TCP for compatibility with historical TCP scanner findings.
    """
    raw_host = finding.get("host")
    host = str(raw_host).strip().lower().rstrip(".") if raw_host is not None else ""

    raw_ip = finding.get("ip")
    if raw_ip is None or raw_ip == "":
        try:
            ip = str(ipaddress.ip_address(host))
        except ValueError:
            ip = None
    else:
        raw_ip_text = str(raw_ip).strip()
        try:
            ip = str(ipaddress.ip_address(raw_ip_text))
        except ValueError:
            ip = raw_ip_text.lower()

    raw_port = finding.get("port")
    try:
        port: int | str | None = int(raw_port) if raw_port is not None else None
    except (TypeError, ValueError):
        port = str(raw_port) if raw_port is not None else None

    protocol = str(
        finding.get("protocol", finding.get("transport", "tcp")) or "tcp"
    ).strip().lower()
    return host, ip, port, protocol


def _endpoint_record(
    identity: tuple[str, str | None, int | str | None, str],
) -> dict[str, Any]:
    host, ip, port, protocol = identity
    record: dict[str, Any] = {
        "host": host,
        "port": port,
        "protocol": protocol,
    }
    if ip is not None:
        record["ip"] = ip
    return record


def compute_surface_drift(
    previous_findings: list[dict[str, Any]], current_findings: list[dict[str, Any]]
) -> dict[str, Any]:
    """Compare endpoint identities, including resolved IP and transport protocol."""
    previous = {
        identity: _endpoint_record(identity)
        for identity in (_endpoint_identity(f) for f in previous_findings)
    }
    current = {
        identity: _endpoint_record(identity)
        for identity in (_endpoint_identity(f) for f in current_findings)
    }

    def sort_key(
        identity: tuple[str, str | None, int | str | None, str],
    ) -> tuple[str, ...]:
        return tuple(
            "" if part is None else str(part).lower() for part in identity
        )
    previous_keys = set(previous)
    current_keys = set(current)
    new_keys = sorted(current_keys - previous_keys, key=sort_key)
    removed_keys = sorted(previous_keys - current_keys, key=sort_key)
    stable_keys = sorted(current_keys & previous_keys, key=sort_key)

    new_assets = [current[key] for key in new_keys]
    removed_assets = [previous[key] for key in removed_keys]
    stable_assets = [current[key] for key in stable_keys]

    return {
        "new_assets": new_assets,
        "removed_assets": removed_assets,
        "stable_assets": stable_assets,
        "drift_detected": bool(new_assets or removed_assets),
    }
