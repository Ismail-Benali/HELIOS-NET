"""Offline tests for the shared durable per-host request limiter."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

import pytest

from engine.monitoring_store import MonitoringStore


def test_host_request_slots_serialize_across_store_instances(tmp_path):
    stores = [MonitoringStore(tmp_path) for _ in range(4)]

    with ThreadPoolExecutor(max_workers=4) as executor:
        delays = list(
            executor.map(
                lambda store: store.reserve_host_request_slot(
                    "App.Example.Test.",
                    now_monotonic=1_767_225_600.0,
                    min_interval_seconds=0.1,
                ),
                stores,
            )
        )

    assert sorted(delays) == pytest.approx([0.0, 0.1, 0.2, 0.3])


def test_monotonic_epoch_reset_clears_stale_slots_after_reboot(tmp_path):
    store = MonitoringStore(tmp_path)

    assert (
        store.reserve_host_request_slot(
            "2001:0db8:0000:0000:0000:0000:0000:0005",
            now_monotonic=1000.0,
        )
        == 0.0
    )
    assert (
        store.reserve_host_request_slot("2001:db8::5", now_monotonic=1.0)
        == 0.0
    )
    assert (
        store.reserve_host_request_slot("2001:db8::5", now_monotonic=1.0)
        == pytest.approx(0.1)
    )


def test_host_request_slot_rejects_invalid_host_and_interval(tmp_path):
    store = MonitoringStore(tmp_path)

    with pytest.raises(ValueError, match="valid hostname"):
        store.reserve_host_request_slot("bad host", now_monotonic=1000.0)
    with pytest.raises(ValueError, match="between 0.01 and 60"):
        store.reserve_host_request_slot(
            "app.example.test", now_monotonic=1000.0, min_interval_seconds=0
        )
