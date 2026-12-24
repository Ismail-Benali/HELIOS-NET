from __future__ import annotations

import sqlite3

import pytest

from engine.monitoring_store import MonitoringStore
from engine.request_governance import (
    RequestBudget,
    RequestGovernanceConfigurationError,
    RequestGovernanceConflict,
    SQLiteRequestGovernance,
    normalize_host_key,
)


def test_host_normalization_covers_idna_and_dual_stack_addresses():
    assert normalize_host_key("BÜCHER.example.") == "xn--bcher-kva.example"
    assert normalize_host_key("2001:0db8::5") == "2001:db8::5"
    assert normalize_host_key("192.0.2.7") == "192.0.2.7"


def test_host_normalization_rejects_zone_scoped_and_malformed_values():
    with pytest.raises(ValueError, match="valid hostname"):
        normalize_host_key("fe80::1%eth0")
    with pytest.raises(ValueError, match="valid hostname"):
        normalize_host_key("bad host")


def test_budget_rejects_invalid_policy_and_retention():
    with pytest.raises(RequestGovernanceConfigurationError):
        RequestBudget(namespace="unsafe namespace")
    with pytest.raises(RequestGovernanceConfigurationError):
        RequestBudget(namespace="lab", host_min_interval_seconds=0.001)
    with pytest.raises(RequestGovernanceConfigurationError):
        RequestBudget(namespace="lab", idempotency_retention_seconds=10)


def test_sqlite_provider_is_idempotent_and_detects_reservation_conflicts(tmp_path):
    store = MonitoringStore(tmp_path)
    provider = SQLiteRequestGovernance(store)
    budget = RequestBudget(namespace="lab-local")
    reservation_id = "a" * 64

    first = provider.reserve(
        reservation_id, "App.Example.Test.", budget, now_monotonic=100.0
    )
    replay = provider.reserve(
        reservation_id, "app.example.test", budget, now_monotonic=100.0
    )
    next_slot = provider.reserve(
        "b" * 64, "app.example.test", budget, now_monotonic=100.0
    )

    assert first.wait_seconds == 0.0
    assert replay.wait_seconds == 0.0
    assert next_slot.wait_seconds == pytest.approx(0.1)

    with pytest.raises(RequestGovernanceConflict, match="different request or budget"):
        provider.reserve(
            reservation_id, "other.example.test", budget, now_monotonic=100.0
        )


def test_sqlite_policy_and_idempotency_survive_store_reopen(tmp_path):
    budget = RequestBudget(namespace="reopen-policy")
    reservation_id = "h" * 64
    first = SQLiteRequestGovernance(MonitoringStore(tmp_path))
    first.reserve(
        reservation_id,
        "app.example.test",
        budget,
        now_monotonic=10.0,
    )

    reopened = SQLiteRequestGovernance(MonitoringStore(tmp_path))
    replay = reopened.reserve(
        reservation_id,
        "app.example.test",
        budget,
        now_monotonic=10.0,
    )
    assert replay.wait_seconds == 0.0

    changed = RequestBudget(
        namespace="different-namespace",
        host_min_interval_seconds=0.2,
    )
    with pytest.raises(RequestGovernanceConfigurationError, match="policy changed"):
        reopened.reserve(
            "i" * 64,
            "app.example.test",
            changed,
            now_monotonic=10.0,
        )


def test_sqlite_provider_rejects_a_changed_ledger_policy(tmp_path):
    provider = SQLiteRequestGovernance(MonitoringStore(tmp_path))
    provider.reserve(
        "f" * 64,
        "app.example.test",
        RequestBudget(namespace="policy-a", host_min_interval_seconds=0.1),
        now_monotonic=1.0,
    )
    changed = RequestBudget(
        namespace="policy-b",
        host_min_interval_seconds=0.2,
    )
    with pytest.raises(RequestGovernanceConfigurationError, match="policy changed"):
        provider.reserve("g" * 64, "app.example.test", changed, now_monotonic=1.0)


def test_sqlite_provider_refuses_global_budget_it_cannot_enforce(tmp_path):
    provider = SQLiteRequestGovernance(MonitoringStore(tmp_path))
    budget = RequestBudget(
        namespace="lab-local",
        global_min_interval_seconds=0.2,
        host_min_interval_seconds=0.1,
    )
    with pytest.raises(RequestGovernanceConfigurationError, match="global interval"):
        provider.reserve("c" * 64, "app.example.test", budget, now_monotonic=1.0)


def test_distinct_sqlite_ledgers_are_not_misrepresented_as_distributed(tmp_path):
    first = SQLiteRequestGovernance(MonitoringStore(tmp_path / "one"))
    second = SQLiteRequestGovernance(MonitoringStore(tmp_path / "two"))
    budget = RequestBudget(namespace="same-policy")
    first_slot = first.reserve("d" * 64, "app.example.test", budget, now_monotonic=50.0)
    second_slot = second.reserve(
        "e" * 64, "app.example.test", budget, now_monotonic=50.0
    )
    assert first_slot.wait_seconds == 0.0
    assert second_slot.wait_seconds == 0.0


def test_schema_v6_migrates_request_idempotency_table_to_v7(tmp_path):
    store = MonitoringStore(tmp_path)
    with sqlite3.connect(store.db_path) as connection:
        connection.execute("DROP TABLE request_governance_policies")
        connection.execute("DROP TABLE request_reservations")
        connection.execute("PRAGMA user_version = 6")

    migrated = MonitoringStore(tmp_path)
    with sqlite3.connect(migrated.db_path) as connection:
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
    assert version == 8
    assert "request_reservations" in tables
    assert "request_governance_policies" in tables


def test_schema_v7_migrates_ledger_policy_table_to_v8(tmp_path):
    store = MonitoringStore(tmp_path)
    with sqlite3.connect(store.db_path) as connection:
        connection.execute("DROP TABLE request_governance_policies")
        connection.execute("PRAGMA user_version = 7")

    migrated = MonitoringStore(tmp_path)
    with sqlite3.connect(migrated.db_path) as connection:
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
    assert version == 8
    assert "request_governance_policies" in tables
