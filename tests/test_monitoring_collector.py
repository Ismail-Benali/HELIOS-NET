"""Offline tests for the scope-bound monitoring collector adapter."""

from __future__ import annotations

import pytest

from core.scope import ScopeEnforcer, ScopeError
from engine.dns_resolution import AAAAResult, AResult, DNSOutcome, DNSResolution
from engine.graph.model import AssetType
from engine.monitoring_collector import collect_authorized_assets


def _scope() -> ScopeEnforcer:
    return ScopeEnforcer(
        allowed_domains=["example.test"],
        allowed_cidrs=["10.0.0.0/8"],
        ports=[80, 443],
    )


def test_empty_authorized_web_port_plan_fails_before_dns():
    scope = ScopeEnforcer(
        allowed_domains=["example.test"],
        allowed_cidrs=["10.0.0.0/8"],
        ports=[22],
    )
    calls: list[str] = []

    with pytest.raises(ValueError, match="no authorized web ports"):
        collect_authorized_assets(
            scope=scope,
            target="app.example.test",
            resolve=lambda name: calls.append("dns") or ["10.0.0.5"],
            probe=lambda *args, **kwargs: calls.append("probe") or {"open": False},
        )

    assert calls == []


def test_seed_count_cannot_exceed_the_host_budget():
    calls: list[str] = []

    with pytest.raises(ValueError, match="seeds cannot exceed"):
        collect_authorized_assets(
            scope=_scope(),
            target="app.example.test",
            seeds=[
                "one.example.test",
                "two.example.test",
                "three.example.test",
            ],
            max_hosts=2,
            resolve=lambda name: calls.append("dns") or ["10.0.0.5"],
            probe=lambda *args, **kwargs: calls.append("probe") or {"open": False},
        )

    assert calls == []


def test_out_of_scope_seed_is_rejected_before_dns_or_probe():
    calls: list[str] = []

    def resolve(name: str) -> list[str]:
        calls.append("dns")
        return ["10.0.0.5"]

    def probe(*args, **kwargs):
        calls.append("probe")
        return {"open": False}

    with pytest.raises(ScopeError, match="outside the authorized scope"):
        collect_authorized_assets(
            scope=_scope(),
            target="app.example.test",
            seeds=["outside.invalid"],
            resolve=resolve,
            probe=probe,
        )

    assert calls == []


def test_closed_services_still_preserve_resolved_host_and_ip_assets():
    result = collect_authorized_assets(
        scope=_scope(),
        target="app.example.test",
        max_requests=4,
        web_ports=[80],
        resolve=lambda name: ["10.0.0.5"],
        probe=lambda *args, **kwargs: {"open": False},
        observed_at="2026-12-07T12:00:00Z",
        pace=lambda: None,
    )

    assert result["completeness"] == "complete", (
        result["scope_policy"],
        result["summary"].get("blocked"),
        result["summary"].get("hosts"),
        result["termination_reasons"],
        result["dns_queries"],
    )
    assert result["removals_actionable"] is True
    assert result["summary"]["hosts"] == ["app.example.test"]
    assert result["summary"]["resolved_hosts"] == [
        {"host": "app.example.test", "addresses": ["10.0.0.5"], "depth": 0}
    ]
    kinds = {asset.type for asset in result["graph"].assets.values()}
    values = {asset.canonical_value for asset in result["graph"].assets.values()}
    assert AssetType.HOST in kinds
    assert AssetType.IP in kinds
    assert "app.example.test" in values
    assert "10.0.0.5" in values
    assert AssetType.SERVICE not in kinds


def test_custom_dns_resolution_is_paced_before_http_probes():
    events: list[str] = []

    result = collect_authorized_assets(
        scope=_scope(),
        target="app.example.test",
        max_requests=4,
        web_ports=[80],
        resolve=lambda name: events.append("dns") or ["10.0.0.5"],
        probe=lambda *args, **kwargs: events.append("probe") or {"open": False},
        pace=lambda: events.append("pace"),
        observed_at="2026-12-07T12:00:00Z",
    )

    assert events == ["pace", "dns", "pace", "probe"]
    assert result["dns_queries"] == 1
    assert result["completeness"] == "complete", (
        result["scope_policy"],
        result["summary"].get("blocked"),
        result["summary"].get("hosts"),
        result["termination_reasons"],
        result["dns_queries"],
    )


def test_host_request_gate_covers_dns_and_each_http_probe():
    gated: list[str] = []

    result = collect_authorized_assets(
        scope=_scope(),
        target="app.example.test",
        max_requests=4,
        web_ports=[80],
        resolve=lambda name: ["10.0.0.5"],
        probe=lambda *args, **kwargs: {"open": False},
        pace=lambda: None,
        host_request_gate=lambda host, deadline: gated.append(host),
        observed_at="2026-12-18T12:00:00Z",
    )

    assert result["complete"] is True
    assert gated == ["app.example.test", "app.example.test", "10.0.0.5"]


def test_default_resolver_preserves_ipv4_and_ipv6_inventory(monkeypatch):
    scope = ScopeEnforcer(
        allowed_domains=["example.test"],
        allowed_cidrs=["10.0.0.0/8", "2001:db8::/32"],
        ports=[80],
    )

    def fake_resolve(name: str, *, deadline=None, clock=None):
        assert name == "app.example.test"
        assert deadline == 45.0
        assert callable(clock)
        return DNSResolution(
            hostname=name,
            observed_at="2026-12-07T12:00:00Z",
            resolver_id="test-resolver",
            a=AResult(DNSOutcome.RESOLVED, ("10.0.0.5",), ttl_seconds=60),
            aaaa=AAAAResult(DNSOutcome.RESOLVED, ("2001:db8::5",), ttl_seconds=60),
        )

    monkeypatch.setattr("engine.monitoring_collector._resolve_dual_stack", fake_resolve)
    result = collect_authorized_assets(
        scope=scope,
        target="app.example.test",
        max_requests=10,
        web_ports=[80],
        probe=lambda *args, **kwargs: {"open": False},
        pace=lambda: None,
        clock=lambda: 0.0,
        observed_at="2026-12-07T12:00:00Z",
    )

    values = {asset.canonical_value for asset in result["graph"].assets.values()}
    assert "10.0.0.5" in values, (
        result["scope_policy"],
        result["summary"].get("blocked"),
        result["summary"].get("hosts"),
        result["termination_reasons"],
        result["dns_queries"],
    )
    assert "2001:db8::5" in values
    assert result["dns_queries"] == 1
    assert result["completeness"] == "complete"


def test_dns_answer_set_is_bounded_and_marks_collection_partial():
    addresses = [f"10.0.0.{index}" for index in range(1, 66)]
    result = collect_authorized_assets(
        scope=_scope(),
        target="app.example.test",
        max_requests=100,
        web_ports=[80],
        resolve=lambda name: addresses,
        probe=lambda *args, **kwargs: {"open": False},
        pace=lambda: None,
        observed_at="2026-12-07T12:00:00Z",
    )

    ip_values = {
        asset.canonical_value
        for asset in result["graph"].assets.values()
        if asset.type is AssetType.IP
    }
    assert len(ip_values) == 64, (
        result["scope_policy"],
        result["summary"].get("blocked"),
        result["summary"].get("hosts"),
        result["termination_reasons"],
        result["dns_queries"],
    )
    assert result["completeness"] == "partial"
    assert "dns_address_budget_exhausted" in result["termination_reasons"]


def test_malformed_dns_answers_are_not_passed_to_probes():
    probes: list[str] = []
    result = collect_authorized_assets(
        scope=_scope(),
        target="app.example.test",
        resolve=lambda name: ["not-an-ip"],
        probe=lambda host, ip, port, **kwargs: probes.append(ip) or {"open": True},
        pace=lambda: None,
        observed_at="2026-12-07T12:00:00Z",
    )

    assert probes == []
    assert result["completeness"] == "partial"
    assert "invalid_dns_answers" in result["termination_reasons"]


def test_http_request_budget_exhaustion_is_partial_and_not_actionable():
    result = collect_authorized_assets(
        scope=_scope(),
        target="app.example.test",
        max_requests=1,
        web_ports=[80],
        resolve=lambda name: ["10.0.0.5"],
        probe=lambda *args, **kwargs: {
            "open": True,
            "scheme": "http",
            "status": 200,
        },
        observed_at="2026-12-07T12:00:00Z",
        pace=lambda: None,
    )

    assert result["completeness"] == "partial"
    assert result["complete"] is False
    assert result["removals_actionable"] is False
    assert "http_request_budget_exhausted" in result["termination_reasons"]


def test_collection_uses_a_frozen_copy_of_the_authorization_policy():
    scope = _scope()
    calls: list[str] = []

    def resolve(name: str) -> list[str]:
        scope.domains.clear()
        calls.append(name)
        return ["10.0.0.5"]

    result = collect_authorized_assets(
        scope=scope,
        target="app.example.test",
        resolve=resolve,
        probe=lambda *args, **kwargs: {"open": False},
        pace=lambda: None,
        observed_at="2026-12-07T12:00:00Z",
    )

    assert calls == ["app.example.test"]
    assert result["completeness"] == "complete", (
        result["scope_policy"],
        result["summary"].get("blocked"),
        result["summary"].get("hosts"),
        result["termination_reasons"],
        result["dns_queries"],
    )
    assert result["scope_fingerprint"]


def test_out_of_cidr_dns_answers_are_never_probed_and_mark_partial():
    probes: list[str] = []

    def probe(host, ip, port, **kwargs):
        probes.append(ip)
        return {"open": True, "scheme": "http", "status": 200}

    result = collect_authorized_assets(
        scope=_scope(),
        target="app.example.test",
        resolve=lambda name: ["192.0.2.44"],
        probe=probe,
        observed_at="2026-12-07T12:00:00Z",
        pace=lambda: None,
    )

    assert probes == []
    assert result["completeness"] == "partial"
    assert result["removals_actionable"] is False
    assert "resolved_addresses_outside_scope" in result["termination_reasons"]


@pytest.mark.parametrize(
    ("max_hosts", "max_requests", "timeout"),
    [
        (0, 10, 1.0),
        (10, 0, 1.0),
        (10, 10, 0.0),
        (True, 10, 1.0),
        (10, False, 1.0),
    ],
)
def test_invalid_collector_limits_fail_before_collection(
    max_hosts, max_requests, timeout
):
    calls: list[str] = []

    with pytest.raises(ValueError):
        collect_authorized_assets(
            scope=_scope(),
            target="app.example.test",
            max_hosts=max_hosts,
            max_requests=max_requests,
            timeout=timeout,
            resolve=lambda name: calls.append("dns") or ["10.0.0.5"],
            probe=lambda *args, **kwargs: calls.append("probe") or {"open": False},
        )

    assert calls == []


def test_typed_dns_partial_family_failure_is_preserved_and_not_actionable():
    typed_result = DNSResolution(
        hostname="app.example.test",
        observed_at="2026-12-09T16:30:00Z",
        resolver_id="unit-test-resolver",
        a=AResult(
            DNSOutcome.RESOLVED,
            ("10.0.0.5",),
            ttl_seconds=120,
            elapsed_seconds=0.01,
        ),
        aaaa=AAAAResult(
            DNSOutcome.TIMEOUT,
            error_code="timeout",
            elapsed_seconds=3.0,
        ),
    )

    result = collect_authorized_assets(
        scope=_scope(),
        target="app.example.test",
        max_requests=4,
        web_ports=[80],
        resolve=lambda name: typed_result,
        probe=lambda *args, **kwargs: {"open": False},
        observed_at="2026-12-09T16:30:00Z",
        pace=lambda: None,
    )

    assert result["dns_observations"]["app.example.test"]["a"]["outcome"] == "resolved"
    assert (
        result["dns_observations"]["app.example.test"]["aaaa"]["outcome"] == "timeout"
    )
    assert result["dns_observations"]["app.example.test"]["a"]["ttl_seconds"] == 120
    assert "10.0.0.5" in {
        asset.canonical_value for asset in result["graph"].assets.values()
    }
    assert result["completeness"] == "partial"
    assert result["removals_actionable"] is False
    assert "dns_resolution_incomplete" in result["termination_reasons"]


def test_typed_dns_complete_dual_stack_result_remains_actionable():
    scope = ScopeEnforcer(
        allowed_domains=["example.test"],
        allowed_cidrs=["10.0.0.0/8", "2001:db8::/32"],
        ports=[80],
    )
    typed_result = DNSResolution(
        hostname="app.example.test",
        observed_at="2026-12-09T16:30:00Z",
        resolver_id="unit-test-resolver",
        a=AResult(DNSOutcome.RESOLVED, ("10.0.0.5",)),
        aaaa=AAAAResult(DNSOutcome.RESOLVED, ("2001:db8::5",)),
    )

    result = collect_authorized_assets(
        scope=scope,
        target="app.example.test",
        max_requests=4,
        web_ports=[80],
        resolve=lambda name: typed_result,
        probe=lambda *args, **kwargs: {"open": False},
        observed_at="2026-12-09T16:30:00Z",
        pace=lambda: None,
    )

    values = {asset.canonical_value for asset in result["graph"].assets.values()}
    assert {"10.0.0.5", "2001:db8::5"} <= values
    assert result["completeness"] == "complete"
    assert result["removals_actionable"] is True


def test_typed_dns_result_for_different_hostname_is_rejected():
    typed_result = DNSResolution(
        hostname="other.example.test",
        observed_at="2026-12-09T16:30:00Z",
        resolver_id="unit-test-resolver",
        a=AResult(DNSOutcome.NODATA),
        aaaa=AAAAResult(DNSOutcome.NODATA),
    )

    with pytest.raises(ValueError, match="hostname does not match"):
        collect_authorized_assets(
            scope=_scope(),
            target="app.example.test",
            resolve=lambda name: typed_result,
            probe=lambda *args, **kwargs: {"open": False},
            observed_at="2026-12-09T16:30:00Z",
            pace=lambda: None,
        )


def test_collector_records_stale_dns_context_but_never_uses_it_as_current():
    stale_result = DNSResolution(
        hostname="app.example.test",
        observed_at="2026-12-09T12:02:00Z",
        resolver_id="test-resolver",
        a=AResult(
            DNSOutcome.TIMEOUT,
            stale_addresses=("10.0.0.77",),
            stale_observed_at="2026-12-09T12:00:00Z",
            stale_ttl_seconds=120,
        ),
        aaaa=AAAAResult(DNSOutcome.NODATA),
    )

    def unexpected_probe(*args, **kwargs):
        pytest.fail("stale DNS addresses must never be probed as current")

    result = collect_authorized_assets(
        scope=_scope(),
        target="app.example.test",
        resolve=lambda name: stale_result,
        probe=unexpected_probe,
        pace=lambda: None,
        observed_at="2026-12-09T12:02:00Z",
    )

    observation = result["dns_observations"]["app.example.test"]["a"]
    assert observation["stale_addresses"] == ["10.0.0.77"]
    assert observation["stale_observed_at"] == "2026-12-09T12:00:00Z"
    assert observation["stale_ttl_seconds"] == 120
    assert "10.0.0.77" not in {
        asset.canonical_value for asset in result["graph"].assets.values()
    }
    assert result["complete"] is False
    assert result["removals_actionable"] is False


def test_terminal_nxdomain_is_complete_absence_not_unresolved_failure():
    terminal_result = DNSResolution(
        hostname="app.example.test",
        observed_at="2026-12-09T12:03:00Z",
        resolver_id="test-resolver",
        a=AResult(DNSOutcome.NXDOMAIN),
        aaaa=AAAAResult(DNSOutcome.NXDOMAIN),
    )

    def unexpected_probe(*args, **kwargs):
        pytest.fail("NXDOMAIN must not trigger an address probe")

    result = collect_authorized_assets(
        scope=_scope(),
        target="app.example.test",
        resolve=lambda name: terminal_result,
        probe=unexpected_probe,
        pace=lambda: None,
        observed_at="2026-12-09T12:03:00Z",
    )

    assert result["complete"] is True
    assert result["removals_actionable"] is True
    assert result["termination_reasons"] == []
    assert result["summary"]["blocked"] == [
        {
            "host": "app.example.test",
            "reason": "dns-no-address",
            "outcome": "nxdomain",
        }
    ]


def test_terminal_nodata_is_complete_absence():
    terminal_result = DNSResolution(
        hostname="app.example.test",
        observed_at="2026-12-09T12:04:00Z",
        resolver_id="test-resolver",
        a=AResult(DNSOutcome.NODATA),
        aaaa=AAAAResult(DNSOutcome.NODATA),
    )

    result = collect_authorized_assets(
        scope=_scope(),
        target="app.example.test",
        resolve=lambda name: terminal_result,
        probe=lambda *args, **kwargs: pytest.fail("NODATA must not trigger a probe"),
        pace=lambda: None,
        observed_at="2026-12-09T12:04:00Z",
    )

    assert result["complete"] is True
    assert result["removals_actionable"] is True
    assert result["summary"]["blocked"][0]["outcome"] == "nodata"
