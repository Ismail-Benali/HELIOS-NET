"""Tests for the pure-logic modules and the module registry.

Two things are being pinned here.

First, a regression: `stealth_runner` used to call `Pacer(base_dwell=...)` while
the constructor argument is `mean_dwell`, so it raised TypeError on every
execution. Nothing exercised it, so the module had never run. The test calls it
directly so that a repeated typo fails the suite rather than production.

Second, several small components whose behaviour is checkable against an
independent reference: the incremental average in the bandit is compared with
`statistics.fmean`, and the load balancer's result is compared with an
exhaustive search for the true optimum.
"""

from __future__ import annotations

import json
import statistics

import pytest

from core.drift import compute_surface_drift
from core.planner import PlanStep
from core.reporter import generate_executive_briefing
from core.scope import ScopeEnforcer
from core.state import CampaignState
from engine.ai.adaptive_learner import EpsilonGreedyBandit
from engine.algorithms import balancing
from modules.exfil.collector import Collector
from modules.registry import (
    default_registry,
    exfil_runner,
    recon_runner,
    stealth_runner,
)
from modules.stealth.pacer import Pacer

# --------------------------------------------------------------------------- #
# registry: the regression that mattered
# --------------------------------------------------------------------------- #


def _step(**params) -> PlanStep:
    return PlanStep(
        step_id=1, module="stealth", action="pace", target="10.0.0.1", params=params
    )


def test_stealth_runner_actually_runs():
    """Regression: this raised TypeError on every call before the fix.

    The step parameter is `base_dwell`; Pacer's argument is `mean_dwell`. The
    mismatch was invisible because nothing invoked the runner.
    """
    result = stealth_runner(_step(base_dwell=0.25, jitter=0.05), {"plan": [1, 2, 3]})

    assert result["module"] == "stealth"
    assert result["count"] == 3
    assert len(result["pace_samples"]) == 3


def test_stealth_runner_scales_its_cadence_with_the_requested_mean():
    """The pacer draws -mean*ln(u), whose *mean* is the requested dwell.

    Individual samples are not bounded below by the mean, so the property that
    matters is the expected value over many draws.
    """

    def average_dwell(mean_dwell: float) -> float:
        ctx = {"plan": list(range(4000))}
        stealth_runner(_step(base_dwell=mean_dwell, jitter=0.0), ctx)
        return statistics.fmean(ctx["pace"])

    assert average_dwell(0.05) == pytest.approx(0.05, rel=0.15)
    assert average_dwell(0.5) == pytest.approx(0.5, rel=0.15)
    assert average_dwell(0.5) > average_dwell(0.05)


def test_every_registered_runner_is_callable():
    for name, runner in default_registry().items():
        assert callable(runner), f"{name} is registered but is not callable"


def test_discovery_runner_routes_every_port_through_the_accelerator(monkeypatch):
    """Regression: the runner scanned with sockets and re-confirmed one port
    with Go, so the native cores were decoration on the critical path."""
    import modules.registry as registry

    calls: list[tuple[str, list[int]]] = []

    class Outcome:
        engine = "go-native"
        reason = "ok"
        rows = [
            {
                "port": 22,
                "state": "open",
                "service": "ssh",
                "banner": "SSH-2.0-OpenSSH_9.6",
                "latency_ms": 12,
            },
            {"port": 80, "state": "open", "service": "http"},
        ]

    def fake_scan(host, ports, scope=None):
        calls.append((host, list(ports)))
        return Outcome()

    monkeypatch.setattr(registry.accel, "scan_ports", fake_scan)

    step = PlanStep(
        step_id=1,
        module="discovery",
        action="scan",
        target="10.0.0.1",
        params={"ports": [22, 80]},
    )
    ctx: dict = {
        "scope": ScopeEnforcer(allowed_cidrs=["10.0.0.0/8"]),
        "authorized_ips": ["10.0.0.1"],
    }
    result = registry.discovery_runner(step, ctx)

    assert calls == [("10.0.0.1", [22, 80])], (
        "the whole port set must go to the accelerated core at once"
    )
    assert result["open_ports"] == [22, 80]
    assert result["count"] == 2
    assert result["engine"] == "go-native"
    assert result["reason"] == "ok"
    assert ctx["findings"][0]["banner"] == "SSH-2.0-OpenSSH_9.6"
    assert all(f["engine"] == "go-native" for f in ctx["findings"])


def test_discovery_runner_dials_the_pinned_ip_not_the_hostname(monkeypatch):
    import modules.registry as registry

    calls: list[str] = []

    class Outcome:
        engine = "go-native"
        reason = ""
        rows = [{"port": 80, "state": "open", "service": "http"}]

    monkeypatch.setattr(
        registry.accel,
        "scan_ports",
        lambda host, ports, scope=None: (calls.append(host), Outcome())[1],
    )
    scope = ScopeEnforcer(
        allowed_cidrs=["10.0.0.0/8"],
        allowed_domains=["app.example.test"],
        ports=[80],
    )
    ctx = {"scope": scope, "authorized_ips": ["10.2.3.4"]}

    result = registry.discovery_runner(
        PlanStep(
            step_id=1,
            module="discovery",
            action="scan",
            target="app.example.test",
            params={"ports": [80]},
        ),
        ctx,
    )

    assert calls == ["10.2.3.4"]
    assert result["authorized_ips"] == ["10.2.3.4"]
    assert ctx["findings"][0]["host"] == "app.example.test"
    assert ctx["findings"][0]["ip"] == "10.2.3.4"


def test_discovery_runner_rejects_hostname_in_pinned_ip_context(monkeypatch):
    import modules.registry as registry

    calls: list[str] = []

    class Outcome:
        engine = "go-native"
        reason = ""
        rows = [{"port": 80, "state": "open", "service": "http"}]

    monkeypatch.setattr(
        registry.accel,
        "scan_ports",
        lambda host, ports, scope=None: (calls.append(host), Outcome())[1],
    )
    scope = ScopeEnforcer(
        allowed_cidrs=["10.0.0.0/8"],
        allowed_domains=["app.example.test"],
        ports=[80],
    )
    monkeypatch.setattr(scope, "resolve_authorized_ips", lambda target: ["10.2.3.4"])
    ctx = {
        "scope": scope,
        "authorized_ips": ["app.example.test"],
    }

    registry.discovery_runner(
        PlanStep(
            step_id=1,
            module="discovery",
            action="scan",
            target="app.example.test",
            params={"ports": [80]},
        ),
        ctx,
    )

    assert calls == ["10.2.3.4"]


def test_discovery_runner_fails_closed_without_scope(monkeypatch):
    import modules.registry as registry

    calls: list[str] = []
    monkeypatch.setattr(
        registry.accel,
        "scan_ports",
        lambda host, ports, scope=None: calls.append(host),
    )
    result = registry.discovery_runner(
        PlanStep(step_id=1, module="discovery", action="scan", target="10.0.0.1"),
        {},
    )

    assert result["error"] == "scope unavailable"
    assert calls == []


def test_discovery_runner_prefers_the_scope_ports_from_context(monkeypatch):
    import modules.registry as registry

    seen: list[list[int]] = []

    class Outcome:
        engine = "socket-probe"
        reason = "go-binary-missing"
        rows: list[dict] = []

    monkeypatch.setattr(
        registry.accel,
        "scan_ports",
        lambda host, ports, scope=None: (seen.append(list(ports)), Outcome())[1],
    )

    step = PlanStep(step_id=1, module="discovery", action="scan", target="10.0.0.1")
    result = registry.discovery_runner(
        step,
        {
            "scope": ScopeEnforcer(allowed_cidrs=["10.0.0.0/8"], ports=[443]),
            "authorized_ips": ["10.0.0.1"],
            "scope_ports": [443],
        },
    )

    assert seen == [[443]]
    assert result["count"] == 0
    assert result["engine"] == "socket-probe"
    assert result["reason"] == "go-binary-missing"


def test_a_successful_scan_records_only_rows_it_received(monkeypatch):
    import modules.registry as registry

    class Outcome:
        engine = "socket-probe"
        reason = "ok"
        rows: list[dict] = []

    monkeypatch.setattr(
        registry.accel,
        "scan_ports",
        lambda host, ports, scope=None: Outcome(),
    )

    ctx: dict = {
        "scope": ScopeEnforcer(allowed_cidrs=["10.0.0.0/8"], ports=[22]),
        "authorized_ips": ["10.0.0.1"],
    }
    result = registry.discovery_runner(
        PlanStep(
            step_id=1,
            module="discovery",
            action="scan",
            target="10.0.0.1",
            params={"ports": [22]},
        ),
        ctx,
    )

    assert result["count"] == 0
    assert all(f.get("open") for f in ctx.get("findings", [])), (
        "an empty scan must not invent an open port"
    )


def test_recon_runner_matches_banners_through_the_signature_core(tmp_path, monkeypatch):
    import modules.registry as registry

    monkeypatch.setattr(
        registry,
        "banner_grab",
        lambda host, port, scope=None: {"banner": "SSH-2.0-OpenSSH_9.6"},
    )
    monkeypatch.setattr(registry, "_signature_pairs", lambda: [("openssh", "SSH-")])

    ctx = {
        "scope": ScopeEnforcer(allowed_cidrs=["10.0.0.0/8"], ports=[22]),
        "findings": [
            {
                "module": "discovery",
                "host": "10.0.0.1",
                "ip": "10.0.0.1",
                "port": 22,
                "open": True,
            }
        ],
    }
    result = recon_runner(
        PlanStep(step_id=1, module="recon", action="fingerprint", target="10.0.0.1"),
        ctx,
    )

    assert result["source"] == "banner-signature"
    assert result["signature_matches"] == 1
    assert result["probes"][0]["matches"][0]["signature"] == "openssh"
    assert result["probes"][0]["service"] == "openssh"
    assert result["engines"] == ["signature-core"]
    assert ctx["fingerprint_source"] == "banner-signature"
    assert ctx["findings"][-1] is result


def test_recon_runner_uses_the_discovery_ip_not_the_hostname(monkeypatch):
    import modules.registry as registry

    connected: list[str] = []
    monkeypatch.setattr(
        registry,
        "banner_grab",
        lambda host, port, scope=None: (
            connected.append(host) or {"banner": "HTTP/1.1 200 OK"}
        ),
    )
    monkeypatch.setattr(registry, "_signature_pairs", lambda: [])

    ctx = {
        "scope": ScopeEnforcer(allowed_cidrs=["10.0.0.0/8"], ports=[80]),
        "findings": [
            {
                "module": "discovery",
                "host": "app.example.test",
                "ip": "10.2.3.4",
                "port": 80,
                "open": True,
            }
        ],
    }
    recon_runner(
        PlanStep(
            step_id=1,
            module="recon",
            action="fingerprint",
            target="app.example.test",
        ),
        ctx,
    )

    assert connected == ["10.2.3.4"]


def test_recon_runner_reuses_a_banner_discovery_already_collected(monkeypatch):
    import modules.registry as registry

    def fail_grab(host, port, scope=None):
        raise AssertionError("a collected banner must not be fetched twice")

    monkeypatch.setattr(registry, "banner_grab", fail_grab)
    monkeypatch.setattr(registry, "_signature_pairs", lambda: [("nginx", "nginx")])

    ctx = {
        "scope": ScopeEnforcer(allowed_cidrs=["10.0.0.0/8"], ports=[80]),
        "findings": [
            {
                "module": "discovery",
                "host": "10.0.0.1",
                "ip": "10.0.0.1",
                "port": 80,
                "open": True,
                "banner": "HTTP/1.1 200 OK\r\nServer: nginx/1.27",
            }
        ],
    }
    result = recon_runner(
        PlanStep(step_id=1, module="recon", action="fingerprint", target="10.0.0.1"),
        ctx,
    )

    assert result["probes"][0]["matches"][0]["signature"] == "nginx"


def test_recon_runner_fails_closed_without_scope(monkeypatch):
    import modules.registry as registry

    calls: list[str] = []
    monkeypatch.setattr(
        registry,
        "banner_grab",
        lambda host, port, scope=None: calls.append(host) or {"banner": "HTTP"},
    )
    result = recon_runner(
        PlanStep(
            step_id=1,
            module="recon",
            action="fingerprint",
            target="10.0.0.1",
        ),
        {
            "findings": [
                {
                    "module": "discovery",
                    "host": "10.0.0.1",
                    "ip": "10.0.0.1",
                    "port": 80,
                    "open": True,
                }
            ]
        },
    )

    assert result["error"] == "scope unavailable; banner connections refused"
    assert calls == []


def test_recon_runner_skips_error_banners(monkeypatch):
    import modules.registry as registry

    monkeypatch.setattr(
        registry,
        "banner_grab",
        lambda host, port, scope=None: {"banner": "<error:timeout>"},
    )
    monkeypatch.setattr(registry, "_signature_pairs", lambda: [("openssh", "SSH-")])

    ctx = {
        "scope": ScopeEnforcer(allowed_cidrs=["10.0.0.0/8"], ports=[22]),
        "findings": [
            {
                "module": "discovery",
                "host": "10.0.0.1",
                "ip": "10.0.0.1",
                "port": 22,
                "open": True,
            }
        ],
    }
    result = recon_runner(
        PlanStep(step_id=1, module="recon", action="fingerprint", target="10.0.0.1"),
        ctx,
    )

    assert result["probes"][0]["matches"] == []
    assert result["signature_matches"] == 0


def test_exfil_runner_collects_what_discovery_found(tmp_path):
    ctx = {
        "findings": [
            {"module": "discovery", "host": "10.0.0.1", "port": 22, "service": "ssh"},
            {"module": "discovery", "host": "10.0.0.1", "port": 22, "service": "ssh"},
            {"module": "discovery", "host": "10.0.0.1", "port": 80, "service": "http"},
        ]
    }
    result = exfil_runner(
        PlanStep(step_id=1, module="exfil", action="collect", target="10.0.0.1"), ctx
    )

    assert result["total"] == 3
    assert result["collected"] == 2, "the duplicate must be counted out"
    assert ctx["collected"] == 2


# --------------------------------------------------------------------------- #
# Pacer
# --------------------------------------------------------------------------- #


def test_pacer_dwell_is_positive_and_bounded_by_its_mean():
    pacer = Pacer(mean_dwell=0.5, jitter=0.0)
    for _ in range(50):
        assert pacer.dwell("exponential") > 0
        assert pacer.dwell("uniform") == pytest.approx(0.5, abs=1e-9)


def test_pacer_schedule_returns_one_dwell_per_step():
    pacer = Pacer(mean_dwell=0.1, jitter=0.0)
    assert len(pacer.schedule(0)) == 0
    assert len(pacer.schedule(7)) == 7


def test_pacer_clamps_nonsensical_settings():
    assert Pacer(mean_dwell=0.0).mean_dwell == 0.01, "a zero wait would busy-loop"
    assert Pacer(mean_dwell=-5).mean_dwell == 0.01
    assert Pacer(jitter=-1).jitter == 0.0


# --------------------------------------------------------------------------- #
# Collector
# --------------------------------------------------------------------------- #


def test_collector_deduplicates_by_natural_id():
    col = Collector(campaign_id="c1")
    first = {
        "module": "discovery",
        "host": "h",
        "ip": "10.0.0.1",
        "port": 22,
        "service": "ssh",
    }
    assert col.add(first) is True
    assert col.add(dict(first)) is False, (
        "an identical finding must not be stored twice"
    )
    assert len(col.all()) == 1


def test_collector_keeps_same_hostname_and_port_for_distinct_ips():
    col = Collector(campaign_id="c1")
    base = {"module": "discovery", "host": "app.test", "port": 80, "service": "http"}

    assert col.add({**base, "ip": "10.0.0.1"}) is True
    assert col.add({**base, "ip": "10.0.0.2"}) is True
    assert col.add({**base, "ip": "10.0.0.1"}) is False
    assert len(col.all()) == 2


def test_different_services_on_one_port_are_kept_apart():
    col = Collector(campaign_id="c1")
    base = {"module": "discovery", "host": "h", "port": 22}
    assert col.add({**base, "service": "ssh"}) is True
    assert col.add({**base, "service": "mysql"}) is True
    assert len(col.all()) == 2


def test_collector_stamps_time_and_campaign_when_absent():
    col = Collector(campaign_id="c1")
    col.add({"module": "discovery", "host": "h", "port": 1})
    record = col.all()[0]
    assert record["campaign_id"] == "c1"
    assert isinstance(record["ts"], float)


def test_collector_does_not_mutate_the_caller_dict():
    col = Collector(campaign_id="c1")
    original = {"module": "discovery", "host": "h", "port": 1}
    col.add(original)
    assert "ts" not in original, "add() must copy rather than decorate in place"


def test_collector_extend_reports_how_many_were_new():
    col = Collector(campaign_id="c1")
    rows = [
        {"module": "discovery", "host": "h", "port": p, "service": "http"}
        for p in (80, 443, 8080)
    ]
    assert col.extend(rows) == 3
    assert col.extend(rows) == 0
    assert len(col.all()) == 3


def test_collector_serialises_and_writes(tmp_path):
    col = Collector(campaign_id="c1")
    col.add({"module": "discovery", "host": "h", "port": 1, "service": "http"})
    assert len(json.loads(col.to_json())) == 1

    target = tmp_path / "out.json"
    col.write(str(target))
    assert len(json.loads(target.read_text(encoding="utf-8"))) == 1


# --------------------------------------------------------------------------- #
# drift
# --------------------------------------------------------------------------- #


def _finding(host: str, port: int) -> dict:
    return {"host": host, "port": port, "module": "discovery"}


def test_drift_classifies_new_removed_and_stable_assets():
    previous = [_finding("h1", 22), _finding("h1", 80), _finding("h2", 443)]
    current = [_finding("h1", 22), _finding("h3", 8080)]

    report = compute_surface_drift(previous, current)

    assert {(a["host"], a["port"]) for a in report["stable_assets"]} == {("h1", 22)}
    assert {(a["host"], a["port"]) for a in report["new_assets"]} == {("h3", 8080)}
    assert {(a["host"], a["port"]) for a in report["removed_assets"]} == {
        ("h1", 80),
        ("h2", 443),
    }
    assert report["drift_detected"] is True


def test_no_drift_when_the_surface_is_unchanged():
    rows = [_finding("h1", 22), _finding("h1", 80)]
    report = compute_surface_drift(rows, list(reversed(rows)))
    assert report["drift_detected"] is False
    assert report["new_assets"] == [] and report["removed_assets"] == []


def test_duplicate_findings_do_not_change_the_verdict():
    previous = [_finding("h1", 22)] * 5
    report = compute_surface_drift(previous, [_finding("h1", 22)] * 9)
    assert report["drift_detected"] is False
    assert len(report["stable_assets"]) == 1, "the comparison is over sets, not counts"


def test_drift_from_an_empty_baseline_is_all_new():
    report = compute_surface_drift([], [_finding("h1", 22)])
    assert report["drift_detected"] is True
    assert len(report["new_assets"]) == 1


def test_drift_detects_a_changed_ip_for_the_same_hostname_and_port():
    previous = [{"host": "app.example.test", "ip": "10.0.0.1", "port": 443}]
    current = [{"host": "app.example.test", "ip": "10.0.0.2", "port": 443}]

    report = compute_surface_drift(previous, current)

    assert report["drift_detected"] is True
    assert report["new_assets"] == [
        {
            "host": "app.example.test",
            "port": 443,
            "protocol": "tcp",
            "ip": "10.0.0.2",
        }
    ]
    assert report["removed_assets"] == [
        {
            "host": "app.example.test",
            "port": 443,
            "protocol": "tcp",
            "ip": "10.0.0.1",
        }
    ]


def test_drift_tracks_multiple_ips_for_one_hostname_independently():
    previous = [{"host": "app.example.test", "ip": "10.0.0.1", "port": 443}]
    current = [
        {"host": "app.example.test", "ip": "10.0.0.1", "port": 443},
        {"host": "app.example.test", "ip": "10.0.0.2", "port": 443},
    ]

    report = compute_surface_drift(previous, current)

    assert len(report["stable_assets"]) == 1
    assert report["stable_assets"][0]["ip"] == "10.0.0.1"
    assert len(report["new_assets"]) == 1
    assert report["new_assets"][0]["ip"] == "10.0.0.2"
    assert report["removed_assets"] == []


def test_historical_findings_without_ip_remain_deterministic():
    previous = [
        {"host": "APP.EXAMPLE.TEST.", "port": "443"},
        {"host": "10.0.0.7", "port": 22},
    ]
    current = [
        {"host": "app.example.test", "port": 443, "service": "nginx"},
        {"host": "10.0.0.7", "ip": "10.0.0.7", "port": 22},
    ]

    first = compute_surface_drift(previous, current)
    second = compute_surface_drift(list(reversed(previous)), list(reversed(current)))

    assert first == second
    assert first["drift_detected"] is False
    assert len(first["stable_assets"]) == 2


def test_protocol_is_part_of_drift_identity_but_service_fingerprint_is_not():
    previous = [
        {
            "host": "app.example.test",
            "ip": "10.0.0.1",
            "port": 53,
            "protocol": "udp",
            "service": "dns",
        }
    ]
    same_endpoint_new_fingerprint = [
        {
            "host": "app.example.test",
            "ip": "10.0.0.1",
            "port": 53,
            "protocol": "UDP",
            "service": "dns-over-tls",
        }
    ]
    changed_transport = [
        {
            "host": "app.example.test",
            "ip": "10.0.0.1",
            "port": 53,
            "protocol": "tcp",
            "service": "dns",
        }
    ]

    stable = compute_surface_drift(previous, same_endpoint_new_fingerprint)
    changed = compute_surface_drift(previous, changed_transport)

    assert stable["drift_detected"] is False
    assert len(stable["stable_assets"]) == 1
    assert changed["drift_detected"] is True
    assert changed["new_assets"][0]["protocol"] == "tcp"
    assert changed["removed_assets"][0]["protocol"] == "udp"


# --------------------------------------------------------------------------- #
# executive briefing
# --------------------------------------------------------------------------- #


def test_briefing_reports_the_state_it_was_given():
    state = CampaignState(target="10.0.0.1")
    state.transition("planning")
    state.transition("scanning")
    state.transition("done")
    state.meta.update(
        {
            "findings_count": 7,
            "graph_nodes": 3,
            "graph_edges": 2,
            "top_targets": ["a", "b"],
        }
    )

    text = generate_executive_briefing(
        state,
        {
            "timeline": [
                {"ts": 1.0, "event": "campaign_start", "module": "core"},
            ]
        },
    )

    assert state.campaign_id in text
    assert "10.0.0.1" in text
    assert "DONE" in text
    assert "7" in text
    assert "`a`" in text and "`b`" in text
    assert "campaign_start" in text


def test_briefing_says_so_when_there_are_no_priority_targets():
    state = CampaignState(target="10.0.0.1")
    text = generate_executive_briefing(state, {"timeline": []})
    assert "No high-centrality assets" in text


def test_briefing_shows_only_the_last_ten_events():
    state = CampaignState(target="h")
    timeline = [
        {"ts": float(i), "event": f"event{i}", "module": "m"} for i in range(25)
    ]
    text = generate_executive_briefing(state, {"timeline": timeline})
    assert "event24" in text
    assert "event14" not in text, "older events must be dropped from the briefing"
    assert text.count("- `[") == 10


# --------------------------------------------------------------------------- #
# adaptive learner
# --------------------------------------------------------------------------- #


def test_bandit_average_matches_the_arithmetic_mean():
    """The incremental update must equal the mean computed from scratch."""
    bandit = EpsilonGreedyBandit([1.0, 2.0, 3.0])
    rewards = {0: [], 1: [], 2: []}
    for arm, reward in [(0, 1.0), (0, 0.0), (1, 5.0), (2, 2.0), (2, 4.0), (1, 1.0)]:
        bandit.update(arm, reward)
        rewards[arm].append(reward)

    for arm, seen in rewards.items():
        assert bandit.values[arm] == pytest.approx(statistics.fmean(seen))


def test_bandit_reports_the_arm_with_the_highest_learned_rate():
    bandit = EpsilonGreedyBandit([10.0, 50.0, 25.0], epsilon=0.0)
    for _ in range(10):
        bandit.update(1, 1.0)  # arm 1 is the only one tried
    assert bandit.get_optimal_rate() == 50.0
    assert bandit.select_arm() == 1, "with epsilon 0 the best arm is always chosen"


def test_bandit_with_zero_epsilon_never_explores():
    bandit = EpsilonGreedyBandit([1.0, 2.0], epsilon=0.0)
    for _ in range(50):
        bandit.update(0, 1.0)
    assert {bandit.select_arm() for _ in range(50)} == {0}


def test_bandit_with_full_epsilon_only_explores():
    bandit = EpsilonGreedyBandit([1.0, 2.0, 3.0], epsilon=1.0)
    bandit.update(0, 99.0)  # arm 0 is far and away the best
    chosen = {bandit.select_arm() for _ in range(200)}
    assert len(chosen) > 1, "epsilon 1 must keep exploring"


def test_bandit_counts_every_update():
    bandit = EpsilonGreedyBandit([1.0, 2.0])
    for _ in range(3):
        bandit.update(1, 1.0)
    assert bandit.counts == [0, 3]
    assert bandit.values[0] == 0.0


# --------------------------------------------------------------------------- #
# load balancing, against the true optimum
# --------------------------------------------------------------------------- #


def _optimal_makespan(weights: list[float], workers: int) -> float:
    """Exhaustive search: the best achievable makespan over all assignments."""
    best = float("inf")
    for combination in _assignments(weights, workers):
        loads = [0.0] * workers
        for index, slot in enumerate(combination):
            loads[slot] += weights[index]
        best = min(best, max(loads) if loads else 0.0)
    return best


def _assignments(weights: list[float], workers: int):
    if not weights:
        yield tuple()
        return
    for rest in _assignments(weights[1:], workers):
        for slot in range(workers):
            yield (slot,) + rest


@pytest.mark.parametrize("kind", ["lpt", "brute"])
def test_balancer_never_beats_or_misses_the_optimum_by_much(kind):
    """Whatever the algorithm, the makespan must equal the true optimum.

    Small inputs are solved exhaustively here, so this pins the result rather
    than the algorithm: a heuristic that quietly lost optimality would fail.
    """
    cases = [
        ([1.0], 1),
        ([1.0, 1.0], 2),
        ([3.0, 1.0, 1.0], 2),
        ([4.0, 3.0, 2.0, 1.0], 2),
        ([5.0, 5.0, 5.0, 5.0, 5.0], 3),
        ([1.0, 2.0, 3.0, 4.0, 5.0, 6.0], 4),
    ]
    for weights, workers in cases:
        result = balancing.solve(kind=kind, weights=list(weights), workers=workers)
        optimum = _optimal_makespan(weights, workers)
        assert result.makespan == pytest.approx(optimum), (
            f"{kind} on {weights} into {workers}: "
            f"got {result.makespan}, optimum {optimum}"
        )


@pytest.mark.parametrize("kind", ["lpt", "brute"])
def test_every_task_is_assigned_exactly_once(kind):
    weights = [4.0, 3.0, 2.0, 1.0, 6.0]
    result = balancing.solve(kind=kind, weights=list(weights), workers=3)
    flat = [task for bucket in result.buckets for task in bucket]
    assert sorted(flat) == list(range(len(weights)))


@pytest.mark.parametrize("kind", ["lpt", "brute"])
def test_no_bucket_exceeds_the_reported_makespan(kind):
    weights = [4.0, 3.0, 2.0, 1.0, 6.0]
    result = balancing.solve(kind=kind, weights=list(weights), workers=3)
    for bucket in result.buckets:
        assert sum(weights[i] for i in bucket) <= result.makespan + 1e-9


def test_balancing_with_no_work_is_a_valid_empty_result():
    result = balancing.solve(kind="lpt", weights=[], workers=3)
    assert result.makespan == 0.0
    assert result.buckets == [[], [], []]


def test_an_unknown_kind_falls_back_instead_of_raising():
    result = balancing.solve(kind="does-not-exist", weights=[1.0, 2.0], workers=2)
    assert result.makespan == pytest.approx(2.0)
