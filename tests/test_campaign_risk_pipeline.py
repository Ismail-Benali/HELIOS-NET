"""Offline end-to-end tests for campaign graph, anomaly, risk, and report flow."""

_TARGET = "app.example.test"
_IP = "10.2.3.4"


def _scope():
    from core.scope import ScopeEnforcer

    return ScopeEnforcer(
        allowed_cidrs=["10.0.0.0/8"],
        allowed_domains=["example.test"],
        ports=[443],
    )


def _observation_summary(state: bool, observed_at: str, source: str) -> dict:
    return {
        "observed_at": observed_at,
        "reference": f"fixture:{source}:{observed_at}",
        "summary": {
            "source": source,
            "findings": [
                {
                    "host": _TARGET,
                    "ip": _IP,
                    "port": 443,
                    "service": "https",
                    "open": state,
                    "source": source,
                }
            ],
        },
    }


def test_campaign_to_report_preserves_graph_anomaly_risk_and_evidence(
    tmp_path, monkeypatch
):
    import json

    from core.orchestrator import Orchestrator
    from core.state import StateStore

    scope = _scope()
    monkeypatch.setattr(scope, "resolve_authorized_ips", lambda target: [_IP])
    observations = [
        _observation_summary(True, "2026-01-01T00:00:00Z", "collector-a"),
        _observation_summary(False, "2026-01-01T00:01:00Z", "collector-b"),
        _observation_summary(True, "2026-01-01T00:02:00Z", "collector-a"),
    ]

    def discovery(step, context):
        context["findings"].append(
            {
                "module": "discovery",
                "host": _TARGET,
                "ip": _IP,
                "port": 443,
                "protocol": "tcp",
                "service": "https",
                "open": True,
                "confidence": 1.0,
            }
        )
        context["observation_summaries"].extend(observations)
        return {"module": "discovery", "host": _TARGET, "count": 1}

    orchestrator = Orchestrator(
        StateStore(tmp_path / "campaign-data"),
        reg={
            "discovery": discovery,
            "asset": lambda step, context: {"module": "asset", "count": 0},
        },
        scope=scope,
    )

    state = orchestrator.run_campaign(_TARGET)
    report = state.meta["risk_report"]
    serialized = json.dumps(report, sort_keys=True)
    restored = orchestrator.store.load(state.campaign_id)

    assert state.status == "done"
    assert state.meta["findings_count"] == 1
    assert restored.meta["findings"] == state.meta["findings"]
    assert report["analysis"]["graph_assets"] >= 3
    assert report["analysis"]["observation_count"] == 3
    anomaly = report["analysis"]["anomaly_result"]["anomalies"][0]
    assert anomaly["rule"] == "service_state_flapping"
    assert len(anomaly["evidence_refs"]) == 3

    assessment = report["risk_assessments"][0]["assessment"]
    anomaly_factor = next(
        factor for factor in assessment["factors"] if factor.get("anomaly_ids")
    )
    assert assessment["score"] > 0
    assert assessment["severity"] in {"low", "medium", "high", "critical"}
    assert anomaly_factor["anomaly_ids"] == [anomaly["id"]]
    assert anomaly_factor["evidence_refs"] == anomaly["evidence_refs"]
    assert anomaly_factor["note"]
    assert "service_state_flapping" in serialized

    campaign_report = orchestrator.report(restored)
    assert campaign_report["summary"]["risk_report"] == report
    json.dumps(campaign_report)


def test_empty_and_incomplete_observations_produce_a_valid_empty_analysis():
    import json

    from engine.campaign_pipeline import build_campaign_risk_report

    report = build_campaign_risk_report(
        campaign_id="a" * 32,
        target=_TARGET,
        scope=_scope(),
        findings=[],
        observation_summaries=[
            {
                "observed_at": "2026-01-01T00:00:00Z",
                "summary": {
                    "source": "fixture",
                    "findings": [{"host": _TARGET, "port": 443}],
                },
            }
        ],
    )

    assert report["analysis"]["graph_assets"] == 0
    assert report["analysis"]["observation_count"] == 0
    assert report["analysis"]["observations_skipped_during_ingest"] == 1
    assert report["analysis"]["anomaly_result"]["anomalies"] == []
    assert report["risk_assessments"] == []
    json.dumps(report)


def test_same_time_conflicting_observations_are_reported_as_contradictory():
    from engine.campaign_pipeline import build_campaign_risk_report

    timestamp = "2026-01-01T00:00:00Z"
    report = build_campaign_risk_report(
        campaign_id="b" * 32,
        target=_TARGET,
        scope=_scope(),
        findings=[
            {
                "host": _TARGET,
                "ip": _IP,
                "port": 443,
                "protocol": "tcp",
                "service": "https",
                "confidence": 1.0,
            }
        ],
        observation_summaries=[
            _observation_summary(True, timestamp, "collector-a"),
            _observation_summary(False, timestamp, "collector-b"),
        ],
    )

    anomalies = report["analysis"]["anomaly_result"]["anomalies"]
    assert [item["rule"] for item in anomalies] == [
        "contradictory_endpoint_observations"
    ]
    assert len(anomalies[0]["evidence_refs"]) == 2


def test_out_of_scope_campaign_is_refused_before_dns_or_socket_activity(
    tmp_path, monkeypatch
):
    import pytest

    from core.orchestrator import Orchestrator
    from core.scope import ScopeEnforcer, ScopeError
    from core.state import StateStore

    calls: list[str] = []

    def forbidden_network(*args, **kwargs):
        calls.append("network")
        raise AssertionError("network activity must not occur for a refused target")

    monkeypatch.setattr("socket.getaddrinfo", forbidden_network)
    monkeypatch.setattr("socket.socket", forbidden_network)
    orchestrator = Orchestrator(
        StateStore(tmp_path / "campaign-data"),
        reg={
            "discovery": lambda step, context: pytest.fail(
                "runner must not execute for an out-of-scope target"
            )
        },
        scope=ScopeEnforcer(allowed_cidrs=["10.0.0.0/8"], ports=[443]),
    )

    with pytest.raises(ScopeError, match="outside the authorized scope"):
        orchestrator.run_campaign("192.0.2.10")

    assert calls == []


def test_pipeline_rejects_out_of_scope_evidence_before_report_assembly():
    import pytest

    from core.scope import ScopeError
    from engine.campaign_pipeline import build_campaign_risk_report

    with pytest.raises(ScopeError, match="outside the authorized scope"):
        build_campaign_risk_report(
            campaign_id="c" * 32,
            target=_TARGET,
            scope=_scope(),
            findings=[],
            observation_summaries=[
                {
                    "observed_at": "2026-01-01T00:00:00Z",
                    "summary": {
                        "findings": [
                            {
                                "host": "outside.example.net",
                                "ip": "192.0.2.10",
                                "port": 443,
                                "service": "https",
                                "open": True,
                            }
                        ]
                    },
                }
            ],
        )
