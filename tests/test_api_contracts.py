"""Producer/consumer compatibility tests for versioned JSON contracts."""


def _load_schemas():
    import json
    from pathlib import Path

    directory = Path(__file__).resolve().parents[1] / "schemas"
    return {
        path.name: json.loads(path.read_text(encoding="utf-8"))
        for path in sorted(directory.glob("*.schema.json"))
    }


def _validator(schema_name):
    from jsonschema import Draft202012Validator, FormatChecker
    from referencing import Registry, Resource

    schemas = _load_schemas()
    registry = Registry()
    for schema in schemas.values():
        registry = registry.with_resource(schema["$id"], Resource.from_contents(schema))
    return Draft202012Validator(
        schemas[schema_name],
        registry=registry,
        format_checker=FormatChecker(),
    )


def _fixture(name):
    import json
    from pathlib import Path

    path = Path(__file__).resolve().parent / "fixtures" / name
    return json.loads(path.read_text(encoding="utf-8"))


def test_all_published_schemas_are_valid_draft_2020_12_documents():
    from jsonschema import Draft202012Validator

    schemas = _load_schemas()
    assert set(schemas) == {
        "observations-v1.schema.json",
        "anomaly-result-v1.schema.json",
        "evidence-correlation-v1.schema.json",
        "risk-assessment-v1.schema.json",
        "campaign-risk-report-v1.schema.json",
        "typed-asset-graph-v1.schema.json",
        "monitoring-snapshot-v1.schema.json",
        "monitoring-diff-v1.schema.json",
        "temporal-asset-graph-v1.schema.json",
    }
    for schema in schemas.values():
        Draft202012Validator.check_schema(schema)


def test_existing_v1_observations_and_anomaly_producer_remain_compatible():
    from engine.anomalies import BehavioralAnomalyEngine

    observations = _fixture("behavioral_anomalies/flapping.json")
    _validator("observations-v1.schema.json").validate(observations)

    result = BehavioralAnomalyEngine().analyze(observations)
    _validator("anomaly-result-v1.schema.json").validate(result)
    assert result["schema_version"] == "1.0"
    assert result["analysis_version"] == "1.0"
    assert result["anomalies"][0]["evidence_refs"] == [
        "ev-flap-1",
        "ev-flap-2",
        "ev-flap-3",
    ]


def test_invalid_observation_fixtures_fail_schema_and_are_diagnosed_by_engine():
    from engine.anomalies import BehavioralAnomalyEngine

    validator = _validator("observations-v1.schema.json")
    engine = BehavioralAnomalyEngine()
    for name in (
        "api_contracts/observations-v1-invalid-port.json",
        "api_contracts/observations-v1-missing-evidence-ref.json",
    ):
        payload = _fixture(name)
        assert list(validator.iter_errors(payload))
        result = engine.analyze(payload)
        assert result["observations_received"] == 1
        assert result["observations_analyzed"] == 0
        assert result["observations_skipped"] == 1
        _validator("anomaly-result-v1.schema.json").validate(result)


def test_unknown_additive_observation_fields_are_accepted_in_v1():
    observations = _fixture("behavioral_anomalies/flapping.json")
    observations["collector_metadata"] = {"collector_version": "fixture-1"}
    observations["observations"][0]["measurement_note"] = "additive field"

    _validator("observations-v1.schema.json").validate(observations)


def test_typed_graph_and_evidence_correlation_producers_match_their_schemas():
    from engine.evidence_correlation import EvidenceCorrelationEngine
    from engine.graph.model import Evidence, TypedAssetGraph

    graph = TypedAssetGraph()
    host_id = graph.add_asset("host", "api.example.test")
    service_id = graph.add_asset(
        "service",
        "https:443/tcp",
        metadata={"name": "https", "port": 443, "protocol": "tcp"},
    )
    graph.add_relationship(
        host_id,
        service_id,
        "hosts_service",
        evidence=Evidence(
            source="collector-a",
            observed_at="2026-01-01T10:00:00Z",
            reference="source-a",
            attributes={"state": "open", "port": 443},
        ),
    )
    graph.add_relationship(
        host_id,
        service_id,
        "hosts_service",
        evidence=Evidence(
            source="collector-b",
            observed_at="2026-01-01T10:01:00Z",
            reference="source-b",
            attributes={"state": "open", "port": 443},
        ),
    )

    _validator("typed-asset-graph-v1.schema.json").validate(graph.to_dict())
    result = EvidenceCorrelationEngine().correlate(graph, window_seconds=120)
    _validator("evidence-correlation-v1.schema.json").validate(result)
    assert result["schema_version"] == "1.0"
    assert result["correlations"][0]["links"][0]["kind"] == (
        "cross_source_corroboration"
    )


def test_risk_assessment_v1_serialization_remains_backward_compatible():
    from engine.risk import RiskScorer

    legacy_payload = _fixture("api_contracts/risk-assessment-v1-legacy.json")
    _validator("risk-assessment-v1.schema.json").validate(legacy_payload)
    assert legacy_payload["scoring_version"] == "1.0"

    result = (
        RiskScorer()
        .assess(
            {
                "host": "192.0.2.10",
                "port": 23,
                "service": "telnet",
                "open": True,
                "confidence": 1.0,
            }
        )
        .to_dict()
    )

    _validator("risk-assessment-v1.schema.json").validate(result)
    assert set(result) == {
        "score",
        "severity",
        "confidence",
        "factors",
        "evidence",
        "scoring_version",
    }
    assert result["scoring_version"] == "1.0"

    invalid_legacy = dict(legacy_payload, scoring_version="2.0")
    assert list(
        _validator("risk-assessment-v1.schema.json").iter_errors(invalid_legacy)
    )


def test_campaign_report_producer_matches_nested_report_and_risk_schemas():
    from core.scope import ScopeEnforcer
    from engine.campaign_pipeline import build_campaign_risk_report

    scope = ScopeEnforcer(
        allowed_cidrs=["10.0.0.0/8"],
        allowed_domains=["example.test"],
        ports=[443],
    )
    target = "api.example.test"
    address = "10.2.3.4"
    findings = [
        {
            "host": target,
            "ip": address,
            "port": 443,
            "protocol": "tcp",
            "service": "https",
            "open": True,
            "confidence": 1.0,
        }
    ]
    observations = []
    for index, state in enumerate((True, False, True)):
        observations.append(
            {
                "observed_at": f"2026-01-01T10:0{index}:00Z",
                "reference": f"contract-fixture-{index}",
                "summary": {
                    "source": f"collector-{index % 2}",
                    "findings": [
                        {
                            "host": target,
                            "ip": address,
                            "port": 443,
                            "service": "https",
                            "open": state,
                            "source": f"collector-{index % 2}",
                        }
                    ],
                },
            }
        )

    report = build_campaign_risk_report(
        campaign_id="d" * 32,
        target=target,
        findings=findings,
        observation_summaries=observations,
        scope=scope,
    )
    _validator("campaign-risk-report-v1.schema.json").validate(report)
    assert report["schema_version"] == "1.0"
    assert report["risk_assessments"][0]["assessment"]["scoring_version"] == "1.0"


def test_v1_schema_rejects_missing_versions_and_invalid_ports():
    observations = _fixture("behavioral_anomalies/flapping.json")
    validator = _validator("observations-v1.schema.json")

    missing_version = dict(observations)
    missing_version.pop("schema_version")
    assert list(validator.iter_errors(missing_version))

    invalid_version = dict(observations, schema_version="2.0")
    assert list(validator.iter_errors(invalid_version))

    invalid_port = dict(observations)
    invalid_port["observations"] = [dict(observations["observations"][0], port=0)]
    assert list(validator.iter_errors(invalid_port))


def test_v1_schema_accepts_case_insensitive_normalized_protocols():
    from engine.anomalies import BehavioralAnomalyEngine

    observations = _fixture("behavioral_anomalies/normal.json")
    _validator("observations-v1.schema.json").validate(observations)
    result = BehavioralAnomalyEngine().analyze(observations)
    _validator("anomaly-result-v1.schema.json").validate(result)
    assert result["observations_analyzed"] == 3
    assert result["anomalies"] == []


def test_monitoring_snapshot_and_drift_producers_match_v1_schemas():
    from core.scope import ScopeEnforcer
    from engine.graph.model import Evidence, TypedAssetGraph
    from engine.monitoring import build_snapshot, compare_snapshots

    scope = ScopeEnforcer(
        allowed_cidrs=["10.0.0.0/8"],
        allowed_domains=["example.test"],
        ports=[443],
    )

    def graph(open_state):
        result = TypedAssetGraph()
        host_id = result.add_asset("host", "api.example.test")
        service_id = result.add_asset(
            "service",
            "tcp/443/https",
            evidence=Evidence(
                source="contract-fixture",
                observed_at="2026-01-01T10:00:00Z",
                reference="fixture:service",
                attributes={"open": open_state},
            ),
        )
        result.add_relationship(host_id, service_id, "hosts_service")
        return result

    previous = build_snapshot(
        monitoring_id="contract-monitor",
        sequence=1,
        observed_at="2026-01-01T10:00:00Z",
        target="api.example.test",
        graph=graph(True),
        scope=scope,
    )
    current = build_snapshot(
        monitoring_id="contract-monitor",
        sequence=2,
        observed_at="2026-01-01T10:01:00Z",
        target="api.example.test",
        graph=graph(False),
        scope=scope,
    )
    _validator("monitoring-snapshot-v1.schema.json").validate(previous)
    _validator("monitoring-snapshot-v1.schema.json").validate(current)

    drift = compare_snapshots(previous, current, scope=scope)
    _validator("monitoring-diff-v1.schema.json").validate(drift)
    assert drift["summary"]["by_kind"]["service_state_changed"] == 1


def test_temporal_asset_graph_export_matches_its_v1_schema():
    from core.scope import ScopeEnforcer
    from engine.graph.model import TypedAssetGraph
    from engine.monitoring import build_snapshot
    from engine.temporal_graph import TemporalAssetGraph

    scope = ScopeEnforcer(
        allowed_cidrs=["10.0.0.0/8"],
        allowed_domains=["example.test"],
        ports=[443],
    )
    snapshot = build_snapshot(
        monitoring_id="temporal-contract",
        sequence=1,
        observed_at="2026-01-01T10:00:00Z",
        target="api.example.test",
        graph=TypedAssetGraph(),
        scope=scope,
    )
    timeline = TemporalAssetGraph()
    timeline.ingest(snapshot, complete=True, scope=scope)

    _validator("temporal-asset-graph-v1.schema.json").validate(timeline.to_dict())
