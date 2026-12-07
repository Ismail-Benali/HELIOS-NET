"""Integration tests for evidence correlation in campaign risk reports."""

from engine.campaign_pipeline import build_campaign_risk_report
from core.scope import ScopeEnforcer


def test_campaign_report_exposes_cross_source_correlation_without_identity_merge():
    scope = ScopeEnforcer(
        allowed_cidrs=["10.0.0.0/8"],
        allowed_domains=["example.test"],
        ports=[443],
    )
    shared_finding = {
        "host": "app.example.test",
        "ip": "10.2.3.4",
        "port": 443,
        "service": "https",
        "open": True,
    }
    summaries = [
        {
            "observed_at": "2026-12-07T10:00:00Z",
            "reference": "collector-run:a",
            "summary": {
                "source": "http-probe",
                "findings": [shared_finding],
            },
        },
        {
            "observed_at": "2026-12-07T10:01:00Z",
            "reference": "collector-run:b",
            "summary": {
                "source": "tls-probe",
                "findings": [shared_finding],
            },
        },
    ]

    report = build_campaign_risk_report(
        campaign_id="d" * 32,
        target="app.example.test",
        findings=[],
        observation_summaries=summaries,
        scope=scope,
    )

    correlation = report["analysis"]["evidence_correlation"]
    assert correlation["schema_version"] == "1.0"
    assert correlation["subjects_analyzed"] > 0
    assert correlation["evidence_records"] >= 2
    links = [
        link
        for subject in correlation["correlations"]
        for link in subject["links"]
    ]
    assert any(link["kind"] == "cross_source_corroboration" for link in links)
    assert report["analysis"]["graph_assets"] == 4
    assert report["risk_assessments"] == []
