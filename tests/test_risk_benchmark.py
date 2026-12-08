"""Tests for the offline RiskScorer scale benchmark fixtures."""

from tools.bench_risk_scaling import PROFILES, build_workload


def test_scale_workloads_are_offline_and_have_bounded_anomaly_density():
    for size in PROFILES:
        findings, payload = build_workload(size)
        assert len(findings) == size
        assert len(payload["anomalies"]) == min(size, 250)
        assert all(item["host"].endswith(".example.test") for item in findings)
        assert all(
            item["target"].endswith(".example.test") for item in payload["anomalies"]
        )
        assert len({item["id"] for item in payload["anomalies"]}) == len(
            payload["anomalies"]
        )


def test_scale_workload_rejects_unsupported_profile():
    try:
        build_workload(999)
    except ValueError as exc:
        assert "finding_count" in str(exc)
    else:
        raise AssertionError("unsupported profile must be rejected")
