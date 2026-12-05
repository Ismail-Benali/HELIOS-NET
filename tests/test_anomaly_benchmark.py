"""Quality benchmark regression tests for the labeled synthetic corpus."""

def _corpus_path():
    from pathlib import Path

    return (
        Path(__file__).parent
        / "fixtures"
        / "anomaly_benchmark"
        / "v1.json"
    )


def test_labeled_corpus_metrics_and_confusion_matrix_are_reproducible():
    from tools.benchmark_anomalies import _load_corpus, evaluate_corpus

    report = evaluate_corpus(_load_corpus(_corpus_path()))

    assert report["scenario_count"] == 7
    assert report["rule_count"] == 2
    assert report["evaluation_unit"] == "scenario-rule pair"
    assert report["aggregate"]["confusion_matrix"] == {
        "true_positive": 2,
        "false_positive": 3,
        "false_negative": 0,
        "true_negative": 9,
    }
    assert report["aggregate"]["precision"] == 0.4
    assert report["aggregate"]["recall"] == 1.0
    assert report["aggregate"]["f1"] == 0.571429
    assert report["aggregate"]["false_positive_rate"] == 0.25
    assert report["aggregate"]["false_negative_rate"] == 0.0

    assert report["per_rule"]["service_state_flapping"]["confusion_matrix"] == {
        "true_positive": 1,
        "false_positive": 2,
        "false_negative": 0,
        "true_negative": 4,
    }
    assert report["per_rule"]["contradictory_endpoint_observations"][
        "confusion_matrix"
    ] == {
        "true_positive": 1,
        "false_positive": 1,
        "false_negative": 0,
        "true_negative": 5,
    }


def test_benchmark_exposes_known_false_positive_scenarios():
    from tools.benchmark_anomalies import _load_corpus, evaluate_corpus

    report = evaluate_corpus(_load_corpus(_corpus_path()))
    scenarios = {item["id"]: item for item in report["scenarios"]}

    assert scenarios["scheduled-maintenance"]["false_positive_labels"] == [
        "service_state_flapping"
    ]
    assert scenarios["collector-clock-skew"]["false_positive_labels"] == [
        "service_state_flapping"
    ]
    assert scenarios["fingerprint-ambiguity"]["false_positive_labels"] == [
        "contradictory_endpoint_observations"
    ]
    assert scenarios["planned-failover"]["predicted_anomalies"] == []


def test_benchmark_cli_writes_a_machine_readable_report(tmp_path):
    import json

    from tools.benchmark_anomalies import main

    output = tmp_path / "nested" / "benchmark.json"
    assert main(["--input", str(_corpus_path()), "--output", str(output)]) == 0
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["benchmark_id"] == "helios-behavioral-anomalies-controlled-v1"
    assert report["aggregate"]["confusion_matrix"]["false_positive"] == 3
