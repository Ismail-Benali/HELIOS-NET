"""Evaluate anomaly rules against a versioned, labeled synthetic corpus.

Run from the repository root:

    python tools/benchmark_anomalies.py
    python tools/benchmark_anomalies.py --output artifacts/anomaly-benchmark.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engine.anomalies import (  # noqa: E402
    ANALYSIS_VERSION,
    BehavioralAnomalyEngine,
    default_anomaly_rules,
)

DEFAULT_CORPUS = ROOT / "tests" / "fixtures" / "anomaly_benchmark" / "v1.json"


def _ratio(numerator: int, denominator: int) -> float | None:
    if denominator == 0:
        return None
    return round(numerator / denominator, 6)


def _metrics(counts: dict[str, int]) -> dict[str, Any]:
    tp = counts["tp"]
    fp = counts["fp"]
    fn = counts["fn"]
    tn = counts["tn"]
    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    f1 = (
        None
        if precision is None or recall is None
        else round(
            0.0
            if precision + recall == 0
            else 2 * precision * recall / (precision + recall),
            6,
        )
    )
    return {
        "confusion_matrix": {
            "true_positive": tp,
            "false_positive": fp,
            "false_negative": fn,
            "true_negative": tn,
        },
        "denominators": {
            "predicted_positive": tp + fp,
            "actual_positive": tp + fn,
            "actual_negative": fp + tn,
        },
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "false_positive_rate": _ratio(fp, fp + tn),
        "false_negative_rate": _ratio(fn, fn + tp),
    }


def _load_corpus(path: Path) -> dict[str, Any]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid corpus JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError("corpus root must be an object")
    if payload.get("schema_version") != "1.0":
        raise ValueError("unsupported corpus schema_version")
    if not isinstance(payload.get("benchmark_id"), str):
        raise ValueError("benchmark_id must be a string")
    if not isinstance(payload.get("benchmark_version"), str):
        raise ValueError("benchmark_version must be a string")
    rules = payload.get("rules")
    scenarios = payload.get("scenarios")
    if (
        not isinstance(rules, list)
        or not rules
        or any(not isinstance(rule, str) or not rule for rule in rules)
        or len(rules) != len(set(rules))
    ):
        raise ValueError("rules must be a non-empty list of unique names")
    if not isinstance(scenarios, list) or not scenarios:
        raise ValueError("scenarios must be a non-empty list")
    supported_rules = {rule.name for rule in default_anomaly_rules()}
    if set(rules) != supported_rules:
        raise ValueError(
            "corpus rules must exactly match the active anomaly engine rules"
        )
    limitations = payload.get("limitations", [])
    if not isinstance(limitations, list) or any(
        not isinstance(item, str) for item in limitations
    ):
        raise ValueError("limitations must be a list of strings")
    seen_ids: set[str] = set()
    for index, scenario in enumerate(scenarios):
        if not isinstance(scenario, dict):
            raise ValueError(f"scenario[{index}] must be an object")
        scenario_id = scenario.get("id")
        observations = scenario.get("observations")
        labels = scenario.get("expected_anomalies")
        if not isinstance(scenario_id, str) or not scenario_id.strip():
            raise ValueError(f"scenario[{index}].id must be a non-empty string")
        if scenario_id in seen_ids:
            raise ValueError(f"duplicate scenario id: {scenario_id}")
        seen_ids.add(scenario_id)
        if not isinstance(observations, list):
            raise ValueError(f"scenario {scenario_id}: observations must be a list")
        if (
            not isinstance(labels, list)
            or any(not isinstance(label, str) or label not in rules for label in labels)
            or len(labels) != len(set(labels))
        ):
            raise ValueError(f"scenario {scenario_id}: invalid expected_anomalies")
        if not isinstance(scenario.get("rationale"), str):
            raise ValueError(f"scenario {scenario_id}: rationale must be a string")
        if not isinstance(scenario.get("provenance"), str):
            raise ValueError(f"scenario {scenario_id}: provenance must be a string")
    return payload


def evaluate_corpus(corpus: dict[str, Any]) -> dict[str, Any]:
    """Return deterministic per-rule and aggregate classification metrics."""
    rules: list[str] = corpus["rules"]
    engine = BehavioralAnomalyEngine()
    per_rule = {rule: {"tp": 0, "fp": 0, "fn": 0, "tn": 0} for rule in rules}
    aggregate = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    scenario_results: list[dict[str, Any]] = []

    for scenario in corpus["scenarios"]:
        expected = set(scenario["expected_anomalies"])
        result = engine.analyze(
            {"schema_version": "1.0", "observations": scenario["observations"]}
        )
        predicted = {item["rule"] for item in result["anomalies"]}
        unknown = predicted - set(rules)
        if unknown:
            raise ValueError(
                f"scenario {scenario['id']} produced unlisted rules: {sorted(unknown)}"
            )

        for rule in rules:
            actual_positive = rule in expected
            predicted_positive = rule in predicted
            key = (
                "tp"
                if actual_positive and predicted_positive
                else "fn"
                if actual_positive
                else "fp"
                if predicted_positive
                else "tn"
            )
            per_rule[rule][key] += 1
            aggregate[key] += 1

        scenario_results.append(
            {
                "id": scenario["id"],
                "category": scenario.get("category", "unspecified"),
                "expected_anomalies": sorted(expected),
                "predicted_anomalies": sorted(predicted),
                "true_positive_labels": sorted(expected & predicted),
                "false_positive_labels": sorted(predicted - expected),
                "false_negative_labels": sorted(expected - predicted),
                "observations_received": result["observations_received"],
                "observations_analyzed": result["observations_analyzed"],
                "observations_skipped": result["observations_skipped"],
                "rationale": scenario["rationale"],
                "provenance": scenario["provenance"],
            }
        )

    return {
        "schema_version": "1.0",
        "benchmark_id": corpus["benchmark_id"],
        "benchmark_version": corpus["benchmark_version"],
        "dataset_type": corpus.get("dataset_type", "unspecified"),
        "analysis_version": ANALYSIS_VERSION,
        "scenario_count": len(scenario_results),
        "rule_count": len(rules),
        "evaluation_unit": "scenario-rule pair",
        "per_rule": {rule: _metrics(per_rule[rule]) for rule in rules},
        "aggregate": _metrics(aggregate),
        "scenarios": scenario_results,
        "limitations": list(corpus.get("limitations", [])),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--input",
        type=Path,
        default=DEFAULT_CORPUS,
        help="Versioned labeled corpus JSON",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Write the report to this path instead of stdout",
    )
    args = parser.parse_args(argv)

    try:
        report = evaluate_corpus(_load_corpus(args.input))
        serialized = json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2)
        if args.output is None:
            sys.stdout.write(serialized + "\n")
        else:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(serialized + "\n", encoding="utf-8")
            print(f"[HELIOS] benchmark report: {args.output}")
    except (OSError, TypeError, ValueError) as exc:
        print(f"[HELIOS] benchmark failed: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
