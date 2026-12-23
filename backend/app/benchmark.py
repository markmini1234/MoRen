from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from .agent.tooling import analyze_source_snapshot as analyze_native_rules
from .source_analysis.engine import analyze_source_snapshot as analyze_attack_paths


FIXTURE_ROOT = Path(__file__).resolve().parents[1] / "benchmarks" / "fixtures" / "source_app"


def run_source_benchmark() -> dict[str, Any]:
    ground_truth = json.loads(
        (FIXTURE_ROOT / "ground_truth.json").read_text(encoding="utf-8")
    )
    started = time.monotonic()
    attack_result = analyze_attack_paths(FIXTURE_ROOT, "source-benchmark")
    rule_result = analyze_native_rules(FIXTURE_ROOT, "source-benchmark")
    wall_ms = int((time.monotonic() - started) * 1000)

    predicted: dict[tuple[str, str], str] = {}
    for finding in [*rule_result.findings, *attack_result.findings]:
        evidence_file = str(finding.evidence.get("file") or finding.endpoint)
        key = (finding.cwe, evidence_file)
        predicted.setdefault(key, finding.title)

    expected_keys = {(item["cwe"], item["file"]) for item in ground_truth["expected"]}
    true_positive_keys = expected_keys.intersection(predicted)
    false_positive_keys = set(predicted) - expected_keys
    false_negative_keys = expected_keys - set(predicted)
    total_predicted = len(predicted)
    precision = len(true_positive_keys) / total_predicted if total_predicted else 0.0
    recall = (
        len(true_positive_keys) / len(expected_keys)
        if expected_keys
        else 0.0
    )
    tool_duration_ms = rule_result.duration_ms + attack_result.duration_ms
    return {
        "benchmark": "source_app_v1",
        "fixture": str(FIXTURE_ROOT),
        "ground_truth": len(expected_keys),
        "predicted": total_predicted,
        "true_positive": len(true_positive_keys),
        "false_positive": len(false_positive_keys),
        "false_negative": len(false_negative_keys),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "false_positive_ratio": round(
            len(false_positive_keys) / total_predicted if total_predicted else 0.0,
            4,
        ),
        "missed": [
            {"cwe": cwe, "file": file}
            for cwe, file in sorted(false_negative_keys)
        ],
        "unexpected": [
            {"cwe": cwe, "file": file, "title": predicted[(cwe, file)]}
            for cwe, file in sorted(false_positive_keys)
        ],
        "cost": {
            "model_calls": 0,
            "model_cost": 0,
            "tool_duration_ms": tool_duration_ms,
            "wall_duration_ms": wall_ms,
            "files_scanned": attack_result.coverage.get("files_scanned", 0),
        },
    }


if __name__ == "__main__":
    print(json.dumps(run_source_benchmark(), ensure_ascii=False, indent=2))
