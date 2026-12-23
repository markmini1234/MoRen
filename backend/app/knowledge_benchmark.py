from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from .db import execute, fetch_all, fetch_one, new_id, now_iso
from .fingerprint_engine import match_product_version


FIXTURE_PATH = (
    Path(__file__).resolve().parents[1]
    / "benchmarks"
    / "fixtures"
    / "knowledge_eval.json"
)


def _load_fixture() -> tuple[dict[str, Any], str]:
    raw = FIXTURE_PATH.read_bytes()
    return json.loads(raw.decode("utf-8")), hashlib.sha256(raw).hexdigest()


def evaluate_knowledge_fixture(fixture: dict[str, Any]) -> dict[str, Any]:
    items = fixture["knowledge_items"]
    case_results: list[dict[str, Any]] = []
    true_positive = 0
    false_positive = 0
    false_negative = 0
    unknown_candidates = 0
    for case in fixture["cases"]:
        predicted: list[str] = []
        for item in items:
            result = match_product_version(
                str(case["product"]),
                str(case.get("version") or ""),
                item,
            )
            if not result:
                continue
            basis = set(result["match_basis"])
            if "version_unconstrained" in basis or "version_in_range" in basis:
                predicted.append(item["external_id"])
            elif "version_unknown" in basis:
                unknown_candidates += 1
        expected = set(case.get("expected") or [])
        predicted_set = set(predicted)
        tp = len(expected & predicted_set)
        fp = len(predicted_set - expected)
        fn = len(expected - predicted_set)
        true_positive += tp
        false_positive += fp
        false_negative += fn
        case_results.append(
            {
                "name": case["name"],
                "expected": sorted(expected),
                "predicted": sorted(predicted_set),
                "true_positive": tp,
                "false_positive": fp,
                "false_negative": fn,
                "passed": fp == 0 and fn == 0,
            }
        )
    predicted_total = true_positive + false_positive
    expected_total = true_positive + false_negative
    precision = true_positive / predicted_total if predicted_total else 1.0
    recall = true_positive / expected_total if expected_total else 1.0
    false_positive_rate = false_positive / predicted_total if predicted_total else 0.0
    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "false_positive_rate": round(false_positive_rate, 4),
        "unknown_candidates": unknown_candidates,
        "cases": case_results,
        "passed": false_positive == 0 and false_negative == 0,
    }


def _decode_run(row: dict[str, Any]) -> dict[str, Any]:
    decoded = dict(row)
    decoded["passed"] = bool(decoded["passed"])
    decoded["metrics"] = json.loads(decoded.pop("metrics_json") or "{}")
    return decoded


def run_knowledge_evaluation() -> dict[str, Any]:
    fixture, fixture_hash = _load_fixture()
    metrics = evaluate_knowledge_fixture(fixture)
    previous_row = fetch_one(
        "SELECT * FROM knowledge_eval_runs ORDER BY created_at DESC LIMIT 1"
    )
    previous = _decode_run(previous_row) if previous_row else None
    run_id = new_id("keval")
    execute(
        """
        INSERT INTO knowledge_eval_runs
          (id, fixture_version, fixture_hash, precision, recall,
           false_positive_rate, passed, metrics_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            run_id,
            fixture["version"],
            fixture_hash,
            metrics["precision"],
            metrics["recall"],
            metrics["false_positive_rate"],
            1 if metrics["passed"] else 0,
            json.dumps(metrics, ensure_ascii=False),
            now_iso(),
        ),
    )
    current = fetch_one("SELECT * FROM knowledge_eval_runs WHERE id = ?", (run_id,))
    if current is None:
        raise RuntimeError("知识评估结果写入后无法读取")
    result = _decode_run(current)
    result["delta"] = (
        {
            "precision": round(metrics["precision"] - previous["precision"], 4),
            "recall": round(metrics["recall"] - previous["recall"], 4),
            "false_positive_rate": round(
                metrics["false_positive_rate"]
                - previous["false_positive_rate"],
                4,
            ),
        }
        if previous
        else None
    )
    return result


def list_evaluation_runs(limit: int = 50) -> list[dict[str, Any]]:
    rows = fetch_all(
        """
        SELECT * FROM knowledge_eval_runs
        ORDER BY created_at DESC
        LIMIT ?
        """,
        (limit,),
    )
    return [_decode_run(row) for row in rows]


def main() -> None:
    result = run_knowledge_evaluation()
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
