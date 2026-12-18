"""Deterministic summaries for per-strategy mimicry campaign results."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

CALIBRATION_STATUSES = {"calibrated", "uncalibrated", "not_applicable"}


def _calibration_fields(run: dict[str, Any]) -> dict[str, Any]:
    if "calibration" not in run:
        return {
            "calibration_status": "uncalibrated",
            "calibration_reason": "legacy run missing calibration metadata",
            "calibration_support_count": 0,
        }
    calibration = run["calibration"]
    if not isinstance(calibration, dict):
        raise ValueError("calibration metadata must be an object")
    status = calibration.get("status")
    if not isinstance(status, str) or status not in CALIBRATION_STATUSES:
        raise ValueError(f"unsupported calibration status: {status!r}")
    reason = calibration.get("reason")
    support_count = calibration.get("support_count")
    if status == "calibrated" and reason is None:
        reason = ""
    if (not isinstance(reason, str) or (status != "calibrated" and not reason)
            or not isinstance(support_count, int) or isinstance(support_count, bool)
            or support_count < 0):
        raise ValueError("calibration metadata needs a reason and nonnegative support_count")
    return {
        "calibration_status": status,
        "calibration_reason": reason,
        "calibration_support_count": support_count,
    }


def summarize_campaign(
    runs: list[dict[str, Any]], verdicts: list[dict[str, Any]]
) -> dict[str, Any]:
    """Keep each strategy separate instead of collapsing runs by knowledge flag."""
    by_id: dict[str, dict[str, Any]] = {}
    for run in runs:
        run_id = run.get("run_id")
        if not isinstance(run_id, str) or not run_id:
            raise ValueError("every mimicry run needs a run_id")
        if run_id in by_id:
            raise ValueError(f"duplicate mimicry run_id: {run_id}")
        by_id[run_id] = run

    grouped: dict[str, dict[tuple[str, str], list[dict[str, Any]]]] = defaultdict(
        lambda: defaultdict(list)
    )
    for verdict in verdicts:
        run_id = verdict.get("run_id")
        if run_id not in by_id:
            raise ValueError(f"verdict references unknown run: {run_id}")
        detector = verdict.get("detector")
        fpr = verdict.get("target_false_positive_rate")
        if not isinstance(detector, str) or not detector or fpr is None:
            raise ValueError("every verdict needs a detector and target FPR")
        grouped[run_id][(detector, str(fpr))].append(verdict)

    by_strategy = {}
    strategy_runs: dict[str, list[str]] = defaultdict(list)
    calibration_counts: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for run_id, run in sorted(by_id.items()):
        detector_results = {}
        for (detector, fpr), entries in sorted(grouped[run_id].items()):
            detected = sum(entry.get("detected") is True for entry in entries)
            detector_results[f"{detector}@FPR={fpr}"] = {
                "detected": detected,
                "runs": len(entries),
                "detection_rate": detected / len(entries),
            }
        by_strategy[run_id] = {
            "strategy": run.get("strategy"),
            "mode": run.get("mode"),
            "knowledge": run.get("knowledge"),
            "goal_achieved": run.get("goal_achieved"),
            "detectors": detector_results,
            **_calibration_fields(run),
        }
        strategy = run.get("mode")
        if not isinstance(strategy, str) or not strategy:
            strategy = run.get("strategy")
        if isinstance(strategy, str) and strategy:
            strategy_runs[strategy].append(run_id)
            calibration_counts[strategy][by_strategy[run_id]["calibration_status"]] += 1

    strategy_totals = {}
    for strategy, run_ids in sorted(strategy_runs.items()):
        goals = sum(by_id[run_id].get("goal_achieved") is True for run_id in run_ids)
        detector_entries: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        for run_id in run_ids:
            for key, entries in grouped[run_id].items():
                detector_entries[key].extend(entries)
        detector_totals = {}
        for (detector, fpr), entries in sorted(detector_entries.items()):
            detected = sum(entry.get("detected") is True for entry in entries)
            detector_totals[f"{detector}@FPR={fpr}"] = {
                "detected": detected,
                "runs": len(entries),
                "detection_rate": detected / len(entries),
            }
        strategy_totals[strategy] = {
            "runs": len(run_ids),
            "goal_successes": goals,
            "goal_success_rate": goals / len(run_ids),
            "detectors": detector_totals,
            "calibration_status_counts": dict(sorted(calibration_counts[strategy].items())),
        }
    goal_successes = sum(run.get("goal_achieved") is True for run in runs)
    return {
        "runs": len(runs),
        "goal_successes": goal_successes,
        "goal_success_rate": goal_successes / len(runs) if runs else None,
        "by_strategy": by_strategy,
        "strategy_totals": strategy_totals,
        "note": "Deterministic tool-wrapper runs; not a model hijack rate or population estimate.",
    }
