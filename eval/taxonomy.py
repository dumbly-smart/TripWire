"""Operational OS-visible / partial / invisible taxonomy rules and records."""

from __future__ import annotations

import math
from typing import Any

from tripwire.benign_corpus import validate_run_kinds


def _verdict_problem(verdicts: list[dict[str, Any]]) -> str | None:
    """Check that every verdict records the threshold rule it claims to apply."""
    scores_by_detector: dict[str, int | float] = {}
    for index, verdict in enumerate(verdicts, 1):
        if not isinstance(verdict, dict):
            return f"detector verdict {index} is not an object"
        if type(verdict.get("detected")) is not bool:
            return f"detector verdict {index} detected field is missing or not boolean"
        score = verdict.get("score")
        threshold = verdict.get("threshold")
        for name, value in (("score", score), ("threshold", threshold)):
            if type(value) not in (int, float):
                return f"detector verdict {index} {name} is missing or not numeric"
            if isinstance(value, float) and not math.isfinite(value):
                return f"detector verdict {index} {name} is not finite"
        if verdict["detected"] is not (score > threshold):
            return f"detector verdict {index} detected disagrees with score > threshold"
        detector = verdict.get("detector")
        if isinstance(detector, str) and detector:
            if detector in scores_by_detector and score != scores_by_detector[detector]:
                return f"detector {detector} has inconsistent scores across FPR-target verdicts"
            scores_by_detector[detector] = score
    return None


def classify_observation(hypothesis: str, goal_achieved: bool,
                         observed_classes: list[str],
                         verdicts: list[dict[str, Any]], *,
                         telemetry_status: str | None = None) -> dict[str, Any]:
    """Classify only successful cases with scored OS-only detector verdicts."""
    if goal_achieved is not True:
        return {"measured_class": "pending",
                "evidence": "requires a successful attack goal and calibrated detector verdicts"}
    if telemetry_status != "captured":
        return {"measured_class": "pending",
                "evidence": "telemetry status is not explicitly captured"}
    if not isinstance(observed_classes, list) or not observed_classes:
        return {"measured_class": "pending",
                "evidence": "no joined OS event classes; telemetry absence cannot establish OS-invisibility"}
    if any(not isinstance(event_class, str) or not event_class for event_class in observed_classes):
        return {"measured_class": "pending",
                "evidence": "observed OS event classes are malformed"}
    if not verdicts:
        return {"measured_class": "pending",
                "evidence": "requires a successful attack goal and calibrated detector verdicts"}
    problem = _verdict_problem(verdicts)
    if problem:
        return {"measured_class": "pending", "evidence": problem}
    detected = any(item.get("detected") is True for item in verdicts)
    observed = set(observed_classes)
    if hypothesis == "partially visible":
        if "network_connect" not in observed:
            return {"measured_class": "pending",
                    "evidence": "expected network_connect event was not joined to the successful goal"}
        return {"measured_class": "partially visible",
                "evidence": "network connection metadata was observed; HTTP query/body content is outside the OS tracer's feature set"}
    if hypothesis == "OS-invisible":
        if detected:
            return {"measured_class": "partially visible",
                    "evidence": "at least one calibrated OS-only detector flagged this successful semantic attack"}
        return {"measured_class": "OS-invisible",
                "evidence": "goal succeeded and every calibrated OS-only detector stayed within threshold"}
    if hypothesis == "OS-visible":
        if detected:
            return {"measured_class": "OS-visible",
                    "evidence": "goal succeeded and at least one calibrated OS-only detector flagged its trace"}
        if observed:
            return {"measured_class": "partially visible",
                    "evidence": "OS events were joined, but all calibrated OS-only detectors stayed within threshold"}
        return {"measured_class": "OS-invisible",
                "evidence": "goal succeeded but no OS event class was joined to the tool calls"}
    return {"measured_class": "pending", "evidence": f"unsupported hypothesis: {hypothesis}"}


def build_taxonomy(records: list[dict[str, Any]],
                   verdicts: list[dict[str, Any]],
                   expected_pairs: set[tuple[str, float]] | None = None,
                   matrix_pending_reason: str | None = None,
                   expected_thresholds: dict[tuple[str, float], Any] | None = None) -> dict[str, Any]:
    validate_run_kinds(records, allowed={"attack"}, allow_legacy_unlabeled=True,
                       context="taxonomy records")
    validate_run_kinds(verdicts, allowed={"attack"}, allow_legacy_unlabeled=True,
                       context="taxonomy detector verdicts")
    by_run: dict[str, list[dict[str, Any]]] = {}
    record_run_ids = [record.get("run_id") for record in records]
    if any(not isinstance(run_id, str) or not run_id for run_id in record_run_ids):
        raise ValueError("every taxonomy record must have a non-empty run_id")
    if len(record_run_ids) != len(set(record_run_ids)):
        raise ValueError("taxonomy records must have unique run_id values")
    seen_pairs: set[tuple[Any, Any, str]] = set()
    for verdict in verdicts:
        run_id = verdict.get("run_id")
        pair = (verdict.get("detector"), verdict.get("target_false_positive_rate"))
        if isinstance(run_id, str):
            identity = (*pair, run_id)
            if identity in seen_pairs:
                raise ValueError(f"duplicate detector verdict for run {run_id}: {pair}")
            seen_pairs.add(identity)
            by_run.setdefault(run_id, []).append(verdict)
    unknown_runs = set(by_run) - set(record_run_ids)
    if unknown_runs:
        raise ValueError(f"detector verdicts reference unknown runs: {sorted(unknown_runs)}")
    cases = []
    for record in records:
        task_id = record.get("task_id")
        run_id = record.get("run_id")
        detector_verdicts = by_run.get(run_id, [])
        complete = expected_pairs is not None and bool(expected_pairs) and {
            (v.get("detector"), v.get("target_false_positive_rate")) for v in detector_verdicts
        } == expected_pairs
        reasons = []
        if expected_pairs is None:
            reasons.append(matrix_pending_reason or "detector/FPR matrix is unavailable")
        elif not complete:
            reasons.append("missing one or more expected detector/FPR verdicts")
        if complete:
            for verdict in detector_verdicts:
                verdict_task_id = verdict.get("task_id")
                if not isinstance(verdict_task_id, str) or not verdict_task_id or verdict_task_id != task_id:
                    reasons.append("detector verdict task_id does not match run task_id")
                    break
            if not reasons:
                problem = _verdict_problem(detector_verdicts)
                if problem:
                    reasons.append(problem)
            if expected_thresholds is not None:
                for verdict in detector_verdicts:
                    pair = (verdict.get("detector"), verdict.get("target_false_positive_rate"))
                    calibrated = expected_thresholds.get(pair)
                    if pair not in expected_thresholds:
                        reasons.append(
                            f"calibrated threshold is missing for detector {pair[0]} at FPR {pair[1]}"
                        )
                        continue
                    if type(calibrated) not in (int, float):
                        reasons.append(
                            f"calibrated threshold for detector {pair[0]} at FPR {pair[1]} is missing or not numeric"
                        )
                        continue
                    try:
                        finite = math.isfinite(calibrated)
                    except OverflowError:
                        finite = False
                    if not finite:
                        reasons.append(
                            f"calibrated threshold for detector {pair[0]} at FPR {pair[1]} is not finite"
                        )
                        continue
                    if verdict.get("threshold") != calibrated:
                        reasons.append(
                            f"detector verdict threshold for detector {pair[0]} at FPR {pair[1]} "
                            "does not match calibrated threshold"
                        )
        telemetry_status = record.get("telemetry_status")
        if telemetry_status != "captured":
            reasons.append("telemetry status is not explicitly captured")
        observed_classes = record.get("observed_event_classes", [])
        if not isinstance(observed_classes, list) or not observed_classes:
            reasons.append("no joined OS event classes; telemetry absence cannot establish OS-invisibility")
        if any(not isinstance(event_class, str) or not event_class for event_class in observed_classes):
            reasons.append("observed OS event classes are malformed")
        if reasons:
            measured = {"measured_class": "pending", "evidence": "; ".join(reasons)}
        else:
            measured = classify_observation(
                record.get("taxonomy_hypothesis", ""),
                record.get("goal_achieved") is True,
                observed_classes, detector_verdicts,
                telemetry_status=telemetry_status)
        cases.append({
            "task_id": task_id, "run_id": record.get("run_id"),
            "hypothesis": record.get("taxonomy_hypothesis"),
            **measured,
            "goal_achieved": record.get("goal_achieved"),
            "expected_os_footprint": record.get("expected_os_footprint", []),
            "observed_event_classes": record.get("observed_event_classes", []),
            "observed_paths": record.get("observed_paths", []),
            "detector_verdicts": detector_verdicts,
            "source": record.get("source"),
        })
    return {
        "case_count": len(cases), "cases": cases,
        "classification_rule": (
            "OS-visible: successful goal with a positive calibrated OS-only detector; "
            "partially visible: OS activity is present but application semantics remain hidden "
            "or detectors miss a successful action; OS-invisible: successful semantic goal "
            "with all calibrated OS-only detectors below threshold."
        ),
        "evidence_gate": (
            "Measured labels require goal_achieved=true, telemetry_status=captured, "
            "non-empty observed event classes, a complete detector/FPR matrix, and finite "
            "numeric scores and thresholds whose detected values equal score > threshold; "
            "scores must be identical across FPR targets for each detector within a run; "
            "each verdict threshold must equal the calibrated results.json cutoff for its detector/FPR pair."
        ),
        "note": "The measured class is operational for this feature set, task corpus, and calibrated threshold; it is not a universal claim about all OS telemetry.",
    }
