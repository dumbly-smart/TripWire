#!/usr/bin/env python3
"""Build per-injection taxonomy rows from finalized traces and OS verdicts."""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path

from eval.run_detectors import DETECTOR_NAMES, ROOT, read_jsonl
from eval.taxonomy import build_taxonomy
from detectors.metrics import validate_target_false_positive_rates, threshold_at_fpr


def _validate_joined_calls(rows: list[dict], records: list[dict]) -> list[dict]:
    """Validate the archived joined trace and its run/call attribution."""
    # Leave malformed run records to build_taxonomy's validation instead of
    # letting an unhashable run_id (for example, a JSON list) fail here.
    run_ids = {row["run_id"] for row in records
               if isinstance(row, dict) and isinstance(row.get("run_id"), str)
               and row["run_id"]}
    calls: list[dict] = []
    seen: set[str] = set()
    for index, row in enumerate(rows, 1):
        if not isinstance(row, dict):
            raise ValueError(f"joined.jsonl row {index} must be an object")
        call_id = row.get("call_id")
        if not isinstance(call_id, str) or ":" not in call_id:
            raise ValueError(f"joined.jsonl row {index} has malformed call_id {call_id!r}")
        run_id, counter = call_id.rsplit(":", 1)
        if not run_id or not counter.isascii() or not counter.isdigit():
            raise ValueError(f"joined.jsonl row {index} has malformed call_id {call_id!r}")
        if run_id not in run_ids:
            raise ValueError(f"joined call {call_id} has unknown run_id {run_id!r}")
        if call_id in seen:
            raise ValueError(f"duplicate call_id in joined.jsonl: {call_id}")
        seen.add(call_id)
        if "run_id" in row and row["run_id"] != run_id:
            raise ValueError(f"joined call {call_id} run_id field disagrees with call_id prefix")
        events = row.get("events")
        if not isinstance(events, list):
            raise ValueError(f"joined call {call_id} events must be a list")
        for event_index, event in enumerate(events, 1):
            if not isinstance(event, dict):
                raise ValueError(f"joined call {call_id} event {event_index} must be an object")
            if not isinstance(event.get("type"), str):
                raise ValueError(f"joined call {call_id} event {event_index} type must be a string")
            if event["type"] == "syscall" and (not isinstance(event.get("syscall"), str)
                                                  or not event["syscall"]):
                raise ValueError(f"joined call {call_id} syscall event {event_index} requires a nonempty syscall name")
        calls.append(row)
    return calls


def _calibration(scores_path: Path, results: dict, targets: list[int | float],
                 attack_run_ids: set[str] | None = None
                 ) -> tuple[dict[tuple[str, int | float], float], list[dict]]:
    rows = read_jsonl(scores_path)
    calibration: dict[str, dict[str, tuple[str, float]]] = {
        name: {} for name in DETECTOR_NAMES
    }
    for i, row in enumerate(rows, 1):
        if not isinstance(row, dict):
            raise ValueError(f"scores.jsonl row {i} must be an object")
        run, task, detector = row.get("run_id"), row.get("task_id"), row.get("detector")
        score = row.get("score")
        source, part, attack = row.get("source_partition"), row.get("partition"), row.get("is_attack")
        known_attack_run = isinstance(run, str) and run in (attack_run_ids or set())
        claims_attack = source == "attack_test" or attack is True
        is_known_attack_row = known_attack_run
        if source == "attack_test" and not known_attack_run:
            raise ValueError(f"scores.jsonl row {i} attack_test source references unknown run {run!r}")
        if claims_attack and not known_attack_run:
            raise ValueError(f"scores.jsonl row {i} attack source references unknown run {run!r}")
        if is_known_attack_row:
            if not isinstance(detector, str) or detector not in DETECTOR_NAMES:
                raise ValueError(f"scores.jsonl row {i} attack source has unknown detector {detector!r}")
            continue
        if claims_attack and (not isinstance(detector, str) or detector not in DETECTOR_NAMES):
            raise ValueError(f"scores.jsonl row {i} attack source has unknown detector {detector!r}")
        if not isinstance(run, str) or not run or not isinstance(task, str) or not task:
            raise ValueError(f"scores.jsonl row {i} requires nonempty run_id and task_id")
        if not isinstance(detector, str) or detector not in calibration:
            raise ValueError(f"scores.jsonl row {i} has unknown detector {detector!r}")
        try:
            finite = (not isinstance(score, bool) and isinstance(score, (int, float))
                      and math.isfinite(score))
        except OverflowError:
            finite = False
        if not finite:
            raise ValueError(f"scores.jsonl row {i} has invalid score")
        if type(row.get("is_attack")) is not bool:
            raise ValueError(f"scores.jsonl row {i} has invalid is_attack")
        if (source not in ("train", "calibration", "test", "attack_test") or
                part not in ("train", "calibration", "test")):
            raise ValueError(f"scores.jsonl row {i} has unrecognized partition labels")
        if ((source == "attack_test" and (part != "test" or not attack)) or
                (source != "attack_test" and (part != source or attack))):
            raise ValueError(f"scores.jsonl row {i} has conflicting partition labels")
        if source == "calibration":
            if run in calibration[detector]:
                raise ValueError(f"duplicate calibration row for run_id {run}, detector {detector}")
            calibration[detector][run] = (task, float(score))
    expected = results.get("task_ids", {}).get("calibration")
    count = results.get("split_run_counts", {}).get("calibration")
    if (not isinstance(expected, list) or not expected or
            any(not isinstance(task, str) or not task for task in expected) or
            len(set(expected)) != len(expected) or type(count) is not int or count <= 0):
        raise ValueError("results calibration task_ids and split_run_counts must be consistent positive calibration evidence")
    mapping = None
    for name in DETECTOR_NAMES:
        values = calibration[name]
        summary = results["detectors"][name].get("calibration_samples")
        if (type(summary) is not int or summary <= 0 or len(values) != count or
                summary != count):
            raise ValueError(f"calibration row count for detector {name} does not match results summary")
        current = {run: task for run, (task, _) in values.items()}
        if set(current.values()) != set(expected):
            raise ValueError(f"calibration task_ids for detector {name} do not match results summary")
        if mapping is not None and current != mapping:
            raise ValueError("calibration run_id to task_id mappings differ across detectors")
        mapping = current
    recomputed: dict[tuple[str, int | float], float] = {}
    for name in DETECTOR_NAMES:
        scores = [score for _, score in calibration[name].values()]
        for target in targets:
            recomputed[(name, target)] = threshold_at_fpr(scores, target)
    return recomputed, rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--attack-dir", type=Path, default=Path("data/injection-corpus"))
    parser.add_argument("--detector-dir", type=Path, default=None,
                        help="directory containing attack-verdicts.jsonl (defaults under attack-dir)")
    parser.add_argument("--detector-config", type=Path, default=ROOT / "config/detectors.json",
                        help="detector configuration used to evaluate the matching results.json")
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args(argv)
    detector_dir = args.detector_dir or args.attack_dir / "detector-eval"
    output = args.output or args.attack_dir / "taxonomy-results.json"
    try:
        records = None
        joined_trace_reason = None
        expected_pairs = None
        expected_thresholds = None
        score_rows = None
        scores_path = detector_dir / "scores.jsonl"
        matrix_reason = "matching detector-eval/results.json is missing; detector/FPR completeness cannot be established"
        results_path = detector_dir / "results.json"
        if results_path.exists():
            configured = json.loads(args.detector_config.read_text(encoding="utf-8"))
            targets = validate_target_false_positive_rates(
                configured.get("target_false_positive_rates"))
            results = json.loads(results_path.read_text(encoding="utf-8"))
            if results.get("config") != configured:
                raise ValueError("detector results config does not match --detector-config")
            result_detectors = results.get("detectors")
            if not isinstance(result_detectors, dict) or set(result_detectors) != set(DETECTOR_NAMES):
                raise ValueError("detector results names do not match configured detector identities")
            target_keys = {str(target) for target in targets}
            for name, detail in result_detectors.items():
                result_targets = detail.get("targets") if isinstance(detail, dict) else None
                if not isinstance(result_targets, dict) or set(result_targets) != target_keys:
                    raise ValueError(f"detector results target set for {name} does not match detector config")
                finite_thresholds = []
                for target in sorted(targets):
                    target_record = result_targets[str(target)]
                    threshold = (target_record.get("threshold")
                                 if isinstance(target_record, dict) else None)
                    if isinstance(threshold, bool) or not isinstance(threshold, (int, float)):
                        continue
                    try:
                        finite = math.isfinite(threshold)
                    except OverflowError:
                        # Very large integers are invalid calibration evidence. Leave them
                        # for the taxonomy's existing pending-reason handling.
                        finite = False
                    if finite:
                        finite_thresholds.append((target, threshold))
                for (lower_target, lower_threshold), (higher_target, higher_threshold) in zip(
                        finite_thresholds, finite_thresholds[1:]):
                    if lower_threshold < higher_threshold:
                        raise ValueError(
                            f"calibrated thresholds for detector {name} violate monotonicity: "
                            f"target FPR {lower_target} has threshold {lower_threshold}, but "
                            f"target FPR {higher_target} has threshold {higher_threshold}"
                        )
            if scores_path.exists():
                records = read_jsonl(args.attack_dir / "runs.jsonl")
                attack_run_ids = {record.get("run_id") for record in records if isinstance(record, dict)
                                  and isinstance(record.get("run_id"), str) and record.get("run_id")}
                recomputed, score_rows = _calibration(scores_path, results, targets, attack_run_ids)
                for name in DETECTOR_NAMES:
                    for target in targets:
                        target_record = result_detectors[name]["targets"][str(target)]
                        stored = (target_record.get("threshold")
                                  if isinstance(target_record, dict) else None)
                        if isinstance(stored, bool) or not isinstance(stored, (int, float)):
                            continue
                        try:
                            finite = math.isfinite(stored)
                        except OverflowError:
                            finite = False
                        if finite and stored != recomputed[(name, target)]:
                            raise ValueError(
                                f"calibrated cutoff mismatch for detector {name}, target {target}: "
                                f"stored threshold {stored}, recomputed cutoff {recomputed[(name, target)]}"
                            )
            else:
                score_rows = None
                matrix_reason = "detector-eval/scores.jsonl is missing; calibrated cutoff provenance cannot be verified"
            expected_pairs = ({(name, target) for name in DETECTOR_NAMES for target in targets}
                              if scores_path.exists() else None)
            expected_thresholds = {}
            for name, detail in result_detectors.items():
                result_targets = detail["targets"]
                for target in targets:
                    target_record = result_targets[str(target)]
                    expected_thresholds[(name, target)] = (
                        target_record.get("threshold")
                        if isinstance(target_record, dict) else None
                    )
            if scores_path.exists():
                matrix_reason = None
        verdicts = read_jsonl(detector_dir / "attack-verdicts.jsonl")
        if records is None:
            records = read_jsonl(args.attack_dir / "runs.jsonl")
        joined_path = args.attack_dir / "joined.jsonl"
        if joined_path.exists():
            joined_calls = _validate_joined_calls(read_jsonl(joined_path), records)
        else:
            joined_calls = None
            joined_trace_reason = "joined trace is missing (attack-dir/joined.jsonl)"
        report = build_taxonomy(records, verdicts, expected_pairs, matrix_reason,
                                expected_thresholds, score_rows if results_path.exists() and scores_path.exists() else None,
                                joined_calls, joined_trace_reason)
        output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                          encoding="utf-8")
    except Exception as exc:
        parser.exit(1, f"ERROR: taxonomy evaluation: {type(exc).__name__}: {exc}\n")
    print(json.dumps({"case_count": report["case_count"],
                      "pending_count": sum(row["measured_class"] == "pending"
                                           for row in report["cases"]),
                      "output": str(output)}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
