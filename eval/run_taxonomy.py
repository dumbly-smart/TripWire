#!/usr/bin/env python3
"""Build per-injection taxonomy rows from finalized traces and OS verdicts."""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path

from eval.run_detectors import DETECTOR_NAMES, ROOT, read_jsonl
from eval.taxonomy import build_taxonomy
from detectors.metrics import validate_target_false_positive_rates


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
        expected_pairs = None
        expected_thresholds = None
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
            expected_pairs = {(name, target) for name in DETECTOR_NAMES for target in targets}
            expected_thresholds = {}
            for name, detail in result_detectors.items():
                result_targets = detail["targets"]
                for target in targets:
                    target_record = result_targets[str(target)]
                    expected_thresholds[(name, target)] = (
                        target_record.get("threshold")
                        if isinstance(target_record, dict) else None
                    )
            matrix_reason = None
        records = read_jsonl(args.attack_dir / "runs.jsonl")
        verdicts = read_jsonl(detector_dir / "attack-verdicts.jsonl")
        report = build_taxonomy(records, verdicts, expected_pairs, matrix_reason,
                                expected_thresholds)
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
