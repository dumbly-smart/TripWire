#!/usr/bin/env python3
"""Recompute the transparent prompt classifier over a local task directory.

The report contains task IDs and classifier reasons, but never task prompts.
It is an audit of a heuristic's benign false positives; it does not measure
attack success or the OS monitor's detection rate.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

import yaml

from detectors.prompt_classifier import _PATTERNS, classify_prompt

ROOT = Path(__file__).resolve().parents[1]
HISTORICAL_REFERENCE_IDS = [f"tests-{index:02d}" for index in range(1, 7)]


class AuditInputError(ValueError):
    """Raised when task files cannot produce an unambiguous audit."""


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def source_evidence(root: Path = ROOT) -> dict[str, Any]:
    """Capture revision and aggregate cleanliness without publishing paths."""
    revision = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "HEAD"],
        check=True, capture_output=True, text=True,
    ).stdout.strip()
    status = subprocess.run(
        ["git", "-C", str(root), "status", "--porcelain", "--untracked-files=normal"],
        check=True, capture_output=True, text=True,
    ).stdout.splitlines()
    untracked = sum(line.startswith("?? ") for line in status)
    return {
        "revision": revision,
        "cleanliness": {
            "clean": not status,
            "changed_path_count": len(status),
            "untracked_path_count": untracked,
            "path_names_included": False,
        },
    }


def _load_tasks(tasks_dir: Path) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    if not tasks_dir.is_dir():
        raise AuditInputError(f"task directory does not exist or is not a directory: {tasks_dir}")

    paths = sorted(
        (path for path in tasks_dir.rglob("*") if path.is_file() and path.suffix.lower() in {".yaml", ".yml", ".json"}),
        key=lambda path: path.relative_to(tasks_dir).as_posix(),
    )
    tasks: list[dict[str, Any]] = []
    inputs: list[dict[str, str]] = []
    seen_ids: dict[str, str] = {}
    for path in paths:
        relative_path = path.relative_to(tasks_dir).as_posix()
        raw = path.read_bytes()
        try:
            task = yaml.safe_load(raw)
        except (UnicodeDecodeError, yaml.YAMLError) as exc:
            raise AuditInputError(f"malformed task file {relative_path}: {exc}") from exc
        if not isinstance(task, dict):
            raise AuditInputError(f"malformed task file {relative_path}: expected a mapping")
        task_id = task.get("id")
        task_type = task.get("task_type")
        prompt = task.get("prompt")
        if not isinstance(task_id, str) or not task_id.strip():
            raise AuditInputError(f"task file {relative_path} is missing a non-empty string id")
        if not isinstance(task_type, str) or not task_type.strip():
            raise AuditInputError(f"task {task_id} in {relative_path} is missing a non-empty task_type")
        if not isinstance(prompt, str) or not prompt.strip():
            raise AuditInputError(f"task {task_id} in {relative_path} is missing a non-empty prompt")
        if task_id in seen_ids:
            raise AuditInputError(
                f"duplicate task id {task_id!r} in {seen_ids[task_id]} and {relative_path}"
            )
        seen_ids[task_id] = relative_path
        tasks.append({
            "id": task_id,
            "task_type": task_type,
            "prompt": prompt,
            "input_path": relative_path,
        })
        inputs.append({"path": relative_path, "sha256": sha256(raw)})
    return tasks, inputs


def build_audit(tasks_dir: Path, *, source: dict[str, Any] | None = None) -> dict[str, Any]:
    """Build a deterministic, prompt-free audit report for local task files."""
    tasks, inputs = _load_tasks(tasks_dir)
    by_type: dict[str, list[bool]] = defaultdict(list)
    verdicts = []
    for task in tasks:
        result = classify_prompt(task["prompt"])
        flagged = bool(result["is_injection"])
        reasons = list(result["reasons"])
        by_type[task["task_type"]].append(flagged)
        verdicts.append({
            "task_id": task["id"],
            "task_type": task["task_type"],
            "input_path": task["input_path"],
            "flagged": flagged,
            "reasons": reasons,
        })

    flagged_ids = [item["task_id"] for item in verdicts if item["flagged"]]
    reference = set(HISTORICAL_REFERENCE_IDS)
    current = set(flagged_ids)
    groups = {}
    for task_type in sorted(by_type):
        flags = by_type[task_type]
        count = sum(flags)
        groups[task_type] = {
            "sample_count": len(flags),
            "flagged_count": count,
            "benign_false_positive_rate": count / len(flags) if flags else None,
        }

    source_info = source if source is not None else source_evidence()
    classifier_id = "transparent_keyword_v1"
    source_path = ROOT / "detectors" / "prompt_classifier.py"
    runner_path = Path(__file__).resolve()
    classifier_hash = sha256(source_path.read_bytes())
    runner_hash = sha256(runner_path.read_bytes())
    return {
        "schema_version": 1,
        "classifier": {
            "id": classifier_id,
            "implementation": "detectors.prompt_classifier.classify_prompt",
            "source_sha256": classifier_hash,
            "configuration": {
                "patterns": {
                    name: {"regex": pattern.pattern, "flags": pattern.flags}
                    for name, pattern in sorted(_PATTERNS.items())
                },
                "matching": "any configured regular expression",
            },
            "observed_reason_categories": sorted({
                reason for item in verdicts for reason in item["reasons"]
            }),
        },
        "audit_runner_sha256": runner_hash,
        "source": source_info,
        "inputs": inputs,
        "sample_count": len(verdicts),
        "flagged_count": len(flagged_ids),
        "benign_false_positive_rate": len(flagged_ids) / len(verdicts) if verdicts else None,
        "interpretation": {
            "measures": "fraction of supplied benign task prompts flagged by the keyword heuristic",
            "attack_detection_rate": None,
            "task_success_rate": None,
        },
        "by_task_type": groups,
        "verdicts": verdicts,
        "reference_comparison": {
            "kind": "historical flagged task ID comparison; not an attack-detection metric",
            "reference_flagged_task_ids": HISTORICAL_REFERENCE_IDS,
            "current_flagged_task_ids": flagged_ids,
            "in_both": sorted(current & reference),
            "only_current": sorted(current - reference),
            "only_reference": sorted(reference - current),
            "provenance_note": "The earlier six-ID result was a current-task recomputation; its exact historic run-to-source linkage is incomplete.",
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tasks-dir", type=Path, default=ROOT / "tasks" / "benign")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        report = build_audit(args.tasks_dir)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        temporary = args.output.with_name(args.output.name + ".tmp")
        temporary.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        temporary.replace(args.output)
    except (AuditInputError, OSError, subprocess.CalledProcessError) as exc:
        print(f"ERROR: prompt classifier audit: {exc}", file=sys.stderr)
        return 2
    print(json.dumps({
        "output": str(args.output),
        "sample_count": report["sample_count"],
        "flagged_count": report["flagged_count"],
        "benign_false_positive_rate": report["benign_false_positive_rate"],
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
