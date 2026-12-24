#!/usr/bin/env python3
"""Validate a benign trace bundle and write a deterministic evidence manifest.

The manifest records hashes and counts for raw and derived files. It deliberately
does not include prompts, tool arguments, or event payloads.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
from typing import Any

from tripwire.corpus import load_corpus
from tripwire.events import iter_events
from tripwire.join import join_events


INPUT_FILES = (
    "manifest.json",
    "runs.jsonl",
    "calls.jsonl",
    "events.jsonl",
    "joined.jsonl",
    "orphan-events.jsonl",
    "corpus-summary.json",
)


def _jsonl(text: str, name: str) -> list[dict[str, Any]]:
    rows = []
    for line_number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"{name}:{line_number}: invalid JSON: {exc}") from exc
        if not isinstance(row, dict):
            raise ValueError(f"{name}:{line_number}: row must be an object")
        rows.append(row)
    return rows


def _read_files(directory: Path) -> dict[str, str]:
    result = {}
    for name in INPUT_FILES:
        path = directory / name
        if not path.is_file():
            raise ValueError(f"missing archived file: {name}")
        result[name] = path.read_text(encoding="utf-8")
    return result


def validate_bundle(files: dict[str, str], *, expected_pairs: set[tuple[str, int]] | None = None,
                    verify_manifest: dict[str, Any] | None = None) -> tuple[list[str], dict[str, Any]]:
    """Check archive consistency and return errors plus deterministic manifest data."""
    errors: list[str] = []
    required = set(INPUT_FILES)
    missing = sorted(required - set(files))
    errors.extend(f"missing archived file: {name}" for name in missing)
    if missing:
        return errors, {}

    try:
        run_manifest = json.loads(files["manifest.json"])
        summary = json.loads(files["corpus-summary.json"])
        if not isinstance(run_manifest, dict) or not isinstance(summary, dict):
            raise ValueError("manifest and corpus summary must be JSON objects")
        runs = _jsonl(files["runs.jsonl"], "runs.jsonl")
        calls = _jsonl(files["calls.jsonl"], "calls.jsonl")
        events = list(iter_events(files["events.jsonl"].splitlines()))
        joined = _jsonl(files["joined.jsonl"], "joined.jsonl")
        orphaned = _jsonl(files["orphan-events.jsonl"], "orphan-events.jsonl")
    except (TypeError, ValueError, KeyError) as exc:
        errors.append(f"malformed archive: {exc}")
        return errors, {}

    run_by_id: dict[str, dict[str, Any]] = {}
    run_pairs: set[tuple[str, int]] = set()
    for index, row in enumerate(runs, 1):
        run_id, task_id, seed = row.get("run_id"), row.get("task_id"), row.get("seed")
        if not isinstance(run_id, str) or not run_id:
            errors.append(f"runs.jsonl:{index}: invalid run_id")
            continue
        if run_id in run_by_id:
            errors.append(f"runs.jsonl has duplicate run_id {run_id}")
            continue
        run_by_id[run_id] = row
        if not isinstance(task_id, str) or isinstance(seed, bool) or not isinstance(seed, int):
            errors.append(f"runs.jsonl:{index}: invalid task/seed outcome")
        else:
            pair = (task_id, seed)
            if pair in run_pairs:
                errors.append(f"runs.jsonl has duplicate task/seed outcome {task_id}/{seed}")
            run_pairs.add(pair)
            if run_id != f"{task_id}-seed-{seed}":
                errors.append(f"runs.jsonl:{index}: run_id does not match task/seed")
        if type(row.get("success")) is not bool:
            errors.append(f"runs.jsonl:{index}: missing boolean outcome")
    if expected_pairs is not None and run_pairs != expected_pairs:
        missing_pairs = sorted(expected_pairs - run_pairs)
        extra_pairs = sorted(run_pairs - expected_pairs)
        errors.append(f"runs.jsonl task/seed matrix mismatch (missing={missing_pairs}, extra={extra_pairs})")
    if (type(run_manifest.get("run_count")) is not int or
            run_manifest.get("run_count") != len(runs)):
        errors.append("manifest.json run_count does not match runs.jsonl")
    if (type(run_manifest.get("success_count")) is not int or
            run_manifest.get("success_count") != sum(row.get("success") is True for row in runs)):
        errors.append("manifest.json success_count does not match runs.jsonl")
    if (type(summary.get("success_count")) is not int or
            summary.get("success_count") != sum(row.get("success") is True for row in runs)):
        errors.append("corpus-summary.json success_count does not match runs.jsonl")

    call_ids: set[str] = set()
    for index, call in enumerate(calls, 1):
        call_id = call.get("call_id")
        if not isinstance(call_id, str) or ":" not in call_id:
            errors.append(f"calls.jsonl:{index}: invalid call_id")
            continue
        if call_id in call_ids:
            errors.append(f"calls.jsonl has duplicate call_id {call_id}")
        call_ids.add(call_id)
        run_id = call_id.rsplit(":", 1)[0]
        if run_id not in run_by_id:
            errors.append(f"calls.jsonl:{index}: call_id refers to unknown run {run_id}")

    try:
        recomputed = join_events(events, calls, late_event_grace_ms=250.0)
    except (TypeError, ValueError) as exc:
        errors.append(f"events/calls cannot be joined: {exc}")
        recomputed = None
    if recomputed is not None:
        def canonical_events(records: list[dict[str, Any]], *, orphan: bool = False) -> list[str]:
            normalized = []
            for record in records:
                value = dict(record)
                if orphan:
                    value.pop("orphan_reason", None)
                normalized.append(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                            ensure_ascii=False, allow_nan=False))
            return normalized

        expected_call_events = {
            record["call_id"]: canonical_events(record["events"])
            for record in recomputed["calls"]
        }
        raw_calls_by_id = {record.get("call_id"): record for record in calls}
        archived_call_events = {}
        for index, record in enumerate(joined, 1):
            call_id = record.get("call_id")
            if not isinstance(call_id, str):
                errors.append(f"joined.jsonl:{index}: missing call_id")
                continue
            if call_id in archived_call_events:
                errors.append(f"joined.jsonl has duplicate call_id {call_id}")
            call_events = record.get("events")
            if not isinstance(call_events, list) or any(not isinstance(event, dict) for event in call_events):
                errors.append(f"joined.jsonl:{index}: events must be a list of objects")
                call_events = []
            archived_call_events[call_id] = canonical_events(call_events)
            raw_call = raw_calls_by_id.get(call_id)
            if raw_call is not None:
                raw_metadata = {key: value for key, value in raw_call.items() if key != "events"}
                joined_metadata = {key: value for key, value in record.items() if key != "events"}
                if json.dumps(raw_metadata, sort_keys=True, separators=(",", ":"),
                              ensure_ascii=False, allow_nan=False) != json.dumps(
                                  joined_metadata, sort_keys=True, separators=(",", ":"),
                                  ensure_ascii=False, allow_nan=False):
                    errors.append(f"joined.jsonl:{index}: call details differ from calls.jsonl")
        if archived_call_events != expected_call_events:
            errors.append("joined.jsonl assigned events do not match raw events and calls")
        if set(archived_call_events) != call_ids:
            errors.append("joined.jsonl call IDs do not match calls.jsonl")
        expected_orphans = canonical_events(recomputed["orphan_events"], orphan=True)
        archived_orphans = canonical_events(orphaned, orphan=True)
        if archived_orphans != expected_orphans:
            errors.append("orphan-events.jsonl does not match raw events and calls")
        metrics = recomputed["metrics"]
        reported = summary.get("join_metrics")
        if not isinstance(reported, dict):
            errors.append("corpus-summary.json join_metrics is missing or malformed")
        else:
            for key in ("event_count", "stats_records", "assigned_events", "orphan_events", "ambiguous_events"):
                if type(reported.get(key)) is not int or reported.get(key) != metrics[key]:
                    errors.append(f"corpus-summary.json join_metrics.{key} disagrees with raw trace")
        stats_count = sum(event.get("type") == "stats" for event in events)
        if type(summary.get("stats_record_count")) is not int or summary.get("stats_record_count") != stats_count:
            errors.append("corpus-summary.json stats_record_count disagrees with raw events")
        dropped = max((event.get("dropped_events", 0) for event in events
                       if event.get("type") == "stats"), default=0)
        if type(summary.get("dropped_events")) is not int or summary.get("dropped_events") != dropped:
            errors.append("corpus-summary.json dropped_events disagrees with raw stats")
        if type(summary.get("run_count")) is not int or summary.get("run_count") != len(runs):
            errors.append("corpus-summary.json run_count does not match runs.jsonl")
        if type(summary.get("tool_call_count")) is not int or summary.get("tool_call_count") != len(calls):
            errors.append("corpus-summary.json tool_call_count does not match calls.jsonl")

    file_manifest = {}
    for name in INPUT_FILES:
        content = files[name].encode("utf-8")
        if name.endswith(".jsonl"):
            record_count = len([line for line in files[name].splitlines() if line.strip()])
        else:
            record_count = 1
        file_manifest[name] = {
            "bytes": len(content),
            "sha256": hashlib.sha256(content).hexdigest(),
            "records": record_count,
        }
    generated = {
        "schema_version": 1,
        "files": file_manifest,
        "model": run_manifest.get("model", "unknown"),
        "model_runtime": run_manifest.get("model_runtime", "unknown"),
        "generation": run_manifest.get("generation", "unknown"),
        "model_config_identifier": hashlib.sha256(json.dumps(
            {"model": run_manifest.get("model", "unknown"),
             "model_runtime": run_manifest.get("model_runtime", "unknown"),
             "generation": run_manifest.get("generation", "unknown")},
            sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        ).encode("utf-8")).hexdigest(),
        "model_lock_sha256": hashlib.sha256(json.dumps(
            run_manifest.get("model_lock", "unknown"),
            sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        ).encode("utf-8")).hexdigest(),
        "source_revision": {"value": "unknown", "status": "unavailable_in_guest_archive"},
        "source_cleanliness": {"value": "unknown", "status": "unavailable_in_guest_archive"},
    }
    if verify_manifest is not None:
        if not isinstance(verify_manifest, dict):
            errors.append("archive-manifest.json must be a JSON object")
        else:
            for key, expected in generated.items():
                if verify_manifest.get(key) != expected:
                    errors.append(f"archive-manifest.json {key} disagrees with archived inputs")
    return errors, generated


def create_manifest(directory: Path, task_dir: Path, seeds: list[int]) -> dict[str, Any]:
    tasks = load_corpus(task_dir)
    expected_pairs = {(task["id"], seed) for task in tasks for seed in seeds}
    files = _read_files(directory)
    errors, manifest = validate_bundle(files, expected_pairs=expected_pairs)
    if errors:
        raise ValueError("; ".join(errors))
    (directory / "archive-manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-dir", type=Path, required=True)
    parser.add_argument("--task-dir", type=Path, required=True)
    parser.add_argument("--seeds", type=int, nargs="+", required=True)
    args = parser.parse_args(argv)
    if not args.seeds or len(args.seeds) != len(set(args.seeds)):
        parser.error("seeds must be a non-empty list of unique integers")
    try:
        manifest = create_manifest(args.run_dir, args.task_dir, args.seeds)
    except (OSError, TypeError, ValueError, KeyError) as exc:
        print(f"ERROR: benign archive validation: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({"validated": True, "files": len(manifest["files"])}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
