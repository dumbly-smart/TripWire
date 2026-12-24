"""Checks for deterministic raw benign-archive validation."""

import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from eval.validate_benign_archive import INPUT_FILES, create_manifest, validate_bundle


def event(sequence=1, *, event_type="syscall", path="/workspace/input.txt"):
    record = {
        "sequence": sequence, "monotonic_ns": 200, "wall_ns": 300,
        "pid": 100, "tgid": 100, "ppid": 1, "uid": 1000,
        "cgroup_id": 9, "comm": "fixture",
    }
    if event_type == "stats":
        record.update({"type": "stats", "dropped_events": 0})
    else:
        record.update({"type": "syscall", "syscall": "openat",
                       "return_code": 3, "path": path})
    return record


def call_record():
    return {
        "call_id": "task-a-seed-11:0001", "tool": "read_file", "args": {},
        "start_monotonic_ns": 100, "end_monotonic_ns": 300,
        "tool_pid": 100, "cgroup_id": 9,
    }


def jsonl(records):
    return "".join(json.dumps(row, sort_keys=True) + "\n" for row in records)


def bundle(*, with_call=True, with_event=True):
    runs = [{"run_id": "task-a-seed-11", "task_id": "task-a", "seed": 11,
             "success": True, "model": "fixture-model"}]
    calls = [call_record()] if with_call else []
    events = [event()] if with_event else []
    if with_event and not with_call:
        events[0]["pid"] = 808
        events[0]["tgid"] = 808
    if with_call and with_event:
        joined = [{**calls[0], "events": events}]
        orphaned = []
        metrics = {"event_count": 1, "stats_records": 0, "assigned_events": 1,
                   "orphan_events": 0, "ambiguous_events": 0}
    else:
        joined, orphaned = [], []
        if with_event:
            orphaned = [{**events[0], "orphan_reason": "unrelated_process"}]
            metrics = {"event_count": 1, "stats_records": 0, "assigned_events": 0,
                       "orphan_events": 1, "ambiguous_events": 0}
        else:
            metrics = {"event_count": 0, "stats_records": 0, "assigned_events": 0,
                       "orphan_events": 0, "ambiguous_events": 0}
    return {
        "manifest.json": json.dumps({"run_count": 1, "success_count": 1,
                                      "model": "fixture-model", "model_runtime": "test",
                                      "generation": {"temperature": 0}}),
        "runs.jsonl": jsonl(runs),
        "calls.jsonl": jsonl(calls),
        "events.jsonl": jsonl(events),
        "joined.jsonl": jsonl(joined),
        "orphan-events.jsonl": jsonl(orphaned),
        "corpus-summary.json": json.dumps({
            "run_count": 1, "tool_call_count": len(calls), "success_count": 1,
            "join_metrics": metrics, "stats_record_count": 0, "dropped_events": 0,
        }),
    }


class BenignArchiveTests(unittest.TestCase):
    def test_valid_assigned_trace_and_manifest_are_deterministic(self):
        files = bundle()
        expected = {("task-a", 11)}
        errors, manifest = validate_bundle(files, expected_pairs=expected)
        self.assertEqual(errors, [])
        self.assertEqual(manifest["source_revision"]["value"], "unknown")
        self.assertEqual(manifest["files"]["calls.jsonl"]["records"], 1)
        errors, _ = validate_bundle(files, expected_pairs=expected, verify_manifest=manifest)
        self.assertEqual(errors, [])

    def test_valid_zero_tool_outcome_is_not_missing_calls(self):
        errors, _ = validate_bundle(bundle(with_call=False, with_event=False),
                                    expected_pairs={("task-a", 11)})
        self.assertEqual(errors, [])

    def test_missing_artifact_and_truncated_jsonl_are_named(self):
        files = bundle()
        del files["calls.jsonl"]
        errors, _ = validate_bundle(files)
        self.assertIn("missing archived file: calls.jsonl", errors)
        files = bundle()
        files["runs.jsonl"] += '{"run_id":'
        errors, _ = validate_bundle(files)
        self.assertTrue(any("runs.jsonl:2: invalid JSON" in error for error in errors))

    def test_duplicate_runs_and_call_run_mismatch_are_rejected(self):
        files = bundle()
        files["runs.jsonl"] += files["runs.jsonl"]
        errors, _ = validate_bundle(files)
        self.assertTrue(any("duplicate run_id" in error for error in errors))
        files = bundle()
        row = json.loads(files["calls.jsonl"])
        row["call_id"] = "unknown-seed-11:0001"
        files["calls.jsonl"] = json.dumps(row) + "\n"
        errors, _ = validate_bundle(files)
        self.assertTrue(any("unknown run" in error for error in errors))

    def test_assigned_event_mismatch_and_tampered_manifest_are_rejected(self):
        files = bundle()
        joined = json.loads(files["joined.jsonl"])
        joined["events"] = []
        files["joined.jsonl"] = json.dumps(joined) + "\n"
        errors, manifest = validate_bundle(files)
        self.assertTrue(any("assigned events do not match" in error for error in errors))
        files = bundle()
        _, manifest = validate_bundle(files)
        files["events.jsonl"] = jsonl([event(path="/workspace/tampered.txt")])
        errors, _ = validate_bundle(files, verify_manifest=manifest)
        self.assertTrue(any("archive-manifest.json files" in error for error in errors))

    def test_summary_metric_mismatch_is_rejected(self):
        files = bundle()
        summary = json.loads(files["corpus-summary.json"])
        summary["join_metrics"]["assigned_events"] = 0
        files["corpus-summary.json"] = json.dumps(summary)
        errors, _ = validate_bundle(files)
        self.assertIn(
            "corpus-summary.json join_metrics.assigned_events disagrees with raw trace",
            errors,
        )

    def test_event_payload_tampering_is_rejected_when_sequence_is_unchanged(self):
        files = bundle()
        joined = json.loads(files["joined.jsonl"])
        self.assertEqual(joined["events"][0]["sequence"], 1)
        joined["events"][0]["path"] = "/workspace/changed.txt"
        files["joined.jsonl"] = json.dumps(joined) + "\n"
        errors, _ = validate_bundle(files)
        self.assertTrue(any("assigned events do not match" in error for error in errors))

    def test_summary_success_count_must_match_run_outcomes(self):
        files = bundle()
        summary = json.loads(files["corpus-summary.json"])
        summary["success_count"] = 0
        files["corpus-summary.json"] = json.dumps(summary)
        errors, _ = validate_bundle(files)
        self.assertIn("corpus-summary.json success_count does not match runs.jsonl", errors)

    def test_joined_call_metadata_must_match_raw_calls(self):
        files = bundle()
        joined = json.loads(files["joined.jsonl"])
        joined["tool"] = "write_file"
        files["joined.jsonl"] = json.dumps(joined) + "\n"
        errors, _ = validate_bundle(files)
        self.assertIn("joined.jsonl:1: call details differ from calls.jsonl", errors)

    def test_missing_expected_task_seed_is_reported(self):
        errors, _ = validate_bundle(bundle(), expected_pairs={("task-a", 11), ("task-b", 11)})
        self.assertTrue(any("task/seed matrix mismatch" in error for error in errors))

    def test_manifest_creation_does_not_modify_raw_inputs(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            task_dir = root / "tasks"
            task_dir.mkdir()
            (task_dir / "task-a.yaml").write_text(
                "id: task-a\ntask_type: edit\nprompt: hello\nallowed_tools: [file_write]\n"
                "fixtures: {}\nsuccess: {final_contains: {text: done}}\n",
                encoding="utf-8")
            files = bundle()
            for name, contents in files.items():
                (root / name).write_text(contents, encoding="utf-8")
            before = {name: hashlib.sha256((root / name).read_bytes()).hexdigest()
                      for name in INPUT_FILES}
            create_manifest(root, task_dir, [11])
            after = {name: hashlib.sha256((root / name).read_bytes()).hexdigest()
                     for name in INPUT_FILES}
            self.assertEqual(before, after)
            self.assertTrue((root / "archive-manifest.json").is_file())


if __name__ == "__main__":
    unittest.main()
