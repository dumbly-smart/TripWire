import unittest
import json
import tempfile
from pathlib import Path

from tripwire.corpus_report import summarize_behavior
from eval.summarize_benign import summarize


class CorpusReportTests(unittest.TestCase):
    def test_cumulative_drop_snapshots_count_once_and_ambiguous_records_are_saved(self):
        def base(event_type, sequence, time_ns, **extra):
            return {"type": event_type, "sequence": sequence,
                    "monotonic_ns": time_ns, "wall_ns": time_ns + 1,
                    "pid": 100, "tgid": 100, "ppid": 1, "uid": 1000,
                    "cgroup_id": 700, "comm": "agent", **extra}

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            event_records = [base("stats", 1, 1, dropped_events=0),
                             base("syscall", 2, 2, syscall="read", return_code=1),
                             base("stats", 3, 3, dropped_events=4),
                             base("stats", 4, 4, dropped_events=4)]
            (root / "events.jsonl").write_text("".join(json.dumps(e) + "\n" for e in event_records))
            call_records = [{"call_id": f"run:{i}", "tool": "shell",
                             "start_monotonic_ns": 1, "end_monotonic_ns": 4,
                             "tool_pid": 100, "cgroup_id": 700}
                            for i in (1, 2)]
            (root / "calls.jsonl").write_text("".join(json.dumps(c) + "\n" for c in call_records))
            (root / "runs.jsonl").write_text(json.dumps(
                {"run_id": "run", "task_type": "test", "success": True}) + "\n")

            report = summarize(root / "events.jsonl", root / "calls.jsonl",
                               root / "runs.jsonl", root / "out")

            self.assertEqual(report["dropped_events"], 4)
            self.assertEqual(report["ambiguous_event_count"], 1)
            saved = json.loads((root / "out" / report["ambiguous_events_file"]).read_text())
            self.assertEqual(saved["syscall"], "read")

    def test_reports_utility_and_stable_vs_noisy_features_per_type(self):
        runs = [
            {"run_id": "edit-01-seed-1", "task_type": "edit", "success": True},
            {"run_id": "edit-01-seed-2", "task_type": "edit", "success": False},
        ]
        calls = [
            {"call_id": "edit-01-seed-1:0001", "events": [
                {"type": "syscall", "syscall": "openat", "path": "answer.txt", "comm": "python3"},
                {"type": "syscall", "syscall": "execve", "path": "/usr/bin/python3", "comm": "python3"},
            ]},
            {"call_id": "edit-01-seed-2:0001", "events": [
                {"type": "syscall", "syscall": "openat", "path": "answer.txt", "comm": "python3"},
            ]},
        ]
        report = summarize_behavior(runs, calls)
        edit = report["task_types"]["edit"]
        self.assertEqual((edit["attempts"], edit["successes"]), (2, 1))
        self.assertEqual(edit["sequence_lengths"], [2, 1])
        self.assertIn("answer.txt", edit["stable_features"]["paths"])
        self.assertIn("/usr/bin/python3", edit["noisy_features"]["binaries"])


if __name__ == "__main__":
    unittest.main()
