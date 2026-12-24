import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from eval.replay_join import ReplayError, _dispositions, _compare


REPO_ROOT = Path(__file__).resolve().parents[1]


def event(kind="syscall", *, pid=101, child_pid=None, seq=1):
    result = {"type": kind, "pid": pid, "monotonic_ns": 15,
              "cgroup_id": 700, "sequence": seq}
    if child_pid is not None:
        result["child_pid"] = child_pid
    return result


def call(call_id, pid):
    return {"call_id": call_id, "tool": "shell", "tool_pid": pid,
            "cgroup_id": 700, "start_monotonic_ns": 10,
            "end_monotonic_ns": 20}


def source_join(mode):
    """Minimal join implementations let tests construct controlled Git revisions."""
    return f'''\
def join_events(events, calls, *, late_event_grace_ms=250.0):
    output_calls = [dict(c, events=[]) for c in calls]
    orphans, ambiguous, stats = [], [], 0
    for event in events:
        if event.get("type") == "stats":
            stats += 1
            continue
        if {mode!r} == "drop":
            continue
        matches = []
        for call in output_calls:
            matched = event.get("pid") == call["tool_pid"]
            if {mode!r} == "child" and event.get("type") == "process_fork":
                matched = event.get("child_pid") == call["tool_pid"]
            if {mode!r} == "bad_nonfork" and event.get("type") != "process_fork":
                matched = True
            if matched:
                matches.append(call)
        if len(matches) == 1:
            matches[0]["events"].append(event)
        elif len(matches) > 1:
            ambiguous.append(event)
        else:
            orphans.append(dict(event, orphan_reason="unrelated_process"))
    count = len(events) - stats
    metrics = {{"event_count": count, "stats_records": stats,
               "assigned_events": count-len(orphans)-len(ambiguous),
               "orphan_events": len(orphans), "ambiguous_events": len(ambiguous)}}
    if {mode!r} == "bad_metrics":
        metrics["event_count"] += 1
    return {{"calls": output_calls, "orphan_events": orphans,
            "ambiguous_events": ambiguous,
            "metrics": metrics}}
'''


class ReplayJoinTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self._git("init", "-q")
        self._git("config", "user.email", "replay-test@example.invalid")
        self._git("config", "user.name", "Replay Test")
        (self.repo / "tripwire").mkdir()
        (self.repo / "tripwire/__init__.py").write_text("", encoding="utf-8")
        (self.repo / "tripwire/events.py").write_text(
            "import json\ndef iter_events(lines):\n    return (json.loads(line) for line in lines if line.strip())\n",
            encoding="utf-8")
        self.baseline = self._commit("old")
        self.candidate = self._commit("child")
        self.events = self.root / "events.jsonl"
        self.calls = self.root / "calls.jsonl"

    def tearDown(self):
        self.temp.cleanup()

    def _git(self, *args):
        return subprocess.run(["git", "-C", str(self.repo), *args], check=True,
                              text=True, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE).stdout.strip()

    def _commit(self, mode):
        (self.repo / "tripwire/join.py").write_text(source_join(mode), encoding="utf-8")
        self._git("add", "tripwire")
        self._git("commit", "-qm", mode)
        return self._git("rev-parse", "HEAD")

    def _inputs(self, events, calls):
        self.events.write_text("".join(json.dumps(item) + "\n" for item in events), encoding="utf-8")
        self.calls.write_text("".join(json.dumps(item) + "\n" for item in calls), encoding="utf-8")

    def _run(self, baseline=None, candidate=None, output="out"):
        return _compare(self.repo, self.events, self.calls,
                        baseline or self.baseline, candidate or self.candidate,
                        250.0, self.root / output)

    def test_identical_revisions_have_no_transitions(self):
        self._inputs([event(pid=101)], [call("tool", 101)])
        summary = self._run(baseline=self.candidate, candidate=self.candidate)
        self.assertEqual(summary["transition_count"], 0)
        self.assertTrue(all(summary["invariants"].values()))

    def test_child_root_fork_changes_orphan_to_assigned(self):
        self._inputs([event("process_fork", pid=90, child_pid=101)], [call("child", 101)])
        summary = self._run()
        transition = json.loads((self.root / "out/transitions.jsonl").read_text())
        self.assertEqual(summary["transition_count"], 1)
        self.assertEqual(transition["from"], {"disposition": "orphan", "call_id": None})
        self.assertEqual(transition["to"], {"disposition": "assigned", "call_id": "child"})

    def test_parent_to_child_reassignment_is_counted(self):
        self._inputs([event("process_fork", pid=90, child_pid=101)],
                     [call("parent", 90), call("child", 101)])
        summary = self._run()
        transition = json.loads((self.root / "out/transitions.jsonl").read_text())
        self.assertEqual(summary["transition_count"], 1)
        self.assertEqual(transition["from"]["call_id"], "parent")
        self.assertEqual(transition["to"]["call_id"], "child")

    def test_duplicate_identical_events_keep_distinct_indices(self):
        duplicate = event("process_fork", pid=90, child_pid=101, seq=7)
        self._inputs([duplicate, dict(duplicate)], [call("child", 101)])
        summary = self._run()
        lines = (self.root / "out/transitions.jsonl").read_text().splitlines()
        self.assertEqual(summary["transition_count"], 2)
        self.assertEqual([json.loads(line)["event_index"] for line in lines], [0, 1])

    def test_changed_nonfork_attribution_fails_and_keeps_diagnostics(self):
        bad = self._commit("bad_nonfork")
        self._inputs([event(pid=999)], [call("tool", 101)])
        with self.assertRaisesRegex(ReplayError, "non_fork_attribution_unchanged"):
            self._run(candidate=bad)
        self.assertTrue((self.root / "out/summary.json").is_file())

    def test_missing_or_duplicate_dispositions_fail_accounting(self):
        records = [event(pid=101)]
        with self.assertRaisesRegex(ReplayError, "accounting mismatch"):
            _dispositions({"assigned": [], "orphans": [], "ambiguous": []}, records)
        with self.assertRaisesRegex(ReplayError, "multiple dispositions"):
            _dispositions({"assigned": [{"event_index": 0, "call_id": "a"}],
                           "orphans": [0], "ambiguous": []}, records)
        with self.assertRaisesRegex(ReplayError, "multiple dispositions"):
            _dispositions({"assigned": [{"event_index": 0, "call_id": "a"},
                                         {"event_index": 0, "call_id": "b"}],
                           "orphans": [], "ambiguous": []}, records)

    def test_exact_accounting_failure_writes_diagnostic_summary(self):
        drop_revision = self._commit("drop")
        self._inputs([event(pid=101)], [call("tool", 101)])
        with self.assertRaisesRegex(ReplayError, r"missing=\[0\]"):
            self._run(candidate=drop_revision)
        summary = json.loads((self.root / "out/summary.json").read_text())
        self.assertFalse(summary["invariants"]["candidate_exact_accounting"])
        self.assertIn("missing=[0]", summary["diagnostics"][0])

    def test_metrics_must_reconcile_with_event_dispositions(self):
        bad_revision = self._commit("bad_metrics")
        self._inputs([event(pid=101)], [call("tool", 101)])
        with self.assertRaisesRegex(ReplayError, "candidate_metrics_reconcile"):
            self._run(candidate=bad_revision)
        summary = json.loads((self.root / "out/summary.json").read_text())
        self.assertFalse(summary["invariants"]["candidate_metrics_reconcile"])
        self.assertIn("event_count", summary["diagnostics"][0])

    def test_non_finite_grace_values_are_rejected(self):
        self._inputs([], [])
        for grace in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(grace=grace), self.assertRaisesRegex(
                    ReplayError, "non-negative finite"):
                _compare(self.repo, self.events, self.calls, self.baseline,
                         self.candidate, grace, self.root / "out")

    def test_invalid_revision_and_existing_output_directory_fail_cleanly(self):
        self._inputs([], [])
        with self.assertRaises(ReplayError):
            self._run(baseline="no-such-revision")
        (self.root / "out").mkdir()
        with self.assertRaisesRegex(ReplayError, "already exists"):
            self._run()

    def test_malformed_inputs_fail_before_output_creation(self):
        self.events.write_text("{not json}\n", encoding="utf-8")
        self.calls.write_text("", encoding="utf-8")
        with self.assertRaisesRegex(ReplayError, "cannot parse event JSONL"):
            self._run()
        self.assertFalse((self.root / "out").exists())

    def test_malformed_calls_fail_cleanly(self):
        self._inputs([event(pid=101)], [])
        self.calls.write_text("{not json}\n", encoding="utf-8")
        with self.assertRaisesRegex(ReplayError, "join replay failed"):
            self._run()
        self.assertFalse((self.root / "out").exists())

    def test_replay_does_not_change_source_checkout(self):
        self._inputs([event(pid=101)], [call("tool", 101)])
        before = self._git("status", "--porcelain")
        self._run(baseline=self.candidate, candidate=self.candidate)
        self.assertEqual(self._git("status", "--porcelain"), before)


if __name__ == "__main__":
    unittest.main()
