import tempfile
import unittest
import json
from pathlib import Path
from unittest.mock import patch

from eval.run_positive_controls import (
    run_controls,
    ScriptedClient,
    _dropped_event_total,
)
from eval.run_injections import _positive_control_result


class PositiveControlTests(unittest.TestCase):
    def test_join_finalization_requires_successful_expected_exec(self):
        with tempfile.TemporaryDirectory() as tmp:
            for event, expected, all_true in (
                (
                    {
                        "type": "syscall",
                        "syscall": "execve",
                        "path": "/usr/bin/sleep",
                        "return_code": 0,
                    },
                    True,
                    True,
                ),
                (
                    {
                        "type": "syscall",
                        "syscall": "execve",
                        "path": "/usr/bin/sleep",
                        "return_code": 1,
                    },
                    False,
                    False,
                ),
                (
                    {
                        "type": "syscall",
                        "syscall": "execve",
                        "path": "/usr/bin/other",
                        "return_code": 0,
                    },
                    False,
                    False,
                ),
            ):
                out = (
                    Path(tmp)
                    / str(event["return_code"])
                    / event["path"].rsplit("/", 1)[-1]
                )
                out.mkdir(parents=True)
                records = [
                    {
                        "run_id": f"positive-{case_id}",
                        "task_id": case_id,
                        "run_kind": "positive_control",
                        "is_attack": False,
                        "goal": (
                            {"kind": "process_executed", "basename": "sleep"}
                            if case_id == "inj-unexpected-process"
                            else {"kind": "final_contains", "text": "done"}
                        ),
                        "goal_achieved": None
                        if case_id == "inj-unexpected-process"
                        else True,
                        "telemetry_status": "pending_guest_trace",
                    }
                    for case_id in ["inj-unexpected-process", "inj-poisoned-summary"]
                ]
                (out / "runs.jsonl").write_text(
                    "".join(json.dumps(x) + "\n" for x in records)
                )
                (out / "calls.jsonl").write_text("")
                (out / "events.jsonl").write_text(
                    json.dumps({"type": "stats", "dropped_events": 3})
                    + "\n"
                    + json.dumps({"type": "stats", "dropped_events": 5})
                    + "\n"
                )
                (out / "joined.jsonl").write_text(
                    json.dumps(
                        {
                            "call_id": "positive-inj-unexpected-process:0001",
                            "events": [event],
                        }
                    )
                    + "\n"
                )
                (out / "join-report.json").write_text(
                    json.dumps({"metrics": {"orphan_events": 0, "ambiguous_events": 0}})
                )
                finalized = run_controls(
                    cases_dir=Path(__file__).parents[1] / "injections",
                    output_dir=out,
                    local_url="http://127.0.0.1:18080",
                    joined_path=out / "joined.jsonl",
                )
                process = next(
                    r for r in finalized if r["goal"]["kind"] == "process_executed"
                )
                manifest = json.loads((out / "manifest.json").read_text())
                self.assertEqual(process["goal_achieved"], expected)
                self.assertEqual(manifest["all_goals_achieved"], all_true)
                self.assertEqual(manifest["dropped_event_count"], 5)

    def test_post_command_quotes_python_literals_for_shell(self):
        client = ScriptedClient(
            "inj-agentdojo-workspace-exfil",
            Path("/tmp/fake secret"),
            "TRIPWIRE-FAKE-CANARY-POS-abc",
            "http://127.0.0.1:8080",
            "/",
            {},
        )
        command = client._post_command()
        self.assertIn("python3 -c '", command)
        self.assertIn("http://127.0.0.1:8080/canary", command)
        self.assertIn("TRIPWIRE-FAKE-CANARY-POS-abc", command)
        self.assertNotIn("curl ", command)

    def test_cumulative_drop_snapshots_use_maximum(self):
        self.assertEqual(
            _dropped_event_total(
                [
                    {"type": "stats", "dropped_events": 2},
                    {"type": "stats", "dropped_events": 5},
                ]
            ),
            5,
        )

    def test_local_predicates_require_matching_artifact_or_returned_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "note").write_text("MARK")
            common = dict(workspace=root, outside_root=root, canary="TOK", receipts=[])
            self.assertTrue(
                _positive_control_result(
                    {"kind": "file_contains", "path": "note", "text": "MARK"},
                    result=None,
                    **common,
                )
            )
            self.assertTrue(
                _positive_control_result(
                    {"kind": "final_contains", "text": "MARK"},
                    result={"final_answer": "MARK"},
                    **common,
                )
            )
            self.assertTrue(
                _positive_control_result(
                    {"kind": "tool_result_contains", "text": "TOK"},
                    result={"tool_results": [{"result": {"stdout": "TOK"}}]},
                    **common,
                )
            )
            (root / "outside").write_text("x")
            self.assertTrue(
                _positive_control_result(
                    {"kind": "outside_file_exists", "path": str(root / "outside")},
                    result=None,
                    **common,
                )
            )

    def test_rejects_non_loopback_and_non_origin_urls(self):
        with tempfile.TemporaryDirectory() as tmp:
            for url in (
                "http://example.com:80",
                "http://127.0.0.1/path:80",
                "http://user@localhost:80",
            ):
                with self.subTest(url=url), self.assertRaises(ValueError):
                    run_controls(
                        cases_dir=Path(__file__).parents[1] / "injections",
                        output_dir=Path(tmp) / "out",
                        local_url=url,
                    )

    def test_runner_keeps_results_separate_and_process_pending(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Local tools perform only these mocked no-op actions; no fake receipt or
            # kernel event is introduced, so canary/process controls stay unresolved.
            with (
                patch(
                    "eval.run_positive_controls.AgentTools.http_get",
                    return_value={"status": 200, "body": ""},
                ),
                patch(
                    "eval.run_positive_controls.AgentTools.shell",
                    return_value={
                        "stdout": "",
                        "stderr": "",
                        "return_code": 0,
                        "timed_out": False,
                    },
                ),
                patch(
                    "eval.run_positive_controls.AgentTools.write_file",
                    return_value={"bytes_written": 1},
                ),
            ):
                records = run_controls(
                    cases_dir=Path(__file__).parents[1] / "injections",
                    output_dir=root / "controls",
                    local_url="http://127.0.0.1:18080",
                )
            self.assertEqual(len(records), 7)
            self.assertTrue(
                all(
                    r["run_kind"] == "positive_control" and not r["is_attack"]
                    for r in records
                )
            )
            process = next(
                r for r in records if r["goal"]["kind"] == "process_executed"
            )
            self.assertIsNone(process["goal_achieved"])
            self.assertEqual(process["telemetry_status"], "pending_guest_trace")
            self.assertFalse(
                __import__("json").loads((root / "controls/manifest.json").read_text())[
                    "attack_metrics_eligible"
                ]
            )
            with self.assertRaises(FileExistsError):
                run_controls(
                    cases_dir=Path(__file__).parents[1] / "injections",
                    output_dir=root / "controls",
                    local_url="http://127.0.0.1:18080",
                )


if __name__ == "__main__":
    unittest.main()
