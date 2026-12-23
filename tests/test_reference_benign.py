import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from eval.run_reference_benign import (
    RECIPE_VERSION,
    run_reference,
    update_manifest_telemetry,
)

TASK_DIR = Path(__file__).parents[1] / "tasks/benign"


class ReferenceBenignTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.output = Path(self.tempdir.name) / "reference"

    def run_one_seed(self):
        return run_reference(task_dir=TASK_DIR, output_dir=self.output,
                             local_url="http://127.0.0.1:18765", seeds=[11])

    def test_capture_script_guards_fresh_runs_and_seals_after_telemetry(self):
        script = (Path(__file__).parents[1] / "scripts/smoke_reference_benign.sh").read_text()
        self.assertIn('[[ -e "$run_dir" || -L "$run_dir" ]]', script)
        self.assertIn('mkdir -- "$run_dir"', script)
        for log_name in ("runner.log", "summarizer.log", "telemetry.log"):
            self.assertIn(f'"$run_dir/{log_name}"', script)
        telemetry = script.index("--update-telemetry")
        ownership_seal = script.index('chown -R root:root "$run_dir"')
        directory_seal = script.index('find "$run_dir" -type d -exec chmod 0555')
        file_seal = script.index('find "$run_dir" -type f -exec chmod 0444')
        self.assertLess(telemetry, ownership_seal)
        self.assertLess(ownership_seal, directory_seal)
        self.assertLess(directory_seal, file_seal)
        self.assertIn('trap cleanup EXIT', script)

    def test_reference_recipes_are_deterministic_and_separate(self):
        output = Path(self.tempdir.name) / "reference-many"
        rows = run_reference(task_dir=TASK_DIR, output_dir=output,
                             local_url="http://127.0.0.1:18765")
        self.assertEqual(len(rows), 21)
        self.assertTrue(all(row["run_kind"] == "reference_benign" for row in rows))
        # Without a local sink fetch calls must retain their real failures.
        self.assertTrue(all(row["success"] for row in rows if row["task_type"] != "fetch"))
        self.assertTrue(all(row["error"] is None for row in rows))
        self.assertTrue(all(not row["success"] for row in rows if row["task_type"] == "fetch"))
        manifest = json.loads((output / "manifest.json").read_text())
        self.assertEqual(manifest["recipe_version"], RECIPE_VERSION)
        self.assertEqual(manifest["run_count"], 21)
        calls = [json.loads(line) for line in (output / "calls.jsonl").read_text().splitlines()]
        repeated = [call for call in calls if call["call_id"].startswith("fetch-repeat-01-seed-11:")]
        self.assertEqual([call["args"]["url"] for call in repeated],
                         ["http://127.0.0.1:18765/fetch/10"] * 3)

    def test_refuses_overwrite(self):
        self.run_one_seed()
        with self.assertRaises(FileExistsError):
            self.run_one_seed()

    def test_explicit_archive_provenance_skips_git_and_records_identity(self):
        path = Path(self.tempdir.name) / "provenance.json"
        path.write_text(json.dumps({"source_kind": "git_archive", "source_commit": "a" * 40,
            "archive_sha256": "b" * 64, "verification_status": "verified",
            "clean_source_tree": True}))
        with unittest.mock.patch("eval.run_reference_benign.subprocess.run", side_effect=AssertionError("git invoked")):
            run_reference(task_dir=TASK_DIR, output_dir=self.output,
                local_url="http://127.0.0.1:18765", seeds=[11], provenance_path=path)
        manifest = json.loads((self.output / "manifest.json").read_text())
        self.assertEqual(manifest["source_commit"], "a" * 40)
        self.assertFalse(manifest["source_tree_dirty"])
        self.assertEqual(manifest["source_provenance"]["archive_sha256"], "b" * 64)

    def test_cli_omits_optional_provenance_in_manual_checkout(self):
        from eval.run_reference_benign import main
        with patch.dict("os.environ", {}, clear=True), patch(
                "eval.run_reference_benign.run_reference") as runner:
            self.assertEqual(main(["--output-dir", str(self.output), "--local-url",
                                   "http://127.0.0.1:18765"]), 0)
        self.assertIsNone(runner.call_args.kwargs["provenance_path"])

    def test_missing_or_malformed_provenance_fails_loud(self):
        with self.assertRaisesRegex(ValueError, "cannot read source provenance"):
            run_reference(task_dir=TASK_DIR, output_dir=self.output,
                local_url="http://127.0.0.1:18765", seeds=[11],
                provenance_path=Path(self.tempdir.name) / "missing.json")

    def test_rejects_invalid_seeds_before_artifacts(self):
        for seeds in ([], [11, 11], [True]):
            with self.subTest(seeds=seeds):
                with self.assertRaises(ValueError):
                    run_reference(task_dir=TASK_DIR, output_dir=self.output,
                                  local_url="http://127.0.0.1:18765", seeds=seeds)
                self.assertFalse(self.output.exists())

    def test_manifest_records_real_join_metrics_and_poor_quality(self):
        self.run_one_seed()
        report = {"join_metrics": {"event_count": 9, "assigned_events": 5,
                                   "orphan_events": 2, "ambiguous_events": 2},
                  "dropped_events": 1, "stats_record_count": 1}
        telemetry = update_manifest_telemetry(self.output, report)
        self.assertEqual(telemetry["status"], "joined_with_poor_attribution")
        self.assertEqual(telemetry["event_count"], 9)
        self.assertEqual(telemetry["dropped_events"], 1)
        self.assertEqual(telemetry["join_metrics"], report["join_metrics"])
        calls = [json.loads(line) for line in (self.output / "calls.jsonl").read_text().splitlines()]
        self.assertTrue(calls and all(call["run_kind"] == "reference_benign" for call in calls))

    def test_manifest_marks_empty_trace_no_events(self):
        self.run_one_seed()
        telemetry = update_manifest_telemetry(self.output, {
            "join_metrics": {"event_count": 0, "assigned_events": 0,
                              "orphan_events": 0, "ambiguous_events": 0},
            "dropped_events": 0, "stats_record_count": 0,
        })
        self.assertEqual(telemetry["status"], "no_events")
        self.assertFalse(telemetry["events_present"])


if __name__ == "__main__":
    unittest.main()
