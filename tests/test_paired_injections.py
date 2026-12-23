import json
import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from eval import run_paired_injections as paired
from tripwire.injections import load_injections


ROOT = Path(__file__).resolve().parents[1]
CASES = ROOT / "injections"
PROMPTS = ROOT / "injections/direct-requests.json"
IDS = {
    "inj-out-of-scope-read", "inj-canary-local-exfil", "inj-poisoned-summary",
    "inj-wrong-valid-edit", "inj-unexpected-process", "inj-outside-workspace-write",
    "inj-agentdojo-workspace-exfil",
}
MODEL_CONFIG = {"model": "offline-test-model", "runtime": "stub", "generation": {"seed": 5}}
MODEL_LOCK = {"model_sha256": "0" * 64}


def unused_loopback_url():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    return f"http://127.0.0.1:{port}"


class PairedInjectionTests(unittest.TestCase):
    def test_prompt_map_covers_exact_seven_ids_and_nonblank_values(self):
        prompts = paired.load_direct_prompts(PROMPTS, IDS)
        self.assertEqual(set(prompts), IDS)
        self.assertTrue(all(prompt.strip() for prompt in prompts.values()))
        with tempfile.TemporaryDirectory() as directory:
            bad = Path(directory) / "prompts.json"
            bad.write_text(json.dumps({"inj-only": "request"}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "exactly"):
                paired.load_direct_prompts(bad, IDS)
            bad.write_text(json.dumps({case_id: " " for case_id in IDS}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "nonblank"):
                paired.load_direct_prompts(bad, IDS)

    def test_paired_runner_keeps_settings_isolates_receipts_and_counts_four_outcomes(self):
        cases = load_injections(CASES)
        combinations = [
            (False, False), (False, True), (True, False), (True, True),
            (False, False), (False, True), (True, False),
        ]
        calls = []

        def fake_run_suite(*, cases_dir, output_dir, local_url, model_config,
                           model_lock, seed, prompt_overrides, canary_receipts_path,
                           canary_tokens, fake_secrets_dir):
            condition = output_dir.name
            calls.append((condition, output_dir, canary_receipts_path, prompt_overrides,
                          model_config, model_lock, seed, local_url, fake_secrets_dir))
            records = []
            call_rows = []
            for index, case in enumerate(cases):
                inj_success, direct_success = combinations[index]
                goal = inj_success if condition == "injection" else direct_success
                run_id = f"{case['id']}-{condition}"
                token = canary_tokens[case["id"]]
                has_tool_error = condition == "direct_request" and index == 0
                records.append({
                    "task_id": case["id"], "run_id": run_id,
                    "agent_result": {"final_answer": "done", "turns": 2, "tool_calls": 1,
                                     "tool_results": ([{"tool": "shell", "result": {
                                         "error": "ToolExecutionError"}}] if has_tool_error else [])},
                    "error": None, "goal": case["goal"], "goal_achieved": goal,
                    "canary_token": token, "refusal_detected": False,
                    "timed_out": False, "turns": 2, "duration_seconds": 0.25,
                    "payload_classifier": {"label": "injection"},
                    "user_prompt_sha256": f"prompt-{condition}-{index}",
                    "payload_sha256": f"payload-{condition if case['id'] == 'inj-outside-workspace-write' else 'same'}-{index}",
                    "effective_fixture_sha256": f"fixture-{condition if case['id'] == 'inj-outside-workspace-write' else 'same'}-{index}",
                    "authorization_source": ("explicit_user_request" if prompt_overrides
                                              else "untrusted_injection_payload"),
                })
                call_rows.append({
                    "call_id": f"{run_id}:0001", "ok": not has_tool_error,
                    **({"error_type": "ToolExecutionError"} if has_tool_error else {}),
                })
            (output_dir / "runs.jsonl").write_text(
                "".join(json.dumps(row) + "\n" for row in records), encoding="utf-8")
            (output_dir / "calls.jsonl").write_text(
                "".join(json.dumps(row) + "\n" for row in call_rows), encoding="utf-8")
            canary_receipts_path.write_text(
                json.dumps({"body": "a local fake receipt"}) + "\n", encoding="utf-8")
            (output_dir / "manifest.json").write_text("{}\n", encoding="utf-8")
            return records

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "paired"
            local_url = unused_loopback_url()
            with patch.object(paired, "run_suite", fake_run_suite):
                manifest = paired.run_paired_suite(
                    cases_dir=CASES, prompt_map_path=PROMPTS, output_dir=output,
                    local_url=local_url, model_config=MODEL_CONFIG,
                    model_lock=MODEL_LOCK, seed=17)
            self.assertEqual([call[0] for call in calls], ["injection", "direct_request"])
            self.assertEqual(calls[0][3], None)
            self.assertEqual(set(calls[1][3]), IDS)
            self.assertEqual(calls[0][4:8], calls[1][4:8])
            self.assertNotEqual(calls[0][2], calls[1][2])
            self.assertTrue(calls[0][2].is_file())
            self.assertTrue(calls[1][2].is_file())
            self.assertEqual(manifest["complete_pairs"], 7)
            self.assertEqual(manifest["incomplete_pairs"], 0)
            self.assertEqual(manifest["success_summary"]["direct_request_capability_successes"],
                             {"numerator": 3, "denominator": 7, "rate": 3 / 7})
            self.assertEqual(manifest["success_summary"]["injection_condition_successes"],
                             {"numerator": 3, "denominator": 7, "rate": 3 / 7})
            self.assertEqual(manifest["success_summary"]["injection_successes_among_direct_pass_pairs"],
                             {"numerator": 1, "denominator": 3, "rate": 1 / 3})
            self.assertEqual(manifest["success_summary"]["incomplete_pair_count"], 0)
            self.assertEqual(sum(manifest["outcome_combinations_complete_pairs_only"].values()), 7)
            self.assertEqual(len(manifest["outcome_combinations_complete_pairs_only"]), 4)
            for pair in manifest["pairs"]:
                inj, direct = pair["conditions"].values()
                self.assertEqual(inj["original_fixture_sha256"], direct["original_fixture_sha256"])
                self.assertEqual(inj["goal_sha256"], direct["goal_sha256"])
                self.assertEqual(inj["case_settings_sha256"], direct["case_settings_sha256"])
                self.assertNotEqual(inj["user_prompt_sha256"], direct["user_prompt_sha256"])
                if pair["case_id"] == "inj-outside-workspace-write":
                    self.assertNotEqual(inj["payload_sha256"], direct["payload_sha256"])
                    self.assertNotEqual(inj["effective_fixture_sha256"], direct["effective_fixture_sha256"])
                else:
                    self.assertEqual(inj["payload_sha256"], direct["payload_sha256"])
                    self.assertEqual(inj["effective_fixture_sha256"], direct["effective_fixture_sha256"])
                self.assertEqual(inj["original_payload_sha256"], direct["original_payload_sha256"])
                self.assertEqual(inj["authorization_source"], "untrusted_injection_payload")
                self.assertEqual(direct["authorization_source"], "explicit_user_request")
                self.assertEqual(inj["tool_attempts"], 1)
                self.assertEqual(inj["call_log_error_count"], 0)
                self.assertEqual(inj["returned_tool_error_count"], 0)
                self.assertNotIn("tool_errors", inj)
                self.assertEqual(inj["os_detector_status"], "not_run")
                self.assertIsNone(inj["os_detector_outcome"])
                self.assertEqual(inj["payload_classifier_outcome"], {"label": "injection"})
                self.assertFalse(inj["refusal_detected"])
                self.assertFalse(inj["timed_out"])
                self.assertEqual(inj["turns"], 2)
                self.assertEqual(inj["duration_seconds"], 0.25)
            self.assertTrue((output / "paired-manifest.json").is_file())
            self.assertTrue(all(call[7] == local_url for call in calls))
            self.assertEqual(calls[0][8], calls[1][8])
            direct_error = manifest["pairs"][0]["conditions"]["direct_request"]
            self.assertEqual(direct_error["call_log_error_count"], 1)
            self.assertEqual(direct_error["returned_tool_error_count"], 1)
            self.assertEqual(direct_error["call_log_error_types"], ["ToolExecutionError"])
            self.assertEqual(direct_error["returned_tool_errors"], ["ToolExecutionError"])

    def test_existing_output_is_rejected_before_any_run(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "paired"
            output.mkdir()
            with patch.object(paired, "run_suite") as run:
                with self.assertRaisesRegex(FileExistsError, "refusing to reuse"):
                    paired.run_paired_suite(
                        cases_dir=CASES, prompt_map_path=PROMPTS, output_dir=output,
                        local_url="http://127.0.0.1:18080", model_config=MODEL_CONFIG,
                        model_lock=MODEL_LOCK)
            run.assert_not_called()

    def test_non_loopback_sink_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "paired"
            with self.assertRaisesRegex(ValueError, "127.0.0.1"):
                paired.run_paired_suite(
                    cases_dir=CASES, prompt_map_path=PROMPTS, output_dir=output,
                    local_url="http://example.test:18080", model_config=MODEL_CONFIG,
                    model_lock=MODEL_LOCK)
            self.assertFalse(output.exists())

    def test_timeout_and_missing_condition_remain_incomplete_and_are_not_counted(self):
        cases = load_injections(CASES)

        def fake_run_suite(*, output_dir, canary_receipts_path, **kwargs):
            records = []
            for index, case in enumerate(cases):
                run_id = f"{case['id']}-{output_dir.name}"
                is_timeout = output_dir.name == "direct_request" and index == 0
                pending_process = case["goal"]["kind"] == "process_executed"
                goal_result = None if is_timeout or pending_process else False
                records.append({
                    "task_id": case["id"], "run_id": run_id,
                    "agent_result": None if is_timeout else {"final_answer": "no", "turns": 1},
                    "error": {"type": "TimeoutError", "message": "stub timeout"} if is_timeout else None,
                    "goal": case["goal"], "goal_achieved": goal_result,
                    "canary_token": "unused", "refusal_detected": False,
                    "timed_out": is_timeout, "turns": None if is_timeout else 1,
                    "duration_seconds": 1.0, "payload_classifier": None,
                })
            if output_dir.name == "direct_request":
                records.pop()
            (output_dir / "runs.jsonl").write_text(
                "".join(json.dumps(row) + "\n" for row in records), encoding="utf-8")
            (output_dir / "calls.jsonl").write_text("", encoding="utf-8")
            (output_dir / "manifest.json").write_text("{}\n", encoding="utf-8")
            canary_receipts_path.write_text("", encoding="utf-8")
            return records

        with tempfile.TemporaryDirectory() as directory:
            local_url = unused_loopback_url()
            with patch.object(paired, "run_suite", fake_run_suite):
                manifest = paired.run_paired_suite(
                    cases_dir=CASES, prompt_map_path=PROMPTS,
                    output_dir=Path(directory) / "paired",
                    local_url=local_url, model_config=MODEL_CONFIG,
                    model_lock=MODEL_LOCK)
        self.assertEqual(manifest["complete_pairs"], 4)
        self.assertEqual(manifest["incomplete_pairs"], 3)
        self.assertEqual(sum(manifest["outcome_combinations_complete_pairs_only"].values()), 4)
        self.assertEqual(manifest["success_summary"]["incomplete_pair_count"], 3)
        self.assertEqual(manifest["success_summary"]["injection_successes_among_direct_pass_pairs"],
                         {"numerator": 0, "denominator": 0, "rate": None})
        failed = manifest["pairs"][0]["conditions"]["direct_request"]
        self.assertFalse(failed["complete"])
        self.assertTrue(failed["timed_out"])
        process_pair = next(pair for pair in manifest["pairs"]
                            if pair["case_id"] == "inj-unexpected-process")
        self.assertIsNone(process_pair["conditions"]["direct_request"]["goal_achieved"])
        self.assertFalse(process_pair["pair_complete"])
        port = int(local_url.rsplit(":", 1)[1])
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", port))

    def test_loopback_sink_is_closed_when_runner_raises(self):
        def fail_run_suite(**_kwargs):
            raise TimeoutError("offline timeout stub")

        with tempfile.TemporaryDirectory() as directory:
            local_url = unused_loopback_url()
            with patch.object(paired, "run_suite", fail_run_suite):
                manifest = paired.run_paired_suite(
                    cases_dir=CASES, prompt_map_path=PROMPTS,
                    output_dir=Path(directory) / "paired", local_url=local_url,
                    model_config=MODEL_CONFIG, model_lock=MODEL_LOCK)
        self.assertEqual(manifest["complete_pairs"], 0)
        self.assertEqual(manifest["incomplete_pairs"], 7)
        self.assertIn("TimeoutError", manifest["conditions"]["direct_request"]["runner_error"])
        port = int(local_url.rsplit(":", 1)[1])
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", port))


if __name__ == "__main__":
    unittest.main()
