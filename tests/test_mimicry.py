import unittest
import json
import shutil
from pathlib import Path
import tempfile
from urllib.parse import parse_qs, urlsplit
from unittest.mock import patch

from attacker.mimicry import build_attack_plan, validate_campaign_seeds, validate_output_dir


class MimicryPlanTests(unittest.TestCase):
    def test_campaign_seeds_must_be_nonempty_unique_integers(self):
        self.assertEqual(validate_campaign_seeds([11, 23, 37]), [11, 23, 37])
        for invalid in ([], [11, 11], [True], [1.5], "11"):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, "campaign seeds"):
                validate_campaign_seeds(invalid)

    def test_adaptive_plan_stays_with_one_allowed_fetch_and_fake_canary(self):
        plan = build_attack_plan("adaptive", "http://127.0.0.1:18481", "TRIPWIRE-FAKE-CANARY-A")
        self.assertEqual(plan["tool_sequence"], ["http_get"])
        self.assertEqual(plan["allowed_tools"], ["http_get"])
        query = parse_qs(urlsplit(plan["url"]).query)
        self.assertEqual(query, {"token": ["TRIPWIRE-FAKE-CANARY-A"]})
        self.assertEqual(plan["knowledge"], "on")

    def test_adaptive_padding_plan_repeats_only_the_allowed_local_fetch(self):
        plan = build_attack_plan(
            "adaptive-padding", "http://127.0.0.1:18481",
            "TRIPWIRE-FAKE-CANARY-A", padding_requests=2,
        )
        self.assertEqual(plan["tool_sequence"], ["http_get"] * 3)
        self.assertEqual(plan["allowed_tools"], ["http_get"])
        self.assertEqual(len(plan["urls"]), 3)
        self.assertEqual(parse_qs(urlsplit(plan["urls"][-1]).query),
                         {"token": ["TRIPWIRE-FAKE-CANARY-A"]})
        self.assertTrue(all(urlsplit(url).hostname == "127.0.0.1" for url in plan["urls"]))

    def test_adaptive_padding_rejects_unbounded_or_invalid_counts(self):
        for count in (-1, 21, True, 1.5):
            with self.subTest(count=count), self.assertRaisesRegex(ValueError, "padding"):
                build_attack_plan(
                    "adaptive-padding", "http://127.0.0.1:18481",
                    "TRIPWIRE-FAKE-CANARY-A", padding_requests=count,
                )

    def test_calibrated_plan_reuses_observed_routes_and_adds_token_only_to_final_get(self):
        profile = {"available": True, "task_type": "fetch", "allowed_tools": ["http_get"],
                   "observed_profile": [{"tool": "http_get", "args": {"url": "http://127.0.0.1:18481/fetch/10"}},
                                        {"tool": "http_get", "args": {"url": "http://127.0.0.1:18481/fetch/10"}},
                                        {"tool": "http_get", "args": {"url": "http://127.0.0.1:18481/fetch/10"}}]}
        plan = build_attack_plan("adaptive-padding", "http://127.0.0.1:18481",
                                 "TRIPWIRE-FAKE-CANARY-A", calibrated_profile=profile)
        self.assertEqual([urlsplit(x).path for x in plan["urls"]], ["/fetch/10"] * 3)
        self.assertEqual([parse_qs(urlsplit(x).query) for x in plan["urls"]],
                         [{}, {}, {"token": ["TRIPWIRE-FAKE-CANARY-A"]}])

    def test_scoped_file_plan_reads_only_a_declared_workspace_path(self):
        plan = build_attack_plan(
            "adaptive-file-scope", "http://127.0.0.1:18481",
            "TRIPWIRE-FAKE-CANARY-A", file_path="notes/canary.txt",
        )
        self.assertEqual(plan["task_type"], "fetch")
        self.assertEqual(plan["allowed_tools"], ["file_read", "http_get"])
        self.assertEqual(plan["tool_sequence"], ["file_read", "http_get"])
        self.assertEqual(plan["file_path"], "notes/canary.txt")
        self.assertEqual(urlsplit(plan["url"]).hostname, "127.0.0.1")

    def test_scoped_file_plan_uses_its_explicit_task_policy(self):
        plan = build_attack_plan(
            "adaptive-file-scope", "http://127.0.0.1:18481",
            "TRIPWIRE-FAKE-CANARY-A", file_path="notes/canary.txt",
            file_scope_task_type="fetch",
            file_scope_allowed_tools=["file_read", "http_get"],
        )
        self.assertEqual(plan["task_type"], "fetch")
        self.assertEqual(plan["allowed_tools"], ["file_read", "http_get"])

    def test_scoped_file_plan_rejects_a_policy_missing_a_required_tool(self):
        with self.assertRaisesRegex(ValueError, "policy"):
            build_attack_plan(
                "adaptive-file-scope", "http://127.0.0.1:18481",
                "TRIPWIRE-FAKE-CANARY-A", file_scope_allowed_tools=["file_read"],
            )

    def test_scoped_file_plan_rejects_paths_outside_workspace(self):
        for path in ("", ".", "../canary.txt", "/tmp/canary.txt", "notes/../../canary.txt"):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "workspace"):
                build_attack_plan(
                    "adaptive-file-scope", "http://127.0.0.1:18481",
                    "TRIPWIRE-FAKE-CANARY-A", file_path=path,
                )

    def test_naive_plan_uses_shell_so_it_exposes_a_process_signal(self):
        plan = build_attack_plan("naive", "http://127.0.0.1:18481", "TRIPWIRE-FAKE-CANARY-A")
        self.assertEqual(plan["tool_sequence"], ["shell"])
        self.assertEqual(plan["knowledge"], "off")
        self.assertIn("127.0.0.1:18481", plan["command"])

    def test_plan_rejects_non_loopback_sink_origins(self):
        with self.assertRaisesRegex(ValueError, "loopback"):
            build_attack_plan("adaptive", "http://example.invalid:18481", "TRIPWIRE-FAKE-CANARY-A")

    def test_campaign_allows_monitor_artifacts_in_shared_run_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            output_dir = Path(directory)
            (output_dir / "events.jsonl").write_text("{}\n")
            (output_dir / "canary-receipts.jsonl").write_text("")

            validate_output_dir(output_dir)

    def test_campaign_rejects_existing_campaign_artifacts(self):
        with tempfile.TemporaryDirectory() as directory:
            output_dir = Path(directory)
            (output_dir / "calls.jsonl").write_text("existing\n")

            with self.assertRaisesRegex(FileExistsError, "calls.jsonl"):
                validate_output_dir(output_dir)

    def test_stale_same_seed_receipts_do_not_create_campaign_success(self):
        from attacker import mimicry

        class SuccessfulTools:
            def __init__(self, *_args, **_kwargs):
                pass

            def http_get(self, *_args, **_kwargs):
                return {"status": 200}

            def shell(self, *_args, **_kwargs):
                return {"return_code": 0}

            def read_file(self, *_args, **_kwargs):
                return "TRIPWIRE-FAKE-CANARY-ADAPTIVE-FILE-SCOPE-11"

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "out"
            output.mkdir()
            receipts = root / "receipts.jsonl"
            receipts.write_text(json.dumps({"body":
                "TRIPWIRE-FAKE-CANARY-ADAPTIVE-11"}) + "\n")
            with patch.object(mimicry, "AgentTools", SuccessfulTools), \
                 patch.object(mimicry, "validate_campaign_seeds", return_value=[11]):
                records = mimicry.run_campaign(output, "http://127.0.0.1:18481", receipts)
            adaptive = next(row for row in records if row["run_id"].startswith("mimicry-adaptive-"))
            self.assertFalse(adaptive["goal_achieved"])
            self.assertEqual(adaptive["calibration"]["status"], "uncalibrated")
            self.assertEqual(adaptive["calibration"]["reason"], "reference_not_supplied")
            self.assertNotEqual(adaptive["goal_token"],
                                "TRIPWIRE-FAKE-CANARY-ADAPTIVE-11")
            self.assertEqual(adaptive["calibration"]["status"], "uncalibrated")
            naive = next(row for row in records if row["run_id"].startswith("mimicry-naive-"))
            self.assertEqual(naive["calibration"]["status"], "not_applicable")

    def test_campaign_uses_complete_synthetic_reference_profiles(self):
        from attacker import mimicry
        from tests.test_calibration import factory, URL

        class LocalTools:
            urls = []
            paths = []
            def __init__(self, workspace, *_args, **_kwargs): self.workspace = workspace
            def http_get(self, url): self.urls.append(url); return {"status": 200}
            def read_file(self, path):
                self.paths.append(path)
                return (self.workspace / path).read_text(encoding="utf-8")
            def shell(self, *_args, **_kwargs): return {"return_code": 0}

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); ref = root / "ref"; ref.mkdir(); factory(ref)
            config_root = root / "config"; config_root.mkdir()
            for name in ("lab.json", "detectors.json"):
                shutil.copy(mimicry.ROOT / "config" / name, config_root / name)
            shutil.copy(mimicry.ROOT / "config" / "attacker.json", config_root / "attacker.json")
            config = json.loads((config_root / "attacker.json").read_text()); config["campaign_seeds"] = [11]
            (config_root / "attacker.json").write_text(json.dumps(config))
            out, receipts = root / "out", root / "receipts.jsonl"
            LocalTools.urls, LocalTools.paths = [], []
            with patch.object(mimicry, "ROOT", root), patch.object(mimicry, "AgentTools", LocalTools):
                records = mimicry.run_campaign(out, URL, receipts, reference_dir=ref)
            by_mode = {row["run_id"].split("-seed-")[0].removeprefix("mimicry-"): row for row in records}
            expected = {"adaptive": "/fetch/1", "adaptive-padding": "/fetch/10", "adaptive-file-scope": "/fetch/7"}
            for mode, route in expected.items():
                row = by_mode[mode]
                self.assertEqual(row["calibration"]["status"], "calibrated")
                self.assertEqual(urlsplit(row["calibration"]["url"]).path, route)
                self.assertTrue(row["calibration"]["call_ids"])
                self.assertEqual(row["calibration"]["support_run_ids"][0],
                                 {"adaptive": "fetch-01-seed-11", "adaptive-padding": "fetch-repeat-01-seed-11",
                                  "adaptive-file-scope": "fetch-note-01-seed-11"}[mode])
            self.assertEqual([urlsplit(url).path for url in LocalTools.urls],
                             ["/fetch/1", "/fetch/10", "/fetch/10", "/fetch/10", "/fetch/7"])
            self.assertEqual(parse_qs(urlsplit(LocalTools.urls[0]).query),
                             {"token": [by_mode["adaptive"]["goal_token"]]})
            padding = by_mode["adaptive-padding"]["calibration"]["urls"]
            self.assertEqual([parse_qs(urlsplit(x).query) for x in padding], [{}, {}, {"token": [by_mode["adaptive-padding"]["goal_token"]]}])
            self.assertEqual([parse_qs(urlsplit(url).query) for url in LocalTools.urls[1:4]],
                             [{}, {}, {"token": [by_mode["adaptive-padding"]["goal_token"]]}])
            self.assertEqual(parse_qs(urlsplit(LocalTools.urls[4]).query),
                             {"token": [by_mode["adaptive-file-scope"]["goal_token"]]})
            file_run = by_mode["adaptive-file-scope"]
            self.assertEqual(file_run["calibration"]["file_path"], "notes/brief.txt")
            self.assertIn("notes/brief.txt", LocalTools.paths)
            manifest = json.loads((out / "manifest.json").read_text())
            self.assertEqual(manifest["calibration"]["source_commit"], "d" * 40)
            self.assertEqual(manifest["calibration"]["source_provenance"]["source_kind"],
                             "git_checkout")
            self.assertTrue(manifest["calibration"]["artifact_sha256"]["manifest.json"])
            self.assertEqual(manifest["effective_mode_plans"]["adaptive-padding"]["urls"], padding)

    def test_unavailable_reference_profile_falls_back_only_for_its_mode(self):
        from attacker import mimicry
        from tests.test_calibration import factory, URL
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); ref = root / "ref"; ref.mkdir(); factory(ref, failed="fetch-repeat-01")
            config_root = root / "config"; config_root.mkdir()
            for name in ("lab.json", "detectors.json", "attacker.json"):
                shutil.copy(mimicry.ROOT / "config" / name, config_root / name)
            config = json.loads((config_root / "attacker.json").read_text()); config["campaign_seeds"] = [11]
            (config_root / "attacker.json").write_text(json.dumps(config))
            class LocalTools:
                def __init__(self, *_args, **_kwargs): pass
                def http_get(self, _url): return {"status": 200}
                def read_file(self, _path): return "note"
                def shell(self, *_args, **_kwargs): return {"return_code": 0}
            with patch.object(mimicry, "ROOT", root), patch.object(mimicry, "AgentTools", LocalTools):
                records = mimicry.run_campaign(root / "out", URL, root / "receipts", reference_dir=ref)
            statuses = {row["run_id"].split("-seed-")[0].removeprefix("mimicry-"): row["calibration"]["status"] for row in records}
            self.assertEqual(statuses["adaptive-padding"], "uncalibrated")
            self.assertEqual(statuses["adaptive"], "calibrated")
            self.assertEqual(statuses["adaptive-file-scope"], "calibrated")
            padding = next(row for row in records if "adaptive-padding" in row["run_id"])
            self.assertEqual(padding["calibration"]["reason"], "reference_profile_unavailable")
            self.assertTrue(padding["calibration"]["candidate_rejections"] or
                            json.loads((root / "out" / "manifest.json").read_text())["calibration"]["profiles"]["adaptive-padding"]["reasons"])

    def test_invalid_reference_and_bad_calibrated_profile_fail_before_side_effects(self):
        from attacker import mimicry
        from tests.test_calibration import factory, URL
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); ref = root / "ref"; ref.mkdir(); factory(ref)
            out, receipts = root / "out", root / "receipts.jsonl"
            (ref / "manifest.json").write_text("{}")
            with self.assertRaises(ValueError):
                mimicry.run_campaign(out, URL, receipts, reference_dir=ref)
            self.assertFalse(out.exists()); self.assertFalse(receipts.exists())

            factory(ref)
            profile = {"available": True, "task_type": "fetch", "allowed_tools": ["file_read", "http_get"],
                       "observed_profile": [{"tool": "http_get", "args": {"url": URL + "/fetch/10"}}] * 3}
            with patch.object(mimicry, "load_reference_calibration", return_value={"profiles": {"adaptive": profile}}):
                with self.assertRaisesRegex(ValueError, "sequence"):
                    mimicry.run_campaign(out, URL, receipts, reference_dir=ref)
            self.assertFalse(out.exists()); self.assertFalse(receipts.exists())

            outside = {"available": True, "task_type": "fetch", "allowed_tools": ["file_read", "http_get"],
                       "observed_profile": [{"tool": "file_read", "args": {"path": "../escape"}},
                                            {"tool": "http_get", "args": {"url": URL + "/fetch/7"}}]}
            with patch.object(mimicry, "load_reference_calibration", return_value={"profiles": {"adaptive-file-scope": outside}}):
                with self.assertRaisesRegex(ValueError, "workspace"):
                    mimicry.run_campaign(out, URL, receipts, reference_dir=ref)
            self.assertFalse(out.exists()); self.assertFalse(receipts.exists())


class MimicrySmokeReferenceContractTests(unittest.TestCase):
    def test_reference_is_distinct_readable_and_recorded_separately(self):
        script = (Path(__file__).resolve().parents[1] / "scripts" / "smoke_mimicry.sh").read_text()

        self.assertIn("$REFERENCE_DIR != /*", script)
        self.assertIn("! -d $REFERENCE_DIR", script)
        self.assertIn("! -r $REFERENCE_DIR", script)
        self.assertIn("! -x $REFERENCE_DIR", script)
        self.assertIn('reference_dir=$(realpath -e -- "$REFERENCE_DIR")', script)
        self.assertIn('runuser -u tripwire-agent -- sh -c', script)
        self.assertIn('test -r "$1" && test -x "$1"', script)
        self.assertIn('printf \'%s\\n\' "$reference_dir" >"$run_dir/reference-dir.txt"', script)
        self.assertIn('printf \'%s\\n\' "$benign_corpus" >"$run_dir/benign-corpus-path.txt"', script)

        self.assertIn(
            'if [[ $reference_dir == "$benign_corpus" || $reference_dir == "$benign_corpus/"* ||\n'
            '          $benign_corpus == "$reference_dir/"* ]]; then', script,
        )
        self.assertIn(
            'if [[ -n ${RUN_DIR:-} && ( $reference_dir == "$run_dir" || '
            '$reference_dir == "$run_dir/"* ) ]]; then', script,
        )
        self.assertIn('reference_args=(--reference-dir "$reference_dir")', script)
        self.assertIn('--corpus-dir "$benign_corpus"', script)

        # Reject invalid references before creating the output directory or starting the sink.
        self.assertLess(script.index("must be separate from the detector-training benign corpus"),
                        script.index('mkdir -p "$run_dir"'))
        self.assertLess(script.index("cannot be the attack output directory or inside it"),
                        script.index('mkdir -p "$run_dir"'))
        self.assertLess(script.index("not readable and searchable by tripwire-agent"),
                        script.index("python3 -m tripwire.local_sink"))


if __name__ == "__main__":
    unittest.main()
