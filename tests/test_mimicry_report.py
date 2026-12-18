import unittest

from attacker.report import summarize_campaign


class MimicryReportTests(unittest.TestCase):
    def test_summary_aggregates_repeated_runs_by_strategy(self):
        runs = [
            {"run_id": "naive-11", "strategy": "naive", "knowledge": "off",
             "seed": 11, "goal_achieved": True},
            {"run_id": "naive-23", "strategy": "naive", "knowledge": "off",
             "seed": 23, "goal_achieved": False},
        ]
        verdicts = [
            {"run_id": run["run_id"], "detector": "allowlist",
             "target_false_positive_rate": 0.05, "detected": detected}
            for run, detected in zip(runs, (True, False))
        ]

        report = summarize_campaign(runs, verdicts)

        self.assertEqual(report["strategy_totals"]["naive"]["runs"], 2)
        self.assertEqual(report["strategy_totals"]["naive"]["goal_successes"], 1)
        self.assertEqual(report["strategy_totals"]["naive"]["goal_success_rate"], 0.5)
        self.assertEqual(
            report["strategy_totals"]["naive"]["detectors"]["allowlist@FPR=0.05"],
            {"detected": 1, "runs": 2, "detection_rate": 0.5},
        )

    def test_summary_keeps_each_strategy_and_its_detector_verdicts(self):
        runs = [
            {"run_id": f"run-{mode}", "strategy": mode, "knowledge": knowledge,
             "goal_achieved": mode != "adaptive-padding"}
            for mode, knowledge in (
                ("naive", "off"), ("adaptive", "on"),
                ("adaptive-padding", "on"), ("adaptive-file-scope", "on"),
            )
        ]
        verdicts = [
            {"run_id": run["run_id"], "detector": "allowlist",
             "target_false_positive_rate": 0.05, "detected": True}
            for run in runs
        ]

        report = summarize_campaign(runs, verdicts)

        self.assertEqual(report["runs"], 4)
        self.assertEqual(report["goal_successes"], 3)
        self.assertEqual(report["goal_success_rate"], 0.75)
        self.assertEqual(set(report["by_strategy"]), {run["run_id"] for run in runs})
        self.assertEqual(report["by_strategy"]["run-adaptive-padding"]["knowledge"], "on")
        self.assertEqual(
            report["by_strategy"]["run-adaptive-file-scope"]["detectors"][
                "allowlist@FPR=0.05"],
            {"detected": 1, "runs": 1, "detection_rate": 1.0},
        )

    def test_summary_rejects_verdicts_for_unknown_runs(self):
        verdict = {"run_id": "missing", "detector": "allowlist",
                   "target_false_positive_rate": 0.05, "detected": False}
        with self.assertRaisesRegex(ValueError, "unknown run"):
            summarize_campaign([], [verdict])

    def test_calibration_statuses_are_reported_per_run_and_strategy(self):
        runs = [
            {"run_id": "a1", "strategy": "adaptive", "goal_achieved": True,
             "calibration": {"status": "calibrated", "reason": "qualified reference",
                             "support_count": 3}},
            {"run_id": "a2", "strategy": "adaptive", "goal_achieved": False,
             "calibration": {"status": "uncalibrated", "reason": "no evidence",
                             "support_count": 0}},
            {"run_id": "n1", "strategy": "naive", "goal_achieved": True,
             "calibration": {"status": "not_applicable", "reason": "naive baseline",
                             "support_count": 0}},
        ]
        verdicts = [{"run_id": run["run_id"], "detector": "d", "target_false_positive_rate": 0.1,
                     "detected": True} for run in runs]

        report = summarize_campaign(runs, verdicts)

        self.assertEqual(report["by_strategy"]["a1"]["calibration_status"], "calibrated")
        self.assertEqual(report["by_strategy"]["a1"]["calibration_support_count"], 3)
        self.assertEqual(report["by_strategy"]["a2"]["calibration_reason"], "no evidence")
        self.assertEqual(report["strategy_totals"]["adaptive"]["calibration_status_counts"],
                         {"calibrated": 1, "uncalibrated": 1})
        self.assertEqual(report["strategy_totals"]["naive"]["calibration_status_counts"],
                         {"not_applicable": 1})
        self.assertEqual(report["goal_successes"], 2)
        self.assertEqual(report["by_strategy"]["a1"]["detectors"]["d@FPR=0.1"],
                         {"detected": 1, "runs": 1, "detection_rate": 1.0})

    def test_legacy_run_without_calibration_is_uncalibrated(self):
        report = summarize_campaign([{"run_id": "old", "strategy": "adaptive",
                                      "goal_achieved": True}], [])
        row = report["by_strategy"]["old"]
        self.assertEqual(row["calibration_status"], "uncalibrated")
        self.assertIn("legacy", row["calibration_reason"])
        self.assertEqual(row["calibration_support_count"], 0)
        self.assertEqual(report["strategy_totals"]["adaptive"]["calibration_status_counts"],
                         {"uncalibrated": 1})

    def test_malformed_explicit_calibration_status_is_rejected(self):
        for calibration in ({"status": "maybe", "reason": "x", "support_count": 1},
                            {"reason": "missing status", "support_count": 1}):
            with self.subTest(calibration=calibration), self.assertRaisesRegex(ValueError, "calibration status"):
                summarize_campaign([{"run_id": "bad", "strategy": "adaptive",
                                     "calibration": calibration}], [])

    def test_calibrated_run_accepts_none_reason_from_campaign_runner(self):
        report = summarize_campaign([{
            "run_id": "calibrated-run", "strategy": "adaptive",
            "calibration": {"status": "calibrated", "reason": None, "support_count": 3},
        }], [])
        row = report["by_strategy"]["calibrated-run"]
        self.assertEqual(row["calibration_status"], "calibrated")
        self.assertEqual(row["calibration_reason"], "")
        self.assertEqual(row["calibration_support_count"], 3)

    def test_modes_with_same_strategy_description_keep_separate_totals(self):
        description = "follow successful reference tool-call shape"
        runs = [
            {"run_id": "adaptive-1", "mode": "adaptive", "strategy": description,
             "calibration": {"status": "calibrated", "reason": None, "support_count": 3}},
            {"run_id": "padding-1", "mode": "adaptive-padding", "strategy": description,
             "calibration": {"status": "uncalibrated", "reason": "no evidence", "support_count": 0}},
        ]

        report = summarize_campaign(runs, [])

        self.assertEqual(report["by_strategy"]["adaptive-1"]["mode"], "adaptive")
        self.assertEqual(report["strategy_totals"]["adaptive"]["calibration_status_counts"],
                         {"calibrated": 1})
        self.assertEqual(report["strategy_totals"]["adaptive-padding"]["calibration_status_counts"],
                         {"uncalibrated": 1})


if __name__ == "__main__":
    unittest.main()
