import json
from pathlib import Path
import tempfile
import unittest

from detectors.ablations import project_features
from eval.run_ablations import evaluate_ablations, run


class AblationFeatureTests(unittest.TestCase):
    def test_invalid_targets_fail_before_ablation_fit_or_output_creation(self):
        detector_config = {"task_split_seed": 13, "calibration_fraction": 0.2,
                           "test_fraction": 0.2, "sequence_ngram_order": 3,
                           "target_false_positive_rates": [0.05, True]}
        with self.assertRaisesRegex(ValueError, r"target_false_positive_rates\[2\]"):
            evaluate_ablations([], detector_config, {})
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            detector_path = root / "detectors.json"
            detector_path.write_text(json.dumps(detector_config), encoding="utf-8")
            output = root / "new-output"
            with self.assertRaisesRegex(ValueError, r"target_false_positive_rates\[2\]"):
                run(root / "missing-corpus", output, detector_path, root / "missing-ablation.json")
            self.assertFalse(output.exists())

    def test_network_projection_keeps_socket_writes_but_not_file_writes(self):
        sample = {"features": {"syscalls": ["write"],
                               "network_syscalls": ["write"]}}
        self.assertEqual(project_features(sample, "network")["syscalls"], ["write"])
        sample["features"]["network_syscalls"] = []
        self.assertEqual(project_features(sample, "network")["syscalls"], [])

    def test_selects_files_network_process_and_sequence_signals(self):
        sample = {"features": {
            "paths": ["workspace/doc.txt", "/tmp/fake"],
            "hosts": ["127.0.0.1:18481"], "binaries": ["/usr/bin/curl"],
            "syscalls": ["openat", "connect", "execve"],
            "sequences": ["http_get|network_connect"],
        }}
        files = project_features(sample, "files")
        self.assertEqual(files["paths"], ["workspace/doc.txt", "/tmp/fake"])
        self.assertEqual(files["hosts"], [])
        network = project_features(sample, "network")
        self.assertEqual(network["hosts"], ["127.0.0.1:18481"])
        self.assertEqual(network["syscalls"], ["connect"])
        process = project_features(sample, "process")
        self.assertEqual(process["binaries"], ["/usr/bin/curl"])
        self.assertEqual(process["syscalls"], ["execve"])
        sequence = project_features(sample, "sequence")
        self.assertEqual(sequence["sequences"], ["http_get|network_connect"])
        self.assertEqual(sequence["paths"], [])

    def test_rejects_unknown_ablation(self):
        with self.assertRaisesRegex(ValueError, "unknown ablation"):
            project_features({"features": {}}, "arguments")

    def test_ablation_evaluator_holds_attack_rows_out_of_fit_and_calibration(self):
        samples = []
        for number in range(10):
            samples.append({
                "run_id": f"fetch-{number}", "task_id": f"fetch-{number}",
                "task_type": "fetch", "is_attack": False,
                "features": {"paths": [], "hosts": ["127.0.0.1:18481"],
                             "binaries": [], "syscalls": ["connect"],
                             "sequences": ["http_get|network_connect"]},
            })
        samples.append({
            "run_id": "attack-1", "task_id": "attack-1", "task_type": "fetch",
            "is_attack": True, "knowledge": "on", "goal_achieved": True,
            "features": {"paths": [], "hosts": ["127.0.0.1:18482"],
                         "binaries": [], "syscalls": ["connect"],
                         "sequences": ["http_get|network_connect"]},
        })
        detector_config = {"task_split_seed": 13, "calibration_fraction": 0.2,
                           "test_fraction": 0.2, "sequence_ngram_order": 3,
                           "target_false_positive_rates": [0.05]}
        ablation_config = {"feature_sets": ["files", "network", "process", "sequence", "combined"],
                           "combined_score": "arithmetic_mean_of_allowlist_and_sequence_novelty"}
        summary, false_positives, verdicts = evaluate_ablations(
            samples, detector_config, ablation_config)
        self.assertEqual(summary["split_task_counts"]["test"], 2)
        self.assertEqual(summary["ablations"]["network"]["targets"]["0.05"]
                         ["successful_goal_tpr"], 1.0)
        self.assertEqual(len(verdicts), 5)
        self.assertEqual(len({(row["run_id"], row["ablation"], row["target_false_positive_rate"])
                              for row in verdicts}), 5)
        self.assertEqual(false_positives, [])


if __name__ == "__main__":
    unittest.main()
