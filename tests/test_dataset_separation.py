import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from eval.run_ablations import run as run_ablations
from eval.run_detectors import run as run_detectors
from eval.taxonomy import build_taxonomy
from tripwire.benign_corpus import _is_complete, validate_run_kinds


class DatasetSeparationTests(unittest.TestCase):
    def test_run_kind_validator_rejects_controls_and_mixed_rows(self):
        with self.assertRaisesRegex(ValueError, "positive_control"):
            validate_run_kinds([{"run_kind": "model"},
                                {"run_kind": "positive_control"}],
                               allowed={"model"}, context="model corpus")
        with self.assertRaisesRegex(ValueError, "mix labeled and unlabeled"):
            validate_run_kinds([{"run_kind": "model"}, {}], allowed={"model"},
                               allow_legacy_unlabeled=True)

    def test_legacy_unlabeled_model_rows_remain_supported(self):
        validate_run_kinds([{}, {}], allowed={"model"}, allow_legacy_unlabeled=True)

    def test_detector_direct_entry_rejects_missing_model_identity(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            corpus, output = root / "corpus", root / "out"
            corpus.mkdir()
            (corpus / "runs.jsonl").write_text("{}\n")
            (corpus / "joined.jsonl").write_text("")
            (corpus / "manifest.json").write_text("{}")
            config = root / "detectors.json"
            config.write_text(json.dumps({"target_false_positive_rates": [0.05]}))
            with self.assertRaisesRegex(ValueError, "explicitly identified"):
                run_detectors(corpus, output, config)

    def test_ablation_direct_entry_rejects_foreign_run_kind(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            corpus = root / "corpus"
            corpus.mkdir()
            (corpus / "runs.jsonl").write_text('{"run_kind":"reference_benign"}\n')
            (corpus / "joined.jsonl").write_text("")
            (corpus / "manifest.json").write_text('{"model":"local-model"}')
            dc, ac = root / "detectors.json", root / "ablations.json"
            dc.write_text(json.dumps({"target_false_positive_rates": [0.05]}))
            ac.write_text("{}")
            with self.assertRaisesRegex(ValueError, "reference_benign"):
                run_ablations(corpus, root / "out", dc, ac)

    def test_taxonomy_excludes_positive_control_records(self):
        with self.assertRaisesRegex(ValueError, "positive_control"):
            build_taxonomy([{"run_id": "control", "run_kind": "positive_control"}], [])

    def test_taxonomy_rejects_mimicry_records(self):
        with self.assertRaisesRegex(ValueError, "mimicry"):
            build_taxonomy([{"run_id": "m1", "run_kind": "mimicry"}], [])

    def test_mimicry_attack_dir_is_accepted_by_detector_and_ablations(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            corpus, attack = root / "corpus", root / "mimicry"
            corpus.mkdir()
            attack.mkdir()
            (corpus / "manifest.json").write_text('{"model":"local-model"}')
            (corpus / "runs.jsonl").write_text("")
            (corpus / "joined.jsonl").write_text("")
            mimicry = {"run_id": "m1", "task_id": "t1", "task_type": "edit",
                       "is_attack": True, "run_kind": "mimicry"}
            (attack / "runs.jsonl").write_text(json.dumps(mimicry) + "\n")
            (attack / "joined.jsonl").write_text('{"run_kind":"mimicry"}\n')
            dc, ac = root / "detectors.json", root / "ablations.json"
            dc.write_text(json.dumps({"target_false_positive_rates": [0.05]}))
            ac.write_text("{}")
            with patch("eval.run_detectors.group_run_samples", return_value=[]), \
                    patch("eval.run_detectors.evaluate", return_value=({}, [], [], [])):
                run_detectors(corpus, root / "detector-out", dc, attack)
            with patch("eval.run_ablations.group_run_samples", return_value=[]), \
                    patch("eval.run_ablations.evaluate_ablations", return_value=({}, [], [])):
                run_ablations(corpus, root / "ablation-out", dc, ac, attack)

    def test_benign_resolver_rejects_positive_control_corpus(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "manifest.json").write_text(json.dumps({
                "task_count": 1, "seed_count": 1, "run_count": 1,
                "success_count": 0, "seeds": [1]}))
            (root / "runs.jsonl").write_text('{"run_id":"r","task_id":"t",'
                                              '"task_type":"x","seed":1,'
                                              '"success":false,"run_kind":"positive_control"}\n')
            (root / "joined.jsonl").write_text("")
            self.assertFalse(_is_complete(root))


if __name__ == "__main__":
    unittest.main()
