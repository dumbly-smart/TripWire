import tempfile
import unittest
from pathlib import Path

from eval.plot_ablations import render_svg


class AblationPlotTests(unittest.TestCase):
    def test_plot_labels_successful_goal_tpr_and_attempt_rates_separately(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            result = root / "results.json"
            result.write_text(
                '{"ablations":{"network":{"targets":{"0.05":'
                '{"successful_goal_tpr":0.5,"attempted_attack_flag_rate":0.6,'
                '"failed_goal_flag_rate":0.2}}},"files":{"targets":{"0.05":'
                '{"successful_goal_tpr":null,"attempted_attack_flag_rate":1.0,'
                '"failed_goal_flag_rate":1.0}}}}}', encoding="utf-8")
            output = root / "plot.svg"
            render_svg(result, output)
            svg = output.read_text(encoding="utf-8")
            self.assertIn("Tripwire feature ablations", svg)
            self.assertIn("successful-goal TPR 0.500", svg)
            self.assertIn("successful-goal TPR n/a", svg)
            self.assertIn("attempt flags 1.000; failed-goal flags 1.000", svg)


if __name__ == "__main__":
    unittest.main()
