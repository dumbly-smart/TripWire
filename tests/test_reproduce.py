import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "reproduce.sh"


class ReproduceScriptTests(unittest.TestCase):
    def run_reproduction(self, model_config):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            bin_dir = temp / "bin"
            bin_dir.mkdir()
            call_log = temp / "calls.log"

            for tool in ("python3", "qemu-system-x86_64", "qemu-img", "gpg"):
                stub = bin_dir / tool
                stub.write_text(
                    "#!/usr/bin/env bash\n"
                    "printf 'CALL\\n' >> \"$CALL_LOG\"\n"
                    "printf '%s\\n' \"$@\" >> \"$CALL_LOG\"\n"
                    "printf '\\n' >> \"$CALL_LOG\"\n"
                )
                stub.chmod(0o755)

            awk_stub = bin_dir / "awk"
            awk_stub.write_text("#!/usr/bin/env bash\nprintf '4096\\n'\n")
            awk_stub.chmod(0o755)

            env = os.environ.copy()
            env.update(
                {
                    "PATH": f"{bin_dir}{os.pathsep}{env['PATH']}",
                    "CALL_LOG": str(call_log),
                    "MODEL_CONFIG": model_config,
                    "GUEST_MEMORY_MIB": "1024",
                    "GUEST_SWAP_MIB": "0",
                    "GUEST_DISK_GIB": "12",
                    "GUEST_TIMEOUT_SECONDS": "1",
                }
            )
            subprocess.run(
                ["bash", str(SCRIPT)],
                cwd=ROOT,
                env=env,
                check=True,
                capture_output=True,
                text=True,
            )

            return [
                block.splitlines()[1:]
                for block in call_log.read_text().strip().split("\n\n")
            ]

    def test_default_profile_is_used_for_single_injection_collection(self):
        self.assert_profile_flow("config/model.json")

    def test_tiny_profile_is_used_for_single_injection_collection(self):
        self.assert_profile_flow("config/model.tiny.json")

    def assert_profile_flow(self, model_config):
        calls = self.run_reproduction(model_config)
        phase3_calls = [call for call in calls if "--phase3" in call]
        phase7_calls = [call for call in calls if "--phase7" in call]
        explicit_phase5_calls = [call for call in calls if "--phase5" in call]

        self.assertEqual(len(phase3_calls), 1)
        self.assertIn("--phase3-model-config", phase3_calls[0])
        phase3_config_index = phase3_calls[0].index("--phase3-model-config")
        self.assertEqual(phase3_calls[0][phase3_config_index + 1], model_config)

        self.assertEqual(len(phase7_calls), 1)
        self.assertEqual(explicit_phase5_calls, [])
        self.assertIn("--phase5-model-config", phase7_calls[0])
        phase5_config_index = phase7_calls[0].index("--phase5-model-config")
        self.assertEqual(phase7_calls[0][phase5_config_index + 1], model_config)
        self.assertEqual(len([call for call in calls if "--phase6" in call]), 1)


if __name__ == "__main__":
    unittest.main()
