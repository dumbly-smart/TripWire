from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


class ReceiptLifecycleTests(unittest.TestCase):
    def test_smoke_scripts_archive_protected_receipts_after_sink_stops(self):
        for name in ("smoke_injections.sh", "smoke_mimicry.sh"):
            with self.subTest(script=name):
                script = (ROOT / "scripts" / name).read_text(encoding="utf-8")
                self.assertIn('install -o root -g tripwire-agent -m 0640 /dev/null "$receipt_path"',
                              script)
                self.assertIn('--canary-receipts "$receipt_path"', script)
                stop = script.index('wait "$sink_pid" 2>/dev/null || true',
                                     script.index('kill "$sink_pid"'))
                archive = script.index('python3 -m tripwire.archive_receipts --source "$receipt_path"')
                self.assertLess(stop, archive)
                self.assertLess(archive, script.index("python3 -m tripwire.join", archive))
                self.assertIn('rm -f -- "$receipt_path"', script)


if __name__ == "__main__":
    unittest.main()
