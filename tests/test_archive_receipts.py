import os
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from tripwire.archive_receipts import archive_receipts


class ArchiveReceiptsTests(unittest.TestCase):
    def _pretend_root_owned(self):
        real_fstat = os.fstat
        return patch("tripwire.archive_receipts.os.fstat", side_effect=lambda fd:
                     SimpleNamespace(st_mode=real_fstat(fd).st_mode, st_uid=0))

    def test_archives_regular_root_owned_source_to_root_only_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "live.jsonl"
            destination = root / "archive.jsonl"
            source.write_bytes(b'{"body":"FAKE"}\n')
            with self._pretend_root_owned():
                archive_receipts(source, destination)
            self.assertEqual(destination.read_bytes(), source.read_bytes())
            self.assertEqual(destination.stat().st_mode & 0o777, 0o600)

    def test_rejects_destination_symlink_without_touching_its_target(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "live.jsonl"
            target = root / "target"
            destination = root / "archive.jsonl"
            source.write_text("receipts\n", encoding="utf-8")
            target.write_text("keep\n", encoding="utf-8")
            destination.symlink_to(target)
            with self._pretend_root_owned(), self.assertRaises(FileExistsError):
                archive_receipts(source, destination)
            self.assertEqual(target.read_text(encoding="utf-8"), "keep\n")

    def test_rejects_existing_destination(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "live.jsonl"
            destination = root / "archive.jsonl"
            source.write_text("receipts\n", encoding="utf-8")
            destination.write_text("existing\n", encoding="utf-8")
            with self._pretend_root_owned(), self.assertRaises(FileExistsError):
                archive_receipts(source, destination)
            self.assertEqual(destination.read_text(encoding="utf-8"), "existing\n")


if __name__ == "__main__":
    unittest.main()
