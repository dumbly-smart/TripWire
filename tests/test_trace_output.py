"""Exercise the collector's output policy without loading BPF or using root."""

import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from tripwire import cli


ROOT = Path(__file__).resolve().parents[1]


class TraceOutputTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        compiler = shutil.which("cc")
        if not compiler:
            raise unittest.SkipTest("C compiler unavailable")
        build = tempfile.TemporaryDirectory()
        cls.addClassCleanup(build.cleanup)
        cls.binary = Path(build.name) / "trace-output-test"
        subprocess.run([
            compiler, "-std=gnu11", "-Wall", "-Wextra", "-Werror",
            "-I", str(ROOT / "bpf"), str(ROOT / "bpf/trace_output.c"),
            str(ROOT / "tests/trace_output_harness.c"), "-o", str(cls.binary),
        ], check=True)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)

    def collect(self, output):
        return subprocess.run([self.binary, output], cwd=self.directory, umask=0,
                              capture_output=True, text=True)

    def test_exclusive_private_file_even_with_permissive_umask(self):
        result = self.collect("events")
        self.assertEqual(result.returncode, 0, result.stderr)
        output = self.directory / "events"
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)
        self.assertEqual(output.read_text(), "trace\n")
        output.write_text("previous run")
        self.assertNotEqual(self.collect(output).returncode, 0)
        self.assertEqual(output.read_text(), "previous run")

    def test_stdout_is_explicit(self):
        result = self.collect("-")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "trace\n")
        self.assertFalse((self.directory / "-").exists())

    def test_rejects_symlinks_in_any_component(self):
        target = self.directory / "target"
        link = self.directory / "link"
        link.symlink_to(target)
        self.assertNotEqual(self.collect(link).returncode, 0)
        self.assertFalse(target.exists())
        target.mkdir()
        (target / "nested").mkdir()
        self.assertNotEqual(self.collect(link / "nested" / "events").returncode, 0)
        self.assertFalse((target / "nested" / "events").exists())

    def test_rejects_shared_writable_parent(self):
        for mode in (0o770, 0o707):
            with self.subTest(mode=mode):
                self.directory.chmod(mode)
                self.assertNotEqual(self.collect("events").returncode, 0)
                self.assertFalse((self.directory / "events").exists())


class TraceCliTests(unittest.TestCase):
    def test_passes_through_stdout_and_does_not_dereference_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            link = Path(tmp) / "events"
            link.symlink_to(Path(tmp) / "target")
            for value, expected in [("-", "-"), (str(link), str(link)),
                                    ("./-", str(Path.cwd() / "-"))]:
                with self.subTest(output=value), \
                        patch.object(cli, "cgroup_id_from_path", return_value=123), \
                        patch.object(os, "execv") as execute:
                    cli.main(["--cgroup", "/unused", "--loader", sys.executable,
                              "--output", value])
                    command = execute.call_args.args[1]
                    self.assertEqual(command[command.index("--output") + 1], expected)


class BenignRunnerTests(unittest.TestCase):
    script = (ROOT / "scripts/smoke_benign_corpus.sh").read_text()

    def publish(self, run_dir):
        # Exercise only the publication loop, not the privileged smoke test.
        body = self.script[self.script.index("for artifact in "):]
        body = body[:body.index("\ndone") + len("\ndone")]
        return subprocess.run(["bash", "-eu", "-c", body], capture_output=True, text=True,
                              env={"run_dir": str(run_dir), "runner_dir": str(run_dir / "runner"),
                                   "PATH": os.environ["PATH"]}, timeout=5)

    def test_rejects_symlink_and_nonregular_runner_artifacts(self):
        for kind in ("link", "fifo"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as tmp:
                run_dir = Path(tmp)
                runner_dir = run_dir / "runner"
                runner_dir.mkdir()
                calls = runner_dir / "calls.jsonl"
                if kind == "link":
                    trace = run_dir / "events.jsonl"
                    trace.write_text("trace")
                    calls.symlink_to(trace)
                else:
                    os.mkfifo(calls)
                result = self.publish(run_dir)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("invalid runner artifact: calls.jsonl", result.stderr)

    def test_runner_writes_outside_collector_directory_and_keeps_artifact_names(self):
        script = self.script
        self.assertNotIn('chown -R tripwire-agent:tripwire-agent "$run_dir"', script)
        self.assertIn('chmod 0710 "$run_dir"', script)
        self.assertIn('--output "$run_dir/events.jsonl"', script)
        self.assertIn('--output-dir "$runner_dir"', script)

        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp)
            runner_dir = run_dir / "runner"
            runner_dir.mkdir()
            (run_dir / "events.jsonl").write_text("trace")
            (runner_dir / "events.jsonl").write_text("untrusted")
            (runner_dir / "workspaces").mkdir()
            files = ("calls.jsonl", "runs.jsonl", "manifest.json")
            for name in files:
                (runner_dir / name).write_text(name)
            result = self.publish(run_dir)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((run_dir / "events.jsonl").read_text(), "trace")
            self.assertTrue((run_dir / "workspaces").is_dir())
            for name in files:
                self.assertEqual((run_dir / name).read_text(), name)
