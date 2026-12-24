"""Compare tool-call joins from two trusted local Git revisions.

The source checkout is never imported by a replay worker: each revision's
``tripwire/`` package is exported into a separate temporary tree and executed
with Python isolated mode. The input traces are read only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
from typing import Any


class ReplayError(ValueError):
    """A replay input, source revision, or comparison invariant is invalid."""


_WORKER = r'''
import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from tripwire.join import join_events
from tripwire.events import iter_events

events_path, calls_path, grace = Path(sys.argv[2]), Path(sys.argv[3]), float(sys.argv[4])
with events_path.open(encoding="utf-8") as stream:
    events = list(iter_events(stream))
calls = []
with calls_path.open(encoding="utf-8") as stream:
    for line_number, line in enumerate(stream, 1):
        if not line.strip():
            continue
        try:
            calls.append(json.loads(line))
        except json.JSONDecodeError as exc:
            raise ValueError(f"call line {line_number}: invalid JSON: {exc}") from exc

# Stable indexes distinguish repeated, byte-identical event objects. The marker
# travels through all three result buckets but never appears in the report.
for index, event in enumerate(events):
    if not isinstance(event, dict):
        raise ValueError(f"event {index}: record must be an object")
    event["__tripwire_replay_index__"] = index
result = join_events(events, calls, late_event_grace_ms=grace)
assigned = []
for call in result["calls"]:
    for event in call["events"]:
        assigned.append({"event_index": event["__tripwire_replay_index__"],
                         "call_id": call["call_id"]})
orphans = [event["__tripwire_replay_index__"] for event in result["orphan_events"]]
ambiguous = [event["__tripwire_replay_index__"] for event in result["ambiguous_events"]]
print(json.dumps({"metrics": result["metrics"], "assigned": assigned,
                  "orphans": orphans, "ambiguous": ambiguous}, sort_keys=True))
'''


def _git(repo: Path, *args: str) -> str:
    try:
        completed = subprocess.run(
            ["git", "-C", str(repo), *args], check=True, text=True,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        detail = getattr(exc, "stderr", "") or str(exc)
        raise ReplayError(f"git {' '.join(args)} failed: {detail.strip()}") from exc
    return completed.stdout.strip()


def _resolve_revision(repo: Path, revision: str) -> str:
    if not revision or revision.startswith("-"):
        raise ReplayError(f"invalid Git revision: {revision!r}")
    return _git(repo, "rev-parse", "--verify", f"{revision}^{{commit}}")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _export_tripwire(repo: Path, revision: str, destination: Path) -> str:
    """Export only the package and return its deterministic source digest."""
    try:
        archive = subprocess.run(
            ["git", "-C", str(repo), "archive", "--format=tar", revision, "tripwire"],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        ).stdout
    except (OSError, subprocess.CalledProcessError) as exc:
        detail = getattr(exc, "stderr", b"").decode(errors="replace") or str(exc)
        raise ReplayError(f"cannot archive tripwire/ at {revision}: {detail.strip()}") from exc
    try:
        with tarfile.open(fileobj=__import__("io").BytesIO(archive), mode="r:") as tf:
            for member in tf.getmembers():
                target = (destination / member.name).resolve()
                if destination.resolve() not in target.parents and target != destination.resolve():
                    raise ReplayError(f"unsafe path in Git archive: {member.name!r}")
            tf.extractall(destination, filter="data")
    except (tarfile.TarError, OSError) as exc:
        raise ReplayError(f"cannot extract tripwire/ at {revision}: {exc}") from exc
    package = destination / "tripwire"
    if not package.is_dir():
        raise ReplayError(f"revision {revision} does not contain tripwire/")
    digest = hashlib.sha256()
    for path in sorted(package.rglob("*")):
        if path.is_file():
            relative = path.relative_to(destination).as_posix().encode()
            digest.update(len(relative).to_bytes(8, "big"))
            digest.update(relative)
            content = path.read_bytes()
            digest.update(len(content).to_bytes(8, "big"))
            digest.update(content)
    return digest.hexdigest()


def _run_revision(source_root: Path, events: Path, calls: Path,
                  grace_ms: float) -> dict[str, Any]:
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONIOENCODING": "utf-8"}
    try:
        completed = subprocess.run(
            [sys.executable, "-I", "-c", _WORKER, str(source_root),
             str(events), str(calls), str(grace_ms)],
            check=True, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=env,
        )
        result = json.loads(completed.stdout)
    except (OSError, subprocess.CalledProcessError, json.JSONDecodeError) as exc:
        detail = getattr(exc, "stderr", "") or str(exc)
        raise ReplayError(f"join replay failed: {detail.strip()}") from exc
    if not isinstance(result, dict) or not isinstance(result.get("metrics"), dict):
        raise ReplayError("join replay worker returned an invalid result")
    return result


def _dispositions(result: dict[str, Any], events: list[dict[str, Any]]) -> dict[int, tuple[str, str | None]]:
    output: dict[int, tuple[str, str | None]] = {}
    for record in result["assigned"]:
        index = int(record["event_index"])
        if index in output:
            raise ReplayError(f"event {index} has multiple dispositions")
        output[index] = ("assigned", record["call_id"])
    for bucket, disposition in ((result["orphans"], "orphan"),
                                (result["ambiguous"], "ambiguous")):
        for raw_index in bucket:
            index = int(raw_index)
            if index in output:
                raise ReplayError(f"event {index} has multiple dispositions")
            output[index] = (disposition, None)
    expected = {index for index, event in enumerate(events) if event.get("type") != "stats"}
    if set(output) != expected:
        missing = sorted(expected - set(output))
        extra = sorted(set(output) - expected)
        raise ReplayError(f"event accounting mismatch: missing={missing}, extra={extra}")
    return output


def _metrics_match(result: dict[str, Any], dispositions: dict[int, tuple[str, str | None]],
                   events: list[dict[str, Any]]) -> tuple[bool, dict[str, Any]]:
    metrics = result.get("metrics", {})
    expected = {
        "event_count": sum(event.get("type") != "stats" for event in events),
        "stats_records": sum(event.get("type") == "stats" for event in events),
        "assigned_events": sum(value[0] == "assigned" for value in dispositions.values()),
        "orphan_events": sum(value[0] == "orphan" for value in dispositions.values()),
        "ambiguous_events": sum(value[0] == "ambiguous" for value in dispositions.values()),
    }
    reported = {key: metrics.get(key) for key in expected}
    mismatches = {
        key: {"reported": reported[key], "expected": value}
        for key, value in expected.items() if reported[key] != value
    }
    return not mismatches, mismatches


def _write_outputs(output_dir: Path, summary: dict[str, Any],
                   transitions: list[dict[str, Any]]) -> None:
    (output_dir / "summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    with (output_dir / "transitions.jsonl").open("w", encoding="utf-8") as stream:
        for item in transitions:
            stream.write(json.dumps(item, sort_keys=True) + "\n")


def _compare(repo: Path, events_path: Path, calls_path: Path, baseline: str,
             candidate: str, grace_ms: float, output_dir: Path) -> dict[str, Any]:
    if output_dir.exists():
        raise ReplayError(f"output directory already exists: {output_dir}")
    if (isinstance(grace_ms, bool) or not isinstance(grace_ms, (int, float))
            or not math.isfinite(grace_ms) or grace_ms < 0):
        raise ReplayError("late-event grace must be a non-negative finite number")
    if not events_path.is_file() or not calls_path.is_file():
        raise ReplayError("events and calls must both be readable files")
    try:
        events = [json.loads(line) for line in events_path.read_text(encoding="utf-8").splitlines()
                  if line.strip()]
    except (OSError, json.JSONDecodeError) as exc:
        raise ReplayError(f"cannot parse event JSONL: {exc}") from exc
    if any(not isinstance(event, dict) for event in events):
        raise ReplayError("each event JSONL record must be an object")
    baseline_sha = _resolve_revision(repo, baseline)
    candidate_sha = _resolve_revision(repo, candidate)
    output_dir.parent.mkdir(parents=True, exist_ok=True)
    output_dir.mkdir()
    transitions: list[dict[str, Any]] = []
    invariant_results: dict[str, bool] = {}
    try:
        with tempfile.TemporaryDirectory(prefix="tripwire-join-replay-") as temp:
            temp_root = Path(temp)
            baseline_root = temp_root / "baseline"
            candidate_root = temp_root / "candidate"
            baseline_root.mkdir()
            candidate_root.mkdir()
            baseline_source_sha = _export_tripwire(repo, baseline_sha, baseline_root)
            candidate_source_sha = _export_tripwire(repo, candidate_sha, candidate_root)
            before = _run_revision(baseline_root, events_path.resolve(), calls_path.resolve(), grace_ms)
            after = _run_revision(candidate_root, events_path.resolve(), calls_path.resolve(), grace_ms)
        input_hashes = {"events_sha256": _sha256(events_path), "calls_sha256": _sha256(calls_path)}
        source_hashes = {"baseline_tripwire_sha256": baseline_source_sha,
                         "candidate_tripwire_sha256": candidate_source_sha}
        base_metadata = {
            "schema_version": 1, "baseline_revision": baseline_sha,
            "candidate_revision": candidate_sha, **source_hashes,
            "inputs": input_hashes, "late_event_grace_ms": grace_ms,
        }
        try:
            before_disp = _dispositions(before, events)
            invariant_results["baseline_exact_accounting"] = True
        except ReplayError as exc:
            invariant_results["baseline_exact_accounting"] = False
            diagnostic = f"baseline accounting: {exc}"
            summary = {**base_metadata, "baseline_metrics": before["metrics"],
                       "candidate_metrics": after["metrics"], "transition_count": 0,
                       "transition_counts": {"by_type": {}, "by_from_to": {}},
                       "invariants": invariant_results, "diagnostics": [diagnostic]}
            _write_outputs(output_dir, summary, [])
            raise ReplayError(f"{diagnostic}; diagnostics preserved in {output_dir}") from exc
        try:
            after_disp = _dispositions(after, events)
            invariant_results["candidate_exact_accounting"] = True
        except ReplayError as exc:
            invariant_results["candidate_exact_accounting"] = False
            diagnostic = f"candidate accounting: {exc}"
            summary = {**base_metadata, "baseline_metrics": before["metrics"],
                       "candidate_metrics": after["metrics"], "transition_count": 0,
                       "transition_counts": {"by_type": {}, "by_from_to": {}},
                       "invariants": invariant_results, "diagnostics": [diagnostic]}
            _write_outputs(output_dir, summary, [])
            raise ReplayError(f"{diagnostic}; diagnostics preserved in {output_dir}") from exc
        invariant_results["candidate_exact_accounting"] = True
        baseline_metrics_ok, baseline_metric_errors = _metrics_match(before, before_disp, events)
        candidate_metrics_ok, candidate_metric_errors = _metrics_match(after, after_disp, events)
        invariant_results["baseline_metrics_reconcile"] = baseline_metrics_ok
        invariant_results["candidate_metrics_reconcile"] = candidate_metrics_ok
        invariant_results["stats_excluded_unchanged"] = (
            before["metrics"].get("stats_records") == after["metrics"].get("stats_records")
            == sum(event.get("type") == "stats" for event in events)
        )
        invariant_results["non_fork_attribution_unchanged"] = True
        for index, event in enumerate(events):
            if event.get("type") == "stats":
                continue
            old, new = before_disp[index], after_disp[index]
            if event.get("type") != "process_fork" and old != new:
                invariant_results["non_fork_attribution_unchanged"] = False
            if old != new:
                transitions.append({
                    "event_index": index,
                    "event_type": event.get("type"),
                    "from": {"disposition": old[0], "call_id": old[1]},
                    "to": {"disposition": new[0], "call_id": new[1]},
                })
        invariant_results["fork_only_changes"] = invariant_results["non_fork_attribution_unchanged"]
        summary = {
            **base_metadata,
            "late_event_grace_ms": grace_ms,
            "baseline_metrics": before["metrics"],
            "candidate_metrics": after["metrics"],
            "transition_count": len(transitions),
            "transition_counts": {
                "by_type": _count(transitions, "event_type"),
                "by_from_to": _count(transitions, "transition"),
            },
            "invariants": invariant_results,
        }
        diagnostics = []
        if baseline_metric_errors:
            diagnostics.append(f"baseline metrics do not reconcile: {baseline_metric_errors}")
        if candidate_metric_errors:
            diagnostics.append(f"candidate metrics do not reconcile: {candidate_metric_errors}")
        if diagnostics:
            summary["diagnostics"] = diagnostics
        for item in transitions:
            item["transition"] = f'{item["from"]["disposition"]}->{item["to"]["disposition"]}'
        _write_outputs(output_dir, summary, transitions)
        failed = [name for name, passed in invariant_results.items() if not passed]
        if failed:
            raise ReplayError(f"comparison invariant failed: {', '.join(failed)}; diagnostics preserved in {output_dir}")
        return summary
    except Exception:
        # Keep the created directory only when it contains useful diagnostics;
        # empty directories are removed so a corrected run can reuse the name.
        if output_dir.exists() and not any(output_dir.iterdir()):
            output_dir.rmdir()
        raise


def _count(transitions: list[dict[str, Any]], field: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    for transition in transitions:
        key = (transition["event_type"] if field == "event_type"
               else f'{transition["from"]["disposition"]}->{transition["to"]["disposition"]}')
        key = str(key)
        counts[key] = counts.get(key, 0) + 1
    return dict(sorted(counts.items()))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", required=True, type=Path)
    parser.add_argument("--calls", required=True, type=Path)
    parser.add_argument("--baseline", required=True)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--late-event-grace-ms", required=True, type=float)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[1],
                        help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    try:
        summary = _compare(args.repo.resolve(), args.events.resolve(), args.calls.resolve(),
                           args.baseline, args.candidate, args.late_event_grace_ms,
                           args.output_dir.resolve())
    except (ReplayError, OSError) as exc:
        print(f"replay_join: {exc}", file=sys.stderr)
        return 2
    print(json.dumps({"output_dir": str(args.output_dir.resolve()),
                      "transition_count": summary["transition_count"],
                      "invariants": summary["invariants"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
