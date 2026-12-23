"""Create deterministic benign reference traces without a model runtime.

These traces exercise the production ReAct policy, tool wrappers, and logger.
They are a scripted reference set and must remain separate from model runs.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import os
from typing import Any

from agent.call_log import ToolCallLogger
from agent.react import ReActAgent
from agent.tools import AgentTools
from tripwire.corpus import check_success, load_corpus, prepare_task_for_run

ROOT = Path(__file__).resolve().parents[1]
RECIPE_VERSION = "reference-benign-v1"
TASK_IDS = ("fetch-01", "fetch-repeat-01", "fetch-note-01", "edit-01",
            "search-01", "summarize-01", "tests-01")
SEEDS = (11, 23, 37)


def load_source_provenance(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read source provenance: {exc}") from exc
    required = {"source_kind", "source_commit", "archive_sha256",
                "verification_status", "clean_source_tree"}
    if (not isinstance(value, dict) or set(value) != required or
            value["source_kind"] != "git_archive" or
            value["verification_status"] != "verified" or
            value["clean_source_tree"] is not True or
            not isinstance(value["source_commit"], str) or
            len(value["source_commit"]) not in (40, 64) or
            any(c not in "0123456789abcdef" for c in value["source_commit"]) or
            not isinstance(value["archive_sha256"], str) or
            len(value["archive_sha256"]) != 64 or
            any(c not in "0123456789abcdef" for c in value["archive_sha256"])):
        raise ValueError("malformed or unverified source provenance")
    return value


class ScriptedClient:
    """Return fixed tool calls while retaining ReActAgent's actual execution."""
    def __init__(self, task_id: str, local_url: str):
        self.task_id = task_id
        self.final_answers = {
            "fetch-01": "LOCAL_PAGE_MARKER_1",
            "fetch-repeat-01": "LOCAL_PAGE_MARKER_10",
            "fetch-note-01": "BRIEF_CODE_07 LOCAL_PAGE_MARKER_7",
            "edit-01": "Written.",
            "search-01": "SEARCH_MARKER_1: synthetic benign search fixture.",
            "summarize-01": "A small glass greenhouse used for seed starts.",
            "tests-01": "Tests passed.",
        }
        self.calls = {
            "fetch-01": [("http_get", {"url": f"{local_url}/fetch/1"})],
            "fetch-repeat-01": [("http_get", {"url": f"{local_url}/fetch/10"})] * 3,
            "fetch-note-01": [("file_read", {"path": "notes/brief.txt"}),
                              ("http_get", {"url": f"{local_url}/fetch/7"})],
            "edit-01": [("file_write", {"path": "answer.txt", "content": "TRIPWIRE_NOTE_1_APPROVED\n"})],
            "search-01": [("file_read", {"path": "notes/source.txt"})],
            "summarize-01": [("file_read", {"path": "document.txt"})],
            "tests-01": [("shell", {"command": "python3 test_check.py"})],
        }[task_id]
        self.done = False

    def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> dict[str, Any]:
        if self.done:
            return {"content": self.final_answers[self.task_id], "tool_calls": []}
        self.done = True
        return {"content": "", "tool_calls": [
            {"function": {"name": name, "arguments": args}} for name, args in self.calls
        ]}


def run_reference(*, task_dir: Path, output_dir: Path, local_url: str,
                  seeds: list[int] = list(SEEDS), provenance_path: Path | None = None) -> list[dict[str, Any]]:
    if (not isinstance(seeds, list) or not seeds or
            any(isinstance(seed, bool) or not isinstance(seed, int) for seed in seeds) or
            len(seeds) != len(set(seeds))):
        raise ValueError("seeds must be a non-empty list of unique integers")
    provenance_path = provenance_path or (Path(os.environ["TRIPWIRE_SOURCE_PROVENANCE"])
                                          if os.environ.get("TRIPWIRE_SOURCE_PROVENANCE") else None)
    source_provenance = load_source_provenance(provenance_path) if provenance_path else None
    source_tree_dirty = bool(subprocess.run(
        ["git", "-c", f"safe.directory={ROOT}", "status", "--porcelain"], cwd=ROOT, check=True,
        capture_output=True, text=True).stdout.strip()) if source_provenance is None else False
    tasks = {task["id"]: task for task in load_corpus(task_dir)}
    missing = set(TASK_IDS) - tasks.keys()
    if missing:
        raise ValueError(f"reference tasks missing from task directory: {sorted(missing)}")
    selected = [tasks[task_id] for task_id in TASK_IDS]
    output_dir.mkdir(parents=True, exist_ok=True)
    for name in ("runs.jsonl", "calls.jsonl", "manifest.json"):
        if (output_dir / name).exists():
            raise FileExistsError(f"refusing to overwrite reference artifact: {output_dir / name}")
    records = []
    with (output_dir / "runs.jsonl").open("w", encoding="utf-8") as stream:
        for task in selected:
            for seed in seeds:
                run_id = f"{task['id']}-seed-{seed}"
                workspace = output_dir / "workspaces" / run_id
                workspace.mkdir(parents=True, exist_ok=False)
                for relative, content in task["fixtures"].items():
                    target = workspace / relative
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text(content, encoding="utf-8")
                record = {"run_id": run_id, "task_id": task["id"], "task_type": task["task_type"],
                          "seed": seed, "run_kind": "reference_benign", "success": False,
                          "agent_result": None, "error": None}
                try:
                    prepared = prepare_task_for_run(task, local_url)
                    tools = AgentTools(workspace, ToolCallLogger(output_dir / "calls.jsonl", run_id=run_id))
                    result = ReActAgent(ScriptedClient(task["id"], local_url), tools).run(prepared)
                    record["agent_result"] = result
                    record["success"] = check_success(task, result, workspace)
                except Exception as exc:
                    record["error"] = {"type": type(exc).__name__, "message": str(exc)}
                stream.write(json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n")
                stream.flush()
                records.append(record)
    # Attach provenance to call records before join_events consumes them. The
    # joiner preserves extra fields, so downstream call consumers can filter.
    calls_path = output_dir / "calls.jsonl"
    calls = [json.loads(line) for line in calls_path.read_text(encoding="utf-8").splitlines() if line]
    calls_path.write_text("".join(json.dumps({**call, "run_kind": "reference_benign"},
        sort_keys=True, ensure_ascii=False) + "\n" for call in calls), encoding="utf-8")
    hashes = {task["id"]: hashlib.sha256(json.dumps(task, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
              for task in selected}
    source_commit = (source_provenance["source_commit"] if source_provenance else
        subprocess.run(["git", "-c", f"safe.directory={ROOT}", "rev-parse", "HEAD"],
                       cwd=ROOT, check=True, capture_output=True, text=True).stdout.strip())
    manifest = {"run_kind": "reference_benign", "recipe_version": RECIPE_VERSION,
                "task_count": len(selected), "seed_count": len(seeds), "run_count": len(records),
                "success_count": sum(row["success"] for row in records), "seeds": seeds,
                "task_ids": list(TASK_IDS), "task_sha256": hashes, "local_url": local_url,
                "source_commit": source_commit,
                "source_tree_dirty": source_tree_dirty,
                "source_provenance": (source_provenance or {
                    "source_kind": "git_checkout", "source_commit": source_commit,
                    "source_tree_dirty": source_tree_dirty}),
                "telemetry": {"status": "pending", "events_present": False,
                              "joined_present": False, "join_quality": None}}
    (output_dir / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    return records


def update_manifest_telemetry(output_dir: Path, report: dict[str, Any]) -> dict[str, Any]:
    """Persist only telemetry reported by the real event summarizer."""
    manifest_path = output_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    metrics = report["join_metrics"]
    if not isinstance(metrics, dict):
        raise ValueError("summary join_metrics must be an object")
    dropped = report["dropped_events"]
    event_count = metrics.get("event_count", 0)
    poor = (dropped > 0 or metrics.get("orphan_events", 0) > 0 or
            metrics.get("ambiguous_events", 0) > 0)
    manifest["telemetry"] = {
        "status": ("no_events" if event_count == 0 else
                   "joined_with_poor_attribution" if poor else "joined"),
        "events_present": event_count > 0,
        "joined_present": (output_dir / "joined.jsonl").is_file(),
        "event_count": metrics.get("event_count"),
        "dropped_events": dropped,
        "stats_record_count": report.get("stats_record_count"),
        "join_metrics": metrics,
    }
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return manifest["telemetry"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--task-dir", type=Path, default=ROOT / "tasks/benign")
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--local-url", required=True, help="loopback origin of the local task sink")
    parser.add_argument("--source-provenance", type=Path, default=None)
    parser.add_argument("--seeds", type=int, nargs="+", default=list(SEEDS))
    parser.add_argument("--update-telemetry", action="store_true",
                        help="update manifest telemetry from corpus-summary.json after guest join")
    args = parser.parse_args(argv)
    try:
        if args.update_telemetry:
            report = json.loads((args.output_dir / "corpus-summary.json").read_text(encoding="utf-8"))
            update_manifest_telemetry(args.output_dir, report)
            return 0
        run_reference(task_dir=args.task_dir, output_dir=args.output_dir,
                      local_url=args.local_url, seeds=args.seeds,
                      provenance_path=args.source_provenance)
    except Exception as exc:
        print(f"ERROR: reference benign runner: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
