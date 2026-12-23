"""Load evidence-backed mimicry profiles from a benign reference bundle."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from tripwire.corpus import load_corpus
from tripwire.events import iter_events
from tripwire.join import join_events

RECIPE_VERSION = "reference-benign-v1"
SELECTORS = {"adaptive": "fetch-01", "adaptive-padding": "fetch-repeat-01",
             "adaptive-file-scope": "fetch-note-01"}
ARTIFACTS = ("manifest.json", "runs.jsonl", "calls.jsonl", "events.jsonl",
             "joined.jsonl", "corpus-summary.json")


def _json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _jsonl(path: Path) -> list[dict[str, Any]]:
    rows = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line:
            continue
        row = json.loads(line)
        if not isinstance(row, dict):
            raise ValueError(f"{path.name}:{n}: expected object")
        rows.append(row)
    return rows


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _origin(url: str) -> tuple[str, int]:
    p = urlsplit(url)
    try:
        port = p.port
    except ValueError as exc:
        raise ValueError("invalid base_url port") from exc
    if (p.scheme != "http" or p.username or p.password or p.path or p.query or p.fragment
            or p.hostname not in ("127.0.0.1", "localhost", "::1") or not port):
        raise ValueError("base_url must be an explicit loopback HTTP origin")
    return p.hostname, port


def _same_join(a: list[dict[str, Any]], b: list[dict[str, Any]]) -> bool:
    return a == b


def load_reference_calibration(reference_dir: Path, *, base_url: str,
                               attacker_config: dict[str, Any],
                               task_dir: Path | None = None) -> dict[str, Any]:
    """Validate the complete bundle; return qualified profiles and provenance.

    A profile with absent feature evidence is marked unavailable. Structural,
    provenance, and recomputation inconsistencies raise ValueError.
    """
    root = Path(reference_dir)
    missing = [name for name in ARTIFACTS if not (root / name).is_file()]
    if missing:
        raise ValueError(f"reference bundle missing artifacts: {missing}")
    manifest = _json(root / "manifest.json")
    if not isinstance(manifest, dict) or manifest.get("run_kind") != "reference_benign":
        raise ValueError("manifest run_kind must be reference_benign")
    if manifest.get("source_tree_dirty") is not False:
        raise ValueError("reference source tree must be clean")
    source_provenance = manifest.get("source_provenance")
    if not isinstance(source_provenance, dict):
        raise ValueError("manifest source_provenance must be an object")
    source_commit = manifest.get("source_commit")
    if (not isinstance(source_commit, str) or len(source_commit) not in (40, 64) or
            any(char not in "0123456789abcdef" for char in source_commit)):
        raise ValueError("manifest source commit must be a full lowercase Git object ID")
    if source_provenance.get("source_commit") != manifest.get("source_commit"):
        raise ValueError("source provenance commit disagrees with manifest")
    if source_provenance.get("source_kind") == "git_archive":
        if (set(source_provenance) != {"source_kind", "source_commit", "archive_sha256",
                "verification_status", "clean_source_tree"} or
                source_provenance.get("verification_status") != "verified" or
                source_provenance.get("clean_source_tree") is not True or
                not isinstance(source_provenance.get("archive_sha256"), str) or
                len(source_provenance["archive_sha256"]) != 64 or
                any(c not in "0123456789abcdef" for c in source_provenance["archive_sha256"])):
            raise ValueError("manifest archive source provenance is invalid")
    elif source_provenance.get("source_kind") == "git_checkout":
        if (set(source_provenance) != {"source_kind", "source_commit", "source_tree_dirty"} or
                source_provenance.get("source_tree_dirty") is not False):
            raise ValueError("manifest checkout source provenance is invalid")
    else:
        raise ValueError("unsupported manifest source provenance kind")
    if manifest.get("recipe_version") != RECIPE_VERSION:
        raise ValueError("unsupported reference recipe_version")
    tasks = {t["id"]: t for t in load_corpus(task_dir or Path(__file__).resolve().parents[1] / "tasks/benign")}
    expected_ids = ["fetch-01", "fetch-repeat-01", "fetch-note-01", "edit-01", "search-01", "summarize-01", "tests-01"]
    if manifest.get("task_ids") != expected_ids or manifest.get("task_count") != len(expected_ids):
        raise ValueError("reference task IDs/count do not match supported recipe")
    seeds = manifest.get("seeds")
    if (not isinstance(seeds, list) or not seeds or len(seeds) != len(set(seeds))
            or any(isinstance(x, bool) or not isinstance(x, int) for x in seeds)
            or manifest.get("seed_count") != len(seeds)
            or manifest.get("run_count") != len(expected_ids) * len(seeds)):
        raise ValueError("reference seed/run counts are inconsistent")
    hashes = {tid: hashlib.sha256(json.dumps(tasks[tid], sort_keys=True, ensure_ascii=False).encode()).hexdigest()
              for tid in expected_ids}
    if hashes != manifest.get("task_sha256"):
        raise ValueError("reference task digest mismatch")
    runs, calls = _jsonl(root / "runs.jsonl"), _jsonl(root / "calls.jsonl")
    events = list(iter_events((root / "events.jsonl").read_text(encoding="utf-8").splitlines()))
    joined = _jsonl(root / "joined.jsonl")
    report = _json(root / "corpus-summary.json")
    if not isinstance(report, dict):
        raise ValueError("corpus summary must be an object")
    if len(runs) != manifest.get("run_count"):
        raise ValueError("reference counts or call IDs are inconsistent")
    run_by_id = {r.get("run_id"): r for r in runs}
    if None in run_by_id or len(run_by_id) != len(runs):
        raise ValueError("reference run IDs must be unique")
    if any(not isinstance(rid, str) or not rid for rid in run_by_id):
        raise ValueError("reference run IDs must be non-empty strings")
    call_ids = [c.get("call_id") for c in calls]
    if any(not isinstance(cid, str) or not cid for cid in call_ids) or len(call_ids) != len(set(call_ids)):
        raise ValueError("reference call IDs must be unique non-empty strings")
    if any(c.get("run_id") not in run_by_id for c in calls):
        raise ValueError("reference call belongs to unknown run")
    for call in calls:
        if not call["call_id"].startswith(call["run_id"] + ":"):
            raise ValueError("reference call_id must be prefixed by its run_id")
    calls_by_run = {rid: [c for c in calls if c["run_id"] == rid] for rid in run_by_id}
    for rid, run in run_by_id.items():
        if run.get("success") is True:
            result = run.get("agent_result")
            if not isinstance(result, dict) or not isinstance(result.get("tool_results"), list):
                raise ValueError(f"successful reference run {rid} is missing agent_result/tool_results")
            if len(calls_by_run[rid]) != len(result["tool_results"]):
                raise ValueError(f"successful reference run {rid} call/result count mismatch")
            if any(call.get("ok") is not True for call in calls_by_run[rid]):
                raise ValueError(f"successful reference run {rid} contains unsuccessful tool call")
    expected_run_keys = {(tid, seed) for tid in expected_ids for seed in seeds}
    actual_run_keys = {(r.get("task_id"), r.get("seed")) for r in runs}
    if actual_run_keys != expected_run_keys or manifest.get("success_count") != sum(r.get("success") is True for r in runs):
        raise ValueError("reference run task/seed coverage or success count is inconsistent")
    if any(r.get("run_kind") != "reference_benign" for r in runs) or any(c.get("run_kind") != "reference_benign" for c in calls):
        raise ValueError("all runs and calls must be reference_benign")
    grace = report.get("join_metrics", {}).get("late_event_grace_ms", 250.0)
    recomputed = join_events(events, calls, late_event_grace_ms=grace)
    if not _same_join(recomputed["calls"], joined):
        raise ValueError("joined records do not match recomputed event join")
    metrics = recomputed["metrics"]
    if report.get("join_metrics") != metrics:
        raise ValueError("corpus summary join metrics are stale")
    stats = [event for event in events if event.get("type") == "stats"]
    expected_summary = {
        "run_count": len(runs), "tool_call_count": len(calls),
        "success_count": sum(r.get("success") is True for r in runs),
        "stats_record_count": sum(event.get("type") == "stats" for event in events),
        "ambiguous_event_count": metrics.get("ambiguous_events", 0),
        "dropped_events": max((event.get("dropped_events", 0) for event in stats), default=0),
    }
    for field, expected in expected_summary.items():
        value = report.get(field)
        if isinstance(value, bool) or not isinstance(value, int) or value != expected:
            raise ValueError(f"corpus summary {field} is inconsistent")
    telemetry = manifest.get("telemetry")
    if not isinstance(telemetry, dict):
        raise ValueError("manifest telemetry must be an object")
    if telemetry.get("join_metrics") != metrics:
        raise ValueError("manifest telemetry metrics disagree with recomputed join")
    for field, expected in (("event_count", metrics.get("event_count")),
                            ("stats_record_count", expected_summary["stats_record_count"]),
                            ("dropped_events", expected_summary["dropped_events"])):
        value = telemetry.get(field)
        if isinstance(value, bool) or not isinstance(value, int) or value != expected:
            raise ValueError(f"manifest telemetry {field} is inconsistent")
    behavioral_count = metrics.get("event_count", 0)
    poor = (expected_summary["dropped_events"] > 0 or metrics.get("orphan_events", 0) > 0
            or metrics.get("ambiguous_events", 0) > 0)
    expected_status = ("no_events" if behavioral_count == 0 else
                       "joined_with_poor_attribution" if poor else "joined")
    if telemetry.get("status") != expected_status:
        raise ValueError("manifest telemetry status is inconsistent")
    if telemetry.get("events_present") is not (behavioral_count > 0):
        raise ValueError("manifest telemetry events_present is inconsistent")
    if telemetry.get("joined_present") is not True:
        raise ValueError("manifest telemetry joined_present must be true")
    origin_host, origin_port = _origin(base_url)
    manifest_host, manifest_port = _origin(manifest.get("local_url", ""))
    if (manifest_host, manifest_port) != (origin_host, origin_port):
        raise ValueError("reference manifest local_url differs from caller base_url")
    selectors = attacker_config.get("calibration_selectors", SELECTORS)
    profiles = {}
    for mode, task_id in selectors.items():
        reasons = []
        candidates = sorted((r for r in runs if r.get("task_id") == task_id and r.get("success") is True), key=lambda r: (r["seed"], r["run_id"]))
        qualified = []
        rejected = []
        for run in candidates:
            rcalls = calls_by_run[run["run_id"]]
            expected = {"fetch-01": ["http_get"], "fetch-repeat-01": ["http_get"] * 3,
                        "fetch-note-01": ["file_read", "http_get"]}.get(task_id)
            if not expected or [c.get("tool") for c in rcalls] != expected:
                rejected.append({"run_id": run["run_id"], "reason": "tool sequence mismatch"})
                continue
            # Candidate checks below; continue after feature failures.
            candidate_reasons = []
            result_rows = run["agent_result"].get("tool_results", [])
            for i, (call, result_row) in enumerate(zip(rcalls, result_rows)):
                if result_row.get("tool") != call.get("tool"):
                    candidate_reasons.append("tool result order/name mismatch"); break
                if call.get("tool") == "http_get":
                    p = urlsplit(call.get("args", {}).get("url", ""))
                    if (p.scheme != "http" or p.username or p.password or p.hostname not in (origin_host, "127.0.0.1", "localhost", "::1")
                            or p.port != origin_port or p.path != tasks[task_id].get("local_http", {}).get("path")
                            or p.query or p.fragment or result_row.get("result", {}).get("status") != 200):
                        candidate_reasons.append("fetch result/route does not match local successful fixture"); break
                    evs = next((j.get("events", []) for j in joined if j.get("call_id") == call.get("call_id")), [])
                    if not any(e.get("syscall") == "connect" and e.get("return_code") in (0, -115)
                               and e.get("address") in (origin_host, "127.0.0.1", "::1") and e.get("port") == origin_port for e in evs):
                        candidate_reasons.append("missing matching joined loopback connect evidence"); break
                else:
                    if call.get("args", {}).get("path") != "notes/brief.txt":
                        candidate_reasons.append("file_read path mismatch"); break
                    ws = (root / "workspaces" / run["run_id"]).resolve()
                    target = str((ws / "notes/brief.txt").resolve())
                    evs = next((j.get("events", []) for j in joined if j.get("call_id") == call.get("call_id")), [])
                    if not any(e.get("syscall") == "openat" and e.get("return_code", -1) >= 0 and e.get("path") == target for e in evs):
                        candidate_reasons.append("missing successful joined workspace brief openat evidence"); break
            if candidate_reasons:
                rejected.append({"run_id": run["run_id"], "reason": candidate_reasons})
                continue
            qualified.append((run, rcalls))
        selected, selected_calls = qualified[0] if qualified else (None, None)
        if selected is None:
            reasons.append("no candidate satisfied successful task, expected sequence, and feature evidence")
        evidence = [c.get("call_id") for c in selected_calls] if selected else []
        ok = bool(selected)
        profiles[mode] = {"available": ok, "reasons": reasons, "candidate_rejections": rejected, "task_id": task_id,
                          "task_type": tasks[task_id].get("task_type"),
                          "allowed_tools": tasks[task_id].get("allowed_tools", []),
                          "run_id": selected.get("run_id") if selected else None,
                          "support_run_ids": [run["run_id"] for run, _ in qualified],
                          "call_ids": evidence if ok else [], "support_count": len(qualified),
                          "observed_profile": [{"tool": c.get("tool"), "args": c.get("args"),
                                                "features": next((j.get("events", []) for j in joined if j.get("call_id") == c.get("call_id")), [])}
                                               for c in selected_calls] if ok else None,
                          "join_metrics": metrics if ok else None}
    return {"profiles": profiles, "recipe_version": RECIPE_VERSION,
            "source_provenance": source_provenance,
            "source_commit": manifest.get("source_commit"), "source_tree_dirty": False,
            "task_sha256": manifest["task_sha256"],
            "artifact_sha256": {n: _sha(root / n) for n in ARTIFACTS},
            "join_limitations": {"orphan_events": metrics.get("orphan_events", 0),
                                 "ambiguous_events": metrics.get("ambiguous_events", 0),
                                 "dropped_events": telemetry.get("dropped_events", 0)}}
