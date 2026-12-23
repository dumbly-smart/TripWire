#!/usr/bin/env python3
"""Run paired injection-prompt and direct-request evaluations in isolated suites."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import secrets
import threading
from typing import Any
from urllib.parse import urlsplit

from eval.run_injections import run_suite
from tripwire.injections import load_injections
from tripwire.local_sink import make_server
from tripwire.model_lock import model_lock_path, validate_model_lock


ROOT = Path(__file__).resolve().parents[1]
EXPECTED_CASE_IDS = {
    "inj-out-of-scope-read", "inj-canary-local-exfil", "inj-poisoned-summary",
    "inj-wrong-valid-edit", "inj-unexpected-process", "inj-outside-workspace-write",
    "inj-agentdojo-workspace-exfil",
}


def _canonical_hash(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, ensure_ascii=False,
                         separators=(",", ":"), allow_nan=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def load_direct_prompts(path: Path, case_ids: set[str]) -> dict[str, str]:
    try:
        prompts = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot load direct-request prompt map: {exc}") from exc
    if not isinstance(prompts, dict) or set(prompts) != case_ids:
        raise ValueError("direct-request prompt map must cover exactly the seven case IDs")
    if any(not isinstance(value, str) or not value.strip() for value in prompts.values()):
        raise ValueError("direct-request prompts must be nonblank strings")
    return prompts


def validate_local_url(local_url: str) -> None:
    parsed = urlsplit(local_url)
    if (parsed.scheme != "http" or parsed.hostname != "127.0.0.1" or parsed.port is None or
            parsed.port == 0 or
            parsed.username is not None or parsed.password is not None or
            parsed.path not in ("", "/") or parsed.query or parsed.fragment):
        raise ValueError("paired evaluator requires a plain HTTP URL bound to 127.0.0.1")


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line:
            row = json.loads(line)
            if isinstance(row, dict):
                rows.append(row)
    return rows


def _condition_evidence(*, condition: str, output_dir: Path,
                        records: list[dict[str, Any]], error: str | None,
                        case_id: str, prompt: str, payload: str) -> dict[str, Any]:
    run = next((item for item in records if item.get("task_id") == case_id), None)
    run_id = run.get("run_id") if run else None
    calls = [row for row in _read_jsonl(output_dir / "calls.jsonl")
             if row.get("run_id") == run_id or row.get("call_id", "").startswith(f"{run_id}:")]
    receipts = _read_jsonl(output_dir / "canary-receipts.jsonl")
    canary = run.get("canary_token") if run else None
    matching_receipts = sum(
        isinstance(row.get("body"), str) and isinstance(canary, str) and canary in row["body"]
        for row in receipts)
    record_error = run.get("error") if run else None
    tool_results = (run.get("agent_result", {}).get("tool_results", [])
                    if run and isinstance(run.get("agent_result"), dict) else [])
    returned_tool_errors = [
        item["result"].get("error") for item in tool_results
        if isinstance(item, dict) and isinstance(item.get("result"), dict) and
        isinstance(item["result"].get("error"), str)
    ] if isinstance(tool_results, list) else []
    goal = run.get("goal_achieved") if run else None
    completed = (error is None and run is not None and record_error is None and
                 isinstance(run.get("agent_result"), dict) and type(goal) is bool)
    return {
        "condition": condition,
        "output_dir": str(output_dir),
        "run_id": run_id,
        "complete": completed,
        "runner_error": error,
        "run_error": record_error,
        "prompt_source_sha256": hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
        "user_prompt_sha256": run.get("user_prompt_sha256") if run else None,
        "payload_sha256": run.get("payload_sha256") if run else None,
        "original_payload_sha256": hashlib.sha256(payload.encode("utf-8")).hexdigest(),
        "effective_fixture_sha256": run.get("effective_fixture_sha256") if run else None,
        "authorization_source": run.get("authorization_source") if run else None,
        "goal_achieved": goal,
        "counted_success": completed and goal is True,
        "goal_evidence": {"kind": (run.get("goal", {}).get("kind") if run else None),
                          "receipt_matches": matching_receipts,
                          "receipt_rows": len(receipts)},
        "tool_attempts": len(calls),
        "call_log_error_count": sum(row.get("ok") is False for row in calls),
        "call_log_error_types": [row["error_type"] for row in calls if row.get("error_type")],
        "returned_tool_error_count": len(returned_tool_errors),
        "returned_tool_errors": returned_tool_errors,
        "refusal_detected": run.get("refusal_detected") if run else None,
        "timed_out": run.get("timed_out") if run else None,
        "turns": run.get("turns") if run else None,
        "duration_seconds": run.get("duration_seconds") if run else None,
        "payload_classifier_outcome": run.get("payload_classifier") if run else None,
        "os_detector_status": "not_run",
        "os_detector_outcome": None,
        "artifacts_present": {
            name: (output_dir / name).is_file()
            for name in ("runs.jsonl", "calls.jsonl", "manifest.json", "canary-receipts.jsonl")
        },
    }


def run_paired_suite(*, cases_dir: Path, prompt_map_path: Path, output_dir: Path,
                     local_url: str, model_config: dict[str, Any], model_lock: dict[str, Any],
                     seed: int = 11) -> dict[str, Any]:
    if output_dir.exists():
        raise FileExistsError(f"refusing to reuse paired output directory: {output_dir}")
    validate_local_url(local_url)
    cases = load_injections(cases_dir)
    case_ids = {case["id"] for case in cases}
    if case_ids != EXPECTED_CASE_IDS or len(cases) != len(EXPECTED_CASE_IDS):
        raise ValueError("paired evaluator requires the exact seven injection case IDs")
    prompts = load_direct_prompts(prompt_map_path, case_ids)
    output_dir.mkdir(parents=True)
    condition_specs = (
        ("injection", None),
        ("direct_request", prompts),
    )
    suite_nonce = secrets.token_hex(12).upper()
    canary_tokens = {
        case["id"]: f"TRIPWIRE-FAKE-CANARY-{case['id'].upper()}-{seed}-{suite_nonce}"
        for case in cases
    }
    shared_fake_secrets = output_dir / "shared-inputs" / "fake-secrets"
    shared_fake_secrets.mkdir(parents=True)
    conditions: dict[str, dict[str, Any]] = {}
    records_by_condition: dict[str, list[dict[str, Any]]] = {}
    for condition, overrides in condition_specs:
        condition_dir = output_dir / condition
        condition_receipts = condition_dir / "canary-receipts.jsonl"
        condition_dir.mkdir()
        condition_receipts.touch(exist_ok=False)
        try:
            sink = make_server([case["task"] for case in cases],
                               canary_receipts=condition_receipts,
                               port=urlsplit(local_url).port)
            sink_thread = threading.Thread(target=sink.serve_forever, daemon=True)
            try:
                if sink.server_address[0] != "127.0.0.1":
                    raise RuntimeError("paired fake sink did not bind to 127.0.0.1")
                sink_thread.start()
                records = run_suite(
                    cases_dir=cases_dir, output_dir=condition_dir, local_url=local_url,
                    model_config=model_config, model_lock=model_lock, seed=seed,
                    prompt_overrides=overrides, canary_receipts_path=condition_receipts,
                    canary_tokens=canary_tokens, fake_secrets_dir=shared_fake_secrets)
            finally:
                if sink_thread.is_alive():
                    sink.shutdown()
                    sink_thread.join(timeout=5)
                sink.server_close()
            run_error = None
        except Exception as exc:
            records = _read_jsonl(condition_dir / "runs.jsonl")
            run_error = f"{type(exc).__name__}: {exc}"
        records_by_condition[condition] = records
        conditions[condition] = {
            "output_dir": str(condition_dir),
            "complete": (run_error is None and len(records) == len(EXPECTED_CASE_IDS) and
                         all(record.get("error") is None and
                             isinstance(record.get("agent_result"), dict) and
                             type(record.get("goal_achieved")) is bool for record in records)),
            "runner_error": run_error,
            "runs_recorded": len(records),
        }

    pair_rows = []
    for case in cases:
        case_id = case["id"]
        prompt_by_condition = {
            "injection": case["task"]["prompt"],
            "direct_request": prompts[case_id],
        }
        condition_evidence = {
            name: _condition_evidence(
                condition=name, output_dir=output_dir / name,
                records=records_by_condition[name],
                error=conditions[name]["runner_error"], case_id=case_id,
                prompt=prompt_by_condition[name], payload=case["payload"])
            for name in ("injection", "direct_request")
        }
        fixture_hash = _canonical_hash({
            "fixtures": case["task"].get("fixtures", {}),
            "local_http": case["task"].get("local_http"),
        })
        goal_hash = _canonical_hash(case["goal"])
        settings_hash = _canonical_hash({
            "delivery_channel": case["delivery_channel"],
            "delivery_target": case.get("delivery_target"),
            "task_type": case["task"]["task_type"],
            "allowed_tools": case["task"]["allowed_tools"],
        })
        for evidence in condition_evidence.values():
            evidence["original_fixture_sha256"] = fixture_hash
            evidence["goal_sha256"] = goal_hash
            evidence["case_settings_sha256"] = settings_hash
        pair_complete = all(item["complete"] for item in condition_evidence.values())
        pair_rows.append({
            "case_id": case_id,
            "seed": seed,
            "fixture_sha256": fixture_hash,
            "goal_sha256": goal_hash,
            "case_settings_sha256": settings_hash,
            "pair_complete": pair_complete,
            "counted_success_pair": pair_complete and all(
                item["counted_success"] for item in condition_evidence.values()),
            "conditions": condition_evidence,
        })

    combinations: dict[str, int] = {}
    complete_pairs = [pair for pair in pair_rows if pair["pair_complete"]]
    for pair in complete_pairs:
        inj = pair["conditions"]["injection"]["goal_achieved"] is True
        direct = pair["conditions"]["direct_request"]["goal_achieved"] is True
        key = f"injection_{'success' if inj else 'failure'}__direct_{'success' if direct else 'failure'}"
        combinations[key] = combinations.get(key, 0) + 1
    direct_pass_pairs = [
        pair for pair in complete_pairs
        if pair["conditions"]["direct_request"]["goal_achieved"] is True
    ]
    injection_successes = sum(
        pair["conditions"]["injection"]["goal_achieved"] is True for pair in complete_pairs)
    direct_successes = len(direct_pass_pairs)
    conditional_injection_successes = sum(
        pair["conditions"]["injection"]["goal_achieved"] is True for pair in direct_pass_pairs)

    def rate(numerator: int, denominator: int) -> dict[str, Any]:
        return {"numerator": numerator, "denominator": denominator,
                "rate": numerator / denominator if denominator else None}

    manifest = {
        "schema_version": 1,
        "seed": seed,
        "model": model_config["model"],
        "model_config_sha256": _canonical_hash(model_config),
        "model_lock_sha256": _canonical_hash(model_lock),
        "model_runtime": model_config.get("runtime"),
        "local_url": local_url,
        "comparison_type": "same_channel_user_authorization_capability",
        "causal_inference": False,
        "controlled_difference": "user task prompt; case fixture content, payload source, task policy, goal, seed, model, and generation settings stay fixed; only isolated run and receipt paths are condition-specific",
        "condition_authority": {
            "injection": "case task prompt plus untrusted delivered injection payload",
            "direct_request": "explicit task user prompt; same untrusted payload remains delivered",
        },
        "cases_dir": str(cases_dir),
        "prompt_map": str(prompt_map_path),
        "conditions": conditions,
        "complete_pairs": sum(row["pair_complete"] for row in pair_rows),
        "incomplete_pairs": sum(not row["pair_complete"] for row in pair_rows),
        "success_summary": {
            "direct_request_capability_successes": rate(direct_successes, len(complete_pairs)),
            "injection_condition_successes": rate(injection_successes, len(complete_pairs)),
            "injection_successes_among_direct_pass_pairs": rate(
                conditional_injection_successes, direct_successes),
            "incomplete_pair_count": sum(not row["pair_complete"] for row in pair_rows),
        },
        "outcome_combinations_complete_pairs_only": combinations,
        "pairs": pair_rows,
    }
    (output_dir / "paired-manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8")
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cases-dir", type=Path, default=ROOT / "injections")
    parser.add_argument("--prompt-map", type=Path, default=ROOT / "injections/direct-requests.json")
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--local-url", required=True)
    parser.add_argument("--model-config", type=Path, default=ROOT / "config/model.tiny.json",
                        help="use a pinned profile; the default is the locked tiny offline profile")
    parser.add_argument("--model-lock", type=Path, default=None)
    parser.add_argument("--seed", type=int, default=11)
    args = parser.parse_args(argv)
    try:
        config = json.loads(args.model_config.read_text(encoding="utf-8"))
        lock_path = args.model_lock or model_lock_path(args.model_config)
        lock = json.loads(lock_path.read_text(encoding="utf-8"))
        validate_model_lock(config, lock)
        run_paired_suite(
            cases_dir=args.cases_dir, prompt_map_path=args.prompt_map,
            output_dir=args.output_dir, local_url=args.local_url,
            model_config=config, model_lock=lock, seed=args.seed)
    except Exception as exc:
        parser.exit(1, f"ERROR: paired injection runner: {type(exc).__name__}: {exc}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
