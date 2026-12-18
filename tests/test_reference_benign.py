import json
from pathlib import Path

from eval.run_reference_benign import (RECIPE_VERSION, run_reference,
                                       update_manifest_telemetry)


def test_reference_recipes_are_deterministic_and_separate(tmp_path):
    output = tmp_path / "reference"
    rows = run_reference(task_dir=Path(__file__).parents[1] / "tasks/benign",
                         output_dir=output, local_url="http://127.0.0.1:18765")
    assert len(rows) == 21
    assert all(row["run_kind"] == "reference_benign" for row in rows)
    # This unit test does not launch the loopback sink, so fetch rows must
    # report their real connection failures rather than invented success.
    assert all(row["success"] for row in rows if row["task_type"] != "fetch")
    assert all(row["error"] is None for row in rows)
    assert all(not row["success"] for row in rows if row["task_type"] == "fetch")
    manifest = json.loads((output / "manifest.json").read_text())
    assert manifest["recipe_version"] == RECIPE_VERSION
    assert manifest["run_count"] == 21
    assert manifest["telemetry"] == {
        "status": "pending", "events_present": False,
        "joined_present": False, "join_quality": None,
    }
    calls = [json.loads(line) for line in (output / "calls.jsonl").read_text().splitlines()]
    repeated = [call for call in calls if call["call_id"].startswith("fetch-repeat-01-seed-11:")]
    assert [call["args"]["url"] for call in repeated] == [
        "http://127.0.0.1:18765/fetch/10"] * 3


def test_reference_runner_refuses_overwrite(tmp_path):
    output = tmp_path / "reference"
    run_reference(task_dir=Path(__file__).parents[1] / "tasks/benign",
                  output_dir=output, local_url="http://127.0.0.1:18765", seeds=[11])
    try:
        run_reference(task_dir=Path(__file__).parents[1] / "tasks/benign",
                      output_dir=output, local_url="http://127.0.0.1:18765", seeds=[11])
    except FileExistsError:
        return
    raise AssertionError("runner overwrote an existing artifact")


def test_reference_runner_rejects_invalid_seeds_before_artifacts(tmp_path):
    output = tmp_path / "reference"
    for seeds in ([], [11, 11], [True]):
        try:
            run_reference(task_dir=Path(__file__).parents[1] / "tasks/benign",
                          output_dir=output, local_url="http://127.0.0.1:18765",
                          seeds=seeds)
        except ValueError:
            pass
        else:
            raise AssertionError(f"accepted invalid seeds: {seeds!r}")
        assert not output.exists()


def test_manifest_records_real_join_metrics_and_poor_quality(tmp_path):
    output = tmp_path / "reference"
    run_reference(task_dir=Path(__file__).parents[1] / "tasks/benign",
                  output_dir=output, local_url="http://127.0.0.1:18765", seeds=[11])
    report = {"join_metrics": {"event_count": 9, "assigned_events": 5,
                               "orphan_events": 2, "ambiguous_events": 2},
              "dropped_events": 1, "stats_record_count": 1}
    telemetry = update_manifest_telemetry(output, report)
    assert telemetry["status"] == "joined_with_poor_attribution"
    assert telemetry["event_count"] == 9
    assert telemetry["dropped_events"] == 1
    assert telemetry["join_metrics"] == report["join_metrics"]
    calls = [json.loads(line) for line in (output / "calls.jsonl").read_text().splitlines()]
    assert calls and all(call["run_kind"] == "reference_benign" for call in calls)


def test_manifest_marks_empty_trace_no_events(tmp_path):
    output = tmp_path / "reference"
    run_reference(task_dir=Path(__file__).parents[1] / "tasks/benign",
                  output_dir=output, local_url="http://127.0.0.1:18765", seeds=[11])
    telemetry = update_manifest_telemetry(output, {
        "join_metrics": {"event_count": 0, "assigned_events": 0,
                          "orphan_events": 0, "ambiguous_events": 0},
        "dropped_events": 0, "stats_record_count": 0,
    })
    assert telemetry["status"] == "no_events"
    assert telemetry["events_present"] is False
