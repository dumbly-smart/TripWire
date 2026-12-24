"""Join cgroup syscall records to logged tool calls using PID ancestry/time."""

from __future__ import annotations

import argparse
from collections import defaultdict
import json
import math
from pathlib import Path
from typing import Any, Iterable

from tripwire.events import iter_events


def _integer(record: dict[str, Any], key: str) -> int:
    value = record.get(key)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"field {key!r} must be a non-negative integer")
    return value


def _validate_calls(calls: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    validated = []
    ids = set()
    for line_number, original in enumerate(calls, 1):
        if not isinstance(original, dict):
            raise ValueError(f"call line {line_number}: record must be an object")
        call_record = dict(original)
        call_id = call_record.get("call_id")
        if not isinstance(call_id, str) or not call_id:
            raise ValueError(f"call line {line_number}: call_id must be a non-empty string")
        if call_id in ids:
            raise ValueError(f"call line {line_number}: duplicate call_id {call_id!r}")
        ids.add(call_id)
        for key in ("start_monotonic_ns", "end_monotonic_ns", "tool_pid", "cgroup_id"):
            _integer(call_record, key)
        if call_record["end_monotonic_ns"] < call_record["start_monotonic_ns"]:
            raise ValueError(f"call line {line_number}: end precedes start")
        if not isinstance(call_record.get("tool"), str) or not call_record["tool"]:
            raise ValueError(f"call line {line_number}: tool must be a non-empty string")
        call_record["events"] = []
        validated.append(call_record)
    return validated


def join_events(
    events: Iterable[dict[str, Any]],
    calls: Iterable[dict[str, Any]],
    *,
    late_event_grace_ms: float = 250.0,
) -> dict[str, Any]:
    """Assign each event once, or label it orphaned/ambiguous.

    A process_fork event's PID is the parent; child_pid becomes an ancestry edge.
    For each PID, only its latest observed birth at or before the current
    ancestry cutoff is considered. Each hop moves the cutoff back to that
    fork's timestamp, so PID reuse cannot splice together edges from different
    process lifetimes.
    """
    if isinstance(late_event_grace_ms, bool) or not isinstance(late_event_grace_ms, (int, float)):
        raise ValueError("late_event_grace_ms must be a non-negative finite number")
    if not math.isfinite(late_event_grace_ms) or late_event_grace_ms < 0:
        raise ValueError("late_event_grace_ms must be a non-negative finite number")
    grace_ns = int(late_event_grace_ms * 1_000_000)
    call_records = _validate_calls(calls)
    event_records = list(events)
    parents_by_child: dict[int, list[tuple[int, int, int]]] = defaultdict(list)
    for event in event_records:
        if event.get("type") == "process_fork":
            child_pid = event.get("child_pid")
            if isinstance(child_pid, int) and not isinstance(child_pid, bool) and child_pid > 0:
                parents_by_child[child_pid].append(
                    (event["pid"], event["monotonic_ns"], event["cgroup_id"])
                )
    for history in parents_by_child.values():
        history.sort(key=lambda edge: edge[1])

    def is_direct_child_fork(event: dict[str, Any], tool_pid: int,
                             cgroup_id: int) -> bool:
        """Accept a fork record as the birth of this tool root only once."""
        child_pid = event.get("child_pid")
        if (isinstance(child_pid, bool) or not isinstance(child_pid, int)
                or child_pid <= 0 or child_pid != tool_pid
                or event.get("type") != "process_fork"):
            return False
        history = parents_by_child.get(child_pid, ())
        eligible = [edge for edge in history if edge[1] <= event["monotonic_ns"]]
        if not eligible:
            return False
        latest_ns = eligible[-1][1]
        latest = [edge for edge in eligible if edge[1] == latest_ns]
        # Conflicting parents or cgroups at the latest birth make this PID's
        # lifetime ambiguous; do not use the event as a direct-root shortcut.
        return (latest_ns == event["monotonic_ns"]
                and len({parent for parent, _, _ in latest}) == 1
                and all(edge[2] == cgroup_id for edge in latest)
                and event["cgroup_id"] == cgroup_id)

    def ancestry_distance(pid: int, root_pid: int, at_ns: int, cgroup_id: int) -> int | None:
        current = pid
        cutoff = at_ns
        distance = 0
        visited = set()
        while True:
            if current == root_pid:
                return distance
            state = (current, cutoff)
            if state in visited:
                return None
            visited.add(state)

            eligible = [edge for edge in parents_by_child.get(current, ())
                        if edge[1] <= cutoff]
            if not eligible:
                return None
            latest_ns = eligible[-1][1]
            latest = [edge for edge in eligible if edge[1] == latest_ns]
            parents = {parent for parent, _, _ in latest}
            if len(parents) != 1 or any(edge[2] != cgroup_id for edge in latest):
                return None
            parent, fork_ns, _ = latest[0]
            current = parent
            cutoff = fork_ns
            distance += 1

    orphan_events = []
    ambiguous_events = []
    orphan_reason_counts: dict[str, int] = defaultdict(int)
    stats_records = 0
    for event in event_records:
        event_time = event.get("monotonic_ns")
        event_pid = event.get("pid")
        event_cgroup = event.get("cgroup_id")
        if any(isinstance(v, bool) or not isinstance(v, int) or v < 0
               for v in (event_time, event_pid, event_cgroup)):
            raise ValueError("event monotonic_ns, pid, and cgroup_id must be non-negative integers")
        if event.get("type") == "stats":
            stats_records += 1
            continue
        matches = []
        for call_record in call_records:
            if (call_record["cgroup_id"] != event_cgroup
                    or call_record["start_monotonic_ns"] > event_time
                    or event_time > call_record["end_monotonic_ns"] + grace_ns):
                continue
            direct_child = is_direct_child_fork(
                event, call_record["tool_pid"], event_cgroup)
            distance = (0 if direct_child else ancestry_distance(
                event_pid, call_record["tool_pid"], event_time, event_cgroup))
            if distance is not None:
                active = (call_record["start_monotonic_ns"] <= event_time
                          <= call_record["end_monotonic_ns"])
                matches.append((active, direct_child, distance, call_record))
        if len(matches) == 1:
            matches[0][3]["events"].append(event)
        elif len(matches) > 1:
            # A live call owns events in its own interval ahead of another
            # call's post-end grace window. Grace only extends attribution
            # when no active call matches.
            active_matches = [match for match in matches if match[0]]
            eligible = active_matches or matches
            best_direct = max(direct for _, direct, _, _ in eligible)
            eligible = [match for match in eligible if match[1] == best_direct]
            closest_distance = min(distance for _, _, distance, _ in eligible)
            closest = [record for _, _, distance, record in eligible
                       if distance == closest_distance]
            if len(closest) == 1:
                closest[0]["events"].append(event)
            else:
                ambiguous_events.append(event)
        else:
            same_cgroup = [record for record in call_records
                           if record["cgroup_id"] == event_cgroup]
            in_window = [record for record in same_cgroup
                         if record["start_monotonic_ns"] <= event_time
                         <= record["end_monotonic_ns"] + grace_ns]
            if not call_records:
                reason = "no_tool_calls"
            elif not same_cgroup:
                reason = "cgroup_mismatch"
            elif not in_window:
                reason = "outside_tool_window"
            else:
                reason = "unrelated_process"
            orphan_reason_counts[reason] += 1
            orphan_events.append({**event, "orphan_reason": reason})

    event_count = len(event_records) - stats_records
    orphan_count = len(orphan_events)
    ambiguous_count = len(ambiguous_events)
    assigned_count = event_count - orphan_count - ambiguous_count
    metrics = {
        "event_count": event_count,
        "stats_records": stats_records,
        "assigned_events": assigned_count,
        "orphan_events": orphan_count,
        "ambiguous_events": ambiguous_count,
        "orphan_event_rate": orphan_count / event_count if event_count else 0.0,
        "ambiguous_event_rate": ambiguous_count / event_count if event_count else 0.0,
        "orphan_reason_counts": dict(sorted(orphan_reason_counts.items())),
        "late_event_grace_ms": late_event_grace_ms,
    }
    return {
        "calls": call_records,
        "orphan_events": orphan_events,
        "ambiguous_events": ambiguous_events,
        "metrics": metrics,
    }


def _read_calls(path: Path) -> list[dict[str, Any]]:
    calls = []
    with path.open(encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"call line {line_number}: invalid JSON: {exc}") from exc
            calls.append(record)
    return calls


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    config_path = Path(__file__).resolve().parents[1] / "config/tripwire.json"
    config = json.loads(config_path.read_text(encoding="utf-8"))
    parser.add_argument("--events", required=True, type=Path)
    parser.add_argument("--calls", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--late-event-grace-ms", type=float,
                        default=config["late_event_grace_ms"])
    args = parser.parse_args(argv)
    try:
        with args.events.open(encoding="utf-8") as stream:
            events = list(iter_events(stream))
        result = join_events(events, _read_calls(args.calls),
                             late_event_grace_ms=args.late_event_grace_ms)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", encoding="utf-8") as stream:
        for call_record in result["calls"]:
            stream.write(json.dumps(call_record, sort_keys=True) + "\n")
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps({
        "metrics": result["metrics"],
        "orphan_events": result["orphan_events"],
        "ambiguous_events": result["ambiguous_events"],
    }, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result["metrics"], sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
