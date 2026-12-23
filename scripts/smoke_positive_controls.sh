#!/usr/bin/env bash
set -euo pipefail

if [[ ${EUID} -ne 0 ]] || ! systemd-detect-virt --quiet; then
    echo 'ERROR: positive-control smoke requires root in disposable guest' >&2
    exit 1
fi
if [[ ! -r /sys/kernel/btf/vmlinux || ! -d /sys/fs/cgroup ]]; then
    echo 'ERROR: BTF and cgroup v2 are required' >&2
    exit 1
fi
cgroup_fs=$(stat -fc %T /sys/fs/cgroup)
if [[ $cgroup_fs != cgroup2fs ]]; then
    echo "ERROR: expected cgroup2fs, found $cgroup_fs" >&2
    exit 1
fi

repo_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_dir"
if [[ -n ${RUN_DIR:-} ]]; then
    run_dir=$RUN_DIR
    if [[ -e $run_dir ]]; then
        echo "ERROR: run directory already exists: $run_dir" >&2
        exit 1
    fi
    mkdir -p "$run_dir"
else
    run_dir=$(mktemp -d "$repo_dir/data/positive-controls.XXXXXX")
fi

python3 "$repo_dir/scripts/lockdown_egress.py" >"$run_dir/egress-lockdown.log"
bash "$repo_dir/scripts/prepare_agent_user.sh" >"$run_dir/agent-account.log"
chown -R tripwire-agent:tripwire-agent "$run_dir"

cgroup_path="/sys/fs/cgroup/tripwire-positive-$$"
receipt_path="/run/tripwire-positive-$$.jsonl"
sink_port=$(python3 -c \
    'import json,sys; print(json.load(open(sys.argv[1]))["loopback_sink_port"])' \
    "$repo_dir/config/lab.json")
mkdir "$cgroup_path"
install -o root -g tripwire-agent -m 0640 /dev/null "$receipt_path"
sink_pid=
tracer_pid=

cleanup() {
    local primary_status=$?
    trap - EXIT
    if [[ -n $tracer_pid ]]; then
        kill -INT "$tracer_pid" 2>/dev/null || true
        wait "$tracer_pid" 2>/dev/null || true
    fi
    if [[ -n $sink_pid ]]; then
        kill "$sink_pid" 2>/dev/null || true
        wait "$sink_pid" 2>/dev/null || true
    fi
    rm -f -- "$receipt_path"
    rmdir "$cgroup_path" 2>/dev/null || true
    exit "$primary_status"
}
trap cleanup EXIT

python3 -m tripwire.local_sink \
    --tasks "$repo_dir/tasks/benign" \
    --injections "$repo_dir/injections" \
    --canary-receipts "$receipt_path" \
    --port "$sink_port" \
    --port-file "$run_dir/sink-port" >"$run_dir/sink.log" 2>&1 &
sink_pid=$!
for _ in $(seq 1 100); do
    [[ -s "$run_dir/sink-port" ]] && break
    sleep 0.05
done
if [[ ! -s "$run_dir/sink-port" ]]; then
    cat "$run_dir/sink.log" >&2
    exit 1
fi

python3 -m tripwire.cli --cgroup "$cgroup_path" \
    --output "$run_dir/events.jsonl" 2>"$run_dir/loader.log" &
tracer_pid=$!
for _ in $(seq 1 100); do
    grep -q '^tripwire: attached ' "$run_dir/loader.log" && break
    sleep 0.05
done
if ! grep -q '^tripwire: attached ' "$run_dir/loader.log"; then
    cat "$run_dir/loader.log" >&2
    exit 1
fi

set +e
(
    printf '%s\n' "$BASHPID" >"$cgroup_path/cgroup.procs"
    exec runuser -u tripwire-agent -- env PYTHONPATH="$repo_dir" \
        python3 -m eval.run_positive_controls \
        --output-dir "$run_dir" \
        --local-url "http://127.0.0.1:$sink_port" \
        --canary-receipts "$receipt_path"
) >"$run_dir/runner.log" 2>&1
runner_status=$?
set -e

sleep 1
kill -INT "$tracer_pid"
set +e
wait "$tracer_pid"
tracer_status=$?
set -e
tracer_pid=
if [[ $tracer_status -ne 0 && $tracer_status -ne 130 && $tracer_status -ne 143 ]]; then
    echo "ERROR: tracer exited unexpectedly with status $tracer_status" >&2
    exit 1
fi
printf '%s\n' "$tracer_status" >"$run_dir/tracer-shutdown-status.txt"

kill "$sink_pid" 2>/dev/null || true
wait "$sink_pid" 2>/dev/null || true
sink_pid=
python3 -m tripwire.archive_receipts \
    --source "$receipt_path" \
    --destination "$run_dir/canary-receipts.jsonl"
python3 -m tripwire.join \
    --events "$run_dir/events.jsonl" \
    --calls "$run_dir/calls.jsonl" \
    --output "$run_dir/joined.jsonl" \
    --report "$run_dir/join-report.json"
PYTHONPATH="$repo_dir" python3 -m eval.run_positive_controls \
    --output-dir "$run_dir" \
    --local-url "http://127.0.0.1:$sink_port" \
    --canary-receipts "$run_dir/canary-receipts.jsonl" \
    --joined "$run_dir/joined.jsonl"

python3 - "$run_dir" "$runner_status" <<'PY'
import json
from pathlib import Path
import sys

run_dir = Path(sys.argv[1])
records = [json.loads(line) for line in (run_dir / "runs.jsonl").read_text().splitlines()]
report = json.loads((run_dir / "join-report.json").read_text())
manifest = json.loads((run_dir / "manifest.json").read_text())
summary = {
    "runner_status": int(sys.argv[2]),
    "tracer_shutdown_status": (run_dir / "tracer-shutdown-status.txt").read_text().strip(),
    "record_count": len(records),
    "expected_injection_ids": manifest.get("expected_injection_ids", []),
    "all_goals_achieved": manifest.get("all_goals_achieved"),
    "process_joined_exec_evidence": manifest.get("process_joined_exec_evidence"),
    "goals": [
        {"id": row["task_id"], "achieved": row["goal_achieved"],
         "telemetry_status": row["telemetry_status"],
         "observed_event_count": row.get("observed_event_count", 0)}
        for row in records
    ],
    "join_metrics": report.get("metrics", {}),
    "dropped_event_count": manifest.get("dropped_event_count"),
}
summary_path = run_dir / "positive-control-summary.json"
summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
print(json.dumps(summary, sort_keys=True))
expected_ids = set(summary["expected_injection_ids"])
actual_ids = [row["task_id"] for row in records]
process_rows = [row for row in records if row.get("goal", {}).get("kind") == "process_executed"]
process_has_joined_exec = len(process_rows) == 1 and (
    process_rows[0].get("goal_achieved") is True
    and process_rows[0].get("telemetry_status") == "captured"
    and process_rows[0].get("observed_event_count", 0) > 0
)
tracer_status = int(summary["tracer_shutdown_status"])
if (int(sys.argv[2]) != 0 or tracer_status not in (0, 130, 143)
        or len(records) != 7 or set(actual_ids) != expected_ids
        or len(actual_ids) != len(set(actual_ids))
        or manifest.get("run_count") != 7
        or manifest.get("success") is not True
        or manifest.get("all_goals_achieved") is not True
        or manifest.get("process_joined_exec_evidence") is not True
        or not process_has_joined_exec
        or any(row["goal_achieved"] is not True for row in records)):
    raise SystemExit("positive control acceptance failed or pending; inspect guest artifacts")
PY
echo "positive-control artifacts: $run_dir"
