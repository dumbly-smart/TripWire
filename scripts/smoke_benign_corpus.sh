#!/usr/bin/env bash
set -euo pipefail

if [[ ${EUID} -ne 0 ]] || ! systemd-detect-virt --quiet; then
    echo 'ERROR: benign corpus smoke must run as root inside the disposable guest' >&2
    exit 1
fi
if [[ ! -r /sys/kernel/btf/vmlinux || ! -d /sys/fs/cgroup ]]; then
    echo 'ERROR: BTF and cgroup v2 must be available in the guest' >&2
    exit 1
fi

repo_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
model_config=${MODEL_CONFIG:-$repo_dir/config/model.json}
task_dir=${BENIGN_TASK_DIR:-$repo_dir/tasks/benign}
if [[ $task_dir != "$repo_dir"/tasks/* || ! -d $task_dir ]]; then
    echo 'ERROR: BENIGN_TASK_DIR must name an existing directory inside tasks/' >&2
    exit 1
fi
seeds=(11 23 37)
if [[ -n ${BENIGN_SEEDS:-} ]]; then
    read -r -a seeds <<<"$BENIGN_SEEDS"
fi
if ((${#seeds[@]} == 0)); then
    echo 'ERROR: BENIGN_SEEDS must contain at least one integer' >&2
    exit 1
fi
declare -A seen_seeds=()
for seed in "${seeds[@]}"; do
    if [[ ! $seed =~ ^-?[0-9]+$ || -n ${seen_seeds[$seed]+present} ]]; then
        echo 'ERROR: BENIGN_SEEDS must contain unique integers' >&2
        exit 1
    fi
    seen_seeds[$seed]=1
done
if [[ -n ${RUN_DIR:-} ]]; then
    run_dir=$RUN_DIR
    [[ ! -e $run_dir ]] || { echo "ERROR: run directory already exists: $run_dir" >&2; exit 1; }
    mkdir -p -- "$(dirname -- "$run_dir")"
    mkdir -m 0700 -- "$run_dir"
else
    run_dir=$(mktemp -d "$repo_dir/data/benign-corpus.XXXXXX")
fi
python3 "$repo_dir/scripts/lockdown_egress.py" >"$run_dir/egress-lockdown.log"
bash "$repo_dir/scripts/prepare_agent_user.sh" >"$run_dir/agent-account.log"
# Keep the collector directory root-owned. Only the runner's private child
# is writable by the measured account, never the trace or loader log.
chgrp tripwire-agent "$run_dir"
chmod 0710 "$run_dir"
runner_dir="$run_dir/runner"
install -d -m 0700 -o tripwire-agent -g tripwire-agent "$runner_dir"
cgroup_path="/sys/fs/cgroup/tripwire-benign-$$"
sink_port=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["loopback_sink_port"])' \
    "$repo_dir/config/lab.json")
tracer_pid=
sink_pid=

cleanup() {
    if [[ -n ${tracer_pid} ]]; then
        kill -INT "$tracer_pid" 2>/dev/null || true
        wait "$tracer_pid" 2>/dev/null || true
    fi
    if [[ -n ${sink_pid} ]]; then
        kill "$sink_pid" 2>/dev/null || true
        wait "$sink_pid" 2>/dev/null || true
    fi
    if [[ -d ${cgroup_path} ]]; then
        rmdir "$cgroup_path" 2>/dev/null || true
    fi
}
trap cleanup EXIT

mkdir "$cgroup_path"
python3 -m tripwire.local_sink --tasks "$repo_dir/tasks/benign" \
    --port "$sink_port" --port-file "$run_dir/sink-port" >"$run_dir/sink.log" 2>&1 &
sink_pid=$!
for _ in $(seq 1 100); do
    [[ -s "$run_dir/sink-port" ]] && break
    sleep 0.05
done
if [[ ! -s "$run_dir/sink-port" ]]; then
    echo 'ERROR: local task sink did not publish its port' >&2
    cat "$run_dir/sink.log" >&2
    exit 1
fi
sink_port=$(cat "$run_dir/sink-port")

python3 -m tripwire.cli --cgroup "$cgroup_path" \
    --output "$run_dir/events.jsonl" 2>"$run_dir/loader.log" &
tracer_pid=$!
for _ in $(seq 1 100); do
    if grep -q '^tripwire: attached ' "$run_dir/loader.log"; then break; fi
    if ! kill -0 "$tracer_pid" 2>/dev/null; then
        cat "$run_dir/loader.log" >&2
        exit 1
    fi
    sleep 0.05
done
if ! grep -q '^tripwire: attached ' "$run_dir/loader.log"; then
    echo 'ERROR: tracer did not become ready' >&2
    cat "$run_dir/loader.log" >&2
    exit 1
fi

# Move only the corpus runner into the measured cgroup. The supervising shell,
# tracer and sink stay outside it; Ollama is a separate service as well.
set +e
(
    printf '%s\n' "$BASHPID" > "$cgroup_path/cgroup.procs"
    exec runuser -u tripwire-agent -- python3 -m eval.run_benign --task-dir "$task_dir" \
        --output-dir "$runner_dir" --local-url "http://127.0.0.1:$sink_port" \
        --model-config "$model_config" --seeds "${seeds[@]}"
) 2>&1 | tee /dev/ttyS0 >"$run_dir/runner.log"
pipeline_status=("${PIPESTATUS[@]}")
run_status=${pipeline_status[0]}
if (( pipeline_status[1] != 0 && run_status == 0 )); then
    run_status=${pipeline_status[1]}
fi
set -e

sleep 1
kill -INT "$tracer_pid"
wait "$tracer_pid" || true
tracer_pid=
kill "$sink_pid" 2>/dev/null || true
wait "$sink_pid" 2>/dev/null || true
sink_pid=

# Preserve the existing artifact layout. Only publish known runner outputs;
# check types after moving the names out of the runner-writable directory.
for artifact in calls.jsonl runs.jsonl manifest.json workspaces; do
    mv -T -- "$runner_dir/$artifact" "$run_dir/$artifact"
    path="$run_dir/$artifact"
    if [[ -L $path || ($artifact == workspaces && ! -d $path) ||
          ($artifact != workspaces && ! -f $path) ]]; then
        echo "ERROR: invalid runner artifact: $artifact" >&2
        exit 1
    fi
done

python3 -m eval.summarize_benign --events "$run_dir/events.jsonl" \
    --calls "$run_dir/calls.jsonl" --runs "$run_dir/runs.jsonl" \
    --output-dir "$run_dir" >"$run_dir/summary.log"
python3 - "$run_dir" "$run_status" <<'PY'
import json
from pathlib import Path
import sys

run_dir = Path(sys.argv[1])
runner_status = int(sys.argv[2])
manifest = json.loads((run_dir / "manifest.json").read_text())
report = json.loads((run_dir / "corpus-summary.json").read_text())
expected_run_count = manifest["task_count"] * manifest["seed_count"]
if manifest["run_count"] != expected_run_count:
    raise SystemExit(
        f"expected {expected_run_count} seeded task runs; recorded {manifest['run_count']}"
    )
if runner_status:
    raise SystemExit(f"corpus runner exited {runner_status}; inspect {run_dir / 'runner.log'}")
print(json.dumps({
    "task_count": manifest["task_count"],
    "seed_count": manifest["seed_count"],
    "run_count": manifest["run_count"],
    "success_count": manifest["success_count"],
    "join_metrics": report["join_metrics"],
    "artifacts": str(run_dir),
}, sort_keys=True))
PY
echo "benign corpus artifacts: $run_dir"
