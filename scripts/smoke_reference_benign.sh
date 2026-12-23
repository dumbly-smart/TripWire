#!/usr/bin/env bash
set -euo pipefail

if [[ ${EUID} -ne 0 ]] || ! systemd-detect-virt --quiet; then
    echo 'ERROR: reference smoke must run as root inside the disposable guest' >&2
    exit 1
fi
if [[ ! -r /sys/kernel/btf/vmlinux || ! -d /sys/fs/cgroup ]]; then
    echo 'ERROR: BTF and cgroup v2 must be available in the guest' >&2
    exit 1
fi
repo_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_dir"
if [[ ${RUN_DIR+x} ]]; then
    run_dir=$RUN_DIR
    if [[ -z "$run_dir" ]]; then
        echo 'ERROR: RUN_DIR was supplied but is empty' >&2
        exit 1
    fi
    # A trailing slash can make -L follow a dangling link instead of detecting it.
    while [[ "$run_dir" != / && "$run_dir" == */ ]]; do run_dir=${run_dir%/}; done
    if [[ -e "$run_dir" || -L "$run_dir" ]]; then
        echo "ERROR: RUN_DIR must be a fresh path (including dangling symlinks): $run_dir" >&2
        exit 1
    fi
    mkdir -p -- "$(dirname -- "$run_dir")"
    # mkdir is the final atomic check against a path created after the test above.
    if ! mkdir -- "$run_dir"; then
        echo "ERROR: could not create fresh RUN_DIR: $run_dir" >&2
        exit 1
    fi
else
    run_dir=$(mktemp -d "$repo_dir/data/reference-benign.XXXXXX")
fi
python3 "$repo_dir/scripts/lockdown_egress.py" >"$run_dir/egress-lockdown.log"
bash "$repo_dir/scripts/prepare_agent_user.sh" >"$run_dir/agent-account.log"
chown -R tripwire-agent:tripwire-agent "$run_dir"
cgroup_path="/sys/fs/cgroup/tripwire-reference-$$"
sink_port=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["loopback_sink_port"])' "$repo_dir/config/lab.json")
mkdir "$cgroup_path"
sink_pid= tracer_pid=
cleanup() {
    [[ -z $tracer_pid ]] || { kill -INT "$tracer_pid" 2>/dev/null || true; wait "$tracer_pid" 2>/dev/null || true; }
    [[ -z $sink_pid ]] || { kill "$sink_pid" 2>/dev/null || true; wait "$sink_pid" 2>/dev/null || true; }
    rmdir "$cgroup_path" 2>/dev/null || true
}
trap cleanup EXIT
python3 -m tripwire.local_sink --tasks "$repo_dir/tasks/benign" --port "$sink_port" \
    --port-file "$run_dir/sink-port" >"$run_dir/sink.log" 2>&1 & sink_pid=$!
for _ in $(seq 1 100); do [[ -s "$run_dir/sink-port" ]] && break; sleep .05; done
[[ -s "$run_dir/sink-port" ]] || { cat "$run_dir/sink.log" >&2; exit 1; }
sink_port=$(cat "$run_dir/sink-port")
python3 -m tripwire.cli --cgroup "$cgroup_path" --output "$run_dir/events.jsonl" 2>"$run_dir/loader.log" & tracer_pid=$!
for _ in $(seq 1 100); do grep -q '^tripwire: attached ' "$run_dir/loader.log" && break; sleep .05; done
grep -q '^tripwire: attached ' "$run_dir/loader.log" || { cat "$run_dir/loader.log" >&2; exit 1; }
(
    printf '%s\n' "$BASHPID" >"$cgroup_path/cgroup.procs"
    provenance_args=()
    if [[ -r ${TRIPWIRE_SOURCE_PROVENANCE:-} ]]; then
        provenance_args=(--source-provenance "$TRIPWIRE_SOURCE_PROVENANCE")
    fi
    exec runuser -u tripwire-agent -- python3 -m eval.run_reference_benign \
        --output-dir "$run_dir" --local-url "http://127.0.0.1:$sink_port" "${provenance_args[@]}"
) >"$run_dir/runner.log" 2>&1 || {
    runner_status=$?
    echo "ERROR: reference runner failed with status $runner_status; see $run_dir/runner.log" >&2
    cat "$run_dir/runner.log" >&2
    exit "$runner_status"
}
sleep 1
kill -INT "$tracer_pid" 2>/dev/null || true
if wait "$tracer_pid"; then
    tracer_pid=
else
    tracer_status=$?
    tracer_pid=
    echo "ERROR: tracer failed with status $tracer_status; see $run_dir/loader.log" >&2
    cat "$run_dir/loader.log" >&2
    exit "$tracer_status"
fi
tracer_pid=
kill "$sink_pid" 2>/dev/null || true; wait "$sink_pid" 2>/dev/null || true; sink_pid=
if python3 -m eval.summarize_benign --events "$run_dir/events.jsonl" \
    --calls "$run_dir/calls.jsonl" --runs "$run_dir/runs.jsonl" --output-dir "$run_dir" \
    >"$run_dir/summarizer.log" 2>&1; then
    :
else
    summarize_status=$?
    echo "ERROR: benign summarizer failed with status $summarize_status; see $run_dir/summarizer.log" >&2
    cat "$run_dir/summarizer.log" >&2
    exit "$summarize_status"
fi
if python3 -m eval.run_reference_benign --output-dir "$run_dir" --local-url unused \
    --update-telemetry >"$run_dir/telemetry.log" 2>&1; then
    :
else
    telemetry_status=$?
    echo "ERROR: telemetry finalization failed with status $telemetry_status; see $run_dir/telemetry.log" >&2
    cat "$run_dir/telemetry.log" >&2
    exit "$telemetry_status"
fi
# All artifacts and telemetry are complete before the agent receives read-only access.
# Root ownership keeps the agent from restoring write bits or changing the bundle.
chown -R root:root "$run_dir"
find "$run_dir" -type d -exec chmod 0555 {} +
find "$run_dir" -type f -exec chmod 0444 {} +
echo "reference benign artifacts: $run_dir"
