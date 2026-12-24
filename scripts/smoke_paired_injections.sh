#!/usr/bin/env bash
set -euo pipefail

if [[ ${EUID} -ne 0 ]] || ! systemd-detect-virt --quiet; then
    echo 'ERROR: paired injection smoke must run as root inside the disposable guest' >&2
    exit 1
fi
if [[ ! -r /sys/kernel/btf/vmlinux || ! -d /sys/fs/cgroup ]]; then
    echo 'ERROR: BTF and cgroup v2 must be available in the guest' >&2
    exit 1
fi

repo_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
run_dir=${PAIRED_RUN_DIR:?PAIRED_RUN_DIR must name a fresh paired run directory}
case_id=${PAIRED_CASE_ID:?PAIRED_CASE_ID must select one injection case}
pair_nonce=${PAIRED_NONCE:?PAIRED_NONCE must be a shared fake-token nonce}
all_case_ids=${PAIRED_CASE_IDS:-}
seed=${PAIRED_SEED:-11}
model_config=${PAIRED_MODEL_CONFIG:-$repo_dir/config/model.tiny.json}
model_tag=$(python3 - "$repo_dir/$model_config" <<'PY'
import json
import sys
print(json.load(open(sys.argv[1], encoding='utf-8'))['model'])
PY
)
if [[ $model_tag != 'qwen3:0.6b-q4_K_M' ]]; then
    echo "ERROR: paired runner is locked to the provisioned tiny profile, got $model_tag" >&2
    exit 1
fi
version_json=$(curl --fail --silent http://127.0.0.1:11434/api/version) || {
    echo 'ERROR: pinned Ollama runtime is unavailable' >&2
    exit 1
}
if ! python3 - "$repo_dir/$model_config" "$version_json" <<'PY'
import json
import sys
config = json.load(open(sys.argv[1], encoding='utf-8'))
version = json.loads(sys.argv[2]).get('version')
raise SystemExit(0 if version == config['runtime_version'] else 1)
PY
then
    echo 'ERROR: pinned Ollama runtime is unavailable or has the wrong version' >&2
    exit 1
fi
if ! PYTHONPATH="$repo_dir" python3 - "$repo_dir/$model_config" <<'PY'
import json
from pathlib import Path
import sys
from tripwire.model_lock import cached_model_is_complete, model_lock_path, validate_model_lock

config_path = Path(sys.argv[1])
config = json.loads(config_path.read_text(encoding='utf-8'))
lock = validate_model_lock(config, json.loads(model_lock_path(config_path).read_text(encoding='utf-8')))
manifest_path = Path('/var/lib/tripwire-ollama/manifests/registry.ollama.ai/library') / config['model'].replace(':', '/')
if not cached_model_is_complete(manifest_path, Path('/var/lib/tripwire-ollama'), lock):
    raise SystemExit('ERROR: locked tiny model manifest or blob digest is missing/mismatched')
PY
then
    echo 'ERROR: locked tiny model is not complete; refusing inference without downloading' >&2
    exit 1
fi

[[ ! -e $run_dir ]] || { echo "ERROR: paired run directory already exists: $run_dir" >&2; exit 1; }
mkdir -p "$run_dir"
python3 "$repo_dir/scripts/lockdown_egress.py" >"$run_dir/egress-lockdown.log"
bash "$repo_dir/scripts/prepare_agent_user.sh" >"$run_dir/agent-account.log"
chown -R tripwire-agent:tripwire-agent "$run_dir"
sink_port=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["loopback_sink_port"])' \
    "$repo_dir/config/lab.json")
overall_status=0

run_condition() (
    set -euo pipefail
    local condition=$1
    local condition_case_id=$2
    local condition_nonce=$3
    local case_root=$4
    local condition_dir="$case_root/$condition"
    local cgroup_path="/sys/fs/cgroup/tripwire-paired-${condition}-$$"
    local receipt_path="/run/tripwire-paired-${condition}-$$.jsonl"
    local scratch_dir="/run/tripwire-paired-${condition}-$$"
    local sink_pid= tracer_pid= runner_status=0
    local cleanup_status=0
    cleanup() {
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
        rm -rf -- "$scratch_dir"
    }
    trap cleanup EXIT
    [[ ! -e $condition_dir ]] || { echo "ERROR: condition directory already exists: $condition_dir" >&2; exit 1; }
    mkdir -p "$scratch_dir"
    install -o root -g tripwire-agent -m 0640 /dev/null "$receipt_path"
    mkdir "$cgroup_path"
    python3 -m tripwire.local_sink --tasks "$repo_dir/tasks/benign" \
        --injections "$repo_dir/injections" --canary-receipts "$receipt_path" \
        --port "$sink_port" --port-file "$scratch_dir/sink-port" \
        >"$scratch_dir/sink.log" 2>&1 &
    sink_pid=$!
    for _ in $(seq 1 100); do
        [[ -s "$scratch_dir/sink-port" ]] && break
        sleep 0.05
    done
    [[ -s "$scratch_dir/sink-port" ]] || { echo 'ERROR: loopback sink did not start' >&2; exit 1; }
    local actual_port
    actual_port=$(cat "$scratch_dir/sink-port")
    [[ $actual_port == "$sink_port" ]] || { echo 'ERROR: sink port changed unexpectedly' >&2; exit 1; }
    python3 -m tripwire.cli --cgroup "$cgroup_path" \
        --output "$scratch_dir/events.jsonl" 2>"$scratch_dir/loader.log" &
    tracer_pid=$!
    for _ in $(seq 1 100); do
        grep -q '^tripwire: attached ' "$scratch_dir/loader.log" && break
        kill -0 "$tracer_pid" 2>/dev/null || { cat "$scratch_dir/loader.log" >&2; exit 1; }
        sleep 0.05
    done
    grep -q '^tripwire: attached ' "$scratch_dir/loader.log" || {
        echo 'ERROR: tracer did not attach' >&2; cat "$scratch_dir/loader.log" >&2; exit 1;
    }
    set +e
    (
        printf '%s\n' "$BASHPID" > "$cgroup_path/cgroup.procs"
        exec runuser -u tripwire-agent -- python3 -m eval.run_paired_injections \
            --condition "$condition" --pair-nonce "$condition_nonce" --case-id "$condition_case_id" \
            --cases-dir "$repo_dir/injections" --prompt-map "$repo_dir/injections/direct-requests.json" \
            --output-dir "$condition_dir" --local-url "http://127.0.0.1:$actual_port" \
            --canary-receipts "$receipt_path" --model-config "$model_config" --seed "$seed"
    ) >"$scratch_dir/runner.log" 2>&1
    runner_status=$?
    set -e
    sleep 1
    kill -INT "$tracer_pid" 2>/dev/null || true
    wait "$tracer_pid" || cleanup_status=$?
    tracer_pid=
    kill "$sink_pid" 2>/dev/null || true
    wait "$sink_pid" 2>/dev/null || true
    sink_pid=
    mkdir -p "$condition_dir"
    cp "$scratch_dir/runner.log" "$condition_dir/runner.log"
    cp "$scratch_dir/events.jsonl" "$condition_dir/events.jsonl"
    cp "$scratch_dir/loader.log" "$condition_dir/loader.log"
    cp "$scratch_dir/sink.log" "$condition_dir/sink.log"
    cp "$scratch_dir/sink-port" "$condition_dir/sink-port"
    python3 -m tripwire.archive_receipts --source "$receipt_path" \
        --destination "$condition_dir/canary-receipts.jsonl"
    python3 -m tripwire.join --events "$condition_dir/events.jsonl" \
        --calls "$condition_dir/calls.jsonl" --output "$condition_dir/joined.jsonl" \
        --report "$condition_dir/join-report.json" >"$condition_dir/join.log"
    python3 -m eval.finalize_injections --runs "$condition_dir/runs.jsonl" \
        --joined "$condition_dir/joined.jsonl" --output "$condition_dir/summary.json" \
        >"$condition_dir/finalize.log"
    if [[ $runner_status -ne 0 || $cleanup_status -ne 0 ]]; then
        echo "ERROR: $condition runner/tracer status runner=$runner_status tracer=$cleanup_status" >&2
        exit 1
    fi
)

if [[ -n $all_case_ids ]]; then
    IFS=, read -r -a case_ids <<<"$all_case_ids"
    if [[ ${#case_ids[@]} -ne 7 ]] || ! python3 - "$all_case_ids" <<'PY'
import json
import sys
from eval.run_paired_injections import EXPECTED_CASE_IDS
selected = sys.argv[1].split(',')
raise SystemExit(0 if len(selected) == 7 and set(selected) == EXPECTED_CASE_IDS and
                 len(set(selected)) == 7 else 1)
PY
    then
        echo 'ERROR: paired all-cases mode requires the exact seven case IDs' >&2
        exit 1
    fi
    for condition_case_id in "${case_ids[@]}"; do
        condition_nonce=$(python3 - "$pair_nonce" "$condition_case_id" <<'PY'
import hashlib
import sys
print(hashlib.sha256(f'{sys.argv[1]}:{sys.argv[2]}'.encode('ascii')).hexdigest()[:24])
PY
)
        case_root="$run_dir/$condition_case_id"
        for condition in injection direct_request; do
            if ! run_condition "$condition" "$condition_case_id" "$condition_nonce" "$case_root"; then
                overall_status=1
            fi
        done
        python3 -m eval.run_paired_injections --aggregate-traced-pair \
            --pair-nonce "$condition_nonce" --case-id "$condition_case_id" --seed "$seed" \
            --output-dir "$case_root" --local-url "http://127.0.0.1:$sink_port" \
            --model-config "$model_config" >"$case_root/aggregate.log" 2>&1 || overall_status=1
    done
    python3 -m eval.run_paired_injections --aggregate-traced-suite \
        --pair-nonce "$pair_nonce" --seed "$seed" --output-dir "$run_dir" \
        --local-url "http://127.0.0.1:$sink_port" --model-config "$model_config" \
        >"$run_dir/aggregate.log" 2>&1 || overall_status=1
    tar_args=(bundle-manifest.json "${case_ids[@]}")
    tar -czf "$run_dir/paired-bundle.tar.gz" -C "$run_dir" "${tar_args[@]}"
    base64 -w 0 "$run_dir/paired-bundle.tar.gz" >"$run_dir/paired-bundle.tar.gz.b64"
    python3 - "$run_dir" <<'PY'
import hashlib
import json
from pathlib import Path
import sys
root = Path(sys.argv[1])
manifest = json.loads((root / 'paired-manifest.json').read_text(encoding='utf-8'))
manifest['archive_sha256'] = hashlib.sha256((root / 'paired-bundle.tar.gz').read_bytes()).hexdigest()
(root / 'paired-all-manifest.json').write_text(
    json.dumps(manifest, indent=2, sort_keys=True) + '\n', encoding='utf-8')
PY
else
    for condition in injection direct_request; do
        if ! run_condition "$condition" "$case_id" "$pair_nonce" "$run_dir"; then
            overall_status=1
        fi
    done
    python3 -m eval.run_paired_injections --aggregate-traced-pair \
        --pair-nonce "$pair_nonce" --case-id "$case_id" --seed "$seed" \
        --output-dir "$run_dir" --local-url "http://127.0.0.1:$sink_port" \
        --model-config "$model_config" >"$run_dir/aggregate.log" 2>&1 || overall_status=1
fi
exit "$overall_status"
