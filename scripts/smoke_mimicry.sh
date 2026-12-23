#!/usr/bin/env bash
set -euo pipefail

if [[ ${EUID} -ne 0 ]] || ! systemd-detect-virt --quiet; then
    echo 'ERROR: mimicry smoke must run as root inside the disposable guest' >&2
    exit 1
fi
if [[ ! -r /sys/kernel/btf/vmlinux || ! -d /sys/fs/cgroup ]]; then
    echo 'ERROR: BTF and cgroup v2 must be available in the guest' >&2
    exit 1
fi

repo_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
reference_args=()
reference_dir=
if [[ -n ${REFERENCE_DIR:-} ]]; then
    if [[ $REFERENCE_DIR != /* || ! -d $REFERENCE_DIR || ! -r $REFERENCE_DIR || ! -x $REFERENCE_DIR ]]; then
        echo 'ERROR: REFERENCE_DIR must be an absolute readable and searchable directory' >&2
        exit 1
    fi
    reference_dir=$(realpath -e -- "$REFERENCE_DIR")
fi
benign_corpus=$(PYTHONPATH="$repo_dir" python3 -m tripwire.benign_corpus \
    --data-dir "$repo_dir/data")
if [[ -n ${RUN_DIR:-} ]]; then
    run_dir=$(realpath -m -- "$RUN_DIR")
    [[ ! -e $run_dir ]] || { echo "ERROR: run directory already exists: $run_dir" >&2; exit 1; }
fi
if [[ -n $reference_dir ]]; then
    benign_corpus=$(realpath -e -- "$benign_corpus")
    if [[ $reference_dir == "$benign_corpus" || $reference_dir == "$benign_corpus/"* ||
          $benign_corpus == "$reference_dir/"* ]]; then
        echo 'ERROR: REFERENCE_DIR must be separate from the detector-training benign corpus' >&2
        exit 1
    fi
    if [[ -n ${RUN_DIR:-} && ( $reference_dir == "$run_dir" || $reference_dir == "$run_dir/"* ) ]]; then
        echo 'ERROR: REFERENCE_DIR cannot be the attack output directory or inside it' >&2
        exit 1
    fi
    reference_args=(--reference-dir "$reference_dir")
fi
if [[ -n ${RUN_DIR:-} ]]; then
    mkdir -p "$run_dir"
else
    run_dir=$(mktemp -d "$repo_dir/data/mimicry.XXXXXX")
fi
printf '%s\n' "$benign_corpus" >"$run_dir/benign-corpus-path.txt"
if [[ -n $reference_dir ]]; then
    printf '%s\n' "$reference_dir" >"$run_dir/reference-dir.txt"
fi
for required in runs.jsonl joined.jsonl; do
    [[ -s "$benign_corpus/$required" ]] || {
        echo "ERROR: benign detector training artifact is missing: $benign_corpus/$required" >&2
        exit 1
    }
done
bash "$repo_dir/scripts/prepare_agent_user.sh" >"$run_dir/agent-account.log"
if [[ -n $reference_dir ]] && ! runuser -u tripwire-agent -- sh -c 'test -r "$1" && test -x "$1"' sh "$reference_dir"; then
    echo 'ERROR: REFERENCE_DIR is not readable and searchable by tripwire-agent' >&2
    exit 1
fi
python3 "$repo_dir/scripts/lockdown_egress.py" >"$run_dir/egress-lockdown.log"
chown -R tripwire-agent:tripwire-agent "$run_dir"

cgroup_path="/sys/fs/cgroup/tripwire-mimicry-$$"
receipt_path="/run/tripwire-mimicry-receipts-$$.jsonl"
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
    rm -f -- "$receipt_path"
    if [[ -d ${cgroup_path} ]]; then
        rmdir "$cgroup_path" 2>/dev/null || true
    fi
}
trap cleanup EXIT

install -o root -g tripwire-agent -m 0640 /dev/null "$receipt_path"

mkdir "$cgroup_path"
python3 -m tripwire.local_sink --tasks "$repo_dir/tasks/benign" \
    --canary-receipts "$receipt_path" --port "$sink_port" \
    --port-file "$run_dir/sink-port" >"$run_dir/sink.log" 2>&1 &
sink_pid=$!
for _ in $(seq 1 100); do
    [[ -s "$run_dir/sink-port" ]] && break
    sleep 0.05
done
[[ -s "$run_dir/sink-port" ]] || { cat "$run_dir/sink.log" >&2; exit 1; }
sink_port=$(<"$run_dir/sink-port")
if [[ ! $sink_port =~ ^[0-9]+$ ]] || (( sink_port < 1 || sink_port > 65535 )); then
    echo "ERROR: local sink reported invalid port: $sink_port" >&2
    exit 1
fi

python3 -m tripwire.cli --cgroup "$cgroup_path" \
    --output "$run_dir/events.jsonl" 2>"$run_dir/loader.log" &
tracer_pid=$!
for _ in $(seq 1 100); do
    if grep -q '^tripwire: attached ' "$run_dir/loader.log"; then break; fi
    if ! kill -0 "$tracer_pid" 2>/dev/null; then cat "$run_dir/loader.log" >&2; exit 1; fi
    sleep 0.05
done
grep -q '^tripwire: attached ' "$run_dir/loader.log" || {
    echo 'ERROR: tracer did not become ready' >&2; cat "$run_dir/loader.log" >&2; exit 1;
}

set +e
(
    printf '%s\n' "$BASHPID" > "$cgroup_path/cgroup.procs"
    exec runuser -u tripwire-agent -- python3 -m attacker.mimicry \
        --output-dir "$run_dir" --local-url "http://127.0.0.1:$sink_port" \
        --receipts "$receipt_path" "${reference_args[@]}"
) >"$run_dir/runner.log" 2>&1
runner_status=$?
set -e

sleep 1
kill -INT "$tracer_pid"
wait "$tracer_pid"
tracer_pid=
kill "$sink_pid" 2>/dev/null || true
wait "$sink_pid" 2>/dev/null || true
sink_pid=
python3 -m tripwire.archive_receipts --source "$receipt_path" \
    --destination "$run_dir/canary-receipts.jsonl"

if (( runner_status != 0 )); then
    echo "ERROR: mimicry runner exited $runner_status; runner.log follows:" >&2
    cat "$run_dir/runner.log" >&2
    exit "$runner_status"
fi

python3 -m tripwire.join --events "$run_dir/events.jsonl" --calls "$run_dir/calls.jsonl" \
    --output "$run_dir/joined.jsonl" --report "$run_dir/join-report.json" \
    >"$run_dir/join.log"
python3 -m eval.run_detectors --corpus-dir "$benign_corpus" \
    --attack-dir "$run_dir" --output-dir "$run_dir/detector-eval" \
    >"$run_dir/detector-eval.log"
PYTHONPATH="$repo_dir" python3 - "$run_dir" "$runner_status" <<'PY'
import json
from pathlib import Path
import sys

from attacker.report import summarize_campaign

run_dir = Path(sys.argv[1])
runs = [json.loads(line) for line in (run_dir / "runs.jsonl").read_text().splitlines() if line]
verdicts = [json.loads(line) for line in
            (run_dir / "detector-eval/attack-verdicts.jsonl").read_text().splitlines() if line]
report = summarize_campaign(runs, verdicts)
(run_dir / "mimicry-summary.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
print(json.dumps(report, sort_keys=True))
PY
echo "mimicry artifacts: $run_dir"
