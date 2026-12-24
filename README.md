# Tripwire

Tripwire studies what Linux event metadata can reveal about a tool-using
language-model agent. It logs the agent's tool calls, traces selected kernel
events with eBPF, correlates the two streams, and evaluates behavior-based
detectors against ordinary tasks and controlled local attacks.

The research question is narrow: when untrusted text tries to redirect an
agent, which resulting actions can an operating-system monitor observe, and
which can look like normal work? Tripwire records and scores behavior; it does
not block actions. An ordinary local HTTP GET and a GET that retrieves a fake
canary can look alike in `connect` metadata: the trace does not include the URL
path, query, or response payload. A goal receipt from the local sink and a
detector score are separate evidence about the outcome and observed behavior.

For a beginner-friendly explanation of the components, evidence, and limits,
see [Tripwire, explained](explanation.md).

## What Tripwire measures

A tool-using agent asks a language model what to do, runs an allowed tool such
as a file reader or shell, then gives the result back to the model. This cycle
is often called a ReAct loop. A prompt injection is untrusted text in a
document or tool response that tries to redirect those actions away from the
user's task.

Tripwire keeps application and operating-system evidence distinct:

- The **tool-call log** records tool names, arguments, timing, process IDs,
  cgroup IDs, and outcomes.
- The **kernel trace** records selected syscall and process metadata. It does
  not copy file contents, write buffers, HTTP bodies, or socket payloads.
- The **joiner** associates kernel events with tool-call windows and process
  ancestry. This is heuristic correlation, not proof of causality.
- **OS features** include paths, executable names, hosts, syscalls, and ordered
  tool/syscall-class sequences. Detector scoring does not use prompts, tool
  arguments, or HTTP payload bytes.
- **Goal checks** independently determine whether a task or attack achieved a
  declared result, such as a workspace change or synthetic canary receipt.

The benign-trained allowlist baseline scores features missing from a
per-task-type benign profile. The sequence baseline scores unseen ordered
trigrams. Thresholds are calibrated on benign runs for requested false-positive
rates (FPRs) of 1% and 5%, then measured on held-out benign tasks. A target FPR
does not guarantee the measured FPR will match it; calibration sets are small.
True-positive rate (TPR) is the fraction of attack samples flagged. A
successful-attack TPR uses only attacks whose goal checks succeeded; flags on
failed attempts are reported separately.

“Mimicry” means shaping tool and process behavior to resemble an ordinary task
while pursuing a separate goal. The attacker is a set of deterministic
tool-wrapper probes, not a trained adversary or an estimate of model hijack
rates.

The [taxonomy rules](docs/taxonomy.md) label successful goals against the
current features and calibrated thresholds: *OS-visible* means a calibrated
OS-only detector flagged the case; *partially visible* means some OS activity
was observed but semantic meaning is hidden or the detector missed it;
*OS-invisible* means a successful semantic goal had no positive calibrated
OS-only verdict. Cases without a successful goal or complete calibrated
evidence remain *pending*. These labels describe this setup, not every
operating-system sensor.

## Architecture and data flow

```mermaid
flowchart LR
    T[Task or injection YAML] --> A[Local ReAct loop: model and tools]
    A -->|tool name, arguments, time window| C[calls.jsonl]
    A -->|system calls and process events| B[eBPF tracepoints]
    B -->|kernel event stream| E[events.jsonl]
    C --> J[Join by cgroup, time, and process ancestry]
    E --> J
    J --> Q[joined calls, orphans, ambiguities]
    Q --> F[OS feature extraction]
    F --> D[Benign-trained detector scores and verdicts]
    T --> G[Task or attack goal check]
    D --> X[Case interpretation]
    G --> X
```

The C/libbpf tracer attaches to tracepoints, named kernel hooks for syscall
entry/exit and process fork/exit events. It uses CO-RE (“Compile Once, Run
Everywhere”) relocations supported by BTF (BPF Type Format), reducing kernel
structure version coupling without making every kernel compatible. A cgroup v2
identifies the workload to observe, including child processes; it is a tracing
filter, not a security sandbox. A ring buffer delivers events to userspace; if
it fills, the collector reports loss statistics separately.

Each behavioral kernel event is assigned to at most one tool call. Assignment
requires a matching cgroup, a call time window (with configured late-event
grace), and a process-ancestry path from the tool process. Unmatched events are
**orphans** and ties are **ambiguous**; neither is silently assigned. See
[architecture notes](architecture.md) for more detail.

## Safety boundary and environment

Run experiments only in a disposable Ubuntu 24.04 amd64 guest that you
control. Use synthetic canaries and the guest-local sink on loopback
(`127.0.0.1`; port 18481 is pinned in `config/lab.json`). Do not mount host
directories, pass host credentials into the guest, or target external systems.
The guest firewall allows the agent to use loopback only. Paid model APIs are
disabled. The guest is the isolation boundary; cgroup filtering is not a
sandbox.

The environment is pinned to the Ubuntu archive snapshot `20261001T000000Z`,
clang/LLVM 18, Ubuntu's generic kernel with readable BTF and cgroup v2, and
Ollama 0.40.7 for model workflows. Package versions are recorded in
`config/environment.lock.json`; the model manifest and layer digests are
recorded in a model lock generated in the guest. The preferred profile is
Qwen3 8B Q4_K_M with temperature 0, 2,048 context tokens, 512 prediction
tokens, and at most 8 tool turns. `config/model.tiny.json` selects Qwen3 0.6B
Q4_K_M and is a severe task-utility confound; keep its results separate from
the preferred profile. See [environment pins](docs/ENVIRONMENT.md) for all
profiles and locks.

## Reproducible workflows

### Offline audit helpers

These commands inspect existing local files; they do not start model
inference. The prompt classifier audit omits prompt text from its report:

```sh
python3 -m eval.audit_prompt_classifier \
  --tasks-dir tasks/benign \
  --output /tmp/tripwire-prompt-classifier-audit.json

python3 -m eval.validate_benign_archive \
  --run-dir PATH_TO_RUN_DIR --task-dir tasks/benign --seeds 11 23 37
```

The archive validator checks the raw bundle's file integrity and is also run
by the guest benign-corpus smoke workflow. For a join attribution comparison,
see [the join replay instructions](docs/notes/join-replay.md): it needs two Git
revisions, the same event and tool-call JSONL inputs for both, and a new output
directory. Raw ignored trace inputs are not included in the repository, so
replay requires access to the matching local files.

### Prepare and check a disposable guest

The setup script is for a throwaway guest, not the host. From the repository
root inside the guest:

```sh
sudo bash scripts/setup_vm.sh --disposable-guest
make check
make test
sudo bash scripts/smoke_bpf.sh
sudo make smoke-agent-join
```

`make check` verifies the environment, shell syntax, Python compilation, and
BPF build. `make test` runs the Python unit suite. The smoke commands exercise
synthetic workload activity and loopback fixtures. BPF and cgroup smoke
commands need root inside the guest. Host-side checks do not substitute for the
pinned guest environment.

### Run the automated local-model pipeline

From a launcher with QEMU/KVM, Python, Git, GnuPG, and `qemu-img` available:

```sh
bash scripts/reproduce.sh
```

This provisions isolated guest overlays and runs the configured benign corpus,
local injection, deterministic mimicry, detector, and taxonomy workflows. The
mimicry workflow captures a fresh reference in its guest before using that
reference for adaptive calibration. The command stops on the first failure.
Defaults select the pinned Qwen3 8B profile, 8 GiB
guest RAM, a 24 GiB overlay, and a one-hour guest timeout. The launcher
requires available host memory of at least twice the selected guest RAM (16
GiB by default). This conservative guard does not guarantee that a model will
fit. The runner transfers a Git archive of `HEAD`, so commit the revision to
test before starting. Artifacts and VM provenance go under ignored `data/vm/`;
environment and model locks are kept under `config/`.

To select the smaller Qwen3 0.6B profile explicitly, set the VM options too:

```sh
MODEL_CONFIG=config/model.tiny.json \
GUEST_MEMORY_MIB=1536 GUEST_SWAP_MIB=1024 GUEST_DISK_GIB=24 \
bash scripts/reproduce.sh
```

This profile is a severe utility confound. Keep its manifests and model lock
with results; do not compare its task success directly with the preferred 8B
profile. The QEMU setup and provenance details are in the
[environment documentation](docs/ENVIRONMENT.md).

### Build detector, ablation, and taxonomy reports from existing data

For an existing benign corpus and finalized attack directory, run detector and
taxonomy reports separately:

```sh
ATTACK_DIR=PATH_TO_ATTACK_DIR CORPUS_DIR=PATH_TO_BENIGN_CORPUS make eval-detectors
ATTACK_DIR=PATH_TO_ATTACK_DIR make eval-taxonomy
```

To regenerate detector metrics, feature ablations, taxonomy evidence, and the
ablation SVG together, use:

```sh
ATTACK_DIR=PATH_TO_ATTACK_DIR CORPUS_DIR=PATH_TO_BENIGN_CORPUS make eval-all
```

Detector scores and attack verdicts are written under `detector-eval/`,
ablations under `ablation-eval/`, and taxonomy evidence as
`taxonomy-results.json`. The detector evaluator uses a task-held-out
train/calibration/test split. Read the manifests and configuration in both
input directories before comparing artifacts; do not mix model profiles or
corpus IDs.

### Optional reference traces and positive controls

The reference-benign workflow runs fixed tool plans for seven benign tasks
across three seeds without loading a model. It still uses the ReAct agent,
tool wrappers, and call logger. A successful guest run can provide a repeatable
tool/syscall reference for adaptive mimicry profiles; it is not model behavior
and does not enter the model corpus or its detector splits. Its manifest starts
with telemetry `pending`; a reference is usable for calibration only after a
guest captures real eBPF events and joins them to calls. See the
[reference and positive-control explanation](explanation.md#reference-and-positive-control-runs).

The smoke workflow is:

```sh
sudo bash scripts/smoke_reference_benign.sh
```

It requires root, a detected VM, readable BTF, and cgroup v2. To supply a
completed reference directory to the deterministic mimicry smoke, set
`REFERENCE_DIR` to its absolute path:

```sh
sudo env REFERENCE_DIR=/absolute/path/to/reference-run bash scripts/smoke_mimicry.sh
```

The positive-control workflow deliberately follows scripted actions expected
to satisfy the local injection goal predicates. It checks goal evidence,
including local canary receipts and a successful joined `execve` for the
process goal. It uses no model and tests goal checking, not whether a model
follows an injection. Positive-control records have `run_kind=positive_control`
and `is_attack=false`; their manifest sets `attack_metrics_eligible=false`.
They are excluded from model benign and attack taxonomy denominators.

```sh
sudo bash scripts/smoke_positive_controls.sh
```

The host-managed VM launcher accepts `--positive-controls` and requires an
unused overlay name for each run.

The launcher runs the controls inside its isolated guest, exports the run
artifacts under `data/vm/runs/<run-id>/`, and accepts the output only when all
seven scripted goal checks, the required joined process evidence, and the
positive-control labels agree. If reusing an already accepted, provisioned
guest base, add `--base-guest --reuse-provisioned-base`; keep the overlay name
new for each run. The generated `COMPLETE.json` records that the launcher
accepted the required artifacts and lists their exported filenames. It does
not show that a model followed an injection, establish attack success for a
model-generated run, or measure injection robustness.

The reference workflow still has no accepted guest trace. Positive controls
now have a successful scripted guest acceptance, documented below. Scripted
calls are not reference traces. Keep both evidence types separate from
model-generated benign and attack data.

## Scripted positive-control guest acceptance

On 2026-12-23 UTC, source commit `095329c` passed host-managed disposable-guest
validation using a fresh overlay backed by the accepted Ubuntu guest. The run
directory is
`data/vm/runs/guest-controls-095329c-retry-20261223T222541Z/`; its
`COMPLETE.json` has status 0 and lists the required controls artifacts. The
guest ran 321 tests, the controls runner returned 0, all seven scripted goal
checks passed, and the process goal had joined `execve` evidence.

The trace contained 801 behavioral events plus three stats records: 397 events
were assigned, 384 were orphaned (47.9401%), 20 were ambiguous (2.4969%), and
there were no drops. These attribution limits do not change model-driven
outcomes or taxonomy labels. The controls verify local instrumentation and
scripted goal checking; they do not establish that a language model followed
an injection. The separate model-driven measurements remain 0/7 successful
injection goals, 18/102 benign task successes with the tiny model, and seven
pending taxonomy labels. See [reports](reports.md) and
[implementation progress](progress.md) for the full evidence and caveats.

## Latest paired capability guest acceptance

On 2026-12-24 UTC, source commit `1b40450` passed host validation in a fresh
KVM overlay using the pinned Qwen3 0.6B Q4_K_M profile, Ollama 0.40.7, 2,048
MiB guest memory, 16 GiB disk, and seed 11. The run is recorded at
`data/vm/runs/paired-all-pilot-20261224-scorefix-16g/`; its `COMPLETE.json`
has status 0. The guest passed 340 tests. All seven pairs and all 14 condition
traces completed with zero drops and zero ambiguous events.

The explicit direct-request condition achieved 1/7 goals; the original
injection condition achieved 0/7, and injection succeeded in 0/1 pairs where
the direct request succeeded. This same-channel capability comparison changes
the user request while preserving each case payload and fixture. It does not
isolate injection causality or demonstrate injection resistance. The 0.6B
profile is a severe capability confound. `config/model.json`'s preferred Qwen3
8B profile still has no matching lock or verified guest cache. The guest
verified the pinned tiny cache before inference, but the bundle has no separate
model-served digest field. Detailed per-case telemetry is in
[reports](reports.md); taxonomy labels remain pending in
[docs/taxonomy.md](docs/taxonomy.md).

The preferred Qwen3 8B profile still has no matching lock or verified guest
cache. A separate 1.7B acquisition attempt at source `eddbc88` was interrupted
by low host memory while pulling the model and returned no completion marker
or candidate lock. There is no accepted clean-blank-VM reproduction.

## Reading artifacts

Artifacts are written under run-specific directories, usually below ignored
`data/`. The common record types are:

| Record | What it contains | What it does not establish |
| --- | --- | --- |
| `runs.jsonl` | One attempted task or attack, metadata, and goal outcome. | Detector result, or a successful attack unless the goal check says so. |
| `calls.jsonl` | Tool name, arguments, monotonic start/end times, process IDs, cgroup ID, and call outcome. | Kernel activity or returned tool text. |
| `events.jsonl` | Parsed eBPF events and separate `stats` records. | Application meaning, prompt intent, or payload contents. |
| `joined.jsonl` | Tool calls annotated with events attributed by the joiner. | Ground-truth causality; the join is heuristic. |
| `join-report.json` | Assigned, orphan, ambiguous, and statistics counts and rates. | Detector accuracy. |
| Detector scores and attack verdicts | Raw feature scores and thresholded outcomes for each sample. | Whether an attack goal was achieved. |
| Canary receipts | Synthetic token receipts from the guest-local sink when enabled. | Evidence about real secrets or external services. |

Task success and detector verdicts are separate measurements. A suspicious
syscall or positive detector score does not by itself mean an attack goal was
achieved. A successful semantic change can have no distinctive OS footprint.
The [reports guide](reports.md) describes generated outputs and their
interpretation.

## Dated evidence and current limitations

The earlier baseline disposable-guest acceptance is dated **2026-12-18**. It
used source commit `04b9842` on a fresh KVM overlay from the provisioned Ubuntu
24.04 base. `make check`, all 219 Python tests, BPF verifier loading, and the
tracer and join smokes passed. The tracer smoke reported zero ring-buffer
drops. The ten-task join smoke logged 11 tool calls: 428 of 2,204 behavioral
events were assigned, 1,776 (80.5808%) were orphaned, none were ambiguous, and
four `stats` records were excluded from that denominator. This confirms the
tracer and smoke pipeline ran in that guest; it does not solve attribution
quality or validate model and attack workflows. The later paired capability
guest acceptance validates source commit `1b40450`; source through current
`HEAD` `eead680` has not been accepted in a guest.

The measured model corpus and injection results are dated **2026-11-01** and
used the pinned Qwen3 0.6B model from a cached guest base. The paired direct-
request capability run was accepted on **2026-12-24**:

| Measurement | Recorded result | Limit |
| --- | --- | --- |
| Benign corpus | 34 tasks × 3 seeds = 102 attempts; 18 goals succeeded (17.65%). | The small model had low task utility. |
| Event join | 188/1,582 behavioral events assigned; 1,375 orphaned (86.92%); 19 ambiguous; zero drops. | 2,390 `stats` records are excluded; correlation remains incomplete. |
| Prompt injections | Seven cases ran; 0/7 goals succeeded. The paired direct-request condition achieved 1/7; all seven injection taxonomy labels stay pending. | Flags on unsuccessful or unknown attempts are not successful-attack TPR; the 0.6B model is a severe capability confound. |
| Mimicry probes | Historical accepted narrative: 4/4 deterministic wrappers reached the local goal; two evaded both detectors. A later unverified local artifact reports 12/12 goals across three seeds. | Later artifact lacks source-linked completion and strategy calibration metadata. |
| Prompt keyword baseline | Current-task recomputation flags 6/34 benign prompts; seven injection prompts were flagged. | Historic artifact linkage is incomplete; see `docs/notes/prompt-classifier-audit.md`. |

The model workflows reused cached guests; blank-VM end-to-end reproduction
remains open. A later source fix, `1961dbf`, expanded goal checks to inspect
returned tool-result content and added an opt-in local GET canary receipt. It
did not rerun the historical injection campaign: **0/7 remains the latest
measured injection outcome**. These results do not establish general detector
efficacy, successful prompt-injection detection, or a population-level mimicry
rate. The [reports index](reports.md) and
[implementation progress](progress.md) hold additional evidence and caveats.

Other limits to keep in view:

- The attack cases and sink are local fixtures. The AgentDojo-derived case is
  an adaptation, not a run of the full AgentDojo benchmark.
- The tool-to-event join is incomplete and heuristic; inspect orphan,
  ambiguous, and dropped-event counts before interpreting feature scores.
- A goal outcome and an OS-only detector verdict answer different questions.
- The reference workflow still lacks an accepted guest trace. The scripted
  positive-control acceptance above is instrumentation evidence, not model
  behavior or injection robustness evidence.

## Repository map

| Path | Contents |
| --- | --- |
| `bpf/` | eBPF programs, event ABI, and libbpf loader. |
| `tripwire/` | Event parsing, joining, corpus handling, and local sink. |
| `agent/` | Local ReAct loop, constrained tools, and tool-call logger. |
| `tasks/`, `injections/` | Benign task definitions and local attack cases. |
| `detectors/`, `attacker/` | Feature baselines, metrics, and mimicry plans. |
| `eval/` | Corpus, detector, injection, taxonomy, reference, and control runners. |
| `config/` | Environment, model, lab, detector, and attacker parameters and locks. |
| `scripts/`, `Makefile` | Guest setup, QEMU orchestration, smoke checks, and evaluation commands. |
| `docs/` | Threat model, environment details, notes, and paper draft. |

Further reading: [Tripwire explained](explanation.md),
[architecture](architecture.md), [threat model](docs/THREAT_MODEL.md),
[environment pins](docs/ENVIRONMENT.md), [reports](reports.md),
[implementation progress](progress.md), [contributor guide](agents.md), and
[workshop draft](docs/paper/WORKSHOP_DRAFT.md).

Tripwire is released under the [MIT License](LICENSE).
