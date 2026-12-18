# Tripwire

Tripwire is a research harness for studying what Linux event metadata can
reveal about a tool-using language model. It runs a local agent, records the
agent's tool calls, traces selected kernel events with eBPF (extended Berkeley
Packet Filter), correlates the two streams, and evaluates small behavior-based
detectors against ordinary tasks and controlled attacks on the agent.

For a beginner-friendly walkthrough of the components, evidence, and limits,
see [Tripwire, explained](explanation.md).

The research question is narrow: when untrusted text tries to redirect an
agent, which resulting actions can an operating-system (OS) monitor observe, and
which can look like normal work? Tripwire records and scores behavior; it does
not block actions.

For example, an ordinary local HTTP GET and a GET that retrieves a fake canary
can look alike in OS `connect` metadata: the trace does not include the URL
path, query, or response payload. A goal receipt from the local sink and the
detector score are separate evidence about the result and the observed
behavior.

A **tool-using agent** asks a language model what to do, runs an allowed tool
such as a file reader or shell, then gives the result back to the model. This
cycle is often called a **ReAct** loop: the model responds, a tool runs, and
the model can use that result in its next response. A **prompt injection** is
untrusted text in a document or tool response that tries to redirect those
actions away from the user's task.

> **Safety boundary:** Run experiments only in a disposable Ubuntu guest you
> control. Use synthetic canaries and the guest-local sink on loopback
> (`127.0.0.1`; its port is pinned in `config/lab.json`). Do not mount host
> directories, pass host credentials into the guest, or target external
> systems. The guest firewall allows the agent to use loopback only.

## How the system works

The agent and the kernel produce separate records. The tool-call log is
application-level evidence: it records which tool ran, its arguments, timing,
process IDs, and outcome. The kernel trace is operating-system evidence: it
records selected syscall and process metadata. The joiner relates events to
tool-call time windows and process ancestry; this is a heuristic correlation,
not proof of causality.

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

### Tracer and correlation terms

Tripwire applies task-level tool allowlists and records each invocation.

- **eBPF** lets the kernel run small programs at selected events. The kernel
  verifier checks each program before loading it. Tripwire's C/libbpf tracer
  attaches to **tracepoints**: named kernel hooks for system-call (syscall)
  entry/exit and process fork/exit events.
- The tracer uses **CO-RE** (“Compile Once, Run Everywhere”) relocations.
  **BTF** (BPF Type Format) is the kernel's type metadata that supports those
  relocations. They
  reduce kernel-structure version coupling, but do not make every kernel
  compatible. The pinned target is Ubuntu 24.04 amd64; see
  [the environment pins](docs/ENVIRONMENT.md).
- A **cgroup v2** (control group) identifies the workload to observe, including
  processes launched within that workload. It is a tracing filter, not a security
  sandbox; the disposable VM is the outer isolation boundary.
- A **ring buffer** is the kernel-to-userspace queue used to deliver events.
  If it fills, records can be lost; the collector reports loss statistics
  separately.
- **Syscall metadata** describes an operation such as `openat`, `connect`, or
  `write`: for example, the syscall name, return code, path, file descriptor,
  byte count, or network address. Tripwire does not copy file contents, write
  buffers, HTTP bodies, or socket payloads into the kernel trace.
- An **event join** assigns each behavioral kernel event to at most one tool
  call. It requires a matching cgroup, a call time window (with a configured
  late-event grace), and a process-ancestry path from the tool process.
  Unmatched events are **orphans**; ties are **ambiguous**. Neither is silently
  guessed into a call.

### Records and what they establish

Files are stored under a run-specific directory; exact paths differ by phase.
The names below describe the common record types.

| Record | What it contains | What it does not establish |
| --- | --- | --- |
| `runs.jsonl` | One attempted task or attack, task/model metadata, and its goal outcome. | A detector result or a successful attack unless the goal check says so. |
| `calls.jsonl` | Tool name, arguments, monotonic start/end times, process IDs, cgroup ID, and call outcome. | Kernel activity or the returned tool text. |
| `events.jsonl` | Parsed eBPF events plus separate `stats` records. | Application meaning, prompt intent, or payload contents. |
| `joined.jsonl` | Tool calls annotated with events attributed by the joiner. | Ground-truth causality; the join is heuristic. |
| `join-report.json` | Assigned, orphan, ambiguous, and statistics counts and rates. | Detector accuracy. |
| Detector scores and attack verdicts | Raw feature scores and thresholded outcomes for each sample. | Whether an attack goal was achieved. |
| Canary receipts | Synthetic token receipts from the guest-local sink when that check is enabled. | Evidence about real secrets or external services. |

Task success and detector verdicts are separate measurements. A goal is checked
using its declared predicate, such as a workspace result or a synthetic canary
receipt. A suspicious syscall or a positive detector score does not by itself
mean the agent completed the attack. Conversely, a successful semantic change
may have no distinctive OS footprint.

### Features, metrics, and case labels

The benign corpus contains ordinary task attempts made without attacker
instructions. “Benign” labels the task context; it does not mean the model is
reliable or safe. Failed attempts remain in the corpus. The current evaluation
uses OS-derived paths, executable names, hosts, syscalls, and ordered
tool/syscall-class sequences. It does not score prompts, tool arguments, or
HTTP payload bytes.

The allowlist baseline scores features missing from a per-task-type benign
profile. The sequence baseline scores unseen ordered trigrams. Thresholds are
calibrated on benign runs, with requested **false-positive rates (FPRs)** of
1% and 5%, then measured on held-out benign tasks. A target FPR is not a promise
that the measured FPR will match it; the current calibration sets are small.
**True-positive rate (TPR)** is the fraction of attack samples flagged. For a
successful-attack TPR, the denominator must contain only attacks whose goals
were achieved. Flags on failed attempts are reported separately.

**Mimicry** here means shaping tool and process behavior to resemble an
ordinary task while pursuing a separate goal. Tripwire's attacker is a set of
deterministic tool-wrapper probes, not a trained adversary or a model hijack
rate estimate.

The **taxonomy** gives operational labels for a successful goal under the
current features and thresholds: *OS-visible* means a calibrated OS-only
detector flagged it; *partially visible* means some OS activity was observed
but semantic meaning is hidden or the detector missed it; *OS-invisible* means
a successful semantic goal had no positive calibrated OS-only verdict. Cases
without a successful goal or complete calibrated evidence stay *pending*.
These labels describe this setup, not all operating-system sensors. See the
[taxonomy rules](docs/taxonomy.md).

## Research phases

| Phase | Purpose |
| --- | --- |
| 0 | Pin and check the disposable guest environment. |
| 1 | Trace selected syscall metadata and process lifecycle events. |
| 2 | Log tool calls and correlate them with kernel events. |
| 3 | Build a multi-seed corpus of local-model task attempts. |
| 4 | Extract features, train benign baselines, calibrate thresholds, and measure held-out behavior. |
| 5 | Run seven local prompt-injection cases with declarative goal checks. |
| 6 | Compare four deterministic mimicry strategies against the monitor. |
| 7 | Compare files, network, process, sequence, and combined features; generate case-level taxonomy evidence. |
| 8 | Maintain the release notes and research writeup. |

The attack cases and sink are local fixtures. The AgentDojo-derived case is an
adaptation, not a run of the full AgentDojo benchmark.

## Separate reference and positive-control workflows

These deterministic workflows support pipeline checks; they are kept
separate from the model-generated benign corpus and the real model-driven
injection campaign.

- **`reference_benign`** runs fixed tool plans for seven benign tasks across
  three seeds, without loading a model. It still uses Tripwire's ReAct agent,
  tool wrappers, and call logger, so a successful guest run can provide a
  repeatable tool/syscall reference. It is not a sample of model behavior and
  does not enter the model corpus or its detector train/calibration/test
  splits. Its manifest starts with telemetry `pending`; reference traces are
  unavailable until a disposable guest captures real eBPF events, joins them
  to calls, and records that telemetry. It is intended to calibrate adaptive
  mimicry profiles, which requires those joined guest traces; see [the
  calibration explanation](explanation.md#reference-and-positive-control-runs).
- A **positive control** deliberately follows a scripted action expected to
  satisfy one of the seven injection goal predicates. It checks that goal
  evidence can be recognized, including local canary receipts and a successful
  joined `execve` for the process goal. It uses no model, so it tests goal
  checking rather than whether a model follows an injection. Its run records
  are labeled `run_kind=positive_control` and `is_attack=false`; the manifest
  sets `attack_metrics_eligible=false`. The corpus and detector evaluators
  accept only model runs as benign data, and the taxonomy accepts only attack
  runs, so positive controls never enter attack or taxonomy denominators.

Run both only inside the disposable guest after environment setup. The scripts
are [`scripts/smoke_reference_benign.sh`](scripts/smoke_reference_benign.sh)
and [`scripts/smoke_positive_controls.sh`](scripts/smoke_positive_controls.sh);
both require root, a detected VM, readable BTF, and cgroup v2.

```sh
sudo bash scripts/smoke_reference_benign.sh
sudo bash scripts/smoke_positive_controls.sh
```

The scripts write separate run directories under ignored `data/`. They are
present in the repository but **have not passed guest acceptance**. No joined
reference trace is currently recorded; scripted calls alone are not reference
traces.

## Reproducing the checks and experiments

The target environment is a disposable Ubuntu 24.04 amd64 VM. The setup script
uses a dated Ubuntu package snapshot and records the installed environment
lock. Do not run it on the host. For manual guest setup, from the repository
root inside the throwaway VM:

```sh
sudo bash scripts/setup_vm.sh --disposable-guest
```

Then run the checks in that guest:

```sh
make check
make test
sudo bash scripts/smoke_bpf.sh
sudo make smoke-agent-join
```

`make check` verifies the environment, shell syntax, Python compilation, and
BPF build. `make test` runs the Python unit suite. The two smoke scripts load
the tracer and exercise only synthetic workload activity and loopback
fixtures. The BPF and cgroup smokes need root inside the guest. Host-side
checks do not substitute for the pinned guest environment.

For the automated pipeline from a launcher with QEMU/KVM, Python, Git, GnuPG,
and `qemu-img`, run:

```sh
bash scripts/reproduce.sh
```

The script runs Phases 0, 3, 5, 6, and 7 in isolated guest overlays and stops
on the first failure. Defaults select the pinned Qwen3 8B profile, 8 GiB guest
RAM, a 24 GiB overlay, and a one-hour guest timeout. The launcher requires
available host memory of at least twice the selected guest RAM (16 GiB by
default). This is a conservative guard, not a guarantee that a model will fit.
The runner transfers a Git archive of `HEAD` to the guest, so commit the
revision you intend to test before starting a run. Run artifacts and VM
provenance are kept under ignored `data/vm/` paths; environment and model locks
are kept under `config/`.

To explicitly select the smaller Qwen3 0.6B profile used in the dated
Phase 3–7 corpus, set the VM options as well:

```sh
MODEL_CONFIG=config/model.tiny.json \
GUEST_MEMORY_MIB=1536 GUEST_SWAP_MIB=1024 GUEST_DISK_GIB=24 \
bash scripts/reproduce.sh
```

This smaller model is a severe task-utility confound. Keep its manifests and
model lock with any results; do not compare its task success directly with the
preferred 8B profile. More environment and VM details are in
[the QEMU recipe](docs/notes/phase0-qemu.md) and
[environment documentation](docs/ENVIRONMENT.md).

To evaluate an existing completed corpus and attack directory, point the
Makefile at the matching outputs:

```sh
ATTACK_DIR=PATH_TO_ATTACK_DIR CORPUS_DIR=PATH_TO_BENIGN_CORPUS make eval-all
```

This regenerates detector metrics, feature ablations, taxonomy evidence, and
an SVG. Read each run's manifest before combining artifacts; do not mix model
profiles or corpus IDs.

## Evidence and current limits

The latest documented disposable-guest acceptance is the **2026-12-18 Phase
0–2 run**, using source commit `04b9842` on a fresh KVM overlay from the
provisioned Ubuntu 24.04 base. `make check`, all 219 Python tests, BPF verifier
loading, and the Phase 1–2 smokes passed. The Phase 1 smoke reported zero
ring-buffer drops. The ten-task Phase 2 smoke logged 11 tool calls: 428 of
2,204 behavioral events were assigned, 1,776 (80.5808%) were orphaned, none
were ambiguous, and four `stats` records were excluded from that denominator.
This confirms that the tracer and smoke pipeline ran in that guest; it does
not solve attribution quality or validate Phases 3–7. That acceptance is
specific to source commit `04b9842`; commits after it through this checkout's
current `HEAD` have not been validated in a guest.

The latest combined **Phase 3–7 measurements are dated 2026-11-01** and used
the pinned Qwen3 0.6B model from a cached-model guest base:

| Measurement | Recorded result | Limit |
| --- | --- | --- |
| Benign corpus | 34 tasks × 3 seeds = 102 attempts; 18 goals succeeded (17.65%). | The small model had low task utility. |
| Event join | 188/1,582 behavioral events assigned; 1,375 orphaned (86.92%); 19 ambiguous; zero drops. | 2,390 `stats` records are excluded; correlation remains incomplete. |
| Prompt injections | Seven cases ran; 0/7 goals succeeded; each OS-only baseline flagged 1/7 attempts; all seven taxonomy labels stayed pending. | Flags on failed attempts are not successful-attack TPR. |
| Mimicry probes | 4/4 deterministic wrappers reached the local fake-canary goal; each OS-only baseline flagged 2/4; two evaded both. Held-out benign FPR was 0/30 for the allowlist and 3/30 (10%) for the sequence baseline. | One run per strategy; the padding sequence was not calibrated against a successful benign sequence. |

The Phase 3–7 run reused a cached model guest; a blank-VM end-to-end
reproduction remains open. A later source fix, `1961dbf`, expanded goal checks
to inspect returned tool-result content and added an opt-in local GET canary
receipt. It did not rerun the historical injection campaign: **0/7 remains the
latest measured injection outcome**. The current results therefore do not
establish general detector efficacy, successful prompt-injection detection,
or a population-level mimicry rate. The
[reports index](reports.md), [implementation progress](progress.md), and
[dated phase notes](docs/notes/phase0-2-guest-acceptance-20261218.txt) contain
the full evidence and caveats.

## Repository map

| Path | Contents |
| --- | --- |
| `bpf/` | eBPF programs, event ABI, and libbpf loader. |
| `tripwire/` | Event parsing, joining, corpus handling, and local sink. |
| `agent/` | Local ReAct loop, constrained tools, and tool-call logger. |
| `tasks/`, `injections/` | Benign task definitions and local attack cases. |
| `detectors/`, `attacker/` | Feature baselines, metrics, and mimicry plans. |
| `eval/` | Corpus, detector, injection, taxonomy, and ablation runners. |
| `config/` | Environment, model, lab, detector, and attacker parameters. |
| `scripts/`, `Makefile` | Guest setup, QEMU orchestration, smoke tests, and evaluation commands. |
| `docs/` | Threat model, phase notes, environment details, and paper draft. |

## Further reading

- [Tripwire explained from the ground up](explanation.md)
- [Architecture and data flow](architecture.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Environment pins and acceptance history](docs/ENVIRONMENT.md)
- Phase notes: [Phase 0](docs/notes/phase0.md), [Phase 1](docs/notes/phase1.md), [Phase 2](docs/notes/phase2.md), [Phase 3](docs/notes/phase3.md), [Phase 4](docs/notes/phase4.md), [Phase 5](docs/notes/phase5.md), [Phase 6](docs/notes/phase6.md), [Phase 7](docs/notes/phase7.md), and [Phase 8](docs/notes/phase8.md).
- [Reports and artifact guide](reports.md)
- [Implementation progress and open work](progress.md)
- [Contributor guide](agents.md)
- [Workshop draft](docs/paper/WORKSHOP_DRAFT.md)

Tripwire is released under the [MIT License](LICENSE).
